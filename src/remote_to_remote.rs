//! Remote-to-remote copies: run the coordinator on one of the remote hosts so data
//! flows source→destination without passing through this machine.

use crate::cli::PeerAuth;
use crate::cli::{parse_rsh, Args, Existence, Interface, Location, Placement, SourceSelection};
use crate::process::CommandExt as _;
use anyhow::{bail, Context, Result};
use base64::Engine as _;
use std::ffi::OsString;
use std::io::{BufRead, IsTerminal, Read, Write};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::process::{Command, Stdio};

/// What the destination's own results say, for the outcome rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DestinationStatus {
    Clean,
    /// Some change failed or was left unfinished.
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SettlementOutcome {
    results_status: crate::results::Status,
    exit_code: i32,
    /// The destination's results contradict the coordinator's exit status.
    rejects: bool,
}

fn settlement_outcome(
    destination: DestinationStatus,
    refusals: u64,
    coordinator_exit_code: i32,
) -> SettlementOutcome {
    // The destination's results decide whether settlement fails the run: a
    // refusal, or a failed change against a coordinator that claimed
    // success, is a contradiction the exit code must surface.
    let rejects =
        refusals > 0 || (destination != DestinationStatus::Clean && coordinator_exit_code == 0);
    // Status first, then the exit code the automation contract pairs with
    // it — the two can never disagree.
    use crate::results::Status;
    let results_status = if coordinator_exit_code == 1 {
        // A coordinator-fatal run may hold unsettled entries; the
        // destination's records still describe what did land.
        Status::Failed
    } else if refusals > 0 || coordinator_exit_code == 25 {
        Status::Refused
    } else if destination != DestinationStatus::Clean || coordinator_exit_code == 23 {
        Status::Partial
    } else {
        Status::Success
    };
    let exit_code = match results_status {
        Status::Success => 0,
        Status::Partial => 23,
        Status::Refused => 25,
        Status::Aborted | Status::Failed => 1,
    };
    SettlementOutcome {
        results_status,
        exit_code,
        rejects,
    }
}

/// The longest relayed results line: a coordinator record, or a base64
/// destination frame.
const MAX_RELAYED_LINE_BYTES: usize = 1024 * 1024;

/// Results arriving on a remote coordinator's standard output: its own
/// records and, through a restricted receiver, the destination's frames.
/// Each is written as it arrives. Through a restricted
/// receiver, the destination's records of what it changed, refused, or
/// failed are the only ones of their kind: the coordinator leaves out its
/// records of the failures the destination lists, and its claims of success
/// are dropped here.
struct Relay {
    coordinator_prefix: Vec<u8>,
    destination_prefix: Vec<u8>,
    /// Marks what a copy between a server and storage sends on its signing
    /// session, and where those bytes go: this machine's signer.
    storage_prefix: Vec<u8>,
    storage: Option<std::os::unix::net::UnixStream>,
    results: Option<std::sync::Arc<crate::results::ResultsWriter>>,
    /// The restricted destination's stream, which also supplies the
    /// operation records for its changes.
    destination: Option<crate::destination_results::Reader>,
    coordinator_terminal: Option<crate::results::ResultRecord>,
    /// The run's shape, for a final result this machine writes itself.
    dry_run: bool,
    prune: bool,
    /// The first problem with what arrived; later lines are drained unread.
    failure: Option<anyhow::Error>,
}

impl Relay {
    fn new(
        token: &str,
        results: Option<std::sync::Arc<crate::results::ResultsWriter>>,
        destination: Option<crate::destination_results::Expectation>,
        (dry_run, prune): (bool, bool),
    ) -> Self {
        Self {
            coordinator_prefix: crate::destination_results::relay::coordinator_prefix(token)
                .into_bytes(),
            destination_prefix: crate::destination_results::relay::destination_prefix(token)
                .into_bytes(),
            storage_prefix: crate::s3::authorization::started::line_prefix(token).into_bytes(),
            storage: None,
            results,
            destination: destination.map(crate::destination_results::Reader::new),
            coordinator_terminal: None,
            dry_run,
            prune,
            failure: None,
        }
    }

    /// Whether a line is one of ours.
    fn marked(&self, line: &[u8]) -> bool {
        line.starts_with(&self.coordinator_prefix)
            || line.starts_with(&self.destination_prefix)
            || line.starts_with(&self.storage_prefix)
    }

    fn line(&mut self, line: &[u8]) {
        // Signing requests go to the signer whatever became of the results:
        // the server waits for an answer to each. If they cannot be passed
        // on, the session ends, which stops the server's copy.
        if let Some(bytes) = line.strip_prefix(self.storage_prefix.as_slice()) {
            if let Err(error) = self.storage_bytes(bytes) {
                self.storage = None;
                self.failure.get_or_insert(error);
            }
            return;
        }
        if self.failure.is_some() {
            return;
        }
        let result = if let Some(record) = line.strip_prefix(self.coordinator_prefix.as_slice()) {
            self.coordinator_record(record)
        } else if let Some(frame) = line.strip_prefix(self.destination_prefix.as_slice()) {
            self.destination_frame(frame)
        } else {
            Ok(())
        };
        if let Err(error) = result {
            self.failure = Some(error);
        }
    }

    fn coordinator_record(&mut self, line: &[u8]) -> Result<()> {
        let Some(writer) = &self.results else {
            bail!("the coordinating server sent results that were not requested");
        };
        let schema_version = writer.schema_version();
        let mut record: serde_json::Value =
            serde_json::from_slice(line).context("decode a relayed results record")?;
        let object = record
            .as_object_mut()
            .context("a relayed results record is not an object")?;
        let schema = object.remove("schema");
        let version = object.remove("schema_version");
        object.remove("seq");
        anyhow::ensure!(
            schema.as_ref().and_then(serde_json::Value::as_str) == Some(crate::results::SCHEMA)
                && version.as_ref().and_then(serde_json::Value::as_u64)
                    == Some(schema_version),
            "the coordinating server writes another results format; use the same syq version on both machines"
        );
        let kind = object
            .get("type")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned();
        match kind.as_str() {
            // This machine's own run record opened the stream.
            "run" => {}
            "result" => {
                anyhow::ensure!(
                    self.coordinator_terminal.is_none(),
                    "the coordinating server sent two final results"
                );
                self.coordinator_terminal =
                    Some(crate::results::ResultRecord::from_record(record)?);
            }
            // The destination reports the changes it made.
            "operation_result"
                if self.destination.is_some()
                    && object
                        .get("disposition")
                        .and_then(serde_json::Value::as_str)
                        == Some("succeeded") => {}
            _ => {
                anyhow::ensure!(
                    self.coordinator_terminal.is_none(),
                    "the coordinating server sent results after its final result"
                );
                writer.emit_value(record);
            }
        }
        Ok(())
    }

    fn destination_frame(&mut self, line: &[u8]) -> Result<()> {
        let reader = self.destination.as_mut().context(
            "the coordinating server relayed destination results that were not expected",
        )?;
        let frame = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(line.trim_ascii())
            .context("decode a relayed destination results frame")?;
        let mut records = Vec::new();
        reader.accept(&frame, |record| {
            records.push(record);
            Ok(())
        })?;
        // A frame's records are written together.
        if let Some(writer) = &self.results {
            writer.emit_values(records);
        }
        Ok(())
    }

    /// Hand the server's signing requests to this machine's signer.
    fn storage_bytes(&mut self, line: &[u8]) -> Result<()> {
        let signer = self
            .storage
            .as_mut()
            .context("the server sent storage signing requests that this copy does not use")?;
        let bytes = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(line.trim_ascii())
            .context("decode the server's storage signing requests")?;
        // A signer that already ended, as after a refusal, takes no more.
        let _ = signer.write_all(&bytes);
        Ok(())
    }

    fn error(&mut self, message: &str, class: &'static str) {
        if let Some(writer) = &self.results {
            writer.emit_value(serde_json::json!({
                "type": "error",
                "class": class,
                "message": message,
            }));
        }
    }

    /// Counted error records written to the results so far.
    fn errors(&self) -> u64 {
        self.results
            .as_ref()
            .map_or(0, |writer| writer.relayed_errors())
    }
}

/// Pass the coordinator's stdout through byte for byte, handing only lines
/// marked with this copy's results token to `relay`.
fn relay_stdout(stdout: impl std::io::Read, mut relay: Relay) -> Result<Relay> {
    let mut output_error = None;
    if crate::output::results_on_stdout() {
        // Only records decoded and sequenced by the local writer belong on
        // stdout. Do not hold an output lock while it processes each line.
        relay_output(
            stdout,
            &mut crate::output::stderr(),
            &mut output_error,
            &mut relay,
        )?;
        return Ok(relay);
    }
    let result = relay_output(
        stdout,
        &mut crate::output::stdout().lock(),
        &mut output_error,
        &mut relay,
    );
    // Report only after releasing stdout.
    if let Some(error) = output_error {
        crate::output::warn_stdout(&error);
    }
    result.map(|()| relay)
}

fn relay_output(
    stdout: impl std::io::Read,
    out: &mut impl Write,
    output_error: &mut Option<std::io::Error>,
    relay: &mut Relay,
) -> Result<()> {
    let prefix_len = relay
        .coordinator_prefix
        .len()
        .max(relay.destination_prefix.len())
        .max(relay.storage_prefix.len());
    let mut reader = std::io::BufReader::with_capacity(64 * 1024, stdout);
    // A failed human-output sink must not discard results; keep relaying
    // marked lines after the first write error.
    let mut forward = |bytes: &[u8], flush: bool| {
        if output_error.is_none() {
            let result = out
                .write_all(bytes)
                .and_then(|()| if flush { out.flush() } else { Ok(()) });
            if let Err(error) = result {
                *output_error = Some(error);
            }
        }
    };
    // The first bytes of the current line, held only until the prefix
    // decision; then either the marked line being collected or nothing.
    let mut head: Vec<u8> = Vec::with_capacity(prefix_len);
    let mut decided = false;
    let mut capturing: Option<Vec<u8>> = None;
    // The rest of an oversized marked line, which is dropped.
    let mut discarding = false;
    let finish_line = |relay: &mut Relay, mut line: Vec<u8>| {
        while line
            .last()
            .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
        {
            line.pop();
        }
        relay.line(&line);
    };
    loop {
        let buffer = reader
            .fill_buf()
            .context("read remote coordinator output")?;
        if buffer.is_empty() {
            break;
        }
        let mut consumed = 0;
        while consumed < buffer.len() {
            let chunk = &buffer[consumed..];
            let (segment, ends_line) = match chunk.iter().position(|byte| *byte == b'\n') {
                Some(index) => (&chunk[..=index], true),
                None => (chunk, false),
            };
            consumed += segment.len();
            if !decided {
                head.extend_from_slice(segment);
                if head.len() >= prefix_len || ends_line {
                    decided = true;
                    if relay.marked(&head) {
                        capturing = Some(std::mem::take(&mut head));
                    } else {
                        forward(&head, false);
                    }
                    head.clear();
                }
            } else if let Some(line) = capturing.as_mut() {
                line.extend_from_slice(segment);
            } else if !discarding {
                forward(segment, false);
            }
            if capturing
                .as_ref()
                .is_some_and(|line| line.len() > MAX_RELAYED_LINE_BYTES)
            {
                capturing = None;
                discarding = true;
                relay.failure.get_or_insert_with(|| {
                    anyhow::anyhow!("a relayed results line exceeds {MAX_RELAYED_LINE_BYTES} bytes")
                });
            }
            if ends_line {
                if let Some(line) = capturing.take() {
                    finish_line(relay, line);
                } else if !discarding {
                    forward(&[], true);
                }
                decided = false;
                discarding = false;
            }
        }
        reader.consume(consumed);
    }
    // Output that ended without a newline.
    if !head.is_empty() && !discarding {
        if relay.marked(&head) {
            capturing = Some(std::mem::take(&mut head));
        } else {
            forward(&head, false);
        }
    }
    if let Some(line) = capturing.take() {
        finish_line(relay, line);
    }
    forward(&[], true);
    Ok(())
}

/// The context relayed results settle against.
struct Settlement<'a> {
    src_host: &'a str,
    dst_host: &'a str,
    coordinator_exit_code: i32,
    elapsed_ms: u64,
    verbose: bool,
    quiet: bool,
}

/// Write the run's final result from what the coordinator and, through a
/// restricted receiver, the destination reported. Returns the process exit
/// code the final result advertises, so the two can never disagree.
fn settle(mut relay: Relay, settlement: Settlement<'_>) -> Result<i32> {
    let Settlement {
        src_host,
        dst_host,
        coordinator_exit_code,
        elapsed_ms,
        verbose,
        quiet,
    } = settlement;
    if let Some(error) = relay.failure.take() {
        let message = format!("the results relayed by {src_host} are unusable: {error:#}");
        relay.error(&message, "integrity");
        fail_results(&relay, elapsed_ms);
        bail!(message);
    }
    let Some(reader) = relay.destination.as_mut() else {
        // An ordinary coordinator's own final result is the run's.
        if let Some(writer) = &relay.results {
            match relay.coordinator_terminal.take() {
                Some(terminal) => writer.emit_result(&terminal),
                None => {
                    relay.error(
                        &format!("the coordinating server on {src_host} sent no final result"),
                        "io",
                    );
                    fail_results(&relay, elapsed_ms);
                    bail!("the coordinating server on {src_host} ended without its results");
                }
            }
        }
        return Ok(coordinator_exit_code);
    };
    let received = reader.received_any();
    let totals = match reader.finish() {
        Ok(totals) => totals,
        Err(error) => {
            let message = format!(
                "the results of the restricted receiver on {dst_host}, relayed by {src_host}, could not be verified: {error:#}; what landed is unknown"
            );
            relay.error(&message, "integrity");
            fail_results(&relay, elapsed_ms);
            match unverified_results(received, coordinator_exit_code, src_host, dst_host) {
                Some(line) => {
                    crate::output::diagnostic!("syq: {line}");
                    return Ok(1);
                }
                None => bail!(message),
            }
        }
    };
    let status = if totals.failed > 0 {
        DestinationStatus::Failed
    } else {
        DestinationStatus::Clean
    };
    let outcome = settlement_outcome(status, totals.refused, coordinator_exit_code);
    let settlement_error = if totals.refused > 0 {
        Some(format!(
            "the receiver on {dst_host} refused {} request(s) from {src_host}",
            totals.refused
        ))
    } else if status != DestinationStatus::Clean && coordinator_exit_code == 0 {
        Some(format!(
            "the receiver on {dst_host} reports {} failed change(s), yet {src_host} reported success",
            totals.failed
        ))
    } else {
        None
    };
    debug_assert_eq!(outcome.rejects, settlement_error.is_some());
    // The destination reports what landed; only the coordinator knows what
    // it left out, so a run without its final result is not a success.
    if relay.results.is_some()
        && relay.coordinator_terminal.is_none()
        && outcome.results_status == crate::results::Status::Success
    {
        relay.error(
            &format!("the coordinating server on {src_host} sent no final result"),
            "io",
        );
        fail_results(&relay, elapsed_ms);
        bail!("the coordinating server on {src_host} ended without its results");
    }
    if let Some(writer) = &relay.results {
        // The destination listed each refusal and failure with its error
        // record; the complaint itself goes to stderr.
        let terminal = compose_terminal(&relay, &totals, outcome, elapsed_ms);
        // The coordinator's summary was suppressed: render it from the same
        // final result the machine reads, so the two cannot disagree.
        if !quiet && !relay.dry_run {
            print_summary(&terminal, dst_host);
        }
        writer.emit_result(&terminal);
        // A stream was settled: the process exits with the code it
        // advertises.
        if let Some(message) = settlement_error {
            crate::output::diagnostic!("syq: {message}");
        }
        return Ok(outcome.exit_code);
    }
    if let Some(message) = settlement_error {
        bail!(message);
    }
    if status != DestinationStatus::Clean {
        crate::output::diagnostic!(
            "syq: warning: the receiver on {dst_host} reports {} failed change(s)",
            totals.failed
        );
    }
    if verbose {
        crate::output::diagnostic!(
            "syq: results from {dst_host} verified: {} files transferred ({}), {} dirs created, {} deleted, {} failed",
            totals.files_transferred,
            crate::progress::human(totals.bytes_transferred),
            totals.directories_created,
            totals.deletions_completed,
            totals.failed
        );
    }
    Ok(coordinator_exit_code)
}

/// The short line the runner prints in place of the full integrity complaint
/// when a restricted receiver's results could not be verified, or `None`
/// for the full complaint. Only a receiver that sent nothing at all, in a run
/// whose coordinator already failed (and said why, as when the receiver
/// refused the copy), gets the short line; it is still the runner's own
/// statement, so a failure stays visible whatever the relayed output says.
fn unverified_results(
    received: bool,
    coordinator_exit_code: i32,
    src_host: &str,
    dst_host: &str,
) -> Option<String> {
    (!received && coordinator_exit_code != 0)
        .then(|| format!("the receiver on {dst_host} sent no results through {src_host}"))
}

/// The run's final result through a restricted receiver: what changed comes
/// from the destination, the rest from the coordinator.
fn compose_terminal(
    relay: &Relay,
    totals: &crate::destination_results::Totals,
    outcome: SettlementOutcome,
    elapsed_ms: u64,
) -> crate::results::ResultRecord {
    let mut terminal = relay
        .coordinator_terminal
        .clone()
        .unwrap_or_else(|| empty_terminal(relay, elapsed_ms));
    terminal.status = outcome.results_status.into();
    terminal.exit_code = outcome.exit_code;
    terminal.errors = relay.errors();
    terminal.settle(&["status", "exit_code", "errors"]);
    // A dry run changes nothing: its plan is the coordinator's.
    if !relay.dry_run {
        // The restricted receiver does not attest to metadata-only or
        // container changes. Never present coordinator estimates as its totals.
        terminal.metadata_updates = None;
        terminal.container_created = None;
        terminal.settle(&["metadata_updates", "container_created"]);
        terminal.files_transferred = totals.files_transferred;
        terminal.bytes_transferred = totals.bytes_transferred;
        terminal.directories_created = totals.directories_created;
        terminal.symlinks_created = totals.symlinks_created;
        terminal.specials_created = totals.specials_created;
        terminal.settle(&[
            "files_transferred",
            "bytes_transferred",
            "directories_created",
            "symlinks_created",
            "specials_created",
        ]);
        // Only a pruning copy's record has it, in whatever type.
        if terminal.deletions_completed.is_some()
            || terminal.extra.contains_key("deletions_completed")
        {
            terminal.deletions_completed = Some(totals.deletions_completed);
            terminal.settle(&["deletions_completed"]);
        }
    }
    terminal
}

fn print_summary(terminal: &crate::results::ResultRecord, dst_host: &str) {
    let deletions = match (terminal.deletions_blocked, terminal.deletions_completed) {
        (Some(blocked), completed) if blocked > 0 => {
            let count = if blocked == 1 {
                "1 deletion".into()
            } else {
                format!("{} deletions", crate::progress::commas(blocked))
            };
            match completed {
                Some(0) => format!(", {count} blocked, nothing deleted"),
                Some(n) => format!(", {count} blocked, {n} deleted"),
                None => format!(", {count} blocked"),
            }
        }
        (_, Some(deleted)) => format!(", {deleted} deleted"),
        _ => String::new(),
    };
    let elapsed_ms = summary_elapsed_ms(terminal);
    crate::transfer::print_transfer_summary(
        terminal,
        // The coordinator's results do not separate data reused inside
        // transferred files from unchanged files.
        None,
        elapsed_ms as f64 / 1000.0,
        &deletions,
        &format!(" to {}", crate::output::display_name(dst_host.as_bytes())),
    );
}

/// The copying time the summary shows. Timings relayed as sent, which this
/// build could not read whole, are read measurement by measurement.
fn summary_elapsed_ms(terminal: &crate::results::ResultRecord) -> u64 {
    match terminal.extra.get("timings") {
        Some(timings) => timings["transfer_ms"]
            .as_u64()
            .or_else(|| timings["total_ms"].as_u64())
            .unwrap_or(0),
        None => terminal
            .timings
            .transfer_ms
            .unwrap_or(terminal.timings.total_ms),
    }
}

/// A final result with every count zero, for a run without the
/// coordinator's own.
fn empty_terminal(relay: &Relay, elapsed_ms: u64) -> crate::results::ResultRecord {
    let mut terminal =
        crate::results::ResultRecord::new(crate::results::Status::Failed, 1, relay.dry_run);
    terminal.errors = relay.errors();
    terminal.timings.total_ms = elapsed_ms;
    if relay.prune {
        terminal.deletions_planned = Some(0);
        terminal.deletions_completed = Some(0);
        terminal.deletions_blocked = Some(0);
    }
    terminal
}

/// Settle a stream whose results could not be trusted: a failed final
/// result keeps the counts nothing vouches for at zero.
fn fail_results(relay: &Relay, elapsed_ms: u64) {
    if let Some(writer) = &relay.results {
        writer.emit_result(&empty_terminal(relay, elapsed_ms));
    }
}

#[derive(Clone, Debug)]
enum AgentForwarding {
    Disabled,
    Unrestricted,
    Constrained { ambient: String, broker: String },
}

fn direct_command(
    rsh: &[String],
    user: Option<&str>,
    host: &str,
    port: Option<u16>,
    remote_cmd: &str,
    default_ssh_forward_agent: Option<&AgentForwarding>,
) -> Command {
    let mut cmd = Command::new(&rsh[0]);
    cmd.args(&rsh[1..]);
    if rsh[0].ends_with("ssh") {
        // Manage agent forwarding only for syq's implicit `ssh`. An explicit
        // -e/--rsh command is a complete user policy and is left unchanged.
        match default_ssh_forward_agent {
            Some(AgentForwarding::Disabled) => {
                cmd.arg("-a");
            }
            Some(AgentForwarding::Unrestricted) => {
                cmd.arg("-A");
            }
            Some(AgentForwarding::Constrained { ambient, broker }) => {
                // Authenticate this local->A connection normally, but expose a
                // different, filtered agent socket on A. Multiplexing must be
                // off or a compromised coordinator could substitute its agent.
                cmd.args([
                    "-o",
                    &format!("IdentityAgent={ambient}"),
                    "-o",
                    &format!("ForwardAgent={broker}"),
                    "-o",
                    "ControlMaster=no",
                    "-o",
                    "ControlPath=none",
                    "-o",
                    "ClearAllForwardings=yes",
                    "-x",
                    "-k",
                    "-T",
                    "-o",
                    "PermitLocalCommand=no",
                ]);
            }
            None => {}
        }
        if let Some(user) = user {
            cmd.args(["-l", user]);
        }
        if let Some(port) = port {
            cmd.args(["-p", &port.to_string()]);
        }
        cmd.arg("--");
    } else if let Some(user) = user {
        cmd.args(["-l", user]);
    }
    cmd.arg(host).arg(remote_cmd);
    cmd
}

/// The SSH command for this machine's connection to the coordinator. When
/// the coordinator gets an entry key, that session asks for no X11
/// forwarding and none of the port forwardings in the user's configuration.
/// It may reuse, or become, syq's master connection to the coordinator
/// (`ControlMaster=auto`), so it leaves alone what belongs to the master's
/// login, such as GSSAPI credential delegation, which later copies sharing
/// the master may rely on.
fn coordinator_rsh(rsh: &[String], entry_key: bool) -> Vec<String> {
    let mut command = rsh.to_vec();
    if entry_key && rsh.first().is_some_and(|program| program.ends_with("ssh")) {
        command.extend(["-x", "-o", "ClearAllForwardings=yes"].map(String::from));
    }
    command
}

fn source_setup_rsh(rsh: &[String], explicit_rsh: bool) -> Vec<String> {
    let mut setup = rsh.to_vec();
    if !explicit_rsh {
        // Probes and helper installation never need delegated credentials.
        setup.push("-a".into());
    }
    setup
}

fn destination_rsh(
    explicit_rsh: Option<&str>,
    same_host: bool,
    agent_forwarding: Option<&AgentForwarding>,
    constrained_rsh: Option<&str>,
) -> Option<String> {
    if same_host {
        return None;
    }
    if let Some(explicit) = explicit_rsh {
        return Some(explicit.to_owned());
    }
    match agent_forwarding {
        // A uses the broker to authenticate to B, but B must never receive it.
        // The generated command ignores A's SSH configuration and identity
        // files, then uses only the selected forwarded socket.
        Some(AgentForwarding::Constrained { .. }) => constrained_rsh.map(str::to_owned),
        // The explicitly selected unrestricted policy forwards the ambient
        // agent, while preventing it from being forwarded another hop.
        Some(AgentForwarding::Unrestricted) => {
            Some("ssh -a -o IdentityAgent=SSH_AUTH_SOCK -o IdentitiesOnly=no".to_owned())
        }
        // With no forwarded agent, preserve hostA's own IdentityAgent and
        // authentication configuration while preventing another forwarding hop.
        Some(AgentForwarding::Disabled) | None => Some("ssh -a".to_owned()),
    }
}

#[derive(Clone, Copy)]
enum DestinationAuthentication<'a> {
    /// Through the forwarded, filtered agent, which checks the host's key
    /// against `host_key_algorithms`' exact keys itself.
    Broker { host_key_algorithms: &'a str },
    /// With the entry key; the coordinator adds its own host-key checking.
    Receiver,
}

/// The SSH command for an enrolled receiver, at `port` when one is given:
/// this machine's own SSH configuration, under the entry-key hardening.
/// `prepare_receiver_ssh_with` fills the key in and adds what the
/// configuration needs on top.
pub(crate) fn receiver_rsh(port: Option<u16>) -> String {
    constrained_destination_rsh(port, DestinationAuthentication::Receiver)
}

/// The SSH command a coordinator uses to reach the destination. With the
/// broker it authenticates through the forwarded, filtered agent, with no
/// SSH configuration at all. With an enrollment it uses this machine's own
/// SSH configuration, which decides how the destination's host key is
/// checked, and overrides on the command line, where the first value wins,
/// everything the entry key's session must not do: the entry key, whose
/// file replaces the `IdentityFile=none` placeholder on the coordinator, is
/// the first identity, with no agent, PKCS#11 provider, forwarding, proxy,
/// local command or prompt.
///
/// Every connection through the broker logs in through it, so that command
/// shares no connection. The entry key's command leaves connection sharing
/// to the copy, as for an ordinary login: the copy shares one connection of
/// its own, in a private directory, for this run only, and every connection
/// sets the sharing options on its command line, ahead of the configuration
/// (`transfer::endpoint`, `conn::RemoteSpec::ssh_command`). The entry key's
/// `restrict` and forced command apply to every session on the connection.
fn constrained_destination_rsh(
    port: Option<u16>,
    authentication: DestinationAuthentication<'_>,
) -> String {
    let (publickey, agent, only) = match authentication {
        DestinationAuthentication::Broker { .. } => ("host-bound", "SSH_AUTH_SOCK", "no"),
        DestinationAuthentication::Receiver => ("yes", "none", "yes"),
    };
    let mut command = vec!["ssh".to_owned()];
    if let DestinationAuthentication::Broker { .. } = authentication {
        command.extend(["-F".to_owned(), "/dev/null".to_owned()]);
        for option in ["ControlMaster=no", "ControlPath=none"] {
            command.extend(["-o".to_owned(), option.to_owned()]);
        }
    }
    command.extend(["-a", "-x", "-k", "-T"].map(str::to_owned));
    for option in [
        format!("IdentityAgent={agent}"),
        format!("IdentitiesOnly={only}"),
        // No `CertificateFile`: ssh reads `none` as a file of that name, and
        // no value removes the configuration's. The broker's command reads
        // no configuration, and the entry key's allows only the entry key's
        // own algorithm, so no configured certificate is offered.
        ENTRY_KEY_PLACEHOLDER.to_owned(),
        "PKCS11Provider=none".to_owned(),
        format!("PubkeyAuthentication={publickey}"),
        "PreferredAuthentications=publickey".to_owned(),
        "HostbasedAuthentication=no".to_owned(),
        "KbdInteractiveAuthentication=no".to_owned(),
        "PasswordAuthentication=no".to_owned(),
        "BatchMode=yes".to_owned(),
        "ClearAllForwardings=yes".to_owned(),
        "ForwardAgent=no".to_owned(),
        "ForwardX11=no".to_owned(),
        "PermitLocalCommand=no".to_owned(),
        "ProxyJump=none".to_owned(),
        "ProxyCommand=none".to_owned(),
        "LogLevel=ERROR".to_owned(),
        // Like the other server-to-server SSH paths, fail a stalled connect
        // or handshake in bounded time instead of waiting for the TCP
        // timeout, and notice a destination that stops answering.
        "ConnectTimeout=10".to_owned(),
        "ServerAliveInterval=15".to_owned(),
        "ServerAliveCountMax=3".to_owned(),
    ] {
        command.extend(["-o".to_owned(), option]);
    }
    if let Some(port) = port {
        command.extend(["-p".to_owned(), port.to_string()]);
    }
    if let DestinationAuthentication::Broker {
        host_key_algorithms,
    } = authentication
    {
        // The broker binds the agent's signatures to the host's exact keys,
        // which is the check; OpenSSH's own is off.
        for option in [
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "GlobalKnownHostsFile=/dev/null",
            "UpdateHostKeys=no",
            &format!("HostKeyAlgorithms={host_key_algorithms}"),
        ] {
            command.extend(["-o".to_owned(), option.to_owned()]);
        }
    }
    shell_words::join(command)
}

/// What this machine's own SSH configuration makes of an enrolled
/// receiver's connection, from `ssh -G` run with the connection's own
/// command: the name the destination's host key is looked up under, and
/// what syq adds to the command for it. The configuration itself checks the
/// host key, as `ssh` would: its known_hosts files, host certificate
/// authorities, KnownHostsCommand and StrictHostKeyChecking. Syq adds the
/// approving machine's knowledge where it can, as `approving_keys` says,
/// accepts a host nobody knows the first time where the configuration would
/// ask, which nobody can answer, and overrides the session options a
/// configuration can set that the entry key's session must not use.
pub(crate) struct ReceiverConnection {
    /// The host the configuration resolves the destination to.
    hostname: String,
    /// The name the destination is listed under in known_hosts files.
    lookup: String,
    /// `Option=value` settings syq adds.
    additions: Vec<String>,
    /// The configured GlobalKnownHostsFile value, as `ssh -G` prints it.
    global: String,
    /// Whether the configuration sets a KnownHostsCommand of its own.
    known_hosts_command: bool,
    /// Whether SSH reaches the destination through a ProxyJump or
    /// ProxyCommand.
    proxied: bool,
    /// Whether this ssh has KnownHostsCommand: OpenSSH 8.5, which also
    /// renamed PubkeyAcceptedKeyTypes.
    supports_known_hosts_command: bool,
    /// This ssh's name for the option listing the public key algorithms it
    /// may log in with.
    accepted_algorithms: &'static str,
}

/// How the approving machine's known_hosts entries join this machine's.
#[derive(Debug, PartialEq, Eq)]
enum ApprovingKeys {
    /// Through a KnownHostsCommand that prints them: OpenSSH adds its output
    /// to the configured files, which stay exactly as configured.
    Command,
    /// As one more global file, when the configuration has a
    /// KnownHostsCommand of its own or this ssh has none, and the configured
    /// GlobalKnownHostsFile has no whitespace, so it can be given back.
    GlobalFile,
    /// Not at all: `ssh -G` prints a list of files and one quoted name with
    /// spaces the same way, so a value with whitespace cannot be given back.
    Omitted,
}

impl ReceiverConnection {
    /// Inspect the connection `command` makes to `host`.
    fn inspect(
        command: &[String],
        user: Option<&str>,
        port: Option<u16>,
        host: &str,
    ) -> Result<Self> {
        let (program, options) = command
            .split_first()
            .context("receiver SSH command is empty")?;
        let config = crate::ssh_config::SshConfig::query(
            program,
            options,
            user,
            port,
            host,
            crate::ssh_config::Group::Own,
            std::time::Instant::now() + std::time::Duration::from_secs(30),
            &|| false,
        )?;
        Self::parse(config.text())
    }

    /// How the approving machine's entries can join this machine's.
    fn approving_keys(&self) -> ApprovingKeys {
        if self.supports_known_hosts_command && !self.known_hosts_command {
            ApprovingKeys::Command
        } else if !self.global.contains(char::is_whitespace) {
            ApprovingKeys::GlobalFile
        } else {
            ApprovingKeys::Omitted
        }
    }

    /// How ssh's messages name the file of the approving machine's entries:
    /// a KnownHostsCommand's output by its own label.
    fn approving_label(&self) -> &'static str {
        match self.approving_keys() {
            ApprovingKeys::Command => "KnownHostsCommand-",
            _ => APPROVING_KNOWN_HOSTS,
        }
    }

    /// Why the approving machine's entries cannot join this machine's.
    fn omission_cause(&self) -> String {
        let cause = if self.known_hosts_command {
            "this machine's configuration has a KnownHostsCommand of its own"
        } else {
            "this machine's ssh is older than OpenSSH 8.5"
        };
        format!(
            "{cause}, and its GlobalKnownHostsFile {:?} has more than one word",
            self.global
        )
    }

    pub(crate) fn parse(output: &str) -> Result<Self> {
        let value = |name: &str| crate::ssh_config::value(output, name).map(str::trim);
        let hostname = value("hostname").context("`ssh -G` reported no hostname")?;
        let port: u16 = value("port")
            .context("`ssh -G` reported no port")?
            .parse()
            .context("`ssh -G` reported an invalid port")?;
        let lookup = match value("hostkeyalias").filter(|alias| *alias != "none") {
            Some(alias) => alias.to_owned(),
            None if port == 22 => hostname.to_owned(),
            None => format!("[{hostname}]:{port}"),
        };
        anyhow::ensure!(
            !lookup.is_empty() && !lookup.contains(char::is_whitespace),
            "the destination's known_hosts name {lookup:?} is not one word"
        );
        let mut additions = Vec::new();
        // `ask`, the default, needs someone to answer. Nobody watches this
        // connection, so a host nobody knows is accepted the first time and
        // recorded, as `accept-new` does. Other settings stand as configured.
        if value("stricthostkeychecking") == Some("ask") {
            additions.push("StrictHostKeyChecking=accept-new".to_owned());
        }
        // Session options a configuration can set that the entry key's
        // session must not use. Only the ones the configuration changes are
        // overridden, so an older ssh never sees an option it lacks.
        for (name, allowed, option) in [
            ("remotecommand", &["none"][..], "RemoteCommand=none"),
            ("sessiontype", &["default"], "SessionType=default"),
            ("stdinnull", &["no", "false"], "StdinNull=no"),
            (
                "forkafterauthentication",
                &["no", "false"],
                "ForkAfterAuthentication=no",
            ),
            (
                "securitykeyprovider",
                &["internal"],
                "SecurityKeyProvider=internal",
            ),
            ("tunnel", &["no", "false"], "Tunnel=no"),
            ("proxyusefdpass", &["no", "false"], "ProxyUseFdpass=no"),
        ] {
            if value(name).is_some_and(|value| !allowed.contains(&value)) {
                additions.push(option.to_owned());
            }
        }
        // OpenSSH 8.5 renamed the option and added KnownHostsCommand; `ssh
        // -G` prints the option whatever its value.
        let modern = value("pubkeyacceptedalgorithms").is_some();
        Ok(Self {
            hostname: hostname.to_owned(),
            lookup,
            additions,
            global: value("globalknownhostsfile").unwrap_or("none").to_owned(),
            known_hosts_command: value("knownhostscommand").is_some_and(|value| value != "none"),
            proxied: ["proxyjump", "proxycommand"]
                .into_iter()
                .any(|name| value(name).is_some_and(|value| value != "none")),
            supports_known_hosts_command: modern,
            accepted_algorithms: if modern {
                "PubkeyAcceptedAlgorithms"
            } else {
                "PubkeyAcceptedKeyTypes"
            },
        })
    }

    /// The `-o` arguments syq adds, with `approving`, the file of the
    /// approving machine's known_hosts lines, joined as `approving_keys`
    /// says. OpenSSH records a newly accepted key only in the first user
    /// file either way.
    fn arguments(&self, approving: Option<&std::path::Path>) -> Vec<String> {
        let joined = approving.and_then(|approving| match self.approving_keys() {
            ApprovingKeys::Command => Some(format!(
                "KnownHostsCommand=/usr/bin/env cat {}",
                approving.display()
            )),
            ApprovingKeys::GlobalFile => Some(match self.global.as_str() {
                "none" => format!("GlobalKnownHostsFile={}", approving.display()),
                files => format!("GlobalKnownHostsFile={files} {}", approving.display()),
            }),
            ApprovingKeys::Omitted => None,
        });
        self.additions
            .iter()
            .cloned()
            .chain(joined)
            .flat_map(|option| ["-o".to_owned(), option])
            .collect()
    }
}

pub(crate) const RECEIVER_KNOWN_HOSTS: &str = "SYQ_INTERNAL_NATIVE_RECEIVER_KNOWN_HOSTS";
/// Set when a remote coordinator's input holds this many bytes of the
/// enrollment's entry key, after any named sources. The key never appears
/// in arguments or the environment.
pub(crate) const ENTRY_KEY_STDIN: &str = "SYQ_INTERNAL_NATIVE_ENTRY_KEY";
/// Set with the entry key: this many bytes of the copy's signed directive
/// follow it on the coordinator's input.
pub(crate) const DIRECTIVE_STDIN: &str = "SYQ_INTERNAL_NATIVE_DIRECTIVE";
/// The identity of the coordinator's SSH command to the receiver until the
/// coordinator puts its copy of the entry key there. An SSH command that
/// keeps it has no identity, and fails.
const ENTRY_KEY_PLACEHOLDER: &str = "IdentityFile=none";
/// Set when a coordinator's `--max-delete` is the approving machine's limit.
pub(crate) const MAX_DELETE_FROM_APPROVER: &str = "SYQ_INTERNAL_NATIVE_MAX_DELETE_FROM_APPROVER";
/// The longest entry key a coordinator reads: a 16,384-bit RSA key.
pub(crate) const MAX_ENTRY_KEY_BYTES: usize = 16 * 1024;

/// The coordinator's environment for its receiver, and the directive that
/// follows the entry key on its input.
pub(crate) type ReceiverInputs = (Vec<(&'static str, String)>, Option<Vec<u8>>);

/// What the coordinator learns of the receiver from its environment, and
/// the directive it reads from its input after the entry key. An enrolled
/// receiver's entry key and directive never appear in the coordinator's
/// command line or environment, only their lengths do.
pub(crate) fn receiver_inputs(
    restricted_grant: Option<&str>,
    entry_key: Option<&[u8]>,
) -> Result<ReceiverInputs> {
    Ok(match (restricted_grant, entry_key) {
        (Some(directive), Some(key)) => {
            let directive = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(directive)
                .context("decode the copy's directive")?;
            (
                vec![
                    (ENTRY_KEY_STDIN, key.len().to_string()),
                    (DIRECTIVE_STDIN, directive.len().to_string()),
                ],
                Some(directive),
            )
        }
        (Some(_), None) => bail!("a restricted receiver's directive needs its entry key"),
        (None, _) => (Vec::new(), None),
    })
}

/// Materialize the laptop's trusted destination keys and the entry key on
/// the coordinator, in a private temporary directory that lives through all
/// workers; ordinary OpenSSH verifies every connection with them.
pub(crate) fn prepare_receiver_ssh(
    args: &mut Args,
) -> Result<Option<crate::private_broker::SignalCleanedDir>> {
    let entry_key = args
        .receiver
        .entry_key_stdin
        .take()
        .filter(|_| args.route.delegated)
        .map(|length| read_input("entry key", length, MAX_ENTRY_KEY_BYTES))
        .transpose()?;
    if let Some(key) = &entry_key {
        crate::restricted::parse_entry_key(key)?;
    }
    if entry_key.is_some()
        || args.route.delegated && args.route.path.is_none() && !args.route.file_paths.is_empty()
    {
        // A routed receiver already has its own authenticated login. It
        // needs exactly the same directive, without the SSH private key.
        let length = args
            .receiver
            .directive_stdin
            .take()
            .context("an entry key comes with the copy's directive")?;
        let directive = read_input("directive", length, crate::directive::MAX_SIGNED_BYTES)?;
        args.receiver.restricted_grant =
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(directive.as_slice()));
    }
    let Some(known_hosts) = args.receiver.known_hosts.take() else {
        anyhow::ensure!(
            entry_key.is_none(),
            "an entry key needs the receiver's host keys"
        );
        return Ok(None);
    };
    let entry_key =
        entry_key.context("a restricted receiver's SSH connections need its entry key")?;
    prepare_receiver_ssh_with(args, &known_hosts, &entry_key).map(Some)
}

/// Read `length` bytes of what the requesting syq sends first on this
/// coordinator's input, before any manifest: any named sources, then the
/// entry key, then the directive.
fn read_input(label: &str, length: usize, maximum: usize) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::os::fd::AsFd;
    anyhow::ensure!((1..=maximum).contains(&length), "invalid {label} length");
    // Read exactly these bytes from the descriptor, without buffering any of
    // the input that follows them.
    let mut input = std::fs::File::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .context("take the requesting syq's input")?,
    );
    let mut bytes = zeroize::Zeroizing::new(vec![0; length]);
    input.read_exact(&mut bytes).map_err(|error| {
        anyhow::anyhow!(
            "the requesting syq ended before sending the {label} ({error}); the SSH connection must pass this coordinator its input, which `ssh -n` and `StdinNull yes` close"
        )
    })?;
    Ok(bytes)
}

/// The file of what the approving machine knows about the destination's
/// key; its name says where an offending key OpenSSH reports came from.
const APPROVING_KNOWN_HOSTS: &str = "known-to-the-machine-that-approved-this-copy";

pub(crate) fn prepare_receiver_ssh_with(
    args: &mut Args,
    known_hosts: &str,
    entry_key: &[u8],
) -> Result<crate::private_broker::SignalCleanedDir> {
    anyhow::ensure!(
        args.receiver.restricted_grant.is_some()
            && !crate::destination::is_named(&args.receiver.restricted_grant),
        "receiver host keys require an enrolled copy grant"
    );
    // This machine checks the receiver's host key as its own `ssh` would:
    // with its configuration for the destination, as this connection names
    // it and logs in.
    let destination = args
        .native
        .locations
        .last()
        .context("copy destination missing")?;
    let host = destination
        .host
        .clone()
        .context("the receiver's host is missing")?;
    let ssh = ReceiverSsh::prepare(
        &parse_rsh(&args.rsh)?,
        (destination.user.as_deref(), destination.port, &host),
        known_hosts,
        entry_key,
        args.quiet,
    )?;
    args.receiver.host = Some(ssh.receiver_host);
    args.rsh = Some(shell_words::join(ssh.remote_shell));
    Ok(ssh.directory)
}

/// `remote_shell`, a receiver's command, for one login of its own that
/// shares no connection, whatever this machine's configuration says: an
/// entry-key login must never join a master the configuration names, which
/// would run the session as that master's own login, nor become one that
/// outlives the copy and that later logins to the account would join.
fn separate_login(remote_shell: &[String]) -> Vec<String> {
    let mut login = remote_shell.to_vec();
    for option in ["ControlMaster=no", "ControlPath=none"] {
        login.extend(["-o".to_owned(), option.to_owned()]);
    }
    login
}

/// The SSH command for an enrolled receiver's connections, with the entry
/// key and what the approving machine knows about the receiver's host key in
/// a private directory that lives as long as the connections.
pub(crate) struct ReceiverSsh {
    /// The remote shell for a copy's connections to the receiver. It sets
    /// no connection sharing: each connection sets its own on its command
    /// line, ahead of this machine's configuration
    /// (`conn::RemoteSpec::ssh_command`). Anything else that logs in with
    /// it runs [`ReceiverSsh::separate_login`].
    pub(crate) remote_shell: Vec<String>,
    /// The host as the command names it, and how this machine reaches it.
    pub(crate) receiver_host: (String, crate::conn::ReceiverHost),
    pub(crate) directory: crate::private_broker::SignalCleanedDir,
}

impl ReceiverSsh {
    /// The command for a login to the receiver that is not one of a copy's
    /// connections: see [`separate_login`].
    pub(crate) fn separate_login(&self) -> Vec<String> {
        separate_login(&self.remote_shell)
    }

    /// Fill `command`, a [`receiver_rsh`], in for the receiver at
    /// `user@host:port`, with `known_hosts`, what the approving machine's
    /// known_hosts files list for it, and the enrollment's `entry_key`.
    pub(crate) fn prepare(
        command: &[String],
        (user, port, host): (Option<&str>, Option<u16>, &str),
        known_hosts: &str,
        entry_key: &[u8],
        quiet: bool,
    ) -> Result<Self> {
        anyhow::ensure!(
            known_hosts.len() <= crate::directive::MAX_KNOWN_HOSTS_BYTES,
            "invalid receiver known-hosts length"
        );
        let mut command = command.to_vec();
        let host = host.to_owned();
        for required in ["IdentityAgent=none", "IdentitiesOnly=yes"] {
            anyhow::ensure!(
                command.iter().any(|argument| argument == required),
                "receiver SSH command is missing {required}"
            );
        }
        // SSH takes the first value of each option: the configuration and what
        // syq adds for it decide host-key checking, and nothing before them.
        for checking in [
            "StrictHostKeyChecking=",
            "UserKnownHostsFile=",
            "GlobalKnownHostsFile=",
            "HostKeyAlias=",
            "KnownHostsCommand=",
            "HostKeyAlgorithms=",
            "PubkeyAcceptedAlgorithms=",
            "PubkeyAcceptedKeyTypes=",
        ] {
            anyhow::ensure!(
                !command
                    .iter()
                    .any(|argument| argument.starts_with(checking)),
                "receiver SSH command already sets {checking}"
            );
        }
        let connection = ReceiverConnection::inspect(&command, user, port, &host)?;

        // Only the entry key's own algorithms may log in: a certificate or
        // another key type the configuration names is never offered, and
        // another key of the same type only after the entry key, if the
        // destination refuses it.
        let algorithms = match crate::restricted::parse_entry_key(entry_key)?.algorithm() {
            // An ssh older than 8.5 (from 7.6) matches an RSA key by its key
            // type.
            ssh_key::Algorithm::Rsa { .. } if !connection.supports_known_hosts_command => {
                "rsa-sha2-512,rsa-sha2-256,ssh-rsa".to_owned()
            }
            ssh_key::Algorithm::Rsa { .. } => "rsa-sha2-512,rsa-sha2-256".to_owned(),
            algorithm => algorithm.as_str().to_owned(),
        };
        // What the approving machine knows, which it lists under its own name
        // for the destination, under the name this machine's own known_hosts
        // files use.
        let lookup = &connection.lookup;
        let mut approving = String::new();
        let mut approving_entries = 0;
        let mut approving_revokes = false;
        let mut approving_name = None;
        for line in known_hosts.lines() {
            let (marker, rest) = match line.split_once(' ') {
                Some((marker @ ("@cert-authority" | "@revoked"), rest)) => (Some(marker), rest),
                _ => (None, line),
            };
            let (name, key) = rest
                .split_once(' ')
                .context("invalid receiver known-hosts line")?;
            approving_name.get_or_insert(name);
            let key = ssh_key::PublicKey::from_openssh(key).context("invalid receiver host key")?;
            if let Some(marker) = marker {
                approving_revokes |= marker == "@revoked";
                approving.push_str(marker);
                approving.push(' ');
            }
            approving.push_str(&format!("{lookup} {}\n", key.to_openssh()?));
            approving_entries += 1;
        }
        // The approving machine's knowledge, when it has any, joins this
        // machine's without changing what this machine's configuration names.
        let union = approving_entries > 0 && connection.approving_keys() != ApprovingKeys::Omitted;
        // Leaving out a key the approving machine revokes could let this machine
        // trust it, so that is refused rather than noted.
        anyhow::ensure!(
        union || !approving_revokes,
        "the machine that approved this copy revokes a host key for the destination, and this machine cannot check the destination's key against it: {}",
        connection.omission_cause()
    );
        if approving_entries > 0 && !union && !quiet {
            crate::output::diagnostic!(
            "syq: checking the destination's host key without what the approving machine knows about it: {}",
            connection.omission_cause()
        );
        }
        // An interrupted copy (SIGINT, SIGTERM or SIGHUP) removes the entry
        // key too; only a copy killed before it can clean up, as by SIGKILL
        // or a signal syq does not catch, leaves it.
        let directory = crate::private_broker::SignalCleanedDir::new("syq-receiver-hosts-")?;
        let path = directory.path().join(APPROVING_KNOWN_HOSTS);
        if union {
            std::fs::write(&path, approving)?;
            crate::agent_broker::validate_openssh_option_path(&path, "receiver known-hosts file")?;
        }
        let key = directory.path().join("entry-key");
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&key)
                .context("write the entry key for the receiver's SSH connections")?;
            file.write_all(entry_key)?;
        }
        crate::agent_broker::validate_openssh_option_path(&key, "entry key file")?;
        command.extend(connection.arguments(union.then_some(path.as_path())));
        command.extend([
            "-o".to_owned(),
            format!("{}={algorithms}", connection.accepted_algorithms),
        ]);
        // A refused key names the approving machine's own name for the host,
        // when that can be shown as it is.
        let approving = union.then(|| {
            let name = approving_name
                .filter(|name| name.bytes().all(|byte| byte.is_ascii_graphic()))
                .unwrap_or(&host);
            (connection.approving_label(), name.to_owned())
        });
        let identity = command
            .iter_mut()
            .find(|argument| *argument == ENTRY_KEY_PLACEHOLDER)
            .context("receiver SSH command is missing its entry key placeholder")?;
        *identity = format!("IdentityFile={}", key.display());
        Ok(Self {
            remote_shell: command,
            receiver_host: (
                host,
                crate::conn::ReceiverHost {
                    hostname: connection.hostname,
                    approving,
                    proxied: connection.proxied,
                },
            ),
            directory,
        })
    }
}

// This bounds unauthenticated clients on the invoking machine independently of
// data-worker tuning. SSH authentication channels need not stay open for the
// lifetime of a data worker.
const DEFAULT_BROKER_CONNECTIONS: usize = 129;

fn broker_connection_limit(worker_limit: Option<usize>) -> Result<usize> {
    match worker_limit {
        Some(workers) => workers
            .checked_add(1)
            .context("SSH connection count is too large for the constrained agent broker"),
        None => Ok(DEFAULT_BROKER_CONNECTIONS),
    }
}

fn append_delegated_helper_selection(
    command: &mut Vec<String>,
    syq_path: Option<&str>,
    no_bootstrap: bool,
    restricted_receiver: bool,
) {
    if restricted_receiver {
        return;
    }
    if no_bootstrap {
        command.push("--no-bootstrap".into());
    }
    if let Some(path) = syq_path {
        command.push(format!("--syq-path={path}"));
    }
}

/// Encode a delegated path operand: standard unpadded base64 of the raw
/// bytes, decoded by the remote coordinator's --delegated-operands-b64
/// handling, so any filename survives the remote shell.
fn delegated_operand(path: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(path)
}

/// The two words that name `source` on the coordinator's command line.
fn source_words(source: &Location) -> [String; 2] {
    [
        match source.selection {
            SourceSelection::Contents => "--srcs-in",
            SourceSelection::File => "--src-non-dir",
            SourceSelection::Directory => "--src-dir",
            SourceSelection::Named | SourceSelection::NamedNoFollow | SourceSelection::Rsync => {
                "--src"
            }
        }
        .into(),
        delegated_operand(&source.path),
    ]
}

/// The longest coordinator command a server can run. Its SSH server hands
/// the command to the login shell as one argument, and Linux holds at most
/// 128 KiB in one argument, with its terminating NUL.
const MAX_COORDINATOR_COMMAND: usize = 128 * 1024 - 1;

/// Where a coordinator's named sources are, for its command line's limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommandSources {
    /// On the command line: this many, kept there by this option, if one.
    Listed(usize, Option<&'static str>),
    /// On the coordinator's input.
    OnInput,
}

/// Refuse a coordinator command of `length` bytes that a server cannot run,
/// before anything starts there, rather than let it fail with "Argument list
/// too long".
fn ensure_coordinator_command_fits(length: usize, sources: CommandSources) -> Result<()> {
    if length <= MAX_COORDINATOR_COMMAND {
        return Ok(());
    }
    let size = length.div_ceil(1024);
    match sources {
        CommandSources::Listed(count, kept_by) => {
            let instead = kept_by.map_or(String::new(), |option| {
                format!(" (without {option}, syq sends them over its connection instead)")
            });
            bail!(
                "this copy between two servers names {count} sources, which make its coordinator's command line {size} KiB, more than the 128 KiB a server accepts{instead}; {}",
                crate::fsops::FEWER_SOURCES
            )
        }
        CommandSources::OnInput => bail!(
            "this copy between two servers makes its coordinator's command line {size} KiB even without its sources, more than the 128 KiB a server accepts"
        ),
    }
}

/// The option that keeps a copy's named sources on its coordinator's
/// command line: a detached coordinator's input is closed, and only this
/// build reads them from its input, which a coordinator chosen by
/// `--syq-path` or `--no-bootstrap` may not be.
fn sources_kept_on_command_line(args: &Args) -> Option<&'static str> {
    if args.route.detach {
        Some("--detach")
    } else if args.syq_path.is_some() {
        Some("--syq-path")
    } else if args.no_bootstrap {
        Some("--no-bootstrap")
    } else {
        None
    }
}

/// The word that stands for a coordinator's named sources on its command
/// line when they are too many for it, followed by `=` and their length on
/// its input, which they start. A build that predates it refuses the word as
/// an unknown option before reading any input.
pub(crate) const SOURCES_ON_INPUT: &str = "--delegated-sources-on-input";
/// The longest list of named sources a coordinator reads from its input.
const MAX_SOURCES_INPUT: usize = 16 * 1024 * 1024;

/// The named sources of a copy between two servers as its coordinator reads
/// them from its input: each of their command-line words, ended by a NUL.
fn input_sources(srcs: &[Location]) -> Result<Vec<u8>> {
    let mut input = Vec::new();
    for word in srcs.iter().flat_map(source_words) {
        input.extend_from_slice(word.as_bytes());
        input.push(0);
    }
    if input.len() > MAX_SOURCES_INPUT {
        bail!(
            "this copy between two servers names {} sources, which take {} KiB, more than the {} KiB its coordinator reads; {}",
            srcs.len(),
            input.len().div_ceil(1024),
            MAX_SOURCES_INPUT / 1024,
            crate::fsops::FEWER_SOURCES
        );
    }
    Ok(input)
}

/// The command-line words that `input`, from [`input_sources`], holds. Only
/// source options and their encoded paths are accepted, so the input adds
/// sources and nothing else.
fn parse_input_sources(input: &[u8]) -> Result<Vec<OsString>> {
    let words: Vec<&[u8]> = input
        .strip_suffix(b"\0")
        .context("the named sources on the coordinator's input are incomplete")?
        .split(|byte| *byte == 0)
        .collect();
    anyhow::ensure!(
        words.len().is_multiple_of(2)
            && words.len() / 2 <= crate::descriptor_broker::MAX_SOURCE_ROOTS,
        "the coordinator's input holds an invalid list of named sources"
    );
    for pair in words.chunks(2) {
        anyhow::ensure!(
            matches!(
                pair[0],
                b"--src" | b"--srcs-in" | b"--src-non-dir" | b"--src-dir"
            ) && !pair[1].is_empty()
                && pair[1]
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')),
            "the coordinator's input holds an invalid list of named sources"
        );
    }
    Ok(words
        .into_iter()
        .map(|word| OsString::from_vec(word.to_vec()))
        .collect())
}

/// Put a delegated coordinator's named sources, which another syq sent on
/// its input because its command line could not hold them, in place of the
/// word that stands for them in `argv`, before anything parses it or reads
/// its input.
pub(crate) fn take_sources_from_input(argv: &mut Vec<OsString>) -> Result<()> {
    let delegated = argv.get(1).is_some_and(|arg| arg == "cp")
        && argv
            .get(2)
            .is_some_and(|arg| arg == "--delegated-operands-b64");
    if !delegated {
        return Ok(());
    }
    let prefix = format!("{SOURCES_ON_INPUT}=");
    let mut marked = argv.iter().enumerate().filter_map(|(position, word)| {
        word.as_bytes()
            .strip_prefix(prefix.as_bytes())
            .map(|length| (position, length))
    });
    let Some((position, length)) = marked.next() else {
        return Ok(());
    };
    anyhow::ensure!(
        marked.next().is_none(),
        "the coordinator's command names its sources' input more than once"
    );
    let length = std::str::from_utf8(length)
        .ok()
        .and_then(|length| length.parse().ok())
        .context("invalid length of the named sources on the coordinator's input")?;
    let input = read_input("named sources", length, MAX_SOURCES_INPUT)?;
    let words = parse_input_sources(&input)?;
    argv.splice(position..=position, words);
    Ok(())
}

pub(crate) fn endpoint_arg(
    location: &Location,
    login_user: Option<&str>,
    connection_host: Option<&str>,
) -> String {
    let host =
        connection_host.unwrap_or_else(|| location.host.as_deref().expect("remote endpoint"));
    crate::cli::endpoint_label(login_user.or(location.user.as_deref()), host, location.port)
}

fn endpoint_display(location: &Location) -> String {
    endpoint_arg(location, None, None)
}

fn native_placement_arg(args: &Args) -> Result<&'static str> {
    Ok(
        match (args.native.placement, args.native.target_existence) {
            (Placement::Into, Existence::Any) => "--into",
            (Placement::Into, Existence::New) => "--into-new",
            (Placement::Into, Existence::Existing) => "--into-existing",
            (Placement::As, Existence::Any) => "--as",
            (Placement::As, Existence::New) => "--as-new",
            (Placement::As, Existence::Existing) => "--as-existing",
            (Placement::Rsync, _) => bail!("native transfer is missing explicit placement"),
        },
    )
}

/// The command that starts `remote_command` in the background on a server,
/// detached from the SSH session, with its output in a log under
/// `~/.syq/NAME-…`. It prints the log's path once the coordinator says it is
/// ready, or the log and the coordinator's status if it exits first. With
/// `input`, the coordinator reads the session's input, which it takes before
/// it is ready; otherwise its input is empty.
fn detached_launcher_command(
    remote_command: &str,
    name: &str,
    input: bool,
    (readiness_attempts, termination_attempts): (u32, u32),
) -> String {
    // A background command's input is empty unless redirected explicitly,
    // so the session's input goes to it through descriptor 3.
    let (keep, stdin) = if input {
        ("exec 3<&0; ", "<&3 3<&-")
    } else {
        ("", "< /dev/null")
    };
    format!(
        "{keep}mkdir -p \"$HOME/.syq\" && [ -x /bin/kill ] || {{ echo 'syq: detached launch requires /bin/kill for process-group cleanup' >&2; exit 1; }}; if command -v setsid >/dev/null 2>&1; then new_session() {{ exec setsid \"$@\"; }}; elif command -v perl >/dev/null 2>&1; then new_session() {{ exec perl -MPOSIX -e 'POSIX::setsid() or die \"setsid: $!\\n\"; exec {{ $ARGV[0] }} @ARGV or die \"exec: $!\\n\"' -- \"$@\"; }}; else echo 'syq: detached launch requires setsid or perl to start a new session' >&2; exit 1; fi; log=\"$HOME/.syq/{name}-$(date +%Y%m%d-%H%M%S)-$$.log\" && ready=\"$log.ready\" && rm -f -- \"$ready\" && {{ terminate_group() {{ /bin/kill -TERM -- \"-$pid\" 2>/dev/null || :; j=0; while /bin/kill -0 -- \"-$pid\" 2>/dev/null && [ \"$j\" -lt {termination_attempts} ]; do j=$((j + 1)); sleep 1; done; if /bin/kill -0 -- \"-$pid\" 2>/dev/null; then /bin/kill -KILL -- \"-$pid\" 2>/dev/null || :; fi; wait \"$pid\" 2>/dev/null || :; j=0; while /bin/kill -0 -- \"-$pid\" 2>/dev/null && [ \"$j\" -lt {termination_attempts} ]; do j=$((j + 1)); sleep 1; done; ! /bin/kill -0 -- \"-$pid\" 2>/dev/null; }}; SYQ_INTERNAL_DETACH_READY=\"$ready\" new_session nohup sh -c {} > \"$log\" 2>&1 {stdin} & pid=$!; i=0; while [ \"$i\" -lt {readiness_attempts} ]; do if [ -f \"$ready\" ]; then rm -f -- \"$ready\"; echo \"$log\"; exit 0; fi; if ! kill -0 \"$pid\" 2>/dev/null; then wait \"$pid\"; status=$?; cat -- \"$log\" >&2; exit \"$status\"; fi; i=$((i + 1)); sleep 1; done; if ! terminate_group; then rm -f -- \"$ready\"; cat -- \"$log\" >&2; echo 'syq: could not terminate timed-out detached coordinator process group' >&2; exit 1; fi; rm -f -- \"$ready\"; cat -- \"$log\" >&2; echo 'syq: detached coordinator did not become ready within {readiness_attempts} seconds' >&2; exit 1; }}",
        shell_words::quote(remote_command)
    )
}

/// What a coordinator's command depends on besides the copy's own options.
#[derive(Clone)]
pub(crate) struct CoordinatorCommand<'a> {
    /// The coordinator writes its results for the syq that started it to
    /// relay.
    pub relay_results: bool,
    /// The destination is an enrolled receiver, which reports its own
    /// results.
    pub destination_results: bool,
    /// The coordinator's `--rsh` for its connections to the other endpoint.
    pub remote_shell: Option<String>,
    pub peer_login_user: Option<&'a str>,
    pub peer_connection_host: Option<&'a str>,
    /// The destination as a restricted receiver's rules name it.
    pub destination_path: Option<&'a [u8]>,
    /// The mapping arrives on the coordinator's input.
    pub mapping: bool,
    /// The named sources start the coordinator's input, in this many bytes
    /// of [`input_sources`], rather than being on its command line.
    pub sources_on_input: Option<usize>,
    /// The other endpoint is this bucket rather than a second server: the
    /// coordinator runs an ordinary copy between its files and the bucket.
    pub storage: Option<&'a crate::s3::Options>,
}

/// The arguments of the delegated `syq cp` that coordinates a copy between
/// two servers, after the program name: the copy's own options, rebuilt.
/// Placement stays explicit rather than being translated into
/// trailing-slash heuristics.
pub(crate) fn coordinator_arguments(
    args: &Args,
    (srcs, dst, peer): (&[Location], &Location, &Location),
    (coordinator_at_dst, same_host): (bool, bool),
    command: CoordinatorCommand<'_>,
) -> Result<Vec<String>> {
    let mut remote: Vec<String> = vec![match args.native.interface {
        Interface::Rsync => bail!("syq rsync does not support remote-to-remote transfers"),
        Interface::NativeCp => "cp",
        Interface::NativeRm => bail!("native rm cannot be a remote-to-remote transfer"),
        Interface::NativeMap => bail!("syq map runs locally and is never remoted"),
        Interface::NativeFind => bail!("syq find runs locally and is never remoted"),
    }
    .into()];
    remote.push("--delegated-operands-b64".into());
    if command.relay_results {
        // The coordinator writes its results for this machine to relay.
        remote.push("--relay-results".into());
        if command.destination_results && !args.dry_run {
            // This machine renders the summary from the final result it
            // composes; the coordinator's own summary could disagree.
            remote.push("--suppress-summary".into());
        }
    }
    let mut short = String::new();
    for (flag, on) in [('n', args.dry_run), ('q', args.quiet)] {
        if on {
            short.push(flag);
        }
    }
    for _ in 0..args.verbose {
        short.push('v');
    }
    if !short.is_empty() {
        remote.push(format!("-{short}"));
    }
    if !args.compress {
        remote.push("--no-compress".into());
    }
    if args.hash_or_copy && !args.checksum {
        remote.push("--hash-or-copy".into());
    }
    if args.checksum {
        remote.push(format!("--compare={}", args.hashing.algorithm));
    } else if args.copy_policy.compare == crate::cli::CopyCompare::Size {
        remote.push("--compare=size".into());
    }
    remote.push(format!(
        "--integrity-checking=transfer={}",
        if args.hashing.transfer_integrity {
            args.hashing
                .transfer_hash_type
                .unwrap_or_default()
                .to_string()
        } else {
            "off".into()
        }
    ));
    let mut limits = args.transfer.resource_limits.clone().unwrap_or_default();
    // The rsync-compatible --bwlimit also lowers to the native coordinator group.
    limits.bandwidth = args.bwlimit.clone();
    if limits != crate::advanced::ResourceLimits::default() {
        remote.push(format!("--resource-limits={limits}"));
    }

    if let Some(policy) = args.copy_policy.if_exists {
        remote.push(format!("--if-exists={}", policy.as_str()));
    }
    if args.existing {
        remote.push("--only-existing".into());
    }
    if let Some(expression) = &args.selection.where_expression {
        remote.push(format!("--where={expression}"));
    }
    if let Some(expression) = &args.selection.copy_if {
        remote.push(format!("--copy-if={expression}"));
    }
    if args.native.follow {
        remote.push("--follow".into());
    } else {
        if args.native.follow_src {
            remote.push("--follow-src".into());
        }
        if args.native.follow_dst {
            remote.push("--follow-dst".into());
        }
    }
    // A coordinator selected with --syq-path or --no-bootstrap can be an
    // older build. It must reject these words, not take the encoded bytes
    // for literal local paths when it runs on the destination.
    for directory in &args.copy_policy.snapshots.link_dest {
        remote.push(format!(
            "--delegated-link-dest={}",
            delegated_operand(directory.as_os_str().as_bytes())
        ));
    }
    if args.copy_policy.snapshots.dedupe {
        remote.push("--dedupe".into());
    }
    remote.push(format!("--widen-dirs={}", args.widen_dirs.as_str()));
    if args.copy_policy.prune_before {
        remote.push("--prune-before".into());
    } else if args.delete {
        remote.push("--prune".into());
    }
    if args.copy_policy.in_place_update {
        remote.push("--in-place=update".into());
    } else if args.inplace {
        remote.push("--in-place=new".into());
    }
    for line in &args.selection.ignore_lines {
        remote.push(format!("--ignore={line}"));
    }
    if args.copy_policy.copy_mtime_metadata {
        remote.push("--copy-metadata=mtime".into());
    }
    if args.acls {
        remote.push("--copy-metadata=acls".into());
    }
    if args.xattrs {
        remote.push("--copy-metadata=xattrs".into());
    }
    if args.sparse {
        remote.push("--sparse".into());
    }
    if args.open_noatime || args.atimes > 1 {
        remote.push("--open-noatime".into());
    }
    if args.crtimes {
        remote.push("--copy-metadata=crtimes".into());
    }
    if args.atimes > 0 {
        remote.push("--copy-metadata=atimes".into());
    }

    if args.hardlinks {
        remote.push("--copy-metadata=hardlinks".into());
    }
    if args.perms {
        remote.push("--copy-metadata=permissions".into());
    }
    if args.owner || args.group {
        remote.push("--copy-metadata=ownership".into());
    }
    if args.devices {
        remote.push("--copy-metadata=specials".into());
    }
    if let Some(tuning) = args.transfer.tuning_options {
        remote.push(format!("--performance-tuning={tuning}"));
    }
    if let Some(strategy) = args.transfer.strategy {
        remote.push(format!("--transfer-strategy={}", strategy.as_str()));
    }
    if args.stats {
        remote.push("--stats".into());
    }
    if args.copy_policy.moving {
        // A move's copy tells what sources it finds, and a download keeps its
        // last conditional GET. With the comparison alone, this would be an
        // ordinary copy there.
        remote.push("--compare-contents".into());
        if args.output.move_results {
            remote.push("--move-results".into());
        }
    }
    if let Some(n) = args.max_delete {
        remote.push(format!("--max-delete={n}"));
    }
    // Helper selection applies to ordinary remote syq processes. The local
    // launcher already used it for this coordinator; an enrolled destination
    // is selected by its forced authorized_keys command instead.
    if let Some(storage) = command.storage {
        // The coordinator starts no syq on another host, so it takes no
        // helper, SSH or TCP options. This machine's endpoint, region,
        // profile and headers stay here: its signer applies them, and the
        // headers reach the coordinator on the signing session.
        if let Some(source) = storage.for_source() {
            for (name, enabled) in args.storage.metadata.options() {
                if enabled {
                    remote.push(format!("--copy-metadata={name}"));
                }
            }
            remote.push(format!(
                "--s3-retries={}={}",
                storage.prefix, storage.retries
            ));
            remote.push(format!("--s3-retries={}={}", source.prefix, source.retries));
            remote.push("--from".into());
            remote.push(srcs[0].host.clone().context("missing source service")?);
        } else {
            remote.push(format!("--s3-retries={}", storage.retries));
        }
        if let Some(version) = &storage.source_version {
            remote.push(format!("--s3-version-id={version}"));
        }
        if !coordinator_at_dst && storage.directory_markers != crate::s3::DirectoryMarkers::All {
            remote.push(format!(
                "--s3-directory-markers={}",
                storage.directory_markers.as_str()
            ));
        }
    } else {
        append_delegated_helper_selection(
            &mut remote,
            args.syq_path.as_deref(),
            args.no_bootstrap,
            command.destination_path.is_some(),
        );
        if args.no_tcp {
            remote.push("--no-tcp".into());
        }
        if args.no_udp {
            remote.push("--no-udp".into());
        }
        if args.no_tcp_encryption {
            remote.push("--no-tcp-encryption".into());
        }
        if let Some(algorithm) = &args.tcp_congestion {
            remote.push(format!("--tcp-congestion={algorithm}"));
        }
        remote.push(format!("--tcp-ports={}", args.tcp_ports));
        if let Some(remote_shell) = command.remote_shell {
            remote.push("--rsh".into());
            remote.push(remote_shell);
        }
    }
    if args.no_progress || args.quiet {
        remote.push("--no-progress".into());
    } else if args.progress {
        remote.push("--progress".into());
    }

    let bucket = command
        .storage
        .map(|_| peer.host.clone().context("storage endpoint missing"))
        .transpose()?;
    if coordinator_at_dst && !same_host {
        remote.push("--from".into());
        remote.push(bucket.clone().unwrap_or_else(|| {
            endpoint_arg(
                &srcs[0],
                command.peer_login_user,
                command.peer_connection_host,
            )
        }));
    }
    if let Some(path) = &args.native.source_root {
        remote.push("--root".into());
        remote.push(delegated_operand(path));
    } else if let Some(path) = &args.native.source_cwd {
        remote.push("--cwd".into());
        remote.push(delegated_operand(path));
    }
    if command.mapping {
        remote.push("--mapping-fd=0".into());
    } else if let Some(length) = command.sources_on_input {
        remote.push(format!("{SOURCES_ON_INPUT}={length}"));
    } else {
        for source in srcs {
            remote.extend(source_words(source));
        }
    }
    if !coordinator_at_dst && !same_host {
        remote.push("--to".into());
        remote.push(bucket.unwrap_or_else(|| {
            endpoint_arg(peer, command.peer_login_user, command.peer_connection_host)
        }));
    }
    remote.push(native_placement_arg(args)?.into());
    remote.push(delegated_operand(
        command.destination_path.unwrap_or(&dst.path),
    ));
    Ok(remote)
}

pub fn run(
    args: &Args,
    srcs: &[Location],
    dst: &Location,
    results: Option<std::sync::Arc<crate::results::ResultsWriter>>,
) -> Result<i32> {
    if args.native.interface == Interface::Rsync {
        bail!("syq rsync does not support remote-to-remote transfers");
    }
    run_remote(args, srcs, dst, false, results)
}

pub fn coordinate_at_dst(
    args: &Args,
    srcs: &[Location],
    dst: &Location,
    results: Option<std::sync::Arc<crate::results::ResultsWriter>>,
) -> Result<i32> {
    if args.native.interface == Interface::Rsync {
        bail!("--coordinate-at dst is available only through native copy syntax");
    }
    if !srcs[0].same_host(dst) && args.rsh.is_none() && args.route.peer_auth == PeerAuth::Restricted
    {
        bail!(
            "--coordinate-at dst requires a read-restricted source enrollment, which is not implemented yet; use --peer-auth broker, --peer-auth own-credentials with the coordinator's own credentials for the peer, or an explicit --rsh policy"
        );
    }
    run_remote(args, srcs, dst, true, results)
}

/// Run a copy between an SSH server and a bucket on that server. This
/// machine starts the copy the way it starts one between two servers, and
/// signs the server's storage requests over the same SSH session, so its
/// storage credentials never leave it and file data never passes through it.
pub(crate) fn run_storage(
    args: &Args,
    results: Option<std::sync::Arc<crate::results::ResultsWriter>>,
) -> Result<i32> {
    let (dst, srcs) = args
        .native
        .locations
        .split_last()
        .context("storage copy has no destination")?;
    let server_is_destination = dst.is_ssh_server();
    if crate::data_path::storage_engine(args).is_some() {
        anyhow::ensure!(
            args.mapping.contents.is_none() && args.mapping.parsed.is_none(),
            "a remote storage mapping needs its original input"
        );
        return run_remote(args, srcs, dst, false, results);
    }
    anyhow::ensure!(
        args.storage.options.is_some()
            && args.native.interface == Interface::NativeCp
            && srcs
                .iter()
                .all(|source| source.is_ssh_server() != server_is_destination),
        "a copy between an SSH server and S3 needs one server and one bucket"
    );
    run_remote(args, srcs, dst, server_is_destination, results)
}

/// Set to `1` in the environment of a coordinator of this build that this
/// machine starts with an enrolled destination: the coordinator then exits
/// with [`crate::restricted::OTHER_BUILD_EXIT`] when the destination's
/// receiver refuses it for running another build.
pub(crate) const REPORT_OTHER_BUILD: &str = "SYQ_INTERNAL_NATIVE_REPORT_OTHER_BUILD";

/// Run a copy between two servers.
fn run_remote(
    args: &Args,
    srcs: &[Location],
    dst: &Location,
    coordinator_at_dst: bool,
    results: Option<std::sync::Arc<crate::results::ResultsWriter>>,
) -> Result<i32> {
    let started = std::time::Instant::now();
    crate::fsops::ensure_source_count(srcs.len())?;
    // A copy a receiving machine approved runs on the source's receiver,
    // which gives its coordinator the sources as separate arguments.
    if let Some(copy) = &args.route.coordinated_copy {
        anyhow::ensure!(
            !coordinator_at_dst,
            "a copy between two servers approved by another machine runs on its source"
        );
        return run_coordinated(args, dst, results, copy);
    }
    // Sources too many for the coordinator's command line go on its input,
    // unless an option keeps them on the command line. Refuse those that
    // cannot fit there before asking for any approval or signature.
    if let (None, Some(option)) = (&args.mapping.contents, sources_kept_on_command_line(args)) {
        ensure_coordinator_command_fits(
            srcs.iter()
                .flat_map(source_words)
                .map(|word| word.len() + 1)
                .sum(),
            CommandSources::Listed(srcs.len(), Some(option)),
        )?;
    }
    let remote_helper = crate::data_path::storage_engine(args);
    // The source operand of a mapping is only its base. Pass the
    // selection on the private session, never that placeholder alone.
    let remote_mapping = remote_helper.is_some() && args.mapping.input.is_some();
    let coordinator =
        remote_helper
            .as_ref()
            .unwrap_or(if coordinator_at_dst { dst } else { &srcs[0] });
    let peer = if coordinator_at_dst { &srcs[0] } else { dst };
    let rsh = parse_rsh(&args.rsh)?;
    let coordinator_host = coordinator.host.clone().unwrap();
    let same_host = srcs[0].same_host(dst);
    // A copy between the coordinator and a bucket: it reaches no other
    // server, and this machine signs its storage requests.
    let storage = args.storage.options.as_ref();
    // What the command lets the server ask for signatures of, settled
    // before anything is started there, and who signs it, prepared while
    // the SSH session starts: this machine, or the receiving machine the
    // command names with --auth-from, once it has approved the request.
    let signer = storage
        .map(|options| {
            let (request, source) =
                crate::s3::authorization::started::Authority::for_copy(args, options)?;
            let name =
                crate::s3::authorization::started::receiving_machine(args).map(str::to_owned);
            anyhow::ensure!(
                source.is_none() || name.is_none(),
                "a copy between services uses the credentials for each service"
            );
            let signer = std::sync::Arc::new(StorageSigner::default());
            let prepared = signer.clone();
            std::thread::Builder::new()
                .name("storage-signer".into())
                .spawn(move || prepared.prepare(request, name, source))
                .context("start the storage signer")?;
            anyhow::Ok(signer)
        })
        .transpose()?;

    let mut broker_guard = None;
    let mut entry_key = None;
    let mut receiver_known_hosts = None;
    let mut peer_login_user = None;
    let mut peer_connection_host = None;
    let mut constrained_rsh = None;
    let mut restricted_destination_path = None;
    let mut restricted_grant = None;
    // The enrollment the restricted destination's copy was signed for.
    let mut signed_enrollment = None;
    let mut path_receiver = None;
    // The restricted destination's results: who signs them and which copy.
    let mut destination_results = None;
    let default_ssh_agent_policy = if args.rsh.is_some() {
        None
    } else if same_host || storage.is_some() || args.route.peer_auth == PeerAuth::OwnCredentials {
        Some(AgentForwarding::Disabled)
    } else if args.route.peer_auth == PeerAuth::FullAgent {
        Some(AgentForwarding::Unrestricted)
    } else {
        if args.route.peer_auth == PeerAuth::Broker || coordinator_at_dst {
            crate::conn::require_constrained_openssh(&rsh[0], "on this machine")?;
        }
        // The login, address and agent for each server, and what this
        // machine knows about their keys. Only the broker needs exact keys:
        // with an enrollment, the coordinator checks the destination's key
        // with its own SSH configuration.
        let coordinator_policy = crate::agent_broker::resolve_known_policy_at(
            &rsh[0],
            coordinator.user.as_deref(),
            &coordinator_host,
            coordinator.port,
        )?;
        let peer_policy = crate::agent_broker::resolve_known_policy_at(
            &rsh[0],
            peer.user.as_deref(),
            peer.host.as_deref().unwrap(),
            peer.port,
        )?;
        peer_login_user = Some(peer_policy.login_user.clone());
        peer_connection_host = Some(peer_policy.connection_host().to_owned());
        // A command too long to sign is refused as such, before anything
        // is set up, rather than as an enrollment that failed.
        let command = (!coordinator_at_dst && args.route.peer_auth != PeerAuth::Broker)
            .then(|| crate::approval_command::copy_command(args))
            .transpose()?;
        // Native new/existing placement forms travel in the signed grant as the
        // root-existence precondition, so they use the receiver like any other
        // form instead of silently keeping only the constrained broker.
        let prepared = command
            .map(|command| {
                crate::directive::validate_restricted_args(args)?;
                crate::restricted::prepare_transfer(crate::restricted::Issue {
                    command,
                    cwd: crate::approval_command::current_directory(),
                    inputs: crate::directive::Inputs {
                        ignore: args.selection.ignore_lines.clone(),
                        mapping: crate::directive::mapping_authorization(args)?,
                    },
                    caps: None,
                    host: dst.host.as_deref().context("destination host missing")?,
                    port: dst.port,
                    login: &peer_policy.login_user,
                    // Enrolling can go through the source when the
                    // destination cannot be reached along this machine's
                    // SSH configuration's route.
                    jump: Some(crate::enrollment::SshEndpoint::from_parts(
                        &coordinator_policy.login_user,
                        srcs[0].host.as_deref().context("source host missing")?,
                        srcs[0].port,
                    )?),
                    agent: peer_policy.agent_socket(),
                    allow_enrollment: !args.dry_run,
                    batch: false,
                    results_key: None,
                    role: crate::directive::Role::Destination,
                })
            })
            .transpose();
        let prepared = if args.dry_run {
            prepared?
        } else {
            prepared.with_context(|| {
                format!("set up restricted copying for {}", endpoint_display(dst))
            })?
        };
        if let Some(prepared) = prepared {
            // The coordinator gets the entry key on its input and uses it
            // for every SSH connection to the receiver, so the copy needs
            // nothing more from this machine: no agent is forwarded.
            receiver_known_hosts = Some(peer_policy.known_hosts_for_others()?);
            if let Some(left_out) = peer_policy.left_out().filter(|_| !args.quiet) {
                crate::output::diagnostic!(
                    "syq: the source checks the destination's host key without some of what this machine knows about it: {left_out}"
                );
            }
            constrained_rsh = Some(receiver_rsh(Some(peer_policy.port())));
            restricted_destination_path = Some(prepared.destination);
            restricted_grant = Some(prepared.directive);
            signed_enrollment = Some(prepared.enrollment_id);
            path_receiver = Some((prepared.enrollment_id.to_string(), prepared.generation));
            // A detached copy has no one to relay the destination's results
            // to: its log on the coordinator is its record.
            destination_results = (!args.route.detach)
                .then(|| {
                    anyhow::Ok(crate::destination_results::Expectation {
                        public_key: prepared.results_public_key.clone(),
                        binding: crate::destination_results::Binding {
                            enrollment_id: prepared.enrollment_id,
                            request_id: prepared.request_id,
                            grant_digest: prepared.digest,
                        },
                        secret: prepared
                            .recipient_secret
                            .context("the results recipient key is unavailable")?,
                        records: results.is_some(),
                    })
                })
                .transpose()?;
            if !args.quiet {
                crate::output::diagnostic!(
                    "syq: using restricted destination enrollment {}",
                    prepared.enrollment_id
                );
            }
            entry_key = Some(zeroize::Zeroizing::new(
                prepared
                    .entry_key
                    .to_openssh(ssh_key::LineEnding::LF)?
                    .as_bytes()
                    .to_vec(),
            ));
            Some(AgentForwarding::Disabled)
        } else {
            // The broker runs in this process, so it serves only an attached
            // copy.
            anyhow::ensure!(
                !args.route.detach,
                "--detach cannot use the authentication broker, which exists only while syq stays attached"
            );
            coordinator_policy.require_exact_host_keys()?;
            peer_policy.require_exact_host_keys()?;
            constrained_rsh = Some(constrained_destination_rsh(
                Some(peer_policy.port()),
                DestinationAuthentication::Broker {
                    host_key_algorithms: &peer_policy.host_key_algorithms(),
                },
            ));
            let limit = broker_connection_limit(args.transfer.connections_opt.or_else(|| {
                args.transfer
                    .resource_limits
                    .as_ref()
                    .and_then(|limits| limits.workers)
            }))?;
            let policy = crate::agent_broker::BrokerPolicy::new(coordinator_policy, peer_policy);
            let broker = crate::agent_broker::ConstrainedAgentBroker::start(policy, limit)?;
            let ambient = broker.ambient_socket().to_string_lossy().into_owned();
            let socket = broker.socket_path().to_string_lossy().into_owned();
            broker_guard = Some(broker);
            Some(AgentForwarding::Constrained {
                ambient,
                broker: socket,
            })
        }
    };
    if (args.receiver.max_entries.is_some() || args.receiver.max_bytes.is_some())
        && restricted_grant.is_none()
    {
        bail!(
            "--receiver-max-entries and --receiver-max-bytes limit a restricted copy, but this copy logs in to the destination normally rather than through its restricted receiver"
        );
    }
    let path = crate::data_path::RemotePath::new(args, coordinator, peer, path_receiver)?;
    let coordinator_target = endpoint_display(coordinator);
    let rsh = coordinator_rsh(&rsh, entry_key.is_some());
    let spec = if matches!(
        default_ssh_agent_policy,
        None | Some(AgentForwarding::Disabled)
    ) {
        // Only this machine selects a persistence domain. A native coordinator
        // can reuse its local master; credential-bound forwarding below remains
        // private to this copy. Never send the scope path to the coordinator.
        let crate::conn::Endpoint::Remote(mut spec) = crate::transfer::endpoint(coordinator, args)?
        else {
            unreachable!()
        };
        spec.rsh = source_setup_rsh(&rsh, args.rsh.is_some());
        spec
    } else {
        crate::conn::RemoteSpec {
            file_path: None,
            local_process: false,
            user: coordinator.user.clone(),
            host: coordinator_host.clone(),
            port: coordinator.port,
            rsh: source_setup_rsh(&rsh, args.rsh.is_some()),
            syq_path: args.syq_path.clone(),
            bootstrap_helper: args.syq_path.is_none() && !args.no_bootstrap,
            restricted_grant: None,
            helper_install: Default::default(),
            ssh_multiplexer: None,
            connections: Default::default(),
            given_up: Default::default(),
            link: Default::default(),
            no_udp_option: None,
            quiet: args.quiet,
            pacing: Default::default(),
            tcp: Default::default(),
            diagnostics: Default::default(),
            primed_control: Default::default(),
            receiver_host: None,
            read_ahead: crate::transfer_tuning::DEFAULT_PIPELINE_DEPTH,
        }
    };

    // With an entry key, the coordinator reaches the receiver with the entry
    // key alone; otherwise the forwarding policy decides.
    let remote_shell = if storage.is_some() {
        None
    } else if entry_key.is_some() {
        constrained_rsh.clone()
    } else {
        destination_rsh(
            args.rsh.as_deref(),
            same_host,
            default_ssh_agent_policy.as_ref(),
            constrained_rsh.as_deref(),
        )
    };
    let command = CoordinatorCommand {
        relay_results: results.is_some(),
        destination_results: destination_results.is_some(),
        remote_shell,
        peer_login_user: peer_login_user.as_deref(),
        peer_connection_host: peer_connection_host.as_deref(),
        destination_path: restricted_destination_path.as_deref(),
        mapping: remote_mapping || args.mapping.contents.is_some(),
        sources_on_input: None,
        storage,
    };
    // A detached launcher returns before the background syq execs, so a
    // missing helper could otherwise look like a successful start.  Validate
    // and, in automatic mode, install it before detaching.
    if args.route.detach {
        drop(spec.connect(false)?);
    }
    let dbg = if crate::output::debug() {
        "SYQ_DEBUG=1 "
    } else {
        ""
    };
    let mut internal_environment = Vec::new();
    // An attached coordinator ends with this process; see follow_requester.
    // Detached copies outlive it by design. A mapping arrives on the same
    // input, so only this exact build, which reads just the manifest, can
    // share it.
    // An explicit remote path checks this build on the control login,
    // including when the user selected the executable by name.
    let follow_requester = !args.route.detach
        && (args.mapping.contents.is_none() || spec.runs_this_build() || path.is_some());
    if storage.is_some() {
        // The signing session follows the marker on the coordinator's input.
        anyhow::ensure!(
            follow_requester && args.mapping.contents.is_none(),
            "a copy between an SSH server and S3 stays attached and takes no mapping"
        );
        // The coordinator refuses the session unless it is this build, before
        // it reads or sends any of it.
        internal_environment.push((
            crate::s3::authorization::started::SIGNING_ENV,
            crate::identity::build().to_owned(),
        ));
    }
    if follow_requester {
        internal_environment.push((
            REQUESTER_STDIN,
            args.mapping
                .contents
                .as_ref()
                .map_or(0, |mapping| mapping.contents.len())
                .to_string(),
        ));
    }
    let (mut receiver_environment, directive) = receiver_inputs(
        restricted_grant.as_deref(),
        entry_key.as_deref().map(Vec::as_slice),
    )?;
    if path.is_some() {
        receiver_environment.retain(|(name, _)| *name != ENTRY_KEY_STDIN);
        receiver_known_hosts = None;
    }
    internal_environment.extend(receiver_environment);
    // A coordinator of this build, which also signed the copy, is refused
    // for its build only when the receiver runs another: this machine's
    // record of the enrollment is out of date, and refreshing it helps. A
    // coordinator of another build is refused for its own, which no
    // refresh changes.
    let reports_other_build = entry_key.is_some() && spec.runs_this_build();
    if reports_other_build {
        internal_environment.push((REPORT_OTHER_BUILD, "1".to_owned()));
    }
    // What the coordinator's status says when the receiver refused it for
    // running another build: mark this machine's record of the enrollment
    // out of date, so that the next copy updates the receiver first.
    let other_build = |status: Option<i32>| -> Option<anyhow::Error> {
        if !reports_other_build || status != Some(crate::restricted::OTHER_BUILD_EXIT) {
            return None;
        }
        let receiver = endpoint_display(peer);
        let marked = signed_enrollment
            .context("the copy was signed for no enrollment")
            .and_then(crate::restricted::mark_for_refresh);
        Some(match marked {
            Err(error) => anyhow::anyhow!(
                "the restricted receiver on {receiver} runs another syq build, and syq could not mark its record of it for updating ({error:#}); run `syq receiver enroll {receiver}`, then run the copy again"
            ),
            Ok(()) if args.dry_run => anyhow::anyhow!(
                "the restricted receiver on {receiver} runs another syq build; a dry run does not update it, but the next copy does"
            ),
            Ok(()) => anyhow::anyhow!(
                "the restricted receiver on {receiver} runs another syq build; run the copy again, which updates it first"
            ),
        })
    };
    if let Some(known_hosts) = receiver_known_hosts {
        internal_environment.push((RECEIVER_KNOWN_HOSTS, known_hosts));
    }
    // Results come back as lines on the coordinator's output, marked with a
    // token file names printed there cannot guess.
    let results_token = (results.is_some() || destination_results.is_some() || storage.is_some())
        .then(crate::destination_results::relay::new_token)
        .transpose()?;
    if let Some(token) = &results_token {
        internal_environment.push((crate::destination_results::relay::TOKEN_ENV, token.clone()));
    }
    #[cfg(debug_assertions)]
    internal_environment.extend(crate::destination_results::test_environment());
    // The coordinator sees its own paths as local. Keep its display name
    // on verbose output and failures as well as the preview.
    internal_environment.push((
        "SYQ_INTERNAL_NATIVE_PLAN_SOURCE_HOST",
        coordinator_target.clone(),
    ));
    if args.copy_policy.moving || args.route.path.is_some() {
        // A move or a routed copy runs as this machine's syq planned it.
        // A server's defaults such as --dry-run or --where could change
        // what gets copied, even before a move removes the sources.
        // Empty values leave the command line unchanged in every release.
        for (_, variable) in crate::cli::EnvironmentOptions::VARIABLES {
            internal_environment.push((variable, String::new()));
        }
    }
    if !args.no_progress && !args.quiet && std::io::stderr().is_terminal() {
        internal_environment.push((
            "SYQ_INTERNAL_NATIVE_PROGRESS_WIDTH",
            crate::progress::term_width().to_string(),
        ));
    }
    let environment = internal_environment
        .into_iter()
        .map(|(name, value)| format!("{name}={}", shell_words::quote(&value)))
        .collect::<Vec<_>>()
        .join(" ");
    let separator = if environment.is_empty() { "" } else { " " };
    // The coordinator's command for `command`: its environment and
    // arguments, started in the background when it is detached.
    let coordinator_command = |command: CoordinatorCommand<'_>| -> Result<String> {
        let mut remote = coordinator_arguments(
            args,
            (srcs, dst, peer),
            (coordinator_at_dst, same_host),
            command,
        )?;
        if path.is_some() {
            remote.insert(0, crate::data_path::ENGINE.to_owned());
        } else if storage.is_none() {
            if let Some(path) = &args.route.path {
                path.append(&mut remote);
            }
        }
        if args.route.detach {
            // Detached: keep a text log without a live progress display.
            remote.retain(|a| {
                a != "--progress" && a != "--no-progress" && !a.starts_with("--width=")
            });
            remote.insert(1, "--no-progress".into());
            remote.insert(1, "-v".into());
        }
        let remote_cmd = format!(
            "{dbg}{environment}{separator}{}",
            spec.program_command(&remote)
        );
        if !args.route.detach {
            return Ok(remote_cmd);
        }
        // Survive the loss of this ssh session: new session, no controlling
        // terminal, everything to a log file. A forwarded agent disappears
        // when the launcher session ends, so hostA needs its own credentials
        // for a detached transfer to hostB.
        // The basename is interpolated into a remote shell command; allow only
        // safe characters so a crafted filename can't inject commands.
        let raw = srcs[0]
            .path
            .strip_suffix(b"/")
            .unwrap_or(&srcs[0].path)
            .rsplit(|byte| *byte == b'/')
            .next()
            .unwrap_or(b"syq");
        let name: String = String::from_utf8_lossy(raw)
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let name = if name.trim_matches('.').is_empty() {
            "syq".to_string()
        } else {
            name
        };
        Ok(detached_launcher_command(
            &remote_cmd,
            &name,
            entry_key.is_some(),
            (30, 5),
        ))
    };
    let mut remote_cmd = coordinator_command(command.clone())?;
    let mut command_sources = if command.mapping {
        CommandSources::OnInput
    } else {
        CommandSources::Listed(srcs.len(), sources_kept_on_command_line(args))
    };
    // Named sources that the command line cannot hold start the
    // coordinator's input instead, when it is this build and stays attached
    // to read them. A command that fits stays as it was, so a copy whose
    // SSH connection closes the coordinator's input still runs.
    let mut sources_input = None;
    if remote_cmd.len() > MAX_COORDINATOR_COMMAND
        && command_sources == CommandSources::Listed(srcs.len(), None)
        && spec.runs_this_build()
    {
        let input = input_sources(srcs)?;
        remote_cmd = coordinator_command(CoordinatorCommand {
            sources_on_input: Some(input.len()),
            ..command
        })?;
        sources_input = Some(input);
        command_sources = CommandSources::OnInput;
    }
    ensure_coordinator_command_fits(remote_cmd.len(), command_sources)?;

    let separate_login = || {
        direct_command(
            &rsh,
            coordinator.user.as_deref(),
            &coordinator_host,
            coordinator.port,
            &remote_cmd,
            default_ssh_agent_policy.as_ref(),
        )
    };
    if args.route.peer_auth == PeerAuth::FullAgent {
        crate::output::diagnostic!(
            "syq: warning: --peer-auth full-agent exposes every capability in your SSH agent to {coordinator_host} for this transfer"
        );
    }
    if args.route.detach {
        // A restricted copy's coordinator reads the entry key and the
        // directive from its input before it says it is ready, as an
        // attached one does; the launcher passes the input on to it.
        let input = entry_key.as_ref().zip(directive.as_ref());
        let run = || {
            let mut child = spec.start_coordinator(&remote_cmd, separate_login, |cmd| {
                cmd.stdin(if input.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());
            })?;
            let writer = child
                .stdin
                .take()
                .zip(input)
                .map(|(mut stdin, (key, directive))| {
                    let (key, directive) = (key.clone(), directive.clone());
                    std::thread::spawn(move || {
                        stdin.write_all(&key)?;
                        stdin.write_all(&directive)
                    })
                });
            let output = child
                .wait_with_output()
                .with_context(|| format!("wait for {:?}", rsh[0]))?;
            // A coordinator that did not take its input reports why in its
            // log, which the launcher prints.
            if let Some(writer) = writer {
                let _ = writer.join();
            }
            anyhow::Ok(output)
        };
        let out = spec.with_helper(
            |_| run(),
            |out| {
                out.as_ref()
                    .is_ok_and(|out| crate::remote_helper::needs_install(out.status.code()))
            },
        )?;
        // The launcher printed the coordinator's log, which says why.
        if let Some(error) = other_build(out.status.code()) {
            return Err(error);
        }
        let log = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.status.success() || log.is_empty() {
            bail!("could not start detached transfer on {coordinator_host}");
        }
        // The handoff is the command's result, not chatter: -q trims it to
        // the bare coordinator and log path rather than suppressing it.
        let handoff = if args.quiet {
            format!("{coordinator_target}:{log}")
        } else {
            format!("syq: started on {coordinator_target}, log {log}")
        };
        crate::output::write_stdout(format_args!("{handoff}")).with_context(|| {
            format!("job started on {coordinator_target}, log {log}, but writing its location to stdout failed")
        })?;
        return Ok(0);
    }
    if !args.quiet {
        if storage.is_some() {
            crate::output::diagnostic!(
                "syq: running on {coordinator_host}, which exchanges file data with {}{}; {} signs its storage requests",
                peer.host.as_deref().unwrap_or("storage"),
                if path.is_some() { " over the selected data path" } else { " directly" },
                match crate::s3::authorization::started::receiving_machine(args) {
                    Some(name) => format!("@{name}"),
                    None => "this machine".into(),
                }
            );
        } else {
            crate::output::diagnostic!("syq: remote-to-remote: running on {coordinator_host}");
        }
    }
    let relay = results_token.as_deref().map(|token| {
        Relay::new(
            token,
            results.clone(),
            destination_results.take(),
            (args.dry_run, args.delete),
        )
    });
    let run = |mut relay: Option<Relay>| {
        // Set once this attempt's SSH command has ended.
        let ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        // The signing session of this attempt: the relay hands the server's
        // requests to the signer, which answers on the server's input.
        let signing = signer
            .as_ref()
            .map(|signer| -> Result<_> {
                let (requests, to_signer) = std::os::unix::net::UnixStream::pair()
                    .context("create the storage signing channel")?;
                relay
                    .as_mut()
                    .context("a storage copy relays its signing requests")?
                    .storage = Some(to_signer);
                let options = storage.expect("a signer serves a storage copy");
                Ok((
                    signer.clone(),
                    ended.clone(),
                    requests,
                    crate::s3::authorization::started::header_pairs(&options.headers),
                    crate::s3::authorization::started::header_pairs(&options.write_headers),
                    options.source_service.as_ref().map(|source| {
                        crate::s3::authorization::started::header_pairs(&source.headers)
                    }),
                    (options.provider_rate, options.source_rate),
                ))
            })
            .transpose()?;
        let endpoint = signer
            .as_ref()
            .filter(|_| path.is_some())
            .map(|signer| {
                let authority = signer
                    .wait(&ended)
                    .context("storage signing ended before the copy started")?
                    .as_ref()
                    .map_err(|error| anyhow::anyhow!("{error}"))?;
                Ok::<_, anyhow::Error>(match authority {
                    StorageAuthority::Here(signer, _) => signer.configuration.endpoint.as_str(),
                    StorageAuthority::Named { configuration, .. } => {
                        configuration.endpoint.as_str()
                    }
                })
            })
            .transpose()?;
        let mut child = spec.start_coordinator(&remote_cmd, separate_login, |cmd| {
            cmd.stdin(
                if follow_requester
                    || path.is_some()
                    || args.mapping.contents.is_some()
                    || entry_key.is_some()
                    || sources_input.is_some()
                {
                    Stdio::piped()
                } else {
                    Stdio::null()
                },
            )
            .stderr(Stdio::inherit());
            if relay.is_some() {
                cmd.stdout(Stdio::piped());
            }
        })?;
        let mut path_guard = if let Some(path) = &path {
            let identified = match crate::data_path::identify_helper(&mut child) {
                Ok(Some(status)) => return Ok((status, relay)),
                other => other,
            };
            match identified.and_then(|_| path.start(args, &mut child, endpoint)) {
                Ok(lifetime) => Some(lifetime),
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error).context("establish the selected data path");
                }
            }
        } else {
            None
        };
        // Read stdout while sending the manifest, including for large manifests
        // and setup errors. Reuse the same bytes if helper bootstrap retries.
        // When the coordinator follows this process, keep its input open
        // after the marker until the coordinator has exited.
        let stdin = path_guard
            .as_mut()
            .and_then(|guard| guard.requester.take())
            .or_else(|| {
                child
                    .stdin
                    .take()
                    .map(|s| Box::new(s) as Box<dyn Write + Send>)
            });
        let input = stdin.map(|mut stdin| {
            let mapping = args.mapping.contents.clone();
            let selection = remote_mapping.then(|| (Box::new(args.clone()), results.clone()));
            let entry_key = entry_key.clone().filter(|_| path.is_none());
            let directive = directive.clone();
            let sources = sources_input.clone();
            let quiet = args.quiet;
            std::thread::spawn(move || {
                // Named sources first, which the coordinator reads before it
                // parses its arguments, then the entry key and the
                // directive; it reads exactly their lengths before anything
                // else reads its input.
                if let Some(sources) = sources {
                    stdin.write_all(&sources)?;
                }
                if let Some(key) = entry_key {
                    stdin.write_all(&key)?;
                }
                if let Some(directive) = directive {
                    stdin.write_all(&directive)?;
                }
                if let Some(mapping) = mapping {
                    stdin.write_all(&mapping.contents)?;
                }
                if !follow_requester {
                    return Ok(None);
                }
                // Ordinary SSH can have stdin disabled. An engine that
                // already set up a path on stdin recognizes EOF itself.
                let _ = stdin.write_all(&[REQUESTER_MARKER]);
                let Some((signer, ended, requests, headers, write_headers, source_headers, rates)) = signing else {
                    return Ok::<_, std::io::Error>(Some(stdin));
                };
                // An SSH command that has already ended needs no signer:
                // stop waiting for credentials that may take a while.
                let Some(Ok(signer)) = signer.wait(&ended) else {
                    // Closing the coordinator's input stops it; this machine
                    // reports why once it has.
                    return Ok(None);
                };
                let mut session = SigningSession {
                    requests,
                    replies: stdin,
                };
                let served = match signer {
                    StorageAuthority::Here(signer, source) => {
                        if !quiet {
                            if let Some(notice) =
                                crate::s3::authorization::started::early_expiry_notice(
                                    &signer.configuration,
                                )
                            {
                                crate::output::diagnostic!("syq: {notice}");
                            }
                        }
                        if let Some(source) = source {
                            let selection = match selection {
                                Some((args, results)) => Some(crate::destination::storage::Selection {
                                    requests: session.requests.try_clone()?, args, results,
                                }),
                                None => None,
                            };
                            crate::destination::storage::serve_relay(
                                &mut session, signer, source, (headers, write_headers),
                                source_headers.expect("a relay has two services"), rates, selection
                            )
                        } else {
                            crate::destination::storage::serve_started_copy(
                                &mut session, signer, headers, write_headers, rates.0,
                            )
                        }
                        .map(|refusal| {
                            refusal.map(|refusal| format!("refused to sign a storage request from the server: {refusal}"))
                        })
                    }
                    // The receiving machine checks and signs; this machine
                    // only passes the signing messages on.
                    StorageAuthority::Named {
                        name,
                        connection,
                        configuration,
                    } => {
                        let ended = crate::destination::storage::relay_started_copy(
                            &session.requests,
                            &mut session.replies,
                            connection,
                            name,
                            &crate::destination::storage::Opening {
                                configuration: configuration.clone(),
                                provider_rate: rates.0,
                                headers,
                                write_headers,
                            },
                        );
                        if matches!(ended, Ok(None)) && !quiet {
                            crate::output::diagnostic!(
                                "syq: storage authorization ready; @{name} may disconnect. Authorization expires at {}; provider policies or credential revocation may shorten it.",
                                crate::s3::authorization::started::time(configuration.expires_at)
                            );
                        }
                        ended.map(|ended| {
                            ended.map(|ended| format!("storage signing by @{name} ended: {ended}"))
                        })
                    }
                };
                match served {
                    // This machine's own word on a refusal, whatever the
                    // server goes on to print.
                    Ok(Some(ended)) => crate::output::diagnostic!("syq: {ended}"),
                    Ok(None) => {}
                    // The session ended without an answer the server could
                    // act on. Closing its input stops a copy still waiting
                    // for one; a copy that already ended is unaffected.
                    Err(error) => {
                        if crate::output::debug() {
                            crate::output::diagnostic!("syq: storage signing ended: {error:#}");
                        }
                        return Ok(None);
                    }
                }
                Ok(Some(session.replies))
            })
        });
        let relayed = match (child.stdout.take(), relay) {
            (Some(stdout), Some(relay)) => relay_stdout(stdout, relay).map(|mut relay| {
                // The coordinator's output ended: so do its signing requests.
                relay.storage = None;
                Some(relay)
            }),
            (_, relay) => Ok(relay),
        };
        let status = child.wait();
        ended.store(true, std::sync::atomic::Ordering::Release);
        let status = status.with_context(|| format!("wait for {:?}", rsh[0]))?;
        let written = input
            .map(|writer| {
                writer
                    .join()
                    .map_err(|_| anyhow::anyhow!("coordinator input writer panicked"))
                    .and_then(|written| written.map_err(anyhow::Error::from))
            })
            .transpose();
        if let Some(Err(error)) = signer.as_ref().and_then(|signer| signer.ready()) {
            bail!("{error}");
        }
        if status.success() {
            written.context("send the remote coordinator its input")?;
        }
        Ok::<_, anyhow::Error>((status, relayed?))
    };
    // The copy itself does not need this connection to go on.
    let _watch = spec.watch(|_, _| {});
    let mut relay = relay;
    let status = spec.with_helper(
        |_| {
            let status;
            (status, relay) = run(relay.take())?;
            Ok(status)
        },
        |status| {
            status
                .as_ref()
                .is_ok_and(|status| crate::remote_helper::needs_install(status.code()))
        },
    )?;
    // Keep the broker alive until the outer SSH connection and all forwarded
    // channels have closed.
    drop(broker_guard);
    if let Some(error) = other_build(status.code()) {
        return Err(error);
    }
    let outcome: Result<i32> = match status.code() {
        Some(0) => Ok(0),
        // 1 (fatal), 23 (some files failed) and 25 (--max-delete refused)
        // pass through: they are defined transfer results, the remote's
        // stderr was inherited so its errors are already printed, and
        // settlement below still writes the results that arrived. Other
        // statuses receive source-host connectivity or
        // constrained-authentication context here, and the caller settles
        // the results as failed.
        Some(c @ (1 | 23 | 25)) => Ok(c),
        // That is how ssh says that itself, and not the copy, has failed. It may not even
        // have begun.
        Some(255) => {
            let is_lost = spec.connections.watched.has_lost_any();
            let advice = crate::transfer::rerun_advice(args);
            // A copy with storage stops there without this machine's signatures.
            let what_now = match (is_lost, storage.is_some()) {
                (true, true) => format!("was lost. {advice}"),
                (true, false) => {
                    format!("was lost. It may still finish there, so give it some time. {advice}")
                }
                (false, true) => "failed (exit 255)".into(),
                (false, false) => format!("failed (exit 255). If the copy had begun, it may still finish there, so give it some time. {advice}"),
            };
            bail!("the SSH connection to {coordinator_host}, which runs the copy, {what_now}")
        }
        Some(c) => {
            if args.rsh.is_none() && args.route.peer_auth == PeerAuth::Broker && !same_host {
                bail!("remote-to-remote transfer on {coordinator_host} failed (exit {c}); constrained authentication permits only {}@{} and requires OpenSSH session-bind/host-bound authentication. Use --peer-auth own-credentials with coordinator-host credentials, or explicitly accept full agent exposure with --peer-auth full-agent", peer_login_user.as_deref().unwrap_or("the peer user"), peer.host.as_deref().unwrap_or("the peer"))
            }
            if storage.is_some() {
                bail!("the copy on {coordinator_host} failed (exit {c})")
            }
            bail!("remote-to-remote transfer on {coordinator_host} failed (exit {c}); {coordinator_host} may not be able to reach the peer endpoint")
        }
        None => Err(anyhow::anyhow!(
            "remote syq on {coordinator_host} killed by signal"
        )),
    };
    let mut code = outcome?;
    if let Some(mut relay) = relay {
        // The helper reports the stopped copy. Only this machine can
        // report the input error that stopped it, including a local path.
        if remote_mapping {
            let errors = relay.errors();
            if let Some(terminal) = &mut relay.coordinator_terminal {
                terminal.errors = errors;
                terminal.settle(&["errors"]);
            }
        }
        code = settle(
            relay,
            Settlement {
                src_host: &coordinator_host,
                dst_host: peer.host.as_deref().unwrap_or("the peer endpoint"),
                coordinator_exit_code: code,
                elapsed_ms: started.elapsed().as_millis() as u64,
                verbose: args.verbose > 0,
                quiet: args.quiet,
            },
        )?;
    }
    Ok(code)
}

/// A copy between two servers that a receiving machine approved for this
/// machine, which the source's receiver runs: what this machine presents to
/// it, and how it checks the destination's results.
pub(crate) struct CoordinatedCopy {
    /// The SSH command for the source's receiver.
    pub(crate) receiver: ReceiverSsh,
    /// The account the source's enrollment is for, and its host as the
    /// command names it.
    pub(crate) login: String,
    pub(crate) host: String,
    /// The source's and the destination's signed directives.
    pub(crate) source: Vec<u8>,
    pub(crate) destination: Vec<u8>,
    pub(crate) destination_entry_key: zeroize::Zeroizing<Vec<u8>>,
    /// Taken by the one run of the copy.
    pub(crate) results: std::sync::Mutex<Option<crate::destination_results::Expectation>>,
}

impl std::fmt::Debug for CoordinatedCopy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinatedCopy")
            .field("login", &self.login)
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

/// Run a copy between two servers that a receiving machine approved: log in
/// to the source's receiver with its entry key, present both directives, and
/// relay what its coordinator reports, checking the destination's results.
/// The coordinator follows this process: it stops when this process ends.
fn run_coordinated(
    args: &Args,
    dst: &Location,
    results: Option<std::sync::Arc<crate::results::ResultsWriter>>,
    copy: &CoordinatedCopy,
) -> Result<i32> {
    let started = std::time::Instant::now();
    let token = crate::destination_results::relay::new_token()?;
    let mut expectation = copy
        .results
        .lock()
        .unwrap()
        .take()
        .context("this copy's approval was already used")?;
    expectation.records = results.is_some();
    // The frame holds the destination's entry key: wiped once sent.
    let frame = crate::restricted::Admission::Coordinate(Box::new(crate::restricted::Coordinate {
        source: copy.source.clone(),
        destination: copy.destination.clone(),
        entry_key: copy.destination_entry_key.to_vec(),
        results_token: token.clone(),
        progress_width: (!args.no_progress && !args.quiet && std::io::stderr().is_terminal())
            .then(|| u16::try_from(crate::progress::term_width()).unwrap_or(u16::MAX)),
    }))
    .frame()?;
    let frame = std::sync::Arc::new(zeroize::Zeroizing::new(frame));
    // One login of its own, as each attempt is.
    let login = copy.receiver.separate_login();
    let (program, options) = login
        .split_first()
        .context("receiver SSH command is empty")?;
    let source = &copy.host;
    // How ssh names the approving machine's entries for the source, when
    // they joined this machine's, and the approving machine's name for it.
    let approving = copy.receiver.receiver_host.1.approving.as_ref();
    if !args.quiet {
        crate::output::diagnostic!("syq: remote-to-remote: running on {source}");
    }
    let mut relay = Relay::new(
        &token,
        results,
        Some(expectation),
        (args.dry_run, args.delete),
    );
    // A receiver whose slots for starting sessions are all taken refuses the
    // session before reading the frame, so the same frame can go again, as
    // a coordinator retries such a worker.
    let mut delay = std::time::Duration::from_millis(200);
    let mut attempt = 0;
    let mut login = Command::new(program);
    // The receiver's forced command runs whatever command is asked for.
    login
        .args(options)
        .args(["-l", &copy.login, "--", source, "syq"]);
    let connections = crate::ssh_connect::Connections::default();
    let ending = crate::process::termination::is_terminating;
    let status = loop {
        attempt += 1;
        let offered = connections.offer(&login, &[], None, &ending);
        let mut child = connections.start(offered, &mut login, &ending, |command| {
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn_guarded()
                .with_context(|| format!("spawn {program:?}"))
        })?;
        // ssh's and the coordinator's messages pass through as they come.
        let diagnosis = crate::conn::ssh_auth::capture(
            child.stderr.take().context("receiver errors missing")?,
            approving.map(|(named, _)| *named),
        )
        .context("start SSH stderr reader")?;
        let mut input = child.stdin.take().context("receiver input missing")?;
        let sent = frame.clone();
        // The coordinator follows this process until its input ends: keep
        // it open until the copy is over.
        let writer = std::thread::spawn(move || {
            input.write_all(&sent)?;
            // Without the marker the coordinator only stops following.
            let _ = input.write_all(&[REQUESTER_MARKER]);
            Ok::<_, std::io::Error>(input)
        });
        relay = relay_stdout(
            child.stdout.take().context("receiver output missing")?,
            relay,
        )?;
        let status = child.wait().context("wait for the source's receiver")?;
        let written = writer
            .join()
            .map_err(|_| anyhow::anyhow!("receiver input writer panicked"))?;
        drop(written);
        let diagnosis = diagnosis
            .recv_timeout(std::time::Duration::from_millis(100))
            .ok()
            .flatten();
        if status.code() == Some(255) {
            if let (Some((_, name)), Some(diagnosis)) = (approving, diagnosis) {
                // ssh names the approving machine's entries with a label no
                // file here has, and suggests fixing this machine's files.
                if diagnosis.failure == Some(crate::conn::ssh_auth::Failure::HostKey)
                    && diagnosis.names_marker
                {
                    crate::output::diagnostic!(
                        "syq: the approving machine's known_hosts lists a different key for {source}; if that key is out of date, remove it there with `ssh-keygen -R {}`",
                        shell_words::quote(name)
                    );
                }
            }
        }
        if status.code() == Some(crate::restricted::SESSIONS_FULL_EXIT) && attempt < 6 {
            std::thread::sleep(delay);
            delay *= 2;
            continue;
        }
        break status;
    };
    let code = match status.code() {
        Some(0) => 0,
        // Defined transfer results; the coordinator's errors are already
        // printed, and settlement still writes the results that arrived.
        Some(code @ (1 | 23 | 25)) => code,
        Some(crate::restricted::SESSIONS_FULL_EXIT) => bail!(
            "the restricted receiver on {source} is busy starting other copies; try again shortly"
        ),
        Some(crate::restricted::REFUSED_EXIT) => {
            bail!("the restricted receiver on {source} refused the copy")
        }
        Some(crate::restricted::OTHER_BUILD_EXIT) => {
            return Err(crate::restricted::OtherBuild(format!(
                "the restricted receiver on {source} runs another syq build"
            ))
            .into())
        }
        Some(255) => {
            bail!("could not reach the restricted receiver on {source}; see the SSH error above")
        }
        Some(code) => bail!("the copy on {source} failed (exit {code})"),
        None => bail!("the SSH connection to {source}'s restricted receiver was killed"),
    };
    settle(
        relay,
        Settlement {
            src_host: source,
            dst_host: dst.host.as_deref().unwrap_or("the destination"),
            coordinator_exit_code: code,
            elapsed_ms: started.elapsed().as_millis() as u64,
            verbose: args.verbose > 0,
            quiet: args.quiet,
        },
    )
}

/// Internal environment variables for a coordinator.
pub(crate) type Environment = Vec<(&'static str, String)>;

/// The arguments and environment of the coordinator a coordinating source's
/// receiver runs for `coordinating`: what a copy started on the signing
/// machine would run here, from the signed command alone.
pub(crate) fn coordination_command(
    coordinating: &crate::restricted::Coordinating,
) -> Result<(Vec<String>, Environment)> {
    let crate::restricted::Coordinating {
        args,
        peer,
        caps,
        frame,
    } = coordinating;
    let mut args = args.clone();
    // Deletions are planned against the approving machine's limit, so that
    // pruning stays all or nothing.
    if let Some(caps) = caps {
        let ceiling = caps.command_deletion_ceiling(&args);
        crate::destination::apply_deletion_limit(&mut args, Some(ceiling));
    }
    let (dst, sources) = args
        .native
        .locations
        .split_last()
        .context("the command names no destination")?;
    let srcs = crate::transfer::distinct_native_sources(sources);
    let arguments = coordinator_arguments(
        &args,
        (&srcs, dst, dst),
        (false, false),
        CoordinatorCommand {
            relay_results: args.output.results.is_some(),
            destination_results: true,
            remote_shell: Some(receiver_rsh(dst.port)),
            peer_login_user: Some(&peer.account),
            // This server's own SSH configuration resolves the destination
            // the command names.
            peer_connection_host: None,
            destination_path: Some(&peer.destination),
            mapping: false,
            // The receiver starts the coordinator itself, with each source
            // a separate argument.
            sources_on_input: None,
            storage: None,
        },
    )?;
    let mut environment = vec![
        (ENTRY_KEY_STDIN, frame.entry_key.len().to_string()),
        (DIRECTIVE_STDIN, frame.destination.len().to_string()),
        (RECEIVER_KNOWN_HOSTS, peer.known_hosts.clone()),
        (REQUESTER_STDIN, "0".to_owned()),
        (
            crate::destination_results::relay::TOKEN_ENV,
            frame.results_token.clone(),
        ),
    ];
    environment.push((
        "SYQ_INTERNAL_NATIVE_PLAN_SOURCE_HOST",
        endpoint_display(&srcs[0]),
    ));
    if args.receiver.max_delete_from_approver {
        // Its messages name the approving machine's limit, not an option
        // the command did not give.
        environment.push((MAX_DELETE_FROM_APPROVER, "1".to_owned()));
    }
    if let Some(width) = frame
        .progress_width
        .filter(|_| !args.no_progress && !args.quiet)
    {
        environment.push(("SYQ_INTERNAL_NATIVE_PROGRESS_WIDTH", width.to_string()));
    }
    Ok((arguments, environment))
}

/// Run, as this server's restricted receiver, the copy between two servers
/// that a verified directive for this account allows: the coordinator for
/// the signed command, as a copy started on the signing machine would run
/// here, which reaches the destination's receiver with its entry key, its
/// directive and what the signing machine's known_hosts files list for it.
/// The coordinator's output is the session's, and it follows the session:
/// it stops when the requester's input ends. Returns its exit status.
pub(crate) fn coordinate(coordinating: crate::restricted::Coordinating) -> Result<i32> {
    use std::os::fd::AsFd;
    use std::os::unix::process::ExitStatusExt as _;
    let mut command = Command::new(std::env::current_exe().context("find this receiver")?);
    // Nothing in this account's environment changes the signed command.
    for (name, _) in std::env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"SYQ_") {
            command.env_remove(name);
        }
    }
    let (arguments, environment) = coordination_command(&coordinating)?;
    command.args(arguments).envs(environment);
    let crate::restricted::Coordinating { frame, .. } = coordinating;
    // The session's own input, unbuffered: the requester's marker, and then
    // its end when the requester goes.
    let mut session = std::fs::File::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .context("take the requester's input")?,
    );
    // The coordinator stays in this receiver's process group, which
    // revocation and the copy's finish-by time end.
    let mut child = command
        .stdin(Stdio::piped())
        .spawn_guarded()
        .context("start the copy's coordinator")?;
    let mut input = child.stdin.take().context("coordinator input missing")?;
    let entry_key = zeroize::Zeroizing::new(frame.entry_key.clone());
    let destination = frame.destination.clone();
    drop(frame);
    std::thread::Builder::new()
        .name("requester".into())
        .spawn(move || {
            // The coordinator reads exactly these, in this order, before
            // anything else reads its input.
            let sent = (|| {
                input.write_all(&entry_key)?;
                input.write_all(&destination)?;
                input.write_all(&[REQUESTER_MARKER])
            })();
            drop(entry_key);
            if sent.is_err() {
                return;
            }
            // Its input ends when the requester's does.
            let mut buffer = [0u8; 64];
            loop {
                match session.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            drop(input);
        })
        .context("follow the requester")?;
    let status = child.wait().context("wait for the copy's coordinator")?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

/// Set for an attached remote coordinator: its standard input carries this
/// many mapping manifest bytes, then `REQUESTER_MARKER`, then nothing more
/// until the syq that started it ends.
pub(crate) const REQUESTER_STDIN: &str = "SYQ_INTERNAL_NATIVE_REQUESTER_STDIN";
const REQUESTER_MARKER: u8 = b'\n';
/// How long a coordinator whose requester ended waits for SIGTERM to end it.
const REQUESTER_LOSS_KILL_AFTER: std::time::Duration = std::time::Duration::from_secs(2);

/// Stop this remote coordinator when the attached syq that started it ends.
///
/// sshd sends no signal to a command without a terminal when its client goes
/// away, so nothing else would stop the copy. The requesting syq holds this
/// process's standard input open without writing to it. Input ends when
/// that syq exits however it ends, including SIGKILL, or when its SSH
/// connection closes. The coordinator then sends itself SIGTERM, exactly as
/// if it had been interrupted: it does not finish the copy, and its
/// receivers see a lost connection rather than a completed copy.
pub(crate) fn follow_requester(args: &mut Args) -> Result<()> {
    follow(args, None)
}

/// As [`follow_requester`], for a copy whose requester signs its storage
/// requests: what the requester writes after the marker is its side of the
/// signing session, and goes to `session`. Losing the requester also ends
/// the session, so a copy waiting for a signature stops too.
pub(crate) fn follow_requester_signing(
    args: &mut Args,
    session: std::os::unix::net::UnixStream,
) -> Result<()> {
    anyhow::ensure!(
        args.route.delegated && args.route.requester_stdin == Some(0),
        "storage signing needs the attached syq that started this copy"
    );
    follow(args, Some(session))
}

fn follow(args: &mut Args, session: Option<std::os::unix::net::UnixStream>) -> Result<()> {
    use std::os::fd::{AsFd, AsRawFd};
    let Some(manifest_bytes) = args.route.requester_stdin.filter(|_| args.route.delegated) else {
        return Ok(());
    };
    let mut input = std::fs::File::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .context("take the requesting syq's input")?,
    );
    // Child processes keep the empty input they had before.
    let null = std::fs::File::open("/dev/null").context("open /dev/null")?;
    if unsafe { libc::dup2(null.as_raw_fd(), libc::STDIN_FILENO) } < 0 {
        return Err(std::io::Error::last_os_error()).context("replace standard input");
    }
    // A copy between storage services reads the selection alongside
    // signatures, after the marker and the exact-build check. Reading a
    // zero-byte ordinary manifest here would silently drop the selection.
    let storage_mapping = session.is_some()
        && args
            .storage
            .options
            .as_ref()
            .is_some_and(|s| s.route.is_relay());
    if !storage_mapping
        && matches!(
            args.mapping.input,
            Some(crate::mapping::MappingInput::Descriptor(
                crate::cli::InputFd(0)
            ))
        )
    {
        let mut contents = Vec::new();
        (&mut input)
            .take(manifest_bytes)
            .read_to_end(&mut contents)
            .context("--mapping-fd 0: read stdin")?;
        anyhow::ensure!(
            contents.len() as u64 == manifest_bytes,
            "--mapping-fd 0: the requesting syq ended before sending the whole manifest"
        );
        args.mapping.parsed = Some(std::sync::Arc::new(crate::mapping::read_mapping_manifest(
            contents,
        )?));
    } else {
        anyhow::ensure!(
            manifest_bytes == 0,
            "the requesting syq sent a manifest without --mapping-fd 0"
        );
    }
    // The engine received its data path on this very input before it
    // read the manifest. A helper can exit between that and the marker.
    let attached = !args.route.file_paths.is_empty()
        || args
            .storage
            .options
            .as_ref()
            .is_some_and(|s| s.gateway.is_some());
    std::thread::Builder::new()
        .name("requester".into())
        .spawn(move || {
            let lost = wait_for_requester_loss(&mut input, session.as_ref(), attached);
            if lost {
                unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
            }
            if let Some(session) = &session {
                // Whether or not the requester was ever there, nothing more
                // will be signed: release a copy waiting for a signature.
                let _ = session.shutdown(std::net::Shutdown::Both);
            }
            if lost {
                std::thread::sleep(REQUESTER_LOSS_KILL_AFTER);
                unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
            }
        })
        .context("watch the requesting syq")?;
    Ok(())
}

/// Wait for the end of the requester's input. Unless route setup already
/// confirmed attachment, input that ends before the marker can mean
/// `ssh -n` or `StdinNull` and says nothing about the requester.
///
/// With `session`, the bytes after the marker are the requester's side of a
/// storage signing session and are passed on to it.
fn wait_for_requester_loss(
    input: &mut impl Read,
    mut session: Option<&std::os::unix::net::UnixStream>,
    attached: bool,
) -> bool {
    let mut marked = false;
    let mut buffer = vec![0u8; if session.is_some() { 64 * 1024 } else { 64 }];
    loop {
        match input.read(&mut buffer) {
            Ok(0) => return attached || marked,
            Ok(length) => {
                let replies = &buffer[usize::from(!marked)..length];
                marked = true;
                if let Some(mut stream) = session.filter(|_| !replies.is_empty()) {
                    // A session the copy has finished with takes no more.
                    if stream.write_all(replies).is_err() {
                        session = None;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return attached || marked,
        }
    }
}

/// Who signs the storage requests of a copy this machine started on a
/// server.
enum StorageAuthority {
    /// This machine, with its own credentials. The command typed here is
    /// the approval.
    Here(
        Box<crate::s3::authorization::Signer>,
        Option<Box<crate::s3::authorization::Signer>>,
    ),
    /// The receiving machine `name`, which approved the request over
    /// `connection` and holds the credentials. This machine passes the
    /// server's signing messages to it.
    Named {
        name: String,
        connection: std::os::unix::net::UnixStream,
        configuration: crate::s3::authorization::Configuration,
    },
}

/// The signer for a copy this machine started on a server, prepared once:
/// loading credentials and finding the bucket's region, or waiting for a
/// receiving machine's approval, takes a while, so that starts while the
/// SSH session does.
#[derive(Default)]
struct StorageSigner {
    signer: std::sync::OnceLock<Result<StorageAuthority, String>>,
    prepared: (std::sync::Mutex<()>, std::sync::Condvar),
}

impl StorageSigner {
    /// Prepare the signer for `request`, or record why this machine cannot
    /// sign, and wake whoever waits for it.
    fn prepare(
        &self,
        request: crate::s3::authorization::started::Authority,
        name: Option<String>,
        source: Option<crate::s3::authorization::started::Authority>,
    ) {
        let prepared = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match name {
                None => request.sign().and_then(|signer| {
                    let source = source.map(|source| source.sign()).transpose()?;
                    Ok(StorageAuthority::Here(signer, source))
                }),
                Some(name) => crate::destination::storage::connect(&name, request.request).map(
                    |(connection, configuration)| StorageAuthority::Named {
                        name,
                        connection,
                        configuration,
                    },
                ),
            }
            .map_err(|error| format!("{error:#}"))
        }))
        .unwrap_or_else(|_| Err("preparing to sign storage requests failed".into()));
        let _ = self.signer.set(prepared);
        let _waiters = self.prepared.0.lock().unwrap();
        self.prepared.1.notify_all();
    }

    /// The signer, or why this machine cannot sign, if that is known yet.
    fn ready(&self) -> Option<&Result<StorageAuthority, String>> {
        self.signer.get()
    }

    /// Wait until `ready`, or return `None` once `ended` is set.
    fn wait(
        &self,
        ended: &std::sync::atomic::AtomicBool,
    ) -> Option<&Result<StorageAuthority, String>> {
        let mut waiting = self.prepared.0.lock().unwrap();
        loop {
            if let Some(signer) = self.ready() {
                return Some(signer);
            }
            if ended.load(std::sync::atomic::Ordering::Acquire) {
                return None;
            }
            // `ended` has no notification of its own.
            (waiting, _) = self
                .prepared
                .1
                .wait_timeout(waiting, std::time::Duration::from_millis(50))
                .unwrap();
        }
    }
}

/// This machine's end of a storage signing session with a copy it started
/// on a server: the server's requests arrive through the relay of its
/// output, and replies go to its input.
struct SigningSession<W> {
    requests: std::os::unix::net::UnixStream,
    replies: W,
}

impl<W> Read for SigningSession<W> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.requests.read(buffer)
    }
}

impl<W: Write> Write for SigningSession<W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.replies.write(buffer)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.replies.flush()
    }
}

#[cfg(test)]
mod tests;
