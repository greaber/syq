//! User-managed OpenSSH control-connection persistence.
//!
//! A durable preference selects a well-known per-user runtime scope. Scripts
//! can instead create an ephemeral scope and pass its path back with
//! `--pscope`, avoiding shared configuration state.

use crate::cli::Args;
use crate::lock_file::LockFile;
use anyhow::{bail, Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod domain;
pub(crate) use domain::Domain;
mod ssh_config;

const CONFIG_FILE: &str = "persistence.json";
pub(crate) const SCOPE_MARKER: &str = ".syq-persistence";
const SCOPE_MARKER_CONTENT: &[u8] = b"syq persistence scope\n";

#[derive(Parser, Debug)]
#[command(
    name = "syq persist",
    about = "Keep SSH connections open, and receive files and requests from connected servers",
    long_about = "syq persist on keeps SSH connections open for later syq commands, and syq persist connect HOST connects now. Receiving lets connected servers send files and requests to this machine, each with your approval by default; set it up with syq persist receive. For a separate scope with its own connections and settings, see on --ephemeral and --pscope."
)]
struct PersistCommand {
    /// Use the scope at PATH, with its own connections and settings, instead of the default scope
    #[arg(long, global = true, value_name = "PATH")]
    pscope: Option<PathBuf>,
    #[command(subcommand)]
    action: PersistAction,
}

#[derive(Subcommand, Debug)]
enum PersistAction {
    /// Save the --auth-from choice that later commands use by default
    AuthFrom(crate::auth_from::PreferenceCommand),
    /// Print an OpenSSH config that lets ssh, scp, or Git use an approved connection
    SshConfig(ssh_config::ExportCommand),
    /// Set up receiving, and approve or deny incoming copy and command requests
    Receive(crate::receive_service::ReceiveCommand),
    Destinations(crate::destination::Destinations),
    /// Connect to a server now and keep the connection open for later commands
    Connect {
        /// SSH endpoint ([USER@]HOST[:PORT]); receiving names are not accepted
        host: String,
        /// Whose SSH access to connect with: this machine's own (auto or ssh), or access approved by a receiving machine (@NAME) or SSH authorization provider (HOST)
        #[arg(long, value_name = "auto|ssh|@NAME|HOST")]
        auth_from: Option<String>,
        /// Run the remote syq at PATH instead of syq's automatically installed copy
        #[arg(long, value_name = "PATH", conflicts_with = "no_bootstrap")]
        syq_path: Option<String>,
        /// Run the syq found in the remote $PATH instead of syq's automatically installed copy
        #[arg(long)]
        no_bootstrap: bool,
        /// After connecting, wait up to this many seconds for receiving to be ready
        #[arg(long, value_name = "SECONDS", default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout: u64,
        /// Replace a receiving service from another build only once it is
        /// idle, as a switch to a new build does (`receive_service::switch`)
        #[arg(long, hide = true)]
        when_idle: bool,
        /// With --when-idle: replace it at once, even when busy, as a
        /// settings change does without a terminal (`receive_service::Replace::Now`)
        #[arg(long, hide = true, requires = "when_idle")]
        replace_now: bool,
    },
    /// Keep SSH connections open for later syq commands
    On {
        /// Create a new scope, with its own connections and settings, and print its path for --pscope, instead of turning persistence on for your user
        #[arg(long, conflicts_with = "pscope")]
        ephemeral: bool,
    },
    /// Turn persistence off and close its SSH connections, including receiving; a set made by on --ephemeral is deleted with its settings
    Off {},
    /// Show connection readiness and any receiving problem
    Status {
        /// Print the status as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistenceConfig {
    enabled: bool,
}

/// An `--rsh` ssh command's own options, with relative file paths made
/// absolute, and the working directory when an option runs a local command
/// (see `conn::persistent_ssh_options`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SshOptions {
    pub(crate) options: Vec<String>,
    pub(crate) directory: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointRecord {
    pub(crate) user: Option<String>,
    pub(crate) host: String,
    pub(crate) port: Option<u16>,
    /// The `--rsh` ssh command's own options for this connection, with
    /// relative file paths made absolute. Omitted for default connections,
    /// which keep the original record format.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) ssh_options: Vec<String>,
    /// The directory a local command in those options, such as a
    /// ProxyCommand, runs in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) ssh_options_directory: Option<String>,
}

impl EndpointRecord {
    fn new(user: Option<&str>, host: &str, port: Option<u16>, ssh: Option<&SshOptions>) -> Self {
        Self {
            user: user.map(str::to_owned),
            host: host.to_owned(),
            port,
            ssh_options: ssh.map(|ssh| ssh.options.clone()).unwrap_or_default(),
            ssh_options_directory: ssh.and_then(|ssh| ssh.directory.clone()),
        }
    }

    fn ssh(&self) -> Option<SshOptions> {
        (!self.ssh_options.is_empty()).then(|| SshOptions {
            options: self.ssh_options.clone(),
            directory: self.ssh_options_directory.clone(),
        })
    }

    pub(crate) fn label(&self) -> String {
        crate::cli::endpoint_label(self.user.as_deref(), &self.host, self.port)
    }
}

/// Endpoint records in the persistence scope relevant to the command being
/// completed. Completion is advisory, so an absent global runtime scope is an
/// empty source rather than a reason to create one.
pub(crate) fn completion_endpoints(explicit_scope: Option<&Path>) -> Result<Vec<EndpointRecord>> {
    let scope = match explicit_scope {
        Some(scope) => {
            let scope = crate::fsops::resolve(scope.as_os_str().as_bytes());
            validate_scope(&scope)?;
            scope
        }
        None if global_enabled()? => global_scope_path()?,
        None => return Ok(Vec::new()),
    };
    match scope.symlink_metadata() {
        Ok(_) => Ok(scope_records(&scope)?
            .into_iter()
            .map(|(_, record)| record)
            .collect()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error).with_context(|| {
            format!(
                "inspect persistence scope for completion {}",
                scope.display()
            )
        }),
    }
}

pub(crate) fn run(argv: &[OsString]) -> Result<i32> {
    let mut full_argv = vec![OsString::from("syq persist")];
    full_argv.extend_from_slice(argv);
    let matches = command_for_help()
        .try_get_matches_from(&full_argv)
        .unwrap_or_else(|error| {
            crate::output::exit_with(crate::receive_service::option_migration_hint(
                &full_argv, error,
            ))
        });
    let command = PersistCommand::from_arg_matches(&matches)?;
    crate::fsops::reserve_startup_descriptors();
    let domain = Domain::select(command.pscope.as_deref())?;
    match command.action {
        PersistAction::AuthFrom(command) => return crate::auth_from::run(&domain, command),
        PersistAction::SshConfig(command) => return ssh_config::run(&domain, command),
        PersistAction::Receive(command) => {
            return crate::receive_service::run_command(&domain, command);
        }
        PersistAction::Destinations(command) => return crate::destination::run_command(command),
        PersistAction::Connect {
            host,
            auth_from,
            syq_path,
            no_bootstrap,
            timeout,
            when_idle,
            replace_now,
        } => {
            let endpoint =
                crate::cli::parse_native_endpoint(Some(&host))?.context("SSH endpoint missing")?;
            reject_receiving_name(&endpoint.host)?;
            let explicit = auth_from
                .as_deref()
                .map(crate::cli::parse_auth_from)
                .transpose()?;
            let explicit_mode = explicit.is_some();
            let mode = crate::auth_from::resolve(&domain, &endpoint.host, explicit)?;
            if let crate::cli::AuthFrom::Provider(authorizer) = &mode {
                let explicit_timeout = matches.subcommand_matches("connect").is_some_and(|args| {
                    args.value_source("timeout") == Some(clap::parser::ValueSource::CommandLine)
                });
                anyhow::ensure!(
                    !explicit_timeout,
                    "--timeout applies only to native SSH receiving setup; selected authorization uses {authorizer}"
                );
                anyhow::ensure!(
                    syq_path.is_none() && !no_bootstrap,
                    "approved account connections do not accept helper overrides"
                );
                let request = crate::destination::ssh::parse(&[
                    "ssh".into(),
                    "--auth-from".into(),
                    authorizer.label().into(),
                    host.into(),
                ])?;
                crate::auth_from::selected_context(
                    crate::destination::ssh::persistent::connect(&domain, request),
                    &mode,
                    explicit_mode,
                )?;
            } else {
                let connected = connect_domain(
                    &domain,
                    &host,
                    syq_path,
                    no_bootstrap,
                    Duration::from_secs(timeout),
                    if when_idle && !replace_now {
                        crate::receive_service::Replace::WhenIdle
                    } else {
                        crate::receive_service::Replace::Now
                    },
                    if when_idle {
                        Login::Unattended
                    } else {
                        Login::Ask
                    },
                );
                // A switch to a new build tells the service that started it
                // that it waits for the user (`switch::LOGIN_NEEDED_EXIT`).
                if let Err(error) = &connected {
                    if when_idle
                        && error
                            .downcast_ref::<crate::receive_service::switch::LoginNeeded>()
                            .is_some()
                    {
                        crate::output::diagnostic!("syq persist: {error:#}");
                        crate::receive_service::switch::end_own_group();
                        return Ok(crate::receive_service::switch::LOGIN_NEEDED_EXIT);
                    }
                }
                connected?;
                // Other connections from before an update follow too.
                if !when_idle {
                    crate::receive_service::switch_outdated_now(&domain);
                }
            }
        }
        PersistAction::On { ephemeral: true } => {
            let scope = create_ephemeral_scope()?;
            // stdout is exactly a native path and newline for scripts.
            let mut stdout = crate::output::command_stdout();
            stdout.write_all(scope.as_os_str().as_bytes())?;
            stdout.write_all(b"\n")?;
        }
        PersistAction::On { ephemeral: false } => {
            let scope = domain.enable()?;
            crate::output::command_human_stdout!("SSH connection persistence is on");
            crate::output::command_human_stdout!("scope: {}", scope.path().display());
            crate::receive_service::switch_outdated_now(&domain);
        }
        PersistAction::Off {} => {
            if domain.is_default() && !global_config_is(false) {
                write_global_config(false)?;
            }
            let scope = domain.runtime_path();
            // Close admission before invalidating approved connections. Every
            // cleanup path runs even when another reports damaged state.
            if scope.exists() {
                validate_scope(&scope)?;
                mark_closing(&scope)?;
            }
            let provider = crate::receive_service::provider::stop(&domain);
            let provider_links = crate::destination::ssh::provider::stop_all(&domain)
                .and_then(|()| crate::destination::ssh::provider::cleanup_domain(&domain));
            let accounts = crate::destination::ssh::persistent::stop_all(&domain)
                .and_then(|()| crate::destination::ssh::persistent::cleanup_domain(&domain));
            let ordinary = match scope.symlink_metadata() {
                Ok(_) => close_scope(&scope),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => {
                    Err(error).with_context(|| format!("inspect scope {}", scope.display()))
                }
            };
            let failures: Vec<_> = [
                ("authorization provider cleanup", provider),
                ("provider connection cleanup", provider_links),
                ("approved SSH cleanup", accounts),
                ("ordinary connection cleanup", ordinary),
            ]
            .into_iter()
            .filter_map(|(step, result)| result.err().map(|error| format!("{step}: {error:#}")))
            .collect();
            anyhow::ensure!(failures.is_empty(), "{}", failures.join("; "));
            crate::output::command_human_stdout!("SSH connection persistence is off");
        }
        PersistAction::Status { json } => {
            // Scripts asking for structured status never wait for a login.
            if !json {
                crate::receive_service::switch_outdated_now(&domain);
            }
            let enabled = domain.enabled()?;
            if !json {
                crate::output::command_human_stdout!(
                    "SSH connection persistence is {}",
                    if enabled { "on" } else { "off" }
                );
            }
            let scope = domain.runtime_path();
            match scope.symlink_metadata() {
                Ok(_) => print_scope_status(&domain, json)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let authorized = crate::destination::ssh::persistent::status(&domain)?;
                    if json {
                        crate::output::command_println!(
                            "{}",
                            serde_json::json!({"enabled": enabled, "scope": scope, "connections": [], "authorized_ssh": authorized.rows, "authorized_ssh_errors": authorized.errors})
                        );
                    } else {
                        crate::output::command_human_stdout!("connections: 0");
                        crate::destination::ssh::persistent::print_status(&authorized.rows);
                    }
                    anyhow::ensure!(
                        authorized.errors.is_empty(),
                        "{}",
                        authorized.errors.join("; ")
                    );
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspect scope {}", scope.display()));
                }
            }
        }
    }
    Ok(0)
}

/// `persist connect` runs on the receiving machine and names an SSH server.
fn reject_receiving_name(host: &str) -> Result<()> {
    if let Some(name) = host.strip_prefix('@') {
        bail!(crate::destination::notices::connect_takes_server(
            name,
            crate::destination::notices::here()
        ));
    }
    Ok(())
}

/// How `connect_domain` logs in to the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Login {
    /// As ssh does, as for `persist connect` run by hand.
    Ask,
    /// As ssh does, but giving up on an unreachable server after ten
    /// seconds, as for a switch to a new build that a command makes in a
    /// terminal on the way.
    Bounded,
    /// Never asking: a login that needs the user fails as
    /// `switch::LoginNeeded`, as for a switch without a terminal. It runs
    /// as a switch does: one at a time per connection, within the switch's
    /// time, and recorded for status.
    Unattended,
}
/// `replace` says what to do with a receiving service from another build:
/// replace it at once, as when the user runs `persist connect`, or only
/// once idle, as a switch to a new build does.
pub(crate) fn connect_domain(
    domain: &Domain,
    host: &str,
    syq_path: Option<String>,
    no_bootstrap: bool,
    timeout: Duration,
    replace: crate::receive_service::Replace,
    login: Login,
) -> Result<()> {
    let endpoint =
        crate::cli::parse_native_endpoint(Some(host))?.context("SSH endpoint missing")?;
    reject_receiving_name(&endpoint.host)?;
    let was_enabled = domain.enabled()?;
    // Run as a switch to a new build is: one at a time, bounded, recorded.
    let switching = login == Login::Unattended;
    let when_idle = switching && replace == crate::receive_service::Replace::WhenIdle;
    // A switch to a new build never turns persistence back on.
    if switching && !was_enabled {
        return Ok(());
    }
    let scope = domain.enable()?;
    if !was_enabled {
        crate::output::command_human_stdout!(
            "SSH connection persistence is on (kept on if connecting fails; disable with syq persist off)"
        );
    }
    let mut multiplexer = crate::conn::SshMultiplexer::persistent(
        &scope,
        endpoint.user.as_deref(),
        &endpoint.host,
        endpoint.port,
        None,
    )?;
    multiplexer.defer_receiving();
    let mut _switching = None;
    let control = multiplexer.control_path().to_path_buf();
    use crate::receive_service::{record_attempt, Attempt};
    // A switch runs where nobody waits for it: bound its time, with what it
    // started, and keep how it went for status
    // (`receive_service::record_attempt`).
    let bound = || {
        let timed_out = control.clone();
        crate::receive_service::switch::end_switch_at(move || {
            record_attempt(
                &timed_out,
                &Attempt::new("failed", Some(crate::receive_service::switch::timed_out())),
            )
        });
    };
    if switching {
        // One switch at a time per connection. A switch to a new build
        // leaves it to the other; a settings change, which must apply,
        // waits for it, within its own time.
        let lock = if when_idle {
            let Some(lock) = lock_endpoint_record(&control)? else {
                return Ok(());
            };
            lock
        } else {
            bound();
            wait_endpoint_record(&control)?
        };
        _switching = Some(lock);
        // Leave a busy service, or one following another installed syq,
        // before logging in to the server for nothing.
        if let Some(ready) = when_idle
            .then(|| crate::receive_service::keeps_running(multiplexer.control_path()))
            .flatten()
        {
            report_ready(domain, &endpoint.label(), ready);
            return Ok(());
        }
    }
    let multiplexer = Arc::new(multiplexer);
    if !switching {
        return connect_receiving(
            domain,
            multiplexer,
            endpoint,
            syq_path,
            no_bootstrap,
            timeout,
            replace,
            login,
        );
    }
    record_attempt(&control, &Attempt::new("switching", None));
    if when_idle {
        bound();
    }
    let result = connect_receiving(
        domain,
        multiplexer,
        endpoint,
        syq_path,
        no_bootstrap,
        timeout,
        replace,
        login,
    );
    match &result {
        Ok(()) => crate::receive_service::clear_attempt(&control),
        Err(error) => {
            let login = error
                .downcast_ref::<crate::receive_service::switch::LoginNeeded>()
                .is_some();
            record_attempt(
                &control,
                &Attempt::new(
                    if login { "login" } else { "failed" },
                    Some(format!("{error:#}")),
                ),
            );
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn connect_receiving(
    domain: &Domain,
    multiplexer: Arc<crate::conn::SshMultiplexer>,
    endpoint: crate::cli::NativeEndpoint,
    syq_path: Option<String>,
    no_bootstrap: bool,
    timeout: Duration,
    replace: crate::receive_service::Replace,
    login: Login,
) -> Result<()> {
    let unattended = login == Login::Unattended;
    // A switch runs in the background: a login that needs the user fails
    // rather than asks, as receiving's own reconnects do.
    // An unreachable server fails soon, as an ordinary failure, rather
    // than at the login's deadline as one that needs the user
    // (`switch::LoginWatch`); as the new service's login does.
    let rsh = match login {
        Login::Ask => vec!["ssh".into()],
        Login::Bounded => vec!["ssh".into(), "-o".into(), "ConnectTimeout=10".into()],
        Login::Unattended => vec![
            "ssh".into(),
            "-o".into(),
            "BatchMode=yes".into(),
            "-o".into(),
            "ConnectTimeout=10".into(),
        ],
    };
    let remote = crate::conn::RemoteSpec {
        bootstrap_helper: syq_path.is_none() && !no_bootstrap,
        syq_path,
        ssh_multiplexer: Some(multiplexer.clone()),
        ..crate::conn::RemoteSpec::new(endpoint.user, endpoint.host, endpoint.port, rsh)
    };
    crate::output::command_human_stdout!("Connecting to {}...", remote.label());
    // This uses the same pinned-helper bootstrap and authentication as a copy.
    // No source roots, data workers or filesystem operations are requested.
    // A switch reads ssh's errors to tell a login that needs the user from
    // other failures, and bounds a login that waits for one.
    let connected = if unattended {
        let _login = crate::receive_service::switch::LoginWatch::start(
            multiplexer.control_path(),
            remote.label(),
        );
        remote.connect_for_authorization(true)
    } else {
        remote.connect(true)
    };
    let connection = match connected {
        Ok(connection) => connection,
        Err(error) if unattended && crate::conn::ssh_login_needs_user(&error) => {
            crate::receive_service::switch::defer_after_login(multiplexer.control_path());
            return Err(error.context(crate::receive_service::switch::LoginNeeded(remote.label())));
        }
        Err(error) => return Err(error),
    };
    // Tests stand for work after the login that takes too long.
    #[cfg(debug_assertions)]
    if let Some(millis) = (unattended && replace == crate::receive_service::Replace::WhenIdle)
        .then(|| std::env::var("SYQ_TEST_SWITCH_STALL_MS").ok())
        .flatten()
        .and_then(|millis| millis.parse().ok())
    {
        std::thread::sleep(Duration::from_millis(millis));
    }
    let receiving = crate::receive_service::ensure_ready(
        domain,
        multiplexer.control_path(),
        &remote,
        timeout,
        replace,
    )?;
    drop(connection);
    report_ready(domain, &remote.label(), receiving);
    Ok(())
}

fn report_ready(domain: &Domain, label: &str, ready: crate::receive_service::Ready) {
    use crate::receive_service::Ready;
    match ready {
        Ready::Online(names) => {
            crate::output::command_human_stdout!("{label} ready; receiving as @{}", names.join(", @"))
        }
        Ready::Off => {
            crate::output::command_human_stdout!("{label} ready; receiving is disabled")
        }
        Ready::Other {
            build,
            busy: Some(busy),
            follows_this_file,
        } => crate::output::command_human_stdout!(
            "{}",
            crate::receive_service::busy_notice(
                label,
                &build,
                &busy,
                follows_this_file,
                &crate::receive_service::connect_command(label, domain.explicit_path())
            )
        ),
        Ready::Other {
            build, busy: None, ..
        } => crate::output::command_human_stdout!(
            "receiving through {label} keeps running syq {build}, which follows another installed syq; `{}` replaces it",
            crate::receive_service::connect_command(label, domain.explicit_path())
        ),
    }
}

/// Take the endpoint record's lock for one switch to a new build at a time,
/// or None while another holds it. The record is never rewritten, so its
/// lock stays on one file while the scope lasts.
fn lock_endpoint_record(control: &Path) -> Result<Option<LockFile>> {
    let record = open_endpoint_record(control)?;
    Ok(record.try_exclusive()?.then_some(record))
}

/// Take the endpoint record's lock as `lock_endpoint_record` does, waiting
/// for another switch that holds it.
fn wait_endpoint_record(control: &Path) -> Result<LockFile> {
    let record = open_endpoint_record(control)?;
    record.exclusive()?;
    Ok(record)
}

fn open_endpoint_record(control: &Path) -> Result<LockFile> {
    let mut path = control.as_os_str().to_owned();
    path.push(".json");
    let record = OpenOptions::new()
        .read(true)
        // O_NONBLOCK: a FIFO in the record's place must not block the open.
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
        .with_context(|| format!("open endpoint record {}", Path::new(&path).display()))?;
    Ok(LockFile::adopt(record))
}

/// Keep commands from starting a switch for this connection for `wait`
/// (`claim_switch_attempt`).
pub(crate) fn defer_switch_attempts(control: &Path, wait: Duration) {
    let mut path = control.as_os_str().to_owned();
    path.push(".json");
    if let Ok(record) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        let _ = record.set_modified(std::time::SystemTime::now() + wait);
    }
}

/// Whether a command may start a switch for this connection now: at most
/// one in `interval`, so that commands run while its server is unreachable
/// do not each log in again, and none while a switch holds the endpoint
/// record's lock. A claim, made under that lock, sets the record's
/// modification time ahead to when the next one is due; nothing else uses
/// that time, as the record is never rewritten.
pub(crate) fn claim_switch_attempt(control: &Path, interval: Duration) -> bool {
    let Ok(Some(record)) = lock_endpoint_record(control) else {
        return false;
    };
    let now = std::time::SystemTime::now();
    let due = record
        .file()
        .metadata()
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|next| next <= now);
    due && record.file().set_modified(now + interval).is_ok()
}

/// Whether a switch a command makes on the way may start for a connection
/// (`receive_service::switch_outdated_now`).
pub(crate) enum SwitchClaim {
    /// Another switch holds the endpoint record's lock.
    Underway,
    /// The endpoint record could not be locked.
    Unavailable(anyhow::Error),
    /// Held for this switch; `due` says whether commands may try again now
    /// (`claim_switch_attempt`).
    Claimed { lock: LockFile, due: bool },
}
pub(crate) fn claim_switch_now(control: &Path) -> SwitchClaim {
    let record = match lock_endpoint_record(control) {
        Ok(Some(record)) => record,
        Ok(None) => return SwitchClaim::Underway,
        Err(error) => return SwitchClaim::Unavailable(error),
    };
    let due = record
        .file()
        .metadata()
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|next| next <= std::time::SystemTime::now());
    SwitchClaim::Claimed { lock: record, due }
}

/// Remember whether the command explicitly selected a scope without touching
/// configuration or runtime state. Commands that never construct an eligible
/// local SSH connection must not depend on either location being accessible.
pub(crate) fn mark_explicit_scope(args: &mut Args) -> Result<()> {
    args.route.pscope_explicit = args.pscope.is_some();
    if args.pscope.is_some()
        && args
            .rsh
            .as_deref()
            .is_some_and(|rsh| !crate::conn::rsh_persists_connections(rsh))
    {
        bail!(
            "--pscope requires the default ssh or an --rsh ssh command without its own connection-sharing, forwarding, or debug logging options"
        );
    }
    Ok(())
}

/// Resolve persistence only for an implicit local SSH edge. Explicit scopes
/// are validated here, and the durable policy is read here. Local commands and
/// transports that do not use managed SSH avoid an unrelated state dependency.
pub(crate) fn scope_for_implicit_ssh(
    explicit_scope: Option<&Path>,
) -> Result<Option<CheckedScope>> {
    let domain = Domain::select(explicit_scope)?;
    if !domain.is_default() || domain.enabled()? {
        let path = match domain.explicit_path() {
            // Selecting an explicit scope has just validated it.
            Some(path) if path.join(crate::receive_service::CLOSING).exists() => {
                return Err(closing_scope_error(path))
            }
            Some(path) => path.to_path_buf(),
            None => domain.ensure_runtime()?,
        };
        Ok(Some(CheckedScope { domain, path }))
    } else {
        Ok(None)
    }
}

/// The control socket that a copy to this endpoint would use, if a connection
/// is open there now. Whoever only asks makes no scope and no record.
pub(crate) fn open_connection(
    user: Option<&str>,
    host: &str,
    port: Option<u16>,
) -> Result<Option<PathBuf>> {
    let domain = Domain::select(None)?;
    let scope = match domain.explicit_path() {
        // Selecting an explicit scope has just validated it.
        Some(scope) => scope.to_path_buf(),
        None if !domain.enabled()? => return Ok(None),
        None => {
            let scope = global_scope_path()?;
            if scope.symlink_metadata().is_err() {
                return Ok(None);
            }
            validate_scope(&scope)?;
            scope
        }
    };
    let socket = scope.join(endpoint_key(user, host, port, None));
    Ok(socket_is_ready(&socket)?.then_some(socket))
}

/// A scope this command has already checked, with [`Domain::select`] or
/// [`Domain::ensure_runtime`]: its directory and marker, and that it was not
/// closing. The command's
/// later steps use it rather than checking the same path again.
pub(crate) struct CheckedScope {
    domain: Domain,
    path: PathBuf,
}

impl CheckedScope {
    /// Select and check `scope` as an explicit `--pscope` would be.
    #[cfg(test)]
    pub(crate) fn check(scope: &Path) -> Result<Self> {
        scope_for_implicit_ssh(Some(scope))?.context("an explicit scope is always used")
    }

    pub(crate) fn domain(&self) -> &Domain {
        &self.domain
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// [`prepare_endpoint`] without checking the scope a second time.
    pub(crate) fn prepare_endpoint(
        &self,
        user: Option<&str>,
        host: &str,
        port: Option<u16>,
        ssh: Option<&SshOptions>,
    ) -> Result<PathBuf> {
        prepare_checked_endpoint(&self.path, user, host, port, ssh)
    }
}

/// OpenSSH expands percent tokens in control paths, including paths supplied
/// through `-S`. Double each percent byte so that expansion yields the literal,
/// byte-exact filesystem path. Keeping the path in an `OsString` also avoids
/// lossy UTF-8 conversion and makes whitespace one argv value rather than SSH
/// configuration syntax.
pub(crate) fn openssh_control_path(path: &Path) -> OsString {
    debug_assert!(validate_openssh_control_path(path).is_ok());
    let bytes = path.as_os_str().as_bytes();
    let mut escaped =
        Vec::with_capacity(bytes.len() + bytes.iter().filter(|&&b| b == b'%').count());
    for &byte in bytes {
        if byte == b'%' {
            escaped.push(b'%');
        }
        escaped.push(byte);
    }
    OsString::from_vec(escaped)
}

/// OpenSSH expands a leading `~` and `${ENV}` in `ControlPath` even when the
/// path is supplied as a separate `-S` argument. Those forms have no escaping
/// contract comparable to `%%`, so refuse them before creating or accepting a
/// control directory.
pub(crate) fn validate_openssh_control_path(path: &Path) -> Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.first() == Some(&b'~') || bytes.windows(2).any(|pair| pair == b"${") {
        bail!(
            "SSH control path {} contains OpenSSH expansion syntax; it may not begin with `~` or contain `${{`",
            path.display()
        );
    }
    Ok(())
}

/// OpenSSH binds a temporary name with a dot and 16 random characters
/// before linking the control socket into place (openssh-portable/mux.c).
/// Account for that name and the terminating NUL, not only the final path.
pub(crate) fn validate_openssh_socket_path(path: &Path) -> Result<()> {
    let address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    validate_openssh_socket_capacity(path, address.sun_path.len())
}

fn validate_openssh_socket_capacity(path: &Path, capacity: usize) -> Result<()> {
    validate_openssh_control_path(path)?;
    let limit = capacity - 18;
    if path.as_os_str().as_bytes().len() > limit {
        bail!(
            "SSH control socket path {} is too long (maximum {limit} bytes, including room for OpenSSH's temporary suffix); use a shorter XDG_RUNTIME_DIR or persistence scope",
            path.display()
        );
    }
    Ok(())
}

fn closing_scope_error(scope: &Path) -> anyhow::Error {
    let recovery = match scope.to_str() {
        Some(path) => format!(
            "finish its cleanup with `syq persist --pscope {} off`",
            shell_words::quote(path)
        ),
        None => "finish its cleanup by repeating `syq persist off` with the original `--pscope` argument".into(),
    };
    anyhow::anyhow!(
        "persistence scope is closing: {}; {recovery}",
        scope.display()
    )
}

/// Return the stable socket path for one endpoint and record enough metadata
/// for `persist status` and `persist off` to inspect or close it later.
pub(crate) fn prepare_endpoint(
    scope: &Path,
    user: Option<&str>,
    host: &str,
    port: Option<u16>,
    ssh: Option<&SshOptions>,
) -> Result<PathBuf> {
    validate_scope(scope)?;
    if scope.join(crate::receive_service::CLOSING).exists() {
        return Err(closing_scope_error(scope));
    }
    prepare_checked_endpoint(scope, user, host, port, ssh)
}

fn prepare_checked_endpoint(
    scope: &Path,
    user: Option<&str>,
    host: &str,
    port: Option<u16>,
    ssh: Option<&SshOptions>,
) -> Result<PathBuf> {
    let key = endpoint_key(user, host, port, ssh);
    let socket = scope.join(&key);
    validate_openssh_socket_path(&socket)?;
    let record_path = scope.join(format!("{key}.json"));
    let expected = EndpointRecord::new(user, host, port, ssh);
    // The record outlives the command, so after the first command to an
    // endpoint it is only read. Creation never replaces a record: a command
    // racing to create the same one reads the winner's.
    let actual = match read_endpoint_record_if_present(&record_path)? {
        Some(actual) => actual,
        None => {
            let mut record_bytes = serde_json::to_vec(&expected)?;
            record_bytes.push(b'\n');
            let created = crate::state_file::write_atomic(
                &record_path,
                &record_bytes,
                0o600,
                crate::state_file::Publish::NoClobber,
                crate::state_file::Durability::RenameOnly,
            )
            .with_context(|| format!("create endpoint record {}", record_path.display()))?;
            if created {
                expected.clone()
            } else {
                read_endpoint_record(&record_path)?
            }
        }
    };
    if actual != expected {
        bail!(
            "persistence scope endpoint-key collision at {}",
            record_path.display()
        );
    }

    // In this order: where there was none, another command may be making one.
    if socket.symlink_metadata().is_ok() && !socket_is_live(&socket) {
        remove_control_socket(&socket)?;
    }
    Ok(socket)
}

/// Remove the SSH control socket at `socket`, if there is one. Its master or
/// another command may remove it at the same moment.
fn remove_control_socket(socket: &Path) -> Result<()> {
    if socket
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_dir())
    {
        bail!(
            "refusing to remove unexpected directory at SSH control path {}",
            socket.display()
        );
    }
    match std::fs::remove_file(socket) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("remove SSH control socket {}", socket.display()))
        }
        _ => Ok(()),
    }
}

pub(crate) fn config_path() -> Option<PathBuf> {
    crate::user_dirs::config_dir().map(|root| root.join("syq").join(CONFIG_FILE))
}

fn read_global_config() -> Result<Option<PersistenceConfig>> {
    let Some(path) = config_path() else {
        return Ok(None);
    };
    let file = match crate::state_file::open_private(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ENOTDIR) => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("open {}", path.display()));
        }
    };
    let bytes = crate::state_file::read_open(
        file,
        &format_args!("persistence configuration {}", path.display()),
        MAX_CONFIG_BYTES,
        crate::state_file::FileRule::NoGroupOtherWrite,
    )?;
    let config: PersistenceConfig = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse persistence configuration {}", path.display()))?;
    Ok(Some(config))
}

/// The configuration holds one flag; the bound only stops a stray large
/// file from being read whole.
const MAX_CONFIG_BYTES: usize = 64 * 1024;

pub(crate) fn global_enabled() -> Result<bool> {
    Ok(read_global_config()?.is_some_and(|config| config.enabled))
}

fn global_config_bytes(enabled: bool) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(&PersistenceConfig { enabled })?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Whether the configuration already holds exactly what
/// [`write_global_config`] would write, with the mode it would set, so
/// rewriting and syncing it would change nothing.
fn global_config_is(enabled: bool) -> bool {
    let (Some(path), Ok(expected)) = (config_path(), global_config_bytes(enabled)) else {
        return false;
    };
    crate::state_file::read_private(
        &path,
        "persistence configuration",
        MAX_CONFIG_BYTES,
        crate::state_file::FileRule::Exact0600,
    )
    .is_ok_and(|bytes| bytes.as_deref() == Some(&expected[..]))
}

fn write_global_config(enabled: bool) -> Result<()> {
    let path = config_path()
        .context("cannot change persistence: no home directory or absolute XDG_CONFIG_HOME")?;
    let parent = path.parent().expect("configuration path has a parent");
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create configuration directory {}", parent.display()))?;
    let bytes = global_config_bytes(enabled)?;
    crate::state_file::write_atomic(
        &path,
        &bytes,
        0o600,
        crate::state_file::Publish::Replace,
        crate::state_file::Durability::FileSynced,
    )
    .with_context(|| format!("replace persistence configuration {}", path.display()))?;
    Ok(())
}

pub(crate) fn runtime_parent_path() -> PathBuf {
    match crate::user_dirs::runtime_dir() {
        Some(base) => socket_directory(base),
        None => login_parent_path(),
    }
}

/// Where the sockets of commands' own logins go: always the temporary
/// directory. The system deletes `XDG_RUNTIME_DIR` when the user logs out,
/// while a copy that goes on still needs its login.
pub(crate) fn login_parent_path() -> PathBuf {
    // Darwin's default TMPDIR is long enough that even the global
    // endpoint socket exceeds sun_path once OpenSSH adds its suffix.
    // This parent is still checked for ownership, mode and symlinks.
    socket_directory(if cfg!(target_os = "macos") {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    })
}

fn socket_directory(base: PathBuf) -> PathBuf {
    base.join(format!("syq-persist-{}", unsafe { libc::geteuid() }))
}

fn global_scope_path() -> Result<PathBuf> {
    Ok(runtime_parent_path().join("global"))
}

pub(crate) fn is_global_scope(scope: &Path) -> Result<bool> {
    let candidate = std::fs::metadata(scope)
        .with_context(|| format!("inspect persistence scope {}", scope.display()))?;
    // An unrelated unavailable default location cannot block an explicit domain.
    let Ok(global) = std::fs::metadata(global_scope_path()?) else {
        return Ok(false);
    };
    Ok((candidate.dev(), candidate.ino()) == (global.dev(), global.ino()))
}

pub(crate) fn ensure_runtime_parent() -> Result<PathBuf> {
    ensure_socket_directory(runtime_parent_path())
}

pub(crate) fn ensure_login_parent() -> Result<PathBuf> {
    let path = login_parent_path();
    // ssh does not always run in the current directory.
    anyhow::ensure!(path.is_absolute(), "{} is relative", path.display());
    ensure_socket_directory(path)
}

fn ensure_socket_directory(path: PathBuf) -> Result<PathBuf> {
    validate_openssh_control_path(&path)?;
    if let Err(error) = secure_directory(&path, true, true) {
        return Err(held_by_another_user(&path, unsafe { libc::geteuid() }).unwrap_or(error));
    }
    Ok(path)
}

/// Without XDG_RUNTIME_DIR the runtime directory's name is predictable, so
/// another user can create it first, as a directory or a link. Say who did
/// and how to get around it.
fn held_by_another_user(path: &Path, uid: u32) -> Option<anyhow::Error> {
    let owner = std::fs::symlink_metadata(path).ok()?.uid();
    if owner == uid {
        return None;
    }
    Some(anyhow::anyhow!(
        "{} belongs to another user (uid {owner}), so syq cannot keep persistent connections there; ask that user or an administrator to remove it, or set XDG_RUNTIME_DIR to a short private directory of your own",
        path.display()
    ))
}

fn ensure_global_scope() -> Result<PathBuf> {
    let parent = ensure_runtime_parent()?;
    let scope = parent.join("global");
    initialize_scope(&scope)?;
    Ok(scope)
}

fn create_ephemeral_scope() -> Result<PathBuf> {
    let parent = ensure_runtime_parent()?;
    let temporary = tempfile::Builder::new()
        .prefix("domain-")
        .tempdir_in(&parent)
        .with_context(|| format!("create persistence scope in {}", parent.display()))?;
    // Validate while TempDir still owns cleanup of a rejected scope.
    initialize_scope(temporary.path())?;
    let scope = temporary.keep();
    if scope.as_os_str().as_bytes().contains(&b'\n') {
        let _ = std::fs::remove_file(scope.join(SCOPE_MARKER));
        let _ = std::fs::remove_dir(&scope);
        bail!("persistence scope path contains a newline and cannot be returned safely");
    }
    Ok(scope)
}

pub(crate) fn initialize_scope(scope: &Path) -> Result<()> {
    // The socket path check covers `validate_openssh_control_path(scope)`,
    // and the tightened directory passes `validate_scope`'s directory rule,
    // so only the marker is left to check.
    validate_openssh_socket_path(&scope.join(endpoint_key(None, "", None, None)))?;
    let directory = secure_directory(scope, true, true)?;
    match open_marker(scope) {
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            create_marker(&directory, scope)?;
            validate_marker(open_marker(scope)?, scope)
        }
        marker => validate_marker(marker?, scope),
    }
}

/// Publish the marker whole, unless one is already there, so that a
/// command creating the same scope at the same time never reads it partly
/// written.
fn create_marker(directory: &File, scope: &Path) -> Result<()> {
    crate::state_file::write_atomic_at(
        directory,
        OsStr::new(SCOPE_MARKER),
        SCOPE_MARKER_CONTENT,
        0o600,
        crate::state_file::Publish::NoClobber,
        crate::state_file::Durability::RenameOnly,
    )
    .with_context(|| format!("create scope marker {}", scope.join(SCOPE_MARKER).display()))?;
    Ok(())
}

pub(crate) fn validate_scope(scope: &Path) -> Result<()> {
    validate_openssh_control_path(scope)?;
    secure_directory(scope, false, false)?;
    validate_marker(open_marker(scope)?, scope)
}

fn open_marker(scope: &Path) -> Result<File> {
    let marker_path = scope.join(SCOPE_MARKER);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&marker_path)
        .with_context(|| {
            format!(
                "open persistence scope marker {} (is this a path printed by `syq persist on --ephemeral`?)",
                marker_path.display()
            )
        })
}

fn validate_marker(mut marker: File, scope: &Path) -> Result<()> {
    let marker_path = scope.join(SCOPE_MARKER);
    let metadata = marker.metadata()?;
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
        bail!(
            "persistence scope marker {} must be a regular file owned by the current user",
            marker_path.display()
        );
    }
    let mut content = Vec::new();
    marker.read_to_end(&mut content)?;
    if content != SCOPE_MARKER_CONTENT {
        bail!("invalid persistence scope marker {}", marker_path.display());
    }
    Ok(())
}

/// Open and validate a directory without following a final-component symlink.
/// Only internally selected directories are permission-tightened; an explicit
/// `--pscope` that is too broad is refused without modifying it.
fn secure_directory(path: &Path, create: bool, tighten: bool) -> Result<File> {
    let rule = if tighten {
        crate::state_file::DirRule::Tighten
    } else {
        crate::state_file::DirRule::NoGroupOther
    };
    match crate::state_file::open_private_dir(path, "persistence directory", create, rule)? {
        Some(directory) => Ok(directory),
        None => Err(std::io::Error::from(std::io::ErrorKind::NotFound)).with_context(|| {
            format!(
                "open persistence directory {} (symlinks are refused)",
                path.display()
            )
        }),
    }
}

/// An `--rsh` ssh command's options select a separate connection, so a login
/// made with one key, jump host, or configuration is never reused by a command
/// that asked for another. Without them the key is unchanged.
fn endpoint_key(
    user: Option<&str>,
    host: &str,
    port: Option<u16>,
    ssh: Option<&SshOptions>,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(user.unwrap_or("").as_bytes());
    hasher.update(b"@");
    hasher.update(host.as_bytes());
    if let Some(port) = port {
        hasher.update(b":");
        hasher.update(port.to_be_bytes());
    }
    if let Some(ssh) = ssh {
        hasher.update(b"\0ssh-options");
        if let Some(directory) = &ssh.directory {
            hasher.update(b"\0directory");
            hasher.update((directory.len() as u64).to_be_bytes());
            hasher.update(directory.as_bytes());
        }
        for option in &ssh.options {
            hasher.update((option.len() as u64).to_be_bytes());
            hasher.update(option.as_bytes());
        }
    }
    let digest = hasher.finalize();
    let mut name = String::from("cm-");
    for byte in &digest[..8] {
        name.push_str(&format!("{byte:02x}"));
    }
    name
}

fn read_endpoint_record(path: &Path) -> Result<EndpointRecord> {
    let file = crate::state_file::open_private(path)
        .with_context(|| format!("open endpoint record {}", path.display()))?;
    parse_endpoint_record(path, file)
}

fn read_endpoint_record_if_present(path: &Path) -> Result<Option<EndpointRecord>> {
    match crate::state_file::open_private(path) {
        Ok(file) => parse_endpoint_record(path, file).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("open endpoint record {}", path.display()))
        }
    }
}

fn parse_endpoint_record(path: &Path, file: File) -> Result<EndpointRecord> {
    let bytes = crate::state_file::read_open(
        file,
        &format_args!("endpoint record {}", path.display()),
        MAX_ENDPOINT_RECORD,
        crate::state_file::FileRule::Owned,
    )?;
    let record: EndpointRecord = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse endpoint record {}", path.display()))?;
    Ok(record)
}

/// Endpoint records are a few hundred bytes; cleanup reads them with the
/// same bound.
pub(crate) const MAX_ENDPOINT_RECORD: usize = 128 * 1024;

fn record_key(name: &OsStr) -> Option<&str> {
    let name = name.to_str()?;
    let key = name.strip_suffix(".json")?;
    valid_endpoint_key(key).then_some(key)
}

fn valid_endpoint_key(name: &str) -> bool {
    name.len() == 19
        && name.starts_with("cm-")
        && name[3..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn scope_records(scope: &Path) -> Result<Vec<(String, EndpointRecord)>> {
    validate_scope(scope)?;
    let mut records = Vec::new();
    for entry in std::fs::read_dir(scope)
        .with_context(|| format!("read persistence scope {}", scope.display()))?
    {
        let entry = entry?;
        if let Some(key) = record_key(&entry.file_name()) {
            let record = read_endpoint_record(&entry.path())?;
            let expected_key = endpoint_key(
                record.user.as_deref(),
                &record.host,
                record.port,
                record.ssh().as_ref(),
            );
            if key != expected_key {
                bail!(
                    "endpoint record {} does not match its recorded endpoint {}",
                    entry.path().display(),
                    record.label()
                );
            }
            records.push((key.to_owned(), record));
        }
    }
    records.sort_by(|left, right| left.1.label().cmp(&right.1.label()));
    Ok(records)
}

/// Inspect only existing, owned scopes; status must not enable persistence.
pub(crate) fn receiving_controls(domain: &Domain) -> Result<Vec<PathBuf>> {
    let scope = domain.runtime_path();
    match scope.symlink_metadata() {
        Ok(_) => Ok(scope_records(&scope)?
            .into_iter()
            .map(|(key, _)| scope.join(key))
            .collect()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

fn socket_is_live(path: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

/// A fast local readiness check, without spawning SSH or waiting for a full
/// listen queue. An explicit busy error is not evidence that a socket is
/// stale, so native cleanup keeps its separate predicate above. Some systems
/// (including Darwin) report refused for both full and abandoned sockets.
pub(crate) fn socket_is_ready(path: &Path) -> std::io::Result<bool> {
    match connect_without_waiting(path) {
        Ok(_) => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn connect_without_waiting(path: &Path) -> std::io::Result<socket2::Socket> {
    let socket = crate::process::with_inheritance_guard(|| {
        socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
    })?;
    socket.set_nonblocking(true)?;
    socket.connect(&socket2::SockAddr::unix(path)?)?;
    Ok(socket)
}

/// How many clients are connected to the OpenSSH master listening at
/// `control`: one for each session running through it, and for a moment
/// each `-O` request. None where this cannot be told: everywhere but Linux,
/// and where the kernel does not report its Unix sockets (`sock_diag`).
/// Looking does not touch the master, so it neither counts itself nor
/// resets the master's own idle timer.
///
/// The kernel reports each socket's address as it is, so another account's
/// socket names cannot pose as rows of someone else's, as they could in the
/// text of `/proc/net/unix`; and the file each is bound to, so one bound to
/// the same name elsewhere, as in another mount namespace, does not count.
pub(crate) fn mux_clients(control: &Path) -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let metadata = std::fs::symlink_metadata(control).ok()?;
        let file = Bound {
            major: libc::major(metadata.dev()),
            minor: libc::minor(metadata.dev()),
            inode: metadata.ino() as u32,
        };
        let control = control.as_os_str().as_bytes();
        let (mut clients, mut listening) = (0, false);
        unix_stream_sockets(|state, path, bound| {
            match mux_socket(state, path, bound == Some(file), control) {
                Some(MuxSocket::Client) => clients += 1,
                Some(MuxSocket::Listener) => listening = true,
                None => {}
            }
        })?;
        // Without the master listening, its clients are not known either,
        // as where the kernel shows another network namespace's sockets.
        listening.then_some(clients)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = control;
        None
    }
}

/// The file a Unix socket is bound to, as `sock_diag` reports it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Bound {
    major: u32,
    minor: u32,
    inode: u32,
}

/// A Unix stream socket's state as `sock_diag` reports it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const TCP_ESTABLISHED: u8 = 1;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const TCP_LISTEN: u8 = 10;

/// Call `each` with the state and bound address of every connected or
/// listening Unix stream socket, as the kernel's `sock_diag` lists them;
/// None if it cannot.
#[cfg(target_os = "linux")]
fn unix_stream_sockets(mut each: impl FnMut(u8, &[u8], Option<Bound>)) -> Option<()> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    const NETLINK_SOCK_DIAG: libc::c_int = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const UDIAG_SHOW_NAME: u32 = 1;
    const UDIAG_SHOW_VFS: u32 = 2;
    const UNIX_DIAG_VFS: u16 = 1;
    const UNIX_DIAG_NAME: u16 = 0;
    const NLMSG_HEADER: usize = 16;
    const DIAG_MESSAGE: usize = 16;
    let socket = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if socket < 0 {
        return None;
    }
    let socket = unsafe { OwnedFd::from_raw_fd(socket) };
    // nlmsghdr, then unix_diag_req.
    let mut request = Vec::with_capacity(NLMSG_HEADER + 24);
    request.extend_from_slice(&40u32.to_ne_bytes());
    request.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request.extend_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    request.extend_from_slice(&1u32.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&[libc::AF_UNIX as u8, 0, 0, 0]);
    let states = (1u32 << TCP_ESTABLISHED) | (1u32 << TCP_LISTEN);
    request.extend_from_slice(&states.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&(UDIAG_SHOW_NAME | UDIAG_SHOW_VFS).to_ne_bytes());
    request.extend_from_slice(&[0; 8]);
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
            (&address as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent != request.len() as isize {
        return None;
    }
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let received = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
            )
        };
        if received <= 0 {
            return None;
        }
        let mut messages = &buffer[..received as usize];
        while messages.len() >= NLMSG_HEADER {
            let length = u32::from_ne_bytes(messages[0..4].try_into().ok()?) as usize;
            let kind = u16::from_ne_bytes(messages[4..6].try_into().ok()?);
            if length < NLMSG_HEADER || length > messages.len() {
                return None;
            }
            match kind as libc::c_int {
                libc::NLMSG_DONE => return Some(()),
                libc::NLMSG_ERROR => return None,
                _ => {}
            }
            let body = &messages[NLMSG_HEADER..length];
            if body.len() >= DIAG_MESSAGE && body[1] == libc::SOCK_STREAM as u8 {
                let state = body[2];
                let (mut name, mut bound) = (None, None);
                let mut attributes = &body[DIAG_MESSAGE..];
                while attributes.len() >= 4 {
                    let size = u16::from_ne_bytes([attributes[0], attributes[1]]) as usize;
                    let kind = u16::from_ne_bytes([attributes[2], attributes[3]]);
                    if size < 4 || size > attributes.len() {
                        break;
                    }
                    let value = &attributes[4..size];
                    if kind == UNIX_DIAG_NAME {
                        // A path name ends at its first NUL, if any.
                        name = Some(value.split(|byte| *byte == 0).next().unwrap_or(value));
                    } else if kind == UNIX_DIAG_VFS && value.len() >= 8 {
                        // unix_diag_vfs: inode, then the kernel's device
                        // number, its major above its 20 minor bits.
                        let inode = u32::from_ne_bytes(value[0..4].try_into().ok()?);
                        let device = u32::from_ne_bytes(value[4..8].try_into().ok()?);
                        bound = Some(Bound {
                            major: device >> 20,
                            minor: device & 0xfffff,
                            inode,
                        });
                    }
                    attributes = attributes.get((size + 3) & !3..).unwrap_or(&[]);
                }
                if let Some(name) = name {
                    each(state, name, bound);
                }
            }
            let aligned = (length + 3) & !3;
            messages = messages.get(aligned..).unwrap_or(&[]);
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
enum MuxSocket {
    Listener,
    Client,
}

/// What a Unix stream socket in `state` bound to `path` is to the OpenSSH
/// master at `control`: its listening socket, a connection it accepted, or
/// neither. `at_control` says whether it is bound to the file at `control`. OpenSSH binds its listener to `control` followed by a dot and
/// 16 random letters and digits, then renames it to `control`; a connection
/// the listener accepts carries the bound address.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn mux_socket(state: u8, path: &[u8], at_control: bool, control: &[u8]) -> Option<MuxSocket> {
    let named = path == control
        || path.strip_prefix(control).is_some_and(|rest| {
            rest.len() == 17 && rest[0] == b'.' && rest[1..].iter().all(u8::is_ascii_alphanumeric)
        });
    let bound_by_ssh = at_control && named;
    match state {
        _ if !bound_by_ssh => None,
        TCP_LISTEN => Some(MuxSocket::Listener),
        TCP_ESTABLISHED => Some(MuxSocket::Client),
        _ => None,
    }
}

#[derive(Serialize)]
struct ConnectionStatus {
    endpoint: String,
    /// The `--rsh` ssh command's own options for this connection, and the
    /// directory a local command among them runs in.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ssh_options: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_options_directory: Option<String>,
    state: String,
    ssh_connected: bool,
    receiving_enabled: Option<bool>,
    receiving_name: Option<String>,
    receiving_profiles: Vec<crate::receive_service::NamedConnection>,
    receiving: Option<crate::receive_service::ConnectionState>,
    /// The receiving service's build, when it is running.
    #[serde(skip_serializing_if = "Option::is_none")]
    receiving_build: Option<String>,
    /// Its switch to a new build, while waiting for one or after one failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    receiving_switch: Option<crate::receive_service::switch::Report>,
    #[serde(skip)]
    receiving_note: Option<String>,
    session_pool: bool,
}

fn print_scope_status(domain: &Domain, json: bool) -> Result<()> {
    let scope_path = domain.runtime_path();
    let scope = scope_path.as_path();
    let kind = if domain.is_default() {
        "global"
    } else {
        "ephemeral"
    };
    let records = scope_records(scope)?;
    let receiving_setting = crate::receive_service::enabled_servers(domain);
    let receiving_error = receiving_setting
        .as_ref()
        .err()
        .map(|error| format!("{error:#}"));
    let receiving_servers = receiving_setting.ok();
    let mut connections = Vec::new();
    for (key, record) in records {
        // Receiving connects with plain ssh, so it never serves a connection
        // opened with other ssh options.
        let receiving_enabled = receiving_servers
            .as_ref()
            .filter(|_| record.ssh().is_none())
            .map(|profiles| {
                profiles
                    .iter()
                    .any(|servers| servers.is_empty() || servers.contains(&record.label()))
            });
        let control = scope.join(&key);
        let ssh_live = socket_is_live(&control);
        let receiving = crate::receive_service::connection_status(&control);
        let state = match &receiving {
            _ if receiving_error.is_some() => "failed",
            Some(receiving) if receiving_enabled == Some(true) => {
                if receiving.connection.phase == "online" {
                    "ready"
                } else {
                    &receiving.connection.phase
                }
            }
            _ if receiving_enabled == Some(true) => "inactive",
            _ if ssh_live => "ready",
            _ => "inactive",
        };
        let receiving_note = receiving
            .as_ref()
            .filter(|receiving| !receiving.older)
            .and_then(|receiving| {
                crate::receive_service::build_note(
                    &receiving.build,
                    receiving.started_from.as_deref(),
                    receiving.switch.as_ref(),
                    &receiving.busy,
                    Some(&record.label()),
                    &crate::receive_service::connect_command(
                        &record.label(),
                        domain.explicit_path(),
                    ),
                    true,
                )
            });
        connections.push(ConnectionStatus {
            receiving_build: receiving.as_ref().map(|s| s.build.clone()),
            receiving_switch: receiving.as_ref().and_then(|s| s.switch.clone()),
            receiving_note,
            endpoint: record.label(),
            ssh_options: record.ssh_options.clone(),
            ssh_options_directory: record.ssh_options_directory.clone(),
            state: state.to_owned(),
            ssh_connected: ssh_live,
            receiving_enabled,
            receiving_name: receiving.as_ref().map(|s| s.name.clone()),
            receiving: receiving.as_ref().map(|s| s.connection.clone()),
            receiving_profiles: receiving.map(|s| s.profiles).unwrap_or_default(),
            session_pool: crate::session_pool::is_running(&control),
        });
    }
    let authorized_ssh = crate::destination::ssh::persistent::status(domain)?;
    // The local SSH authorization provider, when it runs another build or is
    // switching to a new one.
    let provider = crate::receive_service::provider::snapshot(domain)
        .ok()
        .flatten()
        .filter(|provider| provider.build != crate::identity::build() || provider.switch.is_some());
    if json {
        crate::output::command_println!(
            "{}",
            serde_json::json!({
                "enabled": domain.enabled()?,
                "scope": scope, "connections": connections, "receiving_error": receiving_error,
                "authorized_ssh": authorized_ssh.rows,
                "authorized_ssh_errors": authorized_ssh.errors,
                "provider": provider.as_ref().map(|provider| serde_json::json!({
                    "build": provider.build, "switch": provider.switch,
                })),
            })
        );
        anyhow::ensure!(
            authorized_ssh.errors.is_empty(),
            "{}",
            authorized_ssh.errors.join("; ")
        );
        return Ok(());
    }
    crate::output::command_human_stdout!("scope ({kind}): {}", scope.display());
    if let Some(error) = &receiving_error {
        crate::output::command_human_stdout!("Receiving configuration failed: {error}");
    }
    crate::output::command_human_stdout!("connections: {}", connections.len());
    crate::destination::ssh::persistent::print_status(&authorized_ssh.rows);
    for connection in connections {
        let mut line = format!("  {}", connection.endpoint);
        if !connection.ssh_options.is_empty() {
            line.push_str(&format!(
                " (ssh options: {}",
                shell_words::join(&connection.ssh_options)
            ));
            if let Some(directory) = &connection.ssh_options_directory {
                line.push_str(&format!("; run in {directory}"));
            }
            line.push(')');
        }
        line.push_str(&format!("  {}", connection.state));
        if connection.receiving_enabled == Some(false) {
            line.push_str(" (receiving disabled)");
        } else if let Some(name) = connection
            .receiving_name
            .as_deref()
            .filter(|name| !name.is_empty())
        {
            line.push_str(&format!(" (receiving as @{name})"));
        }
        if let Some(error) = connection
            .receiving
            .as_ref()
            .and_then(|state| state.error.as_deref())
        {
            line.push_str(&format!(": {error}"));
        }
        for profile in &connection.receiving_profiles {
            line.push_str(&format!("; @{} {}", profile.name, profile.connection.phase));
            if let Some(error) = &profile.connection.error {
                line.push_str(&format!(": {error}"));
            }
        }
        if let Some(note) = &connection.receiving_note {
            line.push_str(&format!("; receiving {note}"));
        }
        // Only a copy with the same --rsh options reopens such a connection.
        if connection.state == "inactive" && connection.ssh_options.is_empty() {
            line.push_str(&format!(
                "; run syq persist connect {}",
                shell_words::quote(&connection.endpoint)
            ));
            if kind != "global" {
                line.push_str(&format!(
                    " --pscope {}",
                    shell_words::quote(&scope.to_string_lossy())
                ));
            }
        }
        crate::output::command_human_stdout!("{line}");
    }
    if let Some(provider) = provider {
        let mut fix = "syq persist receive on".to_owned();
        if kind != "global" {
            fix.push_str(&format!(
                " --pscope {}",
                shell_words::quote(&scope.to_string_lossy())
            ));
        }
        if let Some(note) = crate::receive_service::build_note(
            &provider.build,
            provider.started_from.as_deref(),
            provider.switch.as_ref(),
            &provider.busy(),
            None,
            &fix,
            false,
        ) {
            crate::output::command_human_stdout!("  local SSH provider: {note}");
        }
    }
    anyhow::ensure!(
        authorized_ssh.errors.is_empty(),
        "{}",
        authorized_ssh.errors.join("; ")
    );
    Ok(())
}

fn mark_closing(scope: &Path) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(scope.join(crate::receive_service::CLOSING))?;
    Ok(())
}

const DOMAIN_SETTINGS: &[&str] = &[
    "auth-from.json",
    "receive.json",
    "receive.lock",
    "account-permissions-v1.json",
    "account-permissions-v1.lock",
    crate::receive_approval::provider_accounts::STATE_FILE,
    crate::receive_approval::provider_accounts::LOCK_FILE,
    crate::receive_service::provider::SOCKET_FILE,
    crate::receive_service::provider::LOCK_FILE,
];

/// How long persistence shutdown waits for `ssh -O exit` to ask an OpenSSH
/// master to exit before terminating the client process and reporting failure.
const MASTER_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
const MASTER_EXIT_OUTPUT_LIMIT: usize = 16 * 1024;

fn close_scope(scope: &Path) -> Result<()> {
    close_scope_with_timeout(scope, MASTER_EXIT_TIMEOUT)
}

fn close_scope_with_timeout(scope: &Path, master_exit_timeout: Duration) -> Result<()> {
    let records = scope_records(scope)?;
    let closing = scope.join(crate::receive_service::CLOSING);
    mark_closing(scope)?;
    // Unknown or damaged auxiliary state must not keep known connections alive.
    // Validate all entries before deleting anything, but stop every known owner
    // first even if one service has already failed.
    let mut failures = Vec::new();
    for (key, record) in &records {
        let socket = scope.join(key);
        for result in [
            crate::receive_service::stop(&socket),
            crate::session_pool::stop(&socket),
        ] {
            if let Err(error) = result {
                failures.push(format!("{}: {error:#}", record.label()));
            }
        }
        if socket_is_live_or_busy(&socket) {
            if let Err(error) = close_master_with_timeout(&socket, record, master_exit_timeout) {
                failures.push(format!("{}: {error:#}", record.label()));
            }
        }
    }
    anyhow::ensure!(failures.is_empty(), "{}", failures.join("; "));
    let record_keys: std::collections::HashSet<&str> =
        records.iter().map(|(key, _)| key.as_str()).collect();
    let mut temporaries = Vec::new();
    for entry in std::fs::read_dir(scope)? {
        let entry = entry?;
        let name = entry.file_name();
        // A writer killed before publishing leaves its temporary file; the
        // scope is closing, so nothing will publish it.
        if crate::state_file::is_own_temp_name(&name) && entry.file_type()?.is_file() {
            temporaries.push(entry.path());
            continue;
        }
        if name == OsStr::new(SCOPE_MARKER)
            || name == OsStr::new(crate::receive_service::CLOSING)
            || record_key(&name).is_some()
            || DOMAIN_SETTINGS
                .iter()
                .any(|setting| name == OsStr::new(setting))
        {
            continue;
        }
        if let Some(name) = name.to_str() {
            if valid_endpoint_key(name) && record_keys.contains(name) {
                continue;
            }
        }
        if let Some(owner) = crate::session_pool::owned_name(name.as_bytes())
            .or_else(|| crate::receive_service::owned_name(name.as_bytes()))
            .and_then(|owner| std::str::from_utf8(owner).ok())
        {
            if valid_endpoint_key(owner) && record_keys.contains(owner) {
                continue;
            }
        }
        bail!(
            "refusing to remove persistence scope {} because it contains unrecognized entry {:?}",
            scope.display(),
            name
        );
    }

    for path in temporaries {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("remove temporary file {}", path.display()))
            }
        }
    }
    for (key, _) in records {
        remove_control_socket(&scope.join(&key))?;
        let record_path = scope.join(format!("{key}.json"));
        std::fs::remove_file(&record_path)
            .with_context(|| format!("remove endpoint record {}", record_path.display()))?;
    }
    for name in DOMAIN_SETTINGS {
        match std::fs::remove_file(scope.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("remove scope setting {name}"));
            }
        }
    }
    std::fs::remove_file(closing)?;
    std::fs::remove_file(scope.join(SCOPE_MARKER))
        .with_context(|| format!("remove persistence marker from {}", scope.display()))?;
    std::fs::remove_dir(scope)
        .with_context(|| format!("remove persistence scope {}", scope.display()))?;
    Ok(())
}

/// Non-blocking liveness probe for shutdown: treats a full accept queue
/// (`WouldBlock` / `EINPROGRESS`) as live so an unresponsive master whose
/// backlog is full cannot block `close_scope` before the bounded shutdown runs.
fn socket_is_live_or_busy(path: &Path) -> bool {
    match socket_is_ready(path) {
        Ok(ready) => ready,
        Err(error) => {
            error.kind() == std::io::ErrorKind::WouldBlock
                || error.raw_os_error() == Some(libc::EINPROGRESS)
        }
    }
}

fn close_master_with_timeout(
    socket: &Path,
    record: &EndpointRecord,
    timeout: Duration,
) -> Result<()> {
    let mut command = master_exit_command(socket, record);
    let deadline = Instant::now() + timeout;
    let output = crate::process::capture_output_bounded(
        "SSH master shutdown",
        &mut command,
        deadline,
        &|| false,
        MASTER_EXIT_OUTPUT_LIMIT,
    )
    .with_context(|| format!("ask SSH master for {} to exit", record.label()))?;
    if output.status.success() || !socket_is_live_or_busy(socket) {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    bail!(
        "SSH master for {} refused to exit ({}): {}",
        record.label(),
        output.status,
        stderr.trim()
    )
}

fn master_exit_command(socket: &Path, record: &EndpointRecord) -> Command {
    let mut command = Command::new("ssh");
    command
        .arg("-S")
        .arg(openssh_control_path(socket))
        .args(["-O", "exit"]);
    if let Some(user) = &record.user {
        command.args(["-l", user]);
    }
    if let Some(port) = record.port {
        command.args(["-p", &port.to_string()]);
    }
    command.arg("--").arg(&record.host);
    command
}

pub(crate) fn command_for_help() -> clap::Command {
    let mut command = crate::help::configure(PersistCommand::command().bin_name("syq persist"));
    // Help and completion inspect child commands independently of parsing.
    // Propagate the shared domain selector before a child is extracted.
    command.build();
    command
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Only connected sockets bound at the control path, or OpenSSH's
    /// temporary name for it, are clients; its listener is the master; a
    /// name that merely begins the same way is neither.
    #[test]
    fn mux_sockets_are_named_exactly_for_the_control_path() {
        let control = b"/run/s/cm-1";
        let socket = |state, path: &[u8]| mux_socket(state, path, true, control);
        assert_eq!(socket(TCP_ESTABLISHED, control), Some(MuxSocket::Client));
        assert_eq!(
            socket(TCP_ESTABLISHED, b"/run/s/cm-1.AbCdEfGh01234567"),
            Some(MuxSocket::Client)
        );
        assert_eq!(
            socket(TCP_LISTEN, b"/run/s/cm-1.AbCdEfGh01234567"),
            Some(MuxSocket::Listener)
        );
        for other in [
            &b"/run/s/cm-1.pool"[..],
            b"/run/s/cm-12",
            b"/run/s/cm-1 x",
            b"",
        ] {
            assert_eq!(socket(TCP_ESTABLISHED, other), None);
        }
        assert_eq!(socket(7, control), None);
        // The same name bound to another file, as in another mount
        // namespace, is neither.
        assert_eq!(mux_socket(TCP_ESTABLISHED, control, false, control), None);
        assert_eq!(mux_socket(TCP_LISTEN, control, false, control), None);
        assert_eq!(
            mux_socket(
                TCP_ESTABLISHED,
                b"/run/s/cm-1.AbCdEfGh01234567",
                false,
                control
            ),
            None
        );
    }

    /// As OpenSSH does: bind a temporary name, link the control path to
    /// it, and remove the temporary name. Each accepted client counts
    /// until it ends.
    #[cfg(target_os = "linux")]
    #[test]
    fn mux_clients_counts_live_connections_to_an_openssh_style_listener() {
        let directory = crate::test_support::short_tempdir().unwrap();
        let control = directory.path().join("cm-test");
        let temporary = directory.path().join("cm-test.Ab3dEfGh0123456z");
        let listener = std::os::unix::net::UnixListener::bind(&temporary).unwrap();
        std::fs::hard_link(&temporary, &control).unwrap();
        std::fs::remove_file(&temporary).unwrap();
        assert_eq!(mux_clients(&control), Some(0));
        let first = std::os::unix::net::UnixStream::connect(&control).unwrap();
        let _second = std::os::unix::net::UnixStream::connect(&control).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let (_also, _) = listener.accept().unwrap();
        assert_eq!(mux_clients(&control), Some(2));
        drop((first, accepted));
        assert_eq!(mux_clients(&control), Some(1));
        // Another account's sockets whose names hold what would read as
        // rows for this control path in /proc/net/unix count for nothing.
        let mut posing = Vec::new();
        for (index, state) in ["03", "03", "01"].into_iter().enumerate() {
            let row = format!("p{index}\n0: 2 0 0 0001 {state} 9 {}", control.display());
            let name = directory.path().join(row);
            std::fs::create_dir_all(name.parent().unwrap()).unwrap();
            let listener = std::os::unix::net::UnixListener::bind(&name).unwrap();
            posing.push(std::os::unix::net::UnixStream::connect(&name).unwrap());
            posing.push(listener.accept().unwrap().0);
        }
        assert_eq!(mux_clients(&control), Some(1));
        // Without its listener, the kernel's list says nothing.
        drop(listener);
        assert_eq!(mux_clients(&control), None);
        assert_eq!(mux_clients(&directory.path().join("cm-other")), None);
    }

    #[test]
    fn closing_scope_removes_linked_preferences_without_removing_the_target() {
        let root = crate::test_support::short_tempdir().unwrap();
        let scope = root.path().join("scope");
        initialize_scope(&scope).unwrap();
        let target = root.path().join("saved.json");
        std::fs::write(&target, br#"{"default":"ssh"}"#).unwrap();
        std::os::unix::fs::symlink(&target, scope.join("auth-from.json")).unwrap();
        close_scope(&scope).unwrap();
        assert!(!scope.exists());
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"default":"ssh"}"#);
    }

    #[test]
    fn runtime_directory_held_by_another_user_names_them_and_the_way_out() {
        let root = crate::test_support::short_tempdir().unwrap();
        let path = root.path().join("syq-persist-test");
        // The test's own files stand for another user's: `held_by_another_user`
        // is asked on behalf of a different uid.
        let owner = unsafe { libc::geteuid() };
        let other = owner.wrapping_add(1);
        assert!(held_by_another_user(&path, other).is_none());
        for link in [false, true] {
            if link {
                std::os::unix::fs::symlink(root.path(), &path).unwrap();
            } else {
                std::fs::create_dir(&path).unwrap();
            }
            assert!(held_by_another_user(&path, owner).is_none());
            let message = held_by_another_user(&path, other).unwrap().to_string();
            assert!(
                message.contains(&format!("another user (uid {owner})")),
                "{message}"
            );
            assert!(message.contains("XDG_RUNTIME_DIR"), "{message}");
            if link {
                std::fs::remove_file(&path).unwrap();
            } else {
                std::fs::remove_dir(&path).unwrap();
            }
        }
    }

    #[test]
    fn control_socket_budget_includes_openssh_temporary_suffix() {
        let reported = Path::new(
            "/var/folders/bb/zjydfp6x4zsbx55jb_zqhksr0000gn/T/syq-persist-501/global/cm-0123456789abcdef",
        );
        assert_eq!(reported.as_os_str().len(), 91);
        for capacity in [104, 108] {
            assert!(validate_openssh_socket_capacity(reported, capacity).is_err());
            let fits = "/".to_owned() + &"x".repeat(capacity - 19);
            assert!(validate_openssh_socket_capacity(Path::new(&fits), capacity).is_ok());
            assert!(validate_openssh_socket_capacity(Path::new(&(fits + "x")), capacity).is_err());
        }
    }

    #[test]
    fn approved_records_preserve_v0_7_1_json_and_endpoint_keys() {
        // Unchanged released v0.7.1 EndpointRecord representation and key algorithm.
        const FIXTURE: &str = r#"{"user":"alice","host":"example","port":2222}"#;
        const KEY: &str = "cm-4adf1f61aa19aead";
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("approved-fixture");
        initialize_scope(&scope).unwrap();
        let path = scope.join(format!("{KEY}.json"));
        std::fs::write(&path, FIXTURE).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let records = scope_records(&scope).unwrap();
        assert_eq!(records[0].0, KEY);
        assert_eq!(serde_json::to_string(&records[0].1).unwrap(), FIXTURE);
        let socket = prepare_endpoint(&scope, Some("alice"), "example", Some(2222), None).unwrap();
        assert_eq!(socket.file_name().unwrap(), KEY);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), FIXTURE);
        close_scope(&scope).unwrap();
    }

    #[test]
    fn endpoint_records_are_stable_and_inactive_scopes_close_cleanly() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("scope");
        initialize_scope(&scope).unwrap();
        let first = prepare_endpoint(&scope, Some("alice"), "example", None, None).unwrap();
        let same = prepare_endpoint(&scope, Some("alice"), "example", None, None).unwrap();
        let alternate =
            prepare_endpoint(&scope, Some("alice"), "example", Some(2222), None).unwrap();
        assert_eq!(first, same);
        assert_ne!(first, alternate);
        assert_eq!(scope_records(&scope).unwrap().len(), 2);
        close_scope(&scope).unwrap();
        assert!(!scope.exists());
    }

    /// After the first command to an endpoint, a command only reads the
    /// scope: it creates no file there, not even a temporary one.
    #[test]
    fn a_repeated_command_writes_nothing_in_the_scope() {
        use std::os::unix::fs::PermissionsExt;
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("scope");
        initialize_scope(&scope).unwrap();
        let first = CheckedScope::check(&scope)
            .unwrap()
            .prepare_endpoint(Some("alice"), "example", None, None)
            .unwrap();
        let read_only =
            |mode| std::fs::set_permissions(&scope, std::fs::Permissions::from_mode(mode)).unwrap();
        read_only(0o500);
        let repeated = CheckedScope::check(&scope)
            .and_then(|checked| checked.prepare_endpoint(Some("alice"), "example", None, None));
        let unchecked = prepare_endpoint(&scope, Some("alice"), "example", None, None);
        read_only(0o700);
        assert_eq!(repeated.unwrap(), first);
        assert_eq!(unchecked.unwrap(), first);
    }

    /// Commands racing to create the same endpoint record all succeed, and
    /// the record they leave is the one each would have written.
    #[test]
    fn commands_racing_to_create_an_endpoint_record_all_succeed() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        for round in 0..20 {
            let scope = temporary.path().join(format!("s{round}"));
            initialize_scope(&scope).unwrap();
            let barrier = std::sync::Barrier::new(4);
            let sockets: Vec<PathBuf> = std::thread::scope(|threads| {
                let racers: Vec<_> = (0..4)
                    .map(|_| {
                        threads.spawn(|| {
                            barrier.wait();
                            prepare_endpoint(&scope, Some("alice"), "example", None, None)
                        })
                    })
                    .collect();
                racers
                    .into_iter()
                    .map(|racer| racer.join().unwrap().unwrap())
                    .collect()
            });
            assert!(sockets.windows(2).all(|pair| pair[0] == pair[1]));
            assert_eq!(scope_records(&scope).unwrap().len(), 1);
            // Nothing is left behind for `persist off` to refuse.
            close_scope(&scope).unwrap();
        }
    }

    /// Commands racing to create the same scope all succeed: none reads the
    /// marker before its contents are there.
    #[test]
    fn commands_racing_to_create_a_scope_all_succeed() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        for round in 0..3000 {
            let scope = temporary.path().join(format!("s{round}"));
            let barrier = std::sync::Barrier::new(8);
            std::thread::scope(|threads| {
                let racers: Vec<_> = (0..8)
                    .map(|_| {
                        threads.spawn(|| {
                            barrier.wait();
                            initialize_scope(&scope)
                        })
                    })
                    .collect();
                for racer in racers {
                    if let Err(error) = racer.join().unwrap() {
                        panic!("round {round}: {error:#}");
                    }
                }
            });
            let marker = scope.join(SCOPE_MARKER);
            assert_eq!(std::fs::read(&marker).unwrap(), SCOPE_MARKER_CONTENT);
            assert_eq!(
                std::fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
                0o600
            );
            close_scope(&scope).unwrap();
        }
    }

    /// As when ssh ends at the moment that `persist off` cleans up.
    #[test]
    fn a_control_socket_may_vanish_while_it_is_removed() {
        let directory = crate::test_support::tempdir().unwrap();
        let socket = directory.path().join("socket");
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let master = scope.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = std::fs::write(&socket, "");
                    let _ = std::fs::remove_file(&socket);
                }
            });
            let removed: Result<Vec<()>> = (0..20_000)
                .map(|_| remove_control_socket(&socket))
                .collect();
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            master.join().unwrap();
            removed.unwrap();
        });
        std::fs::create_dir(&socket).unwrap();
        assert!(remove_control_socket(&socket).is_err());
        assert!(socket.is_dir());
    }

    #[test]
    fn closing_scope_removes_temporary_files_a_killed_writer_left() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("scope");
        initialize_scope(&scope).unwrap();
        prepare_endpoint(&scope, None, "example", None, None).unwrap();
        // Earlier builds' writers name them `.tmpXXXXXX`.
        for name in [".tmpAb12Z9", ".syq-tmp-123-00ff00ff00ff00ff"] {
            std::fs::write(scope.join(name), b"{").unwrap();
        }
        close_scope(&scope).unwrap();
        assert!(!scope.exists());
    }

    #[test]
    fn closing_scope_still_refuses_unrecognized_entries() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("scope");
        initialize_scope(&scope).unwrap();
        std::fs::write(scope.join(".tmp-not-ours"), b"").unwrap();
        let error = close_scope(&scope).unwrap_err();
        assert!(
            format!("{error:#}").contains("unrecognized entry"),
            "{error:#}"
        );
    }

    #[test]
    fn over_budget_existing_scope_can_be_inspected_and_closed() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("scope");
        initialize_scope(&scope).unwrap();
        prepare_endpoint(&scope, None, "example", None, None).unwrap();
        // An older version could create this scope; moving a scope can also
        // make a previously valid endpoint path exceed the creation budget.
        let long = temporary.path().join("x".repeat(100));
        std::fs::rename(scope, &long).unwrap();
        assert!(validate_scope(&long).is_ok());
        assert!(print_scope_status(&Domain::select(Some(&long)).unwrap(), false).is_ok());
        assert!(prepare_endpoint(&long, None, "example", None, None).is_err());
        close_scope(&long).unwrap();
        assert!(!long.exists());
    }

    /// Many commands at once claim at most one switch for a connection in
    /// its interval, and none while a switch holds its record's lock.
    #[test]
    fn concurrent_commands_claim_one_switch_attempt() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("scope");
        initialize_scope(&scope).unwrap();
        let control = prepare_endpoint(&scope, None, "example", None, None).unwrap();
        for _ in 0..5 {
            defer_switch_attempts(&control, Duration::ZERO);
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(64));
            let claims: usize = (0..64)
                .map(|_| {
                    let (control, barrier) = (control.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        claim_switch_attempt(&control, Duration::from_secs(60))
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|join| usize::from(join.join().unwrap()))
                .sum();
            assert_eq!(claims, 1);
        }
        defer_switch_attempts(&control, Duration::ZERO);
        let switching = lock_endpoint_record(&control).unwrap().unwrap();
        assert!(!claim_switch_attempt(&control, Duration::from_secs(60)));
        drop(switching);
        assert!(claim_switch_attempt(&control, Duration::from_secs(60)));
    }

    #[test]
    fn concurrent_endpoint_registration_publishes_one_complete_record() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("scope");
        initialize_scope(&scope).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let joins: Vec<_> = (0..8)
            .map(|_| {
                let scope = scope.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    prepare_endpoint(&scope, Some("alice"), "example", Some(2222), None).unwrap()
                })
            })
            .collect();
        let sockets: Vec<_> = joins.into_iter().map(|join| join.join().unwrap()).collect();
        assert!(sockets.iter().all(|socket| socket == &sockets[0]));
        assert_eq!(scope_records(&scope).unwrap().len(), 1);
    }

    #[test]
    fn explicit_scope_validation_never_follows_or_chmods_a_symlink() {
        let temporary = crate::test_support::tempdir().unwrap();
        let victim = temporary.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let attack = temporary.path().join("scope");
        std::os::unix::fs::symlink(&victim, &attack).unwrap();
        assert!(validate_scope(&attack).is_err());
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[test]
    fn master_exit_targets_the_recorded_endpoint_and_socket() {
        let record = EndpointRecord::new(Some("alice"), "example", Some(2222), None);
        let command =
            master_exit_command(Path::new("/run/user/1/scope/cm-deadbeefdeadbeef"), &record);
        let args: Vec<_> = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            [
                "-S",
                "/run/user/1/scope/cm-deadbeefdeadbeef",
                "-O",
                "exit",
                "-l",
                "alice",
                "-p",
                "2222",
                "--",
                "example"
            ]
        );
    }

    #[test]
    fn master_exit_preserves_path_bytes_and_escapes_openssh_percent_tokens() {
        let path = PathBuf::from(OsString::from_vec(
            b"/tmp/scope with space/%h/non-utf8-\xff/socket".to_vec(),
        ));
        let command = master_exit_command(&path, &EndpointRecord::new(None, "example", None, None));
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args[0], OsStr::new("-S"));
        assert_eq!(
            args[1].as_bytes(),
            b"/tmp/scope with space/%%h/non-utf8-\xff/socket"
        );
    }

    #[test]
    fn openssh_environment_and_tilde_expansion_forms_are_refused() {
        assert!(validate_openssh_control_path(Path::new("/tmp/scope with space/%h")).is_ok());
        assert!(validate_openssh_control_path(Path::new("~/scope")).is_err());
        assert!(validate_openssh_control_path(Path::new("/tmp/${HOME}/scope")).is_err());
    }

    #[test]
    fn close_master_times_out_when_control_socket_is_unresponsive() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let socket = temporary.path().join("cm-unresponsive");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let record = EndpointRecord::new(None, "example", None, None);
        assert!(socket_is_live(&socket));

        let error =
            close_master_with_timeout(&socket, &record, Duration::from_millis(200)).unwrap_err();
        assert!(
            error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
            }),
            "{error:#}"
        );
        assert!(
            format!("{error:#}").contains("ask SSH master for example to exit"),
            "{error:#}"
        );
        assert!(socket.exists());
    }

    #[test]
    fn close_scope_reports_timeout_and_preserves_scope_when_master_is_unresponsive() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("scope");
        initialize_scope(&scope).unwrap();
        let socket = prepare_endpoint(&scope, None, "example", None, None).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();

        let error = close_scope_with_timeout(&scope, Duration::from_millis(200)).unwrap_err();
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");
        assert!(scope.exists());
        assert!(socket.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn close_scope_does_not_hang_when_unresponsive_master_backlog_is_full() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let scope = temporary.path().join("scope");
        initialize_scope(&scope).unwrap();
        let socket = prepare_endpoint(&scope, None, "example", None, None).unwrap();
        let listener =
            socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        listener
            .bind(&socket2::SockAddr::unix(&socket).unwrap())
            .unwrap();
        listener.listen(1).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Fill the listener's accept queue so a blocking connect would hang.
        let mut saturated = false;
        for _ in 0..16 {
            match socket_is_ready(&socket) {
                Ok(true) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    saturated = true;
                    break;
                }
                other => panic!("unexpected probe result while filling backlog: {other:?}"),
            }
        }
        assert!(saturated, "expected listener backlog to reach WouldBlock");
        assert!(socket_is_live_or_busy(&socket));

        let error = close_scope_with_timeout(&scope, Duration::from_millis(200)).unwrap_err();
        assert!(format!("{error:#}").contains("timed out"), "{error:#}");
        assert!(scope.exists());
        assert!(socket.exists());
        drop(listener);
    }
}
