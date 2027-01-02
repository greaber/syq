//! SSH workers join an already redeemed copy through a private local socket.
//! The enrollment key never gains arbitrary commands or socket forwarding.
//! A worker's SSH session process hands its input and output to the
//! receiver over that socket, and the receiver serves them on a thread.

use crate::private_broker::{
    BoundPrivateBroker, BrokerBase, BrokerDirectory, BrokerTicket, PrivateBroker,
    PrivateBrokerConfig,
};
#[cfg(test)]
use crate::process::CommandExt as _;
use anyhow::{bail, Context, Result};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const TIMEOUT: Duration = Duration::from_secs(10);

/// Only the standalone forced-command receiver calls this, before starting
/// its revocation watcher or data workers. Payload paths must be absolute.
pub(super) fn enter_state_directory(state: &Path) -> Result<()> {
    let directory = super::open_directory(state)?;
    crate::delegation::validate_private_directory(&directory, state)?;
    // Pin the validated directory as cwd; do not resolve the pathname again.
    if unsafe { libc::fchdir(directory.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error()).context("enter receiver enrollment directory");
    }
    Ok(())
}

/// The broker that admits a copy's SSH workers, counting those it serves.
/// Dropping it closes the broker at once, which tells every worker still
/// served that the receiver ended while serving it.
pub(crate) struct SshWorkers {
    broker: PrivateBroker,
    /// Workers admitted and not yet told how their connection ended.
    live: crate::server::HandedWorkers,
}

impl SshWorkers {
    /// End the workers once the copy's control has ended and closed the
    /// authority they serve under. After a `normal` end, wait up to `limit`
    /// for those still served to be told how their connections ended: the
    /// coordinator ends its workers together with the control, and a worker
    /// whose broker closes first fails as if this receiver had crashed.
    /// Otherwise close at once.
    pub(crate) fn end(self, normal: bool, limit: Duration) {
        if normal {
            self.live.wait(limit);
        }
        drop(self.broker);
    }
}

/// An SSH-worker broker whose private directory and Unix socket are already
/// bound in the enrollment directory, ready to spawn its listener thread once
/// process sandboxing is installed.
pub(crate) struct BoundSshWorkers {
    broker: BoundPrivateBroker,
    secret: [u8; 32],
}

impl BoundSshWorkers {
    pub(crate) fn socket_dir(&self) -> &Path {
        self.broker.socket_dir_path()
    }

    /// Spawn the listener thread serving SSH workers under `checker` and
    /// register signal cleanup for the socket directory.
    pub(crate) fn start(self, checker: super::Checker) -> Result<(SshWorkers, String)> {
        self.start_with(move |input, output, stream, handshake| {
            crate::server::serve_handed_restricted(
                input,
                output,
                stream,
                checker.clone(),
                handshake,
            )
        })
    }

    fn start_with(
        self,
        serve: impl Fn(
                std::fs::File,
                std::fs::File,
                crate::private_broker::TrackedStream,
                Duration,
            ) -> Result<()>
            + Send
            + Sync
            + 'static,
    ) -> Result<(SshWorkers, String)> {
        let secret = self.secret;
        let live = crate::server::HandedWorkers::default();
        let served = live.clone();
        let broker = self.broker.spawn(move |mut stream, _| {
            let result = (|| -> Result<()> {
                let deadline = Instant::now() + TIMEOUT;
                let mut offered = [0u8; 32];
                let timeout_socket = stream.try_clone()?;
                let mut remaining = offered.as_mut_slice();
                while !remaining.is_empty() {
                    timeout_socket.set_read_timeout(Some(
                        deadline
                            .checked_duration_since(Instant::now())
                            .context("SSH worker admission timed out")?,
                    ))?;
                    let count = stream.read(remaining)?;
                    if count == 0 {
                        bail!("SSH worker admission ended early");
                    }
                    remaining = &mut remaining[count..];
                }
                if !bool::from(offered.ct_eq(&secret)) {
                    bail!("invalid SSH worker admission");
                }
                let _served = served.count();
                let (input, output) =
                    crate::descriptor_broker::receive_standard_streams(&stream.try_clone()?)?;
                let handshake = deadline
                    .checked_duration_since(Instant::now())
                    .context("SSH worker admission timed out")?;
                serve(input, output, stream, handshake)
            })();
            // The SSH client observes a closed stream on refused admission.
            // Do not let unauthenticated clients block on diagnostic output.
            let _ = result;
        })?;
        // A termination signal ends the receiver after its cleanup without
        // dropping the broker, which would leave its directory in the
        // enrollment. As with the receiver's other cleanup, one that cannot
        // listen for signals still copies.
        let _ = broker.remove_on_termination();
        let ticket = broker.ticket(secret)?.encode();
        Ok((SshWorkers { broker, live }, ticket))
    }
}

/// Bind the private SSH-worker socket in the current (enrollment) directory
/// without spawning its listener thread yet.
pub(crate) fn bind() -> Result<BoundSshWorkers> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).context("generate SSH worker admission")?;
    let broker = PrivateBroker::bind_managed(PrivateBrokerConfig {
        directory: BrokerDirectory::Ticketed {
            prefix: "w-",
            base: BrokerBase::Enrollment,
        },
        listener_thread: "receiver-ssh",
        client_thread: "receiver-ssh-worker",
        inline_on_thread_failure: false,
        max_connections: 128,
        io_timeout: TIMEOUT,
    })?;
    Ok(BoundSshWorkers { broker, secret })
}

/// Serve a copy's SSH workers under `checker`: its destination's rules,
/// or the reads its source allows, in the descriptor session its control
/// registers the sources in. The standalone receiver keeps its protected
/// enrollment directory as cwd.
#[cfg(test)]
pub(crate) fn start(checker: super::Checker) -> Result<(SshWorkers, String)> {
    bind()?.start(checker)
}

/// Admit SSH workers that present the ticket's secret, and `serve` each
/// with the input and output its session process hands over and what is
/// left of its handshake time.
#[cfg(test)]
fn start_with(
    serve: impl Fn(
            std::fs::File,
            std::fs::File,
            crate::private_broker::TrackedStream,
            Duration,
        ) -> Result<()>
        + Send
        + Sync
        + 'static,
) -> Result<(SshWorkers, String)> {
    bind()?.start_with(serve)
}

/// Connect to the running copy `ticket` names in this enrollment's state
/// directory, the current directory, and present the ticket's secret.
pub(super) fn join(ticket: &str) -> Result<UnixStream> {
    let ticket = BrokerTicket::parse(ticket).context("invalid SSH worker ticket")?;
    super::active::require_not_revoked(Path::new("."))?;
    let mut socket = ticket
        .connect(BrokerBase::Enrollment)
        .context("join live restricted copy")?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    socket.write_all(ticket.secret())?;
    socket.set_write_timeout(None)?;
    Ok(socket)
}

/// Have the running copy serve this process's session over `socket` (`join`), and wait
/// until it has.
pub(super) fn hand_over_session(socket: UnixStream) -> Result<()> {
    crate::descriptor_broker::hand_over_standard_streams(socket)
        .context("hand the restricted SSH worker to the receiver")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{ConnectionRole, FrameReader, FrameWriter, Request, Response};
    use crate::restricted::RestrictedAuthority;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    /// A worker as its SSH session process would start it: the session's
    /// input and output are handed to the receiver, and closed, as sshd
    /// closes them, once that process is told the connection is over.
    fn worker(
        ticket: &str,
        role: ConnectionRole,
    ) -> Result<(
        FrameReader<std::io::PipeReader>,
        FrameWriter<crate::descriptor_broker::test_support::SessionInput>,
    )> {
        let (input, output, handed) = hand_over(ticket)?;
        let input =
            crate::descriptor_broker::test_support::SessionInput::closed_after(input, handed);
        hello(input, output, role)
    }

    /// Join the copy `ticket` names and hand it a worker's session input and
    /// output, as the worker's SSH session process does, with what that
    /// process waits on to learn how its connection ended.
    fn hand_over(
        ticket: &str,
    ) -> Result<(
        std::io::PipeWriter,
        std::io::PipeReader,
        crate::descriptor_broker::HandedOff,
    )> {
        let socket = join(ticket)?;
        let (receiver_input, input) = std::io::pipe()?;
        let (output, receiver_output) = std::io::pipe()?;
        let handed = crate::descriptor_broker::hand_over_streams(
            socket,
            receiver_input.as_raw_fd(),
            receiver_output.as_raw_fd(),
        )?;
        drop((receiver_input, receiver_output));
        Ok((input, output, handed))
    }

    /// Start a worker's session over its handed `input` and `output`.
    fn hello<W: Write>(
        input: W,
        output: std::io::PipeReader,
        role: ConnectionRole,
    ) -> Result<(FrameReader<std::io::PipeReader>, FrameWriter<W>)> {
        let mut writer = FrameWriter::new(input, false);
        writer.write_msg(&Request::Hello {
            compress: false,
            debug: false,
            token: Vec::new(),
            role,
            number: None,
            retire_udp: false,
        })?;
        let mut reader = FrameReader::new(output);
        match reader.read_msg::<Response>()? {
            Response::HelloOk {
                ssh_worker_ticket: None,
                ..
            } => Ok((reader, writer)),
            response => bail!("worker refused: {response:?}"),
        }
    }
    /// The worker tickets that earlier receivers accept, as their
    /// `ticket_parts` checked them. A worker's forced command can run a
    /// different receiver build than the copy's control, so tickets must
    /// keep this form. Do not change this to match the current parser.
    fn earlier_receivers_accept(ticket: &str) -> bool {
        let Some((directory, encoded)) = ticket.split_once(':') else {
            return false;
        };
        directory.starts_with("w-")
            && directory.len() <= 32
            && directory
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && encoded.len() == 64
            && encoded
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    #[test]
    fn worker_tickets_keep_the_form_receivers_of_other_builds_accept() {
        let earlier = format!("w-AbC9z0:{}", "0123456789abcdef".repeat(4));
        assert!(earlier_receivers_accept(&earlier));
        let parsed = BrokerTicket::parse(&earlier).unwrap();
        assert_eq!(parsed.name(), "w-AbC9z0");
        assert_eq!(parsed.encode(), earlier);
    }

    fn role() -> ConnectionRole {
        ConnectionRole::DestinationWorker {
            destination: None,
            copy_sources: Vec::new(),
        }
    }

    fn prepare(path: &Path, size: u64) -> Request {
        Request::Prepare {
            path: path.as_os_str().as_bytes().to_vec(),
            size,
            inplace: false,
            copy_id: [1; 16],
            mode: 0o600,
            flags: 0,
            acl: false,
            scanned: crate::proto::ScannedDestination::Unknown,
            attempt: 0,
            create_if_missing: true,
            group: None,
            update: None,
        }
    }

    /// A copy into `root/target` serving its SSH workers, with one worker
    /// joined: the test holds its session's input and output, as sshd
    /// would, and what its session process waits on.
    struct CopyWithAWorker {
        authority: Arc<RestrictedAuthority>,
        workers: SshWorkers,
        ticket: String,
        reader: FrameReader<std::io::PipeReader>,
        writer: FrameWriter<std::io::PipeWriter>,
        handed: crate::descriptor_broker::HandedOff,
    }

    impl CopyWithAWorker {
        fn start(root: &Path) -> Self {
            std::fs::create_dir(root.join("target")).unwrap();
            let mut authority = super::super::tests::tcp_test_authority(root);
            authority.rules.copy.options.compressed_transport = false;
            let authority = Arc::new(authority);
            let (workers, ticket) =
                start(crate::restricted::Checker::Destination(authority.clone())).unwrap();
            let (input, output, handed) = hand_over(&ticket).unwrap();
            let (reader, writer) = hello(input, output, role()).unwrap();
            Self {
                authority,
                workers,
                ticket,
                reader,
                writer,
                handed,
            }
        }
    }

    fn in_receiver_process(name: &str) -> bool {
        if let Some(state) = std::env::var_os("SYQ_TEST_SSH_RECEIVER_STATE") {
            enter_state_directory(Path::new(&state)).unwrap();
            return true;
        }
        let temporary = crate::test_support::tempdir().unwrap();
        let state = temporary
            .path()
            .join("long-home-".repeat(16))
            .join(".local/share/syq/restricted")
            .join("01".repeat(16));
        std::fs::create_dir_all(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(state.as_os_str().as_bytes().len() > 200);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env("SYQ_TEST_SSH_RECEIVER_STATE", &state)
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_dir(&state).unwrap().count(),
            0,
            "broker directory was not cleaned up"
        );
        false
    }

    const SIGNAL_CHILD: &str = "SYQ_TEST_SSH_WORKERS_SIGNAL";

    /// The child of `a_termination_signal_removes_the_ssh_workers_directory`:
    /// a receiver in its enrollment directory starts its SSH workers, then
    /// raises the signal it was given.
    #[test]
    fn ssh_workers_signal_subprocess() {
        let (Ok(signal), Some(state)) = (
            std::env::var(SIGNAL_CHILD),
            std::env::var_os("SYQ_TEST_SSH_RECEIVER_STATE"),
        ) else {
            return;
        };
        enter_state_directory(Path::new(&state)).unwrap();
        let _workers = start_with(|_, _, _, _| Ok(())).unwrap();
        assert_eq!(std::fs::read_dir(".").unwrap().count(), 1);
        assert_eq!(unsafe { libc::raise(signal.parse().unwrap()) }, 0);
        std::thread::sleep(Duration::from_secs(30));
        panic!("the signal did not end the process");
    }

    /// A receiver that SIGTERM, SIGINT or a hang-up ends removes its SSH
    /// workers' directory from the enrollment, and still ends by that
    /// signal.
    #[test]
    fn a_termination_signal_removes_the_ssh_workers_directory() {
        use std::os::unix::process::ExitStatusExt;
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            let temporary = crate::test_support::tempdir().unwrap();
            let state = temporary.path().join("enrollment");
            std::fs::create_dir(&state).unwrap();
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "restricted::ssh::tests::ssh_workers_signal_subprocess",
                    "--nocapture",
                ])
                .env(SIGNAL_CHILD, signal.to_string())
                .env("SYQ_TEST_SSH_RECEIVER_STATE", &state)
                // A busy runner must not let the cleanup's cap end the
                // child before the cleanup has run.
                .env("SYQ_TEST_TERMINATION_CAP_MS", "10000");
            let output = crate::process::capture_output_bounded(
                "test subprocess",
                &mut command,
                Instant::now() + Duration::from_secs(20),
                &|| false,
                64 * 1024,
            )
            .unwrap();
            let context = format!(
                "signal {signal}: status={:?}, stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.status.signal(), Some(signal), "{context}");
            let left: Vec<_> = std::fs::read_dir(&state)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert!(left.is_empty(), "{context}: {left:?} remains");
        }
    }

    #[test]
    fn ssh_workers_share_limits_scope_and_control_lifetime() {
        if !in_receiver_process(
            "restricted::ssh::tests::ssh_workers_share_limits_scope_and_control_lifetime",
        ) {
            return;
        }
        let root = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(root.path().join("target")).unwrap();
        let mut authority = super::super::tests::tcp_test_authority(root.path());
        authority.rules.copy.options.compressed_transport = false;
        let authority = Arc::new(authority);
        let (workers, ticket) =
            start(crate::restricted::Checker::Destination(authority.clone())).unwrap();
        assert!(earlier_receivers_accept(&ticket), "{ticket}");
        assert!(workers.broker.socket_path().as_os_str().as_bytes().len() < 32);
        assert!(!workers.broker.socket_path().is_absolute());
        assert!(worker(&ticket, ConnectionRole::Control).is_err());
        let mut wrong = BrokerTicket::parse(&ticket).unwrap();
        for byte in wrong.secret_mut() {
            *byte ^= 1;
        }
        assert!(worker(&wrong.encode(), role()).is_err());
        let (mut first_reader, mut first_writer) = worker(&ticket, role()).unwrap();
        let (mut second_reader, mut second_writer) = worker(&ticket, role()).unwrap();
        assert!(worker(&ticket, role()).is_err());
        let prepare = |name: &str, size| prepare(&root.path().join(name), size);
        first_writer.write_msg(&prepare("target/a", 1024)).unwrap();
        assert!(matches!(
            first_reader.read_msg::<Response>().unwrap(),
            Response::Prepared(_)
        ));
        second_writer.write_msg(&prepare("target/b", 1)).unwrap();
        assert!(
            matches!(second_reader.read_msg::<Response>().unwrap(), Response::Err(message) if message.contains("byte"))
        );
        let mut relative = prepare("target/relative", 1);
        if let Request::Prepare { path, .. } = &mut relative {
            *path = b"target/relative".to_vec();
        }
        second_writer.write_msg(&relative).unwrap();
        assert!(matches!(
            second_reader.read_msg::<Response>().unwrap(),
            Response::Err(message) if message.contains("noncanonical path")
        ));
        assert!(!Path::new("target/relative").exists());
        second_writer.write_msg(&prepare("outside", 1)).unwrap();
        assert!(matches!(
            second_reader.read_msg::<Response>().unwrap(),
            Response::Err(_)
        ));
        assert!(!root.path().join("outside").exists());
        second_writer
            .write_msg(&Request::FinishDestinationResults)
            .unwrap();
        assert!(matches!(
            second_reader.read_msg::<Response>().unwrap(),
            Response::Err(_)
        ));
        // Leave a worker slot free so the connection limit cannot mask a
        // missing revocation check on admission.
        drop(second_reader);
        drop(second_writer);
        let deadline = Instant::now() + Duration::from_secs(2);
        while authority.state.lock().unwrap().live_connections != 1 {
            assert!(Instant::now() < deadline, "worker permit was not released");
            std::thread::sleep(Duration::from_millis(1));
        }
        authority.close_control();
        assert!(worker(&ticket, role()).is_err());
        // Repeat the preparation that succeeded before revocation. A new
        // file would also exceed the exhausted byte budget and could mask a
        // missing closed-control check.
        first_writer.write_msg(&prepare("target/a", 1024)).unwrap();
        assert!(matches!(
            first_reader.read_msg::<Response>().unwrap(),
            Response::Err(message) if message.contains("control is closed or expired")
        ));
        let socket_path = workers.broker.socket_path().to_path_buf();
        drop(workers);
        assert!(!socket_path.exists());
        assert!(first_reader.read_msg::<Response>().is_err());
    }

    /// Set in the process of a worker's session, to whether its client leaves before an
    /// answer, and the copy's ticket.
    const SESSION_CHILD: &str = "SYQ_TEST_SSH_WORKER_SESSION";

    /// A session's process from where it joins its copy until it exits, and its client.
    fn run_session(ticket: &str, leaves: bool) {
        let (input, requests) = std::io::pipe().unwrap();
        let (replies, output) = std::io::pipe().unwrap();
        for (end, standard) in [(input.as_raw_fd(), 0), (output.as_raw_fd(), 1)] {
            // SAFETY: nothing in this process uses these two any more.
            assert!(unsafe { libc::dup2(end, standard) } >= 0);
        }
        drop((input, output));
        std::thread::spawn(move || {
            let mut raw = requests.try_clone().unwrap();
            let (reader, mut writer) = hello(requests, replies, role()).unwrap();
            if leaves {
                drop(reader);
                writer.write_msg(&prepare(Path::new("/a"), 1)).unwrap();
            } else {
                raw.write_all(&[0xff; 64]).unwrap();
            }
            // The process exits before this.
            std::thread::sleep(Duration::from_secs(60));
        });
        let served = hand_over_session(join(ticket).unwrap());
        let served = served.map(|()| 0).map_err(crate::server::refusal);
        crate::end_restricted_receiver(served);
        panic!("the session ended well");
    }

    /// What the forced command of a worker's session says and how it exits, if its client
    /// left before an answer, and if something else ended it.
    #[test]
    fn a_session_ends_quietly_only_if_its_client_left() {
        const NAME: &str = "restricted::ssh::tests::a_session_ends_quietly_only_if_its_client_left";
        if let Ok(session) = std::env::var(SESSION_CHILD) {
            let (leaves, ticket) = session.split_once(' ').unwrap();
            return run_session(ticket, leaves == "true");
        }
        if !in_receiver_process(NAME) {
            return;
        }
        let root = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(root.path().join("target")).unwrap();
        let mut authority = super::super::tests::tcp_test_authority(root.path());
        authority.rules.copy.options.compressed_transport = false;
        let checker = crate::restricted::Checker::Destination(Arc::new(authority));
        let (_workers, ticket) = start(checker).unwrap();
        let refused = crate::restricted::REFUSED_EXIT;
        for (leaves, code, says) in [
            (true, 1, &[][..]),
            (
                false,
                refused,
                &[
                    "syq restricted receiver: hand the restricted SSH worker to the receiver: ",
                    "bad frame length",
                ],
            ),
        ] {
            let session = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(SESSION_CHILD, format!("{leaves} {ticket}"))
                .capture_output()
                .unwrap();
            let said = String::from_utf8_lossy(&session.stderr);
            assert_eq!(session.status.code(), Some(code), "{leaves}: {said}");
            assert_eq!(said.is_empty(), says.is_empty(), "{leaves}: {said}");
            assert!(says.iter().all(|it| said.contains(it)), "{said}");
        }
    }

    #[test]
    fn a_copy_ends_after_its_ssh_workers_are_told_how_they_ended() {
        if !in_receiver_process(
            "restricted::ssh::tests::a_copy_ends_after_its_ssh_workers_are_told_how_they_ended",
        ) {
            return;
        }
        let root = crate::test_support::tempdir().unwrap();
        let CopyWithAWorker {
            authority,
            workers,
            ticket,
            mut reader,
            mut writer,
            handed,
        } = CopyWithAWorker::start(root.path());
        // The control ended normally, and its receiver got there before the
        // coordinator ended the worker.
        authority.close_control();
        let ending = std::thread::spawn(move || workers.end(true, Duration::from_secs(30)));
        // While the copy waits, its worker gets nothing more, and no other
        // worker joins.
        writer
            .write_msg(&prepare(&root.path().join("target/a"), 1))
            .unwrap();
        assert!(matches!(
            reader.read_msg::<Response>().unwrap(),
            Response::Err(message) if message.contains("control is closed or expired")
        ));
        assert!(!root.path().join("target/a").exists());
        assert!(worker(&ticket, role()).is_err());
        let started = Instant::now();
        writer.write_msg(&Request::Shutdown).unwrap();
        drop(writer);
        handed.wait().unwrap();
        // The wait ends with the worker, not at its limit.
        ending.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn a_failed_copy_cuts_its_ssh_workers_off_at_once() {
        if !in_receiver_process(
            "restricted::ssh::tests::a_failed_copy_cuts_its_ssh_workers_off_at_once",
        ) {
            return;
        }
        let root = crate::test_support::tempdir().unwrap();
        let CopyWithAWorker {
            authority,
            workers,
            reader,
            writer,
            handed,
            ..
        } = CopyWithAWorker::start(root.path());
        authority.close_control();
        let started = Instant::now();
        let ending = std::thread::spawn(move || workers.end(false, Duration::from_secs(30)));
        // Told while it is still connected, not after the wait.
        let error = handed.wait().unwrap_err();
        assert!(
            format!("{error:#}").contains("the receiver ended while serving this connection"),
            "{error:#}"
        );
        assert!(started.elapsed() < Duration::from_secs(15));
        // sshd then closes the session's input and output.
        drop((writer, reader));
        ending.join().unwrap();
    }

    #[test]
    fn worker_tickets_stay_inside_the_enrollment_with_long_homes() {
        let name =
            "restricted::ssh::tests::worker_tickets_stay_inside_the_enrollment_with_long_homes";
        if !in_receiver_process(name) {
            return;
        }
        if let Ok(ticket) = std::env::var("SYQ_TEST_FOREIGN_WORKER_TICKET") {
            assert!(join(&ticket).is_err());
            return;
        }
        let root = crate::test_support::tempdir().unwrap();
        std::fs::create_dir(root.path().join("target")).unwrap();
        let authority = Arc::new(super::super::tests::tcp_test_authority(root.path()));
        let (workers, ticket) = start(crate::restricted::Checker::Destination(authority)).unwrap();
        let other = crate::test_support::tempdir().unwrap();
        std::fs::set_permissions(other.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let refused = || {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env("SYQ_TEST_SSH_RECEIVER_STATE", other.path())
                .env("SYQ_TEST_FOREIGN_WORKER_TICKET", &ticket)
                .capture_output()
                .unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        };
        refused();
        let parsed = BrokerTicket::parse(&ticket).unwrap();
        let directory = parsed.name();
        std::os::unix::fs::symlink(
            std::env::current_dir().unwrap().join(directory),
            other.path().join(directory),
        )
        .unwrap();
        refused();
        drop(workers);
    }
}
