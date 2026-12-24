//! Recognize SSH failures another authorizing machine may resolve.
use crate::descriptor_copy::fd::stream_ready;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::process::ChildStderr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Credentials,
    HostKey,
    Hostname,
    ConnectionRefused,
}

impl Failure {
    pub(super) fn description(self) -> &'static str {
        match self {
            Self::Credentials => "credentials were rejected",
            Self::HostKey => "host key verification failed on the source machine",
            Self::Hostname => "destination hostname could not be resolved on the source machine",
            Self::ConnectionRefused => "connection was refused",
        }
    }
}

/// What a finished connection's SSH diagnostics showed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Diagnosis {
    pub(crate) failure: Option<Failure>,
    /// Whether they mention the text `capture` was given.
    pub(crate) names_marker: bool,
}

/// The diagnostics of a connection, as they are passed through (`capture`).
pub(crate) struct Captured {
    shown: Receiver<Option<Diagnosis>>,
    wanted: Arc<AtomicBool>,
}

impl Captured {
    /// What they showed, if they end within `limit`. This also gives them that
    /// long to be passed on, so that what the caller says comes after them.
    pub(crate) fn diagnosis(self, limit: Duration) -> Option<Diagnosis> {
        let deadline = Instant::now() + limit;
        self.wanted.store(true, Relaxed);
        let diagnosis = self.shown.recv_timeout(limit).ok().flatten();
        // The sender goes once everything has been passed on.
        let rest = deadline.saturating_duration_since(Instant::now());
        let _ = self.shown.recv_timeout(rest);
        // What still holds ssh's stderr can write without end.
        self.wanted.store(false, Relaxed);
        diagnosis
    }
}

/// How long to wait for room or for more from ssh before looking again
/// whether the diagnosis is wanted.
const LOOK_AGAIN_MS: i32 = 10;

/// Pass `stderr` through live, and find out what it showed once it closes. How
/// fast somebody reads what is passed on makes no difference to that: once the
/// diagnosis is wanted, the rest is read first.
pub(crate) fn capture(
    mut stderr: ChildStderr,
    marker: Option<&'static str>,
) -> std::io::Result<Captured> {
    let (send, shown) = mpsc::sync_channel(1);
    let wanted = Arc::new(AtomicBool::new(false));
    let captured = Captured {
        shown,
        wanted: wanted.clone(),
    };
    std::thread::Builder::new().spawn(move || {
        // Keep diagnostics live, including partial lines, with bounded storage.
        // Successful persistent SSH connections may keep this pipe open; nobody
        // waits for the reader after a successful helper handshake.
        let mut output = crate::output::stderr();
        let mut tail = Vec::new();
        let mut held = Vec::new();
        let mut chunk = [0; 4096];
        let ended = loop {
            let wanted_now = wanted.load(Relaxed);
            let more = || stream_ready(stderr.as_raw_fd(), libc::POLLIN, LOOK_AGAIN_MS) > 0;
            if held.is_empty() || wanted_now && more() {
                match stderr.read(&mut chunk) {
                    Ok(0) => break true,
                    Ok(count) => {
                        held.extend_from_slice(&chunk[..count]);
                        tail.extend_from_slice(&chunk[..count]);
                        if tail.len() > 8192 {
                            tail.drain(..tail.len() - 8192);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break false,
                }
            }
            let wait_ms = if wanted_now {
                0
            } else if Arc::strong_count(&wanted) > 1 {
                LOOK_AGAIN_MS
            } else {
                // Nobody will want it any more.
                1000
            };
            while !held.is_empty() {
                match output.write_ready(&held, wait_ms) {
                    Ok(0) => break,
                    Ok(count) => drop(held.drain(..count)),
                    Err(_) => held.clear(),
                }
            }
        };
        let names_marker =
            marker.is_some_and(|marker| String::from_utf8_lossy(&tail).contains(marker));
        let _ = send.send(ended.then(|| Diagnosis {
            failure: classify(&tail),
            names_marker,
        }));
        // Under one lock, so that what this process says next comes after it.
        let _ = output.lock().write_all(&held);
    })?;
    Ok(captured)
}

/// Advice for a login that ssh's error output shows the server will keep
/// refusing until someone changes a key: this machine's credentials were
/// rejected, or the server's host key could not be verified. None for
/// failures a later attempt can get past, such as an unreachable network.
pub(crate) fn login_rejection(stderr: &str) -> Option<&'static str> {
    match classify(stderr.as_bytes())? {
        Failure::Credentials => Some(
            "the server rejected this machine's SSH credentials; make sure this machine's key is authorized there and available to its SSH agent",
        ),
        Failure::HostKey => Some(
            "the server's SSH host key could not be verified; check its entry in this machine's known_hosts",
        ),
        Failure::Hostname | Failure::ConnectionRefused => None,
    }
}

pub(super) fn classify(stderr: &[u8]) -> Option<Failure> {
    // Exit 255 also covers timeouts and configuration errors. Only recognized
    // failures that another machine may resolve permit fallback. OpenSSH
    // emits these diagnostics in English; suppressed/unrecognized diagnostics
    // leave the original error in place. An explicit --auth-from remains usable.
    let text = String::from_utf8_lossy(stderr);
    let last = text.lines().rev().map(str::trim).find(|line| {
        !line.is_empty()
            && !["debug1: ", "debug2: ", "debug3: "]
                .iter()
                .any(|prefix| line.starts_with(prefix))
            && !line.starts_with("Disconnected from ")
    })?;
    if last == "Host key verification failed." {
        return Some(Failure::HostKey);
    }
    if let Some(message) = last.strip_prefix("ssh: Could not resolve hostname ") {
        let (_, reason) = message.rsplit_once(": ")?;
        let reason = reason.to_ascii_lowercase();
        // DNS timeouts can also appear as a temporary resolution failure,
        // which musl's gai_strerror calls "Try again". Neither permits
        // switching authorizers under the no-timeout policy.
        return (!reason.contains("timed out")
            && !reason.contains("timeout")
            && !reason.contains("temporary")
            && reason != "try again")
            .then_some(Failure::Hostname);
    }
    if last.starts_with("ssh: connect to host ") && last.ends_with(": Connection refused") {
        return Some(Failure::ConnectionRefused);
    }
    if last.starts_with("Received disconnect from ")
        && last.ends_with(": Too many authentication failures")
    {
        return Some(Failure::Credentials);
    }
    // OpenSSH 7.4/7.5 omit the user@host prefix; 7.6 added it.
    last.strip_prefix("Permission denied (")
        .or_else(|| {
            last.rsplit_once(": Permission denied (")
                .map(|(_, methods)| methods)
        })
        .is_some_and(|methods| {
            methods.strip_suffix(").").is_some_and(|methods| {
                !methods.is_empty()
                    && methods
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b",-_.@".contains(&byte))
            })
        })
        .then_some(Failure::Credentials)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::CommandExt as _;
    use std::process::{Command, Stdio};

    /// Then a slow reader does not decide whether another machine is asked.
    #[test]
    fn a_failed_login_is_judged_before_anybody_reads_its_messages() {
        const NAME: &str =
            "conn::ssh_auth::tests::a_failed_login_is_judged_before_anybody_reads_its_messages";
        const CHILD: &str = "SYQ_TEST_JUDGES_LOGIN";
        // More than is read at once, but no more than the smallest pipe holds
        // besides: an ssh that has more to say has not ended.
        const LOGIN: &str = "i=0; while [ $i -lt 120 ]; do i=$((i+1)); \
            echo \"debug1: this line is long enough: $i\" >&2; done; \
            echo 'user@host: Permission denied (publickey).' >&2; exit 255";
        if std::env::var_os(CHILD).is_some() {
            let mut login = Command::new("sh")
                .args(["-c", LOGIN])
                .stderr(Stdio::piped())
                .spawn_guarded()
                .unwrap();
            let captured = capture(login.stderr.take().unwrap(), None).unwrap();
            // As when a connection has failed.
            login.wait().unwrap();
            captured.wanted.store(true, Relaxed);
            let shown = captured.shown.recv_timeout(Duration::from_secs(20));
            println!("judged {:?}", shown.unwrap().unwrap().failure);
            // From now on somebody reads ssh's messages, and this comes after them.
            let _ = captured.shown.recv_timeout(Duration::from_secs(20));
            crate::output::diagnostic!("syq: no login");
            return;
        }
        for waits in [true, false] {
            let (mut reader, writer, filled) = crate::test_support::full_pipe(waits);
            let mut command = Command::new(std::env::current_exe().unwrap());
            let mut child = command
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::from(std::os::fd::OwnedFd::from(writer)))
                .spawn_guarded()
                .unwrap();
            drop(command);
            let mut said = std::io::BufReader::new(child.stdout.take().unwrap());
            let mut lines = String::new();
            while !lines.contains("judged") {
                let count = std::io::BufRead::read_line(&mut said, &mut lines).unwrap();
                assert_ne!(count, 0, "waits={waits}: {lines}");
            }
            assert!(lines.contains("judged Some(Credentials)"), "{lines}");
            let mut passed_on = Vec::new();
            reader.read_to_end(&mut passed_on).unwrap();
            assert!(child.wait().unwrap().success());
            let passed_on = String::from_utf8(passed_on.split_off(filled)).unwrap();
            let expected: Vec<String> = (1..=120)
                .map(|line| format!("debug1: this line is long enough: {line}"))
                .chain(["user@host: Permission denied (publickey).".into()])
                .chain(["syq: no login".into()])
                .collect();
            assert!(
                passed_on.lines().eq(expected),
                "waits={waits}:\n{passed_on}"
            );
        }
    }

    #[test]
    fn recognizes_failures_another_authorizer_can_resolve() {
        for diagnostic in [
            // Unchanged diagnostic formats from OpenSSH's sshconnect2.c:
            // V_7_4_P1 and V_7_5_P1 userauth(), before the V_7_6_P1 prefix.
            "Permission denied (publickey).\r\n",
            "Permission denied (publickey,gssapi-keyex,gssapi-with-mic).\n",
            "user@host: Permission denied (publickey).\r\n",
            "debuguser@host: Permission denied (publickey).",
            "debug1: offering key\nuser@host: Permission denied (publickey,password).\n",
            "Received disconnect from 127.0.0.1 port 22:2: Too many authentication failures\nDisconnected from 127.0.0.1 port 22\n",
            // OpenSSH 9.6 with an IdentityFile that is missing, and with an
            // agent that refused to sign or held no keys.
            "no such identity: /home/user/.ssh/id: No such file or directory\nuser@127.0.0.1: Permission denied (publickey).\n",
            "sign_and_send_pubkey: signing failed for ED25519 \"/home/user/.ssh/id_ed25519\" from agent: agent refused operation\nuser@host: Permission denied (publickey).\n",
            "Load key \"/home/user/.ssh/id_ed25519\": incorrect passphrase supplied to decrypt private key\nuser@host: Permission denied (publickey,password).\n",
        ] {
            assert_eq!(classify(diagnostic.as_bytes()), Some(Failure::Credentials), "{diagnostic}");
        }
        for (diagnostic, failure) in [
            ("Host key verification failed.", Failure::HostKey),
            ("ssh: connect to host host port 22: Connection refused", Failure::ConnectionRefused),
            ("ssh: Could not resolve hostname host: Name or service not known", Failure::Hostname),
            ("ssh: Could not resolve hostname host: Name does not resolve", Failure::Hostname),
            ("ssh: Could not resolve hostname host: nodename nor servname provided, or not known", Failure::Hostname),
        ] {
            assert_eq!(classify(diagnostic.as_bytes()), Some(failure), "{diagnostic}");
        }
        for diagnostic in [
            "",
            "ssh: connect to host host port 22: Permission denied",
            "ssh: connect to host host port 22: Connection timed out",
            "Connection timed out during banner exchange",
            "user@host: Permission denied (publickey).\nConnection to host timed out",
            "ssh: Could not resolve hostname host: Operation timed out",
            "ssh: Could not resolve hostname host: Temporary failure in name resolution",
            "ssh: Could not resolve hostname host: Try again",
            "Host key verification failed.\nConnection to host timed out",
        ] {
            assert_eq!(classify(diagnostic.as_bytes()), None, "{diagnostic}");
        }
    }

    #[test]
    fn capture_reports_whether_the_diagnostics_name_a_marker() {
        let diagnose = |marker| {
            let mut child = std::process::Command::new("sh")
                .args([
                    "-c",
                    "echo 'Offending ED25519 key in KnownHostsCommand-HOSTNAME:1' >&2; echo 'Host key verification failed.' >&2",
                ])
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let diagnosis = capture(child.stderr.take().unwrap(), marker)
                .unwrap()
                .diagnosis(Duration::from_secs(30))
                .unwrap();
            child.wait().unwrap();
            (diagnosis.failure, diagnosis.names_marker)
        };
        assert_eq!(
            diagnose(Some("KnownHostsCommand-")),
            (Some(Failure::HostKey), true)
        );
        assert_eq!(
            diagnose(Some("known-to-the-machine-that-approved-this-copy")),
            (Some(Failure::HostKey), false)
        );
        assert_eq!(diagnose(None), (Some(Failure::HostKey), false));
    }
}
