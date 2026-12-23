//! Recognize SSH failures another authorizing machine may resolve.
use std::io::{Read, Write};
use std::process::ChildStderr;
use std::sync::mpsc::{self, Receiver};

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

/// Pass `stderr` through live and report what it showed once it closes. When
/// syq `connects` for this ssh, leave out what ssh adds to a failure to.
pub(crate) fn capture(
    mut stderr: ChildStderr,
    marker: Option<&'static str>,
    connects: bool,
) -> std::io::Result<Receiver<Option<Diagnosis>>> {
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        // Keep diagnostics live, including partial lines, with bounded storage.
        // Successful persistent SSH connections may keep this pipe open; nobody
        // waits for the reader after a successful helper handshake.
        let mut tail = Vec::new();
        let mut show = |output: &[u8]| {
            let _ = std::io::stderr().write_all(output);
            tail.extend_from_slice(output);
            if tail.len() > 8192 {
                tail.drain(..tail.len() - 8192);
            }
        };
        let mut filter = connects.then(crate::ssh_connect::WithoutAftermath::default);
        let mut chunk = [0; 4096];
        loop {
            match stderr.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => match &mut filter {
                    Some(filter) => show(&filter.pass(&chunk[..count])),
                    None => show(&chunk[..count]),
                },
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let _ = send.send(None);
                    return;
                }
            }
        }
        if let Some(filter) = filter {
            show(&filter.finish());
        }
        let names_marker =
            marker.is_some_and(|marker| String::from_utf8_lossy(&tail).contains(marker));
        let _ = send.send(Some(Diagnosis {
            failure: classify(&tail),
            names_marker,
        }));
    })?;
    Ok(receive)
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
            let diagnosis = capture(child.stderr.take().unwrap(), marker, false)
                .unwrap()
                .recv()
                .unwrap()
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
