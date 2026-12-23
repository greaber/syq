//! Hands a command's SSH login on to the next command.
//!
//! Commands in a loop would otherwise log in one after the other, which takes
//! most of the time of a small copy. OpenSSH keeps such a login open for
//! [`KEPT`] after its last session. A command that ends moves the login's
//! control socket to a directory of this user's. The next command that would
//! log in with the same settings moves it from there to its own private
//! directory, and then uses the login as if it had made it. So a login always
//! belongs to one command, whose data connections can share it, and two
//! commands never compete for its sessions.
//!
//! Persistence (`syq persist on`) does not use this: its logins stay open and
//! are shared.

use super::*;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long a login stays open for the next command.
const KEPT: Duration = Duration::from_secs(5);

/// How long the remote syq may take to answer on another command's login
/// before this command logs in itself. The network may have changed since.
pub(super) const ANSWER: Duration = Duration::from_secs(10);

/// The options of a login that may go on to another command: it stays open for
/// `KEPT`. OpenSSH moves it to the background once it has logged in. Its port
/// forwards would stay as long.
const OPTIONS: &[&str] = &["-o", "ControlPersist=5", "-o", NO_FORWARDS];

/// For every session on such a login: ssh would add its forwards to the login.
pub(super) const NO_FORWARDS: &str = "ClearAllForwardings=yes";

#[derive(Debug)]
pub(super) struct KeptLogin {
    /// Where the logins that belong to no command are.
    waiting: PathBuf,
    state: std::sync::Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// The `key` of the login at this command's control socket, if that login
    /// can go on to another command.
    key: Option<String>,
    /// Another command's login did not work, so this one makes its own.
    own_only: bool,
}

impl KeptLogin {
    /// `parent` is a directory that only this user can reach. The control
    /// socket must be on the same filesystem.
    pub(super) fn new(parent: &Path) -> Self {
        Self {
            waiting: parent.join("logins"),
            state: Default::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Whether this command's login can go on to another one.
    pub(super) fn goes_on(&self) -> bool {
        self.state().key.is_some()
    }

    /// Whether this command has a login at `socket` that further sessions,
    /// also control sessions, can use.
    pub(super) fn is_open(&self, socket: &Path) -> bool {
        self.goes_on() && crate::persistence::socket_is_ready(socket).unwrap_or(true)
    }

    /// Take over a login for `key` at `socket`. If there is none, the login
    /// that this command then makes can go on to another one.
    pub(super) fn take(&self, key: Option<String>, socket: &Path) -> bool {
        let mut state = self.state();
        let taken = key
            .as_ref()
            .filter(|_| !state.own_only)
            .is_some_and(|key| self.claim(key, socket));
        state.key = key;
        taken
    }

    fn claim(&self, key: &str, socket: &Path) -> bool {
        let now = now();
        let mut waiting: Vec<_> = self
            .waiting()
            .filter(|login| login.key == key && login.since.abs_diff(now) < KEPT)
            .collect();
        waiting.sort_by_key(|login| std::cmp::Reverse(login.since));
        waiting.iter().any(|login| {
            // Only one command can move it.
            std::fs::rename(&login.path, socket).is_ok()
                && (crate::persistence::socket_is_ready(socket).unwrap_or(false) || {
                    let _ = std::fs::remove_file(socket);
                    false
                })
        })
    }

    /// This command's own login ends with it after all.
    pub(super) fn end_with_command(&self) {
        self.state().key = None;
    }

    /// The options for this command's own login.
    pub(super) fn options(&self) -> &'static [&'static str] {
        if self.goes_on() {
            OPTIONS
        } else {
            &[]
        }
    }

    /// The login at `socket` does not work for this command.
    pub(super) fn forget(&self, socket: &Path) {
        *self.state() = State {
            key: None,
            own_only: true,
        };
        let _ = std::fs::remove_file(socket);
    }

    /// This command ends: leave its login at `socket` to the next one.
    pub(super) fn leave(&self, socket: &Path) {
        let Some(key) = self.state().key.take().filter(|_| socket.exists()) else {
            return;
        };
        let _ = std::fs::DirBuilder::new().mode(0o700).create(&self.waiting);
        static LEFT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let now = now();
        let name = format!(
            "{key}-{}-{}-{}",
            now.as_millis(),
            std::process::id(),
            LEFT.fetch_add(1, Ordering::Relaxed)
        );
        let _ = std::fs::rename(socket, self.waiting.join(name));
        // OpenSSH cannot remove a socket that was moved.
        for login in self.waiting() {
            if login.since.abs_diff(now) > 2 * KEPT {
                let _ = std::fs::remove_file(login.path);
            }
        }
    }

    fn waiting(&self) -> impl Iterator<Item = Waiting> {
        std::fs::read_dir(&self.waiting)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name();
                let mut parts = name.to_str()?.split('-');
                Some(Waiting {
                    key: parts.next()?.to_owned(),
                    since: Duration::from_millis(parts.next()?.parse().ok()?),
                    path: entry.path(),
                })
            })
    }
}

/// A login that belongs to no command.
struct Waiting {
    key: String,
    /// By the wall clock, which goes on while the computer sleeps. This can be
    /// later than when another command began to look.
    since: Duration,
    path: PathBuf,
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Names a login that `rsh` makes and whose settings are `config`, as
/// `ssh -G` prints them. Two logins with the same name are as good as each
/// other: same account, same settings and same agent. None if the login
/// should not outlast its command, because ssh cannot run in `/` for it. A
/// login in the background would keep the user's current directory in use, so
/// that its disk could not be unmounted.
pub(super) fn key(rsh: &[String], config: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    if !same_anywhere(rsh, config, |name| std::env::var_os(name)) {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut add = |part: &[u8]| {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    };
    for word in rsh {
        add(word.as_bytes());
    }
    // The control socket of each command is a different one.
    for line in config.lines().filter(|line| !line.starts_with("control")) {
        add(line.as_bytes());
    }
    let agent = crate::agent_broker::configured_agent_socket(config.as_bytes()).ok()?;
    if let Some(agent) = agent {
        add(agent.as_os_str().as_bytes());
        // A link can lead to another agent than before.
        if let Ok(agent) = std::fs::metadata(&agent) {
            add(&agent.dev().to_be_bytes());
            add(&agent.ino().to_be_bytes());
        }
    }
    // Who the user is for Kerberos, and the display that a login forwards.
    for name in ["KRB5CCNAME", "DISPLAY"] {
        add(std::env::var_os(name).unwrap_or_default().as_bytes());
    }
    Some(
        hasher.finalize()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

/// Whether ssh would do the same in any directory, and whatever variables
/// other than those in `key` are set.
fn same_anywhere(
    rsh: &[String],
    config: &str,
    variable: impl Fn(&str) -> Option<OsString>,
) -> bool {
    let Some((program, options)) = rsh.split_first() else {
        return false;
    };
    // Settings that name files. Each of the first ones names a single file,
    // which can have spaces in its name.
    const FILE: &[&str] = &[
        "certificatefile",
        "forwardagent",
        "identityagent",
        "identityfile",
        "pkcs11provider",
        "securitykeyprovider",
        "xauthlocation",
    ];
    const FILES: &[&str] = &[
        "globalknownhostsfile",
        "revokedhostkeys",
        "userknownhostsfile",
    ];
    let absolute = |path: &str| {
        path.starts_with(['/', '~'])
            || path.starts_with("%d/")
            || matches!(path, "none" | "yes" | "no" | "internal" | "SSH_AUTH_SOCK")
    };
    let program_is_absolute = if program.contains('/') {
        program.starts_with('/')
    } else {
        variable("PATH")
            .is_some_and(|path| std::env::split_paths(&path).all(|path| path.is_absolute()))
    };
    // ssh looks for a program without a `/` in its name in `PATH`.
    let variable_is_absolute = |name: &str| {
        variable(name).is_none_or(|value| {
            let value = value.as_bytes();
            value.starts_with(b"/") || (name != "SSH_AUTH_SOCK" && !value.contains(&b'/'))
        })
    };
    program_is_absolute
        // This refuses relative paths when it is given no directory.
        && persistent_ssh_options(options, None).is_some()
        && ["SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_SK_HELPER", "SSH_PKCS11_HELPER"]
            .iter()
            .all(|name| variable_is_absolute(name))
        && !config.contains("${")
        && crate::ssh_config::entries(config).all(|(name, value)| match name {
            "knownhostscommand" => value == "none",
            // The output would end when the login goes to the background.
            "loglevel" => !value.starts_with("DEBUG"),
            name if FILE.contains(&name) => absolute(value),
            name if FILES.contains(&name) => value.split(' ').all(absolute),
            _ => true,
        })
}

/// Reads what ssh prints. On another command's login, reading times out unless
/// the first of it comes `by` then. To end that ssh would not end the output:
/// OpenSSH gives the session's pipes to the process that has the login.
pub(super) struct Answer {
    pub(super) output: std::process::ChildStdout,
    /// Until something came.
    pub(super) by: Option<std::time::Instant>,
}

impl Read for Answer {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if let Some(by) = self.by {
            crate::agent_socket::wait(&self.output, libc::POLLIN, by)?;
        }
        let read = self.output.read(out)?;
        self.by = None;
        Ok(read)
    }
}

/// Ask OpenSSH to end the login at `socket`, which no longer answers. It would
/// otherwise wait for the network for many minutes.
pub(super) fn end(ssh: &str, socket: &Path) {
    let mut exit = Command::new(ssh);
    exit.args(["-q", "-F", "none", "-O", "exit", "-S"])
        .arg(crate::persistence::openssh_control_path(socket))
        .args(["--", "none"]);
    let _ = crate::process::capture_output_bounded(
        "ending an SSH login",
        &mut exit,
        std::time::Instant::now() + Duration::from_secs(1),
        &|| false,
        64 * 1024,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// A command with an open login at the returned socket.
    fn command(parent: &Path, name: &str) -> (KeptLogin, PathBuf) {
        let directory = parent.join(name);
        std::fs::create_dir(&directory).unwrap();
        (KeptLogin::new(parent), directory.join("socket"))
    }

    fn some(key: &str) -> Option<String> {
        Some(key.to_owned())
    }

    fn waiting(parent: &Path) -> Vec<String> {
        std::fs::read_dir(parent.join("logins"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[test]
    fn openssh_keeps_a_login_as_long_as_syq_looks_for_it() {
        assert_eq!(OPTIONS[1], format!("ControlPersist={}", KEPT.as_secs()));
    }

    #[test]
    fn a_login_goes_to_one_command_with_the_same_key() {
        let parent = crate::test_support::short_tempdir().unwrap();
        let (first, socket) = command(parent.path(), "first");
        assert!(!first.is_open(&socket));
        assert!(!first.take(some("key"), &socket));
        assert_eq!(first.options(), OPTIONS);
        let _login = UnixListener::bind(&socket).unwrap();
        assert!(first.is_open(&socket));
        first.leave(&socket);
        // Leaving happens once, and then this is no command's login.
        assert!(!first.is_open(&socket));
        first.leave(&socket);

        let (other, others) = command(parent.path(), "other");
        assert!(!other.take(some("another"), &others));
        assert!(!other.take(None, &others));
        assert_eq!(other.options(), [""; 0]);
        let (second, taken) = command(parent.path(), "second");
        assert!(second.take(some("key"), &taken));
        assert!(second.is_open(&taken));
        assert!(!other.take(some("key"), &others));
        second.leave(&taken);
        assert!(other.take(some("key"), &others));
    }

    #[test]
    fn a_login_that_ended_or_is_too_old_is_not_used() {
        let parent = crate::test_support::short_tempdir().unwrap();
        let (command, socket) = command(parent.path(), "command");
        let logins = parent.path().join("logins");
        std::fs::create_dir(&logins).unwrap();
        let bind = |age: Duration| {
            let since = (now() - age).as_millis();
            UnixListener::bind(logins.join(format!("key-{since}-1-0"))).unwrap()
        };
        drop(bind(Duration::from_secs(1)));
        assert!(!command.take(some("key"), &socket));
        assert!(!socket.exists());
        assert!(waiting(parent.path()).is_empty());

        let _old = bind(KEPT);
        assert!(!command.take(some("key"), &socket));
        let _older = bind(3 * KEPT);
        let name = |name: &str| std::fs::write(logins.join(name), "").unwrap();
        name("not_a_login");
        // From before the clock was set back.
        name("key-99999999999999-1-0");
        let _login = UnixListener::bind(&socket).unwrap();
        command.leave(&socket);
        let mut left = waiting(parent.path());
        left.sort();
        assert_eq!(left.len(), 3, "{left:?}");
        assert_eq!(left[2], "not_a_login");
    }

    /// A command can leave its login after another one looked at the clock.
    #[test]
    fn a_login_from_a_moment_ahead_is_neither_removed_nor_ignored() {
        let parent = crate::test_support::short_tempdir().unwrap();
        let (command, socket) = command(parent.path(), "command");
        let logins = parent.path().join("logins");
        std::fs::create_dir(&logins).unwrap();
        let ahead = (now() + Duration::from_secs(2)).as_millis();
        let _ahead = UnixListener::bind(logins.join(format!("key-{ahead}-1-0"))).unwrap();
        assert!(!command.take(some("other"), &socket));
        let own = UnixListener::bind(&socket).unwrap();
        command.leave(&socket);
        drop(own);
        assert_eq!(waiting(parent.path()).len(), 2);
        assert!(command.take(some("key"), &socket));
    }

    #[test]
    fn after_a_login_that_did_not_work_a_command_makes_its_own() {
        let parent = crate::test_support::short_tempdir().unwrap();
        let (command, socket) = command(parent.path(), "command");
        std::fs::create_dir(parent.path().join("logins")).unwrap();
        for since in [now(), now()] {
            let name = format!("logins/key-{}-1-{}", since.as_millis(), since.as_nanos());
            std::mem::forget(UnixListener::bind(parent.path().join(name)).unwrap());
        }
        assert!(command.take(some("key"), &socket));
        command.forget(&socket);
        assert!(!command.is_open(&socket));
        assert!(!command.take(some("key"), &socket));
        // That one can go on to the next command.
        assert_eq!(command.options(), OPTIONS);
    }

    const CONFIG: &str = "user alice
hostname box.example
controlpath /run/1/socket
securitykeyprovider internal
forwardagent yes
identityagent ~/Library/Group Containers/agent.sock
identityfile ~/.ssh/id_ed25519
identityfile %d/.ssh/key
userknownhostsfile /home/alice/.ssh/known_hosts /home/alice/.ssh/known_hosts2
globalknownhostsfile none
sendenv LANG
";

    fn words(command: &str) -> Vec<String> {
        shell_words::split(command).unwrap()
    }

    #[test]
    fn only_logins_with_the_same_settings_have_the_same_key() {
        let of = |rsh: &str, config: &str| key(&words(rsh), config).unwrap();
        let ssh = of("/bin/ssh", CONFIG);
        assert_eq!(ssh.len(), 32);
        // Every command has its own control socket.
        let elsewhere = CONFIG.replace("/run/1", "/run/2");
        assert_eq!(of("/bin/ssh", &elsewhere), ssh);
        assert_ne!(of("/bin/ssh", &CONFIG.replace("alice", "bob")), ssh);
        assert_ne!(of("/bin/ssh -i /key", CONFIG), ssh);
        assert_ne!(of("/usr/bin/ssh", CONFIG), ssh);
    }

    #[test]
    fn a_login_that_depends_on_the_directory_is_not_kept() {
        let kept = |rsh: &str, line: &str, set: (&str, &str)| {
            same_anywhere(
                &words(rsh),
                &format!("{CONFIG}{line}\n"),
                |name| match name {
                    name if name == set.0 => Some(set.1.into()),
                    "PATH" => Some("/usr/bin:/bin".into()),
                    "SSH_AUTH_SOCK" => Some("/run/agent".into()),
                    _ => None,
                },
            )
        };
        let none = ("", "");
        assert!(kept("ssh", "", none));
        assert!(kept("/usr/bin/ssh -A -i ~/key", "", none));
        assert!(kept("ssh", "", ("SSH_ASKPASS", "askpass")));
        for rsh in [
            "./ssh",
            "ssh -i key",
            "ssh -F config",
            "ssh -o IdentityFile=key",
        ] {
            assert!(!kept(rsh, "", none), "{rsh}");
        }
        for line in [
            "identityfile key",
            "identityfile %h/key",
            "identityfile /keys/${KEY}",
            "identityagent $AGENT",
            "certificatefile key-cert.pub",
            "userknownhostsfile /known_hosts known_hosts",
            "revokedhostkeys revoked",
            "knownhostscommand /bin/keys %H",
            "forwardagent agent.sock",
            "loglevel DEBUG",
        ] {
            assert!(!kept("ssh", line, none), "{line}");
        }
        for set in [
            ("PATH", "/usr/bin:bin"),
            ("PATH", "/usr/bin:"),
            ("SSH_AUTH_SOCK", "run/agent"),
            ("SSH_AUTH_SOCK", "agent"),
            ("SSH_ASKPASS", "./askpass"),
        ] {
            assert!(!kept("ssh", "", set), "{set:?}");
        }
        assert!(!same_anywhere(&[], CONFIG, |_| None));
    }
}
