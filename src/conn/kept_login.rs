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
//! A small process goes with the login (`session_pool`). It keeps a session
//! open in which the remote syq already runs, so that the next command need not
//! start one.
//!
//! Persistence (`syq persist on`) does not use this: its logins stay open and
//! are shared.

use super::*;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long a login stays open for the next command.
const KEPT: Duration = Duration::from_secs(5);

/// [`KEPT`], or longer in a test whose commands may be slow to start.
pub(crate) fn kept() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(seconds) = std::env::var("SYQ_TEST_KEPT_LOGIN_SECONDS")
        .ok()
        .and_then(|seconds| seconds.parse().ok())
    {
        return Duration::from_secs(seconds);
    }
    KEPT
}

/// A connection that has carried much lately carries as much at once again. Linux
/// halves that whenever it has been idle for as long as it would wait for an answer,
/// which is some hundred milliseconds.
const JUST_NOW: Duration = Duration::from_secs(1);

/// How old a login may be when the next command takes it over. In a long loop,
/// the host's name may lead to another machine after a while, or the account
/// may have changed there.
const OLDEST: Duration = Duration::from_secs(60);

/// How long the remote syq may take to answer on another command's login
/// before this command logs in itself. The network may have changed since. A
/// server where syq takes longer than this to start would cost every command
/// that time.
const ANSWER: Duration = Duration::from_secs(20);

/// [`ANSWER`], or less in a test in which none comes.
pub(super) fn answer_time() -> Duration {
    #[cfg(debug_assertions)]
    if let Some(seconds) = std::env::var("SYQ_TEST_ANSWER_SECONDS")
        .ok()
        .and_then(|seconds| seconds.parse().ok())
    {
        return Duration::from_secs(seconds);
    }
    ANSWER
}

/// How long ending a login may take. It usually takes a few milliseconds, and
/// an interrupted command has little time.
const END: Duration = Duration::from_millis(200);

#[derive(Debug)]
pub(super) struct KeptLogin {
    /// Where the logins that belong to no command are, and the sockets of the
    /// processes that keep sessions open for them.
    waiting: PathBuf,
    sessions: PathBuf,
    state: std::sync::Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// The `key` of the login at this command's control socket, if that login
    /// can go on to another command.
    key: Option<String>,
    /// When that login was made, and a name that no other login has.
    made: Duration,
    id: String,
    /// How many commands have used it before this one, and how long before that the last
    /// one had left it.
    before: (usize, Duration),
    /// `sent` for this command.
    sent: String,
    /// The sessions that waited or were being opened for the next command have
    /// been closed.
    made_room: bool,
    /// That login did not answer in time, so it must not go on.
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Another command's login did not work, so this one makes its own.
    own_only: bool,
    /// The `key` of this command's login that ended, if the next one like it
    /// can stay.
    ended: Option<String>,
    /// What to open sessions for the next command with.
    endpoint: Option<crate::session_pool::PoolEndpoint>,
}

impl KeptLogin {
    /// `parent` is a directory that only this user can reach. The control
    /// socket must be on the same filesystem.
    pub(super) fn new(parent: &Path) -> Self {
        Self {
            waiting: parent.join("logins"),
            sessions: parent.join("sessions"),
            state: Default::default(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Whether this command has a login at `socket` that further sessions,
    /// also control sessions, can use.
    pub(super) fn is_open(&self, socket: &Path) -> bool {
        self.state().key.is_some() && crate::persistence::socket_is_ready(socket).unwrap_or(true)
    }

    /// Whether the login of this command is one for `key`.
    pub(super) fn is_for(&self, key: &Option<String>) -> bool {
        key.is_some() && self.state().key == *key
    }

    /// Take over a login for `key` at `socket`. If there is none, the login
    /// that this command then makes can go on to another one.
    pub(super) fn take(&self, key: Option<String>, socket: &Path) -> bool {
        let mut state = self.state();
        let taken = key
            .as_ref()
            .filter(|_| !state.own_only)
            .and_then(|key| self.claim(key, socket));
        state.key = key;
        state.before = taken.as_ref().map_or_else(Default::default, |login| {
            (login.users, login.since.abs_diff(now()))
        });
        (state.made, state.id) = match &taken {
            Some(login) => (login.made, login.id.clone()),
            None => (now(), new_id()),
        };
        taken.is_some()
    }

    /// Whether this looks like one of the commands in a loop: at least the third one on
    /// this login, which the last one used until just now.
    pub(super) fn is_in_loop(&self) -> bool {
        // A test's commands may be slow to start.
        let just_now = JUST_NOW.max(kept().saturating_sub(KEPT));
        let (users, waited) = self.state().before;
        users >= 2 && waited < just_now
    }

    /// This command makes a login for `key` that ends with what it is for.
    pub(super) fn note(&self, key: Option<String>) {
        let mut state = self.state();
        state.ended = key;
        state.key = None;
    }

    /// Whether the login for `key` that this command makes now is like the
    /// one in `note`. Then it can stay.
    pub(super) fn keep_if_noted(&self, key: impl FnOnce() -> Option<String>) -> bool {
        let Some(ended) = self.state().ended.take() else {
            return false;
        };
        let key = key().filter(|key| *key == ended);
        let mut state = self.state();
        (state.made, state.id) = (now(), new_id());
        state.before = Default::default();
        state.key = key;
        state.key.is_some()
    }

    /// The next command can use sessions like this one's.
    pub(super) fn serves(&self, endpoint: crate::session_pool::PoolEndpoint) {
        self.state().endpoint = Some(endpoint);
    }

    /// What ssh sends with the sessions of this command, if `config` are its
    /// settings.
    pub(super) fn sends(&self, config: &str) {
        self.state().sent = sent(config);
    }

    /// The session that was opened for this command, on the login that it took
    /// over.
    pub(super) fn session(&self, program: &str) -> Option<crate::session_pool::PooledSession> {
        let (name, sent) = self.pool(&self.state())?;
        crate::session_pool::take(&name, program, Some(&sent))
    }

    /// This command is about to open sessions of its own, other than its first
    /// one, or that one if it cannot use the one that waits.
    pub(super) fn make_room(&self) {
        let mut state = self.state();
        if !std::mem::replace(&mut state.made_room, true) {
            if let Some((name, _)) = self.pool(&state) {
                crate::session_pool::make_room(&name);
            }
        }
    }

    /// Names the process that keeps sessions open for this login, if it can
    /// have one, and says what ssh sends with these.
    fn pool(&self, state: &State) -> Option<(PathBuf, String)> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_NO_KEPT_SESSION").is_some() {
            return None;
        }
        state.key.as_ref()?;
        let name = self.sessions.join(&state.id);
        // The longest path of a socket, whose address has room for no more on
        // macOS.
        let link = crate::session_pool::login_link(&name, &state.id);
        (link.as_os_str().len() < 104).then(|| (name, state.sent.clone()))
    }

    fn claim(&self, key: &str, socket: &Path) -> Option<Waiting> {
        let now = now();
        let mut waiting: Vec<_> = self
            .waiting()
            .filter(|login| {
                login.key == key
                    && login.since.abs_diff(now) < kept()
                    && login.made.abs_diff(now) < OLDEST
            })
            .collect();
        waiting.sort_by_key(|login| std::cmp::Reverse(login.since));
        waiting.into_iter().find(|login| {
            // Only one command can move it.
            std::fs::rename(&login.path, socket).is_ok()
                && (is_ready(socket) || {
                    let _ = std::fs::remove_file(socket);
                    false
                })
        })
    }

    /// This command's own login ends with it after all.
    pub(super) fn end_with_command(&self) {
        self.state().key = None;
    }

    /// The options for this command's own login. One that may go on to another
    /// command stays open. OpenSSH moves it to the background once it has
    /// logged in.
    pub(super) fn options(&self) -> Vec<String> {
        if self.state().key.is_some() {
            vec!["-o".into(), format!("ControlPersist={}", kept().as_secs())]
        } else {
            Vec::new()
        }
    }

    /// The login at `socket` does not work for this command, and no other one can
    /// find it.
    pub(super) fn forget(&self, socket: &Path) {
        let mut state = self.state();
        if let Some((name, _)) = self.pool(&state) {
            crate::session_pool::make_room(&name);
        }
        *state = State {
            own_only: true,
            ..Default::default()
        };
        end(socket, std::time::Instant::now() + END);
        let _ = std::fs::remove_file(socket);
    }

    /// This command ends: leave its login at `socket` to the next one, unless
    /// a signal ends the command. That may have ended its ssh first, and this
    /// be the result.
    pub(super) fn leave(&self, socket: &Path) {
        use crate::process::{signals, termination};
        let mut state = self.state();
        if termination::is_terminating()
            || signals::operation_has_failed()
            || state.silent.load(Ordering::Relaxed)
        {
            return end(socket, std::time::Instant::now() + END);
        }
        let sessions = state.endpoint.take().zip(self.pool(&state));
        let (made, now) = (state.made, now());
        let of_use = |_: &String| made.abs_diff(now) < OLDEST && is_ready(socket);
        let Some(key) = state.key.take().filter(of_use) else {
            if let Some((_, (name, _))) = sessions {
                crate::session_pool::make_room(&name);
            }
            return;
        };
        let _ = std::fs::DirBuilder::new().mode(0o700).create(&self.waiting);
        let name = format!(
            "{key}-{}-{}-{}-{}",
            now.as_millis(),
            made.as_millis(),
            state.id,
            state.before.0 + 1,
        );
        // Once the login waits, the next command can move it at any time.
        let sessions = sessions.and_then(|(endpoint, (name, sent))| {
            let _ = std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&self.sessions);
            let link = crate::session_pool::login_link(&name, &new_id());
            std::fs::hard_link(socket, &link).ok()?;
            Some((name, endpoint, sent, link))
        });
        let waits = self.waiting.join(name);
        let left = std::fs::rename(socket, &waits).is_ok();
        if let Some((name, endpoint, sent, link)) = sessions {
            if left {
                crate::session_pool::wait(&name, &endpoint, &sent, &waits, &link);
            } else {
                let _ = std::fs::remove_file(link);
            }
        }
        // OpenSSH cannot remove a socket that was moved.
        for login in self.waiting() {
            if login.since.abs_diff(now) > 2 * kept() {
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
                let key = parts.next()?.to_owned();
                let mut time = || Some(Duration::from_millis(parts.next()?.parse().ok()?));
                Some(Waiting {
                    key,
                    since: time()?,
                    made: time()?,
                    // Another build can have named it otherwise.
                    id: (parts.next())
                        .filter(|id| id.len() == new_id().len())
                        .map_or_else(new_id, str::to_owned),
                    users: (parts.next())
                        .and_then(|users| users.parse().ok())
                        .unwrap_or(1),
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
    made: Duration,
    id: String,
    /// How many commands have used it.
    users: usize,
    path: PathBuf,
}

/// Names a login. Logins that begin at once must not share a name.
fn new_id() -> String {
    let mut id = [0; 8];
    if getrandom::fill(&mut id).is_err() {
        id = (now().as_nanos() as u64 ^ (u64::from(std::process::id()) << 40)).to_be_bytes();
    }
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn is_ready(socket: &Path) -> bool {
    crate::persistence::socket_is_ready(socket).unwrap_or(false)
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Names a login that `rsh` makes to `host` and whose settings are `config`, as
/// `ssh -G` prints them. Not every ssh prints the host as it was given, on
/// which other settings can depend. Two logins with the same name are as good as each
/// other: same account, same settings and same agent. None if the login
/// should not outlast its command.
pub(super) fn key(rsh: &[String], host: &str, config: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let mut variables = Vec::new();
    for (name, value) in std::env::vars_os() {
        match name.into_string() {
            Ok(name) if name == "PATH" || is_for_ssh(&name) => {
                variables.push((name, value.into_string().ok()?));
            }
            _ => {}
        }
    }
    variables.sort();
    if !can_outlast_command(rsh, config, &variables) {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut add = |part: &[u8]| {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    };
    add(host.as_bytes());
    for word in rsh {
        add(word.as_bytes());
    }
    // The control socket of each command is a different one.
    for line in config.lines().filter(|line| !line.starts_with("control")) {
        add(line.as_bytes());
    }
    for (name, value) in &variables {
        add(name.as_bytes());
        add(value.as_bytes());
    }
    // A link can lead to another agent than before. ssh can log in with one
    // agent and forward another one.
    let agents = [
        std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from),
        crate::agent_broker::configured_agent_socket(config.as_bytes()).ok()?,
        crate::ssh_config::value(config, "forwardagent").map(PathBuf::from),
    ];
    for agent in agents {
        let found = agent
            .filter(|agent| agent.is_absolute())
            .and_then(|agent| std::fs::metadata(agent).ok());
        let (device, inode) = found.map_or((0, 0), |agent| (agent.dev(), agent.ino()));
        add(&device.to_be_bytes());
        add(&inode.to_be_bytes());
    }
    // The same goes for the keys, and for what ssh looks for next to each: its
    // public half and its certificate. And a new login would not accept a server
    // whose key has been revoked, or is no longer known.
    let home = crate::agent_broker::ssh_home();
    let files = crate::ssh_config::entries(config)
        .flat_map(|(name, value)| match name {
            "identityfile" | "certificatefile" => ["", ".pub", "-cert", "-cert.pub"]
                .map(|part| format!("{value}{part}"))
                .to_vec(),
            // Several files, or one with spaces in its name: ssh prints no quotes.
            name if TRUST.contains(&name) => std::iter::once(value)
                .chain(value.split(' '))
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        })
        .map(|path| match (path.strip_prefix("~/"), &home) {
            (Some(path), Some(home)) => home.join(path.trim_start_matches('/')),
            _ => PathBuf::from(path),
        })
        // Not `none`.
        .filter(|path| path.is_absolute());
    for file in files {
        let found = std::fs::metadata(file).ok();
        let of = |file: std::fs::Metadata| {
            // On macOS, whatever is written to `/dev/null` changes that.
            let changed = match file.is_file() {
                true => [file.ctime() as u64, file.ctime_nsec() as u64],
                false => [0; 2],
            };
            [file.dev(), file.ino(), changed[0], changed[1]]
        };
        for number in found.map_or([0; 4], of) {
            add(&number.to_be_bytes());
        }
    }
    // The same address can lead to another machine in another container, and the
    // same path to another key.
    #[cfg(target_os = "linux")]
    for namespace in ["/proc/self/ns/net", "/proc/self/ns/mnt"] {
        if let Ok(namespace) = std::fs::metadata(namespace) {
            add(&namespace.dev().to_be_bytes());
            add(&namespace.ino().to_be_bytes());
        }
    }
    Some(
        hasher.finalize()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

/// Names the variables of this command that ssh sends with each session, and
/// their values. A server can set them for the session's program. ssh takes
/// them from the command that opens the session, not from that of the login.
fn sent(config: &str) -> String {
    use sha2::{Digest, Sha256};
    let patterns: Vec<_> = crate::ssh_config::entries(config)
        .filter(|(name, _)| *name == "sendenv")
        .flat_map(|(_, patterns)| patterns.split_whitespace())
        .collect();
    let mut variables: Vec<_> = std::env::vars_os()
        .filter(|(name, _)| {
            let name = std::os::unix::ffi::OsStrExt::as_bytes(name.as_os_str());
            patterns
                .iter()
                .any(|pattern| matches_pattern(pattern.as_bytes(), name))
        })
        .collect();
    variables.sort();
    let mut hasher = Sha256::new();
    for (name, value) in &variables {
        for part in [name, value] {
            let part = std::os::unix::ffi::OsStrExt::as_bytes(part.as_os_str());
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part);
        }
    }
    let digest = hasher.finalize();
    digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether `name` matches one of OpenSSH's patterns, with `*` and `?`.
fn matches_pattern(pattern: &[u8], name: &[u8]) -> bool {
    match (pattern, name) {
        ([], []) => true,
        ([b'*', rest @ ..], _) => (0..=name.len()).any(|at| matches_pattern(rest, &name[at..])),
        ([b'?', pattern @ ..], [_, name @ ..]) => matches_pattern(pattern, name),
        ([expected, pattern @ ..], [found, name @ ..]) if expected == found => {
            matches_pattern(pattern, name)
        }
        _ => false,
    }
}

/// Whether ssh takes something about a login from this variable: the agent, who
/// the user is for Kerberos, the display that it forwards, libraries, helpers,
/// or the language, which can be part of an agent's path.
fn is_for_ssh(name: &str) -> bool {
    ["SSH_", "KRB5", "GSS"]
        .iter()
        .any(|kind| name.starts_with(kind))
        || matches!(name, "DISPLAY" | "XAUTHORITY" | "LC_ALL")
}

/// Whether what such a variable names is the same in any directory.
fn is_the_same_anywhere(name: &str, value: &str) -> bool {
    match name {
        "PATH" => std::env::split_paths(value).all(|path| path.is_absolute()),
        "SSH_AUTH_SOCK" | "SSH_SK_HELPER" | "SSH_PKCS11_HELPER" | "XAUTHORITY" => {
            value.is_empty() || value.starts_with('/')
        }
        // Without a `/` it is looked for in `PATH` or where libraries are.
        "SSH_ASKPASS" | SECURITY_KEYS => value.starts_with('/') || !value.contains('/'),
        // Files of several kinds, some of them in lists.
        name if name.starts_with("KRB5") || name.starts_with("GSS") => {
            let no_file = ["KEYRING:", "KCM:", "API:", "MEMORY:"];
            let files = ["FILE:", "WRFILE:", "DIR:"]
                .iter()
                .find_map(|kind| value.strip_prefix(kind))
                .unwrap_or(value);
            no_file.iter().any(|kind| value.starts_with(kind))
                || files
                    .split(':')
                    .all(|file| file.is_empty() || file.starts_with('/'))
        }
        _ => true,
    }
}

/// Settings that name the files which say what servers to trust.
const TRUST: &[&str] = &[
    "globalknownhostsfile",
    "revokedhostkeys",
    "userknownhostsfile",
];

/// The variable that names a library for security keys.
const SECURITY_KEYS: &str = "SSH_SK_PROVIDER";

/// Whether a login can outlast its command. It would keep port forwards and a
/// log open as well. It has to run in `/`, or it would keep the user's current
/// directory in use, so that its disk could not be unmounted. So ssh has to do
/// the same in any directory. `variables` are those of `is_for_ssh`, and `PATH`.
fn can_outlast_command(rsh: &[String], config: &str, variables: &[(String, String)]) -> bool {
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
    // Where a `%` in it leads, only ssh knows.
    let absolute =
        |path: &str| (path.starts_with('/') || path.starts_with("~/")) && !path.contains('%');
    // Only these settings know such a value. For another one it is a file.
    let special = |name: &str, value: &str| match name {
        "forwardagent" => matches!(value, "yes" | "no"),
        "identityagent" => matches!(value, "none" | "SSH_AUTH_SOCK"),
        "securitykeyprovider" => {
            value == "internal" || value.strip_prefix('$') == Some(SECURITY_KEYS)
        }
        "identityfile"
        | "pkcs11provider"
        | "revokedhostkeys"
        | "globalknownhostsfile"
        | "userknownhostsfile" => value == "none",
        _ => false,
    };
    (program.starts_with('/') || !program.contains('/'))
        // This refuses relative paths when it is given no directory.
        && persistent_ssh_options(options, None).is_some()
        && variables.iter().any(|(name, _)| name == "PATH")
        && variables
            .iter()
            .all(|(name, value)| is_the_same_anywhere(name, value))
        && !config.contains("${")
        && crate::ssh_config::entries(config).all(|(name, value)| match name {
            "localforward" | "remoteforward" | "dynamicforward" => false,
            "tunnel" => matches!(value, "no" | "false"),
            "knownhostscommand" => value == "none",
            // The output would end when the login goes to the background.
            "loglevel" => !value.starts_with("DEBUG") && value != "VERBOSE",
            "logverbose" => value == "none",
            name if FILE.contains(&name) => absolute(value) || special(name, value),
            name if TRUST.contains(&name) => {
                special(name, value) || value.split(' ').all(absolute)
            }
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
    /// The same for a session that the copy does not need. Until it is open, reading
    /// times out once the copy has returned.
    pub(super) opening: Option<Opening>,
}

/// A session that is being opened for a copy.
#[derive(Clone)]
pub(super) struct Opening {
    pub(super) copy: std::sync::Arc<super::WorkerSetups>,
    pub(super) is_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// How long it may take.
    pub(super) by: Option<std::time::Instant>,
}

impl Read for Answer {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        use crate::agent_socket::wait;
        if let Some(by) = self.by {
            wait(&self.output, libc::POLLIN, by)?;
        }
        while let Some(Opening { copy, is_open, by }) = &self.opening {
            if is_open.load(Ordering::Acquire) {
                self.opening = None;
                break;
            }
            let soon = std::time::Instant::now() + Duration::from_millis(50);
            let is_late = by.is_some_and(|by| by <= std::time::Instant::now());
            let goes_on = !is_late && !copy.is_closed();
            match wait(&self.output, libc::POLLIN, soon) {
                Err(late) if late.kind() == std::io::ErrorKind::TimedOut && goes_on => {}
                waited => {
                    waited?;
                    break;
                }
            }
        }
        let read = self.output.read(out)?;
        self.by = None;
        Ok(read)
    }
}

/// The same for a session that was opened before this command. Its hello says
/// nothing about whether the server can still be reached. So reading times out
/// unless something else comes `by` then.
pub(super) struct FreshAnswer {
    output: std::fs::File,
    by: Option<std::time::Instant>,
    greeted: std::sync::Arc<std::sync::atomic::AtomicBool>,
    silent: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl FreshAnswer {
    /// The caller sets `greeted` once it has the hello.
    pub(super) fn new(
        output: std::fs::File,
        by: std::time::Instant,
        greeted: std::sync::Arc<std::sync::atomic::AtomicBool>,
        login: &KeptLogin,
    ) -> Self {
        Self {
            output,
            by: Some(by),
            greeted,
            silent: login.state().silent.clone(),
        }
    }
}

impl Read for FreshAnswer {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let Some(by) = self.by else {
            return self.output.read(out);
        };
        if let Err(error) = crate::agent_socket::wait(&self.output, libc::POLLIN, by) {
            self.silent.store(true, Ordering::Relaxed);
            return Err(std::io::Error::new(
                error.kind(),
                "the server does not answer on the connection that an earlier command left open; the next command connects anew",
            ));
        }
        let read = self.output.read(out)?;
        if self.greeted.load(Ordering::Relaxed) {
            self.by = None;
        }
        Ok(read)
    }
}

/// Tell the ssh that has the login at `socket` to end it, as `ssh -O exit`
/// does. By itself it would wait for its sessions to end, and so for a server
/// that hangs or can no longer be reached. Returns `by` then, or [`END`] from
/// now, at the latest.
pub(crate) fn end(socket: &Path, by: std::time::Instant) {
    // OpenSSH's PROTOCOL.mux: a hello with the version, and a request to end.
    const REQUEST: [[u32; 3]; 2] = [[8, 1, 4], [8, 0x1000_0005, 0]];
    if let Ok(mut ssh) = crate::persistence::connect_without_waiting(socket) {
        let request: Vec<u8> = REQUEST
            .iter()
            .flatten()
            .flat_map(|number| number.to_be_bytes())
            .collect();
        // It ignores the request of a client that is gone. Its own end closes
        // the connection.
        let by = by.min(std::time::Instant::now() + END);
        let mut answer = [0; 64];
        let _ = ssh.write_all(&request);
        while crate::agent_socket::wait(&ssh, libc::POLLIN, by).is_ok() {
            match ssh.read(&mut answer) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }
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

    const OPTIONS: [&str; 2] = ["-o", "ControlPersist=5"];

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
        let bind = |waits: Duration, open: Duration| {
            let [since, made] = [waits, open].map(|age| (now() - age).as_millis());
            UnixListener::bind(logins.join(format!("key-{since}-{made}-1-0"))).unwrap()
        };
        let second = Duration::from_secs(1);
        drop(bind(second, second));
        assert!(!command.take(some("key"), &socket));
        assert!(!socket.exists());
        assert!(waiting(parent.path()).is_empty());

        let _old = bind(KEPT, KEPT);
        assert!(!command.take(some("key"), &socket));
        let _older = bind(3 * KEPT, 3 * KEPT);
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

        // In a loop, where each command takes it over in time.
        let _open = bind(second, OLDEST - second);
        assert!(command.take(some("key"), &socket));
        command.leave(&socket);
        let made = |name: &String| name.split('-').nth(2).unwrap().parse::<u128>().unwrap();
        let oldest = waiting(parent.path())
            .iter()
            .filter(|name| *name != "not_a_login")
            .map(made)
            .min();
        assert!(oldest.unwrap() <= (now() - OLDEST + second).as_millis());
        for login in waiting(parent.path()) {
            std::fs::remove_file(logins.join(login)).unwrap();
        }
        let _too_long = bind(second, OLDEST);
        assert!(!command.take(some("key"), &socket));
    }

    #[test]
    fn a_login_that_ended_is_not_left_to_the_next_command() {
        let parent = crate::test_support::short_tempdir().unwrap();
        let (command, socket) = command(parent.path(), "command");
        command.take(some("key"), &socket);
        drop(UnixListener::bind(&socket).unwrap());
        command.leave(&socket);
        assert!(!parent.path().join("logins").exists());
    }

    /// A command can leave its login after another one looked at the clock.
    #[test]
    fn a_login_from_a_moment_ahead_is_neither_removed_nor_ignored() {
        let parent = crate::test_support::short_tempdir().unwrap();
        let (command, socket) = command(parent.path(), "command");
        let logins = parent.path().join("logins");
        std::fs::create_dir(&logins).unwrap();
        let ahead = (now() + Duration::from_secs(2)).as_millis();
        let name = format!("key-{ahead}-{ahead}-1-0");
        let _ahead = UnixListener::bind(logins.join(name)).unwrap();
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
        let since = now().as_millis();
        for unique in [1, 2] {
            let name = format!("logins/key-{since}-{since}-1-{unique}");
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
userknownhostsfile /home/alice/.ssh/known_hosts /home/alice/.ssh/known_hosts2
globalknownhostsfile none
sendenv LANG
";

    fn words(command: &str) -> Vec<String> {
        shell_words::split(command).unwrap()
    }

    #[test]
    fn only_logins_with_the_same_settings_have_the_same_key() {
        let of = |rsh: &str, config: &str| key(&words(rsh), "box", config).unwrap();
        let ssh = of("/bin/ssh", CONFIG);
        assert_eq!(ssh.len(), 32);
        // Every command has its own control socket.
        let elsewhere = CONFIG.replace("/run/1", "/run/2");
        assert_eq!(of("/bin/ssh", &elsewhere), ssh);
        assert_ne!(of("/bin/ssh", &CONFIG.replace("alice", "bob")), ssh);
        assert_ne!(of("/bin/ssh -i /key", CONFIG), ssh);
        assert_ne!(of("/usr/bin/ssh", CONFIG), ssh);
        // Another name for it, which `%n` in a setting stands for.
        assert_ne!(key(&words("/bin/ssh"), "alias", CONFIG), Some(ssh));
    }

    /// What OpenSSH 10.6 prints without a configuration, except its lists of
    /// algorithms. It names more settings that are not set than older ones.
    const DEFAULTS: &str = "host example.invalid
user alice
hostname example.invalid
port 22
addressfamily any
batchmode no
canonicalizefallbacklocal yes
canonicalizehostname false
checkhostip no
compression no
controlmaster false
enablesshkeysign no
clearallforwardings no
exitonforwardfailure no
fingerprinthash SHA256
forwardx11 no
forwardx11trusted yes
gatewayports no
hashknownhosts no
hostbasedauthentication no
identitiesonly no
kbdinteractiveauthentication yes
nohostauthenticationforlocalhost no
passwordauthentication yes
permitlocalcommand no
proxyusefdpass no
pubkeyauthentication true
requesttty auto
sessiontype default
stdinnull no
forkafterauthentication no
streamlocalbindunlink no
stricthostkeychecking ask
tcpkeepalive true
tunnel false
verifyhostkeydns false
visualhostkey no
updatehostkeys true
enableescapecommandline no
warnweakcrypto yes
canonicalizemaxdots 1
connectionattempts 1
forwardx11timeout 1200
numberofpasswordprompts 3
serveralivecountmax 3
serveraliveinterval 0
requiredrsasize 1024
obscurekeystroketiming yes
loglevel INFO
securitykeyprovider internal
xauthlocation /usr/bin/xauth
identityfile ~/.ssh/id_rsa
identityfile ~/.ssh/id_ecdsa
identityfile ~/.ssh/id_ecdsa_sk
identityfile ~/.ssh/id_ed25519
identityfile ~/.ssh/id_ed25519_sk
identityfile ~/.ssh/id_mldsa44_ed25519
canonicaldomains none
globalknownhostsfile /etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2
userknownhostsfile /home/alice/.ssh/known_hosts /home/alice/.ssh/known_hosts2
revokedhostkeys none
logverbose none
channeltimeout none
permitremoteopen any
addkeystoagent false
forwardagent no
connecttimeout none
tunneldevice any:any
canonicalizepermittedcnames none
controlpersist no
escapechar ~
ipqos ef cs0
rekeylimit 0 0
streamlocalbindmask 0177
syslogfacility USER
";

    #[test]
    fn a_login_like_the_one_that_ended_can_stay() {
        let directory = crate::test_support::tempdir().unwrap();
        let login = KeptLogin::new(directory.path());
        let key = |key: &str| Some(key.to_owned());
        assert!(!login.keep_if_noted(|| key("one")));
        // Whatever this command had before is over.
        assert!(!login.take(key("before"), &directory.path().join("socket")));
        assert!(!login.options().is_empty());
        login.note(key("one"));
        assert!(login.options().is_empty());
        assert!(!login.keep_if_noted(|| key("another")));
        assert!(login.options().is_empty());
        login.note(key("one"));
        assert!(login.keep_if_noted(|| key("one")));
        assert!(!login.options().is_empty());
        login.note(None);
        assert!(!login.keep_if_noted(|| None));
        assert!(login.options().is_empty());
    }

    /// Also whatever this system's ssh prints by default.
    #[test]
    fn a_login_with_default_settings_is_kept() {
        let output = Command::new("ssh")
            .args(["-G", "-F", "none", "example.invalid"])
            .stdin(Stdio::null())
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let config = String::from_utf8(output.stdout).unwrap();
        let path = [("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        for config in [DEFAULTS, &config] {
            assert!(
                can_outlast_command(&words("ssh"), config, &path),
                "{config}"
            );
        }
    }

    #[test]
    fn a_login_that_depends_on_the_directory_or_forwards_ports_is_not_kept() {
        let kept = |rsh: &str, line: &str, set: (&str, &str)| {
            let mut variables = std::collections::BTreeMap::from([
                ("PATH", "/usr/bin:/bin"),
                ("SSH_AUTH_SOCK", "/run/agent"),
                ("SSH_CONNECTION", "10.0.0.1 5000 10.0.0.2 22"),
            ]);
            variables.insert(set.0, set.1);
            let variables: Vec<_> = variables
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect();
            can_outlast_command(&words(rsh), &format!("{CONFIG}{line}\n"), &variables)
        };
        let none = ("", "");
        assert!(kept("ssh", "", none));
        assert!(kept("/usr/bin/ssh -A -i ~/key", "", none));
        for line in [
            "securitykeyprovider $SSH_SK_PROVIDER",
            "identityfile none",
            "identityagent none",
            "revokedhostkeys none",
            "revokedhostkeys /etc/ssh/revoked /etc/ssh/more",
            "userknownhostsfile none",
        ] {
            assert!(kept("ssh", line, none), "{line}");
        }
        for set in [
            ("SSH_ASKPASS", "askpass"),
            ("SSH_SK_PROVIDER", "libsk.so"),
            ("SSH_AUTH_SOCK", ""),
            ("KRB5CCNAME", "FILE:/tmp/krb5cc"),
            ("KRB5CCNAME", "/tmp/krb5cc"),
            ("KRB5CCNAME", "KEYRING:persistent:1000"),
            ("KRB5_CONFIG", "/etc/krb5.conf:/etc/other.conf"),
            ("KRB5_CLIENT_KTNAME", "FILE:/etc/client.keytab"),
            ("KRB5_TRACE", "/dev/stderr"),
        ] {
            assert!(kept("ssh", "", set), "{set:?}");
        }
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
            "identityfile %d/key",
            "identityfile ~/.ssh/%n",
            "identityfile ~alice/key",
            "identityfile internal",
            "identityfile yes",
            "identityagent internal",
            "certificatefile SSH_AUTH_SOCK",
            "certificatefile none",
            "userknownhostsfile /known_hosts none",
            "securitykeyprovider no",
            "identityfile /keys/${KEY}",
            "identityagent $AGENT",
            "certificatefile key-cert.pub",
            "userknownhostsfile /known_hosts known_hosts",
            "revokedhostkeys revoked",
            "revokedhostkeys /etc/ssh/revoked revoked",
            "knownhostscommand /bin/keys %H",
            "forwardagent agent.sock",
            "loglevel DEBUG",
            "loglevel VERBOSE",
            "logverbose kex.c:*:1000",
            "localforward 8080 [localhost]:80",
            "remoteforward 8080 [localhost]:80",
            "dynamicforward 1080",
            "tunnel point-to-point",
        ] {
            assert!(!kept("ssh", line, none), "{line}");
        }
        for set in [
            ("PATH", "/usr/bin:bin"),
            ("PATH", "/usr/bin:"),
            ("SSH_AUTH_SOCK", "run/agent"),
            ("SSH_AUTH_SOCK", "agent"),
            ("SSH_ASKPASS", "./askpass"),
            ("SSH_SK_PROVIDER", "./libsk.so"),
            ("SSH_SK_HELPER", "helper"),
            ("SSH_PKCS11_HELPER", "helper"),
            ("KRB5CCNAME", "krb5cc"),
            ("KRB5CCNAME", "FILE:krb5cc"),
            ("KRB5CCNAME", "DIR:cache"),
            ("KRB5_CONFIG", "/etc/krb5.conf:krb5.conf"),
            ("KRB5_CLIENT_KTNAME", "FILE:client.keytab"),
            ("KRB5_CLIENT_KTNAME", "client.keytab"),
            ("KRB5_TRACE", "trace"),
            ("GSS_MECH_CONFIG", "mech"),
            ("XAUTHORITY", "xauth"),
        ] {
            assert!(!kept("ssh", "", set), "{set:?}");
        }
        assert!(!can_outlast_command(&[], CONFIG, &[]));
        assert!(!can_outlast_command(&words("ssh"), CONFIG, &[]));
    }
}
