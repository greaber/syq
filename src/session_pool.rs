//! Ready control sessions for persistent SSH endpoints.
//!
//! With persistence on, every command still opened an exec channel through
//! the OpenSSH master, launched the remote helper, and exchanged the hello
//! before its first useful request: three network turns. A session pool is a
//! small detached process, one per endpoint in a persistence scope, that
//! keeps one such session opened ahead of time and hands its pipes to the
//! next command over a Unix socket beside the control socket.
//!
//! Two invariants keep it simple and safe. The pool never reads from a
//! session: it writes the hello and checks the child for exit only, so a
//! taken session is byte-for-byte what a fresh one would be, and the command
//! completes the hello itself. And the pool never authenticates: a spare is
//! attached to a live master with every authentication method disabled, so a
//! dead master leaves the pool empty until the next foreground command shows
//! the ordinary OpenSSH prompt or warning.
//!
//! Without persistence, a login goes on from each command to the next one for
//! a few seconds (`conn::kept_login`), and a pool goes with it. Its socket moves
//! each time, so such a pool has a link to it beside its own. A command tells
//! the pool when it takes the login and when it leaves it. The pool ends when
//! no command has come for those seconds, and so does the login.

use crate::descriptor_broker::{receive_message, send_message};
use crate::lock_file::LockFile;
use crate::process::CommandExt as _;
use crate::proto::{ConnectionRole, FrameWriter};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SOCKET_SUFFIX: &[u8] = b".pool";
const LOCK_SUFFIX: &[u8] = b".pool.lock";
const LOGIN_SUFFIX: &[u8] = b".login";
/// Spares kept ready per endpoint. One covers a person typing; a burst
/// takes the in-flight spare, whose hello it then finishes itself.
const DEPTH: usize = 1;
/// And in a loop, whose commands can take no longer than opening one.
const DEPTH_IN_LOOP: usize = 2;
/// A command that comes this soon after the last one is part of a loop.
const IN_LOOP: Duration = Duration::from_secs(1);
/// Retire unused helper processes without closing the persistent SSH login.
const IDLE: Duration = Duration::from_secs(300);
/// A failed spare open (usually a dead master) is not retried sooner.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(5);
const HOUSEKEEPING: Duration = Duration::from_secs(1);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a command waits for a pool that it wants nothing from.
const BRIEFLY: Duration = Duration::from_millis(200);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_MESSAGE: usize = 8192;

/// `RETRY_AFTER_FAILURE` on a login that goes on to the next command. Where it
/// may have one session, the last command's can still be ending.
fn retry_on_kept_login() -> Duration {
    // Tests of a command that finds no session may be slow to start it.
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_NO_SESSION_RETRY").is_some() {
        return IDLE;
    }
    HOUSEKEEPING / 2
}

/// What the pool needs to open a session for one endpoint. The program is
/// the exact remote command a command would run itself, so a command that
/// would run something else (another `--syq-path`, say) gets no session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PoolEndpoint {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub program: String,
    /// Approved account sessions use only their pinned master, with no local
    /// SSH configuration applied a second time to the resolved endpoint.
    pub ignore_ssh_config: bool,
}

/// A session handed over by the pool: the ssh client's three pipes. The
/// hello request has been written; its reply has not been read.
pub(crate) struct PooledSession {
    pub stdin: File,
    pub stdout: File,
    pub stderr: File,
}

#[derive(Serialize, Deserialize)]
struct ClientRequest {
    identity: String,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    exit: bool,
    /// Ask how many sessions use the master, apart from the pool's spares,
    /// without taking one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    in_use: bool,
    /// Where the login of a pool that goes with it now waits for the next
    /// command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    waits: Option<PathBuf>,
    /// Its command wants no session from here, but room for its own.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    make_room: bool,
    /// What ssh sends with a session of this command (`kept_login::sent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sent: Option<String>,
}

impl ClientRequest {
    fn new() -> Self {
        Self {
            identity: crate::identity::build().to_string(),
            program: None,
            exit: false,
            in_use: false,
            waits: None,
            make_room: false,
            sent: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct PoolReply {
    status: String,
    identity: String,
    /// In answer to `ClientRequest::in_use`; None when it cannot tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    in_use: Option<usize>,
}

pub(crate) fn socket_path(control: &Path) -> PathBuf {
    suffixed(control, SOCKET_SUFFIX)
}

pub(crate) fn lock_path(control: &Path) -> PathBuf {
    suffixed(control, LOCK_SUFFIX)
}

fn suffixed(path: &Path, suffix: &[u8]) -> PathBuf {
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    bytes.extend_from_slice(suffix);
    PathBuf::from(OsString::from_vec(bytes))
}

/// Whether a pool holds this endpoint's lock. Liveness is the lock, not the
/// socket file: a stale socket cannot claim to be alive, and two pools
/// cannot race each other's sockets. Every caller tolerates a briefly stale
/// answer: `ensure` is best effort and `stop` waits.
pub(crate) fn is_running(control: &Path) -> bool {
    crate::service::is_running(&lock_path(control)).unwrap_or(false)
}

/// Take the lock for a starting pool, or None when another pool has it.
/// A pool removes its lock file as it exits (`PoolLock`).
fn lock_for_start(control: &Path) -> Result<Option<LockFile>> {
    crate::service::lock_for_start(&lock_path(control))
}

/// Start a pool for this endpoint unless one is running. Best effort and
/// off the critical path: the caller has just opened its own connection.
/// Returns whether this call started a pool process.
pub(crate) fn ensure(control: &Path, endpoint: &PoolEndpoint) -> bool {
    !is_running(control) && start(control, endpoint, None)
}

/// Where a new pool that goes with a login can have its link to that. A pool
/// that is about to end may still remove its own.
pub(crate) fn login_link(name: &Path, link: &str) -> PathBuf {
    let mut suffix = b"-".to_vec();
    suffix.extend_from_slice(link.as_bytes());
    suffix.extend_from_slice(LOGIN_SUFFIX);
    suffixed(name, &suffix)
}

/// The login of the pool `name` waits at `waits` for the next command from now
/// on. Tell the pool, or start one that finds the login at `link`.
pub(crate) fn wait(name: &Path, endpoint: &PoolEndpoint, sent: &str, waits: &Path, link: &Path) {
    let request = ClientRequest {
        waits: Some(waits.to_owned()),
        ..ClientRequest::new()
    };
    let told = ask(name, &request, BRIEFLY);
    if told.is_some_and(|(reply, _)| reply.status == "waiting") {
        let _ = fs::remove_file(link);
        return;
    }
    let login = NewLogin { link, waits, sent };
    if !start(name, endpoint, Some(login)) {
        let _ = fs::remove_file(link);
    }
    if let Some(directory) = name.parent() {
        clean(directory);
    }
}

struct NewLogin<'a> {
    link: &'a Path,
    waits: &'a Path,
    sent: &'a str,
}

/// The command that has the login of the pool `name` opens sessions of its own.
/// Close the ones here, which could take their place: a server allows ten for
/// each login unless it is told otherwise.
pub(crate) fn make_room(name: &Path) {
    let request = ClientRequest {
        make_room: true,
        ..ClientRequest::new()
    };
    ask(name, &request, BRIEFLY);
}

/// Remove what pools in `directory` left that did not end by themselves. No
/// login goes on for as long as this.
fn clean(directory: &Path) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
        let old = fs::symlink_metadata(entry.path())
            .is_ok_and(|file| now.as_secs().abs_diff(file.ctime() as u64) > 600);
        if old {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn start(control: &Path, endpoint: &PoolEndpoint, login: Option<NewLogin<'_>>) -> bool {
    let Ok(mut command) = crate::process::self_command() else {
        return false;
    };
    command
        .arg("--session-pool")
        .arg(control)
        .arg(endpoint.user.as_deref().unwrap_or(""))
        .arg(&endpoint.host)
        .arg(
            endpoint
                .port
                .map(|port| port.to_string())
                .unwrap_or_default(),
        )
        .arg(&endpoint.program)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(login) = login {
        // It must not keep the user's directory in use.
        command
            .arg("--with-login")
            .args([login.link, login.waits])
            .arg(login.sent)
            .current_dir("/");
    }
    if endpoint.ignore_ssh_config {
        command.arg("--no-ssh-config");
    }
    // It must not keep open what this command was given, such as a lock.
    if crate::destination::ssh::persistent::protect_keeper_inheritance(&mut command).is_err() {
        return false;
    }
    let Ok(child) = crate::process::new_session(&mut command).spawn_guarded() else {
        return false;
    };
    // The pool outlives this process; reap it only if it exits first.
    crate::process::group::ProcessGroup::leading(child).detach();
    true
}

/// Send a request to the pool at `control`, and return its reply.
fn ask(
    control: &Path,
    request: &ClientRequest,
    timeout: Duration,
) -> Option<(PoolReply, Vec<File>)> {
    let mut stream = crate::service::connect(&socket_path(control), timeout, false).ok()?;
    let mut line = serde_json::to_vec(request).ok()?;
    line.push(b'\n');
    stream.write_all(&line).ok()?;
    let (payload, descriptors) = receive_message(&stream, MAX_MESSAGE).ok()?;
    Some((serde_json::from_slice(&payload).ok()?, descriptors))
}

/// Take a ready session for `program`, or nothing. Every failure is a
/// reason to connect directly, never an error for the command. A pool that goes
/// with a login has to have `sent` the same.
pub(crate) fn take(control: &Path, program: &str, sent: Option<&str>) -> Option<PooledSession> {
    let request = ClientRequest {
        program: Some(program.to_owned()),
        sent: sent.map(str::to_owned),
        ..ClientRequest::new()
    };
    let (reply, mut descriptors) = ask(control, &request, CLIENT_IO_TIMEOUT)?;
    if reply.status != "session" || reply.identity != crate::identity::build() {
        return None;
    }
    if descriptors.len() != 3
        || descriptors
            .iter()
            .any(|descriptor| !descriptor.metadata().is_ok_and(|m| m.file_type().is_fifo()))
    {
        return None;
    }
    let stderr = descriptors.pop()?;
    let stdout = descriptors.pop()?;
    let stdin = descriptors.pop()?;
    Some(PooledSession {
        stdin,
        stdout,
        stderr,
    })
}

/// How many sessions use the master at `control`: its clients
/// (`persistence::mux_clients`) apart from the pool's spares, which the
/// pool counts between its handoffs and refills. None when that cannot be
/// told, or a running pool does not say within `timeout`.
pub(crate) fn sessions_in_use(control: &Path, timeout: Duration) -> Option<usize> {
    if !is_running(control) {
        // A pool that starts meanwhile counts its spare as in use.
        return crate::persistence::mux_clients(control);
    }
    let request = ClientRequest {
        in_use: true,
        ..ClientRequest::new()
    };
    let (reply, descriptors) = ask(control, &request, timeout)?;
    if !descriptors.is_empty() {
        return None;
    }
    (reply.status == "in_use").then_some(reply.in_use).flatten()
}

/// Ask a running pool to exit, wait for it, and remove its files. A pool
/// that is not running leaves only stale files, which are removed too.
pub(crate) fn stop(control: &Path) -> Result<()> {
    let ending = crate::service::Ending {
        lock: lock_path(control),
        timeout: STOP_TIMEOUT,
        stuck: format!(
            "session pool for {} did not exit",
            control.file_name().unwrap_or_default().to_string_lossy()
        ),
        progress: None,
    };
    // Startup holds the lock before binding the socket: delivery is retried
    // within the stop deadline.
    ending.stop(|left| {
        let mut stream =
            crate::service::connect(&socket_path(control), CLIENT_IO_TIMEOUT.min(left), false)?;
        let request = ClientRequest {
            exit: true,
            ..ClientRequest::new()
        };
        let mut line = serde_json::to_vec(&request)?;
        line.push(b'\n');
        stream.write_all(&line)?;
        // Keep the connection open until the pool consumes the request.
        // Closing a queued Unix connection can discard its unread data on
        // macOS.
        receive_message(&stream, MAX_MESSAGE)?;
        Ok(())
    })?;
    for path in [socket_path(control), lock_path(control)] {
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {
                bail!("refusing to remove unexpected directory {}", path.display())
            }
            Ok(_) => match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("remove session pool file {}", path.display()));
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
        }
    }
    Ok(())
}

/// The names beside a control socket that belong to its pool, for the scope
/// inventory: `<key>.pool` and `<key>.pool.lock`.
pub(crate) fn owned_name(name: &[u8]) -> Option<&[u8]> {
    name.strip_suffix(LOCK_SUFFIX)
        .or_else(|| name.strip_suffix(SOCKET_SUFFIX))
}

/// Startup can exit before Pool exists. Own only this lock inode so every
/// early return removes its file without deleting another pool's replacement.
struct PoolLock {
    _file: LockFile,
    path: PathBuf,
    identity: (u64, u64),
}
impl PoolLock {
    fn new(control: &Path, file: LockFile) -> Result<Self> {
        let metadata = file.file().metadata()?;
        Ok(Self {
            _file: file,
            path: lock_path(control),
            identity: (metadata.dev(), metadata.ino()),
        })
    }

    fn remove_path(&self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == self.identity)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}
impl Drop for PoolLock {
    fn drop(&mut self) {
        // `_file` releases the lock after this.
        self.remove_path();
    }
}

struct Spare {
    child: Child,
    stdin: File,
    stdout: File,
    stderr: File,
}

struct Pool {
    endpoint: PoolEndpoint,
    control: PathBuf,
    /// Dropped before the lock, which removes its file after the socket.
    server: crate::service::Server,
    _lock: PoolLock,
    spares: Vec<Spare>,
    handed: Vec<Child>,
    last_handoff: Instant,
    last_failure: Option<Instant>,
    idle: Duration,
    login: Option<Login>,
    /// The commands come right after each other.
    in_loop: bool,
    /// A command wanted room for its own sessions. So the next one gets none
    /// opened beside it either.
    crowded: bool,
}

/// The login of a pool that goes with it.
struct Login {
    /// This pool's own link to its socket.
    path: PathBuf,
    /// Where it waits for a command, which takes it by moving that.
    waits: Option<PathBuf>,
    /// What ssh sends with these sessions.
    sent: String,
}

impl Drop for Login {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

enum Verdict {
    Continue,
    Exit,
}

/// `syq --session-pool CONTROL USER HOST PORT PROGRAM`: the pool process.
/// With `--with-login LINK WAITS SENT` after that, `CONTROL` only names the pool,
/// and the others are the parts of its `Login`.
pub(crate) fn run(argv: &[OsString]) -> Result<()> {
    let (argv, ignore_ssh_config) = match argv.split_last() {
        Some((last, rest)) if last == "--no-ssh-config" => (rest, true),
        _ => (argv, false),
    };
    let (argv, login) = match argv {
        [rest @ .., option, link, waits, sent] if option == "--with-login" => {
            let login = Login {
                path: link.into(),
                waits: Some(waits.into()),
                sent: sent.to_string_lossy().into_owned(),
            };
            (rest, Some(login))
        }
        _ => (argv, None),
    };
    let [control, user, host, port, program] = argv else {
        bail!("session pool takes exactly control-socket, user, host, port, and program arguments");
    };
    let control = PathBuf::from(control);
    let text = |value: &OsString| {
        value
            .to_str()
            .map(str::to_owned)
            .context("session pool arguments must be UTF-8")
    };
    let user = text(user)?;
    let port = text(port)?;
    let endpoint = PoolEndpoint {
        user: (!user.is_empty()).then_some(user),
        host: text(host)?,
        port: if port.is_empty() {
            None
        } else {
            Some(port.parse().context("session pool port")?)
        },
        program: text(program)?,
        ignore_ssh_config,
    };
    let scope = control
        .parent()
        .context("control socket path has no parent")?;
    if login.is_none() {
        crate::persistence::validate_scope(scope)?;
    }
    let Some(lock) = lock_for_start(&control)? else {
        // Another pool serves this endpoint. One that goes with a login may
        // have been starting when the command told it where that waits.
        for _ in 0..20 {
            let Some(waits) = login.as_ref().and_then(|login| login.waits.clone()) else {
                break;
            };
            let request = ClientRequest {
                waits: Some(waits),
                ..ClientRequest::new()
            };
            if ask(&control, &request, BRIEFLY).is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        return Ok(());
    };
    let lock = PoolLock::new(&control, lock)?;
    // ensure runs in the background. Scope shutdown may have overtaken it
    // before it acquired this lock; do not start helpers after retirement.
    if scope.join(crate::receive_service::CLOSING).exists()
        || (endpoint.ignore_ssh_config
            && !fs::symlink_metadata(&control).is_ok_and(|meta| meta.file_type().is_socket()))
    {
        return Ok(());
    }
    let server = crate::service::Server::bind(&socket_path(&control))?;
    #[cfg(debug_assertions)]
    let idle = std::env::var_os("SYQ_TEST_POOL_IDLE_SECS")
        .and_then(|value| value.to_str()?.parse::<u64>().ok())
        .map_or(IDLE, Duration::from_secs);
    #[cfg(not(debug_assertions))]
    let idle = IDLE;
    let mut pool = Pool {
        idle: match login {
            Some(_) => crate::conn::login_kept(),
            None => idle,
        },
        login,
        in_loop: false,
        crowded: false,
        endpoint,
        control,
        server,
        _lock: lock,
        spares: Vec::new(),
        handed: Vec::new(),
        last_handoff: Instant::now(),
        last_failure: None,
    };
    let result = pool.serve();
    pool.shutdown();
    result
}

fn retry_ready(last_failure: Option<Instant>, now: Instant, after: Duration) -> bool {
    last_failure.is_none_or(|failure| now.duration_since(failure) >= after)
}

impl Pool {
    fn serve(&mut self) -> Result<()> {
        loop {
            if let Verdict::Exit = self.housekeeping() {
                return Ok(());
            }
            // Check child exits during housekeeping without consuming the
            // hello reply.
            if !self.server.wait(Some(HOUSEKEEPING))? {
                continue;
            }
            while let Some(stream) = self.server.accept()? {
                if let Verdict::Exit = self.handle_client(stream) {
                    return Ok(());
                }
            }
        }
    }

    fn housekeeping(&mut self) -> Verdict {
        if (self.endpoint.ignore_ssh_config && !self.control.exists())
            || self
                .control
                .parent()
                .is_some_and(|scope| scope.join(crate::receive_service::CLOSING).exists())
        {
            return Verdict::Exit;
        }
        if self.drop_ended() {
            // An SSH process can start and then refuse the session.
            self.note_failure();
            let ready = |login: &Login| crate::persistence::socket_is_ready(&login.path);
            if (self.login.as_ref()).is_some_and(|login| matches!(ready(login), Ok(false))) {
                return Verdict::Exit;
            }
        }
        self.handed
            .retain_mut(|child| !matches!(child.try_wait(), Ok(Some(_))));
        if self.last_handoff.elapsed() >= self.idle {
            return Verdict::Exit;
        }
        // The scope was closed, or someone replaced the socket: nothing that
        // connects there is ours to serve.
        if !self.server.is_bound() {
            return Verdict::Exit;
        }
        let retry = match self.login {
            Some(_) => retry_on_kept_login(),
            None => RETRY_AFTER_FAILURE,
        };
        while self.spares.len() < self.depth()
            && retry_ready(self.last_failure, Instant::now(), retry)
        {
            match self.open_spare() {
                Ok(spare) => self.spares.push(spare),
                Err(_) => self.note_failure(),
            }
        }
        Verdict::Continue
    }

    fn note_failure(&mut self) {
        self.last_failure = Some(Instant::now());
        #[cfg(debug_assertions)]
        let _ = crate::fsops::record_test_event("SYQ_TEST_KEPT_SESSIONS", format_args!("failed"));
    }

    /// The ssh command every spare shares: attach to the live master and
    /// nothing else. With a missing socket OpenSSH would otherwise fall back
    /// to an ordinary connection, and a configured ProxyCommand or ProxyJump
    /// could authenticate on its own even with target authentication off, so
    /// the proxy is pinned to a command that fails; and an idle session must
    /// not carry the user's agent, display, or forwardings to the remote.
    fn ssh(&self) -> Command {
        let mut command = Command::new("ssh");
        if self.endpoint.ignore_ssh_config {
            command.args(["-F", "/dev/null"]);
        }
        if self.login.is_some() {
            // A command that finds the session closed opens its own.
            command.arg("-q");
        }
        let master = self
            .login
            .as_ref()
            .map_or(&self.control, |login| &login.path);
        command
            .arg("-o")
            .arg("ControlMaster=no")
            .arg("-S")
            .arg(crate::persistence::openssh_control_path(master))
            .args([
                "-o",
                "ProxyJump=none",
                "-o",
                "ProxyCommand=false",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ForwardX11=no",
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "PermitLocalCommand=no",
                "-o",
                "GSSAPIDelegateCredentials=no",
                "-o",
                "RequestTTY=no",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=3",
                "-o",
                "ConnectionAttempts=1",
                "-o",
                "PubkeyAuthentication=no",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "KbdInteractiveAuthentication=no",
                "-o",
                "GSSAPIAuthentication=no",
                "-o",
                "HostbasedAuthentication=no",
                "-o",
                crate::conn::CIPHERS,
            ]);
        if let Some(user) = &self.endpoint.user {
            command.args(["-l", user]);
        }
        if let Some(port) = self.endpoint.port {
            command.args(["-p", &port.to_string()]);
        }
        command
    }

    fn open_spare(&self) -> Result<Spare> {
        let live = || {
            self.ssh()
                .args(["-O", "check", "--"])
                .arg(&self.endpoint.host)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status_guarded()
                .context("check the SSH master")
        };
        // A command has just used a login that goes on to the next one.
        if self.login.is_none() && !live()?.success() {
            bail!("no live SSH master");
        }
        let mut child = self
            .ssh()
            .arg("--")
            .arg(&self.endpoint.host)
            .arg(&self.endpoint.program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .context("start a spare session")?;
        match greet_spare(&mut child) {
            Ok((stdin, stdout, stderr)) => Ok(Spare {
                child,
                stdin,
                stdout,
                stderr,
            }),
            Err(error) => {
                // A refused or lost session is not left as a zombie.
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    fn handle_client(&mut self, mut stream: UnixStream) -> Verdict {
        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
        let Some(request) = read_request(&mut stream) else {
            return Verdict::Continue;
        };
        if request.exit {
            self.reply(&stream, "exiting", &[]);
            return Verdict::Exit;
        }
        if request.in_use {
            // Spares that ended no longer hold a connection.
            self.spares
                .retain_mut(|spare| !matches!(spare.child.try_wait(), Ok(Some(_))));
            let in_use = crate::persistence::mux_clients(&self.control)
                .map(|clients| clients.saturating_sub(self.spares.len()));
            self.reply_with(&stream, "in_use", &[], in_use);
            return Verdict::Continue;
        }
        if request.identity != crate::identity::build() {
            // A newer syq is in use; its next command starts its own pool.
            self.reply(&stream, "identity", &[]);
            return Verdict::Exit;
        }
        let Some(program) = request.program else {
            let mut status = "none";
            if let Some(login) = self.login.as_mut().filter(|_| request.make_room) {
                login.waits = None;
                self.end_spares();
                self.crowded = true;
                #[cfg(debug_assertions)]
                let _ = crate::fsops::record_test_event(
                    "SYQ_TEST_KEPT_SESSIONS",
                    format_args!("made room"),
                );
            }
            if let (Some(_), Some(waits)) = (&self.login, &request.waits) {
                // A pool that came too late can pass on a place that a command
                // has taken it from since.
                if fs::symlink_metadata(waits).is_err() {
                    self.reply(&stream, "waiting", &[]);
                    return Verdict::Continue;
                }
            }
            if let (Some(login), Some(waits)) = (&mut self.login, request.waits) {
                login.waits = Some(waits);
                // What the server refused beside that command it may allow now.
                self.drop_ended();
                self.last_handoff = Instant::now();
                self.last_failure = None;
                status = "waiting";
            }
            self.reply(&stream, status, &[]);
            return Verdict::Continue;
        };
        if let Some(login) = &mut self.login {
            login.waits = None;
            if request.sent.as_ref() != Some(&login.sent) {
                // Every session from here sends what this process was given.
                self.end_spares();
                self.reply(&stream, "none", &[]);
                return Verdict::Exit;
            }
            self.in_loop = self.last_handoff.elapsed() < IN_LOOP;
        }
        if program != self.endpoint.program {
            // Serve what commands actually run; the spares opened for the
            // old command line are useless to them.
            self.endpoint.program = program;
            self.end_spares();
            self.refuse(&stream);
            return Verdict::Continue;
        }
        // One that has ended can still hold the reply to its hello.
        self.drop_ended();
        if self.spares.is_empty() {
            self.refuse(&stream);
            return Verdict::Continue;
        }
        let spare = self.spares.remove(0);
        let Spare {
            child,
            stdin,
            stdout,
            stderr,
        } = spare;
        let sent = self.reply(
            &stream,
            "session",
            &[stdin.as_raw_fd(), stdout.as_raw_fd(), stderr.as_raw_fd()],
        );
        // Our copies close here, so the taker's end is the only one left.
        drop((stdin, stdout, stderr));
        if sent {
            self.last_handoff = Instant::now();
            self.handed.push(child);
        } else {
            let mut child = child;
            let _ = child.kill();
            let _ = child.wait();
        }
        Verdict::Continue
    }

    /// There is no session for this command, which opens its own now.
    fn refuse(&mut self, stream: &UnixStream) {
        self.in_loop = false;
        self.reply(stream, "none", &[]);
    }

    fn reply(&self, stream: &UnixStream, status: &str, descriptors: &[i32]) -> bool {
        self.reply_with(stream, status, descriptors, None)
    }

    fn reply_with(
        &self,
        stream: &UnixStream,
        status: &str,
        descriptors: &[i32],
        in_use: Option<usize>,
    ) -> bool {
        let reply = PoolReply {
            status: status.to_string(),
            identity: crate::identity::build().to_string(),
            in_use,
        };
        let Ok(payload) = serde_json::to_vec(&reply) else {
            return false;
        };
        send_message(stream.as_raw_fd(), &payload, descriptors).is_ok()
    }

    /// How many spares to keep now.
    fn depth(&self) -> usize {
        let Some(login) = &self.login else {
            return DEPTH;
        };
        match (login.waits.is_some(), self.in_loop && !self.crowded) {
            (_, true) => DEPTH_IN_LOOP,
            (true, false) => DEPTH,
            // Outside a loop the next one is opened once this command ends. It
            // would take the place of a session of the command's own, and wait
            // in vain if the command takes long.
            (false, false) => 0,
        }
    }

    /// Drop the spares whose sessions have ended, and say whether any had. The
    /// server may have had no room for them beside those of a command.
    fn drop_ended(&mut self) -> bool {
        let before = self.spares.len();
        self.spares.retain_mut(|spare| {
            let ended = has_ended(spare);
            if ended {
                let _ = spare.child.kill();
                let _ = spare.child.wait();
            }
            !ended
        });
        let ended = self.spares.len() < before;
        self.crowded |= ended;
        ended
    }

    fn end_spares(&mut self) {
        for mut spare in self.spares.drain(..) {
            let _ = spare.child.kill();
            let _ = spare.child.wait();
        }
    }

    fn shutdown(&mut self) {
        self.end_spares();
        if let Some(login) = &self.login {
            // It would only now begin to wait for the next command. One that has
            // just come for it finds it gone, or has moved it already.
            if (login.waits.as_ref()).is_some_and(|waits| fs::remove_file(waits).is_ok()) {
                crate::conn::end_open_login(&login.path, Instant::now() + STOP_TIMEOUT);
            }
        }
    }
}

/// Whether nothing can come from the session any more.
fn has_ended(spare: &mut Spare) -> bool {
    let mut output = libc::pollfd {
        fd: spare.stdout.as_raw_fd(),
        events: libc::POLLHUP,
        revents: 0,
    };
    // SAFETY: one valid pollfd for the duration of the call.
    let closed = unsafe { libc::poll(&mut output, 1, 0) } > 0;
    closed || matches!(spare.child.try_wait(), Ok(Some(_)))
}

/// Take a spare's pipes and send the hello on it. The taker reads the reply;
/// a default command's flags are used so the receiver's writer matches them.
fn greet_spare(child: &mut Child) -> Result<(File, File, File)> {
    // SAFETY: each descriptor comes from a piped child stdio handle this
    // process owns and is wrapped exactly once.
    let stdin = child
        .stdin
        .take()
        .map(|pipe| unsafe { File::from_raw_fd(pipe.into_raw_fd()) })
        .context("spare session stdin was not piped")?;
    let stdout = child
        .stdout
        .take()
        .map(|pipe| unsafe { File::from_raw_fd(pipe.into_raw_fd()) })
        .context("spare session stdout was not piped")?;
    crate::sys::enlarge_ssh_pipe(&stdout);
    let stderr = child
        .stderr
        .take()
        .map(|pipe| unsafe { File::from_raw_fd(pipe.into_raw_fd()) })
        .context("spare session stderr was not piped")?;
    let mut writer = FrameWriter::new(&stdin, true);
    writer.write_msg(&crate::conn::hello_request(
        true,
        false,
        Vec::new(),
        ConnectionRole::Control,
        None,
    ))?;
    drop(writer);
    Ok((stdin, stdout, stderr))
}

/// One request line, read a byte at a time so nothing beyond it is consumed.
fn read_request(stream: &mut UnixStream) -> Option<ClientRequest> {
    // BSD accepts inherit the listener's nonblocking mode. The request can
    // arrive after accept, so use bounded blocking I/O on the client stream.
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT)).ok()?;
    let mut line = Vec::new();
    let mut byte = [0u8];
    loop {
        match stream.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => {
                line.push(byte[0]);
                if line.len() > MAX_MESSAGE {
                    return None;
                }
            }
            Ok(_) => return None,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    serde_json::from_slice(&line).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock_file::start_beside_a_brief_holder;
    use std::os::unix::net::UnixListener;

    fn startup_scope() -> tempfile::TempDir {
        let root = tempfile::Builder::new()
            .prefix("")
            .tempdir_in(crate::test_support::temp_dir())
            .unwrap();
        crate::persistence::initialize_scope(root.path()).unwrap();
        root
    }

    #[test]
    fn rejected_pool_startup_removes_only_its_owned_lock() {
        for closing in [false, true] {
            let root = startup_scope();
            let control = root.path().join("cm-00112233aabbccdd");
            if closing {
                fs::write(root.path().join(crate::receive_service::CLOSING), b"").unwrap();
            }
            // A missing approved master and a closing scope both return before
            // Pool exists. Neither may leave the directory nonempty at off.
            run(&[
                control.as_os_str().to_owned(),
                "".into(),
                "host.invalid".into(),
                "".into(),
                "syq --server".into(),
                "--no-ssh-config".into(),
            ])
            .unwrap();
            assert!(!lock_path(&control).exists());
            assert!(!socket_path(&control).exists());
        }
    }

    #[test]
    fn failed_pool_startup_preserves_foreign_socket_entry_and_removes_lock() {
        let root = startup_scope();
        let control = root.path().join("cm-00112233aabbccdd");
        let socket = socket_path(&control);
        fs::write(&socket, b"keep").unwrap();
        assert!(run(&[
            control.as_os_str().to_owned(),
            "".into(),
            "host.invalid".into(),
            "".into(),
            "syq --server".into(),
        ])
        .is_err());
        assert_eq!(fs::read(socket).unwrap(), b"keep");
        assert!(!lock_path(&control).exists());
    }

    #[test]
    fn pool_lock_drop_preserves_a_replaced_inode() {
        let root = startup_scope();
        let control = root.path().join("cm-00112233aabbccdd");
        let held = PoolLock::new(&control, lock_for_start(&control).unwrap().unwrap()).unwrap();
        let path = lock_path(&control);
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"keep").unwrap();
        drop(held);
        assert_eq!(fs::read(path).unwrap(), b"keep");
    }

    #[test]
    fn session_retry_waits_for_the_failure_backoff_boundary() {
        let failed = Instant::now();
        let after = RETRY_AFTER_FAILURE;
        assert!(retry_ready(None, failed, after));
        assert!(!retry_ready(Some(failed), failed, after));
        assert!(!retry_ready(
            Some(failed),
            failed + after - Duration::from_nanos(1),
            after,
        ));
        assert!(retry_ready(Some(failed), failed + after, after));
    }

    #[test]
    fn pool_files_sit_beside_the_control_socket_and_are_recognized() {
        let control = Path::new("/run/user/1/scope/cm-00112233aabbccdd");
        assert_eq!(
            socket_path(control),
            Path::new("/run/user/1/scope/cm-00112233aabbccdd.pool")
        );
        assert_eq!(
            lock_path(control),
            Path::new("/run/user/1/scope/cm-00112233aabbccdd.pool.lock")
        );
        assert_eq!(
            owned_name(b"cm-00112233aabbccdd.pool"),
            Some(&b"cm-00112233aabbccdd"[..])
        );
        assert_eq!(
            owned_name(b"cm-00112233aabbccdd.pool.lock"),
            Some(&b"cm-00112233aabbccdd"[..])
        );
        assert_eq!(owned_name(b"cm-00112233aabbccdd"), None);
        assert_eq!(owned_name(b"cm-00112233aabbccdd.json"), None);
    }

    #[test]
    fn a_missing_lock_means_no_pool_and_a_held_lock_means_one() {
        let temporary = crate::test_support::tempdir().unwrap();
        let control = temporary.path().join("cm-00112233aabbccdd");
        assert!(!is_running(&control));
        let held = lock_for_start(&control).unwrap().unwrap();
        assert!(is_running(&control));
        assert!(lock_for_start(&control).unwrap().is_none());
        drop(held);
        // Another test in this process may be between fork and exec with a
        // copy of the descriptor, which keeps the lock for a moment.
        let deadline = Instant::now() + Duration::from_secs(5);
        while is_running(&control) {
            assert!(
                Instant::now() < deadline,
                "released lock still reported held"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        stop(&control).unwrap();
        assert!(!lock_path(&control).exists());
    }

    #[test]
    fn a_starting_pool_waits_out_a_status_probe() {
        let temporary = crate::test_support::tempdir().unwrap();
        let control = temporary.path().join("cm-00112233aabbccdd");
        // A concurrent `is_running` holds the lock while the pool starts.
        let _lock = start_beside_a_brief_holder(
            || {
                let probe = LockFile::open(&lock_path(&control), true).unwrap();
                assert!(probe.try_shared().unwrap());
                probe
            },
            || lock_for_start(&control).unwrap(),
        );
    }

    #[test]
    fn a_start_that_waited_for_an_exiting_pool_locks_the_file_now_named() {
        let temporary = crate::test_support::tempdir().unwrap();
        let control = temporary.path().join("cm-00112233aabbccdd");
        let lock = start_beside_a_brief_holder(
            // Dropping the exiting pool's lock removes the file, then
            // releases the lock on it.
            || PoolLock::new(&control, lock_for_start(&control).unwrap().unwrap()).unwrap(),
            || lock_for_start(&control).unwrap(),
        );
        let named = fs::symlink_metadata(lock_path(&control)).unwrap();
        let locked = lock.file().metadata().unwrap();
        assert_eq!((named.dev(), named.ino()), (locked.dev(), locked.ino()));
        assert!(is_running(&control));
    }

    /// A pool counts the sessions using its master apart from its own
    /// spares, without handing one out; without a listening master it
    /// cannot tell.
    #[test]
    fn a_pool_counts_sessions_in_use_apart_from_its_spares() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let control = temporary.path().join("cm-00112233aabbccdd");
        assert_eq!(sessions_in_use(&control, CLIENT_IO_TIMEOUT), None);
        // The master, with the spare's connection.
        let master = UnixListener::bind(&control).unwrap();
        let _spare = UnixStream::connect(&control).unwrap();
        let _accepted = master.accept().unwrap();
        let linux = cfg!(target_os = "linux");
        // No pool yet: the spare's connection counts.
        assert_eq!(
            sessions_in_use(&control, CLIENT_IO_TIMEOUT),
            linux.then_some(1)
        );
        let lock = PoolLock::new(&control, lock_for_start(&control).unwrap().unwrap()).unwrap();
        let server = crate::service::Server::bind(&socket_path(&control)).unwrap();
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let [stdin, stdout, stderr] = [
            child
                .stdin
                .take()
                .map(|pipe| unsafe { File::from_raw_fd(pipe.into_raw_fd()) }),
            child
                .stdout
                .take()
                .map(|pipe| unsafe { File::from_raw_fd(pipe.into_raw_fd()) }),
            child
                .stderr
                .take()
                .map(|pipe| unsafe { File::from_raw_fd(pipe.into_raw_fd()) }),
        ]
        .map(Option::unwrap);
        let mut pool = Pool {
            login: None,
            in_loop: false,
            crowded: false,
            endpoint: PoolEndpoint {
                user: None,
                host: "host.invalid".into(),
                port: None,
                program: "syq".into(),
                ignore_ssh_config: true,
            },
            control: control.clone(),
            server,
            _lock: lock,
            spares: vec![Spare {
                child,
                stdin,
                stdout,
                stderr,
            }],
            handed: Vec::new(),
            last_handoff: Instant::now(),
            last_failure: None,
            idle: IDLE,
        };
        let ask = |pool: &mut Pool| {
            let asking = {
                let control = control.clone();
                std::thread::spawn(move || sessions_in_use(&control, CLIENT_IO_TIMEOUT))
            };
            assert!(pool.server.wait(Some(CLIENT_IO_TIMEOUT)).unwrap());
            let stream = pool.server.accept().unwrap().unwrap();
            assert!(matches!(pool.handle_client(stream), Verdict::Continue));
            asking.join().unwrap()
        };
        assert_eq!(ask(&mut pool), linux.then_some(0));
        // A session a command took, or opened itself.
        let _used = UnixStream::connect(&control).unwrap();
        let _accepted = master.accept().unwrap();
        assert_eq!(ask(&mut pool), linux.then_some(1));
        assert_eq!(pool.spares.len(), 1);
        pool.shutdown();
    }

    /// Also for one that never asked for a session.
    #[test]
    fn no_session_is_opened_beside_a_command_that_needs_the_room() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        let name = temporary.path().join("00112233aabbccdd");
        let lock = PoolLock::new(&name, lock_for_start(&name).unwrap().unwrap()).unwrap();
        let mut pool = Pool {
            login: Some(Login {
                path: temporary.path().join("link"),
                waits: Some(temporary.path().join("waits")),
                sent: String::new(),
            }),
            in_loop: false,
            crowded: false,
            endpoint: PoolEndpoint {
                user: None,
                host: "host.invalid".into(),
                port: None,
                program: "syq".into(),
                ignore_ssh_config: true,
            },
            control: name.clone(),
            server: crate::service::Server::bind(&socket_path(&name)).unwrap(),
            _lock: lock,
            spares: Vec::new(),
            handed: Vec::new(),
            last_handoff: Instant::now(),
            last_failure: None,
            idle: IDLE,
        };
        assert_eq!(pool.depth(), DEPTH);
        let asking = std::thread::spawn(move || make_room(&name));
        assert!(pool.server.wait(Some(CLIENT_IO_TIMEOUT)).unwrap());
        let stream = pool.server.accept().unwrap().unwrap();
        assert!(matches!(pool.handle_client(stream), Verdict::Continue));
        asking.join().unwrap();
        assert_eq!(pool.depth(), 0);
    }

    #[test]
    fn stop_waits_for_a_starting_pool_to_bind_its_socket() {
        let temporary = crate::test_support::tempdir().unwrap();
        let control = temporary.path().join("cm-00112233aabbccdd");
        let held = lock_for_start(&control).unwrap().unwrap();
        let socket = socket_path(&control);
        let starter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            let listener = UnixListener::bind(socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + STOP_TIMEOUT;
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        assert!(read_request(&mut stream).unwrap().exit);
                        let reply = serde_json::to_vec(&PoolReply {
                            status: "exiting".into(),
                            identity: crate::identity::build().to_string(),
                            in_use: None,
                        })
                        .unwrap();
                        send_message(stream.as_raw_fd(), &reply, &[]).unwrap();
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "no stop request arrived");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("accept stop request: {error}"),
                }
            }
            drop(held);
        });
        let stopped = stop(&control);
        starter.join().unwrap();
        stopped.unwrap();
        assert!(!socket_path(&control).exists());
        assert!(!lock_path(&control).exists());
    }

    #[test]
    fn a_nonblocking_client_waits_for_the_rest_of_its_request() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        client.write_all(b"{\"identity\":\"test\",").unwrap();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            client.write_all(b"\"exit\":true}\n").unwrap();
        });
        let request = read_request(&mut server).expect("complete delayed request");
        assert!(request.exit);
        assert_eq!(request.identity, "test");
        sender.join().unwrap();
    }

    #[test]
    fn pooled_pipe_reply_keeps_the_existing_wire_format_and_io() {
        let temporary = crate::test_support::tempdir().unwrap();
        let control = temporary.path().join("cm-00112233aabbccdd");
        let listener = UnixListener::bind(socket_path(&control)).unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let request = read_request(&mut socket).unwrap();
            assert_eq!(request.program.as_deref(), Some("syq --server"));
            let ((input, stdin), (stdout, output), (stderr, errors)) =
                crate::process::with_inheritance_guard(|| {
                    (
                        std::io::pipe().unwrap(),
                        std::io::pipe().unwrap(),
                        std::io::pipe().unwrap(),
                    )
                });
            let reply = serde_json::to_vec(&PoolReply {
                status: "session".into(),
                identity: crate::identity::build().to_string(),
                in_use: None,
            })
            .unwrap();
            send_message(
                socket.as_raw_fd(),
                &reply,
                &[stdin.as_raw_fd(), stdout.as_raw_fd(), stderr.as_raw_fd()],
            )
            .unwrap();
            (input, output, errors)
        });
        let session = take(&control, "syq --server", None).expect("pooled session");
        let (mut input, mut output, mut errors) = server.join().unwrap();
        let PooledSession {
            mut stdin,
            mut stdout,
            mut stderr,
        } = session;
        stdin.write_all(b"request").unwrap();
        drop(stdin);
        output.write_all(b"response").unwrap();
        drop(output);
        errors.write_all(b"diagnostic").unwrap();
        drop(errors);
        for (reader, expected) in [
            (&mut input as &mut dyn Read, b"request".as_slice()),
            (&mut stdout as &mut dyn Read, b"response".as_slice()),
            (&mut stderr as &mut dyn Read, b"diagnostic".as_slice()),
        ] {
            let mut contents = Vec::new();
            reader.read_to_end(&mut contents).unwrap();
            assert_eq!(contents, expected);
        }
    }

    #[test]
    fn a_silent_pool_falls_back_after_the_existing_two_second_timeout() {
        let temporary = crate::test_support::tempdir().unwrap();
        let control = temporary.path().join("cm-00112233aabbccdd");
        let listener = UnixListener::bind(socket_path(&control)).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            assert!(read_request(&mut socket).is_some());
            done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        let start = Instant::now();
        let session = take(&control, "syq --server", None);
        let elapsed = start.elapsed();
        done_tx.send(()).unwrap();
        server.join().unwrap();
        assert!(session.is_none());
        assert!(elapsed >= CLIENT_IO_TIMEOUT);
        assert!(elapsed < Duration::from_secs(4));
    }

    #[test]
    fn the_client_gets_nothing_from_an_absent_pool() {
        let temporary = crate::test_support::tempdir().unwrap();
        let control = temporary.path().join("cm-00112233aabbccdd");
        assert!(take(&control, "syq --server", None).is_none());
    }
}
