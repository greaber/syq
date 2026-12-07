//! Coordinate process creation and bounded policy-inspection subprocesses.
use std::process::{Command, Output, Stdio};

#[path = "process_group.rs"]
pub(crate) mod group;

#[path = "process_signals.rs"]
pub(crate) mod signals;

#[path = "process_termination.rs"]
pub(crate) mod termination;

#[path = "process_spawn.rs"]
mod spawn;
pub(crate) use spawn::{with_inheritance_guard, CommandExt};

/// A command that runs this same build again, for receivers, services and
/// other internal modes. An upgrade or rebuild can replace the file at the
/// path syq started from while it runs. On Linux, /proc/self/exe still names
/// the running image; the child gets the original path as argv[0], and
/// `restore_self_started_name` gives it the file's name. macOS has no
/// equivalent, so there a path that names another file is refused
/// (`require_started_file`) rather than started.
pub(crate) fn self_command() -> std::io::Result<Command> {
    let path = std::env::current_exe()?;
    #[cfg(target_os = "linux")]
    let command = {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::process::CommandExt as _;
        let mut command = Command::new(SELF_EXE);
        // Linux reports a replaced or removed file's path with this suffix.
        let path = path.as_os_str().as_bytes();
        let path = path.strip_suffix(b" (deleted)").unwrap_or(path);
        command.arg0(std::ffi::OsStr::from_bytes(path));
        command
    };
    #[cfg(target_os = "macos")]
    let command = {
        require_started_file(&path)?;
        Command::new(path)
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let command = Command::new(path);
    Ok(command)
}

/// The path the user ran this syq by, as given to exec and made absolute,
/// but not resolved through symbolic links: a Homebrew link keeps naming
/// whichever version is installed, not one version's directory. Receiving
/// services follow it to notice updates (`receive_service::switch`). None
/// for a process syq started from its own running image (`self_command`),
/// which is told the path by the process that started it.
pub(crate) fn started_from() -> Option<std::path::PathBuf> {
    #[cfg(target_os = "linux")]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        let execfn = unsafe { libc::getauxval(libc::AT_EXECFN) } as *const libc::c_char;
        if execfn.is_null() {
            return None;
        }
        let path = unsafe { std::ffi::CStr::from_ptr(execfn) }.to_bytes();
        if path == SELF_EXE.as_bytes() {
            return None;
        }
        std::path::PathBuf::from(std::ffi::OsStr::from_bytes(path))
    };
    // macOS reports the path given to exec, without resolving links.
    #[cfg(not(target_os = "linux"))]
    let path = std::env::current_exe().ok()?;
    if path.is_absolute() {
        Some(path)
    } else {
        Some(std::env::current_dir().ok()?.join(path))
    }
}

/// A file's device and inode, comparable with `running_image`.
pub(crate) fn file_identity(metadata: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    // st_dev is 32 bits on macOS; the kernel reports it unsigned.
    #[cfg(target_os = "macos")]
    return (u64::from(metadata.dev() as u32), metadata.ino());
    #[cfg(not(target_os = "macos"))]
    (metadata.dev(), metadata.ino())
}

/// The device and inode of the file this process runs, which stay the same
/// after an update replaces or removes that file.
pub(crate) fn running_image() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    return std::fs::metadata(SELF_EXE)
        .ok()
        .map(|metadata| file_identity(&metadata));
    #[cfg(target_os = "macos")]
    return (*RUNNING.get_or_init(running_file)).map(|(dev, ino)| (u64::from(dev), ino));
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    None
}

/// The build identity the executable at `path` reports, as syq asks of a
/// helper or an update before trusting it to speak its protocol.
pub(crate) fn file_build(path: &std::path::Path) -> std::io::Result<String> {
    let mut probe = Command::new(path);
    probe
        .arg("--build-identity")
        .env("SYQ_NO_UPDATE_CHECK", "1");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let output = capture_output_bounded(
        "build identity check",
        &mut probe,
        deadline,
        &|| false,
        4096,
    )
    .map_err(|error| {
        if error.kind() == std::io::ErrorKind::TimedOut {
            std::io::Error::new(error.kind(), "it did not say its version within 10 s")
        } else {
            error
        }
    })?;
    let identity = output
        .stdout
        .strip_suffix(b"\n")
        .and_then(|identity| std::str::from_utf8(identity).ok())
        .filter(|identity| {
            !identity.is_empty()
                && !identity.contains(|c: char| c.is_whitespace() || c.is_control())
        });
    match identity {
        Some(identity) if output.status.success() => Ok(identity.to_owned()),
        _ => Err(std::io::Error::other(format!(
            "it did not say its version ({})",
            output.status
        ))),
    }
}

/// macOS: refuse to start `path` once it names another build than the one
/// this process runs, as after an upgrade or rebuild replaced or removed it.
/// The file this process runs is read from the kernel at the first start, so
/// syq's own startup pays nothing; each start then costs one stat of the
/// path. Only where that shows another file is the file asked for its build
/// identity: a reinstall of this same build, which syq treats as compatible
/// everywhere, is started, and remembered so that later starts need only the
/// stat. Where the kernel does not say, the path is started as before.
#[cfg(target_os = "macos")]
fn require_started_file(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    static SAME_BUILD: std::sync::Mutex<Option<(u32, u64)>> = std::sync::Mutex::new(None);
    let Some(running) = *RUNNING.get_or_init(running_file) else {
        return Ok(());
    };
    // st_dev is 32 bits on macOS; the kernel reports it unsigned.
    let identity = |path| std::fs::metadata(path).map(|m| (m.dev() as u32, m.ino()));
    let current = match identity(path) {
        Ok(current) => current,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(replaced(path)),
        // Starting it reports anything else.
        Err(_) => return Ok(()),
    };
    let same_build = || SAME_BUILD.lock().unwrap_or_else(|error| error.into_inner());
    if current == running || *same_build() == Some(current) {
        return Ok(());
    }
    // The file asked must still be the file started.
    if reports_this_build(path) && identity(path).is_ok_and(|after| after == current) {
        *same_build() = Some(current);
        return Ok(());
    }
    Err(replaced(path))
}

/// Whether the executable at `path` reports this build's identity, as syq
/// checks a helper's or an update's.
#[cfg(target_os = "macos")]
fn reports_this_build(path: &std::path::Path) -> bool {
    file_build(path).is_ok_and(|build| build == env!("SYQ_BUILD_IDENTITY"))
}

/// The file this process runs, read from the kernel once (`running_file`).
#[cfg(target_os = "macos")]
static RUNNING: std::sync::OnceLock<Option<(u32, u64)>> = std::sync::OnceLock::new();

#[cfg(target_os = "macos")]
fn replaced(path: &std::path::Path) -> std::io::Error {
    std::io::Error::other(replaced_message(path, RECEIVING.get()))
}

/// A receiving connection (`--receive-service`): the server it serves, and
/// its persistence domain's explicit path. Of syq's long-lived processes
/// that start syq processes of their own, only it restarts itself, so only
/// it is restarted rather than rerun. A command that `syq daemon` runs gets
/// the message for a command; the daemon's documentation says to restart
/// it after an upgrade.
#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct Receiving {
    endpoint: String,
    scope: Option<std::path::PathBuf>,
}

#[cfg(target_os = "macos")]
static RECEIVING: std::sync::OnceLock<Receiving> = std::sync::OnceLock::new();

/// Note that this process is the receiving connection to `endpoint` in the
/// persistence domain at `scope` (`None` for the default one), so that a
/// refused start says how to restart it. Call once, as it starts.
pub(crate) fn running_receiving_connection(endpoint: String, scope: Option<&std::path::Path>) {
    #[cfg(target_os = "macos")]
    let _ = RECEIVING.set(Receiving {
        endpoint,
        scope: scope.map(std::path::Path::to_path_buf),
    });
    #[cfg(not(target_os = "macos"))]
    let _ = (endpoint, scope);
}

/// What a refused start says: a command is rerun. A receiving connection
/// switches to the new version by itself once idle (`receive_service::switch`),
/// and connecting again switches at once, keeping the domain's settings.
#[cfg(any(target_os = "macos", test))]
fn replaced_message(path: &std::path::Path, receiving: Option<&Receiving>) -> String {
    let Some(Receiving { endpoint, scope }) = receiving else {
        return format!(
            "syq at {} was replaced by another version while this command was running; \
             rerun the command",
            path.display()
        );
    };
    let scope = scope.as_ref().map_or_else(String::new, |scope| {
        format!(" --pscope {}", shell_words::quote(&scope.to_string_lossy()))
    });
    format!(
        "syq at {} was upgraded while the receiving connection to {endpoint} was running; \
         it switches to the new version by itself once idle, so retry shortly, or run \
         `syq persist connect {}{scope}` to switch now",
        path.display(),
        shell_words::quote(endpoint)
    )
}

/// macOS: the device and inode of the file this process runs, as the kernel
/// recorded them when it mapped this code, which stay right after that file
/// is replaced or removed.
#[cfg(target_os = "macos")]
fn running_file() -> Option<(u32, u64)> {
    // <sys/proc_info.h>; libc does not declare this flavor.
    const PROC_PIDREGIONPATHINFO: libc::c_int = 8;
    #[repr(C)]
    struct RegionInfo {
        protection_inheritance_flags: [u32; 4],
        offset: u64,
        counts: [u32; 14],
        address: u64,
        size: u64,
    }
    #[repr(C)]
    struct RegionWithPathInfo {
        region: RegionInfo,
        vnode: libc::vnode_info_path,
    }
    let address = running_file as *const () as u64;
    let mut info = std::mem::MaybeUninit::<RegionWithPathInfo>::zeroed();
    let size = std::mem::size_of::<RegionWithPathInfo>() as libc::c_int;
    let written = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            PROC_PIDREGIONPATHINFO,
            address,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    let info = unsafe { info.assume_init() };
    // The kernel returns the region holding the address, or the next one.
    let region = &info.region;
    let stat = &info.vnode.vip_vi.vi_stat;
    (region.address <= address && address - region.address < region.size && stat.vst_ino != 0)
        .then_some((stat.vst_dev, stat.vst_ino))
}

#[cfg(target_os = "linux")]
const SELF_EXE: &str = "/proc/self/exe";

/// A process started through /proc/self/exe is named "exe" in ps and pgrep.
/// Name it after the file in its argv[0], as an ordinary start would. Every
/// syq start runs this check, so it reads the path given to exec from the
/// auxiliary vector, which needs no system call.
#[cfg(target_os = "linux")]
pub(crate) fn restore_self_started_name() {
    use std::os::unix::ffi::OsStrExt;
    let execfn = unsafe { libc::getauxval(libc::AT_EXECFN) } as *const libc::c_char;
    if execfn.is_null()
        || unsafe { std::ffi::CStr::from_ptr(execfn) }.to_bytes() != SELF_EXE.as_bytes()
    {
        return;
    }
    let Some(path) = std::env::args_os().next() else {
        return;
    };
    let Some(name) = std::path::Path::new(&path).file_name() else {
        return;
    };
    // The kernel keeps 15 bytes of a process name.
    let name = name.as_bytes();
    if let Ok(name) = std::ffi::CString::new(&name[..name.len().min(15)]) {
        unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) };
    }
}

/// Start `command` in a session of its own, away from this process's
/// terminal, so that a Ctrl-C or hangup meant for this process never
/// reaches it. It leads its own process group.
pub(crate) fn new_session(command: &mut Command) -> &mut Command {
    use std::os::unix::process::CommandExt as _;
    // SAFETY: setsid takes no arguments, touches no memory, and is safe to
    // call between fork and exec.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        })
    }
}

/// How a detached child is kept apart from this process.
pub(crate) enum Detach {
    /// A session of its own (`new_session`), for a service that outlives
    /// this process and its terminal.
    Session,
    /// A process group of its own, still in this process's session.
    Group,
}

/// Start `command`, this build in an internal mode, detached as `detach`
/// says, with the other end of the returned socket pair as its standard
/// output and, with `input`, its standard input: the child reads what it
/// is to do there and answers when it is ready. Reads from it wait up to
/// `read_timeout`, set before the child starts: macOS refuses to set a
/// timeout on a socket whose other end has closed, as it has once a child
/// that failed has exited. Dropping the group kills it;
/// `ProcessGroup::detach` leaves it running once it is ready.
pub(crate) fn spawn_detached(
    mut command: Command,
    detach: Detach,
    input: bool,
    read_timeout: Option<std::time::Duration>,
) -> std::io::Result<(group::ProcessGroup, std::os::unix::net::UnixStream)> {
    use std::os::fd::OwnedFd;
    let (parent, child) = with_inheritance_guard(std::os::unix::net::UnixStream::pair)?;
    parent.set_read_timeout(read_timeout)?;
    if input {
        command.stdin(Stdio::from(OwnedFd::from(child.try_clone()?)));
    }
    command.stdout(Stdio::from(OwnedFd::from(child)));
    let group = match detach {
        Detach::Session => new_session(&mut command)
            .spawn_guarded()
            .map(group::ProcessGroup::leading),
        Detach::Group => group::ProcessGroup::spawn(&mut command),
    };
    // The command holds this process's copy of the child's end. Close it,
    // so that a child that ends without answering ends the parent's read
    // at once rather than at its time limit.
    drop(command);
    Ok((group?, parent))
}

/// Run an inspection command under one deadline, including descendants that
/// retain its output pipes. Neither output nor cancellation needs a reader
/// thread whose lifetime can outlast the command's process group. `what`
/// names the command in errors, as in "`what` timed out".
pub(crate) fn capture_output_bounded(
    what: &str,
    command: &mut Command,
    deadline: std::time::Instant,
    cancelled: &dyn Fn() -> bool,
    max_output_bytes: usize,
) -> std::io::Result<Output> {
    capture_output_bounded_with(
        what,
        command,
        deadline,
        cancelled,
        max_output_bytes,
        &mut std::thread::sleep,
    )
}

/// [`capture_output_bounded`] for a command that stays in this process's
/// group, so that whatever ends this process with its group, such as the
/// receiving service ending its setup child, ends the command too, and an
/// interactive command can read the terminal. At the deadline only the
/// command itself is killed; anything it started ends with this group.
pub(crate) fn capture_output_bounded_in_this_group(
    what: &str,
    command: &mut Command,
    deadline: std::time::Instant,
    cancelled: &dyn Fn() -> bool,
    max_output_bytes: usize,
) -> std::io::Result<Output> {
    capture_output_bounded_spawned(
        what,
        command,
        deadline,
        cancelled,
        max_output_bytes,
        &mut std::thread::sleep,
        group::ProcessGroup::spawn_in_this_group,
    )
}

/// `capture_output_bounded`, waiting with `wait` before each new look for
/// the exit of a command that has closed its output.
fn capture_output_bounded_with(
    what: &str,
    command: &mut Command,
    deadline: std::time::Instant,
    cancelled: &dyn Fn() -> bool,
    max_output_bytes: usize,
    wait: &mut dyn FnMut(std::time::Duration),
) -> std::io::Result<Output> {
    capture_output_bounded_spawned(
        what,
        command,
        deadline,
        cancelled,
        max_output_bytes,
        wait,
        group::ProcessGroup::spawn,
    )
}

fn capture_output_bounded_spawned(
    what: &str,
    command: &mut Command,
    deadline: std::time::Instant,
    cancelled: &dyn Fn() -> bool,
    max_output_bytes: usize,
    wait: &mut dyn FnMut(std::time::Duration),
    spawn: fn(&mut Command) -> std::io::Result<group::ProcessGroup>,
) -> std::io::Result<Output> {
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd, RawFd};
    use std::time::{Duration, Instant};

    fn check(what: &str, deadline: Instant, cancelled: &dyn Fn() -> bool) -> io::Result<()> {
        if cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("{what} cancelled"),
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{what} timed out"),
            ));
        }
        Ok(())
    }
    fn nonblocking(fd: RawFd) -> io::Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    fn drain(
        what: &str,
        reader: &mut impl Read,
        output: &mut Vec<u8>,
        total: &mut usize,
        limit: usize,
    ) -> io::Result<bool> {
        let mut buffer = [0; 16 * 1024];
        match reader.read(&mut buffer) {
            Ok(0) => Ok(true),
            Ok(count) => {
                if count > limit.saturating_sub(*total) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{what} output exceeds its byte limit"),
                    ));
                }
                *total += count;
                output.extend_from_slice(&buffer[..count]);
                Ok(false)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    check(what, deadline, cancelled)?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut group = spawn(command)?;
    let mut stdout = group.child.stdout.take().unwrap();
    let mut stderr = group.child.stderr.take().unwrap();
    nonblocking(stdout.as_raw_fd())?;
    nonblocking(stderr.as_raw_fd())?;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (mut out_done, mut err_done) = (false, false);
    let mut total = 0;
    // The longest wait between checks of the deadline and cancellation.
    const CHECK_INTERVAL: Duration = Duration::from_millis(20);
    // How long to wait before looking again for the exit of a command that
    // has closed its output: briefly at first, since it is usually exiting
    // already, then up to the check interval for one that lingers.
    let mut exit_wait = Duration::from_micros(100);
    loop {
        check(what, deadline, cancelled)?;
        if !out_done {
            out_done = drain(what, &mut stdout, &mut out, &mut total, max_output_bytes)?;
        }
        if !err_done {
            err_done = drain(what, &mut stderr, &mut err, &mut total, max_output_bytes)?;
        }
        // Keep the leader unreaped until its descendants have closed the
        // pipes, then let ProcessGroup stop remaining descendants before
        // reaping. The process-group identifier stays reserved until cleanup.
        if out_done && err_done {
            match group.poll() {
                Ok(Some(status)) => {
                    return Ok(Output {
                        status,
                        stdout: out,
                        stderr: err,
                    });
                }
                Ok(None) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
            wait(exit_wait.min(deadline.saturating_duration_since(Instant::now())));
            exit_wait = (exit_wait * 2).min(CHECK_INTERVAL);
            continue;
        }
        let mut descriptors = [
            libc::pollfd {
                fd: if out_done { -1 } else { stdout.as_raw_fd() },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if err_done { -1 } else { stderr.as_raw_fd() },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(CHECK_INTERVAL)
            .as_millis() as i32;
        let result = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                descriptors.len() as libc::nfds_t,
                timeout,
            )
        };
        if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt as _;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn descriptor_creation_excludes_child_launch() {
        let (started_tx, started_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let (child, _pipes) = with_inheritance_guard(|| {
            // Model the interval between pipe() and fcntl(FD_CLOEXEC).
            let mut fds = [-1; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let pipes = fds.map(|fd| unsafe { std::fs::File::from_raw_fd(fd) });
            let child = std::thread::spawn(move || {
                let mut command = Command::new("/usr/bin/true");
                unsafe {
                    command.pre_exec(move || {
                        for fd in fds {
                            if libc::fcntl(fd, libc::F_GETFD) & libc::FD_CLOEXEC == 0 {
                                return Err(std::io::Error::from_raw_os_error(libc::EBADF));
                            }
                        }
                        Ok(())
                    });
                }
                started_tx.send(()).unwrap();
                let result = command.spawn_guarded();
                finished_tx.send(result.is_ok()).unwrap();
                result.unwrap().wait().unwrap()
            });
            started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let blocked = finished_rx.recv_timeout(Duration::from_millis(100));
            for fd in fds {
                assert_eq!(
                    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                    0
                );
            }
            assert_eq!(blocked, Err(mpsc::RecvTimeoutError::Timeout));
            (child, pipes)
        });
        assert!(finished_rx.recv_timeout(Duration::from_secs(5)).unwrap());
        assert!(child.join().unwrap().success());
    }

    /// The kernel's record of the running file is this test binary, so its
    /// own path may start, and another file or a missing one may not.
    #[test]
    fn only_the_running_file_starts() {
        use std::os::unix::fs::MetadataExt;
        let executable = std::env::current_exe().unwrap();
        let metadata = std::fs::metadata(&executable).unwrap();
        assert_eq!(
            running_file(),
            Some((metadata.dev() as u32, metadata.ino()))
        );
        require_started_file(&executable).unwrap();
        let directory = crate::test_support::tempdir().unwrap();
        let other = directory.path().join("syq");
        std::fs::write(&other, b"another build").unwrap();
        for path in [other.clone(), directory.path().join("missing")] {
            let error = require_started_file(&path).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("was replaced by another version while this command was running"),
                "{error}"
            );
        }
    }
}

/// `group`'s tests, here rather than in `process_group.rs`, which the
/// integration test targets include.
#[cfg(test)]
mod group_tests {
    use super::group::ProcessGroup;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;
    use std::time::{Duration, Instant};

    #[test]
    fn a_child_in_this_group_stays_in_it_and_is_killed_alone() {
        let mut command = Command::new("sleep");
        command.arg("30");
        let mut child = ProcessGroup::spawn_in_this_group(&mut command).unwrap();
        let pid = child.child.id() as libc::pid_t;
        assert_eq!(unsafe { libc::getpgid(pid) }, unsafe { libc::getpgrp() });
        assert!(child.foreground().unwrap().is_none());
        let started = Instant::now();
        let status = child.close().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// A detached child that ends without answering is noticed as soon as
    /// it ends, not at the parent's read limit: the parent keeps no copy of
    /// the child's end.
    #[test]
    fn a_detached_child_that_ends_without_answering_is_noticed_at_once() {
        for detach in [super::Detach::Session, super::Detach::Group] {
            let started = Instant::now();
            // The read limit is set before the child can have exited.
            let (mut child, mut channel) = super::spawn_detached(
                Command::new("true"),
                detach,
                true,
                Some(Duration::from_secs(30)),
            )
            .unwrap();
            let mut byte = [0u8];
            assert_eq!(std::io::Read::read(&mut channel, &mut byte).unwrap(), 0);
            assert!(started.elapsed() < Duration::from_secs(10));
            assert!(child.wait().unwrap().success());
        }
    }

    /// A child in a session of its own leads its group and session; one in
    /// a group of its own stays in this session. Either way dropping it
    /// before it is detached kills its whole group.
    #[test]
    fn a_detached_child_is_apart_and_dropping_it_kills_its_group() {
        for (detach, own_session) in [
            (super::Detach::Session, true),
            (super::Detach::Group, false),
        ] {
            let mut command = Command::new("sh");
            command.args(["-c", "sleep 600 & echo $!; wait"]);
            let (child, channel) = super::spawn_detached(command, detach, false, None).unwrap();
            let pid = child.child.id() as libc::pid_t;
            let mut line = String::new();
            std::io::BufRead::read_line(&mut std::io::BufReader::new(&channel), &mut line).unwrap();
            let sleeper: libc::pid_t = line.trim().parse().unwrap();
            assert_eq!(unsafe { libc::getpgid(pid) }, pid);
            assert_eq!(unsafe { libc::getpgid(sleeper) }, pid);
            assert_eq!(unsafe { libc::getsid(pid) } == pid, own_session);
            drop(child);
            let deadline = Instant::now() + Duration::from_secs(10);
            // The sleeper is not this process's child, and the process that
            // adopts it may never reap it: a zombie counts as ended.
            while unsafe { libc::kill(sleeper, 0) } == 0
                && !std::fs::read_to_string(format!("/proc/{sleeper}/stat")).is_ok_and(|stat| {
                    stat.rsplit_once(") ")
                        .is_some_and(|(_, fields)| fields.starts_with('Z'))
                })
            {
                assert!(Instant::now() < deadline, "the group outlived its owner");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// A detached child keeps running, and its reaper leaves no zombie.
    #[test]
    fn a_detached_child_keeps_running_and_is_reaped() {
        let mut command = Command::new("sh");
        command.args(["-c", "read line; exit 0"]);
        let (child, mut channel) =
            super::spawn_detached(command, super::Detach::Group, true, None).unwrap();
        let pid = child.child.id() as libc::pid_t;
        child.detach();
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0);
        std::io::Write::write_all(&mut channel, b"go\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        // Once reaped, the process is gone: kill fails with ESRCH.
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(
                Instant::now() < deadline,
                "the detached child was not reaped"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// A refused start tells a command to rerun and a receiving connection how
/// to restart.
#[cfg(test)]
mod replaced_message_tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn commands_rerun_and_receiving_connections_connect_again() {
        let path = Path::new("/opt/syq/bin/syq");
        assert_eq!(
            replaced_message(path, None),
            "syq at /opt/syq/bin/syq was replaced by another version while this command \
             was running; rerun the command"
        );
        let receiving = |scope: Option<&str>| Receiving {
            endpoint: "alice@server".into(),
            scope: scope.map(PathBuf::from),
        };
        assert_eq!(
            replaced_message(path, Some(&receiving(None))),
            "syq at /opt/syq/bin/syq was upgraded while the receiving connection to \
             alice@server was running; it switches to the new version by itself once idle, \
             so retry shortly, or run `syq persist connect alice@server` to switch now"
        );
        assert_eq!(
            replaced_message(path, Some(&receiving(Some("/tmp/my scope")))),
            "syq at /opt/syq/bin/syq was upgraded while the receiving connection to \
             alice@server was running; it switches to the new version by itself once idle, \
             so retry shortly, or run \
             `syq persist connect alice@server --pscope '/tmp/my scope'` to switch now"
        );
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn capture(
        script: &str,
        timeout: Duration,
        cancelled: &dyn Fn() -> bool,
        limit: usize,
    ) -> std::io::Result<Output> {
        capture_output_bounded(
            "test command",
            Command::new("sh").args(["-c", script]),
            Instant::now() + timeout,
            cancelled,
            limit,
        )
    }

    #[test]
    fn captures_both_outputs_and_exit_status() {
        let output = capture(
            "printf output; printf error >&2; exit 17",
            Duration::from_secs(5),
            &|| false,
            64,
        )
        .unwrap();
        assert_eq!(output.status.code(), Some(17));
        assert_eq!(output.stdout, b"output");
        assert_eq!(output.stderr, b"error");
    }

    #[test]
    fn looks_for_the_exit_soon_after_the_output_closes() {
        // A command that has closed its output is about to exit, as ssh is
        // once it has printed its configuration; waiting a whole check
        // interval for that would add the interval to every SSH
        // configuration check. Record the waits rather than time the
        // command, whose start-up time varies widely between hosts.
        let mut waits = Vec::new();
        let output = capture_output_bounded_with(
            "test command",
            Command::new("sh").args(["-c", "printf done; exec >&- 2>&-; sleep 0.2"]),
            Instant::now() + Duration::from_secs(10),
            &|| false,
            64,
            &mut |wait| {
                waits.push(wait);
                std::thread::sleep(wait);
            },
        )
        .unwrap();
        assert_eq!(output.stdout, b"done");
        assert!(output.status.success());
        let interval = Duration::from_millis(20);
        assert!(
            waits
                .first()
                .is_some_and(|first| *first <= Duration::from_millis(1)),
            "{waits:?}"
        );
        // Then less and less often, never longer than the check interval.
        for pair in waits.windows(2) {
            assert_eq!(pair[1], (pair[0] * 2).min(interval), "{waits:?}");
        }
    }

    #[test]
    fn deadline_kills_descendant_holding_output_after_parent_exits() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt as _;
        // The shell and everything it starts inherit this pipe as descriptor
        // 3, so its read end reaches EOF only once all of them have exited.
        // A PID file would need the shell to write it before the deadline,
        // which a slow host does not guarantee.
        let (mut alive, holder) = with_inheritance_guard(std::io::pipe).unwrap();
        let fd = holder.as_raw_fd();
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 30 & exit 0"]);
        unsafe {
            command.pre_exec(move || {
                // dup2 clears close-on-exec on its copy; dup2(3, 3) does not.
                let result = if fd == 3 {
                    libc::fcntl(fd, libc::F_SETFD, 0)
                } else {
                    libc::dup2(fd, 3)
                };
                if result < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let error = capture_output_bounded(
            "test command",
            &mut command,
            Instant::now() + Duration::from_millis(150),
            &|| false,
            1024,
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "test command timed out");
        drop(holder);
        let (closed, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || closed.send(alive.read_to_end(&mut Vec::new()).unwrap()));
        let unread = wait
            .recv_timeout(Duration::from_secs(3))
            .expect("inspection descendant survived process-group cleanup");
        assert_eq!(unread, 0);
    }

    #[test]
    fn normal_completion_stops_descendant_without_output_pipes() {
        let output = capture(
            "sleep 30 </dev/null >/dev/null 2>&1 & echo $!; exit 17",
            Duration::from_secs(5),
            &|| false,
            1024,
        )
        .unwrap();
        assert_eq!(output.status.code(), Some(17));
        let pid = String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_descendant_stopped(pid);
    }

    fn assert_descendant_stopped(pid: libc::pid_t) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if unsafe { libc::kill(pid, 0) } != 0 {
                break;
            }
            // A container's PID 1 may defer reaping an adopted zombie. It has
            // already exited and cannot retain pipes or execute Match exec.
            #[cfg(target_os = "linux")]
            if std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
                stat.rsplit_once(") ")
                    .is_some_and(|(_, fields)| fields.starts_with("Z "))
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "inspection descendant survived process-group cleanup"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn cancellation_interrupts_a_stalled_process() {
        let started = Instant::now();
        let error = capture(
            "exec sleep 30",
            Duration::from_secs(10),
            &|| started.elapsed() >= Duration::from_millis(100),
            1024,
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn output_limit_stops_a_continuously_writing_process() {
        let error = capture(
            "while :; do printf 0123456789abcdef; done",
            Duration::from_secs(5),
            &|| false,
            1024,
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("byte limit"));
    }
}
