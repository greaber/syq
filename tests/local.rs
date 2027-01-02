//! Integration tests: local -> local copies through the built binary.

#[allow(dead_code)]
#[path = "../src/process_spawn.rs"]
mod process;
use crate::process::CommandExt as _;
#[path = "support/executable.rs"]
mod executable_support;
#[allow(dead_code)]
#[path = "../src/process_group.rs"]
mod process_group;
#[path = "support/temp.rs"]
mod test_support;

use base64::Engine as _;

use ed25519_dalek::{Signer, SigningKey};

use flate2::{read::GzDecoder, write::GzEncoder, Compression};

use sha2::{Digest, Sha256};

use std::fs::{self, File, OpenOptions};

use std::io::{Read, Seek, SeekFrom, Write};

use std::os::unix::ffi::OsStringExt;

use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use std::os::unix::process::CommandExt;

use std::path::{Path, PathBuf};

use std::process::{Command, Output, Stdio};

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use std::sync::OnceLock;

#[cfg(all(debug_assertions, target_os = "macos"))]
#[path = "support/macos_clone.rs"]
mod macos_clone_support;

#[path = "support/nofile.rs"]
mod nofile;

use nofile::set_child_nofile_limit;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

// Successful host-native TCP tests must not share the product's fixed default
// range across concurrent test binaries or repository worktrees. Port zero
// asks the kernel to choose and reserve an available ephemeral port atomically.
// The isolated real-SSH Compose suite still exercises the production default.
const EPHEMERAL_TCP_PORTS: &str = "0-0";

// The listener and its advertised address are real. Only the result of
// the TCP probe is injected. Disable UDP so that it cannot win the race.
#[cfg(debug_assertions)]
const UNANSWERED_TCP: [(&str, &str); 2] = [
    ("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22"),
    ("SYQ_TEST_TCP_UNANSWERED", "1"),
];

use test_support::temp_dir;

/// Whether the temporary filesystem accepts file names that are not valid
/// UTF-8. APFS on macOS rejects them with `EILSEQ`, so tests about raw byte
/// names have nothing to exercise there and report that they were skipped.
fn filesystem_accepts_non_utf8_names() -> bool {
    let mut name = std::ffi::OsString::from(format!("syq-probe-{}-", std::process::id()));
    name.push(std::ffi::OsString::from_vec(vec![0xff]));
    let path = temp_dir().join(name);
    match File::create(&path) {
        Ok(_) => {
            let _ = fs::remove_file(&path);
            true
        }
        Err(_) => false,
    }
}

struct Tmp(PathBuf);

impl Tmp {
    fn expose_remote_syq(&self) {
        fs::create_dir_all(self.path("remote-bin")).unwrap();
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_syq"), self.path("remote-bin/syq")).unwrap();
    }

    fn new() -> Tmp {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let p = temp_dir().join(format!("syq-test-{}-{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
    fn s(&self, rel: &str) -> String {
        self.path(rel).to_string_lossy().into_owned()
    }
    /// A runtime directory for `XDG_RUNTIME_DIR`. Unix socket paths beneath
    /// it must fit `sun_path` (104 bytes on macOS), so when the test
    /// directory itself is long, as under macOS's `TMPDIR`, the runtime
    /// directory lives directly under `/tmp` instead. Reserve space for
    /// OpenSSH's 17-byte temporary suffix as well as the final socket name.
    fn runtime(&self) -> PathBuf {
        let inside = self.path("runtime");
        if inside.as_os_str().len() <= 32 {
            return inside;
        }
        let tmp = fs::canonicalize("/tmp").expect("resolve short temporary fixture root");
        let name = self.0.file_name().unwrap().to_string_lossy();
        tmp.join(format!("{name}-rt"))
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let runtime = self.runtime();
        if runtime != self.path("runtime") {
            let _ = fs::remove_dir_all(runtime);
        }
        // Make everything removable again (tests chmod 000 some files).
        fn fix(p: &Path) {
            if let Ok(md) = fs::symlink_metadata(p) {
                if md.is_dir() {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
                    if let Ok(rd) = fs::read_dir(p) {
                        for e in rd.flatten() {
                            fix(&e.path());
                        }
                    }
                } else if md.is_file() && !is_cached_bootstrap_inode(&md) {
                    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
                }
            }
        }
        fix(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn syq(args: &[&str]) -> Output {
    compat_command()
        .args(args)
        .arg("--no-progress")
        .run()
        .expect("run syq")
}

fn compat_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.arg("rsync");
    command
}

fn native_syq(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(args)
        .arg("-q")
        .run()
        .expect("run native syq command")
}

/// Keep reading what `child` prints into pipes, so that it can go on while a
/// test waits for something else. The test still collects it from `child`.
/// On macOS, when two processes write to one pipe at once, as syq and its
/// helper do, one can wait for room until something reads, although the pipe
/// could still grow. A child no longer notices then that the test closed its
/// output or does not read it.
fn keep_reading(child: &mut std::process::Child) {
    use std::os::fd::OwnedFd;
    fn relay(mut printed: File) -> OwnedFd {
        let (collected, mut collect) = process::with_inheritance_guard(std::io::pipe).unwrap();
        let (send, receive) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::spawn(move || {
            let mut buffer = vec![0; 64 << 10];
            loop {
                match printed.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) if send.send(buffer[..count].to_vec()).is_ok() => {}
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    _ => break,
                }
            }
        });
        std::thread::spawn(move || {
            for chunk in receive {
                if collect.write_all(&chunk).is_err() {
                    break;
                }
            }
        });
        collected.into()
    }
    if let Some(stdout) = child.stdout.take() {
        child.stdout = Some(relay(OwnedFd::from(stdout).into()).into());
    }
    if let Some(stderr) = child.stderr.take() {
        child.stderr = Some(relay(OwnedFd::from(stderr).into()).into());
    }
}

/// More than any pipe holds, so that this stops on every system if nothing
/// reads what the child prints.
#[test]
fn a_child_that_a_test_waits_for_can_print_any_amount() {
    let t = Tmp::new();
    let ready = t.path("ready");
    let mut child = Command::new("/bin/sh")
        .args(["-c", "seq 200000; seq 200000 >&2; : > \"$1\"; cat", "sh"])
        .arg(&ready)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "the end of its output");
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let printed: String = (1..=200_000).map(|line| format!("{line}\n")).collect();
    assert!(output.stdout == printed.as_bytes() && output.stderr == printed.as_bytes());
}

fn wait_for_confinement_marker(child: &mut std::process::Child, marker: &Path, stage: &str) {
    keep_reading(child);
    let started = std::time::Instant::now();
    // The marker establishes ordering. This is only a deadlock bound, matching
    // the worker's continuation barrier, not a requirement on process startup.
    let deadline = started + std::time::Duration::from_secs(60);
    let mut next_progress = started + std::time::Duration::from_secs(1);
    loop {
        let status = child.try_wait().unwrap();
        assert!(status.is_none(), "syq exited before {stage}: {status:?}");
        if marker.exists() {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {stage}: marker {} absent, syq still running",
            marker.display()
        );
        if std::time::Instant::now() >= next_progress {
            eprintln!("waiting for {stage}: {}", marker.display());
            next_progress += std::time::Duration::from_secs(1);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(debug_assertions)]
fn release_confinement_barrier(continuation: &Path) {
    fs::write(continuation, b"continue").unwrap();
}

fn run_native_ok(args: &[&str]) -> String {
    let out = native_syq(args);
    assert!(
        out.status.success(),
        "native syq {:?} failed: {}\nstdout:\n{}\nstderr:\n{}",
        args,
        // Names the signal of a process that a signal ended.
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn run_ok(args: &[&str]) -> String {
    let out = syq(args);
    assert!(
        out.status.success(),
        "syq {:?} failed: {}\nstdout:\n{}\nstderr:\n{}",
        args,
        // Names the signal of a process that a signal ended.
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn expected_local_start() -> usize {
    if std::thread::available_parallelism().is_ok_and(|parallelism| parallelism.get() <= 2) {
        16
    } else {
        32
    }
}

/// Parse "syq: transferred N files" from the summary line.
fn transferred(stdout: &str) -> u64 {
    let line = stdout
        .lines()
        .find(|l| l.starts_with("syq: transferred") || l.starts_with("syq: would transfer"))
        .unwrap_or_else(|| panic!("no summary line in {stdout:?}"));
    let after = line.split("transfer").nth(1).unwrap();
    let after = after.trim_start_matches("red").trim_start();
    let n: String = after
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ',')
        .collect();
    n.replace(',', "").parse().unwrap()
}

fn write(p: &Path, data: &[u8]) {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    if BOOTSTRAP_ARCHIVE_LINKED.load(Ordering::Acquire) {
        if let Ok(md) = fs::symlink_metadata(p) {
            if md.is_file() && is_cached_bootstrap_inode(&md) {
                // Break the hard link before creating a private replacement so a
                // test overwriting a bootstrap archive never mutates the shared cache.
                fs::remove_file(p).unwrap();
            }
        }
    }
    File::create(p).unwrap().write_all(data).unwrap();
}

/// Write a saved preferences file as syq does, not leaving its mode to the
/// umask: syq refuses one that others in its group could change.
fn write_private(p: &Path, data: &[u8]) {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(p)
        .unwrap()
        .write_all(data)
        .unwrap();
}

fn read(p: &Path) -> Vec<u8> {
    let mut v = Vec::new();
    File::open(p).unwrap().read_to_end(&mut v).unwrap();
    v
}

#[cfg(debug_assertions)]
fn start_held_control_path(
    command: &mut Command,
    selected: &Path,
    ready: &Path,
    continuation: &Path,
) -> std::process::Child {
    command
        .env("SYQ_TEST_CONTROL_PATH", selected)
        .env("SYQ_TEST_CONTROL_PATH_READY_FILE", ready)
        .env("SYQ_TEST_CONTROL_PATH_CONTINUE_FILE", continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap()
}

#[cfg(debug_assertions)]
fn wait_for_control_path_selection(child: &mut std::process::Child, ready: &Path) {
    wait_for_confinement_marker(child, ready, "control-path selection");
}

#[cfg(debug_assertions)]
fn wait_for_control_path_output(child: std::process::Child) -> Output {
    wait_for_child_output(child, std::time::Duration::from_secs(5))
}

#[cfg(debug_assertions)]
fn wait_for_child_output(mut child: std::process::Child, timeout: std::time::Duration) -> Output {
    keep_reading(&mut child);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if std::time::Instant::now() >= deadline {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!(
                "syq did not finish before the test deadline\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// The private directories syq left in `tmp`, a copy's `TMPDIR` without
/// `XDG_RUNTIME_DIR`: its own `syq-*` directories, and the socket
/// directories of copies in this account's `syq-UID` and `syq-persist-UID`,
/// which stay.
fn private_temporary_leftovers(tmp: &Path) -> Vec<String> {
    let user = unsafe { libc::geteuid() };
    let accounts = [format!("syq-{user}"), format!("syq-persist-{user}")];
    let names = |directory: &Path| -> Vec<String> {
        match fs::read_dir(directory) {
            Ok(entries) => entries
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("list {}: {error}", directory.display()),
        }
    };
    let mut left: Vec<String> = names(tmp)
        .into_iter()
        .filter(|name| name.starts_with("syq-") && !accounts.contains(name))
        .collect();
    for account in &accounts {
        left.extend(
            names(&tmp.join(account))
                .into_iter()
                .map(|name| format!("{account}/{name}")),
        );
    }
    left
}

/// What copies remember of each server that they went to from one network, if their
/// cache is in `t`. Whether a server is near or far is kept elsewhere, by its name alone.
fn connection_memories(t: &Tmp) -> Vec<(PathBuf, serde_json::Value)> {
    let files = fs::read_dir(t.path("cache/syq/tuning.memory"));
    let files = files.into_iter().flatten().map(|file| file.unwrap().path());
    files
        .map(|file| (file.clone(), serde_json::from_slice(&read(&file)).unwrap()))
        .filter(|(_, memory): &(_, serde_json::Value)| {
            memory["near"].is_null() && memory["afar"].is_null()
        })
        .collect()
}

fn partial_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().contains(".syq-tmp."))
        })
        .collect()
}

#[cfg(debug_assertions)]
fn interrupted_partial(args: &[&str], dir: &Path) -> PathBuf {
    interrupted_partial_from(args, dir, None)
}

#[cfg(debug_assertions)]
fn interrupted_partial_from(args: &[&str], dir: &Path, cwd: Option<&Path>) -> PathBuf {
    let barrier = crate::test_support::tempdir().unwrap();
    let ready = barrier.path().join("ready");
    let continuation = barrier.path().join("continue");
    let mut command = compat_command();
    command
        .args(args)
        .arg("--no-progress")
        .env("SYQ_TEST_PARTIAL_READY_FILE", &ready)
        .env("SYQ_TEST_PARTIAL_CONTINUE_FILE", &continuation)
        .process_group(0);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let mut child = command.start().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut next_progress = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while !ready.exists() && std::time::Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if std::time::Instant::now() >= next_progress {
            eprintln!("waiting for partial preparation in {}", dir.display());
            next_progress += std::time::Duration::from_secs(1);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // A helper may own the blocked preparation. Stop the whole isolated group
    // so no writer can continue changing the partial after this fixture returns.
    let stopped_early = child.try_wait().unwrap();
    let killed = unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    let kill_error = std::io::Error::last_os_error();
    child.wait().unwrap();
    assert!(
        killed == 0 || kill_error.raw_os_error() == Some(libc::ESRCH),
        "stop partial-copy process group: {kill_error}"
    );
    // The signal reaches the group at once, but its other members, such as a
    // local receiver writing the partial, exit on their own time: a starved
    // one keeps the partial open for writing after the leader is reaped, and
    // a rerun that looks in that time must leave the partial in place.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut next_progress = std::time::Instant::now() + std::time::Duration::from_secs(1);
    while let Some(running) = live_group_members(child.id() as i32) {
        assert!(
            std::time::Instant::now() < deadline,
            "the stopped partial copy's process group is still running: {running}"
        );
        if std::time::Instant::now() >= next_progress {
            eprintln!("waiting for the stopped partial copy's process group to exit: {running}");
            next_progress += std::time::Duration::from_secs(1);
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        stopped_early.is_none(),
        "copy exited before interruption: {stopped_early:?}"
    );
    assert!(ready.exists(), "copy never reached partial preparation");
    let mut partials = partial_files(dir);
    assert_eq!(partials.len(), 1, "expected one prepared partial");
    partials.pop().unwrap()
}

/// The members of process group `group` that have not exited, by PID and
/// state, or None when there are none. An exited member that nobody has
/// reaped yet, as a container's PID 1 may leave it, holds no files; one whose
/// main thread has exited holds them until its last thread has.
#[cfg(debug_assertions)]
fn live_group_members(group: i32) -> Option<String> {
    if unsafe { libc::kill(-group, 0) } != 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        // After the command name: state, parent and process group.
        let fields = |stat: &Path| -> Option<(String, String)> {
            let stat = fs::read_to_string(stat).ok()?;
            let mut fields = stat.rsplit_once(") ")?.1.split_whitespace();
            let state = fields.next()?.to_owned();
            Some((state, fields.nth(1)?.to_owned()))
        };
        let group = group.to_string();
        let mut live = Vec::new();
        for entry in fs::read_dir("/proc").unwrap().flatten() {
            let Some((state, member_group)) = fields(&entry.path().join("stat")) else {
                continue;
            };
            if member_group != group {
                continue;
            }
            let threads = fs::read_dir(entry.path().join("task"))
                .into_iter()
                .flatten();
            if threads
                .flatten()
                .filter_map(|thread| fields(&thread.path().join("stat")))
                .any(|(state, _)| state != "Z")
            {
                live.push(format!("{} {state}", entry.file_name().to_string_lossy()));
            }
        }
        (!live.is_empty()).then(|| live.join(", "))
    }
    #[cfg(not(target_os = "linux"))]
    Some(format!("group {group}"))
}

/// Whether a rerun that publishes a file removes the partials earlier copies
/// left for it in `dir`, once nothing has them open for writing: on Linux,
/// where `dir` is on a filesystem whose read leases show every writer
/// (`fs_caps::leases_show_writers`). Elsewhere they stay.
fn earlier_partials_removable(dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(
            file_system_magic(dir),
            0xef53 | 0x5846_5342 | 0x9123_683e | 0x0102_1994 | 0x2fc1_2fc1
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        false
    }
}

/// What `statfs` calls the filesystem of `dir`.
#[cfg(target_os = "linux")]
fn file_system_magic(dir: &Path) -> u32 {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
    let mut stats = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: statfs writes only into the local structure.
    assert_eq!(
        unsafe { libc::statfs(path.as_ptr(), stats.as_mut_ptr()) },
        0
    );
    unsafe { stats.assume_init() }.f_type as u32
}

#[cfg(target_os = "linux")]
const FS_EXTENT_FL: libc::c_int = 0x0008_0000;

/// Whether syq relies on what the filesystem of `dir` says about the holes of a file there
/// (`reliable_extent_map`): not on tmpfs and overlayfs, nor on ext filesystems that keep
/// files without extents.
fn holes_are_relied_on(dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        match file_system_magic(dir) {
            0xef53 => {
                let probe = dir.join("probe-extents");
                let file = File::create(&probe).unwrap();
                fs::remove_file(probe).unwrap();
                let mut flags: libc::c_int = 0;
                // SAFETY: the request takes an int, whatever its number says.
                let result =
                    unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) };
                result == 0 && flags & FS_EXTENT_FL != 0
            }
            magic => {
                ![libc::TMPFS_MAGIC as u32, libc::OVERLAYFS_SUPER_MAGIC as u32].contains(&magic)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        true
    }
}

/// Check what a rerun that published the file left of the partial an earlier
/// copy left for it, which nothing had open for writing.
fn assert_earlier_partial_removed_where_possible(partial: &Path) {
    let removable = earlier_partials_removable(partial.parent().unwrap());
    assert_eq!(
        partial.exists(),
        !removable,
        "{}: removable here: {removable}",
        partial.display()
    );
}

/// Open `partial` for writing, as a copy still writing it holds it. A rerun
/// leaves the partial in place while this is open.
#[cfg(debug_assertions)]
fn hold_for_writing(partial: &Path) -> File {
    OpenOptions::new().write(true).open(partial).unwrap()
}

/// Write an executable fixture with mode 0755. See `executable_support` for
/// why fixtures are never written by the test process itself.
fn executable(p: &Path, body: &[u8]) {
    executable_support::write_executable(p, body, 0o755);
}

/// Launch shorthands used throughout this file. `run` captures stdout and
/// stderr and closes stdin like `Command::output`; a test that feeds stdin
/// uses `start`.
trait Launch {
    fn run(&mut self) -> std::io::Result<Output>;
    fn start(&mut self) -> std::io::Result<std::process::Child>;
}

impl Launch for Command {
    fn run(&mut self) -> std::io::Result<Output> {
        self.capture_output()
    }

    fn start(&mut self) -> std::io::Result<std::process::Child> {
        self.spawn_guarded()
    }
}

/// A remote shell that executes the supplied command locally with an isolated
/// HOME.  This exercises syq's real remote launcher/server protocol without
/// touching ssh. The client can still dial the host argument directly, so
/// use a loopback literal whenever data connections are enabled.
fn fake_rsh(t: &Tmp) -> PathBuf {
    let path = t.path("fake-rsh");
    executable(
        &path,
        br#"#!/bin/sh
# Give relays distinct SSH logins on the same loopback address.
if [ "$1" = -l ]; then shift 2; fi
shift
HOME="$FAKE_REMOTE_HOME"
if [ -n "${FAKE_REMOTE_PATH:-}" ]; then
    PATH="$FAKE_REMOTE_PATH"
else
    PATH="$FAKE_REMOTE_BIN:/usr/bin:/bin"
fi
export HOME PATH
export SYQ_TEST_TCP_LOOPBACK_ONLY=1 SYQ_TEST_NO_INTERFACE_ADDRESSES=1
if [ -n "${FAKE_REMOTE_PLATFORM:-}" ]; then
    SYQ_TEST_PLATFORM="$FAKE_REMOTE_PLATFORM"
    export SYQ_TEST_PLATFORM
else
    unset SYQ_TEST_PLATFORM
fi
if [ -n "${FAKE_REMOTE_CONFINED_SOCKET_NODES:-}" ]; then
    SYQ_TEST_CONFINED_SOCKET_NODES="$FAKE_REMOTE_CONFINED_SOCKET_NODES"
    export SYQ_TEST_CONFINED_SOCKET_NODES
else
    unset SYQ_TEST_CONFINED_SOCKET_NODES
fi
# The remote helper advertises the address ssh arrived on; never leak the
# developer's own session into the fixture.
if [ -n "${FAKE_SSH_CONNECTION:-}" ]; then
    SSH_CONNECTION="$FAKE_SSH_CONNECTION"
    export SSH_CONNECTION
else
    unset SSH_CONNECTION
fi
if [ -n "${FAKE_REMOTE_UMASK:-}" ]; then
    umask "$FAKE_REMOTE_UMASK"
fi
if [ -n "${FAKE_REMOTE_NOFILE:-}" ]; then
    ulimit -n "$FAKE_REMOTE_NOFILE"
fi
printf '%s\n' "$1" >> "$FAKE_RSH_LOG"
exec /bin/sh -c "$1"
"#,
    );
    path
}

/// An ssh-shaped fixture that records the connection arguments, including
/// native endpoint ports and control-master policy, then runs the remote
/// command locally.
fn fake_ssh(t: &Tmp) -> PathBuf {
    let path = t.path("bin/ssh");
    executable(
        &path,
        br#"#!/bin/sh
if [ "$1" = -V ]; then
    printf 'OpenSSH_%s, fake\n' "${FAKE_SSH_VERSION:-9.9p1}" >&2
    exit 0
fi
# The data connection uses the effective SSH host. Even a made-up name
# can resolve to another machine on the developer's network.
if [ "$1" = -G ]; then
    echo 'hostname 127.0.0.1'
    exit 0
fi
printf '%s\n' "$*" >> "$FAKE_RSH_LOG"
while [ "$#" -gt 0 ]; do
    case "$1" in
        # A control-master query: answer for a live master unless the test
        # says otherwise, as the session pool asks before every spare.
        -O) if [ "$2" = check ]; then exit "${FAKE_SSH_CHECK_STATUS:-0}"; fi; shift 2 ;;
        -o|-l|-p|-S) shift 2 ;;
        -a|-A|-x|-k|-T) shift ;;
        --) shift; break ;;
        -*) shift ;;
        *) break ;;
    esac
done
shift
HOME="$FAKE_REMOTE_HOME"
PATH="$FAKE_REMOTE_BIN:/usr/bin:/bin"
export HOME PATH
export SYQ_TEST_TCP_LOOPBACK_ONLY=1 SYQ_TEST_NO_INTERFACE_ADDRESSES=1
if [ -n "${FAKE_SSH_CONNECTION:-}" ]; then
    SSH_CONNECTION="$FAKE_SSH_CONNECTION"
    export SSH_CONNECTION
else
    unset SSH_CONNECTION
fi
exec /bin/sh -c "$1"
"#,
    );
    path
}

/// Every ssh command in a `fake_ssh` log that may start or join a persistent
/// master forwards nothing: sshd would keep a forwarded agent usable on the
/// server for as long as the connection lasts.
fn assert_persistent_masters_forward_nothing(log: &str) {
    let masters: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("ControlMaster=auto"))
        .collect();
    assert!(!masters.is_empty(), "no persistent master in:\n{log}");
    for line in masters {
        assert!(
            line.contains("-o ForwardAgent=no -o ClearAllForwardings=yes"),
            "{line}"
        );
    }
}

fn remote_syq_command(t: &Tmp, rsh: &Path, args: &[&str]) -> Command {
    fs::create_dir_all(t.path("remote-home")).unwrap();
    fs::set_permissions(t.path("remote-home"), fs::Permissions::from_mode(0o700)).unwrap();
    let mut cmd = compat_command();
    cmd.args([
        "-e",
        rsh.to_str().unwrap(),
        "--syq-no-tcp",
        "--performance-tuning",
        "workers=1",
    ])
    .args(args)
    .arg("--no-progress")
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_REMOTE_RELEASE_ARCHIVE", t.path("release.gz"))
    .env("FAKE_CURL_LOG", t.path("curl.log"))
    .env(
        "FAKE_REMOTE_RELEASE_MANIFEST",
        t.path("release-manifest.json"),
    )
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env("XDG_CONFIG_HOME", t.path("config"))
    .env("XDG_CACHE_HOME", t.path("cache"));
    if let Ok(key) = fs::read_to_string(t.path("release-public-key")) {
        // Release helpers downloaded here are kept in the home directory's
        // binary store, so give them a home of their own.
        fs::create_dir_all(t.path("home")).unwrap();
        cmd.env("HOME", t.path("home"))
            .env("SYQ_TEST_RELEASE_PUBLIC_KEY", key.trim())
            .env("SYQ_TEST_RELEASE_BUILD", "1")
            .env(
                "SYQ_TEST_RELEASE_DOWNLOADS",
                "https://release.invalid/download",
            )
            .env("SYQ_TEST_FIXTURES", &t.0);
    }
    cmd
}

fn remote_syq(t: &Tmp, rsh: &Path, args: &[&str]) -> Output {
    remote_syq_command(t, rsh, args)
        .run()
        .expect("run syq through fake remote shell")
}

/// The number of destination lookup requests recorded through
/// `SYQ_TEST_DESTINATION_LOOKUPS`, whatever their width.
#[cfg(debug_assertions)]
fn destination_lookup_count(lookups: &str) -> usize {
    lookups
        .lines()
        .filter(|line| {
            line.starts_with("stat ") || line.starts_with("lookup ") || line.starts_with("batch ")
        })
        .count()
}

/// The widest destination lookup recorded through `SYQ_TEST_DESTINATION_LOOKUPS`:
/// the largest path count on any `stat`, `lookup`, or `batch` line.
#[cfg(debug_assertions)]
fn widest_destination_lookup(lookups: &str) -> usize {
    lookups
        .lines()
        .filter(|line| {
            line.starts_with("stat ") || line.starts_with("lookup ") || line.starts_with("batch ")
        })
        .flat_map(|line| {
            line.split_whitespace()
                .skip(1)
                .filter_map(|n| n.parse().ok())
        })
        .max()
        .unwrap_or(0)
}

fn assert_output_ok(out: &Output) {
    // The status names the signal, and any core dump, of a process that a
    // signal ended.
    assert!(
        out.status.success(),
        "syq failed: {}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The release target name syq uses for this test host.
fn helper_target() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("macos", "x86_64") => "macos-x86_64",
        ("macos", "aarch64") => "macos-arm64",
        other => panic!("unsupported test platform {other:?}"),
    }
}

/// This build's helper in the fake server's binary store.
fn stored_remote_helper(t: &Tmp) -> PathBuf {
    let identity = binary_identity("--build-identity");
    let target = helper_target();
    t.path(&format!(
        "remote-home/.local/lib/syq/{identity}/{target}/syq"
    ))
}

/// The release helper the client downloaded for uploading, in its own home's
/// binary store.
fn stored_local_helper(t: &Tmp) -> PathBuf {
    let target = helper_target();
    t.path(&format!(
        "home/.local/lib/syq/v{}/{target}/syq",
        env!("CARGO_PKG_VERSION")
    ))
}

fn binary_identity(argument: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .arg(argument)
        .run()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// On-disk cached bytes loaded lazily only by tests that inspect the raw
/// archive contents in memory.
struct CachedBytes {
    path: PathBuf,
    bytes: OnceLock<Vec<u8>>,
}

impl CachedBytes {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            bytes: OnceLock::new(),
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get_or_init(|| fs::read(&self.path).unwrap())
    }
}

impl std::ops::Deref for CachedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<I: std::slice::SliceIndex<[u8]>> std::ops::Index<I> for CachedBytes {
    type Output = I::Output;

    fn index(&self, index: I) -> &Self::Output {
        &self.as_slice()[index]
    }
}

struct ReleaseBootstrapFixture {
    archive_path: PathBuf,
    archive_id: (u64, u64),
    zstd_archive_path: PathBuf,
    zstd_archive_id: (u64, u64),
    manifest: Vec<u8>,
    zstd_archive: CachedBytes,
    /// The release's signed listing of its zstd archives.
    zstd_manifest: Vec<u8>,
    public_key: String,
    asset: &'static str,
    /// Shared lock on `entry_dir/ready` held for the lifetime of the test
    /// process so concurrent pruning cannot evict an entry while it is in use.
    _ready_lock: File,
}

fn is_cached_bootstrap_inode(md: &fs::Metadata) -> bool {
    if !BOOTSTRAP_ARCHIVE_LINKED.load(Ordering::Acquire) {
        return false;
    }
    RELEASE_BOOTSTRAP_FIXTURE.get().is_some_and(|fixture| {
        let id = (md.dev(), md.ino());
        id == fixture.archive_id || id == fixture.zstd_archive_id
    })
}

/// Sign a release document as the release workflow does: Ed25519 over its
/// RFC 8785 form, embedded as `signature`.
fn sign_release_document(signing: &SigningKey, mut document: serde_json::Value) -> Vec<u8> {
    let canonical = serde_json_canonicalizer::to_vec(&document).unwrap();
    document["signature"] = base64::engine::general_purpose::STANDARD
        .encode(signing.sign(&canonical).to_bytes())
        .into();
    serde_json::to_vec_pretty(&document).unwrap()
}

static RELEASE_BOOTSTRAP_FIXTURE: OnceLock<ReleaseBootstrapFixture> = OnceLock::new();
static BOOTSTRAP_ARCHIVE_LINKED: AtomicBool = AtomicBool::new(false);

/// The release key of `release_bootstrap_fixture`.
const RELEASE_BOOTSTRAP_KEY: [u8; 32] = [19; 32];

/// A zstd listing for this build's release that names `archive` as the
/// archive of `asset`, signed with the fixture release's key.
fn signed_zstd_listing(asset: &str, archive: &[u8]) -> Vec<u8> {
    signed_zstd_listing_for_digest(asset, helper_target(), &sha256_hex(archive), archive.len())
}

fn signed_zstd_listing_for_digest(asset: &str, target: &str, sha256: &str, size: usize) -> Vec<u8> {
    let listing = serde_json::json!({
        "schema": 1,
        "repository": "https://github.com/greaber/syq",
        "version": env!("CARGO_PKG_VERSION"),
        "tag": format!("v{}", env!("CARGO_PKG_VERSION")),
        "archives": {
            (target): {
                "name": format!("{asset}.zst"),
                "sha256": sha256,
                "size": size
            }
        },
        "signature_scheme": "ed25519-jcs-v1"
    });
    sign_release_document(&SigningKey::from_bytes(&RELEASE_BOOTSTRAP_KEY), listing)
}

fn signed_release_manifest_for_digests(
    target: &str,
    asset: &str,
    binary_sha: &str,
    binary_size: u64,
    archive_sha: &str,
    archive_size: u64,
) -> (Vec<u8>, String) {
    let manifest_doc = serde_json::json!({
        "schema": 1,
        "repository": "https://github.com/greaber/syq",
        "version": env!("CARGO_PKG_VERSION"),
        "tag": format!("v{}", env!("CARGO_PKG_VERSION")),
        "artifacts": {
            (target): {
                "binary": {
                    "name": asset,
                    "sha256": binary_sha,
                    "size": binary_size
                },
                "archive": {
                    "name": format!("{asset}.gz"),
                    "sha256": archive_sha,
                    "size": archive_size
                }
            }
        },
        "installer": {"name": "install.sh", "sha256": "1".repeat(64), "size": 1},
        "homebrew_formula": {"name": "syq.rb", "sha256": "2".repeat(64), "size": 1},
        "signature_scheme": "ed25519-jcs-v1"
    });
    let signing = SigningKey::from_bytes(&RELEASE_BOOTSTRAP_KEY);
    let manifest = sign_release_document(&signing, manifest_doc);
    let public_key =
        base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().to_bytes());
    (manifest, public_key)
}

fn ensure_private_cache_dir(dir: &Path, uid: u32) -> bool {
    use std::os::unix::fs::DirBuilderExt;
    let _ = fs::DirBuilder::new().mode(0o700).create(dir);
    fs::symlink_metadata(dir)
        .is_ok_and(|md| md.is_dir() && md.uid() == uid && (md.mode() & 0o077) == 0)
}

/// Directory holding on-disk cached release bootstrap archives shared across
/// separate nextest processes. Kept under `temp_dir()` so hard links into
/// `Tmp` stay on the same filesystem, falling back next to the built binary
/// if the temporary root cannot hold a private owner-only cache directory.
fn release_bootstrap_cache_root() -> PathBuf {
    let uid = unsafe { libc::geteuid() };
    let candidate = temp_dir().join(format!("syq-test-bootstrap-cache-{uid}"));
    if ensure_private_cache_dir(&candidate, uid) {
        return candidate;
    }
    let parent = Path::new(env!("CARGO_BIN_EXE_syq"))
        .parent()
        .unwrap()
        .join("test-fixtures");
    fs::create_dir_all(&parent).unwrap();
    let fallback = parent.join(format!("bootstrap-cache-{uid}"));
    assert!(
        ensure_private_cache_dir(&fallback, uid),
        "unable to create private owner-only bootstrap cache dir at {}",
        fallback.display()
    );
    fallback
}

fn release_bootstrap_stat_key(md: &fs::Metadata, target: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"syq-bootstrap-stat-v2\0");
    hasher.update(target.as_bytes());
    for value in [
        md.dev(),
        md.ino(),
        md.len(),
        md.mtime() as u64,
        md.mtime_nsec() as u64,
        md.ctime() as u64,
        md.ctime_nsec() as u64,
    ] {
        hasher.update(value.to_le_bytes());
    }
    hasher
        .finalize()
        .iter()
        .take(12)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn release_bootstrap_content_key(binary_file: &mut File, target: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"syq-bootstrap-fixture-v2\0");
    hasher.update(target.as_bytes());
    hasher.update(b"\0");
    hasher.update_reader(binary_file).unwrap();
    let digest: String = hasher
        .finalize()
        .as_bytes()
        .iter()
        .take(12)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{target}-{digest}")
}

fn write_stat_hint(cache_root: &Path, stat_name: &str, content_key: &str) {
    let target = cache_root.join(stat_name);
    if fs::read_to_string(&target)
        .ok()
        .is_some_and(|existing| existing.trim() == content_key)
    {
        return;
    }
    let tmp = cache_root.join(format!(
        ".tmp.{stat_name}.{}.{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    if fs::write(&tmp, content_key.as_bytes()).is_ok() && fs::rename(&tmp, &target).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

fn is_valid_cache_key_name(hint: &str) -> bool {
    !hint.is_empty() && !hint.contains('/') && hint != "." && hint != ".."
}

fn open_bootstrap_cache_lock(cache_root: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(cache_root.join(BOOTSTRAP_CACHE_LOCK))
        .unwrap()
}

/// Try to claim an exclusive non-blocking lock on `entry_dir/ready` before
/// evicting `entry_dir`. Returns `None` if a live test process holds a shared
/// pin on `ready` (or if opening/locking fails unexpectedly), in which case
/// the caller must skip evicting the entry.
fn try_lock_for_eviction(entry_dir: &Path) -> Option<Option<File>> {
    let ready = entry_dir.join("ready");
    if !fs::symlink_metadata(&ready).is_ok_and(|md| md.is_file()) {
        return Some(None);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&ready)
        .ok()?;
    match file.try_lock() {
        Ok(()) => Some(Some(file)),
        Err(_) => None,
    }
}

fn remove_cache_dir_atomically(cache_root: &Path, path: &Path, evict_lock: Option<File>) {
    let stale = cache_root.join(format!(
        ".stale.{}.{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let target = if fs::rename(path, &stale).is_ok() {
        stale
    } else {
        path.to_path_buf()
    };
    drop(evict_lock);
    // Ensure the directory itself is removable without touching file modes on
    // shared hard-linked archives (unlinking only requires parent dir write).
    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o700));
    let _ = fs::remove_dir_all(&target);
}

const BOOTSTRAP_CACHE_LOCK: &str = "cache.lock";
const BOOTSTRAP_CACHE_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(3 * 60 * 60);
const BOOTSTRAP_CACHE_GRACE_AGE: std::time::Duration = std::time::Duration::from_secs(10 * 60);
const BOOTSTRAP_CACHE_REFRESH_AGE: std::time::Duration = std::time::Duration::from_secs(2 * 60);
const BOOTSTRAP_CACHE_MAX_ENTRIES: usize = 6;

/// Prune expired and excess bootstrap cache entries while holding `cache.lock`.
/// Never removes `cache.lock`, evicts an entry pinned by a live test process's
/// shared lock on `ready`, or modifies permissions of hard-linked archive files.
fn prune_stale_bootstrap_caches(cache_root: &Path, keep_key: &str, keep_stat: &str) {
    let now = std::time::SystemTime::now();
    let expiry_cutoff = now
        .checked_sub(BOOTSTRAP_CACHE_MAX_AGE)
        .unwrap_or(std::time::UNIX_EPOCH);
    let grace_cutoff = now
        .checked_sub(BOOTSTRAP_CACHE_GRACE_AGE)
        .unwrap_or(std::time::UNIX_EPOCH);
    let Ok(entries) = fs::read_dir(cache_root) else {
        return;
    };

    let mut live_dirs: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    let mut stat_hints: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == BOOTSTRAP_CACHE_LOCK || name == keep_key || name == keep_stat {
            continue;
        }
        let path = entry.path();
        let Ok(md) = fs::symlink_metadata(&path) else {
            continue;
        };
        if md.is_dir() {
            let modified = fs::metadata(path.join("ready"))
                .and_then(|ready| ready.modified())
                .or_else(|_| md.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            if name.starts_with(".tmp.") || name.starts_with(".stale.") {
                if modified < grace_cutoff {
                    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
                    let _ = fs::remove_dir_all(&path);
                }
                continue;
            }
            if modified < expiry_cutoff
                || (!path.join("ready").is_file() && modified < grace_cutoff)
            {
                if let Some(evict_lock) = try_lock_for_eviction(&path) {
                    remove_cache_dir_atomically(cache_root, &path, evict_lock);
                }
            } else {
                live_dirs.push((modified, path));
            }
        } else {
            let modified = md.modified().unwrap_or(std::time::UNIX_EPOCH);
            if name.starts_with("by-stat-") {
                stat_hints.push((modified, path));
            } else if modified < grace_cutoff {
                let _ = fs::remove_file(&path);
            }
        }
    }

    // Keep at most `BOOTSTRAP_CACHE_MAX_ENTRIES` live entries (including
    // `keep_key`), evicting older excess entries past the grace window.
    live_dirs.sort_by(|a, b| b.0.cmp(&a.0));
    for (modified, path) in live_dirs
        .into_iter()
        .skip(BOOTSTRAP_CACHE_MAX_ENTRIES.saturating_sub(1))
    {
        if modified < grace_cutoff {
            if let Some(evict_lock) = try_lock_for_eviction(&path) {
                remove_cache_dir_atomically(cache_root, &path, evict_lock);
            }
        }
    }

    for (modified, path) in stat_hints {
        let target_missing = fs::read_to_string(&path).ok().is_none_or(|hint| {
            let hint = hint.trim();
            !is_valid_cache_key_name(hint) || !cache_root.join(hint).join("ready").is_file()
        });
        if modified < expiry_cutoff || (target_missing && modified < grace_cutoff) {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Load a cached entry and pin it with a shared lock on `entry_dir/ready`.
/// Callers must hold `cache.lock` (shared or exclusive) so pruning cannot race
/// between opening `ready` and acquiring the shared pin.
fn load_cached_bootstrap_fixture(
    entry_dir: &Path,
    target: &str,
    asset: &'static str,
) -> Option<ReleaseBootstrapFixture> {
    let ready = entry_dir.join("ready");
    let ready_md = fs::symlink_metadata(&ready).ok()?;
    if !ready_md.is_file() {
        return None;
    }
    let ready_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&ready)
        .ok()?;
    ready_file.lock_shared().ok()?;
    let archive_path = entry_dir.join("release.gz");
    let zstd_archive_path = entry_dir.join("release.zst");
    let archive_md = fs::symlink_metadata(&archive_path).ok()?;
    let zstd_md = fs::symlink_metadata(&zstd_archive_path).ok()?;
    if !archive_md.is_file() || !zstd_md.is_file() {
        return None;
    }
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(entry_dir.join("meta.json")).ok()?).ok()?;
    let binary_sha = meta["binary_sha256"].as_str()?;
    let binary_size = meta["binary_size"].as_u64()?;
    let archive_sha = meta["archive_sha256"].as_str()?;
    let archive_size = meta["archive_size"].as_u64()?;
    let zstd_sha = meta["zstd_sha256"].as_str()?;
    let zstd_size = meta["zstd_size"].as_u64()?;
    if binary_sha.len() != 64
        || archive_sha.len() != 64
        || zstd_sha.len() != 64
        || archive_md.len() != archive_size
        || zstd_md.len() != zstd_size
    {
        return None;
    }
    if ready_md
        .modified()
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age > BOOTSTRAP_CACHE_REFRESH_AGE)
    {
        let _ = ready_file.set_modified(std::time::SystemTime::now());
    }
    let (manifest, public_key) = signed_release_manifest_for_digests(
        target,
        asset,
        binary_sha,
        binary_size,
        archive_sha,
        archive_size,
    );
    let zstd_manifest =
        signed_zstd_listing_for_digest(asset, target, zstd_sha, usize::try_from(zstd_size).ok()?);
    Some(ReleaseBootstrapFixture {
        archive_path,
        archive_id: (archive_md.dev(), archive_md.ino()),
        zstd_archive_id: (zstd_md.dev(), zstd_md.ino()),
        zstd_archive: CachedBytes::new(zstd_archive_path.clone()),
        zstd_archive_path,
        manifest,
        zstd_manifest,
        public_key,
        asset,
        _ready_lock: ready_file,
    })
}

fn release_bootstrap_fixture() -> &'static ReleaseBootstrapFixture {
    RELEASE_BOOTSTRAP_FIXTURE.get_or_init(|| {
        let binary = Path::new(env!("CARGO_BIN_EXE_syq"));
        let target = helper_target();
        let asset = match target {
            "linux-x86_64" => "syq-linux-x86_64",
            "linux-aarch64" => "syq-linux-aarch64",
            "macos-x86_64" => "syq-macos-x86_64",
            "macos-arm64" => "syq-macos-arm64",
            other => panic!("unsupported release target {other}"),
        };
        // Keep one open handle to the binary so stat, content hashing, and
        // compression on a cache miss all read the exact same inode.
        let mut binary_file = File::open(binary).unwrap();
        let binary_md = binary_file.metadata().unwrap();
        let cache_root = release_bootstrap_cache_root();
        let stat_name = format!("by-stat-{}", release_bootstrap_stat_key(&binary_md, target));
        {
            let shared_lock = open_bootstrap_cache_lock(&cache_root);
            shared_lock.lock_shared().unwrap();
            if let Ok(hint) = fs::read_to_string(cache_root.join(&stat_name)) {
                let hint = hint.trim();
                if is_valid_cache_key_name(hint) {
                    if let Some(loaded) =
                        load_cached_bootstrap_fixture(&cache_root.join(hint), target, asset)
                    {
                        return loaded;
                    }
                }
            }
        }

        // Content-key the fixture so repeated test runs reuse it even when
        // Cargo re-copies `CARGO_BIN_EXE_syq` across filesystems (changing its
        // inode and mtime without changing its contents).
        let key = release_bootstrap_content_key(&mut binary_file, target);
        let entry_dir = cache_root.join(&key);
        {
            let shared_lock = open_bootstrap_cache_lock(&cache_root);
            shared_lock.lock_shared().unwrap();
            if let Some(loaded) = load_cached_bootstrap_fixture(&entry_dir, target, asset) {
                write_stat_hint(&cache_root, &stat_name, &key);
                return loaded;
            }
        }

        let lock_file = open_bootstrap_cache_lock(&cache_root);
        lock_file.lock().unwrap();
        if let Some(loaded) = load_cached_bootstrap_fixture(&entry_dir, target, asset) {
            write_stat_hint(&cache_root, &stat_name, &key);
            return loaded;
        }

        // Remove any partial or corrupt entry at `entry_dir` before publishing.
        if let Ok(md) = fs::symlink_metadata(&entry_dir) {
            if md.is_dir() {
                remove_cache_dir_atomically(&cache_root, &entry_dir, None);
            } else {
                let _ = fs::remove_file(&entry_dir);
            }
        }

        binary_file.seek(SeekFrom::Start(0)).unwrap();
        let mut binary_bytes = Vec::with_capacity(binary_md.len() as usize);
        binary_file.read_to_end(&mut binary_bytes).unwrap();
        // Compression level is not part of the bootstrap contract. Compress
        // gzip and zstd in parallel once per built binary and share the
        // resulting files across separate nextest test processes on disk.
        let (binary_sha, (archive, archive_sha), (zstd_archive, zstd_sha)) =
            std::thread::scope(|scope| {
                let gz = scope.spawn(|| {
                    let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
                    encoder.write_all(&binary_bytes).unwrap();
                    let archive = encoder.finish().unwrap();
                    let sha = sha256_hex(&archive);
                    (archive, sha)
                });
                let zst = scope.spawn(|| {
                    let archive = zstd::bulk::compress(&binary_bytes, 1).unwrap();
                    let sha = sha256_hex(&archive);
                    (archive, sha)
                });
                let binary_sha = sha256_hex(&binary_bytes);
                (binary_sha, gz.join().unwrap(), zst.join().unwrap())
            });
        let meta = serde_json::json!({
            "binary_sha256": binary_sha,
            "binary_size": binary_bytes.len(),
            "archive_sha256": archive_sha,
            "archive_size": archive.len(),
            "zstd_sha256": zstd_sha,
            "zstd_size": zstd_archive.len(),
        });

        let staging = cache_root.join(format!(
            ".tmp.{key}.{}.{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&staging);
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&staging).unwrap();
        }
        let staged_gz = staging.join("release.gz");
        let staged_zst = staging.join("release.zst");
        let staged_meta = staging.join("meta.json");
        fs::write(&staged_gz, &archive).unwrap();
        fs::write(&staged_zst, &zstd_archive).unwrap();
        fs::write(&staged_meta, serde_json::to_vec(&meta).unwrap()).unwrap();
        // Keep shared hard-linked archives read-only so accidental in-place
        // writes fail loudly instead of corrupting other concurrent tests.
        fs::set_permissions(&staged_gz, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&staged_zst, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&staged_meta, fs::Permissions::from_mode(0o444)).unwrap();
        fs::write(staging.join("ready"), b"ok").unwrap();

        if let Err(error) = fs::rename(&staging, &entry_dir) {
            if load_cached_bootstrap_fixture(&entry_dir, target, asset).is_some() {
                let _ = fs::remove_dir_all(&staging);
            } else {
                panic!(
                    "publish cached release bootstrap fixture to {}: {error}",
                    entry_dir.display()
                );
            }
        }
        write_stat_hint(&cache_root, &stat_name, &key);
        prune_stale_bootstrap_caches(&cache_root, &key, &stat_name);
        load_cached_bootstrap_fixture(&entry_dir, target, asset)
            .expect("cached release bootstrap fixture present after publish")
    })
}

fn link_or_copy_cached_archive(src: &Path, dst: &Path) {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(dst);
    if fs::hard_link(src, dst).is_ok() {
        BOOTSTRAP_ARCHIVE_LINKED.store(true, Ordering::Release);
    } else {
        fs::copy(src, dst).unwrap();
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o644));
    }
}

/// A release for this build, with gzip and zstd archives. The client reads
/// it from `t`'s root (`SYQ_TEST_FIXTURES`); the fake remote `curl` serves the
/// files the `FAKE_REMOTE_RELEASE_*` variables name, and the zstd listing only
/// when `FAKE_REMOTE_RELEASE_ZSTD_MANIFEST` is set.
fn setup_release_bootstrap(t: &Tmp) {
    let fixture = release_bootstrap_fixture();
    link_or_copy_cached_archive(&fixture.archive_path, &t.path("release.gz"));
    link_or_copy_cached_archive(
        &fixture.archive_path,
        &t.path(&format!("{}.gz", fixture.asset)),
    );
    write(&t.path("syq-release-manifest.json"), &fixture.manifest);
    write(&t.path("release-manifest.json"), &fixture.manifest);
    link_or_copy_cached_archive(&fixture.zstd_archive_path, &t.path("release.zst"));
    link_or_copy_cached_archive(
        &fixture.zstd_archive_path,
        &t.path(&format!("{}.zst", fixture.asset)),
    );
    write(&t.path("syq-release-zstd.json"), &fixture.zstd_manifest);
    write(
        &t.path("release-zstd-manifest.json"),
        &fixture.zstd_manifest,
    );
    write(&t.path("release-public-key"), fixture.public_key.as_bytes());

    executable(
        &t.path("remote-bin/curl"),
        br#"#!/bin/sh
out=
url=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output) out=$2; shift 2 ;;
        *) url=$1; shift ;;
    esac
done
# Without a zstd listing the release is one from before zstd archives. Its
# 404 is not logged, so the count does not depend on whether this host
# has zstd.
case "$url" in
    */syq-release-zstd.json) [ -n "${FAKE_REMOTE_RELEASE_ZSTD_MANIFEST:-}" ] || exit 22 ;;
esac
printf 'fetch\n' >> "$FAKE_CURL_LOG"
case "$url" in
    */syq-release-zstd.json) file=$FAKE_REMOTE_RELEASE_ZSTD_MANIFEST ;;
    *.json) file=$FAKE_REMOTE_RELEASE_MANIFEST ;;
    *.gz) file=$FAKE_REMOTE_RELEASE_ARCHIVE ;;
    *.zst) file=${FAKE_REMOTE_RELEASE_ZSTD_ARCHIVE:-} ;;
    *) exit 22 ;;
esac
[ -n "$file" ] || exit 22
if [ "$out" = - ]; then
    exec cat "$file"
fi
cp "$file" "$out"
"#,
    );
}

fn set_mtime(p: &Path, secs: i64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(p.as_os_str().as_bytes()).unwrap();
    let ts = [
        libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        },
    ];
    let r = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            ts.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(r, 0, "utimensat {}", p.display());
}

fn mkfifo(p: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(p.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
}

/// Cheap deterministic pseudo-random bytes.
fn prng(len: usize, seed: u64) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let mut x = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407)
        | 1;
    for chunk in v.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let b = x.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    v
}

/// Assert two trees are identical in kind, size, content, mode, mtime (seconds) and link targets.
fn assert_same_tree(a: &Path, b: &Path) {
    let ma = fs::symlink_metadata(a).unwrap_or_else(|e| panic!("{}: {e}", a.display()));
    let mb = fs::symlink_metadata(b).unwrap_or_else(|e| panic!("{}: {e}", b.display()));
    assert_eq!(
        ma.file_type(),
        mb.file_type(),
        "kind differs: {} vs {}",
        a.display(),
        b.display()
    );
    if ma.file_type().is_symlink() {
        assert_eq!(
            fs::read_link(a).unwrap(),
            fs::read_link(b).unwrap(),
            "link target {}",
            a.display()
        );
        return;
    }
    assert_eq!(
        ma.mode() & 0o7777,
        mb.mode() & 0o7777,
        "mode differs: {}",
        a.display()
    );
    assert_eq!(ma.mtime(), mb.mtime(), "mtime differs: {}", a.display());
    if ma.is_file() {
        assert_eq!(ma.len(), mb.len(), "size differs: {}", a.display());
        assert!(read(a) == read(b), "content differs: {}", a.display());
    } else if ma.is_dir() {
        let mut ea: Vec<_> = fs::read_dir(a)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let mut eb: Vec<_> = fs::read_dir(b)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        ea.sort();
        eb.sort();
        assert_eq!(
            ea,
            eb,
            "directory listing differs: {} vs {}",
            a.display(),
            b.display()
        );
        for name in ea {
            assert_same_tree(&a.join(&name), &b.join(&name));
        }
    }
}

/// A representative source tree with all the entry kinds we care about.
fn make_tree(root: &Path) {
    write(&root.join("hello.txt"), b"hello\n");
    write(&root.join("a/med.bin"), &prng(3 * 1024 * 1024 + 17, 1));
    for i in 0..30 {
        write(
            &root.join(format!("a/b/f{i}")),
            &prng((i * 977) % 5000, i as u64),
        );
    }
    write(&root.join("a/b/c/zero"), b"");
    fs::create_dir_all(root.join("empty")).unwrap();
    std::os::unix::fs::symlink("hello.txt", root.join("link")).unwrap();
    std::os::unix::fs::symlink("/nonexistent/target", root.join("badlink")).unwrap();
    mkfifo(&root.join("fifo"));
    fs::set_permissions(root.join("hello.txt"), fs::Permissions::from_mode(0o640)).unwrap();
    fs::set_permissions(root.join("a"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(root.join("a/med.bin"), fs::Permissions::from_mode(0o600)).unwrap();
    let t = 1_577_934_245; // 2020-01-02 03:04:05 UTC
    set_mtime(&root.join("hello.txt"), t);
    set_mtime(&root.join("a/b/c/zero"), t + 1);
    set_mtime(&root.join("link"), t + 2);
    set_mtime(&root.join("a/b/c"), t + 3);
    set_mtime(&root.join("a/b"), t + 4);
    set_mtime(&root.join("a"), t + 5);
    set_mtime(&root.join("empty"), t + 6);
    set_mtime(root, t + 7);
}

/// The workers the latest copy recorded in `history` started with, and
/// whether its destination counted as a network filesystem.
fn started_workers(history: &Path) -> (i64, bool) {
    let db = rusqlite::Connection::open(history).unwrap();
    let workers = db
        .query_row(
            "SELECT json_extract(data,'$.data.workers') FROM events WHERE json_extract(data,'$.kind')='workers_start' ORDER BY run DESC, sequence LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let network = db
        .query_row(
            "SELECT json_extract(data,'$.data.network_destination') FROM events WHERE json_extract(data,'$.kind')='starting_count' ORDER BY run DESC, sequence LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    (workers, network)
}

fn tuning_observed(out: &Output) -> serde_json::Value {
    let diagnostic = stderr_of(out);
    let line = diagnostic
        .lines()
        .find_map(|line| line.strip_prefix("syq: tuning observed: "))
        .unwrap_or_else(|| panic!("missing benchmark observations: {diagnostic}"));
    serde_json::from_str(line)
        .unwrap_or_else(|error| panic!("invalid benchmark observations ({error}): {diagnostic}"))
}

fn listing(root: &Path) -> Vec<String> {
    fn walk(root: &Path, p: &Path, out: &mut Vec<String>) {
        let mut names: Vec<_> = fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        names.sort();
        for n in names {
            out.push(n.strip_prefix(root).unwrap().to_string_lossy().into_owned());
            if n.symlink_metadata().unwrap().is_dir() {
                walk(root, &n, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

/// The groups of this process.
fn own_groups() -> Vec<u32> {
    let mut groups = vec![0 as libc::gid_t; 1024];
    // SAFETY: the array has this much room.
    let count = unsafe { libc::getgroups(groups.len() as libc::c_int, groups.as_mut_ptr()) };
    groups.truncate(count.max(0) as usize);
    // SAFETY: this takes nothing and cannot fail.
    groups.push(unsafe { libc::getegid() });
    groups
}

/// A supplementary group of this process's, other than its own group.
fn another_group() -> Option<u32> {
    let groups = own_groups();
    let own = *groups.last().unwrap();
    groups.into_iter().find(|group| *group != own)
}

/// A folder that came with the system and belongs to another user, with everything in it
/// readable, and to groups that this process isn't in if Linux can tell these. None if
/// this is that user.
fn tree_of_another_user() -> Option<PathBuf> {
    let own = unsafe { libc::geteuid() };
    if own == 0 {
        return None;
    }
    let groups = own_groups();
    let is_suitable = |root: &str| {
        let (mut left, mut entries, mut bytes) = (vec![PathBuf::from(root)], 0, 0);
        let mut files = 0;
        while let Some(path) = left.pop() {
            let Ok(metadata) = path.symlink_metadata() else {
                return false;
            };
            let kind = metadata.file_type();
            let is_readable = kind.is_symlink() || File::open(&path).is_ok();
            entries += 1;
            files += usize::from(kind.is_file());
            bytes += metadata.len();
            let plain = metadata.mode() & 0o7000 == 0 && (kind.is_dir() || metadata.nlink() == 1);
            let in_group = cfg!(target_os = "linux") && groups.contains(&metadata.gid());
            let is_other = metadata.uid() != own && !in_group;
            if !is_other || !is_readable || !plain || entries > 5000 {
                return false;
            }
            if kind.is_dir() {
                left.extend(fs::read_dir(&path).unwrap().map(|it| it.unwrap().path()));
            }
        }
        entries > 10 && files > 0 && bytes < 32 << 20
    };
    let places = [
        "/usr/share/misc",
        "/usr/share/perl5",
        "/usr/share/terminfo",
        "/usr/share/zoneinfo",
        "/usr/share/common-licenses",
        "/usr/share/dpkg",
        "/usr/share/man/man1",
        "/usr/share/doc",
        "/usr/share/locale",
        "/etc/ssl",
        // On macOS.
        "/usr/share/snmp",
        "/usr/share/file",
        "/usr/share/examples",
        "/var/db/timezone/zoneinfo/America",
        "/var/db/timezone/zoneinfo/Asia",
    ];
    let found = places.into_iter().find(|root| is_suitable(root));
    assert!(found.is_some(), "no folder of the system can be copied");
    found.map(PathBuf::from)
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn syq_cp_in(dir: &Path, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_syq"));
    cmd.arg("cp").args(args).current_dir(dir);
    match stdin {
        None => cmd.run().expect("run syq cp"),
        Some(data) => {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn_guarded().expect("spawn syq cp");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(data)
                .expect("write manifest");
            child.wait_with_output().expect("wait syq cp")
        }
    }
}

fn entry_line(src: &str, dst: &str, kind: Option<&str>) -> String {
    let kind = kind.map_or(String::new(), |k| format!(",\"kind\":\"{k}\""));
    format!(
        "{{\"src\":{{\"encoding\":\"utf-8\",\"value\":\"{src}\"}},\"dst\":{{\"encoding\":\"utf-8\",\"value\":\"{dst}\"}}{kind}}}\n"
    )
}

fn persistence_command(t: &Tmp, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("persist")
        .args(args)
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime());
    command
}

/// Turns persistence off for a fixture when dropped, even if the test fails.
/// `Tmp` only removes files: a receiving authorization provider started by
/// `persist receive on` keeps running after its runtime directory is gone.
struct PersistenceOff<'a>(&'a Tmp);

impl Drop for PersistenceOff<'_> {
    fn drop(&mut self) {
        let _ = persistence_command(self.0, &["off"]).run();
    }
}

fn completion_command(t: &Tmp, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("completion")
        .args(args)
        .env("HOME", t.path("home"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime());
    command
}

fn completion_values(output: &[u8]) -> Vec<(u8, Vec<u8>)> {
    output
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
        .map(|record| (record[0], record[1..].to_vec()))
        .collect()
}

fn ephemeral_scope(t: &Tmp) -> PathBuf {
    let output = persistence_command(t, &["on", "--ephemeral"])
        .run()
        .expect("create ephemeral persistence scope");
    assert_output_ok(&output);
    let path = output.stdout.strip_suffix(b"\n").unwrap();
    PathBuf::from(std::ffi::OsString::from_vec(path.to_vec()))
}

/// Poll a condition with a hard deadline; the message names what never came.
fn wait_for(what: &str, deadline: std::time::Duration, mut condition: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + deadline;
    while !condition() {
        assert!(
            std::time::Instant::now() < end,
            "timed out waiting for {what}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn automation_validator() -> jsonschema::Validator {
    let schema: serde_json::Value =
        serde_json::from_str(include_str!("../schemas/automation.schema.json"))
            .expect("schema file is JSON");
    jsonschema::validator_for(&schema).expect("schema compiles")
}

/// Every line validates against the committed schema, seq is contiguous
/// from 0, the first record is `run`, and the last is `result`.
fn assert_automation_stream(validator: &jsonschema::Validator, content: &str, context: &str) {
    let records: Vec<serde_json::Value> = content
        .lines()
        .enumerate()
        .map(|(i, line)| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("{context} line {}: not JSON: {e}", i + 1))
        })
        .collect();
    assert!(!records.is_empty(), "{context}: empty stream");
    for (i, record) in records.iter().enumerate() {
        if let Err(error) = validator.validate(record) {
            panic!("{context} line {}: {error}\nrecord: {record}", i + 1);
        }
        assert_eq!(record["seq"], i as u64, "{context} line {}", i + 1);
    }
    assert_eq!(records[0]["type"], "run", "{context}");
    assert_eq!(records.last().unwrap()["type"], "result", "{context}");
}

#[path = "local/bootstrap.rs"]
mod bootstrap;
#[path = "local/capacity.rs"]
mod capacity;
#[path = "local/cli.rs"]
mod cli;
#[cfg(debug_assertions)]
#[path = "local/compared.rs"]
mod compared;
#[path = "local/comparison.rs"]
mod comparison;
#[path = "local/completion.rs"]
mod completion;
#[cfg(debug_assertions)]
#[path = "local/compression.rs"]
mod compression;
#[path = "local/confinement.rs"]
mod confinement;
#[path = "local/copy.rs"]
mod copy;
#[path = "local/data_safety.rs"]
mod data_safety;
#[path = "local/differential.rs"]
mod differential;
#[cfg(debug_assertions)]
#[path = "local/directory_privacy.rs"]
mod directory_privacy;
#[path = "local/doctor.rs"]
mod doctor;
#[cfg(debug_assertions)]
#[path = "local/early_contents.rs"]
mod early_contents;
#[cfg(debug_assertions)]
#[path = "local/early_lookups.rs"]
mod early_lookups;
#[path = "local/existing_policy.rs"]
mod existing_policy;
#[path = "local/fifo.rs"]
mod fifo;
#[cfg(debug_assertions)]
#[path = "local/filesystem_support.rs"]
mod filesystem_support;
#[cfg(debug_assertions)]
#[path = "local/unread.rs"]
mod unread;

#[path = "local/find.rs"]
mod find;
#[path = "local/hardlinks.rs"]
mod hardlinks;
#[path = "local/hashing.rs"]
mod hashing;
#[path = "local/input_fds.rs"]
mod input_fds;
#[path = "local/job.rs"]
mod job;
#[path = "local/job_copies.rs"]
mod job_copies;
#[cfg(debug_assertions)]
#[path = "local/kept_login.rs"]
mod kept_login;
#[cfg(debug_assertions)]
#[path = "local/late_writes.rs"]
mod late_writes;
#[path = "local/local_copy_selection.rs"]
mod local_copy_selection;
#[cfg(debug_assertions)]
#[path = "local/lost_connections.rs"]
mod lost_connections;
#[path = "local/map.rs"]
mod map;
#[path = "local/metadata.rs"]
mod metadata;
#[cfg(debug_assertions)]
#[path = "local/network_directories.rs"]
mod network_directories;
#[cfg(debug_assertions)]
#[path = "local/nice.rs"]
mod nice;
#[path = "local/own_files.rs"]
mod own_files;
#[path = "local/persistence.rs"]
mod persistence;
#[path = "local/piped.rs"]
mod piped;
#[path = "local/progress.rs"]
mod progress;
#[path = "local/receiver_process.rs"]
mod receiver_process;
#[path = "local/receiving.rs"]
mod receiving;
#[path = "local/remote.rs"]
mod remote;
#[path = "local/results.rs"]
mod results;
#[path = "local/resume.rs"]
mod resume;
#[path = "local/rm.rs"]
mod rm;
#[path = "local/rsync_options.rs"]
mod rsync_options;
#[path = "local/selection.rs"]
mod selection;
#[cfg(debug_assertions)]
#[path = "local/sent_ahead.rs"]
mod sent_ahead;
#[path = "local/snapshots.rs"]
mod snapshots;
#[path = "local/sparse.rs"]
mod sparse;
#[path = "local/ssh_persistence.rs"]
mod ssh_persistence;
#[path = "local/tuning.rs"]
mod tuning;
#[path = "local/udp.rs"]
mod udp;
#[path = "local/unanswered.rs"]
mod unanswered;

#[path = "local/mv.rs"]
mod mv;

#[path = "local/in_place_update.rs"]
mod in_place_update;
#[cfg(target_os = "linux")]
#[path = "local/inode_metadata.rs"]
mod inode_metadata;

#[cfg(debug_assertions)]
#[path = "local/interruption.rs"]
mod interruption;

#[cfg(target_os = "macos")]
#[path = "local/macos_metadata.rs"]
mod macos_metadata;

#[path = "local/expressions.rs"]
mod expressions;

#[path = "local/block_reuse.rs"]
mod block_reuse;

#[cfg(debug_assertions)]
#[path = "local/transport_bandwidth.rs"]
mod transport_bandwidth;

#[cfg(debug_assertions)]
#[path = "local/ssh_connect.rs"]
mod ssh_connect;

#[test]
fn bootstrap_cache_pruning_skips_pinned_entry() {
    let t = Tmp::new();
    let cache_root = t.path("bootstrap-cache");
    fs::create_dir_all(&cache_root).unwrap();
    let _lock = open_bootstrap_cache_lock(&cache_root);

    let expired = std::time::SystemTime::now()
        .checked_sub(BOOTSTRAP_CACHE_MAX_AGE + std::time::Duration::from_secs(600))
        .unwrap();
    let make_expired_entry = |name: &str| {
        let dir = cache_root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let ready = dir.join("ready");
        fs::write(&ready, b"ok").unwrap();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ready)
            .unwrap();
        file.set_modified(expired).unwrap();
        (dir, file)
    };

    let (pinned_dir, pinned_ready) = make_expired_entry("linux-x86_64-pinned");
    pinned_ready.lock_shared().unwrap();
    let (unpinned_dir, unpinned_ready) = make_expired_entry("linux-x86_64-unpinned");
    drop(unpinned_ready);

    prune_stale_bootstrap_caches(&cache_root, "linux-x86_64-keep", "by-stat-keep");
    assert!(
        pinned_dir.is_dir(),
        "entry pinned by a shared lock on ready must not be evicted"
    );
    assert!(
        !unpinned_dir.exists(),
        "expired unpinned entry should be evicted"
    );
    assert!(
        cache_root.join(BOOTSTRAP_CACHE_LOCK).is_file(),
        "cache.lock must never be unlinked during pruning"
    );

    drop(pinned_ready);
    prune_stale_bootstrap_caches(&cache_root, "linux-x86_64-keep", "by-stat-keep");
    assert!(
        !pinned_dir.exists(),
        "expired entry should be evicted once its shared pin is released"
    );
}
