//! Starts jobs, and stops them.

use super::*;
use anyhow::bail;
use std::ffi::{CString, OsStr, OsString};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

/// A command that is not under way after this long never will be.
const START: Duration = Duration::from_secs(30);

/// What a job is to run, and how.
#[derive(Clone, Debug, Default)]
pub(super) struct Order {
    pub(super) name: Option<String>,
    /// Where, rather than in the home directory.
    pub(super) directory: Option<PathBuf>,
    /// The command itself says when it is under way ([`READY`]). Otherwise it runs in the
    /// environment of a login and is under way once it was found.
    pub(super) says_ready: bool,
    /// The command reads the input of whoever starts it.
    pub(super) takes_input: bool,
    pub(super) command: Vec<OsString>,
}

/// How to run this program again, up to the argument that says what to do.
type Me = [OsString];

/// Start a job. Returns its ID, or how the command ended if it was not under way before.
/// What that has said goes to `errors`.
pub(super) fn start(
    me: &Me,
    order: &Order,
    errors: &mut dyn Write,
) -> Result<std::result::Result<String, i32>> {
    ensure!(!order.command.is_empty(), "there is no command to run");
    if let Some(directory) = &order.directory {
        ensure!(
            directory.is_dir(),
            "{} is no directory",
            directory.display()
        );
    }
    let root = make_root()?;
    forget_old();

    // Others see it once it is locked, so that nobody ever takes it for one that is over.
    let mut made = None;
    for _ in 0..20 {
        let id = new_id()?;
        let hidden = Dir(root.join(format!(".new-{id}")));
        match fs::DirBuilder::new().mode(0o700).create(&hidden.0) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            made => made.with_context(|| format!("create a job in {}", root.display()))?,
        }
        let lock = prepare(&hidden, order)?;
        let dir = Dir(root.join(&id));
        match fs::rename(&hidden.0, &dir.0) {
            Ok(()) => {
                made = Some((id, dir, lock));
                break;
            }
            Err(_) => fs::remove_dir_all(&hidden.0)?,
        }
    }
    let (id, dir, lock) = made.with_context(|| format!("create a job in {}", root.display()))?;

    let mut runner = match spawn_runner(me, order, &dir, &lock) {
        Ok(runner) => runner,
        Err(error) => {
            dir.remove()?;
            return Err(error);
        }
    };
    // The runner and the command hold it now.
    drop(lock);
    let begun = Instant::now();
    loop {
        if dir.file("ready").exists() {
            return Ok(Ok(id));
        }
        let is_over = runner.try_wait()?.is_some();
        let is_late = begun.elapsed() > START;
        if is_over || is_late {
            if is_late && !is_over {
                cancel(&dir)?;
            }
            io::copy(&mut File::open(dir.file("log"))?, errors)?;
            let code = dir.outcome().map_or(1, |outcome| outcome.code);
            dir.remove()?;
            ensure!(
                is_over,
                "the command was not under way after {} seconds",
                START.as_secs()
            );
            return Ok(Err(code));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Few letters, and none that look like others.
fn new_id() -> Result<String> {
    let letters = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut bytes = [0u8; 5];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("{error}"))?;
    let letter = |byte: &u8| letters[usize::from(*byte) % letters.len()] as char;
    Ok(bytes.iter().map(letter).collect())
}

/// Everything but the runner. Returns the lock, which is taken.
fn prepare(dir: &Dir, order: &Order) -> Result<File> {
    let create = |name: &str| {
        let mut options = OpenOptions::new();
        let options = options.create_new(true).append(true).mode(0o600);
        options.open(dir.file(name))
    };
    let lock = create("lock")?;
    // SAFETY: the descriptor is open.
    let taken = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if taken != 0 {
        return Err(io::Error::last_os_error()).context("lock the job");
    }
    create("log")?;
    let control = CString::new(dir.file("control").as_os_str().as_bytes())?;
    // SAFETY: the path is terminated.
    if unsafe { libc::mkfifo(control.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error()).context("create the pipe that stops the job");
    }
    let words = order.command.iter().map(|word| word.to_string_lossy());
    let name = (order.name.clone()).unwrap_or_else(|| words.collect::<Vec<_>>().join(" "));
    let job = Job {
        format: FORMAT,
        name,
        machine: machine(),
        host: host(),
        began: now(),
    };
    replace(&dir.file("job.json"), &job)?;
    Ok(lock)
}

fn spawn_runner(me: &Me, order: &Order, dir: &Dir, lock: &File) -> Result<Child> {
    let mut runner = Command::new(&me[0]);
    runner.args(&me[1..]).arg("runner").arg(&dir.0);
    runner.arg(if order.says_ready { "" } else { "login" });
    runner.args(&order.command);
    runner.current_dir(match &order.directory {
        Some(directory) => directory.clone(),
        None => home()?,
    });
    let log = OpenOptions::new().append(true).open(dir.file("log"))?;
    runner.stdout(log.try_clone()?).stderr(log);
    runner.stdin(if order.takes_input {
        Stdio::inherit()
    } else {
        Stdio::null()
    });
    let lock = lock.as_raw_fd();
    // SAFETY: these functions may be called between `fork` and `exec`.
    unsafe {
        runner.pre_exec(move || {
            // The end of this login is none of its business.
            libc::setsid();
            // It keeps the lock, and so does what it starts.
            match libc::fcntl(lock, libc::F_SETFD, 0) {
                -1 => Err(io::Error::last_os_error()),
                _ => Ok(()),
            }
        })
    };
    runner.spawn().context("start the job")
}

/// The pipe on which this runner hears that it is to stop.
static CONTROL: AtomicI32 = AtomicI32::new(-1);
/// What it hears if its system ends it, which nobody has cancelled.
static ENDED: u8 = b'e';
const CANCELLED: u8 = b'c';

extern "C" fn on_signal(_: libc::c_int) {
    // SAFETY: `write` may be called here, and the byte outlives the call.
    unsafe {
        libc::write(
            CONTROL.load(Ordering::Relaxed),
            (&raw const ENDED).cast(),
            1,
        )
    };
}

/// The process group of the command.
#[derive(Default)]
struct Group {
    /// Until the command was waited for, its number cannot be anybody else's.
    is_waited_for: Mutex<bool>,
    ended: Condvar,
    was_cancelled: Mutex<bool>,
}

/// What the job's own process does, in the directory that the command is to run in.
pub(super) fn runner(me: &Me, dir: &Path, with_login: bool, command: &[OsString]) -> Result<()> {
    let dir = Dir(dir.to_owned());
    let mut control = OpenOptions::new();
    // As it could write, too, it never sees an end.
    let mut control = control.read(true).write(true).open(dir.file("control"))?;
    CONTROL.store(control.as_raw_fd(), Ordering::Relaxed);
    // SAFETY: the handler only writes to a pipe.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }
    let shell = std::env::var_os("SHELL").filter(|shell| Path::new(shell).is_absolute());
    let shell = shell.unwrap_or_else(|| "/bin/sh".into());
    let mut child = if with_login {
        // Most people expect to find there what they find when they log in.
        let words = me.iter().map(OsString::as_os_str);
        let words = words.chain([OsStr::new("exec")]);
        let words = words.chain(command.iter().map(OsString::as_os_str));
        let words: Vec<_> = words.map(quoted).collect();
        let mut line = OsString::from("exec ");
        line.push(words.join(OsStr::new(" ")));
        // All shells take this for a login. Not all allow `-l` beside `-c`.
        let mut name = OsString::from("-");
        name.push(Path::new(&shell).file_name().unwrap_or(&shell));
        let mut child = Command::new(&shell);
        child.arg0(name).arg("-c").arg(line);
        child
    } else {
        let mut child = Command::new(&command[0]);
        child.args(&command[1..]);
        child
    };
    child.env(STATUS, dir.file("status.json"));
    child.env(READY, dir.file("ready"));
    let mut child = child
        .process_group(0)
        .spawn()
        .context("start the command")?;
    let id = child.id() as libc::pid_t;
    // Only `cancel_without_runner` misses it.
    let _ = replace(&dir.file("group.json"), &(id, started(id)));

    let group = Arc::new(Group::default());
    let hears = group.clone();
    std::thread::spawn(move || {
        let mut said = [0];
        while control.read_exact(&mut said).is_ok() {
            *hears.was_cancelled.lock().unwrap() |= said == [CANCELLED];
            hears.stop(id);
        }
    });
    wait_for(id)?;
    let mut is_waited_for = group.is_waited_for.lock().unwrap();
    let status = child.wait()?;
    *is_waited_for = true;
    drop(is_waited_for);
    group.ended.notify_all();
    let was_cancelled = *group.was_cancelled.lock().unwrap();
    if was_cancelled {
        end_group(id, PATIENCE, || false);
    }
    let code = status.code();
    let outcome = Outcome {
        code: code.unwrap_or_else(|| 128 + status.signal().unwrap_or_default()),
        cancelled: was_cancelled,
        ended: now(),
    };
    replace(&dir.file("result.json"), &outcome)
}

impl Group {
    /// Returns once the command has ended, or was killed.
    fn stop(&self, id: libc::pid_t) {
        let is_waited_for = self.is_waited_for.lock().unwrap();
        if *is_waited_for {
            return;
        }
        // SAFETY: `kill` takes any number, and this one is still the command's.
        unsafe { libc::kill(-id, libc::SIGTERM) };
        let wait = self
            .ended
            .wait_timeout_while(is_waited_for, PATIENCE, |over| !*over);
        if !*wait.unwrap().0 {
            // SAFETY: as above.
            unsafe { libc::kill(-id, libc::SIGKILL) };
        }
    }
}

/// Wait until this child ends, and leave it to be waited for, so that its number stays its
/// own.
fn wait_for(id: libc::pid_t) -> Result<()> {
    loop {
        // SAFETY: this is plain data that the call fills in.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let how = libc::WEXITED | libc::WNOWAIT;
        // SAFETY: `info` lives throughout the call.
        if unsafe { libc::waitid(libc::P_PID, id as libc::id_t, &mut info, how) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error).context("wait for the command");
        }
    }
}

/// Wait for what is left of a process group that was told to end, or until this `is_over`,
/// and kill it after so `long`. While anything of it is left, its number cannot be anybody
/// else's.
fn end_group(id: libc::pid_t, long: Duration, is_over: impl Fn() -> bool) {
    let since = Instant::now();
    // SAFETY: `kill` takes any number.
    while unsafe { libc::kill(-id, 0) } == 0 && !is_over() {
        if since.elapsed() > long {
            // SAFETY: as above.
            unsafe { libc::kill(-id, libc::SIGKILL) };
        }
        if since.elapsed() > long + Duration::from_secs(1) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// When this process began, if there is one and the system tells. It tells apart two that
/// had the same number.
fn started(id: libc::pid_t) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{id}/stat")).ok()?;
        // The name before that can hold anything.
        let (_, rest) = stat.rsplit_once(')')?;
        rest.split_whitespace().nth(19).map(str::to_owned)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut ps = Command::new("/bin/ps");
        ps.args(["-o", "lstart=", "-p", &id.to_string()]);
        let output = ps.env("LC_ALL", "C").env("TZ", "UTC").output().ok()?;
        let when = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        (!when.is_empty()).then_some(when)
    }
}

/// Returns once the job has ended. False if it had before.
pub(super) fn cancel(dir: &Dir) -> Result<bool> {
    if dir.outcome().is_some() {
        return Ok(false);
    }
    let since = Instant::now();
    loop {
        let mut control = OpenOptions::new();
        let control = control.write(true).custom_flags(libc::O_NONBLOCK);
        match control.open(dir.file("control")) {
            Ok(mut control) => control.write_all(&[CANCELLED])?,
            // Nobody listens.
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                // The runner says how the job ended before it goes.
                if dir.outcome().is_some() || !dir.is_held() {
                    return Ok(false);
                }
                let has_begun = dir.file("group.json").exists();
                if !has_begun && since.elapsed() < Duration::from_secs(2) {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                cancel_without_runner(dir)?;
            }
            Err(error) => return Err(error).context("reach the job"),
        }
        break;
    }
    let since = Instant::now();
    while dir.is_running() {
        ensure!(since.elapsed() < 3 * PATIENCE, "the job does not stop");
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(true)
}

/// The runner was killed, but something that it has started holds the lock.
fn cancel_without_runner(dir: &Dir) -> Result<()> {
    let group: Option<(libc::pid_t, Option<String>)> = read(&dir.file("group.json"));
    let (id, when) = group.context("the job's own process was killed as it began")?;
    // If the command itself has ended, others of its group can still be there. But if
    // there is another process with its number, its group had ended before.
    let now_there = started(id);
    if now_there.is_some() && now_there != when {
        bail!("the job's own process was killed, and what it has started has another one's number by now, so nothing was stopped");
    }
    // SAFETY: `kill` takes any number.
    unsafe { libc::kill(-id, libc::SIGTERM) };
    end_group(id, PATIENCE, || !dir.is_held());
    ensure!(
        !dir.is_held(),
        "something that the job has started does not stop"
    );
    let outcome = Outcome {
        code: 128 + libc::SIGTERM,
        cancelled: true,
        ended: now(),
    };
    replace(&dir.file("result.json"), &outcome)
}

/// Become `command`, in the environment of a login. It is under way if it is there.
pub(super) fn exec(command: &[OsString]) -> Result<std::convert::Infallible> {
    let is_program = |path: &Path| {
        let Ok(name) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: the path is terminated.
        path.is_file() && unsafe { libc::access(name.as_ptr(), libc::X_OK) } == 0
    };
    let name = command.first().context("there is no command to run")?;
    let is_there = if name.as_bytes().contains(&b'/') {
        is_program(Path::new(name))
    } else {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let found = std::env::split_paths(&path).any(|dir| is_program(&dir.join(name)));
        found
    };
    ensure!(is_there, "{}: command not found", name.to_string_lossy());
    if let Some(ready) = std::env::var_os(READY) {
        File::create(ready)?;
    }
    let error = Command::new(name)
        .args(&command[1..])
        .env_remove(READY)
        .exec();
    Err(error).with_context(|| format!("run {}", name.to_string_lossy()))
}

/// For any shell that people log in with.
pub(crate) fn quoted(word: &OsStr) -> OsString {
    let mut quoted = vec![b'\''];
    for byte in word.as_bytes() {
        match byte {
            // Some take a backslash between quotes for itself, and others do not.
            b'\'' | b'\\' => quoted.extend([b'\'', b'\\', *byte, b'\'']),
            byte => quoted.push(*byte),
        }
    }
    quoted.push(b'\'');
    std::os::unix::ffi::OsStringExt::from_vec(quoted)
}
