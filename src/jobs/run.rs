//! Starts jobs, and stops them.

use super::processes::{boot, is_in_session, Family};
use super::*;
use anyhow::bail;
use std::ffi::{CString, OsStr, OsString};
use std::io::Read;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

/// If a login takes longer than this, it hangs.
const LOGIN: Duration = Duration::from_secs(30);
/// What tells the runner its command. Arguments could be read by everybody on the machine
/// for as long as the job runs.
const COMMAND: &str = "JOB_COMMAND";
/// How a command ends that was told to.
const TOLD_TO_END: i32 = 128 + libc::SIGTERM;

/// What a job is to run, and how.
#[derive(Clone, Debug, Default)]
pub(super) struct Order {
    pub(super) name: Option<String>,
    /// Where, rather than in the home directory.
    pub(super) directory: Option<PathBuf>,
    /// The command itself says when it is under way ([`READY`]), and does so within this
    /// time or never. Otherwise it runs in the environment of a login, and is under way once
    /// it runs at all.
    pub(super) says_ready: Option<Duration>,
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
    errors: &mut dyn io::Write,
) -> Result<std::result::Result<String, i32>> {
    ensure!(!order.command.is_empty(), "there is no command to run");
    if let Some(directory) = &order.directory {
        let shown = directory.display();
        ensure!(directory.is_dir(), "{shown} is no directory");
    }
    let root = make_root()?;
    forget_old();
    let (id, dir, lock) = make(&root, order)?;
    let mut runner = match spawn_runner(me, order, &dir, &lock) {
        Ok(runner) => runner,
        Err(error) => {
            dir.remove()?;
            return Err(error);
        }
    };
    // The runner and the command hold it now.
    drop(lock);
    let (since, limit) = (Instant::now(), order.says_ready.unwrap_or(LOGIN));
    loop {
        // In this order: one that has ended by now can have been under way before.
        let is_over = runner.try_wait()?.is_some();
        if is_under_way(&dir) {
            return Ok(Ok(id));
        }
        let is_late = !is_over && since.elapsed() > limit;
        if is_over || is_late {
            if is_late {
                cancel(&dir)?;
            }
            io::copy(&mut File::open(dir.file("log"))?, errors)?;
            let code = dir.outcome().map_or(1, |outcome| outcome.code);
            dir.remove()?;
            let limit = limit.as_secs();
            ensure!(
                !is_late,
                "the command was not under way after {limit} seconds"
            );
            return Ok(Err(code));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Make everything but the runner. Returns the lock, which is taken. Others only see the job
/// then, so that nobody ever takes it for one that is over.
fn make(root: &Path, order: &Order) -> Result<(String, Dir, File)> {
    for _ in 0..20 {
        let id = new_id()?;
        let hidden = Dir(root.join(format!(".new-{id}")));
        match fs::DirBuilder::new().mode(0o700).create(&hidden.0) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            made => made.with_context(|| format!("create a job in {}", root.display()))?,
        }
        let dir = Dir(root.join(&id));
        let made = fill(&hidden, order).map(|lock| {
            let named = fs::rename(&hidden.0, &dir.0);
            named.map(|()| lock)
        });
        if let Ok(Ok(lock)) = made {
            return Ok((id, dir, lock));
        }
        let _ = fs::remove_dir_all(&hidden.0);
        match made.with_context(|| format!("create a job in {}", root.display()))? {
            // There is one with that ID.
            Err(_) if dir.0.exists() => {}
            named => drop(named.with_context(|| format!("create {}", dir.0.display()))?),
        }
    }
    bail!("could not find a name for a job in {}", root.display())
}

/// Few letters, and none that look like others.
fn new_id() -> Result<String> {
    let letters = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut bytes = [0u8; 5];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("{error}"))?;
    let letter = |byte: &u8| letters[usize::from(*byte) % letters.len()] as char;
    Ok(bytes.iter().map(letter).collect())
}

fn fill(dir: &Dir, order: &Order) -> Result<File> {
    let create = |name: &str| {
        let mut options = OpenOptions::new();
        let options = options.create_new(true).append(true).mode(0o600);
        options.open(dir.file(name))
    };
    let lock = create("lock")?;
    // SAFETY: the descriptor is open.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error()).context("lock the job");
    }
    create("log")?;
    // Room to say how it ended, even if the job itself fills the disk.
    create("result.new")?.write_all(&[b' '; 256])?;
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
        machine: machine().to_owned(),
        host: host(),
        began: now(),
    };
    replace_with(&dir.file("job.json"), &serde_json::to_vec(&job)?, true)?;
    Ok(lock)
}

fn spawn_runner(me: &Me, order: &Order, dir: &Dir, lock: &File) -> Result<Child> {
    let mut runner = Command::new(&me[0]);
    runner.args(&me[1..]).arg("runner").arg(&dir.0);
    runner.env(COMMAND, encoded(&order.command));
    if order.says_ready.is_none() {
        runner.arg("login");
    }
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
/// What it hears if it is ended by somebody else, as when the machine shuts down.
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

/// What the runner has heard, and whether there is nothing left to stop.
#[derive(Default)]
struct Course {
    was_told: bool,
    was_cancelled: bool,
    is_over: bool,
}

/// What the job's own process does, in the directory that the command is to run in.
pub(super) fn runner(me: &Me, dir: &Path, with_login: bool) -> Result<()> {
    let dir = Dir(dir.to_owned());
    let command = std::env::var_os(COMMAND).context("there is no command")?;
    let command = decoded(command.as_bytes())?;
    let mut control = OpenOptions::new();
    // As it could write, too, it never sees an end.
    let mut control = control.read(true).write(true).open(dir.file("control"))?;
    CONTROL.store(control.as_raw_fd(), Ordering::Relaxed);
    // SAFETY: the handler only writes to a pipe.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }
    let mut child = if with_login {
        in_login(me, &command)
    } else {
        let mut child = Command::new(&command[0]);
        child.args(&command[1..]);
        child
    };
    child.env_remove(COMMAND);
    child.env(STATUS, dir.file("status.json"));
    child.env(READY, dir.file("ready"));
    // SAFETY: `signal` may be called between `fork` and `exec`.
    unsafe {
        child.pre_exec(|| {
            // Only this process has nothing to do with that.
            libc::signal(libc::SIGHUP, libc::SIG_DFL);
            Ok(())
        })
    };
    let mut child = child.spawn().context("start the command")?;
    // SAFETY: this has no conditions.
    let session = unsafe { libc::getpid() };
    if let Some(command) = Process::of(child.id() as libc::pid_t) {
        let boot = boot();
        // Only `cancel_without_runner` misses it.
        let _ = replace(
            &dir.file("processes.json"),
            &Processes {
                boot,
                session,
                command,
            },
        );
    }

    let shared = Arc::new((Mutex::new(Course::default()), Condvar::new()));
    let hears = shared.clone();
    std::thread::spawn(move || {
        let mut said = [0];
        while control.read_exact(&mut said).is_ok() {
            stop(&hears, session, said == [CANCELLED]);
        }
    });
    let status = child.wait()?;
    let (course, changed) = &*shared;
    let mut pause = Duration::from_millis(100);
    let mut course = course.lock().unwrap();
    while !course.was_told && is_in_session(session) {
        course = changed.wait_timeout(course, pause).unwrap().0;
        pause = (pause * 2).min(Duration::from_secs(2));
    }
    // `stop` says so once it has stopped everything.
    let mut course =
        (changed.wait_while(course, |course| course.was_told && !course.is_over)).unwrap();
    course.is_over = true;
    if course.was_told && !course.was_cancelled {
        // Whoever looks for it finds that it was lost, as if nothing had been written down
        // in time.
        return Ok(());
    }
    let code = status.code();
    let code = code.unwrap_or_else(|| 128 + status.signal().unwrap_or_default());
    let outcome = Outcome {
        code: match code {
            0 if course.was_cancelled => TOLD_TO_END,
            code => code,
        },
        cancelled: course.was_cancelled,
        ended: now(),
    };
    replace_with(
        &dir.file("result.json"),
        &serde_json::to_vec(&outcome)?,
        true,
    )
}

/// The command as it runs in the environment that people find when they log in.
fn in_login(me: &Me, command: &[OsString]) -> Command {
    let shell = std::env::var_os("SHELL").filter(|shell| Path::new(shell).is_absolute());
    let shell = shell.unwrap_or_else(|| "/bin/sh".into());
    let mut line = OsString::from("exec");
    for word in me {
        line.push(" ");
        line.push(quoted(word));
    }
    // Every shell has other ideas of what is special in the words of a command.
    line.push(" exec ");
    line.push(encoded(command));
    // All shells take this for a login. Not all allow `-l` beside `-c`.
    let mut name = OsString::from("-");
    name.push(Path::new(&shell).file_name().unwrap_or(&shell));
    let mut child = Command::new(&shell);
    child.arg0(name).arg("-c").arg(line);
    child
}

/// Stop the command and what it has started. Returns once nothing is left of that.
fn stop((course, changed): &(Mutex<Course>, Condvar), session: libc::pid_t, is_cancelled: bool) {
    {
        let mut course = course.lock().unwrap();
        if course.is_over {
            return;
        }
        course.was_told = true;
        course.was_cancelled |= is_cancelled;
    }
    end(&mut Family::of(session), None);
    course.lock().unwrap().is_over = true;
    changed.notify_all();
}

/// Tell all of them to end, and kill those that do not. Nothing ends one that waits for a
/// disk that does not answer, so this can take longer than the `limit`, and returns false.
fn end(family: &mut Family, limit: Option<Duration>) -> bool {
    let since = Instant::now();
    family.signal(libc::SIGTERM);
    while family.is_there() {
        if since.elapsed() > PATIENCE {
            family.signal(libc::SIGKILL);
        }
        if limit.is_some_and(|limit| since.elapsed() > limit) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

/// Returns once the job has ended. False if it had before.
pub(super) fn cancel(dir: &Dir) -> Result<bool> {
    dir.is_ours()?;
    if !dir.is_running() {
        return Ok(false);
    }
    let since = Instant::now();
    let mut was_told = false;
    while dir.is_running() {
        ensure!(since.elapsed() < 3 * PATIENCE, "the job does not stop");
        let mut control = OpenOptions::new();
        let control = control.write(true).custom_flags(libc::O_NONBLOCK);
        match control.open(dir.file("control")) {
            Ok(_) if was_told => {}
            Ok(mut control) => {
                control.write_all(&[CANCELLED])?;
                was_told = true;
            }
            // Nobody listens. That is so for a moment at the beginning and at the end, too.
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                if since.elapsed() > Duration::from_secs(1) || dir.processes().is_some() {
                    cancel_without_runner(dir)?;
                }
            }
            Err(error) => return Err(error).context("reach the job"),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(true)
}

/// The runner was killed, but something that it has started still runs.
fn cancel_without_runner(dir: &Dir) -> Result<()> {
    let Some(processes) = dir.processes() else {
        bail!("the job's own process was killed, and its command is gone as well. Something that this has started still runs, but nothing tells what");
    };
    let is_over = end(&mut Family::of(processes.session), Some(2 * PATIENCE));
    ensure!(is_over, "the job does not stop");
    let outcome = Outcome {
        code: TOLD_TO_END,
        cancelled: true,
        ended: now(),
    };
    replace_with(
        &dir.file("result.json"),
        &serde_json::to_vec(&outcome)?,
        true,
    )
}

/// Become `command`, in the environment of a login. [`start`] waits until this does run.
pub(super) fn exec(command: &[OsString]) -> Result<std::convert::Infallible> {
    let name = command.first().context("there is no command to run")?;
    let ready = std::env::var_os(READY).map(PathBuf::from);
    let mut ready = ready.context("this was not started as a job")?;
    // Once this process runs the command, this descriptor is closed, and the lock is free.
    let new = File::create(ready.with_extension("new"))?;
    // SAFETY: the descriptor is open.
    unsafe { libc::flock(new.as_raw_fd(), libc::LOCK_EX) };
    fs::rename(ready.with_extension("new"), &ready)?;
    let error = Command::new(name)
        .args(&command[1..])
        .env_remove(READY)
        .exec();
    ready.set_extension("not");
    File::create(ready)?;
    let name = name.to_string_lossy();
    match error.kind() {
        io::ErrorKind::NotFound if !name.contains('/') => bail!("{name}: command not found"),
        _ => Err(error).with_context(|| format!("run {name}")),
    }
}

fn is_under_way(dir: &Dir) -> bool {
    let Ok(ready) = File::open(dir.file("ready")) else {
        return false;
    };
    // `exec` holds it until the command runs, or cannot.
    // SAFETY: the descriptor is open.
    unsafe { libc::flock(ready.as_raw_fd(), libc::LOCK_SH) };
    !dir.file("ready.not").exists()
}

/// Letters and digits that stand for `words`, and mean nothing special to anybody.
pub(crate) fn encoded(words: &[OsString]) -> String {
    let digits = |byte: &u8| format!("{byte:02x}");
    let words = words.iter();
    let words = words.map(|word| word.as_bytes().iter().map(digits).collect::<String>() + "x");
    words.collect()
}

pub(crate) fn decoded(text: &[u8]) -> Result<Vec<OsString>> {
    let text = std::str::from_utf8(text)?;
    let text = text.strip_suffix('x').context("nothing to run")?;
    let word = |word: &str| {
        let byte = |at| u8::from_str_radix(word.get(at..at + 2).unwrap_or("?"), 16);
        let bytes = (0..word.len()).step_by(2).map(byte);
        Ok(OsString::from_vec(bytes.collect::<Result<_, _>>()?))
    };
    text.split('x').map(word).collect()
}

/// For any shell that people log in with, if there is no `!` and no line break in it.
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
    OsString::from_vec(quoted)
}
