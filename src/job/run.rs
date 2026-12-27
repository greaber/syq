//! Starts jobs, and stops them.

use super::processes;
use super::terminal::{self, Terminal};
use super::*;
use anyhow::bail;
use std::ffi::{CString, OsStr, OsString};
use std::io::{Read, Seek};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

/// If a login takes longer than this, it hangs.
const LOGIN: Duration = Duration::from_secs(30);
/// How a command ends that was told to.
const TOLD_TO_END: i32 = 128 + libc::SIGTERM;

/// Letters, and digits, but none that look like others.
const LETTERS: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
/// Of what a command said that ended before it was under way, this much is kept and shown.
const SAID: u64 = 1 << 16;

/// What a job is to run, and how.
#[derive(Clone, Debug, Default)]
pub(super) struct Order {
    pub(super) name: Option<String>,
    /// Where, rather than in the usual place.
    pub(super) directory: Option<PathBuf>,
    /// The command itself says when it is under way ([`READY`]), and does so within this
    /// time or never. It runs where it was started, with that environment. Otherwise it runs
    /// in the home directory, in the environment of a login, and is under way once it runs
    /// at all.
    pub(super) says_ready: Option<Duration>,
    /// The command reads the input of whoever starts it.
    pub(super) takes_input: bool,
    /// The command has a terminal for its output.
    pub(super) terminal: bool,
    /// So that somebody can ask what became of this start ([`begun`]).
    pub(super) start: Option<String>,
    pub(super) command: Vec<OsString>,
}

/// How to run this program again, up to the argument that says what to do.
type Me = [OsString];

/// What became of a start, for [`begun`]. This stays after its job.
#[derive(Serialize, Deserialize)]
struct Start {
    id: String,
    /// None as long as nobody knows. A job that ended before it was under way has its exit
    /// status here, and what it said last.
    came: Option<std::result::Result<(), (i32, String)>>,
}

/// Start a job. Returns its ID, or the exit status if the command ended before it was under
/// way. What that has said last goes to `errors`.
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
    // That this fails is no reason not to start another one.
    let _ = forget_old();
    let known = order.start.as_ref().map(|start| start_file(&root, start));
    let note = |id: String, came| match &known {
        Some(known) => replace(known, &Start { id, came }),
        None => Ok(()),
    };
    if let Some(starts) = known.as_ref().and_then(|known| known.parent()) {
        let made = (fs::DirBuilder::new().recursive(true).mode(0o700)).create(starts);
        made.with_context(|| format!("create {}", starts.display()))?;
    }
    let (dir, lock) = make(&root, order)?;
    let fail = |code, said| {
        // Without that, nobody can tell. This is no reason to keep the job.
        let _ = note(dir.id(), Some(Err((code, said))));
        dir.remove()
    };
    if let Err(error) = note(dir.id(), None) {
        dir.remove()?;
        return Err(error);
    }
    let mut runner = match spawn_runner(me, order, &dir, &lock) {
        Ok(runner) => runner,
        Err(error) => {
            fail(1, format!("{error:#}\n"))?;
            return Err(error);
        }
    };
    // Only the runner holds it now.
    drop(lock);
    let (since, limit) = (Instant::now(), order.says_ready.unwrap_or(LOGIN));
    loop {
        // In this order: one that has ended by now can have been under way before.
        let is_over = runner.try_wait()?.is_some();
        if is_under_way(&dir) {
            // The job itself tells as well, as long as it is there.
            let _ = note(dir.id(), Some(Ok(())));
            return Ok(Ok(dir.id()));
        }
        let is_late = !is_over && since.elapsed() > limit;
        if is_over || is_late {
            if is_late {
                cancel(&dir)?;
                runner.wait()?;
            }
            let mut log = File::open(dir.file("log"))?;
            let long = log.metadata()?.len();
            log.seek(io::SeekFrom::Start(long.saturating_sub(SAID)))?;
            let mut said = Vec::new();
            log.take(2 * SAID).read_to_end(&mut said)?;
            let code = dir.outcome()?.map_or(1, |outcome| outcome.code);
            // The others mean something else to whoever has started this.
            let is_plain = !is_late && order.says_ready.is_some() && (1..=123).contains(&code);
            let code = if is_plain { code } else { 1 };
            if is_late {
                let limit = limit.as_secs();
                writeln!(said, "the command was not under way after {limit} s")?;
            }
            // Whoever has started this may be gone, and somebody else asks.
            fail(code, String::from_utf8_lossy(&said).into_owned())?;
            errors.write_all(&said)?;
            return Ok(Err(code));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn start_file(root: &Path, start: &str) -> PathBuf {
    root.join(STARTS).join(start)
}

/// What [`start`] has returned, or will, for whoever did not get that. This changes nothing.
/// None if nobody can tell now. That start may not have come that far, or it was on another
/// machine with the same name.
pub(super) fn begun(
    start: &str,
    errors: &mut dyn io::Write,
) -> Result<Option<std::result::Result<String, i32>>> {
    let root = root()?;
    let known = start_file(&root, start);
    let (since, mut has_begun) = (Instant::now(), false);
    while since.elapsed() < LOGIN {
        let Some(Start { id, came }) = read(&known)? else {
            break;
        };
        match came {
            Some(Ok(())) => return Ok(Some(Ok(id))),
            Some(Err((code, said))) => {
                errors.write_all(said.as_bytes())?;
                return Ok(Some(Err(code)));
            }
            None if has_begun => return Ok(Some(Ok(id))),
            None => {
                // Whoever started it may be gone by now, so the job tells. If it was just
                // removed because it has failed, that is written down already.
                has_begun = is_under_way(&Dir(root.join(&id)));
                if !has_begun {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
    Ok(None)
}

/// Make everything but the runner. Returns the lock, which is taken. Others only see the job
/// then, so that nobody ever takes it for one that is over.
fn make(root: &Path, order: &Order) -> Result<(Dir, File)> {
    let there = || format!("create a job in {}", root.display());
    let hidden = Dir(root.join(format!(".new-{}", new_start()?)));
    (fs::DirBuilder::new().mode(0o700).create(&hidden.0)).with_context(there)?;
    let make = || {
        let lock = fill(&hidden, order)?;
        for _ in 0..20 {
            let dir = Dir(root.join(new_id()?));
            match fs::rename(&hidden.0, &dir.0) {
                Ok(()) => return Ok((dir, lock)),
                // There is one with that ID.
                Err(_) if dir.0.exists() => {}
                Err(error) => return Err(error.into()),
            }
        }
        bail!("could not find a name")
    };
    let made = make();
    if made.is_err() {
        let _ = fs::remove_dir_all(&hidden.0);
    }
    made.with_context(there)
}

fn letters(first: &[u8], count: usize) -> Result<String> {
    let mut bytes = vec![0u8; count];
    getrandom::fill(&mut bytes).map_err(|error| anyhow::anyhow!("{error}"))?;
    let letter = |(at, byte): (usize, &u8)| {
        let among = if at == 0 { first } else { LETTERS };
        among[usize::from(*byte) % among.len()] as char
    };
    Ok(bytes.iter().enumerate().map(letter).collect())
}

/// It begins with a letter, so that no port behind the name of a server looks like it.
fn new_id() -> Result<String> {
    letters(&LETTERS[..23], 5)
}

pub(super) fn is_id(text: &str) -> bool {
    let is_letter = |byte: &u8| LETTERS.contains(byte);
    text.len() == 5
        && !text.starts_with(|ch: char| ch.is_ascii_digit())
        && text.as_bytes().iter().all(is_letter)
}

/// What whoever starts a job calls that, to ask what became of it if the answer got lost.
pub(crate) fn new_start() -> Result<String> {
    letters(LETTERS, 20)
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
    let words = order.command.iter().map(|word| word.as_bytes());
    create("command")?.write_all(&words.collect::<Vec<_>>().join(&0))?;
    // Room to say how it ended, even if the job itself fills the disk.
    create("result.new")?.write_all(&[b' '; 256])?;
    let control = CString::new(dir.file("control").as_os_str().as_bytes())?;
    // SAFETY: the path is terminated.
    if unsafe { libc::mkfifo(control.as_ptr(), 0o600) } != 0 {
        return Err(io::Error::last_os_error()).context("create the pipe that stops the job");
    }
    let words = order
        .command
        .iter()
        .map(|word| word.to_string_lossy().into_owned());
    let name = order.name.clone();
    let name = name.unwrap_or_else(|| words.clone().collect::<Vec<_>>().join(" "));
    let job = Job {
        format: FORMAT,
        name,
        machine: machine().to_owned(),
        host: host(),
        began: now(),
        command: (order.says_ready.is_none()).then(|| words.collect()),
        directory: Some(place(order)?.to_string_lossy().into_owned()),
        terminal: order.terminal,
    };
    replace_with(&dir.file("job.json"), &serde_json::to_vec(&job)?, true)?;
    Ok(lock)
}

/// Where the command runs.
fn place(order: &Order) -> Result<PathBuf> {
    match &order.directory {
        Some(directory) => Ok(directory.clone()),
        None if order.says_ready.is_some() => Ok(std::env::current_dir()?),
        None => home(),
    }
}

fn spawn_runner(me: &Me, order: &Order, dir: &Dir, lock: &File) -> Result<Child> {
    let directory = place(order)?;
    let lock = lock.as_raw_fd();
    let mut runner = Command::new(&me[0]);
    runner.args(&me[1..]).arg("runner").arg(&dir.0);
    runner.arg(lock.to_string()).current_dir(&directory);
    if order.says_ready.is_none() {
        // What people run when they log in can go elsewhere.
        runner.arg(directory);
    }
    let log = OpenOptions::new().append(true).open(dir.file("log"))?;
    runner.stdout(log.try_clone()?).stderr(log);
    runner.stdin(if order.takes_input {
        Stdio::inherit()
    } else {
        Stdio::null()
    });
    // SAFETY: these functions may be called between `fork` and `exec`.
    unsafe {
        runner.pre_exec(move || {
            // The end of this login is none of its business.
            libc::setsid();
            inherit(lock, true)
        })
    };
    runner.spawn().context("start the job")
}

/// Whether what this process becomes, and what it starts, has the descriptor as well.
fn inherit(descriptor: libc::c_int, does: bool) -> io::Result<()> {
    let flags = if does { 0 } else { libc::FD_CLOEXEC };
    // SAFETY: this takes any number.
    match unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags) } {
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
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
    was_killed: bool,
    is_over: bool,
}

/// What the job's own process does, which has inherited the `lock`. With a `directory`, the
/// command runs there, in the environment of a login. Otherwise it runs right here.
pub(super) fn runner(me: &Me, dir: &Path, lock: &str, directory: Option<&OsStr>) -> Result<()> {
    let dir = Dir(dir.to_owned());
    // As long as this process is there, and no longer.
    inherit(lock.parse()?, false).context("keep the lock")?;
    let mut control = OpenOptions::new();
    // As it could write, too, it never sees an end.
    let mut control = control.read(true).write(true).open(dir.file("control"))?;
    CONTROL.store(control.as_raw_fd(), Ordering::Relaxed);
    // SAFETY: the handler only writes to a pipe.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }
    // SAFETY: this has no conditions.
    let session = unsafe { libc::getpid() };
    let boot = processes::boot()?;
    replace(&dir.file("session.json"), &Session { boot, id: session })?;
    // If this does not work here, better no job than one that nobody can stop.
    processes::members(session)?;
    let shared = Arc::new((Mutex::new(Course::default()), Condvar::new()));
    let hears = shared.clone();
    std::thread::spawn(move || {
        let mut said = [0];
        while control.read_exact(&mut said).is_ok() {
            stop(&hears, session, said == [CANCELLED]);
        }
    });
    let job = dir.job()?.context("the job was removed")?;
    scope::enter(&dir.id());
    let log = || OpenOptions::new().append(true).open(dir.file("log"));
    let terminal = match job.terminal {
        true => Some(Terminal::open(log()?)?),
        false => None,
    };
    let mut child = match directory {
        Some(directory) => {
            let terminal = terminal.as_ref().map(Terminal::path).transpose()?;
            in_login(me, &dir, directory, terminal.as_deref())
        }
        None => {
            let command = take_command(&dir.0)?;
            let mut child = Command::new(&command[0]);
            child.args(&command[1..]);
            child
        }
    };
    child.env(STATUS, dir.file("status.json"));
    child.env(READY, dir.file("ready"));
    // A command that signals its own group, as many scripts do at the end, does not mean
    // this process. And one that leads a group cannot leave the session.
    child.process_group(0);
    // SAFETY: `signal` may be called between `fork` and `exec`.
    unsafe {
        child.pre_exec(|| {
            // Only this process has nothing to do with that.
            libc::signal(libc::SIGHUP, libc::SIG_DFL);
            Ok(())
        })
    };
    let (course, changed) = &*shared;
    let child = {
        // It never begins once somebody has stopped it.
        let course = course.lock().unwrap();
        let child = (!course.was_told).then(|| child.spawn());
        child.transpose().context("start the command")?
    };
    let status = child.map(|mut child| child.wait()).transpose()?;
    let mut pause = Duration::from_millis(100);
    let mut course = course.lock().unwrap();
    while !course.was_told && is_there(session) {
        course = changed.wait_timeout(course, pause).unwrap().0;
        pause = (pause * 2).min(Duration::from_secs(2));
    }
    // `stop` says so once it has stopped everything.
    let mut course =
        (changed.wait_while(course, |course| course.was_told && !course.is_over)).unwrap();
    course.is_over = true;
    let cut = terminal.is_some_and(Terminal::close);
    if course.was_told && !course.was_cancelled {
        // Whoever looks for it finds that it was lost, as if nothing had been written down
        // in time. There is nothing to look for in the session.
        return Ok(fs::remove_file(dir.file("session.json"))?);
    }
    let code = status.map_or(TOLD_TO_END, |status| {
        let signal = || 128 + status.signal().unwrap_or_default();
        status.code().unwrap_or_else(signal)
    });
    let outcome = Outcome {
        code: match code {
            0 if course.was_cancelled => TOLD_TO_END,
            code => code,
        },
        cancelled: course.was_cancelled,
        killed: course.was_killed,
        cut,
        ended: now(),
    };
    replace_with(
        &dir.file("result.json"),
        &serde_json::to_vec(&outcome)?,
        true,
    )
}

/// What [`fill`] has written down. Nobody else needs it. As an argument, everybody on the
/// machine could read it, and there is a limit to the length of those.
fn take_command(job: &Path) -> Result<Vec<OsString>> {
    let file = job.join("command");
    let words = fs::read(&file).context("read the command")?;
    fs::remove_file(&file)?;
    let words = words.split(|byte| *byte == 0);
    Ok(words
        .map(|word| OsStr::from_bytes(word).to_owned())
        .collect())
}

/// The command as it runs in the environment that people find when they log in. The shell
/// does not have the `terminal`, as many start another one then.
fn in_login(me: &Me, dir: &Dir, directory: &OsStr, terminal: Option<&OsStr>) -> Command {
    let shell = std::env::var_os("SHELL").filter(|shell| Path::new(shell).is_absolute());
    let shell = shell.unwrap_or_else(|| "/bin/sh".into());
    let mut line = OsString::from("exec");
    for word in me {
        line.push(" ");
        line.push(quoted(word));
    }
    line.push(" exec");
    for word in [dir.0.as_os_str(), directory].into_iter().chain(terminal) {
        line.push(" ");
        line.push(quoted(guarded(word).as_ref()));
    }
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
    let end = end(session, None);
    let mut course = course.lock().unwrap();
    (course.is_over, course.was_killed) = (true, end.was_killed);
    changed.notify_all();
}

/// Whether anything of the job is there but its runner. If that cannot be told now, there may
/// be.
fn is_there(session: libc::pid_t) -> bool {
    processes::members(session).map_or(true, |members| !members.is_empty())
}

struct End {
    is_over: bool,
    was_killed: bool,
}

/// Tell all of them to end, and kill those that do not. Nothing ends one that waits for a
/// disk that does not answer, so this can take longer than the `limit`, and is not over then.
fn end(session: libc::pid_t, limit: Option<Duration>) -> End {
    let since = Instant::now();
    let (mut were_told, mut was_killed) = (false, false);
    while is_there(session) {
        if since.elapsed() > PATIENCE {
            was_killed = true;
            let _ = processes::signal(session, libc::SIGKILL);
        } else if !were_told {
            were_told = processes::signal(session, libc::SIGTERM).is_ok();
        }
        if limit.is_some_and(|limit| since.elapsed() > limit) {
            return End {
                is_over: false,
                was_killed,
            };
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    End {
        is_over: true,
        was_killed,
    }
}

/// Returns once the job has ended. False if it had before.
pub(super) fn cancel(dir: &Dir) -> Result<bool> {
    let since = Instant::now();
    let (mut did_run, mut was_told) = (false, false);
    dir.ours()?;
    while dir.is_running()? {
        did_run = true;
        ensure!(since.elapsed() < 3 * PATIENCE, "the job does not stop");
        if !dir.is_held()? {
            // The runner was killed, but something that it has started still runs.
            if let Some(session) = dir.left()? {
                let end = end(session, Some(2 * PATIENCE));
                ensure!(end.is_over, "the job does not stop");
                let outcome = Outcome {
                    code: TOLD_TO_END,
                    cancelled: true,
                    killed: end.was_killed,
                    cut: false,
                    ended: now(),
                };
                let outcome = serde_json::to_vec(&outcome)?;
                replace_with(&dir.file("result.json"), &outcome, true)?;
            }
            continue;
        }
        let mut control = OpenOptions::new();
        let control = control.write(true).custom_flags(libc::O_NONBLOCK);
        match control.open(dir.file("control")) {
            Ok(_) if was_told => {}
            Ok(mut control) => {
                control.write_all(&[CANCELLED])?;
                was_told = true;
            }
            // It has just begun, or is about to end. Nobody listens then.
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {}
            Err(error) => return Err(error).context("reach the job"),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(did_run)
}

/// Become the command of the `job`, in this directory, with this terminal for its output.
/// This is in the environment of a login. [`start`] waits until the command runs.
pub(super) fn exec(
    job: &Path,
    directory: &OsStr,
    terminal: Option<&OsStr>,
) -> Result<std::convert::Infallible> {
    let command = take_command(job)?;
    let name = command.first().context("there is no command to run")?;
    let ready = std::env::var_os(READY).map(PathBuf::from);
    let mut ready = ready.context("this was not started as a job")?;
    // Once this process runs the command, this descriptor is closed, and the lock is free.
    let new = File::create(ready.with_extension("new"))?;
    // SAFETY: the descriptor is open.
    unsafe { libc::flock(new.as_raw_fd(), libc::LOCK_EX) };
    fs::rename(ready.with_extension("new"), &ready)?;
    let mut there = std::env::set_current_dir(directory);
    let mut run = Command::new(name);
    run.args(&command[1..]).env("PWD", directory);
    run.env_remove(READY);
    if let Some(terminal) = terminal {
        there = there.and_then(|()| terminal::write_to(terminal, &mut run));
        // Nobody can turn a page there, and a log needs no colours.
        run.envs([("PAGER", "cat"), ("GIT_PAGER", "cat"), ("TERM", "dumb")]);
    }
    let error = match there {
        Err(error) => error,
        Ok(()) => run.exec(),
    };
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
    // In this order: the job can be removed at any time.
    !dir.file("ready.not").exists() && dir.file("ready").exists()
}

/// The word without anything that some login shells change even between quotes. Those of the
/// server's side come like that ([`unguarded`]).
pub(super) fn guarded(word: &OsStr) -> String {
    use std::fmt::Write as _;
    let mut guarded = String::new();
    for part in word.as_bytes().utf8_chunks() {
        for ch in part.valid().chars() {
            match ch {
                '%' | '\'' | '\\' | '!' | '\0'..='\x1f' => {
                    let _ = write!(guarded, "%{:02x}", u32::from(ch));
                }
                ch => guarded.push(ch),
            }
        }
        for byte in part.invalid() {
            let _ = write!(guarded, "%{byte:02x}");
        }
    }
    guarded
}

pub(super) fn unguarded(word: &OsStr) -> Result<OsString> {
    let mut parts = word.as_bytes().split(|byte| *byte == b'%');
    let mut bytes = parts.next().unwrap_or_default().to_vec();
    for part in parts {
        let digits = part
            .get(..2)
            .and_then(|digits| std::str::from_utf8(digits).ok());
        let byte = digits.and_then(|digits| u8::from_str_radix(digits, 16).ok());
        bytes.push(byte.context("a word came in a way that this version does not know")?);
        bytes.extend(&part[2..]);
    }
    Ok(OsString::from_vec(bytes))
}

/// For any shell that people log in with, if there is no `!` and no line break in it.
fn quoted(word: &OsStr) -> OsString {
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
