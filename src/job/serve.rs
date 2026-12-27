//! What is asked for on the machine that has the jobs. The other side of [`front`].

use super::run::{self, Order};
use super::servers::NO_CONNECTION;
use super::*;
use anyhow::bail;
use std::ffi::OsString;
use std::io::{Read, Seek, Write};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Command, Stdio};

/// The line that every answer begins with. Login shells can say something before that.
pub(super) const HERE: &str = "job-answers-here";
/// What it says instead of an ID if a start is known to have failed.
pub(super) const FAILED: &str = "did-not-start";
/// What asks a helper for this side.
const FLAG: &str = "--job";
/// The same with words that no login shell changes ([`run::guarded`]).
pub(super) const GUARDED: &str = "--job-guarded";

/// What `syq --job` does with its arguments, or `syq --job-guarded`. None for others.
pub(crate) fn main(args: &[OsString]) -> Option<Result<i32>> {
    let (flag, args) = args.split_first()?;
    if flag == FLAG {
        return Some(served(args));
    }
    let args = (flag == GUARDED).then(|| args.iter().map(|arg| run::unguarded(arg)))?;
    Some(
        args.collect::<Result<Vec<_>>>()
            .and_then(|args| served(&args)),
    )
}

fn served(args: &[OsString]) -> Result<i32> {
    let mut out = io::stdout().lock();
    let is_asked = args
        .first()
        .is_none_or(|what| what != "runner" && what != "exec");
    let greet = |out: &mut io::StdoutLock| writeln!(out, "{HERE}").and_then(|()| out.flush());
    let answer = match is_asked.then(|| greet(&mut out)) {
        Some(Err(error)) => Err(error.into()),
        _ => answer(args, &mut out, Watcher::far()),
    };
    unless_gone(answer)
}

/// Do what these words ask for on this machine. Returns the exit status.
pub(super) fn answer(args: &[OsString], out: &mut dyn Write, watcher: Watcher) -> Result<i32> {
    let me = std::env::current_exe().context("find this program")?;
    let me = [me.into_os_string(), FLAG.into()];
    let (what, args) = args.split_first().context("nothing to do")?;
    let texts: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
    let texts: Vec<_> = texts.iter().map(|text| &**text).collect();
    match (&*what.to_string_lossy(), &texts[..]) {
        ("run", _) => {
            let order = order(args)?;
            match run::start(&me, &order, &mut io::stderr())? {
                Ok(id) => writeln!(out, "{id}")?,
                Err(code) => return Ok(code),
            }
        }
        ("begun", [start]) => {
            ensure_start(start)?;
            match run::begun(start, &mut io::stderr())? {
                Some(Ok(id)) => writeln!(out, "{id}")?,
                Some(Err(code)) => {
                    writeln!(out, "{FAILED}")?;
                    return Ok(code);
                }
                // As if there was no connection, so that somebody asks again.
                None => return Ok(NO_CONNECTION),
            }
        }
        ("runner", [_, lock, ..]) => {
            run::runner(
                &me,
                Path::new(&args[0]),
                lock,
                args.get(2).map(|arg| &**arg),
            )?;
        }
        ("exec", [_, _, ..]) => {
            let words: Vec<_> = args
                .iter()
                .map(|arg| run::unguarded(arg))
                .collect::<Result<_>>()?;
            let terminal = words.get(2).map(|word| &**word);
            let Err(error) = run::exec(Path::new(&words[0]), &words[1], terminal);
            let _ = writeln!(io::stderr(), "{error:#}");
            return Ok(127);
        }
        ("list", ids) => {
            for entry in forget_old()? {
                if ids.is_empty() || ids.contains(&&*entry.id) {
                    writeln!(out, "{}", serde_json::to_string(&entry)?)?;
                }
            }
        }
        ("log", [id, from]) => {
            let dir = Dir::open(id)?;
            hint(&dir)?;
            log(&dir, from.parse()?, false, out, watcher)?;
            ensure_all(&dir)?;
        }
        ("follow", [id, from]) => {
            let dir = Dir::open(id)?;
            // Elsewhere, nobody can see when it ends.
            dir.ours()?;
            hint(&dir)?;
            log(&dir, from.parse()?, true, out, watcher)?;
            ensure_all(&dir)?;
        }
        ("filter", [id, _, ..]) => return filter(&Dir::open(id)?, &args[1..]),
        ("wait", [id]) => {
            let dir = Dir::open(id)?;
            while dir.is_running()? {
                watcher.pause(Duration::from_millis(300))?;
            }
            let entry = dir.entry().context("the job was removed")?;
            writeln!(out, "{}", serde_json::to_string(&entry)?)?;
        }
        ("cancel", [id]) => {
            let dir = Dir::open(id)?;
            let was_running = run::cancel(&dir)?;
            let was_killed = dir.outcome()?.is_some_and(|outcome| outcome.killed);
            if !was_running {
                let _ = writeln!(io::stderr(), "the job {id} had already ended");
            } else if was_killed {
                let _ = writeln!(io::stderr(), "the job {id} did not end by itself, so it was killed after {} seconds. What it has started elsewhere may still run, such as a container", PATIENCE.as_secs());
            }
        }
        ("remove", [id]) => {
            let dir = Dir::open(id)?;
            dir.ours()?;
            ensure!(
                !dir.is_running()?,
                "the job {id} still runs. Cancel it first"
            );
            dir.remove()?;
        }
        _ => bail!("another version of syq asks for something else"),
    }
    Ok(0)
}

/// It is also the name of a file.
fn ensure_start(start: &str) -> Result<()> {
    let is_plain = !start.is_empty() && start.bytes().all(|byte| byte.is_ascii_alphanumeric());
    ensure!(is_plain, "this is no name for a start");
    Ok(())
}

fn order(args: &[OsString]) -> Result<Order> {
    let mut order = Order::default();
    let mut args = args;
    loop {
        args = match args {
            [flag, rest @ ..] if flag == "--" => {
                order.command = rest.to_vec();
                return Ok(order);
            }
            [flag, value, rest @ ..] if flag == "--start" => {
                let start = value.to_string_lossy().into_owned();
                ensure_start(&start)?;
                order.start = Some(start);
                rest
            }
            [flag, value, rest @ ..] if flag == "--name" => {
                order.name = Some(value.to_string_lossy().into_owned());
                rest
            }
            [flag, value, rest @ ..] if flag == "--directory" => {
                // From the home directory, like the command itself without this.
                order.directory = Some(home()?.join(value));
                rest
            }
            [flag, seconds, rest @ ..] if flag == "--ready" => {
                let seconds = seconds.to_string_lossy().parse()?;
                order.says_ready = Some(Duration::from_secs(seconds));
                rest
            }
            [flag, rest @ ..] if flag == "--input" => {
                order.takes_input = true;
                rest
            }
            [flag, rest @ ..] if flag == "--terminal" => {
                order.terminal = true;
                rest
            }
            _ => bail!("another version of syq asks for something else"),
        }
    }
}

/// Whoever wants an answer that takes long. Once that is gone, so should this process be.
#[derive(Clone, Copy)]
pub(super) struct Watcher {
    parent: Option<libc::pid_t>,
    /// Whether anybody has to read what this process prints.
    reads: bool,
}

impl Watcher {
    fn far() -> Self {
        // SAFETY: this has no conditions.
        let parent = Some(unsafe { libc::getppid() });
        let reads = true;
        Self { parent, reads }
    }

    /// The user, at this machine.
    pub(super) fn near(reads: bool) -> Self {
        let parent = None;
        Self { parent, reads }
    }

    fn pause(&self, long: Duration) -> io::Result<()> {
        let mut output = libc::pollfd {
            // One below 0 stands for nothing.
            fd: if self.reads { libc::STDOUT_FILENO } else { -1 },
            events: 0,
            revents: 0,
        };
        // On Linux, this ends once nobody reads any more. macOS says nothing of that. There,
        // and if several share a connection, the job's next words tell, or its end.
        // SAFETY: there is one of these, and it lives throughout the call.
        let is_gone = unsafe { libc::poll(&mut output, 1, long.as_millis() as libc::c_int) } > 0;
        // SAFETY: this has no conditions.
        let parent = self.parent.map(|_| unsafe { libc::getppid() });
        if is_gone || parent != self.parent {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
}

/// An empty log looks as if the command did nothing.
fn hint(dir: &Dir) -> Result<()> {
    let Some(job) = dir.job()? else { return Ok(()) };
    let is_new = now().saturating_sub(job.began) < 3;
    let says_nothing = fs::metadata(dir.file("log"))?.len() == 0;
    let is_known = is_new || job.terminal || job.command.is_none();
    if says_nothing && !is_known && dir.is_running()? {
        let _ = writeln!(io::stderr(), "the job {} has said nothing yet. Many programs hold back what they say for a while. With `syq job run -t` they do not", dir.id());
    }
    Ok(())
}

/// A command without a terminal gets the error itself.
fn ensure_all(dir: &Dir) -> Result<()> {
    let is_cut = dir.outcome()?.is_some_and(|outcome| outcome.cut);
    ensure!(
        !is_cut,
        "the end of this log is missing, as it could not be written. The disk may have been full"
    );
    Ok(())
}

/// What the command has said from this byte on. If it `follows`, until the job ends.
fn log(dir: &Dir, from: u64, follows: bool, out: &mut dyn Write, watcher: Watcher) -> Result<()> {
    let mut log = File::open(dir.file("log")).context("read the log")?;
    log.seek(io::SeekFrom::Start(from))?;
    let mut some = vec![0; 1 << 16];
    loop {
        // In this order, or the last words could be missed.
        let goes_on = follows && dir.is_running()?;
        loop {
            let read = log.read(&mut some)?;
            if read == 0 {
                break;
            }
            out.write_all(&some[..read])?;
        }
        out.flush()?;
        if !goes_on {
            return Ok(());
        }
        watcher.pause(Duration::from_millis(200))?;
    }
}

/// Run a command that reads the log. Returns its exit status.
fn filter(dir: &Dir, command: &[OsString]) -> Result<i32> {
    let log = File::open(dir.file("log")).context("read the log")?;
    let mut run = Command::new(&command[0]);
    run.args(&command[1..]).stdin(Stdio::from(log));
    let name = command[0].to_string_lossy();
    match run.status() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => bail!("{name}: command not found"),
        status => {
            let status = status.with_context(|| format!("run {name}"))?;
            if let Err(error) = ensure_all(dir) {
                let _ = writeln!(io::stderr(), "{error:#}");
            }
            Ok(match (status.code(), status.signal()) {
                // That of a lost connection means something else.
                (Some(code), _) => code.min(NO_CONNECTION - 1),
                // Whoever reads that has enough.
                (None, Some(libc::SIGPIPE)) => 0,
                (None, signal) => 128 + signal.unwrap_or_default(),
            })
        }
    }
}
