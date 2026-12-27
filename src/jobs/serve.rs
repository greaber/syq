//! What is asked for on the machine that has the jobs. The other side of [`front`].

use super::run::{self, Order};
use super::*;
use anyhow::bail;
use std::ffi::OsString;
use std::io::{Read, Seek, Write};

/// The line that every answer begins with. Login shells can say something before that.
pub(crate) const HERE: &str = "job-answers-here";

/// `me` runs this again, up to these `args`. Returns the exit status.
pub(crate) fn main(me: &[OsString], args: &[OsString]) -> Result<i32> {
    let mut out = io::stdout().lock();
    unless_gone(answer(me, args, &mut out))
}

/// The same for `args` that came through a login shell ([`run::guarded`]).
pub(crate) fn guarded(me: &[OsString], args: &[OsString]) -> Result<i32> {
    let args = args.iter().map(|arg| run::unguarded(arg));
    main(me, &args.collect::<Result<Vec<_>>>()?)
}

fn answer(me: &[OsString], args: &[OsString], out: &mut impl Write) -> Result<i32> {
    let (what, args) = args.split_first().context("nothing to do")?;
    let texts: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
    let texts: Vec<_> = texts.iter().map(|text| &**text).collect();
    let what = &*what.to_string_lossy();
    if !matches!(what, "runner" | "exec") {
        writeln!(out, "{HERE}")?;
        out.flush()?;
    }
    match (what, &texts[..]) {
        ("run", _) => {
            let order = order(args)?;
            match run::start(me, &order, &mut io::stderr())? {
                Ok(id) => writeln!(out, "{id}")?,
                // The others mean something else to whoever has started this.
                Err(code @ 1..=123) if order.says_ready.is_some() => return Ok(code),
                Err(_) => return Ok(1),
            }
        }
        ("runner", [_, lock, ..]) => {
            run::runner(me, Path::new(&args[0]), lock, args.get(2).map(|arg| &**arg))?;
        }
        ("exec", [_, _]) => {
            let (job, directory) = (run::unguarded(&args[0])?, run::unguarded(&args[1])?);
            let Err(error) = run::exec(Path::new(&job), &directory);
            let _ = writeln!(io::stderr(), "{error:#}");
            return Ok(127);
        }
        ("list", []) => {
            for entry in forget_old()? {
                writeln!(out, "{}", serde_json::to_string(&entry)?)?;
            }
        }
        ("log", [id, from]) => log(&Dir::open(id)?, from.parse()?, false, out)?,
        ("follow", [id, from]) => {
            let dir = Dir::open(id)?;
            // Elsewhere, nobody can see when it ends.
            dir.ours()?;
            log(&dir, from.parse()?, true, out)?;
        }
        ("wait", [id]) => {
            let dir = Dir::open(id)?;
            let mut watcher = Watcher::new();
            while dir.is_running()? {
                watcher.pause(Duration::from_millis(300))?;
            }
            let entry = dir.entry().context("the job was removed")?;
            writeln!(out, "{}", serde_json::to_string(&entry)?)?;
        }
        ("cancel", [id]) => {
            if !run::cancel(&Dir::open(id)?)? {
                let _ = writeln!(io::stderr(), "the job {id} had already ended");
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
        _ => bail!("another version of this program asks for something else"),
    }
    Ok(0)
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
            _ => bail!("another version of this program asks for something else"),
        }
    }
}

/// Whoever wants an answer that takes long. Once that is gone, so should this process be.
struct Watcher {
    parent: libc::pid_t,
}

impl Watcher {
    fn new() -> Self {
        // SAFETY: this has no conditions.
        let parent = unsafe { libc::getppid() };
        Self { parent }
    }

    fn pause(&mut self, long: Duration) -> io::Result<()> {
        let mut output = libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: 0,
            revents: 0,
        };
        // On Linux, this ends once nobody reads any more. macOS says nothing of that. There,
        // and if several share a connection, the job's next words tell, or its end.
        // SAFETY: there is one of these, and it lives throughout the call.
        let is_gone = unsafe { libc::poll(&mut output, 1, long.as_millis() as libc::c_int) } > 0;
        // SAFETY: this has no conditions.
        if is_gone || unsafe { libc::getppid() } != self.parent {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
}

/// What the command has said from this byte on. If it `follows`, until the job ends.
fn log(dir: &Dir, from: u64, follows: bool, out: &mut impl Write) -> Result<()> {
    let mut log = File::open(dir.file("log")).context("read the log")?;
    log.seek(io::SeekFrom::Start(from))?;
    let (mut watcher, mut some) = (Watcher::new(), vec![0; 1 << 16]);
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
