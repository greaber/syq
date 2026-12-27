//! What is asked for on the machine that has the jobs. The other side of [`front`].

use super::run::{self, Order};
use super::*;
use anyhow::bail;
use std::ffi::OsString;
use std::io::{Read, Seek, Write};

/// What long answers begin with, so that whoever waits for one knows that it reached us.
pub(super) const HERE: &[u8] = b"here\n";

/// `me` runs this again, up to these `args`. Returns the exit status.
pub(crate) fn main(me: &[OsString], args: &[OsString]) -> Result<i32> {
    let mut out = io::stdout().lock();
    unless_gone(answer(me, args, &mut out))
}

fn answer(me: &[OsString], args: &[OsString], out: &mut impl Write) -> Result<i32> {
    let (what, args) = args.split_first().context("nothing to do")?;
    let texts: Vec<_> = args.iter().map(|arg| arg.to_string_lossy()).collect();
    let texts: Vec<_> = texts.iter().map(|text| &**text).collect();
    match (&*what.to_string_lossy(), &texts[..]) {
        ("run", _) => {
            let order = order(args)?;
            begin(out)?;
            match run::start(me, &order, &mut io::stderr())? {
                Ok(id) => writeln!(out, "{id}")?,
                // Other numbers can mean something else to whoever has started this.
                Err(code) if order.says_ready => return Ok(code.max(1)),
                Err(_) => return Ok(1),
            }
        }
        ("runner", [_, login, ..]) => {
            run::runner(me, Path::new(&args[0]), !login.is_empty(), &args[2..])?;
        }
        ("exec", _) => {
            let Err(error) = run::exec(args);
            let _ = writeln!(io::stderr(), "{error:#}");
            return Ok(127);
        }
        ("list", []) => {
            forget_old();
            for dir in Dir::all()? {
                if let Some(entry) = dir.entry() {
                    writeln!(out, "{}", serde_json::to_string(&entry)?)?;
                }
            }
        }
        ("log", [id, from]) => log(&Dir::open(id)?, from.parse()?, false, out)?,
        ("follow", [id, from]) => log(&Dir::open(id)?, from.parse()?, true, out)?,
        ("wait", [id]) => {
            let dir = Dir::open(id)?;
            begin(out)?;
            while dir.is_running() {
                pause(Duration::from_millis(300))?;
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
            let is_over = dir.outcome().is_some() || !dir.is_held();
            ensure!(is_over, "the job {id} still runs. Cancel it first");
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
            [flag, rest @ ..] if flag == "--ready" => {
                order.says_ready = true;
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

fn begin(out: &mut impl Write) -> io::Result<()> {
    out.write_all(HERE)?;
    out.flush()
}

/// Wait, unless nobody listens any more. Then this process has nothing left to do either.
fn pause(long: Duration) -> io::Result<()> {
    let mut output = libc::pollfd {
        fd: libc::STDOUT_FILENO,
        events: 0,
        revents: 0,
    };
    // SAFETY: there is one of these, and it lives throughout the call.
    if unsafe { libc::poll(&mut output, 1, long.as_millis() as libc::c_int) } > 0 {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    Ok(())
}

/// What the command has said from this byte on. If it `follows`, until the job ends.
fn log(dir: &Dir, from: u64, follows: bool, out: &mut impl Write) -> Result<()> {
    let mut log = File::open(dir.file("log")).context("read the log")?;
    log.seek(io::SeekFrom::Start(from))?;
    begin(out)?;
    loop {
        // In this order, or the last words could be missed.
        let goes_on = follows && dir.is_running();
        let mut some = vec![0; 1 << 16];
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
        pause(Duration::from_millis(200))?;
    }
}
