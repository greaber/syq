//! Many programs hold their output back for a while if that is not a terminal. So a job can
//! have one. It is only for output: there is nobody to type.

use anyhow::{Context as _, Result};
use std::ffi::{CStr, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, PipeReader, PipeWriter, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::process::Command;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// If the process that has this is killed, the terminal is gone, and the command can write no
/// more.
pub(super) struct Terminal {
    /// Some systems forget what was written if nobody has this end open any more.
    theirs: OwnedFd,
    /// Nothing is ever written there. That it is closed tells the copier.
    goes_on: PipeWriter,
    copies: JoinHandle<bool>,
}

impl Terminal {
    /// What is written there goes to the end of `log`.
    pub(super) fn open(log: File) -> Result<Self> {
        let (mut ours, mut theirs) = (-1, -1);
        let mut size = libc::winsize {
            ws_row: 50,
            ws_col: 200,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (name, how) = (std::ptr::null_mut(), std::ptr::null_mut::<libc::termios>());
        // SAFETY: the numbers and the size live throughout the call, and the others may be null.
        if unsafe { libc::openpty(&mut ours, &mut theirs, name, how, &raw mut size) } != 0 {
            return Err(io::Error::last_os_error()).context("open a terminal");
        }
        // SAFETY: both were just opened, and nobody else has them.
        let (ours, theirs) = unsafe { (File::from_raw_fd(ours), OwnedFd::from_raw_fd(theirs)) };
        // SAFETY: the descriptors are open, and `how` lives throughout both calls.
        unsafe {
            libc::fcntl(ours.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(theirs.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            let mut how: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(theirs.as_raw_fd(), &mut how) == 0 {
                // Lines end as the command ends them.
                how.c_oflag &= !libc::OPOST;
                libc::tcsetattr(theirs.as_raw_fd(), libc::TCSANOW, &how);
            }
        }
        let (ends, goes_on) = io::pipe()?;
        let copies = std::thread::spawn(move || copy(ours, log, &ends));
        Ok(Self {
            theirs,
            goes_on,
            copies,
        })
    }

    /// What [`write_to`] opens.
    pub(super) fn path(&self) -> Result<OsString> {
        let mut path = [0u8; 256];
        // SAFETY: the descriptor is open, and the call gets the length of what it may fill.
        let code = unsafe {
            libc::ttyname_r(
                self.theirs.as_raw_fd(),
                path.as_mut_ptr().cast(),
                path.len() as _,
            )
        };
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code)).context("name the terminal");
        }
        let path = CStr::from_bytes_until_nul(&path)?;
        Ok(OsStr::from_bytes(path.to_bytes()).to_owned())
    }

    /// The command has ended. Returns once all that it said is in the log, or true if that
    /// cannot be written.
    pub(super) fn close(self) -> bool {
        drop(self.goes_on);
        self.copies.join().unwrap_or(true)
    }
}

/// Have the output of `command` go to this terminal.
pub(super) fn write_to(path: &OsStr, command: &mut Command) -> io::Result<()> {
    let mut options = OpenOptions::new();
    // It is not to become the one that can interrupt the job.
    let options = options.read(true).write(true).custom_flags(libc::O_NOCTTY);
    let terminal = options.open(path)?;
    command.stdout(terminal.try_clone()?).stderr(terminal);
    Ok(())
}

/// Until the command has ended, and all is there that it said. True if some of that is lost.
fn copy(mut from: File, mut to: File, ends: &PipeReader) -> bool {
    let mut some = vec![0; 1 << 16];
    let mut ended: Option<Instant> = None;
    loop {
        let poll = |fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // One below 0 stands for nothing.
        let end = ended.map_or(ends.as_raw_fd(), |_| -1);
        let (mut both, long) = ([poll(from.as_raw_fd()), poll(end)], ended.map_or(-1, |_| 0));
        // SAFETY: there are two of these, and they live throughout the call.
        if unsafe { libc::poll(both.as_mut_ptr(), 2, long) } < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return true;
        }
        let [more, end] = both.map(|one| one.revents != 0);
        if end {
            ended = Some(Instant::now());
            continue;
        }
        // A daemon that the command has left could go on for ever.
        if ended.is_some_and(|since| !more || since.elapsed() > Duration::from_secs(2)) {
            return false;
        }
        match from.read(&mut some) {
            Ok(0) => return false,
            // If the disk is full, the command gets an error, as without a terminal.
            Ok(read) if to.write_all(&some[..read]).is_err() => return true,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}
