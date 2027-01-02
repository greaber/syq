//! Passes on what ssh writes to standard error, where somebody reads ours through a pipe.
//!
//! Once a copy has all replies, syq ends. Its ssh takes one more round trip to close the
//! session. While that has our standard error, whoever reads it waits, as scripts do that
//! capture the output. So ssh gets another pipe there, one for all that this process starts,
//! and syq passes on what comes through it.
//!
//! What ssh and the server say after all went well is lost. That is nothing: the server only
//! writes something there if it fails, or for debugging, for which all stays as it is
//! (`reads_ours`). If anything went wrong, or a signal ends syq, another process takes over
//! (`hand_over`). Whoever reads then hears the last words, and of the end only once the
//! server has cleaned up and ssh is gone. Only if syq is killed, nobody can do that.
//!
//! In a terminal nobody waits, and ssh asks for the touch of a security key there only if it
//! has the terminal. So it does.

use crate::process::CommandExt as _;
use std::io::{PipeReader, PipeWriter, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long to wait until what has come is passed on. Our reader may be slow, or stuck.
const PASSING: Duration = Duration::from_millis(100);

static MESSAGES: OnceLock<Option<Messages>> = OnceLock::new();

struct Messages {
    /// What ssh gets. None once another process has taken over.
    write: Mutex<Option<PipeWriter>>,
    read: PipeReader,
    /// Held while something is taken from the pipe and written.
    passing: Mutex<()>,
}

/// The standard error for an ssh.
pub(super) fn for_ssh() -> Stdio {
    let messages = MESSAGES.get_or_init(|| {
        let messages = reads_ours().then(Messages::new);
        messages.and_then(Result::ok)
    });
    let write = messages.as_ref().and_then(|messages| {
        let write = messages.write.lock().unwrap();
        write.as_ref()?.try_clone().ok()
    });
    write.map_or_else(Stdio::inherit, Stdio::from)
}

/// Whether somebody reads our standard error who notices when the last process that has it
/// ends.
fn reads_ours() -> bool {
    use std::os::unix::fs::FileTypeExt as _;
    if crate::output::debug() {
        return false;
    }
    let ours = std::io::stderr().as_fd().try_clone_to_owned();
    let kind = ours.and_then(|ours| std::fs::File::from(ours).metadata());
    kind.is_ok_and(|ours| ours.file_type().is_fifo() || ours.file_type().is_socket())
}

/// Wait until what ssh has said so far is written.
pub(crate) fn catch_up() {
    if let Some(Some(messages)) = MESSAGES.get() {
        messages.catch_up();
    }
}

/// This process is about to end, and not because all went well.
pub(crate) fn hand_over() {
    if let Some(Some(messages)) = MESSAGES.get() {
        messages.hand_over();
    }
}

impl Messages {
    fn new() -> std::io::Result<Self> {
        let (read, write) = std::io::pipe()?;
        std::thread::Builder::new()
            .name("syq-ssh-messages".into())
            .spawn(|| {
                if let Some(messages) = MESSAGES.wait() {
                    messages.pass_on();
                }
            })?;
        Ok(Self {
            write: Mutex::new(Some(write)),
            read,
            passing: Mutex::new(()),
        })
    }

    /// Keep reading whatever becomes of what is written: an ssh that cannot write would stop
    /// its session.
    fn pass_on(&self) {
        let mut buffer = [0; 8192];
        let mut failed = false;
        loop {
            self.wait_for_some(-1);
            let _passing = self.passing.lock().unwrap();
            match (&self.read).read(&mut buffer) {
                Ok(0) => return,
                Ok(count) if !failed => {
                    let mut ours = crate::output::stderr();
                    let written = ours.write_all(&buffer[..count]);
                    failed = written.and_then(|()| ours.flush()).is_err();
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }

    /// What `poll` says of the pipe within so many milliseconds, or ever if that is -1.
    fn wait_for_some(&self, time: libc::c_int) -> libc::c_short {
        let mut ready = libc::pollfd {
            fd: self.read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `ready` is one valid entry, and the descriptor is open. A signal can end
        // this early.
        while unsafe { libc::poll(&mut ready, 1, time) } < 0 {}
        ready.revents
    }

    fn catch_up(&self) {
        let until = Instant::now() + PASSING;
        let is_behind = || {
            let passing = self.passing.try_lock();
            passing.is_err() || self.wait_for_some(0) & libc::POLLIN != 0
        };
        while is_behind() && Instant::now() < until {
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    fn hand_over(&self) {
        drop(self.write.lock().unwrap().take());
        self.catch_up();
        // What follows is for the other process alone. If ours is stuck, so is that.
        let Ok(passing) = self.passing.try_lock() else {
            return;
        };
        let (ready, over) = (self.wait_for_some(0), libc::POLLHUP);
        if ready & over != 0 && ready & libc::POLLIN == 0 {
            // No ssh is left.
            return;
        }
        let Ok(read) = self.read.try_clone() else {
            return;
        };
        let mut other = Command::new("/bin/sh");
        other.args(["-c", "exec cat >&2"]).current_dir("/");
        other.stdin(read).stdout(Stdio::null());
        if other.spawn_guarded().is_ok() {
            // For as long as this process still is there.
            std::mem::forget(passing);
        }
    }
}
