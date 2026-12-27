//! Commands that go on without the terminal that started them, and without a daemon.
//!
//! A job is a directory and one small process, the runner. It starts the command, writes
//! down how that ended, and ends with it. Everybody else only reads the files. Between
//! jobs, nothing runs. The files, in `~/.local/state/jobs/ID`:
//!
//! - `job.json`: what it is, where it runs and when it began ([`Job`]);
//! - `lock`: held by the runner and by what it has started. Whoever can take it knows that
//!   the job is over, however that ended, so no process number has to be trusted;
//! - `control`: a named pipe on which the runner hears that it is to stop;
//! - `log`: what the command says;
//! - `status.json`: how far it is, if the command says so ([`STATUS`]);
//! - `ready`: it is under way ([`READY`]);
//! - `result.json`: how it ended ([`Outcome`]). Without it, a job whose lock is free was
//!   killed, or its machine restarted.
//!
//! Several versions of the programs that use this can share a home directory. So a reader
//! ignores fields that it does not know, and a change that it could misread needs another
//! [`FORMAT`].
//!
//! This is shared by `syq` and the program in `crates/job`, which includes this file by
//! its path. It uses nothing else of syq.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) mod front;
mod run;
pub(crate) mod serve;

pub(crate) use run::quoted;

/// A command can replace the file that this variable names with a [`Status`] as JSON.
pub(crate) const STATUS: &str = "JOB_STATUS";
/// A command that was started with `run --ready` creates the file that this names once it
/// is under way.
pub(crate) const READY: &str = "JOB_READY";

const FORMAT: u32 = 1;
/// What has ended is forgotten after this long.
const KEPT: Duration = Duration::from_secs(14 * 24 * 60 * 60);
/// How long a job that is to stop has to do so by itself.
const PATIENCE: Duration = Duration::from_secs(10);

/// How far a command is. Without a `total` it only shows the note.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Status {
    pub(crate) done: u64,
    pub(crate) total: u64,
    /// Such as the speed, or how long it will take.
    pub(crate) note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Job {
    format: u32,
    /// What people see.
    name: String,
    /// Which machine can tell whether it still runs, as several can share these files.
    machine: String,
    /// What people call that machine.
    host: String,
    began: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Outcome {
    /// 128 and the signal if one ended it.
    code: i32,
    cancelled: bool,
    ended: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum State {
    Running,
    Done,
    Failed,
    Cancelled,
    /// It ended without saying how: it was killed, or its machine restarted.
    Lost,
    /// Only another machine, or a newer version, can tell.
    Unknown,
}

/// A job as others see it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) state: State,
    /// How the command ended.
    pub(crate) code: Option<i32>,
    /// Seconds since it began, by the clock of its machine.
    pub(crate) age: u64,
    /// Seconds since it ended.
    pub(crate) ended: Option<u64>,
    /// The machine that knows more, if this one does not.
    pub(crate) elsewhere: Option<String>,
    pub(crate) status: Option<Status>,
}

/// Whoever wanted the output may not want any more of it, as `head`. That is no failure.
fn unless_gone(done: Result<i32>) -> Result<i32> {
    match done {
        Err(error)
            if (error.downcast_ref::<io::Error>())
                .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe) =>
        {
            Ok(0)
        }
        done => done,
    }
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

fn host() -> String {
    let mut name = [0u8; 256];
    // SAFETY: the buffer is that long, and stays terminated.
    unsafe { libc::gethostname(name.as_mut_ptr().cast(), name.len() - 1) };
    let end = name.iter().position(|byte| *byte == 0).unwrap_or(0);
    String::from_utf8_lossy(&name[..end]).into_owned()
}

/// Stays the same while a laptop changes networks, which can change its name.
fn machine() -> String {
    #[cfg(target_os = "macos")]
    {
        let mut id = [0u8; 16];
        let wait = libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        // SAFETY: both live throughout the call, and the first one has room for an ID.
        if unsafe { libc::gethostuuid(id.as_mut_ptr(), &wait) } == 0 {
            return id.iter().map(|byte| format!("{byte:02x}")).collect();
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(id) = fs::read_to_string("/etc/machine-id") {
        if !id.trim().is_empty() {
            return id.trim().to_owned();
        }
    }
    host()
}

fn home() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let home = home.filter(|home| home.is_absolute());
    home.context("HOME is not set")
}

/// Not `XDG_STATE_HOME`, as a login that only runs a command may not have it.
fn root() -> Result<PathBuf> {
    Ok(home()?.join(".local/state/jobs"))
}

/// Makes it if it is not there. What jobs print is for nobody else.
fn make_root() -> Result<PathBuf> {
    let root = root()?;
    if !root.is_dir() {
        let above = root.parent().context("no directory")?;
        let made = fs::create_dir_all(above).and_then(|()| {
            match fs::DirBuilder::new().mode(0o700).create(&root) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                made => made,
            }
        });
        made.with_context(|| format!("create {}", root.display()))?;
    }
    Ok(root)
}

/// Nobody ever sees half of `value`.
pub(crate) fn replace(path: &Path, value: &impl Serialize) -> Result<()> {
    let new = path.with_extension("new");
    let mut file = OpenOptions::new();
    let file = file.write(true).create(true).truncate(true).mode(0o600);
    let write = || {
        serde_json::to_writer(file.open(&new)?, value)?;
        fs::rename(&new, path)
    };
    write().with_context(|| format!("write {}", path.display()))
}

fn read<T: for<'a> Deserialize<'a>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

/// The directory of a job.
struct Dir(PathBuf);

impl Dir {
    fn open(id: &str) -> Result<Self> {
        let is_plain = !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_alphanumeric());
        let dir = Self(root()?.join(id));
        ensure!(
            is_plain && dir.0.is_dir(),
            "there is no job {id} on {}",
            host()
        );
        Ok(dir)
    }

    /// All that there are here.
    fn all() -> Result<Vec<Self>> {
        let entries = match fs::read_dir(root()?) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            entries => entries.context("read the list of jobs")?,
        };
        let mut all = Vec::new();
        for entry in entries {
            let entry = entry?;
            // One that is being made has a dot, and `servers` is a file.
            if entry.path().is_dir() && !entry.file_name().as_encoded_bytes().starts_with(b".") {
                all.push(Self(entry.path()));
            }
        }
        Ok(all)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Whether the runner, or anything that it has started, still holds the lock.
    fn is_held(&self) -> bool {
        let Ok(lock) = File::open(self.file("lock")) else {
            return false;
        };
        // Several can look at once. The job itself has taken its own before anybody could.
        // SAFETY: the descriptor is open.
        let taken = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        taken != 0 && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
    }

    fn outcome(&self) -> Option<Outcome> {
        read(&self.file("result.json"))
    }

    /// None if somebody has just removed it, or if it is no job.
    fn entry(&self) -> Option<Entry> {
        let now = now();
        let id = self.0.file_name()?.to_string_lossy().into_owned();
        let job: Job = read(&self.file("job.json"))?;
        // In this order: the runner says how it ended before it lets go.
        let is_held = self.is_held();
        let outcome = self.outcome();
        let is_foreign = job.format > FORMAT || job.machine != machine();
        let state = match &outcome {
            _ if job.format > FORMAT => State::Unknown,
            Some(outcome) if outcome.cancelled => State::Cancelled,
            Some(outcome) if outcome.code == 0 => State::Done,
            Some(_) => State::Failed,
            None if is_held => State::Running,
            None if is_foreign => State::Unknown,
            None => State::Lost,
        };
        Some(Entry {
            id,
            name: job.name,
            state,
            code: outcome.as_ref().map(|outcome| outcome.code),
            age: now.saturating_sub(job.began),
            ended: outcome.map(|outcome| now.saturating_sub(outcome.ended)),
            elsewhere: (state == State::Unknown).then_some(job.host),
            status: read(&self.file("status.json")),
        })
    }

    fn is_running(&self) -> bool {
        (self.entry()).is_some_and(|entry| entry.state == State::Running)
    }

    fn remove(&self) -> Result<()> {
        // Nobody finds it any more while its files go.
        let name = self.0.file_name().context("no name")?.to_string_lossy();
        let hidden = self.0.with_file_name(format!(".old-{name}"));
        fs::rename(&self.0, &hidden)?;
        Ok(fs::remove_dir_all(hidden)?)
    }
}

/// Forget what ended long ago, and what is left of starts and removals that were
/// interrupted. That this fails is no reason not to do anything else.
fn forget_old() {
    for dir in Dir::all().unwrap_or_default() {
        let Some(entry) = dir.entry() else { continue };
        let since = match entry.state {
            State::Running | State::Unknown => continue,
            State::Lost => entry.age,
            _ => entry.ended.unwrap_or(entry.age),
        };
        if since > KEPT.as_secs() && !dir.is_held() {
            let _ = dir.remove();
        }
    }
    let Ok(entries) = root().and_then(|root| Ok(fs::read_dir(root)?)) else {
        return;
    };
    for entry in entries.flatten() {
        let is_ours = |name: &[u8]| name.starts_with(b".new-") || name.starts_with(b".old-");
        let modified = entry.metadata().and_then(|metadata| metadata.modified());
        let age = modified.ok().and_then(|modified| modified.elapsed().ok());
        if is_ours(entry.file_name().as_encoded_bytes()) && age.is_some_and(|age| age > KEPT) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}
