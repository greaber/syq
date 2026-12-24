//! Root-confined descriptor filesystem operations, capability profiles,
//! inode metadata, lock/state files, and low-level Unix primitives for `syq`.
#![cfg_attr(not(test), deny(clippy::disallowed_macros))]
#![cfg_attr(all(target_os = "macos", not(test)), deny(clippy::disallowed_methods))]

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fmt::Arguments;
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::sync::OnceLock;

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::MetadataExt;

#[cfg(target_os = "linux")]
pub mod btrfs;
pub mod fs_caps;
pub mod fs_traits;
pub mod inode_metadata;
pub mod limits;
pub mod lock_file;
pub mod rooted;
pub mod state_file;
pub mod sys;
#[cfg(test)]
mod test_support;

pub use rooted::*;

static DIAGNOSTIC_SINK: OnceLock<fn(Arguments<'_>)> = OnceLock::new();

/// Install the process-wide diagnostic sink so messages share the caller's
/// stderr progress lock. Calling more than once keeps the first sink.
pub fn set_diagnostic_sink(sink: fn(Arguments<'_>)) {
    let _ = DIAGNOSTIC_SINK.set(sink);
}

pub(crate) mod output {
    use std::fmt::Arguments;
    use std::io::{self, Write};

    #[cfg(target_os = "macos")]
    pub(crate) fn debug() -> bool {
        std::env::var_os("SYQ_DEBUG").is_some()
    }

    pub(crate) fn emit_diagnostic(args: Arguments<'_>) {
        if let Some(sink) = super::DIAGNOSTIC_SINK.get() {
            sink(args);
            return;
        }
        let mut safe = String::new();
        for ch in args.to_string().chars() {
            if (ch.is_control() && !matches!(ch, '\n' | '\t'))
                || matches!(
                    ch,
                    '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
            {
                safe.extend(ch.escape_default());
            } else {
                safe.push(ch);
            }
        }
        let _ = io::stderr()
            .lock()
            .write_all(format!("{safe}\n").as_bytes());
    }

    macro_rules! diagnostic {
        ($($arg:tt)*) => {
            $crate::output::emit_diagnostic(format_args!($($arg)*))
        };
    }
    pub(crate) use diagnostic;
}

/// How a directly supplied endpoint pathname treats symlink components.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum OperatorSymlinkPolicy {
    /// Native default: refuse every symlink that resolution would traverse.
    Refuse,
    /// Rsync compatibility: follow links owned by root or the endpoint euid.
    TrustedOwner,
    /// Explicit convenience mode: follow links regardless of ownership.
    FollowAll,
}

/// A target condition carried to the receiver that performs the mutation.
/// `Absent` is enforced with no-replace creation/publication; the matching
/// variants bind an existing-target operation to the object the planner saw.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TargetCondition {
    #[default]
    Any,
    Absent,
    Matches {
        dev: u64,
        ino: u64,
    },
    MatchesFingerprint {
        dev: u64,
        ino: u64,
        ctime: i64,
        ctime_nsec: u32,
    },
}

impl TargetCondition {
    /// Whether an object found with this identity and change time meets
    /// the condition. `Absent` is met only by finding nothing.
    pub fn check(self, dev: u64, ino: u64, ctime: (i64, u32)) -> bool {
        match self {
            TargetCondition::Any => true,
            TargetCondition::Absent => false,
            TargetCondition::Matches { dev: d, ino: i } => (dev, ino) == (d, i),
            TargetCondition::MatchesFingerprint {
                dev: d,
                ino: i,
                ctime: c,
                ctime_nsec: n,
            } => (dev, ino, ctime) == (d, i, (c, n)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub enum CopyLocalOutcome {
    Copied,
    Unsupported,
}

#[derive(Debug)]
pub struct ConditionNotMet(pub String);

impl std::fmt::Display for ConditionNotMet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConditionNotMet {}

/// The error for a destination that does not meet an operation's
/// condition, found before anything was changed.
pub fn condition_not_met(message: String) -> anyhow::Error {
    anyhow::Error::new(ConditionNotMet(message))
}

/// `condition_not_met`, keeping the operating system's error that showed
/// it, so its kind still reaches the copy's results.
pub fn condition_not_met_by(error: io::Error, message: String) -> anyhow::Error {
    anyhow::Error::new(error).context(ConditionNotMet(message))
}

/// Whether `error` is a local `ConditionNotMet` error (not checking remote wire wrappers).
pub fn is_local_condition_not_met(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ConditionNotMet>().is_some()
        || error.chain().any(|cause| cause.is::<ConditionNotMet>())
}

pub const RECOVERY_PREFIX: &str = ".syq-swap-";

pub fn recovery_name(process: u32, counter: u64) -> String {
    format!("{RECOVERY_PREFIX}{process}-{counter}")
}

/// Names used for displaced entries during interrupted replacement. Keep
/// this separate from resumable partials: clean-partials must not remove them.
pub fn is_recovery_name(name: &OsStr) -> bool {
    let Some(suffix) = name.as_bytes().strip_prefix(RECOVERY_PREFIX.as_bytes()) else {
        return false;
    };
    let mut fields = suffix.split(|byte| *byte == b'-');
    let decimal = |field: Option<&[u8]>| {
        field.is_some_and(|field| !field.is_empty() && field.iter().all(u8::is_ascii_digit))
    };
    decimal(fields.next()) && decimal(fields.next()) && fields.next().is_none()
}

/// The device `file` is on, from what the kernel already holds
/// (`cached_identity`).
pub fn cached_device(file: &File) -> Option<u64> {
    cached_identity(file).map(|(dev, _)| dev)
}

/// The device `file` is on and its inode number, from what the kernel already
/// holds: on NFS a plain `fstat` can ask the server for fresh attributes,
/// which these need none of.
pub fn cached_identity(file: &File) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let mut stat = std::mem::MaybeUninit::<libc::statx>::zeroed();
        let result = unsafe {
            libc::statx(
                file.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC,
                libc::STATX_INO,
                stat.as_mut_ptr(),
            )
        };
        if result != 0 {
            return None;
        }
        let stat = unsafe { stat.assume_init() };
        let dev = libc::makedev(stat.stx_dev_major, stat.stx_dev_minor);
        Some((dev, stat.stx_ino))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let metadata = file.metadata().ok()?;
        Some((metadata.dev(), metadata.ino()))
    }
}

#[cfg(target_os = "linux")]
pub fn set_mode_handle(file: &File, mode: u32) -> Result<()> {
    let fd = file.as_raw_fd();
    let r = unsafe { libc::fchmodat(fd, c"".as_ptr(), mode as libc::mode_t, libc::AT_EMPTY_PATH) };
    if r == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if !matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
    ) {
        return Err(error.into());
    }
    // Older libc/kernel combinations do not expose fchmodat2's AT_EMPTY_PATH
    // support. procfs still resolves this stable O_PATH descriptor, never the
    // possibly replaced pathname.
    fs::set_permissions(
        crate::sys::proc_fd_path(file),
        fs::Permissions::from_mode(mode),
    )?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_mode_handle(file: &File, mode: u32) -> Result<()> {
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(debug_assertions)]
pub fn record_test_event(variable: &str, event: Arguments<'_>) -> io::Result<()> {
    use std::io::Write;
    if let Some(path) = std::env::var_os(variable) {
        // Format the whole record before writing so concurrent event fields
        // are not emitted as separate writes.
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?
            .write_all(format!("{event}\n").as_bytes())?;
    }
    Ok(())
}

/// Pause when a directory whose path ends with `SYQ_TEST_CREATED_PARENT_SUFFIX`
/// was created and is not open yet.
#[cfg(debug_assertions)]
pub(crate) fn hold_created_directory_for_test(path: &[u8]) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let variable = |name| std::env::var_os(format!("SYQ_TEST_CREATED_PARENT_{name}"));
    let (Some(suffix), Some(ready), Some(continuation)) = (
        variable("SUFFIX"),
        variable("READY_FILE"),
        variable("CONTINUE_FILE"),
    ) else {
        return Ok(());
    };
    if !path.ends_with(suffix.as_bytes()) {
        return Ok(());
    }
    fs::write(ready, b"ready")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !std::path::Path::new(&continuation).exists() {
        if std::time::Instant::now() > deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(())
}

#[cfg(any(test, feature = "test-hooks"))]
pub type AccessObserver = Box<dyn FnMut(&File)>;

#[cfg(any(test, feature = "test-hooks"))]
thread_local! {
    pub static ACCESS_CHANGED: std::cell::RefCell<Option<AccessObserver>> =
        const { std::cell::RefCell::new(None) };
}

/// Let a test see `file` after a change to its owner, its mode or an ACL.
#[inline]
pub fn access_changed(file: &File) {
    #[cfg(any(test, feature = "test-hooks"))]
    ACCESS_CHANGED.with(|observer| {
        if let Some(observer) = observer.borrow_mut().as_mut() {
            observer(file);
        }
    });
    let _ = file;
}
