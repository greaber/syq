//! What belongs to a job among the processes of this machine: all in the session that its
//! runner leads, even those with a process group of their own, as `timeout` has. What makes
//! itself a daemon has a session of its own, and is no longer part of the job.
//!
//! No new process gets the number of a session while anything is in that. So the number
//! stands for the job even after its runner was killed.

use anyhow::{Context, Result};
use libc::{c_int, pid_t};

fn is_in(id: pid_t, session: pid_t) -> bool {
    // SAFETY: this takes any number.
    unsafe { libc::getsid(id) == session }
}

/// All in the session, but for those that have ended and wait for somebody to notice.
#[cfg(target_os = "linux")]
fn all(session: pid_t) -> Result<Vec<pid_t>> {
    let is_over = |id: &pid_t| {
        let stat = std::fs::read(format!("/proc/{id}/stat")).unwrap_or_default();
        // The name before that can hold anything.
        let name_ends = stat.iter().rposition(|byte| *byte == b')');
        let state = name_ends.and_then(|end| stat.get(end + 2));
        state.is_none_or(|state| b"ZX".contains(state))
    };
    let mut all = Vec::new();
    for entry in std::fs::read_dir("/proc").context("read /proc")? {
        let id = entry.context("read /proc")?.file_name();
        let id = id.to_str().and_then(|id| id.parse().ok());
        all.extend(id.filter(|id| is_in(*id, session) && !is_over(id)));
    }
    Ok(all)
}

#[cfg(not(target_os = "linux"))]
fn all(session: pid_t) -> Result<Vec<pid_t>> {
    let mut ps = std::process::Command::new("/bin/ps");
    let output = ps.args(["-axo", "pid=,stat="]).output().context("run ps")?;
    anyhow::ensure!(output.status.success(), "ps failed");
    let id = |line: &str| {
        let (id, state) = line.trim().split_once(' ')?;
        let id = id.parse().ok()?;
        (!state.trim().starts_with('Z') && is_in(id, session)).then_some(id)
    };
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text.lines().filter_map(id).collect())
}

/// All of the job but its runner.
pub(super) fn members(session: pid_t) -> Result<Vec<pid_t>> {
    let mut members = all(session)?;
    members.retain(|id| *id != session);
    Ok(members)
}

/// Those that a runner has left which was killed. If the number belongs to a process, that is
/// another one, or the runner itself.
pub(super) fn left_by(session: pid_t) -> Result<Vec<pid_t>> {
    let all = all(session)?;
    Ok(if all.contains(&session) { vec![] } else { all })
}

pub(super) fn signal(session: pid_t, signal: c_int) -> Result<()> {
    for id in members(session)? {
        // Whoever gets the number of one that ends now is in another session.
        #[cfg(target_os = "linux")]
        if let Some(process) = open(id) {
            use std::os::fd::AsRawFd as _;
            if is_in(id, session) {
                let (process, none) = (process.as_raw_fd(), std::ptr::null::<libc::siginfo_t>());
                // SAFETY: the descriptor is open, and there are no details.
                unsafe { libc::syscall(libc::SYS_pidfd_send_signal, process, signal, none, 0) };
            }
            continue;
        }
        if is_in(id, session) {
            // SAFETY: this takes any number.
            unsafe { libc::kill(id, signal) };
        }
    }
    Ok(())
}

/// This stays the same process, whoever has its number. None before Linux 5.3 and in some
/// sandboxes.
#[cfg(target_os = "linux")]
fn open(id: pid_t) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd as _;
    // SAFETY: this takes any number.
    let opened = unsafe { libc::syscall(libc::SYS_pidfd_open, id, 0) };
    // SAFETY: it was just opened, and nobody else has it.
    (opened >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(opened as c_int) })
}

/// Tells this start of the machine from all others. Numbers of processes begin again then.
pub(super) fn boot() -> Result<String> {
    #[cfg(target_os = "linux")]
    let id = std::fs::read("/proc/sys/kernel/random/boot_id").context("read boot_id")?;
    #[cfg(not(target_os = "linux"))]
    let id = {
        let (mut id, mut size) = ([0u8; 64], 64);
        let (name, none) = (c"kern.bootsessionuuid", std::ptr::null_mut());
        // SAFETY: the name is terminated, and `size` is the room that there is.
        let done = unsafe {
            libc::sysctlbyname(name.as_ptr(), id.as_mut_ptr().cast(), &mut size, none, 0)
        };
        anyhow::ensure!(done == 0, "the system does not say when it started");
        id[..size].to_vec()
    };
    let text = String::from_utf8_lossy(&id);
    Ok(text.trim_matches(['\0', '\n']).to_owned())
}
