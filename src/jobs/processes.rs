//! What belongs to a job among the processes of this machine.
//!
//! The runner leads a session. What the command starts is in it as well, even if that puts
//! itself into a group of its own, as `timeout` does. Only what makes itself a daemon
//! leaves it.

use std::collections::HashSet;

/// A process as it was at one moment. Together, both tell it apart from all others.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub(super) struct Process {
    id: libc::pid_t,
    began: String,
}

struct Row {
    process: Process,
    parent: libc::pid_t,
    session: libc::pid_t,
}

/// All but those that have ended, and wait for somebody to notice.
#[cfg(target_os = "linux")]
fn all() -> Vec<Row> {
    let entries = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    let ids = entries.filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    ids.filter_map(row).collect()
}

#[cfg(target_os = "linux")]
fn row(id: libc::pid_t) -> Option<Row> {
    let stat = std::fs::read_to_string(format!("/proc/{id}/stat")).ok()?;
    // The name before that can hold anything.
    let mut words = stat.rsplit_once(')')?.1.split_whitespace();
    let state = words.next()?;
    let parent = words.next()?.parse().ok()?;
    let session = words.nth(1)?.parse().ok()?;
    let began = words.nth(15)?.to_owned();
    (!matches!(state, "Z" | "X")).then_some(Row {
        process: Process { id, began },
        parent,
        session,
    })
}

#[cfg(not(target_os = "linux"))]
fn row(id: libc::pid_t) -> Option<Row> {
    all().into_iter().find(|row| row.process.id == id)
}

#[cfg(not(target_os = "linux"))]
fn all() -> Vec<Row> {
    let mut ps = std::process::Command::new("/bin/ps");
    ps.args(["-axo", "pid=,ppid=,stat=,lstart="]);
    let output = ps.env("LC_ALL", "C").env("TZ", "UTC").output();
    let output = output.map(|output| output.stdout).unwrap_or_default();
    let row = |line: &str| {
        let mut words = line.split_whitespace();
        let id = words.next()?.parse().ok()?;
        let parent = words.next()?.parse().ok()?;
        let state = words.next()?;
        let began = words.collect::<Vec<_>>().join(" ");
        (!state.starts_with('Z')).then_some(Row {
            process: Process { id, began },
            parent,
            // SAFETY: this takes any number.
            session: unsafe { libc::getsid(id) },
        })
    };
    let text = String::from_utf8_lossy(&output).into_owned();
    text.lines().filter_map(row).collect()
}

impl Process {
    pub(super) fn of(id: libc::pid_t) -> Option<Self> {
        row(id).map(|row| row.process)
    }

    /// Whether it is this one that has its number.
    pub(super) fn is_there(&self) -> bool {
        Self::of(self.id).as_ref() == Some(self)
    }

    #[cfg(target_os = "linux")]
    fn signal(&self, signal: libc::c_int) {
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        // SAFETY: this takes any number.
        let opened = unsafe { libc::syscall(libc::SYS_pidfd_open, self.id, 0) };
        if opened < 0 {
            // It is gone, or this is a kernel before 5.3, or a sandbox.
            if self.is_there() {
                // SAFETY: `kill` takes any number.
                unsafe { libc::kill(self.id, signal) };
            }
            return;
        }
        // SAFETY: it was just opened, and nobody else has it.
        let opened = unsafe { OwnedFd::from_raw_fd(opened as libc::c_int) };
        // This descriptor stays that of whoever has the number now.
        if self.is_there() {
            let (none, fd) = (std::ptr::null::<libc::siginfo_t>(), opened.as_raw_fd());
            // SAFETY: the descriptor is open, and there are no details.
            unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd, signal, none, 0) };
        }
    }

    /// This was just seen, and there is no way to hold on to it.
    #[cfg(not(target_os = "linux"))]
    fn signal(&self, signal: libc::c_int) {
        // SAFETY: `kill` takes any number.
        unsafe { libc::kill(self.id, signal) };
    }
}

/// All of a job but its runner.
pub(super) struct Family {
    /// Also the number of the runner.
    session: libc::pid_t,
    /// Some leave the session later, or lose the parent that shows whose they are.
    known: HashSet<Process>,
}

impl Family {
    pub(super) fn of(session: libc::pid_t) -> Self {
        Self {
            session,
            known: HashSet::new(),
        }
    }

    /// Those that are there now.
    fn members(&mut self) -> Vec<Process> {
        let all = all();
        let (mut ids, mut members) = (HashSet::new(), Vec::new());
        // Children can stand before their parents.
        loop {
            let before = ids.len();
            for row in all.iter().filter(|row| row.process.id != self.session) {
                let is_member = row.session == self.session
                    || ids.contains(&row.parent)
                    || self.known.contains(&row.process);
                if is_member && ids.insert(row.process.id) {
                    members.push(row.process.clone());
                }
            }
            if ids.len() == before {
                break;
            }
        }
        self.known.extend(members.iter().cloned());
        members
    }

    pub(super) fn is_there(&mut self) -> bool {
        !self.members().is_empty()
    }

    pub(super) fn signal(&mut self, signal: libc::c_int) {
        for member in self.members() {
            member.signal(signal);
        }
    }
}

/// Whether anything but the runner is in its session. What a member has started as a daemon
/// does not count.
pub(super) fn is_in_session(session: libc::pid_t) -> bool {
    let is_member = |row: &Row| row.session == session && row.process.id != session;
    all().iter().any(is_member)
}

/// Tells apart what ran before the machine restarted, if the times of [`Process`] do not.
pub(super) fn boot() -> String {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id");
    id.unwrap_or_default().trim().to_owned()
}
