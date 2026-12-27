//! With systemd, whatever a process starts ends with the group ("scope") that it is in. That
//! can be the login, or the program that an agent runs in. So a job moves to one of its own.

/// Does nothing where this is not possible, or would be worse. The job then stays where it
/// was started.
#[cfg(not(target_os = "linux"))]
pub(super) fn enter(_: &str) {}

#[cfg(target_os = "linux")]
pub(super) fn enter(id: &str) {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    // SAFETY: this has no conditions.
    let user = unsafe { libc::geteuid() };
    let place = || std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let before = place();
    // All that the user's own systemd has started ends with the last login, unless the user
    // is allowed to linger. A login leaves alone what it has started, on most machines.
    let is_there = before.contains(&format!("/user@{user}.service/"));
    let runtime = format!("/run/user/{user}");
    if !(is_there || lingers(user)) || !std::path::Path::new(&runtime).join("bus").exists() {
        return;
    }
    let mut call = Command::new("busctl");
    call.args(["--user", "call", "org.freedesktop.systemd1"]);
    call.args([
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    ]);
    call.args(["StartTransientUnit", "ssa(sv)a(sa(sv))"]);
    call.arg(format!("syq-job-{id}.scope")).args(["fail", "4"]);
    // What limits a group of programs, this one among them, goes on to limit the job.
    let slice = before
        .trim()
        .rsplit('/')
        .find(|part| part.ends_with(".slice"));
    let slice = slice.filter(|_| is_there).unwrap_or("app.slice");
    call.args(["Slice", "s", slice]);
    call.args(["PIDs", "au", "1", &std::process::id().to_string()]);
    // Otherwise systemd ends all of a job if the kernel kills one process for want of memory.
    call.args(["Delegate", "b", "true"]);
    // The command is private, and this goes to the journal of the machine.
    call.args(["Description", "s", &format!("syq job {id}"), "0"]);
    call.env("XDG_RUNTIME_DIR", &runtime).stdin(Stdio::null());
    // It can be that of a login which is long gone, as in tmux.
    call.env_remove("DBUS_SESSION_BUS_ADDRESS");
    let Ok(mut call) = call.stdout(Stdio::null()).stderr(Stdio::null()).spawn() else {
        return;
    };
    let (since, pause) = (Instant::now(), Duration::from_millis(2));
    // What this process starts before systemd has moved it would stay behind.
    while place() == before {
        // The job is worth more than its scope.
        let is_late = since.elapsed() > Duration::from_secs(5);
        let has_failed = matches!(call.try_wait(), Ok(Some(status)) if !status.success());
        if is_late || has_failed {
            break;
        }
        std::thread::sleep(pause);
    }
    let _ = call.kill();
    let _ = call.wait();
}

/// Whether what the user has started goes on after the last login.
#[cfg(target_os = "linux")]
fn lingers(user: libc::uid_t) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    // SAFETY: no other thread asks for users, and nothing keeps the record.
    let name = unsafe {
        let record = libc::getpwuid(user);
        if record.is_null() || (*record).pw_name.is_null() {
            return false;
        }
        std::ffi::CStr::from_ptr((*record).pw_name).to_owned()
    };
    let name = std::ffi::OsStr::from_bytes(name.as_bytes());
    std::path::Path::new("/var/lib/systemd/linger")
        .join(name)
        .exists()
}
