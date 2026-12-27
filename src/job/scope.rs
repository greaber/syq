//! With systemd, whatever a process starts ends with the group ("scope") that it is in. That
//! can be the login, or the program that an agent runs in. So a job moves to one of its own.

/// Does nothing where this is not possible, or would be worse. The job then stays where it
/// was started.
#[cfg(not(target_os = "linux"))]
pub(super) fn enter(_: &str, _: &str) {}

#[cfg(target_os = "linux")]
pub(super) fn enter(id: &str, name: &str) {
    use std::process::{Command, Stdio};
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
    call.args(["--user", "--timeout=5", "call", "org.freedesktop.systemd1"]);
    call.args([
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    ]);
    call.args(["StartTransientUnit", "ssa(sv)a(sa(sv))"]);
    call.arg(format!("syq-job-{id}.scope")).args(["fail", "2"]);
    call.args(["PIDs", "au", "1", &std::process::id().to_string()]);
    call.args(["Description", "s", &format!("syq job {id}: {name}"), "0"]);
    call.env("XDG_RUNTIME_DIR", &runtime).stdin(Stdio::null());
    let called = call.stdout(Stdio::null()).stderr(Stdio::null()).status();
    if !called.is_ok_and(|status| status.success()) {
        return;
    }
    // What this process starts before systemd has moved it would stay behind.
    let since = std::time::Instant::now();
    while place() == before && since.elapsed().as_secs() < 2 {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// Whether what the user has started goes on after the last login.
#[cfg(target_os = "linux")]
fn lingers(user: libc::uid_t) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    // SAFETY: there is one thread, and nothing keeps the record.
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
