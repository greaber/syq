//! Runs copies against storage with programmable timing.
//!
//! `wind-tunnel guest PLAN RESULTS` is the first process of the virtual
//! machine that `scripts/wind-tunnel.py` boots, where waiting takes no real
//! time. `wind-tunnel native PLAN RESULTS` runs the same plan in real time,
//! in namespaces of its own. Either way the host's files are read-only except
//! in RESULTS, which stops stray writes. A program out to undo that could.

mod far;
mod fuse;
mod model;
mod rules;
mod run;
mod tree;

use serde_json::{json, Value};
use std::ffi::CString;
use std::io::{self, Write};
use std::path::Path;

fn mount_with(source: &str, target: &str, kind: &str, flags: u64, options: &str) -> io::Result<()> {
    let [source, target, kind, options] =
        [source, target, kind, options].map(|text| CString::new(text).unwrap());
    // SAFETY: NUL-terminated strings that outlive the call.
    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags,
            options.as_ptr().cast(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn mount(source: &str, target: &str, kind: &str, options: &str) -> io::Result<()> {
    mount_with(source, target, kind, 0, options)
}

/// Show `file` at `target` too.
fn bind(file: &Path, target: &Path) -> io::Result<()> {
    let [file, target] = [file, target].map(|path| path.display().to_string());
    mount_with(&file, &target, "", libc::MS_BIND, "")
}

fn unmount(target: &Path) -> io::Result<()> {
    let target = CString::new(target.as_os_str().as_encoded_bytes())?;
    // SAFETY: a NUL-terminated path that outlives the call.
    if unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Make everything this process sees read-only, except what is below `kept`.
/// The mounts are its own namespace's, so the host notices nothing.
fn seal(kept: &Path) -> io::Result<()> {
    let set = |path: &Path, flags: libc::c_int, set: u64, clear: u64| -> io::Result<()> {
        let path = CString::new(path.as_os_str().as_encoded_bytes())?;
        // SAFETY: the attributes are plain data and outlive the call, as the
        // path does.
        let result = unsafe {
            let mut attributes: libc::mount_attr = std::mem::zeroed();
            attributes.attr_set = set;
            attributes.attr_clr = clear;
            libc::syscall(
                libc::SYS_mount_setattr,
                libc::AT_FDCWD,
                path.as_ptr(),
                flags,
                &attributes,
                std::mem::size_of_val(&attributes),
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    bind(kept, kept)?;
    set(
        Path::new("/"),
        libc::AT_RECURSIVE,
        libc::MOUNT_ATTR_RDONLY,
        0,
    )?;
    set(kept, 0, 0, libc::MOUNT_ATTR_RDONLY)
}

/// Bring up the interface that syq reaches its local receiver through. It
/// starts out down, in a virtual machine as in a new network namespace.
fn start_loopback() -> io::Result<()> {
    // SAFETY: an interface request with a zeroed, NUL-terminated name.
    unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        let mut request: libc::ifreq = std::mem::zeroed();
        request.ifr_name[0] = b'l' as libc::c_char;
        request.ifr_name[1] = b'o' as libc::c_char;
        request.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        let result = libc::ioctl(socket, libc::SIOCSIFFLAGS, &request);
        let error = io::Error::last_os_error();
        libc::close(socket);
        if result != 0 {
            return Err(error);
        }
    }
    Ok(())
}

/// What an init system would have done for a machine that runs a copy.
fn prepare_machine(results: &str) -> io::Result<()> {
    mount("proc", "/proc", "proc", "")?;
    mount("sys", "/sys", "sysfs", "")?;
    mount("tmp", "/tmp", "tmpfs", "size=90%,nr_inodes=4m")?;
    mount("run", "/run", "tmpfs", "")?;
    mount("root", "/root", "tmpfs", "mode=700")?;
    std::fs::create_dir("/tmp/results")?;
    mount("results", "/tmp/results", "hostfs", results)?;
    std::fs::write("/proc/sys/fs/inotify/max_queued_events", "4194304")?;
    // What systemd gives a login session.
    let limit = libc::rlimit {
        rlim_cur: 1024,
        rlim_max: 524_288,
    };
    // SAFETY: the limits are passed by reference to plain data.
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
    // Timers may be up to 50 microseconds late, so that several can go off at
    // once. Whether one is depends on whatever else is due, which differs from
    // run to run. Every program started from here has them on time instead.
    // SAFETY: takes a plain number.
    unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1) };
    start_loopback()
}

fn run_plan(plan: &[u8], work: &Path, results: &Path, keep_last_case: bool) -> io::Result<()> {
    let plan: Value = serde_json::from_slice(plan)?;
    let mut out = std::fs::File::create(results.join("results.ndjson"))?;
    let runs = plan["runs"].as_array().map_or(&[][..], Vec::as_slice);
    for (index, case) in runs.iter().enumerate() {
        let cleanup = !keep_last_case || index + 1 < runs.len();
        let result = run::measure(case, work, results, cleanup)
            .unwrap_or_else(|error| json!({"error": error.to_string()}));
        writeln!(out, "{result}")?;
    }
    Ok(())
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    // The virtual machine's kernel appends an argument of its own.
    let [role, plan, results, ..] = arguments.as_slice() else {
        eprintln!("usage: wind-tunnel guest|native PLAN RESULTS");
        std::process::exit(2);
    };
    // It changes every mount and, as the guest, turns the machine off. So it
    // must be the first process of a machine or namespace of its own.
    if std::process::id() != 1 {
        eprintln!("wind-tunnel: start this with scripts/wind-tunnel.py");
        std::process::exit(2);
    }
    let outcome = match role.as_str() {
        // Read the plan before `prepare_machine` mounts tmpfs over `/tmp`, so
        // callers whose cache lives under `/tmp` still work.
        "guest" => std::fs::read(plan).and_then(|plan_bytes| {
            prepare_machine(results).and_then(|()| {
                std::fs::create_dir("/tmp/work")?;
                run_plan(
                    &plan_bytes,
                    Path::new("/tmp/work"),
                    Path::new("/tmp/results"),
                    true,
                )
            })
        }),
        "native" => {
            let work = Path::new(results).join("work");
            std::fs::read(plan).and_then(|plan_bytes| {
                std::fs::create_dir_all(&work)
                    .and_then(|()| start_loopback())
                    .and_then(|()| seal(Path::new(results)))
                    .and_then(|()| mount("work", &work.display().to_string(), "tmpfs", ""))
                    .and_then(|()| run_plan(&plan_bytes, &work, Path::new(results), false))
            })
        }
        _ => Err(io::Error::other(format!("no role {role}"))),
    };
    if let Err(error) = &outcome {
        eprintln!("wind-tunnel: {error}");
    }
    if role == "guest" {
        // SAFETY: ends the virtual machine. Its files were in memory and its
        // results are written through to the host.
        unsafe { libc::reboot(libc::RB_POWER_OFF) };
    }
    std::process::exit(i32::from(outcome.is_err()));
}
