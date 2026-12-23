//! Preloaded into the programs under test to hide what sets the virtual
//! machine apart from a real one. It has one CPU, and syq chooses its starting
//! worker count from the number it sees.

use std::ffi::CStr;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

/// The number of CPUs in `WIND_TUNNEL_CPUS`.
///
/// # Safety
/// Called in place of the C library's function, with its arguments.
#[no_mangle]
pub unsafe extern "C" fn sched_getaffinity(
    _pid: libc::pid_t,
    size: libc::size_t,
    set: *mut libc::cpu_set_t,
) -> libc::c_int {
    let cpus = std::env::var("WIND_TUNNEL_CPUS")
        .ok()
        .and_then(|cpus| cpus.parse::<usize>().ok())
        .unwrap_or(1)
        .clamp(1, size.saturating_mul(8).max(1));
    // SAFETY: the caller supplies `size` writable bytes at `set`, which are set
    // before anything reads them.
    let set = unsafe {
        set.cast::<u8>().write_bytes(0, size);
        std::slice::from_raw_parts_mut(set.cast::<u8>(), size)
    };
    for cpu in 0..cpus {
        set[cpu / 8] |= 1 << (cpu % 8);
    }
    0
}

fn in_virtual_time() -> bool {
    static CACHED: AtomicU8 = AtomicU8::new(0);
    match CACHED.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            // Read directly via libc::getenv to avoid Rust std's env lock and
            // heap allocation inside interposed syscalls such as `sched_yield`.
            // SAFETY: constant NUL-terminated name; the returned pointer, if
            // non-null, is a NUL-terminated string in the process environment.
            let value = unsafe { libc::getenv(c"WIND_TUNNEL_VIRTUAL".as_ptr()) };
            let virtual_time =
                !value.is_null() && unsafe { CStr::from_ptr(value) }.to_bytes() == b"true";
            CACHED.store(if virtual_time { 2 } else { 1 }, Ordering::Relaxed);
            virtual_time
        }
    }
}

/// Thread-pool spin loops call `sched_yield` dozens of times before parking.
/// Under User-Mode Linux every call traps to the host kernel and switches
/// contexts twice, while zero virtual time passes. Let most calls return
/// immediately in virtual time so idle threads park promptly, while yielding
/// periodically so an unbounded spin loop cannot livelock the single-CPU guest.
///
/// # Safety
/// Called in place of the C library's function.
#[no_mangle]
pub unsafe extern "C" fn sched_yield() -> libc::c_int {
    static CALLS: AtomicU64 = AtomicU64::new(0);
    if in_virtual_time() && (CALLS.fetch_add(1, Ordering::Relaxed) & 63) != 0 {
        return 0;
    }
    // SAFETY: `sched_yield` takes no arguments.
    unsafe { libc::syscall(libc::SYS_sched_yield) as libc::c_int }
}

/// No time passes while programs work in the virtual machine, so connections
/// that a receiver would accept as they arrive all wait at once. Give them
/// the longest queue the kernel allows there instead of refusing some, each
/// of which TCP would retry after a second.
///
/// # Safety
/// Called in place of the C library's function, with its arguments.
#[no_mangle]
pub unsafe extern "C" fn listen(socket: libc::c_int, backlog: libc::c_int) -> libc::c_int {
    let backlog = if in_virtual_time() {
        libc::c_int::MAX
    } else {
        backlog
    };
    // SAFETY: the system call checks its own arguments.
    unsafe { libc::syscall(libc::SYS_listen, socket, backlog) as libc::c_int }
}

/// Random numbers decide what goes first when several things happen at the
/// same moment, and so little can decide how a tuner's trial ends. In the
/// virtual machine every process gets the same ones each time. Then the same
/// copy repeats exactly, and what differs comes from the build.
///
/// # Safety
/// Called in place of the C library's function, with its arguments.
#[no_mangle]
pub unsafe extern "C" fn getrandom(
    buffer: *mut libc::c_void,
    size: libc::size_t,
    flags: libc::c_uint,
) -> libc::ssize_t {
    if !in_virtual_time() {
        // SAFETY: the system call checks its own arguments.
        return unsafe { libc::syscall(libc::SYS_getrandom, buffer, size, flags) as libc::ssize_t };
    }
    static TAKEN: AtomicU64 = AtomicU64::new(1);
    for start in (0..size).step_by(8) {
        let taken = TAKEN.fetch_add(1, Ordering::Relaxed);
        let mut number = u64::from(std::process::id()) << 32 | taken;
        for factor in [0xbf58_476d_1ce4_e5b9, 0x94d0_49bb_1331_11eb] {
            number = (number ^ (number >> 30)).wrapping_mul(factor);
        }
        let bytes = (number ^ (number >> 31)).to_le_bytes();
        // SAFETY: the caller supplies `size` writable bytes at `buffer`, which
        // it need not have set to anything.
        unsafe {
            let part = buffer.cast::<u8>().add(start);
            part.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len().min(size - start));
        }
    }
    size as libc::ssize_t
}

/// A volume that plays a local disk says which one in its count of files,
/// above this number.
pub const DISKS: u64 = 1 << 40;

/// Report such a volume as the ext4 filesystem it stands for. syq treats
/// every FUSE mount as remote storage and keeps no history for it.
unsafe fn disguise(result: libc::c_int, facts: *mut libc::statfs) -> libc::c_int {
    if result == 0 {
        // SAFETY: the call succeeded, so the caller's buffer is filled.
        let facts = unsafe { &mut *facts };
        if facts.f_type == libc::FUSE_SUPER_MAGIC && facts.f_files > DISKS {
            facts.f_type = libc::EXT4_SUPER_MAGIC;
            // SAFETY: a filesystem ID is two plain integers.
            facts.f_fsid =
                unsafe { std::mem::transmute::<[i32; 2], libc::fsid_t>([1, facts.f_files as i32]) };
        }
    }
    result
}

/// # Safety
/// Called in place of the C library's function, with its arguments.
#[no_mangle]
pub unsafe extern "C" fn fstatfs(file: libc::c_int, facts: *mut libc::statfs) -> libc::c_int {
    // SAFETY: the system call checks its own arguments.
    unsafe {
        disguise(
            libc::syscall(libc::SYS_fstatfs, file, facts) as libc::c_int,
            facts,
        )
    }
}

/// # Safety
/// Called in place of the C library's function, with its arguments.
#[no_mangle]
pub unsafe extern "C" fn statfs(
    path: *const libc::c_char,
    facts: *mut libc::statfs,
) -> libc::c_int {
    // SAFETY: the system call checks its own arguments.
    unsafe {
        disguise(
            libc::syscall(libc::SYS_statfs, path, facts) as libc::c_int,
            facts,
        )
    }
}

/// Append this process's parent, highest resident memory in kilobytes, and
/// CPU time in seconds to the file in `WIND_TUNNEL_COSTS`. Read from inside
/// just before the end, they are exact.
extern "C" fn report_costs() {
    let Some(path) = std::env::var_os("WIND_TUNNEL_COSTS") else {
        return;
    };
    // SAFETY: the kernel fills the whole structure, which is plain data.
    let usage = unsafe {
        let mut usage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut usage);
        usage
    };
    let seconds = |time: libc::timeval| time.tv_sec as f64 + time.tv_usec as f64 / 1e6;
    let cpu = seconds(usage.ru_utime) + seconds(usage.ru_stime);
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        (status.lines())
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or("0")
            .to_owned()
    };
    let line = format!("{} {} {cpu}\n", field("PPid:"), field("VmHWM:"));
    let file = std::fs::OpenOptions::new().append(true).open(path);
    let _ = file.and_then(|mut file| std::io::Write::write_all(&mut file, line.as_bytes()));
}

// Run when the process exits, as `atexit` handlers are.
#[used]
#[link_section = ".fini_array"]
static REPORT_COSTS: extern "C" fn() = report_costs;
