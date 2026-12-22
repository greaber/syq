//! Preloaded into the programs under test to hide what sets the virtual
//! machine apart from a real one. It has one CPU, and syq chooses its starting
//! worker count from the number it sees.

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
    // SAFETY: the caller supplies `size` writable bytes at `set`.
    let set = unsafe { std::slice::from_raw_parts_mut(set.cast::<u8>(), size) };
    set.fill(0);
    for cpu in 0..cpus {
        set[cpu / 8] |= 1 << (cpu % 8);
    }
    0
}

/// No time passes while programs work in the virtual machine, so connections
/// that a receiver would accept as they arrive all wait at once. Give them
/// the longest queue the kernel allows instead of refusing some, each of
/// which TCP would retry after a second.
///
/// # Safety
/// Called in place of the C library's function, with its arguments.
#[no_mangle]
pub unsafe extern "C" fn listen(socket: libc::c_int, backlog: libc::c_int) -> libc::c_int {
    let backlog = if std::env::var_os("WIND_TUNNEL_CPUS").is_some() {
        libc::c_int::MAX
    } else {
        backlog
    };
    // SAFETY: the system call checks its own arguments.
    unsafe { libc::syscall(libc::SYS_listen, socket, backlog) as libc::c_int }
}
