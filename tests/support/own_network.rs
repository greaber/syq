//! Tests in a network of their own, where they may do what only root can.
use std::{os::fd::AsRawFd, process::Command};

/// Whether this process runs just the test `name`, in a network of its own. If not,
/// it is run that way now. Not every machine allows that, but those of GitHub do.
pub fn in_own_network(name: &str) -> bool {
    const INSIDE: &str = "SYQ_TEST_OWN_NETWORK";
    if std::env::var_os(INSIDE).is_some() {
        return true;
    }
    let inside = |command: &[&str]| {
        Command::new("unshare")
            .args(["--user", "--map-root-user", "--net", "sh", "-euc"])
            .args(["ip link set lo up; exec \"$@\"", "sh"])
            .args(command)
            .env(INSIDE, "1")
            .output()
    };
    let probe = inside(&["true"]);
    if !probe.as_ref().is_ok_and(|probe| probe.status.success()) {
        assert!(
            std::env::var_os("GITHUB_ACTIONS").is_none(),
            "CI must allow a network in a user namespace: {probe:?}"
        );
        eprintln!("skipped: no network of its own is allowed here: {probe:?}");
        return false;
    }
    let test = std::env::current_exe().unwrap();
    let output = inside(&[test.to_str().unwrap(), "--exact", name, "--nocapture"]).unwrap();
    let passed = String::from_utf8_lossy(&output.stdout).contains("1 passed");
    assert!(output.status.success() && passed, "{output:?}");
    false
}

/// Make this end of a connection as good as gone: all that comes is dropped, and the
/// system does not even confirm it.
pub fn drop_all(socket: &std::net::TcpStream) {
    let mut keep_nothing = libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: 0,
    };
    let program = libc::sock_fprog {
        len: 1,
        filter: &mut keep_nothing,
    };
    // SAFETY: the system copies the program, which is there until then.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            std::ptr::from_ref(&program).cast(),
            size_of_val(&program) as libc::socklen_t,
        )
    };
    assert_eq!(status, 0, "{}", std::io::Error::last_os_error());
}
