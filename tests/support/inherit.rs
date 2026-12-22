use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Pass a file to just this child, keeping the caller's open file description.
pub fn file(command: &mut Command, file: &File) -> String {
    let child_file = file.try_clone().unwrap();
    let fd = child_file.as_raw_fd();
    assert!(fd >= 3);
    // SAFETY: the closure owns the duplicate and only calls async-signal-safe
    // fcntl after fork. The parent's descriptors stay close-on-exec.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(child_file.as_raw_fd(), libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    fd.to_string()
}
