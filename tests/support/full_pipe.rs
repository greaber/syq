use std::io::{ErrorKind, PipeReader, PipeWriter, Write};
use std::os::fd::AsRawFd;

/// A pipe with no more room, however large it is, and how much is in it. With
/// `waits`, a write to it waits for room, as usual. Otherwise it fails, as an
/// ssh leaves the pipe that is its output and syq's.
pub fn full_pipe(waits: bool) -> (PipeReader, PipeWriter, usize) {
    // Darwin sets close-on-exec after pipe(). A concurrent child must not
    // inherit the writer and keep the reader waiting for the end.
    let (reader, mut writer) = crate::process::with_inheritance_guard(|| std::io::pipe().unwrap());
    let descriptor = writer.as_raw_fd();
    let set = |flags: libc::c_int| {
        let set = unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags) };
        assert_eq!(set, 0);
    };
    set(libc::O_NONBLOCK);
    let mut filled = 0;
    // Single bytes last: more fails while there is room for less.
    for size in [4096, 1] {
        loop {
            match writer.write(&[b'.'; 4096][..size]) {
                Ok(count) => filled += count,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => panic!("{error}"),
            }
        }
    }
    if waits {
        set(0);
    }
    (reader, writer, filled)
}
