//! Buffered, positioned I/O on already-authorized local file descriptors.
//! One worker owns a ring for one file. It is the only submitter and reaper;
//! no SQ polling, multishot requests, linked requests or shared ring fds.
use anyhow::Result;
use linux_raw_sys::io_uring::*;
use std::fs::File;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const DEPTH: u32 = 32;
const CHUNK: usize = 64 << 10;
static LOCAL_RECEIVER: AtomicBool = AtomicBool::new(false);

// Set only by the explicit argv of the same-executable local receiver.
pub(crate) fn enable_local_receiver() {
    LOCAL_RECEIVER.store(true, Ordering::Relaxed);
}

pub(crate) fn local_ring_enabled(size: u64) -> bool {
    size != 0 && LOCAL_RECEIVER.load(Ordering::Relaxed)
}

struct Mapping {
    base: *mut u8,
    len: usize,
}

impl Mapping {
    fn new(fd: &OwnedFd, offset: u32, len: usize) -> io::Result<Self> {
        // SAFETY: the kernel supplies the lengths for these ring regions.
        // Each successful mmap is owned exactly once, including SINGLE_MMAP.
        let base = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                offset.into(),
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            base: base.cast(),
            len,
        })
    }

    // Offsets and power-of-two queue sizes come from the kernel for this fd.
    // The setup flags use ordinary SQEs/CQEs. These pointers are used only
    // for the UAPI field/array at that offset, while its mapping is live.
    unsafe fn at<T>(&self, offset: u32) -> *mut T {
        unsafe { self.base.add(offset as usize).cast() }
    }

    unsafe fn counter(&self, offset: u32) -> &AtomicU32 {
        // SAFETY: the UAPI aligns each head and tail to u32. Both parties
        // access these counters atomically throughout the mapping lifetime.
        unsafe { AtomicU32::from_ptr(self.at(offset)) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.base.cast(), self.len) };
    }
}

pub(crate) struct Ring {
    params: io_uring_params,
    sq: Mapping,
    separate_cq: Option<Mapping>,
    sqes: Mapping,
    fd: OwnedFd,
}

impl Ring {
    fn setup(flags: u32) -> io::Result<(OwnedFd, io_uring_params)> {
        // SAFETY: zero is valid for this plain UAPI structure and all reserved
        // bits must be zero. The syscall fills it before returning a fresh fd.
        loop {
            let mut p: io_uring_params = unsafe { zeroed() };
            p.flags = flags;
            let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, DEPTH, &mut p) };
            if fd >= 0 {
                return Ok((unsafe { OwnedFd::from_raw_fd(fd as i32) }, p));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub(crate) fn new() -> io::Result<Self> {
        let (fd, p) = match Self::setup(IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_COOP_TASKRUN) {
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Self::setup(0)?,
            result => result?,
        };
        let sq_len = p.sq_off.array as usize + p.sq_entries as usize * size_of::<u32>();
        let cq_len = p.cq_off.cqes as usize + p.cq_entries as usize * size_of::<io_uring_cqe>();
        let shared = p.features & IORING_FEAT_SINGLE_MMAP != 0;
        let sq = Mapping::new(
            &fd,
            IORING_OFF_SQ_RING,
            if shared { sq_len.max(cq_len) } else { sq_len },
        )?;
        let separate_cq = (!shared)
            .then(|| Mapping::new(&fd, IORING_OFF_CQ_RING, cq_len))
            .transpose()?;
        let sqes = Mapping::new(
            &fd,
            IORING_OFF_SQES,
            p.sq_entries as usize * size_of::<io_uring_sqe>(),
        )?;
        Ok(Self {
            params: p,
            sq,
            separate_cq,
            sqes,
            fd,
        })
    }

    fn cq(&self) -> &Mapping {
        self.separate_cq.as_ref().unwrap_or(&self.sq)
    }

    // SAFETY: the caller keeps the fd and this slot's disjoint byte range
    // live and exclusively available to the kernel until its CQE is reaped.
    unsafe fn push(&mut self, slot: usize, op: &Slot, fd: &File, addr: *mut u8) {
        let offsets = &self.params.sq_off;
        unsafe {
            let tail = self.sq.counter(offsets.tail);
            let pos = tail.load(Ordering::Relaxed);
            let head = self.sq.counter(offsets.head).load(Ordering::Acquire);
            // At most one outstanding SQE per data slot. Reuse an SQE only
            // after observing that the kernel consumed the previous one.
            assert!(pos.wrapping_sub(head) < self.params.sq_entries);
            let index = pos & (self.params.sq_entries - 1);
            let mut sqe: io_uring_sqe = zeroed();
            sqe.opcode = if op.writing {
                io_uring_op::IORING_OP_WRITE
            } else {
                io_uring_op::IORING_OP_READ
            } as u8;
            sqe.fd = fd.as_raw_fd();
            sqe.__bindgen_anon_1.off = op.offset + op.done as u64;
            sqe.__bindgen_anon_2.addr = addr as u64;
            sqe.len = op.len - op.done;
            sqe.user_data = slot as u64;
            self.sqes
                .at::<io_uring_sqe>(0)
                .add(index as usize)
                .write(sqe);
            self.sq
                .at::<u32>(offsets.array)
                .add(index as usize)
                .write(index);
            tail.store(pos.wrapping_add(1), Ordering::Release);
        }
    }

    fn pop(&mut self) -> Option<(usize, i32)> {
        let offsets = &self.params.cq_off;
        let cq = self.cq();
        // SAFETY: acquire publishes the kernel's CQE writes. As the sole
        // reaper we own that entry until the release store allows reuse.
        unsafe {
            let head = cq.counter(offsets.head);
            let pos = head.load(Ordering::Relaxed);
            if pos == cq.counter(offsets.tail).load(Ordering::Acquire) {
                return None;
            }
            let index = pos & (self.params.cq_entries - 1);
            let entry = cq
                .at::<io_uring_cqe>(offsets.cqes)
                .add(index as usize)
                .read();
            head.store(pos.wrapping_add(1), Ordering::Release);
            Some((entry.user_data as usize, entry.res))
        }
    }

    fn enter(&self, submit: u32) -> io::Result<()> {
        // No signal mask. GETEVENTS waits for at least one ready CQE.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_io_uring_enter,
                self.fd.as_raw_fd(),
                submit,
                1u32,
                IORING_ENTER_GETEVENTS,
                ptr::null::<libc::sigset_t>(),
                0usize,
            )
        };
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        Ok(())
    }

    // One CQE per consumed SQE, with no background SQ polling.
    fn has_in_flight(&self) -> bool {
        unsafe {
            self.sq
                .counter(self.params.sq_off.head)
                .load(Ordering::Acquire)
                != self
                    .cq()
                    .counter(self.params.cq_off.head)
                    .load(Ordering::Relaxed)
        }
    }

    pub(crate) fn copy(
        self,
        source: &File,
        destination: &File,
        size: u64,
        mut progress: impl FnMut(u64) -> Result<()>,
    ) -> Result<()> {
        let bytes = size.min(u64::from(DEPTH) * CHUNK as u64) as usize;
        let mut buffer = vec![0u8; bytes];
        // Drop the ring (and drain submitted I/O) before freeing the pool,
        // including on an error from progress, a short source, or unwinding.
        let mut ring = self;
        let mut next = 0;
        let mut slots: Vec<_> = (0..bytes.div_ceil(CHUNK))
            .map(|_| Slot::next(&mut next, size))
            .collect();
        let mut ready: Vec<_> = (0..slots.len()).collect();
        let mut written = 0;
        let mut retries = EagainRetries::default();
        while written < size {
            for id in ready.drain(..) {
                let op = &slots[id];
                let fd = if op.writing { destination } else { source };
                // SAFETY: each slot owns at most CHUNK bytes, clipped at EOF.
                // Its next SQE is queued only after its preceding CQE. The
                // pool never reallocates and Rust never touches its contents.
                unsafe {
                    ring.push(
                        id,
                        op,
                        fd,
                        buffer.as_mut_ptr().add(id * CHUNK + op.done as usize),
                    );
                }
            }
            let offsets = &ring.params.sq_off;
            // Recompute after each enter: both short submissions and signals
            // can leave part of the published batch for the next call.
            let pending = unsafe {
                ring.sq
                    .counter(offsets.tail)
                    .load(Ordering::Relaxed)
                    .wrapping_sub(ring.sq.counter(offsets.head).load(Ordering::Acquire))
            };
            // After a stalled round, wait for a consumed SQE to complete
            // before retrying submissions. With none in flight we must submit.
            let submit = if retries.0 != 0 && ring.has_in_flight() {
                0
            } else {
                pending
            };
            let mut would_block = match ring.enter(submit) {
                Ok(()) => false,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => true,
                Err(error) => return Err(error.into()),
            };
            let mut advanced = false;
            let previous = written;
            while let Some((id, result)) = ring.pop() {
                advanced |= result > 0;
                would_block |= result == -libc::EAGAIN;
                let slot = &mut slots[id];
                if slot.complete(result)? {
                    written += u64::from(slot.len);
                    if next == size {
                        continue;
                    }
                    *slot = Slot::next(&mut next, size);
                }
                ready.push(id);
            }
            retries.observe(advanced, would_block)?;
            if written != previous {
                progress(written)?;
            }
        }
        Ok(())
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // close(2) can tear down a ring asynchronously. Before releasing any
        // user buffers, reap all SQEs consumed by the kernel, even after a
        // CQE or progress callback failed. With no SQPOLL, unsubmitted SQEs
        // cannot start here. Both counters count exactly one entry per I/O.
        while self.has_in_flight() {
            if self.pop().is_none() && self.enter(0).is_err() {
                // enter may be denied after partial submission. The ring fd
                // also becomes readable on completion. Never free a live
                // buffer even if this process can no longer wait for its I/O.
                let mut pfd = libc::pollfd {
                    fd: self.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let n = unsafe { libc::poll(&mut pfd, 1, -1) };
                if (n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted)
                    || pfd.revents & (libc::POLLERR | libc::POLLNVAL | libc::POLLHUP) != 0
                {
                    // Diagnostics may allocate or panic on a poisoned lock.
                    // Outstanding requests still own the caller's buffers.
                    unsafe { libc::_exit(1) };
                }
            }
        }
    }
}

#[derive(Default)]
struct EagainRetries(u8);

impl EagainRetries {
    const LIMIT: u8 = 8;

    fn observe(&mut self, advanced: bool, would_block: bool) -> io::Result<()> {
        if advanced {
            self.0 = 0;
        } else if would_block {
            self.0 += 1;
            if self.0 >= Self::LIMIT {
                return Err(io::Error::from_raw_os_error(libc::EAGAIN));
            }
        }
        Ok(())
    }
}

struct Slot {
    offset: u64,
    len: u32,
    done: u32,
    writing: bool,
}

impl Slot {
    fn next(next: &mut u64, size: u64) -> Self {
        let offset = *next;
        let len = (size - offset).min(CHUNK as u64) as u32;
        *next += u64::from(len);
        Self {
            offset,
            len,
            done: 0,
            writing: false,
        }
    }

    /// Return true only after the entire chunk has been written.
    fn complete(&mut self, result: i32) -> io::Result<bool> {
        if result < 0 {
            let error = io::Error::from_raw_os_error(-result);
            return match error.kind() {
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => Ok(false),
                _ => Err(error),
            };
        }
        if result == 0 {
            return Err(if self.writing {
                io::ErrorKind::WriteZero
            } else {
                io::ErrorKind::UnexpectedEof
            }
            .into());
        }
        let count = result as u32;
        if count > self.len - self.done {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "io_uring completion exceeds request",
            ));
        }
        self.done += count;
        if self.done < self.len {
            return Ok(false);
        }
        self.done = 0;
        let written = self.writing;
        self.writing = true;
        Ok(written)
    }
}

#[cfg(test)]
#[path = "../tests/support/io_uring.rs"]
mod opcode_probe;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn bounded_eagain_retries_reset_only_on_byte_progress() {
        let mut retries = EagainRetries::default();
        for _ in 1..EagainRetries::LIMIT {
            retries.observe(false, true).unwrap();
        }
        retries.observe(true, true).unwrap();
        for _ in 1..EagainRetries::LIMIT {
            retries.observe(false, true).unwrap();
        }
        retries.observe(false, false).unwrap();
        assert_eq!(
            retries.observe(false, true).unwrap_err().raw_os_error(),
            Some(libc::EAGAIN)
        );
    }

    #[test]
    fn short_completions_resume_each_half_at_the_first_missing_byte() {
        let mut next = 7;
        let mut slot = Slot::next(&mut next, 20);
        for (res, writing, done, complete) in [
            (-libc::EINTR, false, 0, false),
            (3, false, 3, false),
            (-libc::EAGAIN, false, 3, false),
            (10, true, 0, false),
            (7, true, 7, false),
            (-libc::EINTR, true, 7, false),
            (6, true, 0, true),
        ] {
            assert_eq!(slot.complete(res).unwrap(), complete);
            assert_eq!((slot.writing, slot.done), (writing, done));
        }
        assert_eq!(next, 20);
        assert_eq!(
            slot.complete(0).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!(
            slot.complete(-libc::ENOSPC).unwrap_err().raw_os_error(),
            Some(libc::ENOSPC)
        );
    }

    #[test]
    fn io_uring_reports_kernel_read_and_write_failures() {
        let probe = match Ring::new() {
            Ok(ring) => ring,
            // Restricted CI hosts exercise the setup error through the CLI test.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM | libc::EACCES | libc::ENOSYS)
                ) =>
            {
                return
            }
            Err(e) => panic!("create io_uring: {e}"),
        };
        let root = crate::test_support::tempdir().unwrap();
        let path = root.path().join("source");
        fs::write(&path, vec![7; CHUNK * 2]).unwrap();
        let source = File::open(&path).unwrap();
        let output = File::create(root.path().join("output")).unwrap();
        let trial = Ring::new().unwrap().copy(&source, &output, 1, |_| Ok(()));
        if let Err(error) = &trial {
            if error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                == Some(libc::EINVAL)
                && opcode_probe::lacks_read_write(probe.fd.as_raw_fd())
            {
                return;
            }
        }
        trial.unwrap();
        let full = File::options().write(true).open("/dev/full").unwrap();
        let fail = |src: &File, dst: &File, size| {
            Ring::new()
                .unwrap()
                .copy(src, dst, size, |_| Ok(()))
                .unwrap_err()
                .downcast::<io::Error>()
                .unwrap()
        };
        assert_eq!(fail(&output, &full, 1).raw_os_error(), Some(libc::EBADF));
        assert_eq!(
            fail(&source, &full, 2 * CHUNK as u64).raw_os_error(),
            Some(libc::ENOSPC)
        );
        assert_eq!(
            fail(&source, &output, 3 * CHUNK as u64).kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
}
