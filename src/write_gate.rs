//! Serialize Linux range writes while keeping reception, hashing and zero
//! scanning parallel. A separate registry lets small files on Linux FAT
//! and exFAT take turns in each directory. All workers of one copy run in
//! the receiver process, so both registries cover the whole copy.
//! Range writes are serialized only on filesystems
//! where that helps (`Profile::serialized_writes`), and the gate is held only
//! while the write's requests are made: a sparse write is scanned for zero
//! blocks before it is taken (`sparse::plan`).
use std::fs::File;
use std::io;
#[cfg(any(target_os = "linux", test))]
use std::os::unix::fs::FileExt;
use std::sync::OnceLock;

use {
    std::collections::HashMap,
    std::os::unix::fs::MetadataExt,
    std::sync::{Arc, Mutex, RwLock, Weak},
};

/// One `G` for each file that something uses, by its device and inode.
struct ByInode<G> {
    gates: HashMap<(u64, u64), Weak<G>>,
    sweep_at: usize,
}

#[cfg(any(target_os = "linux", test))]
type Registry = ByInode<Mutex<()>>;

impl<G: Default> ByInode<G> {
    fn new() -> Self {
        Self {
            gates: HashMap::new(),
            sweep_at: 1024,
        }
    }

    fn gate(&mut self, key: (u64, u64)) -> Arc<G> {
        if self.gates.len() > self.sweep_at {
            self.gates.retain(|_, gate| gate.strong_count() != 0);
            // Leave room above live entries so a busy registry does not rescan
            // on every registration. A later sweep can lower the threshold.
            self.sweep_at = self.gates.len().saturating_mul(2).max(1024);
        }
        self.gates
            .get(&key)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| {
                let gate = Arc::new(G::default());
                self.gates.insert(key, Arc::downgrade(&gate));
                gate
            })
    }
}

/// A distinct queue for small files in one directory. A writer can
/// still take its ordinary per-file gates while holding this one.
#[cfg(target_os = "linux")]
pub(crate) fn directory_batch(dev: u64, ino: u64) -> Arc<Mutex<()>> {
    static DIRECTORIES: OnceLock<Mutex<Registry>> = OnceLock::new();
    DIRECTORIES
        .get_or_init(|| Mutex::new(Registry::new()))
        .lock()
        .unwrap()
        .gate((dev, ino))
}

/// Whether writes to one file on the device of `file` are serialized, as
/// the filesystem's profile says (`Profile::serialized_writes`), cached per
/// device.
#[cfg(any(target_os = "linux", test))]
fn serializes_range_writes(file: &File, dev: u64) -> bool {
    static DEVICES: OnceLock<Mutex<HashMap<u64, bool>>> = OnceLock::new();
    let devices = DEVICES.get_or_init(Default::default);
    if let Some(&serializes) = devices.lock().unwrap().get(&dev) {
        return serializes;
    }
    let serializes = profile_serializes_writes(file);
    devices.lock().unwrap().insert(dev, serializes);
    serializes
}

#[cfg(all(target_os = "linux", not(test)))]
fn profile_serializes_writes(file: &File) -> bool {
    crate::fsops::profile(file).serialized_writes
}

/// Tests serialize on every filesystem, so the gate itself is exercised
/// wherever they run; the profile's choice is tested with the profiles.
#[cfg(test)]
fn profile_serializes_writes(_file: &File) -> bool {
    true
}

/// All descriptors of a held output share this token, even across connections.
pub(crate) type InUse = std::sync::Arc<FileWrites>;

/// The size declared for a file now, whoever declared it: one for each inode,
/// whatever name, copy ID or connection led to it. A restricted receiver keeps
/// old contents and its sender's apart with it, in units of
/// `proto::MIN_HASH_BLOCK_BYTES`. What writes whole units of the file shares it,
/// and stays within the size. What changes the file's length, or writes or
/// hashes its last bytes, short of a whole unit, holds it alone.
#[derive(Debug, Default)]
pub(crate) struct Length(RwLock<Declared>);

#[derive(Debug, Default)]
pub(crate) struct Declared {
    pub(crate) size: u64,
    /// The end, inside a unit, that the sender last wrote, once it has.
    pub(crate) written_end: Option<u64>,
}

impl Declared {
    /// Another write of the file begins, `size` bytes long.
    pub(crate) fn declare(&mut self, size: u64) {
        *self = Self {
            size,
            ..Self::default()
        };
    }
}

impl Length {
    pub(crate) fn shared(&self) -> std::sync::RwLockReadGuard<'_, Declared> {
        self.0
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn alone(&self) -> std::sync::RwLockWriteGuard<'_, Declared> {
        self.0
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
thread_local! {
    /// Every file this thread asks about has one inode number, as two files
    /// can on CephFS with `ino32`.
    pub(crate) static INODES_COLLIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

static KEEPS_LENGTHS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Keep the lengths of held files from now on: this process serves a restricted
/// receiver.
pub(crate) fn keep_lengths() {
    KEEPS_LENGTHS.store(true, std::sync::atomic::Ordering::Release);
}

pub(crate) fn keeps_lengths() -> bool {
    KEEPS_LENGTHS.load(std::sync::atomic::Ordering::Acquire)
}

/// The length of `file`, whose metadata is `known` if that was read already.
pub(crate) fn length_of(file: &File, known: Option<&std::fs::Metadata>) -> io::Result<Arc<Length>> {
    static LENGTHS: OnceLock<Mutex<ByInode<Length>>> = OnceLock::new();
    let key = match known {
        Some(known) => (known.dev(), known.ino()),
        None => file.metadata().map(|now| (now.dev(), now.ino()))?,
    };
    #[cfg(test)]
    let key = if INODES_COLLIDE.get() { (0, 0) } else { key };
    Ok(LENGTHS
        .get_or_init(|| Mutex::new(ByInode::new()))
        .lock()
        .unwrap()
        .gate(key))
}

/// The last byte of a file written in place at its final name. Its range is written
/// without it, and only `Finalize` adds it. Until then the file is too short, so a
/// later copy can't take what an interrupted one leaves for complete, not even by its
/// size alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LastByte {
    /// The range that ends with it has not been written.
    Awaited,
    Data(u8),
    /// It is in a hole.
    Hole,
}

#[derive(Debug, Default)]
pub(crate) struct FileWrites {
    /// The held file's length, which stays the one others find by its inode
    /// for as long as any connection caches the file.
    length: OnceLock<Arc<Length>>,
    /// The first error that a write to the file or closing one of its descriptors
    /// reported.
    error: Mutex<Option<i32>>,
    /// Set while the file lacks its last byte.
    last_byte: Mutex<Option<LastByte>>,
    #[cfg(target_os = "macos")]
    growth: OnceLock<Box<crate::sparse::Growth>>,
}

impl FileWrites {
    /// Close `file`, a descriptor of the file, and return the first error that
    /// closing one of them ever reported. One descriptor is closed at a time, so
    /// that none finds nothing to report while another is still being told.
    pub(crate) fn close(&self, file: File) -> io::Result<()> {
        let mut first = self
            .error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Err(error) = close(file) {
            first.get_or_insert(error.raw_os_error().unwrap_or(libc::EIO));
        }
        first.map_or(Ok(()), |error| Err(io::Error::from_raw_os_error(error)))
    }

    /// Hold a file with this `length`, declared `size` bytes long.
    pub(crate) fn declare(&self, length: Arc<Length>, size: u64) {
        length.alone().declare(size);
        self.keep(length);
    }

    /// Hold a file again whose `length` stays as another copy may have declared
    /// it since.
    pub(crate) fn keep(&self, length: Arc<Length>) {
        let _ = self.length.set(length);
    }

    /// A write to the file failed. NFS and others can mean an earlier one by that,
    /// and tell it only once. The answer can be lost with its connection, and only
    /// this write be sent again.
    pub(crate) fn failed(&self, error: &io::Error) {
        let mut first = self
            .error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        first.get_or_insert(error.raw_os_error().unwrap_or(libc::EIO));
    }

    /// The first error that a write to the file or closing one of its descriptors ever
    /// reported.
    pub(crate) fn closed(&self) -> io::Result<()> {
        let first = self
            .error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        first.map_or(Ok(()), |error| Err(io::Error::from_raw_os_error(error)))
    }

    pub(crate) fn last_byte(&self) -> Option<LastByte> {
        *self
            .last_byte
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn set_last_byte(&self, last: Option<LastByte>) {
        *self
            .last_byte
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = last;
    }

    pub(crate) fn redeclare_length(&self, size: u64) {
        if let Some(length) = self.length() {
            length.alone().declare(size);
        }
    }

    pub(crate) fn length(&self) -> Option<&Length> {
        self.length.get().map(Arc::as_ref)
    }
}

#[cfg(target_os = "macos")]
impl FileWrites {
    pub(crate) fn growing(&self) {
        self.growth.get_or_init(Default::default);
    }

    pub(crate) fn redeclare(&self) {
        if let Some(growth) = self.growth.get() {
            growth.reset();
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How many of this thread's next closes report an error.
    pub(crate) static FAIL_CLOSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Close `file` and return what that reports.
pub(crate) fn close(file: File) -> io::Result<()> {
    use std::os::fd::IntoRawFd;
    #[cfg(debug_assertions)]
    let test_error = first_close_error_for_test(&file);
    // SAFETY: into_raw_fd transfers ownership. Close exactly once: retrying an
    // interrupted close can close a descriptor reused by another thread.
    if unsafe { libc::close(file.into_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(debug_assertions)]
    if let Some(error) = test_error {
        return Err(error);
    }
    Ok(())
}

/// As NFS, which tells the failure of one write to a later one, and only once: the
/// first write at `SYQ_TEST_FAIL_ONE_WRITE_AT` fails.
#[cfg(debug_assertions)]
pub(crate) fn write_error_for_test(offset: u64) -> io::Result<()> {
    static TOLD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let at = std::env::var("SYQ_TEST_FAIL_ONE_WRITE_AT").ok();
    if at.is_some_and(|at| at == offset.to_string())
        && !TOLD.swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    Ok(())
}

/// As a FUSE filesystem that could not store what was written: the first close of
/// each file longer than `SYQ_TEST_FAIL_FIRST_CLOSE` bytes reports it, and no
/// later one does.
#[cfg(debug_assertions)]
fn first_close_error_for_test(file: &File) -> Option<io::Error> {
    #[cfg(test)]
    if let Some(left) = FAIL_CLOSES.get().checked_sub(1) {
        FAIL_CLOSES.set(left);
        return Some(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    use std::collections::HashSet;
    static REPORTED: OnceLock<Mutex<HashSet<(u64, u64)>>> = OnceLock::new();
    let longer_than: u64 = std::env::var("SYQ_TEST_FAIL_FIRST_CLOSE")
        .ok()?
        .parse()
        .ok()?;
    let metadata = file.metadata().ok()?;
    let first = metadata.len() > longer_than
        && REPORTED
            .get_or_init(Default::default)
            .lock()
            .unwrap()
            .insert((metadata.dev(), metadata.ino()));
    first.then(|| io::Error::from_raw_os_error(libc::ENOSPC))
}

/// A descriptor of a file the receiver writes for a copy, or of any it caches.
/// SMB, FUSE and other filesystems report that a write failed when a descriptor
/// is next closed, whichever that is, and then no more. So whatever closes one
/// of a held file, its error stays with the file, and Finalize finds it there
/// (`FileWrites::close`). Only what a program that syq starts is told, as it
/// closes the descriptors it got, is lost.
#[derive(Debug)]
pub(crate) struct HeldFile {
    /// Taken only when it is closed.
    file: Option<File>,
    writes: Option<InUse>,
}

/// A file that nothing was written to through another descriptor yet.
impl From<File> for HeldFile {
    fn from(file: File) -> Self {
        Self {
            file: Some(file),
            writes: Some(InUse::default()),
        }
    }
}

impl HeldFile {
    /// Another descriptor of the file, which counts as a use of it too.
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: Some(File::try_clone(self)?),
            writes: self.writes.clone(),
        })
    }

    pub(crate) fn writes(&self) -> Option<&InUse> {
        self.writes.as_ref()
    }

    /// The descriptor alone, for a caller that closes it itself.
    pub(crate) fn into_file(mut self) -> File {
        self.file.take().expect("the descriptor is open")
    }

    /// Close it, and return the first error that closing a descriptor of the
    /// file ever reported.
    #[cfg(not(target_os = "macos"))]
    pub(crate) fn close(mut self) -> io::Result<()> {
        self.close_once()
    }

    fn close_once(&mut self) -> io::Result<()> {
        match (self.file.take(), &self.writes) {
            (Some(file), Some(writes)) => writes.close(file),
            (Some(file), None) => close(file),
            (None, _) => Ok(()),
        }
    }
}

impl std::ops::Deref for HeldFile {
    type Target = File;

    fn deref(&self) -> &File {
        self.file.as_ref().expect("the descriptor is open")
    }
}

impl std::ops::DerefMut for HeldFile {
    fn deref_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("the descriptor is open")
    }
}

impl Drop for HeldFile {
    fn drop(&mut self) {
        let _ = self.close_once();
    }
}

pub(crate) struct CachedFile {
    /// For a file the receiver holds for a copy, with a share of its use count,
    /// which keeps it held while this descriptor is cached.
    file: HeldFile,
    /// The file's write gate, or `None` where writes are not serialized.
    #[cfg(any(target_os = "linux", test))]
    gate: OnceLock<Option<Arc<Mutex<()>>>>,
    /// For a held file, the size declared for it (`fsops::stages`).
    declared: Option<u64>,
    source_extents: crate::sparse::SourceExtents,
    dense_holes: OnceLock<crate::sparse::HoleWrite>,
    #[cfg(target_os = "linux")]
    stage_fs: OnceLock<Option<u32>>,
}

impl CachedFile {
    pub(crate) fn new(file: File) -> Self {
        Self::with(HeldFile {
            file: Some(file),
            writes: None,
        })
    }

    fn with(file: HeldFile) -> Self {
        Self {
            file,
            #[cfg(any(target_os = "linux", test))]
            gate: OnceLock::new(),
            declared: None,
            source_extents: Default::default(),
            dense_holes: OnceLock::new(),
            #[cfg(target_os = "linux")]
            stage_fs: OnceLock::new(),
        }
    }

    pub(crate) fn source_extents(
        &mut self,
        off: u64,
        end: u64,
    ) -> io::Result<crate::sparse::ExtentScan> {
        self.source_extents.scan(&self.file, off, end)
    }

    /// A descriptor of a file the receiver holds, `declared` bytes long,
    /// with a share of its use count.
    pub(crate) fn held(file: HeldFile, declared: u64) -> Self {
        Self {
            declared: Some(declared),
            ..Self::with(file)
        }
    }

    /// The size declared for a held file, which no write may go past.
    pub(crate) fn declared(&self) -> Option<u64> {
        self.declared
    }

    /// The length of a held file.
    pub(crate) fn length(&self) -> Option<&Length> {
        self.file.writes().and_then(|writes| writes.length())
    }

    pub(crate) fn file(&self) -> &HeldFile {
        &self.file
    }

    /// Leave the holes of a source as holes from now on, where the filesystem can.
    pub(crate) fn keep_holes(&self) {
        self.dense_holes
            .get_or_init(|| crate::sparse::HoleWrite::keep(&self.file));
    }

    #[cfg(any(target_os = "linux", test))]
    fn write_gate(&self) -> io::Result<Option<&Arc<Mutex<()>>>> {
        if let Some(gate) = self.gate.get() {
            return Ok(gate.as_ref());
        }
        static GATES: OnceLock<Mutex<Registry>> = OnceLock::new();
        // The open descriptor pins this inode for the lifetime of the cached gate.
        // Register lazily so reads and native copies do not pay for a write gate.
        let metadata = self.file.metadata()?;
        let gate = serializes_range_writes(&self.file, metadata.dev()).then(|| {
            GATES
                .get_or_init(|| Mutex::new(Registry::new()))
                .lock()
                .unwrap()
                .gate((metadata.dev(), metadata.ino()))
        });
        Ok(self.gate.get_or_init(|| gate).as_ref())
    }

    pub(crate) fn write_range_at(&self, data: &[u8], offset: u64, sparse: bool) -> io::Result<()> {
        // Scanned for zeros before the gate is taken, so that other workers'
        // writes to this file wait only for requests.
        let planned = if sparse {
            Some(crate::sparse::plan(&self.file, data, offset, true)?)
        } else {
            None
        };
        // Tests exercise serialization on every Unix host; production enables it
        // only on Linux, where its performance has been measured.
        #[cfg(any(target_os = "linux", test))]
        let gate = self.write_gate()?;
        #[cfg(any(target_os = "linux", test))]
        let _writer = gate.map(|gate| gate.lock().unwrap());
        self.write_request(
            crate::sparse::HoleWrite::Punch,
            offset,
            data.len() as u64,
            |writer| match planned {
                Some(planned) => writer.write_plan(&planned).map(drop),
                None => writer.write_data(data, offset),
            },
        )
    }

    fn write_request<T>(
        &self,
        mode: crate::sparse::HoleWrite,
        _offset: u64,
        _len: u64,
        apply: impl FnOnce(&mut crate::sparse::RangeWriter<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut writer = mode.writer(&self.file);
        #[cfg(target_os = "macos")]
        // A different connection can send dense data into a formerly sparse
        // range. It must withdraw any remembered hole before writing too.
        if let Some(growth) = self.file.writes().and_then(|held| held.growth.get()) {
            let end = _offset
                .checked_add(_len)
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
            return growth.write(&mut writer, _offset..end, apply);
        }
        apply(&mut writer)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn stage_fs(&self) -> Option<u32> {
        *self.stage_fs.get_or_init(|| {
            crate::fsops::file_system_of(&*self.file)
                .ok()
                .map(|fs| fs.magic())
        })
    }

    /// Count data and explicit zero writes, excluding gaps cleared by allocation.
    /// With `whole_units`, as for a restricted receiver, each unit
    /// (`proto::MIN_HASH_BLOCK_BYTES`) changes in one request, so that it never
    /// holds old bytes beside new ones in between. The range starts with one, and
    /// is not `sparse`.
    pub(crate) fn write_sparse_range_at(
        &self,
        offset: u64,
        len: u64,
        extents: &[crate::proto::SparseExtent],
        sparse: bool,
        _inplace: bool,
        whole_units: bool,
    ) -> io::Result<u64> {
        debug_assert!(!(sparse && whole_units));
        offset
            .checked_add(len)
            .filter(|end| *end <= i64::MAX as u64)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
        // Scan data extents for zero blocks before taking the write gate.
        let planned = if sparse {
            let mut plans = Vec::with_capacity(extents.len());
            for extent in extents {
                plans.push(crate::sparse::plan(
                    &self.file,
                    &extent.data,
                    offset + u64::from(extent.off),
                    true,
                )?);
            }
            Some(plans)
        } else {
            None
        };
        #[cfg(any(target_os = "linux", test))]
        let gate = self.write_gate()?;
        #[cfg(any(target_os = "linux", test))]
        let _writer = gate.map(|gate| gate.lock().unwrap());
        let hole_mode = if sparse {
            crate::sparse::HoleWrite::Punch
        } else {
            *self
                .dense_holes
                .get_or_init(|| crate::sparse::HoleWrite::dense(&self.file))
        };
        // This request replaces its entire range. On a stage an XFS
        // receiver can clear and allocate all the gaps at once before
        // writing the data. In-place copies only clear the actual gaps.
        #[cfg(target_os = "linux")]
        if len != 0
            && clear_staged_range(hole_mode, _inplace, || {
                crate::fsops::fallocate_at(
                    &self.file,
                    libc::FALLOC_FL_ZERO_RANGE,
                    offset as i64,
                    len as i64,
                )
            })?
        {
            let mut dirty = 0;
            for extent in extents {
                dirty += extent.data.len() as u64;
                self.file
                    .write_all_at(&extent.data, offset + u64::from(extent.off))?;
            }
            return Ok(dirty);
        }
        let grown = whole_units.then(|| crate::proto::whole_unit_extents(len, extents));
        let extents = grown.as_deref().unwrap_or(extents);
        self.write_request(hole_mode, offset, len, |writer| {
            let mut dirty = 0;
            let mut cursor = 0u64;
            for (index, extent) in extents.iter().enumerate() {
                let start = u64::from(extent.off);
                if start > cursor {
                    dirty += writer.gap(offset + cursor, start - cursor)?;
                }
                dirty += match &planned {
                    Some(plans) => writer.write_plan(&plans[index])?,
                    None => {
                        writer.write_data(&extent.data, offset + start)?;
                        extent.data.len() as u64
                    }
                };
                cursor = start + extent.data.len() as u64;
            }
            if cursor < len {
                let filled = writer.gap(offset + cursor, len - cursor)?;
                if filled == 0 && matches!(hole_mode, crate::sparse::HoleWrite::Keep { .. }) {
                    writer.reach(offset + len)?;
                }
                dirty += filled;
            }
            Ok(dirty)
        })
    }
}

#[cfg(target_os = "linux")]
fn clear_staged_range(
    mode: crate::sparse::HoleWrite,
    inplace: bool,
    clear: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    if inplace || !matches!(mode, crate::sparse::HoleWrite::AllocateZeros { xfs: true }) {
        return Ok(false);
    }
    match clear() {
        Ok(()) => Ok(true),
        Err(e) if crate::sparse::extent_unsupported(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[cfg(target_os = "macos")]
    #[test]
    fn a_dense_retry_on_another_connection_invalidates_a_remembered_hole() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let file = File::create(&path).unwrap();
        let file = HeldFile::from(file);
        file.writes().unwrap().growing();
        let end = 64 << 10;
        let sparse = CachedFile::held(file.try_clone().unwrap(), end + 4);
        let dense = CachedFile::held(file, end + 4);
        sparse
            .write_sparse_range_at(0, end, &[], true, true, false)
            .unwrap();
        dense.write_range_at(b"data", 0, false).unwrap();
        sparse.write_range_at(b"tail", end, true).unwrap();
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(&bytes[..4], b"data");
        assert_eq!(&bytes[end as usize..], b"tail");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn growing_across_a_scanned_or_transmitted_hole_keeps_it_sparse() {
        use crate::proto::SparseExtent;
        use std::os::unix::fs::MetadataExt;

        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let end = 2 * 1024 * 1024;
        let mut expected = vec![0; end + 4];
        expected[..4].copy_from_slice(b"head");
        expected[end..].copy_from_slice(b"tail");
        for shape in ["scanned", "wire", "mixed"] {
            for old_len in [4, end / 2, end, end + 1] {
                let file = File::create(&path).unwrap();
                file.write_all_at(&vec![1; old_len], 0).unwrap();
                file.write_all_at(b"head", 0).unwrap();
                let writer = CachedFile::new(file);
                if shape != "scanned" {
                    let mut extents = Vec::new();
                    if shape == "mixed" {
                        extents.push(SparseExtent {
                            off: (end / 2 - 4) as u32,
                            data: vec![0; 4096],
                        });
                    }
                    extents.push(SparseExtent {
                        off: (end - 4) as u32,
                        data: b"tail".to_vec(),
                    });
                    writer
                        .write_sparse_range_at(4, end as u64, &extents, true, true, false)
                        .unwrap();
                } else {
                    writer.write_range_at(&expected[4..], 4, true).unwrap();
                }
                writer.file().sync_all().unwrap();
                let meta = writer.file().metadata().unwrap();
                assert!(std::fs::read(&path).unwrap() == expected);
                assert!(
                    meta.blocks() * 512 < meta.len() / 4,
                    "{shape} old_len={old_len}"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_dense_xfs_stage_can_clear_a_whole_range() {
        use crate::sparse::HoleWrite::{AllocateZeros, Punch, WriteZeros};
        let xfs = AllocateZeros { xfs: true };
        for (mode, inplace) in [
            (Punch, false),
            (WriteZeros, false),
            (AllocateZeros { xfs: false }, false),
            (xfs, true),
        ] {
            assert!(
                !clear_staged_range(mode, inplace, || panic!("unexpected allocation")).unwrap()
            );
        }
        assert!(clear_staged_range(xfs, false, || Ok(())).unwrap());
        let fail =
            |code| clear_staged_range(xfs, false, || Err(io::Error::from_raw_os_error(code)));
        assert!(!fail(libc::EOPNOTSUPP).unwrap());
        assert_eq!(
            fail(libc::ENOSPC).unwrap_err().raw_os_error(),
            Some(libc::ENOSPC)
        );
    }

    /// Between two requests of a restricted receiver's write, no unit holds old
    /// bytes beside new ones, and the same write made again changes nothing.
    #[test]
    fn whole_units_change_in_one_request() {
        use crate::proto::SparseExtent;
        use crate::sparse::{HoleWrite, BEFORE_REQUEST};
        use std::cell::Cell;
        use std::rc::Rc;
        const UNIT: usize = crate::proto::MIN_HASH_BLOCK_BYTES as usize;
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("data");
        let extent = |off: usize, end: usize| SparseExtent {
            off: off as u32,
            data: vec![1; end - off],
        };
        let modes = [HoleWrite::WriteZeros].into_iter();
        #[cfg(target_os = "linux")]
        let modes = modes.chain([false, true].map(|xfs| HoleWrite::AllocateZeros { xfs }));
        let mut mixed_otherwise = 0;
        // The range starts at the second unit, and ends with one or inside one.
        for (mode, in_place, len) in modes
            .flat_map(|mode| [(mode, false), (mode, true)])
            .flat_map(|(mode, at)| [(mode, at, 4 * UNIT), (mode, at, 4 * UNIT - 5000)])
        {
            #[cfg(target_os = "linux")]
            if !in_place && matches!(mode, HoleWrite::AllocateZeros { xfs: true }) {
                // Such a stage is cleared as a whole first (`clear_staged_range`).
                continue;
            }
            let mut holes = extent(0, len);
            holes.data[4096..UNIT + 8192].fill(0);
            holes.data[3 * UNIT..].fill(0);
            let shapes = [
                vec![],
                vec![extent(4096, 4196)],
                vec![
                    extent(0, 1),
                    extent(3, 10),
                    extent(UNIT + 8192, 2 * UNIT + 1),
                ],
                vec![extent(4096, len)],
                vec![holes],
            ];
            for (shape, extents) in shapes.iter().enumerate() {
                for whole_units in [false, true] {
                    let case = format!("{in_place} {len} {shape} {whole_units}");
                    // The first unit stays as it is.
                    let mut expected = vec![9u8; UNIT + len];
                    std::fs::write(&path, &expected).unwrap();
                    expected[UNIT..].fill(0);
                    for extent in extents {
                        let at = UNIT + extent.off as usize;
                        expected[at..at + extent.data.len()].copy_from_slice(&extent.data);
                    }
                    let file = File::options().read(true).write(true).open(&path).unwrap();
                    let file = CachedFile::new(file);
                    assert!(file.dense_holes.set(mode).is_ok());
                    let write = || {
                        let (off, len) = (UNIT as u64, len as u64);
                        file.write_sparse_range_at(off, len, extents, false, in_place, whole_units)
                            .unwrap();
                        assert!(std::fs::read(&path).unwrap() == expected, "{case}");
                    };
                    let mixed = Rc::new(Cell::new(false));
                    let (seen, read) = (mixed.clone(), path.clone());
                    BEFORE_REQUEST.set(Some(Box::new(move || {
                        let now = std::fs::read(&read).unwrap();
                        let mixes = now
                            .chunks(UNIT)
                            .any(|unit| unit.contains(&9) && unit.iter().any(|byte| *byte != 9));
                        seen.set(seen.get() || mixes);
                    })));
                    write();
                    if !whole_units {
                        BEFORE_REQUEST.set(None);
                        mixed_otherwise += u32::from(mixed.get());
                        continue;
                    }
                    assert!(!mixed.get(), "{case}");
                    let (read, right) = (path.clone(), expected.clone());
                    BEFORE_REQUEST.set(Some(Box::new(move || {
                        assert!(std::fs::read(&read).unwrap() == right);
                    })));
                    write();
                    BEFORE_REQUEST.set(None);
                }
            }
        }
        // The check sees what it looks for.
        assert!(mixed_otherwise > 6, "{mixed_otherwise}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dense_sparse_requests_replace_just_the_selected_interval() {
        use crate::proto::SparseExtent;
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("data");
        let offset = 2759;
        let len = 128 << 10;
        let extents = [
            SparseExtent {
                off: 37,
                data: vec![3; 1024],
            },
            SparseExtent {
                off: 1061,
                data: vec![2; 6000],
            },
            SparseExtent {
                off: 90_201,
                data: vec![1; 22_001],
            },
        ];
        for inplace in [false, true] {
            for parts in [&extents[..], &extents[..1], &extents[..0]] {
                let mut expected = vec![6; 2 * len];
                std::fs::write(&path, &expected).unwrap();
                let writer = CachedFile::new(File::options().write(true).open(&path).unwrap());
                assert!(writer
                    .dense_holes
                    .set(crate::sparse::HoleWrite::AllocateZeros { xfs: true })
                    .is_ok());
                let written = writer
                    .write_sparse_range_at(offset as u64, len as u64, parts, false, inplace, false)
                    .unwrap();
                // Unsupported zero-range calls fall back to writing each gap.
                if inplace {
                    assert_eq!(written, len as u64);
                } else {
                    let data = parts.iter().map(|e| e.data.len() as u64).sum::<u64>();
                    assert!(written == len as u64 || written == data);
                }
                expected[offset..offset + len].fill(0);
                for e in parts {
                    let start = offset + e.off as usize;
                    expected[start..start + e.data.len()].copy_from_slice(&e.data);
                }
                let actual = std::fs::read(&path).unwrap();
                assert!(
                    actual == expected,
                    "inplace={inplace}, spans={}",
                    parts.len()
                );
            }
        }
    }

    #[test]
    fn a_kept_hole_replaces_old_bytes_and_reaches_the_end() {
        use crate::proto::SparseExtent;
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("data");
        let (offset, len) = (2759, 300_001);
        let extents = [(100, 1500), (200_003, 10)].map(|(off, len)| SparseExtent {
            off,
            data: vec![3; len],
        });
        for old_len in [0, 1, offset, 150_000, offset + len, 400_000] {
            for parts in [&extents[..], &extents[..1], &extents[..0]] {
                for (errno, least) in [
                    (None, 0),
                    (None, 150_000),
                    (Some(libc::EOPNOTSUPP), 0),
                    (Some(libc::ENOSPC), 0),
                ] {
                    // A filesystem without holes, or without room to make one.
                    #[cfg(target_os = "linux")]
                    crate::fsops::FALLOCATE_ERRNO.set(errno);
                    let mut expected = vec![6; old_len];
                    std::fs::write(&path, &expected).unwrap();
                    let writer = CachedFile::new(File::options().write(true).open(&path).unwrap());
                    let keep = crate::sparse::HoleWrite::Keep { least };
                    assert!(writer.dense_holes.set(keep).is_ok());
                    writer
                        .write_sparse_range_at(offset as u64, len as u64, parts, false, true, false)
                        .unwrap();
                    expected.resize(old_len.max(offset + len), 0);
                    expected[offset..offset + len].fill(0);
                    for part in parts {
                        let start = offset + part.off as usize;
                        expected[start..start + part.data.len()].copy_from_slice(&part.data);
                    }
                    let actual = std::fs::read(&path).unwrap();
                    assert!(
                        actual == expected,
                        "{old_len} {} {errno:?} {least}",
                        parts.len()
                    );
                }
            }
        }
        #[cfg(target_os = "linux")]
        crate::fsops::FALLOCATE_ERRNO.set(None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn directory_batches_share_only_the_same_directory_and_release_idle_gates() {
        let first = directory_batch(43, 82);
        let other_writer = directory_batch(43, 82);
        let nested = directory_batch(43, 83);
        let another_device = directory_batch(44, 82);
        let idle = Arc::downgrade(&first);
        {
            let _writing = first.lock().unwrap();
            assert!(matches!(
                other_writer.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            assert!(nested.try_lock().is_ok());
            assert!(another_device.try_lock().is_ok());
        }
        assert!(other_writer.try_lock().is_ok());
        drop((first, other_writer));
        assert!(idle.upgrade().is_none());
    }

    #[test]
    fn registry_sweeps_leave_room_for_live_gates_and_reclaim_idle_entries() {
        let mut registry = Registry::new();
        let live: Vec<_> = (0..1025).map(|i| registry.gate((1, i))).collect();
        let last = registry.gate((1, 1025));
        assert_eq!(registry.sweep_at, 2050);
        drop(last);
        registry.gate((1, 1026));
        // This dead entry survives until the next scheduled sweep, proving
        // registrations above 1024 do not each scan the live registry.
        assert!(registry.gates.contains_key(&(1, 1025)));
        assert!(Arc::ptr_eq(&live[0], &registry.gate((1, 0))));
        drop(live);
        for i in 1027..2052 {
            registry.gate((1, i));
        }
        assert_eq!(registry.sweep_at, 1024);
        assert_eq!(registry.gates.len(), 1);
    }

    #[test]
    fn concurrent_opens_and_hardlinks_share_one_writer() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        File::create(&path).unwrap();
        let alias = dir.path().join("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        let active = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for i in 0..16 {
                let path = if i % 2 == 0 { &path } else { &alias };
                let active = &active;
                scope.spawn(move || {
                    let file = CachedFile::new(File::options().write(true).open(path).unwrap());
                    for _ in 0..32 {
                        let gate = file.write_gate().unwrap().unwrap();
                        let _writer = gate.lock().unwrap();
                        assert_eq!(active.fetch_add(1, Ordering::SeqCst), 0);
                        std::thread::yield_now();
                        file.file().write_all_at(&[i as u8], i).unwrap();
                        assert_eq!(active.fetch_sub(1, Ordering::SeqCst), 1);
                    }
                });
            }
        });
        assert_eq!(std::fs::read(path).unwrap(), (0u8..16).collect::<Vec<_>>());
    }

    #[test]
    fn cached_gate_tracks_open_inode_across_path_replacement_and_reopening() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let alias = dir.path().join("alias");
        let original = CachedFile::new(File::create(&path).unwrap());
        original.write_range_at(b"old", 0, false).unwrap();
        let gate = Arc::downgrade(original.write_gate().unwrap().unwrap());
        std::fs::hard_link(&path, &alias).unwrap();
        let other = CachedFile::new(File::options().write(true).open(&alias).unwrap());
        assert!(Arc::ptr_eq(
            original.write_gate().unwrap().unwrap(),
            other.write_gate().unwrap().unwrap()
        ));

        std::fs::remove_file(&path).unwrap();
        let replacement = CachedFile::new(File::create(&path).unwrap());
        assert!(!Arc::ptr_eq(
            original.write_gate().unwrap().unwrap(),
            replacement.write_gate().unwrap().unwrap()
        ));
        original.write_range_at(b"OLD", 0, false).unwrap();
        replacement.write_range_at(b"new", 0, false).unwrap();
        assert_eq!(std::fs::read(&alias).unwrap(), b"OLD");
        assert_eq!(std::fs::read(&path).unwrap(), b"new");

        // Evicting one worker's descriptor must not split the remaining gate.
        drop(original);
        let reopened = CachedFile::new(File::options().write(true).open(&alias).unwrap());
        assert!(Arc::ptr_eq(
            other.write_gate().unwrap().unwrap(),
            reopened.write_gate().unwrap().unwrap()
        ));
        drop(other);
        drop(reopened);
        assert!(gate.upgrade().is_none());
    }

    #[test]
    fn concurrent_sparse_ranges_of_one_file_land_whole_and_punch_old_bytes() {
        // Workers write interleaved ranges of one file, half of each range
        // zeros over old bytes: each range lands whole, its zero blocks
        // cleared, whatever order the workers run in.
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        let range = 64 * 1024;
        let workers = 8;
        let rounds = 4;
        std::fs::write(&path, vec![0xa5; range * workers * rounds]).unwrap();
        std::thread::scope(|scope| {
            for worker in 0..workers {
                let path = &path;
                scope.spawn(move || {
                    let file = CachedFile::new(File::options().write(true).open(path).unwrap());
                    for round in 0..rounds {
                        let index = round * workers + worker;
                        let mut data = vec![0; range];
                        data[..range / 2].fill(index as u8 + 1);
                        file.write_range_at(&data, (index * range) as u64, true)
                            .unwrap();
                    }
                });
            }
        });
        let written = std::fs::read(&path).unwrap();
        for (index, chunk) in written.chunks(range).enumerate() {
            assert!(chunk[..range / 2]
                .iter()
                .all(|byte| *byte == index as u8 + 1));
            assert!(chunk[range / 2..].iter().all(|byte| *byte == 0), "{index}");
        }
    }

    #[test]
    fn a_sparse_write_makes_no_request_while_another_holds_the_gate() {
        // The zero scan runs before the gate is taken, but the hole punch
        // it plans waits for the gate like any write.
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, vec![1; 8192]).unwrap();
        let holder = CachedFile::new(File::options().write(true).open(&path).unwrap());
        let writer = CachedFile::new(File::options().write(true).open(&path).unwrap());
        let gate = holder.write_gate().unwrap().unwrap().clone();
        let held = gate.lock().unwrap();
        std::thread::scope(|scope| {
            let writing = scope.spawn(|| writer.write_range_at(&[0; 8192], 0, true));
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(!writing.is_finished());
            assert_eq!(std::fs::read(&path).unwrap(), vec![1; 8192]);
            drop(held);
            writing.join().unwrap().unwrap();
        });
        assert_eq!(std::fs::read(&path).unwrap(), vec![0; 8192]);
    }

    #[test]
    fn unrelated_files_progress_and_write_errors_release_the_gate() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("first");
        let first = CachedFile::new(File::create(&path).unwrap());
        let second = CachedFile::new(File::create(dir.path().join("second")).unwrap());
        let first_gate = first.write_gate().unwrap().unwrap();
        let second_gate = second.write_gate().unwrap().unwrap();
        assert!(!Arc::ptr_eq(first_gate, second_gate));
        {
            let _held = first_gate.lock().unwrap();
            second.write_range_at(b"independent", 0, false).unwrap();
        }
        let read_only = CachedFile::new(File::open(path).unwrap());
        assert!(read_only.write_range_at(b"fail", 0, false).is_err());
        assert!(first_gate.try_lock().is_ok());
        first.write_range_at(b"ok", 0, false).unwrap();
    }
}
