//! Small files of one directory are staged together, written, and then
//! published together. Creating and renaming entries is serialized by the
//! kernel for each directory, so a batch takes the directory once for each
//! burst of changes instead of competing for it once per file. File data and
//! inode metadata are written between the two bursts, outside any turn.
//! On Linux FAT and exFAT, small puts instead finish one file before
//! staging the next to limit temporary directory entries.
use super::*;
use crate::write_gate::HeldFile;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

#[cfg(target_os = "linux")]
pub(crate) mod apart;
/// Elsewhere runs stage all files beside their names.
#[cfg(not(target_os = "linux"))]
pub(crate) mod apart {
    use super::*;

    pub(crate) const LEAST: usize = 8;
    pub(crate) const OTHERS: usize = 3;
    pub(crate) const WRITES: usize = PARALLEL_WRITES;

    pub(crate) fn most() -> usize {
        0
    }

    pub(crate) struct Run;

    impl Run {
        pub(crate) fn begin(_: &sidecars::ApartRuns, _: &Root, _: &RelativePath) -> Self {
            Self
        }

        pub(crate) fn step(&self) -> Option<()> {
            None
        }

        pub(crate) fn note(&self, _: usize) {}
    }
}
mod stream;
pub(super) use stream::PatchStream;

pub(super) type SmallOutcome = std::result::Result<Option<(u64, u64)>, WireError>;

// FAT and exFAT look up a name by walking directory entries. Limit
// the temporary names in each directory by staging and publishing
// one small file at a time. Other directories can still make progress.
#[cfg(target_os = "linux")]
fn fat_batch(built: bool, run: &[(usize, RootedTarget)]) -> Option<Arc<Mutex<()>>> {
    if built {
        return None;
    }
    let (_, target) = run.first()?;
    let info = super::partial::fat_directory(&target.root, &target.relative)?;
    Some(crate::write_gate::directory_batch(info.dev(), info.ino()))
}

/// Like CopyLocal, inspect the actual destination directory. A mount
/// below the root may need a different way of copying. Decide before
/// making any stages there.
#[cfg(target_os = "linux")]
fn batches_local_reads(target: &RootedTarget) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_COPY_LOCAL_NFS_SYNC").is_some() {
        return false;
    }
    let Ok(parent) = target.root.resolve_parent(&target.relative) else {
        return false;
    };
    opened_file_system(parent.directory()).is_ok_and(|(_, fs)| {
        let kind = fs_caps::type_facts(fs.file_system_type).kind;
        !fs.network && !fs.synchronous && kind != "overlay" && kind_numbers_files(kind)
    })
}

/// Files one burst stages before it publishes any of them.
const BURST: usize = 64;

// Filesystem servers may have a much lower limit than this process, and FUSE
// may translate their exhaustion to EPERM. Learn only for this process. A
// failed create gets one retry after the staged files have been closed; all
// checks and atomic publication still run on that retry.
const REDUCED: usize = 1 << (usize::BITS - 1);
struct StagingAdmission {
    // The high bit stops new bursts; the other bits count admitted bursts.
    state: AtomicUsize,
    wait: Mutex<()>,
    drained: std::sync::Condvar,
}
impl StagingAdmission {
    const fn new() -> Self {
        Self {
            state: AtomicUsize::new(0),
            wait: Mutex::new(()),
            drained: std::sync::Condvar::new(),
        }
    }
    fn width(&self) -> usize {
        if self.state.load(Ordering::Relaxed) & REDUCED == 0 {
            BURST
        } else {
            1
        }
    }
    fn enter(&self) -> Option<StagingBurst<'_>> {
        // The healthy path does not take a process-wide mutex. Admission and
        // reduction use one atomic so no new burst can slip past a reduction.
        let mut state = self.state.load(Ordering::Relaxed);
        while state & REDUCED == 0 {
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(StagingBurst(self)),
                Err(current) => state = current,
            }
        }
        let mut wait = self.wait.lock().unwrap();
        while self.state.load(Ordering::Acquire) != REDUCED {
            wait = self.drained.wait(wait).unwrap();
        }
        None
    }
    fn reduce(&self) {
        let before = self.state.fetch_or(REDUCED, Ordering::AcqRel);
        if before & REDUCED == 0 && crate::output::debug() {
            crate::output::diagnostic!(
                "syq: reducing small-file staging after descriptor pressure"
            );
        }
    }
}
static STAGING_ADMISSION: StagingAdmission = StagingAdmission::new();
struct StagingBurst<'a>(&'a StagingAdmission);
impl Drop for StagingBurst<'_> {
    fn drop(&mut self) {
        if self.0.state.fetch_sub(1, Ordering::AcqRel) == REDUCED + 1 {
            // Pair with the waiter's condition check to avoid a missed wake.
            let _wait = self.0.wait.lock().unwrap();
            self.0.drained.notify_all();
        }
    }
}

fn retry_stage_open(error: &anyhow::Error, network: impl FnOnce() -> bool) -> bool {
    let errno = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
        .and_then(io::Error::raw_os_error);
    match errno {
        Some(libc::EMFILE | libc::ENFILE) => true,
        // SSHFS can translate the server's EMFILE to EPERM. Inspect only on
        // failure: local permission errors should not shrink future batches.
        Some(libc::EPERM) => network(),
        _ => false,
    }
}
/// Threads a run writes and closes its files on, on a network filesystem.
/// Creating and renaming stay one at a time per directory, so a few threads
/// keep the rest shorter than the creates.
pub(crate) const PARALLEL_WRITES: usize = 8;

/// A small file's private sidecar between its creation and publication.
pub(super) struct SmallStage {
    target: RootedTarget,
    partial: RelativePath,
    label: PathBuf,
    file: HeldFile,
    /// Made as a clone of the file its patch replaces, as macOS clones.
    cloned: bool,
    /// Read right after the sidecar was opened, when an NFS client answers
    /// from the create's reply; it decides the metadata step and gives the
    /// published identity, which a rename does not change.
    created: fs::Metadata,
    /// The file whose mode it takes, when it may keep set-ID bits of that
    /// file's (`FsOps::resolve_publication`).
    pub(super) replaced: Option<Replaced>,
}

impl SmallStage {
    fn verify(&self, expected: &crate::hashing::ExpectedHashes, size: u64) -> Result<()> {
        FsOps::verify_expected_held(
            &self.target.root,
            &self.partial,
            &self.file,
            expected,
            &mut crate::hashing::verification_buffer(size),
        )
    }

    pub(super) fn prepare_publication(&self, meta: &Meta, flags: u8) -> Result<()> {
        check_written_file(
            &self.target.root,
            Some(self.created.dev()),
            &self.file,
            &self.label,
        )?;
        set_meta_written_file_for_publication(
            &self.file,
            meta,
            flags,
            &self.created,
            self.replaced,
        )
        .with_context(|| format!("set metadata {}", self.label.display()))?;
        #[cfg(any(test, debug_assertions))]
        fail_put_small_before_rename_for_test(&self.target.label)?;
        Ok(())
    }

    pub(super) fn publish(
        &self,
        condition: TargetCondition,
        permissions: (Option<&owned::OwnedObjects>, bool, bool),
        siblings: Option<&crate::rooted::SiblingDirectory<'_>>,
    ) -> Result<PublishedStage> {
        publish_partial_rooted(
            &self.target.root,
            &self.partial,
            &self.target.relative,
            siblings,
            &self.file,
            condition,
            permissions,
        )
    }

    pub(super) fn finish(
        self,
        meta: &Meta,
        flags: u8,
        published: PublishedStage,
    ) -> Result<Option<(u64, u64)>> {
        let post_mode = if cfg!(target_os = "macos")
            && meta
                .inode_metadata
                .as_deref()
                .is_some_and(|m| m.macos_acl.is_some())
        {
            with_kept_set_id(&self.file, meta.mode, self.replaced)?
        } else {
            meta.mode
        };
        crate::inode_metadata::finish_publication(
            &self.file,
            meta.inode_metadata.as_deref(),
            post_mode,
        )?;
        let identity = known_identity(&self.created, flags);
        drop(self);
        published.remove()?;
        Ok(identity)
    }

    #[cfg(target_os = "macos")]
    fn register(&self, creation: sidecars::Creation<'_>) {
        creation.register(
            &self.target.root,
            &self.partial,
            (self.created.dev(), self.created.ino()),
            Sidecar::Stage,
        );
    }
}

/// Times how long a run stands in line for its directory and holds it.
struct TurnClock(Option<(Instant, crate::proto::DirectoryTurns)>);

impl TurnClock {
    /// Count the time since the last lap as `part`.
    fn lap(
        &mut self,
        part: impl FnOnce(&mut crate::proto::DirectoryTurns) -> &mut std::time::Duration,
    ) {
        if let Some((since, turns)) = &mut self.0 {
            let now = Instant::now();
            *part(turns) += now - std::mem::replace(since, now);
        }
    }

    /// Leave it out.
    fn skip(&mut self) {
        if let Some((since, _)) = &mut self.0 {
            *since = Instant::now();
        }
    }

    fn turns(self) -> Option<crate::proto::DirectoryTurns> {
        self.0.map(|(_, turns)| turns)
    }
}

/// Threads that the files of a run are written on.
pub(crate) fn small_writers() -> Option<rayon::ThreadPool> {
    crate::resources::optional_pool("syq-small-write", PARALLEL_WRITES)
}

/// Keep each connection's network writes independent of other workers.
fn map_writes<T: Send, R: Send>(
    pool: Option<&rayon::ThreadPool>,
    items: Vec<T>,
    each: impl Fn(T) -> R + Sync + Send,
) -> Vec<R> {
    use rayon::prelude::*;
    match pool.filter(|_| !items.is_empty()) {
        Some(pool) => pool.install(|| items.into_par_iter().map(each).collect()),
        None => items.into_iter().map(each).collect(),
    }
}

#[cfg(test)]
thread_local! {
    /// Fingerprints taken on this thread leave out change times, as
    /// `SYQ_TEST_COARSE_CHANGE_TIMES` does for a process.
    static COARSE_CHANGE_TIMES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Patched files this thread wrote over a clone of the file they replace.
    static CLONED_PATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Runs when a patch's stage holds the clone or copy of the file it
    /// replaces, before the differing blocks are written over it.
    static AFTER_SEEDING: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
    /// Runs when a stage begins its checked copy, once the fingerprint of
    /// the file it copies has been checked.
    #[cfg(target_os = "linux")]
    static BEFORE_CHECKED_COPY: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Record, for tests, what vouched for a compared file of `label`, or for
/// the blocks a stage took from it (`SYQ_TEST_REUSE_GUARDS`).
#[cfg(debug_assertions)]
fn record_reuse_event(event: &str, label: &Path) -> io::Result<()> {
    let name = label.file_name().unwrap_or(label.as_os_str());
    record_test_event(
        "SYQ_TEST_REUSE_GUARDS",
        format_args!("{event} {}", name.to_string_lossy()),
    )
}

/// Run `f` with this thread's fingerprints leaving out change times, as on
/// a filesystem whose change times are too coarse to show a write.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn with_coarse_change_times<R>(f: impl FnOnce() -> R) -> R {
    COARSE_CHANGE_TIMES.set(true);
    let result = f();
    COARSE_CHANGE_TIMES.set(false);
    result
}

/// Descriptors that bursts may hold beyond the one each put needs anyway.
/// Every worker of the process draws on the same allowance, so bursts shrink
/// under a low open-file limit instead of exhausting it.
fn burst_descriptors() -> &'static AtomicUsize {
    static AVAILABLE: OnceLock<AtomicUsize> = OnceLock::new();
    AVAILABLE.get_or_init(|| {
        let limit = nofile_limits().map_or(0, |limits| {
            if limits.rlim_cur == libc::RLIM_INFINITY {
                usize::MAX
            } else {
                usize::try_from(limits.rlim_cur).unwrap_or(usize::MAX)
            }
        });
        AtomicUsize::new(limit / 4)
    })
}

struct ReservedDescriptors(usize);

impl ReservedDescriptors {
    fn up_to(wanted: usize) -> Self {
        let mut granted = 0;
        let _ = burst_descriptors().fetch_update(Ordering::AcqRel, Ordering::Acquire, |free| {
            granted = free.min(wanted);
            Some(free - granted)
        });
        Self(granted)
    }
}

impl Drop for ReservedDescriptors {
    fn drop(&mut self) {
        burst_descriptors().fetch_add(self.0, Ordering::AcqRel);
    }
}

/// The target's name, if it lies in the same directory as `first`.
fn sibling_name<'a>(first: &RootedTarget, other: &'a RootedTarget) -> Option<&'a [u8]> {
    let (directory, _) = first.relative.leaf().ok()?;
    let (other_directory, name) = other.relative.leaf().ok()?;
    (Arc::ptr_eq(&first.root, &other.root) && directory == other_directory).then_some(name)
}

/// A patch reuses at least this much, and half its file, before its stage
/// clones or copies the file it replaces rather than writing every block.
pub(super) const CLONE_MIN_REUSED: u64 = 1 << 20;

/// A stage of at least this many bytes is allocated before it is written,
/// as a whole-file partial is. Otherwise a filesystem with delayed
/// allocation, such as ext4, allocates and writes it back inside the rename
/// that replaces a file with it.
const PREALLOCATE_MIN_STAGE: u64 = 1 << 20;

/// Bytes of a stage's kernel copy made, and then read back and checked, at
/// once (`copy_basis` with checking): little enough that what was just copied is
/// still in the page cache when it is read back.
#[cfg(target_os = "linux")]
const CHECKED_COPY_CHUNK: u64 = 4 << 20;

/// What the receiver does with one patch: keep the file it replaces,
/// update that file in place, or stage it for publication, with the reason
/// when the receiver would not change the file in place.
enum PatchStep<'a> {
    Kept(KeptFile),
    Updated(Option<(u64, u64)>),
    Staged(
        Box<SmallPut>,
        Option<PatchSource<'a>>,
        Option<ReplaceReason>,
    ),
}

/// What keeping a file that a patch reproduces came to (`keep_open_small`).
enum Keep {
    /// Kept, with this identity when the flags ask for it.
    Kept(KeptFile),
    /// It must be replaced, and why when the receiver refused to change its
    /// metadata in place.
    Replace(Option<ReplaceReason>),
}

/// What became of a patch to update in place (`SmallPatch::update_in_place`).
enum Updated {
    /// Its file was updated in place, with this identity when the flags ask
    /// for it.
    InPlace(Option<(u64, u64)>),
    /// The receiver will not update the file in place, for this reason: the
    /// patch is staged, as without the option.
    Refused(ReplaceReason),
    /// The name holds no regular file to update: the patch is staged.
    Absent,
}

/// Write `data` at `off` over old bytes, which zeros must replace too.
fn write_over(file: &File, data: &[u8], off: u64, sparse: bool) -> io::Result<()> {
    if sparse {
        crate::sparse::write_at(file, data, off, true)
    } else {
        file.write_all_at(data, off)
    }
}

/// Write each run of a patch's new blocks into `file` at its offset, over
/// whatever old bytes lie there, calling `each` with its offset and length
/// once it is written. Returns the bytes written. `label` names the file, and
/// `padding` zeros follow the patch's end (`write_padded`).
fn write_new_blocks(
    file: &File,
    patch: &SmallPatch,
    sparse: bool,
    padding: usize,
    label: &Path,
    mut each: impl FnMut(u64, usize) -> Result<()>,
) -> Result<u64> {
    let mut taken = 0;
    let mut index = 0;
    while index < patch.reuse.len() {
        if patch.reuse[index].is_some() {
            index += 1;
            continue;
        }
        let off = index as u64 * patch.block;
        while index < patch.reuse.len() && patch.reuse[index].is_none() {
            index += 1;
        }
        let len = ((index as u64 * patch.block).min(patch.len) - off) as usize;
        let bytes = patch
            .data
            .get(taken..taken + len)
            .context("patch contents end early")?;
        let padding = if index == patch.reuse.len() {
            padding
        } else {
            0
        };
        write_padded(bytes, off, padding, |bytes, off| {
            write_over(file, bytes, off, sparse)
        })
        .with_context(|| format!("write {} @{off}", label.display()))?;
        each(off, len)?;
        taken += len;
    }
    Ok(taken as u64)
}

/// The file a patch reuses blocks of, opened and fingerprinted when the
/// patch arrived, and what vouches for it since its comparison.
pub(super) struct PatchSource<'a> {
    old: File,
    basis: FileFingerprint,
    patch: &'a SmallPatch,
    guard: Option<Guard>,
}

/// What vouches for the blocks a patch reuses of the file it replaces, from
/// the file's comparison to its patch, where a read lease shows every
/// writer of that file (`leases`). A file elsewhere, or smaller than
/// `leases::LEASE_MIN_BYTES`, has none: its fingerprint alone vouches for
/// it, as the documentation says (`integrity-checking.md`).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum Guard {
    /// A lease taken before the file was compared, held until its patch
    /// seeds a stage from it, keeps the file or updates it in place, and the
    /// descriptor it holds.
    Leased {
        lease: leases::ReadLease,
        _descriptor: ReservedDescriptors,
    },
    /// No lease: someone had the file open for writing, this receiver may
    /// not lease a file it does not own, or no descriptor could be spared.
    /// The blocks a stage takes from the file are read back and checked.
    Refused,
}

impl Guard {
    /// The lease, while it holds.
    fn intact_lease(&self) -> Option<&leases::ReadLease> {
        match self {
            Guard::Leased { lease, .. } if lease.intact() => Some(lease),
            _ => None,
        }
    }

    /// Let the guard go, as before this receiver opens its file for writing,
    /// which would break the lease and, opened without blocking, fail, and
    /// say what it showed.
    fn let_go(self) -> Result<Shown> {
        let Guard::Leased { lease, .. } = self else {
            return Ok(Shown::Nothing);
        };
        let shown = if lease.intact() {
            let compared = lease.file().metadata()?;
            Shown::Unwritten(compared.dev(), compared.ino())
        } else {
            Shown::Written
        };
        lease.release();
        Ok(shown)
    }
}

/// What a compared file's guard showed when it was let go.
enum Shown {
    /// No one opened this file (device and inode) for writing, or truncated
    /// it, since it was compared.
    Unwritten(u64, u64),
    /// Someone did.
    Written,
    /// It had no lease.
    Nothing,
}

/// A compared file, as its copy's connections name it: the copy's scope in
/// this process (`stages::new_scope`), the destination root, and the
/// requested path.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct ComparedKey {
    scope: u64,
    root: (u64, u64),
    path: PathBytes,
}

/// A compared file's guard, the connection whose comparison took it, and
/// that comparison's batch.
struct Compared {
    connection: u64,
    batch: u64,
    guard: Guard,
}

/// The guards of the files each connection's current batch of groups
/// compared. Every connection of a copy runs in this process (`stages`), so
/// a patch another worker streams on its own connection
/// (`transfer::small_compare`) finds the guard its file's comparison took.
fn compared_guards() -> std::sync::MutexGuard<'static, HashMap<ComparedKey, Compared>> {
    static GUARDS: OnceLock<Mutex<HashMap<ComparedKey, Compared>>> = OnceLock::new();
    GUARDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The guards one connection's current batch of groups took, each until a
/// patch uses it. The connection's next batch, or its end, drops those
/// left: files no patch came for.
pub(super) struct ComparedFiles {
    connection: u64,
    batch: u64,
    keys: Vec<ComparedKey>,
}

impl Default for ComparedFiles {
    fn default() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            connection: NEXT.fetch_add(1, Ordering::Relaxed),
            batch: 0,
            keys: Vec::new(),
        }
    }
}

impl Drop for ComparedFiles {
    fn drop(&mut self) {
        self.release();
    }
}

impl ComparedFiles {
    fn begin_batch(&mut self, batch: u64) {
        if batch != self.batch {
            self.release();
            self.batch = batch;
        }
    }

    /// Drop the guards this connection took that no patch used.
    fn release(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        let released: Vec<Compared> = {
            let mut guards = compared_guards();
            self.keys
                .drain(..)
                .filter_map(|key| {
                    let ours = guards
                        .get(&key)
                        .is_some_and(|compared| compared.connection == self.connection);
                    ours.then(|| guards.remove(&key)).flatten()
                })
                .collect()
        };
        drop(released);
    }

    /// Keep `guard` for the file at `key`, compared in this connection's
    /// current batch. A guard an earlier comparison left for the same file
    /// is dropped.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn insert(&mut self, key: ComparedKey, guard: Guard) {
        let replaced = compared_guards().insert(
            key.clone(),
            Compared {
                connection: self.connection,
                batch: self.batch,
                guard,
            },
        );
        self.keys.push(key);
        drop(replaced);
    }

    /// The guard this connection's current batch took for the file at
    /// `key`, or, given `batch`, the one that batch's comparison took on
    /// any connection.
    fn take(&mut self, key: Option<&ComparedKey>, batch: Option<u64>) -> Option<Guard> {
        let key = key?;
        let mut guards = compared_guards();
        let compared = guards.get(key)?;
        if compared.connection != self.connection && Some(compared.batch) != batch {
            return None;
        }
        guards.remove(key).map(|compared| compared.guard)
    }

    /// Whether this connection's current batch took any guard.
    fn took_any(&self) -> bool {
        !self.keys.is_empty()
    }

    #[cfg(all(test, target_os = "linux"))]
    fn holds(&self, key: Option<&ComparedKey>) -> bool {
        key.is_some_and(|key| {
            compared_guards()
                .get(key)
                .is_some_and(|compared| compared.connection == self.connection)
        })
    }
}

/// Bytes of a file's comparison blocks read, and then hashed, at once, as
/// the source compares its files: whole blocks, at least one.
const HASH_CHUNK_BYTES: u64 = 1 << 20;

/// How many `block`-byte blocks one chunk holds.
fn chunk_blocks(block: u64) -> usize {
    (HASH_CHUNK_BYTES / block).max(1) as usize
}

fn fingerprint(metadata: &fs::Metadata) -> FileFingerprint {
    // Tests stand in for a filesystem whose change times are too coarse to
    // show a write made soon after the last change: such a write leaves the
    // fingerprint as it was.
    #[cfg(debug_assertions)]
    {
        #[cfg(test)]
        let coarse = COARSE_CHANGE_TIMES.get();
        #[cfg(not(test))]
        let coarse = false;
        if coarse || std::env::var_os("SYQ_TEST_COARSE_CHANGE_TIMES").is_some() {
            return FileFingerprint {
                dev: metadata.dev(),
                ino: metadata.ino(),
                len: metadata.len(),
                ctime: 0,
                ctime_nsec: 0,
            };
        }
    }
    FileFingerprint {
        dev: metadata.dev(),
        ino: metadata.ino(),
        len: metadata.len(),
        ctime: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec() as u32,
    }
}

/// How many comparison blocks of `block` bytes a file of `len` bytes has.
fn block_count(len: u64, block: u64) -> Result<usize> {
    if !(MIN_HASH_BLOCK_BYTES..=MAX_HASH_BLOCK_BYTES).contains(&block) {
        bail!("invalid comparison block size {block}");
    }
    usize::try_from(len.div_ceil(block)).context("comparison block count overflow")
}

/// Check that a patch describes its file consistently: one reuse entry for
/// each comparison block, and new data exactly as long as the blocks it does
/// not reuse, the last of which may be short. A restricted receiver does not
/// trust its coordinator, so a malformed patch fails its own file before
/// anything is kept, cloned or written.
fn check_patch_layout(patch: &SmallPatch) -> Result<()> {
    if patch.len > MAX_PATCH_FILE_BYTES {
        bail!("invalid patch of {} bytes", patch.len);
    }
    let blocks = block_count(patch.len, patch.block)?;
    if patch.reuse.len() != blocks {
        bail!(
            "patch of {} bytes lists {} blocks, not {blocks}",
            patch.len,
            patch.reuse.len()
        );
    }
    let new: u64 = patch
        .reuse
        .iter()
        .enumerate()
        .filter(|(_, reuse)| reuse.is_none())
        .map(|(index, _)| patch.block.min(patch.len - index as u64 * patch.block))
        .sum();
    if patch.data.len() as u64 != new {
        bail!(
            "patch carries {} new bytes for blocks of {new} bytes",
            patch.data.len()
        );
    }
    if patch.update_in_place && patch.expected_hash.is_some() {
        bail!("a file with an expected hash is staged, not updated in place");
    }
    if patch.keep_only && !reproduces_basis(patch) {
        bail!("a patch that may only keep its file changes it");
    }
    Ok(())
}

/// The copy ID that names the stage of `put`. A file sent again after its
/// connection dropped can find its first attempt still at work, and a stage
/// both used could be written after one of them checked and published it. A
/// file whose source or expected hash must be checked therefore gets
/// a stage of its own each time.
fn stage_copy_id(put: &SmallPut) -> Result<CopyId> {
    let mut copy_id = put.copy_id;
    if put.expected_hash.is_some() || waits_for_source(put) {
        getrandom::fill(&mut copy_id).context("name the stage of a small file")?;
    }
    Ok(copy_id)
}

/// The receiver must recheck the source name before it can expose what
/// it read. Checked local copies also have to pass the hash check.
fn waits_for_source(put: &SmallPut) -> bool {
    put.clone_of
        .as_ref()
        .is_some_and(|s| s.method != SmallCopy::TryClone || put.expected_hash.is_some())
}

/// Open the stage of `put` for writing only, unless its expected hash is to
/// be read back from it. Its mode may let no one read it by name.
fn written_stage(put: &SmallPut, policy: StagePolicy) -> StagePolicy {
    if put.expected_hash.is_some() {
        policy
    } else {
        policy.write_only()
    }
}

/// Whether a patch describes the file it was compared with, unchanged: it
/// has that file's length and reuses every block of it, which an empty file
/// does vacuously.
pub(crate) fn reproduces_basis(patch: &SmallPatch) -> bool {
    patch.basis.is_some_and(|basis| basis.len == patch.len)
        && block_count(patch.len, patch.block).is_ok_and(|blocks| patch.reuse.len() == blocks)
        && patch.data.is_empty()
        && patch.reuse.iter().all(Option::is_some)
}

/// Whether a patch carries the last bytes of its file.
fn writes_end(patch: &SmallPatch) -> bool {
    patch.reuse.last().is_some_and(Option::is_none)
}

/// Refuse a patch that reuses a last block shorter than a unit
/// (`proto::MIN_HASH_BLOCK_BYTES`) unless the file it takes the block from,
/// `len` bytes long, ends there too, as well as the one it was compared with,
/// whose lease can make that the file the stage is seeded from (`seed_from`).
/// Otherwise the block is part of a unit, and whether the patch gave its hash
/// right, or the hash of the new file, would show what the file holds there. A
/// comparison gives no hash for such a block.
fn reuses_own_end(patch: &SmallPatch, len: u64) -> Result<()> {
    anyhow::ensure!(
        patch.reuse.last().is_none_or(Option::is_none)
            || !ends_short(patch.len, patch.block)
            || (len == patch.len && patch.basis.is_none_or(|basis| basis.len == len)),
        "the destination changed after it was compared"
    );
    Ok(())
}

/// The file a patch's stage is seeded from, holding the blocks the patch
/// reuses as they were compared, and the guard that vouches for them: the
/// descriptor its comparison leased, while the lease holds and that file is
/// the one the patch was compared with, whatever its name now holds; or else
/// `old`, the file at its name, while it keeps the fingerprint it had when
/// compared. A file whose lease was broken, or is not the file the patch
/// describes, is read back once copied (`Guard::Refused`). None when no file
/// can be seeded from.
fn seed_from(
    old: &File,
    basis: FileFingerprint,
    guard: Option<Guard>,
) -> Result<Option<(File, Option<Guard>)>> {
    if let Some(lease) = guard.as_ref().and_then(Guard::intact_lease) {
        let compared = lease.file().metadata()?;
        if (compared.dev(), compared.ino(), compared.len()) == (basis.dev, basis.ino, basis.len) {
            let seed = lease.file().try_clone()?;
            return Ok(Some((seed, guard)));
        }
    }
    if fingerprint(&old.metadata()?) != basis {
        return Ok(None);
    }
    Ok(Some((old.try_clone()?, guard.map(|_| Guard::Refused))))
}

/// The guard of a file a patch reuses when this connection holds none for
/// it, as when another connection compared it. Where this connection would
/// have leased the file to compare it (`FsOps::guard_comparison`), a lease
/// taken now could not show a write made since the comparison, so the
/// blocks a stage takes from the file are read back, as when a lease was
/// refused. Elsewhere its fingerprint vouches for it, as it would for a file
/// compared here. `len` is the file's length when it was compared, and
/// `source_len` that of the source replacing it.
fn guard_compared_elsewhere(file: &File, len: u64, source_len: u64) -> Option<Guard> {
    if len < leases::LEASE_MIN_BYTES || source_len < leases::LEASE_MIN_BYTES {
        return None;
    }
    #[cfg(target_os = "linux")]
    if super::fs_caps::leases_show_writers(file) {
        return Some(Guard::Refused);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
    None
}

/// Fill `buffer` from `file` at `off`. Returns false when the file ends first.
fn read_exact_or_short(file: &File, off: u64, buffer: &mut [u8]) -> Result<bool> {
    match file.read_exact_at(buffer, off) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error.into()),
    }
}

impl FsOps {
    /// Fill `buffer` from `file` at `off` in one read, observed as the
    /// per-file path observes reading the file it compares with. Returns
    /// false when the file ends first.
    fn observed_basis_read(&self, file: &File, off: u64, buffer: &mut [u8]) -> Result<bool> {
        let reading = self
            .operation
            .span(crate::transfer_observations::Stage::SourceRead);
        let complete = read_exact_or_short(file, off, buffer)?;
        if complete {
            reading.bytes(buffer.len() as u64);
        }
        Ok(complete)
    }

    /// Whether `file` still holds a run of a patch's reused blocks from
    /// `off`: read into `bytes` at once, each `block` bytes of it must hash
    /// as `expected` lists it.
    pub(super) fn holds_blocks(
        &self,
        file: &File,
        off: u64,
        bytes: &mut [u8],
        block: u64,
        expected: &[Option<ContentDigest>],
    ) -> Result<bool> {
        // Otherwise some would not be compared. The file is then copied as one that has
        // changed.
        let complete = bytes.len().div_ceil(block as usize) == expected.len();
        crate::unexpected::check(complete);
        if !complete {
            return Ok(false);
        }
        let len = bytes.len() as u64;
        let held = if ends_short(len, block) {
            let known = file.metadata()?;
            let read = || self.observed_basis_read(file, off, bytes);
            self.read_end(file, &known, off + len, read)?
                .unwrap_or(false)
        } else {
            self.observed_basis_read(file, off, bytes)?
        };
        if !held {
            return Ok(false);
        }
        let _hash = self
            .operation
            .span(crate::transfer_observations::Stage::Hashing);
        let algorithm = self.hash_policy.algorithm;
        Ok(bytes
            .chunks(block as usize)
            .zip(expected)
            .all(|(bytes, expected)| Some(algorithm.hash(bytes)) == *expected))
    }

    /// The whole contents a patch describes: its new blocks, and the reused
    /// blocks of `old`, each of which must still hash as compared. Each run
    /// of reused blocks, up to a chunk, is read and checked at once.
    fn assemble(&self, old: Option<&File>, patch: &SmallPatch) -> Result<Vec<u8>> {
        let mut data = Vec::with_capacity(patch.len as usize);
        self.assemble_into(old, patch, &mut data, |_, _| Ok(()))?;
        Ok(data)
    }

    /// The caller can consume and clear the checked prefix as it goes. The
    /// in-place path retains it all until every block has passed its check.
    fn assemble_into(
        &self,
        old: Option<&File>,
        patch: &SmallPatch,
        data: &mut Vec<u8>,
        mut accept: impl FnMut(u64, &mut Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let run = chunk_blocks(patch.block);
        let mut taken = 0;
        let mut index = 0;
        while index < patch.reuse.len() {
            let off = index as u64 * patch.block;
            match (&patch.reuse[index], old) {
                (Some(_), Some(old)) => {
                    let mut end = index + 1;
                    while end < patch.reuse.len() && end - index < run && patch.reuse[end].is_some()
                    {
                        end += 1;
                    }
                    let len = ((end as u64 * patch.block).min(patch.len) - off) as usize;
                    let start = data.len();
                    data.resize(start + len, 0);
                    let (blocks, expected) = (&mut data[start..], &patch.reuse[index..end]);
                    if !self.holds_blocks(old, off, blocks, patch.block, expected)? {
                        return Err(anyhow!("the destination changed after it was compared"));
                    }
                    index = end;
                }
                _ => {
                    let len = patch.block.min(patch.len - off) as usize;
                    let new = patch
                        .data
                        .get(taken..taken + len)
                        .context("patch contents end early")?;
                    data.extend_from_slice(new);
                    taken += len;
                    index += 1;
                }
            }
            accept((index as u64 * patch.block).min(patch.len), data)?;
        }
        if taken != patch.data.len() {
            bail!("patch contents run past the file");
        }
        Ok(())
    }

    /// Whether `file` is exactly as long as a patch's file and every block
    /// still hashes as the patch reuses it, read and checked a chunk at a
    /// time.
    fn holds_reused_blocks(&self, file: &File, patch: &SmallPatch) -> Result<bool> {
        if file.metadata()?.len() != patch.len {
            return Ok(false);
        }
        let run = chunk_blocks(patch.block);
        let mut buffer = Vec::new();
        for (chunk, expected) in patch.reuse.chunks(run).enumerate() {
            let off = (chunk * run) as u64 * patch.block;
            let end = (off + expected.len() as u64 * patch.block).min(patch.len);
            buffer.resize((end - off) as usize, 0);
            if !self.holds_blocks(file, off, &mut buffer, patch.block, expected)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    #[cfg(test)]
    pub(super) fn hash_existing_batch(
        &mut self,
        block: u64,
        files: &[ExistingRead],
        batch: u64,
    ) -> Vec<std::result::Result<ExistingHashes, WireError>> {
        self.hash_existing_files(block, files, batch, false)
    }

    /// Hash the blocks each existing destination holds whole, up to the
    /// length of the source that would replace it. A target that is not an
    /// existing regular file under the root and condition has no hashes.
    /// Files that are only checked are neither leased nor looked up for
    /// partials (`Request::HashExistingBatch`).
    pub(super) fn hash_existing_files(
        &mut self,
        block: u64,
        files: &[ExistingRead],
        batch: u64,
        check_only: bool,
    ) -> Vec<std::result::Result<ExistingHashes, WireError>> {
        // The patches of an earlier batch have all been sent.
        self.compared_files.begin_batch(batch);
        let mut buffer = Vec::new();
        let hashed = files
            .iter()
            .map(|file| {
                self.hash_existing(block, file, &mut buffer, check_only)
                    .map_err(|error| wire_error(&error))
            })
            .collect();
        #[cfg(debug_assertions)]
        if let Err(error) = test_race_barrier(
            "SYQ_TEST_SMALL_HASHED_READY_FILE",
            "SYQ_TEST_SMALL_HASHED_CONTINUE_FILE",
            "small-file comparison hashed",
        ) {
            return files.iter().map(|_| Err(wire_error(&error))).collect();
        }
        hashed
    }

    /// How this copy's connections name the file at `path` they compare.
    pub(super) fn compared_key(&self, path: &[u8]) -> Option<ComparedKey> {
        let root = self.destination_root.as_ref()?.identity();
        Some(ComparedKey {
            scope: self.stage_scope,
            root: (root.dev, root.ino),
            path: path.to_vec(),
        })
    }

    /// Guard an existing file a patch may build a stage on, before it is
    /// compared: lease it, where its filesystem lets a lease show every
    /// writer (`leases`), when it and its source are both large enough that
    /// a patch may clone or copy it rather than read the blocks it reuses.
    /// A file with partials to resume from goes to the per-file path instead.
    fn guard_comparison(
        &mut self,
        read: &ExistingRead,
        (root, dev): (&Root, u64),
        file: &File,
        len: u64,
        label: &Path,
    ) -> Result<()> {
        // Named only in the events tests record.
        #[cfg(not(debug_assertions))]
        let _ = label;
        if len < leases::LEASE_MIN_BYTES || read.len < leases::LEASE_MIN_BYTES {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            if !root.leases_show_writers_on(dev, file) {
                #[cfg(debug_assertions)]
                record_reuse_event("untrusted", label)?;
                return Ok(());
            }
            let reserved = ReservedDescriptors::up_to(1);
            let guard = match (reserved.0 > 0)
                .then(|| leases::ReadLease::take(file))
                .and_then(std::result::Result::ok)
            {
                Some(lease) => Guard::Leased {
                    lease,
                    _descriptor: reserved,
                },
                None => Guard::Refused,
            };
            #[cfg(debug_assertions)]
            record_reuse_event(
                match guard {
                    Guard::Leased { .. } => "leased",
                    Guard::Refused => "refused",
                },
                label,
            )?;
            let key = self.compared_key(&read.path);
            if let Some(key) = key {
                self.compared_files.insert(key, guard);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (root, dev, file, label);
        Ok(())
    }

    pub(super) fn hash_existing(
        &mut self,
        block: u64,
        read: &ExistingRead,
        buffer: &mut Vec<u8>,
        check_only: bool,
    ) -> Result<ExistingHashes> {
        #[cfg(debug_assertions)]
        record_test_event(
            "SYQ_TEST_DESTINATION_HASHES",
            format_args!("existing {}", read.len),
        )?;
        let blocks = block_count(read.len, block)?;
        let target = self.destination_mutation_target(&read.path)?;
        let partials = if check_only {
            Some(false)
        } else {
            self.descriptor_session.partials.contains(&target)
        };
        let Some(file) = target
            .root
            .open_regular_read(&target.relative)
            .ok()
            .filter(|file| require_open_target(file, &target.label, read.condition).is_ok())
        else {
            return Ok(ExistingHashes {
                fingerprint: None,
                hashes: Vec::new(),
                // With neither a file nor a listing, this lookup cannot
                // tell its caller there are no previous partials.
                partials: partials.context("could not check for earlier partial files")?,
            });
        };
        // Failure to list the parent does not prevent comparing a file we
        // could open by name. Only a known donor calls for individual reuse.
        let partials = partials == Some(true);
        let metadata = file.metadata()?;
        let fingerprint = fingerprint(&metadata);
        if !partials && !check_only {
            // Before anything of it is read.
            self.guard_comparison(
                read,
                (&target.root, metadata.dev()),
                &file,
                fingerprint.len,
                &target.label,
            )?;
        }
        let algorithm = self.hash_policy.algorithm;
        // Only blocks both files hold whole are hashed, and the source's last
        // one if the file ends there too or it is whole units
        // (`proto::ends_short`). They are read, and then hashed, a chunk at a
        // time.
        let end = if fingerprint.len == read.len
            || (fingerprint.len > read.len && !ends_short(read.len, block))
        {
            read.len
        } else {
            fingerprint.len.min(read.len) / block * block
        };
        let chunk = chunk_blocks(block) as u64 * block;
        let mut hashes = Vec::with_capacity(blocks);
        let mut off = 0;
        'blocks: while off < end {
            // Small blocks share a read. A block larger than the read
            // buffer gets one incremental digest across all its reads.
            let next = off + chunk.min(end - off);
            let mut digest = (next - off > HASH_CHUNK_BYTES).then(|| algorithm.hasher());
            while off < next {
                let len = HASH_CHUNK_BYTES.min(next - off) as usize;
                if buffer.len() < len {
                    buffer.resize(len, 0);
                }
                let mut read = || self.observed_basis_read(&file, off, &mut buffer[..len]);
                let held = if off + len as u64 == end && ends_short(end, block) {
                    self.read_end(&file, &metadata, end, read)?.unwrap_or(false)
                } else {
                    read()?
                };
                if !held {
                    break 'blocks;
                }
                let _hash = self
                    .operation
                    .span(crate::transfer_observations::Stage::Hashing);
                if let Some(h) = &mut digest {
                    h.update(&buffer[..len]);
                } else {
                    hashes.extend(
                        buffer[..len]
                            .chunks(block as usize)
                            .map(|bytes| algorithm.hash(bytes)),
                    );
                }
                off += len as u64;
            }
            if let Some(h) = digest {
                hashes.push(h.finalize());
            }
        }
        Ok(ExistingHashes {
            fingerprint: Some(fingerprint),
            hashes,
            partials,
        })
    }

    /// Keep an existing file found to hold a small file's contents: set its
    /// metadata through the descriptor its contents were read from, as a
    /// content-identical per-file finish does. A writer that extended or
    /// shrank it while it was compared makes it count as changed.
    #[allow(clippy::too_many_arguments)]
    fn keep_open_small(
        &mut self,
        target: &RootedTarget,
        file: &File,
        len: u64,
        meta: &Meta,
        flags: u8,
        condition: TargetCondition,
    ) -> Result<Keep> {
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_SMALL_COMPARED_READY_FILE",
            "SYQ_TEST_SMALL_COMPARED_CONTINUE_FILE",
            "small-file comparison",
        )?;
        let current = file.metadata()?;
        if current.len() != len {
            return Ok(Keep::Replace(None));
        }
        // A file the receiver cannot vouch for is replaced instead, by a
        // stage built from its blocks (`vouch`).
        let keeping = keep::Keeping {
            handle: keep::Handle::Open,
            recheck_any: false,
            setting: Some("set metadata"),
        };
        Ok(
            match keep::keep_existing(
                target.into(),
                file,
                &current,
                (meta, flags),
                condition,
                keeping,
            )? {
                keep::Keep::Kept(file) => Keep::Kept(file),
                keep::Keep::Replace(error) => Keep::Replace(vouch::replace_reason(&error)),
            },
        )
    }

    /// Publish each patch as `put_small_batch` publishes a whole file, from
    /// its new contents and the blocks it reuses from the file it replaces.
    /// A reused block must still hash as compared; otherwise that file fails
    /// and nothing of it is written. A patch that reuses every block of an
    /// existing file that still holds them keeps that file instead, and one
    /// to update in place writes its new blocks into the existing file where
    /// the receiver can vouch for it (`update_in_place`).
    /// Each file is built in memory until the batch is published, so a batch
    /// describing more than the protocol allows is refused whole.
    pub(super) fn patch_small_batch(
        &mut self,
        patches: &[SmallPatch],
    ) -> Result<Vec<std::result::Result<SmallPatched, SmallPatchError>>> {
        if !patch_batch_fits(patches.iter().map(|patch| patch.len)) {
            bail!("small-file patch batch describes more file bytes than the protocol allows");
        }
        let mut results = vec![
            Ok(SmallPatched {
                kept: None,
                identity: None,
                replaced: None,
            });
            patches.len()
        ];
        let mut puts = Vec::new();
        let mut sources = Vec::new();
        let mut staged = Vec::new();
        for (position, patch) in patches.iter().enumerate() {
            match self.prepare_patch(patch) {
                Ok(PatchStep::Staged(put, source, replaced)) => {
                    puts.push(*put);
                    sources.push(source);
                    staged.push((position, replaced));
                }
                Ok(PatchStep::Kept(file)) => {
                    results[position] = Ok(SmallPatched {
                        kept: Some(file.metadata),
                        identity: file.identity,
                        replaced: None,
                    })
                }
                Ok(PatchStep::Updated(identity)) => {
                    results[position] = Ok(SmallPatched {
                        kept: None,
                        identity,
                        replaced: None,
                    })
                }
                Err(error) => results[position] = Err(error),
            }
        }
        for ((position, replaced), result) in staged
            .into_iter()
            .zip(self.put_small_sources(&mut puts, &sources, true))
        {
            results[position] = result
                .map(|identity| SmallPatched {
                    kept: None,
                    identity,
                    replaced,
                })
                .map_err(|error| SmallPatchError {
                    error,
                    matched: false,
                    stale_condition: false,
                    written: false,
                });
        }
        Ok(results)
    }

    /// Keep the existing file a patch reproduces whole, update it in place,
    /// or stage the patch. A file found to match whose keeping fails is
    /// reported as matched, so the copy does not rewrite the same contents.
    /// A file whose blocks the patch reuses but that no longer meets its
    /// target condition is reported as stale, before anything is kept or
    /// written. A file the receiver will not keep, or update in place, is
    /// staged with the reason. A patch that may only keep its file is never
    /// staged: it fails instead, and the copy compares the file again.
    fn prepare_patch<'a>(
        &mut self,
        patch: &'a SmallPatch,
    ) -> std::result::Result<PatchStep<'a>, SmallPatchError> {
        let failed = |matched, stale_condition| {
            move |error: anyhow::Error| SmallPatchError {
                error: wire_error(&error),
                matched,
                stale_condition,
                written: false,
            }
        };
        check_patch_layout(patch).map_err(failed(false, false))?;
        // Only a connection that took guards may hold this one.
        let mut guard = if self.compared_files.took_any() {
            let key = self.compared_key(&patch.path);
            self.compared_files.take(key.as_ref(), None)
        } else {
            None
        };
        // A patch that reproduces its file whole keeps it, through the
        // metadata step, as without in-place updates.
        let mut replaced = None;
        if patch.update_in_place && !reproduces_basis(patch) {
            // As a stage checks it (`stage_patch`): with transfer
            // integrity, the new data must match the payload hash the source
            // sent before any of it is written. A file that fails is copied
            // again, with nothing of it written.
            self.check_payload(&patch.data, patch.hash)
                .map_err(failed(false, false))?;
            // Opening the file for writing would break its lease, and fail,
            // so the lease is let go first. If the file is staged instead,
            // the blocks its stage takes are read back.
            let shown = match guard.take() {
                Some(guard) => guard.let_go().map_err(failed(false, false))?,
                None => Shown::Nothing,
            };
            match self.update_patch_in_place(patch, shown)? {
                Updated::InPlace(identity) => return Ok(PatchStep::Updated(identity)),
                Updated::Refused(reason) => replaced = Some(reason),
                Updated::Absent => {}
            }
        }
        let old = self.open_reused(patch).map_err(failed(false, false))?;
        if let Some((target, file)) = &old {
            require_open_target(file, &target.label, patch.condition)
                .map_err(failed(false, true))?;
            if !patch.replace
                && self
                    .whole_match(patch, file)
                    .map_err(failed(false, false))?
            {
                if let Some(expected) = &patch.expected_hash {
                    // The source has these contents too, so copying it again
                    // could not give the expected ones.
                    Self::verify_expected_file(
                        file,
                        expected,
                        crate::hashing::reusable_buffer(&mut self.read_buffer, Some(patch.len)),
                    )
                    .map_err(failed(true, false))?;
                }
                let kept = self
                    .keep_open_small(
                        target,
                        file,
                        patch.len,
                        &patch.meta,
                        patch.unchanged_flags,
                        patch.condition,
                    )
                    .map_err(failed(true, false))?;
                match kept {
                    Keep::Kept(file) => return Ok(PatchStep::Kept(file)),
                    Keep::Replace(declined) => replaced = replaced.or(declined),
                }
            }
        }
        if patch.keep_only {
            return Err(failed(false, false)(anyhow!(
                "the existing file changed after it was compared, or cannot be kept"
            )));
        }
        let (put, source) = self
            .stage_patch(patch, old.map(|(_, file)| file), guard)
            .map_err(failed(false, false))?;
        Ok(PatchStep::Staged(Box::new(put), source, replaced))
    }

    /// `--in-place=update`: write a patch's new blocks into the existing
    /// file at its name, as the per-file path writes its ranges, when the
    /// receiver can vouch for that (`vouch::update_refusal`), judged
    /// through the descriptor it writes, just before writing. The blocks
    /// the patch reuses must still be the file's: its fingerprint must
    /// match even when its comparison's lease was intact, since a writer
    /// could change it between releasing the lease and opening it here. A
    /// broken lease or changed fingerprint requires hashing them again. The
    /// file is then finished as an in-place file is, and fails if its write
    /// or finish does, as it may hold some of its new contents by then. A
    /// file that does not meet the patch's target condition is stale, with
    /// nothing written.
    fn update_patch_in_place(
        &mut self,
        patch: &SmallPatch,
        shown: Shown,
    ) -> std::result::Result<Updated, SmallPatchError> {
        let failed = |stale_condition, written| {
            move |error: anyhow::Error| SmallPatchError {
                error: wire_error(&error),
                matched: false,
                stale_condition,
                written,
            }
        };
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_SMALL_UPDATE_READY_FILE",
            "SYQ_TEST_SMALL_UPDATE_CONTINUE_FILE",
            "small-file update in place",
        )
        .map_err(failed(false, false))?;
        let target = self
            .destination_mutation_target(&patch.path)
            .map_err(failed(false, false))?;
        let (file, opened) = match self.open_to_update(&target, &patch.meta, patch.flags) {
            Ok(Some(opened)) => opened,
            Ok(None) => return Ok(Updated::Absent),
            Err(error) => {
                return match vouch::replace_reason(&error) {
                    Some(reason) => Ok(Updated::Refused(reason)),
                    None => Err(failed(false, false)(error)),
                }
            }
        };
        require_open_target_known(&opened, &target.label, patch.condition)
            .map_err(failed(true, false))?;
        let refused = vouch::update_refusal(
            (&target).into(),
            &file,
            &opened,
            &patch.meta,
            patch.flags,
            || self.inherited_acl(&target),
        )
        .map_err(failed(false, false))?;
        if let Some((reason, _)) = refused {
            return Ok(Updated::Refused(reason));
        }
        reuses_own_end(patch, opened.len()).map_err(failed(false, false))?;
        let unchanged = patch.basis == Some(fingerprint(&opened))
            && match shown {
                Shown::Unwritten(dev, ino) => (dev, ino) == (opened.dev(), opened.ino()),
                Shown::Written => false,
                Shown::Nothing => true,
            };
        if !unchanged
            && !self
                .holds_reused_between(&file, patch, 0..patch.reuse.len())
                .map_err(failed(false, false))?
        {
            return Err(failed(false, false)(anyhow!(
                "the destination {} changed after it was compared",
                target.label.display()
            )));
        }
        self.uncache_rooted(&target.root, &target.relative);
        self.write_patch_in_place(&target, &file.into(), opened.dev(), patch)
            .map(Updated::InPlace)
            .map_err(failed(false, true))
    }

    /// Write a patch's new blocks into `file`, the existing file at
    /// `target` opened to update it in place, set its length, and finish
    /// it: its metadata through the checks for any metadata change, read
    /// after the writes, and then only while its name still leads to it
    /// where that can be shown, as an in-place file is finalized
    /// (`finalize_held`). Returns its identity, when the flags ask for it.
    fn write_patch_in_place(
        &self,
        target: &RootedTarget,
        file: &HeldFile,
        dev: u64,
        patch: &SmallPatch,
    ) -> Result<Option<(u64, u64)>> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_FAIL_WRITE_RANGE_NAME")
            .is_some_and(|name| target.label.file_name() == Some(name.as_os_str()))
        {
            bail!("test range write failure");
        }
        let writing = self
            .operation
            .span(crate::transfer_observations::Stage::DestinationWrite);
        let length = self.guarded_length(file, None)?;
        let mut declared = length.as_ref().map(|length| length.alone());
        if let Some(declared) = &mut declared {
            declared.declare(patch.len);
        }
        let mut padding = 0;
        if self.whole_unit_writes {
            if writes_end(patch) {
                padding = end_padding(target, file, patch.len)?;
            } else {
                // The file may have grown since its blocks were checked.
                reuses_own_end(patch, file.metadata()?.len())?;
            }
        }
        let written = write_new_blocks(
            file,
            patch,
            self.sparse,
            padding,
            &target.label,
            |_off, _len| {
                #[cfg(debug_assertions)]
                record_test_event(
                    "SYQ_TEST_DESTINATION_WRITES",
                    format_args!("write {_off} {_len}"),
                )?;
                Ok(())
            },
        )?;
        writing.bytes(written);
        drop(writing);
        check_written_file(&target.root, Some(dev), file, &target.label)?;
        let written_end = writes_end(patch).then_some(patch.len);
        let current =
            self.finish_update_length(target, file, file.metadata()?, patch.len, written_end)?;
        finish_updated_metadata(target, file, &current, &patch.meta, patch.flags)?;
        if patch.condition != TargetCondition::Any
            || target.root.link_counts_trusted_on(current.dev(), file)
        {
            require_rooted_named_identity_known(
                &target.root,
                &target.relative,
                &target.label,
                &current,
                patch.condition,
            )?;
        }
        Ok(known_identity(&current, patch.flags))
    }

    /// The existing file whose blocks a patch reuses, or that it may keep,
    /// opened for reading under the destination root; None when the patch
    /// needs nothing of it. An empty file has no blocks to reuse but may
    /// still be kept.
    fn open_reused(&mut self, patch: &SmallPatch) -> Result<Option<(RootedTarget, File)>> {
        if !reproduces_basis(patch) && patch.reuse.iter().all(Option::is_none) {
            return Ok(None);
        }
        let target = self.destination_mutation_target(&patch.path)?;
        let file = target
            .root
            .open_regular_read(&target.relative)
            .with_context(|| format!("open {} to reuse its blocks", target.label.display()))?;
        Ok(Some((target, file)))
    }

    /// Whether a patch reproduces `file` whole: every block is reused, and
    /// the file still holds them. Its fingerprint shows that nothing has
    /// changed it since it was hashed; when it has changed, as keeping
    /// another name of the same file changes it, the file is hashed again.
    fn whole_match(&self, patch: &SmallPatch, file: &File) -> Result<bool> {
        if !reproduces_basis(patch) {
            return Ok(false);
        }
        Ok(patch.basis == Some(fingerprint(&file.metadata()?))
            || self.holds_reused_blocks(file, patch)?)
    }

    /// The put that publishes a patch, and the file whose blocks it reuses.
    /// With enough of a file reused, the stage clones or copies that file
    /// and writes only the differing blocks over it. Otherwise the put
    /// carries the whole file, its reused blocks read and checked here. The
    /// patch's layout has been checked, and `old` is the file it reuses
    /// blocks of, if any.
    fn stage_patch<'a>(
        &mut self,
        patch: &'a SmallPatch,
        old: Option<File>,
        guard: Option<Guard>,
    ) -> Result<(SmallPut, Option<PatchSource<'a>>)> {
        self.check_payload(&patch.data, patch.hash)?;
        // The patch's new data was checked above, and its put is published
        // without another check, so it carries no payload hash.
        // The file it replaces is open here, so its mode is known.
        let scanned = match &old {
            Some(old) => {
                let metadata = old.metadata()?;
                reuses_own_end(patch, metadata.len())?;
                ScannedDestination::File(metadata.mode() & 0o7777)
            }
            None => ScannedDestination::Unknown,
        };
        let put = |data: Vec<u8>| SmallPut {
            path: patch.path.clone(),
            copy_id: patch.copy_id,
            data,
            hash: [0; 32],
            meta: patch.meta.clone(),
            flags: patch.flags,
            inplace: false,
            condition: patch.condition,
            replaces: true,
            scanned,
            clone_of: None,
            expected_hash: patch.expected_hash.clone(),
        };
        let reused = patch.len - patch.data.len() as u64;
        let clones = reused >= CLONE_MIN_REUSED && reused * 2 >= patch.len;
        if let (Some(old), Some(basis), true) = (&old, patch.basis, clones) {
            // A clone keeps the reused blocks unread, so each must lie
            // within the file it comes from. Otherwise assembling reads them
            // and fails.
            if stream::reuses_within(patch, basis.len) {
                if let Some((seed, guard)) = seed_from(old, basis, guard)? {
                    let source = PatchSource {
                        old: seed,
                        basis,
                        patch,
                        guard,
                    };
                    return Ok((put(Vec::new()), Some(source)));
                }
            }
        }
        let data = self.assemble(old.as_ref(), patch)?;
        Ok((put(data), None))
    }

    /// Write a patch's stage from the file it replaces: that file, cloned
    /// or copied in the kernel, with the differing blocks written over it
    /// (`seed_patch_stage`). A stage made as the clone, as on macOS, holds it
    /// already; any other stage that can take the copy was created empty for
    /// it (`create_stage`). When the file cannot be copied so, or
    /// changed after it was hashed, the stage holds the assembled file
    /// instead, its reused blocks read and checked again. The write is
    /// observed unless `unobserved` collects its bytes for a caller that
    /// records them, as `write_small_stage` does.
    fn write_patch_stage(
        &self,
        source: &PatchSource<'_>,
        stage: &SmallStage,
        unobserved: Option<&AtomicU64>,
    ) -> Result<()> {
        let patch = source.patch;
        let file = &stage.file;
        let copied = self.seed_patch_stage(source, stage)?;
        if !copied {
            let length = self.stage_length(stage)?;
            let taking = || length.as_ref().map(|length| length.alone());
            file.set_len(0)?;
            self.preallocate_stage(stage, patch.len)?;
            #[cfg(target_os = "linux")]
            if let Some(target) = self.writeback_target(stage) {
                // Assemble into the private file in bounded pieces. A later
                // mismatch discards the stage, just like a write failure.
                let mut stream = target.stream();
                let mut data = Vec::with_capacity(patch.len.min(HASH_CHUNK_BYTES) as usize);
                self.assemble_into(Some(&source.old), patch, &mut data, |end, buf| {
                    let bytes = buf.len() as u64;
                    if bytes >= HASH_CHUNK_BYTES || end == patch.len {
                        let offset = end - bytes;
                        let _taking = taking();
                        match unobserved {
                            None => observed_write(&self.operation, file, buf, offset, false),
                            Some(total) => write_data(file, buf, offset, false).inspect(|()| {
                                total.fetch_add(bytes, Ordering::Relaxed);
                            }),
                        }
                        .with_context(|| format!("write {}", stage.label.display()))?;
                        stream.piece(file, bytes, end == patch.len)?;
                        buf.clear();
                    }
                    Ok(())
                })?;
                stream.finish(file)?;
                return Ok(());
            }
            let data = self.assemble(Some(&source.old), patch)?;
            let _taking = taking();
            match unobserved {
                None => observed_write(&self.operation, file, &data, 0, self.sparse),
                Some(bytes) => write_data(file, &data, 0, self.sparse).inspect(|()| {
                    bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                }),
            }
            .with_context(|| format!("write {}", stage.label.display()))?;
            return Ok(());
        }
        #[cfg(test)]
        {
            CLONED_PATCHES.set(CLONED_PATCHES.get() + 1);
            AFTER_SEEDING.with_borrow_mut(|hook| {
                if let Some(hook) = hook {
                    hook()
                }
            });
        }
        let writing = unobserved.is_none().then(|| {
            self.operation
                .span(crate::transfer_observations::Stage::DestinationWrite)
        });
        let taken = write_new_blocks(file, patch, self.sparse, 0, &stage.label, |_, _| Ok(()))?;
        match (&writing, unobserved) {
            (Some(writing), _) => writing.bytes(taken),
            (None, Some(bytes)) => {
                bytes.fetch_add(taken, Ordering::Relaxed);
            }
            (None, None) => {}
        }
        ensure_copy_length(file, patch.len)?;
        #[cfg(target_os = "linux")]
        if taken != 0 {
            if let Some(target) = self.writeback_target(stage) {
                target.whole(file, taken)?;
            }
        }
        Ok(())
    }

    /// The length of a patch's stage. What writes old contents into it holds
    /// the length alone: the stage has a name that other connections can find.
    fn stage_length(
        &self,
        stage: &SmallStage,
    ) -> io::Result<Option<Arc<crate::write_gate::Length>>> {
        self.guarded_length(&stage.file, Some(&stage.created))
    }

    /// Seed a patch's stage from the file it replaces, cloned or copied in
    /// the kernel unless the stage is that file's clone already, and say
    /// whether the stage then holds every block the patch reuses as it was
    /// compared. The file's guard vouches for that (`Guard`): a lease still
    /// intact once the stage holds its copy shows that no one has opened the
    /// file for writing since its comparison read it, so the copy is kept
    /// unread; a stage taken from a file whose lease was refused or broken
    /// is read back and checked (`copy_basis` with checking). A file without a
    /// guard, on a filesystem where a lease would not show every writer, is
    /// trusted while it keeps the fingerprint it had when compared, as
    /// `integrity-checking.md` describes. A patch to update in place that is
    /// staged instead, as for a file the receiver would not update in place,
    /// let its lease go before it opened the file for writing, and is read
    /// back too: the per-file path it took before checked the blocks it
    /// reused from its stage.
    fn seed_patch_stage(&self, source: &PatchSource<'_>, stage: &SmallStage) -> Result<bool> {
        let patch = source.patch;
        if stage.cloned && self.whole_unit_writes {
            // It is the whole old file, before any new block is written.
            keep_reusable(&stage.file, patch.len, true)?;
        }
        let unchanged =
            || -> Result<bool> { Ok(fingerprint(&source.old.metadata()?) == source.basis) };
        let lease = source.guard.as_ref().and_then(Guard::intact_lease);
        let outcome = if patch.update_in_place || (source.guard.is_some() && lease.is_none()) {
            let checked = unchanged()?
                && if stage.cloned {
                    self.stage_holds_reused(stage, patch)?
                } else {
                    self.copy_basis(source, stage, true)?
                };
            (checked, "checked")
        } else if let Some(lease) = lease {
            let seeded = stage.cloned || self.copy_basis(source, stage, false)?;
            let held = lease.intact();
            lease.release();
            match (seeded, held) {
                (false, _) => (false, "uncopied"),
                (true, true) => (true, "trusted"),
                (true, false) => (self.stage_holds_reused(stage, patch)?, "checked"),
            }
        } else {
            // Like a clone, a copy is trusted only if the file it came from
            // still has the fingerprint it had when its blocks were hashed:
            // nothing changed it before or while it was copied, as far as
            // its fingerprint shows.
            (
                (stage.cloned || self.copy_basis(source, stage, false)?) && unchanged()?,
                "fingerprint",
            )
        };
        #[cfg(debug_assertions)]
        record_reuse_event(outcome.1, &stage.target.label)?;
        Ok(outcome.0)
    }

    /// Copy the file a patch replaces into its empty stage in the kernel:
    /// cloned where the filesystem can, or else copied with
    /// copy_file_range, keeping the file's holes. A stage taking a copy of
    /// a dense file is allocated first, as a partial seeded from one is.
    /// Try a clone up to the new length, rounded to 64 KiB for alignment.
    /// On a paced device, copy only reused blocks after a refused clone.
    /// Leave other whole-file copies intact, including NFS server offload.
    /// With `check`, read back each chunk while it is still in cache.
    fn copy_basis(
        &self,
        source: &PatchSource<'_>,
        stage: &SmallStage,
        check: bool,
    ) -> Result<bool> {
        #[cfg(target_os = "linux")]
        {
            let patch = source.patch;
            // The blocks an ordinary patch reuses can end past the last whole
            // unit. Nothing hashes its stage.
            let len = if self.whole_unit_writes {
                reusable_len(source.basis.len, patch.len, true)
            } else {
                let reusable = patch
                    .len
                    .div_ceil(MIN_HASH_BLOCK_BYTES)
                    .saturating_mul(MIN_HASH_BLOCK_BYTES);
                source.basis.len.min(reusable)
            };
            let target = self.writeback_target(stage);
            let length = self.stage_length(stage)?;
            let taking = || length.as_ref().map(|length| length.alone());
            // Preserve a whole-file offload on NFS. The copy still accounts
            // for writes if it needs the client's buffered path instead.
            let selective = target.is_some_and(|t| t != writeback::Target::Nfs);
            if !check && !selective {
                let _taking = taking();
                return Ok(super::basis_copy::seed_stage(
                    &source.old,
                    &stage.file,
                    len,
                    target.is_some(),
                    None,
                    || {
                        let old = source.old.metadata()?;
                        if old.blocks().saturating_mul(512) >= old.len() {
                            self.preallocate_stage(stage, source.patch.len)?;
                        }
                        Ok(())
                    },
                )
                .is_ok());
            }
            #[cfg(test)]
            super::basis_copy::SEEDED.set(len);
            #[cfg(test)]
            if check {
                BEFORE_CHECKED_COPY.with_borrow_mut(|hook| {
                    if let Some(hook) = hook {
                        hook()
                    }
                });
            }
            let cloned = len > 0 && {
                let _taking = taking();
                super::basis_copy::try_clone(&source.old, &stage.file, len)
            };
            if cloned {
                return if check {
                    self.stage_holds_reused(stage, patch)
                } else {
                    Ok(true)
                };
            }
            let old = source.old.metadata()?;
            if old.blocks().saturating_mul(512) >= old.len() {
                self.preallocate_stage(stage, patch.len)?;
            }
            // Read back past the copy's end, as one that kept holes may end
            // early, the stage holds zeros.
            if stage.file.metadata()?.len() < patch.len {
                crate::sparse::set_len(&stage.file, patch.len)?;
            }
            let probe = crate::sparse::reliable_extent_map(&source.old, &old);
            let mut copy = super::basis_copy::DonorCopy::new(&source.old, &stage.file);
            copy.pace(target);
            if check {
                // A wait can discard clean pages. Finish reading back each
                // copied chunk before allowing writeback to discard it.
                copy.defer_until_checked();
            }
            let chunk = (CHECKED_COPY_CHUNK / patch.block).max(1) as usize;
            let mut first = 0;
            while first < patch.reuse.len() {
                if selective && patch.reuse[first].is_none() {
                    first += 1;
                    continue;
                }
                let mut last = (first + chunk).min(patch.reuse.len());
                if selective {
                    if let Some(skip) = patch.reuse[first..last].iter().position(Option::is_none) {
                        last = first + skip;
                    }
                }
                let start = first as u64 * patch.block;
                let end = (last as u64 * patch.block).min(len);
                if start < end {
                    let _taking = taking();
                    if copy.data(start, end, probe).is_err() {
                        return Ok(false);
                    }
                }
                if check {
                    if !self.holds_reused_between(&stage.file, patch, first..last)? {
                        return Ok(false);
                    }
                    copy.after_check()?;
                }
                first = last;
            }
            copy.finish()?;
            Ok(true)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (source, stage, check);
            Ok(false)
        }
    }

    /// Whether `stage`, which took a clone or copy of the file a patch
    /// replaces, holds each block the patch reuses as it hashed when
    /// compared, read back from the stage. A copy that kept that file's
    /// holes may end before its last reused blocks: the stage takes the
    /// patch's length first, as it would once written.
    fn stage_holds_reused(&self, stage: &SmallStage, patch: &SmallPatch) -> Result<bool> {
        if stage.file.metadata()?.len() < patch.len {
            crate::sparse::set_len(&stage.file, patch.len)?;
        }
        self.holds_reused_between(&stage.file, patch, 0..patch.reuse.len())
    }

    /// Whether `file` holds each run of the blocks a patch reuses among
    /// `blocks`, read up to a chunk at a time, as they hashed when compared.
    fn holds_reused_between(
        &self,
        file: &File,
        patch: &SmallPatch,
        blocks: std::ops::Range<usize>,
    ) -> Result<bool> {
        let run = chunk_blocks(patch.block);
        let mut buffer = Vec::new();
        let mut index = blocks.start;
        while index < blocks.end {
            if patch.reuse[index].is_none() {
                index += 1;
                continue;
            }
            let mut end = index + 1;
            while end < blocks.end && end - index < run && patch.reuse[end].is_some() {
                end += 1;
            }
            let off = index as u64 * patch.block;
            buffer.resize(
                ((end as u64 * patch.block).min(patch.len) - off) as usize,
                0,
            );
            if !self.holds_blocks(
                file,
                off,
                &mut buffer,
                patch.block,
                &patch.reuse[index..end],
            )? {
                return Ok(false);
            }
            index = end;
        }
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    fn writeback_target(&self, stage: &SmallStage) -> Option<writeback::Target> {
        if self.sparse {
            return None;
        }
        writeback::Target::on_file(&stage.file, stage.created.dev())
    }

    /// Allocate a stage of `len` bytes before it is written, as a
    /// whole-file partial is, unless it is small or sparse. NFS grows it
    /// with its writes instead.
    fn preallocate_stage(&self, stage: &SmallStage, len: u64) -> Result<()> {
        if self.sparse || len < PREALLOCATE_MIN_STAGE {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        super::partial::preallocate_new_file_on(&stage.file, stage.created.dev(), len)?;
        #[cfg(not(target_os = "linux"))]
        let _ = stage;
        Ok(())
    }

    pub(super) fn put_small_batch(&mut self, puts: &mut [SmallPut]) -> Vec<SmallOutcome> {
        if !puts.iter().any(|put| self.can_be_repeated(put)) {
            return self.put_small_sources(puts, &[], false);
        }
        // The answer to these can get lost, and they are sent again. This is before
        // the receiver chooses modes, which it records in the puts.
        let new: Vec<_> = puts.iter().map(|put| self.needs_free_name(put)).collect();
        let requests: Vec<_> = puts.iter().map(|put| self.put_request(put)).collect();
        let answers = stages::answers(&requests);
        let mut results = Vec::with_capacity(puts.len());
        let mut rest = puts;
        for alike in answers.chunk_by(|one, next| one.is_some() == next.is_some()) {
            let (these, others) = std::mem::take(&mut rest).split_at_mut(alike.len());
            rest = others;
            if alike[0].is_some() {
                for (put, answer) in these.iter().zip(alike.iter().flatten()) {
                    // It can have been damaged on its way like any other.
                    let intact = self.check_payload(&put.data, put.hash);
                    if intact.is_ok() {
                        self.repeated.push(results.len());
                    }
                    results.push(intact.map(|()| *answer).map_err(|error| wire_error(&error)));
                }
            } else {
                results.extend(self.put_small_sources(these, &[], false));
            }
        }
        let answered = requests.into_iter().zip(&results).zip(&answers).zip(new);
        let answered = answered
            .filter(|((_, before), new)| *new && before.is_none())
            .filter_map(|(((request, result), _), _)| Some((request?, *result.as_ref().ok()?)));
        stages::remember(self.stage_scope, self.stage_connection, answered.collect());
        results
    }

    /// Whether `put` can be one that this copy has sent before to a name that had to
    /// be free then. Under a grant that keeps files, the copy may replace what it has
    /// published itself. But it sends a file in a batch only once, or the same again.
    fn can_be_repeated(&self, put: &SmallPut) -> bool {
        let replaces_own = self.grant_keeps_files && put.condition == TargetCondition::Any;
        self.needs_free_name(put) || (replaces_own && put.clone_of.is_none())
    }

    /// What stands for `put` if it `can_be_repeated`: the copy, the name, the contents
    /// and the metadata.
    fn put_request(&self, put: &SmallPut) -> Option<stages::PutRequest> {
        if !self.can_be_repeated(put) {
            return None;
        }
        let root = self.destination_root.as_ref()?.identity();
        // It is checked before the file is published, or answered for again.
        let contents = if self.hash_policy.transfer_integrity {
            put.hash
        } else {
            crate::hashing::HashAlgorithm::Xxh3.hash(&put.data)
        };
        let meta = &put.meta;
        let inode_metadata = postcard::to_stdvec(&meta.inode_metadata).ok()?;
        Some(stages::put_request((
            (self.stage_scope, (root.dev, root.ino)),
            (&put.path, put.copy_id, put.flags),
            (put.data.len(), contents),
            (meta.mode, meta.uid, meta.gid, meta.mtime, meta.mtime_nsec),
            inode_metadata,
        )))
    }

    /// Whether `put` is to go to a name that has to be free. A restricted receiver
    /// that keeps existing files drops the condition where it found the name free
    /// itself (`RestrictedAuthority::constrain_publication`). A put that names its
    /// source instead of bringing contents never leaves this machine.
    fn needs_free_name(&self, put: &SmallPut) -> bool {
        let free = match put.condition {
            TargetCondition::Absent => true,
            TargetCondition::Any => {
                self.restricted_destination() && put.scanned == ScannedDestination::Absent
            }
            _ => false,
        };
        free && put.clone_of.is_none()
    }

    /// Publish `puts`, writing those with a patch source from the file it
    /// patches rather than from their data. Puts `built` from patches,
    /// whose data was checked as it arrived, carry no payload hash to check.
    fn put_small_sources(
        &mut self,
        puts: &mut [SmallPut],
        sources: &[Option<PatchSource<'_>>],
        built: bool,
    ) -> Vec<SmallOutcome> {
        // In-place files look their directories up once per batch.
        self.inplace_parents.lock().unwrap().clear();
        self.directory_turns = None;
        let results = self.put_small_sources_in_batch(puts, sources, built);
        self.inplace_parents.lock().unwrap().clear();
        results
    }

    fn put_small_sources_in_batch(
        &mut self,
        puts: &mut [SmallPut],
        sources: &[Option<PatchSource<'_>>],
        built: bool,
    ) -> Vec<SmallOutcome> {
        let mut results: Vec<SmallOutcome> = vec![Ok(None); puts.len()];
        let mut carried = None;
        let mut next = 0;
        // The directory of the last name whose mode this receiver chose.
        let mut held = None;
        // By put, the file whose set-ID bits it may keep, up to the last
        // put that has one (`resolve_publication`).
        let mut replaced: Vec<Option<Replaced>> = Vec::new();
        while next < puts.len() || carried.is_some() {
            if carried.is_none() && puts[next].inplace {
                results[next] = self
                    .put_small(&puts[next])
                    .map_err(|error| wire_error(&error));
                next += 1;
                continue;
            }
            let reserved = ReservedDescriptors::up_to(STAGING_ADMISSION.width() - 1);
            let mut run: Vec<(usize, RootedTarget)> = Vec::with_capacity(1 + reserved.0);
            // A run stays in one directory and names each target once: a
            // repeated target would share its sidecar with the earlier one.
            // The target carried over from the last run is its first name.
            let mut names = HashSet::new();
            if let Some((index, target)) = carried.take() {
                names.extend(sibling_name(&target, &target).map(<[u8]>::to_vec));
                run.push((index, target));
            }
            while run.len() <= reserved.0 && next < puts.len() && !puts[next].inplace {
                let index = next;
                next += 1;
                let target = if built {
                    self.destination_mutation_target(&puts[index].path)
                } else {
                    self.small_target(&puts[index])
                };
                let put = &mut puts[index];
                let target = target.and_then(|target| {
                    if let Some(file) = self.resolve_publication(
                        &target,
                        &mut put.meta,
                        &mut put.flags,
                        &mut held,
                        put.scanned,
                    )? {
                        replaced.resize(index + 1, None);
                        replaced[index] = Some(file);
                    }
                    Ok(target)
                });
                let target = match target {
                    Ok(target) => target,
                    Err(error) => {
                        results[index] = Err(wire_error(&error));
                        continue;
                    }
                };
                let joins = match run.first() {
                    Some((_, first)) => {
                        sibling_name(first, &target).is_some_and(|name| names.insert(name.to_vec()))
                    }
                    None => {
                        names.extend(sibling_name(&target, &target).map(<[u8]>::to_vec));
                        true
                    }
                };
                if !joins {
                    carried = Some((index, target));
                    break;
                }
                run.push((index, target));
            }
            #[cfg(target_os = "linux")]
            {
                let local = |i: usize| waits_for_source(&puts[i]);
                if run
                    .iter()
                    .find(|(i, _)| local(*i))
                    .is_some_and(|(_, target)| !batches_local_reads(target))
                {
                    let retry = wire_error(&NotCloned::ThisFile.into());
                    run.retain(|(i, _)| {
                        if !local(*i) {
                            return true;
                        }
                        results[*i] = Err(retry.clone());
                        false
                    });
                }
            }
            #[cfg(target_os = "linux")]
            if let Some(directory) = fat_batch(built, &run) {
                // A single writer needs no extra descriptors. Honor any wait
                // for bursts to drain without holding admission or the lock.
                drop(reserved);
                drop(STAGING_ADMISSION.enter());
                for (index, target) in run {
                    let old = replaced.get(index).copied().flatten();
                    let put = &puts[index];
                    results[index] = self
                        .publish_fat_small(put, target, old, &directory)
                        .and_then(|(stage, published)| {
                            self.finish_small_stage(put, stage, published)
                        })
                        .map_err(|error| wire_error(&error));
                }
                continue;
            }
            self.put_small_run(&*puts, (sources, &replaced), built, run, &mut results);
        }
        results
    }

    /// With transfer integrity, check the contents a put carries. A
    /// cross-device refusal rules out only ordinary clones. A checked
    /// copy can still use copy_file_range, and a read needs neither.
    pub(super) fn check_put(&self, put: &SmallPut) -> Result<()> {
        if let Some(clone) = &put.clone_of {
            if clone.method == SmallCopy::TryClone
                && put.expected_hash.is_none()
                && unclonable_devices()
                    .lock()
                    .unwrap()
                    .contains(&clone.scanned.dev)
            {
                return Err(NotCloned::ItsDevice.into());
            }
            return Ok(());
        }
        self.check_payload(&put.data, put.hash)
    }

    fn small_target(&mut self, put: &SmallPut) -> Result<RootedTarget> {
        self.check_put(put)?;
        self.destination_mutation_target(&put.path)
    }

    // The batch already checked the payload and the directory. Request
    // exclusive creation directly, without looking up the mount per file.
    #[cfg(target_os = "linux")]
    fn publish_fat_small(
        &mut self,
        put: &SmallPut,
        target: RootedTarget,
        replaced: Option<Replaced>,
        directory: &Mutex<()>,
    ) -> Result<(SmallStage, PublishedStage)> {
        let mode = staged_file_mode(&put.meta, put.flags);
        let policy = written_stage(put, StagePolicy::new(Sidecar::Stage).mode(mode));
        let _writer = directory.lock().unwrap();
        let mut stage = self.open_small_stage(target, &stage_copy_id(put)?, policy)?;
        stage.replaced = replaced;
        self.write_small_stage(put, None, &stage, None)?;
        let published = self.publish_small_stage(put, &stage)?;
        // A FAT mount with the flush option can wait 100 ms on close.
        // Another writer may start as soon as the name has been published.
        Ok((stage, published))
    }

    /// Publish the puts of `run`, with, by put, their patch sources and the
    /// files whose set-ID bits they may keep (`resolve_publication`).
    fn put_small_run(
        &mut self,
        puts: &[SmallPut],
        (sources, replaced): (&[Option<PatchSource<'_>>], &[Option<Replaced>]),
        built: bool,
        run: Vec<(usize, RootedTarget)>,
        results: &mut [SmallOutcome],
    ) {
        let Some((_, first)) = run.first() else {
            return;
        };
        let replaced = |index: usize| replaced.get(index).copied().flatten();
        let Some(burst) = STAGING_ADMISSION.enter() else {
            for (index, _) in run {
                results[index] = self
                    .put_small_with_source(
                        &puts[index],
                        sources.get(index).and_then(Option::as_ref),
                        built,
                        replaced(index),
                    )
                    .map_err(|error| wire_error(&error));
            }
            return;
        };
        if let [(index, _)] = run[..] {
            let clone = puts[index].clone_of.as_ref();
            if clone.is_some_and(|clone| clone.method == SmallCopy::InKernel) {
                // With nothing to do together, this file need not wait for its
                // turn in the directory, which a slow disk can make long.
                let source = sources.get(index).and_then(Option::as_ref);
                results[index] = self
                    .put_small_with_source(&puts[index], source, built, replaced(index))
                    .map_err(|error| wire_error(&error));
                return;
            }
        }
        let (root, directory) = (first.root.clone(), first.relative.clone());
        let under_way = apart::Run::begin(sidecars::apart_runs(), &root, &directory);
        #[cfg(target_os = "linux")]
        let run = if built || !sources.is_empty() {
            run
        } else {
            self.put_run_apart(puts, run, &under_way, results)
        };
        if run.is_empty() {
            return;
        }
        // Keep the gate across the run, but take separate turns for creation
        // and publication so that file writes never occupy a slot.
        #[cfg(target_os = "macos")]
        let gate = root.apfs_batch_gate(&directory);
        #[cfg(target_os = "macos")]
        let turn = || gate.as_ref().map(crate::rooted::directory_gate::apfs_turn);
        #[cfg(not(target_os = "macos"))]
        let turn = || root.mutation_turn(&directory).ok();
        let source = |index: usize| sources.get(index).and_then(Option::as_ref);
        // A coordinator on this machine spreads its workers over the
        // directories of a network filesystem by what this tells.
        let told = !built && !self.restricted_destination() && root.on_network_file_system();
        let mut clock = TurnClock(told.then(|| (Instant::now(), Default::default())));
        let mut stages = Vec::with_capacity(run.len());
        let mut retry = Vec::new();
        {
            // A turn only schedules. If it cannot be taken, the operations
            // themselves report what is wrong with the path.
            let _turn = turn();
            clock.lap(|turns| &mut turns.waited);
            let reuse_clone_staging = run.len() > 1;
            #[cfg(target_os = "macos")]
            let first_index = run[0].0;
            let mut remaining = run.into_iter();
            while let Some((index, target)) = remaining.next() {
                #[cfg(debug_assertions)]
                let refuse = std::env::var("SYQ_TEST_STAGING_LIMIT")
                    .ok()
                    .and_then(|n| n.parse::<usize>().ok())
                    .is_some_and(|limit| stages.len() >= limit);
                #[cfg(not(debug_assertions))]
                let refuse = false;
                let created = if refuse {
                    Err(std::io::Error::from_raw_os_error(libc::EMFILE).into())
                } else {
                    let mode = staged_file_mode(&puts[index].meta, puts[index].flags);
                    let _step = under_way.step();
                    self.create_stage(
                        &puts[index],
                        source(index),
                        target,
                        mode,
                        false,
                        reuse_clone_staging,
                    )
                    .map(|mut stage| {
                        stage.replaced = replaced(index);
                        stage
                    })
                };
                match created {
                    Ok(stage) => stages.push((index, stage)),
                    Err(error)
                        if retry_stage_open(&error, || {
                            if let Some((_, stage)) = stages.first() {
                                on_network_file_system(&stage.file, stage.created.dev())
                            } else {
                                root.resolve_parent(&directory).ok().is_some_and(|parent| {
                                    parent.directory().metadata().ok().is_some_and(|meta| {
                                        on_network_file_system(parent.directory(), meta.dev())
                                    })
                                })
                            }
                        }) =>
                    {
                        STAGING_ADMISSION.reduce();
                        retry.push(index);
                        retry.extend(remaining.map(|(index, _)| index));
                        break;
                    }
                    Err(error) => results[index] = Err(wire_error(&error)),
                }
            }
            #[cfg(target_os = "macos")]
            if reuse_clone_staging {
                if let Err(error) = self.clone_staging.flush() {
                    // This slot can come from an earlier request. Stop before
                    // publication or single-file retries, even for plain puts.
                    let cleanup = wire_error(&error);
                    if let Err(stage_error) = &results[first_index] {
                        // Keep both diagnostics even if every stage failed.
                        results[first_index] = Err(wire_error(
                            &error.context(format!("staging also failed: {stage_error}")),
                        ));
                    }
                    for index in stages.into_iter().map(|(index, _)| index).chain(retry) {
                        results[index] = Err(cleanup.clone());
                    }
                    return;
                }
            }
        }
        clock.lap(|turns| &mut turns.held);
        // Writing data and metadata needs no directory turn. On a network
        // filesystem each step waits a round trip, so the files of a run
        // are written on threads of their own: every worker's runs proceed
        // at once, as when each worker wrote its files in turn. Only this
        // thread records observations, so the whole phase, metadata
        // included, counts as writing.
        let network = stages.first().is_some_and(|(_, stage)| {
            stages.len() > 1 && on_network_file_system(&stage.file, stage.created.dev())
        });
        let pool = network.then(|| self.small_writer_pool()).flatten();
        let written: Vec<Result<()>> = if network {
            let writing = self
                .operation
                .span(crate::transfer_observations::Stage::DestinationWrite);
            let bytes = AtomicU64::new(0);
            let this = &*self;
            let written = map_writes(pool, stages.iter().collect(), |(index, stage)| {
                let _step = under_way.step();
                this.write_small_stage(&puts[*index], source(*index), stage, Some(&bytes))
            });
            writing.bytes(bytes.into_inner());
            written
        } else {
            stages
                .iter()
                .map(|(index, stage)| {
                    self.write_small_stage(&puts[*index], source(*index), stage, None)
                })
                .collect()
        };
        let mut written = written.into_iter();
        stages.retain(
            |(index, _)| match written.next().expect("one result per stage") {
                Ok(()) => true,
                Err(error) => {
                    results[*index] = Err(wire_error(&error));
                    false
                }
            },
        );
        let rechecked =
            self.recheck_clones(stages.iter().map(|(index, stage)| (&puts[*index], stage)));
        let mut rechecked = match rechecked {
            Ok(rechecked) => rechecked.into_iter(),
            Err(error) => {
                for (index, _) in stages {
                    results[index] = Err(wire_error(&error));
                }
                return;
            }
        };
        stages.retain(
            |(index, stage)| match rechecked.next().expect("one result per stage") {
                Ok(()) => true,
                Err(error) => {
                    stream::discard_stage(stage);
                    results[*index] = Err(wire_error(&error));
                    false
                }
            },
        );
        let mut published = Vec::with_capacity(stages.len());
        clock.skip();
        {
            // Replacing files contends across the whole filesystem on some
            // filesystems, so a burst that replaces any waits for admission
            // there first. New names need none.
            let _replacement = stages
                .iter()
                .any(|(index, _)| puts[*index].replaces)
                .then(|| root.replacement_turn());
            let _turn = turn();
            clock.lap(|turns| &mut turns.waited);
            // Reopen from the root at the start of publication. Only ordinary
            // renames borrow this handle. Leave its descriptor available if
            // any publication in the run needs to open its own parent.
            let siblings = if stages.len() > 1
                && !self.restricted_destination()
                && directory.leaf().is_ok_and(|(parent, _)| !parent.is_empty())
                && stages.iter().all(|(i, _)| {
                    matches!(
                        puts[*i].condition,
                        TargetCondition::Any | TargetCondition::Matches { .. }
                    )
                }) {
                root.sibling_directory(&directory).ok()
            } else {
                None
            };
            for (index, stage) in stages {
                let _step = under_way.step();
                match self.publish_rechecked_stage(&puts[index], &stage, siblings.as_ref()) {
                    Ok(staged) => published.push((index, stage, staged)),
                    Err(error) => results[index] = Err(wire_error(&error)),
                }
            }
        }
        clock.lap(|turns| &mut turns.held);
        under_way.note(published.len());
        // Closing a file is a round trip on NFS too, so on a network
        // filesystem the files are finished and closed on threads as well.
        let finish = |(index, stage, staged): (usize, SmallStage, PublishedStage)| {
            let _step = under_way.step();
            let result = self
                .finish_small_stage(&puts[index], stage, staged)
                .map_err(|error| wire_error(&error));
            (index, result)
        };
        let finished = map_writes(pool, published, finish);
        for (index, result) in finished {
            results[index] = result;
        }
        self.note_turns(clock.turns());
        drop(burst);
        if !retry.is_empty() {
            // Other workers must publish and close their existing bursts too.
            // They never wait while holding a burst or directory turn.
            drop(STAGING_ADMISSION.enter());
        }
        for index in retry {
            results[index] = self
                .put_small_with_source(
                    &puts[index],
                    sources.get(index).and_then(Option::as_ref),
                    built,
                    replaced(index),
                )
                .map_err(|error| wire_error(&error));
        }
    }

    /// The threads that the files of a run are written on, on a network
    /// filesystem.
    fn small_writer_pool(&self) -> Option<&rayon::ThreadPool> {
        self.small_writers.get_or_init(small_writers).as_ref()
    }

    /// Add `turns` to those of the batch.
    fn note_turns(&mut self, turns: Option<crate::proto::DirectoryTurns>) {
        if let Some(turns) = turns {
            let all = self.directory_turns.get_or_insert_default();
            all.waited += turns.waited;
            all.held += turns.held;
            all.apart |= turns.apart;
        }
    }

    // A patch can carry its contents in an open basis rather than put.data.
    // The one-file fallback must keep that basis and its validation intact.
    // A put `built` from a patch, whose data was checked as it arrived, has
    // no payload hash to check, whether or not it keeps a basis.
    // A put whose mode its batch resolved may keep the set-ID bits of the
    // file `replaced`.
    fn put_small_with_source(
        &mut self,
        put: &SmallPut,
        source: Option<&PatchSource<'_>>,
        built: bool,
        replaced: Option<Replaced>,
    ) -> Result<Option<(u64, u64)>> {
        if source.is_none() && !built && replaced.is_none() {
            return self.put_small(put);
        }
        let target = if built {
            self.destination_mutation_target(&put.path)?
        } else {
            self.small_target(put)?
        };
        let mode = staged_file_mode(&put.meta, put.flags);
        let mut stage = self.create_stage(put, source, target, mode, false, false)?;
        stage.replaced = replaced;
        self.write_small_stage(put, source, &stage, None)?;
        let published = self.publish_small_stage(put, &stage)?;
        self.finish_small_stage(put, stage, published)
    }

    /// Create the stage of a put, or of a patch with the file it reuses
    /// blocks of, with `mode`. On macOS, where a clone is a new file, a
    /// cloning patch's stage is made as a clone of that file when it can be,
    /// private until publication. On Linux a patch's stage takes a clone or
    /// copy of that file once created; so may any stage that is to be
    /// `fresh`, as a streamed patch's, which may place that file's blocks
    /// itself. Those bytes may be kept from others: the wanted mode, the
    /// group a new file gets, or an ACL inherited from the directory could
    /// let them read them beside the target. So such a stage is created
    /// exclusively (`StagePolicy`), with only the owner's permissions of
    /// `mode`, and publication sets the wanted mode. One whose reused blocks
    /// may be read back and checked before they are kept
    /// (`seed_patch_stage`) is opened for reading too. Nothing reads any
    /// other stage, which holds only the new contents, so it is opened for
    /// writing only, which spares an NFS client a delegation. The stage is
    /// registered, so that an interrupted receiver removes it.
    fn create_stage(
        &mut self,
        put: &SmallPut,
        source: Option<&PatchSource<'_>>,
        target: RootedTarget,
        mode: u32,
        fresh: bool,
        reuse_clone_staging: bool,
    ) -> Result<SmallStage> {
        let copy_id = stage_copy_id(put)?;
        #[cfg(not(target_os = "macos"))]
        let _ = reuse_clone_staging;
        #[cfg(target_os = "macos")]
        if let Some(source) = source {
            let creation = sidecars::begin()?;
            if let Some((partial, label, file)) =
                self.clone_patch_stage(&copy_id, source, &target, reuse_clone_staging)?
            {
                let created = file.metadata()?;
                let stage = SmallStage {
                    target,
                    partial,
                    label,
                    file: file.into(),
                    cloned: true,
                    created,
                    replaced: None,
                };
                stage.register(creation);
                return Ok(stage);
            }
        }
        let policy = StagePolicy::new(Sidecar::Stage);
        if waits_for_source(put) {
            return self.open_small_stage(target, &copy_id, written_stage(put, policy));
        }
        let policy = if fresh || (cfg!(target_os = "linux") && source.is_some()) {
            // A stage that may be read back is opened for reading too.
            let checked =
                source.is_some_and(|source| source.patch.update_in_place || source.guard.is_some());
            let policy = policy.mode(mode & 0o700);
            if checked {
                policy
            } else {
                written_stage(put, policy)
            }
        } else {
            written_stage(put, policy.mode(mode)).new_contents_only()
        };
        self.open_small_stage(target, &copy_id, policy)
    }

    pub(super) fn open_small_stage(
        &mut self,
        target: RootedTarget,
        copy_id: &CopyId,
        policy: StagePolicy,
    ) -> Result<SmallStage> {
        self.uncache_rooted(&target.root, &target.relative);
        let stage = self.open_stage(&target, copy_id, policy)?;
        let created = stage.metadata()?;
        Ok(SmallStage {
            target,
            partial: stage.relative,
            label: stage.label,
            file: stage.file,
            cloned: false,
            created,
            replaced: None,
        })
    }

    /// Clone the file a patch reuses blocks of to the patch's sidecar name,
    /// as the per-file path clones its basis, and return the clone opened.
    /// None when the file cannot be cloned there, or when the clone is not
    /// fit to stage protected data, as a reused sidecar would not be; the
    /// stage is then created as any other, and replaces the clone.
    #[cfg(target_os = "macos")]
    fn clone_patch_stage(
        &mut self,
        copy_id: &CopyId,
        source: &PatchSource<'_>,
        target: &RootedTarget,
        reuse_clone_staging: bool,
    ) -> Result<Option<(RelativePath, PathBuf, File)>> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_BASIS_CLONE_UNSUPPORTED").is_some() {
            return Ok(None);
        }
        self.uncache_rooted(&target.root, &target.relative);
        let metadata = source.old.metadata()?;
        let (partial, label, clone) = with_rooted_partial(target, copy_id, |relative, _| {
            self.uncache_rooted(&target.root, relative);
            let cache = reuse_clone_staging.then(|| self.clone_staging.cache());
            // A clone of a different length fails here; the stage then
            // assembles the file, which reads its reused blocks again.
            target.root.clone_file_open_cached(
                &source.old,
                &metadata,
                relative,
                source.basis.len,
                cache,
            )
        })?;
        let Some(file) = clone else {
            return Ok(None);
        };
        if !self.reusable_partial_permissions(&file)? {
            return Ok(None);
        }
        Ok(Some((partial, label, file)))
    }

    pub(super) fn create_small_stage(
        &mut self,
        put: &SmallPut,
        target: RootedTarget,
    ) -> Result<SmallStage> {
        let mode = staged_file_mode(&put.meta, put.flags);
        self.create_stage(put, None, target, mode, false, false)
    }

    /// Write a staged file's data and metadata, from a patch source when
    /// there is one. The data write is observed, or, on a thread that cannot
    /// record observations, its bytes are added to `unobserved` once written,
    /// whatever the metadata step does.
    pub(super) fn write_small_stage(
        &self,
        put: &SmallPut,
        source: Option<&PatchSource<'_>>,
        stage: &SmallStage,
        unobserved: Option<&AtomicU64>,
    ) -> Result<()> {
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_SMALL_STAGE_READY_FILE",
            "SYQ_TEST_SMALL_STAGE_CONTINUE_FILE",
            "small-file stage before data",
        )?;
        if let Some(source) = source {
            self.write_patch_stage(source, stage, unobserved)?;
        } else if let Some(clone) = &put.clone_of {
            self.clone_small_contents(stage, clone, put.expected_hash.is_some(), unobserved)
                .inspect_err(|_| stream::discard_stage(stage))?;
        } else {
            self.write_small_contents(stage, &put.data, unobserved)?;
        }
        if waits_for_source(put) {
            // A source change takes precedence over a hash mismatch.
            // Finish these stages in recheck_clones, as CopyLocal would
            // wait for the coordinator's recheck before finalizing.
            return Ok(());
        }
        if let Some(expected) = &put.expected_hash {
            let size = source.map_or_else(|| put.size(), |source| source.patch.len);
            // No retry could use the file: its contents are complete.
            stage
                .verify(expected, size)
                .inspect_err(|_| stream::discard_stage(stage))?;
        }
        self.prepare_small_stage(put, stage)
    }

    fn prepare_small_stage(&self, put: &SmallPut, stage: &SmallStage) -> Result<()> {
        stage.prepare_publication(&put.meta, put.flags)?;
        // A new name published by a hard link has its permission check
        // done here, on the writing thread, rather than under the
        // directory's lock as it links (`Root::prepare_link_from`).
        if put.condition == TargetCondition::Absent
            && !self.unchecked_keep
            && stage
                .target
                .root
                .links_new_names_on(stage.created.dev(), &stage.file)
        {
            crate::rooted::Root::prepare_link_from(&stage.file);
        }
        Ok(())
    }

    /// Whether `CopyLocal` copies a file of this size between these two
    /// filesystems without looking for holes, which can make ZFS write out
    /// what is pending first.
    #[cfg(target_os = "linux")]
    fn ignores_holes(&self, source: &File, stage: &SmallStage, size: u64) -> bool {
        let kind = |file| opened_file_system(file).map_or(0, |(_, fs)| fs.file_system_type);
        partial::cross_fs_userspace_copy(kind(source), kind(&stage.file), size, true, false)
    }

    /// Copy the registered file into a new stage. Where requested, try
    /// to clone it first. Its name is checked again before publication
    /// (`recheck_clones`).
    fn clone_small_contents(
        &self,
        stage: &SmallStage,
        clone: &CloneOf,
        checked: bool,
        unobserved: Option<&AtomicU64>,
    ) -> Result<()> {
        let (source, metadata) = self
            .registered_source_target(&clone.source)
            .and_then(|target| {
                open_registered_source_known(&target, self.inode_preservation.open_noatime)
            })
            .and_then(|(file, metadata)| {
                let now = fingerprint(&metadata);
                anyhow::ensure!(now == clone.scanned, "the source changed");
                Ok((file, metadata))
            })
            .context(NotCloned::ThisFile)?;
        let size = metadata.len();
        let buffered = || {
            #[cfg(debug_assertions)]
            Self::delay_small_read();
            let mut data = vec![0; size as usize];
            let reading = unobserved.is_none().then(|| {
                self.operation
                    .span(crate::transfer_observations::Stage::SourceRead)
            });
            source
                .read_exact_at(&mut data, 0)
                .context(NotCloned::ThisFile)?;
            if let Some(reading) = reading {
                reading.bytes(size);
            }
            self.write_small_contents(stage, &data, unobserved)
        };
        if clone.method == SmallCopy::Read {
            #[cfg(debug_assertions)]
            record_test_event("SYQ_TEST_SMALL_CLONES", format_args!("read {size}"))?;
            return buffered();
        }
        // These steps and the looks for holes below are as in CopyLocal.
        let grouped = clone.method == SmallCopy::InKernel;
        let in_kernel = grouped || checked;
        // A file can have few blocks because it is compressed, too.
        #[cfg(target_os = "linux")]
        let dense = std::cell::LazyCell::new(|| {
            crate::sparse::seek_extent(&source, 0, libc::SEEK_HOLE).is_ok_and(|hole| hole >= size)
        });
        let copying = unobserved.is_none().then(|| {
            self.operation
                .span(crate::transfer_observations::Stage::FilesystemCopy)
        });
        #[cfg(target_os = "linux")]
        let mut cloned = crate::local_copy::clone_whole(&source, &stage.file, size);
        #[cfg(not(target_os = "linux"))]
        let cloned: io::Result<()> = Err(io::ErrorKind::Unsupported.into());
        // Leave a file that CopyLocal would scan for holes to that path.
        // In particular, a low block count on ZFS can just mean a recent
        // write, and a SEEK_HOLE there can force the transaction to sync.
        #[cfg(target_os = "linux")]
        if in_kernel
            && cloned.is_err()
            && metadata.blocks().saturating_mul(512) < size
            && opened_file_system(&source).map_or(true, |(_, fs)| {
                crate::sparse::Spans::worthwhile(&source, fs.file_system_type, &metadata)
            })
            && !(grouped && *dense)
        {
            return Err(NotCloned::ThisFile.into());
        }
        #[cfg(debug_assertions)]
        record_test_event(
            "SYQ_TEST_SMALL_CLONES",
            format_args!("{} {size}", if cloned.is_ok() { "clone" } else { "copy" }),
        )?;
        #[cfg(target_os = "linux")]
        if in_kernel && cloned.is_err() {
            if grouped {
                // The kernel then reads from disk in larger requests.
                // SAFETY: the descriptor stays open, and the advice changes no data.
                unsafe {
                    libc::posix_fadvise(source.as_raw_fd(), 0, 0, libc::POSIX_FADV_SEQUENTIAL);
                }
            }
            let length = self.stage_length(stage)?;
            let taking = length.as_ref().map(|length| length.alone());
            let copied = basis_copy::DonorCopy::new(&source, &stage.file)
                .kernel(0, size)
                .with_context(|| {
                    format!(
                        "copy_file_range {} -> {}",
                        OsStr::from_bytes(clone.source.relative()).to_string_lossy(),
                        stage.label.display()
                    )
                })?;
            drop(taking);
            if copied == size {
                // As with the buffered fallback, let Linux collect small
                // files instead of requesting writeback for each one.
                if let Some(target) = self.writeback_target(stage) {
                    target.whole(&stage.file, size)?;
                }
                cloned = Ok(());
            } else if metadata.blocks().saturating_mul(512) < size
                && crate::sparse::reliable_extent_map(&source, &metadata)
                && !(grouped && (self.ignores_holes(&source, stage, size) || *dense))
            {
                // When the kernel refuses, the individual transfer can
                // still find holes on the range path (notably from ZFS).
                return Err(NotCloned::ThisFile.into());
            }
        }
        let Err(refusal) = cloned else {
            if let Some(copying) = copying {
                copying.bytes(size);
            } else if let Some(total) = unobserved {
                total.fetch_add(size, Ordering::Relaxed);
            }
            return Ok(());
        };
        drop(copying);
        if !in_kernel && refusal.raw_os_error() == Some(libc::EXDEV) {
            // They are on different filesystems. Later files from there are
            // refused before they are staged (`check_put`), so that the sender
            // reads them and sees how long that takes.
            let mut refused = unclonable_devices().lock().unwrap();
            refused.insert(clone.scanned.dev);
        }
        // Even after a short copy followed by a refusal, replace the
        // whole range. A short source read must fail before publication.
        buffered()
    }

    /// Look the sources of cloned files up again by their paths, as those of
    /// files that were read are once all of a group have been (`recheck_small_sources`).
    /// An open file does not show that its directory is another one now.
    fn recheck_clones<'a>(
        &self,
        puts: impl Iterator<Item = (&'a SmallPut, &'a SmallStage)> + Clone,
    ) -> Result<Vec<Result<()>>> {
        #[cfg(debug_assertions)]
        if puts.clone().any(|(put, _)| put.clone_of.is_some()) {
            test_race_barrier(
                "SYQ_TEST_SOURCE_RECHECK_READY_FILE",
                "SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE",
                "small-file source recheck before publication",
            )?;
        }
        let mut parent = None;
        let recheck = |(put, stage): (&SmallPut, &SmallStage)| {
            let Some(clone) = &put.clone_of else {
                return Ok(());
            };
            let now = self
                .registered_source_handle(&clone.source)
                .and_then(|handle| stat_registered(handle, &mut parent, &clone.source))
                .context(NotCloned::ThisFile)?;
            let unchanged = now.is_some_and(|now| {
                now.kind == Kind::File
                    && (now.mtime, now.mtime_nsec) == clone.mtime
                    && crate::sched::SourceFile::from(now).fingerprint() == clone.scanned
            });
            if !unchanged {
                return Err(anyhow::anyhow!("the source changed").context(NotCloned::ThisFile));
            }
            if let Some(expected) = &put.expected_hash {
                // A directory may be replaced during the readback. The
                // next name must resolve from the registered root.
                parent = None;
                stage.verify(expected, put.size())?;
            }
            Ok(())
        };
        Ok(puts.map(recheck).collect())
    }

    pub(super) fn write_small_contents(
        &self,
        stage: &SmallStage,
        data: &[u8],
        unobserved: Option<&AtomicU64>,
    ) -> Result<()> {
        self.preallocate_stage(stage, data.len() as u64)?;
        #[cfg(target_os = "linux")]
        let target = if data.is_empty() {
            None
        } else {
            self.writeback_target(stage)
        };
        let writing = unobserved.is_none().then(|| {
            self.operation
                .span(crate::transfer_observations::Stage::DestinationWrite)
        });
        // Assembled contents can be the old file's in part.
        let length = self.stage_length(stage)?;
        let taking = length.as_ref().map(|length| length.alone());
        write_data(&stage.file, data, 0, self.sparse)
            .with_context(|| format!("write {}", stage.label.display()))?;
        drop(taking);
        let bytes = data.len() as u64;
        if let Some(writing) = writing {
            writing.bytes(bytes);
        } else if let Some(total) = unobserved {
            total.fetch_add(bytes, Ordering::Relaxed);
        }
        #[cfg(target_os = "linux")]
        if let Some(target) = target {
            target.whole(&stage.file, bytes)?;
        }
        Ok(())
    }

    /// Publication re-resolves both names from the root and checks the staged
    /// name against the held inode immediately before the rename.
    pub(super) fn publish_small_stage(
        &self,
        put: &SmallPut,
        stage: &SmallStage,
    ) -> Result<PublishedStage> {
        for rechecked in self.recheck_clones(std::iter::once((put, stage)))? {
            rechecked.inspect_err(|_| stream::discard_stage(stage))?;
        }
        self.publish_rechecked_stage(put, stage, None)
    }

    fn publish_rechecked_stage(
        &self,
        put: &SmallPut,
        stage: &SmallStage,
        siblings: Option<&crate::rooted::SiblingDirectory<'_>>,
    ) -> Result<PublishedStage> {
        // Keep the local copy private through sibling readbacks and
        // the wait for the directory. Give it its final permissions only
        // when we are ready to rename it.
        if waits_for_source(put) {
            self.prepare_small_stage(put, stage)
                .inspect_err(|_| stream::discard_stage(stage))?;
        }
        stage.publish(put.condition, self.publication_permissions(), siblings)
    }

    fn publication_permissions(&self) -> (Option<&owned::OwnedObjects>, bool, bool) {
        (
            self.owned.as_deref(),
            self.skips_unmet_conditions,
            self.unchecked_keep,
        )
    }

    /// Finish a published stage and close its file, then remove what is
    /// left of its staged name.
    pub(super) fn finish_small_stage(
        &self,
        put: &SmallPut,
        stage: SmallStage,
        published: PublishedStage,
    ) -> Result<Option<(u64, u64)>> {
        stage.finish(&put.meta, put.flags, published)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_reduction_drains_admitted_bursts_before_retry() {
        let admission = StagingAdmission::new();
        let first = admission.enter().unwrap();
        let second = admission.enter().unwrap();
        assert_eq!(admission.width(), BURST);
        admission.reduce();
        assert_eq!(admission.width(), 1);
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::channel();
            let admission = &admission;
            let waiter = scope.spawn(move || {
                assert!(admission.enter().is_none());
                tx.send(()).unwrap();
            });
            drop(first);
            assert!(rx
                .recv_timeout(std::time::Duration::from_millis(20))
                .is_err());
            drop(second);
            rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
            waiter.join().unwrap();
        });
        assert!(admission.enter().is_none());
    }

    #[test]
    fn staging_permission_recovery_requires_network_filesystem() {
        for errno in [libc::EMFILE, libc::ENFILE] {
            let error = io::Error::from_raw_os_error(errno).into();
            assert!(retry_stage_open(&error, || panic!(
                "no filesystem query needed"
            )));
        }
        let permission = io::Error::from_raw_os_error(libc::EPERM).into();
        assert!(!retry_stage_open(&permission, || false));
        assert!(retry_stage_open(&permission, || true));
        let denied = io::Error::from_raw_os_error(libc::EACCES).into();
        assert!(!retry_stage_open(&denied, || panic!(
            "no filesystem query needed"
        )));
    }

    fn put(path: &str, data: &[u8]) -> SmallPut {
        SmallPut {
            path: path.as_bytes().to_vec(),
            copy_id: [2; 16],
            data: data.to_vec(),
            hash: content_digest(data),
            meta: Meta {
                mode: 0o600,
                uid: 0,
                gid: 0,
                mtime: 0,
                mtime_nsec: 0,
                inode_metadata: None,
            },
            flags: 0,
            inplace: false,
            condition: TargetCondition::Any,
            replaces: false,
            scanned: ScannedDestination::Unknown,
            clone_of: None,
            expected_hash: None,
        }
    }

    fn receiver(directory: &Path) -> FsOps {
        let mut ops = FsOps::new();
        ops.install_destination(File::open(directory).unwrap(), b"logical")
            .unwrap();
        ops
    }

    /// A put for a name that has to be free.
    fn new_put(path: &str, data: &[u8]) -> SmallPut {
        let mut put = put(path, data);
        put.condition = TargetCondition::Absent;
        put.flags = flags::TIMES | flags::REPORT_IDENTITY;
        (put.meta.mtime, put.meta.mtime_nsec) = (1_600_000_000, 123_456_789);
        put
    }

    /// The answer to a new file can get lost with the connection. Sent again over
    /// another, the same request gets the first answer again, whatever somebody has
    /// done with the file since, and leaves the name alone.
    #[test]
    fn a_new_file_sent_again_gets_the_first_answer() {
        type Change = fn(&Path, &Path);
        let changes: [(&str, Change); 7] = [
            ("nothing", |_, _| {}),
            ("it was removed", |file, _| fs::remove_file(file).unwrap()),
            ("another file is there", |file, aside| {
                fs::rename(file, aside).unwrap();
                fs::write(file, b"other").unwrap();
            }),
            ("it was changed", |file, _| {
                let file = File::options().write(true).open(file).unwrap();
                file.write_all_at(b"changed", 0).unwrap();
            }),
            ("it cannot be read", |file, _| {
                let mode = std::os::unix::fs::PermissionsExt::from_mode(0o000);
                fs::set_permissions(file, mode).unwrap();
            }),
            ("a symlink is there", |file, aside| {
                fs::rename(file, aside).unwrap();
                std::os::unix::fs::symlink(aside, file).unwrap();
            }),
            ("a directory is there", |file, _| {
                fs::remove_file(file).unwrap();
                fs::create_dir(file).unwrap();
            }),
        ];
        for (change, make) in changes {
            let temporary = crate::test_support::tempdir().unwrap();
            let root = temporary.path().join("root");
            fs::create_dir(&root).unwrap();
            let scope = StageScope::new();
            let send = |puts: &[SmallPut]| {
                // Where inode numbers show nothing, as on SSHFS, this works too.
                let mut ops = receiver(&root);
                let known = ops.destination_root.as_ref().unwrap();
                let mut profile = known.profile();
                profile.link_counts_trusted = false;
                known.assume_profile_for_test(profile);
                ops.set_stage_scope(scope.get());
                let results = ops.put_small_batch(&mut puts.to_vec());
                (results, ops.take_repeated())
            };
            let puts = ["a", "file", "z"].map(|name| new_put(name, b"data"));
            let (first, repeated) = send(&puts[1..]);
            assert!(first.iter().all(Result::is_ok), "{change}: {first:?}");
            assert_eq!(repeated, [0; 0], "{change}");
            let file = root.join("file");
            let identity =
                |path: &Path| fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()));
            let published = identity(&file);
            assert_eq!(first[0].as_ref().unwrap(), &published, "{change}");
            make(&file, &temporary.path().join("aside"));
            let state = || {
                let now = fs::symlink_metadata(&file).ok()?;
                Some((
                    now.ino(),
                    now.mode(),
                    now.len(),
                    now.ctime(),
                    now.ctime_nsec(),
                ))
            };
            let before = state();
            // Twice, as the second answer can be lost too, and with a file among them
            // that did not arrive the first time.
            for new in [true, false] {
                let (again, repeated) = send(&puts);
                assert_eq!(again[1..], first, "{change}");
                assert!(again[0].is_ok(), "{change}: {again:?}");
                let expected: &[usize] = if new { &[1, 2] } else { &[0, 1, 2] };
                assert_eq!(repeated, expected, "{change}");
                assert_eq!(state(), before, "{change}");
            }
            assert!(sidecars(&root).is_empty(), "{change}");
        }
    }

    /// Anything else finds the name taken, as it always has.
    #[test]
    fn another_request_for_a_published_file_finds_the_name_taken() {
        type Edit = fn(&mut SmallPut);
        let edits: [(&str, Edit); 9] = [
            ("contents", |put| put.data = b"Data".to_vec()),
            ("length", |put| put.data.push(0)),
            ("time", |put| put.meta.mtime += 1),
            ("time below a second", |put| put.meta.mtime_nsec += 1),
            ("mode", |put| put.meta.mode ^= 0o044),
            ("owner", |put| put.meta.uid += 1),
            ("what is applied", |put| put.flags ^= flags::TIMES),
            ("access time", |put| {
                put.meta.inode_metadata = Some(Box::new(crate::inode_metadata::InodeMetadata {
                    atime: Some(crate::inode_metadata::Timestamp {
                        seconds: 1,
                        nanoseconds: 0,
                    }),
                    ..Default::default()
                }));
            }),
            ("copy id", |put| put.copy_id[0] ^= 1),
        ];
        for integrity in [false, true] {
            let temporary = crate::test_support::tempdir().unwrap();
            let (scope, another) = (StageScope::new(), StageScope::new());
            let send = |scope: &StageScope, put: &SmallPut| {
                let mut ops = receiver(temporary.path());
                ops.set_stage_scope(scope.get());
                ops.hash_policy.transfer_integrity = integrity;
                let mut put = put.clone();
                put.hash = content_digest(&put.data);
                let result = ops.put_small_batch(&mut [put]).pop().unwrap();
                (result.is_ok(), ops.take_repeated().len())
            };
            let first = new_put("file", b"data");
            assert_eq!(send(&scope, &first), (true, 0));
            for (edited, edit) in edits {
                let mut put = first.clone();
                edit(&mut put);
                assert_eq!(send(&scope, &put), (false, 0), "{edited}");
            }
            assert_eq!(send(&another, &first), (false, 0));
            assert_eq!(send(&scope, &first), (true, 1));
            assert_eq!(fs::read(temporary.path().join("file")).unwrap(), b"data");
            // Damaged on its way, one that has the first one's hash is refused.
            if integrity {
                let mut ops = receiver(temporary.path());
                ops.set_stage_scope(scope.get());
                ops.hash_policy.transfer_integrity = true;
                let intact = SmallPut {
                    hash: content_digest(b"data"),
                    ..first.clone()
                };
                let mut damaged = intact.clone();
                damaged.data = b"dama".to_vec();
                let results = ops.put_small_batch(&mut [damaged, intact]);
                let error = results[0].as_ref().unwrap_err();
                let corrupted = wire_error(&CorruptedInTransit.into());
                assert_eq!(error.message, corrupted.message);
                assert!(results[1].is_ok(), "{results:?}");
                assert_eq!(ops.take_repeated(), [1]);
            }
            // One that failed is not remembered, and can succeed later.
            let mut damaged = new_put("later", b"data");
            fs::create_dir(temporary.path().join("later")).unwrap();
            assert_eq!(send(&scope, &damaged), (false, 0));
            fs::remove_dir(temporary.path().join("later")).unwrap();
            assert_eq!(send(&scope, &damaged), (true, 0));
            damaged.data = b"other".to_vec();
            fs::remove_file(temporary.path().join("later")).unwrap();
            assert_eq!(send(&scope, &damaged), (true, 0));
        }
    }

    /// What was repeated is known until the next request, on every receiver.
    #[test]
    fn each_request_says_only_of_its_own_files_that_they_were_repeated() {
        let temporary = crate::test_support::tempdir().unwrap();
        let scope = StageScope::new();
        let mut ops = receiver(temporary.path());
        ops.set_stage_scope(scope.get());
        let batch = |names: &[&str]| {
            let put = |name: &&str| new_put(&format!("logical/{name}"), b"data");
            Request::PutSmallBatch(names.iter().map(put).collect())
        };
        for (names, repeated) in [
            (&["a", "b"][..], &[][..]),
            (&["a", "b"], &[0, 1]),
            (&["c", "b"], &[1]),
            (&["c"], &[0]),
            (&["d"], &[]),
        ] {
            let response = ops.handle(&batch(names));
            assert!(
                matches!(&response, Response::PublishedBatch(results)
                    if results.iter().all(Result::is_ok)),
                "{response:?}"
            );
            assert_eq!(ops.repeated, repeated, "{names:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_checked_copy_looks_up_the_next_sibling_after_reading_the_first_stage() {
        use crate::hashing::{Digest, ExpectedHashes, HashAlgorithm};
        let tree = crate::test_support::tempdir().unwrap();
        let dir = tree.path();
        let parent = dir.join("sub");
        fs::create_dir(&parent).unwrap();
        let (mut ops, roots, _control) = crate::fsops::tests::registered_source_worker(&[dir]);
        ops.install_destination(File::open(dir).unwrap(), b"logical")
            .unwrap();
        let files = ["a", "b"].map(|name| {
            let path = parent.join(name);
            fs::write(&path, b"old").unwrap();
            let meta = fs::metadata(path).unwrap();
            let mut item = put(name, b"");
            item.meta.mode = 0o666;
            item.flags = flags::MODE;
            let algo = HashAlgorithm::Sha256;
            item.expected_hash = Some(ExpectedHashes::Single(Digest::from_hash(
                algo,
                &algo.hash(b"old"),
            )));
            item.clone_of = Some(Box::new(CloneOf {
                method: SmallCopy::TryClone,
                source: roots[0].join(format!("sub/{name}").as_bytes()).unwrap(),
                scanned: fingerprint(&meta),
                mtime: (meta.mtime(), meta.mtime_nsec() as u32),
            }));
            let target = ops.small_target(&item).unwrap();
            let stage = ops.create_small_stage(&item, target).unwrap();
            stage.file.write_all_at(b"old", 0).unwrap();
            (item, stage)
        });
        // The directory is replaced while the first stage is being
        // checked. The original directory is still openable under "old".
        let stages = files.iter().enumerate().map(|(i, (item, stage))| {
            if i == 1 {
                // Verification of one sibling must not give other
                // writers access while the next file is being checked.
                assert_eq!(files[0].1.file.metadata().unwrap().mode() & 0o077, 0);
                fs::rename(&parent, dir.join("old")).unwrap();
                fs::create_dir(&parent).unwrap();
                fs::write(parent.join("b"), b"new").unwrap();
            }
            (item, stage)
        });
        let rechecked = ops.recheck_clones(stages).unwrap();
        assert!(rechecked[0].is_ok());
        assert!(rechecked[1].as_ref().unwrap_err().is::<NotCloned>());
        let [(first, stage), _] = files;
        let published = ops.publish_rechecked_stage(&first, &stage, None).unwrap();
        ops.finish_small_stage(&first, stage, published).unwrap();
        assert_eq!(fs::metadata(dir.join("a")).unwrap().mode() & 0o777, 0o666);
    }

    /// Only files that may not replace anything are remembered. A clone brings no
    /// contents, and never comes from another machine.
    #[test]
    fn only_new_files_with_contents_are_remembered() {
        let temporary = crate::test_support::tempdir().unwrap();
        let source = temporary.path().join("source");
        fs::write(&source, b"").unwrap();
        let (_coordinator, registered, _worker) =
            crate::fsops::tests::registered_source_worker(&[&source]);
        let ops = receiver(temporary.path());
        let new = new_put("file", b"");
        assert!(ops.put_request(&new).is_some());
        assert_eq!(ops.put_request(&new), ops.put_request(&new.clone()));
        assert!(ops.put_request(&put("file", b"")).is_none());
        let mut cloned = new.clone();
        cloned.clone_of = Some(Box::new(CloneOf {
            method: SmallCopy::TryClone,
            source: registered[0].clone(),
            scanned: fingerprint(&fs::metadata(temporary.path()).unwrap()),
            mtime: (0, 0),
        }));
        assert!(ops.put_request(&cloned).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fat_writers_publish_checked_files_and_release_the_directory_before_close() {
        let tree = crate::test_support::tempdir().unwrap();
        let mut ops = receiver(tree.path());
        ops.hash_policy.transfer_integrity = true;
        let gate = Mutex::new(());
        let file = tree.path().join("photo");
        for bytes in [b"new contents".as_slice(), b"short"] {
            let item = put("photo", bytes);
            let target = ops.small_target(&item).unwrap();
            let (stage, published) = ops.publish_fat_small(&item, target, None, &gate).unwrap();
            assert!(gate.try_lock().is_ok());
            assert_eq!(fs::read(&file).unwrap(), bytes);
            ops.finish_small_stage(&item, stage, published).unwrap();
            assert_eq!(fs::read(&file).unwrap(), bytes);
            assert_eq!(fs::read_dir(tree.path()).unwrap().count(), 1);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn plain_small_batch_reports_cleanup_failure_from_an_earlier_clone() {
        let tree = crate::test_support::tempdir().unwrap();
        fs::write(tree.path().join("source"), b"original").unwrap();
        let source = File::open(tree.path().join("source")).unwrap();
        let mut ops = receiver(tree.path());
        let root = ops.destination_root.as_ref().unwrap();
        if !crate::rooted::filesystem_is(&source, b"apfs").unwrap() {
            return;
        }
        assert!(root
            .clone_file_open_cached(
                &source,
                &source.metadata().unwrap(),
                &RelativePath::new(b"clone").unwrap(),
                8,
                Some(ops.clone_staging.cache()),
            )
            .unwrap()
            .is_some());
        let staging = fs::read_dir(tree.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.file_name()
                    .unwrap()
                    .as_bytes()
                    .starts_with(b".syq-swap-")
            })
            .unwrap();
        fs::write(staging.join("keep"), b"occupied").unwrap();

        let results = ops.put_small_batch(&mut [put("a", b"a"), put("b", b"b")]);
        for result in results {
            assert_eq!(result.unwrap_err().raw_os_error, Some(libc::ENOTEMPTY));
        }
        assert!(!tree.path().join("a").exists());
        assert!(!tree.path().join("b").exists());
        assert!(staging.join("keep").exists());
    }

    #[test]
    fn sibling_publication_does_not_follow_a_replaced_parent() {
        let temporary = crate::test_support::tempdir().unwrap();
        let base = temporary.path();
        fs::create_dir(base.join("selected")).unwrap();
        fs::create_dir(base.join("other")).unwrap();
        fs::write(base.join("other/b"), b"untouched").unwrap();
        let mut ops = receiver(base);
        let _hook = crate::rooted::install_publication_test_hook(
            ops.destination_root.as_ref().unwrap().identity(),
            &RelativePath::new(b"selected/a").unwrap(),
            crate::rooted::PublicationTestPoint::AfterAnyRename,
            {
                let base = base.to_owned();
                move || {
                    fs::rename(base.join("selected"), base.join("held")).unwrap();
                    std::os::unix::fs::symlink("other", base.join("selected")).unwrap();
                }
            },
        );
        let results =
            ops.put_small_batch(&mut [put("selected/a", b"first"), put("selected/b", b"second")]);
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(fs::read(base.join("held/b")).unwrap(), b"second");
        assert_eq!(fs::read(base.join("held/a")).unwrap(), b"first");
        assert_eq!(fs::read(base.join("other/b")).unwrap(), b"untouched");
    }

    #[test]
    fn mixed_sibling_publications_reuse_the_last_parent_descriptor() {
        use crate::process::CommandExt as _;

        // Change the descriptor limit only in this test's own process.
        const CHILD: &str = "SYQ_TEST_MIXED_SIBLING_FDS";
        if std::env::var_os(CHILD).is_none() {
            let name = "fsops::small_batch::tests::mixed_sibling_publications_reuse_the_last_parent_descriptor";
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .env(CHILD, "1")
                .capture_output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }
        let mut limits = nofile_limits().unwrap();
        limits.rlim_cur = limits.rlim_cur.min(64);
        set_nofile_limits(&limits).unwrap();

        let temporary = crate::test_support::tempdir().unwrap();
        let parent = temporary.path().join("selected");
        fs::create_dir(&parent).unwrap();
        let mut ops = receiver(temporary.path());
        let held = Arc::new(Mutex::new(Vec::new()));
        let _hook = crate::rooted::install_publication_test_hook(
            ops.destination_root.as_ref().unwrap().identity(),
            &RelativePath::new(b"selected/a").unwrap(),
            crate::rooted::PublicationTestPoint::AfterAnyRename,
            {
                let held = held.clone();
                move || {
                    // The first rename still holds its parent. Releasing that
                    // descriptor must suffice for the second publication.
                    let mut held = held.lock().unwrap();
                    loop {
                        match File::open("/dev/null") {
                            Ok(file) => held.push(file),
                            Err(error) => {
                                assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                                break;
                            }
                        }
                    }
                }
            },
        );
        let mut puts = [put("selected/a", b"first"), put("selected/b", b"second")];
        puts[1].condition = TargetCondition::Absent;
        let results = ops.put_small_batch(&mut puts);
        assert!(!held.lock().unwrap().is_empty());
        drop(held);
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(fs::read(parent.join("a")).unwrap(), b"first");
        assert_eq!(fs::read(parent.join("b")).unwrap(), b"second");
    }

    fn entries(directory: &Path) -> usize {
        fs::read_dir(directory).unwrap().count()
    }

    /// Run `f` with this thread's clones refused when `refused`, as on a
    /// filesystem that cannot clone, so patches copy the file they replace.
    fn refusing_clones<R>(refused: bool, f: impl FnOnce() -> R) -> R {
        #[cfg(target_os = "linux")]
        super::super::basis_copy::REFUSE_CLONES.set(refused);
        #[cfg(not(target_os = "linux"))]
        let _ = refused;
        let result = f();
        #[cfg(target_os = "linux")]
        super::super::basis_copy::REFUSE_CLONES.set(false);
        result
    }

    /// A patch publishing `new` in blocks of `block` bytes, reusing each
    /// block whose hash `hashed` holds at its index.
    fn patch_from(
        name: &str,
        new: &[u8],
        block: u64,
        hashed: &ExistingHashes,
        algorithm: crate::hashing::HashAlgorithm,
    ) -> SmallPatch {
        let mut reuse = Vec::new();
        let mut data = Vec::new();
        for (index, chunk) in new.chunks(block as usize).enumerate() {
            let hash = algorithm.hash(chunk);
            if hashed.hashes.get(index) == Some(&hash) {
                reuse.push(Some(hash));
            } else {
                reuse.push(None);
                data.extend_from_slice(chunk);
            }
        }
        SmallPatch {
            path: name.as_bytes().to_vec(),
            copy_id: [4; 16],
            len: new.len() as u64,
            block,
            reuse,
            hash: content_digest(&data),
            data,
            basis: hashed.fingerprint,
            meta: put(name, b"").meta,
            flags: 0,
            unchanged_flags: 0,
            condition: TargetCondition::Any,
            update_in_place: false,
            keep_only: false,
            expected_hash: None,
            replace: false,
        }
    }

    /// Whether the filesystem holding `directory` clones files, probed apart
    /// from the code under test. Linux clones on some filesystems only;
    /// macOS CI runs on APFS, which clones.
    fn clones_files(directory: &Path) -> bool {
        let probe = directory.join("clone-probe");
        fs::write(&probe, [1; 4096]).unwrap();
        let source = File::open(&probe).unwrap();
        #[cfg(target_os = "linux")]
        let cloned = crate::local_copy::try_clone(
            &source,
            &File::create(directory.join("clone-probe-copy")).unwrap(),
            4096,
        );
        #[cfg(target_os = "macos")]
        let cloned = unsafe {
            libc::fclonefileat(
                source.as_raw_fd(),
                File::open(directory).unwrap().as_raw_fd(),
                c"clone-probe-copy".as_ptr(),
                0,
            )
        } == 0;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let cloned = false;
        let _ = fs::remove_file(directory.join("clone-probe-copy"));
        fs::remove_file(&probe).unwrap();
        assert!(
            cloned || !cfg!(target_os = "macos") || std::env::var_os("GITHUB_ACTIONS").is_none(),
            "macOS CI requires a TMPDIR that clones files"
        );
        cloned
    }

    #[test]
    fn large_comparison_blocks_keep_one_chunk_of_scratch_space() {
        use crate::hashing::HashAlgorithm;
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let block = 2 * HASH_CHUNK_BYTES;
        let bytes: Vec<_> = (0..block + HASH_CHUNK_BYTES + 1)
            .map(|i| (i % 251) as u8)
            .collect();
        fs::write(directory.join("file"), &bytes).unwrap();
        for algorithm in [
            HashAlgorithm::Blake3,
            HashAlgorithm::Sha256,
            HashAlgorithm::Md5,
            HashAlgorithm::Xxh3,
        ] {
            let mut ops = receiver(directory);
            ops.hash_policy.algorithm = algorithm;
            let read = ExistingRead {
                path: b"file".to_vec(),
                len: bytes.len() as u64,
                condition: TargetCondition::Any,
            };
            let mut scratch = Vec::new();
            let existing = ops
                .hash_existing(block, &read, &mut scratch, false)
                .unwrap();
            let expected: Vec<_> = bytes
                .chunks(block as usize)
                .map(|b| algorithm.hash(b))
                .collect();
            assert_eq!(existing.hashes, expected);
            assert!(scratch.len() <= HASH_CHUNK_BYTES as usize);
        }
    }

    #[test]
    fn existing_files_are_hashed_in_whole_blocks_and_patched_from_them() {
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let block = MIN_HASH_BLOCK_BYTES;
        let blocks = |seed: u8, count: usize| -> Vec<u8> {
            (0..count as u64 * block)
                .map(|i| (i % 251) as u8 ^ seed)
                .collect()
        };
        let old = blocks(0, 3);
        for name in ["same", "edited", "raced"] {
            fs::write(directory.join(name), &old).unwrap();
        }
        let mut ops = receiver(directory);
        let algorithm = ops.hash_policy.algorithm;
        let read = |name: &str, len| ExistingRead {
            path: name.as_bytes().to_vec(),
            len,
            condition: TargetCondition::Any,
        };
        let longer = 3 * block + 10;
        let hashed = ops.hash_existing_batch(
            block,
            &[
                read("same", 3 * block),
                read("edited", longer),
                read("missing", 1),
            ],
            0,
        );
        // A block the file holds only in part has no hash.
        let expected: Vec<_> = old
            .chunks(block as usize)
            .map(|chunk| algorithm.hash(chunk))
            .collect();
        let same = hashed[0].as_ref().unwrap();
        assert_eq!(same.hashes, expected);
        assert_eq!(same.fingerprint.unwrap().len, old.len() as u64);
        assert_eq!(hashed[1].as_ref().unwrap().hashes, expected);
        let missing = hashed[2].as_ref().unwrap();
        assert!(missing.fingerprint.is_none() && missing.hashes.is_empty() && !missing.partials);

        let patch =
            |name: &str, len, reuse: Vec<Option<ContentDigest>>, data: Vec<u8>| SmallPatch {
                path: name.as_bytes().to_vec(),
                copy_id: [3; 16],
                len,
                block,
                reuse,
                hash: content_digest(&data),
                data,
                basis: same.fingerprint,
                meta: Meta {
                    mtime: 1_234_567_890,
                    ..put(name, b"").meta
                },
                flags: 0,
                unchanged_flags: flags::TIMES,
                condition: TargetCondition::Any,
                update_in_place: false,
                keep_only: false,
                expected_hash: None,
                replace: false,
            };
        let reuse_all: Vec<_> = expected.iter().copied().map(Some).collect();
        let mut new_tail = vec![7u8; block as usize];
        new_tail.extend_from_slice(b"0123456789");
        let mut edited = old[..2 * block as usize].to_vec();
        edited.extend_from_slice(&new_tail);
        let inode = |name: &str| fs::metadata(directory.join(name)).unwrap().ino();
        let before = (inode("same"), inode("edited"));
        // Change a reused block of "raced" after it was hashed.
        let mut raced = old.clone();
        raced[5] ^= 1;
        fs::write(directory.join("raced"), &raced).unwrap();
        let mut same_patch = patch("same", 3 * block, reuse_all.clone(), Vec::new());
        same_patch.basis = same.fingerprint;
        let results = ops
            .patch_small_batch(&[
                same_patch,
                patch(
                    "edited",
                    longer,
                    vec![reuse_all[0], reuse_all[1], None, None],
                    new_tail,
                ),
                patch(
                    "raced",
                    3 * block,
                    vec![reuse_all[0], None, None],
                    old[block as usize..].to_vec(),
                ),
            ])
            .unwrap();
        // The unchanged file is kept with the new times; the edited one is
        // published from two reused blocks and the new tail.
        assert_eq!(
            results[0],
            Ok(SmallPatched {
                kept: Some(MetadataOutcome {
                    changed: flags::TIMES,
                    kept: 0
                }),
                identity: None,
                replaced: None
            })
        );
        assert_eq!(inode("same"), before.0);
        assert_eq!(
            fs::metadata(directory.join("same")).unwrap().mtime(),
            1_234_567_890
        );
        assert_eq!(
            results[1],
            Ok(SmallPatched {
                kept: None,
                identity: None,
                replaced: None
            })
        );
        assert_ne!(inode("edited"), before.1);
        assert_eq!(fs::read(directory.join("edited")).unwrap(), edited);
        // A reused block that changed fails that file and writes nothing.
        assert!(results[2].is_err(), "{:?}", results[2]);
        assert_eq!(fs::read(directory.join("raced")).unwrap(), raced);
        assert_eq!(entries(directory), 3);
    }

    #[test]
    fn a_mostly_reused_patch_overwrites_a_clone_or_copy_of_the_file_it_replaces() {
        let block = MIN_HASH_BLOCK_BYTES;
        for (sparse, cloning) in [(false, true), (true, true), (false, false), (true, false)] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let old: Vec<u8> = (0..32 * block).map(|i| (i % 249) as u8 | 1).collect();
            let mut new = old.clone();
            // Zeros must replace the old bytes even where writes make holes.
            new[5 * block as usize..6 * block as usize].fill(0);
            new[20 * block as usize] ^= 0xff;
            new.extend_from_slice(b"tail");
            for name in ["file", "raced"] {
                fs::write(directory.join(name), &old).unwrap();
            }
            let mut ops = receiver(directory);
            ops.sparse = sparse;
            let algorithm = ops.hash_policy.algorithm;
            let read = |name: &str| ExistingRead {
                path: name.as_bytes().to_vec(),
                len: new.len() as u64,
                condition: TargetCondition::Any,
            };
            let hashed = ops.hash_existing_batch(block, &[read("file"), read("raced")], 0);
            let patches = [
                patch_from("file", &new, block, hashed[0].as_ref().unwrap(), algorithm),
                patch_from("raced", &new, block, hashed[1].as_ref().unwrap(), algorithm),
            ];
            assert_eq!(patches[0].data.len() as u64, 2 * block + 4);
            // A reused block of "raced" changes after it was hashed. A clone
            // or kernel copy keeps reused blocks unread, so only the change
            // time shows the change: wait until the write gives a new one.
            std::thread::sleep(std::time::Duration::from_millis(50));
            let mut raced = old.clone();
            raced[0] ^= 1;
            fs::write(directory.join("raced"), &raced).unwrap();
            let now = fingerprint(&fs::metadata(directory.join("raced")).unwrap());
            assert_ne!(Some(now), patches[1].basis);
            // Linux clones the file a patch replaces or copies it in the
            // kernel; macOS only clones.
            let copies = cfg!(target_os = "linux") || clones_files(directory);
            CLONED_PATCHES.set(0);
            let results = refusing_clones(!cloning, || ops.patch_small_batch(&patches)).unwrap();
            let case = format!("sparse {sparse} cloning {cloning}");
            assert!(results[0].is_ok(), "{case}: {:?}", results[0]);
            assert_eq!(fs::read(directory.join("file")).unwrap(), new, "{case}");
            assert_eq!(CLONED_PATCHES.get(), usize::from(copies), "{case}");
            assert!(results[1].is_err(), "{case}: {:?}", results[1]);
            assert_eq!(fs::read(directory.join("raced")).unwrap(), raced, "{case}");
            assert_eq!(entries(directory), 2, "{case}");
        }
    }

    /// The last block of a file that is shorter than the old one is compared if
    /// it is whole units, even if it is not a whole block.
    #[test]
    fn a_last_block_of_whole_units_is_compared_inside_a_longer_file() {
        let unit = MIN_HASH_BLOCK_BYTES;
        let temporary = crate::test_support::tempdir().unwrap();
        fs::write(temporary.path().join("file"), vec![7; 6 * unit as usize]).unwrap();
        let mut ops = receiver(temporary.path());
        for (len, hashed) in [
            (3 * unit, 1),
            (3 * unit + 1, 0),
            (5 * unit, 2),
            (6 * unit, 2),
        ] {
            let read = ExistingRead {
                path: b"file".to_vec(),
                len,
                condition: TargetCondition::Any,
            };
            let found = ops.hash_existing_batch(4 * unit, &[read], 0);
            assert_eq!(found[0].as_ref().unwrap().hashes.len(), hashed, "{len}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_shorter_file_copies_only_the_blocks_it_can_reuse() {
        // A patch for a file shorter than the one it replaces, as with an
        // explicit block-reuse strategy, copies or clones the old file only
        // up to the new length, rounded up to a whole block.
        let block = MIN_HASH_BLOCK_BYTES;
        for cloning in [true, false] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let old: Vec<u8> = (0..64 * block).map(|i| (i % 251) as u8 | 1).collect();
            fs::write(directory.join("file"), &old).unwrap();
            let mut ops = receiver(directory);
            let algorithm = ops.hash_policy.algorithm;
            let hashed = ops.hash_existing_batch(
                block,
                &[ExistingRead {
                    path: b"file".to_vec(),
                    len: 64 * block,
                    condition: TargetCondition::Any,
                }],
                0,
            );
            // Enough reused blocks to copy rather than assemble the file.
            let mut new = old[..20 * block as usize].to_vec();
            new.extend_from_slice(b"tail");
            let patch = patch_from("file", &new, block, hashed[0].as_ref().unwrap(), algorithm);
            assert_eq!(patch.data, b"tail");
            super::super::basis_copy::SEEDED.set(0);
            let results = refusing_clones(!cloning, || ops.patch_small_batch(&[patch])).unwrap();
            assert!(results[0].is_ok(), "cloning {cloning}: {:?}", results[0]);
            assert_eq!(
                fs::read(directory.join("file")).unwrap(),
                new,
                "cloning {cloning}"
            );
            assert_eq!(
                super::super::basis_copy::SEEDED.get(),
                21 * block,
                "cloning {cloning}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_cloned_patch_publishes_requested_metadata_without_old_xattrs() {
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        if !clones_files(directory) {
            return;
        }
        let block = MIN_HASH_BLOCK_BYTES;
        let old = vec![1; 32 * block as usize];
        let path = directory.join("file");
        fs::write(&path, &old).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let original = File::open(&path).unwrap();
        let attribute = c"syq.test.old-metadata";
        assert_eq!(
            unsafe {
                libc::fsetxattr(
                    original.as_raw_fd(),
                    attribute.as_ptr(),
                    b"old".as_ptr().cast(),
                    3,
                    0,
                    0,
                )
            },
            0
        );
        let mut ops = receiver(directory);
        let hashed = ops.hash_existing_batch(
            block,
            &[ExistingRead {
                path: b"file".to_vec(),
                len: old.len() as u64,
                condition: TargetCondition::Any,
            }],
            0,
        );
        let hashed = hashed[0].as_ref().unwrap();
        let mut reuse: Vec<_> = hashed.hashes.iter().copied().map(Some).collect();
        reuse[5] = None;
        let data = vec![2; block as usize];
        let patch = SmallPatch {
            path: b"file".to_vec(),
            copy_id: [5; 16],
            len: old.len() as u64,
            block,
            reuse,
            hash: content_digest(&data),
            data,
            basis: hashed.fingerprint,
            meta: Meta {
                // Match the old mode: using its metadata instead of the
                // private clone's would incorrectly skip restoring this.
                mode: 0o644,
                mtime: 1_234_567_890,
                mtime_nsec: 123_456_789,
                ..put("file", b"").meta
            },
            flags: flags::MODE | flags::TIMES,
            unchanged_flags: 0,
            condition: TargetCondition::Any,
            update_in_place: false,
            keep_only: false,
            expected_hash: None,
            replace: false,
        };
        CLONED_PATCHES.set(0);
        let results = ops.patch_small_batch(&[patch]).unwrap();
        assert!(results[0].is_ok(), "{:?}", results[0]);
        assert_eq!(CLONED_PATCHES.get(), 1);
        let published = File::open(&path).unwrap();
        let metadata = published.metadata().unwrap();
        assert_ne!(metadata.ino(), original.metadata().unwrap().ino());
        assert_eq!(metadata.mode() & 0o7777, 0o644);
        assert_eq!(metadata.mtime(), 1_234_567_890);
        assert_eq!(metadata.mtime_nsec(), 123_456_789);
        assert_eq!(
            unsafe {
                libc::fgetxattr(
                    published.as_raw_fd(),
                    attribute.as_ptr(),
                    std::ptr::null_mut(),
                    0,
                    0,
                    0,
                )
            },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOATTR)
        );
        let mut expected = old;
        expected[5 * block as usize..6 * block as usize].fill(2);
        assert_eq!(fs::read(&path).unwrap(), expected);
        assert_eq!(entries(directory), 1);
    }

    /// Run `f` with `hook` called whenever a patch's stage holds the clone or
    /// copy of the file it replaces, before the differing blocks are written.
    #[cfg(target_os = "linux")]
    fn after_seeding<R>(hook: impl FnMut() + 'static, f: impl FnOnce() -> R) -> R {
        AFTER_SEEDING.set(Some(Box::new(hook)));
        let result = f();
        AFTER_SEEDING.set(None);
        result
    }

    /// A file of 32 comparison blocks whose block 20 holds `secret` and
    /// nothing else does, written at `path` with mode 0600, and the same
    /// file with that block replaced.
    #[cfg(target_os = "linux")]
    fn private_old_file(path: &Path, secret: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let block = MIN_HASH_BLOCK_BYTES as usize;
        let mut old: Vec<u8> = (0..32 * block).map(|i| (i % 249) as u8 | 1).collect();
        for chunk in old[20 * block..21 * block].chunks_mut(secret.len()) {
            chunk.copy_from_slice(&secret[..chunk.len()]);
        }
        let mut new = old.clone();
        new[20 * block..21 * block].fill(0x5a);
        fs::write(path, &old).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        (old, new)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_seeded_stage_lets_no_one_else_read_the_file_it_replaces() {
        // A patch's stage takes a clone or kernel copy of the file it
        // replaces before the differing blocks are written over it. Until
        // publication gives it the wanted mode, only its owner may open it:
        // the old file here is private and the new one is not, so a stage
        // created in the wanted mode would let others read the old file's
        // bytes beside the target.
        let block = MIN_HASH_BLOCK_BYTES;
        for (wanted, cloning) in [(0o644, true), (0o644, false), (0o4755, false)] {
            let case = format!("mode {wanted:o} cloning {cloning}");
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let path = directory.join("file");
            let (_, new) = private_old_file(&path, b"old");
            let mut ops = receiver(directory);
            let algorithm = ops.hash_policy.algorithm;
            let hashed = ops
                .hash_existing_batch(
                    block,
                    &[ExistingRead {
                        path: b"file".to_vec(),
                        len: new.len() as u64,
                        condition: TargetCondition::Any,
                    }],
                    0,
                )
                .remove(0)
                .unwrap();
            let mut patch = patch_from("file", &new, block, &hashed, algorithm);
            patch.meta.mode = wanted;
            patch.flags = flags::MODE;
            let target = ops.destination_mutation_target(b"file").unwrap();
            let (relative, _) = rooted_partial_target(&target, &patch.copy_id).unwrap();
            let sidecar = directory.join(relative.to_path_buf());
            let seeded = std::rc::Rc::new(std::cell::Cell::new(None));
            let observed = seeded.clone();
            let results = after_seeding(
                move || observed.set(Some(fs::metadata(&sidecar).unwrap().mode() & 0o7777)),
                || refusing_clones(!cloning, || ops.patch_small_batch(&[patch])),
            )
            .unwrap();
            assert!(results[0].is_ok(), "{case}: {:?}", results[0]);
            let seeded = seeded
                .get()
                .expect("the stage takes a copy of the old file");
            assert_eq!(seeded & 0o077, 0, "{case}: seeded in mode {seeded:o}");
            assert_eq!(
                fs::metadata(&path).unwrap().mode() & 0o7777,
                wanted,
                "{case}"
            );
            assert_eq!(fs::read(&path).unwrap(), new, "{case}");
            assert_eq!(entries(directory), 1, "{case}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_seeded_stage_is_a_new_file_even_where_a_leftover_looks_new() {
        // Permissions are checked only at open: whoever opened a sidecar
        // while its mode was wider still reads it through that descriptor.
        // An earlier attempt at the same file that failed for want of space
        // left an empty sidecar in the file's final mode; one narrowed to
        // 0600 and emptied by a later attempt looks just like a new private
        // file. The patch's stage must be neither: it is created
        // exclusively, and still takes a clone or copy of the old file.
        let block = MIN_HASH_BLOCK_BYTES;
        let secret = b"only the old file holds these bytes";
        for (origin, cloning) in [
            ("full disk", true),
            ("full disk", false),
            ("narrowed", true),
            ("narrowed", false),
        ] {
            let case = format!("{origin} cloning {cloning}");
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let path = directory.join("file");
            let (_, new) = private_old_file(&path, secret);
            let mut ops = receiver(directory);
            let algorithm = ops.hash_policy.algorithm;
            let hashed = ops
                .hash_existing_batch(
                    block,
                    &[ExistingRead {
                        path: b"file".to_vec(),
                        len: new.len() as u64,
                        condition: TargetCondition::Any,
                    }],
                    0,
                )
                .remove(0)
                .unwrap();
            let mut patch = patch_from("file", &new, block, &hashed, algorithm);
            patch.meta.mode = 0o644;
            patch.flags = flags::MODE;
            let mut whole = put("file", &new);
            whole.copy_id = patch.copy_id;
            whole.meta = patch.meta.clone();
            whole.flags = patch.flags;
            whole.replaces = true;
            let failed = without_space(|| ops.put_small_batch(&mut [whole]));
            assert!(failed[0].is_err(), "{case}: {:?}", failed[0]);
            let target = ops.destination_mutation_target(b"file").unwrap();
            let (relative, _) = rooted_partial_target(&target, &patch.copy_id).unwrap();
            let sidecar = directory.join(relative.to_path_buf());
            let reader = File::open(&sidecar).unwrap();
            assert_eq!(reader.metadata().unwrap().len(), 0, "{case}");
            if origin == "narrowed" {
                fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let read_all = |file: &File| {
                let mut bytes = vec![0; file.metadata().unwrap().len() as usize];
                file.read_exact_at(&mut bytes, 0).unwrap();
                bytes
            };
            let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let (held, observed) = (reader.try_clone().unwrap(), seen.clone());
            CLONED_PATCHES.set(0);
            let results = after_seeding(
                move || observed.borrow_mut().push(read_all(&held)),
                || refusing_clones(!cloning, || ops.patch_small_batch(&[patch])),
            )
            .unwrap();
            assert!(results[0].is_ok(), "{case}: {:?}", results[0]);
            assert_eq!(CLONED_PATCHES.get(), 1, "{case}: the stage takes a copy");
            seen.borrow_mut().push(read_all(&reader));
            for bytes in seen.borrow().iter() {
                assert!(
                    !bytes.windows(secret.len()).any(|bytes| bytes == secret),
                    "{case}: the held descriptor reads the old file's bytes"
                );
            }
            assert_eq!(
                fs::metadata(&path).unwrap().mode() & 0o7777,
                0o644,
                "{case}"
            );
            assert_eq!(fs::read(&path).unwrap(), new, "{case}");
            assert_eq!(entries(directory), 1, "{case}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_patch_that_cannot_clone_copies_the_file_it_replaces_in_the_kernel() {
        // Where the filesystem cannot clone, the stage takes a kernel copy
        // of the file it replaces, holes included, and only the differing
        // blocks are written over it. Like a clone, the copy is trusted for
        // the fingerprint the file was hashed under, and its reused blocks
        // are not read back: here hashes that do not describe them pass,
        // where assembling the file would refuse them.
        let block = MIN_HASH_BLOCK_BYTES;
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let len = 64 * block;
        let file = File::create(directory.join("file")).unwrap();
        file.set_len(len).unwrap();
        file.write_all_at(&vec![3; 4 * block as usize], 0).unwrap();
        file.write_all_at(&vec![5; 4 * block as usize], len - 4 * block)
            .unwrap();
        let holes = file.metadata().unwrap().blocks() * 512 < len / 2;
        drop(file);
        let old = fs::read(directory.join("file")).unwrap();
        let mut ops = receiver(directory);
        let hashed = ops
            .hash_existing_batch(
                block,
                &[ExistingRead {
                    path: b"file".to_vec(),
                    len,
                    condition: TargetCondition::Any,
                }],
                0,
            )
            .remove(0)
            .unwrap();
        let data = vec![9; block as usize];
        let mut reuse = vec![Some([0; 32]); 64];
        reuse[1] = None;
        let patch = SmallPatch {
            path: b"file".to_vec(),
            copy_id: [8; 16],
            len,
            block,
            reuse,
            hash: content_digest(&data),
            data,
            basis: hashed.fingerprint,
            meta: put("file", b"").meta,
            flags: 0,
            unchanged_flags: 0,
            condition: TargetCondition::Any,
            update_in_place: false,
            keep_only: false,
            expected_hash: None,
            replace: false,
        };
        let results = refusing_clones(true, || ops.patch_small_batch(&[patch])).unwrap();
        assert!(results[0].is_ok(), "{:?}", results[0]);
        let mut new = old;
        new[block as usize..2 * block as usize].fill(9);
        assert_eq!(fs::read(directory.join("file")).unwrap(), new);
        assert_eq!(entries(directory), 1);
        // The holes stay holes: the stage was neither allocated whole nor
        // written with the zeros it reads as.
        if holes {
            let published = fs::metadata(directory.join("file")).unwrap();
            assert!(published.blocks() * 512 < len / 2, "{published:?}");
        }
    }

    #[test]
    fn a_patch_that_must_replace_its_file_does_not_keep_matching_contents() {
        for replace in [false, true] {
            let tree = crate::test_support::tempdir().unwrap();
            let directory = tree.path();
            let mut ops = receiver(directory);
            // Two groups of the source share this file at the destination.
            let old = vec![7; 3 * MIN_HASH_BLOCK_BYTES as usize];
            for name in ["one", "two"] {
                if name == "one" {
                    fs::write(directory.join(name), &old).unwrap();
                } else {
                    fs::hard_link(directory.join("one"), directory.join(name)).unwrap();
                }
            }
            let shared = fs::metadata(directory.join("one")).unwrap().ino();
            let algorithm = ops.hash_policy.algorithm;
            let mut published = Vec::new();
            for name in ["one", "two"] {
                let hashed = ops.hash_existing_batch(
                    MIN_HASH_BLOCK_BYTES,
                    &[ExistingRead {
                        path: name.as_bytes().to_vec(),
                        len: old.len() as u64,
                        condition: TargetCondition::Any,
                    }],
                    0,
                );
                let hashed = hashed[0].as_ref().unwrap();
                let mut patch = patch_from(name, &old, MIN_HASH_BLOCK_BYTES, hashed, algorithm);
                assert!(patch.data.is_empty());
                patch.replace = replace;
                let results = ops.patch_small_batch(&[patch]).unwrap();
                assert_eq!(results[0].as_ref().unwrap().kept.is_some(), !replace);
                assert_eq!(fs::read(directory.join(name)).unwrap(), old);
                published.push(fs::metadata(directory.join(name)).unwrap().ino());
            }
            if replace {
                assert!(published[0] != published[1] && published[0] != shared);
            } else {
                assert_eq!(published, [shared; 2]);
            }
        }
    }

    /// A file of 96 comparison blocks in `directory`, hashed, and a patch to
    /// update it in place that changes its block 20, which the receiver
    /// refuses: the file has another name, `other`.
    fn refused_in_place_patch(ops: &mut FsOps, directory: &Path) -> SmallPatch {
        let block = MIN_HASH_BLOCK_BYTES;
        // Larger than one chunk of a checked copy (`CHECKED_COPY_CHUNK`).
        let old: Vec<u8> = (0..96 * block).map(|i| (i % 251) as u8 | 1).collect();
        let mut new = old.clone();
        new[20 * block as usize] ^= 0xff;
        fs::write(directory.join("file"), &old).unwrap();
        fs::hard_link(directory.join("file"), directory.join("other")).unwrap();
        let algorithm = ops.hash_policy.algorithm;
        let hashed = ops.hash_existing_batch(
            block,
            &[ExistingRead {
                path: b"file".to_vec(),
                len: new.len() as u64,
                condition: TargetCondition::Any,
            }],
            0,
        );
        let mut patch = patch_from("file", &new, block, hashed[0].as_ref().unwrap(), algorithm);
        assert_eq!(patch.data.len() as u64, block);
        patch.update_in_place = true;
        patch
    }

    #[test]
    fn a_file_refused_in_place_keeps_reused_blocks_only_as_they_read_back_from_its_stage() {
        // A file the receiver will not update in place is replaced through a
        // stage that clones or copies it, and nothing vouches for it: its
        // owner may write a block the patch reuses after it was hashed, and
        // where change times are coarse its fingerprint stays as it was, as
        // here, where the patch carries the fingerprint taken after the
        // write. The stage is then not kept, and the written block is not
        // published. A file updated in place, or replaced without the
        // option, is not checked so.
        use std::os::unix::fs::FileExt as _;
        let block = MIN_HASH_BLOCK_BYTES;
        for cloning in [true, false] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let mut ops = receiver(directory);
            let mut patch = refused_in_place_patch(&mut ops, directory);
            // In the second chunk of a checked copy.
            File::options()
                .write(true)
                .open(directory.join("file"))
                .unwrap()
                .write_all_at(b"planted", 70 * block + 1)
                .unwrap();
            let planted = fs::read(directory.join("file")).unwrap();
            let before = fs::metadata(directory.join("file")).unwrap().ino();
            patch.basis = Some(fingerprint(&fs::metadata(directory.join("file")).unwrap()));
            let outcome = refusing_clones(!cloning, || {
                ops.patch_small_batch(std::slice::from_ref(&patch))
                    .unwrap()
                    .remove(0)
            });
            assert!(outcome.is_err(), "cloning {cloning}: {outcome:?}");
            assert!(
                fs::read(directory.join("file")).unwrap() == planted,
                "cloning {cloning}: the file was replaced"
            );
            assert_eq!(
                fs::metadata(directory.join("file")).unwrap().ino(),
                before,
                "cloning {cloning}"
            );
        }
    }

    #[test]
    fn a_file_refused_in_place_is_replaced_from_its_checked_stage() {
        // Unchanged since it was compared, a file refused in place is
        // replaced from the clone or copy its stage took, which holds the
        // reused blocks as compared, with only the changed block written.
        let block = MIN_HASH_BLOCK_BYTES;
        for cloning in [true, false] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let mut ops = receiver(directory);
            let patch = refused_in_place_patch(&mut ops, directory);
            let mut new = fs::read(directory.join("file")).unwrap();
            new[20 * block as usize] ^= 0xff;
            let before = fs::metadata(directory.join("file")).unwrap().ino();
            CLONED_PATCHES.set(0);
            let outcome = refusing_clones(!cloning, || {
                ops.patch_small_batch(std::slice::from_ref(&patch))
                    .unwrap()
                    .remove(0)
            });
            let outcome = outcome.unwrap();
            assert_eq!(
                outcome.replaced,
                Some(ReplaceReason::OtherNames),
                "cloning {cloning}"
            );
            assert!(
                fs::read(directory.join("file")).unwrap() == new,
                "cloning {cloning}"
            );
            assert_ne!(fs::metadata(directory.join("file")).unwrap().ino(), before);
            // macOS clones; Linux clones or copies; elsewhere the file is
            // assembled.
            if cfg!(any(target_os = "linux", target_os = "macos")) {
                assert_eq!(CLONED_PATCHES.get(), 1, "cloning {cloning}");
            }
        }
    }

    /// Run `f` with `hook` run as each stage begins its checked copy.
    #[cfg(target_os = "linux")]
    fn before_checked_copy<R>(hook: impl FnMut() + 'static, f: impl FnOnce() -> R) -> R {
        BEFORE_CHECKED_COPY.set(Some(Box::new(hook)));
        let result = f();
        BEFORE_CHECKED_COPY.set(None);
        result
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_refused_in_place_that_shrinks_during_its_stages_copy_fails_its_patch() {
        // The file shrinks, or is emptied, once its fingerprint has been
        // checked and before its stage clones or copies it: the blocks the
        // patch reuses that it no longer holds fail the check, and the patch
        // is not published.
        let block = MIN_HASH_BLOCK_BYTES;
        for (keep, refuse) in [
            (40 * block, true),
            (40 * block, false),
            (0, true),
            (0, false),
        ] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let mut ops = receiver(directory);
            let patch = refused_in_place_patch(&mut ops, directory);
            let before = fs::metadata(directory.join("file")).unwrap().ino();
            let shrink = directory.join("file");
            let case = format!("keeping {keep} refusing clones {refuse}");
            let outcome = refusing_clones(refuse, || {
                before_checked_copy(
                    move || {
                        File::options()
                            .write(true)
                            .open(&shrink)
                            .unwrap()
                            .set_len(keep)
                            .unwrap()
                    },
                    || {
                        ops.patch_small_batch(std::slice::from_ref(&patch))
                            .unwrap()
                            .remove(0)
                    },
                )
            });
            assert!(outcome.is_err(), "{case}: {outcome:?}");
            let status = fs::metadata(directory.join("file")).unwrap();
            assert_eq!((status.ino(), status.len()), (before, keep), "{case}");
        }
    }

    /// Run `f` with this thread's preallocations failing for a full disk.
    #[cfg(target_os = "linux")]
    fn without_space<R>(f: impl FnOnce() -> R) -> R {
        super::super::partial::FALLOCATE_ERRNO.set(Some(libc::ENOSPC));
        let result = f();
        super::super::partial::FALLOCATE_ERRNO.set(None);
        result
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn large_stages_are_allocated_before_they_are_written() {
        // A stage of `PREALLOCATE_MIN_STAGE` bytes or more is allocated
        // before it is written, as a whole-file partial is, so a filesystem
        // with delayed allocation does not write it back inside the rename
        // that publishes it. Here the disk is full, so allocating fails the
        // file. Sparse stages, small ones, and copies of files with holes
        // are not allocated.
        let full = |error: &WireError| {
            error.raw_os_error == Some(libc::ENOSPC) && error.message.contains("preallocate")
        };
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let mut ops = receiver(directory);
        let large = vec![7; PREALLOCATE_MIN_STAGE as usize];
        let small = &large[1..];
        let results =
            without_space(|| ops.put_small_batch(&mut [put("large", &large), put("small", small)]));
        assert!(results[0].as_ref().is_err_and(full), "{:?}", results[0]);
        assert_eq!(results[1], Ok(None));
        ops.sparse = true;
        let results = without_space(|| ops.put_small_batch(&mut [put("sparse", &large)]));
        assert_eq!(results[0], Ok(None));
        ops.sparse = false;
        // A failed file leaves its sidecar for the next attempt to reuse.
        for (name, published) in [("large", false), ("small", true), ("sparse", true)] {
            assert_eq!(directory.join(name).exists(), published, "{name}");
        }

        // Patches: one reusing too little to copy the file it replaces,
        // which is assembled, and two copying their files, one of them with
        // holes. Some filesystems report a file as sparse until it is
        // written back, and its copy is then not allocated either.
        let block = MIN_HASH_BLOCK_BYTES;
        let len = 32 * block;
        let dense: Vec<u8> = (0..len).map(|i| (i % 251) as u8 | 1).collect();
        for name in ["assembled", "copied"] {
            fs::write(directory.join(name), &dense).unwrap();
        }
        let file = File::create(directory.join("holes")).unwrap();
        file.set_len(len).unwrap();
        file.write_all_at(&dense[..block as usize], 0).unwrap();
        drop(file);
        let holes = fs::read(directory.join("holes")).unwrap();
        let allocated =
            |name: &str| fs::metadata(directory.join(name)).unwrap().blocks() * 512 >= len;
        let copied_dense = allocated("copied");
        assert!(!allocated("holes") || !copied_dense);
        let read = |name: &str| ExistingRead {
            path: name.as_bytes().to_vec(),
            len,
            condition: TargetCondition::Any,
        };
        let hashed = ops.hash_existing_batch(
            block,
            &[read("assembled"), read("copied"), read("holes")],
            0,
        );
        let algorithm = ops.hash_policy.algorithm;
        let mut rewritten = dense.clone();
        rewritten[..20 * block as usize].fill(0);
        let mut edited = dense.clone();
        edited[5 * block as usize] ^= 0xff;
        let mut edited_holes = holes.clone();
        edited_holes[0] ^= 0xff;
        let patches = [
            patch_from(
                "assembled",
                &rewritten,
                block,
                hashed[0].as_ref().unwrap(),
                algorithm,
            ),
            patch_from(
                "copied",
                &edited,
                block,
                hashed[1].as_ref().unwrap(),
                algorithm,
            ),
            patch_from(
                "holes",
                &edited_holes,
                block,
                hashed[2].as_ref().unwrap(),
                algorithm,
            ),
        ];
        let results =
            without_space(|| refusing_clones(true, || ops.patch_small_batch(&patches))).unwrap();
        let failed = |index: usize| {
            results[index]
                .as_ref()
                .is_err_and(|error| full(&error.error))
        };
        assert!(failed(0), "{:?}", results[0]);
        assert_eq!(failed(1), copied_dense, "{:?}", results[1]);
        assert!(results[2].is_ok(), "{:?}", results[2]);
        assert_eq!(fs::read(directory.join("assembled")).unwrap(), dense);
        assert_eq!(fs::read(directory.join("holes")).unwrap(), edited_holes);
    }

    #[test]
    fn a_malformed_patch_fails_its_file_and_leaves_nothing_behind() {
        // A file large and reused enough to clone, and one assembled whole.
        let block = MIN_HASH_BLOCK_BYTES;
        for blocks in [32, 3] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let old: Vec<u8> = (0..blocks * block).map(|i| (i % 249) as u8 | 1).collect();
            let mut new = old.clone();
            new[block as usize] ^= 0xff;
            new.extend_from_slice(b"tail");
            fs::write(directory.join("file"), &old).unwrap();
            let mut ops = receiver(directory);
            let algorithm = ops.hash_policy.algorithm;
            let hashed = ops
                .hash_existing_batch(
                    block,
                    &[ExistingRead {
                        path: b"file".to_vec(),
                        len: new.len() as u64,
                        condition: TargetCondition::Any,
                    }],
                    0,
                )
                .remove(0)
                .unwrap();
            let mut reuse = Vec::new();
            let mut data = Vec::new();
            for (index, chunk) in new.chunks(block as usize).enumerate() {
                let hash = algorithm.hash(chunk);
                if hashed.hashes.get(index) == Some(&hash) {
                    reuse.push(Some(hash));
                } else {
                    reuse.push(None);
                    data.extend_from_slice(chunk);
                }
            }
            let valid = SmallPatch {
                path: b"file".to_vec(),
                copy_id: [5; 16],
                len: new.len() as u64,
                block,
                reuse,
                hash: content_digest(&data),
                data,
                basis: hashed.fingerprint,
                meta: put("file", b"").meta,
                flags: 0,
                unchanged_flags: 0,
                condition: TargetCondition::Any,
                update_in_place: false,
                keep_only: false,
                expected_hash: None,
                replace: false,
            };
            let malformed = |change: &dyn Fn(&mut SmallPatch)| {
                let mut patch = valid.clone();
                change(&mut patch);
                patch.hash = content_digest(&patch.data);
                patch
            };
            let patches = [
                malformed(&|patch| {
                    patch.data.pop();
                }),
                malformed(&|patch| patch.data.push(0)),
                malformed(&|patch| patch.reuse.push(None)),
                malformed(&|patch| {
                    patch.reuse.pop();
                }),
                malformed(&|patch| patch.reuse.insert(0, patch.reuse[0])),
            ];
            for patch in patches {
                let results = ops.patch_small_batch(std::slice::from_ref(&patch)).unwrap();
                assert!(results[0].is_err(), "{blocks} blocks: {:?}", results[0]);
                assert_eq!(fs::read(directory.join("file")).unwrap(), old);
                assert_eq!(entries(directory), 1, "{blocks} blocks");
            }
            // Linux clones the file or copies it in the kernel; macOS only
            // clones.
            let copied = blocks == 32 && (cfg!(target_os = "linux") || clones_files(directory));
            CLONED_PATCHES.set(0);
            let results = ops.patch_small_batch(&[valid]).unwrap();
            assert!(results[0].is_ok(), "{blocks} blocks: {:?}", results[0]);
            assert_eq!(fs::read(directory.join("file")).unwrap(), new);
            assert_eq!(CLONED_PATCHES.get(), usize::from(copied), "{blocks} blocks");
            assert_eq!(entries(directory), 1);
        }
    }

    #[test]
    fn a_whole_match_whose_file_changed_after_it_was_hashed_is_hashed_again() {
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let block = MIN_HASH_BLOCK_BYTES;
        let old: Vec<u8> = (0..3 * block).map(|i| (i % 241) as u8).collect();
        for name in ["touched", "edited"] {
            fs::write(directory.join(name), &old).unwrap();
        }
        let mut ops = receiver(directory);
        let read = |name: &str| ExistingRead {
            path: name.as_bytes().to_vec(),
            len: old.len() as u64,
            condition: TargetCondition::Any,
        };
        let hashed = ops.hash_existing_batch(block, &[read("touched"), read("edited")], 0);
        let patch = |name: &str, hashed: &ExistingHashes| SmallPatch {
            path: name.as_bytes().to_vec(),
            copy_id: [7; 16],
            len: old.len() as u64,
            block,
            reuse: hashed.hashes.iter().copied().map(Some).collect(),
            hash: content_digest(&[]),
            data: Vec::new(),
            basis: hashed.fingerprint,
            meta: put(name, b"").meta,
            flags: 0,
            unchanged_flags: 0,
            condition: TargetCondition::Any,
            update_in_place: false,
            keep_only: false,
            expected_hash: None,
            replace: false,
        };
        let patches = [
            patch("touched", hashed[0].as_ref().unwrap()),
            patch("edited", hashed[1].as_ref().unwrap()),
        ];
        // Only metadata changes for one; a block of the other is rewritten
        // in place at the same length. Change times are coarser than a
        // nanosecond, so wait until the changes give new ones.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let inode = |name: &str| fs::metadata(directory.join(name)).unwrap().ino();
        let before = inode("touched");
        fs::set_permissions(directory.join("touched"), fs::Permissions::from_mode(0o640)).unwrap();
        let mut edited = old.clone();
        edited[block as usize + 3] ^= 1;
        File::options()
            .write(true)
            .open(directory.join("edited"))
            .unwrap()
            .write_all_at(&edited[block as usize..][..4], block)
            .unwrap();
        for (patch, name) in patches.iter().zip(["touched", "edited"]) {
            let now = fingerprint(&fs::metadata(directory.join(name)).unwrap());
            assert_ne!(Some(now), patch.basis, "{name}");
        }
        let results = ops.patch_small_batch(&patches).unwrap();
        assert_eq!(
            results[0],
            Ok(SmallPatched {
                kept: Some(MetadataOutcome::default()),
                identity: None,
                replaced: None
            })
        );
        assert_eq!(inode("touched"), before);
        assert!(results[1].is_err(), "{:?}", results[1]);
        assert_eq!(fs::read(directory.join("edited")).unwrap(), edited);
        assert_eq!(entries(directory), 2);
    }

    /// A patch that may only keep its file keeps one that still matches and
    /// never replaces another: not one edited or swapped after it was
    /// compared, even while a lease holds the file that was compared, nor
    /// one the receiver will not give its metadata in place.
    #[test]
    fn a_patch_that_may_only_keep_its_file_never_replaces_it() {
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let block = MIN_HASH_BLOCK_BYTES;
        // Large enough that an ordinary patch would seed a stage from it.
        let old: Vec<u8> = (0..2 * CLONE_MIN_REUSED).map(|i| (i % 241) as u8).collect();
        let names = ["same", "edited", "swapped", "linked", "empty", "gone"];
        for name in names {
            let contents = if name == "empty" { &[][..] } else { &old };
            fs::write(directory.join(name), contents).unwrap();
        }
        fs::hard_link(directory.join("linked"), directory.join("other-name")).unwrap();
        let mut ops = receiver(directory);
        let reads: Vec<_> = names
            .iter()
            .map(|name| ExistingRead {
                path: name.as_bytes().to_vec(),
                len: if *name == "empty" {
                    0
                } else {
                    old.len() as u64
                },
                condition: TargetCondition::Any,
            })
            .collect();
        let hashed = ops.hash_existing_batch(block, &reads, 1);
        let mut patches: Vec<_> = names
            .iter()
            .zip(&hashed)
            .map(|(name, hashed)| {
                let contents = if *name == "empty" { &[][..] } else { &old };
                let algorithm = ops.hash_policy.algorithm;
                let mut patch =
                    patch_from(name, contents, block, hashed.as_ref().unwrap(), algorithm);
                assert!(patch.data.is_empty());
                patch.keep_only = true;
                patch
            })
            .collect();
        patches[3].meta.mode = 0o600;
        patches[3].flags = flags::MODE;
        patches[3].unchanged_flags = flags::MODE;

        // Change times are coarser than a nanosecond.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut edited = old.clone();
        edited[5] ^= 1;
        fs::write(directory.join("edited"), &edited).unwrap();
        fs::write(directory.join("new"), &edited).unwrap();
        fs::rename(directory.join("new"), directory.join("swapped")).unwrap();
        fs::remove_file(directory.join("gone")).unwrap();
        let inode = |name: &str| fs::metadata(directory.join(name)).unwrap().ino();
        let before: Vec<_> = names[..5].iter().map(|name| inode(name)).collect();

        let results = ops.patch_small_batch(&patches).unwrap();
        for (name, result) in names.iter().zip(&results) {
            let kept = matches!(result, Ok(SmallPatched { kept: Some(_), .. }));
            assert_eq!(
                kept,
                matches!(*name, "same" | "empty"),
                "{name}: {result:?}"
            );
            if let Err(error) = result {
                // The copy compares the file again.
                assert!(error.retried(), "{name}: {error:?}");
            }
            assert!(kept || result.is_err(), "{name}: {result:?}");
        }
        for (name, before) in names[..5].iter().zip(before) {
            assert_eq!(inode(name), before, "{name}");
        }
        assert!(fs::read(directory.join("edited")).unwrap() == edited);
        assert!(fs::read(directory.join("swapped")).unwrap() == edited);
        assert!(fs::read(directory.join("linked")).unwrap() == old);
        assert_eq!(entries(directory), 6);

        // Such a patch carries nothing to write, whole or in pieces.
        let mut changes = patch_from(
            "same",
            &edited,
            block,
            hashed[0].as_ref().unwrap(),
            ops.hash_policy.algorithm,
        );
        changes.keep_only = true;
        assert!(ops
            .patch_small_batch(std::slice::from_ref(&changes))
            .unwrap()[0]
            .is_err());
        let data_len = changes.data.len() as u64;
        changes.data.clear();
        let begun = ops.handle(&Request::PatchBegin {
            patch: Box::new(requested(changes)),
            data_len,
            compared_in: 1,
        });
        assert!(
            matches!(&begun, Response::PatchedBatch(results) if results[0].is_err()),
            "{begun:?}"
        );
        ops.handle(&Request::PatchEnd { commit: true });
        assert!(fs::read(directory.join("same")).unwrap() == old);
        assert_eq!(entries(directory), 6);
    }

    /// A small file is published, or an existing one kept, only with its
    /// expected hash, whether it arrives whole, is built from its data and
    /// reused blocks, or is seeded from the file it replaces. Otherwise what
    /// is at its name stays as it was, metadata included.
    #[test]
    fn small_files_without_their_expected_hash_change_nothing() {
        use crate::hashing::{Digest, ExpectedHashes, HashAlgorithm};
        let expected = |contents: &[u8]| {
            let algorithm = HashAlgorithm::Sha256;
            Some(ExpectedHashes::Single(Digest::from_hash(
                algorithm,
                &algorithm.hash(contents),
            )))
        };
        let block = MIN_HASH_BLOCK_BYTES;
        let old: Vec<u8> = (0..2 * CLONE_MIN_REUSED).map(|i| (i % 241) as u8).collect();
        let mut new = old.clone();
        new[7] ^= 1;
        for right in [true, false] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let small = |contents: &[u8]| contents[..block as usize + 9].to_vec();
            for name in ["put-over", "built", "seeded", "kept"] {
                let contents = if name == "seeded" {
                    old.clone()
                } else {
                    small(&old)
                };
                fs::write(directory.join(name), contents).unwrap();
                fs::set_permissions(directory.join(name), fs::Permissions::from_mode(0o640))
                    .unwrap();
            }
            let mut ops = receiver(directory);
            let wanted = |contents: &[u8]| expected(if right { contents } else { b"other" });
            let mut puts = [put("put-new", &small(&new)), put("put-over", &small(&new))];
            for put in &mut puts {
                put.expected_hash = wanted(&small(&new));
            }
            // Its own mode does not keep a file from being checked.
            puts[0].meta.mode = 0o200;
            puts[0].flags = flags::MODE;
            let put_results = ops.put_small_batch(&mut puts);

            let targets = [
                ("built", small(&new), small(&old)),
                ("seeded", new.clone(), old.clone()),
                ("kept", small(&old), small(&old)),
            ];
            let reads: Vec<_> = targets
                .iter()
                .map(|(name, new, _)| ExistingRead {
                    path: name.as_bytes().to_vec(),
                    len: new.len() as u64,
                    condition: TargetCondition::Any,
                })
                .collect();
            let hashed = ops.hash_existing_batch(block, &reads, 1);
            let patches: Vec<_> = targets
                .iter()
                .zip(&hashed)
                .map(|((name, new, _), hashed)| {
                    let algorithm = ops.hash_policy.algorithm;
                    let mut patch =
                        patch_from(name, new, block, hashed.as_ref().unwrap(), algorithm);
                    patch.meta.mode = 0o600;
                    patch.flags = flags::MODE;
                    patch.unchanged_flags = flags::MODE;
                    patch.expected_hash = wanted(new);
                    patch
                })
                .collect();
            let patch_results = ops.patch_small_batch(&patches).unwrap();

            assert!(put_results.iter().all(|result| result.is_ok() == right));
            assert!(
                patch_results.iter().all(|result| result.is_ok() == right),
                "{patch_results:?}"
            );
            let read = |name: &str| fs::read(directory.join(name)).ok();
            let mode = |name: &str| fs::metadata(directory.join(name)).unwrap().mode() & 0o777;
            assert_eq!(directory.join("put-new").exists(), right);
            if right {
                assert_eq!(mode("put-new"), 0o200);
                fs::set_permissions(directory.join("put-new"), fs::Permissions::from_mode(0o600))
                    .unwrap();
                assert!(read("put-new").unwrap() == small(&new));
            }
            assert!(read("put-over").unwrap() == small(if right { &new } else { &old }));
            for (name, new, old) in &targets {
                assert!(
                    read(name).unwrap() == *if right { new } else { old },
                    "{name}"
                );
                assert_eq!(mode(name), if right { 0o600 } else { 0o640 }, "{name}");
            }
            // The copy does not send again a file it could only keep.
            if let Err(error) = &patch_results[2] {
                assert!(error.matched, "{error:?}");
            }
            assert_eq!(entries(directory), if right { 5 } else { 4 });

            // Neither a file written at its name nor a streamed one is
            // checked before its contents show, so both are refused.
            let mut inplace = put("inplace", b"data");
            inplace.inplace = true;
            inplace.expected_hash = expected(b"data");
            assert!(ops.put_small_batch(&mut [inplace])[0].is_err());
            assert!(!directory.join("inplace").exists());
            let mut update = patches[0].clone();
            update.update_in_place = true;
            assert!(ops.patch_small_batch(&[update]).unwrap()[0].is_err());
            let mut streamed = requested(patches[1].clone());
            let data_len = std::mem::take(&mut streamed.data).len() as u64;
            let begun = ops.handle(&Request::PatchBegin {
                patch: Box::new(streamed),
                data_len,
                compared_in: 1,
            });
            assert!(
                matches!(&begun, Response::PatchedBatch(results) if results[0].is_err()),
                "{begun:?}"
            );
            ops.handle(&Request::PatchEnd { commit: true });
        }
    }

    /// A connection can drop while its receiver has a file's stage open, and
    /// the file is then sent again on another. A checked file's attempts
    /// share no stage, or the first could write into what the second
    /// checked and published.
    #[test]
    fn a_late_attempt_cannot_write_into_a_checked_file_another_published() {
        use crate::hashing::{Digest, ExpectedHashes, HashAlgorithm};
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let algorithm = HashAlgorithm::Sha256;
        let digest = Digest::from_hash(algorithm, &algorithm.hash(b"good"));
        let attempt = |contents: &[u8]| SmallPut {
            expected_hash: Some(ExpectedHashes::Single(digest.clone())),
            ..put("file", contents)
        };
        let (mut first, mut second) = (receiver(directory), receiver(directory));
        let late = attempt(b"evil");
        let target = first.destination_mutation_target(b"file").unwrap();
        let stage = first.create_small_stage(&late, target).unwrap();
        assert!(second.put_small_batch(&mut [attempt(b"good")])[0].is_ok());
        assert!(first.write_small_stage(&late, None, &stage, None).is_err());
        assert_eq!(fs::read(directory.join("file")).unwrap(), b"good");
        drop(stage);
        assert_eq!(entries(directory), 1);
    }

    /// A lost connection leaves the stage of its patch behind, also in a restricted
    /// copy. The retry replaces it, whichever way it sends the file.
    #[test]
    fn a_retried_patch_of_a_restricted_copy_leaves_no_stage_behind() {
        let block = MIN_HASH_BLOCK_BYTES;
        let old: Vec<u8> = (0..32 * block).map(|i| (i % 241) as u8 | 1).collect();
        let mut new = old.clone();
        new[..4 * block as usize].fill(3);
        for retry in ["stream", "batch", "whole"] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            fs::write(directory.join("file"), &old).unwrap();
            for given_up in [true, false] {
                let mut ops = receiver(directory);
                ops.require_whole_unit_writes();
                let algorithm = ops.hash_policy.algorithm;
                let read = ExistingRead {
                    path: b"file".to_vec(),
                    len: new.len() as u64,
                    condition: TargetCondition::Any,
                };
                let hashed = ops.hash_existing_batch(block, &[read], 0);
                let patch = patch_from("file", &new, block, hashed[0].as_ref().unwrap(), algorithm);
                if !given_up && retry != "stream" {
                    let mut whole = put("file", &new);
                    whole.copy_id = patch.copy_id;
                    let failed = if retry == "batch" {
                        let done = ops.patch_small_batch(&[patch]).unwrap();
                        done.into_iter()
                            .next()
                            .unwrap()
                            .err()
                            .map(|failed| failed.error)
                    } else {
                        let done = ops.put_small_batch(&mut [whole]);
                        done.into_iter().next().unwrap().err()
                    };
                    assert!(failed.is_none(), "{retry}: {failed:?}");
                    continue;
                }
                let pieces = pieces(&patch, 2);
                let mut begin = requested(patch);
                let data_len = std::mem::take(&mut begin.data).len() as u64;
                let begun = ops.handle(&Request::PatchBegin {
                    patch: Box::new(begin),
                    data_len,
                    compared_in: 0,
                });
                assert!(matches!(begun, Response::Ok), "{begun:?}");
                assert_eq!(sidecars(directory).len(), 1);
                if given_up {
                    ops.stop().set();
                    continue;
                }
                let payload = ops.hash_policy.payload_algorithm();
                for piece in pieces {
                    let reply = ops.handle(&Request::PatchData {
                        hash: payload.hash(&piece),
                        data: piece.into(),
                    });
                    assert!(matches!(reply, Response::Ok), "{reply:?}");
                }
                let reply = ops.handle(&Request::PatchEnd { commit: true });
                assert!(
                    matches!(&reply, Response::PatchedBatch(outcome) if outcome[0].is_ok()),
                    "{reply:?}"
                );
            }
            assert!(fs::read(directory.join("file")).unwrap() == new, "{retry}");
            assert!(sidecars(directory).is_empty(), "{retry}");
        }
    }

    /// Two operations of a restricted copy never write the same stage, though both
    /// find it empty. One could fill it with a block of the file it replaces,
    /// beside the new bytes of the other, and the sender can ask for its hash. On a
    /// network filesystem, also one mounted below the root, that would cost a
    /// request for each, and they can.
    #[test]
    fn operations_of_a_restricted_copy_share_no_stage() {
        let mounted = cfg!(all(debug_assertions, target_os = "linux"));
        for (small_first, network) in [(false, false), (true, false), (false, true), (true, true)] {
            if network && !mounted {
                continue;
            }
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = &temporary.path().canonicalize().unwrap().join("mount");
            fs::create_dir(directory).unwrap();
            if network {
                std::env::set_var("SYQ_TEST_NETWORK_DIRECTORY", directory);
            }
            let [mut first, mut second] = [(); 2].map(|()| receiver(temporary.path()));
            // The tests' own directory can be on one, or where none are shared.
            let network = first.destination_on_network_file_system(&[b"mount/file"])
                && first
                    .destination_root
                    .as_ref()
                    .is_some_and(|root| root.link_counts_trusted());
            first.require_whole_unit_writes();
            second.require_whole_unit_writes();
            let small = put("mount/file", b"new");
            let prepare = Request::Prepare {
                path: b"logical/mount/file".to_vec(),
                size: 0,
                inplace: false,
                copy_id: small.copy_id,
                mode: 0o600,
                flags: 0,
                acl: false,
                scanned: ScannedDestination::Unknown,
                attempt: 0,
                create_if_missing: true,
                group: None,
                update: None,
            };
            let mut found = Vec::new();
            let mut held = Vec::new();
            for small_now in [small_first, !small_first] {
                if small_now {
                    let target = first.destination_mutation_target(b"mount/file").unwrap();
                    held.push(first.create_small_stage(&small, target).unwrap());
                } else {
                    let prepared = second.handle(&prepare);
                    assert!(matches!(prepared, Response::Prepared(_)), "{prepared:?}");
                }
                assert_eq!(entries(directory), 1);
                let entry = fs::read_dir(directory).unwrap().next().unwrap().unwrap();
                found.push(entry.metadata().unwrap().ino());
            }
            // Both are still open, so no inode number was used again.
            assert_eq!(found[0] == found[1], network, "{small_first}");
            std::env::remove_var("SYQ_TEST_NETWORK_DIRECTORY");
        }
    }

    #[test]
    fn a_patch_batch_describing_too_much_is_refused_before_anything_is_built() {
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let block = MIN_HASH_BLOCK_BYTES;
        let len = 40 << 20;
        // Every block reused: the request is small, but the receiver would
        // build each file it describes in memory.
        let patch = SmallPatch {
            path: b"file".to_vec(),
            copy_id: [6; 16],
            len,
            block,
            reuse: vec![Some([0; 32]); (len / block) as usize],
            hash: content_digest(&[]),
            data: Vec::new(),
            basis: None,
            meta: put("file", b"").meta,
            flags: 0,
            unchanged_flags: 0,
            condition: TargetCondition::Any,
            update_in_place: false,
            keep_only: false,
            expected_hash: None,
            replace: false,
        };
        let mut ops = receiver(directory);
        let error = ops
            .patch_small_batch(&[patch.clone(), patch.clone()])
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("more file bytes than the protocol"),
            "{error}"
        );
        // A batch of one file may describe a whole group file. This one
        // fails alone: there is no file to reuse blocks from.
        let results = ops.patch_small_batch(&[patch]).unwrap();
        assert!(results[0].is_err());
        assert_eq!(entries(directory), 0);
        let half = MAX_READ_BYTES / 2;
        assert!(patch_batch_fits([half, half]));
        assert!(!patch_batch_fits([half, half + 1]));
        assert!(patch_batch_fits([MAX_PATCH_FILE_BYTES]));
        assert!(!patch_batch_fits([MAX_PATCH_FILE_BYTES + 1]));
    }

    #[test]
    fn a_patch_reuses_no_blocks_past_the_end_of_the_file_it_replaces() {
        for cloning in [true, false] {
            refusing_clones(!cloning, past_the_end_of_the_file_it_replaces);
        }
    }

    fn past_the_end_of_the_file_it_replaces() {
        let block = MIN_HASH_BLOCK_BYTES;
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let old = vec![7; 32 * block as usize];
        fs::write(directory.join("file"), &old).unwrap();
        let mut ops = receiver(directory);
        let read = ExistingRead {
            path: b"file".to_vec(),
            len: 40 * block,
            condition: TargetCondition::Any,
        };
        let hashed = ops
            .hash_existing_batch(block, &[read], 0)
            .remove(0)
            .unwrap();
        // Blocks past the old end claim to be reused, which a clone would
        // turn into zeros without reading them.
        let mut reuse: Vec<_> = hashed.hashes.iter().copied().map(Some).collect();
        reuse.resize(40, Some([0; 32]));
        let patch = SmallPatch {
            path: b"file".to_vec(),
            copy_id: [4; 16],
            len: 40 * block,
            block,
            reuse,
            hash: content_digest(&[]),
            data: Vec::new(),
            basis: hashed.fingerprint,
            meta: put("file", b"").meta,
            flags: 0,
            unchanged_flags: 0,
            condition: TargetCondition::Any,
            update_in_place: false,
            keep_only: false,
            expected_hash: None,
            replace: false,
        };
        let results = ops.patch_small_batch(&[patch]).unwrap();
        assert!(results[0].is_err(), "{:?}", results[0]);
        assert_eq!(fs::read(directory.join("file")).unwrap(), old);
        assert_eq!(entries(directory), 1);
    }

    #[test]
    fn every_file_is_published_and_reported_in_request_order() {
        // Sorted puts make long runs; interleaved ones change directory at
        // every file, so each run carries the next directory's first target.
        for interleaved in [false, true] {
            let temporary = crate::test_support::tempdir().unwrap();
            for name in ["a", "b", "c"] {
                fs::create_dir(temporary.path().join(name)).unwrap();
            }
            let mut puts: Vec<_> = (0..200)
                .map(|i| {
                    let directory = if interleaved { i % 3 } else { i / 67 };
                    put(
                        &format!("{}/f{i}", ["a", "b", "c"][directory]),
                        format!("data{i}").as_bytes(),
                    )
                })
                .collect();
            puts[61].data[0] ^= 1;
            puts[130].path = b"missing/f130".to_vec();
            let results = receiver(temporary.path()).put_small_batch(&mut puts);
            assert_eq!(results.len(), puts.len());
            for (i, (put, result)) in puts.iter().zip(results).enumerate() {
                let path = temporary.path().join(OsStr::from_bytes(&put.path));
                if i == 61 || i == 130 {
                    assert!(result.is_err(), "{i}");
                    assert!(!path.exists(), "{i}");
                } else {
                    assert_eq!(result, Ok(None), "{i}");
                    assert_eq!(fs::read(path).unwrap(), put.data, "{i}");
                }
            }
            // Nothing but the published files remains in any directory.
            let published: usize = ["a", "b", "c"]
                .iter()
                .map(|name| entries(&temporary.path().join(name)))
                .sum();
            assert_eq!(published, 198);
        }
    }

    #[test]
    fn a_repeated_target_is_published_before_it_is_staged_again() {
        // The third case repeats a target immediately after a run break, so
        // the carried target is the one that must not be joined.
        for (mut puts, files) in [
            (
                vec![
                    put("file", b"a long first version"),
                    put("other", b"independent"),
                    put("file", b"last"),
                ],
                2,
            ),
            (
                vec![
                    put("file", b"one"),
                    put("file", b"two"),
                    put("file", b"last"),
                ],
                1,
            ),
            (
                vec![
                    put("a/x", b"a"),
                    put("b/y", b"a long first version"),
                    put("b/y", b"last"),
                ],
                2,
            ),
        ] {
            let temporary = crate::test_support::tempdir().unwrap();
            for name in ["a", "b"] {
                fs::create_dir(temporary.path().join(name)).unwrap();
            }
            let results = receiver(temporary.path()).put_small_batch(&mut puts);
            assert_eq!(results, vec![Ok(None); puts.len()]);
            let last = puts.last().unwrap();
            assert_eq!(
                fs::read(temporary.path().join(OsStr::from_bytes(&last.path))).unwrap(),
                last.data
            );
            let published: usize = entries(temporary.path())
                + entries(&temporary.path().join("a"))
                + entries(&temporary.path().join("b"))
                - 2;
            assert_eq!(published, files, "{puts:?}");
        }
    }

    #[test]
    fn a_batch_replaces_existing_files_and_mixes_with_unstaged_puts() {
        let temporary = crate::test_support::tempdir().unwrap();
        fs::write(temporary.path().join("existing"), b"old contents").unwrap();
        fs::write(temporary.path().join("inplace"), b"old in-place contents").unwrap();
        // Another name of the file an in-place put finds keeps its contents:
        // only a new file is written in place.
        fs::hard_link(
            temporary.path().join("inplace"),
            temporary.path().join("outside"),
        )
        .unwrap();
        let before = fs::metadata(temporary.path().join("inplace"))
            .unwrap()
            .ino();
        let mut inplace = put("inplace", b"replaces the old inode");
        inplace.inplace = true;
        let mut puts = [
            put("new", b"new"),
            put("existing", b"replacement"),
            inplace,
            put("after", b"after"),
        ];
        let results = receiver(temporary.path()).put_small_batch(&mut puts);
        assert_eq!(results, vec![Ok(None); 4]);
        for (name, contents) in [
            ("new", &b"new"[..]),
            ("existing", b"replacement"),
            ("inplace", b"replaces the old inode"),
            ("outside", b"old in-place contents"),
            ("after", b"after"),
        ] {
            assert_eq!(fs::read(temporary.path().join(name)).unwrap(), contents);
        }
        assert_ne!(
            fs::metadata(temporary.path().join("inplace"))
                .unwrap()
                .ino(),
            before
        );
        assert_eq!(entries(temporary.path()), 5);
    }

    /// A put held to the file its patch compared is published only over
    /// that file. One held to the file the copy found (`Matches`) is renamed
    /// over whatever the name holds: the plan found it there.
    #[test]
    fn identity_conditioned_puts_publish_atomically() {
        for batched in [false, true] {
            for fingerprint in [false, true] {
                for changed in [false, true] {
                    let temporary = crate::test_support::tempdir().unwrap();
                    let target = temporary.path().join("file");
                    let alias = temporary.path().join("alias");
                    fs::write(&target, b"old contents").unwrap();
                    fs::hard_link(&target, &alias).unwrap();
                    let before = fs::metadata(&target).unwrap();
                    let mut put = put("file", b"replacement");
                    put.flags = flags::REPORT_IDENTITY;
                    put.condition = if fingerprint {
                        TargetCondition::MatchesFingerprint {
                            dev: before.dev(),
                            ino: before.ino(),
                            ctime: before.ctime() + i64::from(changed),
                            ctime_nsec: before.ctime_nsec() as u32,
                        }
                    } else {
                        TargetCondition::Matches {
                            dev: before.dev(),
                            ino: before.ino() ^ u64::from(changed),
                        }
                    };
                    let mut ops = receiver(temporary.path());
                    let result = if batched {
                        ops.put_small_batch(&mut [put]).pop().unwrap()
                    } else {
                        ops.put_small(&put).map_err(|error| wire_error(&error))
                    };
                    let after = fs::metadata(&target).unwrap();
                    if changed && fingerprint {
                        assert!(result.is_err());
                        assert_eq!(after.ino(), before.ino());
                        assert_eq!(fs::read(&target).unwrap(), b"old contents");
                    } else {
                        assert_eq!(result, Ok(Some((after.dev(), after.ino()))));
                        assert_ne!(after.ino(), before.ino());
                        assert_eq!(fs::read(&target).unwrap(), b"replacement");
                        assert_eq!(entries(temporary.path()), 2);
                    }
                    assert_eq!(fs::read(&alias).unwrap(), b"old contents");
                }
            }
        }
    }

    /// A put that cannot be published, as a new name that now exists, does
    /// not leave its staged file behind.
    #[test]
    fn a_refused_publication_leaves_no_staging_file() {
        for batched in [false, true] {
            let temporary = crate::test_support::tempdir().unwrap();
            fs::write(temporary.path().join("file"), b"existing").unwrap();
            let mut put = put("file", b"new contents");
            put.condition = TargetCondition::Absent;
            let mut ops = receiver(temporary.path());
            let result = if batched {
                ops.put_small_batch(&mut [put]).pop().unwrap()
            } else {
                ops.put_small(&put).map_err(|error| wire_error(&error))
            };
            assert!(result.is_err(), "{batched}");
            assert_eq!(
                fs::read(temporary.path().join("file")).unwrap(),
                b"existing"
            );
            assert_eq!(entries(temporary.path()), 1, "{batched}");
        }
    }

    /// Publication exchanges the sidecar with the target it observed. When
    /// another writer replaced the target first, the exchange leaves that
    /// writer's file at the sidecar name. A retry must never write into it:
    /// whoever holds it open would read the new contents, and its
    /// permissions would carry over to the published file. Nor may anything
    /// delete it, since it holds the other writer's data. That holds as well
    /// when the published file is removed before syq can check it.
    #[test]
    fn a_file_displaced_by_a_raced_publication_is_kept_where_no_retry_adopts_it() {
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        for (batched, removed) in [(false, false), (true, false), (false, true), (true, true)] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path().to_path_buf();
            let target = directory.join("file");
            fs::write(&target, b"old contents").unwrap();
            let before = fs::metadata(&target).unwrap();
            let root = fs::metadata(&directory).unwrap();
            let (opened, held) = std::sync::mpsc::channel();
            let _hook = crate::rooted::install_publication_test_hook(
                crate::rooted::RootIdentity {
                    dev: root.dev(),
                    ino: root.ino(),
                },
                &RelativePath::new(b"file").unwrap(),
                crate::rooted::PublicationTestPoint::BeforeMatchedExchange,
                {
                    let directory = directory.clone();
                    move || {
                        // A private file of this account, as a sidecar would
                        // be, held open by its writer.
                        let other = directory.join("other");
                        fs::write(&other, b"other writer").unwrap();
                        fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
                        opened.send(File::open(&other).unwrap()).unwrap();
                        fs::rename(&other, directory.join("file")).unwrap();
                    }
                },
            );
            // Another program removes the file syq just published.
            let _removed = removed.then(|| {
                let directory = directory.clone();
                crate::rooted::install_publication_test_hook(
                    crate::rooted::RootIdentity {
                        dev: root.dev(),
                        ino: root.ino(),
                    },
                    &RelativePath::new(b"file").unwrap(),
                    crate::rooted::PublicationTestPoint::AfterMatchedExchange,
                    move || fs::remove_file(directory.join("file")).unwrap(),
                )
            });
            let mut ops = receiver(&directory);
            let mut run = |put: &SmallPut| {
                if batched {
                    ops.put_small_batch(&mut [put.clone()]).pop().unwrap()
                } else {
                    ops.put_small(put).map_err(|error| wire_error(&error))
                }
            };
            let mut first = put("file", b"first attempt");
            first.condition = TargetCondition::MatchesFingerprint {
                dev: before.dev(),
                ino: before.ino(),
                ctime: before.ctime(),
                ctime_nsec: before.ctime_nsec() as u32,
            };
            let error = run(&first).unwrap_err().message;
            let mut held = held.recv().unwrap();

            // The same copy retries the file.
            run(&put("file", b"retried contents")).unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"retried contents");
            let mut seen = Vec::new();
            held.read_to_end(&mut seen).unwrap();
            assert_eq!(
                String::from_utf8_lossy(&seen),
                "other writer",
                "batched: {batched}, removed: {removed}"
            );
            assert!(
                error.contains(if removed {
                    "could not be checked after publication"
                } else {
                    "changed during publication"
                }),
                "{error}"
            );

            let names: Vec<_> = fs::read_dir(&directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert!(!names.iter().any(|name| is_partial_name(name)), "{names:?}");
            let kept: Vec<_> = names.iter().filter(|name| is_recovery_name(name)).collect();
            assert_eq!(kept.len(), 1, "{names:?}");
            assert!(error.contains(&*kept[0].to_string_lossy()), "{error}");
            assert_eq!(fs::read(directory.join(kept[0])).unwrap(), b"other writer");
        }
    }

    #[test]
    fn a_new_sidecar_is_opened_for_writing_only_and_a_leftover_is_replaced() {
        let temporary = crate::test_support::tempdir().unwrap();
        let mut ops = receiver(temporary.path());
        let access = |stage: &SmallStage| {
            (unsafe { libc::fcntl(stage.file.as_raw_fd(), libc::F_GETFL) }) & libc::O_ACCMODE
        };
        let file = put("file", b"contents");
        let target = ops.small_target(&file).unwrap();
        let stage = ops.create_small_stage(&file, target).unwrap();
        assert_eq!(access(&stage), libc::O_WRONLY);
        // An attempt interrupted before it wrote anything leaves an empty
        // sidecar, which is what a new one would be; the copy uses it as
        // created. One interrupted after writing takes the checked path,
        // which replaces it: only a sidecar the receiver holds is written
        // again, and a small file's is never held.
        drop(stage);
        let target = ops.small_target(&file).unwrap();
        let stage = ops.create_small_stage(&file, target).unwrap();
        ops.write_small_stage(&file, None, &stage, None).unwrap();
        drop(stage);
        let target = ops.small_target(&file).unwrap();
        let stage = ops.create_small_stage(&file, target).unwrap();
        ops.write_small_stage(&file, None, &stage, None).unwrap();
        let published = ops.publish_small_stage(&file, &stage).unwrap();
        assert_eq!(
            ops.finish_small_stage(&file, stage, published).unwrap(),
            None
        );
        assert_eq!(
            fs::read(temporary.path().join("file")).unwrap(),
            b"contents"
        );
        assert_eq!(entries(temporary.path()), 1);
    }

    #[test]
    fn whatever_else_the_sidecar_name_holds_takes_the_checked_path() {
        // The sidecar is created without O_EXCL, so the open can land on
        // something already at its name. Only a new empty file of ours is
        // used as opened; a symlink, a FIFO, a second link to a file of ours,
        // and a file holding data are replaced by an exclusive creation.
        // Nothing planted at the name receives the copy's data.
        let temporary = crate::test_support::tempdir().unwrap();
        let mut ops = receiver(temporary.path());
        let mut wanted = put("file", b"contents");
        let target = ops.small_target(&wanted).unwrap();
        let (relative, _) = rooted_partial_target(&target, &wanted.copy_id).unwrap();
        let sidecar = temporary.path().join(relative.to_path_buf());
        fs::write(temporary.path().join("victim"), b"victim").unwrap();
        for planted in ["symlink", "fifo", "hardlink", "data", "wide"] {
            match planted {
                "symlink" => {
                    std::os::unix::fs::symlink(temporary.path().join("victim"), &sidecar).unwrap()
                }
                "wide" => {
                    // An empty file of ours with permissions beyond the staging
                    // mode is not used: someone may have opened it, and keeps
                    // reading after a chmod, so the checked path replaces it
                    // with a new private file before anything is written.
                    fs::write(&sidecar, b"").unwrap();
                    fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o666)).unwrap();
                    // Held open, its inode number cannot be given to the
                    // replacement, as ext4 gives a freed one at once.
                    let planted = File::open(&sidecar).unwrap();
                    let target = ops.small_target(&wanted).unwrap();
                    let stage = ops.create_small_stage(&wanted, target).unwrap();
                    assert_ne!(stage.created.ino(), planted.metadata().unwrap().ino());
                    drop(planted);
                    assert_eq!(stage.created.mode() & 0o777, 0o600);
                    drop(stage);
                }
                "fifo" => {
                    let path = std::ffi::CString::new(sidecar.as_os_str().as_bytes()).unwrap();
                    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
                }
                "hardlink" => fs::hard_link(temporary.path().join("victim"), &sidecar).unwrap(),
                "data" => fs::write(&sidecar, b"an earlier attempt").unwrap(),
                _ => unreachable!(),
            }
            let outcomes = ops.put_small_batch(std::slice::from_mut(&mut wanted));
            outcomes[0]
                .as_ref()
                .unwrap_or_else(|error| panic!("{planted}: {error}"));
            assert_eq!(
                fs::read(temporary.path().join("file")).unwrap(),
                b"contents",
                "{planted}"
            );
            assert_eq!(
                fs::read(temporary.path().join("victim")).unwrap(),
                b"victim",
                "{planted}"
            );
            assert!(
                fs::symlink_metadata(&sidecar).is_err(),
                "{planted}: the name is free again"
            );
            fs::remove_file(temporary.path().join("file")).unwrap();
        }
        assert_eq!(entries(temporary.path()), 1);
    }

    #[test]
    fn an_inplace_put_writes_only_a_file_it_creates() {
        // A new file is created exclusively at its name and written there.
        // Whatever else the name holds is replaced through a stage: an
        // existing regular file gets a new inode and keeps its contents
        // through its other names; a symlink or FIFO at the name is replaced
        // by a file, leaving a symlink's target alone; a directory is
        // refused.
        let temporary = crate::test_support::tempdir().unwrap();
        let mut ops = receiver(temporary.path());
        let mut inplace = put("file", b"contents");
        inplace.inplace = true;
        inplace.flags = flags::REPORT_IDENTITY;
        let destination = temporary.path().join("file");
        let identity = ops.put_small(&inplace).unwrap();
        let created = fs::metadata(&destination).unwrap();
        assert_eq!(identity, Some((created.dev(), created.ino())));
        assert_eq!(fs::read(&destination).unwrap(), b"contents");
        fs::write(temporary.path().join("victim"), b"victim").unwrap();
        fs::remove_file(&destination).unwrap();
        fs::write(&destination, b"an older and longer version").unwrap();
        fs::hard_link(&destination, temporary.path().join("outside")).unwrap();
        let before = fs::metadata(&destination).unwrap();
        let identity = ops.put_small(&inplace).unwrap();
        let published = fs::metadata(&destination).unwrap();
        assert_ne!(published.ino(), before.ino());
        assert_eq!(identity, Some((published.dev(), published.ino())));
        assert_eq!(fs::read(&destination).unwrap(), b"contents");
        assert_eq!(
            fs::read(temporary.path().join("outside")).unwrap(),
            b"an older and longer version"
        );
        for planted in ["symlink", "fifo"] {
            fs::remove_file(&destination).unwrap();
            match planted {
                "symlink" => {
                    std::os::unix::fs::symlink(temporary.path().join("victim"), &destination)
                        .unwrap()
                }
                _ => {
                    let path = std::ffi::CString::new(destination.as_os_str().as_bytes()).unwrap();
                    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
                }
            }
            ops.put_small(&inplace)
                .unwrap_or_else(|error| panic!("{planted}: {error}"));
            assert!(
                fs::symlink_metadata(&destination).unwrap().is_file(),
                "{planted}"
            );
            assert_eq!(fs::read(&destination).unwrap(), b"contents", "{planted}");
            assert_eq!(
                fs::read(temporary.path().join("victim")).unwrap(),
                b"victim",
                "{planted}"
            );
        }
        fs::remove_file(&destination).unwrap();
        fs::create_dir(&destination).unwrap();
        let error = ops.put_small(&inplace).unwrap_err();
        assert!(
            format!("{error:#}")
                .to_lowercase()
                .contains("is a directory"),
            "{error:#}"
        );
        assert!(destination.is_dir());
        fs::remove_dir(&destination).unwrap();
        let identity = ops.put_small(&inplace).unwrap();
        let published = fs::metadata(&destination).unwrap();
        assert_eq!(identity, Some((published.dev(), published.ino())));
        assert_eq!(fs::read(&destination).unwrap(), b"contents");
        // A new file gets its set-id bits after its data.
        for wanted in [0o4755, 0o2755] {
            fs::remove_file(&destination).unwrap();
            let mut setid = inplace.clone();
            setid.meta.mode = wanted;
            setid.flags = flags::MODE;
            ops.put_small(&setid).unwrap();
            assert_eq!(
                fs::metadata(&destination).unwrap().mode() & 0o7777,
                wanted,
                "{wanted:o}"
            );
        }
    }

    #[test]
    fn a_refused_creation_is_recognized_with_or_without_an_os_error() {
        // The macOS ACL sidecar refuses an existing name with an error that
        // carries only the kind; the kernel's refusals carry an errno.
        assert!(existing_leaf_refused(&anyhow::Error::from(
            io::Error::from(io::ErrorKind::AlreadyExists)
        )));
        for code in [libc::ELOOP, libc::EISDIR, libc::ENXIO, libc::EACCES] {
            assert!(existing_leaf_refused(&anyhow::Error::from(
                io::Error::from_raw_os_error(code)
            )));
        }
        assert!(!existing_leaf_refused(&anyhow::Error::from(
            io::Error::from_raw_os_error(libc::ENOSPC)
        )));
        assert!(!existing_leaf_refused(&anyhow::anyhow!("not an I/O error")));
    }

    #[test]
    fn metadata_and_identity_come_from_the_stage_read_at_creation() {
        // The sidecar's metadata is read once, right after it is created;
        // the mode and times set before publication, and the identity
        // reported after it, follow from that read. A private staging mode
        // (taken when the group is preserved) must still become the wanted
        // mode, and the times must be set even when that read showed the
        // wanted mtime already, because the write since then changed it: the
        // leftover reused from an earlier attempt is given the wanted mtime
        // before the batch finds it.
        let temporary = crate::test_support::tempdir().unwrap();
        let mut ops = receiver(temporary.path());
        let mut wanted = put("file", b"contents");
        wanted.meta.mode = 0o640;
        wanted.meta.gid = unsafe { libc::getegid() };
        wanted.meta.mtime = 1_000_000_000;
        wanted.meta.mtime_nsec = 123_456_789;
        wanted.flags = flags::MODE | flags::GROUP | flags::TIMES | flags::REPORT_IDENTITY;
        for leftover in [false, true] {
            if leftover {
                let target = ops.small_target(&wanted).unwrap();
                let stage = ops.create_small_stage(&wanted, target).unwrap();
                assert_eq!(stage.created.mode() & 0o777, PRIVATE_PARTIAL_MODE);
                let times = [
                    timespec(0, libc::UTIME_OMIT as u32),
                    timespec(wanted.meta.mtime, wanted.meta.mtime_nsec),
                ];
                assert_eq!(
                    unsafe { libc::futimens(stage.file.as_raw_fd(), times.as_ptr()) },
                    0
                );
                drop(stage);
                fs::remove_file(temporary.path().join("file")).unwrap();
            }
            let outcomes = ops.put_small_batch(std::slice::from_mut(&mut wanted));
            let published = fs::metadata(temporary.path().join("file")).unwrap();
            assert_eq!(
                outcomes[0].as_ref().unwrap(),
                &Some((published.dev(), published.ino())),
                "leftover={leftover}"
            );
            assert_eq!(published.mode() & 0o7777, 0o640, "leftover={leftover}");
            assert_eq!(
                (published.mtime(), published.mtime_nsec()),
                (1_000_000_000, 123_456_789),
                "leftover={leftover}"
            );
            assert_eq!(
                fs::read(temporary.path().join("file")).unwrap(),
                b"contents"
            );
            assert_eq!(entries(temporary.path()), 1);
        }
        // The in-place path reads its new file the same way.
        let mut inplace = wanted.clone();
        inplace.path = b"inplace".to_vec();
        inplace.inplace = true;
        inplace.condition = TargetCondition::Absent;
        let identity = ops.put_small(&inplace).unwrap();
        let published = fs::metadata(temporary.path().join("inplace")).unwrap();
        assert_eq!(identity, Some((published.dev(), published.ino())));
        assert_eq!(published.mode() & 0o7777, 0o640);
        assert_eq!(
            (published.mtime(), published.mtime_nsec()),
            (1_000_000_000, 123_456_789)
        );
    }

    #[test]
    fn network_bursts_preserve_order_with_or_without_a_pool() {
        let pool = crate::resources::optional_pool("test-small-writes", 2);
        for pool in [pool.as_ref(), None] {
            for _ in 0..2 {
                assert_eq!(
                    map_writes(pool, (0..20).collect(), |i| i),
                    (0..20).collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn a_batch_completes_when_bursts_may_hold_no_further_descriptors() {
        let temporary = crate::test_support::tempdir().unwrap();
        let exhausted = ReservedDescriptors::up_to(usize::MAX);
        let mut puts: Vec<_> = (0..10)
            .map(|i| put(&format!("f{i}"), format!("data{i}").as_bytes()))
            .collect();
        let results = receiver(temporary.path()).put_small_batch(&mut puts);
        assert_eq!(results, vec![Ok(None); 10]);
        assert_eq!(entries(temporary.path()), 10);
        let held = exhausted.0;
        drop(exhausted);
        let again = ReservedDescriptors::up_to(held);
        assert!(again.0 > 0 || held == 0);
    }

    /// The new data of `patch` in pieces of `blocks` of its new blocks each,
    /// the last piece taking what remains.
    fn pieces(patch: &SmallPatch, blocks: usize) -> Vec<Vec<u8>> {
        let lens: Vec<usize> = patch
            .reuse
            .iter()
            .enumerate()
            .filter(|(_, reuse)| reuse.is_none())
            .map(|(index, _)| patch.block.min(patch.len - index as u64 * patch.block) as usize)
            .collect();
        let mut pieces = Vec::new();
        let mut taken = 0;
        for group in lens.chunks(blocks) {
            let len: usize = group.iter().sum();
            pieces.push(patch.data[taken..taken + len].to_vec());
            taken += len;
        }
        pieces
    }

    /// `patch` as a request to `receiver` names it.
    fn requested(mut patch: SmallPatch) -> SmallPatch {
        patch.path = [b"logical/".as_slice(), &patch.path].concat();
        patch
    }

    /// Begin `patch` as a streamed patch, send `pieces`, and end it,
    /// returning the replies to the begin and each piece, and the end's
    /// outcome. `between` runs before the end.
    fn stream_patch(
        ops: &mut FsOps,
        patch: &SmallPatch,
        pieces: &[Vec<u8>],
        commit: bool,
        between: impl FnOnce(&mut FsOps),
    ) -> (
        Vec<Response>,
        std::result::Result<SmallPatched, SmallPatchError>,
    ) {
        stream_patch_compared_in(ops, patch, pieces, commit, between, 0)
    }

    /// `stream_patch`, for a patch whose file batch `compared_in` compared.
    fn stream_patch_compared_in(
        ops: &mut FsOps,
        patch: &SmallPatch,
        pieces: &[Vec<u8>],
        commit: bool,
        between: impl FnOnce(&mut FsOps),
        compared_in: u64,
    ) -> (
        Vec<Response>,
        std::result::Result<SmallPatched, SmallPatchError>,
    ) {
        let algorithm = ops.hash_policy.payload_algorithm();
        let mut begin = requested(patch.clone());
        let data_len = std::mem::take(&mut begin.data).len() as u64;
        let mut replies = vec![ops.handle(&Request::PatchBegin {
            patch: Box::new(begin),
            data_len,
            compared_in,
        })];
        for piece in pieces {
            replies.push(ops.handle(&Request::PatchData {
                data: piece.clone().into(),
                hash: algorithm.hash(piece),
            }));
        }
        between(ops);
        match ops.handle(&Request::PatchEnd { commit }) {
            Response::PatchedBatch(mut outcome) if outcome.len() == 1 => {
                (replies, outcome.pop().unwrap())
            }
            other => panic!("unexpected end reply {other:?}"),
        }
    }

    /// The sidecars in `directory`.
    fn sidecars(directory: &Path) -> Vec<PathBuf> {
        fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains(".syq-tmp."))
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_patch_streamed_on_another_connection_uses_its_comparisons_lease() {
        // Another worker may stream a patch that one worker's connection
        // compared, and leased, on a connection of its own. Naming the batch
        // that compared the file, it takes that lease: if the lease held,
        // the stage is trusted; a write after the comparison, which keeps
        // the file's length and, where change times are coarse, its
        // fingerprint, breaks it, and the stage is read back and the patch
        // fails. A patch that finds no lease for its comparison, because
        // the comparing connection's next batch let it go or it names
        // another batch, has nothing to show such a write: its stage is
        // read back too.
        use std::os::unix::fs::FileExt as _;
        let block = MIN_HASH_BLOCK_BYTES;
        let old: Vec<u8> = (0..64 * block).map(|i| (i % 241) as u8 | 1).collect();
        let mut new = old.clone();
        new[3 * block as usize..5 * block as usize].fill(0);
        for planted in [true, false] {
            for lease in ["taken", "let go", "other batch"] {
                for cloning in [true, false] {
                    let case = format!("planted {planted} lease {lease} cloning {cloning}");
                    let temporary = crate::test_support::tempdir().unwrap();
                    let directory = temporary.path();
                    let path = directory.join("file");
                    fs::write(&path, &old).unwrap();
                    if !crate::fsops::leases_trusted_on(&File::open(&path).unwrap()) {
                        eprintln!("note: the test filesystem's leases are not trusted");
                        return;
                    }
                    let mut compared = receiver(directory);
                    let mut streaming = receiver(directory);
                    let algorithm = compared.hash_policy.algorithm;
                    let key = compared.compared_key(b"file");
                    let outcome = with_coarse_change_times(|| {
                        let hashed = compared
                            .hash_existing_batch(
                                block,
                                &[ExistingRead {
                                    path: b"file".to_vec(),
                                    len: new.len() as u64,
                                    condition: TargetCondition::Any,
                                }],
                                1,
                            )
                            .remove(0)
                            .unwrap();
                        assert!(compared.compared_files.holds(key.as_ref()), "{case}");
                        if lease == "let go" {
                            compared.hash_existing_batch(block, &[], 2);
                            assert!(!compared.compared_files.holds(key.as_ref()), "{case}");
                        }
                        if planted {
                            let writer = File::options().write(true).open(&path).unwrap();
                            writer.write_all_at(b"planted", 40 * block + 3).unwrap();
                        }
                        let patch = patch_from("file", &new, block, &hashed, algorithm);
                        assert!(patch.basis.is_some(), "{case}");
                        let compared_in = if lease == "other batch" { 7 } else { 1 };
                        refusing_clones(!cloning, || {
                            stream_patch_compared_in(
                                &mut streaming,
                                &patch,
                                &pieces(&patch, 1),
                                true,
                                |_| {},
                                compared_in,
                            )
                        })
                    });
                    // The patch took the comparing connection's lease only
                    // when it named that comparison's batch.
                    assert_eq!(
                        compared.compared_files.holds(key.as_ref()),
                        lease == "other batch",
                        "{case}"
                    );
                    let published = fs::read(&path).unwrap();
                    if planted {
                        assert!(outcome.1.is_err(), "{case}: {:?}", outcome.1);
                        assert!(published != new, "{case}: the planted write was published");
                        assert!(
                            published.windows(7).any(|bytes| bytes == b"planted"),
                            "{case}: the planted file was replaced"
                        );
                    } else {
                        assert!(outcome.1.is_ok(), "{case}: {:?}", outcome.1);
                        assert!(published == new, "{case}");
                    }
                    assert!(sidecars(directory).is_empty(), "{case}");
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_streamed_stage_is_a_new_file_even_where_a_leftover_looks_new() {
        // Permissions are checked only at open: whoever opened a sidecar
        // while its mode was wider still reads it through that descriptor.
        // A streamed patch's stage holds the old file's bytes for as long as
        // the stream lasts, whether it is seeded from that file or takes its
        // reused blocks as the pieces arrive. So it is created exclusively,
        // in place of a leftover at its name, empty in the file's final mode
        // or narrowed to 0600, and the held leftover never shows the old
        // file's bytes. Publication still gives the file its final mode.
        let block = MIN_HASH_BLOCK_BYTES;
        let secret = b"only the old file holds these bytes";
        for (leftover, seeds, cloning) in [
            (0o644, true, true),
            (0o644, true, false),
            (0o600, true, true),
            (0o600, true, false),
            (0o644, false, false),
            (0o600, false, false),
        ] {
            let case = format!("leftover {leftover:o} seeded {seeds} cloning {cloning}");
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let path = directory.join("file");
            let (_, new) = private_old_file(&path, secret);
            let mut ops = receiver(directory);
            let algorithm = ops.hash_policy.algorithm;
            let hashed = ops
                .hash_existing_batch(
                    block,
                    &[ExistingRead {
                        path: b"file".to_vec(),
                        len: new.len() as u64,
                        condition: TargetCondition::Any,
                    }],
                    0,
                )
                .remove(0)
                .unwrap();
            let mut patch = patch_from("file", &new, block, &hashed, algorithm);
            patch.meta.mode = 0o644;
            patch.flags = flags::MODE;
            if !seeds {
                // Without the old file's fingerprint the stage is not
                // seeded: it takes the reused blocks as pieces arrive.
                patch.basis = None;
            }
            let target = ops.destination_mutation_target(b"file").unwrap();
            let (relative, _) = rooted_partial_target(&target, &patch.copy_id).unwrap();
            let sidecar = directory.join(relative.to_path_buf());
            fs::write(&sidecar, b"").unwrap();
            fs::set_permissions(&sidecar, fs::Permissions::from_mode(leftover)).unwrap();
            let held = File::open(&sidecar).unwrap();
            let read_all = |file: &File| {
                let mut bytes = vec![0; file.metadata().unwrap().len() as usize];
                file.read_exact_at(&mut bytes, 0).unwrap();
                bytes
            };
            let shows_secret = |file: &File| {
                read_all(file)
                    .windows(secret.len())
                    .any(|bytes| bytes == secret)
            };
            let pieces = pieces(&patch, 1);
            let mut begin = requested(patch.clone());
            let data_len = std::mem::take(&mut begin.data).len() as u64;
            let payload = ops.hash_policy.payload_algorithm();
            CLONED_PATCHES.set(0);
            refusing_clones(!cloning, || {
                let begun = ops.handle(&Request::PatchBegin {
                    patch: Box::new(begin),
                    data_len,
                    compared_in: 0,
                });
                assert!(matches!(begun, Response::Ok), "{case}: {begun:?}");
                // A seeded stage holds the whole old file, its private
                // block included, until the pieces arrive.
                assert!(!shows_secret(&held), "{case}: the held leftover was seeded");
                assert_eq!(
                    held.metadata().unwrap().nlink(),
                    0,
                    "{case}: the leftover was kept as the stage"
                );
                for piece in &pieces {
                    let reply = ops.handle(&Request::PatchData {
                        data: piece.clone().into(),
                        hash: payload.hash(piece),
                    });
                    assert!(matches!(reply, Response::Ok), "{case}: {reply:?}");
                }
                let ended = ops.handle(&Request::PatchEnd { commit: true });
                assert!(
                    matches!(&ended, Response::PatchedBatch(outcome) if outcome[0].is_ok()),
                    "{case}: {ended:?}"
                );
            });
            assert_eq!(CLONED_PATCHES.get(), usize::from(seeds), "{case}");
            assert!(!shows_secret(&held), "{case}");
            assert_eq!(
                fs::metadata(&path).unwrap().mode() & 0o7777,
                0o644,
                "{case}"
            );
            assert_eq!(fs::read(&path).unwrap(), new, "{case}");
            assert_eq!(entries(directory), 1, "{case}");
        }
    }

    #[test]
    fn in_place_pieces_require_a_complete_verified_commit_before_writing() {
        let block = 64 << 10;
        let old = vec![37u8; 20 * block + 1];
        let mut new = old.clone();
        new[block..].fill(42);
        for case in [
            "commit", "cancel", "short", "digest", "piece", "drop", "stale", "oversize",
        ] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let mut ops = receiver(directory);
            ops.hash_policy.transfer_integrity = true;
            let file = directory.join("file");
            fs::write(&file, &old).unwrap();
            let inode = fs::metadata(&file).unwrap().ino();
            let hashed = ops.hash_existing_batch(
                block as u64,
                &[ExistingRead {
                    path: b"file".to_vec(),
                    len: new.len() as u64,
                    condition: TargetCondition::Any,
                }],
                0,
            );
            let mut patch = patch_from(
                "file",
                &new,
                block as u64,
                hashed[0].as_ref().unwrap(),
                ops.hash_policy.algorithm,
            );
            patch.update_in_place = true;
            let mut parts = pieces(&patch, 8);
            let data_len = std::mem::take(&mut patch.data).len() as u64;
            if case == "digest" {
                patch.hash[0] ^= 1;
            }
            if case == "oversize" {
                patch.len = MAX_DIFFERING_FILE_BYTES + 1;
                patch
                    .reuse
                    .resize(patch.len.div_ceil(patch.block) as usize, Some([0; 32]));
            }
            let begin = ops.handle(&Request::PatchBegin {
                patch: Box::new(requested(patch)),
                data_len,
                compared_in: 0,
            });
            assert_eq!(
                matches!(begin, Response::Ok),
                case != "oversize",
                "{case}: {begin:?}"
            );
            if case == "short" {
                parts.pop();
            }
            let mut expected = old.clone();
            for (index, piece) in parts.into_iter().enumerate() {
                let mut hash = ops.hash_policy.payload_algorithm().hash(&piece);
                if index == 1 && case == "piece" {
                    hash[0] ^= 1;
                }
                let reply = ops.handle(&Request::PatchData {
                    data: piece.into(),
                    hash,
                });
                assert_eq!(
                    matches!(reply, Response::Ok),
                    case != "oversize" && (case != "piece" || index == 0)
                );
                assert!(fs::read(&file).unwrap() == old);
                assert!(sidecars(directory).is_empty());
                if case == "drop" {
                    break;
                }
            }
            if case == "stale" {
                expected[0] ^= 1;
                expected.push(1);
                fs::write(&file, &expected).unwrap();
            }
            if case == "drop" {
                drop(ops);
            } else {
                let response = ops.handle(&Request::PatchEnd {
                    commit: case != "cancel",
                });
                let Response::PatchedBatch(outcomes) = response else {
                    panic!("{case}: {response:?}")
                };
                assert_eq!(outcomes.len(), 1);
                assert_eq!(
                    outcomes[0].is_ok(),
                    case == "commit",
                    "{case}: {outcomes:?}"
                );
            }
            assert_eq!(fs::metadata(&file).unwrap().ino(), inode);
            let contents = if case == "commit" { &new } else { &expected };
            assert!(fs::read(&file).unwrap() == *contents, "{case}");
            assert!(sidecars(directory).is_empty());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_sparse_stream_keeps_holes_between_pieces_with_or_without_a_clone() {
        let block = MIN_HASH_BLOCK_BYTES;
        for prefix in [block as usize, 4 << 20] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let path = directory.join("file");
            let mut data = vec![3; prefix];
            fs::write(&path, &data).unwrap();
            data.resize(prefix + (2 << 20), 0);
            data.extend_from_slice(b"tail");
            let mut ops = receiver(directory);
            ops.sparse = true;
            let read = ExistingRead {
                path: b"file".to_vec(),
                len: data.len() as u64,
                condition: TargetCondition::Any,
            };
            let hashed = ops.hash_existing_batch(block, &[read], 0);
            let patch = patch_from(
                "file",
                &data,
                block,
                hashed[0].as_ref().unwrap(),
                ops.hash_policy.algorithm,
            );
            let pieces = pieces(&patch, (1 << 20) / block as usize);
            assert_eq!(pieces.len(), 3);
            CLONED_PATCHES.set(0);
            let (replies, result) = stream_patch(&mut ops, &patch, &pieces, true, |_| {});
            assert!(replies.iter().all(|reply| matches!(reply, Response::Ok)));
            result.unwrap();
            assert_eq!(
                CLONED_PATCHES.get(),
                usize::from(prefix > (1 << 20) && clones_files(directory))
            );
            File::open(&path).unwrap().sync_all().unwrap();
            let allocated = fs::metadata(&path).unwrap().blocks() * 512;
            assert!(
                allocated < prefix as u64 + (1 << 20),
                "{prefix} byte prefix, {allocated} allocated"
            );
            assert!(fs::read(path).unwrap() == data);
        }
    }

    #[test]
    fn a_streamed_patch_is_written_as_its_pieces_arrive_and_published_at_its_end() {
        let block = MIN_HASH_BLOCK_BYTES;
        let old: Vec<u8> = (0..32 * block).map(|i| (i % 247) as u8 | 1).collect();
        // One file reuses enough of the file it replaces to seed its stage
        // from it; the other reuses too little and places its reused blocks
        // as its pieces arrive, reading and checking each.
        let mut seeded = old.clone();
        seeded[5 * block as usize..6 * block as usize].fill(0);
        seeded[20 * block as usize..23 * block as usize].fill(9);
        seeded.extend_from_slice(b"tail");
        let mut placed = old.clone();
        placed[block as usize..20 * block as usize].fill(0);
        placed[25 * block as usize] ^= 0xff;
        placed.truncate(placed.len() - 100);
        for (sparse, cloning, pieces_of) in [
            (false, true, 1),
            (true, true, 2),
            (false, false, 3),
            (true, false, 64),
        ] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let mut ops = receiver(directory);
            ops.sparse = sparse;
            ops.hash_policy.transfer_integrity = true;
            let algorithm = ops.hash_policy.algorithm;
            for (name, new, seeds) in [("seeded", &seeded, true), ("placed", &placed, false)] {
                fs::write(directory.join(name), &old).unwrap();
                let read = ExistingRead {
                    path: name.as_bytes().to_vec(),
                    len: new.len() as u64,
                    condition: TargetCondition::Any,
                };
                let hashed = ops.hash_existing_batch(block, &[read], 0);
                let mut patch =
                    patch_from(name, new, block, hashed[0].as_ref().unwrap(), algorithm);
                // Published readable by others, but private until then.
                patch.meta.mode = 0o644;
                patch.flags = flags::MODE;
                let pieces = pieces(&patch, pieces_of);
                let case = format!("{name} sparse {sparse} cloning {cloning} pieces {pieces_of}");
                CLONED_PATCHES.set(0);
                let (replies, outcome) = refusing_clones(!cloning, || {
                    stream_patch(&mut ops, &patch, &pieces, true, |ops| {
                        assert!(ops.patch_stream_open());
                        let staged = sidecars(directory);
                        assert_eq!(staged.len(), 1, "{case}");
                        let mode = fs::metadata(&staged[0]).unwrap().mode();
                        assert_eq!(mode & 0o077, 0, "{case}: stage mode {mode:o}");
                    })
                });
                assert!(
                    replies.iter().all(|reply| matches!(reply, Response::Ok)),
                    "{case}: {replies:?}"
                );
                assert_eq!(
                    outcome,
                    Ok(SmallPatched {
                        kept: None,
                        identity: None,
                        replaced: None
                    }),
                    "{case}"
                );
                assert!(!ops.patch_stream_open());
                assert_eq!(&fs::read(directory.join(name)).unwrap(), new, "{case}");
                let mode = fs::metadata(directory.join(name)).unwrap().mode();
                assert_eq!(mode & 0o777, 0o644, "{case}");
                let copies = seeds && (cfg!(target_os = "linux") || clones_files(directory));
                assert_eq!(CLONED_PATCHES.get(), usize::from(copies), "{case}");
                assert!(sidecars(directory).is_empty(), "{case}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_new_stream_reserves_space_without_extending_its_prefix() {
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let mut ops = receiver(directory);
        let len = RESUMABLE_PARTIAL_MIN;
        let mut patch = requested(patch_from(
            "file",
            &vec![1; len as usize],
            MIN_HASH_BLOCK_BYTES,
            &ExistingHashes {
                partials: false,
                fingerprint: None,
                hashes: Vec::new(),
            },
            ops.hash_policy.algorithm,
        ));
        patch.data.clear();
        let begin = Request::PatchBegin {
            patch: Box::new(patch),
            data_len: len,
            compared_in: NEW_FILE_STREAM,
        };
        let reply = without_space(|| ops.handle(&begin));
        assert!(
            matches!(&reply, Response::PatchedBatch(outcomes)
            if outcomes[0].as_ref().is_err_and(|e| e.error.raw_os_error == Some(libc::ENOSPC))),
            "{reply:?}"
        );
        ops.abandon_patch_stream();
        assert!(sidecars(directory).is_empty());
        for errno in [Some(libc::EOPNOTSUPP), None] {
            super::super::partial::FALLOCATE_ERRNO.set(errno);
            let reply = ops.handle(&begin);
            super::super::partial::FALLOCATE_ERRNO.set(None);
            assert!(matches!(reply, Response::Ok), "{reply:?}");
            let paths = sidecars(directory);
            assert_eq!(paths.len(), 1);
            let reserved_len = 0;
            assert_eq!(fs::metadata(&paths[0]).unwrap().len(), reserved_len);
            ops.abandon_patch_stream();
            assert!(sidecars(directory).is_empty());
        }
    }

    #[test]
    fn a_new_file_retry_can_outlive_its_original_connection() {
        let minimum = RESUMABLE_PARTIAL_MIN as usize;
        let data = vec![47; minimum * 2];
        for received in [0, minimum] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let scope = StageScope::new();
            let files = directory.join("more");
            fs::create_dir(&files).unwrap();
            let mut first = receiver(directory);
            let mut retry = receiver(directory);
            first.set_stage_scope(scope.get());
            retry.set_stage_scope(scope.get());
            // The comparison has already listed the directory before the
            // first connection creates its stage. Prepare sees no donors.
            let mut patch = requested(patch_from(
                "more/file",
                &data,
                MIN_HASH_BLOCK_BYTES,
                &ExistingHashes {
                    partials: false,
                    fingerprint: None,
                    hashes: Vec::new(),
                },
                first.hash_policy.algorithm,
            ));
            let path = b"more/file";
            let target = retry.destination_mutation_target(path).unwrap();
            assert_eq!(
                retry.descriptor_session.partials.contains(&target),
                Some(false)
            );
            patch.data.clear();
            let copy_id = patch.copy_id;
            assert!(matches!(
                first.handle(&Request::PatchBegin {
                    patch: Box::new(patch),
                    data_len: data.len() as u64,
                    compared_in: NEW_FILE_STREAM,
                }),
                Response::Ok
            ));
            if received > 0 {
                let prefix = &data[..received];
                let hash = first.hash_policy.payload_algorithm().hash(prefix);
                assert!(matches!(
                    first.handle(&Request::PatchData {
                        data: prefix.to_vec().into(),
                        hash,
                    }),
                    Response::Ok
                ));
            }
            let partial = sidecars(&files).pop().unwrap();
            let old = fs::metadata(&partial).unwrap();
            let prepared = retry
                .prepare(
                    PartialTarget { path, id: &copy_id },
                    PrepareOptions {
                        size: data.len() as u64,
                        mode: 0o600,
                        inplace: false,
                        attempt: 0,
                        create_if_missing: true,
                        group: None,
                        update: None,
                    },
                )
                .unwrap();
            assert!(!prepared.has_candidates);
            assert_eq!(prepared.partial_size, None);
            let current = fs::metadata(&partial).unwrap();
            drop(first);
            assert!(partial.exists(), "disconnect removed the retry's file");
            assert_ne!(current.ino(), old.ino());
            let held = stages::get(stages::of(scope.get(), &target, &copy_id, false))
                .unwrap()
                .unwrap();
            assert_eq!(held.file.metadata().unwrap().ino(), current.ino());
            assert_eq!(fs::metadata(&partial).unwrap().ino(), current.ino());
        }
    }

    #[test]
    fn only_a_disconnected_or_complete_new_file_leaves_a_resumable_partial() {
        let minimum = RESUMABLE_PARTIAL_MIN as usize;
        let block = MIN_HASH_BLOCK_BYTES;
        for (case, received, batch, keep) in [
            ("below", minimum - block as usize, NEW_FILE_STREAM, false),
            ("at", minimum, NEW_FILE_STREAM, true),
            ("above", minimum + block as usize, NEW_FILE_STREAM, true),
            ("compared", minimum, 1, false),
            ("cancel", minimum, NEW_FILE_STREAM, false),
            ("withdrawn", minimum, NEW_FILE_STREAM, false),
            ("complete", minimum, NEW_FILE_STREAM, true),
            ("ordinary", minimum, 1, false),
            ("corrupt", minimum, NEW_FILE_STREAM, false),
            ("early end", minimum, NEW_FILE_STREAM, false),
        ] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let scope = StageScope::new();
            let mut ops = receiver(directory);
            ops.set_stage_scope(scope.get());
            ops.hash_policy.transfer_integrity = true;
            let remaining = if matches!(case, "complete" | "ordinary") {
                0
            } else {
                block as usize
            };
            let data = vec![47; received + remaining];
            let mut patch = requested(patch_from(
                "file",
                &data,
                block,
                &ExistingHashes {
                    partials: false,
                    fingerprint: None,
                    hashes: Vec::new(),
                },
                ops.hash_policy.algorithm,
            ));
            patch.data.clear();
            assert!(
                matches!(
                    ops.handle(&Request::PatchBegin {
                        patch: Box::new(patch),
                        data_len: data.len() as u64,
                        compared_in: batch,
                    }),
                    Response::Ok
                ),
                "{case}"
            );
            let payload = ops.hash_policy.payload_algorithm();
            let prefix = &data[..received];
            assert!(
                matches!(
                    ops.handle(&Request::PatchData {
                        data: prefix.to_vec().into(),
                        hash: payload.hash(prefix),
                    }),
                    Response::Ok
                ),
                "{case}"
            );
            let paths = sidecars(directory);
            assert_eq!(paths.len(), 1);
            // The released protocol treats zero as a plain batch number.
            // That stage can be pre-sized, but never retained on disconnect.
            let resumable = batch == NEW_FILE_STREAM;
            let keep = keep && resumable;
            let stored = fs::read(&paths[0]).unwrap();
            assert!(stored.starts_with(prefix), "{case}");
            if resumable {
                assert_eq!(stored.len(), received, "{case}");
            }
            match case {
                "cancel" => ops.abandon_patch_stream(),
                "withdrawn" | "complete" | "ordinary" => assert!(matches!(
                    ops.handle(&Request::PatchEnd { commit: false }),
                    Response::PatchedBatch(outcome) if outcome[0].is_err()
                )),
                "corrupt" => assert!(matches!(ops.handle(&Request::PatchData {
                    data: data[received..].to_vec().into(),
                    hash: payload.hash(b"wrong"),
                }), Response::PatchedBatch(outcome) if outcome[0].is_err())),
                "early end" => assert!(matches!(ops.handle(&Request::PatchEnd { commit: true }),
                    Response::PatchedBatch(outcome) if outcome[0].is_err())),
                _ => {}
            }
            drop(ops);
            if case == "complete" {
                assert_eq!(stages::count(scope.get()), 0);
            }
            drop(scope);
            assert!(!directory.join("file").exists(), "{case}");
            assert_eq!(sidecars(directory).len(), usize::from(keep), "{case}");
            if keep {
                assert_eq!(fs::read(&paths[0]).unwrap(), prefix);
                assert_eq!(fs::metadata(&paths[0]).unwrap().mode() & 0o077, 0);
            }
        }
    }

    #[test]
    fn a_streamed_patch_that_fails_or_is_abandoned_leaves_nothing_behind() {
        let block = MIN_HASH_BLOCK_BYTES;
        let old: Vec<u8> = (0..32 * block).map(|i| (i % 241) as u8 | 1).collect();
        let mut new = old.clone();
        new[..4 * block as usize].fill(3);
        new[12 * block as usize..14 * block as usize].fill(4);
        let corrupt = |pieces: &mut Vec<Vec<u8>>| pieces[1][7] ^= 1;
        let truncated = |pieces: &mut Vec<Vec<u8>>| {
            pieces.pop();
        };
        let extended =
            |pieces: &mut Vec<Vec<u8>>| pieces.push(vec![1; MIN_HASH_BLOCK_BYTES as usize]);
        let split = |pieces: &mut Vec<Vec<u8>>| {
            let last = pieces.pop().unwrap();
            let (first, second) = last.split_at(100);
            pieces.extend([first.to_vec(), second.to_vec()]);
        };
        type Change = fn(&mut Vec<Vec<u8>>);
        let cases: [(&str, Option<Change>, bool, bool, bool); 9] = [
            // Name, how its pieces change, whether it commits, whether its
            // stage is seeded, and whether the file changes once begun.
            ("abandoned", None, false, true, false),
            ("corrupted", Some(corrupt), true, true, false),
            ("short", Some(truncated), true, true, false),
            ("long", Some(extended), true, true, false),
            ("split", Some(split), true, false, false),
            ("changed", None, true, false, true),
            ("dropped", None, true, true, false),
            ("given up", None, true, true, false),
            ("seeded-changed", None, true, true, true),
        ];
        for (name, change, commit, seeds, changes) in cases {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let mut ops = receiver(directory);
            ops.hash_policy.transfer_integrity = true;
            let algorithm = ops.hash_policy.algorithm;
            fs::write(directory.join("file"), &old).unwrap();
            let read = ExistingRead {
                path: b"file".to_vec(),
                len: new.len() as u64,
                condition: TargetCondition::Any,
            };
            let hashed = ops.hash_existing_batch(block, &[read], 0);
            let mut patch = patch_from("file", &new, block, hashed[0].as_ref().unwrap(), algorithm);
            if !seeds {
                // Without the old file's fingerprint the stage is not seeded.
                patch.basis = None;
            }
            let mut pieces = pieces(&patch, 2);
            if let Some(change) = change {
                change(&mut pieces);
            }
            let mut begin = requested(patch.clone());
            let data_len = std::mem::take(&mut begin.data).len() as u64;
            assert!(matches!(
                ops.handle(&Request::PatchBegin {
                    patch: Box::new(begin),
                    data_len,
                    compared_in: 0,
                }),
                Response::Ok
            ));
            assert_eq!(sidecars(directory).len(), 1, "{name}");
            if changes {
                // A block the stage reuses changes after it was compared.
                let mut changed = old.clone();
                changed[30 * block as usize] ^= 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
                fs::write(directory.join("file"), &changed).unwrap();
            }
            let payload = ops.hash_policy.payload_algorithm();
            let mut failed = false;
            for piece in &pieces {
                let reply = ops.handle(&Request::PatchData {
                    data: piece.clone().into(),
                    hash: payload.hash(if name == "corrupted" {
                        &pieces[0]
                    } else {
                        piece
                    }),
                });
                // A piece reports a failure at once, and the stage is gone.
                if !matches!(reply, Response::Ok) {
                    assert!(
                        matches!(&reply, Response::PatchedBatch(outcome) if outcome[0].is_err()),
                        "{name}: {reply:?}"
                    );
                    assert!(sidecars(directory).is_empty(), "{name}");
                    failed = true;
                }
            }
            let given_up = name == "given up";
            if name == "dropped" || given_up {
                // A connection that closes with the patch open drops it. Once
                // it was given up, a retry can have the stage's name already.
                if given_up {
                    ops.stop().set();
                }
                drop(ops);
                assert_eq!(sidecars(directory).is_empty(), !given_up, "{name}");
                assert_eq!(fs::read(directory.join("file")).unwrap(), old, "{name}");
                continue;
            }
            let reply = ops.handle(&Request::PatchEnd { commit });
            let Response::PatchedBatch(outcome) = reply else {
                panic!("{name}: unexpected end reply {reply:?}");
            };
            // A seeded stage keeps the blocks it copied, which matched when
            // copied; only an unseeded one reads the changed block.
            let succeeds = name == "seeded-changed";
            assert_eq!(outcome[0].is_ok(), succeeds, "{name}: {outcome:?}");
            assert!(failed || commit || !succeeds, "{name}");
            if let Err(error) = &outcome[0] {
                assert!(
                    !error.stale_condition && !error.matched,
                    "{name}: {error:?}"
                );
            }
            assert!(!ops.patch_stream_open(), "{name}");
            assert!(sidecars(directory).is_empty(), "{name}");
            let expected = if succeeds {
                new.clone()
            } else if changes {
                let mut changed = old.clone();
                changed[30 * block as usize] ^= 1;
                changed
            } else {
                old.clone()
            };
            assert_eq!(
                fs::read(directory.join("file")).unwrap(),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn a_batch_on_a_network_filesystem_tells_how_its_turns_went() {
        for assumed in [false, true] {
            let temporary = crate::test_support::tempdir().unwrap();
            fs::create_dir(temporary.path().join("directory")).unwrap();
            let mut ops = receiver(temporary.path());
            let root = ops.destination_root.as_ref().unwrap();
            if assumed {
                root.assume_network_file_system_for_test();
            }
            let network = root.on_network_file_system();
            let puts = (0..3).map(|n| put(&format!("logical/directory/{n}"), b"data"));
            let request = Request::PutSmallBatch(puts.collect());
            let started = Instant::now();
            let (results, turns) = match ops.handle(&request) {
                Response::AppliedInTurns(results, turns) => (results, Some(turns)),
                Response::Applied(results) => (results, None),
                other => panic!("unexpected {other:?}"),
            };
            let elapsed = started.elapsed();
            assert!(results.len() == 3 && results.iter().all(|result| result.is_ok()));
            assert_eq!(turns.is_some(), network);
            if let Some(turns) = turns {
                assert!(!turns.held.is_zero(), "{turns:?}");
                assert!(
                    turns.held + turns.waited <= elapsed,
                    "{turns:?} {elapsed:?}"
                );
            }
        }
    }

    #[test]
    fn a_connection_with_a_streamed_patch_open_carries_nothing_else() {
        let temporary = crate::test_support::tempdir().unwrap();
        let directory = temporary.path();
        let mut ops = receiver(directory);
        let block = MIN_HASH_BLOCK_BYTES;
        let new = vec![5; 2 * block as usize];
        let patch = SmallPatch {
            reuse: vec![None, None],
            data: Vec::new(),
            ..patch_from(
                "file",
                &new,
                block,
                &ExistingHashes {
                    fingerprint: None,
                    hashes: Vec::new(),
                    partials: false,
                },
                ops.hash_policy.algorithm,
            )
        };
        // Pieces and ends without a begin are refused.
        for request in [
            Request::PatchData {
                data: new.clone().into(),
                hash: [0; 32],
            },
            Request::PatchEnd { commit: true },
        ] {
            assert!(
                matches!(ops.handle(&request), Response::EndpointError(_)),
                "{request:?}"
            );
        }
        let begin = || Request::PatchBegin {
            patch: Box::new(requested(patch.clone())),
            data_len: new.len() as u64,
            compared_in: 0,
        };
        assert!(matches!(ops.handle(&begin()), Response::Ok));
        // Until it ends, the connection refuses everything else, a second
        // begin included, and the patch stays open.
        for request in [
            begin(),
            Request::HashExistingBatch {
                block,
                files: Vec::new(),
                batch: 0,
                check_only: false,
            },
            Request::PutSmallBatch(vec![put("other", b"data")]),
        ] {
            assert!(
                matches!(ops.handle(&request), Response::Err(error) if error == OPEN_PATCH_STREAM),
                "{request:?}"
            );
        }
        assert!(!directory.join("other").exists());
        let piece = ops.handle(&Request::PatchData {
            data: new.clone().into(),
            hash: ops.hash_policy.payload_algorithm().hash(&new),
        });
        assert!(matches!(piece, Response::Ok));
        assert!(matches!(
            ops.handle(&Request::PatchEnd { commit: true }),
            Response::PatchedBatch(outcome) if outcome == vec![Ok(SmallPatched {
                kept: None,
                identity: None, replaced: None
            })]
        ));
        assert_eq!(fs::read(directory.join("file")).unwrap(), new);
        // A begin that declares other data than its blocks hold fails its
        // patch, which still ends only when told.
        let mut wrong = begin();
        if let Request::PatchBegin { data_len, .. } = &mut wrong {
            *data_len += 1;
        }
        assert!(
            matches!(ops.handle(&wrong), Response::PatchedBatch(outcome) if outcome[0].is_err())
        );
        assert!(ops.patch_stream_open());
        assert!(matches!(
            ops.handle(&Request::PatchEnd { commit: true }),
            Response::PatchedBatch(outcome) if outcome[0].is_err()
        ));
        assert!(sidecars(directory).is_empty());
    }

    #[test]
    fn a_streamed_patch_whose_destination_went_stale_is_compared_again() {
        let block = MIN_HASH_BLOCK_BYTES;
        let old: Vec<u8> = (0..32 * block).map(|i| (i % 239) as u8 | 1).collect();
        let mut new = old.clone();
        new[..3 * block as usize].fill(8);
        // The condition fails when the patch begins, or only before it is
        // published.
        for at_begin in [true, false] {
            let temporary = crate::test_support::tempdir().unwrap();
            let directory = temporary.path();
            let mut ops = receiver(directory);
            let algorithm = ops.hash_policy.algorithm;
            fs::write(directory.join("file"), &old).unwrap();
            let metadata = fs::metadata(directory.join("file")).unwrap();
            let condition = TargetCondition::MatchesFingerprint {
                dev: metadata.dev(),
                ino: metadata.ino(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec() as u32,
            };
            let read = ExistingRead {
                path: b"file".to_vec(),
                len: new.len() as u64,
                condition,
            };
            let hashed = ops.hash_existing_batch(block, &[read], 0);
            let mut patch = patch_from("file", &new, block, hashed[0].as_ref().unwrap(), algorithm);
            patch.condition = condition;
            // A change of metadata alone, as keeping another name of the
            // file makes, leaves its blocks but not its change time.
            let touch = || {
                std::thread::sleep(std::time::Duration::from_millis(20));
                fs::set_permissions(directory.join("file"), fs::Permissions::from_mode(0o640))
                    .unwrap();
            };
            if at_begin {
                touch();
            }
            let pieces = pieces(&patch, 4);
            let (replies, outcome) = stream_patch(&mut ops, &patch, &pieces, true, |_| {
                if !at_begin {
                    touch();
                }
            });
            assert_eq!(
                matches!(replies[0], Response::Ok),
                !at_begin,
                "at_begin={at_begin}: {replies:?}"
            );
            assert!(
                matches!(
                    &outcome,
                    Err(SmallPatchError {
                        stale_condition: true,
                        matched: false,
                        ..
                    })
                ),
                "at_begin={at_begin}: {outcome:?}"
            );
            assert_eq!(fs::read(directory.join("file")).unwrap(), old);
            assert!(sidecars(directory).is_empty());
        }
    }
}
