//! Local filesystem operations. Used directly by the local endpoint and
//! by `syq --server` for remote endpoints, so both sides behave identically.

use crate::descriptor_broker::{
    acquire_descriptors, DescriptorSessionSlot, DescriptorTicket, RegisteredRootId,
    MAX_SOURCE_ROOTS,
};
use crate::proto::*;
use crate::rooted::{
    open_operator_directory_at, read_open_symlink, root_metadata_from_std, OperatorFinalComponent,
    OperatorResolver, PinnedPath, RelativePath, Root, RootIdentity, RootMetadata,
};
#[cfg(test)]
use crate::sys::COMMON_NAME_MAX;
use crate::sys::{
    absent_or_nondirectory, MODE_BLOCK, MODE_CHAR, MODE_DIRECTORY, MODE_FIFO, MODE_REGULAR,
    MODE_SOCKET, MODE_SYMLINK,
};
use crate::write_gate::CachedFile;
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub(crate) mod ahead;
mod apply;
mod basis_copy;
mod partial_index;
pub(crate) use partial_index::PartialDirectories;
pub(crate) mod snapshots;
#[cfg(test)]
pub(crate) use fs_caps::distrust_owners_for_test;
pub(crate) use fs_caps::file_system_of;
pub(crate) use fs_caps::fixed_owners_and_modes;
pub(crate) use fs_caps::reports_owners_for_set_id;
#[cfg(target_os = "linux")]
pub(crate) use fs_caps::{is_ntfs, FUSE_SUPER_MAGIC};
pub(crate) use partial::SeedAccess;

/// Copy the first `len` bytes of `input` into `output`, which this receiver
/// created: by cloning where the filesystem can, or else by copying `input`'s
/// data in the kernel or through a bounded buffer, keeping its holes.
/// Establish the requested length even when the donor ends in a hole.
pub(crate) fn copy_from_donor(input: &File, output: &File, len: u64) -> Result<()> {
    basis_copy::seed(input, output, len, || Ok(()))?;
    ensure_copy_length(output, len)?;
    Ok(())
}

/// On XFS even a same-size truncate can wait for buffered writes.
fn ensure_copy_length(file: &File, size: u64) -> io::Result<()> {
    if file.metadata()?.len() != size {
        file.set_len(size)?;
    }
    Ok(())
}

/// How much of a file of `old_len` bytes a new one of `len` may take over: of a
/// longer one, whole units (`proto::MIN_HASH_BLOCK_BYTES`), so that nobody gets
/// a hash of less of it. With `whole_units`, as for a restricted receiver, that
/// goes for a shorter one too. The source sends what follows.
fn reusable_len(old_len: u64, len: u64, whole_units: bool) -> u64 {
    let common = old_len.min(len);
    if old_len > len || (whole_units && old_len < len) {
        unit_start(common)
    } else {
        common
    }
}

/// Leave of a file with older contents only what one of `len` bytes may take
/// over. Whoever cuts it gives it its new length afterwards.
fn keep_reusable(file: &File, len: u64, whole_units: bool) -> io::Result<()> {
    let old_len = file.metadata()?.len();
    let reusable = reusable_len(old_len, len, whole_units);
    if reusable < old_len {
        file.set_len(reusable)?;
    }
    Ok(())
}

/// How many bytes the existing file at `target`, which is updated in place, holds
/// after `len` in the unit that the new one ends in. Zeros replace them together
/// with that unit's new bytes (`write_padded`). A file that has another name, or
/// that its own no longer leads to, is not the copy's to clear.
fn end_padding(target: &RootedTarget, file: &File, len: u64) -> Result<usize> {
    let start = unit_start(len);
    let current = file.metadata()?;
    if start == len || current.len() <= len {
        return Ok(0);
    }
    require_only_name(target, &current)?;
    Ok((current.len().min(start + MIN_HASH_BLOCK_BYTES) - len) as usize)
}

/// `write` the bytes `data` at `off`, where a unit starts, and `padding` zeros
/// after them, in one request with what the last unit has of `data`.
fn write_padded(
    data: &[u8],
    off: u64,
    padding: usize,
    write: impl Fn(&[u8], u64) -> io::Result<()>,
) -> io::Result<()> {
    if padding == 0 {
        return write(data, off);
    }
    let (whole, end) = data.split_at(unit_start(data.len() as u64) as usize);
    if !whole.is_empty() {
        write(whole, off)?;
    }
    let mut end = end.to_vec();
    end.resize(end.len() + padding, 0);
    write(&end, off + whole.len() as u64)
}

/// Fail unless `target` names the file updated in place that has the metadata
/// `current`, which has no other name.
fn require_only_name(target: &RootedTarget, current: &fs::Metadata) -> Result<()> {
    let named = target.root.metadata(&target.relative)?;
    anyhow::ensure!(
        (named.dev, named.ino) == (current.dev(), current.ino())
            && named.nlink == 1
            && named.len == current.len(),
        "destination {} changed during update",
        target.label.display()
    );
    Ok(())
}

/// Whether the kernel can share or copy blocks between files where `file` is, and
/// several threads can write into the result at once. On ZFS they cannot, see
/// `s3::seed_download_parts`. An overlay, FUSE or the server of a network
/// filesystem can pass a clone on to ZFS, so only these count.
pub(crate) fn shares_blocks_safely(file: &File) -> bool {
    #[cfg(target_os = "linux")]
    {
        const SAFE: [u32; 4] = [
            fs_caps::BTRFS_SUPER_MAGIC,
            fs_caps::XFS_SUPER_MAGIC,
            libc::EXT4_SUPER_MAGIC as u32,
            libc::TMPFS_MAGIC as u32,
        ];
        !is_zfs(file)
            && opened_file_system(file)
                .is_ok_and(|(_, traits)| SAFE.contains(&traits.file_system_type))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        true
    }
}

#[cfg(target_os = "linux")]
fn is_zfs(file: &File) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_DESTINATION_ZFS").is_some() {
        return true;
    }
    opened_file_system(file)
        .is_ok_and(|(_, traits)| traits.file_system_type == fs_caps::ZFS_SUPER_MAGIC)
}

/// Whether `preallocate_download` can have reserved room for `file`.
pub(crate) fn reserves_room(file: &File) -> bool {
    #[cfg(target_os = "linux")]
    {
        !is_zfs(file) && !opened_file_system(file).is_ok_and(|(_, traits)| traits.is_nfs)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = file;
        true
    }
}

/// Clone all of `input` into `output`, if the filesystem can.
pub(crate) fn clone_donor(input: &File, output: &File, len: u64) -> bool {
    #[cfg(target_os = "linux")]
    {
        basis_copy::try_clone(input, output, len)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (input, output, len);
        false
    }
}

/// Copy the bytes of `input` from `start` to `end` to the same offsets of
/// `output`, in the kernel where it can and with `in_kernel`, else through a
/// bounded buffer. A shorter `input` leaves the rest as it was.
pub(crate) fn copy_donor_range(
    input: &File,
    output: &File,
    (start, end): (u64, u64),
    in_kernel: bool,
) -> io::Result<()> {
    if in_kernel {
        basis_copy::copy_extent(input, output, start, end)
    } else {
        basis_copy::buffered(input, output, start, end)
    }
}
#[cfg(all(target_os = "linux", test))]
use syq_rooted::btrfs;
mod entry;
use syq_rooted::fs_caps;
#[allow(unused_imports)]
pub(crate) use syq_rooted::fs_traits::*;
pub(crate) mod keep;
mod leases;
use syq_rooted::limits;
pub(crate) mod lookups;
pub(crate) mod names;
mod operator;
pub(crate) mod owned;
mod partial;
mod paths;
mod receiver_mode;
mod sidecars;
mod small_batch;
pub(crate) use small_batch::{reproduces_basis, PARALLEL_WRITES};
mod source_selection;
mod stages;
mod stop;
pub(crate) use stop::Stop;
pub(crate) mod vouch;
#[cfg(target_os = "linux")]
mod writeback;
#[cfg(target_os = "linux")]
pub(crate) use writeback::{check_written, on_local_disk, page_size, write_out};

pub(crate) use apply::*;
pub(crate) use entry::*;
#[cfg(test)]
pub(crate) use fs_caps::override_profiles_for_test;
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) use fs_caps::profile;
pub(crate) use fs_caps::{
    kind_has_two_second_mtimes, kind_numbers_files, kind_sets_symlink_times, Profile,
};
pub(crate) use limits::*;
pub(crate) use operator::*;
pub(crate) use partial::*;
pub(crate) use paths::*;
#[cfg(target_os = "linux")]
pub(crate) use receiver_mode::warm_unmapped_ids;
pub(crate) use receiver_mode::{with_kept_set_id, Replaced};
use sidecars::Sidecar;
pub(crate) use sidecars::{
    forget as forget_sidecar, sweep as sweep_sidecars, track as track_sidecars, Swept,
    RESUMABLE_PARTIAL_MIN,
};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use small_batch::with_coarse_change_times;
#[cfg(target_os = "linux")]
pub(crate) use source_selection::resolve_source_selections;
pub(crate) use source_selection::{PinnedSource, SourceSelections, SourceSelector};

pub(crate) use leases::changes_will_show;

/// Whether this receiver trusts read leases on the filesystem of `file`
/// (`leases`), for tests outside these modules.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn leases_trusted_on(file: &File) -> bool {
    fs_caps::leases_show_writers(file)
}
#[cfg(all(test, target_os = "linux"))]
pub(crate) use stages::new_scope as new_stage_scope;

/// Let go of what the copy `scope` holds in this process when its control
/// ends: the files it is writing, and the files it created that hard links
/// may name.
pub(crate) fn release_stages(scope: u64) {
    stages::release(scope);
    owned::release(scope);
}

/// A copy's scope (`new_stage_scope`), owned by what serves the copy, and
/// let go when that is dropped, whether or not the copy's control
/// connection ever started.
#[derive(Debug)]
pub(crate) struct StageScope(u64);

impl StageScope {
    pub(crate) fn new() -> Self {
        Self(stages::new_scope())
    }

    pub(crate) fn get(&self) -> u64 {
        self.0
    }
}

impl Drop for StageScope {
    fn drop(&mut self) {
        release_stages(self.0);
        crate::server::forget_connections(self.0);
    }
}

/// The most files, and bytes of their sources, that are hashed before the
/// sender asks for it (`FsOps::hash_differing`). With more, the workers would
/// still have to wait for the others.
const HASHED_AHEAD_FILES: usize = 64;
const HASHED_AHEAD_BYTES: u64 = 4 << 20;

/// More files than that are hashed if the reply is about this small nevertheless,
/// at so many bytes for each of them and its blocks, and for each that was looked up.
/// TCP sends that much at first, and the rest a round trip later.
const HASHED_AHEAD_REPLY: usize = 12 << 10;
const HASHED_BYTES: usize = 32;
const HASH_BYTES: usize = 16;
const FOUND_BYTES: usize = 12;

/// What `FsOps::look_in_operator_directory` finds.
pub(crate) enum FoundThere {
    NoDirectory,
    Nothing,
    Something,
}

/// Compare at the decimal precision suggested by the destination timestamp.
/// Trailing zeros may reflect either filesystem truncation or a round timestamp;
/// this is the size/mtime shortcut, not a content verification.
pub(crate) fn destination_fraction_matches(source: u32, destination: u32) -> bool {
    if destination == 0 {
        return true;
    }
    let mut precision = 1;
    let mut fraction = destination;
    while fraction.is_multiple_of(10) {
        precision *= 10;
        fraction /= 10;
    }
    source / precision == destination / precision
}

/// What to do instead of naming too many sources in one copy.
pub(crate) const FEWER_SOURCES: &str = "select their parent directory with --srcs-in and narrow it with --ignore or --where, or split the copy";

/// Why a copy naming more sources than one endpoint session accepts fails.
fn too_many_sources(count: usize) -> String {
    format!(
        "this copy names {count} sources, more than the {MAX_SOURCE_ROOTS} one copy accepts; {FEWER_SOURCES}"
    )
}

/// Refuse a copy of `count` named sources that no endpoint session would
/// accept, before it sets anything up, as a local copy refuses it.
pub(crate) fn ensure_source_count(count: usize) -> Result<()> {
    if count > MAX_SOURCE_ROOTS {
        bail!(too_many_sources(count));
    }
    Ok(())
}

pub const PARTIAL_MARKER: &str = ".syq-tmp.";
const PARTIAL_DIRECTORY_CACHE_MAX: usize = 64;
/// Above this aggregate size, discard inactive directories. Active
/// listings stay complete, including over the threshold.
const PARTIAL_CACHE_NAMES: usize = 256 * PARTIAL_DIRECTORY_CACHE_MAX;
/// A destination mutation names a path only relative to an authority: a
/// registered or installed destination root.
const UNROOTED_MUTATION: &str = "destination mutation before a destination root was registered";
/// The refusal of any request but the open streamed patch's data and end.
pub(crate) const OPEN_PATCH_STREAM: &str =
    "only the open streamed patch's data and end are valid until it ends";

#[cfg(debug_assertions)]
pub(crate) use syq_rooted::record_test_event;

/// Data the receiver was sent failed its integrity check: it changed on the
/// way. Copying it again may succeed, so a file that fails with it is
/// reported retryable (`WireIoKind::CorruptedInTransit` across the wire).
#[derive(Debug)]
pub(crate) struct CorruptedInTransit;

impl std::fmt::Display for CorruptedInTransit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("data corrupted in transit; rerun the command to retry")
    }
}

impl std::error::Error for CorruptedInTransit {}

impl std::fmt::Display for NotCloned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ThisFile => "the source could not be cloned",
            Self::ItsDevice => "nothing on the source's device can be cloned to this filesystem",
        })
    }
}

impl std::error::Error for NotCloned {}

/// Whether the receiver reported `NotCloned`.
pub(crate) fn not_cloned(error: &anyhow::Error) -> Option<NotCloned> {
    match crate::conn::wire_error_of(error)?.io_kind {
        Some(WireIoKind::NotCloned(refusal)) => Some(refusal),
        _ => None,
    }
}

/// The devices of sources that an earlier file showed to be on another
/// filesystem than the destination, as with two btrfs filesystems.
fn unclonable_devices() -> &'static Mutex<HashSet<u64>> {
    static DEVICES: OnceLock<Mutex<HashSet<u64>>> = OnceLock::new();
    DEVICES.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Whether `error` is, or came from, data corrupted in transit, here or as
/// the receiver reported it.
pub(crate) fn corrupted_in_transit(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<CorruptedInTransit>())
        || crate::conn::wire_error_of(error)
            .is_some_and(|error| error.io_kind == Some(WireIoKind::CorruptedInTransit))
}

/// The `--results` error class of a failure the receiver reported: data
/// corrupted in transit is an integrity failure, anything else an I/O one.
pub(crate) fn failure_class(error: &WireError) -> &'static str {
    if error.io_kind == Some(WireIoKind::CorruptedInTransit) {
        "integrity"
    } else {
        "io"
    }
}

/// Tests simulate data corrupted in transit: the first received payload whose
/// check runs after `SYQ_TEST_CORRUPT_PAYLOAD_ONCE` names a missing file fails
/// its check, and that file is created so later payloads pass.
#[cfg(debug_assertions)]
pub(crate) fn test_corrupt_payload_once() -> bool {
    std::env::var_os("SYQ_TEST_CORRUPT_PAYLOAD_ONCE").is_some_and(|marker| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(marker)
            .is_ok()
    })
}

#[cfg(any(test, debug_assertions))]
pub(crate) fn test_race_barrier(ready_env: &str, continue_env: &str, label: &str) -> Result<()> {
    let ready = std::env::var_os(ready_env);
    let continuation = std::env::var_os(continue_env);
    if continuation.is_some() && ready.is_none() {
        bail!("{continue_env} requires {ready_env}");
    }
    if let Some(ready) = ready {
        fs::write(&ready, b"ready")
            .with_context(|| format!("write {label} signal {}", Path::new(&ready).display()))?;
    }
    if let Some(continuation) = continuation {
        // Some race tests finish a competing copy before releasing this worker.
        // Leave room for that work under suite load, especially on macOS. This
        // is a deadlock safety bound, not an assertion about transfer speed.
        let started = std::time::Instant::now();
        let deadline = started + std::time::Duration::from_secs(60);
        let mut next_progress = started + std::time::Duration::from_secs(5);
        loop {
            match File::open(&continuation) {
                Ok(_) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "open {label} continuation {}",
                            Path::new(&continuation).display()
                        )
                    })
                }
            }
            if std::time::Instant::now() >= deadline {
                bail!(
                    "timed out waiting for {label} continuation {}",
                    Path::new(&continuation).display()
                );
            }
            if std::time::Instant::now() >= next_progress {
                crate::output::diagnostic!(
                    "syq: waiting for {label} continuation {}",
                    Path::new(&continuation).display()
                );
                next_progress += std::time::Duration::from_secs(5);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    Ok(())
}

pub(crate) use syq_rooted::access_changed;
#[cfg(test)]
pub(crate) use syq_rooted::ACCESS_CHANGED;

#[cfg(test)]
pub(crate) fn content_digest(data: &[u8]) -> ContentDigest {
    *blake3::hash(data).as_bytes()
}

// Whole-file copying uses Linux offload or macOS cloning.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct CopyLocalPolicy<'a> {
    inplace: bool,
    /// The group publication gives an in-place file, when it sets one.
    group: Option<u32>,
    /// `--in-place=update` (`Request::Prepare`).
    update: Option<&'a InPlaceUpdate>,
    replace_partial: bool,
    allow_sequential_nfs_fallback: bool,
    allow_sequential_local_fallback: bool,
    progress: &'a mut dyn FnMut(u64) -> Result<()>,
}

pub(crate) use syq_rooted::CopyLocalOutcome;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn discard_rooted_copy_partial(
    root: &Root,
    relative: &RelativePath,
    label: &Path,
    expected_dev: u64,
    expected_ino: u64,
) -> Result<()> {
    #[cfg(debug_assertions)]
    record_test_event("SYQ_TEST_COPY_LOCAL_DISCARDS", format_args!("discard"))?;
    match root.metadata_optional(relative)? {
        Some(current)
            if is_safe_rooted_partial(current)
                && current.dev == expected_dev
                && current.ino == expected_ino =>
        {
            root.unlink(relative)
                .with_context(|| format!("remove {}", label.display()))?;
            sidecars::forget((expected_dev, expected_ino));
        }
        Some(_) | None => {}
    }
    Ok(())
}

#[cfg(all(debug_assertions, any(target_os = "linux", target_os = "macos")))]
fn hold_copy_local_before_destination_open_for_test() -> Result<()> {
    test_race_barrier(
        "SYQ_TEST_COPY_LOCAL_READY_FILE",
        "SYQ_TEST_COPY_LOCAL_OPEN_CONTINUE_FILE",
        "local-copy destination open",
    )
}

#[cfg(all(debug_assertions, any(target_os = "linux", target_os = "macos")))]
fn reject_copy_source_claim_for_test() -> Result<()> {
    if std::env::var_os("SYQ_TEST_REJECT_COPY_SOURCES").is_some() {
        bail!("test rejected unnecessary copy-source capabilities");
    }
    Ok(())
}

/// No pathname re-resolution, subprocess or additional remote round trip.
/// f_fsid is an OS/filesystem hint, not a globally unique storage identifier.
fn filesystem_hint(file: &File) -> Option<FilesystemHint> {
    let file_system = file_system_of(file).ok()?;
    let fsid = file_system.fsid();
    if fsid.iter().all(|b| *b == 0) {
        return None;
    }
    #[cfg(target_os = "linux")]
    let (kind, network) = {
        let facts = file_system.facts();
        (facts.kind.to_string(), facts.network)
    };
    #[cfg(target_os = "macos")]
    let (kind, network) = (
        String::from_utf8_lossy(file_system.kind()).into_owned(),
        file_system.is_network(),
    );
    let mut hasher = blake3::Hasher::new();
    hasher.update(kind.as_bytes());
    hasher.update(fsid);
    Some(FilesystemHint {
        identity: hasher.finalize().to_hex().to_string(),
        kind,
        device: file.metadata().ok()?.dev(),
        network,
    })
}

#[cfg(target_os = "linux")]
fn unsupported_copy_pairs() -> &'static Mutex<HashSet<(FileSystemKey, FileSystemKey)>> {
    static PAIRS: OnceLock<Mutex<HashSet<(FileSystemKey, FileSystemKey)>>> = OnceLock::new();
    PAIRS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// The single directory entry a small-copy file names beneath the request
/// prefix. Nested paths are the ordinary engine's business.
fn small_copy_leaf<'a>(request_prefix: &[u8], path: &'a [u8]) -> Result<&'a [u8]> {
    let mut prefix_len = request_prefix.len();
    while prefix_len > 1 && request_prefix[prefix_len - 1] == b'/' {
        prefix_len -= 1;
    }
    let leaf = match path.strip_prefix(&request_prefix[..prefix_len]) {
        Some(rest) if prefix_len == 0 || &request_prefix[..prefix_len] == b"/" => rest,
        Some(rest) if rest.first() == Some(&b'/') => &rest[1..],
        _ => bail!("small copy path is not beneath the request prefix"),
    };
    if leaf.is_empty() || leaf == b"." || leaf == b".." || leaf.contains(&b'/') || leaf.contains(&0)
    {
        bail!("small copy path must name one entry beneath the destination directory");
    }
    Ok(leaf)
}

fn errstr(e: &anyhow::Error) -> String {
    format!("{e:#}")
}

pub(crate) fn wire_error(error: &anyhow::Error) -> WireError {
    let condition_not_met = is_condition_not_met(error);
    let marked = if error.chain().any(|cause| cause.is::<CorruptedInTransit>()) {
        Some(WireIoKind::CorruptedInTransit)
    } else {
        (error.downcast_ref::<NotCloned>()).map(|refusal| WireIoKind::NotCloned(*refusal))
    };
    if marked.is_some() {
        return WireError {
            message: errstr(error),
            io_kind: marked,
            raw_os_error: None,
            condition_not_met,
        };
    }
    if let Some(wire) = crate::conn::wire_error_of(error) {
        return WireError {
            message: errstr(error),
            io_kind: wire.io_kind,
            raw_os_error: wire.raw_os_error,
            condition_not_met,
        };
    }
    let io_error = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>());
    WireError {
        message: errstr(error),
        io_kind: io_error.map(wire_io_kind),
        raw_os_error: io_error.and_then(io::Error::raw_os_error),
        condition_not_met,
    }
}

fn wire_io_kind(error: &io::Error) -> WireIoKind {
    match error.raw_os_error() {
        Some(libc::ENOSPC) => WireIoKind::NoSpace,
        Some(libc::EDQUOT) => WireIoKind::QuotaExceeded,
        Some(libc::EROFS) => WireIoKind::ReadOnly,
        _ => match error.kind() {
            io::ErrorKind::NotFound => WireIoKind::NotFound,
            io::ErrorKind::PermissionDenied => WireIoKind::PermissionDenied,
            io::ErrorKind::AlreadyExists => WireIoKind::AlreadyExists,
            io::ErrorKind::InvalidInput => WireIoKind::InvalidInput,
            _ => WireIoKind::Other,
        },
    }
}

fn statvfs_counter<T: Into<u64>>(value: T) -> u64 {
    value.into()
}

/// Add to an owned existing directory the owner permission bits `access`
/// it lacks, and report an actual change. The opened metadata handle pins
/// the inode; a supplied identity prevents a stale plan from chmodding a
/// replacement. No group/other bits are added.
pub(crate) fn widen_directory(
    root: &Root,
    path: &RelativePath,
    condition: TargetCondition,
    access: u32,
    label: &Path,
) -> Result<Option<crate::proto::DirectoryMode>> {
    anyhow::ensure!(
        access != 0 && access & !0o700 == 0,
        "directory access {access:o} is not owner permission"
    );
    let metadata = root.metadata(path)?;
    apply::require_rooted_condition(metadata, condition, label)?;
    anyhow::ensure!(metadata.is_dir(), "{} is not a directory", label.display());
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || uid != metadata.uid || metadata.mode & access == access {
        return Ok(None);
    }
    let directory = root.open_metadata(path)?;
    apply::require_rooted_metadata(&directory, metadata, label)?;
    set_mode_handle(&directory, metadata.mode | access)?;
    Ok(Some(crate::proto::DirectoryMode {
        mode: metadata.mode & 0o7777,
        dev: metadata.dev,
        ino: metadata.ino,
    }))
}

pub(crate) fn restore_directory_mode(
    root: &Root,
    path: &RelativePath,
    saved: crate::proto::DirectoryMode,
    label: &Path,
) -> Result<()> {
    let directory = root.open_metadata(path)?;
    let metadata = directory.metadata()?;
    anyhow::ensure!(
        metadata.is_dir() && (metadata.dev(), metadata.ino()) == (saved.dev, saved.ino),
        "directory {} changed before restoring permissions",
        label.display()
    );
    set_mode_handle(&directory, saved.mode)
}

/// For an operator-supplied destination path whose lookup was denied: whether
/// a directory on the way to it, or the path itself, is one the receiving
/// user owns but lacks owner search permission on. Only a failure pays for
/// these stats.
pub(crate) fn operator_path_permission_hint(path: &[u8]) -> Option<String> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return None;
    }
    let path = resolve(path);
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut ancestors: Vec<&Path> = path.ancestors().collect();
    ancestors.reverse();
    for directory in ancestors {
        let metadata = fs::metadata(directory).ok()?;
        if metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o100 == 0 {
            return Some(OWNED_DIRECTORY_PERMISSION_HINT.into());
        }
    }
    None
}

const OWNED_DIRECTORY_PERMISSION_HINT: &str =
    "an owned destination directory lacks the required owner permissions";

fn mark_owned_directory_permissions(error: &mut WireError, hint: &str) {
    error.io_kind = Some(WireIoKind::OwnedDirectoryPermissions);
    error.message.push_str("; ");
    error.message.push_str(hint);
}

/// Diagnose only a failed operation; the successful path does no extra stats.
/// Search is needed on ancestors, and `parent_access` on the containing directory.
pub(crate) fn directory_permission_hint(
    root: &Root,
    path: &RelativePath,
    parent_access: u32,
) -> Option<String> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return None;
    }
    let bytes = path.to_path_buf().into_os_string().into_vec();
    let parent_end = bytes.iter().rposition(|&c| c == b'/').unwrap_or(0);
    let mut prefixes = vec![0];
    prefixes.extend(
        bytes[..parent_end]
            .iter()
            .enumerate()
            .filter_map(|(i, &c)| (c == b'/').then_some(i)),
    );
    if parent_end != 0 {
        prefixes.push(parent_end);
    }
    for end in prefixes {
        let relative = RelativePath::new(&bytes[..end]).ok()?;
        let metadata = root.metadata(&relative).ok()?;
        let required = if end == parent_end {
            parent_access
        } else {
            0o100
        };
        if metadata.is_dir() && metadata.uid == uid && metadata.mode & required != required {
            return Some(OWNED_DIRECTORY_PERMISSION_HINT.into());
        }
    }
    None
}

pub(crate) fn is_superuser() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// The mode, owner and group a small copy would change on the existing file
/// `stat` describes to give it `meta`, among those `flags` selects.
fn small_copy_repair(flags: u8, stat: &RootMetadata, meta: &Meta) -> u8 {
    let mut repair = 0;
    if flags & flags::MODE != 0 && stat.mode & 0o7777 != meta.mode & 0o7777 {
        repair |= flags::MODE;
    }
    if flags & flags::OWNER != 0 && stat.uid != meta.uid {
        repair |= flags::OWNER;
    }
    if flags & flags::GROUP != 0 && stat.gid != meta.gid {
        repair |= flags::GROUP;
    }
    repair
}

struct PreparedSmallCopy {
    request: SmallCopyRequest,
    anchor: DirectoryAnchor,
    /// Whether the offer created the directory.
    created: bool,
    root: Arc<Root>,
    destinations: Vec<Option<RootMetadata>>,
    permitted: Vec<bool>,
    unchanged: Vec<bool>,
    /// Unchanged files the receiver replaces from their payloads, since it
    /// cannot change their metadata in place (`fsops::vouch`).
    replace: Vec<bool>,
}

pub struct FsOps {
    deletions: Option<crate::deletion::Batch>,
    prepared_small_copy: Option<PreparedSmallCopy>,
    small_writers: OnceLock<Option<rayon::ThreadPool>>,
    /// How the current batch's turns in directories went, if they are on a
    /// network filesystem.
    directory_turns: Option<crate::proto::DirectoryTurns>,
    /// The patch whose new data is arriving in pieces, between `PatchBegin`
    /// and `PatchEnd`.
    patch_stream: Option<Box<small_batch::PatchStream>>,
    /// What vouches for the files the current batch of groups compared on
    /// this connection, until their patches come (`small_batch::Guard`).
    compared_files: small_batch::ComparedFiles,
    inode_preservation: crate::inode_metadata::Selection,
    sparse: bool,
    descriptor_copy: crate::descriptor_copy::Session,
    stream_worker: Option<crate::descriptor_copy::FileWorker>,
    stream_ticket: Option<crate::descriptor_broker::DescriptorTicket>,
    hash_policy: crate::hashing::HashPolicy,
    /// A directory the source base must be resolved beneath, when a
    /// receiving machine's root encloses the copy's own `--root`
    /// (`set_source_outer_root`).
    source_outer_root: Option<PathBytes>,
    /// Selections the next source registration uses as resolved
    /// (`use_pinned_sources`).
    pinned_sources: Option<Vec<Result<crate::rooted::PinnedPath>>>,
    /// Files this receiver created for a grant that keeps existing objects,
    /// the only files it then gives new names by hard link.
    owned: Option<Arc<owned::OwnedObjects>>,
    pub(crate) observations: Arc<crate::transfer_observations::Registry>,
    operation: Arc<crate::transfer_observations::Actor>,
    #[cfg(target_os = "linux")]
    read_ahead: crate::read_ahead::ReadAhead,
    fds: HashMap<FdKey, CachedFile>,
    fd_order: Vec<FdKey>,
    /// One final-file descriptor retained between the hash response and the
    /// controller's decision to repair or accept that exact inode.
    held_basis: Option<HeldBasis>,
    snapshot_links: std::collections::VecDeque<snapshots::PendingLink>,
    /// The copy whose stages and in-place files this connection's requests
    /// write (`stages`): its own in a process that serves several copies.
    stage_scope: u64,
    /// `require_whole_unit_writes`.
    whole_unit_writes: bool,
    /// This connection's number, which the files it publishes are
    /// remembered by (`stages`).
    stage_connection: u64,
    stop: Stop,
    /// The files of a request, by their places in it, that were answered as ones
    /// which an earlier request already published.
    repeated: Vec<usize>,
    /// The grant that this receiver serves keeps existing files.
    pub(crate) grant_keeps_files: bool,
    comparison_window: Option<ComparisonWindow>,
    /// How long the next small-file read may take (`Conn::limit_small_read`).
    pub(crate) small_read_limit: Option<std::time::Duration>,
    /// Scratch space for range reads and block comparisons on this connection.
    /// A served range can give its allocation back once sent (`reuse_read_buffer`).
    read_buffer: Option<Vec<u8>>,
    /// A local source can lend its range buffer to the outgoing compressor.
    pub(crate) compress_ranges: bool,
    /// Devices this connection has probed for whether a new file can be
    /// narrowed below the mode it came out with (`note_created_mode`).
    fixed_wide_mode_devices: HashMap<u64, bool>,
    /// Directories this connection created private or widened, for the
    /// modes it chooses for them later.
    receiver_directories: receiver_mode::ReceiverDirectories,
    /// The parents of the in-place files the current small-file batch
    /// creates, looked up once per directory.
    inplace_parents: Mutex<apply::InplaceParents>,
    /// A new directory whose mode lacks owner access, as `syq rsync` creates
    /// one, gets that mode only after its contents.
    narrow_new_directories: bool,
    /// The holes of a source are filled, as `syq rsync` does it without `-S`.
    fills_holes: bool,
    /// What this receiver's lookups for the planner find, kept for a
    /// restricted receiver's authority (`lookups::PlanningLookups`).
    planning_lookups: Option<Arc<lookups::PlanningLookups>>,
    /// This copy skips files whose conditions are unmet, so their partials
    /// go (`Request::ConfigurePreservation::skips_unmet_conditions`).
    skips_unmet_conditions: bool,
    /// This copy's no-replace conditions on files keep existing files, and
    /// where no-replace takes more than a rename, files are renamed into
    /// place unchecked (`Request::ConfigurePreservation::unchecked_keep`).
    unchecked_keep: bool,
    /// The permission bits each directory's default ACL lets new files
    /// have, by root and directory, read once per connection.
    creation_permissions: Mutex<receiver_mode::CreationPermissions>,
    /// The ACL each directory gives new files, read once per connection
    /// (`inherited_acl`).
    inherited_acls: Mutex<InheritedAcls>,
    operator_selection: Option<OperatorDirectorySelection>,
    /// Destination ancestors `--widen-dirs=all` widened, restored when the
    /// copy asks or this connection ends.
    destination_path_access: TemporaryDirectorySearchAccess,
    descriptor_session: DescriptorSessionSlot,
    source_roots: SourceRoots,
    /// Even a few sources may be looked up on the metadata pool, and opened
    /// there. A helper leaves its threads to transfer workers, each of which
    /// can be a process of its own.
    pub(crate) shares_lookups: bool,
    /// This serves one of the workers that read the sources, which all look
    /// some up at once.
    one_of_readers: bool,
    destination_root: Option<Arc<Root>>,
    destination_prefix: Option<PathBytes>,
    /// The output may use the same memory that would start the metadata pool.
    tight_tmpfs_destination: bool,
    /// Whether an Apply operation creates the missing directories on its
    /// way. A restricted receiver's session never does: each directory it
    /// creates passes its authority.
    create_missing_parents: bool,
    /// Whether each destination root, and each directory directly beneath
    /// one, lies on a network filesystem; the root itself has an empty name.
    network_entries: HashMap<(RootIdentity, Vec<u8>), bool>,
    /// Names asked about so far in each directory of the destination, to
    /// decide when one is worth listing before its stats; `None` once it has
    /// been listed or turned out not to be on NFS.
    #[cfg(target_os = "linux")]
    listing_requests: HashMap<PathBytes, Option<usize>>,
    /// One reusable private `0700` APFS clone staging directory for this
    /// connection, flushed explicitly on `Apply` / end-of-worker and on drop.
    #[cfg(target_os = "macos")]
    clone_staging: crate::rooted::CloneStagingHandle,
}

struct ComparisonWindow {
    location: FileLocation,
    copy_id: CopyId,
    attempt: u32,
    blocks: Vec<(u64, Vec<u8>)>,
    sparse: bool,
}

/// What each directory gives new files of its ACL, by root identity and
/// directory, as `receiver_mode::CreationPermissions` keys them.
type InheritedAcls = HashMap<(u64, u64, Vec<u8>), crate::inode_metadata::Inherited>;

struct HeldBasis {
    location: FileLocation,
    label: PathBuf,
    copy_id: CopyId,
    file: File,
    /// `--in-place=update`'s answer for this file, when the sender asked
    /// with the comparison: why the receiver will not update it in place,
    /// if it will not (`vouch::update_refusal`), and the file as it was
    /// then.
    update_check: Option<UpdateCheck>,
}

/// An answer of `vouch::update_refusal`, with what it was judged from: a
/// later answer may reuse it only while all of this is unchanged. Adding a
/// name, a chmod, a chown, or a change to an ACL or extended attribute
/// changes the ctime; the link count, owner, group and mode are compared as
/// well, for filesystems whose ctime is coarse. The source can have changed
/// as well, and then so has what the file is to get.
struct UpdateCheck {
    refused: Option<vouch::Refusal>,
    judged: (i64, i64, u64, u32, u32, u32),
    wanted: (Meta, u8),
}

impl UpdateCheck {
    fn judged(metadata: &fs::Metadata) -> (i64, i64, u64, u32, u32, u32) {
        (
            metadata.ctime(),
            metadata.ctime_nsec(),
            metadata.nlink(),
            metadata.uid(),
            metadata.gid(),
            metadata.mode(),
        )
    }

    fn new(
        refused: Option<vouch::Refusal>,
        metadata: &fs::Metadata,
        update: &InPlaceUpdate,
    ) -> Self {
        Self {
            refused,
            judged: Self::judged(metadata),
            wanted: (update.meta.clone(), update.flags),
        }
    }

    /// The answer, if `metadata`, read since, shows the file as it was
    /// judged, for the same `update`.
    fn still(
        &self,
        metadata: &fs::Metadata,
        update: &InPlaceUpdate,
    ) -> Option<Option<vouch::Refusal>> {
        let (meta, flags) = &self.wanted;
        let same = (meta, *flags) == (&update.meta, update.flags);
        (same && Self::judged(metadata) == self.judged).then_some(self.refused)
    }
}

struct SourceRootHandle {
    root: Arc<Root>,
    /// Every connection retains the exact object for its entire lifetime.
    /// Content opens compare the opened name with both the serialized
    /// identity and this retained object, preventing inode reuse while the
    /// literal name is checked.
    _leaf_object: Option<Arc<File>>,
    /// An empty selection authorizes the whole registered directory. A
    /// non-empty selection is one exact leaf beneath the registered parent.
    selection: PathBytes,
    expected_leaf: Option<SourceLeafIdentity>,
}

type SourceRoots = Arc<HashMap<RegisteredRootId, SourceRootHandle>>;

/// The sources of one copy, which the first connection of this process to
/// need them opens and checks for the others, with a ticket of their session
/// and whether that is another process's.
#[derive(Default)]
pub(crate) struct SharedSources(Mutex<Option<(DescriptorTicket, bool, SourceRoots)>>);

impl SharedSources {
    /// Leave the sources to the connections that have them. This waits for one
    /// that is opening them.
    pub(crate) fn clear(&self) {
        let mut shared = self.0.lock().unwrap_or_else(|e| e.into_inner());
        shared.take();
    }
}

impl SourceRootHandle {
    /// Whether this is the registration that `source`, once validated, names.
    fn serves(&self, source: &RegisteredSourceRoot) -> bool {
        self.selection == source.selection.relative()
            && self.expected_leaf == source.expected_leaf
            && self._leaf_object.is_some() == source.leaf_ticket.is_some()
    }
}

/// How many sources the receiver holds open at once to compare them with the
/// destination.
const SOURCES_CLAIMED: usize = 64;

struct RegisteredSourceTarget {
    root: Arc<Root>,
    relative: RelativePath,
    expected_leaf: Option<SourceLeafIdentity>,
    leaf_object: Option<Arc<File>>,
}

pub(crate) struct SourceScanRoot {
    pub(crate) root: Arc<Root>,
    pub(crate) relative: PathBytes,
    pub(crate) expected_leaf: Option<SourceLeafIdentity>,
}

impl SourceScanRoot {
    /// As in a tree scan, errors inspecting an entry must reach the reader.
    /// A mapping can also ask for a name that is absent.
    pub(crate) fn mapped_entries(&self, paths: &[PathBytes]) -> Result<Vec<Entry>> {
        let look = |parent: &mut _, path: &PathBytes| -> Result<Option<Entry>> {
            validate_relative_path(path)?;
            anyhow::ensure!(!path.is_empty(), "empty mapping path");
            let relative = join(&self.relative, path);
            let found = match strict_stat_with_parent(&self.root, parent, &relative) {
                // We never follow links. Opening a symlink as a parent
                // directory can report ELOOP or ENOTDIR depending on the OS.
                Err(error)
                    if path.contains(&b'/')
                        && error
                            .downcast_ref::<io::Error>()
                            .is_some_and(|e| e.raw_os_error() == Some(libc::ELOOP)) =>
                {
                    None
                }
                result => result
                    .with_context(|| format!("inspect {}", crate::output::display_name(path)))?,
            };
            Ok(found.map(|mut entry| {
                entry.path = path.clone();
                entry
            }))
        };
        let minimum = parallel_minimum(self.root.on_network_file_system());
        parallel_map_init_in(Parallelism::PoolForLookups, minimum, paths, || None, look)
            .into_iter()
            .filter_map(Result::transpose)
            .collect()
    }
}

pub(crate) fn require_source_leaf_identity(
    expected: &SourceLeafIdentity,
    metadata: RootMetadata,
) -> Result<()> {
    if (metadata.dev, metadata.ino, metadata.file_type())
        != (expected.dev, expected.ino, expected.file_type)
    {
        bail!(
            "registered source leaf changed identity (expected {}:{} type {:#o}, found {}:{} type {:#o})",
            expected.dev,
            expected.ino,
            expected.file_type,
            metadata.dev,
            metadata.ino,
            metadata.file_type()
        );
    }
    Ok(())
}

/// Open one registered regular source without following any component. For an
/// exact operator-selected leaf, validating the opened descriptor is the
/// decisive check: once it matches, the descriptor itself pins that object for
/// the whole read even if its name is replaced concurrently.
fn open_registered_source(target: &RegisteredSourceTarget, noatime: bool) -> Result<File> {
    let file = target.root.open_regular_read(&target.relative)?;
    match (&target.expected_leaf, &target.leaf_object) {
        (Some(expected), Some(object)) => {
            let opened = root_metadata_from_std(&file.metadata()?)?;
            let retained = root_metadata_from_std(&object.metadata()?)?;
            require_source_leaf_identity(expected, retained)?;
            require_source_leaf_identity(expected, opened)?;
        }
        (None, None) => {}
        _ => bail!("registered source leaf identity and retained object disagree"),
    }
    crate::inode_metadata::prepare_read(&file, noatime);
    Ok(file)
}

#[derive(Clone, Eq, Hash, PartialEq)]
enum FileLocation {
    Path(PathBuf),
    /// Keep distinct source capabilities distinct even when two descriptors
    /// happen to report the same device/inode through different mount views.
    RegisteredSource {
        root: RegisteredRootId,
        relative: PathBytes,
    },
    Rooted {
        root: RootIdentity,
        relative: RelativePath,
    },
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct FdKey {
    location: FileLocation,
    /// Source files and partials get a fresh cache entry after a source-change
    /// retry. An old descriptor may point at an inode that was renamed away.
    attempt: u32,
    /// Keep a validated sidecar from sharing an unchecked cache entry.
    private: bool,
}

struct PartialTarget<'a> {
    path: &'a [u8],
    id: &'a CopyId,
}

/// How a sidecar is seeded (`FsOps::seed_basis_impl`): only staged, for a
/// comparison to follow (`Request::StageBasis`), or seeded and hashed, from
/// a clone of the final file where asked and possible.
#[derive(Clone, Copy, Default)]
struct SeedHow {
    stage_only: bool,
    clone_final: bool,
}

struct PrepareOptions<'a> {
    size: u64,
    inplace: bool,
    mode: u32,
    attempt: u32,
    create_if_missing: bool,
    /// The group publication gives an in-place file, when it sets one.
    group: Option<u32>,
    /// `--in-place=update` (`Request::Prepare`).
    update: Option<&'a InPlaceUpdate>,
}

struct HashOptions {
    off: u64,
    which: Which,
    block: u64,
    len: u64,
    attempt: u32,
}

struct HashTarget<'a> {
    path: &'a [u8],
    source: Option<&'a RegisteredPath>,
}

impl Default for FsOps {
    fn default() -> Self {
        Self::new()
    }
}

impl FsOps {
    pub(crate) fn set_hash_policy(&mut self, policy: crate::hashing::HashPolicy) {
        self.hash_policy = policy;
    }

    /// Resolve later source bases beneath the absolute directory `root`,
    /// following symlinks as the copy does but never out of `root`. The base
    /// then confines selections as usual, so both stay boundaries.
    pub(crate) fn set_source_outer_root(&mut self, root: Option<PathBytes>) {
        self.source_outer_root = root;
    }

    /// Register `pinned`, resolved from the selections of the next
    /// `RegisterSourceRoots` with this connection's base and policy, instead
    /// of resolving those selections again. A restricted source pins its
    /// approved selections before it confines itself, so that its sandbox
    /// rules and its registration name the same objects.
    pub(crate) fn use_pinned_sources(&mut self, pinned: Vec<Result<crate::rooted::PinnedPath>>) {
        self.pinned_sources = Some(pinned);
    }

    /// Serve the copy `scope` (`new_stage_scope`), in a process that serves
    /// several copies.
    pub(crate) fn set_stage_scope(&mut self, scope: u64) {
        self.stage_scope = scope;
    }

    pub(crate) fn stage_scope(&self) -> u64 {
        self.stage_scope
    }

    /// Take only writes of whole units (`proto::MIN_HASH_BLOCK_BYTES`), and of
    /// the file's last bytes, from a sender that may not read what the
    /// destination holds. A file being written can hold blocks of the one it
    /// replaces. Writing over part of a unit, and asking for its hash, would
    /// show the rest of it.
    pub(crate) fn require_whole_unit_writes(&mut self) {
        self.whole_unit_writes = true;
        crate::write_gate::keep_lengths();
    }

    /// Whether each unit such a sender writes also changes in one request, so
    /// that no hash can show a few old bytes among its own. A write that keeps
    /// holes, as in a sparse copy, does not: they would be written as zeros and
    /// punched afterwards, which takes XFS several times as long.
    fn writes_units_at_once(&self) -> bool {
        self.whole_unit_writes && !self.sparse
    }

    /// The length of `file`, for a receiver with such a sender.
    fn guarded_length(
        &self,
        file: &File,
        known: Option<&fs::Metadata>,
    ) -> io::Result<Option<Arc<crate::write_gate::Length>>> {
        self.whole_unit_writes
            .then(|| crate::write_gate::length_of(file, known))
            .transpose()
    }

    /// What `read` finds in the last bytes of `file`, short of a whole unit,
    /// which end at `end`. `None` if the file, whose metadata was `known`, does
    /// not end there: they are the start of what it holds.
    fn read_end<T>(
        &self,
        file: &File,
        known: &fs::Metadata,
        end: u64,
        read: impl FnOnce() -> Result<T>,
    ) -> Result<Option<T>> {
        let length = self.guarded_length(file, Some(known))?;
        let _alone = length.as_ref().map(|length| length.alone());
        let len = match length {
            Some(_) => file.metadata()?.len(),
            None => known.len(),
        };
        if len != end {
            return Ok(None);
        }
        let found = read()?;
        // Another process, such as the receiver of another copy, waits for no
        // lock of this one.
        let ended = !self.whole_unit_writes || file.metadata()?.len() == end;
        Ok(ended.then_some(found))
    }

    /// Set this to end what this connection is doing.
    pub(crate) fn stop(&self) -> Stop {
        self.stop.clone()
    }

    /// Start on no further removal once `stop` says so, also within a request:
    /// those that are left fail.
    pub(crate) fn stop_removals_when(&mut self, stop: impl Fn() -> bool + Send + Sync + 'static) {
        self.deletions = Some(crate::deletion::Batch::until(stop));
    }

    /// Which files of the last request, by their places in it, a Finalize or a
    /// small-file batch was answered for as already published: it changed nothing
    /// about them.
    pub(crate) fn take_repeated(&mut self) -> Vec<usize> {
        std::mem::take(&mut self.repeated)
    }

    fn observed_payload_hash(&self, bytes: &[u8]) -> ContentDigest {
        let _hash = self
            .operation
            .span(crate::transfer_observations::Stage::Hashing);
        #[cfg(debug_assertions)]
        if test_corrupt_payload_once() {
            return self
                .hash_policy
                .payload_algorithm()
                .hash(&[bytes, b"corrupted"].concat());
        }
        self.hash_policy.payload_algorithm().hash(bytes)
    }

    /// With transfer integrity, check received `bytes` against the payload
    /// hash the source sent: data that changed on the way fails with
    /// `CorruptedInTransit`.
    fn check_payload(&self, bytes: &[u8], expected: ContentDigest) -> Result<()> {
        if self.hash_policy.transfer_integrity && self.observed_payload_hash(bytes) != expected {
            return Err(CorruptedInTransit.into());
        }
        Ok(())
    }

    fn observed_sparse_payload_hash(
        &self,
        len: u64,
        extents: &[crate::proto::SparseExtent],
    ) -> ContentDigest {
        let _hash = self
            .operation
            .span(crate::transfer_observations::Stage::Hashing);
        #[cfg_attr(not(debug_assertions), allow(unused_mut))]
        let mut digest = self
            .hash_policy
            .payload_algorithm()
            .hash_sparse(len, extents);
        #[cfg(debug_assertions)]
        if test_corrupt_payload_once() {
            digest[0] ^= 1;
        }
        digest
    }

    fn check_sparse_payload(
        &self,
        len: u64,
        extents: &[crate::proto::SparseExtent],
        expected: ContentDigest,
    ) -> Result<()> {
        if self.hash_policy.transfer_integrity
            && self.observed_sparse_payload_hash(len, extents) != expected
        {
            return Err(CorruptedInTransit.into());
        }
        Ok(())
    }

    pub fn new() -> Self {
        Self::with_descriptor_session(DescriptorSessionSlot::default())
    }

    pub(crate) fn with_descriptor_session(descriptor_session: DescriptorSessionSlot) -> Self {
        let observations = Arc::new(crate::transfer_observations::Registry::default());
        let operation = observations.actor("filesystem");
        FsOps {
            deletions: Default::default(),
            inode_preservation: Default::default(),
            sparse: false,
            descriptor_copy: Default::default(),
            stream_worker: None,
            stream_ticket: None,
            owned: None,
            source_outer_root: None,
            pinned_sources: None,
            hash_policy: crate::hashing::HashPolicy {
                algorithm: crate::hashing::HashAlgorithm::Blake3,
                transfer_integrity: true,
                transfer_hash_type: None,
            },
            observations: observations.clone(),
            operation: operation.clone(),
            #[cfg(target_os = "linux")]
            read_ahead: crate::read_ahead::ReadAhead::observed(observations, operation),
            fds: HashMap::new(),
            fd_order: Vec::new(),
            held_basis: None,
            snapshot_links: Default::default(),
            stage_scope: 0,
            whole_unit_writes: false,
            stage_connection: stages::new_connection(),
            stop: Stop::default(),
            repeated: Vec::new(),
            grant_keeps_files: false,
            comparison_window: None,
            small_read_limit: None,
            read_buffer: None,
            compress_ranges: false,
            fixed_wide_mode_devices: HashMap::new(),
            receiver_directories: Default::default(),
            inplace_parents: Default::default(),
            narrow_new_directories: false,
            fills_holes: false,
            planning_lookups: None,
            skips_unmet_conditions: false,
            unchecked_keep: false,
            creation_permissions: Default::default(),
            inherited_acls: Default::default(),
            prepared_small_copy: None,
            small_writers: OnceLock::new(),
            directory_turns: None,
            patch_stream: None,
            compared_files: Default::default(),
            operator_selection: None,
            destination_path_access: Default::default(),
            descriptor_session,
            source_roots: SourceRoots::default(),
            shares_lookups: false,
            one_of_readers: false,
            destination_root: None,
            create_missing_parents: true,
            destination_prefix: None,
            tight_tmpfs_destination: false,
            network_entries: HashMap::new(),
            #[cfg(target_os = "linux")]
            listing_requests: HashMap::new(),
            #[cfg(target_os = "macos")]
            clone_staging: crate::rooted::CloneStagingHandle::default(),
        }
    }

    fn check_operator_directory(
        &mut self,
        path: &[u8],
        allow_missing: bool,
        symlink_policy: OperatorSymlinkPolicy,
        require_search: bool,
    ) -> Result<Option<DirectoryAnchor>> {
        let (selection, anchor) = select_operator_directory(path, allow_missing, symlink_policy)?;
        if require_search {
            // Looking up "." through the retained handle asks the kernel about
            // search permission, including ACLs and the receiving user's identity.
            open_operator_directory_at(&selection.directory, b".")
                .context("search selected destination directory")?;
        }
        self.operator_selection = Some(selection);
        Ok(anchor)
    }

    /// Callback uploads share the directory retained by CheckOperatorDirectory.
    /// Only a write may create it. Never retry by name after losing a newly
    /// created directory, even if a later entry could open its replacement.
    pub(crate) fn stream_mapping_directory(
        &mut self,
        create: bool,
        require_absent: bool,
    ) -> Result<Option<&File>> {
        let selection = self
            .operator_selection
            .as_mut()
            .context("missing checked mapping destination directory")?;
        // The resolver has already walked the existing prefix. As for an
        // ordinary stream, the rest must name descendants. In particular,
        // creating "missing/.." would select an existing parent as new.
        anyhow::ensure!(
            !selection
                .missing
                .iter()
                .any(|part| matches!(part.as_slice(), b"." | b"..")),
            "confined path contains forbidden component"
        );
        if create && !selection.missing.is_empty() {
            if let Err(error) = selection.create_missing(0o777, require_absent) {
                if error.is::<NewDirectoryLost>() {
                    self.operator_selection = None;
                }
                return Err(error);
            }
        } else if !create {
            // A non-exclusive destination can have appeared since the check.
            // Pin it before inspecting its children or starting a producer.
            while let Some(component) = selection.missing.front() {
                if require_absent {
                    return Ok(None);
                }
                match open_operator_directory_at(&selection.directory, component) {
                    Ok(directory) => selection.directory = directory,
                    Err(error) if error_is_kind(&error, io::ErrorKind::NotFound) => {
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                }
                selection.missing.pop_front();
            }
        }
        Ok(self.operator_selection.as_ref().map(|s| &s.directory))
    }

    fn check_operator_directory_ancestry(
        &self,
        checks: &[DirectoryAncestryCheck],
        shared_suffixes: &[PathBytes],
        access: Option<bool>,
    ) -> Result<Vec<SourceDirectoryRelations>> {
        if checks.len() > MAX_SOURCE_ROOTS {
            bail!(too_many_sources(checks.len()));
        }
        if shared_suffixes.len() > MAX_SOURCE_ROOTS {
            bail!(too_many_sources(shared_suffixes.len()));
        }
        let registered_selection;
        let selection = if let Some(selection) = &self.operator_selection {
            selection
        } else {
            let root = self
                .destination_root
                .as_ref()
                .context("destination directory was not checked on this connection")?;
            registered_selection = OperatorDirectorySelection {
                path: Vec::new(),
                directory: root.open_directory(&RelativePath::new(b"")?)?,
                missing: VecDeque::new(),
            };
            &registered_selection
        };
        // With `access`, owned directories the walk must enter may gain owner
        // search permission until this reply; the value says whether the
        // selected directory itself belongs to the copy.
        let mut temporary = match access {
            Some(selection_in_copy) => TemporaryDirectorySearchAccess::new(
                true,
                selection.protected_identity(selection_in_copy)?,
            ),
            None => TemporaryDirectorySearchAccess::default(),
        };
        #[cfg(debug_assertions)]
        let lookups = crate::rooted::operator_directory_lookups_for_test();
        let mut ancestry = DirectoryAncestry::new(selection, &mut temporary);
        // Claim a few at a time, over one connection.
        let relations = checks
            .chunks(SOURCES_CLAIMED)
            .map(|checks| {
                let directories = checks.iter().all(|check| check.source_root.is_directory());
                if !directories {
                    bail!("destination ancestry requires a source directory ticket");
                }
                let tickets: Vec<_> = checks.iter().map(|check| &check.source_root).collect();
                let sources = acquire_descriptors(&tickets)
                    .context("claim exact source directory for destination ancestry")?;
                let kinds = checks.iter().map(|check| check.source_is_directory);
                let suffixes = checks.iter().flat_map(|check| &check.suffixes);
                let sources = ancestry.look_up(
                    sources.into_iter().zip(kinds).collect(),
                    suffixes.chain(shared_suffixes),
                );
                let compare = |(check, source): (&DirectoryAncestryCheck, Result<_>)| {
                    ancestry.check(source?, &check.suffixes, shared_suffixes)
                };
                checks.iter().zip(sources).map(compare).collect()
            })
            .collect::<Result<Vec<Vec<_>>>>()
            .map(|relations| relations.into_iter().flatten().collect());
        // Debug builds log how many directories each check opened, a line
        // each, in the file `SYQ_TEST_ANCESTRY_LOOKUPS_LOG` names.
        #[cfg(debug_assertions)]
        let _ = record_test_event(
            "SYQ_TEST_ANCESTRY_LOOKUPS_LOG",
            format_args!(
                "{}",
                crate::rooted::operator_directory_lookups_for_test() - lookups
            ),
        );
        match (relations, temporary.restore()) {
            (Err(error), Err(restore)) => Err(error.context(format!("{restore:#}"))),
            (Ok(_), Err(restore)) => Err(restore),
            (relations, Ok(())) => relations,
        }
    }

    fn create_operator_directory(
        &mut self,
        mode: u32,
        require_absent: bool,
    ) -> Result<(DirectoryAnchor, bool)> {
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_OPERATOR_DIRECTORY_READY_FILE",
            "SYQ_TEST_OPERATOR_DIRECTORY_CONTINUE_FILE",
            "destination directory creation",
        )?;
        // It has owner access while it is filled, as any new directory has.
        let (anchor, created) = self
            .operator_selection
            .as_mut()
            .context("no checked destination directory to create")?
            .create_missing(mode | 0o700, require_absent)?;
        // A destination created private is opened once its metadata is set,
        // and under `syq rsync` one whose mode lacks owner access is narrowed
        // once it is filled. A directory found at its name, which another
        // process created after it was found missing, keeps its mode.
        let narrowing = self.narrow_new_directories && mode & 0o700 != 0o700;
        if created && (mode & 0o7777 == 0o700 || narrowing) {
            let metadata = self
                .operator_selection
                .as_ref()
                .context("no checked destination directory")?
                .directory
                .metadata()?;
            self.receiver_directories
                .created((anchor.dev, anchor.ino), metadata.mode(), narrowing);
        }
        Ok((anchor, created))
    }

    /// `PrepareDestination`: the steps a sender would otherwise request one
    /// after another, up to the first whose outcome it has to decide on.
    fn prepare_destination(
        &mut self,
        root: &PathBytes,
        within: &DestinationDirectory,
        symlink_policy: OperatorSymlinkPolicy,
        require_search: bool,
        create: Option<NewDestinationDirectory>,
    ) -> Result<PreparedDestination> {
        // Later requests name paths beneath the destination, not the
        // operator's path that this looks up.
        if self.destination_root.is_some() {
            bail!("this connection already has a destination");
        }
        let entry = self
            .prune_lookup(std::slice::from_ref(root))?
            .pop()
            .flatten();
        let kind = entry.as_ref().map(|entry| entry.kind);
        let (directory, is_root) = match within {
            DestinationDirectory::Root => (root, true),
            DestinationDirectory::Parent(parent) => (parent, false),
            // Where a symlink leads is for the sender to look at.
            DestinationDirectory::ByType { .. } if kind == Some(Kind::Symlink) => {
                self.operator_selection = None;
                return Ok(PreparedDestination {
                    entry,
                    selected: None,
                });
            }
            DestinationDirectory::ByType {
                parent,
                create_root,
            } => match kind {
                Some(kind) if kind != Kind::Dir => (parent, false),
                None if !create_root => (parent, false),
                _ => (root, true),
            },
        };
        let mut selected = self
            .select_destination(
                (root, entry.as_ref()),
                is_root,
                directory,
                symlink_policy,
                require_search,
            )
            .unwrap_or(None);
        match (&mut selected, create) {
            (Some(selected), Some(create)) if selected.selection.is_none() => {
                let created = self.create_destination(create, directory);
                selected.created = Some(created.map_err(|error| {
                    let mut error = wire_error(&error);
                    self.annotate_operator_failure(None, &mut error);
                    error
                }));
            }
            (None, _) => self.operator_selection = None,
            _ => {}
        }
        Ok(PreparedDestination { entry, selected })
    }

    /// Create and register the missing directory just selected, and look at
    /// it.
    fn create_destination(
        &mut self,
        create: NewDestinationDirectory,
        directory: &PathBytes,
    ) -> Result<CreatedDestination> {
        let (anchor, created) =
            self.create_operator_directory(create.mode, create.require_absent)?;
        let ticket = self.anchor_destination(None, directory)?;
        let registered = self.destination_relative(directory)?;
        let entry = self
            .prune_lookup(&[registered])?
            .pop()
            .flatten()
            .context("the new destination directory is missing")?;
        Ok(CreatedDestination {
            anchor,
            created,
            ticket,
            entry,
        })
    }

    /// Look up `names` in the directory just selected, unless nothing can
    /// be there. None leaves the sender to ask, which reports any error, and
    /// which can take what is found, such as very long links, in parts.
    fn look_up_names(
        &mut self,
        names: &PlannedNames,
        root: Option<&Entry>,
        selected: &SelectedDestination,
    ) -> Option<FoundEntries> {
        if selected.ticket.is_none() || selected.holds_nothing(root) {
            return None;
        }
        let filesystem = selected.filesystem.as_ref().and_then(Option::as_ref);
        // As `handle` does for the paths of a request of its own.
        let beneath = |paths: &[PathBytes]| -> Option<Vec<_>> {
            let paths = paths.iter().map(|path| self.destination_relative(path));
            paths.collect::<Result<_>>().ok()
        };
        let (mut directories, mut others) = (beneath(&names.directories)?, beneath(&names.others)?);
        if names.preview {
            directories.append(&mut others);
        }
        match self.plan_batch(&directories, &others, names.strict_metadata) {
            Ok(Response::BatchPlan {
                directories,
                others: found_others,
            }) => {
                let found = directories.iter().chain(found_others.iter().flatten());
                let bytes: usize = found.flatten().map(Entry::size_hint).sum();
                if bytes > METADATA_REPLY_BYTES {
                    return None;
                }
                // Such times tell the sender less, which knows how to compare
                // them. Here they would make most files look different.
                let rounded = filesystem
                    .and_then(|filesystem| filesystem.filesystem.as_ref())
                    .is_some_and(|filesystem| kind_has_two_second_mtimes(&filesystem.kind));
                let hashes = found_others
                    .as_ref()
                    .filter(|_| !rounded)
                    .map_or_else(Vec::new, |found| self.hash_differing(names, &others, found));
                Some(FoundEntries {
                    directories,
                    others: found_others,
                    hashes,
                })
            }
            _ => None,
        }
    }

    /// Hash those small files among `paths`, `names`' others, that the copy is
    /// going to replace, as the sender would ask next.
    fn hash_differing(
        &mut self,
        names: &PlannedNames,
        paths: &[PathBytes],
        found: &[Option<Entry>],
    ) -> Vec<(u32, ExistingHashes)> {
        // Tests hold the request of its own, and count what it hashes.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_SMALL_HASHED_READY_FILE").is_some() {
            return Vec::new();
        }
        let Some(hashing) = names.hashing else {
            return Vec::new();
        };
        let files = paths.iter().zip(&names.sources).zip(found).enumerate();
        let reads: Vec<_> = files
            .filter_map(|(index, ((path, source), found))| {
                let (&LeafSource::File { size, .. }, Some(found)) = (source, found) else {
                    return None;
                };
                let kept = names.rule.keeps(*source, found);
                // It holds none of the source's only block (`compares_first`).
                let whole = found.size != size && size <= hashing.block;
                // Comparing a larger one may take a lease, which belongs to
                // the connection and the batch of a request.
                let large = size.max(found.size) >= leases::LEASE_MIN_BYTES;
                if found.kind != Kind::File || kept || whole || large {
                    return None;
                }
                let condition = TargetCondition::Matches {
                    dev: found.dev,
                    ino: found.ino,
                };
                let read = ExistingRead {
                    path: path.clone(),
                    len: size,
                    condition,
                };
                Some((index as u32, read))
            })
            .collect();
        let bytes: u64 = reads.iter().map(|(_, read)| read.len).sum();
        let blocks = reads.iter();
        let blocks = blocks.map(|(_, read)| read.len.div_ceil(hashing.block.max(1)) as usize);
        let reply = reads.len() * HASHED_BYTES
            + blocks.sum::<usize>() * HASH_BYTES
            + found.iter().flatten().count() * FOUND_BYTES;
        let many = reads.len() > HASHED_AHEAD_FILES && reply > HASHED_AHEAD_REPLY;
        if many || bytes > HASHED_AHEAD_BYTES {
            return Vec::new();
        }
        let began = std::time::Instant::now();
        let mut buffer = Vec::new();
        let mut hashes = Vec::new();
        for (done, (index, read)) in reads.iter().enumerate() {
            // Several workers read slow storage faster than this. Give up
            // soon if it will take too long at this pace.
            let spent = began.elapsed();
            let slow =
                spent.saturating_mul(reads.len() as u32) > hashing.most.saturating_mul(done as u32);
            // Even the first reading can equal the budget when both are zero.
            if spent >= hashing.most || spent > hashing.most / 4 && slow {
                break;
            }
            if let Ok(hashed) = self.hash_existing(hashing.block, read, &mut buffer, false) {
                hashes.push((*index, hashed));
            }
        }
        hashes
    }

    /// `PlanBatch`.
    fn plan_batch(
        &mut self,
        directories: &[PathBytes],
        others: &[PathBytes],
        strict_metadata: bool,
    ) -> Result<Response> {
        #[cfg(debug_assertions)]
        record_test_event(
            "SYQ_TEST_DESTINATION_LOOKUPS",
            format_args!(
                "batch {} {} {strict_metadata}",
                directories.len(),
                others.len()
            ),
        )?;
        let mut dir_entries = if strict_metadata {
            self.prune_lookup(directories)?
        } else {
            self.stat_many(directories, false)
        };
        let mut bytes = 0;
        if self.preserving_inode_metadata()
            && !self.capture_plan_entries(directories, &mut dir_entries, &mut bytes)
        {
            return Ok(Response::BatchPlanDeferred);
        }
        let safe_to_stat_others = dir_entries
            .iter()
            .flatten()
            .all(|entry| entry.kind == Kind::Dir && entry.mode & 0o700 == 0o700);
        let others = if safe_to_stat_others {
            let mut entries = if strict_metadata {
                self.prune_lookup(others)?
            } else {
                self.stat_many(others, false)
            };
            if self.preserving_inode_metadata()
                && !self.capture_plan_entries(others, &mut entries, &mut bytes)
            {
                return Ok(Response::BatchPlanDeferred);
            }
            Some(entries)
        } else {
            None
        };
        Ok(Response::BatchPlan {
            directories: dir_entries,
            others,
        })
    }

    /// The directory a copy to a root found as `entry` writes into, or None
    /// if that is for the sender to decide.
    fn select_destination(
        &mut self,
        (root, entry): (&PathBytes, Option<&Entry>),
        root_is_directory: bool,
        directory: &PathBytes,
        symlink_policy: OperatorSymlinkPolicy,
        require_search: bool,
    ) -> Result<Option<SelectedDestination>> {
        let existing_directory = entry.filter(|entry| entry.kind == Kind::Dir);
        if root_is_directory && entry.is_some() && existing_directory.is_none() {
            return Ok(None);
        }
        let selection = self.check_operator_directory(
            directory,
            entry.is_none(),
            symlink_policy,
            require_search,
        )?;
        let identity = selection.as_ref().map(|anchor| (anchor.dev, anchor.ino));
        if root_is_directory && identity != entry.map(|entry| (entry.dev, entry.ino)) {
            // It appeared, vanished or was replaced since the lookup.
            return Ok(None);
        }
        // Of a directory at an exact placement, it matters what that holds.
        let within = existing_directory.filter(|_| !root_is_directory);
        let within = within.map(|entry| crate::proto::DestinationFilesystemTarget {
            relative_path: root
                .rsplit(|&byte| byte == b'/')
                .next()
                .unwrap_or_default()
                .to_vec(),
            dev: entry.dev,
            ino: entry.ino,
        });
        let filesystem = match (&within, existing_directory) {
            // The sender knows what to do with such a name.
            (Some(within), _) if matches!(&within.relative_path[..], b"" | b"." | b"..") => None,
            _ => Some(
                self.destination_filesystem_info(existing_directory.is_some(), within.as_ref())
                    .ok(),
            ),
        };
        let ticket = (identity.is_some() && filesystem.is_some())
            .then(|| self.anchor_destination(identity, directory))
            .transpose()?;
        Ok(Some(SelectedDestination {
            is_root: root_is_directory,
            selection,
            filesystem,
            ticket,
            created: None,
            found: None,
            ahead: None,
        }))
    }

    fn anchor_destination(
        &mut self,
        expected: Option<(u64, u64)>,
        request_prefix: &[u8],
    ) -> Result<DescriptorTicket> {
        let selection = self
            .operator_selection
            .take()
            .context("destination directory was not checked on this connection")?;
        if !selection.missing.is_empty() {
            bail!("destination directory has not been created");
        }
        if let Some((dev, ino)) = expected {
            let anchor = selection.anchor()?;
            if (anchor.dev, anchor.ino) != (dev, ino) {
                bail!(
                    "destination root changed identity (expected {dev}:{ino}, found {}:{})",
                    anchor.dev,
                    anchor.ino
                );
            }
        }
        let ticket = self.descriptor_session.register(selection.directory)?;
        let directory = self.descriptor_session.acquire(&ticket)?;
        self.install_destination(directory, request_prefix)?;

        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_DESTINATION_ANCHORED_FILE",
            "SYQ_TEST_DESTINATION_ANCHOR_CONTINUE_FILE",
            "destination-anchor-ready",
        )?;
        Ok(ticket)
    }

    /// Configure hashing and retain the destination and metadata observations.
    /// Rejected and quick-checked entries never need source payload reads.
    /// Unsupported target types decline before installing session state.
    /// A restricted receiver opens the directory beneath the root its
    /// authority holds and installs nothing: its session is as it was, so a
    /// copy the shortcut does not finish goes on over the same connection.
    fn prepare_small_files(&mut self, request: &SmallCopyRequest) -> Result<Response> {
        let restricted = self.restricted_destination();
        if restricted && request.request_prefix != request.directory {
            bail!("a restricted small copy names files by the directory it writes into");
        }
        if self.operator_selection.is_some()
            || (!restricted
                && (self.destination_root.is_some() || self.destination_prefix.is_some()))
            || !self.source_roots.is_empty()
        {
            bail!("small copy is valid only on a fresh control session");
        }
        self.prepared_small_copy = None;
        if request.files.is_empty() || request.files.len() > SMALL_COPY_MAX_FILES {
            bail!(
                "small copy carries {} files; the limit is {SMALL_COPY_MAX_FILES}",
                request.files.len()
            );
        }
        let mut total = 0u64;
        let mut names: Vec<&[u8]> = Vec::with_capacity(request.files.len());
        for file in &request.files {
            let bytes = file.size;
            if bytes > SMALL_COPY_MAX_FILE_BYTES {
                bail!("small copy file exceeds {SMALL_COPY_MAX_FILE_BYTES} bytes");
            }
            total = total
                .checked_add(bytes)
                .filter(|total| *total <= SMALL_COPY_MAX_TOTAL_BYTES)
                .context("small copy exceeds its total byte limit")?;
            let name = small_copy_leaf(&request.request_prefix, &file.path)?;
            if names.contains(&name) {
                bail!("small copy names one destination twice");
            }
            names.push(name);
        }
        self.hash_policy = request.hash_policy;
        let condition = request
            .copy_if
            .as_ref()
            .map(|(text, _)| {
                crate::expression::Expression::compile(text, true).context("--copy-if")
            })
            .transpose()?;

        let mut created = false;
        let (directory, anchor) = if restricted {
            let relative = self.destination_relative(&request.directory)?;
            let directory = self
                .destination_root
                .as_ref()
                .expect("restricted destination root")
                .open_directory(&RelativePath::new(&relative)?)?;
            let metadata = directory.metadata()?;
            let anchor = DirectoryAnchor {
                path: request.directory.clone(),
                dev: metadata.dev(),
                ino: metadata.ino(),
                needs_owner_access: false,
            };
            (directory, anchor)
        } else {
            let (selection, anchor) = select_operator_directory(
                &request.directory,
                request.create_directory.is_some(),
                request.symlink_policy,
            )?;
            match (anchor, request.create_directory) {
                (Some(anchor), _) => (selection.directory, anchor),
                (None, None) => bail!("destination directory is missing"),
                (None, Some(mode)) => {
                    self.operator_selection = Some(selection);
                    let result = self.create_operator_directory(mode, false);
                    let selection = self.operator_selection.take();
                    let (anchor, new) = match result {
                        Err(error) if error.is::<operator::NewDirectoryLost>() => {
                            return Ok(Response::SmallCopyRefused(wire_error(&error)))
                        }
                        result => result?,
                    };
                    created = new;
                    (
                        selection.context("no directory was created")?.directory,
                        anchor,
                    )
                }
            }
        };
        let offered = self.offer_in_directory(
            request,
            condition.as_ref(),
            &names,
            directory,
            (anchor.clone(), created),
        );
        match offered {
            // A plain error would not tell the sender that the directory is
            // there now.
            Err(error) if created => Ok(Response::SmallFilesCopied(SmallCopyResponse {
                anchor,
                created,
                outcome: SmallCopyOutcome::StagingFailed(wire_error(&error)),
            })),
            offered => offered,
        }
    }

    /// `prepare_small_files` once its directory is open.
    fn offer_in_directory(
        &mut self,
        request: &SmallCopyRequest,
        condition: Option<&crate::expression::Expression>,
        names: &[&[u8]],
        directory: File,
        (anchor, created): (DirectoryAnchor, bool),
    ) -> Result<Response> {
        let restricted = self.restricted_destination();
        // Inspect through the retained directory before installing state,
        // so unsupported type replacements can use the general engine.
        let mut destinations = Vec::with_capacity(names.len());
        for name in names {
            match crate::rooted::metadata_at(directory.as_raw_fd(), &CString::new(*name)?) {
                Ok(stat) if stat.is_file() => {
                    destinations.push(Some(stat));
                }
                Ok(_) => {
                    return Ok(Response::SmallFilesCopied(SmallCopyResponse {
                        anchor,
                        created,
                        outcome: SmallCopyOutcome::UnsupportedTarget,
                    }))
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => destinations.push(None),
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "inspect destination entry {}",
                            String::from_utf8_lossy(name)
                        )
                    })
                }
            }
        }
        // Evaluate against the same observations used for comparison, before
        // staging any content or repairing any destination metadata.
        let permitted: Vec<bool> = request
            .files
            .iter()
            .zip(&destinations)
            .zip(names)
            .map(|((file, stat), name)| -> Result<bool> {
                let Some(expression) = condition else {
                    return Ok(true);
                };
                let (source, source_path) = file
                    .expression_source
                    .as_ref()
                    .context("small copy condition requires source metadata")?;
                let destination = stat
                    .map(crate::expression::file_from_root)
                    .unwrap_or_default();
                expression
                    .evaluate(
                        source,
                        source_path,
                        &destination,
                        name,
                        request.copy_if.as_ref().unwrap().1,
                    )
                    .context("--copy-if")
            })
            .collect::<Result<_>>()?;
        // This fused path serves native copies: share the planner's inferred
        // destination precision so dispatch does not change the skip decision.
        let unchanged: Vec<bool> = request
            .files
            .iter()
            .zip(&destinations)
            .zip(&permitted)
            .map(|((file, stat), permitted)| {
                !permitted
                    || stat.as_ref().is_some_and(|stat| {
                        request.flags & flags::TIMES != 0
                            && stat.len == file.size
                            && stat.mtime == file.meta.mtime
                            && destination_fraction_matches(file.meta.mtime_nsec, stat.mtime_nsec)
                    })
            })
            .collect();
        if request.if_exists == crate::cli::IfExists::Error
            && destinations
                .iter()
                .zip(&permitted)
                .any(|(entry, permitted)| *permitted && entry.is_some())
        {
            return Ok(Response::SmallFilesCopied(SmallCopyResponse {
                anchor,
                created,
                outcome: SmallCopyOutcome::UnsupportedTarget,
            }));
        }
        // The offer contains whole-file payloads. Only existing files that
        // need content work can benefit from multi-block reuse; keep new
        // files, rejected entries and quick-check matches on this path.
        if request.reuse_block_size.is_some_and(|block| {
            request.files.iter().zip(&destinations).zip(&unchanged).any(
                |((file, destination), unchanged)| {
                    destination.is_some() && !unchanged && file.size > block
                },
            )
        }) {
            return Ok(Response::SmallFilesCopied(SmallCopyResponse {
                anchor,
                created,
                outcome: SmallCopyOutcome::NeedsBlockReuse,
            }));
        }
        if !restricted {
            let ticket = self.descriptor_session.register(directory)?;
            let directory = self.descriptor_session.acquire(&ticket)?;
            self.install_destination(directory, &request.request_prefix)?;
        }
        let offered = self.answer_small_offer(
            request,
            (anchor.clone(), created),
            destinations,
            permitted,
            unchanged,
        );
        match offered {
            // The session now holds the destination, which a plain error
            // would not tell the sender. A restricted one is as it was.
            Err(error) if !restricted => Ok(Response::SmallFilesCopied(SmallCopyResponse {
                anchor,
                created,
                outcome: SmallCopyOutcome::StagingFailed(wire_error(&error)),
            })),
            offered => offered,
        }
    }

    /// Say which offered files are needed, or publish them at once if their
    /// contents came with the offer or none is needed.
    fn answer_small_offer(
        &mut self,
        request: &SmallCopyRequest,
        (anchor, created): (DirectoryAnchor, bool),
        destinations: Vec<Option<RootMetadata>>,
        permitted: Vec<bool>,
        mut unchanged: Vec<bool>,
    ) -> Result<Response> {
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_SMALL_OFFER_READY_FILE",
            "SYQ_TEST_SMALL_OFFER_CONTINUE_FILE",
            "small-offer-ready",
        )?;
        // An unchanged file whose metadata the receiver cannot change in
        // place is replaced from its payload, as a changed file is, and
        // only that file. The check reads the file itself, through a
        // descriptor: its own filesystem, its owner and its names.
        let mut replace = vec![false; request.files.len()];
        for (i, file) in request.files.iter().enumerate() {
            let Some(stat) = destinations[i]
                .as_ref()
                .filter(|_| unchanged[i] && permitted[i])
            else {
                continue;
            };
            let repair = small_copy_repair(request.flags, stat, &file.meta);
            if repair == 0 {
                continue;
            }
            let path = self.destination_relative(&file.path)?;
            let target = self
                .rooted_destination_target(&path)?
                .context("small copy requires a destination root")?;
            let handle = target.root.open_metadata(&target.relative)?;
            let current = handle.metadata()?;
            // A file that changed since it was inspected is copied, and its
            // publication then finds that it changed.
            let same_file = (current.dev(), current.ino()) == (stat.dev, stat.ino);
            if !same_file
                || !vouch::allows(
                    &target,
                    &handle,
                    &current,
                    &file.meta,
                    repair | (request.flags & flags::OWNERSHIP),
                )?
            {
                unchanged[i] = false;
                replace[i] = same_file;
            }
        }

        let needed = unchanged
            .iter()
            .map(|unchanged| !unchanged)
            .collect::<Vec<_>>();
        // Only the offer itself is kept: the contents that came with it are
        // used right away.
        let offer = SmallCopyRequest {
            payloads: Vec::new(),
            ..request.clone()
        };
        self.prepared_small_copy = Some(PreparedSmallCopy {
            request: offer,
            anchor,
            created,
            root: self.destination_root.as_ref().unwrap().clone(),
            destinations,
            permitted,
            unchanged,
            replace,
        });
        if !needed.iter().any(|needed| *needed) {
            // An all-rejected/quick-checked batch completes in this first turn.
            self.copy_small_files(&[])
        } else if request.payloads.is_empty() {
            let anchor = self.prepared_small_copy.as_ref().unwrap().anchor.clone();
            Ok(Response::SmallFilesPrepared {
                needed,
                anchor,
                created,
            })
        } else {
            let payloads: Vec<_> = request
                .payloads
                .iter()
                .filter(|payload| needed.get(payload.index as usize) == Some(&true))
                .cloned()
                .collect();
            self.copy_small_files(&payloads)
        }
    }

    fn copy_small_files(&mut self, payloads: &[SmallCopyPayload]) -> Result<Response> {
        let PreparedSmallCopy {
            request,
            anchor,
            created,
            root,
            destinations,
            permitted,
            mut unchanged,
            replace,
        } = self
            .prepared_small_copy
            .take()
            .context("small copy was not prepared")?;
        if !self
            .destination_root
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &root))
            || self.hash_policy != request.hash_policy
        {
            bail!("small copy session changed after preparation");
        }
        let copy_id = request.identity.copy_id;
        let mut data: Vec<Option<&[u8]>> = vec![None; request.files.len()];
        for payload in payloads {
            let index = payload.index as usize;
            let file = request
                .files
                .get(index)
                .context("small copy payload index is out of bounds")?;
            if unchanged[index] || data[index].is_some() {
                bail!("unexpected or duplicate small copy payload");
            }
            if payload.data.len() as u64 != file.size {
                bail!("small copy payload size differs from its offer");
            }
            self.check_payload(&payload.data, payload.hash)?;
            data[index] = Some(&payload.data);
        }
        if unchanged
            .iter()
            .zip(&data)
            .any(|(unchanged, data)| !unchanged && data.is_none())
        {
            bail!("small copy is missing a requested payload");
        }
        // Existing files with different mtimes may still have identical
        // content. Compare one bounded block locally, as the worker does,
        // without another data connection or a rewrite of the destination.
        // A matching file the receiver cannot vouch for is replaced from
        // its payload instead (`same` but not `unchanged`).
        let mut matched_content: Vec<Option<(RootedTarget, File)>> =
            (0..request.files.len()).map(|_| None).collect();
        // A quick match that needs replacement still has to pass the
        // protected content check. Keep its publication condition separate
        // from the evidence that the payload actually matches.
        let mut same = unchanged.clone();
        for (i, file) in request.files.iter().enumerate() {
            if (request.reuse_block_size.is_none()
                && request.if_exists != crate::cli::IfExists::ErrorIfDifferent)
                || unchanged[i]
                || destinations[i]
                    .as_ref()
                    .is_none_or(|stat| stat.len != file.size)
            {
                continue;
            }
            let check = (|| -> Result<Option<(RootedTarget, File)>> {
                let path = self.destination_relative(&file.path)?;
                let target = self
                    .rooted_destination_target(&path)?
                    .context("small copy requires a destination root")?;
                let mut opened = target.root.open_regular_read(&target.relative)?;
                let stat = destinations[i].as_ref().unwrap();
                require_open_target(
                    &opened,
                    &target.label,
                    TargetCondition::Matches {
                        dev: stat.dev,
                        ino: stat.ino,
                    },
                )?;
                let mut bytes = Vec::with_capacity(file.size as usize);
                Read::by_ref(&mut opened)
                    .take(file.size + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 != file.size {
                    return Ok(None);
                }
                Ok((bytes.as_slice() == data[i].unwrap()).then_some((target, opened)))
            })();
            let check = check.and_then(|held| {
                let Some((target, opened)) = held else {
                    return Ok(None);
                };
                let current = opened.metadata()?;
                let stat = destinations[i].as_ref().unwrap();
                let repair = (request.matching_flags & flags::TIMES)
                    | small_copy_repair(request.flags, stat, &file.meta)
                    | (request.flags & flags::OWNERSHIP);
                let keep = vouch::allows(&target, &opened, &current, &file.meta, repair)?;
                Ok(Some(keep.then_some((target, opened))))
            });
            match check {
                Ok(Some(held)) => {
                    same[i] = true;
                    unchanged[i] = held.is_some();
                    matched_content[i] = held;
                }
                Ok(None) => {}
                // Only the destinations were read: nothing changed.
                Err(error) => {
                    return Ok(Response::SmallFilesCopied(SmallCopyResponse {
                        anchor,
                        created,
                        outcome: SmallCopyOutcome::StagingFailed(wire_error(&error)),
                    }))
                }
            }
        }

        if request.if_exists == crate::cli::IfExists::ErrorIfDifferent
            && destinations
                .iter()
                .zip(&same)
                .any(|(destination, same)| destination.is_some() && !same)
        {
            return Ok(Response::SmallFilesCopied(SmallCopyResponse {
                anchor,
                created,
                outcome: SmallCopyOutcome::StagingFailed(wire_error(&anyhow::anyhow!(
                    "destination contents differ (--if-exists=error-if-different)"
                ))),
            }));
        }

        // Stage everything before publishing any final files. A staging
        // failure keeps all sidecars for the fallback engine to resume.
        let mut staged = Vec::with_capacity(request.files.len());
        for (i, (file, unchanged)) in request.files.iter().zip(&unchanged).enumerate() {
            if *unchanged {
                staged.push(None);
                continue;
            }
            // The file it replaces is the one inspected above.
            let replaced = match &destinations[i] {
                Some(stat) => crate::proto::ScannedDestination::File(stat.mode & 0o7777),
                None => crate::proto::ScannedDestination::Absent,
            };
            match self.stage_small_file(
                &file.path,
                &copy_id,
                data[i].unwrap(),
                file.meta.clone(),
                request.flags,
                replaced,
            ) {
                Ok(item) => staged.push(Some(item)),
                Err(error) => {
                    return Ok(Response::SmallFilesCopied(SmallCopyResponse {
                        anchor,
                        created,
                        outcome: SmallCopyOutcome::StagingFailed(wire_error(&error)),
                    }));
                }
            }
        }
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_SMALL_COPY_READY_FILE",
            "SYQ_TEST_SMALL_COPY_CONTINUE_FILE",
            "small copy staged",
        )?;
        // Each publication/metadata repair has its own outcome. Unchanged
        // files keep their inode and reconcile only the requested metadata.
        let results =
            request
                .files
                .iter()
                .zip(destinations)
                .zip(staged)
                .zip(matched_content)
                .enumerate()
                .map(|(i, (((file, destination), item), matched_content))| {
                    // Retain the identity guard on a replacement even if a
                    // byte comparison superseded the initial quick match.
                    let guard = replace[i] || same[i];
                    let replaced = destination.as_ref().filter(|_| guard).map(|stat| {
                        TargetCondition::Matches {
                            dev: stat.dev,
                            ino: stat.ino,
                        }
                    });
                    if !permitted[i] {
                        return SmallCopyFileResult {
                            disposition: SmallCopyDisposition::Excluded,
                            error: None,
                            repair: None,
                        };
                    }
                    let condition = destination
                        .as_ref()
                        .map_or(TargetCondition::Absent, |stat| TargetCondition::Matches {
                            dev: stat.dev,
                            ino: stat.ino,
                        });
                    match item {
                        Some((stage, meta)) => {
                            let published = stage.publish(
                                if let Some(replaced) = replaced {
                                    replaced
                                } else if matches!(
                                    request.if_exists,
                                    crate::cli::IfExists::Error
                                        | crate::cli::IfExists::ErrorIfDifferent
                                ) {
                                    TargetCondition::Absent
                                } else {
                                    TargetCondition::Any
                                },
                                (None, false, false),
                                None,
                            );
                            SmallCopyFileResult {
                                disposition: SmallCopyDisposition::Copied,
                                repair: None,
                                error: published
                                    .and_then(|published| stage.finish(&meta, 0, published))
                                    .err()
                                    .map(|error| wire_error(&error)),
                            }
                        }
                        None => {
                            let stat = destination.expect("unchanged file has a destination");
                            let repair = if matched_content.is_some() {
                                request.matching_flags & flags::TIMES
                            } else {
                                0
                            } | small_copy_repair(request.flags, &stat, &file.meta);
                            // The owner and group the file is to end with, for
                            // the receiver's check (`flags::OWNERSHIP`).
                            let checked = repair | (request.flags & flags::OWNERSHIP);
                            let disposition = if matched_content.is_some() {
                                SmallCopyDisposition::ContentMatched
                            } else {
                                SmallCopyDisposition::QuickChecked
                            };
                            let outcome = if let Some((target, held)) = matched_content {
                                // Repair metadata through the same file handle
                                // that supplied the matching hash.
                                (|| -> Result<MetadataOutcome> {
                                    let current = held.metadata()?;
                                    require_rooted_named_identity_known(
                                        &target.root,
                                        &target.relative,
                                        &target.label,
                                        &current,
                                        condition,
                                    )?;
                                    let keeping = keep::Keeping {
                                        handle: keep::Handle::Open,
                                        recheck_any: true,
                                        setting: None,
                                    };
                                    keep::keep_existing(
                                        (&target).into(),
                                        &held,
                                        &current,
                                        (&file.meta, checked),
                                        condition,
                                        keeping,
                                    )?
                                    .required()
                                    .map(|file| file.metadata)
                                })()
                                .map_err(|error| wire_error(&error))
                            } else if repair == 0 {
                                Ok(MetadataOutcome::default())
                            } else {
                                match self.destination_relative(&file.path) {
                                    Ok(path) => self
                                        .apply(&[Op::SetFileMetaIfSame {
                                            path,
                                            condition,
                                            meta: file.meta.clone(),
                                            flags: checked,
                                        }])
                                        .pop()
                                        .expect("one metadata result")
                                        .map(|applied| match applied {
                                            Applied::Metadata(outcome) => outcome,
                                            Applied::Done => {
                                                unreachable!("a file repair returns metadata")
                                            }
                                        }),
                                    Err(error) => Err(wire_error(&error)),
                                }
                            };
                            SmallCopyFileResult {
                                disposition,
                                repair: (repair != 0)
                                    .then(|| outcome.as_ref().copied().unwrap_or_default()),
                                error: outcome.err(),
                            }
                        }
                    }
                })
                .collect();
        Ok(Response::SmallFilesCopied(SmallCopyResponse {
            anchor,
            created,
            outcome: SmallCopyOutcome::Published(results),
        }))
    }

    /// Stage one small file as a private sidecar beneath the destination
    /// root, ready to publish: the staging half of `put_small`'s default path.
    fn stage_small_file(
        &mut self,
        path: &[u8],
        copy_id: &CopyId,
        data: &[u8],
        mut meta: Meta,
        mut flags: u8,
        replaced: crate::proto::ScannedDestination,
    ) -> Result<(small_batch::SmallStage, Meta)> {
        let path = self.destination_relative(path)?;
        let rooted = self
            .rooted_destination_target(&path)?
            .context("small copy requires the destination root")?;
        let set_id =
            self.resolve_publication(&rooted, &mut meta, &mut flags, &mut None, replaced)?;
        // Control offers always stage exclusively. Keep their batch-level
        // publication barrier while using the worker's write and metadata path.
        let policy = StagePolicy::new(Sidecar::Stage).mode(staged_file_mode(&meta, flags));
        let mut stage = self.open_small_stage(rooted, copy_id, policy)?;
        stage.replaced = set_id;
        self.write_small_contents(&stage, data, None)?;
        stage.prepare_publication(&meta, flags)?;
        Ok((stage, meta))
    }

    /// Install the exact control-session root delivered during worker
    /// initialization. A same-process TCP worker clones it from the shared
    /// registry; an independent worker claims it with SCM_RIGHTS.
    pub(crate) fn initialize_stream(
        &mut self,
        ticket: &crate::descriptor_broker::DescriptorTicket,
        settings: crate::descriptor_copy::Settings,
    ) -> Result<()> {
        if let Some(original) = &self.stream_ticket {
            anyhow::ensure!(
                original.same_session(ticket),
                "stream worker cannot change endpoint sessions"
            );
        }
        let write = ticket.stream_write()?;
        let file = self.descriptor_session.acquire(ticket)?;
        self.stream_worker = Some(crate::descriptor_copy::FileWorker::new(
            file, write, settings,
        )?);
        self.stream_ticket = Some(ticket.clone());
        Ok(())
    }

    /// Fail if anything this worker wrote for a stream was not kept. The control
    /// connection cannot find that out when it finishes the file: closing this
    /// worker's descriptor can be what is told.
    pub(crate) fn check_stream_writes(&self) -> Result<()> {
        self.stream_worker
            .as_ref()
            .map_or(Ok(()), crate::descriptor_copy::FileWorker::check_writes)
    }

    pub(crate) fn initialize_destination(&mut self, destination: &DestinationRoot) -> Result<()> {
        let directory = self.descriptor_session.acquire(&destination.ticket)?;
        self.install_destination(directory, &destination.request_prefix)
    }

    /// Resolve a batch completely before registering any of it. Each result is
    /// represented by the smallest registration directory that preserves the
    /// operator selection: the selected directory itself, or a selected
    /// leaf's opened parent plus its literal name.
    fn register_source_roots(
        &mut self,
        base: &SourceRootBase,
        selections: &[SourceRootSelection],
        symlink_policy: OperatorSymlinkPolicy,
        shared_workers: usize,
        independent_workers: usize,
    ) -> Result<Vec<RegisteredSourceRoot>> {
        if !self.source_roots.is_empty() {
            bail!("source roots are already registered on this control connection");
        }
        if selections.is_empty() {
            bail!("source registration requires at least one selection");
        }
        if selections.len() > MAX_SOURCE_ROOTS {
            bail!(too_many_sources(selections.len()));
        }
        base.validate()?;
        // A restricted source's pinned selections are already open, and the
        // registry takes their descriptors over.
        let held = self.pinned_sources.as_ref().map_or(0, |pinned| {
            pinned
                .iter()
                .flatten()
                .map(crate::rooted::PinnedPath::open_descriptors)
                .sum()
        });
        require_source_descriptor_capacity(
            selections.len(),
            shared_workers,
            independent_workers,
            held,
        )?;
        // Resolve all of them first. Reading the target of a symlink can change
        // the access time that another of its names is to be copied with.
        let pinned = match self.pinned_sources.take() {
            Some(pinned) => pinned,
            None => {
                let selector = SourceSelections::new(
                    base,
                    self.source_outer_root.as_deref(),
                    symlink_policy,
                    selections,
                )?;
                look_up_each(0..selections.len(), |index| selector.resolve(index))
            }
        };
        let record_symlink_atime = self.inode_preservation.atimes;
        let inspected = look_up_each(pinned, |pinned| -> Result<_> {
            let source = PinnedSource::new(pinned?, record_symlink_atime)?;
            let directory_mode = if source.relative.is_empty() {
                Some(source.directory.metadata()?.mode() & 0o777)
            } else {
                None
            };
            let filesystem = filesystem_hint(source.object.as_ref().unwrap_or(&source.directory));
            Ok((
                (source.directory, source.object),
                (
                    source.relative,
                    source.expected_leaf,
                    filesystem,
                    directory_mode,
                    source.followed_link,
                ),
            ))
        });
        let (handles, registrations): (Vec<_>, Vec<_>) = inspected
            .into_iter()
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let tickets = self.descriptor_session.register_source_handles(handles)?;
        let registered: Vec<_> = tickets
            .into_iter()
            .zip(registrations)
            .map(|((ticket, leaf_ticket), registration)| {
                let (relative, expected_leaf, filesystem, directory_mode, followed_link) =
                    registration;
                let selection = RegisteredPath::new(ticket.root_id(), relative)?;
                Ok(RegisteredSourceRoot {
                    filesystem,
                    ticket,
                    leaf_ticket,
                    selection,
                    expected_leaf,
                    directory_mode,
                    followed_link,
                })
            })
            .collect::<Result<_>>()?;
        self.initialize_source_capabilities(&registered, false)?;
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE",
            "SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE",
            "source-registration-ready",
        )?;
        Ok(registered)
    }

    /// Acquire every registered source root before acknowledging worker
    /// readiness. Local and same-process TCP workers share what registration
    /// opened; fresh SSH workers claim while still single-threaded.
    /// Build the new table off to the side so a bad ticket cannot leave a
    /// partially initialized worker.
    pub(crate) fn initialize_sources(&mut self, sources: &[RegisteredSourceRoot]) -> Result<()> {
        self.one_of_readers = true;
        self.initialize_source_capabilities(sources, false)
    }

    /// Install the source half of a same-machine copy worker. These tickets
    /// intentionally belong to the source endpoint session rather than this
    /// destination endpoint, so claim their exact descriptors from that
    /// session's private broker during worker initialization.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn initialize_copy_sources(
        &mut self,
        sources: &[RegisteredSourceRoot],
    ) -> Result<()> {
        #[cfg(debug_assertions)]
        reject_copy_source_claim_for_test()?;
        if self.destination_root.is_none() {
            bail!("local copy sources require a registered destination root");
        }
        self.initialize_source_capabilities(sources, true)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(crate) fn initialize_copy_sources(
        &mut self,
        _sources: &[RegisteredSourceRoot],
    ) -> Result<()> {
        bail!("same-machine local copy capabilities require Linux or macOS")
    }

    fn initialize_source_capabilities(
        &mut self,
        sources: &[RegisteredSourceRoot],
        claim_foreign_session: bool,
    ) -> Result<()> {
        if sources.is_empty() {
            bail!("source worker requires at least one registered root");
        }
        if sources.len() > MAX_SOURCE_ROOTS {
            bail!(too_many_sources(sources.len()));
        }
        let endpoint_ticket = &sources[0].ticket;
        let mut ids = HashSet::with_capacity(sources.len());
        let mut tickets = Vec::with_capacity(sources.len() * 2);
        for source in sources {
            source.validate()?;
            if !source.ticket.same_session(endpoint_ticket) {
                bail!("source roots belong to different endpoint sessions");
            }
            let id = source.selection.root();
            if !ids.insert(id) {
                bail!(
                    "source worker received duplicate registered root {}",
                    id.get()
                );
            }
            tickets.push(&source.ticket);
            if let (Some(ticket), Some(_)) = (&source.leaf_ticket, &source.expected_leaf) {
                tickets.push(ticket);
            }
        }
        // Others wait, since they need the same. Once its own session is
        // closed, a process shares nothing. Until then it also shares what it
        // claimed from another process's, which its connections hold anyway,
        // but only with those that may claim from there.
        let shared = self.descriptor_session.sources.clone();
        let mut shared = shared.0.lock().unwrap_or_else(|e| e.into_inner());
        let shares = !self.descriptor_session.is_closed();
        if let Some((ticket, foreign, roots)) = shared.as_ref().filter(|_| shares) {
            let serves = |source: &RegisteredSourceRoot| {
                let handle = roots.get(&source.selection.root());
                handle.is_some_and(|handle| handle.serves(source))
            };
            if *foreign == claim_foreign_session
                && ticket.same_session(endpoint_ticket)
                && roots.len() == sources.len()
                && sources.iter().all(serves)
            {
                self.source_roots = roots.clone();
                return Ok(());
            }
        }
        // Claim every descriptor at once: over one broker connection when
        // they belong to another process's session, rather than a
        // connection (and a broker thread) for each.
        let mut descriptors = if claim_foreign_session {
            acquire_descriptors(&tickets)?
        } else {
            self.descriptor_session.acquire_many(&tickets)?
        }
        .into_iter();
        let mut claimed = Vec::with_capacity(sources.len());
        for source in sources {
            let mut acquire = || {
                descriptors
                    .next()
                    .context("descriptor broker returned too few source descriptors")
            };
            let directory = acquire()?;
            let object = match (&source.leaf_ticket, &source.expected_leaf) {
                (Some(_), Some(_)) => Some(acquire()?),
                _ => None,
            };
            claimed.push((source, directory, object));
        }
        type Claimed<'a> = (&'a RegisteredSourceRoot, File, Option<File>);
        let open = |(source, directory, object): Claimed<'_>| {
            let root = Arc::new(Root::from_directory(directory)?);
            let leaf_object = match (object, &source.expected_leaf) {
                (Some(object), Some(expected)) => {
                    let metadata = root_metadata_from_std(
                        &object
                            .metadata()
                            .context("inspect registered exact source object")?,
                    )?;
                    require_source_leaf_identity(expected, metadata)?;
                    match (metadata.is_symlink(), expected.symlink_target.as_ref()) {
                        (true, Some(expected_target)) => {
                            let target = read_open_symlink(&object)?.context(
                                "this platform cannot validate a registered source symlink through its pinned object (macOS 13 or newer is required on Darwin)",
                            )?;
                            if &target != expected_target {
                                bail!("registered source symlink target does not match its pinned capability");
                            }
                        }
                        (true, None) => {
                            bail!("registered source symlink capability is missing its target")
                        }
                        (false, Some(_)) => {
                            bail!("registered non-symlink source carries a symlink target")
                        }
                        (false, None) => {}
                    }
                    Some(object)
                }
                (None, Some(expected)) if expected.file_type == crate::sys::MODE_FIFO => {
                    // Platforms without an inert FIFO descriptor retain its
                    // parent and observed identity, never a stream reader.
                    let metadata =
                        root.metadata(&RelativePath::new(source.selection.relative())?)?;
                    require_source_leaf_identity(expected, metadata)?;
                    None
                }
                (None, None) => None,
                _ => bail!("source root leaf selection and object ticket disagree"),
            };
            let handle = SourceRootHandle {
                root,
                _leaf_object: leaf_object.map(Arc::new),
                selection: source.selection.relative().to_vec(),
                expected_leaf: source.expected_leaf.clone(),
            };
            Ok((source.selection.root(), handle))
        };
        let opened: Vec<Result<_>> = if self.shares_lookups || claim_foreign_session {
            look_up_each(claimed, open)
        } else {
            claimed.into_iter().map(open).collect()
        };
        let roots: SourceRoots = Arc::new(opened.into_iter().collect::<Result<_>>()?);
        *shared = shares.then(|| {
            let ticket = endpoint_ticket.clone();
            (ticket, claim_foreign_session, roots.clone())
        });
        self.source_roots = roots;
        Ok(())
    }

    #[cfg(test)]
    fn source_root_identity(&self, id: RegisteredRootId) -> Option<RootIdentity> {
        self.source_roots
            .get(&id)
            .map(|source| source.root.identity())
    }

    fn registered_source_handle(&self, source: &RegisteredPath) -> Result<&SourceRootHandle> {
        let handle = self
            .source_roots
            .get(&source.root())
            .with_context(|| format!("unknown registered source root {}", source.root().get()))?;
        if !handle.selection.is_empty() && source.relative() != handle.selection {
            bail!("registered source leaf does not authorize the requested path");
        }
        Ok(handle)
    }

    fn registered_source_target(&self, source: &RegisteredPath) -> Result<RegisteredSourceTarget> {
        let handle = self.registered_source_handle(source)?;
        Ok(RegisteredSourceTarget {
            root: handle.root.clone(),
            relative: RelativePath::new(source.relative())?,
            expected_leaf: handle.expected_leaf.clone(),
            leaf_object: handle._leaf_object.clone(),
        })
    }

    /// Resolve a source scan to its retained root. Once source roots exist,
    /// a scan must carry a registered source reference.
    pub(crate) fn source_scan_root(
        &self,
        source: Option<&RegisteredPath>,
    ) -> Result<Option<SourceScanRoot>> {
        if self.destination_root.is_some() {
            if source.is_some() {
                bail!("source scan is not valid on a destination worker");
            }
            return Ok(None);
        }
        if let Some(source) = source {
            let target = self.registered_source_target(source)?;
            return Ok(Some(SourceScanRoot {
                root: target.root,
                relative: source.relative().to_vec(),
                expected_leaf: target.expected_leaf,
            }));
        }
        if self.source_roots.is_empty() {
            return Ok(None);
        }
        bail!("source scan omitted its registered source reference")
    }

    /// The sources this session registered, in their order, and what they are.
    pub(crate) fn registered_sources(&self) -> Result<Vec<(RegisteredPath, Kind)>> {
        let mut sources: Vec<_> = self.source_roots.iter().collect();
        sources.sort_unstable_by_key(|(root, _)| root.get());
        let source = |(&root, handle): (&_, &SourceRootHandle)| {
            let leaf = handle.expected_leaf.as_ref();
            let kind = leaf.map_or(Kind::Dir, |leaf| entry_kind(leaf.file_type));
            Ok((RegisteredPath::new(root, handle.selection.clone())?, kind))
        };
        sources.into_iter().map(source).collect()
    }

    /// Look several roots up together, to scan them in order.
    pub(crate) fn named_roots(
        &self,
        roots: Vec<crate::proto::ScanRoot>,
        left_out: crate::scan::LeftOut<'_>,
        batches: crate::scan::Batching,
        in_advance: bool,
    ) -> Result<crate::scan::NamedRoots> {
        let resolve = |(path, source): crate::proto::ScanRoot| {
            let scan = match &source {
                Some(_) => self.source_scan_root(source.as_ref())?,
                None => {
                    let found = self.destination_scan_root(&path)?;
                    found.map(|(root, relative)| SourceScanRoot {
                        root,
                        relative,
                        expected_leaf: None,
                    })
                }
            };
            let scan = scan.context("neither a registered source nor in the destination")?;
            Ok(((path, source), scan))
        };
        let roots = roots.into_iter().map(resolve).collect::<Result<_>>()?;
        crate::scan::NamedRoots::look_up(roots, left_out, batches, in_advance)
    }

    /// A destination mutation needs an authority before it may touch the
    /// filesystem: the directory a control connection registered with
    /// `AnchorDestination`, the registered root a destination worker was
    /// initialized with, or the root a command-restricted receiver installs
    /// from its grant. Until one of those exists, a request naming an
    /// arbitrary pathname is refused.
    pub(crate) fn validate_destination_session_request(&self, request: &Request) -> Result<()> {
        if self.destination_root.is_some() {
            return Ok(());
        }
        if matches!(
            request,
            Request::Apply { .. }
                | Request::WidenDirectories { .. }
                | Request::Prepare { .. }
                | Request::SeedBasis { .. }
                | Request::StageBasis { .. }
                | Request::ReuseComparedRange { .. }
                | Request::FinishBasis { .. }
                | Request::TrySnapshots { .. }
                | Request::PublishSnapshots(_)
                | Request::WriteRange { .. }
                | Request::WriteSparseRange { .. }
                | Request::Finalize { .. }
                | Request::PutSmallBatch(_)
                | Request::HashExistingBatch { .. }
                | Request::PatchSmallBatch(_)
                | Request::PatchBegin { .. }
                | Request::CopyLocal { .. }
        ) {
            bail!("{UNROOTED_MUTATION}");
        }
        Ok(())
    }

    /// Resolve one source-content request. A destination worker must never
    /// service source-only read families, and a confined source session never
    /// treats an omitted registered reference as pathname authority.
    fn source_content_target(
        &self,
        source: Option<&RegisteredPath>,
    ) -> Result<Option<(RegisteredRootId, RegisteredSourceTarget)>> {
        if self.destination_root.is_some() {
            bail!("source content request is not valid on a destination worker");
        }
        if let Some(source) = source {
            let target = self.registered_source_target(source)?;
            return Ok(Some((source.root(), target)));
        }
        if self.source_roots.is_empty() {
            return Ok(None);
        }
        bail!("source content request omitted its registered source reference")
    }

    /// A destination worker rooted at `directory`, whose requests name files
    /// by their paths there, for other modules' tests.
    #[cfg(test)]
    pub(crate) fn test_destination(directory: &Path) -> Self {
        let mut ops = Self::new();
        ops.install_destination(
            File::open(directory).unwrap(),
            directory.as_os_str().as_bytes(),
        )
        .unwrap();
        ops
    }

    /// A command-restricted receiver's session rooted at `directory`, whose
    /// requests name files by their paths there, for other modules' tests.
    #[cfg(test)]
    pub(crate) fn test_restricted(directory: &Path) -> Self {
        let mut ops = Self::new();
        ops.install_restricted_destination(
            Arc::new(Root::open(directory).unwrap()),
            directory.as_os_str().as_bytes(),
        );
        ops
    }

    fn install_destination(&mut self, directory: File, request_prefix: &[u8]) -> Result<()> {
        let root = Arc::new(Root::from_directory(directory)?);
        self.install_destination_root(root, request_prefix);
        Ok(())
    }

    fn install_destination_root(&mut self, root: Arc<Root>, request_prefix: &[u8]) {
        self.fds.clear();
        self.fd_order.clear();
        self.held_basis.take();
        self.destination_prefix = Some(request_prefix.to_vec());
        self.destination_root = Some(root);
        #[cfg(target_os = "linux")]
        self.listing_requests.clear();
    }

    /// Serve a command-restricted receiver's copy: `root`, which its
    /// authority opened once for the whole copy, is the destination root of
    /// every connection, named in requests by `request_prefix`. Missing
    /// directories are never created on the way to a path: each directory
    /// this session creates passes the authority.
    /// Whether this session serves a command-restricted receiver's copy
    /// (`install_restricted_destination`).
    fn restricted_destination(&self) -> bool {
        !self.create_missing_parents
    }

    pub(crate) fn install_restricted_destination(
        &mut self,
        root: Arc<Root>,
        request_prefix: &[u8],
    ) {
        self.install_destination_root(root, request_prefix);
        self.create_missing_parents = false;
    }

    fn destination_filesystem_info(
        &self,
        check_empty: bool,
        target: Option<&DestinationFilesystemTarget>,
    ) -> Result<DestinationFilesystemInfo> {
        let target_directory = if let Some(target) = target {
            // Beneath an installed root a target may be any directory there;
            // a restricted receiver's authority names the destination it
            // approved. Before one, it is a child of the selected directory.
            let directory = if let Some(base) = &self.destination_root {
                base.open_directory(&RelativePath::new(&target.relative_path)?)?
            } else {
                if target.relative_path.is_empty()
                    || target.relative_path.contains(&0)
                    || target.relative_path.contains(&b'/')
                    || matches!(target.relative_path.as_slice(), b"." | b"..")
                {
                    bail!("destination filesystem target is not one relative path component");
                }
                let selection = self
                    .operator_selection
                    .as_ref()
                    .context("destination directory has not been selected")?;
                open_operator_directory_at(&selection.directory, &target.relative_path)?
            };
            let metadata = directory.metadata()?;
            if (metadata.dev(), metadata.ino()) != (target.dev, target.ino) {
                bail!("destination filesystem target changed while inspecting capacity");
            }
            Some(directory)
        } else {
            None
        };
        let directory = if let Some(directory) = target_directory {
            directory
        } else if let Some(directory) = &self.destination_root {
            directory.open_directory(&RelativePath::new(b"")?)?
        } else {
            let selection = self
                .operator_selection
                .as_ref()
                .context("destination directory has not been selected")?;
            selection
                .directory
                .try_clone()
                .context("duplicate selected destination directory")?
        };
        let metadata = directory.metadata()?;
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(directory.as_raw_fd(), stats.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error()).context("inspect destination filesystem");
        }
        let stats = unsafe { stats.assume_init() };
        let fragment_size = if stats.f_frsize == 0 {
            statvfs_counter(stats.f_bsize)
        } else {
            statvfs_counter(stats.f_frsize)
        };
        let blocks_available = statvfs_counter(stats.f_bavail);
        let files = statvfs_counter(stats.f_files);
        let files_available = statvfs_counter(stats.f_favail);
        let available_bytes = blocks_available.saturating_mul(fragment_size);
        let available_inodes = (files != 0 && files_available <= files).then_some(files_available);
        #[cfg(target_os = "macos")]
        let available_inodes = available_inodes.and_then(|available| {
            // macOS exFAT reports f_files=1 and f_favail=0 even while new
            // files can be created. That is unavailable inode accounting,
            // not exhaustion. Keep zero authoritative on other filesystems.
            (!crate::rooted::filesystem_is(&directory, b"exfat").ok()?).then_some(available)
        });
        #[cfg(debug_assertions)]
        let available_bytes = match std::env::var_os("SYQ_TEST_AVAILABLE_BYTES") {
            Some(value) => value
                .to_string_lossy()
                .parse()
                .context("parse SYQ_TEST_AVAILABLE_BYTES")?,
            None => available_bytes,
        };
        #[cfg(debug_assertions)]
        let available_inodes = match std::env::var_os("SYQ_TEST_AVAILABLE_INODES") {
            Some(value) => Some(
                value
                    .to_string_lossy()
                    .parse()
                    .context("parse SYQ_TEST_AVAILABLE_INODES")?,
            ),
            None => available_inodes,
        };
        let empty = check_empty
            .then(|| Self::selected_directory_empty(&directory))
            .flatten();
        // A restricted receiver that found the directory it writes into
        // empty knows that nothing beneath it was there. Without a target,
        // that directory is the root it holds, as a destination reached
        // through links is.
        if let (Some(true), Some(root), Some(lookups)) = (
            empty,
            &self.destination_root,
            self.planning_lookups.as_deref(),
        ) {
            let relative = target.map_or(&[][..], |target| target.relative_path.as_slice());
            lookups.record_empty(root, relative, &directory);
        }
        let profile = fs_caps::profile(&directory);
        Ok(DestinationFilesystemInfo {
            filesystem: filesystem_hint(&directory),
            device: metadata.dev(),
            available_bytes,
            available_inodes,
            empty,
            network: on_network_file_system(&directory, metadata.dev()),
            link_counts_trusted: profile.link_counts_trusted,
            // FAT has no hard links.
            inode_numbers_trusted: profile.link_counts_trusted && profile.hard_links,
        })
    }

    /// Look at what the operator's directory at `path` holds, or whether it
    /// holds `name`. An error if anything else is there, or if links on the
    /// way are refused. `name` itself is not followed.
    pub(crate) fn look_in_operator_directory(
        path: &[u8],
        name: Option<&[u8]>,
        symlink_policy: OperatorSymlinkPolicy,
    ) -> Result<FoundThere> {
        let (selection, _) = select_operator_directory(path, true, symlink_policy)?;
        if !selection.missing.is_empty() {
            return Ok(FoundThere::NoDirectory);
        }
        let directory = selection.directory;
        let empty = match name {
            Some(name) => {
                let name = RelativePath::new(name)?;
                anyhow::ensure!(!name.is_empty(), "no name");
                let found = Root::from_directory(directory)?.metadata_optional(&name)?;
                found.is_none()
            }
            None => {
                Self::selected_directory_empty(&directory).context("read the selected directory")?
            }
        };
        Ok(match empty {
            true => FoundThere::Nothing,
            false => FoundThere::Something,
        })
    }

    /// Inspect emptiness through the retained directory itself. The result can
    /// become stale like every unlocked capacity preflight observation, but a
    /// namespace replacement cannot redirect the read outside the capability.
    fn selected_directory_empty(directory: &File) -> Option<bool> {
        let root = Root::from_directory(directory.try_clone().ok()?).ok()?;
        root.open_directory_is_empty(directory).ok()
    }

    fn destination_relative(&self, path: &[u8]) -> Result<PathBytes> {
        let Some(prefix) = self.destination_prefix.as_deref() else {
            return Ok(path.to_vec());
        };
        destination_relative_to(prefix, path)
    }

    /// The root a scan's inode metadata is read beneath: a destination
    /// scan's root as the installed destination root names it, or the root
    /// as requested.
    pub(crate) fn scan_metadata_root(
        &self,
        root: &[u8],
        source: Option<&RegisteredPath>,
    ) -> Result<PathBytes> {
        if source.is_none() && self.destination_root.is_some() {
            self.destination_relative(root)
        } else {
            Ok(root.to_vec())
        }
    }

    fn destination_full(&self, relative: &[u8]) -> PathBytes {
        let prefix = self
            .destination_prefix
            .as_deref()
            .expect("relative response requires an active destination root");
        join(prefix, relative)
    }

    fn logical_destination_path(&self, relative: &Path) -> PathBuf {
        if self.destination_prefix.is_some() {
            PathBuf::from(OsStr::from_bytes(
                &self.destination_full(relative.as_os_str().as_bytes()),
            ))
        } else {
            relative.to_path_buf()
        }
    }

    /// The authority this session's destination requests resolve under.
    fn destination_scope(&self) -> apply::DestinationScope<'_> {
        apply::DestinationScope {
            root: self.destination_root.as_ref(),
            prefix: self.destination_prefix.as_deref(),
            create_missing_parents: self.create_missing_parents,
        }
    }

    fn rooted_destination_target(&self, path: &[u8]) -> Result<Option<RootedTarget>> {
        if self.destination_root.is_none() {
            return Ok(None);
        }
        apply::DestinationScope {
            // The plan/apply phase owns directory creation. Regular-file
            // requests must not silently expand either a registered root or a
            // signed receiver's mutation authority.
            create_missing_parents: false,
            ..self.destination_scope()
        }
        .target(path)
        .map(Some)
    }

    /// Resolve the authority a destination mutation acts under.
    fn destination_mutation_target(&self, path: &[u8]) -> Result<RootedTarget> {
        let Some(target) = self.rooted_destination_target(path)? else {
            bail!("{UNROOTED_MUTATION}");
        };
        Ok(target)
    }

    fn map_request(&self, req: &mut Request) -> Result<()> {
        if self.destination_prefix.is_none() {
            return Ok(());
        }
        let map = |path: &mut PathBytes| -> Result<()> {
            *path = self.destination_relative(path)?;
            Ok(())
        };
        match req {
            Request::DescriptorCopy(_) | Request::BindStream(_) => {
                bail!("descriptor copies require a separate unrestricted control session")
            }
            Request::ApplyAfterFiles { .. } | Request::Applies(_) => {
                bail!("it is an `Apply` by the time it is run")
            }
            Request::Scans { .. } | Request::ScanRegistered { .. } => {
                bail!("a scan is mapped as a single one of a known source")
            }
            Request::Scan { root, .. } | Request::NewFileOwner { path: root, .. } => map(root)?,
            Request::StatMany { paths, .. }
            | Request::PruneLookup { paths }
            | Request::JudgeNames { paths, .. } => {
                for path in paths {
                    map(path)?;
                }
            }
            Request::PlanBatch {
                directories,
                others,
                ..
            } => {
                for path in directories.iter_mut().chain(others) {
                    map(path)?;
                }
            }
            Request::WidenDirectories { directories, .. } => {
                for (path, _) in directories {
                    map(path)?;
                }
            }
            Request::Apply { ops } => {
                for op in ops {
                    if let Op::Hardlink { source, .. } = op {
                        map(source)?;
                    }
                    let path = match op {
                        Op::Mkdir { path, .. }
                        | Op::Symlink { path, .. }
                        | Op::Mknod { path, .. }
                        | Op::Hardlink { path, .. }
                        | Op::SetMeta { path, .. }
                        | Op::SetFileMetaIfSame { path, .. }
                        | Op::Remove { path }
                        | Op::Rmdir { path }
                        | Op::Unlink { path } => path,
                    };
                    map(path)?;
                }
            }
            Request::Prepare { path, .. }
            | Request::HashAndHold { path, .. }
            | Request::FinishBasis { path, .. }
            | Request::SeedBasis { path, .. }
            | Request::StageBasis { path, .. }
            | Request::ReuseComparedRange { path, .. }
            | Request::HashWindow { path, .. }
            | Request::HashBlocks { path, .. }
            | Request::WriteRange { path, .. }
            | Request::WriteSparseRange { path, .. }
            | Request::Finalize { path, .. }
            | Request::FileHash { path, .. }
            | Request::ValidateDigest { path, .. }
            | Request::Canonicalize { path } => map(path)?,
            Request::ReadRange { path, .. } | Request::ReadComparedRange { path, .. } => map(path)?,
            Request::CopyLocal { dst, .. } => map(dst)?,
            Request::ReadSmallBatch(reads) => {
                for read in reads {
                    map(&mut read.path)?;
                }
            }
            Request::ReadDifferingBatch { reads, .. }
            | Request::ReadCompactDifferingBatch { reads, .. } => {
                for read in reads {
                    map(&mut read.path)?;
                }
            }
            Request::PatchSmallBatch(patches) => {
                for patch in patches {
                    map(&mut patch.path)?;
                }
            }
            Request::PatchBegin { patch, .. } => map(&mut patch.path)?,
            Request::HashExistingBatch { files, .. } => {
                for file in files {
                    map(&mut file.path)?;
                }
            }
            Request::FileHashBatch(files) => {
                for file in files {
                    map(&mut file.path)?;
                }
            }
            Request::TrySnapshots { files, .. } => {
                for file in files {
                    map(&mut file.path)?;
                }
            }
            Request::PublishSnapshots(links) => {
                for link in links {
                    map(&mut link.path)?;
                }
            }
            Request::PutSmallBatch(puts) => {
                for put in puts {
                    map(&mut put.path)?;
                }
            }
            Request::ValidateDigestBatch(files) => {
                for (path, _) in files {
                    map(path)?;
                }
            }
            Request::ConfigureHashing(_)
            | Request::ConfigureTransferHashing(_)
            | Request::Hello { .. }
            | Request::TcpListen { .. }
            | Request::UdpListen { .. }
            | Request::ListDir { .. }
            | Request::NativeMap(_)
            | Request::NativeFind(_)
            | Request::ReadTree(_)
            | Request::TreeWants(_)
            | Request::NativeRemove { .. }
            | Request::NativeRemoveListing(_)
            | Request::NativeRemoveListed { .. }
            | Request::CheckOperatorDirectory { .. }
            | Request::CheckOperatorDirectoryAncestry { .. }
            | Request::PrepareDestinationPath { .. }
            | Request::RestoreDestinationPath
            | Request::RegisterSourceRoots { .. }
            | Request::RegisterSnapshots(_)
            | Request::CreateOperatorDirectory { .. }
            | Request::AnchorDestination { .. }
            | Request::PrepareDestination { .. }
            | Request::DestinationFilesystemInfo { .. }
            | Request::TransportStats
            | Request::ReceiverUser
            | Request::DestinationResults { .. }
            | Request::FinishDestinationResults
            | Request::Shutdown
            | Request::PrepareSmallFiles(_)
            | Request::CopySmallFiles(_)
            | Request::ReadStream(_)
            | Request::WriteStreamFence
            | Request::GaveUp(_)
            | Request::IsFar
            | Request::ShrinkReadStream { .. }
            | Request::MappingChunk { .. }
            | Request::ConfigurePreservation { .. }
            | Request::CreateSendBudget { .. }
            | Request::Pace { .. }
            | Request::PatchData { .. }
            | Request::PatchEnd { .. }
            | Request::SnapshotNotices
            | Request::StopReadStream => {}
        }
        Ok(())
    }

    fn completion_entries(
        directory: &[u8],
        confined_root: Option<&[u8]>,
        prefix: &[u8],
        requested_limit: u16,
        symlink_policy: OperatorSymlinkPolicy,
        detailed: bool,
        follow_final_symlinks: bool,
    ) -> Result<Response> {
        const MAX_COMPLETION_ENTRIES: usize = 1_000;
        let (entries, truncated) = list_completion_directory(
            directory,
            confined_root,
            prefix,
            usize::from(requested_limit).min(MAX_COMPLETION_ENTRIES),
            symlink_policy,
            follow_final_symlinks,
            false,
            false,
        )?;
        if detailed {
            let details = crate::completion_details::describe(&resolve(directory), &entries);
            Ok(Response::DetailedDirectoryEntries {
                entries,
                details,
                truncated,
            })
        } else {
            Ok(Response::DirectoryEntries { entries, truncated })
        }
    }

    /// Return the retained destination capability and a strict path beneath it
    /// when this connection has adopted a destination root. Callers must use
    /// this instead of resolving the rebased spelling through process cwd.
    pub(crate) fn destination_scan_root(
        &self,
        requested: &[u8],
    ) -> Result<Option<(Arc<Root>, PathBytes)>> {
        let Some(root) = &self.destination_root else {
            return Ok(None);
        };
        let relative = self.destination_relative(requested)?;
        RelativePath::new(&relative)?;
        Ok(Some((root.clone(), relative)))
    }

    /// Close the oldest cached descriptor if the cache is full, before
    /// another is opened for it.
    fn make_cache_room(&mut self) {
        if self.fds.len() + self.snapshot_links.len() >= FD_CACHE_MAX {
            let victim = self.fd_order.remove(0);
            self.fds.remove(&victim);
        }
    }

    fn cache_source_path(&mut self, p: &Path, attempt: u32) -> Result<FdKey> {
        let key = FdKey {
            location: FileLocation::Path(p.to_path_buf()),
            attempt,
            private: false,
        };
        if !self.fds.contains_key(&key) {
            self.make_cache_room();
            let f = open_existing_regular(p, false)?;
            crate::inode_metadata::prepare_read(&f, self.inode_preservation.open_noatime);
            self.fds.insert(key.clone(), CachedFile::new(f));
            self.fd_order.push(key.clone());
        }
        Ok(key)
    }

    fn cache_entry(
        &mut self,
        location: FileLocation,
        attempt: u32,
        private: bool,
        entry: CachedFile,
    ) {
        self.uncache_location(&location);
        self.make_cache_room();
        let key = FdKey {
            location,
            attempt,
            private,
        };
        self.fds.insert(key.clone(), entry);
        self.fd_order.push(key);
    }

    fn cached_clone(
        &self,
        location: FileLocation,
        attempt: u32,
        private: bool,
    ) -> io::Result<Option<crate::write_gate::HeldFile>> {
        let key = FdKey {
            location,
            attempt,
            private,
        };
        self.fds
            .get(&key)
            .map(|file| file.file().try_clone())
            .transpose()
    }

    /// Close what this connection caches for a file. What the close of a file
    /// it wrote reports stays with that file (`HeldFile`).
    fn uncache_rooted(&mut self, root: &Root, relative: &RelativePath) {
        self.uncache_location(&FileLocation::Rooted {
            root: root.identity(),
            relative: relative.clone(),
        });
    }

    fn uncache_location(&mut self, location: &FileLocation) -> Option<CachedFile> {
        let mut removed = None;
        self.fd_order.retain(|key| {
            if &key.location == location {
                removed = self.fds.remove(key).or(removed.take());
                false
            } else {
                true
            }
        });
        removed
    }

    /// The descriptor this connection writes the file held for `held`
    /// through (`stages`), and that file's name: one this connection opened
    /// at `relative`, or a duplicate of the held one. A file the receiver
    /// does not hold is refused, whatever the name now holds.
    fn cached_held(
        &mut self,
        label: &Path,
        held: stages::For<'_>,
        relative: &RelativePath,
        attempt: u32,
    ) -> Result<(&CachedFile, RelativePath)> {
        let key = |relative: &RelativePath| FdKey {
            location: FileLocation::Rooted {
                root: held.root.identity(),
                relative: relative.clone(),
            },
            attempt,
            private: !held.inplace,
        };
        let mut found = relative.clone();
        if !self.fds.contains_key(&key(relative)) {
            let got = stages::get(held)?.ok_or_else(|| stages::not_held(label))?;
            if !self.fds.contains_key(&key(&got.relative)) {
                self.make_cache_room();
                self.fds
                    .insert(key(&got.relative), CachedFile::held(got.file, got.declared));
                self.fd_order.push(key(&got.relative));
            }
            found = got.relative;
        }
        Ok((self.fds.get(&key(&found)).unwrap(), found))
    }

    fn cache_registered_source(
        &mut self,
        root_id: RegisteredRootId,
        relative_bytes: &[u8],
        target: &RegisteredSourceTarget,
        attempt: u32,
    ) -> Result<FdKey> {
        let key = FdKey {
            location: FileLocation::RegisteredSource {
                root: root_id,
                relative: relative_bytes.to_vec(),
            },
            attempt,
            private: false,
        };
        if !self.fds.contains_key(&key) {
            self.make_cache_room();
            self.fds.insert(
                key.clone(),
                CachedFile::new(open_registered_source(
                    target,
                    self.inode_preservation.open_noatime,
                )?),
            );
            self.fd_order.push(key.clone());
        }
        Ok(key)
    }

    /// Batches are statted on several threads: on network filesystems each
    /// lstat is a round trip and the planner would otherwise starve the workers.
    pub fn stat_many(&mut self, paths: &[PathBytes], follow: bool) -> Vec<Option<Entry>> {
        self.stat_many_in(Parallelism::PoolForLookups, paths, follow)
    }

    /// `stat_many` without following symlinks, on threads that end before it
    /// returns ([`Parallelism::Scoped`]): for a restricted receiver's
    /// admission, which runs before the receiver confines itself.
    pub(crate) fn stat_many_scoped(&mut self, paths: &[PathBytes]) -> Vec<Option<Entry>> {
        self.stat_many_in(Parallelism::Scoped, paths, false)
    }

    fn stat_many_in(
        &mut self,
        parallelism: Parallelism,
        paths: &[PathBytes],
        follow: bool,
    ) -> Vec<Option<Entry>> {
        if let Some(root) = self.destination_root.clone() {
            if follow {
                return vec![None; paths.len()];
            }
            #[cfg(target_os = "linux")]
            list_nfs_directories_before_stats(
                &root,
                paths,
                &mut self.listing_requests,
                parallelism,
            );
            let minimum =
                self.destination_parallel_minimum(paths.len(), paths.iter().map(Vec::as_slice));
            let lookups = self.planning_lookups.as_deref();
            return parallel_map_init_in(
                parallelism,
                minimum,
                paths,
                || None,
                |parent, path| match lookups {
                    Some(lookups) => lookups.look_up(&root, parent, path),
                    None => stat_with_parent(&root, parent, path),
                },
            );
        }
        parallel_map_init_in(
            parallelism,
            PAR_MIN,
            paths,
            || (),
            |_, p| {
                let full = resolve(p);
                let md = if follow {
                    fs::metadata(&full)
                } else {
                    fs::symlink_metadata(&full)
                };
                md.ok().map(|md| entry_from_meta(Vec::new(), &full, &md))
            },
        )
    }

    fn prune_lookup(&mut self, paths: &[PathBytes]) -> Result<Vec<Option<Entry>>> {
        // An anchored destination takes the ordinary lookups' fast path: NFS
        // directories listed first, and each parent opened once for its
        // names. Only a missing entry still reads as absent.
        if let Some(root) = self
            .destination_root
            .clone()
            .filter(|_| !paths.iter().any(|path| path.starts_with(b"/")))
        {
            #[cfg(target_os = "linux")]
            list_nfs_directories_before_stats(
                &root,
                paths,
                &mut self.listing_requests,
                Parallelism::Pool,
            );
            let minimum =
                self.destination_parallel_minimum(paths.len(), paths.iter().map(Vec::as_slice));
            return parallel_map_init_in(
                Parallelism::PoolForLookups,
                minimum,
                paths,
                || None,
                |parent, path| {
                    strict_stat_with_parent(&root, parent, path)
                        .with_context(|| format!("inspect {}", resolve(path).display()))
                },
            )
            .into_iter()
            .collect();
        }
        let minimum =
            self.destination_parallel_minimum(paths.len(), paths.iter().map(Vec::as_slice));
        look_up_from(minimum, paths, |path| {
            // Resolve authority before classifying missing paths. An invalid
            // root must never be mistaken for a missing child.
            let target = self.rooted_destination_target(path)?;
            let result: Result<Entry> = (|| {
                if let Some(target) = target {
                    let metadata = target.root.metadata(&target.relative)?;
                    rooted_entry(&target.root, &target.relative, Vec::new(), metadata)
                } else {
                    let path = resolve(path);
                    let metadata = fs::symlink_metadata(&path)?;
                    Ok(entry_from_meta(Vec::new(), &path, &metadata))
                }
            })();
            match result {
                Ok(entry) => Ok(Some(entry)),
                Err(error)
                    if error.downcast_ref::<io::Error>().is_some_and(|error| {
                        matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR))
                    }) =>
                {
                    Ok(None)
                }
                // Callers name the purpose (pruning, --copy-if, the root check).
                Err(error) => {
                    Err(error).with_context(|| format!("inspect {}", resolve(path).display()))
                }
            }
        })
        .into_iter()
        .collect()
    }

    fn stat_many_unadorned_request(
        &mut self,
        paths: &[PathBytes],
        sources: Option<&[RegisteredPath]>,
        follow: bool,
        read_here: bool,
    ) -> Result<Vec<Option<Entry>>> {
        if let Some(sources) = sources {
            if self.destination_root.is_some() {
                bail!("source stat is not valid on a destination worker");
            }
            if sources.len() != paths.len() {
                bail!("source stat capability count does not match path count");
            }
            // Validate capability authority eagerly. RegisteredPath construction
            // and deserialization guarantee valid relative path bytes.
            let mut targets = sources
                .iter()
                .enumerate()
                .map(|(index, source)| {
                    let handle = self.registered_source_handle(source)?;
                    let parent = source
                        .relative()
                        .rsplitn(2, |b| *b == b'/')
                        .nth(1)
                        .unwrap_or(b"");
                    Ok(((source.root().get(), parent), index, source, handle))
                })
                .collect::<Result<Vec<_>>>()?;
            // Group only metadata lookups; data-job scheduling stays unchanged.
            targets.sort_unstable_by_key(|(key, ..)| *key);
            // `follow` describes the legacy pathname request. A registered
            // selection has already applied the operator-root policy, and no
            // descendant component gains symlink-traversal authority here.
            // Sources this thread has just read, one at a time, are statted
            // on it too. Every worker rechecks its batches at once, so the
            // pool's threads would mostly look for work, at several times the
            // cost of the stats: a file just read usually still has its
            // attributes cached, on a network filesystem as well. On a local
            // one the same goes for a worker's other sources, which the scan
            // has read.
            let on_network = || {
                let first = targets.first();
                first.is_some_and(|(.., target)| target.root.on_network_file_system())
            };
            let long = self.shares_lookups || targets.len() >= PAR_MIN;
            let on_network = !read_here && long && on_network();
            let minimum = if read_here || self.one_of_readers && !on_network {
                usize::MAX
            } else {
                parallel_minimum(on_network)
            };
            let results = parallel_map_init_in(
                Parallelism::PoolForLookups,
                minimum,
                &targets,
                || None,
                |parent, (_, _, source, target)| stat_registered(target, parent, source),
            );
            // Scatter before collecting so the first error, as well as each
            // successful entry, follows request order rather than lookup order.
            debug_assert_eq!(targets.len(), sources.len());
            debug_assert_eq!(results.len(), targets.len());
            let mut ordered: Vec<_> = (0..sources.len()).map(|_| Ok(None)).collect();
            for ((_, index, ..), result) in targets.into_iter().zip(results) {
                ordered[index] = result;
            }
            return ordered.into_iter().collect();
        }
        if self.destination_root.is_none() && !self.source_roots.is_empty() {
            bail!("source stat omitted its registered source references");
        }
        Ok(self.stat_many(paths, follow))
    }

    fn annotate_permission_failure(&self, path: &[u8], access: u32, error: &mut WireError) {
        if error.io_kind != Some(WireIoKind::PermissionDenied) {
            return;
        }
        let Ok(Some(target)) = self.rooted_destination_target(path) else {
            return;
        };
        if let Some(hint) = directory_permission_hint(&target.root, &target.relative, access) {
            mark_owned_directory_permissions(error, &hint);
        }
    }

    /// Annotate a denied lookup or creation of the operator destination,
    /// before anything is anchored.
    fn annotate_operator_failure(&self, path: Option<&[u8]>, error: &mut WireError) {
        if error.io_kind != Some(WireIoKind::PermissionDenied) || self.destination_root.is_some() {
            return;
        }
        let hint = match path {
            Some(path) => operator_path_permission_hint(path),
            // Creating the missing part of the destination needs write and
            // search permission on the directory found nearest to it.
            None => self.operator_selection.as_ref().and_then(|selection| {
                let metadata = selection.directory.metadata().ok()?;
                let uid = unsafe { libc::geteuid() };
                (uid != 0 && metadata.uid() == uid && metadata.mode() & 0o300 != 0o300)
                    .then(|| OWNED_DIRECTORY_PERMISSION_HINT.to_owned())
            }),
        };
        if let Some(hint) = hint {
            mark_owned_directory_permissions(error, &hint);
        }
    }

    /// Whether operations on `paths` reach a network filesystem: the one the
    /// destination root lies on, or one mounted on a directory directly
    /// beneath it, such as the target of an exact placement. Mounts deeper in
    /// the tree are not looked for.
    fn destination_on_network_file_system(&mut self, paths: &[&[u8]]) -> bool {
        let Some(root) = self.destination_root.clone() else {
            return false;
        };
        let identity = root.identity();
        let mut entries: Vec<Vec<u8>> = paths
            .iter()
            .filter_map(|path| RelativePath::new(path).ok())
            .map(|relative| relative.first().unwrap_or_default().to_vec())
            .collect();
        entries.sort_unstable();
        entries.dedup();
        if self.network_entries.len() > NETWORK_ENTRIES_MAX {
            self.network_entries.clear();
        }
        for entry in std::iter::once(Vec::new()).chain(entries) {
            let key = (identity, entry);
            let network = match self.network_entries.get(&key) {
                Some(&network) => network,
                None => {
                    let network = if key.1.is_empty() {
                        root.on_network_file_system()
                    } else {
                        root.entry_on_network_file_system(&key.1)
                    };
                    self.network_entries.insert(key, network);
                    network
                }
            };
            if network {
                return true;
            }
        }
        false
    }

    /// Only the control for an automatic local scan opts into the smaller
    /// metadata batches. A remote source or explicit sizes keep the pool.
    pub(crate) fn size_local_metadata(&mut self, info: &crate::proto::DestinationFilesystemInfo) {
        self.tight_tmpfs_destination = info
            .filesystem
            .as_ref()
            .is_some_and(|fs| fs.kind == "tmpfs")
            && {
                let (capacity, available) = crate::resources::Capacity::local();
                capacity.job_limit(true, available) < crate::scan::BATCH
            };
    }

    fn local_metadata_minimum(&self) -> usize {
        // A small local scan can append the last chunk to a partial
        // batch. Let the whole batch run on this thread on tmpfs.
        if self.tight_tmpfs_destination {
            2 * crate::scan::SMALL_BATCH
        } else {
            parallel_minimum(false)
        }
    }

    /// The fewest of `count` destination lookups or changes, on `paths`, that
    /// run in parallel (see `parallel_minimum`).
    fn destination_parallel_minimum<'a>(
        &mut self,
        count: usize,
        paths: impl Iterator<Item = &'a [u8]>,
    ) -> usize {
        let minimum = self.local_metadata_minimum();
        let network = if count < minimum {
            count > 1 && self.destination_on_network_file_system(&paths.collect::<Vec<_>>())
        } else {
            // These run in parallel anyway, but only on network storage from
            // the start. Below another mount the first ones show that.
            let root = self.destination_root.as_ref();
            root.is_some_and(|root| root.on_network_file_system())
        };
        if network {
            parallel_minimum(true)
        } else {
            minimum
        }
    }

    /// A receiver whose destination root is the existing directory `root`,
    /// reached by that spelling. Its methods take paths relative to `root`.
    #[cfg(test)]
    pub(crate) fn rooted_for_test(root: &Path) -> Self {
        let mut ops = Self::new();
        ops.destination_root = Some(Arc::new(Root::open(root).unwrap()));
        ops.destination_prefix = Some(path_bytes(root));
        ops
    }

    /// Ops within a batch run in parallel, except that a creation waits for
    /// its parent's Mkdir in the same batch. Creations in a wave share each
    /// directory between at most two threads. A short phase runs on this
    /// thread unless its operations reach a network filesystem.
    pub fn apply(&mut self, ops: &[Op]) -> Vec<ApplyResult> {
        if ops
            .iter()
            .all(|op| matches!(op, Op::Unlink { .. } | Op::Rmdir { .. }))
        {
            // Pruning can remove directories it widened; their identities
            // are looked up only then.
            let removed_identities: Vec<Option<(u64, u64)>> =
                if self.receiver_directories.has_widened() {
                    ops.iter()
                        .map(|op| match op {
                            Op::Rmdir { path } => self
                                .destination_mutation_target(path)
                                .ok()
                                .and_then(|target| target.root.metadata(&target.relative).ok())
                                .map(|metadata| (metadata.dev, metadata.ino)),
                            _ => None,
                        })
                        .collect()
                } else {
                    Vec::new()
                };
            let selected = apply::selected_removals(ops, self.destination_scope());
            let results: Vec<ApplyResult> = self
                .deletions
                .get_or_insert_with(Default::default)
                .run_until_stopped(selected)
                .map(|results| {
                    let results = results.into_iter().map(|result| {
                        result.unwrap_or_else(|| Err(anyhow!("not removed: the receiver stopped")))
                    });
                    results
                        .map(|result| {
                            result
                                .map(|()| Applied::Done)
                                .map_err(|error| wire_error(&error))
                        })
                        .collect()
                })
                .unwrap_or_else(|error| vec![Err(wire_error(&error)); ops.len()]);
            for (identity, result) in removed_identities.iter().zip(&results) {
                if let (Some(identity), Ok(_)) = (identity, result) {
                    self.receiver_directories.forget_widened(*identity);
                }
            }
            return results;
        }
        let narrow = self.narrow_new_directories;
        // SetMeta depends on the object existing, so create everything first,
        // then apply metadata — otherwise a parallel SetMeta can beat its
        // Symlink/Mknod/Mkdir. Both phases still run in parallel internally.
        let is_meta = |op: &Op| matches!(op, Op::SetMeta { .. } | Op::SetFileMetaIfSame { .. });
        let is_guarded_create = |op: &Op| match op {
            Op::Mkdir { condition, .. }
            | Op::Symlink { condition, .. }
            | Op::Mknod { condition, .. } => *condition != TargetCondition::Any,
            _ => false,
        };
        let guarded_idx: Vec<usize> = (0..ops.len())
            .filter(|&i| !is_meta(&ops[i]) && is_guarded_create(&ops[i]))
            .collect();
        let create_idx: Vec<usize> = (0..ops.len())
            .filter(|&i| !is_meta(&ops[i]) && !is_guarded_create(&ops[i]))
            .collect();
        let meta_idx: Vec<usize> = (0..ops.len()).filter(|&i| is_meta(&ops[i])).collect();
        let waves = creation_waves(ops, &create_idx);
        let local_minimum = self.local_metadata_minimum();
        let short: Vec<&[u8]> = [&guarded_idx, &meta_idx]
            .into_iter()
            .chain(&waves)
            .filter(|phase| (2..local_minimum).contains(&phase.len()))
            .flatten()
            .map(|&index| op_path(&ops[index]))
            .collect();
        let minimum = if !short.is_empty() && self.destination_on_network_file_system(&short) {
            parallel_minimum(true)
        } else {
            local_minimum
        };
        let directories = &self.receiver_directories;
        let owned = self.owned.as_deref();
        let scope = self.destination_scope();
        let lookups = self.planning_lookups.as_deref();
        let mut out = vec![Ok(Applied::Done); ops.len()];
        // A directory this request creates and then gives a group starts
        // private when its starting group may differ, so that group cannot
        // open it, and list what is created in it, before the change. Its
        // metadata below then gives it the mode it would have been created
        // with. Otherwise its creation mode is no wider than its final one.
        let groups: HashMap<&[u8], u32> = meta_idx
            .iter()
            .filter_map(|&i| match &ops[i] {
                Op::SetMeta {
                    path, meta, flags, ..
                } if flags & flags::GROUP != 0 => Some((path.as_slice(), meta.gid)),
                _ => None,
            })
            .collect();
        let parents = apply::CreationParents::default();
        // Only directories this request actually created, by identity.
        let private = std::sync::Mutex::new(HashMap::<Vec<u8>, (u32, (u64, u64))>::new());
        let create = |op: &Op| {
            // A directory created without replacing anything is one this
            // receiver made, empty: recorded through the directory it was
            // made in, on the same filesystem.
            let lookups = lookups.filter(|_| {
                matches!(
                    op,
                    Op::Mkdir {
                        condition: TargetCondition::Absent,
                        ..
                    }
                )
            });
            let partials = &self.descriptor_session.partials;
            let record = |made: &RootedTarget, parent: &File| {
                partials.made(&made.root, &made.relative);
                if let (Some(lookups), Some(root)) = (lookups, scope.root) {
                    lookups.record_empty(root, op_path(op), parent);
                }
            };
            let made: apply::MadeDirectory<'_> = Some(&record);
            let result = match op {
                Op::Mkdir { path, mode, .. }
                    if groups.get(path.as_slice()).is_some_and(|&group| {
                        apply::starting_group_may_differ(path, group, &parents, scope)
                    }) =>
                {
                    apply::create_identified_directory(op, scope, true, made).map(|created| {
                        if let Some((dev, ino, created)) = created {
                            private
                                .lock()
                                .unwrap()
                                .insert(path.clone(), (*mode, (dev, ino)));
                            if narrow && mode & 0o700 != 0o700 {
                                directories.created((dev, ino), created, true);
                            }
                        }
                    })
                }
                // A later receiver-chosen mode opens a directory created
                // private, as the planner opens the destination root (one
                // created for a group change is opened above), and under
                // `syq rsync` narrows one whose proposal lacks the owner
                // access it is created with to fill it.
                Op::Mkdir { mode, .. }
                    if mode & 0o7777 == 0o700 || (narrow && mode & 0o700 != 0o700) =>
                {
                    let narrowing = mode & 0o700 != 0o700;
                    apply::create_identified_directory(op, scope, !narrowing, made).map(|created| {
                        if let Some((dev, ino, created)) = created {
                            directories.created((dev, ino), created, narrowing);
                        }
                    })
                }
                _ => {
                    return apply_one(op, scope, (owned, made)).map_err(|error| wire_error(&error))
                }
            };
            result
                .map(|()| Applied::Done)
                .map_err(|error| wire_error(&error))
        };
        let gres = parallel_map_from(minimum, &guarded_idx, |&i| create(&ops[i]));
        for (i, r) in guarded_idx.iter().zip(gres) {
            out[*i] = r;
        }
        // Nothing at or beneath a name whose no-replace creation failed is
        // changed: it holds what was there, and the request's operations
        // there were meant for the new object. Other operations go ahead.
        let failed: Vec<&[u8]> = guarded_idx
            .iter()
            .filter(|&&i| out[i].is_err())
            .map(|&i| op_path(&ops[i]))
            .collect();
        let under_failed = |i: usize| {
            let path = op_path(&ops[i]);
            failed.iter().any(|failed| {
                path == *failed
                    || (path.starts_with(failed) && path.get(failed.len()) == Some(&b'/'))
            })
        };
        let skip = |indices: &[usize], out: &mut [ApplyResult]| -> Vec<usize> {
            let (skipped, run): (Vec<usize>, Vec<usize>) =
                indices.iter().partition(|&&i| under_failed(i));
            for i in skipped {
                out[i] = Err(WireError::from(
                    "operation skipped because the no-replace creation it depends on failed",
                ));
            }
            run
        };
        for wave in waves {
            let wave = skip(&wave, &mut out);
            let cres = parallel_by_directory(minimum, ops, &wave, create);
            for (i, r) in wave.iter().zip(cres) {
                out[*i] = r;
            }
        }
        let meta_idx = skip(&meta_idx, &mut out);
        let private = private.into_inner().unwrap();
        let mres = parallel_map_from(minimum, &meta_idx, |&i| {
            // A receiver-chosen mode is decided here, in parallel, once the
            // request's creations are done.
            let op = directories.resolve_op(&ops[i], scope);
            let result = apply_one(&op, scope, (owned, None));
            // After its group change, even a refused one, as creating it
            // directly and then changing its group would have left it.
            let opened = match &ops[i] {
                Op::SetMeta { path, .. } => private.get(path).map(|&(proposed, created)| {
                    apply::open_created_directory(path, proposed, created, scope)
                }),
                _ => None,
            };
            result
                .and_then(|applied| opened.unwrap_or(Ok(())).map(|()| applied))
                .map_err(|error| wire_error(&error))
        });
        for (i, r) in meta_idx.iter().zip(mres) {
            out[*i] = r;
        }
        out
    }
}

// Retain only the last parent in a metadata chunk. Like descriptor scanning,
// this observes the selected directory if it is renamed during the chunk.
// Symlink reads and identity checks use that same parent; the next chunk or
// request starts without a retained handle and resolves the path again.
struct HeldMetadataParent {
    // Device/inode can coincide across bind-mount views. Retain the actual
    // opened root so its distinct object identity cannot be recycled.
    root: Arc<Root>,
    path: PathBytes,
    directory: File,
    /// The directory's device, once something asks.
    dev: std::cell::OnceCell<Option<u64>>,
}

/// A directory is listed before its entries are stat'ed once at least this
/// many of them have been asked about.
#[cfg(target_os = "linux")]
const LISTING_MIN_NAMES: usize = 16;
/// Bound the readdir work by the number of requested names.
#[cfg(target_os = "linux")]
const LISTING_ENTRIES_PER_NAME: usize = 16;
/// Directories remembered for listing before the record starts over.
#[cfg(target_os = "linux")]
const LISTING_DIRECTORIES_MAX: usize = 1 << 16;

/// Count the given relative paths into `requests` by parent directory, and
/// return the directories now asked about often enough to be listed, each
/// with the number of names asked about so far.
/// Absolute paths are left to the stat itself.
#[cfg(target_os = "linux")]
fn directories_to_list<'a>(
    paths: &'a [PathBytes],
    requests: &mut HashMap<PathBytes, Option<usize>>,
) -> Vec<(&'a [u8], usize)> {
    let mut batch: HashMap<&[u8], usize> = HashMap::new();
    for path in paths {
        if path.starts_with(b"/") {
            continue;
        }
        let parent = match path.iter().rposition(|byte| *byte == b'/') {
            Some(separator) => &path[..separator],
            None => &b""[..],
        };
        *batch.entry(parent).or_default() += 1;
    }
    if requests.len() > LISTING_DIRECTORIES_MAX {
        requests.clear();
    }
    let mut candidates = Vec::new();
    for (parent, names) in batch {
        let Some(asked) = requests.entry(parent.to_vec()).or_insert(Some(0)) else {
            continue;
        };
        let previous = *asked;
        *asked = asked.saturating_add(names);
        // On a partial listing, grow the budget geometrically. Retrying from
        // the beginning for every small batch would repeatedly read its prefix.
        if *asked >= LISTING_MIN_NAMES && asked.checked_ilog2() != previous.checked_ilog2() {
            candidates.push((parent, *asked));
        }
    }
    candidates
}

/// List each NFS directory that enough of the paths about to be stat'ed
/// are in. The first stat of a name that another process created makes the
/// NFS client confirm the entry with the server, one LOOKUP per name; a
/// listing confirms every entry it reads in one request per few hundred and
/// leaves their stats to the client's cache. A local filesystem answers
/// either from memory. Stop listing an NFS directory once a read reaches EOF.
#[cfg(target_os = "linux")]
fn list_nfs_directories_before_stats(
    root: &Arc<Root>,
    paths: &[PathBytes],
    requests: &mut HashMap<PathBytes, Option<usize>>,
    parallelism: Parallelism,
) {
    // Skip even counting paths for local roots. A nested NFS mount beneath
    // a local root still gets ordinary per-name lookups.
    if !root.on_nfs() {
        return;
    }
    let candidates = directories_to_list(paths, requests);
    // A complete listing or a non-NFS directory needs no further attempt.
    let list = |(parent, names): &(&[u8], usize)| -> bool {
        let Ok(relative) = RelativePath::new(parent) else {
            return true;
        };
        let Ok(directory) = root.open_directory(&relative) else {
            return false;
        };
        // The root is already known to be on NFS. Ask about a different
        // filesystem only on a mount crossing, using the cached mount traits.
        if lookups::cached_device(&directory) != Some(root.identity().dev) {
            let Ok((_, traits)) = opened_file_system(&directory) else {
                return false;
            };
            if !traits.is_nfs {
                return true;
            }
        }
        root.walk_open_directory(&directory, names.saturating_mul(LISTING_ENTRIES_PER_NAME))
            .unwrap_or(false)
    };
    let settled: Vec<bool> = if candidates.len() < 2 {
        candidates.iter().map(list).collect()
    } else if parallelism == Parallelism::Scoped {
        scoped_chunks(&candidates, |chunk| chunk.iter().map(list).collect())
    } else if let Some(pool) = metadata_pool() {
        use rayon::prelude::*;
        pool.install(|| candidates.par_iter().map(list).collect())
    } else {
        candidates.iter().map(list).collect()
    };
    for ((parent, _), settled) in candidates.iter().zip(settled) {
        if settled {
            requests.insert(parent.to_vec(), None);
        }
    }
}

/// `stat_with_parent` for lookups that must tell absence from an error: a
/// missing entry or parent is absent, any other failure is returned. A parent
/// that does not open falls back to resolving the whole path, so its error is
/// the one a plain lookup gives.
fn strict_stat_with_parent(
    root: &Arc<Root>,
    parent: &mut Option<HeldMetadataParent>,
    path: &[u8],
) -> Result<Option<Entry>> {
    let absent = |error: &anyhow::Error| {
        error
            .downcast_ref::<io::Error>()
            .is_some_and(|error| matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)))
    };
    let lookup = |relative: &RelativePath| match root.metadata(relative) {
        Ok(metadata) => rooted_entry(root, relative, Vec::new(), metadata).map(Some),
        Err(error) if absent(&error) => Ok(None),
        Err(error) => Err(error),
    };
    let Some(separator) = path.iter().rposition(|byte| *byte == b'/') else {
        *parent = None;
        return lookup(&RelativePath::new(path)?);
    };
    let parent_path = &path[..separator];
    let name = &path[separator + 1..];
    if matches!(name, b"" | b"." | b"..") {
        *parent = None;
        return lookup(&RelativePath::new(path)?);
    }
    if parent
        .as_ref()
        .is_none_or(|held| !Arc::ptr_eq(&held.root, root) || held.path != parent_path)
    {
        *parent = None;
        match root.open_directory(&RelativePath::new(parent_path)?) {
            Ok(directory) => {
                *parent = Some(HeldMetadataParent {
                    root: root.clone(),
                    path: parent_path.to_vec(),
                    directory,
                    dev: Default::default(),
                })
            }
            Err(_) => return lookup(&RelativePath::new(path)?),
        }
    }
    let directory = &parent.as_ref().expect("held parent").directory;
    match root.metadata_in_directory(directory, name) {
        Ok(metadata) => {
            rooted_entry_in_directory(root, directory, name, Vec::new(), metadata, true).map(Some)
        }
        Err(error) if absent(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Look a registered source up by its path, without following a symlink.
fn stat_registered(
    target: &SourceRootHandle,
    parent: &mut Option<HeldMetadataParent>,
    source: &RegisteredPath,
) -> Result<Option<Entry>> {
    let Some(expected) = target.expected_leaf.as_ref() else {
        return Ok(stat_with_parent(&target.root, parent, source.relative()));
    };
    let relative = RelativePath::new(source.relative())?;
    let metadata = target
        .root
        .metadata(&relative)
        .context("inspect registered source leaf")?;
    require_source_leaf_identity(expected, metadata)?;
    let entry = rooted_source_entry(
        &target.root,
        &relative,
        Vec::new(),
        metadata,
        Some(expected),
    )?;
    let after = target
        .root
        .metadata(&relative)
        .context("recheck registered source leaf")?;
    require_source_leaf_identity(expected, after)?;
    Ok(Some(entry))
}

fn stat_with_parent(
    root: &Arc<Root>,
    parent: &mut Option<HeldMetadataParent>,
    path: &[u8],
) -> Option<Entry> {
    match lookup_with_parent(root, parent, path) {
        Lookup::Found(entry) => Some(entry),
        Lookup::Missing | Lookup::Unknown => None,
    }
}

/// What a lookup beneath the destination root found.
enum Lookup {
    Found(Entry),
    /// No entry: the name, or a directory on the way to it, does not exist.
    Missing,
    /// Anything else: an error other than a missing entry.
    Unknown,
}

/// Look `path` up beneath `root`, holding its parent open in `parent` for
/// the next name in the same directory.
fn lookup_with_parent(
    root: &Arc<Root>,
    parent: &mut Option<HeldMetadataParent>,
    path: &[u8],
) -> Lookup {
    let missing_or_unknown = |error: &anyhow::Error| {
        if error_is_kind(error, io::ErrorKind::NotFound) {
            Lookup::Missing
        } else {
            Lookup::Unknown
        }
    };
    if path.starts_with(b"/") {
        return Lookup::Unknown;
    }
    let Some(separator) = path.iter().rposition(|byte| *byte == b'/') else {
        *parent = None;
        let Ok(relative) = RelativePath::new(path) else {
            return Lookup::Unknown;
        };
        return match root.metadata(&relative) {
            Ok(metadata) => rooted_entry(root, &relative, Vec::new(), metadata)
                .map_or(Lookup::Unknown, Lookup::Found),
            Err(error) => missing_or_unknown(&error),
        };
    };
    let parent_path = &path[..separator];
    let name = &path[separator + 1..];
    if parent
        .as_ref()
        .is_none_or(|held| !Arc::ptr_eq(&held.root, root) || held.path != parent_path)
    {
        *parent = None;
        let Ok(relative) = RelativePath::new(parent_path) else {
            return Lookup::Unknown;
        };
        let directory = match root.open_directory(&relative) {
            Ok(directory) => directory,
            Err(error) => return missing_or_unknown(&error),
        };
        *parent = Some(HeldMetadataParent {
            root: root.clone(),
            path: parent_path.to_vec(),
            directory,
            dev: Default::default(),
        });
    }
    // The held parent's key was validated when opened. This operation validates
    // the leaf, so siblings do not need an allocated RelativePath for validation.
    let Some(held) = parent.as_ref() else {
        return Lookup::Unknown;
    };
    let directory = &held.directory;
    match root.metadata_in_directory(directory, name) {
        Ok(metadata) => {
            rooted_entry_in_directory(root, directory, name, Vec::new(), metadata, true)
                .map_or(Lookup::Unknown, Lookup::Found)
        }
        Err(error) => missing_or_unknown(&error),
    }
}

const PAR_THREADS: usize = 32;
const PAR_MIN: usize = 32;
/// Destination entries remembered as on or off a network filesystem before
/// the record starts over.
const NETWORK_ENTRIES_MAX: usize = 4096;

static METADATA_POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
/// Starting the threads of the pool takes about as long as looking up a
/// thousand names that the system knows, which small copies do not need.
const POOL_START: Duration = Duration::from_millis(2);

/// Nanoseconds that this process has spent on whole batches of lookups before
/// the pool started.
static LOOKED_UP_ALONE: AtomicU64 = AtomicU64::new(0);

/// Whether `left` more lookups on local storage are worth starting the pool
/// for, going by the time `spent` on those `done`. When batches `before` this
/// one took as long as starting it, there are likely more to come, but one
/// that takes no time is sooner done here even so.
fn starts_pool(before: Duration, spent: Duration, done: usize, left: usize) -> bool {
    // A few tell how long one takes, unless they take a while themselves.
    let known = done >= 8 || done > 0 && spent >= POOL_START / 4;
    if !known || left <= 1 {
        return false;
    }
    let rest = spent * left as u32 / done as u32;
    // The first ones may have been cached, or on faster storage than the rest.
    spent >= POOL_START || rest >= POOL_START / 4 && before + rest >= POOL_START
}

fn metadata_pool() -> Option<&'static rayon::ThreadPool> {
    METADATA_POOL
        .get_or_init(|| crate::resources::optional_pool("syq-metadata", PAR_THREADS))
        .as_ref()
}

/// Wait until the threads of the metadata pool, if that was started, are ready.
/// Each opens a file for a moment before (glibc reads the number of processors
/// when a thread first allocates memory), which can take the last descriptors.
pub(crate) fn wait_for_metadata_pool() {
    if let Some(Some(pool)) = METADATA_POOL.get() {
        pool.broadcast(|_| ());
    }
}

/// Whether this process has started the `syq-metadata` pool.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn metadata_pool_started_for_test() -> bool {
    METADATA_POOL.get().is_some()
}

/// Run `f` over `items` on the `syq-metadata` pool, in chunks of one item,
/// and return what each call returned.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn on_metadata_pool_for_test<T: Sync, R: Send>(
    items: &[T],
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let pool = metadata_pool().expect("the metadata pool starts");
    use rayon::prelude::*;
    pool.install(|| items.par_iter().map(&f).collect())
}

/// Where a batch of metadata work runs when it is long enough to run in
/// parallel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Parallelism {
    /// The process-wide `syq-metadata` pool, whose threads outlive the batch.
    Pool,
    /// The same for lookups, but while its threads have not been started, only
    /// if these take a while.
    PoolForLookups,
    /// Threads started for the batch and joined before it returns. Linux
    /// Landlock confines only the thread that installs it and the threads
    /// started after it, so a restricted receiver's lookups before it confines
    /// itself must not leave a pool behind.
    Scoped,
}

/// `work` over `items` in at most `PAR_THREADS` chunks, each on its own
/// thread that ends before this returns, in order. A chunk whose thread does
/// not start runs on the calling thread.
fn scoped_chunks<T: Sync, R: Send>(items: &[T], work: impl Fn(&[T]) -> Vec<R> + Sync) -> Vec<R> {
    let work = &work;
    let chunk = items.len().div_ceil(PAR_THREADS).max(1);
    std::thread::scope(|scope| {
        let threads: Vec<_> = items
            .chunks(chunk)
            .map(|chunk| {
                std::thread::Builder::new()
                    .name("syq-metadata-scoped".into())
                    .spawn_scoped(scope, move || work(chunk))
                    .map_err(|_| chunk)
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|thread| match thread {
                Ok(thread) => thread
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
                Err(chunk) => work(chunk),
            })
            .collect()
    })
}

/// The fewest operations that run in parallel. On a network filesystem each
/// one waits a round trip, so even two finish sooner together; locally a
/// short batch is faster on the calling thread.
pub(crate) fn parallel_minimum(network: bool) -> usize {
    if network {
        2
    } else {
        PAR_MIN
    }
}

#[cfg(test)]
fn parallel_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    parallel_map_from(PAR_MIN, items, f)
}

/// `f` for each of `items`, in order, on the metadata pool when there are at
/// least `minimum`.
fn parallel_map_from<T: Sync, R: Send>(
    minimum: usize,
    items: &[T],
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    parallel_map_init_from(minimum, items, || (), |_, item| f(item))
}

/// `f`, which looks an item up, for each of `items`, in order, on the metadata
/// pool when there are at least `minimum` (`Parallelism::PoolForLookups`).
pub(crate) fn look_up_from<T: Sync, R: Send>(
    minimum: usize,
    items: &[T],
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let lookups = Parallelism::PoolForLookups;
    parallel_map_init_in(lookups, minimum, items, || (), |_, item| f(item))
}

/// `f`, which looks an item up, for each of `items`, in order. When that takes
/// a while, the metadata pool does the rest.
pub(crate) fn look_up_each<T: Send, R: Send>(
    items: impl IntoIterator<Item = T, IntoIter: ExactSizeIterator>,
    f: impl Fn(T) -> R + Sync,
) -> Vec<R> {
    look_up_each_with(items, || (), |(), item| f(item))
}

/// The same for an `f` that keeps something, which `init` gives, from one item
/// for the next. Items that a thread takes one after another share it.
pub(crate) fn look_up_each_with<T: Send, R: Send, S>(
    items: impl IntoIterator<Item = T, IntoIter: ExactSizeIterator>,
    init: impl Fn() -> S + Sync,
    f: impl Fn(&mut S, T) -> R + Sync,
) -> Vec<R> {
    let mut items = items.into_iter();
    let mut kept = init();
    let mut results = Vec::with_capacity(items.len());
    let before = Duration::from_nanos(LOOKED_UP_ALONE.load(Relaxed));
    let started = Instant::now();
    let (spent, pool) = loop {
        let spent = started.elapsed();
        if starts_pool(before, spent, results.len(), items.len()) {
            break (spent, metadata_pool());
        }
        let Some(item) = items.next() else {
            LOOKED_UP_ALONE.fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
            return results;
        };
        results.push(f(&mut kept, item));
    };
    let Some(pool) = pool else {
        results.extend(items.map(|item| f(&mut kept, item)));
        return results;
    };
    drop(kept);
    use rayon::prelude::*;
    let rest: Vec<T> = items.collect();
    let share = lookup_share(spent, results.len(), rest.len());
    let rest = rest.into_par_iter().with_min_len(share);
    let rest = rest.map_init(&init, &f);
    pool.install(|| results.par_extend(rest));
    results
}

/// How many of `left` lookups a thread takes on at least, when the `done`
/// before them took `spent`: what `LOOKUP_SHARE` is enough for, so that few
/// wake for little. If the pool starts late, those before were fast and the
/// last one slow, so the rest is still spread.
fn lookup_share(spent: Duration, done: usize, left: usize) -> usize {
    let each = spent.as_nanos() / done as u128;
    let enough = LOOKUP_SHARE.as_nanos() / each.max(1);
    (enough as usize).min(left / 8).max(1)
}

const LOOKUP_SHARE: Duration = Duration::from_micros(200);

/// The same on threads that end before this returns, for what runs before a
/// process changes its environment (`Parallelism::Scoped`) or needs its threads
/// for something else.
pub(crate) fn look_up_scoped<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let started = Instant::now();
    let (mut results, rest) = map_until(
        |done, left| starts_pool(Duration::ZERO, started.elapsed(), done, left),
        items,
        &f,
    );
    results.extend(scoped_chunks(rest, |chunk| chunk.iter().map(&f).collect()));
    results
}

/// Split creations so that each runs after the Mkdir of its parent in the
/// same request. Otherwise a child resolving its missing parent would create
/// that parent with default permissions first, and the parent's own Mkdir
/// would then accept it with permissions wider than the copy planned. A
/// request without such a pair keeps one wave.
fn creation_waves(ops: &[Op], selected: &[usize]) -> Vec<Vec<usize>> {
    let directories: HashMap<&[u8], usize> = selected
        .iter()
        .filter_map(|&index| match &ops[index] {
            Op::Mkdir { path, .. } => Some((path.as_slice(), index)),
            _ => None,
        })
        .collect();
    let parent = |path: &[u8]| -> Option<usize> {
        let separator = path.iter().rposition(|byte| *byte == b'/')?;
        directories.get(&path[..separator]).copied()
    };
    if !selected
        .iter()
        .any(|&index| parent(op_path(&ops[index])).is_some())
    {
        return vec![selected.to_vec()];
    }
    let mut levels = HashMap::<usize, usize>::new();
    fn level(
        index: usize,
        ops: &[Op],
        parent: &dyn Fn(&[u8]) -> Option<usize>,
        levels: &mut HashMap<usize, usize>,
    ) -> usize {
        if let Some(level) = levels.get(&index) {
            return *level;
        }
        // Paths are unique per Mkdir, so a parent is always a shorter path.
        let level = parent(op_path(&ops[index])).map_or(0, |parent_index| {
            1 + level(parent_index, ops, parent, levels)
        });
        levels.insert(index, level);
        level
    }
    let mut waves: Vec<Vec<usize>> = Vec::new();
    for &index in selected {
        let level = level(index, ops, &parent, &mut levels);
        if waves.len() <= level {
            waves.resize_with(level + 1, Vec::new);
        }
        waves[level].push(index);
    }
    waves
}

/// Run the selected operations, which add or remove directory entries. The
/// kernel adds one directory's entries one at a time, so threads beyond the
/// second only contend for it: directories spread over the pool, and each is
/// worked on by at most two of its threads. Removals keep the pool's plain
/// distribution; the work of freeing a removed file's blocks happens after
/// the directory is unlocked and does spread over threads.
fn parallel_by_directory<R: Send>(
    minimum: usize,
    ops: &[Op],
    selected: &[usize],
    f: impl Fn(&Op) -> R + Sync,
) -> Vec<R> {
    if selected.len() < minimum {
        return selected.iter().map(|&index| f(&ops[index])).collect();
    }
    let Some(pool) = metadata_pool() else {
        return selected.iter().map(|&index| f(&ops[index])).collect();
    };
    let mut directories = HashMap::<&[u8], Vec<usize>>::new();
    let mut removals = Vec::new();
    for (position, &index) in selected.iter().enumerate() {
        let op = &ops[index];
        if matches!(op, Op::Remove { .. } | Op::Unlink { .. } | Op::Rmdir { .. }) {
            removals.push(position);
            continue;
        }
        let path = op_path(op);
        let directory = path
            .iter()
            .rposition(|byte| *byte == b'/')
            .map_or(&path[..0], |separator| &path[..separator]);
        directories.entry(directory).or_default().push(position);
    }
    let removal_chunk = removals.len().div_ceil(PAR_THREADS).max(1);
    let shares: Vec<Vec<usize>> = removals
        .chunks(removal_chunk)
        .map(<[usize]>::to_vec)
        .chain(directories.into_values().flat_map(|mut positions| {
            if positions.len() < 2 * PAR_MIN {
                return vec![positions];
            }
            // XFS gives each new directory the next allocation group in turn,
            // and the files of a directory allocate from its group. Workers
            // fill neighbouring directories at the same time, so directories
            // created in name order would put them into the same few groups
            // together. A scattered order leaves no pattern to fall into.
            positions.sort_unstable_by_key(|position| {
                (*position as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            });
            let second = positions.split_off(positions.len() / 2);
            vec![positions, second]
        }))
        .collect();
    use rayon::prelude::*;
    let done: Vec<Vec<(usize, R)>> = pool.install(|| {
        shares
            .par_iter()
            .map(|share| {
                share
                    .iter()
                    .map(|&position| (position, f(&ops[selected[position]])))
                    .collect()
            })
            .collect()
    });
    let mut results: Vec<Option<R>> = selected.iter().map(|_| None).collect();
    for (position, result) in done.into_iter().flatten() {
        results[position] = Some(result);
    }
    results
        .into_iter()
        .map(|result| result.expect("every selected operation ran"))
        .collect()
}

#[cfg(test)]
thread_local! {
    /// Batches the current thread has handed to the metadata pool.
    static POOLED_BATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Batches the current thread has handed to the metadata pool.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn pooled_batches_for_test() -> usize {
    POOLED_BATCHES.get()
}

fn parallel_map_init_from<T: Sync, R: Send, S>(
    minimum: usize,
    items: &[T],
    init: impl Fn() -> S + Sync,
    f: impl Fn(&mut S, &T) -> R + Sync,
) -> Vec<R> {
    parallel_map_init_in(Parallelism::Pool, minimum, items, init, f)
}

// State belongs to one bounded input chunk and is discarded before returning.
// Metadata lookups can reuse a held parent for adjacent siblings, while later
// requests resolve the namespace afresh. No state is shared between workers.
fn parallel_map_init_in<T: Sync, R: Send, S>(
    parallelism: Parallelism,
    minimum: usize,
    items: &[T],
    init: impl Fn() -> S + Sync,
    f: impl Fn(&mut S, &T) -> R + Sync,
) -> Vec<R> {
    if items.len() < minimum {
        let mut state = init();
        return items.iter().map(|item| f(&mut state, item)).collect();
    }
    if parallelism == Parallelism::Scoped {
        return scoped_chunks(items, |chunk| {
            let mut state = init();
            chunk.iter().map(|item| f(&mut state, item)).collect()
        });
    }
    let mut results = Vec::new();
    let mut rest = items;
    let lookups = parallelism == Parallelism::PoolForLookups;
    if lookups && minimum >= PAR_MIN && METADATA_POOL.get().is_none() {
        let before = Duration::from_nanos(LOOKED_UP_ALONE.load(Relaxed));
        let (mut state, started) = (init(), Instant::now());
        (results, rest) = map_until(
            |done, left| starts_pool(before, started.elapsed(), done, left),
            items,
            |item| f(&mut state, item),
        );
        if rest.is_empty() {
            LOOKED_UP_ALONE.fetch_add(started.elapsed().as_nanos() as u64, Relaxed);
            return results;
        }
    }
    let Some(pool) = metadata_pool() else {
        let mut state = init();
        results.extend(rest.iter().map(|item| f(&mut state, item)));
        return results;
    };
    #[cfg(test)]
    POOLED_BATCHES.with(|batches| batches.set(batches.get() + 1));
    let chunk = rest.len().div_ceil(PAR_THREADS).max(1);
    use rayon::prelude::*;
    pool.install(|| {
        results.par_extend(rest.par_chunks(chunk).flat_map_iter(|chunk| {
            let mut state = init();
            let f = &f;
            chunk.iter().map(move |item| f(&mut state, item))
        }))
    });
    results
}

/// `f` for the first of `items`, in order, until `stop` says so, given how many
/// are done and left. Also returns the rest.
fn map_until<T, R>(
    stop: impl Fn(usize, usize) -> bool,
    items: &[T],
    mut f: impl FnMut(&T) -> R,
) -> (Vec<R>, &[T]) {
    let mut results = Vec::with_capacity(items.len());
    let mut rest = items;
    while let Some((item, after)) = rest.split_first() {
        if stop(results.len(), rest.len()) {
            break;
        }
        results.push(f(item));
        rest = after;
    }
    (results, rest)
}

#[cfg(test)]
fn hash_reader(reader: &mut impl Read, block: u64, len: u64) -> Result<Vec<ContentDigest>> {
    FsOps::new().hash_reader(reader, block, len, HASH_READ_BYTES)
}
fn observed_write(
    actor: &Arc<crate::transfer_observations::Actor>,
    file: &File,
    data: &[u8],
    off: u64,
    sparse: bool,
) -> std::io::Result<()> {
    let writing = actor.span(crate::transfer_observations::Stage::DestinationWrite);
    write_data(file, data, off, sparse)?;
    writing.bytes(data.len() as u64);
    Ok(())
}

/// `observed_write` for a caller that records the write itself.
fn write_data(file: &File, data: &[u8], off: u64, sparse: bool) -> std::io::Result<()> {
    if sparse {
        crate::sparse::write_at(file, data, off, false)?;
        ensure_copy_length(file, off + data.len() as u64)
    } else {
        file.write_all_at(data, off)
    }
}

// Keep this independent of the comparison block size. Each connection can
// compare many files, and a single block can be as large as 64 MiB.
const HASH_READ_BYTES: usize = 256 << 10;
const NETWORK_HASH_READ_BYTES: usize = 1 << 20;

impl FsOps {
    /// Hash the requested blocks on either end of a copy. A short reader
    /// contributes the bytes it has and empty hashes for missing blocks.
    fn hash_reader(
        &mut self,
        reader: &mut impl Read,
        block: u64,
        len: u64,
        read_limit: usize,
    ) -> Result<Vec<ContentDigest>> {
        use crate::transfer_observations::Stage;

        if !hash_response_fits(block, len) {
            bail!("hash block size or response count is outside protocol limits");
        }
        let n = usize::try_from(len.div_ceil(block)).context("hash count exceeds this platform")?;
        let mut hashes = Vec::with_capacity(n);
        let size = (block.min(len) as usize).min(read_limit);
        let buf = self.read_buffer.get_or_insert_with(Vec::new);
        if buf.len() < size {
            buf.reserve_exact(size - buf.len());
            buf.resize(size, 0);
        }

        let algorithm = self.hash_policy.algorithm;
        let mut remaining = len;
        while remaining > 0 {
            let want = remaining.min(block) as usize;
            // Small blocks can use the single-call digest. Feed larger blocks
            // to one incremental hasher without retaining the previous piece.
            let mut digest = (want > size).then(|| algorithm.hasher());
            let mut got = 0;
            while got < want {
                let part = if digest.is_some() {
                    &mut buf[..size.min(want - got)]
                } else {
                    &mut buf[got..want]
                };
                let read = {
                    let reading = self.operation.span(Stage::SourceRead);
                    let read = reader.read(part)?;
                    reading.bytes(read as u64);
                    read
                };
                if read == 0 {
                    break;
                }
                if let Some(h) = &mut digest {
                    let _hash = self.operation.span(Stage::Hashing);
                    h.update(&part[..read]);
                }
                got += read;
            }
            {
                let _hash = self.operation.span(Stage::Hashing);
                hashes.push(match digest {
                    // The file's end is for who asks for just that, and holds
                    // it still (`hash_file_blocks`).
                    _ if got < want && self.whole_unit_writes => algorithm.hash(&[]),
                    Some(h) => h.finalize(),
                    None => algorithm.hash(&buf[..got]),
                });
            }
            if got < want {
                hashes.resize(n, algorithm.hash(&[]));
                break;
            }
            remaining -= want as u64;
        }
        Ok(hashes)
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::registered_source_worker;

#[cfg(test)]
mod completion_details_tests {
    use super::*;

    #[test]
    fn detailed_listing_is_bounded_and_obeys_directory_confinement() {
        let temporary = crate::test_support::tempdir().unwrap();
        let root = temporary.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("alpha"), b"hello").unwrap();
        std::fs::write(root.join("alpine"), b"other").unwrap();
        let request = |directory: &Path, limit| Request::ListDir {
            directory: directory.as_os_str().as_bytes().to_vec(),
            confined_root: Some(root.as_os_str().as_bytes().to_vec()),
            prefix: b"al".to_vec(),
            limit,
            symlink_policy: OperatorSymlinkPolicy::Refuse,
            detailed: true,
            follow_final_symlinks: true,
        };
        let response = FsOps::new().handle(&request(&root, 1));
        let Response::DetailedDirectoryEntries {
            entries,
            details,
            truncated,
        } = response
        else {
            panic!("{response:?}");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(details.len(), 1);
        assert!(details[0].contains("5 B"));
        assert!(truncated);
        assert!(
            matches!(FsOps::new().handle(&request(&root, 0)), Response::DetailedDirectoryEntries { entries, details, truncated: false } if entries.is_empty() && details.is_empty())
        );
        assert!(matches!(
            FsOps::new().handle(&request(temporary.path(), 10)),
            Response::Err(_) | Response::EndpointError(_)
        ));
        let link = temporary.path().join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        assert!(matches!(
            FsOps::new().handle(&request(&link, 10)),
            Response::Err(_) | Response::EndpointError(_)
        ));
    }
}

#[cfg(test)]
#[path = "fsops_dispatch_tests.rs"]
mod dispatch_tests;
