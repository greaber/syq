//! Wire protocol: build-identified preambles, message types, and framing.
//!
//! Every connection (control or data) begins each direction with a plain-byte
//! preamble containing a fixed magic string and the sender's build identity.
//! Readers reject a different build before decoding frames. Request and
//! response layouts, including variant indexes, are private to the build.
//!
//! Each frame is `u32 len | u8 codec | payload`. Codec 0 is raw postcard,
//! 1 is Zstd, and 2 is an LZ4 block prefixed by its decoded u32 little-endian
//! size. Each direction selects compression independently. Readers accept
//! all three representations.

pub use syq_proto::{compression, hashing, tcp_records, udp, wire_budget};

pub mod payload;
pub(crate) use payload::{FrameBuffer, Payload};

use crate::compression::Content;
use crate::descriptor_broker::{DescriptorTicket, RegisteredRootId};
use anyhow::{bail, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};

// 64 MiB data/batch tuning remains supported, with room for its metadata.
pub(crate) const MAX_FRAME: usize = 65 * 1024 * 1024;
/// Largest single `ReadRange` length and largest total `ReadSmallBatch`
/// payload a server accepts. A longer read could never fit in a `MAX_FRAME`
/// response, so it is rejected before the server allocates anything.
pub(crate) const MAX_READ_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_HANDSHAKE_FRAME: usize = 1024 * 1024;
const MAX_METADATA_FRAME: usize = 8 * 1024 * 1024;
pub(crate) const METADATA_BATCH_BYTES: usize = 6 * 1024 * 1024;
/// What the failures of one request's operations may add to its reply, by
/// `failed_path_hint`, `failed_set_meta_hint` and `failed_small_file_hint`:
/// half a metadata frame, so that the reply still fits should an error come to say more than that allows for.
pub(crate) const METADATA_REPLY_BYTES: usize = MAX_METADATA_FRAME / 2;
/// The smallest comparison block, and the unit in which a restricted receiver
/// has existing contents hashed, reused and written over. The hash of a few
/// bytes shows what they are to whoever tries every value, so a peer gets none
/// of fewer bytes than a unit, unless the file itself ends there
/// (`ends_short`), and a restricted receiver's sender none of a unit that holds
/// both old bytes and bytes it chose (`FsOps::require_whole_unit_writes`).
pub(crate) const MIN_HASH_BLOCK_BYTES: u64 = 64 * 1024;
/// Requests default to the comparison block size. Keep their data plus metadata
/// within MAX_FRAME, just as MAX_READ_BYTES does for explicit requests.
pub(crate) const MAX_HASH_BLOCK_BYTES: u64 = 64 * 1024 * 1024;
const HASH_RESPONSE_BYTES_PER_ENTRY: u64 = 32;
const HASH_RESPONSE_OVERHEAD: u64 = 24;
/// One file's fingerprint and framing in an `ExistingHashes` response.
const EXISTING_HASHES_OVERHEAD: u64 = 64;
const COMPRESS_MIN: usize = 512;
/// Four little-endian length bytes followed by a compression flag.
const FRAME_HEADER_LEN: usize = 5;
const WIRE_PREAMBLE_MAGIC: &[u8; 8] = b"SYQWIRE\0";
const WIRE_PREAMBLE_FIXED_LEN: usize = WIRE_PREAMBLE_MAGIC.len() + 2;
const MAX_BUILD_IDENTITY_BYTES: usize = 512;
pub(crate) const WIRE_PREAMBLE_PROTOCOL_ERROR: &str = "wire preamble protocol error";
#[cfg(target_os = "linux")]
const MODE_SYMLINK: u32 = libc::S_IFLNK;
#[cfg(not(target_os = "linux"))]
const MODE_SYMLINK: u32 = libc::S_IFLNK as u32;

/// A failed preamble exchange: the peer runs another build, or is no syq.
/// Its text starts with `WIRE_PREAMBLE_PROTOCOL_ERROR`.
#[derive(Debug)]
pub(crate) struct PreambleError(String);

impl std::fmt::Display for PreambleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PreambleError {}

fn preamble_error(kind: io::ErrorKind, detail: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        kind,
        PreambleError(format!("{WIRE_PREAMBLE_PROTOCOL_ERROR}: {detail}")),
    )
}

/// Whether `error` is a failed preamble exchange.
pub(crate) fn is_preamble_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<PreambleError>())
}

/// `bytes` rounded down to whole units (`MIN_HASH_BLOCK_BYTES`), at least one.
pub(crate) const fn whole_units(bytes: u64) -> u64 {
    let units = bytes / MIN_HASH_BLOCK_BYTES;
    (if units == 0 { 1 } else { units }) * MIN_HASH_BLOCK_BYTES
}

/// Where the unit that `end` falls in starts: a file cut there holds whole
/// units only.
pub(crate) const fn unit_start(end: u64) -> u64 {
    end / MIN_HASH_BLOCK_BYTES * MIN_HASH_BLOCK_BYTES
}

/// Whether `len` bytes, hashed in blocks of `block`, end in a block shorter
/// than that and than a whole unit. Such a block has a hash only if the file
/// ends with it. Otherwise it would show the start of what the file holds
/// there, however short.
pub(crate) fn ends_short(len: u64, block: u64) -> bool {
    !(len % block).is_multiple_of(MIN_HASH_BLOCK_BYTES)
}

/// A window cannot ask for an unbounded number of digests or allocate an
/// unbounded read buffer.
pub(crate) fn hash_window_fits(off: u64, len: u32, block: u64) -> bool {
    len > 0
        && u64::from(len) <= MAX_READ_BYTES
        && block > 0
        && block <= MAX_READ_BYTES
        && u64::from(len).div_ceil(block) <= 1024
        && off
            .checked_add(u64::from(len))
            .is_some_and(|end| end <= i64::MAX as u64)
}

pub(crate) fn hash_response_fits(block: u64, len: u64) -> bool {
    if !(MIN_HASH_BLOCK_BYTES..=MAX_HASH_BLOCK_BYTES).contains(&block) {
        return false;
    }
    let entries = len.div_ceil(block);
    entries
        .checked_mul(HASH_RESPONSE_BYTES_PER_ENTRY)
        .and_then(|bytes| bytes.checked_add(HASH_RESPONSE_OVERHEAD))
        .is_some_and(|bytes| bytes < MAX_FRAME as u64)
}

/// Most bytes, a whole number of `block`s, whose hashes fit one response
/// (`hash_response_fits`): a larger file is compared in windows of this size.
pub(crate) fn hash_response_window(block: u64) -> u64 {
    (MAX_FRAME as u64 - HASH_RESPONSE_OVERHEAD - 1) / HASH_RESPONSE_BYTES_PER_ENTRY * block
}

/// Largest file one `SmallPatch` may describe: as large as a whole patch
/// batch (`patch_batch_fits`).
pub(crate) const MAX_PATCH_FILE_BYTES: u64 = MAX_READ_BYTES;

/// Minimum data per patch, or in one sparse extent, to skip the
/// intermediate frame buffer when compression is off.
const DIRECT_PAYLOAD_BYTES: usize = 1 << 20;

/// Most differing data `ReadDifferingBatch` returns for one file, so that
/// neither the source nor the patch it feeds holds more of one file. A file
/// that differs by more streams its patch instead (`PatchBegin`).
pub(crate) const MAX_DIFFERING_FILE_BYTES: u64 = 16 << 20;
/// Compact comparison replies leave larger differences to the piece stream.
pub(crate) const COMPACT_PATCH_BYTES: u64 = 1 << 20;

/// Comparison batches begin at one. Zero identifies a new file without
/// any comparison basis in `Request::PatchBegin`.
pub(crate) const NEW_FILE_STREAM: u64 = 0;

/// Most new data one `PatchData` piece carries.
pub(crate) const PATCH_PIECE_BYTES: u64 = 4 << 20;

/// Whether a `PatchSmallBatch` of files of these lengths stays within what a
/// receiver builds in memory before publishing any of them: `MAX_READ_BYTES`
/// in all. The lengths count reused blocks, which cost the request almost
/// nothing.
pub(crate) fn patch_batch_fits(lens: impl IntoIterator<Item = u64>) -> bool {
    lens.into_iter().fold(0, u64::saturating_add) <= MAX_READ_BYTES
}

/// Whether hashing existing files of these lengths in `block` byte blocks
/// fits one `ExistingHashes` response, as `hash_response_fits` does for the
/// hashes of one file.
pub(crate) fn existing_hashes_fit(block: u64, lens: impl IntoIterator<Item = u64>) -> bool {
    if !(MIN_HASH_BLOCK_BYTES..=MAX_HASH_BLOCK_BYTES).contains(&block) {
        return false;
    }
    lens.into_iter()
        .try_fold(HASH_RESPONSE_OVERHEAD, |bytes, len| {
            len.div_ceil(block)
                .checked_mul(HASH_RESPONSE_BYTES_PER_ENTRY + 1)
                .and_then(|hashes| hashes.checked_add(EXISTING_HASHES_OVERHEAD))
                .and_then(|file| bytes.checked_add(file))
        })
        .is_some_and(|bytes| bytes < MAX_FRAME as u64)
}

/// Path bytes, as given by the user (absolute, or relative to the server's cwd).
pub(crate) type PathBytes = Vec<u8>;

/// A syntactically strict descriptor-relative source path.
///
/// This reference authorizes source discovery and stat operations. Any
/// accompanying pathname is for display only.
#[derive(Serialize, Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct RegisteredPath {
    root: RegisteredRootId,
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    relative: PathBytes,
}

impl RegisteredPath {
    pub(crate) fn new(root: RegisteredRootId, relative: PathBytes) -> Result<Self> {
        validate_relative_path(&relative)?;
        Ok(Self { root, relative })
    }

    /// `new` for the relative path of another `RegisteredPath` of `root`,
    /// which was checked when that one was made.
    pub(crate) fn new_checked(root: RegisteredRootId, relative: PathBytes) -> Self {
        debug_assert!(validate_relative_path(&relative).is_ok());
        Self { root, relative }
    }

    pub(crate) fn relative(&self) -> &[u8] {
        &self.relative
    }

    pub(crate) fn root(&self) -> RegisteredRootId {
        self.root
    }

    pub(crate) fn join(&self, relative: &[u8]) -> Result<Self> {
        validate_relative_path(relative)?;
        let mut joined = self.relative.clone();
        if !joined.is_empty() && !relative.is_empty() {
            joined.push(b'/');
        }
        joined.extend_from_slice(relative);
        Self::new(self.root, joined)
    }
}

impl<'de> Deserialize<'de> for RegisteredPath {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct WirePath {
            root: RegisteredRootId,
            #[serde(with = "crate::wire_budget::budgeted_bytes")]
            relative: PathBytes,
        }
        let wire = WirePath::deserialize(deserializer)?;
        RegisteredPath::new(wire.root, wire.relative).map_err(serde::de::Error::custom)
    }
}

pub(crate) fn validate_relative_path(path: &[u8]) -> Result<()> {
    if path.starts_with(b"/") {
        bail!("registered path must be relative");
    }
    if path.contains(&0) {
        bail!("registered path contains NUL");
    }
    if path.is_empty() {
        return Ok(());
    }
    if path
        .split(|byte| *byte == b'/')
        .any(|component| component.is_empty() || component == b"." || component == b"..")
    {
        bail!("registered path contains an unsafe component");
    }
    Ok(())
}
/// Full BLAKE3 digest used whenever content equality affects copy behavior.
pub(crate) type ContentDigest = [u8; 32];

/// Fresh nonce for one invocation. Workers derive private per-file names from it.
pub(crate) type CopyId = [u8; 16];

pub(crate) use syq_expr::Kind;

/// One raw directory entry returned for interactive shell completion.
///
/// Completion deliberately needs only the entry name and whether another
/// path component can follow it. Keeping this separate from `Entry` avoids a
/// recursive scan or unnecessary metadata on every press of Tab.
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct CompletionEntry {
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    pub name: PathBytes,
    pub directory: bool,
}

pub(crate) use syq_rooted::OperatorSymlinkPolicy;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct Entry {
    /// Relative to the scan root; empty means the root itself.
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    pub path: PathBytes,
    pub kind: Kind,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    /// Device and inode, for detecting src==dst (same file / hardlink / alias).
    pub dev: u64,
    pub ino: u64,
    /// Source link count; group state is needed only for multiply linked inodes.
    pub nlink: u64,
    /// Status-change time completes the identity fingerprint used to detect an
    /// unlink/recreate race that happens to reuse the same inode number.
    pub ctime: i64,
    pub ctime_nsec: u32,
    #[serde(with = "crate::wire_budget::budgeted_opt_bytes")]
    pub link: Option<PathBytes>,
    // Only used while capturing metadata on the scanning endpoint. The
    // selected value travels in inode_metadata; ordinary scans pay no wire cost.
    #[serde(skip)]
    pub atime: crate::inode_metadata::Timestamp,
    pub inode_metadata: Option<Box<crate::inode_metadata::InodeMetadata>>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum NativeRemoveKind {
    Any,
    Contents,
    File,
    Directory,
    Partials,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct NativeRemoveSelection {
    pub path: PathBytes,
    pub kind: NativeRemoveKind,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct NativeRemoveOutcome {
    /// Zero-based occurrence in the caller's ordered selector list. Repeated
    /// and overlapping selectors deliberately retain distinct identities.
    pub selector: u64,
    /// Diagnostic spelling rooted at the selector base, never a pathname used
    /// to rediscover the selected object.
    pub path: PathBytes,
    /// Absent only when the selected name itself is missing.
    pub kind: Option<Kind>,
    pub disposition: NativeRemoveDisposition,
    /// Live removal attempts, including internal directory retries. Selection
    /// and dry-run records have no attempts.
    pub attempts: Option<u64>,
    pub failure: Option<NativeRemoveFailure>,
    /// A dry run's `WouldRemove` entry as the endpoint saw it, by
    /// `native_rm::listed_key`, for limiting a later `NativeRemoveListed` to
    /// that same entry, and by `native_rm::lookalike_key` where it needs one.
    pub listed_keys: Option<([u8; 16], Option<[u8; 16]>)>,
}

impl NativeRemoveOutcome {
    pub(crate) fn size_hint(&self) -> usize {
        self.path.len()
            + self
                .failure
                .as_ref()
                .map_or(0, |failure| failure.error.message.len())
            + 64
    }
}

/// A removal's results or traces as the messages that carry them, in order:
/// each message ends before its items (by `size`) pass half a metadata
/// frame, and holds at least one item. An empty batch is one empty message:
/// the receiver's sign of life while a removal finds nothing to report.
/// A result names its path, which has no
/// length limit: a removal descends from directory to directory, so a tree
/// can nest far beyond the longest path a system call takes. A trace quotes
/// its selector, escaping what is not printable.
pub(crate) fn native_remove_messages<T>(
    mut items: Vec<T>,
    size: impl Fn(&T) -> usize,
) -> Vec<Vec<T>> {
    let mut messages = Vec::new();
    loop {
        let mut bytes = 0usize;
        let len = items
            .iter()
            .position(|item| {
                bytes = bytes.saturating_add(size(item));
                bytes > MAX_METADATA_FRAME / 2
            })
            .map_or(items.len(), |index| index.max(1));
        let rest = items.split_off(len);
        messages.push(std::mem::replace(&mut items, rest));
        if items.is_empty() {
            return messages;
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NativeRemoveDisposition {
    Resolved,
    Missing,
    WouldRemove,
    Removed,
    AlreadyAbsent,
    Failed,
    /// Left in place because the listing a removal was limited to did not
    /// hold it (`NativeRemoveListed`): an entry created or replaced since.
    Kept,
}

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeRemoveFailure {
    pub error: WireError,
    pub class: NativeRemoveErrorClass,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NativeRemoveErrorClass {
    Io,
    Conflict,
}

impl Entry {
    /// What an entry takes besides its path and what not all have.
    pub(crate) const FIXED_SIZE: usize = 192;

    pub(crate) fn size_hint(&self) -> usize {
        self.path.len()
            + self.link.as_ref().map_or(0, Vec::len)
            + self.inode_metadata.as_ref().map_or(0, |m| m.size_hint())
            + Self::FIXED_SIZE
    }
    pub fn meta(&self) -> Meta {
        Meta {
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            mtime: self.mtime,
            mtime_nsec: self.mtime_nsec,
            inode_metadata: self.inode_metadata.clone(),
        }
    }
}

pub(crate) use syq_rooted::TargetCondition;

/// One whole-file read in the pipelined small-file path.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SmallRead {
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    pub path: PathBytes,
    /// Authoritative source capability. When present, `path` is for diagnostics only.
    pub source: Option<RegisteredPath>,
    pub attempt: u32,
    pub len: u32,
}

/// The most files a `FileHashBatch` names. An endpoint refuses more, so that
/// a peer cannot keep it hashing long after its connection or grant ends.
pub(crate) const MAX_HASHED_FILES: usize = 256;

/// One file of a `FileHashBatch`, named as in `FileHash`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct HashedFile {
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    pub path: PathBytes,
    pub source: Option<RegisteredPath>,
}

/// One whole-file publication in the pipelined small-file path.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SmallPut {
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    pub path: PathBytes,
    pub copy_id: CopyId,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    pub hash: ContentDigest,
    pub meta: Meta,
    pub flags: u8,
    /// Write the final name directly. This is used only for the caller's
    /// explicit --inplace policy; the default keeps atomic sidecar publication.
    pub inplace: bool,
    pub condition: TargetCondition,
    /// The sender saw a file at this path while planning. The receiver only
    /// schedules by it: what publication does is decided by `condition`.
    pub replaces: bool,
    /// What the sender's scan found at this path (see `ScannedDestination`).
    pub scanned: ScannedDestination,
    /// The staged file must have this hash, read back from it, before it is
    /// published. Not for a file written in place.
    pub expected_hash: Option<crate::hashing::ExpectedHashes>,
    /// The file to take the contents from, in place of `data`.
    pub clone_of: Option<Box<CloneOf>>,
}

/// How the receiver takes a small file from a registered source.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SmallCopy {
    /// Try a clone, with the usual fallbacks on refusal.
    TryClone,
    /// Clone it, or else copy it in the kernel where possible, as `CopyLocal`
    /// does. A file with holes is left to that request.
    InKernel,
    /// Use the same buffered I/O as when the sender supplies the data.
    Read,
}

/// A source file on the receiver's own machine, whose contents the receiver
/// copies instead of being sent them. It fails with `WireIoKind::NotCloned`
/// unless the file is still as the scan found it, also once it is copied.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct CloneOf {
    pub source: RegisteredPath,
    pub scanned: FileFingerprint,
    pub mtime: (i64, u32),
    pub method: SmallCopy,
}

impl SmallPut {
    /// The file's length.
    pub(crate) fn size(&self) -> u64 {
        match &self.clone_of {
            Some(clone) => clone.scanned.len,
            None => self.data.len() as u64,
        }
    }
}

/// What a sender's scan found at the path a file is published to. It spares
/// a receiver choosing the file's mode (`flags::RECEIVER_MODE`) a lookup of
/// the path, which can be a round trip on a network filesystem: a new file
/// gets the proposal as creating it limits it, and a replacement keeps the
/// mode found. A receiver that takes its sender's word treats a file that
/// appeared or changed since as the scan found it. A command-restricted
/// receiver does not: its authority sets `Unknown`, and it looks.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ScannedDestination {
    /// Not known: the receiver looks.
    #[default]
    Unknown,
    /// No regular file.
    Absent,
    /// A regular file with these permission bits.
    File(u32),
}

/// An existing file's identity and change time. Any later write to the
/// file, or change of its metadata, changes the fingerprint.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileFingerprint {
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub ctime: i64,
    pub ctime_nsec: u32,
}

/// One existing destination file to hash in blocks, up to the length of the
/// source that would replace it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct ExistingRead {
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    pub path: PathBytes,
    pub len: u64,
    pub condition: TargetCondition,
}

/// The comparison hashes of the blocks an existing file holds whole, and
/// the fingerprint of the file they were read from, if there is one.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct ExistingHashes {
    pub fingerprint: Option<FileFingerprint>,
    pub hashes: Vec<ContentDigest>,
    /// Earlier runs left partial copies of this file to resume from.
    pub partials: bool,
}

/// One source file to read, returning only the blocks whose comparison
/// hashes differ from `expected`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct DifferingRead {
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    pub path: PathBytes,
    pub source: Option<RegisteredPath>,
    pub attempt: u32,
    pub len: u32,
    pub expected: Vec<ContentDigest>,
    /// Report only which blocks match, without the others' contents: a
    /// differing file is then copied whole another way.
    pub compare_only: bool,
}

/// Which blocks of one `DifferingRead` matched, the others' contents
/// concatenated with their payload hash, and the source's metadata rechecked
/// after reading.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct DifferingBlocks {
    pub source: Option<Entry>,
    pub matching: Vec<bool>,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    pub hash: ContentDigest,
}

/// A file published whole from new contents and blocks of the file it
/// replaces. Block `i` comes from the existing destination when `reuse[i]`
/// holds its comparison hash, and otherwise from the next bytes of `data`.
/// When every block is reused and the existing file still has the `basis`
/// fingerprint, or hashes as `reuse` again, that file is kept and only its
/// metadata is set. With `update_in_place`, the new blocks are written into
/// the existing file instead, where the receiver can vouch for it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SmallPatch {
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    pub path: PathBytes,
    pub copy_id: CopyId,
    pub len: u64,
    pub block: u64,
    pub reuse: Vec<Option<ContentDigest>>,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    /// Payload hash of `data`.
    pub hash: ContentDigest,
    pub basis: Option<FileFingerprint>,
    pub meta: Meta,
    pub flags: u8,
    /// Metadata flags for keeping the existing file.
    pub unchanged_flags: u8,
    pub condition: TargetCondition,
    /// `--in-place=update`: write the new blocks into the existing file at
    /// `path`, and finish it with `meta` under `flags`, when the receiver
    /// can vouch for that (`fsops::vouch::update_refusal`). Otherwise the
    /// patch is published through a stage, and the outcome says why
    /// (`SmallPatched::replaced`). A compact update may arrive in pieces,
    /// but must fit a single batch patch and is checked in full at commit.
    pub update_in_place: bool,
    /// The copy may not replace the existing file, which the patch must
    /// reproduce (`--if-exists=error-if-different`): the receiver keeps it,
    /// or the patch fails with nothing written.
    pub keep_only: bool,
    /// The whole file must have this hash, whether it is staged or kept, or
    /// nothing is changed. Not for an update in place or a streamed patch.
    pub expected_hash: Option<crate::hashing::ExpectedHashes>,
    /// Publish a new file even if the existing one already has the patch's
    /// contents. The planner found that the receiver would not change its
    /// metadata, and other names are to be linked to the result: kept, the
    /// existing file could still be one with names of another group.
    pub replace: bool,
}

impl SmallPatch {
    /// How many bytes of the file its blocks that are not reused hold: the
    /// new data the patch carries, the last block possibly short. Blocks
    /// listed past the file's end hold nothing.
    pub(crate) fn new_bytes(&self) -> u64 {
        self.reuse
            .iter()
            .enumerate()
            .filter(|(_, reuse)| reuse.is_none())
            .map(|(index, _)| {
                let off = (index as u64).saturating_mul(self.block);
                self.block.min(self.len.saturating_sub(off))
            })
            .fold(0, u64::saturating_add)
    }
}

/// The outcome of one file of a patch batch.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct SmallPatched {
    /// When the existing file was kept, its metadata outcome.
    pub kept: Option<MetadataOutcome>,
    /// The kept or published inode, when the flags asked for it.
    pub identity: Option<(u64, u64)>,
    /// The receiver would not change the existing file in place, for this
    /// reason, and replaced it: it would not update it in place
    /// (`SmallPatch::update_in_place`), or keep it with new metadata.
    pub replaced: Option<ReplaceReason>,
}

/// Why one file of a patch batch failed.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct SmallPatchError {
    pub error: WireError,
    /// The existing file already held the patch's contents, and only
    /// keeping it, by setting its metadata, failed. Nothing was published in
    /// its place, and copying it again would rewrite the same contents.
    pub matched: bool,
    /// The file no longer met the patch's target condition, so nothing was
    /// kept or written. Compared again, under a fresh condition, it may
    /// still be kept or patched.
    pub stale_condition: bool,
    /// The receiver had begun writing the existing file in place
    /// (`SmallPatch::update_in_place`), which may now hold some of its new
    /// contents: the file fails as it is, as an in-place file whose write
    /// fails does, rather than being copied again.
    pub written: bool,
}

impl SmallPatchError {
    /// Whether the sender tries the file again: compared again under a fresh
    /// condition when it was stale, and otherwise copied whole. Only a file
    /// that already matched, or that the receiver began writing in place,
    /// fails as it is. A receiver that lists its own results leaves a
    /// retried file's outcome to the retry.
    pub fn retried(&self) -> bool {
        !self.matched && !self.written
    }
}

/// Contents and integrity hash for one successful `SmallRead`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SmallBlock {
    /// Source metadata rechecked after reading, before returning the payload.
    pub source: Option<Entry>,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    pub hash: ContentDigest,
}

/// Which contents a receiver wants along with a listing (`early_contents`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ContentsAhead {
    /// None if they take more than this together with their attributes.
    pub bytes: u32,
    /// Nor if they take more than this as they are sent, compressed. But that does not matter
    /// if TCP sends as much at once after a pause as before.
    pub after_pause: u32,
    /// Only those of files with a later status change.
    pub since: Option<(i64, u32)>,
    /// Only those of files that are no larger.
    pub largest: u64,
    /// Only those of the sources that are files themselves, not of files in one.
    pub only_sources: bool,
    /// Only those of the first of several links of a file. The others are linked.
    pub one_link: bool,
}

impl SmallBlock {
    /// What it takes with the attributes of the file.
    pub(crate) fn bytes_with_attributes(&self) -> u64 {
        let attributes = (self.source.as_ref()).and_then(|entry| entry.inode_metadata.as_ref());
        (self.data.len() + attributes.map_or(0, |attributes| attributes.size_hint())) as u64
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Meta {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub mtime_nsec: u32,
    pub inode_metadata: Option<Box<crate::inode_metadata::InodeMetadata>>,
}

impl Meta {
    pub(crate) fn size_hint(&self) -> usize {
        64 + self.inode_metadata.as_ref().map_or(0, |m| m.size_hint())
    }

    /// Selected ownership differences, retaining a mapping's requirement
    /// only for the corresponding field.
    pub(crate) fn ownership_changes(&self, flags: u8, uid: u32, gid: u32) -> u8 {
        let mut changes = 0;
        if flags & flags::OWNER != 0 && self.uid != uid {
            changes |= flags::OWNER | (flags & flags::REQUIRE_OWNER);
        }
        if flags & flags::GROUP != 0 && self.gid != gid {
            changes |= flags::GROUP | (flags & flags::REQUIRE_GROUP);
        }
        changes
    }
}

/// Which parts of a `Meta` to apply.
pub(crate) mod flags {
    pub const MODE: u8 = 1;
    pub const OWNER: u8 = 2;
    pub const GROUP: u8 = 4;
    pub const TIMES: u8 = 8;
    /// The mode is the receiver's to choose, with `Meta::mode` as the
    /// source's proposal: without `-p`, an existing object keeps its mode
    /// and a new one gets the proposal's permission bits as creating it
    /// limits them (see `fsops::receiver_mode`).
    pub const RECEIVER_MODE: u8 = 16;
    pub const MODE_MASK: u8 = MODE | RECEIVER_MODE;
    /// Explicit mapping ownership must succeed, unlike best-effort preservation.
    /// These modifiers require the corresponding OWNER/GROUP flag and authority.
    pub const REQUIRE_OWNER: u8 = 32;
    pub const REQUIRE_GROUP: u8 = 64;
    /// Return the identity of the held, completed inode for hardlink followers.
    /// This changes only the reply; restricted grants authorize it with
    /// hard links.
    pub const REPORT_IDENTITY: u8 = 128;
    /// The ownership a request selects. A metadata repair that sends only
    /// what changed still sends these, so that the receiver knows which
    /// owner and group the file is to end with (`fsops::vouch`).
    pub const OWNERSHIP: u8 = OWNER | GROUP | REQUIRE_OWNER | REQUIRE_GROUP;
}

/// Best-effort kernel counters for one end of a TCP data socket. `None` means
/// the platform or returned kernel structure does not expose that field; a
/// reported zero is therefore a genuine measurement. A connection over UDP
/// counts for itself, and names its congestion control `UDP`.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub(crate) struct TcpSocketStats {
    pub congestion_control: Option<String>,
    pub bytes_sent: Option<u64>,
    pub bytes_retransmitted: Option<u64>,
    pub segments_sent: Option<u64>,
    pub segments_received: Option<u64>,
    pub retransmissions: Option<u64>,
    pub rtt_us: Option<u64>,
    pub rtt_variance_us: Option<u64>,
    pub min_rtt_us: Option<u64>,
    pub send_cwnd_bytes: Option<u64>,
    pub delivery_rate: Option<u64>,
    pub busy_time_us: Option<u64>,
    pub receive_window_limited_us: Option<u64>,
    pub send_buffer_limited_us: Option<u64>,
    pub ecn_ce_delivered: Option<u64>,
    /// Bytes that arrived, in both directions together. Only for this process.
    #[serde(skip)]
    pub bytes_delivered: Option<u64>,
}

impl TcpSocketStats {
    pub(crate) const UDP: &str = "syq udp";

    pub(crate) fn is_udp(&self) -> bool {
        self.congestion_control.as_deref() == Some(Self::UDP)
    }
}

/// Helper telemetry decoded after the preamble's build identity check.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct TransportStatsReply {
    pub tcp: Option<TcpSocketStats>,
    pub(crate) observation: Option<crate::transfer_observations::ServerSnapshot>,
    pub solicited: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Which {
    Final,
    Partial,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) enum Op {
    Mkdir {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
        mode: u32,
        condition: TargetCondition,
    },
    /// Create a symlink, given `meta` under `flags` before it is published
    /// at `path`: a later change of its metadata creates it again.
    Symlink {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        target: PathBytes,
        condition: TargetCondition,
        meta: Meta,
        flags: u8,
    },
    /// Create a device node, FIFO or socket, given its metadata as a
    /// symlink is.
    Mknod {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
        mode: u32,
        rdev: u64,
        condition: TargetCondition,
        meta: Meta,
        flags: u8,
    },
    SetMeta {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
        meta: Meta,
        flags: u8,
        condition: TargetCondition,
        /// A directory's metadata: the receiver refuses anything else at
        /// `path`, so that an object put there in place of the directory
        /// never takes the directory's owner, group or mode.
        directory: bool,
    },
    /// Apply metadata to a regular file only if the path still satisfies the
    /// planner's condition.
    SetFileMetaIfSame {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
        condition: TargetCondition,
        meta: Meta,
        flags: u8,
    },
    /// Publish another name for a validated regular-file representative.
    Hardlink {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        source: PathBytes,
        dev: u64,
        ino: u64,
        /// What `path` must be when the link replaces it. Ordinary senders
        /// send `Any`; a restricted receiver binds it to its signed
        /// existing-object policy.
        condition: TargetCondition,
    },
    /// Remove whatever currently occupies the path, recursively when it is a
    /// directory. Planned deletion uses Unlink/Rmdir instead.
    Remove {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
    },
    /// Remove an empty directory.
    Rmdir {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
    },
    /// Remove a non-directory; a directory that has appeared there is an
    /// error, never recursed into (used by --delete for planned leaves).
    Unlink {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
    },
}

/// An `Op::SetMeta`'s share of its request (`Op::size_hint`).
pub(crate) fn set_meta_size_hint(path: &[u8], meta: &Meta) -> usize {
    path.len() + meta.size_hint() + 64
}

impl Op {
    pub(crate) fn size_hint(&self) -> usize {
        match self {
            Self::SetMeta { path, meta, .. } | Self::SetFileMetaIfSame { path, meta, .. } => {
                set_meta_size_hint(path, meta)
            }
            Self::Hardlink { path, source, .. } => path.len() + source.len() + 64,
            Self::Symlink {
                path, target, meta, ..
            } => path.len() + target.len() + meta.size_hint() + 64,
            Self::Mknod { path, meta, .. } => path.len() + meta.size_hint() + 96,
            Self::Mkdir { path, .. }
            | Self::Remove { path }
            | Self::Unlink { path }
            | Self::Rmdir { path } => path.len() + 96,
        }
    }
}

/// The most a failed `Op::SetMeta` of `path` adds to its request's `Applied`
/// reply: that of any operation on the path (`failed_path_hint`), and an
/// attribute's name when ACLs or extended attributes are preserved: an
/// error applying them names one, of at most 255 bytes, as a list of
/// numbers (`InodeMetadata::failure_hint`). No error of this operation
/// names the path more than twice: opening its metadata handle names it
/// for the request and again beneath the destination root.
pub(crate) fn failed_set_meta_hint(path: &[u8], meta: &Meta) -> usize {
    failed_path_hint(path)
        + meta
            .inode_metadata
            .as_ref()
            .map_or(0, |inode| inode.failure_hint())
}

/// The most the failure of an operation on `path` that names no other path
/// or attribute adds to its request's `Applied` reply: the receiver's error,
/// as text, and its other fields. This holds for setting a directory's
/// metadata (`failed_set_meta_hint` adds attributes), creating a directory
/// and removing an entry (`Op::Mkdir`, `Op::Rmdir`, `Op::Unlink`), and
/// widening a directory's owner permissions (`Request::WidenDirectories`).
///
/// The text names the path as the receiver displays it, in which each byte
/// that is not UTF-8 shows as a three-byte replacement character. No error
/// of these operations names it more than twice (a no-replace creation
/// whose name was taken names it in that condition and in the creation that
/// failed); three are allowed for. The rest of the text is fixed wording and
/// the system's description of the error, well under 320 bytes with the
/// error's other fields.
pub(crate) fn failed_path_hint(path: &[u8]) -> usize {
    3 * String::from_utf8_lossy(path).len() + 320
}

/// What the failure of a small file's publication (a `SmallPut` or a
/// `SmallPatch`) adds to its batch's reply: that of an operation on its
/// path (`failed_path_hint`), where an error may name instead the staged
/// file beside it, whose name is up to 26 bytes longer
/// (`fsops::partial_path_with_name_max`).
///
/// An error applying preserved extended attributes also names one, of at
/// most 255 bytes, escaped: about 1,020 bytes this leaves out, so that
/// copies preserving attributes form the groups of ordinary copies. The
/// other half of the reply's frame holds it: a group holds at most 4,096
/// files, and with every one of them naming such an attribute the reply
/// stays under about 7 MB.
pub(crate) fn failed_small_file_hint(path: &[u8]) -> usize {
    failed_path_hint(path) + 3 * 32
}

/// What the failures of a group of small files, added in order, could add
/// to its reply (`failed_small_file_hint`), for ending the group before it
/// passes `METADATA_REPLY_BYTES`. Its paths are read only when a group
/// could come near that: until then a path's length alone bounds what it
/// shows (three bytes for each), as it does for every group of ordinary
/// paths, which a small-file copy forms for each of its files.
#[derive(Default)]
pub(crate) struct SmallFileReplies {
    bytes: usize,
    /// `bytes` counts each path as shown, not by its length alone.
    exact: bool,
}

impl SmallFileReplies {
    fn bound(len: usize) -> usize {
        3 * (3 * len + 32) + 320
    }

    /// Whether the failure of a path of `len` bytes still fits after those
    /// of the group, the paths already added since the last `start`. What
    /// the failures of the group and of the path add
    /// (`failed_small_file_hint`) is asked for only when the group could
    /// come near the limit, so that their paths need not be built before.
    pub(crate) fn fits(
        &mut self,
        len: usize,
        group: impl FnOnce() -> usize,
        path: impl FnOnce() -> usize,
    ) -> bool {
        if !self.exact {
            if self.bytes.saturating_add(Self::bound(len)) <= METADATA_REPLY_BYTES {
                return true;
            }
            self.bytes = group();
            self.exact = true;
        }
        self.bytes.saturating_add(path()) <= METADATA_REPLY_BYTES
    }

    /// Add the failure of a path of `len` bytes, which `fits` allowed or
    /// which starts a group; `path` is what it adds, as `fits` asks.
    pub(crate) fn add(&mut self, len: usize, path: impl FnOnce() -> usize) {
        let bytes = if self.exact { path() } else { Self::bound(len) };
        self.bytes = self.bytes.saturating_add(bytes);
    }

    /// Start a new group.
    pub(crate) fn start(&mut self) {
        *self = Self::default();
    }
}

/// Receiver-observed mode and identity before temporary directory access.
#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub(crate) struct DirectoryMode {
    pub mode: u32,
    pub dev: u64,
    pub ino: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct DestinationRoot {
    pub ticket: DescriptorTicket,
    pub request_prefix: PathBytes,
}

/// Serialized identity of one exact non-directory source selection. The
/// descriptor session and every initialized worker keep the originally opened
/// object alive while workers use this identity to reject a replaced name
/// beneath the retained parent. Symlink targets are snapshotted through that
/// opened object and are never reread through the mutable name.
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct SourceLeafIdentity {
    pub dev: u64,
    pub ino: u64,
    pub file_type: u32,
    pub symlink_target: Option<PathBytes>,
    /// Captured before reading an explicitly selected symlink target.
    pub symlink_atime: Option<crate::inode_metadata::Timestamp>,
}

/// One operator source selection registered by the endpoint control session.
/// `selection` is either empty beneath a selected directory or a literal leaf
/// beneath its selected parent.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct RegisteredSourceRoot {
    /// Performance hint only; never authority or a resume identity.
    pub filesystem: Option<FilesystemHint>,
    pub ticket: DescriptorTicket,
    /// Pins an exact non-directory selection. FIFO sources on platforms
    /// without an inert metadata descriptor omit this ticket; their parent
    /// and expected identity still constrain the selection.
    pub leaf_ticket: Option<DescriptorTicket>,
    pub selection: RegisteredPath,
    /// Present only for an exact leaf. Workers retain `leaf_ticket` when
    /// available; an unpinned FIFO has identity checks but no inode-reuse guard.
    pub expected_leaf: Option<SourceLeafIdentity>,
    /// A selected directory's permission bits when it was registered, so a
    /// coordinator that creates a destination for its contents needs no
    /// lookup of its own. None for an exact leaf.
    pub directory_mode: Option<u32>,
    /// The device and inode of the symlink that the source path named, if that
    /// was followed. A move removes it, and not what it leads to.
    pub followed_link: Option<(u64, u64)>,
}

impl RegisteredSourceRoot {
    pub(crate) fn validate(&self) -> Result<()> {
        if !self.ticket.is_directory() {
            bail!("source root requires a directory descriptor ticket");
        }
        if self.ticket.root_id() != self.selection.root() {
            bail!("source root ticket and registered path identify different roots");
        }
        let exact_leaf = !self.selection.relative.is_empty();
        if exact_leaf != self.expected_leaf.is_some() {
            bail!("source root leaf selection and expected identity disagree");
        }
        let unpinned_fifo = self
            .expected_leaf
            .as_ref()
            .is_some_and(|expected| expected.file_type == crate::sys::MODE_FIFO)
            && self.leaf_ticket.is_none();
        if exact_leaf != self.leaf_ticket.is_some() && !unpinned_fifo {
            bail!("source root leaf selection and expected identity disagree");
        }
        if exact_leaf && self.selection.relative.contains(&b'/') {
            bail!("exact source leaf selection must be one literal component");
        }
        if let Some(expected) = &self.expected_leaf {
            let is_symlink = expected.file_type == MODE_SYMLINK;
            if is_symlink != expected.symlink_target.is_some() {
                bail!("source leaf type and symlink target disagree");
            }
            if expected
                .symlink_target
                .as_ref()
                .is_some_and(|target| target.len() > libc::PATH_MAX as usize * 2)
            {
                bail!("registered source symlink target is too long");
            }
        }
        if let Some(ticket) = &self.leaf_ticket {
            if !ticket.is_source_leaf() {
                bail!("source leaf requires an exact-object descriptor ticket");
            }
            if ticket.root_id() != self.selection.root() {
                bail!("source leaf ticket and registered path identify different roots");
            }
            if !ticket.same_session(&self.ticket) {
                bail!("source parent and leaf tickets belong to different endpoint sessions");
            }
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SourceRootSelection {
    pub path: PathBytes,
    pub follow_root: bool,
}

/// One endpoint-local base for a batch of operator source selections. `None`
/// means the endpoint process's working directory. A confined base is the
/// native `--root` boundary; an unconfined base is native `--cwd` or the
/// process working directory.
#[derive(Serialize, Deserialize, Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SourceRootBase {
    pub path: Option<PathBytes>,
    pub confined: bool,
}

impl SourceRootBase {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.confined && self.path.is_none() {
            bail!("a confined source base requires an explicit path");
        }
        if let Some(path) = &self.path {
            Self::validate_path(path)?;
        }
        Ok(())
    }

    pub(crate) fn validate_path(path: &[u8]) -> Result<()> {
        if path.is_empty() {
            bail!("source base may not be empty");
        }
        if path.contains(&0) {
            bail!("source base contains NUL");
        }
        Ok(())
    }
}

/// Compare effective destination directories beneath the receiver's retained
/// operator selection with one exact source-directory capability. `suffixes`
/// are operator-relative spellings rather than transfer paths: an empty value
/// names the selected destination directory, and `.` or `..` retain their
/// ordinary component semantics.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct DirectoryAncestryCheck {
    pub source_root: DescriptorTicket,
    /// False for an exact file or symlink: the ticket then names its parent.
    pub source_is_directory: bool,
    pub suffixes: Vec<PathBytes>,
}

/// One source's relations: one for each of its check's `suffixes`, and one
/// for all of the request's `shared_suffixes` together. `shared` is the
/// relation of the first shared suffix that is `Same`, `Descendant` or
/// `Ancestor`; otherwise `SourceUnsearchable` if any is, else `Separate`.
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct SourceDirectoryRelations {
    pub relations: Vec<DirectoryRelation>,
    pub shared: DirectoryRelation,
    /// Device and inode of the source directory, or of an exact file's parent.
    pub directory: (u64, u64),
}

/// Relationship of one effective destination directory to its source root.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DirectoryRelation {
    Separate,
    Same,
    Descendant,
    /// The source lies beneath the effective destination directory.
    Ancestor,
    SourceUnsearchable,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) enum ConnectionRole {
    /// The one connection allowed to create endpoint-session capabilities and
    /// start its TCP data listener.
    Control,
    /// A data connection reserved for reading a source endpoint. Discovery
    /// metadata, block/file hashes, and range/small reads are confined to the
    /// registered roots.
    SourceWorker {
        /// Every registered parent and exact-object descriptor is acquired
        /// before HelloOk. Local and same-process TCP workers clone in process;
        /// a fresh SSH helper finishes SCM_RIGHTS receipt while single-threaded.
        roots: Vec<RegisteredSourceRoot>,
        /// Shared sender budget for a fresh SSH helper; TCP shares it in process.
        send_budget: Option<DescriptorTicket>,
    },
    /// A data connection used to mutate a destination endpoint. Unrestricted
    /// receivers require an exact registered root; restricted receivers derive
    /// their confinement from the signed grant and reject a supplied ticket.
    /// A same-machine worker may additionally receive source capabilities for
    /// `CopyLocal`; no other destination request may use them.
    DestinationWorker {
        destination: Option<DestinationRoot>,
        copy_sources: Vec<RegisteredSourceRoot>,
    },
    /// Brings files of the control connection's `SentAhead` (`Request::FilesAhead`), and
    /// does nothing else. A copy has one of these at most.
    FilesAhead,
    /// Measures how long messages take and sets the rate of the copy's budget
    /// (`crate::nice`). It may do nothing else.
    Pacer { budget: DescriptorTicket },
    /// Data workers share one exact file pinned by a stream control session.
    StreamWorker {
        ticket: DescriptorTicket,
        settings: crate::descriptor_copy::Settings,
    },
}

/// Asks for a UDP listener with the Hello, which everybody on the server may see. So its
/// answer has the secret. The other fields are as for `Request::UdpListen`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct EarlyUdp {
    pub port_lo: u16,
    pub port_hi: u16,
    pub client_ports: Vec<u16>,
}

/// Where that is, and what connections to it need.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub(crate) struct EarlyUdpListener {
    pub port: u16,
    pub secret: Vec<u8>,
    pub token: Vec<u8>,
    /// As in `TcpListening`. They tell this server and network from others, as far as the
    /// client remembers something of these.
    pub addrs: Vec<String>,
    pub client: Option<std::net::IpAddr>,
}

impl EarlyUdpListener {
    pub const TOKEN_LEN: usize = 16;
}

impl std::fmt::Debug for EarlyUdpListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EarlyUdpListener {{ port: {} }}", self.port)
    }
}

/// An existing private output and an optional donor are separate states.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Preparation {
    pub partial_size: Option<u64>,
    pub has_candidates: bool,
}

pub(crate) use syq_proto::payload::SparseExtent;

/// `extents`, of a range of `len` bytes that starts where a unit does, grown to
/// whole units (`MIN_HASH_BLOCK_BYTES`) with the zeros around them. A unit that
/// the range ends in is one of them. What is left of the gaps is whole units.
pub(crate) fn whole_unit_extents(len: u64, extents: &[SparseExtent]) -> Vec<SparseExtent> {
    let mut units: Vec<SparseExtent> = Vec::with_capacity(extents.len() + 1);
    let end = SparseExtent {
        off: len as u32,
        data: Vec::new(),
    };
    let ends_in_unit = !len.is_multiple_of(MIN_HASH_BLOCK_BYTES);
    for extent in extents.iter().chain(ends_in_unit.then_some(&end)) {
        let start = unit_start(u64::from(extent.off));
        let stop = u64::from(extent.off) + extent.data.len() as u64;
        let stop = stop.next_multiple_of(MIN_HASH_BLOCK_BYTES).min(len);
        // The last unit of one extent can be the first of the next.
        let shared = units
            .last()
            .is_some_and(|last| u64::from(last.off) + last.data.len() as u64 > start);
        if !shared {
            units.push(SparseExtent {
                off: start as u32,
                data: Vec::new(),
            });
        }
        let unit = units.last_mut().expect("an extent to grow");
        unit.data.resize((stop - u64::from(unit.off)) as usize, 0);
        let at = (extent.off - unit.off) as usize;
        unit.data[at..at + extent.data.len()].copy_from_slice(&extent.data);
    }
    units
}

/// Validate sparse extents against their declared logical length `len`.
pub(crate) fn validate_sparse_extents(len: u32, extents: &[SparseExtent]) -> io::Result<()> {
    if u64::from(len) > MAX_READ_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("sparse range length {len} exceeds {MAX_READ_BYTES}-byte protocol limit"),
        ));
    }
    if extents.len() > crate::sparse::MAX_SPARSE_EXTENTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too many sparse extents",
        ));
    }
    let mut cursor = 0u64;
    for extent in extents {
        if extent.data.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sparse range contains an empty data extent",
            ));
        }
        let start = u64::from(extent.off);
        if start < cursor {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sparse range extents overlap or are out of order",
            ));
        }
        let end = start
            .checked_add(extent.data.len() as u64)
            .filter(|end| *end <= u64::from(len))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sparse range extent extends past range length",
                )
            })?;
        cursor = end;
    }
    Ok(())
}

/// Materialize a validated sparse range into a flat zero-filled buffer.
pub(crate) fn expand_sparse(len: u32, extents: Vec<SparseExtent>) -> Vec<u8> {
    let mut out = vec![0u8; len as usize];
    for extent in extents {
        let start = extent.off as usize;
        out[start..start + extent.data.len()].copy_from_slice(&extent.data);
    }
    out
}

pub(crate) type Request = WireRequest<Payload>;

/// The path of a directory to scan, or of a source with what registered it.
pub(crate) type ScanRoot = (PathBytes, Option<RegisteredPath>);

// The writer and borrowed receiver view share one enum and field order.

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(bound(
    serialize = "Data: serde_bytes::Serialize",
    deserialize = "Data: serde_bytes::Deserialize<'de>"
))]
pub(crate) enum WireRequest<Data> {
    Hello {
        compress: bool,
        debug: bool,
        token: Vec<u8>,
        role: ConnectionRole,
        /// What the client calls this connection if it gives it up (`GaveUp`), which
        /// can be before the server has answered.
        number: Option<u64>,
        /// A replacement on the same restricted copy has a working route.
        /// The old UDP workers can no longer hear a shutdown.
        retire_udp: bool,
        /// Have a control connection's answer name a UDP listener.
        udp: Option<EarlyUdp>,
    },
    /// Ask the server to accept data connections over TCP (see crypto.rs).
    /// `key` is None for plaintext; `token` authenticates plaintext connections.
    TcpListen {
        key: Option<Vec<u8>>,
        token: Vec<u8>,
        port_lo: u16,
        port_hi: u16,
        congestion_control: Option<String>,
        /// Compressed source-response bytes per second across this listener,
        /// for a source. A restricted destination sends no file data and
        /// refuses it; a restricted source paces at the rate it approved.
        send_rate: Option<u64>,
    },
    /// Also accept data connections over UDP (`syq_proto::udp`), at the
    /// addresses the reply to `TcpListen` gives. `secret` seals every packet.
    /// The client is going to ask for the listener from its `client_port`, which
    /// the server has its own firewall let in. The other fields are as for
    /// `TcpListen`. Restricted copies check both against the approved command.
    UdpListen {
        secret: Vec<u8>,
        token: Vec<u8>,
        port_lo: u16,
        port_hi: u16,
        send_rate: Option<u64>,
        client_port: Option<u16>,
    },
    /// Some of the files that the copy's `SentAhead` says come this way
    /// (`ConnectionRole::FilesAhead`), or none once there are no more. Not answered.
    FilesAhead(Vec<FileAhead>),
    /// `ignore`: gitignore-style patterns relative to `root` (see scan.rs).
    /// `report_ignored`: also send the paths the patterns pruned (ScanIgnored).
    Scan {
        root: PathBytes,
        /// Authoritative registered source reference. Without one, `root` is
        /// beneath the session's destination root.
        source: Option<RegisteredPath>,
        follow_root: bool,
        ignore: Vec<String>,
        report_ignored: bool,
    },
    /// List at most one bounded page of names in a single directory. This is
    /// a read-only control-connection operation used by shell completion.
    ListDir {
        directory: PathBytes,
        /// When present, the resolved directory must remain beneath this root.
        confined_root: Option<PathBytes>,
        prefix: PathBytes,
        limit: u16,
        symlink_policy: OperatorSymlinkPolicy,
        /// Reply with DetailedDirectoryEntries, adding on-demand metadata.
        detailed: bool,
        /// Report a final symlink to a directory as a directory. Removal
        /// completion clears this while keeping `symlink_policy` for the
        /// directory being listed.
        follow_final_symlinks: bool,
    },
    /// Resolve all native removal selectors to endpoint-owned handles before
    /// mutation, then remove through those handles using an endpoint-local
    /// worker pool.
    NativeRemove {
        cwd: Option<PathBytes>,
        root: Option<PathBytes>,
        selections: Vec<NativeRemoveSelection>,
        follow_symlinks: bool,
        dry_run: bool,
        /// Zero selects endpoint-local automatic deletion tuning. Nonzero
        /// counts remain fixed. Helpers enforce matching build identities.
        workers: usize,
    },
    /// lstat each path; with `follow`, stat through symlinks instead.
    StatMany {
        #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
        paths: Vec<PathBytes>,
        /// Authoritative registered source references. Parallel `paths` are
        /// used only outside a source session.
        sources: Option<Vec<RegisteredPath>>,
        follow: bool,
    },
    /// Resolve an operator-supplied directory component by component. A
    /// missing suffix is accepted only when requested. With `require_search`,
    /// also require kernel-checked search access to the selected directory:
    /// a copy that cannot widen its destination refuses one it cannot enter,
    /// as rsync does.
    CheckOperatorDirectory {
        path: PathBytes,
        allow_missing: bool,
        symlink_policy: OperatorSymlinkPolicy,
        require_search: bool,
    },
    /// Compare candidate directories beneath the retained operator selection
    /// with exact source-directory descriptors. This is a control-only safety
    /// query and never reopens either operator pathname. Every check's source
    /// is also compared with each of `shared_suffixes`, which the receiver
    /// resolves once for all of them.
    ///
    /// With `access`, the check may briefly add owner search permission to
    /// owned directories it must enter. `Some(false)` means the selected
    /// directory is the parent of an exact placement and keeps its mode. The
    /// receiver restores modes before returning DirectoryRelations.
    CheckOperatorDirectoryAncestry {
        checks: Vec<DirectoryAncestryCheck>,
        shared_suffixes: Vec<PathBytes>,
        access: Option<bool>,
    },
    /// Resolve every operator source selection, then atomically register its
    /// opened directory or parent descriptor. Only a control connection may
    /// create these endpoint-session capabilities, and it may do so only once
    /// so every issued worker identity keeps its original pins alive.
    RegisterSourceRoots {
        base: SourceRootBase,
        selections: Vec<SourceRootSelection>,
        symlink_policy: OperatorSymlinkPolicy,
        /// Fixed source workers that can share the control helper process.
        /// Automatic copies pass zero: estimate only the registry and control
        /// session, not speculative future workers. This reserves no handles.
        shared_workers: usize,
        /// Estimated concurrent independent-worker claims for a fixed worker
        /// count; automatic copies pass zero.
        independent_handoff_workers: usize,
    },
    /// Create the missing suffix retained by CheckOperatorDirectory, then
    /// return the selected directory's stable identity and whether this
    /// request created it (`OperatorDirectoryCreated`).
    CreateOperatorDirectory {
        mode: u32,
        /// Refuse a concurrently-created final directory instead of reusing
        /// it. Intermediate directories may still be shared safely.
        require_absent: bool,
    },
    /// Register the destination directory retained by the preceding operator
    /// walk. Only the control connection may create this session capability.
    AnchorDestination {
        /// The device and inode number it must have, or None for the one
        /// that `CreateOperatorDirectory`, sent just before, returns.
        expected: Option<(u64, u64)>,
        request_prefix: PathBytes,
    },
    /// Inspect the filesystem containing the receiver's retained destination
    /// directory. `target` selects an observed descendant directory when
    /// exact placement retains its parent rather than the directory itself.
    DestinationFilesystemInfo {
        /// Only meaningful for an existing selected destination directory.
        /// Failure to prove emptiness is reported as None, not as an error.
        check_empty: bool,
        target: Option<DestinationFilesystemTarget>,
    },
    /// Look up the destination `root`. If that settles which directory the
    /// copy writes into, also select it, inspect its filesystem and register
    /// it, in one round trip instead of one after another
    /// (`CheckOperatorDirectory`, `DestinationFilesystemInfo` and
    /// `AnchorDestination`). None of it changes a file, except that a missing
    /// directory is created if the sender has nothing left to decide first.
    PrepareDestination {
        root: PathBytes,
        /// Which directory the copy writes into. It is also the prefix of
        /// later requests.
        within: DestinationDirectory,
        symlink_policy: OperatorSymlinkPolicy,
        require_search: bool,
        create: Option<NewDestinationDirectory>,
        /// What the copy will ask about first, to look up along with this
        /// if the root is a directory that holds anything.
        names: Option<PlannedNames>,
        /// What it will probably send then, to use if these show that it does.
        ahead: Option<SentAhead>,
    },
    Apply {
        ops: Vec<Op>,
    },
    /// `Apply` these, unless a file of a batch that came before them on this
    /// connection could not be written. Answered with `NotApplied` then.
    ApplyAfterFiles {
        ops: Vec<Op>,
    },
    /// `Apply` each of these in turn. Each is authorized, run and answered like
    /// one sent once the one before it was answered. So if one fails in a way
    /// that ends the copy's changes, the rest, and those of the next requests of
    /// this kind, are answered with `NotApplied`. If the connection is lost, or
    /// a signal ends the receiver or the service that it belongs to, it starts
    /// no more of them, and on no further removal of the one under way.
    Applies(Vec<Vec<Op>>),
    /// Inspect a destination batch in one turn. Leaf stats are returned only
    /// when nothing else is in the place of a directory, so callers can
    /// preserve parent-before-child replacement.
    PlanBatch {
        #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
        directories: Vec<PathBytes>,
        #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
        others: Vec<PathBytes>,
        /// Fail on unreadable entries instead of treating them as absent.
        strict_metadata: bool,
    },
    /// Compare directories of the destination that `PrepareDestination` has selected
    /// with what the sender has read of its source.
    CompareDirectories {
        groups: Vec<DirectoryGroup>,
        rule: CompareRule,
        /// The most time to spend on it.
        most: std::time::Duration,
    },
    /// Inspect and, when requested, create/adjust the write target for `path`.
    /// Returns Prepared with the private size observed before adjustment and
    /// whether donor discovery deferred creation to SeedBasis. A
    /// false `create_if_missing` lets content-identical final files complete
    /// without ever allocating a sidecar.
    /// `mode` and `flags` describe the publication mode, a proposal under
    /// `flags::RECEIVER_MODE`. Omitting both mode flags requests a private
    /// sidecar until Finalize supplies the mode. The receiver creates an
    /// `--inplace` file and a sidecar from them, the sidecar private while
    /// `acl` says an ACL will follow.
    /// `scanned` is what the sender's scan found at `path`.
    Prepare {
        path: PathBytes,
        size: u64,
        inplace: bool,
        copy_id: CopyId,
        mode: u32,
        flags: u8,
        acl: bool,
        scanned: ScannedDestination,
        attempt: u32,
        create_if_missing: bool,
        /// The group publication gives the file, when it sets one. A new
        /// in-place file that would start with another group is created
        /// owner-only.
        group: Option<u32>,
        /// `--in-place=update`: an existing file at `path` is written in
        /// place when the receiver can vouch for it, and refused with
        /// `WireIoKind::ReplaceRequired` otherwise.
        update: Option<Box<InPlaceUpdate>>,
    },
    /// Hash an existing final file and retain that open inode as the repair
    /// basis until FinishBasis or SeedBasis consumes it. Offset zero opens a
    /// new basis; subsequent windows hash that same descriptor.
    HashAndHold {
        off: u64,
        path: PathBytes,
        copy_id: CopyId,
        block: u64,
        len: u64,
        condition: TargetCondition,
        /// As in `Prepare`: the receiver says, with the hashes, whether it
        /// would update the file in place (`Response::HeldHashes::refused`).
        update: Option<Box<InPlaceUpdate>>,
    },
    /// Apply metadata through the retained basis descriptor. If another job
    /// renamed over the final path meanwhile, its complete file remains the
    /// winner and this only touches the now-unlinked old inode.
    FinishBasis {
        expected_hash: Option<crate::hashing::ExpectedHashes>,
        path: PathBytes,
        copy_id: CopyId,
        meta: Meta,
        flags: u8,
        condition: TargetCondition,
    },
    /// Copy one optional donor into the private sidecar and return hashes of
    /// the exact buffers written. The controller must repair differing blocks
    /// before publication. An existing private sidecar is hashed without copying.
    SeedBasis {
        path: PathBytes,
        copy_id: CopyId,
        len: u64,
        /// Matching byte ranges in the final file, or None when it has not
        /// been compared. These hints never limit partial/retry donor reuse.
        final_ranges: Option<Vec<(u64, u64)>>,
        block: u64,
        attempt: u32,
        /// Clone the final file `final_ranges` select into the sidecar where
        /// the filesystem can, and hash those ranges from the sidecar, rather
        /// than copying them. The file may have changed since it was
        /// compared: the hashes show what the sidecar holds.
        clone_final: bool,
    },
    /// Receiver-side copy of a same-machine file (Linux copy_file_range,
    /// macOS cloning, or an eligible sequential userspace fallback).
    /// `CopyLocalUnsupported` tells the caller to use the normal streaming path.
    CopyLocal {
        source: RegisteredPath,
        dst: PathBytes,
        inplace: bool,
        /// A source-change retry with block reuse disabled may replace its
        /// completed partial instead of falling back to streamed resumption.
        replace_partial: bool,
        /// Automatic worker count or one requested worker. Also used for
        /// staged cross-filesystem copies that can use a single writer.
        allow_sequential_nfs_fallback: bool,
        /// The planner has multiple files, so whole-file writers can run in
        /// parallel.
        allow_sequential_local_fallback: bool,
        copy_id: CopyId,
        size: u64,
        /// The mode an in-place file this creates starts with
        /// (`fsops::inplace_creation_mode`).
        mode: u32,
        /// The group publication gives the file, when it sets one, as in
        /// `Prepare`.
        group: Option<u32>,
        /// As in `Prepare`.
        update: Option<Box<InPlaceUpdate>>,
    },
    HashBlocks {
        off: u64,
        path: PathBytes,
        /// Authoritative for source hashing when present. Destination hashing
        /// omits it; a confined source session rejects an omission.
        source: Option<RegisteredPath>,
        which: Which,
        copy_id: CopyId,
        block: u64,
        len: u64,
        attempt: u32,
    },
    ReadRange {
        path: PathBytes,
        /// Authoritative source capability. A confined source session rejects
        /// an omission instead of falling back to `path`.
        source: Option<RegisteredPath>,
        attempt: u32,
        off: u64,
        len: u32,
    },
    /// Read a complete small-file batch in one frame and response.
    ReadSmallBatch(Vec<SmallRead>),
    WriteRange {
        path: PathBytes,
        inplace: bool,
        copy_id: CopyId,
        attempt: u32,
        off: u64,
        hash: ContentDigest,
        #[serde(with = "serde_bytes")]
        data: Data,
    },
    Finalize {
        expected_hash: Option<crate::hashing::ExpectedHashes>,
        path: PathBytes,
        inplace: bool,
        copy_id: CopyId,
        meta: Meta,
        flags: u8,
        /// What the sender's scan found at `path`.
        scanned: ScannedDestination,
        condition: TargetCondition,
        /// Preparing the file found partials earlier copies left for it:
        /// once it is published, remove those nothing is writing.
        earlier_partials: bool,
    },
    /// Verify and atomically publish a complete small-file batch in one frame.
    PutSmallBatch(Vec<SmallPut>),
    FileHash {
        path: PathBytes,
        /// Authoritative for source hashing when present. Destination hashing
        /// omits it; a confined source session rejects an omission.
        source: Option<RegisteredPath>,
    },
    /// Up to `MAX_HASHED_FILES` `FileHash` requests in one. Each file is
    /// authorized, opened and read as by a request of its own.
    FileHashBatch(Vec<HashedFile>),
    /// Absolute, normalized form of a path on this endpoint (symlinks in the
    /// existing prefix resolved).
    Canonicalize {
        path: PathBytes,
    },
    /// Kernel TCP_INFO/TCP_CONNECTION_INFO for this end of a direct data
    /// socket. SSH data transports report None at the coordinator instead of
    /// sending this request.
    TransportStats,
    /// Start a command-restricted receiver's own results for the invoking
    /// machine, before any change; `records` asks it to list each change as
    /// well as its totals. Its frames then arrive unsolicited.
    DestinationResults {
        records: bool,
    },
    /// End the receiver's results: the grant's authority to change anything
    /// ends, and the final frame follows once requests in flight settle.
    FinishDestinationResults,
    Shutdown,
    /// Experimental source-only stream. Start replies Ok, then emits Block
    /// frames (or one error). StopReadStream is required even at the end of the
    /// interval; ReadStreamDone fences every frame belonging to this stream.
    ReadStream(ReadStreamRequest),
    StopReadStream,
    /// No filesystem operation: fence replies to preceding streaming writes.
    WriteStreamFence,
    /// One-way: the client gave up these worker connections of its copy, by the
    /// numbers in their `Hello`, and will do again what they left unanswered.
    /// By the time the next request is carried out, nothing that arrived on them, or
    /// still arrives, takes effect any more.
    GaveUp(Vec<u64>),
    /// One-way: the client is far away, as `compression::Link` has it, so
    /// the replies to this copy are to be compressed for that.
    IsFar,
    /// One-way, monotonic reduction of an active source stream's read limit.
    /// Keep original frame boundaries: a final block may straddle this limit.
    /// StopReadStream is still required, even if the source has passed `end`.
    ShrinkReadStream {
        end: u64,
    },
    /// Install a signed mapping on the restricted control connection before filesystem requests.
    MappingChunk {
        offset: u64,
        data: Vec<u8>,
        finish: bool,
    },
    /// Destination lookup for pruning. Unlike planning stats, errors other
    /// than a missing path fail the request rather than looking absent.
    PruneLookup {
        #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
        paths: Vec<PathBytes>,
    },
    /// Tell for groups of names at the destination that look alike whether two in one
    /// are the same entry. As with `PruneLookup`, other errors than that a name is
    /// missing fail the request.
    JudgeNames {
        #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
        paths: Vec<PathBytes>,
        /// How many of `paths` each group has, one after the other.
        groups: Vec<u32>,
    },
    ConfigureHashing(crate::hashing::HashPolicy),
    ValidateDigest {
        path: PathBytes,
        expected: crate::hashing::ExpectedHashes,
    },
    /// Several `ValidateDigest` requests in one.
    ValidateDigestBatch(Vec<(PathBytes, crate::hashing::ExpectedHashes)>),
    DescriptorCopy(crate::descriptor_copy::Operation),
    /// Reuse a drained stream worker within its original endpoint session.
    /// None releases its file before the control connection publishes it.
    BindStream(Option<(DescriptorTicket, crate::descriptor_copy::Settings)>),
    ConfigurePreservation {
        selection: crate::inode_metadata::Selection,
        sparse: bool,
        destination: bool,
        /// The copy belongs to `syq rsync` and does some things as rsync does.
        /// A new directory whose mode lacks owner access gets that mode only
        /// after its contents. The holes of a source are filled, unless the
        /// copy is `sparse`.
        follows_rsync: bool,
        /// The copy keeps existing files and copies hard links: a hard link
        /// gives a new name only to a file this copy created
        /// (`fsops::owned`).
        own_links: bool,
        /// The copy skips a file whose condition the receiver finds unmet
        /// (`--if-exists=keep`, `--only-existing`), so the receiver lets
        /// such a file's partial go rather than keep it for a later copy.
        skips_unmet_conditions: bool,
        /// The copy keeps existing files (`--if-exists=keep`) and accepts
        /// that a name another program takes in the moment before
        /// publication is replaced: where the filesystem has no atomic
        /// no-replace rename, as NFS, a new file held to a free name is
        /// renamed into place without a check, as an ordinary copy did
        /// before. Only ordinary receivers accept it.
        unchecked_keep: bool,
        /// The copy gives files the group of their source, so it helps the sender to
        /// know which ones the receiver can set (`OrdinaryAccount::groups`).
        sets_groups: bool,
    },
    NativeMap(crate::native_map::Options),
    /// List entries for `syq find` and `syq ls`.
    NativeFind(crate::native_find::Options),
    /// Stage a private basis without reading source data or hashing the whole file.
    StageBasis {
        path: PathBytes,
        copy_id: CopyId,
        len: u64,
        block: u64,
        allow_final: bool,
        attempt: u32,
    },
    /// Hash one bounded window of the prepared private output.
    HashWindow {
        final_basis: bool,
        path: PathBytes,
        copy_id: CopyId,
        off: u64,
        len: u32,
        block: u64,
        attempt: u32,
    },
    /// Commit the exact destination buffer previously hashed for this window.
    ReuseComparedRange {
        path: PathBytes,
        copy_id: CopyId,
        attempt: u32,
        off: u64,
        len: u32,
    },
    /// Read once, returning either a match or those same bytes for writing.
    ReadComparedRange {
        path: PathBytes,
        source: Option<RegisteredPath>,
        attempt: u32,
        off: u64,
        len: u32,
        expected: ContentDigest,
    },
    /// Allocate one source-side budget shared by TCP and independent SSH workers.
    CreateSendBudget {
        rate: u64,
        /// Begin slowly, since a `ConnectionRole::Pacer` is about to set the rate.
        gently: bool,
    },
    /// Say when this arrived, and set how fast all senders of the budget may send
    /// together, if they are at that end. Only for a `ConnectionRole::Pacer`.
    Pace {
        rate: Option<u64>,
    },
    /// Hash the blocks of existing destination files with the comparison
    /// algorithm.
    HashExistingBatch {
        block: u64,
        files: Vec<ExistingRead>,
        /// The coordinator's batch of groups this request belongs to. The
        /// patches of an earlier batch on the connection have all been sent,
        /// so the receiver lets go of the leases it holds for files that
        /// batch compared and no patch came for (`fsops::leases`).
        batch: u64,
        /// No patch will build on these files (`SmallPatch::keep_only`), so
        /// they need no lease, and partials to resume from are not looked
        /// for, which would list their directory.
        check_only: bool,
    },
    /// Read source files, returning only the blocks that differ from the
    /// destination's hashes. A file stops being compared, with `matching`
    /// ending there, at its first differing block when it is `compare_only`.
    /// A file whose differing blocks pass `MAX_DIFFERING_FILE_BYTES` is
    /// compared to its end but returns no data at all: its patch is streamed.
    ReadDifferingBatch {
        block: u64,
        reads: Vec<DifferingRead>,
    },
    /// Publish files assembled from new contents and verified blocks of the
    /// files they replace, as `PutSmallBatch` publishes whole files, keep
    /// those that already match, or write the new blocks of those to update
    /// in place (`SmallPatch::update_in_place`) into the existing files.
    PatchSmallBatch(Vec<SmallPatch>),
    /// Begin one patch, carrying no data, whose `data_len` new bytes follow
    /// in `PatchData` pieces. Until `PatchEnd`, the connection accepts only
    /// those pieces and that end. Replies `Ok`, or, once the patch has
    /// failed, `PatchedBatch` with its failure; the patch stays open until
    /// its end either way.
    PatchBegin {
        patch: Box<SmallPatch>,
        data_len: u64,
        /// The batch whose `HashExistingBatch` compared the patch's file, on
        /// whichever connection of the copy sent it. What that comparison
        /// left there vouches for the blocks the patch reuses. A new
        /// file with no blocks to reuse uses `NEW_FILE_STREAM` so its
        /// prefix can be resumed after a disconnect.
        compared_in: u64,
    },
    /// The next new blocks of the open patch, whole and in file order, with
    /// their payload hash. Replies as `PatchBegin` does.
    PatchData {
        #[serde(with = "serde_bytes")]
        data: Data,
        hash: ContentDigest,
    },
    /// Publish the open patch, or abandon it. An abandoned patch is
    /// removed unless all bytes of a `NEW_FILE_STREAM` arrived, in which
    /// case they remain as a private partial for a later checked resume.
    /// Replies `PatchedBatch` with its one outcome.
    PatchEnd {
        commit: bool,
    },
    /// Temporarily add the owner permission bits `access` (within `0o700`)
    /// that existing destination directories lack. Returns original modes
    /// only for directories actually changed. With `remember`, the receiver
    /// keeps the first mode it saved for each, to restore when it is later
    /// asked to choose these directories' modes; without, the sender restores
    /// them with the modes returned.
    WidenDirectories {
        directories: Vec<(PathBytes, TargetCondition)>,
        remember: bool,
        access: u32,
    },
    /// The receiving process's effective user ID, so the sender can tell
    /// which existing directories it owns. Asked only once an existing
    /// directory without owner write or search permission is found.
    ReceiverUser,
    /// For `--widen-dirs=all`, before anything looks up the operator
    /// destination `path`: give the owned directories on the way to it the
    /// owner search permission reaching it needs and, with `create_missing`,
    /// the nearest existing one write permission to create its missing part.
    /// On a restricted receiver, whose root is installed from the start,
    /// only the directories from that root down are walked. The connection
    /// keeps the saved modes until RestoreDestinationPath, or restores them
    /// when it ends. Replies Ok.
    PrepareDestinationPath {
        path: PathBytes,
        symlink_policy: OperatorSymlinkPolicy,
        create_missing: bool,
    },
    /// Restore the modes PrepareDestinationPath changed. Replies Ok.
    RestoreDestinationPath,
    /// Who the files the receiver creates in the destination would belong
    /// to, for predicting which existing files it can change in place
    /// (`fsops::vouch`). With `probe`, a receiver that has created nothing
    /// on the destination's filesystem yet creates a file to learn the
    /// owner it shows; without, as a preview asks, it says only what it
    /// knows without creating anything. Replies `NewFileOwner`.
    NewFileOwner {
        /// The destination directory, where a probe goes.
        path: PathBytes,
        probe: bool,
        /// Check the directory's filesystem for an exact-file preview,
        /// which has no directory capacity check to learn this from.
        check_link_counts: bool,
    },
    /// Write a logical `len`-byte range at `off` from non-hole `extents`,
    /// punching or zeroing the implicit hole gaps. `hash` is the payload digest
    /// of the full logical `len`-byte buffer (with zero bytes in the gaps).
    WriteSparseRange {
        #[serde(with = "crate::wire_budget::budgeted_bytes")]
        path: PathBytes,
        inplace: bool,
        copy_id: CopyId,
        attempt: u32,
        off: u64,
        len: u32,
        hash: ContentDigest,
        extents: Vec<SparseExtent>,
    },
    /// Add entries to the listing that the next `NativeRemoveListed` is
    /// limited to, each by the `listed_keys` of a dry run's outcome. A
    /// large listing can span multiple requests.
    NativeRemoveListing(Vec<[u8; 16]>),
    /// `NativeRemove` without a dry run, limited to the entries that the
    /// `NativeRemoveListing` requests before it named, as they were then,
    /// and to directories that hold nothing else by then; the rest stays.
    /// An empty listing removes nothing. The connection forgets the listing
    /// afterwards. A request of its own, so that no decoder can take it for
    /// an unlimited removal.
    NativeRemoveListed {
        cwd: Option<PathBytes>,
        root: Option<PathBytes>,
        selections: Vec<NativeRemoveSelection>,
        follow_symlinks: bool,
        workers: usize,
    },
    /// Link files that `TrySnapshots` holds ready. Replies `Snapshots`.
    PublishSnapshots(Vec<SnapshotLink>),
    /// Which snapshot fallbacks this receiver has met. Replies
    /// `SnapshotNotices`.
    SnapshotNotices,
    /// Read a registered tree in path order, for `syq diff` and `syq
    /// manifest`. Replies `TreeRows`, then `ScanDone`. If digests are given on
    /// request, an empty `TreeRows` ends the rows, `TreeDigests` come in between
    /// and after, and `TreeWants` follow. An empty one ends those, even if
    /// `ScanDone` came before.
    ReadTree(crate::diff::Tree),
    /// Whether the digest of the file is needed, for each of the next rows that a
    /// `ReadTree` has sent. Has no reply of its own, but if the row came without
    /// that digest, a `TreeDigests` will have it.
    TreeWants(Vec<bool>),
    /// As `ReadDifferingBatch`, with the same source checks and byte charges,
    /// but stream a patch if its differing data would take the reply
    /// above `COMPACT_PATCH_BYTES` across all the files in the group.
    ReadCompactDifferingBatch {
        block: u64,
        reads: Vec<DifferingRead>,
    },
    /// Control setup for an automatic transfer. As `ConfigureHashing`,
    /// but a successful peer may include its estimated worker budget.
    ConfigureTransferHashing(crate::hashing::HashPolicy),
    /// `Scan` several roots, no more than a copy has sources, with the same
    /// patterns, one after the other and without following them. Each has the
    /// replies of a scan of its own. The first error ends the request.
    Scans {
        roots: Vec<ScanRoot>,
        ignore: Vec<String>,
        report_ignored: bool,
    },
    /// `Scan` of all sources that an earlier request registers, in their order,
    /// whose references the sender does not have yet. `roots` and `ignore` are as in
    /// `Scan`, and so is `follow_root`, which is only for a single one. If there are
    /// several, the replies are as for `Scans`.
    ScanRegistered {
        /// Each with what it has to be. If one is something else, the sender refuses
        /// it. Then nothing is read, and the reply is `ScanDone` alone.
        roots: Vec<(PathBytes, crate::cli::SourceSelection)>,
        follow_root: bool,
        ignore: Vec<String>,
        /// Also send the contents of files (`ScanContents`), no more than that of
        /// all sources together. If it would take long to read them, some or none.
        contents: Option<ContentsAhead>,
    },
    /// Pin the earlier snapshots on the ordinary receiver before planning.
    /// Only the control connection can supply these paths.
    RegisterSnapshots(SnapshotRegistration),
    /// Look files up beneath the registered roots. The files that match
    /// are held open together, up to `MAX_HELD_SNAPSHOTS`, in addition to
    /// those of the requests before it unless it is the `first`.
    /// PublishSnapshots consumes a candidate by its rooted destination.
    /// Replies `Snapshots`.
    TrySnapshots {
        files: Vec<SnapshotLookup>,
        first: bool,
    },
}

/// Destination account paths in the order the copy tries them.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SnapshotRegistration {
    #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
    pub directories: Vec<PathBytes>,
    pub expand_home: bool,
    pub follow: bool,
    pub dedupe: bool,
    pub prune: bool,
}

/// The identity of one held snapshot directory and, for pruning, its parents.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SnapshotDirectory {
    pub identity: (u64, u64),
    pub ancestors: Vec<(u64, u64)>,
}

/// A file to look up in the snapshot directories.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SnapshotLookup {
    pub path: PathBytes,
    pub plan: SnapshotPlan,
    /// Coordinate aliases across local workers before holding a donor.
    pub reserved: Option<(u64, u64)>,
    /// Donors reserved for this file before, whose contents were not the
    /// source's.
    pub ruled_out: Vec<(u64, u64)>,
}

impl SnapshotLookup {
    pub(crate) fn size_hint(&self) -> usize {
        self.path.len() + self.plan.lookup.len() + self.plan.meta.size_hint() + 192
    }
}

/// A name to link to the snapshot file held for it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SnapshotLink {
    pub path: PathBytes,
    /// Remove the partials earlier copies left for it.
    pub remove_partials: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SnapshotPlan {
    pub source: FileFingerprint,
    /// File identities alone are comparable at matching endpoints.
    pub same_machine: bool,
    pub source_time: (i64, u32),
    pub meta: Meta,
    pub flags: u8,
    pub scanned: ScannedDestination,
    pub condition: TargetCondition,
    /// Where snapshot directories hold this file: its path in the copy's
    /// destination, which `path` may place under the `--as` name.
    pub lookup: PathBytes,
    /// A link also needs equal contents; `hash` is the source's, once read.
    pub hash_required: bool,
    pub hash: Option<crate::hashing::Digest>,
}

/// What `TrySnapshots` or `PublishSnapshots` found.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) enum SnapshotReply {
    /// Nothing to link: the file is copied. With `partials`, earlier copies may
    /// have left partials of it to resume from or remove. With `older`, a
    /// snapshot has a file of this name whose blocks the copy can reuse.
    Unused { partials: bool, older: bool },
    /// A same-name file passed every check but its contents: ask again with
    /// the source's hash.
    NeedsHash,
    /// A matching file is held open: check the source again, then
    /// `PublishSnapshots`. `partials` is as for `Unused`, for a file that is
    /// copied after all.
    Ready { partials: bool },
    /// The name now links to this inode. Partials earlier copies left for it
    /// remain beside it when `partials_remain`.
    Linked {
        dev: u64,
        ino: u64,
        partials_remain: bool,
    },
    /// Look this file up again after reserving the identity of its donor,
    /// which other names may share. Its contents are not compared before.
    Shared((u64, u64)),
    /// The snapshot file changed before the link or while its contents were
    /// compared, if only its number of names. Nothing is linked.
    Changed,
    /// The receiver holds as many candidates open as it may. Ask again once
    /// some of them are published.
    Full,
}

/// Snapshot files one connection may hold open between `TrySnapshots` and
/// `PublishSnapshots`: those a worker checks in one round trip.
pub(crate) const MAX_HELD_SNAPSHOTS: usize = 256;

/// A non-fatal scan problem. `path` is where it happened, relative to the
/// scanned root, as bytes: callers match it against paths they know, so it is
/// never recovered from the message. `error` is the failure alone, and
/// `message` the whole warning as shown.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScanWarning {
    pub path: Option<PathBytes>,
    pub error: WireError,
    pub message: String,
}

impl std::fmt::Display for ScanWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct ReadStreamRequest {
    #[serde(with = "crate::wire_budget::budgeted_bytes")]
    pub path: PathBytes,
    pub source: Option<RegisteredPath>,
    pub attempt: u32,
    pub off: u64,
    pub end: u64,
    pub block: u32,
}

impl ReadStreamRequest {
    pub(crate) fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.off < self.end,
            "read stream requires a nonempty increasing interval"
        );
        anyhow::ensure!(
            self.end <= i64::MAX as u64,
            "read stream offset exceeds the file offset limit"
        );
        anyhow::ensure!(
            (512..=64 << 20).contains(&self.block),
            "read stream block must be between 512 bytes and 64 MiB"
        );
        Ok(())
    }

    pub(crate) fn next_request(&self) -> Request {
        Request::ReadRange {
            path: self.path.clone(),
            source: self.source.clone(),
            attempt: self.attempt,
            off: self.off,
            len: (self.end - self.off).min(u64::from(self.block)) as u32,
        }
    }
}

fn plan_batch_size_hint(directories: &[PathBytes], others: &[PathBytes]) -> usize {
    directories
        .iter()
        .chain(others)
        .map(|path| path.len() + 8)
        .sum::<usize>()
        + 48
}

impl Request {
    /// A combined destination lookup when its paths fit a single metadata frame.
    pub(crate) fn plan_batch(
        directories: &[PathBytes],
        others: &[PathBytes],
        strict_metadata: bool,
    ) -> Option<Self> {
        (plan_batch_size_hint(directories, others) < MAX_METADATA_FRAME).then(|| Self::PlanBatch {
            directories: directories.to_vec(),
            others: others.to_vec(),
            strict_metadata,
        })
    }

    /// Requests an authenticated source-worker connection may execute. Keep
    /// this protocol boundary shared by remote dispatch and the in-process
    /// adapter so choosing a local endpoint cannot grant mutation authority.
    pub(crate) fn allowed_on_source_worker(&self) -> bool {
        matches!(
            self,
            Request::ConfigureHashing(_)
                | Request::ConfigurePreservation { .. }
                | Request::Scan { .. }
                | Request::StatMany { .. }
                | Request::HashBlocks { .. }
                | Request::ReadRange { .. }
                | Request::ReadComparedRange { .. }
                | Request::ReadStream(_)
                | Request::StopReadStream
                | Request::ShrinkReadStream { .. }
                | Request::ReadSmallBatch(_)
                | Request::ReadDifferingBatch { .. }
                | Request::ReadCompactDifferingBatch { .. }
                | Request::FileHash { .. }
                | Request::FileHashBatch(_)
                | Request::TransportStats
                | Request::Shutdown
        )
    }

    /// Whether this is about a part of a file and does the same if a worker sends it
    /// again over another connection, because it got no answer over this one. A patch
    /// does if it is a new file that may replace what is there.
    pub(crate) fn can_be_repeated(&self) -> bool {
        self.allowed_on_source_worker()
            || matches!(
                self,
                Request::WriteRange { .. }
                    | Request::WriteSparseRange { .. }
                    | Request::WriteStreamFence
                    | Request::HashWindow { .. }
                    | Request::ReuseComparedRange { .. }
                    | Request::PatchBegin { .. }
                    | Request::PatchData { .. }
                    | Request::PatchEnd { .. }
            )
    }

    pub(crate) fn writes_small_files(&self) -> bool {
        matches!(
            self,
            Request::PutSmallBatch(_) | Request::PatchSmallBatch(_)
        )
    }

    /// Requests only a control connection may execute: they create or use
    /// session capabilities, select operator paths, or list directories.
    /// Shared by remote dispatch and the in-process adapter.
    pub(crate) fn control_only(&self) -> bool {
        matches!(
            self,
            Request::ConfigureTransferHashing(_)
                | Request::ApplyAfterFiles { .. }
                | Request::Scans { .. }
                | Request::ScanRegistered { .. }
                | Request::ReadTree(_)
                | Request::TreeWants(_)
                | Request::TcpListen { .. }
                | Request::UdpListen { .. }
                | Request::CreateSendBudget { .. }
                | Request::DescriptorCopy(_)
                | Request::ListDir { .. }
                | Request::NativeMap(_)
                | Request::NativeFind(_)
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
                | Request::CompareDirectories { .. }
                | Request::PruneLookup { .. }
                | Request::JudgeNames { .. }
                | Request::DestinationResults { .. }
                | Request::FinishDestinationResults
                | Request::MappingChunk { .. }
        )
    }
}

/// What changed on a kept entry. Only actual differences are reported.
/// The coordinator compares inode metadata separately using its scan.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MetadataOutcome {
    /// Successfully applied fields (MODE, TIMES, OWNER, GROUP).
    pub changed: u8,
    /// Best-effort ownership fields the receiver left unchanged.
    pub kept: u8,
}

/// A matched file after the receiver has checked and applied its metadata.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeptFile {
    pub identity: Option<(u64, u64)>,
    pub metadata: MetadataOutcome,
}

/// The successful outcome of one operation in an Apply batch.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Applied {
    Done,
    Metadata(MetadataOutcome),
}

pub(crate) type ApplyResult = Result<Applied, WireError>;

pub(crate) type Response = WireResponse<Payload>;

/// How long a batch stood in line for its files' directories, and how long
/// it held them, changing one entry after another.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryTurns {
    pub waited: std::time::Duration,
    pub held: std::time::Duration,
    /// It staged new files in a directory of its own, to hold theirs for
    /// only one change each.
    pub apart: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(bound(
    serialize = "Data: serde_bytes::Serialize",
    deserialize = "Data: serde_bytes::Deserialize<'de>"
))]
pub(crate) enum WireResponse<Data> {
    HelloOk {
        descriptors: Option<crate::resources::Descriptors>,
        platform: String,
        supports_confined_socket_nodes: bool,
        /// One live restricted copy's SSH worker admission, sent only on its control channel.
        ssh_worker_ticket: Option<Result<String, String>>,
        /// The listener that the Hello asked for, if there is one.
        udp: Option<EarlyUdpListener>,
    },
    /// Each advertised data address with its interface link speed in Mbps
    /// (0 = unknown). The address the client's ssh session arrived on is first.
    TcpListening {
        port: u16,
        addrs: Vec<(String, u32)>,
        congestion_control: Option<String>,
        /// Where the client's SSH connection comes from, as seen from here.
        client: Option<std::net::IpAddr>,
    },
    UdpListening {
        port: u16,
    },
    /// The peer understood the requested per-socket override but its kernel
    /// could not honor it. Keep this distinct from ordinary TCP reachability
    /// failures, for which the coordinator may safely fall back to SSH.
    TcpCongestionRejected(String),
    ScanBatch(Vec<Entry>),
    /// Paths (relative to the root) skipped because the ignore patterns matched them.
    ScanIgnored(#[serde(with = "crate::wire_budget::budgeted_vec_bytes")] Vec<PathBytes>),
    ScanDone,
    DirectoryEntries {
        entries: Vec<CompletionEntry>,
        truncated: bool,
    },
    NativeRemoveTrace(Vec<String>),
    /// An empty batch is an attached native-rm liveness frame.
    NativeRemoveBatch(Vec<NativeRemoveOutcome>),
    NativeRemoveDone,
    Stats(Vec<Option<Entry>>),
    /// Absolute operator spelling plus device/inode of the securely opened
    /// directory, or None when an allowed missing suffix was reached.
    DirectorySelection(Option<DirectoryAnchor>),
    DirectoryRelations(Vec<SourceDirectoryRelations>),
    DestinationRegistered(DescriptorTicket),
    SourceRootsRegistered(Vec<RegisteredSourceRoot>),
    DestinationFilesystemInfo(DestinationFilesystemInfo),
    BatchPlan {
        directories: Vec<Option<Entry>>,
        /// None means that one was a non-directory, or closed to its owner, so
        /// the caller must apply directory changes before inspecting leaves.
        others: Option<Vec<Option<Entry>>>,
    },
    /// For each group of `CompareDirectories`.
    DirectoriesCompared(Vec<ComparedGroup>),
    Applied(Vec<ApplyResult>),
    /// `Applied` for small files on a network filesystem.
    AppliedInTurns(Vec<ApplyResult>, DirectoryTurns),
    NotApplied,
    BasisKept(KeptFile),
    Hashes(Vec<ContentDigest>),
    HeldHashes {
        hashes: Vec<ContentDigest>,
        len: u64,
        /// For a `HashAndHold` with `update`, why the receiver will not
        /// update the file in place, if it will not. The file is hashed and
        /// held either way: a matching file needs only its metadata, and a
        /// differing one is replaced from it.
        refused: Option<ReplaceReason>,
    },
    Block {
        off: u64,
        hash: ContentDigest,
        #[serde(with = "serde_bytes")]
        data: Data,
    },
    SmallBlocks(Vec<std::result::Result<SmallBlock, WireError>>),
    FileHash {
        size: u64,
        hash: ContentDigest,
    },
    /// Whether each file of a `ValidateDigestBatch` has its expected hash.
    DigestsValidated(Vec<std::result::Result<(), WireError>>),
    /// The size and hash of each file, in request order.
    FileHashBatch(Vec<std::result::Result<(u64, ContentDigest), WireError>>),
    Path(PathBytes),
    TransportStats(Box<TransportStatsReply>),
    /// One frame of a command-restricted receiver's results, sent
    /// unsolicited ahead of a response on any of its connections. The
    /// coordinator relays it unread to the invoking machine.
    DestinationResults(#[serde(with = "serde_bytes")] Vec<u8>),
    Ok,
    /// An endpoint operation failed with a preserved OS error number. Server
    /// and authorization protocol failures continue to use Err(String).
    EndpointError(WireError),
    Err(String),
    /// `CopyLocal` could not use the receiver-side direct-copy path. This is
    /// deliberately distinct from `Err`: filenames and other diagnostics are
    /// untrusted text and must never select a recovery path.
    CopyLocalUnsupported,
    /// `CopyLocal` wrote the whole file. `earlier_partials` is what
    /// `Preparation::has_candidates` says for a file that is prepared.
    CopiedLocal {
        earlier_partials: bool,
    },
    /// Parallel entries and endpoint-formatted, terminal-safe metadata columns.
    DetailedDirectoryEntries {
        entries: Vec<CompletionEntry>,
        details: Vec<String>,
        truncated: bool,
    },
    /// All data/error frames for the stopped source stream precede this marker.
    ReadStreamDone,
    WriteStreamDone,
    Prepared(Preparation),
    SeededBasis(SeededBasis),
    /// A pinned stream source length, or None for a destination.
    DescriptorOpened {
        size: Option<u64>,
        metadata: Option<Meta>,
        ticket: DescriptorTicket,
    },
    /// Dry-run inspection: a named source length, or unknown upload length.
    DescriptorInspected {
        skipped: bool,
        size: Option<u64>,
        metadata: Option<Meta>,
    },
    DescriptorBatch(Vec<Result<crate::descriptor_copy::batch::Outcome, String>>),
    /// Cumulative bytes written by the current CopyLocal request. This is
    /// progress only; a terminal response still determines success.
    CopyLocalProgress(u64),
    Published {
        dev: u64,
        ino: u64,
    },
    PublishedBatch(Vec<std::result::Result<Option<(u64, u64)>, WireError>>),
    /// A file Finalize published, with its identity when the request
    /// asked for one, beside partials earlier copies left for it that the
    /// receiver could not show unused and so kept.
    PublishedBesideEarlierPartials(Option<(u64, u64)>),
    /// Non-final fragment of a rich-metadata stat response.
    StatsMore(Vec<Option<Entry>>),
    /// `Stats` of places at the destination of which some could not be looked at. These
    /// are missing in `entries`, but anything can be there. So who doesn't know this
    /// answer must not go on (`conn::ok`). Who does takes it apart (`transfer::LookedUp`).
    StatsUnread {
        entries: Vec<Option<Entry>>,
        unread: Unread,
    },
    /// `BatchPlan`, likewise.
    BatchPlanUnread {
        directories: Vec<Option<Entry>>,
        others: Option<Vec<Option<Entry>>>,
        unread: Unread,
    },
    NativeMapData(Vec<u8>),
    NativeMapDone,
    /// Output of `syq find` or `syq ls`.
    NativeFindData(Vec<u8>),
    /// An entry the listing could not read, and so skipped.
    NativeFindUnreadable(String),
    NativeFindDone,
    /// Selected entries of a `ReadTree`, in path order.
    TreeRows(Vec<crate::diff::Row>),
    /// Digests of the files that `TreeWants` asked for, in the same order.
    TreeDigests(Vec<ContentDigest>),
    BasisStaged {
        compare_final: bool,
    },
    RangeMatched {
        off: u64,
        len: u32,
    },
    SendBudget(crate::descriptor_broker::DescriptorTicket),
    /// When a `Pace` arrived, in microseconds by this end's own clock, and how many
    /// bytes the copy's workers had sent from here by then or received here.
    Paced {
        at: u64,
        sent: u64,
        received: u64,
        /// How many bytes this end's network interface has sent in all, and how many it can
        /// send in a second.
        port: Option<(u64, u64)>,
    },
    /// Aggregate ignore exclusions, sent once before ScanDone when nonzero.
    ScanIgnoredCount(u64),
    ExistingHashes(Vec<std::result::Result<ExistingHashes, WireError>>),
    DifferingBlocks(Vec<std::result::Result<DifferingBlocks, String>>),
    PatchedBatch(Vec<std::result::Result<SmallPatched, SmallPatchError>>),
    WidenedDirectories(Vec<std::result::Result<Option<DirectoryMode>, WireError>>),
    /// The directory `CreateOperatorDirectory` selected. `created` is false
    /// when its final component already existed, as when another process
    /// created it after it was found missing.
    OperatorDirectoryCreated {
        anchor: DirectoryAnchor,
        created: bool,
    },
    /// Boxed, so that it does not make every queued reply larger.
    DestinationPrepared(Box<PreparedDestination>),
    /// Reply to ReceiverUser: the receiving process's effective user ID.
    ReceiverUser(u32),
    /// A scan warning with its path.
    ScanWarnAt(ScanWarning),
    /// Files of all sources, by the index of each and their paths in it, as
    /// `SmallBlocks` would return them. They come before the scan of the last one.
    ScanContents(Vec<(u32, PathBytes, SmallBlock)>),
    /// Reply to NewFileOwner.
    NewFileOwner(NewFileOwner),
    /// Reply to JudgeNames, for each group.
    NamesJudged(Vec<NameVerdict>),
    /// The planner should request directory and leaf metadata separately.
    BatchPlanDeferred,
    /// A logical `len`-byte block at `off` encoded as its allocated `extents`,
    /// omitting `SEEK_DATA`/`SEEK_HOLE` zero gaps. `hash` covers the full
    /// logical `len`-byte block including zero gaps.
    SparseBlock {
        off: u64,
        len: u32,
        hash: ContentDigest,
        extents: Vec<SparseExtent>,
    },
    /// For each file of the request, in order.
    Snapshots(Vec<Result<SnapshotReply, WireError>>),
    SnapshotNotices(u8),
    /// A successful ConfigureTransferHashing response with optional worker limits.
    Configured(crate::resources::Capacity),
    SnapshotDirectories(Vec<SnapshotDirectory>),
}

/// What `Request::JudgeNames` tells about a group of names, by their places in it.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameVerdict {
    /// Each is an entry of its own, as are others in the directory that differ in the same
    /// way.
    Apart,
    /// Each is an entry of its own, but that tells nothing about others. Samba can have
    /// two names that were put there in another way, and still take two new ones for the
    /// same.
    Alone,
    /// These two are one.
    One(u32, u32),
    /// These two can be one, but nothing tells.
    Unsure(u32, u32),
    /// There is nothing by this name.
    Missing(u32),
}

/// Who a file the receiver creates in the destination belongs to.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NewFileOwner {
    /// The owner the files it creates on the destination's filesystem show
    /// (`rooted::created_owner`), if it knows.
    pub owner: Option<u32>,
    /// The receiving process's effective group.
    pub group: u32,
    /// New files take their directory's group, as on macOS, rather than
    /// the creator's unless the directory is set-group-ID, as on Linux.
    pub directory_group: bool,
    /// Group and mode of the directory inspected for this reply, if known.
    pub parent_group: Option<(u32, u32)>,
    /// The directory's device if checked and its link counts cannot be trusted.
    pub untrusted_links_on: Option<u64>,
}

/// Hashes of the exact bytes copied (or existing retry bytes read).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SeededBasis {
    pub hashes: Vec<ContentDigest>,
    /// Hashes follow the requested final ranges rather than every file block.
    /// Missing trailing hashes always mean those blocks must be transferred.
    pub selected_final: bool,
}

/// Identity of the filesystem owning an already-open object. Missing when the
/// platform/filesystem cannot identify it; this is only a performance hint.
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct FilesystemHint {
    pub identity: String,
    pub kind: String,
    pub device: u64,
    /// As in `DestinationFilesystemInfo`, and on macOS any mount that is not
    /// local.
    pub network: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct DestinationFilesystemInfo {
    pub filesystem: Option<FilesystemHint>,
    pub device: u64,
    pub available_bytes: u64,
    /// Filesystems that do not expose a meaningful inode population report
    /// None rather than a misleading zero.
    pub available_inodes: Option<u64>,
    pub empty: Option<bool>,
    /// Linux writes on this mount, even ordinary ones, wait for
    /// storage. The sender can overlap them with its reads.
    pub synchronous: bool,
    /// The directory lies on a network filesystem (Linux NFS, SMB, Ceph or
    /// FUSE), where each file operation can cost a round trip. Senders and
    /// receivers share an exact build, so the field needs no fallback.
    pub network: bool,
    /// The directory's filesystem reports link counts and inode numbers the
    /// receiver trusts (`fsops::Profile::link_counts_trusted`).
    pub link_counts_trusted: bool,
    /// Each file and directory there also keeps its inode number while it is
    /// not in use, as on FAT it does not.
    pub inode_numbers_trusted: bool,
    /// The receiver's account, if its system decides by this alone what it may
    /// do with what it owns there.
    pub account: Option<OrdinaryAccount>,
}

/// A receiver's account that isn't root. Such an account can give what it owns no
/// other owner, and only a group that it is in.
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct OrdinaryAccount {
    pub uid: u32,
    /// None if these may not be all groups that it can set.
    pub groups: Option<Vec<u32>>,
}

impl OrdinaryAccount {
    /// Whether all of these `changes` (`Meta::ownership_changes`), with this group,
    /// leave something that it owns as it is, because its system refuses them.
    pub(crate) fn can_make_none(&self, changes: u8, gid: u32) -> bool {
        const BOTH: u8 = flags::OWNER | flags::GROUP;
        match changes {
            flags::OWNER => true,
            flags::GROUP | BOTH => {
                let groups = self.groups.as_ref();
                groups.is_some_and(|groups| !groups.contains(&gid))
            }
            _ => false,
        }
    }
}

/// The directory a copy to a destination root writes into.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) enum DestinationDirectory {
    /// The root itself, which can be nothing else.
    Root,
    /// This parent of the root, which the copy creates or replaces.
    Parent(PathBytes),
    /// rsync's rule: a root that is a directory, or a missing one if
    /// `create_root`. Otherwise the root is a file in `parent`.
    ByType {
        parent: PathBytes,
        create_root: bool,
    },
}

/// How to create a missing destination directory (`CreateOperatorDirectory`).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NewDestinationDirectory {
    pub mode: u32,
    pub require_absent: bool,
}

/// Reply to `PrepareDestination`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct PreparedDestination {
    /// What is at the destination root, as `PruneLookup` reports it.
    pub entry: Option<Entry>,
    /// None when the lookup leaves the directory open, as a symlink does, or
    /// when a step failed. The sender then asks for each step by itself,
    /// which reports such a failure in the step's own words.
    pub selected: Option<SelectedDestination>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SelectedDestination {
    /// Whether it is the root itself, rather than its parent.
    pub is_root: bool,
    /// As `CheckOperatorDirectory` returns it: None for a missing directory.
    pub selection: Option<DirectoryAnchor>,
    /// What `DestinationFilesystemInfo` found, if anything: of the root if that is
    /// a directory, and otherwise of the one selected.
    pub filesystem: Option<Option<DestinationFilesystemInfo>>,
    /// The registered directory, unless it is missing.
    pub ticket: Option<crate::descriptor_broker::DescriptorTicket>,
    /// The missing directory, if it was to be created.
    pub created: Option<Result<CreatedDestination, WireError>>,
    /// What is at the `PlannedNames`, if they were looked up.
    pub found: Option<FoundEntries>,
    /// What was done with `SentAhead` after that.
    pub ahead: Option<DoneAhead>,
}

impl SelectedDestination {
    /// Whether nothing is at any of the `PlannedNames`, except that the `root` can
    /// be an empty directory.
    pub(crate) fn holds_nothing(&self, root: Option<&Entry>) -> bool {
        let filesystem = self.filesystem.as_ref().and_then(Option::as_ref);
        let is_empty = || filesystem.is_some_and(|it| it.empty == Some(true));
        match self.is_root {
            true => is_empty(),
            // All of them are at the root, or beneath it.
            false => root.is_none(),
        }
    }
}

/// Destinations to look up as `PlanBatch` does.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PlannedNames {
    #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
    pub directories: Vec<PathBytes>,
    #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
    pub others: Vec<PathBytes>,
    pub strict_metadata: bool,
    /// Look all of them up as directories, as a preview does in order not to
    /// miss the others if a directory is missing.
    pub preview: bool,
    /// The source of each of the others, if `hashing` files or with `SentAhead`.
    /// Otherwise empty.
    pub sources: Vec<LeafSource>,
    /// The digest of `stamps` of those that are `Unchanged`, in their order.
    pub unchanged: Option<[u8; 32]>,
    pub rule: ReplaceRule,
    pub hashing: Option<HashingAhead>,
    /// The only one is meant for a root that is a directory. Otherwise it takes
    /// the place of the root (`DestinationDirectory::ByType`).
    pub or_root: bool,
}

/// What goes to one of the `PlannedNames`' others.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafSource {
    /// A file with this size and modification time.
    File {
        size: u64,
        mtime: i64,
        nsec: u32,
    },
    Symlink,
    /// The copy leaves it as it is.
    Nothing,
    /// A file that has not changed since this copy was made before. The size and
    /// modification time of all of these are `PlannedNames::unchanged`.
    Unchanged,
}

/// Which files that are there already a copy replaces, and how.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReplaceRule {
    /// Not those that have the size and time of their source. Otherwise only the
    /// contents tell whether one differs.
    pub trusts_time: bool,
    /// Times are compared more precisely than by the second.
    pub precise_mtime: bool,
    /// Not those that are newer than their source.
    pub keeps_newer: bool,
    /// None.
    pub keeps_all: bool,
    /// They are changed in place.
    pub in_place: bool,
    /// New files are written at their names, as with `SmallPut::inplace`.
    pub new_in_place: bool,
}

/// The digest of the sizes and modification times of these files, by the second.
pub(crate) fn stamps(files: impl Iterator<Item = (u64, i64)>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for (size, mtime) in files {
        hasher.update(&size.to_le_bytes());
        hasher.update(&mtime.to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

impl ReplaceRule {
    /// Whether the file that was `found` stays, whatever it contains.
    pub(crate) fn keeps(self, source: LeafSource, found: &Entry) -> bool {
        let LeafSource::File { size, mtime, nsec } = source else {
            return source == LeafSource::Nothing
                || source == LeafSource::Symlink && found.kind == Kind::Symlink;
        };
        let same = || {
            let fraction = || crate::fsops::destination_fraction_matches(nsec, found.mtime_nsec);
            (found.size, found.mtime) == (size, mtime) && (!self.precise_mtime || fraction())
        };
        self.keeps_all
            || self.keeps_newer && (found.mtime, found.mtime_nsec) > (mtime, nsec)
            || self.trusts_time && same()
    }
}

impl PlannedNames {
    /// Name what is meant once it is known whether the `root` is the directory
    /// that the copy writes into.
    pub(crate) fn settle(&mut self, root: &PathBytes, is_root: bool) {
        let is_file = std::mem::take(&mut self.or_root) && !is_root;
        if let ([only], true) = (&mut self.others[..], is_file) {
            only.clone_from(root);
        }
    }

    /// Whether they are just the `root`, and that is no directory.
    pub(crate) fn is_only(&self, root: &PathBytes) -> bool {
        self.directories.is_empty() && self.others.iter().eq([root])
    }
}

/// New contents of some of the `PlannedNames`' others, and the final metadata of
/// their directories. The copy replaces files by their `rule`, and changes nothing
/// in a way that a plan would have to decide. So the receiver can do by itself what
/// the sender would ask for once it knows what is there.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct SentAhead {
    pub copy_id: CopyId,
    /// As in `SmallPut`.
    pub flags: u8,
    pub files: Vec<FileAhead>,
    /// The files come over a data connection instead, which leaves together with this.
    pub arriving: Option<FilesArriving>,
    /// Those that the copy may create, or whose metadata it will change at the
    /// end.
    pub directories: Vec<DirectoryAhead>,
    /// Change it if nothing else is left to do. Otherwise `directories` only
    /// tell whether files may already be published in them.
    pub finish: bool,
    /// The copy then deletes what else is in the directories, but nothing that these
    /// patterns name. That is for the sender to do, so nothing is left only if there
    /// is nothing else.
    pub prunes: Option<Vec<String>>,
    /// The names are those of several sources, each with one of its own in the
    /// destination. None of them may find what another one has put there.
    pub several: bool,
    /// The first of the directories is a target that must be new, so the copy may
    /// only write into it if it has created it.
    pub new_target: bool,
    /// Nothing may be in the place of any file. The copy refuses to replace it, or
    /// it removes its sources, and whether what is there is one of them itself is for
    /// the sender to find out.
    pub only_where_free: bool,
    pub goes_on: GoesOn,
}

/// Whether the sender goes on with the copy if there is nothing at the root, a
/// directory or something else. Where it does not, nothing may be done ahead.
#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub(crate) struct GoesOn {
    pub missing: bool,
    pub directory: bool,
    pub other: bool,
}

impl GoesOn {
    pub(crate) fn with(self, root: Option<&Entry>) -> bool {
        match root.map(|root| root.kind) {
            None => self.missing,
            Some(Kind::Dir) => self.directory,
            Some(_) => self.other,
        }
    }
}

/// What the receiver has to know of files that come another way than `SentAhead`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub(crate) struct FilesArriving {
    pub files: u32,
    /// Where something is at the place of a larger file than this, the sender compares its
    /// blocks. So what has come is of no use.
    pub compared_above: u64,
    pub round_trip: std::time::Duration,
}

/// The contents of one of the others.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct FileAhead {
    /// Its place among them.
    pub index: u32,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    pub hash: ContentDigest,
    pub meta: Meta,
}

/// The final `Op::SetMeta` for one of the directories.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct DirectoryAhead {
    /// Its place among them.
    pub index: u32,
    pub meta: Meta,
    /// The flags if it was there. None if the copy then leaves it as it is.
    pub there: Option<u8>,
    /// The flags if it is created. None if the sender thinks that it was there.
    pub new: Option<u8>,
}

/// What a receiver did with `SentAhead`. The rest it left alone.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub(crate) struct DoneAhead {
    pub target: TargetAhead,
    /// It has made the other missing directories.
    pub made: bool,
    /// The files that it published, by their place among the others, with the
    /// new inode if the flags asked for it.
    pub files: Vec<(u32, Option<(u64, u64)>)>,
    /// The results for the directories, in their order, if nothing else was
    /// left to do for the files before.
    pub directories: Option<Vec<ApplyResult>>,
    /// If the copy prunes and nothing else is left to do: what is in the
    /// directories of its sources, by the place of each.
    pub listed: Option<ListedAhead>,
    /// It waited for files that were to come another way (`FilesArriving`), and heard nothing
    /// from there.
    pub unheard: bool,
}

/// What has become of a target that must be new, with its device and inode.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TargetAhead {
    /// The receiver has not made it (`fsops::ahead::Making`).
    #[default]
    NotMade,
    Made((u64, u64)),
    /// That has done all of the copy, and it was still there at the end.
    Stayed((u64, u64)),
    /// It has made it, and then found something else at its place, or nothing.
    Lost,
}

/// What there is besides the `PlannedNames`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) enum ListedAhead {
    Nothing,
    /// The directories in each of these, and whatever else a scan of it finds. The
    /// files and links that the copy has there are left out. All of them are there.
    Others(Vec<(u32, ListedEntries)>),
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub(crate) struct ListedEntries {
    pub entries: Vec<Entry>,
    /// What the patterns leave out.
    #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
    pub ignored: Vec<PathBytes>,
}

/// How a receiver hashes files before the sender asks for it, for a copy that
/// compares their blocks before it replaces them.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HashingAhead {
    /// The size of these blocks (`HashExistingBatch`).
    pub block: u64,
    /// The most time to spend on it: its reply waits for this.
    pub most: std::time::Duration,
}

/// What `BatchPlan` says of them, and what `HashExistingBatch` would say of
/// some that differ from their source, by their place among the others.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct FoundEntries {
    pub directories: Vec<Option<Entry>>,
    pub others: Option<Vec<Option<Entry>>>,
    pub hashes: Vec<(u32, ExistingHashes)>,
}

/// What a copy compares of an entry that is there already (`tree_digest`).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CompareRule {
    /// Of files. Their time always counts.
    pub file_flags: u8,
    pub link_flags: u8,
    /// Of the directories themselves.
    pub directory_flags: u8,
    /// The time of a file counts more precisely than by the second.
    pub nanoseconds: bool,
    /// It helps the sender to know that only owners and groups differ.
    pub tells_owner: bool,
}

/// Directories that are compared together.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirectoryGroup {
    #[serde(with = "crate::wire_budget::budgeted_vec_bytes")]
    pub directories: Vec<PathBytes>,
    /// How many entries they have in the source. With more, they are not the same.
    pub entries: u32,
    /// Of all of them, in this order.
    pub digests: crate::tree_digest::Digests,
    /// The groups in there, each once, as far as the copy compares them, if that helps
    /// (`CompareRule::tells_owner`). The receiver finds out from these if its account could
    /// set one. With more than `MOST_GIDS`, they are not all there.
    pub gids: Vec<u32>,
}

impl DirectoryGroup {
    /// With more groups, directories count as different unless these are the same.
    pub(crate) const MOST_GIDS: usize = 64;
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ComparedGroup {
    /// The copy has nothing to do in these directories.
    Same,
    /// Only owners or groups differ, and the receiver's account can change none of them
    /// (`OrdinaryAccount`). Everything there belongs to it and to one group, the
    /// directories as well. No file has other names.
    SameButOwner { uid: u32, gid: u32 },
    /// Or it could not be told.
    Differs,
}

/// A destination directory that was missing, now registered.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct CreatedDestination {
    pub anchor: DirectoryAnchor,
    /// Whether this request created it, rather than finding one that
    /// appeared since the lookup.
    pub created: bool,
    pub ticket: crate::descriptor_broker::DescriptorTicket,
    /// As `PruneLookup` reports it.
    pub entry: Entry,
}

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct DestinationFilesystemTarget {
    /// Directory path relative to the retained destination root: one
    /// component of a selected directory, or any directory beneath an
    /// installed root.
    pub relative_path: PathBytes,
    pub dev: u64,
    pub ino: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct WireError {
    pub message: String,
    /// Receiver-derived meaning. Numeric errno values are retained only for
    /// diagnostics because their values differ between operating systems.
    pub io_kind: Option<WireIoKind>,
    pub raw_os_error: Option<i32>,
    /// The destination did not meet the operation's condition
    /// (`TargetCondition`): something held a name to be created without
    /// replacing, or the object to update was gone or another. The
    /// receiver found this before changing anything
    /// (`fsops::condition_not_met`).
    pub condition_not_met: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WireIoKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    InvalidInput,
    NoSpace,
    QuotaExceeded,
    ReadOnly,
    /// What was read ended too early: a source has got shorter since the scan.
    UnexpectedEof,
    Other,
    /// Permission denied, with receiver evidence that owner directory access is missing.
    OwnedDirectoryPermissions,
    /// The receiver will not change this existing file in place: it cannot
    /// vouch for the file (`fsops::vouch`), for this reason. The copy
    /// replaces it as it replaces a changed file.
    ReplaceRequired(ReplaceReason),
    /// The receiver no longer has the file that an earlier attempt wrote in place, as
    /// more could read that than what is to come, or as it was finished. The copy begins
    /// the file anew.
    StartOver,
    /// Data the receiver was sent failed its integrity check
    /// (`fsops::CorruptedInTransit`): copying it again may succeed.
    CorruptedInTransit,
    /// The receiver did not take a file's contents from its source, and
    /// published nothing: the copy reads and sends them.
    NotCloned(NotCloned),
}

/// Why the receiver did not clone a source (`SmallPut::clone_of`).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NotCloned {
    /// This file cannot be read, or is no longer as the scan found it.
    ThisFile,
    /// None from its device can be cloned to the destination.
    ItsDevice,
}

/// Why the receiver will not change an existing file in place, and the copy
/// replaces it instead (`fsops::vouch`).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(crate) enum ReplaceReason {
    NotRegular,
    OtherNames,
    /// Its filesystem's link counts cannot be trusted.
    UntrustedFilesystem,
    /// It belongs to another owner, or the copy gives it another owner or
    /// group.
    Owner,
    /// A set-ID bit, a file capability, or a `security.*` or `trusted.*`
    /// attribute.
    Privileges,
    /// Its permissions let someone read or write it whom the copy's do not.
    WiderPermissions,
    NotWritable,
}

impl ReplaceReason {
    pub const ALL: [Self; 7] = [
        Self::NotRegular,
        Self::OtherNames,
        Self::UntrustedFilesystem,
        Self::Owner,
        Self::Privileges,
        Self::WiderPermissions,
        Self::NotWritable,
    ];

    /// Its name in `--results`.
    pub fn key(self) -> &'static str {
        match self {
            Self::NotRegular => "not_regular",
            Self::OtherNames => "other_names",
            Self::UntrustedFilesystem => "untrusted_filesystem",
            Self::Owner => "owner",
            Self::Privileges => "privileges",
            Self::WiderPermissions => "wider_permissions",
            Self::NotWritable => "not_writable",
        }
    }

    /// What files replaced for it have, completing "N existing files ...".
    pub fn label(self) -> &'static str {
        match self {
            Self::NotRegular => "that were not regular files",
            Self::OtherNames => "with other hard links",
            Self::UntrustedFilesystem => "where syq can't tell they have no other names",
            Self::Owner => "with another owner or group",
            Self::Privileges => "with set-ID bits or privileged attributes",
            Self::WiderPermissions => "with wider permissions",
            Self::NotWritable => "that could not be opened for writing",
        }
    }
}

/// For `--in-place=update`: the metadata and flags a file is to be
/// finalized with. They decide whether the receiver may write an existing
/// file at the name in place (`fsops::vouch::update_refusal`).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct InPlaceUpdate {
    pub meta: Meta,
    pub flags: u8,
    /// Under `--only-existing`, the identity of the file the scan found:
    /// only that file is written, and nothing is created at the name.
    pub only: Option<(u64, u64)>,
}

impl WireError {
    pub fn as_str(&self) -> &str {
        &self.message
    }
}

impl From<String> for WireError {
    fn from(message: String) -> Self {
        WireError {
            message,
            io_kind: None,
            raw_os_error: None,
            condition_not_met: false,
        }
    }
}

impl From<&str> for WireError {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl std::fmt::Display for WireError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for WireError {}

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub(crate) struct DirectoryAnchor {
    pub path: PathBytes,
    pub dev: u64,
    pub ino: u64,
    /// Receiver-observed owner access; avoids another lookup for ordinary copies.
    pub needs_owner_access: bool,
}

/// Rough serialized size, so big blocks are encoded without reallocation.
pub(crate) trait SizeHint {
    /// Take ownership of a frame so payload messages can keep its storage.
    /// Other messages continue to deserialize their fields into owned values.
    fn decode_frame(payload: FrameBuffer) -> io::Result<crate::wire_budget::Budgeted<Self>>
    where
        Self: Sized + for<'de> Deserialize<'de>,
    {
        crate::wire_budget::decode(&payload)
    }

    fn recycle_frames() -> bool {
        false
    }

    fn size_hint(&self) -> usize;
    fn frame_limit(&self) -> usize;
    /// Two passes are cheap for a block's byte slice, but substantially more
    /// expensive for metadata encoded one field/byte at a time. Measurements
    /// of PutSmallBatch and SmallBlocks found mixed results:
    /// larger payloads can benefit, but tiny-file and path-heavy batches slow
    /// down. Keep those variants buffered rather than opting in whole batches.
    fn direct_payload(&self) -> bool {
        false
    }
    fn content(&self) -> Content {
        Content::Other
    }
}

// Even a very fragmented range can contain one large span of data.
// Write it directly, but keep buffering ranges made of small pieces.
fn direct_sparse_payload(extents: &[SparseExtent]) -> bool {
    extents.iter().any(|e| e.data.len() >= DIRECT_PAYLOAD_BYTES)
}

impl SizeHint for Request {
    fn recycle_frames() -> bool {
        true
    }

    fn decode_frame(payload: FrameBuffer) -> io::Result<crate::wire_budget::Budgeted<Self>> {
        payload::decode_request(payload)
    }

    fn direct_payload(&self) -> bool {
        match self {
            Request::WriteRange { .. } | Request::PatchData { .. } => true,
            Request::WriteSparseRange { extents, .. } => direct_sparse_payload(extents),
            // Patches whose data dwarfs their metadata: a second pass over
            // the metadata costs less than copying the data into a buffer.
            Request::PatchSmallBatch(patches) => {
                !patches.is_empty()
                    && patches.iter().map(|patch| patch.data.len()).sum::<usize>()
                        >= patches.len() * DIRECT_PAYLOAD_BYTES
            }
            _ => false,
        }
    }
    fn content(&self) -> Content {
        match self {
            Request::WriteRange { .. }
            | Request::WriteSparseRange { .. }
            | Request::PatchData { .. } => Content::PartOfFile,
            _ => Content::Other,
        }
    }
    fn frame_limit(&self) -> usize {
        match self {
            Request::Hello { .. } => MAX_HANDSHAKE_FRAME,
            Request::DescriptorCopy(_)
            | Request::WriteRange { .. }
            | Request::WriteSparseRange { .. }
            | Request::PutSmallBatch(_)
            | Request::PatchSmallBatch(_)
            | Request::PatchData { .. }
            | Request::FilesAhead(_)
            | Request::SeedBasis { .. } => MAX_FRAME,
            _ => MAX_METADATA_FRAME,
        }
    }
    fn size_hint(&self) -> usize {
        match self {
            Request::WriteRange { data, path, .. } => data.len() + path.len() + 64,
            Request::WriteSparseRange { path, extents, .. } => {
                extents
                    .iter()
                    .map(|extent| extent.data.len() + 12)
                    .sum::<usize>()
                    + path.len()
                    + 80
            }
            Request::PatchData { data, .. } => data.len() + 48,
            Request::PatchBegin { patch, .. } => {
                patch.reuse.len() * 33 + patch.path.len() + patch.meta.size_hint() + 136
            }
            Request::SeedBasis {
                path, final_ranges, ..
            } => path.len() + final_ranges.as_ref().map_or(0, |ranges| ranges.len() * 16) + 128,
            Request::ReadSmallBatch(reads) => {
                reads.iter().map(|read| read.path.len() + 16).sum::<usize>() + 16
            }
            Request::HashExistingBatch { files, .. } => {
                files.iter().map(|file| file.path.len() + 96).sum::<usize>() + 16
            }
            Request::FileHashBatch(files) => {
                files.iter().map(|file| file.path.len() + 64).sum::<usize>() + 16
            }
            Request::ReadDifferingBatch { reads, .. }
            | Request::ReadCompactDifferingBatch { reads, .. } => {
                reads
                    .iter()
                    .map(|read| read.path.len() + read.expected.len() * 33 + 64)
                    .sum::<usize>()
                    + 16
            }
            Request::PatchSmallBatch(patches) => {
                patches
                    .iter()
                    .map(|patch| {
                        patch.data.len()
                            + patch.reuse.len() * 33
                            + patch.path.len()
                            + patch.meta.size_hint()
                            + 128
                    })
                    .sum::<usize>()
                    + 16
            }
            Request::ValidateDigestBatch(files) => {
                files.iter().map(|(path, _)| path.len() + 56).sum::<usize>() + 16
            }
            Request::PutSmallBatch(puts) => {
                puts.iter()
                    .map(|put| {
                        let source = (put.clone_of.as_ref())
                            .map_or(0, |clone| clone.source.relative().len() + 64);
                        put.data.len() + source + put.path.len() + put.meta.size_hint() + 96
                    })
                    .sum::<usize>()
                    + 16
            }
            Request::StatMany { paths, .. } | Request::PruneLookup { paths, .. } => {
                paths.iter().map(|p| p.len() + 8).sum::<usize>() + 16
            }
            Request::JudgeNames { paths, groups } => {
                let paths = paths.iter().map(|path| path.len() + 8);
                paths.sum::<usize>() + 5 * groups.len() + 16
            }
            Request::PlanBatch {
                directories,
                others,
                ..
            } => plan_batch_size_hint(directories, others),
            Request::CompareDirectories { groups, .. } => {
                let paths = groups.iter().flat_map(|group| &group.directories);
                let gids = groups.iter().map(|group| group.gids.len());
                paths.map(|path| path.len() + 8).sum::<usize>()
                    + gids.sum::<usize>() * 5
                    + groups.len() * 48
                    + 16
            }
            Request::WidenDirectories { directories, .. } => {
                directories
                    .iter()
                    .map(|(path, _)| path.len() + 48)
                    .sum::<usize>()
                    + 16
            }
            Request::Apply { ops } | Request::ApplyAfterFiles { ops } => {
                ops.iter().map(Op::size_hint).sum::<usize>() + 16
            }
            Request::Applies(requests) => {
                requests.iter().flatten().map(Op::size_hint).sum::<usize>() + 16
            }
            Request::NativeFind(options) => {
                options.paths.iter().map(|p| p.len() + 16).sum::<usize>()
                    + options.ignore.iter().map(|l| l.len() + 8).sum::<usize>()
                    + options.where_expression.as_ref().map_or(0, String::len)
                    + options.cwd.as_ref().map_or(0, Vec::len)
                    + options.root.as_ref().map_or(0, Vec::len)
                    + 128
            }
            Request::TreeWants(wanted) => wanted.len() + 16,
            Request::ReadTree(tree) => {
                tree.path.len()
                    + tree.source.relative().len()
                    + tree
                        .mapped
                        .iter()
                        .flat_map(|paths| &paths.0)
                        .map(|p| p.len() + 8)
                        .sum::<usize>()
                    + tree.ignore.iter().map(|l| l.len() + 8).sum::<usize>()
                    + tree.where_expression.as_ref().map_or(0, String::len)
                    + 128
            }
            Request::NativeMap(options) => {
                options
                    .sources
                    .iter()
                    .map(|s| s.path.len() + 16)
                    .sum::<usize>()
                    + options.cwd.as_ref().map_or(0, Vec::len)
                    + options.root.as_ref().map_or(0, Vec::len)
                    + options.target.as_ref().map_or(0, Vec::len)
                    + 128
            }
            Request::NativeRemove { selections, .. }
            | Request::NativeRemoveListed { selections, .. } => {
                selections
                    .iter()
                    .map(|selection| selection.path.len() + 8)
                    .sum::<usize>()
                    + 64
            }
            Request::FilesAhead(files) => {
                files
                    .iter()
                    .map(|file| file.data.len() + 128)
                    .sum::<usize>()
                    + 16
            }
            Request::NativeRemoveListing(entries) => entries.len() * 16 + 16,
            Request::TrySnapshots { files, .. } => {
                files.iter().map(SnapshotLookup::size_hint).sum::<usize>() + 16
            }
            Request::PublishSnapshots(links) => {
                links.iter().map(|link| link.path.len() + 16).sum::<usize>() + 16
            }
            Request::ListDir {
                directory,
                confined_root,
                prefix,
                ..
            } => directory.len() + confined_root.as_ref().map_or(0, Vec::len) + prefix.len() + 32,
            Request::PrepareDestination {
                names: Some(names),
                ahead,
                ..
            } => {
                let ahead = ahead.iter().flat_map(|ahead| &ahead.files);
                plan_batch_size_hint(&names.directories, &names.others)
                    + ahead.map(|file| file.data.len() + 128).sum::<usize>()
                    + 256
            }
            _ => 256,
        }
    }
}

/// Places that could not be looked at, by their number in the request, and why.
pub(crate) type Unread = Vec<(u32, WireError)>;

pub(crate) fn unread_size(unread: &[(u32, WireError)]) -> usize {
    let sizes = unread.iter().map(|(_, error)| error.message.len() + 32);
    sizes.sum()
}

impl Response {
    /// What was found at the destination, and what of it is `unread`.
    pub(crate) fn stats(entries: Vec<Option<Entry>>, unread: Unread) -> Self {
        match unread.is_empty() {
            true => Self::Stats(entries),
            false => Self::StatsUnread { entries, unread },
        }
    }

    /// The same for a batch. `unread` counts the directories first.
    pub(crate) fn batch_plan(
        directories: Vec<Option<Entry>>,
        others: Option<Vec<Option<Entry>>>,
        unread: Unread,
    ) -> Self {
        match unread.is_empty() {
            true => Self::BatchPlan {
                directories,
                others,
            },
            false => Self::BatchPlanUnread {
                directories,
                others,
                unread,
            },
        }
    }

    /// The reply to `Request::writes_small_files`, if none of them failed.
    pub(crate) fn wrote_every_file(&self) -> bool {
        match self {
            Response::Applied(files) | Response::AppliedInTurns(files, _) => {
                files.iter().all(Result::is_ok)
            }
            Response::PublishedBatch(files) => files.iter().all(Result::is_ok),
            Response::PatchedBatch(files) => files.iter().all(Result::is_ok),
            _ => false,
        }
    }

    /// An extra lookup or scan batch costs a round trip. Above the usual
    /// estimate, check the encoded length without allocating a frame.
    pub(crate) fn oversized_metadata(&self) -> io::Result<bool> {
        let estimate: usize = match self {
            Self::ScanBatch(entries) => entries.iter().map(Entry::size_hint).sum(),
            Self::BatchPlan {
                directories,
                others,
            }
            | Self::BatchPlanUnread {
                directories,
                others,
                ..
            } => directories
                .iter()
                .chain(others.iter().flatten())
                .map(|entry| entry.as_ref().map_or(1, Entry::size_hint))
                .sum(),
            _ => return Ok(false),
        };
        let unread = match self {
            Self::BatchPlanUnread { unread, .. } => unread_size(unread),
            _ => 0,
        };
        if estimate + unread <= METADATA_BATCH_BYTES {
            return Ok(false);
        }
        let bytes = postcard::experimental::serialized_size(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(bytes >= MAX_METADATA_FRAME)
    }
}

impl SizeHint for Response {
    fn recycle_frames() -> bool {
        true
    }

    fn decode_frame(payload: FrameBuffer) -> io::Result<crate::wire_budget::Budgeted<Self>> {
        payload::decode_response(payload)
    }

    fn direct_payload(&self) -> bool {
        match self {
            Response::Block { .. } => true,
            Response::SparseBlock { extents, .. } => direct_sparse_payload(extents),
            // The same threshold as PatchSmallBatch avoids a second
            // payload buffer on the source of a large comparison.
            Response::DifferingBlocks(files) => {
                !files.is_empty()
                    && files
                        .iter()
                        .flatten()
                        .map(|file| file.data.len())
                        .sum::<usize>()
                        >= files.len() * DIRECT_PAYLOAD_BYTES
            }
            _ => false,
        }
    }
    fn content(&self) -> Content {
        match self {
            Response::Block { .. } | Response::SparseBlock { .. } => Content::PartOfFile,
            // The contents of small files that go along with it are few.
            Response::ScanBatch(_) | Response::ScanContents(_) | Response::TreeRows(_) => {
                Content::Listing
            }
            _ => Content::Other,
        }
    }
    fn frame_limit(&self) -> usize {
        match self {
            Response::HelloOk { .. } => MAX_HANDSHAKE_FRAME,
            Response::Block { .. }
            | Response::SparseBlock { .. }
            | Response::SmallBlocks(_)
            | Response::DescriptorBatch(_)
            | Response::ScanContents(_)
            | Response::ExistingHashes(_)
            | Response::DifferingBlocks(_)
            | Response::Hashes(_)
            | Response::HeldHashes { .. }
            | Response::SeededBasis(_) => MAX_FRAME,
            _ => MAX_METADATA_FRAME,
        }
    }
    fn size_hint(&self) -> usize {
        match self {
            Response::Block { data, .. } => data.len() + 64,
            Response::SparseBlock { extents, .. } => {
                extents
                    .iter()
                    .map(|extent| extent.data.len() + 12)
                    .sum::<usize>()
                    + 64
            }
            Response::SmallBlocks(blocks) => {
                blocks
                    .iter()
                    .map(|block| match block {
                        Ok(block) => {
                            block.data.len()
                                + block.source.as_ref().map_or(1, Entry::size_hint)
                                + 40
                        }
                        Err(error) => error.message.len() + 16,
                    })
                    .sum::<usize>()
                    + 16
            }
            Response::ScanContents(files) => {
                files
                    .iter()
                    .map(|(_, path, block)| {
                        path.len()
                            + block.data.len()
                            + block.source.as_ref().map_or(1, Entry::size_hint)
                            + 48
                    })
                    .sum::<usize>()
                    + 16
            }
            Response::ExistingHashes(files) => {
                files
                    .iter()
                    .map(|file| match file {
                        Ok(file) => file.hashes.len() * 33 + 64,
                        Err(error) => error.message.len() + 16,
                    })
                    .sum::<usize>()
                    + 16
            }
            Response::DifferingBlocks(files) => {
                files
                    .iter()
                    .map(|file| match file {
                        Ok(file) => {
                            file.data.len()
                                + file.matching.len()
                                + file.source.as_ref().map_or(1, Entry::size_hint)
                                + 48
                        }
                        Err(error) => error.len() + 8,
                    })
                    .sum::<usize>()
                    + 16
            }
            Response::ScanBatch(v) => v.iter().map(Entry::size_hint).sum::<usize>() + 16,
            Response::NativeMapData(data) | Response::NativeFindData(data) => data.len() + 16,
            Response::NativeFindUnreadable(message) => message.len() + 16,
            Response::TreeRows(rows) => rows.iter().map(crate::diff::row_size).sum::<usize>() + 16,
            Response::TreeDigests(digests) => digests.len() * (size_of::<ContentDigest>() + 1) + 16,
            Response::NativeRemoveBatch(v) => {
                v.iter().map(NativeRemoveOutcome::size_hint).sum::<usize>() + 16
            }
            Response::DirectoryEntries { entries, .. } => {
                entries
                    .iter()
                    .map(|entry| entry.name.len() + 8)
                    .sum::<usize>()
                    + 16
            }
            Response::Stats(v) | Response::StatsMore(v) => {
                v.iter()
                    .map(|e| e.as_ref().map_or(1, Entry::size_hint))
                    .sum::<usize>()
                    + 16
            }
            Response::StatsUnread { entries, unread } => {
                let entries = entries.iter();
                let entries = entries.map(|e| e.as_ref().map_or(1, Entry::size_hint));
                entries.sum::<usize>() + unread_size(unread) + 16
            }
            Response::BatchPlan {
                directories,
                others,
            } => directories.len() * 96 + others.as_ref().map_or(0, |items| items.len() * 96) + 32,
            Response::BatchPlanUnread {
                directories,
                others,
                unread,
            } => {
                let entries = directories.len() + others.as_ref().map_or(0, Vec::len);
                entries * 96 + unread_size(unread) + 32
            }
            Response::DirectoriesCompared(groups) => groups.len() * 11 + 16,
            Response::Hashes(v) | Response::HeldHashes { hashes: v, .. } => v.len() * 32 + 24,
            Response::SeededBasis(seed) => seed.hashes.len() * 32 + 24,
            Response::DestinationResults(v) => v.len() + 16,
            Response::DestinationPrepared(prepared) => {
                let found = prepared.selected.as_ref().and_then(|s| s.found.as_ref());
                let entries = found.map_or(0, |found| {
                    found.directories.len() + found.others.as_ref().map_or(0, Vec::len)
                });
                entries * 96 + 256
            }
            _ => 256,
        }
    }
}

// Keep transport errors intact: postcard's stock I/O flavor replaces them
// with SerializeBufferFull. Also enforce the length announced in the header.
struct MessageOutput<'a, W> {
    writer: &'a mut W,
    remaining: usize,
    error: &'a mut Option<io::Error>,
}

impl<W: Write> postcard::ser_flavors::Flavor for MessageOutput<'_, W> {
    type Output = ();

    fn try_push(&mut self, byte: u8) -> postcard::Result<()> {
        self.try_extend(&[byte])
    }

    fn try_extend(&mut self, bytes: &[u8]) -> postcard::Result<()> {
        let result = if bytes.len() > self.remaining {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "serialized message length changed",
            ))
        } else {
            self.writer.write_all(bytes)
        };
        if let Err(error) = result {
            *self.error = Some(error);
            return Err(postcard::Error::SerializeBufferFull);
        }
        self.remaining -= bytes.len();
        Ok(())
    }

    fn finalize(self) -> postcard::Result<()> {
        if self.remaining != 0 {
            *self.error = Some(io::Error::new(
                io::ErrorKind::InvalidData,
                "serialized message length changed",
            ));
            return Err(postcard::Error::SerializeBufferFull);
        }
        Ok(())
    }
}

pub(crate) struct FrameWriter<W: Write> {
    w: BufWriter<W>,
    /// A raw write failed and the transport may have accepted a frame prefix.
    incomplete_frame: bool,
    pub compress: bool,
    preamble_written: bool,
    /// Bytes sent once before the preamble: an enrolled receiver's
    /// admission frame.
    admission: Vec<u8>,
    compression: crate::compression::Compressor,
    /// The peer has heard that it is far away.
    told_far: bool,
    /// Messages wait in the buffer until `release`.
    holds: bool,
}

impl<W: Write> FrameWriter<W> {
    /// Flush before wrapping an already-authenticated control transport.
    pub(crate) fn into_inner(self) -> io::Result<W> {
        self.check_writable()?;
        self.w.into_inner().map_err(|error| error.into_error())
    }

    fn check_writable(&self) -> io::Result<()> {
        if self.incomplete_frame {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "previous frame write failed",
            ));
        }
        Ok(())
    }

    pub fn new(w: W, compress: bool) -> Self {
        Self::with_admission(w, compress, Vec::new())
    }

    /// A writer whose stream starts with `admission`, which an enrolled
    /// receiver reads before the preamble.
    pub(crate) fn with_admission(w: W, compress: bool, admission: Vec<u8>) -> Self {
        FrameWriter {
            w: BufWriter::with_capacity(1 << 20, w),
            incomplete_frame: false,
            compress,
            preamble_written: false,
            admission,
            compression: crate::compression::Compressor::new(),
            told_far: false,
            holds: false,
        }
    }

    /// Send the next messages together, once `release` asks for that.
    pub(crate) fn hold(&mut self) {
        self.holds = true;
    }

    pub(crate) fn holds(&self) -> bool {
        self.holds
    }

    /// Returns whether there may have been any.
    pub(crate) fn release(&mut self) -> io::Result<bool> {
        self.check_writable()?;
        let held = std::mem::take(&mut self.holds);
        if held {
            self.w.flush()?;
        }
        Ok(held)
    }

    fn end_message(&mut self) -> io::Result<()> {
        match self.holds {
            true => Ok(()),
            false => self.w.flush(),
        }
    }

    /// Compress for this link.
    pub(crate) fn over(mut self, link: crate::compression::Link) -> Self {
        self.compression = crate::compression::Compressor::over(link);
        self
    }

    pub(crate) fn link(&self) -> &crate::compression::Link {
        self.compression.link()
    }

    /// Whether the peer is to hear now, and only once, that it is far away. A
    /// server that sends a read stream takes no such notice before its end, so
    /// this has to be known, and the notice sent, before one starts.
    pub(crate) fn has_to_tell_far(&mut self) -> bool {
        self.compress && self.link().is_far() && !std::mem::replace(&mut self.told_far, true)
    }

    /// A writer for a stream whose preamble another process already sent:
    /// a control session taken from the session pool.
    pub fn with_preamble_written(w: W, compress: bool) -> Self {
        FrameWriter {
            w: BufWriter::with_capacity(1 << 20, w),
            incomplete_frame: false,
            compress,
            preamble_written: true,
            admission: Vec::new(),
            compression: crate::compression::Compressor::new(),
            told_far: false,
            holds: false,
        }
    }

    pub fn write_preamble(&mut self) -> io::Result<()> {
        self.check_writable()?;
        if self.preamble_written {
            return Ok(());
        }
        let identity = crate::identity::build().as_bytes();
        let identity_len = u16::try_from(identity.len())
            .ok()
            .filter(|length| usize::from(*length) <= MAX_BUILD_IDENTITY_BYTES)
            .ok_or_else(|| {
                preamble_error(
                    io::ErrorKind::InvalidData,
                    "local build identity exceeds the supported limit",
                )
            })?;
        self.w.write_all(&std::mem::take(&mut self.admission))?;
        self.w.write_all(WIRE_PREAMBLE_MAGIC)?;
        self.w.write_all(&identity_len.to_be_bytes())?;
        self.w.write_all(identity)?;
        self.w.flush()?;
        self.preamble_written = true;
        Ok(())
    }

    fn check_message_size(size: usize, limit: usize) -> io::Result<()> {
        if size >= limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "outgoing message exceeds its size limit",
            ));
        }
        Ok(())
    }

    fn frame_header(body_size: usize, flag: u8) -> io::Result<[u8; FRAME_HEADER_LEN]> {
        let len = body_size
            .checked_add(1)
            .filter(|len| *len <= MAX_FRAME)
            .and_then(|len| u32::try_from(len).ok())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "outgoing frame exceeds limit")
            })?;
        let [a, b, c, d] = len.to_le_bytes();
        Ok([a, b, c, d, flag])
    }

    pub fn write_msg<T: Serialize + SizeHint>(&mut self, msg: &T) -> io::Result<()> {
        self.write_preamble()?;
        if !self.compress && msg.direct_payload() {
            // serde_bytes payloads contribute their length without visiting
            // each byte. The second pass writes those slices directly.
            let size = postcard::experimental::serialized_size(msg)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            Self::check_message_size(size, msg.frame_limit())?;
            self.w.write_all(&Self::frame_header(size, 0)?)?;
            let mut error = None;
            let result = postcard::serialize_with_flavor(
                msg,
                MessageOutput {
                    writer: &mut self.w,
                    remaining: size,
                    error: &mut error,
                },
            );
            result.map_err(|serialization_error| {
                error.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, serialization_error)
                })
            })?;
            return self.end_message();
        }
        self.compression.set_content(msg.content());
        let frame = Self::serialize_frame(msg)?;
        self.write_serialized(frame)
    }

    fn serialize_frame<T: Serialize + SizeHint>(msg: &T) -> io::Result<Vec<u8>> {
        // Leave room for a raw frame header. When the payload is sent as is
        // this lets the transport take the entire frame in one write.
        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + msg.size_hint());
        frame.resize(FRAME_HEADER_LEN, 0);
        let frame = postcard::to_extend(msg, frame)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Self::check_message_size(frame.len() - FRAME_HEADER_LEN, msg.frame_limit())?;
        Ok(frame)
    }

    /// As `write_msg`, but free the message once it is encoded, so that its
    /// data is not held beside the encoded and compressed frame.
    pub fn write_owned<T: Serialize + SizeHint>(&mut self, msg: T) -> io::Result<()> {
        if !self.compress && msg.direct_payload() {
            return self.write_msg(&msg);
        }
        self.write_preamble()?;
        self.compression.set_content(msg.content());
        let frame = Self::serialize_frame(&msg)?;
        drop(msg);
        self.write_serialized(frame)
    }

    /// As `write_owned`, but only if that takes no more than `most` bytes on the way. Tells
    /// whether it did.
    pub(crate) fn write_owned_within<T: Serialize + SizeHint>(
        &mut self,
        msg: T,
        most: usize,
    ) -> io::Result<bool> {
        self.write_preamble()?;
        self.compression.set_content(msg.content());
        let frame = Self::serialize_frame(&msg)?;
        drop(msg);
        let is_written = self.write_frame_within(frame, most)?;
        self.compression.finish_frame();
        Ok(is_written)
    }

    /// Return a local range's allocation to its producer after writing.
    /// Its contents are scratch once the frame has been serialized.
    pub(crate) fn write_request(&mut self, req: Request) -> io::Result<Option<Vec<u8>>> {
        if !matches!(req, Request::WriteRange { .. }) {
            self.write_owned(req)?;
            return Ok(None);
        }
        let frame = if self.compress {
            self.write_preamble()?;
            self.compression.set_content(Content::PartOfFile);
            Some(Self::serialize_frame(&req)?)
        } else {
            self.write_msg(&req)?;
            None
        };
        let Request::WriteRange { data, .. } = req else {
            unreachable!("matched above")
        };
        let mut buffer = data.into_recyclable_vec();
        if let Some(frame) = frame {
            let size = frame.len() - FRAME_HEADER_LEN;
            // Use the source allocation instead of keeping a third block per
            // worker. A long header or a tight buffer uses the usual scratch.
            if let Some(scratch) = buffer.as_mut().filter(|buf| {
                size > COMPRESS_MIN
                    && self
                        .compression
                        .output_bound(size)
                        .is_ok_and(|n| n <= buf.capacity())
            }) {
                let len = scratch.len();
                self.compression.swap_output(scratch);
                let result = self.write_frame(frame);
                self.compression.swap_output(scratch);
                scratch.truncate(len);
                result?;
            } else {
                self.write_serialized(frame)?;
            }
        }
        Ok(buffer)
    }

    fn write_serialized(&mut self, frame: Vec<u8>) -> io::Result<()> {
        self.write_frame(frame)?;
        self.compression.finish_frame();
        Ok(())
    }

    fn write_frame(&mut self, frame: Vec<u8>) -> io::Result<()> {
        self.write_frame_within(frame, usize::MAX).map(drop)
    }

    /// See `write_owned_within`.
    fn write_frame_within(&mut self, mut frame: Vec<u8>, most: usize) -> io::Result<bool> {
        let payload = &frame[FRAME_HEADER_LEN..];
        let encoded = if self.compress && payload.len() > COMPRESS_MIN {
            self.compression.encode(payload).ok().flatten()
        } else {
            None
        };
        let (flag, len) = encoded.unwrap_or((0, payload.len()));
        if len > most {
            return Ok(false);
        }
        // Time only the write and flush, excluding serialization/compression.
        // Tiny messages do not provide useful bandwidth evidence.
        let start = (self.compress && payload.len() >= 64 << 10).then(std::time::Instant::now);
        let header = Self::frame_header(len, flag)?;
        if flag == 0 {
            frame[..FRAME_HEADER_LEN].copy_from_slice(&header);
            // An unheld message is flushed immediately. Skip the copy
            // through BufWriter only when it has no earlier bytes to send.
            let result = if self.holds || !self.w.buffer().is_empty() {
                self.w.write_all(&frame)
            } else {
                self.w.get_mut().write_all(&frame)
            };
            // A handler may try to send an error reply. Without a buffered
            // suffix the peer could take that reply for the rest of this frame.
            self.incomplete_frame = result.is_err();
            result?;
        } else {
            drop(frame);
            self.w.write_all(&header)?;
            self.w.write_all(self.compression.output(len))?;
        }
        self.end_message()?;
        let before = self.compression.name();
        if let Some(start) = start {
            self.compression
                .observe_write(len + FRAME_HEADER_LEN, start.elapsed());
        }
        if self.compress {
            self.compression.sent(len + FRAME_HEADER_LEN);
        }
        if self.compression.name() != before && crate::output::debug() {
            crate::output::emit_diagnostic(format_args!(
                "transport compression changed to {}",
                self.compression.name()
            ));
        }
        Ok(true)
    }
}

pub(crate) struct FrameReader<R: Read> {
    pool: payload::FramePool,
    r: BufReader<R>,
    preamble_read: bool,
    limit: usize,
    /// Set when what decompression adds is charged (`charge_expansion`).
    expansion: Option<crate::wire_budget::ExpansionCharge>,
    /// Kept for decoding single zstd frames, created on first use.
    zstd: Option<zstd::bulk::Decompressor<'static>>,
}

impl<R: Read> FrameReader<R> {
    pub fn new(r: R) -> Self {
        FrameReader {
            pool: payload::FramePool::default(),
            r: BufReader::with_capacity(16 << 10, r),
            preamble_read: false,
            limit: MAX_FRAME,
            expansion: None,
            zstd: None,
        }
    }

    pub(crate) fn set_limit(&mut self, limit: usize) {
        self.limit = limit.min(MAX_FRAME);
    }

    /// Charge the bytes decompression adds to each frame to an allowance
    /// before decompressing it, and keep what it actually added charged with
    /// the decoded message. A frame that does not fit waits for room until
    /// the charge's `closed` says the connection is closing or its peer has
    /// hung up. Used where a peer's frames queue for this process.
    pub(crate) fn charge_expansion(&mut self, charge: crate::wire_budget::ExpansionCharge) {
        self.expansion = Some(charge);
    }

    /// Room for what decompressing `body` into `decoded` bytes adds, when
    /// this reader charges it.
    fn reserve_expansion(
        &self,
        body: &[u8],
        decoded: usize,
    ) -> io::Result<Option<crate::wire_budget::Expansion>> {
        self.expansion
            .as_ref()
            .map(|charge| {
                crate::wire_budget::Expansion::reserve(
                    &charge.budget,
                    decoded.saturating_sub(body.len()),
                    &*charge.closed,
                )
            })
            .transpose()
    }

    fn read_preamble(&mut self) -> io::Result<()> {
        if self.preamble_read {
            return Ok(());
        }
        let mut fixed = [0u8; WIRE_PREAMBLE_FIXED_LEN];
        self.r.read_exact(&mut fixed).map_err(|error| {
            preamble_error(
                error.kind(),
                format_args!(
                    "read header from remote syq: {error}; remote may be incompatible with local build {}",
                    crate::identity::build()
                ),
            )
        })?;
        if &fixed[..WIRE_PREAMBLE_MAGIC.len()] != WIRE_PREAMBLE_MAGIC {
            return Err(preamble_error(
                io::ErrorKind::InvalidData,
                format_args!(
                    "magic mismatch; remote syq may predate the build-identified preamble (local {})",
                    crate::identity::build()
                ),
            ));
        }
        let identity_len = u16::from_be_bytes(
            fixed[WIRE_PREAMBLE_MAGIC.len()..]
                .try_into()
                .expect("fixed preamble length"),
        ) as usize;
        if identity_len == 0 || identity_len > MAX_BUILD_IDENTITY_BYTES {
            return Err(preamble_error(
                io::ErrorKind::InvalidData,
                format_args!("remote syq build identity length {identity_len} is invalid"),
            ));
        }
        let mut identity = vec![0u8; identity_len];
        self.r.read_exact(&mut identity).map_err(|error| {
            preamble_error(
                error.kind(),
                format_args!("read remote syq build identity: {error}"),
            )
        })?;
        let identity = std::str::from_utf8(&identity).map_err(|error| {
            preamble_error(
                io::ErrorKind::InvalidData,
                format_args!("remote syq build identity is not UTF-8: {error}"),
            )
        })?;
        if identity != crate::identity::build() {
            return Err(preamble_error(
                io::ErrorKind::InvalidData,
                format_args!(
                    "build identity mismatch (remote {identity}, local {})",
                    crate::identity::build()
                ),
            ));
        }
        self.preamble_read = true;
        Ok(())
    }

    #[cfg(test)]
    pub fn read_msg<T: for<'de> Deserialize<'de> + SizeHint>(&mut self) -> io::Result<T> {
        self.read_budgeted()
            .map(crate::wire_budget::Budgeted::into_inner)
    }

    pub(crate) fn read_budgeted<T: for<'de> Deserialize<'de> + SizeHint>(
        &mut self,
    ) -> io::Result<crate::wire_budget::Budgeted<T>> {
        self.read_preamble()?;
        self.read_frame()
    }

    /// Local timing only: wait for the first frame bytes before reading its
    /// remaining payload. Buffered replies start immediately. An encrypted
    /// reader first authenticates its initial record before exposing bytes.
    pub(crate) fn read_budgeted_with_start<T: for<'de> Deserialize<'de> + SizeHint>(
        &mut self,
    ) -> io::Result<(crate::wire_budget::Budgeted<T>, std::time::Instant)> {
        self.read_preamble()?;
        // Match read_exact's interrupted-read handling: a signal before the
        // first byte must not turn a live connection into a transport failure.
        while let Err(error) = self.r.fill_buf() {
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        let started_at = std::time::Instant::now();
        self.read_frame().map(|message| (message, started_at))
    }

    /// Decode one zstd frame of a declared size straight into one buffer of
    /// that size. Decoding in one pass keeps no window beyond that buffer.
    fn decode_zstd_frame(&mut self, body: &[u8], size: usize) -> io::Result<Vec<u8>> {
        let mut output = Vec::new();
        output.try_reserve_exact(size).map_err(io::Error::other)?;
        let decoder = match &mut self.zstd {
            Some(decoder) => decoder,
            None => self.zstd.insert(zstd::bulk::Decompressor::new()?),
        };
        if decoder.decompress_to_buffer(body, &mut output)? != size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zstd frame does not decode to its declared size",
            ));
        }
        Ok(output)
    }

    /// Decode zstd frames whose decoded size is not declared up front, or
    /// several frames in one body, bounding the output by this reader's limit.
    fn decode_zstd_stream(&self, body: &[u8], first: Option<usize>) -> io::Result<Vec<u8>> {
        // Bound zstd's advertised window as well as its output. Level-1
        // frames from our writer use windows below this ceiling.
        let mut decoder = zstd::stream::read::Decoder::new(body)?;
        decoder.window_log_max(23)?;
        let mut output = Vec::new();
        // The first frame's size, when it has one, is only a hint.
        if let Some(size) = first {
            output
                .try_reserve_exact(size.min(8 << 20))
                .map_err(io::Error::other)?;
        }
        let mut chunk = [0u8; 16 << 10];
        loop {
            let n = decoder.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if output.len() + n >= self.limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "decompressed frame exceeds limit",
                ));
            }
            // Keep output capacity close to the bounded decoded length.
            output.try_reserve_exact(n).map_err(io::Error::other)?;
            output.extend_from_slice(&chunk[..n]);
        }
        Ok(output)
    }

    fn read_frame<T: for<'de> Deserialize<'de> + SizeHint>(
        &mut self,
    ) -> io::Result<crate::wire_budget::Budgeted<T>> {
        let result = self.read_frame_inner();
        if result.is_err() {
            self.pool.clear();
        }
        result
    }

    fn read_frame_inner<T: for<'de> Deserialize<'de> + SizeHint>(
        &mut self,
    ) -> io::Result<crate::wire_budget::Budgeted<T>> {
        let mut hdr = [0u8; 4];
        self.r.read_exact(&mut hdr)?;
        let len = u32::from_le_bytes(hdr) as usize;
        if len == 0 || len > self.limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad frame length {len}; limit {}", self.limit),
            ));
        }
        let mut flag = [0u8; 1];
        self.r.read_exact(&mut flag)?;
        if flag[0] > crate::compression::LZ4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown frame flags",
            ));
        }
        // Encoded bytes and decompression are bounded by this reader's frame
        // limit. Their queue count is bounded by the connection's read-ahead.
        let mut body = self
            .pool
            .buffer(len - 1, flag[0] == 0 && T::recycle_frames());
        self.r.read_exact(&mut body)?;
        let mut expansion = None;
        let body_len = body.len();
        let payload = if flag[0] == crate::compression::ZSTD {
            let first = match zstd::zstd_safe::get_frame_content_size(&body) {
                Ok(Some(size)) if size >= self.limit as u64 => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "decompressed frame exceeds limit",
                    ));
                }
                Ok(Some(size)) => Some(size as usize),
                _ => None,
            };
            // A body of one frame decodes to the size it declares, which
            // the encoder always includes. Anything else is charged as much
            // as the limit allows until its decoded size is known.
            let declared = first.filter(|_| {
                zstd::zstd_safe::find_frame_compressed_size(&body)
                    .is_ok_and(|len| len == body.len())
            });
            expansion = self.reserve_expansion(&body, declared.unwrap_or(self.limit - 1))?;
            match declared {
                Some(size) => self.decode_zstd_frame(&body, size)?,
                None => self.decode_zstd_stream(&body, first)?,
            }
            .into()
        } else if flag[0] == crate::compression::LZ4 {
            let size = crate::compression::lz4_decoded_size(&body, self.limit)?;
            expansion = self.reserve_expansion(&body, size)?;
            crate::compression::decode_lz4(&body, self.limit)?.into()
        } else {
            body
        };
        let payload_len = payload.len();
        let mut decoded = T::decode_frame(payload)?;
        if let Some(mut expansion) = expansion {
            // Keep only what decompression actually added.
            expansion.shrink_to(payload_len.saturating_sub(body_len));
            decoded.hold.keep(expansion);
        }
        if payload_len >= decoded.value.frame_limit() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incoming message exceeds its size limit",
            ));
        }
        Ok(decoded)
    }
}

#[cfg(test)]
mod tests;
