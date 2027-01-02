use super::Route;
mod at_once;
mod authorization;
mod bulk;
mod checkpoint;
pub(in crate::s3) mod comparison;
mod cross_copy;
mod directory_permissions;
mod discovery;
mod early_start;
mod fast;
mod new_files;
mod one_bucket;
mod pruning;
mod recall;
mod selection;
mod server_copy;
mod shared_range;
mod streaming;
pub(crate) use streaming::{read_mapping, MappingRecord};
mod subtrees;
mod upload_hashes;

use super::seen::Seen;
use super::tuning::IfThere;
use super::{
    admission::{parallel, parallel_waiting, Spread, Waiting},
    checksum::{Algorithm, ComparisonAlgorithm, ComparisonDigest},
    client::{self, Metadata, Object, ObjectKind},
    file_body::SentSum,
    listing::engine::Page,
    local::{self, Destination, Source},
    multipart,
    part_sum::{Key, PartCheck, PartSum},
    report::{self, MatchBasis, Outcome},
    source_version::SourceVersion,
    state::State,
    tuning::HELD_UPLOAD_LIMIT,
    Options,
};
use crate::{
    cli::{Args, Existence, Location, Placement, SourceSelection, WidenDirs},
    fsops::names::judge_names,
    hashing::{Digest, HashAlgorithm},
    progress::Progress,
    rooted::{RelativePath, Root},
    transfer::{lookalikes, CopyProblem},
};
use anyhow::{bail, Context, Result};
use aws_sdk_s3::{primitives::ByteStream, types::CompletedPart, Client};
use discovery::{Discovery, Listed};
use early_start::{Contents, EarlyStart, Planned};
use futures_util::{
    future::{select, Either},
    stream, StreamExt, TryStreamExt,
};
use serde::{Deserialize, Serialize};
use std::sync::{OnceLock, RwLock};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs::File,
    os::unix::fs::{FileExt, MetadataExt},
    pin::pin,
    sync::{
        atomic::Ordering::{Acquire, Relaxed, Release},
        Arc,
    },
    time::Duration,
};
use tokio::{io::AsyncReadExt, sync::Mutex};

type DirectoryMetadata = Arc<Directories>;
struct MarkerMetadata {
    path: String,
    meta: Metadata,
    original: Option<local::OriginalDirectory>,
    explicit: crate::mapping::Metadata,
    /// An existing directory's metadata update is only complete after
    /// finalization. Retain the source key for its verbose line.
    update_source: Option<String>,
}

#[derive(Clone, Copy)]
struct DirectoryTime {
    identity: (u64, u64),
    mtime: (i64, u32),
}

impl From<crate::rooted::RootMetadata> for DirectoryTime {
    fn from(m: crate::rooted::RootMetadata) -> Self {
        Self {
            identity: (m.dev, m.ino),
            mtime: (m.mtime, m.mtime_nsec),
        }
    }
}

impl DirectoryTime {
    fn for_directory(&self, current: crate::rooted::RootMetadata) -> Option<(i64, u32)> {
        (self.identity == (current.dev, current.ino)).then_some(self.mtime)
    }
}

type Unmarked = std::sync::Mutex<HashSet<Vec<u8>>>;

/// The directories of one download.
struct Directories {
    /// Only for reporting a requested marker time. A child write can
    /// populate this even when no pruning took place.
    original_times: RwLock<HashMap<Vec<u8>, OnceLock<Option<DirectoryTime>>>>,
    reports_times: bool,
    /// For --copy-if, only the parents of successful early deletions.
    pruned_times: OnceLock<HashMap<Vec<u8>, DirectoryTime>>,
    /// Marker metadata, applied once the descendants are written.
    metadata: Mutex<Vec<MarkerMetadata>>,
    /// Planned directory markers. A marker's metadata reaches its directory
    /// only at the end, so whichever job creates that directory creates it
    /// private until then.
    markers: RwLock<HashSet<Vec<u8>>>,
    /// Marker directories this download created, recorded before creating
    /// them so a marker job never mistakes one for an existing directory. Lock
    /// before `markers`.
    created: std::sync::Mutex<HashSet<Vec<u8>>>,
    /// The others, as long as markers can still turn up. Held for reading while
    /// any directory is created. Lock before `created`.
    unmarked: RwLock<Option<Unmarked>>,
    /// The markers that have been copied, or left out on purpose.
    settled: std::sync::Mutex<HashSet<Vec<u8>>>,
}

impl Directories {
    /// Before anything is planned (`expect`). With `early`, the copy may begin
    /// before everything is (`all_known`).
    fn new(args: &Args, report: bool, early: bool) -> Self {
        Self {
            original_times: Default::default(),
            reports_times: report && !args.dry_run,
            pruned_times: OnceLock::new(),
            metadata: Mutex::new(Vec::new()),
            markers: Default::default(),
            created: Default::default(),
            unmarked: RwLock::new(early.then(Default::default)),
            settled: Default::default(),
        }
    }

    /// Note a planned `job`, before anything that is planned later is copied.
    /// A marker can come after what is in its directory, if that is not listed
    /// in byte order or the marker's key ends in several slashes. If this
    /// download has already created the directory then, it is private from here
    /// on, and new to its marker like others.
    fn expect(&self, root: &Root, job: &Download, args: &Args) -> Result<()> {
        if job.kind != ObjectKind::Dir {
            return Ok(());
        }
        if self.reports_times
            && (args.copy_policy.copy_mtime_metadata
                || job.metadata().is_some_and(|m| m.mtime.is_some()))
        {
            let mut times = self.original_times.write().unwrap();
            times.entry(job.path.as_bytes().to_vec()).or_default();
        }
        if job.path.is_empty() {
            return Ok(());
        }
        let path = RelativePath::new(job.path.as_bytes())?;
        let key = directory_key(&path);
        let late = {
            let unmarked = self.unmarked.read().unwrap();
            let _created = self.created.lock().unwrap();
            self.markers.write().unwrap().insert(key.clone());
            let known = |unmarked: &Unmarked| unmarked.lock().unwrap().contains(&key);
            unmarked.as_ref().is_some_and(known)
        };
        if late {
            // Whoever was creating it is done after this.
            let _none = self.unmarked.write().unwrap();
            // That may have failed.
            if pruning::metadata_optional(root, &path)?.is_some_and(|m| m.is_dir()) {
                self.created.lock().unwrap().insert(key);
                let directory = root.open_directory(&path)?;
                // It keeps what it has inherited.
                let inherited = directory.metadata()?.mode() & 0o7000;
                crate::fsops::set_mode_handle(&directory, inherited | 0o700)?;
            }
        }
        Ok(())
    }

    /// Everything is planned, so no other marker can turn up.
    fn all_known(&self) {
        *self.unmarked.write().unwrap() = None;
    }

    fn has_marker(&self, path: &[u8]) -> bool {
        self.markers.read().unwrap().contains(path)
    }

    /// Reuse the directory lookup from the prune walk or the marker itself.
    /// Early pruning may be the first operation to change a directory.
    fn observe_time(&self, path: &[u8], current: crate::rooted::RootMetadata) -> (i64, u32) {
        let times = self.original_times.read().unwrap();
        times
            .get(path)
            .and_then(|first| first.get_or_init(|| Some(current.into())).as_ref())
            .and_then(|saved| saved.for_directory(current))
            .unwrap_or((current.mtime, current.mtime_nsec))
    }

    fn time_before_pruning(
        &self,
        path: &[u8],
        current: crate::rooted::RootMetadata,
    ) -> Option<(i64, u32)> {
        self.pruned_times.get()?.get(path)?.for_directory(current)
    }

    /// A mapping or a concurrent job may write a child before its marker
    /// runs. Only then take one local observation per unobserved ancestor.
    /// A display lookup cannot fail the copy.
    fn before_write(&self, root: &Root, path: &RelativePath) {
        let times = self.original_times.read().unwrap();
        if times.is_empty() || path.is_empty() {
            return;
        }
        let bytes = path.as_bytes();
        for end in std::iter::once(0).chain(
            bytes
                .iter()
                .enumerate()
                .filter_map(|(i, &b)| (b == b'/').then_some(i)),
        ) {
            let parent = &bytes[..end];
            if let Some(first) = times.get(parent) {
                first.get_or_init(|| {
                    let relative = RelativePath::new(parent).ok()?;
                    root.metadata(&relative)
                        .ok()
                        .filter(|m| m.is_dir())
                        .map(Into::into)
                });
            }
        }
    }

    /// The creation mode for a missing directory at `path`, which gets created
    /// while `unmarked` is held.
    fn creation_mode(&self, unmarked: &Option<Unmarked>, path: &[u8]) -> u32 {
        let mut created = self.created.lock().unwrap();
        if self.has_marker(path) {
            created.insert(path.to_vec());
            return 0o700;
        }
        if let Some(unmarked) = unmarked {
            unmarked.lock().unwrap().insert(path.to_vec());
        }
        0o777
    }

    fn created(&self, path: &[u8]) -> bool {
        self.created.lock().unwrap().contains(path)
    }

    fn settle_marker(&self, path: &str) -> Result<()> {
        let path = directory_key(&RelativePath::new(path.as_bytes())?);
        self.settled.lock().unwrap().insert(path);
        Ok(())
    }

    /// The new directories to give the usual permissions, unless their markers
    /// ask for others, and those that stay private, since their markers have
    /// not been read and may ask for that.
    fn by_marker(&self) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let settled = self.settled.lock().unwrap();
        let created = self.created.lock().unwrap();
        let known = |path: &Vec<u8>| !self.has_marker(path) || settled.contains(path);
        created.iter().cloned().partition(known)
    }

    fn create_missing_parents(&self, root: &Root, path: &RelativePath) -> Result<()> {
        self.before_write(root, path);
        let unmarked = self.unmarked.read().unwrap();
        root.create_missing_parents_with(path, &mut |parent| self.creation_mode(&unmarked, parent))
    }
}

/// A directory's path beneath the destination root, in the form parent
/// creation reports it.
fn directory_key(path: &RelativePath) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.to_path_buf().as_os_str().as_bytes().to_vec()
}

/// What a listing says about the contents of an object.
#[derive(Clone, Debug)]
struct ListedContents {
    etag: Box<str>,
}

pub(super) struct Engine {
    args: Arc<Args>,
    options: Options,
    /// What [`Self::refuses_late_uploads`] finds, as each new file needs it.
    refuses_late_uploads: OnceLock<bool>,
    /// How the service that the copy writes to tells names apart.
    spelling: super::spelling::Spelling,
    client: Client,
    discovered_region: Option<client::DiscoveredRegion>,
    progress: Arc<Progress>,
    bandwidth: Option<crate::bwlimit::BandwidthLimit>,
    /// The destination keys under each listed prefix, when pruning listed
    /// them before the copy.
    upload_keys: OnceLock<DestinationListing>,
    /// Otherwise, a destination prefix that held nothing when the copy
    /// started: every planned key beneath it is absent.
    empty_destination: OnceLock<String>,
    /// And the planned keys the destination listing has reached.
    discovery: OnceLock<Discovery>,
    /// Where the source's keys are, if a pruned destination could hold them too
    /// (`one_bucket`).
    shared_keys: OnceLock<Vec<(String, bool)>>,
    /// What earlier copies learned about the objects this one lists.
    seen: OnceLock<Arc<Seen>>,
    /// What a listing of the source shows, for a copy between buckets.
    sources: OnceLock<Arc<Seen>>,
    /// Told once a copy between buckets lists its source.
    listing: tokio::sync::Notify,
    listed_source: std::sync::atomic::AtomicBool,
    pending_listings: super::listing::Pending,
    /// The first few keys of the destination, under this prefix.
    sampled: std::sync::Mutex<Option<(String, super::listing::engine::Page)>>,
    checksum_unsupported: std::sync::atomic::AtomicBool,
    first_upload_checksum_head: tokio::sync::OnceCell<()>,
    comparison_buffers: OnceLock<Arc<tokio::sync::Semaphore>>,
    copy_tagging_unsupported: std::sync::atomic::AtomicBool,
    source_version: Arc<SourceVersion>,
    tuning: super::tuning::Tuning,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
    cancel_wake: tokio::sync::Notify,
    /// While the copy awaits the next line of a mapping from whoever writes it.
    awaits_mapping: Arc<std::sync::Mutex<Option<super::stall::Counts>>>,
    uploads: Arc<super::cancel::Cancellation>,
    authorization: Option<Arc<super::authorization::Authorization>>,
    /// Small files have connections of their own (`bulk`).
    in_bulk: std::sync::atomic::AtomicBool,
    /// The keys of those that come from there, and may have been stored already.
    maybe_stored: std::sync::Mutex<std::collections::HashSet<String>>,
    /// The destination rejected an upload without a checksum; send Content-MD5.
    content_md5: std::sync::atomic::AtomicBool,
    /// What new downloaded files' directories let them have.
    file_permissions: std::sync::Mutex<local::CreationPermissions>,
    /// New small files on a network filesystem.
    gathering: Arc<new_files::Gathering>,
    outage: Arc<super::outage::Outage>,
    /// For a copy between two prefixes, the source service, with its own
    /// client, request limit and outage stop.
    source: Option<cross_copy::Source>,
    /// The streaming pass saw this side list keys out of byte order, so the
    /// list-first restart must follow continuation tokens instead of splitting
    /// ranges or trusting an ordered destination walk.
    source_unordered: std::sync::atomic::AtomicBool,
    destination_unordered: std::sync::atomic::AtomicBool,
    /// For a move that has the service rename objects.
    renames: server_copy::Renames,
    /// What a copy between buckets saves for a rerun to resume from, opened
    /// by the first part of the copy that can use it.
    checkpoints: tokio::sync::OnceCell<checkpoint::Checkpoints>,
    /// Whether an earlier run left checkpoints that this one opened.
    checkpoints_left: tokio::sync::OnceCell<bool>,
}
impl Drop for Engine {
    fn drop(&mut self) {
        // Fatal errors can drop the scheduler before its usual drain finishes.
        self.uploads.cancel();
    }
}
#[derive(Clone)]
struct Download {
    expression_path: String,
    expression_destination_path: String,
    kind: ObjectKind,
    key: String,
    path: String,
    size: u64,
    /// What the listing said about the contents, where that is kept.
    listed: Option<Box<ListedContents>>,
    mapping: Option<Box<DownloadMapping>>,
    copy_source: Option<Box<(Object, aws_sdk_s3::operation::head_object::HeadObjectOutput)>>,
    source_object: Option<Box<Object>>,
}
// Most mappings carry paths only. Allocate overrides only when requested,
// rather than reserving their full size in every planned download.
#[derive(Clone)]
struct DownloadMapping {
    expected_hash: Option<Digest>,
    metadata: Option<crate::mapping::Metadata>,
    /// Whether the job's size is the one its mapping entry gives, which no
    /// request has yet seen at the source.
    declared_size: bool,
}
impl Download {
    /// The path of the file it puts in a directory, or none if it is for a
    /// directory's marker. These keep their place in the plan, before what is
    /// in the directory: how it is then decides whether it is new, and what is
    /// reported of it.
    fn fills(&self) -> Option<&str> {
        (self.kind != ObjectKind::Dir).then_some(&self.path)
    }
    /// Whether the size is a mapping's word for it. An object found with
    /// another size is looked up and copied as it is now.
    fn declares_size(&self) -> bool {
        self.mapping.as_ref().is_some_and(|m| m.declared_size)
    }
    fn expected_hash(&self) -> Option<&Digest> {
        self.mapping.as_ref().and_then(|m| m.expected_hash.as_ref())
    }
    fn metadata(&self) -> Option<crate::mapping::Metadata> {
        self.mapping.as_ref().and_then(|m| m.metadata)
    }
}

const SERVER_COPY_HASH_ERROR: &str =
    "server-side S3 copies do not support mapping expected hashes because syq does not read the object contents";

fn check_expected_kind(expected: Option<&Digest>, kind: ObjectKind) -> Result<()> {
    anyhow::ensure!(
        expected.is_none() || kind == ObjectKind::File,
        CopyProblem::Conflict("an expected hash requires a regular file".into())
    );
    Ok(())
}

/// A service takes noticeable time to copy more than this, and someone could delete or replace
/// the object that it is to be meanwhile. That counts as newer at Backblaze B2, also if the copy
/// takes one request.
const LASTS: u64 = 8 << 20;

/// What came of sending a file.
enum Sent {
    Stored(Outcome),
    Refused(Box<Refused>),
    /// It was stored, but is [not there](multipart::Superseded), or syq can't tell.
    Lost(Box<Refused>),
}
/// The service did not store a file that must be new, as something may have its name.
struct Refused {
    source: Source,
    error: anyhow::Error,
    /// An earlier attempt may have been stored, though syq knows of no answer that says so.
    maybe_own: bool,
    /// The upload whose parts a rerun would use.
    recorded: Option<String>,
    /// How many bytes of it count as sent and as unchanged.
    counted: (u64, u64),
}
/// Say that what is there may be the user's own file.
pub(super) fn or_own(error: anyhow::Error, maybe: bool) -> anyhow::Error {
    if !maybe {
        return error;
    }
    let says = "an earlier attempt of this copy may have stored it";
    match error.downcast::<CopyProblem>() {
        Ok(CopyProblem::Conflict(problem)) => {
            CopyProblem::Conflict(format!("{problem}; {says}")).into()
        }
        Ok(other) => other.into(),
        Err(error) => error.context(says),
    }
}

/// What was read of a source directory before its turn in the plan.
enum Early {
    Page(Page),
    Whole(client::Listing),
}
#[derive(Default)]
struct DownloadPlan {
    jobs: Vec<Download>,
    prune: super::prune::Plan,
    /// File uploads superseded by mapped directory markers.
    discard_uploads: Vec<(String, String)>,
    // Aligned with jobs when requested; empty otherwise, so ordinary copies
    // do not retain an extra timestamp per object.
    service_times: Vec<Option<(i64, u32)>>,
    single_object: Option<bool>,
    /// What may have had objects copied already, while the plan was made. The
    /// plan holds the others.
    start: Option<EarlyStart>,
}
#[derive(Clone, Serialize, Deserialize)]
struct UploadState {
    schema: u32,
    digest: String,
    part_size: u64,
    upload_id: String,
    metadata: Metadata,
    #[serde(default, skip_serializing_if = "Algorithm::is_sha256")]
    algorithm: Algorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    part_key: Option<Key>,
    // Comes last: `State::add` adds parts at the end of the record.
    #[serde(default)]
    completed: BTreeMap<i32, UploadedPart>,
}
#[derive(Clone, Serialize, Deserialize)]
struct UploadedPart {
    etag: String,
    // An upload without request checksums identifies parts by ETag alone,
    // or by their sum if it does not know the hash of the whole file.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    checksum: String,
    length: u64,
}
impl UploadState {
    fn part_check(&self) -> PartCheck {
        PartCheck::new(self.part_key, HashAlgorithm::Blake3)
    }
    fn acknowledged_part(&self, number: i32, etag: &str, checksum: &str, length: u64) -> bool {
        self.completed
            .get(&number)
            .is_some_and(|p| p.etag == etag && p.checksum == checksum && p.length == length)
    }
}
enum UploadPreparation {
    Finished(Outcome),
    Ready(Box<PreparedUpload>),
}
struct PreparedUpload {
    source: Source,
    size: u64,
    part_size: u64,
    algorithm: Algorithm,
    checksums: Vec<String>,
    /// The file is read for the first time while it is sent.
    unread: bool,
    /// None reopens the selected file under a request permit.
    payload: Option<Payload>,
    metadata: Metadata,
    must_be_new: bool,
    /// Nothing had its name a moment ago.
    is_new: bool,
    /// Try only once, as others will follow.
    once: bool,
    multipart: Option<PreparedMultipart>,
    metadata_update: Option<super::metadata_copy::Prepared>,
}
/// What an upload request sends.
#[derive(Clone)]
enum Payload {
    /// The contents, read once while hashing them.
    Held(super::file_body::Held),
    /// The file, read to send it, through the descriptor that preparation
    /// opened if it kept that.
    File(Arc<super::file_body::Opened>),
}
struct PreparedMultipart {
    recorded: bool,
    /// This run has counted its bytes already.
    counted: bool,
    /// An earlier run has begun it, and someone may have written or deleted the object since.
    /// Or the file was sent before, and was [not there](multipart::Superseded).
    resumed: bool,
    upload: UploadState,
    uploaded: HashMap<i32, (String, Option<String>, Option<u64>)>,
}

/// Parts sent by an earlier run that are read at once to check them, of all
/// files together. That keeps fast storage busy, and leaves threads to read
/// what is sent meanwhile.
const PART_CHECKS: usize = 16;
/// New files from this size on are sent on the condition that nothing has their name, so that they
/// can have a [second attempt](super::tuning::IfThere). Of smaller ones, about one in 400,000 waited
/// for seconds or for ever. But with the condition, AWS and Cloudflare take some milliseconds longer
/// to answer each, and Google needs another kind of signature. Copies of tiny files took up to 8%
/// longer.
const WITH_CONDITION: u64 = 64 << 10;

/// Whether a read, or a whole attempt to send a part, took so long that the
/// storage may be slow. A request brings nothing while it waits for storage,
/// and services close silent connections, some of them after 20 seconds. So a
/// part from slow storage is read before its request is opened.
fn slow(took: Duration) -> bool {
    // Tests have no slow storage.
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_S3_SLOW_STORAGE").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    took > Duration::from_secs(2)
}
/// Turns to read such a part, for all files together.
static PARTS_AHEAD: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

/// How long a download in parts goes on before there is a record of it. One that
/// fails or is interrupted before keeps its finished parts all the same. Only if
/// syq is killed, a rerun starts it over, and the partial file stays.
fn worth_keeping() -> Duration {
    // Tests do not wait that long.
    #[cfg(debug_assertions)]
    if let Ok(after) = std::env::var("SYQ_TEST_S3_KEEP_AFTER_MS") {
        return Duration::from_millis(after.parse().expect("milliseconds"));
    }
    Duration::from_secs(10)
}

/// Whether a part of an upload has failed, so that the others can stop.
type Failed = Arc<tokio::sync::watch::Sender<bool>>;

/// Single-request downloads up to this size are checked in memory
/// before staging. A hash comparison can use the same allowance.
const INLINE_DOWNLOAD: u64 = 128 * 1024;

// Even with fixed worker counts or a slow bandwidth limit, bound the
// extra payload kept across comparison, pacing and local placement.
const COMPARISON_BYTES: usize = 16 << 20;
struct ComparedBody {
    bytes: Vec<u8>,
    _space: tokio::sync::OwnedSemaphorePermit,
}
impl AsRef<[u8]> for ComparedBody {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

enum DownloadCheck {
    /// Also whether later changes to the file will show in its times.
    Matched(Hashed, MatchBasis, bool),
    Different(Option<SingleBody>),
}

enum SingleBody {
    Request(Option<shared_range::Answer>, Option<super::tuning::Permit>),
    Compared(ComparedBody, super::tuning::Permit),
}

#[derive(Serialize, Deserialize)]
struct DownloadState {
    schema: u32,
    etag: String,
    version: Option<String>,
    size: u64,
    part_size: u64,
    /// The path below the root, in a record only the name: the partial file is
    /// beside the file, and the next run can have another root.
    #[serde(serialize_with = "file_name")]
    partial: String,
    dev: u64,
    ino: u64,
    #[serde(default)]
    hash_algorithm: HashAlgorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    part_key: Option<Key>,
    // Comes last: `State::add` adds parts at the end of the record.
    parts: BTreeMap<u64, String>,
}
impl DownloadState {
    fn part_check(&self) -> PartCheck {
        PartCheck::new(self.part_key, self.hash_algorithm)
    }
}

fn file_name<S: serde::Serializer>(path: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(path.rsplit('/').next().unwrap_or(path))
}

/// What listing an upload's destination found, and under which prefixes it
/// looked. A key outside those prefixes was not looked for.
#[derive(Default)]
pub(super) struct DestinationListing {
    prefixes: Vec<String>,
    keys: HashMap<String, u64>,
    /// Those that the service encodes in another way, as it does it.
    respelled: HashSet<String>,
    /// Whether pruning goes by it. What was listed only to save requests is
    /// listed again for that, after the copy.
    prunes: bool,
}
impl DestinationListing {
    /// Whether it has an object at `key` under another name.
    fn hides(&self, key: &str, spelling: super::spelling::Spelling) -> bool {
        let name = spelling.of(key);
        self.respelled.contains(&*name) || *name != *key && self.keys.contains_key(&*name)
    }
    fn covers(&self, key: &str) -> bool {
        self.prefixes.iter().any(|prefix| key.starts_with(prefix))
    }
    /// The size of `key` when the listing found it, `Some(None)` when the
    /// listing shows that it does not exist, and `None` when the listing
    /// does not say.
    fn size(&self, key: &str) -> Option<Option<u64>> {
        match self.keys.get(key) {
            Some(size) => Some(Some(*size)),
            None => self.covers(key).then_some(None),
        }
    }
}

/// The most names looked up ahead of their turn where they can be directories'.
/// Each may then hold the first page of a listing, up to 1,000 keys.
const DIRECTORIES_AHEAD: usize = 256;

fn explicit_directory(selection: SourceSelection) -> bool {
    matches!(
        selection,
        SourceSelection::Contents | SourceSelection::Directory
    )
}

/// The lookup iterator and the planner share this hint. Each lookup
/// takes its own copy when admitted, before it moves to another task.
struct SourceChecks {
    names: std::sync::atomic::AtomicUsize,
    matching: Option<std::sync::atomic::AtomicUsize>,
    dry_run: bool,
}

impl SourceChecks {
    fn new(names: usize, dry_run: bool, filtered: bool) -> Self {
        Self {
            names: names.into(),
            // A filter can leave a short plan even for thousands of
            // checks. Count only named objects that entered the plan.
            matching: (filtered && names != 0).then(Default::default),
            dry_run,
        }
    }

    fn sharing(&self) -> usize {
        let names = self.names.load(Relaxed);
        self.matching
            .as_ref()
            .map_or(names, |n| names.min(n.load(Relaxed)))
    }

    /// Keep the first measurements on ordinary connections. On a
    /// distant service an early switch to shared connections can
    /// make the next round much slower and end growth too soon.
    fn for_lookups<'a>(
        &'a self,
        requests: &'a super::tuning::Budget,
        most: usize,
    ) -> impl FnMut() -> usize + 'a {
        let full = most.min(requests.capacity());
        let mut growing = true;
        move || {
            let names = self.sharing();
            if names != 0 && growing {
                if requests.limit() < full {
                    return 0;
                }
                growing = false;
            }
            names
        }
    }

    fn planned(&self, size: u64) {
        // Large reads use HTTP/1.1. Use the remaining checks to
        // establish connections that the reads can reuse.
        if !self.dry_run && size > super::tuning::FIRST_TRIP {
            self.names.store(0, Relaxed);
        } else if let Some(matching) = &self.matching {
            matching.fetch_add(1, Relaxed);
        }
    }
}

/// The most sources that the open files leave room to look up at once. Each
/// lookup may need its own connection.
fn lookup_room() -> usize {
    super::tuning::small_object_capacity(1).unwrap_or(super::tuning::INITIAL_REQUESTS)
}

/// So many lookups are made at a time in a network filesystem, or as many as there
/// are threads for requests. More of them gain little, and can take far more
/// processor time. If several ask a FUSE filesystem for the same name and there is
/// none, as for a directory that is yet to be created, Linux lets one at a time ask
/// the server, and wakes all others each time.
const LOOKUPS: usize = 16;
static LOOKING: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(lookups()));
fn lookups() -> usize {
    super::threads().max(LOOKUPS)
}

/// With fewer threads for requests than this, they do not wait for a network
/// filesystem while a file is created or compared either. With 6 threads, NFS still
/// gains from that. From 7 on, some copies to SSHFS take longer.
const FEW_THREADS: usize = 7;

/// A turn to look at a network filesystem. None elsewhere, where nobody waits.
type Turn = Option<tokio::sync::SemaphorePermit<'static>>;

impl Engine {
    fn display(&self) -> &super::CopyDisplay {
        self.progress.object_copy.as_deref().unwrap()
    }

    /// The prefixes under which an upload's destination keys lie. A copy
    /// another machine signs for lists only what that machine's signatures
    /// cover (`authorization::upload_roots`); a named file there has no
    /// prefix of its own and is checked with a request for its key.
    fn destination_prefixes(&self) -> Result<Vec<String>> {
        let roots = if self.authorization.is_some() {
            super::authorization::upload_roots(&self.args, &self.options)?
        } else {
            vec![local::key_path(
                &self.args.native.locations.last().unwrap().path,
            )?]
        };
        Ok(roots
            .into_iter()
            .map(|root| {
                if root.is_empty() {
                    root
                } else {
                    format!("{root}/")
                }
            })
            .collect())
    }
    fn expression_destination_path<'a>(&self, path: &'a str) -> &'a [u8] {
        let path = path.trim_end_matches('/');
        let root = self
            .args
            .native
            .locations
            .last()
            .map(|l| l.path.as_slice())
            .unwrap_or(b"");
        let root = std::str::from_utf8(root).unwrap_or("").trim_matches('/');
        let relative = path.strip_prefix(root).and_then(|s| s.strip_prefix('/'));
        crate::expression::source_path(
            path.as_bytes(),
            relative
                .unwrap_or_else(|| if path == root { "" } else { path })
                .as_bytes(),
        )
    }
    // With a bandwidth limit, requests wait for each other. A slow
    // response need not mean that starting over would be faster.
    fn paced_link(&self) -> bool {
        self.options.paced_link()
    }

    pub async fn new(args: Arc<Args>, progress: Arc<Progress>) -> Result<Arc<Self>> {
        super::stall::watch(args.quiet);
        let setup = super::diagnostics::start();
        let (engine, note) = Self::connect(args, progress).await?;
        let (args, progress) = (&engine.args, &engine.progress);
        if let Some(note) = note.filter(|_| args.verbose > 0) {
            progress.println(&note);
        }
        if matches!(engine.options.route, Route::Upload | Route::Download)
            && engine.options.retries > 0
            && args.transfer.bwlimit_bytes == 0
            && !engine.paced_link()
        {
            let progress = progress.clone();
            engine.tuning.follow_requests(move || {
                match progress.scan_done.load(Relaxed) {
                    true => (progress.bytes_left(), progress.files_left()),
                    // Nobody knows how much is still to come.
                    false => (u64::MAX, u64::MAX),
                }
            });
        }
        super::diagnostics::elapsed(setup, "client_setup", 0);
        Ok(Arc::new(engine))
    }
    /// An engine with its connections, and what to tell the user about them.
    async fn connect(args: Arc<Args>, progress: Arc<Progress>) -> Result<(Self, Option<String>)> {
        let mut options = args.storage.options.clone().unwrap();
        // A delegated signing request carries the caller's endpoint. For a
        // local client, leave environment and profile resolution to the SDK.
        if super::authorization::started::receiving_machine(&args).is_some() {
            options.endpoint = options
                .endpoint
                .or_else(|| std::env::var("AWS_ENDPOINT_URL_S3").ok())
                .or_else(|| std::env::var("AWS_ENDPOINT_URL").ok());
        }
        let control = Arc::<super::tuning::ControlSamples>::default();
        let uploads = Arc::new(super::cancel::Cancellation::default());
        let authorization = super::authorization::connect(&args, &options).await?;
        let outage = Arc::new(super::outage::Outage::new(options.retries));
        let (client, note, discovered_region) = client::connect_authorized(
            &mut options,
            control.clone(),
            uploads.clone(),
            authorization.clone(),
            Some(outage.clone()),
        )
        .await?;
        options
            .ensure_replaces_nothing(args.copy_policy.if_exists, args.native.target_existence)?;
        options.ensure_stores(&args.storage.metadata)?;
        anyhow::ensure!(
            authorization.is_none()
                || args.storage.signing.is_some()
                || (options.ambient() && options.source_service.is_none()),
            "only s3:// buckets can be used with --auth-from"
        );
        // A relay cannot finish signing before reading the source. Its two
        // HTTP clients request signatures as needed for the entire transfer.
        let authorization = if options.route.is_relay() {
            anyhow::ensure!(
                authorization.is_some() == args.storage.source_authorization.is_some(),
                "incomplete authorization for copy between services"
            );
            None
        } else {
            authorization
        };
        let source = match options.for_source() {
            Some(source_options) => {
                // Each part of a copy between services is held in memory.
                anyhow::ensure!(
                    options.automatic_part_size || options.part_size <= cross_copy::BUFFER_BYTES,
                    "copies between services hold each part in memory; set s3-part-size to at most 1G"
                );
                Some(
                    cross_copy::Source::connect(source_options, &args, &progress, uploads.clone())
                        .await?,
                )
            }
            None => None,
        };
        let tuning = super::tuning::Tuning::new(&options, &args, control);
        // The two services' requests count against one ceiling together.
        if let (Some(source), Some(ceiling)) = (
            &source,
            args.transfer
                .resource_limits
                .as_ref()
                .and_then(|limits| limits.s3_requests),
        ) {
            let shared = Arc::new(tokio::sync::Semaphore::new(ceiling));
            tuning.requests.share(shared.clone());
            source.tuning.requests.share(shared);
        }
        let content_md5 = super::checksum::plain_http(options.endpoint.as_deref());
        let source_version = SourceVersion::new(&options, authorization.is_some());
        let engine = Self {
            tuning,
            cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cancel_wake: tokio::sync::Notify::new(),
            awaits_mapping: Default::default(),
            uploads,
            authorization,
            bandwidth: (args.transfer.bwlimit_bytes != 0)
                .then(|| crate::bwlimit::BandwidthLimit::new(args.transfer.bwlimit_bytes)),
            args,
            spelling: options.spelling(),
            refuses_late_uploads: OnceLock::new(),
            options,
            client,
            discovered_region,
            progress,
            upload_keys: OnceLock::new(),
            empty_destination: OnceLock::new(),
            discovery: OnceLock::new(),
            shared_keys: OnceLock::new(),
            seen: OnceLock::new(),
            sources: OnceLock::new(),
            listing: Default::default(),
            listed_source: Default::default(),
            pending_listings: Default::default(),
            sampled: Default::default(),
            checksum_unsupported: Default::default(),
            first_upload_checksum_head: Default::default(),
            comparison_buffers: Default::default(),
            in_bulk: Default::default(),
            maybe_stored: Default::default(),
            content_md5: content_md5.into(),
            file_permissions: Default::default(),
            gathering: Default::default(),
            copy_tagging_unsupported: Default::default(),
            source_version: Arc::new(source_version),
            outage,
            source,
            source_unordered: Default::default(),
            destination_unordered: Default::default(),
            renames: Default::default(),
            checkpoints: Default::default(),
            checkpoints_left: Default::default(),
        };
        Ok((engine, note))
    }
    /// What keeps the connections to the services open.
    pub fn clients(&self) -> impl Sized {
        let source = self.source.as_ref().map(|source| source.client.clone());
        (self.client.clone(), source)
    }
    pub async fn run(self: Arc<Self>) -> Result<()> {
        let engine = self.clone();
        let work = async move {
            let result = engine.clone().copy().await;
            // What was learned holds however the copy ended.
            let seen = engine.seen.get().into_iter().chain(engine.sources.get());
            seen.filter(|_| !engine.args.dry_run)
                .for_each(|seen| seen.save());
            result
        };
        let mut signals = crate::process::signals::interrupt_and_terminate()?;
        let (sigint, terminate) = &mut *signals;
        let mut hang_up = crate::process::signals::hang_up()?;
        tokio::pin!(work);
        let stuck = super::stuck::nothing_can_happen(|| self.progress.kept());
        let outage = self.outage.clone();
        let source_outage = self.source.as_ref().map(|source| source.outage.clone());
        let source_stopped = async {
            match &source_outage {
                Some(outage) => outage.stopped().await,
                None => std::future::pending().await,
            }
        };
        let interrupted = tokio::select! {
            result = &mut work => return result.and_then(|()| {
                if self.progress.deletions_blocked.load(Relaxed) > 0 {
                    Err(super::prune::Limit.into())
                } else { Ok(()) }
            }),
            _ = sigint.recv() => Some("interrupted"),
            _ = terminate.recv() => Some("terminated"),
            _ = hang_up.recv() => Some("terminated by a hang-up"),
            _ = outage.stopped() => None,
            _ = source_stopped => None,
            () = stuck => {
                let lost_track = self.lost_track();
                self.cancel();
                // That ends most waits, and aborts uploads.
                let enough = super::cancel::ABORT_GRACE + std::time::Duration::from_secs(1);
                let _ = tokio::time::timeout(enough, work).await;
                return Err(lost_track);
            }
        };
        // Its requests fail together where the copy has ended by itself.
        let ended = self.cancelled.load(Relaxed);
        self.cancel();
        // Drain started requests before exit.
        let stuck = super::stuck::nothing_can_happen(|| self.progress.kept());
        let result = tokio::select! {
            // It has to hear of the end first.
            biased;
            result = work => result,
            () = stuck => Err(self.lost_track()),
        };
        match interrupted {
            None if ended && result.is_err() => result,
            Some(interrupted) => bail!("S3 copy {interrupted}; rerun the command to continue"),
            None => bail!("{}", super::outage::Outage::message()),
        }
    }
    /// Ask for a report of a copy that waits for nothing, and say what to do.
    fn lost_track(&self) -> anyhow::Error {
        use crate::unexpected::Detail::{Number, Word};
        let route = match self.options.route {
            Route::Upload => "upload",
            Route::Download => "download",
            _ => "between_buckets",
        };
        let planned = self.progress.scan_done.load(Relaxed);
        let tasks = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        crate::unexpected::surprise(
            "copy-stuck",
            &[
                ("s3", Word(route)),
                ("planned", Word(if planned { "yes" } else { "no" })),
                ("files", Number(self.progress.files_left())),
                ("tasks", Number(tasks as u64)),
            ],
            format_args!("syq lost track of some files, and nothing works on them any more."),
            None,
        );
        let advice = crate::transfer::rerun_advice(&self.args);
        anyhow::anyhow!("the copy is incomplete, since some files were never finished. {advice}")
    }
    /// Whether files go to the directories beneath `root` in the order and in
    /// the way that suits those best, as on a network filesystem files for one
    /// directory wait for each other. With --copy-if everything stays as it is
    /// elsewhere. It can compare the times of a directory, which writing in it
    /// changes, and sees what the plan's order leads to.
    fn suits_directories(&self, root: &Root) -> bool {
        self.args.selection.expressions.update.is_none() && root.on_network_file_system()
    }
    /// How jobs are spread over directories, by the `path` of each.
    fn spread<T>(&self, path: fn(&T) -> Option<&str>) -> Spread<T> {
        let gathering = self.gathering.clone();
        Spread::new(path, move || gathering.most())
    }
    /// Stop the requests under way, and begin no others.
    fn cancel(&self) {
        self.cancelled.store(true, Relaxed);
        self.cancel_wake.notify_waiters();
        *self.awaits_mapping.lock().unwrap() = None;
        self.uploads.cancel();
        self.gathering.runs.stop();
    }
    fn check_cancelled(&self) -> Result<()> {
        anyhow::ensure!(!self.cancelled.load(Relaxed), "S3 copy cancelled");
        Ok(())
    }
    fn upload_request<'a>(
        &'a self,
        key: &'a str,
        part: Option<i32>,
        algorithm: Algorithm,
        checksum: Option<&'a str>,
        slot: &'a super::tuning::Permit,
    ) -> super::upload_send::Upload<'a> {
        super::upload_send::Upload {
            key,
            part,
            algorithm,
            checksum,
            retries: self.options.retries,
            others_follow: false,
            maybe_stored: None,
            content_md5: &self.content_md5,
            outage: Some(&self.outage),
            parts: None,
            slot: Some(slot),
            cancel: Some((&self.cancelled, &self.cancel_wake)),
        }
    }

    /// Where a copy of the source at `location` goes.
    fn place_of(&self, location: &Location, destination_prefix: &str) -> Result<String> {
        if self.args.native.placement == Placement::As || location.copies_contents() {
            return Ok(destination_prefix.to_owned());
        }
        let name = crate::cli::native_basename(&location.path).context("source has no basename")?;
        Ok(local::join(destination_prefix, &local::key_path(name)?))
    }

    /// Whether most files of a `plan` are to be fetched, going by a few of them. Those that
    /// are there with the same size may only be looked up. With `--only-existing`, this does
    /// not tell.
    fn fetches_most(&self, destination: &Destination, plan: &[Download]) -> bool {
        const FEW: usize = 8;
        let there = |job: &&Download| {
            let path = RelativePath::new(job.path.as_bytes());
            path.is_ok_and(|path| {
                let found = pruning::metadata_optional(&destination.root, &path);
                let same = |size| size == job.size || self.args.ignore_existing;
                found.is_ok_and(|found| found.is_some_and(|found| same(found.len)))
            })
        };
        let some = || plan.iter().step_by(plan.len().div_ceil(FEW).max(1));
        2 * some().filter(there).count() < some().count()
    }

    fn prepare_downloads(&self, whole: bool, plan: &[Download], workers: usize) {
        let small = self
            .tuning
            .requests
            .planned_downloads(whole, plan.iter().map(|job| job.size));
        // Named files have no initial listing. If the lookups have not
        // established a shared pool, offer HTTP/2 on several reads at once
        // only when there is enough work and no large download needs ranges.
        if small
            && self.options.gateway.is_none()
            && self.authorization.is_none()
            && self.tuning.far()
            && self.tuning.request_capacity().min(workers) >= 2 * super::tuning::FAR_SMALL_REQUESTS
            && plan.iter().all(|job| job.source_object.is_some())
        {
            self.tuning.ahead().named_downloads(plan.len());
        }
    }

    async fn copy(self: Arc<Self>) -> Result<()> {
        if self.options.route.between_buckets() {
            return self.server_copy().await;
        }
        if self.options.route == Route::Upload {
            let scanning = super::diagnostics::start();
            let args = self.args.clone();
            let finding = Arc::new(bulk::Finding::default());
            let found = finding.clone();
            let planning = tokio::task::spawn_blocking(move || {
                local::upload_plan_shown(&args, |sources| found.found(sources))
            });
            // Connections take a few round trips to open, and that is what the service needs to
            // say what it holds.
            let mut uploading = None;
            let planned = if self.may_upload_in_bulk() && self.knows_region() {
                self.expect_bulk(&mut uploading, &finding, planning).await
            } else {
                planning.await
            };
            let local::UploadPlan {
                sources: mut plan,
                found,
                mut prune,
                ignored,
                excluded,
                single_object,
            } = planned??;
            let spelling = self.spelling;
            let files = plan.iter().filter(|s| s.kind() != ObjectKind::Dir);
            spelling.tell_apart(files.map(|source| source.key.as_str()))?;
            prune.spell(spelling);
            self.progress.paths_ignored.fetch_add(ignored, Relaxed);
            self.progress.files_excluded.fetch_add(excluded, Relaxed);
            super::diagnostics::elapsed(scanning, "source_plan", plan.len() as u64);
            if let Some(results) = self.progress.results_writer() {
                results.emit_sources(found.into_iter());
                results.mapping_metadata(
                    plan.iter().filter_map(|s| {
                        s.selected.metadata.map(|m| (s.key.as_bytes().to_vec(), m))
                    }),
                );
            }
            if single_object == Some(false) {
                self.display().directory.store(true, Relaxed);
            }
            if self.target_is_new() {
                // Connections for the files open while the service answers whether
                // the target is there.
                self.expect_uploads(&plan);
            }
            if self.knows_region() {
                self.begin_bulk(&mut uploading, &plan).await;
            }
            self.check_upload_placement(single_object).await?;
            let listed = self.recall_uploads(&plan).await?;
            let mut unchanged = Vec::new();
            if !self.args.delete {
                unchanged = self.take_unchanged(&mut plan);
            }
            let regular = |sources: &[Source]| -> u64 {
                let files = sources.iter().filter(|s| s.kind() == ObjectKind::File);
                files.map(|source| source.meta.len).sum()
            };
            let several = plan.len() > 1;
            // Some may be on their way already.
            let (early_files, early_bytes) = finding.taken();
            let (mut files, mut bytes) = (0, 0);
            if !listed && early_files == 0 && self.sends_at_once(&plan) {
                (files, bytes) = (plan.len(), regular(&plan));
                let all = (files + unchanged.len(), bytes + regular(&unchanged));
                self.progress.files_total.store(all.0 as u64, Relaxed);
                self.progress.bytes_total.store(all.1, Relaxed);
                // What is left is copied as if there had been nothing else.
                plan = self.send_new(plan).await?;
                files -= plan.len();
                bytes -= regular(&plan);
            }
            // The listing that follows the plan first makes sure that there is
            // something to list. After the one above, a few files are sooner
            // asked about at once.
            let unknown = plan
                .iter()
                .filter(|source| self.remembered_upload(source).is_none())
                .filter(|source| !recall::Compared::shown(*source, &self));
            let many = discovery::BACKGROUND_KEYS;
            if several && !plan.is_empty() && (!listed || unknown.take(many).count() == many) {
                self.discover_destination(&mut plan, &prune.scopes, |source| {
                    source.key.as_str().into()
                })
                .await?;
            }
            self.compare_plan(&plan).await?;
            // The complete listing that pruning needs shows these too.
            if self.args.delete {
                unchanged = self.take_unchanged(&mut plan);
            }
            // With nothing left to copy, a worker count that the files would
            // not allow is still refused, before anything is pruned.
            if uploading.is_none() && !self.knows_region() {
                self.begin_bulk(&mut uploading, &plan).await;
            }
            let (bulk, plan, places) = self.divide_uploads(plan, &mut uploading).await;
            let workers = if plan.is_empty() {
                self.upload_workers(&unchanged, |_| None)?
            } else {
                self.upload_workers(&plan, self.probably(&plan, &places))?
            };
            files += early_files;
            self.progress.files_total.store(
                (files + bulk.len() + plan.len() + unchanged.len()) as u64,
                Relaxed,
            );
            // Only multipart sources can retain a file. Count them while
            // totaling bytes so small neighbors need no reserved slots.
            let mut largest = 0;
            let mut multipart_files = 0;
            bytes += early_bytes + regular(&unchanged) + regular(&bulk);
            for source in &plan {
                largest = largest.max(source.meta.len);
                if source.kind() == ObjectKind::File {
                    let size = source.meta.len;
                    bytes += size;
                    multipart_files += usize::from(size > self.part_size(size));
                }
            }
            self.progress.bytes_total.store(bytes, Relaxed);
            self.progress.scan_done.store(true, Relaxed);
            if self.authorization.is_some() {
                // Preparation checks and hashes each file without asking the
                // authorizing machine about it: the checks' requests are signed
                // together first and the uploads' requests together afterwards.
                // Each listed prefix's first page was signed before the
                // listings started; a prefix's later pages, which continue
                // from an earlier response, are signed as the listings reach
                // them.
                self.authorize_upload_checks(&plan).await?;
                let prepared = Arc::new(Mutex::new(Vec::with_capacity(plan.len())));
                let mut position = 0..;
                parallel(plan, workers, |source| {
                    let listed = self.listed(position.next().unwrap(), &source.key);
                    let engine = self.clone();
                    let prepared = prepared.clone();
                    async move {
                        let key = source.key.clone();
                        let label = source.label();
                        let kind = source.kind();
                        let expected = source.selected.expected_hash.clone();
                        match engine
                            .prepare_upload(source, listed.await, multipart_files, None)
                            .await
                        {
                            Ok(work) => prepared
                                .lock()
                                .await
                                .push((key, label, kind, expected, work)),
                            Err(error) => {
                                engine.settle(&label, &key, kind, &Err(error), expected.as_ref())
                            }
                        }
                        Ok(())
                    }
                })
                .await?;
                let prepared = std::mem::take(&mut *prepared.lock().await);
                let sizes = || {
                    prepared.iter().map(|(_, _, _, _, work)| match work {
                        UploadPreparation::Ready(work) => work.size,
                        UploadPreparation::Finished(outcome) => outcome.record_bytes().unwrap_or(0),
                    })
                };
                let mut early = None;
                let authorized = async {
                    self.authorize_uploads(prepared.iter().map(|(_, _, _, _, work)| work))
                        .await?;
                    let deletes = self.prepare_pruning(&prune).await?;
                    for (_, _, _, _, work) in &prepared {
                        self.stay_open_for(work);
                    }
                    self.finish_authorization().await?;
                    if self.args.copy_policy.prune_before {
                        if !prepared.is_empty() {
                            early = self.workers_before_pruning(largest, sizes(), deletes)?;
                        }
                        self.prune(std::mem::take(&mut prune), None).await?;
                    }
                    Ok::<_, anyhow::Error>(())
                }
                .await;
                if let Err(error) = authorized {
                    for (_, _, _, _, work) in &prepared {
                        if let UploadPreparation::Ready(work) = work {
                            self.abort_unrecorded_preparation(work).await;
                        }
                    }
                    return Err(error);
                }
                let workers = match early {
                    Some(workers) => workers,
                    // The questions have been asked. What is left is sent.
                    None => self.batch_workers(sizes(), |_| Some(Listed::Absent))?,
                };
                parallel(prepared, workers, |(key, label, kind, expected, work)| {
                    let engine = self.clone();
                    async move {
                        let signer = engine.signs_until_complete(&work);
                        // Keep admitting jobs after cancellation so each one can
                        // abort its unrecorded upload, but report nothing new.
                        let result = if engine.check_cancelled().is_ok() {
                            Some(engine.execute_upload(work).await)
                        } else {
                            if let UploadPreparation::Ready(work) = &work {
                                engine.abort_unrecorded_preparation(work).await;
                            }
                            None
                        };
                        if let Some(signer) = signer {
                            signer.let_go().await;
                        }
                        let Some(result) = result else {
                            return Ok(());
                        };
                        engine.settle(&label, &key, kind, &result, expected.as_ref());
                        Ok(())
                    }
                })
                .await?;
            } else {
                if self.args.copy_policy.prune_before {
                    self.prune(std::mem::take(&mut prune), None).await?;
                }
                let mut position = 0..;
                let copied = parallel(plan, workers, |source| {
                    let index = places.of(position.next().unwrap());
                    let listed = self.listed(index, &source.key);
                    self.clone()
                        .upload_one(source, listed, multipart_files, index)
                });
                let settled = self.settle_unchanged(unchanged);
                let (left, refused) = if self.object_limit().is_some() {
                    settled.await?;
                    copied.await?;
                    (bulk, Vec::new())
                } else {
                    // Changed files need not wait for the others to be opened.
                    let bulk = self.upload_in_bulk(uploading, bulk);
                    let (settled, copied, left) = tokio::join!(settled, copied, bulk);
                    settled?;
                    copied?;
                    left?
                };
                if !refused.is_empty() {
                    let sizes = refused.iter().map(|refused| refused.source.meta.len);
                    let workers = self.batch_workers(sizes, |_| Some(Listed::Absent))?;
                    parallel(refused, workers, |refused| {
                        self.clone().settle_one_refused(refused)
                    })
                    .await?;
                }
                if !left.is_empty() {
                    let workers = self.upload_workers(&left, |_| Some(Listed::Absent))?;
                    parallel(left, workers, |source| {
                        let listed = std::future::ready(Listed::Absent);
                        self.clone().upload_one(source, listed, 0, 0)
                    })
                    .await?;
                }
            }
            self.progress.finish_transfer();
            if !self.args.copy_policy.prune_before {
                self.prune(prune, None).await?;
            }
        } else {
            // Dry runs never change permissions.
            let widen = if self.args.dry_run {
                WidenDirs::None
            } else {
                self.args.widen_dirs
            };
            // Under `all`, the owned directories on the way to the
            // destination first get the owner access reaching it and creating
            // its missing parents needs, until the copy ends.
            let mut path_access = crate::fsops::TemporaryDirectorySearchAccess::default();
            if widen == WidenDirs::All {
                crate::fsops::prepare_destination_path(
                    &self.args.native.locations.last().unwrap().path,
                    Destination::symlink_policy(&self.args),
                    !self.args.existing,
                    &mut path_access,
                )?;
            }
            let destination = Arc::new(Destination::open(&self.args)?);
            let _ = self.display().local_prefix.set(destination.prefix.clone());
            let report = !self.args.quiet || self.progress.results_writer().is_some();
            let early = self.may_begin_early();
            let directories = Arc::new(Directories::new(&self.args, report, early));
            let (start, mut arriving) = early
                .then(|| EarlyStart::new(&destination, &directories))
                .unzip();
            // A contents source fills the destination directory itself.
            let fills_destination = self.args.mapping.input.is_none()
                && self.args.native.locations[..self.args.native.locations.len() - 1]
                    .iter()
                    .any(Location::copies_contents);
            // Connections take a few round trips to open, and so does the first page of a listing.
            let bulk = early && self.may_download_in_bulk(&destination);
            self.in_bulk.store(bulk, Relaxed);
            let begin_bulk =
                || self.begin_bulk_downloads(&destination, &directories, fills_destination);
            let mut downloading = None;
            if bulk && self.knows_region() {
                downloading = begin_bulk().await;
            }
            // A plan in the making takes much state.
            let planning = self.download_plan(&destination.prefix, Some(&destination), start);
            let mut planning = Box::pin(planning);
            // This is all of the plan, unless the copy begins while it is made.
            let (whole, plan) = self.begin(&mut planning, &mut arriving).await?;
            let DownloadPlan {
                jobs: mut plan,
                mut prune,
                mut service_times,
                ..
            } = plan;
            self.progress.files_total.store(plan.len() as u64, Relaxed);
            self.progress
                .bytes_total
                .store(plan.iter().map(|s| s.size).sum(), Relaxed);
            self.progress.scan_done.store(whole, Release);
            if whole {
                for job in &plan {
                    directories.expect(&destination.root, job, &self.args)?;
                }
                directories.all_known();
            }
            let overlaps = self.copies_during_lookups();
            if self.authorization.is_some() {
                // Each object is looked up first, and shows its time itself.
                service_times.clear();
            }
            if self.authorization.is_some() && !overlaps {
                let (ready, mut signed) = tokio::sync::mpsc::channel(plan.len().max(1));
                self.authorize_downloads(plan, ready).await?;
                plan = Vec::with_capacity(signed.len());
                while let Some(job) = signed.recv().await {
                    plan.push(job);
                }
            }
            // Start the downloads with their own request count, after any
            // lookups that shared their budget. A copy that has begun
            // already did so because nothing was there.
            let new = || !self.args.existing && (!whole || self.fetches_most(&destination, &plan));
            let workers = self.download_workers(plan.iter().map(|s| s.size), new)?;
            self.prepare_downloads(whole, &plan, workers.limit());
            if bulk && downloading.is_none() {
                // By now, the listing has shown where the bucket is.
                downloading = begin_bulk().await;
            }
            plan = self.divide_downloads(&mut downloading, plan, whole).await;
            // --if-exists=keep widens like any other policy; it only leaves
            // existing directory metadata alone. `rsync` widens the
            // destination itself only when a contents source fills it.
            let mut directory_access = directory_permissions::TemporaryAccess::new(
                destination.root.clone(),
                widen,
                fills_destination,
                self.args.delete,
            );
            let mut finishes = false;
            let transferred = async {
                if self.args.copy_policy.prune_before {
                    directory_access.prepare(&destination, &plan)?;
                    self.prune(
                        std::mem::take(&mut prune),
                        Some((&destination, &mut directory_access, &directories)),
                    )
                    .await?;
                }
                let mut service_times = service_times.into_iter();
                let local_limit = match &plan[..] {
                    [job] if whole => {
                        self.local_download_limit(job.size, super::tuning::initial_memory())
                    }
                    _ => None,
                };
                let mut copy = |(mut job, service_time): Planned| {
                    let engine = self.clone();
                    let dst = destination.clone();
                    let dirs = directories.clone();
                    // Admission invokes this closure for one job after another.
                    // Preparing here keeps queued downloads' directories
                    // untouched and needs no lock shared by the running file
                    // transfers.
                    let prepared = self
                        .check_cancelled()
                        .and_then(|()| directory_access.prepare(&dst, std::slice::from_ref(&job)));
                    async move {
                        engine.check_cancelled()?;
                        let result = match prepared {
                            Ok(()) => {
                                match engine
                                    .download(
                                        &mut job,
                                        &dst,
                                        dirs.clone(),
                                        service_time,
                                        local_limit,
                                    )
                                    .await
                                {
                                    Err(error) => Err(engine.archive_error(&job.key, error).await),
                                    result => result,
                                }
                            }
                            Err(error) => Err(error),
                        }
                        .map_err(|error| {
                            engine.explain_download(&dst, &job, fills_destination, error)
                        });
                        if let (Err(_), Some(lost)) = (&result, dst.root.destination_lost()) {
                            // Nor can any other object be written.
                            engine.cancel();
                            return Err(lost);
                        }
                        if job.kind == ObjectKind::Dir && result.is_ok() {
                            dirs.settle_marker(&job.path)?;
                        }
                        if matches!(result, Ok(Outcome::Skipped(_))) {
                            engine.progress.bytes_skipped.fetch_add(job.size, Relaxed);
                        }
                        engine.settle(
                            job.key.as_bytes(),
                            &job.path,
                            job.kind,
                            &result,
                            job.expected_hash(),
                        );
                        Ok(())
                    }
                };
                // Two objects can go to one entry of the destination
                // (`transfer::lookalikes`). For a move, all are known by now.
                let moves = self.args.copy_policy.moving && !self.args.dry_run;
                let paths = plan.iter().filter(|_| moves);
                let paths = paths.map(|job| (job.path.as_bytes(), job.kind == ObjectKind::Dir));
                let alike = lookalikes::among(paths);
                let has_times = service_times.len() != 0;
                let mut timed = |job| (job, service_times.next().flatten());
                let spreads = !self.args.dry_run && self.suits_directories(&destination.root);
                let queue = |jobs: Vec<Planned>| match spreads {
                    true => Waiting::spread(jobs, self.spread(|(job, _)| job.fills())),
                    false => jobs.into(),
                };
                let mut end_if_failed = |result: Result<()>| {
                    if result.is_err() && !self.cancelled.load(Relaxed) {
                        // The rest cannot be copied, which ends the copy. The
                        // directories it has filled are done.
                        finishes = true;
                        self.cancel();
                    }
                    result
                };
                if overlaps {
                    let (ready, signed) = tokio::sync::mpsc::channel(plan.len().max(1));
                    let signing =
                        async { end_if_failed(self.authorize_downloads(plan, ready).await) };
                    let copy = |job| copy((job, None));
                    let none = match spreads {
                        true => Waiting::spread(Vec::new(), self.spread(Download::fills)),
                        false => Vec::new().into(),
                    };
                    let copying = super::admission::parallel_stream(signed, none, workers, copy);
                    let (signing, copying) = tokio::join!(signing, copying);
                    signing.and(copying)?;
                } else if let Some(mut bulk) = downloading {
                    // Small files go their own way, and those that cannot come back here.
                    let _interval = self.progress.copying_interval();
                    let (usual, jobs) =
                        tokio::sync::mpsc::channel(tokio::sync::Semaphore::MAX_PERMITS);
                    let planning = async {
                        match whole {
                            true => Ok(()),
                            false => end_if_failed(self.plan_rest(planning).await),
                        }
                    };
                    let dividing = async {
                        let mut arriving = arriving.filter(|_| !whole).map(|it| it.jobs);
                        let mut more = Vec::new();
                        while let Some(jobs) = &mut arriving {
                            if bulk.meanwhile(jobs.recv_many(&mut more, 1000)).await == 0 {
                                break;
                            }
                            self.check_cancelled()?;
                            let jobs = more.drain(..).map(|(job, _)| job).collect();
                            let mut some = Some(bulk);
                            for job in self.divide_downloads(&mut some, jobs, false).await {
                                let _ = usual.try_send((job, None));
                            }
                            bulk = some.expect("it goes on");
                        }
                        for job in bulk.end().await? {
                            let _ = usual.try_send((job, None));
                        }
                        drop(usual);
                        Ok::<_, anyhow::Error>(())
                    };
                    let first = queue(plan.into_iter().map(timed).collect());
                    let copying = super::admission::parallel_stream(jobs, first, workers, copy);
                    let (planning, divided, copying) = tokio::join!(planning, dividing, copying);
                    early_start::ended(planning, divided.and(copying))?;
                } else if let Some(arriving) = arriving.filter(|_| !whole) {
                    let planning = async { end_if_failed(self.plan_rest(planning).await) };
                    let first = queue(plan.into_iter().map(timed).collect());
                    let copying =
                        super::admission::parallel_stream(arriving.jobs, first, workers, copy);
                    let (planning, copying) = tokio::join!(planning, copying);
                    early_start::ended(planning, copying)?;
                } else if spreads && has_times {
                    let plan = queue(plan.into_iter().map(timed).collect());
                    parallel_waiting(plan, workers, copy).await?;
                } else if spreads {
                    // The plan is large. Pairs would take the same room again.
                    let plan = Waiting::spread(plan, self.spread(Download::fills));
                    parallel_waiting(plan, workers, |job| copy((job, None))).await?;
                } else {
                    parallel(plan, workers, |job| copy(timed(job))).await?;
                }
                finishes = true;
                self.progress.finish_transfer();
                let root = &destination.root;
                lookalikes::settle(alike, b"", &self.progress, |paths, sizes| {
                    let minimum = crate::fsops::parallel_minimum(root.on_network_file_system());
                    judge_names(root, &paths, sizes, minimum, false)
                        .context("look for the moved files")
                })?;
                #[cfg(debug_assertions)]
                crate::fsops::test_race_barrier(
                    "SYQ_TEST_FINALIZATION_READY_FILE",
                    "SYQ_TEST_FINALIZATION_CONTINUE_FILE",
                    "copy finalization",
                )?;
                if !self.args.copy_policy.prune_before {
                    self.prune(
                        prune,
                        Some((&destination, &mut directory_access, &directories)),
                    )
                    .await?;
                }
                Ok::<_, anyhow::Error>(())
            }
            .await
            // What was cancelled may have ended first.
            .map_err(|error| {
                let lost = destination.root.destination_lost();
                lost.map_or(error, |lost| {
                    lost.context("create the destination directory")
                })
            });
            let finished = self
                .finish_directories(
                    &destination,
                    &directories,
                    directory_access.into_restorations(),
                    !finishes,
                )
                .await;
            // The destination's ancestors are restored last.
            let restored = path_access.restore();
            if let (Err(_), Err(error)) = (&transferred, &finished) {
                // The copy ended for another reason, which it returns.
                self.progress.error(&format!("{error:#}"));
            }
            transferred?;
            finished?;
            restored?;
            if let Some(directory) = &self.args.streams.pathname_directory {
                let path = RelativePath::new(destination.prefix.as_bytes())?;
                if let Some(meta) = pruning::metadata_optional(&destination.root, &path)? {
                    let _ = directory.set((meta.dev, meta.ino));
                }
            }
        }
        Ok(())
    }

    /// Add to an `error` of a download what would help, if that is known.
    fn explain_download(
        &self,
        destination: &Destination,
        job: &Download,
        fills_destination: bool,
        error: anyhow::Error,
    ) -> anyhow::Error {
        // Only `all` widens the directory the download
        // goes into without filling it.
        let into_outer =
            !(job.path.contains('/') || destination.prefix.is_empty() && fills_destination);
        let needed = if into_outer {
            WidenDirs::All
        } else {
            WidenDirs::Rsync
        };
        let suggestion = crate::transfer::mode_hint(self.args.widen_dirs, needed, false);
        let denied = || {
            error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
            })
        };
        if let Some(suggestion) = suggestion.filter(|_| denied()) {
            if let Ok(path) = RelativePath::new(job.path.as_bytes()) {
                if let Some(hint) =
                    crate::fsops::directory_permission_hint(&destination.root, &path, 0o300)
                {
                    return error.context(format!("{hint}; {suggestion}"));
                }
            }
        }
        error
    }

    async fn finish_directories(
        &self,
        destination: &Destination,
        directories: &DirectoryMetadata,
        mut widened: BTreeMap<Vec<u8>, crate::proto::DirectoryMode>,
        aborted: bool,
    ) -> Result<()> {
        if self.args.dry_run {
            return Ok(());
        }
        let mut entries: BTreeMap<_, _> = if aborted {
            BTreeMap::new()
        } else {
            directories
                .metadata
                .lock()
                .await
                .drain(..)
                .map(|marker| {
                    let path = directory_key(&RelativePath::new(marker.path.as_bytes())?);
                    Ok((path, Some(marker)))
                })
                .collect::<Result<_>>()?
        };
        if !aborted {
            let (open, mut private) = directories.by_marker();
            // One may have failed to be created.
            private.retain(|path| {
                RelativePath::new(path)
                    .is_ok_and(|path| destination.root.metadata(&path).is_ok_and(|m| m.is_dir()))
            });
            for path in open {
                entries.entry(path).or_insert(None);
            }
            if let Some(first) = private.first() {
                self.progress.warning(&format!(
                    "{} stays private (mode 0700), because its directory marker was not applied{}",
                    crate::output::display_name(first),
                    match private.len() - 1 {
                        0 => String::new(),
                        1 => "; so does 1 other new directory".into(),
                        others => format!("; so do {others} other new directories"),
                    }
                ));
            }
        }
        for path in widened.keys() {
            entries.entry(path.clone()).or_insert(None);
        }
        let mut entries: Vec<_> = entries.into_iter().collect();
        entries.sort_by_key(|(path, _)| {
            std::cmp::Reverse(
                path.iter().filter(|&&c| c == b'/').count() + usize::from(!path.is_empty()),
            )
        });
        let mut first_error = None;
        let mut creation = local::CreationPermissions::default();
        for (path, metadata) in entries {
            let relative = RelativePath::new(&path)?;
            let label = match crate::output::display_name(&path) {
                name if name.is_empty() => ".".into(),
                name => name.into_owned(),
            };
            let saved = widened.remove(&path);
            // Require the inode we widened before applying any final metadata.
            let result = (|| {
                if let Some(saved) = saved {
                    let now = destination.root.metadata(&relative)?;
                    anyhow::ensure!(
                        (now.dev, now.ino) == (saved.dev, saved.ino),
                        "directory {label} changed before restoring permissions"
                    );
                }
                if let Some(marker) = &metadata {
                    // Compare against the mode before temporary write access.
                    let change = local::apply_directory_metadata(
                        &destination.root,
                        &relative,
                        &marker.meta,
                        &self.args,
                        marker.explicit,
                        marker.original.map(|original| local::OriginalDirectory {
                            mode: saved.map_or(original.mode, |s| s.mode),
                            ..original
                        }),
                        &mut creation,
                    )
                    .with_context(|| format!("set metadata of directory {label}"))?;
                    if let Some(key) = &marker.update_source {
                        self.display().settled(
                            &self.args,
                            &self.progress,
                            key.as_bytes(),
                            &marker.path,
                            ObjectKind::Dir,
                            Outcome::directory(change),
                        );
                    }
                } else if saved.is_none() {
                    (|| {
                        let directory = destination.root.open_directory(&relative)?;
                        let current = directory.metadata()?.mode();
                        crate::fsops::set_mode_handle(
                            &directory,
                            crate::fsops::created_directory_mode(&directory, 0o777, current)?,
                        )
                    })()
                    .with_context(|| format!("set mode of directory {label}"))?;
                }
                Ok::<_, anyhow::Error>(())
            })();
            let explicit_mode_applied = result.is_ok()
                && metadata
                    .as_ref()
                    .is_some_and(|marker| self.args.perms || marker.explicit.mode.is_some());
            if !explicit_mode_applied {
                if let Some(saved) = saved {
                    if let Err(error) = crate::fsops::restore_directory_mode(
                        &destination.root,
                        &relative,
                        saved,
                        std::path::Path::new(
                            <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(&path),
                        ),
                    ) {
                        first_error.get_or_insert(error);
                    }
                }
            }
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn settle(
        &self,
        src: &[u8],
        dst: &str,
        kind: ObjectKind,
        result: &Result<Outcome>,
        expected: Option<&Digest>,
    ) {
        self.settle_mapped(src, dst, kind, result, expected, None);
    }

    /// [`Self::settle`], with the `metadata` a mapping entry sets when the
    /// copy has not installed its mapping's metadata with the results.
    fn settle_mapped(
        &self,
        src: &[u8],
        dst: &str,
        kind: ObjectKind,
        result: &Result<Outcome>,
        expected: Option<&Digest>,
        metadata: Option<&crate::mapping::Metadata>,
    ) {
        let action = match kind {
            ObjectKind::Dir => "create_directory",
            ObjectKind::Symlink => "create_symlink",
            ObjectKind::File => "transfer_file",
        };
        let record = result.as_ref().map(|&outcome| {
            self.display()
                .settled(&self.args, &self.progress, src, dst, kind, outcome);
            let bytes = outcome.record_bytes();
            // Trace the decision itself. Repairs on a matched download
            // have no live operation record, but are still part of the plan.
            if self.args.dry_run {
                if let Some(writer) = self.progress.results_writer() {
                    let reason = match outcome {
                        Outcome::Copied(_) | Outcome::Renamed(_) => "content_differs",
                        Outcome::Metadata(_)
                        | Outcome::ConditionalGroup(_)
                        | Outcome::ReplaceLocally(_)
                        | Outcome::ReplaceByDownload(_) => "metadata_differs",
                        Outcome::Matched(_)
                        | Outcome::Skipped(_)
                        | Outcome::ExistingDirectory
                        | Outcome::OwnershipKept(_)
                        | Outcome::PendingDirectoryMetadata => return bytes,
                    };
                    writer.emit_trace(&crate::results::TraceRecord {
                        action,
                        src: Some(src),
                        dst: dst.as_bytes(),
                        kind: kind.as_str(),
                        bytes,
                        reason,
                        ownership_conditional: matches!(outcome, Outcome::ConditionalGroup(_)),
                    });
                }
            }
            bytes
        });
        match &record {
            Ok(Some(bytes)) => {
                if kind == ObjectKind::File {
                    self.progress.files_done.fetch_add(1, Relaxed);
                } else if self.options.route != Route::Download {
                    if kind == ObjectKind::Dir {
                        self.progress.directories_created.fetch_add(1, Relaxed);
                    } else {
                        self.progress.symlinks_created.fetch_add(1, Relaxed);
                    }
                }
                if !self.args.dry_run {
                    if let Some(writer) = self.progress.results_writer() {
                        writer.emit_operation_mapped(
                            &crate::results::OperationRecord {
                                action,
                                src: Some(src),
                                dst: dst.as_bytes(),
                                kind: kind.as_str(),
                                disposition: "succeeded",
                                bytes: Some(*bytes),
                                attempts: None,
                                retryable: None,
                                class: None,
                                os_kind: None,
                                message: None,
                            },
                            expected,
                            metadata,
                        );
                    }
                }
            }
            Ok(None) => {
                if kind == ObjectKind::File {
                    self.progress.files_unchanged.fetch_add(1, Relaxed);
                }
            }
            // Objects cut short by cancellation share the run's one message
            // and are copied again by the rerun it asks for.
            Err(_) if self.cancelled.load(Relaxed) => {}
            Err(error) => {
                report::explain_error(&self.args, error);
                let message = format!(
                    "S3 {}: {error:#}",
                    crate::output::display_name(dst.as_bytes())
                );
                let (class, retryable, os_kind) = match failure_details(error) {
                    Some((class, retryable, os_kind)) => (class, Some(retryable), os_kind),
                    None => ("transport", None, None),
                };
                self.progress
                    .error_classified(&message, Some(class), os_kind);
                if let Some(writer) = self.progress.results_writer() {
                    writer.emit_operation_mapped(
                        &crate::results::OperationRecord {
                            action,
                            src: Some(src),
                            dst: dst.as_bytes(),
                            kind: kind.as_str(),
                            disposition: "failed",
                            bytes: None,
                            attempts: None,
                            retryable,
                            class: Some(class),
                            os_kind,
                            message: Some(&message),
                        },
                        expected,
                        metadata,
                    );
                }
            }
        }
    }
    async fn pace(&self, n: u64) -> Result<()> {
        self.check_cancelled()?;
        let Some(limit) = &self.bandwidth else {
            return Ok(());
        };
        let start = limit.reserve(std::time::Instant::now(), n);
        let _waits = super::stall::waits_on_purpose();
        self.unless_cancelled(tokio::time::sleep_until(start.into()))
            .await
    }
    /// Wait for `work`, but no longer once the copy is cancelled.
    async fn unless_cancelled<T>(&self, work: impl std::future::Future<Output = T>) -> Result<T> {
        let cancelled = self.cancel_wake.notified();
        tokio::pin!(cancelled);
        // Register before checking the flag so a concurrent signal cannot be lost.
        cancelled.as_mut().enable();
        self.check_cancelled()?;
        let done = tokio::select! {
            _ = &mut cancelled => bail!("S3 copy cancelled"),
            done = work => done,
        };
        self.check_cancelled()?;
        Ok(done)
    }
    async fn turn_to_look(&self, root: &Root) -> Result<Turn> {
        if !root.on_network_file_system() {
            return Ok(None);
        }
        Ok(Some(self.unless_cancelled(LOOKING.acquire()).await??))
    }
    /// The same for a call that only has to leave the threads for requests if there are
    /// fewer than `threads`.
    async fn turn_with_fewer(&self, threads: usize, root: &Root) -> Result<Turn> {
        if super::threads() >= threads {
            return Ok(None);
        }
        self.turn_to_look(root).await
    }
    /// Look at a destination with `call`, and return the `turn` as well. On a
    /// network filesystem that waits for a round trip or more, and must not keep
    /// the threads that read the answers of S3 waiting too. Elsewhere, changing
    /// threads would take longer than the call. An error says that the copy is
    /// cancelled, and nothing of what was found. The call can go on by then, so it
    /// must not change anything.
    async fn look<T: Send + 'static>(
        &self,
        turn: Turn,
        root: &Arc<Root>,
        path: &RelativePath,
        call: impl FnOnce(&Root, &RelativePath) -> T + Send + 'static,
    ) -> Result<(T, Turn)> {
        if turn.is_none() {
            return Ok((call(root, path), turn));
        }
        let (root, path) = (root.clone(), path.clone());
        // This keeps its turn until it ends, also if nobody waits for it any more.
        let looks = tokio::task::spawn_blocking(move || (call(&root, &path), turn));
        Ok(self.unless_cancelled(looks).await??)
    }
    /// As [`Self::unless_cancelled`], for a part of an upload that may have
    /// `failed`.
    async fn unless_failed<T>(
        &self,
        failed: &Failed,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T> {
        let mut failure = failed.subscribe();
        self.unless_cancelled(async {
            tokio::select! {
                biased;
                _ = failure.wait_for(|failed| *failed) => bail!("another part of this S3 upload failed"),
                done = work => Ok(done),
            }
        })
        .await?
    }
    fn identity(&self, key: &str, extra: &str) -> Vec<u8> {
        let mut hash = blake3::Hasher::new();
        for header in &self.options.headers {
            hash.update(header.0.as_bytes());
            hash.update(&[0]);
            hash.update(header.1.as_bytes());
            hash.update(&[0]);
        }
        // Object-writing headers change the uploaded object's settings. Without
        // them, keep earlier identities so existing recovery records still match.
        // Header names and values cannot contain a newline, so the marker cannot
        // be confused with an every-request header.
        if !self.options.write_headers.is_empty() {
            hash.update(b"\nwrite\n");
            for header in &self.options.write_headers {
                hash.update(header.0.as_bytes());
                hash.update(&[0]);
                hash.update(header.1.as_bytes());
                hash.update(&[0]);
            }
        }
        format!(
            "syq.s3.v1\n{}\n{}\n{}\n{}\n{}\n{extra}",
            self.options.endpoint.as_deref().unwrap_or("AWS"),
            self.discovered_region
                .as_ref()
                .and_then(|region| region.get())
                .map_or_else(
                    || self.client.config().region().map_or("", |r| r.as_ref()),
                    String::as_str,
                ),
            self.options.bucket,
            key,
            hash.finalize()
        )
        .into_bytes()
    }
    fn source_listing_concurrency(&self) -> usize {
        if self.source_unordered.load(Relaxed) {
            1
        } else {
            self.options.concurrency
        }
    }

    pub(super) fn destination_listing_concurrency(&self) -> usize {
        if self.destination_unordered.load(Relaxed) {
            1
        } else {
            self.options.concurrency
        }
    }

    /// For any listing of the destination. Its requests are among those of the copy.
    pub(super) fn destination_listing(&self) -> client::ListOptions<'_> {
        client::ListOptions {
            requests: Some(&self.tuning.requests),
            pending: (self.request_limits() != (None, None)).then_some(&self.pending_listings),
            ahead: Some(self.tuning.ahead()),
            ..Default::default()
        }
    }

    /// Learn which planned destination keys exist, so that new ones need no
    /// HEAD. Pruning lists the destination first, everything under `pruned`
    /// included. Otherwise, where the copy lists its destination, this puts
    /// `plan` in key order, the order that listing follows.
    ///
    /// Both list under `destination_prefixes`: the destination, or for a
    /// copy another machine signs for, each prefix its signatures cover.
    async fn discover_destination<T>(
        &self,
        plan: &mut [T],
        pruned: &[Vec<u8>],
        key: impl for<'a> Fn(&'a T) -> std::borrow::Cow<'a, str>,
    ) -> Result<()> {
        // A copy between buckets may have listed all of it beside the source. Nor does a
        // listing tell anything of a new target.
        if !self.args.delete && (self.upload_keys.get().is_some() || self.target_is_new()) {
            return Ok(());
        }
        if self.args.existing || self.args.ignore_existing {
            // These policies work with object-only permissions. Use listing
            // as an optional shortcut for a large plan.
            if self.authorization.is_none() && !self.args.delete {
                let prefixes = self.destination_prefixes()?;
                let prefix = prefixes[0].as_str();
                let walks = self.options.route == Route::Upload
                    && super::listing::lists_in_key_order(&self.options.bucket)
                    && plan.len() >= discovery::KEYS_PER_PAGE;
                // The listing that follows the plan already shows keys absent
                // to --only-existing, which skips them, but a key it shows
                // absent still gets a HEAD under --if-exists=keep.
                let probes = (self.args.ignore_existing || !walks)
                    && self.trusts_empty()
                    && plan
                        .iter()
                        .filter(|planned| key(planned).starts_with(prefix))
                        .count()
                        >= discovery::EMPTY_PROBE_KEYS;
                let walk = if walks {
                    plan.sort_unstable_by(|a, b| key(a).cmp(&key(b)));
                    let keys = discovery::Keys::new(plan.iter().map(&key));
                    let whole = discovery::Segment::whole(prefix.to_owned(), &keys);
                    Some((vec![whole], keys))
                } else {
                    None
                };
                let (probed, walked) = tokio::join!(
                    async {
                        match probes {
                            true => self.probe_destination(prefix).await,
                            false => Ok(()),
                        }
                    },
                    async {
                        match walk {
                            Some((segments, keys)) => self.start_discovery(segments, keys).await,
                            None => Ok(()),
                        }
                    },
                );
                self.optional_listing(probed)?;
                self.optional_listing(walked)?;
            }
            return Ok(());
        }
        let prefixes = self.destination_prefixes()?;
        if !self.args.delete {
            let lists = discovery::lists_destination(&self.args, &self.options.bucket);
            if self.authorization.is_none() {
                if !lists {
                    // A listing that follows the plan would save no HEAD. One
                    // request still goes first: the copy sizes its
                    // concurrency from a response seen before it starts, a
                    // destination that cannot be listed fails here, as it
                    // does for the copies that list, and an empty prefix
                    // needs no HEAD at all.
                    return self.probe_destination(&prefixes[0]).await;
                }
                plan.sort_unstable_by(|a, b| key(a).cmp(&key(b)));
                let keys = discovery::Keys::new(plan.iter().map(&key));
                // A copy between buckets may have had a look at it already.
                let (prefix, first) = match self.sampled.lock().unwrap().take() {
                    Some((prefix, page)) => (prefix, Some(page)),
                    None => (prefixes[0].clone(), None),
                };
                let whole = discovery::Segment::whole(prefix, &keys);
                let keys = keys.after(first);
                return self.start_discovery(vec![whole], keys).await;
            }
            // Under signatures, each signed prefix is listed for the planned
            // keys beneath it.
            if lists {
                plan.sort_unstable_by(|a, b| key(a).cmp(&key(b)));
                let keys = discovery::Keys::new(plan.iter().map(&key));
                let segments = discovery::segments(&keys, &prefixes);
                if !segments.is_empty() {
                    // Each prefix's first page is known now. Signing them
                    // together saves a round trip to the signing machine
                    // for each prefix the listing reaches.
                    let ordered = super::listing::lists_in_key_order(&self.options.bucket);
                    let divides = super::listing::lists_in_byte_order(
                        self.options.endpoint.as_deref(),
                        &self.options.bucket,
                    );
                    self.authorize_all(discovery::first_pages(&segments, &keys, ordered, divides))
                        .await?;
                    return self.start_discovery(segments, keys).await;
                }
            }
            // Nothing to list: still send the request the copy sizes its
            // concurrency from, under a signed prefix with planned keys
            // beneath it if there is one. If that prefix is empty, its keys
            // need no HEAD; the other prefixes' keys still get theirs.
            let probe = plan
                .iter()
                .find_map(|t| {
                    let key = key(t);
                    prefixes
                        .iter()
                        .find(|prefix| key.starts_with(prefix.as_str()))
                })
                .unwrap_or(&prefixes[0]);
            return self.probe_destination(probe).await;
        }
        // Pruning needs every destination key, including keys absent from
        // the plan. Only this complete cache is reusable by the deletion
        // planner.
        //
        // A named file has nothing beneath its key for pruning to look
        // through, so an upload another machine signs for does not list
        // there. Every pruned directory stays covered.
        let named = self.authorization.is_some() && self.options.route == Route::Upload;
        let prefixes = prefixes
            .into_iter()
            .filter(|prefix| {
                !named
                    || pruned.iter().any(|scope| {
                        scope.is_empty()
                            || [scope.as_slice(), b"/"]
                                .concat()
                                .starts_with(prefix.as_bytes())
                    })
            })
            .collect();
        match self.list_completely(prefixes).await {
            Ok(found) => {
                if !found.prefixes.is_empty() {
                    let _ = self.upload_keys.set(found);
                }
                Ok(())
            }
            // Signing the first pages stops when the copy is cancelled.
            Err(error) if self.cancelled.load(Relaxed) => Err(error),
            Err(error)
                if error
                    .downcast_ref::<client::RequestFailure>()
                    .is_some_and(|failure| failure.region_mismatch()) =>
            {
                Err(error)
            }
            Err(error) => {
                self.progress
                    .error(&format!("list S3 destination: {error:#}"));
                Ok(())
            }
        }
    }
    /// List `prefix` with one short request. If it shows the prefix holds
    /// nothing, record that every planned key beneath it is absent, where
    /// the copy may rely on that ([`Self::trusts_empty`]).
    async fn probe_destination(&self, prefix: &str) -> Result<()> {
        let page = client::list_first(&self.client, &self.options.bucket, prefix);
        let page = match self.request_limits() {
            (None, None) => page.await?,
            _ => self.tuning.requests.acquire().await.run(page).await?,
        };
        if discovery::shows_empty(&page) && self.trusts_empty() {
            let _ = self.empty_destination.set(prefix.to_owned());
        }
        Ok(())
    }
    /// Whether a destination prefix shown empty when the copy started may
    /// spare the keys beneath it their HEADs
    /// ([`discovery::trusts_empty_prefix`]). A server-side copy's
    /// `If-None-Match` is not enforced by every store (Cloudflare R2 takes its
    /// own header for CopyObject), so a server-side copy that writes and
    /// protects existing objects checks each key.
    fn trusts_empty(&self) -> bool {
        let args = &self.args;
        discovery::trusts_empty_prefix(args)
            && (!self.options.route.is_server_copy()
                || args.existing
                || args.dry_run
                || !(args.ignore_existing
                    || args.copy_policy.if_exists == Some(crate::cli::IfExists::ErrorIfDifferent)))
    }
    /// The result of a listing the copy can do without: its failure leaves
    /// each key to its HEAD. A wrong region still gets the normal diagnostic.
    fn optional_listing(&self, result: Result<()>) -> Result<()> {
        result.or_else(|error| {
            if self.cancelled.load(Relaxed)
                || error
                    .downcast_ref::<client::RequestFailure>()
                    .is_some_and(client::RequestFailure::region_mismatch)
            {
                Err(error)
            } else {
                Ok(())
            }
        })
    }
    async fn start_discovery(
        &self,
        segments: Vec<discovery::Segment>,
        keys: discovery::Keys,
    ) -> Result<()> {
        let discovery = Discovery::start(
            self.client.clone(),
            &self.options,
            &self.args,
            segments,
            // They know better than an earlier listing.
            keys.telling(self.seen.get().cloned()),
            self.cancelled.clone(),
            self.progress.clone(),
        )
        .await?;
        let _ = self.discovery.set(discovery);
        Ok(())
    }
    /// What a destination listing says about `key`, the plan's `position`th,
    /// once the listing has reached it.
    fn listed(
        &self,
        position: usize,
        key: &str,
    ) -> impl std::future::Future<Output = Listed> + Send + 'static {
        let listed = discovery::listed(
            &self.args,
            self.upload_keys.get(),
            self.empty_destination.get().map(String::as_str),
            self.discovery.get(),
            position,
            key,
        );
        let hides = self.hides(key);
        async move { listed.await.unless_hidden(hides) }
    }
    /// Whether an object can be at `key` that listings show under another name, and
    /// the copy's policy is about what is there. Then it has to ask. Without a complete
    /// listing, that is so for each name that can have another.
    fn hides(&self, key: &str) -> bool {
        let trusts = || {
            discovery::trusts_absence(&self.args) && discovery::trusts_absence_of(&self.args, key)
        };
        if !self.spelling.hides(key.as_bytes()) || trusts() {
            return false;
        }
        match self.upload_keys.get().filter(|listing| listing.prunes) {
            Some(listing) => listing.hides(key, self.spelling),
            None => self.empty_destination.get().is_none(),
        }
    }
    /// What `listed` will say about `key`, if the listings have already
    /// decided it.
    fn known(&self, position: usize, key: &str) -> Option<Listed> {
        if self.target_is_new() {
            return Some(Listed::Absent);
        }
        let known = discovery::known(
            &self.args,
            self.upload_keys.get(),
            self.empty_destination.get().map(String::as_str),
            self.discovery.get(),
            position,
            key,
        );
        known.map(|listed| listed.unless_hidden(self.hides(key)))
    }
    /// What is `known` of each file of `plan`, or else what is likely: that it is sent, as if
    /// nothing were there. That says how many to begin with, and not what becomes of it. Short
    /// of memory, only what is known counts, as buffers are set aside for what is sent.
    fn probably<'a>(
        &'a self,
        plan: &'a [Source],
        places: &'a bulk::Places,
    ) -> impl Fn(usize) -> Option<Listed> + 'a {
        let others = self.discovery.get().is_some_and(Discovery::shows_others);
        let guesses = !self.short_of_memory();
        move |i| {
            let source = &plan[i];
            match self.known(places.of(i), &source.key) {
                known if !guesses => known,
                None if others => Some(Listed::Absent),
                // What is remembered of the object shows whether to replace it, without asking.
                _ if self.remembered_upload(source).is_some() => Some(Listed::Absent),
                known => known,
            }
        }
    }
    /// Whether nearly all files of `plan` can share connections: those that are small enough
    /// and surely sent without a question. Each other request in flight needs one of its own.
    fn share(&self, plan: &[Source]) -> bool {
        let alone = |header: &super::Header| !client::shares_header(&header.0);
        // What another machine signs is only prepared now. Otherwise files that are not there
        // may not be wanted, or each needs a connection of its own.
        if self.authorization.is_some()
            || self.args.existing
            || self.options.headers_for("PUT", []).any(alone)
        {
            return false;
        }
        let most = plan.len() / 32;
        let others = plan.iter().enumerate().filter(|(i, source)| {
            let sent = self.known(*i, &source.key) == Some(Listed::Absent)
                || self
                    .remembered_upload(source)
                    // One of the same size may hold the same.
                    .is_some_and(|object| object.size != source.object_size());
            let shares =
                source.kind() == ObjectKind::File && client::shares_upload(source.meta.len);
            !(sent && shares)
        });
        others.take(most + 1).count() <= most
    }
    async fn check_upload_placement(&self, single_object: Option<bool>) -> Result<()> {
        if self.args.native.target_existence == Existence::Any {
            return Ok(());
        }
        let target = local::key_path(&self.args.native.locations.last().unwrap().path)?;
        if self.target_is_new() {
            let (requests, bucket) = (&self.tuning.requests, &self.options.bucket);
            let exists = client::target_exists(&self.client, requests, bucket, &target).await?;
            anyhow::ensure!(!exists, "S3 destination existence condition failed");
            return Ok(());
        }
        let exact = if target.is_empty() {
            false
        } else {
            client::head(&self.client, &self.options.bucket, &target)
                .await?
                .is_some()
        };
        let prefix = if target.is_empty() {
            String::new()
        } else {
            format!("{target}/")
        };
        let needs_prefix =
            self.args.native.placement != Placement::As || single_object == Some(false);
        let present = (!needs_prefix && exact)
            || client::prefix_exists(&self.client, &self.options.bucket, &prefix).await?;
        anyhow::ensure!(present, "S3 destination existence condition failed");
        if self.args.native.placement == Placement::As
            && single_object == Some(true)
            && present
            && !exact
        {
            bail!("S3 destination is a prefix, not an object");
        }
        Ok(())
    }
    fn upload_contents_match(&self, source: &Source, size: u64, object: &Object) -> bool {
        object.kind() == source.kind()
            && object.size == size
            && (source.kind() == ObjectKind::Dir
                || (source.kind() == ObjectKind::File
                    && self.args.copy_policy.compare == crate::cli::CopyCompare::Size)
                || (source.selected.metadata.is_none_or(|m| m.mtime.is_none())
                    && object.metadata.as_ref().is_some_and(|m| {
                        (m.mtime, m.nsec) == (source.meta.mtime, source.meta.mtime_nsec)
                    })))
    }

    fn upload_requested_metadata_matches(&self, source: &Source, object: &Object) -> bool {
        let explicit = source.selected.metadata.unwrap_or_default();
        let desired = source.metadata(None);
        let flags = self.args.matching_meta_flags() | explicit.apply_flags();
        if flags == 0 {
            return true;
        }
        object.metadata.as_ref().is_some_and(|m| {
            (flags & crate::proto::flags::TIMES == 0
                || (m.mtime, m.nsec) == (desired.mtime, desired.nsec))
                && (flags & crate::proto::flags::MODE == 0 || m.mode == desired.mode)
                && (flags & crate::proto::flags::OWNER == 0 || m.uid == desired.uid)
                && (flags & crate::proto::flags::GROUP == 0 || m.gid == desired.gid)
        })
    }

    /// Check that a source which needs no upload is still the one planned and
    /// can be opened, without reading its contents. A preview skips this.
    fn check_unchanged(&self, source: &Source) -> Result<()> {
        if self.args.dry_run {
            return Ok(());
        }
        match source.kind() {
            ObjectKind::File => source.open().map(drop),
            _ => source.bytes().map(drop),
        }
    }

    // Keep the large futures for checking and updating existing objects
    // out of every pending upload. A match can return before either is
    // needed, and those waiting for a request slot need neither yet.
    async fn prepare_accepted_upload(
        self: &Arc<Self>,
        source: Source,
        (object, head): (
            &Object,
            Option<&aws_sdk_s3::operation::head_object::HeadObjectOutput>,
        ),
        refresh_head: bool,
        basis: MatchBasis,
    ) -> Result<UploadPreparation> {
        let size = object.size;
        if self.upload_requested_metadata_matches(&source, object) {
            self.progress.bytes_unchanged.fetch_add(size, Relaxed);
            return Ok(UploadPreparation::Finished(Outcome::Matched(basis)));
        }
        if self.args.dry_run {
            self.progress.add_bytes(size);
            return Ok(UploadPreparation::Finished(Outcome::Metadata(Some(size))));
        }
        let desired = source.metadata(None);
        let flags = self.args.matching_meta_flags()
            | source.selected.metadata.map_or(0, |m| m.apply_flags());
        let slot = self.tuning.requests.acquire().await;
        // A metadata-only replacement may leave the ETag unchanged while
        // comparison reads the file. Preserve the current attributes.
        let refreshed;
        let current;
        let (object, head) = if refresh_head {
            let head = client::head_output(&self.client, &self.options.bucket, &source.key, None);
            refreshed = Box::pin(slot.run(head))
                .await?
                .context("destination disappeared during comparison")?;
            current = client::from_head(&source.key, &refreshed)?;
            anyhow::ensure!(
                current.etag == object.etag
                    && current.size == size
                    && current.kind() == object.kind(),
                "destination contents changed during comparison: {}",
                source.key
            );
            if self.upload_requested_metadata_matches(&source, &current) {
                self.progress.bytes_unchanged.fetch_add(size, Relaxed);
                return Ok(UploadPreparation::Finished(Outcome::Matched(basis)));
            }
            (&current, &refreshed)
        } else {
            (
                object,
                head.context("metadata of the destination is missing")?,
            )
        };
        let mut metadata = object.metadata_or_plain();
        if flags & crate::proto::flags::TIMES != 0 {
            metadata.mtime = desired.mtime;
            metadata.nsec = desired.nsec;
        }
        if flags & crate::proto::flags::MODE != 0 {
            metadata.mode = desired.mode;
        }
        if flags & crate::proto::flags::OWNER != 0 {
            metadata.uid = desired.uid;
        }
        if flags & crate::proto::flags::GROUP != 0 {
            metadata.gid = desired.gid;
        }
        let mut fields = head.metadata().cloned().unwrap_or_default();
        fields.extend(metadata.encode());
        let update = super::metadata_copy::Prepared::prepare(
            &self.client,
            &self.options,
            &source.key,
            head,
            fields,
            self.part_size(size),
            self.copy_request_limit(size),
        );
        let mut update = Box::pin(slot.run(update)).await?;
        drop(slot);
        if self.may_be_lost(false) && (update.is_multipart() || size > LASTS) {
            update.look_for_it(metadata.encode());
        }
        Ok(UploadPreparation::Ready(Box::new(PreparedUpload {
            source,
            size,
            part_size: self.part_size(size),
            algorithm: Algorithm::for_upload(
                self.options.endpoint.as_deref(),
                self.authorization.is_some(),
            ),
            checksums: Vec::new(),
            unread: false,
            payload: None,
            metadata,
            must_be_new: false,
            is_new: false,
            once: false,
            multipart: None,
            metadata_update: Some(update),
        })))
    }

    async fn upload_head(
        &self,
        key: &str,
        ask_checksums: bool,
        unresolved: Option<usize>,
    ) -> Result<Option<aws_sdk_s3::operation::head_object::HeadObjectOutput>> {
        let permit = self.tuning.requests.acquire().await;
        let head = || {
            client::head_output(
                &self.client,
                &self.options.bucket,
                key,
                ask_checksums.then_some(&self.checksum_unsupported),
            )
        };
        // On an upload-only role, let the first comparison discover whether it
        // can read checksums before a batch of uploads all try the same probe.
        // It keeps its slot even if it is refused, because the others hold all
        // the other slots while they wait for it.
        if ask_checksums && !self.first_upload_checksum_head.initialized() {
            let mut first = None;
            self.first_upload_checksum_head
                .get_or_init(|| async {
                    first = Some(Box::pin(head()).await);
                })
                .await;
            if let Some(result) = first {
                return result;
            }
        }
        // The listing may have established absence while this file waited
        // for its request slot or the first checksum probe. Apply the same
        // decision as at admission without waiting for the listing.
        if unresolved.is_some_and(|index| self.known(index, key) == Some(Listed::Absent)) {
            permit.unused();
            return Ok(None);
        }
        Box::pin(permit.check(head)).await
    }

    async fn reserve_upload_buffer(
        &self,
        size: u64,
    ) -> Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        let n = super::file_body::held_size(size);
        let pool = self.tuning.upload_buffers.clone();
        if self.tuning.upload_buffer_bytes < super::tuning::UPLOAD_BUFFER_BYTES {
            // A listing still in progress or a run of larger files can
            // exceed the estimate. Wait before reading, with no request
            // permit held. Each file fits and can be sent independently.
            Ok(Some(pool.acquire_many_owned(n).await?))
        } else {
            Ok(pool.try_acquire_many_owned(n).ok())
        }
    }

    async fn prepare_upload(
        self: &Arc<Self>,
        source: Source,
        listed: Listed,
        multipart_files: usize,
        position: Option<usize>,
    ) -> Result<UploadPreparation> {
        let listed = self.or_absent(listed);
        if (self.args.ignore_existing && matches!(listed, Listed::Present(_) | Listed::Copied(_)))
            || (self.args.existing && listed == Listed::Absent)
        {
            return Ok(UploadPreparation::Finished(Outcome::existence_skip(
                &self.args,
            )));
        }
        let mut clock = i64::MIN;
        let expected_hash = source
            .selected
            .expected_hash
            .as_ref()
            .filter(|_| !self.args.dry_run);
        // Under --if-exists=keep, only a complete listing or an empty prefix
        // reports a key absent (`discovery::listed`).
        let remembered = self
            .remembered_upload(&source)
            .filter(|object| match listed {
                Listed::Unknown => true,
                // A later listing knows better.
                Listed::Absent => false,
                Listed::Present(size) | Listed::Copied(size) => size == object.size,
            });
        if remembered.is_none() && listed != Listed::Absent {
            let size = match listed {
                Listed::Present(size) => size,
                _ => source.object_size(),
            };
            let outcome = (size == source.object_size()).then(|| self.listed_upload(&source));
            if let Some(outcome) = outcome.flatten() {
                return Ok(UploadPreparation::Finished(outcome));
            }
        }
        let head = if listed == Listed::Absent || remembered.is_some() {
            None
        } else {
            // A check is a request like any other: the request limit bounds
            // it, and its completion counts as progress. Ask for full-object
            // provider checksums only when a matching-size file could be compared.
            let ask_checksums = self.uses_provider_checksums()
                && source.kind() == ObjectKind::File
                && match listed {
                    Listed::Unknown => true,
                    Listed::Absent => false,
                    Listed::Present(size) | Listed::Copied(size) => size == source.meta.len,
                };
            let unresolved = position.filter(|_| {
                ask_checksums
                    && listed == Listed::Unknown
                    && self.args.native.target_existence == Existence::Any
                    && discovery::trusts_absence(&self.args)
            });
            clock = self.tuning.service_clock();
            self.upload_head(&source.key, ask_checksums, unresolved)
                .await?
        };
        let existing = head
            .as_ref()
            .map(|head| client::from_head(&source.key, head))
            .transpose()?
            .inspect(|object| self.learn(object, clock))
            .or(remembered);
        if (self.args.ignore_existing && existing.is_some())
            || (self.args.existing && existing.is_none())
        {
            return Ok(UploadPreparation::Finished(Outcome::existence_skip(
                &self.args,
            )));
        }
        if self.args.selection.expressions.update.is_some()
            && !self.args.selection.expressions.permits(
                &source.expression_file()?,
                source.expression_path(),
                &existing
                    .as_ref()
                    .map(Object::expression_file)
                    .unwrap_or_default(),
                self.expression_destination_path(&source.key),
            )?
        {
            return Ok(UploadPreparation::Finished(Outcome::Skipped(
                "copy condition not met",
            )));
        }

        // The key of a directory's marker can also hold an object with contents.
        let conflicts = existing.as_ref().is_some_and(|object| {
            source.kind() != ObjectKind::Dir || object.kind() != ObjectKind::Dir
        });
        anyhow::ensure!(
            !conflicts || self.args.copy_policy.if_exists != Some(crate::cli::IfExists::Error),
            CopyProblem::Conflict(format!(
                "destination already exists: {} (--if-exists=error)",
                source.key
            ))
        );
        if self.args.update
            && source.kind() != ObjectKind::Dir
            && existing.as_ref().is_some_and(|o| {
                let time = o
                    .metadata
                    .as_ref()
                    .map_or((o.mtime, 0), |m| (m.mtime, m.nsec));
                time > (source.meta.mtime, source.meta.mtime_nsec)
            })
        {
            return Ok(UploadPreparation::Finished(Outcome::Skipped(
                "destination is newer",
            )));
        }
        let size = source.object_size();
        let protected_existing = self.args.protects_existing_contents() && conflicts;
        anyhow::ensure!(
            !protected_existing
                || existing
                    .as_ref()
                    .is_some_and(|o| o.kind() == source.kind() && o.size == size),
            CopyProblem::Conflict(format!(
                "destination contents differ: {} (--if-exists=error-if-different)",
                source.key
            ))
        );
        let requested_algorithm = expected_hash.map(|d| d.algorithm).or_else(|| {
            if self.args.hashing.transfer_integrity {
                Some(self.args.hashing.transfer_hash_type.unwrap_or_default())
            } else if self.args.checksum {
                Some(self.args.hashing.algorithm)
            } else {
                None
            }
        });
        let mut basis = MatchBasis::quick(source.kind(), self.args.copy_policy.compare);
        let quick = existing
            .as_ref()
            .is_some_and(|object| self.upload_contents_match(&source, size, object));
        let known = !quick
            && existing.as_ref().is_some_and(|object| {
                object.kind() == source.kind() && self.known_same(object, &source.meta)
            });
        if requested_algorithm.is_none() && (quick || known) {
            if known {
                basis = MatchBasis::StoredHash;
            }
            self.check_unchanged(&source)?;
            return self
                .prepare_accepted_upload(
                    source,
                    (existing.as_ref().unwrap(), head.as_ref()),
                    false,
                    basis,
                )
                .await;
        }
        let comparable = existing
            .as_ref()
            .filter(|o| o.kind() == source.kind() && o.size == size);
        let stored_hash = comparable.and_then(|o| self.stored_comparison_hash(o));
        let comparison_algorithm = (source.kind() != ObjectKind::Dir
            && comparable.is_some()
            && (self.args.checksum || protected_existing || stored_hash.is_some()))
        .then(|| {
            stored_hash.map_or(
                ComparisonAlgorithm::Hash(self.args.hashing.algorithm),
                |(algorithm, _)| algorithm,
            )
        });
        let mut part_size = self.part_size(size);
        if part_size > 5 * 1024 * 1024 * 1024 {
            bail!("file exceeds the S3 multipart size limit");
        }
        // A preview reads a source only to compare its contents. Like that of
        // any other copy, it does not tell whether the others can be read.
        let compares = comparison_algorithm.is_some() && (self.args.checksum || !quick);
        if self.args.dry_run && !compares {
            if quick {
                let object = (existing.as_ref().unwrap(), head.as_ref());
                return self
                    .prepare_accepted_upload(source, object, false, basis)
                    .await;
            }
            self.progress.add_bytes(size);
            return Ok(UploadPreparation::Finished(Outcome::Copied(size)));
        }
        // Other versions and settings send smaller files in parts, too.
        let parts = size > part_size.min(super::tuning::MIN_UPLOAD_PART);
        if parts && source.kind() == ObjectKind::File && !self.args.dry_run {
            part_size = self.resumable_part(&source.key, size, part_size);
        }
        let algorithm = Algorithm::for_upload(
            self.options.endpoint.as_deref(),
            self.authorization.is_some(),
        );
        let whole_algorithm = requested_algorithm.unwrap_or(HashAlgorithm::Blake3);
        // A protected existing object can only match, conflict or need a
        // metadata update. None of those sends a file body.
        let checksums = upload_hashes::PartChecksums {
            request: algorithm,
            content_md5: self.content_md5.load(Relaxed),
            may_send_body: !self.args.dry_run && !protected_existing,
        };
        // Reading a large file takes as long as sending it where its storage
        // is no faster than the network. Do both at once, unless something
        // needs its contents before: a hash to store with the object, which
        // S3 takes only when the upload starts, a comparison with the
        // existing object, or checksums that all requests carry. Whether the
        // service has asked for Content-MD5 in this run must not matter: a
        // rerun could not go on with an upload that began the other way.
        let mut unread = size > part_size
            && source.kind() == ObjectKind::File
            && requested_algorithm.is_none()
            && algorithm == Algorithm::None
            && !super::checksum::plain_http(self.options.endpoint.as_deref());
        // Comparing with a checksum of the service takes a read of its own, which
        // most often finds that there is nothing to send. A file that differs
        // is read again as it is sent. Where the object has a stored hash, one
        // read finds that and the one to store.
        let of_service = stored_hash.is_some()
            && comparable
                .and_then(|object| object.metadata.as_ref()?.hash.as_ref())
                .is_none();
        // Whether the file can be remembered if it matches.
        let mut remember = false;
        let can_remember = self.can_remember();
        let compared = match comparison_algorithm {
            Some(algorithm) if unread && of_service => {
                let turn = self.turn_to_read_first().await?;
                let (source, can_remember) = (source.clone(), can_remember.clone());
                let read = tokio::task::spawn_blocking(move || {
                    let _turn = turn;
                    let file = source.open()?;
                    let remember = can_remember(&file, &source.meta);
                    let hash = local::hash_file_as(file, algorithm)?;
                    source.open().map(|_| (hash, remember))
                });
                let (hash, read_first) = read.await??;
                remember = read_first;
                Some(hash)
            }
            _ => None,
        };
        unread &= comparison_algorithm.is_none() || compared.is_some();
        let is_file = source.kind() == ObjectKind::File;
        let small = size <= part_size && size <= HELD_UPLOAD_LIMIT;
        // Storage-authorized uploads prepare all files before sending
        // any, so they must never reserve or wait for these buffers.
        let reservation = if self.authorization.is_none() && is_file && small {
            self.reserve_upload_buffer(size).await?
        } else {
            None
        };
        let turn = if is_file && !small && !unread {
            self.turn_to_read_first().await?
        } else {
            None
        };
        // A streamed single PUT opens the pathname for each attempt anyway.
        // Only multipart files benefit from keeping the hashing descriptor.
        let (retain_file, readers) = if size > part_size
            && self.authorization.is_none()
            && source.kind() == ObjectKind::File
        {
            self.tuning.multipart_files(multipart_files)
        } else {
            (None, None)
        };
        self.check_cancelled()?;
        let source_clone = source.clone();
        let (hashes, payload, read_now) = tokio::task::spawn_blocking(move || -> Result<_> {
            // The read goes on if the copy no longer waits for it.
            let _turn = turn;
            if source_clone.kind() != ObjectKind::File {
                let held = super::file_body::Held::from_vec(source_clone.bytes()?);
                anyhow::ensure!(held.size() == size, "symlink changed during S3 copy");
                return Ok((
                    Some(upload_hashes::bytes(
                        held.chunks(),
                        checksums.needed(whole_algorithm, part_size),
                        whole_algorithm,
                        comparison_algorithm,
                    )),
                    Some(Payload::Held(held)),
                    false,
                ));
            }
            let file = source_clone.open()?;
            let remember = !unread
                && comparison_algorithm.is_some()
                && can_remember(&file, &source_clone.meta);
            #[cfg(debug_assertions)]
            if !unread {
                crate::fsops::record_test_event(
                    "SYQ_TEST_LOCAL_HASHES",
                    format_args!("hash {size}"),
                )?;
            }
            if let Some(reservation) = reservation {
                let trace = super::diagnostics::upload_buffer(reservation.num_permits() as u64);
                let held = super::file_body::Held::read(&file, size, (reservation, trace))?;
                source_clone.check(&file)?;
                return Ok((
                    Some(upload_hashes::bytes(
                        held.chunks(),
                        checksums.needed(whole_algorithm, part_size),
                        whole_algorithm,
                        comparison_algorithm,
                    )),
                    Some(Payload::Held(held)),
                    remember,
                ));
            }
            let hashes = if unread {
                None
            } else {
                let hashes = upload_hashes::file(
                    &source_clone,
                    &file,
                    readers.as_deref(),
                    part_size,
                    checksums,
                    whole_algorithm,
                    comparison_algorithm,
                )?;
                if hashes.concurrent {
                    source_clone.open()?;
                }
                Some(hashes)
            };
            let payload = retain_file.map(|permit| {
                Payload::File(super::file_body::Opened::new(
                    source_clone,
                    file,
                    Some(permit),
                ))
            });
            Ok((hashes, payload, remember))
        })
        .await??;
        remember |= read_now;
        let (whole_digest, comparison_digest, checksums) = match hashes {
            Some(hashes) => (Some(hashes.whole), hashes.comparison, hashes.checksums),
            None => (None, compared, Vec::new()),
        };
        if let Some(expected) = expected_hash {
            if !whole_digest
                .as_ref()
                .is_some_and(|digest| digest.eq_ignore_ascii_case(&expected.value))
            {
                bail!(CopyProblem::Conflict(
                    "source does not match expected hash".into()
                ));
            }
        }
        let store_hash = source.kind() != ObjectKind::Dir || requested_algorithm.is_some();
        let mut metadata = source.metadata(whole_digest.filter(|_| store_hash));
        if metadata.hash.is_some() {
            metadata.hash_algorithm = whole_algorithm;
        }
        let digest = if unread {
            unread_identity(size, part_size)
        } else {
            upload_identity(algorithm, size, part_size, &checksums, &metadata)
        };
        let mut asked = None;
        let mut same_contents = existing
            .as_ref()
            .is_some_and(|object| self.upload_contents_match(&source, size, object));
        if self.args.checksum || !same_contents {
            if let (Some(object), Some(algorithm), Some(source_hash)) =
                (comparable, comparison_algorithm, comparison_digest)
            {
                let destination_hash = match stored_hash {
                    Some((_, hash)) => hash.to_owned(),
                    None => match algorithm {
                        ComparisonAlgorithm::Hash(algorithm) => {
                            self.remote_hash_as(object, algorithm).await?
                        }
                        ComparisonAlgorithm::Crc64Nvme => {
                            unreachable!("CRC64NVME is only chosen from a provider checksum")
                        }
                    },
                };
                same_contents = source_hash.eq_ignore_ascii_case(&destination_hash);
                // Right after this machine uploaded the object, another client
                // could have stored the same bytes as something else, such as
                // the target of a symlink.
                let seen = || self.seen.get()?.current(&source.key, true);
                if same_contents && head.is_none() && seen().is_none() {
                    clock = self.tuning.service_clock();
                    let head = self.upload_head(&source.key, false, None).await?;
                    let object = head
                        .map(|head| client::from_head(&source.key, &head))
                        .transpose()?
                        .inspect(|object| self.learn(object, clock));
                    let still = |object: &Object| {
                        let seen = self.seen.get();
                        object.kind() == source.kind()
                            && seen.is_some_and(|seen| seen.has_contents_of(&source.key, object))
                    };
                    same_contents = object.as_ref().is_some_and(still);
                    asked = object;
                }
                basis = MatchBasis::digest(algorithm, stored_hash.is_some());
            }
        }
        if same_contents && expected_hash.is_some() {
            basis = MatchBasis::Hash;
            same_contents = self
                .verify_expected_remote(existing.as_ref().unwrap(), expected_hash)
                .await
                .is_ok();
        }
        anyhow::ensure!(
            !protected_existing || same_contents,
            CopyProblem::Conflict(format!(
                "destination contents differ: {} (--if-exists=error-if-different)",
                source.key
            ))
        );
        if same_contents {
            if remember {
                let reported = existing.as_ref().filter(|_| head.is_some());
                let reported = asked.as_ref().or(reported);
                self.found_same(&source.key, reported, &source.meta);
            }
            return self
                .prepare_accepted_upload(
                    source,
                    (existing.as_ref().unwrap(), head.as_ref()),
                    true,
                    basis,
                )
                .await;
        }
        if self.args.dry_run {
            self.progress.add_bytes(size);
            return Ok(UploadPreparation::Finished(Outcome::Copied(size)));
        }
        let must_be_new = self.args.ignore_existing
            || self.args.native.target_existence == Existence::New
            || (self.args.protects_existing_contents() && existing.is_none());
        let multipart = if size > part_size && source.kind() == ObjectKind::File {
            Some(
                Box::pin(self.prepare_multipart(
                    &source,
                    digest,
                    part_size,
                    &metadata,
                    algorithm,
                    must_be_new,
                ))
                .await?,
            )
        } else {
            None
        };
        let prepared = PreparedUpload {
            source,
            size,
            part_size,
            algorithm,
            checksums,
            unread,
            payload,
            metadata,
            must_be_new,
            is_new: existing.is_none(),
            once: false,
            multipart,
            metadata_update: None,
        };
        Ok(UploadPreparation::Ready(Box::new(prepared)))
    }

    async fn upload(
        self: &Arc<Self>,
        source: Source,
        listed: Listed,
        multipart_files: usize,
        index: usize,
    ) -> Result<Outcome> {
        #[cfg(debug_assertions)]
        super::stuck::forgets(&source.key).await;
        let prepared = self
            .prepare_upload(source, listed, multipart_files, Some(index))
            .await?;
        self.execute_upload(prepared).await
    }

    /// Upload `source`, the `index`th of the plan, and report what came of it.
    async fn upload_one(
        self: Arc<Self>,
        source: Source,
        listed: impl std::future::Future<Output = Listed>,
        multipart_files: usize,
        index: usize,
    ) -> Result<()> {
        let (key, label, kind) = (source.key.clone(), source.label(), source.kind());
        // Checked after the wait, which can outlast a cancellation by one
        // listing request.
        let listed = listed.await;
        self.check_cancelled()?;
        let expected = source.selected.expected_hash.clone();
        let result = self.upload(source, listed, multipart_files, index).await;
        self.settle(&label, &key, kind, &result, expected.as_ref());
        Ok(())
    }

    /// The same for one that was sent in bulk, and `refused`.
    async fn settle_one_refused(self: Arc<Self>, refused: Refused) -> Result<()> {
        let source = &refused.source;
        let (key, label, kind) = (source.key.clone(), source.label(), source.kind());
        self.check_cancelled()?;
        let expected = source.selected.expected_hash.clone();
        let result = self.settle_refused(refused).await;
        self.settle(&label, &key, kind, &result, expected.as_ref());
        Ok(())
    }

    async fn execute_upload(self: &Arc<Self>, prepared: UploadPreparation) -> Result<Outcome> {
        let prepared = match prepared {
            UploadPreparation::Finished(outcome) => return Ok(outcome),
            UploadPreparation::Ready(prepared) => prepared,
        };
        // Ordinary ones follow one that is sent `once`.
        let once = prepared.once;
        match self.send_upload(*prepared).await? {
            Sent::Stored(outcome) => Ok(outcome),
            Sent::Refused(refused) if once => Err(refused.error),
            Sent::Refused(refused) => Box::pin(self.settle_refused(*refused)).await,
            Sent::Lost(lost) => Box::pin(self.send_anew(*lost)).await,
        }
    }
    /// Send a file once more that is not there, as a new upload. That counts from now on.
    async fn send_anew(self: &Arc<Self>, lost: Refused) -> Result<Outcome> {
        // What someone else has created is not to be replaced if the target must be new.
        if !lost.error.is::<multipart::Superseded>() || self.target_is_new() {
            return Err(lost.error);
        }
        if self.authorization.is_some() {
            let again = "nobody has signed for another upload; rerun the copy";
            return Err(lost.error.context(again));
        }
        let (sent, unchanged) = lost.counted;
        self.progress.bytes_done.fetch_sub(sent, Relaxed);
        self.progress.bytes_unchanged.fetch_sub(unchanged, Relaxed);
        let again = self.prepare_upload(lost.source, Listed::Unknown, 1, None);
        match again.await? {
            UploadPreparation::Finished(outcome) => Ok(outcome),
            UploadPreparation::Ready(mut again) => {
                // This one is looked for as well.
                if let Some(parts) = &mut again.multipart {
                    parts.resumed = true;
                }
                match self.send_upload(*again).await? {
                    Sent::Stored(outcome) => Ok(outcome),
                    Sent::Refused(refused) => Box::pin(self.settle_refused(*refused)).await,
                    Sent::Lost(lost) => Err(lost.error),
                }
            }
        }
    }
    /// Somebody else may have been faster, or an earlier attempt was stored and the answer to that
    /// got lost. So look what is there, and go on as if it had been there at first. The refusal
    /// alone does not prove that there is anything: a proxy or a rule of the bucket can answer the
    /// same, and an upload can be gone because somebody has cancelled it.
    async fn settle_refused(self: &Arc<Self>, refused: Refused) -> Result<Outcome> {
        let (error, maybe_own) = (refused.error, refused.maybe_own);
        let key = refused.source.key.clone();
        if self.target_is_new() {
            // Nothing tells who has stored it, also if it is the same: others can have wanted to be
            // the first with this file.
            let says = "could not be created as a new object, as something may have its name";
            return Err(or_own(error.context(says), maybe_own));
        }
        let recorded = refused.recorded.as_ref();
        let there = self.prepare_upload(refused.source, Listed::Unknown, 1, None);
        let settled = match there.await {
            Ok(settled) => settled,
            // It may have been compared, and then it is not this file.
            Err(found) if found.is::<CopyProblem>() => {
                let error = self.args.copy_policy.if_exists == Some(crate::cli::IfExists::Error);
                return Err(or_own(found, maybe_own && error));
            }
            // Syq may not be allowed to look.
            Err(look) => {
                let error = error.context(format!("cannot tell what is there now ({look:#})"));
                return Err(or_own(error, maybe_own));
            }
        };
        let forget_counted = || {
            let (sent, unchanged) = refused.counted;
            self.progress.bytes_done.fetch_sub(sent, Relaxed);
            self.progress.bytes_unchanged.fetch_sub(unchanged, Relaxed);
        };
        let update = match settled {
            // Nothing is there, or not any more.
            UploadPreparation::Ready(mut again) if again.must_be_new => {
                match &mut again.multipart {
                    // It goes on with the same parts.
                    Some(parts) if Some(&parts.upload.upload_id) == recorded => {
                        parts.counted = true;
                    }
                    _ => forget_counted(),
                }
                return match self.send_upload(*again).await? {
                    Sent::Stored(outcome) => Ok(outcome),
                    Sent::Refused(again) => Err(or_own(again.error, maybe_own || again.maybe_own)),
                    Sent::Lost(lost) => Err(lost.error),
                };
            }
            // It needs other metadata, and the machine that signs knew nothing of that.
            UploadPreparation::Ready(update) if self.authorization.is_some() => {
                self.abort_unrecorded_preparation(&update).await;
                return Err(or_own(error, maybe_own));
            }
            update => update,
        };
        forget_counted();
        if let Some(upload) = recorded {
            self.forget_upload(&key, upload).await;
        }
        match update {
            UploadPreparation::Finished(outcome) => Ok(outcome),
            UploadPreparation::Ready(update) => match self.send_upload(*update).await? {
                Sent::Stored(outcome) => Ok(outcome),
                Sent::Refused(refused) => Err(refused.error),
                Sent::Lost(lost) => Err(lost.error),
            },
        }
    }
    /// Nobody needs the parts of this `upload` any more, unless another copy goes on with them. That
    /// has the lock of their record then, or has left another record.
    async fn forget_upload(&self, key: &str, upload: &str) {
        let Ok(state) = State::open(&self.identity(key, "upload")) else {
            return;
        };
        let saved: Option<UploadState> = state.load().ok().flatten();
        if saved.is_some_and(|saved| saved.upload_id == upload) {
            self.abort_unrecorded_upload(key, upload).await;
            // A rerun finds that it is gone.
            let _ = state.clear();
        }
    }

    async fn send_upload(self: &Arc<Self>, prepared: PreparedUpload) -> Result<Sent> {
        if let Some(update) = &prepared.metadata_update {
            update
                .execute_counted(
                    &self.client,
                    &self.options.bucket,
                    self.part_workers(),
                    || async {
                        let slot = self.tuning.requests.acquire().await;
                        self.check_cancelled()?;
                        Ok(slot)
                    },
                    || async {},
                    |slot: &mut super::tuning::Permit, bytes| slot.completed(bytes),
                )
                .await?;
            self.progress
                .bytes_unchanged
                .fetch_add(prepared.size, Relaxed);
            return Ok(Sent::Stored(Outcome::Metadata(Some(0))));
        }
        let PreparedUpload {
            source,
            size,
            part_size,
            algorithm,
            checksums,
            unread,
            payload,
            metadata,
            must_be_new,
            is_new,
            once,
            multipart,
            metadata_update: _,
        } = prepared;
        let _interval = self.progress.copying_interval();
        // The service's time just before the request that stores the object.
        let sending;
        let started = std::time::Instant::now();
        let etag = if size <= part_size || source.kind() != ObjectKind::File {
            let checksum = checksums.first().map(String::as_str);
            let mut slot = self.tuning.requests.acquire().await;
            sending = self.tuning.service_clock();
            let mut request = self.upload_request(&source.key, None, algorithm, checksum, &slot);
            let may_be = || self.maybe_stored.lock().unwrap().contains(&source.key);
            let maybe_stored = std::sync::atomic::AtomicBool::new(must_be_new && may_be());
            request.maybe_stored = Some(&maybe_stored);
            if once {
                (request.retries, request.outage) = (0, None);
                request.others_follow = true;
            }
            let makes_room = source.kind() == ObjectKind::File && self.tuning.leaves_out_waiting();
            let payload = Attempts::new(payload, makes_room);
            // An attempt that the service stores late, even after this copy, then replaces nothing.
            // The few that do not ask first have the condition anyway.
            let may_come_late = is_new && (size >= WITH_CONDITION || once);
            let mut if_there = match may_come_late && self.refuses_late_uploads() {
                true => IfThere::IsRefused,
                false => IfThere::Replaces,
            };
            let sent = loop {
                let sent = request.send(
                    async {
                        let body = request_payload(payload.look().as_ref(), &source).await?;
                        content_md5(&body, 0, size, self.go_on(None)).await
                    },
                    |content_md5: Option<String>| {
                        let (source, payload, metadata) = (&source, &payload, &metadata);
                        let only_new = must_be_new || if_there == IfThere::IsRefused;
                        let send = move |report: super::tuning::Report| {
                            let content_md5 = content_md5.clone();
                            async move {
                                self.check_cancelled()?;
                                // A streamed PUT must still name the selected file on every attempt.
                                let payload = payload.next(source, metadata).await?;
                                let in_memory = matches!(payload, Payload::Held(_));
                                let body = report.on(match payload {
                                    Payload::Held(held) if makes_room => {
                                        ByteStream::new(held.once())
                                    }
                                    payload => upload_body(&payload, 0, size, None),
                                });
                                self.pace(size).await?;
                                let put = client::Put {
                                    bucket: &self.options.bucket,
                                    key: &source.key,
                                    body,
                                    length: size,
                                    sha256: algorithm.header(Algorithm::Sha256, checksum),
                                    md5: content_md5,
                                    metadata,
                                    must_be_new: only_new,
                                };
                                let put = put.request(&self.client, client::upload_config()).send();
                                // Keep local read failures on the streaming path.
                                Ok(match in_memory {
                                    true => client::whole_object(size, put).await,
                                    false => put.await,
                                })
                            }
                        };
                        slot.upload_file(size, if_there, send)
                    },
                );
                match sent.await? {
                    // Somebody else was faster, or an earlier attempt at this file whose answer
                    // got lost. This replaces either, like anything that was there before.
                    Err(error)
                        if if_there == IfThere::IsRefused
                            && !once
                            && super::tuning::fails_condition(&error) =>
                    {
                        if_there = IfThere::ReplacesAfterRefusal;
                    }
                    Err(error) if must_be_new && super::tuning::fails_condition(&error) => {
                        let maybe_own = maybe_stored.load(Relaxed);
                        return Ok(Sent::Refused(Box::new(Refused {
                            source,
                            error: client::put_error(error),
                            maybe_own,
                            recorded: None,
                            counted: (0, 0),
                        })));
                    }
                    sent => break sent.map_err(client::put_error)?,
                }
            };
            slot.completed(size);
            self.progress.add_bytes(size);
            sent.e_tag
        } else {
            let PreparedMultipart {
                recorded,
                counted: counts_already,
                resumed,
                upload,
                uploaded,
            } = multipart.context("multipart preparation missing")?;
            let state = if recorded {
                let state = State::open(&self.identity(&source.key, "upload"))?;
                let saved: Option<UploadState> = state.load()?;
                let saved = saved.filter(|saved| {
                    saved.upload_id == upload.upload_id && saved.digest == upload.digest
                });
                let changed = "upload recovery changed during preparation; rerun the copy";
                state.go_on_with(&saved.context(changed)?)?;
                state
            } else {
                // This upload has never been published in the recovery cache.
                // Its in-memory ID suffices; no process can resume it from disk.
                State::without_cache()
            };
            let place = &multipart::Place::of(&source.key, &upload.upload_id);
            let refused = OnceLock::new();
            // How many bytes count as sent and as unchanged.
            let counted = [0, 0].map(std::sync::atomic::AtomicU64::new);
            let result: Result<(Option<String>, i64)> = async {
                // Storage-authorized files reopen after preparation. A reopen failure
                // here must abort the upload when no recovery record can keep it.
                let payload = if self.authorization.is_some() {
                    match self.tuning.retain_upload_file() {
                        Some(permit) => Some(open_source(&source, Some(permit)).await?),
                        None => None,
                    }
                } else {
                    payload
                };
                // Stop admitting parts on failure, but drain requests already in flight.
                let failed = Failed::default();
                // The parts of which the service may have got two.
                let twice = std::sync::Mutex::new(std::collections::BTreeSet::new());
                let parts = super::outage::Parts::default();
                // The recovery record keeps a hash of each part of an unread
                // file. A part that an earlier run has sent is read again, to
                // see that it is still the same.
                let sent_before = |index: u64| {
                    let number = index as i32 + 1;
                    let length = part_size.min(size - index * part_size);
                    let (etag, _, listed) = uploaded.get(&number).filter(|_| unread)?;
                    let same = |part: &&UploadedPart| {
                        part.etag == *etag && part.length == length && *listed == Some(length)
                    };
                    upload.completed.get(&number).filter(same)
                };
                // Both streams below can send parts of this file.
                let sending = tokio::sync::Semaphore::new(self.part_workers());
                let part = |index: u64, again: bool| {
                    let source = &source;
                    let payload = &payload;
                    let upload = &upload;
                    let uploaded = &uploaded;
                    let state = &state;
                    let (failed, twice) = (&failed, &twice);
                    let parts = &parts;
                    let (sent_before, sending) = (&sent_before, &sending);
                    let counted = &counted;
                    // Without request checksums any precomputed value is a
                    // Content-MD5 fallback, not part of the recovery identity.
                    let checksum = checksums.get(index as usize).map(String::as_str);
                    let recorded = match algorithm {
                        Algorithm::None => "",
                        _ => checksum.unwrap_or_default(),
                    };
                    async move {
                        let number = index as i32 + 1;
                        let offset = index * part_size;
                        let length = part_size.min(size - offset);
                        if let Some((etag, old_checksum, old_length)) = uploaded.get(&number) {
                            let matches = match algorithm {
                                Algorithm::Sha256 => {
                                    checksum.is_some() && old_checksum.as_deref() == checksum
                                }
                                // An ETag is opaque. Reuse only an acknowledged
                                // part from this exact source/recovery record.
                                Algorithm::Md5 | Algorithm::None => {
                                    let now;
                                    let checksum = if let Some(part) = sent_before(index) {
                                        now = self
                                            .part_sum(
                                                payload.as_ref(),
                                                source,
                                                upload.part_check().again(&part.checksum),
                                                (offset, length),
                                                failed,
                                            )
                                            .await?;
                                        &now
                                    } else {
                                        recorded
                                    };
                                    upload.acknowledged_part(number, etag, checksum, length)
                                }
                            };
                            if matches && *old_length == Some(length) {
                                if !counts_already {
                                    self.progress.bytes_unchanged.fetch_add(length, Relaxed);
                                    counted[1].fetch_add(length, Relaxed);
                                }
                                return Ok(CompletedPart::builder()
                                    .part_number(number)
                                    .e_tag(etag)
                                    .set_checksum_sha256(
                                        algorithm.header(Algorithm::Sha256, checksum),
                                    )
                                    .build());
                            }
                        }
                        let _turn = sending.acquire().await?;
                        // If one has failed, that is already among the results.
                        let slot = self.tuning.requests.acquire();
                        let mut slot = self.unless_failed(failed, slot).await?;
                        let payload = request_payload(payload.as_ref(), source).await?;
                        let (payload, held) = (&payload, &slot);
                        // The body would start with this chunk anyway.
                        let first = length.min(super::file_body::CHUNK as u64);
                        let started = std::time::Instant::now();
                        self.read_ahead(payload, (offset, first), None, failed)
                            .await?;
                        let wait = slow(started.elapsed());
                        let read_first = &std::sync::atomic::AtomicBool::new(wait);
                        let request = super::upload_send::Upload {
                            parts: Some(parts),
                            ..self.upload_request(
                                &source.key,
                                Some(number),
                                algorithm,
                                checksum,
                                &slot,
                            )
                        };
                        let second_try = &std::sync::atomic::AtomicBool::new(false);
                        let sent = request
                            .send(
                                content_md5(payload, offset, length, self.go_on(Some(failed))),
                                |content_md5: Option<String>| {
                                    let part = super::tuning::Part {
                                        failed,
                                        second_try,
                                        again,
                                        helper: None,
                                    };
                                    held.upload(length, Some(part), move |report| {
                                        let content_md5 = content_md5.clone();
                                        async move {
                                            // Another part may have failed since the last attempt.
                                            self.go_on(Some(failed))()?;
                                            if read_first.load(Relaxed) {
                                                self.read_part_ahead(
                                                    payload,
                                                    (offset, length),
                                                    failed,
                                                )
                                                .await?;
                                            }
                                            let sent =
                                                unread.then(|| SentSum::new(upload.part_check()));
                                            let body =
                                                upload_body(payload, offset, length, sent.clone());
                                            let body = report.on(body);
                                            self.pace(length).await?;
                                            let started = std::time::Instant::now();
                                            let result = self
                                                .client
                                                .upload_part()
                                                .bucket(&self.options.bucket)
                                                .key(&*place.key)
                                                .upload_id(place.id)
                                                .part_number(number)
                                                .body(body)
                                                .content_length(length as i64)
                                                .set_checksum_sha256(
                                                    algorithm.header(Algorithm::Sha256, checksum),
                                                )
                                                .set_content_md5(content_md5)
                                                .customize()
                                                .config_override(super::client::upload_config())
                                                .disable_payload_signing()
                                                .send()
                                                .await;
                                            // If it failed, that may be why.
                                            read_first.store(slow(started.elapsed()), Relaxed);
                                            // The service may store it all the same, and after the next try.
                                            if matches!(&result, Err(error) if error.raw_response().is_none())
                                            {
                                                second_try.store(true, Relaxed);
                                            }
                                            // This answer is of no use, but that to another try can be.
                                            if let Ok(output) = &result {
                                                output.e_tag().context("S3 part omitted ETag")?;
                                            }
                                            Ok(result.map(|output| (output, sent)))
                                        }
                                    })
                                },
                            )
                            .await?;
                        if second_try.load(Relaxed) {
                            twice.lock().unwrap().insert(index);
                        }
                        let (output, sent) = sent
                            .map_err(|e| client::request_error("S3 UploadPart", e))
                            .context("upload part; rerun the command to resume")?;
                        let etag = output.e_tag().context("S3 part omitted ETag")?;
                        let identity = match sent {
                            Some(sent) => Some(
                                sent.get()
                                    .context("S3 accepted a part before all of it was sent")?,
                            ),
                            None => (!algorithm.is_sha256()).then(|| recorded.to_owned()),
                        };
                        if let Some(identity) = identity {
                            let part = UploadedPart {
                                etag: etag.into(),
                                checksum: identity,
                                length,
                            };
                            state.add(index + 1, &part)?;
                        }
                        slot.completed(length);
                        if !again && !counts_already {
                            self.progress.add_bytes(length);
                            counted[0].fetch_add(length, Relaxed);
                        }
                        Ok(CompletedPart::builder()
                            .part_number(number)
                            .e_tag(etag)
                            .set_checksum_sha256(algorithm.header(Algorithm::Sha256, checksum))
                            .build())
                    }
                };
                let run = |indices: Vec<u64>, at_once| {
                    stream::iter(indices)
                        .take_while(|_| std::future::ready(!*failed.borrow()))
                        .map(|index| part(index, false))
                        .buffer_unordered(at_once)
                };
                // Check the parts sent before while the others are sent.
                let (check, send) =
                    (0..size.div_ceil(part_size)).partition(|&index| sent_before(index).is_some());
                let results =
                    stream::select(run(send, self.part_workers()), run(check, PART_CHECKS))
                        .inspect(|result| {
                            if result.is_err() {
                                failed.send_replace(true);
                            }
                        })
                        .collect::<Vec<Result<_>>>()
                        .await;
                let completed = results.into_iter().collect::<Result<Vec<_>>>()?;
                let mut completed = completed;
                completed.sort_by_key(|p| p.part_number());
                let completing = self.tuning.service_clock();
                let mut resends = 2;
                let answer = loop {
                    self.check_cancelled()?;
                    // The parts' bodies checked the opened file after reading it;
                    // check the selected path too before publishing them.
                    source.open()?;
                    let doubt = multipart::Doubt::default();
                    let complete = multipart::complete(
                        &self.client,
                        &self.options,
                        self.authorization.as_ref(),
                        &source.key,
                        &upload.upload_id,
                        completed.clone(),
                        must_be_new.then_some(&doubt),
                    );
                    let result = self.tuning.completions.run(complete).await;
                    let unknown = multipart::lacks_a_part(&result);
                    let doubtful = twice.lock().unwrap().clone();
                    if !unknown || doubtful.is_empty() || resends == 0 {
                        let error = result.as_ref().err().filter(|_| must_be_new);
                        if error.is_some_and(|error| doubt.may_be_taken(error)) {
                            let _ = refused.set(doubt.maybe_done());
                        }
                        break result
                            .map_err(|e| client::request_error("S3 CompleteMultipartUpload", e))
                            .context("complete multipart upload; rerun the command to recover")?;
                    }
                    resends -= 1;
                    // If one fails, no other begins, and those in flight end before an
                    // abort could overtake them.
                    let sent: Vec<_> = stream::iter(doubtful)
                        .map(|index| part(index, true))
                        .buffer_unordered(self.part_workers())
                        .inspect(|result| {
                            if result.is_err() {
                                failed.send_replace(true);
                            }
                        })
                        .collect()
                        .await;
                    for part in sent.into_iter().collect::<Result<Vec<_>>>()? {
                        let same = |p: &&mut CompletedPart| p.part_number() == part.part_number();
                        if let Some(old) = completed.iter_mut().find(same) {
                            *old = part;
                        }
                    }
                };
                Ok((answer.e_tag, completing))
            }
            .await;
            if result.is_err() && !state.has_record() {
                self.abort_unrecorded_upload(&source.key, &upload.upload_id)
                    .await;
            }
            let (etag, completing) = match (result, refused.get()) {
                (Err(error), Some(&maybe_own)) => {
                    let [sent, unchanged] = counted.map(std::sync::atomic::AtomicU64::into_inner);
                    return Ok(Sent::Refused(Box::new(Refused {
                        source,
                        error,
                        maybe_own,
                        recorded: state.has_record().then(|| upload.upload_id.clone()),
                        counted: (sent, unchanged),
                    })));
                }
                (result, _) => result?,
            };
            state.clear()?;
            if self.may_be_lost(resumed) {
                let uploaded = multipart::Uploaded {
                    key: &source.key,
                    etag: etag.as_deref(),
                    size,
                    metadata: &metadata.encode(),
                };
                let look = multipart::is_there(&self.client, &self.options.bucket, uploaded);
                let slot = self.tuning.requests.acquire().await;
                if let Err(error) = slot.run(look).await {
                    let [sent, unchanged] = counted.map(std::sync::atomic::AtomicU64::into_inner);
                    return Ok(Sent::Lost(Box::new(Refused {
                        source,
                        error,
                        maybe_own: false,
                        recorded: None,
                        counted: (sent, unchanged),
                    })));
                }
            }
            sending = completing;
            etag
        };
        if source.kind() == ObjectKind::File {
            source.open()?;
        }
        if let Some(seen) = self.seen.get() {
            let now = self.tuning.service_clock();
            // Without a response before this one, the upload tells the time itself.
            let sent = match sending {
                i64::MIN => now.saturating_sub(started.elapsed().as_secs() as i64 + 1)..=now,
                sending => sending..=now,
            };
            seen.uploaded(&source.key, size, etag.as_deref(), &metadata, sent);
        }
        Ok(Sent::Stored(Outcome::Copied(size)))
    }
    /// Whether the object of an upload in parts that the service has completed may
    /// [not be there](multipart::Superseded), and that matters. The upload may be `resumed`.
    pub(super) fn may_be_lost(&self, resumed: bool) -> bool {
        self.options.may_count_from_beginning() && (resumed || self.args.copy_policy.moving)
    }
    /// Whether the service itself refuses a new file once something has its name, and syq may
    /// then replace that. Only the default policy does so whatever it is. The others would have
    /// to tell an earlier attempt at the same file from what somebody else has stored.
    fn refuses_late_uploads(&self) -> bool {
        *self.refuses_late_uploads.get_or_init(|| {
            // Elsewhere, syq does not look whether the service has all of a file.
            cfg!(target_os = "linux")
                && self.options.gateway.is_none()
                && self.options.keeps_what_is_there()
                && !self.args.ignore_existing
                && !self.args.update
                && !self.args.protects_existing_contents()
                && self.args.selection.expressions.update.is_none()
                && self.args.native.target_existence != Existence::New
                // Another machine signs the requests.
                && self.authorization.is_none()
                // A request with Google's condition can have no headers of others.
                && !(self.options.is_google() && self.options.has_headers())
        })
    }
    /// Tells a long read of what this copy would send, for an upload of which
    /// a part may have `failed`, whether it is still wanted.
    fn go_on(&self, failed: Option<&Failed>) -> impl Fn() -> Result<()> + Send + 'static {
        let (cancelled, failed) = (self.cancelled.clone(), failed.cloned());
        move || {
            anyhow::ensure!(!cancelled.load(Relaxed), "S3 copy cancelled");
            anyhow::ensure!(
                !failed.as_ref().is_some_and(|failed| *failed.borrow()),
                "another part of this S3 upload failed"
            );
            Ok(())
        }
    }
    /// The sum of a part that an earlier run has sent, as the file has it now.
    async fn part_sum(
        &self,
        payload: Option<&Payload>,
        source: &Source,
        sum: PartSum,
        (offset, length): (u64, u64),
        failed: &Failed,
    ) -> Result<String> {
        static CHECKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(PART_CHECKS);
        let turn = self.unless_failed(failed, CHECKS.acquire()).await??;
        let go_on = self.go_on(Some(failed));
        let Payload::File(opened) = request_payload(payload, source).await? else {
            bail!("a file sent in parts is not held in memory");
        };
        tokio::task::spawn_blocking(move || {
            // The read goes on if the copy no longer waits for it.
            let _turn = turn;
            opened.part_sum(sum, offset, length, go_on)
        })
        .await?
    }
    /// Read a part of a file from slow storage into memory, in turn with others.
    async fn read_part_ahead(
        &self,
        payload: &Payload,
        range: (u64, u64),
        failed: &Failed,
    ) -> Result<()> {
        let turn = self.unless_failed(failed, PARTS_AHEAD.acquire()).await??;
        let reading = super::diagnostics::start();
        self.read_ahead(payload, range, Some(turn), failed).await?;
        super::diagnostics::elapsed(reading, "part_read_ahead", range.1);
        Ok(())
    }
    /// Read a range of a part into memory, where its body then finds it. A
    /// `turn` for that ends with the read.
    async fn read_ahead(
        &self,
        payload: &Payload,
        (offset, length): (u64, u64),
        turn: Option<tokio::sync::SemaphorePermit<'static>>,
        failed: &Failed,
    ) -> Result<()> {
        if let Payload::File(opened) = payload {
            let (opened, go_on) = (opened.clone(), self.go_on(Some(failed)));
            let read = tokio::task::spawn_blocking(move || {
                // The read goes on if the copy no longer waits for it.
                let _turn = turn;
                opened.read_ahead(offset, length, go_on);
            });
            self.unless_failed(failed, read).await??;
        }
        Ok(())
    }
    async fn abort_unrecorded_preparation(&self, prepared: &PreparedUpload) {
        if let Some(update) = &prepared.metadata_update {
            update.abort(&self.client, &self.options.bucket).await;
        }
        if let Some(multipart) = &prepared.multipart {
            if !multipart.recorded {
                self.abort_unrecorded_upload(&prepared.source.key, &multipart.upload.upload_id)
                    .await;
            }
        }
    }
    async fn abort_unrecorded_upload(&self, key: &str, upload_id: &str) {
        let abort = super::cancel::abort_upload(&self.client, &self.options.bucket, key, upload_id);
        if let Err(error) = abort.await {
            crate::output::diagnostic!(
                "syq: warning: failed to abort unfinished upload {key:?} without a recovery record: {}",
                error.into_service_error()
            );
        }
    }
    /// The part size to upload `key` with, after an interrupted upload that is recorded.
    /// The automatic size depends on the rest of the batch, which may have changed since.
    fn resumable_part(&self, key: &str, size: u64, planned: u64) -> u64 {
        #[derive(Deserialize)]
        struct Recorded {
            part_size: u64,
        }
        if !self.options.automatic_part_size {
            return planned;
        }
        let old = State::peek(&self.identity(key, "upload"));
        old.map_or(planned, |old: Recorded| {
            let parts = (planned, self.usual_upload_part());
            super::tuning::resumable_upload_part(old.part_size, size, parts)
        })
    }
    async fn prepare_multipart(
        &self,
        source: &Source,
        digest: String,
        part_size: u64,
        metadata: &Metadata,
        algorithm: Algorithm,
        must_be_new: bool,
    ) -> Result<PreparedMultipart> {
        let state = State::open(&self.identity(&source.key, "upload"))?;
        let mut previous: Option<UploadState> = state.load()?;
        if let Some(old) = &previous {
            if old.schema != old.algorithm.schema() {
                bail!("unsupported S3 upload recovery schema");
            }
            if old.digest != digest
                || old.part_size != part_size
                || old.metadata != *metadata
                || old.algorithm != algorithm
                || !multipart::fits(&self.options, &old.upload_id, must_be_new)
            {
                let abort = super::cancel::abort_upload(
                    &self.client,
                    &self.options.bucket,
                    &source.key,
                    &old.upload_id,
                );
                abort
                    .await
                    .map_err(|e| client::request_error("S3 AbortMultipartUpload", e))
                    .context("abort obsolete multipart upload")?;
                state.clear()?;
                previous = None;
            }
        }
        let mut uploaded = HashMap::new();
        if let Some(old) = &previous {
            let place = multipart::Place::of(&source.key, &old.upload_id);
            let mut marker = None;
            loop {
                let result = self
                    .client
                    .list_parts()
                    .bucket(&self.options.bucket)
                    .key(&*place.key)
                    .upload_id(place.id)
                    .set_part_number_marker(marker.clone())
                    .send()
                    .await;
                match result {
                    Ok(output) => {
                        for p in output.parts() {
                            if let (Some(number), Some(etag)) = (p.part_number(), p.e_tag()) {
                                uploaded.insert(
                                    number,
                                    (
                                        etag.to_owned(),
                                        p.checksum_sha256().map(str::to_owned),
                                        p.size().and_then(|n| u64::try_from(n).ok()),
                                    ),
                                );
                            }
                        }
                        if output.is_truncated() != Some(true) {
                            break;
                        }
                        let next = output
                            .next_part_number_marker()
                            .context("S3 parts listing omitted continuation")?
                            .to_owned();
                        if marker.as_ref() == Some(&next) {
                            bail!("S3 parts listing repeated its continuation marker");
                        }
                        marker = Some(next);
                    }
                    Err(e) if e.raw_response().is_some_and(|r| r.status().as_u16() == 404) => {
                        let (client, bucket) = (&self.client, &self.options.bucket);
                        multipart::remove_leftover(client, bucket, &source.key, &old.upload_id)
                            .await;
                        previous = None;
                        state.clear()?;
                        break;
                    }
                    Err(e) => {
                        return Err(client::request_error("S3 ListParts", e))
                            .context("list uploaded parts")
                    }
                }
            }
        }
        let resumed = previous.is_some();
        let upload = if let Some(old) = previous {
            old
        } else {
            let new = multipart::New::of(&self.options, &source.key, must_be_new)?;
            let output = self
                .client
                .create_multipart_upload()
                .bucket(&self.options.bucket)
                .key(&new.key)
                .set_metadata(Some(metadata.encode()))
                .set_checksum_algorithm(
                    algorithm
                        .is_sha256()
                        .then_some(aws_sdk_s3::types::ChecksumAlgorithm::Sha256),
                )
                .send()
                .await
                .map_err(|e| client::request_error("S3 CreateMultipartUpload", e))
                .context("create multipart upload")?;
            let record = UploadState {
                schema: algorithm.schema(),
                // Only the parts of a file that was not read before have sums.
                part_key: is_unread(&digest).then(Key::random).flatten(),
                digest,
                part_size,
                metadata: metadata.clone(),
                upload_id: new.id(output.upload_id().context("S3 omitted upload ID")?),
                algorithm,
                completed: BTreeMap::new(),
            };
            if let Err(error) = state.save(&record) {
                super::cancel::abort_upload(
                    &self.client,
                    &self.options.bucket,
                    &source.key,
                    &record.upload_id,
                )
                .await
                .map_err(|e| client::request_error("S3 AbortMultipartUpload", e))
                .context("recovery record could not be saved and aborting the upload failed")?;
                return Err(error);
            }
            record
        };
        Ok(PreparedMultipart {
            recorded: state.has_record(),
            counted: false,
            resumed,
            upload,
            uploaded,
        })
    }

    /// Refuse a source named as a directory whose name is an object's.
    async fn check_prefix(&self, bucket: &str, key: &str) -> Result<()> {
        if !key.is_empty() {
            let slot = self.source_requests().acquire().await;
            let head = client::head(self.source_client(), bucket, key);
            if slot.run(head).await?.is_some() {
                return Err(report::ObjectAtPrefix(key.to_owned()).into());
            }
        }
        Ok(())
    }

    /// The first page of everything under a source prefix, read before the
    /// prefix has its turn in the plan.
    async fn first_page(&self, bucket: &str, prefix: &str) -> Result<Page> {
        let store = super::listing::S3 {
            client: self.source_client().clone(),
            bucket: bucket.into(),
            divides: false,
        };
        let slot = self.source_requests().acquire().await;
        slot.run(super::listing::engine::read(&store, prefix, false, None))
            .await
    }

    /// Everything under a source prefix, from its `first` page on where that has
    /// been read. `here` tells whether a download goes to a directory that has
    /// something in it. `each` is given the objects as they are listed.
    async fn list_source(
        &self,
        base: &str,
        matcher: Option<&ignore::gitignore::Gitignore>,
        prefix: &str,
        first: Option<Page>,
        here: bool,
        each: Option<&mut client::Each<'_>>,
    ) -> Result<client::Listing> {
        let locations = &self.args.native.locations;
        let sources = &locations[..locations.len() - 1];
        self.recall_downloads(base, sources);
        self.listed_source.store(true, Relaxed);
        self.listing.notify_one();
        if let Some(seen) = self.seen.get().filter(|_| here) {
            self.compare(seen);
        }
        let bucket = self.options.route.source_bucket();
        // Share slots with lookups of other names and the destination.
        // With a limit, even the first page of a single source shares a
        // slot with a check of the name and any copies that start early.
        let both = self.lists_both();
        let limited = self.request_limits() != (None, None);
        let requests = (sources.len() > 1 || both || limited).then(|| self.source_requests());
        if each.is_some() {
            self.expect_downloads();
        }
        // Without a first page, a request about the name itself runs beside
        // the listing.
        let beside = usize::from(first.is_none());
        let most = match requests {
            Some(shared) => shared.limit().saturating_sub(beside),
            None => client::range_requests(),
        };
        client::list_limited(
            self.source_client(),
            self.source_endpoint(),
            bucket.unwrap_or(&self.options.bucket),
            prefix,
            self.source_listing_concurrency().min(most).max(1),
            client::ListOptions {
                wide: requests.is_none(),
                ahead: Some(self.source_ahead()),
                matcher,
                // A direct download compares an object with what the listing said about it.
                retain: match self.args.selection.expressions.uses_source_s3_time() {
                    _ if self.in_bulk.load(Relaxed) => client::Retain::Looks,
                    true => client::Retain::Time,
                    false => client::Retain::Size,
                },
                slots: None,
                requests,
                first,
                seen: self.source_records().map(Arc::as_ref),
                // With records, or a note that names none, there were not
                // several. What decides about deletions takes no shortcut without one.
                again: (both
                    && sources.len() == 1
                    && self.sources.get().is_some_and(|seen| !seen.knows_places()))
                    || (here
                        && !self.args.delete
                        && self.seen.get().is_some_and(|seen| seen.is_empty())),
                beside: both,
                decided: false,
                // Before something is deleted, the source is listed again if that was in
                // ranges. By then, nothing can be signed any more.
                without_ranges: self.args.delete
                    && self.signs_source()
                    && self.source_order_is_tested(),
                checked_again: self.args.delete && self.source_order_is_tested(),
                each: each.map(|each| each as _),
                pending: limited.then_some(&self.pending_listings),
            },
        )
        .await
    }

    /// Only direct downloads can negotiate HTTP/2 during source checks.
    /// Explicit directories go straight to a listing, and mappings have
    /// their own selectors and leave the slice empty.
    fn direct_source_checks(&self, locations: &[Location]) -> usize {
        if self.options.route != Route::Download
            || self.options.source_version.is_some()
            || self.options.gateway.is_some()
            || self.authorization.is_some()
        {
            return 0;
        }
        locations
            .iter()
            .filter(|l| !explicit_directory(l.selection))
            .count()
    }

    /// Plan a copy from the objects it names. A download gives its
    /// `destination`, which can show that it has been there before. With a `start`,
    /// objects can be copied before all are planned.
    async fn download_plan(
        self: &Arc<Self>,
        destination_prefix: &str,
        destination: Option<&Arc<Destination>>,
        start: Option<EarlyStart>,
    ) -> Result<DownloadPlan> {
        let mut prune = super::prune::Plan::default();
        let count = self.args.native.locations.len() - 1;
        let base: Arc<str> = local::key_path(
            self.args
                .native
                .source_root
                .as_deref()
                .or(self.args.native.source_cwd.as_deref())
                .unwrap_or(b"."),
        )?
        .into();
        let manifest = if self.args.mapping.input.is_some() {
            Some(match self.args.mapping.parsed.clone() {
                Some(parsed) => parsed,
                None if matches!(
                    self.args.mapping.input,
                    Some(crate::mapping::MappingInput::Remote(_))
                ) =>
                {
                    self.whole_remote_mapping().await?
                }
                None => {
                    let args = self.args.clone();
                    tokio::task::spawn_blocking(move || crate::mapping::load(&args)).await??
                }
            })
        } else {
            None
        };
        if self.options.route.is_server_copy()
            && manifest.as_ref().is_some_and(|manifest| {
                manifest
                    .entries
                    .iter()
                    .any(|(_, entry)| entry.expected_hash.is_some())
            })
        {
            bail!(SERVER_COPY_HASH_ERROR);
        }
        // Consume entries as they enter the metadata window, releasing the raw
        // input immediately when this planner owns it. An in-process mapping
        // can remain shared; clone only its admitted entries in that case.
        let (owned_entries, shared_manifest) = match manifest {
            Some(manifest) => match Arc::try_unwrap(manifest) {
                Ok(manifest) => (manifest.entries, None),
                Err(manifest) => (Vec::new(), Some(manifest)),
            },
            None => (Vec::new(), None),
        };
        let mapping_selectors = owned_entries
            .into_iter()
            .chain(shared_manifest.iter().flat_map(|m| &m.entries).cloned())
            .map(|(_, entry)| -> Result<_> {
                Ok((
                    local::join(&base, &local::key_path(&entry.src)?),
                    local::join(destination_prefix, &local::key_path(&entry.dst)?),
                    match entry.kind.map(|k| k.label()) {
                        Some("dir") => SourceSelection::Directory,
                        Some("file" | "symlink") => SourceSelection::File,
                        _ => SourceSelection::Named,
                    },
                    entry.kind.map(|kind| kind.label()),
                    entry.expected_hash,
                    entry.metadata,
                ))
            });
        let locations = &self.args.native.locations[..if self.args.mapping.input.is_some() {
            0
        } else {
            count
        }];
        let path_selectors = locations.iter().map(|location| {
            let key = local::join(&base, &local::key_path(&location.path)?);
            let path = self.place_of(location, destination_prefix)?;
            Ok((key, path, location.selection, None, None, None))
        });
        let selectors = mapping_selectors.chain(path_selectors);
        let matcher = crate::scan::build_ignore(&self.args.selection.ignore_lines)?.map(Arc::new);
        let source_bucket = self
            .options
            .route
            .source_bucket()
            .unwrap_or(&self.options.bucket);
        let mut out = Vec::new();
        let mut found = Vec::new();
        let tells_sources = crate::results::tells_sources(&self.args);
        let mut undecided_where = Vec::new();
        let mut selected_paths = Vec::new();
        let mut discard_uploads = Vec::new();
        let track_empty_markers = self.options.route.between_buckets()
            && self.options.directory_markers == super::DirectoryMarkers::Empty;
        let mut selector_count = 0usize;
        let mut first_exact_non_dir = false;
        let mut service_times = Vec::new();
        let retain_times = !self.options.route.between_buckets()
            && self.args.selection.expressions.uses_source_s3_time();
        let mut claims = BTreeMap::new();
        // Two prefixes can name one bucket of one service. The clients know
        // the endpoints they actually reach.
        let same_bucket = self.options.route.source_bucket() == Some(self.options.bucket.as_str())
            && self.same_storage_service();
        let compares_keys = same_bucket || self.may_be_one_bucket();
        let mut copy_sources = Vec::new();
        let mut copy_targets = Vec::new();
        let prefix_for = |key: &str| {
            if key.is_empty() {
                String::new()
            } else {
                format!("{key}/")
            }
        };
        // One name may be a directory's. Several are listed, or not, in turn.
        if locations.len() == 1 {
            self.recall_downloads(&base, locations);
        }
        let list = async |prefix: &str, path: &str, first, each: Option<&mut client::Each<'_>>| {
            let here = recall::holds_files(destination, path);
            self.list_source(&base, matcher.as_deref(), prefix, first, here, each)
                .await
        };
        // Look up several names side by side, and read the first page of each
        // that is a directory. Leave the rest of each walk until its turn so
        // we never buffer several entire directory trees.
        let mapped = self.args.mapping.input.is_some();
        let several = locations.len() > 1 && self.options.source_version.is_none();
        let download = self.options.route == Route::Download;
        let checks = SourceChecks::new(
            self.direct_source_checks(locations),
            self.args.dry_run,
            matcher.is_some() || self.args.selection.expressions.active(),
        );
        let named = download && locations.iter().any(|l| !explicit_directory(l.selection));
        let most = if mapped {
            lookup_room()
        } else if download && !named {
            // Keep at least two rounds so the tuner can measure a response on
            // a warm connection. Counting only new TLS handshakes can turn a
            // local download into many more, smaller range requests.
            let half = locations.len().div_ceil(2);
            half.min(DIRECTORIES_AHEAD).min(lookup_room())
        } else {
            DIRECTORIES_AHEAD.min(lookup_room())
        };
        let alone = start.is_some();
        let mut early = start;
        let mut start = None;
        let target: Arc<str> = destination_prefix.into();
        let mut sharing = checks.for_lookups(self.source_requests(), most);
        let lookups = selectors.map(|selector| {
            let (engine, base, matcher) = (self.clone(), base.clone(), matcher.clone());
            let direct_names = sharing();
            let (destination, target) = (destination.cloned(), target.clone());
            let start = early.take();
            async move {
                engine.check_cancelled()?;
                let selector = selector?;
                let (key, selection) = (&selector.0, selector.2);
                let mut start = start.filter(|start| start.replaces_nothing(&selector.1));
                let bucket = engine.options.route.source_bucket();
                let bucket = bucket.unwrap_or(&engine.options.bucket);
                let path = prefix_for(key);
                let maybe = !mapped && selection != SourceSelection::File;
                let locations = &engine.args.native.locations;
                let sources = &locations[..locations.len() - 1];
                let ahead = || {
                    several && {
                        engine.recall_downloads(&base, sources);
                        matcher.is_some() || !engine.notes_pages(&path)
                    }
                };
                if !mapped && explicit_directory(selection) {
                    let mut early = None;
                    if ahead() {
                        let checked = engine.check_prefix(bucket, key);
                        let page = engine.first_page(bucket, &path);
                        early = Some(Early::Page(tokio::try_join!(checked, page)?.1));
                    }
                    return Ok((selector, None, None, early, start));
                }
                let mut copy_source = None;
                let mut exact = None;
                let mut early = None;
                if !key.is_empty() {
                    // A download compares the exact source with an existing
                    // file; a server copy reads its checksums later if needed.
                    let ask_checksums =
                        !engine.options.route.between_buckets() && engine.uses_provider_checksums();
                    let head = client::source_metadata(
                        direct_names,
                        engine.source_head(key, ask_checksums),
                    );
                    // We only list a prefix alongside its own HEAD for a
                    // single source. Avoid opening a directory for each name.
                    let try_directory = maybe && sources.len() == 1;
                    let here = try_directory
                        && start.is_none()
                        && recall::holds_files(destination.as_ref(), &selector.1);
                    let expected = try_directory && engine.expects_directory(here);
                    let confirmed = start.as_mut().filter(|_| expected);
                    let confirmed = confirmed.map(EarlyStart::confirmation);
                    let contents = Contents::new(&engine, selection, &path, &selector.1);
                    let mut each = start.as_mut().map(|start| {
                        let (engine, contents) = (&engine, &contents);
                        let names = (&**key, &*target);
                        move |entry: &_, late| start.plan(engine, contents, names, (entry, late))
                    });
                    let listing = async {
                        match expected {
                            true => {
                                let matcher = matcher.as_deref();
                                let each = each.as_mut().map(|each| each as &mut client::Each<'_>);
                                let list =
                                    engine.list_source(&base, matcher, &path, None, here, each);
                                // Listing takes much state, which the other
                                // lookups have no use for.
                                Some(Box::pin(list).await)
                            }
                            false => None,
                        }
                    };
                    let head = async {
                        let source = head.await?;
                        if let Some(confirmed) = confirmed.filter(|_| source.is_none()) {
                            confirmed();
                        }
                        anyhow::Ok(source)
                    };
                    let (mut source, listed) = match select(pin!(head), pin!(listing)).await {
                        // An object, or a failure, decides by itself.
                        Either::Left((source, listing)) => match source? {
                            None => (None, listing.await),
                            found => (found, None),
                        },
                        Either::Right((listed, head)) => (head.await?, listed),
                    };
                    if source.is_none() {
                        early = listed.transpose()?.map(Early::Whole);
                    }
                    if source.is_none() && mapped {
                        source = engine.source_head(&format!("{key}/"), false).await?;
                    }
                    if engine.options.route.between_buckets() {
                        exact = source.as_ref().map(|(object, _)| object.clone());
                        copy_source = source;
                    } else {
                        exact = source.map(|(object, _)| object);
                        // Its file need not be read again if that was compared.
                        if exact
                            .as_ref()
                            .is_some_and(|object| object.size > super::seen::LARGE)
                        {
                            engine.recall_downloads(&base, sources);
                        }
                    }
                }
                if maybe && exact.is_none() && ahead() {
                    early = Some(Early::Page(engine.first_page(bucket, &path).await?));
                }
                // What a listing showed beneath the name of an object is not copied.
                let start = start.filter(|_| exact.is_none());
                Ok::<_, anyhow::Error>((selector, exact, copy_source, early, start))
            }
        });
        let selectors = if alone {
            // What is listed is copied from this task, which then has whole pages.
            stream::iter(lookups).then(Box::pin).left_stream()
        } else {
            let requests = self.source_requests().clone();
            let ordered = if several && named {
                super::admission::source_lookups(lookups, requests, most, |(_, exact, ..)| {
                    exact.is_some()
                })
                .left_stream()
            } else {
                let lookups = stream::iter(lookups.map(Either::Right));
                super::admission::in_order(lookups, requests, most).right_stream()
            };
            ordered.right_stream()
        };
        tokio::pin!(selectors);
        while let Some(selector) = selectors.next().await {
            self.check_cancelled()?;
            let (
                (key, path, selection, declared_kind, expected_hash, metadata),
                exact,
                mut copy_source,
                early,
                started,
            ) = selector?;
            start = start.or(started);
            let (mut first, early) = match early {
                Some(Early::Page(page)) => (Some(page), None),
                Some(Early::Whole(listing)) => (None, Some(listing)),
                None => (None, None),
            };
            let expression_root = if self.args.selection.expressions.active() {
                key.clone()
            } else {
                String::new()
            };
            let contents = selection == SourceSelection::Contents;
            let prefix = prefix_for(&key);
            let listing = Contents::new(self, selection, &prefix, &path);
            let mut confirmed = start.as_mut().map(EarlyStart::confirmation);
            let mut confirm = || {
                if let Some(confirmed) = confirmed.take() {
                    confirmed();
                }
            };
            let mut each = start.as_mut().map(|start| {
                let names = (&*key, destination_prefix);
                let listing = &listing;
                move |entry: &_, late| start.plan(self, listing, names, (entry, late))
            });
            let mut each = each.as_mut().map(|each| each as &mut client::Each<'_>);
            let listed = if explicit_directory(selection) && self.args.mapping.input.is_none() {
                if let Some(first) = first.take() {
                    Some(list(&prefix, &path, Some(first), None).await?)
                } else {
                    // Start both reads, but validate both before transferring any files.
                    let check = async {
                        self.check_prefix(source_bucket, &key).await?;
                        confirm();
                        Ok(())
                    };
                    let each = each.as_deref_mut();
                    let ((), listed) = tokio::try_join!(check, list(&prefix, &path, None, each))?;
                    Some(listed)
                }
            } else {
                early
            };
            let from_listing = self.args.mapping.input.is_none() && exact.is_none();
            if from_listing && selection != SourceSelection::File {
                self.display().directory.store(true, Relaxed);
            }
            selector_count += 1;
            if selector_count == 1
                && !contents
                && exact
                    .as_ref()
                    .is_some_and(|object| !client::is_directory_marker(&object.key, object.size))
                && path == destination_prefix
            {
                first_exact_non_dir = true;
            }
            if self.args.mapping.input.is_some() {
                // Mapping entries name individual objects. A directory entry
                // copies its marker, while explicit child entries copy children.
                let object = exact.as_ref().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "S3 mapping source object or directory marker is missing",
                    )
                })?;
                if declared_kind
                    .map(str::parse::<ObjectKind>)
                    .transpose()?
                    .is_some_and(|kind| kind != object.kind())
                {
                    bail!(CopyProblem::Conflict(
                        "S3 source type does not match mapping".into()
                    ));
                }
                check_expected_kind(expected_hash.as_ref(), object.kind())?;
            }
            if self.options.source_version.is_some() && exact.is_none() {
                bail!("--s3-version-id: the requested version of object {key:?} was not found");
            }
            let objects: Box<dyn Iterator<Item = Result<_>> + Send + '_> =
                if let Some(exact) = exact {
                    if tells_sources {
                        found.push(crate::native_rm::object_key(&exact.key));
                    }
                    let kind = exact.kind();
                    let directory = client::is_directory_marker(&exact.key, exact.size);
                    Box::new(std::iter::once(Ok((
                        exact.key.clone(),
                        exact.size,
                        path.clone(),
                        kind,
                        directory,
                        (None, Some(exact), None),
                    ))))
                } else {
                    if selection == SourceSelection::File {
                        bail!("S3 source object {key:?} is missing");
                    }
                    let listed = match listed {
                        Some(listed) => listed,
                        None => {
                            confirm();
                            list(&prefix, &path, first.take(), each).await?
                        }
                    };
                    if !listed.found {
                        bail!("S3 source prefix {key:?} contains no objects");
                    }
                    self.progress
                        .paths_ignored
                        .fetch_add(listed.excluded, Relaxed);
                    if compares_keys {
                        copy_sources.push((prefix.clone(), true));
                        copy_targets.push((
                            if path.is_empty() {
                                String::new()
                            } else {
                                format!("{path}/")
                            },
                            true,
                        ));
                    }
                    if self.args.delete {
                        prune.scope(path.as_bytes());
                        if listed.in_ranges && self.source_order_is_tested() {
                            prune.listed.push(crate::s3::prune::Listed {
                                prefix: prefix.clone(),
                                selection,
                                path: path.clone(),
                            });
                        }
                    }
                    let (found, prefix, listing) = (&mut found, &prefix, &listing);
                    Box::new(listed.into_entries().filter_map(move |(object, looks)| {
                        let client::Looks {
                            size,
                            modified: service_time,
                            etag,
                        } = looks;
                        // The prefix's own marker is not among its contents.
                        if tells_sources && !(contents && object == *prefix) {
                            found.push(crate::native_rm::object_key(&object));
                        }
                        let placed = listing.place(&object, size).transpose()?;
                        Some(placed.map(|(path, directory)| {
                            let kind = if directory {
                                ObjectKind::Dir
                            } else {
                                ObjectKind::File
                            };
                            let details = (service_time, None, etag);
                            (object, size, path, kind, directory, details)
                        }))
                    }))
                };
            if let Some(start) = &mut start {
                claims = std::mem::take(&mut start.claims);
                self.progress
                    .files_excluded
                    .fetch_add(std::mem::take(&mut start.excluded), Relaxed);
            }
            for object in objects {
                let (key, size, path, kind, directory, details) = object?;
                let (service_time, source_object, etag) = details;
                if !from_listing && selection::ignores_named(matcher.as_deref(), &key, directory) {
                    self.progress.paths_ignored.fetch_add(1, Relaxed);
                    prune.protect(path.as_bytes());
                    continue;
                }
                selection::check_placement(&path, directory)?;
                if compares_keys && !from_listing {
                    copy_sources.push((key.clone(), false));
                    copy_targets.push((
                        if directory {
                            format!("{path}/")
                        } else {
                            path.clone()
                        },
                        false,
                    ));
                }
                local::claim(&mut claims, &path, directory)?;
                if self.args.delete {
                    self.claim_source(&mut prune, &path, directory);
                }
                let judged = selection::judge(
                    &self.args.selection.expressions,
                    &selection::Source {
                        key: &key,
                        size,
                        directory,
                        service_time,
                        read: source_object.as_ref(),
                    },
                    if self.args.mapping.input.is_some() {
                        selection::Named::Mapping { base: &base }
                    } else {
                        selection::Named::Selector {
                            key: &expression_root,
                        }
                    },
                    &path,
                    destination_prefix,
                )?;
                if mapped && directory {
                    discard_uploads.extend(self.former_file_upload(&key, &path).await);
                }
                if judged.selected == Some(false) {
                    self.progress.files_excluded.fetch_add(1, Relaxed);
                    continue;
                }
                if judged.refused {
                    if track_empty_markers {
                        selected_paths.push(path);
                    }
                    self.progress.files_excluded.fetch_add(1, Relaxed);
                    continue;
                }
                if retain_times {
                    service_times.push(service_time);
                }
                if track_empty_markers {
                    undecided_where.push(judged.selected.is_none());
                }
                if !from_listing {
                    checks.planned(size);
                }
                out.push(Download {
                    expression_path: judged.expression_path,
                    expression_destination_path: judged.expression_destination_path,
                    kind,
                    key,
                    path,
                    size,
                    listed: etag.map(|etag| Box::new(ListedContents { etag })),
                    mapping: (expected_hash.is_some() || metadata.is_some()).then(|| {
                        Box::new(DownloadMapping {
                            expected_hash: expected_hash.clone(),
                            metadata,
                            declared_size: false,
                        })
                    }),
                    copy_source: copy_source.take().map(Box::new),
                    source_object: if self.options.route.between_buckets() {
                        None
                    } else {
                        source_object.map(Box::new)
                    },
                });
            }
        }
        let mut overlap = server_copy::check_overlap(&copy_sources, &copy_targets);
        let spelling = self.spelling;
        let mut respelled = false;
        for (key, _) in copy_sources.iter_mut().chain(&mut copy_targets) {
            if let Cow::Owned(name) = spelling.of(key) {
                *key = name;
                respelled = true;
            }
        }
        if respelled && overlap.is_ok() {
            overlap = server_copy::check_overlap(&copy_sources, &copy_targets).context("Cloudflare R2 takes two names for one if they only differ in how Unicode encodes a letter with an accent");
        }
        if same_bucket {
            overlap?;
        } else if overlap.is_err() {
            let planned = out.iter().map(|job| job.key.as_str());
            self.overlaps_if_one_bucket(copy_sources, planned).await?;
        }
        if self.options.route.between_buckets() {
            if track_empty_markers && undecided_where.iter().any(|&undecided| undecided) {
                self.resolve_empty_marker_candidates(
                    &mut out,
                    &undecided_where,
                    &mut selected_paths,
                )
                .await?;
            }
            local::filter_directory_markers(
                &mut out,
                self.options.directory_markers,
                &self.options.extra_destination_paths,
                &selected_paths,
                |job| job.kind == ObjectKind::Dir,
                |job| job.path.as_str(),
            );
        }
        if let Some(results) = self.progress.results_writer() {
            if self.renames_objects() {
                // Only what is not renamed is to be removed.
                self.renames.found(found);
            } else {
                results.emit_sources(found.into_iter());
            }
            results.mapping_metadata(
                out.iter()
                    .filter_map(|j| j.metadata().map(|m| (j.path.as_bytes().to_vec(), m))),
            );
        }
        let single_object = if selector_count == 0 {
            None
        } else if selector_count == 1 && first_exact_non_dir {
            Some(true)
        } else {
            Some(false)
        };
        Ok(DownloadPlan {
            jobs: out,
            prune,
            discard_uploads,
            service_times,
            single_object,
            start,
        })
    }

    async fn resolve_empty_marker_candidates(
        &self,
        out: &mut Vec<Download>,
        undecided_where: &[bool],
        selected_paths: &mut Vec<String>,
    ) -> Result<()> {
        let mut candidate_dirs: HashSet<String> = out
            .iter()
            .filter(|job| job.kind == ObjectKind::Dir)
            .map(|job| job.path.trim_end_matches('/'))
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect();
        if candidate_dirs.is_empty() {
            return Ok(());
        }
        for raw in out
            .iter()
            .zip(undecided_where)
            .filter_map(|(job, &undecided)| {
                (job.kind == ObjectKind::Dir || !undecided).then_some(job.path.as_str())
            })
            .chain(selected_paths.iter().map(String::as_str))
            .chain(
                self.options
                    .extra_destination_paths
                    .iter()
                    .map(String::as_str),
            )
        {
            let path = raw.trim_end_matches('/');
            for (slash, _) in path.match_indices('/') {
                candidate_dirs.remove(&path[..slash]);
            }
            if candidate_dirs.is_empty() {
                return Ok(());
            }
        }
        let to_check: Vec<(usize, String, String)> = out
            .iter()
            .zip(undecided_where)
            .enumerate()
            .filter_map(|(idx, (job, &undecided))| {
                if !undecided || job.kind == ObjectKind::Dir {
                    return None;
                }
                let has_candidate_ancestor = job
                    .path
                    .match_indices('/')
                    .any(|(slash, _)| candidate_dirs.contains(&job.path[..slash]));
                has_candidate_ancestor.then(|| (idx, job.key.clone(), job.expression_path.clone()))
            })
            .collect();
        if to_check.is_empty() {
            return Ok(());
        }
        let lookups = stream::iter(
            to_check
                .into_iter()
                .map(|(idx, key, expr_path)| async move {
                    self.check_cancelled()?;
                    let fetched = self.source_head(&key, false).await?;
                    let Some((source, head)) = fetched else {
                        return Ok::<_, anyhow::Error>((idx, None));
                    };
                    let keep = self
                        .args
                        .selection
                        .expressions
                        .selects(&source.expression_file(), expr_path.as_bytes())?;
                    Ok((idx, Some((source, head, keep))))
                }),
        )
        .buffer_unordered(self.options.concurrency.max(1));
        tokio::pin!(lookups);
        let mut keep_slot = vec![true; out.len()];
        while let Some(entry) = lookups.next().await {
            let (idx, resolved) = entry?;
            if let Some((source, head, keep)) = resolved {
                if keep {
                    out[idx].copy_source = Some(Box::new((source, head)));
                    selected_paths.push(out[idx].path.clone());
                } else {
                    self.progress.files_excluded.fetch_add(1, Relaxed);
                    keep_slot[idx] = false;
                }
            }
        }
        let mut iter = keep_slot.into_iter();
        out.retain(|_| iter.next().unwrap());
        Ok(())
    }
    /// The outcome of keeping a file of `size` that has the object's contents.
    fn kept(&self, size: u64, change: local::MetadataChange, basis: MatchBasis) -> Outcome {
        self.progress.bytes_unchanged.fetch_add(size, Relaxed);
        match change {
            local::MetadataChange::None => Outcome::Matched(basis),
            local::MetadataChange::Updated => Outcome::Metadata(None),
            local::MetadataChange::ConditionalGroup => Outcome::ConditionalGroup(None),
            local::MetadataChange::OwnershipKept => Outcome::OwnershipKept(None),
        }
    }

    async fn download(
        self: &Arc<Self>,
        job: &mut Download,
        destination: &Destination,
        directories: DirectoryMetadata,
        service_time: Option<(i64, u32)>,
        local_limit: Option<usize>,
    ) -> Result<Outcome> {
        #[cfg(debug_assertions)]
        super::stuck::forgets(&job.key).await;
        let known_source = job.source_object.as_deref().map(Object::expression_file);
        let source_facts = known_source.as_ref().map_or(
            crate::expression::Facts::S3Listing {
                size: job.size,
                directory_marker: client::is_directory_marker(&job.key, job.size),
                last_modified: service_time,
            },
            crate::expression::Facts::Complete,
        );
        let selected = self
            .args
            .selection
            .expressions
            .selects_known(source_facts, job.expression_path.as_bytes())?;
        if selected == Some(false) {
            return Ok(Outcome::Skipped("filtered out"));
        }
        let layout = |size| {
            let part = local_limit
                .and_then(|_| self.balanced_part(size))
                .unwrap_or_else(|| self.part_size(size));
            (part, self.download_range_size(size, part))
        };
        let (part_size, range_size) = layout(job.size);
        let expected_hash = job.mapping.as_ref().and_then(|m| m.expected_hash.as_ref());
        let requires_regular_file = expected_hash.is_some();
        let expected_hash = expected_hash.filter(|_| !self.args.dry_run);
        let root = &destination.root;
        let path = RelativePath::new(job.path.as_bytes())?;
        let turn = self.turn_to_look(root).await?;
        let found = self.look(turn, root, &path, Root::metadata_optional);
        let (found, _) = found.await?;
        let existing = match found {
            Ok(m) => m,
            Err(e)
                if e.chain().any(|c| {
                    c.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                }) =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        // A marker directory another job of this download created is still
        // new to its marker. Its creator recorded it before creating it, so
        // checking after the lookup cannot miss it.
        let existing = if job.kind == ObjectKind::Dir {
            existing.filter(|_| !directories.created(&directory_key(&path)))
        } else {
            existing
        };
        let original_directory =
            existing
                .filter(|m| m.is_dir())
                .map(|m| local::OriginalDirectory {
                    mode: m.mode & 0o7777,
                    mtime: directories.observe_time(path.as_bytes(), m),
                });
        if (self.args.ignore_existing && existing.is_some())
            || (self.args.existing && existing.is_none())
        {
            return Ok(Outcome::existence_skip(&self.args));
        }
        let destination_file = || -> Result<crate::expression::File<'static>> {
            let mut file = existing
                .map(crate::expression::file_from_root)
                .unwrap_or_default();
            if let Some(time) = existing
                .filter(|m| m.is_dir())
                .and_then(|m| directories.time_before_pruning(path.as_bytes(), m))
            {
                file.mtime = Some(time);
            }
            if file.kind == Some(crate::proto::Kind::Symlink) {
                file.link_target = Some(root.read_link(&path)?.into());
            }
            Ok(file)
        };
        let mut observed_destination = None;
        let permitted = if self.args.selection.expressions.update.is_none() {
            Some(true)
        } else if selected == Some(true) {
            let file = destination_file()?;
            let result = self.args.selection.expressions.permits_known(
                source_facts,
                job.expression_path.as_bytes(),
                crate::expression::Facts::Complete(&file),
                job.expression_destination_path.as_bytes(),
            )?;
            observed_destination = Some(file);
            result
        } else {
            None
        };
        if permitted == Some(false) {
            return Ok(Outcome::Skipped("copy condition not met"));
        }
        // A fresh file, or an ordinary update with a different listed size,
        // needs the body anyway. Obtain metadata with its first data request.
        // Keep HEAD when metadata could still reject the copy or prove equality.
        // For multipart downloads these headers let the other ranges start
        // while the first body is consumed alongside them.
        let needs_body = existing.is_none()
            || (job.source_object.is_none()
                && existing.is_some_and(|m| m.is_file() && m.len != job.size)
                && !self.args.update
                && !self.args.protects_existing_contents());
        // An object already described, as one named by its key is, needs no
        // such headers: all its ranges can start at once, each checked
        // against the known ETag and size.
        let mut get_first = needs_body
            && (job.source_object.is_none() || job.size <= part_size)
            && !self.args.dry_run
            && !job.key.ends_with('/')
            && selected == Some(true)
            && permitted == Some(true);
        // A saved first range can exist before the destination is published.
        // Check recovery before fetching it, and keep this state for the normal
        // identity and range checks below so the record is opened only once.
        let recovery = if get_first && job.size > part_size {
            let recovery = self.open_download_state(root, &job.key, &path)?;
            get_first = recovery.as_ref().is_none_or(|(_, saved)| saved.is_none());
            recovery
        } else {
            None
        };
        // A condition on stored metadata is judged by the object itself.
        let mut marker = (selected == Some(true) && permitted == Some(true))
            .then(|| self.unchanged_download(job, existing))
            .flatten();
        let directory = job.kind == ObjectKind::Dir && existing.is_some_and(|m| m.is_dir());
        let wanted = selected == Some(true) && permitted == Some(true);
        if directory && marker.is_none() && wanted && self.keeps_directory(job) {
            return Ok(Outcome::ExistingDirectory);
        }
        if let Some(object) = marker.take_if(|object| object.kind() == ObjectKind::File) {
            let metadata = object.metadata_or_plain();
            let (args, preview) = (&self.args, self.args.dry_run);
            // One that must be replaced for its metadata needs the object.
            if let Some(change) = local::keep_unchanged_file(
                root,
                &path,
                &metadata,
                args,
                Default::default(),
                preview,
            )? {
                let basis = MatchBasis::quick(ObjectKind::File, args.copy_policy.compare);
                return Ok(self.kept(object.size, change, basis));
            }
        }
        if marker.is_none() && wanted {
            let listed = self.listed_download(job, root, &path, existing);
            if let Some(outcome) = listed.await? {
                return Ok(outcome);
            }
        }
        let mut initial_slot = None;
        let clock = self.tuning.service_clock();
        let known_version = job.source_object.as_deref();
        let known_version = known_version.and_then(|object| object.version.as_deref());
        let (object, initial) = if get_first {
            let slot = initial_slot.insert(self.tuning.requests.acquire().await);
            let get = self.source_version.request(known_version, |version| {
                self.client
                    .get_object()
                    .bucket(&self.options.bucket)
                    .key(&job.key)
                    .set_version_id(version)
                    .set_range(
                        (job.size > range_size).then(|| format!("bytes=0-{}", range_size - 1)),
                    )
                    .send()
            });
            let get = client::whole_object(job.size, get);
            let output = slot.run(get).await.map_err(client::get_error)?;
            let chosen = self.options.source_version.as_deref();
            let received = output.version_id();
            client::check_planned_version(&job.key, chosen, known_version, received)?;
            let expected_version = chosen.or(known_version);
            let object =
                client::from_get(&job.key, job.size, range_size, expected_version, &output)?;
            if let Some(known) = job.source_object.as_deref() {
                anyhow::ensure!(
                    object.etag == known.etag && object.size == known.size,
                    Permanent("S3 response length, range, or ETag differs".into())
                );
            }
            self.learn(&object, clock);
            (object, Some(output))
        } else if let Some(object) = job.source_object.as_deref() {
            (object.clone(), None)
        } else if let Some(marker) = marker {
            (marker, None)
        } else {
            // The check is a request like any other, within the same limit;
            // its slot is free again before a transfer takes one.
            let ask_checksums = self.uses_provider_checksums()
                && existing.is_some_and(|m| m.is_file() && m.len == job.size);
            // Only allocate space for a separate HEAD when we need one.
            let object = Box::pin(client::whole_object(
                job.size,
                self.source_head(&job.key, ask_checksums),
            ))
            .await?
            .map(|(object, _)| object)
            .inspect(|object| self.learn(object, clock))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "S3 source disappeared after listing",
                )
            })?;
            (object, None)
        };
        // A HEAD can supersede a stale listing. Balance the actual size
        // then, but keep the original layout for a latency-only change.
        let (part_size, range_size) = if object.size != job.size {
            layout(object.size)
        } else {
            (part_size, range_size)
        };
        job.kind = object.kind();
        if self.args.selection.expressions.active() {
            let source = object.expression_file();
            if !self
                .args
                .selection
                .expressions
                .selects(&source, job.expression_path.as_bytes())?
            {
                return Ok(Outcome::Skipped("filtered out"));
            }
            let dest = match observed_destination {
                Some(file) => file,
                None if self.args.selection.expressions.update.is_some() => destination_file()?,
                None => crate::expression::File::default(),
            };
            if !self.args.selection.expressions.permits(
                &source,
                job.expression_path.as_bytes(),
                &dest,
                job.expression_destination_path.as_bytes(),
            )? {
                return Ok(Outcome::Skipped("copy condition not met"));
            }
        }
        let answer = |answer| shared_range::Answer::new(answer, &self.client);
        let mut initial = initial.map(answer);
        let mut metadata = object.metadata_or_plain();
        let source_time = (metadata.mtime, metadata.nsec);
        let explicit = job.metadata().unwrap_or_default();
        explicit.validate_kind(match object.kind() {
            ObjectKind::File => crate::proto::Kind::File,
            ObjectKind::Dir => crate::proto::Kind::Dir,
            ObjectKind::Symlink => crate::proto::Kind::Symlink,
        })?;
        metadata.override_with(&explicit);
        anyhow::ensure!(
            object.kind() == ObjectKind::Dir
                || existing.is_none()
                || self.args.copy_policy.if_exists != Some(crate::cli::IfExists::Error),
            CopyProblem::Conflict(format!(
                "destination already exists: {} (--if-exists=error)",
                job.path
            ))
        );
        if self.args.update
            && object.kind() != ObjectKind::Dir
            && existing.is_some_and(|m| !m.is_dir() && (m.mtime, m.mtime_nsec) > source_time)
        {
            return Ok(Outcome::Skipped("destination is newer"));
        }
        if let Some(m) = existing {
            if m.is_dir() != (object.kind() == ObjectKind::Dir) {
                bail!(CopyProblem::Conflict(
                    "refusing to replace a directory with a non-directory or the reverse".into()
                ));
            }
        }
        if requires_regular_file && object.kind() != ObjectKind::File {
            bail!(CopyProblem::Conflict(
                "an expected hash requires a regular file".into()
            ));
        }
        if object.kind() == ObjectKind::Dir {
            let selected = self.args.matching_meta_flags() | explicit.apply_flags();
            let outcome = match existing {
                None => Outcome::Copied(0),
                Some(_) if selected == 0 => Outcome::ExistingDirectory,
                Some(current) if self.args.dry_run => Outcome::directory(local::metadata_change(
                    &metadata,
                    selected,
                    current.mode,
                    (current.mtime, current.mtime_nsec),
                    (current.uid, current.gid),
                    None,
                )),
                Some(_) => Outcome::PendingDirectoryMetadata,
            };
            if !self.args.dry_run {
                if existing.is_none() {
                    // Private until finish_directories applies the marker's
                    // metadata, which it always does for a new directory.
                    directories.create_missing_parents(root, &path)?;
                    // Its marker is known.
                    let mode = directories.creation_mode(&None, &directory_key(&path));
                    match root.create_directory(&path, mode) {
                        Ok(()) => {
                            self.progress.directories_created.fetch_add(1, Relaxed);
                        }
                        Err(e) if root.metadata(&path).is_ok_and(|m| m.is_dir()) => {
                            let _ = e;
                        }
                        Err(e) => return Err(e),
                    }
                }
                directories.metadata.lock().await.push(MarkerMetadata {
                    path: job.path.clone(),
                    meta: metadata,
                    original: original_directory,
                    explicit,
                    update_source: matches!(outcome, Outcome::PendingDirectoryMetadata)
                        .then(|| job.key.clone()),
                });
            }
            return Ok(outcome);
        }
        if object.kind() == ObjectKind::Symlink {
            if object.size > 1024 * 1024 {
                bail!("S3 symlink target is too large");
            }
            let initial = initial.map(|answer| answer.body);
            let bytes = self.get_small(&object, initial, initial_slot).await?;
            if let Some(hash) = metadata
                .hash
                .as_ref()
                .filter(|_| self.args.hashing.transfer_integrity)
            {
                if Digest::hash_bytes(metadata.hash_algorithm, &bytes).value != *hash {
                    bail!("symlink checksum mismatch");
                }
            }
            let same = existing.is_some_and(|m| m.is_symlink()) && root.read_link(&path)? == bytes;

            anyhow::ensure!(
                same || existing.is_none() || !self.args.protects_existing_contents(),
                CopyProblem::Conflict(format!(
                    "destination contents differ: {} (--if-exists=error-if-different)",
                    job.path
                ))
            );
            // A symlink gets its metadata as it is created, and a later
            // change of it creates it again.
            let (meta, flags) = local::symlink_metadata(&metadata, &self.args, explicit, !same);
            let prepare = crate::fsops::new_symlink_metadata(root, &meta, flags);
            if let Some(current) = existing.filter(|_| same) {
                let change = local::symlink_metadata_change(root, current, &metadata, flags);
                if change == local::MetadataChange::None {
                    return Ok(Outcome::Matched(MatchBasis::SymlinkTarget));
                }
                if change == local::MetadataChange::Updated {
                    if !self.args.dry_run {
                        directories.before_write(root, &path);
                        let replacement = crate::rooted::LeafReplacement::Same {
                            dev: current.dev,
                            ino: current.ino,
                        };
                        root.publish_symlink(&path, &bytes, replacement, prepare)?;
                    }
                    return Ok(Outcome::Metadata(None));
                }
                // A new link may inherit a group the user cannot set.
                // Publish only if the staged link actually got that group.
                if change == local::MetadataChange::ConditionalGroup {
                    if self.args.dry_run {
                        return Ok(Outcome::ConditionalGroup(None));
                    }
                    directories.before_write(root, &path);
                    if root.try_replace_symlink_with_group(
                        &path,
                        &bytes,
                        (current.dev, current.ino),
                        meta.gid,
                        prepare,
                    )? {
                        return Ok(Outcome::Metadata(None));
                    }
                }
                return Ok(Outcome::OwnershipKept(None));
            }
            if !self.args.dry_run {
                directories.create_missing_parents(root, &path)?;
                let replacement = if existing.is_some() {
                    crate::rooted::LeafReplacement::Any
                } else {
                    crate::rooted::LeafReplacement::Nothing
                };
                root.publish_symlink(&path, &bytes, replacement, prepare)?;
                self.progress.symlinks_created.fetch_add(1, Relaxed);
            }
            self.progress.add_bytes(bytes.len() as u64);
            return Ok(Outcome::Copied(bytes.len() as u64));
        }
        let mut unchanged = false;
        let mut basis = MatchBasis::quick(ObjectKind::File, self.args.copy_policy.compare);
        // The digests the existing file was found to match, and the file
        // as it was before they were computed.
        let mut checked: Option<Hashed> = None;
        let mut compared = None;
        if let Some(m) = existing.filter(|m| m.is_file() && m.len == object.size) {
            let same_time = (m.mtime, m.mtime_nsec) == (metadata.mtime, metadata.nsec);
            unchanged = !self.args.checksum
                && (self.args.copy_policy.compare == crate::cli::CopyCompare::Size
                    || (explicit.mtime.is_none() && same_time));
            if !unchanged && self.known_same(&object, &m) {
                basis = MatchBasis::StoredHash;
                unchanged = true;
            }
            let requested = self.args.checksum || self.args.protects_existing_contents();
            if !unchanged && (requested || self.stored_comparison_hash(&object).is_some()) {
                let mut remember = false;
                let check = self.verify_download(root, &path, &object, &m, same_time);
                match check.await {
                    Ok(DownloadCheck::Matched(hashed, matched_by, can_remember)) => {
                        basis = matched_by;
                        checked = Some(hashed);
                        remember = can_remember;
                    }
                    Ok(DownloadCheck::Different(body)) => compared = body,
                    // An automatic check only saves a download: a file it
                    // cannot read, such as one without read permission, is
                    // replaced instead.
                    Err(_) if !requested => {}
                    Err(e) => return Err(e),
                }
                unchanged = checked.is_some();
                // It could be another file than the one seen before.
                let same = |hashed: &Hashed| hashed.state == FileState::from(&m);
                if remember && checked.as_ref().is_some_and(same) {
                    self.found_same(&object.key, Some(&object), &m);
                }
            }
        }
        anyhow::ensure!(
            unchanged || existing.is_none() || !self.args.protects_existing_contents(),
            CopyProblem::Conflict(format!(
                "destination contents differ: {} (--if-exists=error-if-different)",
                job.path
            ))
        );
        if unchanged && expected_hash.is_some() {
            match self.verify_expected_local(root, &path, expected_hash).await {
                Ok(Some(hashed)) => {
                    basis = MatchBasis::Hash;
                    Hashed::add(&mut checked, hashed);
                }
                Ok(None) => {}
                Err(_) => unchanged = false,
            }
        }
        // The existing file a download is to replace, and only as it was
        // when it was found to hold the object's contents.
        let mut replaces = None;
        // A file whose metadata the receiver cannot change in place is
        // replaced by a checked copy of itself; a kept one gets its
        // metadata now.
        let kept = if unchanged {
            local::keep_unchanged_file(
                root,
                &path,
                &metadata,
                &self.args,
                explicit,
                self.args.dry_run,
            )?
        } else {
            None
        };
        let replace_for_metadata = unchanged && kept.is_none();
        if replace_for_metadata {
            if self.args.dry_run {
                self.progress.add_bytes(object.size);
                return Ok(Outcome::ReplaceLocally(object.size));
            }
            directories.before_write(root, &path);
            // Another job can replace another name of this file meanwhile, which
            // changes its change time. Then check and copy it again. That ends,
            // as each time there is one name less.
            let mut was = existing;
            let replaced = loop {
                let validation = (&metadata, expected_hash, explicit);
                let copying =
                    self.replace_from_local(root, &path, &object, validation, checked.clone());
                let error = match copying.await {
                    Ok(replaced) => break replaced,
                    Err(error) => error,
                };
                let now = root.metadata_optional(&path).ok().flatten();
                if !lost_a_name(was, now) {
                    return Err(error);
                }
                was = now;
            };
            match replaced {
                LocalReplacement::Done(bytes) => return Ok(Outcome::ReplaceLocally(bytes)),
                // The file does not hold the object's contents after all:
                // the object is downloaded as for any changed file.
                LocalReplacement::Differs => {}
                // It does, but a staging file others could read cannot take
                // its bytes: the object is downloaded to replace that file.
                LocalReplacement::Download(file) => replaces = Some(file),
            }
        }
        if let Some(change) = kept {
            return Ok(self.kept(object.size, change, basis));
        }
        if self.args.dry_run {
            self.progress.add_bytes(object.size);
            return Ok(Outcome::Copied(object.size));
        }
        directories.create_missing_parents(root, &path)?;
        let downloaded = if replace_for_metadata {
            Outcome::ReplaceByDownload
        } else {
            Outcome::Copied
        };
        if object.size <= part_size {
            return self
                .download_single(
                    &object,
                    root,
                    &path,
                    (&metadata, expected_hash, explicit),
                    (
                        replaces.map(|m| m.replaced).or_else(|| {
                            existing
                                .filter(|m| m.is_file())
                                .map(|m| crate::fsops::Replaced::from(&m))
                        }),
                        replaces,
                    ),
                    compared.unwrap_or(SingleBody::Request(initial, initial_slot)),
                )
                .await
                .map(|size| size.map_or(Outcome::Matched(MatchBasis::Object), downloaded));
        }
        let (state, mut saved) = match recovery {
            Some(recovery) => recovery,
            None => {
                let recovery = self
                    .open_download_state(root, &object.key, &path)?
                    .context("the directory of the S3 download is gone")?;
                // The directory was missing before, and another copy has left a
                // record since. Then the first request may have a wrong length.
                if recovery.1.is_some() {
                    (initial, initial_slot) = (None, None);
                }
                recovery
            }
        };
        if let Some(old) = &saved {
            if old.schema != 1 && old.schema != 2 {
                bail!("unsupported S3 download recovery schema");
            }
            if old.etag != object.etag
                || old.version != object.version
                || old.size != object.size
                || !self.reusable_part(object.size, part_size, old.part_size)
            {
                remove_partial(root, old)?;
                state.clear()?;
                saved = None;
            }
        }
        // syq writes only into files it created in this run: the partial an
        // earlier run recorded is only read, as a donor of the parts its
        // record vouches for, into a new partial.
        let donor = match saved {
            Some(old) => {
                let partial = RelativePath::new(old.partial.as_bytes())?;
                let opened = match root.open_regular_read(&partial) {
                    Ok(file) => Some(file),
                    Err(error) => {
                        // The recorded partial is there but cannot be read:
                        // that is reported, it is removed, and the object
                        // downloaded again.
                        let recorded = root
                            .metadata_optional(&partial)
                            .ok()
                            .flatten()
                            .is_some_and(|m| (m.dev, m.ino) == (old.dev, old.ino));
                        if recorded {
                            self.progress.warning(&format!(
                                "{}: cannot read the partial an earlier download left ({error:#}); downloading it again",
                                job.path
                            ));
                            remove_partial(root, &old)?;
                        }
                        None
                    }
                };
                let donor = opened.filter(|file| {
                    file.metadata().is_ok_and(|m| {
                        (m.dev(), m.ino()) == (old.dev, old.ino) && m.is_file() && m.nlink() == 1
                    })
                });
                // A recorded partial that is gone, or no longer the file
                // recorded, gives nothing, and is left as it is.
                if donor.is_none() {
                    state.clear()?;
                }
                donor.map(|file| (old, file))
            }
            None => None,
        };
        // With a donor, the record keeps naming the earlier partial until
        // the new one holds its parts: a failure in between leaves the
        // earlier run's progress for the next.
        let (mut record, file) =
            self.new_download_state(root, &job.path, &object, part_size, &state, donor.is_none())?;
        let file = Arc::new(file);
        let mut seeded = std::collections::BTreeSet::new();
        // The earlier partial's bytes go only into a partial no one else
        // can read them in, as they could not there (`fsops::SeedAccess`);
        // otherwise its parts are downloaded again.
        let donor = donor.map(|(old, donor)| {
            let admitted = crate::fsops::SeedAccess::new(&file).admits(&donor);
            (old, admitted.then_some(donor))
        });
        // Once the record names the new partial, the earlier one can go. If the
        // cache cannot be written, the record still names the earlier one, which
        // then stays for a rerun until the file is published.
        let mut earlier = None;
        let mut replace = |record: &DownloadState, old: DownloadState| -> Result<()> {
            if state.save(record)? {
                return remove_partial(root, &old);
            }
            earlier = Some(old);
            Ok(())
        };
        let donor = match donor {
            Some((old, None)) => {
                replace(&record, old)?;
                None
            }
            donor => donor,
        };
        if let Some((old, Some(donor))) = donor {
            let size = object.size;
            let part_size = old.part_size;
            // Sums with a key stay as they are, and so does the key.
            record.part_key = old.part_key.or(record.part_key);
            let (parts, checks) = (old.parts.clone(), (old.part_check(), record.part_check()));
            let downloaded = recorded_bytes(&parts, size, part_size);
            let output = file.clone();
            let sparse = self.args.sparse;
            let copied = tokio::task::spawn_blocking(move || {
                seed_download_parts(
                    &donor,
                    &output,
                    (size, part_size),
                    &parts,
                    checks,
                    sparse,
                    &|| Ok(()),
                )
            })
            .await
            .map_err(anyhow::Error::from)
            .and_then(|copied| copied);
            let copied = match copied {
                Ok(copied) => copied,
                // Seeding needs room for a second copy of what the earlier
                // run downloaded. Without it the file fails, rather than
                // filling the disk further or giving that progress up: the
                // new partial goes, and the earlier one and its record stay
                // for a run that has the room.
                Err(error) if out_of_space(&error) => {
                    remove_partial(root, &record)?;
                    return Err(error.context(format!(
                        "resuming needs room for another copy of the {} already downloaded into {} \
                         in the destination; free that much space, or remove that file to start over",
                        crate::progress::human(downloaded),
                        old.partial,
                    )));
                }
                // Any other failure gives that progress up, rather than
                // meeting it again on every retry: the object is downloaded
                // afresh, and its record replaces that of the earlier partial.
                Err(error) => {
                    self.progress.warning(&format!(
                        "{}: cannot reuse what an earlier download left ({error:#}); downloading it again",
                        job.path
                    ));
                    Vec::new()
                }
            };
            // Only keep the previous boundaries if verified parts survived.
            if !copied.is_empty() {
                record.part_size = part_size;
            }
            for (index, hash) in copied {
                record.parts.insert(index, hash);
                seeded.insert(index);
            }
            replace(&record, old)?;
        }
        let cleanup = PartialCleanup::new(
            root,
            RelativePath::new(record.partial.as_bytes())?,
            (record.dev, record.ino),
        );
        if state.has_record() && earlier.is_none() {
            cleanup.disarm();
        }
        let part_check = record.part_check();
        let part_size = record.part_size;
        let reused_partial = !record.parts.is_empty();
        // Fetch only missing parts on resume, even when just one half of
        // a larger GET survived. Recovery precludes an initial GET above.
        let range_size = if reused_partial {
            part_size
        } else {
            range_size
        };
        let record = Arc::new(Mutex::new(record));
        // The partial file stays only with a record that names it.
        let keep = |record: &DownloadState| {
            if state.is_put_off() && state.save(record).is_ok_and(|saved| saved) {
                cleanup.disarm();
            }
        };
        // Without a part, as when there is no room for the object or it can be
        // found but not read, there is no progress for a rerun to keep.
        let abandon = |record: &DownloadState| {
            if !record.parts.is_empty() {
                keep(record);
            } else if remove_partial(root, record).is_ok() && earlier.is_none() {
                let _ = state.clear();
            }
        };
        let size = object.size;
        let explain = |error: anyhow::Error| match &earlier {
            Some(old) if out_of_space(&error) => error.context(format!(
                "while the S3 recovery cache cannot be written, resuming needs room \
                 for {} beside {} in the destination; free that much space, or \
                 remove that file to start over",
                crate::progress::human(size),
                old.partial,
            )),
            _ => error,
        };
        // new_download_state already set the length, including any trailing hole.
        if !self.args.sparse {
            let allocation = file.clone();
            // Unless the listing goes on, or was wrong about this object. Each file
            // can take up to a page more than its length.
            let known = self.progress.scan_done.load(Acquire) && size == job.size;
            let left = known.then(|| {
                let pages = self
                    .progress
                    .files_left()
                    .saturating_mul(super::writer::page());
                self.progress.bytes_left().saturating_add(pages)
            });
            let allocate = move || super::writer::allocate(&allocation, size, left);
            let allocated = tokio::task::spawn_blocking(allocate)
                .await
                .map_err(anyhow::Error::from)
                .and_then(|allocated| allocated);
            if let Err(error) = allocated {
                abandon(&*record.lock().await);
                return Err(explain(error));
            }
        }
        let digests = self.download_digests(&metadata, expected_hash);
        let stream_blake3 = !reused_partial
            && object.size > range_size
            && part_size.is_multiple_of(blake3::CHUNK_LEN as u64)
            && digests
                .iter()
                .any(|digest| digest.algorithm == HashAlgorithm::Blake3);
        let workers = self.part_workers();
        let output = match self.download_writer(
            file.clone(),
            object.size,
            Some(part_size),
            !part_size.is_multiple_of(4096)
                || digests
                    .iter()
                    .any(|digest| !stream_blake3 || digest.algorithm != HashAlgorithm::Blake3),
        ) {
            Ok(output) => output.with_parallel_ranges(self.parallel_buffered_ranges(workers)),
            Err(error) => {
                abandon(&*record.lock().await);
                return Err(error);
            }
        };
        let object = Arc::new(object);
        let parts = object.size.div_ceil(part_size);
        let _interval = self.progress.copying_interval();
        let siblings = Arc::new(fast::Siblings::new(initial.is_some()));
        let limit = local_limit
            .filter(|&limit| limit > workers && parts > workers as u64 && !reused_partial)
            .unwrap_or(workers);
        let ramp = (limit > workers).then(|| Arc::new(fast::RangeRamp::new(limit)));
        let copying = stream::iter((0..parts).step_by((range_size / part_size) as usize))
            .then(|index| fast::RangeRamp::admit(ramp.clone(), index))
            .take_while(|_| std::future::ready(!siblings.failed.load(Relaxed)))
            .map(|(index, range_slot)| {
                let output = output.clone();
                let record = record.clone();
                let object = object.clone();
                let engine = self.clone();
                let siblings = siblings.clone();
                let state = &state;
                let initial = if index == 0 { initial.take() } else { None };
                // The metadata GET can have buffered data while the partial
                // file was created. Compare only fresh reads with each other.
                let sample = ramp
                    .as_ref()
                    .filter(|r| initial.is_none() && r.sampling(index))
                    .cloned();
                let slot = if index == 0 {
                    initial_slot.take()
                } else {
                    None
                };
                let seeded = seeded.contains(&index);
                async move {
                    let _range_slot = range_slot;
                    let offset = index * part_size;
                    let length = range_size.min(object.size - offset);
                    if seeded {
                        self.progress.bytes_unchanged.fetch_add(length, Relaxed);
                        return Ok::<_, anyhow::Error>((index, None));
                    }
                    // Hash ranges on more than one executor thread, as
                    // `admission::parallel` does objects.
                    let parallel = limit > 1;
                    let range = async move {
                        let mut tree = stream_blake3.then(|| subtrees::Part::new(offset, length));
                        let hashes = engine
                            .download_fast_range_into(
                                &object,
                                fast::DownloadSink::Writer(&output),
                                offset,
                                length,
                                initial,
                                slot,
                                Some((part_check, part_size)),
                                tree.as_mut(),
                                sample.as_deref().map(|r| (r, index)),
                                Some(&siblings),
                            )
                            .await?;
                        output.flush().await?;
                        Ok::<_, anyhow::Error>((hashes, tree.map(subtrees::Part::finish)))
                    };
                    let result = if parallel {
                        // Dropping a JoinHandle detaches the range. A JoinSet
                        // aborts it if the enclosing download is cancelled.
                        let mut task = tokio::task::JoinSet::new();
                        task.spawn(Box::pin(range));
                        task.join_next().await.expect("one download range")?
                    } else {
                        range.await
                    };
                    let ((hash, second), pieces) = match result {
                        // The range that failed reports why.
                        Err(error) if error.is::<fast::Stopped>() => return Ok((index, None)),
                        result => result?,
                    };
                    let mut record = record.lock().await;
                    for (index, hash) in (index..).zip([Some(hash), second].into_iter().flatten()) {
                        state.add(index, &hash)?;
                        record.parts.insert(index, hash);
                    }
                    Ok((index, pieces))
                }
            })
            .buffer_unordered(limit)
            .inspect(|result| {
                if result.is_err() {
                    siblings.failed.store(true, Relaxed);
                }
            })
            .collect::<Vec<Result<_>>>();
        let publishing = async {
            let copied = copying.await.into_iter().collect::<Result<Vec<_>>>();
            let flushed = output.finish().await;
            let copied = copied?;
            flushed?;
            let partial = record.lock().await.partial.clone();
            let partial_path = RelativePath::new(partial.as_bytes())?;
            // A network filesystem may flush here; keep that off the async workers.
            let writer = file.clone();
            let label = path.to_path_buf();
            tokio::task::spawn_blocking(move || {
                #[cfg(debug_assertions)]
                crate::fsops::test_race_barrier(
                    "SYQ_TEST_S3_PUBLISH_READY_FILE",
                    "SYQ_TEST_S3_PUBLISH_CONTINUE_FILE",
                    "publication of a download",
                )?;
                crate::fsops::check_destination_writes(&writer, &label)
            })
            .await??;
            let blake3 = if stream_blake3 && copied.iter().all(|(_, pieces)| pieces.is_some()) {
                let mut copied = copied;
                copied.sort_unstable_by_key(|(index, _)| *index);
                let pieces: Vec<_> = copied
                    .into_iter()
                    .flat_map(|(_, pieces)| pieces.unwrap())
                    .collect();
                Some(subtrees::merge(&pieces, object.size))
            } else {
                None
            };
            for expected in digests {
                if let Some(hash) = blake3
                    .as_ref()
                    .filter(|_| expected.algorithm == HashAlgorithm::Blake3)
                {
                    expected.verify(hash)?;
                } else {
                    let f = root.open_regular_read(&partial_path)?;
                    let size = object.size;
                    tokio::task::spawn_blocking(move || {
                        expected
                            .verify_reader(&mut &f, &mut crate::hashing::verification_buffer(size))
                    })
                    .await??;
                }
            }
            // Fresh ranges validate the ETag, range, and total length.
            if object.version.is_none() && reused_partial {
                let slot = self.tuning.requests.acquire().await;
                let final_object = slot
                    .run(client::head(
                        &self.client,
                        &self.options.bucket,
                        &object.key,
                    ))
                    .await?
                    .context("source disappeared during download")?;
                if final_object.etag != object.etag || final_object.size != object.size {
                    bail!("source object changed during download");
                }
            }
            self.check_cancelled()?;
            local::apply_file_metadata(
                &file,
                &metadata,
                &self.args,
                replaces.map(|m| m.replaced).or_else(|| {
                    existing
                        .filter(|m| m.is_file())
                        .map(|m| crate::fsops::Replaced::from(&m))
                }),
                explicit,
                || local::CreationPermissions::shared_for_file(&self.file_permissions, root, &path),
            )?;
            let m = file.metadata()?;
            self.publish_download(root, &partial_path, &path, (m.dev(), m.ino()), replaces)?;
            Ok::<_, anyhow::Error>(())
        };
        // A slow disk may need long for what is there, so this runs until the end.
        let keep_later = async {
            tokio::time::sleep(worth_keeping()).await;
            keep(&*record.lock().await);
        };
        let published = {
            // Only multipart downloads need this future. Pinning it inline
            // across both awaits reserves its space (about 10 KiB) even for
            // every small object waiting for its first request.
            tokio::pin!(keep_later);
            match select(Box::pin(publishing), keep_later).await {
                Either::Left((published, _)) => published,
                Either::Right(((), publishing)) => publishing.await,
            }
        };
        if let Err(error) = published {
            abandon(&*record.lock().await);
            return Err(explain(error));
        }
        cleanup.disarm();
        // The object is there, even if the earlier partial cannot be removed.
        // That then keeps its record.
        match earlier.map_or(Ok(()), |old| remove_partial(root, &old)) {
            Ok(()) => state.clear()?,
            Err(error) => self.progress.warning(&format!(
                "{}: cannot remove the partial an earlier download left ({error:#})",
                job.path
            )),
        }
        Ok(downloaded(object.size))
    }
    fn download_writer(
        &self,
        file: Arc<std::fs::File>,
        size: u64,
        part_size: Option<u64>,
        readback: bool,
    ) -> Result<super::writer::Writer> {
        let writer = if self.args.sparse {
            super::writer::Writer::sparse(file, size)?
        } else {
            super::writer::Writer::with_readback(file, size, readback)?
        };
        #[cfg(target_os = "linux")]
        let writer = writer.with_early_writes(part_size.unwrap_or(size), self.progress.clone());
        // Ranges that are written in different ways may not share a page.
        let shared = part_size.is_some_and(|size| !size.is_multiple_of(super::writer::page()));
        // A move removes the source next. Do not leave more of what is then
        // the only copy unwritten than necessary.
        Ok(if shared || self.args.copy_policy.moving {
            writer.without_page_cache()
        } else {
            writer
        })
    }
    fn download_digests(&self, metadata: &Metadata, expected: Option<&Digest>) -> Vec<Digest> {
        let mut digests = expected.cloned().into_iter().collect::<Vec<_>>();
        if self.args.hashing.transfer_integrity {
            if let Some(value) = &metadata.hash {
                let digest = Digest {
                    algorithm: metadata.hash_algorithm,
                    value: value.clone(),
                };
                if !digests.contains(&digest) {
                    digests.push(digest);
                }
            }
        }
        digests
    }
    /// Check the existing file at `path` against `expected`, and say what
    /// was checked: the file as it was before it was read, and the digest.
    async fn verify_expected_local(
        &self,
        root: &Root,
        path: &RelativePath,
        expected: Option<&Digest>,
    ) -> Result<Option<Hashed>> {
        let Some(expected) = expected.cloned() else {
            return Ok(None);
        };
        let mut file = root.open_regular_read(path)?;
        let state = FileState::of(&file.metadata()?);
        let digest = expected.clone();
        tokio::task::spawn_blocking(move || {
            expected.verify_reader(
                &mut file,
                &mut crate::hashing::verification_buffer(state.len),
            )
        })
        .await??;
        Ok(Some(Hashed {
            state,
            digests: vec![ComparisonDigest::from(digest)],
        }))
    }
    /// Publish the downloaded `partial` at `path`: replacing exactly the
    /// file `replaces` names, as it was, when there is one, and otherwise
    /// as the existing-file policy says.
    fn publish_download(
        &self,
        root: &Root,
        partial: &RelativePath,
        path: &RelativePath,
        identity: (u64, u64),
        replaces: Option<MatchedFile>,
    ) -> Result<()> {
        match replaces {
            Some(file) => root.replace_regular_if_same(
                partial,
                path,
                identity,
                file.dev,
                file.ino,
                Some(file.ctime),
            ),
            None if self.args.ignore_existing
                || self.args.native.target_existence == Existence::New
                || self.args.protects_existing_contents() =>
            {
                root.publish_new_regular(partial, path, identity)
            }
            None => root.rename_regular_if_same(partial, path, identity),
        }
    }
    async fn verify_expected_remote(
        self: &Arc<Self>,
        object: &Object,
        expected: Option<&Digest>,
    ) -> Result<()> {
        if let Some(expected) = expected {
            if object.kind() != ObjectKind::File {
                bail!(CopyProblem::Conflict(
                    "an expected hash requires a regular file".into()
                ));
            }
            let actual = self.remote_hash_as(object, expected.algorithm).await?;
            if actual != expected.value {
                bail!(CopyProblem::Conflict(
                    "remote object does not match expected hash".into()
                ));
            }
        }
        Ok(())
    }
    async fn download_single(
        self: &Arc<Self>,
        object: &Object,
        root: &Arc<Root>,
        path: &RelativePath,
        validation: (&Metadata, Option<&Digest>, crate::mapping::Metadata),
        (replaced, replaces): (Option<crate::fsops::Replaced>, Option<MatchedFile>),
        body: SingleBody,
    ) -> Result<Option<u64>> {
        let (metadata, expected_hash, explicit) = validation;
        let path_buf = path.to_path_buf();
        let label = path_buf
            .to_str()
            .context("S3 download placement requires UTF-8")?;
        let parent = label.rsplit_once('/').map_or("", |(p, _)| p);
        let mut random = [0u8; 16];
        getrandom::fill(&mut random)?;
        let partial = RelativePath::new(
            local::join(parent, &super::prune::partial_name(&random)).as_bytes(),
        )?;
        let digests = self.download_digests(metadata, expected_hash);
        let algorithm = digests.first().map(|d| d.algorithm);
        // Collecting a small object in memory first avoids a per-file
        // Writer task and skips creating a partial if a GET or digest fails.
        if object.size <= INLINE_DOWNLOAD {
            let mut chunks = Vec::new();
            let compared = matches!(body, SingleBody::Compared(..));
            let hash = match body {
                SingleBody::Compared(body, slot) => {
                    // Hold the GET's request slot through bandwidth pacing,
                    // just as for a separate download. Its bytes count once.
                    self.pace(object.size).await?;
                    drop(slot);
                    self.progress.add_bytes(object.size);
                    let hash = algorithm
                        .map(|a| Digest::hash_bytes(a, &body.bytes).value)
                        .unwrap_or_default();
                    chunks.push(bytes::Bytes::from_owner(body));
                    hash
                }
                SingleBody::Request(None, _) if object.size == 0 => algorithm
                    .map(|a| Digest::hash_bytes(a, &[]).value)
                    .unwrap_or_default(),
                SingleBody::Request(initial, initial_slot) => {
                    self.download_fast_range_into(
                        object,
                        fast::DownloadSink::Memory(&mut chunks),
                        0,
                        object.size,
                        initial,
                        initial_slot,
                        algorithm.map(|algorithm| (algorithm.into(), object.size)),
                        None,
                        None,
                        None,
                    )
                    .await?
                    .0
                }
            };
            if digests
                .first()
                .is_some_and(|expected| expected.value != hash)
            {
                bail!("download checksum mismatch");
            }
            for expected in digests.into_iter().skip(1) {
                let mut hasher = expected.algorithm.hasher();
                for chunk in &chunks {
                    hasher.update(chunk);
                }
                expected.verify(&hasher.finalize())?;
            }
            self.check_cancelled()?;
            // One kept from a comparison holds space that others need until it is
            // written. Without that, their contents are fetched twice.
            let arrived = (!compared).then(|| self.tuning.requests.arrived());
            let _arrived = arrived.flatten();
            let size = object.size;
            let file = new_files::NewFile {
                engine: self.clone(),
                root: root.clone(),
                path: path.clone(),
                is_new: replaced.is_none() && replaces.is_none(),
                chunks,
                size,
                metadata: metadata.clone(),
                replaced,
                explicit,
            };
            file.place(partial, replaces).await?;
            return Ok(Some(size));
        }
        let SingleBody::Request(initial, initial_slot) = body else {
            unreachable!("only inline downloads retain a comparison body");
        };
        let turn = self.turn_with_fewer(FEW_THREADS, root).await?;
        let apart = turn.is_some();
        let (engine, beneath, size) = (self.clone(), root.clone(), object.size);
        let create = move || -> Result<_> {
            let _turn = turn;
            engine.check_cancelled()?;
            let file = Arc::new(beneath.create_file(&partial, 0o600)?);
            let m = file.metadata()?;
            let cleanup = PartialCleanup::new(&beneath, partial, (m.dev(), m.ino()));
            let staged = Staged { file, cleanup };
            if engine.args.sparse {
                staged.file.set_len(size)?;
            }
            #[cfg(debug_assertions)]
            crate::fsops::test_race_barrier(
                "SYQ_TEST_S3_CREATED_READY_FILE",
                "SYQ_TEST_S3_CREATED_CONTINUE_FILE",
                "creation of a temporary file",
            )?;
            Ok(staged)
        };
        // A copy that is cancelled waits for this as well once it has begun. When the
        // copy ends, directories get their permissions back, and then the file could
        // not be removed any more.
        let staged = match apart {
            true => tokio::task::spawn_blocking(create).await??,
            false => create()?,
        };
        let output =
            self.download_writer(staged.file.clone(), object.size, None, digests.len() > 1)?;
        let copied = self
            .download_fast_range(
                object,
                &output,
                0,
                object.size,
                initial,
                initial_slot,
                algorithm,
                None,
            )
            .await;
        let flushed = output.finish().await;
        let hash = copied?;
        flushed?;
        if digests
            .first()
            .is_some_and(|expected| expected.value != hash)
        {
            bail!("download checksum mismatch");
        }
        // If the caller requires a second algorithm, reread only for that
        // distinct requirement, never rehash the same digest twice.
        for expected in digests.into_iter().skip(1) {
            let f = staged.file.clone();
            let size = object.size;
            tokio::task::spawn_blocking(move || {
                expected.verify_reader(&mut &*f, &mut crate::hashing::verification_buffer(size))
            })
            .await??;
        }
        let (engine, root, path) = (self.clone(), root.clone(), path.clone());
        let metadata = metadata.clone();
        // A network filesystem can take long for each step, and for closing the file.
        // As many threads for requests as there are turns get that done as fast
        // themselves. Elsewhere the steps are short, and only take more processor time
        // on more threads.
        let turn = self.turn_with_fewer(LOOKUPS, &root).await?;
        let apart = turn.is_some();
        let check = move || -> Result<_> {
            // Whatever happens, the file is closed first, then removed if it did not get
            // its name, and then the turn ends. NFS only renames a file that is open.
            let _turn = turn;
            let (staged, output) = (staged, output);
            engine.check_cancelled()?;
            crate::fsops::check_destination_writes(&staged.file, &path_buf)?;
            let publish = move || -> Result<()> {
                let (staged, _output) = (staged, output);
                let shared = || {
                    let cache = &engine.file_permissions;
                    local::CreationPermissions::shared_for_file(cache, &root, &path)
                };
                local::apply_file_metadata(
                    &staged.file,
                    &metadata,
                    &engine.args,
                    replaced,
                    explicit,
                    shared,
                )?;
                let PartialCleanup {
                    path: partial,
                    identity,
                    ..
                } = &staged.cleanup;
                engine.publish_download(&root, partial, &path, *identity, replaces)?;
                staged.cleanup.disarm();
                Ok(())
            };
            if apart {
                publish()?;
                return Ok(None);
            }
            Ok(Some(publish))
        };
        if let Some(publish) = tokio::task::spawn_blocking(check).await?? {
            publish()?;
        }
        Ok(Some(object.size))
    }
    /// The record of a download, and what an earlier run left there. It goes by
    /// the directory of the file, and there is none before that exists. The
    /// earlier run had another root if it had to create that directory.
    fn open_download_state(
        &self,
        root: &Root,
        key: &str,
        path: &RelativePath,
    ) -> Result<Option<(State, Option<DownloadState>)>> {
        let (parent, name) = path.leaf()?;
        let (parent, name) = (std::str::from_utf8(parent)?, std::str::from_utf8(name)?);
        let open = |dev: u64, ino: u64, path: &str| -> Result<(State, Option<DownloadState>)> {
            let extra = format!("download:{dev}:{ino}:{path}");
            let state = State::open_or_put_off(&self.identity(key, &extra))?;
            let mut saved: Option<DownloadState> = state.load()?;
            if let Some(DownloadState { partial, .. }) = &mut saved {
                *partial = local::join(parent, partial.rsplit('/').next().unwrap_or_default());
            }
            Ok((state, saved))
        };
        let above = root.identity();
        if parent.is_empty() {
            return open(above.dev, above.ino, name).map(Some);
        }
        let directory = pruning::metadata_optional(root, &RelativePath::new(parent.as_bytes())?)?;
        let Some(directory) = directory.filter(|m| m.is_dir()) else {
            return Ok(None);
        };
        let found = open(directory.dev, directory.ino, name)?;
        if found.1.is_some() {
            return Ok(Some(found));
        }
        // 0.12 named a record by the root and the path below it. Go on with one
        // whose partial file is still there.
        let (state, saved) = open(above.dev, above.ino, &local::join(parent, name))?;
        if let Some(old) = &saved {
            let partial = RelativePath::new(old.partial.as_bytes())?;
            let partial = pruning::metadata_optional(root, &partial)?;
            if partial.is_some_and(|m| (m.dev, m.ino) == (old.dev, old.ino)) {
                return Ok(Some((state, saved)));
            }
            state.clear()?;
        }
        Ok(Some(found))
    }
    fn new_download_state(
        &self,
        root: &Root,
        path: &str,
        object: &Object,
        part_size: u64,
        state: &State,
        save: bool,
    ) -> Result<(DownloadState, File)> {
        let parent = path.rsplit_once('/').map_or("", |(p, _)| p);
        let mut random = [0u8; 16];
        getrandom::fill(&mut random)?;
        let partial = local::join(parent, &super::prune::partial_name(&random));
        let file = root.create_file(&RelativePath::new(partial.as_bytes())?, 0o600)?;
        let m = file.metadata()?;
        crate::rooted::note_created_owner(m.dev(), m.uid());
        let record = DownloadState {
            schema: 2,
            etag: object.etag.clone(),
            version: object.version.clone(),
            size: object.size,
            part_size,
            partial,
            dev: m.dev(),
            ino: m.ino(),
            parts: BTreeMap::new(),
            hash_algorithm: self.args.hashing.algorithm,
            part_key: Key::random(),
        };
        if let Err(error) = file.set_len(object.size) {
            let _ = remove_partial(root, &record);
            return Err(error.into());
        }
        if save && !state.is_put_off() {
            state.save(&record)?;
        }
        Ok((record, file))
    }

    /// A relay uses this client to check the destination. Naming an older
    /// version could verify bytes that are no longer there. Read the current
    /// object and still check the answer against the planned version and ETag.
    fn get_version<'a>(&self, object: &'a Object) -> Option<&'a str> {
        if self.options.route.is_relay() {
            None
        } else {
            object.version.as_deref()
        }
    }

    async fn get_pinned_body(
        &self,
        object: &Object,
        attempt: u32,
        answered: &mut bool,
        retry_delay: &mut Option<Duration>,
        unanswerable: &mut bool,
    ) -> Result<ByteStream> {
        let get = self
            .source_version
            .request(self.get_version(object), |version| {
                self.client
                    .get_object()
                    .bucket(&self.options.bucket)
                    .key(&object.key)
                    .set_version_id(version)
                    .customize()
                    .config_override(client::without_sdk_retries())
                    .send()
            });
        let response = client::whole_object(object.size, get).await.map_err(|e| {
            if retryable(&e) {
                *retry_delay = Some(super::retry::error_delay(attempt, &e));
                client::get_error(e)
            } else if client::archived(&e) {
                client::Archived.into()
            } else if super::retry::permanent(&e) {
                *unanswerable = true;
                client::get_error(e)
            } else {
                client::get_error(e).context(Permanent("object request refused".into()))
            }
        })?;
        client::check_planned_version(
            &object.key,
            self.options.source_version.as_deref(),
            object.version.as_deref(),
            response.version_id(),
        )
        .map_err(|error| Permanent(error.to_string()))?;
        *answered = true;
        if response.content_length() != Some(object.size as i64)
            || response.content_range().is_some()
            || response.e_tag() != Some(object.etag.as_str())
        {
            return Err(Permanent("S3 response length, range, or ETag differs".into()).into());
        }
        Ok(response.body)
    }
    async fn get_small(
        &self,
        object: &Object,
        mut initial: Option<ByteStream>,
        initial_slot: Option<super::tuning::Permit>,
    ) -> Result<Vec<u8>> {
        let mut slot = match initial_slot {
            Some(slot) => slot,
            None => self.tuning.requests.acquire().await,
        };
        let mut attempt = 0;
        loop {
            self.check_cancelled()?;
            let mut answered = initial.is_some();
            let mut retry_delay = None;
            let mut unanswerable = false;
            let result: Result<Vec<u8>> = async {
                let mut body = match initial.take() {
                    Some(body) => body,
                    None => {
                        slot.run(self.get_pinned_body(
                            object,
                            attempt,
                            &mut answered,
                            &mut retry_delay,
                            &mut unanswerable,
                        ))
                        .await?
                    }
                };
                let mut bytes = Vec::with_capacity(object.size as usize);
                while let Some(chunk) = next_body_chunk(&mut body).await? {
                    if chunk.len() as u64 > object.size.saturating_sub(bytes.len() as u64) {
                        return Err(Permanent("S3 response length differs".into()).into());
                    }
                    bytes.extend_from_slice(&chunk);
                }
                if bytes.len() as u64 != object.size {
                    bail!("S3 response length differs");
                }
                Ok(bytes)
            }
            .await;
            match result {
                Ok(bytes) => {
                    slot.completed(bytes.len() as u64);
                    self.outage.responded();
                    return Ok(bytes);
                }
                Err(e)
                    if attempt < self.options.retries && !unanswerable && !fast::permanent(&e) =>
                {
                    self.back_off(
                        &slot,
                        retry_delay.unwrap_or_else(|| super::retry::delay(attempt, false)),
                    )
                    .await;
                    attempt += 1;
                }
                Err(e) => {
                    if !unanswerable {
                        self.outage.failed(!answered && !fast::permanent(&e));
                    }
                    return Err(e);
                }
            }
        }
    }
    /// Never queue a comparison for memory. When busy, stream the
    /// comparison and get the object again only if it differs.
    fn comparison_space(
        &self,
        size: u64,
        retain: bool,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        // A move removes the source after copying. Keep its second,
        // conditional GET so it can still catch a replacement.
        if !retain
            || self.args.copy_policy.moving
            || size > INLINE_DOWNLOAD
            || self.args.dry_run
            || self.args.protects_existing_contents()
        {
            return None;
        }
        self.comparison_buffers
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(COMPARISON_BYTES)))
            .clone()
            .try_acquire_many_owned(size as u32)
            .ok()
    }

    /// Compare the existing file at `path` with `object` by their hashes,
    /// and return its digest if they match, with the file as it was before
    /// it was read. For a mismatch, return the body if we kept it.
    async fn verify_download(
        self: &Arc<Self>,
        root: &Root,
        path: &RelativePath,
        object: &Object,
        existing: &crate::rooted::RootMetadata,
        same_time: bool,
    ) -> Result<DownloadCheck> {
        let file = root.open_regular_read(path)?;
        let remember = !same_time && self.can_remember()(&file, existing);
        let state = FileState::of(&file.metadata()?);
        let stored = self.stored_comparison_hash(object);
        let requested = self.args.hashing.algorithm;
        let algorithm = stored.map_or(ComparisonAlgorithm::Hash(requested), |(algorithm, _)| {
            algorithm
        });
        let expected =
            tokio::task::spawn_blocking(move || local::hash_file_as(file, algorithm)).await??;
        let (actual, body) = if let Some((_, hash)) = stored {
            (hash.to_owned(), None)
        } else {
            // Different times suggest an update. Always compare hashes.
            self.read_for_hash(object, requested, !same_time, None)
                .await?
        };
        if !actual.eq_ignore_ascii_case(&expected) {
            return Ok(DownloadCheck::Different(body));
        }
        // A body that was kept counts here, or else when it is copied.
        if body.is_some() {
            self.pace(object.size).await?;
        }
        let hashed = Hashed {
            state,
            digests: vec![ComparisonDigest {
                algorithm,
                value: expected.to_ascii_lowercase(),
            }],
        };
        Ok(DownloadCheck::Matched(
            hashed,
            MatchBasis::digest(algorithm, stored.is_some()),
            remember,
        ))
    }
    /// Replace the existing file at `path`, found unchanged, with a copy of
    /// itself that gets `metadata`, without downloading anything: the receiver cannot change that file's metadata
    /// in place (`fsops::vouch`). Before anything is copied, the file is
    /// checked, in one read, against every hash known for the object (those
    /// `checked` matched, a stored one, an expected one), so bytes that are
    /// not the object's are never copied anywhere. Those `checked` matched
    /// are not computed again while the file keeps the identity, size and
    /// times it had before they were. Its size and times must then hold through the copy,
    /// cloned where the filesystem can. It replaces only the file it was
    /// copied from. Having changed nothing, it says why the object is to be
    /// downloaded instead: the file does not match a hash, or the staging
    /// file would let someone read its bytes whom the file does not
    /// (`fsops::SeedAccess`).
    async fn replace_from_local(
        &self,
        root: &Arc<Root>,
        path: &RelativePath,
        object: &Object,
        (metadata, expected_hash, explicit): (&Metadata, Option<&Digest>, crate::mapping::Metadata),
        checked: Option<Hashed>,
    ) -> Result<LocalReplacement> {
        let existing = Arc::new(root.open_regular_read(path)?);
        let before = existing.metadata()?;
        let target = String::from_utf8_lossy(&path.to_bytes()).into_owned();
        let mut digests: Vec<ComparisonDigest> = checked
            .as_ref()
            .map(|checked| checked.digests.clone())
            .unwrap_or_default();
        if let Some((algorithm, value)) = self.stored_comparison_hash(object) {
            digests.push(ComparisonDigest {
                algorithm,
                value: value.to_ascii_lowercase(),
            });
        }
        digests.extend(
            self.download_digests(metadata, expected_hash)
                .into_iter()
                .map(ComparisonDigest::from),
        );
        digests.dedup();
        if let Some(checked) = checked.filter(|checked| checked.state == FileState::of(&before)) {
            digests.retain(|digest| !checked.covers(digest));
        }
        if !digests.is_empty() {
            let file = existing.clone();
            let matches =
                tokio::task::spawn_blocking(move || holds_digests(&file, &digests)).await??;
            if !matches {
                anyhow::ensure!(
                    !self.args.protects_existing_contents(),
                    CopyProblem::Conflict(format!(
                        "destination contents differ: {target} (--if-exists=error-if-different)"
                    ))
                );
                return Ok(LocalReplacement::Differs);
            }
        }
        let parent = target.rsplit_once('/').map_or("", |(parent, _)| parent);
        let mut random = [0u8; 16];
        getrandom::fill(&mut random)?;
        let partial = local::join(parent, &super::prune::partial_name(&random));
        let partial_path = RelativePath::new(partial.as_bytes())?;
        let staged = Arc::new(root.create_file(&partial_path, 0o600)?);
        let created = staged.metadata()?;
        let cleanup =
            PartialCleanup::new(root, partial_path.clone(), (created.dev(), created.ino()));
        if !crate::fsops::SeedAccess::new(&staged).admits(&existing) {
            return Ok(LocalReplacement::Download(MatchedFile {
                dev: before.dev(),
                ino: before.ino(),
                ctime: (before.ctime(), before.ctime_nsec() as u32),
                replaced: crate::fsops::Replaced::from(&before),
            }));
        }
        let (donor, output, size) = (existing.clone(), staged.clone(), before.len());
        let sparse = self.args.sparse;
        tokio::task::spawn_blocking(move || {
            #[cfg(debug_assertions)]
            crate::fsops::test_race_barrier(
                "SYQ_TEST_S3_LOCAL_COPY_READY_FILE",
                "SYQ_TEST_S3_LOCAL_COPY_CONTINUE_FILE",
                "copy of a file at the destination",
            )?;
            if sparse {
                output.set_len(size)?;
                crate::fsops::copy_donor_range(&donor, &output, (0, size), false)?;
                Ok(())
            } else {
                crate::fsops::copy_from_donor(&donor, &output, size)
            }
        })
        .await??;
        let after = existing.metadata()?;
        anyhow::ensure!(
            (
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec()
            ) == (
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec()
            ),
            "{} changed while it was copied",
            target
        );
        anyhow::ensure!(
            staged.metadata()?.len() == object.size,
            "{} no longer has the source's size",
            target
        );
        let label = std::path::PathBuf::from(&target);
        let writer = staged.clone();
        tokio::task::spawn_blocking(move || {
            crate::fsops::check_destination_writes(&writer, &label)
        })
        .await??;
        // The copy takes the mode of the file it replaces, as that file is
        // when replaced: its change time is checked then.
        let replaced = Some(crate::fsops::Replaced::from(&before));
        local::apply_file_metadata(&staged, metadata, &self.args, replaced, explicit, || {
            local::CreationPermissions::shared_for_file(&self.file_permissions, root, path)
        })?;
        let published = staged.metadata()?;
        root.replace_regular_if_same(
            &partial_path,
            path,
            (published.dev(), published.ino()),
            before.dev(),
            before.ino(),
            Some((before.ctime(), before.ctime_nsec() as u32)),
        )?;
        cleanup.disarm();
        self.progress.add_bytes(object.size);
        Ok(LocalReplacement::Done(object.size))
    }

    /// Whether comparisons may use a full-object checksum S3 reports for an
    /// object without a stored syq hash. S3-compatible services need not check
    /// such a checksum against the bytes they store, so only the default
    /// quick-check, which already trusts size and timestamp, relies on one.
    /// `--compare hash` and `--if-exists=error-if-different` read the object instead.
    fn uses_provider_checksums(&self) -> bool {
        self.authorization.is_none()
            && !self.args.ignore_existing
            && !self.args.checksum
            && self.args.copy_policy.compare != crate::cli::CopyCompare::Size
            && !self.args.protects_existing_contents()
    }

    fn stored_comparison_hash<'a>(
        &self,
        object: &'a Object,
    ) -> Option<(ComparisonAlgorithm, &'a str)> {
        // Explicit --compare hash selects the comparison algorithm. Automatic comparisons
        // can reuse any supported stored whole-file hash.
        if let Some(metadata) = object.metadata.as_ref() {
            if let Some(hash) = metadata.hash.as_deref() {
                if !self.args.checksum || metadata.hash_algorithm == self.args.hashing.algorithm {
                    return Some((ComparisonAlgorithm::Hash(metadata.hash_algorithm), hash));
                }
            }
        }
        if !self.uses_provider_checksums() {
            return None;
        }
        let checksums = &object.checksums;
        checksums
            .crc64_nvme
            .as_deref()
            .map(|crc64| (ComparisonAlgorithm::Crc64Nvme, crc64))
            .or_else(|| {
                checksums
                    .sha256
                    .as_deref()
                    .map(|sha256| (ComparisonAlgorithm::Hash(HashAlgorithm::Sha256), sha256))
            })
            .or_else(|| {
                // Where the ETag is something else, no file matches it, and is
                // copied as without it.
                let md5 = checksums.md5.as_deref()?;
                Some((ComparisonAlgorithm::Hash(HashAlgorithm::Md5), md5))
            })
    }
    async fn remote_hash_as(
        self: &Arc<Self>,
        object: &Object,
        algorithm: HashAlgorithm,
    ) -> Result<String> {
        Ok(self.read_for_hash(object, algorithm, false, None).await?.0)
    }

    /// Hash `object`, whose whole body may be on its way already as `initial`.
    async fn read_for_hash(
        self: &Arc<Self>,
        object: &Object,
        algorithm: HashAlgorithm,
        retain: bool,
        initial: Option<(ByteStream, super::tuning::Permit)>,
    ) -> Result<(String, Option<SingleBody>)> {
        // The hash of any range that starts at a whole MiB fits in the tree.
        let range = self.part_size(object.size).next_multiple_of(1 << 20);
        let at_once = self.part_workers().min(self.tuning.request_capacity());
        if initial.is_none()
            && algorithm == HashAlgorithm::Blake3
            && object.size > range
            && at_once > 1
        {
            return Ok((self.blake3_in_ranges(object, range).await?, None));
        }
        let (mut initial, mut slot) = match initial {
            Some((body, slot)) => (Some(body), slot),
            None => (None, self.tuning.requests.acquire().await),
        };
        let mut attempt = 0;
        loop {
            self.check_cancelled()?;
            let mut answered = initial.is_some();
            let mut retry_delay = None;
            let mut unanswerable = false;
            let result: Result<(String, Option<ComparedBody>)> = async {
                let mut body = match initial.take() {
                    Some(body) => body,
                    None => {
                        slot.run(self.get_pinned_body(
                            object,
                            attempt,
                            &mut answered,
                            &mut retry_delay,
                            &mut unanswerable,
                        ))
                        .await?
                    }
                };
                // Only reserve memory once the pinned response has arrived.
                // A failed attempt drops its bytes before the retry.
                let mut saved =
                    self.comparison_space(object.size, retain)
                        .map(|space| ComparedBody {
                            bytes: Vec::with_capacity(object.size as usize),
                            _space: space,
                        });
                let mut hash = algorithm.hasher();
                let mut n = 0u64;
                while let Some(chunk) = next_body_chunk(&mut body).await? {
                    if chunk.len() as u64 > object.size.saturating_sub(n) {
                        return Err(Permanent(
                            "S3 response was truncated or exceeded its advertised size".into(),
                        )
                        .into());
                    }
                    hash.update(&chunk);
                    match &mut saved {
                        // Counts once it is known what becomes of it.
                        Some(saved) => saved.bytes.extend_from_slice(&chunk),
                        None => self.pace(chunk.len() as u64).await?,
                    }
                    n += chunk.len() as u64;
                }
                if n != object.size {
                    bail!("S3 response was truncated or exceeded its advertised size");
                }
                Ok((Digest::from_hash(algorithm, &hash.finalize()).value, saved))
            }
            .await;
            match result {
                Ok((digest, saved)) => {
                    slot.completed(object.size);
                    self.outage.responded();
                    return Ok((digest, saved.map(|body| SingleBody::Compared(body, slot))));
                }
                Err(e)
                    if attempt < self.options.retries && !unanswerable && !fast::permanent(&e) =>
                {
                    self.back_off(
                        &slot,
                        retry_delay.unwrap_or_else(|| super::retry::delay(attempt, false)),
                    )
                    .await;
                    attempt += 1;
                }
                Err(e) => {
                    if !unanswerable {
                        self.outage.failed(!answered && !fast::permanent(&e));
                    }
                    return Err(e);
                }
            }
        }
    }

    /// The hash of an object whose ranges are read side by side, as in a
    /// download, so that neither one connection nor one processor sets the
    /// pace.
    async fn blake3_in_ranges(self: &Arc<Self>, object: &Object, range: u64) -> Result<String> {
        let (size, object) = (object.size, Arc::new(object.clone()));
        let siblings = Arc::new(fast::Siblings::default());
        let mut subtrees: Vec<_> = stream::iter(0..size.div_ceil(range))
            .take_while(|_| std::future::ready(!siblings.failed.load(Relaxed)))
            .map(|index| {
                let offset = index * range;
                let (engine, object, siblings) = (self.clone(), object.clone(), siblings.clone());
                async move {
                    // On more than one executor thread, and aborted with the
                    // comparison.
                    let mut task = tokio::task::JoinSet::new();
                    task.spawn(async move {
                        let length = range.min(size - offset);
                        let mut tree = subtrees::Part::new(offset, length);
                        engine
                            .download_fast_range_into(
                                &object,
                                fast::DownloadSink::Nowhere,
                                offset,
                                length,
                                None,
                                None,
                                None,
                                Some(&mut tree),
                                None,
                                Some(&siblings),
                            )
                            .await?;
                        Ok::<_, anyhow::Error>(tree.finish())
                    });
                    task.join_next().await.expect("one range")?
                }
            })
            .buffer_unordered(self.part_workers())
            // The range that failed reports why.
            .filter(|result| {
                let stopped = matches!(result, Err(error) if error.is::<fast::Stopped>());
                std::future::ready(!stopped)
            })
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .flatten()
            .collect();
        subtrees.sort_unstable_by_key(|subtree| subtree.offset);
        let hash = subtrees::merge(&subtrees, size);
        Ok(Digest::from_hash(HashAlgorithm::Blake3, &hash).value)
    }
}
async fn next_body_chunk(body: &mut ByteStream) -> Result<Option<bytes::Bytes>> {
    Ok(client::body_read(body.next()).await?.transpose()?)
}
/// The source object is not the size the copy planned it with. An object
/// whose size was a mapping's word for it is looked up and copied as it is
/// now ([`Engine::copy_object`]); any other fails with this.
#[derive(Debug)]
struct Resized(String);
impl std::fmt::Display for Resized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Resized {}

/// Only offer a retry when we can identify the failure. A counted error
/// and its operation record must agree, including for a bodyless response.
pub(super) fn failure_details(error: &anyhow::Error) -> Option<client::FailureClassification> {
    if super::state::blocked(error) {
        return Some(("conflict", "no", None));
    }
    if let Some(request) = error.downcast_ref::<client::RequestFailure>() {
        return Some(request.classification);
    }
    // The direct writer reads through ByteStream::into_async_read, which
    // wraps the same network failure in io::Error.
    use aws_smithy_types::byte_stream::error::Error as StreamError;
    if error.is::<client::BodyStalled>()
        || error.is::<StreamError>()
        || error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .is_some_and(|inner| inner.is::<StreamError>())
    {
        return Some(("transport", "yes", None));
    }
    if error.is::<Disappeared>() {
        return Some(("io", "unknown", Some("not_found")));
    }
    if error.is::<client::Archived>() {
        return Some(("transport", "no", None));
    }
    // A changed ETag or range prevents continuing this download. A fresh
    // run can inspect the object again.
    if error.is::<Permanent>() {
        return Some(("transport", "unknown", None));
    }
    let (class, os_kind) = crate::transfer::copy_error_details(error);
    class.map(|class| {
        let retry = if matches!(class, "conflict" | "usage") {
            "no"
        } else {
            "unknown"
        };
        (class, retry, os_kind)
    })
}

/// A copy inside one service found no object at its source key.
#[derive(Debug)]
struct Disappeared;
impl std::fmt::Display for Disappeared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("S3 copy source disappeared")
    }
}
impl std::error::Error for Disappeared {}

#[derive(Debug)]
struct Permanent(String);
impl std::fmt::Display for Permanent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Permanent {}
/// The upload loops replace SDK retries, so they must recognize the same
/// throttling and transient conditions: dispatch failures without a response,
/// retryable statuses, and the error codes S3 can send with other statuses,
/// such as `RequestTimeout` with HTTP 400. A failure without a response is
/// retried unless resending cannot help (see [`super::retry::permanent`]).
pub(super) fn retryable<E: aws_sdk_s3::error::ProvideErrorMetadata>(
    error: &aws_sdk_s3::error::SdkError<
        E,
        aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >,
) -> bool {
    use aws_runtime::retries::classifiers::{THROTTLING_ERRORS, TRANSIENT_ERRORS};
    error.raw_response().map_or_else(
        || !super::retry::permanent(error),
        |r| super::outage::transient_status(r.status().as_u16()),
    ) || error
        .as_service_error()
        .and_then(|e| e.code())
        .is_some_and(|code| THROTTLING_ERRORS.contains(&code) || TRANSIENT_ERRORS.contains(&code))
}
/// Open `source` for its upload, as the hashing read would have.
async fn open_source(
    source: &Source,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Payload> {
    let source = source.clone();
    tokio::task::spawn_blocking(move || {
        let file = source.open()?;
        anyhow::Ok(Payload::File(super::file_body::Opened::new(
            source, file, permit,
        )))
    })
    .await?
}
/// Files that are [read again](Attempts::next) can take so much memory beside the usual buffers.
/// A file takes its share while its request holds a slot, and until it is sent.
static READ_AGAIN: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64 << 20);

/// What the attempts at an upload send.
struct Attempts {
    payload: std::sync::Mutex<Option<Payload>>,
    /// The first one takes the file along, if that is in memory. So it only stays there until it
    /// is sent, and not until the service has answered.
    releases: bool,
}
impl Attempts {
    /// Uploads that make room for others while they wait must not keep their files, or the
    /// others would find no memory. They are rarely sent again.
    fn new(payload: Option<Payload>, makes_room: bool) -> Self {
        let in_memory = matches!(payload, Some(Payload::Held(_)));
        Self {
            payload: std::sync::Mutex::new(payload),
            releases: makes_room && in_memory,
        }
    }
    fn look(&self) -> Option<Payload> {
        self.payload.lock().unwrap().clone()
    }
    /// For the next attempt. One after the first reads a file that has left memory again, and
    /// makes sure that it still has the contents whose hash is stored with it.
    async fn next(&self, source: &Source, metadata: &Metadata) -> Result<Payload> {
        if !self.releases {
            return request_payload(self.look().as_ref(), source).await;
        }
        if let Some(payload) = self.payload.lock().unwrap().take() {
            return Ok(payload);
        }
        let (source, stored) = (source.clone(), metadata.clone());
        let size = super::file_body::held_size(source.meta.len);
        let room = READ_AGAIN.acquire_many(size).await?;
        tokio::task::spawn_blocking(move || {
            let file = source.open()?;
            let held = super::file_body::Held::read(&file, source.meta.len, room)?;
            source.check(&file)?;
            let whole = stored.hash_algorithm;
            let hashes = upload_hashes::bytes(held.chunks(), Algorithm::None, whole, None);
            match stored.hash {
                Some(stored) if stored != hashes.whole => Err(source.changed()),
                _ => Ok(Payload::Held(held)),
            }
        })
        .await?
    }
}
/// An unretained file is open only while its request holds a slot, or one of
/// `PART_CHECKS` reads it.
async fn request_payload(payload: Option<&Payload>, source: &Source) -> Result<Payload> {
    match payload {
        Some(payload) => Ok(payload.clone()),
        None => open_source(source, None).await,
    }
}
/// The body sending `length` bytes of the payload from `offset`.
fn upload_body(payload: &Payload, offset: u64, length: u64, hash: Option<SentSum>) -> ByteStream {
    ByteStream::new(match payload {
        Payload::Held(held) => {
            assert_eq!((offset, length), (0, held.size()));
            held.body()
        }
        Payload::File(opened) => super::file_body::body(opened, offset, length, hash),
    })
}
/// Identifies an upload of a file that was not read before. Each of its
/// recorded parts has a hash of its own.
fn unread_identity(size: u64, part_size: u64) -> String {
    format!("unread:{size}:{part_size}")
}
fn is_unread(identity: &str) -> bool {
    identity.starts_with("unread:")
}
fn upload_identity(
    algorithm: Algorithm,
    size: u64,
    part_size: u64,
    checksums: &[String],
    metadata: &Metadata,
) -> String {
    let mut hash = blake3::Hasher::new();
    if algorithm == Algorithm::None {
        // Parts carry no request checksums; the stored whole-file hash
        // identifies the contents that the recorded parts were cut from.
        hash.update(b"syq-s3-whole-v1\0");
        hash.update(metadata.hash_algorithm.as_str().as_bytes());
        hash.update(&[0]);
        hash.update(metadata.hash.as_deref().unwrap_or_default().as_bytes());
        hash.update(&[0]);
        hash.update(&size.to_le_bytes());
        hash.update(&part_size.to_le_bytes());
        return format!("whole:{}", hash.finalize().to_hex());
    }
    hash.update(b"syq-s3-native-parts-v1\0");
    hash.update(&[match algorithm {
        Algorithm::Sha256 => 1,
        Algorithm::Md5 => 2,
        Algorithm::None => unreachable!(),
    }]);
    hash.update(&size.to_le_bytes());
    hash.update(&part_size.to_le_bytes());
    for checksum in checksums {
        hash.update(checksum.as_bytes());
        hash.update(&[0]);
    }
    format!("parts:{}", hash.finalize().to_hex())
}

/// Content-MD5 for a destination that requires upload checksums. Only such
/// destinations pay for this separate read of a file not held in memory.
async fn content_md5(
    payload: &Payload,
    offset: u64,
    length: u64,
    go_on: impl Fn() -> Result<()> + Send + 'static,
) -> Result<String> {
    let opened = match payload {
        Payload::Held(held) => {
            assert_eq!((offset, length), (0, held.size()));
            let mut hash = Algorithm::Md5.hasher().unwrap();
            held.chunks().for_each(|chunk| hash.update(chunk));
            return Ok(hash.finish());
        }
        Payload::File(opened) => opened.clone(),
    };
    tokio::task::spawn_blocking(move || opened.md5(offset, length, go_on)).await?
}

/// The most threads seeding a new partial.
const SEED_THREADS: usize = 4;

/// Copy into the new partial `output`, which has its length already, the parts
/// of an earlier run's partial `donor` that its record vouches for, and return
/// the sum of each kept part for the new record. The donor is only a hint: each
/// part is hashed as the new partial now holds it, in bounded pieces, and one
/// that does not match its record is not kept, so that a download overwrites
/// it. The donor is cloned where the filesystem can, and its parts are
/// otherwise copied in the kernel or through a bounded buffer. A few threads
/// share the parts, as the parallel downloads that checked them in place used
/// to. It ends early when `check` fails.
pub(crate) fn seed_download_parts(
    donor: &File,
    output: &File,
    (size, part_size): (u64, u64),
    parts: &BTreeMap<u64, String>,
    (recorded, new): (PartCheck, PartCheck),
    sparse: bool,
    check: &(impl Fn() -> Result<()> + Sync),
) -> Result<Vec<(u64, String)>> {
    #[cfg(debug_assertions)]
    if let Some(fault) = std::env::var_os("SYQ_TEST_FAIL_DOWNLOAD_SEED") {
        if fault == "enospc" {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSPC).into());
        }
        bail!("injected download seeding failure");
    }
    #[cfg(debug_assertions)]
    crate::fsops::test_race_barrier(
        "SYQ_TEST_DOWNLOAD_SEED_READY_FILE",
        "SYQ_TEST_DOWNLOAD_SEED_CONTINUE_FILE",
        "download seeding",
    )?;
    // Not where that may be ZFS, on which `copy_file_range` clones too. Several
    // threads write into `output` soon, and OpenZFS can corrupt its lists of
    // changed blocks when they write into one that was just cloned
    // (openzfs/zfs#19739). Before 2.3.10 and 2.4.5 it can also free blocks twice
    // that were cut out of the donor shortly before (#18853).
    // A dense donor can come from an earlier run without --sparse. The
    // buffered copy scans for zeros while seeding the new, empty file.
    let shares = !sparse && crate::fsops::shares_blocks_safely(output);
    let cloned =
        shares && crate::fsops::clone_donor(donor, output, size.min(donor.metadata()?.len()));
    let parts: Vec<(u64, &String)> = parts
        .iter()
        .map(|(&index, hash)| (index, hash))
        .filter(|(index, _)| index.saturating_mul(part_size) < size)
        .collect();
    let threads = std::thread::available_parallelism()
        .map_or(4, |threads| threads.get())
        .clamp(1, SEED_THREADS)
        .min(parts.len().max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let seed_part = |buffer: &mut [u8], index: u64, hash: &String| -> Result<Option<String>> {
        let offset = index * part_size;
        let length = part_size.min(size - offset);
        if !cloned {
            let range = (offset, offset + length);
            crate::fsops::copy_donor_range(donor, output, range, shares)?;
        }
        let mut sum = recorded.again(hash);
        let mut converted = (!new.keeps(hash, recorded)).then(|| new.sum());
        let mut done = 0;
        while done < length {
            let piece = (length - done).min(buffer.len() as u64) as usize;
            output.read_exact_at(&mut buffer[..piece], offset + done)?;
            sum.update(&buffer[..piece]);
            if let Some(converted) = &mut converted {
                converted.update(&buffer[..piece]);
            }
            done += piece as u64;
        }
        if sum.finish() != *hash {
            return Ok(None);
        }
        Ok(Some(
            converted.map_or_else(|| hash.clone(), PartSum::finish),
        ))
    };
    let mut copied = std::thread::scope(|scope| -> Result<Vec<(u64, String)>> {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| -> Result<Vec<(u64, String)>> {
                    let mut scratch = super::file_body::scratch();
                    let length = scratch.len().min(part_size as usize);
                    let buffer = &mut scratch[..length];
                    let mut kept = Vec::new();
                    while let Some(&(index, hash)) = parts.get(next.fetch_add(1, Relaxed)) {
                        check()?;
                        if let Some(hash) = seed_part(buffer, index, hash)? {
                            kept.push((index, hash));
                        }
                    }
                    Ok(kept)
                })
            })
            .collect();
        let mut copied = Vec::new();
        for worker in workers {
            copied.extend(
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("a seeding thread panicked"))??,
            );
        }
        Ok(copied)
    })?;
    copied.sort_unstable_by_key(|(index, _)| *index);
    Ok(copied)
}
/// How many bytes of an object of `size` the recorded `parts` hold.
fn recorded_bytes(parts: &BTreeMap<u64, String>, size: u64, part_size: u64) -> u64 {
    parts
        .keys()
        .map(|index| {
            let offset = index.saturating_mul(part_size);
            part_size.min(size.saturating_sub(offset))
        })
        .sum()
}

/// Whether `error` says a filesystem, or the account's quota on it, is full.
pub(crate) fn out_of_space(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
            .is_some_and(|code| code == libc::ENOSPC || code == libc::EDQUOT)
    })
}

/// Remove the partial `record` names if its name still leads to the file
/// recorded; anything else there is not this download's, and is left alone.
fn remove_partial(root: &Root, record: &DownloadState) -> Result<()> {
    let path = RelativePath::new(record.partial.as_bytes())?;
    if let Some(m) = root.metadata_optional(&path)? {
        if (m.dev, m.ino) == (record.dev, record.ino) && m.is_file() && m.nlink == 1 {
            root.unlink(&path)?;
        }
    }
    Ok(())
}

/// Whether `file` holds contents with every one of `digests`, hashed in
/// one read however many there are.
fn holds_digests(file: &std::fs::File, digests: &[ComparisonDigest]) -> Result<bool> {
    let mut algorithms: Vec<ComparisonAlgorithm> = Vec::new();
    for digest in digests {
        if !algorithms.contains(&digest.algorithm) {
            algorithms.push(digest.algorithm);
        }
    }
    let mut hashers: Vec<_> = algorithms.iter().map(|a| a.hasher()).collect();
    let mut buffer = super::file_body::scratch();
    let mut offset = 0;
    loop {
        let count = match file.read_at(&mut buffer, offset) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        for hasher in &mut hashers {
            hasher.update(&buffer[..count]);
        }
        offset += count as u64;
    }
    #[cfg(debug_assertions)]
    crate::fsops::record_test_event("SYQ_TEST_LOCAL_HASHES", format_args!("hash {offset}"))?;
    let computed: Vec<ComparisonDigest> = algorithms
        .iter()
        .zip(hashers)
        .map(|(&algorithm, hasher)| ComparisonDigest {
            algorithm,
            value: hasher.finish(),
        })
        .collect();
    Ok(digests.iter().all(|digest| {
        computed.iter().any(|actual| {
            actual.algorithm == digest.algorithm && actual.value.eq_ignore_ascii_case(&digest.value)
        })
    }))
}

/// An existing file found to hold an object's contents, as it was then: a
/// download that replaces it replaces only that file, unchanged.
#[derive(Clone, Copy, Debug)]
struct MatchedFile {
    dev: u64,
    ino: u64,
    ctime: (i64, u32),
    replaced: crate::fsops::Replaced,
}

/// Whether a file is still as it `was`, except that another name of it is gone.
fn lost_a_name(
    was: Option<crate::rooted::RootMetadata>,
    now: Option<crate::rooted::RootMetadata>,
) -> bool {
    let file = |m: crate::rooted::RootMetadata| (m.dev, m.ino, m.len, m.mtime, m.mtime_nsec);
    was.zip(now)
        .is_some_and(|(was, now)| file(was) == file(now) && now.nlink < was.nlink)
}

/// What `replace_from_local` did.
enum LocalReplacement {
    /// It replaced the file, which counts this many bytes as transferred.
    Done(u64),
    /// The file does not hold the object's contents.
    Differs,
    /// The file holds them, but cannot be copied: the object is downloaded
    /// to replace it.
    Download(MatchedFile),
}

/// A file as it was before it was hashed: its identity, size and times.
/// While they hold, its contents are taken to be those hashed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileState {
    identity: (u64, u64),
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileState {
    fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            identity: (metadata.dev(), metadata.ino()),
            len: metadata.len(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

impl From<&crate::rooted::RootMetadata> for FileState {
    fn from(metadata: &crate::rooted::RootMetadata) -> Self {
        Self {
            identity: (metadata.dev, metadata.ino),
            len: metadata.len,
            mtime: (metadata.mtime, metadata.mtime_nsec.into()),
            ctime: (metadata.ctime, metadata.ctime_nsec.into()),
        }
    }
}

/// The digests a file was found to match, and the file as it was before
/// they were computed.
#[derive(Clone, Debug)]
struct Hashed {
    state: FileState,
    digests: Vec<ComparisonDigest>,
}

impl Hashed {
    /// Add what a later check hashed, which counts only if the file was
    /// then as it was for the earlier one.
    fn add(earlier: &mut Option<Self>, later: Self) {
        match earlier {
            Some(earlier) if earlier.state == later.state => earlier.digests.extend(later.digests),
            _ => *earlier = Some(later),
        }
    }

    fn covers(&self, digest: &ComparisonDigest) -> bool {
        self.digests.iter().any(|checked| {
            checked.algorithm == digest.algorithm
                && checked.value.eq_ignore_ascii_case(&digest.value)
        })
    }
}

// Downloads without a recovery record have no reusable saved progress. Remove
// their temporary file on failure or cancellation, including a dropped future.
struct PartialCleanup {
    root: Arc<Root>,
    path: RelativePath,
    identity: (u64, u64),
    active: std::sync::atomic::AtomicBool,
}
impl PartialCleanup {
    fn new(root: &Arc<Root>, path: RelativePath, identity: (u64, u64)) -> Self {
        Self {
            root: root.clone(),
            path,
            identity,
            active: true.into(),
        }
    }
    fn disarm(&self) {
        self.active.store(false, Relaxed);
    }
}
impl Drop for PartialCleanup {
    fn drop(&mut self) {
        if !self.active.load(Relaxed) {
            return;
        }
        if self
            .root
            .metadata_optional(&self.path)
            .ok()
            .flatten()
            .is_some_and(|m| (m.dev, m.ino) == self.identity)
        {
            let _ = self.root.unlink(&self.path);
        }
    }
}

/// A new file under a temporary name. It is closed before it is removed.
struct Staged {
    file: Arc<File>,
    cleanup: PartialCleanup,
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_smithy_runtime_api::client::{
        http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
        orchestrator::{HttpRequest, HttpResponse},
    };
    use futures_util::FutureExt;

    // A listing can start a request on its very first poll. Keep it
    // pending here without ever resolving a provider's hostname.
    #[derive(Debug)]
    struct Pending;
    impl HttpConnector for Pending {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            HttpConnectorFuture::new(std::future::pending())
        }
    }

    /// An engine for `argv`, a `syq` command line, that sends nothing.
    pub(super) fn engine(argv: &[&str]) -> Engine {
        let args = Arc::new(
            Args::parse_args(
                &argv
                    .iter()
                    .map(std::ffi::OsString::from)
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        );
        let options = args.storage.options.clone().unwrap();
        let limit = args.transfer.bwlimit_bytes;
        let bandwidth = (limit != 0).then(|| crate::bwlimit::BandwidthLimit::new(limit));
        let outage = Arc::new(crate::s3::outage::Outage::default());
        // Hold the memory budget constant across test hosts.
        let tuning =
            crate::s3::tuning::Tuning::with_memory(&options, &args, Arc::default(), || u64::MAX);
        let config = aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-east-1"))
            .http_client(http_client_fn(|_, _| SharedHttpConnector::new(Pending)))
            .build();
        let source_version = SourceVersion::new(&options, false);
        Engine {
            args,
            spelling: options.spelling(),
            refuses_late_uploads: OnceLock::new(),
            options,
            tuning,
            client: Client::from_conf(config),
            discovered_region: None,
            progress: Progress::new(false, false, None),
            bandwidth,
            upload_keys: OnceLock::new(),
            empty_destination: OnceLock::new(),
            discovery: OnceLock::new(),
            shared_keys: OnceLock::new(),
            seen: OnceLock::new(),
            sources: OnceLock::new(),
            listing: Default::default(),
            listed_source: Default::default(),
            pending_listings: Default::default(),
            sampled: Default::default(),
            authorization: None,
            checksum_unsupported: Default::default(),
            first_upload_checksum_head: Default::default(),
            comparison_buffers: Default::default(),
            in_bulk: Default::default(),
            maybe_stored: Default::default(),
            content_md5: Default::default(),
            file_permissions: Default::default(),
            gathering: Default::default(),
            copy_tagging_unsupported: Default::default(),
            source_version: Arc::new(source_version),
            outage,
            source: None,
            source_unordered: Default::default(),
            destination_unordered: Default::default(),
            renames: Default::default(),
            checkpoints: Default::default(),
            checkpoints_left: Default::default(),
            cancelled: Default::default(),
            cancel_wake: Default::default(),
            awaits_mapping: Default::default(),
            uploads: Default::default(),
        }
    }

    /// Only where the service refuses late ones, and where syq may replace whatever is there.
    #[test]
    fn new_files_can_come_twice_only_where_that_does_no_harm() {
        use crate::s3::authorization;
        let google = "--s3-endpoint=https://storage.googleapis.com";
        for (extra, may) in [
            (&[][..], true),
            (&["--if-exists=update"], true),
            (&["--compare=hash"], true),
            (&["--s3-endpoint=https://t3.storage.dev"], true),
            (&["--s3-endpoint=https://a.r2.cloudflarestorage.com"], true),
            (&[google], true),
            // These judge what is there.
            (&["--if-exists=update-if-older"], false),
            (&["--if-exists=keep"], false),
            (&["--if-exists=error"], false),
            (&["--if-exists=error-if-different"], false),
            (&["--copy-if=src.size > dst.size"], false),
            // Google takes its own condition only without headers of others.
            (
                &[google, "--s3-header=x-amz-request-payer: requester"],
                false,
            ),
            // Nobody knows whether these refuse any.
            (&["--s3-endpoint=https://s3.example.com"], false),
            (
                &["--s3-endpoint=https://s3.eu-central-003.backblazeb2.com"],
                false,
            ),
        ] {
            let copy = ["cp", "file", "--to", "s3://bucket", "--as", "key"];
            let copy = engine(&[&copy[..], extra].concat());
            let may = may && cfg!(target_os = "linux");
            assert_eq!(copy.refuses_late_uploads(), may, "{extra:?}");
        }
        for to in ["--as-new", "--into-new"] {
            let copy = engine(&["cp", "file", "--to", "s3://bucket", to, "key"]);
            assert!(!copy.refuses_late_uploads(), "{to}");
        }
        let mut copy = engine(&["cp", "file", "--to", "s3://bucket", "--as", "key"]);
        let request = authorization::request_for(&copy.args, &copy.options).unwrap();
        let configuration = authorization::Signer::fixture(request).configuration;
        let (local, _remote) = std::os::unix::net::UnixStream::pair().unwrap();
        let signer = authorization::Authorization::new("bucket".into(), configuration, local);
        copy.authorization = Some(Arc::new(signer));
        assert!(!copy.refuses_late_uploads());
    }

    #[test]
    fn only_a_complete_plan_of_tiny_named_files_can_change_reuse() {
        let object = Object {
            key: "key".into(),
            size: 4096,
            etag: "etag".into(),
            version: None,
            metadata: None,
            checksums: Default::default(),
            mtime: 10,
            revision: None,
        };
        let job = Download {
            kind: ObjectKind::File,
            expression_path: String::new(),
            expression_destination_path: String::new(),
            key: object.key.clone(),
            path: "path".into(),
            size: object.size,
            source_object: Some(Box::new(object)),
            copy_source: None,
            listed: None,
            mapping: None,
        };
        let initial = super::super::tuning::FAR_SMALL_REQUESTS;
        let room = 2 * initial;
        let check = |jobs: &[Download], whole, ms, workers, extra: &[&str]| {
            let args = ["cp", "--from", "s3://bucket", "key", "--as", "path"];
            let copy = engine(&[&args[..], extra].concat());
            if copy.options.retries > 0 {
                copy.tuning.follow_requests(|| (0, 0));
            }
            copy.tuning.observe_control(Duration::from_millis(ms));
            // Give the plan room independent of this host's descriptor limit.
            copy.tuning.configure(initial, room, true);
            copy.prepare_downloads(whole, jobs, workers);
            copy.tuning.ahead().named_files().is_some()
        };
        let mut jobs = vec![job; room];
        assert!(check(&jobs[..1], true, 150, room, &[]));
        assert!(!check(&jobs, false, 150, room, &[]));
        assert!(!check(&jobs, true, 2, room, &[]));
        assert!(!check(&jobs, true, 150, 64, &[]));
        assert!(!check(&jobs, true, 150, initial, &[]));
        assert!(!check(&jobs, true, 150, room, &["--s3-retries=0"]));
        assert!(!check(
            &jobs,
            true,
            150,
            room,
            &["--performance-tuning=s3-requests=512"]
        ));
        assert!(!check(
            &jobs,
            true,
            150,
            room,
            &["--resource-limits=s3-requests=256"]
        ));
        assert!(check(&jobs, true, 150, room, &[]));
        let next = super::super::tuning::FIRST_TRIP + 1;
        let last = jobs.last_mut().unwrap();
        last.size = next;
        last.source_object.as_mut().unwrap().size = next;
        assert!(!check(&jobs, true, 150, room, &[]));
        let last = jobs.last_mut().unwrap();
        last.size = 4096;
        last.source_object = None;
        assert!(!check(&jobs, true, 150, room, &[]));
    }

    /// A destination that counts as a network filesystem, with a `file`.
    fn network_destination() -> (Destination, tempfile::TempDir) {
        let directory = crate::test_support::tempdir().unwrap();
        std::fs::write(directory.path().join("file"), b"same").unwrap();
        let root = Arc::new(Root::open(directory.path()).unwrap());
        root.assume_network_file_system_for_test();
        let prefix = String::new();
        (Destination { root, prefix }, directory)
    }

    fn file_job() -> Download {
        Download {
            expression_path: "file".into(),
            expression_destination_path: "file".into(),
            kind: ObjectKind::File,
            key: "p/file".into(),
            path: "file".into(),
            size: 4,
            listed: None,
            mapping: None,
            copy_source: None,
            source_object: None,
        }
    }

    fn download_engine() -> Engine {
        engine(&[
            "cp",
            "--from",
            "s3://bucket",
            "--srcs-in",
            "p",
            "--into",
            "d",
        ])
    }

    #[test]
    fn only_direct_named_downloads_count_toward_sharing_source_checks() {
        use crate::s3::authorization;

        let mut copy = download_engine();
        let file = Location::parse("one").unwrap();
        let mut sources = vec![file; 2560];
        assert_eq!(copy.direct_source_checks(&[]), 0);
        assert_eq!(copy.direct_source_checks(&sources[..1]), 1);
        for selection in [SourceSelection::Directory, SourceSelection::Contents] {
            sources.push(Location {
                selection,
                ..Location::parse("prefix").unwrap()
            });
        }
        assert_eq!(copy.direct_source_checks(&sources), 2560);
        sources.push(Location {
            selection: SourceSelection::File,
            ..Location::parse("another").unwrap()
        });
        assert_eq!(copy.direct_source_checks(&sources), 2561);
        copy.options.source_version = Some("version".into());
        assert_eq!(copy.direct_source_checks(&sources), 0);
        copy.options.source_version = None;
        let request = authorization::request_for(&copy.args, &copy.options).unwrap();
        let configuration = authorization::Signer::fixture(request).configuration;
        let (local, _remote) = std::os::unix::net::UnixStream::pair().unwrap();
        let signer = authorization::Authorization::new("fixture".into(), configuration, local);
        copy.authorization = Some(Arc::new(signer));
        assert_eq!(copy.direct_source_checks(&sources), 0);
        copy.authorization = None;
        copy.options.route = Route::ServerCopy {
            source_bucket: "other".into(),
        };
        assert_eq!(copy.direct_source_checks(&sources), 0);
    }

    #[test]
    fn source_checks_keep_the_first_rounds_on_ordinary_connections() {
        use super::super::tuning::Budget;
        let checks = SourceChecks::new(8192, false, false);
        let requests = Budget::new(None, None);
        let mut sharing = checks.for_lookups(&requests, 256);
        assert_eq!(sharing(), 0);
        requests.set_limit(128);
        assert_eq!(sharing(), 0);
        requests.set_limit(256);
        assert_eq!(sharing(), 8192);
        // A later reduction should not discard an established pool.
        requests.set_limit(128);
        assert_eq!(sharing(), 8192);
        checks.planned(1 << 20);
        assert_eq!(sharing(), 0);
    }

    #[test]
    fn source_checks_can_reach_a_lower_ceiling_and_count_only_matches() {
        use super::super::tuning::Budget;
        let checks = SourceChecks::new(8192, false, true);
        let requests = Budget::new(None, Some(64));
        let mut sharing = checks.for_lookups(&requests, 256);
        requests.set_limit(64);
        assert_eq!(sharing(), 0);
        for expected in 1..=2561 {
            checks.planned(4096);
            assert_eq!(sharing(), expected);
        }
        checks.planned(1 << 20);
        checks.planned(4096);
        assert_eq!(sharing(), 0);
        let fixed = Budget::new(Some(96), None);
        let direct = SourceChecks::new(8192, false, false);
        assert_eq!(direct.for_lookups(&fixed, 256)(), 8192);
        let excluded = SourceChecks::new(0, false, true);
        excluded.planned(4096);
        assert_eq!(excluded.for_lookups(&fixed, 256)(), 0);
    }

    #[test]
    fn only_a_planned_large_read_ends_sharing_for_later_checks() {
        let last = super::super::tuning::FIRST_TRIP;
        for dry_run in [false, true] {
            let checks = SourceChecks::new(8192, dry_run, false);
            checks.planned(last);
            assert_eq!(checks.sharing(), 8192);
            checks.planned(last + 1);
            let later = if dry_run { 8192 } else { 0 };
            assert_eq!(checks.sharing(), later);
            checks.planned(1);
            assert_eq!(checks.sharing(), later);
        }
    }

    /// A listing shows an object that the `file` could be a copy of.
    fn listing() -> (Arc<Seen>, tempfile::TempDir) {
        let directory = crate::test_support::tempdir().unwrap();
        let seen = Seen::open_in(directory.path(), "p/");
        seen.compare_all();
        seen.listed(&crate::s3::listing::engine::Entry {
            key: "p/file".into(),
            size: 4,
            last_modified: Some((1, 0)),
            etag: Some("0".repeat(32)),
            storage_class: None,
            revision: None,
        });
        assert!(seen.unknown("p/file").is_some());
        (Arc::new(seen), directory)
    }

    async fn look_at<T: Send + 'static>(
        engine: &Engine,
        root: &Arc<Root>,
        call: impl FnOnce(&Root, &RelativePath) -> T + Send + 'static,
    ) -> Result<T> {
        let turn = engine.turn_to_look(root).await?;
        let path = RelativePath::new(b"none").unwrap();
        Ok(engine.look(turn, root, &path, call).await?.0)
    }

    async fn all_turns() -> tokio::sync::SemaphorePermit<'static> {
        LOOKING.acquire_many(lookups() as u32).await.unwrap()
    }

    #[tokio::test]
    async fn lookups_on_a_network_mount_leave_the_thread_to_others() {
        let (destination, directory) = network_destination();
        let engine = download_engine();
        let (tell, told) = std::sync::mpsc::channel();
        let wait = move |_: &Root, _: &RelativePath| told.recv_timeout(Duration::from_secs(20));
        // Only the other one, on the same thread, ends the lookup.
        let other = async { tell.send(()).unwrap() };
        let (looked, ()) = tokio::join!(look_at(&engine, &destination.root, wait), other);
        looked.unwrap().unwrap();
        // Nothing has to change threads elsewhere.
        let here = std::thread::current().id();
        let local = Arc::new(Root::open(directory.path()).unwrap());
        let thread = look_at(&engine, &local, |_, _| std::thread::current().id());
        assert_eq!(thread.await.unwrap(), here);
    }

    #[tokio::test]
    async fn lookups_on_a_network_mount_keep_to_their_number_and_their_errors() {
        let (destination, _directory) = network_destination();
        let (engine, root) = (download_engine(), &destination.root);
        let counts = Arc::new(<[std::sync::atomic::AtomicUsize; 2]>::default());
        let looks = (0..4 * lookups()).map(|_| {
            let counts = counts.clone();
            look_at(&engine, root, move |_, _| {
                let [now, most] = &*counts;
                most.fetch_max(now.fetch_add(1, Relaxed) + 1, Relaxed);
                std::thread::sleep(Duration::from_millis(5));
                now.fetch_sub(1, Relaxed);
            })
        });
        futures_util::future::try_join_all(looks).await.unwrap();
        let most = counts[1].load(Relaxed);
        assert!((2..=lookups()).contains(&most), "{most}");
        // What the call says is not what became of it.
        let error = look_at(&engine, root, Root::metadata).await.unwrap();
        let error = error.unwrap_err();
        let error = error.downcast_ref::<std::io::Error>();
        assert_eq!(error.unwrap().kind(), std::io::ErrorKind::NotFound);
        let panics = |_: &Root, _: &RelativePath| -> () { panic!("a mistake in a lookup") };
        assert!(look_at(&engine, root, panics).await.is_err());
    }

    /// Both wait here while others have every turn. So they do not look on their
    /// own thread, as they would without turns.
    #[tokio::test]
    async fn downloads_take_turns_to_look_at_a_network_mount() {
        let (destination, _directory) = network_destination();
        let root = &destination.root;
        let (seen, _seen) = listing();
        let mut engine = download_engine();
        engine.seen = OnceLock::from(seen.clone());
        let engine = Arc::new(engine);
        let mut job = file_job();
        let path = RelativePath::new(b"file").unwrap();
        let existing = root.metadata_optional(&path).unwrap();

        // Whether the existing file is what the listing shows.
        let others = all_turns().await;
        {
            let listed = engine.listed_download(&job, root, &path, existing);
            tokio::pin!(listed);
            assert!(futures_util::poll!(&mut listed).is_pending());
            drop(others);
            assert!(listed.await.unwrap().is_none(), "its contents differ");
        }

        // Others can show meanwhile that comparing does not help.
        let others = all_turns().await;
        {
            let listed = engine.listed_download(&job, root, &path, existing);
            tokio::pin!(listed);
            assert!(futures_util::poll!(&mut listed).is_pending());
            (0..100).for_each(|_| seen.compared(false));
            drop(others);
            let std::task::Poll::Ready(listed) = futures_util::poll!(&mut listed) else {
                panic!("the file is still opened");
            };
            assert!(listed.unwrap().is_none());
        }

        // What is there at all. Without a listing, nothing else can wait.
        let engine = Arc::new(download_engine());
        let others = all_turns().await;
        let directories = Arc::new(Directories::new(&engine.args, false, true));
        let download = engine.download(&mut job, &destination, directories, None, None);
        tokio::pin!(download);
        assert!(futures_util::poll!(&mut download).is_pending());
        let sent = || engine.tuning.requests.in_flight();
        assert_eq!(sent(), 0, "it has looked");
        drop(others);
        while sent() == 0 {
            assert!(futures_util::poll!(&mut download).is_pending());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    #[tokio::test]
    async fn a_cancelled_copy_neither_waits_to_look_nor_uses_what_it_finds() {
        let (destination, _directory) = network_destination();
        let root = &destination.root;
        let (seen, _seen) = listing();
        let mut engine = download_engine();
        engine.seen = OnceLock::from(seen);
        let engine = Arc::new(engine);
        let mut job = file_job();
        let listed_job = file_job();
        let path = RelativePath::new(b"file").unwrap();
        let existing = root.metadata_optional(&path).unwrap();
        let directories = Arc::new(Directories::new(&engine.args, false, true));
        let cancelled = |error: anyhow::Error| error.to_string().contains("cancelled");

        // These wait for a turn, and never get one.
        let others = all_turns().await;
        let listed = engine.listed_download(&listed_job, root, &path, existing);
        let download = engine.download(&mut job, &destination, directories, None, None);
        tokio::pin!(listed, download);
        assert!(futures_util::poll!(&mut listed).is_pending());
        assert!(futures_util::poll!(&mut download).is_pending());
        engine.cancel();
        assert!(listed.await.is_err_and(cancelled));
        assert!(download.await.is_err_and(cancelled));
        assert_eq!(engine.tuning.requests.in_flight(), 0);
        drop(others);

        // This one is looking already.
        let engine = download_engine();
        let (tell, told) = std::sync::mpsc::channel::<()>();
        let wait = move |_: &Root, _: &RelativePath| told.recv_timeout(Duration::from_secs(20));
        let looks = look_at(&engine, root, wait);
        tokio::pin!(looks);
        assert!(futures_util::poll!(&mut looks).is_pending());
        engine.cancel();
        assert!(looks.await.is_err_and(cancelled));
        // It still has its turn until it ends.
        assert_eq!(LOOKING.available_permits(), lookups() - 1);
        tell.send(()).unwrap();
    }

    const LARGE: usize = 200_000;

    /// Download `size` bytes that have arrived to the file at `path`.
    async fn download_arrived(
        engine: &Arc<Engine>,
        root: &Arc<Root>,
        path: &str,
        size: usize,
    ) -> Result<Option<u64>> {
        let object = Object {
            key: format!("p/{path}"),
            size: size as u64,
            etag: "\"object\"".into(),
            version: None,
            metadata: None,
            checksums: Default::default(),
            mtime: 1,
            revision: None,
        };
        let metadata = object.metadata_or_plain();
        let validation = (&metadata, None, Default::default());
        let path = RelativePath::new(path.as_bytes())?;
        let answer = ByteStream::from(vec![b'n'; size]).into();
        let body = SingleBody::Request(Some(answer), None);
        let put = engine.download_single(&object, root, &path, validation, (None, None), body);
        put.await
    }

    /// The names in `directory`, and how many bytes `file` has.
    fn inside(directory: &tempfile::TempDir) -> (usize, u64) {
        let names = std::fs::read_dir(directory.path()).unwrap().count();
        let file = std::fs::metadata(directory.path().join("file")).unwrap();
        (names, file.len())
    }

    /// What happens to files in a directory: they are closed after writing, or removed.
    #[cfg(target_os = "linux")]
    struct Events(File);
    #[cfg(target_os = "linux")]
    impl Events {
        fn watch(directory: &std::path::Path) -> Self {
            use std::os::{fd::FromRawFd as _, unix::ffi::OsStrExt as _};
            let path = std::ffi::CString::new(directory.as_os_str().as_bytes()).unwrap();
            let events = libc::IN_CLOSE_WRITE | libc::IN_DELETE;
            // SAFETY: the descriptor is new, and the path is valid during the call.
            unsafe {
                let queue = libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK);
                assert!(libc::inotify_add_watch(queue, path.as_ptr(), events) >= 0);
                Self(File::from_raw_fd(queue))
            }
        }
        fn seen(mut self) -> Vec<u32> {
            let mut buffer = [0; 4096];
            let length = std::io::Read::read(&mut self.0, &mut buffer).unwrap();
            let (mut rest, mut seen) = (&buffer[..length], Vec::new());
            while let [_, _, _, _, a, b, c, d, _, _, _, _, e, f, g, h, more @ ..] = rest {
                seen.push(u32::from_ne_bytes([*a, *b, *c, *d]));
                rest = &more[u32::from_ne_bytes([*e, *f, *g, *h]) as usize..];
            }
            seen
        }
    }

    /// Wait for the next turn of `download`, and take all others from then on.
    #[cfg(target_os = "linux")]
    async fn one_turn(
        mut download: std::pin::Pin<&mut impl std::future::Future<Output = Result<Option<u64>>>>,
        others: tokio::sync::SemaphorePermit<'static>,
    ) -> tokio::sync::SemaphorePermit<'static> {
        assert!(futures_util::poll!(&mut download).is_pending());
        // In line behind the download.
        let turns = all_turns();
        tokio::pin!(turns);
        assert!(futures_util::poll!(&mut turns).is_pending());
        drop(others);
        loop {
            assert!(futures_util::poll!(&mut download).is_pending());
            if let std::task::Poll::Ready(turns) = futures_util::poll!(&mut turns) {
                return turns;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Wait until all of `file` is written beside it, and nothing else can go on.
    #[cfg(target_os = "linux")]
    async fn all_written(
        mut download: std::pin::Pin<&mut impl std::future::Future<Output = Result<Option<u64>>>>,
        directory: &tempfile::TempDir,
    ) {
        let written = || {
            let files = std::fs::read_dir(directory.path()).unwrap();
            let mut sizes = files.map(|file| file.unwrap().metadata().unwrap().len());
            sizes.any(|size| size == LARGE as u64)
        };
        let mut more = 20;
        while more > 0 {
            assert!(futures_util::poll!(&mut download).is_pending());
            more -= usize::from(written());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(inside(directory), (2, 4), "it is finished already");
    }

    /// Wait until a file that is being finished has its metadata. It keeps its turn.
    #[cfg(target_os = "linux")]
    async fn only_waits_for_its_name(directory: &tempfile::TempDir) {
        let has_its_time = || {
            let files = std::fs::read_dir(directory.path()).unwrap();
            let mut files = files.map(|file| file.unwrap().metadata().unwrap());
            files.any(|file| file.mtime() == 1)
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !has_its_time() {
            assert!(std::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(LOOKING.available_permits(), lookups() - 1);
    }

    /// As many threads as can change a directory at a time hold that of `file`.
    #[cfg(target_os = "linux")]
    struct Busy(
        Vec<(
            std::sync::mpsc::Sender<()>,
            std::thread::JoinHandle<std::sync::mpsc::RecvTimeoutError>,
        )>,
    );
    #[cfg(target_os = "linux")]
    impl Busy {
        fn hold(root: &Arc<Root>) -> Self {
            let hold = |_| {
                let root = root.clone();
                let (release, released) = std::sync::mpsc::channel::<()>();
                let (tell, told) = std::sync::mpsc::channel();
                let holder = std::thread::spawn(move || {
                    let path = RelativePath::new(b"file").unwrap();
                    let _turn = root.mutation_turn(&path).unwrap();
                    tell.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(20)).unwrap_err()
                });
                told.recv().unwrap();
                (release, holder)
            };
            Self((0..2).map(hold).collect())
        }
        fn release(self) {
            for (release, holder) in self.0 {
                drop(release);
                let why = holder.join().unwrap();
                let released = std::sync::mpsc::RecvTimeoutError::Disconnected;
                assert_eq!(why, released, "a download has held the thread");
            }
        }
    }

    /// A larger file takes a turn to be created, and another one to be finished.
    /// Only the other one here, on the same thread, lets it be renamed.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn larger_files_are_finished_in_turns_and_leave_the_thread_to_others() {
        std::env::set_var("SYQ_TEST_S3_THREADS", "2");
        let (destination, directory) = network_destination();
        let root = &destination.root;
        let engine = Arc::new(download_engine());
        let others = all_turns().await;
        let download = download_arrived(&engine, root, "file", LARGE);
        tokio::pin!(download);
        assert!(futures_util::poll!(&mut download).is_pending());
        assert_eq!(inside(&directory), (1, 4), "it is created already");
        let turns = one_turn(download.as_mut(), others).await;
        all_written(download.as_mut(), &directory).await;
        let busy = Busy::hold(root);
        drop(turns);
        let (done, ()) = tokio::join!(download, async {
            only_waits_for_its_name(&directory).await;
            busy.release();
        });
        assert_eq!(done.unwrap(), Some(LARGE as u64));
        assert_eq!(inside(&directory), (1, LARGE as u64));
        let file = std::fs::metadata(directory.path().join("file")).unwrap();
        assert_eq!(file.mtime(), 1);
        assert_eq!(LOOKING.available_permits(), lookups());
    }

    /// As many threads as there are turns need none of them for a larger file.
    #[tokio::test]
    async fn many_threads_put_larger_files_in_place_themselves() {
        std::env::set_var("SYQ_TEST_S3_THREADS", "16");
        let (destination, directory) = network_destination();
        let engine = Arc::new(download_engine());
        let _others = all_turns().await;
        let download = download_arrived(&engine, &destination.root, "file", LARGE);
        let done = tokio::time::timeout(Duration::from_secs(20), download).await;
        assert_eq!(done.unwrap().unwrap(), Some(LARGE as u64));
        assert_eq!(inside(&directory), (1, LARGE as u64));
    }

    /// Nothing begins after that, and no temporary file stays. A file that is being
    /// finished is whole, and is put in place.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_cancelled_copy_leaves_no_larger_file_unfinished() {
        std::env::set_var("SYQ_TEST_S3_THREADS", "2");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(cancel_larger_files());
    }
    #[cfg(target_os = "linux")]
    async fn cancel_larger_files() {
        let cancelled = |done: Result<Option<u64>>| {
            let error = done.unwrap_err().to_string();
            assert!(error.contains("cancelled"), "{error}");
        };
        // It waits for a turn to be created or to be finished.
        for created in [false, true] {
            let (destination, directory) = network_destination();
            let engine = Arc::new(download_engine());
            let mut others = all_turns().await;
            let download = download_arrived(&engine, &destination.root, "file", LARGE);
            tokio::pin!(download);
            if created {
                others = one_turn(download.as_mut(), others).await;
                all_written(download.as_mut(), &directory).await;
            }
            assert!(futures_util::poll!(&mut download).is_pending());
            engine.cancel();
            cancelled(download.await);
            drop(others);
            assert_eq!(inside(&directory), (1, 4), "{created}");
        }
        // It is being created.
        let (destination, directory) = network_destination();
        let engine = Arc::new(download_engine());
        let download = download_arrived(&engine, &destination.root, "file", LARGE);
        tokio::pin!(download);
        let busy = Busy::hold(&destination.root);
        assert!(futures_util::poll!(&mut download).is_pending());
        assert_eq!(LOOKING.available_permits(), lookups() - 1);
        // It has begun.
        tokio::time::sleep(Duration::from_millis(50)).await;
        engine.cancel();
        // The copy must not end before the file is removed.
        for _ in 0..20 {
            assert!(futures_util::poll!(&mut download).is_pending());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        busy.release();
        cancelled(download.await);
        assert_eq!(inside(&directory), (1, 4));
        // It has its turn to be created or to be finished, and waits for a thread.
        for created in [false, true] {
            let (destination, directory) = network_destination();
            let engine = Arc::new(download_engine());
            let mut others = all_turns().await;
            let download = download_arrived(&engine, &destination.root, "file", LARGE);
            tokio::pin!(download);
            if created {
                others = one_turn(download.as_mut(), others).await;
                all_written(download.as_mut(), &directory).await;
            } else {
                assert!(futures_util::poll!(&mut download).is_pending());
            }
            let (release, released) = std::sync::mpsc::channel::<()>();
            let thread = tokio::task::spawn_blocking(move || released.recv());
            drop(others);
            assert!(futures_util::poll!(&mut download).is_pending());
            assert_eq!(LOOKING.available_permits(), lookups() - 1);
            engine.cancel();
            let changed = || {
                let about = std::fs::metadata(directory.path()).unwrap();
                (about.mtime(), about.mtime_nsec())
            };
            let before = changed();
            let events = Events::watch(directory.path());
            drop(release);
            assert!(thread.await.unwrap().is_err());
            // Once the turn has ended, the file is gone.
            drop(all_turns().await);
            assert_eq!(inside(&directory), (1, 4));
            cancelled(download.await);
            if created {
                let in_order = [libc::IN_CLOSE_WRITE, libc::IN_DELETE];
                assert_eq!(events.seen(), in_order);
            } else {
                assert_eq!(changed(), before, "it was created after all");
            }
            assert_eq!(LOOKING.available_permits(), lookups());
        }
        // It is being finished.
        let (destination, directory) = network_destination();
        let engine = Arc::new(download_engine());
        let others = all_turns().await;
        let download = download_arrived(&engine, &destination.root, "file", LARGE);
        tokio::pin!(download);
        let turns = one_turn(download.as_mut(), others).await;
        all_written(download.as_mut(), &directory).await;
        let busy = Busy::hold(&destination.root);
        drop(turns);
        assert!(futures_util::poll!(&mut download).is_pending());
        only_waits_for_its_name(&directory).await;
        engine.cancel();
        busy.release();
        assert_eq!(download.await.unwrap(), Some(LARGE as u64));
        assert_eq!(inside(&directory), (1, LARGE as u64));
    }

    /// What holds a turn waits for one of the threads that may block, and nothing on
    /// these waits for a turn. So a single such thread is enough.
    #[test]
    fn downloads_to_a_network_mount_need_only_one_blocking_thread() {
        download_with_one_blocking_thread("2");
    }
    #[test]
    fn so_do_downloads_that_create_files_themselves() {
        download_with_one_blocking_thread("8");
    }
    fn download_with_one_blocking_thread(threads: &str) {
        std::env::set_var("SYQ_TEST_S3_THREADS", threads);
        let (destination, directory) = network_destination();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let engine = Arc::new(download_engine());
        let downloads = (0..60).map(|i| {
            let (engine, root) = (engine.clone(), destination.root.clone());
            let size = if i % 3 == 0 { 1000 } else { LARGE };
            runtime.spawn(async move {
                let path = format!("new{i}");
                download_arrived(&engine, &root, &path, size).await
            })
        });
        let downloads = futures_util::future::try_join_all(downloads);
        let done = runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(60), downloads).await });
        runtime.shutdown_timeout(Duration::from_secs(1));
        let done = done.expect("the downloads wait for each other").unwrap();
        assert!(done.iter().all(|size| size.is_ok()), "{done:?}");
        assert_eq!(inside(&directory).0, 61);
    }

    /// With few threads for requests, the one that has opened a file also compares
    /// it. Nobody asks for the result here until it has.
    #[tokio::test]
    async fn files_are_compared_off_the_thread_if_there_are_few() {
        std::env::set_var("SYQ_TEST_S3_THREADS", "2");
        std::env::set_var("SYQ_TEST_S3_FILES_IN_MEMORY", "1");
        let (destination, _directory) = network_destination();
        let root = &destination.root;
        let (seen, _seen) = listing();
        let mut engine = download_engine();
        engine.seen = OnceLock::from(seen.clone());
        let engine = Arc::new(engine);
        let job = file_job();
        let path = RelativePath::new(b"file").unwrap();
        let existing = root.metadata_optional(&path).unwrap();
        // After one more file that differs, no others are compared.
        (0..15).for_each(|_| seen.compared(false));
        assert!(seen.unknown("p/file").is_some());
        let listed = engine.listed_download(&job, root, &path, existing);
        tokio::pin!(listed);
        let asked = futures_util::poll!(&mut listed);
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while seen.unknown("p/file").is_some() {
            assert!(std::time::Instant::now() < deadline, "it is not compared");
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let compared = match asked {
            std::task::Poll::Ready(compared) => compared,
            std::task::Poll::Pending => listed.await,
        };
        assert!(compared.unwrap().is_none());
    }

    #[test]
    fn download_comparison_space_is_shared_until_the_last_body_reference_drops() {
        let engine = engine(&["cp", "--from", "s3://bucket", "object", "--as", "local"]);
        assert!(engine.comparison_space(INLINE_DOWNLOAD + 1, true).is_none());
        assert!(engine.comparison_space(1, false).is_none());
        let pool = engine.comparison_space(INLINE_DOWNLOAD, true).unwrap();
        let data = bytes::Bytes::from_owner(ComparedBody {
            bytes: vec![0; INLINE_DOWNLOAD as usize],
            _space: pool,
        });
        let saved = data.clone();
        let rest = (1..COMPARISON_BYTES / INLINE_DOWNLOAD as usize)
            .map(|_| engine.comparison_space(INLINE_DOWNLOAD, true).unwrap())
            .collect::<Vec<_>>();
        drop(data);
        assert!(engine.comparison_space(1, true).is_none());
        drop(saved);
        assert!(engine.comparison_space(INLINE_DOWNLOAD, true).is_some());
        drop(rest);
    }

    /// Refuses the first request, and finds nothing for the others.
    #[derive(Debug, Clone, Default)]
    struct RefusesFirst(Arc<std::sync::atomic::AtomicUsize>);
    impl HttpConnector for RefusesFirst {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            let first = self.0.fetch_add(1, Relaxed) == 0;
            HttpConnectorFuture::new(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let status = if first { 503u16 } else { 404 };
                Ok(HttpResponse::new(
                    status.try_into().unwrap(),
                    aws_smithy_types::body::SdkBody::empty(),
                ))
            })
        }
    }

    /// Uploads wait in their slots for the first one's checksum HEAD, so that
    /// the request limit sees them. The first one must not need another slot
    /// then, even if it is refused.
    #[tokio::test(start_paused = true)]
    async fn uploads_wait_for_a_first_checksum_head_that_is_refused() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::write(&path, b"selected").unwrap();
        let mut engine = engine(&[
            "cp",
            path.to_str().unwrap(),
            "--to",
            "s3://bucket",
            "--as",
            "object",
            "--resource-limits=s3-requests=4",
        ]);
        let service = RefusesFirst::default();
        engine.client = client::throttling_tests::client(service.clone());
        let heads = ["a", "b", "c", "d"].map(|key| engine.upload_head(key, true, None));
        let heads = futures_util::future::join_all(heads);
        tokio::pin!(heads);
        assert!(futures_util::poll!(&mut heads).is_pending());
        assert_eq!(service.0.load(Relaxed), 1);
        let fifth = engine.tuning.requests.acquire().now_or_never();
        assert!(fifth.is_none(), "the four hold their slots");
        for head in heads.await {
            assert!(head.unwrap().is_none());
        }
        assert_eq!(service.0.load(Relaxed), 5);
    }

    /// Somebody else has just stored "same" under any name.
    #[derive(Debug, Clone, Default)]
    struct StoredMeanwhile(Arc<std::sync::Mutex<Vec<String>>>);
    impl HttpConnector for StoredMeanwhile {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            let copies = request.headers().get("x-amz-copy-source").is_some();
            let method = request.method();
            let (status, body) = match method {
                "PUT" if copies => (200u16, "<CopyObjectResult></CopyObjectResult>"),
                "PUT" => (412, "<Error><Code>PreconditionFailed</Code></Error>"),
                "GET" if request.uri().contains("tagging") => (200, "<Tagging></Tagging>"),
                "GET" => (200, "same"),
                _ => (200, ""),
            };
            let does = if copies { "copy" } else { method };
            self.0.lock().unwrap().push(does.to_owned());
            let body = aws_smithy_types::body::SdkBody::from(body);
            let mut answer = HttpResponse::new(status.try_into().unwrap(), body);
            if matches!(method, "HEAD" | "GET") && !request.uri().contains("tagging") {
                let fields = answer.headers_mut();
                fields.insert("content-length", "4");
                fields.insert("etag", "\"etag\"");
                fields.insert("last-modified", "Sun, 13 Sep 2020 12:26:40 GMT");
            }
            HttpConnectorFuture::ready(Ok(answer))
        }
    }

    /// A machine that signs has approved the upload, and no change of what turns up meanwhile.
    #[tokio::test]
    async fn only_who_signs_can_change_what_turns_up_meanwhile() {
        use crate::s3::authorization;
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::write(&path, b"same").unwrap();
        let copy = ["cp", path.to_str().unwrap(), "--to", "s3://bucket"];
        let how = ["--if-exists=error-if-different", "--copy-metadata=mtime"];
        for signed_elsewhere in [false, true] {
            let mut engine = engine(&[&copy[..], &["--as", "object"], &how].concat());
            let service = StoredMeanwhile::default();
            engine.client = client::throttling_tests::client(service.clone());
            if signed_elsewhere {
                let request = authorization::request_for(&engine.args, &engine.options).unwrap();
                let signer = authorization::Signer::fixture(request).configuration;
                let (local, _) = std::os::unix::net::UnixStream::pair().unwrap();
                let signer = authorization::Authorization::new("bucket".into(), signer, local);
                engine.authorization = Some(Arc::new(signer));
            }
            let plan = local::upload_plan(&engine.args).unwrap();
            let source = plan.sources.into_iter().next().unwrap();
            let engine = Arc::new(engine);
            let prepared = engine.prepare_upload(source, Listed::Absent, 1, None).await;
            let ends = engine.execute_upload(prepared.unwrap()).await;
            let says = ends.err().map(|error| format!("{error:#}"));
            let requests = service.0.lock().unwrap();
            let copies = requests.iter().any(|request| request == "copy");
            assert_eq!(copies, !signed_elsewhere, "{requests:?} {says:?}");
            let refused = says
                .as_ref()
                .map(|says| says.contains("PreconditionFailed"));
            assert_eq!(refused, signed_elsewhere.then_some(true), "{says:?}");
        }
    }

    #[tokio::test]
    async fn a_full_descriptor_budget_reopens_the_file_under_the_request_permit() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::write(&path, b"selected").unwrap();
        let engine = engine(&[
            "cp",
            path.to_str().unwrap(),
            "--to",
            "s3://bucket",
            "--as",
            "object",
            "--performance-tuning=s3-requests=1",
        ]);
        let source = local::upload_plan(&engine.args)
            .unwrap()
            .sources
            .pop()
            .unwrap();
        let permit = engine.tuning.retain_upload_file().unwrap();
        let retained = open_source(&source, Some(permit)).await.unwrap();
        assert!(engine.tuning.retain_upload_file().is_none());

        let _request = engine.tuning.requests.acquire().await;
        let reopened = request_payload(None, &source).await.unwrap();
        let bytes = upload_body(&reopened, 0, source.meta.len, None)
            .collect()
            .await
            .unwrap()
            .into_bytes();
        assert_eq!(bytes.as_ref(), b"selected");
        // Dropping a per-request file doesn't free a retained slot.
        drop(reopened);
        assert!(engine.tuning.retain_upload_file().is_none());
        drop(retained);
        assert!(engine.tuning.retain_upload_file().is_some());
    }

    #[test]
    fn google_is_told_by_its_address_before_it_responds() {
        let hides = |endpoint| {
            let to = ["cp", "a", "--to", "s3://bucket", "--as", "b"];
            let engine = engine(&[&to[..], &["--s3-endpoint", endpoint]].concat());
            engine.tuning.hides_new_metadata()
        };
        assert!(hides("https://storage.googleapis.com"));
        assert!(hides("https://storage.me-central2.rep.googleapis.com"));
        assert!(!hides("https://storage.example.com"));
    }

    /// A file that has changed since this machine sent it is sent again without a question.
    #[test]
    fn changed_files_are_known_to_be_sent() {
        let temp = crate::test_support::tempdir().unwrap();
        // Of a few files, nothing is remembered.
        for name in 0..100 {
            std::fs::write(temp.path().join(name.to_string()), b"contents").unwrap();
        }
        let source = temp.path().to_str().unwrap();
        let mut engine = engine(&["cp", "--srcs-in", source, "--to", "s3://bucket"]);
        let mut plan = local::upload_plan(&engine.args).unwrap().sources;
        plan.retain(|source| source.kind() == ObjectKind::File);
        let open = || super::super::seen::Seen::open_in(&temp.path().join("seen"), "bucket");
        let seen = open();
        for source in &plan[1..] {
            let stored = source.metadata(None);
            seen.uploaded(&source.key, 1, Some("etag"), &stored, 1000..=1001);
        }
        seen.save();
        let seen = open();
        for source in &plan[1..] {
            assert!(seen.listed(&super::super::listing::engine::Entry {
                key: source.key.clone(),
                size: 1,
                last_modified: Some((1000, 0)),
                etag: Some("etag".into()),
                storage_class: None,
                revision: None,
            }));
        }
        assert!(engine.seen.set(seen.into()).is_ok());
        assert_eq!(
            engine.probably(&plan, &bulk::Places::AS_THEY_ARE)(0),
            Some(Listed::Unknown)
        );
        assert_eq!(
            engine.probably(&plan, &bulk::Places::AS_THEY_ARE)(1),
            Some(Listed::Absent)
        );
        // That must not take buffers from files that turn out to need none.
        let tight = || (512 << 20) - 1;
        engine.tuning = super::super::tuning::Tuning::with_memory(
            &engine.options,
            &engine.args,
            Arc::default(),
            tight,
        );
        assert_eq!(
            engine.probably(&plan, &bulk::Places::AS_THEY_ARE)(1),
            Some(Listed::Unknown)
        );
    }

    /// Files that only seem to have changed are asked about first. Those that another machine
    /// signs are only prepared at first.
    #[test]
    fn only_files_that_are_surely_sent_share_connections() {
        use crate::s3::{authorization, listing::engine::Entry, seen::Seen};
        let temp = crate::test_support::tempdir().unwrap();
        for name in 0..100 {
            std::fs::write(temp.path().join(name.to_string()), b"contents").unwrap();
        }
        let source = temp.path().to_str().unwrap();
        // What is remembered of the files was so long and had another time.
        let remembers = |size| {
            let engine = engine(&["cp", "--srcs-in", source, "--to", "s3://bucket"]);
            let mut plan = local::upload_plan(&engine.args).unwrap().sources;
            plan.retain(|source| source.kind() == ObjectKind::File);
            let records = temp.path().join(format!("seen{size}"));
            let seen = Seen::open_in(&records, "bucket");
            for source in &plan {
                let mut stored = source.metadata(Some("0".repeat(64)));
                stored.mtime -= 1;
                seen.uploaded(&source.key, size, Some("etag"), &stored, 1000..=1001);
            }
            seen.save();
            let seen = Seen::open_in(&records, "bucket");
            for source in &plan {
                assert!(seen.listed(&Entry {
                    key: source.key.clone(),
                    size,
                    last_modified: Some((1000, 0)),
                    etag: Some("etag".into()),
                    storage_class: None,
                    revision: None,
                }));
            }
            assert!(engine.seen.set(seen.into()).is_ok());
            assert!(plan
                .iter()
                .all(|source| engine.remembered_upload(source).is_some()));
            (engine, plan)
        };
        let (mut engine, plan) = remembers(7);
        assert!(engine.share(&plan));
        let (touched, same) = remembers(8);
        assert!(!touched.share(&same));
        let request = authorization::request_for(&engine.args, &engine.options).unwrap();
        let configuration = authorization::Signer::fixture(request).configuration;
        let (local, _remote) = std::os::unix::net::UnixStream::pair().unwrap();
        let signed = authorization::Authorization::new("fixture".into(), configuration, local);
        engine.authorization = Some(Arc::new(signed));
        assert!(!engine.share(&plan));
    }

    /// There is one for each file that is sent at once, as far as the copy can tell
    /// before it looks at what is there already.
    #[tokio::test]
    async fn uploads_open_their_connections_ahead() {
        // So that uploads' descriptor budget allows 256 objects.
        crate::raise_nofile();
        let temp = crate::test_support::tempdir().unwrap();
        let (source, records) = (temp.path().join("source"), temp.path().join("records"));
        std::fs::create_dir(&source).unwrap();
        let add = |names: std::ops::Range<usize>, size| {
            for name in names {
                let file = std::fs::File::create(source.join(name.to_string())).unwrap();
                file.set_len(size).unwrap();
            }
        };
        let (source, records) = (source.to_str().unwrap(), &records);
        let expected = |extra: &'static str| async move {
            let to = ["--to", "s3://bucket", "--into", "tree"];
            let engine = engine(&[&["cp", "--srcs-in", source][..], &to, &[extra]].concat());
            let plan = local::upload_plan(&engine.args).unwrap().sources;
            if records.exists() {
                let seen = super::super::seen::Seen::open_in(records, "bucket");
                assert!(engine.seen.set(seen.into()).is_ok());
            }
            assert!(!engine.recall_uploads(&plan).await.unwrap());
            (engine.tuning.ahead().expected(), plan)
        };
        add(0..10, 1);
        assert_eq!(expected("--no-progress").await.0, 10);
        assert_eq!(expected("--dry-run").await.0, 0);
        add(10..300, 1);
        let (all, plan) = expected("--no-progress").await;
        assert_eq!(all, 256);
        for (extra, connections) in [
            ("--performance-tuning=s3-requests=40", 40),
            ("--performance-tuning=s3-objects=40", 40),
            ("--resource-limits=s3-objects=40", 40),
            // These start with fewer requests.
            ("--s3-endpoint=https://t3.storage.dev", 64),
        ] {
            assert_eq!(expected(extra).await.0, connections, "{extra}");
        }

        // An earlier copy has sent most of them. Pruning lists everything later.
        let seen = super::super::seen::Seen::open_in(records, "bucket");
        for source in &plan[..280] {
            let stored = source.metadata(None);
            seen.uploaded(&source.key, 1, Some("etag"), &stored, 1000..=1001);
        }
        seen.save();
        assert_eq!(expected("--prune").await.0, 20);
        // Another one has found that some have the contents of their objects.
        let seen = super::super::seen::Seen::open_in(records, "bucket").later(60);
        for source in &plan[280..290] {
            let object = Object {
                key: source.key.clone(),
                size: 1,
                etag: "etag".into(),
                version: None,
                metadata: None,
                checksums: Default::default(),
                mtime: 10,
                revision: None,
            };
            seen.found_same(&source.key, Some(&object), &source.meta, 1000);
        }
        seen.save();
        assert_eq!(expected("--prune").await.0, 10);
        std::fs::remove_dir_all(records).unwrap();

        // A few large files among them change nothing. Without small ones, there are as many
        // as a fast path takes at once.
        add(300..301, 20 << 20);
        assert_eq!(expected("--no-progress").await.0, 256);
        add(0..300, 2 << 20);
        assert_eq!(expected("--no-progress").await.0, 165);
        for extra in [
            "--s3-endpoint=https://t3.storage.dev",
            "--performance-tuning=s3-part-size=5M",
            "--resource-limits=bandwidth=100M",
        ] {
            assert_eq!(expected(extra).await.0, 32, "{extra}");
        }
        add(0..300, 30 << 20);
        for extra in ["--no-progress", "--performance-tuning=s3-part-size=64M"] {
            assert_eq!(expected(extra).await.0, 32, "{extra}");
        }
    }

    /// Parts of other files may be ahead of it for as long as their storage
    /// takes.
    #[tokio::test]
    async fn a_part_waits_no_longer_once_its_upload_has_failed() {
        let engine = engine(&["cp", "source", "--to", "s3://bucket"]);
        let failed = Failed::default();
        let wait = || engine.unless_failed(&failed, std::future::pending::<()>());
        let mut waiting = std::pin::pin!(wait());
        assert!(waiting.as_mut().now_or_never().is_none());
        failed.send_replace(true);
        let error = "another part of this S3 upload failed";
        assert_eq!(waiting.await.unwrap_err().to_string(), error);
        assert_eq!(wait().await.unwrap_err().to_string(), error);
        // That always comes before work that is done as well.
        for _ in 0..20 {
            let done = engine.unless_failed(&failed, std::future::ready(())).await;
            assert_eq!(done.unwrap_err().to_string(), error);
        }
    }

    /// Its storage may be slow, so a file is not opened for an upload that has
    /// ended.
    #[tokio::test]
    async fn an_ended_upload_checks_no_more_parts() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().join("source");
        std::fs::write(&path, b"selected").unwrap();
        let engine = engine(&[
            "cp",
            path.to_str().unwrap(),
            "--to",
            "s3://bucket",
            "--as",
            "object",
        ]);
        let source = local::upload_plan(&engine.args)
            .unwrap()
            .sources
            .pop()
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        let failed = Failed::default();
        let check = || async {
            let sum = PartCheck::from(HashAlgorithm::Blake3).sum();
            let sum = engine.part_sum(None, &source, sum, (0, 8), &failed).await;
            sum.unwrap_err().to_string()
        };
        let missing = check().await;
        assert!(missing.contains("source"), "{missing}");
        failed.send_replace(true);
        assert_eq!(check().await, "another part of this S3 upload failed");
        engine.cancelled.store(true, Relaxed);
        assert_eq!(check().await, "S3 copy cancelled");
    }

    #[test]
    fn native_upload_identity_binds_parts_algorithm_and_boundaries() {
        let metadata: UploadState =
            serde_json::from_str(include_str!("../../tests/fixtures/s3-upload-v1.json")).unwrap();
        let metadata = metadata.metadata;
        let checksums = vec!["first".to_string(), "second".to_string()];
        let identity = |algorithm, size, part_size, checksums: &[String]| {
            upload_identity(algorithm, size, part_size, checksums, &metadata)
        };
        let native = identity(Algorithm::Sha256, 10, 5, &checksums);
        assert_ne!(native, identity(Algorithm::Md5, 10, 5, &checksums));
        assert_ne!(native, identity(Algorithm::Sha256, 11, 5, &checksums));
        assert_ne!(native, identity(Algorithm::Sha256, 10, 6, &checksums));
        assert_ne!(
            native,
            identity(Algorithm::Sha256, 10, 5, &["second".into(), "first".into()])
        );
        // Without request checksums the stored whole-file hash identifies the
        // contents, together with the part boundaries.
        let whole = identity(Algorithm::None, 10, 5, &[]);
        assert!(whole.starts_with("whole:"), "{whole}");
        assert_eq!(whole, identity(Algorithm::None, 10, 5, &checksums));
        assert_ne!(whole, identity(Algorithm::None, 11, 5, &[]));
        assert_ne!(whole, identity(Algorithm::None, 10, 6, &[]));
        let mut changed = metadata.clone();
        changed.hash = Some("0".repeat(64));
        assert_ne!(
            whole,
            upload_identity(Algorithm::None, 10, 5, &[], &changed)
        );
    }

    #[test]
    fn reads_unchanged_upload_record_from_4be9e58() {
        let fixture = include_str!("../../tests/fixtures/s3-upload-v1.json");
        let record: UploadState = serde_json::from_str(fixture).unwrap();
        assert_eq!(record.schema, 1);
        assert_eq!(record.algorithm, Algorithm::Sha256);
        assert!(record.completed.is_empty());
        let mut written = serde_json::to_value(&record).unwrap();
        // Now also written while it is empty: that is where parts are added.
        let completed = written.as_object_mut().unwrap().remove("completed");
        assert_eq!(completed, Some(serde_json::json!({})));
        assert_eq!(
            written,
            serde_json::from_str::<serde_json::Value>(fixture).unwrap()
        );
    }

    /// But a hash of an algorithm that this run does not use is replaced, and a
    /// part that changed is left out.
    #[test]
    fn a_new_partial_takes_over_the_sums_of_its_parts() {
        const PART: usize = 1000;
        let data: Vec<u8> = (0..3 * PART).map(|i| (i % 251) as u8).collect();
        let dir = crate::test_support::tempdir().unwrap();
        std::fs::write(dir.path().join("donor"), &data).unwrap();
        let donor = File::open(dir.path().join("donor")).unwrap();
        let sum = |mut sum: PartSum, part: usize| {
            sum.update(&data[part * PART..][..PART]);
            sum.finish()
        };
        let key = Some(Key::of(7));
        let old = PartCheck::new(key, HashAlgorithm::Xxh3);
        let keyed = sum(old.again("gmac-1-"), 0);
        let hash = sum(PartCheck::from(HashAlgorithm::Xxh3).sum(), 1);
        let changed = sum(PartCheck::from(HashAlgorithm::Xxh3).sum(), 0);
        let parts = BTreeMap::from([(0, keyed.clone()), (1, hash.clone()), (2, changed)]);
        let seed = |new: PartCheck| {
            let output = tempfile::tempfile().unwrap();
            output.set_len(data.len() as u64).unwrap();
            let sizes = (data.len() as u64, PART as u64);
            seed_download_parts(
                &donor,
                &output,
                sizes,
                &parts,
                (old, new),
                false,
                &|| Ok(()),
            )
            .unwrap()
        };
        assert_eq!(seed(old), [(0, keyed.clone()), (1, hash.clone())]);
        for key in [key, None] {
            let new = PartCheck::new(key, HashAlgorithm::Blake3);
            let copied = seed(new);
            let [(0, first), (1, second)] = &copied[..] else {
                panic!("{copied:?}");
            };
            assert_eq!(*first, keyed);
            assert_ne!(*second, hash);
            assert_eq!(*second, sum(new.again(second), 1));
        }
    }

    /// `State::add` relies on it.
    #[test]
    fn records_end_with_their_parts() {
        let mut upload: UploadState =
            serde_json::from_str(include_str!("../../tests/fixtures/s3-upload-v1.json")).unwrap();
        upload.part_key = Some(Key::of(7));
        let download = DownloadState {
            schema: 2,
            etag: "etag".into(),
            version: None,
            size: 1,
            part_size: 1,
            partial: "partial".into(),
            dev: 1,
            ino: 1,
            hash_algorithm: HashAlgorithm::Blake3,
            part_key: upload.part_key,
            parts: BTreeMap::new(),
        };
        let upload = serde_json::to_string(&upload).unwrap();
        assert!(upload.ends_with(r#","completed":{}}"#), "{upload}");
        let download = serde_json::to_string(&download).unwrap();
        assert!(download.ends_with(r#","parts":{}}"#), "{download}");
    }

    #[test]
    fn unlisted_checksum_recovery_requires_acknowledged_etag_checksum_and_length() {
        // ETags are opaque. Uploads whose part checksums are not listed (R2's
        // MD5, or none at all) reuse only parts recorded by this source's upload.
        for (algorithm, schema, name, checksum) in [
            (Algorithm::Md5, 2, "md5", "checksum"),
            (Algorithm::None, 3, "none", ""),
        ] {
            let mut record: UploadState =
                serde_json::from_str(include_str!("../../tests/fixtures/s3-upload-v1.json"))
                    .unwrap();
            record.algorithm = algorithm;
            record.schema = record.algorithm.schema();
            record.completed.insert(
                1,
                UploadedPart {
                    etag: "opaque-etag".into(),
                    checksum: checksum.into(),
                    length: 42,
                },
            );
            let value = serde_json::to_value(record).unwrap();
            // Earlier binaries reject this schema or algorithm name.
            assert_eq!(value["schema"], schema);
            assert_eq!(value["algorithm"], name);
            assert_eq!(
                value["completed"]["1"].get("checksum").is_some(),
                !checksum.is_empty()
            );
            let record: UploadState = serde_json::from_value(value).unwrap();
            assert!(record.acknowledged_part(1, "opaque-etag", checksum, 42));
            assert!(!record.acknowledged_part(2, "opaque-etag", checksum, 42));
            assert!(!record.acknowledged_part(1, "replaced-etag", checksum, 42));
            assert!(!record.acknowledged_part(1, "opaque-etag", "changed", 42));
            assert!(!record.acknowledged_part(1, "opaque-etag", checksum, 41));
        }
    }

    #[test]
    fn stored_comparison_hash_follows_priority_and_policy_rules() {
        let make_object =
            |meta: Option<(HashAlgorithm, &str)>, sha256: Option<&str>, crc64: Option<&str>| {
                Object {
                    key: "object".into(),
                    size: 6,
                    etag: "\"e\"".into(),
                    version: None,
                    metadata: meta.map(|(algorithm, hash)| Metadata {
                        kind: ObjectKind::File,
                        mode: 0o644,
                        uid: 0,
                        gid: 0,
                        mtime: 10,
                        nsec: 0,
                        hash: Some(hash.into()),
                        hash_algorithm: algorithm,
                    }),
                    checksums: crate::s3::checksum::ProviderChecksums {
                        sha256: sha256.map(str::to_owned),
                        crc64_nvme: crc64.map(str::to_owned),
                        md5: None,
                    },
                    mtime: 10,
                    revision: None,
                }
            };
        let engine_with = |extra: &[&str]| {
            let mut argv = vec!["cp", "--from", "s3://bucket", "object", "--as", "local"];
            argv.extend_from_slice(extra);
            engine(&argv)
        };
        let default = engine_with(&[]);
        let error_if_diff = engine_with(&["--if-exists=error-if-different"]);
        let hash = engine_with(&["--compare=hash"]);
        let compare_blake3 = engine_with(&["--compare=blake3"]);
        let compare_sha256 = engine_with(&["--compare=sha256"]);

        let strict = [&error_if_diff, &hash, &compare_blake3, &compare_sha256];

        // A stored syq hash wins over provider checksums; --compare hash still needs
        // the algorithm it compares with.
        let both = make_object(
            Some((HashAlgorithm::Blake3, "b3")),
            Some("s256"),
            Some("c64"),
        );
        let blake3 = Some((ComparisonAlgorithm::Hash(HashAlgorithm::Blake3), "b3"));
        for engine in [&default, &error_if_diff, &hash, &compare_blake3] {
            assert_eq!(engine.stored_comparison_hash(&both), blake3);
        }
        assert_eq!(compare_sha256.stored_comparison_hash(&both), None);

        // Only the default quick-check trusts provider checksums. Prefer CRC64NVME
        // to avoid computing a cryptographic hash when either checksum suffices.
        let sha_and_crc = make_object(None, Some("s256"), Some("c64"));
        assert_eq!(
            default.stored_comparison_hash(&sha_and_crc),
            Some((ComparisonAlgorithm::Crc64Nvme, "c64"))
        );
        let sha_only = make_object(None, Some("s256"), None);
        assert_eq!(
            default.stored_comparison_hash(&sha_only),
            Some((ComparisonAlgorithm::Hash(HashAlgorithm::Sha256), "s256"))
        );
        let crc_only = make_object(None, None, Some("c64"));
        assert_eq!(
            default.stored_comparison_hash(&crc_only),
            Some((ComparisonAlgorithm::Crc64Nvme, "c64"))
        );
        // Nor does anything else go by an MD5, which comes last.
        let with_md5 = |object: &Object| {
            let mut object = object.clone();
            object.checksums.md5 = Some("m".into());
            object
        };
        let crc = with_md5(&crc_only);
        assert_eq!(
            default.stored_comparison_hash(&with_md5(&make_object(None, None, None))),
            Some((ComparisonAlgorithm::Hash(HashAlgorithm::Md5), "m"))
        );
        assert_eq!(
            default.stored_comparison_hash(&crc),
            Some((ComparisonAlgorithm::Crc64Nvme, "c64"))
        );
        for engine in strict {
            assert_eq!(engine.stored_comparison_hash(&sha_and_crc), None);
            assert_eq!(engine.stored_comparison_hash(&crc_only), None);
            assert_eq!(engine.stored_comparison_hash(&crc), None);
        }
    }
}
