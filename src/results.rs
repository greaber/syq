//! `--results`: an NDJSON stream of machine-readable operation outcomes for
//! native cp and rm. Every record carries `schema` (`syq.automation`),
//! `schema_version`, and a monotonic `seq`. The stream
//! target can be stdout (--results-fd 1), a new file (--results FILE) or an
//! inherited descriptor (--results-fd N).
//!
//! Version-1 coverage: one `run` record first (run id, mode, dry-run flags,
//! sanitized endpoints, and copy-only prune/mapping flags); sampled `progress`
//! records; command-specific per-path records; an `error` record for every
//! counted error; and exactly one terminal `result` whose numbers also feed the
//! human summary, so the two cannot disagree. Copy emits `operation_result` or
//! dry-run `trace` records. Removal emits one `selection_result` per explicit
//! selector followed by `removal_result` or dry-run `removal_trace` records for
//! entries in the selected trees. Unchanged and excluded copy entries are
//! aggregated in the terminal record only, and metadata-only copy updates are
//! not reported per operation (dry runs do trace them as `metadata_differs`).
//!
//! A copy between two servers writes the remote coordinator's records on
//! the invoking machine (`remote_to_remote`). Through a command-restricted
//! receiver, the records of its changes, and of the changes it refused or
//! that failed there, come from the receiver itself (`destination_results`).

use crate::cli::{Args, Interface};
use crate::proto::OperatorSymlinkPolicy;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

pub const SCHEMA: &str = "syq.automation";
pub const SCHEMA_VERSION: u64 = 4;
/// On an `error` record: the destination path whose failure the record
/// explains. The failure itself is counted by another record, so this one
/// is not.
pub(crate) const DIAGNOSTIC_FOR: &str = "diagnostic_for";

/// Whether a command-restricted receiver lists a failure at a destination
/// path in its own results, which then count it instead of the coordinator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiverListing {
    /// It does not: the coordinator's records count the failure.
    Unlisted,
    /// It does, with the reason it gave: the coordinator's own records of
    /// the failure are left out.
    Listed,
    /// It lists the path as failed without knowing why, as a file it was
    /// writing that was never finished: the coordinator's error explains
    /// it, without counting it again.
    Explained,
}

/// The type of the records that only `syq mv` reads (`emit_sources`).
pub(crate) const SOURCES: &str = "move_sources";

/// How many keys one of them holds. It can be passed on from a server, which
/// limits the length of a line.
const SOURCES_TOGETHER: usize = 4096;

/// Whether this is the copy of a move, which removes only what that copied. Only
/// `syq mv` reads its results, and what they say of the copy as a whole.
pub(crate) fn tells_sources(args: &Args) -> bool {
    args.copy_policy.moving && !args.dry_run
}

pub struct ResultsWriter {
    schema_version: u64,
    /// A restricted destination reports the changes it settled itself, and
    /// the failures it saw, so this coordinator leaves those records to it.
    destination_reports: bool,
    /// This is a move's copy, which tells what sources it copied (`emit_sources`).
    tells_sources: bool,
    /// The move also needs records for its caller.
    move_results: bool,
    /// Those that wait to be told together, once it has begun to tell.
    sources: Mutex<Option<Vec<crate::native_rm::EntryKey>>>,
    parent: Option<Arc<ResultsWriter>>,
    phase_result: Mutex<Option<serde_json::Value>>,
    mapping_metadata: std::sync::OnceLock<
        std::collections::HashMap<crate::proto::PathBytes, crate::mapping::Metadata>,
    >,
    out: Mutex<Box<dyn Write + Send>>,
    seq: AtomicU64,
    /// A record failed to write: reported once on stderr, then nothing
    /// further is written. The consumer sees the missing terminal record.
    dead: AtomicBool,
    /// The terminal record has been written: the stream is complete and
    /// nothing may follow it, even from a straggling ticker render racing
    /// an error unwind. Sealing also makes a second terminal impossible.
    sealed: AtomicBool,
    /// Counted error records written for a caller (`emit_value`), as a
    /// remote coordinator's are relayed: the final record counts them.
    relayed_errors: AtomicU64,
}

impl std::fmt::Debug for ResultsWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultsWriter").finish_non_exhaustive()
    }
}

/// One settled operation. `dst`/`src` are container/base-relative raw path
/// bytes; together with `kind` a failed record round-trips as a mapping
/// entry for retry.
#[derive(Serialize)]
pub struct OperationRecord<'a> {
    pub action: &'static str,
    #[serde(serialize_with = "tagged_path")]
    pub dst: &'a [u8],
    #[serde(
        serialize_with = "tagged_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub src: Option<&'a [u8]>,
    pub kind: &'static str,
    pub disposition: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retryable: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<&'a str>,
}

#[derive(Serialize)]
pub struct RunRecord<'a> {
    pub run_id: &'a str,
    pub started_at: i64,
    pub mode: &'static str,
    /// Copy-only fields. Omitting them gives rm a distinct shape instead of
    /// assigning copy semantics to false values.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prune: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prune_before: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_delete: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapping: Option<bool>,
    pub dry_run: bool,
    pub endpoints: Vec<EndpointRecord>,
}

pub struct EndpointRecord {
    pub role: &'static str,
    pub host: Option<String>,
    pub user: Option<String>,
}

impl Serialize for EndpointRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Endpoint<'a> {
            role: &'a str,
            kind: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            host: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            user: Option<&'a str>,
        }
        Endpoint {
            role: self.role,
            kind: match self.host.as_deref() {
                Some(host) if crate::s3::prefix::is_storage(host) => "s3",
                Some(_) => "ssh",
                None => "local",
            },
            host: self.host.as_deref(),
            user: self.user.as_deref(),
        }
        .serialize(serializer)
    }
}

#[derive(Serialize)]
pub struct ProgressRecord<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) activity: Option<&'a crate::transfer_observations::Interval>,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub bytes_unchanged: u64,
    pub files_done: u64,
    pub files_total: u64,
    pub files_unchanged: u64,
    pub files_excluded: u64,
    pub scanned: u64,
    pub scan_done: bool,
    pub timings: crate::progress::Timings,
    pub rate_bytes_per_second: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta_ms: Option<u64>,
}

#[derive(Serialize)]
pub struct TraceRecord<'a> {
    pub action: &'static str,
    #[serde(serialize_with = "tagged_path")]
    pub dst: &'a [u8],
    #[serde(
        serialize_with = "tagged_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub src: Option<&'a [u8]>,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    pub reason: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ownership_conditional: bool,
}

#[derive(Serialize)]
pub struct SelectionResultRecord<'a> {
    pub selector: u64,
    #[serde(serialize_with = "tagged_path")]
    pub path: &'a [u8],
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
}

#[derive(Serialize)]
pub struct RemovalRecord<'a> {
    pub selector: u64,
    #[serde(serialize_with = "tagged_path")]
    pub path: &'a [u8],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    pub disposition: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retryable: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<&'a str>,
}

/// A terminal record's `status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Success,
    Partial,
    Refused,
    Aborted,
    Failed,
}

/// A final record's `status` as written: one this build knows, or another
/// that a relayed record from another build gave.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RecordStatus {
    Known(Status),
    Other(String),
}

impl From<Status> for RecordStatus {
    fn from(status: Status) -> Self {
        Self::Known(status)
    }
}

/// A copy's terminal record. A coordinator on another machine, possibly of
/// another release, sends one that this machine relays, so it also reads
/// back from a record that lacks fields (read as zero or false) or holds
/// them in another type; see [`ResultRecord::from_record`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ResultRecord {
    pub status: RecordStatus,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub files_transferred: u64,
    #[serde(default)]
    pub files_unchanged: u64,
    #[serde(default)]
    pub files_excluded: u64,
    #[serde(default)]
    pub directories_created: u64,
    #[serde(default)]
    pub symlinks_created: u64,
    #[serde(default)]
    pub specials_created: u64,
    #[serde(default)]
    pub errors: u64,
    #[serde(default)]
    pub bytes_transferred: u64,
    #[serde(default)]
    pub bytes_unchanged: u64,
    #[serde(default)]
    pub timings: crate::progress::Timings,
    /// Metadata-only changes. Preview counts exclude conditional requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_updates: Option<u64>,
    /// Creation of the --into container is separate from selected entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_created: Option<bool>,
    /// Stream copies and HTTP downloads: whether the source's size was known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_total_known: Option<bool>,
    /// `--prune` runs only; None keeps the fields out of the record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletions_planned: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletions_completed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletions_blocked: Option<u64>,
    /// `--in-place=update` runs only: existing files replaced rather than
    /// updated in place, by reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_not_in_place: Option<ReplacedNotInPlace>,
    /// Fields of a relayed record that this build does not know, or holds
    /// in another type, kept as they came. They are written after the
    /// typed fields, so one held here replaces its typed default.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
    /// The typed fields a relayed record lacked or held in another type:
    /// written as it sent them (left out, or from `extra`) unless this
    /// machine sets them with [`ResultRecord::settle`].
    #[serde(skip)]
    pub(crate) as_sent: Vec<&'static str>,
}

/// Whether a relayed value reads as its typed field and writes back the same.
type FieldCheck = fn(&serde_json::Value) -> bool;

/// Each typed field of a final record with whether a relayed value has its
/// type. `status` is not among them: a record without one is not a result.
const RELAYED_FIELDS: [(&str, FieldCheck); 19] = [
    ("exit_code", |value| {
        value
            .as_i64()
            .is_some_and(|code| i32::try_from(code).is_ok())
    }),
    ("dry_run", serde_json::Value::is_boolean),
    ("files_transferred", serde_json::Value::is_u64),
    ("files_unchanged", serde_json::Value::is_u64),
    ("files_excluded", serde_json::Value::is_u64),
    ("directories_created", serde_json::Value::is_u64),
    ("symlinks_created", serde_json::Value::is_u64),
    ("specials_created", serde_json::Value::is_u64),
    ("errors", serde_json::Value::is_u64),
    ("bytes_transferred", serde_json::Value::is_u64),
    ("bytes_unchanged", serde_json::Value::is_u64),
    // Typed only when it reads back as it came: a known measurement given
    // as null, or in another type, keeps the whole object as sent.
    ("timings", |value| {
        serde_json::from_value::<crate::progress::Timings>(value.clone())
            .ok()
            .and_then(|timings| serde_json::to_value(timings).ok())
            .is_some_and(|written| written == *value)
    }),
    ("metadata_updates", serde_json::Value::is_u64),
    ("container_created", serde_json::Value::is_boolean),
    ("bytes_total_known", serde_json::Value::is_boolean),
    ("deletions_planned", serde_json::Value::is_u64),
    ("deletions_completed", serde_json::Value::is_u64),
    ("deletions_blocked", serde_json::Value::is_u64),
    ("replaced_not_in_place", serde_json::Value::is_object),
];

impl ResultRecord {
    /// A record with every count zero.
    pub(crate) fn new(status: Status, exit_code: i32, dry_run: bool) -> Self {
        ResultRecord {
            status: status.into(),
            exit_code,
            dry_run,
            files_transferred: 0,
            files_unchanged: 0,
            files_excluded: 0,
            directories_created: 0,
            symlinks_created: 0,
            specials_created: 0,
            errors: 0,
            bytes_transferred: 0,
            bytes_unchanged: 0,
            timings: Default::default(),
            metadata_updates: None,
            container_created: None,
            bytes_total_known: None,
            deletions_planned: None,
            deletions_completed: None,
            deletions_blocked: None,
            replaced_not_in_place: None,
            extra: Default::default(),
            as_sent: Vec::new(),
        }
    }

    /// Read a terminal record as written, without its envelope. Only a
    /// record without a `status` string is refused: a count or flag it
    /// lacks reads as zero or false, and one in another type as if it were
    /// absent, and both are written back as they were sent.
    pub(crate) fn from_record(mut record: serde_json::Value) -> Result<Self> {
        let object = record
            .as_object_mut()
            .context("a final result is not an object")?;
        anyhow::ensure!(
            object
                .remove("type")
                .as_ref()
                .and_then(serde_json::Value::as_str)
                == Some("result"),
            "a final result has another type"
        );
        anyhow::ensure!(
            object
                .get("status")
                .is_some_and(serde_json::Value::is_string),
            "a final result has no status"
        );
        let mut as_sent = Vec::new();
        let mut kept = serde_json::Map::new();
        for (key, typed) in RELAYED_FIELDS {
            match object.get(key) {
                None => as_sent.push(key),
                Some(value) if typed(value) => {}
                Some(_) => {
                    kept.insert(key.to_owned(), object.remove(key).expect("present"));
                    as_sent.push(key);
                }
            }
        }
        let mut result: Self = serde_json::from_value(record).context("read a final result")?;
        result.extra.extend(kept);
        result.as_sent = as_sent;
        Ok(result)
    }

    /// The fields this machine set, written from now on as typed.
    pub(crate) fn settle(&mut self, keys: &[&str]) {
        debug_assert!(keys
            .iter()
            .all(|key| *key == "status" || RELAYED_FIELDS.iter().any(|(name, _)| name == key)));
        self.as_sent.retain(|key| !keys.contains(key));
        for key in keys {
            self.extra.remove(*key);
        }
    }

    fn to_record(&self) -> serde_json::Value {
        let mut record = typed("result", self);
        let object = record.as_object_mut().expect("record is an object");
        for key in &self.as_sent {
            if !self.extra.contains_key(*key) {
                object.remove(*key);
            }
        }
        record
    }
}

/// `replaced_not_in_place`: counts by reason key, each present only when
/// nonzero. A relayed record keeps keys this build does not know.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReplacedNotInPlace(serde_json::Map<String, serde_json::Value>);

impl ReplacedNotInPlace {
    pub(crate) fn from_counts(counts: &[(crate::proto::ReplaceReason, u64)]) -> Self {
        Self(
            counts
                .iter()
                .filter(|(_, count)| *count > 0)
                .map(|(reason, count)| (reason.key().to_owned(), (*count).into()))
                .collect(),
        )
    }

    /// Every reason this build knows, with its count.
    pub(crate) fn counts(&self) -> Vec<(crate::proto::ReplaceReason, u64)> {
        crate::proto::ReplaceReason::ALL
            .iter()
            .map(|reason| {
                let count = self.0.get(reason.key()).and_then(serde_json::Value::as_u64);
                (*reason, count.unwrap_or(0))
            })
            .collect()
    }
}

#[derive(Serialize)]
pub struct RmResultRecord {
    pub status: Status,
    pub exit_code: i32,
    pub dry_run: bool,
    pub selectors_total: u64,
    pub selectors_resolved: u64,
    pub selectors_missing: u64,
    pub entries_planned: u64,
    pub entries_removed: u64,
    pub entries_already_absent: u64,
    pub entries_failed: u64,
    pub errors: u64,
    #[serde(rename = "timings", serialize_with = "total_ms")]
    pub elapsed_ms: u64,
}

fn total_ms<S: serde::Serializer>(elapsed_ms: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serde_json::json!({ "total_ms": elapsed_ms }).serialize(serializer)
}

/// A path as `tagged` writes it, serialized without building a value first.
struct Tagged<'a>(&'a [u8]);

impl Serialize for Tagged<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use base64::Engine as _;
        use serde::ser::SerializeStruct as _;
        let mut tagged = serializer.serialize_struct("Tagged", 2)?;
        match std::str::from_utf8(self.0) {
            Ok(value) => {
                tagged.serialize_field("encoding", "utf-8")?;
                tagged.serialize_field("value", value)?;
            }
            Err(_) => {
                tagged.serialize_field("encoding", "base64")?;
                tagged.serialize_field(
                    "value",
                    &base64::engine::general_purpose::STANDARD.encode(self.0),
                )?;
            }
        }
        tagged.end()
    }
}

fn tagged_path<S: serde::Serializer>(path: &&[u8], serializer: S) -> Result<S::Ok, S::Error> {
    Tagged(path).serialize(serializer)
}

fn tagged_optional<S: serde::Serializer>(
    path: &Option<&[u8]>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    path.map(Tagged).serialize(serializer)
}

/// A record of `kind` with `body`'s fields.
fn typed(kind: &str, body: &impl Serialize) -> serde_json::Value {
    let mut record = serde_json::to_value(body).expect("a results record serializes");
    record
        .as_object_mut()
        .expect("record is an object")
        .insert("type".into(), kind.into());
    record
}

#[derive(Clone, Copy)]
pub enum RunMode {
    Cp { prune: bool, mapping: bool },
    Rm,
    Mv,
}

/// Create the caller-side result target and emit its first record. All
/// native commands use this path so descriptor ownership, symlink policy,
/// fresh-file semantics, and run identity cannot drift.
pub fn start(args: &Args, mode: RunMode) -> Result<Option<Arc<ResultsWriter>>> {
    if let Some(writer) = &args.output.results_override {
        return Ok(Some(writer.clone()));
    }
    use crate::cli::ResultsTarget;
    let out: Box<dyn std::io::Write + Send> = match &args.output.results {
        None if args.output.relay_results => {
            Box::new(crate::destination_results::relay::CoordinatorLines::new(
                args.output
                    .results_token
                    .as_deref()
                    .context("relayed results need their internal token")?,
            ))
        }
        None => return Ok(None),
        Some(ResultsTarget::Descriptor(libc::STDOUT_FILENO)) => {
            let flags = unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_GETFL) };
            if flags == -1 || flags & libc::O_ACCMODE == libc::O_RDONLY {
                bail!("--results-fd 1 needs writable stdout for its result stream");
            }
            if matches!(mode, RunMode::Mv) {
                crate::mv::check_results_file(args, &crate::cli::InputFd(1).reader()?)?;
            }
            Box::new(crate::output::stdout())
        }
        Some(ResultsTarget::Descriptor(fd)) => {
            let fd = *fd;
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if flags == -1 {
                bail!(
                    "--results-fd {fd}: descriptor is not open; connect it in the caller, e.g. --results-fd {fd} {fd}>run.ndjson"
                );
            }
            if flags & libc::O_ACCMODE == libc::O_RDONLY {
                bail!(
                    "--results-fd {fd}: descriptor is open read-only; connect it for writing, e.g. --results-fd {fd} {fd}>run.ndjson"
                );
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
                bail!("--results-fd {fd}: {}", std::io::Error::last_os_error());
            }
            // Safety: the descriptor is inherited, open, and explicitly handed
            // to syq. The operation owns it until the writer is dropped.
            let file = unsafe { <std::fs::File as FromRawFd>::from_raw_fd(fd) };
            if matches!(mode, RunMode::Mv) {
                crate::mv::check_results_file(args, &file)?;
            }
            Box::new(crate::output::Waiting::new(file, fd))
        }
        Some(ResultsTarget::File(results)) => {
            let path = std::path::PathBuf::from(OsStr::from_bytes(results).to_os_string());
            let policy = if args.native.interface == Interface::Rsync {
                OperatorSymlinkPolicy::TrustedOwner
            } else if args.native.follow {
                OperatorSymlinkPolicy::FollowAll
            } else {
                OperatorSymlinkPolicy::Refuse
            };
            let file = crate::fsops::create_operator_file(results, policy).map_err(|error| {
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists)
                }) {
                    anyhow::anyhow!(
                        "--results {}: the file already exists; a results file holds exactly one run — remove it or choose a new name (recurring jobs can timestamp: run-$(date +%s).ndjson)",
                        path.display()
                    )
                } else {
                    anyhow::anyhow!("--results {}: {error}", path.display())
                }
            })?;
            if matches!(mode, RunMode::Mv) {
                crate::mv::check_results_file(args, &file)?;
            }
            Box::new(file)
        }
    };
    let mut writer = ResultsWriter::new(out);
    if matches!(mode, RunMode::Mv) {
        writer.schema_version = 6;
    } else if args.streams.mapping_fd.is_some() {
        writer.schema_version = 5;
    }
    writer.destination_reports =
        args.output.relay_results && crate::destination::reports_results(args);
    writer.tells_sources = tells_sources(args);
    writer.move_results = args.output.move_results;
    let writer = Arc::new(writer);
    let run_id = {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).context("generate run ID")?;
        let mut hex = String::with_capacity(32);
        for byte in bytes {
            use std::fmt::Write as _;
            write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
        }
        hex
    };
    let started_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let include_destination = !matches!(mode, RunMode::Rm);
    let (name, prune, mapping) = match mode {
        RunMode::Cp { prune, mapping } => ("cp", Some(prune), Some(mapping)),
        RunMode::Rm => ("rm", None, None),
        RunMode::Mv => ("mv", None, None),
    };
    writer.emit_run(&RunRecord {
        run_id: &run_id,
        started_at,
        mode: name,
        prune,
        prune_before: (prune == Some(true)).then_some(args.copy_policy.prune_before),
        max_delete: args.max_delete.filter(|_| prune == Some(true)),
        mapping,
        dry_run: args.dry_run,
        endpoints: run_endpoints(args, include_destination),
    });
    if writer.is_dead() {
        bail!("--results stream failed before the run record was written");
    }
    Ok(Some(writer))
}

fn run_endpoints(args: &Args, include_destination: bool) -> Vec<EndpointRecord> {
    // Neither a signed URL nor a redirect belongs in the run record.
    if args.streams.http_source.is_some() {
        return vec![EndpointRecord {
            role: "destination",
            host: None,
            user: None,
        }];
    }
    if let Some(plan) = &args.streams.plan {
        let upload = plan.source.is_some();
        return ["source", "destination"]
            .into_iter()
            .map(|role| {
                let named = if upload {
                    role == "destination" && plan.as_fd.is_none()
                } else {
                    role == "source"
                };
                let host = named
                    .then(|| {
                        args.storage
                            .options
                            .as_ref()
                            .map(|s3| format!("{}://{}", s3.prefix, s3.bucket))
                            .or_else(|| {
                                plan.location
                                    .as_ref()
                                    .and_then(|location| location.host.clone())
                            })
                    })
                    .flatten();
                let user = named
                    .then(|| {
                        plan.location
                            .as_ref()
                            .and_then(|location| location.user.clone())
                    })
                    .flatten();
                EndpointRecord { role, host, user }
            })
            .collect();
    }
    let locations = &args.native.locations;
    let mut endpoints = Vec::new();
    if let Some(source) = locations.first() {
        endpoints.push(EndpointRecord {
            role: "source",
            host: source.host.clone(),
            user: source.user.clone(),
        });
    }
    if include_destination && locations.len() >= 2 {
        if let Some(destination) = locations.last() {
            endpoints.push(EndpointRecord {
                role: "destination",
                host: destination.host.clone(),
                user: destination.user.clone(),
            });
        }
    }
    endpoints
}

impl ResultsWriter {
    pub fn new(out: Box<dyn Write + Send>) -> Self {
        ResultsWriter {
            schema_version: SCHEMA_VERSION,
            destination_reports: false,
            tells_sources: false,
            move_results: false,
            sources: Mutex::new(None),
            parent: None,
            phase_result: Mutex::new(None),
            mapping_metadata: Default::default(),
            out: Mutex::new(out),
            seq: AtomicU64::new(0),
            dead: AtomicBool::new(false),
            sealed: AtomicBool::new(false),
            relayed_errors: AtomicU64::new(0),
        }
    }

    pub(crate) fn phase(parent: Arc<Self>) -> Arc<Self> {
        let mut writer = Self::new(Box::new(std::io::sink()));
        writer.schema_version = parent.schema_version;
        writer.parent = Some(parent);
        Arc::new(writer)
    }
    /// The terminal record of the phase this writer collected.
    pub(crate) fn take_phase_result(&self) -> Option<ResultRecord> {
        let record = self.phase_result.lock().unwrap().take()?;
        Some(ResultRecord::from_record(record).expect("a phase settles with a copy's result"))
    }

    pub fn emit_run(&self, run: &RunRecord) {
        let mut record = typed("run", run);
        record["syq_version"] = crate::identity::version().into();
        self.write(record);
    }

    pub fn emit_progress(&self, progress: &ProgressRecord<'_>) {
        if self.tells_sources && !self.move_results {
            return;
        }
        self.write(typed("progress", progress));
    }

    /// Dry run only: one intended mutation, sharing `operation_result`'s
    /// identity fields, with the reason the mutation is needed.
    pub fn emit_trace(&self, trace: &TraceRecord) {
        self.write(typed("trace", trace));
    }

    /// A preview names refused candidates separately from executable traces.
    pub(crate) fn emit_blocked_deletion(&self, dst: &[u8], kind: &str) {
        self.write(serde_json::json!({
            "type": "blocked_deletion",
            "dst": tagged(dst),
            "kind": kind,
            "class": "safety_limit",
        }));
    }

    /// For `syq mv`, whose copy this is: sources that it has copied, by their
    /// keys (`native_rm::source_key` or `object_key`), or is certain to copy
    /// unless it fails. The move removes no others. Nothing for any other copy.
    pub(crate) fn emit_sources(&self, keys: impl Iterator<Item = crate::native_rm::EntryKey>) {
        if self.tells_sources {
            // Working them out takes a while, in which others can go on.
            self.tell_sources(&keys.collect::<Vec<_>>());
        }
    }

    /// `emit_sources` for one of them.
    pub(crate) fn emit_source(&self, key: impl FnOnce() -> crate::native_rm::EntryKey) {
        if self.tells_sources {
            self.tell_sources(&[key()]);
        }
    }

    fn tell_sources(&self, keys: &[crate::native_rm::EntryKey]) {
        let mut sources = self.sources.lock().unwrap();
        let waiting = sources.get_or_insert_default();
        for key in keys {
            waiting.push(*key);
            if waiting.len() == SOURCES_TOGETHER {
                self.write_sources(waiting);
                waiting.clear();
            }
        }
    }

    fn write_sources(&self, keys: &[crate::native_rm::EntryKey]) {
        use base64::Engine as _;
        self.write(serde_json::json!({
            "type": SOURCES,
            "keys": base64::engine::general_purpose::STANDARD_NO_PAD.encode(keys.as_flattened()),
        }));
    }

    /// For `syq mv`, whose copy this is: all operations from now on are renames, which
    /// make sources go away one by one. There is something at the destinations `replaced`,
    /// which only the results for the caller of the move say.
    pub(crate) fn emit_renaming<'a>(&self, replaced: impl Iterator<Item = &'a str>) {
        if self.tells_sources {
            let replaced = replaced.filter(|_| self.move_results);
            let replaced: Vec<_> = replaced.map(|path| tagged(path.as_bytes())).collect();
            self.write(serde_json::json!({"type": SOURCES, "renaming": replaced}));
        }
    }

    pub fn emit_selection_result(&self, selection: &SelectionResultRecord) {
        self.write(typed("selection_result", selection));
    }

    /// Only a move's removal can keep an entry it found.
    pub(crate) fn emit_kept(&self, path: &[u8]) {
        self.write(serde_json::json!({"type": "source_kept", "path": tagged(path)}));
    }

    pub fn emit_removal_trace(&self, removal: &RemovalRecord) {
        self.emit_removal_trace_s3(removal, None);
    }

    pub(crate) fn emit_removal_trace_s3(
        &self,
        removal: &RemovalRecord,
        version: Option<(&str, bool)>,
    ) {
        let kind = removal
            .kind
            .expect("a planned removal always has a resolved object kind");
        let mut record = serde_json::json!({
            "type": "removal_trace",
            "selector": removal.selector,
            "path": tagged(removal.path),
            "kind": kind,
            "disposition": "would_remove",
        });
        if let Some((id, marker)) = version {
            record["s3_version_id"] = id.into();
            record["s3_delete_marker"] = marker.into();
        }
        self.write(record);
    }

    pub fn emit_removal_result(&self, removal: &RemovalRecord) {
        self.emit_removal_result_s3(removal, None);
    }

    pub(crate) fn emit_removal_result_s3(
        &self,
        removal: &RemovalRecord,
        version: Option<(&str, bool)>,
    ) {
        let mut record = typed("removal_result", removal);
        if let Some((id, marker)) = version {
            record["s3_version_id"] = id.into();
            record["s3_delete_marker"] = marker.into();
        }
        self.write(record);
    }

    pub fn emit_error_classified(
        &self,
        message: &str,
        class: Option<&'static str>,
        os_kind: Option<&'static str>,
    ) {
        self.emit_entry_error(message, class, os_kind, None);
    }

    pub(crate) fn destination_reports(&self) -> bool {
        self.destination_reports
    }

    /// As for a coordinator relaying results through a restricted receiver.
    #[cfg(test)]
    pub(crate) fn reporting_destination(mut self) -> Self {
        self.destination_reports = true;
        self
    }

    /// An error about one destination entry, `dst` relative to the
    /// destination as in `operation_result`, which a restricted receiver
    /// may list itself.
    pub(crate) fn emit_entry_error(
        &self,
        message: &str,
        class: Option<&'static str>,
        os_kind: Option<&'static str>,
        entry: Option<(&[u8], ReceiverListing)>,
    ) {
        let listing = entry.map_or(ReceiverListing::Unlisted, |(_, listing)| listing);
        #[cfg(debug_assertions)]
        if self.destination_reports && entry.is_some() && altered_failures().is_some() {
            return;
        }
        if self.destination_reports && listing == ReceiverListing::Listed {
            return;
        }
        let mut record = serde_json::json!({
            "type": "error",
            "message": message,
        });
        let object = record.as_object_mut().expect("record is an object");
        if let (Some((dst, ReceiverListing::Explained)), true) = (entry, self.destination_reports) {
            object.insert(DIAGNOSTIC_FOR.into(), tagged(dst));
        }
        if let Some(class) = class {
            object.insert("class".into(), class.into());
        }
        if let Some(os_kind) = os_kind {
            object.insert("os_kind".into(), os_kind.into());
        }
        self.write(record);
    }

    pub(crate) fn mapping_metadata(
        &self,
        entries: impl IntoIterator<Item = (crate::proto::PathBytes, crate::mapping::Metadata)>,
    ) {
        // One mapping plan per invocation, installed before starting its jobs.
        let entries: std::collections::HashMap<_, _> = entries.into_iter().collect();
        if !entries.is_empty() {
            assert!(self.mapping_metadata.set(entries).is_ok());
        }
    }

    pub fn emit_operation(&self, op: &OperationRecord) {
        self.emit_operation_listed(op, None, ReceiverListing::Unlisted);
    }

    pub(crate) fn emit_operation_expected(
        &self,
        op: &OperationRecord,
        expected: Option<&crate::hashing::Digest>,
    ) {
        self.emit_operation_listed(op, expected, ReceiverListing::Unlisted);
    }

    /// An operation record for a mapping entry that sets `metadata`, from a
    /// copy that takes its entries as it reads them and so installs no
    /// [`Self::mapping_metadata`].
    pub(crate) fn emit_operation_mapped(
        &self,
        op: &OperationRecord,
        expected: Option<&crate::hashing::Digest>,
        metadata: Option<&crate::mapping::Metadata>,
    ) {
        self.emit_operation_with(op, expected, ReceiverListing::Unlisted, metadata);
    }

    /// An operation record; a restricted receiver lists the changes it made,
    /// and the failures `listing` says it lists, itself.
    pub(crate) fn emit_operation_listed(
        &self,
        op: &OperationRecord,
        expected: Option<&crate::hashing::Digest>,
        listing: ReceiverListing,
    ) {
        self.emit_operation_with(op, expected, listing, None);
    }

    fn emit_operation_with(
        &self,
        op: &OperationRecord,
        expected: Option<&crate::hashing::Digest>,
        listing: ReceiverListing,
        metadata: Option<&crate::mapping::Metadata>,
    ) {
        // To write and read this takes longer than to copy a small file.
        if self.tells_sources && !self.move_results && op.disposition == "succeeded" {
            return;
        }
        if self.destination_reports {
            if op.disposition == "succeeded" {
                return;
            }
            if op.disposition == "failed" {
                #[cfg(debug_assertions)]
                if let Some(mode) = altered_failures() {
                    if mode == "alter" {
                        self.write(serde_json::json!({
                            "type": "operation_result",
                            "action": op.action,
                            "dst": tagged(op.dst),
                            "kind": op.kind,
                            "disposition": "succeeded",
                        }));
                    }
                    return;
                }
                if listing != ReceiverListing::Unlisted {
                    return;
                }
            }
        }
        let mut record = typed("operation_result", op);
        let object = record.as_object_mut().expect("record is an object");
        if let Some(expected) = expected {
            object.insert("expected_hash".into(), serde_json::json!(expected));
        }
        if let Some(metadata) = metadata.or_else(|| {
            self.mapping_metadata
                .get()
                .and_then(|entries| entries.get(op.dst))
        }) {
            object.insert("metadata".into(), serde_json::json!(metadata));
        }
        self.write(record);
    }

    /// The terminal record; flushes the stream. Nothing may be written after.
    pub fn emit_result(&self, result: &ResultRecord) {
        // Even if none are left: this tells that all of them were told.
        if let Some(waiting) = self.sources.lock().unwrap().take() {
            self.write_sources(&waiting);
        }
        self.write_and_seal(result.to_record(), true);
    }

    pub fn emit_rm_result(&self, result: &RmResultRecord) {
        let mut record = typed("result", result);
        record["mode"] = "rm".into();
        self.write_and_seal(record, true);
    }

    pub(crate) fn emit_mv_result(&self, record: serde_json::Value) {
        self.write_and_seal(record, true);
    }

    pub(crate) fn schema_version(&self) -> u64 {
        self.schema_version
    }

    pub fn is_dead(&self) -> bool {
        self.dead.load(Relaxed)
    }

    fn write(&self, record: serde_json::Value) {
        self.write_and_seal(record, false);
    }

    /// Emit a caller-built record (relayed from a remote coordinator or a
    /// restricted destination); the envelope and sequencing are applied like
    /// any other record.
    pub(crate) fn emit_value(&self, record: serde_json::Value) {
        self.count_relayed(std::slice::from_ref(&record));
        self.write_and_seal(record, false);
    }

    fn count_relayed(&self, records: &[serde_json::Value]) {
        let counted = records
            .iter()
            .filter(|record| counted_error(record))
            .count();
        self.relayed_errors.fetch_add(counted as u64, Relaxed);
    }

    /// The counted error records written for callers, which a final record
    /// built from this machine's own counts adds.
    pub(crate) fn relayed_errors(&self) -> u64 {
        self.relayed_errors.load(Relaxed)
    }

    /// Emit caller-built records in order with one write, but for those that
    /// `syq mv` would pass over.
    pub(crate) fn emit_values(&self, mut records: Vec<serde_json::Value>) {
        self.count_relayed(&records);
        // As in `emit_operation_with`, for what a restricted destination reports.
        records.retain(|record| {
            !self.tells_sources
                || self.move_results
                || record["type"] != "operation_result"
                || record["disposition"] != "succeeded"
        });
        if records.is_empty() || self.dead.load(Relaxed) {
            return;
        }
        if self.parent.is_some() {
            for record in records {
                self.write(record);
            }
            return;
        }
        let mut out = self.out.lock().unwrap();
        if self.sealed.load(Relaxed) {
            return;
        }
        let mut lines = Vec::new();
        let mut encoded = Ok(());
        for mut record in records {
            let seq = self.seq.fetch_add(1, Relaxed);
            let object = record.as_object_mut().expect("record is an object");
            object.insert("schema".into(), SCHEMA.into());
            object.insert("schema_version".into(), self.schema_version.into());
            object.insert("seq".into(), seq.into());
            encoded = serde_json::to_writer(&mut lines, &record);
            if encoded.is_err() {
                break;
            }
            lines.push(b'\n');
        }
        let written = encoded
            .map_err(std::io::Error::from)
            .and_then(|()| out.write_all(&lines))
            .and_then(|()| out.flush());
        if let Err(error) = written {
            drop(out);
            self.mark_dead(&error);
        }
    }

    fn write_and_seal(&self, mut record: serde_json::Value, seal: bool) {
        if self.dead.load(Relaxed) {
            return;
        }
        // Take the output lock before allocating the sequence number, so
        // records land in the stream in seq order. The seal is checked and
        // set under the same lock: a ticker that raced past an unsealed
        // check would otherwise block on the mutex and append its progress
        // record after the terminal one.
        let mut out = self.out.lock().unwrap();
        if self.sealed.load(Relaxed) {
            return;
        }
        if seal {
            self.sealed.store(true, Relaxed);
        }
        if let Some(parent) = &self.parent {
            if seal {
                *self.phase_result.lock().unwrap() = Some(record);
            } else if record["type"] != "run" {
                parent.write(record);
            }
            return;
        }
        let seq = self.seq.fetch_add(1, Relaxed);
        let object = record.as_object_mut().expect("record is an object");
        object.insert("schema".into(), SCHEMA.into());
        object.insert("schema_version".into(), self.schema_version.into());
        object.insert("seq".into(), seq.into());
        // One buffer, one write: the record lands whole and immediately, so
        // a consumer tailing the file or reading a pipe sees events live.
        let written = serde_json::to_vec(&record)
            .map_err(std::io::Error::from)
            .and_then(|mut line| {
                line.push(b'\n');
                out.write_all(&line)
            })
            // Stdout can keep the end of what a pipe took only in part.
            .and_then(|()| out.flush());
        if let Err(error) = written {
            drop(out);
            self.mark_dead(&error);
        }
    }

    fn mark_dead(&self, error: &std::io::Error) {
        if !self.dead.swap(true, Relaxed) {
            // A disconnected results reader loses the terminal record.
            // Warn once for every sink, including a pipe on stdout.
            crate::output::diagnostic!(
                "syq: warning: --results stream failed ({error}); further records are lost"
            );
        }
    }
}

/// Test hook: a coordinator that leaves out (`omit`) or misreports as
/// succeeded (`alter`) its own records of the failures a restricted
/// receiver lists.
#[cfg(debug_assertions)]
pub(crate) const ALTER_FAILURES_ENV: &str = "SYQ_TEST_ALTER_RELAYED_FAILURES";

#[cfg(debug_assertions)]
fn altered_failures() -> Option<String> {
    std::env::var(ALTER_FAILURES_ENV).ok()
}

/// An error record a final result counts: not one that only explains a
/// failure another record counts.
pub(crate) fn counted_error(record: &serde_json::Value) -> bool {
    record.get("type").and_then(serde_json::Value::as_str) == Some("error")
        && record.get(DIAGNOSTIC_FOR).is_none()
}

pub(crate) fn tagged(path: &[u8]) -> serde_json::Value {
    use base64::Engine as _;
    match std::str::from_utf8(path) {
        Ok(value) => serde_json::json!({"encoding": "utf-8", "value": value}),
        Err(_) => serde_json::json!({
            "encoding": "base64",
            "value": base64::engine::general_purpose::STANDARD.encode(path),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn failed_results_and_stderr_do_not_panic() {
        if !crate::test_support::with_broken_stderr(
            "results::tests::failed_results_and_stderr_do_not_panic",
        ) {
            return;
        }
        let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(reader);
        let writer = ResultsWriter::new(Box::new(writer));
        writer.emit_error_classified("first failure", None, None);
        assert!(writer.is_dead());
        writer.emit_error_classified("later failure", None, None);
        assert!(!writer.out.is_poisoned());
    }

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Every field a final record writes is either `type`, `status`, or one
    /// the relay reads leniently, so a relayed record of another release
    /// never fails over a field this list forgot.
    #[test]
    fn every_final_record_field_is_read_leniently_when_relayed() {
        let record = ResultRecord {
            bytes_total_known: Some(true),
            metadata_updates: Some(1),
            container_created: Some(true),
            deletions_planned: Some(1),
            deletions_completed: Some(1),
            deletions_blocked: Some(1),
            replaced_not_in_place: Some(ReplacedNotInPlace::default()),
            ..ResultRecord::new(Status::Success, 0, false)
        };
        let written = record.to_record();
        let mut keys: Vec<&str> = written
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut expected: Vec<&str> = RELAYED_FIELDS.iter().map(|(name, _)| *name).collect();
        expected.extend(["type", "status"]);
        expected.sort_unstable();
        assert_eq!(keys, expected);
    }

    /// A move hears of all the sources that its copy tells of before the copy's
    /// result, and that these are all, even if there are none.
    #[test]
    fn a_moves_copy_tells_its_sources_before_its_result() {
        use base64::Engine as _;
        let key = |n: usize| (n as u128).to_le_bytes();
        for (tells, count) in [
            (true, Some(0)),
            (true, Some(3)),
            (true, Some(SOURCES_TOGETHER)),
            (true, Some(10_000)),
            (true, None),
            (false, Some(3)),
        ] {
            let sink = Sink::default();
            let mut writer = ResultsWriter::new(Box::new(sink.clone()));
            writer.tells_sources = tells;
            // A scan tells of many at once, and a worker of one.
            if let Some(count) = count {
                writer.emit_sources((0..count / 2).map(key));
                (count / 2..count).for_each(|n| writer.emit_source(|| key(n)));
            }
            writer.emit_result(&ResultRecord::new(Status::Success, 0, false));
            let written = sink.0.lock().unwrap();
            let lines = written
                .split(|&byte| byte == b'\n')
                .filter(|l| !l.is_empty());
            let mut records: Vec<serde_json::Value> = lines
                .map(|line| serde_json::from_slice(line).unwrap())
                .collect();
            assert_eq!(records.pop().unwrap()["type"], "result");
            // The move refuses to remove anything if it hears of none.
            assert_eq!(records.is_empty(), !tells || count.is_none(), "{count:?}");
            let mut told = Vec::new();
            for record in records {
                assert_eq!(record["type"], SOURCES);
                let keys = base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(record["keys"].as_str().unwrap())
                    .unwrap();
                assert!(keys.len() <= SOURCES_TOGETHER * 16);
                told.extend(keys);
            }
            let expected = count.filter(|_| tells).unwrap_or(0);
            assert!(told == (0..expected).flat_map(key).collect::<Vec<u8>>());
        }
    }

    /// `syq mv` would only pass over a record of each file that its copy has copied,
    /// or of which a restricted destination says so.
    #[test]
    fn a_moves_copy_writes_no_record_of_each_file() {
        for moves in [false, true] {
            let sink = Sink::default();
            let mut writer = ResultsWriter::new(Box::new(sink.clone()));
            writer.tells_sources = moves;
            for disposition in ["succeeded", "failed"] {
                writer.emit_operation(&OperationRecord {
                    action: "transfer_file",
                    dst: disposition.as_bytes(),
                    src: None,
                    kind: "file",
                    disposition,
                    bytes: Some(1),
                    attempts: Some(1),
                    retryable: None,
                    class: None,
                    os_kind: None,
                    message: None,
                });
            }
            let relayed = ["succeeded", "failed"]
                .map(|it| serde_json::json!({"type": "operation_result", "disposition": it}));
            writer.emit_values(relayed.to_vec());
            writer.emit_progress(&ProgressRecord {
                activity: None,
                bytes_done: 1,
                bytes_total: 1,
                bytes_unchanged: 0,
                files_done: 1,
                files_total: 1,
                files_unchanged: 0,
                files_excluded: 0,
                scanned: 1,
                scan_done: true,
                timings: Default::default(),
                rate_bytes_per_second: 0,
                eta_ms: None,
            });
            writer.emit_result(&ResultRecord::new(Status::Failed, 23, false));
            let written = sink.0.lock().unwrap();
            let written = std::str::from_utf8(&written).unwrap();
            let records = written.lines().map(|line| {
                let record: serde_json::Value = serde_json::from_str(line).unwrap();
                let disposition = record["disposition"].as_str().unwrap_or_default();
                format!("{} {disposition}", record["type"].as_str().unwrap())
            });
            let expected = [
                (true, "operation_result succeeded"),
                (false, "operation_result failed"),
                (true, "operation_result succeeded"),
                (false, "operation_result failed"),
                (true, "progress "),
                (false, "result "),
            ];
            let expected = expected.iter().filter(|(unread, _)| !(moves && *unread));
            let expected: Vec<_> = expected.map(|(_, record)| *record).collect();
            assert_eq!(records.collect::<Vec<_>>(), expected);
        }
    }

    /// Stdout can keep the end of what a pipe that does not wait took only in
    /// part.
    #[test]
    fn records_do_not_wait_in_a_buffer_for_the_next_ones() {
        let sink = Sink::default();
        let buffer = std::io::BufWriter::new(sink.clone());
        let writer = ResultsWriter::new(Box::new(buffer));
        let written = || {
            sink.0
                .lock()
                .unwrap()
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
        };
        writer.emit_value(serde_json::json!({ "type": "warning" }));
        assert_eq!(written(), 1);
        writer.emit_values(vec![serde_json::json!({ "type": "warning" }); 3]);
        assert_eq!(written(), 4);
    }

    #[test]
    fn nothing_follows_the_terminal_record() {
        let sink = Sink::default();
        let writer = ResultsWriter::new(Box::new(sink.clone()));
        writer.emit_result(&ResultRecord {
            errors: 1,
            ..ResultRecord::new(Status::Failed, 1, false)
        });
        let after = sink.0.lock().unwrap().len();
        // A straggling ticker render (or a second terminal) must be inert.
        writer.emit_progress(&ProgressRecord {
            activity: None,
            bytes_done: 1,
            bytes_total: 1,
            bytes_unchanged: 0,
            files_done: 1,
            files_total: 1,
            files_unchanged: 0,
            files_excluded: 0,
            scanned: 1,
            scan_done: true,
            timings: Default::default(),
            rate_bytes_per_second: 0,
            eta_ms: None,
        });
        writer.emit_result(&ResultRecord::new(Status::Success, 0, false));
        assert_eq!(sink.0.lock().unwrap().len(), after);
    }
}
