//! What this machine last learned about the objects under one prefix, so that
//! a rerun can tell from the listing alone that a file has not changed.
//!
//! A listing gives an object's size, ETag and Last-Modified time, but not the
//! metadata stored with it: the source file's time, and whether it was a file
//! or a symlink. Every write of an object gives it a new Last-Modified time,
//! so an object listed with all three as they were when it was read is still
//! that object. Google Cloud Storage can replace its metadata without one, and give an
//! object another name without one. But its listings show the [`Revision`] of each
//! object. Two objects only have the same one if they were created in the same
//! microsecond, and one can only take the other's name if someone renames a folder.
//! HEAD reports whole seconds, though, and an object could be
//! written, read and written again within one. So an object is remembered only
//! if it was at least [`SETTLED`] seconds old, by the service's own clock,
//! when it was read.
//!
//! The response to an upload gives the ETag, but no time. A listed object
//! with that ETag has the contents this machine uploaded. If it was also
//! written while the upload ran, it is almost surely that upload: another
//! client would have to write the same bytes at the same moment. That is
//! enough for a copy that needs only the contents to match, and not for one
//! that also matches a stored time, mode or owner.
//!
//! The records are a cache. Without them, or when they cannot be read or
//! written, a copy asks about each object as it otherwise would.
use super::client::{Metadata, Object, ObjectKind};
use super::google::Revision;
use super::listing::engine::{split::Expected, Entry};
use super::state;
use crate::hashing::HashAlgorithm;
use crate::rooted::{RelativePath, Root, RootMetadata};
use anyhow::{ensure, Context, Result};
use std::{
    collections::HashMap,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering::Relaxed},
        Mutex, OnceLock,
    },
    time::{Instant, SystemTime},
};

/// How much older than the service's clock an object must be, in seconds, for
/// its Last-Modified time to tell it from any later one. More than the clocks
/// of one service's machines may differ.
const SETTLED: i64 = 10;
/// Seconds by which an upload's Last-Modified time may lie outside the time
/// from just before its request to its response, by the service's clock.
const SKEW: i64 = 2;
/// Days after which a record that no copy used is dropped.
const KEEP_DAYS: u16 = 90;
/// Fewer objects than this are not worth a listing, which costs about as
/// much as this many HEAD requests.
pub(super) const FEW: usize = 12;
/// The largest file whose contents are compared with an ETag. Hashing a larger
/// one takes more CPU time than a request about it.
pub(super) const COMPARED: u64 = 128 << 10;
/// A copy of fewer files than [`FEW`] remembers only those larger than this. It
/// reads a smaller one again about as soon as the records.
pub(super) const LARGE: u64 = 8 << 20;
/// After so many files whose contents differ, and none whose do not, the ETags
/// are taken to be something else than MD5s.
const MISSES: usize = 16;
const MATCHED: usize = usize::MAX;
/// Listed objects to keep for that at the most, which take up to 40 MB.
pub(super) const UNKNOWN: usize = 900_000;
/// Prefixes to note the places of the objects under, at the most.
const PLACES: usize = 16;
const MAGIC: &[u8; 16] = b"syq s3 seen v5\n\0";
const RECORD: usize = 120;

/// The object is the one recorded, or only its contents surely are, or it is another.
const SAME: u8 = 1;
const SAME_CONTENTS: u8 = 2;
const CHANGED: u8 = 3;

/// An object's size and ETag, in 8 bytes.
type Tag = [u8; 8];
fn tag<const N: usize>(size: u64, etag: &str) -> [u8; N] {
    // Some services quote ETags in responses to HEAD but not in listings.
    let etag = etag.trim_matches('"');
    let mut md5 = [0; 32];
    let etag = match can_be_md5(etag) {
        true => {
            md5.copy_from_slice(etag.as_bytes());
            md5.make_ascii_lowercase();
            &md5
        }
        false => etag.as_bytes(),
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes()).update(etag);
    first(hasher.finalize())
}
/// Whether an ETag can be the MD5 of an object's contents. After an upload in
/// parts, it has another form. One of this form is something else where a
/// service encrypted the object in some ways.
pub(super) fn can_be_md5(etag: &str) -> bool {
    let etag = etag.trim_matches('"').as_bytes();
    etag.len() == 32 && etag.iter().all(u8::is_ascii_hexdigit)
}
/// A local file as it is now: any change gives it another time of change
/// ([`crate::fsops::changes_will_show`]).
type FileId = [u8; 16];
fn file_id(file: &RootMetadata) -> FileId {
    let mut hasher = blake3::Hasher::new();
    // Earlier builds remembered files without asking whether changes will show.
    hasher.update(b"2");
    let times = [file.mtime as u64, file.ctime as u64];
    for part in [file.dev, file.ino, file.len].into_iter().chain(times) {
        hasher.update(&part.to_le_bytes());
    }
    hasher.update(&file.mtime_nsec.to_le_bytes());
    hasher.update(&file.ctime_nsec.to_le_bytes());
    first(hasher.finalize())
}
fn has_etag(object: &Object) -> bool {
    !object.etag.trim_matches('"').is_empty()
}
type KeyId = [u8; 12];
fn key_id(key: &str) -> KeyId {
    first(blake3::hash(key.as_bytes()))
}
fn first<const N: usize>(hash: blake3::Hash) -> [u8; N] {
    *hash.as_bytes().first_chunk().unwrap()
}
fn today() -> u16 {
    (time::OffsetDateTime::now_utc().unix_timestamp() / 86_400) as u16
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    key: KeyId,
    tag: Tag,
    size: u64,
    /// The object's Last-Modified time, or the latest it can be.
    modified: i64,
    mtime: i64,
    nsec: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    /// The last day a copy used this.
    day: u16,
    /// How much earlier an upload's Last-Modified time can be. 0 for an
    /// object that was read.
    span: u8,
    kind: ObjectKind,
    /// Whether the object has metadata stored by syq.
    stored: bool,
    /// The BLAKE3 hash stored with it.
    hash: Option<[u8; 32]>,
    /// The local file that was found to have its contents, though not its time.
    file: Option<FileId>,
    /// Whether only a listing has shown the object, so that what is stored with
    /// it is unknown.
    listed: bool,
    revision: Option<Revision>,
}
impl Record {
    fn new(
        key: &str,
        (size, etag): (u64, &str),
        (modified, span): (i64, u8),
        stored: Option<&Metadata>,
    ) -> Self {
        Self {
            key: key_id(key),
            tag: tag(size, etag),
            size,
            modified,
            mtime: stored.map_or(modified, |m| m.mtime),
            nsec: stored.map_or(0, |m| m.nsec),
            mode: stored.map_or(0, |m| m.mode),
            uid: stored.map_or(0, |m| m.uid),
            gid: stored.map_or(0, |m| m.gid),
            day: today(),
            span,
            kind: stored.map_or(ObjectKind::File, |m| m.kind),
            stored: stored.is_some(),
            hash: stored
                .filter(|m| m.hash_algorithm == HashAlgorithm::Blake3)
                .and_then(|m| Some(*blake3::Hash::from_hex(m.hash.as_deref()?).ok()?.as_bytes())),
            file: None,
            listed: false,
            revision: None,
        }
    }
    /// What a request reported.
    fn reported(object: &Object) -> Option<Self> {
        let (when, tag) = ((object.mtime, 0), (object.size, &*object.etag));
        has_etag(object).then(|| Self {
            revision: object.revision,
            ..Self::new(&object.key, tag, when, object.metadata.as_ref())
        })
    }
    /// What to remember of an object that was uploaded within these times, if that is of use.
    fn of_upload(
        key: &str,
        (size, etag): (u64, Option<&str>),
        stored: &Metadata,
        sent: std::ops::RangeInclusive<i64>,
    ) -> Option<Self> {
        let etag = etag.unwrap_or_default();
        // No response has told the time yet.
        if *sent.start() == i64::MIN || etag.trim_matches('"').is_empty() {
            return None;
        }
        let span = sent
            .end()
            .saturating_sub(*sent.start())
            .saturating_add(2 * SKEW);
        // One that took longer is asked about once.
        let span = u8::try_from(span).ok().filter(|span| *span <= 60)?;
        let when = (sent.end() + SKEW, span);
        Some(Self::new(key, (size, etag), when, Some(stored)))
    }
    /// Whether a listed object is still the one recorded.
    fn shows(&self, entry: &Entry) -> bool {
        let (Some(etag), Some((modified, _))) = (&entry.etag, entry.last_modified) else {
            return false;
        };
        self.within(modified) && entry.size == self.size && tag::<8>(entry.size, etag) == self.tag
    }
    /// Whether the object can have this Last-Modified time.
    fn within(&self, modified: i64) -> bool {
        (self.modified - i64::from(self.span)..=self.modified).contains(&modified)
    }
    /// The object as the request described it, without what only a request
    /// can tell: its ETag, version, and checksums. It can show whether the
    /// object needs replacing, and nothing else.
    fn object(&self, key: &str) -> Object {
        Object {
            key: key.to_owned(),
            size: self.size,
            etag: String::new(),
            version: None,
            metadata: self.stored.then_some(Metadata {
                kind: self.kind,
                mode: self.mode,
                uid: self.uid,
                gid: self.gid,
                mtime: self.mtime,
                nsec: self.nsec,
                hash: self
                    .hash
                    .map(|hash| blake3::Hash::from_bytes(hash).to_hex().to_string()),
                hash_algorithm: HashAlgorithm::Blake3,
            }),
            checksums: Default::default(),
            mtime: self.modified,
            revision: self.revision,
        }
    }
    /// Whether its last use is long enough ago to note another.
    fn fading(&self, today: u16) -> bool {
        self.day.saturating_add(KEEP_DAYS / 2) < today
    }
    fn encode(&self) -> [u8; RECORD] {
        let mut out = [0; RECORD];
        let flags = self.kind as u8
            | u8::from(self.stored) << 7
            | u8::from(self.hash.is_some()) << 6
            | u8::from(self.file.is_some()) << 5
            | u8::from(self.listed) << 4;
        let mut rest = &mut out[..];
        for field in [
            &self.key[..],
            &self.tag,
            &self.size.to_le_bytes(),
            &self.nsec.to_le_bytes(),
            &self.mode.to_le_bytes(),
            &self.uid.to_le_bytes(),
            &self.gid.to_le_bytes(),
            &self.modified.to_le_bytes(),
            &self.mtime.to_le_bytes(),
            &self.day.to_le_bytes(),
            &[self.span, flags],
            &self.hash.unwrap_or_default(),
            &self.file.unwrap_or_default(),
            &Revision::to_bytes(self.revision),
        ] {
            rest.write_all(field).expect("the fields fill a record");
        }
        out
    }
    fn decode(bytes: &[u8]) -> Self {
        let number = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let time = |at: usize| i64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        Self {
            key: bytes[..12].try_into().unwrap(),
            tag: bytes[12..20].try_into().unwrap(),
            size: u64::from_le_bytes(bytes[20..28].try_into().unwrap()),
            nsec: number(28),
            mode: number(32),
            uid: number(36),
            gid: number(40),
            modified: time(44),
            mtime: time(52),
            day: u16::from_le_bytes(bytes[60..62].try_into().unwrap()),
            span: bytes[62],
            kind: match bytes[63] & 0xf {
                0 => ObjectKind::File,
                1 => ObjectKind::Dir,
                _ => ObjectKind::Symlink,
            },
            stored: bytes[63] >> 7 != 0,
            hash: (bytes[63] >> 6 & 1 != 0).then(|| bytes[64..96].try_into().unwrap()),
            file: (bytes[63] >> 5 & 1 != 0).then(|| bytes[96..112].try_into().unwrap()),
            listed: bytes[63] >> 4 & 1 != 0,
            revision: Revision::from_bytes(bytes[112..].try_into().unwrap()),
        }
    }
}

/// Far more records than the copy has files.
#[derive(Debug)]
struct Large;
impl std::fmt::Display for Large {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("many more records than files")
    }
}
impl std::error::Error for Large {}

struct Place {
    /// Created by the first copy that saves something.
    directory: PathBuf,
    name: String,
}
impl Place {
    fn path(&self) -> Result<RelativePath> {
        RelativePath::new(self.name.as_bytes())
    }
    /// Hashes a file's contents together with what it is about, so that a
    /// file moved here from another name is not taken for this one.
    fn hasher(&self) -> blake3::Hasher {
        let mut hasher = blake3::Hasher::new();
        hasher.update(self.name.as_bytes());
        hasher
    }
    /// The records, if there are no more than `most`.
    fn read(&self, most: usize) -> Result<Vec<u8>> {
        if !self.directory.try_exists()? {
            return Ok(Vec::new());
        }
        let directory = state::check_private(&self.directory)?;
        ensure!(directory.mode() & 0o022 == 0, "others can write there");
        let (root, path) = (Root::open(&self.directory)?, self.path()?);
        if root.metadata_optional(&path)?.is_none() {
            return Ok(Vec::new());
        }
        let mut file = root.open_regular_read(&path)?;
        let found = file.metadata()?;
        ensure!(
            found.nlink() == 1
                && found.uid() == unsafe { libc::geteuid() }
                && found.mode() & 0o022 == 0,
            "not a private file owned by this user"
        );
        let most = most.saturating_mul(RECORD).saturating_add(4 << 20);
        if found.len() > most as u64 {
            return Err(Large.into());
        }
        let mut bytes = Vec::with_capacity(found.len() as usize + 1);
        file.read_to_end(&mut bytes)?;
        // A crash can leave a file cut short or filled with zeros.
        let (body, check) = bytes
            .split_last_chunk::<32>()
            .context("incomplete record")?;
        ensure!(
            body.starts_with(MAGIC) && self.hasher().update(body).finalize().as_bytes() == check,
            "damaged record"
        );
        bytes.truncate(bytes.len() - 32);
        Ok(bytes)
    }
    /// Write `records`, which are encoded and come in order, many at a time.
    fn write(&self, places: &[Expected], records: impl Iterator<Item = Vec<u8>>) -> Result<()> {
        let places = serde_json::to_vec(places)?;
        let root = state::private_directory(&self.directory)?;
        // Another copy may be saving at the same time. The last one counts.
        let mut random = [0; 8];
        getrandom::fill(&mut random)?;
        let random = u64::from_le_bytes(random);
        let temporary = RelativePath::new(format!("{random:016x}.tmp").as_bytes())?;
        let file = root.create_file(&temporary, 0o600)?;
        let written = (|| {
            let mut hash = self.hasher();
            let length = u32::try_from(places.len())?.to_le_bytes();
            let first = [&MAGIC[..], &length, &places].concat();
            for part in std::iter::once(first).chain(records) {
                hash.update(&part);
                (&file).write_all(&part)?;
            }
            (&file).write_all(hash.finalize().as_bytes())?;
            let m = file.metadata()?;
            root.rename_regular_if_same(&temporary, &self.path()?, (m.dev(), m.ino()))
        })();
        if written.is_err() {
            let _ = root.unlink(&temporary);
        }
        written.map(|_| ())
    }
    /// Remove the records of prefixes that no copy has used for long, and
    /// what a copy that was killed while saving left.
    fn expire(&self) {
        for entry in std::fs::read_dir(&self.directory)
            .into_iter()
            .flatten()
            .flatten()
        {
            let partial = entry.file_name().as_encoded_bytes().ends_with(b".tmp");
            let days = if partial { 1 } else { KEEP_DAYS };
            let old = |found: std::fs::Metadata| found.is_file() && age(&found) > days;
            if entry.metadata().is_ok_and(old) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}
/// What `work` makes of each of `items`, each on a thread of its own if there is room for it.
fn at_once<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let work = &work;
    std::thread::scope(|scope| {
        let started = items.iter().skip(1).map(|item| {
            let thread = std::thread::Builder::new();
            thread
                .spawn_scoped(scope, move || work(item))
                .map_err(|_| item)
        });
        let started: Vec<_> = started.collect();
        let first = items.first().map(work);
        let others = started.into_iter().map(|thread| match thread {
            Ok(thread) => thread
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            Err(item) => work(item),
        });
        first.into_iter().chain(others).collect()
    })
}
/// Days since a file was written.
fn age(found: &std::fs::Metadata) -> u16 {
    let written = found.modified().ok();
    let age = written.and_then(|written| SystemTime::now().duration_since(written).ok());
    age.map_or(0, |age| {
        (age.as_secs() / 86_400).try_into().unwrap_or(u16::MAX)
    })
}

/// Where the records start in what [`Place::read`] gives, and what is noted
/// before them.
fn places(bytes: &[u8]) -> Option<(usize, Vec<Expected>)> {
    let rest = bytes.get(MAGIC.len()..)?;
    let (length, rest) = rest.split_first_chunk()?;
    let length = u32::from_le_bytes(*length) as usize;
    let places = serde_json::from_slice(rest.get(..length)?).ok()?;
    let records = rest.len() - length;
    let whole = records.is_multiple_of(RECORD);
    whole.then_some((bytes.len() - records, places))
}

/// The records of one prefix.
pub(super) struct Seen {
    place: Option<Place>,
    /// [`MAGIC`], the length of [`Self::places`] and these as JSON, and the
    /// encoded records, in the order of their keys' hashes. Or nothing.
    old: Vec<u8>,
    /// Where the records start in `old`.
    start: usize,
    /// Where earlier listings found the objects under each prefix listed.
    places: Vec<Expected>,
    /// And where this copy's found them, if that is of use.
    found: Mutex<Vec<(String, Option<Expected>)>>,
    likely: OnceLock<Expected>,
    /// What listings have shown of the object of each record: nothing,
    /// [`SAME`], [`SAME_CONTENTS`] or [`CHANGED`].
    current: Box<[AtomicU8]>,
    learned: Mutex<Vec<Record>>,
    /// Listed objects, where [`Self::compare`] asked for them. What comes of
    /// comparing them is remembered for that very file: the stored times stay
    /// unknown, and another copy can have other files of the same times.
    unknown: Mutex<HashMap<KeyId, Shown>>,
    /// Those smaller than this.
    compares: AtomicU64,
    /// Files that did not have the contents of their objects, up to [`MISSES`],
    /// or [`MATCHED`] once one had.
    misses: AtomicUsize,
    /// How many objects listings have shown since then.
    shown: AtomicUsize,
    /// When this copy began to look at objects, at the latest, and what the
    /// clock said, in seconds.
    opened: (Instant, i64),
}

/// Notes of one thread, for all that ends when this is dropped. Threads that each put down what
/// they learn of one object after another would wait for each other.
pub(super) struct Learning<'a> {
    seen: &'a Seen,
    learned: Vec<Record>,
}
impl Learning<'_> {
    /// Remember an object this copy has just uploaded, `sent` within these
    /// times by the service's clock.
    pub fn uploaded(
        &mut self,
        key: &str,
        size: u64,
        etag: Option<&str>,
        stored: &Metadata,
        sent: std::ops::RangeInclusive<i64>,
    ) {
        if let Some(record) = Record::of_upload(key, (size, etag), stored, sent) {
            self.learned.extend(self.seen.to_put_down(record));
        }
    }
}
impl Drop for Learning<'_> {
    fn drop(&mut self) {
        if !self.learned.is_empty() {
            let mut learned = self.seen.learned.lock().unwrap();
            learned.append(&mut self.learned);
        }
    }
}

/// What a listing shows of an object, to compare with what is elsewhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Shown {
    /// Of its size and ETag.
    tag: [u8; 16],
    /// Its Last-Modified time, in seconds.
    modified: u32,
    /// The largest number stands for all that are larger.
    size: u32,
}
impl Shown {
    /// Nothing to compare with, or two pages showed different objects.
    const UNSURE: Self = Self {
        tag: [0; 16],
        modified: 0,
        size: u32::MAX,
    };
    pub fn new(entry: &Entry) -> Option<Self> {
        let (size, etag) = (entry.size, entry.etag.as_deref()?);
        let (modified, _) = entry.last_modified?;
        (!etag.trim_matches('"').is_empty()).then_some(Self {
            tag: tag(size, etag),
            // No service omits the time; without it there is nothing to compare.
            modified: modified.try_into().ok().filter(|time| *time != 0)?,
            size: size.try_into().unwrap_or(u32::MAX),
        })
    }
    pub fn size(&self) -> u64 {
        self.size.into()
    }
    /// Whether an object of these contents, uploaded in one piece, would have
    /// this ETag.
    pub fn has(&self, contents: &[u8]) -> bool {
        use md5::Digest as _;
        let md5 = u128::from_be_bytes(md5::Md5::digest(contents).into());
        self.tag == tag(contents.len() as u64, &format!("{md5:032x}"))
    }
    /// Whether another object of the same service has the same contents, and
    /// was there before this one was written.
    pub fn copies(&self, source: &Self) -> bool {
        self.tag == source.tag && i64::from(self.modified) > i64::from(source.modified) + SKEW
    }
}
impl Seen {
    /// What is remembered about the objects of `bucket` that copies under
    /// `names` saw. A copy of `plan` files leaves far larger records alone:
    /// reading and saving them would take longer than they save.
    pub fn open(endpoint: Option<&str>, bucket: &str, names: &str, plan: Option<usize>) -> Self {
        let identity = format!("{}\n{bucket}\n{names}", endpoint.unwrap_or("AWS"));
        let directory = crate::user_dirs::cache_dir().map(|base| base.join("syq/s3-seen"));
        Self::open_at(directory, &identity, plan)
    }
    #[cfg(test)]
    pub fn open_in(directory: &std::path::Path, identity: &str) -> Self {
        Self::open_at(Some(directory.join("seen")), identity, None)
    }
    /// As if the copy had started so many seconds later.
    #[cfg(test)]
    pub fn later(mut self, seconds: i64) -> Self {
        self.opened.1 += seconds;
        self
    }
    fn open_at(directory: Option<PathBuf>, identity: &str, plan: Option<usize>) -> Self {
        let most = plan.map_or(usize::MAX, |plan| plan.saturating_mul(64));
        let mut place = directory.map(|directory| Place {
            directory,
            name: blake3::hash(identity.as_bytes()).to_hex().to_string(),
        });
        let old = match place.as_ref().map(|place| place.read(most)) {
            Some(Ok(old)) => old,
            Some(Err(error)) if error.is::<Large>() => {
                place = None;
                Vec::new()
            }
            _ => Vec::new(),
        };
        let (start, places) = places(&old).unwrap_or((old.len(), Vec::new()));
        Self {
            current: (0..(old.len() - start) / RECORD)
                .map(|_| AtomicU8::new(0))
                .collect(),
            place,
            old,
            start,
            places,
            found: Mutex::default(),
            likely: OnceLock::new(),
            learned: Mutex::default(),
            unknown: Mutex::default(),
            compares: AtomicU64::new(0),
            misses: AtomicUsize::new(0),
            shown: AtomicUsize::new(0),
            opened: (
                Instant::now(),
                time::OffsetDateTime::now_utc().unix_timestamp(),
            ),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn len(&self) -> usize {
        self.current.len()
    }
    fn at(&self, index: usize) -> &[u8] {
        &self.old[self.start + index * RECORD..][..RECORD]
    }
    /// The position of the record about `key`.
    fn find(&self, key: &str) -> Option<usize> {
        if self.is_empty() {
            return None;
        }
        self.find_id(key_id(key))
    }
    fn find_id(&self, id: KeyId) -> Option<usize> {
        let (mut low, mut high) = (0, self.len());
        while low < high {
            let middle = low + (high - low) / 2;
            match self.at(middle)[..id.len()].cmp(&id) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Some(middle),
            }
        }
        None
    }
    /// Where the last listing found the objects under `prefix`.
    pub fn expected(&self, prefix: &str) -> Option<Expected> {
        let mut places = self.places.iter().chain(self.likely.get());
        places.find(|place| place.prefix() == prefix).cloned()
    }
    pub fn knows_places(&self) -> bool {
        !self.places.is_empty()
    }
    /// Expect the objects under `prefix` where the copies of those would be that
    /// `other` is told of right now, if the first `keys` there are in such a
    /// place. Returns whether they are.
    pub fn expect_copies(&self, prefix: &str, other: &Self, keys: &[String]) -> bool {
        let place = other.likely.get().map(|place| place.moved(prefix));
        let place = place.filter(|place| place.hold(keys));
        place.map(|place| self.expect(place)).is_some()
    }
    /// Expect objects at `place`, if no listing found any yet.
    pub fn expect(&self, place: Expected) {
        let _ = self.likely.set(place);
    }
    /// Note where a listing found the objects under `prefix`.
    pub fn found(&self, prefix: &str, places: Option<Expected>) {
        // A copy between buckets also lists both sooner if it knows that there
        // is something.
        let all = self.compares.load(Relaxed) == u64::MAX && self.shown() >= FEW;
        let places = places.or_else(|| all.then(|| Expected::somewhere(prefix, self.shown())));
        let mut found = self.found.lock().unwrap();
        found.retain(|(listed, _)| listed != prefix);
        found.push((prefix.to_owned(), places));
    }
    /// The object last seen at `key` ([`Record::object`]). With `metadata`,
    /// only if a listing can show that its metadata is still the same too.
    pub fn object(&self, key: &str, metadata: bool) -> Option<Object> {
        let record = Record::decode(self.at(self.find(key)?));
        (!record.listed && (!metadata || record.span == 0)).then(|| record.object(key))
    }
    /// Whether what a request reported at `key` has the contents of the object
    /// last seen there.
    pub fn has_contents_of(&self, key: &str, reported: &Object) -> bool {
        let last = self.find(key).map(|index| Record::decode(self.at(index)));
        has_etag(reported)
            && last.is_some_and(|last| last.tag == tag(reported.size, &reported.etag))
    }
    /// Whether `file`, as it is, was found to have the contents of the object
    /// last seen at `key`, and with `listed`, whether a listing has shown that
    /// this is still there.
    pub fn same_contents(&self, key: &str, file: &RootMetadata, listed: bool) -> bool {
        let same = |index: usize| {
            let last = Record::decode(self.at(index));
            last.kind == ObjectKind::File
                && last.file == Some(file_id(file))
                && (!listed || self.still(index, false))
        };
        self.find(key).is_some_and(same)
    }
    /// Whether `file` can be remembered, if it has the contents of its object:
    /// any later change must show in its times, which are those of `known`. Asked
    /// before it is read.
    pub fn can_remember(&self, file: &std::fs::File, known: &RootMetadata) -> bool {
        self.settled(known) && crate::fsops::changes_will_show(file, known.dev)
    }
    /// Whether `file` was old enough, before this copy looked at anything, for a
    /// later change to have another time. Some filesystems have no time of
    /// change.
    fn settled(&self, file: &RootMetadata) -> bool {
        self.opened.1 >= file.ctime.max(file.mtime).saturating_add(SKEW + 1)
    }
    /// Remember that `file`, which [`Self::can_remember`], has the contents of
    /// the object at `key`:
    /// the one just `reported`, or else the one last seen. `clock` is the
    /// service's time now.
    pub fn found_same(
        &self,
        key: &str,
        reported: Option<&Object>,
        file: &RootMetadata,
        clock: i64,
    ) {
        let record = match reported {
            Some(object) => Record::reported(object),
            None => self.find(key).map(|index| Record::decode(self.at(index))),
        };
        if let Some(record) = record {
            self.add_same(record, file, clock);
        }
    }
    /// The same for the object that a listing shows at `key`.
    pub fn found_listed(&self, key: &str, listed: Shown, file: &RootMetadata, clock: i64) {
        let modified = i64::from(listed.modified);
        let record = Record {
            tag: *listed.tag.first_chunk().unwrap(),
            listed: true,
            ..Record::new(key, (file.len, ""), (modified, 0), None)
        };
        self.add_same(record, file, clock);
    }
    fn add_same(&self, record: Record, file: &RootMetadata, clock: i64) {
        // The object had to be old enough as well.
        let began = clock.saturating_sub(self.opened.0.elapsed().as_secs() as i64 + 1);
        if record.modified != 0
            && began >= record.modified.saturating_add(SETTLED)
            && self.settled(file)
        {
            self.add(Record {
                file: Some(file_id(file)),
                day: today(),
                ..record
            });
        }
    }
    /// Note what a listing shows. Returns whether the object is still the
    /// one last seen at its key.
    pub fn listed(&self, entry: &Entry) -> bool {
        let id = key_id(&entry.key);
        let known = self.find_id(id);
        let record = known.map(|index| Record::decode(self.at(index)));
        let same = record.is_some_and(|record| record.shows(entry));
        if let Some((index, record)) = known.zip(record) {
            let shown = match same {
                true if record.revision == entry.revision => SAME,
                true => SAME_CONTENTS,
                false => CHANGED,
            };
            // Of two pages that show different objects, one is out of date.
            self.current[index].fetch_max(shown, Relaxed);
        }
        if self.compares() {
            // What is remembered to be a symlink is no copy of a file.
            let kind = record.map(|record| record.kind);
            let link = same && kind == Some(ObjectKind::Symlink);
            let limit = self.compares.load(Relaxed);
            // Only an ETag that can be an MD5 says something about a file.
            let tells = limit == u64::MAX || entry.etag.as_deref().is_some_and(can_be_md5);
            let listed = Shown::new(entry).filter(|_| entry.size < limit && tells && !link);
            let listed = listed.unwrap_or(Shown::UNSURE);
            let mut unknown = self.unknown.lock().unwrap();
            // Here too, two pages that differ say nothing, whichever is first.
            if let Some(before) = unknown.get_mut(&id) {
                if listed != *before {
                    *before = Shown::UNSURE;
                }
            } else {
                self.shown.fetch_add(1, Relaxed);
                if unknown.len() < UNKNOWN {
                    unknown.insert(id, listed);
                }
            }
        }
        same
    }
    /// Keep what listings show of all objects, to compare with other objects.
    pub fn compare_all(&self) {
        self.compares.store(u64::MAX, Relaxed);
    }
    /// How many objects listings have shown, if they are to be compared.
    pub fn shown(&self) -> usize {
        self.shown.load(Relaxed)
    }
    /// Keep what listings show of small objects that are not remembered.
    pub fn compare(&self) {
        self.compares.store(COMPARED + 1, Relaxed);
    }
    pub fn compares(&self) -> bool {
        self.compares.load(Relaxed) > 0
    }
    pub fn unknown(&self, key: &str) -> Option<Shown> {
        if !self.compares() || self.misses.load(Relaxed) == MISSES {
            return None;
        }
        let listed = self.unknown.lock().unwrap().get(&key_id(key)).copied();
        listed.filter(|listed| *listed != Shown::UNSURE)
    }
    /// Whether a listing has shown any object at `key`, if they are to be
    /// compared.
    pub fn shows(&self, key: &str) -> bool {
        self.compares() && self.unknown.lock().unwrap().contains_key(&key_id(key))
    }
    /// Note whether a file has the contents of its listed object. After many
    /// that differ, and none that does not, the ETags are probably no MD5s.
    pub fn compared(&self, same: bool) {
        let _ = self
            .misses
            .fetch_update(Relaxed, Relaxed, |misses| match same {
                true => Some(MATCHED),
                false => (misses < MISSES).then(|| misses + 1),
            });
    }
    /// Take back that listings have shown objects to be as they were: one of
    /// them did not hold, and another one follows.
    pub fn forget(&self) {
        for current in &self.current {
            for same in [SAME, SAME_CONTENTS] {
                let _ = current.compare_exchange(same, 0, Relaxed, Relaxed);
            }
        }
        self.forget_unknown();
    }
    pub fn forget_unknown(&self) {
        self.unknown.lock().unwrap().clear();
        self.shown.store(0, Relaxed);
    }
    /// [`Self::object`], if a listing has shown that it is still there.
    pub fn current(&self, key: &str, metadata: bool) -> Option<Object> {
        let still = self.still(self.find(key)?, metadata);
        still.then(|| self.object(key, metadata))?
    }
    /// Whether a listing has shown that the object of this record is still there. With
    /// `metadata`, that has to be the same too.
    fn still(&self, index: usize, metadata: bool) -> bool {
        match self.current[index].load(Relaxed) {
            SAME => true,
            SAME_CONTENTS => !metadata,
            _ => false,
        }
    }
    /// Remember what a request reported about `object`, if a later object at
    /// its key would look different in a listing. `clock` is the service's
    /// time before the request was sent.
    pub fn learn(&self, object: &Object, clock: i64) {
        // No service omits the time; without it there is nothing to compare.
        if object.mtime != 0 && clock >= object.mtime.saturating_add(SETTLED) {
            if let Some(record) = Record::reported(object) {
                self.add(record);
            }
        }
    }
    /// What one thread learns in a short time, which is put down together.
    pub fn learning(&self) -> Learning<'_> {
        Learning {
            seen: self,
            learned: Vec::new(),
        }
    }
    /// As [`Learning::uploaded`], for one object.
    pub fn uploaded(
        &self,
        key: &str,
        size: u64,
        etag: Option<&str>,
        stored: &Metadata,
        sent: std::ops::RangeInclusive<i64>,
    ) {
        if let Some(record) = Record::of_upload(key, (size, etag), stored, sent) {
            self.add(record);
        }
    }
    fn add(&self, record: Record) {
        if let Some(record) = self.to_put_down(record) {
            self.learned.lock().unwrap().push(record);
        }
    }
    /// `record` as it is to be put down, unless nothing in it is new.
    fn to_put_down(&self, mut record: Record) -> Option<Record> {
        self.place.as_ref()?;
        let known = self
            .find_id(record.key)
            .map(|index| Record::decode(self.at(index)));
        let same = |known: &Record| (known.tag, known.kind) == (record.tag, record.kind);
        if let Some(known) = known.filter(same) {
            // The file that had these contents still has them.
            record.file = record.file.or(known.file);
            if record.listed && !known.listed && known.within(record.modified) {
                let (file, day) = (record.file, record.day);
                record = Record { file, day, ..known };
            }
        }
        let same = known.is_some_and(|known| {
            let day = record.day;
            !known.fading(day) && Record { day, ..known } == record
        });
        (!same).then_some(record)
    }
    /// Save what this copy learned. A failure costs only the next copy's time.
    pub fn save(&self) {
        let learned = std::mem::take(&mut *self.learned.lock().unwrap());
        let today = today();
        let used = |index: usize| self.still(index, false);
        let fading = (0..self.len())
            .any(|index| used(index) && Record::decode(self.at(index)).fading(today));
        // A copy that names many directories lists each a page at a time.
        let found = std::mem::take(&mut *self.found.lock().unwrap());
        let mut places = Vec::new();
        for place in &self.places {
            if found.iter().all(|(prefix, _)| prefix != place.prefix()) {
                places.push(place.clone());
            }
        }
        places.extend(found.into_iter().filter_map(|(_, place)| place));
        places.sort_unstable_by(|a, b| a.prefix().cmp(b.prefix()));
        places.truncate(PLACES);
        let known = |place: &Expected| self.places.iter().any(|old| old.agrees(place));
        let moved = places.len() != self.places.len() || !places.iter().all(known);
        // A copy this small asks about each object anyway.
        let nowhere = places.is_empty() && self.places.is_empty();
        // But reading a large file again takes longer.
        let read = learned
            .iter()
            .any(|record| record.file.is_some() && record.size > LARGE);
        let few = self.is_empty() && learned.len() < FEW && nowhere && !read;
        let nothing = few || (learned.is_empty() && !fading && !moved);
        let Some(place) = self.place.as_ref().filter(|_| !nothing) else {
            return;
        };
        // Keys are hashes, so about as many belong to each of these parts. They can be put in
        // order at the same time.
        const PART: usize = 1 << 14;
        let count = (learned.len() + self.len()).div_ceil(PART);
        let part_of = |key: &[u8]| {
            let first = u32::from_be_bytes(key[..4].try_into().unwrap());
            ((u64::from(first) * count as u64) >> 32) as usize
        };
        let old = self.old[self.start..].as_chunks::<RECORD>().0;
        let mut parts = Vec::with_capacity(count);
        for part in 0..count {
            let ends = |of: usize| old.partition_point(|record| part_of(&record[..]) < of);
            parts.push((ends(part)..ends(part + 1), Vec::new()));
        }
        for (index, record) in learned.iter().enumerate() {
            parts[part_of(&record.key)].1.push((record.key, index));
        }
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        let merged = parts.chunks(threads.min(16)).flat_map(|parts| {
            at_once(parts, |(old, new)| {
                self.merge(old.clone(), new, &learned, today)
            })
        });
        if place.write(&places, merged).is_ok() {
            place.expire();
        }
    }

    /// The `old` records that are to be kept and the `new` ones, which are at these places in
    /// what this copy has `learned`, encoded and in order.
    fn merge(
        &self,
        old: std::ops::Range<usize>,
        new: &[(KeyId, usize)],
        learned: &[Record],
        today: u16,
    ) -> Vec<u8> {
        // The last of several about one key: a HEAD, then the upload.
        let mut new = new.to_vec();
        new.sort_unstable_by_key(|(key, index)| (*key, std::cmp::Reverse(*index)));
        new.dedup_by_key(|(key, _)| *key);
        let mut encoded = Vec::with_capacity((old.len() + new.len()) * RECORD);
        let mut old = old
            .map(|index| {
                let record = Record::decode(self.at(index));
                match self.still(index, false) {
                    true => Record {
                        day: today,
                        ..record
                    },
                    false => record,
                }
            })
            .filter(|record| record.day.saturating_add(KEEP_DAYS) >= today)
            .peekable();
        for (key, index) in new {
            while let Some(record) = old.next_if(|record| record.key < key) {
                encoded.extend_from_slice(&record.encode());
            }
            old.next_if(|record| record.key == key);
            encoded.extend_from_slice(&learned[index].encode());
        }
        old.for_each(|record| encoded.extend_from_slice(&record.encode()));
        encoded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_790_000_000;

    fn metadata(mtime: i64) -> Metadata {
        Metadata {
            kind: ObjectKind::Symlink,
            mode: 0o640,
            uid: 1,
            gid: 2,
            mtime,
            nsec: 3,
            hash: (mtime > 0).then(|| blake3::hash(b"data").to_hex().to_string()),
            hash_algorithm: HashAlgorithm::Blake3,
        }
    }
    fn object(key: &str, etag: &str, modified: i64) -> Object {
        Object {
            key: key.into(),
            size: 4,
            etag: format!("\"{etag}\""),
            version: None,
            metadata: Some(metadata(-5)),
            checksums: Default::default(),
            mtime: modified,
            revision: None,
        }
    }
    fn entry(key: &str, etag: &str, modified: i64) -> Entry {
        Entry {
            key: key.into(),
            size: 4,
            last_modified: Some((modified, 999_000_000)),
            etag: Some(etag.into()),
            storage_class: None,
            revision: None,
        }
    }
    /// Among enough others to be worth keeping.
    fn save(seen: &Seen) {
        if seen.is_empty() {
            for i in 0..FEW {
                seen.learn(&object(&format!("other {i}"), "1", NOW), NOW + SETTLED);
            }
        }
        seen.save();
    }
    fn open(directory: &std::path::Path) -> Seen {
        Seen::open_at(Some(directory.join("seen")), "a prefix", None)
    }

    struct Bucket;
    impl crate::s3::listing::engine::Store for Bucket {
        async fn page(
            &self,
            _: &str,
            _: bool,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<crate::s3::listing::engine::Page> {
            unreachable!()
        }
    }

    fn sized(key: &str, size: u64, etag: &str) -> Entry {
        Entry {
            size,
            ..entry(key, etag, NOW)
        }
    }

    /// All else can be the same: at Google Cloud Storage, metadata can be replaced in place,
    /// and a folder that gets another name brings objects with the times that they had.
    #[test]
    fn metadata_is_the_same_only_if_a_listing_shows_it() {
        let temp = crate::test_support::tempdir().unwrap();
        let revision = |generation, count| Some(Revision::new(generation, count));
        let seen = open(temp.path());
        let known = Object {
            revision: revision("5", "1"),
            ..object("k", "x", NOW)
        };
        seen.learn(&known, NOW + SETTLED);
        seen.learn(&object("unknown", "x", NOW), NOW + SETTLED);
        save(&seen);
        let shown = |key: &str, listed: &[Option<Revision>]| {
            let seen = open(temp.path());
            let list = || {
                for revision in listed {
                    let same = seen.listed(&Entry {
                        revision: *revision,
                        ..entry(key, "x", NOW)
                    });
                    assert!(same);
                }
            };
            list();
            assert!(seen.current(key, false).is_some());
            seen.forget();
            assert!(seen.current(key, false).is_none());
            list();
            seen.current(key, true)
        };
        let same = shown("k", &[revision("5", "1")]).unwrap();
        assert_eq!(same.revision, known.revision);
        // The SDK doesn't tell, and of two pages one is out of date.
        for listed in [
            &[revision("5", "2")][..],
            &[revision("6", "1")],
            &[None],
            &[revision("5", "1"), None],
            &[revision("5", "2"), revision("5", "1")],
        ] {
            assert!(shown("k", listed).is_none(), "{listed:?}");
        }
        assert!(shown("unknown", &[revision("5", "1")]).is_none());
        assert_eq!(shown("unknown", &[None]).unwrap().revision, None);
    }

    #[test]
    fn pages_that_differ_leave_nothing_to_compare() {
        let temp = crate::test_support::tempdir().unwrap();
        let (one, other) = ("0".repeat(32), "1".repeat(32));
        let small = sized("k", 4, &one);
        for second in [
            sized("k", 4, &other),
            sized("k", COMPARED + 1, &one),
            sized("k", 4, "abc-2"),
        ] {
            for pages in [[&small, &second], [&second, &small]] {
                let seen = Seen::open_in(temp.path(), "p/");
                seen.listed(pages[0]);
                assert!(seen.unknown("k").is_none(), "nothing asked for it");
                seen.compare();
                for page in pages {
                    seen.listed(page);
                }
                assert!(seen.unknown("k").is_none());
                seen.forget();
                seen.listed(&small);
                seen.listed(&small);
                assert_eq!(seen.unknown("k").unwrap().size(), 4);
            }
        }
    }

    #[test]
    fn a_file_is_remembered_for_the_very_object_it_was_compared_with() {
        let temp = crate::test_support::tempdir().unwrap();
        let etag = "ab".repeat(16);
        let path = temp.path().join("file");
        std::fs::write(&path, "data").unwrap();
        let old = SystemTime::now() - std::time::Duration::from_secs(3600);
        std::fs::File::open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let root = Root::open(temp.path()).unwrap();
        let file = root.metadata(&RelativePath::new(b"file").unwrap()).unwrap();
        // As if the file had been there for long.
        let file = RootMetadata {
            ctime: file.mtime,
            ..file
        };
        let plain = Object {
            metadata: None,
            ..object("k", &etag, NOW)
        };
        let clock = NOW + SETTLED + 100;
        let again = |change: &dyn Fn(&Seen)| {
            let seen = open(temp.path());
            change(&seen);
            seen.save();
            let seen = open(temp.path());
            seen.same_contents("k", &file, false)
        };
        save(&open(temp.path()));
        assert!(!again(&|_| ()));
        // Images of filesystems can have everything else in common.
        let elsewhere = RootMetadata {
            dev: file.dev + 1,
            ..file
        };
        assert!(!again(&|seen| {
            seen.found_same("k", Some(&plain), &elsewhere, clock)
        }));
        assert!(again(&|seen| seen.found_same(
            "k",
            Some(&plain),
            &file,
            clock
        )));
        // Asked about once more, also in other letters.
        let capitals = Object {
            etag: etag.to_uppercase(),
            ..plain.clone()
        };
        assert!(again(&|seen| seen.learn(&capitals, clock)));
        assert!(open(temp.path()).has_contents_of("k", &capitals));
        // The same bytes as a symlink's target.
        let link = object("k", &etag, NOW + 50);
        assert!(!again(&|seen| seen.learn(&link, clock)));
        assert!(!again(&|seen| seen.learn(&plain, clock)));
        // Without an ETag, nothing tells one object from another.
        let nameless = Object {
            etag: "\"\"".into(),
            ..plain.clone()
        };
        for etag in ["", "\"\""] {
            let nameless = Object {
                etag: etag.into(),
                ..plain.clone()
            };
            assert!(!again(&|seen| {
                seen.found_same("k", Some(&nameless), &file, clock)
            }));
        }
        assert!(!open(temp.path()).has_contents_of("k", &nameless));
    }

    #[test]
    fn a_remembered_symlink_is_not_compared_with_files() {
        let temp = crate::test_support::tempdir().unwrap();
        let etag = "0".repeat(32);
        let seen = Seen::open_in(temp.path(), "p/");
        for i in 0..FEW {
            // `metadata` is a symlink's.
            seen.learn(&object(&format!("k{i}"), &etag, NOW), NOW + SETTLED);
        }
        seen.save();
        let seen = Seen::open_in(temp.path(), "p/");
        seen.compare();
        assert!(seen.listed(&sized("k1", 4, &etag)));
        assert!(seen.unknown("k1").is_none());
        // It is, once it is another object.
        assert!(!seen.listed(&sized("k2", 4, &"1".repeat(32))));
        assert!(seen.unknown("k2").is_some());
    }

    #[test]
    fn etags_that_never_match_are_not_compared_for_long() {
        let temp = crate::test_support::tempdir().unwrap();
        for matches in [false, true] {
            let seen = Seen::open_in(temp.path(), "p/");
            seen.compare();
            seen.listed(&sized("k", 4, &"0".repeat(32)));
            for i in 0..2 * MISSES {
                seen.compared(matches && i == 3);
            }
            assert_eq!(seen.unknown("k").is_some(), matches);
        }
    }

    #[test]
    fn a_later_object_of_the_same_size_and_etag_is_a_copy() {
        let shown = |size, etag: &str, modified| {
            Shown::new(&Entry {
                key: "k".into(),
                size,
                last_modified: Some((modified, 0)),
                etag: Some(etag.into()),
                storage_class: None,
                revision: None,
            })
        };
        let source = shown(5 << 30, "\"abc-2\"", NOW).unwrap();
        let copies = |copy: Option<Shown>| copy.unwrap().copies(&source);
        assert!(copies(shown(5 << 30, "abc-2", NOW + 10)));
        assert!(!copies(shown(5 << 30, "abc-3", NOW + 10)));
        assert!(!copies(shown(6 << 30, "abc-2", NOW + 10)));
        // Nor one that could be older, by what two servers' clocks may differ.
        assert!(!copies(shown(5 << 30, "abc-2", NOW + SKEW)));
        assert_eq!(shown(1, "\"\"", NOW), None);
        assert!(shown(4, "8d777f385d3dfec8815d20f7496026dc", NOW)
            .unwrap()
            .has(b"data"));
        assert!(!shown(4, "8d777f385d3dfec8815d20f7496026dc", NOW)
            .unwrap()
            .has(b"date"));
    }

    #[test]
    fn places_last_until_a_listing_finds_others() {
        let temp = crate::test_support::tempdir().unwrap();
        let open = || Seen::open_in(temp.path(), "p/");
        let place = |prefix: &str, names: [&str; 2], count: usize| {
            let keys = names
                .iter()
                .flat_map(|name| (0..count).map(move |i| format!("{prefix}{name}/{i:04}")));
            let keys: Vec<_> = keys.collect();
            Expected::new(&Bucket, None, prefix, keys.len(), |at| &keys[at])
        };
        let (one, other) = (place("p/", ["a", "b"], 300), place("q/", ["c", "d"], 300));
        let seen = open();
        for i in 0..FEW {
            seen.learn(&object(&format!("p/a/{i}"), "etag", NOW), NOW + SETTLED);
        }
        seen.found("p/", one.clone());
        seen.found("q/", other.clone());
        seen.save();
        let written = || {
            let entry = std::fs::read_dir(temp.path().join("seen")).unwrap().next();
            entry.unwrap().unwrap().metadata().unwrap().ino()
        };
        let first = written();
        let seen = open();
        assert_eq!((seen.len(), seen.expected("p/")), (FEW, one.clone()));
        assert_eq!(seen.expected("r/"), None);
        // The same again, or a little more, is not worth writing.
        seen.found("q/", place("q/", ["c", "d"], 310));
        seen.save();
        assert_eq!(written(), first);
        // One that finds none says so. The others stay.
        let seen = open();
        seen.found("p/", None);
        seen.save();
        let seen = open();
        assert_eq!((seen.expected("p/"), seen.expected("q/")), (None, other));
        // Far more than are kept.
        for i in 0..2 * PLACES {
            let prefix = format!("s{i:02}/");
            seen.found(&prefix, place(&prefix, ["a", "b"], 300));
        }
        seen.save();
        let last = written();
        let seen = open();
        assert_eq!((seen.len(), seen.places.len()), (FEW, PLACES));
        for i in (0..2 * PLACES).rev() {
            let prefix = format!("s{i:02}/");
            seen.found(&prefix, place(&prefix, ["a", "b"], 300));
        }
        seen.found("q/", place("q/", ["c", "d"], 300));
        seen.save();
        assert_eq!(written(), last);
    }

    /// So many are put in order in several parts.
    #[test]
    fn many_records_are_saved_in_order_and_each_once() {
        let temp = crate::test_support::tempdir().unwrap();
        let key = |i: usize| format!("key {i}");
        let learn = |seen: &Seen, keys: std::ops::Range<usize>, etag| {
            for i in keys {
                seen.learn(&object(&key(i), etag, NOW), NOW + SETTLED);
            }
        };
        let seen = open(temp.path());
        learn(&seen, 0..40_000, "1");
        learn(&seen, 30_000..50_000, "2");
        seen.save();
        let seen = open(temp.path());
        assert_eq!(seen.len(), 50_000);
        learn(&seen, 45_000..60_000, "3");
        seen.save();
        let seen = open(temp.path());
        assert_eq!(seen.len(), 60_000);
        assert!((1..seen.len()).all(|i| seen.at(i - 1)[..12] < seen.at(i)[..12]));
        for (keys, etag) in [
            (0..30_000, "1"),
            (30_000..45_000, "2"),
            (45_000..60_000, "3"),
        ] {
            for i in keys.step_by(7) {
                let last = object(&key(i), etag, NOW);
                assert!(seen.has_contents_of(&key(i), &last), "{i}");
            }
        }
    }

    #[test]
    fn records_survive_and_the_last_one_about_a_key_counts() {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = open(temp.path());
        assert!(seen.is_empty());
        seen.learn(&object("a", "1", NOW), NOW + SETTLED);
        seen.learn(&object("b", "old", NOW), NOW + SETTLED);
        seen.uploaded("b", 4, Some("new"), &metadata(8), NOW + 100..=NOW + 103);
        save(&seen);

        let seen = open(temp.path());
        assert!(seen.object("c", false).is_none());
        let a = seen.object("a", true).unwrap();
        assert_eq!((a.size, a.mtime), (4, NOW));
        assert_eq!(a.metadata, Some(metadata(-5)));
        // An upload's exact time is unknown, so its stored metadata could
        // have been replaced since.
        assert!(seen.object("b", true).is_none());
        assert_eq!(seen.object("b", false).unwrap().metadata, Some(metadata(8)));

        // Another copy adds to them.
        seen.learn(&object("c", "2", NOW), NOW + SETTLED);
        seen.save();
        let seen = open(temp.path());
        assert_eq!(seen.len(), FEW + 3);
        assert!(seen.object("a", true).is_some() && seen.object("c", true).is_some());
    }

    #[test]
    fn a_listing_must_show_the_same_etag_size_and_time() {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = open(temp.path());
        seen.learn(&object("a", "1", NOW), NOW + SETTLED);
        seen.uploaded("b", 4, Some("1"), &metadata(8), NOW..=NOW + 3);
        save(&seen);
        let shows = |entry: Entry| {
            let seen = open(temp.path());
            let same = seen.listed(&entry);
            assert_eq!(seen.current(&entry.key, false).is_some(), same);
            same
        };
        assert!(shows(entry("a", "1", NOW)));
        for modified in [NOW - SKEW, NOW, NOW + 3 + SKEW] {
            assert!(shows(entry("b", "1", modified)), "{modified}");
        }
        let larger = Entry {
            size: 5,
            ..entry("a", "1", NOW)
        };
        let timeless = Entry {
            last_modified: None,
            ..entry("a", "1", NOW)
        };
        for other in [
            entry("a", "2", NOW),
            entry("a", "1", NOW + 1),
            entry("b", "1", NOW - SKEW - 1),
            entry("b", "1", NOW + 3 + SKEW + 1),
            larger,
            timeless,
        ] {
            assert!(!shows(other.clone()), "{other:?}");
        }
        // Once a listing has shown another object, an older page of it
        // cannot take that back.
        let seen = open(temp.path());
        assert!(seen.listed(&entry("a", "1", NOW)));
        assert!(!seen.listed(&entry("a", "2", NOW + 1)));
        assert!(seen.listed(&entry("a", "1", NOW)));
        assert!(seen.current("a", false).is_none());
    }

    #[test]
    fn what_a_listing_could_not_tell_apart_is_not_remembered() {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = open(temp.path());
        // Too new, or by a clock that no response has told yet.
        seen.learn(&object("new", "1", NOW), NOW + SETTLED - 1);
        seen.learn(&object("no clock", "1", NOW), i64::MIN);
        seen.learn(&object("no etag", "", NOW), NOW + SETTLED);
        seen.uploaded("no etag", 4, None, &metadata(8), NOW..=NOW);
        for end in [i64::MIN, NOW] {
            seen.uploaded("no clock", 4, Some("1"), &metadata(8), i64::MIN..=end);
        }
        seen.uploaded("slow", 4, Some("1"), &metadata(8), NOW..=NOW + 600);
        assert!(seen.learned.lock().unwrap().is_empty());
        // Nor is anything where it cannot be saved.
        let seen = Seen::open_at(None, "a prefix", None);
        seen.learn(&object("a", "1", NOW), NOW + SETTLED);
        assert!(seen.learned.lock().unwrap().is_empty());
    }

    #[test]
    fn a_small_copy_leaves_far_larger_records_alone() {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = open(temp.path());
        for i in 0..(4 << 20) / RECORD + 2000 {
            seen.learn(&object(&format!("{i}"), "1", NOW), NOW + SETTLED);
        }
        seen.save();
        let small = |plan| Seen::open_at(Some(temp.path().join("seen")), "a prefix", Some(plan));
        let seen = small(20);
        assert!(seen.is_empty());
        seen.learn(&object("a", "1", NOW), NOW + SETTLED);
        save(&seen);
        assert!(!small(1000).is_empty());
        assert!(open(temp.path()).object("a", true).is_none());
    }

    /// Another user could put the records of one prefix in place of another's.
    #[test]
    fn records_where_others_can_write_are_not_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = crate::test_support::tempdir().unwrap();
        let mode = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(temp.path().join("seen"), mode).unwrap();
        };
        save(&open(temp.path()));
        assert!(!open(temp.path()).is_empty());
        mode(0o770);
        assert!(open(temp.path()).is_empty());
        // Saving again makes the directory private.
        save(&open(temp.path()));
        assert!(!open(temp.path()).is_empty());
        mode(0o500);
        assert!(!open(temp.path()).is_empty());
        mode(0o700);
        let seen = open(temp.path());
        let path = temp.path().join("seen").join(&seen.place.unwrap().name);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(open(temp.path()).is_empty());
    }

    #[test]
    fn records_moved_from_another_prefix_are_not_read() {
        let temp = crate::test_support::tempdir().unwrap();
        let directory = temp.path().join("seen");
        let other = || Seen::open_at(Some(directory.clone()), "another prefix", None);
        save(&open(temp.path()));
        save(&other());
        let path = |seen: &Seen| directory.join(&seen.place.as_ref().unwrap().name);
        std::fs::rename(path(&other()), path(&open(temp.path()))).unwrap();
        assert!(open(temp.path()).is_empty());
    }

    /// Copies that learn nothing still keep what they use.
    #[test]
    fn records_in_use_are_renewed() {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = open(temp.path());
        seen.learn(&object("a", "1", NOW), NOW + SETTLED);
        seen.learn(&object("b", "1", NOW), NOW + SETTLED);
        for record in seen.learned.lock().unwrap().iter_mut() {
            record.day -= KEEP_DAYS / 2 + 1;
        }
        save(&seen);
        let day = |key: &str| {
            let seen = open(temp.path());
            Record::decode(seen.at(seen.find(key).unwrap())).day
        };
        let seen = open(temp.path());
        assert!(seen.listed(&entry("a", "1", NOW)));
        seen.save();
        assert_eq!(day("a"), today());
        assert!(day("b") < today());
        // Asking about one renews it too.
        let seen = open(temp.path());
        seen.learn(&object("b", "1", NOW), NOW + SETTLED);
        seen.save();
        assert_eq!(day("b"), today());
    }

    /// Also by a copy that needs only its contents, if its metadata may be new.
    #[test]
    fn a_record_of_the_same_contents_is_renewed() {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = open(temp.path());
        seen.learn(&object("a", "1", NOW), NOW + SETTLED);
        seen.learned.lock().unwrap()[0].day -= KEEP_DAYS / 2 + 1;
        save(&seen);
        let seen = open(temp.path());
        let revised = Entry {
            revision: Some(Revision::new("5", "2")),
            ..entry("a", "1", NOW)
        };
        assert!(seen.listed(&revised) && seen.current("a", true).is_none());
        seen.save();
        let seen = open(temp.path());
        let record = Record::decode(seen.at(seen.find("a").unwrap()));
        assert_eq!(record.day, today());
    }

    #[test]
    fn unused_records_and_files_expire() {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = open(temp.path());
        for key in ["used", "unused"] {
            seen.learn(&object(key, "1", NOW), NOW + SETTLED);
        }
        for record in seen.learned.lock().unwrap().iter_mut() {
            record.day -= KEEP_DAYS + 1;
        }
        save(&seen);
        let days = |days: u64| SystemTime::now() - std::time::Duration::from_secs(days * 86_400);
        let other = |name: &str, age: u64| {
            let path = temp.path().join("seen").join(name);
            let file = std::fs::File::create(&path).unwrap();
            file.set_modified(days(age)).unwrap();
            path
        };
        let gone = [other("old", 91), other("killed.tmp", 2)];
        let kept = [other("recent", 80), other("saving.tmp", 0)];

        let seen = open(temp.path());
        assert!(seen.listed(&entry("used", "1", NOW)));
        seen.learn(&object("new", "1", NOW), NOW + SETTLED);
        seen.save();
        let seen = open(temp.path());
        assert!(seen.object("used", true).is_some());
        assert!(seen.object("unused", true).is_none());
        assert!(gone.iter().all(|path| !path.exists()));
        assert!(kept.iter().all(|path| path.exists()));
    }
}
