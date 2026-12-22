//! What this machine last learned about the objects under one prefix, so that
//! a rerun can tell from the listing alone that a file has not changed.
//!
//! A listing gives an object's size, ETag and Last-Modified time, but not the
//! metadata stored with it, which holds the source file's time. Where a copy
//! compares only contents and the time stands for them, that needs no more
//! than the ETag: it changes whenever an object's contents do. So an object
//! that a listing shows with the ETag and size of the one last seen, and with
//! its Last-Modified time too, holds the same contents.
//!
//! A copy that also has to match a time, mode or owner needs the metadata
//! itself, which can change alone. Every write of an object gives it a new
//! Last-Modified time, but in whole seconds, all that HEAD reports: an object
//! could be written, read and written again within one. So for these copies
//! the object must have been at least [`SETTLED`] seconds old, by the
//! service's clock, when it was read.
//!
//! The records are a cache. Without them, or when they cannot be read or
//! written, a copy asks about each object as it otherwise would.
use super::client::{Metadata, Object, ObjectKind};
use super::state;
use crate::rooted::{RelativePath, Root};
use anyhow::{ensure, Context, Result};
use std::{
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Mutex,
    },
};

/// How much older than the service's clock an object must be, in seconds, for
/// its Last-Modified time to tell it from any later one. More than the clocks
/// of one service's machines may differ.
const SETTLED: i64 = 10;
/// How far an upload's Last-Modified time may be, in seconds, from the
/// service's clock when it answered.
const UPLOADING: u64 = 60;
/// Days after which a record that no copy used is dropped.
const KEEP_DAYS: u16 = 90;
const MAGIC: &[u8; 16] = b"syq s3 seen v1\n\0";
const RECORD: usize = 64;

/// An object's size and ETag, in 12 bytes.
type Tag = [u8; 12];
fn tag(size: u64, etag: &str) -> Tag {
    let mut hash = blake3::Hasher::new();
    hash.update(&size.to_le_bytes());
    // Some services quote ETags in responses to HEAD but not in listings.
    hash.update(etag.trim_matches('"').as_bytes());
    hash.finalize().as_bytes()[..12].try_into().unwrap()
}

/// How well the object's Last-Modified time is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Known {
    /// It was uploaded about then; the response did not say when.
    About,
    Exactly,
    /// And no later object at the key can have the same.
    Settled,
}

fn key_id(key: &str) -> [u8; 16] {
    blake3::hash(key.as_bytes()).as_bytes()[..16]
        .try_into()
        .unwrap()
}
fn today() -> u16 {
    (time::OffsetDateTime::now_utc().unix_timestamp() / 86_400) as u16
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    key: [u8; 16],
    tag: Tag,
    modified: i64,
    mtime: i64,
    nsec: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    /// The last day a copy used this.
    day: u16,
    known: Known,
    kind: ObjectKind,
    /// Whether the object has metadata stored by syq. Otherwise `mtime` is
    /// its Last-Modified time.
    stored: bool,
}
impl Record {
    fn new(
        key: &str,
        tag: Tag,
        (modified, known): (i64, Known),
        stored: Option<&Metadata>,
    ) -> Self {
        Self {
            key: key_id(key),
            tag,
            modified,
            mtime: stored.map_or(modified, |m| m.mtime),
            nsec: stored.map_or(0, |m| m.nsec),
            mode: stored.map_or(0, |m| m.mode),
            uid: stored.map_or(0, |m| m.uid),
            gid: stored.map_or(0, |m| m.gid),
            day: today(),
            known,
            kind: stored.map_or(ObjectKind::File, |m| m.kind),
            stored: stored.is_some(),
        }
    }
    /// Whether a listed object is still the one recorded.
    fn shows(&self, entry: &super::listing::engine::Entry) -> bool {
        let (Some(etag), Some((modified, _))) = (&entry.etag, entry.last_modified) else {
            return false;
        };
        let slack = match self.known {
            Known::About => UPLOADING,
            _ => 0,
        };
        modified.abs_diff(self.modified) <= slack && tag(entry.size, etag) == self.tag
    }
    /// The object as the request described it, without what only a request
    /// can tell: its ETag, version, and stored hash or checksums. It can show
    /// that nothing needs copying, and nothing else.
    fn object(&self, key: &str, size: u64) -> Object {
        Object {
            key: key.to_owned(),
            size,
            etag: String::new(),
            version: None,
            metadata: self.stored.then(|| Metadata {
                kind: self.kind,
                mode: self.mode,
                uid: self.uid,
                gid: self.gid,
                mtime: self.mtime,
                nsec: self.nsec,
                hash: None,
                hash_algorithm: crate::hashing::HashAlgorithm::Blake3,
            }),
            checksums: Default::default(),
            mtime: self.mtime,
        }
    }
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.tag);
        for n in [self.nsec, self.mode, self.uid, self.gid] {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out.extend_from_slice(&self.modified.to_le_bytes());
        out.extend_from_slice(&self.mtime.to_le_bytes());
        out.extend_from_slice(&self.day.to_le_bytes());
        out.push(self.known as u8);
        out.push(self.kind as u8 | u8::from(self.stored) << 7);
    }
    fn decode(bytes: &[u8]) -> Self {
        let number = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let time = |at: usize| i64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        Self {
            key: bytes[..16].try_into().unwrap(),
            tag: bytes[16..28].try_into().unwrap(),
            nsec: number(28),
            mode: number(32),
            uid: number(36),
            gid: number(40),
            modified: time(44),
            mtime: time(52),
            day: u16::from_le_bytes(bytes[60..62].try_into().unwrap()),
            known: match bytes[62] {
                0 => Known::About,
                1 => Known::Exactly,
                _ => Known::Settled,
            },
            kind: match bytes[63] & 0x7f {
                0 => ObjectKind::File,
                1 => ObjectKind::Dir,
                _ => ObjectKind::Symlink,
            },
            stored: bytes[63] >> 7 != 0,
        }
    }
}

struct Place {
    root: Arc<Root>,
    name: String,
}
impl Place {
    fn path(&self) -> Result<RelativePath> {
        RelativePath::new(self.name.as_bytes())
    }
    fn read(&self) -> Result<Vec<u8>> {
        let path = self.path()?;
        if self.root.metadata_optional(&path)?.is_none() {
            return Ok(Vec::new());
        }
        let mut file = self.root.open_regular_read(&path)?;
        let found = file.metadata()?;
        ensure!(
            found.nlink() == 1 && found.uid() == unsafe { libc::geteuid() },
            "not a private file owned by this user"
        );
        let mut bytes = Vec::with_capacity(found.len() as usize + 1);
        file.read_to_end(&mut bytes)?;
        // A crash can leave a file cut short or filled with zeros.
        let (body, check) = bytes
            .split_last_chunk::<32>()
            .context("incomplete record")?;
        ensure!(
            body.starts_with(MAGIC)
                && (body.len() - MAGIC.len()).is_multiple_of(RECORD)
                && blake3::hash(body).as_bytes() == check,
            "damaged record"
        );
        bytes.truncate(bytes.len() - 32);
        bytes.drain(..MAGIC.len());
        Ok(bytes)
    }
    fn write(&self, records: &[u8]) -> Result<()> {
        let temporary =
            RelativePath::new(format!("{}.{}.tmp", self.name, std::process::id()).as_bytes())?;
        let mut file = self.root.create_file(&temporary, 0o600)?;
        let written = (|| {
            let mut hash = blake3::Hasher::new();
            hash.update(MAGIC).update(records);
            file.write_all(MAGIC)?;
            file.write_all(records)?;
            file.write_all(hash.finalize().as_bytes())?;
            let m = file.metadata()?;
            self.root
                .rename_regular_if_same(&temporary, &self.path()?, (m.dev(), m.ino()))
        })();
        if written.is_err() {
            let _ = self.root.unlink(&temporary);
        }
        written.map(|_| ())
    }
}

/// The records of one prefix.
pub(super) struct Seen {
    place: Option<Place>,
    /// Encoded, in the order of their keys' hashes.
    old: Vec<u8>,
    used: Box<[AtomicBool]>,
    /// Whether a listing has shown the object of each record as it was.
    current: Box<[AtomicBool]>,
    learned: Mutex<Vec<Record>>,
}
impl Seen {
    /// What is remembered about the objects of `bucket` under `prefix`.
    pub fn open(endpoint: Option<&str>, bucket: &str, prefix: &str) -> Self {
        let place = (|| {
            let base = crate::user_dirs::cache_dir()?.join("syq/s3-seen");
            let identity = format!("{}\n{bucket}\n{prefix}", endpoint.unwrap_or("AWS"));
            Some(Place {
                root: state::private_directory(&base).ok()?,
                name: blake3::hash(identity.as_bytes()).to_hex().to_string(),
            })
        })();
        let old = place
            .as_ref()
            .and_then(|place| place.read().ok())
            .unwrap_or_default();
        let flags = || {
            (0..old.len() / RECORD)
                .map(|_| AtomicBool::new(false))
                .collect()
        };
        Self {
            used: flags(),
            current: flags(),
            place,
            old,
            learned: Mutex::default(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.old.is_empty()
    }
    fn len(&self) -> usize {
        self.used.len()
    }
    fn at(&self, index: usize) -> &[u8] {
        &self.old[index * RECORD..][..RECORD]
    }
    /// The position of the record about `key`.
    fn find(&self, key: &str) -> Option<usize> {
        self.find_id(key_id(key))
    }
    fn find_id(&self, id: [u8; 16]) -> Option<usize> {
        let (mut low, mut high) = (0, self.len());
        while low < high {
            let middle = low + (high - low) / 2;
            match self.at(middle)[..16].cmp(&id) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Some(middle),
            }
        }
        None
    }
    /// The object last seen at `key`, taking its size from the caller
    /// ([`Record::object`]). With `metadata`, only if its metadata cannot
    /// have changed without a listing showing it.
    pub fn object(&self, key: &str, size: u64, metadata: bool) -> Option<Object> {
        let record = Record::decode(self.at(self.find(key)?));
        (!metadata || record.known == Known::Settled).then(|| record.object(key, size))
    }
    /// Note what a listing shows. Returns whether the object is still the
    /// one last seen at its key.
    pub fn listed(&self, entry: &super::listing::engine::Entry) -> bool {
        let same = self
            .find(&entry.key)
            .filter(|&index| Record::decode(self.at(index)).shows(entry));
        if let Some(index) = same {
            self.current[index].store(true, Relaxed);
            self.used[index].store(true, Relaxed);
        }
        same.is_some()
    }
    /// [`Self::object`], if a listing has shown that it is still there.
    pub fn current(&self, key: &str, size: u64, metadata: bool) -> Option<Object> {
        self.current[self.find(key)?]
            .load(Relaxed)
            .then(|| self.object(key, size, metadata))?
    }
    /// Remember what a request reported about `object`. `clock` is the
    /// service's time before the request was sent.
    pub fn learn(&self, object: &Object, clock: i64) {
        // No service omits the time; without it there is nothing to compare.
        if object.mtime == 0 {
            return;
        }
        let known = if clock >= object.mtime.saturating_add(SETTLED) {
            Known::Settled
        } else {
            Known::Exactly
        };
        let tag = tag(object.size, &object.etag);
        self.add(Record::new(
            &object.key,
            tag,
            (object.mtime, known),
            object.metadata.as_ref(),
        ));
    }
    /// Remember an object this copy has just uploaded. `clock` is the
    /// service's time in its response.
    pub fn uploaded(
        &self,
        key: &str,
        size: u64,
        etag: Option<&str>,
        stored: &Metadata,
        clock: i64,
    ) {
        if let Some(etag) = etag.filter(|_| clock > 0) {
            let when = (clock, Known::About);
            self.add(Record::new(key, tag(size, etag), when, Some(stored)));
        }
    }
    fn add(&self, record: Record) {
        let known = self
            .find_id(record.key)
            .map(|index| Record::decode(self.at(index)));
        let same = known.is_some_and(|known| {
            Record {
                day: record.day,
                ..known
            } == record
        });
        if !same {
            self.learned.lock().unwrap().push(record);
        }
    }
    /// Save what this copy learned. A failure costs only the next copy's time.
    pub fn save(&self) {
        let mut learned = std::mem::take(&mut *self.learned.lock().unwrap());
        let Some(place) = self.place.as_ref().filter(|_| !learned.is_empty()) else {
            return;
        };
        learned.sort_unstable_by_key(|record| record.key);
        learned.dedup_by_key(|record| record.key);
        let today = today();
        let mut out = Vec::with_capacity(self.old.len() + learned.len() * RECORD);
        let mut new = learned.iter().peekable();
        for index in 0..self.len() {
            let mut old = Record::decode(self.at(index));
            while let Some(record) = new.next_if(|record| record.key < old.key) {
                record.encode(&mut out);
            }
            if new.peek().is_some_and(|record| record.key == old.key) {
                continue;
            }
            if self.used[index].load(Relaxed) {
                old.day = today;
            }
            if old.day.saturating_add(KEEP_DAYS) >= today {
                old.encode(&mut out);
            }
        }
        for record in new {
            record.encode(&mut out);
        }
        let _ = place.write(&out);
    }
}
