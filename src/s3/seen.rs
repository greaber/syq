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
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::SystemTime,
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
/// Fewer objects than this are not worth a listing, which costs about as
/// much as this many HEAD requests.
pub(super) const FEW: usize = 12;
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
            metadata: self.stored.then_some(Metadata {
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
    fn encode(&self) -> [u8; RECORD] {
        let mut out = [0; RECORD];
        let mut rest = &mut out[..];
        for field in [
            &self.key[..],
            &self.tag,
            &self.nsec.to_le_bytes(),
            &self.mode.to_le_bytes(),
            &self.uid.to_le_bytes(),
            &self.gid.to_le_bytes(),
            &self.modified.to_le_bytes(),
            &self.mtime.to_le_bytes(),
            &self.day.to_le_bytes(),
            &[
                self.known as u8,
                self.kind as u8 | u8::from(self.stored) << 7,
            ],
        ] {
            rest.write_all(field).expect("the fields fill a record");
        }
        out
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
    directory: PathBuf,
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
        // A copy that learns nothing new does not write the file.
        if age(&found) > KEEP_DAYS / 2 {
            let _ = file.set_modified(SystemTime::now());
        }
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
    fn write(&self, records: impl Iterator<Item = Record>) -> Result<()> {
        let temporary = RelativePath::new(format!("{}.tmp", self.name).as_bytes())?;
        // Left by a copy that was killed, or another one's that is saving
        // now: that one then fails to move its file into place.
        if self.root.metadata_optional(&temporary)?.is_some() {
            self.root.unlink(&temporary)?;
        }
        let file = self.root.create_file(&temporary, 0o600)?;
        let written = (|| {
            let mut hash = blake3::Hasher::new();
            let mut out = std::io::BufWriter::with_capacity(1 << 16, &file);
            hash.update(MAGIC);
            out.write_all(MAGIC)?;
            for record in records {
                let record = record.encode();
                hash.update(&record);
                out.write_all(&record)?;
            }
            out.write_all(hash.finalize().as_bytes())?;
            out.flush()?;
            drop(out);
            let m = file.metadata()?;
            self.root
                .rename_regular_if_same(&temporary, &self.path()?, (m.dev(), m.ino()))
        })();
        if written.is_err() {
            let _ = self.root.unlink(&temporary);
        }
        written.map(|_| ())
    }
    /// Remove the records of prefixes that no copy has used for long.
    fn expire(&self) {
        for entry in std::fs::read_dir(&self.directory)
            .into_iter()
            .flatten()
            .flatten()
        {
            let old = |found: std::fs::Metadata| found.is_file() && age(&found) > KEEP_DAYS;
            if entry.metadata().is_ok_and(old) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}
/// Days since a file was written.
fn age(found: &std::fs::Metadata) -> u16 {
    let written = found.modified().ok();
    let age = written.and_then(|written| SystemTime::now().duration_since(written).ok());
    age.map_or(0, |age| {
        (age.as_secs() / 86_400).try_into().unwrap_or(u16::MAX)
    })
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
        let identity = format!("{}\n{bucket}\n{prefix}", endpoint.unwrap_or("AWS"));
        let directory = crate::user_dirs::cache_dir().map(|base| base.join("syq/s3-seen"));
        Self::open_at(directory, &identity)
    }
    fn open_at(directory: Option<PathBuf>, identity: &str) -> Self {
        let place = directory.and_then(|directory| {
            Some(Place {
                root: state::private_directory(&directory).ok()?,
                name: blake3::hash(identity.as_bytes()).to_hex().to_string(),
                directory,
            })
        });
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
        // A copy this small asks about each object anyway.
        let nothing = learned.is_empty() || (self.is_empty() && learned.len() < FEW);
        let Some(place) = self.place.as_ref().filter(|_| !nothing) else {
            return;
        };
        // The last of several about one key: a HEAD, then the upload.
        learned.reverse();
        learned.sort_by_key(|record| record.key);
        learned.dedup_by_key(|record| record.key);
        let today = today();
        let mut old = (0..self.len())
            .map(|index| {
                let record = Record::decode(self.at(index));
                match self.used[index].load(Relaxed) {
                    true => Record {
                        day: today,
                        ..record
                    },
                    false => record,
                }
            })
            .filter(|record| record.day.saturating_add(KEEP_DAYS) >= today)
            .peekable();
        let mut new = learned.into_iter().peekable();
        let merged = std::iter::from_fn(|| {
            let next = new.peek().map(|record| record.key);
            match old.peek() {
                Some(record) if next.is_none_or(|next| record.key < next) => old.next(),
                known => {
                    if known.is_some_and(|record| Some(record.key) == next) {
                        old.next();
                    }
                    new.next()
                }
            }
        });
        if place.write(merged).is_ok() {
            place.expire();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::listing::engine::Entry;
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
            hash: None,
            hash_algorithm: crate::hashing::HashAlgorithm::Blake3,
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
        }
    }
    fn entry(key: &str, etag: &str, modified: i64) -> Entry {
        Entry {
            key: key.into(),
            size: 4,
            last_modified: Some((modified, 999_000_000)),
            etag: Some(etag.into()),
            storage_class: None,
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
        Seen::open_at(Some(directory.join("seen")), "a prefix")
    }

    #[test]
    fn records_survive_and_the_last_one_about_a_key_counts() {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = open(temp.path());
        assert!(seen.is_empty());
        seen.learn(&object("a", "1", NOW), NOW + SETTLED);
        seen.learn(&object("b", "old", NOW), NOW + SETTLED);
        seen.uploaded("b", 4, Some("new"), &metadata(8), NOW + 100);
        save(&seen);

        let seen = open(temp.path());
        assert!(seen.object("c", 4, false).is_none());
        let a = seen.object("a", 4, true).unwrap();
        assert_eq!((a.size, a.metadata), (4, Some(metadata(-5))));
        // The time of an upload is known only roughly, and says nothing of
        // metadata replaced since.
        assert!(seen.object("b", 4, true).is_none());
        assert!(!seen.listed(&entry("b", "old", NOW)));
        assert!(seen.current("b", 4, false).is_none());
        assert!(seen.listed(&entry("b", "new", NOW + 97)));
        let b = seen.current("b", 4, false).unwrap();
        assert_eq!(b.metadata, Some(metadata(8)));

        // Another copy adds to them.
        seen.learn(&object("c", "2", NOW), NOW);
        save(&seen);
        let seen = open(temp.path());
        assert_eq!(seen.len(), FEW + 3);
        assert!(seen.object("a", 4, true).is_some());
        // An object just written can be written again within the second.
        assert!(seen.object("c", 4, true).is_none());
        assert!(seen.object("c", 4, false).is_some());
    }

    #[test]
    fn a_listing_must_show_the_same_etag_size_and_time() {
        let temp = crate::test_support::tempdir().unwrap();
        let seen = open(temp.path());
        seen.learn(&object("a", "1", NOW), NOW + SETTLED);
        seen.uploaded("b", 4, Some("1"), &metadata(8), NOW);
        seen.uploaded("no etag", 4, None, &metadata(8), NOW);
        seen.uploaded("no date", 4, Some("1"), &metadata(8), i64::MIN);
        save(&seen);
        let seen = open(temp.path());
        assert_eq!(seen.len(), FEW + 2);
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
            entry("b", "1", NOW + 61),
            entry("b", "1", NOW - 61),
            larger,
            timeless,
        ] {
            assert!(!seen.listed(&other), "{other:?}");
        }
        assert!(seen.current("a", 4, false).is_none());
        assert!(seen.listed(&entry("a", "1", NOW)));
        assert!(seen.current("a", 4, false).is_some());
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
        let (old, recent) = (other("old", 91), other("recent", 80));

        let seen = open(temp.path());
        assert!(seen.listed(&entry("used", "1", NOW)));
        seen.learn(&object("new", "1", NOW), NOW + SETTLED);
        save(&seen);
        let seen = open(temp.path());
        assert!(seen.object("used", 4, true).is_some());
        assert!(seen.object("unused", 4, true).is_none());
        assert!(!old.exists() && recent.exists());
    }
}
