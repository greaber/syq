//! What an interrupted download leaves for a later run of the same command.
//!
//! The stage stays beside the destination under its partial name. A private
//! record in the recovery cache says which blocks of it are finished, with a
//! sum of each. As with object storage, syq writes only into files that it
//! created in the same run: a rerun copies the blocks that still have their
//! sums into a new stage, and downloads the others.
use super::parts::{lock, Source};
use crate::{
    descriptor_copy::StagePlace,
    hashing::HashAlgorithm,
    progress::human,
    rooted::{RelativePath, Root},
    s3::{
        out_of_space,
        part_sum::{Key, PartCheck},
        seed_download_parts,
        state::State,
    },
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    ops::Range,
    os::unix::fs::{FileExt, MetadataExt},
    sync::{
        mpsc::{channel, RecvTimeoutError, TryRecvError},
        Mutex,
    },
    time::Duration,
};
use url::Url;

/// Larger files have larger blocks, so that a record stays small.
const BLOCK: u64 = 128 << 10;
const BLOCKS: u64 = 16384;

/// How long a download goes on before there is a record of it, and until more
/// is added. One that fails or is interrupted keeps what is finished all the
/// same. If syq is killed, what is not recorded is downloaded again.
pub(super) fn worth_keeping() -> Duration {
    // Tests do not wait that long.
    #[cfg(debug_assertions)]
    if let Ok(after) = std::env::var("SYQ_TEST_HTTP_KEEP_AFTER_MS") {
        return Duration::from_millis(after.parse().expect("milliseconds"));
    }
    Duration::from_secs(10)
}

/// Which file `url` names, as a hash, because the URL can hold a secret. Servers
/// that redirect to a signed link sign a new one each time. In the formats that
/// are known here, what signs a link and limits its time says nothing about the
/// file, and does not count. All else does, as it is written.
pub(super) fn named(url: &Url) -> String {
    let fields: Vec<_> = (url.query().unwrap_or_default().split('&'))
        .map(|field| {
            let name = field.split_once('=').map_or(field, |(name, _)| name);
            (name.to_ascii_lowercase(), field)
        })
        .collect();
    let has = |names: &[&str]| {
        let mut names = names.iter();
        names.all(|name| fields.iter().any(|(field, _)| field == name))
    };
    let s3 = has(&["x-amz-signature"]);
    let google = has(&["x-goog-signature"]);
    // CloudFront, and older links of S3 and Google.
    let dated = ["key-pair-id", "awsaccesskeyid", "googleaccessid"]
        .iter()
        .any(|signer| has(&["signature", signer]));
    let azure = has(&["sig", "sv", "se"]);
    // GitHub adds a token of its own to a link of Azure.
    let github = azure
        && url
            .domain()
            .is_some_and(|domain| domain.ends_with(".githubusercontent.com"));
    let signs = |field: &str| {
        let fields = "algorithm credential date expires signedheaders signature";
        fields.split(' ').any(|name| name == field)
    };
    let passes = |name: &str| match name {
        "signature" | "expires" | "policy" => dated,
        "sig" | "se" | "st" | "ske" | "skt" => azure,
        "jwt" => github,
        "x-amz-security-token" | "x-amz-s3session-token" | "x-amz-content-sha256" => s3,
        _ => {
            let of = |prefix| name.strip_prefix(prefix).is_some_and(signs);
            s3 && of("x-amz-") || google && of("x-goog-")
        }
    };
    let mut file = url.clone();
    file.set_query(None);
    let mut hash = blake3::Hasher::new();
    hash.update(file.as_str().as_bytes());
    // Not in what is before it, so the two cannot be taken for each other.
    if url.query().is_some() {
        hash.update(b"?");
    }
    for (_, field) in fields.iter().filter(|(name, _)| !passes(name)) {
        hash.update(b"&").update(field.as_bytes());
    }
    hash.finalize().to_hex().to_string()
}

/// The bytes of a file that are written, as ranges that do not touch.
#[derive(Clone, Debug, Default)]
pub(super) struct Written(BTreeMap<u64, u64>);
impl Written {
    pub fn add(&mut self, range: Range<u64>) {
        let Range { mut start, mut end } = range;
        if start >= end {
            return;
        }
        let touching = |written: &Self, start, end| {
            let last = written.0.range(..=end).next_back();
            last.map(|(&from, &to)| (from, to))
                .filter(|(_, to)| *to >= start)
        };
        while let Some((from, to)) = touching(self, start, end) {
            self.0.remove(&from);
            (start, end) = (start.min(from), end.max(to));
        }
        self.0.insert(start, end);
    }
    fn has(&self, range: &Range<u64>) -> bool {
        let before = self.0.range(..=range.start).next_back();
        before.is_some_and(|(_, &end)| end >= range.end)
    }
    pub fn bytes(&self) -> u64 {
        self.0.iter().map(|(start, end)| end - start).sum()
    }
    /// What is missing of a file of `size` bytes, by start.
    pub fn missing(&self, size: u64) -> BTreeMap<u64, u64> {
        let starts = std::iter::once(0).chain(self.0.values().copied());
        let ends = self.0.keys().copied().chain([size]);
        starts
            .zip(ends)
            .filter(|(start, end)| start < end)
            .collect()
    }
}

#[derive(Serialize, Deserialize)]
struct Record {
    schema: u32,
    /// Where the file came from in the end, see `named`. A version belongs to
    /// that place: another one can call another file the same.
    place: String,
    /// What the server called this version of the file.
    version: (String, String),
    size: u64,
    block: u64,
    /// The name of the partial file. It is beside the destination.
    partial: Vec<u8>,
    dev: u64,
    ino: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<Key>,
    // Comes last: `State::add` adds blocks at the end of the record.
    blocks: BTreeMap<u64, String>,
}
impl Record {
    fn check(&self) -> PartCheck {
        PartCheck::new(self.key, HashAlgorithm::Blake3)
    }
    fn range(&self, block: u64) -> Range<u64> {
        block * self.block..((block + 1) * self.block).min(self.size)
    }
    fn path(&self, parent: &[u8]) -> Result<RelativePath> {
        let mut path = parent.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend(&self.partial);
        RelativePath::new(&path)
    }
    fn is(&self, metadata: &std::fs::Metadata) -> bool {
        (metadata.dev(), metadata.ino()) == (self.dev, self.ino)
            && metadata.is_file()
            && metadata.nlink() == 1
    }
    fn bytes(&self) -> u64 {
        let ranges = self.blocks.keys().map(|block| self.range(*block));
        ranges.map(|range| range.end - range.start).sum()
    }
}

/// What an earlier run left that can be used.
pub(super) struct Donor {
    file: File,
    record: Record,
}

pub(super) struct Recovery {
    state: State,
    record: Record,
    root: std::sync::Arc<Root>,
    parent: Vec<u8>,
    /// What an earlier run left, until its blocks are in the new stage and the
    /// record says so.
    earlier: Option<Record>,
}
impl Recovery {
    /// `None` if nothing can be recorded. A download goes on without that, also
    /// while another one of the same file has the record. Without a `source`
    /// nothing can be resumed, but what is left is removed at the end.
    pub fn open(url: &Url, place: &StagePlace, source: Option<&Source>) -> Option<Self> {
        match Self::try_open(url, place, source) {
            Ok(recovery) => Some(recovery),
            Err(error) => {
                if crate::output::debug() {
                    crate::output::diagnostic!("HTTP download without a record: {error:#}");
                }
                None
            }
        }
    }
    fn try_open(url: &Url, place: &StagePlace, source: Option<&Source>) -> Result<Self> {
        let size = source.map_or(0, Source::size);
        let version = match source.map(Source::version) {
            Some((name, value)) => (name.to_string(), value.to_str()?.to_owned()),
            None => Default::default(),
        };
        // Without a place for records this is no news for each download.
        crate::user_dirs::cache_dir().context("no directory for the record")?;
        let (parent, target) = place.target.leaf()?;
        let (dev, ino) = if parent.is_empty() {
            let root = place.root.identity();
            (root.dev, root.ino)
        } else {
            let directory = place.root.metadata_optional(&RelativePath::new(parent)?)?;
            let directory = directory.context("the destination directory is gone")?;
            (directory.dev, directory.ino)
        };
        let mut identity = format!("http\0{url}\0{dev}:{ino}\0").into_bytes();
        identity.extend(target);
        let state = State::open_or_put_off_in("http", &identity)?;
        // Without what a broken record says, there is nothing to go on with.
        let earlier = state.load().unwrap_or_else(|_| {
            let _ = state.clear();
            None
        });
        let (dev, ino) = place.identity;
        Ok(Self {
            state,
            record: Record {
                schema: 1,
                place: source
                    .map(|source| named(source.place()))
                    .unwrap_or_default(),
                version,
                size,
                block: BLOCK * size.div_ceil(BLOCK * BLOCKS).max(1),
                partial: place.stage.leaf()?.1.to_vec(),
                dev,
                ino,
                key: Key::random(),
                blocks: BTreeMap::new(),
            },
            root: place.root.clone(),
            parent: parent.to_vec(),
            earlier,
        })
    }

    /// The partial file that an earlier run left, or why it cannot be used for
    /// `stage`.
    pub fn donor(&mut self, stage: &File) -> Option<Result<Donor, &'static str>> {
        let old = self.earlier.take()?;
        let blocks = old.size.div_ceil(old.block.max(1));
        let owner = stage.metadata().ok().map(|stage| stage.uid());
        let same = old.schema == 1
            && old.place == self.record.place
            && (&old.version, old.size) == (&self.record.version, self.record.size)
            && old.block >= BLOCK
            && old.block.is_multiple_of(BLOCK)
            && old.blocks.keys().all(|block| *block < blocks);
        let donor = old
            .path(&self.parent)
            .and_then(|path| self.root.open_regular_read(&path));
        let donor = donor.ok().filter(|donor| {
            same && donor
                .metadata()
                .is_ok_and(|metadata| old.is(&metadata) && Some(metadata.uid()) == owner)
                && crate::fsops::SeedAccess::new(stage).admits(donor)
        });
        let Some(file) = donor else {
            self.forget(&old);
            return Some(Err(if same {
                "its partial file is gone or was replaced"
            } else {
                "the server has another version of it, or sends it from another place"
            }));
        };
        Some(Ok(Donor { file, record: old }))
    }

    /// Copy what `donor` has into the new `stage`, and return what that is.
    /// If `check` fails, all stays as it was.
    pub fn seed(
        &mut self,
        stage: &File,
        donor: Donor,
        check: &(impl Fn() -> Result<()> + Sync),
    ) -> Result<Written> {
        let mut written = Written::default();
        let Donor {
            file,
            record: mut old,
        } = donor;
        let checks = (old.check(), old.check());
        let sizes = (old.size, old.block);
        // Of what is copied, zeros at the end do not make a file longer.
        let sized = stage.set_len(old.size).map_err(Into::into);
        match sized
            .and_then(|()| {
                seed_download_parts(&file, stage, sizes, &old.blocks, checks, false, check)
            })
            .and_then(|blocks| {
                ensure!(
                    !blocks.is_empty(),
                    "nothing in the partial file is as it was"
                );
                Ok(blocks)
            }) {
            Ok(blocks) => {
                (self.record.block, self.record.key) = (old.block, old.key);
                self.record.blocks = blocks.into_iter().collect();
            }
            Err(error) if check().is_err() => {
                self.earlier = Some(old);
                return Err(error);
            }
            // The earlier file and its record stay for a run that has the room.
            Err(error) if out_of_space(&error) => {
                let error = error.context(format!(
                    "resuming needs room for another copy of what is already downloaded into {}; \
                     free that much space, or remove that file to start over",
                    crate::output::display_name(&old.partial),
                ));
                self.earlier = Some(old);
                return Err(error);
            }
            Err(error) => {
                crate::output::diagnostic!(
                    "syq: warning: cannot reuse what an earlier download left ({error:#}); \
                     downloading it again"
                );
                self.forget(&old);
                return Ok(written);
            }
        }
        for block in self.record.blocks.keys() {
            written.add(self.record.range(*block));
        }
        // From now on the record names the new stage.
        if self.state.save(&self.record).unwrap_or(false) {
            self.remove(&old);
        } else {
            // It still has these, and what else its record says is broken.
            let blocks = std::mem::take(&mut old.blocks);
            let good = |(block, _): &(u64, _)| self.record.blocks.contains_key(block);
            old.blocks = blocks.into_iter().filter(good).collect();
            self.earlier = Some(old);
        }
        Ok(written)
    }

    /// Remove the partial file that `record` names, if it is still that one.
    fn remove(&self, record: &Record) {
        if let Ok(path) = record.path(&self.parent) {
            self.root
                .unlink_if_same_regular(&path, (record.dev, record.ino));
        }
    }
    fn forget(&self, record: &Record) {
        self.remove(record);
        let _ = self.state.clear();
    }

    /// Add the blocks that are finished since the last time. The data can still
    /// be on its way to the disk. If the machine stops before it is there, the
    /// sums show that. Returns whether there is a use in adding more later.
    fn save(&mut self, stage: &File, written: &Written, stop: impl Fn() -> bool) -> Result<bool> {
        // The record could not be changed before, and still names that file.
        if self.earlier.is_some() {
            return Ok(false);
        }
        let check = self.record.check();
        let mut buffer = vec![0; BLOCK as usize];
        let recorded = self.state.has_record();
        for block in 0..self.record.size.div_ceil(self.record.block) {
            let range = self.record.range(block);
            if self.record.blocks.contains_key(&block) || !written.has(&range) {
                continue;
            }
            if stop() {
                return Ok(false);
            }
            let (mut sum, mut at) = (check.sum(), range.start);
            while at < range.end {
                let piece = (range.end - at).min(BLOCK) as usize;
                stage.read_exact_at(&mut buffer[..piece], at)?;
                sum.update(&buffer[..piece]);
                at += piece as u64;
            }
            let sum = sum.finish();
            // What is not in the record is not kept.
            if recorded && !self.state.add(block, &sum)? {
                return Ok(false);
            }
            self.record.blocks.insert(block, sum);
        }
        Ok(recorded || self.record.blocks.is_empty() || self.state.save(&self.record)?)
    }

    /// Record what is finished now and then while `download` runs, and at last
    /// if it does not complete the file.
    pub fn during<T>(
        &mut self,
        stage: &File,
        written: &Mutex<Written>,
        download: impl FnOnce() -> T,
        complete: impl Fn(&T) -> bool,
    ) -> T {
        let recovery = &mut *self;
        let result = std::thread::scope(|scope| {
            // Dropped at the end, also by a panic.
            let (_running, ended) = channel::<()>();
            scope.spawn(move || {
                while ended.recv_timeout(worth_keeping()) == Err(RecvTimeoutError::Timeout) {
                    let written = lock(written).clone();
                    let stop = || ended.try_recv() == Err(TryRecvError::Disconnected);
                    if !recovery.save(stage, &written, stop).unwrap_or(false) {
                        return;
                    }
                }
            });
            download()
        });
        if !complete(&result) {
            let written = lock(written).clone();
            // What was recorded before an error is kept too.
            let _ = self.save(stage, &written, || false);
        }
        result
    }

    /// How much a later run can use, of the stage or of what an earlier run left.
    pub fn kept(&self) -> u64 {
        match &self.earlier {
            _ if !self.state.has_record() => 0,
            Some(old) => old.bytes(),
            None => self.record.bytes(),
        }
    }
    /// Whether the record names the stage.
    pub fn keeps_stage(&self) -> bool {
        self.earlier.is_none() && self.kept() > 0
    }
    /// Give back the room that was reserved in the stage for the rest. Where
    /// that cannot be done, it stays until the partial file is removed. ZFS and
    /// NFS reserve none, and ZFS before 2.3.10 and 2.4.5 can damage itself if
    /// something clones the file right after a part was cut out
    /// (openzfs/zfs#18853).
    pub fn trim(&self, stage: &File) {
        if !self.keeps_stage() || !crate::fsops::reserves_room(stage) {
            return;
        }
        let mut kept = Written::default();
        for block in self.record.blocks.keys() {
            kept.add(self.record.range(*block));
        }
        for (start, end) in kept.missing(self.record.size) {
            if end == self.record.size {
                let _ = stage.set_len(start);
                return;
            }
            let mut writer = crate::sparse::HoleWrite::Punch.writer(stage);
            if writer.gap(start, end - start).is_err() {
                return;
            }
        }
    }

    /// The file is published, or its stage is gone.
    pub fn end(self) {
        if let Some(old) = &self.earlier {
            self.remove(old);
        }
        let _ = self.state.clear();
    }
    /// Whether an earlier run's progress has to stay as it is.
    pub fn has_earlier(&self) -> bool {
        self.earlier.is_some()
    }
}

/// What to tell when a download stops.
pub(super) fn message(bytes: u64, size: u64) -> String {
    format!(
        "syq: kept {} of {}; run the same command again to download the rest",
        human(bytes),
        human(size)
    )
}

#[cfg(test)]
mod tests;
