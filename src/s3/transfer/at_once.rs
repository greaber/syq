//! Small uploads that do not ask first what the destination holds.
//!
//! That question takes a round trip and what the service needs to answer it. For a
//! few small files that is much of the copy. So they are sent on the condition that
//! nothing has their name yet. Where something has, the service refuses them. Files
//! that were not stored, for this or any other reason, are then copied as if this had
//! not happened: compared with what is there, and kept or replaced.
//!
//! That needs a service that keeps to the condition. Some ignore it, and would
//! replace what is there.
//!
//! The upload of a single large file, in parts, begins beside the question. That needs
//! no condition.
//!
//! Files that are there already are sent in vain, which takes longest on a slow
//! path. So only little is sent like this, and each name just once from a machine.
//! The names are noted before that. A copy that is repeated every minute asks first
//! from the second time on. In containers that do not last, the same copies could be
//! repeated without notes each time. So syq asks first until the notes are an hour old.
use super::*;
use crate::{cli::CopyCompare, s3::state};
use std::{
    collections::HashSet,
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    path::Path,
    time::{Duration, SystemTime},
};

/// The most files of a copy that does not ask first, and the most bytes in all.
const FILES: usize = 64;
const BYTES: u64 = 2 << 20;
/// Notes start over once they are this long.
const NOTES: u64 = 128 << 10;
/// How old they must be to tell that they last.
const LASTING: Duration = Duration::from_secs(60 * 60);
/// How long they are kept if nothing is added.
const KEEP: Duration = Duration::from_secs(90 * 24 * 60 * 60);
/// The part of a name's hash that is noted.
type Name = [u8; 8];

impl Engine {
    /// Whether all of `plan` is sent without asking first. Nothing but their names may
    /// decide whether new files are wanted. A move also needs to know that it can look
    /// at what it has sent. Files that are sent in vain would use up a bandwidth limit.
    pub(super) fn sends_at_once(&self, plan: &[Source]) -> bool {
        self.options.keeps_what_is_there()
            && !plan.is_empty()
            && plan.len() <= FILES
            && plan.iter().map(Source::object_size).sum::<u64>() <= BYTES
            && plan.iter().all(|source| source.expected_hash.is_none())
            && self.authorization.is_none()
            && !self.args.dry_run
            && !self.args.delete
            && !self.args.copy_policy.moving
            && !self.args.protects_existing_contents()
            && self.args.copy_policy.compare != CopyCompare::Size
            && self.args.native.target_existence == Existence::Any
            && discovery::trusts_absence(&self.args)
            && self.bandwidth.is_none()
            && !self.paced_link()
            // A request with Google's condition can have no headers of others.
            && !(self.options.is_google() && self.options.has_headers())
            // Without notes, each repetition would send them in vain.
            && self.are_new(plan).unwrap_or(false)
    }
    /// Whether no upload from this machine has sent anything of `plan` to this bucket,
    /// as lasting notes tell. Notes these names.
    fn are_new(&self, plan: &[Source]) -> Result<bool> {
        let directory = crate::user_dirs::cache_dir().context("no cache")?;
        let endpoint = self.options.endpoint.as_deref().unwrap_or("AWS");
        let bucket = format!("{endpoint}\n{}", self.options.bucket);
        let keys = plan.iter().map(|source| source.key.as_str());
        note(&directory.join("syq/s3-sent"), &bucket, keys)
    }
    /// Whether to begin the upload of the only file of `plan` beside the question what is
    /// there, if it goes in parts. The parts wait for the answer, so no more than the
    /// request that begins it is in vain, and the one that ends it. Not if syq reads all
    /// of the file before that.
    pub(super) fn begins_beside(&self, plan: &[Source]) -> bool {
        let [source] = plan else { return false };
        let endpoint = self.options.endpoint.as_deref();
        source.kind() == ObjectKind::File
            && source.object_size() > self.part_size(source.object_size())
            && source.expected_hash.is_none()
            && self.authorization.is_none()
            && !self.args.dry_run
            && !self.args.delete
            && !self.args.copy_policy.moving
            && !self.args.checksum
            && !self.args.hashing.transfer_integrity
            && Algorithm::for_upload(endpoint, false) == Algorithm::None
            && !crate::s3::checksum::plain_http(endpoint)
            && discovery::trusts_absence(&self.args)
            // An unfinished one goes on only if it is wanted.
            && State::peek::<serde::de::IgnoredAny>(&self.identity(&source.key, "upload"))
                .is_none()
            && self.are_new(plan).unwrap_or(false)
    }
    /// Upload `source`, beginning beside the question what is there.
    pub(super) async fn upload_beside(
        self: &Arc<Self>,
        source: Source,
        multipart_files: usize,
        index: usize,
    ) -> Result<Outcome> {
        let begun = self.prepare_upload(source.clone(), Listed::Absent, multipart_files, None);
        let there = self.upload_head(&source.key, false, None);
        let (begun, there) = tokio::join!(begun, there);
        match (begun, there) {
            (Ok(begun), Ok(None)) => return self.execute_upload(begun).await,
            (Ok(UploadPreparation::Ready(begun)), _) => self.abandon(&begun).await?,
            _ => {}
        }
        // What went wrong goes wrong again if the file is still wanted.
        self.upload(source, Listed::Unknown, multipart_files, index)
            .await
    }
    /// End an upload in parts that has just begun.
    async fn abandon(&self, begun: &PreparedUpload) -> Result<()> {
        let key = &begun.source.key;
        if let Some(multipart) = begun.multipart.as_ref().filter(|begun| begun.recorded) {
            let state = State::open(&self.identity(key, "upload"))?;
            let id = &multipart.upload.upload_id;
            return self.abort_recorded_upload(&state, key, id).await;
        }
        self.abort_unrecorded_preparation(begun).await;
        Ok(())
    }
    /// Upload the files of `plan` if nothing has their keys. Returns those that were not
    /// stored, for whatever reason. Each has just one attempt, or none after another has
    /// failed. That says nothing about the service, since the usual ones follow.
    pub(super) async fn send_new(self: &Arc<Self>, plan: Vec<Source>) -> Result<Vec<Source>> {
        let sizes = plan.iter().map(|source| source.meta.len);
        let workers = self.batch_workers(sizes, |_| Some(Listed::Unknown))?;
        let left = Arc::new(Mutex::new(Vec::new()));
        parallel(plan, workers, |source| {
            let (engine, left) = (self.clone(), left.clone());
            async move {
                // What kept one from being stored may keep others, too.
                if !left.lock().await.is_empty() {
                    left.lock().await.push(source);
                    return Ok(());
                }
                match engine.send_if_new(source.clone()).await {
                    Ok(outcome) => {
                        let (label, key) = (&source.label, &source.key);
                        engine.settle(label, key, source.kind(), &Ok(outcome), None);
                    }
                    Err(_) => left.lock().await.push(source),
                }
                Ok(())
            }
        })
        .await?;
        self.check_cancelled()?;
        let left = std::mem::take(&mut *left.lock().await);
        Ok(left)
    }
    async fn send_if_new(self: &Arc<Self>, source: Source) -> Result<Outcome> {
        let prepared = self.prepare_upload(source, Listed::Absent, 0, None);
        let mut prepared = prepared.await?;
        if let UploadPreparation::Ready(upload) = &mut prepared {
            (upload.must_be_new, upload.once) = (true, true);
        }
        self.execute_upload(prepared).await
    }
}

/// Note `keys` of `bucket`. Returns whether the notes on it have lasted, and none of
/// these was among them. They begin with the time of the first, in seconds.
fn note<'a>(directory: &Path, bucket: &str, keys: impl Iterator<Item = &'a str>) -> Result<bool> {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?;
    let root = state::private_directory(directory)?;
    let name = blake3::hash(bucket.as_bytes()).to_hex();
    let path = RelativePath::new(name.as_bytes())?;
    let mut file = if root.metadata_optional(&path)?.is_some() {
        root.open_regular_read_write(&path)?
    } else {
        expire(directory);
        root.create_file(&path, 0o600)?
    };
    let mut noted = Vec::new();
    (&file).take(NOTES).read_to_end(&mut noted)?;
    let (known, _) = noted.as_chunks::<8>();
    let (first, known) = match known.split_first() {
        Some((first, known)) => (u64::from_le_bytes(*first), known),
        None => {
            file.rewind()?;
            file.write_all(&now.as_secs().to_le_bytes())?;
            (now.as_secs(), known)
        }
    };
    let end = 8 + 8 * known.len() as u64;
    let known: HashSet<Name> = known.iter().copied().collect();
    let names = keys.map(|key| {
        *blake3::hash(key.as_bytes())
            .as_bytes()
            .first_chunk()
            .unwrap()
    });
    let (old, new): (Vec<Name>, Vec<Name>) = names.partition(|name| known.contains(name));
    if !new.is_empty() {
        // Two copies at once can lose some of these. Then those are sent again.
        let starts_over = end + 8 * new.len() as u64 > NOTES;
        let end = if starts_over { 8 } else { end };
        file.set_len(end)?;
        file.seek(SeekFrom::Start(end))?;
        file.write_all(new.as_flattened())?;
    }
    let lasted = now.as_secs().saturating_sub(first) >= LASTING.as_secs();
    Ok(lasted && old.is_empty())
}
/// Remove notes to which nothing was added for long.
fn expire(directory: &Path) {
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        let changed = entry.metadata().and_then(|metadata| metadata.modified());
        let age = changed.map(|changed| SystemTime::now().duration_since(changed));
        if matches!(age, Ok(Ok(age)) if age > KEEP) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests;
