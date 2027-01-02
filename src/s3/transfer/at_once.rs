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
//! Files that are there already are sent in vain, which takes longest on a slow
//! path. So only little is sent like this, and each name just once from a machine.
//! The names are noted before that. A copy that is repeated every minute asks first
//! from the second time on. In containers that do not last, the same copies could be
//! repeated without notes each time. So syq asks first until the notes are an hour old.
//!
//! With `--if-exists=error`, nothing should be there. Then more goes like this, and from the
//! first copy on. These files are copied as if syq had asked and found nothing, with the usual
//! attempts, since there is nothing to compare: what is refused has failed.
use super::*;
use crate::{
    cli::{CopyCompare, IfExists},
    s3::state,
};
use std::{
    collections::HashSet,
    io::{Read as _, Seek as _, SeekFrom, Write as _},
    path::Path,
    time::{Duration, SystemTime},
};

/// The most files of a copy that does not ask first, and the most bytes in all.
const FILES: usize = 64;
const BYTES: u64 = 2 << 20;
/// The same where nothing should be there. More take so long that the question hardly matters,
/// and its answer tells how many to send at once.
const NEW_FILES: usize = 256;
const NEW_BYTES: u64 = 32 << 20;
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
    /// decide whether new files are wanted.
    pub(super) fn sends_at_once(&self, plan: &[Source]) -> bool {
        self.is_little(plan, (FILES, BYTES))
            && !self.args.protects_existing_contents()
            && self.args.copy_policy.compare != CopyCompare::Size
            // Without notes, each repetition would send them in vain.
            && self.note(plan).is_ok_and(|noted| noted.new && noted.lasting)
    }
    /// Whether all of `plan` is copied as if nothing were there, as nothing should be.
    pub(super) fn expects_nothing(&self, plan: &[Source]) -> bool {
        // A bucket can still get its objects from that of another service. Then a question about
        // a single object finds them there, but the condition does not, and nor does a listing.
        let migrated = || self.options.is_cloudflare() || self.options.is_tigris();
        self.args.copy_policy.if_exists == Some(IfExists::Error)
            && self.is_little(plan, (NEW_FILES, NEW_BYTES))
            && (plan.len() > 1 || !migrated())
            // A copy that is repeated, and so fails, need not send it all again.
            && self.note(plan).is_ok_and(|noted| noted.new)
    }
    /// Whether `plan` has at most so many files and bytes, and the service refuses what is
    /// there. A move also needs to know that it can look at what it has sent. Files that are
    /// sent in vain would use up a bandwidth limit.
    fn is_little(&self, plan: &[Source], (files, bytes): (usize, u64)) -> bool {
        self.options.keeps_what_is_there()
            && !plan.is_empty()
            && plan.len() <= files
            && plan.iter().map(Source::object_size).sum::<u64>() <= bytes
            && plan.iter().all(|source| source.expected_hash.is_none())
            && self.authorization.is_none()
            && !self.args.dry_run
            && !self.args.delete
            && !self.args.copy_policy.moving
            && self.args.native.target_existence == Existence::Any
            && discovery::trusts_absence(&self.args)
            && self.bandwidth.is_none()
            && !self.paced_link()
            // A request with Google's condition can have no headers of others.
            && !(self.options.is_google() && self.options.has_headers())
    }
    /// How many of `plan` to send at once if nothing is expected there.
    pub(super) fn workers_for_new(
        &self,
        plan: &[Source],
    ) -> Result<crate::s3::admission::Concurrency> {
        let workers = self.upload_workers(plan, |_| Some(Listed::Absent))?;
        // No answer has told how many requests to start with. These are few enough for all of
        // them, except at Tigris, where more were slower.
        let known = self.tuning.control_latency().is_some();
        if !known && !self.tuning.tigris() && !self.short_of_memory() {
            let most = self.tuning.request_capacity();
            self.tuning.configure(plan.len().min(most), most, false);
        }
        Ok(workers)
    }
    /// Upload `source` as if nothing were there, where nothing should be.
    pub(super) async fn upload_new(
        self: &Arc<Self>,
        source: Source,
        multipart_files: usize,
        index: usize,
    ) -> Result<Outcome> {
        let again = source.clone();
        let sent = self.upload(source, Listed::Absent, multipart_files, index);
        match sent.await {
            Err(error) if is_there(&error) => match again.kind() {
                // A directory can have its marker already, but then that may need an update.
                ObjectKind::Dir => {
                    let asks = self.upload(again, Listed::Unknown, multipart_files, index);
                    asks.await
                }
                _ => Err(already_there(&again.key)),
            },
            result => result,
        }
    }
    /// What the notes tell of `plan`. Notes these names.
    fn note(&self, plan: &[Source]) -> Result<Noted> {
        let directory = crate::user_dirs::cache_dir().context("no cache")?;
        let endpoint = self.options.endpoint.as_deref().unwrap_or("AWS");
        let bucket = format!("{endpoint}\n{}", self.options.bucket);
        let keys = plan.iter().map(|source| source.key.as_str());
        note(&directory.join("syq/s3-sent"), &bucket, keys)
    }
    /// Upload the files of `plan` if nothing has their keys. Returns those that were not
    /// stored, for whatever reason. Each has just one attempt, or none after another has
    /// failed. That says nothing about the service, since the usual ones follow.
    pub(super) async fn send_new(self: &Arc<Self>, plan: Vec<Source>) -> Result<Vec<Source>> {
        let workers = self.upload_workers(&plan, |_| Some(Listed::Unknown))?;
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

/// Whether the service refused an upload since something has its name.
fn is_there(error: &anyhow::Error) -> bool {
    let request = error.downcast_ref::<client::RequestFailure>();
    request.is_some_and(client::RequestFailure::condition_failed)
}

/// What was noted before.
struct Noted {
    /// Whether none of the files was sent to this bucket like this, from this machine.
    new: bool,
    /// Whether the notes have lasted for a while.
    lasting: bool,
}
/// Note `keys` of `bucket`. The notes begin with the time of the first, in seconds.
fn note<'a>(directory: &Path, bucket: &str, keys: impl Iterator<Item = &'a str>) -> Result<Noted> {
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
    Ok(Noted {
        new: old.is_empty(),
        lasting: now.as_secs().saturating_sub(first) >= LASTING.as_secs(),
    })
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
