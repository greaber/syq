//! Small uploads that do not ask first what the destination holds.
//!
//! That question takes a round trip and what the service needs to answer it. For a
//! few small files that is much of the copy. So they are sent on the condition that
//! nothing has their name yet. Where something has, the service refuses them, and
//! they are copied like any others: compared with what is there, and kept or
//! replaced.
//!
//! That needs a service that keeps to the condition. Some ignore it, and would
//! replace what is there.
//!
//! Files that are there already are sent in vain, which takes longest on a slow
//! path. So only little is sent like this, and each name just once from a machine.
//! The names are noted before that. A copy that is repeated every minute asks first
//! from the second time on. So does the first copy to a bucket: in a new container,
//! where nothing is ever noted, the same copy could be repeated every time.
use super::*;
use crate::s3::state;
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
            && self.args.native.target_existence != Existence::New
            && discovery::trusts_absence(&self.args)
            && self.bandwidth.is_none()
            // Without notes, each repetition would send them in vain.
            && self.are_new(plan).unwrap_or(false)
    }
    /// Whether no upload from this machine has sent anything of `plan` to this bucket,
    /// but one has sent something else. Notes these names.
    fn are_new(&self, plan: &[Source]) -> Result<bool> {
        let directory = crate::user_dirs::cache_dir().context("no cache")?;
        let endpoint = self.options.endpoint.as_deref().unwrap_or("AWS");
        let bucket = format!("{endpoint}\n{}", self.options.bucket);
        let keys = plan.iter().map(|source| source.key.as_str());
        note(&directory.join("syq/s3-sent"), &bucket, keys)
    }
    /// Upload `source` if nothing has its key. `None` if something has, or if it is
    /// not allowed, since the file could be there already.
    pub(super) async fn send_if_new(
        self: &Arc<Self>,
        source: Source,
        index: usize,
    ) -> Option<Result<Outcome>> {
        let prepared = self.prepare_upload(source, Listed::Absent, 0, Some(index));
        let mut prepared = match prepared.await {
            Ok(prepared) => prepared,
            Err(error) => return Some(Err(error)),
        };
        if let UploadPreparation::Ready(upload) = &mut prepared {
            upload.must_be_new = true;
        }
        let result = self.execute_upload(prepared).await;
        let refused = |error: &anyhow::Error| {
            let failure = error.downcast_ref::<client::RequestFailure>();
            failure.is_some_and(client::RequestFailure::condition_refused)
        };
        (!result.as_ref().is_err_and(refused)).then_some(result)
    }
}

/// Note `keys` of `bucket`. Returns whether there were notes for it, but of none of
/// these.
fn note<'a>(directory: &Path, bucket: &str, keys: impl Iterator<Item = &'a str>) -> Result<bool> {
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
    let end = 8 * known.len() as u64;
    let known: HashSet<Name> = known.iter().copied().collect();
    let names = keys.map(|key| {
        *blake3::hash(key.as_bytes())
            .as_bytes()
            .first_chunk()
            .unwrap()
    });
    let names: Vec<Name> = names.collect();
    let new: Vec<Name> = names
        .iter()
        .copied()
        .filter(|name| !known.contains(name))
        .collect();
    if !new.is_empty() {
        // Two copies at once can lose some of these. Then those are sent again.
        if end + 8 * new.len() as u64 > NOTES {
            file.set_len(0)?;
            file.rewind()?;
        } else {
            file.seek(SeekFrom::Start(end))?;
        }
        file.write_all(new.as_flattened())?;
    }
    Ok(!known.is_empty() && new.len() == names.len())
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
