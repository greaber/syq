//! Two names of a bucket that do not look like one.
//!
//! The bucket name and the endpoint tell most of the time whether the source and
//! the destination are one bucket (`Engine::same_storage_service`). They don't if a
//! service has a public and an internal address, or a bucket has an alias. A move
//! or a pruning would then delete objects that it has just copied onto themselves,
//! or its own source. So before one deletes what both sides may hold, both are
//! asked for the same objects.
use super::pruning::Candidate;
use super::*;
use crate::s3::listing;

/// Two buckets can hold an object of the same contents stored in the same
/// second, but hardly several.
const ASKED: usize = 3;

/// What a bucket lists for `key`. None if it is not there, or if this account may
/// not list it.
async fn listed(
    client: &Client,
    bucket: &str,
    key: &str,
) -> Result<Option<(u64, Option<String>, Option<(i64, u32)>)>> {
    let store = listing::S3 {
        client: client.clone(),
        bucket: bucket.into(),
        divides: false,
    };
    let page = match store.first_keys(key).await {
        Err(error)
            if error
                .downcast_ref::<client::RequestFailure>()
                .is_some_and(client::RequestFailure::denied) =>
        {
            return Ok(None);
        }
        page => page?,
    };
    let entry = page.entries.into_iter().find(|entry| entry.key == key);
    Ok(entry.map(|entry| (entry.size, entry.etag, entry.last_modified)))
}

/// Where source keys can be: a prefix, or one key.
type Ranges = Vec<(String, bool)>;

impl Engine {
    /// Whether to look for overlapping keys although the source and the
    /// destination seem to be two buckets. Copies that another machine signs
    /// can't ask for what they don't copy.
    pub(super) fn may_be_one_bucket(&self) -> bool {
        self.options.route.between_buckets()
            && self.authorization.is_none()
            && (self.args.copy_policy.moving || self.args.delete)
    }

    /// The keys of the source and the destination overlap, if the two are one
    /// bucket after all. Refuse a move then, and have `refuse_deleting_sources`
    /// look at what is pruned. `planned` are keys of the source.
    pub(super) async fn overlaps_if_one_bucket(
        &self,
        sources: Ranges,
        planned: impl Iterator<Item = &str>,
    ) -> Result<()> {
        if self.args.copy_policy.moving {
            self.refuse_one_bucket(planned).await?;
        }
        let _ = self.shared_keys.set(sources);
        Ok(())
    }

    /// Fail before destination objects are deleted if they are the source's.
    pub(super) async fn refuse_deleting_sources(&self, found: &[Candidate]) -> Result<()> {
        let Some(sources) = self.shared_keys.get() else {
            return Ok(());
        };
        let in_source = |key: &&str| {
            sources.iter().any(|(source, prefix)| match prefix {
                true => key.starts_with(source.as_str()),
                false => key == source,
            })
        };
        let keys = found.iter().filter_map(|c| c.key.as_deref());
        self.refuse_one_bucket(keys.filter(in_source)).await
    }

    async fn refuse_one_bucket(&self, keys: impl Iterator<Item = &str>) -> Result<()> {
        let source = self.options.route.source_bucket();
        let source = source.unwrap_or(&self.options.bucket);
        let from = self.source_client();
        let (to, bucket) = (&self.client, &self.options.bucket);
        let mut same = None;
        for key in keys.take(ASKED) {
            let both = tokio::try_join!(listed(from, source, key), listed(to, bucket, key))?;
            if both.0.is_none() || both.0 != both.1 {
                return Ok(());
            }
            same = Some(key);
        }
        let Some(key) = same else {
            return Ok(());
        };
        // Replication keeps all of that, and the version. But it says which of the
        // two objects is the replica.
        let heads = tokio::try_join!(
            client::head_output(from, source, key, None),
            client::head_output(to, bucket, key, None),
        );
        if let Ok((Some(from), Some(to))) = heads {
            if from.version_id() != to.version_id()
                || from.replication_status() != to.replication_status()
            {
                return Ok(());
            }
        }
        bail!(
            "the source and the destination seem to be one bucket under two names, since both have the same object {key:?}, and syq would delete the source; nothing was deleted"
        )
    }
}
