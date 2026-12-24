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
use aws_sdk_s3::operation::head_object::HeadObjectOutput;

/// Two buckets can hold an object of the same contents stored in the same
/// second, but hardly several.
const ASKED: usize = 3;

/// What a request `found`. None if this account may not ask that.
fn unless_denied<T>(found: Result<T>) -> Result<Option<T>> {
    match found {
        Err(error)
            if error
                .downcast_ref::<client::RequestFailure>()
                .is_some_and(client::RequestFailure::denied) =>
        {
            Ok(None)
        }
        found => found.map(Some),
    }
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
        let mut same = None;
        for key in keys.take(ASKED) {
            if !self.both_have(key).await? {
                return Ok(());
            }
            same = Some(key);
        }
        let Some(key) = same else {
            return Ok(());
        };
        bail!(
            "the source and the destination seem to be one bucket under two names, since both have the same object {key:?}, and syq would delete the source; nothing was deleted"
        )
    }

    /// Whether both sides show one object at `key`.
    async fn both_have(&self, key: &str) -> Result<bool> {
        let bucket = &self.options.bucket;
        let there = async {
            let slot = self.tuning.requests.acquire().await;
            slot.run(client::head_output(&self.client, bucket, key, None))
                .await
        };
        let heads = tokio::join!(self.source_head(key, false), there);
        if let (Some(here), Some(there)) = (unless_denied(heads.0)?, unless_denied(heads.1)?) {
            // Replication keeps all but its status, which says which one is the
            // replica.
            let shown = |head: &HeadObjectOutput| {
                (
                    head.content_length(),
                    head.e_tag().map(str::to_owned),
                    head.last_modified().map(|time| time.secs()),
                    head.version_id().map(str::to_owned),
                    head.replication_status().cloned(),
                )
            };
            let here = here.map(|(_, head)| shown(&head));
            return Ok(here.is_some() && here == there.as_ref().map(shown));
        }
        // An account that may not read can still list what it writes. One that
        // may not do that either has no way to tell, but then it is hardly the
        // one that reads the source.
        let source = self.options.route.source_bucket().unwrap_or(bucket);
        let list =
            async |client: &Client, bucket: &str, requests: &Arc<crate::s3::tuning::Budget>| {
                let store = listing::S3 {
                    client: client.clone(),
                    bucket: bucket.into(),
                    divides: false,
                };
                let slot = requests.acquire().await;
                let page = unless_denied(slot.run(store.first_keys(key)).await)?;
                let mut entries = page.into_iter().flat_map(|page| page.entries);
                let entry = entries.find(|entry| entry.key == key);
                anyhow::Ok(entry.map(|entry| (entry.size, entry.etag, entry.last_modified)))
            };
        let (here, there) = tokio::try_join!(
            list(self.source_client(), source, self.source_requests()),
            list(&self.client, bucket, &self.tuning.requests),
        )?;
        Ok(here.is_some() && here == there)
    }
}
