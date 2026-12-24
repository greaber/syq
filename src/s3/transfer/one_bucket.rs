//! Two names of a bucket that do not look like one.
//!
//! The bucket name and the endpoint tell most of the time whether the source and
//! the destination are one bucket (`Engine::same_storage_service`). They don't if a
//! service has a public and an internal address, or a bucket has an alias. A move
//! or a pruning would then delete objects that it has just copied onto themselves,
//! or its own source. So before one deletes what both sides may hold, both are
//! asked for the same objects.
use super::*;

/// Two buckets can hold an object of the same contents stored in the same
/// second, but hardly several.
const ASKED: usize = 3;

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

    /// Fail before the destination `keys` are deleted if they are the source's.
    pub(super) async fn refuse_deleting_sources(
        &self,
        keys: impl Iterator<Item = &str>,
    ) -> Result<()> {
        let Some(sources) = self.shared_keys.get() else {
            return Ok(());
        };
        let in_source = |key: &&str| {
            sources.iter().any(|(source, prefix)| match prefix {
                true => key.starts_with(source.as_str()),
                false => key == source,
            })
        };
        self.refuse_one_bucket(keys.filter(in_source)).await
    }

    async fn refuse_one_bucket(&self, keys: impl Iterator<Item = &str>) -> Result<()> {
        let source = self.options.route.source_bucket();
        let source = source.unwrap_or(&self.options.bucket);
        let mut same = None;
        for key in keys.take(ASKED) {
            let (from, to) = tokio::try_join!(
                client::head(self.source_client(), source, key),
                client::head(&self.client, &self.options.bucket, key),
            )?;
            let stored = |object: &Object| {
                (
                    object.size,
                    object.mtime,
                    object.etag.clone(),
                    object.version.clone(),
                )
            };
            if from.is_none() || from.as_ref().map(stored) != to.as_ref().map(stored) {
                return Ok(());
            }
            same = Some(key);
        }
        if let Some(key) = same {
            bail!(
                "the source and the destination seem to be one bucket under two names, since both have the same object {key:?}, and syq would delete the source; nothing was deleted"
            );
        }
        Ok(())
    }
}
