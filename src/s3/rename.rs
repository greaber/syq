//! `RenameObject`, with which a service gives an object another key in its bucket. It
//! copies nothing, and the object keeps its ETag, metadata, tags and storage class. At
//! any time it has either key, whoever else writes to one of them.
//!
//! This is only for a service that is known to have it. Others can take the request for
//! an upload of an empty object: Google, Cloudflare and Backblaze replaced the object at
//! the new key with that, and reported success.
use super::{cancel, client, outage::Outage, retry, transfer, tuning::Permit};
use anyhow::Result;
use aws_sdk_s3::{error::ProvideErrorMetadata as _, Client};

pub(super) struct Rename {
    pub source: String,
    pub key: String,
    /// The ETag that the source must still have.
    pub etag: String,
    pub size: u64,
    /// Whether nothing may be at the new key.
    pub must_be_new: bool,
    /// The ETag of what is at the new key, if anything is.
    pub replaces: Option<String>,
}

impl super::Options {
    /// Whether the service has objects renamed. Tigris does, in any bucket. These are the
    /// addresses where it has been tried. AWS has it only for directory buckets, where it
    /// has not.
    ///
    /// The path of an endpoint would be the bucket in the request, and the source is
    /// looked for there, under a key that leaves out the rest.
    pub(super) fn renames(&self) -> bool {
        let host = self.endpoint_host();
        let tried = matches!(
            host.as_deref(),
            Some("t3.storage.dev" | "fly.storage.tigris.dev")
        );
        let endpoint = self.endpoint.as_deref().map(url::Url::parse);
        tried && matches!(endpoint, Some(Ok(url)) if url.path() == "/")
    }
}

/// The `x-amz-rename-source` header: only the key, without a slash or the bucket before it.
fn rename_source(key: &str) -> String {
    const UNSAFE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
        .remove(b'/')
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    percent_encoding::utf8_percent_encode(key, UNSAFE).to_string()
}

impl Rename {
    /// Rename the object, with up to `retries` more attempts unless `check` forbids it.
    pub async fn run(
        &self,
        client: &Client,
        bucket: &str,
        slot: &Permit,
        (retries, outage): (u32, &Outage),
        check: impl Fn() -> Result<()>,
    ) -> Result<()> {
        let mut unknown = false;
        for attempt in 0.. {
            // The SDK would not tell whether it has tried before.
            let sent = client
                .rename_object()
                .bucket(bucket)
                .key(&self.key)
                .rename_source(rename_source(&self.source))
                .source_if_match(&self.etag)
                .set_destination_if_none_match(self.must_be_new.then(|| "*".to_owned()))
                .customize()
                .config_override(client::without_sdk_retries())
                .send();
            // Only its answer tells where the object is, also if the move is cancelled.
            let Err(error) = slot.run(cancel::to_its_end(sent)).await else {
                outage.responded();
                break;
            };
            check()?;
            let again = transfer::retryable(&error);
            // The service can have renamed it although the answer didn't say so. Another
            // attempt then fails, since the source is gone.
            unknown |= again;
            if again && attempt < retries {
                slot.back_off(retry::error_delay(attempt, &error)).await;
                check()?;
                continue;
            }
            outage.failed(again);
            if unknown && self.is_done(client, bucket, slot).await {
                break;
            }
            let code = error.as_service_error().and_then(|error| error.code());
            // With a condition on each end, it is not known which one was not met.
            let source_only = code == Some("PreconditionFailed") && !self.must_be_new;
            if code == Some("NoSuchKey") || source_only {
                return Err(client::source_changed("S3 rename"));
            }
            return Err(client::request_error("S3 rename", error));
        }
        Ok(())
    }

    /// Whether the object has the new key and no longer the old one. That can't be told
    /// if the same contents were there before.
    async fn is_done(&self, client: &Client, bucket: &str, slot: &Permit) -> bool {
        if self.replaces.as_ref() == Some(&self.etag) {
            return false;
        }
        let head = |key| slot.run(client::copy_head_output(client, bucket, key, None));
        let there = head(&self.key).await;
        matches!(there, Ok(Some(there)) if there.e_tag() == Some(&self.etag))
            && matches!(head(&self.source).await, Ok(None))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_tigris_at_its_own_address_is_asked_to_rename() {
        for (endpoint, renames) in [
            (Some("https://t3.storage.dev"), true),
            (Some("https://fly.storage.tigris.dev/"), true),
            (Some("https://t3.storage.dev/archive"), false),
            (Some("https://t3.storage.dev.example"), false),
            (Some("https://storage.googleapis.com"), false),
            (Some("https://t3.storageapi.dev"), false),
            (Some("https://bucket.fly.storage.tigris.dev"), false),
            (Some("https://account.r2.cloudflarestorage.com"), false),
            (Some("https://s3.eu-central-003.backblazeb2.com"), false),
            (None, false),
        ] {
            let service = crate::s3::prefix::Service {
                endpoint: endpoint.map(str::to_owned),
                ..Default::default()
            };
            let options = crate::s3::Options::for_bucket("bucket".into(), service);
            assert_eq!(options.renames(), renames, "{endpoint:?}");
        }
    }

    #[test]
    fn a_rename_names_the_key_alone() {
        let source = super::rename_source("bucket/a b+c/%\u{e9}-._~");
        assert_eq!(source, "bucket/a%20b%2Bc/%25%C3%A9-._~");
    }
}
