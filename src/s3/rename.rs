//! `RenameObject`, with which a service gives an object another key in its bucket. It
//! copies nothing, and the object keeps its ETag, metadata, tags and storage class. At
//! any time it has either key, whoever else writes to one of them.
//!
//! This is only for a service that is known to have it. Others can take the request for
//! an upload of an empty object: Google, Cloudflare and Backblaze replaced the object at
//! the new key with that, and reported success.
use super::client;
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
}

impl super::Options {
    /// Whether the service has objects renamed. Tigris does, in any bucket. AWS has it
    /// only for directory buckets, where syq has not been tested with it.
    pub(super) fn renames(&self) -> bool {
        self.is_tigris()
    }
}

/// The `x-amz-rename-source` header. Tigris looks for the key as it is here, so it must
/// not begin with a slash or the name of the bucket.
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
    /// The caller holds a request permit.
    pub async fn run(&self, client: &Client, bucket: &str) -> Result<()> {
        let sent = client
            .rename_object()
            .bucket(bucket)
            .key(&self.key)
            .rename_source(rename_source(&self.source))
            .source_if_match(&self.etag)
            .set_destination_if_none_match(self.must_be_new.then(|| "*".to_owned()))
            .send()
            .await;
        let Err(error) = sent else { return Ok(()) };
        // The service can have done it although its answer did not arrive. Another try
        // then fails, since the source is gone.
        if self.is_done(client, bucket).await {
            return Ok(());
        }
        let code = error.as_service_error().and_then(|error| error.code());
        // With a condition on each end, it is not known which one was not met.
        if code == Some("NoSuchKey") || code == Some("PreconditionFailed") && !self.must_be_new {
            return Err(client::source_changed("S3 rename"));
        }
        Err(client::request_error("S3 rename", error))
    }

    /// Whether the object has the new key and no longer the old one.
    async fn is_done(&self, client: &Client, bucket: &str) -> bool {
        let head = |key| client::copy_head_output(client, bucket, key, None);
        let found = futures_util::join!(head(&self.key), head(&self.source));
        matches!(&found, (Ok(Some(there)), Ok(None)) if there.e_tag() == Some(&self.etag))
    }
}
