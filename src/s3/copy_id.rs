//! How syq knows an object that it has created itself.
//!
//! A service can store an object although its answer gets lost. If the object must be new, the next
//! attempt at it is refused, and syq finds something there. It may not take that for its own only
//! because it has the same contents: two machines can copy the same file, each to be the first. So
//! each such object has an ID of its own, which nobody else can know before it is there.
use super::{client, multipart};
use aws_sdk_s3::Client;

/// The name of the metadata that has the ID.
pub(super) const FIELD: &str = "syq-copy-id";

/// An ID for one new object. Without it, syq only does not know the object later.
pub(super) fn random() -> Option<String> {
    multipart::random_suffix().ok()
}

/// The ETag of the object at `key`, if that is the one with this `id`.
pub(super) async fn find(
    client: &Client,
    bucket: &str,
    key: &str,
    id: Option<&str>,
) -> Option<String> {
    let id = id?;
    let head = client::head_output(client, bucket, key, None)
        .await
        .ok()??;
    let is_own = head.metadata()?.get(FIELD)? == id;
    head.e_tag.filter(|_| is_own)
}
