//! How syq knows an object that it has created itself.
//!
//! A service can store an object although its answer gets lost. If the object must be new, the next
//! attempt at it is refused, and syq finds something there. It may not take that for its own only
//! because it has the same contents: two machines can copy the same file, each to be the first. So
//! such an object has an ID of its own, which nobody else can know before it is there.
//!
//! That proves something only if nobody else can have given the object this ID. So only one that is
//! sent in a single request has it. The ID of one in parts would belong to whoever has begun the
//! upload, and somebody else can complete that. And if another machine signs the requests, it
//! would have to approve the ID and the look for it.
use super::multipart;
use anyhow::{Context, Result};
use aws_sdk_s3::operation::head_object::HeadObjectOutput;
use std::collections::HashMap;

/// The name of the metadata that has the ID.
pub(super) const FIELD: &str = "syq-copy-id";

/// An ID for one new object. Without it, syq only does not know the object later.
pub(super) fn random() -> Option<String> {
    multipart::random_suffix().ok()
}

/// Add the `id` to what goes with the object.
pub(super) fn mark(fields: &mut HashMap<String, String>, id: Option<&str>) {
    fields.extend(id.map(|id| (FIELD.to_owned(), id.to_owned())));
}

/// Who has created what is there.
pub(super) enum Whose {
    Own,
    SomebodyElses,
    /// Nothing is there, or the service may have dropped its ID.
    Unknown,
}
/// Whether the object that is `there` is the one with this `id`. Then it has to have all of its
/// `size` bytes: a service may keep what it has of an attempt whose connection breaks.
pub(super) fn whose(there: Option<&HeadObjectOutput>, id: &str, size: u64) -> Result<Whose> {
    let its = |there: &HeadObjectOutput| there.metadata()?.get(FIELD).cloned();
    let Some((there, its)) = there.and_then(|there| Some((there, its(there)?))) else {
        return Ok(Whose::Unknown);
    };
    if its != id {
        return Ok(Whose::SomebodyElses);
    }
    let stored = there.content_length().context("S3 omitted object size")?;
    anyhow::ensure!(
        u64::try_from(stored) == Ok(size),
        "the service has stored only {stored} of the {size} bytes of this object: delete it, and run the copy again"
    );
    Ok(Whose::Own)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a length that is known says that some of it is missing.
    #[test]
    fn an_object_of_ones_own_has_all_of_its_bytes() {
        let there = |length| {
            let head = HeadObjectOutput::builder().metadata(FIELD, "own");
            head.set_content_length(length).build()
        };
        let says = |length| whose(Some(&there(length)), "own", 100).err();
        let says = |length| says(length).map(|error| error.to_string());
        assert_eq!(says(Some(100)), None);
        assert!(says(Some(50)).unwrap().contains("only 50 of the 100 bytes"));
        assert!(says(Some(0)).unwrap().contains("only 0 of the 100 bytes"));
        assert_eq!(says(None).unwrap(), "S3 omitted object size");
    }
}
