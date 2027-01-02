//! How syq knows an object that it has created itself.
//!
//! A service can store an object although its answer gets lost. If the object must be new, the next
//! attempt at it is refused, and syq finds something there. It may not take that for its own only
//! because it has the same contents: two machines can copy the same file, each to be the first. So
//! such an object has an ID of its own, which nobody else can know before it is there.
//!
//! That proves something only if nobody else can have given the object this ID. So there is none:
//! - for a file in parts, as another run can complete its upload by way of a copy of the recovery
//!   record. Which of the two has done so is not to be seen.
//! - for a stream in parts at Google, where the object is there under a temporary name before, and
//!   somebody can copy it.
//! - if another machine signs the requests. It would have to approve the ID and the look for it.
use super::multipart;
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

/// Whether what is there is the object with this `id`.
pub(super) fn is_on(head: Option<&HeadObjectOutput>, id: &str) -> bool {
    let fields = head.and_then(HeadObjectOutput::metadata);
    fields
        .and_then(|fields| fields.get(FIELD))
        .is_some_and(|there| there == id)
}
