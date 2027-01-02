//! Uploads in parts, and how one creates an object that must be new.
//!
//! Services refuse to complete such an upload if another object has its name by
//! then. Google Cloud Storage does not: it replaces that object, also with the
//! condition that it keeps for all other writes (see [`super::google`]). So there the
//! parts become an object with a temporary name first. syq copies that to the name it
//! is for, which Google does at once whatever the size, and removes it.
//!
//! All requests about an upload need its temporary name. What syq calls the ID of the
//! upload has the end of that name before the one that the service gave.
use super::{
    authorization::{Authorization, Unsigned},
    cancel, client,
    condition::Condition,
    google,
    listing::engine::Entry,
    metadata_copy::copy_source,
    Options,
};
use crate::fsops::{base32, is_partial_name, is_stage_directory_name, PARTIAL_MARKER};
use anyhow::{Context, Result};
use aws_sdk_s3::{
    error::{ErrorMetadata, ProvideErrorMetadata, SdkError},
    operation::{
        complete_multipart_upload::{
            CompleteMultipartUploadError, CompleteMultipartUploadOutput as Completed,
        },
        copy_object::{CopyObjectError, CopyObjectOutput},
        head_object::HeadObjectOutput,
    },
    types::{CompletedMultipartUpload, CompletedPart, StorageClass},
    Client,
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        interceptors::{context::FinalizerInterceptorContextRef, Intercept},
        orchestrator::HttpResponse,
        result::CreateUnhandledError,
        runtime_components::RuntimeComponents,
    },
};
use aws_smithy_types::config_bag::ConfigBag;
use std::{
    borrow::Cow,
    collections::HashMap,
    ffi::OsStr,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
};

/// The most that the key of an object can have, and what comes after its last slash.
/// The latter is for buckets with real directories.
const LONGEST_KEY: usize = 1024;
const LONGEST_NAME: usize = 512;
/// The characters that nobody can guess in a temporary name.
const SUFFIX: usize = 16;

/// An upload about to begin.
pub(super) struct New {
    /// Where its object goes when it is complete.
    pub key: String,
    suffix: Option<String>,
}
impl New {
    /// An upload of an object that is to be `key`, and may have to be new.
    pub fn of(options: &Options, key: &str, must_be_new: bool) -> Result<Self> {
        let suffix = needs_other_name(options, must_be_new).then(random_suffix);
        let suffix = suffix.transpose()?;
        let Some(suffix) = suffix else {
            return Ok(Self {
                key: key.to_owned(),
                suffix,
            });
        };
        let temporary = temporary_key(key, &suffix);
        // The user may have allowed syq nothing elsewhere.
        anyhow::ensure!(
            parent(&temporary) == parent(key),
            "the name of {key:?} leaves no room for a temporary one beside it, which a large object that must be new needs on Google Cloud Storage"
        );
        Ok(Self {
            key: temporary,
            suffix: Some(suffix),
        })
    }

    /// What syq calls the upload, of which the service calls the ID `id`.
    pub fn id(self, id: &str) -> String {
        match self.suffix {
            Some(suffix) => format!("{suffix}{PARTIAL_MARKER}{id}"),
            None => id.to_owned(),
        }
    }
}

/// Nobody can guess it.
fn random_suffix() -> Result<String> {
    let mut bytes = [0; 10];
    getrandom::fill(&mut bytes).context("choose a temporary name")?;
    Ok(base32(&bytes))
}

fn needs_other_name(options: &Options, must_be_new: bool) -> bool {
    must_be_new && options.is_google()
}

/// Whether an upload that syq has begun can create an object that may have to be new.
pub(super) fn fits(options: &Options, upload: &str, must_be_new: bool) -> bool {
    needs_other_name(options, must_be_new) == Place::of("", upload).is_temporary()
}

/// Whether a key looks like the temporary name of an upload.
pub(super) fn is_temporary(key: &str) -> bool {
    let name = OsStr::new(&key[parent(key).len()..]);
    // Nothing of the name of a file is left only where there is no room for it.
    is_partial_name(name) && (!is_stage_directory_name(name) || key.len() == LONGEST_KEY)
}

/// Whether `temporary` is the name that an upload for `key` can have meanwhile.
pub(super) fn is_temporary_of(temporary: &str, key: &str) -> bool {
    let suffix = temporary.rsplit_once(PARTIAL_MARKER);
    is_temporary(temporary)
        && parent(temporary) == parent(key)
        && suffix.is_some_and(|(_, suffix)| temporary_key(key, suffix) == temporary)
}

fn parent(key: &str) -> &str {
    &key[..key.rfind('/').map_or(0, |slash| slash + 1)]
}

/// Like the name of an unfinished file: beside `key`, and hidden.
fn temporary_key(key: &str, suffix: &str) -> String {
    let parent = parent(key);
    let mut start = format!("{parent}.{}", &key[parent.len()..]);
    let room = LONGEST_KEY.min(parent.len() + LONGEST_NAME);
    let room = room - PARTIAL_MARKER.len() - suffix.len();
    start.truncate(start.floor_char_boundary(room));
    format!("{start}{PARTIAL_MARKER}{suffix}")
}

/// Where an upload that syq has begun is.
pub(super) struct Place<'a> {
    pub key: Cow<'a, str>,
    /// As the service calls it.
    pub id: &'a str,
}
impl<'a> Place<'a> {
    /// Where `upload` is, which is for `key`.
    pub fn of(key: &'a str, upload: &'a str) -> Self {
        match upload.split_once(PARTIAL_MARKER) {
            Some((suffix, id)) if suffix.len() == SUFFIX => Self {
                key: temporary_key(key, suffix).into(),
                id,
            },
            _ => Self {
                key: key.into(),
                id: upload,
            },
        }
    }

    pub fn is_temporary(&self) -> bool {
        matches!(self.key, Cow::Owned(_))
    }
}

/// Make the object `key` of the `parts` of an `upload`. If another machine signs the
/// requests of the copy, `signer` is where.
pub(super) async fn complete(
    client: &Client,
    options: &Options,
    signer: Option<&Arc<Authorization>>,
    key: &str,
    upload: &str,
    parts: Vec<CompletedPart>,
    condition: Option<(&Condition, &Doubt)>,
) -> Result<Completed, SdkError<CompleteMultipartUploadError>> {
    let bucket = options.bucket.as_str();
    let place = Place::of(key, upload);
    let parts = CompletedMultipartUpload::builder().set_parts(Some(parts));
    let complete = client
        .complete_multipart_upload()
        .bucket(bucket)
        .key(&*place.key)
        .upload_id(place.id)
        .multipart_upload(parts.build())
        .customize()
        .config_override(client::long_response_timeouts());
    let complete = match condition.filter(|_| !place.is_temporary()) {
        Some((condition, doubt)) => {
            let (name, value) = condition.header();
            complete
                .mutate_request(move |request| {
                    request.headers_mut().insert(name, value.clone());
                })
                .interceptor(doubt.clone())
        }
        None => complete,
    };
    if !place.is_temporary() {
        return complete.send().await;
    }
    let look = google::Look::default();
    let complete = complete.interceptor(look.clone()).send();
    // Whether there is an object to remove depends on the answer.
    cancel::to_its_end(complete).await?;
    let Some(version) = look.found().generation else {
        remove(client, bucket, &place.key, None).await;
        let error = "Google Cloud Storage omitted the object's generation";
        return Err(SdkError::construction_failure(error));
    };
    if let Some(signer) = signer {
        // The copy can also fail because that machine is gone.
        let named = |method| Unsigned::new(method, &place.key).query("versionId", &version);
        let requests = vec![named("HEAD"), named("DELETE")];
        signer.prepare(options, requests).await.map_err(|error| {
            let stays = format!(
                "the complete object stays at {:?}, version {version}, because nothing could be signed for it any more: {error:#}",
                place.key
            );
            SdkError::construction_failure(stays)
        })?;
    }
    let made = (&*place.key, version);
    // Only an object that must be new has such a name meanwhile.
    let doubt = condition.map(|(_, doubt)| doubt);
    let copied = rename(client, bucket, made, key, doubt).await;
    if let Some(signer) = signer {
        signer.forget(&place.key);
    }
    let etag = copied?.copy_object_result.and_then(|result| result.e_tag);
    Ok(Completed::builder().set_e_tag(etag).build())
}

/// Learns what became of the attempts to give a new object its name.
#[derive(Clone, Debug, Default)]
pub(super) struct Doubt(Arc<[AtomicBool; 2]>);
impl Intercept for Doubt {
    fn name(&self) -> &'static str {
        "SyqS3Doubt"
    }
    fn read_after_attempt(
        &self,
        context: &FinalizerInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let [tried, maybe_done] = &*self.0;
        tried.store(true, Relaxed);
        let error = match context.output_or_error() {
            Some(Ok(_)) => return Ok(()),
            Some(Err(error)) => error.as_operation_error(),
            None => None,
        };
        let code = error.and_then(|error| {
            let completes = error.downcast_ref().map(CompleteMultipartUploadError::meta);
            let copies = || error.downcast_ref().map(CopyObjectError::meta);
            completes.or_else(copies)?.code()
        });
        // Other answers of this kind say that nothing was done. It can also come after an
        // HTTP 200.
        let refused = |answer: &HttpResponse| {
            let status = answer.status();
            status.is_client_error() && !super::outage::may_be_done(status.as_u16())
        };
        let refused = context.response().is_some_and(refused)
            || matches!(code, Some("NoSuchUpload" | "PreconditionFailed"));
        if !refused {
            maybe_done.store(true, Relaxed);
        }
        Ok(())
    }
}
impl Doubt {
    /// Whether one of them may have done so, though it failed.
    pub fn maybe_done(&self) -> bool {
        self.0[1].load(Relaxed)
    }
    /// Whether `error` can be because something has the name, such as what an earlier attempt has
    /// stored. Some services find that the upload is gone then, before they look at the condition.
    /// A temporary object that could not be made or found says nothing about the name.
    pub fn may_be_taken(&self, error: &SdkError<CompleteMultipartUploadError>) -> bool {
        let code = error.as_service_error().and_then(|e| e.meta().code());
        let gone = code == Some("NoSuchUpload") && self.maybe_done();
        self.0[0].load(Relaxed) && (gone || super::tuning::fails_condition(error))
    }
}

/// The service says that it has stored an object, but that is not there.
///
/// AWS and Backblaze B2 take an object that was uploaded in parts to be as old as the beginning of
/// its upload, and B2 also one that a single request has stored. What someone has written since
/// then counts as newer, and what someone has deleted stays deleted. The upload succeeds all the
/// same. That makes no difference while a copy is under way, where others can write or delete right
/// after it as well. But an upload can go on with what an earlier run has sent, and a move deletes
/// its source. So these look what is there.
#[derive(Debug)]
pub(super) struct Superseded;
impl std::fmt::Display for Superseded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the service completed the upload, but the object isn't there: someone has deleted or replaced it since the upload began")
    }
}
impl std::error::Error for Superseded {}

/// The service has stored an object, but syq may not look for it.
#[derive(Debug)]
pub(super) struct Unseen;
impl std::fmt::Display for Unseen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot tell whether the uploaded object is there, which takes permission to read or list it")
    }
}

/// An object that the service says it has stored.
pub(super) struct Uploaded<'a> {
    pub key: &'a str,
    /// What the service has called it, if it did.
    pub etag: Option<&'a str>,
    pub size: u64,
    pub metadata: &'a HashMap<String, String>,
}
/// Look whether an object is there that was uploaded, and fail if not.
pub(super) async fn is_there(client: &Client, bucket: &str, uploaded: Uploaded<'_>) -> Result<()> {
    let bare = |etag: Option<&str>| {
        let etag = etag.map(|etag| etag.trim_matches('"').to_owned());
        etag.filter(|etag| !etag.is_empty())
    };
    let ours = bare(uploaded.etag);
    let is = match client::head_output(client, bucket, uploaded.key, None).await {
        Ok(head) => head.is_some_and(|head| match (bare(head.e_tag()), &ours) {
            (Some(there), Some(ours)) => there == *ours,
            // If a service leaves it out, the same hash of the contents will do.
            _ => uploaded.has_contents_of(&head),
        }),
        // Syq may still be allowed to list what it may not read.
        Err(error) => {
            let store = super::listing::S3 {
                client: client.clone(),
                bucket: bucket.into(),
                divides: false,
            };
            let page = store.first_keys(uploaded.key).await.ok();
            let is = page.and_then(|page| {
                let is = |entry: &&Entry| entry.key == uploaded.key;
                match page.entries.iter().find(is) {
                    Some(entry) => Some(bare(entry.etag.as_deref())? == ours?),
                    None => page.complete.then_some(false),
                }
            });
            is.ok_or_else(|| error.context(Unseen))?
        }
    };
    anyhow::ensure!(is, Superseded);
    Ok(())
}
impl Uploaded<'_> {
    fn has_contents_of(&self, head: &HeadObjectOutput) -> bool {
        let Some(there) = head.metadata() else {
            return false;
        };
        let same = |name: &str| {
            let ours = self.metadata.get(name);
            ours.is_some() && there.get(name) == ours
        };
        head.content_length().and_then(|n| u64::try_from(n).ok()) == Some(self.size)
            && (same("syq-blake3") || same("syq-hash") && same("syq-hash-algorithm"))
    }
}

/// Whether the service could not complete an upload because it does not have one of the
/// parts. Of a part that came twice, it has the last one, and gives that another ETag if it
/// encrypts parts with KMS. R2 may have none if the last one failed. So these parts go once
/// more then.
pub(super) fn lacks_a_part(
    completed: &Result<Completed, SdkError<CompleteMultipartUploadError>>,
) -> bool {
    let error = completed.as_ref().err().and_then(|e| e.as_service_error());
    error.is_some_and(|e| e.meta().code() == Some("InvalidPart"))
}

/// Copy the `version` of the object `temporary` that syq has made to `key`, and remove
/// it, also if that fails. No other has the right contents: something may rewrite each
/// new object in the bucket.
async fn rename(
    client: &Client,
    bucket: &str,
    (temporary, version): (&str, String),
    key: &str,
    must_be_new: Option<&Doubt>,
) -> Result<CopyObjectOutput, SdkError<CompleteMultipartUploadError>> {
    let result = async {
        let found = google::find(client, bucket, temporary, Some(version.clone())).await;
        let found = found.map_err(|error| explained(error, temporary))?;
        let copy = client
            .copy_object()
            .bucket(bucket)
            .key(key)
            .copy_source(copy_source(bucket, temporary, Some(&version)))
            // Google would have to copy the contents to change the class, and refuses
            // that for a large object. Without this it takes that of the bucket.
            .set_storage_class(found.class.as_deref().map(StorageClass::from))
            .set_if_none_match(must_be_new.map(|_| "*".into()))
            .customize()
            .config_override(client::long_response_timeouts());
        let copy = match must_be_new {
            Some(doubt) => copy.interceptor(doubt.clone()),
            None => copy,
        };
        let copy = copy.send().await;
        copy.map_err(|error| explained(error, temporary))
    }
    .await;
    remove(client, bucket, temporary, Some(version)).await;
    result
}

/// An error about an object that the user does not know of. What concerns only the
/// one that it is for stays as it is.
fn explained<E: ProvideErrorMetadata>(
    error: SdkError<E>,
    temporary: &str,
) -> SdkError<CompleteMultipartUploadError> {
    let status = error.raw_response().map(|r| r.status().as_u16());
    error.map_service_error(|error| {
        let said = error.meta();
        let mut meta = ErrorMetadata::builder();
        if let Some(code) = said.code() {
            meta = meta.code(code);
        }
        let message = said.message().unwrap_or("no reason given");
        CompleteMultipartUploadError::generic(
            meta.message(match status {
                Some(412) => message.to_owned(),
                _ => format!("could not copy the temporary object {temporary:?} to its name, for which it must still be there and syq be allowed to read it: {message}"),
            })
            .build(),
        )
    })
}

/// Remove the object that an upload for `key` may have become under a temporary name,
/// if it was to have one. Nobody else can come up with that name, so what has it now is
/// a leftover, also if something has rewritten it.
pub(super) async fn remove_leftover(client: &Client, bucket: &str, key: &str, upload: &str) {
    let place = Place::of(key, upload);
    if place.is_temporary() {
        remove(client, bucket, &place.key, None).await;
    }
}

/// Remove an object with a temporary name, if it is there. Its `version`, which this
/// looks up if need be, also removes it from a bucket that keeps old ones.
async fn remove(client: &Client, bucket: &str, temporary: &str, version: Option<String>) {
    let removed = cancel::cleaning_up(async {
        let version = match version {
            Some(version) => Some(version),
            None => {
                let found = google::find(client, bucket, temporary, None).await;
                let found = found.map_err(|error| unless_gone("S3 HEAD", error))?;
                found.generation
            }
        };
        let delete = client.delete_object().bucket(bucket).key(temporary);
        let delete = delete.set_version_id(version).send().await;
        delete.map_err(|error| unless_gone("S3 DELETE", error))
    });
    if let Err(Some(error)) = removed.await {
        crate::output::diagnostic!(
            "syq: warning: could not remove the temporary object {temporary:?}: {error:#}"
        );
    }
}

fn unless_gone<E>(operation: &str, error: SdkError<E>) -> Option<anyhow::Error>
where
    E: ProvideErrorMetadata + CreateUnhandledError + std::error::Error + Send + Sync + 'static,
{
    let status = error.raw_response().map(|r| r.status().as_u16());
    (status != Some(404)).then(|| client::request_error(operation, error))
}

#[cfg(test)]
mod tests;
