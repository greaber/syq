//! Shared bounded S3 deletion with one outcome per requested key/version.
use super::{
    client,
    tuning::{self, Budget, Permit},
};
use anyhow::Result;
use aws_sdk_s3::{
    error::ProvideErrorMetadata,
    types::{Delete, ObjectIdentifier},
    Client,
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
};

type Outcome = std::result::Result<u64, Failure>;

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(super) struct Target {
    pub key: String,
    pub version: Option<String>,
    /// Delete the object only if it still has this ETag. Only for a service that is
    /// known to check it ([`Checks`]).
    pub etag: Option<String>,
}

/// How to have a service delete objects only if they have the ETags that they should.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Checks {
    Batches,
    /// One object at a time.
    Single,
    /// It doesn't check, as far as is known. Google ignores the ETag, or refuses a batch
    /// with any. Backblaze refuses it, but ignores it in a batch.
    Nothing,
}
impl Checks {
    /// The most objects to delete one at a time on AWS. It takes twice as long for a
    /// batch if it has to check ETags: 1.4 s for 1,000 objects, which took 0.6 s one at
    /// a time. With more objects, batches that overlap are as fast, and take less CPU.
    const FEW: usize = 2000;

    /// For so many objects, and as many requests at a time. Directory buckets of AWS
    /// have the conditions too, but have not been tested.
    pub fn of(
        options: &super::Options,
        objects: usize,
        requests: &crate::deletion::Concurrency,
    ) -> Self {
        if super::listing::aws_bucket(options.endpoint.as_deref(), &options.bucket) {
            let many_at_once = requests.automatic && requests.maximum >= tuning::INITIAL_REQUESTS;
            match objects <= Self::FEW && many_at_once {
                true => Self::Single,
                false => Self::Batches,
            }
        } else if options.is_tigris() || options.is_cloudflare() {
            // They ignore the ETags in a batch.
            Self::Single
        } else {
            Self::Nothing
        }
    }
}

impl Target {
    /// Whether an error with this `code` says that there is nothing left to delete. A
    /// service says so only if it was to check the ETag.
    fn is_gone(&self, code: Option<&str>) -> bool {
        self.etag.is_some() && code == Some("NoSuchKey")
    }
}

#[derive(Clone, Debug)]
pub(super) struct Failure {
    pub message: String,
    pub class: &'static str,
    pub retryable: &'static str,
    pub os_kind: Option<&'static str>,
    // Counts bulk operations; SDK transport retries remain internal.
    pub attempts: u64,
    /// The object does not have the ETag that it was to be deleted with.
    pub changed: bool,
    bulk_retry: bool,
    throttled: bool,
}
impl Failure {
    fn new(message: String, code: Option<&str>, status: Option<u16>) -> Self {
        let (class, retryable, os_kind) = client::failure_classification(code, status);
        Self {
            message,
            class,
            retryable,
            os_kind,
            attempts: 1,
            changed: false,
            bulk_retry: false,
            throttled: super::retry::throttled(code, status),
        }
    }
    /// For one object that was to be deleted only if it has an ETag, if that is so.
    fn to_delete(mut self, target: &Target, code: Option<&str>) -> Self {
        if target.etag.is_some() {
            self.changed = code == Some("PreconditionFailed");
            // Someone replaced or deleted the object at the same time. Another try shows
            // what is there now.
            self.bulk_retry |= code == Some("ConditionalRequestConflict");
        }
        self
    }
    pub fn preserved_marker() -> Self {
        Self {
            message:
                "delete marker preserved because selected data versions could not all be removed"
                    .into(),
            class: "conflict",
            // Retrying depends on resolving the preceding data-version failure.
            retryable: "unknown",
            os_kind: None,
            attempts: 0,
            changed: false,
            bulk_retry: false,
            throttled: false,
        }
    }
}
pub(super) struct Deleter<'a> {
    pub client: &'a Client,
    pub bucket: &'a str,
    pub concurrency: crate::deletion::Concurrency,
    pub individual: bool,
    pub retries: u32,
}
/// What the requests of one run share.
struct Shared {
    /// Their limit. It adapts as for a copy's other requests, and falls when
    /// the service refuses some.
    requests: Arc<Budget>,
    /// Whether the endpoint refused a batch.
    unsupported: AtomicBool,
}
impl Deleter<'_> {
    fn start(&self, requests: &Budget, initial: usize) {
        // Each request in flight has a connection of its own. Where few files
        // can be open, allow at least the number that batches start with.
        let descriptors = tuning::small_object_capacity(1).unwrap_or(0);
        let most = descriptors.max(self.concurrency.initial);
        requests.configure(initial, most, false);
    }
    fn share(&self) -> Shared {
        let limit = self.concurrency;
        let requests = Budget::new(
            (!limit.automatic).then_some(limit.initial),
            Some(limit.maximum),
        );
        let shared = Shared {
            requests: Arc::new(requests.retries(self.retries)),
            unsupported: AtomicBool::new(false),
        };
        // A batch holds as many deletions as a thousand single requests.
        let initial = match self.individual {
            true => tuning::INITIAL_REQUESTS,
            false => limit.initial,
        };
        self.start(&shared.requests, initial);
        shared
    }

    pub async fn run<T>(
        &self,
        items: &[T],
        identify: impl Fn(&T) -> Target,
        check: impl Fn() -> Result<()>,
        mut finished: impl FnMut(&T, std::result::Result<u64, Failure>),
    ) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        let shared = &self.share();
        // Items not sent yet. Those from batches that the endpoint refused
        // wait in `refused`, one by one, and go first.
        let mut rest = items;
        let mut refused: VecDeque<&[T]> = VecDeque::new();
        let size = || {
            if self.individual || shared.unsupported.load(Relaxed) {
                1
            } else {
                1000
            }
        };
        let mut pending = FuturesUnordered::new();
        let mut failure = None;
        let check = &check;
        loop {
            let more = failure.is_none() && !(refused.is_empty() && rest.is_empty());
            // Stop admitting on cancellation, but report every request already
            // sent. No detached request may outlive the deletion operation.
            tokio::select! {
                biased;
                Some((batch, (outcomes, cancelled))) = pending.next() => {
                    if failure.is_none() { failure = cancelled; }
                    let batch: &[T] = batch;
                    for (one, outcome) in batch.chunks(1).zip(outcomes) {
                        match outcome {
                            Some(outcome) => finished(&one[0], outcome),
                            None => refused.push_back(one),
                        }
                    }
                }
                slot = shared.requests.acquire(), if more => {
                    if let Err(error) = check() {
                        failure = Some(error);
                        slot.unused();
                        continue;
                    }
                    let batch = refused.pop_front().unwrap_or_else(|| {
                        let (batch, others) = rest.split_at(size().min(rest.len()));
                        rest = others;
                        batch
                    });
                    let targets: Vec<_> = batch.iter().map(&identify).collect();
                    pending.push(async move {
                        (batch, self.batch(&targets, check, shared, &slot).await)
                    });
                }
                else => break,
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// The outcome for each of `targets`, or `None` for those to delete one by
    /// one, since the endpoint does not take batches.
    async fn batch(
        &self,
        targets: &[Target],
        check: &impl Fn() -> Result<()>,
        shared: &Shared,
        slot: &Permit,
    ) -> (Vec<Option<Outcome>>, Option<anyhow::Error>) {
        // A single deletion may have waited since it was admitted.
        if !self.individual && shared.unsupported.load(Relaxed) {
            if let Err(error) = check() {
                return (vec![None; targets.len()], Some(error));
            }
        }
        // Each request runs in the slot by itself: one that the service refuses
        // to the end gives the slot up, and the next counts again.
        let mut outcomes = self.batch_once(targets, shared, slot).await;
        // The SDK retries request-level failures. Errors carried inside an HTTP
        // success need their own bounded retries; never resend successful keys.
        for attempt in 2..=u64::from(self.retries) + 1 {
            let retry: Vec<_> = outcomes
                .iter()
                .enumerate()
                .filter_map(|(i, outcome)| {
                    let error = outcome.as_ref()?.as_ref().err()?;
                    error.bulk_retry.then_some((i, error.throttled))
                })
                .collect();
            if retry.is_empty() {
                break;
            }
            if let Err(error) = check() {
                return (outcomes, Some(error));
            }
            let throttled = retry.iter().any(|&(_, throttled)| throttled);
            slot.back_off(super::retry::delay((attempt - 2) as u32, throttled))
                .await;
            if let Err(error) = check() {
                return (outcomes, Some(error));
            }
            let selected: Vec<_> = retry.iter().map(|&(i, _)| targets[i].clone()).collect();
            let retried = self.batch_once(&selected, shared, slot).await;
            for ((index, _), result) in retry.into_iter().zip(retried) {
                let result = match result {
                    Some(result) => result,
                    // Refused after all. The few keys of a retry keep their
                    // failure until they are deleted here.
                    None => {
                        if let Err(error) = check() {
                            return (outcomes, Some(error));
                        }
                        slot.run(self.delete_one(&targets[index])).await
                    }
                };
                outcomes[index] = Some(result.map(|_| attempt).map_err(|mut error| {
                    error.attempts = attempt;
                    error
                }));
            }
        }
        (outcomes, None)
    }

    async fn batch_once(
        &self,
        targets: &[Target],
        shared: &Shared,
        slot: &Permit,
    ) -> Vec<Option<Outcome>> {
        if self.individual || shared.unsupported.load(Relaxed) {
            if let [target] = targets {
                return vec![Some(slot.run(self.delete_one(target)).await)];
            }
        } else if let Some(results) = slot.run(self.delete_many(targets)).await {
            return results.into_iter().map(Some).collect();
        } else if !shared.unsupported.swap(true, Relaxed) {
            self.start(&shared.requests, tuning::INITIAL_REQUESTS);
            crate::output::diagnostic!(
                "S3 DeleteObjects returned HTTP 501; deleting objects individually"
            );
        }
        vec![None; targets.len()]
    }

    async fn delete_one(&self, target: &Target) -> Outcome {
        let send = self
            .client
            .delete_object()
            .bucket(self.bucket)
            .key(&target.key)
            .set_version_id(target.version.clone())
            .set_if_match(target.etag.clone())
            .send();
        let result = if self.individual {
            super::authorization::deleting(send).await
        } else {
            send.await
        };
        match result {
            Ok(output) => {
                if target.version.as_deref().is_some_and(|version| {
                    output.version_id().is_some_and(|actual| actual != version)
                }) {
                    Err(Failure::new(
                        "S3 deletion acknowledged a different version".into(),
                        None,
                        None,
                    ))
                } else {
                    Ok(1)
                }
            }
            Err(error) => {
                let code = error.as_service_error().and_then(|e| e.code());
                if target.is_gone(code) {
                    return Ok(1);
                }
                let failure = Failure::new(
                    format!("{}: {error}", client::failure("S3 removal", &error)),
                    code,
                    error.raw_response().map(|r| r.status().as_u16()),
                );
                Err(failure.to_delete(target, code))
            }
        }
    }

    // None means the endpoint explicitly refused the batch operation.
    async fn delete_many(&self, targets: &[Target]) -> Option<Vec<Outcome>> {
        let objects = targets
            .iter()
            .map(|t| {
                ObjectIdentifier::builder()
                    .key(&t.key)
                    .set_version_id(t.version.clone())
                    .set_e_tag(t.etag.clone())
                    .build()
                    .expect("key provided")
            })
            .collect();
        let result = self
            .client
            .delete_objects()
            .bucket(self.bucket)
            .delete(
                Delete::builder()
                    .set_objects(Some(objects))
                    .quiet(false)
                    .build()
                    .expect("objects provided"),
            )
            .customize()
            .map_request(|mut request| {
                // Some general-purpose buckets require Content-MD5. Hash the
                // exact XML serialized by the SDK, including key escaping.
                let body = request
                    .body()
                    .bytes()
                    .ok_or_else(|| std::io::Error::other("missing DeleteObjects XML"))?;
                let checksum = super::checksum::Algorithm::Md5
                    .digest(body)
                    .expect("MD5 digest");
                request.headers_mut().insert("content-md5", checksum);
                Ok::<_, std::io::Error>(request)
            })
            .send()
            .await;
        Some(match result {
            Err(error)
                if error
                    .raw_response()
                    .is_some_and(|r| r.status().as_u16() == 501) =>
            {
                return None
            }
            Err(error) => {
                let message = format!("{}: {error}", client::failure("S3 removal", &error));
                let failure = Failure::new(
                    message,
                    error.as_service_error().and_then(|e| e.code()),
                    error.raw_response().map(|r| r.status().as_u16()),
                );
                targets.iter().map(|_| Err(failure.clone())).collect()
            }
            Ok(output) => {
                let mut errors: HashMap<_, _> = output
                    .errors()
                    .iter()
                    .filter_map(|e| e.key().map(|key| ((key, e.version_id()), e)))
                    .collect();
                let ambiguous = errors.len() != output.errors().len();
                let deleted: HashMap<_, _> = output
                    .deleted()
                    .iter()
                    .filter_map(|d| d.key().map(|key| ((key, d.version_id()), d)))
                    .collect();
                let outcomes = targets
                    .iter()
                    .map(|target| {
                        let mut id = (target.key.as_str(), target.version.as_deref());
                        // MinIO omits VersionId when acknowledging the literal null
                        // version. Do not relax identity matching for other versions.
                        let mut error = errors.remove(&id);
                        if id.1 == Some("null") {
                            if error.is_none() {
                                error = errors.remove(&(id.0, None));
                            }
                            if !deleted.contains_key(&id) {
                                id.1 = None;
                            }
                        }
                        if let Some(error) = error {
                            if target.is_gone(error.code()) {
                                return Ok(1);
                            }
                            let mut failure = Failure::new(
                                format!(
                                    "{}: {}",
                                    error.code().unwrap_or("S3 deletion error"),
                                    error.message().unwrap_or("")
                                ),
                                error.code(),
                                None,
                            );
                            failure.bulk_retry = failure.retryable == "yes";
                            Err(failure.to_delete(target, error.code()))
                        } else if let Some(deleted) = deleted.get(&id) {
                            if let Some(version) = target.version.as_deref() {
                                let marker_version = deleted.delete_marker_version_id();
                                // DeleteMarker=true can acknowledge purging an existing
                                // marker. It must not identify a different/new marker,
                                // or turn the null-version fallback into a key-only
                                // acknowledgment of an ambiguous marker operation.
                                if marker_version.is_some_and(|id| id != version)
                                    || (deleted.delete_marker() == Some(true)
                                        && deleted.version_id() != Some(version)
                                        && marker_version != Some(version))
                                {
                                    return Err(Failure::new(
                                        format!(
                                            "S3 deletion returned a delete-marker outcome inconsistent with requested key {:?} version {:?}",
                                            target.key, version
                                        ),
                                        None,
                                        None,
                                    ));
                                }
                            }
                            Ok(1)
                        } else {
                            Err(Failure::new(
                                format!(
                                    "S3 deletion response omitted key {:?} version {:?}",
                                    target.key, target.version
                                ),
                                None,
                                None,
                            ))
                        }
                    })
                    .collect();
                if ambiguous || !errors.is_empty() {
                    let failure = Failure::new("S3 DeleteObjects returned an error with a missing, duplicate or unrequested identity".into(), None, None);
                    vec![Err(failure); targets.len()]
                } else {
                    outcomes
                }
            }
        })
    }
}

#[cfg(test)]
mod tests;
