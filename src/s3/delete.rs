//! Shared bounded S3 deletion with one outcome per requested key/version.
use super::client;
use anyhow::Result;
use aws_sdk_s3::{
    error::ProvideErrorMetadata,
    types::{Delete, ObjectIdentifier},
    Client,
};
use futures_util::{stream::FuturesUnordered, StreamExt};
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
};

type Outcome = std::result::Result<u64, Failure>;

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(super) struct Target {
    pub key: String,
    pub version: Option<String>,
}

#[derive(Clone, Debug)]
pub(super) struct Failure {
    pub message: String,
    pub class: &'static str,
    pub retryable: &'static str,
    pub os_kind: Option<&'static str>,
    // Counts bulk operations; SDK transport retries remain internal.
    pub attempts: u64,
    bulk_retry: bool,
    throttled: bool,
}
impl Failure {
    fn new(message: String, code: Option<&str>, status: Option<u16>) -> Self {
        let (class, retryable, os_kind) = failure_classification(code, status);
        Self {
            message,
            class,
            retryable,
            os_kind,
            attempts: 1,
            bulk_retry: false,
            throttled: super::retry::throttled(code, status),
        }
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
            bulk_retry: false,
            throttled: false,
        }
    }
}
fn failure_classification(
    code: Option<&str>,
    status: Option<u16>,
) -> (&'static str, &'static str, Option<&'static str>) {
    match code {
        Some("AccessDenied" | "InvalidAccessKeyId" | "SignatureDoesNotMatch") => {
            ("io", "no", Some("permission_denied"))
        }
        Some("NoSuchBucket") => ("io", "no", Some("not_found")),
        Some("InvalidArgument" | "InvalidRequest" | "InvalidBucketName") => {
            ("usage", "no", Some("invalid_input"))
        }
        Some(
            "SlowDown"
            | "Throttling"
            | "ThrottlingException"
            | "RequestTimeout"
            | "InternalError"
            | "ServiceUnavailable"
            | "503",
        ) => ("transport", "yes", None),
        _ => match status {
            Some(403) => ("io", "no", Some("permission_denied")),
            Some(429 | 500 | 502 | 503 | 504) => ("transport", "yes", None),
            _ => ("transport", "unknown", None),
        },
    }
}

pub(super) struct Deleter<'a> {
    pub client: &'a Client,
    pub bucket: &'a str,
    pub concurrency: crate::deletion::Concurrency,
    pub individual: bool,
    pub retries: u32,
}
impl Deleter<'_> {
    pub async fn run<T>(
        &self,
        items: &[T],
        identify: impl Fn(&T) -> Target,
        check: impl Fn() -> Result<()>,
        mut finished: impl FnMut(&T, std::result::Result<u64, Failure>),
    ) -> Result<()> {
        let mut tuning = crate::deletion::Control::new(self.concurrency);
        let mut batches = items.chunks(if self.individual { 1 } else { 1000 });
        let unsupported = &AtomicBool::new(false);
        let mut pending = FuturesUnordered::new();
        let mut failure = None;
        let mut interval = tokio::time::interval(crate::deletion::SAMPLE);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut sampled = tokio::time::Instant::now();
        let mut completed = 0;
        let check = &check;
        let mut generation = 0;
        let mut old_pending = 0usize;
        loop {
            while failure.is_none() && pending.len() < tuning.limit() {
                let Some(batch) = batches.next() else { break };
                if let Err(error) = check() {
                    failure = Some(error);
                    break;
                }
                let targets: Vec<_> = batch.iter().map(&identify).collect();
                let prepared = generation;
                pending.push(async move {
                    (
                        prepared,
                        batch,
                        self.batch(&targets, check, unsupported).await,
                    )
                });
            }
            if pending.is_empty() {
                break;
            }
            // Stop admitting on cancellation, but report every request already
            // sent. No detached request may outlive the deletion operation.
            tokio::select! {
                result = pending.next() => {
                    let (prepared, batch, (outcomes, cancelled)) = result.unwrap();
                    if failure.is_none() { failure = cancelled; }
                    if prepared != generation {
                        old_pending -= 1;
                    }
                    for (item, outcome) in batch.iter().zip(outcomes) {
                        if outcome.is_ok() { completed += 1; }
                        finished(item, outcome);
                    }
                    if old_pending > 0 {
                        completed = 0;
                        sampled = tokio::time::Instant::now();
                    }
                }
                _ = interval.tick(), if self.concurrency.automatic && failure.is_none() => {
                    let before = tuning.limit();
                    let limit = tuning.observe(completed, sampled.elapsed(),
                        old_pending == 0 && pending.len() >= before && batches.len() >= before);
                    completed = 0;
                    sampled = tokio::time::Instant::now();
                    if limit != before {
                        generation += 1;
                        old_pending = pending.len();
                    }
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn batch(
        &self,
        targets: &[Target],
        check: &impl Fn() -> Result<()>,
        unsupported: &AtomicBool,
    ) -> (Vec<Outcome>, Option<anyhow::Error>) {
        let (mut outcomes, cancelled) = self.batch_once(targets, check, unsupported).await;
        if cancelled.is_some() {
            return (outcomes, cancelled);
        }
        // The SDK retries request-level failures. Errors carried inside an HTTP
        // success need their own bounded retries; never resend successful keys.
        for attempt in 2..=u64::from(self.retries) + 1 {
            let retry: Vec<_> = outcomes
                .iter()
                .enumerate()
                .filter_map(|(i, outcome)| {
                    outcome
                        .as_ref()
                        .err()
                        .is_some_and(|error| error.bulk_retry)
                        .then_some(i)
                })
                .collect();
            if retry.is_empty() {
                break;
            }
            if let Err(error) = check() {
                return (outcomes, Some(error));
            }
            let throttled = retry.iter().any(|&i| {
                outcomes[i]
                    .as_ref()
                    .err()
                    .is_some_and(|error| error.throttled)
            });
            tokio::time::sleep(super::retry::delay((attempt - 2) as u32, throttled)).await;
            if let Err(error) = check() {
                return (outcomes, Some(error));
            }
            let selected: Vec<_> = retry.iter().map(|&i| targets[i].clone()).collect();
            let (retried, cancelled) = self.batch_once(&selected, check, unsupported).await;
            for (index, result) in retry.into_iter().zip(retried) {
                outcomes[index] = result.map(|_| attempt).map_err(|mut error| {
                    error.attempts = attempt;
                    error
                });
            }
            if cancelled.is_some() {
                return (outcomes, cancelled);
            }
        }
        (outcomes, None)
    }

    async fn batch_once(
        &self,
        targets: &[Target],
        check: &impl Fn() -> Result<()>,
        unsupported: &AtomicBool,
    ) -> (Vec<Outcome>, Option<anyhow::Error>) {
        if self.individual {
            return (vec![self.delete_one(&targets[0]).await], None);
        }
        if !unsupported.load(Relaxed) {
            if let Some(results) = self.delete_many(targets).await {
                return (results, None);
            }
            if !unsupported.swap(true, Relaxed) {
                crate::output::diagnostic!(
                    "S3 DeleteObjects returned HTTP 501; deleting objects individually"
                );
            }
        }
        let mut results = Vec::with_capacity(targets.len());
        for target in targets {
            if let Err(error) = check() {
                return (results, Some(error));
            }
            results.push(self.delete_one(target).await);
        }
        (results, None)
    }

    async fn delete_one(&self, target: &Target) -> Outcome {
        let result = self
            .client
            .delete_object()
            .bucket(self.bucket)
            .key(&target.key)
            .set_version_id(target.version.clone())
            .send()
            .await;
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
            Err(error) => Err(Failure::new(
                format!("{}: {error}", client::failure("S3 removal", &error)),
                error.as_service_error().and_then(|e| e.code()),
                error.raw_response().map(|r| r.status().as_u16()),
            )),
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
                            Err(failure)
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
