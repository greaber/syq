use super::*;
use crate::s3::{
    authorization::{Unsigned, EXCHANGE_REQUESTS},
    tuning::Budget,
};
use futures_util::future::Either;
use tokio::sync::mpsc;

/// An existence check for each of `keys`, the plan in order, except those
/// `known` already reports absent.
pub(super) fn upload_checks<'a>(
    keys: impl Iterator<Item = &'a str> + 'a,
    known: impl Fn(usize, &str) -> Option<Listed> + 'a,
) -> impl Iterator<Item = Unsigned> + 'a {
    keys.enumerate()
        .filter(move |(position, key)| known(*position, key) != Some(Listed::Absent))
        .map(|(_, key)| Unsigned::new("HEAD", key))
}

impl Engine {
    pub(super) async fn authorize_requests(&self, requests: Vec<Unsigned>) -> Result<()> {
        match &self.authorization {
            Some(authorization) => authorization.prepare(&self.options, requests).await,
            None => Ok(()),
        }
    }
    pub(super) async fn finish_authorization(&self) -> Result<()> {
        let Some(authorization) = &self.authorization else {
            return Ok(());
        };
        authorization.finish().await
    }
    /// Signs many requests in a few exchanges with the authorizing machine,
    /// so preparation does not wait for one round trip per file.
    pub(super) async fn authorize_all(
        &self,
        requests: impl Iterator<Item = Unsigned>,
    ) -> Result<()> {
        if self.authorization.is_none() {
            return Ok(());
        }
        for exchange in crate::s3::authorization::exchanges(requests, EXCHANGE_REQUESTS) {
            self.check_cancelled()?;
            self.authorize_requests(exchange).await?;
        }
        Ok(())
    }
    /// The existence checks `prepare_upload` may send, signed together
    /// before preparation starts. A key the destination listing has already
    /// shown absent gets none; one it has yet to reach is signed in case.
    pub(super) async fn authorize_upload_checks(&self, plan: &[Source]) -> Result<()> {
        self.authorize_all(upload_checks(
            plan.iter().map(|source| source.key.as_str()),
            |position, key| self.known(position, key),
        ))
        .await
    }
    /// Every request the prepared uploads will send, signed together after
    /// hashing and before any data moves.
    pub(super) async fn authorize_uploads<'a>(
        &self,
        prepared: impl Iterator<Item = &'a UploadPreparation> + Clone,
    ) -> Result<()> {
        let ready = prepared.filter_map(|work| match work {
            UploadPreparation::Ready(work) => Some(&**work),
            UploadPreparation::Finished(_) => None,
        });
        // First the requests that abandon uploads no recovery record keeps,
        // so a failure while signing the rest can still clean those up.
        self.authorize_all(ready.clone().flat_map(Self::abandon_requests))
            .await?;
        self.authorize_all(ready.flat_map(Self::upload_requests))
            .await
    }
    /// The requests that abort a prepared upload which nothing would resume.
    fn abandon_requests(prepared: &PreparedUpload) -> Vec<Unsigned> {
        let unrecorded = prepared.metadata_update.is_some()
            || prepared.multipart.as_ref().is_some_and(|m| !m.recorded);
        let mut requests = if unrecorded {
            Self::upload_requests(prepared)
        } else {
            Vec::new()
        };
        requests.retain(|r| r.method == "DELETE" && r.query.contains_key("uploadId"));
        requests
    }
    fn upload_requests(prepared: &PreparedUpload) -> Vec<Unsigned> {
        if let Some(update) = &prepared.metadata_update {
            return update.requests();
        }
        let key = &prepared.source.key;
        let mut requests = vec![Unsigned::new("HEAD", key)];
        let checksum = |request: Unsigned, index: usize, length: u64| {
            request
                .header("content-length", &length.to_string())
                .header(
                    if prepared.algorithm.is_sha256() {
                        "x-amz-checksum-sha256"
                    } else {
                        "content-md5"
                    },
                    &prepared.checksums[index],
                )
        };
        if let Some(multipart) = &prepared.multipart {
            let upload_id = &multipart.upload.upload_id;
            for (index, _) in prepared.checksums.iter().enumerate() {
                let length = prepared
                    .part_size
                    .min(prepared.size - index as u64 * prepared.part_size);
                requests.push(checksum(
                    Unsigned::new("PUT", key)
                        .query("uploadId", upload_id)
                        .query("partNumber", &(index + 1).to_string()),
                    index,
                    length,
                ));
            }
            let mut complete = Unsigned::new("POST", key).query("uploadId", upload_id);
            if prepared.must_be_new {
                complete = complete.header("if-none-match", "*");
            }
            requests.push(complete);
            requests.push(Unsigned::new("DELETE", key).query("uploadId", upload_id));
        } else {
            let mut request = checksum(Unsigned::new("PUT", key), 0, prepared.size);
            for (name, value) in prepared.metadata.encode() {
                request = request.header(&format!("x-amz-meta-{name}"), &value);
            }
            if prepared.must_be_new {
                request = request.header("if-none-match", "*");
            }
            requests.push(request);
        }
        requests
    }
    /// Looks up the objects of `jobs`, has the GET of each signed, and sends
    /// each on as `ready` to be copied, in order. Where the bucket has
    /// versions, that GET names the one that was looked up.
    ///
    /// Lookups run ahead of signing. Whatever they have found when one exchange
    /// with the signing machine ends goes into the next, so signing waits for no
    /// more than the exchange under way however many objects there are. An
    /// object that cannot be looked up is reported as failed, and not signed
    /// for. An error means that the rest could not be signed. Once copying has
    /// stopped, this stops too, and leaves the authorization unfinished.
    pub(super) async fn authorize_downloads(
        self: &Arc<Self>,
        jobs: Vec<Download>,
        ready: mpsc::Sender<Download>,
    ) -> Result<()> {
        type LookedUp = (Download, Result<()>);
        let requests = self.lookup_requests();
        let (found, looked_up) = mpsc::unbounded_channel::<LookedUp>();
        let looking_up = async {
            let found = found;
            let mut jobs = jobs.into_iter();
            let groups = std::iter::from_fn(|| {
                let group: Vec<_> = jobs.by_ref().take(EXCHANGE_REQUESTS).collect();
                (!group.is_empty()).then_some(group)
            });
            let lookups = stream::iter(groups)
                .then(|group| async {
                    self.check_cancelled()?;
                    self.authorize_requests(self.lookups_of(&group)).await?;
                    Ok(group)
                })
                .flat_map(|group: Result<Vec<Download>>| match group {
                    Ok(group) => stream::iter(group.into_iter().map(Ok)).left_stream(),
                    Err(error) => stream::iter([Err(error)]).right_stream(),
                })
                .map(|job| match job {
                    // An object named by its key was looked up to plan the copy.
                    Ok(job) if job.source_object.is_some() => Either::Left(Ok((job, Ok(())))),
                    Ok(mut job) => {
                        let (engine, requests) = (self.clone(), requests.clone());
                        Either::Right(async move {
                            engine.check_cancelled()?;
                            let found = engine
                                .source_head_within(&requests, &job.key, false)
                                .await
                                .and_then(|found| Ok(found.ok_or_else(disappeared)?.0))
                                .map(|object| job.source_object = Some(Box::new(object)));
                            Ok::<LookedUp, anyhow::Error>((job, found))
                        })
                    }
                    Err(error) => Either::Left(Err(error)),
                });
            let most = self.object_limit().unwrap_or(usize::MAX);
            let results = crate::s3::admission::in_order(lookups, requests.clone(), most);
            let mut results = std::pin::pin!(results);
            while let Some(result) = results.next().await {
                if found.send(result?).is_err() {
                    break;
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let signing = async {
            // Once copying has stopped, dropping this ends the lookups too.
            let mut looked_up = looked_up;
            let ready = ready;
            let mut group = Vec::new();
            while looked_up.recv_many(&mut group, EXCHANGE_REQUESTS).await > 0 {
                self.check_cancelled()?;
                let mut jobs = Vec::with_capacity(group.len());
                for (job, found) in group.drain(..) {
                    match found {
                        Ok(()) => jobs.push(job),
                        Err(error) => self.settle(
                            job.key.as_bytes(),
                            &job.path,
                            job.kind,
                            &Err(error),
                            job.expected_hash(),
                        ),
                    }
                }
                let gets = jobs.iter().filter_map(|job| {
                    let object = job.source_object.as_ref()?;
                    let get = Unsigned::new("GET", &object.key);
                    Some(match &object.version {
                        Some(version) => get.query("versionId", version),
                        None => get,
                    })
                });
                self.authorize_requests(gets.collect()).await?;
                for job in jobs {
                    if ready.send(job).await.is_err() {
                        return Ok(false);
                    }
                }
            }
            Ok::<_, anyhow::Error>(true)
        };
        let ((), signed) = tokio::try_join!(looking_up, signing)?;
        if signed {
            self.check_cancelled()?;
            self.finish_authorization().await?;
        }
        Ok(())
    }
    /// The HEAD of each of `jobs` that has yet to be looked up.
    fn lookups_of(&self, jobs: &[Download]) -> Vec<Unsigned> {
        jobs.iter()
            .filter(|job| job.source_object.is_none())
            .map(|job| {
                let head = Unsigned::new("HEAD", &job.key);
                match &self.options.source_version {
                    Some(version) => head.query("versionId", version),
                    None => head,
                }
            })
            .collect()
    }
    /// The limit on lookups beside the copies of what they found. They have one
    /// of their own, or large objects under way would hold them up, and with
    /// them the moment when the signing machine may disconnect. A limit that
    /// the user set covers both together.
    fn lookup_requests(&self) -> Arc<Budget> {
        let transfer = &self.args.transfer;
        let fixed = transfer.tuning_options.and_then(|t| t.s3_requests);
        let ceiling = transfer.resource_limits.as_ref();
        if fixed.or(ceiling.and_then(|l| l.s3_requests)).is_some() {
            return self.tuning.requests.clone();
        }
        let requests = Budget::new(None, None).retries(self.options.retries);
        requests.configure_lookups(self.tuning.far());
        Arc::new(requests)
    }
}

fn disappeared() -> anyhow::Error {
    std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "S3 source disappeared after listing",
    )
    .into()
}

#[cfg(test)]
mod tests;
