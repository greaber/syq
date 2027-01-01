use super::*;
use crate::s3::{
    authorization::{Unsigned, EXCHANGE_REQUESTS},
    multipart::Place,
    tuning::{small_object_capacity, Budget},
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
    /// Fails if nothing more can be signed for, because the copy has been
    /// cancelled or its authorization has expired.
    fn check_signing(&self) -> Result<()> {
        self.check_cancelled()?;
        match &self.authorization {
            Some(authorization) => authorization.check_expiry(),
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
    /// Keep the authorizing machine until an upload with a temporary name is complete.
    /// Then that has to [let go](crate::s3::authorization::Authorization::let_go).
    pub(super) fn stay_open_for(&self, work: &UploadPreparation) {
        if let Some(authorization) = self.signs_until_complete(work) {
            authorization.ask_to_stay();
            authorization.stay_open();
        }
    }
    /// What signs the last requests of an upload, if they cannot be signed before.
    pub(super) fn signs_until_complete(
        &self,
        work: &UploadPreparation,
    ) -> Option<Arc<crate::s3::authorization::Authorization>> {
        let UploadPreparation::Ready(upload) = work else {
            return None;
        };
        let id = &upload.multipart.as_ref()?.upload.upload_id;
        let temporary = Place::of("", id).is_temporary();
        self.authorization.clone().filter(|_| temporary)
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
            let place = Place::of(key, &multipart.upload.upload_id);
            let (key, upload_id) = (&*place.key, place.id);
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
            // One with a temporary name needs more signatures after this. If it cannot get
            // any, it had better not be complete either.
            if !place.is_temporary() {
                let complete = Unsigned::new("POST", key).query("uploadId", upload_id);
                requests.push(match prepared.must_be_new {
                    true => complete.header("if-none-match", "*"),
                    false => complete,
                });
            }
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
    /// Whether a download that another machine signs may copy objects while it
    /// looks others up. Then both have requests of their own in flight, and hold
    /// connections and files. So it looks all of them up first where the user
    /// limits requests or objects, which covers both, and where few files can
    /// be open. Large objects would also hold lookups up within a limit that
    /// both share, and with them the moment when the signing machine may
    /// disconnect. Pruning before the copy waits for all of them as well: what
    /// fails until then deletes nothing.
    pub(super) fn copies_during_lookups(&self) -> bool {
        // The usual ceilings of downloads in parts, on requests and on files,
        // take half of the files that this leaves room for.
        const ROOM: usize = 256;
        self.authorization.is_some()
            && !self.args.copy_policy.prune_before
            && self.request_limits() == (None, None)
            && self.object_limit().is_none()
            && small_object_capacity(1).is_ok_and(|room| room >= ROOM)
    }
    /// The number of requests that the user fixed, and the most they allow.
    pub(super) fn request_limits(&self) -> (Option<usize>, Option<usize>) {
        let transfer = &self.args.transfer;
        let limits = transfer.resource_limits.as_ref();
        (
            transfer.tuning_options.and_then(|t| t.s3_requests),
            limits.and_then(|limits| limits.s3_requests),
        )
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
        // With a limit, even the last request of the listing counts. Only
        // automatic lookups have their own budget beside the downloads.
        let requests = if self.request_limits() != (None, None) {
            self.source_requests().clone()
        } else {
            let requests = Budget::new(None, None).retries(self.options.retries);
            requests.configure_lookups(self.tuning.far());
            Arc::new(requests)
        };
        // Each step ends when the one after it has.
        let (known, mut to_look_up) = mpsc::unbounded_channel::<Download>();
        let (found, looked_up) = mpsc::unbounded_channel::<LookedUp>();
        let signing_lookups = async {
            let known = known;
            let mut jobs = jobs.into_iter();
            loop {
                let group: Vec<_> = jobs.by_ref().take(EXCHANGE_REQUESTS).collect();
                if group.is_empty() {
                    break;
                }
                self.check_cancelled()?;
                self.authorize_requests(self.lookups_of(&group)).await?;
                if group.into_iter().any(|job| known.send(job).is_err()) {
                    break;
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        let looking_up = async {
            let found = found;
            let jobs = stream::poll_fn(move |cx| to_look_up.poll_recv(cx));
            let lookups = jobs.map(|mut job| {
                if self.is_looked_up(&job) {
                    return Either::Left(Ok((job, Ok(()))));
                }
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
            });
            // A number of requests that the user fixed can be more than the open
            // files leave room for. The usual number fits in any case.
            let most = self.object_limit().unwrap_or(usize::MAX);
            let most = most.min(lookup_room()).max(self.options.concurrency);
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
            let mut looked_up = looked_up;
            let ready = ready;
            let mut group = Vec::new();
            while looked_up.recv_many(&mut group, EXCHANGE_REQUESTS).await > 0 {
                self.check_signing()?;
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
                    // A directory marker holds nothing to read.
                    if object.kind() == ObjectKind::Dir {
                        return None;
                    }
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
        let ((), (), signed) = tokio::try_join!(signing_lookups, looking_up, signing)?;
        if signed {
            self.check_signing()?;
            self.finish_authorization().await?;
        }
        Ok(())
    }
    /// An object named by its key has been looked up to plan the copy. Look
    /// again before pruning, which must not delete anything for one that has
    /// gone meanwhile.
    fn is_looked_up(&self, job: &Download) -> bool {
        job.source_object.is_some() && !self.args.copy_policy.prune_before
    }
    /// The HEAD of each of `jobs` that has yet to be looked up.
    fn lookups_of(&self, jobs: &[Download]) -> Vec<Unsigned> {
        jobs.iter()
            .filter(|job| !self.is_looked_up(job))
            .map(|job| {
                let head = Unsigned::new("HEAD", &job.key);
                match &self.options.source_version {
                    Some(version) => head.query("versionId", version),
                    None => head,
                }
            })
            .collect()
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
