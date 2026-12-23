//! Requests for the metadata or tags of single objects, which `find`, `ls`
//! and `map` send within the adaptive limit that copies use (`tuning`).
use super::{
    client, listing,
    tuning::{self, Budget, ControlSamples, Permit},
    Options,
};
use anyhow::Result;
use aws_sdk_s3::operation::head_object::HeadObjectOutput;
use std::{cell::Cell, future::Future, sync::Arc};

/// Objects listed but not written yet, whether they wait for a lookup or for
/// an earlier object to be written. This bounds the memory they take.
pub(super) const AHEAD: usize = 4096;

pub(super) struct Lookups {
    requests: Arc<Budget>,
    control: Arc<ControlSamples>,
    /// Whether `requests` starts from what the endpoint's latency suggests.
    started: Cell<bool>,
}

impl Lookups {
    /// `fixed` is a count of requests that the user set.
    pub fn new(fixed: Option<usize>, retries: u32, control: Arc<ControlSamples>) -> Self {
        Self {
            requests: Arc::new(Budget::new(fixed, None).retries(retries)),
            control,
            // A fixed count has no start to choose.
            started: Cell::new(fixed.is_some()),
        }
    }

    /// Connect with a client whose refused requests lower the limit. Also
    /// returns a note when the region lookup got no answer.
    pub async fn connect(
        storage: &mut Options,
        fixed: Option<usize>,
    ) -> Result<(aws_sdk_s3::Client, Option<String>, Self)> {
        let control = Arc::<ControlSamples>::default();
        // The limit hears of refusals through the outage observer. The first
        // request that fails for good ends the command, so nothing waits for
        // an outage itself.
        let outage = Some(Arc::default());
        let (client, note, _) =
            client::connect_authorized(storage, control.clone(), Arc::default(), None, outage)
                .await?;
        Ok((client, note, Self::new(fixed, storage.retries, control)))
    }

    /// Wait for a slot for one request. The first lookup follows a listing
    /// response, which shows how far away the endpoint is.
    pub async fn slot(&self) -> Permit {
        if !self.started.replace(true) {
            let far = self.control.fastest() >= tuning::HIGH_LATENCY.as_nanos() as u64;
            let (initial, gradual) = tuning::small_object_requests(far);
            // A lookup holds a connection and no payload. Where few files can
            // be open, allow at least the usual start.
            let ceiling = tuning::small_object_capacity(1)
                .unwrap_or(0)
                .max(tuning::INITIAL_REQUESTS);
            self.requests.configure(initial, ceiling, gradual);
        }
        self.requests.acquire().await
    }

    /// The HEAD response for `key`, or `None` if there is no such object.
    /// Uses `slot`, or waits for one.
    pub async fn head(
        &self,
        store: &listing::S3,
        key: &str,
        slot: Option<Permit>,
    ) -> Result<Option<HeadObjectOutput>> {
        let slot = match slot {
            Some(slot) => slot,
            None => self.slot().await,
        };
        let (client, bucket, key) = (store.client.clone(), store.bucket.clone(), key.to_owned());
        apart(async move {
            let request = client::head_output(&client, &bucket, &key, None);
            slot.run(request).await
        })
        .await?
    }
}

/// Run `request` as a task of its own, as making and reading requests takes
/// more than one thread when there are many. Dropping the result stops it.
pub(super) fn apart<T: Send + 'static>(
    request: impl Future<Output = T> + Send + 'static,
) -> impl Future<Output = Result<T>> {
    let mut task = tokio::task::JoinSet::new();
    task.spawn(request);
    async move { Ok(task.join_next().await.expect("one task was started")?) }
}
