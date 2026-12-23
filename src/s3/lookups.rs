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

    /// Start a request for the metadata of `key`, which gives `None` if there
    /// is no such object. It uses `slot`, or waits for one.
    pub fn head(
        &self,
        store: &listing::S3,
        key: &str,
        slot: Option<Permit>,
    ) -> impl Future<Output = Result<Option<HeadObjectOutput>>> {
        let (client, bucket, key) = (store.client.clone(), store.bucket.clone(), key.to_owned());
        self.start(slot, async move {
            client::head_output(&client, &bucket, &key, None).await
        })
    }

    /// Start `request` in `slot`, or in the next that is free, as a task of its
    /// own: making and reading requests takes more than one thread when there
    /// are many. Dropping the result stops it.
    pub fn start<T: Send + 'static>(
        &self,
        slot: Option<Permit>,
        request: impl Future<Output = Result<T>> + Send + 'static,
    ) -> impl Future<Output = Result<T>> {
        let requests = self.requests.clone();
        let mut task = tokio::task::JoinSet::new();
        task.spawn(async move {
            let slot = match slot {
                Some(slot) => slot,
                None => requests.acquire().await,
            };
            slot.run(request).await
        });
        async move { task.join_next().await.expect("one task was started")? }
    }
}
