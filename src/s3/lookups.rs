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

/// So many connections are opened while a listing waits for its first page.
const PAGES: usize = 16;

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

    /// How long a round trip to the service takes, once a connection has shown that.
    pub fn round_trip(&self) -> Option<std::time::Duration> {
        self.control.ahead.round()
    }

    /// Have a few connections opened for a listing that is about to start, none of which may
    /// be needed.
    pub fn expect_pages(&self) {
        // They must not take descriptors that something else needs.
        if tuning::small_object_capacity(0).is_ok_and(|room| room >= 8 * PAGES) {
            self.control.ahead.may_expect(PAGES);
        }
    }

    /// How many connections are open that nothing has used yet.
    pub fn unused(&self) -> usize {
        self.control.ahead.unused()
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
            self.requests.configure_lookups(far);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_few_connections_are_opened_for_a_listing() {
        crate::raise_nofile();
        let control = Arc::<ControlSamples>::default();
        let lookups = Lookups::new(None, 0, control.clone());
        assert_eq!(control.ahead.expected(), 0);
        lookups.expect_pages();
        assert_eq!(control.ahead.expected(), PAGES);
    }
}
