//! Small callback files. One control request can inspect, read and publish
//! many independent files. All paths stay on the unrestricted control session.
use super::{controls::Controls, metadata, session::Session, Operation, Plan, Settings};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::sync::{atomic::AtomicBool, Arc};

pub(crate) const BYTES: usize = 16 << 10;
pub(super) const ITEMS: usize = 2048;
// Even if every outstanding file fills its allowance, the payloads together
// fit in one stream buffer window. A larger file uses the range workers.
pub(crate) const WINDOW: usize = super::BUFFER_BYTES / BYTES;
const _: () = assert!(ITEMS * BYTES <= crate::proto::MAX_READ_BYTES as usize);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Item {
    path: Vec<u8>,
    root: Option<Vec<u8>>,
    follow: bool,
    only_new: bool,
    only_existing: bool,
    settings: Settings,
    metadata: metadata::Policy,
    pub(super) action: Action,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) enum Action {
    Inspect,
    Read,
    Put {
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
        hash: [u8; 32],
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum Outcome {
    Inspected {
        skipped: bool,
    },
    Stream,
    Read {
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
        hash: [u8; 32],
    },
    Published,
}

impl Item {
    fn new(plan: &Plan, controls: &Controls, action: Action) -> Self {
        Self {
            path: plan.location.as_ref().unwrap().path.clone(),
            root: plan.root.clone(),
            follow: plan.follow,
            only_new: controls.report.only_new,
            only_existing: controls.report.only_existing,
            settings: controls.settings,
            metadata: controls.metadata,
            action,
        }
    }

    pub(super) fn open(&self) -> Operation {
        let mut metadata = self.metadata;
        if self.only_new && matches!(self.action, Action::Put { .. }) {
            // The final rename must respect a file that arrived even
            // after the publication worker repeated its inspection.
            metadata.if_exists = Some(crate::cli::IfExists::Error);
        }
        Operation::Open {
            entry: 0,
            dry_run: matches!(self.action, Action::Inspect),
            only_new: self.only_new,
            only_existing: self.only_existing,
            path: self.path.clone(),
            write: !matches!(self.action, Action::Read),
            follow: self.follow,
            root: self.root.clone(),
            placement: Default::default(),
            settings: self.settings,
            metadata,
            source_meta: None,
        }
    }

    pub(super) fn size_hint(&self) -> usize {
        self.path.len()
            + self.root.as_ref().map_or(0, Vec::len)
            + 256
            + match &self.action {
                Action::Put { data, .. } => data.len(),
                _ => 0,
            }
    }

    pub(super) fn limit(&self) -> usize {
        self.settings.request_size.min(BYTES)
    }
    pub(super) fn hash(&self, data: &[u8]) -> [u8; 32] {
        self.settings.hash(data)
    }
}

/// Each of these owns at most one callback slot. The network window can be
/// much larger. Large upload prefixes stay with the original descriptor.
pub(crate) async fn execute(
    session: Arc<Session>,
    plan: Plan,
    controls: Arc<Controls>,
    cancelled: Arc<AtomicBool>,
    payload: Arc<crate::stream_mapping::Payload>,
) -> Result<()> {
    let _cancel = super::fd::CancelOnDrop(cancelled.clone());
    let upload = plan.source.is_some();
    let limit = controls.settings.request_size.min(BYTES);
    if upload && controls.expected.size.is_some_and(|s| s > limit as u64) {
        let _slot = payload.admit().await?;
        return Box::pin(super::parallel::execute(
            session,
            plan,
            controls,
            cancelled,
            None,
            None,
            None,
            None,
            Some(payload),
        ))
        .await;
    }
    let item = Item::new(
        &plan,
        &controls,
        if upload {
            Action::Inspect
        } else {
            Action::Read
        },
    );
    let outcome = session.submit(item, &cancelled).await?;
    if let Outcome::Inspected { skipped: true } = outcome {
        controls.report.skip();
        return Ok(());
    }
    let slot = payload.admit().await?;
    ensure!(
        !cancelled.load(std::sync::atomic::Ordering::Relaxed),
        "stream cancelled"
    );
    match outcome {
        Outcome::Inspected { skipped: false } if upload => {
            let (input, commit) = payload.open(true, cancelled.clone())?;
            let (mut input, data) = input.read_chunk(limit + 1).await?;
            if data.len() > limit {
                input.prepend(data);
                return Box::pin(super::parallel::execute(
                    session,
                    plan,
                    controls,
                    cancelled,
                    Some(input),
                    None,
                    Some(commit),
                    None,
                    Some(payload),
                ))
                .await;
            }
            drop(input);
            let mut check = controls.expected.start();
            check.add(&data)?;
            let length = check.finish()?;
            super::fd::await_commit(Some(commit)).await?;
            drop(slot);
            controls.pace(length).await;
            let item = Item::new(
                &plan,
                &controls,
                Action::Put {
                    hash: controls.settings.hash(&data),
                    data: data.to_vec(),
                },
            );
            drop(data);
            let result = session.submit(item, &cancelled).await?;
            ensure!(
                matches!(result, Outcome::Published),
                "unexpected upload batch response"
            );
            controls.add_bytes(length);
            Ok(())
        }
        Outcome::Stream if !upload => {
            Box::pin(super::parallel::execute(
                session,
                plan,
                controls,
                cancelled,
                None,
                None,
                None,
                None,
                Some(payload),
            ))
            .await
        }
        Outcome::Read { data, hash } if !upload => {
            ensure!(
                data.len() <= limit && controls.settings.matches(&data, hash),
                "invalid data in stream read batch"
            );
            controls.set_size(data.len() as u64);
            let mut check = controls.expected.start();
            check.add(&data)?;
            let length = check.finish()?;
            controls.pace(length).await;
            let (output, commit) = payload.open(false, cancelled)?;
            drop(output.write_chunk(data.into()).await?);
            controls.add_bytes(length);
            payload.transferred(None)?;
            super::fd::await_commit(Some(commit)).await
        }
        _ => anyhow::bail!("unexpected stream batch response"),
    }
}
