//! Small callback files. One control request can inspect, read and publish
//! many independent files. All paths stay on the unrestricted control session.
use super::{controls::Controls, metadata, session::Session, Operation, Plan, Settings};
use anyhow::{ensure, Context, Result};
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
    pub(super) path: Vec<u8>,
    pub(super) placement: super::StreamPlacement,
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
    #[cfg(test)]
    pub(super) fn read_for_test() -> Self {
        Self {
            path: b"item".to_vec(),
            placement: Default::default(),
            root: None,
            follow: false,
            only_new: false,
            only_existing: false,
            settings: Settings::default(),
            metadata: Default::default(),
            action: Action::Read,
        }
    }

    fn new(plan: &Plan, controls: &Controls, action: Action) -> Self {
        Self {
            path: plan.location.as_ref().unwrap().path.clone(),
            placement: plan.placement.clone(),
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
        Operation::Open {
            entry: 0,
            dry_run: matches!(self.action, Action::Inspect),
            only_new: self.only_new,
            only_existing: self.only_existing,
            path: self.path.clone(),
            write: !matches!(self.action, Action::Read),
            follow: self.follow,
            root: self.root.clone(),
            placement: self.placement.clone(),
            settings: self.settings,
            metadata: self.metadata,
            source_meta: None,
        }
    }

    pub(super) fn size_hint(&self) -> usize {
        self.path.len()
            + self.placement.name.as_ref().map_or(0, Vec::len)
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
    mut plan: Plan,
    controls: Arc<Controls>,
    cancelled: Arc<AtomicBool>,
    payload: Arc<crate::stream_mapping::Payload>,
) -> Result<()> {
    let _cancel = super::fd::CancelOnDrop(cancelled.clone());
    let upload = plan.source.is_some();
    let limit = controls.settings.request_size.min(BYTES);
    if upload && controls.expected.size.is_some_and(|s| s > limit as u64) {
        let _slot = payload.admit().await;
        let _worker = session.resources().reserve_worker().await;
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
    let mut admission = upload.then(|| session.entry()).transpose()?;
    plan.placement.admission = admission.as_ref().map(|entry| entry.id);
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
    if matches!(outcome, Outcome::Inspected { .. }) {
        admission
            .as_mut()
            .context("unexpected upload inspection")?
            .opened();
    } else {
        plan.placement.admission = None;
    }
    let slot = payload.admit().await;
    let worker = if matches!(outcome, Outcome::Read { .. }) {
        // The entire file is here. Give the worker to a range stream.
        None
    } else {
        session.resources().reserve_worker().await
    };
    ensure!(
        !cancelled.load(std::sync::atomic::Ordering::Relaxed),
        "stream cancelled"
    );
    match outcome {
        Outcome::Inspected { skipped: false } if upload => {
            let inline = if limit == BYTES {
                payload.produce(&cancelled).await?
            } else {
                None
            };
            let (data, commit) = if let Some(data) = inline {
                // The shared socket allocated exactly the reported length.
                (Vec::from(data), None)
            } else {
                let (input, commit) = payload.open(true, cancelled.clone())?;
                let (mut input, data) = input.read_chunk(limit + 1).await?;
                if data.len() > limit {
                    input.prepend(data);
                    let result = Box::pin(super::parallel::execute(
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
                    if result.is_ok() {
                        admission.as_mut().unwrap().consumed();
                    }
                    return result;
                }
                // Don't retain the pipe's entire probe buffer for each
                // short upload waiting for publication.
                (data.to_vec(), Some(commit))
            };
            let mut check = controls.expected.start();
            check.add(&data)?;
            let length = check.finish()?;
            super::fd::await_commit(commit).await?;
            drop(worker);
            drop(slot);
            controls.pace(length).await;
            let item = Item::new(
                &plan,
                &controls,
                Action::Put {
                    hash: controls.settings.hash(&data),
                    data,
                },
            );
            let result = session.submit(item, &cancelled).await?;
            admission.as_mut().unwrap().consumed();
            ensure!(
                matches!(result, Outcome::Published),
                "unexpected upload batch response"
            );
            controls.add_bytes(length);
            Ok(())
        }
        Outcome::Stream => {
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
            let data = bytes::Bytes::from(data);
            if payload.consume(data.clone(), &cancelled).await? {
                controls.add_bytes(length);
                return Ok(());
            }
            let (output, commit) = payload.open(false, cancelled)?;
            drop(output.write_chunk(data).await?);
            controls.add_bytes(length);
            payload.transferred(None)?;
            super::fd::await_commit(Some(commit)).await
        }
        _ => anyhow::bail!("unexpected stream batch response"),
    }
}

#[cfg(all(test, debug_assertions))]
#[test]
fn failed_close_keeps_the_old_file_and_the_rest_of_the_batch_finishes() {
    use crate::process::CommandExt as _;
    use std::os::unix::ffi::OsStrExt;
    // macOS checks the filesystem directly and never closes a duplicate
    // writer. Use the same error injection on both paths in a child.
    const FILE: &str = "fail-before-publish";
    if std::env::var("SYQ_TEST_FAIL_WRITER_CLOSE").as_deref() != Ok(FILE) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "descriptor_copy::batch::failed_close_keeps_the_old_file_and_the_rest_of_the_batch_finishes",
                "--nocapture",
            ])
            .env("SYQ_TEST_FAIL_WRITER_CLOSE", FILE)
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }
    let tmp = crate::test_support::tempdir().unwrap();
    let old = tmp.path().join(FILE);
    let new = tmp.path().join("new");
    std::fs::write(&old, b"original").unwrap();
    let settings = Settings {
        verify: true,
        request_size: BYTES,
        ..Default::default()
    };
    let items = [&old, &new].map(|path| Item {
        path: path.as_os_str().as_bytes().to_vec(),
        placement: Default::default(),
        root: None,
        follow: false,
        only_new: false,
        only_existing: false,
        settings,
        metadata: Default::default(),
        action: Action::Put {
            data: b"content".to_vec(),
            hash: settings.hash(b"content"),
        },
    });
    let crate::proto::Response::DescriptorBatch(replies) = super::file::Session::handle(
        &mut Default::default(),
        &Operation::Batch {
            abort: vec![],
            items: items.into(),
        },
        &Default::default(),
        &mut Default::default(),
    )
    .unwrap() else {
        panic!("missing batch result")
    };
    assert!(replies[0]
        .as_ref()
        .unwrap_err()
        .contains("check destination writes"));
    assert!(matches!(replies[1], Ok(Outcome::Published)));
    assert_eq!(std::fs::read(old).unwrap(), b"original");
    assert_eq!(std::fs::read(new).unwrap(), b"content");
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 2);
}
