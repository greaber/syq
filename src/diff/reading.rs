//! A tree as the merge reads it: its entries in path order, and what else the
//! merge asks about them.
use super::{manifest, Entry};
use crate::s3::compare::Questions;
use anyhow::{anyhow, ensure, Result};
use std::task::Poll;
use tokio::sync::{
    mpsc::{self, error::TryRecvError},
    oneshot,
};

pub(super) enum Source<'scope> {
    Manifest(manifest::Reader),
    Scan(
        mpsc::Receiver<Result<Option<Vec<Entry>>>>,
        Option<std::thread::ScopedJoinHandle<'scope, ()>>,
    ),
}

pub(super) struct Reading<'scope> {
    pub(super) entries: Entries<'scope>,
    /// Asks about its objects, if they are in S3.
    pub(super) questions: Option<Questions>,
    /// The scan of a bucket ends once this is dropped, whatever it waits for.
    pub(super) wanted: Option<oneshot::Sender<()>>,
}

pub(super) struct Entries<'scope> {
    source: Source<'scope>,
    batch: std::vec::IntoIter<Entry>,
    done: bool,
    previous: Option<Vec<u8>>,
}

impl<'scope> Entries<'scope> {
    pub(super) fn new(source: Source<'scope>) -> Self {
        Self {
            source,
            batch: Vec::new().into_iter(),
            done: false,
            previous: None,
        }
    }

    /// The next entry, or `None` after the last, unless that takes waiting.
    pub(super) fn ready(&mut self) -> Result<Poll<Option<Entry>>> {
        self.advance(false)
    }

    /// The next entry, or `None` after the last.
    pub(super) fn wait(&mut self) -> Result<Option<Entry>> {
        match self.advance(true)? {
            Poll::Ready(entry) => Ok(entry),
            Poll::Pending => unreachable!("it waited"),
        }
    }

    fn advance(&mut self, wait: bool) -> Result<Poll<Option<Entry>>> {
        loop {
            if let Some(entry) = self.batch.next() {
                return self.in_order(entry).map(|entry| Poll::Ready(Some(entry)));
            }
            if self.done {
                return Ok(Poll::Ready(None));
            }
            let (receive, task) = match &mut self.source {
                Source::Manifest(reader) => {
                    let entry = reader.next().transpose()?;
                    self.done = entry.is_none();
                    let entry = entry.map(|entry| self.in_order(entry));
                    return Ok(Poll::Ready(entry.transpose()?));
                }
                Source::Scan(receive, task) => (receive, task),
            };
            let received = if wait {
                receive.blocking_recv()
            } else {
                match receive.try_recv() {
                    Ok(received) => Some(received),
                    Err(TryRecvError::Empty) => return Ok(Poll::Pending),
                    Err(TryRecvError::Disconnected) => None,
                }
            };
            match received {
                Some(Ok(Some(batch))) => self.batch = batch.into_iter(),
                Some(Ok(None)) => self.done = true,
                Some(Err(error)) => return Err(error),
                None => {
                    let panicked = task.take().is_some_and(|task| task.join().is_err());
                    let how = if panicked { "panicked" } else { "ended early" };
                    return Err(anyhow!("comparison scan {how}"));
                }
            }
        }
    }

    fn in_order(&mut self, entry: Entry) -> Result<Entry> {
        if let Some(previous) = &mut self.previous {
            ensure!(
                entry.path > *previous,
                "duplicate or out-of-order path after {}",
                super::display(previous)
            );
            previous.clone_from(&entry.path);
        } else {
            self.previous = Some(entry.path.clone());
        }
        Ok(entry)
    }
}
