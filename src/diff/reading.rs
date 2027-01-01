//! A tree as the merge reads it: its entries in path order, and what else the
//! merge asks about them.
use super::{endpoint::ATTENTION, manifest, Entry};
use crate::{
    hashing::{Digest, HashAlgorithm},
    proto::ContentDigest,
    s3::compare::Questions,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use std::{
    sync::mpsc::{Receiver, RecvTimeoutError, Sender},
    task::Poll,
};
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

/// Asks a tree about its entries, one after the other.
pub(super) enum Asker {
    /// The entries say everything already.
    Known,
    Objects(Questions),
    /// The scan hashes the files that are asked for. Their `Digests` come in
    /// the same order.
    Files(Requests),
}

impl Asker {
    /// The decisions that are not on their way yet.
    pub(super) fn pending(&self) -> usize {
        match self {
            Self::Files(requests) => requests.decided.len(),
            Self::Known | Self::Objects(_) => 0,
        }
    }
    /// Make sure that what was asked is on its way.
    pub(super) fn flush(&mut self) {
        if let Self::Files(requests) = self {
            requests.flush();
        }
    }
    /// Say that all is asked. A scan that does not hear this has nobody to work
    /// for any more.
    pub(super) fn finish(&mut self) {
        if let Self::Files(requests) = self {
            requests.flush();
            let _ = requests.send.send(Vec::new());
        }
    }
}

pub(super) struct Reading<'scope> {
    pub(super) entries: Entries<'scope>,
    pub(super) asker: Asker,
    pub(super) digests: Option<Digests>,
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

/// Decisions about rows that are sent together.
const DECISIONS: usize = 1000;

/// Tells a scan, for each of its rows in turn, whether to hash its file.
pub(super) struct Requests {
    send: Sender<Vec<bool>>,
    decided: Vec<bool>,
    /// What the scan sends ahead of them.
    pub(super) window: usize,
}

impl Requests {
    pub(super) fn new(send: Sender<Vec<bool>>, window: usize) -> Self {
        Self {
            send,
            decided: Vec::new(),
            window,
        }
    }
    pub(super) fn decide(&mut self, wanted: bool) {
        self.decided.push(wanted);
        if self.decided.len() == DECISIONS {
            self.flush();
        }
    }
    pub(super) fn flush(&mut self) {
        if !self.decided.is_empty() {
            // A scan that has ended early says why where its results are read.
            let _ = self.send.send(std::mem::take(&mut self.decided));
        }
    }
}

/// The digests that a scan returns for its `Requests`, one after the other.
pub(super) struct Digests {
    receive: Receiver<Result<Vec<ContentDigest>>>,
    batch: std::vec::IntoIter<ContentDigest>,
    algorithm: HashAlgorithm,
}

impl Digests {
    pub(super) fn new(
        receive: Receiver<Result<Vec<ContentDigest>>>,
        algorithm: HashAlgorithm,
    ) -> Self {
        Self {
            receive,
            batch: Vec::new().into_iter(),
            algorithm,
        }
    }
    /// The next digest, unless the comparison has `ended` before it comes.
    fn read(&mut self, ended: &dyn Fn() -> bool) -> Result<ContentDigest> {
        loop {
            ensure!(!ended(), "comparison ended");
            if let Some(hash) = self.batch.next() {
                return Ok(hash);
            }
            self.batch = match self.receive.recv_timeout(ATTENTION) {
                Ok(batch) => {
                    let batch = batch?;
                    ensure!(!batch.is_empty(), "comparison scan ended early");
                    batch.into_iter()
                }
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => bail!("comparison scan ended early"),
            };
        }
    }

    pub(super) fn next(&mut self, ended: &dyn Fn() -> bool) -> Result<String> {
        let hash = self.read(ended)?;
        Ok(Digest::from_hash(self.algorithm, &hash).value)
    }

    /// Two answers can be compared without printing them in hex. The wire
    /// uses the same storage for short and long digests, so ignore padding.
    pub(super) fn next_matches(
        &mut self,
        other: &mut Self,
        ended: &dyn Fn() -> bool,
    ) -> Result<bool> {
        let a = self.read(ended)?;
        let b = other.read(ended)?;
        Ok(a[..self.algorithm.output_len()] == b[..other.algorithm.output_len()])
    }

    /// Wait until the scan is complete. It can still fail after the last digest.
    pub(super) fn finish(mut self) -> Result<()> {
        let rest = match self.batch.next() {
            Some(_) => 1,
            None => {
                let rest = self.receive.recv();
                rest.ok().context("comparison scan ended early")??.len()
            }
        };
        ensure!(rest == 0, "more digests than were asked for");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparing_replies_uses_the_whole_digest_and_ignores_padding() {
        for algorithm in [
            HashAlgorithm::Blake3,
            HashAlgorithm::Sha256,
            HashAlgorithm::Xxh3,
            HashAlgorithm::Md5,
        ] {
            let replies = |hashes| {
                let (send, receive) = std::sync::mpsc::channel();
                send.send(Ok(hashes)).unwrap();
                send.send(Ok(Vec::new())).unwrap();
                Digests::new(receive, algorithm)
            };
            let mut first = replies(vec![[0; 32]; 2]);
            let mut padded = [0; 32];
            padded[algorithm.output_len()..].fill(1);
            let mut other = padded;
            other[algorithm.output_len() - 1] = 1;
            let mut second = replies(vec![padded, other]);
            assert!(first.next_matches(&mut second, &|| false).unwrap());
            assert!(!first.next_matches(&mut second, &|| false).unwrap());
            first.finish().unwrap();
            second.finish().unwrap();
        }
    }

    #[test]
    fn comparing_replies_reports_the_first_error_in_operand_order() {
        let replies = |reply| {
            let (send, receive) = std::sync::mpsc::channel();
            send.send(reply).unwrap();
            Digests::new(receive, HashAlgorithm::Sha256)
        };
        let mut a = replies(Err(anyhow!("first")));
        let mut b = replies(Err(anyhow!("second")));
        let mut equal =
            |a: &mut Digests| a.next_matches(&mut b, &|| false).unwrap_err().to_string();
        assert_eq!(equal(&mut a), "first");
        assert_eq!(equal(&mut replies(Ok(vec![[0; 32]]))), "second");
    }

    /// What a scan says after the last digest that was asked for still counts.
    #[test]
    fn a_scan_that_fails_after_its_last_digest_has_failed() {
        let digests = |replies: Vec<Result<Vec<ContentDigest>>>| {
            let (send, receive) = std::sync::mpsc::channel();
            for reply in replies {
                send.send(reply).unwrap();
            }
            drop(send);
            let mut digests = Digests::new(receive, HashAlgorithm::Blake3);
            assert_eq!(digests.next(&|| false).unwrap(), "01".repeat(32));
            digests.finish().map_err(|error| error.to_string())
        };
        let one = || Ok(vec![[1; 32]]);
        let end = || Ok(Vec::new());
        assert_eq!(digests(vec![one(), end()]), Ok(()));
        let cut = digests(vec![one()]);
        assert_eq!(cut, Err("comparison scan ended early".into()));
        let lost = digests(vec![one(), Err(anyhow!("connection lost"))]);
        assert_eq!(lost, Err("connection lost".into()));
        let more = "more digests than were asked for".to_owned();
        assert_eq!(digests(vec![one(), one()]), Err(more.clone()));
        assert_eq!(digests(vec![Ok(vec![[1; 32]; 2])]), Err(more));
    }
}
