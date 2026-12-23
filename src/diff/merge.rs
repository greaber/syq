//! Merge two byte-ordered entry streams. An error on either side takes
//! precedence over any differences already emitted.
use super::reading::{Entries, Reading};
use super::{Entry, Value};
use crate::s3::compare::{Answer, Details, Questions};
use anyhow::{anyhow, ensure, Result};
use std::cmp::Ordering;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::task::Poll;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Metadata,
    Listing,
    Size,
    Content,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Change {
    Left,
    Right,
    Kind,
    Size,
    Hash,
    Modified,
}

fn difference(a: &Value, b: &Value, mode: Mode) -> Result<Option<Change>> {
    Ok(match (a, b) {
        (Value::Directory, Value::Directory) => None,
        (Value::Symlink { target: a }, Value::Symlink { target: b }) => {
            (a != b).then_some(Change::Modified)
        }
        (Value::File(file), Value::Symlink { target })
        | (Value::Symlink { target }, Value::File(file))
            if mode == Mode::Size && file.etag.is_some() =>
        {
            (file.size != target.len() as u64).then_some(Change::Size)
        }
        (Value::File(a), Value::File(b)) if a.size != b.size => Some(Change::Size),
        (Value::File(a), Value::File(b)) => match mode {
            Mode::Size => None,
            Mode::Metadata | Mode::Listing => {
                if let Some((a, b)) = a.etag.as_ref().zip(b.etag.as_ref()) {
                    (a != b).then_some(Change::Modified)
                } else {
                    let ((a_secs, a_frac), (b_secs, b_frac)) = a
                        .mtime
                        .zip(b.mtime)
                        .ok_or_else(|| anyhow::anyhow!("missing modification time"))?;
                    let same = a_secs == b_secs
                        && (crate::fsops::destination_fraction_matches(a_frac, b_frac)
                            || crate::fsops::destination_fraction_matches(b_frac, a_frac));
                    (!same).then_some(Change::Modified)
                }
            }
            Mode::Content => {
                ensure!(
                    a.digest.is_some() && b.digest.is_some(),
                    "missing content digest"
                );
                (a.digest != b.digest).then_some(Change::Hash)
            }
        },
        _ => Some(Change::Kind),
    })
}

/// The entries that are sent on together, and how many such batches may wait
/// for answers. An object that takes long to read keeps those after it from
/// being compared, but not from being read, up to here.
const BATCH: usize = 256;
const AHEAD: usize = 64;

impl Mode {
    /// What to ask about `a` before it is compared with `b`, if it is an object
    /// that is only listed so far.
    fn asks(self, a: &Entry, b: &Entry) -> Option<Details> {
        let Value::File(listed) = &a.value else {
            return None;
        };
        a.storage.as_ref()?;
        // Any listed object may turn out to be a symlink.
        let (same_size, may_link) = match &b.value {
            Value::Directory => return None,
            Value::File(file) => (file.size == listed.size, b.storage.is_some()),
            Value::Symlink { target } => (target.len() as u64 == listed.size, true),
        };
        let target = same_size && may_link;
        match self {
            Self::Size | Self::Listing => None,
            // The time that syq stored may be another than the listed one.
            Self::Metadata => {
                let same_time = matches!(&b.value, Value::File(file) if file.mtime == listed.mtime);
                (same_size && !same_time).then_some(Details {
                    digest: false,
                    target,
                })
            }
            Self::Content => Some(Details {
                digest: same_size && matches!(b.value, Value::File(_)),
                target,
            }),
        }
    }
}

/// An entry, and the answer to what was asked about it.
struct Asked {
    entry: Entry,
    answer: Option<Answer>,
}

impl Asked {
    /// `asks` is what `Mode::asks` returned.
    fn new(mut entry: Entry, asks: Option<Details>, questions: Option<&Questions>) -> Result<Self> {
        let stored = entry.storage.take();
        let answer = match (asks, stored, questions) {
            (Some(asks), Some(stored), Some(questions)) => Some(questions.ask(stored, asks)?),
            _ => None,
        };
        Ok(Self { entry, answer })
    }
    fn wait(self) -> Result<Entry> {
        let mut entry = self.entry;
        if let Some(answer) = self.answer {
            entry.value = answer.wait()?;
        }
        Ok(entry)
    }
}

/// What the merge has found at a path.
enum Found {
    Change(Change, Vec<u8>),
    /// Whether these differ depends on an answer.
    Pair(Box<[Asked; 2]>),
}

/// Collects what is sent on in batches.
struct Batches<T> {
    send: SyncSender<Vec<T>>,
    batch: Vec<T>,
}

impl<T> Batches<T> {
    fn new(send: SyncSender<Vec<T>>) -> Self {
        let batch = Vec::new();
        Self { send, batch }
    }
    fn push(&mut self, item: T) -> Result<()> {
        self.batch.push(item);
        if self.batch.len() == BATCH {
            self.flush()?;
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let sent = self.send.send(std::mem::take(&mut self.batch));
        sent.map_err(|_| anyhow!("comparison ended"))
    }
}

/// Both trees, as the merge goes through them.
struct Sides<'scope> {
    entries: [Entries<'scope>; 2],
    questions: [Option<Questions>; 2],
    found: Batches<Found>,
}

impl Sides<'_> {
    /// The next entry of a side. Before this waits for it, all that was found so
    /// far is sent on, as it may hold a reason not to wait.
    fn next(&mut self, side: usize) -> Result<Option<Entry>> {
        if let Poll::Ready(entry) = self.entries[side].ready()? {
            return Ok(entry);
        }
        self.found.flush()?;
        self.entries[side].wait()
    }

    /// Go through both trees, and ask about what their listings leave open.
    fn merge(&mut self, mode: Mode, ended: &AtomicBool) -> Result<()> {
        let mut a = self.next(0)?;
        let mut b = self.next(1)?;
        loop {
            ensure!(!ended.load(Relaxed), "comparison ended");
            let order = match (&a, &b) {
                (Some(a), Some(b)) => a.path.cmp(&b.path),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => return self.found.flush(),
            };
            let left = a.take_if(|_| order != Ordering::Greater);
            let right = b.take_if(|_| order != Ordering::Less);
            let next = (left.is_some(), right.is_some());
            match (left, right) {
                (Some(left), Some(right)) => self.pair(left, right, mode)?,
                (Some(entry), None) => self.found.push(Found::Change(Change::Left, entry.path))?,
                (None, Some(entry)) => self.found.push(Found::Change(Change::Right, entry.path))?,
                (None, None) => unreachable!("one of them is next"),
            }
            if next.0 {
                a = self.next(0)?;
            }
            if next.1 {
                b = self.next(1)?;
            }
        }
    }

    fn pair(&mut self, left: Entry, right: Entry, mode: Mode) -> Result<()> {
        let asks = [mode.asks(&left, &right), mode.asks(&right, &left)];
        if asks == [None, None] {
            return match difference(&left.value, &right.value, mode)? {
                Some(change) => self.found.push(Found::Change(change, left.path)),
                None => Ok(()),
            };
        }
        let left = Asked::new(left, asks[0], self.questions[0].as_ref())?;
        let right = Asked::new(right, asks[1], self.questions[1].as_ref())?;
        self.found.push(Found::Pair(Box::new([left, right])))
    }
}

/// Pass the differences between two trees to `emit`, in path order, and count
/// them.
pub(super) fn compare(
    left: Reading,
    right: Reading,
    mode: Mode,
    mut emit: impl FnMut(Change, &[u8]) -> Result<()>,
) -> Result<u64> {
    let ended = AtomicBool::new(false);
    let wanted = (left.wanted, right.wanted);
    let (entries, questions) = (
        [left.entries, right.entries],
        [left.questions, right.questions],
    );
    std::thread::scope(|scope| {
        let (send, found) = sync_channel(AHEAD);
        let merging = std::thread::Builder::new()
            .name("syq-compare-merge".into())
            .spawn_scoped(scope, || {
                let found = Batches::new(send);
                let mut sides = Sides {
                    entries,
                    questions,
                    found,
                };
                sides.merge(mode, &ended)
            })?;
        let settle = || -> Result<u64> {
            let mut count = 0;
            for found in found.into_iter().flatten() {
                let (change, path) = match found {
                    Found::Change(change, path) => (Some(change), path),
                    Found::Pair(pair) => {
                        let [a, b] = *pair;
                        let (a, b) = (a.wait()?, b.wait()?);
                        (difference(&a.value, &b.value, mode)?, a.path)
                    }
                };
                if let Some(change) = change {
                    emit(change, &path)?;
                    count += 1;
                }
            }
            Ok(count)
        };
        let count = settle();
        ended.store(true, Relaxed);
        // The merge may wait for an entry that no longer matters.
        drop(wanted);
        let merged = merging
            .join()
            .unwrap_or_else(|_| Err(anyhow!("comparison panicked")));
        // If this side failed, the merge just noticed that it ended.
        let count = count?;
        merged?;
        Ok(count)
    })
}

/// The entries of a tree, with the digests of all its files.
pub(super) fn with_digests<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    tree: Reading<'scope>,
) -> Result<Box<dyn Iterator<Item = Result<Entry>> + 'scope>> {
    let Reading {
        mut entries,
        questions,
        wanted,
    } = tree;
    let Some(questions) = questions else {
        return Ok(Box::new(std::iter::from_fn(move || {
            entries.wait().transpose()
        })));
    };
    let (send, receive) = sync_channel(AHEAD);
    std::thread::Builder::new()
        .name("syq-compare-ask".into())
        .spawn_scoped(scope, move || {
            let mut asked = Batches::new(send);
            loop {
                let entry = match entries.ready() {
                    Ok(Poll::Pending) => {
                        if asked.flush().is_err() {
                            return;
                        }
                        entries.wait()
                    }
                    Ok(Poll::Ready(entry)) => Ok(entry),
                    Err(error) => Err(error),
                };
                let Some(entry) = entry.transpose() else {
                    break;
                };
                let entry = entry.and_then(|entry| {
                    let asks = matches!(entry.value, Value::File(_)).then_some(Details {
                        digest: true,
                        target: true,
                    });
                    Asked::new(entry, asks, Some(&questions)).map(Some)
                });
                let failed = entry.is_err();
                if asked.push(entry).is_err() || failed {
                    break;
                }
            }
            // Only this says that there are no more.
            let _ = asked.push(Ok(None)).and_then(|()| asked.flush());
        })?;
    let mut asked = receive.into_iter().flatten();
    let mut done = false;
    Ok(Box::new(std::iter::from_fn(move || {
        // The scan goes on for as long as this is read.
        let _wanted = &wanted;
        if done {
            return None;
        }
        let entry = match asked.next() {
            Some(Ok(Some(asked))) => asked.wait(),
            Some(Ok(None)) => {
                done = true;
                return None;
            }
            Some(Err(error)) => Err(error),
            None => Err(anyhow!("comparison ended early")),
        };
        done = entry.is_err();
        Some(entry)
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compares_at_the_coarser_fraction_in_either_direction() {
        let file = |secs, nanos| {
            Value::File(super::super::File {
                size: 2,
                mtime: Some((secs, nanos)),
                etag: None,
                digest: None,
            })
        };
        let precise = file(20, 123456789);
        for other in [file(20, 123456700), file(20, 0)] {
            assert_eq!(difference(&precise, &other, Mode::Metadata).unwrap(), None);
            assert_eq!(difference(&other, &precise, Mode::Metadata).unwrap(), None);
        }
        for other in [file(21, 0), file(20, 123456800)] {
            assert_eq!(
                difference(&other, &precise, Mode::Metadata).unwrap(),
                Some(Change::Modified)
            );
        }
    }
}
