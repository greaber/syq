//! Merge two byte-ordered entry streams. An error on either side takes
//! precedence over any differences already emitted.
use super::{Entry, Reading, Value};
use crate::s3::compare::{Answer, Questions};
use anyhow::{anyhow, ensure, Result};
use std::cmp::Ordering;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, SyncSender};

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
    /// Whether to ask about `a`, as an object is only listed so far, before it
    /// is compared with `b`, and whether its digest matters too.
    fn asks(self, a: &Value, b: &Value) -> Option<bool> {
        let Value::File(listed) = a else { return None };
        let same_size = match b {
            Value::Directory => return None,
            Value::File(file) => file.size == listed.size,
            Value::Symlink { target } => target.len() as u64 == listed.size,
        };
        match self {
            Self::Size | Self::Listing => None,
            // The time that syq stored may be another than the listed one.
            Self::Metadata => {
                let same_time = matches!(b, Value::File(file) if file.mtime == listed.mtime);
                (same_size && !same_time).then_some(false)
            }
            // Any object may turn out to be a symlink.
            Self::Content => Some(same_size && matches!(b, Value::File(_))),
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
    fn new(mut entry: Entry, asks: Option<bool>, questions: Option<&Questions>) -> Result<Self> {
        let stored = entry.storage.take();
        let answer = match (asks, stored, questions) {
            (Some(digest), Some(stored), Some(questions)) => Some(questions.ask(stored, digest)?),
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

fn advance(
    stream: &mut impl Iterator<Item = Result<Entry>>,
    previous: &[u8],
) -> Result<Option<Entry>> {
    let next = stream.next().transpose()?;
    ensure!(
        next.as_ref().is_none_or(|e| e.path.as_slice() > previous),
        "duplicate or out-of-order path after {}",
        super::display(previous)
    );
    Ok(next)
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
        let sent = self.send.send(std::mem::take(&mut self.batch));
        sent.map_err(|_| anyhow!("comparison ended"))
    }
}

/// Go through both trees, and ask about what their listings leave open.
fn merge(
    left: Reading,
    right: Reading,
    mode: Mode,
    ended: &AtomicBool,
    mut found: Batches<Found>,
) -> Result<()> {
    let (mut lefts, mut rights) = (left.entries, right.entries);
    let (ask_left, ask_right) = (left.questions, right.questions);
    let mut a = lefts.next().transpose()?;
    let mut b = rights.next().transpose()?;
    loop {
        ensure!(!ended.load(Relaxed), "comparison ended");
        let order = match (&a, &b) {
            (Some(a), Some(b)) => a.path.cmp(&b.path),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => return found.flush(),
        };
        let from_left = a.take_if(|_| order != Ordering::Greater);
        let from_right = b.take_if(|_| order != Ordering::Less);
        if let Some(entry) = &from_left {
            a = advance(&mut lefts, &entry.path)?;
        }
        if let Some(entry) = &from_right {
            b = advance(&mut rights, &entry.path)?;
        }
        let (one, two) = match (from_left, from_right) {
            (Some(one), Some(two)) => (one, two),
            (Some(entry), None) => {
                found.push(Found::Change(Change::Left, entry.path))?;
                continue;
            }
            (None, Some(entry)) => {
                found.push(Found::Change(Change::Right, entry.path))?;
                continue;
            }
            (None, None) => unreachable!("one of them is next"),
        };
        let mut asks = [
            mode.asks(&one.value, &two.value),
            mode.asks(&two.value, &one.value),
        ];
        for (asks, entry) in asks.iter_mut().zip([&one, &two]) {
            *asks = asks.filter(|_| entry.storage.is_some());
        }
        if asks == [None, None] {
            if let Some(change) = difference(&one.value, &two.value, mode)? {
                found.push(Found::Change(change, one.path))?;
            }
            continue;
        }
        let one = Asked::new(one, asks[0], ask_left.as_ref())?;
        let two = Asked::new(two, asks[1], ask_right.as_ref())?;
        found.push(Found::Pair(Box::new([one, two])))?;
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
    std::thread::scope(|scope| {
        let (send, found) = sync_channel(AHEAD);
        let merging = std::thread::Builder::new()
            .name("syq-compare-merge".into())
            .spawn_scoped(scope, || {
                merge(left, right, mode, &ended, Batches::new(send))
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
) -> Result<Box<dyn Iterator<Item = Result<Entry>> + Send + 'scope>> {
    let Reading { entries, questions } = tree;
    let Some(questions) = questions else {
        return Ok(entries);
    };
    let (send, receive) = sync_channel(AHEAD);
    std::thread::Builder::new()
        .name("syq-compare-ask".into())
        .spawn_scoped(scope, move || {
            let mut asked = Batches::new(send);
            for entry in entries {
                let entry = entry.and_then(|entry| {
                    let asks = matches!(entry.value, Value::File(_)).then_some(true);
                    Asked::new(entry, asks, Some(&questions))
                });
                let failed = entry.is_err();
                if asked.push(entry).is_err() || failed {
                    break;
                }
            }
            let _ = asked.flush();
        })?;
    let entries = receive.into_iter().flatten();
    Ok(Box::new(entries.map(|asked| asked?.wait())))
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
