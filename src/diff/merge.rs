//! Merge two byte-ordered entry streams. An error on either side takes
//! precedence over any differences already emitted.
use super::endpoint::{window_rows, SMALL_FILES};
use super::reading::{Asker, Digests, Entries, Reading};
use super::{batches, Entry, Value};
use crate::s3::compare::{Answer, Details};
use anyhow::{anyhow, ensure, Context, Result};
use std::cmp::Ordering;
use std::sync::OnceLock;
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

pub(super) fn difference(a: &Value, b: &Value, mode: Mode) -> Result<Option<Change>> {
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

/// How many entries may wait for answers. An object that takes long to read keeps
/// those after it from being compared, but not from being read, up to here.
const AHEAD: usize = 1 << 14;

impl Mode {
    /// What to ask about `a` before it is compared with `b`, if that depends on
    /// more than a tree has said about its entries so far.
    pub(super) fn asks(self, a: &Entry, b: &Entry) -> Option<Details> {
        let Value::File(listed) = &a.value else {
            return None;
        };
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

/// How the answer to what was asked about an entry comes.
enum Pending {
    Object(Answer),
    /// It is the next digest from the entry's tree.
    File,
}

/// An entry, and the answer to what was asked about it.
struct Asked {
    entry: Entry,
    answer: Option<Pending>,
}

impl Asked {
    /// `asks` is what `Mode::asks` returned.
    fn new(mut entry: Entry, asks: Option<Details>, asker: &mut Asker) -> Result<Self> {
        let answer = match asker {
            Asker::Known => None,
            Asker::Objects(questions) => match asks.zip(entry.storage.take()) {
                Some((asks, stored)) => Some(Pending::Object(questions.ask(stored, asks)?)),
                None => None,
            },
            Asker::Files(requests) => {
                let wanted = asks.is_some_and(|asks| asks.digest);
                requests.decide(wanted);
                let known = matches!(&entry.value, Value::File(file) if file.digest.is_some());
                (wanted && !known).then_some(Pending::File)
            }
        };
        Ok(Self { entry, answer })
    }
    /// Whether nothing but its digest is still needed, or is known already.
    fn is_file(&self) -> bool {
        match &self.answer {
            Some(Pending::File) => true,
            Some(Pending::Object(_)) => false,
            None => matches!(&self.entry.value, Value::File(file) if file.digest.is_some()),
        }
    }
    fn known_digest(&mut self) -> Option<String> {
        match &mut self.entry.value {
            Value::File(file) => file.digest.take(),
            _ => None,
        }
    }
    fn wait(self, digests: &mut Option<Digests>, ended: &dyn Fn() -> bool) -> Result<Entry> {
        let mut entry = self.entry;
        match self.answer {
            None => {}
            Some(Pending::Object(answer)) => entry.value = answer.wait()?,
            Some(Pending::File) => {
                if let Value::File(file) = &mut entry.value {
                    file.digest = Some(next_digest(digests, ended)?);
                }
            }
        }
        Ok(entry)
    }
}

fn next_digest(digests: &mut Option<Digests>, ended: &dyn Fn() -> bool) -> Result<String> {
    let digests = digests.as_mut().context("no digests were asked for")?;
    digests.next(ended)
}

/// What the merge has found at a path.
enum Found {
    Change(Change, Vec<u8>),
    /// Whether these differ depends on an answer.
    Pair(Box<[Asked; 2]>),
    /// Files of one size, with the digest of each unless its tree still has to
    /// send it. Many of these may wait for one round trip, so they are small.
    Files(Vec<u8>, [Option<String>; 2]),
}

/// Both trees, as the merge goes through them.
struct Sides<'scope> {
    entries: [Entries<'scope>; 2],
    askers: [Asker; 2],
    found: batches::Sender<Found>,
}

impl Sides<'_> {
    /// Send on all that was asked and found so far. This comes before any wait,
    /// which could be for something that depends on it, or be in vain.
    fn flush(&mut self) -> Result<()> {
        for asker in &mut self.askers {
            asker.flush();
        }
        self.found.flush()
    }

    fn next(&mut self, side: usize) -> Result<Option<Entry>> {
        if let Poll::Ready(entry) = self.entries[side].ready()? {
            return Ok(entry);
        }
        self.flush()?;
        self.entries[side].wait()
    }

    fn found(&mut self, found: Found) -> Result<()> {
        if self.found.push(found) && !self.found.try_flush()? {
            self.flush()?;
        }
        Ok(())
    }

    /// Go through both trees, and ask about what their entries leave open.
    fn merge(&mut self, mode: Mode, failed: &OnceLock<Half>) -> Result<()> {
        let mut a = self.next(0)?;
        let mut b = self.next(1)?;
        loop {
            ensure!(failed.get().is_none(), "comparison ended");
            let order = match (&a, &b) {
                (Some(a), Some(b)) => a.path.cmp(&b.path),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => {
                    self.askers.iter_mut().for_each(Asker::finish);
                    return self.flush();
                }
            };
            let left = a.take_if(|_| order != Ordering::Greater);
            let right = b.take_if(|_| order != Ordering::Less);
            let next = (left.is_some(), right.is_some());
            match (left, right) {
                (Some(left), Some(right)) => self.pair(left, right, mode)?,
                (Some(entry), None) => self.alone(entry, 0, Change::Left)?,
                (None, Some(entry)) => self.alone(entry, 1, Change::Right)?,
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

    fn alone(&mut self, entry: Entry, side: usize, change: Change) -> Result<()> {
        let asked = Asked::new(entry, None, &mut self.askers[side])?;
        self.found(Found::Change(change, asked.entry.path))
    }

    fn pair(&mut self, left: Entry, right: Entry, mode: Mode) -> Result<()> {
        let asks = [mode.asks(&left, &right), mode.asks(&right, &left)];
        let wait = |asker: &Asker| matches!(asker, Asker::Objects(questions) if questions.wait());
        if self.askers.iter().any(wait) {
            // Files can be hashed meanwhile, but not one by one.
            for asker in &mut self.askers {
                if asker.pending() >= SMALL_FILES {
                    asker.flush();
                }
            }
        }
        let mut left = Asked::new(left, asks[0], &mut self.askers[0])?;
        let mut right = Asked::new(right, asks[1], &mut self.askers[1])?;
        if left.answer.is_some() || right.answer.is_some() {
            if left.is_file() && right.is_file() {
                let digests = [left.known_digest(), right.known_digest()];
                return self.found(Found::Files(left.entry.path, digests));
            }
            return self.found(Found::Pair(Box::new([left, right])));
        }
        match difference(&left.entry.value, &right.entry.value, mode)? {
            Some(change) => self.found(Found::Change(change, left.entry.path)),
            None => Ok(()),
        }
    }
}

/// The halves of a comparison. If one fails, the other may fail for that reason,
/// so the first failure is the one to report.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Half {
    Merging,
    Settling,
}

/// Pass the differences between two trees to `emit`, in path order, and count
/// them.
pub(super) fn compare(
    left: Reading,
    right: Reading,
    mode: Mode,
    mut emit: impl FnMut(Change, &[u8]) -> Result<()>,
) -> Result<u64> {
    let failed = OnceLock::new();
    let wanted = (left.wanted, right.wanted);
    let mut digests = [left.digests, right.digests];
    let entries = [left.entries, right.entries];
    let askers = [left.asker, right.asker];
    // As many files as a scan sends ahead, or this, rather than its window, would
    // bound what is compared in a round trip.
    let rows = |asker: &Asker| match asker {
        Asker::Files(requests) => window_rows(requests.window),
        Asker::Known | Asker::Objects(_) => 0,
    };
    let objects = askers
        .iter()
        .any(|asker| matches!(asker, Asker::Objects(_)));
    let ahead = match askers.iter().map(rows).max() {
        Some(rows) if !objects => rows.max(AHEAD),
        _ => AHEAD,
    };
    std::thread::scope(|scope| {
        let (send, mut found) = batches::channel(ahead);
        let merging = std::thread::Builder::new()
            .name("syq-compare-merge".into())
            .spawn_scoped(scope, || {
                let mut sides = Sides {
                    entries,
                    askers,
                    found: send,
                };
                let merged = sides.merge(mode, &failed);
                // Before the scans hear that nobody reads them any more.
                merged.inspect_err(|_| _ = failed.set(Half::Merging))
            })?;
        // After a failed merge, nobody needs the digests that were asked for.
        let ended = || failed.get().is_some();
        let mut settle = || -> Result<u64> {
            let mut count = 0;
            for found in found.by_ref() {
                ensure!(!ended(), "comparison ended");
                let (change, path) = match found {
                    Found::Change(change, path) => (Some(change), path),
                    Found::Pair(pair) => {
                        let [a, b] = *pair;
                        let [of_a, of_b] = &mut digests;
                        let (a, b) = (a.wait(of_a, &ended)?, b.wait(of_b, &ended)?);
                        (difference(&a.value, &b.value, mode)?, a.path)
                    }
                    Found::Files(path, [None, None]) => {
                        let [a, b] = &mut digests;
                        let a = a.as_mut().context("no digests were asked for")?;
                        let b = b.as_mut().context("no digests were asked for")?;
                        let same = a.next_matches(b, &ended)?;
                        ((!same).then_some(Change::Hash), path)
                    }
                    Found::Files(path, [a, b]) => {
                        let [of_a, of_b] = &mut digests;
                        let a = a.map_or_else(|| next_digest(of_a, &ended), Ok)?;
                        let b = b.map_or_else(|| next_digest(of_b, &ended), Ok)?;
                        ((a != b).then_some(Change::Hash), path)
                    }
                };
                if let Some(change) = change {
                    emit(change, &path)?;
                    count += 1;
                }
            }
            Ok(count)
        };
        let settled = settle().inspect_err(|_| _ = failed.set(Half::Settling));
        // Only now may the merge and the scans notice. They may wait for something
        // that no longer matters.
        drop((found, wanted));
        if settled.is_err() {
            digests = [None, None];
        }
        let merged = merging
            .join()
            .unwrap_or_else(|_| Err(anyhow!("comparison panicked")));
        if failed.get() == Some(&Half::Settling) {
            return settled;
        }
        merged?;
        for digests in digests.into_iter().flatten() {
            digests.finish()?;
        }
        settled
    })
}

/// The entries of a tree, with the digests of all its files.
pub(super) fn with_digests<'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    tree: Reading<'scope>,
) -> Result<Box<dyn Iterator<Item = Result<Entry>> + 'scope>> {
    let Reading {
        mut entries,
        mut asker,
        wanted,
        ..
    } = tree;
    // Any other scan has hashed all files already.
    if !matches!(asker, Asker::Objects(_)) {
        return Ok(Box::new(std::iter::from_fn(move || {
            entries.wait().transpose()
        })));
    }
    let (mut asked, mut receive) = batches::channel(AHEAD);
    std::thread::Builder::new()
        .name("syq-compare-ask".into())
        .spawn_scoped(scope, move || {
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
                    Asked::new(entry, asks, &mut asker).map(Some)
                });
                let failed = entry.is_err();
                if asked.push(entry) && asked.flush().is_err() {
                    return;
                }
                if failed {
                    break;
                }
            }
            // Only this says that there are no more.
            asked.push(Ok(None));
            let _ = asked.flush();
        })?;
    let mut done = false;
    Ok(Box::new(std::iter::from_fn(move || {
        // The scan goes on for as long as this is read.
        let _wanted = &wanted;
        if done {
            return None;
        }
        let entry = match receive.next() {
            Some(Ok(Some(asked))) => asked.wait(&mut None, &|| false),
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

    /// Digests may take a round trip. All files that fit in the window of a helper
    /// are asked for meanwhile, however the entries come.
    #[test]
    fn a_whole_window_of_files_is_asked_for_ahead() {
        use super::super::{endpoint::REMOTE_WINDOW, reading::Requests, reading::Source};
        use super::super::{File, HashAlgorithm};
        use std::sync::mpsc;
        const FILES: usize = 60_000;
        let tree = || {
            let (rows, receive) = tokio::sync::mpsc::channel(FILES + 1);
            let (want, wanted) = mpsc::channel();
            let (hashed, digests) = mpsc::channel();
            for start in (0..FILES).step_by(7) {
                let row = |index: usize| Entry {
                    path: format!("{index:06}").into_bytes(),
                    value: Value::File(File {
                        size: 1,
                        mtime: None,
                        etag: None,
                        digest: None,
                    }),
                    storage: None,
                };
                let batch = (start..FILES.min(start + 7)).map(row).collect();
                rows.blocking_send(Ok(Some(batch))).unwrap();
            }
            rows.blocking_send(Ok(None)).unwrap();
            let reading = Reading {
                entries: Entries::new(Source::Scan(receive, None)),
                asker: Asker::Files(Requests::new(want, REMOTE_WINDOW)),
                digests: Some(Digests::new(digests, HashAlgorithm::Blake3)),
                wanted: None,
            };
            (reading, wanted, hashed)
        };
        let ((left, of_left, to_left), (right, of_right, to_right)) = (tree(), tree());
        std::thread::scope(|scope| {
            let compared = scope.spawn(move || {
                let mut changes = Vec::new();
                let count = compare(left, right, Mode::Content, |change, path| {
                    changes.push((change, path.to_vec()));
                    Ok(())
                });
                (count.unwrap(), changes)
            });
            for wanted in [of_left, of_right] {
                let mut lists: Vec<Vec<bool>> = wanted.iter().collect();
                assert_eq!(
                    lists.pop(),
                    Some(Vec::new()),
                    "nothing says that this was all"
                );
                assert_eq!(lists.concat(), vec![true; FILES]);
            }
            to_left.send(Ok(vec![[1; 32]; FILES])).unwrap();
            let mut digests = vec![[1; 32]; FILES];
            digests[41_000] = [2; 32];
            to_right.send(Ok(digests)).unwrap();
            // Both scans are complete.
            to_left.send(Ok(Vec::new())).unwrap();
            to_right.send(Ok(Vec::new())).unwrap();
            drop((to_left, to_right));
            let (count, changes) = compared.join().unwrap();
            assert_eq!(count, 1);
            assert_eq!(changes, [(Change::Hash, b"041000".to_vec())]);
        });
    }

    /// Questions about objects can have to wait. The files that they are compared
    /// with are asked for before that.
    #[test]
    fn files_are_hashed_while_questions_about_objects_wait() {
        use super::super::{endpoint::LOCAL_WINDOW, reading::Requests, reading::Source, File};
        use crate::s3::compare::{questions, Stored};
        let tree = |object: bool| {
            let (rows, receive) = tokio::sync::mpsc::channel(2);
            let row = |index: usize| Entry {
                path: format!("{index:04}").into_bytes(),
                value: Value::File(File {
                    size: 1,
                    mtime: None,
                    etag: None,
                    digest: None,
                }),
                storage: object.then(|| Box::new(Stored::of_test())),
            };
            rows.blocking_send(Ok(Some((0..900).map(row).collect())))
                .unwrap();
            rows.blocking_send(Ok(None)).unwrap();
            Entries::new(Source::Scan(receive, None))
        };
        let (want, wanted) = std::sync::mpsc::channel();
        let (asks, asked) = questions();
        let (found, _found) = batches::channel(AHEAD);
        let mut sides = Sides {
            entries: [tree(false), tree(true)],
            askers: [
                Asker::Files(Requests::new(want, LOCAL_WINDOW)),
                Asker::Objects(asks),
            ],
            found,
        };
        std::thread::scope(|scope| {
            let failed = OnceLock::new();
            let merging = scope.spawn(move || sides.merge(Mode::Content, &failed).is_err());
            // Nobody takes up a question before this.
            let first = wanted.recv_timeout(std::time::Duration::from_secs(20));
            assert!(first.is_ok_and(|first| first.len() >= 200));
            drop(asked);
            assert!(merging.join().unwrap());
        });
    }

    /// Digests that were asked for do not matter any more once a listing fails.
    #[test]
    fn a_failed_listing_ends_the_wait_for_digests() {
        use super::super::{endpoint::LOCAL_WINDOW, reading::Requests, reading::Source};
        use super::super::{File, HashAlgorithm};
        use std::sync::mpsc;
        let tree = |fails: bool| {
            let (rows, receive) = tokio::sync::mpsc::channel(2);
            let (want, wanted) = mpsc::channel();
            let (hashed, digests) = mpsc::channel();
            let row = |index: usize| Entry {
                path: format!("{index:04}").into_bytes(),
                value: Value::File(File {
                    size: 1,
                    mtime: None,
                    etag: None,
                    digest: None,
                }),
                storage: None,
            };
            rows.blocking_send(Ok(Some((0..2000).map(row).collect())))
                .unwrap();
            let end = if fails {
                Err(anyhow!("disk on fire"))
            } else {
                Ok(None)
            };
            rows.blocking_send(end).unwrap();
            let reading = Reading {
                entries: Entries::new(Source::Scan(receive, None)),
                asker: Asker::Files(Requests::new(want, LOCAL_WINDOW)),
                digests: Some(Digests::new(digests, HashAlgorithm::Blake3)),
                wanted: None,
            };
            (reading, wanted, hashed)
        };
        let ((left, wanted, _to_left), (right, _right, _to_right)) = (tree(false), tree(true));
        let compared = std::thread::spawn(move || {
            compare(left, right, Mode::Content, |_, _| Ok(())).map_err(|error| error.to_string())
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !compared.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(compared.is_finished(), "waited for digests");
        assert_eq!(compared.join().unwrap(), Err("disk on fire".into()));
        // Nor does the scan hear that this was all, so it gives up.
        assert!(wanted.iter().all(|wanted| !wanted.is_empty()));
    }
}
