//! What a filesystem endpoint does for a comparison: walk its tree in path
//! order, apply the selection and hash the files it selects. The helper on an
//! SSH endpoint runs this itself, so that comparing contents waits for no
//! round trip per file or batch.

use crate::fsops::FsOps;
use crate::hashing::HashAlgorithm;
use crate::proto::{ContentDigest, Entry, Kind, PathBytes, RegisteredPath};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{mpsc::sync_channel, Arc, Condvar, Mutex};
use std::time::Duration;

/// A registered tree to read, and what to read of it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Tree {
    pub source: RegisteredPath,
    /// The path as given: the selection matches a named file by its name.
    pub path: PathBytes,
    /// The path must name a directory.
    pub directory: bool,
    pub ignore: Vec<String>,
    pub where_expression: Option<String>,
    pub expression_now: i128,
    /// Hash each selected regular file with this algorithm.
    pub digest: Option<HashAlgorithm>,
}

/// An entry, and its digest when the tree asks for one.
pub type Row = (Entry, Option<ContentDigest>);

/// About what a row takes in a reply.
pub(crate) fn row_size((entry, digest): &Row) -> usize {
    entry.size_hint() + digest.map_or(1, |digest| digest.len() + 1)
}

/// Batches the walk may be ahead of the one whose digests are due, so that a
/// long file does not keep the files after it waiting.
const AHEAD: usize = 8;
/// The most hashing threads, on a machine with as many processors.
const THREADS: usize = 16;
/// Files below this size share a job, up to this many.
const SMALL: u64 = 64 << 10;
const SMALL_FILES: usize = 32;

/// How often a wait for digests looks whether they are still wanted.
const ATTENTION: Duration = Duration::from_millis(100);

/// Pass the selected entries of `tree` to `sink` in path order. This ends
/// early, with an error, once `abandoned` says that nobody waits for them.
pub(crate) fn read(
    ops: &FsOps,
    tree: &Tree,
    abandoned: &(dyn Fn() -> bool + Sync),
    sink: &mut dyn FnMut(Vec<Row>) -> Result<()>,
) -> Result<()> {
    let source = ops
        .source_scan_root(Some(&tree.source))?
        .context("the comparison names no registered source")?;
    let mut policy = crate::expression::Policy::compile(tree.where_expression.as_deref(), None)?;
    policy.now = tree.expression_now;
    let ignore = crate::scan::build_ignore(&tree.ignore)?;
    let selects = |entry: &Entry| -> Result<bool> {
        let mut name = entry.path.as_slice();
        if name.is_empty() && entry.kind != Kind::Dir {
            // Before the selection, which could leave it out.
            if tree.directory {
                let path = super::display(&tree.path);
                ensure!(
                    entry.kind != Kind::Symlink,
                    "{path} is a symlink; pass --follow to compare its directory"
                );
                bail!("expected a directory at {path}");
            }
            if crate::scan::selected_file_is_ignored(ignore.as_ref(), &tree.path) {
                return Ok(false);
            }
            name = crate::cli::native_basename(&tree.path).unwrap_or(name);
        }
        if !policy.selects(&crate::expression::file_from_entry(entry), name)? {
            return Ok(false);
        }
        ensure!(
            matches!(entry.kind, Kind::File | Kind::Dir | Kind::Symlink),
            "unsupported entry kind {:?} at {}",
            entry.kind,
            super::display(&entry.path)
        );
        Ok(true)
    };
    let select = |entries: Vec<Entry>| -> Result<Vec<Entry>> {
        // Nothing else would notice while the selection leaves out all.
        ensure!(!abandoned(), "comparison ended");
        let mut selected = Vec::with_capacity(entries.len());
        for entry in entries {
            if selects(&entry)? {
                selected.push(entry);
            }
        }
        Ok(selected)
    };
    let Some(algorithm) = tree.digest else {
        crate::scan::ordered::walk(source, &tree.ignore, &mut |entries| {
            let rows: Vec<_> = select(entries)?.into_iter().map(|e| (e, None)).collect();
            if rows.is_empty() {
                return Ok(());
            }
            sink(rows)
        })?;
        return Ok(());
    };

    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(THREADS));
    let queue = Queue::default();
    let hash = || {
        while let Some((batch, files)) = queue.next() {
            let unwanted = || queue.closed.load(Relaxed) || abandoned();
            batch.record(files, unwanted, |entry, check| {
                let path = tree.source.join(&entry.path)?;
                ops.scanned_file_hash(&path, entry.size, algorithm, check)
            });
        }
    };
    std::thread::scope(|scope| {
        // Whichever way this returns, the hashing threads then stop at the
        // next part of a file, and the walk when it next sends a batch.
        let _closed = Closed(&queue);
        let (send, batches) = sync_channel(AHEAD);
        let (queue, select, hash) = (&queue, &select, &hash);
        let walk = std::thread::Builder::new()
            .name("syq-compare-walk".into())
            .spawn_scoped(scope, move || {
                crate::scan::ordered::walk(source, &tree.ignore, &mut |entries| {
                    ensure!(!queue.closed.load(Relaxed), "comparison ended");
                    let entries = select(entries)?;
                    if entries.is_empty() {
                        return Ok(());
                    }
                    let batch = Arc::new(Batch::new(entries));
                    for job in batch.jobs(threads) {
                        if queue.submit(&batch, job, threads) {
                            let started = std::thread::Builder::new()
                                .name("syq-compare-hash".into())
                                .spawn_scoped(scope, hash);
                            // Fewer threads still hash everything.
                            if let Err(error) = started {
                                if queue.lost_thread() == 0 {
                                    return Err(error).context("start hashing thread");
                                }
                            }
                        }
                    }
                    send.send(batch).map_err(|_| anyhow!("comparison ended"))
                })
            })
            .context("start comparison walk")?;
        for batch in batches {
            sink(batch.rows(abandoned)?)?;
        }
        walk.join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            .map(drop)
    })
}

/// Entries of the walk, and the digests of their files so far.
struct Batch {
    entries: Vec<Entry>,
    digests: Mutex<Digests>,
    recorded: Condvar,
    /// The earliest entry that failed. Nobody needs the digests after it.
    failed: AtomicUsize,
}

struct Digests {
    of: Vec<Option<ContentDigest>>,
    missing: usize,
    /// The failure of the earliest entry that has one.
    failed: Option<(usize, anyhow::Error)>,
}

impl Batch {
    fn new(entries: Vec<Entry>) -> Self {
        let files = entries.iter().filter(|e| e.kind == Kind::File).count();
        Self {
            digests: Mutex::new(Digests {
                of: vec![None; entries.len()],
                missing: files,
                failed: None,
            }),
            entries,
            recorded: Condvar::new(),
            failed: AtomicUsize::new(usize::MAX),
        }
    }

    /// The batch's files, by index, in the groups that share a job. Large
    /// files come first, so that none is left to run alone at the end. A few
    /// small files still spread over all `threads`.
    fn jobs(&self, threads: usize) -> Vec<Vec<usize>> {
        let files = self.entries.iter().filter(|e| e.kind == Kind::File);
        let group = files.count().div_ceil(threads).clamp(1, SMALL_FILES);
        let mut jobs = Vec::new();
        let mut small = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.kind != Kind::File {
                continue;
            }
            if entry.size >= SMALL {
                jobs.push(vec![index]);
                continue;
            }
            small.push(index);
            if small.len() == group {
                jobs.push(std::mem::take(&mut small));
            }
        }
        if !small.is_empty() {
            jobs.push(small);
        }
        jobs.sort_by_key(|job| std::cmp::Reverse(self.entries[job[0]].size));
        jobs
    }

    /// Hash the entries at `files` and keep their digests, unless they are
    /// `unwanted`. `hash` calls the check it is given between the parts of a
    /// file, and stops when that fails.
    fn record(
        &self,
        files: Vec<usize>,
        unwanted: impl Fn() -> bool,
        hash: impl Fn(
            &Entry,
            &mut dyn FnMut(&std::fs::File, u64) -> Result<()>,
        ) -> Result<ContentDigest>,
    ) {
        let digests: Vec<_> = files
            .into_iter()
            .map(|index| {
                let entry = &self.entries[index];
                let wanted = || {
                    let wanted = index < self.failed.load(Relaxed) && !unwanted();
                    wanted.then_some(()).context("no longer wanted")
                };
                // The reader waits for every digest, so a panic is one too.
                let digest = catch_unwind(AssertUnwindSafe(|| {
                    wanted()?;
                    hash(entry, &mut |_, _| wanted())
                }))
                .unwrap_or_else(|_| Err(anyhow!("hashing thread panicked")))
                .with_context(|| format!("hash {}", super::display(&entry.path)));
                if digest.is_err() {
                    self.failed.fetch_min(index, Relaxed);
                }
                (index, digest)
            })
            .collect();
        let mut held = self.digests.lock().unwrap();
        held.missing -= digests.len();
        for (index, digest) in digests {
            match digest {
                Ok(digest) => held.of[index] = Some(digest),
                Err(error) => {
                    if held.failed.as_ref().is_none_or(|(first, _)| index < *first) {
                        held.failed = Some((index, error));
                    }
                }
            }
        }
        if held.missing == 0 {
            self.recorded.notify_all();
        }
    }

    /// Wait for the batch's digests.
    fn rows(self: Arc<Self>, abandoned: &dyn Fn() -> bool) -> Result<Vec<Row>> {
        let digests = {
            let mut held = self.digests.lock().unwrap();
            ensure!(!abandoned(), "comparison ended");
            while held.missing > 0 {
                ensure!(!abandoned(), "comparison ended");
                held = self.recorded.wait_timeout(held, ATTENTION).unwrap().0;
            }
            if let Some((_, error)) = held.failed.take() {
                return Err(error);
            }
            std::mem::take(&mut held.of)
        };
        // A hashing thread can hold the batch for a moment after it records.
        let entries = Arc::try_unwrap(self)
            .map_or_else(|shared| shared.entries.clone(), |batch| batch.entries);
        Ok(entries.into_iter().zip(digests).collect())
    }
}

type Job = (Arc<Batch>, Vec<usize>);

/// Jobs waiting for a hashing thread.
#[derive(Default)]
struct Queue {
    state: Mutex<QueueState>,
    ready: Condvar,
    closed: AtomicBool,
}

#[derive(Default)]
struct QueueState {
    jobs: VecDeque<Job>,
    threads: usize,
    idle: usize,
}

impl Queue {
    /// Queue a job. Returns whether the caller should start another thread:
    /// there may be up to `most`, and none is idle that has no job yet.
    fn submit(&self, batch: &Arc<Batch>, files: Vec<usize>, most: usize) -> bool {
        let mut state = self.state.lock().unwrap();
        state.jobs.push_back((batch.clone(), files));
        if state.threads < most && state.jobs.len() > state.idle {
            state.threads += 1;
            return true;
        }
        drop(state);
        self.ready.notify_one();
        false
    }

    /// Count out a thread that did not start. Returns how many are left.
    fn lost_thread(&self) -> usize {
        let mut state = self.state.lock().unwrap();
        state.threads -= 1;
        state.threads
    }

    /// The next job, or `None` once the queue is closed.
    fn next(&self) -> Option<Job> {
        let mut state = self.state.lock().unwrap();
        loop {
            if self.closed.load(Relaxed) {
                return None;
            }
            if let Some(job) = state.jobs.pop_front() {
                return Some(job);
            }
            state.idle += 1;
            state = self.ready.wait(state).unwrap();
            state.idle -= 1;
        }
    }
}

struct Closed<'a>(&'a Queue);

impl Drop for Closed<'_> {
    fn drop(&mut self) {
        // Under the lock, so that no thread misses it on its way to wait.
        let state = self.0.state.lock();
        self.0.closed.store(true, Relaxed);
        drop(state);
        self.0.ready.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsops::registered_source_worker;
    use std::fs;
    use std::path::Path;

    fn tree(source: &RegisteredPath, digest: Option<HashAlgorithm>) -> Tree {
        Tree {
            source: source.clone(),
            path: b"tree".to_vec(),
            directory: false,
            ignore: Vec::new(),
            where_expression: None,
            expression_now: 0,
            digest,
        }
    }

    fn rows(root: &Path, change: impl FnOnce(&mut Tree)) -> Result<Vec<Row>> {
        let (ops, sources, _session) = registered_source_worker(&[root]);
        let mut tree = tree(&sources[0], Some(HashAlgorithm::Blake3));
        change(&mut tree);
        let mut rows = Vec::new();
        read(&ops, &tree, &|| false, &mut |batch| {
            rows.extend(batch);
            Ok(())
        })?;
        Ok(rows)
    }

    /// Batches, jobs that share small files, and files hashed on several
    /// threads all finish out of order. The rows do not.
    #[test]
    fn digests_belong_to_their_entries_in_path_order() {
        let root = crate::test_support::tempdir().unwrap();
        let mut contents = std::collections::BTreeMap::new();
        for index in 0..2500usize {
            let size = match index {
                40 => 9 << 20,
                41..=60 => SMALL as usize + index,
                _ => index % 7,
            };
            let directory = format!("d{:02}", index % 3);
            fs::create_dir_all(root.path().join(&directory)).unwrap();
            let name = format!("{directory}/f{index:04}");
            let data = vec![index as u8; size];
            fs::write(root.path().join(&name), &data).unwrap();
            contents.insert(name.into_bytes(), data);
        }
        std::os::unix::fs::symlink("d00", root.path().join("link")).unwrap();
        for algorithm in [HashAlgorithm::Blake3, HashAlgorithm::Sha256] {
            let rows = rows(root.path(), |tree| tree.digest = Some(algorithm)).unwrap();
            assert!(rows.is_sorted_by(|(a, _), (b, _)| a.path < b.path));
            assert_eq!(rows.len(), contents.len() + 5);
            for (entry, digest) in rows {
                let data = contents.get(&entry.path);
                assert_eq!(data.is_some(), entry.kind == Kind::File);
                assert_eq!(digest, data.map(|data| algorithm.hash(data)));
            }
        }
        let unhashed = rows(root.path(), |tree| tree.digest = None).unwrap();
        assert!(unhashed.iter().all(|(_, digest)| digest.is_none()));
        assert_eq!(unhashed.len(), contents.len() + 5);
    }

    #[test]
    fn files_the_selection_leaves_out_are_not_read() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root reads files without permission");
            return;
        }
        let root = crate::test_support::tempdir().unwrap();
        for name in ["a.txt", "b.key", "c.key", "d.txt"] {
            fs::write(root.path().join(name), name).unwrap();
        }
        for name in ["b.key", "c.key"] {
            let private = fs::Permissions::from_mode(0o000);
            fs::set_permissions(root.path().join(name), private).unwrap();
        }
        let selected = |change: &dyn Fn(&mut Tree)| {
            let rows = rows(root.path(), change).unwrap();
            let hashed = rows.into_iter().filter(|(_, digest)| digest.is_some());
            hashed.map(|(entry, _)| entry.path).collect::<Vec<_>>()
        };
        let texts = [b"a.txt".to_vec(), b"d.txt".to_vec()];
        assert_eq!(selected(&|tree| tree.ignore = vec!["*.key".into()]), texts);
        let expression = r#"src.extension = "txt""#;
        assert_eq!(
            selected(&|tree| tree.where_expression = Some(expression.into())),
            texts
        );
    }

    #[test]
    fn a_named_file_is_selected_by_its_name() {
        let root = crate::test_support::tempdir().unwrap();
        fs::write(root.path().join("data"), b"contents").unwrap();
        let named = |ignore: &str| {
            rows(&root.path().join("data"), |tree| {
                tree.path = b"some/where/report.txt".to_vec();
                tree.ignore = vec![ignore.into()];
            })
            .unwrap()
        };
        assert!(named("report.*").is_empty());
        let kept = named("data");
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].1, Some(HashAlgorithm::Blake3.hash(b"contents")));
    }

    #[test]
    fn a_panic_while_hashing_reaches_the_reader_as_an_error() {
        let root = crate::test_support::tempdir().unwrap();
        fs::write(root.path().join("a"), b"a").unwrap();
        fs::write(root.path().join("b"), b"b").unwrap();
        let entries = rows(root.path(), |_| ()).unwrap();
        let batch = Arc::new(Batch::new(entries.into_iter().map(|(e, _)| e).collect()));
        let jobs = batch.jobs(1);
        assert_eq!(jobs, [[1, 2]]);
        for job in jobs {
            batch.record(
                job,
                || false,
                |entry, _| match entry.path.as_slice() {
                    b"a" => Ok([0; 32]),
                    _ => panic!("test panic"),
                },
            );
        }
        let error = format!("{:#}", batch.rows(&|| false).unwrap_err());
        assert_eq!(error, "hash b: hashing thread panicked");
    }

    fn batch(root: &Path) -> Arc<Batch> {
        let entries = rows(root, |tree| tree.digest = None).unwrap();
        Arc::new(Batch::new(entries.into_iter().map(|(e, _)| e).collect()))
    }

    /// Whatever the order in which threads finish, an error names the first
    /// file that has one, and files after it are not read any more.
    #[test]
    fn the_earliest_failure_wins_and_ends_later_reads() {
        let root = crate::test_support::tempdir().unwrap();
        for index in 0..200 {
            fs::write(root.path().join(format!("f{index:03}")), b"data").unwrap();
        }
        let batch = batch(root.path());
        let mut jobs = batch.jobs(1);
        assert_eq!(jobs.len(), 200usize.div_ceil(SMALL_FILES));
        let read = std::sync::Mutex::new(Vec::new());
        let hash = |entry: &Entry| {
            read.lock().unwrap().push(entry.path.clone());
            let failing = matches!(entry.path.as_slice(), b"f040" | b"f130");
            if failing {
                anyhow::bail!("cannot read");
            }
            Ok([0; 32])
        };
        // The later failure first, then the earlier one, then the rest.
        let position = |jobs: &Vec<Vec<usize>>, file: usize| {
            jobs.iter()
                .position(|job| job.contains(&(file + 1)))
                .unwrap()
        };
        for file in [130, 40] {
            let job = jobs.remove(position(&jobs, file));
            batch.record(job, || false, |entry, _| hash(entry));
        }
        for job in jobs {
            batch.record(job, || false, |entry, _| hash(entry));
        }
        let error = format!("{:#}", batch.rows(&|| false).unwrap_err());
        assert_eq!(error, "hash f040: cannot read");
        let read = read.into_inner().unwrap();
        assert!(read.contains(&b"f000".to_vec()));
        for unread in [&b"f041"[..], b"f199"] {
            assert!(!read.contains(&unread.to_vec()));
        }
    }

    #[test]
    fn large_files_are_hashed_first() {
        let root = crate::test_support::tempdir().unwrap();
        for (name, size) in [("a", 1), ("b", SMALL), ("c", 2), ("d", 3 * SMALL)] {
            fs::write(root.path().join(name), vec![0; size as usize]).unwrap();
        }
        let batch = batch(root.path());
        assert_eq!(batch.jobs(2), [vec![4], vec![2], vec![1, 3]]);
        assert_eq!(batch.jobs(16), [vec![4], vec![2], vec![3], vec![1]]);
    }

    /// The operand is checked before anything the selection could leave out.
    #[test]
    fn a_selection_does_not_hide_an_operand_that_is_no_directory() {
        let root = crate::test_support::tempdir().unwrap();
        fs::write(root.path().join("file"), b"data").unwrap();
        std::os::unix::fs::symlink(".", root.path().join("link")).unwrap();
        for (name, expected) in [
            ("file", "expected a directory at tree"),
            (
                "link",
                "tree is a symlink; pass --follow to compare its directory",
            ),
        ] {
            for ignore in [vec![], vec!["*".to_owned()]] {
                let error = rows(&root.path().join(name), |tree| {
                    tree.directory = true;
                    tree.ignore = ignore;
                })
                .unwrap_err();
                assert_eq!(error.to_string(), expected);
            }
        }
    }

    /// An entry that cannot be compared is refused before files are read.
    #[test]
    fn an_unsupported_entry_is_refused_unless_the_selection_leaves_it_out() {
        use std::os::unix::ffi::OsStrExt;
        let root = crate::test_support::tempdir().unwrap();
        let fifo = std::ffi::CString::new(root.path().join("a").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        fs::write(root.path().join("b"), b"data").unwrap();
        let error = rows(root.path(), |_| ()).unwrap_err();
        assert_eq!(error.to_string(), "unsupported entry kind Fifo at a");
        let kept = rows(root.path(), |tree| tree.ignore = vec!["a".into()]).unwrap();
        assert_eq!(kept.len(), 2);
    }

    /// The client of a remote read can go away while files are hashed.
    #[test]
    fn a_read_nobody_waits_for_ends() {
        let root = crate::test_support::tempdir().unwrap();
        for index in 0..3000 {
            fs::write(root.path().join(format!("f{index:04}")), b"data").unwrap();
        }
        let (ops, sources, _session) = registered_source_worker(&[root.path()]);
        let gone = AtomicBool::new(false);
        let error = read(
            &ops,
            &tree(&sources[0], Some(HashAlgorithm::Blake3)),
            &|| gone.load(Relaxed),
            &mut |_| {
                gone.store(true, Relaxed);
                Ok(())
            },
        )
        .unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error == "comparison ended" || error.ends_with("no longer wanted"),
            "{error}"
        );
    }

    /// A reader that stops, as when its connection ends, stops the walk and
    /// the hashing threads too.
    #[test]
    fn an_error_from_the_sink_ends_the_read() {
        let root = crate::test_support::tempdir().unwrap();
        // More batches than the walk can send ahead.
        for index in 0..12_000 {
            fs::write(root.path().join(format!("f{index:05}")), b"").unwrap();
        }
        let (ops, sources, _session) = registered_source_worker(&[root.path()]);
        let mut batches = 0;
        let error = read(
            &ops,
            &tree(&sources[0], Some(HashAlgorithm::Blake3)),
            &|| false,
            &mut |_| {
                batches += 1;
                anyhow::bail!("reader stopped")
            },
        )
        .unwrap_err();
        assert_eq!((error.to_string().as_str(), batches), ("reader stopped", 1));
    }
}
