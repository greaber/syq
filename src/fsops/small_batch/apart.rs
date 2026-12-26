//! New files by way of a directory of their run's own.
//!
//! Changes to one directory are made one after another, and on a network
//! filesystem each of them waits a round trip. A new file that is staged
//! beside its name takes at least two: one to create it and one to rename
//! it. So while enough others change the directory, a run writes its files
//! in a directory of its own, where nobody else waits, and gives them their
//! names by hard links. A rename would do as well, but Linux lets only one
//! rename between directories go on in a whole filesystem.
//!
//! Only what can be linked at once is done here. Every other file is put as
//! if this did not exist, which also finds out what is wrong with it.
//!
//! This takes a few more requests for each file than the usual way. So it is
//! slower if the server already does as much as it can and files do not wait
//! for their directory. A copy finds that out as it goes (`Trial`).
//!
//! The directory lies in the one that the files are for, so that they
//! inherit what they would there. It is for this account alone, and is held
//! open, so that no other can take its place. It goes with the end of the
//! run, also when the receiver is to stop (`sidecars::Apart`). What a killed
//! receiver leaves is for `clean-partials`.
use super::*;
use crate::rooted::directory_gate::{self, Turn};
use crate::rooted::{PrivateDirectory, RootIdentity};
use std::collections::BTreeMap;
use std::sync::{PoisonError, RwLock, RwLockReadGuard};

/// Fewer files than this are not worth creating and removing a directory.
const LEAST: usize = 8;

/// Two or three runs hardly wait for each other: while one writes its files,
/// others change the directory.
const OTHERS: usize = 3;

/// How many runs may do so at a time in this process at first, at least if any
/// may, and at most. Each can have `PARALLEL_WRITES` files open, and some
/// servers allow only about a thousand.
const AT_FIRST: usize = 8;
const FEWEST: usize = 4;
const MOST: usize = 64;

/// So many files show whether there is room for more. Twice as many show that
/// there is none, since files come in bursts, and slowly at first.
const SAMPLE: usize = 64;

/// Once it was too much for the server, or failed, more runs may stage apart
/// only when the copy has so many times as many files. So trying takes less and
/// less of it.
const AGAIN: usize = 4;

/// Files are to come into a directory faster than one for so many changes.
/// The usual way takes two, and some filesystems ask their servers something
/// else in between. If it takes longer, the server has too much to do.
const WORTH: f64 = 3.0;

/// How long a change takes if the server has nothing else to do.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Unknown,
    /// The next run that stages apart is to find out.
    Wanted,
    /// A run is finding out.
    Sought,
    Takes {
        seconds: f64,
    },
}

/// Finds out how many runs may stage apart, by how fast files come in.
///
/// The usual way, a directory has its next file after two changes, one after
/// another. If files come in about as fast as a server makes those when it has
/// nothing else to do for this copy, or faster, then it has room for more. How
/// long changes take while everybody copies does not tell that: on a server
/// that has too much to do, all of them take long.
///
/// The number doubles as long as there is room, and halves if there is none, as
/// that of the packets on a network does.
#[derive(Debug)]
struct Trial {
    change: Change,
    /// How many runs may stage apart at a time.
    most: usize,
    /// When it was found to be too many. What began before does not show how
    /// it goes with less.
    since: Option<Instant>,
    /// So many files came in since, and for how many seconds in all their
    /// directories were filled.
    files: usize,
    seconds: f64,
    /// All files so far, and how many there have to be before more runs may
    /// stage apart again.
    total: usize,
    next: usize,
}

impl Trial {
    const fn new() -> Self {
        Self {
            change: Change::Unknown,
            most: AT_FIRST,
            since: None,
            files: 0,
            seconds: 0.0,
            total: 0,
            next: 0,
        }
    }

    /// `files` came into a directory, `seconds` after others did, or none if
    /// that says nothing. Return whether counting begins again.
    fn note(&mut self, files: usize, seconds: Option<f64>, now: Instant) -> bool {
        self.total += files;
        if self.most == 0 {
            if self.total < self.next {
                return false;
            }
            // The server can be faster or slower by now.
            self.change = Change::Wanted;
            return self.set(FEWEST, now);
        }
        let Some(seconds) = seconds else {
            return false;
        };
        self.files += files;
        self.seconds += seconds;
        if self.files < SAMPLE {
            return false;
        }
        let Change::Takes { seconds: change } = self.change else {
            // It takes a load to tell, and a moment without any.
            if self.change == Change::Unknown {
                self.change = Change::Wanted;
            }
            return false;
        };
        if self.seconds >= WORTH * change * self.files as f64 {
            if self.files < 2 * SAMPLE {
                return false;
            }
            // Too much for the server.
            self.next = AGAIN * self.total;
            let half = self.most / 2;
            return self.set(if half < FEWEST { 0 } else { half }, now);
        }
        if self.total >= self.next {
            self.most = (2 * self.most).min(MOST);
        }
        (self.files, self.seconds) = (0, 0.0);
        false
    }

    fn set(&mut self, most: usize, now: Instant) -> bool {
        (self.most, self.since) = (most, Some(now));
        (self.files, self.seconds) = (0, 0.0);
        true
    }

    /// No run stages apart for a while, since one could not.
    fn give_up(&mut self) {
        (self.most, self.next) = (0, AGAIN * self.total.max(SAMPLE));
    }

    /// Whether the caller is the one to find out how long a change takes.
    fn seeks(&mut self) -> bool {
        let wanted = self.change == Change::Wanted;
        if wanted {
            self.change = Change::Sought;
        }
        wanted
    }

    /// Changes `took` so many seconds each, with nobody else about.
    fn note_alone(&mut self, mut took: Vec<f64>) {
        took.sort_by(f64::total_cmp);
        // Not the mean, since the server can be late with one of them.
        let middle = took.get(took.len() / 2);
        self.change = middle.map_or(Change::Unknown, |&seconds| Change::Takes { seconds });
        (self.files, self.seconds) = (0, 0.0);
    }
}

/// A directory: the root's identity and the path from there.
type Directory = (u64, u64, Vec<u8>);

/// A directory that runs change now.
#[derive(Default)]
struct Filled {
    runs: usize,
    /// When files last came in, if that counts (`Trial::note`).
    last: Option<Instant>,
}

struct State {
    /// On network filesystems.
    directories: BTreeMap<Directory, Filled>,
    trial: Trial,
}

impl State {
    const fn new() -> Self {
        Self {
            directories: BTreeMap::new(),
            trial: Trial::new(),
        }
    }
}

static STATE: Mutex<State> = Mutex::new(State::new());

/// Shared by all steps of runs that ask something of the server of a network
/// filesystem, and held alone by the run that finds out how long a change
/// takes.
static STEPS: RwLock<()> = RwLock::new(());

/// To be held for a step. Nothing waits for a directory's turn meanwhile,
/// since whoever has it needs a step to go on. A step may not enter a thread
/// pool either, where a thread that waits can begin another step.
pub(super) type Step = (RwLockReadGuard<'static, ()>, Turn);

/// Begin a step. None, without waiting, if the receiver is to stop.
fn step() -> Option<Step> {
    let steps = || STEPS.read().unwrap_or_else(PoisonError::into_inner);
    (!sidecars::stopping()).then(|| (steps(), directory_gate::without_turns()))
}

/// A run of changes to one directory, which others count while it goes on.
pub(super) struct Run {
    /// None if it is not on a network filesystem.
    directory: Option<Directory>,
    began: Instant,
}

impl Run {
    pub(super) fn begin(root: &Root, first: &RelativePath) -> Self {
        let parent = first.leaf().ok().filter(|_| root.on_network_file_system());
        let directory = parent.map(|(parent, _)| {
            let RootIdentity { dev, ino } = root.identity();
            (dev, ino, parent.to_vec())
        });
        if let Some(directory) = &directory {
            let mut state = STATE.lock().unwrap();
            let filled = state.directories.entry(directory.clone()).or_default();
            filled.runs += 1;
        }
        Self {
            directory,
            began: Instant::now(),
        }
    }

    /// Begin a step of the run, for which it has its turn if it needs one.
    pub(super) fn step(&self) -> Option<Step> {
        self.directory.as_ref().and_then(|_| step())
    }

    /// How many runs may stage apart at a time, if this one may.
    fn most(&self) -> usize {
        let Some(directory) = &self.directory else {
            return 0;
        };
        let state = STATE.lock().unwrap();
        match state.directories.get(directory) {
            Some(filled) if filled.runs > OTHERS => state.trial.most,
            _ => 0,
        }
    }

    /// `files` have got their names in the directory.
    pub(super) fn note(&self, files: usize) {
        let Some(directory) = &self.directory else {
            return;
        };
        let mut state = STATE.lock().unwrap();
        let State { directories, trial } = &mut *state;
        let Some(filled) = directories.get_mut(directory) else {
            return;
        };
        let now = Instant::now();
        // With fewer runs, files do not wait for their turns.
        let counts = filled.runs > OTHERS && trial.since.is_none_or(|since| since < self.began);
        let last = filled.last.filter(|_| counts);
        filled.last = counts.then_some(now);
        let seconds = last.map(|last| (now - last).as_secs_f64());
        if trial.note(files, seconds, now) {
            directories
                .values_mut()
                .for_each(|filled| filled.last = None);
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let Some(directory) = self.directory.take() else {
            return;
        };
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        if let std::collections::btree_map::Entry::Occupied(mut filled) =
            state.directories.entry(directory)
        {
            filled.get_mut().runs -= 1;
            if filled.get().runs == 0 {
                filled.remove();
            }
        }
    }
}

#[cfg(test)]
thread_local! {
    /// The directories that runs on this thread have had for themselves.
    static CREATED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The directory that a run has for itself.
struct OwnDirectory {
    /// Which goes when this is dropped, before `_apart`.
    directory: PrivateDirectory,
    path: Vec<u8>,
    label: PathBuf,
    /// What the names in it end with.
    suffix: String,
    /// Held to create a file in it. The kernel lets only one at a time do so
    /// anyway, but who waits there would keep others from being alone.
    creating: Mutex<()>,
    _apart: sidecars::Apart<'static>,
}

impl OwnDirectory {
    /// Create one beside `target`, or none where new files inherit an access
    /// list (`Root::create_private_directory`).
    fn create(target: &RootedTarget, apart: sidecars::Apart<'static>) -> Result<Option<Self>> {
        let mut random = [0; 10];
        getrandom::fill(&mut random).context("name a temporary directory")?;
        // A partial name without any of a file's (`is_stage_directory_name`).
        let suffix = format!("{PARTIAL_MARKER}{}", base32(&random));
        let path = match target.relative.leaf()?.0 {
            [] => suffix.clone().into_bytes(),
            parent => [parent, suffix.as_bytes()].join(&b'/'),
        };
        let created = (target.root).create_private_directory(&RelativePath::new(&path)?)?;
        let Some(directory) = created else {
            return Ok(None);
        };
        #[cfg(test)]
        CREATED.set(CREATED.get() + 1);
        Ok(Some(Self {
            directory,
            path,
            label: target.label.with_file_name(&suffix),
            suffix,
            creating: Mutex::new(()),
            _apart: apart,
        }))
    }

    /// What the `index`th file of a request is called in it.
    fn name(&self, index: usize) -> String {
        format!(".{index}{}", self.suffix)
    }

    /// Create the file for `put`, the `index`th of a request.
    fn create_file(&self, index: usize, put: &SmallPut) -> Result<(File, fs::Metadata)> {
        if sidecars::stopping() {
            bail!("the receiver is stopping");
        }
        let mode = staged_file_mode(&put.meta, put.flags);
        self.directory
            .create_file(self.name(index).as_bytes(), mode)
    }

    fn remove_file(&self, index: usize) {
        // Whatever stays keeps the directory from going, which is reported.
        let _ = self.directory.remove_file(self.name(index).as_bytes());
    }
}

/// Let no run stage apart for a while, rather than have each one find out.
fn give_up(why: &str) {
    STATE.lock().unwrap().trial.give_up();
    if crate::output::debug() {
        crate::output::diagnostic!("syq: staging new files beside their names for now: {why}");
    }
}

impl FsOps {
    /// Put the new files of `run`, which all are for one directory, by way of
    /// a directory of their own, if that spares time. Return those that are
    /// still to be put.
    pub(super) fn put_run_apart(
        &mut self,
        puts: &[SmallPut],
        mut run: Vec<(usize, RootedTarget)>,
        under_way: &Run,
        results: &mut [SmallOutcome],
    ) -> Vec<(usize, RootedTarget)> {
        let is_new = |put: &SmallPut| {
            let condition = put.condition;
            !put.replaces
                && put.expected_hash.is_none()
                // Its source would have to be looked up again (`recheck_clones`).
                && put.clone_of.is_none()
                && matches!(condition, TargetCondition::Any | TargetCondition::Absent)
        };
        let most = under_way.most();
        let worth_it = run.len() >= LEAST
            && most > 0
            && !self.restricted_destination()
            && run.iter().all(|&(index, _)| is_new(&puts[index]))
            && self.small_writer_pool().is_some();
        let Some((_, first)) = run.first().filter(|_| worth_it) else {
            return run;
        };
        let Some(apart) = sidecars::begin_apart(most) else {
            return run;
        };
        let (root, path) = (first.root.clone(), first.relative.clone());
        let created = if root.stages_apart() {
            let _step = step();
            OwnDirectory::create(first, apart)
        } else {
            Err(anyhow!("not on this filesystem"))
        };
        let own = match created {
            Ok(Some(own)) => own,
            Ok(None) => return run,
            Err(error) => {
                give_up(&format!("{error:#}"));
                return run;
            }
        };
        for (_, target) in &run {
            self.uncache_rooted(&root, &target.relative);
        }
        let (this, own) = (&*self, &own);
        let pool = this.small_writer_pool().expect("it is there");
        let writing = this
            .operation
            .span(crate::transfer_observations::Stage::DestinationWrite);
        let bytes = AtomicU64::new(0);
        let stage = |((index, target), created): ((usize, RootedTarget), _)| {
            let put = &puts[index];
            let (target, staged) = this.stage_apart(own, index, put, target, created, &bytes);
            (index, target, staged)
        };
        // Those that are open already first, so that no more than
        // `PARALLEL_WRITES` ever are.
        let created = this.create_alone(own, puts, &run);
        let others = run.split_off(created.len());
        let mut staged = map_writes(Some(pool), run.into_iter().zip(created).collect(), stage);
        let others = others.into_iter().map(|file| (file, None)).collect();
        staged.append(&mut map_writes(Some(pool), others, stage));
        writing.bytes(bytes.into_inner());
        drop(writing);
        let mut clock = TurnClock(Some((Instant::now(), Default::default())));
        let (mut linked, mut left) = (0, Vec::new());
        pool.in_place_scope(|scope| {
            // A run that is to stop only cleans up, without waiting.
            let _turn = (!sidecars::stopping()).then(|| root.mutation_turn(&path).ok());
            clock.lap(|turns| &mut turns.waited);
            // As it is now, like for any publication.
            let siblings = step().and_then(|_step| root.sibling_directory(&path).ok());
            for (index, target, staged) in staged {
                let goes_on = step();
                let siblings = siblings.as_ref().filter(|_| goes_on.is_some());
                let is_linked = staged.as_ref().zip(siblings).is_some_and(|(staged, to)| {
                    let (_, leaf) = target.relative.leaf().expect("the name of a file");
                    own.directory.link(&staged.0, to, leaf).is_ok()
                });
                match &staged {
                    Some((_, created)) if is_linked => {
                        linked += 1;
                        // A copy that keeps files links only those it made.
                        if let Some(owned) = &this.owned {
                            owned.record(created);
                        }
                        if let Some(new) = this.new_file(&puts[index], &target, created) {
                            new.remember(this.stage_connection);
                        }
                        results[index] = Ok(known_identity(created, puts[index].flags));
                    }
                    _ => left.push((index, target)),
                }
                // Others wait for this turn, but nobody for the run's own
                // directory.
                if let Some((handle, _)) = staged {
                    scope.spawn(move |_| {
                        let _step = step();
                        // An NFS client keeps a removed file that is in use,
                        // under another name.
                        drop(handle);
                        own.remove_file(index);
                    });
                }
            }
            clock.lap(|turns| &mut turns.held);
            under_way.note(linked);
        });
        if let Some((_, turns)) = &mut clock.0 {
            turns.apart = linked > 0;
        }
        self.note_turns(clock);
        if linked == 0 {
            // Hardly because all names were taken.
            give_up("no hard link was possible");
        }
        left
    }

    /// If this run is to find out how long a change takes on a server that has
    /// nothing else to do, create its first files in `own` while all others
    /// pause. They are needed anyway. Return them.
    fn create_alone(
        &self,
        own: &OwnDirectory,
        puts: &[SmallPut],
        run: &[(usize, RootedTarget)],
    ) -> Vec<Option<(File, fs::Metadata)>> {
        if sidecars::stopping() || !STATE.lock().unwrap().trial.seeks() {
            return Vec::new();
        }
        let _alone = STEPS.write().unwrap_or_else(PoisonError::into_inner);
        let mut took = Vec::new();
        let first = run.iter().take(LEAST);
        let created = first.map(|&(index, _)| {
            let began = Instant::now();
            let created = own.create_file(index, &puts[index]).ok()?;
            took.push(began.elapsed().as_secs_f64());
            Some(created)
        });
        let created = created.collect();
        let mut state = STATE.lock().unwrap();
        state.trial.note_alone(took);
        state
            .directories
            .values_mut()
            .for_each(|filled| filled.last = None);
        created
    }

    /// Write a new file with all its metadata in `own` and close it, as a
    /// server may allow only a few open files. It can have been `created`
    /// already. Return a handle that keeps it open nowhere (`path_handle`),
    /// and its metadata from its creation.
    fn stage_apart(
        &self,
        own: &OwnDirectory,
        index: usize,
        put: &SmallPut,
        target: RootedTarget,
        created: Option<(File, fs::Metadata)>,
        bytes: &AtomicU64,
    ) -> (RootedTarget, Option<(File, fs::Metadata)>) {
        let created = created.or_else(|| {
            let _one = own.creating.lock().unwrap_or_else(PoisonError::into_inner);
            let _step = step();
            own.create_file(index, put).ok()
        });
        let name = own.name(index);
        let partial = RelativePath::new(&[&own.path, name.as_bytes()].join(&b'/'));
        let (Some((file, created)), Ok(partial)) = (created, partial) else {
            return (target, None);
        };
        let _step = step();
        let stage = SmallStage {
            target,
            partial,
            label: own.label.join(name),
            file: file.into(),
            cloned: false,
            created,
            replaced: None,
        };
        let written = self.write_small_stage(put, None, &stage, Some(bytes));
        let handle = written.ok().and_then(|()| {
            crate::rooted::Root::prepare_link_from(&stage.file);
            crate::sys::path_handle(&stage.file).ok()
        });
        let SmallStage {
            target,
            file,
            created,
            ..
        } = stage;
        drop(file);
        if handle.is_none() {
            own.remove_file(index);
        }
        (target, handle.map(|handle| (handle, created)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::{posix_acl, set_acl_or_skip};
    use super::*;
    use crate::hashing::Digest;

    fn put(path: &str) -> SmallPut {
        SmallPut {
            path: format!("logical/{path}").into_bytes(),
            copy_id: [2; 16],
            data: path.as_bytes().to_vec(),
            hash: content_digest(path.as_bytes()),
            meta: Meta {
                mode: 0o640,
                uid: 0,
                gid: 0,
                mtime: 5,
                mtime_nsec: 0,
                inode_metadata: None,
            },
            flags: flags::MODE | flags::TIMES,
            inplace: false,
            condition: TargetCondition::Any,
            replaces: false,
            scanned: ScannedDestination::Absent,
            clone_of: None,
            expected_hash: None,
        }
    }

    /// A receiver on what counts as a network filesystem, with a directory
    /// `many`.
    fn receiver(tree: &Path) -> (FsOps, Arc<Root>) {
        sidecars::track();
        *STATE.lock().unwrap() = State::new();
        fs::create_dir(tree.join("many")).unwrap();
        let mut ops = FsOps::new();
        ops.install_destination(File::open(tree).unwrap(), b"logical")
            .unwrap();
        let root = ops.destination_root.clone().unwrap();
        root.assume_network_file_system_for_test();
        (ops, root)
    }

    /// So many other runs are under way in `many`.
    fn others(root: &Root, count: usize) -> Vec<Run> {
        CREATED.set(0);
        let name = RelativePath::new(b"many/name").unwrap();
        (0..count).map(|_| Run::begin(root, &name)).collect()
    }

    /// The names of the files in `many`, each with its own path in it, and how
    /// many directories runs have had for themselves until now.
    fn published(tree: &Path) -> (Vec<String>, usize) {
        let mut names = Vec::new();
        for entry in fs::read_dir(tree.join("many")).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let metadata = entry.metadata().unwrap();
            assert!(metadata.is_file(), "{name}");
            assert_eq!((metadata.nlink(), metadata.mtime()), (1, 5), "{name}");
            assert_eq!(metadata.mode() & 0o777, 0o640, "{name}");
            let contents = fs::read_to_string(entry.path()).unwrap();
            assert_eq!(contents, format!("many/{name}"));
            names.push(name);
        }
        names.sort();
        (names, CREATED.get())
    }

    fn write(ops: &mut FsOps, puts: Vec<SmallPut>) -> Vec<crate::proto::ApplyResult> {
        write_and_tell(ops, puts).0
    }

    /// The same, with whether the sender learns that files were staged apart.
    fn write_and_tell(
        ops: &mut FsOps,
        puts: Vec<SmallPut>,
    ) -> (Vec<crate::proto::ApplyResult>, bool) {
        match ops.handle(&Request::PutSmallBatch(puts)) {
            Response::AppliedInTurns(results, turns) => (results, turns.apart),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn gave_up() -> bool {
        STATE.lock().unwrap().trial.most == 0
    }

    fn names(files: usize) -> Vec<String> {
        (10..10 + files).map(|n| n.to_string()).collect()
    }

    fn puts(files: usize) -> Vec<SmallPut> {
        let names = names(files).into_iter();
        names.map(|name| put(&format!("many/{name}"))).collect()
    }

    #[test]
    fn a_run_gets_a_directory_while_enough_others_change_the_same_one() {
        for (count, files, apart) in [(3, 20, 1), (6, 8, 1), (2, 20, 0), (3, 7, 0)] {
            let tree = crate::test_support::tempdir().unwrap();
            let (mut ops, root) = receiver(tree.path());
            // Those that have ended do not count.
            drop(others(&root, 5));
            assert!(STATE.lock().unwrap().directories.is_empty());
            let _others = others(&root, count);
            let (results, told) = write_and_tell(&mut ops, puts(files));
            assert!(results.iter().all(Result::is_ok), "{results:?}");
            assert_eq!(published(tree.path()), (names(files), apart));
            assert_eq!(told, apart == 1);
            assert!(!gave_up());
            assert_eq!(STATE.lock().unwrap().trial.total, files);
        }
    }

    /// Files that came in at intervals of so many changes of a second each.
    fn came_in(trial: &mut Trial, files: usize, changes: f64) -> bool {
        trial.note(files, Some(files as f64 * changes), Instant::now())
    }

    fn trial_with_known_change() -> Trial {
        Trial {
            change: Change::Takes { seconds: 1.0 },
            ..Trial::new()
        }
    }

    #[test]
    fn more_runs_may_stage_apart_as_long_as_files_come_in_fast() {
        let mut trial = trial_with_known_change();
        came_in(&mut trial, SAMPLE - 1, 0.5);
        assert_eq!(trial.most, AT_FIRST);
        came_in(&mut trial, 1, 0.5);
        assert_eq!(trial.most, 2 * AT_FIRST);
        for most in [32, MOST, MOST] {
            assert!(!came_in(&mut trial, SAMPLE, 2.9));
            assert_eq!(trial.most, most);
        }
    }

    #[test]
    fn fewer_runs_may_stage_apart_if_the_server_has_too_much_to_do() {
        let mut trial = trial_with_known_change();
        // It takes a second look, which can also show the opposite.
        assert!(!came_in(&mut trial, SAMPLE, 4.0));
        assert!(!came_in(&mut trial, SAMPLE, 1.0));
        assert_eq!((trial.most, trial.files), (2 * AT_FIRST, 0));
        for most in [AT_FIRST, FEWEST, 0] {
            assert!(!came_in(&mut trial, SAMPLE, 3.1));
            assert!(came_in(&mut trial, SAMPLE, 3.1));
            assert_eq!((trial.most, trial.next), (most, AGAIN * trial.total));
        }
        // There are some again when the copy is that much further, and with a
        // new look at the server, however files come in until then.
        let next = trial.next;
        came_in(&mut trial, 2 * SAMPLE, 3.1);
        let left = next - trial.total;
        came_in(&mut trial, left - 1, 1.0);
        assert_eq!(trial.most, 0);
        trial.note(1, None, Instant::now());
        assert_eq!((trial.most, trial.change), (FEWEST, Change::Wanted));
        // The same if a run could not do it, even the first one.
        for (files, next) in [(0, AGAIN * SAMPLE), (300, AGAIN * 300)] {
            let mut trial = Trial::new();
            came_in(&mut trial, files, 1.0);
            trial.give_up();
            came_in(&mut trial, next - files - 1, 1.0);
            assert_eq!(trial.most, 0);
            came_in(&mut trial, 1, 1.0);
            assert_eq!(trial.most, FEWEST);
        }
    }

    #[test]
    fn there_are_not_more_runs_until_the_copy_is_much_further() {
        let mut trial = trial_with_known_change();
        came_in(&mut trial, 2 * SAMPLE, 3.1);
        assert_eq!((trial.most, trial.total), (FEWEST, 2 * SAMPLE));
        while trial.total < AGAIN * 2 * SAMPLE {
            assert_eq!(trial.most, FEWEST);
            came_in(&mut trial, SAMPLE, 1.0);
        }
        assert_eq!(trial.most, 2 * FEWEST);
    }

    #[test]
    fn one_run_finds_out_how_long_a_change_takes() {
        let mut trial = Trial::new();
        assert!(!trial.seeks());
        came_in(&mut trial, SAMPLE, 1.0);
        assert!(trial.seeks() && !trial.seeks());
        // Nothing is decided until it has.
        came_in(&mut trial, 2 * SAMPLE, 100.0);
        assert!(trial.most == AT_FIRST && !trial.seeks());
        trial.note_alone(vec![0.6, 0.1, 9.0, 0.5, 0.4]);
        let takes = Change::Takes { seconds: 0.5 };
        assert_eq!((trial.change, trial.files), (takes, 0));
        // If it fails, another one is to try.
        let mut trial = Trial::new();
        came_in(&mut trial, SAMPLE, 1.0);
        assert!(trial.seeks());
        trial.note_alone(Vec::new());
        came_in(&mut trial, SAMPLE, 1.0);
        assert!(trial.seeks());
    }

    #[test]
    fn files_count_where_enough_runs_change_a_directory() {
        let tree = crate::test_support::tempdir().unwrap();
        let (_ops, root) = receiver(tree.path());
        let counted = || {
            let trial = &STATE.lock().unwrap().trial;
            (trial.files, trial.total)
        };
        let runs = others(&root, OTHERS);
        runs.iter().for_each(|run| run.note(5));
        assert_eq!(counted(), (0, 15));
        // The first ones only say when the next ones begin to be waited for.
        let _another = others(&root, 1);
        runs.iter().for_each(|run| run.note(5));
        assert_eq!(counted(), (10, 30));
        // Once the number of runs has changed, only what begins afterwards
        // shows how it goes.
        STATE.lock().unwrap().trial.most = 0;
        STATE.lock().unwrap().trial.next = 35;
        runs[0].note(5);
        assert_eq!(counted(), (0, 35));
        let later = others(&root, 2);
        later.iter().for_each(|run| run.note(5));
        assert_eq!(counted(), (5, 45));
        runs[1].note(5);
        assert_eq!(counted(), (5, 50));
        // Nor does it say when the next ones begin to be waited for.
        later[0].note(5);
        assert_eq!(counted(), (5, 55));
    }

    #[test]
    fn no_run_stages_apart_while_the_server_has_too_much_to_do() {
        let tree = crate::test_support::tempdir().unwrap();
        let (mut ops, root) = receiver(tree.path());
        let _others = others(&root, OTHERS);
        STATE.lock().unwrap().trial.next = 20;
        STATE.lock().unwrap().trial.most = 0;
        for (first, apart) in [(0, 0), (12, 0), (24, 1)] {
            write(&mut ops, puts(first + 12).split_off(first));
            assert_eq!(published(tree.path()), (names(first + 12), apart));
        }
    }

    #[test]
    fn a_run_that_measures_a_change_is_alone_and_uses_the_files() {
        let tree = crate::test_support::tempdir().unwrap();
        let (mut ops, root) = receiver(tree.path());
        let others = others(&root, OTHERS + 1);
        others[0].note(1);
        STATE.lock().unwrap().trial.change = Change::Wanted;
        let done = std::sync::atomic::AtomicBool::new(false);
        let (begun, begins) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let done = &done;
            scope.spawn(move || {
                let _step = step();
                begun.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(50));
                done.store(true, Ordering::SeqCst);
            });
            begins.recv().unwrap();
            let results = write(&mut ops, puts(20));
            assert!(results.iter().all(Result::is_ok), "{results:?}");
            assert!(done.load(Ordering::SeqCst), "another step was under way");
        });
        assert_eq!(published(tree.path()), (names(20), 1));
        let Trial { change, files, .. } = STATE.lock().unwrap().trial;
        assert!(matches!(change, Change::Takes { seconds } if seconds > 0.0));
        // The pause is no time in which files did not come in.
        assert_eq!(files, 0);
    }

    #[test]
    fn other_runs_pause_while_one_measures_a_change() {
        // Those that stage beside their names, and those that do so apart.
        for count in [0, OTHERS] {
            let tree = crate::test_support::tempdir().unwrap();
            let (mut ops, root) = receiver(tree.path());
            let _others = others(&root, count);
            let alone = STEPS.write().unwrap();
            std::thread::scope(|scope| {
                let ops = &mut ops;
                let run = scope.spawn(move || write(ops, puts(9)));
                std::thread::sleep(std::time::Duration::from_millis(50));
                for entry in fs::read_dir(tree.path().join("many")).unwrap() {
                    let own = entry.unwrap().path();
                    assert_eq!(fs::read_dir(own).unwrap().count(), 0);
                }
                drop(alone);
                let results = run.join().unwrap();
                assert!(results.iter().all(Result::is_ok), "{results:?}");
            });
            assert_eq!(published(tree.path()).0, names(9));
        }
    }

    #[test]
    fn nothing_waits_for_a_turn_during_a_step() {
        let tree = crate::test_support::tempdir().unwrap();
        let (_ops, root) = receiver(tree.path());
        let name = RelativePath::new(b"many/name").unwrap();
        let turn = || root.mutation_turn(&name).unwrap();
        let (taken, done) = (std::sync::Barrier::new(3), std::sync::Barrier::new(3));
        std::thread::scope(|scope| {
            // As many as have turns at once.
            for _ in 0..2 {
                scope.spawn(|| {
                    let _turn = turn();
                    taken.wait();
                    done.wait();
                });
            }
            taken.wait();
            let _step = step();
            drop(turn());
            done.wait();
        });
    }

    #[test]
    fn only_new_files_of_an_ordinary_copy_are_staged_apart() {
        let tree = crate::test_support::tempdir().unwrap();
        let (mut ops, root) = receiver(tree.path());
        let _others = others(&root, OTHERS);
        let changes: [fn(&mut SmallPut); 3] = [
            |put| put.replaces = true,
            |put| put.condition = TargetCondition::Matches { dev: 1, ino: 1 },
            |put| {
                let algorithm = crate::hashing::HashAlgorithm::Sha256;
                let expected = Digest::from_hash(algorithm, &algorithm.hash(&put.data));
                put.expected_hash = Some(crate::hashing::ExpectedHashes::Single(expected));
            },
        ];
        for change in changes {
            let mut puts = puts(12);
            change(&mut puts[11]);
            let results = write(&mut ops, puts);
            assert!(results.iter().all(Result::is_ok), "{results:?}");
        }
        // One that is to be cloned from a source that is not there.
        let mut cloned = puts(12);
        cloned[11].clone_of = Some(Box::new(CloneOf {
            source: postcard::from_bytes(&postcard::to_stdvec(&(1u64, &b"gone"[..])).unwrap())
                .unwrap(),
            scanned: fingerprint(&fs::metadata(tree.path()).unwrap()),
            mtime: (0, 0),
        }));
        let results = write(&mut ops, cloned);
        assert!(results[..11].iter().all(Result::is_ok), "{results:?}");
        assert!(results[11].is_err());
        // The server has no hard links.
        root.assume_profile_for_test(Profile {
            hard_links: false,
            ..Profile::LOCAL
        });
        assert!(!gave_up());
        write(&mut ops, puts(12));
        assert_eq!(published(tree.path()), (names(12), 0));
        assert!(gave_up());
    }

    #[test]
    fn a_name_taken_meanwhile_is_replaced_or_kept_as_the_copy_says() {
        for (condition, contents) in [
            (TargetCondition::Any, "many/14"),
            (TargetCondition::Absent, "taken"),
        ] {
            let tree = crate::test_support::tempdir().unwrap();
            let (mut ops, root) = receiver(tree.path());
            let _others = others(&root, OTHERS);
            fs::write(tree.path().join("many/14"), b"taken").unwrap();
            let mut puts = puts(9);
            puts.iter_mut().for_each(|put| put.condition = condition);
            let results = write(&mut ops, puts);
            let taken = fs::read_to_string(tree.path().join("many/14")).unwrap();
            assert_eq!((taken.as_str(), CREATED.get()), (contents, 1));
            for (index, result) in results.iter().enumerate() {
                let refused = index == 4 && condition == TargetCondition::Absent;
                assert_eq!(result.is_err(), refused, "{index}: {result:?}");
            }
            // Nothing is left of the run's directory, and there can be more.
            assert_eq!(fs::read_dir(tree.path().join("many")).unwrap().count(), 9);
            assert!(!gave_up());
        }
    }

    #[test]
    fn files_that_cannot_be_linked_are_put_beside_their_names() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                Root::fail_links_for_test(None);
            }
        }
        let _reset = Reset;
        for (error, condition) in [
            (libc::EPERM, TargetCondition::Any),
            (libc::EACCES, TargetCondition::Any),
            (libc::EOPNOTSUPP, TargetCondition::Absent),
            // An ordinary copy that keeps files needs no link for them.
            (libc::EACCES, TargetCondition::Absent),
        ] {
            let tree = crate::test_support::tempdir().unwrap();
            let (mut ops, root) = receiver(tree.path());
            root.assume_profile_for_test(Profile {
                atomic_no_replace_rename: false,
                ..Profile::LOCAL
            });
            ops.unchecked_keep = true;
            let _others = others(&root, OTHERS);
            Root::fail_links_for_test(Some(error));
            for (first, files) in [(0, 9), (9, 12)] {
                let mut puts = puts(first + files).split_off(first);
                puts.iter_mut().for_each(|put| put.condition = condition);
                let results = write(&mut ops, puts);
                assert!(results.iter().all(Result::is_ok), "{error}: {results:?}");
                // It is not tried a second time.
                assert_eq!(published(tree.path()), (names(first + files), 1));
            }
        }
    }

    #[test]
    fn files_that_fail_leave_nothing_in_the_way_of_the_others() {
        let tree = crate::test_support::tempdir().unwrap();
        let (mut ops, root) = receiver(tree.path());
        let _others = others(&root, OTHERS);
        let mut puts = puts(10);
        // No file can have this time.
        puts[6].meta.mtime_nsec = 2_000_000_000;
        // A directory is in the way of this one.
        fs::create_dir(tree.path().join("many/12")).unwrap();
        let results = write(&mut ops, puts);
        for (index, result) in results.iter().enumerate() {
            assert_eq!(result.is_err(), [2, 6].contains(&index), "{result:?}");
        }
        fs::remove_dir(tree.path().join("many/12")).unwrap();
        // The one that could be written is still there, for its next attempt.
        let stages = fs::read_dir(tree.path().join("many")).unwrap().flatten();
        for stage in stages.filter(|entry| is_partial_name(&entry.file_name())) {
            assert!(stage.file_type().unwrap().is_file());
            fs::remove_file(stage.path()).unwrap();
        }
        let mut others = names(10);
        others.retain(|name| !["12", "16"].contains(&name.as_str()));
        assert_eq!(published(tree.path()), (others, 1));
    }

    #[test]
    fn a_copy_that_keeps_files_can_link_those_it_staged_apart() {
        let tree = crate::test_support::tempdir().unwrap();
        let (mut ops, root) = receiver(tree.path());
        ops.keep_links_to_own_files();
        let _others = others(&root, OTHERS);
        let results = write(&mut ops, puts(9));
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(CREATED.get(), 1);
        for name in names(9) {
            let path = tree.path().join("many").join(name);
            let file = fs::metadata(&path).unwrap();
            let owned = ops.owned.as_ref().unwrap();
            owned.require_link((file.dev(), file.ino()), &path).unwrap();
        }
    }

    #[test]
    fn new_files_of_a_directory_with_a_default_access_list_are_staged_beside_their_names() {
        let tree = crate::test_support::tempdir().unwrap();
        let (mut ops, root) = receiver(tree.path());
        let entries = [(0x01, 7, !0), (0x04, 5, !0), (0x20, 0, !0)];
        let (many, acl) = (tree.path().join("many"), posix_acl(&entries));
        if !set_acl_or_skip(&many, c"system.posix_acl_default", &acl) {
            return;
        }
        let _others = others(&root, OTHERS);
        let results = write(&mut ops, puts(9));
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(fs::read_dir(many).unwrap().count(), 9);
        // Other directories can still have one beside their files.
        assert_eq!((CREATED.get(), gave_up()), (0, false));
    }
}
