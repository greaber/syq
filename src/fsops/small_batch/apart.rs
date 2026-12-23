//! A directory of its own for the temporary files of a run.
//!
//! Changes to one directory are made one after another, and on a network
//! filesystem each of them waits a round trip. A new file that is staged
//! beside its name takes at least two: one to create it and one to rename
//! it. So while enough others change the directory, a run creates its files
//! in a directory of its own, where nobody else waits, and gives them their
//! names by hard links. A rename would do as well, but Linux lets only one
//! rename between directories go on in a whole filesystem.
//!
//! The directory lies in the one that the files are for, so that they
//! inherit what they would there. It is private to this account and goes
//! with the end of the run. A sweep removes it as it does stages
//! (`sidecars`), and `clean-partials` what a killed receiver leaves.
use super::*;
use std::time::Duration;

/// Fewer files than this are not worth creating and removing a directory.
const LEAST: usize = 8;

/// Two or three runs hardly wait for each other: while one writes its files,
/// others change the directory.
const OTHERS: usize = 3;

/// Where a run stages its files: beside their names or in a directory of its
/// own.
pub(super) struct Site {
    visit: Option<crate::rooted::DirectoryVisit>,
    may_move: bool,
    own: Option<OwnDirectory>,
    /// Held while files are staged in `own`, and until those are published.
    apart: Option<Admission>,
    /// Since when files are staged where they are now, and how many were.
    since: Option<Instant>,
    files: usize,
    /// When the last one was begun.
    last: Option<Instant>,
}

impl Site {
    /// For a run that can move to a directory of its own if it `may_move`.
    pub(super) fn new(root: &Root, directory: &RelativePath, may_move: bool) -> Self {
        let network = root.on_network_file_system();
        Self {
            visit: network
                .then(|| root.visit_directory(directory).ok())
                .flatten(),
            may_move,
            own: None,
            apart: None,
            since: None,
            files: 0,
            last: None,
        }
    }

    /// Decide where to stage `target`, with `left` files to go, and return
    /// whether that is another place than before. If so, the caller takes the
    /// turn it needs there and calls `begin`.
    pub(super) fn choose(&mut self, target: &RootedTarget, left: usize) -> bool {
        let was_apart = self.is_apart();
        let others = self.visit.as_ref().map_or(0, |visit| visit.others());
        if was_apart {
            if self.files == LEAST && !self.may_go_on() {
                self.apart = None;
            }
        } else if self.may_move && left >= LEAST && others >= OTHERS {
            if let Some(admission) = Admission::new() {
                // If that fails, the files are staged beside their names.
                self.may_move = false;
                self.own = OwnDirectory::create(target).ok();
                self.apart = self.own.is_some().then_some(admission);
            }
        }
        self.since.is_none() || self.is_apart() != was_apart
    }

    pub(super) fn begin(&mut self) {
        (self.since, self.files, self.last) = (Some(Instant::now()), 0, None);
    }

    /// Count a file that is about to be staged, and return the run's own
    /// directory if it goes there.
    pub(super) fn count(&mut self) -> Option<&OwnDirectory> {
        self.files += 1;
        if self.visit.is_some() {
            let now = Instant::now();
            if let Some(last) = self.last.replace(now) {
                Pace::with(|pace, _| pace.note_first(now - last));
            }
        }
        self.own.as_ref().filter(|_| self.apart.is_some())
    }

    pub(super) fn is_apart(&self) -> bool {
        self.apart.is_some()
    }

    /// Whether some files of the run can be in a directory of its own.
    pub(super) fn has_own_directory(&self) -> bool {
        self.own.is_some()
    }

    /// Whether the server copes with this run apart, too, by how long its
    /// last files took.
    fn may_go_on(&mut self) -> bool {
        let Some(since) = self.since else {
            return true;
        };
        let each = since.elapsed() / self.files as u32;
        self.begin();
        Pace::with(|pace, now| {
            pace.note(each, since, now);
            pace.running <= pace.most
        })
    }
}

/// How many runs may stage apart at a time in this process. They ask more of
/// a server at once, which pays only while it can do more. As on a network,
/// they begin with a few. Whoever finds the server about as fast as at first
/// makes room for another, and there are fewer once somebody finds it slower.
struct Pace {
    /// How long the first files took to create, and how many those were. Few
    /// runs were under way then, so that this shows what the server can do.
    first: (Duration, u32),
    most: usize,
    running: usize,
    began: Instant,
    /// What was found out since before this no longer counts.
    reduced: Instant,
    /// After even one was too many, the next waits until then.
    again: Instant,
}

static PACE: Mutex<Option<Pace>> = Mutex::new(None);

impl Pace {
    /// This many files are the first ones. Fewer say little about a server
    /// whose requests take different times.
    const FIRST: u32 = 16;
    /// So many times as long is slower.
    const SLOWER: f64 = 1.5;

    fn new(now: Instant) -> Self {
        Self {
            first: (Duration::ZERO, 0),
            most: 8,
            running: 0,
            began: now,
            reduced: now,
            again: now,
        }
    }

    fn with<T>(change: impl FnOnce(&mut Self, Instant) -> T) -> T {
        let now = Instant::now();
        let pace = PACE.lock();
        let mut pace = pace.unwrap_or_else(std::sync::PoisonError::into_inner);
        change(pace.get_or_insert_with(|| Self::new(now)), now)
    }

    fn note_first(&mut self, took: Duration) {
        if self.first.1 < Self::FIRST {
            self.first.0 += took;
            self.first.1 += 1;
        }
    }

    fn admits(&self, now: Instant) -> bool {
        self.running < self.most.max(1) && now >= self.again
    }

    /// Creating files apart since then took so long each.
    fn note(&mut self, each: Duration, since: Instant, now: Instant) {
        if since < self.reduced {
            return;
        }
        let usual = self.first.0.as_secs_f64() / f64::from(self.first.1);
        let slower = each.as_secs_f64() / usual;
        if slower > Self::SLOWER {
            // What a server cannot do at once waits, so that the time grows
            // with their number.
            self.reduced = now;
            self.most = (self.most as f64 * Self::SLOWER / slower) as usize;
            if self.most == 0 {
                // Try one again when the copy is twice as old.
                self.again = now + now.duration_since(self.began);
            }
        } else {
            self.most = self.most.max(1) + 1;
        }
    }
}

/// One of the runs that `Pace` counts.
struct Admission;

impl Admission {
    fn new() -> Option<Self> {
        Pace::with(|pace, now| {
            pace.admits(now).then(|| {
                pace.running += 1;
                Self
            })
        })
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        Pace::with(|pace, _| pace.running -= 1);
    }
}

#[cfg(test)]
thread_local! {
    /// The directories that runs on this thread have had for themselves, and
    /// the files that they have staged there.
    static CREATED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static STAGED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) struct OwnDirectory {
    root: Arc<Root>,
    path: RelativePath,
    label: PathBuf,
    identity: (u64, u64),
}

impl OwnDirectory {
    /// Create one beside `target`.
    fn create(target: &RootedTarget) -> Result<Self> {
        let mut random = [0; 10];
        getrandom::fill(&mut random).context("name a temporary directory")?;
        // A partial name without any of the file's (`is_partial_name`).
        let name = format!("{PARTIAL_MARKER}{}", base32(&random));
        let path = match target.relative.leaf()?.0 {
            [] => RelativePath::new(name.as_bytes())?,
            parents => RelativePath::new(&[parents, name.as_bytes()].join(&b'/'))?,
        };
        let root = target.root.clone();
        let parent = root.resolve_parent(&path)?;
        // Files in this directory may not get the same through another one.
        if crate::inode_metadata::passes_on_acl(parent.directory())? {
            bail!("new files inherit an access list");
        }
        let creation = sidecars::begin()?;
        parent.create_directory(0o700)?;
        let created = parent.metadata().inspect_err(|_| {
            let _ = parent.remove_directory();
        })?;
        drop(parent);
        let identity = (created.dev, created.ino);
        creation.register(&root, &path, identity, Sidecar::Directory);
        #[cfg(test)]
        CREATED.set(CREATED.get() + 1);
        Ok(Self {
            root,
            path,
            label: target.label.with_file_name(name),
            identity,
        })
    }

    /// The name in it whose stage is to become `target`.
    fn inside(&self, target: &RootedTarget) -> Result<RootedTarget> {
        let (_, leaf) = target.relative.leaf()?;
        Ok(RootedTarget {
            root: self.root.clone(),
            relative: RelativePath::new(&[&self.path.to_bytes()[..], leaf].join(&b'/'))?,
            label: self.label.join(OsStr::from_bytes(leaf)),
            create_missing_parents: false,
        })
    }
}

impl Drop for OwnDirectory {
    /// Remove it, now that its stages are gone. If it still holds something,
    /// it stays registered and is tried again when the copy ends.
    fn drop(&mut self) {
        if self.root.remove_directory(&self.path).is_ok() {
            sidecars::forget(self.identity);
        }
    }
}

impl FsOps {
    /// Whether the files of a run can be staged apart from their names. A
    /// process that is not `sidecars::tracked` could leave the directory
    /// behind when it is interrupted.
    pub(super) fn may_stage_apart(
        &self,
        root: &Root,
        puts: &[SmallPut],
        run: &[(usize, RootedTarget)],
    ) -> bool {
        let is_new = |put: &SmallPut| {
            let condition = matches!(
                put.condition,
                TargetCondition::Any | TargetCondition::Absent
            );
            condition && !put.replaces
        };
        root.stages_apart()
            && !self.links_refused
            && !self.restricted_destination()
            && sidecars::tracked()
            && run.iter().all(|&(index, _)| is_new(&puts[index]))
    }

    /// The stage in `own` of a new file, which is to become `target`.
    pub(super) fn create_stage_apart(
        &mut self,
        put: &SmallPut,
        own: &OwnDirectory,
        target: RootedTarget,
        mode: u32,
    ) -> Result<SmallStage> {
        self.uncache_rooted(&target.root, &target.relative);
        let policy = written_stage(put, StagePolicy::new(Sidecar::Apart).mode(mode));
        let copy_id = stage_copy_id(put)?;
        let stage = self.open_stage(&own.inside(&target)?, &copy_id, policy.new_contents_only())?;
        let created = stage.metadata()?;
        #[cfg(test)]
        STAGED.set(STAGED.get() + 1);
        Ok(SmallStage {
            target,
            partial: stage.relative,
            label: stage.label,
            file: stage.file,
            cloned: false,
            apart: true,
            created,
            replaced: None,
        })
    }

    /// Link a stage in a directory of its own to its name. If that fails,
    /// `SmallStage::publish` finds out why.
    pub(super) fn link_stage(
        &self,
        stage: &SmallStage,
        siblings: &crate::rooted::SiblingDirectory<'_>,
    ) -> Option<PublishedStage> {
        let (root, target) = (&stage.target.root, &stage.target.relative);
        let link = root.link_staged(siblings, &stage.partial, target, &stage.file)?;
        if let Some(owned) = &self.owned {
            owned.record(&stage.created);
        }
        let identity = (stage.created.dev(), stage.created.ino());
        Some(PublishedStage::linked_apart(root, link, identity))
    }
}

#[cfg(all(test, target_os = "linux"))]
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
            expected_hash: None,
        }
    }

    /// A receiver on what counts as a network filesystem, with a directory
    /// `many`.
    fn receiver(tree: &Path) -> (FsOps, Arc<Root>) {
        sidecars::track();
        fs::create_dir(tree.join("many")).unwrap();
        let mut ops = FsOps::new();
        ops.install_destination(File::open(tree).unwrap(), b"logical")
            .unwrap();
        let root = ops.destination_root.clone().unwrap();
        root.assume_network_file_system_for_test();
        (ops, root)
    }

    fn visits(root: &Root, count: usize) -> Vec<crate::rooted::DirectoryVisit> {
        let name = RelativePath::new(b"many/name").unwrap();
        (0..count)
            .map(|_| root.visit_directory(&name).unwrap())
            .collect()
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
        match ops.handle(&Request::PutSmallBatch(puts)) {
            Response::AppliedInTurns(results, _) => results,
            other => panic!("unexpected {other:?}"),
        }
    }

    fn names(files: usize) -> Vec<String> {
        (10..10 + files).map(|n| n.to_string()).collect()
    }

    fn puts(files: usize) -> Vec<SmallPut> {
        let names = names(files).into_iter();
        names.map(|name| put(&format!("many/{name}"))).collect()
    }

    #[test]
    fn a_run_stages_apart_while_enough_others_change_its_directory() {
        for (others, files, apart) in [(3, 20, 1), (6, 8, 1), (2, 20, 0), (3, 7, 0)] {
            let tree = crate::test_support::tempdir().unwrap();
            let (mut ops, root) = receiver(tree.path());
            CREATED.set(0);
            let _others = visits(&root, others);
            let results = write(&mut ops, puts(files));
            assert!(results.iter().all(Result::is_ok), "{results:?}");
            assert_eq!(published(tree.path()), (names(files), apart));
            assert!(!ops.links_refused);
        }
    }

    #[test]
    fn a_run_goes_back_to_its_directory_if_the_server_is_too_slow_for_it() {
        for (first, apart) in [
            (Duration::from_nanos(1), LEAST),
            (Duration::from_secs(60), 30),
        ] {
            let tree = crate::test_support::tempdir().unwrap();
            let (mut ops, root) = receiver(tree.path());
            CREATED.set(0);
            STAGED.set(0);
            Pace::with(|pace, now| {
                *pace = Pace::new(now);
                (0..Pace::FIRST).for_each(|_| pace.note_first(first));
            });
            let _others = visits(&root, OTHERS);
            let results = write(&mut ops, puts(30));
            assert!(results.iter().all(Result::is_ok), "{results:?}");
            assert_eq!(published(tree.path()), (names(30), 1));
            assert_eq!(STAGED.get(), apart, "{first:?}");
            Pace::with(|pace, _| assert_eq!(pace.running, 0));
        }
    }

    #[test]
    fn only_new_files_of_an_ordinary_copy_are_staged_apart() {
        let tree = crate::test_support::tempdir().unwrap();
        let (mut ops, root) = receiver(tree.path());
        CREATED.set(0);
        let _others = visits(&root, OTHERS);
        for (replaces, condition) in [
            (true, TargetCondition::Any),
            (false, TargetCondition::Matches { dev: 1, ino: 1 }),
        ] {
            let mut puts = puts(12);
            (puts[11].replaces, puts[11].condition) = (replaces, condition);
            let results = write(&mut ops, puts);
            assert!(results.iter().all(Result::is_ok), "{results:?}");
        }
        // The server has no hard links.
        root.assume_profile_for_test(Profile {
            hard_links: false,
            ..Profile::LOCAL
        });
        write(&mut ops, puts(12));
        assert_eq!(published(tree.path()), (names(12), 0));
    }

    #[test]
    fn a_name_taken_meanwhile_is_replaced_or_kept_as_the_copy_says() {
        for (condition, contents) in [
            (TargetCondition::Any, "many/14"),
            (TargetCondition::Absent, "taken"),
        ] {
            let tree = crate::test_support::tempdir().unwrap();
            let (mut ops, root) = receiver(tree.path());
            CREATED.set(0);
            let _others = visits(&root, OTHERS);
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
            // Nothing is left of the stages and their directory.
            assert_eq!(fs::read_dir(tree.path().join("many")).unwrap().count(), 9);
        }
    }

    #[test]
    fn files_are_renamed_where_a_link_fails_and_no_more_are_staged_apart() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                Root::fail_links_for_test(None);
            }
        }
        for error in [libc::EPERM, libc::EOPNOTSUPP, libc::EACCES] {
            let tree = crate::test_support::tempdir().unwrap();
            let (mut ops, root) = receiver(tree.path());
            CREATED.set(0);
            let _others = visits(&root, OTHERS);
            let _reset = Reset;
            Root::fail_links_for_test(Some(error));
            for files in [9, 12] {
                let results = write(&mut ops, puts(files));
                assert!(results.iter().all(Result::is_ok), "{error}: {results:?}");
                assert_eq!(published(tree.path()).1, 1, "{error}");
            }
            assert_eq!(published(tree.path()).0, names(12));
        }
    }

    #[test]
    fn files_that_fail_leave_nothing_in_the_way_of_the_others() {
        let tree = crate::test_support::tempdir().unwrap();
        let (mut ops, root) = receiver(tree.path());
        CREATED.set(0);
        let _others = visits(&root, OTHERS);
        let mut puts = puts(10);
        let algorithm = crate::hashing::HashAlgorithm::Sha256;
        let wrong = Digest::from_hash(algorithm, &algorithm.hash(b"something else"));
        puts[3].expected_hash = Some(crate::hashing::ExpectedHashes::Single(wrong));
        // No file can have this time.
        puts[6].meta.mtime_nsec = 2_000_000_000;
        let results = write(&mut ops, puts);
        for (index, result) in results.iter().enumerate() {
            assert_eq!(result.is_err(), [3, 6].contains(&index), "{result:?}");
        }
        let mut others = names(10);
        others.retain(|name| !["13", "16"].contains(&name.as_str()));
        assert_eq!(published(tree.path()), (others, 1));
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
        CREATED.set(0);
        let _others = visits(&root, OTHERS);
        let results = write(&mut ops, puts(9));
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(fs::read_dir(many).unwrap().count(), 9);
        assert_eq!(CREATED.get(), 0);
    }

    #[test]
    fn as_many_runs_stage_apart_as_the_server_can_serve() {
        let began = Instant::now();
        let at = |seconds: u64| began + Duration::from_secs(seconds);
        let millis = Duration::from_millis;
        let mut pace = Pace::new(began);
        // One of the first files took long, as if the server had paused.
        for took in [1, 1, 1, 33].iter().cycle().take(20) {
            pace.note_first(millis(*took));
        }
        assert_eq!(pace.first, (millis(144), 16));
        let begins = pace.most;
        assert!(pace.admits(at(1)));
        // As fast as at first: there may be more.
        pace.note(millis(9), at(1), at(2));
        pace.note(millis(13), at(1), at(2));
        assert_eq!(pace.most, begins + 2);
        // Four times as long: fewer than half are not too many.
        pace.note(millis(36), at(2), at(3));
        assert_eq!(pace.most, 3);
        // Others that began before that found out the same.
        pace.note(millis(36), at(2), at(4));
        assert_eq!(pace.most, 3);
        pace.running = 3;
        assert!(!pace.admits(at(4)));
        // Even one is too many. Another tries when the copy is twice as old.
        pace.note(millis(90), at(4), at(5));
        pace.running = 0;
        assert_eq!(pace.most, 0);
        assert!(!pace.admits(at(9)) && pace.admits(at(10)));
        pace.running = 1;
        assert!(!pace.admits(at(10)));
        pace.note(millis(9), at(10), at(11));
        assert!(pace.admits(at(11)));
    }
}
