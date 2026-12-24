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
//! The directory lies in the one that the files are for, so that they
//! inherit what they would there. It is for this account alone, and is held
//! open, so that no other can take its place. It goes with the end of the
//! run, also when the receiver is to stop (`sidecars::Apart`). What a killed
//! receiver leaves is for `clean-partials`.
use super::*;
use crate::rooted::{PrivateDirectory, RootIdentity};
use std::collections::BTreeMap;
use std::time::Duration;

/// Fewer files than this are not worth creating and removing a directory.
const LEAST: usize = 8;

/// Two or three runs hardly wait for each other: while one writes its files,
/// others change the directory.
const OTHERS: usize = 3;

/// This many runs may do so at a time in this process. It is enough for
/// several directories. More would ask more at once of a server than some
/// can do, which then takes longer for everything.
const MOST: usize = 16;

/// A directory: the root's identity and the path from there.
type Directory = (u64, u64, Vec<u8>);

/// The runs under way on network filesystems, by the directory they change.
static RUNS: Mutex<BTreeMap<Directory, usize>> = Mutex::new(BTreeMap::new());

/// A run of changes to one directory, which others count while it goes on.
pub(super) struct Run {
    directory: Option<Directory>,
    /// How many others there were when it began.
    others: usize,
}

impl Run {
    pub(super) fn begin(root: &Root, first: &RelativePath) -> Self {
        let parent = first.leaf().ok().filter(|_| root.on_network_file_system());
        let directory = parent.map(|(parent, _)| {
            let RootIdentity { dev, ino } = root.identity();
            (dev, ino, parent.to_vec())
        });
        let others = directory.clone().map_or(0, |directory| {
            let mut runs = RUNS.lock().unwrap();
            let count = runs.entry(directory).or_default();
            *count += 1;
            *count - 1
        });
        Self { directory, others }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(directory) = self.directory.take() {
            let mut runs = RUNS.lock().unwrap();
            if let std::collections::btree_map::Entry::Occupied(mut count) = runs.entry(directory) {
                *count.get_mut() -= 1;
                if *count.get() == 0 {
                    count.remove();
                }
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
    directory: PrivateDirectory,
    path: Vec<u8>,
    label: PathBuf,
    /// What the names in it end with.
    suffix: String,
    _apart: sidecars::Apart<'static>,
}

impl OwnDirectory {
    /// Create one beside `target`.
    fn create(target: &RootedTarget, apart: sidecars::Apart<'static>) -> Result<Self> {
        let mut random = [0; 10];
        getrandom::fill(&mut random).context("name a temporary directory")?;
        // A partial name without any of a file's (`is_stage_directory_name`).
        let suffix = format!("{PARTIAL_MARKER}{}", base32(&random));
        let path = match target.relative.leaf()?.0 {
            [] => suffix.clone().into_bytes(),
            parent => [parent, suffix.as_bytes()].join(&b'/'),
        };
        let directory = (target.root).create_private_directory(&RelativePath::new(&path)?)?;
        #[cfg(test)]
        CREATED.set(CREATED.get() + 1);
        Ok(Self {
            directory,
            path,
            label: target.label.with_file_name(&suffix),
            suffix,
            _apart: apart,
        })
    }

    /// What the `index`th file of a request is called in it.
    fn name(&self, index: usize) -> String {
        format!(".{index}{}", self.suffix)
    }

    fn remove_file(&self, index: usize) {
        // Whatever stays keeps the directory from going, which is reported.
        let _ = self.directory.remove_file(self.name(index).as_bytes());
    }
}

impl Drop for OwnDirectory {
    fn drop(&mut self) {
        // A FUSE filesystem can still be closing a file. Otherwise somebody
        // else has put something there, or has one of the files open.
        for wait in [0, 10, 50, 200, 1000] {
            std::thread::sleep(Duration::from_millis(wait));
            match self.directory.remove() {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {}
                _ => return,
            }
        }
        crate::output::diagnostic!(
            "syq: could not remove the temporary directory {}; remove it with syq clean-partials",
            crate::output::display_name(self.label.as_os_str().as_bytes())
        );
    }
}

impl FsOps {
    /// Put the new files of `run`, which all are for one directory, by way of
    /// a directory of their own, if that spares time. Return those that are
    /// still to be put.
    pub(super) fn put_run_apart(
        &mut self,
        puts: &[SmallPut],
        run: Vec<(usize, RootedTarget)>,
        under_way: &Run,
        results: &mut [SmallOutcome],
    ) -> Vec<(usize, RootedTarget)> {
        let is_new = |put: &SmallPut| {
            let condition = put.condition;
            !put.replaces
                && put.expected_hash.is_none()
                && matches!(condition, TargetCondition::Any | TargetCondition::Absent)
        };
        let worth_it = run.len() >= LEAST
            && under_way.others >= OTHERS
            && !self.stages_beside
            && !self.restricted_destination()
            && run.iter().all(|&(index, _)| is_new(&puts[index]));
        let Some((_, first)) = run.first().filter(|_| worth_it) else {
            return run;
        };
        let Some(apart) = sidecars::begin_apart(MOST) else {
            return run;
        };
        let (root, path) = (first.root.clone(), first.relative.clone());
        let created = if root.stages_apart() {
            OwnDirectory::create(first, apart)
        } else {
            Err(anyhow!("not on this filesystem"))
        };
        let own = match created {
            Ok(own) => own,
            Err(error) => {
                self.stage_beside(&format!("{error:#}"));
                return run;
            }
        };
        for (_, target) in &run {
            self.uncache_rooted(&root, &target.relative);
        }
        let (this, own) = (&*self, &own);
        let Some(pool) = this.small_writer_pool() else {
            return run;
        };
        let writing = this
            .operation
            .span(crate::transfer_observations::Stage::DestinationWrite);
        let bytes = AtomicU64::new(0);
        let staged = map_writes(Some(pool), run, |(index, target)| {
            let (target, staged) = this.stage_apart(own, index, &puts[index], target, &bytes);
            (index, target, staged)
        });
        writing.bytes(bytes.into_inner());
        drop(writing);
        // As it is now, like for any publication.
        let siblings = root.sibling_directory(&path).ok();
        let mut clock = TurnClock(Some((Instant::now(), Default::default())));
        let (mut linked, mut left) = (0, Vec::new());
        pool.in_place_scope(|scope| {
            let _turn = root.mutation_turn(&path).ok();
            clock.lap(|turns| &mut turns.waited);
            for (index, target, staged) in staged {
                let siblings = siblings.as_ref().filter(|_| !sidecars::stopping());
                let is_linked = staged
                    .as_ref()
                    .zip(siblings)
                    .is_some_and(|(staged, siblings)| {
                        let (_, leaf) = target.relative.leaf().expect("the name of a file");
                        siblings.link(leaf, &staged.0).is_ok()
                    });
                match &staged {
                    Some((_, created)) if is_linked => {
                        linked += 1;
                        results[index] = Ok(known_identity(created, puts[index].flags));
                    }
                    _ => left.push((index, target)),
                }
                // Others wait for this turn, but nobody for the run's own
                // directory.
                if let Some((handle, _)) = staged {
                    scope.spawn(move |_| {
                        // An NFS client keeps a removed file that is in use,
                        // under another name.
                        drop(handle);
                        own.remove_file(index);
                    });
                }
            }
            clock.lap(|turns| &mut turns.held);
        });
        if let Some((_, turns)) = &mut clock.0 {
            turns.apart = linked > 0;
        }
        self.note_turns(clock);
        if linked == 0 {
            // Hardly because all names were taken.
            self.stage_beside("no hard link was possible");
        }
        left
    }

    /// Give up on directories for runs, rather than try again each time.
    fn stage_beside(&mut self, why: &str) {
        self.stages_beside = true;
        if crate::output::debug() {
            crate::output::diagnostic!("syq: staging all new files beside their names: {why}");
        }
    }

    /// Write a new file with all its metadata in `own` and close it, as a
    /// server may allow only a few open files. Return a handle that keeps it
    /// open nowhere (`path_handle`), and its metadata from its creation.
    fn stage_apart(
        &self,
        own: &OwnDirectory,
        index: usize,
        put: &SmallPut,
        target: RootedTarget,
        bytes: &AtomicU64,
    ) -> (RootedTarget, Option<(File, fs::Metadata)>) {
        let name = own.name(index);
        let create = || {
            if sidecars::stopping() {
                bail!("the receiver is stopping");
            }
            let partial = RelativePath::new(&[&own.path, name.as_bytes()].join(&b'/'))?;
            let mode = staged_file_mode(&put.meta, put.flags);
            Ok((partial, own.directory.create_file(name.as_bytes(), mode)?))
        };
        let Ok((partial, (file, created))) = create() else {
            own.remove_file(index);
            return (target, None);
        };
        let stage = SmallStage {
            target,
            partial,
            label: own.label.join(name),
            file,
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
            let _others = others(&root, count);
            let (results, told) = write_and_tell(&mut ops, puts(files));
            assert!(results.iter().all(Result::is_ok), "{results:?}");
            assert_eq!(published(tree.path()), (names(files), apart));
            assert_eq!(told, apart == 1);
            assert!(!ops.stages_beside);
        }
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
        // The server has no hard links.
        root.assume_profile_for_test(Profile {
            hard_links: false,
            ..Profile::LOCAL
        });
        assert!(!ops.stages_beside);
        write(&mut ops, puts(12));
        assert_eq!(published(tree.path()), (names(12), 0));
        assert!(ops.stages_beside);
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
            assert!(!ops.stages_beside);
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
    fn a_directory_that_is_not_empty_yet_goes_a_little_later() {
        let tree = crate::test_support::tempdir().unwrap();
        let (_ops, root) = receiver(tree.path());
        let target = RootedTarget {
            root,
            relative: RelativePath::new(b"many/10").unwrap(),
            label: tree.path().join("many/10"),
            create_missing_parents: false,
        };
        let own = OwnDirectory::create(&target, sidecars::begin_apart(1).unwrap()).unwrap();
        let path = tree.path().join("many").join(&own.suffix);
        // As if a file that was removed there were still open.
        let hidden = path.join(".fuse_hidden");
        fs::write(&hidden, b"").unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(20));
                fs::remove_file(&hidden).unwrap();
            });
            drop(own);
        });
        assert!(!path.exists());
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
        assert_eq!(CREATED.get(), 0);
    }
}
