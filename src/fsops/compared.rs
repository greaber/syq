//! The receiver's part of `tree_digest`: which directories of the destination hold
//! just what the sender has read in its source.

use super::*;
use crate::tree_digest::{Digester, GroupDigester};

/// Entries of one directory that are looked at together.
const TOGETHER: usize = crate::scan::BATCH;
/// Groups are read at the same time, so only a directory with more entries than most
/// groups is shared between threads.
const WIDE: usize = 1024;

impl FsOps {
    /// Whether the directories of each group are the same. After the time in `most`, the
    /// rest counts as different, as the sender then finds out sooner by its lookups. What
    /// the filesystem is doing by then is not interrupted. Nothing is kept of what is
    /// read, and of each group hardly more is listed than it has in the source.
    pub(super) fn compare_directories(
        &self,
        groups: &[DirectoryGroup],
        rule: CompareRule,
        most: Duration,
    ) -> Result<Vec<ComparedGroup>> {
        #[cfg(debug_assertions)]
        record_test_event(
            "SYQ_TEST_DESTINATION_LOOKUPS",
            format_args!("compare {}", groups.len()),
        )?;
        let root = self
            .destination_root
            .clone()
            .context("no destination is selected whose directories could be compared")?;
        let began = Instant::now();
        let is_late = || began.elapsed() > most;
        let itself = RelativePath::new(b"")?;
        let account = match rule.tells_owner {
            true => self.account_at(&root.open_directory(&itself)?),
            false => None,
        };
        let how = (rule, account.as_ref());
        let compare = |group: &DirectoryGroup| {
            compare_group(&root, group, how, &is_late).unwrap_or(ComparedGroup::Differs)
        };
        let lookups = Parallelism::PoolForLookups;
        Ok(parallel_map_init_in(
            lookups,
            2,
            groups,
            || (),
            |_, group| compare(group),
        ))
    }
}

/// An error, too, means that the sender has to look at what is there. `account` is
/// this one if it is an ordinary one where `root` is.
fn compare_group(
    root: &Root,
    group: &DirectoryGroup,
    (rule, account): (CompareRule, Option<&OrdinaryAccount>),
    is_late: &(dyn Fn() -> bool + Sync),
) -> Result<ComparedGroup> {
    let in_time = || {
        anyhow::ensure!(!is_late(), "it takes too long");
        Ok(())
    };
    let mut digests = GroupDigester::default();
    // The user and group of everything, as long as they are the same and it belongs to
    // the account. The copy may replace a file with other names.
    let mut owner = None;
    let mut one_owner = account.is_some();
    let mut belongs = |entry: &Entry| {
        let found = (entry.uid, entry.gid);
        one_owner &= account.is_some_and(|account| account.uid == entry.uid)
            && entry.dev == root.identity().dev
            && (entry.kind == Kind::Dir || entry.nlink == 1)
            && *owner.get_or_insert(found) == found;
    };
    let mut left = group.entries as usize;
    for path in &group.directories {
        in_time()?;
        let relative = RelativePath::new(path)?;
        let seen = root.metadata(&relative)?;
        // As for the lookups of `plan_batch`.
        if !seen.is_dir() || seen.mode & 0o700 != 0o700 {
            return Ok(ComparedGroup::Differs);
        }
        let file = root.open_directory_verified(&relative, seen)?;
        let listing = root.start_listing(&file, left.saturating_add(1))?;
        if listing.count() > left || !listing.is_finished() {
            return Ok(ComparedGroup::Differs);
        }
        in_time()?;
        let names = crate::scan::sorted_directory_entries(root.finish_listing(listing)?);
        left -= names.len();
        let directory = entry_from_root_metadata(Vec::new(), seen, Kind::Dir, None);
        belongs(&directory);
        let mut digester = Digester::new(rule, &directory);
        for names in names.chunks(TOGETHER) {
            let found = parallel_map_from(WIDE, names, |listed| {
                in_time()?;
                let seen = match listed.metadata() {
                    Some(seen) => seen,
                    None => root.metadata_in_directory(&file, &listed.name)?,
                };
                rooted_entry_in_directory(root, &file, &listed.name, Vec::new(), seen, true)
            });
            for (listed, entry) in names.iter().zip(found) {
                let entry = entry?;
                if !digester.add(&listed.name, &entry) {
                    return Ok(ComparedGroup::Differs);
                }
                belongs(&entry);
            }
        }
        digests.add(digester.finish());
    }
    let found = digests.finish();
    // A new link would belong to a group of the account, or to that of its directory,
    // which it has already. So it can't get another one, either.
    let stays = |gid| {
        let cannot_set =
            |told| account.is_some_and(|account| account.can_make_none(flags::GROUP, told));
        let mut gids = group.gids.iter();
        group.gids.len() <= DirectoryGroup::MOST_GIDS
            && gids.all(|told| *told == gid || cannot_set(*told))
    };
    Ok(match owner.filter(|_| one_owner) {
        _ if found == group.digests => ComparedGroup::Same,
        Some((uid, gid)) if found.rest == group.digests.rest && stays(gid) => {
            ComparedGroup::SameButOwner { uid, gid }
        }
        _ => ComparedGroup::Differs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: CompareRule = CompareRule {
        file_flags: flags::MODE | flags::TIMES,
        link_flags: flags::MODE | flags::TIMES,
        directory_flags: flags::MODE | flags::TIMES,
        nanoseconds: false,
        tells_owner: true,
    };

    /// These directories as a sender that has just the same would tell them.
    fn group(root: &Path, directories: &[&str]) -> DirectoryGroup {
        group_as(RULE, root, directories, |_| {})
    }

    /// The same as a sender that has them with these changes.
    fn group_as(
        rule: CompareRule,
        root: &Path,
        directories: &[&str],
        change: fn(&mut Entry),
    ) -> DirectoryGroup {
        let lstat_entry = |path: &Path| {
            let mut entry = lstat_entry(Vec::new(), path).unwrap();
            change(&mut entry);
            entry
        };
        let mut digests = GroupDigester::default();
        let mut entries = 0;
        let mut gids = Vec::new();
        for directory in directories {
            let path = root.join(directory);
            let own = lstat_entry(&path);
            gids.push(own.gid);
            let mut digester = Digester::new(rule, &own);
            let names = fs::read_dir(&path).unwrap();
            let mut names: Vec<_> = names.map(|it| it.unwrap().file_name()).collect();
            names.sort();
            for name in names {
                let entry = lstat_entry(&path.join(&name));
                assert!(digester.add(name.as_bytes(), &entry));
                gids.push(entry.gid);
                entries += 1;
            }
            digests.add(digester.finish());
        }
        gids.sort_unstable();
        gids.dedup();
        DirectoryGroup {
            directories: directories
                .iter()
                .map(|it| join(&path_bytes(root), it.as_bytes()))
                .collect(),
            entries,
            digests: digests.finish(),
            gids,
        }
    }

    /// Its answers, one letter for each group.
    fn compare(ops: &mut FsOps, groups: Vec<DirectoryGroup>, most: Duration) -> String {
        let request = Request::CompareDirectories {
            groups,
            rule: RULE,
            most,
        };
        let Response::DirectoriesCompared(groups) = ops.handle(&request) else {
            panic!("the directories were not compared");
        };
        let letter = |group: &ComparedGroup| match group {
            ComparedGroup::Same => 's',
            ComparedGroup::SameButOwner { .. } => 'o',
            ComparedGroup::Differs => 'd',
        };
        groups.iter().map(letter).collect()
    }

    const LONG: Duration = Duration::from_secs(60);

    fn fill(directory: &Path, files: usize) {
        fs::create_dir_all(directory).unwrap();
        for index in 0..files {
            fs::write(directory.join(format!("{index:05}")), b"").unwrap();
        }
    }

    #[test]
    fn a_group_is_the_same_only_if_all_of_it_is() {
        let temp = crate::test_support::tempdir().unwrap();
        let at = |path: &str| temp.path().join(path);
        for directory in ["", "a", "a/b", "c", "closed", "fifo", "late", "linked"] {
            fill(&at(directory), 2);
        }
        fill(&at("wide"), WIDE + TOGETHER + 5);
        fs::hard_link(at("linked/00000"), at("linked/other")).unwrap();
        std::os::unix::fs::symlink("nowhere", at("a/b/link")).unwrap();
        let mut ops = FsOps::rooted_for_test(temp.path());
        let all = |paths: &[&str]| group(temp.path(), paths);
        let told = vec![
            all(&[""]),
            all(&["a", "a/b", "c"]),
            all(&["linked"]),
            all(&["closed"]),
            all(&["fifo"]),
            all(&["late", "wide"]),
            all(&["wide"]),
        ];
        assert_eq!(compare(&mut ops, told.clone(), LONG), "sssssss");
        // The sender asks for the rest itself.
        let none = "d".repeat(told.len());
        assert_eq!(compare(&mut ops, told.clone(), Duration::ZERO), none);

        // Another entry, one that differs, none, and what cannot be compared.
        fill(&at("late"), 3);
        fs::write(at("a/b/00001"), b"larger").unwrap();
        fs::set_permissions(at("closed"), fs::Permissions::from_mode(0o077)).unwrap();
        fs::remove_dir_all(at("fifo")).unwrap();
        let fifo = CString::new(at("fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: the path lives until it returns.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        fs::remove_dir_all(at("linked")).unwrap();
        assert_eq!(compare(&mut ops, told, LONG), "ddddd".to_owned() + "ds");
        fs::set_permissions(at("closed"), fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn empty_directories_take_time_as_well() {
        let temp = crate::test_support::tempdir().unwrap();
        for directory in ["a", "b"] {
            fill(&temp.path().join(directory), 0);
        }
        let mut ops = FsOps::rooted_for_test(temp.path());
        let told = || vec![group(temp.path(), &["a", "b"])];
        assert_eq!(compare(&mut ops, told(), LONG), "s");
        assert_eq!(compare(&mut ops, told(), Duration::ZERO), "d");
    }

    /// What belongs to this account differs from a source of another one only by that,
    /// unless the account could change it, or a file has other names.
    #[test]
    fn a_group_tells_if_only_its_owners_differ() {
        let temp = crate::test_support::tempdir().unwrap();
        for directory in ["a", "a/b", "linked"] {
            fill(&temp.path().join(directory), 2);
        }
        std::os::unix::fs::symlink("nowhere", temp.path().join("a/link")).unwrap();
        let other = temp.path().join("other");
        fs::hard_link(temp.path().join("linked/00000"), other).unwrap();
        let own = temp.path().join("a").metadata().unwrap();
        let (uid, gid) = (own.uid(), own.gid());
        let root = Root::open(temp.path()).unwrap();
        let rule = |flags| CompareRule {
            file_flags: RULE.file_flags | flags,
            link_flags: RULE.link_flags | flags,
            directory_flags: RULE.directory_flags | flags,
            ..RULE
        };
        let tell = |flags, directories: &[&str], change| {
            let mut told = group_as(rule(flags), temp.path(), directories, change);
            // As a request has them by then.
            told.directories = directories.iter().map(|it| it.as_bytes().into()).collect();
            if flags & flags::GROUP == 0 {
                told.gids.clear();
            }
            told
        };
        let compare = |flags, told: &DirectoryGroup, account: &OrdinaryAccount| {
            compare_group(&root, told, (rule(flags), Some(account)), &|| false).unwrap()
        };
        let account = |uid, groups: Option<&[u32]>| OrdinaryAccount {
            uid,
            groups: groups.map(<[u32]>::to_vec),
        };
        type Change = fn(&mut Entry);
        let (none, another): (Change, Change) =
            (|_| {}, |it| (it.uid, it.gid) = (it.uid + 1, it.gid + 1));
        let mixed: Change = |it| it.gid += if it.kind == Kind::Symlink { 2 } else { 1 };
        let larger: Change = |it| (it.uid, it.size) = (it.uid + 1, it.size + 1);
        let (both, owner) = (flags::OWNER | flags::GROUP, flags::OWNER);
        // The account is in the group of the link after the change called `mixed`.
        let (ours, unknown) = (account(uid, Some(&[gid, gid + 2])), account(uid, None));
        let somebody = account(uid + 1, None);
        let differs = ComparedGroup::SameButOwner { uid, gid };
        for (flags, directories, change, account, expected) in [
            (both, &["a", "a/b"][..], none, &ours, ComparedGroup::Same),
            (both, &["a", "a/b"], another, &ours, differs),
            (both, &["a", "a/b"], mixed, &ours, ComparedGroup::Differs),
            (both, &["a/b"], mixed, &ours, differs),
            (both, &["a"], another, &unknown, ComparedGroup::Differs),
            (owner, &["a"], another, &unknown, differs),
            (owner, &["a"], larger, &ours, ComparedGroup::Differs),
            (owner, &["linked"], none, &ours, ComparedGroup::Same),
            (owner, &["linked"], another, &ours, ComparedGroup::Differs),
            (owner, &["a"], another, &somebody, ComparedGroup::Differs),
        ] {
            let found = compare(flags, &tell(flags, directories, change), account);
            assert_eq!(found, expected, "{flags} {directories:?} {account:?}");
        }
        // With more groups than that, the sender has not told all.
        let most = DirectoryGroup::MOST_GIDS;
        for (groups, expected) in [(most, differs), (most + 1, ComparedGroup::Differs)] {
            let mut told = tell(both, &["a"], another);
            told.gids = (gid + 3..).take(groups).collect();
            assert_eq!(compare(both, &told, &ours), expected, "{groups}");
        }
    }

    /// However much more a destination holds, no more is read than the source has.
    #[test]
    fn a_directory_with_many_others_is_not_read_to_its_end() {
        let temp = crate::test_support::tempdir().unwrap();
        fill(&temp.path().join("few"), 3);
        let root = Root::open(temp.path()).unwrap();
        let told = group(temp.path(), &["few"]);
        fill(&temp.path().join("few"), 20_000);
        let mut ops = FsOps::rooted_for_test(temp.path());
        assert_eq!(compare(&mut ops, vec![told], LONG), "d");
        let few = root.open_directory(&RelativePath::new(b"few").unwrap());
        let listing = root.start_listing(&few.unwrap(), 4).unwrap();
        assert!(
            !listing.is_finished() && listing.count() < 10_000,
            "{}",
            listing.count()
        );
    }

    #[test]
    fn nothing_is_compared_without_a_destination() {
        let temp = crate::test_support::tempdir().unwrap();
        fill(&temp.path().join("a"), 1);
        let told = group(temp.path(), &["a"]);
        let request = Request::CompareDirectories {
            groups: vec![told],
            rule: RULE,
            most: LONG,
        };
        let response = FsOps::new().handle(&request);
        assert!(
            matches!(response, Response::Err(_) | Response::EndpointError(_)),
            "{response:?}"
        );
    }
}
