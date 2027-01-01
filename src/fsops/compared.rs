//! The receiver's part of `tree_digest`: which directories of the destination hold
//! just what the sender has read in its source.

use super::*;
use crate::tree_digest::Digester;

/// The most entries of directories that differ that a copy is told of. That is one
/// batch of the planner, which would ask for the same. If more differs, so does
/// probably the rest, and the planner asks for what it comes to. It waits for the
/// replies before it begins, so more would hold it up.
const TOLD: usize = crate::scan::BATCH;
/// And the most that these take, with long names and link targets.
const TOLD_BYTES: usize = 1 << 20;
/// Entries that are compared before the next ones are read, about. So no more than
/// these are held.
const TOGETHER: usize = 4 * crate::scan::BATCH;
/// How many more entries than its source a directory can have to be read.
const OTHERS: usize = 1000;
/// Groups are read at the same time, so only a directory with more entries than most
/// groups is shared between threads.
const WIDE: usize = 1024;

struct Read {
    directories: Vec<ListedDirectory>,
    same: bool,
    linked: bool,
    devices: HashSet<u64>,
}

impl FsOps {
    pub(super) fn compare_directories(
        &mut self,
        groups: &[DirectoryGroup],
        rule: CompareRule,
    ) -> Result<ComparedGroups> {
        #[cfg(debug_assertions)]
        record_test_event(
            "SYQ_TEST_DESTINATION_LOOKUPS",
            format_args!("compare {}", groups.len()),
        )?;
        let root = self
            .destination_root
            .clone()
            .context("no destination is selected whose directories could be compared")?;
        let mut compared = ComparedGroups::default();
        let (told_entries, told_bytes) = self.compared_told;
        let (mut entries, mut bytes) = (TOLD - told_entries, TOLD_BYTES - told_bytes);
        let mut devices = HashSet::new();
        let mut rest = groups;
        while !rest.is_empty() {
            let mut held = 0;
            let together = rest.iter().take_while(|group| {
                let more = held < TOGETHER;
                held = held.saturating_add(group.entries as usize + group.directories.len());
                more
            });
            let (now, later) = rest.split_at(together.count());
            rest = later;
            let found = parallel_map_init_in(
                Parallelism::PoolForLookups,
                2,
                now,
                || (),
                |_, group| read_group(&root, group, rule).ok().flatten(),
            );
            for read in found {
                compared.groups.push(match read {
                    None => ComparedGroup::Unknown,
                    Some(read) => {
                        let listed = read.directories.iter();
                        let listed = listed.flat_map(|it| it.directory.iter().chain(&it.entries));
                        let (count, size) = listed.fold((0, 0), |(count, size), entry| {
                            (count + 1, size + entry.size_hint())
                        });
                        if read.same || count <= entries && size <= bytes {
                            compared.linked |= read.linked;
                            devices.extend(read.devices);
                        }
                        if read.same {
                            ComparedGroup::Same
                        } else if count <= entries && size <= bytes {
                            (entries, bytes) = (entries - count, bytes - size);
                            ComparedGroup::Differs(read.directories)
                        } else {
                            // What comes first is what the planner needs first.
                            (entries, bytes) = (0, 0);
                            ComparedGroup::Unknown
                        }
                    }
                });
            }
        }
        self.compared_told = (TOLD - entries, TOLD_BYTES - bytes);
        compared.devices = devices.into_iter().collect();
        compared.devices.sort_unstable();
        Ok(compared)
    }
}

/// Read these directories. None if something in them is for the planner to look at.
fn read_group(root: &Root, group: &DirectoryGroup, rule: CompareRule) -> Result<Option<Read>> {
    let mut digests = Vec::new();
    let mut read = Read {
        directories: Vec::with_capacity(group.directories.len()),
        same: true,
        linked: false,
        devices: HashSet::new(),
    };
    for path in &group.directories {
        let most = group.entries as usize + OTHERS;
        let Some(listed) = read_directory(root, path, most)? else {
            return Ok(None);
        };
        if let Some(directory) = &listed.directory {
            let mut digester = Digester::new(rule, directory);
            for entry in &listed.entries {
                read.same &= digester.add(&entry.path, entry);
                read.linked |= entry.kind != Kind::Dir && entry.nlink > 1;
            }
            digests.extend(digester.finish());
        } else {
            read.same = false;
        }
        let found = listed.directory.iter().chain(&listed.entries);
        read.devices.extend(found.map(|entry| entry.dev));
        read.directories.push(listed);
    }
    read.same &= crate::tree_digest::of_all(&digests) == group.digest;
    if read.same {
        read.directories = Vec::new();
    }
    Ok(Some(read))
}

/// All that a directory holds, if it is missing or one whose owner has all access, as
/// for the lookups of `plan_batch`, with no more than `most` entries.
fn read_directory(root: &Root, path: &[u8], most: usize) -> Result<Option<ListedDirectory>> {
    let is_missing = |error: &anyhow::Error| error_is_kind(error, io::ErrorKind::NotFound);
    let relative = RelativePath::new(path)?;
    let seen = match root.metadata(&relative) {
        Ok(seen) => seen,
        Err(error) if is_missing(&error) => {
            return Ok(Some(ListedDirectory {
                directory: None,
                entries: Vec::new(),
            }))
        }
        Err(error) => return Err(error),
    };
    if !seen.is_dir() || seen.mode & 0o700 != 0o700 {
        return Ok(None);
    }
    let file = root.open_directory_verified(&relative, seen)?;
    // Few directories have more entries than are read at once.
    let listing = root.start_listing(&file, most)?;
    if listing.count() > most || !listing.is_finished() {
        return Ok(None);
    }
    let names = crate::scan::sorted_directory_entries(root.finish_listing(listing)?);
    let found = parallel_map_from(WIDE, &names, |listed| {
        let seen = match listed.metadata() {
            Some(seen) => Ok(seen),
            None => root.metadata_in_directory(&file, &listed.name),
        };
        seen.and_then(|seen| {
            let (name, path) = (&listed.name, listed.name.clone());
            rooted_entry_in_directory(root, &file, name, path, seen, true)
        })
        .map(Some)
        // It was removed meanwhile.
        .or_else(|error| match is_missing(&error) {
            true => Ok(None),
            false => Err(error),
        })
    });
    let entries = found.into_iter().filter_map(Result::transpose);
    Ok(Some(ListedDirectory {
        directory: Some(entry_from_root_metadata(Vec::new(), seen, Kind::Dir, None)),
        entries: entries.collect::<Result<_>>()?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: CompareRule = CompareRule {
        flags: flags::MODE | flags::TIMES,
        directory_flags: flags::MODE | flags::TIMES,
        nanoseconds: false,
    };

    /// These directories as a sender that has just the same would tell them.
    fn group(root: &Path, directories: &[&str]) -> DirectoryGroup {
        let mut digests = Vec::new();
        let mut entries = 0;
        for directory in directories {
            let path = root.join(directory);
            let own = lstat_entry(Vec::new(), &path).unwrap();
            let mut digester = Digester::new(RULE, &own);
            let names = fs::read_dir(&path).unwrap();
            let mut names: Vec<_> = names.map(|it| it.unwrap().file_name()).collect();
            names.sort();
            for name in names {
                let entry = lstat_entry(Vec::new(), &path.join(&name)).unwrap();
                assert!(digester.add(name.as_bytes(), &entry));
                entries += 1;
            }
            digests.extend(digester.finish());
        }
        DirectoryGroup {
            directories: directories
                .iter()
                .map(|it| join(&path_bytes(root), it.as_bytes()))
                .collect(),
            entries,
            digest: crate::tree_digest::of_all(&digests),
        }
    }

    fn compare(ops: &mut FsOps, groups: Vec<DirectoryGroup>) -> ComparedGroups {
        match ops.handle(&Request::CompareDirectories { groups, rule: RULE }) {
            Response::DirectoriesCompared(compared) => compared,
            other => panic!("{other:?}"),
        }
    }

    fn fill(directory: &Path, files: usize) {
        fs::create_dir_all(directory).unwrap();
        for index in 0..files {
            fs::write(directory.join(format!("{index:05}")), b"").unwrap();
        }
    }

    #[test]
    fn directories_are_the_same_or_told_or_left_to_the_planner() {
        let temp = crate::test_support::tempdir().unwrap();
        let at = |path: &str| temp.path().join(path);
        for directory in ["", "a", "a/b", "c", "closed", "fifo", "many", "late"] {
            fill(&at(directory), 2);
        }
        fs::hard_link(at("a/00000"), at("late/other")).unwrap();
        std::os::unix::fs::symlink("nowhere", at("a/b/link")).unwrap();
        let mut ops = FsOps::rooted_for_test(temp.path());
        let all = |paths: &[&str]| group(temp.path(), paths);
        let (root, three, late) = (all(&[""]), all(&["a", "a/b", "c"]), all(&["late"]));
        let others = ["closed", "fifo", "many"].map(|it| all(&[it]));
        let compared = compare(
            &mut ops,
            vec![root.clone(), all(&["a/b", "c"]), late.clone()],
        );
        assert!(
            compared
                .groups
                .iter()
                .all(|it| matches!(it, ComparedGroup::Same)),
            "{compared:?}"
        );
        assert!(compared.linked);
        assert_eq!(compared.devices, [temp.path().metadata().unwrap().dev()]);
        assert!(!compare(&mut ops, vec![all(&["a/b", "c"])]).linked);

        fs::write(at("a/b/00001"), b"larger").unwrap();
        fs::remove_dir_all(at("c")).unwrap();
        fs::set_permissions(at("closed"), fs::Permissions::from_mode(0o077)).unwrap();
        let fifo = CString::new(at("fifo").as_os_str().as_bytes()).unwrap();
        fs::remove_dir_all(at("fifo")).unwrap();
        // SAFETY: the path lives until it returns.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        fill(&at("many"), 2 + OTHERS + 1);
        let groups = [vec![root, three], others.to_vec()].concat();
        let compared = compare(&mut ops, groups);
        let [ComparedGroup::Differs(root), ComparedGroup::Differs(three), rest @ ..] =
            &compared.groups[..]
        else {
            panic!("{compared:?}");
        };
        assert!(
            rest.iter().all(|it| matches!(it, ComparedGroup::Unknown)),
            "{rest:?}"
        );
        let names = |listed: &ListedDirectory| {
            let names = listed
                .entries
                .iter()
                .map(|it| String::from_utf8(it.path.clone()).unwrap());
            (
                listed.directory.is_some(),
                names.collect::<Vec<_>>().join(" "),
            )
        };
        let root: Vec<_> = root.iter().map(names).collect();
        assert_eq!(
            root,
            [(true, "00000 00001 a closed fifo late many".to_owned())]
        );
        let three: Vec<_> = three.iter().map(names).collect();
        let a = (true, "00000 00001 b".to_owned());
        let b = (true, "00000 00001 link".to_owned());
        assert_eq!(three, [a, b, (false, String::new())]);
        fs::set_permissions(at("closed"), fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// What the planner needs first is told, up to one of its batches.
    #[test]
    fn a_reply_tells_of_a_batch_of_entries_at_most() {
        let temp = crate::test_support::tempdir().unwrap();
        let names = ["0", "1", "2", "3", "4", "5"];
        let groups: Vec<_> = names
            .iter()
            .map(|name| {
                fill(&temp.path().join(name), TOLD / 3 - 1);
                group(temp.path(), &[name])
            })
            .collect();
        for name in ["0", "1", "3", "4", "5"] {
            fs::write(temp.path().join(name).join("00000"), b"larger").unwrap();
        }
        // In how many requests it asks makes no difference.
        for size in [6, 4, 2, 1] {
            let mut ops = FsOps::rooted_for_test(temp.path());
            let replies = groups.chunks(size);
            let replies = replies.flat_map(|it| compare(&mut ops, it.to_vec()).groups);
            let told = replies.map(|group| match group {
                ComparedGroup::Same => 's',
                ComparedGroup::Differs(_) => 'd',
                ComparedGroup::Unknown => '?',
            });
            assert_eq!(told.collect::<String>(), "ddsd??");
        }
    }

    #[test]
    fn nothing_is_compared_without_a_destination() {
        let temp = crate::test_support::tempdir().unwrap();
        fill(&temp.path().join("a"), 1);
        let told = group(temp.path(), &["a"]);
        let request = Request::CompareDirectories {
            groups: vec![told],
            rule: RULE,
        };
        let response = FsOps::new().handle(&request);
        assert!(
            matches!(response, Response::Err(_) | Response::EndpointError(_)),
            "{response:?}"
        );
    }
}
