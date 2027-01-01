//! The receiver's part of `tree_digest`: which directories of the destination hold
//! just what the sender has read in its source.

use super::*;
use crate::tree_digest::Digester;

/// The most entries of directories that differ that one reply tells of. That is one
/// batch of the planner, which would ask for the same. If more differs, so does
/// probably the rest, and the planner asks for what it comes to.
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
        &self,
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
        let (mut entries, mut bytes) = (TOLD, TOLD_BYTES);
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
