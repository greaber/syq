//! Whether names that look alike are one entry (`Request::JudgeNames`).

use super::*;
use crate::proto::NameVerdict;
use crate::transfer::spelling::{likeness, Alike, Way};
use anyhow::ensure;
use std::collections::BTreeSet;

/// Judge each group of `paths` beneath `root`, of which `groups` has the sizes. From
/// `minimum` paths on, several threads look at them.
pub(crate) fn judge_names(
    root: &Arc<Root>,
    mut paths: &[PathBytes],
    groups: &[u32],
    minimum: usize,
) -> Result<Vec<NameVerdict>> {
    let mut found = look_up(root, paths, minimum)?.into_iter();
    let mut verdicts = Vec::with_capacity(groups.len());
    let mut unsure = Vec::new();
    for size in groups {
        let size = *size as usize;
        let fits = (1..=paths.len()).contains(&size);
        ensure!(fits, "invalid groups of names");
        let (group, rest) = paths.split_at(size);
        paths = rest;
        let found: Vec<_> = found.by_ref().take(size).collect();
        let missing = found.iter().position(Option::is_none);
        verdicts.push(match missing {
            Some(at) => NameVerdict::Missing(at as u32),
            None => NameVerdict::Apart,
        });
        if missing.is_none() && !have_own_numbers(root, group, &found)? {
            unsure.push((verdicts.len() - 1, group));
        }
    }
    ensure!(paths.is_empty(), "names without a group");
    // If a directory does not take yet another spelling of a name for it, it takes none.
    let others = unsure.iter().map(|(_, group)| other_spelling(group));
    let others: Vec<_> = others.collect();
    let known: Vec<_> = others.iter().flatten().cloned().collect();
    let mut known = look_up(root, &known, minimum)?.into_iter();
    for ((verdict, group), other) in unsure.into_iter().zip(others) {
        if other.is_some() && known.next().flatten().is_none() {
            continue;
        }
        if let Some((one, other)) = same_place(root, group)? {
            verdicts[verdict] = NameVerdict::One(one as u32, other as u32);
        }
    }
    Ok(verdicts)
}

fn look_up(root: &Arc<Root>, paths: &[PathBytes], minimum: usize) -> Result<Vec<Option<Entry>>> {
    let look = |parent: &mut _, path: &PathBytes| strict_stat_with_parent(root, parent, path);
    let parallelism = Parallelism::PoolForLookups;
    let found = parallel_map_init_in(parallelism, minimum, paths, || None, look);
    found.into_iter().collect()
}

/// Whether the inode numbers show that no two of `paths` are one entry.
fn have_own_numbers(root: &Root, paths: &[PathBytes], found: &[Option<Entry>]) -> Result<bool> {
    let mut seen = HashSet::new();
    for (path, entry) in paths.iter().zip(found.iter().flatten()) {
        let profile = match root.known_profile(entry.dev) {
            Some(profile) => profile,
            None => {
                let parent = root.open_directory(&RelativePath::new(split_name(path).0)?)?;
                root.profile_on(entry.dev, &parent)
            }
        };
        // FAT, which has no links, makes up numbers.
        let trusted = profile.link_counts_trusted && profile.hard_links;
        if !trusted || !seen.insert((entry.dev, entry.ino)) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The directory and the name of a path.
fn split_name(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|byte| *byte == b'/') {
        Some(slash) => (&path[..slash], &path[slash + 1..]),
        None => (&[], path),
    }
}

/// One more path that is the same entry as the first of `paths` if two of these are.
fn other_spelling(paths: &[PathBytes]) -> Option<PathBytes> {
    let (directory, first) = split_name(&paths[0]);
    let names = paths.iter().map(|path| split_name(path));
    let names = names.map(|(parent, name)| (parent == directory).then_some(name));
    let names: Vec<_> = names.collect::<Option<_>>()?;
    let mut others = Way::among(&names)?.spellings(first).into_iter();
    let other = others.find(|other| !names.contains(&&other[..]))?;
    Some(join(directory, &other))
}

/// Two of `paths` that lead to one place, by the names that directories list. Where one
/// is not listed, it leads to the one that looks like it.
fn same_place(root: &Root, paths: &[PathBytes]) -> Result<Option<(usize, usize)>> {
    let mut alike = Alike::new();
    let names = paths.iter().map(|path| path.split(|byte| *byte == b'/'));
    let names: Vec<Vec<_>> = names.map(Iterator::collect).collect();
    let above = |level: &usize| {
        names
            .iter()
            .all(|it| it.get(*level) == names[0].get(*level))
    };
    let first = (0..names[0].len()).take_while(above).count();
    let mut places = vec![names[0][..first].join(&b'/'); paths.len()];
    let levels = names.iter().map(Vec::len).max().unwrap_or(0);
    for level in first..levels {
        let mut directories: HashMap<PathBytes, Vec<usize>> = HashMap::new();
        for (at, place) in places.iter().enumerate() {
            if names[at].len() > level {
                directories.entry(place.clone()).or_default().push(at);
            }
        }
        for (directory, members) in directories {
            let wanted: Vec<_> = members.iter().map(|at| names[*at][level]).collect();
            let listed = listed_names(root, &directory, &wanted, &mut alike)?;
            for (at, name) in members.into_iter().zip(listed) {
                places[at] = join(&directory, &name);
            }
        }
        // What leads to different directories does not meet again.
        if places.iter().collect::<HashSet<_>>().len() == places.len() {
            return Ok(None);
        }
    }
    let mut seen = HashMap::new();
    for (at, place) in places.iter().enumerate() {
        if let Some(other) = seen.insert(place, at) {
            return Ok(Some((other, at)));
        }
    }
    Ok(None)
}

/// The names in the list of `directory` that `names` lead to.
fn listed_names(
    root: &Root,
    directory: &[u8],
    names: &[&[u8]],
    alike: &mut Alike,
) -> Result<Vec<PathBytes>> {
    let mut listed: HashMap<_, BTreeSet<PathBytes>> = HashMap::new();
    for name in names {
        listed.entry(alike.number(0, name)).or_default();
    }
    root.visit_directory_names(&RelativePath::new(directory)?, |name| {
        if let Some(listed) = listed.get_mut(&alike.number(0, name)) {
            listed.insert(name.to_vec());
        }
    })?;
    let found = names.iter().map(|name| {
        let listed = &listed[&alike.number(0, name)];
        if listed.contains(*name) {
            return Ok(name.to_vec());
        }
        // The most alike, if there are several.
        let found = listed.iter().max_by_key(|other| likeness(name, other));
        found.cloned().with_context(|| {
            let path = join(directory, name);
            format!("{} is not listed", crate::output::display_name(&path))
        })
    });
    found.collect()
}

impl FsOps {
    pub(super) fn judge_names(
        &mut self,
        paths: &[PathBytes],
        groups: &[u32],
    ) -> Result<Vec<NameVerdict>> {
        let root = self.destination_root.clone();
        let root = root.context("names are judged beneath a destination")?;
        let each = paths.iter().map(Vec::as_slice);
        let minimum = self.destination_parallel_minimum(paths.len(), each);
        judge_names(&root, paths, groups, minimum)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Files and directories in a temporary directory, on a file system where case counts.
    fn root_with(paths: &[&str]) -> (tempfile::TempDir, Arc<Root>) {
        let directory = crate::test_support::tempdir().unwrap();
        for path in paths {
            let file = directory.path().join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, path).unwrap();
        }
        let root = Arc::new(Root::open(directory.path()).unwrap());
        (directory, root)
    }

    fn bytes(paths: &[&str]) -> Vec<PathBytes> {
        paths.iter().map(|path| path.as_bytes().to_vec()).collect()
    }

    #[test]
    fn numbers_or_else_directories_tell_names_apart() {
        let (directory, root) = root_with(&["File", "file", "A/x", "a/x", "b/A", "b/other"]);
        let link = |from: &str, to: &str| {
            let path = |name| directory.path().join(name);
            fs::hard_link(path(from), path(to)).unwrap();
        };
        // One with and one without another spelling, and one in two directories.
        link("b/other", "b/Other");
        link("b/A", "b/a");
        link("b/A", "A/y");
        link("b/A", "a/y");
        for trusted in [true, false] {
            root.assume_profile_for_test(Profile {
                link_counts_trusted: trusted,
                ..Profile::LOCAL
            });
            for (group, verdict) in [
                (&["File", "file"][..], NameVerdict::Apart),
                (&["A", "a"], NameVerdict::Apart),
                (&["b/other", "b/Other"], NameVerdict::Apart),
                (&["b/A", "b/a"], NameVerdict::Apart),
                (&["A/y", "a/y"], NameVerdict::Apart),
                (&["A/x", "a/x", "a/y"], NameVerdict::Apart),
                (&["File", "FILE", "file"], NameVerdict::Missing(1)),
                (&["b/A", "b/a", "b/A"], NameVerdict::One(0, 2)),
            ] {
                let judged = judge_names(&root, &bytes(group), &[group.len() as u32], 2);
                assert_eq!(judged.unwrap(), [verdict], "{group:?} {trusted}");
            }
        }
        // Several groups, and sizes that do not fit.
        let paths = bytes(&["File", "file", "A/x", "A/z"]);
        let judged = |groups: &[u32]| judge_names(&root, &paths, groups, 2);
        let verdicts = [NameVerdict::Apart, NameVerdict::Missing(1)];
        assert_eq!(judged(&[2, 2]).unwrap(), verdicts);
        for groups in [&[2, 1][..], &[2, 3], &[4, 0], &[0, 4], &[]] {
            assert!(judged(groups).is_err(), "{groups:?}");
        }
    }

    /// What is not listed leads to what looks like it, as where case does not count.
    #[test]
    fn names_lead_to_what_directories_list() {
        for (listed, paths, same) in [
            (&["File"][..], &["File", "file"][..], Some((0, 1))),
            (&["File", "file"], &["File", "file"], None),
            // In directories that are one, at two levels.
            (&["A/B/x"], &["A/B/x", "a/b/x"], Some((0, 1))),
            (&["A/B/x", "A/B/y"], &["A/B/x", "a/b/y"], None),
            (&["A/B/x", "a/B/x"], &["A/b/x", "a/b/x"], None),
            // The first and the last of three.
            (&["A/x", "A/x."], &["A/x", "A/x.", "a/x"], Some((0, 2))),
            // One was there in another case. The other is more like itself.
            (&["File", "file."], &["file", "file."], None),
            // The list has accents apart, as on a Mac.
            (
                &["e\u{301}\u{fe0f}", "\u{fe0f}e\u{301}"],
                &["\u{e9}\u{fe0f}", "\u{fe0f}\u{e9}"],
                None,
            ),
            (&["\u{e9}"], &["\u{e9}", "e\u{301}"], Some((0, 1))),
        ] {
            let (_directory, root) = root_with(listed);
            let found = same_place(&root, &bytes(paths)).unwrap();
            assert_eq!(found, same, "{listed:?} {paths:?}");
        }
        let (_directory, root) = root_with(&["x"]);
        assert!(same_place(&root, &bytes(&["y", "Y"])).is_err());
    }
}
