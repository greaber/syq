//! Whether names that look alike are one entry (`Request::JudgeNames`).

use super::*;
use crate::proto::NameVerdict;
use crate::transfer::spelling::{Alike, Way};
use anyhow::ensure;
use std::collections::BTreeSet;

/// Judge each group of `paths` beneath `root`, of which `groups` has the sizes. From
/// `minimum` paths on, several threads look at them. If what else is in their directories
/// is a `secret`, no verdict depends on it.
///
/// Two names are only told apart by evidence. If there is none, they are one.
pub(crate) fn judge_names(
    root: &Arc<Root>,
    mut paths: &[PathBytes],
    groups: &[u32],
    minimum: usize,
    secret: bool,
) -> Result<Vec<NameVerdict>> {
    let found = look_up(root, paths, minimum).into_iter();
    let mut found = found.collect::<Result<Vec<_>>>()?.into_iter();
    let mut verdicts = Vec::with_capacity(groups.len());
    let mut unsure = Vec::new();
    for size in groups {
        let size = *size as usize;
        let fits = (1..=paths.len()).contains(&size);
        ensure!(fits, "invalid groups of names");
        let (group, rest) = paths.split_at(size);
        paths = rest;
        let found: Vec<_> = found.by_ref().take(size).collect();
        if let Some(at) = found.iter().position(Option::is_none) {
            verdicts.push(NameVerdict::Missing(at as u32));
            continue;
        }
        let sets = with_one_number(root, group, &found)?;
        let certain = sets.iter().find(|set| set.certain);
        verdicts.push(match certain.map(|set| &set.members[..]) {
            Some([one, other, ..]) => NameVerdict::One(*one as u32, *other as u32),
            _ => NameVerdict::Apart,
        });
        if certain.is_none() && !sets.is_empty() {
            unsure.push((verdicts.len() - 1, group, sets));
        }
    }
    ensure!(paths.is_empty(), "names without a group");
    // If a directory does not take yet another spelling of a name for it, it takes none.
    // If this cannot be found out, or two share a number, it tells nothing.
    let others = unsure.iter().map(|(_, group, sets)| {
        let ask = !secret && sets.iter().all(|set| set.same.is_none());
        other_spelling(group).filter(|_| ask)
    });
    let others: Vec<_> = others.collect();
    let known: Vec<_> = others.iter().flatten().cloned().collect();
    let mut known = look_up(root, &known, minimum).into_iter();
    let mut sets = Vec::new();
    for ((verdict, group, found), other) in unsure.into_iter().zip(others) {
        if other.is_some() && matches!(known.next(), Some(Ok(None))) {
            continue;
        }
        sets.extend(found.into_iter().map(|set| (verdict, group, set)));
    }
    let directories = same_directories(root, &sets, minimum)?;
    let sets = sets.into_iter();
    let all = sets.map(|(verdict, group, set)| Routes::new(verdict, group, set, &directories));
    let mut all: Vec<_> = all.collect();
    follow(root, &mut all)?;
    for routes in all {
        verdicts[routes.verdict] = match routes.judge(secret) {
            Some(verdict) => verdict,
            None if routes.numbered => continue,
            None => NameVerdict::Alone,
        };
    }
    Ok(verdicts)
}

fn look_up(root: &Arc<Root>, paths: &[PathBytes], minimum: usize) -> Vec<Result<Option<Entry>>> {
    let look = |parent: &mut _, path: &PathBytes| strict_stat_with_parent(root, parent, path);
    parallel_map_init_in(Parallelism::PoolForLookups, minimum, paths, || None, look)
}

/// Some of the names in a group, which inode numbers do not tell apart.
struct WithOneNumber {
    members: Vec<usize>,
    /// They share a number, rather than that numbers mean nothing.
    numbered: bool,
    /// They cannot be several links, so they are one entry.
    certain: bool,
    /// Two that share a number where numbers mean nothing. They can be one entry even if
    /// their directory lists both: a Windows share that is mounted with `nocase` lists what
    /// the server has, but opens one file for both names.
    same: Option<(usize, usize)>,
}

/// Those of `paths` that share an inode number, or all if numbers mean nothing.
fn with_one_number(
    root: &Root,
    paths: &[PathBytes],
    found: &[Option<Entry>],
) -> Result<Vec<WithOneNumber>> {
    let mut sets: HashMap<_, WithOneNumber> = HashMap::new();
    let (mut numbers_tell, mut same) = (true, None);
    for (at, entry) in found.iter().flatten().enumerate() {
        let profile = match root.known_profile(entry.dev) {
            Some(profile) => profile,
            None => {
                let parent = split_name(&paths[at]).0;
                let parent = root.open_directory(&RelativePath::new(parent)?)?;
                root.profile_on(entry.dev, &parent)
            }
        };
        // FAT, which has no links, makes up numbers. And what has no links elsewhere is gone:
        // ZFS with `normalization` still leads there by the other spelling of a name that has
        // replaced it, until that is no longer cached.
        numbers_tell &= profile.link_counts_trusted && profile.hard_links && entry.nlink > 0;
        let links = entry.nlink > 1 && entry.kind != Kind::Dir;
        let set = sets.entry((entry.dev, entry.ino));
        let set = set.or_insert_with(|| WithOneNumber {
            members: Vec::new(),
            numbered: true,
            certain: true,
            same: None,
        });
        set.members.push(at);
        set.certain &= !links;
        if set.members.len() > 1 && profile.hard_links {
            same = same.or(Some((set.members[0], at)));
        }
    }
    if !numbers_tell {
        return Ok(vec![WithOneNumber {
            members: (0..paths.len()).collect(),
            numbered: false,
            certain: false,
            same,
        }]);
    }
    let sets = sets.into_values().filter(|set| set.members.len() > 1);
    let mut sets: Vec<_> = sets.collect();
    sets.sort_unstable_by_key(|set| set.members[0]);
    Ok(sets)
}

/// For the directory of each path in a numbered set, the first path of the same one.
/// Directories have no links, so numbers tell, even if one is mounted in two places.
fn same_directories(
    root: &Arc<Root>,
    sets: &[(usize, &[PathBytes], WithOneNumber)],
    minimum: usize,
) -> Result<HashMap<PathBytes, PathBytes>> {
    let numbered = sets.iter().filter(|(.., set)| set.numbered);
    let paths = numbered.flat_map(|(_, group, set)| set.members.iter().map(|at| &group[*at]));
    let directories: BTreeSet<_> = paths.map(|path| split_name(path).0.to_vec()).collect();
    let directories: Vec<_> = directories.into_iter().collect();
    let found = look_up(root, &directories, minimum);
    let mut first = HashMap::new();
    let same = directories.iter().zip(found).map(|(path, entry)| {
        let entry = entry?.context("a directory is gone")?;
        let first = first.entry((entry.dev, entry.ino)).or_insert(path);
        Ok((path.clone(), first.to_vec()))
    });
    same.collect()
}

/// The directory and the name of a path.
fn split_name(path: &[u8]) -> (&[u8], &[u8]) {
    match path.iter().rposition(|byte| *byte == b'/') {
        Some(slash) => (&path[..slash], &path[slash + 1..]),
        None => (&[], path),
    }
}

/// One more path that is there if two of `paths` are one entry: the first of them up to the
/// one part in which they differ, in another spelling. What is beneath tells nothing, since
/// a server can have that spelling for a directory of its own.
fn other_spelling(paths: &[PathBytes]) -> Option<PathBytes> {
    let parts = paths.iter().map(|path| path.split(|byte| *byte == b'/'));
    let parts: Vec<Vec<&[u8]>> = parts.map(Iterator::collect).collect();
    let mut first = parts[0].clone();
    let same = |part: &usize| parts.iter().all(|it| it.get(*part) == first.get(*part));
    let mut different = (0..first.len()).filter(|part| !same(part));
    let part = different.next().filter(|_| different.next().is_none())?;
    let names = parts.iter().map(|it| it.get(part).copied());
    let names: Vec<_> = names.collect::<Option<_>>()?;
    let mut others = Way::among(&names)?.spellings(first[part]).into_iter();
    let other = others.find(|other| !names.contains(&&other[..]))?;
    first[part] = &other;
    Some(first[..=part].join(&b'/'))
}

/// Where some paths of a group lead, by the names that directories list.
struct Routes<'a> {
    verdict: usize,
    members: Vec<usize>,
    numbered: bool,
    /// What their paths consist of.
    names: Vec<Vec<&'a [u8]>>,
    /// The first part in which two of them differ.
    first: usize,
    /// Where each leads as far as they have been followed.
    places: Vec<PathBytes>,
    /// Nothing more can change whether two lead to one place.
    settled: bool,
    /// Two of them that can do so, if nothing tells whether they do.
    unsure: Option<(usize, usize)>,
    /// Two that can be one entry even if they lead to different places.
    same: Option<(usize, usize)>,
}

/// The names in a directory by their numbers (`Alike`), if they were looked for.
type Listed = HashMap<u64, BTreeSet<PathBytes>>;

impl<'a> Routes<'a> {
    /// `directories` has another path of the same directory for those of a numbered set.
    fn new(
        verdict: usize,
        group: &'a [PathBytes],
        set: WithOneNumber,
        directories: &HashMap<PathBytes, PathBytes>,
    ) -> Self {
        let paths = set.members.iter().map(|at| &group[*at]);
        let names = paths.map(|path| path.split(|byte| *byte == b'/').collect());
        let mut names: Vec<Vec<&[u8]>> = names.collect();
        let (first, places) = if set.numbered {
            let last = names.iter().map(Vec::len).max().unwrap_or(1) - 1;
            for names in &mut names {
                let name = names.pop();
                names.clear();
                names.resize(last, &[]);
                names.extend(name);
            }
            let paths = set.members.iter().map(|at| split_name(&group[*at]).0);
            (last, paths.map(|path| directories[path].clone()).collect())
        } else {
            let same = |part: &usize| names.iter().all(|it| it.get(*part) == names[0].get(*part));
            let first = (0..names[0].len()).take_while(same).count();
            (first, vec![names[0][..first].join(&b'/'); names.len()])
        };
        Self {
            verdict,
            places,
            numbered: set.numbered,
            settled: names.iter().all(|names| names.len() == first),
            unsure: None,
            same: set.same,
            members: set.members,
            names,
            first,
        }
    }

    /// The directory in which the part of each path is to be looked for, and that part.
    fn wanted(&self, part: usize) -> impl Iterator<Item = (&PathBytes, &'a [u8])> {
        let open = !self.settled && part >= self.first;
        let names = self.places.iter().zip(&self.names).filter(move |_| open);
        names.filter_map(move |(place, names)| Some((place, *names.get(part)?)))
    }

    /// Follow each path by one part, by what its directory lists. A name that is not in
    /// the list leads to one that looks like it.
    fn follow(
        &mut self,
        part: usize,
        listed: &HashMap<PathBytes, Listed>,
        alike: &mut Alike,
    ) -> Result<()> {
        if self.settled || part < self.first {
            return Ok(());
        }
        let before = self.places.clone();
        for (at, names) in self.names.iter().enumerate() {
            let Some(name) = names.get(part) else {
                continue;
            };
            let listed = &listed[&before[at]][&alike.number(0, name)];
            let found = match listed.first() {
                _ if listed.contains(*name) => *name,
                Some(only) if listed.len() == 1 => &only[..],
                Some(_) => {
                    // It can lead to each of them, and so can another path. The one that
                    // differs in one way is the most likely.
                    let others = (0..before.len()).filter(|other| *other != at);
                    let others = others.filter(|other| before[*other] == before[at]);
                    let likely = |other: &usize| {
                        let other = self.names[*other].get(part);
                        other.is_some_and(|other| Way::between(name, other).is_some())
                    };
                    if let Some(other) = others.max_by_key(likely) {
                        (self.settled, self.unsure) = (true, Some((other, at)));
                        return Ok(());
                    }
                    *name
                }
                None => {
                    let path = join(&before[at], name);
                    bail!("{} is not listed", crate::output::display_name(&path));
                }
            };
            self.places[at] = join(&before[at], found);
        }
        // What leads to different directories does not meet again.
        let places: HashSet<_> = self.places.iter().collect();
        self.settled = places.len() == self.places.len();
        Ok(())
    }

    /// What it says about the group if two of them lead to one place, or can do so. Which two,
    /// and whether that is certain, can depend on others there. If these are a `secret`, it
    /// is always the same.
    fn judge(&self, secret: bool) -> Option<NameVerdict> {
        self.find().map(|verdict| match secret {
            true => NameVerdict::Unsure(0, 1),
            false => verdict,
        })
    }

    fn find(&self) -> Option<NameVerdict> {
        let member = |at: usize| self.members[at] as u32;
        if let Some((one, other)) = self.unsure {
            return Some(NameVerdict::Unsure(member(one), member(other)));
        }
        let mut seen = HashMap::new();
        let mut places = self.places.iter().enumerate();
        let one = places.find_map(|(at, place)| {
            let other = seen.insert(place, at)?;
            Some(NameVerdict::One(member(other), member(at)))
        });
        let same = self.same;
        one.or_else(|| same.map(|(one, other)| NameVerdict::Unsure(member(one), member(other))))
    }
}

/// Follow all paths to their ends. Each directory is read at most once.
fn follow(root: &Root, all: &mut [Routes]) -> Result<()> {
    let mut alike = Alike::new();
    let parts = all.iter().flat_map(|routes| &routes.names).map(Vec::len);
    for part in 0..parts.max().unwrap_or(0) {
        let mut listed: HashMap<PathBytes, Listed> = HashMap::new();
        for (directory, name) in all.iter().flat_map(|routes| routes.wanted(part)) {
            let number = alike.number(0, name);
            let listed = match listed.get_mut(directory) {
                Some(listed) => listed,
                None => listed.entry(directory.clone()).or_default(),
            };
            listed.entry(number).or_default();
        }
        for (directory, listed) in &mut listed {
            root.visit_directory_names(&RelativePath::new(directory)?, |name| {
                if let Some(listed) = listed.get_mut(&alike.number(0, name)) {
                    listed.insert(name.to_vec());
                }
            })?;
        }
        for routes in &mut *all {
            routes.follow(part, &listed, &mut alike)?;
        }
    }
    Ok(())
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
        // Its sender may only look at what it was allowed to send.
        let secret = self.restricted_destination();
        judge_names(&root, paths, groups, minimum, secret)
    }
}

/// These need a file system where case counts, which those of most Macs are not.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Files and directories in a temporary directory.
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
        // One with and one without another spelling, and one in two directories. Without
        // numbers to trust, two names of one file can also be one that is listed twice.
        link("b/other", "b/Other");
        link("b/A", "b/a");
        link("b/A", "A/y");
        link("b/A", "a/y");
        for trusted in [true, false] {
            let links = match trusted {
                true => NameVerdict::Apart,
                false => NameVerdict::Unsure(0, 1),
            };
            root.assume_profile_for_test(Profile {
                link_counts_trusted: trusted,
                ..Profile::LOCAL
            });
            for (group, verdict) in [
                (&["File", "file"][..], NameVerdict::Apart),
                (&["A", "a"], NameVerdict::Apart),
                (&["b/other", "b/Other"], links),
                (&["b/A", "b/a"], links),
                (&["A/y", "a/y"], links),
                (&["A/x", "a/x", "a/y"], NameVerdict::Apart),
                (&["File", "FILE", "file"], NameVerdict::Missing(1)),
                (&["b/A", "b/a", "b/A"], NameVerdict::One(0, 2)),
            ] {
                let judged = judge_names(&root, &bytes(group), &[group.len() as u32], 2, false);
                let judged = judged.unwrap().into_iter().map(|verdict| match verdict {
                    // Only the numbers and another spelling tell about others.
                    NameVerdict::Alone if !trusted => NameVerdict::Apart,
                    other => other,
                });
                assert_eq!(judged.collect::<Vec<_>>(), [verdict], "{group:?} {trusted}");
            }
        }
        // Several groups, and sizes that do not fit.
        let paths = bytes(&["File", "file", "A/x", "A/z"]);
        let judged = |groups: &[u32]| judge_names(&root, &paths, groups, 2, false);
        let verdicts = [NameVerdict::Apart, NameVerdict::Missing(1)];
        assert_eq!(judged(&[2, 2]).unwrap(), verdicts);
        for groups in [&[2, 1][..], &[2, 3], &[4, 0], &[0, 4], &[]] {
            assert!(judged(groups).is_err(), "{groups:?}");
        }
    }

    /// Then its number is that of what was replaced, and tells nothing about the name.
    #[test]
    fn a_name_that_leads_to_what_is_gone_is_told_by_the_list() {
        let (_directory, root) = root_with(&["File", "file"]);
        let paths = bytes(&["File", "file"]);
        for (links, told_by_list) in [(1, false), (0, true)] {
            let found = look_up(&root, &paths, 2).into_iter();
            let mut found = found.collect::<Result<Vec<_>>>().unwrap();
            found[0].as_mut().unwrap().nlink = links;
            let sets = with_one_number(&root, &paths, &found).unwrap();
            let sets: Vec<_> = sets
                .iter()
                .map(|set| (&set.members[..], set.numbered))
                .collect();
            let all = [(&[0, 1][..], false)];
            assert_eq!(sets, &all[..usize::from(told_by_list)], "{links}");
        }
    }

    /// The numbers that FAT makes up tell nothing, but those of another file system do.
    #[test]
    fn each_file_system_says_whether_one_number_can_be_one_entry() {
        use crate::fsops::override_profiles_for_test;
        let (_directory, root) = root_with(&["A/File", "a/File", "a/file"]);
        let paths = bytes(&["A/File", "a/File", "a/file"]);
        let found = look_up(&root, &paths, 2).into_iter();
        let mut found = found.collect::<Result<Vec<_>>>().unwrap();
        for entry in found.iter_mut().flatten() {
            entry.ino = 1;
        }
        let fat = override_profiles_for_test(|_, _| Profile {
            hard_links: false,
            ..Profile::CONSERVATIVE
        });
        let same = |found: &[_]| with_one_number(&root, &paths, found).unwrap()[0].same;
        assert_eq!(same(&found), None);
        drop(fat);
        // The last two are on a file system of their own.
        let _share = override_profiles_for_test(|_, _| Profile::CONSERVATIVE);
        for entry in found[1..].iter_mut().flatten() {
            entry.dev += 1;
        }
        assert_eq!(same(&found), Some((1, 2)));
    }

    /// What the names that directories list say about groups.
    fn listed(
        root: &Root,
        groups: &[Vec<PathBytes>],
        secret: bool,
    ) -> Result<Vec<Option<NameVerdict>>> {
        let sets = groups.iter().map(|group| WithOneNumber {
            members: (0..group.len()).collect(),
            numbered: false,
            certain: false,
            same: None,
        });
        let groups = groups.iter().zip(sets).enumerate();
        let none = HashMap::new();
        let all = groups.map(|(at, (group, set))| Routes::new(at, group, set, &none));
        let mut all: Vec<_> = all.collect();
        follow(root, &mut all)?;
        Ok(all.iter().map(|routes| routes.judge(secret)).collect())
    }

    /// What is not listed leads to what looks like it, as where case does not count.
    #[test]
    fn names_lead_to_what_directories_list() {
        use NameVerdict::{One, Unsure};
        for (there, paths, verdict) in [
            (&["File"][..], &["File", "file"][..], Some(One(0, 1))),
            (&["File", "file"], &["File", "file"], None),
            // In directories that are one, at two levels.
            (&["A/B/x"], &["A/B/x", "a/b/x"], Some(One(0, 1))),
            (&["A/B/x", "A/B/y"], &["A/B/x", "a/b/y"], None),
            (&["A/B/x", "a/B/x"], &["A/b/x", "a/b/x"], None),
            // The first and the last of three.
            (&["A/x", "A/x."], &["A/x", "A/x.", "a/x"], Some(One(0, 2))),
            (&["\u{e9}"], &["\u{e9}", "e\u{301}"], Some(One(0, 1))),
            // Nobody knows to which of two a name leads. So it can be to either.
            (
                &["Images", "\u{131}mages"],
                &["Images", "images"],
                Some(Unsure(0, 1)),
            ),
            (&["File", "file."], &["file", "file."], Some(Unsure(1, 0))),
            // The one that is most like it is named.
            (
                &["1", "Resum\u{e9}", "R\u{e9}sume"],
                &["Resum\u{e9}", "R\u{e9}sume", "r\u{e9}sume"],
                Some(Unsure(1, 2)),
            ),
            // That does not matter to one that is in another directory.
            (
                &["A/File", "A/f\u{131}le", "a/file"],
                &["A/file", "a/file"],
                None,
            ),
        ] {
            let (_directory, root) = root_with(there);
            let found = listed(&root, &[bytes(paths)], false).unwrap();
            assert_eq!(found, [verdict], "{there:?} {paths:?}");
        }
        let (_directory, root) = root_with(&["x"]);
        assert!(listed(&root, &[bytes(&["y", "Y"])], false).is_err());
    }

    /// A restricted sender hears the same whether there is one more name like its own.
    #[test]
    fn a_secret_name_changes_nothing() {
        for (there, paths) in [
            (["File"], &["file", "File"][..]),
            (["File"], &["File", "file"]),
            (["FILE"], &["File", "file"]),
            (["FILe"], &["file", "FILe", "File"]),
        ] {
            for more in [&[][..], &["FiLE"], &["FiLE", "FIlE"]] {
                let (_directory, root) = root_with(&[&there[..], more].concat());
                let found = listed(&root, &[bytes(paths)], true).unwrap();
                let same = [Some(NameVerdict::Unsure(0, 1))];
                assert_eq!(found, same, "{there:?} {more:?} {paths:?}");
            }
        }
    }

    /// Groups that part at different depths go through the same directories together.
    #[test]
    fn groups_are_followed_together() {
        let (_directory, root) = root_with(&["A/x", "A/y", "A/B/z", "A/b/z"]);
        let groups = [
            bytes(&["A/x", "a/x"]),
            bytes(&["A/y", "A/Y"]),
            bytes(&["A/B/z", "A/b/z"]),
            bytes(&["a/B/z", "A/B/z"]),
            bytes(&["A/x", "a/y"]),
        ];
        let one = Some(NameVerdict::One(0, 1));
        assert_eq!(
            listed(&root, &groups, false).unwrap(),
            [one, one, None, one, None]
        );
    }

    /// Samba takes a name for another only if it does not have that name itself. So the other
    /// spelling can be another directory, without what is in these, or closed to us.
    #[test]
    fn a_directory_with_another_spelling_tells_nothing() {
        use std::os::unix::fs::PermissionsExt as _;
        let there = ["Photos/sub/x", "photos/sub/x", "PhotoS/other"];
        let (directory, root) = root_with(&there);
        root.assume_profile_for_test(Profile {
            link_counts_trusted: false,
            ..Profile::LOCAL
        });
        let other = directory.path().join("PhotoS");
        let set = |mode| fs::set_permissions(&other, fs::Permissions::from_mode(mode)).unwrap();
        for mode in [0o700, 0] {
            set(mode);
            let paths = bytes(&["Photos/sub", "photos/sub"]);
            let judged = judge_names(&root, &paths, &[2], 2, false);
            set(0o700);
            assert_eq!(judged.unwrap(), [NameVerdict::Alone], "{mode:o}");
        }
    }

    #[test]
    fn another_spelling_is_that_of_the_part_that_differs() {
        for (paths, other) in [
            (&["d/File", "d/file"][..], Some("d/FilE")),
            (&["d/Photos/sub", "d/photos/sub"], Some("d/PhotoS")),
            (&["A/B/x", "a/b/x"], None),
            (&["A/x", "a/x"], None),
            (&["d/x", "d/x"], None),
        ] {
            let other = other.map(|other| other.as_bytes().to_vec());
            assert_eq!(other_spelling(&bytes(paths)), other, "{paths:?}");
        }
    }
}
