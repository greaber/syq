//! Whether names that look alike are entries of their own (`Request::FindNames`).

use super::*;
use crate::proto::{FoundName, NamePlace};

/// What each of `paths` beneath `root` leads to. From `minimum` paths on, several
/// threads look.
pub(crate) fn find_names(
    root: &Arc<Root>,
    paths: &[PathBytes],
    minimum: usize,
) -> Result<Vec<Option<FoundName>>> {
    let parallelism = Parallelism::PoolForLookups;
    let look = |parent: &mut _, path: &PathBytes| strict_stat_with_parent(root, parent, path);
    let found = parallel_map_init_in(parallelism, minimum, paths, || None, look);
    let found = found.into_iter().collect::<Result<Vec<_>>>()?;
    let split = |path: &'_ PathBytes| {
        let slash = path.iter().rposition(|byte| *byte == b'/');
        let name = slash.map_or(0, |at| at + 1);
        (slash.unwrap_or(0), name)
    };
    // What to look for in directories, and where it is.
    let mut wanted: HashMap<&[u8], HashMap<&[u8], NamePlace>> = HashMap::new();
    for (path, entry) in paths.iter().zip(&found) {
        let Some(entry) = entry else { continue };
        let (parent, name) = split(path);
        let parent = &path[..parent];
        let trusted = match root.known_profile(entry.dev) {
            Some(profile) => profile.link_counts_trusted,
            None => {
                let parent = root.open_directory(&RelativePath::new(parent)?)?;
                root.link_counts_trusted_on(entry.dev, &parent)
            }
        };
        if !trusted || entry.nlink > 1 && entry.kind != Kind::Dir {
            let names = wanted.entry(parent).or_default();
            let unknown = NamePlace {
                directory: (0, 0),
                listed: false,
            };
            names.insert(&path[name..], unknown);
        }
    }
    for (directory, names) in &mut wanted {
        let directory = root.open_directory(&RelativePath::new(directory)?)?;
        let metadata = directory.metadata()?;
        for place in names.values_mut() {
            place.directory = (metadata.dev(), metadata.ino());
        }
        for name in root.read_open_directory(&directory)? {
            if let Some(place) = names.get_mut(&name[..]) {
                place.listed = true;
            }
        }
    }
    let found = paths.iter().zip(found).map(|(path, entry)| {
        let (parent, name) = split(path);
        let names = wanted.get(&path[..parent]);
        entry.map(|entry| FoundName {
            dev: entry.dev,
            ino: entry.ino,
            place: names.and_then(|names| names.get(&path[name..])).copied(),
        })
    });
    Ok(found.collect())
}

impl FsOps {
    pub(super) fn find_names(&mut self, paths: &[PathBytes]) -> Result<Vec<Option<FoundName>>> {
        let root = self.destination_root.clone();
        let root = root.context("names are looked for beneath a destination")?;
        let each = paths.iter().map(Vec::as_slice);
        let minimum = self.destination_parallel_minimum(paths.len(), each);
        find_names(&root, paths, minimum)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_is_asked_only_where_the_numbers_do_not_tell() {
        let directory = crate::test_support::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        fs::create_dir(path("sub")).unwrap();
        for name in ["single", "sub/linked"] {
            fs::write(path(name), name).unwrap();
        }
        fs::hard_link(path("sub/linked"), path("other")).unwrap();
        let root = Arc::new(Root::open(directory.path()).unwrap());
        let names = [
            "single",
            "sub",
            "sub/linked",
            "other",
            "missing",
            "sub/missing",
        ];
        let paths = names.map(|name| name.as_bytes().to_vec());
        for (trusted, listed) in [
            (true, [None, None, Some(true), Some(true)]),
            (false, [Some(true); 4]),
        ] {
            root.assume_profile_for_test(Profile {
                link_counts_trusted: trusted,
                ..Profile::LOCAL
            });
            let found = find_names(&root, &paths, 2).unwrap();
            let inode = |name| fs::metadata(path(name)).unwrap().ino();
            for (at, found) in found.iter().enumerate().take(4) {
                let found = found.unwrap();
                assert_eq!(found.ino, inode(names[at]), "{}", names[at]);
                let place = found.place;
                let is_listed = place.map(|place| place.listed);
                assert_eq!(is_listed, listed[at], "{} {trusted}", names[at]);
                let parent = path(names[at]).parent().unwrap().metadata().unwrap();
                let parent = (parent.dev(), parent.ino());
                assert!(place.is_none_or(|place| place.directory == parent));
            }
            assert_eq!(found[4..], [None, None]);
        }
    }
}
