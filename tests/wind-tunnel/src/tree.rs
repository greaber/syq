//! A file tree in memory. Source files hold a pattern computed from the file
//! and offset, so a tree of any size needs no storage and every copied byte
//! can be checked.

use crate::model::mix;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const ROOT: u64 = 1;

/// Fill `out` with the contents of the file `seed` names, from `offset`.
pub fn pattern(seed: u64, offset: u64, out: &mut [u8]) {
    let mut at = offset;
    let mut rest = out;
    while !rest.is_empty() {
        let word = mix(seed ^ (at / 8).wrapping_mul(0xd6e8_feb8_6659_fd93)).to_le_bytes();
        let skip = (at % 8) as usize;
        let count = (8 - skip).min(rest.len());
        rest[..count].copy_from_slice(&word[skip..skip + count]);
        rest = &mut rest[count..];
        at += count as u64;
    }
}

#[derive(Clone, Debug)]
pub enum Content {
    Pattern { seed: u64, len: u64 },
    Bytes(Vec<u8>),
}

impl Content {
    pub fn len(&self) -> u64 {
        match self {
            Self::Pattern { len, .. } => *len,
            Self::Bytes(bytes) => bytes.len() as u64,
        }
    }

    pub fn read(&self, offset: u64, size: usize) -> Vec<u8> {
        let size = (self.len().saturating_sub(offset)).min(size as u64) as usize;
        match self {
            Self::Pattern { seed, .. } => {
                let mut out = vec![0; size];
                pattern(*seed, offset, &mut out);
                out
            }
            Self::Bytes(bytes) if size == 0 => bytes[..0].to_vec(),
            Self::Bytes(bytes) => bytes[offset as usize..offset as usize + size].to_vec(),
        }
    }

    /// The contents as bytes that can change.
    pub fn bytes(&mut self) -> &mut Vec<u8> {
        if let Self::Pattern { len, .. } = *self {
            *self = Self::Bytes(self.read(0, len as usize));
        }
        match self {
            Self::Bytes(bytes) => bytes,
            Self::Pattern { .. } => unreachable!(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Children {
    names: HashMap<Vec<u8>, u64>,
    /// Entries by the position a directory read resumes from.
    order: BTreeMap<u64, (Vec<u8>, u64)>,
    next: u64,
}

impl Children {
    pub fn get(&self, name: &[u8]) -> Option<u64> {
        self.names.get(name).map(|position| self.order[position].1)
    }

    pub fn insert(&mut self, name: &[u8], node: u64) {
        self.next += 1;
        self.names.insert(name.to_vec(), self.next);
        self.order.insert(self.next, (name.to_vec(), node));
    }

    pub fn remove(&mut self, name: &[u8]) -> Option<u64> {
        let position = self.names.remove(name)?;
        self.order.remove(&position).map(|(_, node)| node)
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Entries after `position`, each with its own.
    pub fn after(&self, position: u64) -> impl Iterator<Item = (u64, &[u8], u64)> {
        self.order
            .range(position + 1..)
            .map(|(position, (name, node))| (*position, name.as_slice(), *node))
    }
}

#[derive(Debug)]
pub enum Body {
    Directory(Children),
    File(Content),
    Link(Vec<u8>),
}

#[derive(Debug)]
pub struct Node {
    pub body: Body,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    /// Modification and change times: seconds, nanoseconds.
    pub modified: (u64, u32),
    pub changed: (u64, u32),
    /// When a request last changed it, on the clock copies are timed with.
    /// Zero for what a tree was filled with.
    pub touched: u64,
}

impl Node {
    pub fn new(body: Body, permissions: u32, modified: (u64, u32)) -> Self {
        let kind = match body {
            Body::Directory(_) => libc::S_IFDIR,
            Body::File(_) => libc::S_IFREG,
            Body::Link(_) => libc::S_IFLNK,
        };
        Self {
            links: if kind == libc::S_IFDIR { 2 } else { 1 },
            body,
            mode: kind | (permissions & 0o7777),
            uid: 0,
            gid: 0,
            modified,
            changed: modified,
            touched: 0,
        }
    }
}

/// The files a copy is given. `version` changes every file's contents and
/// modification time, and nothing else.
#[derive(Clone, Debug)]
pub struct FileSet {
    sizes: Vec<u64>,
    per_directory: u64,
    seed: u64,
}

pub struct SetFile {
    pub directory: String,
    pub name: String,
    pub size: u64,
    pub seed: u64,
    pub modified: (u64, u32),
}

/// Every file was last changed at a nanosecond of its own, counted from here.
/// That tells files apart when a copy sets their times, whatever it called
/// them until then.
const NANOSECOND: u32 = 123_000_000;

/// The file that was last changed at a nanosecond, if any was.
pub fn changed_at(nanosecond: u32) -> Option<u64> {
    nanosecond.checked_sub(NANOSECOND).map(u64::from)
}

impl FileSet {
    /// `groups` holds how many files there are of each size. The sizes are
    /// dealt out through the tree in an order that depends on `seed`.
    pub fn new(groups: &[(u64, u64)], per_directory: u64, seed: u64) -> Self {
        let mut sizes: Vec<u64> = groups
            .iter()
            .flat_map(|&(count, size)| std::iter::repeat_n(size, count as usize))
            .collect();
        for place in (1..sizes.len()).rev() {
            let other = mix(seed ^ mix(place as u64)) % (place as u64 + 1);
            sizes.swap(place, other as usize);
        }
        Self {
            sizes,
            per_directory: per_directory.max(1),
            seed,
        }
    }

    /// Files whose sizes follow one another in turn, all in one directory.
    pub fn in_turn(count: u64, sizes: &[u64], seed: u64) -> Self {
        Self {
            sizes: sizes.iter().copied().cycle().take(count as usize).collect(),
            per_directory: u64::MAX,
            seed,
        }
    }

    pub fn count(&self) -> u64 {
        self.sizes.len() as u64
    }

    pub fn file(&self, index: u64, version: u64) -> SetFile {
        SetFile {
            directory: format!("d{:04}", index / self.per_directory),
            name: format!("f{index:07}"),
            size: self.sizes[index as usize],
            seed: mix(self.seed ^ mix(index ^ (version << 40))),
            modified: (1_700_000_000 + version * 1000, NANOSECOND + index as u32),
        }
    }
}

pub struct Tree {
    pub nodes: HashMap<u64, Node>,
    next: u64,
}

impl Tree {
    /// The first file of a tree whose files are all in one directory.
    pub const FIRST: u64 = ROOT + 2;

    /// The node at a path of two names.
    pub fn find(&mut self, directory: &str, name: &str) -> Option<&Node> {
        let parent = self.children(ROOT)?.get(directory.as_bytes())?;
        let node = self.children(parent)?.get(name.as_bytes())?;
        self.nodes.get(&node)
    }

    pub fn new() -> Self {
        let root = Node::new(
            Body::Directory(Children::default()),
            0o755,
            (1_700_000_000, 0),
        );
        Self {
            nodes: HashMap::from([(ROOT, root)]),
            next: ROOT,
        }
    }

    pub fn add(&mut self, node: Node) -> u64 {
        self.next += 1;
        self.nodes.insert(self.next, node);
        self.next
    }

    pub fn children(&mut self, directory: u64) -> Option<&mut Children> {
        match &mut self.nodes.get_mut(&directory)?.body {
            Body::Directory(children) => Some(children),
            _ => None,
        }
    }

    pub fn put(&mut self, directory: u64, name: &[u8], node: Node) -> u64 {
        let id = self.add(node);
        self.children(directory).unwrap().insert(name, id);
        id
    }

    /// Write a version of the set into the tree, replacing files already there.
    pub fn fill(&mut self, files: &FileSet, version: u64) {
        for index in 0..files.count() {
            let file = files.file(index, version);
            let directory = file.directory.as_bytes();
            let parent = match self.children(ROOT).unwrap().get(directory) {
                Some(parent) => parent,
                None => {
                    let node = Node::new(
                        Body::Directory(Children::default()),
                        0o755,
                        (1_700_000_000, 0),
                    );
                    self.put(ROOT, directory, node)
                }
            };
            let content = Content::Pattern {
                seed: file.seed,
                len: file.size,
            };
            let node = Node::new(Body::File(content), 0o644, file.modified);
            match self.children(parent).unwrap().get(file.name.as_bytes()) {
                Some(existing) => {
                    self.nodes.insert(existing, node);
                }
                None => {
                    self.put(parent, file.name.as_bytes(), node);
                }
            }
        }
    }

    /// Files that are not the copied version's regular file with its contents
    /// and modification time, and entries that should not be there.
    pub fn verify(&self, files: &FileSet, version: u64) -> (u64, u64) {
        let (mut wrong, mut extra) = (0, 0);
        let (mut directories, mut names) = (HashSet::new(), HashSet::new());
        let mut expected = vec![0; 1 << 20];
        let Some(Node {
            body: Body::Directory(root_children),
            ..
        }) = self.nodes.get(&ROOT)
        else {
            return (files.count(), 0);
        };
        for index in 0..files.count() {
            let file = files.file(index, version);
            let right = (|| {
                let dir_id = root_children.get(file.directory.as_bytes())?;
                let Body::Directory(dir_children) = &self.nodes.get(&dir_id)?.body else {
                    return None;
                };
                let file_id = dir_children.get(file.name.as_bytes())?;
                let node = self.nodes.get(&file_id)?;
                let Body::File(content) = &node.body else {
                    return None;
                };
                if content.len() != file.size || node.modified != file.modified {
                    return None;
                }
                match content {
                    Content::Pattern { seed, len } if *seed == file.seed && *len == file.size => {
                        Some(())
                    }
                    Content::Pattern { seed, .. } => {
                        let mut actual = vec![0; expected.len().min(file.size as usize)];
                        let mut at = 0;
                        while at < file.size {
                            let part = (file.size - at).min(expected.len() as u64) as usize;
                            pattern(file.seed, at, &mut expected[..part]);
                            pattern(*seed, at, &mut actual[..part]);
                            if actual[..part] != expected[..part] {
                                return None;
                            }
                            at += part as u64;
                        }
                        Some(())
                    }
                    Content::Bytes(bytes) => {
                        let mut at = 0;
                        while at < file.size {
                            let part = (file.size - at).min(expected.len() as u64) as usize;
                            pattern(file.seed, at, &mut expected[..part]);
                            if bytes[at as usize..at as usize + part] != expected[..part] {
                                return None;
                            }
                            at += part as u64;
                        }
                        Some(())
                    }
                }
            })()
            .is_some();
            wrong += u64::from(!right);
            names.insert(Path::new(&file.directory).join(&file.name));
            directories.insert(PathBuf::from(file.directory));
        }
        let mut unread = vec![(ROOT, PathBuf::new())];
        while let Some((dir_id, directory)) = unread.pop() {
            let Some(Node {
                body: Body::Directory(children),
                ..
            }) = self.nodes.get(&dir_id)
            else {
                continue;
            };
            for (_, entry_name, child_id) in children.after(0) {
                let name = directory.join(OsStr::from_bytes(entry_name));
                match self.nodes.get(&child_id).map(|node| &node.body) {
                    Some(Body::Directory(_)) => {
                        extra += u64::from(!directories.contains(&name));
                        unread.push((child_id, name));
                    }
                    Some(Body::File(_)) => {
                        extra += u64::from(!names.contains(&name));
                    }
                    _ => {
                        extra += 1;
                    }
                }
            }
        }
        (wrong, extra)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_reads_the_same_from_any_offset() {
        let mut whole = vec![0; 1000];
        pattern(9, 0, &mut whole);
        for (offset, size) in [(0, 1), (3, 8), (7, 900), (993, 7)] {
            let mut part = vec![0; size];
            pattern(9, offset as u64, &mut part);
            assert_eq!(part, whole[offset..offset + size]);
        }
        let content = Content::Pattern { seed: 9, len: 1000 };
        assert_eq!(content.read(990, 100), whole[990..]);
        assert!(content.read(1000, 100).is_empty());
    }

    #[test]
    fn a_new_version_changes_contents_and_time_but_not_the_layout() {
        let files = FileSet::new(&[(90, 4096), (10, 1 << 20)], 25, 3);
        assert_eq!(files.sizes.iter().sum::<u64>(), 90 * 4096 + 10 * (1 << 20));
        let mut tree = Tree::new();
        tree.fill(&files, 0);
        let before = tree.nodes.len();
        tree.fill(&files, 1);
        assert_eq!((before, tree.nodes.len()), (1 + 4 + 100, 1 + 4 + 100));
        let (old, new) = (files.file(42, 0), files.file(42, 1));
        assert_eq!((&old.name, old.size), (&new.name, new.size));
        assert!(old.seed != new.seed && old.modified < new.modified);
        assert_eq!(changed_at(new.modified.1), Some(42));
        // Directories have none.
        assert_eq!(changed_at(0), None);
    }

    #[test]
    fn verify_checks_contents_times_and_extra_entries_in_memory() {
        let files = FileSet::new(&[(2, 32)], 1, 7);
        let mut tree = Tree::new();
        tree.fill(&files, 1);
        assert_eq!(tree.verify(&files, 1), (0, 0));
        assert_eq!(tree.verify(&files, 0), (2, 0));

        // Written bytes (as FUSE writes produce) verify identically to patterns.
        let f0 = files.file(0, 1);
        let id0 = tree
            .children(ROOT)
            .unwrap()
            .get(f0.directory.as_bytes())
            .unwrap();
        let file0 = tree.children(id0).unwrap().get(f0.name.as_bytes()).unwrap();
        tree.nodes.get_mut(&file0).unwrap().body = Body::File(Content::Bytes({
            let mut bytes = vec![0; f0.size as usize];
            pattern(f0.seed, 0, &mut bytes);
            bytes
        }));
        assert_eq!(tree.verify(&files, 1), (0, 0));

        // A corrupted byte or wrong mtime is flagged.
        if let Body::File(Content::Bytes(bytes)) = &mut tree.nodes.get_mut(&file0).unwrap().body {
            bytes[5] ^= 0xff;
        }
        assert_eq!(tree.verify(&files, 1), (1, 0));
        if let Body::File(Content::Bytes(bytes)) = &mut tree.nodes.get_mut(&file0).unwrap().body {
            bytes[5] ^= 0xff;
        }
        tree.nodes.get_mut(&file0).unwrap().modified.0 += 1;
        assert_eq!(tree.verify(&files, 1), (1, 0));
        tree.nodes.get_mut(&file0).unwrap().modified = f0.modified;

        // Extra symlink, extra nested directory + file, and symlink replacing a file.
        tree.put(
            id0,
            b"extra",
            Node::new(Body::Link(b"target".to_vec()), 0o777, (0, 0)),
        );
        assert_eq!(tree.verify(&files, 1), (0, 1));
        let extra_dir = tree.put(
            ROOT,
            b"unexpected",
            Node::new(Body::Directory(Children::default()), 0o755, (0, 0)),
        );
        tree.put(
            extra_dir,
            b"stray",
            Node::new(Body::File(Content::Bytes(Vec::new())), 0o644, (0, 0)),
        );
        assert_eq!(tree.verify(&files, 1), (0, 3));
        tree.nodes.get_mut(&file0).unwrap().body = Body::Link(b"nope".to_vec());
        assert_eq!(tree.verify(&files, 1), (1, 4));
    }
}
