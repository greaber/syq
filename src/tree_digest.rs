//! One digest for what a copy would find at the destination of a few directories.
//!
//! A sender that has read directories of its source tells what it would take for
//! unchanged at their destination in 16 bytes, and the receiver finds out whether
//! that is so from its own directories (`Request::CompareDirectories`). Both
//! describe a directory in the same way: what the copy compares of the directory
//! itself, and then the name of everything in it, in byte order, with what the
//! copy compares of that. So the digests only agree if there is nothing that the
//! copy would do in these directories, and nothing in them that it doesn't know.
//!
//! Owners and groups have a digest of their own. Often a receiver can't set those of
//! the source, and then nothing else differs (`ComparedGroup::SameButOwner`).
//!
//! Times are compared exactly here. Where the copy is more lenient, as with a
//! filesystem that keeps them less precisely, the digests differ, and the sender
//! looks at the entries themselves.

use crate::proto::{flags, CompareRule, Entry, Kind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

type TreeDigest = [u8; 16];

/// Of a directory, or of a few together.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Digests {
    pub owners: TreeDigest,
    /// Of everything else.
    pub rest: TreeDigest,
}

/// What a digest is made of, one piece after the other.
#[derive(Default)]
struct Pieces {
    /// What is not hashed yet.
    buffer: Vec<u8>,
    /// It is larger than all that most directories hold, and a sender has many
    /// of these that it has yet to read.
    hasher: Option<Box<blake3::Hasher>>,
}

impl Pieces {
    /// Hash in large pieces, which is faster.
    fn flush(&mut self) {
        if self.buffer.len() >= 16 << 10 {
            let hasher = self.hasher.get_or_insert_with(Default::default);
            hasher.update(&self.buffer);
            self.buffer.clear();
        }
    }

    fn finish(self) -> TreeDigest {
        let mut hasher = *self.hasher.unwrap_or_default();
        let mut digest = TreeDigest::default();
        hasher.update(&self.buffer);
        hasher.finalize_xof().fill(&mut digest);
        digest
    }
}

/// The digests of a group of directories, from those of each, one after the other.
#[derive(Default)]
pub(crate) struct GroupDigester {
    owners: Pieces,
    rest: Pieces,
}

impl GroupDigester {
    pub(crate) fn add(&mut self, directory: Digests) {
        self.owners.buffer.extend(directory.owners);
        self.rest.buffer.extend(directory.rest);
    }

    pub(crate) fn finish(self) -> Digests {
        Digests {
            owners: self.owners.finish(),
            rest: self.rest.finish(),
        }
    }
}

/// The digests of a directory.
pub(crate) struct Digester {
    rule: CompareRule,
    /// The groups that are in the digest of the owners.
    pub(crate) gids: BTreeSet<u32>,
    owners: Pieces,
    rest: Pieces,
}

impl Digester {
    /// Of this `directory`. Everything in it follows by `add`.
    pub(crate) fn new(rule: CompareRule, directory: &Entry) -> Self {
        let mut digester = Self {
            rule,
            gids: BTreeSet::new(),
            owners: Pieces::default(),
            rest: Pieces::default(),
        };
        digester.describe_metadata(directory, rule.directory_flags);
        digester
    }

    /// Add what has this name. Return false if only the plan can compare it.
    pub(crate) fn add(&mut self, name: &[u8], entry: &Entry) -> bool {
        let kind = match entry.kind {
            Kind::File => 1,
            Kind::Dir => 2,
            Kind::Symlink => 3,
            _ => return false,
        };
        self.rest.buffer.push(kind);
        self.describe_bytes(name);
        match entry.kind {
            // It is described by itself.
            Kind::Dir => {}
            Kind::File => {
                let buffer = &mut self.rest.buffer;
                buffer.extend(entry.size.to_le_bytes());
                buffer.extend(entry.mtime.to_le_bytes());
                if self.rule.nanoseconds {
                    buffer.extend(entry.mtime_nsec.to_le_bytes());
                }
                self.describe_metadata(entry, self.rule.file_flags & !flags::TIMES);
            }
            _ => {
                let Some(target) = &entry.link else {
                    return false;
                };
                self.describe_bytes(target);
                self.describe_metadata(entry, self.rule.link_flags);
            }
        }
        self.owners.flush();
        self.rest.flush();
        true
    }

    fn describe_bytes(&mut self, bytes: &[u8]) {
        self.rest.buffer.extend((bytes.len() as u32).to_le_bytes());
        self.rest.buffer.extend(bytes);
    }

    fn describe_metadata(&mut self, entry: &Entry, compared: u8) {
        let (owners, rest) = (&mut self.owners.buffer, &mut self.rest.buffer);
        if compared & flags::TIMES != 0 {
            rest.extend(entry.mtime.to_le_bytes());
            rest.extend(entry.mtime_nsec.to_le_bytes());
        }
        if compared & flags::MODE != 0 {
            rest.extend((entry.mode & 0o7777).to_le_bytes());
        }
        if compared & flags::OWNER != 0 {
            owners.extend(entry.uid.to_le_bytes());
        }
        if compared & flags::GROUP != 0 {
            owners.extend(entry.gid.to_le_bytes());
            self.gids.insert(entry.gid);
        }
    }

    pub(crate) fn finish(self) -> Digests {
        Digests {
            owners: self.owners.finish(),
            rest: self.rest.finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(flags: u8) -> CompareRule {
        CompareRule {
            file_flags: flags,
            link_flags: flags,
            directory_flags: flags,
            nanoseconds: false,
            tells_owner: false,
        }
    }

    fn digest_of(rule: CompareRule, directory: &Entry, entries: &[(&str, Entry)]) -> Digests {
        let mut digester = Digester::new(rule, directory);
        for (name, entry) in entries {
            assert!(digester.add(name.as_bytes(), entry));
        }
        digester.finish()
    }

    type Change = (&'static str, fn(&mut Entry));

    const ALL: u8 = flags::MODE | flags::OWNER | flags::GROUP | flags::TIMES;

    fn of_kind(kind: Kind) -> Entry {
        let mut entry = crate::scan::tests::entry();
        entry.kind = kind;
        entry.link = (kind == Kind::Symlink).then(|| b"target".to_vec());
        entry
    }

    #[test]
    fn a_digest_tells_every_difference_that_the_copy_compares() {
        let changes: [Change; 7] = [
            ("size", |it| it.size += 1),
            ("seconds", |it| it.mtime += 1),
            ("nanoseconds", |it| it.mtime_nsec += 1),
            ("mode", |it| it.mode ^= 0o4000),
            ("owner", |it| it.uid += 1),
            ("group", |it| it.gid += 1),
            ("target", |it| {
                it.link = it.link.take().map(|_| b"other".to_vec())
            }),
        ];
        let exact = CompareRule {
            nanoseconds: true,
            ..rule(ALL)
        };
        let least = rule(0);
        for (kind, of_all, of_least) in [
            (Kind::File, &changes[..6], &["size", "seconds"][..]),
            (Kind::Symlink, &changes[1..], &["target"]),
            (Kind::Dir, &[], &[]),
        ] {
            let told: Vec<_> = of_all.iter().map(|(name, _)| *name).collect();
            for (rule, told) in [(exact, &told[..]), (least, of_least)] {
                let (directory, entry) = (of_kind(Kind::Dir), of_kind(kind));
                let before = digest_of(rule, &directory, &[("name", entry.clone())]);
                for (name, change) in &changes {
                    let mut changed = entry.clone();
                    change(&mut changed);
                    let after = digest_of(rule, &directory, &[("name", changed)]);
                    assert_eq!(before != after, told.contains(name), "{kind:?} {name}");
                }
            }
        }
        // Owners and groups have a digest of their own.
        let digests = |change: fn(&mut Entry)| {
            let (mut directory, mut file) = (of_kind(Kind::Dir), of_kind(Kind::File));
            change(&mut directory);
            change(&mut file);
            digest_of(exact, &directory, &[("name", file)])
        };
        let (before, other) = (digests(|_| {}), digests(|it| (it.uid, it.gid) = (7, 8)));
        assert!(before.rest == other.rest && before.owners != other.owners);
        let newer = digests(|it| it.mtime += 1);
        assert!(before.rest != newer.rest && before.owners == newer.owners);
        for (rule, gids) in [(exact, &[7, 8][..]), (least, &[])] {
            let mut directory = of_kind(Kind::Dir);
            directory.gid = 7;
            let mut digester = Digester::new(rule, &directory);
            let mut file = of_kind(Kind::File);
            file.gid = 8;
            digester.add(b"name", &file);
            assert!(digester.gids.iter().eq(gids));
        }
        // And of the directory itself.
        for (name, change) in &changes[1..6] {
            let mut changed = of_kind(Kind::Dir);
            change(&mut changed);
            let same =
                |rule| digest_of(rule, &changed, &[]) == digest_of(rule, &of_kind(Kind::Dir), &[]);
            assert!(!same(rule(ALL)), "{name}");
            assert!(same(rule(0)), "{name}");
        }
    }

    #[test]
    fn a_digest_tells_names_and_where_they_are() {
        let directory = of_kind(Kind::Dir);
        let (file, link) = (of_kind(Kind::File), of_kind(Kind::Symlink));
        let of = |directories: &[&[(&str, &Entry)]]| {
            let mut digests = GroupDigester::default();
            for entries in directories {
                let mut digester = Digester::new(rule(ALL), &directory);
                for (name, entry) in *entries {
                    assert!(digester.add(name.as_bytes(), entry));
                }
                digests.add(digester.finish());
            }
            digests.finish()
        };
        let all = [
            of(&[]),
            of(&[&[]]),
            of(&[&[], &[]]),
            of(&[&[("ab", &file)]]),
            of(&[&[("ab", &directory)]]),
            of(&[&[("ab", &link)]]),
            of(&[&[("a", &file)]]),
            of(&[&[("a", &file), ("b", &file)]]),
            of(&[&[("a", &file)], &[("b", &file)]]),
            of(&[&[("a", &file), ("b", &file)], &[]]),
            of(&[&[], &[("a", &file), ("b", &file)]]),
        ];
        let different: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(different.len(), all.len());
    }

    #[test]
    fn special_files_are_left_to_the_plan() {
        let directory = of_kind(Kind::Dir);
        for kind in [Kind::Fifo, Kind::Socket, Kind::CharDev, Kind::BlockDev] {
            assert!(!Digester::new(rule(ALL), &directory).add(b"name", &of_kind(kind)));
        }
        let mut link = of_kind(Kind::Symlink);
        link.link = None;
        assert!(!Digester::new(rule(ALL), &directory).add(b"name", &link));
    }
}
