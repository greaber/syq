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
//! Times are compared exactly here. Where the copy is more lenient, as with a
//! filesystem that keeps them less precisely, the digests differ, and the sender
//! looks at the entries themselves.

use crate::proto::{flags, CompareRule, Entry, Kind};

pub(crate) type TreeDigest = [u8; 16];

/// The digest of a group of directories with these digests, one after the other.
pub(crate) fn of_all(directories: &[u8]) -> TreeDigest {
    digest(blake3::Hasher::new(), directories)
}

fn digest(mut hasher: blake3::Hasher, rest: &[u8]) -> TreeDigest {
    let mut digest = TreeDigest::default();
    hasher.update(rest).finalize_xof().fill(&mut digest);
    digest
}

/// The digest of a directory.
pub(crate) struct Digester {
    rule: CompareRule,
    /// What is not hashed yet.
    buffer: Vec<u8>,
    /// It is larger than all that most directories hold, and a sender has many
    /// of these that it has yet to read.
    hasher: Option<Box<blake3::Hasher>>,
}

impl Digester {
    /// Of this `directory`. Everything in it follows by `add`.
    pub(crate) fn new(rule: CompareRule, directory: &Entry) -> Self {
        let mut digester = Self {
            rule,
            buffer: Vec::new(),
            hasher: None,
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
        self.buffer.push(kind);
        self.describe_bytes(name);
        match entry.kind {
            // It is described by itself.
            Kind::Dir => {}
            Kind::File => {
                self.buffer.extend(entry.size.to_le_bytes());
                self.buffer.extend(entry.mtime.to_le_bytes());
                if self.rule.nanoseconds {
                    self.buffer.extend(entry.mtime_nsec.to_le_bytes());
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
        self.flush();
        true
    }

    fn describe_bytes(&mut self, bytes: &[u8]) {
        self.buffer.extend((bytes.len() as u32).to_le_bytes());
        self.buffer.extend(bytes);
    }

    fn describe_metadata(&mut self, entry: &Entry, compared: u8) {
        if compared & flags::TIMES != 0 {
            self.buffer.extend(entry.mtime.to_le_bytes());
            self.buffer.extend(entry.mtime_nsec.to_le_bytes());
        }
        if compared & flags::MODE != 0 {
            self.buffer.extend((entry.mode & 0o7777).to_le_bytes());
        }
        if compared & flags::OWNER != 0 {
            self.buffer.extend(entry.uid.to_le_bytes());
        }
        if compared & flags::GROUP != 0 {
            self.buffer.extend(entry.gid.to_le_bytes());
        }
    }

    /// Hash in large pieces, which is faster.
    fn flush(&mut self) {
        if self.buffer.len() >= 16 << 10 {
            let hasher = self.hasher.get_or_insert_with(Default::default);
            hasher.update(&self.buffer);
            self.buffer.clear();
        }
    }

    pub(crate) fn finish(self) -> TreeDigest {
        digest(*self.hasher.unwrap_or_default(), &self.buffer)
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
        }
    }

    fn digest_of(rule: CompareRule, directory: &Entry, entries: &[(&str, Entry)]) -> TreeDigest {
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
            let mut digests = Vec::new();
            for entries in directories {
                let mut digester = Digester::new(rule(ALL), &directory);
                for (name, entry) in *entries {
                    assert!(digester.add(name.as_bytes(), entry));
                }
                digests.extend(digester.finish());
            }
            of_all(&digests)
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
