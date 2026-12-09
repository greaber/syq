//! `--shard K/N`: one of N copies that together copy one prefix, each run
//! without knowing of the others.
//!
//! A shard takes the keys whose top-level name it owns: the part of a key,
//! beneath the copied prefix, before its first slash. A file `a`, a directory
//! marker `a/` and everything beneath `a/` share the name `a`, so they
//! belong to one shard, and no two shards ever plan the same path or
//! anything beneath it. Ownership is a fixed hash of the name, so every
//! build on every machine divides a prefix the same way.
use anyhow::Result;

/// Shard `index` of `count`, counted from one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shard {
    index: u32,
    count: u32,
}

impl std::str::FromStr for Shard {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        // Digits alone: no sign, space or leading zero, which also rules
        // out a shard or a count of zero.
        let number = |digits: &str| -> Option<u32> {
            (digits.bytes().all(|byte| byte.is_ascii_digit()) && !digits.starts_with('0'))
                .then(|| digits.parse().ok())
                .flatten()
        };
        let parsed = text
            .split_once('/')
            .and_then(|(index, count)| Some((number(index)?, number(count)?)));
        match parsed {
            Some((index, count)) if index <= count => Ok(Self { index, count }),
            Some((index, count)) => Err(format!(
                "shard {index} is not one of {count}; expected K/N with K from 1 to N"
            )),
            None => Err("expected K/N, such as 3/8: shard K of N, counted from 1".into()),
        }
    }
}

impl std::fmt::Display for Shard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.index, self.count)
    }
}

impl Shard {
    /// Whether this shard takes the top-level name `name`.
    ///
    /// The first eight bytes of the name's BLAKE3 hash, as a little-endian
    /// number, choose the shard. A test pins the result: changing it would
    /// let two builds copy one name twice, or leave it to neither.
    pub(crate) fn owns(self, name: &str) -> bool {
        let hash = blake3::hash(name.as_bytes());
        let value = u64::from_le_bytes(hash.as_bytes()[..8].try_into().unwrap());
        value % u64::from(self.count) + 1 == u64::from(self.index)
    }

    /// Whether this shard takes the key `relative` of the copied prefix.
    pub(crate) fn owns_key(self, relative: &str) -> bool {
        self.owns(top_level(relative))
    }
}

/// The top-level name of a key beneath the copied prefix.
pub(crate) fn top_level(relative: &str) -> &str {
    relative.split('/').next().unwrap_or_default()
}

/// Refuse the buckets a sharded copy cannot list in order.
pub(crate) fn check_buckets(buckets: [&str; 2]) -> Result<()> {
    for bucket in buckets {
        anyhow::ensure!(
            !bucket.ends_with("--x-s3") && !bucket.ends_with("--xa-s3"),
            "--shard is not supported for S3 directory buckets, which do not list keys in order: {bucket}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shard(text: &str) -> Shard {
        text.parse().unwrap()
    }

    #[test]
    fn parses_only_a_shard_of_a_count() {
        assert_eq!(shard("1/1"), Shard { index: 1, count: 1 });
        assert_eq!(shard("3/8"), Shard { index: 3, count: 8 });
        assert_eq!(shard("8/8").to_string(), "8/8");
        for bad in [
            "",
            "1",
            "/",
            "1/",
            "/8",
            "0/8",
            "9/8",
            "1/0",
            "0/0",
            "01/8",
            "1/08",
            "+1/8",
            "1/+8",
            "-1/8",
            " 1/8",
            "1/8 ",
            "1 / 8",
            "1/8/2",
            "1.0/8",
            "a/8",
            "1/b",
            "1/8x",
            "4294967296/4294967297",
        ] {
            assert!(bad.parse::<Shard>().is_err(), "{bad:?}");
        }
        assert!("9/8"
            .parse::<Shard>()
            .unwrap_err()
            .contains("is not one of 8"));
    }

    #[test]
    fn a_name_and_everything_beneath_it_share_a_shard() {
        for (key, name) in [
            ("a", "a"),
            ("a/", "a"),
            ("a/child", "a"),
            ("a/deep/er", "a"),
            ("a//", "a"),
            ("a.txt", "a.txt"),
            ("", ""),
            ("/x", ""),
        ] {
            assert_eq!(top_level(key), name, "{key:?}");
        }
        for count in [2, 3, 8, 64] {
            for index in 1..=count {
                let shard = Shard { index, count };
                assert_eq!(shard.owns_key("a"), shard.owns_key("a/"));
                assert_eq!(shard.owns_key("a"), shard.owns_key("a/child"));
            }
        }
    }

    #[test]
    fn each_name_has_exactly_one_shard() {
        for count in [1, 2, 3, 7, 8, 100] {
            for name in ["", "a", "b", "logs", "2026-01-01", "ünïcode", "a b"] {
                let owners = (1..=count)
                    .filter(|&index| Shard { index, count }.owns(name))
                    .count();
                assert_eq!(owners, 1, "{name:?} of {count}");
            }
        }
    }

    /// The division of names among shards is part of the command's contract:
    /// shards run by different builds must agree on it.
    #[test]
    fn ownership_is_pinned() {
        let owner = |name: &str, count: u32| {
            (1..=count)
                .find(|&index| Shard { index, count }.owns(name))
                .unwrap()
        };
        let pinned: Vec<(u32, u32)> = ["", "a", "b", "logs", "data", "2026-01-01", "ünïcode"]
            .iter()
            .map(|name| (owner(name, 2), owner(name, 8)))
            .collect();
        assert_eq!(pinned, PINNED);
    }

    const PINNED: [(u32, u32); 7] = [(2, 8), (2, 8), (1, 1), (2, 8), (1, 1), (1, 1), (1, 7)];

    #[test]
    fn names_spread_evenly() {
        let count = 8;
        let mut owned = [0usize; 8];
        for name in 0..8000 {
            let name = format!("object-{name}");
            let index = (1..=count)
                .find(|&index| Shard { index, count }.owns(&name))
                .unwrap();
            owned[index as usize - 1] += 1;
        }
        assert!(
            owned.iter().all(|&names| (800..1200).contains(&names)),
            "{owned:?}"
        );
    }

    #[test]
    fn directory_buckets_are_refused() {
        assert!(check_buckets(["data", "backup"]).is_ok());
        for bucket in ["fast--usw2-az1--x-s3", "point--usw2-az1--xa-s3"] {
            let error = check_buckets(["data", bucket]).unwrap_err().to_string();
            assert!(error.contains("directory buckets"), "{error}");
        }
    }
}
