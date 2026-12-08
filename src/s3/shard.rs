//! `--shard K/N`: a deterministic division of a copy between buckets that
//! needs no coordination between the commands that run its shards.
//!
//! A shard owns whole *units*: each name directly under a source prefix,
//! either an object (`name`) or a subprefix with everything beneath it
//! (`name/`). A unit belongs to shard `1 + xxh3_64(name) mod N`, with `name`
//! taken without its trailing slash: an object and a subprefix of the same
//! name belong to the same shard, as pruning's protection of what lies
//! beneath a selected object needs. The owner of
//! a unit depends on its name alone, so every command, whenever it starts and
//! whatever else the bucket holds by then, agrees on it: the shards' units
//! never overlap and together leave nothing out. A shard lists the names
//! directly under the prefix and then only its own subprefixes.
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shard {
    /// From 1 to `count`.
    pub index: u32,
    pub count: u32,
}

impl FromStr for Shard {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid =
            || format!("invalid shard {text:?}: expected K/N with 1 <= K <= N, as in 3/16");
        let (index, count) = text.split_once('/').ok_or_else(invalid)?;
        let number = |text: &str| {
            (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
                .then(|| text.parse::<u32>().ok())
                .flatten()
        };
        let (index, count) = (
            number(index).ok_or_else(invalid)?,
            number(count).ok_or_else(invalid)?,
        );
        if index == 0 || count == 0 || index > count {
            return Err(invalid());
        }
        Ok(Self { index, count })
    }
}

impl std::fmt::Display for Shard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.index, self.count)
    }
}

impl Shard {
    /// Whether this shard owns the unit `name`, a name directly under the
    /// source prefix as [`unit`] gives it.
    pub fn owns(&self, name: &str) -> bool {
        owner(name, self.count) == self.index
    }
}

/// The shard, from 1 to `count`, that owns the unit `name`.
pub(crate) fn owner(name: &str, count: u32) -> u32 {
    let name = name.strip_suffix('/').unwrap_or(name);
    (xxhash_rust::xxh3::xxh3_64(name.as_bytes()) % u64::from(count)) as u32 + 1
}

/// The unit of a key relative to the source prefix: its first name, with
/// the slash after it when there is one, so that the object `a` and the
/// subprefix `a/` are different units.
pub(crate) fn unit(relative: &str) -> &str {
    match relative.find('/') {
        Some(slash) => &relative[..=slash],
        None => relative,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_k_of_n_and_refuses_anything_else() {
        assert_eq!(
            "3/16".parse(),
            Ok(Shard {
                index: 3,
                count: 16
            })
        );
        assert_eq!("1/1".parse(), Ok(Shard { index: 1, count: 1 }));
        for invalid in [
            "0/4",
            "5/4",
            "1/0",
            "0/0",
            "4",
            "/4",
            "1/",
            "a/4",
            "1/4/2",
            "-1/4",
            "+1/4",
            " 1/4",
            "1/99999999999",
        ] {
            assert!(invalid.parse::<Shard>().is_err(), "{invalid}");
        }
        assert_eq!(Shard { index: 2, count: 5 }.to_string(), "2/5");
    }

    #[test]
    fn units_are_the_first_name_under_the_prefix() {
        assert_eq!(unit("a/b/c"), "a/");
        assert_eq!(unit("a/"), "a/");
        assert_eq!(unit("a"), "a");
        assert_eq!(unit(""), "");
    }

    #[test]
    fn every_unit_has_exactly_one_owner_and_owners_are_stable() {
        for count in [1, 2, 3, 4, 7, 16, 100] {
            let mut sizes = vec![0usize; count as usize];
            for n in 0..5000 {
                let name = format!("prefix-{n}/");
                let owners: Vec<u32> = (1..=count)
                    .filter(|&index| Shard { index, count }.owns(&name))
                    .collect();
                assert_eq!(owners.len(), 1, "{name} of {count}");
                assert_eq!(owners[0], owner(&name, count));
                sizes[owners[0] as usize - 1] += 1;
            }
            // Names spread across the shards.
            let expected = 5000 / count as usize;
            assert!(
                sizes.iter().all(|&size| size * 2 > expected),
                "{count}: {sizes:?}"
            );
        }
        // The hash is a fixed function of the name: every machine, and every
        // later version, must agree on it.
        assert_eq!(
            xxhash_rust::xxh3::xxh3_64(b"logs") % 16 + 1,
            u64::from(owner("logs/", 16))
        );
        // An object and the subprefix of its name go together.
        for name in ["f2", "logs", "2026-12-01", ""] {
            assert_eq!(owner(name, 7), owner(&format!("{name}/"), 7), "{name}");
        }
        assert_eq!(xxhash_rust::xxh3::xxh3_64(b""), 0x2d06800538d394c2);
    }
}
