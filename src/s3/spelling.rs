//! When two names are one for a storage service.
//!
//! A letter with an accent can be one character in Unicode or several: `é`, or an `e` and
//! the accent. Names that differ only in this look alike, and Cloudflare takes them for
//! one object, whose name in listings is the last one that it was written with. A copy
//! that is not aware of this lets one file replace another, and deletes what it has just
//! copied as an object that has no source. Other services tell such names apart.
use anyhow::{bail, Result};
use icu_normalizer::ComposingNormalizerBorrowed;
use std::{borrow::Cow, collections::HashMap};

/// How a service tells names apart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Spelling {
    /// Any two that are not the same bytes.
    #[default]
    Exact,
    /// As Cloudflare does.
    Composed,
}

impl Spelling {
    /// `name` in a form that is the same for all names that the service takes for it.
    /// It is a new one only if the service encodes `name` in another way.
    pub fn of(self, name: &str) -> Cow<'_, str> {
        match self {
            Self::Composed if !name.is_ascii() => {
                ComposingNormalizerBorrowed::new_nfc().normalize(name)
            }
            _ => name.into(),
        }
    }

    pub fn of_path(self, path: &[u8]) -> Cow<'_, [u8]> {
        if self == Self::Composed && !path.is_ascii() {
            if let Ok(Cow::Owned(path)) = std::str::from_utf8(path).map(|path| self.of(path)) {
                return path.into_bytes().into();
            }
        }
        path.into()
    }

    /// Whether an object can be there although a listing does not show its `name`.
    pub fn hides(self, name: &str) -> bool {
        self == Self::Composed && !name.is_ascii()
    }

    /// Refuse to write two objects of which one would replace the other. No two of
    /// `names` are the same.
    pub fn tell_apart<'a>(self, names: impl Iterator<Item = &'a str> + Clone) -> Result<()> {
        if self == Self::Exact {
            return Ok(());
        }
        let refuse = |one: &str, other: &str| {
            bail!("Cloudflare R2 takes the names {one:?} and {other:?} for one object")
        };
        // One of the two is encoded in another way than the service does it. Few are.
        let mut respelled = HashMap::new();
        for name in names.clone() {
            if let Cow::Owned(one) = self.of(name) {
                if let Some(other) = respelled.insert(one, name) {
                    return refuse(other, name);
                }
            }
        }
        if respelled.is_empty() {
            return Ok(());
        }
        for name in names {
            if let Some(other) = respelled.get(name) {
                return refuse(other, name);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_one_if_only_their_encoding_differs() {
        for (names, one) in [
            (["caf\u{e9}/x", "cafe\u{301}/x"], true),
            // Accents in another order, a letter of Korean, and the sign for Ångström.
            (["a\u{323}\u{302}", "a\u{302}\u{323}"], true),
            (["\u{ac01}", "\u{1100}\u{1161}\u{11a8}"], true),
            (["\u{c5}", "\u{212b}"], true),
            // The sign for Kelvin, and two that are Greek: they become ASCII.
            (["300K", "300\u{212a}"], true),
            ([";", "\u{37e}"], true),
            (["`", "\u{1fef}"], true),
            (["cafe", "caf\u{e9}"], false),
            (["CAF\u{c9}", "caf\u{e9}"], false),
            (["\u{fb01}", "fi"], false),
        ] {
            let spelling = Spelling::Composed;
            let [a, b] = names.map(|name| spelling.of(name));
            assert_eq!(a == b, one, "{names:?}");
            let [a, b] = names.map(|name| spelling.of_path(name.as_bytes()));
            assert_eq!(a == b, one, "{names:?}");
            let others = ["a", "\u{f6}", "o\u{308}x"];
            for [a, b] in [names, [names[1], names[0]]] {
                let all = [a].into_iter().chain(others).chain([b]);
                assert_eq!(spelling.tell_apart(all.clone()).is_err(), one, "{names:?}");
                Spelling::Exact.tell_apart(all).unwrap();
            }
            assert_ne!(Spelling::Exact.of(names[0]), Spelling::Exact.of(names[1]));
        }
        assert_eq!(&*Spelling::Composed.of_path(b"caf\xe9"), b"caf\xe9");
    }
}
