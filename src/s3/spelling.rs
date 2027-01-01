//! When two names are one for a storage service.
//!
//! A letter with an accent can be one character in Unicode or several: `é`, or an `e` and
//! the accent. Names that differ only in this look alike, and Cloudflare takes them for
//! the same object, whose name in listings is the last one that it was written with. A
//! copy that is not aware of this lets one file replace another, and deletes what it has
//! just copied as an object that has no source. Other services tell such names apart.
use super::local;
use anyhow::{Context, Result};
use icu_normalizer::ComposingNormalizerBorrowed;
use std::{borrow::Cow, collections::BTreeMap};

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
    pub fn of(self, name: &str) -> Cow<'_, str> {
        match self {
            Self::Composed if !name.is_ascii() => {
                ComposingNormalizerBorrowed::new_nfc().normalize(name)
            }
            _ => name.into(),
        }
    }

    pub fn of_path(self, path: &[u8]) -> Cow<'_, [u8]> {
        match std::str::from_utf8(path).map(|path| self.of(path)) {
            Ok(Cow::Owned(path)) => path.into_bytes().into(),
            _ => path.into(),
        }
    }

    /// [`local::claim`] a `path` at the service.
    pub fn claim(
        self,
        claims: &mut BTreeMap<String, bool>,
        path: &str,
        directory: bool,
    ) -> Result<()> {
        self.explain(path, local::claim(claims, &self.of(path), directory))
    }

    /// Say with an error about a `name` that another one can look just like it.
    pub fn explain<T>(self, name: &str, result: Result<T>) -> Result<T> {
        if self == Self::Exact || name.is_ascii() {
            return result;
        }
        result.context("Cloudflare R2 takes two names for one that differ only in how Unicode encodes a letter with an accent")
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
            (["cafe", "caf\u{e9}"], false),
            (["CAF\u{c9}", "caf\u{e9}"], false),
            (["\u{fb01}", "fi"], false),
        ] {
            let [a, b] = names.map(|name| Spelling::Composed.of(name));
            assert_eq!(a == b, one, "{names:?}");
            let [a, b] = names.map(|name| Spelling::Composed.of_path(name.as_bytes()));
            assert_eq!(a == b, one, "{names:?}");
            assert_ne!(Spelling::Exact.of(names[0]), Spelling::Exact.of(names[1]));
        }
        assert_eq!(&*Spelling::Composed.of_path(b"caf\xe9"), b"caf\xe9");
    }
}
