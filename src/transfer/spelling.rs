//! When two names can be one for the file system of the destination.
//!
//! Many file systems take names for the same that a user would: ones that only
//! differ in case, or in how a letter with an accent is composed. Which ones
//! differs, and a server does not tell. So this finds a spelling that is shared
//! by all names that any of them may take for one, and by more than those:
//!
//! - every letter is decomposed as far as possible (compatibility forms too,
//!   as ZFS can);
//! - it goes through lower, upper and lower case, with all letters that become
//!   several, which covers simple and full case folding;
//! - accents are left out, and all other marks that change places with each
//!   other. One of them becomes a letter in another case, so their order
//!   depends on whether a file system orders them before or after that;
//! - what is neither a letter nor a digit is left out, unless it is ASCII. So it
//!   does not matter which characters a file system ignores, or whether its
//!   tables know a character at all.

use crate::proto::PathBytes;
use icu_normalizer::properties::CanonicalCombiningClassMapBorrowed;
use icu_normalizer::DecomposingNormalizerBorrowed;

/// `name` in a spelling that is the same for all names that a file system could
/// take for it. There is none if it could lead to yet another entry: as a short
/// name, without its end, as a stream of another file, or by what a server for
/// Windows makes of a character.
pub(super) fn spelling(name: &[u8]) -> Option<PathBytes> {
    let plain =
        |byte: &u8| byte.is_ascii_alphanumeric() || b" !#$%&'()+,-.;=@[]^_`{}".contains(byte);
    let ends = |name: &[u8]| matches!(name.last(), None | Some(b'.' | b' '));
    if name.is_ascii() {
        let clear = name.iter().all(plain) && !ends(name);
        return clear.then(|| name.to_ascii_lowercase());
    }
    let name = std::str::from_utf8(name).ok()?;
    let decomposed = DecomposingNormalizerBorrowed::new_nfkd().normalize(name);
    // Private characters stand for others that a server does not allow.
    let private = |letter: char| matches!(letter, '\u{e000}'..='\u{f8ff}' | '\u{f0000}'..);
    let clear = |letter: char| match letter.is_ascii() {
        true => plain(&(letter as u8)),
        false => !private(letter),
    };
    if !decomposed.chars().all(clear) || ends(decomposed.as_bytes()) {
        return None;
    }
    // For HFS+ the old Georgian capitals are those of the letters in use
    // today. Unicode has other small letters for them, and other capitals.
    let georgian = |letter: char| match letter {
        '\u{2d00}'..='\u{2d25}' | '\u{2d27}' | '\u{2d2d}' => {
            char::from_u32(letter as u32 - 0x2d00 + 0x10d0)
        }
        _ => Some(letter),
    };
    let folded = decomposed
        .chars()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .filter_map(georgian);
    let classes = CanonicalCombiningClassMapBorrowed::new();
    let moves = |letter: char| classes.get_u8(letter) != 0;
    // These two are letters, but left out by those that ignore characters.
    let filler = |letter: char| matches!(letter, '\u{115f}' | '\u{1160}');
    let kept = folded.filter(|&letter| {
        letter.is_ascii() || letter.is_alphanumeric() && !moves(letter) && !filler(letter)
    });
    Some(kept.collect::<String>().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::spelling;

    fn spelled(names: &[&str]) -> Vec<Option<String>> {
        let text = |name: Vec<u8>| String::from_utf8(name).unwrap();
        let spelled = names.iter().map(|name| spelling(name.as_bytes()));
        spelled.map(|name| name.map(text)).collect()
    }

    #[test]
    fn names_that_can_be_one_are_spelled_alike() {
        let alike: &[&[&str]] = &[
            &["Photo (1)", "photo (1)", "PHOTO (1)"],
            // An accent as part of its letter and after it, two in any order.
            &["\u{e9}t\u{e9}", "e\u{301}te\u{301}", "\u{c9}T\u{c9}"],
            &["a\u{323}\u{307}", "a\u{307}\u{323}", "\u{1ea1}\u{307}"],
            // Marks that count as letters, next to one that becomes one.
            &[
                "\u{1fb3}\u{363}",
                "\u{3b1}\u{3b9}\u{363}",
                "\u{3b1}\u{363}\u{345}",
            ],
            &["\u{3b1}\u{345}\u{5b0}b", "\u{3b1}\u{3b9}\u{5b0}b"],
            &["\u{ac01}", "\u{1100}\u{1161}\u{11a8}"],
            &["\u{30ac}", "\u{30ab}\u{3099}", "\u{ff76}\u{ff9e}"],
            // Letters that become several in another case, or share one.
            &["stra\u{df}e", "STRASSE", "STRA\u{1e9e}E"],
            &["\u{fb01}le", "file", "FILE"],
            &["\u{3c3}", "\u{3c2}", "\u{3a3}"],
            &["i", "I", "\u{130}", "\u{131}", "i\u{307}"],
            &["\u{1fb3}", "\u{1fbc}", "\u{3b1}\u{3b9}", "\u{391}\u{345}"],
            &["\u{13a0}", "\u{ab70}"],
            &["\u{10400}", "\u{10428}"],
            &["\u{10a0}", "\u{2d00}", "\u{10d0}", "\u{1c90}"],
            &["\u{10cd}", "\u{2d2d}", "\u{10fd}", "\u{1cbd}"],
            // Signs that are a letter, and other forms of one.
            &["\u{212b}", "\u{c5}", "a\u{30a}"],
            &["\u{212a}\u{2126}", "k\u{3c9}"],
            &["\u{ff21}\u{ff11}", "a1", "\u{24b6}\u{2460}"],
            // What some leave out.
            &["ab", "a\u{ad}b", "a\u{200d}b", "\u{feff}ab", "a\u{115f}b"],
            &["\u{2764}", "\u{2764}\u{fe0f}"],
        ];
        for names in alike {
            let spelled = spelled(names);
            assert!(spelled[0].is_some(), "{names:?}");
            assert!(
                spelled.iter().all(|name| *name == spelled[0]),
                "{names:?}: {spelled:?}"
            );
        }
    }

    #[test]
    fn other_names_are_spelled_differently() {
        let names = [
            "Muller",
            "M\u{fc}ller 1",
            "M\u{fc}ller 2",
            "\u{65e5}\u{672c}",
            "\u{4e2d}\u{56fd}",
            "\u{3042}",
            "\u{3044}",
            "\u{d55c}\u{ae00}",
            "\u{43c}\u{438}\u{440}",
            "\u{3b1}",
            "a",
            "\u{f6}",
            "\u{1f389} 1",
            "\u{1f389} 2",
            // What is left out hides no space at the end.
            "Party \u{1f389}",
            "Summer \u{2600}\u{fe0f}",
        ];
        let spelled = spelled(&names);
        let different: std::collections::HashSet<_> = spelled.iter().flatten().collect();
        assert_eq!(different.len(), names.len(), "{spelled:?}");
    }

    #[test]
    fn names_that_can_be_any_other_have_no_spelling() {
        for name in [
            "",
            ".",
            "a.",
            "a ",
            "LONGNA~1",
            "a:b",
            "a\\b",
            "a*",
            "a\nb",
            "\u{e9}.",
            "\u{e9} ",
            "\u{e9}:b",
            // Other forms of these characters.
            "a\u{ff0e}",
            "a\u{3000}",
            "a\u{2026}",
            "LONGNA\u{ff5e}1",
            "a\u{ff1a}b",
            // How a colon and a space at the end are kept on a server.
            "a\u{f022}b",
            "a\u{f028}",
        ] {
            assert_eq!(spelling(name.as_bytes()), None, "{name:?}");
        }
        assert_eq!(spelling(b"caf\xe9"), None);
    }
}
