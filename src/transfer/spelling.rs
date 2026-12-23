//! When two names can be one for the file system of the destination.
//!
//! Many file systems take names for the same that a user would: ones that only
//! differ in case, or in how a letter with an accent is composed. Which ones
//! differs, and a server does not tell. So this finds a spelling that is shared
//! by all names that any of them may take for one, and by more than those:
//!
//! - every letter is decomposed as far as possible (compatibility forms too,
//!   as ZFS can), and loses its accents;
//! - it goes through lower, upper and lower case, with all letters that become
//!   several, which covers simple and full case folding;
//! - what is neither a letter nor a digit is left out, unless it is ASCII. So it
//!   does not matter which characters a file system ignores, or whether its
//!   tables know a character at all.

use crate::proto::PathBytes;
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
        return (name.iter().all(plain) && !ends(name)).then(|| name.to_ascii_lowercase());
    }
    let decomposed: String = DecomposingNormalizerBorrowed::new_nfkd()
        .normalize_iter(std::str::from_utf8(name).ok()?.chars())
        .collect();
    // Private characters stand for others that a server does not allow.
    let private = |letter: char| matches!(letter, '\u{e000}'..='\u{f8ff}' | '\u{f0000}'..);
    let clear = |letter: char| match letter.is_ascii() {
        true => plain(&(letter as u8)),
        false => !private(letter),
    };
    if !decomposed.chars().all(clear) || ends(decomposed.as_bytes()) {
        return None;
    }
    let folded = decomposed
        .chars()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase);
    // These two are letters, but left out by those that ignore characters.
    let filler = |letter: char| matches!(letter, '\u{115f}' | '\u{1160}');
    let kept =
        folded.filter(|&letter| letter.is_ascii() || letter.is_alphanumeric() && !filler(letter));
    Some(kept.collect::<String>().into_bytes())
}
