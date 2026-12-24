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
    let classes = CanonicalCombiningClassMapBorrowed::new();
    let moves = |letter: char| classes.get_u8(letter) != 0;
    // These two are letters, but left out by those that ignore characters.
    let filler = |letter: char| matches!(letter, '\u{115f}' | '\u{1160}');
    let kept = in_one_case(&decomposed).filter(|&letter| {
        letter.is_ascii() || letter.is_alphanumeric() && !moves(letter) && !filler(letter)
    });
    Some(kept.collect::<String>().into_bytes())
}

/// `decomposed` with all letters that are one but for their case the same.
fn in_one_case(decomposed: &str) -> impl Iterator<Item = char> + '_ {
    // For HFS+ the old Georgian capitals are those of the letters in use
    // today. Unicode has other small letters for them, and other capitals.
    let georgian = |letter: char| match letter {
        '\u{2d00}'..='\u{2d25}' | '\u{2d27}' | '\u{2d2d}' => {
            char::from_u32(letter as u32 - 0x2d00 + 0x10d0)
        }
        _ => Some(letter),
    };
    decomposed
        .chars()
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .filter_map(georgian)
}

/// Gives names a number that is the same for those that differ only in case, in
/// how their letters are composed, or in the dots and spaces at their end. Unlike
/// `spelling`, it tells names apart that differ in an accent or a sign, as file
/// systems do.
pub(crate) struct Alike {
    seed: u64,
    /// What letters beyond ASCII come to, which takes long to find out. Each has one
    /// place, which it can share with others.
    known: Box<[Known]>,
    text: Vec<u8>,
}

/// What `letter` comes to: `text`, and the sum of its marks. File systems put
/// marks in one order, so theirs does not count here. A few signs stand for whole
/// words, such as `㌖` for `キロメートル`. Of these, `text` has not all of `len`.
#[derive(Clone, Copy)]
struct Known {
    letter: char,
    text: [u8; Self::MOST],
    len: u8,
    marks: u64,
}

impl Known {
    const MOST: usize = 12;

    /// NUL is in no name.
    const NONE: Self = Self {
        letter: '\0',
        text: [0; Self::MOST],
        len: 0,
        marks: 0,
    };

    fn new(letter: char) -> Self {
        let classes = CanonicalCombiningClassMapBorrowed::new();
        let mut known = Self {
            letter,
            ..Self::NONE
        };
        let mut buffer = [0; 4];
        let decomposed =
            DecomposingNormalizerBorrowed::new_nfkd().normalize(letter.encode_utf8(&mut buffer));
        for part in in_one_case(&decomposed) {
            if is_ignorable(part) {
                continue;
            }
            if classes.get_u8(part) != 0 {
                known.marks = known.marks.wrapping_add(mixed(u64::from(part)));
                continue;
            }
            let mut buffer = [0; 4];
            let part = match korean(part) {
                Some(letter) => {
                    buffer[0] = letter;
                    &buffer[..1]
                }
                None => part.encode_utf8(&mut buffer).as_bytes(),
            };
            let at = usize::from(known.len);
            if let Some(room) = known.text.get_mut(at..at + part.len()) {
                room.copy_from_slice(part);
            }
            known.len += part.len() as u8;
        }
        known
    }
}

/// A byte for each letter that Korean syllables consist of: consonants at the start,
/// vowels, and consonants at the end from 1 on. No other letter starts with one of these
/// in UTF-8, but for a control character.
fn korean(letter: char) -> Option<u8> {
    let (kind, first) = match letter {
        '\u{1100}'..='\u{1112}' => (FIRST, '\u{1100}'),
        '\u{1161}'..='\u{1175}' => (VOWEL, '\u{1161}'),
        '\u{11a8}'..='\u{11c2}' => (LAST, '\u{11a7}'),
        _ => return None,
    };
    Some(kind + (letter as u32 - first as u32) as u8)
}

const FIRST: u8 = 0x7f;
const VOWEL: u8 = FIRST + 19;
const LAST: u8 = VOWEL + 20;

/// Whether `letter` shows nothing by itself, so that some file systems leave it
/// out of names (`Default_Ignorable_Code_Point`).
fn is_ignorable(letter: char) -> bool {
    matches!(letter,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
        | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{fff0}'..='\u{fff8}'
        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

const ONES: u64 = 0x0101_0101_0101_0101;

/// Mixes all bits of `number` into all others.
#[inline]
fn mixed(number: u64) -> u64 {
    let product = u128::from(number) * 0x9e37_79b9_7f4a_7c15;
    product as u64 ^ (product >> 64) as u64
}

/// The eight bytes in `bytes` from `at` on.
#[inline]
fn word(bytes: &[u8], at: usize) -> Option<u64> {
    let bytes = bytes.get(at..at + 8)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

/// The letter beyond ASCII that starts at `at`, if `bytes` are text there.
#[inline]
fn letter_at(bytes: &[u8], at: usize) -> Option<char> {
    let first = u32::from(bytes[at]);
    let next = |place| {
        let byte = *bytes.get(at + place)?;
        (byte & 0xc0 == 0x80).then_some(u32::from(byte & 0x3f))
    };
    let (letter, len) = match first {
        0xc0..=0xdf => ((first & 0x1f) << 6 | next(1)?, 2),
        0xe0..=0xef => ((first & 0x0f) << 12 | next(1)? << 6 | next(2)?, 3),
        0xf0..=0xf7 => {
            let start = (first & 0x07) << 18 | next(1)? << 12;
            (start | next(2)? << 6 | next(3)?, 4)
        }
        _ => return None,
    };
    char::from_u32(letter).filter(|letter| letter.len_utf8() == len)
}

/// The eight bytes of `word` with ASCII letters in lower case.
#[inline]
fn lower(word: u64) -> u64 {
    // The top bit of each byte says whether it is from A on, and after Z.
    let low = word & (0x7f * ONES);
    let from_a = low + ((0x80 - u64::from(b'A')) * ONES);
    let after_z = low + ((0x7f - u64::from(b'Z')) * ONES);
    let capital = (from_a ^ after_z) & !word & (0x80 * ONES);
    word | (capital >> 2)
}

impl Alike {
    pub(crate) fn new() -> Self {
        use std::hash::{BuildHasher, Hasher};
        Self {
            // Nobody can choose names so that many get one number.
            seed: std::hash::RandomState::new().build_hasher().finish(),
            known: Box::default(),
            text: Vec::new(),
        }
    }

    /// The number of a directory, or of all that `path` comes through.
    pub(crate) fn path(&mut self, path: &[u8]) -> u64 {
        let names = path.split(|byte| *byte == b'/');
        let names = names.filter(|name| !name.is_empty());
        names.fold(0, |number, name| self.number(number, name))
    }

    /// The number of `name` in a directory with the number `directory`.
    pub(crate) fn number(&mut self, directory: u64, name: &[u8]) -> u64 {
        let mut number = directory ^ self.seed;
        let mut bytes = name;
        if !name.is_ascii() {
            if let Some((len, marks)) = self.spell(name) {
                number = number.wrapping_add(marks);
                bytes = &self.text[..len];
            } else {
                // It can be in an older encoding. In most, this bit is the case of a letter.
                let bit = |byte: &u8| if *byte < 0xc0 { *byte } else { *byte | 0x20 };
                self.text.clear();
                self.text.extend(name.iter().map(bit));
                bytes = &self.text;
            }
        }
        // FAT and Windows leave these out.
        while let [rest @ .., b'.' | b' '] = bytes {
            bytes = rest;
        }
        // The last eight bytes can be among those before.
        let last = bytes.len().saturating_sub(8);
        for at in (0..last).step_by(8) {
            number = mixed(number ^ lower(word(bytes, at).unwrap_or(0)));
        }
        let last = word(bytes, last).unwrap_or_else(|| {
            let bytes = bytes.iter().rev();
            bytes.fold(0, |word, byte| word << 8 | u64::from(*byte))
        });
        number = mixed(number ^ lower(last));
        mixed(number ^ bytes.len() as u64)
    }

    /// Put into `text` what a name comes to, but for capitals in ASCII. Returns how long
    /// that is, and the sum of the marks. None if `bytes` are no text.
    fn spell(&mut self, bytes: &[u8]) -> Option<(usize, u64)> {
        const PLACES: usize = 2048;
        // No letter has less than two bytes.
        let room = bytes.len() * Known::MOST / 2 + Known::MOST;
        if self.text.len() < room {
            self.text.resize(room, 0);
        }
        let (mut from, mut to, mut marks) = (0, 0, 0u64);
        while from < bytes.len() {
            // ASCII can stay as it is, eight bytes at a time.
            if let Some(word) = word(bytes, from) {
                self.text[to..to + 8].copy_from_slice(&word.to_le_bytes());
                let ascii = (word & (0x80 * ONES)).trailing_zeros() as usize / 8;
                from += ascii;
                to += ascii;
                if ascii == 8 {
                    continue;
                }
            } else if bytes[from].is_ascii() {
                self.text[to] = bytes[from];
                from += 1;
                to += 1;
                continue;
            }
            let letter = letter_at(bytes, from)?;
            let start = from;
            from += letter.len_utf8();
            match letter {
                // Chinese characters have no case or accent.
                '\u{3400}'..='\u{9fff}' | '\u{20000}'..='\u{2f7ff}' | '\u{30000}'..='\u{3ffff}' => {
                    let len = from - start;
                    self.text[to..to + len].copy_from_slice(&bytes[start..from]);
                    to += len;
                }
                // Korean syllables consist of two or three letters.
                '\u{ac00}'..='\u{d7a3}' => {
                    let index = letter as u32 - 0xac00;
                    let last = (index % 28) as u8;
                    let vowel = VOWEL + (index % 588 / 28) as u8;
                    let letters = [FIRST + (index / 588) as u8, vowel, LAST + last];
                    self.text[to..to + 3].copy_from_slice(&letters);
                    to += 2 + usize::from(last != 0);
                }
                _ => {
                    if self.known.is_empty() {
                        self.known = vec![Known::NONE; PLACES].into();
                    }
                    let known = &mut self.known[letter as usize % PLACES];
                    if known.letter != letter {
                        *known = Known::new(letter);
                    }
                    if usize::from(known.len) > Known::MOST {
                        // None of the letters in its word comes to as much.
                        let name = std::str::from_utf8(bytes).ok()?;
                        let name = DecomposingNormalizerBorrowed::new_nfkd().normalize(name);
                        return self.spell(name.as_bytes());
                    }
                    self.text[to..to + Known::MOST].copy_from_slice(&known.text);
                    to += usize::from(known.len);
                    marks = marks.wrapping_add(known.marks);
                }
            }
        }
        Some((to, marks))
    }
}

/// How two names differ, if a file system either keeps apart all that differ so, or
/// none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Way {
    /// In the case of letters. There is a bit for each alphabet with such letters: some
    /// file systems leave out case only in ASCII or in Latin-1. If the names are two
    /// entries, case counts in one of the alphabets, and so they are with all names
    /// that differ in each of them.
    Case(u8),
    /// In how their letters are composed.
    Composition,
}

impl Way {
    /// None if this cannot be said, and if they do not differ.
    pub(crate) fn between(one: &[u8], other: &[u8]) -> Option<Self> {
        if one == other {
            return None;
        }
        if one.is_ascii() && other.is_ascii() {
            return one.eq_ignore_ascii_case(other).then_some(Self::Case(1));
        }
        let text = |name| std::str::from_utf8(name).ok();
        let (one, other) = (text(one)?, text(other)?);
        // A file system may take a name with a letter that it does not know for
        // something else than text.
        if !one.chars().chain(other.chars()).all(is_known_everywhere) {
            return None;
        }
        let mut alphabets = 0;
        let mut letters = one.chars().zip(other.chars());
        let in_case = letters.all(|(one, other)| {
            if one == other {
                return true;
            }
            let alphabet = [one, other].map(alphabet);
            alphabets |= alphabet[0];
            alphabet[0] == alphabet[1] && one.to_lowercase().eq(other.to_lowercase())
        });
        if in_case && one.chars().count() == other.chars().count() {
            return Some(Self::Case(alphabets));
        }
        // One by one, since not all put accents in order.
        let decomposer = DecomposingNormalizerBorrowed::new_nfd();
        let decomposed = |name: &str| {
            let mut letters = String::with_capacity(2 * name.len());
            for letter in name.chars() {
                match letter.is_ascii() {
                    true => letters.push(letter),
                    false => letters.extend(decomposer.normalize_iter(std::iter::once(letter))),
                }
            }
            letters
        };
        (decomposed(one) == decomposed(other)).then_some(Self::Composition)
    }

    /// How all of `names` differ from each other.
    pub(crate) fn among(names: &[&[u8]]) -> Option<Self> {
        let (first, others) = names.split_first()?;
        let mut ways = others.iter().map(|other| Self::between(first, other));
        let way = ways.next()??;
        // Two that differ from another in two alphabets can differ in only one.
        let several = matches!(way, Self::Case(alphabets) if alphabets.count_ones() > 1);
        let all = others.len() == 1 || !several && ways.all(|other| other == Some(way));
        all.then_some(way)
    }

    /// More names that differ from `name` in one letter and in this way.
    pub(crate) fn spellings(self, name: &[u8]) -> Vec<Vec<u8>> {
        let (Self::Case(alphabets), Ok(name)) = (self, std::str::from_utf8(name)) else {
            return Vec::new();
        };
        let letters = name.char_indices().rev();
        let letters = letters.filter(|(_, letter)| alphabet(*letter) & alphabets != 0);
        let others = letters.filter_map(|(at, letter)| {
            let other = other_case(letter)?.to_string();
            Some([&name[..at], &other, &name[at + letter.len_utf8()..]].concat())
        });
        others.map(String::into_bytes).collect()
    }
}

/// `letter` in the other case, if that is another letter in the same alphabet, and known
/// everywhere as well.
fn other_case(letter: char) -> Option<char> {
    let cases = letter.to_lowercase().chain(letter.to_uppercase());
    let mut others = cases.filter(|other| *other != letter);
    let other = others.next().filter(|_| others.next().is_none())?;
    let one = letter.to_string();
    let way = Way::between(one.as_bytes(), other.to_string().as_bytes());
    way.map(|_| other)
}

/// Whether `letter` has been in Unicode since 2.0, and is not a special case. Then all
/// that treat any letters of its kind in some way do so with it.
fn is_known_everywhere(letter: char) -> bool {
    matches!(letter,
        '\0'..='\u{1c3}' | '\u{1cd}'..='\u{1f0}' | '\u{1f4}'..='\u{1f5}' | '\u{300}'..='\u{33f}'
        | '\u{386}' | '\u{388}'..='\u{3ce}' | '\u{401}'..='\u{40c}'
        | '\u{40e}'..='\u{44f}' | '\u{451}'..='\u{45c}' | '\u{45e}'..='\u{45f}'
        | '\u{1100}'..='\u{1112}' | '\u{1161}'..='\u{1175}' | '\u{11a8}'..='\u{11c2}'
        | '\u{1e00}'..='\u{1e9b}' | '\u{1ea0}'..='\u{1ef9}' | '\u{3041}'..='\u{3094}'
        | '\u{3099}'..='\u{309e}' | '\u{30a1}'..='\u{30fe}' | '\u{4e00}'..='\u{9fa5}'
        | '\u{ac00}'..='\u{d7a3}')
}

/// A bit for the alphabet of `letter`: ASCII, Latin-1, Greek, Cyrillic, or more Latin.
/// All others known everywhere have no case.
fn alphabet(letter: char) -> u8 {
    match letter {
        '\0'..='\x7f' => 1,
        '\u{80}'..='\u{ff}' => 2,
        '\u{386}'..='\u{3ce}' => 4,
        '\u{401}'..='\u{45f}' => 8,
        _ => 16,
    }
}

#[cfg(test)]
mod tests {
    use super::{letter_at, spelling, Alike, DecomposingNormalizerBorrowed, Known, Way};

    #[test]
    fn names_that_are_one_somewhere_get_one_number() {
        let mut alike = Alike::new();
        let one: &[&[&str]] = &[
            &["Report.txt", "report.TXT", "REPORT.TXT"],
            &["", ""],
            &["A", "a"],
            &["abcdefgH", "ABCDEFGh"],
            &["abcdefghI", "ABCDEFGHi"],
            // One letter and its accent, together and apart, and two in any order.
            &["caf\u{e9}", "cafe\u{301}", "CAF\u{c9}", "CAFE\u{301}"],
            &["a\u{323}\u{307}", "a\u{307}\u{323}", "\u{1ea1}\u{307}"],
            &[
                "\u{30ac}\u{30fc}\u{30c9}",
                "\u{30ab}\u{3099}\u{30fc}\u{30c8}\u{3099}",
            ],
            &[
                "\u{ac00}\u{ac01}",
                "\u{1100}\u{1161}\u{1100}\u{1161}\u{11a8}",
                "\u{ac00}\u{ac00}\u{11a8}",
                "\u{1100}\u{200d}\u{1161}\u{ac01}",
            ],
            &["stra\u{df}e", "STRASSE", "Strasse"],
            &["\u{3c3}", "\u{3c2}", "\u{3a3}"],
            &["\u{41f}\u{440}\u{438}", "\u{43f}\u{420}\u{418}"],
            &["\u{212a}elvin", "kelvin"],
            &["\u{2764}\u{fe0f}.png", "\u{2764}.PNG"],
            &["a\u{200d}b\u{ad}", "ab", "\u{feff}AB"],
            &["name", "name.", "Name. ."],
        ];
        for names in one {
            let numbers = names.iter().map(|name| alike.number(7, name.as_bytes()));
            let numbers: Vec<_> = numbers.collect();
            assert!(numbers.iter().all(|it| *it == numbers[0]), "{names:?}");
        }
    }

    /// This includes signs that stand for whole words, such as `㌫` for `パーセント`.
    #[test]
    fn every_letter_is_one_with_what_it_consists_of() {
        let mut alike = Alike::new();
        for letter in (0x80..=0x10ffff).filter_map(char::from_u32) {
            let name = format!("\u{e9}5{letter}.JPG");
            let apart = DecomposingNormalizerBorrowed::new_nfkd().normalize(&name);
            if apart.contains(letter) {
                assert!(usize::from(Known::new(letter).len) <= Known::MOST);
                continue;
            }
            let numbers = [&name, &*apart].map(|name| alike.number(7, name.as_bytes()));
            assert_eq!(numbers[0], numbers[1], "{name} {apart}");
        }
    }

    #[test]
    fn names_in_older_encodings_can_differ_in_case() {
        let mut alike = Alike::new();
        let names = [&b"\xc9t\xe9.txt"[..], b"\xe9T\xc9.TXT"];
        let [one, other] = names.map(|name| alike.number(7, name));
        assert_eq!(one, other);
        assert_eq!(Way::between(names[0], names[1]), None);
    }

    #[test]
    fn other_names_get_other_numbers() {
        let mut alike = Alike::new();
        let mut seen = std::collections::HashMap::new();
        let mut number = |directory, name: Vec<u8>| {
            let number = alike.number(directory, &name);
            let other = seen.insert(number, (directory, name.clone()));
            assert_eq!(other, None, "{directory} {name:?}");
        };
        // An accent, a sign, and what file systems do not ignore.
        for name in [
            "resume",
            "r\u{e9}sume",
            "r\u{e9}sum\u{e9}",
            "\u{2764}",
            "\u{2605}",
            "\u{1f600}",
            "\u{1f601}",
            "\u{5199}",
            "\u{771f}",
            "\u{ac00}",
            "\u{ac01}",
            "a b",
            "a_b",
            "a-b",
            "[",
            "{",
            "@",
            "`",
            "^",
            "~",
            "\u{1100}",
            "\u{1100}\u{1161}x",
            ".a",
        ] {
            number(1, name.into());
        }
        // Not text, and the same name elsewhere.
        for name in [
            &b"\xff"[..],
            b"\xfe",
            b"\xff\xfe",
            b"a\xffb",
            b"\x80",
            b"\xa0",
        ] {
            number(1, name.to_vec());
            number(2, name.to_vec());
        }
        // Counters at every place, which a weak hash mixes up.
        for length in 0..24 {
            for count in 0..3000 {
                number(1, format!("{:x<length$}{count:04}.jpg", "").into());
                number(1, format!("\u{e9}{:x<length$}{count:04}", "").into());
            }
        }
    }

    #[test]
    fn letters_are_read_from_text_only() {
        let letters = (0x80..=0x10ffff).filter_map(char::from_u32);
        for letter in letters.step_by(7) {
            let mut bytes = [0; 4];
            let bytes = letter.encode_utf8(&mut bytes).as_bytes();
            assert_eq!(letter_at(bytes, 0), Some(letter));
            assert_eq!(letter_at(&bytes[..bytes.len() - 1], 0), None);
        }
        // Any two bytes, and others that look like a letter.
        for two in 0x8000..=u16::MAX {
            let bytes = two.to_be_bytes();
            let text = std::str::from_utf8(&bytes).ok();
            let letter = text.and_then(|text| text.chars().next());
            assert_eq!(letter_at(&bytes, 0), letter, "{bytes:x?}");
        }
        for bytes in [
            &b"\xe0\x80\x80"[..],
            b"\xed\xa0\x80",
            b"\xf0\x80\x80\x80",
            b"\xf4\x90\x80\x80",
            b"\xe2\x28\xa1",
            b"\xfc\x80\x80\x80\x80\x80",
        ] {
            assert!(std::str::from_utf8(bytes).is_err());
            assert_eq!(letter_at(bytes, 0), None, "{bytes:x?}");
        }
    }

    #[test]
    fn names_differ_in_one_way_only_if_all_file_systems_agree() {
        let case = |alphabets| Some(Way::Case(alphabets));
        for (one, other, way) in [
            ("a1", "A1", case(1)),
            ("a", "b", None),
            ("a", "a.", None),
            ("\u{e9}t\u{e9}", "\u{c9}t\u{c9}", case(2)),
            ("\u{e9}t\u{e9}", "\u{c9}T\u{c9}", case(3)),
            // The letter before the accent is in ASCII.
            ("e\u{301}", "E\u{301}", case(1)),
            ("\u{3c0}\u{3b9}", "\u{3a0}\u{399}", case(4)),
            ("\u{439}.txt", "\u{419}.txt", case(8)),
            ("e\u{301}", "\u{e9}", Some(Way::Composition)),
            (
                "\u{ac01}",
                "\u{1100}\u{1161}\u{11a8}",
                Some(Way::Composition),
            ),
            // In both, in letters that become several, or in another form.
            ("e\u{301}", "\u{c9}", None),
            ("stra\u{df}e", "strasse", None),
            ("\u{3c3}", "\u{3c2}", None),
            ("\u{ff21}", "A", None),
            // Those known longest, more of Latin, and one that goes by itself on NTFS.
            ("\u{ff}", "\u{178}", None),
            ("\u{103}\u{1eb1}", "\u{102}\u{1eb0}", case(16)),
            ("\u{1c4}", "\u{1c6}", None),
            // The Kelvin sign, and what not all know.
            ("k", "\u{212a}", None),
            ("a\u{1fae0}", "A\u{1fae0}", None),
            // Two accents in order, and in another.
            ("\u{1ead}", "a\u{323}\u{302}", Some(Way::Composition)),
            ("\u{1ead}", "\u{e2}\u{323}", None),
        ] {
            let ways = [(one, other), (other, one)];
            let ways = ways.map(|(one, other)| Way::between(one.as_bytes(), other.as_bytes()));
            assert_eq!(ways, [way; 2], "{one:?} {other:?}");
        }
        assert_eq!(Way::between(b"0\xffa", b"0\xffA"), None);
        for (names, way) in [
            (["ab", "Ab", "aB"], case(1)),
            (["ab", "Ab", "b"], None),
            // Without case in ASCII, the last two are one.
            (["a\u{e9}b", "A\u{c9}b", "a\u{c9}B"], None),
        ] {
            assert_eq!(Way::among(&names.map(str::as_bytes)), way, "{names:?}");
        }
    }

    #[test]
    fn another_spelling_differs_in_one_letter_and_in_the_same_way() {
        for (one, other, spellings) in [
            ("a1b", "A1b", &["a1B", "A1b"][..]),
            ("A", "a", &["a"]),
            // Only letters of the alphabets in which they differ.
            ("\u{e9}t", "\u{c9}t", &["\u{c9}t"]),
            ("\u{e9}t", "\u{c9}T", &["\u{e9}T", "\u{c9}t"]),
            // One that changes into another alphabet, or into two letters.
            ("\u{ff}\u{e0}", "\u{ff}\u{c0}", &["\u{ff}\u{c0}"]),
            ("\u{df}\u{e0}", "\u{df}\u{c0}", &["\u{df}\u{c0}"]),
            // Unicode has a capital for the second only since version 16.
            ("\u{100}\u{19b}", "\u{101}\u{19b}", &["\u{101}\u{19b}"]),
            ("e\u{301}", "\u{e9}", &[]),
        ] {
            let way = Way::between(one.as_bytes(), other.as_bytes()).unwrap();
            let found = way.spellings(one.as_bytes());
            let found: Vec<_> = found
                .iter()
                .map(|name| str::from_utf8(name).unwrap())
                .collect();
            assert_eq!(found, spellings, "{one:?} {other:?}");
        }
    }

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
