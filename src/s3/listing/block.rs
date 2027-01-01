//! Objects as a page of a listing shows them, in one piece of memory.
//!
//! A large listing names millions of objects. A string for each key and each ETag
//! would cost more than reading them. So a block holds all its text in one string,
//! with a small row for each object. It is shared, never changed, so threads can
//! each take some of it ([`Piece`]).
use super::engine::Entry;
use std::{ops::Range, sync::Arc};

/// Where the key, the ETag and the storage class of an object end in the text. Each
/// starts where the one before it ends.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Row {
    key: u32,
    etag: u32,
    class: u32,
    /// The nanoseconds of the time, or [`NO_TIME`], and what the service did not give:
    /// [`NO_ETAG`] and [`NO_CLASS`].
    nanos: u32,
    seconds: i64,
    size: u64,
}
const NO_CLASS: u32 = 1 << 31;
const NO_ETAG: u32 = 1 << 30;
/// Above every number of nanoseconds.
const NO_TIME: u32 = NO_ETAG - 1;

#[derive(Clone, Debug, Default, PartialEq)]
pub(in crate::s3) struct Block {
    text: String,
    rows: Vec<Row>,
}

/// An object in a block.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(in crate::s3) struct Object<'a> {
    pub key: &'a str,
    pub size: u64,
    pub last_modified: Option<(i64, u32)>,
    pub etag: Option<&'a str>,
    pub storage_class: Option<&'a str>,
}

impl Object<'_> {
    pub fn entry(&self) -> Entry {
        Entry {
            key: self.key.to_owned(),
            size: self.size,
            last_modified: self.last_modified,
            etag: self.etag.map(str::to_owned),
            storage_class: self.storage_class.map(Into::into),
        }
    }
}

impl Block {
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    /// Everything that it holds of its objects' texts.
    pub fn text(&self) -> &str {
        &self.text
    }
    fn start(&self, at: usize) -> usize {
        at.checked_sub(1)
            .map_or(0, |at| self.rows[at].class as usize)
    }
    pub fn key(&self, at: usize) -> &str {
        &self.text[self.start(at)..self.rows[at].key as usize]
    }
    pub fn get(&self, at: usize) -> Object<'_> {
        let row = &self.rows[at];
        let some = |range: Range<u32>, none| {
            let text = &self.text[range.start as usize..range.end as usize];
            (row.nanos & none == 0).then_some(text)
        };
        let nanos = row.nanos & NO_TIME;
        Object {
            key: self.key(at),
            size: row.size,
            last_modified: (nanos != NO_TIME).then_some((row.seconds, nanos)),
            etag: some(row.key..row.etag, NO_ETAG),
            storage_class: some(row.etag..row.class, NO_CLASS),
        }
    }
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Object<'_>> {
        (0..self.len()).map(|at| self.get(at))
    }
    /// Add `object`, of whose texts `append` appends what they stand for, or fails. Then
    /// nothing is added.
    pub fn push(
        &mut self,
        object: Object<'_>,
        append: impl Fn(&str, &mut String) -> Option<()>,
    ) -> Option<()> {
        let start = self.text.len();
        let mut end = |text: Option<&str>| {
            append(text.unwrap_or_default(), &mut self.text)?;
            u32::try_from(self.text.len()).ok()
        };
        let mut ends = || {
            Some((
                end(Some(object.key))?,
                end(object.etag)?,
                end(object.storage_class)?,
            ))
        };
        let Some((key, etag, class)) = ends() else {
            self.text.truncate(start);
            return None;
        };
        let (seconds, nanos) = object.last_modified.unwrap_or((0, NO_TIME));
        let without = |none: bool, flag| if none { flag } else { 0 };
        self.rows.push(Row {
            key,
            etag,
            class,
            nanos: nanos
                | without(object.etag.is_none(), NO_ETAG)
                | without(object.storage_class.is_none(), NO_CLASS),
            seconds,
            size: object.size,
        });
        Some(())
    }
    /// The same objects, with what `of` makes of their keys.
    pub fn with_keys<E>(
        &self,
        mut of: impl FnMut(&str, &mut String) -> Result<(), E>,
    ) -> Result<Self, E> {
        let text = String::with_capacity(self.text.len());
        let mut block = Self {
            text,
            rows: Vec::with_capacity(self.len()),
        };
        for (at, row) in self.rows.iter().enumerate() {
            of(self.key(at), &mut block.text)?;
            // No longer than what it stands for, which fits.
            let key = block.text.len() as u32;
            block
                .text
                .push_str(&self.text[row.key as usize..row.class as usize]);
            let (etag, class) = (key + (row.etag - row.key), key + (row.class - row.key));
            block.rows.push(Row {
                key,
                etag,
                class,
                ..*row
            });
        }
        Ok(block)
    }
}

impl FromIterator<Entry> for Block {
    fn from_iter<T: IntoIterator<Item = Entry>>(entries: T) -> Self {
        let mut block = Self::default();
        for entry in entries {
            let object = Object {
                key: &entry.key,
                size: entry.size,
                last_modified: entry.last_modified,
                etag: entry.etag.as_deref(),
                storage_class: entry.storage_class.as_ref().map(|class| class.as_str()),
            };
            let added = block.push(object, |text, to| {
                to.push_str(text);
                Some(())
            });
            added.expect("a page has less than 4 GB of text");
        }
        block
    }
}

/// Some objects of a block that follow each other.
#[derive(Clone, Debug)]
pub(in crate::s3) struct Piece {
    block: Arc<Block>,
    range: Range<usize>,
}

impl From<Block> for Piece {
    fn from(block: Block) -> Self {
        let range = 0..block.len();
        Self {
            block: block.into(),
            range,
        }
    }
}

impl Piece {
    pub fn len(&self) -> usize {
        self.range.len()
    }
    pub fn is_empty(&self) -> bool {
        self.range.is_empty()
    }
    pub fn key(&self, at: usize) -> &str {
        self.block.key(self.range.start + at)
    }
    pub fn first(&self) -> Option<&str> {
        (!self.is_empty()).then(|| self.key(0))
    }
    pub fn last(&self) -> Option<&str> {
        self.len().checked_sub(1).map(|last| self.key(last))
    }
    pub fn keys(&self) -> impl ExactSizeIterator<Item = &str> + DoubleEndedIterator {
        self.range.clone().map(|at| self.block.key(at))
    }
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Object<'_>> {
        self.range.clone().map(|at| self.block.get(at))
    }
    /// How many of the first keys are `so`, if none after one that is not is.
    pub fn count(&self, so: impl Fn(&str) -> bool) -> usize {
        let (mut low, mut high) = (0, self.len());
        while low < high {
            let middle = low + (high - low) / 2;
            match so(self.key(middle)) {
                true => low = middle + 1,
                false => high = middle,
            }
        }
        low
    }
    /// The objects by directory, in the order of their keys. All keys start with what comes
    /// before `from`. So a directory comes again after one that is in it.
    pub fn groups(&self, from: usize) -> Groups<'_> {
        Groups {
            piece: self,
            from,
            at: 0,
        }
    }
    /// Only the first `some`.
    pub fn truncate(&mut self, some: usize) {
        self.range.end = self.range.end.min(self.range.start + some);
    }
    /// Without the first `some`.
    pub fn skip(&mut self, some: usize) {
        self.range.start = self.range.end.min(self.range.start + some);
    }
}

/// Objects that follow each other in one directory, and are all plain or all not.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::s3) struct Group<'a> {
    /// Which ones of the piece.
    pub objects: Range<usize>,
    /// The start of their keys up to the last slash, with that.
    pub directory: &'a str,
    /// Whether what comes after `from` is a path that a file can have, as it is. Otherwise
    /// one of its components is empty, `.`, `..` or longer than 255 bytes, it holds a NUL,
    /// or the key names a directory itself.
    pub plain: bool,
    /// Whether the keys need no encoding in the path of a request.
    pub verbatim: bool,
}

pub(in crate::s3) struct Groups<'a> {
    piece: &'a Piece,
    from: usize,
    at: usize,
}

/// What can be wrong with some bytes of a key.
const NUL: u8 = 1;
const ENCODED: u8 = 2;
const SLASH: u8 = 4;
/// For every byte, which of these it is.
static KINDS: [u8; 256] = {
    let mut kinds = [ENCODED; 256];
    let mut byte = 0;
    while byte < 256 {
        kinds[byte] = match byte as u8 {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => 0,
            b'/' => SLASH,
            0 => NUL | ENCODED,
            _ => ENCODED,
        };
        byte += 1;
    }
    kinds
};
fn kinds(text: &str) -> u8 {
    let bytes = text.as_bytes().iter();
    bytes.fold(0, |kinds, &byte| kinds | KINDS[usize::from(byte)])
}
fn is_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && name.len() <= 255
}

impl<'a> Iterator for Groups<'a> {
    type Item = Group<'a>;
    fn next(&mut self) -> Option<Group<'a>> {
        let (start, len) = (self.at, self.piece.len());
        if start == len {
            return None;
        }
        let first = self.piece.key(start);
        let end = memchr::memrchr(b'/', first.as_bytes()).map_or(0, |slash| slash + 1);
        let (directory, name) = first.split_at(end);
        let inner = directory.get(self.from..).unwrap_or_default();
        let known = kinds(directory);
        let whole = known & NUL == 0 && inner.split_terminator('/').all(is_name);
        let plain = |name: &str, kinds: u8| whole && kinds & NUL == 0 && is_name(name);
        let mut all = kinds(name);
        let group = plain(name, all);
        self.at += 1;
        while self.at < len {
            let Some(name) = self.piece.key(self.at).strip_prefix(directory) else {
                break;
            };
            let kinds = kinds(name);
            if kinds & SLASH != 0 || plain(name, kinds) != group {
                break;
            }
            all |= kinds;
            self.at += 1;
        }
        Some(Group {
            objects: start..self.at,
            directory,
            plain: group,
            verbatim: (known | all) & ENCODED == 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        key: &str,
        etag: Option<&str>,
        class: Option<&str>,
        time: Option<(i64, u32)>,
    ) -> Entry {
        Entry {
            key: key.into(),
            size: key.len() as u64,
            last_modified: time,
            etag: etag.map(Into::into),
            storage_class: class.map(Into::into),
        }
    }

    #[test]
    fn a_block_keeps_what_it_is_given() {
        let entries = [
            entry("a/b%20c", Some("\"x\""), Some("STANDARD"), Some((-1, 5))),
            entry("", None, None, None),
            entry("é", None, Some("GLACIER"), Some((0, 0))),
            entry("z", Some("\"y-2\""), None, Some((1, 999_999_999))),
            // Empty is not the same as none.
            entry("zz", Some(""), Some(""), None),
        ];
        let block: Block = entries.iter().cloned().collect();
        let all: Vec<_> = block.iter().map(|object| object.entry()).collect();
        assert_eq!(all, entries);
        let decoded = block.with_keys(|key, to| {
            to.push_str(&key.replace("%20", " "));
            Ok::<_, ()>(())
        });
        let all: Vec<_> = decoded
            .unwrap()
            .iter()
            .map(|object| object.entry())
            .collect();
        assert_eq!(all[0].key, "a/b c");
        assert_eq!((&all[0].etag, &all[1..]), (&entries[0].etag, &entries[1..]));
    }

    #[test]
    fn an_object_is_added_whole_or_not_at_all() {
        let mut block: Block = [entry("a", Some("1"), None, None)].into_iter().collect();
        let before = block.clone();
        let object = Object {
            key: "b",
            size: 1,
            last_modified: None,
            etag: Some("bad"),
            storage_class: None,
        };
        let append = |text: &str, to: &mut String| {
            to.push_str(text);
            (text != "bad").then_some(())
        };
        assert_eq!((block.push(object, append), &block), (None, &before));
        let etag = Some("2");
        block.push(Object { etag, ..object }, append).unwrap();
        assert_eq!((block.key(1), block.get(1).etag), ("b", etag));
    }

    #[test]
    fn pieces_are_parts_of_a_block() {
        let entries = (0..10).map(|i| entry(&format!("k{i}"), None, None, None));
        let mut piece = Piece::from(entries.collect::<Block>());
        assert_eq!(piece.count(|key| key < "k4"), 4);
        piece.skip(2);
        piece.truncate(5);
        assert_eq!(
            (piece.first(), piece.last(), piece.len()),
            (Some("k2"), Some("k6"), 5)
        );
        assert_eq!(piece.count(|key| key < "k4"), 2);
        assert_eq!(piece.count(|_| true), 5);
        assert!(piece.keys().eq(["k2", "k3", "k4", "k5", "k6"]));
        piece.skip(9);
        assert!(piece.is_empty() && piece.first().is_none() && piece.iter().len() == 0);
    }

    fn piece(keys: &[&str]) -> Piece {
        let entries = keys.iter().map(|key| entry(key, None, None, None));
        entries.collect::<Block>().into()
    }

    #[test]
    fn objects_are_grouped_by_directory() {
        let keys = [
            "p/a", "p/b", "p/d/", "p/d/1", "p/d/2", "p/d/e/1", "p/d/f", "p/d=1/x", "p/z",
        ];
        let mut piece = piece(&keys);
        let groups = |piece: &Piece| -> Vec<(Range<usize>, String, bool, bool)> {
            let groups = piece.groups("p/".len());
            groups
                .map(|group| {
                    let directory = group.directory.to_owned();
                    (group.objects, directory, group.plain, group.verbatim)
                })
                .collect()
        };
        let group = |objects, directory: &str, plain, verbatim| {
            (objects, directory.to_owned(), plain, verbatim)
        };
        let all = [
            group(0..2, "p/", true, true),
            // The marker.
            group(2..3, "p/d/", false, true),
            group(3..5, "p/d/", true, true),
            group(5..6, "p/d/e/", true, true),
            group(6..7, "p/d/", true, true),
            group(7..8, "p/d=1/", true, false),
            group(8..9, "p/", true, true),
        ];
        assert_eq!(groups(&piece), all);
        piece.skip(4);
        piece.truncate(2);
        let some = [
            group(0..1, "p/d/", true, true),
            group(1..2, "p/d/e/", true, true),
        ];
        assert_eq!(groups(&piece), some);
        piece.truncate(0);
        assert!(groups(&piece).is_empty());
    }

    /// Plain means the same as to the rest of a copy.
    #[test]
    fn plain_keys_are_paths_as_they_are() {
        let long = "n".repeat(255);
        let (fits, too_long) = (format!("p//{long}/{long}"), format!("p//{long}n"));
        for (key, plain) in [
            ("p//a", true),
            ("p//a b/é\n", true),
            ("p//.a/..b/c.", true),
            (&fits, true),
            (&too_long, false),
            ("p//", false),
            ("p//a/", false),
            ("p///a", false),
            ("p//a//b", false),
            ("p//.", false),
            ("p//./a", false),
            ("p//a/..", false),
            ("p//a/../b", false),
            ("p//a\0", false),
            ("p//a\0/b", false),
        ] {
            // What is before that does not count.
            let piece = piece(&[key]);
            let group = piece.groups("p//".len()).next().unwrap();
            assert_eq!(group.plain, plain, "{key:?}");
            let path = crate::s3::local::key_path(&key.as_bytes()["p//".len()..]);
            let usual = path.is_ok_and(|path| path == key["p//".len()..] && !path.is_empty());
            assert!(!plain || usual, "{key:?}");
            assert!(plain || !usual || key.len() > 255, "{key:?}");
        }
    }
}
