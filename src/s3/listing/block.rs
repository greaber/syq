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
    /// [`NO_TIME`] if the service gave no time.
    nanos: u32,
    seconds: i64,
    size: u64,
}
const NO_TIME: u32 = u32::MAX;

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
        let some = |range: Range<u32>| {
            let text = &self.text[range.start as usize..range.end as usize];
            (!text.is_empty()).then_some(text)
        };
        Object {
            key: self.key(at),
            size: row.size,
            last_modified: (row.nanos != NO_TIME).then_some((row.seconds, row.nanos)),
            etag: some(row.key..row.etag),
            storage_class: some(row.etag..row.class),
        }
    }
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Object<'_>> {
        (0..self.len()).map(|at| self.get(at))
    }
    /// Add an object. Each of `texts` appends its key, ETag or storage class, or
    /// fails. Then the block is of no use any more.
    pub fn push(
        &mut self,
        texts: [impl FnOnce(&mut String) -> Option<()>; 3],
        size: u64,
        last_modified: Option<(i64, u32)>,
    ) -> Option<()> {
        let mut ends = [0; 3];
        for (text, end) in texts.into_iter().zip(&mut ends) {
            text(&mut self.text)?;
            *end = u32::try_from(self.text.len()).ok()?;
        }
        let (seconds, nanos) = last_modified.unwrap_or((0, NO_TIME));
        self.rows.push(Row {
            key: ends[0],
            etag: ends[1],
            class: ends[2],
            nanos,
            seconds,
            size,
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
            let append = |text: Option<&str>| {
                let text = text.unwrap_or_default().to_owned();
                move |to: &mut String| {
                    to.push_str(&text);
                    Some(())
                }
            };
            let class = entry.storage_class.as_ref().map(|class| class.as_str());
            let texts = [Some(&*entry.key), entry.etag.as_deref(), class].map(append);
            // A page has far less than 4 GB of text.
            let _ = block.push(texts, entry.size, entry.last_modified);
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
    /// Only the first `some`.
    pub fn truncate(&mut self, some: usize) {
        self.range.end = self.range.end.min(self.range.start + some);
    }
    /// Without the first `some`.
    pub fn skip(&mut self, some: usize) {
        self.range.start = self.range.end.min(self.range.start + some);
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
            entry("z", Some("\"y-2\""), None, None),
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
}
