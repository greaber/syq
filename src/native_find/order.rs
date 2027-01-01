use super::{Format, Options, Printer, Record};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::{cmp::Ordering, collections::BinaryHeap, io::Write, str::FromStr};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum Field {
    Path,
    Name,
    Size,
    Mtime,
    Depth,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct Sort {
    field: Field,
    descending: bool,
}

impl FromStr for Sort {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        let (field, direction) = text.split_once(':').unwrap_or((text, "asc"));
        let field = match field {
            "path" => Field::Path,
            "name" => Field::Name,
            "size" => Field::Size,
            "mtime" => Field::Mtime,
            "depth" => Field::Depth,
            _ => bail!("expected path, name, size, mtime or depth"),
        };
        let descending = match direction {
            "asc" => false,
            "desc" => true,
            _ => bail!("expected asc or desc"),
        };
        Ok(Self { field, descending })
    }
}

/// Each sort uses one value type, with missing values ordered first.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Key {
    Missing,
    Size(u64),
    Time(i64, u32),
    Depth(usize),
    // Compare the path from this byte on. Find the basename just once.
    PathFrom(usize),
}

/// Where to find a retained match's output. Only report a formatting
/// error, such as a non-UTF-8 path in JSON, if this match is selected.
enum Output {
    Path,
    LineAt(usize),
    Error(anyhow::Error),
}

/// All rows in one listing use the same sort specification. Equal primary
/// keys always use ascending path bytes, including in descending order.
struct Row {
    descending: bool,
    // Keep the raw path and any formatted line together in one allocation.
    bytes: Box<[u8]>,
    key: Key,
    kind: &'static str,
    output: Output,
}

impl Row {
    fn path(&self) -> &[u8] {
        match self.output {
            Output::LineAt(at) => &self.bytes[..at],
            _ => &self.bytes,
        }
    }

    fn compare(&self, path: &[u8], key: Key, kind: &str) -> Ordering {
        let own = self.path();
        let primary = match (self.key, key) {
            (Key::PathFrom(a), Key::PathFrom(b)) => own[a..].cmp(&path[b..]),
            _ => self.key.cmp(&key),
        };
        let primary = if self.descending {
            primary.reverse()
        } else {
            primary
        };
        primary
            .then_with(|| own.cmp(path))
            .then_with(|| self.kind.cmp(kind))
    }
}
impl Ord for Row {
    fn cmp(&self, other: &Self) -> Ordering {
        self.compare(other.path(), other.key, other.kind)
    }
}
impl PartialOrd for Row {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Row {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for Row {}

enum Rows {
    // Keep only the best matches when a limit is given. Otherwise sort
    // once at the end so we can benefit from an already ordered walk.
    Best(BinaryHeap<Row>),
    All(Vec<Row>),
}

pub(crate) struct Matches {
    printer: Printer,
    sort: Option<Sort>,
    remaining: Option<usize>,
    rows: Rows,
    // Reuse a formatting buffer, so each row keeps just the bytes it needs.
    line: Vec<u8>,
}

impl Matches {
    pub(crate) fn new(options: &Options, s3: bool) -> Self {
        Self {
            printer: Printer::new(options, s3),
            sort: options.sort,
            remaining: options.limit,
            line: Vec::new(),
            rows: if options.limit.is_some() {
                Rows::Best(BinaryHeap::new())
            } else {
                Rows::All(Vec::new())
            },
        }
    }

    pub(crate) fn streaming_limit(&self) -> Option<usize> {
        self.remaining.filter(|_| self.sort.is_none())
    }

    pub(crate) fn full(&self) -> bool {
        self.remaining == Some(0)
    }

    /// Print or keep `record`. `size` and `time` are its sort keys, which do
    /// not depend on the fields the output shows.
    pub(crate) fn push(
        &mut self,
        out: &mut impl Write,
        record: &Record,
        depth: impl FnOnce() -> usize,
        size: Option<u64>,
        time: Option<(i64, u32)>,
    ) -> Result<()> {
        if self.full() {
            return Ok(());
        }
        let Some(sort) = self.sort else {
            self.printer.write(out, record)?;
            if let Some(remaining) = &mut self.remaining {
                *remaining -= 1;
            }
            return Ok(());
        };
        let key = match sort.field {
            Field::Size => size.map_or(Key::Missing, Key::Size),
            Field::Mtime => time.map_or(Key::Missing, |(s, n)| Key::Time(s, n)),
            Field::Depth => Key::Depth(depth()),
            Field::Path => Key::PathFrom(0),
            Field::Name => Key::PathFrom(
                record
                    .path
                    .iter()
                    .rposition(|b| *b == b'/')
                    .map_or(0, |p| p + 1),
            ),
        };
        let mut row = || {
            let (bytes, output) = match self.printer.format {
                Format::Plain | Format::TerminalPlain | Format::Null => (record.path, Output::Path),
                Format::Long | Format::TerminalLong | Format::Json => {
                    self.line.clear();
                    self.line.extend_from_slice(record.path);
                    match self.printer.write(&mut self.line, record) {
                        Ok(()) => (self.line.as_slice(), Output::LineAt(record.path.len())),
                        Err(error) => (record.path, Output::Error(error)),
                    }
                }
            };
            Row {
                descending: sort.descending,
                key,
                kind: record.kind,
                bytes: bytes.into(),
                output,
            }
        };
        match &mut self.rows {
            Rows::All(rows) => rows.push(row()),
            Rows::Best(rows) if self.remaining == Some(rows.len()) => {
                // Compare by reference before allocating a path we might not keep.
                let mut worst = rows.peek_mut().expect("full heap with a positive limit");
                if worst.compare(record.path, key, record.kind).is_gt() {
                    *worst = row();
                }
            }
            Rows::Best(rows) => rows.push(row()),
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self, out: &mut impl Write) -> Result<()> {
        let rows = match &mut self.rows {
            Rows::Best(rows) => std::mem::take(rows).into_sorted_vec(),
            Rows::All(rows) => {
                let mut rows = std::mem::take(rows);
                rows.sort_unstable();
                rows
            }
        };
        for row in rows {
            match row.output {
                Output::Path => {
                    self.line.clear();
                    self.printer.write_path(&mut self.line, &row.bytes)?;
                    out.write_all(&self.line)?;
                }
                Output::LineAt(at) => out.write_all(&row.bytes[at..])?,
                Output::Error(error) => return Err(error),
            }
        }
        Ok(())
    }
}
