use super::{Options, Printer, Record};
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

impl Sort {
    /// Whether entries are compared by more than their paths.
    pub(super) fn reads_metadata(self) -> bool {
        matches!(self.field, Field::Size | Field::Mtime)
    }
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

/// All members of one heap use the same sort specification. Equal primary
/// keys always use ascending path bytes, including in descending order.
struct Row {
    sort: Sort,
    path: Vec<u8>,
    number: Option<i128>,
    kind: &'static str,
    // Keep formatting errors with the row. A discarded row need never be
    // representable in the output format (e.g. a non-UTF-8 path in JSON).
    output: Result<Vec<u8>>,
}

impl Ord for Row {
    fn cmp(&self, other: &Self) -> Ordering {
        let primary = match self.sort.field {
            Field::Path => self.path.cmp(&other.path),
            Field::Name => basename(&self.path).cmp(basename(&other.path)),
            _ => self.number.cmp(&other.number),
        };
        let primary = if self.sort.descending {
            primary.reverse()
        } else {
            primary
        };
        primary
            .then_with(|| self.path.cmp(&other.path))
            .then_with(|| self.kind.cmp(other.kind))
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

fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|b| *b == b'/').next().unwrap_or(path)
}

pub(crate) struct Matches {
    printer: Printer,
    sort: Option<Sort>,
    remaining: Option<usize>,
    rows: BinaryHeap<Row>,
}

impl Matches {
    pub(crate) fn new(options: &Options, s3: bool) -> Self {
        Self {
            printer: Printer::new(options, s3),
            sort: options.sort,
            remaining: options.limit,
            rows: BinaryHeap::new(),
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
        let number = match sort.field {
            Field::Size => size.map(i128::from),
            Field::Mtime => time.map(|(s, n)| i128::from(s) * 1_000_000_000 + i128::from(n)),
            Field::Depth => Some(depth() as i128),
            _ => None,
        };
        let mut row = Row {
            sort,
            number,
            kind: record.kind,
            path: record.path.to_vec(),
            output: Ok(Vec::new()),
        };
        if self.remaining == Some(self.rows.len()) {
            if self.rows.peek().is_some_and(|worst| row >= *worst) {
                return Ok(());
            }
            self.rows.pop();
        }
        let mut bytes = Vec::new();
        row.output = self.printer.write(&mut bytes, record).map(|()| bytes);
        self.rows.push(row);
        Ok(())
    }

    pub(crate) fn finish(&mut self, out: &mut impl Write) -> Result<()> {
        for row in std::mem::take(&mut self.rows).into_sorted_vec() {
            out.write_all(&row.output?)?;
        }
        Ok(())
    }
}
