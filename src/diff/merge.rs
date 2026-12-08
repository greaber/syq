//! Merge two byte-ordered entry streams. An error on either side takes
//! precedence over any differences already emitted.
use super::{Entry, Value};
use anyhow::{ensure, Result};
use std::cmp::Ordering;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Metadata,
    Listing,
    Size,
    Content,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Change {
    Left,
    Right,
    Kind,
    Size,
    Hash,
    Modified,
}

fn difference(a: &Value, b: &Value, mode: Mode) -> Result<Option<Change>> {
    Ok(match (a, b) {
        (Value::Directory, Value::Directory) => None,
        (Value::Symlink { target: a }, Value::Symlink { target: b }) => {
            (a != b).then_some(Change::Modified)
        }
        (Value::File(file), Value::Symlink { target })
        | (Value::Symlink { target }, Value::File(file))
            if mode == Mode::Size && file.etag.is_some() =>
        {
            (file.size != target.len() as u64).then_some(Change::Size)
        }
        (Value::File(a), Value::File(b)) if a.size != b.size => Some(Change::Size),
        (Value::File(a), Value::File(b)) => match mode {
            Mode::Size => None,
            Mode::Metadata | Mode::Listing => {
                if let Some((a, b)) = a.etag.as_ref().zip(b.etag.as_ref()) {
                    (a != b).then_some(Change::Modified)
                } else {
                    let ((a_secs, a_frac), (b_secs, b_frac)) = a
                        .mtime
                        .zip(b.mtime)
                        .ok_or_else(|| anyhow::anyhow!("missing modification time"))?;
                    let same = a_secs == b_secs
                        && (crate::fsops::destination_fraction_matches(a_frac, b_frac)
                            || crate::fsops::destination_fraction_matches(b_frac, a_frac));
                    (!same).then_some(Change::Modified)
                }
            }
            Mode::Content => {
                ensure!(
                    a.digest.is_some() && b.digest.is_some(),
                    "missing content digest"
                );
                (a.digest != b.digest).then_some(Change::Hash)
            }
        },
        _ => Some(Change::Kind),
    })
}

enum Pair {
    Left(Entry),
    Right(Entry),
    Both(Entry, Entry),
}

impl Pair {
    fn lookup(&mut self, mode: Mode) -> Option<(&crate::s3::compare::Stored, &mut Value)> {
        if mode != Mode::Metadata {
            return None;
        }
        let Self::Both(a, b) = self else { return None };
        let (stored, s3, fs) = match (&a.storage, &b.storage) {
            (Some(stored), None) => (stored, &mut a.value, &b.value),
            (None, Some(stored)) => (stored, &mut b.value, &a.value),
            _ => return None,
        };
        let Value::File(listed) = s3 else { return None };
        let needed = match fs {
            Value::File(file) => file.size == listed.size && file.mtime != listed.mtime,
            Value::Symlink { target } => target.len() as u64 == listed.size,
            Value::Directory => false,
        };
        needed.then_some((stored.as_ref(), s3))
    }
    fn compare(&self, mode: Mode) -> Result<Option<Change>> {
        match self {
            Self::Left(_) => Ok(Some(Change::Left)),
            Self::Right(_) => Ok(Some(Change::Right)),
            Self::Both(a, b) => difference(&a.value, &b.value, mode),
        }
    }
    fn path(&self) -> &[u8] {
        match self {
            Self::Left(a) | Self::Right(a) | Self::Both(a, _) => &a.path,
        }
    }
}

fn advance(
    stream: &mut impl Iterator<Item = Result<Entry>>,
    previous: &[u8],
) -> Result<Option<Entry>> {
    let next = stream.next().transpose()?;
    ensure!(
        next.as_ref().is_none_or(|e| e.path.as_slice() > previous),
        "duplicate or out-of-order path after {}",
        super::display(previous)
    );
    Ok(next)
}

pub(super) fn compare(
    mut left: impl Iterator<Item = Result<Entry>>,
    mut right: impl Iterator<Item = Result<Entry>>,
    mode: Mode,
    mut emit: impl FnMut(Change, &[u8]) -> Result<()>,
) -> Result<u64> {
    let mut a = left.next().transpose()?;
    let mut b = right.next().transpose()?;
    let mut count = 0;
    while a.is_some() || b.is_some() {
        let mut batch = Vec::with_capacity(64);
        while batch.len() < 64 {
            let order = match (&a, &b) {
                (Some(a), Some(b)) => a.path.cmp(&b.path),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            let pair = match order {
                Ordering::Less => Pair::Left(a.take().unwrap()),
                Ordering::Greater => Pair::Right(b.take().unwrap()),
                Ordering::Equal => Pair::Both(a.take().unwrap(), b.take().unwrap()),
            };
            if order != Ordering::Greater {
                a = advance(&mut left, pair.path())?;
            }
            if order != Ordering::Less {
                b = advance(&mut right, pair.path())?;
            }
            batch.push(pair);
        }
        let (queries, targets): (Vec<_>, Vec<_>) = batch
            .iter_mut()
            .filter_map(|pair| pair.lookup(mode))
            .unzip();
        for (target, value) in targets
            .into_iter()
            .zip(crate::s3::compare::metadata(&queries)?)
        {
            *target = value;
        }
        for pair in &batch {
            if let Some(change) = pair.compare(mode)? {
                emit(change, pair.path())?;
                count += 1;
            }
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compares_at_the_coarser_fraction_in_either_direction() {
        let file = |secs, nanos| {
            Value::File(super::super::File {
                size: 2,
                mtime: Some((secs, nanos)),
                etag: None,
                digest: None,
            })
        };
        let precise = file(20, 123456789);
        for other in [file(20, 123456700), file(20, 0)] {
            assert_eq!(difference(&precise, &other, Mode::Metadata).unwrap(), None);
            assert_eq!(difference(&other, &precise, Mode::Metadata).unwrap(), None);
        }
        for other in [file(21, 0), file(20, 123456800)] {
            assert_eq!(
                difference(&other, &precise, Mode::Metadata).unwrap(),
                Some(Change::Modified)
            );
        }
    }
}
