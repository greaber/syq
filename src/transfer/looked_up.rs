//! What a lookup found at the destination, for who can go on if a part of it fails.
//!
//! What could not be looked at is never taken for missing, and never for a known entry.
//! So the copy leaves it alone, reports it, and does not end as a success. Most readers of
//! such an answer only get the error (`conn::ok`).

use super::*;
use crate::proto::Unread;

#[derive(Clone, Debug)]
pub(super) enum LookedUp {
    Absent,
    Found(Entry),
    /// Something may be there.
    Unread(WireError),
}

impl From<Option<Entry>> for LookedUp {
    fn from(found: Option<Entry>) -> Self {
        found.map_or(Self::Absent, Self::Found)
    }
}

impl LookedUp {
    pub(super) fn found(&self) -> Option<&Entry> {
        match self {
            Self::Found(entry) => Some(entry),
            Self::Absent | Self::Unread(_) => None,
        }
    }

    /// For who has to know.
    pub(super) fn known(self) -> Result<Option<Entry>> {
        match self {
            Self::Found(entry) => Ok(Some(entry)),
            Self::Absent => Ok(None),
            Self::Unread(error) => Err(endpoint_error(error)),
        }
    }

    /// The answer without what could not be looked at, and that.
    pub(super) fn take_apart(answer: Response) -> (Response, Unread) {
        match answer {
            Response::StatsUnread { entries, unread } => (Response::Stats(entries), unread),
            Response::BatchPlanUnread {
                directories,
                others,
                unread,
            } => {
                let found = Response::BatchPlan {
                    directories,
                    others,
                };
                (found, unread)
            }
            answer => (answer, Vec::new()),
        }
    }

    /// Put both together again.
    pub(super) fn all(found: Vec<Option<Entry>>, unread: Unread) -> Result<Vec<Self>> {
        let mut all: Vec<_> = found.into_iter().map(Self::from).collect();
        for (index, error) in unread {
            match all.get_mut(index as usize) {
                Some(place @ Self::Absent) => *place = Self::Unread(error),
                _ => bail!("a lookup failed for something else: {error}"),
            }
        }
        Ok(all)
    }
}

/// Look these up at the destination, without following links.
pub(super) fn look_up_many(dst: &mut dyn Conn, paths: Vec<PathBytes>) -> Result<Vec<LookedUp>> {
    let bytes = paths.iter().map(|path| source_request_bytes(path, None));
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    if paths.len() > 1 && bytes.sum::<usize>() > SOURCE_BATCH_PATH_BYTES {
        let mut paths = paths;
        let rest = paths.split_off(paths.len() / 2);
        let mut found = look_up_many(dst, paths)?;
        found.extend(look_up_many(dst, rest)?);
        return Ok(found);
    }
    looked_up(dst.call(Request::StatMany {
        paths,
        sources: None,
        follow: false,
    })?)
}

/// What the answer to `Request::StatMany` says.
pub(super) fn looked_up(answer: Response) -> Result<Vec<LookedUp>> {
    let (answer, unread) = LookedUp::take_apart(answer);
    LookedUp::all(stat_reply(answer)?, unread)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_could_not_be_looked_at_is_told_apart() {
        let entry = || Some(crate::scan::tests::entry());
        let answer = |unread: &[u32]| {
            let unread = unread.iter().map(|index| (*index, "why".into())).collect();
            Response::stats(vec![None, entry(), None], unread)
        };
        let letters = |answer| {
            let all = looked_up(answer).unwrap().into_iter();
            let letter = |it| match it {
                LookedUp::Absent => 'a',
                LookedUp::Found(_) => 'f',
                LookedUp::Unread(_) => 'u',
            };
            all.map(letter).collect::<String>()
        };
        assert_eq!(letters(answer(&[])), "afa");
        assert_eq!(letters(answer(&[2])), "afu");
        assert_eq!(letters(answer(&[0, 2])), "ufu");
        // Nobody else gets past it.
        assert!(stat_reply(answer(&[2])).is_err());
        assert!(stat_reply(answer(&[])).is_ok());
        // It is about something that was found, or that nobody asked about.
        assert!(looked_up(answer(&[1])).is_err() && looked_up(answer(&[3])).is_err());
    }
}
