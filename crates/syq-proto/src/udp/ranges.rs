//! Sets of `u64` ranges, for packet numbers and stream offsets.

use std::collections::VecDeque;

/// Half-open ranges in increasing order that neither overlap nor touch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct RangeSet(VecDeque<(u64, u64)>);

impl RangeSet {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How many separate ranges there are.
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn first(&self) -> Option<(u64, u64)> {
        self.0.front().copied()
    }

    pub(super) fn pop_first(&mut self) -> Option<(u64, u64)> {
        self.0.pop_front()
    }

    pub(super) fn iter(&self) -> impl DoubleEndedIterator<Item = (u64, u64)> + '_ {
        self.0.iter().copied()
    }

    pub(super) fn contains(&self, value: u64) -> bool {
        let at = self.0.partition_point(|range| range.1 <= value);
        self.0.get(at).is_some_and(|range| range.0 <= value)
    }

    /// Add `start..end`, returning how many of its values were new.
    pub(super) fn insert(&mut self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        // Every range that overlaps or touches the new one joins it.
        let from = self.0.partition_point(|range| range.1 < start);
        let to = self.0.partition_point(|range| range.0 <= end);
        if from == to {
            self.0.insert(from, (start, end));
            return end - start;
        }
        let merged = (start.min(self.0[from].0), end.max(self.0[to - 1].1));
        let before: u64 = self.0.range(from..to).map(|range| range.1 - range.0).sum();
        self.0[from] = merged;
        self.0.drain(from + 1..to);
        merged.1 - merged.0 - before
    }

    /// Take `start..end` out, passing each part that was present to `removed`.
    pub(super) fn remove(&mut self, start: u64, end: u64, mut removed: impl FnMut(u64, u64)) {
        if start >= end {
            return;
        }
        let mut at = self.0.partition_point(|range| range.1 <= start);
        while let Some(&range) = self.0.get(at) {
            if range.0 >= end {
                break;
            }
            let cut = (range.0.max(start), range.1.min(end));
            removed(cut.0, cut.1);
            match (range.0 < cut.0, cut.1 < range.1) {
                (true, true) => {
                    self.0[at] = (range.0, cut.0);
                    self.0.insert(at + 1, (cut.1, range.1));
                    break;
                }
                (true, false) => {
                    self.0[at].1 = cut.0;
                    at += 1;
                }
                (false, true) => {
                    self.0[at].0 = cut.1;
                    break;
                }
                (false, false) => {
                    self.0.remove(at);
                }
            }
        }
    }

    /// Pass each part of `start..end` that is absent to `missing`.
    pub(super) fn gaps(&self, start: u64, end: u64, mut missing: impl FnMut(u64, u64)) {
        let mut next = start;
        let mut at = self.0.partition_point(|range| range.1 <= start);
        while next < end {
            match self.0.get(at) {
                Some(range) if range.0 < end => {
                    if next < range.0 {
                        missing(next, range.0);
                    }
                    next = range.1;
                    at += 1;
                }
                _ => {
                    missing(next, end);
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::sim::Rng;
    use super::*;
    use std::collections::BTreeSet;

    fn values(set: &RangeSet) -> Vec<u64> {
        let mut last = None;
        let mut all = Vec::new();
        for (start, end) in set.iter() {
            assert!(start < end, "empty range {start}..{end}");
            assert!(
                last.is_none_or(|last| last < start),
                "ranges overlap or touch"
            );
            last = Some(end);
            all.extend(start..end);
        }
        all
    }

    #[test]
    fn matches_a_set_of_values_under_random_operations() {
        for seed in 0..200 {
            let mut rng = Rng::new(seed);
            let mut set = RangeSet::default();
            let mut model = BTreeSet::new();
            for _ in 0..200 {
                let start = rng.below(120);
                let end = start + rng.below(25);
                match rng.below(4) {
                    0 | 1 => {
                        let before = model.len();
                        model.extend(start..end);
                        let added = set.insert(start, end);
                        assert_eq!(added, (model.len() - before) as u64);
                    }
                    2 => {
                        let mut cut = Vec::new();
                        set.remove(start, end, |a, b| cut.extend(a..b));
                        let expected: Vec<u64> = model.range(start..end).copied().collect();
                        assert_eq!(cut, expected);
                        model.retain(|value| !(start..end).contains(value));
                    }
                    _ => {
                        let mut absent = Vec::new();
                        set.gaps(start, end, |a, b| absent.extend(a..b));
                        let expected: Vec<u64> = (start..end)
                            .filter(|value| !model.contains(value))
                            .collect();
                        assert_eq!(absent, expected);
                    }
                }
                assert_eq!(values(&set), model.iter().copied().collect::<Vec<_>>());
                let probe = rng.below(150);
                assert_eq!(set.contains(probe), model.contains(&probe));
            }
        }
    }
}
