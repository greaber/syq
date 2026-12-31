//! Jobs of a copy that has no `Sched`, spread over the directories they change.

use super::{FileOrder, FileQueue, Spread};
use std::cmp::Reverse;
use std::collections::HashMap;

/// Jobs in the order of `Sched::spread_over_directories`: the next one is for
/// the directory with the fewest under way, and among those for the one with
/// the most left. Those for one directory stay in the order they came in.
pub(crate) struct Spreading<T> {
    queue: FileQueue,
    waiting: HashMap<usize, T>,
    came: usize,
}

impl<T> Default for Spreading<T> {
    fn default() -> Self {
        let mut queue = FileQueue {
            in_order: Some(0),
            ..FileQueue::default()
        };
        queue.spread = Some(Spread::without_limit());
        Self {
            queue,
            waiting: HashMap::new(),
            came: 0,
        }
    }
}

impl<T> Spreading<T> {
    /// Add a job that changes the directory of `destination`.
    pub(crate) fn push(&mut self, destination: &[u8], job: T) {
        let index = self.came;
        self.came += 1;
        self.queue.register(index, destination);
        self.queue.push((0, Reverse(FileOrder::new(index))));
        self.waiting.insert(index, job);
    }

    /// Begin the next job. Its number is for `done`.
    pub(crate) fn next(&mut self) -> Option<(usize, T)> {
        let (_, Reverse(order)) = self.queue.pop()?;
        let index = order.index();
        self.queue.enter(index, 0);
        Some((index, self.waiting.remove(&index)?))
    }

    /// A job that was begun has ended.
    pub(crate) fn done(&mut self, number: usize) {
        self.queue.leave(number, None);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The directories of the jobs that begin, as many as `room` at a time.
    fn begun(files: &[(&str, usize)], room: usize) -> Vec<String> {
        let mut jobs = Spreading::default();
        for (directory, count) in files {
            for index in 0..*count {
                let path = format!("{directory}/{index}");
                jobs.push(path.as_bytes(), path.clone());
            }
        }
        let (mut under_way, mut order) = (std::collections::VecDeque::new(), Vec::new());
        loop {
            while under_way.len() < room {
                let Some((number, path)) = jobs.next() else {
                    break;
                };
                under_way.push_back(number);
                order.push(path);
            }
            let Some(number) = under_way.pop_front() else {
                assert!(jobs.is_empty());
                return order;
            };
            jobs.done(number);
        }
    }

    #[test]
    fn jobs_go_to_the_directory_with_the_fewest_and_then_the_most_left() {
        let order = begun(&[("a", 2), ("b", 4), ("c", 1)], 3);
        assert_eq!(order, ["b/0", "a/0", "c/0", "b/1", "a/1", "b/2", "b/3"]);
        // With one directory they stay in order.
        let order = begun(&[("a", 5)], 3);
        assert_eq!(order, ["a/0", "a/1", "a/2", "a/3", "a/4"]);
    }

    #[test]
    fn jobs_that_come_later_are_spread_with_those_that_wait() {
        let mut jobs = Spreading::default();
        for path in ["a/1", "a/2"] {
            jobs.push(path.as_bytes(), path);
        }
        let (first, path) = jobs.next().unwrap();
        assert_eq!(path, "a/1");
        jobs.push(b"b/1", "b/1");
        assert_eq!(jobs.next().unwrap().1, "b/1");
        jobs.done(first);
        jobs.push(b"b/2", "b/2");
        assert_eq!(jobs.next().unwrap().1, "a/2");
        assert_eq!(jobs.next().unwrap().1, "b/2");
        assert!(jobs.next().is_none() && jobs.is_empty());
    }
}
