//! Jobs of a copy that has no `Sched`, spread over the directories they change.

use super::{FileOrder, FileQueue, Spread};
use std::cmp::Reverse;

/// Jobs in the order of `Sched::spread_over_directories`: the next one is for
/// the directory with the fewest under way, and among those for the one with
/// the most left. Those for one directory stay in order if all are there from
/// the beginning, and mostly if others come.
pub(crate) struct Spreading<T> {
    queue: FileQueue,
    /// Those that wait, by their numbers.
    jobs: Vec<Option<T>>,
    /// The numbers of jobs that are done, for others that come.
    free: Vec<usize>,
}

impl<T> Spreading<T> {
    /// Each of `jobs` changes the directory of its `destination`.
    pub(crate) fn new(jobs: Vec<T>, destination: impl Fn(&T) -> &[u8]) -> Self {
        let mut queue = FileQueue {
            in_order: Some(0),
            ..FileQueue::default()
        };
        queue.spread = Some(Spread::without_limit());
        let mut spreading = Self {
            queue,
            // A plan can be large. This leaves the jobs where they are.
            jobs: jobs.into_iter().map(Some).collect(),
            free: Vec::new(),
        };
        for number in 0..spreading.jobs.len() {
            let job = spreading.jobs[number].as_ref().expect("it waits");
            spreading.queue.add(number, destination(job));
        }
        spreading
    }

    pub(crate) fn push(&mut self, job: T, destination: impl Fn(&T) -> &[u8]) {
        let number = self.free.pop().unwrap_or(self.jobs.len());
        self.queue.add(number, destination(&job));
        match self.jobs.get_mut(number) {
            Some(place) => *place = Some(job),
            None => self.jobs.push(Some(job)),
        }
    }

    /// Begin the next job. Its number is for `done`.
    pub(crate) fn next(&mut self) -> Option<(usize, T)> {
        let (_, Reverse(order)) = self.queue.pop()?;
        let number = order.index();
        self.queue.enter(number, 0);
        Some((number, self.jobs[number].take()?))
    }

    /// A job that was begun has ended.
    pub(crate) fn done(&mut self, number: usize) {
        self.queue.leave(number, None);
        self.free.push(number);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

impl FileQueue {
    /// Add a file whose size does not matter.
    fn add(&mut self, index: usize, destination: &[u8]) {
        self.register(index, destination);
        self.push((0, Reverse(FileOrder::new(index))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The directories of the jobs that begin, as many as `room` at a time.
    fn begun(files: &[(&str, usize)], room: usize) -> Vec<String> {
        let all = files.iter().flat_map(|(directory, count)| {
            (0..*count).map(move |index| format!("{directory}/{index}"))
        });
        let mut jobs = Spreading::new(all.collect(), |path: &String| path.as_bytes());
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
        fn path<'a>(job: &'a &'static str) -> &'a [u8] {
            job.as_bytes()
        }
        let mut jobs = Spreading::new(vec!["a/1", "a/2"], path);
        let (first, job) = jobs.next().unwrap();
        assert_eq!(job, "a/1");
        jobs.push("b/1", path);
        assert_eq!(jobs.next().unwrap().1, "b/1");
        jobs.done(first);
        // It gets the number that is free now.
        jobs.push("b/2", path);
        assert_eq!(jobs.jobs.len(), 3);
        assert_eq!(jobs.next().unwrap().1, "a/2");
        assert_eq!(jobs.next().unwrap().1, "b/2");
        assert!(jobs.next().is_none() && jobs.is_empty());
    }
}
