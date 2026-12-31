//! Jobs of a copy that has no `Sched`, spread over the directories they change.

use super::{FileOrder, FileQueue, Spread};
use std::cmp::Reverse;
use std::collections::VecDeque;

/// Jobs in their order, except that those for a directory wait while it has
/// several under way already and there are others to go to
/// (`Spread::in_order`). Jobs that are for no file in a directory never wait:
/// each goes before all that came after it.
pub(crate) struct Spreading<T> {
    queue: FileQueue,
    /// Those that wait, by their numbers, and as how many they came.
    jobs: Vec<Option<T>>,
    came: Vec<usize>,
    all: usize,
    /// The numbers of jobs that are for no file in a directory.
    others: VecDeque<usize>,
    /// The numbers of jobs that are done, for others that come.
    free: Vec<usize>,
}

impl<T> Spreading<T> {
    /// Each of `jobs` changes the directory of its `destination`, if it has one.
    pub(crate) fn new(jobs: Vec<T>, destination: impl Fn(&T) -> Option<&[u8]>) -> Self {
        let mut queue = FileQueue {
            in_order: Some(0),
            ..FileQueue::default()
        };
        queue.spread = Some(Spread::in_order());
        let mut spreading = Self {
            queue,
            // A plan can be large. This leaves the jobs where they are.
            jobs: jobs.into_iter().map(Some).collect(),
            came: Vec::new(),
            all: 0,
            others: VecDeque::new(),
            free: Vec::new(),
        };
        for number in 0..spreading.jobs.len() {
            let job = spreading.jobs[number].take().expect("it waits");
            spreading.add(number, job, &destination);
        }
        spreading
    }

    pub(crate) fn push(&mut self, job: T, destination: impl Fn(&T) -> Option<&[u8]>) {
        let number = self.free.pop().unwrap_or(self.jobs.len());
        if number == self.jobs.len() {
            self.jobs.push(None);
        }
        self.add(number, job, &destination);
    }

    fn add(&mut self, number: usize, job: T, destination: &impl Fn(&T) -> Option<&[u8]>) {
        self.came.resize(self.came.len().max(number + 1), 0);
        self.came[number] = self.all;
        self.all += 1;
        match destination(&job) {
            Some(destination) => self.queue.add(number, destination),
            None => self.others.push_back(number),
        }
        self.jobs[number] = Some(job);
    }

    /// Begin the next job. Its number is for `done`.
    pub(crate) fn next(&mut self) -> Option<(usize, T)> {
        let file = self.queue.first();
        let other = self.others.front().copied();
        let number = match (file, other) {
            (Some(file), Some(other)) if self.came[file] < self.came[other] => file,
            (_, Some(other)) => other,
            (file, None) => file?,
        };
        if file == Some(number) {
            self.queue.pop();
            self.queue.enter(number, 0);
        } else {
            self.others.pop_front();
        }
        Some((number, self.jobs[number].take()?))
    }

    /// A job that was begun has ended.
    pub(crate) fn done(&mut self, number: usize) {
        self.queue.leave(number, None);
        self.free.push(number);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty() && self.others.is_empty()
    }
}

impl FileQueue {
    /// Add a file whose size does not matter.
    fn add(&mut self, index: usize, destination: &[u8]) {
        self.register(index, destination);
        self.push((0, Reverse(FileOrder::new(index))));
    }

    /// The file that `pop` gives next.
    fn first(&self) -> Option<usize> {
        Some(self.groups[self.next_group()?].peek()?.idx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// None for a directory itself.
    fn file<'a>(job: &'a &'static str) -> Option<&'a [u8]> {
        (!job.ends_with('/')).then_some(job.as_bytes())
    }

    /// The order in which `count` jobs begin if none ends.
    fn begin(jobs: &mut Spreading<&'static str>, count: usize) -> Vec<&'static str> {
        let begun = std::iter::from_fn(|| jobs.next()).take(count);
        begun.map(|(_, job)| job).collect()
    }

    #[test]
    fn a_directory_has_only_so_many_jobs_while_there_are_others() {
        let all = [("a", 20), ("b", 3), ("c", 20)];
        let all = all.iter().flat_map(|(directory, count)| {
            (0..*count).map(move |index| format!("{directory}/{index}"))
        });
        let mut jobs = Spreading::new(all.collect(), |job: &String| Some(job.as_bytes()));
        let next = |jobs: &mut Spreading<String>, count: usize| {
            let begun = std::iter::from_fn(|| jobs.next()).take(count);
            let (numbers, mut paths): (Vec<_>, Vec<_>) = begun.unzip();
            paths.sort();
            (numbers, paths.join(" "))
        };
        let (first, paths) = next(&mut jobs, 2 * Spread::BUSY + 3);
        assert_eq!(paths, "a/0 a/1 a/2 a/3 b/0 b/1 b/2 c/0 c/1 c/2 c/3");
        // Then they go to where the fewest are, and the most are left.
        let (more, paths) = next(&mut jobs, 4);
        assert_eq!(paths, "a/4 a/5 c/4 c/5");
        // The first directory has room again.
        first[..Spread::BUSY]
            .iter()
            .for_each(|&number| jobs.done(number));
        assert_eq!(next(&mut jobs, 2).1, "a/6 a/7");
        drop(more);
    }

    #[test]
    fn no_job_goes_before_a_directory_that_came_before_it() {
        let plan = ["a/", "a/1", "a/b/", "a/b/1", "a/2", "c/", "c/1", "d/"];
        let mut jobs = Spreading::new(plan.to_vec(), file);
        assert_eq!(begin(&mut jobs, 3), ["a/", "a/1", "a/b/"]);
        // This one is for a directory that is begun, but another came first.
        assert_eq!(begin(&mut jobs, 9), ["a/2", "a/b/1", "c/", "c/1", "d/"]);
        assert!(jobs.is_empty());
    }

    #[test]
    fn no_job_that_comes_later_goes_before_a_directory_either() {
        let mut jobs = Spreading::new(vec!["a/1", "a/2"], file);
        let (first, job) = jobs.next().unwrap();
        assert_eq!(job, "a/1");
        jobs.push("b/", file);
        jobs.done(first);
        // This gets the number that is free now, and so the first place in its
        // directory, but does not pass the other one.
        jobs.push("a/3", file);
        assert_eq!(jobs.jobs.len(), 3);
        jobs.push("b/1", file);
        assert_eq!(begin(&mut jobs, 9), ["b/", "a/3", "a/2", "b/1"]);
        assert!(jobs.next().is_none() && jobs.is_empty());
    }
}
