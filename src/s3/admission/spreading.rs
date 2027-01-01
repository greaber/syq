//! The order in which downloads go to the directories of a network filesystem.
//!
//! Changes to one directory are made there one after another, so files for the
//! same one wait for each other. Listings put them side by side.
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

/// So many files are under way for a directory while others can go elsewhere.
/// With more, fewer directories are filled at a time.
const BUSY: usize = 2;

/// Jobs in the order in which they came, except that one is passed while the
/// directory that it puts a file in has `BUSY` under way. If that holds for all,
/// the next one is for the directory with the fewest, and then with the most
/// left. Jobs that put no file in a directory are never passed.
pub(in crate::s3) struct Spreading<T> {
    /// Those that wait, wherever there was room.
    jobs: Vec<Option<T>>,
    room: Vec<usize>,
    /// How many have come.
    came: usize,
    /// Those with files that wait or are under way.
    directories: HashMap<Path, Directory>,
    turns: BTreeMap<Turn, Next>,
}

/// Of a directory.
pub(super) type Path = Arc<[u8]>;

#[derive(Default)]
struct Directory {
    /// When each file that waits came, and where its job is.
    files: VecDeque<(usize, usize)>,
    under_way: usize,
}

/// First by when a job came, and then those of directories that are busy.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum Turn {
    Now(usize),
    /// By the files under way, those that wait, and when the next one came.
    Busy(usize, Reverse<usize>, usize),
}

enum Next {
    /// The next file for this directory.
    File(Path),
    /// The job here, which puts no file in a directory.
    Other(usize),
}

impl Directory {
    fn turn(&self) -> Option<Turn> {
        let &(came, _) = self.files.front()?;
        Some(match self.under_way {
            0..BUSY => Turn::Now(came),
            under_way => Turn::Busy(under_way, Reverse(self.files.len()), came),
        })
    }
}

impl<T> Spreading<T> {
    /// `destination` is that of the file a job puts in a directory, if it does.
    pub(super) fn new(jobs: Vec<T>, destination: impl Fn(&T) -> Option<&str>) -> Self {
        let mut spreading = Self {
            // A plan can be large. This leaves the jobs where they are.
            jobs: jobs.into_iter().map(Some).collect(),
            room: Vec::new(),
            came: 0,
            directories: HashMap::new(),
            turns: BTreeMap::new(),
        };
        for at in 0..spreading.jobs.len() {
            let job = spreading.jobs[at].take().expect("it waits");
            spreading.add(at, job, &destination);
        }
        spreading
    }

    pub(super) fn push(&mut self, job: T, destination: impl Fn(&T) -> Option<&str>) {
        let at = self.room.pop().unwrap_or_else(|| {
            self.jobs.push(None);
            self.jobs.len() - 1
        });
        self.add(at, job, &destination);
    }

    fn add(&mut self, at: usize, job: T, destination: &impl Fn(&T) -> Option<&str>) {
        let came = self.came;
        self.came += 1;
        if let Some(file) = destination(&job) {
            let directory = file.rsplit_once('/').map_or("", |(directory, _)| directory);
            let path = match self.directories.get_key_value(directory.as_bytes()) {
                Some((path, _)) => path.clone(),
                None => directory.as_bytes().into(),
            };
            self.change(&path, |directory| directory.files.push_back((came, at)));
        } else {
            self.turns.insert(Turn::Now(came), Next::Other(at));
        }
        self.jobs[at] = Some(job);
    }

    /// Begin the next job. `done` is to be told of a file's directory.
    pub(super) fn next(&mut self) -> Option<(Option<Path>, T)> {
        let (_, next) = self.turns.first_key_value()?;
        let (path, at) = match next {
            Next::File(path) => {
                let path = path.clone();
                let file = self.change(&path, |directory| {
                    directory.under_way += 1;
                    directory.files.pop_front()
                });
                (Some(path), file.expect("it has a turn").1)
            }
            &Next::Other(at) => {
                self.turns.pop_first();
                (None, at)
            }
        };
        self.room.push(at);
        Some((path, self.jobs[at].take().expect("it waits")))
    }

    /// A job for a file in the directory `path` has ended.
    pub(super) fn done(&mut self, path: &Path) {
        self.change(path, |directory| directory.under_way -= 1);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.turns.is_empty()
    }

    fn change<R>(&mut self, path: &Path, change: impl FnOnce(&mut Directory) -> R) -> R {
        let directory = self.directories.entry(path.clone()).or_default();
        let before = directory.turn();
        let result = change(directory);
        let after = directory.turn();
        if directory.under_way == 0 && after.is_none() {
            self.directories.remove(path);
        }
        // Usually the next file is still the same one.
        if before != after {
            if let Some(before) = before {
                self.turns.remove(&before);
            }
            if let Some(after) = after {
                self.turns.insert(after, Next::File(path.clone()));
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// None for a directory itself.
    fn file<'a>(job: &'a &'static str) -> Option<&'a str> {
        (!job.ends_with('/')).then_some(job)
    }

    /// The order in which up to `count` jobs begin if none ends.
    fn begin(jobs: &mut Spreading<&'static str>, count: usize) -> Vec<&'static str> {
        let begun = std::iter::from_fn(|| jobs.next()).take(count);
        begun.map(|(_, job)| job).collect()
    }

    /// The order in which jobs begin one after another.
    fn alone(plan: &[&'static str]) -> Vec<&'static str> {
        let mut jobs = Spreading::new(plan.to_vec(), file);
        let mut order = Vec::new();
        while let Some((path, job)) = jobs.next() {
            order.push(job);
            path.iter().for_each(|path| jobs.done(path));
        }
        assert!(jobs.is_empty() && jobs.directories.is_empty());
        order
    }

    #[test]
    fn one_job_after_another_goes_exactly_by_the_plan() {
        for plan in [
            &["one", "sub/", "sub/file", "two"][..],
            &["a/1", "b/1", "b/", "a/2"],
            &[
                "a/", "a/1", "a/2", "a/3", "a/b/", "a/b/1", "a/3x", "c", "a/4",
            ],
        ] {
            assert_eq!(alone(plan), plan);
        }
    }

    #[test]
    fn a_file_is_passed_only_while_its_directory_has_two_under_way() {
        let plan = vec!["a/1", "a/2", "a/3", "a/4", "b/1", "a/5", "c", "b/2", "b/3"];
        let mut jobs = Spreading::new(plan, file);
        let (first, job) = jobs.next().unwrap();
        assert_eq!(job, "a/1");
        assert_eq!(begin(&mut jobs, 3), ["a/2", "b/1", "c"]);
        jobs.done(&first.unwrap());
        assert_eq!(begin(&mut jobs, 2), ["a/3", "b/2"]);
        // All that are left have two under way. The most are left here.
        assert_eq!(begin(&mut jobs, 9), ["a/4", "b/3", "a/5"]);
    }

    #[test]
    fn no_job_goes_before_a_directory_that_came_before_it() {
        let plan = vec!["a/1", "a/2", "a/3", "b/", "b/1", "A/", "c/1"];
        let mut jobs = Spreading::new(plan, file);
        let order = ["a/1", "a/2", "b/", "b/1", "A/", "c/1", "a/3"];
        assert_eq!(begin(&mut jobs, 9), order);
    }

    #[test]
    fn jobs_that_come_later_do_not_go_before_others_of_their_directory() {
        let mut jobs = Spreading::new(vec!["a/1", "a/2", "a/3"], file);
        for job in ["a/4", "b/1", "a/5", "a/6"] {
            let (path, _) = jobs.next().unwrap();
            jobs.push(job, file);
            jobs.done(&path.unwrap());
        }
        assert_eq!(begin(&mut jobs, 9), ["b/1", "a/5", "a/6"]);
        // Each took the room of one that had begun.
        assert_eq!(jobs.jobs.len(), 3);
        assert!(jobs.is_empty());
    }
}
