//! How far a copy that plans as it lists has come: the source key up to
//! which every job has finished, which a rerun starts its listing after.
//!
//! Jobs are planned in key order and finish in any order. The watermark is
//! the key of the last job before the first that has not finished well: one
//! still waiting or copying, one that failed, or one a cancelled copy never
//! began. A job that fails therefore holds the watermark before its key for
//! the rest of the run. A key that is not copied (one the ignore rules leave
//! out, a directory marker still waiting to learn whether its directory is
//! empty) is no job, and the watermark passes it only with the next job
//! that finishes.
//!
//! Only a copy that was interrupted leaves its watermark: one that is
//! cancelled, or whose listing fails. A copy whose listing ran to its end
//! forgets it, even when objects failed, and the next run looks at every
//! key again. Otherwise an object that fails in every run would keep every
//! change before it from ever being copied.
//!
//! Only the jobs that have not finished are kept, each with the mark of the
//! job planned before it, so the memory this takes is bounded by the jobs
//! queued and in flight however many the copy has finished.
//!
//! A mark carries what the plan had decided where it stands, so that a
//! rerun decides about the later keys as a copy that was never interrupted
//! would: the paths that later keys may collide with, and the path that a
//! later directory marker is judged against.
use super::super::checkpoint::Watermark;
use super::Claims;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often the watermark is saved while the copy runs. A copy that is
/// killed between two saves copies or compares a second's jobs again.
const SAVE_INTERVAL: Duration = Duration::from_secs(1);

/// A planned job's place in the plan.
pub(super) struct Mark {
    /// The job's source key.
    pub key: String,
    /// The plan's claims once it had claimed this key.
    pub claims: Claims,
    /// The job's path beneath its selector's.
    pub planned: String,
}

/// What a watermark saves of a [`Mark`] beside its key.
#[derive(Serialize, Deserialize)]
struct Context {
    planned: String,
    /// Each claimed path, with whether it is a directory.
    claims: Vec<(String, bool)>,
    beneath: bool,
}

impl Mark {
    fn watermark(&self) -> Watermark {
        let context = Context {
            planned: self.planned.clone(),
            claims: self.claims.claimed.clone(),
            beneath: self.claims.beneath,
        };
        Watermark {
            key: self.key.clone(),
            // A map of strings and booleans always serializes.
            context: serde_json::to_string(&context).unwrap_or_default(),
        }
    }

    /// The mark a watermark saved, when this build reads it.
    pub(super) fn restore(watermark: Watermark) -> Option<Self> {
        let context: Context = serde_json::from_str(&watermark.context).ok()?;
        Some(Self {
            key: watermark.key,
            claims: Claims {
                claimed: context.claims,
                beneath: context.beneath,
            },
            planned: context.planned,
        })
    }
}

#[derive(Default)]
struct State {
    /// The number of jobs planned so far, which numbers the next.
    planned: u64,
    /// The mark of the job planned last.
    last: Option<Arc<Mark>>,
    /// The jobs that have not finished well, each with the mark of the job
    /// planned before it. None is kept after the first that failed.
    waiting: BTreeMap<u64, Option<Arc<Mark>>>,
    /// The first job that failed.
    failed: Option<u64>,
    /// The number of jobs before the watermark that was saved last.
    saved: u64,
    saved_at: Option<Instant>,
}

impl State {
    /// The jobs from the first that have all finished well, and the mark of
    /// the last of them.
    fn reached(&self) -> (u64, Option<&Arc<Mark>>) {
        match self.waiting.first_key_value() {
            Some((job, before)) => (*job, before.as_ref()),
            None => (self.planned, self.last.as_ref()),
        }
    }
}

/// The jobs of one copy, in the order they were planned.
#[derive(Default)]
pub(super) struct Frontier(Mutex<State>);

impl Frontier {
    /// A job was planned, after every job planned before. Returns the
    /// number to settle it by, unless an earlier job has failed: the
    /// watermark cannot pass that one, so later jobs are not followed.
    pub(super) fn plan(&self, mark: Arc<Mark>) -> Option<u64> {
        let mut state = self.0.lock().unwrap();
        let job = state.planned;
        state.planned += 1;
        let before = state.last.replace(mark);
        if state.failed.is_some() {
            return None;
        }
        state.waiting.insert(job, before);
        Some(job)
    }

    /// A job ended: copied, found unchanged or left as the policy says
    /// (`succeeded`), or failed. Saves the watermark with `save` when it
    /// has moved and was not saved a moment ago.
    pub(super) fn settle(&self, job: u64, succeeded: bool, save: impl FnOnce(&Watermark) -> bool) {
        let mut state = self.0.lock().unwrap();
        if succeeded {
            state.waiting.remove(&job);
        } else if state.failed.is_none_or(|failed| job < failed) {
            // The watermark stays before this job: forget those after it.
            state.failed = Some(job);
            state.waiting.split_off(&(job + 1));
        }
        if state
            .saved_at
            .is_none_or(|saved| saved.elapsed() >= SAVE_INTERVAL)
        {
            state.save(save);
        }
    }

    /// The copy has ended: save the watermark it reached with `save`.
    pub(super) fn finish(&self, save: impl FnOnce(&Watermark) -> bool) {
        self.0.lock().unwrap().save(save);
    }
}

impl State {
    /// Save the watermark if it has moved since it was last saved. The
    /// frontier stays locked throughout, so that an older watermark never
    /// replaces a newer one.
    fn save(&mut self, save: impl FnOnce(&Watermark) -> bool) {
        let (reached, mark) = self.reached();
        // Before the first job finishes, whatever an earlier run saved
        // still stands.
        let Some(mark) = mark.filter(|_| reached > self.saved) else {
            return;
        };
        let watermark = mark.watermark();
        self.saved_at = Some(Instant::now());
        if save(&watermark) {
            self.saved = reached;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frontier, and the keys it saves.
    #[derive(Default)]
    struct Followed {
        frontier: Frontier,
        saved: Mutex<Vec<String>>,
    }

    impl Followed {
        fn plan(&self, key: &str) -> Option<u64> {
            self.frontier.plan(Arc::new(Mark {
                key: key.into(),
                claims: Claims::default(),
                planned: key.into(),
            }))
        }

        fn save(&self) -> impl FnOnce(&Watermark) -> bool + '_ {
            |watermark| {
                self.saved.lock().unwrap().push(watermark.key.clone());
                true
            }
        }

        fn settle(&self, job: u64, succeeded: bool) {
            self.frontier.settle(job, succeeded, self.save());
        }

        fn finish(&self) -> Vec<String> {
            self.frontier.finish(self.save());
            self.saved.lock().unwrap().clone()
        }

        /// The watermark the frontier would save now.
        fn reached(&self) -> Option<String> {
            let state = self.frontier.0.lock().unwrap();
            state.reached().1.map(|mark| mark.key.clone())
        }

        fn waiting(&self) -> usize {
            self.frontier.0.lock().unwrap().waiting.len()
        }
    }

    #[test]
    fn the_watermark_follows_the_jobs_that_finished_in_a_row() {
        let copy = Followed::default();
        let jobs: Vec<u64> = ["a", "b", "c", "d"]
            .iter()
            .map(|key| copy.plan(key).unwrap())
            .collect();
        assert_eq!(copy.reached(), None);
        // Later jobs that finish first do not move it past one still copying.
        copy.settle(jobs[2], true);
        copy.settle(jobs[1], true);
        assert_eq!(copy.reached(), None);
        copy.settle(jobs[0], true);
        assert_eq!(copy.reached().as_deref(), Some("c"));
        copy.settle(jobs[3], true);
        assert_eq!(copy.reached().as_deref(), Some("d"));
        assert_eq!(copy.finish().last().unwrap(), "d");
    }

    #[test]
    fn a_failed_job_holds_the_watermark_before_its_key() {
        let copy = Followed::default();
        let jobs: Vec<u64> = ["a", "b", "c", "d"]
            .iter()
            .map(|key| copy.plan(key).unwrap())
            .collect();
        copy.settle(jobs[2], false);
        copy.settle(jobs[3], true);
        copy.settle(jobs[0], true);
        assert_eq!(copy.reached().as_deref(), Some("a"));
        copy.settle(jobs[1], true);
        assert_eq!(copy.reached().as_deref(), Some("b"));
        // Jobs planned after a failure are not followed, however they end.
        assert!(copy.plan("e").is_none());
        assert_eq!(copy.finish(), ["a", "b"]);
        // An earlier failure moves the watermark back before it is saved.
        let copy = Followed::default();
        let jobs: Vec<u64> = ["a", "b", "c"]
            .iter()
            .map(|key| copy.plan(key).unwrap())
            .collect();
        copy.settle(jobs[2], false);
        copy.settle(jobs[1], false);
        copy.settle(jobs[0], true);
        assert_eq!(copy.finish(), ["a"]);
    }

    #[test]
    fn a_job_that_never_ends_holds_the_watermark() {
        // A cancelled copy never begins the jobs still queued.
        let copy = Followed::default();
        let first = copy.plan("a").unwrap();
        let _never = copy.plan("b").unwrap();
        let third = copy.plan("c").unwrap();
        copy.settle(third, true);
        copy.settle(first, true);
        assert_eq!(copy.finish(), ["a"]);
    }

    #[test]
    fn nothing_is_saved_before_a_job_finishes_or_when_nothing_moved() {
        let copy = Followed::default();
        let first = copy.plan("a").unwrap();
        assert!(copy.finish().is_empty());
        copy.settle(first, true);
        copy.finish();
        assert_eq!(copy.finish(), ["a"]);
    }

    #[test]
    fn a_watermark_that_could_not_be_saved_is_saved_later() {
        let copy = Followed::default();
        let first = copy.plan("a").unwrap();
        copy.frontier.settle(first, true, |_| false);
        assert_eq!(copy.finish(), ["a"]);
    }

    #[test]
    fn only_unfinished_jobs_are_kept() {
        let copy = Followed::default();
        // One slow job, and a long run of jobs that finish behind it.
        let slow = copy.plan("a").unwrap();
        for index in 0..10_000 {
            let job = copy.plan(&format!("b{index:05}")).unwrap();
            copy.settle(job, true);
        }
        assert_eq!(copy.waiting(), 1);
        assert_eq!(copy.reached(), None);
        copy.settle(slow, true);
        assert_eq!(copy.waiting(), 0);
        assert_eq!(copy.reached().as_deref(), Some("b09999"));
        // And after a failure, only the job that failed.
        let failed = copy.plan("c").unwrap();
        copy.settle(failed, false);
        for index in 0..100 {
            assert!(copy.plan(&format!("d{index}")).is_none());
        }
        assert_eq!(copy.waiting(), 1);
        assert_eq!(copy.reached().as_deref(), Some("b09999"));
    }

    #[test]
    fn a_mark_survives_being_saved() {
        let mut claims = Claims::default();
        claims.claim("root", "a", true).unwrap();
        claims.claim("root", "a/b", false).unwrap();
        let saved = Mark {
            key: "prefix/a/b".into(),
            claims,
            planned: "a/b".into(),
        }
        .watermark();
        assert_eq!(saved.key, "prefix/a/b");
        let restored = Mark::restore(saved).unwrap();
        assert_eq!(restored.planned, "a/b");
        assert_eq!(
            restored.claims.claimed,
            [("a".to_owned(), true), ("a/b".to_owned(), false)]
        );
        assert!(restored.claims.beneath);
        // What another build saved differently is not a mark.
        assert!(Mark::restore(Watermark {
            key: "k".into(),
            context: "{}".into()
        })
        .is_none());
    }
}
