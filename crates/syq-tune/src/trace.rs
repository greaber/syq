//! Record observations for startup inference and decisions for diagnosis.
use super::*;
use crate::history::Verdict;
use serde_json::{json, Value};

pub struct Trace {
    recorder: Option<history::Recorder>,
    observation: u64,
    sample: u64,
    recent_samples: std::collections::VecDeque<u64>,
    waiting: Option<&'static str>,
    last_work_check: Option<(u64, crate::TuningWork)>,
}

impl Trace {
    pub fn new(recorder: Option<history::Recorder>, policy: &Policy, interval: Duration) -> Self {
        let trace = Self {
            recorder,
            observation: 0,
            sample: 0,
            recent_samples: Default::default(),
            waiting: None,
            last_work_check: None,
        };
        trace.event("policy_start",json!({"policy_version":POLICY_VERSION,"policy":snapshot(policy),
            "sample_ms":interval.as_millis(),"discarded_intervals_after_reset":usize::from(!policy.wall_clock),"stable_within":(!policy.wall_clock).then_some(STABLE_WITHIN),
            "maximum_samples":(!policy.wall_clock).then_some(MAX_SAMPLES),"near_best_tolerance":NEAR_BEST_TOLERANCE,
            "step":STEP,"startup_step":STARTUP_STEP,"file_credit":FILE_CREDIT,"probe_every":PROBE_EVERY,
            "probe_backoff_max":PROBE_BACKOFF_MAX,"evidence_max_age":EVIDENCE_MAX_AGE,
            "clock_unit":if policy.wall_clock {"elapsed_sample_intervals"} else {"accepted_measurements"},
            "upward_max_wait_ms":policy.wall_clock.then_some(interval.as_millis()*policy.upward_max_backoff_ticks() as u128),
            "downward_max_wait_ms":policy.wall_clock.then_some(interval.as_millis()*DOWNWARD_BACKOFF_MAX as u128),"observation_ms":policy.wall_clock.then_some(interval.as_millis().min(500)),
            "collapse_fraction":0.5,"collapse_samples":2}));
        trace
    }

    pub fn event(&self, kind: &str, data: Value) {
        if let Some(recorder) = &self.recorder {
            recorder.event(kind, data);
        }
    }

    pub fn recording(&self) -> bool {
        self.recorder.is_some()
    }

    pub(super) fn observation(
        &mut self,
        mut data: Value,
        score: Option<&evidence::Score>,
        base: Option<f64>,
        congestion: Option<&CongestionSignal>,
    ) {
        self.observation += 1;
        data["observation"] = json!(self.observation);
        let active = data["active"].clone();
        self.event("observation", data);
        if let Some(score) = score {
            let mut payload = json!({"score":score,"ending_observation":self.observation,"active":active,"baseline":base});
            if let Some(congestion) = congestion {
                payload["congestion"] = json!(congestion);
            }
            self.event("sequential_evidence", payload);
        }
    }

    /// The score of the active count from its first files, and what becomes of
    /// the count. A score that is far too low says that storage changed, but not
    /// how fast the count is.
    pub(super) fn first_files(&mut self, policy: &Policy, score: &first_files::Delivered) {
        let verdict = if !policy.keeps(score.rate) {
            Verdict::GivenUp
        } else if policy.came_down() {
            Verdict::CameDown
        } else {
            Verdict::Stayed
        };
        self.score(policy.active(), score, !policy.doubts(score), verdict);
    }

    /// The same for the count before a larger start.
    pub(super) fn first_files_before(&mut self, active: usize, score: &first_files::Delivered) {
        self.score(active, score, true, Verdict::Stayed);
    }

    fn score(
        &mut self,
        active: usize,
        score: &first_files::Delivered,
        usable: bool,
        verdict: Verdict,
    ) {
        self.observation += 1;
        self.event(
            "observation",
            json!({"observation":self.observation,"active":active,"seconds":score.seconds,
            "bytes":score.bytes,"files":score.files,"rate":score.rate,
            "usable":usable,"verdict":verdict.name(),"disposition":"first_files"}),
        );
    }

    // Keep the observed counters, elapsed time, policy and gate at the call site.
    #[allow(clippy::too_many_arguments)]
    pub fn sample(
        &mut self,
        last: (u64, u64),
        now: (u64, u64),
        seconds: f64,
        policy: &Policy,
        gate: &Gate,
        disposition: &str,
        score: Option<f64>,
    ) {
        if self.recorder.is_none() {
            return;
        }
        self.sample += 1;
        if self.recent_samples.len() == 2 {
            self.recent_samples.pop_front();
        }
        self.recent_samples.push_back(self.sample);
        let (ready, warming, failed) = gate.counts();
        self.event("sample",json!({"sample":self.sample,"seconds":seconds,
            "bytes":now.0.checked_sub(last.0),"files":now.1.checked_sub(last.1),
            "cumulative_bytes":now.0,"cumulative_files":now.1,
            "rate":activity_rate(last,now,seconds),"score":score,"disposition":disposition,
            "active":policy.active(),"requested":policy.n,"ready":ready,"warming":warming,"failed":failed,
            "last_work_check":self.last_work_check}));
    }

    pub fn enough_work(
        &mut self,
        sched: &dyn WorkSource,
        workers: usize,
        rate: Option<f64>,
        sample: Duration,
    ) -> bool {
        self.enough_work_for(
            sched,
            workers,
            required_remaining_activity(rate, workers, sample),
        )
    }

    pub(super) fn enough_work_for(
        &mut self,
        sched: &dyn WorkSource,
        workers: usize,
        required: u64,
    ) -> bool {
        if self.recorder.is_none() {
            return sched.work_left_for(workers, required, FILE_CREDIT);
        }
        let evidence = sched.tuning_work(workers, required, FILE_CREDIT);
        self.last_work_check = Some((self.observation, evidence));
        evidence.sufficient
    }

    pub fn observe(&mut self, policy: &mut Policy, score: f64, trigger: &str) {
        self.observe_with_congestion(policy, score, None, trigger);
    }

    pub fn observe_with_congestion(
        &mut self,
        policy: &mut Policy,
        score: f64,
        congestion: Option<CongestionSignal>,
        trigger: &str,
    ) {
        let before = self.recorder.as_ref().map(|_| snapshot(policy));
        let baseline_congestion = policy.probe_base_congestion();
        let old_n = policy.n;
        let comparisons = policy.comparisons;
        let fails = policy.fails;
        policy.observe_with_congestion(score, congestion);
        let rejection = policy.last_congestion_rejection();
        let reason = if comparisons != policy.comparisons {
            if rejection.is_some() {
                "probe_rejected_congestion"
            } else if policy.fails != fails
                && policy.fails.iter().sum::<u32>() > fails.iter().sum::<u32>()
            {
                if policy.n == old_n {
                    "probe_inconclusive"
                } else {
                    "probe_rejected"
                }
            } else {
                "probe_accepted"
            }
        } else if old_n != policy.n {
            "probe_proposed"
        } else {
            "hold"
        };
        self.waiting = None;
        let observed = matches!(trigger, "sequential_evidence" | "first_files");
        let mut payload = json!({
            "reason":reason,"trigger":trigger,"score":score,
            "ending_observation":observed.then_some(self.observation),
            "sample_ids":if observed { Vec::new() } else {self.recent_samples.iter().copied().collect::<Vec<_>>()},
            "before":before,"after":snapshot(policy),
            "active":policy.active(),"requested":policy.n
        });
        if let Some(congestion) = congestion {
            payload["congestion"] = json!(congestion);
        }
        if let Some(baseline) = policy
            .last_congestion_rejection
            .map(|(signal, _)| signal)
            .or(baseline_congestion)
        {
            payload["baseline_congestion"] = json!(baseline);
        }
        if let Some(rejection) = rejection {
            payload["congestion_triggers"] = json!(rejection.triggers());
        }
        self.event("decision", payload);
    }

    /// `Policy::check_remembered`, with a record of what it decided.
    pub(super) fn check_remembered(
        &mut self,
        policy: &mut Policy,
        score: f64,
        speed: history::Speed,
    ) -> Option<f64> {
        let rate = policy.check_remembered(score, speed);
        if rate.is_none() {
            let reason = if policy.n == policy.active() {
                "remembered_count_doubted"
            } else {
                "remembered_count_dropped"
            };
            self.waiting = None;
            self.event(
                "decision",
                json!({"reason":reason,"score":score,"ending_observation":self.observation,
                "after":snapshot(policy),"active":policy.active(),"requested":policy.n}),
            );
        }
        rate
    }

    pub fn refresh_baseline_with_congestion(
        &mut self,
        policy: &mut Policy,
        score: f64,
        congestion: Option<CongestionSignal>,
    ) {
        let before = self.recorder.as_ref().map(|_| snapshot(policy));
        policy.refresh_warming_baseline_with_congestion(score, congestion);
        let mut payload = json!({"score":score,"ending_observation":self.observation,
            "before":before,"after":snapshot(policy),"active":policy.active(),"requested":policy.n});
        if let Some(congestion) = congestion {
            payload["congestion"] = json!(congestion);
        }
        self.event("baseline_refreshed", payload);
    }

    pub fn waiting(&mut self, reason: &'static str, policy: &Policy) {
        if self.waiting == Some(reason) {
            return;
        }
        self.waiting = Some(reason);
        self.event(
            "waiting",
            json!({"reason":reason,"active":policy.active(),"requested":policy.n,"last_work_check":self.last_work_check}),
        );
    }

    pub fn cancel(
        &mut self,
        policy: &mut Policy,
        reason: &str,
        rate: Option<f64>,
        sample: Duration,
    ) {
        let required = required_remaining_activity(rate, policy.n, sample);
        self.cancel_with_minimum(policy, reason, rate, required);
    }

    pub(super) fn cancel_with_minimum(
        &mut self,
        policy: &mut Policy,
        reason: &str,
        rate: Option<f64>,
        required: u64,
    ) {
        let before = self.recorder.as_ref().map(|_| snapshot(policy));
        policy.cancel_unapplied();
        self.waiting = None;
        self.event(
            "decision",
            json!({"reason":reason,"before":before,"after":snapshot(policy),
            "active":policy.active(),"requested":policy.n,"observed_rate":rate,
            "minimum_remaining_activity":required,"last_work_check":self.last_work_check}),
        );
    }

    pub fn transition(&mut self, policy: &Policy, reason: &str) {
        self.waiting = None;
        self.recent_samples.clear();
        self.last_work_check = None;
        self.event("transition",json!({"reason":reason,"active":policy.active(),"requested":policy.n,"policy":snapshot(policy)}));
    }

    pub fn end(&self, policy: &Policy, aborted: bool) {
        self.event("policy_end",json!({"active":policy.active(),"requested":policy.n,
            "last_accepted":policy.settled(),"completed_comparison":policy.measured(),
            "pending_comparison":matches!(policy.state,State::Explore{..}),"aborted":aborted,"policy":snapshot(policy)}));
    }
}

fn snapshot(policy: &Policy) -> Value {
    json!({"requested":policy.n,"active":policy.active,"min":policy.min,"max":(policy.max != usize::MAX).then_some(policy.max),
        "startup_doubling":policy.startup_doubling,"state":policy.state,"points":policy.points,"clock":policy.tick,"wall_clock":policy.wall_clock,
        "comparisons":policy.comparisons,"failed_probes":policy.fails,"next_probe":policy.due,
        "recent_best":policy.recent_best(),"historical_near_best_floor":policy.recent_best()*(1.0-NEAR_BEST_TOLERANCE)})
}
