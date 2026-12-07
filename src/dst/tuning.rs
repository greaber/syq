use super::run;
use crate::tune::{Policy, Sampler};

#[test]
fn worker_tuning() {
    run("dst::tuning::worker_tuning", |sim| {
        let ceiling = 4 + sim.rng.below(32) as usize;
        let mut policy = Policy::new(2, 1, ceiling);
        let mut sampler = Sampler::default();
        for step in 0..192 {
            let latency = match step {
                32..64 if sim.rng.below(3) == 0 => 500,
                64..96 => 100 + sim.rng.below(200),
                _ => 5 + sim.rng.below(5),
            };
            sim.advance_to(sim.now + latency);
            let rate = (policy.active() * 4096) as f64 / latency as f64;
            if let Some(score) = sampler.push(rate) {
                sim.event(format_args!("active={} score={score}", policy.active()));
                assert!(score.is_finite() && score >= 0.0);
                let next = policy.observe(score);
                assert!((1..=ceiling).contains(&next));
                if next != policy.active() {
                    policy.activated();
                    sampler.reset();
                }
                assert!((1..=ceiling).contains(&policy.settled()));
                assert!(policy.active() <= policy.peak && policy.peak <= ceiling);
            }
        }
        assert!(policy.measured());
    });
}
