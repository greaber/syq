//! Seeded fault simulations. Run `cargo nextest run --locked -p syq --lib dst::`.
//! SYQ_DST_SEED replays one case, SYQ_DST_ITERS extends the default corpus.
use std::{env, fmt::Display, panic::AssertUnwindSafe};

mod scheduler;
mod tuning;

const CORPUS: &[u64] = &[0, 42, 0xdead_beef, u64::MAX];

pub(crate) struct SplitMix64(pub(crate) u64);

impl SplitMix64 {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    pub(crate) fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i as u64 + 1) as usize);
        }
    }
}

/// A small discrete-event queue. Equal deadlines run in insertion order.
pub(crate) struct Events<T>(Vec<(u64, T)>);

impl<T> Events<T> {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn push(&mut self, due: u64, event: T) {
        self.0.push((due, event));
    }

    pub(crate) fn pop(&mut self) -> Option<(u64, T)> {
        let i = self
            .0
            .iter()
            .enumerate()
            .min_by_key(|(_, (due, _))| *due)?
            .0;
        Some(self.0.remove(i))
    }
}

pub(crate) struct Sim {
    pub(crate) rng: SplitMix64,
    pub(crate) now: u64,
    events: Vec<String>,
}

impl Sim {
    pub(crate) fn event(&mut self, action: impl Display) {
        self.events.push(format!("{} {action}", self.now));
    }

    pub(crate) fn advance_to(&mut self, tick: u64) {
        assert!(tick >= self.now, "event scheduled in the past");
        self.now = tick;
    }
}

fn setting(name: &str) -> Option<u64> {
    env::var_os(name).map(|value| {
        value
            .to_str()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("{name} must be a decimal u64, got {value:?}"))
    })
}

pub(crate) fn run(test: &str, scenario: fn(&mut Sim)) {
    let single = setting("SYQ_DST_SEED");
    let count = single.map_or_else(
        || setting("SYQ_DST_ITERS").unwrap_or(CORPUS.len() as u64),
        |_| 1,
    );
    assert!(count > 0, "SYQ_DST_ITERS must run at least one seed");
    let mut more = SplitMix64(0);
    for i in 0..count {
        let seed = single.unwrap_or_else(|| {
            if i < CORPUS.len() as u64 {
                CORPUS[i as usize]
            } else {
                more.next()
            }
        });
        let replay = format!(
            "SYQ_DST_SEED={seed} cargo nextest run --locked -p syq --lib -- --exact {test}"
        );
        let once = || {
            let mut sim = Sim {
                rng: SplitMix64(seed),
                now: 0,
                events: Vec::new(),
            };
            if let Err(failure) = std::panic::catch_unwind(AssertUnwindSafe(|| scenario(&mut sim)))
            {
                let tail = &sim.events[sim.events.len().saturating_sub(12)..];
                eprintln!("Replay: {replay}\nLast events:\n{}", tail.join("\n"));
                std::panic::resume_unwind(failure);
            }
            sim.events
        };
        let first = once();
        let second = once();
        if first != second {
            let i = first
                .iter()
                .zip(&second)
                .take_while(|(a, b)| a == b)
                .count();
            panic!(
                "Replay diverged: {replay}\nPrevious events: {:?}\nEvent {i}: {:?} / {:?}",
                &first[i.saturating_sub(5)..i],
                first.get(i),
                second.get(i)
            );
        }
        if single.is_some() {
            eprintln!(
                "{test} seed={seed} events={} trace={}",
                first.len(),
                blake3::hash(first.join("\n").as_bytes())
            );
        }
    }
}

#[test]
fn splitmix64_reference_stream() {
    let mut rng = SplitMix64(0);
    assert_eq!(rng.next(), 0xe220_a839_7b1d_cdaf);
    assert_eq!(rng.next(), 0x6e78_9e6a_a1b9_65f4);
}
