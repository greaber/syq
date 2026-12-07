use super::{run, Events, Sim};
use crate::sched::{tests::test_job, Item, RangeWork, Sched};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Queued,
    Probing,
    Ranges,
    Publishing,
    Done,
    Failed,
}

struct Job {
    phase: Phase,
    // Track each simulated byte, independent of how Sched splits the work.
    written: Vec<bool>,
}

fn copy(sim: &mut Sim, cancel: bool) {
    let sched = Sched::new(1, 4);
    let workers = 1 + sim.rng.below(8) as usize;
    let count = 12 + sim.rng.below(20) as usize;
    let mut jobs = Vec::new();
    for idx in 0..count {
        let path = format!("dir{}/dir{}/{idx}", sim.rng.below(3), sim.rng.below(3));
        let size = if idx + 1 == count {
            0
        } else {
            1 + sim.rng.below(30)
        };
        assert_eq!(sched.push_file(test_job(path.as_bytes(), size)), idx);
        jobs.push(Job {
            phase: Phase::Queued,
            written: vec![false; size as usize],
        });
    }
    sched.scan_done();
    let fail = sim.rng.below((count - 1) as u64) as usize;
    let retry = (fail + 1) % (count - 1);
    let mut retried = false;
    let cut = 2 + sim.rng.below(8);
    let mut busy = Events::new();
    sim.event(format_args!(
        "start jobs={count} workers={workers} fail={fail} retry={retry} cancel={cancel} cut={cut}"
    ));
    // Even splitting every byte into its own range takes fewer transitions.
    for step in 0..count as u64 * 40 {
        while busy.len() < workers {
            let Some(item) = sched.try_next() else { break };
            match &item {
                Item::File(i) => {
                    let largest = jobs
                        .iter()
                        .filter(|j| j.phase == Phase::Queued)
                        .map(|j| j.written.len())
                        .max();
                    sim.event(format_args!("claim file {i}"));
                    assert_eq!(jobs[*i].phase, Phase::Queued);
                    assert_eq!(Some(jobs[*i].written.len()), largest);
                    jobs[*i].phase = Phase::Probing;
                }
                Item::Range(h) => {
                    let r = h.lock().unwrap();
                    sim.event(format_args!("claim {} {}..{}", r.idx, r.pos, r.end));
                    assert_eq!(jobs[r.idx].phase, Phase::Ranges);
                }
                Item::Finish { idx, .. } => assert_eq!(jobs[*idx].phase, Phase::Publishing),
                Item::Patch(_) => panic!("unexpected patch"),
                Item::Exit => {
                    assert_eq!(busy.len(), 0, "workers still own unfinished jobs");
                    assert!(sched.finished() && retried && !cancel);
                    for (i, job) in jobs.iter().enumerate() {
                        assert_eq!(
                            job.phase,
                            if i == fail {
                                Phase::Failed
                            } else {
                                Phase::Done
                            }
                        );
                        assert_eq!(sched.is_failed(i), i == fail);
                    }
                    return;
                }
            }
            let delay = if sim.rng.below(6) == 0 {
                100
            } else {
                1 + sim.rng.below(8)
            };
            busy.push(sim.now + delay, item);
        }
        let queued = jobs.iter().filter(|j| j.phase == Phase::Queued).count();
        let work = sched.tuning_work(workers, 0, 0);
        assert_eq!(work.queued_files, queued);
        let remaining: usize = jobs
            .iter()
            .map(|j| match j.phase {
                Phase::Queued => j.written.len(),
                Phase::Ranges => j.written.iter().filter(|&&b| !b).count(),
                _ => 0,
            })
            .sum();
        assert_eq!(work.remaining_bytes, remaining as u64);
        if cancel && step == cut {
            sim.event("abort with work outstanding");
            sched.abort();
            for i in 0..jobs.len() {
                assert!(matches!(sched.range_work(i, Some(1)), RangeWork::Cancelled));
            }
            for _ in 0..workers {
                assert!(matches!(sched.try_next(), Some(Item::Exit)));
            }
            return;
        }
        let (at, item) = busy
            .pop()
            .expect("unfinished scheduler has no runnable work");
        sim.advance_to(at);
        match item {
            Item::File(i) if i == fail => {
                sim.event(format_args!("permanent failure {i}"));
                assert!(sched.fail_file(i));
                assert!(sched.ranges_ready(i, vec![]).is_none());
                jobs[i].phase = Phase::Failed;
            }
            Item::File(i) => {
                sim.event(format_args!("probe {i}"));
                let size = jobs[i].written.len() as u64;
                if size == 0 {
                    assert!(sched.ranges_ready(i, vec![]).is_none());
                    jobs[i].phase = Phase::Publishing;
                    sched.requeue_finish(i, false);
                    continue;
                }
                let cut = 1 + sim.rng.below(size);
                let mut ranges = vec![(0, cut)];
                if cut < size {
                    ranges.push((cut, size));
                }
                let h = sched.ranges_ready(i, ranges).unwrap();
                jobs[i].phase = Phase::Ranges;
                busy.push(sim.now + 1 + sim.rng.below(16), Item::Range(h));
            }
            Item::Range(h) => {
                let (i, start, end) = {
                    let r = h.lock().unwrap();
                    (r.idx, r.pos, r.end)
                };
                if i == retry && !retried {
                    sim.event(format_args!("lost range {i} {start}..{end}"));
                    sched.retry_range(&h, start);
                    retried = true;
                    continue;
                }
                sim.event(format_args!("complete {i} {start}..{end}"));
                assert!(start < end);
                for b in &mut jobs[i].written[start as usize..end as usize] {
                    assert!(!std::mem::replace(b, true), "range completed twice");
                }
                let complete = jobs[i].written.iter().all(|&b| b);
                assert_eq!(sched.range_done(&h), complete);
                if complete {
                    jobs[i].phase = Phase::Publishing;
                    sched.requeue_finish(i, false);
                }
            }
            Item::Finish { idx, .. } => {
                sim.event(format_args!("publish {idx}"));
                assert_eq!(jobs[idx].phase, Phase::Publishing);
                jobs[idx].phase = Phase::Done;
                sched.finish_done();
            }
            Item::Exit | Item::Patch(_) => unreachable!(),
        }
    }
    panic!("scheduler exceeded the step bound");
}

#[test]
fn scheduling_faults() {
    run("dst::scheduler::scheduling_faults", |sim| {
        copy(sim, false);
        copy(sim, true);
    });
}
