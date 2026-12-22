use super::driver::run;
use super::*;

fn spec(files: usize) -> Spec {
    Spec {
        files,
        sizes: vec![4096],
        setup_us: 5_000,
        read_us: 60_000,
        write_us: 100,
        ..Spec::default()
    }
}

#[test]
fn first_output_is_before_receipt_and_setup_costs_time() {
    let s = spec(16);
    let result = run(&s, 1, 1, 32, None);
    assert_eq!(result.first_us, s.setup_us + 16 * s.read_us + s.write_us);
    assert_eq!(result.elapsed_us, result.first_us + 15 * s.write_us);
    assert_eq!(result.peak_unacknowledged, 16);
    assert_eq!(result.active_worker_us, result.elapsed_us);
}

#[test]
fn metadata_for_the_whole_run_precedes_the_first_rename() {
    let mut s = spec(16);
    s.stamp_us = 35_000;
    let result = run(&s, 1, 1, 32, None);
    assert_eq!(
        result.first_us,
        s.setup_us + 16 * (s.read_us + s.stamp_us) + s.write_us
    );
    assert_eq!(result.elapsed_us, result.first_us + 15 * s.write_us);
}

#[test]
fn read_write_and_straggler_draws_are_distinct_across_files_and_rounds() {
    let mut draws = std::collections::HashSet::new();
    for seed in 0..4 {
        for file in 0..1024 {
            for draw in noise(seed, file) {
                assert!(draws.insert(draw));
            }
        }
    }
}

#[test]
fn streaming_replacement_starts_with_fewer_workers() {
    let below = run(&spec(511), 1, 0, 256, None);
    let at = run(&spec(512), 1, 0, 256, None);
    assert_eq!(below.path, [(0, 32)]);
    assert_eq!(at.path[0], (0, 4));
    assert_eq!(at.path[1].1, 32);
    assert!(at.elapsed_us > below.elapsed_us);
    let mut large = spec(4);
    large.sizes = vec![32 << 20];
    let few = run(&large, 1, 0, 256, None);
    assert_eq!(few.path[0], (0, 32));
    assert_eq!(few.peak_open, 32);
    assert!(few.busy_worker_us < few.open_worker_us);
}

#[test]
fn shared_capacity_does_not_scale_like_independent_delays() {
    let mut s = spec(256);
    s.write_us = 0;
    let elapsed = |s: &Spec, n| run(s, 4, n, 32, None).elapsed_us - s.setup_us;
    let serial = elapsed(&s, 1);
    assert_eq!(serial, 256 * s.read_us);
    assert_eq!(elapsed(&s, 16), serial / 16);
    s.read_slots = 1;
    assert_eq!(elapsed(&s, 16), serial);
    s.contention_pct = 100;
    assert!(elapsed(&s, 16) > serial * 19 / 10);
    let mut congested = spec(4096);
    congested.read_slots = 32;
    congested.contention_pct = 50;
    let overshoot = |n| run(&congested, 4, n, 256, None).elapsed_us;
    assert!(overshoot(256) > overshoot(64));
    s.contention_pct = 0;
    s.read_us = 0;
    s.read_bps = 1 << 20;
    s.sizes = vec![1024, 4096, 32768, 65536];
    let served_us = s
        .sizes
        .iter()
        .map(|b| (b * 1_000_000).div_ceil(s.read_bps))
        .sum::<u64>()
        * 64;
    assert_eq!(elapsed(&s, 1), served_us);
    assert_eq!(elapsed(&s, 16), served_us);
}

#[test]
fn contention_counts_only_reads_still_waiting_at_the_midpoint() {
    let mut s = spec(4);
    s.write_us = 0;
    s.read_slots = 1;
    s.contention_pct = 100;
    let at = s.setup_us + s.read_us / 2;
    // The first read reaches its midpoint as three more slots open.
    s.change = Some((at, 4));
    let all = run(&s, 1, 4, 4, None);
    assert_eq!(all.peak_read_queue, 3);
    assert_eq!(all.elapsed_us, at + s.read_us);

    // One stays queued through the first three midpoints. Each read pays
    // one third extra. The final read runs without contention.
    s.change = Some((at, 3));
    let partial = run(&s, 1, 4, 4, None);
    let cost = s.read_us + s.read_us / 3;
    assert_eq!(partial.first_us, s.setup_us + cost);
    assert_eq!(partial.p75_us, at + cost);
    assert_eq!(partial.elapsed_us, s.setup_us + cost + s.read_us);
    assert_eq!(partial.busy_worker_us, 4 * cost + 2 * s.read_us);
}

#[test]
fn synchronized_reads_pay_for_a_persistent_queue() {
    let mut s = spec(4);
    s.write_us = 0;
    s.read_slots = 2;
    s.contention_pct = 100;
    // Two wait behind the first pair. Nobody waits behind the second pair.
    let pairs = run(&s, 1, 4, 4, None);
    assert_eq!(pairs.first_us, s.setup_us + 2 * s.read_us);
    assert_eq!(pairs.elapsed_us, s.setup_us + 3 * s.read_us);

    // The single read pays for three waiters. All three are admitted
    // together when the first read finishes and capacity expands.
    s.read_slots = 1;
    s.change = Some((s.setup_us + 4 * s.read_us, 3));
    let together = run(&s, 1, 4, 4, None);
    assert_eq!(together.elapsed_us, s.setup_us + 5 * s.read_us);

    let mut busy = spec(4096);
    busy.read_slots = 32;
    busy.contention_pct = 50;
    let elapsed = |n| run(&busy, 4, n, 64, None).elapsed_us;
    assert!(elapsed(64) > elapsed(32) * 14 / 10);
}

#[test]
fn midpoint_keeps_odd_service_times_stalls_and_stragglers_separate() {
    let mut s = spec(4);
    s.read_slots = 4;
    s.write_us = 0;
    s.read_us += 1;
    s.straggler_every = 1;
    s.straggler_us = 45_000;
    s.stalls = vec![(35_000, 36_555), (38_555, 39_555)];
    let plain = run(&s, 1, 4, 4, None);
    s.contention_pct = 100;
    assert_eq!(run(&s, 1, 4, 4, None), plain);
    assert_eq!(
        plain.elapsed_us,
        s.setup_us + s.read_us + s.straggler_us + 2555
    );

    // A stall shifts the first sample from 35 to 58 ms. One waiter
    // arrives at 41 ms and another at 77 ms. Only the first counts,
    // and the penalty applies to ordinary service alone.
    s.stalls = vec![(25_000, 48_000)];
    s.read_slots = 1;
    s.setup_gap_us = 36_000;
    assert_eq!(
        run(&s, 1, 4, 4, None).first_us,
        s.setup_us + 23_000 + 2 * s.read_us + s.straggler_us
    );
}

#[test]
fn slow_writer_queues_published_work_and_limits_read_ahead() {
    let mut s = spec(4096);
    s.read_us = 100;
    s.write_us = 20_000;
    s.write_slots = 1;
    let result = run(&s, 87, 4, 32, None);
    assert_eq!(result.peak_write_queue, 3);
    assert_eq!(result.peak_read_queue, 0);
    assert!(result.peak_unacknowledged <= 4 * 4 * 64);
    assert!(result.elapsed_us >= s.files as u64 * s.write_us);
}

#[test]
fn completion_cancels_setup_and_scans_wake_the_driver() {
    let mut s = spec(8);
    s.setup_gap_us = 2_000_000;
    let result = run(&s, 2, 8, 8, None);
    assert_eq!(result.elapsed_us, result.last_us);
    assert!(result.last_us < s.setup_gap_us);
    assert_eq!(result.open_worker_us, 8 * result.last_us);
    assert_eq!(result.busy_worker_us, result.last_us - s.setup_us);
    let mut s = spec(1024);
    s.read_us = 100;
    s.scan_us = 100;
    s.scan_gap_us = 1_600_000;
    let result = run(&s, 3, 0, 16, None);
    assert_eq!(result.path, [(s.scan_time(512), 4), (s.scan_time(1024), 8)]);
    assert!(result.first_us < s.scan_gap_us);
    assert!(result.last_us > s.scan_time(1024));
}

#[test]
fn seeded_stragglers_stalls_and_capacity_change_replay_exactly() {
    let mut s = spec(4096);
    s.straggler_every = 31;
    s.straggler_us = 250_000;
    s.stalls = vec![(900_000, 1_500_000), (2_100_000, 2_600_000)];
    s.change = Some((3_000_000, 8));
    s.jitter_pct = 20;
    let result = run(&s, 82, 0, 64, None);
    assert_eq!(result, run(&s, 82, 0, 64, None));
    assert_ne!(result, run(&s, 83, 0, 64, None));
    assert!(result.peak_read_queue > 0);
    assert_eq!(result.recovery.len(), 3);
    let first = &result.recovery[0];
    assert!(first.next_2048_us.unwrap() > first.next_256_us.unwrap());
    for event in &result.recovery {
        assert!(event.next_256_us.unwrap() >= event.first_us.unwrap());
    }
    // A one-file-at-a-time reader serves no work during either interruption.
    s.jitter_pct = 0;
    s.straggler_every = 0;
    s.write_us = 0;
    let result = run(&s, 82, 1, 64, None);
    s.stalls.clear();
    assert_eq!(
        result.elapsed_us - run(&s, 82, 1, 64, None).elapsed_us,
        1_100_000
    );
}

#[test]
fn history_crosses_copies_only_with_the_same_database() {
    let tmp = crate::test_support::tempdir().unwrap();
    let db = tmp.path().join("history.sqlite");
    let mut s = spec(16384);
    s.read_us = 150_000;
    s.jitter_pct = 15;
    let first = run(&s, 1, 0, 256, Some(&db));
    let repeat = run(&s, 1, 0, 256, Some(&db));
    let cold = run(&s, 1, 0, 256, None);
    assert_eq!(first, cold);
    let learned = repeat.learned.expect("expected a measurement to be reused");
    assert_eq!(repeat.path[0].1, learned);
    assert!(learned > first.path[0].1);
    s.read_slots = 12;
    let stale = run(&s, 1, 0, 256, Some(&db));
    assert!(stale.learned.is_some());
    assert!(stale.peak_read_queue > 0);
}

#[test]
fn a_history_helps_while_it_fits_and_costs_little_once_it_does_not() {
    let fast = Spec {
        files: 8192,
        sizes: vec![4096],
        read_us: 115_000,
        write_us: 120,
        ..Spec::default()
    };
    let crowded = Spec {
        files: 2048,
        read_us: 85_000,
        read_slots: 16,
        contention_pct: 85,
        ..fast.clone()
    };
    // How long the last of several copies takes, compared to one without a
    // history, and the count that the history suggests.
    let after = |earlier: &[&Spec], last: &Spec| {
        let tmp = crate::test_support::tempdir().unwrap();
        let db = tmp.path().join("history.sqlite");
        for spec in earlier {
            run(spec, 1, 0, 256, Some(&db));
        }
        let copy = run(last, 1, 0, 256, Some(&db));
        let alone = run(last, 1, 0, 256, None);
        let time = copy.elapsed_us as f64 / alone.elapsed_us as f64;
        (time, copy.learned.unwrap())
    };
    let (time, workers) = after(&[&fast], &fast);
    assert!(time < 0.8 && workers == 128, "{time} with {workers}");
    // 1,000 files are too few for all the workers that the history suggests.
    for files in [2048, 1000] {
        let crowded = Spec {
            files,
            ..crowded.clone()
        };
        let (time, workers) = after(&[&fast], &crowded);
        assert!(time < 2. && workers == 128, "{time} with {workers}");
    }
    // The next one knows better, and a return to fast storage costs little.
    let (time, workers) = after(&[&fast, &crowded], &crowded);
    assert!(time < 1. && workers <= 32, "{time} with {workers}");
    let (time, workers) = after(&[&fast, &crowded], &fast);
    assert!(time < 1.5, "{time} with {workers}");
    // Files of another size are not slower storage.
    let [large, small] = [2 << 20, 32 << 10].map(|size| Spec {
        sizes: vec![size],
        read_slots: 128,
        read_bps: 2 << 30,
        ..fast.clone()
    });
    let (time, workers) = after(&[&large], &small);
    assert!(time < 0.8 && workers == 128, "{time} with {workers}");
}

#[test]
fn the_history_shows_why_a_remembered_count_was_dropped() {
    let tmp = crate::test_support::tempdir().unwrap();
    let path = tmp.path().join("history.sqlite");
    let fast = Spec {
        files: 8192,
        sizes: vec![4096],
        read_us: 115_000,
        ..Spec::default()
    };
    let crowded = Spec {
        files: 2048,
        read_slots: 16,
        contention_pct: 85,
        ..fast.clone()
    };
    for spec in [&fast, &crowded] {
        run(spec, 1, 0, 256, Some(&path));
    }
    let db = rusqlite::Connection::open(&path).unwrap();
    let list = |query: &str| -> Vec<String> {
        let mut rows = db.prepare(query).unwrap();
        let rows = rows.query_map([], |row| row.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    };
    let reasons = list(
        "SELECT json_extract(data,'$.data.reason') FROM events
         WHERE run=2 AND json_extract(data,'$.kind')='decision' ORDER BY sequence LIMIT 2",
    );
    assert_eq!(
        reasons,
        ["remembered_count_doubted", "remembered_count_dropped"]
    );
    // The doubt does not end the measurement of the count.
    let segments = list(
        "SELECT CAST(COUNT(DISTINCT segment) AS TEXT) FROM measurements
         WHERE run=2 AND workers=128 AND usable",
    );
    assert_eq!(segments, ["1"]);
}
