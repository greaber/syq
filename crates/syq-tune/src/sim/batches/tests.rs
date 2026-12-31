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
    // Starting low gives the replacement a first-files baseline against 32, so
    // it can keep growing past the usual local count on slow storage.
    assert!(at.path.iter().any(|&(_, n)| n > 32), "{:?}", at.path);
    assert!(at.elapsed_us < below.elapsed_us);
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
    assert!(time < 0.95 && workers == 256, "{time} with {workers}");
    // 1,000 files are too few for all the workers that the history suggests.
    // The unguided 2,048-file update now drops to 16 quickly from its first
    // files, widening the ratio when a 256-worker history goes stale.
    for (files, bound) in [(2048, 2.2), (1000, 2.0)] {
        let crowded = Spec {
            files,
            ..crowded.clone()
        };
        let (time, workers) = after(&[&fast], &crowded);
        assert!(time < bound && workers == 256, "{time} with {workers}");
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
    assert!(time < 1. && workers == 128, "{time} with {workers}");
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
    // Enough files to begin directly at the remembered count (256 * 64).
    let crowded = Spec {
        files: 16384,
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
        "SELECT CAST(COUNT(DISTINCT json_extract(data,'$.data.segment')) AS TEXT) FROM events
         WHERE run=2 AND json_extract(data,'$.kind')='observation'
         AND json_extract(data,'$.data.active')=256 AND json_extract(data,'$.data.usable')",
    );
    assert_eq!(segments, ["1"]);
}

#[test]
fn a_rejected_remembered_count_is_not_restored_when_reads_slow_down_later() {
    // First copy teaches 256 workers; second starts with fast reads and slow
    // writes, rejects 256 -> 32 before any slow read occurs, and later slows
    // down at the source. Clearing batch_start unconditionally prevents 256
    // from being restored later.
    let tmp = crate::test_support::tempdir().unwrap();
    let path = tmp.path().join("history.sqlite");
    let fast = Spec {
        files: 8192,
        sizes: vec![64 << 10],
        read_us: 115_000,
        write_us: 120,
        ..Spec::default()
    };
    let delayed_slow = Spec {
        files: 16384,
        sizes: vec![64 << 10],
        read_us: 2_000,
        write_us: 5_000,
        write_slots: 2,
        contention_pct: 80,
        change: Some((5_900_000, 1)),
        ..Spec::default()
    };
    run(&fast, 1, 0, 256, Some(&path));
    let copy = run(&delayed_slow, 1, 0, 256, Some(&path));
    let alone = run(&delayed_slow, 1, 0, 256, None);
    assert_eq!(copy.learned, Some(256));
    // Once dropped from 256, the copy never snaps back to 256 on later slow reads.
    let dropped_at = copy
        .path
        .iter()
        .position(|&(_, n)| n <= START_LOCAL)
        .expect("dropped from remembered count");
    assert!(
        copy.path[dropped_at..].iter().all(|&(_, n)| n < 256),
        "{:?}",
        copy.path
    );
    assert!(
        copy.elapsed_us < alone.elapsed_us * 3 / 2,
        "copy={}s alone={}s path={:?}",
        copy.elapsed_us as f64 / 1e6,
        alone.elapsed_us as f64 / 1e6,
        copy.path
    );
}

/// New files, on storage that takes 60 ms for each.
fn first_copy(files: usize) -> Spec {
    Spec {
        new: true,
        jitter_pct: 20,
        ..spec(files)
    }
}

#[test]
fn slow_reads_of_new_files_deliver_them_one_by_one() {
    let mut s = first_copy(16);
    s.jitter_pct = 0;
    let result = run(&s, 1, 0, 1, None);
    assert_eq!(result.first_us, s.setup_us + s.read_us + s.write_us);
    assert_eq!(result.elapsed_us, s.setup_us + 16 * s.read_us + s.write_us);
    assert_eq!(result.peak_unacknowledged, 1);
    // Neither a fixed count nor an update does that.
    let fixed = run(&s, 1, 1, 32, None);
    s.new = false;
    for other in [fixed, run(&s, 1, 0, 1, None)] {
        assert_eq!(other.peak_unacknowledged, 16);
        assert_eq!(other.elapsed_us, result.elapsed_us + 15 * s.write_us);
    }
}

#[test]
fn a_first_copy_from_slow_storage_soon_has_enough_workers() {
    for (files, seconds) in [(500, 1.5), (2000, 2.), (4000, 2.5), (16000, 5.5)] {
        let result = run(&first_copy(files), 1, 0, 256, None);
        let time = result.elapsed_us as f64 / 1e6;
        assert!(time < seconds, "{files} files took {time} s: {result:?}");
    }
    // Files that take longer than any portion are judged just as well.
    let slow = Spec {
        read_us: 400_000,
        ..first_copy(2000)
    };
    let time = run(&slow, 1, 0, 256, None).elapsed_us as f64 / 1e6;
    assert!(time < 11., "{time}");
}

#[test]
fn a_first_score_covers_all_of_the_first_reads() {
    // They end just before the tuner looks for the first time, or just after.
    let [before, after] = [9_000, 11_000].map(|setup_us| {
        let slow = Spec {
            read_us: 490_000,
            setup_us,
            jitter_pct: 0,
            ..first_copy(500)
        };
        run(&slow, 1, 0, 256, None).elapsed_us as f64 / 1e6
    });
    assert!((before - after).abs() < 0.5, "{before} and {after} s");
}

/// How the counts that a run measured did, in order.
fn scores(db: &rusqlite::Connection, run: i64) -> Vec<(String, usize)> {
    let mut scores = db
        .prepare(
            "SELECT iif(json_extract(data,'$.data.usable'),
                 ifnull(json_extract(data,'$.data.verdict'),'measured'),'unusable'),
                 json_extract(data,'$.data.active') FROM events
             WHERE run=?1 AND json_extract(data,'$.kind')='observation' ORDER BY sequence",
        )
        .unwrap();
    let scores = scores.query_map([run], |row| {
        Ok((row.get(0)?, row.get::<_, u32>(1)? as usize))
    });
    scores.unwrap().map(Result::unwrap).collect()
}

#[test]
fn a_first_copy_gives_up_a_count_from_better_times() {
    let tmp = crate::test_support::tempdir().unwrap();
    let path = tmp.path().join("history.sqlite");
    let learned = run(&first_copy(4096), 1, 0, 256, Some(&path));
    assert!(learned.path.last().unwrap().1 >= 128, "{learned:?}");
    let tight = Spec {
        read_us: 20_000,
        read_slots: 4,
        contention_pct: 60,
        ..first_copy(16384)
    };
    let alone = run(&tight, 1, 0, 256, None);
    let next = run(&tight, 1, 0, 256, Some(&path));
    assert!(next.learned.is_some_and(|workers| workers >= 128));
    assert!(next.path[0].1 > 64, "{next:?}");
    let ratio = next.elapsed_us as f64 / alone.elapsed_us as f64;
    assert!(ratio < 1.3, "{ratio}: {:?}, {:?}", next.path, alone.path);
    // The two scores that dropped the count are no evidence of its speed.
    let db = rusqlite::Connection::open(&path).unwrap();
    let start = next.path[0].1;
    let expected = [("unusable", start), ("unusable", start), ("came_down", 32)];
    assert_eq!(
        scores(&db, 2)[..3],
        expected.map(|(how, n)| (how.into(), n))
    );
}

#[test]
fn a_start_is_restored_only_against_what_the_first_files_showed() {
    // The first reads take longer than the usual wait for busy readers.
    let slow = Spec {
        read_us: 1_000_000,
        read_slots: 2,
        contention_pct: 60,
        ..first_copy(300)
    };
    let copy = run(&slow, 1, 0, 256, None);
    let fixed = run(&slow, 1, 3, 256, None);
    let ratio = copy.elapsed_us as f64 / fixed.elapsed_us as f64;
    assert!(ratio < 1.5, "{ratio}: {:?}", copy.path);
}

#[test]
fn a_first_copy_leaves_a_count_that_does_not_help() {
    // Storage that slows down when more than so many requests come at once,
    // compared with the best of all counts.
    for (slots, files, most) in [
        (2, 300, 1.7),
        (4, 1000, 1.6),
        (8, 4000, 1.4),
        (16, 4000, 1.3),
    ] {
        let crowded = Spec {
            read_us: 20_000,
            read_slots: slots,
            contention_pct: 60,
            ..first_copy(files)
        };
        let copy = run(&crowded, 1, 0, 256, None);
        let best = [1, 2, 4, 8, 16, 32]
            .map(|workers| run(&crowded, 1, workers, 256, None).elapsed_us)
            .into_iter()
            .min()
            .unwrap();
        let ratio = copy.elapsed_us as f64 / best as f64;
        assert!(ratio < most, "{slots} at once: {ratio}, {:?}", copy.path);
    }
}

#[test]
fn a_failed_first_trial_ends_soon() {
    let crowded = Spec {
        read_us: 20_000,
        read_slots: 32,
        contention_pct: 60,
        ..first_copy(4000)
    };
    // The trial with 2 follows a failed one with 8. It is much slower than 4
    // workers, which take a quarter of a second for a file. With 8, one takes
    // twice as long.
    let few = Spec {
        read_us: 250_000,
        read_slots: 4,
        contention_pct: 25,
        ..first_copy(500)
    };
    for (spec, workers, most) in [(crowded, 64, 0.2), (few, 2, 2.)] {
        let path = run(&spec, 1, 0, 256, None).path;
        let longest = path
            .windows(2)
            .filter(|pair| pair[0].1 == workers)
            .map(|pair| (pair[1].0 - pair[0].0) as f64 / 1e6)
            .fold(0., f64::max);
        assert!(0. < longest && longest < most, "{longest} s: {path:?}");
    }
}

#[test]
fn a_first_copy_recovers_when_storage_misled_its_first_search() {
    let lasts = |spec: &Spec| run(spec, 1, 0, 256, None).elapsed_us as f64 / 1e6;
    let paused = Spec {
        read_us: 280_000,
        read_slots: 32,
        contention_pct: 15,
        stalls: vec![(900_000, 2_400_000)],
        ..first_copy(1000)
    };
    // It could serve only a few at once in the beginning.
    let opened = Spec {
        read_us: 30_000,
        read_slots: 16,
        contention_pct: 60,
        change: Some((1_200_000, 200)),
        ..first_copy(16000)
    };
    // A file alone takes less time than any portion.
    let quick = Spec {
        read_us: 20_000,
        change: Some((800_000, 200)),
        ..first_copy(8000)
    };
    let quick = Spec {
        read_slots: 16,
        contention_pct: 60,
        ..quick
    };
    // Without a second search these take 38, 31 and 10 seconds.
    for (spec, most) in [(paused, 30.), (opened, 12.), (quick, 6.)] {
        let time = lasts(&spec);
        assert!(time < most, "{time} s: {spec:?}");
    }
}

#[test]
fn a_cancelled_trial_ends_the_search() {
    // 128 workers connect for so long that too few files are left for them.
    let ending = Spec {
        read_us: 300_000,
        setup_us: 900_000,
        read_slots: 64,
        contention_pct: 5,
        jitter_pct: 5,
        ..first_copy(4565)
    };
    for seed in 1..=8 {
        let path = run(&ending, seed, 0, 256, None).path;
        assert!(path.last().unwrap().1 >= 64, "{path:?}");
    }
}

#[test]
fn a_first_copy_soon_gives_up_workers_when_storage_serves_far_less() {
    // During the first search and after it, with 256 requests on their way,
    // and after an ordinary trial raised the count from 64 to 96. Without a
    // search right then, these take 570, 165 and 295 seconds.
    for (files, read_us, read_slots, change, most) in [
        (4000, 60_000, 0, (700_000, 4), 220.),
        (16000, 60_000, 0, (2_500_000, 8), 110.),
        (12000, 400_000, 80, (55_000_000, 12), 240.),
    ] {
        let spec = Spec {
            read_us,
            read_slots,
            contention_pct: 60,
            change: Some(change),
            ..first_copy(files)
        };
        let copy = run(&spec, 1, 0, 256, None);
        let time = copy.elapsed_us as f64 / 1e6;
        assert!(time < most, "{time} s: {:?}", copy.path);
    }
}

#[test]
fn a_copy_on_storage_that_became_tight_teaches_its_own_count() {
    // It gives up 256 workers, and finds that so many are best. The second one
    // goes on for minutes, so that the next copy no longer reads that search.
    for (files, read_slots) in [(32768, 32), (60000, 4)] {
        let tmp = crate::test_support::tempdir().unwrap();
        let path = tmp.path().join("history.sqlite");
        let copy = |files, read_slots, new| {
            let spec = Spec {
                read_us: 20_000,
                contention_pct: 60,
                read_slots,
                new,
                ..first_copy(files)
            };
            run(&spec, 1, 0, 256, Some(&path)).learned
        };
        copy(4096, 0, true);
        assert_eq!(copy(files, read_slots, true), Some(256));
        // Too short to show that by themselves, updates start with that.
        let updates = [(); 3].map(|()| copy(128 * read_slots, read_slots, false));
        assert_eq!(updates, [Some(read_slots); 3]);
    }
}

#[test]
fn a_pause_or_a_change_during_a_copy_teaches_the_right_count() {
    let long = |from: f64, seconds: f64| {
        let at = |time: f64| (time * 1e6) as u64;
        vec![(at(from), at(from + seconds))]
    };
    let paused = |files, stalls| Spec {
        stalls,
        ..first_copy(files)
    };
    let changed = |files, at, slots| Spec {
        contention_pct: 60,
        change: Some((at, slots)),
        ..first_copy(files)
    };
    for (first, workers) in [
        // A pause during the trial with 256 workers, or with 128, or with 64
        // in a short copy.
        (paused(60000, long(0.45, 0.5)), 256),
        (paused(60000, long(0.3, 2.)), 256),
        (paused(4000, long(0.2, 0.5)), 256),
        // During the first repeated search, and between two.
        (paused(80000, long(2.7, 0.6)), 256),
        (paused(60000, long(3., 3.)), 256),
        // Two pauses, of which the second drops the count.
        (paused(60000, [long(3., 2.5), long(5.7, 1.)].concat()), 256),
        // The copy ends soon after it.
        (paused(11500, long(2.65, 2.)), 256),
        // Storage serves fewer at once from then on.
        (changed(60000, 5_000_000, 128), 128),
        (changed(40000, 2_500_000, 88), 64),
        (changed(40000, 2_500_000, 32), 32),
        (changed(20000, 2_500_000, 8), 8),
    ] {
        let tmp = crate::test_support::tempdir().unwrap();
        let path = tmp.path().join("history.sqlite");
        let copy = run(&first, 1, 0, 256, Some(&path));
        let update = Spec {
            read_slots: first.change.map_or(0, |(_, slots)| slots),
            contention_pct: first.contention_pct,
            new: false,
            ..first_copy(2000)
        };
        let learned = run(&update, 1, 0, 256, Some(&path)).learned;
        assert_eq!(learned, Some(workers), "{first:?}: {:?}", copy.path);
    }
}

#[test]
fn a_small_first_copy_does_not_slow_down_the_next_update() {
    // Small ones end soon after they went from a few workers to 16. Others start
    // with almost as many, which is no trial. The last two pause then.
    for (files, stalls, most) in [
        (150, vec![], 16),
        (300, vec![], 16),
        (565, vec![], 16),
        (1500, vec![], 32),
        (1700, vec![], 32),
        (1900, vec![], 32),
        (500, vec![(100_000, 1_100_000)], 16),
        (1500, vec![(100_000, 600_000)], 32),
    ] {
        let tmp = crate::test_support::tempdir().unwrap();
        let path = tmp.path().join("history.sqlite");
        let first = Spec {
            read_us: 8_000,
            setup_gap_us: 3_000,
            jitter_pct: 0,
            stalls,
            ..first_copy(files)
        };
        let copy = run(&first, 1, 0, 256, Some(&path));
        let update = Spec {
            new: false,
            read_us: 8_000,
            ..first_copy(8000)
        };
        let alone = run(&update, 1, 0, 256, None).elapsed_us as f64;
        let next = run(&update, 1, 0, 256, Some(&path));
        let ratio = next.elapsed_us as f64 / alone;
        assert!(ratio < 1.05, "{files}: {ratio}, {:?}, {next:?}", copy.path);
        let reached = copy.path.iter().map(|step| step.1).max();
        assert!(reached >= Some(most), "{files}: {:?}", copy.path);
    }
}

#[test]
fn a_first_copy_teaches_that_storage_serves_few_requests() {
    // A small one begins with 2 workers. The other goes down to 1, and goes on
    // for so long that the next copy only reads a later search.
    for (files, read_slots) in [(160, 2), (1900, 1)] {
        let tight = |files, new| Spec {
            read_us: 200_000,
            read_slots,
            contention_pct: 40,
            new,
            ..first_copy(files)
        };
        let tmp = crate::test_support::tempdir().unwrap();
        let path = tmp.path().join("history.sqlite");
        let first = run(&tight(files, true), 1, 0, 256, Some(&path));
        let next = run(&tight(1000, false), 1, 0, 256, Some(&path));
        assert_eq!(next.learned, Some(read_slots), "{first:?}");
        let alone = run(&tight(1000, false), 1, 0, 256, None);
        assert!(
            next.elapsed_us < alone.elapsed_us && next.peak_open < alone.peak_open,
            "{next:?} {alone:?}"
        );
    }
}

#[test]
fn a_first_copy_of_larger_files_does_not_slow_down_updates_of_small_ones() {
    // A few workers fill the bandwidth, but only with these files. Storage can
    // also pause while the copy tries 16 workers.
    let pause = vec![(100_000, 400_000)];
    for (megabytes, size, files, stalls) in [
        (5, 16, 300, vec![]),
        (8, 32, 300, vec![]),
        (10, 32, 300, vec![]),
        (11, 64, 300, vec![]),
        (30, 64, 300, vec![]),
        (10, 32, 350, pause.clone()),
        (10, 32, 600, pause.clone()),
        (10, 32, 850, pause.clone()),
        (10, 64, 300, pause),
    ] {
        let larger = Spec {
            sizes: vec![size << 10],
            read_us: if stalls.is_empty() { 5_000 } else { 20_000 },
            read_bps: megabytes << 20,
            stalls,
            ..first_copy(files)
        };
        let small = Spec {
            sizes: vec![1 << 10],
            new: false,
            files: 4096,
            stalls: vec![],
            ..larger.clone()
        };
        let tmp = crate::test_support::tempdir().unwrap();
        let path = tmp.path().join("history.sqlite");
        let first = run(&larger, 1, 0, 256, Some(&path));
        let alone = run(&small, 1, 0, 256, None);
        let next = run(&small, 1, 0, 256, Some(&path));
        assert!(
            next.elapsed_us <= alone.elapsed_us,
            "{files} of {size} KB at {megabytes} MB/s: {:?}, {next:?}",
            first.path
        );
    }
}

#[test]
fn first_files_teach_the_next_copy() {
    let tmp = crate::test_support::tempdir().unwrap();
    let path = tmp.path().join("history.sqlite");
    let first = run(&first_copy(4000), 1, 0, 256, Some(&path));
    assert!(first.elapsed_us < 2_500_000, "{first:?}");
    // Its history has the scores of the search.
    let db = rusqlite::Connection::open(&path).unwrap();
    let mut scores = scores(&db, 1);
    scores.retain(|(how, _)| how != "measured" && how != "unusable");
    assert_eq!(
        scores,
        [32, 64, 128, 256].map(|workers| ("stayed".to_owned(), workers))
    );
    let update = Spec {
        new: false,
        ..first_copy(4000)
    };
    let alone = run(&update, 1, 0, 256, None);
    let next = run(&update, 1, 0, 256, Some(&path));
    assert!(
        next.learned.is_some_and(|workers| workers >= 128),
        "{next:?}"
    );
    assert!(next.elapsed_us < alone.elapsed_us, "{next:?} {alone:?}");
}

#[test]
fn mid_copy_capacity_open_up_recovers_without_waiting_four_times_age() {
    // Settles quickly at 16 around ~7s while slots are tight, then capacity
    // opens to 152 at 9s. Waiting 4x age (~29s) took ~41s; bounding the first
    // recheck recovers around ~14s and finishes well under 32s.
    let opened = Spec {
        files: 8192,
        sizes: vec![4096],
        read_us: 150_000,
        write_us: 120,
        read_slots: 12,
        contention_pct: 60,
        jitter_pct: 10,
        change: Some((9_000_000, 152)),
        ..Spec::default()
    };
    let copy = run(&opened, 1, 0, 256, None);
    let time = copy.elapsed_us as f64 / 1e6;
    assert!(time < 32.0, "took {time:.2}s, path={:?}", copy.path);
    assert!(
        copy.path.iter().any(|&(t, n)| t < 20_000_000 && n >= 128),
        "did not grow promptly after opening: {:?}",
        copy.path
    );
}

#[test]
fn slower_uncrowded_storage_still_restores_remembered_count() {
    // Regression guard: higher read latency with unchanged parallel capacity
    // must still restore the remembered 256-worker count immediately instead
    // of stepping slowly through 64 -> 128 -> 256.
    let tmp = crate::test_support::tempdir().unwrap();
    let path = tmp.path().join("history.sqlite");
    let first = Spec {
        files: 8192,
        sizes: vec![4096],
        read_us: 60_000,
        write_us: 100,
        jitter_pct: 15,
        ..Spec::default()
    };
    let slower = Spec {
        files: 2048,
        read_us: 200_000,
        ..first.clone()
    };
    run(&first, 1, 0, 256, Some(&path));
    let copy = run(&slower, 1, 0, 256, Some(&path));
    let alone = run(&slower, 1, 0, 256, None);
    assert_eq!(copy.learned, Some(256));
    assert!(
        copy.path[1].1 >= 240,
        "expected direct restoration near 256, got {:?}",
        copy.path
    );
    assert!(
        copy.elapsed_us < alone.elapsed_us,
        "remembered copy ({:?}) should beat unguided ({:?})",
        copy.elapsed_us,
        alone.elapsed_us
    );
}

#[test]
fn pause_and_recovery_at_settled_count_stays_close_to_fixed_optimum() {
    // A copy that settles at 64, endures a mid-copy stall, and then recovers
    // to normal speed must not spin on false speedup rechecks.
    let paused = Spec {
        files: 8192,
        sizes: vec![4096],
        read_us: 60_000,
        write_us: 100,
        read_slots: 64,
        contention_pct: 40,
        jitter_pct: 15,
        stalls: vec![(3_500_000, 5_000_000)],
        ..Spec::default()
    };
    let copy = run(&paused, 1, 0, 256, None);
    let fixed = run(&paused, 1, 64, 256, None);
    let ratio = copy.elapsed_us as f64 / fixed.elapsed_us as f64;
    assert!(
        ratio < 1.20,
        "ratio={ratio:.2}x copy={:?} fixed={}",
        copy.path,
        fixed.elapsed_us as f64 / 1e6
    );
}
