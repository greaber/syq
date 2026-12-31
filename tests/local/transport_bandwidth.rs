use super::*;
use std::time::Duration;

#[cfg(debug_assertions)]
fn paced_bytes(t: &Tmp) -> usize {
    let events = match fs::read_to_string(t.path("paced")) {
        Ok(events) => events,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => panic!("read pacing events: {error}"),
    };
    events
        .lines()
        .map(|line| line.parse::<usize>().unwrap())
        .sum()
}

fn command(t: &Tmp, mode: u8, pull: bool, rate: &str) -> Command {
    let mut cmd = automatic_command(t, mode, pull, rate);
    cmd.arg("--performance-tuning=workers=4");
    cmd
}

fn automatic_command(t: &Tmp, mode: u8, pull: bool, rate: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_syq"));
    cmd.args(["cp", "-v", "--no-progress", "--rsh"])
        .arg(fake_rsh(t))
        .args([
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--tcp-ports",
            EPHEMERAL_TCP_PORTS,
            "--resource-limits",
            &format!("bandwidth={rate}"),
        ])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_REQUIRE_TCP", "1")
        .env("SYQ_TEST_TCP_LOOPBACK_ONLY", "1")
        .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"));
    match mode {
        0 => {}
        1 => {
            cmd.arg("--no-tcp").env_remove("SYQ_TEST_REQUIRE_TCP");
        }
        2 => {
            // A busy machine can seem to be far from itself.
            cmd.arg("--no-udp")
                .env_remove("SYQ_TEST_REQUIRE_TCP")
                .env("SYQ_TEST_TCP_FAIL_AFTER_ONE_WORKER", "1");
        }
        _ => unreachable!(),
    }
    if pull {
        cmd.args(["--from", "127.0.0.1"]);
    }
    cmd
}

fn paths(t: &Tmp, pull: bool, directory: bool) -> Vec<String> {
    let mut args = Vec::new();
    if directory {
        args.push("--srcs-in".into());
    }
    args.push(t.s("src"));
    if !pull {
        args.extend(["--to".into(), "127.0.0.1".into()]);
    }
    args.extend([if directory { "--into" } else { "--as" }.into(), t.s("dst")]);
    args
}

#[cfg(debug_assertions)]
#[test]
fn the_transport_charges_new_file_streams_in_both_directions() {
    for mode in [0, 1] {
        for pull in [false, true] {
            let t = Tmp::new();
            let data = prng((4 << 20) + 1, 6757);
            write(&t.path("src/file"), &data);
            let out = automatic_command(&t, mode, pull, "32M")
                .arg("--no-compress")
                .env("SYQ_TEST_PACED_BYTES", t.path("paced"))
                .args(paths(&t, pull, true))
                .run()
                .unwrap();
            assert_output_ok(&out);
            assert_eq!(read(&t.path("dst/file")), data);
            assert!(paced_bytes(&t) >= data.len(), "mode={mode} pull={pull}");
            assert_eq!(
                tuning_observed(&out)["streamed_patches"],
                1,
                "mode={mode} pull={pull}: {out:?}"
            );
        }
    }
}

#[test]
fn network_cap_is_aggregate_and_keeps_small_file_batches() {
    for (mode, pull) in (0..3).flat_map(|mode| [false, true].map(|pull| (mode, pull))) {
        let t = Tmp::new();
        for n in 0..64 {
            write(&t.path(&format!("src/{n}")), &prng(16 << 10, 1200 + n));
        }
        let start = std::time::Instant::now();
        let out = command(&t, mode, pull, "1M")
            .arg("--no-compress")
            .arg("--performance-tuning=batch-files=4")
            .env("SYQ_TEST_WORKER_EVENTS", t.path("workers"))
            .args(paths(&t, pull, true))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        if mode == 2 {
            let stderr = stderr_of(&out);
            assert!(stderr.contains("data connection via tcp"), "{stderr}");
            assert!(
                stderr.contains("injected TCP worker connection failure"),
                "{stderr}"
            );
        }
        assert!(
            start.elapsed() >= Duration::from_millis(900),
            "aggregate rate exceeded: {out:?}"
        );
        let events = fs::read_to_string(t.path("workers")).unwrap();
        let workers: std::collections::BTreeSet<_> = events
            .lines()
            .filter(|line| line.starts_with("batch "))
            .map(|line| line.split_whitespace().nth(1).unwrap())
            .collect();
        assert!(
            workers.len() > 1,
            "test needs multiple sending workers: {events}"
        );
        let observed = tuning_observed(&out);
        assert!(observed["max_batch_files"].as_u64().unwrap() > 1, "{out:?}");
    }
}

#[test]
fn network_compression_is_charged_after_compressing() {
    for (mode, pull) in (0..3).flat_map(|mode| [false, true].map(|pull| (mode, pull))) {
        let t = Tmp::new();
        write(&t.path("src"), &vec![b'x'; 4 << 20]);
        let mut cmd = command(&t, mode, pull, "1M");
        cmd.args(paths(&t, pull, false))
            .env("SYQ_TEST_PACED_BYTES", t.path("paced"));
        let out = cmd.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), read(&t.path("src")));
        // Measure what the budget charged, independently of process startup
        // and scheduler delays. Include TCP, SSH, and partial-TCP fallback.
        #[cfg(debug_assertions)]
        {
            let charged = paced_bytes(&t);
            assert!(charged > 0, "compressed data bypassed pacing: {out:?}");
            assert!(
                charged < 64 * 1024,
                "paced {charged} bytes for compressible data: {out:?}"
            );
        }
    }
}

#[test]
fn high_network_cap_keeps_single_read_comparison() {
    for (mode, pull) in (0..3).flat_map(|mode| [false, true].map(|pull| (mode, pull))) {
        let t = Tmp::new();
        let source = prng(8 << 20, 1301);
        write(&t.path("src"), &source);
        write(&t.path("dst"), &vec![0; source.len()]);
        set_mtime(&t.path("dst"), 1);
        // The per-file path, rather than a grouped comparison.
        let out = automatic_command(&t, mode, pull, "1G")
            .arg("--performance-tuning=workers=4,copy-path=ranges")
            .args(paths(&t, pull, false))
            .env("SYQ_TEST_COMPARED_READ_EVENTS", t.path("reads"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), source);
        // Only ReadComparedRange emits these events. The old capped path
        // hashes the source separately and then uses ordinary ReadRange.
        let events = fs::read_to_string(t.path("reads")).unwrap();
        let total: u64 = events
            .lines()
            .map(|line| {
                line.split_whitespace()
                    .nth(2)
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            })
            .sum();
        assert_eq!(total, source.len() as u64, "{events}");
    }
}

/// Under a cap, the control connection shortcut sends its files only when
/// that takes at most about a second at the cap. Without a cap it takes any
/// payload within its size limits.
#[test]
fn capped_small_push_takes_the_shortcut_only_within_a_second_at_the_cap() {
    // Rate, file size, and whether the copy takes the shortcut.
    for (rate, len, shortcut) in [
        ("256K", 192 << 10, true),
        ("256K", 320 << 10, false),
        ("0", 320 << 10, true),
    ] {
        let t = Tmp::new();
        let data = prng(len, 4441);
        write(&t.path("src"), &data);
        let start = std::time::Instant::now();
        let out = command(&t, 1, false, rate)
            .arg("--no-compress")
            .args(paths(&t, false, false))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), data);
        assert_eq!(
            tuning_observed(&out)["native_small_copies"],
            u64::from(shortcut),
            "{rate} {len}: {out:?}"
        );
        assert_eq!(
            stderr_of(&out).contains("at the bandwidth cap; using the ordinary engine"),
            !shortcut,
            "{rate} {len}: {out:?}"
        );
        // Either path keeps to the cap: 192 KiB takes 0.75 s at 256 KiB/s.
        if rate != "0" {
            assert!(
                start.elapsed() >= Duration::from_millis(len as u64 * 900 / (256 << 10)),
                "{rate} {len} exceeded the cap: {out:?}"
            );
        }
    }
}

/// Existing files that match but have a newer source mtime fail the quick
/// check. When sending them in the shortcut would take over a second at the
/// cap, the ordinary engine compares them first and sends no contents. Files
/// that pass the quick check need no payload, so the shortcut still takes
/// them however large they are.
#[test]
fn capped_push_of_touched_files_compares_them_instead_of_sending_them() {
    for touched in [true, false] {
        let t = Tmp::new();
        let mut sources = Vec::new();
        for n in 0..4 {
            let data = prng(256 << 10, 4500 + n);
            for directory in ["src", "dst"] {
                write(&t.path(&format!("{directory}/{n}")), &data);
            }
            set_mtime(&t.path(&format!("dst/{n}")), 1);
            if !touched {
                set_mtime(&t.path(&format!("src/{n}")), 1);
            }
            sources.push(t.s(&format!("src/{n}")));
        }
        // Sending the 1 MiB would take four seconds at this cap.
        let out = command(&t, 1, false, "256K")
            .arg("--no-compress")
            .env("SYQ_TEST_PACED_BYTES", t.path("paced"))
            .args(&sources)
            .args(["--to", "127.0.0.1", "--into", &t.s("dst")])
            .run()
            .unwrap();
        assert_output_ok(&out);
        for n in 0..4 {
            assert_eq!(
                read(&t.path(&format!("dst/{n}"))),
                read(&t.path(&format!("src/{n}")))
            );
        }
        assert_eq!(
            tuning_observed(&out)["native_small_copies"],
            u64::from(!touched),
            "touched {touched}: {out:?}"
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("1.00 MiB unchanged (4 files)"),
            "touched {touched}: {out:?}"
        );
        #[cfg(debug_assertions)]
        {
            let paced = paced_bytes(&t);
            assert!(
                paced < 64 << 10,
                "touched {touched}: sent {paced} bytes: {out:?}"
            );
        }
    }
}

#[test]
fn relay_caps_both_legs_and_keeps_comparison_pipelining() {
    for mode in [0, 1] {
        let t = Tmp::new();
        let source = prng(2 << 20, 1401);
        write(&t.path("src"), &source);
        write(&t.path("dst"), &vec![0; source.len()]);
        set_mtime(&t.path("dst"), 1);
        let start = std::time::Instant::now();
        // The per-file path, rather than a grouped comparison.
        let out = automatic_command(&t, mode, true, "1M")
            .arg("--performance-tuning=workers=4,copy-path=ranges")
            .arg("--no-compress")
            .args([
                &t.s("src"),
                "--to",
                "127.0.0.1",
                "--as",
                &t.s("dst"),
                "--coordinate-at",
                "local",
            ])
            .env("SYQ_TEST_COMPARED_READ_EVENTS", t.path("reads"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), source);
        assert!(
            start.elapsed() >= Duration::from_millis(1800),
            "relay exceeded cap: {out:?}"
        );
        assert!(fs::read_to_string(t.path("reads"))
            .unwrap()
            .contains("compare "));
    }
}

#[test]
fn declining_small_copy_leaves_control_traffic_unpaced() {
    let t = Tmp::new();
    let mut sources = Vec::new();
    // Each file exceeds the small-copy ceiling but the destination already
    // matches. No data should move. Long names exercise substantial control
    // traffic, whose actual budget charges must remain zero.
    for n in 0..64 {
        let name = format!("{n:02}-{}", "x".repeat(160));
        for directory in ["src", "dst"] {
            let path = t.path(&format!("{directory}/{name}"));
            write(&path, b"");
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(2 << 20)
                .unwrap();
            set_mtime(&path, 1);
        }
        sources.push(t.s(&format!("src/{name}")));
    }
    let mut cmd = command(&t, 1, false, "1"); // 1 KiB/s
    let child = cmd
        .arg("--no-compress")
        .env("SYQ_TEST_PACED_BYTES", t.path("paced"))
        .args(&sources)
        .args(["--to", "127.0.0.1", "--into", &t.s("dst")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out = wait_for_child_output(child, Duration::from_secs(60));
    assert_output_ok(&out);
    #[cfg(debug_assertions)]
    assert_eq!(paced_bytes(&t), 0, "control traffic was paced: {out:?}");
    assert_eq!(tuning_observed(&out)["native_small_copies"], 0, "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("128 MiB unchanged (64 files)"),
        "{out:?}"
    );
}

// Exercise normal small-file batches: completion acknowledgments can be seconds
// apart under a cap, while the transport and tuner must keep seeing activity.
#[cfg(debug_assertions)]
#[test]
fn capped_batches_provide_continuous_tuning_activity_tcp_push() {
    capped_batches_provide_continuous_tuning_activity(0, false);
}

#[cfg(debug_assertions)]
#[test]
fn capped_batches_provide_continuous_tuning_activity_tcp_pull() {
    capped_batches_provide_continuous_tuning_activity(0, true);
}

#[cfg(debug_assertions)]
#[test]
fn capped_batches_provide_continuous_tuning_activity_no_tcp_push() {
    capped_batches_provide_continuous_tuning_activity(1, false);
}

#[cfg(debug_assertions)]
#[test]
fn capped_batches_provide_continuous_tuning_activity_no_tcp_pull() {
    capped_batches_provide_continuous_tuning_activity(1, true);
}

#[cfg(debug_assertions)]
fn capped_batches_provide_continuous_tuning_activity(mode: u8, pull: bool) {
    let t = Tmp::new();
    // The copy must last long enough for the observations asserted below. At
    // 4 MiB/s this takes 16 s. A busy macOS runner records fewer than 20
    // observations in 4 s.
    for n in 0..8192 {
        write(&t.path(&format!("src/{n}")), &prng(8192, 8000 + n));
    }
    let history = t.path("history.sqlite");
    let out = automatic_command(&t, mode, pull, "4M")
        .arg("--no-compress")
        .env("SYQ_TUNING_CACHE", t.path("tuning.json"))
        .env("SYQ_TUNING_HISTORY", &history)
        .env("SYQ_TEST_TUNE_SAMPLE_MS", "100")
        .args(paths(&t, pull, true))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let db = rusqlite::Connection::open(history).unwrap();
    let observations: Vec<serde_json::Value> = db
        .prepare("SELECT data FROM events WHERE json_extract(data,'$.kind')='observation'")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|row| serde_json::from_str(&row.unwrap()).unwrap())
        .collect();
    assert!(observations.len() >= 20, "{out:?}");
    let active = observations
        .iter()
        .filter(|event| event["data"]["rate"].as_f64().unwrap() > 0.0)
        .count();
    assert!(
        active * 2 > observations.len(),
        "bursty completion accounting: {observations:?}"
    );
    // Workers may claim the entire queue before the first observation.
    // Those samples still verify accounting, but the remaining-work gate
    // can exclude them from worker-count comparisons and cache inference.
    // Learning eligibility is tested separately with sufficient queued work.
    let mode: String = db
        .query_row("SELECT mode FROM runs LIMIT 1", [], |row| row.get(0))
        .unwrap();
    assert!(mode.contains("bandwidth=4194304;"), "{mode}");
    assert!(
        mode.contains("bandwidth-accounting=transport-v1;activity=wire-bytes-v1"),
        "{mode}"
    );
}

/// A copy of `src/file` whose helpers on the server note their processes in
/// `helpers`, after `first`, which their shell runs before. Their sockets stay
/// in the fixture.
fn copy_with_helpers(t: &Tmp, first: &str, pull: bool, limits: &str) -> Command {
    let helper = t.path("helper");
    let syq = env!("CARGO_BIN_EXE_syq");
    let noted = t.s("helpers");
    executable(
        &helper,
        format!("#!/bin/sh\necho $$ >>'{noted}'\n{first}\nexec '{syq}' \"$@\"\n").as_bytes(),
    );
    let temporary = t.runtime();
    fs::create_dir_all(&temporary).unwrap();
    let mut command = Command::new(syq);
    command
        .args(["cp", "--no-progress", "--no-tcp", "--rsh"])
        .arg(fake_rsh(t))
        .arg("--syq-path")
        .arg(&helper)
        .args(["--resource-limits", limits])
        .args(
            pull.then_some(["--from", "127.0.0.1"])
                .into_iter()
                .flatten(),
        )
        .args(["--srcs-in", &t.s("src")])
        .args(
            (!pull)
                .then_some(["--to", "127.0.0.1"])
                .into_iter()
                .flatten(),
        )
        .args(["--into", &t.s("dst")])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("TMPDIR", temporary)
        .env_remove("XDG_RUNTIME_DIR");
    command
}

/// The source's helper keeps the copy's limit for the workers, and ends with
/// the connection that the copy started with. A worker that finds it gone says
/// so. When it ended without a word, the copy took the server for a busy one
/// and went on trying, for longer than this waits.
#[test]
fn a_capped_download_ends_soon_after_its_first_connection_is_lost() {
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        let t = Tmp::new();
        let contents = prng(6 << 20, 4171);
        write(&t.path("src/file"), &contents);
        let mut child = copy_with_helpers(&t, "", true, "bandwidth=500K,workers=2")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        let begun = || {
            let partials = fs::read_dir(t.path("dst")).into_iter().flatten();
            partials
                .filter_map(|entry| fs::read(entry.unwrap().path()).ok())
                .any(|partial| partial.iter().any(|&byte| byte != 0))
        };
        wait_for("the first data", Duration::from_secs(60), || {
            assert!(child.try_wait().unwrap().is_none(), "the copy ended early");
            begun()
        });
        // The login ends, and everything on it. A helper that is killed leaves its
        // socket behind.
        let pids = fs::read_to_string(t.path("helpers")).unwrap();
        assert!(pids.lines().count() > 1, "{pids}");
        for pid in pids.lines() {
            unsafe { libc::kill(pid.parse().unwrap(), signal) };
        }
        let out = wait_for_child_output(child, Duration::from_secs(12));
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let stderr = stderr_of(&out);
        let ended = "127.0.0.1: the connection that this copy started with has ended: \
                 initialize source worker: cannot reach the helper that this copy started with";
        assert!(stderr.contains(ended), "{stderr}");
        assert!(!t.path("dst/file").exists());

        assert_output_ok(&copy_with_helpers(&t, "", true, "workers=2").run().unwrap());
        assert!(read(&t.path("dst/file")) == contents);
    }
}

/// Nothing can take the place of the connection that a copy started with. So say what
/// to do, and that it works.
#[test]
fn an_upload_that_loses_its_first_connection_says_how_to_finish_it() {
    let t = Tmp::new();
    let contents = prng(6 << 20, 4173);
    write(&t.path("src/file"), &contents);
    let mut child = copy_with_helpers(&t, "", false, "bandwidth=500K,workers=2")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for("the partial file", Duration::from_secs(60), || {
        assert!(child.try_wait().unwrap().is_none(), "the copy ended early");
        t.path("dst").exists() && !partial_files(&t.path("dst")).is_empty()
    });
    let pids = fs::read_to_string(t.path("helpers")).unwrap();
    for pid in pids.lines() {
        unsafe { libc::kill(pid.parse().unwrap(), libc::SIGKILL) };
    }
    let out = wait_for_child_output(child, Duration::from_secs(30));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = stderr_of(&out);
    let advice = "syq: the connection to 127.0.0.1 was lost before the copy was finished. \
                  Run the same command again: it goes on where this one stopped.\n";
    assert!(stderr.ends_with(advice), "{stderr}");
    assert_eq!(
        stderr.matches("Run the same command").count(),
        1,
        "{stderr}"
    );
    assert!(!t.path("dst/file").exists());

    let again = copy_with_helpers(&t, "", false, "workers=2").run().unwrap();
    assert_output_ok(&again);
    assert!(!stderr_of(&again).contains("was lost"), "{again:?}");
    assert!(read(&t.path("dst/file")) == contents);
}

/// One name can stand for several machines. A worker whose login reaches
/// another one than the copy started with finds no helper there, and the next
/// login may reach the right one.
#[test]
fn a_worker_that_reaches_another_machine_logs_in_again() {
    for (pull, limits) in [
        (true, "bandwidth=1G,workers=1"),
        (true, "workers=1"),
        (false, "workers=1"),
    ] {
        let t = Tmp::new();
        let contents = prng(6 << 20, 4172);
        write(&t.path("src/file"), &contents);
        let elsewhere = t.path("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        // The copy's second login is its worker's first.
        let second = format!(
            "test \"$(wc -l <'{}')\" -ne 2 || export TMPDIR='{}'",
            t.s("helpers"),
            elsewhere.display()
        );
        let out = copy_with_helpers(&t, &second, pull, limits).run().unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == contents, "{pull} {limits}");
        let helpers = fs::read_to_string(t.path("helpers")).unwrap();
        assert_eq!(helpers.lines().count(), 3, "{pull} {limits}: {helpers}");
    }
}

/// A copy with one worker. Each time that a server has carried out `after` requests of
/// this kind, its connection is lost, `times` in all. Such a loss counts as the first
/// again if the connection had worked for `steady` milliseconds, or else for a minute.
#[cfg(debug_assertions)]
fn losing_connections(
    t: &Tmp,
    pull: bool,
    (request, after, times): (&str, usize, usize),
    steady: Option<u64>,
) -> Command {
    let mut command = copy_with_helpers(t, "", pull, "bandwidth=3M,workers=1");
    let tuning = match request {
        "write" | "read" => Some("--performance-tuning=copy-path=ranges,request-size=64K"),
        // A loss throws away the batch of small files that is under way.
        "put-small-batch" => Some("--performance-tuning=batch-files=50"),
        _ => None,
    };
    command
        .env("SYQ_TEST_DROP_AFTER_REQUEST", request)
        .env("SYQ_TEST_DROP_AFTER_N_REQUESTS", after.to_string())
        .env("SYQ_TEST_DROP_TIMES", times.to_string())
        .env("SYQ_TEST_DROP_MARKER", t.path("marker"))
        .env("SYQ_TEST_DESTINATION_WRITES", t.path("writes"))
        .envs(steady.map(|steady| ("SYQ_TEST_STEADY_CONNECTION_MS", steady.to_string())))
        .args(tuning)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// How many times the copy has announced that it opens a lost connection again.
#[cfg(debug_assertions)]
fn reopened(out: &Output, how: &str) -> usize {
    let announced = format!("connection dropped; reopening{how}");
    stderr_of(out).matches(&announced).count()
}

/// How many ranges have been written.
#[cfg(debug_assertions)]
fn ranges_written(t: &Tmp) -> usize {
    let writes = fs::read_to_string(t.path("writes")).unwrap_or_default();
    writes.lines().count()
}

/// Lose the connection four times, each time after it has answered several requests.
#[cfg(debug_assertions)]
fn outlasts_losses(pull: bool, request: &str, files: usize) {
    const LOSSES: usize = 4;
    let t = Tmp::new();
    let size = (6 << 20) / files;
    for i in 0..files {
        write(&t.path(&format!("src/f{i}")), &prng(size, i as u64));
    }
    let out = losing_connections(&t, pull, (request, 8, LOSSES), Some(1))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(reopened(&out, " in 1s"), LOSSES, "{}", stderr_of(&out));
    for i in 0..files {
        let copied = read(&t.path(&format!("dst/f{i}")));
        assert!(copied == prng(size, i as u64), "f{i}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_long_upload_outlasts_losses_that_are_far_apart() {
    outlasts_losses(false, "write", 1);
}

#[cfg(debug_assertions)]
#[test]
fn a_long_download_outlasts_losses_that_are_far_apart() {
    outlasts_losses(true, "read", 1);
}

#[cfg(debug_assertions)]
#[test]
fn a_long_upload_of_small_files_outlasts_losses_that_are_far_apart() {
    outlasts_losses(false, "put-small-batch", 2000);
}

/// The same losses end the copy if they come within a minute, although it has got
/// further each time.
#[cfg(debug_assertions)]
#[test]
fn a_copy_ends_when_its_connection_is_lost_soon_again_and_again() {
    let t = Tmp::new();
    write(&t.path("src/file"), &prng(6 << 20, 4173));
    let out = losing_connections(&t, false, ("write", 8, 4), None)
        .run()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(reopened(&out, ""), 2, "{}", stderr_of(&out));
    assert_eq!(ranges_written(&t), 3 * 8);
}

/// Nor does it work while it is silent, however long it stays open.
#[cfg(debug_assertions)]
#[test]
fn a_connection_that_went_silent_has_not_worked_until_it_was_lost() {
    let t = Tmp::new();
    // Far more than is copied before the third loss.
    write(&t.path("src/file"), &prng(64 << 20, 4174));
    // This test ends the connections itself.
    let never = ("read", usize::MAX, 1);
    let mut child = losing_connections(&t, true, never, Some(4000))
        .start()
        .unwrap();
    for nth in 1..=3 {
        let mut wait = |what: &str, ready: &dyn Fn() -> bool| {
            wait_for(what, Duration::from_secs(60), || {
                assert!(child.try_wait().unwrap().is_none(), "the copy has ended");
                ready()
            });
        };
        // The first one serves the control connection.
        let helpers = || fs::read_to_string(t.path("helpers")).unwrap_or_default();
        wait("a connection", &|| helpers().lines().count() > nth);
        let before = ranges_written(&t);
        wait("an answer", &|| ranges_written(&t) > before);
        let helper = helpers().lines().last().unwrap().parse().unwrap();
        if nth == 3 {
            unsafe { libc::kill(helper, libc::SIGSTOP) };
            std::thread::sleep(Duration::from_millis(4500));
            assert!(child.try_wait().unwrap().is_none(), "the copy has ended");
        }
        unsafe { libc::kill(helper, libc::SIGKILL) };
    }
    let out = wait_for_child_output(child, Duration::from_secs(60));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(reopened(&out, ""), 2, "{}", stderr_of(&out));
}

/// A loss throws away a check for equal contents that was not over, however long the
/// connection has worked on it. Such losses add up, or the copy would never end.
#[cfg(debug_assertions)]
#[test]
fn a_copy_that_gets_no_further_ends_at_the_third_loss() {
    let t = Tmp::new();
    let contents = prng(80 << 20, 4175);
    write(&t.path("src/file"), &contents);
    write(&t.path("dst/file"), &contents);
    set_mtime(&t.path("dst/file"), 1);
    let out = losing_connections(&t, false, ("hash-and-hold", 2, 4), Some(0))
        .run()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(reopened(&out, ""), 2, "{}", stderr_of(&out));
}

/// Under a cap, a directory goes over the control connection only when that takes at most
/// about a second at the cap. Without a cap it takes any small copy.
#[test]
fn a_capped_directory_uses_the_control_connection_only_within_a_second() {
    // Rate, bytes in each of two files, and whether the control connection takes them.
    for (rate, len, on_control) in [
        ("256K", 96 << 10, true),
        ("256K", 160 << 10, false),
        ("0", 160 << 10, true),
    ] {
        let t = Tmp::new();
        for n in 0..2 {
            write(&t.path(&format!("src/{n}")), &prng(len, 4441 + n));
        }
        let start = std::time::Instant::now();
        let out = automatic_command(&t, 1, false, rate)
            .args(["--stats", "--no-compress"])
            .args(paths(&t, false, true))
            .run()
            .unwrap();
        assert_output_ok(&out);
        for n in 0..2 {
            assert!(read(&t.path(&format!("dst/{n}"))) == prng(len, 4441 + n));
        }
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).contains("connections: none"),
            on_control,
            "{rate} {len}: {out:?}"
        );
        // Either way keeps to the cap: 192 KiB takes 0.75 s at 256 KiB/s.
        if rate != "0" {
            let least = Duration::from_millis(2 * len as u64 * 900 / (256 << 10));
            assert!(
                start.elapsed() >= least,
                "{rate} {len} exceeded the cap: {out:?}"
            );
        }
    }
}

/// Only file data keeps to a limit. The names in the first request count towards what may
/// go along with them, and the last metadata of the directories goes at once.
#[cfg(debug_assertions)]
#[test]
fn a_cap_does_not_slow_down_names_and_directories() {
    let t = Tmp::new();
    for n in 0..200 {
        write(&t.path(&format!("src/directory-{n}/file")), b"");
    }
    write(&t.path("src/changes"), &prng(100, 1));
    let copy = |rate: &str, paced: &str| {
        let out = automatic_command(&t, 1, false, rate)
            .args(["--no-compress", "--copy-metadata=mtime"])
            .env("SYQ_TEST_PACED_BYTES", t.path(paced))
            .args(paths(&t, false, true))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        let paced = fs::read_to_string(t.path(paced)).unwrap_or_default();
        paced
            .lines()
            .map(|bytes| bytes.parse::<usize>().unwrap())
            .sum::<usize>()
    };
    copy("0", "first");
    write(&t.path("src/changes"), &prng(101, 2));
    // 2 KiB in each second.
    let paced = copy("2", "second");
    assert!((101..1000).contains(&paced), "{paced}");
}

/// The last metadata of the directories does not wait for the limit, but a file that has
/// to go again then does.
#[cfg(debug_assertions)]
#[test]
fn a_cap_holds_for_a_file_that_goes_again() {
    let t = Tmp::new();
    let new = prng(384 << 10, 4451);
    let mut old = new.clone();
    old[5] ^= 1;
    write(&t.path("src/file"), &new);
    write(&t.path("dst/file"), &old);
    set_mtime(&t.path("dst/file"), 1_500_000_000);
    let child = automatic_command(&t, 1, false, "2M")
        .args(["--no-compress", "--copy-metadata=mtime"])
        .env("SYQ_TEST_PACED_BYTES", t.path("paced"))
        .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
        .env("SYQ_TEST_HASHED_AHEAD_READY_FILE", t.path("ready"))
        .env("SYQ_TEST_HASHED_AHEAD_CONTINUE_FILE", t.path("continue"))
        .args(paths(&t, false, true))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    let ready = || t.path("ready").exists();
    wait_for("the hashes", Duration::from_secs(30), ready);
    // The copy was going to keep this block.
    old[300 << 10] ^= 1;
    fs::write(t.path("dst/file"), &old).unwrap();
    release_confinement_barrier(&t.path("continue"));
    let out = child.wait_with_output().unwrap();
    assert_output_ok(&out);
    assert!(read(&t.path("dst/file")) == new);
    let paced = paced_bytes(&t);
    assert!(paced > new.len(), "{paced}: {out:?}");
}
