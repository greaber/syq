use super::*;

#[cfg(debug_assertions)]
#[test]
fn self_copy_guard_does_not_reject_a_destination_outside_the_moved_source() {
    let t = Tmp::new();
    write(&t.path("src/original"), b"original");
    let ready = t.path("source-ready");
    let continuation = t.path("continue");
    let source = format!("{}/", t.s("src"));
    let destination = format!("{}/", t.s("src/out"));

    let mut child = compat_command()
        .args([
            "-a",
            "--performance-tuning",
            "workers=1",
            &source,
            &destination,
            "--no-progress",
        ])
        .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
        .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();

    wait_for_confinement_marker(&mut child, &ready, "source roots");

    fs::rename(t.path("src"), t.path("selected-and-moved")).unwrap();
    fs::create_dir(t.path("src")).unwrap();

    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("src/out/original")), b"original");
}

// The expected tuner trajectory depends on measured loopback throughput and
// is calibrated for Linux runners.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn live_warming_retirement_and_post_sample_recovery_stay_consistent() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    let data: Vec<u8> = (0..2 * 1024 * 1024)
        .map(|offset| (offset % 251) as u8)
        .collect();
    fs::create_dir_all(t.path("src")).unwrap();
    // The first copy only leaves a run for the tuning history to seed, so it
    // copies two files. The measured copy has twenty: the tuner compares
    // worker counts only while a file is left for each worker, and on a
    // loaded runner it may climb to eight or more workers before the
    // bandwidth plateau shows; with ten files too few could be left by then
    // for it to try fewer.
    let (seeding, files) = (2, 20);
    for index in 0..seeding {
        write(&t.path(&format!("src/file-{index}")), &data);
    }
    let remote = format!("fake:{}", t.s("dst"));
    let marker = t.path("drop-after-samples");
    let cache = t.path("tuning.json");

    let mut command = compat_command();
    command
        .arg("-e")
        .arg(&rsh)
        .args([
            "--syq-no-tcp",
            "--no-compress",
            "-a",
            "--syq-no-bootstrap",
            "--block-size=64K",
            "--resource-limits=bandwidth=4M",
            "--stats",
            &t.s("src/"),
            &remote,
            "--no-progress",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("SYQ_TUNING_CACHE", &cache)
        // Keep the history's route key independent of the host network.
        .env("SYQ_TEST_TUNING_NETWORK", "")
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_TUNE_SAMPLE_MS", "50");
    assert_output_ok(&command.run().unwrap());
    tuning::seed_start_from_last_run(&cache, 2);
    fs::remove_dir_all(t.path("dst")).unwrap();
    for index in seeding..files {
        write(&t.path(&format!("src/file-{index}")), &data);
    }
    let out = command
        .env("SYQ_TEST_DROP_AFTER_REQUEST", "write")
        .env("SYQ_TEST_DROP_AFTER_N_REQUESTS", "32")
        .env("SYQ_TEST_DROP_MARKER", &marker)
        .run()
        .unwrap();

    assert_output_ok(&out);
    assert!(marker.exists());
    for index in 0..files {
        assert_eq!(read(&t.path(&format!("dst/file-{index}"))), data);
    }
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("connection dropped; reopening"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    // The measured count is a starting guess: discover with doubling, then
    // exercise retirement by probing a lower count on the bandwidth plateau.
    assert!(
        stderr.contains("2 -> 4 workers (candidate ready"),
        "{stderr}"
    );
    let preparation = stderr
        .find("preparing 4 connections ahead of probe")
        .expect("prepare the upward candidate while still measuring two workers");
    let decision = stderr
        .find("candidate 2 -> 4 workers")
        .expect("the later measurement should select four workers");
    assert!(preparation < decision, "{stderr}");
    // One activated downward transition exercises retirement. Useful upward
    // probes may first raise the count above four; the exact counts and final
    // choice depend on measured throughput, especially around the failure.
    let retired = stderr.lines().any(|line| {
        let Some(transition) = line.strip_prefix("syq: tune: ") else {
            return false;
        };
        let mut words = transition.split_whitespace();
        matches!(
            (
                words.next().and_then(|word| word.parse::<usize>().ok()),
                words.next(),
                words.next().and_then(|word| word.parse::<usize>().ok()),
                words.next(),
            ),
            (Some(before), Some("->"), Some(after), Some("workers")) if after < before
        )
    });
    assert!(retired, "{stderr}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("connections: auto:"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn dir_into_missing_dest_creates_basename() {
    let t = Tmp::new();
    make_tree(&t.path("src"));
    run_ok(&["-a", &t.s("src"), &t.s("dst")]);
    assert!(t.path("dst/src").is_dir(), "expected dst/src to be created");
    assert_same_tree(&t.path("src"), &t.path("dst/src"));
}

#[test]
fn trailing_slash_copies_contents() {
    let t = Tmp::new();
    make_tree(&t.path("src"));
    run_ok(&["-a", &t.s("src/"), &t.s("dst")]);
    assert!(t.path("dst/hello.txt").is_file());
    assert!(!t.path("dst/src").exists());
    assert_same_tree(&t.path("src"), &t.path("dst"));
}

#[test]
fn single_file_to_new_name() {
    let t = Tmp::new();
    write(&t.path("src/f.txt"), b"data");
    set_mtime(&t.path("src/f.txt"), 1_600_000_000);
    let output = run_ok(&["-a", "--stats", &t.s("src/f.txt"), &t.s("out.txt")]);
    assert!(
        output.contains("connections: auto: settled at 1 (path 1, peak 1)"),
        "{output}"
    );
    assert_eq!(read(&t.path("out.txt")), b"data");
    assert_same_tree(&t.path("src/f.txt"), &t.path("out.txt"));
}

#[test]
fn multiple_sources_into_new_dest() {
    let t = Tmp::new();
    write(&t.path("src/f.txt"), b"data");
    write(&t.path("src/d/x"), b"x");
    write(&t.path("src/d/y/z"), b"z");
    run_ok(&["-a", &t.s("src/f.txt"), &t.s("src/d"), &t.s("dst")]);
    assert!(t.path("dst").is_dir());
    assert_eq!(read(&t.path("dst/f.txt")), b"data");
    assert_same_tree(&t.path("src/d"), &t.path("dst/d"));
}

#[test]
fn multiple_sources_require_dir_dest() {
    let t = Tmp::new();
    write(&t.path("src/f.txt"), b"data");
    write(&t.path("src/g.txt"), b"data");
    write(&t.path("dst"), b"a file");
    let out = syq(&["-a", &t.s("src/f.txt"), &t.s("src/g.txt"), &t.s("dst")]);
    assert!(!out.status.success());
    assert_eq!(read(&t.path("dst")), b"a file");
}

#[test]
fn rerun_transfers_nothing() {
    let t = Tmp::new();
    make_tree(&t.path("src"));
    let out = run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert!(transferred(&out) > 0);
    let out = run_ok(&["-av", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(
        transferred(&out),
        0,
        "second run should transfer nothing: {out}"
    );
    assert_same_tree(&t.path("src"), &t.path("dst"));
}

#[test]
fn unreadable_source_reports_error_but_continues() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root can read anything
    }
    let t = Tmp::new();
    write(&t.path("src/ok.txt"), b"fine");
    write(&t.path("src/secret.txt"), b"nope");
    write(&t.path("src/also_ok.txt"), b"fine too");
    fs::set_permissions(t.path("src/secret.txt"), fs::Permissions::from_mode(0o000)).unwrap();
    let out = syq(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(
        out.status.code(),
        Some(23),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("secret.txt"), "{err}");
    assert_eq!(read(&t.path("dst/ok.txt")), b"fine");
    assert_eq!(read(&t.path("dst/also_ok.txt")), b"fine too");
    assert!(!t.path("dst/secret.txt").exists());
}

#[test]
fn file_over_nonempty_destination_directory_reports_error_without_panicking() {
    let t = Tmp::new();
    write(&t.path("src/foo"), b"source");
    write(&t.path("dest/foo/keep"), b"keep");

    let out = syq(&[
        "--performance-tuning",
        "workers=1",
        &t.s("src/foo"),
        &t.s("dest"),
    ]);

    assert_eq!(out.status.code(), Some(23));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot replace directory"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
    assert_eq!(read(&t.path("dest/foo/keep")), b"keep");
}

#[test]
fn file_onto_itself_is_allowed_noop() {
    let t = Tmp::new();
    write(&t.path("f"), b"hello");
    run_ok(&["-a", "--inplace", &t.s("f"), &t.s("f")]);
    assert_eq!(read(&t.path("f")), b"hello");
}

#[test]
fn untransferred_entries_yield_to_another_source() {
    let t = Tmp::new();
    std::os::unix::fs::symlink(
        "nowhere",
        t.path("a/x")
            .parent()
            .map(|p| {
                fs::create_dir_all(p).unwrap();
                t.path("a/x")
            })
            .unwrap(),
    )
    .unwrap();
    write(&t.path("b/x"), b"hi");
    // No -l: a/x is skipped and must not block b/x (either order).
    run_ok(&["-r", &t.s("a/"), &t.s("b/"), &t.s("dst")]);
    assert_eq!(read(&t.path("dst/x")), b"hi");
    run_ok(&["-r", &t.s("b/"), &t.s("a/"), &t.s("dst2")]);
    assert_eq!(read(&t.path("dst2/x")), b"hi");
    // But a real conflict is still one.
    write(&t.path("c/x"), b"other");
    let out = syq(&["-r", &t.s("b/"), &t.s("c/"), &t.s("dst3")]);
    assert_eq!(out.status.code(), Some(1));
}

// Ordinary copies keep no historical completion state: the current destination
// determines what a later invocation repairs.
#[test]
fn ordinary_rerun_reconciles_destination() {
    let t = Tmp::new();
    write(&t.path("src/f.bin"), b"hello world");
    set_mtime(&t.path("src/f.bin"), 1_600_000_000);
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    fs::remove_file(t.path("dst/f.bin")).unwrap();
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(read(&t.path("dst/f.bin")), b"hello world");
}

#[test]
fn ordinary_copy_needs_no_writable_history_directory() {
    let t = Tmp::new();
    write(&t.path("src/f"), b"data");
    // A regular file cannot contain an application state directory. Ordinary
    // copies must ignore both locations because they keep no history.
    write(&t.path("not-a-directory"), b"occupied");
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src/"), &t.s("dst/")])
        .env("XDG_STATE_HOME", t.s("not-a-directory"))
        .env("HOME", t.s("not-a-directory"))
        .run()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(read(&t.path("dst/f")), b"data");
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn copy_local_unsupported_filesystems_retain_ranges() {
    let t = Tmp::new();
    write(&t.path("src/file"), &prng(5 << 20, 460));
    write(&t.path("src/other"), &prng(5 << 20, 461));
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src/"), &t.s("dst/")])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "unsupported")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 0);
    assert!(observed["range_requests"].as_u64().unwrap() > 0);
    assert!(partial_files(&t.0).is_empty());
}

/// A copy of `src/file` into `dst`, which goes `way` and pauses before it reads the source.
#[cfg(debug_assertions)]
struct PausedCopy {
    child: std::process::Child,
    ready: PathBuf,
    resume: PathBuf,
}

#[cfg(debug_assertions)]
impl PausedCopy {
    fn start(t: &Tmp, way: &str, options: &[&str]) -> Self {
        let (ready, resume) = (t.path("ready"), t.path("resume"));
        let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"));
        copy.args(["cp", "--no-progress"]).args(options);
        if way != "local" {
            copy.arg("--rsh")
                .arg(fake_rsh(t))
                .args(["--syq-path", env!("CARGO_BIN_EXE_syq")]);
        }
        if way == "down" {
            copy.args(["--from", "127.0.0.1"]);
        }
        copy.args(["--srcs-in", &t.s("src")]);
        if way == "up" {
            copy.args(["--to", "127.0.0.1"]);
        }
        let child = copy
            .args(["--into", &t.s("dst")])
            .env("FAKE_REMOTE_HOME", t.path("home"))
            .env("SYQ_TEST_SOURCE_READ_READY_FILE", &ready)
            .env("SYQ_TEST_SOURCE_READ_CONTINUE_FILE", &resume)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        Self {
            child,
            ready,
            resume,
        }
    }

    /// Wait until it is about to read, and then `change` the source.
    fn before_a_read(&mut self, change: impl FnOnce()) {
        wait_for_confinement_marker(&mut self.child, &self.ready, "a read");
        fs::remove_file(&self.ready).unwrap();
        change();
    }

    /// Let it read once.
    fn read_once(&self) {
        let once = self.resume.with_extension("once");
        write(&once, b"once");
        fs::rename(&once, &self.resume).unwrap();
    }

    /// Let it go on to its end.
    fn finish(self) -> Output {
        write(&self.resume, b"continue");
        self.child.wait_with_output().unwrap()
    }
}

/// What is left of it can't be read as planned. The copy starts over with what is there now,
/// whether it compares blocks with an older file or not.
#[cfg(debug_assertions)]
#[test]
fn a_source_that_gets_shorter_is_copied_again() {
    let ranges = "--performance-tuning=copy-path=ranges,workers=4";
    let blocks = "--transfer-strategy=aligned-block";
    let cases = [
        (&[ranges][..], 24 << 20, false),
        (&[ranges, "--in-place=new"], 24 << 20, false),
        (&[blocks, "--performance-tuning=workers=4"], 24 << 20, true),
        (&[blocks, "--in-place=update"], 24 << 20, true),
        // These go together with others.
        (&[], 20_000, false),
        (&[], 20_000, true),
        (&[], 1 << 20, false),
        (&[], 1 << 20, true),
    ];
    let shorten = |options: &[&str], size: usize, is_update: bool, way: &str, to: usize| {
        let case = format!("{way} {options:?} {size} {is_update} {to}");
        let t = Tmp::new();
        let (src, dst) = (t.path("src/file"), t.path("dst/file"));
        let first = prng(size, 460);
        write(&src, &first);
        set_mtime(&src, 1_600_000_000);
        if is_update {
            // Every other part is the same.
            let mut old = first;
            for part in old.chunks_mut(size / 12) {
                let half = part.len() / 2;
                part[..half].fill(7);
            }
            write(&dst, &old);
        }
        let mut copy = PausedCopy::start(&t, way, options);
        let shorter = prng(to, 461);
        copy.before_a_read(|| write(&src, &shorter));
        let out = copy.finish();
        assert_output_ok(&out);
        let said = stderr_of(&out);
        assert!(
            said.contains("changed during transfer, retrying"),
            "{case}: {said}"
        );
        assert!(read(&dst) == shorter, "{case}");
        assert!(partial_files(&t.path("dst")).is_empty(), "{case}");
    };
    std::thread::scope(|scope| {
        for (options, size, is_update) in cases {
            for (way, to) in [("up", size / 8 + 5), ("down", size / 8 + 5), ("local", 0)] {
                // Others on one machine are left to the kernel.
                if way != "local" || options.contains(&ranges) {
                    scope.spawn(move || shorten(options, size, is_update, way, to));
                }
            }
        }
    });
}

/// It gives up after three attempts, and the old file stays.
#[cfg(debug_assertions)]
#[test]
fn a_source_that_keeps_getting_shorter_is_not_published() {
    let ranges = "--performance-tuning=copy-path=ranges,workers=1,request-size=4M";
    for (way, options) in [("local", &[ranges][..]), ("up", &[ranges])] {
        let t = Tmp::new();
        let unit = 1 << 20;
        write(&t.path("src/file"), &prng(4 * unit, 462));
        write(&t.path("src/later"), b"a small file");
        write(&t.path("dst/file"), b"old");
        let mut copy = PausedCopy::start(&t, way, options);
        for left in [3, 2, 1] {
            copy.before_a_read(|| {
                let src = OpenOptions::new().write(true).open(t.path("src/file"));
                src.unwrap().set_len((left * unit) as u64).unwrap();
            });
            if left > 1 {
                copy.read_once();
            }
        }
        let out = copy.finish();
        let said = stderr_of(&out);
        assert_eq!(out.status.code(), Some(23), "{way} {options:?}: {said}");
        assert_eq!(
            said.matches("retrying").count(),
            2,
            "{way} {options:?}: {said}"
        );
        assert_eq!(read(&t.path("dst/file")), b"old", "{way} {options:?}");
        assert_eq!(read(&t.path("dst/later")), b"a small file", "{way}");
    }
}

/// A copy in place that had to begin again removes its source all the same.
#[cfg(debug_assertions)]
#[test]
fn a_source_that_gets_shorter_is_removed_after_a_copy_in_place() {
    for is_update in [false, true] {
        for late in [false, true] {
            let case = format!("update={is_update} late={late}");
            let t = Tmp::new();
            let (src, dst) = (t.path("src"), t.path("dst"));
            write(&src, &prng(8 << 20, 465));
            if is_update {
                write(&dst, &prng(3 << 20, 466));
            }
            let (ready, resume) = (t.path("ready"), t.path("resume"));
            let moment = if late {
                "SOURCE_RECHECK"
            } else {
                "SOURCE_READ"
            };
            let mut child = compat_command()
                .args(["-t", "--no-progress", "--inplace", "--remove-source-files"])
                .args([
                    "--performance-tuning=copy-path=ranges",
                    &t.s("src"),
                    &t.s("dst"),
                ])
                .env(format!("SYQ_TEST_{moment}_READY_FILE"), &ready)
                .env(format!("SYQ_TEST_{moment}_CONTINUE_FILE"), &resume)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            wait_for_confinement_marker(&mut child, &ready, moment);
            let shorter = prng(1 << 20, 467);
            write(&src, &shorter);
            write(&resume, b"continue");
            let out = child.wait_with_output().unwrap();
            assert_output_ok(&out);
            assert!(
                stderr_of(&out).contains("changed during transfer"),
                "{case}"
            );
            assert!(read(&dst) == shorter, "{case}");
            assert!(!src.exists(), "{case}");
        }
    }
}

/// The source becomes again what the destination was, whose size and time then tell nothing.
#[cfg(debug_assertions)]
#[test]
fn a_source_that_is_restored_while_it_is_copied_in_place_is_copied_again() {
    let old = prng(6 << 20, 463);
    let new = prng(24 << 20, 464);
    for linked in [false, true] {
        for way in ["local", "up"] {
            let case = format!("{way} linked={linked}");
            let t = Tmp::new();
            let (src, dst) = (t.path("src/file"), t.path("dst/file"));
            write(&src, &new);
            if linked {
                fs::hard_link(&src, t.path("elsewhere")).unwrap();
            }
            write(&dst, &old);
            set_mtime(&dst, 1_500_000_000);
            let tuning = "copy-path=ranges,workers=1,request-size=1M,pipeline-depth=1";
            let results = t.s("results");
            let options = [
                "--in-place=update",
                "--copy-metadata=hardlinks",
                "--performance-tuning",
                tuning,
                "--results",
                &results,
            ];
            let mut copy = PausedCopy::start(&t, way, &options);
            for _ in 0..4 {
                copy.before_a_read(|| {});
                copy.read_once();
            }
            copy.before_a_read(|| {
                write(&src, &old);
                set_mtime(&src, 1_500_000_000);
            });
            let out = copy.finish();
            assert_output_ok(&out);
            assert!(read(&dst) == old, "{case}");
            assert_eq!(fs::metadata(&dst).unwrap().mtime(), 1_500_000_000, "{case}");
            let summary = String::from_utf8_lossy(&out.stdout);
            assert!(summary.contains("transferred 1 file"), "{case}: {summary}");
            let results = String::from_utf8(read(&t.path("results"))).unwrap();
            assert!(results.contains("\"transfer_file\""), "{case}: {results}");
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_source_that_gets_shorter_in_a_local_disk_copy_is_copied_again() {
    let t = Tmp::new();
    write(&t.path("src/small"), b"parallel file work");
    write(&t.path("src/file"), &prng(8 << 20, 457));
    let ready = t.path("written");
    let resume = t.path("continue");
    let mut child = compat_command()
        .args(["-a", "--no-progress", &t.s("src/"), &t.s("dst/")])
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "local")
        .env("SYQ_TEST_COPY_LOCAL_WRITTEN_FILE", &ready)
        .env("SYQ_TEST_COPY_LOCAL_CONTINUE_FILE", &resume)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !ready.exists() && std::time::Instant::now() < deadline {
        assert!(child.try_wait().unwrap().is_none());
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(ready.exists(), "copy did not reach the first-write barrier");
    File::create(t.path("src/file")).unwrap();
    write(&resume, b"continue");
    let out = child.wait_with_output().unwrap();
    assert_output_ok(&out);
    assert!(stderr_of(&out).contains("changed during transfer, retrying"));
    assert_eq!(read(&t.path("dst/file")), b"");
    assert!(partial_files(&t.path("dst")).is_empty());
}

#[test]
fn copy_onto_itself_among_sources_is_order_independent() {
    let t = Tmp::new();
    write(&t.path("src/a"), b"a");
    write(&t.path("dst/a"), b"a");
    // Naming the destination file as a source, together with a different file
    // for the same path, is a conflict in either order: dst/a would be lost.
    write(&t.path("src/a"), b"changed");
    for args in [
        [&t.s("src/"), &t.s("dst/a"), &t.s("dst/")],
        [&t.s("dst/a"), &t.s("src/"), &t.s("dst/")],
    ] {
        let out = syq(&["-r", args[0], args[1], args[2]]);
        assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
        assert_eq!(read(&t.path("dst/a")), b"a", "untouched");
    }
    // The destination file alone, given twice over two sources, is a no-op.
    fs::create_dir_all(t.path("h")).unwrap();
    fs::hard_link(t.path("dst/a"), t.path("h/a")).unwrap();
    run_ok(&["-r", &t.s("dst/a"), &t.s("h/"), &t.s("dst/")]);
    assert_eq!(read(&t.path("dst/a")), b"a");
    // Two different files onto one destination is still a collision.
    write(&t.path("src2/a"), b"different");
    let out = syq(&["-r", &t.s("src/"), &t.s("src2/"), &t.s("dst3/")]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn cross_source_collision_is_detected_before_any_change() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("a")).unwrap();
    std::os::unix::fs::symlink("nowhere", t.path("a/x")).unwrap();
    write(&t.path("a/other"), b"o");
    write(&t.path("b/x/inside"), b"i");
    write(&t.path("dst/x"), b"precious file");
    let out = syq(&["-a", &t.s("a/"), &t.s("b/"), &t.s("dst")]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(stderr_of(&out).contains("refusing to clobber"));
    assert_eq!(
        read(&t.path("dst/x")),
        b"precious file",
        "nothing was written"
    );
    assert!(
        !t.path("dst/other").exists(),
        "nothing from either source was applied"
    );
}

#[test]
fn destination_walk_errors_disable_deletion() {
    let t = Tmp::new();
    write(&t.path("src/a"), b"a");
    write(&t.path("dst/gone"), b"an ordinary extra");
    write(&t.path("dst/dark/inside"), b"unknown contents");
    fs::set_permissions(t.path("dst/dark"), fs::Permissions::from_mode(0o000)).unwrap();
    let src_arg = t.s("src/");
    let dst_arg = t.s("dst");
    for flags in [vec!["-rt", "-n"], vec!["-rt"]] {
        let mut args = flags.clone();
        args.extend(["--delete", &src_arg, &dst_arg]);
        let out = syq(&args);
        assert_eq!(
            out.status.code(),
            Some(23),
            "{flags:?}: {}",
            stderr_of(&out)
        );
        assert!(
            stderr_of(&out).contains("destination walk reported errors; skipping deletions"),
            "{flags:?}: {}",
            stderr_of(&out)
        );
    }
    fs::set_permissions(t.path("dst/dark"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(t.path("dst/gone").exists(), "nothing may be deleted");
    assert!(t.path("dst/dark/inside").exists());
}

#[test]
fn absent_user_config_environment_keeps_ordinary_commands_nonpersistent() {
    let t = Tmp::new();
    write(&t.path("src"), b"no home required");
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--src"])
        .arg(t.path("src"))
        .args(["--as"])
        .arg(t.path("dst"))
        .arg("-q")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("HOME")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dst")), b"no home required");
}

#[cfg(debug_assertions)]
#[test]
fn one_worker_hint_prepares_spare_before_slow_connection_is_ready() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    // Hold worker zero until another worker records a completed connection.
    // Without the early spare this reaches the barrier's bounded timeout;
    // scheduler delays cannot make the first connection race ahead.
    let worker_events = t.path("worker-events");
    let data: Vec<u8> = (0..4 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    write(&t.path("src/one"), &data);
    write(&t.path("src/two"), &data);
    let cache = t.path("tuning.json");
    let remote = format!("fake:{}", t.s("dst"));
    let mut command = compat_command();
    command
        .arg("-e")
        .arg(&rsh)
        .args([
            "--syq-no-tcp",
            "-a",
            "--syq-no-bootstrap",
            "--block-size=64K",
            "--resource-limits=bandwidth=4M",
            "--no-progress",
            &t.s("src/"),
            &remote,
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("SYQ_TUNING_CACHE", &cache)
        // Keep the history's route key independent of the host network.
        .env("SYQ_TEST_TUNING_NETWORK", "")
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_TUNE_SAMPLE_MS", "50");
    assert_output_ok(&command.run().unwrap());
    tuning::seed_start_from_last_run(&cache, 1);
    fs::remove_dir_all(t.path("dst")).unwrap();
    let out = command
        .env(
            "SYQ_TEST_WORKER_CONNECT_READY_FILE",
            t.path("worker-zero-waiting"),
        )
        .env("SYQ_TEST_WORKER_CONNECT_CONTINUE_FILE", &worker_events)
        .env("SYQ_TEST_WORKER_EVENTS", &worker_events)
        .run()
        .unwrap();
    assert_output_ok(&out);
    let events = fs::read_to_string(&worker_events).unwrap();
    assert_eq!(events.lines().next(), Some("connected 1 0"), "{events}");
    assert_eq!(read(&t.path("dst/one")), data);
    assert_eq!(read(&t.path("dst/two")), data);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let prepare = stderr
        .find("preparing 2 connections ahead of probe")
        .unwrap_or_else(|| panic!("missing startup spare: {stderr}"));
    let first_ready = stderr
        .find("worker 0 connected")
        .unwrap_or_else(|| panic!("missing first connection: {stderr}"));
    assert!(prepare < first_ready, "{stderr}");
}

/// Existing-file policies decide nothing for an absent destination, so a
/// fresh destination tree needs no per-entry lookups under them either.
#[cfg(debug_assertions)]
#[test]
fn fresh_destination_skips_descendant_lookups_under_existing_file_policies() {
    for option in ["-u", "--ignore-existing", "--inplace", "-c", "--existing"] {
        for destination in ["missing", "empty", "populated"] {
            let t = Tmp::new();
            write(&t.path("src/nested/file"), b"payload");
            write(&t.path("src/top"), b"top");
            if destination != "missing" {
                fs::create_dir(t.path("dst")).unwrap();
            }
            if destination == "populated" {
                write(&t.path("dst/sentinel"), b"keep");
            }
            let source = format!("{}/", t.s("src"));
            let target = format!("{}/", t.s("dst"));
            let output = compat_command()
                .args(["-rlt", option, &source, &target, "--no-progress"])
                .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
                .run()
                .unwrap();
            assert_output_ok(&output);
            let copied = option != "--existing";
            assert_eq!(
                t.path("dst/nested/file").exists(),
                copied,
                "{option} {destination}"
            );
            if copied {
                assert_eq!(read(&t.path("dst/nested/file")), b"payload");
                assert_eq!(read(&t.path("dst/top")), b"top");
            }
            if destination == "populated" {
                assert_eq!(read(&t.path("dst/sentinel")), b"keep");
            }
            // --existing writes nothing, so an existing directory is not
            // probed for emptiness and is inspected like any other.
            let fresh = destination == "missing" || (destination == "empty" && copied);
            let lookups = fs::read_to_string(t.path("lookups")).unwrap_or_default();
            let widest = widest_destination_lookup(&lookups);
            assert_eq!(
                widest <= 1,
                fresh,
                "{option} {destination}: widest lookup {widest}\n{lookups}"
            );
        }
    }
}

/// `--copy-if` evaluates an absent destination as `dst.exists = false`
/// without inspecting it.
#[cfg(debug_assertions)]
#[test]
fn fresh_destination_skips_descendant_lookups_under_copy_if() {
    for populated in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/nested/file"), b"payload");
        write(&t.path("src/top"), b"top");
        fs::create_dir(t.path("dst")).unwrap();
        if populated {
            write(&t.path("dst/sentinel"), b"keep");
        }
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                "--srcs-in",
                &t.s("src"),
                "--into",
                &t.s("dst"),
                "--copy-if",
                "not dst.exists",
                "--no-progress",
            ])
            .env("SYQ_TEST_DESTINATION_LOOKUPS", t.path("lookups"))
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst/nested/file")), b"payload");
        assert_eq!(read(&t.path("dst/top")), b"top");
        let lookups = fs::read_to_string(t.path("lookups")).unwrap_or_default();
        let widest = widest_destination_lookup(&lookups);
        assert_eq!(
            widest <= 1,
            !populated,
            "populated={populated}: widest lookup {widest}\n{lookups}"
        );
    }
}

/// An upgrade or rebuild can replace syq's file while a copy runs. The local
/// receiver then starts from the running image, not from the replaced path,
/// and still shows that path and syq's name.
#[cfg(target_os = "linux")]
#[test]
fn local_receiver_starts_from_the_running_build_after_its_file_is_replaced() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"contents");
    let program = t.path("bin/syq");
    fs::create_dir_all(t.path("bin")).unwrap();
    executable_support::copy_executable(Path::new(env!("CARGO_BIN_EXE_syq")), &program, 0o755);
    let errors = File::create(t.path("stderr")).unwrap();
    let ready = t.path("receiver-ready");
    let continuation = t.path("receiver-continue");
    // The coordinator reads the whole manifest before it starts the receiver.
    // A debug receiver pauses after creating dst, so the test can inspect it.
    let mut child = Command::new(&program)
        .args([
            "cp",
            "--mapping-fd",
            "0",
            "-C",
            "src",
            "--into",
            "dst",
            "-q",
        ])
        .current_dir(t.path(""))
        .env("SYQ_TEST_CREATED_DIRECTORY_SUFFIX", "dst")
        .env("SYQ_TEST_CREATED_DIRECTORY_READY_FILE", &ready)
        .env("SYQ_TEST_CREATED_DIRECTORY_CONTINUE_FILE", &continuation)
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(errors)
        .start()
        .unwrap();
    // Replace the file as a package upgrade or cargo rebuild does. Running the
    // replacement instead of the original build would fail the copy.
    let replacement = t.path("bin/replacement");
    executable_support::write_executable(
        &replacement,
        b"#!/bin/sh\necho replaced build ran >&2\nexit 97\n",
        0o755,
    );
    fs::rename(&replacement, &program).unwrap();
    let mut manifest = child.stdin.take().unwrap();
    manifest
        .write_all(entry_line("file", "file", None).as_bytes())
        .unwrap();
    drop(manifest);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let stop = |child: &mut std::process::Child, stage: &str| -> ! {
        unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
        let _ = child.wait();
        panic!(
            "copy did not {stage} after its file was replaced: {}",
            String::from_utf8_lossy(&read(&t.path("stderr")))
        );
    };
    #[cfg(debug_assertions)]
    {
        while !ready.exists() {
            if std::time::Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
                stop(&mut child, "start its receiver");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // The receiver is the coordinator's child that runs --local-receiver.
        let coordinator = child.id().to_string();
        let receiver = fs::read_dir("/proc")
            .unwrap()
            .filter_map(Result::ok)
            .find(|entry| {
                fs::read_to_string(entry.path().join("stat")).is_ok_and(|stat| {
                    stat.rsplit_once(") ")
                        .and_then(|(_, fields)| fields.split(' ').nth(1))
                        == Some(coordinator.as_str())
                }) && fs::read(entry.path().join("cmdline")).is_ok_and(|cmdline| {
                    cmdline
                        .split(|byte| *byte == 0)
                        .any(|argument| argument == b"--local-receiver")
                })
            })
            .expect("the paused receiver is the coordinator's child")
            .path();
        assert_eq!(fs::read_to_string(receiver.join("comm")).unwrap(), "syq\n");
        let expected = fs::canonicalize(t.path("bin")).unwrap().join("syq");
        let cmdline = fs::read(receiver.join("cmdline")).unwrap();
        assert_eq!(
            cmdline.split(|byte| *byte == 0).next().unwrap(),
            std::os::unix::ffi::OsStrExt::as_bytes(expected.as_os_str())
        );
    }
    write(&continuation, b"");
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            stop(&mut child, "finish");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(
        status.success(),
        "{status:?}: {}",
        String::from_utf8_lossy(&read(&t.path("stderr")))
    );
    assert_eq!(read(&t.path("dst/file")), b"contents");
}

/// Start a local copy from a copy of syq, rename `replacement` over that
/// file as an upgrade or reinstall does, then let the copy start its
/// receiver. Returns the copy's status and stderr.
#[cfg(target_os = "macos")]
fn copy_after_replacing_syq(t: &Tmp, replacement: &Path) -> (std::process::ExitStatus, String) {
    write(&t.path("src/file"), b"contents");
    let program = t.path("bin/syq");
    executable_support::copy_executable(Path::new(env!("CARGO_BIN_EXE_syq")), &program, 0o755);
    let errors = File::create(t.path("stderr")).unwrap();
    // The coordinator reads the whole manifest before it starts the receiver.
    let mut child = Command::new(&program)
        .args([
            "cp",
            "--mapping-fd",
            "0",
            "-C",
            "src",
            "--into",
            "dst",
            "-q",
        ])
        .current_dir(t.path(""))
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(errors)
        .start()
        .unwrap();
    fs::rename(replacement, &program).unwrap();
    let mut manifest = child.stdin.take().unwrap();
    manifest
        .write_all(entry_line("file", "file", None).as_bytes())
        .unwrap();
    drop(manifest);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
            let _ = child.wait();
            panic!(
                "copy did not finish after its file was replaced: {}",
                String::from_utf8_lossy(&read(&t.path("stderr")))
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    (
        status,
        String::from_utf8_lossy(&read(&t.path("stderr"))).into_owned(),
    )
}

/// macOS has no /proc/self/exe, so once an upgrade or rebuild replaces
/// syq's file with another build while a copy runs, the copy refuses to
/// start its local receiver from that path and says to rerun. The new file
/// is only asked for its build identity.
#[cfg(target_os = "macos")]
#[test]
fn local_receiver_is_not_started_from_another_build() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("bin")).unwrap();
    let replacement = t.path("bin/replacement");
    let calls = t.path("calls");
    executable_support::write_executable(
        &replacement,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$1\" = --build-identity ]; then echo other-build; exit 0; fi\n\
             exit 97\n",
            calls.display()
        )
        .as_bytes(),
        0o755,
    );
    let (status, stderr) = copy_after_replacing_syq(&t, &replacement);
    assert!(!status.success(), "{status:?}: {stderr}");
    assert!(
        stderr.contains(
            "was replaced by another version while this command was running; rerun the command"
        ),
        "{stderr}"
    );
    assert_eq!(read(&calls), b"--build-identity\n");
    assert!(!t.path("dst/file").exists());
}

/// Reinstalling the same build (another copy of the same version, as a
/// package manager or a copy leaves) gives the file a new inode. The copy
/// checks the new file's build identity, starts its receiver from it, and
/// completes.
#[cfg(target_os = "macos")]
#[test]
fn local_receiver_starts_from_a_reinstalled_same_build() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("bin")).unwrap();
    let replacement = t.path("bin/replacement");
    executable_support::copy_executable(Path::new(env!("CARGO_BIN_EXE_syq")), &replacement, 0o755);
    let (status, stderr) = copy_after_replacing_syq(&t, &replacement);
    assert!(status.success(), "{status:?}: {stderr}");
    assert_eq!(read(&t.path("dst/file")), b"contents");
}

/// A mistake in syq could leave a file that a worker has taken and that no worker has
/// any more. The copy ends then, instead of waiting for it forever.
#[cfg(debug_assertions)]
#[test]
fn a_copy_ends_when_nobody_has_a_file_any_more() {
    let ends = |workers: &[&str]| {
        let t = Tmp::new();
        for name in ["a", "b", "c", "d"] {
            write(&t.path(&format!("src/{name}")), &prng(6 * 1024 * 1024, 7));
        }
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--srcs-in", &t.s("src"), "--into", &t.s("dst")])
            .args(["--no-progress", "--results", &t.s("run.ndjson")])
            .args(workers)
            .env("SYQ_TEST_WORKER_FORGETS", t.s("dst/b"))
            .run()
            .unwrap();
        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(1), "{workers:?}: {stderr}");
        let link = "https://report.syq.christmas/#event=copy-stuck&at=src/transfer.rs:";
        assert_eq!(stderr.matches(link).count(), 1, "{workers:?}: {stderr}");
        assert!(stderr.contains("&queued=0&files=1&ranges=0&"), "{stderr}");
        assert!(stderr.contains("the copy is incomplete"), "{stderr}");
        assert!(stderr.contains("another file for --results"), "{stderr}");
        assert!(!t.path("dst/b").exists());
        let records = String::from_utf8(read(&t.path("run.ndjson"))).unwrap();
        let last = records.lines().last().unwrap();
        let last: serde_json::Value = serde_json::from_str(last).unwrap();
        assert_eq!(last["type"], "result", "{last}");
        assert_eq!(last["status"], "aborted", "{last}");
        assert_eq!(last["exit_code"], 1, "{last}");
    };
    // Each of them waits for some seconds to be sure.
    std::thread::scope(|scope| {
        scope.spawn(|| ends(&[]));
        scope.spawn(|| ends(&["--performance-tuning", "workers=1"]));
        scope.spawn(|| ends(&["--performance-tuning", "workers=4"]));
    });
}

/// A worker that fails unexpectedly holds a file the others would wait for
/// forever. The copy fails instead, saying why, and leaves no process behind.
#[cfg(debug_assertions)]
#[test]
fn a_panicking_worker_fails_the_copy() {
    use std::os::unix::process::CommandExt as _;
    let t = Tmp::new();
    for name in ["a", "b", "c", "d"] {
        write(&t.path(&format!("src/{name}")), &prng(6 * 1024 * 1024, 7));
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(["cp", "--srcs-in", &t.s("src"), "--into", &t.s("dst")])
        .args(["--performance-tuning", "workers=4", "--no-progress"])
        .args(["--results", &t.s("run.ndjson")])
        .env("SYQ_TEST_WORKER_PANIC", t.s("dst/b"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = command.start().unwrap();
    keep_reading(&mut child);
    let group = -(child.id() as i32);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() >= deadline {
            unsafe { libc::kill(group, libc::SIGKILL) };
            let output = child.wait_with_output().unwrap();
            panic!(
                "the copy hung after a worker panicked\nstderr:\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains(
            "syq: worker: internal error: a transfer worker panicked: injected worker panic"
        ),
        "{stderr}"
    );
    // It asks for a report, once, with a link that names none of the files.
    let links: Vec<&str> = stderr
        .split_whitespace()
        .filter(|word| word.starts_with("https://"))
        .collect();
    let [link] = links[..] else {
        panic!("{stderr}");
    };
    let start = "https://report.syq.christmas/#event=crash&at=src/transfer/worker.rs:";
    assert!(link.starts_with(start), "{link}");
    let run =
        "&run=cp+--srcs-in+_+--into+_+--performance-tuning+workers=4+--no-progress+--results+_&";
    assert!(link.contains(run), "{link}");
    assert!(
        link.contains("&said=injected+worker+panic&stack="),
        "{link}"
    );
    assert!(!link.contains("dst") && link.len() <= 600, "{link}");
    let records: Vec<serde_json::Value> = String::from_utf8(read(&t.path("run.ndjson")))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        records.iter().any(|record| record["type"] == "error"
            && record["message"]
                .as_str()
                .unwrap()
                .contains("a transfer worker panicked")),
        "{records:?}"
    );
    assert_eq!(records.last().unwrap()["exit_code"], 1, "{records:?}");
    // The copy's own processes, such as its local receiver, end with it.
    wait_for(
        "the failed copy's processes to end",
        std::time::Duration::from_secs(10),
        || (unsafe { libc::kill(group, 0) }) != 0,
    );
}

#[test]
fn destination_claims_cover_only_plans_that_need_them() {
    let t = Tmp::new();
    write(&t.path("src/a"), b"a");
    write(&t.path("other/b"), b"b");
    write(
        &t.path("mapping"),
        entry_line("a", "mapped", None).as_bytes(),
    );
    write(&t.path("list"), b"a\n");
    for (index, (args, tracked)) in [
        (vec!["--srcs-in", "src"], false),
        (vec!["--srcs-in", "src", "--prune"], true),
        (vec!["--srcs-in", "src", "--srcs-in", "other"], true),
        (vec!["--root", "src", "--mapping", "mapping"], true),
    ]
    .into_iter()
    .enumerate()
    {
        let log = t.path(&format!("claims{index}"));
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(t.path(""))
            .arg("cp")
            .args(args)
            .arg("--into")
            .arg(format!("dst{index}"))
            .env("SYQ_TEST_DESTINATION_CLAIMS", &log)
            .run()
            .unwrap();
        assert_output_ok(&output);
        let counts = fs::read_to_string(log).unwrap();
        assert_eq!(
            counts
                .lines()
                .any(|line| line.parse::<usize>().unwrap() > 0),
            tracked
        );
    }
    let ff_log = t.path("claims-files-from");
    let output = compat_command()
        .current_dir(t.path(""))
        .args(["-a", "--files-from", "list", "src", "dst-ff"])
        .env("SYQ_TEST_DESTINATION_CLAIMS", &ff_log)
        .run()
        .unwrap();
    assert_output_ok(&output);
    let counts = fs::read_to_string(ff_log).unwrap();
    assert!(!counts
        .lines()
        .any(|line| line.parse::<usize>().unwrap() > 0));
}

/// Run `command`, a copy that succeeds, and return what each file it queued
/// keeps of its paths (`sched::JobPaths::kept`), sorted.
#[cfg(debug_assertions)]
fn queued_paths(t: &Tmp, command: &mut Command) -> Vec<String> {
    let log = t.path("queued-paths");
    let _ = fs::remove_file(&log);
    let output = command
        .current_dir(t.path(""))
        .env("SYQ_TEST_QUEUED_PATHS", &log)
        .run()
        .unwrap();
    assert_output_ok(&output);
    let mut kept: Vec<String> = fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    kept.sort();
    kept
}

#[cfg(debug_assertions)]
#[test]
fn queued_files_keep_one_path_and_copy_as_planned() {
    let only_relative = |files: usize| vec!["rel_bytes".to_owned(); files];
    let t = Tmp::new();
    make_tree(&t.path("src"));
    // The tree's regular files: two, thirty in one directory, and an empty one.
    let files = 33;

    // A directory's contents, and the directory under its own name.
    let mut contents = compat_command();
    contents.args(["-a", "--no-progress", "src/", "contents"]);
    assert_eq!(queued_paths(&t, &mut contents), only_relative(files));
    assert_same_tree(&t.path("src"), &t.path("contents"));
    let mut named = compat_command();
    named.args(["-a", "--no-progress", "src", "named"]);
    assert_eq!(queued_paths(&t, &mut named), only_relative(files));
    assert_same_tree(&t.path("src"), &t.path("named/src"));

    // Copied again over changed files, the jobs that replace them keep the
    // same.
    for file in ["hello.txt", "a/b/f7", "a/b/c/zero"] {
        write(&t.path("src").join(file), b"changed since the first copy");
        set_mtime(&t.path("src").join(file), 1_600_000_000);
    }
    assert_eq!(queued_paths(&t, &mut contents), only_relative(3));
    assert_same_tree(&t.path("src/a/b"), &t.path("contents/a/b"));
    assert_eq!(
        read(&t.path("contents/hello.txt")),
        read(&t.path("src/hello.txt"))
    );
    // Nothing is queued for a destination that is up to date.
    assert_eq!(queued_paths(&t, &mut contents), only_relative(0));

    // Several sources are planned together: each file is queued with the
    // roots of its own source.
    write(&t.path("one/a/1"), b"one");
    write(&t.path("one/top"), b"top");
    write(&t.path("two/a/2"), b"two");
    write(&t.path("single"), b"single");
    let mut several = compat_command();
    several.args(["-a", "--no-progress", "one", "two/", "single", "several"]);
    assert_eq!(queued_paths(&t, &mut several), only_relative(4));
    assert_eq!(read(&t.path("several/one/a/1")), b"one");
    assert_eq!(read(&t.path("several/one/top")), b"top");
    assert_eq!(read(&t.path("several/a/2")), b"two");
    assert_eq!(read(&t.path("several/single")), b"single");

    // A file copied to a name of its own has no path below the destination
    // root: it keeps the name its source is read by, and the one it is
    // shown by.
    let mut exact = Command::new(env!("CARGO_BIN_EXE_syq"));
    exact.args(["cp", "-q", "--src", "single", "--as", "exact/renamed"]);
    assert_eq!(queued_paths(&t, &mut exact), ["rel_bytes+source+rel"]);
    assert_eq!(read(&t.path("exact/renamed")), b"single");

    // Hard-linked names: one of each group is queued, and the rest linked.
    write(&t.path("links/a"), b"linked");
    fs::create_dir_all(t.path("links/nested")).unwrap();
    fs::hard_link(t.path("links/a"), t.path("links/nested/b")).unwrap();
    write(&t.path("links/alone"), b"alone");
    let mut links = compat_command();
    links.args(["-aH", "--no-progress", "links/", "linked"]);
    assert_eq!(queued_paths(&t, &mut links), only_relative(2));
    assert_eq!(read(&t.path("linked/nested/b")), b"linked");
    assert_eq!(read(&t.path("linked/alone")), b"alone");
    assert_eq!(
        fs::metadata(t.path("linked/a")).unwrap().ino(),
        fs::metadata(t.path("linked/nested/b")).unwrap().ino()
    );

    // A mapping's entries: one copied under its source's name, and one whose
    // source is named differently, which keeps that name after its own.
    write(
        &t.path("mapping"),
        [
            entry_line("hello.txt", "hello.txt", None),
            entry_line("a/b/f7", "renamed/seven", None),
        ]
        .concat()
        .as_bytes(),
    );
    let mut mapping = Command::new(env!("CARGO_BIN_EXE_syq"));
    mapping.args([
        "cp",
        "-q",
        "--root",
        "src",
        "--mapping",
        "mapping",
        "--results",
        "mapped.ndjson",
        "--into",
        "mapped",
    ]);
    assert_eq!(
        queued_paths(&t, &mut mapping),
        ["rel_bytes", "rel_bytes+source"]
    );
    assert_eq!(
        read(&t.path("mapped/hello.txt")),
        read(&t.path("src/hello.txt"))
    );
    assert_eq!(
        read(&t.path("mapped/renamed/seven")),
        read(&t.path("src/a/b/f7"))
    );
    // Each file's record names its source as the mapping did.
    let records: Vec<serde_json::Value> = String::from_utf8(read(&t.path("mapped.ndjson")))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let source_of = |dst: &str| {
        records
            .iter()
            .find(|record| record["type"] == "operation_result" && record["dst"]["value"] == dst)
            .unwrap_or_else(|| panic!("no record of {dst}: {records:?}"))["src"]["value"]
            .clone()
    };
    assert_eq!(source_of("hello.txt"), "hello.txt");
    assert_eq!(source_of("renamed/seven"), "a/b/f7");

    // Names that are not UTF-8 or are shown escaped keep the name messages
    // show as well, and are copied under their exact bytes.
    if filesystem_accepts_non_utf8_names() {
        let raw = |bytes: &[u8]| std::ffi::OsString::from_vec(bytes.to_vec());
        fs::create_dir_all(t.path("raw").join(raw(b"d\xff"))).unwrap();
        write(&t.path("raw").join(raw(b"d\xff/f\xfe")), b"raw");
        write(&t.path("raw").join(raw(b"line\nbreak")), b"break");
        write(&t.path("raw/plain"), b"plain");
        let mut names = compat_command();
        names.args(["-a", "--no-progress", "raw", "names"]);
        assert_eq!(
            queued_paths(&t, &mut names),
            ["rel_bytes", "rel_bytes+rel", "rel_bytes+rel"]
        );
        assert_same_tree(&t.path("raw"), &t.path("names/raw"));
    }
}

/// Sources of this machine that are named one by one take about as few
/// requests to the destination as their directory would.
#[cfg(debug_assertions)]
#[test]
fn named_local_sources_share_their_requests() {
    let t = Tmp::new();
    let files: Vec<_> = (0..300).map(|i| format!("file{i:03}")).collect();
    let directories: Vec<_> = (0..67).map(|i| format!("dir{i:02}")).collect();
    for name in &files {
        write(&t.path(&format!("src/{name}")), name.as_bytes());
    }
    for name in &directories {
        write(&t.path(&format!("src/{name}/sub/file")), name.as_bytes());
    }
    for (names, requests) in [(&files, ""), (&directories, "134\n")] {
        let dst = format!("dst{}", names.len());
        write(&t.path(&format!("{dst}/extra")), b"keep");
        for again in [false, true] {
            let (lookups, creations) = (t.path("lookups"), t.path("requests"));
            let scans = t.path("scans");
            for log in [&lookups, &creations, &scans] {
                fs::write(log, b"").unwrap();
            }
            let out = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(["cp", "--no-progress"])
                .args(names.iter().map(|name| t.path(&format!("src/{name}"))))
                .args(["--into", &t.s(&dst)])
                .env("SYQ_TEST_DESTINATION_LOOKUPS", &lookups)
                .env("SYQ_TEST_DIRECTORY_REQUESTS", &creations)
                .env("SYQ_TEST_SCAN_WINDOWS", &scans)
                .run()
                .unwrap();
            assert_output_ok(&out);
            let scans = fs::read_to_string(scans).unwrap();
            assert_eq!(scans, format!("{}\n", names.len()));
            let creations = fs::read_to_string(creations).unwrap();
            assert_eq!(creations, if again { "" } else { requests });
            let lookups = fs::read_to_string(lookups).unwrap();
            assert!(destination_lookup_count(&lookups) <= 5, "{lookups}");
            for name in names {
                let copied = t.path(&format!("{dst}/{name}"));
                let copied = if copied.is_dir() {
                    copied.join("sub/file")
                } else {
                    copied
                };
                assert_eq!(read(&copied), name.as_bytes());
            }
            assert_eq!(read(&t.path(&format!("{dst}/extra"))), b"keep");
        }
    }
}

/// Both names of a symlink are copied with the access time it had, although
/// looking at the first can move it.
#[cfg(target_os = "linux")]
#[test]
fn names_of_one_symlink_keep_its_access_time() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    let names = ["one", "two"];
    std::os::unix::fs::symlink("target", t.path("src/one")).unwrap();
    fs::hard_link(t.path("src/one"), t.path("src/two")).unwrap();
    set_mtime(&t.path("src/one"), 1_000_000_000);
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-progress", "--copy-metadata=mtime,atimes"])
        .args([
            "--src-non-dir",
            &t.s("src/one"),
            "--src-non-dir",
            &t.s("src/two"),
        ])
        .args(["--into", &t.s("dst")])
        .run()
        .unwrap();
    assert_output_ok(&out);
    let times = names.map(|name| {
        let copied = fs::symlink_metadata(t.path(&format!("dst/{name}"))).unwrap();
        (copied.atime(), copied.mtime())
    });
    assert_eq!(times, [(1_000_000_000, 1_000_000_000); 2]);
}

/// A source of the wrong type is reported from what registration found,
/// before any source is looked at again.
#[cfg(debug_assertions)]
#[test]
fn a_source_of_the_wrong_type_is_reported_before_a_replaced_one() {
    for directory_first in [true, false] {
        let t = Tmp::new();
        fs::create_dir_all(t.path("src/directory")).unwrap();
        write(&t.path("src/changed"), b"original");
        write(&t.path("src/good"), b"good");
        let mut sources = ["directory", "changed"];
        if !directory_first {
            sources.reverse();
        }
        let ready = t.path("source-ready");
        let continuation = t.path("continue");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args(["cp", "--no-progress"]);
        for name in ["good", sources[0], sources[1]] {
            command.args(["--src-non-dir", &t.s(&format!("src/{name}"))]);
        }
        let mut child = command
            .args(["--into", &t.s("dst")])
            .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
            .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "source roots");
        fs::rename(t.path("src/changed"), t.path("moved")).unwrap();
        write(&t.path("src/changed"), b"another");
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success());
        let stderr = stderr_of(&output);
        let problems = ["is a directory", "changed identity"].map(|text| stderr.contains(text));
        assert_eq!(problems, [true, false], "{stderr}");
        assert!(!t.path("dst/good").exists());
    }
}
