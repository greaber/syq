use super::*;

#[test]
fn small_remote_transfer_strategies_honor_replacement_and_reuse() {
    use std::os::unix::fs::MetadataExt;

    for strategy in ["whole-file", "aligned-block", "locality"] {
        for changed in [false, true] {
            for protected in [false, true] {
                let t = Tmp::new();
                let rsh = fake_rsh(&t);
                t.expose_remote_syq();
                let data = prng(512 << 10, 487);
                let mut previous = data.clone();
                if changed {
                    *previous.last_mut().unwrap() ^= 1;
                }
                write(&t.path("source"), &data);
                write(&t.path("destination"), &previous);
                set_mtime(&t.path("source"), 1_700_000_001);
                set_mtime(&t.path("destination"), 1_700_000_000);
                let original_inode = fs::metadata(t.path("destination")).unwrap().ino();
                let result = t.path("result.ndjson");
                let output = Command::new(env!("CARGO_BIN_EXE_syq"))
                    .args(["cp", "--no-progress", "--transfer-strategy", strategy])
                    .arg(t.path("source"))
                    .args(["--to", "fake", "--no-tcp", "--no-bootstrap", "--rsh"])
                    .arg(&rsh)
                    .arg("--as")
                    .arg(t.path("destination"))
                    .args([
                        "--performance-tuning=comparison-block-size=64K",
                        "--if-exists",
                        if protected {
                            "error-if-different"
                        } else {
                            "update"
                        },
                    ])
                    .arg("--results")
                    .arg(&result)
                    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                    .env("XDG_CACHE_HOME", t.path("cache"))
                    .env("SYQ_DEBUG", "1")
                    .run()
                    .unwrap();
                if protected && changed {
                    assert!(!output.status.success());
                    assert_eq!(read(&t.path("destination")), previous);
                    assert_eq!(
                        fs::metadata(t.path("destination")).unwrap().ino(),
                        original_inode
                    );
                    continue;
                }
                assert_output_ok(&output);
                assert_eq!(read(&t.path("destination")), data);
                let records = fs::read_to_string(&result).unwrap();
                let summary: serde_json::Value =
                    serde_json::from_str(records.lines().last().unwrap()).unwrap();
                let transferred = if strategy == "whole-file" && !protected {
                    512 << 10
                } else if changed {
                    64 << 10
                } else {
                    0
                };
                assert_eq!(
                    summary["bytes_transferred"], transferred,
                    "{strategy} changed={changed} protected={protected}: {summary}"
                );
                assert_eq!(summary["bytes_unchanged"], (512 << 10) - transferred);
                assert_eq!(
                    tuning_observed(&output)["native_small_copies"],
                    u64::from(strategy == "whole-file"),
                    "{output:?}"
                );
                if strategy == "whole-file" && !protected {
                    assert_ne!(
                        fs::metadata(t.path("destination")).unwrap().ino(),
                        original_inode
                    );
                }
            }
        }
    }
}

#[test]
fn small_remote_multiblock_files_keep_shortcut_when_no_reuse_is_needed() {
    for strategy in [
        None,
        Some("whole-file"),
        Some("aligned-block"),
        Some("locality"),
    ] {
        for case in ["new", "unchanged", "mixed-unchanged", "mixed-changed"] {
            let t = Tmp::new();
            let rsh = fake_rsh(&t);
            t.expose_remote_syq();
            fs::create_dir(t.path("destination")).unwrap();
            let data = prng(200 << 10, 489);
            for name in ["one", "two"] {
                write(&t.path(&format!("source/{name}")), &data);
                set_mtime(&t.path(&format!("source/{name}")), 1_700_000_001);
                if case == "unchanged" || (case.starts_with("mixed") && name == "two") {
                    let mut previous = data.clone();
                    if case == "mixed-changed" {
                        *previous.last_mut().unwrap() ^= 1;
                    }
                    write(&t.path(&format!("destination/{name}")), &previous);
                    set_mtime(
                        &t.path(&format!("destination/{name}")),
                        if case == "mixed-changed" {
                            1_700_000_000
                        } else {
                            1_700_000_001
                        },
                    );
                }
            }
            let result = t.path("result.ndjson");
            let connections = t.path("connections");
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command
                .args([
                    "cp",
                    "--no-progress",
                    "--performance-tuning=comparison-block-size=64K",
                ])
                .arg(t.path("source/one"))
                .arg(t.path("source/two"))
                .args(["--to", "fake", "--no-tcp", "--no-bootstrap", "--rsh"])
                .arg(&rsh)
                .arg("--into")
                .arg(t.path("destination"))
                .arg("--results")
                .arg(&result)
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", &connections)
                .env("XDG_CACHE_HOME", t.path("cache"))
                .env("SYQ_DEBUG", "1");
            if let Some(strategy) = strategy {
                command.args(["--transfer-strategy", strategy]);
            }
            let output = command.run().unwrap();
            assert_output_ok(&output);
            for name in ["one", "two"] {
                assert_eq!(read(&t.path(&format!("destination/{name}"))), data);
            }
            let shortcut = case != "mixed-changed" || strategy == Some("whole-file");
            assert_eq!(
                tuning_observed(&output)["native_small_copies"],
                u64::from(shortcut),
                "{strategy:?} {case}: {output:?}"
            );
            if shortcut {
                assert_eq!(
                    fs::read_to_string(&connections).unwrap().lines().count(),
                    1,
                    "{strategy:?} {case}: {output:?}"
                );
            }
            let records = fs::read_to_string(&result).unwrap();
            let summary: serde_json::Value =
                serde_json::from_str(records.lines().last().unwrap()).unwrap();
            let transferred = match case {
                "new" => 400 << 10,
                "unchanged" => 0,
                "mixed-unchanged" => 200 << 10,
                "mixed-changed" if strategy == Some("whole-file") => 400 << 10,
                "mixed-changed" => (200 + 8) << 10,
                _ => unreachable!(),
            };
            assert_eq!(
                summary["bytes_transferred"], transferred,
                "{strategy:?} {case}: {summary}"
            );
            assert_eq!(summary["bytes_unchanged"], (400 << 10) - transferred);
            assert!(partial_files(&t.path("destination")).is_empty());
        }
    }
}

#[test]
fn transfer_strategies_select_payloads_for_local_and_remote_replacements() {
    for native in [false, true] {
        for remote in [false, true] {
            for (strategy, transferred, unchanged) in [
                ("whole-file", 12 << 20, 0),
                ("aligned-block", 4 << 20, 8 << 20),
                (
                    "locality",
                    if remote { 4 << 20 } else { 12 << 20 },
                    if remote { 8 << 20 } else { 0 },
                ),
            ] {
                let t = Tmp::new();
                let rsh = fake_rsh(&t);
                t.expose_remote_syq();
                let data = prng(12 << 20, 482);
                write(&t.path("source"), &data);
                set_mtime(&t.path("source"), 1_700_000_001);
                for hash in [false, true] {
                    let mut previous = data.clone();
                    *previous.last_mut().unwrap() ^= 1;
                    write(&t.path("destination"), &previous);
                    set_mtime(&t.path("destination"), 1_700_000_000);
                    for repeat in [false, true] {
                        let result = t.path(&format!("result-{hash}-{repeat}.ndjson"));
                        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                        if native {
                            command.args(["cp", "--no-progress", "--transfer-strategy", strategy]);
                            command.arg(t.path("source"));
                            if remote {
                                command.args([
                                    "--to",
                                    "fake",
                                    "--no-tcp",
                                    "--no-bootstrap",
                                    "--rsh",
                                ]);
                                command.arg(&rsh);
                            }
                            command.arg("--as").arg(t.path("destination"));
                        } else {
                            command.args(["rsync", "-a", "--no-progress"]);
                            match strategy {
                                "whole-file" => {
                                    command.arg("-W");
                                }
                                "aligned-block" => {
                                    command.arg("--no-W");
                                }
                                "locality" => {} // rsync's local/remote defaults
                                _ => unreachable!(),
                            }
                            command.arg(t.path("source"));
                            if remote {
                                command.args(["--syq-no-tcp", "--syq-no-bootstrap", "--rsh"]);
                                command.arg(&rsh);
                                command.arg(format!("fake:{}", t.s("destination")));
                            } else {
                                command.arg(t.path("destination"));
                            }
                        }
                        if hash {
                            command.arg(if native {
                                "--compare=hash"
                            } else {
                                "--checksum"
                            });
                        }
                        if native {
                            command.arg("--results").arg(&result);
                        } else {
                            command.arg("--stats");
                        }
                        let output = command
                            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                            .env("XDG_CACHE_HOME", t.path("cache"))
                            .run()
                            .unwrap();
                        assert_output_ok(&output);
                        assert_eq!(read(&t.path("destination")), data);
                        let actual = if native {
                            let records = fs::read_to_string(&result).unwrap();
                            let summary: serde_json::Value =
                                serde_json::from_str(records.lines().last().unwrap()).unwrap();
                            (
                                summary["bytes_transferred"].as_u64().unwrap(),
                                summary["bytes_unchanged"].as_u64().unwrap(),
                            )
                        } else {
                            let stdout = String::from_utf8_lossy(&output.stdout);
                            let stat = |prefix: &str| -> u64 {
                                stdout
                                    .lines()
                                    .find_map(|line| line.trim().strip_prefix(prefix))
                                    .unwrap()
                                    .replace(',', "")
                                    .parse()
                                    .unwrap()
                            };
                            (
                                stat("bytes transferred: "),
                                stat("bytes unchanged or reused: "),
                            )
                        };
                        // Replaced files up to 64 MiB are compared in 64 KiB
                        // blocks, with or without an explicit content check.
                        let (transferred, unchanged) = if transferred < 12 << 20 {
                            (64 << 10, (12 << 20) - (64 << 10))
                        } else {
                            (transferred, unchanged)
                        };
                        assert_eq!(
                            actual,
                            if repeat {
                                (0, 12 << 20)
                            } else {
                                (transferred, unchanged)
                            },
                            "native={native} remote={remote} {strategy} hash={hash}: {output:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn source_fd_budget_handles_deep_tree_with_96_slots() {
    let t = Tmp::new();
    let mut deepest = t.path("source");
    let mut destination_leaf = t.path("destination");
    for index in 0..80 {
        let component = format!("d{index:02}");
        deepest.push(&component);
        destination_leaf.push(component);
    }
    write(&deepest.join("leaf"), b"deep");
    destination_leaf.push("leaf");

    let mut command = compat_command();
    command.args([
        "-a",
        "--performance-tuning",
        "workers=1",
        "--no-progress",
        &t.s("source/"),
        &t.s("destination/"),
    ]);
    command.env("SYQ_DEBUG", "1");
    set_child_nofile_limit(&mut command, 96);
    let output = command.run().unwrap();
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(read(&destination_leaf), b"deep");
}

#[test]
fn a_low_open_file_limit_is_explained() {
    let t = Tmp::new();
    let names: Vec<_> = (0..40)
        .map(|index| t.s(&format!("source/{index}")))
        .collect();
    for name in &names {
        write(Path::new(name), b"x");
    }
    let copy = |limit, sources: &[&str], more: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args(["cp", "--no-progress"]).args(more);
        command.args(sources).args(["--into", &t.s("destination")]);
        nofile::inherit_only_standard_descriptors(&mut command);
        set_child_nofile_limit(&mut command, limit);
        command.run().unwrap()
    };
    let (tree, all) = (
        ["--srcs-in", &t.s("source")],
        names.iter().map(String::as_str),
    );
    let all: Vec<_> = all.collect();

    let output = copy(128, &tree, &[]);
    assert!(output.status.success());
    let text = stderr_of(&output);
    assert!(
        text.contains("syq: this machine lets syq open 128 files at once, which is room for "),
        "{text}"
    );

    // Only what would be enough is suggested.
    for (limit, sources, more, advice) in [
        (
            128,
            &all[..],
            &[][..],
            "the limit is 128; name fewer sources, or raise that limit",
        ),
        (
            128,
            &tree[..],
            &["--performance-tuning", "workers=64"][..],
            "the limit is 128; let syq choose the number of workers, or raise that limit",
        ),
        (24, &tree[..], &[][..], "the limit is 24; raise that limit"),
    ] {
        let output = copy(limit, sources, more);
        assert!(!output.status.success());
        let text = stderr_of(&output);
        assert!(text.contains(advice), "{text}");
    }
}

#[test]
fn source_fd_budget_handles_ten_exact_sources_with_128_slots() {
    let t = Tmp::new();
    let mut sources = Vec::new();
    for index in 0..10 {
        let relative = format!("source-{index:02}");
        write(&t.path(&relative), relative.as_bytes());
        sources.push(t.s(&relative));
    }

    let mut command = compat_command();
    command.args(["-a", "--performance-tuning", "workers=1", "--no-progress"]);
    command.args(&sources);
    command.arg(t.s("destination/"));
    command.env("SYQ_DEBUG", "1");
    set_child_nofile_limit(&mut command, 128);
    let output = command.run().unwrap();
    assert!(output.status.success(), "{}", stderr_of(&output));
    for index in 0..sources.len() {
        let name = format!("source-{index:02}");
        assert_eq!(
            read(&t.path(&format!("destination/{name}"))),
            name.as_bytes()
        );
    }
}

#[test]
fn automatic_worker_ceiling_does_not_reserve_hypothetical_descriptors() {
    let t = Tmp::new();
    write(
        &t.path("source"),
        b"a large ceiling does not open more files",
    );
    for (label, limit) in [("default", None), ("large-ceiling", Some("workers=65536"))] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args(["cp", "--no-progress", &t.s("source"), "--as", &t.s(label)]);
        if let Some(limit) = limit {
            command.args(["--resource-limits", limit]);
        }
        command.env("SYQ_TUNING_CACHE", "");
        set_child_nofile_limit(&mut command, 512);
        let output = command.run().unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path(label)), read(&t.path("source")));
    }
}

#[cfg(debug_assertions)]
fn assert_legacy_saved_counts_ignored(label: &str, limit: Option<usize>, expected: u32) {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // Above the 32 KiB TCP control-copy threshold so workers connect.
    let data = prng(512 * 1024 + 123, 806);
    for file in ["one", "two"] {
        write(&t.path(&format!("source/{file}")), &data);
    }
    write(
        &t.path("tuning.json"),
        br#"{"paths":{"local>127.0.0.1|tcp":80}}"#,
    );
    let events = t.path(&format!("events-{label}"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.args([
        "cp",
        "--srcs-in",
        &t.s("source"),
        "--to",
        "127.0.0.1",
        "--into",
        &t.s(label),
        "--rsh",
        rsh.to_str().unwrap(),
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
        "--tcp-ports",
        EPHEMERAL_TCP_PORTS,
        "--no-progress",
        "-vv",
    ]);
    if let Some(limit) = limit {
        command.args(["--resource-limits", &format!("workers={limit}")]);
    }
    let output = command
        .env("SYQ_TUNING_CACHE", t.path("tuning.json"))
        // Match the unscoped legacy cache fixture regardless of the host network.
        .env("SYQ_TEST_TUNING_NETWORK", "")
        .env(
            "SYQ_TUNING_HISTORY",
            t.path(&format!("history-{label}.sqlite")),
        )
        .env("SYQ_TEST_WORKER_EVENTS", &events)
        .env("SYQ_TEST_REQUIRE_TCP", "1")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(
        read(&t.path("tuning.json")),
        br#"{"paths":{"local>127.0.0.1|tcp":80}}"#
    );
    let history = rusqlite::Connection::open(t.path(&format!("history-{label}.sqlite"))).unwrap();
    let initial: u32 = history
        .query_row(
            "SELECT json_extract(data,'$.data.workers') FROM events WHERE json_extract(data,'$.kind')='starting_count'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(initial, expected);
    let doubling: bool = history
        .query_row(
            "SELECT json_extract(data,'$.data.policy.startup_doubling') FROM events WHERE json_extract(data,'$.kind')='policy_start' ORDER BY sequence LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        doubling,
        "legacy count has no plateau or filesystem evidence"
    );
    for file in ["one", "two"] {
        assert_eq!(read(&t.path(&format!("{label}/{file}"))), data);
    }
    let observed = fs::read_to_string(&events).unwrap();
    let ids: Vec<usize> = observed
        .lines()
        .filter(|line| line.starts_with("connected "))
        .map(|line| line.split_whitespace().nth(1).unwrap().parse().unwrap())
        .collect();
    assert!(!ids.is_empty(), "{label}: {observed}");
    if let Some(limit) = limit {
        assert!(ids.iter().all(|&id| id < limit), "{label}: {observed}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn legacy_saved_counts_are_ignored_and_left_untouched_by_default() {
    assert_legacy_saved_counts_ignored("default", None, 16);
}

#[cfg(debug_assertions)]
#[test]
fn legacy_saved_counts_are_ignored_and_left_untouched_with_worker_limit() {
    assert_legacy_saved_counts_ignored("capped", Some(72), 16);
}

#[test]
fn source_fd_preflight_rejects_shared_worker_boundary_before_destination_creation() {
    let t = Tmp::new();
    write(&t.path("source"), &vec![b'x'; 8 * 1024 * 1024]);
    let mut command = compat_command();
    command.args([
        "-a",
        "--performance-tuning",
        "workers=64",
        "--no-progress",
        &t.s("source"),
        &t.s("destination"),
    ]);
    // Local and remote-TCP sources feed the same shared-worker count into FD
    // admission. At 64 workers the conservative exact-leaf model plus the 64
    // cross-session destination claims requires current_open + 1636 slots. Use
    // a portable low limit here to verify that admission fails before
    // destination creation; the exact per-worker arithmetic, including the
    // uncached hash descriptor, is asserted in the FsOps unit test. The child
    // must retain the lowered hard limit because syq
    // normally raises a
    // low soft limit to the inherited hard limit during startup. Never try to
    // raise an inherited hard limit: supported environments commonly cap it
    // at 1024. getrlimit/setrlimit are async-signal-safe on supported Unix.
    unsafe {
        command.pre_exec(|| {
            let mut inherited = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut inherited) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let low_limit = inherited.rlim_max.min(128);
            let limit = libc::rlimit {
                rlim_cur: low_limit,
                rlim_max: low_limit,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.run().unwrap();
    assert!(!output.status.success(), "unexpected success: {output:?}");
    let stderr = stderr_of(&output);
    let advice = "; let syq choose the number of workers, or raise that limit (`syq doctor` on";
    assert!(stderr.contains(advice), "{stderr}");
    // Conservatively budget every selector as parent + exact object for the
    // registry and for all connections together, plus worker/cache reserve.
    // Linux still reserves its direct-copy claims. macOS disables optional
    // clone claims under descriptor pressure before ordinary admission fails.
    let copy_local_claims = if cfg!(target_os = "linux") { 64 * 3 } else { 0 };
    let needed = nofile::refused_beyond_open(&stderr);
    assert_eq!(needed, 1444 + copy_local_claims, "{stderr}");
    assert!(
        !t.path("destination").exists(),
        "source FD admission failed after destination creation"
    );
}

#[cfg(debug_assertions)]
#[test]
fn large_file_parallel_chunks() {
    let t = Tmp::new();
    let data = prng(200 * 1024 * 1024 + 4321, 99);
    write(&t.path("src/huge.bin"), &data);
    set_mtime(&t.path("src/huge.bin"), 1_600_000_000);
    run_ok(&[
        "-a",
        "--performance-tuning",
        "workers=8",
        "--block-size",
        "1M",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    assert!(read(&t.path("dst/huge.bin")) == data);
    assert_same_tree(&t.path("src/huge.bin"), &t.path("dst/huge.bin"));
    assert!(partial_files(&t.path("dst")).is_empty());
    // And partial resume of the same big file with parallel chunks.
    let src = t.s("src/");
    let dst = t.s("dst/");
    let args = [
        "-a",
        "--performance-tuning",
        "workers=8",
        "--block-size",
        "1M",
        "--resource-limits",
        "bandwidth=1G",
        &src,
        &dst,
    ];
    fs::remove_file(t.path("dst/huge.bin")).unwrap();
    let partial = interrupted_partial(&args, &t.path("dst"));
    {
        let f = File::create(&partial).unwrap();
        (&f).write_all(&data[..50 * 1024 * 1024]).unwrap();
        f.set_len(data.len() as u64).unwrap();
    }
    run_ok(&args);
    assert!(read(&t.path("dst/huge.bin")) == data);
}

#[test]
fn tuning_options_force_ranges_for_small_and_whole_local_files() {
    let t = Tmp::new();
    for (file, size) in [("small", 1024), ("large", 6 << 20), ("empty", 0)] {
        write(&t.path(&format!("source/{file}")), &prng(size, 909));
    }
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--srcs-in",
            &t.s("source"),
            "--into",
            &t.s("destination"),
            "--performance-tuning=copy-path=ranges,request-size=1M,split-min-size=1M",
            "--performance-tuning",
            "workers=2",
            "-v",
            "--no-progress",
            "--copy-metadata=permissions",
        ])
        .run()
        .unwrap();
    assert_output_ok(&out);
    let observed = tuning_observed(&out);
    assert!(observed["range_requests"].as_u64().unwrap() >= 7);
    assert_eq!(observed["max_request_bytes"], 1 << 20);
    assert_eq!(observed["local_whole_files"], 0);
    assert_eq!(observed["small_batches"], 0);
    assert!(stderr_of(&out).contains("split-min-size=8388608"));
    assert_same_tree(&t.path("source"), &t.path("destination"));
}

#[cfg(debug_assertions)]
fn assert_automatic_streaming_pull_bandwidth_pacing(tcp: bool) {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let data = prng(1 << 20, 967);
    write(&t.path("source"), &data);
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args([
            "cp",
            "-v",
            "--stats",
            "--no-compress",
            "--resource-limits=bandwidth=512K",
            "--performance-tuning=workers=1",
            "--no-progress",
            "--rsh",
            rsh.to_str().unwrap(),
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--tcp-ports",
            EPHEMERAL_TCP_PORTS,
            "--results",
            &t.s("result.jsonl"),
            // The host is this machine, so syq dials the loopback
            // address it advertises.
            "--from",
            "localhost",
            &t.s("source"),
            "--as",
            &t.s("destination"),
        ])
        .env("SYQ_DEBUG", "1")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
        // Advertise only the SSH arrival address.
        .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
        .env("SYQ_TEST_TCP_LOOPBACK_ONLY", "1")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"));
    if tcp {
        command.env("SYQ_TEST_REQUIRE_TCP", "1");
    } else {
        command.arg("--no-tcp");
    }
    let out = command.run().unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("destination")), data);
    let results = fs::read_to_string(t.path("result.jsonl")).unwrap();
    let terminal: serde_json::Value =
        serde_json::from_str(results.lines().last().unwrap()).unwrap();
    assert!(
        terminal["timings"]["transfer_ms"].as_u64().unwrap() >= 1800,
        "{terminal}"
    );
    let observed = tuning_observed(&out);
    // Both TCP and SSH pace the compressed sender stream, so a cap no
    // longer shrinks requests or forces this file out of its normal batch.
    assert_eq!(observed["small_batches"], 1, "{out:?}");
}

#[test]
#[cfg(debug_assertions)]
fn automatic_streaming_pull_preserves_average_bandwidth_pacing_over_ssh() {
    assert_automatic_streaming_pull_bandwidth_pacing(false);
}

#[test]
#[cfg(debug_assertions)]
fn automatic_streaming_pull_preserves_average_bandwidth_pacing_over_tcp() {
    assert_automatic_streaming_pull_bandwidth_pacing(true);
}

#[cfg(debug_assertions)]
#[test]
fn ordinary_range_errors_do_not_poison_the_next_auto_streamed_file() {
    for failure in ["read", "write"] {
        for blocks in [2, 4] {
            let t = Tmp::new();
            let rsh = fake_rsh(&t);
            let original = prng(2 << 20, 968);
            let mut changed = original.clone();
            changed[..blocks * (64 << 10)].fill(b'x');
            write(&t.path("source/bad"), &changed);
            write(&t.path("destination/bad"), &original);
            let good = prng(1 << 20, 969);
            write(&t.path("source/good"), &good);
            // Largest-first scheduling gives bad a short ordinary delta before
            // good's fresh, automatically streamed range on the SAME worker.
            // Cover both a tail drain and an error at the full write window.
            let source = if failure == "read" {
                format!("fake:{}/", t.s("source"))
            } else {
                t.s("source/")
            };
            let destination = if failure == "write" {
                format!("fake:{}/", t.s("destination"))
            } else {
                t.s("destination/")
            };
            let out = remote_syq_command(
                &t,
                &rsh,
                &[
                    "-ac",
                    "-B64K",
                    "-v",
                    "--stats",
                    "--no-compress",
                    &source,
                    &destination,
                ],
            )
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_PER_FILE_COMPARISON", "1")
            .env(
                if failure == "read" {
                    "SYQ_TEST_FAIL_READ_RANGE_NAME"
                } else {
                    "SYQ_TEST_FAIL_WRITE_RANGE_NAME"
                },
                "bad",
            )
            .run()
            .unwrap();
            assert_eq!(out.status.code(), Some(23), "{out:?}");
            assert!(
                stderr_of(&out).contains(if failure == "read" {
                    "test read-range failure"
                } else {
                    "test range write failure"
                }),
                "{out:?}"
            );
            assert!(
                !stderr_of(&out).contains("connection dropped; reopening"),
                "{out:?}"
            );
            assert!(!stderr_of(&out).contains("unexpected response"), "{out:?}");
            assert!(
                !stderr_of(&out).contains("completion fence/count mismatch"),
                "{out:?}"
            );
            assert_eq!(read(&t.path("destination/bad")), original);
            assert_eq!(read(&t.path("destination/good")), good);
            let observed = tuning_observed(&out);
            assert!(observed["range_requests"].as_u64().unwrap() > 0, "{out:?}");
            assert!(
                observed["streaming_ranges"].as_u64().unwrap() > 0,
                "{out:?}"
            );
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn streaming_read_errors_do_not_publish_a_file() {
    let t = Tmp::new();
    let data = prng(1 << 20, 954);
    write(&t.path("src"), &data);
    let args = [
        "-a",
        "--performance-tuning=workers=1",
        "--performance-tuning=copy-path=streaming,request-size=64K",
        &t.s("src"),
        &t.s("dst"),
    ];
    let failed = compat_command()
        .args(args)
        .env("SYQ_TEST_FAIL_READ_RANGE", "1")
        .run()
        .unwrap();
    assert!(!failed.status.success(), "{failed:?}");
    assert!(!t.path("dst").exists());
    let recovered = compat_command().args(args).run().unwrap();
    assert_output_ok(&recovered);
    assert_eq!(read(&t.path("dst")), data);
}

#[test]
fn tuning_options_batch_limits_include_the_first_file() {
    let t = Tmp::new();
    // Stay inside the local tiny-file ceiling while exercising both batch limits.
    for i in 0..7 {
        write(&t.path(&format!("source/{i}")), &prng(60 << 10, i));
    }
    for (files, bytes, expected_files) in [(3, 200 << 10, 3), (10, 100 << 10, 1)] {
        let destination = t.s(&format!("destination-{files}"));
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                "--srcs-in",
                &t.s("source"),
                "--into",
                &destination,
                "--performance-tuning",
                &format!("batch-files={files},batch-bytes={bytes}"),
                "--performance-tuning",
                "workers=1",
                "-v",
                "--no-progress",
                "--copy-metadata=permissions",
            ])
            .run()
            .unwrap();
        assert_output_ok(&out);
        let observed = tuning_observed(&out);
        assert_eq!(observed["max_batch_files"], expected_files, "{observed}");
        assert!(observed["max_batch_bytes"].as_u64().unwrap() <= bytes);
        assert_eq!(observed["range_requests"], 0);
        assert_same_tree(&t.path("source"), Path::new(&destination));
    }
}

#[test]
fn tuning_options_control_the_native_small_copy_shortcut() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("source"), b"native small copy");
    for options in [
        "copy-path=auto",
        "copy-path=auto-streaming",
        "copy-path=ranges",
        "batch-files=2,batch-bytes=512",
    ] {
        let destination = t.s(&format!("destination-{}", options.len()));
        let history = t.path(&format!("history-{options}.sqlite"));
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                &t.s("source"),
                "--to",
                "host",
                "--as",
                &destination,
                "--rsh",
                rsh.to_str().unwrap(),
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--no-tcp",
                "--performance-tuning",
                "workers=1",
                "-v",
                "--no-progress",
                "--performance-tuning",
                options,
            ])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("SYQ_TUNING_CACHE", t.path("cache.json"))
            .env("SYQ_TUNING_HISTORY", &history)
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let observed = tuning_observed(&out);
        let counter = match options {
            "copy-path=auto" | "copy-path=auto-streaming" => "native_small_copies",
            "copy-path=ranges" => "range_requests",
            _ => "small_batches",
        };
        assert_eq!(
            history.exists(),
            counter != "native_small_copies",
            "the control copy must finish without even opening SQLite"
        );
        assert_eq!(observed[counter], 1, "{observed}");
        assert_eq!(read(Path::new(&destination)), b"native small copy");
    }
}

#[test]
fn a_bandwidth_cap_sends_requests_of_125_ms_of_its_rate() {
    let t = Tmp::new();
    let data = prng(2 << 20, 910);
    write(&t.path("source"), &data);
    let start = std::time::Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            &t.s("source"),
            "--as",
            &t.s("destination"),
            "--performance-tuning",
            "workers=1",
            "-v",
            "--no-progress",
            "--resource-limits=bandwidth=2M",
            "--performance-tuning",
            "copy-path=ranges,request-size=2M",
        ])
        .run()
        .unwrap();
    assert_output_ok(&out);
    // Eight 256 KiB requests at 2 MiB/s; the first goes out on the pacing
    // clock's idle credit, so the last is admitted after 875 ms.
    assert!(
        start.elapsed() >= std::time::Duration::from_millis(750),
        "{out:?}"
    );
    let observed = tuning_observed(&out);
    assert_eq!(observed["max_request_bytes"], 256 << 10, "{observed}");
    assert_eq!(read(&t.path("destination")), data);

    // The removed bw-pacing key is named as removed.
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            &t.s("source"),
            "--as",
            &t.s("removed"),
            "--resource-limits=bandwidth=2M",
            "--performance-tuning",
            "bw-pacing=average",
        ])
        .run()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        stderr_of(&out).contains("bw-pacing is no longer a --performance-tuning key"),
        "{out:?}"
    );
    assert!(!t.path("removed").exists());
}

#[test]
fn tuning_options_are_in_full_help_and_validate_before_copying() {
    let t = Tmp::new();
    write(&t.path("source"), b"source");
    for interface in ["cp", "rsync"] {
        let help = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([interface, "--help"])
            .run()
            .unwrap();
        assert_output_ok(&help);
        assert!(!String::from_utf8_lossy(&help.stdout).contains("--performance-tuning"));
        let help = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([interface, "--help-all"])
            .run()
            .unwrap();
        assert_output_ok(&help);
        let text = String::from_utf8_lossy(&help.stdout);
        assert!(
            text.contains("--performance-tuning") && text.contains("pipeline-depth"),
            "{text}"
        );
        assert!(!text.contains("job-storage"), "{text}");
        for options in [
            "typo=4",
            "job-storage=combined",
            "job-storage=compact",
            "job-storage=inline",
            "pipeline-depth=0",
            "request-size=65M",
            "pipeline-depth=4,pipeline-depth=8",
            "copy-path=ranges,batch-files=1",
            "copy-path=streaming,batch-files=1",
            "copy-path=streaming,pipeline-depth=4",
            "bw-pacing=average",
        ] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args([interface, "--performance-tuning", options, &t.s("source")]);
            if interface == "cp" {
                command.arg("--as");
            }
            let out = command.arg(t.s("destination")).run().unwrap();
            assert!(!out.status.success(), "{out:?}");
            assert!(stderr_of(&out).contains("--performance-tuning"), "{out:?}");
            assert!(!t.path("destination").exists());
        }
    }
}

#[test]
fn tuning_options_keep_the_aggregate_bandwidth_limit() {
    let t = Tmp::new();
    let data = prng(2 * 1024 * 1024, 906);
    write(&t.path("source"), &data);
    let start = std::time::Instant::now();
    let out = run_ok(&[
        "-a",
        "--resource-limits=bandwidth=1M",
        "--performance-tuning=workers=4",
        "--performance-tuning=request-size=64M,pipeline-depth=64",
        &t.s("source"),
        &t.s("destination"),
    ]);
    assert!(
        start.elapsed() >= std::time::Duration::from_millis(1600),
        "{out}"
    );
    assert_eq!(read(&t.path("destination")), data);
}

#[test]
fn paced_small_batches_use_one_aggregate_limit_across_local_workers() {
    let t = Tmp::new();
    for i in 0..128 {
        let mut data = vec![0; 8192];
        data[0] = i;
        write(&t.path(&format!("src/{i}")), &data);
    }
    // Charge all 1 MiB of logical data even with sparse output. Four
    // workers share the initial 128 KiB, leaving 875 ms of pacing.
    let start = std::time::Instant::now();
    let out = compat_command()
        .args([
            "-aS",
            "--no-progress",
            "--stats",
            "--performance-tuning=workers=4",
            "--bwlimit=1M",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .run()
        .unwrap();
    let elapsed = start.elapsed();
    assert_output_ok(&out);
    let observed = tuning_observed(&out);
    assert!(
        elapsed >= std::time::Duration::from_millis(800),
        "{elapsed:?}"
    );
    assert!(
        observed["max_batch_files"].as_u64().unwrap() > 1,
        "{observed}"
    );
    assert!(
        observed["max_batch_bytes"].as_u64().unwrap() <= 32 << 10,
        "{observed}"
    );
    assert_eq!(observed["local_whole_files"], 0);
    assert_eq!(observed["range_requests"], 0);
    assert_same_tree(&t.path("src"), &t.path("dst"));
}

#[test]
fn bwlimit_is_aggregate_across_workers() {
    let t = Tmp::new();
    for i in 0..4 {
        write(
            &t.path(&format!("src/{i}.bin")),
            &prng(512 * 1024, i as u64 + 100),
        );
    }

    // Four independent files keep four workers active. At 1 MiB/s, their
    // aggregate 2 MiB must take about two seconds (minus the initial burst). A
    // mistakenly per-worker limiter would finish in well under one second.
    let start = std::time::Instant::now();
    run_ok(&[
        "-a",
        "--performance-tuning",
        "workers=4",
        "--resource-limits",
        "bandwidth=1M",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    let elapsed = start.elapsed();
    assert!(
        elapsed >= std::time::Duration::from_millis(1600),
        "aggregate 2 MiB copy completed too quickly: {elapsed:?}"
    );
    assert_same_tree(&t.path("src"), &t.path("dst"));
}

#[test]
fn bwlimit_rejects_invalid_rates() {
    let t = Tmp::new();
    write(&t.path("src/f"), b"x");
    let out = syq(&[
        "-a",
        "--resource-limits",
        "bandwidth=fast",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("bad bandwidth"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(all(target_os = "linux", debug_assertions))]
#[test]
fn fallocate_no_space_is_fatal_and_stops_later_files() {
    let t = Tmp::new();
    write(&t.path("src/a-large"), &vec![b'x'; 256 * 1024]);
    write(
        &t.path("src/z-small"),
        b"must not be copied after disk-full",
    );
    write(&t.path("dst/existing"), b"make this an update");

    let output = compat_command()
        .args([
            "-a",
            "--block-size",
            "64K",
            "--resource-limits",
            "bandwidth=1G",
            "--performance-tuning",
            "workers=1",
            &t.s("src/"),
            &t.s("dst"),
            "--no-progress",
        ])
        .env("SYQ_TEST_FALLOCATE_ERRNO", "no_space")
        .run()
        .unwrap();

    assert!(
        !output.status.success(),
        "injected ENOSPC unexpectedly succeeded:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("preallocate destination file"), "{stderr}");
    assert!(!t.path("dst/a-large").exists());
    assert!(
        !t.path("dst/z-small").exists(),
        "disk-full must abort the transfer instead of continuing per-file"
    );
}

#[cfg(all(target_os = "linux", debug_assertions))]
#[test]
fn fallocate_unsupported_filesystem_still_uses_sparse_fallback() {
    let t = Tmp::new();
    write(&t.path("src/file"), &vec![b'x'; 256 * 1024]);
    write(&t.path("dst/existing"), b"make this an update");

    let output = compat_command()
        .args([
            "-a",
            "--block-size",
            "64K",
            "--resource-limits",
            "bandwidth=1G",
            "--performance-tuning",
            "workers=1",
            &t.s("src/"),
            &t.s("dst"),
            "--no-progress",
        ])
        .env("SYQ_TEST_FALLOCATE_ERRNO", "unsupported")
        .run()
        .unwrap();

    assert_output_ok(&output);
    assert_eq!(read(&t.path("dst/file")), vec![b'x'; 256 * 1024]);
}

#[test]
fn small_pushes_take_one_turn_and_match_the_engine() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    fs::create_dir_all(t.path("remote-home")).unwrap();
    write(&t.path("src/one.txt"), b"one");
    write(&t.path("src/two.txt"), b"");
    write(&t.path("src/three.bin"), &[7u8; 4096]);
    fs::set_permissions(t.path("src/one.txt"), fs::Permissions::from_mode(0o640)).unwrap();
    set_mtime(&t.path("src/one.txt"), 1_700_000_000);
    let sources = [t.s("src/one.txt"), t.s("src/two.txt"), t.s("src/three.bin")];
    let push = |label: &str, engine: bool, sources: &[String], placement: &[&str]| {
        let results = t.s(&format!("{label}.ndjson"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .current_dir(t.path("remote-home"))
            .args([
                "cp",
                "--if-exists=update",
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--no-progress",
                "-v",
                "--results",
                &results,
            ])
            .args(sources)
            .args(["--to", "fake.example"])
            .args(placement)
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path(&format!("{label}.rsh.log")))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .env("SYQ_DEBUG", "1");
        if engine {
            command.env("SYQ_TEST_DISABLE_SMALL_COPY", "1");
        }
        let output = command.run().unwrap();
        let records: Vec<serde_json::Value> = String::from_utf8(read(Path::new(&results)))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (output, records)
    };
    // The comparable part of a results stream: operation records as a set,
    // because worker order is not deterministic, and the terminal record
    // without its timing. Periodic progress records are not part of it.
    let comparable = |records: &[serde_json::Value]| {
        let mut operations: Vec<String> = records
            .iter()
            .filter(|record| record["type"] == "operation_result")
            .map(|record| {
                let mut record = record.clone();
                record.as_object_mut().unwrap().remove("seq");
                record.to_string()
            })
            .collect();
        operations.sort();
        let mut terminal = records.last().unwrap().clone();
        if terminal["bytes_transferred"].as_u64().unwrap() > 0 {
            let span = terminal["timings"]["transfer_ms"]
                .as_u64()
                .expect("copy timing");
            assert!(span <= terminal["timings"]["total_ms"].as_u64().unwrap());
        }
        for key in ["seq", "timings"] {
            terminal.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(terminal["type"], "result");
        (operations, terminal)
    };
    // The summary line without its elapsed time and rate.
    let summary = |output: &Output| {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout
            .lines()
            .find(|line| line.starts_with("syq: transferred"))
            .unwrap_or_else(|| panic!("no summary in {stdout}"));
        // The two destinations and timings differ. A zero-byte run
        // omits the rate, but both paths must report the same outcome.
        let (timed, _) = line.rsplit_once(" → ").unwrap();
        timed.rsplit_once(", ").unwrap().0.to_string()
    };

    fs::create_dir_all(t.path("dest-fast")).unwrap();
    fs::create_dir_all(t.path("dest-engine")).unwrap();
    let (fast, fast_records) = push("fast", false, &sources, &["--into", &t.s("dest-fast")]);
    let (engine, engine_records) = push("engine", true, &sources, &["--into", &t.s("dest-engine")]);
    assert_output_ok(&fast);
    assert_output_ok(&engine);
    assert!(
        stderr_of(&fast).contains("small copy: published"),
        "{}",
        stderr_of(&fast)
    );
    assert!(
        !stderr_of(&engine).contains("small copy"),
        "{}",
        stderr_of(&engine)
    );
    assert_eq!(
        summary(&fast),
        "syq: transferred 3 files (4.00 KiB), 0 B unchanged (0 files), 0 dirs created"
    );
    assert_eq!(summary(&fast), summary(&engine));
    assert_eq!(comparable(&fast_records), comparable(&engine_records));
    for name in ["one.txt", "two.txt", "three.bin"] {
        let (a, b) = (
            t.path("dest-fast").join(name),
            t.path("dest-engine").join(name),
        );
        assert_eq!(read(&a), read(&t.path("src").join(name)));
        assert_eq!(read(&a), read(&b));
        let (ma, mb) = (fs::metadata(&a).unwrap(), fs::metadata(&b).unwrap());
        assert_eq!(ma.mode() & 0o7777, mb.mode() & 0o7777, "{name}");
        assert_eq!(ma.mtime(), mb.mtime(), "{name}");
    }
    assert_eq!(
        fs::metadata(t.path("dest-fast/one.txt")).unwrap().mtime(),
        1_700_000_000
    );
    let listed: Vec<String> = String::from_utf8_lossy(&fast.stdout)
        .lines()
        .filter(|line| !line.starts_with("syq:"))
        .map(str::to_string)
        .collect();
    assert_eq!(
        listed,
        ["one.txt", "two.txt", "three.bin"].map(|name| format!(
            "{} → fake.example:{}",
            t.s(&format!("src/{name}")),
            t.s(&format!("dest-fast/{name}"))
        ))
    );
    // One ssh session carried the whole copy: no route probe, no data worker.
    assert_eq!(
        fs::read_to_string(t.path("fast.rsh.log"))
            .unwrap()
            .lines()
            .count(),
        1
    );

    // Exact placement of one file, in both paths.
    let (exact, exact_records) = push(
        "exact",
        false,
        &sources[..1],
        &["--as", &t.s("dest-fast/renamed.txt")],
    );
    let (exact_engine, exact_engine_records) = push(
        "exact-engine",
        true,
        &sources[..1],
        &["--as", &t.s("dest-engine/renamed.txt")],
    );
    assert_output_ok(&exact);
    assert_output_ok(&exact_engine);
    assert!(stderr_of(&exact).contains("small copy: published"));
    assert_eq!(read(&t.path("dest-fast/renamed.txt")), b"one");
    assert_eq!(summary(&exact), summary(&exact_engine));
    assert_eq!(
        comparable(&exact_records),
        comparable(&exact_engine_records)
    );

    // Changed existing files keep destination permissions by default.
    for dir in ["dest-fast", "dest-engine"] {
        fs::set_permissions(
            t.path(&format!("{dir}/renamed.txt")),
            fs::Permissions::from_mode(0o604),
        )
        .unwrap();
        write(&t.path(&format!("{dir}/renamed.txt")), b"old contents");
    }
    let (fast, _) = push(
        "kept-mode",
        false,
        &sources[..1],
        &["--as", &t.s("dest-fast/renamed.txt")],
    );
    let (engine, _) = push(
        "kept-mode-engine",
        true,
        &sources[..1],
        &["--as", &t.s("dest-engine/renamed.txt")],
    );
    assert_output_ok(&fast);
    assert_output_ok(&engine);
    for dir in ["dest-fast", "dest-engine"] {
        assert_eq!(
            fs::metadata(t.path(&format!("{dir}/renamed.txt")))
                .unwrap()
                .mode()
                & 0o7777,
            0o604
        );
    }
    // Explicit source-mode preservation repairs a quick-checked file in place.
    let (fast, fast_records) = push(
        "repair-mode",
        false,
        &sources[..1],
        &[
            "--as",
            &t.s("dest-fast/renamed.txt"),
            "--copy-metadata=permissions",
        ],
    );
    let (engine, engine_records) = push(
        "repair-mode-engine",
        true,
        &sources[..1],
        &[
            "--as",
            &t.s("dest-engine/renamed.txt"),
            "--copy-metadata=permissions",
        ],
    );
    assert_output_ok(&fast);
    assert_output_ok(&engine);
    assert_eq!(comparable(&fast_records), comparable(&engine_records));
    for dir in ["dest-fast", "dest-engine"] {
        assert_eq!(
            fs::metadata(t.path(&format!("{dir}/renamed.txt")))
                .unwrap()
                .mode()
                & 0o7777,
            0o640
        );
    }

    // Relative exact placement uses the same request-prefix spelling as the
    // receiver. A plain leaf must not cost a declined request and fallback.
    for (label, prefix) in [("relative", ""), ("dot-relative", "./")] {
        let fast_name = format!("{prefix}{label}-fast.txt");
        let engine_name = format!("{prefix}{label}-engine.txt");
        let (fast, fast_records) = push(label, false, &sources[..1], &["--as", &fast_name]);
        let (engine, engine_records) = push(
            &format!("{label}-engine"),
            true,
            &sources[..1],
            &["--as", &engine_name],
        );
        assert_output_ok(&fast);
        assert_output_ok(&engine);
        assert!(
            stderr_of(&fast).contains("small copy: published"),
            "{}",
            stderr_of(&fast)
        );
        assert_eq!(read(&t.path("remote-home").join(&fast_name)), b"one");
        assert_eq!(summary(&fast), summary(&engine));
        assert_eq!(comparable(&fast_records), comparable(&engine_records));
        assert_eq!(
            fs::read_to_string(t.path(&format!("{label}.rsh.log")))
                .unwrap()
                .lines()
                .count(),
            1,
        );
    }

    // A mixed update and quick-check finishes without TCP discovery or
    // additional SSH data sessions, and matches the general engine.
    write(&t.path("dest-fast/one.txt"), b"stale");
    write(&t.path("dest-engine/one.txt"), b"stale");
    let (fast_existing, fast_existing_records) = push(
        "fast-existing",
        false,
        &sources,
        &["--into", &t.s("dest-fast")],
    );
    let (engine_existing, engine_existing_records) = push(
        "engine-existing",
        true,
        &sources,
        &["--into", &t.s("dest-engine")],
    );
    assert_output_ok(&fast_existing);
    assert_output_ok(&engine_existing);
    let declined = stderr_of(&fast_existing);
    assert!(declined.contains("small copy: published"), "{declined}");
    assert!(!declined.contains("TCP route probes started"), "{declined}");
    assert_eq!(
        fs::read_to_string(t.path("fast-existing.rsh.log"))
            .unwrap()
            .lines()
            .count(),
        1
    );
    assert_eq!(summary(&fast_existing), summary(&engine_existing));
    assert_eq!(
        comparable(&fast_existing_records),
        comparable(&engine_existing_records)
    );
    assert_eq!(read(&t.path("dest-fast/one.txt")), b"one");

    for (label, change_mtime, change_mode) in [
        ("unchanged", false, false),
        ("same-content", true, false),
        ("metadata", false, true),
    ] {
        let before = fs::metadata(t.path("dest-fast/one.txt")).unwrap().ino();
        if change_mtime {
            set_mtime(&t.path("src/one.txt"), 1_700_000_100);
        }
        if change_mode {
            fs::set_permissions(t.path("src/one.txt"), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let (fast, fast_records) = push(label, false, &sources, &["--into", &t.s("dest-fast")]);
        let (engine, engine_records) = push(
            &format!("{label}-engine"),
            true,
            &sources,
            &["--into", &t.s("dest-engine")],
        );
        assert_output_ok(&fast);
        assert_output_ok(&engine);
        assert_eq!(summary(&fast), summary(&engine), "{label}");
        assert_eq!(
            comparable(&fast_records),
            comparable(&engine_records),
            "{label}"
        );
        assert_eq!(
            fs::metadata(t.path("dest-fast/one.txt")).unwrap().ino(),
            before
        );
        assert_eq!(
            fs::metadata(t.path("dest-fast/one.txt")).unwrap().mtime(),
            fs::metadata(t.path("dest-engine/one.txt")).unwrap().mtime()
        );
        assert!(stderr_of(&fast).contains("small copy: published"));
        assert!(!stderr_of(&fast).contains("TCP route probes started"));
        assert_eq!(
            fs::read_to_string(t.path(format!("{label}.rsh.log").as_str()))
                .unwrap()
                .lines()
                .count(),
            1
        );
    }

    // A missing directory is created in the same turn, with its parents.
    for (label, placement, name, created) in [
        ("missing", "--into", "new/inner", Some(true)),
        ("missing-exact", "--as", "other/inner/one.txt", None),
    ] {
        let destination = |engine| t.s(&format!("dest-{engine}/{name}"));
        let (fast, fast_records) = push(
            label,
            false,
            &sources[..1],
            &[placement, &destination("fast")],
        );
        let (engine, engine_records) = push(
            &format!("{label}-engine"),
            true,
            &sources[..1],
            &[placement, &destination("engine")],
        );
        assert_output_ok(&fast);
        assert_output_ok(&engine);
        assert!(
            stderr_of(&fast).contains("small copy: published"),
            "{}",
            stderr_of(&fast)
        );
        let engine_summary = summary(&engine).replace("dest-engine", "dest-fast");
        assert_eq!(summary(&fast), engine_summary, "{label}");
        assert_eq!(comparable(&fast_records), comparable(&engine_records));
        let terminal = fast_records.last().unwrap();
        assert_eq!(terminal["container_created"].as_bool(), created);
        for directory in ["dest-fast", "dest-engine"] {
            let top = name.split('/').next().unwrap();
            let file = format!("{directory}/{top}/inner/one.txt");
            assert_eq!(read(&t.path(&file)), b"one");
        }
        let mode = |directory: &str| {
            let top = name.split('/').next().unwrap();
            let made = t.path(&format!("{directory}/{top}/inner"));
            fs::metadata(made).unwrap().mode()
        };
        assert_eq!(mode("dest-fast"), mode("dest-engine"), "{label}");
    }
}

/// The one-turn push refuses, fails, warns, and explains itself exactly as
/// the engine does: the fresh-destination capacity preflight, a staging
/// failure that publishes nothing, a source named like a sidecar, and the
/// -vv route report.
#[test]
fn small_push_refusals_and_failures_match_the_engine() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    write(&t.path("src/one.txt"), b"one");
    write(&t.path("src/two.txt"), b"two");
    write(&t.path("src/three.txt"), b"three");
    let sources = [t.s("src/one.txt"), t.s("src/two.txt"), t.s("src/three.txt")];
    let push = |label: &str,
                engine: bool,
                env: &[(&str, &str)],
                extra: &[&str],
                sources: &[String],
                placement: &[&str]| {
        let results = t.s(&format!("{label}.ndjson"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args([
                "cp",
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--no-progress",
                "--results",
                &results,
            ])
            .args(extra)
            .args(sources)
            .args(["--to", "fake.example"])
            .args(placement)
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path(&format!("{label}.rsh.log")))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .env("SYQ_DEBUG", "1");
        for (key, value) in env {
            command.env(key, value);
        }
        if engine {
            command.env("SYQ_TEST_DISABLE_SMALL_COPY", "1");
        }
        let output = command.run().unwrap();
        let records: Vec<serde_json::Value> = String::from_utf8(read(Path::new(results.as_str())))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (output, records)
    };
    // Records compare with the destination directory's own name masked,
    // since a failure message names the path it failed on.
    let comparable = |records: &[serde_json::Value], dir: &str| {
        let mut operations: Vec<String> = records
            .iter()
            .filter(|record| record["type"] == "operation_result")
            .map(|record| {
                let mut record = record.clone();
                record.as_object_mut().unwrap().remove("seq");
                record.to_string().replace(&t.s(dir), "<destination>")
            })
            .collect();
        operations.sort();
        let mut terminal = records.last().unwrap().clone();
        if terminal["bytes_transferred"].as_u64().unwrap() > 0 {
            let span = terminal["timings"]["transfer_ms"]
                .as_u64()
                .expect("copy timing");
            assert!(span <= terminal["timings"]["total_ms"].as_u64().unwrap());
        }
        for key in ["seq", "timings"] {
            terminal.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(terminal["type"], "result");
        (operations, terminal)
    };

    // Capacity estimates do not block either real-copy implementation.
    for dir in ["cap-fast", "cap-engine"] {
        fs::create_dir_all(t.path(dir)).unwrap();
    }
    let no_space = [("SYQ_TEST_AVAILABLE_BYTES", "0")];
    let (fast, fast_records) = push(
        "cap-fast",
        false,
        &no_space,
        &[],
        &sources,
        &["--into", &t.s("cap-fast")],
    );
    let (engine, engine_records) = push(
        "cap-engine",
        true,
        &no_space,
        &[],
        &sources,
        &["--into", &t.s("cap-engine")],
    );
    assert_output_ok(&fast);
    assert_output_ok(&engine);
    assert_eq!(
        comparable(&fast_records, "cap-fast"),
        comparable(&engine_records, "cap-engine")
    );
    for dir in ["cap-fast", "cap-engine"] {
        assert!(fs::read_dir(t.path(dir)).unwrap().next().is_some(), "{dir}");
    }

    // A staging failure publishes no final files; the engine then reports
    // the same failure, keeps its partial, and publishes the rest.
    for dir in ["stage-fast", "stage-engine"] {
        fs::create_dir_all(t.path(dir)).unwrap();
    }
    let injected = [("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME", "/two.txt")];
    let (fast, fast_records) = push(
        "stage-fast",
        false,
        &injected,
        &[],
        &sources,
        &["--into", &t.s("stage-fast")],
    );
    let (engine, engine_records) = push(
        "stage-engine",
        true,
        &injected,
        &[],
        &sources,
        &["--into", &t.s("stage-engine")],
    );
    assert!(
        stderr_of(&fast).contains("staging failed"),
        "{}",
        stderr_of(&fast)
    );
    assert_eq!(fast.status.code(), Some(23));
    assert_eq!(engine.status.code(), Some(23));
    assert_eq!(
        comparable(&fast_records, "stage-fast"),
        comparable(&engine_records, "stage-engine")
    );
    for dir in ["stage-fast", "stage-engine"] {
        assert_eq!(read(&t.path(dir).join("one.txt")), b"one", "{dir}");
        assert_eq!(read(&t.path(dir).join("three.txt")), b"three", "{dir}");
        assert!(!t.path(dir).join("two.txt").exists(), "{dir}");
        assert_eq!(partial_files(&t.path(dir)).len(), 1, "{dir}");
    }

    // A source named like a sidecar reaches the engine, which warns.
    let sidecar = partial_files(&t.path("stage-engine")).pop().unwrap();
    fs::create_dir_all(t.path("side")).unwrap();
    let (side, _) = push(
        "side",
        false,
        &[],
        &[],
        &[sidecar.to_string_lossy().into_owned()],
        &["--into", &t.s("side")],
    );
    assert_output_ok(&side);
    assert!(
        !stderr_of(&side).contains("small copy: sending"),
        "{}",
        stderr_of(&side)
    );
    assert!(
        stderr_of(&side).contains("recognizable SYQ partial path"),
        "{}",
        stderr_of(&side)
    );

    // Retry without the staging fault: the fallback engine must complete
    // the remaining file, preserving the candidate and prior successes.
    for dir in ["stage-fast", "stage-engine"] {
        let (retried, records) = push(
            &format!("{dir}-retry"),
            false,
            &[],
            &[],
            &sources,
            &["--into", &t.s(dir)],
        );
        assert_output_ok(&retried);
        assert_eq!(records.last().unwrap()["status"], "success");
        for (name, data) in [
            ("one.txt", b"one".as_slice()),
            ("two.txt", b"two"),
            ("three.txt", b"three"),
        ] {
            assert_eq!(read(&t.path(dir).join(name)), data, "{dir}/{name}");
        }
        assert_eq!(partial_files(&t.path(dir)).len(), 1, "{dir}");
    }

    // The engine goes on in a directory that the offer created, and the copy
    // still reports that it did.
    let missing: Vec<_> = [false, true]
        .into_iter()
        .map(|engine| {
            let dir = if engine { "new-engine" } else { "new-fast" };
            let (out, records) = push(
                dir,
                engine,
                &[("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME", "two.txt")],
                &[],
                &sources,
                &["--into", &t.s(dir)],
            );
            assert!(!out.status.success(), "{}", stderr_of(&out));
            assert_eq!(records.last().unwrap()["container_created"], true);
            assert_eq!(read(&t.path(dir).join("one.txt")), b"one");
            assert!(!t.path(dir).join("two.txt").exists());
            comparable(&records, dir)
        })
        .collect();
    assert_eq!(missing[0], missing[1]);

    // So it does if the receiver stops before it stages anything.
    for engine in [false, true] {
        let dir = if engine {
            "stopped-engine"
        } else {
            "stopped-fast"
        };
        let (out, records) = push(
            dir,
            engine,
            &[],
            &["--copy-if", "dst.exists or (1 / 0 = 0)"],
            &sources,
            &["--into", &t.s(dir)],
        );
        assert!(!out.status.success(), "{}", stderr_of(&out));
        assert!(t.path(dir).is_dir());
        assert_eq!(records.last().unwrap()["container_created"], true, "{dir}");
    }

    // -vv explains the helper and the route.
    fs::create_dir_all(t.path("verbose")).unwrap();
    let (verbose, _) = push(
        "verbose",
        false,
        &[],
        &["-vv"],
        &sources,
        &["--into", &t.s("verbose")],
    );
    assert_output_ok(&verbose);
    let report = stderr_of(&verbose);
    assert!(report.contains("small copy: published"), "{report}");
    for line in [
        "  helper: ",
        "  transport: control connection",
        "syq: concurrency: no data connections",
    ] {
        assert!(report.contains(line), "{line} missing from:\n{report}");
    }
}

#[test]
fn files_from_repeats_and_late_listed_dirs_across_chunks() {
    let t = Tmp::new();
    write(&t.path("src/d/inner"), b"i");
    write(&t.path("src/d/sub/deep"), b"x");
    let mut list = String::from("d/inner\n");
    for i in 0..1200 {
        write(&t.path(&format!("src/many/f{i}")), b"f");
        list.push_str(&format!("many/f{i}\n"));
    }
    // After the 1000-entry boundary: repeat a path, and list `d` (so far only
    // an implied parent) explicitly so -r walks it.
    list.push_str("d/inner\nd\n");
    write(&t.path("list"), list.as_bytes());
    let so = run_ok(&[
        "-a",
        "-r",
        "--files-from",
        &t.s("list"),
        &t.s("src"),
        &t.s("dst"),
    ]);
    assert_eq!(transferred(&so), 1202);
    assert!(t.path("dst/d/sub/deep").is_file());
    assert!(t.path("dst/many/f1199").is_file());
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn copy_local_exdev_auto_fallback_restores_parallel_workers() {
    let t = Tmp::new();
    let contents = vec![b'x'; 8 * 1024 * 1024];
    write(&t.path("src"), &contents);

    let out = compat_command()
        .args(["-a", "--stats", "--no-progress", &t.s("src"), &t.s("dst")])
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_SOURCE_NFS", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), contents);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "connections: auto: settled at {0} (path {0}, peak {0})",
            expected_local_start()
        )),
        "{stdout}"
    );
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn copy_local_disk_exdev_uses_parallel_whole_file_workers() {
    for connections in [None, Some("2")] {
        let t = Tmp::new();
        for index in 0..4 {
            write(&t.path(&format!("src/file{index}")), &prng(5 << 20, index));
        }
        write(&t.path("src/small"), b"small file batch");
        let mut command = compat_command();
        command.args(["-a", "--no-progress", &t.s("src/"), &t.s("dst/")]);
        if let Some(connections) = connections {
            command.args(["--performance-tuning", &format!("workers={connections}")]);
        }
        let out = command
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", "local")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        let observed = tuning_observed(&out);
        assert_eq!(observed["local_whole_files"], 4);
        assert_eq!(observed["range_requests"], 0);
        assert!(observed["small_batches"].as_u64().unwrap() > 0);
        assert!(partial_files(&t.0).is_empty());
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn copy_local_disk_single_file_retains_parallel_ranges() {
    for connections in [None, Some("2")] {
        let t = Tmp::new();
        let contents = prng(8 << 20, 458);
        write(&t.path("src"), &contents);
        let mut command = compat_command();
        command.args(["-a", "--stats", "--no-progress", &t.s("src"), &t.s("dst")]);
        if let Some(connections) = connections {
            command.args(["--performance-tuning", &format!("workers={connections}")]);
        }
        let out = command
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", "local")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), contents);
        let observed = tuning_observed(&out);
        assert_eq!(observed["local_whole_files"], 0);
        assert!(observed["range_requests"].as_u64().unwrap() > 0);
        if connections.is_none() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains(&format!(
                    "connections: auto: settled at {0} (path {0}, peak {0})",
                    expected_local_start()
                )),
                "{stdout}"
            );
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn copy_local_nfs_exdev_keeps_automatic_parallel_cases() {
    let cases: &[(&[&str], Option<&str>)] = &[
        (&[], Some("SYQ_TEST_COPY_LOCAL_SOURCE_NFS")),
        (&[], Some("SYQ_TEST_COPY_LOCAL_NFS_SYNC")),
        (&["--performance-tuning", "workers=2"], None),
    ];
    for (extra_args, extra_env) in cases {
        let t = Tmp::new();
        let contents = vec![b'x'; 8 * 1024 * 1024];
        write(&t.path("src"), &contents);
        let src = t.s("src");
        let dst = t.s("dst");
        let mut command = compat_command();
        command
            .args(["-a", "--no-progress"])
            .args(*extra_args)
            .args([&src, &dst])
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_NFS", "1")
            .env("SYQ_TEST_COPY_LOCAL_SOURCE_DISK", "1")
            .env("SYQ_TEST_FAIL_READ_RANGE", "1");
        if let Some(name) = extra_env {
            command.env(name, "1");
        }
        let out = command.run().unwrap();
        assert!(!out.status.success(), "case unexpectedly used one writer");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("test read-range failure"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn local_read_ahead_shrink_keeps_old_destination() {
    {
        let t = Tmp::new();
        write(&t.path("source"), &prng(17 << 20, 919));
        write(&t.path("destination"), b"old destination");
        let ready = t.path("ready");
        let resume = t.path("continue");
        let mut child = compat_command()
            .args(["-a", "--no-progress", &t.s("source"), &t.s("destination")])
            .env("SYQ_TEST_LOCAL_READ_AHEAD", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", "local")
            .env("SYQ_TEST_OVERLAP_READY", &ready)
            .env("SYQ_TEST_OVERLAP_CONTINUE", &resume)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready.exists() && std::time::Instant::now() < deadline {
            assert!(child.try_wait().unwrap().is_none());
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            ready.exists(),
            "overlap copy did not reach its first-block barrier"
        );
        File::create(t.path("source")).unwrap();
        write(&resume, b"continue");
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success(), "{out:?}");
        assert_eq!(read(&t.path("destination")), b"old destination");
        let changed = prng(17 << 20, 920);
        write(&t.path("source"), &changed);
        let out = compat_command()
            .args([
                "-a",
                "--no-progress",
                "--performance-tuning=copy-path=ranges",
                &t.s("source"),
                &t.s("destination"),
            ])
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("destination")), changed);
    }
}

fn history_command(t: &Tmp) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.env("SYQ_TUNING_CACHE", t.path("legacy.json"));
    command.env("SYQ_TUNING_HISTORY", t.path("history.sqlite"));
    command
}

#[test]
fn tuning_history_records_short_copy_and_exports_interactive_timeline() {
    let t = Tmp::new();
    for n in 0..32 {
        write(
            &t.path(&format!("private-source/secret-{n}")),
            &prng(8192, n),
        );
    }
    let output = history_command(&t)
        .args([
            "cp",
            "--srcs-in",
            &t.s("private-source"),
            "--into",
            &t.s("private-destination"),
            "--no-progress",
            "--results",
            &t.s("results.ndjson"),
        ])
        .run()
        .unwrap();
    assert_output_ok(&output);
    let terminal: serde_json::Value = serde_json::from_str(
        fs::read_to_string(t.path("results.ndjson"))
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    let output = history_command(&t)
        .args(["tuning-cache", "export"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("private-source"));
    assert!(!text.contains("secret-"));
    assert!(!text.contains("private-destination"));
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        records
            .iter()
            .filter(|r| r["event"]["kind"] == "context")
            .count(),
        1
    );
    assert_eq!(records[0]["run"]["status"], "success");
    let copying_ms = records[0]["run"]["summary"]["copying_elapsed_ms"]
        .as_u64()
        .unwrap();
    assert_eq!(terminal["timings"]["transfer_ms"], copying_ms);
    assert!(records[0]["run"].get("selected_workers").is_none());
    assert!(records
        .iter()
        .any(|r| r["event"]["data"]["disposition"] == "final_partial"));
    assert!(records
        .iter()
        .any(|r| r["event"]["kind"] == "workers_start"));
    assert_eq!(
        fs::metadata(t.path("history.sqlite")).unwrap().mode() & 0o777,
        0o600
    );
    let id = records[0]["run"]["id"].as_i64().unwrap().to_string();
    let html = history_command(&t)
        .args(["tuning-cache", "show", &id, "--html"])
        .run()
        .unwrap();
    assert_output_ok(&html);
    let html = String::from_utf8(html.stdout).unwrap();
    assert!(html.contains("<svg"));
    assert!(html.contains("final_partial"));
    assert!(!html.contains("__HISTORY_DATA__"));
    let list = history_command(&t)
        .args(["tuning-cache", "list"])
        .run()
        .unwrap();
    assert_output_ok(&list);
    let list = String::from_utf8(list.stdout).unwrap();
    let mut lines = list.lines();
    assert_eq!(
        lines.next(),
        Some("ID\tDATE\tSTATUS\tSECONDS\tFILES\tBYTES\tEVENTS")
    );
    let row: Vec<&str> = lines.next().unwrap().split('\t').collect();
    assert_eq!(row.len(), 7, "{list}");
    assert_eq!(row[0], id);
    assert_eq!(row[2], "success");
    assert_eq!(row[4], "32", "{list}");
    let cleared = history_command(&t)
        .args(["tuning-cache", "clear"])
        .run()
        .unwrap();
    assert_output_ok(&cleared);
    let empty = history_command(&t)
        .args(["tuning-cache", "export"])
        .run()
        .unwrap();
    assert_output_ok(&empty);
    assert!(empty.stdout.is_empty());
}

#[test]
fn tuning_history_records_failed_copy_without_recommending_it() {
    let t = Tmp::new();
    let output = history_command(&t)
        .args([
            "cp",
            &t.s("missing"),
            "--as",
            &t.s("destination"),
            "--no-progress",
        ])
        .run()
        .unwrap();
    assert!(!output.status.success());
    let output = history_command(&t)
        .args(["tuning-cache", "export"])
        .run()
        .unwrap();
    assert_output_ok(&output);
    let text = String::from_utf8(output.stdout).unwrap();
    let record: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(record["run"]["status"], "failed");
    assert!(record["run"].get("selected_workers").is_none());
}

#[test]
fn disabling_tuning_cache_also_disables_history() {
    let t = Tmp::new();
    write(&t.path("source"), b"copy without persistence");
    let output = history_command(&t)
        .env("SYQ_TUNING_CACHE", "")
        .args([
            "cp",
            &t.s("source"),
            "--as",
            &t.s("destination"),
            "--no-progress",
        ])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert!(!t.path("history.sqlite").exists());
    assert!(!t.path("legacy.json").exists());
}

/// Whatever place the user gives it, `clear` removes only what syq made.
#[test]
fn clearing_the_tuning_cache_leaves_the_files_of_others() {
    let t = Tmp::new();
    let theirs = [
        "work/notes",
        "work/sub/deep",
        "work/project.memory/photo",
        "beside",
    ];
    theirs
        .iter()
        .for_each(|path| write(&t.path(path), b"theirs"));
    let clear = |cache: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["tuning-cache", "clear"])
            .current_dir(t.path("work"))
            .env("SYQ_TUNING_CACHE", cache)
            .env_remove("SYQ_TUNING_HISTORY");
        let output = command.run().unwrap();
        for path in theirs {
            assert_eq!(read(&t.path(path)), b"theirs", "{cache}: {path} {output:?}");
        }
        output.status.success()
    };
    for cache in [".", "..", "sub/..", "./", "sub"] {
        clear(cache);
    }
    // It says so if something else is where the memory would be.
    fs::set_permissions(
        t.path("work/project.memory"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    // The history goes all the same.
    let history = t.path("work/project.history-v1.sqlite");
    let copy = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--srcs-in", "sub", "--into", "copy", "--no-progress"])
        .current_dir(t.path("work"))
        .env("SYQ_TUNING_CACHE", "project")
        .env_remove("SYQ_TUNING_HISTORY")
        .run()
        .unwrap();
    assert_output_ok(&copy);
    let runs = || {
        let history = rusqlite::Connection::open(&history).unwrap();
        let count = "SELECT count(*) FROM runs";
        history
            .query_row(count, [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    let history_command = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.arg("tuning-cache").args(args);
        command.env("SYQ_TUNING_HISTORY", &history).run().unwrap()
    };
    assert_output_ok(&history_command(&["list"]));
    let db = rusqlite::Connection::open(&history).unwrap();
    db.execute(
        "INSERT INTO runs(day,updated_day,build) VALUES (1,1,'test')",
        [],
    )
    .unwrap();
    drop(db);
    assert!(runs() > 0);
    assert!(!clear("project"));
    assert_eq!(runs(), 0);
    assert!(clear("other.json"));
}

#[test]
fn tuning_history_infers_start_from_measurements_and_honors_explicit_controls() {
    let t = Tmp::new();
    // Exceed both Linux's 64 KiB and macOS's default 4 MiB batching
    // thresholds so the three-worker hint is also the actual starting count.
    for n in 0..4 {
        write(
            &t.path(&format!("source/file-{n}")),
            &prng((4 << 20) + 1, n),
        );
    }
    let copy = |name: &str, controls: &[&str]| {
        history_command(&t)
            .args([
                "cp",
                "--srcs-in",
                &t.s("source"),
                "--into",
                &t.s(name),
                "--no-progress",
            ])
            .args(controls)
            .run()
            .unwrap()
    };
    assert_output_ok(&copy("first", &[]));
    // Supply an old measured result; the transfer itself is deliberately short.
    let db = rusqlite::Connection::open(t.path("history.sqlite")).unwrap();
    let startup_doubling = |run: i64| {
        db.query_row(
            "SELECT json_extract(data,'$.data.policy.startup_doubling') FROM events WHERE run=?1 AND json_extract(data,'$.kind')='policy_start'",
            [run],
            |row| row.get::<_, bool>(0),
        ).unwrap()
    };
    assert!(startup_doubling(1));
    let fs: Option<String> = db
        .query_row("SELECT source_fs FROM runs LIMIT 1", [], |row| row.get(0))
        .unwrap();
    assert!(fs.is_some(), "test filesystem did not provide an identity");
    // Saved recommendations are misleading; only ordered measurements count.
    db.execute("UPDATE runs SET eligible=1,workers=99", [])
        .unwrap();
    db.execute("DELETE FROM measurements WHERE run=1", [])
        .unwrap();
    let mut sequence = 0;
    let mut seed_samples = |workers: usize| {
        db.execute("UPDATE runs SET eligible=4 WHERE id=1", [])
            .unwrap();
        let rate = if workers == 2 { 99.0 } else { 100.0 };
        for (n, rate) in [(6, 50.0), (workers, rate)] {
            for _ in 0..2 {
                sequence += 1;
                db.execute(
                    "INSERT INTO measurements VALUES(1,?1,?2,0,?3,2.5,?4,1)",
                    rusqlite::params![sequence, sequence * 2500000, n as i64, rate],
                )
                .unwrap();
            }
        }
    };
    seed_samples(3);
    let copy_with_hint = |name: &str, controls: &[&str]| {
        // Even these small copies can complete a tuning comparison on a slow
        // host. Keep later results from superseding the seeded run under test.
        db.execute("UPDATE runs SET lost=1 WHERE id!=1", [])
            .unwrap();
        copy(name, controls)
    };
    assert_output_ok(&copy_with_hint(
        "second",
        &["--transfer-strategy=whole-file"],
    ));
    assert!(startup_doubling(2));
    let event: String = db
        .query_row(
            "SELECT data FROM events WHERE run=2 AND json_extract(data,'$.kind')='starting_count'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let event: serde_json::Value = serde_json::from_str(&event).unwrap();
    assert_eq!(event["data"]["workers"], 3);
    assert_eq!(event["data"]["hint"]["matched"], "filesystems");
    assert_output_ok(&copy_with_hint(
        "capped",
        &[
            "--resource-limits",
            "workers=2",
            "--transfer-strategy=locality",
        ],
    ));
    assert!(startup_doubling(3));
    let event: String = db
        .query_row(
            "SELECT data FROM events WHERE run=3 AND json_extract(data,'$.kind')='starting_count'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let event: serde_json::Value = serde_json::from_str(&event).unwrap();
    assert_eq!(event["data"]["workers"], 2);
    assert_output_ok(&copy_with_hint(
        "fixed",
        &["--performance-tuning", "workers=1"],
    ));
    let event: String = db
        .query_row(
            "SELECT data FROM events WHERE run=4 AND json_extract(data,'$.kind')='starting_count'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let event: serde_json::Value = serde_json::from_str(&event).unwrap();
    assert_eq!(event["data"]["workers"], 1);
    assert_eq!(event["data"]["reason"], "explicit");
    // Additional observations, not a saved discovery decision, establish a plateau.
    seed_samples(2);
    assert_output_ok(&copy_with_hint("confirmed", &[]));
    let workers: i64 = db
        .query_row(
            "SELECT json_extract(data,'$.data.workers') FROM events WHERE run=5 AND json_extract(data,'$.kind')='workers_start'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        workers, 3,
        "the plateau hint must be the actual starting count"
    );
    assert!(!startup_doubling(5));
    // Clamping a strong count changes the starting point; don't transfer its
    // confidence to a lower count that was not measured as the plateau.
    assert_output_ok(&copy_with_hint(
        "confirmed-capped",
        &["--resource-limits", "workers=2"],
    ));
    assert!(startup_doubling(6));
    // A strategy that changes local copying must not inherit the default's hint.
    assert_output_ok(&copy_with_hint(
        "aligned",
        &["--transfer-strategy=aligned-block"],
    ));
    let event: String = db
        .query_row(
            "SELECT data FROM events WHERE run=7 AND json_extract(data,'$.kind')='starting_count'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let event: serde_json::Value = serde_json::from_str(&event).unwrap();
    assert!(event["data"]["hint"].is_null(), "{event}");
}

#[cfg(debug_assertions)]
#[test]
fn a_small_copy_starts_only_the_learned_workers_that_it_has_files_for() {
    // An update, and named files for a new directory, whose workers start from
    // another plan if one file is too large for a batch. Outside Linux that is
    // one over 4 MiB.
    for named in [false, true] {
        let t = Tmp::new();
        let source = |n: u64| format!("source/file-{n}");
        let write_all = |seed: u64| {
            for n in 0..100 {
                let len = if n == 0 { 5 << 20 } else { 4096 };
                write(&t.path(&source(n)), &prng(len, seed + n));
            }
        };
        let copy = |named: bool| {
            let mut command = history_command(&t);
            command.arg("cp");
            if named {
                command.args((0..100).map(|n| t.s(&source(n))));
                command.args(["--into", &t.s("new")]);
            } else {
                command.args(["--srcs-in", &t.s("source"), "--into", &t.s("copy")]);
            }
            // However little memory this machine has.
            command.env("SYQ_TEST_FULL_SSH_CAPACITY", "1");
            assert_output_ok(&command.arg("--no-progress").run().unwrap());
        };
        write_all(0);
        copy(false);
        let db = rusqlite::Connection::open(t.path("history.sqlite")).unwrap();
        db.execute("DELETE FROM measurements", []).unwrap();
        db.execute("UPDATE runs SET eligible=4", []).unwrap();
        // This copy taught 256 workers.
        for (sequence, workers, rate) in [
            (1, 128, 50.0),
            (2, 128, 50.0),
            (3, 256, 100.0),
            (4, 256, 100.0),
        ] {
            db.execute(
                "INSERT INTO measurements VALUES(1,?1,?2,0,?3,2.5,?4,1)",
                rusqlite::params![sequence, sequence * 2_500_000, workers, rate],
            )
            .unwrap();
        }
        write_all(1000);
        copy(named);
        let workers = |kind: &str| -> i64 {
            let query = format!(
                "SELECT json_extract(data,'$.data.workers') FROM events
                 WHERE run=2 AND json_extract(data,'$.kind')='{kind}'"
            );
            db.query_row(&query, [], |row| row.get(0)).unwrap()
        };
        assert_eq!(workers("starting_count"), 256, "named: {named}");
        assert_eq!(workers("workers_start"), 100, "named: {named}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn tuning_history_records_tcp_preflight_for_push_and_pull() {
    for (pull, descriptor) in [(false, false), (true, false), (false, true), (true, true)] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        let data = prng(5 * 1024 * 1024 + 123, 912);
        write(&t.path("source"), &data);
        let mut command = history_command(&t);
        command.stdin(Stdio::null());
        command.args([
            "cp",
            "--rsh",
            rsh.to_str().unwrap(),
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--tcp-ports",
            EPHEMERAL_TCP_PORTS,
            "--no-progress",
            "--performance-tuning",
            "workers=1",
        ]);
        if descriptor && !pull {
            command
                .args(["--src-fd", "0"])
                .stdin(fs::File::open(t.path("source")).unwrap());
        } else {
            command.arg(t.path("source"));
        }
        // The host is this machine, so syq dials the loopback address it
        // advertises.
        command.args([if pull { "--from" } else { "--to" }, "localhost"]);
        if descriptor && pull {
            command.args(["--as-fd", "1"]);
        } else {
            command.args(["--as", &t.s("destination")]);
        }
        let output = command
            .env("SYQ_TEST_REQUIRE_TCP", "1")
            .env("SYQ_TEST_NO_INTERFACE_ADDRESSES", "1")
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap()
            .wait_with_output()
            .unwrap();
        assert_output_ok(&output);
        if descriptor && pull {
            assert!(output.stdout == data, "descriptor pull contents differ");
        } else {
            assert!(
                read(&t.path("destination")) == data,
                "copy contents differ: pull={pull}, descriptor={descriptor}"
            );
        }
        let output = history_command(&t)
            .args(["tuning-cache", "export"])
            .run()
            .unwrap();
        assert_output_ok(&output);
        let records: Vec<serde_json::Value> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let probes: Vec<_> = records
            .iter()
            .filter(|r| r["event"]["kind"] == "tcp_preflight")
            .collect();
        assert_eq!(probes.len(), 1, "pull={pull}, descriptor={descriptor}");
        let probe = &probes[0]["event"]["data"];
        assert_eq!(probe["role"], if pull { "source" } else { "destination" });
        assert_eq!(probe["encrypted"], true);
        assert!(probe["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["selected"] == true && c["reachable"] == true));
        assert!(!probe.to_string().contains("127.0.0.1"));
        assert_ne!(probe["endpoint"], "localhost");
    }
}

#[cfg(debug_assertions)]
#[test]
fn local_copy_runs_before_source_scanning_finishes() {
    for existing in [false, true] {
        let t = Tmp::new();
        for index in 0..6000 {
            write(&t.path(&format!("src/tree/f{index:04}")), b"payload");
        }
        write(&t.path("selection"), b"tree\n");
        if existing {
            fs::create_dir(t.path("dst")).unwrap();
        }
        let ready = t.path("batch-ready");
        let continuation = t.path("continue");
        let mut child = compat_command()
            .args([
                "-rlpt",
                "--files-from",
                &t.s("selection"),
                &t.s("src/"),
                &t.s("dst/"),
                "--no-progress",
                "--performance-tuning",
                "workers=2",
            ])
            .env("SYQ_TEST_PLANNED_BATCH_READY_FILE", &ready)
            .env("SYQ_TEST_PLANNED_BATCH_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "first planned batch");
        wait_for_confinement_marker(
            &mut child,
            &t.path("dst/tree/f0000"),
            "copy during planning",
        );
        assert_eq!(read(&t.path("dst/tree/f0000")), b"payload");
        assert!(
            !t.path("dst/tree/f5999").exists(),
            "later batch must still be unplanned"
        );
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        for index in 0..6000 {
            assert_eq!(read(&t.path(&format!("dst/tree/f{index:04}"))), b"payload");
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn local_pipeline_does_not_refuse_a_pessimistic_capacity_estimate() {
    let t = Tmp::new();
    for index in 0..4 {
        write(&t.path(&format!("src/tree/f{index}")), b"payload");
    }
    write(&t.path("selection"), b"tree\n");
    fs::create_dir(t.path("dst")).unwrap();
    let output = compat_command()
        .args([
            "-rlpt",
            "--files-from",
            &t.s("selection"),
            &t.s("src/"),
            &t.s("dst/"),
            "--no-progress",
            "--performance-tuning",
            "workers=2",
        ])
        .env("SYQ_TEST_AVAILABLE_BYTES", "0")
        .run()
        .unwrap();
    assert_output_ok(&output);
    for index in 0..4 {
        assert_eq!(read(&t.path(&format!("dst/tree/f{index}"))), b"payload");
    }
}

#[cfg(debug_assertions)]
#[test]
fn local_unchanged_multiple_sources_do_not_start_workers() {
    let t = Tmp::new();
    write(&t.path("source/a"), b"a");
    write(&t.path("source/b"), b"b");
    for repeat in 0..2 {
        let mut command = compat_command();
        command.args([
            "-a",
            "--no-progress",
            &t.s("source/a"),
            &t.s("source/b"),
            &t.s("destination/"),
        ]);
        if repeat == 1 {
            command.env("SYQ_TEST_WORKER_EVENTS", t.path("worker-events"));
        }
        let output = command.run().unwrap();
        assert_output_ok(&output);
    }
    assert!(!t.path("worker-events").exists());
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn whole_file_progress_reaches_tuner_before_completion() {
    // Exercise both the in-process destination and the local --server helper.
    for (native, userspace) in [(true, true), (false, true), (true, false), (false, false)] {
        let t = Tmp::new();
        for n in 0..2 {
            write(&t.path(&format!("src/{n}")), &prng(8 << 20, n));
        }
        let mut command = history_command(&t);
        if native {
            command.args(["cp", "--srcs-in", &t.s("src"), "--into", &t.s("dst")]);
        } else {
            command.args(["rsync", "-a", &t.s("src/"), &t.s("dst/")]);
        }
        let continuation = t.path("continue");
        if userspace {
            command.env("SYQ_TEST_COPY_LOCAL_EXDEV", "1");
        } else {
            // Exercise copy_file_range even on filesystems that can clone.
            command.env("SYQ_TEST_LOCAL_READ_AHEAD", "1");
        }
        let mut child = command
            .arg("--no-progress")
            .env("SYQ_TEST_TUNE_SAMPLE_MS", "50")
            .env("SYQ_TEST_COPY_LOCAL_FS", "local")
            .env("SYQ_TEST_COPY_LOCAL_WRITTEN_FILE", t.path("ready"))
            .env("SYQ_TEST_COPY_LOCAL_CONTINUE_FILE", &continuation)
            .env("SYQ_TEST_OVERLAP_READY", t.path("ready"))
            .env("SYQ_TEST_OVERLAP_CONTINUE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        let start = std::time::Instant::now();
        let mut next_report = std::time::Duration::from_secs(1);
        let mut observed = false;
        // Observe a flushed sample while both writers are blocked after 1 MiB.
        // Release the writers before asserting, even if the evidence is missing.
        while start.elapsed() < std::time::Duration::from_secs(10) {
            if let Ok(db) = rusqlite::Connection::open_with_flags(
                t.path("history.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            ) {
                observed = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM events WHERE json_extract(data,'$.kind')='observation' AND json_extract(data,'$.data.cumulative_bytes')=2097152 AND json_extract(data,'$.data.cumulative_files')=0)",
                    [], |row| row.get::<_, bool>(0),
                ).unwrap_or(false);
            }
            if observed || child.try_wait().unwrap().is_some() {
                break;
            }
            if start.elapsed() >= next_report {
                eprintln!(
                    "waiting for in-flight copy progress (native={native}, userspace={userspace}, observed={observed})"
                );
                next_report += std::time::Duration::from_secs(1);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        write(&continuation, b"continue");
        let out = child.wait_with_output().unwrap();
        assert_output_ok(&out);
        assert!(
            observed,
            "no in-flight progress with native={native}, userspace={userspace}: {out:?}"
        );
        assert_same_tree(&t.path("src"), &t.path("dst"));
        let db = rusqlite::Connection::open(t.path("history.sqlite")).unwrap();
        let bytes: i64 = db
            .query_row(
                "SELECT json_extract(summary,'$.bytes') FROM runs",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(bytes, 16 << 20, "progress was credited twice");
    }
}

/// Seed ordered measurements under the context established by a real
/// command. Tests must not depend on the implementation of opaque route tokens.
pub(super) fn seed_start_from_last_run(cache: &std::path::Path, workers: usize) {
    let db = rusqlite::Connection::open(cache.with_extension("history-v1.sqlite")).unwrap();
    let id: i64 = db
        .query_row("SELECT max(id) FROM runs", [], |r| r.get(0))
        .unwrap();
    db.execute("DELETE FROM events WHERE run=?1", [id]).unwrap();
    db.execute("DELETE FROM measurements WHERE run=?1", [id])
        .unwrap();
    db.execute(
        "UPDATE runs SET status='success',eligible=4,workers=NULL,lost=0 WHERE id=?1",
        [id],
    )
    .unwrap();
    for (i, (n, rate)) in [
        (workers, 100.0),
        (workers, 100.0),
        (workers + 1, 50.0),
        (workers + 1, 50.0),
    ]
    .into_iter()
    .enumerate()
    {
        db.execute(
            "INSERT INTO measurements VALUES(?1,?2,?3,0,?4,2.5,?5,1)",
            rusqlite::params![id, i as i64, (i as i64 + 1) * 2500000, n as i64, rate],
        )
        .unwrap();
    }
}

#[cfg(debug_assertions)]
#[test]
fn resource_pressure_keeps_copying_with_bounded_parallelism() {
    let t = Tmp::new();
    // Enough files to exercise workers instead of the small-copy shortcut.
    for index in 0..512 {
        write(
            &t.path(&format!("source/d{}/f{index:04}", index % 8)),
            format!("content {index}").as_bytes(),
        );
    }
    for (label, fault, value, nofile) in [
        ("fds", "", "", Some(96)),
        ("pools", "SYQ_TEST_NO_OPTIONAL_POOLS", "1", None),
        ("threads", "SYQ_TEST_WORKER_THREAD_LIMIT", "4", None),
        (
            "broker",
            "SYQ_TEST_REFUSE_BROKER_THREAD",
            "syq-fd-client",
            None,
        ),
        ("staging", "SYQ_TEST_STAGING_LIMIT", "3", None),
        ("initialize", "SYQ_TEST_LOCAL_SOURCE_EMFILE_ONCE", "1", None),
    ] {
        let mut command = compat_command();
        command.args([
            "-a",
            "--no-progress",
            &t.s("source/"),
            &t.s(&format!("{label}/")),
        ]);
        command.env("SYQ_TUNING_CACHE", "");
        if !fault.is_empty() {
            command.env(fault, value);
        }
        if let Some(limit) = nofile {
            set_child_nofile_limit(&mut command, limit);
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let output =
            wait_for_child_output(command.start().unwrap(), std::time::Duration::from_secs(30));
        assert_output_ok(&output);
        if label == "initialize" {
            let error = stderr_of(&output);
            assert!(
                error.contains("worker setup exhausted resources"),
                "{error}"
            );
            assert!(error.contains("initialize local source worker"), "{error}");
        }
        for index in 0..512 {
            assert_eq!(
                read(&t.path(&format!("{label}/d{}/f{index:04}", index % 8))),
                format!("content {index}").as_bytes()
            );
        }
        for directory in 0..8 {
            assert!(partial_files(&t.path(&format!("{label}/d{directory}"))).is_empty());
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn resource_pressure_reports_essential_and_fixed_worker_failures() {
    let t = Tmp::new();
    for index in 0..512 {
        write(&t.path(&format!("source/f{index}")), b"content");
    }
    for (label, limit, fixed) in [("essential", "0", false), ("fixed", "1", true)] {
        let mut command = compat_command();
        command
            .args([
                "-a",
                "--no-progress",
                &t.s("source/"),
                &t.s(&format!("{label}/")),
            ])
            .env("SYQ_TEST_WORKER_THREAD_LIMIT", limit);
        if fixed {
            command.args(["--performance-tuning", "workers=4"]);
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let output =
            wait_for_child_output(command.start().unwrap(), std::time::Duration::from_secs(30));
        assert!(!output.status.success());
        let error = stderr_of(&output);
        assert!(error.contains("cannot start copy worker"), "{error}");
        assert!(!error.contains("panicked"), "{error}");
    }
}

#[cfg(debug_assertions)]
fn assert_resource_pressure_case(
    label: &str,
    limit: usize,
    tcp: bool,
    selectors: bool,
    count: usize,
    expected: std::ops::RangeInclusive<i64>,
    notice: bool,
) {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let script = fs::read_to_string(&rsh).unwrap().replacen(
        "#!/bin/sh\n",
        &format!("#!/bin/sh\nulimit -n {limit}\n"),
        1,
    );
    executable(&rsh, script.as_bytes());
    for index in 0..count {
        write(
            &t.path(&format!("source/f{index}")),
            format!("file {index}").as_bytes(),
        );
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    // The expected counts assume a helper that holds only what syq opens.
    nofile::inherit_only_standard_descriptors(&mut command);
    command.arg("cp");
    if selectors {
        for index in 0..count {
            command.arg(t.path(&format!("source/f{index}")));
        }
    } else {
        command.args(["--srcs-in", &t.s("source")]);
    }
    command
        .args([
            "--to",
            "127.0.0.1",
            "--into",
            &t.s("destination"),
            "--rsh",
            rsh.to_str().unwrap(),
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--tcp-ports",
            EPHEMERAL_TCP_PORTS,
            "--no-progress",
        ])
        .env("SYQ_TUNING_CACHE", t.path("unused-tuning.json"))
        .env("SYQ_TUNING_HISTORY", t.path("history.sqlite"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if tcp {
        command.env("SYQ_TEST_REQUIRE_TCP", "1");
    } else {
        command.arg("--no-tcp");
    }
    let output =
        wait_for_child_output(command.start().unwrap(), std::time::Duration::from_secs(30));
    assert_output_ok(&output);
    let text = stderr_of(&output);
    assert_eq!(text.contains(" files at once"), notice, "{label}: {text}");
    let named = format!("syq: 127.0.0.1 lets syq open {limit} files at once, which is room for ");
    assert_eq!(text.contains(&named), notice, "{label}: {text}");
    let history = rusqlite::Connection::open(t.path("history.sqlite")).unwrap();
    let initial: i64 = history
        .query_row(
            "SELECT json_extract(data,'$.data.workers') FROM events WHERE json_extract(data,'$.kind')='starting_count'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        expected.contains(&initial),
        "{label}: starting {initial}, expected {expected:?}"
    );
    for index in 0..count {
        assert_eq!(
            read(&t.path(&format!("destination/f{index}"))),
            format!("file {index}").as_bytes()
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn resource_pressure_accounts_for_low_tcp_open_file_limit() {
    // 512 files exceeds the 128-file control-copy shortcut and supplies two
    // full batches for each of the two admitted workers.
    assert_resource_pressure_case("tcp-low", 128, true, false, 512, 2..=2, true);
}

#[cfg(debug_assertions)]
#[test]
fn resource_pressure_reports_tcp_reduction_above_ssh_start() {
    // A ceiling above the SSH start of eight must still report the reduction
    // from the TCP start of sixteen; 1,800 files fills batches for all 13.
    assert_resource_pressure_case("tcp-notice", 512, true, false, 1800, 11..=13, true);
}

#[cfg(debug_assertions)]
#[test]
fn resource_pressure_accounts_for_low_ssh_open_file_limit() {
    // SSH workers run in the receiver's process too, and share its limit.
    assert_resource_pressure_case("ssh-low", 128, false, false, 512, 2..=2, true);
}

#[cfg(debug_assertions)]
#[test]
fn resource_pressure_does_not_charge_local_source_roots_to_receiver() {
    // Only the local source holds these roots. Charging them to this
    // receiver's shared process used to reduce its ceiling to five.
    assert_resource_pressure_case("receiver-roots", 4096, true, true, 200, 16..=16, false);
}

#[cfg(debug_assertions)]
#[test]
fn resource_pressure_copies_mixed_files_with_source_and_receiver_caches() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let script =
        fs::read_to_string(&rsh)
            .unwrap()
            .replacen("#!/bin/sh\n", "#!/bin/sh\nulimit -n 128\n", 1);
    executable(&rsh, script.as_bytes());
    let large = prng((256 << 10) + 13, 731);
    for index in 0..576 {
        write(
            &t.path(&format!("source/d{}/f{index:04}", index % 8)),
            if index < 64 { &large } else { b"small" },
        );
    }
    // Ordinary range requests fill the source's descriptor caches. Automatic
    // copying also exercises the receiver's shared small-file staging pool.
    for (label, remote, ranges) in [
        ("push-auto", Some("--to"), false),
        ("push-ranges", Some("--to"), true),
        ("pull-ranges", Some("--from"), true),
        ("local-ranges", None, true),
    ] {
        let history_path = t.path(&format!("{label}.sqlite"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        // Two workers fit a 128-descriptor helper only when it holds just
        // what syq opens.
        nofile::inherit_only_standard_descriptors(&mut command);
        command.arg("cp");
        if remote == Some("--from") {
            command.args(["--from", "127.0.0.1"]);
        }
        command.args(["--srcs-in", &t.s("source")]);
        if remote == Some("--to") {
            command.args(["--to", "127.0.0.1"]);
        }
        if remote.is_some() {
            command.args([
                "--rsh",
                rsh.to_str().unwrap(),
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--tcp-ports",
                EPHEMERAL_TCP_PORTS,
            ]);
            command.env("SYQ_TEST_REQUIRE_TCP", "1");
        } else {
            set_child_nofile_limit(&mut command, 128);
        }
        command.args(["--into", &t.s(label), "--no-progress", "--no-compress"]);
        if ranges {
            command.args([
                "--performance-tuning",
                "copy-path=ranges,request-size=64K,pipeline-depth=4",
            ]);
        }
        command
            .env("SYQ_TUNING_CACHE", t.path(&format!("{label}-tuning.json")))
            .env("SYQ_TUNING_HISTORY", &history_path)
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("FAKE_SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output =
            wait_for_child_output(command.start().unwrap(), std::time::Duration::from_secs(30));
        assert_output_ok(&output);
        let history = rusqlite::Connection::open(history_path).unwrap();
        let initial: i64 = history.query_row(
            "SELECT json_extract(data,'$.data.workers') FROM events WHERE json_extract(data,'$.kind')='starting_count'",
            [], |row| row.get(0),
        ).unwrap();
        assert!(initial >= 2, "{label}: only {initial} workers");
        for index in 0..576 {
            assert_eq!(
                read(&t.path(&format!("{label}/d{}/f{index:04}", index % 8))),
                if index < 64 { &large[..] } else { b"small" },
                "{label}: f{index:04}",
            );
        }
        for directory in 0..8 {
            assert!(partial_files(&t.path(&format!("{label}/d{directory}"))).is_empty());
        }
    }
}

/// 128 small files in four directories, and four files too large to batch
/// on Linux (64 KiB) or macOS (4 MiB).
fn small_and_large_sources(t: &Tmp) {
    for directory in 0..4 {
        for file in 0..32 {
            write(
                &t.path(&format!("small/d{directory}/f{file}")),
                &prng(4096, directory * 100 + file),
            );
        }
    }
    for n in 0..4 {
        write(&t.path(&format!("large/f{n}")), &prng((4 << 20) + 1, n));
    }
}

#[cfg(debug_assertions)]
#[test]
fn network_destinations_choose_their_own_starting_counts() {
    for network in [false, true] {
        let t = Tmp::new();
        small_and_large_sources(&t);
        let copy = |source: &str, destination: &str, controls: &[&str]| {
            let mut command = history_command(&t);
            command.env(
                "SYQ_TUNING_HISTORY",
                t.path(&format!("history-{destination}.sqlite")),
            );
            if network {
                command.env("SYQ_TEST_NETWORK_FILESYSTEM", "1");
            }
            let output = command
                .args([
                    "cp",
                    "--srcs-in",
                    &t.s(source),
                    "--into",
                    &t.s(destination),
                    "--no-progress",
                ])
                .args(controls)
                .run()
                .unwrap();
            assert_output_ok(&output);
            assert_same_tree(&t.path(source), &t.path(destination));
            started_workers(&t.path(&format!("history-{destination}.sqlite")))
        };
        // A worker per 8 small files on a network filesystem, per 128 elsewhere.
        let (workers, flagged) = copy("small", "small-auto", &[]);
        assert_eq!(flagged, network);
        assert_eq!(workers, if network { 16 } else { 1 });
        // Trees with files too large to batch start as on a fast destination.
        let (workers, _) = copy("large", "large-auto", &[]);
        assert_eq!(workers, expected_local_start() as i64);
        // Resource ceilings still bound the start.
        let (workers, _) = copy(
            "small",
            "small-limited",
            &["--resource-limits", "workers=4"],
        );
        assert_eq!(workers, if network { 4 } else { 1 });
        let (workers, _) = copy(
            "large",
            "large-limited",
            &["--resource-limits", "workers=8"],
        );
        assert_eq!(workers, 8);
        // An explicit count starts that many workers, even for small files,
        // but at most one per small file: batched files are never split.
        let (workers, _) = copy(
            "small",
            "small-fixed",
            &["--performance-tuning", "workers=8"],
        );
        assert_eq!(workers, 8);
        let (workers, _) = copy(
            "small",
            "small-more-than-files",
            &["--performance-tuning", "workers=200"],
        );
        assert_eq!(workers, 128);
        let (workers, _) = copy(
            "large",
            "large-fixed",
            &["--performance-tuning", "workers=24"],
        );
        assert_eq!(workers, 24);
    }
}

/// What the tuner did with a copy whose small-file reads did not return.
#[cfg(debug_assertions)]
#[derive(Debug)]
struct SlowReads {
    /// The most workers this machine and the command allow a start.
    limit: i64,
    started: i64,
    /// The count it was given because its reads were slow.
    raised: Option<i64>,
    /// Whether the tuner could have raised it.
    considered: bool,
}

/// Copy with every small-file read held until the tuner raises the count or
/// has had its chance to. `sources` are copied into `destination`, and
/// `meanwhile` runs just before syq creates that.
#[cfg(debug_assertions)]
fn copy_with_slow_reads(
    t: &Tmp,
    sources: &[&str],
    destination: &str,
    controls: &[&str],
    meanwhile: Option<&dyn Fn()>,
) -> SlowReads {
    static COPIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let copy = COPIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let own = |name: &str| t.path(&format!("{name}-{copy}"));
    let (history, release) = (own("history.sqlite"), own("release"));
    let mut command = history_command(t);
    command.arg("cp");
    for source in sources {
        command.args(["--srcs-in", &t.s(source)]);
    }
    command
        .args(["--into", &t.s(destination), "--no-progress"])
        .args(controls)
        .env("SYQ_TUNING_HISTORY", &history)
        // The tuner looks at the readers once. Give them time to get there.
        .env("SYQ_TEST_TUNE_SAMPLE_MS", "250")
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", own("reading"))
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if meanwhile.is_some() {
        command
            .env("SYQ_TEST_OPERATOR_DIRECTORY_READY_FILE", own("creating"))
            .env("SYQ_TEST_OPERATOR_DIRECTORY_CONTINUE_FILE", own("create"));
    }
    let mut child = command.start().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut wait = |done: &dyn Fn() -> bool| {
        while !done() && child.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        done()
    };
    let created = meanwhile.is_none_or(|meanwhile| {
        let creating = wait(&|| own("creating").exists());
        if creating {
            meanwhile();
        }
        write(&own("create"), b"continue");
        creating
    });
    // By then syq has set up its history. Opened any earlier, it could find
    // the database locked and go without.
    let reading = wait(&|| own("reading").exists());
    let recorded = |query: &str| {
        rusqlite::Connection::open_with_flags(&history, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()?
            .query_row(query, [], |row| row.get::<_, Option<i64>>(0))
            .ok()?
    };
    let raised = || {
        recorded("SELECT json_extract(data,'$.data.active') FROM events WHERE json_extract(data,'$.kind')='transition' AND json_extract(data,'$.data.reason')='local_batch_backlog'")
    };
    // The tuner looks right after a sample that found the plan complete, every
    // worker ready and enough work for them.
    let samples = |found: &str| {
        recorded(&format!("SELECT count(*) FROM events WHERE json_extract(data,'$.kind')='observation' AND json_extract(data,'$.data.settled') AND json_extract(data,'$.data.work.scan_done') {found}"))
            .unwrap_or(0)
    };
    if reading {
        wait(&|| raised().is_some() || samples("") >= 3);
    }
    // Release the readers before any assertion.
    write(&release, b"continue");
    let output = child.wait_with_output().unwrap();
    assert!(
        created,
        "syq never came to create {destination}: {output:?}"
    );
    assert!(reading, "syq never read a file: {output:?}");
    assert_output_ok(&output);
    assert_small_trees_copied(t, sources, destination);
    let count = |kind: &str| {
        recorded(&format!("SELECT json_extract(data,'$.data.workers') FROM events WHERE json_extract(data,'$.kind')='{kind}'"))
            .unwrap()
    };
    SlowReads {
        limit: count("starting_count"),
        started: count("workers_start"),
        raised: raised(),
        considered: samples("AND json_extract(data,'$.data.work.parallel')") >= 2,
    }
}

/// Copy with a delay for every small file, as from distant storage. Returns
/// the limit for a start, the start, what it was raised to, and what the tuner
/// first decided about a count by its first files.
#[cfg(debug_assertions)]
fn copy_with_delayed_reads(
    t: &Tmp,
    sources: &[&str],
    destination: &str,
    controls: &[&str],
) -> (i64, i64, Option<i64>, Option<String>) {
    // Two copies can have the same destination.
    let history = t.path(&format!("{}-to-{destination}.sqlite", sources.join("-")));
    assert!(!history.exists());
    let mut command = history_command(t);
    command.arg("cp");
    for source in sources {
        command.args(["--srcs-in", &t.s(source)]);
    }
    let output = command
        .args(["--into", &t.s(destination), "--no-progress"])
        .args(controls)
        .env("SYQ_TUNING_HISTORY", &history)
        .env("SYQ_TEST_SMALL_READ_MS", "40")
        // Nothing would be read on btrfs.
        .env("SYQ_TEST_CLONE_SMALL_FILES", "0")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_small_trees_copied(t, sources, destination);
    let db = rusqlite::Connection::open(history).unwrap();
    fn first<T: rusqlite::types::FromSql>(
        db: &rusqlite::Connection,
        what: &str,
        condition: &str,
    ) -> Option<T> {
        let query = format!(
            "SELECT json_extract(data,'$.data.{what}') FROM events
             WHERE json_extract(data,'$.kind')={condition} ORDER BY sequence LIMIT 1"
        );
        rusqlite::OptionalExtension::optional(db.query_row(&query, [], |row| row.get(0))).unwrap()
    }
    (
        first(&db, "workers", "'starting_count'").unwrap(),
        first(&db, "workers", "'workers_start'").unwrap(),
        first(
            &db,
            "active",
            "'transition' AND json_extract(data,'$.data.reason')='local_batch_backlog'",
        ),
        first(
            &db,
            "reason",
            "'decision' AND json_extract(data,'$.data.trigger')='first_files'",
        ),
    )
}

#[cfg(debug_assertions)]
fn assert_small_trees_copied(t: &Tmp, sources: &[&str], destination: &str) {
    for source in sources {
        for directory in 0..8 {
            let directory = format!("{source}{directory}");
            let copied = t.path(destination).join(&directory);
            for file in fs::read_dir(t.path(source).join(&directory)).unwrap() {
                let file = file.unwrap();
                assert_eq!(read(&file.path()), read(&copied.join(file.file_name())));
            }
        }
    }
}

/// Small files in the eight directories `{tree}0` to `{tree}7` of `root`.
#[cfg(debug_assertions)]
fn small_tree(t: &Tmp, root: &str, tree: &str, count: usize, seed: u64) {
    for file in 0..count {
        write(
            &t.path(&format!("{root}/{tree}{}/f{file}", file % 8)),
            &prng(4096, seed + file as u64),
        );
    }
}

#[cfg(debug_assertions)]
fn assert_slow_reads_raise_new_files(
    trees: &[(&str, usize, u64)],
    destination: &str,
    existing_unrelated: bool,
    controls: &[&str],
) {
    let t = Tmp::new();
    let mut sources = Vec::with_capacity(trees.len());
    for &(name, count, seed) in trees {
        small_tree(&t, name, name, count, seed);
        sources.push(name);
    }
    if existing_unrelated {
        write(
            &t.path(&format!("{destination}/unrelated")),
            b"already here",
        );
    }
    let (limit, started, raised, judged) =
        copy_with_delayed_reads(&t, &sources, destination, controls);
    // Fewer than 16 if much is copied already when planning ends.
    let most = limit.min(16);
    let more = raised.map_or(most == started, |count| started < count && count <= most);
    // A start with at least twice as many is a trial.
    let trial = raised.is_some_and(|count| count >= 2 * started);
    let reasons = ["probe_accepted", "probe_rejected"];
    let expected = (judged.as_deref()).is_some_and(|reason| !trial || reasons.contains(&reason));
    assert!(
        more && expected,
        "{sources:?} into {destination} from {started} of {limit} to {raised:?}: {judged:?}"
    );
    assert!(controls.is_empty() || limit <= 8, "{limit}");
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_give_copies_of_few_new_files_up_to_sixteen_workers() {
    assert_slow_reads_raise_new_files(&[("few", 500, 0)], "new-few", false, &[]);
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_give_copies_of_many_new_files_up_to_sixteen_workers() {
    // Enough that workers start while planning continues.
    assert_slow_reads_raise_new_files(&[("many", 600, 2000)], "new-many", false, &[]);
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_give_copies_of_multiple_new_sources_up_to_sixteen_workers() {
    // Files of several sources wait for the whole plan.
    assert_slow_reads_raise_new_files(
        &[("few", 500, 0), ("other", 500, 1000)],
        "new-both",
        false,
        &[],
    );
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_give_copies_of_few_new_files_into_used_destination_up_to_sixteen_workers() {
    // A destination in use can still get only new files.
    assert_slow_reads_raise_new_files(&[("few", 500, 0)], "used", true, &[]);
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_give_copies_of_many_new_files_into_used_destination_up_to_sixteen_workers() {
    assert_slow_reads_raise_new_files(&[("many", 600, 2000)], "used", true, &[]);
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_give_copies_of_multiple_new_sources_into_used_destination_up_to_sixteen_workers() {
    assert_slow_reads_raise_new_files(
        &[("few", 500, 0), ("other", 500, 1000)],
        "used-by-both",
        true,
        &[],
    );
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_respect_worker_limit_for_copies_of_new_files() {
    assert_slow_reads_raise_new_files(
        &[("many", 600, 2000)],
        "new-limited",
        false,
        &["--resource-limits", "workers=8"],
    );
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_leave_replacing_copy_as_it_was() {
    let t = Tmp::new();
    // Four workers or more, so that one may be late when the tuner looks.
    small_tree(&t, "many", "many", 600, 2000);
    // Files to replace wait for a slow read before restoring the usual start.
    for file in 0..600 {
        let path = format!("copy/many{}/f{file}", file % 8);
        write(&t.path(&path), b"old");
    }
    let copy = copy_with_slow_reads(&t, &["many"], "copy", &[], None);
    assert!(copy.considered && copy.raised.is_none(), "{copy:?}");
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_leave_mixed_tree_as_it_was() {
    let t = Tmp::new();
    // Too large a file among them: no startup restoration.
    small_tree(&t, "mixed", "mixed", 600, 3000);
    write(&t.path("mixed/mixed0/large"), &prng((4 << 20) + 1, 1));
    let copy = copy_with_slow_reads(&t, &["mixed"], "new-mixed", &[], None);
    assert!(copy.considered && copy.raised.is_none(), "{copy:?}");
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_leave_multi_source_update_as_it_was() {
    let t = Tmp::new();
    small_tree(&t, "few", "few", 500, 0);
    small_tree(&t, "other", "other", 500, 1000);
    // Several sources with something to replace start as an update does.
    for directory in 0..8 {
        let path = format!("used-by-both/few{directory}/f{directory}");
        write(&t.path(&path), b"old");
    }
    let copy = copy_with_slow_reads(&t, &["few", "other"], "used-by-both", &[], None);
    assert_eq!((copy.started, copy.raised), (copy.limit, None), "{copy:?}");
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_leave_raced_destination_as_it_was() {
    let t = Tmp::new();
    small_tree(&t, "few", "few", 500, 0);
    small_tree(&t, "other", "other", 500, 1000);
    // They counted on a new destination, but another process was faster.
    let late = || {
        for directory in 0..8 {
            let path = format!("late/few{directory}/f{directory}");
            write(&t.path(&path), b"old");
        }
    };
    let copy = copy_with_slow_reads(&t, &["few", "other"], "late", &[], Some(&late));
    assert!(copy.considered && copy.raised.is_none(), "{copy:?}");
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_tune_updates() {
    let t = Tmp::new();
    small_tree(&t, "many", "many", 600, 2000);
    for file in 0..600 {
        let path = format!("delayed/many{}/f{file}", file % 8);
        write(&t.path(&path), b"old");
    }
    let (limit, started, raised, judged) = copy_with_delayed_reads(&t, &["many"], "delayed", &[]);
    assert!(
        raised.map_or(limit == started, |count| started < count && count <= limit)
            && judged.is_some(),
        "update from {started} of {limit} to {raised:?}: {judged:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn slow_reads_tune_mixed_trees_after_large_publication() {
    let t = Tmp::new();
    // Mixed tree: hold the large file in Finalize and verify first-files
    // scoring does not trigger until ordinary publication completes.
    small_tree(&t, "mixed", "mixed", 600, 3000);
    write(&t.path("mixed/mixed0/large"), &prng((4 << 20) + 1, 1));
    let history = t.path("mixed-barrier.sqlite");
    let ready = t.path("finalize.ready");
    let release = t.path("finalize.continue");
    let mut child = history_command(&t)
        .args([
            "cp",
            "--srcs-in",
            &t.s("mixed"),
            "--into",
            &t.s("mixed-dst"),
            "--no-progress",
            "--resource-limits",
            "workers=8",
        ])
        .env("SYQ_TUNING_HISTORY", &history)
        .env("SYQ_TEST_SMALL_READ_MS", "40")
        // Nothing would be read on btrfs.
        .env("SYQ_TEST_CLONE_SMALL_FILES", "0")
        .env("SYQ_TEST_FINALIZE_READY_FILE", &ready)
        .env("SYQ_TEST_FINALIZE_CONTINUE_FILE", &release)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !ready.exists()
        && child.try_wait().unwrap().is_none()
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(ready.exists(), "large file never reached Finalize barrier");
    // Wait until the history recorder flushes live events (after its 1 s
    // FIRST_WRITE buffer) while the large file is still held in Finalize and
    // delayed small-file reads keep completing, then confirm no first_files
    // decision was recorded before release.
    let flush_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut total_events_before = 0i64;
    let mut decisions_before = -1i64;
    while std::time::Instant::now() < flush_deadline && child.try_wait().unwrap().is_none() {
        if let Ok(db) = rusqlite::Connection::open_with_flags(
            &history,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        ) {
            if let Ok(total) = db.query_row("SELECT count(*) FROM events", [], |row| {
                row.get::<_, i64>(0)
            }) {
                if total > 0 {
                    total_events_before = total;
                    decisions_before = db
                        .query_row(
                            "SELECT count(*) FROM events WHERE json_extract(data,'$.kind')='decision' AND json_extract(data,'$.data.trigger')='first_files'",
                            [],
                            |row| row.get(0),
                        )
                        .unwrap();
                    break;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    write(&release, b"continue");
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    assert_small_trees_copied(&t, &["mixed"], "mixed-dst");
    assert!(
        total_events_before > 0,
        "history never flushed live events while Finalize barrier was held"
    );
    assert_eq!(
        decisions_before, 0,
        "mixed tree scored first_files before large file finalized (total_events_before={total_events_before})"
    );
    let db = rusqlite::Connection::open(&history).unwrap();
    let decisions_after: i64 = db
        .query_row(
            "SELECT count(*) FROM events WHERE json_extract(data,'$.kind')='decision' AND json_extract(data,'$.data.trigger')='first_files'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        decisions_after > 0,
        "mixed tree never ran first_files after large file finalized"
    );
}

#[cfg(debug_assertions)]
#[test]
fn network_destinations_keep_remembered_starting_counts() {
    let t = Tmp::new();
    small_and_large_sources(&t);
    let copy = |source: &str, destination: &str| {
        let output = history_command(&t)
            .env("SYQ_TEST_NETWORK_FILESYSTEM", "1")
            .args([
                "cp",
                "--srcs-in",
                &t.s(source),
                "--into",
                &t.s(destination),
                "--no-progress",
            ])
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_same_tree(&t.path(source), &t.path(destination));
        started_workers(&t.path("history.sqlite"))
    };
    assert_eq!(
        copy("large", "first"),
        (expected_local_start() as i64, true)
    );
    let db = rusqlite::Connection::open(t.path("history.sqlite")).unwrap();
    // Measurements in which `best` workers beat six.
    let remember = |best: i64| {
        db.execute("DELETE FROM measurements", []).unwrap();
        db.execute("UPDATE runs SET lost=1 WHERE id!=1", [])
            .unwrap();
        db.execute("UPDATE runs SET eligible=4 WHERE id=1", [])
            .unwrap();
        let mut sequence = 0;
        for (workers, rate) in [(6, 50.0), (best, 100.0)] {
            for _ in 0..2 {
                sequence += 1;
                db.execute(
                    "INSERT INTO measurements VALUES(1,?1,?2,0,?3,2.5,?4,1)",
                    rusqlite::params![sequence, sequence * 2500000, workers, rate],
                )
                .unwrap();
            }
        }
    };
    // A remembered count can lower a small tree's start...
    remember(2);
    assert_eq!(copy("small", "small-remembered"), (2, true));
    // ...and sets the start for larger files.
    remember(24);
    assert_eq!(
        copy("large", "large-remembered").0,
        24.min(expected_local_start() as i64)
    );
}

#[cfg(debug_assertions)]
#[test]
fn remote_network_destinations_start_within_the_ssh_limit() {
    for network in [false, true] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        t.expose_remote_syq();
        small_and_large_sources(&t);
        let mut command = history_command(&t);
        if network {
            // The fake remote shell passes this to the receiving helper.
            command.env("SYQ_TEST_NETWORK_FILESYSTEM", "1");
        }
        let output = command
            .args([
                "cp",
                "--srcs-in",
                &t.s("small"),
                "--to",
                "fake",
                "--no-tcp",
                "--no-bootstrap",
            ])
            .args(["--into", &t.s("remote"), "--no-progress", "--rsh"])
            .arg(&rsh)
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_same_tree(&t.path("small"), &t.path("remote"));
        if network {
            // At most the SSH starting count.
            assert_eq!(started_workers(&t.path("history.sqlite")), (8, true));
        } else {
            // One worker on the control connection does.
            let logins = fs::read_to_string(t.path("rsh.log")).unwrap();
            assert_eq!(logins.lines().count(), 1, "{logins}");
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn network_destinations_start_larger_small_file_trees_while_planning() {
    for network in [false, true] {
        let t = Tmp::new();
        // Enough files that workers start while planning continues.
        for file in 0..600 {
            write(
                &t.path(&format!("source/d{}/f{file}", file % 8)),
                &prng(4096, file),
            );
        }
        let mut command = history_command(&t);
        if network {
            command.env("SYQ_TEST_NETWORK_FILESYSTEM", "1");
        }
        let output = command
            .args([
                "cp",
                "--srcs-in",
                &t.s("source"),
                "--into",
                &t.s("destination"),
                "--no-progress",
            ])
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_same_tree(&t.path("source"), &t.path("destination"));
        let (workers, flagged) = started_workers(&t.path("history.sqlite"));
        assert_eq!(flagged, network);
        if network {
            assert_eq!(workers, expected_local_start() as i64);
        } else {
            // A worker per 128 files queued when planning started workers.
            assert!((4..=5).contains(&workers), "{workers}");
        }
    }
}

#[cfg(all(target_os = "linux", debug_assertions))]
#[test]
fn remote_copies_retire_completed_file_jobs_during_the_scan() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    // Even the normal scan can supply a first batch of nearly 5,000 names.
    let count = 6_001usize;
    for i in 0..count {
        write(&t.path(&format!("src/entry-{i}")), &i.to_le_bytes());
    }
    let mount = syq_rooted::fs_caps::file_system_of(&fs::File::open(&t.0).unwrap()).unwrap();
    let local = mount.fsid().iter().any(|b| *b != 0)
        && matches!(
            mount.facts().kind,
            "ext" | "xfs" | "btrfs" | "zfs" | "tmpfs" | "overlay"
        );
    for (name, pull, fixed) in [
        ("upload", false, false),
        ("download", true, false),
        ("ceiling", true, false),
        ("fixed", true, true),
    ] {
        let log = t.path(&format!("retired-{name}"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--no-tcp", "--no-progress", "--no-bootstrap", "--rsh"])
            .arg(&rsh);
        if fixed {
            command.args(["--performance-tuning", "workers=2"]);
        } else if name == "ceiling" {
            command.args(["--resource-limits", "workers=2"]);
        }
        if pull {
            command.args(["--from", "fake"]);
            // Workers start after some two thousand files. On a busy machine they may not
            // finish enough of them before the next batch.
            command.env("SYQ_TEST_SCAN_BATCH_ENTRIES", "300");
        }
        command.arg("--srcs-in").arg(t.path("src"));
        if !pull {
            command.args(["--to", "fake"]);
        }
        let output = command
            .arg("--into")
            .arg(t.path(name))
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_RETIRED_FILE_BATCHES", &log)
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_same_tree(&t.path("src"), &t.path(name));
        if fixed || !local {
            assert!(!log.exists(), "{name}");
            continue;
        }
        let groups: Vec<usize> = fs::read_to_string(&log)
            .unwrap_or_else(|e| panic!("{name} did not record retired files: {e}"))
            .lines()
            .map(|n| n.parse().unwrap())
            .collect();
        assert!(groups.iter().all(|n| *n >= 256), "{name}: {groups:?}");
        assert!(
            (count - 255..=count).contains(&groups.iter().sum()),
            "{name}: {groups:?}"
        );
        assert!(groups.len() >= 2, "{name}: {groups:?}");
        if !pull {
            // Existing destinations still get overlapping lookups in full
            // batches with the planning limit enabled.
            let log = t.path("lookups");
            let output = command
                .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
                .env("SYQ_TEST_EARLY_LOOKUPS", &log)
                .run()
                .unwrap();
            assert_output_ok(&output);
            let events = fs::read_to_string(log).unwrap();
            let sent = events
                .lines()
                .filter(|line| line.starts_with("sent "))
                .count();
            assert!((1..=2).contains(&sent), "{events}");
            assert_eq!(events.lines().filter(|line| *line == "used").count(), sent);
        }
    }
}

#[cfg(all(target_os = "linux", debug_assertions))]
#[test]
fn matching_files_release_local_planning_records_between_small_batches() {
    let t = Tmp::new();
    write(&t.path("list"), b"tree\n");
    for listed in [false, true] {
        check_released_planning_records(&t, listed);
    }
}

#[cfg(all(target_os = "linux", debug_assertions))]
fn check_released_planning_records(t: &Tmp, listed: bool) {
    let count = 2_149usize;
    for i in 0..count {
        let name = format!("tree/f{i:04}");
        write(&t.path(&format!("src/{name}")), b"correct");
        write(
            &t.path(&format!("dst/{name}")),
            if i % 700 == 0 { b"changed" } else { b"correct" },
        );
    }
    let log = t.path(&format!("retired-{listed}"));
    let mut command = compat_command();
    if listed {
        command.args(["--files-from", &t.s("list")]);
    }
    let output = command
        .args([
            "-r",
            "--checksum",
            "--no-progress",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_TEST_RETIRED_FILE_BATCHES", &log)
        .run()
        .unwrap();
    assert_output_ok(&output);
    for i in 0..count {
        assert_eq!(read(&t.path(&format!("dst/tree/f{i:04}"))), b"correct");
    }
    // Both endpoints live on the same temporary mount. A network,
    // unfamiliar or anonymous mount keeps the ordinary unbounded scan.
    let mount = syq_rooted::fs_caps::file_system_of(&fs::File::open(&t.0).unwrap()).unwrap();
    if mount.fsid().iter().all(|b| *b == 0)
        || !matches!(
            mount.facts().kind,
            "ext" | "xfs" | "btrfs" | "zfs" | "tmpfs" | "overlay"
        )
    {
        assert!(!log.exists());
        return;
    }
    // Matches disappear from the progress total. They still occupy job
    // records until the planner releases a window. A 256-job window can
    // overshoot by at most one batch of fewer than 256 entries.
    let groups: Vec<usize> = fs::read_to_string(log)
        .unwrap()
        .lines()
        .map(|s| s.parse().unwrap())
        .collect();
    assert!(groups.iter().all(|n| (256..512).contains(n)), "{groups:?}");
    assert!(
        (count - 255..=count).contains(&groups.iter().sum()),
        "{groups:?}"
    );
}
