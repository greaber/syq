use super::*;

#[cfg(debug_assertions)]
#[test]
fn off_skips_comparison_but_keeps_parallel_ranges() {
    for inplace in [false, true] {
        let t = Tmp::new();
        let source = prng(128 << 20, 831);
        let mut old = source.clone();
        old[..4096].fill(b'x');
        write(&t.path("src"), &source);
        write(&t.path("dst"), &old);
        set_mtime(&t.path("dst"), 1);
        let run = |reuse: &str| {
            let mut command = compat_command();
            command.args([
                "-a",
                "--stats",
                "--no-progress",
                // Leave time for both workers to consume their pre-split ranges.
                "--bwlimit=64M",
                "--performance-tuning",
                "copy-path=ranges,workers=2",
                if reuse == "aligned-block" {
                    "--no-whole-file"
                } else {
                    "--whole-file"
                },
                &t.s("src"),
                &t.s("dst"),
            ]);
            if inplace {
                command.arg("--inplace");
            }
            command
                .env("SYQ_DEBUG", "1")
                .env("SYQ_TEST_FAIL_BLOCK_COMPARISON", "1")
                .env("SYQ_TEST_WORKER_EVENTS", t.path("workers"));
            command.run().unwrap()
        };
        // Prove the fault hook catches the normal comparison path.
        let failed = run("aligned-block");
        assert!(!failed.status.success());
        assert!(stderr_of(&failed).contains("injected block-comparison failure"));
        assert_eq!(read(&t.path("dst")), old);
        fs::remove_file(t.path("workers")).unwrap();
        let output = run("whole-file");
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst")), source);
        assert_eq!(tuning_observed(&output)["range_requests"], 32);
        assert_eq!(tuning_observed(&output)["local_whole_files"], 0);
        let events = fs::read_to_string(t.path("workers")).unwrap();
        assert_eq!(
            events
                .lines()
                .filter(|line| line.starts_with("connected "))
                .count(),
            2,
            "{events}"
        );
        let mut range_workers = std::collections::BTreeSet::new();
        let mut transferred = 0u64;
        for event in events.lines().filter(|line| line.starts_with("range ")) {
            let fields: Vec<_> = event.split_whitespace().collect();
            let bytes: u64 = fields[3].parse().unwrap();
            assert!(bytes > 0, "{event}");
            range_workers.insert(fields[1]);
            transferred += bytes;
        }
        assert_eq!(range_workers.len(), 2, "{events}");
        assert_eq!(transferred, source.len() as u64, "{events}");
        assert!(partial_files(&t.0).is_empty());
    }
}

#[cfg(debug_assertions)]
#[test]
fn local_default_and_off_preserve_partial_resume_without_reusing_final() {
    for whole_file in [false, true] {
        let t = Tmp::new();
        let source = prng(8 << 20, 832);
        write(&t.path("src"), &source);
        let tuning = "copy-path=ranges,workers=1";
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec![
            "-a",
            "--syq-no-tcp",
            "--performance-tuning",
            tuning,
            &src,
            &dst,
        ];
        if whole_file {
            args.push("--whole-file");
        }
        let partial = interrupted_partial(&args, &t.0);
        // The partial matches only the first block; the final matches only
        // the second. Only the partial may contribute bytes with reuse off.
        let mut donor = source.clone();
        donor[4 << 20..].fill(b'z');
        write(&partial, &donor);
        let mut old = source.clone();
        old[..4 << 20].fill(b'x');
        write(&t.path("dst"), &old);
        set_mtime(&t.path("dst"), 1);
        let out = compat_command()
            .args(args)
            .env("SYQ_DEBUG", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), source);
        assert_eq!(tuning_observed(&out)["range_requests"], 1);
        assert_earlier_partial_removed_where_possible(&partial);
        assert!(partial_files(&t.0).iter().all(|name| *name == partial));
    }
}

#[test]
fn off_keeps_quick_checks_and_explicit_checksum_semantics() {
    for inplace in [false, true] {
        let t = Tmp::new();
        let source = prng(8 << 20, 833);
        let mut old = source.clone();
        old[0] ^= 1;
        write(&t.path("src"), &source);
        write(&t.path("dst"), &old);
        set_mtime(&t.path("src"), 1_600_000_000);
        set_mtime(&t.path("dst"), 1_600_000_000);
        let run = |checksum: bool| {
            let mut cmd = compat_command();
            cmd.args([
                "-a",
                "--no-progress",
                "--performance-tuning=copy-path=ranges",
                "--whole-file",
                &t.s("src"),
                &t.s("dst"),
            ])
            .env("SYQ_DEBUG", "1");
            if checksum {
                cmd.arg("--checksum");
            }
            if inplace {
                cmd.arg("--inplace");
            }
            let out = cmd.run().unwrap();
            assert_output_ok(&out);
            out
        };
        let skipped = run(false);
        assert_eq!(read(&t.path("dst")), old);
        assert_eq!(tuning_observed(&skipped)["range_requests"], 0);
        let repaired = run(true);
        assert_eq!(read(&t.path("dst")), source);
        assert_eq!(tuning_observed(&repaired)["range_requests"], 2);
        let matched = run(true);
        assert_eq!(tuning_observed(&matched)["range_requests"], 0);
        assert!(partial_files(&t.0).is_empty());
    }
}

#[cfg(debug_assertions)]
#[test]
fn off_remote_update_uses_full_ranges_with_payload_checks() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let source = prng(8 << 20, 834);
    write(&t.path("src"), &source);
    write(&t.path("dst"), &vec![b'x'; 8 << 20]);
    set_mtime(&t.path("dst"), 1);
    let out = remote_syq_command(
        &t,
        &rsh,
        &[
            "-a",
            "--rsync-path",
            env!("CARGO_BIN_EXE_syq"),
            "--syq-no-bootstrap",
            "--performance-tuning=copy-path=ranges",
            "--whole-file",
            "--integrity-checking=transfer=blake3",
            &t.s("src"),
            &format!("fake:{}", t.s("dst")),
        ],
    )
    .env("SYQ_TEST_FAIL_BLOCK_COMPARISON", "1")
    .env("SYQ_DEBUG", "1")
    .run()
    .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), source);
    let observed = tuning_observed(&out);
    // Automatic payloads can be smaller than the 4 MiB request ceiling.
    // Still use ordinary ranges for all bytes, without block comparison.
    assert!(observed["range_requests"].as_u64().unwrap() >= 2);
    assert!((512..=4 << 20).contains(&observed["max_request_bytes"].as_u64().unwrap()));
    assert_eq!(observed["streaming_ranges"], 0);
}

#[test]
fn off_preserves_expected_hash_failure_and_old_destination() {
    let t = Tmp::new();
    write(&t.path("src/source"), &prng(5 << 20, 835));
    write(&t.path("destination"), b"old contents");
    let wrong = format!("blake3:{}", "0".repeat(64));
    let output = native_syq(&[
        "cp",
        "--if-exists=update",
        "--mapping",
        &hashing::expected_mapping(&t, "source", "destination", Some(&wrong)),
        "-C",
        &t.s("src"),
        "--into",
        &t.s(""),
        "--performance-tuning=copy-path=ranges,workers=2",
        "--transfer-strategy=whole-file",
    ]);
    assert!(!output.status.success());
    assert!(stderr_of(&output).contains("hash"), "{output:?}");
    assert_eq!(read(&t.path("destination")), b"old contents");
}

#[test]
fn local_default_replaces_blocks_and_on_overrides_whole_file_copy() {
    for inplace in [false, true] {
        for reuse in [None, Some("aligned-block"), Some("whole-file")] {
            let t = Tmp::new();
            let source = prng(8 << 20, 836);
            let mut old = source.clone();
            old[..4 << 20].fill(b'x');
            write(&t.path("src"), &source);
            write(&t.path("dst"), &old);
            set_mtime(&t.path("dst"), 1);
            // On must reach comparison even without forcing the range path.
            let tuning = if reuse == Some("aligned-block") {
                "workers=1"
            } else {
                "copy-path=ranges,workers=1"
            }
            .to_string();
            let mut cmd = compat_command();
            cmd.args([
                "-a",
                "--syq-no-tcp",
                "--performance-tuning",
                &tuning,
                &t.s("src"),
                &t.s("dst"),
            ])
            .env("SYQ_DEBUG", "1");
            if let Some(reuse) = reuse {
                cmd.arg(if reuse == "aligned-block" {
                    "--no-whole-file"
                } else {
                    "--whole-file"
                });
            }
            if inplace {
                cmd.arg("--inplace");
            }
            let out = cmd.run().unwrap();
            assert_output_ok(&out);
            assert_eq!(read(&t.path("dst")), source);
            // With block reuse, a file this size is patched in a group, and
            // with --inplace updated in place there.
            let observed = tuning_observed(&out);
            let grouped = reuse == Some("aligned-block");
            assert_eq!(observed["patched_files"], u64::from(grouped));
            assert_eq!(
                observed["range_requests"],
                match reuse {
                    Some("aligned-block") => 0,
                    _ => 2,
                }
            );
            assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
            assert!(stderr_of(&out).contains(if reuse == Some("aligned-block") {
                "(block reuse on)"
            } else {
                "(block reuse off)"
            }));
            assert!(partial_files(&t.0).is_empty());
        }
    }
}

#[test]
fn remote_defaults_reuse_blocks_for_push_and_pull() {
    for pull in [false, true] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        let source = prng(8 << 20, 837);
        let mut old = source.clone();
        old[..4 << 20].fill(b'x');
        write(&t.path("src"), &source);
        write(&t.path("dst"), &old);
        set_mtime(&t.path("dst"), 1);
        let src = if pull {
            format!("fake:{}", t.s("src"))
        } else {
            t.s("src")
        };
        let dst = if pull {
            t.s("dst")
        } else {
            format!("fake:{}", t.s("dst"))
        };
        let out = remote_syq_command(
            &t,
            &rsh,
            &[
                "-a",
                "--stats",
                "--rsync-path",
                env!("CARGO_BIN_EXE_syq"),
                "--syq-no-bootstrap",
                "--performance-tuning=copy-path=ranges",
                &src,
                &dst,
            ],
        )
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), source);
        // Only the changed half is sent, in whatever blocks the comparison
        // chose, and the rest reused.
        assert!(tuning_observed(&out)["range_requests"].as_u64().unwrap() > 0);
        assert_eq!(stats_bytes(&out, "bytes transferred"), 4 << 20);
        assert_eq!(stats_bytes(&out, "bytes unchanged or reused"), 4 << 20);
        assert!(stderr_of(&out).contains("transfer-strategy=locality (block reuse on)"));
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn small_replacements_are_compared_in_batches_and_files_that_already_match_are_kept() {
    // Local copies with reuse forced on, then remote push and pull, where
    // reuse is the default.
    for remote in [None, Some(false), Some(true)] {
        let t = Tmp::new();
        write(&t.path("src/changed"), b"new contents");
        write(&t.path("src/same"), b"same contents");
        write(&t.path("src/fresh"), b"fresh");
        write(&t.path("dst/changed"), b"old contents");
        write(&t.path("dst/same"), b"same contents");
        set_mtime(&t.path("dst/changed"), 1);
        set_mtime(&t.path("dst/same"), 1);
        let inode = |name: &str| fs::metadata(t.path(name)).unwrap().ino();
        let (same, changed) = (inode("dst/same"), inode("dst/changed"));
        let out = match remote {
            None => compat_command()
                .args([
                    "-a",
                    "--no-progress",
                    "--performance-tuning=workers=1",
                    "--no-whole-file",
                    &t.s("src/"),
                    &t.s("dst/"),
                ])
                .env("SYQ_DEBUG", "1")
                .run()
                .unwrap(),
            Some(pull) => {
                let rsh = fake_rsh(&t);
                let (src, dst) = if pull {
                    (format!("fake:{}", t.s("src/")), t.s("dst/"))
                } else {
                    (t.s("src/"), format!("fake:{}", t.s("dst/")))
                };
                remote_syq_command(
                    &t,
                    &rsh,
                    &[
                        "-a",
                        "--rsync-path",
                        env!("CARGO_BIN_EXE_syq"),
                        "--syq-no-bootstrap",
                        &src,
                        &dst,
                    ],
                )
                .env("SYQ_DEBUG", "1")
                .run()
                .unwrap()
            }
        };
        assert_output_ok(&out);
        for name in ["changed", "same", "fresh"] {
            assert_eq!(
                read(&t.path(&format!("dst/{name}"))),
                read(&t.path(&format!("src/{name}"))),
                "{name} {remote:?}"
            );
        }
        // The matching file was kept and given the source's times; the
        // changed one was replaced by a new file.
        assert_eq!(inode("dst/same"), same, "{remote:?}");
        assert_ne!(inode("dst/changed"), changed, "{remote:?}");
        assert_eq!(
            fs::metadata(t.path("dst/same")).unwrap().mtime(),
            fs::metadata(t.path("src/same")).unwrap().mtime(),
            "{remote:?}"
        );
        let observed = tuning_observed(&out);
        assert_eq!(observed["range_requests"], 0, "{remote:?}");
        assert!(
            observed["small_batches"].as_u64().unwrap() > 0,
            "{remote:?}"
        );
        assert!(partial_files(&t.path("dst")).is_empty());
    }
}

#[test]
fn bandwidth_limited_copies_send_only_the_small_files_that_differ() {
    let t = Tmp::new();
    let mut same = Vec::new();
    for n in 0..16 {
        let contents = prng(64 << 10, 7000 + n);
        let (src, dst) = (format!("src/same{n}"), format!("dst/same{n}"));
        write(&t.path(&src), &contents);
        write(&t.path(&dst), &contents);
        set_mtime(&t.path(&dst), 1);
        let inode = fs::metadata(t.path(&dst)).unwrap().ino();
        same.push((src, dst, inode));
    }
    write(&t.path("src/changed"), b"new");
    write(&t.path("dst/changed"), b"old");
    set_mtime(&t.path("dst/changed"), 1);
    let rsh = fake_rsh(&t);
    let start = std::time::Instant::now();
    // 1 KiB/s: sending the matching files would take over 16 minutes.
    let out = remote_syq_command(
        &t,
        &rsh,
        &[
            "-a",
            "--bwlimit=1",
            "--rsync-path",
            env!("CARGO_BIN_EXE_syq"),
            "--syq-no-bootstrap",
            &t.s("src/"),
            &format!("fake:{}", t.s("dst/")),
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&out);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(60),
        "{out:?}"
    );
    for (src, dst, inode) in same {
        assert_eq!(read(&t.path(&dst)), read(&t.path(&src)));
        assert_eq!(fs::metadata(t.path(&dst)).unwrap().ino(), inode);
    }
    assert_eq!(read(&t.path("dst/changed")), b"new");
    assert!(partial_files(&t.path("dst")).is_empty());
}

/// The byte counts `--stats` printed for `label`.
fn stats_bytes(out: &Output, label: &str) -> u64 {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix(&format!("{label}: ")))
        .unwrap_or_else(|| panic!("missing {label} in {stdout}"));
    line.replace(',', "").parse().unwrap()
}

#[test]
fn stats_show_grouped_comparison_reads_and_hashing() {
    // Edited files compared in groups: the destination reads and hashes
    // each file it would replace, and the source hashes its own.
    let t = Tmp::new();
    let (files, size) = (4, 4 << 20);
    for i in 0..files {
        let source = prng(size, 900 + i as u64);
        let mut old = source.clone();
        old[1 << 20..(1 << 20) + 100].fill(b'x');
        write(&t.path(&format!("src/f{i}")), &source);
        write(&t.path(&format!("dst/f{i}")), &old);
        set_mtime(&t.path(&format!("dst/f{i}")), 1);
    }
    let out = native_syq(&[
        "cp",
        "--transfer-strategy",
        "aligned-block",
        "--stats",
        "--no-progress",
        "--results",
        &t.s("results"),
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
    ]);
    assert_output_ok(&out);
    for i in 0..files {
        assert_eq!(
            read(&t.path(&format!("src/f{i}"))),
            read(&t.path(&format!("dst/f{i}")))
        );
    }
    let records: Vec<serde_json::Value> = fs::read_to_string(t.path("results"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let activity = records
        .iter()
        .rev()
        .find_map(|record| record.get("activity"))
        .expect("activity with --stats");
    // Each endpoint's filesystem operations over the whole copy: whether
    // they hashed, and the bytes they read.
    let observed = |endpoint: &str| -> (bool, u64) {
        activity["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["label"].as_str().unwrap().starts_with(endpoint))
            .flat_map(|row| row["cumulative_actors"].as_array().unwrap())
            .filter(|actor| actor["role"] == "filesystem")
            .fold((false, 0), |(hashed, read), actor| {
                (
                    hashed || actor["fractions"].get("hashing").is_some(),
                    read + actor["bytes"]["source_read"].as_u64().unwrap_or(0),
                )
            })
    };
    let (hashed, read_bytes) = observed("destination worker");
    assert!(hashed, "destination hashing: {activity}");
    assert!(
        read_bytes >= (files * size) as u64,
        "destination reads {read_bytes}: {activity}"
    );
    assert!(observed("source worker").0, "source hashing: {activity}");
}

/// Files of 32 MiB, one of which differs by 16 MiB, as much as one patch
/// carries, and one by more, written to `src` and `dst`. Returns the source
/// contents.
fn large_differences(t: &Tmp) -> Vec<u8> {
    let source = prng(32 << 20, 881);
    for (name, changed) in [("within", 16 << 20), ("over", (16 << 20) + (64 << 10))] {
        let mut old = source.clone();
        old[..changed].fill(b'x');
        write(&t.path(&format!("src/{name}")), &source);
        write(&t.path(&format!("dst/{name}")), &old);
        set_mtime(&t.path(&format!("dst/{name}")), 1);
    }
    source
}

/// A copy of `src/` into `dst/` that reuses blocks: in-process, pushed to a
/// remote destination, or pulled from a remote source.
fn reusing_copy(t: &Tmp, route: &str, extra: &[&str]) -> Command {
    let (source_dir, destination_dir) = (t.s("src/"), t.s("dst/"));
    let mut args = vec!["-a", "--no-whole-file", "--stats"];
    args.extend(extra);
    if route == "local" {
        let mut command = compat_command();
        command.args(&args).args([
            "--no-progress",
            "--performance-tuning=workers=1",
            source_dir.as_str(),
            destination_dir.as_str(),
        ]);
        return command;
    }
    let rsh = fake_rsh(t);
    let remote = |path: &str| format!("fake:{path}");
    let (source, destination) = if route == "push" {
        (source_dir.clone(), remote(&destination_dir))
    } else {
        (remote(&source_dir), destination_dir.clone())
    };
    args.extend([
        "--rsync-path",
        env!("CARGO_BIN_EXE_syq"),
        "--syq-no-bootstrap",
        source.as_str(),
        destination.as_str(),
    ]);
    remote_syq_command(t, &rsh, &args)
}

#[test]
fn a_file_of_which_more_differs_than_a_patch_carries_streams_its_patch() {
    // A grouped patch carries at most 16 MiB of a file's new data, so that
    // no more is held at once. A file that differs by more streams its
    // patch: its differing blocks follow in pieces as they are read, and
    // only they are sent.
    for route in ["local", "push", "pull"] {
        let t = Tmp::new();
        let source = large_differences(&t);
        let out = reusing_copy(&t, route, &[])
            .env("SYQ_DEBUG", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        for name in ["within", "over"] {
            assert_eq!(
                read(&t.path(&format!("dst/{name}"))),
                source,
                "{name} {route}"
            );
        }
        let observed = tuning_observed(&out);
        assert_eq!(observed["compared_files"], 2, "{route}");
        assert_eq!(observed["patched_files"], 2, "{route}");
        assert_eq!(observed["streamed_patches"], 1, "{route}");
        assert_eq!(observed["range_requests"], 0, "{route}");
        let sent = (32 << 20) + (64 << 10);
        assert_eq!(stats_bytes(&out, "bytes transferred"), sent, "{route}");
        assert_eq!(
            stats_bytes(&out, "bytes unchanged or reused"),
            (64 << 20) - sent,
            "{route}"
        );
        assert!(partial_files(&t.path("dst")).is_empty(), "{route}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_streamed_patch_checks_each_piece_and_one_that_fails_is_copied_whole() {
    for (route, corrupted) in [("local", false), ("local", true), ("push", true)] {
        let case = format!("{route} corrupted={corrupted}");
        let t = Tmp::new();
        let source = prng(32 << 20, 882);
        let mut old = source.clone();
        old[(8 << 20)..(28 << 20)].fill(b'y');
        write(&t.path("src/file"), &source);
        write(&t.path("dst/file"), &old);
        set_mtime(&t.path("dst/file"), 1);
        let marker = t.path("corrupted-once");
        let mut command = reusing_copy(&t, route, &["--integrity-checking=transfer=blake3"]);
        command.env("SYQ_DEBUG", "1");
        if corrupted {
            command.env("SYQ_TEST_CORRUPT_PAYLOAD_ONCE", &marker);
        }
        let out = command.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst/file")), source, "{case}");
        assert_eq!(marker.exists(), corrupted, "{case}");
        let observed = tuning_observed(&out);
        assert_eq!(observed["compared_files"], 1, "{case}");
        let streamed = u64::from(!corrupted);
        assert_eq!(observed["patched_files"], streamed, "{case}");
        assert_eq!(observed["streamed_patches"], streamed, "{case}");
        assert!(partial_files(&t.path("dst")).is_empty(), "{case}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_streamed_patch_whose_source_changes_while_it_is_read_is_not_published() {
    let t = Tmp::new();
    let source = prng(32 << 20, 883);
    let mut old = source.clone();
    old[..20 << 20].fill(b'z');
    write(&t.path("src/file"), &source);
    write(&t.path("dst/file"), &old);
    set_mtime(&t.path("dst/file"), 1);
    let ready = t.path("read");
    let continuation = t.path("continue");
    let mut child = reusing_copy(&t, "local", &[])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_PATCH_STREAM_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_PATCH_STREAM_RECHECK_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "streamed patch source check");
    // Every piece has been read; the source then changes.
    let changed = prng(32 << 20, 884);
    write(&t.path("src/file"), &changed);
    set_mtime(&t.path("src/file"), 1_700_000_000);
    release_confinement_barrier(&continuation);
    let out = child.wait_with_output().unwrap();
    assert_output_ok(&out);
    assert!(
        stderr_of(&out).contains("changed during transfer, retrying"),
        "{}",
        stderr_of(&out)
    );
    // The patch was abandoned and the file copied again from its new source.
    assert_eq!(read(&t.path("dst/file")), changed);
    assert_eq!(tuning_observed(&out)["streamed_patches"], 0);
    assert!(partial_files(&t.path("dst")).is_empty());
}

#[cfg(debug_assertions)]
#[test]
fn a_streamed_patch_whose_source_shrinks_is_retried_at_its_new_size() {
    // The source shrinks once compared, so the pieces past its new end
    // cannot be read. The file is retried as one whose source changed, at
    // its new size, rather than replaced whole at the size it was planned.
    let t = Tmp::new();
    let source = prng(32 << 20, 887);
    let mut old = source.clone();
    old[..20 << 20].fill(b'v');
    write(&t.path("src/file"), &source);
    write(&t.path("dst/file"), &old);
    set_mtime(&t.path("dst/file"), 1);
    let ready = t.path("compared");
    let continuation = t.path("continue");
    let mut child = reusing_copy(&t, "local", &[])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_PATCH_STREAM_READY_FILE", &ready)
        .env("SYQ_TEST_PATCH_STREAM_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "streamed patch pieces");
    OpenOptions::new()
        .write(true)
        .open(t.path("src/file"))
        .unwrap()
        .set_len(10 << 20)
        .unwrap();
    release_confinement_barrier(&continuation);
    let out = child.wait_with_output().unwrap();
    assert_output_ok(&out);
    assert!(
        stderr_of(&out).contains("changed during transfer, retrying"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(read(&t.path("dst/file")), &source[..10 << 20]);
    // The retry copies what the source now holds, once.
    assert_eq!(stats_bytes(&out, "bytes transferred"), 10 << 20);
    assert_eq!(tuning_observed(&out)["streamed_patches"], 0);
    assert!(partial_files(&t.path("dst")).is_empty());
}

#[cfg(debug_assertions)]
#[test]
fn a_streamed_patch_that_fails_at_its_begin_is_copied_whole() {
    // The receiver fails the patch as it begins, over a real pipe: the
    // file is then copied whole and ends correct, with nothing left
    // behind. How many pieces can go out before the failure's reply
    // arrives depends on timing here; the early stop itself is checked
    // exactly by `transfer::tests::a_streamed_patch_that_fails_at_its_begin_sends_none_of_its_pieces`.
    let t = Tmp::new();
    let source = prng(32 << 20, 888);
    let mut old = source.clone();
    old[..20 << 20].fill(b'u');
    write(&t.path("src/file"), &source);
    write(&t.path("dst/file"), &old);
    set_mtime(&t.path("dst/file"), 1);
    let out = reusing_copy(&t, "push", &[])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_FAIL_PATCH_STREAM_BEGIN", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/file")), source);
    let observed = tuning_observed(&out);
    assert_eq!(observed["compared_files"], 1);
    assert_eq!(observed["patched_files"], 0);
    assert_eq!(observed["streamed_patches"], 0);
    // Only the whole copy counts as transferred.
    assert_eq!(stats_bytes(&out, "bytes transferred"), 32 << 20);
    assert!(partial_files(&t.path("dst")).is_empty());
}

#[cfg(debug_assertions)]
#[test]
fn a_streamed_patch_publishes_over_a_destination_changed_before_its_end() {
    let t = Tmp::new();
    let source = large_differences(&t);
    let ready = t.path("written");
    let continuation = t.path("continue");
    let mut child = reusing_copy(&t, "local", &[])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_PATCH_STREAM_END_READY_FILE", &ready)
        .env("SYQ_TEST_PATCH_STREAM_END_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "streamed patch publication");
    // The stage holds its reused blocks already; the file it replaces is
    // rewritten, as by another writer, before it is published.
    write(&t.path("dst/over"), b"rewritten meanwhile");
    release_confinement_barrier(&continuation);
    let out = child.wait_with_output().unwrap();
    assert_output_ok(&out);
    for name in ["within", "over"] {
        assert_eq!(read(&t.path(&format!("dst/{name}"))), source, "{name}");
    }
    assert_eq!(tuning_observed(&out)["streamed_patches"], 1);
    assert!(partial_files(&t.path("dst")).is_empty());
}

#[cfg(debug_assertions)]
#[test]
fn a_streamed_patch_that_fails_leaves_no_partial_file() {
    // The patch fails as it would be published, or its connection drops
    // after one of its pieces; the file is copied again.
    for (route, failure) in [("local", "publish"), ("push", "publish"), ("push", "drop")] {
        let case = format!("{route} {failure}");
        let t = Tmp::new();
        let source = large_differences(&t);
        let mut command = reusing_copy(&t, route, &[]);
        command.env("SYQ_DEBUG", "1");
        if failure == "publish" {
            command.env("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME", "over");
        } else {
            command
                .env("SYQ_TEST_DROP_AFTER_REQUEST", "patch-data")
                .env("SYQ_TEST_DROP_MARKER", t.path("dropped"));
        }
        let out = command.run().unwrap();
        assert_output_ok(&out);
        for name in ["within", "over"] {
            assert_eq!(
                read(&t.path(&format!("dst/{name}"))),
                source,
                "{case} {name}"
            );
        }
        // A patch that failed as it was published is copied whole; one
        // whose connection dropped is compared and streamed again.
        let streamed = if failure == "drop" {
            assert!(t.path("dropped").exists(), "{case}");
            assert!(
                stderr_of(&out).contains("connection dropped; reopening"),
                "{case}: {}",
                stderr_of(&out)
            );
            1
        } else {
            0
        };
        assert_eq!(
            tuning_observed(&out)["streamed_patches"],
            streamed,
            "{case}"
        );
        assert!(partial_files(&t.path("dst")).is_empty(), "{case}");
    }
}

#[test]
fn a_relayed_copy_streams_its_patch_through_the_coordinator() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let source = prng(32 << 20, 885);
    let mut old = source.clone();
    old[4 << 20..24 << 20].fill(0);
    write(&t.path("src"), &source);
    write(&t.path("dst"), &old);
    set_mtime(&t.path("dst"), 1);
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args([
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--no-tcp",
            "--no-progress",
            "--stats",
            "--integrity-checking=transfer=blake3",
            "--performance-tuning=workers=1",
            "--from",
            "hostA",
            &t.s("src"),
            "--to",
            "hostB",
            "--coordinate-at",
            "local",
            "--as",
            &t.s("dst"),
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), source);
    assert_eq!(tuning_observed(&out)["streamed_patches"], 1);
    assert_eq!(stats_bytes(&out, "bytes transferred"), 20 << 20);
    assert!(partial_files(&t.0).is_empty());
}

#[cfg(debug_assertions)]
#[test]
fn a_streamed_patch_whose_stage_is_refused_for_want_of_descriptors_is_staged_again() {
    let t = Tmp::new();
    let source = prng(32 << 20, 886);
    let mut old = source.clone();
    old[..20 << 20].fill(b'w');
    write(&t.path("src/file"), &source);
    write(&t.path("dst/file"), &old);
    set_mtime(&t.path("dst/file"), 1);
    let out = reusing_copy(&t, "local", &[])
        .env("SYQ_TEST_STAGING_LIMIT", "0")
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(
        stderr_of(&out).contains("reducing small-file staging"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(read(&t.path("dst/file")), source);
    assert_eq!(tuning_observed(&out)["streamed_patches"], 1);
    assert!(partial_files(&t.path("dst")).is_empty());
}

#[test]
fn by_default_remote_copies_compare_replaced_files_of_any_size() {
    for explicit in [false, true] {
        let t = Tmp::new();
        let source = prng(2 << 20, 873);
        let mut edited = source.clone();
        edited[5] ^= 1;
        write(&t.path("src/grown"), &source);
        write(&t.path("dst/grown"), &source[..1 << 20]);
        write(&t.path("src/edited"), &source);
        write(&t.path("dst/edited"), &edited);
        for name in ["grown", "edited"] {
            set_mtime(&t.path(&format!("dst/{name}")), 1);
        }
        let rsh = fake_rsh(&t);
        let destination = format!("fake:{}", t.s("dst/"));
        let mut args = vec![
            "-a",
            "--rsync-path",
            env!("CARGO_BIN_EXE_syq"),
            "--syq-no-bootstrap",
        ];
        if explicit {
            args.push("--no-W");
        }
        let source_dir = t.s("src/");
        args.extend([source_dir.as_str(), destination.as_str()]);
        let out = remote_syq_command(&t, &rsh, &args)
            .env("SYQ_DEBUG", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        for name in ["grown", "edited"] {
            assert_eq!(read(&t.path(&format!("dst/{name}"))), source, "{name}");
        }
        // As rsync does by default, a file whose size changed is compared
        // too, whether or not block reuse was chosen explicitly.
        let observed = tuning_observed(&out);
        assert_eq!(observed["compared_files"], 2, "explicit={explicit}");
        assert_eq!(observed["patched_files"], 2, "explicit={explicit}");
    }
}

#[test]
fn by_default_an_appended_remote_file_reuses_its_old_blocks() {
    // A remote copy compares a file that grew with the one it replaces:
    // the blocks the destination already holds are reused, and only the
    // appended data is sent. So too on the per-file path, which a file too
    // large to compare in groups takes.
    for per_file in [false, true] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        t.expose_remote_syq();
        let old = prng(3 << 20, 885);
        let appended = prng((1 << 20) + 12345, 886);
        let source = [&old[..], &appended[..]].concat();
        write(&t.path("src/file"), &source);
        write(&t.path("dst/file"), &old);
        set_mtime(&t.path("dst/file"), 1);
        let results = t.path("results.jsonl");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--no-progress", "--srcs-in", &t.s("src")])
            .args(["--to", "fake", "--no-tcp", "--no-bootstrap", "--rsh"])
            .arg(&rsh)
            .args(["--into", &t.s("dst"), "--results"])
            .arg(&results)
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("XDG_CACHE_HOME", t.path("cache"));
        if per_file {
            // The per-file path compares the default 4 MiB blocks; the old
            // file holds whole blocks of 1 MiB.
            command
                .arg("--performance-tuning=comparison-block-size=1M")
                .env("SYQ_TEST_PER_FILE_COMPARISON", "1");
        }
        let out = command.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst/file")), source, "per_file={per_file}");
        let records = fs::read_to_string(&results).unwrap();
        let summary: serde_json::Value =
            serde_json::from_str(records.lines().last().unwrap()).unwrap();
        assert_eq!(
            summary["bytes_transferred"],
            appended.len() as u64,
            "per_file={per_file}: {summary}"
        );
        assert_eq!(
            summary["bytes_unchanged"],
            old.len() as u64,
            "per_file={per_file}: {summary}"
        );
    }
}

/// A copy of files over old ones, with a remote end some way off: nothing is
/// searched for on a very short link. Only debug builds take the distance from
/// the environment, so tests that need the search are for those.
struct Replacement {
    t: Tmp,
    rsh: std::path::PathBuf,
    pull: bool,
    more: Vec<String>,
    /// The last run found a partial of an earlier one.
    resumed: std::cell::Cell<bool>,
}

impl Replacement {
    fn new(source: &[u8], old: &[u8], pull: bool) -> Self {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        t.expose_remote_syq();
        let copy = Self {
            t,
            rsh,
            pull,
            more: Vec::new(),
            resumed: Default::default(),
        };
        copy.add("file", source, old);
        copy
    }

    fn add(&self, name: &str, source: &[u8], old: &[u8]) {
        write(&self.t.path(&format!("src/{name}")), source);
        let old_path = self.t.path(&format!("dst/{name}"));
        write(&old_path, old);
        set_mtime(&old_path, 1);
    }

    fn with(mut self, arguments: &[&str]) -> Self {
        self.more = arguments.iter().map(|a| a.to_string()).collect();
        self
    }

    fn command(&self, results: &str, variables: &[(&str, &str)]) -> Command {
        let t = &self.t;
        self.resumed.set(!partial_files(&t.path("dst")).is_empty());
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args(["cp", "--no-progress"]);
        if self.pull {
            command.args(["--from", "fake", "--srcs-in", &t.s("src")]);
        } else {
            command.args(["--srcs-in", &t.s("src"), "--to", "fake"]);
        }
        command
            .args(["--no-tcp", "--no-bootstrap", "--rsh"])
            .arg(&self.rsh)
            .args(["--into", &t.s("dst"), "--results"])
            .arg(t.path(results))
            .args(&self.more)
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_SSH_SETUP_MS", "5")
            .env("SYQ_DEBUG", "1")
            .envs(variables.iter().copied());
        command
    }

    fn run(&self, results: &str, variables: &[(&str, &str)]) -> std::process::Output {
        self.command(results, variables).run().unwrap()
    }

    /// The bytes that a copy sent and kept, once it has succeeded.
    fn succeeded(&self, out: &std::process::Output, results: &str) -> (u64, u64) {
        assert_output_ok(out);
        let (mut files, mut size) = (0, 0);
        for entry in fs::read_dir(self.t.path("src")).unwrap() {
            let entry = entry.unwrap();
            let source = read(&entry.path());
            let copy = read(&self.t.path("dst").join(entry.file_name()));
            assert!(copy == source, "{self:?} {entry:?}");
            (files, size) = (files + 1, size + source.len() as u64);
        }
        // On macOS, nothing shows that no other program writes an earlier
        // partial, so it stays.
        let left = usize::from(cfg!(target_os = "macos") && self.resumed.get());
        let names = fs::read_dir(self.t.path("dst")).unwrap().count();
        assert!((files..=files + left).contains(&names), "{names} files");
        let records = fs::read_to_string(self.t.path(results)).unwrap();
        let summary: serde_json::Value =
            serde_json::from_str(records.lines().last().unwrap()).unwrap();
        let bytes = |name: &str| summary[name].as_u64().unwrap();
        let (sent, kept) = (bytes("bytes_transferred"), bytes("bytes_unchanged"));
        assert_eq!(sent + kept, size, "{self:?}: {summary}");
        (sent, kept)
    }
}

impl std::fmt::Debug for Replacement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "pull={} {:?}", self.pull, self.more)
    }
}

/// Copy `source` over `old`, and return how many bytes that sent.
fn replace_remotely(source: &[u8], old: &[u8], pull: bool) -> u64 {
    let copy = Replacement::new(source, old, pull);
    copy.succeeded(&copy.run("results", &[]), "results").0
}

#[cfg(debug_assertions)]
#[test]
fn contents_that_moved_in_a_remote_file_are_not_sent_again() {
    // Files compared in groups, and larger ones, which are searched in several
    // windows.
    for mib in [6, 70, 200] {
        let old = prng(mib << 20, 887);
        let cut = old.len() / 3;
        let inserted = [&old[..1000], b"inserted", &old[1000..]].concat();
        let removed = [&old[..cut], &old[cut + 100_000..]].concat();
        for source in [inserted, removed] {
            for pull in [false, true] {
                let sent = replace_remotely(&source, &old, pull);
                // Chunks are larger where a remote source could learn from
                // them what the old file holds.
                let most = if pull { 1_000_000 } else { 200_000 };
                assert!(sent > 0 && sent < most, "{mib} pull={pull}: {sent}");
            }
        }
    }
}

/// Around each change, whole blocks are sent.
#[cfg(debug_assertions)]
#[test]
fn a_remote_file_with_many_changes_is_sent_in_blocks() {
    let old = prng(80 << 20, 888);
    let mut source = Vec::new();
    for part in old.chunks(2 << 20) {
        source.extend_from_slice(part);
        source.extend_from_slice(b"one more record");
    }
    for (pull, blocks) in [(false, 2), (true, 8)] {
        let sent = replace_remotely(&source, &old, pull);
        let most = 40 * blocks * 65536;
        assert!((40 * 15..most).contains(&sent), "pull={pull}: {sent}");
    }
}

#[test]
fn a_large_file_that_grew_and_changed_at_its_old_end_reuses_its_blocks_in_place() {
    let old = prng(70 << 20, 892);
    let mut source = [&old[..], &prng(100_000, 893)].concat();
    let end = old.len();
    source[end - 70_000..end].fill(7);
    for pull in [false, true] {
        let sent = replace_remotely(&source, &old, pull);
        assert!((170_000..2 << 20).contains(&sent), "{sent}");
    }
}

/// Where a search brings nothing, blocks at the same offsets are still reused.
#[test]
fn a_search_in_vain_costs_no_reuse_in_place() {
    for (mib, ends) in [(40, 4 << 20), (140, 9 << 20)] {
        let old = prng(mib << 20, 894);
        let mut source = [&old[..], &prng(100_000, 895)].concat();
        let end = source.len() - ends;
        source[..ends].copy_from_slice(&prng(ends, 896));
        source[end..].copy_from_slice(&prng(ends, 897));
        for pull in [false, true] {
            let sent = replace_remotely(&source, &old, pull);
            let changed = 2 * ends as u64;
            assert!(
                (changed..changed + (2 << 20)).contains(&sent),
                "{mib} pull={pull}: {sent}"
            );
        }
    }
    // Small changes in place, and then a tail that is new: only the blocks with
    // changes are sent.
    let old = prng(30 << 20, 907);
    let mut source = [&old[..], &prng(3000, 908)].concat();
    for at in (0..old.len()).step_by(256 << 10) {
        source[at] ^= 1;
    }
    let tail = old.len() - (1 << 20);
    source[tail..].copy_from_slice(&prng((1 << 20) + 3000, 909));
    for pull in [false, true] {
        let sent = replace_remotely(&source, &old, pull);
        assert!(sent <= 121 * 65536 + (1 << 20), "pull={pull}: {sent}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_large_file_finds_contents_behind_a_large_removal() {
    // A log of which the first part was cut off, and one that is all the end
    // of a much larger one.
    let old = prng(400 << 20, 898);
    for (from, more) in [(350 << 20, 5000), (398 << 20, 70_000)] {
        let source = [&old[from + 12_345..], &prng(more, 899)].concat();
        for pull in [false, true] {
            let sent = replace_remotely(&source, &old, pull);
            assert!(sent < 1_500_000, "{from} pull={pull}: {sent}");
        }
    }
}

/// The search goes on behind a new part if it went well until then.
#[cfg(debug_assertions)]
#[test]
fn contents_on_both_sides_of_a_large_insertion_are_found() {
    let old = prng(420 << 20, 910);
    let middle = 210 << 20;
    let source = [
        &old[..5000],
        b"inserted",
        &old[5000..middle],
        &prng(270 << 20, 911),
        &old[middle..],
    ]
    .concat();
    for pull in [false, true] {
        let sent = replace_remotely(&source, &old, pull);
        let new = 270 << 20;
        // Of a window that has little in common, that is not used.
        assert!((new..new + (12 << 20)).contains(&sent), "{pull}: {sent}");
    }
}

/// However few workers there are, and however much waits in the queue, the
/// search never sends anything itself, and nobody waits for it.
#[cfg(debug_assertions)]
#[test]
fn several_large_files_at_a_time_are_copied_whatever_the_limits() {
    let part = |seed| prng(40 << 20, seed);
    let kept: Vec<Vec<u8>> = (0..5).map(|i| part(920 + i)).collect();
    let old = kept.concat();
    // Moved and new parts in turn, and nothing in common.
    let mut mixed = b"inserted".to_vec();
    for (i, kept) in kept.iter().enumerate() {
        mixed.extend_from_slice(kept);
        mixed.extend_from_slice(&part(930 + i as u64)[..30 << 20]);
    }
    let rewritten = prng(330 << 20, 940);
    for (pull, limits) in [
        (false, &["--resource-limits", "workers=1"][..]),
        (true, &["--resource-limits", "workers=1"]),
        (false, &["--resource-limits", "workers=2"]),
        (true, &["--resource-limits", "workers=2"]),
        (false, &[]),
        (true, &[]),
        (false, &["--resource-limits", "bandwidth=300M"]),
        (true, &["--resource-limits", "bandwidth=300M"]),
    ] {
        let copy = Replacement::new(&mixed, &old, pull).with(limits);
        copy.add("rewritten", &rewritten, &old);
        copy.succeeded(&copy.run("results", &[]), "results");
    }
}

/// The search only prepares: what it puts in the wrong place is sent.
#[cfg(debug_assertions)]
#[test]
fn a_search_that_is_wrong_costs_bytes_and_nothing_else() {
    let old = prng(150 << 20, 950);
    let mut large = [b"inserted", &old[..]].concat();
    large.splice(70 << 20..70 << 20, prng(100_000, 951));
    let small = [b"inserted", &old[..9 << 20]].concat();
    for pull in [false, true] {
        let mut least = u64::MAX;
        for wrong in ["", "places", "order", "half", "ends", "window"] {
            let copy = Replacement::new(&large, &old, pull);
            copy.add("small", &small, &old[..9 << 20]);
            let out = copy.run("results", &[("SYQ_TEST_SPOIL_SEARCH", wrong)]);
            let (sent, _) = copy.succeeded(&out, "results");
            if wrong.is_empty() {
                least = sent;
            } else {
                assert!(sent > least, "pull={pull} {wrong}: {sent} {least}");
            }
        }
    }
}

/// Neither file has to stay what it was when the search looked at it.
#[cfg(debug_assertions)]
#[test]
fn files_replaced_during_the_search_do_not_mix() {
    let old = prng(90 << 20, 960);
    let source = [b"inserted", &old[..]].concat();
    let other = [b"another!", &prng(90 << 20, 961)[..]].concat();
    for (pull, replaced) in [(false, "src"), (true, "src"), (false, "dst"), (true, "dst")] {
        let copy = Replacement::new(&source, &old, pull);
        let (ready, go_on) = (copy.t.path("ready"), copy.t.path("go-on"));
        let mut command = copy.command(
            "results",
            &[
                ("SYQ_TEST_HOLD_REQUEST", "seed-moved"),
                ("SYQ_TEST_HOLD_REQUEST_READY_FILE", ready.to_str().unwrap()),
                (
                    "SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE",
                    go_on.to_str().unwrap(),
                ),
            ],
        );
        let child = command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn_guarded()
            .unwrap();
        let deadline = std::time::Duration::from_secs(30);
        wait_for("the search", deadline, || ready.exists());
        // Of the same size and time, as when a snapshot is restored.
        let path = copy.t.path(&format!("{replaced}/file"));
        let next = copy.t.path("next");
        let time = fs::metadata(&path).unwrap().modified().unwrap();
        let contents = if replaced == "src" { &other } else { &source };
        write(
            &next,
            &contents[..fs::metadata(&path).unwrap().len() as usize],
        );
        fs::File::options()
            .write(true)
            .open(&next)
            .unwrap()
            .set_modified(time)
            .unwrap();
        fs::rename(&next, &path).unwrap();
        fs::write(&go_on, b"").unwrap();
        let out = child.wait_with_output().unwrap();
        assert_output_ok(&out);
        // All of the one, or all of the other.
        let copied = read(&copy.t.path("dst/file"));
        assert!(
            copied == source || replaced == "src" && copied == other,
            "pull={pull} {replaced}"
        );
    }
}

/// What an interrupted copy left is worth more than the old file.
#[test]
fn an_earlier_partial_of_a_large_file_is_used_before_the_old_one() {
    let source = prng(70 << 20, 901);
    let old = prng(71 << 20, 902);
    for pull in [false, true] {
        let copy = Replacement::new(&source, &old, pull);
        let partial = copy.t.path("dst/.file.syq-tmp.aaaaaaaaaaaaaaaa");
        write(&partial, &source[..40 << 20]);
        fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();
        let out = copy.run("results", &[]);
        let (sent, _) = copy.succeeded(&out, "results");
        assert!(sent <= 34 << 20, "pull={pull}: {sent}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_connection_lost_during_the_search_costs_little() {
    let old = prng(300 << 20, 903);
    let mut source = [b"inserted", &old[..]].concat();
    source.splice(200 << 20..200 << 20, prng(3 << 20, 904));
    for pull in [false, true] {
        for request in ["list-chunks", "seed-moved"] {
            // The destination of a download is in this process.
            if pull && request == "seed-moved" {
                continue;
            }
            for after in ["1", "2", "3", "5"] {
                let copy = Replacement::new(&source, &old, pull);
                let marker = copy.t.path("dropped");
                let out = copy.run(
                    "results",
                    &[
                        ("SYQ_TEST_DROP_AFTER_REQUEST", request),
                        ("SYQ_TEST_DROP_AFTER_N_REQUESTS", after),
                        ("SYQ_TEST_DROP_MARKER", marker.to_str().unwrap()),
                    ],
                );
                assert!(marker.exists(), "{request} {after} {pull}");
                let (sent, _) = copy.succeeded(&out, "results");
                // The search goes on where it was.
                assert!(sent < 5 << 20, "{request} {after} {pull}: {sent}");
            }
        }
    }
    // A file that is searched at once.
    let old = prng(9 << 20, 905);
    let source = [b"inserted", &old[..]].concat();
    for request in ["list-chunks", "seed-moved"] {
        let copy = Replacement::new(&source, &old, false);
        let marker = copy.t.path("dropped");
        let out = copy.run(
            "results",
            &[
                ("SYQ_TEST_DROP_AFTER_REQUEST", request),
                ("SYQ_TEST_DROP_MARKER", marker.to_str().unwrap()),
            ],
        );
        assert!(marker.exists(), "{request}");
        copy.succeeded(&out, "results");
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_read_that_fails_after_the_search_fails_the_file_and_keeps_the_old_one() {
    let old = prng(6 << 20, 891);
    let source = [b"inserted", &old[..]].concat();
    let copy = Replacement::new(&source, &old, false);
    let out = copy.run("failed", &[("SYQ_TEST_FAIL_READ_RANGE_NAME", "file")]);
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert!(
        stderr_of(&out).contains("test read-range failure"),
        "{out:?}"
    );
    assert!(read(&copy.t.path("dst/file")) == old);
    let out = copy.run("results", &[]);
    copy.succeeded(&out, "results");
}

#[test]
fn a_rewritten_remote_file_is_sent_whole() {
    for mib in [5, 70] {
        let (source, old) = (prng((mib << 20) + 77, 889), prng((mib + 1) << 20, 890));
        for pull in [false, true] {
            assert_eq!(replace_remotely(&source, &old, pull), source.len() as u64);
        }
    }
}

/// A copy of which the first files were searched for nothing does not go on
/// with that.
#[cfg(debug_assertions)]
#[test]
fn a_copy_stops_searching_when_that_brings_little() {
    for pull in [false, true] {
        let limits = ["--resource-limits", "workers=1"];
        let name = |i| format!("rewritten{i:02}");
        let copy = Replacement::new(b"new", b"old", pull).with(&limits);
        for i in 0..12 {
            let (new, old) = (prng((3 << 20) + 9, 970 + i), prng(3 << 20, 990 + i));
            copy.add(&name(i), &new, &old);
        }
        let out = copy.run("results", &[]);
        copy.succeeded(&out, "results");
        let stderr = stderr_of(&out);
        let searched = stderr.lines().filter(|line| line.starts_with("found "));
        assert!((1..12).contains(&searched.count()), "pull={pull}: {stderr}");
    }
}
