use super::*;

#[test]
fn native_hash_repairs_equal_metadata_content_mismatches() {
    let t = Tmp::new();
    let expected = vec![b'a'; 5 * 1024 * 1024];
    let mut corrupted = expected.clone();
    corrupted[2_500_000] = b'b';
    write(&t.path("src/file"), &expected);
    set_mtime(&t.path("src/file"), 1_600_000_000);

    for (prune, destination, algorithm) in [(false, "copied", "hash"), (true, "pruned", "sha256")] {
        write(&t.path(&format!("{destination}/file")), &corrupted);
        set_mtime(&t.path(&format!("{destination}/file")), 1_600_000_000);
        if prune {
            write(&t.path(&format!("{destination}/extra")), b"remove");
        }

        let source = t.s("src");
        let target = t.s(destination);
        let mut args = vec!["cp"];
        if prune {
            args.push("--prune");
        }
        args.extend(["--srcs-in", &source, "--into-existing", &target]);
        run_native_ok(&args);
        assert_eq!(read(&t.path(&format!("{destination}/file"))), corrupted);
        if prune {
            write(&t.path(&format!("{destination}/extra")), b"remove");
        }

        args.extend(["--compare", algorithm, "--if-exists=update"]);
        run_native_ok(&args);
        assert_eq!(read(&t.path(&format!("{destination}/file"))), expected);
        if prune {
            assert!(!t.path(&format!("{destination}/extra")).exists());
        }
    }
}

#[test]
fn size_comparison_skips_only_equal_sized_files_locally_and_over_ssh() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src"), b"new");
    set_mtime(&t.path("src"), 1_600_000_000);
    for endpoint in [None, Some("--to"), Some("--from")] {
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec!["cp", "--compare", "size"];
        if endpoint.is_some() {
            args.extend([
                "--rsh",
                rsh.to_str().unwrap(),
                "--no-tcp",
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
            ]);
        }
        if endpoint == Some("--from") {
            args.extend(["--from", "fake"]);
        }
        args.push(&src);
        if endpoint == Some("--to") {
            args.extend(["--to", "fake"]);
        }
        args.extend(["--as", &dst]);
        let run = || {
            let output = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(&args)
                .env("FAKE_REMOTE_HOME", t.path("."))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .run()
                .unwrap();
            assert_output_ok(&output);
        };
        write(&t.path("dst"), b"old");
        set_mtime(&t.path("dst"), 1_500_000_000);
        run();
        assert_eq!(read(&t.path("dst")), b"old");
        write(&t.path("dst"), b"longer");
        run();
        assert_eq!(read(&t.path("dst")), b"new");
    }
}

#[test]
fn checksum_repairs_silent_corruption() {
    let t = Tmp::new();
    let data = prng(5 * 1024 * 1024, 7);
    write(&t.path("src/f.bin"), &data);
    set_mtime(&t.path("src/f.bin"), 1_600_000_000);
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    // Corrupt one byte in the middle, keeping size and mtime.
    let mut bad = data.clone();
    bad[2_500_000] ^= 0xff;
    write(&t.path("dst/f.bin"), &bad);
    set_mtime(&t.path("dst/f.bin"), 1_600_000_000);

    let out = run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(transferred(&out), 0, "quick check should skip: {out}");
    assert!(
        read(&t.path("dst/f.bin")) == bad,
        "without -c the file must be left alone"
    );

    let out = run_ok(&["-ac", "-B1M", "--no-whole-file", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(transferred(&out), 1, "{out}");
    assert!(read(&t.path("dst/f.bin")) == data, "-c should repair");
    // The other four blocks are reused, not counted as an unchanged file.
    assert!(
        out.contains("(1.00 MiB, plus 4.00 MiB reused), 0 B unchanged (0 files)"),
        "only one block should be resent: {out}"
    );
    assert_same_tree(&t.path("src"), &t.path("dst"));
}

#[test]
fn hash_policy_independent_compare_and_payload_hashes_cross_transports() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let data = prng(5 * 1024 * 1024 + 13, 999);
    write(&t.path("src/source"), &data);
    for tcp in [false, true] {
        for path in ["ranges", "streaming"] {
            let destination = format!("destination-{tcp}-{path}");
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args([
                "cp",
                &t.s("src/source"),
                "--to",
                "127.0.0.1",
                "--as",
                &t.s(&destination),
                "--rsh",
                rsh.to_str().unwrap(),
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--performance-tuning",
                &format!("workers=2,copy-path={path}"),
                "--compare=xxh3-128",
                "--integrity-checking=transfer=sha256",
                "--tcp-ports",
                EPHEMERAL_TCP_PORTS,
                "--no-progress",
            ]);
            if !tcp {
                command.arg("--no-tcp");
            }
            let output = command.run().unwrap();
            assert_output_ok(&output);
            assert!(read(&t.path(&destination)) == data);
        }
    }
}

#[test]
fn hash_policy_independent_hashes_reuse_unchanged_blocks() {
    let t = Tmp::new();
    // Three default 4 MiB hash blocks; only the last block differs.
    let contents = prng(12 << 20, 1000);
    write(&t.path("src/source"), &contents);
    for (compare, transfer) in [("blake3", "sha256"), ("xxh3-128", "blake3")] {
        let results = t.s(&format!("results-{compare}-{transfer}.ndjson"));
        let mut previous = contents.clone();
        *previous.last_mut().unwrap() ^= 1;
        write(&t.path("destination"), &previous);
        let output = native_syq(&[
            "cp",
            "--if-exists=update",
            &t.s("src/source"),
            "--as",
            &t.s("destination"),
            "--transfer-strategy=aligned-block",
            "--performance-tuning=workers=1,copy-path=ranges",
            &format!("--compare={compare}"),
            &format!("--integrity-checking=transfer={transfer}"),
            "--results",
            &results,
        ]);
        assert_output_ok(&output);
        assert_eq!(read(&t.path("destination")), contents);
        let records = fs::read_to_string(results).unwrap();
        let summary: serde_json::Value =
            serde_json::from_str(records.lines().last().unwrap()).unwrap();
        assert_eq!(summary["bytes_transferred"], 4 << 20, "{summary}");
        assert_eq!(summary["bytes_unchanged"], 8 << 20, "{summary}");
    }
}

#[test]
fn hash_policy_expected_match_skips_copy_and_repairs_corruption() {
    let t = Tmp::new();
    write(&t.path("src/source"), b"abc");
    write(&t.path("destination"), b"abc");
    set_mtime(&t.path("src/source"), 1_700_000_000);
    set_mtime(&t.path("destination"), 1_700_000_000);
    fs::set_permissions(t.path("src/source"), fs::Permissions::from_mode(0o640)).unwrap();
    fs::set_permissions(t.path("destination"), fs::Permissions::from_mode(0o600)).unwrap();
    let inode = fs::metadata(t.path("destination")).unwrap().ino();
    let copy = |results: &str| {
        let output = native_syq(&[
            "cp",
            "--if-exists=update",
            "--mapping",
            &expected_mapping(
                &t,
                "source",
                "destination",
                Some("md5:900150983cd24fb0d6963f7d28e17f72"),
            ),
            "-C",
            &t.s("src"),
            "--into",
            &t.s(""),
            "--copy-metadata=permissions",
            "--results",
            &t.s(results),
        ]);
        assert_output_ok(&output);
        let records = fs::read_to_string(t.path(results)).unwrap();
        serde_json::from_str::<serde_json::Value>(records.lines().last().unwrap()).unwrap()
    };
    let summary = copy("match.jsonl");
    assert_eq!(summary["files_unchanged"], 1);
    assert_eq!(summary["bytes_transferred"], 0);
    let metadata = fs::metadata(t.path("destination")).unwrap();
    assert_eq!(metadata.ino(), inode, "matching destination was replaced");
    assert_eq!(metadata.mode() & 0o777, 0o640);
    // Equal size and mtime must not hide differing bytes.
    write(&t.path("destination"), b"bad");
    set_mtime(&t.path("destination"), 1_700_000_000);
    let summary = copy("repair.jsonl");
    assert_eq!(summary["bytes_transferred"], 3);
    assert_eq!(read(&t.path("destination")), b"abc");
    // --compare hash must still compare source contents even when the expectation
    // matches the destination and metadata agrees.
    write(&t.path("src/source"), b"bad");
    set_mtime(&t.path("src/source"), 1_700_000_000);
    let output = native_syq(&[
        "cp",
        "--if-exists=update",
        "--compare=hash",
        "--mapping",
        &expected_mapping(
            &t,
            "source",
            "destination",
            Some("md5:900150983cd24fb0d6963f7d28e17f72"),
        ),
        "-C",
        &t.s("src"),
        "--into",
        &t.s(""),
    ]);
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    assert_eq!(read(&t.path("destination")), b"abc");
}

#[cfg(all(debug_assertions, any(target_os = "linux", target_os = "macos")))]
#[test]
fn hash_policy_integrity_preserves_local_copy_and_expected_validation() {
    #[cfg(target_os = "macos")]
    if !macos_clone_support::available() {
        return;
    }
    let t = Tmp::new();
    let contents = prng(5 << 20, 993);
    write(&t.path("src/source"), &contents);
    let correct = format!("blake3:{}", blake3::hash(&contents).to_hex());
    let wrong = format!("blake3:{}", "0".repeat(64));
    for (name, expected, succeeds) in [
        ("plain", None, true),
        ("expected", Some(correct.as_str()), true),
        ("mismatch", Some(wrong.as_str()), false),
    ] {
        write(&t.path(name), b"previous contents");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--if-exists=update",
            "--mapping",
            &expected_mapping(&t, "source", name, expected),
            "-C",
            &t.s("src"),
            "--into",
            &t.s(""),
            "--integrity-checking=transfer=xxh3-128",
        ]);
        let output = command
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_FAIL_READ_RANGE", "1")
            .run()
            .unwrap();
        if succeeds {
            assert_output_ok(&output);
            assert_eq!(read(&t.path(name)), contents);
            let observed = tuning_observed(&output);
            assert_eq!(observed["local_whole_files"], 1);
            assert_eq!(observed["range_requests"], 0);
        } else {
            assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
            assert!(
                stderr_of(&output).contains("expected blake3 hash"),
                "{}",
                stderr_of(&output)
            );
            assert_eq!(read(&t.path(name)), b"previous contents");
        }
    }
}

#[test]
fn hash_policy_expected_mismatch_preserves_destination() {
    for size in [3, 5 * 1024 * 1024] {
        let t = Tmp::new();
        write(&t.path("src/source"), &vec![b'n'; size]);
        write(&t.path("destination"), b"previous contents");
        let output = native_syq(&[
            "cp",
            "--if-exists=update",
            "--mapping",
            &expected_mapping(
                &t,
                "source",
                "destination",
                Some("md5:00000000000000000000000000000000"),
            ),
            "-C",
            &t.s("src"),
            "--into",
            &t.s(""),
            "--results",
            &t.s("results.ndjson"),
        ]);
        assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
        assert!(
            stderr_of(&output).contains("expected"),
            "{}",
            stderr_of(&output)
        );
        assert_eq!(read(&t.path("destination")), b"previous contents");
        let results = fs::read_to_string(t.path("results.ndjson")).unwrap();
        assert_automation_stream(
            &automation_validator(),
            &results,
            "expected digest mismatch",
        );
        let failed: serde_json::Value = results
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|record| {
                record["type"] == "operation_result" && record["disposition"] == "failed"
            })
            .unwrap();
        assert_eq!(
            failed["expected_hash"],
            serde_json::json!({"algorithm": "md5", "value": "0".repeat(32)})
        );
    }
}

/// A good destination needs no source read. For a corrupt neighbor the
/// replacement must itself satisfy the expected hash before publication.
#[test]
fn local_expected_hashes_keep_repair_and_refuse_neighbours_independently() {
    let t = Tmp::new();
    let mut mapping = String::new();
    for (name, source, destination) in [
        ("kept", b"bad", b"abc"),
        ("repaired", b"abc", b"bad"),
        ("refused", b"xyz", b"bad"),
    ] {
        let src = t.path(&format!("src/{name}"));
        let dst = t.path(&format!("dst/{name}"));
        write(&src, source);
        write(&dst, destination);
        set_mtime(&src, 1_700_000_000);
        set_mtime(&dst, 1_700_000_000);
        let file = expected_mapping(&t, name, name, Some("md5:900150983cd24fb0d6963f7d28e17f72"));
        mapping.push_str(&fs::read_to_string(file).unwrap());
        mapping.push('\n');
    }
    write(&t.path("mapping"), mapping.as_bytes());
    let kept = fs::metadata(t.path("dst/kept")).unwrap().ino();
    let output = native_syq(&[
        "cp",
        "--if-exists=update",
        "--mapping",
        &t.s("mapping"),
        "-C",
        &t.s("src"),
        "--into",
        &t.s("dst"),
        "--performance-tuning=workers=1",
    ]);
    assert_eq!(output.status.code(), Some(23), "{output:?}");
    assert_eq!(fs::metadata(t.path("dst/kept")).unwrap().ino(), kept);
    assert_eq!(read(&t.path("dst/kept")), b"abc");
    assert_eq!(read(&t.path("dst/repaired")), b"abc");
    assert_eq!(read(&t.path("dst/refused")), b"bad");
}

/// Over a network, small files with expected hashes go in groups. They end
/// as they do one by one, which `copy-path=ranges` selects: published or kept
/// only with the expected contents, reported with the same records, and with
/// the destination untouched otherwise. An unchanged file is kept without
/// reading its source.
#[test]
fn grouped_expected_hashes_end_as_they_do_file_by_file() {
    let good = prng(70_000, 41);
    let mut other = good.clone();
    other[65_000] ^= 1;
    let hash = |contents: &[u8]| {
        let value = blake3::hash(contents).to_hex().to_string();
        serde_json::json!({"algorithm": "blake3", "value": value})
    };
    // Name, source, destination, same time, and expected contents.
    type Case<'a> = (&'a str, &'a [u8], Option<&'a [u8]>, bool, &'a [u8]);
    let files: [Case; 10] = [
        ("new", &good, None, false, &good),
        ("new-wrong", &good, None, false, &other),
        ("empty", b"", None, false, b""),
        ("changed", &good, Some(&other), false, &good),
        ("changed-wrong", &good, Some(&other), false, &other),
        ("same", &good, Some(&good), false, &good),
        ("same-wrong", &good, Some(&good), false, &other),
        ("unchanged", &good, Some(&good), true, &good),
        ("corrupted", &good, Some(&other), true, &good),
        ("unchanged-wrong", &good, Some(&good), true, &other),
    ];
    for push in [true, false] {
        let mut ends = Vec::new();
        for path in ["ranges", "auto"] {
            let t = Tmp::new();
            let mut mapping = String::new();
            for (name, source, destination, same_time, expected) in &files {
                write(&t.path(&format!("src/{name}")), source);
                set_mtime(&t.path(&format!("src/{name}")), 1_700_000_000);
                if let Some(contents) = destination {
                    let time = if *same_time {
                        1_700_000_000
                    } else {
                        1_600_000_000
                    };
                    write(&t.path(&format!("dst/{name}")), contents);
                    set_mtime(&t.path(&format!("dst/{name}")), time);
                }
                let mut entry: serde_json::Value =
                    serde_json::from_str(&entry_line(name, name, Some("file"))).unwrap();
                entry["expected_hash"] = hash(expected);
                mapping.push_str(&format!("{entry}\n"));
            }
            fs::create_dir_all(t.path("dst")).unwrap();
            // Only its attributes are needed.
            fs::set_permissions(t.path("src/unchanged"), fs::Permissions::from_mode(0o000))
                .unwrap();
            write(&t.path("mapping"), mapping.as_bytes());
            let rsh = fake_rsh(&t);
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args(["cp", "--no-progress", "--mapping", &t.s("mapping")]);
            command.arg(format!("--performance-tuning=workers=1,copy-path={path}"));
            command
                .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh"])
                .arg(&rsh);
            if !push {
                command.args(["--from", "fake"]);
            }
            command.args(["-C", &t.s("src")]);
            if push {
                command.args(["--to", "fake"]);
            }
            let output = command
                .args(["--into", &t.s("dst"), "--results", &t.s("results")])
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env("XDG_CACHE_HOME", t.path("cache"))
                .env("SYQ_DEBUG", "1")
                .run()
                .unwrap();
            let case = format!("push={push} copy-path={path}");
            assert_eq!(output.status.code(), Some(23), "{case}: {output:?}");
            for (name, source, destination, _, expected) in &files {
                let now = fs::read(t.path(&format!("dst/{name}"))).ok();
                let wanted = if source == expected {
                    Some(*source)
                } else {
                    *destination
                };
                assert!(now.as_deref() == wanted, "{case}: {name}");
            }
            // The per-file path keeps what it received of a file that failed.
            if path == "auto" {
                assert!(partial_files(&t.path("dst")).is_empty(), "{case}");
                assert!(
                    tuning_observed(&output)["small_batches"].as_u64() > Some(0),
                    "{case}"
                );
            }
            let results = fs::read_to_string(t.path("results")).unwrap();
            assert_automation_stream(&automation_validator(), &results, &case);
            let mut records: Vec<_> = results
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .filter(|record| record["type"] == "operation_result")
                .map(|record| {
                    let field = |name: &str| record[name].to_string();
                    ["dst", "disposition", "bytes", "class", "expected_hash"].map(field)
                })
                .collect();
            records.sort();
            let end: serde_json::Value =
                serde_json::from_str(results.lines().last().unwrap()).unwrap();
            let count = |name: &str| end[name].as_u64().unwrap();
            let counts = ["files_transferred", "files_unchanged", "errors"].map(count);
            assert_eq!(counts, [4, 2, 4], "{case}: {end}");
            ends.push((records, counts));
        }
        assert_eq!(ends[0], ends[1], "push={push}");
    }
}

/// Over a network, existing files with expected hashes are all compared in
/// groups: changed ones that together differ by more than one reply of the
/// source carries, and unchanged ones that `error-if-different` protects.
#[test]
fn existing_files_with_expected_hashes_are_all_patched_or_kept_in_groups() {
    // Enough that one worker's group holds more than a reply carries.
    let (count, size) = (1000, 16_000);
    for push in [true, false] {
        for changed in [true, false] {
            let case = format!("push={push} changed={changed}");
            let t = Tmp::new();
            let mut mapping = String::new();
            for n in 0..count {
                let (name, contents) = (format!("f{n:03}"), prng(size, n));
                write(&t.path(&format!("src/{name}")), &contents);
                let old = if changed {
                    prng(size, n + count)
                } else {
                    contents.clone()
                };
                write(&t.path(&format!("dst/{name}")), &old);
                set_mtime(&t.path(&format!("src/{name}")), 1_700_000_000);
                let time = if changed {
                    1_600_000_000
                } else {
                    1_700_000_000
                };
                set_mtime(&t.path(&format!("dst/{name}")), time);
                let mut entry: serde_json::Value =
                    serde_json::from_str(&entry_line(&name, &name, Some("file"))).unwrap();
                let value = blake3::hash(&contents).to_hex().to_string();
                entry["expected_hash"] = serde_json::json!({"algorithm": "blake3", "value": value});
                mapping.push_str(&format!("{entry}\n"));
            }
            write(&t.path("mapping"), mapping.as_bytes());
            let rsh = fake_rsh(&t);
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args(["cp", "--no-progress", "--mapping", &t.s("mapping")]);
            command
                .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh"])
                .arg(&rsh);
            if !changed {
                command.arg("--if-exists=error-if-different");
            }
            if !push {
                command.args(["--from", "fake"]);
            }
            command.args(["-C", &t.s("src")]);
            if push {
                command.args(["--to", "fake"]);
            }
            let output = command
                .args(["--into", &t.s("dst")])
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env("XDG_CACHE_HOME", t.path("cache"))
                .env("SYQ_DEBUG", "1")
                .run()
                .unwrap();
            assert_output_ok(&output);
            for n in 0..count {
                assert!(
                    read(&t.path(&format!("dst/f{n:03}"))) == prng(size, n),
                    "{case}"
                );
            }
            let observed = tuning_observed(&output);
            let grouped = if changed {
                "patched_files"
            } else {
                "kept_files"
            };
            assert_eq!(observed[grouped], count, "{case}: {observed}");
        }
    }
}

/// A source edited while the receiver keeps a file that has its expected hash
/// is noticed: the edited contents lack that hash, so the file fails.
#[cfg(debug_assertions)]
#[test]
fn grouped_expected_hashes_notice_a_source_edited_while_its_match_is_kept() {
    for push in [true, false] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"contents");
        write(&t.path("dst/file"), b"contents");
        set_mtime(&t.path("src/file"), 1_700_000_000);
        set_mtime(&t.path("dst/file"), 1_600_000_000);
        let mut entry: serde_json::Value =
            serde_json::from_str(&entry_line("file", "file", Some("file"))).unwrap();
        let value = blake3::hash(b"contents").to_hex().to_string();
        entry["expected_hash"] = serde_json::json!({"algorithm": "blake3", "value": value});
        write(&t.path("mapping"), format!("{entry}\n").as_bytes());
        let rsh = fake_rsh(&t);
        let (ready, continuation) = (t.path("compared"), t.path("continue"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args(["cp", "--no-progress", "--mapping", &t.s("mapping")]);
        command
            .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh"])
            .arg(&rsh);
        if !push {
            command.args(["--from", "fake"]);
        }
        command.args(["-C", &t.s("src")]);
        if push {
            command.args(["--to", "fake"]);
        }
        let mut child = command
            .args(["--into", &t.s("dst")])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_SMALL_COMPARED_READY_FILE", &ready)
            .env("SYQ_TEST_SMALL_COMPARED_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "small-file comparison");
        write(&t.path("src/file"), b"edited since");
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(23), "push={push}: {output:?}");
        assert_eq!(read(&t.path("dst/file")), b"contents", "push={push}");
    }
}

/// Such a file is copied again if its source has only got another time since.
/// Its directory takes that until then, whatever its own mode will be.
#[cfg(debug_assertions)]
#[test]
fn a_directory_stays_open_for_a_kept_file_that_is_checked_again() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"contents");
    write(&t.path("dst/dir/file"), b"contents");
    fs::create_dir(t.path("src/closed")).unwrap();
    fs::set_permissions(t.path("src/closed"), fs::Permissions::from_mode(0o500)).unwrap();
    set_mtime(&t.path("src/file"), 1_700_000_000);
    set_mtime(&t.path("dst/dir/file"), 1_600_000_000);
    let mut entry: serde_json::Value =
        serde_json::from_str(&entry_line("file", "dir/file", Some("file"))).unwrap();
    let value = blake3::hash(b"contents").to_hex().to_string();
    entry["expected_hash"] = serde_json::json!({"algorithm": "blake3", "value": value});
    let directory = entry_line("closed", "dir", Some("dir"));
    write(
        &t.path("mapping"),
        format!("{directory}\n{entry}\n").as_bytes(),
    );
    let (ready, continuation) = (t.path("compared"), t.path("continue"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    let mut child = command
        .args(["cp", "--no-progress", "--mapping", &t.s("mapping")])
        .arg("--copy-metadata=permissions,mtime")
        .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh"])
        .arg(fake_rsh(&t))
        .args(["-C", &t.s("src"), "--to", "fake", "--into", &t.s("dst")])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_METADATA_BEHIND_FILES", t.path("behind"))
        .env("SYQ_TEST_SMALL_COMPARED_READY_FILE", &ready)
        .env("SYQ_TEST_SMALL_COMPARED_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "small-file comparison");
    set_mtime(&t.path("src/file"), 1_700_000_001);
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    assert!(!t.path("behind").exists());
    let of = |path: &str| fs::metadata(t.path(path)).unwrap();
    assert_eq!(of("dst/dir").mode() & 0o777, 0o500);
    fs::set_permissions(t.path("dst/dir"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(of("dst/dir/file").mtime(), 1_700_000_001);
}

#[test]
fn hash_policy_expected_empty_file_is_checked_before_publication() {
    let t = Tmp::new();
    write(&t.path("src/empty"), b"");
    run_native_ok(&[
        "cp",
        "--mapping",
        &expected_mapping(
            &t,
            "empty",
            "good",
            Some("md5:d41d8cd98f00b204e9800998ecf8427e"),
        ),
        "-C",
        &t.s("src"),
        "--into",
        &t.s(""),
        "--compare",
        "xxh3-128",
        "--integrity-checking=transfer=blake3",
    ]);
    assert_eq!(read(&t.path("good")), b"");
    let output = native_syq(&[
        "cp",
        "--mapping",
        &expected_mapping(
            &t,
            "empty",
            "bad",
            Some("md5:00000000000000000000000000000000"),
        ),
        "-C",
        &t.s("src"),
        "--into",
        &t.s(""),
    ]);
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    assert!(
        !t.path("bad").exists(),
        "a mismatching empty file must not be published"
    );
}

#[test]
fn hash_policy_xxh3_compares_repairs_and_previews() {
    let t = Tmp::new();
    let contents = prng(5 * 1024 * 1024, 992);
    let mut bad = contents.clone();
    bad[1_234_567] ^= 1;
    write(&t.path("src/source"), &contents);
    write(&t.path("destination"), &bad);
    set_mtime(&t.path("src/source"), 1_600_000_000);
    set_mtime(&t.path("destination"), 1_600_000_000);
    // The default metadata comparison cannot detect this same-size, same-time edit.
    run_native_ok(&[
        "cp",
        "--if-exists=update",
        "--src",
        &t.s("src/source"),
        "--as",
        &t.s("destination"),
    ]);
    assert_eq!(read(&t.path("destination")), bad);
    run_native_ok(&[
        "cp",
        "--if-exists=update",
        "--src",
        &t.s("src/source"),
        "--as",
        &t.s("destination"),
        "--compare",
        "xxh3-128",
        "--integrity-checking=transfer=blake3",
    ]);
    assert_eq!(read(&t.path("destination")), contents);
    let preview = |name: &str, changed: bool| {
        let output = native_syq(&[
            "cp",
            "--if-exists=update",
            "--dry-run",
            "--src",
            &t.s("src/source"),
            "--as",
            &t.s("destination"),
            "--compare",
            "xxh3-128",
            "--results",
            &t.s(name),
        ]);
        assert_output_ok(&output);
        let records: Vec<serde_json::Value> = fs::read_to_string(t.path(name))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let terminal = records.last().unwrap();
        assert_eq!(terminal["type"], "result");
        assert_eq!(terminal["status"], "success");
        assert_eq!(terminal["files_transferred"], u64::from(changed));
        assert_eq!(terminal["files_unchanged"], u64::from(!changed));
        let traces: Vec<_> = records.iter().filter(|r| r["type"] == "trace").collect();
        assert_eq!(traces.len(), usize::from(changed), "{records:?}");
        if changed {
            assert_eq!(traces[0]["dst"]["value"], "");
            assert_eq!(traces[0]["reason"], "content_differs");
            assert_eq!(traces[0]["bytes"], contents.len());
        }
    };
    preview("matching.ndjson", false);
    write(&t.path("destination"), &bad);
    preview("different.ndjson", true);
    assert_eq!(read(&t.path("destination")), bad, "preview must not repair");
}

#[test]
fn checksum_repair_shrinks_longer_destination() {
    let t = Tmp::new();
    write(&t.path("src"), b"abc");
    write(&t.path("dst"), b"ABCDEFG");
    set_mtime(&t.path("dst"), 1_000_000_000);
    set_mtime(&t.path("src"), 1_000_000_000);
    run_ok(&["-ac", &t.s("src"), &t.s("dst")]);
    assert_eq!(read(&t.path("dst")), b"abc");
}

#[test]
fn quick_skipped_file_still_claims_destination() {
    let t = Tmp::new();
    write(&t.path("A/x"), b"aaa"); // A/x is a file
    write(&t.path("B/x/y"), b"yyy"); // B/x is a directory
                                     // Pre-populate dest/x identical to A/x so A/x is quick-skipped.
    write(&t.path("dest/x"), b"aaa");
    set_mtime(&t.path("A/x"), 1_000_000_000);
    set_mtime(&t.path("dest/x"), 1_000_000_000);
    let out = syq(&[
        "-a",
        &format!("{}/", t.s("A")),
        &format!("{}/", t.s("B")),
        &format!("{}/", t.s("dest")),
    ]);
    // The skipped file must still claim dest/x, so B's directory is rejected.
    assert!(
        !out.status.success(),
        "quick-skipped file must still block a colliding directory"
    );
}

/// Quick checks use the scan-time snapshot, even if the source changes while the
/// receiver is repairing destination metadata.
#[cfg(debug_assertions)]
#[test]
fn a_quick_check_uses_the_scan_time_snapshot_of_the_source() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    write(&t.path("source"), b"old");
    write(&t.path("remote-home/dest/source"), b"old");
    for path in ["source", "remote-home/dest/source"] {
        set_mtime(&t.path(path), 1_700_000_000);
    }
    fs::set_permissions(t.path("source"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(
        t.path("remote-home/dest/source"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args([
            "cp",
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--copy-metadata=permissions",
            "--no-progress",
        ])
        .arg(t.path("source"))
        .args(["--to", "fake.example", "--into", &t.s("remote-home/dest")])
        .args(["--results", &t.s("results.ndjson")])
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
        )
        .env("SYQ_TEST_QUICK_META_READY_FILE", &ready)
        .env("SYQ_TEST_QUICK_META_CONTINUE_FILE", &continuation)
        .env("SYQ_DEBUG", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.start().unwrap();
    wait_for_confinement_marker(&mut child, &ready, "quick metadata repair");
    write(&t.path("source"), b"new contents");
    set_mtime(&t.path("source"), 1_700_000_001);
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("remote-home/dest/source")), b"old");
    assert_eq!(
        fs::metadata(t.path("remote-home/dest/source"))
            .unwrap()
            .mode()
            & 0o7777,
        0o600
    );
    let records: Vec<serde_json::Value> = fs::read_to_string(t.path("results.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let terminal = records.last().unwrap();
    assert_eq!(terminal["files_unchanged"], 1);
    assert_eq!(terminal["bytes_unchanged"], 3);
    assert_eq!(terminal["files_transferred"], 0);
    assert_eq!(terminal["errors"], 0);
    assert!(!records
        .iter()
        .any(|record| record["type"] == "operation_result"));
}

#[test]
fn files_from_treats_hash_and_semicolon_entries_as_comments() {
    let t = Tmp::new();
    for f in ["ordinary", "#literal", ";literal"] {
        write(&t.path("src").join(f), f.as_bytes());
    }

    // A comment-looking name is still reachable through an explicit `./`.
    write(
        &t.path("list"),
        b"# ignored\n; ignored too\nordinary\n./#literal\n./;literal\n",
    );
    run_ok(&["-a", "--files-from", &t.s("list"), &t.s("src"), &t.s("dst")]);
    assert_eq!(
        listing(&t.path("dst")),
        ["#literal", ";literal", "ordinary"]
    );

    // rsync applies the same comment rule when entries are NUL-separated.
    write(
        &t.path("list0"),
        b"# ignored\0; ignored too\0ordinary\0./#literal\0./;literal\0",
    );
    run_ok(&[
        "-a",
        "--from0",
        "--files-from",
        &t.s("list0"),
        &t.s("src"),
        &t.s("dst0"),
    ]);
    assert_eq!(
        listing(&t.path("dst0")),
        ["#literal", ";literal", "ordinary"]
    );
}

// Repairing metadata on an unreadable destination file needs a Linux
// `O_PATH` handle; macOS cannot open the file at all and reports the error.
#[cfg(target_os = "linux")]
#[test]
fn quick_check_repairs_mode_without_destination_read_permission() {
    let t = Tmp::new();
    write(&t.path("src"), b"same contents");
    write(&t.path("dst"), b"same contents");
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o000)).unwrap();
    set_mtime(&t.path("src"), 1_600_000_000);
    set_mtime(&t.path("dst"), 1_600_000_000);

    let output = run_ok(&["-a", &t.s("src"), &t.s("dst")]);

    assert_eq!(transferred(&output), 0, "{output}");
    assert_eq!(fs::metadata(t.path("dst")).unwrap().mode() & 0o777, 0o600);
    assert_eq!(read(&t.path("dst")), b"same contents");
}

/// A planted hard link to a file outside the destination never sees a
/// metadata change: a content-identical file with another name is replaced
/// to take the source's mode and time, and the other name keeps the old
/// file as it was.
#[test]
fn checksum_identical_file_with_another_name_is_replaced_to_change_metadata() {
    let t = Tmp::new();
    let contents = vec![b'a'; 8 * 1024 * 1024];
    write(&t.path("src"), &contents);
    write(&t.path("dst"), &contents);
    fs::hard_link(t.path("dst"), t.path("alias")).unwrap();
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o644)).unwrap();
    set_mtime(&t.path("src"), 1_600_000_001);
    set_mtime(&t.path("dst"), 1_600_000_000);
    let before = fs::metadata(t.path("dst")).unwrap();

    let output = run_ok(&[
        "-ac",
        "--resource-limits",
        "bandwidth=1G",
        &t.s("src"),
        &t.s("dst"),
    ]);

    assert_eq!(transferred(&output), 1, "{output}");
    let after = fs::metadata(t.path("dst")).unwrap();
    assert_ne!(after.ino(), before.ino());
    assert_eq!(after.mode() & 0o777, 0o600);
    assert_eq!(after.mtime(), 1_600_000_001);
    assert_eq!(read(&t.path("dst")), contents);
    let alias = fs::metadata(t.path("alias")).unwrap();
    assert_eq!(
        (alias.ino(), alias.mode() & 0o777, alias.mtime()),
        (before.ino(), 0o644, 1_600_000_000)
    );
    assert!(partial_files(&t.0).is_empty());
}

pub(super) fn expected_mapping(
    t: &Tmp,
    source: &str,
    destination: &str,
    expected: Option<&str>,
) -> String {
    let mut entry = serde_json::json!({
        "src": {"encoding": "utf-8", "value": source},
        "dst": {"encoding": "utf-8", "value": destination}, "kind": "file"
    });
    if let Some(expected) = expected {
        let (algorithm, value) = expected.split_once(':').unwrap();
        entry["expected_hash"] = serde_json::json!({"algorithm": algorithm, "value": value});
    }
    let path = format!("{destination}.mapping");
    write(&t.path(&path), entry.to_string().as_bytes());
    t.s(&path)
}

#[test]
fn dry_run_hash_compares_contents_and_metadata_without_writing() {
    for route in [
        "local", "push-tcp", "push-ssh", "pull-tcp", "pull-ssh", "relay",
    ] {
        let t = Tmp::new();
        for (name, source, destination) in [
            ("same", b"same".as_slice(), Some(b"same".as_slice())),
            ("corrupt", b"aaaa", Some(b"bbbb".as_slice())),
            ("metadata", b"bytes", Some(b"bytes".as_slice())),
            ("missing", b"new", None),
            ("size", b"new", Some(b"old data".as_slice())),
            ("ignored", b"x", Some(b"z".as_slice())),
        ] {
            write(&t.path(&format!("src/{name}")), source);
            set_mtime(&t.path(&format!("src/{name}")), 1_700_000_000);
            if let Some(bytes) = destination {
                write(&t.path(&format!("dst/{name}")), bytes);
                set_mtime(&t.path(&format!("dst/{name}")), 1_700_000_000);
            }
        }
        fs::set_permissions(t.path("src/metadata"), fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(t.path("dst/metadata"), fs::Permissions::from_mode(0o600)).unwrap();
        set_mtime(&t.path("dst/metadata"), 1_700_000_001);
        let before = fs::metadata(t.path("dst/metadata")).unwrap();
        let rsh = fake_rsh(&t);
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--if-exists=update",
            "--dry-run",
            "--compare=hash",
            "--copy-metadata=permissions",
            "--ignore=ignored",
            "--performance-tuning=workers=2",
            "--rsh",
            rsh.to_str().unwrap(),
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--tcp-ports",
            EPHEMERAL_TCP_PORTS,
        ]);
        if route.ends_with("ssh") {
            command.arg("--no-tcp");
        }
        if route.starts_with("pull") || route == "relay" {
            command.args(["--from", "source@127.0.0.1"]);
        }
        command.args(["--srcs-in", &t.s("src")]);
        if route.starts_with("push") || route == "relay" {
            command.args(["--to", "destination@127.0.0.1"]);
        }
        if route == "relay" {
            command.args(["--coordinate-at", "local"]);
        }
        command.args([
            "--into",
            &t.s("dst"),
            "--results",
            &t.s("result.ndjson"),
            "-v",
        ]);
        let output = command.run().unwrap();
        assert_output_ok(&output);
        let text = fs::read_to_string(t.path("result.ndjson")).unwrap();
        assert_automation_stream(&automation_validator(), &text, route);
        let records: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let summary = records.last().unwrap();
        assert_eq!(summary["files_transferred"], 3, "{route}: {summary}");
        assert_eq!(summary["bytes_transferred"], 10, "{route}: {summary}");
        assert_eq!(summary["files_unchanged"], 2, "{route}: {summary}");
        assert_eq!(summary["bytes_unchanged"], 9, "{route}: {summary}");
        assert_eq!(summary["files_excluded"], 1, "{route}: {summary}");
        assert!(!records.iter().any(|r| r["type"] == "operation_result"));
        for (name, reason, bytes) in [
            ("corrupt", "content_differs", Some(4)),
            ("size", "content_differs", Some(3)),
            ("missing", "destination_missing", Some(3)),
            ("metadata", "metadata_differs", None),
        ] {
            let trace = records
                .iter()
                .find(|r| r["type"] == "trace" && r["dst"]["value"] == name)
                .unwrap();
            assert_eq!(trace["reason"], reason, "{route}: {trace}");
            assert_eq!(trace.get("bytes").and_then(|b| b.as_u64()), bytes);
        }
        assert!(!records.iter().any(|r| r["type"] == "trace"
            && ["same", "ignored"].contains(&r["dst"]["value"].as_str().unwrap_or(""))));
        assert_eq!(read(&t.path("dst/corrupt")), b"bbbb");
        assert_eq!(read(&t.path("dst/size")), b"old data");
        assert_eq!(read(&t.path("dst/ignored")), b"z");
        assert!(!t.path("dst/missing").exists());
        let after = fs::metadata(t.path("dst/metadata")).unwrap();
        assert_eq!(
            (after.ino(), after.mode(), after.mtime(), after.mtime_nsec()),
            (
                before.ino(),
                before.mode(),
                before.mtime(),
                before.mtime_nsec()
            )
        );
        assert!(partial_files(&t.0).is_empty());
    }
}

#[test]
fn dry_run_hash_mapping_reports_source_names_and_timestamp_only_changes() {
    let t = Tmp::new();
    write(&t.path("src/input"), b"abc");
    write(&t.path("output"), b"abc");
    set_mtime(&t.path("src/input"), 1_700_000_000);
    set_mtime(&t.path("output"), 1_700_000_001);
    for hash in [false, true] {
        let results = t.s(if hash { "hash.ndjson" } else { "quick.ndjson" });
        let mapping = expected_mapping(&t, "input", "output", None);
        let source = t.s("src");
        let destination = t.s("");
        let mut args = vec![
            "cp",
            "--copy-metadata=mtime",
            "--dry-run",
            "--mapping",
            &mapping,
            "-C",
            &source,
            "--into",
            &destination,
            "--results",
            &results,
        ];
        if hash {
            args.push("--compare=md5");
        }
        let output = native_syq(&args);
        assert_output_ok(&output);
        let records: Vec<serde_json::Value> = fs::read_to_string(results)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let trace = records
            .iter()
            .find(|r| r["type"] == "trace" && r["kind"] == "file")
            .unwrap();
        assert_eq!(trace["src"]["value"], "input");
        assert_eq!(trace["dst"]["value"], "output");
        assert_eq!(trace["reason"], "metadata_differs");
        assert_eq!(
            trace.get("bytes").and_then(|b| b.as_u64()),
            if hash { None } else { Some(3) }
        );
        assert_eq!(
            records.last().unwrap()["files_transferred"],
            if hash { 0 } else { 1 }
        );
        assert_eq!(
            records.last().unwrap()["files_unchanged"],
            if hash { 1 } else { 0 }
        );
        assert_eq!(
            fs::metadata(t.path("output")).unwrap().mtime(),
            1_700_000_001
        );
    }
}

#[test]
fn contents_corrupted_on_the_way_ahead_are_sent_again() {
    // The receiver rejects what came with the first request, here after a simulated
    // payload-check mismatch. Then the copy sends it again as usual.
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("source"), b"small copy payload");
    let marker = t.path("corrupted-once");
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            &t.s("source"),
            "--to",
            "host",
            "--as",
            &t.s("destination"),
        ])
        .args(["--rsh", rsh.to_str().unwrap()])
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--no-tcp", "--no-progress"])
        .args(["--integrity-checking", "transfer=blake3"])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_CORRUPT_PAYLOAD_ONCE", &marker)
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(marker.exists(), "the payload check never ran");
    assert_eq!(read(&t.path("destination")), b"small copy payload");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(report.contains("transferred 1 file "), "{report}");
    assert!(partial_files(t.0.as_path()).is_empty());
}

#[cfg(debug_assertions)]
#[test]
fn a_file_whose_data_is_corrupted_in_transit_fails_retryably() {
    // One received payload fails its check, as for data corrupted on the
    // way: on the small-file path, on the range path, and from a remote
    // sender. The file fails with a message saying to rerun the command,
    // and its record says it is retryable; the rerun copies it.
    let ranges = &["--performance-tuning=copy-path=ranges,request-size=1M"][..];
    // On btrfs a small file is cloned otherwise, and nothing is sent.
    let sent = &["--resource-limits=bandwidth=1G"][..];
    for (case, size, extra, remote) in [
        ("small files", 1 << 10, sent, false),
        ("ranges", 3 << 20, ranges, false),
        ("remote ranges", 3 << 20, ranges, true),
    ] {
        let t = Tmp::new();
        let contents = prng(size, 931);
        write(&t.path("src/file"), &contents);
        let marker = t.path("corrupted-once");
        let results = t.path("results.jsonl");
        let copy = |corrupt: bool| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command
                .args(["cp", "--srcs-in", &t.s("src")])
                .args(["--integrity-checking", "transfer=blake3", "--no-progress"])
                .args(extra);
            if remote {
                let rsh = fake_rsh(&t);
                command
                    .args(["--to", "host", "--into", &t.s("dst")])
                    .args(["--rsh", rsh.to_str().unwrap()])
                    .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "--no-tcp"])
                    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                    .env("FAKE_RSH_LOG", t.path("rsh.log"))
                    .env("XDG_CONFIG_HOME", t.path("config"))
                    .env("XDG_CACHE_HOME", t.path("cache"));
            } else {
                command.args(["--into", &t.s("dst")]);
            }
            if corrupt {
                command
                    .args(["--results", &t.s("results.jsonl")])
                    .env("SYQ_TEST_CORRUPT_PAYLOAD_ONCE", &marker);
            }
            command.run().unwrap()
        };

        let out = copy(true);
        assert!(marker.exists(), "{case}: the payload check never ran");
        assert_eq!(out.status.code(), Some(23), "{case}: {out:?}");
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains("syq: file: data corrupted in transit; rerun the command to retry"),
            "{case}: {stderr}"
        );
        let content = fs::read_to_string(&results).unwrap();
        assert_automation_stream(&automation_validator(), &content, case);
        let records: Vec<serde_json::Value> = content
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let failed: Vec<_> = records
            .iter()
            .filter(|record| {
                record["type"] == "operation_result" && record["disposition"] == "failed"
            })
            .collect();
        assert_eq!(failed.len(), 1, "{case}: {records:?}");
        assert_eq!(failed[0]["dst"]["value"], "file", "{case}");
        assert_eq!(failed[0]["retryable"], "yes", "{case}");
        assert_eq!(failed[0]["class"], "integrity", "{case}");
        assert_eq!(
            failed[0]["message"], "data corrupted in transit; rerun the command to retry",
            "{case}"
        );
        assert!(failed[0].get("os_kind").is_none(), "{case}");
        let errors: Vec<_> = records
            .iter()
            .filter(|record| record["type"] == "error")
            .collect();
        assert_eq!(errors.len(), 1, "{case}: {records:?}");
        assert_eq!(errors[0]["class"], "integrity", "{case}");
        assert_eq!(records.last().unwrap()["status"], "partial", "{case}");

        assert_output_ok(&copy(false));
        assert_eq!(read(&t.path("dst/file")), contents, "{case}");
    }
}

/// Equal-size, equal-time files: `same{n}` already matches its source and
/// `bad{n}` differs by one byte. Returns the inodes of the `same` files.
fn equal_metadata_tree(t: &Tmp, count: u64) -> Vec<u64> {
    let mut inodes = Vec::new();
    for n in 0..count {
        let same = prng(64 << 10, 900 + n);
        write(&t.path(&format!("src/same{n}")), &same);
        write(&t.path(&format!("dst/same{n}")), &same);
        let mut bad = prng(64 << 10, 950 + n);
        write(&t.path(&format!("src/bad{n}")), &bad);
        bad[n as usize] ^= 1;
        write(&t.path(&format!("dst/bad{n}")), &bad);
        for name in [format!("same{n}"), format!("bad{n}")] {
            set_mtime(&t.path(&format!("src/{name}")), 1_600_000_000);
            set_mtime(&t.path(&format!("dst/{name}")), 1_600_000_000);
        }
        inodes.push(fs::metadata(t.path(&format!("dst/same{n}"))).unwrap().ino());
    }
    inodes
}

fn copy_tree(t: &Tmp, remote: bool, flags: &str, extra: &[&str]) -> Output {
    copy_tree_command(t, remote, flags, extra).run().unwrap()
}

fn copy_tree_command(t: &Tmp, remote: bool, flags: &str, extra: &[&str]) -> Command {
    let source = t.s("src/");
    let destination = if remote {
        format!("fake:{}", t.s("dst/"))
    } else {
        t.s("dst/")
    };
    let mut args = vec![flags];
    args.extend(extra);
    args.extend([source.as_str(), destination.as_str()]);
    let mut command = if remote {
        let rsh = fake_rsh(t);
        let mut command = remote_syq_command(t, &rsh, &args);
        command.args([
            "--rsync-path",
            env!("CARGO_BIN_EXE_syq"),
            "--syq-no-bootstrap",
        ]);
        command
    } else {
        let mut command = compat_command();
        command.args(&args).arg("--no-progress");
        command
    };
    command.env("SYQ_DEBUG", "1");
    command
}

#[test]
fn hash_keeps_matching_files_and_rewrites_only_those_that_differ() {
    // All compare small files in groups.
    for (remote, extra) in [(false, &[][..]), (false, &["--no-W"]), (true, &[])] {
        let t = Tmp::new();
        let inodes = equal_metadata_tree(&t, 4);
        let out = copy_tree(&t, remote, "-ac", extra);
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        let case = format!("remote={remote} {extra:?}");
        for (n, inode) in inodes.iter().enumerate() {
            let now = fs::metadata(t.path(&format!("dst/same{n}"))).unwrap().ino();
            assert_eq!(now, *inode, "{case} same{n}");
        }
        let observed = tuning_observed(&out);
        assert_eq!(observed["compared_files"], 8, "{case}");
        assert_eq!(observed["kept_files"], 4, "{case}");
        assert_eq!(observed["range_requests"], 0, "{case}");
    }
}

/// On the same machine a group only finds the files to keep. Whatever else
/// becomes of a file is as if it had been compared on its own.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn small_local_files_fare_in_groups_as_they_do_alone() {
    let copy = |alone: bool, extra: &[&str]| {
        let t = Tmp::new();
        let both = |name: &str, source: &[u8], destination: &[u8], mode: u32| {
            for (side, data, mode, time) in [
                ("src", source, 0o644, 1_600_000_000),
                ("dst", destination, mode, 1_500_000_000),
            ] {
                let path = t.path(&format!("{side}/{name}"));
                write(&path, data);
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                set_mtime(&path, time);
            }
        };
        let limit = 64 << 10;
        both("same", &prng(limit, 1), &prng(limit, 1), 0o600);
        both("larger", &prng(limit + 1, 2), &prng(limit + 1, 2), 0o600);
        both("differs", &prng(3000, 3), &prng(3000, 4), 0o600);
        both("empty", b"", b"", 0o600);
        both("linked", b"linked", b"linked", 0o600);
        fs::hard_link(t.path("dst/linked"), t.path("other-name")).unwrap();
        both("unreadable", b"the same", b"the same", 0);
        both("unreadable-differs", b"one", b"two", 0);
        both("no-source", b"the same", b"the same", 0o600);
        let no_source = t.path("src/no-source");
        fs::set_permissions(&no_source, fs::Permissions::from_mode(0o000)).unwrap();

        let inode = |name: &str| fs::metadata(t.path(&format!("dst/{name}"))).unwrap().ino();
        let names = ["same", "larger", "differs", "empty", "linked"];
        let before = names.map(inode);
        let mut command = copy_tree_command(&t, false, "-rtc", extra);
        command.args(["-p", "-v"]);
        if alone {
            command.env("SYQ_TEST_PER_FILE_COMPARISON", "1");
        }
        let out = command.run().unwrap();
        let observed = tuning_observed(&out);
        let kept: Vec<_> = std::iter::zip(names, before)
            .filter(|&(name, before)| inode(name) == before)
            .map(|(name, _)| name)
            .collect();
        let files = names.map(|name| {
            let path = t.path(&format!("dst/{name}"));
            let metadata = fs::metadata(&path).unwrap();
            assert_eq!(read(&path), read(&t.path(&format!("src/{name}"))), "{name}");
            (metadata.mode(), metadata.mtime())
        });
        assert_eq!(read(&t.path("other-name")), b"linked");
        assert!(partial_files(&t.path("dst")).is_empty());
        let mut messages: Vec<_> = stderr_of(&out)
            .lines()
            .filter(|line| line.contains("readable") || line.contains("no-source"))
            .map(str::to_owned)
            .collect();
        messages.sort();
        let mut listed: Vec<_> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|line| names.contains(line))
            .map(str::to_owned)
            .collect();
        listed.sort();
        // All but the larger one, and the one with another name, which is
        // replaced whatever it holds.
        let grouped = if alone { 0 } else { 6 };
        assert_eq!(observed["compared_files"], grouped, "{observed}");
        assert_eq!(observed["small_batches"], 0, "{observed}");
        (
            out.status.code(),
            observed["local_whole_files"].clone(),
            (kept, files, messages, listed),
        )
    };
    for extra in [&[][..], &["--inplace"], &["-H"]] {
        let grouped = copy(false, extra);
        assert_eq!(grouped, copy(true, extra), "{extra:?}");
        let (kept, ..) = &grouped.2;
        assert!(kept.starts_with(&["same", "larger"]), "{kept:?}");
    }
}

/// A file that changes between its comparison and its being kept is compared
/// again.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_small_local_file_written_after_its_comparison_is_copied() {
    for side in ["src", "dst"] {
        let t = Tmp::new();
        for n in 0..3 {
            for side in ["src", "dst"] {
                write(&t.path(&format!("{side}/file{n}")), &prng(5000, n));
            }
            set_mtime(&t.path(&format!("dst/file{n}")), 1);
        }
        let (ready, go_on) = (t.path("hashed"), t.path("continue"));
        let mut child = copy_tree_command(&t, false, "-ac", &["--performance-tuning=workers=1"])
            .env("SYQ_TEST_SMALL_HASHED_READY_FILE", &ready)
            .env("SYQ_TEST_SMALL_HASHED_CONTINUE_FILE", &go_on)
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "the comparison");
        write(&t.path(&format!("{side}/file1")), &prng(5000, 10));
        release_confinement_barrier(&go_on);
        assert!(child.wait().unwrap().success(), "{side}");
        assert_same_tree(&t.path("src"), &t.path("dst"));
    }
}

/// The source of a small local file is looked at again once the receiver has
/// kept the file. One that was written until then is copied, and a move leaves
/// it where it is and says so.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_small_local_source_written_while_its_match_is_kept_is_copied() {
    for verb in ["cp", "mv"] {
        let t = Tmp::new();
        for name in ["file", "other"] {
            for (side, time) in [("src", 1_600_000_000), ("dst", 1_500_000_000)] {
                write(&t.path(&format!("{side}/{name}")), b"the same");
                set_mtime(&t.path(&format!("{side}/{name}")), time);
            }
        }
        let (ready, go_on) = (t.path("compared"), t.path("continue"));
        // Both directories exist, so a move copies the files.
        let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([verb, "--no-progress", "--compare", "hash"])
            .args([&t.s("src"), "--as", &t.s("dst")])
            .env("SYQ_TEST_SMALL_COMPARED_READY_FILE", &ready)
            .env("SYQ_TEST_SMALL_COMPARED_CONTINUE_FILE", &go_on)
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "a comparison that matched");
        for name in ["file", "other"] {
            write(&t.path(&format!("src/{name}")), b"written since");
        }
        release_confinement_barrier(&go_on);
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{verb}: {out:?}");
        for name in ["file", "other"] {
            for side in ["src", "dst"] {
                let contents = read(&t.path(&format!("{side}/{name}")));
                assert_eq!(contents, b"written since", "{verb}: {side}/{name}");
            }
        }
        let kept = stderr_of(&out).contains("syq mv: kept 2 entries added, changed,");
        assert_eq!(kept, verb == "mv", "{out:?}");
    }
}

/// Compare `src/changes` and `src/stays`, which have the contents of the files
/// they would replace, in a group. Call `change` once the group has read both,
/// and again while `stays` is being kept.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn compare_group_while(t: &Tmp, args: &[&str], change: impl Fn(&str)) {
    for (side, time) in [("src", 1_600_000_000), ("dst", 1_500_000_000)] {
        for name in ["changes", "stays"] {
            write(&t.path(&format!("{side}/{name}")), b"unchanged");
            set_mtime(&t.path(&format!("{side}/{name}")), time);
        }
    }
    let barriers = ["SOURCE_RECHECK", "SMALL_COMPARED"];
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(["cp", "--no-progress", "--compare", "hash"])
        .arg("--performance-tuning=workers=1")
        .args(args)
        .args(["--into", &t.s("dst")]);
    for barrier in barriers {
        for (end, file) in [("READY", "ready"), ("CONTINUE", "continue")] {
            command.env(
                format!("SYQ_TEST_{barrier}_{end}_FILE"),
                t.path(&format!("{barrier}-{file}")),
            );
        }
    }
    let mut child = command.stderr(Stdio::piped()).start().unwrap();
    for barrier in barriers {
        let ready = t.path(&format!("{barrier}-ready"));
        wait_for_confinement_marker(&mut child, &ready, barrier);
        change(barrier);
        release_confinement_barrier(&t.path(&format!("{barrier}-continue")));
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
}

/// A small local source that changes while its group is compared, and again
/// before the group is through, takes one more attempt, not two. One that has
/// another size is copied as well.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_small_local_source_that_keeps_changing_wastes_no_attempt() {
    for contents in [&b"rewritten"[..], b"written longer"] {
        let t = Tmp::new();
        let args = ["--srcs-in", &t.s("src"), "--results", &t.s("results")];
        compare_group_while(&t, &args, |barrier| {
            let time = 1_600_000_001 + i64::from(barrier == "SMALL_COMPARED");
            write(&t.path("src/changes"), contents);
            set_mtime(&t.path("src/changes"), time);
        });
        assert_eq!(read(&t.path("dst/changes")), contents);
        let results = fs::read_to_string(t.path("results")).unwrap();
        let attempts: Vec<_> = results
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|record| record["type"] == "operation_result")
            .map(|record| record["attempts"].as_u64().unwrap())
            .collect();
        let resized = contents.len() != b"unchanged".len();
        assert_eq!(attempts, [if resized { 3 } else { 2 }], "{results}");
    }
}

/// A group that finds another file at a source's name leaves it to a comparison
/// and copy of its own. They read the new file, though it has the old one's size
/// and time by then, and never the old one the group had open.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_small_local_source_replaced_after_its_group_read_it_is_copied() {
    let t = Tmp::new();
    // With a limit the copy reads the source, and is not left to the kernel.
    let limit = "--resource-limits=bandwidth=1G";
    compare_group_while(&t, &["--srcs-in", &t.s("src"), limit], |barrier| {
        let mut time = 1_600_000_000;
        if barrier == "SOURCE_RECHECK" {
            write(&t.path("new"), b"the other");
            fs::rename(t.path("new"), t.path("src/changes")).unwrap();
            time += 1;
        }
        set_mtime(&t.path("src/changes"), time);
    });
    assert_eq!(read(&t.path("dst/changes")), b"the other");
}

/// A source that goes to more places than one group takes is replaced between
/// two groups. The second one compares the file that has the name by then.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_small_local_source_replaced_between_its_groups_is_copied() {
    let t = Tmp::new();
    let mut pairs = String::new();
    for i in 0..17 {
        write(&t.path(&format!("dst/{i}")), b"unchanged");
        set_mtime(&t.path(&format!("dst/{i}")), 1_500_000_000);
        pairs += &entry_line("changes", &i.to_string(), None);
    }
    write(&t.path("pairs"), pairs.as_bytes());
    let args = ["-C", &t.s("src"), "--mapping", &t.s("pairs")];
    compare_group_while(&t, &args, |barrier| {
        if barrier == "SOURCE_RECHECK" {
            write(&t.path("new"), b"the other");
            set_mtime(&t.path("new"), 1_600_000_000);
            fs::rename(t.path("new"), t.path("src/changes")).unwrap();
        }
    });
    let copied = (0..17).filter(|i| read(&t.path(&format!("dst/{i}"))) == b"the other");
    assert_eq!(copied.count(), 1);
}

/// The second look at the sources of kept files fails for all if one that was
/// named by itself is gone. Then each is looked at on its own, and the other
/// names of a file are still linked to it.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_vanished_source_does_not_cost_its_neighbours_their_hard_links() {
    let t = Tmp::new();
    for (side, time) in [("src", 1_600_000_000), ("dst", 1_500_000_000)] {
        for name in ["a", "b", "vanishes"] {
            write(&t.path(&format!("{side}/{name}")), b"the same");
            set_mtime(&t.path(&format!("{side}/{name}")), time);
        }
    }
    fs::remove_file(t.path("src/b")).unwrap();
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    let (ready, go_on) = (t.path("compared"), t.path("continue"));
    let mut child = compat_command()
        .args(["-acH", "--performance-tuning=workers=1", "--no-progress"])
        .args(["a", "b", "vanishes"].map(|name| t.path("src").join(name)))
        .arg(t.path("dst"))
        .env("SYQ_TEST_SMALL_COMPARED_READY_FILE", &ready)
        .env("SYQ_TEST_SMALL_COMPARED_CONTINUE_FILE", &go_on)
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "a comparison that matched");
    fs::remove_file(t.path("src/vanishes")).unwrap();
    release_confinement_barrier(&go_on);
    let out = child.wait_with_output().unwrap();
    let errors = stderr_of(&out);
    let of = |name: &str| fs::metadata(t.path(&format!("dst/{name}"))).unwrap();
    assert_eq!(of("a").ino(), of("b").ino(), "{errors}");
    assert_eq!(of("a").mtime(), 1_600_000_000);
    assert!(!out.status.success());
    let failed = errors.lines().filter(|line| line.contains("vanish"));
    assert_eq!(failed.count(), 1, "{errors}");
    assert!(!errors.contains("hardlink"), "{errors}");
}

/// Between two network mounts a group would wait for one side after the other.
/// With `--existing`, nothing tells what the destination is on.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn small_files_between_two_network_mounts_are_compared_alone() {
    let grouped = |options: &[&str], mounts: &[&str]| {
        let t = Tmp::new();
        equal_metadata_tree(&t, 2);
        let mut command = copy_tree_command(&t, false, "-ac", options);
        command.envs(mounts.iter().map(|mount| (mount, "1")));
        let out = command.run().unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        match tuning_observed(&out)["compared_files"].as_u64() {
            Some(0) => false,
            Some(4) => true,
            other => panic!("{options:?} {mounts:?}: {other:?}"),
        }
    };
    let (source, destination) = ("SYQ_TEST_NETWORK_SOURCE", "SYQ_TEST_NETWORK_FILESYSTEM");
    for options in [&[][..], &["--existing"], &["--inplace"]] {
        assert!(!grouped(options, &[source, destination]), "{options:?}");
        assert_eq!(grouped(options, &[source]), options != ["--existing"]);
        // Nothing tells which tmpfs or overlayfs this is, as with some mounts.
        let unknown = [libc::TMPFS_MAGIC as u32, libc::OVERLAYFS_SUPER_MAGIC as u32];
        if !unknown.contains(&file_system_magic(&Tmp::new().0)) {
            assert!(grouped(options, &[destination]), "{options:?}");
        }
    }
}

/// Only what was found to differ is replaced without another look.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_small_local_match_that_cannot_be_opened_again_is_not_replaced() {
    let t = Tmp::new();
    for side in ["src", "dst"] {
        write(&t.path(&format!("{side}/file")), b"the same");
    }
    let file = t.path("dst/file");
    set_mtime(&file, 1);
    let (ready, go_on) = (t.path("hashed"), t.path("continue"));
    let mut child = copy_tree_command(&t, false, "-ac", &[])
        .env("SYQ_TEST_SMALL_HASHED_READY_FILE", &ready)
        .env("SYQ_TEST_SMALL_HASHED_CONTINUE_FILE", &go_on)
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "the comparison");
    let inode = fs::metadata(&file).unwrap().ino();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
    // Whoever may read everything keeps the file.
    let readable = File::open(&file).is_ok();
    release_confinement_barrier(&go_on);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.success(), readable, "{out:?}");
    let now = fs::metadata(&file).unwrap();
    assert_eq!(now.ino(), inode);
    assert_eq!(now.mode() & 0o777 == 0, !readable);
    if !readable {
        let errors = stderr_of(&out);
        assert!(
            errors.contains("file: hash retained equality window: "),
            "{errors}"
        );
    }
}

#[test]
fn hash_or_copy_compares_where_the_transfer_strategy_compares() {
    for (remote, extra) in [(false, &[][..]), (true, &[]), (false, &["--no-W"])] {
        let t = Tmp::new();
        let inodes = equal_metadata_tree(&t, 1);
        let out = copy_tree(&t, remote, "-aI", extra);
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        // By default, remote copies compare a file whose size is unchanged
        // and keep it when it matches, and local copies copy it. Choosing
        // block reuse locally compares it too.
        let compares = remote || !extra.is_empty();
        let kept = fs::metadata(t.path("dst/same0")).unwrap().ino() == inodes[0];
        assert_eq!(kept, compares, "remote={remote} {extra:?}");
        let observed = tuning_observed(&out);
        assert_eq!(observed["compared_files"], if compares { 2 } else { 0 });
    }
    // An explicit content check wins: identical files are never rewritten.
    let t = Tmp::new();
    let inodes = equal_metadata_tree(&t, 1);
    let out = copy_tree(&t, false, "-acI", &[]);
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    assert_eq!(fs::metadata(t.path("dst/same0")).unwrap().ino(), inodes[0]);
}

#[test]
fn native_hash_or_copy_repairs_and_conflicts_with_hash() {
    let t = Tmp::new();
    equal_metadata_tree(&t, 1);
    let (source, destination) = (t.s("src"), t.s("dst"));
    run_native_ok(&[
        "cp",
        "--hash-or-copy",
        "--srcs-in",
        &source,
        "--into-existing",
        &destination,
    ]);
    for name in ["same0", "bad0"] {
        assert_eq!(
            read(&t.path(&format!("dst/{name}"))),
            read(&t.path(&format!("src/{name}"))),
            "{name}"
        );
    }
    let out = native_syq(&[
        "cp",
        "--compare=hash",
        "--hash-or-copy",
        "--srcs-in",
        &source,
        "--into-existing",
        &destination,
    ]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn hash_or_copy_dry_run_lists_what_the_copy_would_write() {
    for remote in [false, true] {
        let t = Tmp::new();
        equal_metadata_tree(&t, 1);
        let out = copy_tree(&t, remote, "-aI", &["--dry-run", "-v"]);
        assert_output_ok(&out);
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(shown.contains("bad0"), "remote={remote}: {shown}");
        // A remote copy would compare the matching file and keep it.
        assert_eq!(shown.contains("same0"), !remote, "remote={remote}: {shown}");
    }
}

/// Hard-linked source names with new contents, over hard-linked destination
/// names of the same size and modification time that hold other contents.
fn stale_linked_pair(t: &Tmp) {
    write(&t.path("src/a"), b"new contents");
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    write(&t.path("dst/a"), b"bad contents");
    fs::hard_link(t.path("dst/a"), t.path("dst/b")).unwrap();
    set_mtime(&t.path("src/a"), 1_600_000_000);
    set_mtime(&t.path("dst/a"), 1_600_000_000);
}

fn assert_linked_pair(t: &Tmp, contents: &[u8]) {
    for name in ["a", "b"] {
        assert_eq!(read(&t.path(&format!("dst/{name}"))), contents, "{name}");
    }
    assert_eq!(
        fs::metadata(t.path("dst/a")).unwrap().ino(),
        fs::metadata(t.path("dst/b")).unwrap().ino()
    );
}

#[test]
fn hash_or_copy_repairs_hard_links_whose_size_and_time_match() {
    for remote in [false, true] {
        let t = Tmp::new();
        stale_linked_pair(&t);
        let out = copy_tree(&t, remote, "-naHIv", &[]);
        assert_output_ok(&out);
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // The preview links the second name to a rewritten first one.
        assert!(shown.contains("link "), "remote={remote}: {shown}");
        assert_linked_pair(&t, b"bad contents");
        let out = copy_tree(&t, remote, "-aHI", &[]);
        assert_output_ok(&out);
        assert_linked_pair(&t, b"new contents");
    }
    let t = Tmp::new();
    stale_linked_pair(&t);
    let (source, destination) = (t.s("src"), t.s("dst"));
    let native = |extra: &[&str]| {
        let mut args = vec![
            "cp",
            "--hash-or-copy",
            "--copy-metadata=hardlinks,mtime",
            "--srcs-in",
            &source,
            "--into-existing",
            &destination,
        ];
        args.extend(extra);
        run_native_ok(&args);
    };
    let results = t.s("preview.ndjson");
    native(&["--dry-run", "--results", &results]);
    let terminal: serde_json::Value = serde_json::from_str(
        fs::read_to_string(&results)
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(terminal["files_transferred"], 2, "{terminal}");
    assert_eq!(terminal["files_unchanged"], 0, "{terminal}");
    assert_linked_pair(&t, b"bad contents");
    native(&[]);
    assert_linked_pair(&t, b"new contents");
}

#[test]
fn hash_keeps_hard_linked_destinations_that_already_match() {
    for native in [false, true] {
        let t = Tmp::new();
        let contents = prng(64 << 10, 990);
        write(&t.path("src/a"), &contents);
        write(&t.path("src/b"), &contents);
        write(&t.path("dst/a"), &contents);
        fs::hard_link(t.path("dst/a"), t.path("dst/b")).unwrap();
        // Matching times leave no metadata to change: a file with another
        // name would be replaced to change it
        // (`hash_replaces_a_matching_empty_destination_with_another_name`).
        for name in ["src/a", "src/b", "dst/a"] {
            set_mtime(&t.path(name), 1_700_000_000);
        }
        let inode = fs::metadata(t.path("dst/a")).unwrap().ino();
        if native {
            run_native_ok(&[
                "cp",
                "--compare=hash",
                "--performance-tuning",
                "workers=1",
                "--srcs-in",
                &t.s("src"),
                "--into-existing",
                &t.s("dst"),
            ]);
        } else {
            let out = compat_command()
                .args([
                    "-ac",
                    "--no-progress",
                    "--performance-tuning",
                    "workers=1",
                    &t.s("src/"),
                    &t.s("dst/"),
                ])
                .run()
                .unwrap();
            assert_output_ok(&out);
        }
        for name in ["a", "b"] {
            let path = t.path(&format!("dst/{name}"));
            assert_eq!(read(&path), contents, "native={native} {name}");
            assert_eq!(
                fs::metadata(&path).unwrap().ino(),
                inode,
                "native={native} {name}"
            );
        }
    }
}

#[test]
fn hash_replaces_a_matching_empty_destination_with_another_name() {
    // The contents match, but the times differ, and the file has another
    // name: syq changes no such file's metadata in place, so the name the
    // copy updates gets a new file, and the other name keeps the old one.
    for (native, remote, extra) in [
        (false, false, &[][..]),
        (false, false, &["--no-W"]),
        (false, true, &[]),
        (true, false, &[]),
    ] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"");
        write(&t.path("dst/a"), b"");
        fs::hard_link(t.path("dst/a"), t.path("dst/alias")).unwrap();
        set_mtime(&t.path("src/a"), 1_600_000_000);
        set_mtime(&t.path("dst/a"), 1_500_000_000);
        let inode = fs::metadata(t.path("dst/a")).unwrap().ino();
        if native {
            run_native_ok(&[
                "cp",
                "--compare=hash",
                "--copy-metadata=mtime",
                "--srcs-in",
                &t.s("src"),
                "--into-existing",
                &t.s("dst"),
            ]);
        } else {
            let out = copy_tree(&t, remote, "-ac", extra);
            assert_output_ok(&out);
            assert_eq!(
                tuning_observed(&out)["kept_files"],
                0,
                "remote={remote} {extra:?}"
            );
        }
        let case = format!("native={native} remote={remote} {extra:?}");
        let updated = fs::metadata(t.path("dst/a")).unwrap();
        assert_ne!(updated.ino(), inode, "{case}");
        assert_eq!(updated.mtime(), 1_600_000_000, "{case}");
        let alias = fs::metadata(t.path("dst/alias")).unwrap();
        assert_eq!(
            (alias.ino(), alias.mtime()),
            (inode, 1_500_000_000),
            "{case}"
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn hash_reports_a_matching_file_it_cannot_keep_without_rewriting_it() {
    // Locally, block reuse keeps the comparison grouped, as remotely.
    for remote in [false, true] {
        let t = Tmp::new();
        let inodes = equal_metadata_tree(&t, 1);
        let before = read(&t.path("dst/same0"));
        let extra: &[&str] = if remote { &[] } else { &["--no-W"] };
        let out = copy_tree_command(&t, remote, "-ac", extra)
            .env("SYQ_TEST_FAIL_SETMETA", "/same0")
            .run()
            .unwrap();
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(23), "remote={remote}: {stderr}");
        assert!(
            stderr.contains("same0") && stderr.contains("injected"),
            "remote={remote}: {stderr}"
        );
        // The file is left as it was, not rewritten, and the others copy.
        assert_eq!(
            fs::metadata(t.path("dst/same0")).unwrap().ino(),
            inodes[0],
            "remote={remote}"
        );
        assert_eq!(read(&t.path("dst/same0")), before);
        assert_eq!(read(&t.path("dst/bad0")), read(&t.path("src/bad0")));
        assert!(partial_files(&t.path("dst")).is_empty());
    }
}
