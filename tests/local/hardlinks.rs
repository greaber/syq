use super::*;

fn identity(path: &Path) -> (u64, u64) {
    let metadata = fs::symlink_metadata(path).unwrap();
    (metadata.dev(), metadata.ino())
}

fn linked_tree(t: &Tmp, bytes: &[u8]) {
    write(&t.path("src/a"), bytes);
    fs::create_dir_all(t.path("src/nested")).unwrap();
    fs::hard_link(t.path("src/a"), t.path("src/nested/b")).unwrap();
    fs::hard_link(t.path("src/a"), t.path("outside")).unwrap();
    write(&t.path("src/independent"), bytes);
}

fn verify(t: &Tmp, bytes: &[u8]) {
    assert_eq!(read(&t.path("dst/a")), bytes);
    assert_eq!(read(&t.path("dst/nested/b")), bytes);
    assert_eq!(
        identity(&t.path("dst/a")),
        identity(&t.path("dst/nested/b"))
    );
    assert_ne!(identity(&t.path("src/a")), identity(&t.path("dst/a")));
    assert_ne!(
        identity(&t.path("dst/a")),
        identity(&t.path("dst/independent"))
    );
    assert!(!t.path("dst/outside").exists());
}

#[test]
fn hardlinks_fresh_rerun_update_and_missing_alias() {
    for extra in [
        vec![],
        vec!["--inplace"],
        vec!["--performance-tuning=copy-path=ranges"],
    ] {
        let t = Tmp::new();
        linked_tree(&t, b"first contents");
        let mut args = vec!["-aH"];
        args.extend(extra);
        let source = t.s("src/");
        let destination = t.s("dst/");
        args.extend([source.as_str(), destination.as_str()]);
        run_ok(&args);
        verify(&t, b"first contents");
        let before = identity(&t.path("dst/a"));
        run_ok(&args);
        verify(&t, b"first contents");
        assert_eq!(before, identity(&t.path("dst/a")));
        fs::remove_file(t.path("dst/nested/b")).unwrap();
        run_ok(&args);
        verify(&t, b"first contents");
        write(&t.path("src/a"), b"longer changed contents");
        run_ok(&args);
        verify(&t, b"longer changed contents");
    }
}

#[test]
fn hardlinks_reconcile_independent_matching_files_and_preserve_defaults() {
    let t = Tmp::new();
    linked_tree(&t, b"contents");
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_ne!(
        identity(&t.path("dst/a")),
        identity(&t.path("dst/nested/b"))
    );
    run_native_ok(&[
        "cp",
        "--copy-metadata=hardlinks,permissions",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
    ]);
    verify(&t, b"contents");
}

fn hardlinks_with_matching_times(t: &Tmp, destination: &[u8]) {
    for (tree, data) in [("src", b"yes".as_slice()), ("dst", destination)] {
        let path = t.path(&format!("{tree}/a"));
        write(&path, data);
        fs::hard_link(&path, t.path(&format!("{tree}/b"))).unwrap();
        set_mtime(&path, 1_000_000_000);
    }
}

#[test]
fn hardlink_representatives_report_the_comparison_actually_made() {
    let t = Tmp::new();
    hardlinks_with_matching_times(&t, b"no!");
    let copy = |extra: &[&str]| {
        // Choose the representative in operand order on every filesystem.
        let mut args = vec![
            "src/a",
            "src/b",
            "--into",
            "dst",
            "--copy-metadata=hardlinks,permissions",
            "-v",
        ];
        args.extend_from_slice(extra);
        let output = syq_cp_in(&t.0, &args, None);
        assert_output_ok(&output);
        String::from_utf8(output.stdout).unwrap()
    };
    let preview = copy(&["-n"]);
    assert!(
        preview.contains("1 by size and modification time, 1 by hard link"),
        "{preview}"
    );
    assert!(!preview.contains("by hash"), "{preview}");

    // A worker can repair a representative's metadata on a quick match.
    fs::remove_file(t.path("dst/b")).unwrap();
    fs::set_permissions(t.path("dst/a"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(t.path("src/a"), fs::Permissions::from_mode(0o644)).unwrap();
    let live = copy(&[]);
    assert!(
        live.contains("matched by size and modification time"),
        "{live}"
    );
    assert!(live.contains("dst/b => dst/a"), "{live}");
    assert_eq!(read(&t.path("dst/a")), b"no!");
    assert_eq!(identity(&t.path("dst/a")), identity(&t.path("dst/b")));
    assert_eq!(fs::metadata(t.path("dst/a")).unwrap().mode() & 0o777, 0o644);
}

#[test]
fn protected_hardlink_previews_compare_the_representative_before_counting_links() {
    for (data, compare, code) in [
        (b"no!", None, 23),
        (b"no!", Some("--compare=size"), 23),
        (b"yes", None, 0),
    ] {
        let t = Tmp::new();
        hardlinks_with_matching_times(&t, data);
        let before = identity(&t.path("dst/a"));
        for (preview, results) in [(true, "preview.ndjson"), (false, "live.ndjson")] {
            let mut args = vec![
                "--copy-metadata=hardlinks",
                "--if-exists=error-if-different",
                "--srcs-in",
                "src",
                "--into",
                "dst",
                "--results",
                results,
            ];
            args.extend(compare);
            if preview {
                args.push("-n");
            }
            let out = syq_cp_in(&t.0, &args, None);
            assert_eq!(out.status.code(), Some(code), "{args:?}: {out:?}");
            let records: Vec<serde_json::Value> = fs::read_to_string(t.path(results))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let summary = records.last().unwrap();
            assert_eq!(summary["type"], "result");
            assert_eq!(summary["dry_run"], preview);
            assert_eq!(summary["exit_code"], code);
            assert_eq!(summary["files_transferred"], 0);
            assert_eq!(summary["bytes_transferred"], 0);
            if preview {
                assert!(!records
                    .iter()
                    .any(|r| r["type"] == "operation_result" || r["type"] == "trace"));
            }
            if code == 23 {
                let errors = stderr_of(&out);
                assert!(errors.contains("destination contents differ"), "{errors}");
                assert!(
                    errors.contains("representative did not complete"),
                    "{errors}"
                );
                assert_eq!(records.iter().filter(|r| r["type"] == "error").count(), 2);
                assert_eq!(summary["status"], "partial");
                assert_eq!(summary["errors"], 2);
                assert_eq!(summary["files_unchanged"], 0);
                assert_eq!(summary["bytes_unchanged"], 0);
            } else {
                let stdout = String::from_utf8(out.stdout).unwrap();
                assert!(stdout.contains("1 by hash, 1 by hard link"), "{stdout}");
                assert_eq!(summary["status"], "success");
                assert_eq!(summary["errors"], 0);
                assert_eq!(summary["files_unchanged"], 2);
                assert_eq!(summary["bytes_unchanged"], 3);
            }
            assert_eq!(listing(&t.path("dst")), ["a", "b"]);
            for name in ["dst/a", "dst/b"] {
                assert_eq!(identity(&t.path(name)), before);
                assert_eq!(read(&t.path(name)), data);
                assert_eq!(fs::metadata(t.path(name)).unwrap().mtime(), 1_000_000_000);
            }
        }
    }
}

#[test]
fn protected_preview_checks_a_linked_destination_that_needs_replacement() {
    let t = Tmp::new();
    for (tree, data) in [("src", b"yes"), ("dst", b"no!")] {
        for name in ["shared", "ordinary"] {
            let path = t.path(&format!("{tree}/{name}"));
            write(&path, data);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            set_mtime(&path, 1_000_000_000);
        }
    }
    // Applying permissions to this inode would also change a name outside the copy.
    fs::hard_link(t.path("dst/shared"), t.path("outside")).unwrap();
    fs::set_permissions(t.path("dst/shared"), fs::Permissions::from_mode(0o600)).unwrap();
    for mode in ["-nv", "-v"] {
        let out = syq_cp_in(
            &t.0,
            &[
                mode,
                "--copy-metadata=permissions",
                "--if-exists=error-if-different",
                "--srcs-in",
                "src",
                "--into",
                "dst",
            ],
            None,
        );
        assert_eq!(out.status.code(), Some(23), "{out:?}");
        let errors = stderr_of(&out);
        assert!(
            errors.contains("destination contents differ: dst/shared"),
            "{errors}"
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            stdout.contains("matched by size and modification time"),
            "{stdout}"
        );
        assert_eq!(
            identity(&t.path("dst/shared")),
            identity(&t.path("outside"))
        );
        assert_eq!(
            fs::metadata(t.path("outside")).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(read(&t.path("dst/shared")), b"no!");
        assert_eq!(read(&t.path("dst/ordinary")), b"no!");
    }
}

#[test]
fn hardlinks_overwrite_policies_leave_skipped_names_alone() {
    // Rsync 3.2.7 -aH differential fixtures: skipped names do not join a
    // group, even when their bytes match. Either selected name may be missing.
    for policy in ["--ignore-existing", "--existing", "--update"] {
        for name in ["a", "b"] {
            let t = Tmp::new();
            write(&t.path("src/a"), b"source");
            fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
            set_mtime(&t.path("src/a"), 1_000_000_000);
            write(&t.path(&format!("dst/{name}")), b"target");
            set_mtime(&t.path(&format!("dst/{name}")), 1_000_000_100);
            run_ok(&["-aH", policy, &t.s("src/"), &t.s("dst/")]);
            let other = if name == "a" { "b" } else { "a" };
            if policy == "--existing" {
                assert_eq!(read(&t.path(&format!("dst/{name}"))), b"source");
                assert!(!t.path(&format!("dst/{other}")).exists());
            } else {
                assert_eq!(read(&t.path(&format!("dst/{name}"))), b"target");
                assert_eq!(read(&t.path(&format!("dst/{other}"))), b"source");
                assert_ne!(identity(&t.path("dst/a")), identity(&t.path("dst/b")));
            }
        }
    }
}

#[test]
fn hardlinks_dry_run_and_multiple_roots() {
    let t = Tmp::new();
    write(&t.path("one/a"), b"data");
    fs::create_dir(t.path("two")).unwrap();
    fs::hard_link(t.path("one/a"), t.path("two/b")).unwrap();
    run_ok(&["-naH", &t.s("one"), &t.s("two"), &t.s("dst/")]);
    assert!(!t.path("dst").exists());
    run_ok(&["-aH", &t.s("one"), &t.s("two"), &t.s("dst/")]);
    assert_eq!(
        identity(&t.path("dst/one/a")),
        identity(&t.path("dst/two/b"))
    );
}

/// A dry run previews a hard-link representative as it does a plain file,
/// and counts each linked name once, as a metadata-only entry.
#[test]
fn hardlinks_dry_run_previews_representative_like_a_file() {
    let t = Tmp::new();
    write(&t.path("src/a"), b"data");
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    write(&t.path("src/c"), b"x");
    let preview = |args: &[&str]| {
        let out = syq(args);
        assert!(out.status.success(), "{}", stderr_of(&out));
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };

    let out = preview(&["-naHv", &t.s("src/"), &t.s("dst/")]);
    assert!(
        out.contains(&format!(
            "create file {} (destination missing)",
            t.s("dst/a")
        )),
        "{out}"
    );
    assert!(
        out.contains(&format!(
            "changes: 2 regular files; 1 metadata-only entry; create destination directory {}/\n",
            t.s("dst")
        )),
        "{out}"
    );
    assert!(!t.path("dst").exists());

    fs::create_dir(t.path("dst")).unwrap();
    std::os::unix::fs::symlink("elsewhere", t.path("dst/a")).unwrap();
    let out = preview(&["-naHv", &t.s("src/"), &t.s("dst/")]);
    assert!(
        out.contains(&format!(
            "replace with file {} (destination is symlink)",
            t.s("dst/a")
        )),
        "{out}"
    );
    // The destination folder's own metadata may differ too.
    assert!(out.contains("changes: 2 regular files; "), "{out}");
    assert!(out.contains("; 1 type replacement among them"), "{out}");

    // A matched follower is already linked to its representative. Only
    // the representative's contents need a hash comparison.
    write(&t.path("linked/a"), b"data");
    fs::hard_link(t.path("linked/a"), t.path("linked/b")).unwrap();
    // Archive mode would replace the linked file to repair a different mtime.
    for name in ["src/a", "linked/a"] {
        set_mtime(&t.path(name), 1_600_000_000);
    }
    let out = preview(&["-nacH", &t.s("src/"), &t.s("linked/")]);
    assert!(
        out.contains("2 files matched (1 by hash, 1 by hard link)"),
        "{out}"
    );
}

#[test]
fn hardlinks_reject_nonregular_groups_before_copying() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    std::os::unix::fs::symlink("absent", t.path("src/a")).unwrap();
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    let output = syq(&["-aH", &t.s("src/"), &t.s("dst/")]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("regular files only"));
    assert!(!t.path("dst/a").exists());
}

#[cfg(debug_assertions)]
#[test]
fn failed_hardlink_representative_never_links_followers_and_rerun_repairs_them() {
    let t = Tmp::new();
    linked_tree(&t, b"payload");
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    fs::set_permissions(t.path("src/a"), fs::Permissions::from_mode(0o640)).unwrap();
    let output = compat_command()
        .args([
            "-aH",
            "--no-progress",
            &t.s("src/a"),
            &t.s("src/nested/b"),
            &t.s("dst/"),
        ])
        .env("SYQ_TEST_FAIL_SETMETA", "/a")
        .run()
        .unwrap();
    assert!(!output.status.success());
    assert_ne!(
        identity(&t.path("dst/a")),
        identity(&t.path("dst/nested/b"))
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("representative did not complete"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!t.path("dst/b").exists());
    run_ok(&["-aH", &t.s("src/"), &t.s("dst/")]);
    verify(&t, b"payload");
    assert_eq!(fs::metadata(t.path("dst/a")).unwrap().mode() & 0o777, 0o640);
}

#[test]
fn hardlink_mapping_conflicting_metadata_fails_before_payload_copy() {
    for padding in [0, 4500] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"payload");
        fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
        let entry = |source: &str, destination: &str, mode: u32| {
            serde_json::json!({"src":{"encoding":"utf-8","value":source},"dst":{"encoding":"utf-8","value":destination},"metadata":{"mode":mode}}).to_string()
        };
        let mut entries = vec![entry("a", "a", 0o600)];
        // Put the conflicting alias in a later planning batch. Local replay
        // can overlap ordinary copies, but must not publish this group early.
        for index in 0..padding {
            entries.push(entry("a", &format!("padding-{index:04}"), 0o600));
        }
        entries.push(entry("b", "b", 0o644));
        let manifest = entries.join("\n");
        let output = syq_cp_in(
            &t.path(""),
            &[
                "--copy-metadata=hardlinks",
                "--mapping-fd",
                "0",
                "-C",
                "src",
                "--into",
                "dst",
            ],
            Some(manifest.as_bytes()),
        );
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("conflicting destination metadata"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!t.path("dst/a").exists());
        assert!(!t.path("dst/b").exists());
    }
}

#[cfg(debug_assertions)]
#[test]
fn hardlinks_never_use_a_representative_replaced_after_publication() {
    let t = Tmp::new();
    write(&t.path("src/a"), b"source");
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = compat_command()
        .args([
            "-aH",
            "--no-progress",
            "--performance-tuning=copy-path=ranges,workers=1",
            &t.s("src/a"),
            &t.s("src/b"),
            &t.s("dst/"),
        ])
        .env("SYQ_TEST_FINALIZE_READY_FILE", &ready)
        .env("SYQ_TEST_FINALIZE_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "hardlink representative publication");
    fs::rename(t.path("dst/a"), t.path("original-publication")).unwrap();
    write(&t.path("dst/a"), b"racing");
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert_eq!(read(&t.path("dst/a")), b"racing");
    assert!(!t.path("dst/b").exists());
    assert!(String::from_utf8_lossy(&output.stderr).contains("representative"));
}

/// Unlike rsync, `--inplace` writes no existing file, so it reaches no
/// other name of one: each existing name is replaced, and a source group's
/// names are linked to the file that replaces its representative.
#[test]
fn hardlinks_inplace_replaces_existing_aliases_name_by_name() {
    let t = Tmp::new();
    write(&t.path("src/a"), b"aaaa");
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    write(&t.path("src/c"), b"ccccc");
    write(&t.path("dst/a"), b"stale");
    fs::hard_link(t.path("dst/a"), t.path("dst/c")).unwrap();
    for name in ["src/a", "src/c"] {
        set_mtime(&t.path(name), 1_700_000_000);
    }
    set_mtime(&t.path("dst/a"), 1_600_000_000);
    run_ok(&[
        "-aH",
        "--inplace",
        "--performance-tuning=workers=1",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    assert_eq!(identity(&t.path("dst/a")), identity(&t.path("dst/b")));
    assert_ne!(identity(&t.path("dst/a")), identity(&t.path("dst/c")));
    assert_eq!(read(&t.path("dst/a")), b"aaaa");
    assert_eq!(read(&t.path("dst/c")), b"ccccc");
}

#[cfg(all(debug_assertions, any(target_os = "linux", target_os = "macos")))]
#[test]
fn hardlink_representatives_keep_the_local_copy_path() {
    let t = Tmp::new();
    let data = prng(4 << 20, 72);
    write(&t.path("src/a"), &data);
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    fs::set_permissions(t.path("src/a"), fs::Permissions::from_mode(0o440)).unwrap();
    set_mtime(&t.path("src/a"), 1_600_000_000);
    let output = compat_command()
        .args([
            "-aH",
            "--no-progress",
            "--performance-tuning=batch-bytes=64K",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_FAIL_READ_RANGE", "1")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dst/a")), data);
    assert_eq!(identity(&t.path("dst/a")), identity(&t.path("dst/b")));
    assert_ne!(identity(&t.path("src/a")), identity(&t.path("dst/a")));
    let destination = fs::metadata(t.path("dst/b")).unwrap();
    assert_eq!(destination.mode() & 0o777, 0o440);
    assert_eq!(destination.mtime(), 1_600_000_000);
    assert_eq!(tuning_observed(&output)["local_whole_files"], 1);
    assert_eq!(tuning_observed(&output)["range_requests"], 0);
}

fn hash_manifest(expected: &[Option<(&str, String)>]) -> String {
    expected
        .iter()
        .enumerate()
        .map(|(index, hash)| {
            let name = format!("file-{index}");
            let mut entry = serde_json::json!({
                "src": {"encoding":"utf-8", "value":name},
                "dst": {"encoding":"utf-8", "value":name}, "kind":"file"
            });
            if let Some((algorithm, value)) = hash {
                entry["expected_hash"] = serde_json::json!({"algorithm":algorithm,"value":value});
            }
            entry.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn hardlink_hash_assertions_accept_omitted_repeated_and_mixed_algorithms() {
    use sha2::Digest as _;
    let bytes = prng(2 * 1024 * 1024 + 53, 318);
    let sha = (
        "sha256",
        sha2::Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    );
    let blake = ("blake3", blake3::hash(&bytes).to_hex().to_string());
    for hashes in [
        vec![None, Some(sha.clone())],
        vec![Some(sha.clone()), None],
        vec![Some(sha.clone()), Some(sha.clone())],
        vec![None, Some(sha.clone()), Some(blake), Some(sha.clone())],
    ] {
        for extra in [
            &[][..],
            &["--performance-tuning=copy-path=ranges"],
            &["--in-place=new"],
        ] {
            let t = Tmp::new();
            write(&t.path("src/file-0"), &bytes);
            for index in 1..hashes.len() {
                fs::hard_link(t.path("src/file-0"), t.path(&format!("src/file-{index}"))).unwrap();
            }
            let manifest = hash_manifest(&hashes);
            let mut args = vec![
                "--if-exists=update",
                "--copy-metadata=hardlinks",
                "--mapping-fd",
                "0",
                "-C",
                "src",
                "--into",
                "dst",
                "--results",
                "results.ndjson",
            ];
            args.extend_from_slice(extra);
            for phase in 0..4 {
                if phase > 0 {
                    fs::remove_file(t.path("results.ndjson")).unwrap();
                }
                if phase == 2 {
                    fs::remove_file(t.path("dst/file-1")).unwrap();
                } else if phase == 3 {
                    // Same size and mtime must not hide a failed assertion,
                    // including when only a follower supplied the requirement.
                    let metadata = fs::metadata(t.path("dst/file-0")).unwrap();
                    write(&t.path("dst/file-0"), &vec![0; bytes.len()]);
                    fs::File::open(t.path("dst/file-0"))
                        .unwrap()
                        .set_times(fs::FileTimes::new().set_modified(metadata.modified().unwrap()))
                        .unwrap();
                }
                let output = syq_cp_in(&t.path(""), &args, Some(manifest.as_bytes()));
                assert_output_ok(&output);
                for index in 0..hashes.len() {
                    let path = t.path(&format!("dst/file-{index}"));
                    assert_eq!(read(&path), bytes);
                    assert_eq!(identity(&path), identity(&t.path("dst/file-0")));
                }
                if phase == 0 {
                    let records: Vec<serde_json::Value> =
                        fs::read_to_string(t.path("results.ndjson"))
                            .unwrap()
                            .lines()
                            .map(|line| serde_json::from_str(line).unwrap())
                            .collect();
                    for (index, expected) in hashes.iter().enumerate() {
                        let name = format!("file-{index}");
                        let record = records
                            .iter()
                            .find(|r| r["type"] == "operation_result" && r["dst"]["value"] == name)
                            .unwrap();
                        match expected {
                            Some((algorithm, value)) => assert_eq!(
                                record["expected_hash"],
                                serde_json::json!({"algorithm":algorithm,"value":value})
                            ),
                            None => assert!(record.get("expected_hash").is_none()),
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn hardlink_hash_conflicts_and_failed_alias_assertions_do_not_publish_the_group() {
    let correct = blake3::hash(b"source").to_hex().to_string();
    for hashes in [
        vec![
            Some(("blake3", correct.clone())),
            Some(("blake3", "0".repeat(64))),
        ],
        vec![Some(("blake3", correct)), Some(("sha256", "0".repeat(64)))],
        vec![None, Some(("sha256", "0".repeat(64)))],
    ] {
        for existing in [false, true] {
            let t = Tmp::new();
            write(&t.path("src/file-0"), b"source");
            fs::hard_link(t.path("src/file-0"), t.path("src/file-1")).unwrap();
            if existing {
                write(&t.path("dst/file-0"), b"old first");
                write(&t.path("dst/file-1"), b"old second");
            }
            let manifest = hash_manifest(&hashes);
            let output = syq_cp_in(
                &t.path(""),
                &[
                    "--if-exists=update",
                    "--copy-metadata=hardlinks",
                    "--mapping-fd",
                    "0",
                    "-C",
                    "src",
                    "--into",
                    "dst",
                ],
                Some(manifest.as_bytes()),
            );
            assert!(!output.status.success(), "{output:?}");
            assert!(stderr_of(&output).contains("expected"), "{output:?}");
            if existing {
                assert_eq!(read(&t.path("dst/file-0")), b"old first");
                assert_eq!(read(&t.path("dst/file-1")), b"old second");
            } else {
                assert!(!t.path("dst/file-0").exists());
                assert!(!t.path("dst/file-1").exists());
            }
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn hardlink_mixed_hashes_cross_transports_and_recover_lost_publication_reply() {
    use sha2::Digest as _;
    let data = prng(2 * 1024 * 1024 + 17, 319);
    let sha = sha2::Sha256::digest(&data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let manifest = hash_manifest(&[
        None,
        Some(("sha256", sha)),
        Some(("blake3", blake3::hash(&data).to_hex().to_string())),
    ]);
    for tcp in [false, true] {
        for pull in [false, true] {
            let t = Tmp::new();
            let rsh = fake_rsh(&t);
            write(&t.path("src/file-0"), &data);
            for index in 1..3 {
                fs::hard_link(t.path("src/file-0"), t.path(&format!("src/file-{index}"))).unwrap();
            }
            write(&t.path("mapping.ndjson"), manifest.as_bytes());
            let marker = t.path("drop-finalize-once");
            for _ in 0..2 {
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                command.arg("cp");
                if pull {
                    command.args(["--from", "127.0.0.1"]);
                }
                command.args([
                    "--if-exists=update",
                    "--copy-metadata=hardlinks",
                    "--mapping",
                    &t.s("mapping.ndjson"),
                    "-C",
                    &t.s("src"),
                    "--into",
                    &t.s("dst"),
                    "--rsh",
                    rsh.to_str().unwrap(),
                    "--syq-path",
                    env!("CARGO_BIN_EXE_syq"),
                    "--tcp-ports",
                    EPHEMERAL_TCP_PORTS,
                    "--performance-tuning=workers=1,copy-path=ranges",
                    "--no-progress",
                ]);
                if !pull {
                    command.args(["--to", "127.0.0.1"]);
                }
                if !tcp {
                    command.arg("--no-tcp");
                }
                command
                    .env("SYQ_TEST_DROP_AFTER_REQUEST", "finalize")
                    .env("SYQ_TEST_DROP_MARKER", &marker);
                assert_output_ok(&command.run().unwrap());
                assert!(marker.exists(), "publication reply was not dropped");
                for index in 0..3 {
                    let path = t.path(&format!("dst/file-{index}"));
                    assert_eq!(read(&path), data);
                    assert_eq!(identity(&path), identity(&t.path("dst/file-0")));
                }
                assert!(partial_files(&t.0).is_empty());
            }
        }
    }
}

/// `syq rsync -aH OPTIONS src/ dst/` to a local destination, or to the same
/// one through a remote shell, recording what hard-link completion does
/// (`hardlink_events`).
#[cfg(debug_assertions)]
fn copy_recording_hardlinks(t: &Tmp, options: &[&str], remote: bool) -> Command {
    let (src, dst) = (t.s("src/"), t.s("dst/"));
    let mut command = if remote {
        let host_dst = format!("host:{dst}");
        let mut args = vec!["-aH", "--rsync-path", env!("CARGO_BIN_EXE_syq")];
        args.extend(options);
        args.extend([src.as_str(), host_dst.as_str()]);
        remote_syq_command(t, &fake_rsh(t), &args)
    } else {
        let mut command = compat_command();
        command
            .args(["-aH", "--no-progress"])
            .args(options)
            .args([&src, &dst]);
        command
    };
    let _ = fs::remove_file(t.path("hardlink-events"));
    command.env("SYQ_TEST_HARDLINK_EVENTS", t.path("hardlink-events"));
    command
}

/// What the last recorded copy did: how many representatives the planner
/// kept, and gave to a worker to replace, and for each link request in order, how many links
/// it makes and how many earlier requests were still unanswered when it
/// was sent.
#[cfg(debug_assertions)]
fn hardlink_events(t: &Tmp) -> (usize, usize, Vec<(usize, usize)>) {
    let (mut kept, mut replaced, mut requests) = (0, 0, Vec::new());
    for line in fs::read_to_string(t.path("hardlink-events"))
        .unwrap_or_default()
        .lines()
    {
        let mut words = line.split(' ');
        match words.next().unwrap() {
            "kept" => kept += 1,
            "replaced" => replaced += 1,
            // Counted by the tests that expect them.
            "worker" | "copied" | "retried" | "failed" | "check" | "recheck" | "sources" => {}
            "link" => requests.push((
                words.next().unwrap().parse().unwrap(),
                words.next().unwrap().parse().unwrap(),
            )),
            other => panic!("unexpected event {other}"),
        }
    }
    (kept, replaced, requests)
}

/// The destination identity of every name in a tree of `groups` two-name
/// groups `dNNN/a` and `dNNN/b`, checking that each pair shares one file
/// that is not the source's.
#[cfg(debug_assertions)]
fn linked_pairs(t: &Tmp, groups: usize) -> Vec<(u64, u64)> {
    (0..groups)
        .map(|index| {
            let a = identity(&t.path(&format!("dst/d{index:03}/a")));
            assert_eq!(a, identity(&t.path(&format!("dst/d{index:03}/b"))));
            assert_ne!(a, identity(&t.path(&format!("src/d{index:03}/a"))));
            assert_eq!(
                read(&t.path(&format!("dst/d{index:03}/b"))),
                format!("group {index}").as_bytes()
            );
            a
        })
        .collect()
}

#[cfg(debug_assertions)]
#[test]
fn hardlink_reruns_keep_representatives_in_the_planner_and_link_what_is_missing() {
    // 600 two-name groups take one link request. An unchanged rerun keeps
    // every representative without a worker, and links again only what a
    // name lost.
    for remote in [true, false] {
        let t = Tmp::new();
        for index in 0..600 {
            write(
                &t.path(&format!("src/d{index:03}/a")),
                format!("group {index}").as_bytes(),
            );
            fs::hard_link(
                t.path(&format!("src/d{index:03}/a")),
                t.path(&format!("src/d{index:03}/b")),
            )
            .unwrap();
        }
        assert_output_ok(&copy_recording_hardlinks(&t, &[], remote).run().unwrap());
        let linked = vec![(600, 0)];
        assert_eq!(
            hardlink_events(&t),
            (0, 0, linked.clone()),
            "remote={remote}"
        );
        let first = linked_pairs(&t, 600);

        // Where numbers do not tell files apart, the receiver is asked.
        for (env, links) in [("NONE", vec![]), ("SYQ_TEST_UNTRUSTED_LINK_COUNTS", linked)] {
            let output = copy_recording_hardlinks(&t, &[], remote)
                .env(env, "1")
                .run()
                .unwrap();
            assert_output_ok(&output);
            assert_eq!(
                hardlink_events(&t),
                (600, 0, links),
                "remote={remote}, {env}"
            );
            assert_eq!(linked_pairs(&t, 600), first);
        }

        // A name that lost its link, and a representative whose mode
        // differs, are repaired around the kept file.
        fs::remove_file(t.path("dst/d007/b")).unwrap();
        write(&t.path("dst/d300/b.new"), b"group 300");
        fs::rename(t.path("dst/d300/b.new"), t.path("dst/d300/b")).unwrap();
        fs::remove_file(t.path("dst/d500/b")).unwrap();
        fs::set_permissions(t.path("dst/d500/a"), fs::Permissions::from_mode(0o600)).unwrap();
        assert_output_ok(&copy_recording_hardlinks(&t, &[], remote).run().unwrap());
        // The representative whose mode changes is left to a worker.
        assert_eq!(
            hardlink_events(&t),
            (599, 0, vec![(3, 0)]),
            "remote={remote}"
        );
        assert_eq!(linked_pairs(&t, 600), first);
        assert_eq!(
            fs::metadata(t.path("dst/d500/a")).unwrap().mode() & 0o777,
            fs::metadata(t.path("src/d500/a")).unwrap().mode() & 0o777
        );
    }
}

/// Links go in requests of 4,096, and so do the questions about their
/// sources, which name a file once for all its links in a request. They are
/// sent before earlier ones are answered, so that many links do not take a
/// round trip each time.
#[cfg(debug_assertions)]
#[test]
fn many_hard_links_are_asked_about_and_made_ahead() {
    let events = |t: &Tmp, what: &str| -> Vec<(usize, usize)> {
        let events = fs::read_to_string(t.path("hardlink-events")).unwrap_or_default();
        let events = events
            .lines()
            .filter_map(|line| line.strip_prefix(what)?.strip_prefix(' '));
        let number = |word: Option<&str>| word.unwrap().parse().unwrap();
        events
            .map(|numbers| {
                let mut words = numbers.split(' ');
                (number(words.next()), number(words.next()))
            })
            .collect()
    };
    let t = Tmp::new();
    // One file with 8,000 names, and 300 with two.
    write(&t.path("src/many"), b"many names");
    for index in 0..8000 {
        let name = |name: &str| t.path(&format!("src/d{}/{name}{index}", index / 200));
        if index < 300 {
            write(&name("a"), format!("{index}").as_bytes());
            fs::hard_link(name("a"), name("b")).unwrap();
        }
        fs::create_dir_all(name("m").parent().unwrap()).unwrap();
        fs::hard_link(t.path("src/many"), name("m")).unwrap();
    }
    let (from, to) = (format!("host:{}", t.s("src/")), t.s("dst/"));
    let download = || {
        let _ = fs::remove_file(t.path("hardlink-events"));
        let args = ["-aH", "--rsync-path", env!("CARGO_BIN_EXE_syq"), &from, &to];
        let output = remote_syq_command(&t, &fake_rsh(&t), &args)
            .env("SYQ_TEST_HARDLINK_EVENTS", t.path("hardlink-events"))
            .run()
            .unwrap();
        assert_output_ok(&output);
    };
    download();
    let total = |events: &[(usize, usize)]| events.iter().map(|event| event.0).sum::<usize>();
    let ahead = |events: &[(usize, usize)]| {
        // Long paths can make a request smaller.
        assert!((3..=8).contains(&events.len()), "{events:?}");
        assert!(events.iter().any(|event| event.1 > 0), "{events:?}");
    };
    let links = events(&t, "link");
    ahead(&links);
    assert!(links.iter().all(|event| event.0 <= 4096), "{links:?}");
    assert_eq!(total(&links), 8300);
    let sources = events(&t, "sources");
    ahead(&sources);
    // Each file is asked about once for all its links in a request, and the
    // one with many names in two requests at least.
    let asked = total(&sources) - 8300;
    assert!((302..=300 + sources.len()).contains(&asked), "{sources:?}");
    let many = identity(&t.path("dst/many"));
    for index in 0..8000 {
        let name = |name: &str| t.path(&format!("dst/d{}/{name}{index}", index / 200));
        assert_eq!(identity(&name("m")), many);
        if index < 300 {
            assert_eq!(identity(&name("a")), identity(&name("b")));
            assert_eq!(read(&name("b")), format!("{index}").as_bytes());
        }
    }
    // With all names in place, only the files are asked about.
    download();
    assert!(events(&t, "link").is_empty() && events(&t, "sources").is_empty());
    assert_eq!(events(&t, "recheck"), [(301, 0)]);
}

#[cfg(debug_assertions)]
#[test]
fn a_kept_representative_the_receiver_then_refuses_is_copied_and_linked() {
    // The planner keeps an unchanged representative, whose other name is
    // missing. The receiver refuses to keep it (its owner check, as
    // `SYQ_TEST_REFUSE_REPRESENTATIVE` makes it): a worker copies the file
    // again, the group is linked to the new file, and a name outside the
    // copy keeps the old one.
    let t = Tmp::new();
    write(&t.path("src/a"), b"payload");
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    run_ok(&["-aH", &t.s("src/"), &t.s("dst/")]);
    fs::remove_file(t.path("dst/b")).unwrap();
    fs::hard_link(t.path("dst/a"), t.path("outside")).unwrap();
    let before = identity(&t.path("dst/a"));
    let output = copy_recording_hardlinks(&t, &[], false)
        .env("SYQ_TEST_REFUSE_REPRESENTATIVE", "/a")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(hardlink_events(&t), (0, 1, vec![(1, 0)]));
    assert_eq!(identity(&t.path("dst/a")), identity(&t.path("dst/b")));
    assert_ne!(identity(&t.path("dst/a")), before);
    assert_eq!(identity(&t.path("outside")), before);
    assert_eq!(read(&t.path("dst/b")), b"payload");
}

#[cfg(debug_assertions)]
#[test]
fn a_kept_representative_whose_source_changes_is_copied_again() {
    // Both representatives are kept by the planner. While the receiver
    // holds their metadata checks, both sources change: one is a group of
    // two selected names, the other a single selected name whose other
    // name is outside the copy. Before the workers finish, both are found
    // changed and copied again, as a worker retries a file whose source
    // changed, and the group is linked to the new file.
    let t = Tmp::new();
    write(&t.path("src/a"), b"first");
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    write(&t.path("src/single"), b"first");
    fs::hard_link(t.path("src/single"), t.path("outside")).unwrap();
    for name in ["src/a", "src/single"] {
        set_mtime(&t.path(name), 1_600_000_000);
    }
    run_ok(&["-aH", &t.s("src/"), &t.s("dst/")]);
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = copy_recording_hardlinks(&t, &[], false)
        .env("SYQ_TEST_QUICK_META_READY_FILE", &ready)
        .env("SYQ_TEST_QUICK_META_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "representative metadata check");
    for name in ["src/a", "src/single"] {
        write(&t.path(name), b"second, longer");
    }
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    let (kept, replaced, requests) = hardlink_events(&t);
    assert_eq!((kept, replaced, requests), (2, 0, vec![(1, 0)]));
    let events = fs::read_to_string(t.path("hardlink-events")).unwrap();
    assert_eq!(events.matches("retried").count(), 2, "{events}");
    assert_eq!(
        stderr_of(&output)
            .matches("changed during transfer, retrying")
            .count(),
        2,
        "{}",
        stderr_of(&output)
    );
    for name in ["dst/a", "dst/b", "dst/single"] {
        assert_eq!(read(&t.path(name)), b"second, longer");
    }
    assert_eq!(identity(&t.path("dst/a")), identity(&t.path("dst/b")));
}

#[cfg(debug_assertions)]
#[test]
fn a_kept_representative_the_existing_policy_skips_is_skipped() {
    // `--existing` holds the copy to the file the scan found. The planner
    // keeps the representative, but before the receiver checks it, another
    // program puts a different file at its name: the representative is
    // skipped, as a worker skips it, and the copy succeeds.
    let t = Tmp::new();
    write(&t.path("src/a"), b"payload");
    fs::hard_link(t.path("src/a"), t.path("outside")).unwrap();
    run_ok(&["-aH", &t.s("src/"), &t.s("dst/")]);
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = copy_recording_hardlinks(&t, &["--existing"], false)
        .env("SYQ_TEST_QUICK_META_READY_FILE", &ready)
        .env("SYQ_TEST_QUICK_META_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "representative metadata check");
    write(&t.path("dst/a.new"), b"another");
    fs::rename(t.path("dst/a.new"), t.path("dst/a")).unwrap();
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    assert!(
        stderr_of(&output).contains("replaced or removed during the copy; skipping it"),
        "{}",
        stderr_of(&output)
    );
    assert!(!fs::read_to_string(t.path("hardlink-events"))
        .unwrap_or_default()
        .contains("kept"));
    assert_eq!(read(&t.path("dst/a")), b"another");
}

/// Start `syq` with `args` in `dir`, held at the receiver's first quick
/// metadata check, and wait until it is held; the returned path releases it
/// (`release_confinement_barrier`).
#[cfg(debug_assertions)]
fn held_at_metadata_check(
    t: &Tmp,
    mut command: Command,
) -> (std::process::Child, std::path::PathBuf) {
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = command
        .env("SYQ_TEST_QUICK_META_READY_FILE", &ready)
        .env("SYQ_TEST_QUICK_META_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "representative metadata check");
    (child, continuation)
}

/// The copy replaces a name at the destination that is a link of the source itself. That
/// changes the source's change time, which does not mean that anybody has written to it.
#[test]
fn a_destination_may_hold_a_link_of_the_source() {
    for more in [&[][..], &["--checksum"], &["--inplace"]] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"linked");
        fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
        write(&t.path("src/other"), b"another file");
        fs::create_dir(t.path("dst")).unwrap();
        fs::hard_link(t.path("src/a"), t.path("dst/other")).unwrap();
        run_ok(&[&["-aH"][..], more, &[&t.s("src/"), &t.s("dst/")]].concat());
        assert_same_tree(&t.path("src"), &t.path("dst"));
        let [a, b] = ["a", "b"].map(|name| fs::metadata(t.path("dst").join(name)).unwrap());
        assert_eq!((a.ino(), a.nlink()), (b.ino(), 2), "{more:?}");
        assert_ne!(a.ino(), fs::metadata(t.path("src/a")).unwrap().ino());
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_kept_representative_rewritten_in_its_time_still_fails_its_links() {
    // Same size and time, other contents: no worker would copy it on size
    // and time, so the source's change is found only before linking, which
    // refuses the group's other names, as it did before the planner kept
    // representatives.
    // That is so as well if it lost another name in the same moment, which explains its new
    // change time. That alone is no change.
    for (rewritten, unlinked) in [(true, false), (true, true), (false, true)] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"first");
        fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
        fs::hard_link(t.path("src/a"), t.path("elsewhere")).unwrap();
        set_mtime(&t.path("src/a"), 1_600_000_000);
        run_ok(&["-aH", &t.s("src/"), &t.s("dst/")]);
        fs::remove_file(t.path("dst/b")).unwrap();
        let (child, continuation) =
            held_at_metadata_check(&t, copy_recording_hardlinks(&t, &[], false));
        if rewritten {
            write(&t.path("src/a"), b"other");
            set_mtime(&t.path("src/a"), 1_600_000_000);
        }
        if unlinked {
            fs::remove_file(t.path("elsewhere")).unwrap();
        }
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        let said = stderr_of(&output);
        assert_eq!(output.status.success(), !rewritten, "{said}");
        let changed = said.contains("source hardlink group changed during the copy");
        assert_eq!(changed, rewritten, "{said}");
        assert_eq!(t.path("dst/b").exists(), !rewritten);
    }
}

/// Nor does a move lose what was written to a source in this way.
#[cfg(debug_assertions)]
#[test]
fn a_move_loses_no_linked_sources_that_are_rewritten_in_their_time() {
    for unlinked in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/tree/a"), b"first");
        for other in ["src/tree/b", "elsewhere"] {
            fs::hard_link(t.path("src/tree/a"), t.path(other)).unwrap();
        }
        set_mtime(&t.path("src/tree/a"), 1_600_000_000);
        // So that it is not simply renamed.
        fs::create_dir_all(t.path("dst/tree")).unwrap();
        let (ready, resume) = (t.path("ready"), t.path("resume"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["mv", "--no-progress", "--copy-metadata=hardlinks"])
            .args([&t.s("src/tree"), "--into", &t.s("dst")])
            .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
            .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &resume)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "a file is published");
        write(&t.path("src/tree/a"), b"other");
        set_mtime(&t.path("src/tree/a"), 1_600_000_000);
        if unlinked {
            fs::remove_file(t.path("elsewhere")).unwrap();
        }
        release_confinement_barrier(&resume);
        let output = child.wait_with_output().unwrap();
        // It copies the file again, or else fails.
        assert_eq!(output.status.success(), !unlinked, "{output:?}");
        let stays = if unlinked { "src/tree" } else { "dst/tree" };
        for name in ["a", "b"] {
            assert_eq!(read(&t.path(stays).join(name)), b"other", "{output:?}");
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_kept_representative_whose_named_source_vanishes_fails_alone() {
    // Two named sources: a kept representative, and a new file. The
    // representative's source is removed while the receiver checks it; it
    // fails, and the new file is still copied.
    let t = Tmp::new();
    write(&t.path("src/a"), b"payload");
    fs::hard_link(t.path("src/a"), t.path("outside")).unwrap();
    run_ok(&["-aH", &t.s("src/a"), &t.s("dst/")]);
    write(&t.path("src/new"), b"new file");
    let mut command = compat_command();
    command.args([
        "-aH",
        "--no-progress",
        &t.s("src/a"),
        &t.s("src/new"),
        &t.s("dst/"),
    ]);
    let (child, continuation) = held_at_metadata_check(&t, command);
    fs::remove_file(t.path("src/a")).unwrap();
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    assert_eq!(read(&t.path("dst/new")), b"new file");
}

#[cfg(debug_assertions)]
#[test]
fn a_mapped_representative_whose_source_vanishes_is_reported_with_its_source_name() {
    // A mapping copies `alpha` to `stored`. The kept representative's
    // source vanishes during the copy, and its failure names the
    // manifest's source.
    let t = Tmp::new();
    write(&t.path("src/alpha"), b"payload");
    fs::hard_link(t.path("src/alpha"), t.path("outside")).unwrap();
    let manifest = serde_json::json!({
        "src": {"encoding": "utf-8", "value": "alpha"},
        "dst": {"encoding": "utf-8", "value": "stored"},
    })
    .to_string();
    write(&t.path("manifest.jsonl"), manifest.as_bytes());
    let mapped = |results: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.current_dir(t.path("")).args([
            "cp",
            "--no-progress",
            "--copy-metadata=hardlinks",
            "--mapping",
            "manifest.jsonl",
            "-C",
            "src",
            "--into",
            "dst",
            "--results",
            results,
        ]);
        command
    };
    assert_output_ok(&mapped("first.ndjson").run().unwrap());
    assert_eq!(read(&t.path("dst/stored")), b"payload");
    let (child, continuation) = held_at_metadata_check(&t, mapped("results.ndjson"));
    fs::remove_file(t.path("src/alpha")).unwrap();
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    let failed: Vec<serde_json::Value> = fs::read_to_string(t.path("results.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|record| record["type"] == "operation_result" && record["disposition"] == "failed")
        .collect();
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0]["dst"]["value"], "stored");
    assert_eq!(failed[0]["src"]["value"], "alpha");
}

/// Start `command`, held before the planner rechecks the representatives
/// it kept, and wait until it is held.
#[cfg(debug_assertions)]
fn held_at_recheck(t: &Tmp, mut command: Command) -> (std::process::Child, std::path::PathBuf) {
    let ready = t.path("recheck-ready");
    let continuation = t.path("recheck-continue");
    let mut child = command
        .env("SYQ_TEST_HARDLINK_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_HARDLINK_RECHECK_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "representative recheck");
    (child, continuation)
}

#[cfg(debug_assertions)]
#[test]
fn a_kept_representative_rewritten_within_its_second_is_copied_whole() {
    // The source's contents change and its time moves by a millisecond,
    // within the same second, before the planner rechecks it. The change
    // is seen, and the file is copied whole rather than matched on size
    // and time again, so the name the group gains gets the new contents.
    let t = Tmp::new();
    write(&t.path("src/a"), b"first");
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    set_mtime(&t.path("src/a"), 1_600_000_000);
    run_ok(&["-aH", &t.s("src/"), &t.s("dst/")]);
    fs::remove_file(t.path("dst/b")).unwrap();
    let (child, continuation) = held_at_recheck(&t, copy_recording_hardlinks(&t, &[], false));
    write(&t.path("src/a"), b"other");
    let file = fs::File::options()
        .write(true)
        .open(t.path("src/a"))
        .unwrap();
    file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_600_000_000_001))
        .unwrap();
    drop(file);
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    let events = fs::read_to_string(t.path("hardlink-events")).unwrap();
    assert!(events.contains("copied"), "{events}");
    assert_eq!(read(&t.path("dst/a")), b"other");
    assert_eq!(read(&t.path("dst/b")), b"other");
    assert_eq!(identity(&t.path("dst/a")), identity(&t.path("dst/b")));
}

#[cfg(debug_assertions)]
#[test]
fn a_changed_kept_representative_whose_destination_went_is_not_created_under_existing() {
    // `--existing` creates no file. After the receiver accepted the
    // representative, its source grows and its destination is removed. A
    // copy would be published at the name whatever it holds, so the
    // representative is not copied again: it fails, as a worker that had
    // kept it fails it, and the name stays absent.
    let t = Tmp::new();
    write(&t.path("src/a"), b"payload");
    fs::hard_link(t.path("src/a"), t.path("outside")).unwrap();
    run_ok(&["-aH", &t.s("src/"), &t.s("dst/")]);
    let (child, continuation) =
        held_at_recheck(&t, copy_recording_hardlinks(&t, &["--existing"], false));
    write(&t.path("src/a"), b"a longer payload");
    fs::remove_file(t.path("dst/a")).unwrap();
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    assert!(
        stderr_of(&output).contains("source changed during transfer"),
        "{}",
        stderr_of(&output)
    );
    assert!(!t.path("dst/a").exists());
}

#[cfg(debug_assertions)]
#[test]
fn a_kept_representative_on_a_full_destination_is_reported() {
    // The destination is full when the receiver checks the representative
    // the planner kept: the copy ends, and the representative is reported
    // with the capacity error, as a worker reported it.
    let t = Tmp::new();
    write(&t.path("src/a"), b"payload");
    fs::hard_link(t.path("src/a"), t.path("outside")).unwrap();
    let copy = |results: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--no-progress",
            "--copy-metadata=hardlinks",
            "--results",
            &t.s(results),
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ]);
        command
    };
    assert_output_ok(&copy("first.ndjson").run().unwrap());
    let output = copy("results.ndjson")
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "/a")
        .run()
        .unwrap();
    assert!(!output.status.success(), "{}", stderr_of(&output));
    let records: Vec<serde_json::Value> = fs::read_to_string(t.path("results.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        records
            .iter()
            .any(|record| record["type"] == "operation_result"
                && record["action"] == "transfer_file"
                && record["disposition"] == "failed"
                && record["dst"]["value"] == "a"
                && record["os_kind"] == "no_space"),
        "{records:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn a_kept_representative_rewritten_within_its_second_is_updated_in_place() {
    // As above, under `--in-place=update`, with a destination the receiver
    // may write in place (one name, owned by the receiving account): the
    // new contents are written into it, rather than replacing it.
    let t = Tmp::new();
    write(&t.path("src/a"), b"first");
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    set_mtime(&t.path("src/a"), 1_600_000_000);
    let copy = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--no-progress",
            "--copy-metadata=mtime,hardlinks",
            "--in-place=update",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ]);
        command
    };
    assert_output_ok(&copy().run().unwrap());
    fs::remove_file(t.path("dst/b")).unwrap();
    let before = identity(&t.path("dst/a"));
    let (child, continuation) = held_at_recheck(&t, copy());
    write(&t.path("src/a"), b"other");
    let file = fs::File::options()
        .write(true)
        .open(t.path("src/a"))
        .unwrap();
    file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_millis(1_600_000_000_001))
        .unwrap();
    drop(file);
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    assert_eq!(identity(&t.path("dst/a")), before);
    assert_eq!(identity(&t.path("dst/b")), before);
    assert_eq!(read(&t.path("dst/a")), b"other");
}

#[cfg(debug_assertions)]
#[test]
fn every_kept_representative_in_a_batch_that_fills_the_destination_is_reported() {
    // In one batch, one representative's check fails and another's finds
    // the destination full: the copy ends, and both are reported.
    let t = Tmp::new();
    for name in ["a-meta", "z-full"] {
        write(&t.path(&format!("src/{name}")), b"payload");
        fs::hard_link(
            t.path(&format!("src/{name}")),
            t.path(&format!("outside-{name}")),
        )
        .unwrap();
    }
    let copy = |results: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--no-progress",
            "--copy-metadata=hardlinks",
            "--results",
            &t.s(results),
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ]);
        command
    };
    assert_output_ok(&copy("first.ndjson").run().unwrap());
    let output = copy("results.ndjson")
        .env("SYQ_TEST_FAIL_SETMETA", "/a-meta")
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "/z-full")
        .run()
        .unwrap();
    assert!(!output.status.success(), "{}", stderr_of(&output));
    let failed: Vec<String> = fs::read_to_string(t.path("results.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|record| record["type"] == "operation_result" && record["disposition"] == "failed")
        .map(|record| record["dst"]["value"].as_str().unwrap().to_owned())
        .collect();
    assert!(failed.contains(&"a-meta".to_owned()), "{failed:?}");
    assert!(failed.contains(&"z-full".to_owned()), "{failed:?}");
}

#[cfg(debug_assertions)]
#[test]
fn failed_kept_representatives_of_named_sources_are_reported_when_the_destination_fills() {
    // Two named sources, planned in batches of their own: one's check
    // fails, and the other's finds the destination full. The copy ends,
    // and both are reported.
    let t = Tmp::new();
    for name in ["a-meta", "z-full"] {
        write(&t.path(&format!("src/{name}")), b"payload");
        fs::hard_link(
            t.path(&format!("src/{name}")),
            t.path(&format!("outside-{name}")),
        )
        .unwrap();
    }
    let copy = |results: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--no-progress",
            "--performance-tuning=workers=1",
            "--copy-metadata=mtime,hardlinks",
            "--results",
            &t.s(results),
            &t.s("src/a-meta"),
            &t.s("src/z-full"),
            "--into",
            &t.s("dst"),
        ]);
        command
    };
    assert_output_ok(&copy("first.ndjson").run().unwrap());
    let output = copy("results.ndjson")
        .env("SYQ_TEST_FAIL_SETMETA", "/a-meta")
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "/z-full")
        .run()
        .unwrap();
    assert!(!output.status.success(), "{}", stderr_of(&output));
    let failed: Vec<String> = fs::read_to_string(t.path("results.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .filter(|record| record["type"] == "operation_result" && record["disposition"] == "failed")
        .map(|record| record["dst"]["value"].as_str().unwrap().to_owned())
        .collect();
    assert!(failed.contains(&"a-meta".to_owned()), "{failed:?}");
    assert!(failed.contains(&"z-full".to_owned()), "{failed:?}");
}

#[test]
fn a_mapping_with_conflicting_metadata_leaves_an_existing_representative_alone() {
    // The destination already holds the representative, with matching
    // contents and time. A later alias asks for other metadata, so the copy
    // is refused, and refused before it changed anything: the existing
    // file keeps its mode, wherever the conflicting alias comes.
    for padding in [0, 4500] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"payload");
        fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
        set_mtime(&t.path("src/a"), 1_600_000_000);
        write(&t.path("dst/a"), b"payload");
        set_mtime(&t.path("dst/a"), 1_600_000_000);
        fs::set_permissions(t.path("dst/a"), fs::Permissions::from_mode(0o640)).unwrap();
        let entry = |source: &str, destination: &str, mode: u32| {
            serde_json::json!({"src":{"encoding":"utf-8","value":source},"dst":{"encoding":"utf-8","value":destination},"metadata":{"mode":mode}}).to_string()
        };
        let mut entries = vec![entry("a", "a", 0o600)];
        for index in 0..padding {
            entries.push(entry("a", &format!("padding-{index:04}"), 0o600));
        }
        entries.push(entry("b", "b", 0o644));
        let manifest = entries.join("\n");
        let output = syq_cp_in(
            &t.path(""),
            &[
                "--copy-metadata=mtime,hardlinks",
                "--if-exists=update",
                "--mapping-fd",
                "0",
                "-C",
                "src",
                "--into",
                "dst",
            ],
            Some(manifest.as_bytes()),
        );
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("conflicting destination metadata"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            fs::metadata(t.path("dst/a")).unwrap().mode() & 0o777,
            0o640,
            "padding {padding}"
        );
        assert!(!t.path("dst/b").exists());
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_source_whose_mode_changes_between_its_names_leaves_the_existing_file_alone() {
    // The scan sees the source's first name with one mode and, once the
    // mode changes, its second name with another: the group's metadata
    // conflicts and the copy is refused, before any name of the group is
    // changed. The existing destination file keeps its mode, whether it
    // needed a change (0640 here) or already matched the first name.
    for existing in [0o640, 0o600] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"payload");
        fs::create_dir_all(t.path("src/later/nested")).unwrap();
        fs::hard_link(t.path("src/a"), t.path("src/later/nested/b")).unwrap();
        fs::set_permissions(t.path("src/a"), fs::Permissions::from_mode(0o600)).unwrap();
        set_mtime(&t.path("src/a"), 1_600_000_000);
        write(&t.path("dst/a"), b"payload");
        set_mtime(&t.path("dst/a"), 1_600_000_000);
        fs::set_permissions(t.path("dst/a"), fs::Permissions::from_mode(existing)).unwrap();
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut child = compat_command()
            .args(["-aH", "--no-progress", &t.s("src/"), &t.s("dst/")])
            .env("SYQ_TEST_HOLD_SOURCE_SCAN_DIRECTORY", "later")
            .env("SYQ_TEST_SOURCE_SCAN_DIRECTORY_READY_FILE", &ready)
            .env(
                "SYQ_TEST_SOURCE_SCAN_DIRECTORY_CONTINUE_FILE",
                &continuation,
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "source scan of later");
        fs::set_permissions(t.path("src/a"), fs::Permissions::from_mode(0o660)).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{}", stderr_of(&output));
        assert!(
            stderr_of(&output).contains("conflicting destination metadata"),
            "{}",
            stderr_of(&output)
        );
        assert_eq!(
            fs::metadata(t.path("dst/a")).unwrap().mode() & 0o777,
            existing,
            "{existing:o}"
        );
        assert!(!t.path("dst/later/nested/b").exists());
    }
}

#[cfg(debug_assertions)]
#[test]
fn kept_representatives_of_separately_named_sources_are_checked_together() {
    // Each named source is planned in a batch of its own; the checks of
    // the representatives the planner keeps wait for none of them, and go
    // together once planning ends.
    let t = Tmp::new();
    for name in ["a", "b", "c"] {
        write(&t.path(&format!("src/{name}")), name.as_bytes());
        fs::hard_link(
            t.path(&format!("src/{name}")),
            t.path(&format!("outside-{name}")),
        )
        .unwrap();
    }
    let copy = || {
        let mut command = compat_command();
        command.args([
            "-aH",
            "--no-progress",
            &t.s("src/a"),
            &t.s("src/b"),
            &t.s("src/c"),
            &t.s("dst/"),
        ]);
        let _ = fs::remove_file(t.path("hardlink-events"));
        command.env("SYQ_TEST_HARDLINK_EVENTS", t.path("hardlink-events"));
        command
    };
    assert_output_ok(&copy().run().unwrap());
    assert_output_ok(&copy().run().unwrap());
    let events = fs::read_to_string(t.path("hardlink-events")).unwrap();
    assert_eq!(
        events
            .lines()
            .filter(|line| line.starts_with("check"))
            .collect::<Vec<_>>(),
        ["check 3"],
        "{events}"
    );
    assert_eq!(events.matches("kept").count(), 3, "{events}");
}

#[cfg(debug_assertions)]
#[test]
fn a_kept_representative_whose_source_vanished_is_not_handed_on() {
    // The source of a kept representative is gone when the planner checks
    // it again. It fails there: given to a worker as the scan found it, a
    // file that then took its name with the same size and time would be
    // kept.
    let t = Tmp::new();
    write(&t.path("src/a"), b"first");
    fs::hard_link(t.path("src/a"), t.path("outside")).unwrap();
    run_ok(&["-aH", &t.s("src/"), &t.s("dst/")]);
    let (child, continuation) = held_at_recheck(&t, copy_recording_hardlinks(&t, &[], false));
    fs::rename(t.path("src/a"), t.path("moved")).unwrap();
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    assert!(
        stderr_of(&output).contains("source changed during transfer (or vanished)"),
        "{}",
        stderr_of(&output)
    );
    let events = fs::read_to_string(t.path("hardlink-events")).unwrap();
    assert!(
        events.contains("kept") && events.contains("failed"),
        "{events}"
    );
    assert!(!events.contains("worker"), "{events}");
    assert_eq!(read(&t.path("dst/a")), b"first");
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn kept_representatives_with_xattrs_keep_their_attributes_and_recheck_changes() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let try_set_user_xattr =
        |path: &Path, name: &str, value: &[u8]| -> Result<(), std::io::Error> {
            let path = CString::new(path.as_os_str().as_bytes()).unwrap();
            let name = CString::new(name).unwrap();
            let rc = unsafe {
                libc::lsetxattr(
                    path.as_ptr(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        };
    let set_user_xattr = |path: &Path, name: &str, value: &[u8]| {
        try_set_user_xattr(path, name, value).unwrap();
    };
    let get_user_xattr = |path: &Path, name: &str| -> Vec<u8> {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = CString::new(name).unwrap();
        let mut value = vec![0u8; 4096];
        let count = unsafe {
            libc::lgetxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_mut_ptr().cast(),
                value.len(),
            )
        };
        assert!(count >= 0, "{}", std::io::Error::last_os_error());
        value.truncate(count as usize);
        value
    };

    let t = Tmp::new();
    // 1,600 * 2,800 B = 4.48 MB > SOURCE_BATCH_PATH_BYTES (4 MiB), while each
    // attribute fits within an ext4 4 KiB xattr block. Destination checks go in
    // one part (`check 1600`) because `kept_parts(..., false)` bounds them by
    // path overhead, while source rechecks split across multiple parts.
    const GROUPS: usize = 1600;
    let payload = vec![b'x'; 2800];
    for i in 0..GROUPS {
        let rep = t.path(&format!("src/g{i:04}"));
        write(&rep, format!("payload-{i:04}").as_bytes());
        if i == 0 {
            if let Err(error) = try_set_user_xattr(&rep, "user.test", &payload) {
                if error
                    .raw_os_error()
                    .is_some_and(|code| code == libc::ENOTSUP || code == libc::EOPNOTSUPP)
                {
                    eprintln!("skipping: extended attributes not supported ({error})");
                    return;
                }
                panic!("{error}");
            }
        } else {
            set_user_xattr(&rep, "user.test", &payload);
        }
        fs::hard_link(&rep, t.path(&format!("src/g{i:04}.link"))).unwrap();
    }
    assert_output_ok(&copy_recording_hardlinks(&t, &["-X"], true).run().unwrap());
    let before_inodes: Vec<_> = (0..GROUPS)
        .map(|i| identity(&t.path(&format!("dst/g{i:04}"))))
        .collect();

    assert_output_ok(&copy_recording_hardlinks(&t, &["-X"], true).run().unwrap());
    let events = fs::read_to_string(t.path("hardlink-events")).unwrap();
    let checks: Vec<_> = events
        .lines()
        .filter(|line| line.starts_with("check"))
        .collect();
    assert_eq!(checks, ["check 1600"], "{events}");
    assert_eq!(events.matches("kept").count(), GROUPS, "{events}");
    assert!(!events.contains("worker"), "{events}");
    for (i, &before) in before_inodes.iter().enumerate() {
        let rep = t.path(&format!("dst/g{i:04}"));
        let link = t.path(&format!("dst/g{i:04}.link"));
        assert_eq!(identity(&rep), before);
        assert_eq!(identity(&link), before);
        assert_eq!(get_user_xattr(&rep, "user.test"), payload);
    }

    let updated = vec![b'y'; 2800];
    set_user_xattr(&t.path("src/g0000"), "user.test", &updated);
    assert_output_ok(&copy_recording_hardlinks(&t, &["-X"], true).run().unwrap());
    let events = fs::read_to_string(t.path("hardlink-events")).unwrap();
    let checks: Vec<_> = events
        .lines()
        .filter(|line| line.starts_with("check"))
        .collect();
    assert_eq!(checks, ["check 1599"], "{events}");
    assert_eq!(events.matches("kept").count(), GROUPS - 1, "{events}");
    assert_eq!(get_user_xattr(&t.path("dst/g0000"), "user.test"), updated);
    assert_eq!(
        identity(&t.path("dst/g0000")),
        identity(&t.path("dst/g0000.link"))
    );
}

#[test]
fn small_ssh_upload_does_not_replace_a_protected_link_on_a_quick_match() {
    for identical in [false, true] {
        let t = Tmp::new();
        let ssh = fake_ssh(&t);
        let source = t.path("src");
        let target = t.path("dst");
        let alias = t.path("outside");
        let old = if identical { b"yes" } else { b"no!" };
        write(&source, b"yes");
        write(&target, old);
        fs::hard_link(&target, &alias).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).unwrap();
        for path in [&target, &source] {
            set_mtime(path, 1_000_000_000);
        }
        let before = identity(&target);
        for (flag, results) in [("-nv", "preview"), ("-v", "live")] {
            let out = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args([
                    "cp",
                    "--no-tcp",
                    "--syq-path",
                    env!("CARGO_BIN_EXE_syq"),
                    "--rsh",
                ])
                .arg(&ssh)
                .arg(&source)
                .args(["--to", "host", "--as"])
                .arg(&target)
                .args([
                    "--copy-metadata=permissions",
                    "--if-exists=error-if-different",
                    flag,
                    "--results",
                ])
                .arg(t.path(results))
                .env("FAKE_REMOTE_HOME", t.path("home"))
                .env("FAKE_REMOTE_BIN", t.path("bin"))
                .env("FAKE_RSH_LOG", t.path("ssh.log"))
                .run()
                .unwrap();
            let code = if identical { 0 } else { 23 };
            assert_eq!(out.status.code(), Some(code), "{flag} {out:?}");
            let records: Vec<serde_json::Value> = fs::read_to_string(t.path(results))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            let summary = records.last().unwrap();
            assert_eq!(summary["type"], "result");
            assert_eq!(summary["exit_code"], code);
            if !identical {
                assert!(
                    stderr_of(&out).contains("destination contents differ"),
                    "{out:?}"
                );
                assert_eq!(summary["files_transferred"], 0);
                let operations: Vec<_> = records
                    .iter()
                    .filter(|r| r["type"] == "operation_result")
                    .map(|r| r["disposition"].as_str().unwrap())
                    .collect();
                if flag == "-v" {
                    assert_eq!(operations, ["failed"]);
                } else {
                    assert!(operations.is_empty());
                }
            }
            let replaced = identical && flag == "-v";
            assert_eq!(identity(&target) != before, replaced);
            assert_eq!(
                fs::metadata(&target).unwrap().mode() & 0o777,
                if replaced { 0o644 } else { 0o600 }
            );
            assert_eq!(identity(&alias), before);
            assert_eq!(fs::metadata(&alias).unwrap().mode() & 0o777, 0o600);
            assert_eq!(read(&alias), old);
            assert_eq!(read(&target), old);
        }
    }
}

/// Groups of two names that a copy finds changed at the destination in
/// different ways, and what they are there.
#[cfg(debug_assertions)]
fn changed_groups(t: &Tmp) {
    let name = |side: &str, group: &str, name: &str| t.path(&format!("{side}/{group}/{name}"));
    let pair = |side: &str, group: &str, data: &[u8], time: i64| {
        write(&name(side, group, "a"), data);
        set_mtime(&name(side, group, "a"), time);
        fs::hard_link(name(side, group, "a"), name(side, group, "b")).unwrap();
    };
    let source = prng(300_000, 5);
    let mut edited = source.clone();
    edited[150_000] ^= 1;
    for group in [
        "times", "edited", "longer", "separate", "set-id", "alone", "missing", "shared-1",
        "shared-2", "modes", "new",
    ] {
        pair("src", group, &source, 1_600_000_000);
    }
    // Large enough to be streamed: one new, and one with no block in common.
    let large = prng(3 << 20, 6);
    for group in ["large-new", "large-changed"] {
        pair("src", group, &large, 1_600_000_000);
    }
    pair("dst", "large-changed", &prng(3 << 20, 7), 1_500_000_000);
    pair("dst", "times", &source, 1_500_000_000);
    pair("dst", "edited", &edited, 1_500_000_000);
    pair(
        "dst",
        "longer",
        &[&source[..], b"more"].concat(),
        1_500_000_000,
    );
    pair("dst", "set-id", &edited, 1_500_000_000);
    fs::set_permissions(
        name("dst", "set-id", "a"),
        fs::Permissions::from_mode(0o6755),
    )
    .unwrap();
    for file in ["a", "b"] {
        write(&name("dst", "separate", file), &source);
        set_mtime(&name("dst", "separate", file), 1_500_000_000);
    }
    // One name, so that `--inplace` writes into it.
    write(&name("dst", "alone", "a"), &edited);
    set_mtime(&name("dst", "alone", "a"), 1_500_000_000);
    write(&name("dst", "missing", "b"), &source);
    // Two groups of the source are one file at the destination.
    pair("dst", "shared-1", &source, 1_500_000_000);
    fs::create_dir_all(t.path("dst/shared-2")).unwrap();
    for file in ["a", "b"] {
        fs::hard_link(name("dst", "shared-1", "a"), name("dst", "shared-2", file)).unwrap();
    }
    // Kept for its size and time, although its contents differ.
    write(&name("dst", "modes", "a"), &edited);
    set_mtime(&name("dst", "modes", "a"), 1_600_000_000);
    fs::set_permissions(name("dst", "modes", "a"), fs::Permissions::from_mode(0o600)).unwrap();
}

/// Each name with its mode, time and contents, and the first name of the
/// same file.
#[cfg(debug_assertions)]
fn linked_names(root: &Path) -> Vec<(String, String, u32, i64, Vec<u8>)> {
    let mut first = std::collections::HashMap::new();
    let mut names = Vec::new();
    let mut directories: Vec<_> = fs::read_dir(root).unwrap().map(|e| e.unwrap()).collect();
    directories.sort_by_key(|entry| entry.file_name());
    for directory in directories {
        for file in ["a", "b"] {
            let name = format!("{}/{file}", directory.file_name().to_str().unwrap());
            let path = root.join(&name);
            let Ok(metadata) = fs::metadata(&path) else {
                continue;
            };
            let first = first.entry(identity(&path)).or_insert(name.clone()).clone();
            names.push((
                name,
                first,
                metadata.mode() & 0o7777,
                metadata.mtime(),
                read(&path),
            ));
        }
    }
    names
}

#[cfg(debug_assertions)]
#[test]
fn changed_hardlink_groups_end_the_same_compared_together_or_one_by_one() {
    // `-rtH` keeps the set-ID bits of a file it replaces, as `-aH` does not.
    for (pull, options) in [
        (false, &["-aH"][..]),
        (true, &["-aH"]),
        (false, &["-aH", "-W"]),
        (false, &["-aH", "--checksum"]),
        (false, &["-aH", "--inplace"]),
        (false, &["-rtH"]),
    ] {
        let copy = |together: bool| {
            let t = Tmp::new();
            changed_groups(&t);
            let (mut src, mut dst) = (t.s("src/"), t.s("dst/"));
            if pull {
                src.insert_str(0, "host:");
            } else {
                dst.insert_str(0, "host:");
            }
            // Any tuning option would keep new files from being streamed.
            let mut command = compat_command();
            command
                .args(options)
                .arg("-e")
                .arg(fake_rsh(&t))
                .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
                .args(["--syq-no-tcp", "--no-progress"])
                .args(["--resource-limits=workers=1", &src, &dst])
                .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                .env("FAKE_RSH_LOG", t.path("rsh.log"))
                .env("XDG_CONFIG_HOME", t.path("config"))
                .env("XDG_CACHE_HOME", t.path("cache"))
                .env("SYQ_TEST_REGISTERED_STATS", t.path("stats"))
                .env("SYQ_DEBUG", "1");
            if !together && options.contains(&"-W") {
                // Nothing is compared, so keep the files out of batches.
                command.arg("--performance-tuning=copy-path=ranges");
            } else if !together {
                command.env("SYQ_TEST_PER_FILE_COMPARISON", "1");
            }
            let alone = identity(&t.path("dst/alone/a"));
            let output = command.run().unwrap();
            assert_output_ok(&output);
            let written_in_place = identity(&t.path("dst/alone/a")) == alone;
            assert_eq!(written_in_place, options.contains(&"--inplace"));
            let source = linked_names(&t.path("src"));
            let names = linked_names(&t.path("dst"));
            let links = |names: &[(String, String, u32, i64, Vec<u8>)]| -> Vec<_> {
                names
                    .iter()
                    .map(|(name, first, ..)| (name.clone(), first.clone()))
                    .collect()
            };
            assert_eq!(links(&names), links(&source), "{options:?}");
            for (copied, expected) in names.iter().zip(&source) {
                // Not read, unless asked to compare contents.
                if !copied.0.starts_with("modes/") || options.contains(&"--checksum") {
                    assert!(copied.4 == expected.4, "{options:?} {}", copied.0);
                }
            }
            let checks: Vec<usize> = fs::read_to_string(t.path("stats"))
                .unwrap()
                .lines()
                .map(|line| line.parse().unwrap())
                .collect();
            let streamed = tuning_observed(&output)["streamed_patches"].clone();
            (names, checks, streamed)
        };
        let (together, grouped_checks, streamed) = copy(true);
        let (alone, single_checks, _) = copy(false);
        assert!(together == alone, "{options:?}");
        // Without block reuse nothing is compared first.
        assert!(
            options.contains(&"-W") || grouped_checks.len() < single_checks.len(),
            "{options:?}: {grouped_checks:?} {single_checks:?}"
        );
        if options == ["-aH"] {
            // The large new file, and in an upload the changed one too.
            let least = if pull { 1 } else { 2 };
            assert!(streamed.as_u64() >= Some(least), "pull {pull}: {streamed}");
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn a_representative_replaced_while_its_group_is_compared_ends_the_same_either_way() {
    // At its last check, the source of a representative is either rewritten
    // or replaced by a file of its own. Its other name is then linked to the
    // new contents, or fails.
    for replaced in [false, true] {
        let copy = |together: bool| {
            let t = Tmp::new();
            for group in ["one", "two"] {
                let source = t.path(&format!("src/{group}/a"));
                write(&source, b"first contents");
                set_mtime(&source, 1_600_000_000);
                fs::hard_link(&source, t.path(&format!("src/{group}/b"))).unwrap();
                write(&t.path(&format!("dst/{group}/a")), b"older contents");
                set_mtime(&t.path(&format!("dst/{group}/a")), 1_500_000_000);
            }
            let (ready, go) = (t.path("ready"), t.path("continue"));
            let mut command = copy_recording_hardlinks(&t, &[], true);
            command
                .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
                .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
                .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &go)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if !together {
                command.env("SYQ_TEST_PER_FILE_COMPARISON", "1");
            }
            let mut child = command.spawn().unwrap();
            wait_for_confinement_marker(&mut child, &ready, "representative compared");
            for group in ["one", "two"] {
                let source = t.path(&format!("src/{group}/a"));
                if replaced {
                    fs::remove_file(&source).unwrap();
                }
                write(&source, b"other contents");
            }
            release_confinement_barrier(&go);
            let output = child.wait_with_output().unwrap();
            let names = linked_names(&t.path("dst"))
                .into_iter()
                .map(|(name, first, mode, _, data)| (name, first, mode, data))
                .collect::<Vec<_>>();
            for (name, _, _, data) in &names {
                assert_eq!(
                    data, b"other contents",
                    "{name}, replaced {replaced}, together {together}: {output:?}"
                );
            }
            (output.status.code(), names)
        };
        let together = copy(true);
        assert_eq!(together, copy(false), "replaced {replaced}");
        assert_eq!(together.0 == Some(0), !replaced);
    }
}

#[test]
fn a_hardlinked_file_to_replace_is_sent_whole_without_block_reuse() {
    // The contents match, but the file has another name at the destination
    // and needs another time, so that a new file takes its place.
    for (options, sent) in [(&["-W", "--checksum"][..], 300_000), (&["--checksum"], 0)] {
        let t = Tmp::new();
        let data = prng(300_000, 10);
        for (side, time) in [("src", 1_600_000_000), ("dst", 1_500_000_000)] {
            write(&t.path(&format!("{side}/a")), &data);
            set_mtime(&t.path(&format!("{side}/a")), time);
            fs::hard_link(t.path(&format!("{side}/a")), t.path(&format!("{side}/b"))).unwrap();
        }
        let old = identity(&t.path("dst/a"));
        let (src, dst) = (t.s("src/"), format!("host:{}", t.s("dst/")));
        let args = ["-aH", "--stats", "--rsync-path", env!("CARGO_BIN_EXE_syq")];
        let args = [&args[..], options, &[&src, &dst]].concat();
        let output = remote_syq_command(&t, &fake_rsh(&t), &args).run().unwrap();
        assert_output_ok(&output);
        assert_eq!(bytes_transferred(&output), sent, "{options:?}");
        assert_eq!(identity(&t.path("dst/a")), identity(&t.path("dst/b")));
        assert_ne!(identity(&t.path("dst/a")), old);
        assert!(read(&t.path("dst/a")) == data);
    }
}

/// What `--stats` says was sent.
fn bytes_transferred(output: &Output) -> u64 {
    let stats = String::from_utf8_lossy(&output.stdout);
    let bytes = stats
        .lines()
        .find_map(|line| line.trim().strip_prefix("bytes transferred:"))
        .unwrap_or_else(|| panic!("no bytes transferred in {stats}"));
    bytes.trim().replace(',', "").parse().unwrap()
}

#[test]
fn a_whole_file_update_of_a_hardlinked_file_resumes_its_partial() {
    let t = Tmp::new();
    let data = prng(2 << 20, 8);
    write(&t.path("src/a"), &data);
    set_mtime(&t.path("src/a"), 1_600_000_000);
    fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
    write(&t.path("dst/a"), &prng(2 << 20, 9));
    set_mtime(&t.path("dst/a"), 1_500_000_000);
    let partial = t.path("dst/.a.syq-tmp.aaaaaaaaaaaaaaaa");
    write(&partial, &data);
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();
    let (src, dst) = (t.s("src/"), format!("host:{}", t.s("dst/")));
    let args = [
        "-aH",
        "-W",
        "--stats",
        "--rsync-path",
        env!("CARGO_BIN_EXE_syq"),
    ];
    let output = remote_syq_command(&t, &fake_rsh(&t), &[&args[..], &[&src, &dst]].concat())
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(bytes_transferred(&output), 0);
    assert!(read(&t.path("dst/a")) == data);
    assert_eq!(identity(&t.path("dst/a")), identity(&t.path("dst/b")));
    assert_earlier_partial_removed_where_possible(&partial);
}
