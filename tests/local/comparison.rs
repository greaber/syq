use super::*;
use std::os::unix::fs::symlink;

fn run(t: &Tmp, args: &[&str], code: i32) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(args)
        .current_dir(&t.0)
        .run()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// Run syq where a process may open at most 256 files.
fn run_with_few_descriptors(t: &Tmp, arguments: &[&str]) {
    use std::os::unix::process::CommandExt;
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.args(arguments).current_dir(&t.0);
    // syq raises a low soft limit to the hard one, so lower both.
    // getrlimit and setrlimit are async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_max = limit.rlim_max.min(256);
            limit.rlim_cur = limit.rlim_max;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.run().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A comparison that hashes nothing starts no hashing workers, so it needs
/// no descriptors for them: it runs where a shell or a container permits
/// 256 open files, whatever the number of processors.
#[test]
fn comparisons_without_hashing_run_under_a_low_descriptor_limit() {
    let t = Tmp::new();
    for dir in ["one", "two"] {
        write(&t.path(&format!("{dir}/a/f")), b"file");
        set_mtime(&t.path(&format!("{dir}/a/f")), 5);
    }
    for arguments in [
        &["diff", "one", "two"][..],
        &["diff", "--compare", "size", "one", "two"],
    ] {
        run_with_few_descriptors(&t, arguments);
    }
}

/// Hashing opens the files it reads and nothing for its threads.
#[test]
fn comparisons_of_contents_run_under_a_low_descriptor_limit() {
    let t = Tmp::new();
    for tree in ["one", "two"] {
        for index in 0..400 {
            write(&t.path(&format!("{tree}/d{}/f{index}", index % 9)), b"file");
        }
    }
    run_with_few_descriptors(&t, &["diff", "--compare", "hash", "one", "two"]);
    run_with_few_descriptors(&t, &["manifest", "create", "inventory", "one"]);
    run_with_few_descriptors(&t, &["manifest", "verify", "inventory", "two"]);
}

#[test]
fn metadata_content_and_output_status() {
    let t = Tmp::new();
    for dir in ["one", "two"] {
        write(&t.path(&format!("{dir}/a/f")), b"file");
        write(&t.path(&format!("{dir}/a-")), b"old");
        set_mtime(&t.path(&format!("{dir}/a-")), 5);
        set_mtime(&t.path(&format!("{dir}/a/f")), 5);
        symlink("missing", t.path(&format!("{dir}/link"))).unwrap();
    }
    run(&t, &["diff", "one", "two"], 0);
    set_mtime(&t.path("two/a/f"), 6);
    run(&t, &["diff", "--srcs-in", "one", "--into", "two"], 1);
    run(&t, &["diff", "--compare", "hash", "one", "two"], 0);
    run(&t, &["diff", "--compare", "size", "one", "two"], 0);
    write(&t.path("two/a-"), b"new");
    write(&t.path("one/a/left"), b"L");
    write(&t.path("two/right"), b"R");
    fs::remove_file(t.path("two/link")).unwrap();
    fs::create_dir(t.path("two/link")).unwrap();
    let out = run(
        &t,
        &[
            "diff",
            "--compare",
            "hash",
            "-C",
            ".",
            "one",
            "--as",
            "two",
            "--json",
        ],
        1,
    );
    let rows: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    let pairs: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r["status"].as_str().unwrap(),
                r["path"]["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        pairs,
        [
            ("modified", "a-"),
            ("only-left", "a/left"),
            ("kind-changed", "link"),
            ("only-right", "right")
        ]
    );
    run(
        &t,
        &[
            "diff",
            "--where",
            "src.path = 'a/f'",
            "--ignore",
            "link",
            "--compare",
            "hash",
            "one",
            "two",
        ],
        0,
    );
    write(&t.path("rules"), b"link\na-\nright\n");
    run(
        &t,
        &[
            "diff",
            "--compare",
            "hash",
            "--ignore-from",
            "rules",
            "--ignore",
            "left",
            "one",
            "two",
        ],
        0,
    );
    run(
        &t,
        &[
            "diff",
            "--compare",
            "hash",
            "--ignore",
            "a-",
            "one/a-",
            "two/a-",
        ],
        0,
    );
    run(
        &t,
        &[
            "diff",
            "--compare",
            "hash",
            "--where",
            "src.path = 'a-'",
            "one/a-",
            "two/a-",
        ],
        1,
    );
    run(&t, &["diff", "missing", "one"], 2);
    run(
        &t,
        &[
            "diff",
            "--compare",
            "hash",
            "--compare",
            "size",
            "one",
            "two",
        ],
        2,
    );
}

#[test]
fn streaming_manifest_detects_changes_and_truncation() {
    let t = Tmp::new();
    let data: Vec<_> = (0..(8 << 20) + 125).map(|i| (i % 251) as u8).collect();
    write(&t.path("src/big"), &data);
    write(&t.path("src/other"), b"other");
    for algo in ["blake3", "sha256"] {
        let args = ["manifest", "create", algo, "--compare", algo, "src"];
        run(&t, &args, 0);
        let text = fs::read_to_string(t.path(algo)).unwrap();
        let digest = if algo == "sha256" {
            Sha256::digest(&data)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        } else {
            blake3::hash(&data).to_hex().to_string()
        };
        assert!(text.contains(&digest));
        run(&t, &["manifest", "verify", algo, "src"], 0);
        for compare in ["rehash", "hash,rehash", &format!("{algo},rehash")] {
            run(
                &t,
                &["manifest", "verify", algo, "src", "--compare", compare],
                0,
            );
        }
        let other = if algo == "sha256" { "blake3" } else { "sha256" };
        let out = run(
            &t,
            &[
                "manifest",
                "verify",
                algo,
                "src",
                "--compare",
                &format!("{other},rehash"),
            ],
            2,
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("differs from manifest"));
        run(&t, &args, 2);
        let truncated = text.rsplit_once("{\"entries\"").unwrap().0;
        write(&t.path("cut"), truncated.as_bytes());
        let error = run(&t, &["manifest", "verify", "cut", "src"], 2);
        assert!(String::from_utf8_lossy(&error.stderr).contains("manifest line 5"));
    }
    write(&t.path("src/big"), b"short");
    write(&t.path("src/other"), b"still");
    write(&t.path("src/extra"), b"x");
    let out = run(&t, &["manifest", "verify", "blake3", "src"], 1);
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "size-mismatch\tbig\nextra\textra\nhash-mismatch\tother\n"
    );
    fs::remove_file(t.path("src/big")).unwrap();
    let out = run(&t, &["manifest", "verify", "blake3", "src"], 1);
    assert!(out.stdout.starts_with(b"missing\tbig\n"));
    run(&t, &["manifest", "create", "src/out", "src"], 2);
    assert!(!t.path("src/out").exists());
    run(&t, &["manifest", "create", "invalid/.", "src"], 2);
    assert!(!t.path("invalid").exists());
}

#[test]
fn ssh_pair_and_manifest_exchange_only_metadata_and_digests() {
    let t = Tmp::new();
    let rsh = t.path("rsh");
    executable(
        &rsh,
        br#"#!/usr/bin/env python3
import os, subprocess, sys
p = subprocess.Popen(["/bin/sh", "-c", sys.argv[-1]], stdout=subprocess.PIPE)
count = 0
while True:
    data = os.read(p.stdout.fileno(), 65536)
    if not data:
        break
    count += len(data)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
with open(os.environ["HELPER_BYTES"], "a") as f:
    print(count, file=f)
sys.exit(p.wait())
"#,
    );
    let data: Vec<_> = (0..(9 << 20)).map(|i| (i % 251) as u8).collect();
    for dir in ["one", "two"] {
        write(&t.path(&format!("{dir}/data")), &data);
    }
    let call = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .arg("--rsh")
            .arg(&rsh)
            .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq")])
            .env("HELPER_BYTES", t.path("frames"))
            .env("SYQ_TEST_FAIL_READ_RANGE", "1")
            .current_dir(&t.0)
            .run()
            .unwrap();
        assert_output_ok(&out);
    };
    symlink("one", t.path("remote-link")).unwrap();
    call(&[
        "diff",
        "--compare",
        "hash",
        "--follow",
        "--from",
        "left",
        "remote-link",
        "--to",
        "right",
        "two",
    ]);
    call(&["manifest", "create", "--on", "left", "inventory", "one"]);
    call(&["manifest", "verify", "--on", "right", "inventory", "two"]);
    let counts = fs::read_to_string(t.path("frames")).unwrap();
    let bytes: usize = counts.lines().map(|s| s.parse::<usize>().unwrap()).sum();
    assert!((1..100_000).contains(&bytes), "helpers sent {bytes} bytes");
}

/// A filter that would leave out the operand itself does not hide that it is
/// no directory: nothing was compared, so nothing may look like a match.
#[test]
fn a_filter_does_not_hide_an_operand_that_is_no_directory() {
    let t = Tmp::new();
    write(&t.path("real/file.txt"), b"data");
    write(&t.path("file.log"), b"data");
    symlink("real", t.path("link")).unwrap();
    let rsh = t.path("rsh");
    executable(
        &rsh,
        b"#!/bin/sh\nfor last; do :; done\nexec /bin/sh -c \"$last\"\n",
    );
    let filter = ["--where", r#"src.extension = "txt""#];
    let remote = [
        "--rsh",
        rsh.to_str().unwrap(),
        "--no-tcp",
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
    ];
    for (operand, message) in [
        ("link", "link is a symlink; pass --follow"),
        ("file.log", "expected a directory at file.log"),
    ] {
        for host in [&[][..], &remote] {
            let mut diff = vec!["diff", "--compare", "hash", "--srcs-in", operand];
            let mut create = vec!["manifest", "create", "inventory", "--srcs-in", operand];
            if !host.is_empty() {
                diff.extend(["--from", "host"]);
                create.extend(["--on", "host"]);
            }
            for command in [&mut diff, &mut create] {
                command.extend(filter);
                command.extend(host);
            }
            diff.extend(["--as", "real"]);
            for command in [diff, create] {
                let error = String::from_utf8(run(&t, &command, 2).stderr).unwrap();
                assert!(error.contains(message), "{command:?}: {error}");
            }
            assert!(!t.path("inventory").exists());
        }
    }
}

/// The helper hashes the tree it scans. Contents of a tree of any size then
/// cost no connection beyond the one that lists it, and no round trip for
/// each file.
#[test]
fn hashing_a_remote_tree_takes_one_connection() {
    let t = Tmp::new();
    let rsh = t.path("rsh");
    executable(
        &rsh,
        b"#!/bin/sh\necho start >> \"$HELPER_STARTS\"\nfor last; do :; done\nexec /bin/sh -c \"$last\"\n",
    );
    for index in 0..1200 {
        for tree in ["one", "two"] {
            write(
                &t.path(&format!("{tree}/d{}/f{index}", index % 7)),
                index.to_string().as_bytes(),
            );
        }
    }
    write(&t.path("two/d3/f3"), b"4");
    let call = |args: &[&str], code: i32| {
        let starts = t.path("starts");
        let _ = fs::remove_file(&starts);
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .arg("--rsh")
            .arg(&rsh)
            .args(["--no-tcp", "--syq-path", env!("CARGO_BIN_EXE_syq")])
            .env("HELPER_STARTS", &starts)
            .current_dir(&t.0)
            .run()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(code),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read_to_string(&starts).unwrap(), "start\n", "{args:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let changed = call(
        &[
            "diff",
            "--compare",
            "hash",
            "one",
            "--to",
            "host",
            "--as",
            "two",
        ],
        1,
    );
    assert_eq!(changed, "modified\td3/f3\n");
    call(
        &["manifest", "create", "--on", "host", "inventory", "one"],
        0,
    );
    assert_eq!(
        call(
            &["manifest", "verify", "--on", "host", "inventory", "one"],
            0
        ),
        ""
    );
    let changed = call(
        &["manifest", "verify", "--on", "host", "inventory", "two"],
        1,
    );
    assert_eq!(changed, "hash-mismatch\td3/f3\n");
}

#[cfg(target_os = "linux")]
#[test]
fn cold_file_with_unaligned_tail_has_the_sequential_blake3_digest() {
    use std::os::fd::AsRawFd;
    let t = Tmp::new();
    let mut file = fs::File::create(t.path("large")).unwrap();
    let block: Vec<u8> = (0..1 << 20).map(|p| (p % 251) as u8).collect();
    let mut digest = blake3::Hasher::new();
    for _ in 0..64 {
        file.write_all(&block).unwrap();
        digest.update(&block);
    }
    file.write_all(b"tail").unwrap();
    digest.update(b"tail");
    file.sync_all().unwrap();
    // Discard only this test file's cache, exercising aligned direct reads
    // where the test filesystem supports them.
    unsafe {
        libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
    }
    drop(file);
    run(&t, &["manifest", "create", "inventory", "large"], 0);
    let bytes = fs::read_to_string(t.path("inventory")).unwrap();
    assert!(bytes.contains(digest.finalize().to_hex().as_str()));
}

#[test]
fn follow_resolves_only_operand_links_and_preserves_printable_names() {
    let t = Tmp::new();
    write(&t.path("tree/dir/it's.txt"), b"x");
    fs::create_dir(t.path("other")).unwrap();
    symlink("tree", t.path("alias")).unwrap();
    symlink("missing", t.path("tree/dir/dangling")).unwrap();
    for mode in ["metadata", "hash"] {
        let out = run(&t, &["diff", "--compare", mode, "alias/dir", "tree/dir"], 2);
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(
            msg.contains("--follow") && !msg.contains("--follow-src"),
            "{msg}"
        );
        run(
            &t,
            &[
                "diff",
                "--compare",
                mode,
                "--follow",
                "alias/dir",
                "tree/dir",
            ],
            0,
        );
        let out = run(&t, &["diff", "--compare", mode, "alias/", "tree"], 2);
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(
            msg.contains("symlink") && msg.contains("--follow") && !msg.contains("--srcs-in"),
            "{msg}"
        );
        run(
            &t,
            &["diff", "--compare", mode, "--follow", "alias/", "tree"],
            0,
        );
    }
    let out = run(&t, &["diff", "--follow", "alias/dir", "other"], 1);
    assert_eq!(out.stdout, b"only-left\tdangling\nonly-left\tit's.txt\n");
    run(
        &t,
        &["manifest", "create", "--follow", "digest", "alias"],
        0,
    );
    symlink("digest", t.path("manifest-link")).unwrap();
    run(
        &t,
        &["manifest", "verify", "--follow", "manifest-link", "alias"],
        0,
    );
    run(
        &t,
        &["manifest", "create", "--follow", "tree/bad", "alias"],
        2,
    );
    for flag in [
        "--checksum",
        "--hash-algo",
        "--hash",
        "--hash-algorithm",
        "--strict",
        "--summary",
        "--size-only",
        "--write-manifest",
        "--manifest",
    ] {
        run(&t, &["diff", flag, "tree", "tree"], 2);
    }
}

#[test]
fn existing_manifest_fails_before_contacting_the_endpoint() {
    let t = Tmp::new();
    write(&t.path("manifest"), b"original");
    let shell = t.path("unexpected-rsh");
    executable(&shell, b"#!/bin/sh\ntouch contacted\nexit 1\n");
    let out = run(
        &t,
        &[
            "manifest",
            "create",
            "manifest",
            "--on",
            "host",
            "--rsh",
            shell.to_str().unwrap(),
            ".",
        ],
        2,
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    assert!(!t.path("contacted").exists());
    assert_eq!(fs::read(t.path("manifest")).unwrap(), b"original");
}

#[test]
fn rejects_comparison_modes_outside_their_command() {
    let t = Tmp::new();
    for mode in ["metadata,rehash", "size,rehash", "rehash", "md5"] {
        run(&t, &["diff", ".", ".", "--compare", mode], 2);
    }
    for action in ["create", "verify"] {
        for mode in ["metadata", "size"] {
            run(
                &t,
                &["manifest", action, "digest", ".", "--compare", mode],
                2,
            );
        }
    }
    run(
        &t,
        &["manifest", "create", "digest", "--compare", "rehash"],
        2,
    );
    run(&t, &["manifest", "create", "digest", ".", "--json"], 2);
}

/// Files whose contents cannot change the result need not be readable: those on
/// one side only, and those that differ in kind or size.
#[test]
fn files_that_cannot_matter_need_not_be_readable() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping: root reads files without permission");
        return;
    }
    let t = Tmp::new();
    let rsh = t.path("rsh");
    executable(
        &rsh,
        b"#!/bin/sh\nfor last; do :; done\nexec /bin/sh -c \"$last\"\n",
    );
    for (name, one, two) in [
        ("both", Some("same"), Some("same")),
        ("changed", Some("old"), Some("new")),
        ("kind", Some("file"), None),
        ("left", Some("only here"), None),
        ("right", None, Some("only there")),
        ("size", Some("short"), Some("longer")),
    ] {
        for (tree, contents) in [("one", one), ("two", two)] {
            let path = t.path(&format!("{tree}/{name}"));
            if let Some(contents) = contents {
                write(&path, contents.as_bytes());
            }
        }
    }
    fs::create_dir(t.path("two/kind")).unwrap();
    run(&t, &["manifest", "create", "inventory", "one"], 0);
    let private = |path: &str| {
        let none = std::os::unix::fs::PermissionsExt::from_mode(0o000);
        fs::set_permissions(t.path(path), none).unwrap();
    };
    for path in ["one/kind", "one/left", "one/size", "two/right", "two/size"] {
        private(path);
    }
    let helper = [
        "--rsh",
        rsh.to_str().unwrap(),
        "--no-tcp",
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
    ];
    let differences = "modified\tchanged\nkind-changed\tkind\nonly-left\tleft\nonly-right\tright\nmodified\tsize\n";
    for algorithm in ["hash", "sha256"] {
        for (from, to) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut arguments = vec!["diff", "--compare", algorithm];
            if from {
                arguments.extend(["--from", "source"]);
            }
            arguments.push("one");
            if to {
                arguments.extend(["--to", "destination"]);
            }
            arguments.extend(["--as", "two"]);
            if from || to {
                arguments.extend(helper);
            }
            let output = run(&t, &arguments, 1);
            let output = String::from_utf8(output.stdout).unwrap();
            assert_eq!(output, differences, "{arguments:?}");
        }
    }
    for remote in [false, true] {
        let mut arguments = vec!["manifest", "verify", "inventory"];
        if remote {
            arguments.extend(["--on", "host"]);
            arguments.extend(helper);
        }
        arguments.push("two");
        let output = run(&t, &arguments, 1);
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "hash-mismatch\tchanged\nkind-changed\tkind\nmissing\tleft\nextra\tright\nsize-mismatch\tsize\n"
        );
    }
    // What does matter has to be read. An error outweighs any difference.
    private("two/both");
    for remote in [false, true] {
        let mut arguments = vec!["diff", "--compare", "hash", "one", "--as", "two"];
        if remote {
            arguments.extend(["--to", "destination"]);
            arguments.extend(helper);
        }
        let error = String::from_utf8(run(&t, &arguments, 2).stderr).unwrap();
        assert!(error.contains("hash both: "), "{error}");
    }
}

#[test]
fn mapped_pairs_use_live_names_and_compare_individual_entries() {
    let t = Tmp::new();
    write(&t.path("src/sub/old"), b"one");
    write(&t.path("src/sub/other"), b"unselected");
    symlink("sub/old", t.path("src/link")).unwrap();
    let mapping = [
        entry_line("sub/old", "z", Some("file")),
        entry_line("sub", "dir", Some("dir")),
        entry_line("link", "shortcut", Some("symlink")),
        entry_line("sub/old", "dir/a", None),
    ]
    .concat();
    write(&t.path("pairs"), mapping.as_bytes());
    let args = ["--root", "src", "--mapping", "pairs", "--into", "dst"];
    assert_output_ok(&syq_cp_in(&t.0, &args, None));
    write(&t.path("dst/dir/other"), b"irrelevant");
    write(&t.path("dst/unrelated"), b"extra");
    let diff = |more: &[&str], code| run(&t, &[&["diff"][..], &args, more].concat(), code).stdout;
    for mode in ["metadata", "size", "hash", "sha256", "blake3,rehash"] {
        assert!(diff(&["--compare", mode], 0).is_empty());
    }
    write(&t.path("dst/z"), b"two");
    set_mtime(&t.path("dst/z"), 5);
    assert_eq!(diff(&["--compare", "hash"], 1), b"modified\tsub/old\tz\n");
    assert!(diff(&["--compare", "size"], 0).is_empty());
    assert_eq!(
        diff(
            &["--compare", "sha256", "--where", "src.path = 'sub/old'"],
            1
        ),
        b"modified\tsub/old\tz\n"
    );
    assert!(diff(&["--where", "src.path = 'z'"], 0).is_empty());
    fs::remove_file(t.path("dst/dir/a")).unwrap();
    fs::remove_file(t.path("dst/shortcut")).unwrap();
    fs::create_dir(t.path("dst/shortcut")).unwrap();
    assert_eq!(
        diff(&["--compare", "hash"], 1),
        b"only-left\tsub/old\tdir/a\nkind-changed\tlink\tshortcut\nmodified\tsub/old\tz\n"
    );
    fs::remove_file(t.path("src/link")).unwrap();
    assert_eq!(
        diff(&["--compare", "size"], 1),
        b"only-left\tsub/old\tdir/a\nonly-right\tlink\tshortcut\n"
    );
    fs::remove_file(t.path("src/sub/old")).unwrap();
    diff(&[], 2);
}

#[test]
fn mapped_comparison_uses_live_files_across_batches() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"new");
    write(&t.path("dst/file"), b"new");
    set_mtime(&t.path("src/file"), 10);
    set_mtime(&t.path("dst/file"), 20);
    let mut entry: serde_json::Value =
        serde_json::from_str(&entry_line("file", "file", Some("file"))).unwrap();
    entry["metadata"] = serde_json::json!({"mtime":20});
    entry["expected_hash"] = serde_json::json!({
        "algorithm":"md5","value":"900150983cd24fb0d6963f7d28e17f72"
    });
    write(&t.path("pairs"), entry.to_string().as_bytes());
    let args = ["diff", "-C", "src", "--mapping", "pairs", "--into", "dst"];
    assert_eq!(run(&t, &args, 1).stdout, b"modified\tfile\tfile\n");
    let hash = [&args[..], &["--compare", "hash"]].concat();
    assert!(run(&t, &hash, 0).stdout.is_empty());

    // The same source can occur on both sides of a batch boundary.
    let mut input = String::new();
    let mut output = String::new();
    for i in 0..4100 {
        let name = format!("copy-{i:04}");
        input.push_str(&entry_line("file", &name, None));
        output.push_str(&format!("only-left\tfile\t{name}\n"));
    }
    input.push_str(&entry.to_string());
    write(&t.path("pairs"), input.as_bytes());
    assert_eq!(run(&t, &hash, 1).stdout, output.as_bytes());
}

#[test]
fn mapping_is_checked_before_connecting_and_names_cannot_escape() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"same");
    write(&t.path("dst/file"), b"same");
    symlink("../dst", t.path("src/link")).unwrap();
    symlink("../src", t.path("dst/link")).unwrap();
    symlink("src", t.path("base")).unwrap();
    symlink("mapping", t.path("alias")).unwrap();
    let args = [
        "diff",
        "--root",
        "base",
        "--mapping",
        "alias",
        "--into",
        "dst",
    ];
    let valid = entry_line("file", "file", None);
    write(&t.path("mapping"), valid.as_bytes());
    run(&t, &args, 2);
    let follow = [&args[..], &["--follow", "--compare", "hash"]].concat();
    run(&t, &follow, 0);
    for (src, dst, expected) in [
        ("link/file", "file", "only-right\tlink/file\tfile\n"),
        ("file", "link/file", "only-left\tfile\tlink/file\n"),
    ] {
        write(&t.path("mapping"), entry_line(src, dst, None).as_bytes());
        assert_eq!(run(&t, &follow, 1).stdout, expected.as_bytes());
    }
    write(
        &t.path("mapping"),
        entry_line("file", "file", Some("dir")).as_bytes(),
    );
    run(&t, &follow, 2);
    let rsh = t.path("rsh");
    executable(&rsh, b"#!/bin/sh\ntouch contacted\nexit 1\n");
    for invalid in [
        valid.clone(),
        "bad json\n".into(),
        entry_line("../dst/file", "other", None),
        entry_line("file", "../src/file", None),
    ] {
        write(&t.path("mapping"), format!("{valid}{invalid}").as_bytes());
        run(
            &t,
            &[
                &follow[..],
                &["--from", "server", "--rsh", rsh.to_str().unwrap()],
            ]
            .concat(),
            2,
        );
        assert!(!t.path("contacted").exists());
    }
    write(&t.path("mapping"), b"\n");
    assert!(run(&t, &follow, 0).stdout.is_empty());
    run(
        &t,
        &[
            "diff",
            "-C",
            "absent",
            "--mapping",
            "mapping",
            "--into",
            "dst",
        ],
        2,
    );
    run(
        &t,
        &[
            "diff",
            "-C",
            "src",
            "--mapping",
            "mapping",
            "--into",
            "absent",
        ],
        2,
    );
    let error = run(
        &t,
        &[
            "diff",
            "-C",
            "src",
            "--mapping",
            "mapping",
            "--into",
            "base",
        ],
        2,
    );
    assert!(String::from_utf8_lossy(&error.stderr).contains("--follow"));
    run(
        &t,
        &[
            "diff",
            "--root",
            "src",
            "file",
            "dst/file",
            "--compare",
            "hash",
        ],
        0,
    );
    run(&t, &["diff", "--root", "src", "../dst/file", "dst/file"], 2);
}

#[test]
fn mapped_names_are_lossless_between_helpers() {
    use std::os::unix::ffi::OsStrExt;
    let t = Tmp::new();
    let rsh = t.path("rsh");
    executable(
        &rsh,
        b"#!/bin/sh\nfor last; do :; done\nexec /bin/sh -c \"$last\"\n",
    );
    let name = |dir: &str, path: &[u8]| t.path(dir).join(std::ffi::OsStr::from_bytes(path));
    let args = [
        "diff",
        "--from",
        "left",
        "-C",
        "one",
        "--mapping",
        "-",
        "--to",
        "right",
        "--into",
        "two",
        "--compare",
        "sha256",
        "--json",
        "--rsh",
        rsh.to_str().unwrap(),
        "--no-tcp",
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
    ];
    let check = |src: &[u8], dst: &[u8], encoding: &str, from: &str, to: &str| {
        write(&name("one", src), b"old");
        write(&name("two", dst), b"new");
        let path = |value: &str| serde_json::json!({"encoding": encoding, "value": value});
        let pair = serde_json::json!({"src": path(from), "dst": path(to)});
        write(&t.path("-"), pair.to_string().as_bytes());
        let row: serde_json::Value = serde_json::from_slice(&run(&t, &args, 1).stdout).unwrap();
        assert_eq!(
            row,
            serde_json::json!({"status": "modified", "src": path(from), "dst": path(to)})
        );
        write(&name("two", dst), b"old");
        assert!(run(&t, &args, 0).stdout.is_empty());
    };
    check(b"a\tb", b"c\nd", "utf-8", "a\tb", "c\nd");
    if filesystem_accepts_non_utf8_names() {
        check(b"\xff", b"\xfe", "base64", "/w==", "/g==");
    }
}
