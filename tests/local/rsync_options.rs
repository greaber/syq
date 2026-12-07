//! `syq rsync` filter rules, `-R`, `--remove-source-files` and `-i`.

use super::*;

/// Regular files below `root`, relative to it and sorted.
fn files(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    fn walk(root: &Path, dir: &Path, found: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let kind = fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                walk(root, &path, found);
            } else {
                found.push(
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                );
            }
        }
    }
    walk(root, root, &mut found);
    found.sort();
    found
}

fn stdout_lines(out: &Output) -> Vec<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|line| !line.starts_with("syq: "))
        .map(str::to_string)
        .collect()
}

fn sorted(mut lines: Vec<String>) -> Vec<String> {
    lines.sort();
    lines
}

fn tree(t: &Tmp) {
    write(&t.path("src/keep.o"), b"keep");
    write(&t.path("src/drop.o"), b"drop");
    write(&t.path("src/a.txt"), b"a");
    write(&t.path("src/build/out"), b"out");
    write(&t.path("src/sub/build/deep"), b"deep");
    write(&t.path("src/sub/b.txt"), b"b");
    write(&t.path("src/node_modules/m.js"), b"m");
}

#[test]
fn filter_options_apply_in_command_line_order() {
    let t = Tmp::new();
    tree(&t);
    // The first matching rule decides, across option kinds.
    fs::write(t.path("rules"), b"- *.o\n").unwrap();
    run_ok(&[
        "-a",
        "--include",
        "keep.o",
        "--exclude-from",
        &t.s("rules"),
        "-f",
        "- node_modules/",
        "--exclude=/build",
        &t.s("src/"),
        &t.s("first/"),
    ]);
    assert_eq!(
        files(&t.path("first")),
        ["a.txt", "keep.o", "sub/b.txt", "sub/build/deep"]
    );
    // The same rules with the include last: the exclude matches first.
    run_ok(&[
        "-a",
        "--exclude-from",
        &t.s("rules"),
        "--include",
        "keep.o",
        &t.s("src/"),
        &t.s("second/"),
    ]);
    assert!(!t.path("second/keep.o").exists());
    // Copy only .txt files and the directories leading to them.
    run_ok(&[
        "-a",
        "--filter=+ */",
        "--include",
        "*.txt",
        "-f",
        "exclude *",
        &t.s("src/"),
        &t.s("third/"),
    ]);
    assert_eq!(files(&t.path("third")), ["a.txt", "sub/b.txt"]);
    // `**` crosses directories; a trailing `/***` takes a directory and
    // everything in it.
    run_ok(&[
        "-a",
        "--include=sub/***",
        "--exclude",
        "*",
        &t.s("src/"),
        &t.s("fourth/"),
    ]);
    assert_eq!(files(&t.path("fourth")), ["sub/b.txt", "sub/build/deep"]);
    run_ok(&[
        "-a",
        "--exclude",
        "**/build/**",
        &t.s("src/"),
        &t.s("fifth/"),
    ]);
    assert!(t.path("fifth/sub/build").is_dir());
    assert!(!t.path("fifth/sub/build/deep").exists());
    assert!(!t.path("fifth/build/out").exists());
}

#[test]
fn filter_files_skip_comments_read_stdin_and_merge_in_place() {
    let t = Tmp::new();
    tree(&t);
    fs::write(t.path("merged"), b"+ keep.o\n- *.o\n").unwrap();
    let mut command = compat_command();
    command
        .args([
            "-a",
            "--no-progress",
            "--exclude-from",
            "-",
            "--filter",
            &format!("merge {}", t.s("merged")),
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn_guarded().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"# comment\r\n; comment\n\nnode_modules\r/build\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_output_ok(&out);
    assert_eq!(
        files(&t.path("dst")),
        ["a.txt", "keep.o", "sub/b.txt", "sub/build/deep"]
    );
    // `!` clears the rules before it.
    run_ok(&[
        "-a",
        "--exclude",
        "*.txt",
        "--exclude",
        "!",
        "--exclude",
        "*.o",
        &t.s("src/"),
        &t.s("cleared/"),
    ]);
    assert!(t.path("cleared/a.txt").exists());
    assert!(!t.path("cleared/keep.o").exists());
    // --include-from lines are includes unless they say otherwise.
    fs::write(t.path("includes"), b"*.txt\n- *\n").unwrap();
    run_ok(&[
        "-a",
        "--include=*/",
        "--include-from",
        &t.s("includes"),
        &t.s("src/"),
        &t.s("included/"),
    ]);
    assert_eq!(files(&t.path("included")), ["a.txt", "sub/b.txt"]);
}

#[test]
fn named_sources_match_rules_against_rsync_paths() {
    let t = Tmp::new();
    tree(&t);
    // Without a trailing slash, rsync's paths start with the source's name.
    run_ok(&[
        "-a",
        "--exclude",
        "/src/build",
        &t.s("src"),
        &t.s("anchored/"),
    ]);
    assert!(!t.path("anchored/src/build").exists());
    assert!(t.path("anchored/src/sub/build/deep").exists());
    run_ok(&["-a", "--exclude", "/build", &t.s("src"), &t.s("other/")]);
    assert!(t.path("other/src/build/out").exists());
    run_ok(&["-a", "--exclude", "src/sub", &t.s("src"), &t.s("suffix/")]);
    assert!(!t.path("suffix/src/sub").exists());
    assert!(t.path("suffix/src/a.txt").exists());
    // The rules apply to the source itself too.
    let out = run_ok(&["-a", "--exclude", "src", &t.s("src"), &t.s("whole/")]);
    assert!(!t.path("whole/src").exists(), "{out}");
    run_ok(&[
        "-a",
        "--include=*/",
        "--exclude=*",
        &t.s("src"),
        &t.s("src/a.txt"),
        &t.s("directories/"),
    ]);
    assert!(t.path("directories/src/sub/build").is_dir());
    assert!(files(&t.path("directories")).is_empty());
    // Sources whose names change what the rules mean are refused.
    let out = syq(&[
        "-a",
        "--exclude",
        "/src/build",
        &t.s("src"),
        &format!("{}/", t.s("src/sub")),
        &t.s("refused/"),
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("mean different things"),
        "{}",
        stderr_of(&out)
    );
    assert!(!t.path("refused").exists());
}

#[test]
fn filter_rules_protect_destination_files_unless_delete_excluded() {
    let t = Tmp::new();
    write(&t.path("src/keep.txt"), b"keep");
    write(&t.path("src/skip.o"), b"skip");
    write(&t.path("dst/old.o"), b"old object");
    write(&t.path("dst/old.txt"), b"old text");
    let out = run_ok(&[
        "-a",
        "-i",
        "--delete",
        "--exclude",
        "*.o",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    assert_eq!(files(&t.path("dst")), ["keep.txt", "old.o"], "{out}");
    assert!(out.contains("*deleting   old.txt"), "{out}");
    run_ok(&[
        "-a",
        "--delete",
        "--delete-excluded",
        "--exclude",
        "*.o",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    assert_eq!(files(&t.path("dst")), ["keep.txt"]);
}

#[test]
fn unsupported_filter_rules_and_combinations_are_refused() {
    let t = Tmp::new();
    tree(&t);
    for (args, message) in [
        (
            vec!["-f", "dir-merge .rsync-filter"],
            "dir-merge (:) rules are not supported",
        ),
        (
            vec!["--filter", "P keep"],
            "protect (P) rules are not supported",
        ),
        (vec!["-f", "-/ /abs"], "modifiers are not supported"),
        (vec!["--exclude", "a**b"], "whole path component"),
        (
            vec!["--exclude", "[[:alpha:]]*"],
            "inside a character class",
        ),
        (vec!["-F"], "per-directory filter files"),
        (vec!["--cvs-exclude"], "per-directory filter files"),
        (
            vec!["--exclude", "x", "--syq-ignore", "y"],
            "cannot be used with",
        ),
        (
            vec!["--exclude", "x", "--files-from", "-"],
            "cannot be used with",
        ),
        (vec!["--exclude", "x", "-R"], "cannot be used with"),
        (
            vec!["--exclude-from", "/nonexistent/rules"],
            "--exclude-from /nonexistent/rules",
        ),
    ] {
        let mut full = vec!["-a"];
        full.extend(args.iter().copied());
        let src = t.s("src/");
        let dst = t.s("dst/");
        full.extend([src.as_str(), dst.as_str()]);
        let out = syq(&full);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr_of(&out));
        assert!(
            stderr_of(&out).contains(message),
            "{args:?}: {}",
            stderr_of(&out)
        );
        assert!(!t.path("dst").exists(), "{args:?}");
    }
}

#[test]
fn filters_match_names_that_are_not_utf8() {
    if !filesystem_accepts_non_utf8_names() {
        return;
    }
    let t = Tmp::new();
    let name = std::ffi::OsString::from_vec(b"\xff\xfe.tmp".to_vec());
    write(&t.path("src").join(&name), b"temporary");
    write(&t.path("src/kept"), b"kept");
    run_ok(&["-a", "--exclude", "*.tmp", &t.s("src/"), &t.s("dst/")]);
    assert!(!t.path("dst").join(&name).exists());
    assert!(t.path("dst/kept").exists());
}

#[test]
fn filters_apply_to_remote_sources_and_destinations() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    tree(&t);
    write(&t.path("pushed/stale.txt"), b"stale");
    write(&t.path("pushed/protected.o"), b"protected");
    let remote = format!("fake:{}/", t.s("pushed"));
    let out = remote_syq(
        &t,
        &rsh,
        &[
            "--syq-no-bootstrap",
            "-a",
            "-i",
            "--delete",
            "--include=keep.o",
            "--exclude=*.o",
            "--exclude=/build",
            &t.s("src/"),
            &remote,
        ],
    );
    assert_output_ok(&out);
    assert_eq!(
        files(&t.path("pushed")),
        [
            "a.txt",
            "keep.o",
            "node_modules/m.js",
            "protected.o",
            "sub/b.txt",
            "sub/build/deep"
        ]
    );
    let lines = stdout_lines(&out);
    assert!(
        lines.contains(&"<f+++++++++ keep.o".to_string()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"*deleting   stale.txt".to_string()),
        "{lines:?}"
    );
    // A pull applies the same rules on the remote scan, to the source's name too.
    let out = remote_syq(
        &t,
        &rsh,
        &[
            "--syq-no-bootstrap",
            "-a",
            "-i",
            "--exclude=/src/sub",
            "--exclude=node_modules",
            &format!("fake:{}", t.s("src")),
            &t.s("pulled/"),
        ],
    );
    assert_output_ok(&out);
    assert_eq!(
        files(&t.path("pulled/src")),
        ["a.txt", "build/out", "drop.o", "keep.o"]
    );
    assert!(stdout_lines(&out).contains(&">f+++++++++ src/a.txt".to_string()));
}

#[test]
fn relative_keeps_source_paths_with_their_directories() {
    let t = Tmp::new();
    write(&t.path("base/a/b/file"), b"file");
    write(&t.path("base/a/other"), b"other");
    write(&t.path("base/c/d"), b"d");
    fs::set_permissions(t.path("base/a"), fs::Permissions::from_mode(0o750)).unwrap();
    set_mtime(&t.path("base/a"), 1_600_000_000);
    // From the base directory, with the destination inside it.
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .current_dir(t.path("base"))
        .args([
            "rsync",
            "-a",
            "-i",
            "--no-progress",
            "-R",
            "a/b",
            "c/d",
            "copy/",
        ])
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(files(&t.path("base/copy")), ["a/b/file", "c/d"]);
    let implied = fs::metadata(t.path("base/copy/a")).unwrap();
    assert_eq!(implied.mode() & 0o7777, 0o750);
    assert_eq!(implied.mtime(), 1_600_000_000);
    let lines = stdout_lines(&out);
    for line in ["cd+++++++++ a/", "cd+++++++++ a/b/", ">f+++++++++ a/b/file"] {
        assert!(lines.contains(&line.to_string()), "{line}: {lines:?}");
    }
    // `/./` marks where the kept path starts; absolute paths keep theirs.
    run_ok(&[
        "-a",
        "-R",
        &format!("{}/./a/b", t.s("base")),
        &t.s("marked/"),
    ]);
    assert_eq!(files(&t.path("marked")), ["a/b/file"]);
    run_ok(&["-a", "-R", &t.s("base/c"), &t.s("absolute/")]);
    assert_eq!(
        files(&t.path("absolute")),
        [format!("{}/d", t.s("base/c").trim_start_matches('/'))]
    );
    // A destination inside a kept path would copy into itself.
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .current_dir(t.path("base"))
        .args(["rsync", "-a", "--no-progress", "-R", "a", "a/inside/"])
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("into itself"),
        "{}",
        stderr_of(&out)
    );
    assert!(!t.path("base/a/inside").exists());
}

#[test]
fn relative_refuses_paths_it_cannot_keep_safely() {
    let t = Tmp::new();
    write(&t.path("base/a/file"), b"file");
    write(&t.path("other/x"), b"x");
    for (args, message) in [
        (vec!["-R", "../base/a"], "keeps a `..` component"),
        (vec!["-R", "base/./a/../../x"], "keeps a `..` component"),
        (vec!["-R", "base/./"], "keeps no path"),
        (vec!["-R", "base/./a", "other/./x"], "same directory"),
        (
            vec!["-R", "--delete", "base/a"],
            "cannot be combined with --delete",
        ),
        (
            vec!["-R", "--files-from", "list", "base"],
            "cannot be combined with --files-from",
        ),
    ] {
        let mut full = vec!["rsync", "-a", "--no-progress"];
        full.extend(args.iter().copied());
        full.push("dst/");
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(t.path("base"))
            .args(&full)
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr_of(&out));
        assert!(
            stderr_of(&out).contains(message),
            "{args:?}: {}",
            stderr_of(&out)
        );
        assert!(!t.path("base/dst").exists(), "{args:?}");
    }
}

#[test]
fn remove_source_files_removes_only_settled_regular_files() {
    let t = Tmp::new();
    write(&t.path("src/new"), b"new");
    write(&t.path("src/same"), b"same");
    write(&t.path("src/big"), &[1; 4096]);
    write(&t.path("src/kept"), b"source version");
    write(&t.path("src/sub/nested"), b"nested");
    std::os::unix::fs::symlink("new", t.path("src/link")).unwrap();
    write(&t.path("src/readonly"), b"read-only");
    fs::set_permissions(t.path("src/readonly"), fs::Permissions::from_mode(0o444)).unwrap();
    // `same` is already up to date at the destination.
    run_ok(&["-a", &t.s("src/same"), &t.s("dst/")]);
    write(&t.path("dst/kept"), b"destination version");
    // A dry run removes nothing.
    run_ok(&[
        "-a",
        "-n",
        "--remove-source-files",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    assert!(t.path("src/new").exists() && t.path("src/same").exists());
    let out = run_ok(&[
        "-a",
        "--remove-source-files",
        "--max-size=1K",
        "--ignore-existing",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    // Skipped files stay: too big, and an existing destination kept.
    assert_eq!(
        files(&t.path("src")),
        ["big", "kept", "link", "same"],
        "{out}"
    );
    run_ok(&["-a", "--remove-source-files", &t.s("src/"), &t.s("dst/")]);
    // Directories and symlinks stay; every regular file was copied or
    // already matched, and is gone.
    assert_eq!(files(&t.path("src")), ["link"]);
    assert!(t.path("src/sub").is_dir());
    assert_eq!(read(&t.path("dst/readonly")), b"read-only");
    assert_eq!(read(&t.path("dst/kept")), b"source version");
    assert_eq!(read(&t.path("dst/sub/nested")), b"nested");
}

#[test]
fn remove_source_files_keeps_files_it_could_not_copy_or_remove() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    write(&t.path("src/locked/file"), b"file");
    write(&t.path("src/ok"), b"ok");
    // The destination refuses one file.
    write(&t.path("dst/blocked/placeholder"), b"x");
    write(&t.path("src/blocked/file"), b"blocked");
    fs::set_permissions(t.path("dst/blocked"), fs::Permissions::from_mode(0o555)).unwrap();
    // A source directory the copy can read but not remove from.
    fs::set_permissions(t.path("src/locked"), fs::Permissions::from_mode(0o555)).unwrap();
    let out = syq(&[
        "-a",
        "--syq-widen-dirs=none",
        "--remove-source-files",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    fs::set_permissions(t.path("src/locked"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(t.path("dst/blocked"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(23), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("remove source") && stderr_of(&out).contains("locked/file"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(files(&t.path("src")), ["blocked/file", "locked/file"]);
    assert_eq!(read(&t.path("dst/locked/file")), b"file");
    assert!(!t.path("dst/blocked/file").exists());
    assert_eq!(read(&t.path("dst/ok")), b"ok");
}

#[cfg(debug_assertions)]
#[test]
fn remove_source_files_keeps_a_file_that_changed_after_it_was_copied() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"first version");
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let child = compat_command()
        .args([
            "-a",
            "--no-progress",
            "--remove-source-files",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_TEST_FINALIZATION_READY_FILE", &ready)
        .env("SYQ_TEST_FINALIZATION_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(
        "copy finalization",
        std::time::Duration::from_secs(30),
        || ready.exists(),
    );
    write(&t.path("src/file"), b"second, longer version");
    fs::write(&continuation, b"continue").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(23), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("it changed after it was copied"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(read(&t.path("src/file")), b"second, longer version");
    assert_eq!(read(&t.path("dst/file")), b"first version");
}

#[test]
fn remove_source_files_refuses_remote_sources_and_hard_links() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"file");
    for args in [
        vec!["--remove-source-files", "host:src/"],
        vec!["--remove-source-files", "-H"],
    ] {
        let mut full = vec!["-a"];
        full.extend(args.iter().copied());
        let src = t.s("src/");
        let dst = t.s("dst/");
        if !args.iter().any(|arg| arg.starts_with("host:")) {
            full.push(src.as_str());
        }
        full.push(dst.as_str());
        let out = syq(&full);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr_of(&out));
        assert!(
            stderr_of(&out).contains("--remove-source-files"),
            "{}",
            stderr_of(&out)
        );
        assert!(t.path("src/file").exists());
        assert!(!t.path("dst").exists());
    }
}

#[test]
fn remove_source_files_after_a_push() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    write(&t.path("src/a"), b"a");
    write(&t.path("src/sub/b"), &prng(300_000, 7));
    let out = remote_syq(
        &t,
        &rsh,
        &[
            "--syq-no-bootstrap",
            "-a",
            "--remove-source-files",
            &t.s("src/"),
            &format!("fake:{}/", t.s("pushed")),
        ],
    );
    assert_output_ok(&out);
    assert!(files(&t.path("src")).is_empty());
    assert!(t.path("src/sub").is_dir());
    assert_eq!(read(&t.path("pushed/sub/b")), prng(300_000, 7));
}

#[test]
fn itemize_lists_each_change_in_rsync_format() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"one");
    write(&t.path("src/sub/nested"), b"nested");
    std::os::unix::fs::symlink("file", t.path("src/link")).unwrap();
    set_mtime(&t.path("src/file"), 1_600_000_000);
    let preview = run_ok(&["-a", "-n", "-i", &t.s("src/"), &t.s("dst/")]);
    let out = run_ok(&["-a", "-i", &t.s("src/"), &t.s("dst/")]);
    let expected = [
        ">f+++++++++ file",
        ">f+++++++++ sub/nested",
        "cL+++++++++ link -> file",
        "cd+++++++++ sub/",
    ];
    for line in expected {
        assert!(out.lines().any(|l| l == line), "{line}: {out}");
        assert!(preview.lines().any(|l| l == line), "{line}: {preview}");
    }
    // Nothing changed: nothing listed.
    assert!(stdout_lines(&syq(&["-a", "-i", &t.s("src/"), &t.s("dst/")])).is_empty());
    // A size and time change, and a change of mode only, which updates the
    // file where it is.
    write(&t.path("src/file"), b"longer");
    set_mtime(&t.path("src/file"), 1_600_000_100);
    fs::set_permissions(t.path("src/sub/nested"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(t.path("dst/extra"), b"extra").unwrap();
    let out = run_ok(&["-a", "-i", "--delete", &t.s("src/"), &t.s("dst/")]);
    let lines = sorted(stdout_lines(&syq(&[
        "-a",
        "-i",
        &t.s("src/"),
        &t.s("dst/"),
    ])));
    assert!(lines.is_empty(), "{lines:?}");
    for line in [
        ">f.st...... file",
        ".f...p..... sub/nested",
        "*deleting   extra",
    ] {
        assert!(out.lines().any(|l| l == line), "{line}: {out}");
    }
    // -q silences it; -ii is refused.
    assert!(stdout_lines(&syq(&["-a", "-i", "-q", &t.s("src/"), &t.s("quiet/")])).is_empty());
    let out = syq(&["-a", "-ii", &t.s("src/"), &t.s("twice/")]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_of(&out).contains("-ii"), "{}", stderr_of(&out));
}
