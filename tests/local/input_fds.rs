use super::*;
use std::io::{Seek, SeekFrom};

#[path = "../support/inherit.rs"]
pub(super) mod inherit;

fn syq_in(t: &Tmp, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.current_dir(&t.0).args(args);
    command
}

fn copy_inputs() -> Tmp {
    let t = Tmp::new();
    write(&t.path("src/file"), b"data");
    write(
        &t.path("mapping"),
        entry_line("file", "copy", None).as_bytes(),
    );
    write(&t.path("rules"), b"*.tmp\n");
    t
}

fn with_stdin(command: &mut Command, input: &File) -> Output {
    command
        .stdin(input.try_clone().unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_guarded()
        .unwrap()
        .wait_with_output()
        .unwrap()
}

#[test]
fn mapping_dash_names_a_file_even_with_stdin_available() {
    for option in [&["--mapping", "-"][..], &["--mapping=-"]] {
        let t = copy_inputs();
        let mut input = File::open(t.path("mapping")).unwrap();
        let mut copy = syq_in(&t, &["cp", "-C", "src"]);
        copy.args(option).args(["--into", "dst"]);
        let missing = with_stdin(&mut copy, &input);
        assert_eq!(missing.status.code(), Some(1), "{option:?}: {missing:?}");
        assert!(!t.path("dst").exists());
        write(&t.path("-"), entry_line("file", "dash", None).as_bytes());
        assert_output_ok(&with_stdin(&mut copy, &input));
        assert_eq!(listing(&t.path("dst")), ["dash"]);
        assert_eq!(input.stream_position().unwrap(), 0);
    }
}

#[test]
fn mapping_fd_zero_reads_the_pipe_even_with_a_file_named_dash() {
    let t = copy_inputs();
    fs::rename(t.path("mapping"), t.path("-")).unwrap();
    let mapping = entry_line("file", "piped", None);
    let args = [
        "-C",
        "src",
        "--mapping-fd",
        "0",
        "--into",
        "dst",
        "--results",
        "log",
    ];
    assert_output_ok(&syq_cp_in(&t.0, &args, Some(mapping.as_bytes())));
    assert_eq!(listing(&t.path("dst")), ["piped"]);
    let results = fs::read_to_string(t.path("log")).unwrap();
    let run: serde_json::Value = serde_json::from_str(results.lines().next().unwrap()).unwrap();
    assert_eq!(run["mapping"], true);
}

#[test]
fn ignore_rules_from_descriptors_files_and_arguments_keep_their_order() {
    let t = Tmp::new();
    for name in ["a.tmp", "b", "c", "d", "e", "skip", "other.tmp"] {
        write(&t.path(&format!("src/{name}")), b"data");
    }
    // Each input restores a name excluded by the preceding one. The first
    // descriptor starts at the BOM, past a byte that is not valid UTF-8.
    write(&t.path("first"), b"\xff\xef\xbb\xbf!a.tmp\r\nb\r\n");
    write(&t.path("second"), b"!b\nc\n");
    write(&t.path("stdin"), b"!c\nd\nskip\n");
    write(&t.path("fourth"), b"!d\ne\n");
    let mut first = File::open(t.path("first")).unwrap();
    first.seek(SeekFrom::Start(1)).unwrap();
    let mut command = syq_in(&t, &["cp", "--srcs-in", "src"]);
    let fd = inherit::file(&mut command, &first);
    command
        .args(["--ignore", "*.tmp"])
        .args(["--ignore-from-fd", &fd, "--ignore-from", "second"])
        .args(["--ignore-from-fd", "0", "--ignore-from", "fourth"])
        .args(["--ignore", "!e", "--into", "dst"]);
    let stdin = File::open(t.path("stdin")).unwrap();
    assert_output_ok(&with_stdin(&mut command, &stdin));
    assert_eq!(listing(&t.path("dst")), ["a.tmp", "b", "c", "d", "e"]);
    assert_eq!(
        first.stream_position().unwrap(),
        first.metadata().unwrap().len()
    );
}

#[test]
fn ignore_from_fd_filters_listings_comparisons_and_manifests() {
    let t = Tmp::new();
    write(&t.path("src/keep"), b"data");
    write(&t.path("src/skip"), b"extra");
    write(&t.path("filtered/keep"), b"data");
    write(&t.path("rules"), b"skip\n");
    let filtered = |args: &[&str]| {
        let mut command = syq_in(&t, args);
        command.args(["--ignore-from-fd", "0"]);
        let out = with_stdin(&mut command, &File::open(t.path("rules")).unwrap());
        assert_output_ok(&out);
        out.stdout
    };
    for verb in ["ls", "find"] {
        assert_eq!(filtered(&[verb, "-C", "src", "-0"]), b"keep\0");
    }
    filtered(&["diff", "--compare", "size", "src", "filtered"]);
    filtered(&["manifest", "create", "manifest", "src"]);
    // Verify against the filtered tree independently of verify's own rules.
    let mut verify = syq_in(&t, &["manifest", "verify", "manifest", "filtered"]);
    assert_output_ok(&verify.run().unwrap());
    filtered(&["manifest", "verify", "manifest", "src"]);
}

#[test]
fn invalid_listing_and_comparison_options_leave_ignore_inputs_unread() {
    let t = copy_inputs();
    let mut rules = File::open(t.path("rules")).unwrap();
    for args in [
        &["ls", "src", "--json", "--include", "etag"][..],
        &["find", "src", "--where", "("],
        &["find", "--on", "@laptop"],
        &["ls", "--on", "@desk"],
        &[
            "find", "--on", "host", "--pscope", "scope", "--rsh", "ssh -S x",
        ],
        &["ls", "-C", ""],
        &["find", "--root", ""],
        &["diff", "src", "dst", "-C", ""],
        &["diff", "src", "dst", "--to", "@desk"],
        &["manifest", "create", "out", "src", "-C", ""],
        &["manifest", "verify", "out", "src", "--on", "@desk"],
        &["diff", "src", "dst", "--no-bootstrap"],
        &["manifest", "create", "out", "src", "--where", "("],
        &["manifest", "verify", "out", "src", "--where", "("],
    ] {
        let mut command = syq_in(&t, args);
        let fd = inherit::file(&mut command, &rules);
        let out = command.args(["--ignore-from-fd", &fd]).run().unwrap();
        assert_eq!(out.status.code(), Some(2), "{command:?}: {out:?}");
        assert_eq!(rules.stream_position().unwrap(), 0, "{command:?}");
    }
    assert!(!t.path("out").exists());
    for args in [&["find", "src"][..], &["diff", "src", "src"]] {
        let mut command = syq_in(&t, args);
        let closed = i32::MAX.to_string();
        let out = command
            .args(["--ignore-from-fd", &closed, "--ignore-from-fd", &closed])
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(
            stderr_of(&out).contains("given more than once"),
            "{command:?}: {out:?}"
        );
    }
}

#[test]
fn move_refuses_partial_selections_without_reading_descriptors() {
    let t = copy_inputs();
    for (flag, _, path) in INPUTS {
        let mut input = File::open(t.path(path)).unwrap();
        let mut command = syq_in(&t, &["mv", "src", flag]);
        let fd = inherit::file(&mut command, &input);
        let out = command.args([&fd, "--into", "dst"]).run().unwrap();
        assert_eq!(out.status.code(), Some(2), "{command:?}: {out:?}");
        assert_eq!(input.stream_position().unwrap(), 0);
        assert!(t.path("src/file").exists());
        assert!(!t.path("dst").exists());
    }
}

const INPUTS: [(&str, &str, &str); 2] = [
    ("--mapping-fd", "-C", "mapping"),
    ("--ignore-from-fd", "--srcs-in", "rules"),
];

#[test]
fn rejects_reuse_before_reading_or_writing() {
    for (option, selector, path) in INPUTS {
        let t = copy_inputs();
        // The same open file would be usable for either input or results.
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(t.path(path))
            .unwrap();
        let copy = || syq_in(&t, &["cp", selector, "src", option]);
        for conflict in [option, "--results-fd"] {
            let mut command = copy();
            let fd = inherit::file(&mut command, &file);
            let out = command
                .args([&fd, conflict, &fd, "--into", "dst"])
                .run()
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "{command:?}: {out:?}");
            assert_eq!(file.stream_position().unwrap(), 0, "{command:?}");
            assert!(!t.path("dst").exists(), "{command:?}");
        }

        // A distinct results descriptor is fine alongside the same input.
        let mut command = copy();
        let fd = inherit::file(&mut command, &file);
        let results = File::create(t.path("log")).unwrap();
        let log = inherit::file(&mut command, &results);
        command.args([&fd, "--results-fd", &log, "--into", "dst"]);
        assert_output_ok(&command.run().unwrap());
        assert_eq!(
            file.stream_position().unwrap(),
            file.metadata().unwrap().len()
        );
        assert!(results.metadata().unwrap().len() > 0);
    }
}

#[test]
fn mapping_rejects_a_second_mapping_or_ignore_inputs() {
    let t = copy_inputs();
    for (option, input, conflict) in [
        ("--mapping-fd", "mapping", ["--mapping", "mapping"]),
        ("--mapping-fd", "mapping", ["--ignore", "*.tmp"]),
        ("--mapping-fd", "mapping", ["--ignore-from", "rules"]),
        ("--mapping-fd", "mapping", ["--ignore-from-fd", "0"]),
        ("--ignore-from-fd", "rules", ["--mapping", "mapping"]),
    ] {
        let mut file = File::open(t.path(input)).unwrap();
        let mut command = syq_in(&t, &["cp", "-C", "src", option]);
        let fd = inherit::file(&mut command, &file);
        command.arg(fd).args(conflict).args(["--into", "dst"]);
        let out = command.run().unwrap();
        assert_eq!(out.status.code(), Some(2), "{command:?}: {out:?}");
        assert_eq!(file.stream_position().unwrap(), 0);
        assert!(!t.path("dst").exists());
    }
}

#[test]
fn rejects_closed_write_only_and_reserved_descriptors() {
    for (option, selector, path) in INPUTS {
        let t = copy_inputs();
        let copy = || syq_in(&t, &["cp", selector, "src", option]);
        let write_only = OpenOptions::new().write(true).open(t.path(path)).unwrap();
        let mut command = copy();
        let fd = inherit::file(&mut command, &write_only);
        let dir = File::open(t.path("src")).unwrap();
        let mut directory = copy();
        let directory_fd = inherit::file(&mut directory, &dir);
        for (mut command, fd) in [
            (command, fd),
            (directory, directory_fd),
            (copy(), i32::MAX.to_string()),
        ] {
            let out = command.args([&fd, "--into", "dst"]).run().unwrap();
            assert!(
                matches!(out.status.code(), Some(1 | 2)),
                "{command:?}: {out:?}"
            );
            assert!(!t.path("dst").exists());
        }
        // Make stdout and stderr readable so access mode alone cannot reject them.
        for fd in ["1", "2"] {
            fs::copy(t.path(path), t.path("input")).unwrap();
            let input = OpenOptions::new()
                .read(true)
                .write(true)
                .open(t.path("input"))
                .unwrap();
            let status = copy()
                .args([fd, "--into", "dst"])
                .stdin(Stdio::null())
                .stdout(input.try_clone().unwrap())
                .stderr(input)
                .status_guarded()
                .unwrap();
            assert_eq!(status.code(), Some(2), "{option} {fd}");
            assert!(!t.path("dst").exists());
        }
    }
}

#[test]
fn explicit_streams_require_inherited_standard_descriptors() {
    let t = copy_inputs();
    write(&t.path("dst/keep"), b"protected");
    for (redirect, args) in [
        (
            "exec \"$@\" 0<&-",
            &[
                "cp",
                "--srcs-in",
                "src",
                "--into",
                "dst",
                "--prune",
                "--ignore-from-fd",
                "0",
            ][..],
        ),
        (
            "exec \"$@\" 0<&-",
            &["find", "--ignore-from-fd", "0", "src"],
        ),
        (
            "exec \"$@\" 0<&-",
            &["cp", "-C", "src", "--mapping-fd", "0", "--into", "new"],
        ),
        ("exec \"$@\" 0<&-", &["cp", "--src-fd", "0", "--as", "new"]),
        ("exec \"$@\" 1>&-", &["cp", "src/file", "--as-fd", "1"]),
        ("exec \"$@\" 1>&-", &["cp", "--src-fd", "1", "--as", "new"]),
        ("exec \"$@\" 0<&-", &["cp", "src/file", "--as-fd", "0"]),
        (
            "exec \"$@\" 1>&-",
            &["cp", "src/file", "--into", "dst", "--results-fd", "1"],
        ),
    ] {
        let out = Command::new("sh")
            .current_dir(&t.0)
            .args(["-c", redirect, "sh", env!("CARGO_BIN_EXE_syq")])
            .args(args)
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(stderr_of(&out).contains("open"), "{args:?}: {out:?}");
        assert!(!t.path("new").exists());
        assert_eq!(listing(&t.path("dst")), ["keep"]);
        assert_eq!(fs::read(t.path("dst/keep")).unwrap(), b"protected");
    }

    // Intentionally empty input and a valid output sink are both allowed.
    let output = syq_in(
        &t,
        &[
            "cp",
            "--srcs-in",
            "src",
            "--into",
            "dst",
            "--ignore-from-fd",
            "0",
            "--results-fd",
            "1",
        ],
    )
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert_eq!(fs::read(t.path("dst/file")).unwrap(), b"data");
}

#[test]
fn diff_reads_mapping_once_after_validating_options() {
    let t = copy_inputs();
    write(&t.path("dst/copy"), b"data");
    let args = ["diff", "-C", "src", "--into", "dst", "--compare", "hash"];
    let mut command = syq_in(&t, &args);
    let input = File::open(t.path("mapping")).unwrap();
    command.args(["--mapping-fd", "0"]);
    assert_output_ok(&with_stdin(&mut command, &input));
    write(
        &t.path("offset"),
        format!("junk{}", entry_line("file", "copy", None)).as_bytes(),
    );
    let mut input = File::open(t.path("offset")).unwrap();
    input.seek(SeekFrom::Start(4)).unwrap();
    for invalid in [
        &["--mapping", "mapping"][..],
        &["--srcs-in", "."],
        &["path"],
        &["--ignore", "a"],
        &["--ignore-from", "rules"],
        &["--ignore-from-fd", "0"],
        &["--where", "("],
        &["--to", "@desk"],
        &["--root", "."],
        &["--as", "file"],
        &["--to", "s3://bucket/other"],
    ] {
        let mut command = syq_in(&t, &args);
        let fd = inherit::file(&mut command, &input);
        let output = command
            .args(["--mapping-fd", &fd])
            .args(invalid)
            .run()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{invalid:?}");
        assert_eq!(input.stream_position().unwrap(), 4, "{invalid:?}");
    }
    let mut command = syq_in(&t, &args);
    let fd = inherit::file(&mut command, &input);
    assert_output_ok(&command.args(["--mapping-fd", &fd]).run().unwrap());
    assert_eq!(
        input.stream_position().unwrap(),
        input.metadata().unwrap().len()
    );
}
