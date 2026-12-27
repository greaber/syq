use super::*;

/// Check meaning as well as framing against the same fixture expectations in
/// every backend format.
fn assert_completion_candidates(t: &Tmp, words: &[&str], expected: &[&str]) {
    for shell in ["bash", "zsh", "fish"] {
        let index = (words.len() - 1).to_string();
        let mut args = vec!["__complete", shell, &index, "--"];
        args.extend_from_slice(words);
        let output = completion_command(t, &args)
            .current_dir(t.path(""))
            .env("SYQ_COMPLETION_DEBUG", "1")
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(output.stderr.is_empty(), "{shell} {words:?}: {output:?}");
        let mut actual: Vec<Vec<u8>> = output
            .stdout
            .split(|byte| *byte == 0)
            .filter(|record| !record.is_empty())
            .map(|record| {
                if shell == "fish" {
                    record.to_vec()
                } else {
                    record[1..].to_vec()
                }
            })
            .collect();
        actual.sort();
        let mut expected: Vec<Vec<u8>> = expected
            .iter()
            .map(|value| value.as_bytes().to_vec())
            .collect();
        expected.sort();
        assert_eq!(actual, expected, "{shell} {words:?}");
    }
}

/// Authorization choices include the native endpoint inventory. Query that
/// inventory separately because system known_hosts is outside the fixture HOME;
/// assert the complete union with fixed authorization choices, not a subset.
fn assert_authorization_candidates(t: &Tmp, words: &[&str], choices: &[&str]) {
    let prefix = words.last().unwrap();
    let output = completion_command(
        t,
        &[
            "__complete",
            "fish",
            "3",
            "--",
            "syq",
            "persist",
            "connect",
            prefix,
        ],
    )
    .current_dir(t.path(""))
    .env("PATH", t.path("bin"))
    .env("SYQ_COMPLETION_DEBUG", "1")
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert!(output.stderr.is_empty(), "{output:?}");
    let inventory = String::from_utf8(output.stdout).unwrap();
    let mut expected = inventory
        .split('\0')
        .filter(|value| !value.is_empty())
        .chain(choices.iter().copied())
        .collect::<Vec<_>>();
    expected.sort();
    expected.dedup();
    assert_completion_candidates(t, words, &expected);
}

#[test]
fn find_and_ls_complete_paths_beneath_their_base_and_endpoint() {
    let t = Tmp::new();
    write(&t.path("base/inside.txt"), b"inside");
    write(&t.path("base/inner-dir/nested.txt"), b"nested");
    std::os::unix::fs::symlink("base", t.path("link")).unwrap();
    for command in ["find", "ls"] {
        for base in [
            vec!["--cwd", "base"],
            vec!["-C", "base"],
            vec!["--root", "base"],
        ] {
            let mut words = vec!["syq", command];
            words.extend(base);
            words.push("in");
            assert_completion_candidates(&t, &words, &["inner-dir/", "inside.txt"]);
        }
        assert_completion_candidates(&t, &["syq", command, "--cwd", ""], &["base/"]);
        assert_completion_candidates(&t, &["syq", command, "--follow", "li"], &["link/"]);
        assert_completion_candidates(&t, &["syq", command, "--on", "s3://bucket", "b"], &[]);
        assert_completion_candidates(
            &t,
            &["syq", command, "--json", "--include", "s3"],
            &["s3_last_modified"],
        );
        assert_completion_candidates(&t, &["syq", command, "--dep"], &["--depth"]);
    }
}

#[test]
fn completion_source_bases_types_and_symlink_policies_match_operations() {
    let t = Tmp::new();
    write(&t.path("base/inside.txt"), b"inside");
    write(&t.path("base/inner-dir/nested.txt"), b"nested");
    write(&t.path("outside.txt"), b"outside");
    std::os::unix::fs::symlink("base", t.path("link")).unwrap();
    std::os::unix::fs::symlink("../..", t.path("base/escape")).unwrap();
    for command in ["cp", "rm", "map"] {
        for base in [
            vec!["--cwd", "base"],
            vec!["-C", "base"],
            vec!["--root", "base"],
            vec!["--cwd=base"],
            vec!["--root=base"],
            vec!["-Cbase"],
            vec!["-C=base"],
        ] {
            let mut words = vec!["syq", command];
            words.extend(base);
            words.push("in");
            assert_completion_candidates(&t, &words, &["inner-dir/", "inside.txt"]);
        }
        assert_completion_candidates(&t, &["syq", command, "-Cba"], &["-Cbase/"]);
        assert_completion_candidates(&t, &["syq", command, "--cwd", ""], &["base/"]);
        for selector in ["--src-dir", "--src-dirs", "--srcs-in"] {
            assert_completion_candidates(
                &t,
                &["syq", command, "--cwd", "base", selector, "in"],
                &["inner-dir/"],
            );
        }
        assert_completion_candidates(
            &t,
            &["syq", command, "--root", "base", "inner-dir//"],
            &["inner-dir//nested.txt"],
        );
        assert_completion_candidates(&t, &["syq", command, "--root", "base", "../"], &[]);
        assert_completion_candidates(
            &t,
            &["syq", command, "--root", "base", "--follow-src", "escape/"],
            &[],
        );
        for follow in ["--follow", "--follow-src"] {
            for selector in ["--src-dir", "--src-dirs", "--srcs-in"] {
                assert_completion_candidates(
                    &t,
                    &["syq", command, follow, selector, "li"],
                    if command == "rm" { &[] } else { &["link/"] },
                );
            }
            assert_completion_candidates(
                &t,
                &["syq", command, follow, "li"],
                if command == "rm" {
                    &["link"]
                } else {
                    &["link/"]
                },
            );
            for base in ["--cwd", "--root"] {
                assert_completion_candidates(&t, &["syq", command, follow, base, "li"], &["link/"]);
            }
        }
        assert_completion_candidates(&t, &["syq", command, "link/"], &[]);
        assert_completion_candidates(
            &t,
            &["syq", command, "--follow-src", "link/in"],
            &["link/inner-dir/", "link/inside.txt"],
        );
    }
    assert_completion_candidates(
        &t,
        &["syq", "cp", "-nCbase", "in"],
        &["inner-dir/", "inside.txt"],
    );
    assert_completion_candidates(&t, &["syq", "cp", "--follow-dst", "link/"], &[]);
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--cwd", "base", "inside.txt", "--into", ""],
        &["base/"],
    );
    assert_completion_candidates(&t, &["syq", "cp", "outside.txt", "--into", "link/"], &[]);
    assert_completion_candidates(
        &t,
        &[
            "syq",
            "cp",
            "outside.txt",
            "--follow-dst",
            "--into",
            "link/in",
        ],
        &["link/inner-dir/"],
    );
    assert_completion_candidates(
        &t,
        &[
            "syq",
            "cp",
            "outside.txt",
            "--into",
            "base",
            "--results",
            "ba",
        ],
        &["base/"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "rm", "--cwd", "base", "--results", "ba"],
        &["base/"],
    );
}

#[test]
fn completion_covers_public_command_routes_and_parser_value_grammar() {
    let t = Tmp::new();
    fs::create_dir(t.path("scope")).unwrap();
    assert_completion_candidates(
        &t,
        &["syq", "receiver", ""],
        &["enroll", "list", "revoke", "help"],
    );
    assert_completion_candidates(&t, &["syq", "receiver", "enroll", "--v"], &["--via"]);
    assert_completion_candidates(
        &t,
        &["syq", "help", ""],
        &[
            "cp",
            "mv",
            "ssh",
            "exec",
            "job",
            "rm",
            "diff",
            "manifest",
            "find",
            "ls",
            "map",
            "rsync",
            "persist",
            "completion",
            "tuning-cache",
            "clean-partials",
            "receiver",
            "doctor",
            "--self-update",
        ],
    );
    assert_completion_candidates(
        &t,
        &["syq", "job", ""],
        &["run", "list", "log", "wait", "cancel", "remove", "help"],
    );
    assert_completion_candidates(&t, &["syq", "manifest", ""], &["create", "verify", "help"]);
    assert_completion_candidates(
        &t,
        &["syq", "manifest", "verify", "--compare", "sha"],
        &["sha256,rehash"],
    );
    assert_completion_candidates(&t, &["syq", "diff", "--compare", "si"], &["size"]);
    assert_completion_candidates(&t, &["syq", "doctor", "--path", "sc"], &["scope/"]);
    assert_completion_candidates(
        &t,
        &["syq", "tuning-cache", ""],
        &["list", "show", "export", "clear", "help"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "tuning-cache", "show", "1", "--h"],
        &["--help", "--help-all", "--html"],
    );
    for args in [&[][..], &["--help"], &["-h"], &["help"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(!String::from_utf8_lossy(&output.stdout).contains("tuning-cache"));
    }
    for args in [
        &["--help-all"][..],
        &["help", "--help-all"],
        &["help", "tuning-cache"],
        &["tuning-cache", "--help"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(String::from_utf8_lossy(&output.stdout).contains("tuning-cache"));
    }
    assert_completion_candidates(&t, &["syq", "cp", "--as-f"], &["--as-fd"]);
    assert_completion_candidates(&t, &["syq", "cp", "--src-f"], &["--src-fd"]);
    assert_completion_candidates(&t, &["syq", "help", "receiver", "e"], &["enroll"]);
    assert_completion_candidates(
        &t,
        &["syq", "completion", "cache", ""],
        &["list", "forget", "clear", "help"],
    );
    assert_completion_candidates(&t, &["syq", "persist", "o"], &["on", "off"]);
    assert_completion_candidates(&t, &["syq", "persist", "con"], &["connect"]);
    write(
        &t.path("home/.ssh/config"),
        b"Host connect-server\n HostName localhost\n",
    );
    assert_completion_candidates(
        &t,
        &["syq", "persist", "connect", "connect-s"],
        &["connect-server"],
    );
    assert_completion_candidates(&t, &["syq", "persist", "r"], &["receive"]);
    assert_completion_candidates(
        &t,
        &["syq", "persist", "receive", "p"],
        &["pending", "permissions"],
    );
    assert_completion_candidates(&t, &["syq", "persist", "destinations", "w"], &["wait"]);
    for action in ["off", "status", "connect"] {
        assert_completion_candidates(
            &t,
            &["syq", "persist", action, "--pscope", "sc"],
            &["scope/"],
        );
        assert_completion_candidates(
            &t,
            &["syq", "persist", action, "--pscope=sc"],
            &["--pscope=scope/"],
        );
    }
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--copy-metadata", "permissions,ow"],
        &["permissions,ownership"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--copy-metadata=permissions,ow"],
        &["--copy-metadata=permissions,ownership"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "rsync", "--syq-ignore", "--", "--d"],
        &["--delete", "--delete-excluded", "--dry-run"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "rsync", "--syq-ignore", "--files-from", "--d"],
        &["--delete", "--delete-excluded", "--dry-run"],
    );
    assert_completion_candidates(&t, &["syq", "rsync", "--", "--d"], &[]);
}

#[test]
fn completion_respects_conflicts_selection_modes_and_source_order() {
    let t = Tmp::new();
    write(&t.path("source"), b"source");
    for destination in [
        "--to",
        "--into",
        "--into-new",
        "--into-existing",
        "--as",
        "--as-new",
        "--as-existing",
    ] {
        let attached = format!("{destination}=target");
        for arguments in [vec![destination, "target"], vec![attached.as_str()]] {
            let mut words = vec!["syq", "cp", "source"];
            words.extend(arguments);
            words.push("");
            assert_completion_candidates(&t, &["syq", "cp", "source", "--to", "--src"], &[]);
            assert_completion_candidates(&t, &words, &[]);
            for forbidden in ["--src", "--cwd", "--root", "--from", "--mapping", "-C"] {
                *words.last_mut().unwrap() = forbidden;
                assert_completion_candidates(&t, &words, &[]);
            }
            *words.last_mut().unwrap() = "--dry";
            assert_completion_candidates(&t, &words, &["--dry-run"]);
        }
    }
    assert_completion_candidates(
        &t,
        &["syq", "cp", "source", "--into", "target", "--as"],
        &[],
    );
    assert_completion_candidates(&t, &["syq", "cp", "--compare", "s"], &["sha256", "size"]);
    assert_completion_candidates(&t, &["syq", "mv", "--compare", "s"], &["sha256"]);
    assert_completion_candidates(&t, &["syq", "cp", "--compare=size", "--hash"], &[]);
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--integrity-checking", "transfer=s"],
        &["transfer=sha256"],
    );
    assert_completion_candidates(&t, &["syq", "cp", "--integrity-checking", "compare"], &[]);
    assert_completion_candidates(&t, &["syq", "cp", "--cwd", ".", "--root"], &[]);
    assert_completion_candidates(&t, &["syq", "cp", "--root", ".", "--cwd"], &[]);
    assert_completion_candidates(&t, &["syq", "cp", "--mapping", "manifest", "--src"], &[]);
    assert_completion_candidates(&t, &["syq", "cp", "--mapping", "manifest", "s"], &[]);
    assert_completion_candidates(&t, &["syq", "cp", "source", "--mapping"], &[]);
    assert_completion_candidates(&t, &["syq", "map", "--from", "s3://bucket", "s"], &[]);
    assert_completion_candidates(&t, &["syq", "map", "--include", "mt"], &["mtime"]);
    assert_completion_candidates(&t, &["syq", "map", "--srcs-in", ".", "s"], &[]);
    assert_completion_candidates(&t, &["syq", "map", "source", "--srcs-in"], &[]);
    assert_completion_candidates(&t, &["syq", "map", "--srcs-in", ".", "--src"], &[]);
}

#[test]
fn copy_completion_prioritizes_placement_and_keeps_advanced_options_by_prefix() {
    let t = Tmp::new();
    for command in ["cp", "mv"] {
        assert_completion_candidates(&t, &["syq", command, "project", "--int"], &["--into"]);
        assert_completion_candidates(
            &t,
            &["syq", command, "project", "--into-"],
            &["--into-existing", "--into-new"],
        );
        assert_completion_candidates(
            &t,
            &["syq", command, "project", "--inte"],
            &["--integrity-checking"],
        );
        for placement in ["--into", "--as", "--into-new", "--as-existing"] {
            let attached = format!("{placement}=backup");
            for prefix in ["--into", "--as"] {
                assert_completion_candidates(
                    &t,
                    &["syq", command, "project", &attached, prefix],
                    &[],
                );
                assert_completion_candidates(
                    &t,
                    &["syq", command, "project", placement, "backup", prefix],
                    &[],
                );
            }
        }
        assert_completion_candidates(&t, &["syq", command, "a", "b", "--as"], &[]);
        assert_completion_candidates(&t, &["syq", command, "--srcs-in", "tree", "--as"], &[]);
    }
    assert_completion_candidates(&t, &["syq", "cp", "--mapping", "plan", "--as"], &[]);
    assert_completion_candidates(&t, &["syq", "cp", "--src-fd=0", "--into"], &[]);
    assert_completion_candidates(&t, &["syq", "cp", "file", "--src-f"], &[]);
    assert_completion_candidates(&t, &["syq", "diff", "file", "other", "--into"], &[]);
    for prefix in ["--into", "--as"] {
        assert_completion_candidates(
            &t,
            &["syq", "cp", "file", "--to=s3://bucket/backup", prefix],
            &[],
        );
    }
    assert_completion_candidates(&t, &["syq", "cp", "--from=s3://bucket/tree", "--as"], &[]);
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--from=s3://bucket/tree", "file", "--as"],
        &["--as"],
    );
}

#[test]
fn diff_mapping_completes_the_local_input_and_only_compatible_options() {
    let t = Tmp::new();
    write(&t.path("pairs.jsonl"), b"");
    assert_completion_candidates(&t, &["syq", "diff", "--mapping", "pai"], &["pairs.jsonl"]);
    for word in ["pai", "--as", "--ignore", "--srcs-in", "--mapping"] {
        assert_completion_candidates(&t, &["syq", "diff", "--mapping-fd", "0", word], &[]);
    }
    assert_completion_candidates(&t, &["syq", "diff", "file", "--map"], &[]);
    for word in ["--root", "--cwd", "--srcs-in"] {
        assert_completion_candidates(
            &t,
            &["syq", "diff", "--from", "s3://bucket/photos", word],
            &[],
        );
    }
    assert_completion_candidates(
        &t,
        &["syq", "diff", "--mapping", "pairs.jsonl", "--int"],
        &["--into"],
    );
}

#[test]
fn completion_suppresses_repeats_without_losing_values_or_repeatable_flags() {
    let t = Tmp::new();
    fs::create_dir(t.path("backup")).unwrap();
    assert_completion_candidates(&t, &["syq", "cp", "file", "--into", "ba"], &["backup/"]);
    assert_completion_candidates(
        &t,
        &["syq", "cp", "file", "--into=backup", "--into", "ba"],
        &[],
    );
    assert_completion_candidates(
        &t,
        &["syq", "cp", "file", "--into", "backup", "--into=ba"],
        &[],
    );
    assert_completion_candidates(&t, &["syq", "cp", "-nv", "--dry"], &[]);
    assert_completion_candidates(&t, &["syq", "cp", "-nv", "--verb"], &["--verbose"]);
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--ignore=*.tmp", "--ignore"],
        &["--ignore", "--ignore-from", "--ignore-from-fd"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--srcs-in", "backup", "--srcs-i"],
        &["--srcs-in"],
    );
    assert_completion_candidates(&t, &["syq", "ls", "--long", "-l"], &[]);
    assert_completion_candidates(&t, &["syq", "ls", "--print0", "--null"], &[]);
    assert_completion_candidates(
        &t,
        &["syq", "persist", "connect", "--timeout=5", "--time"],
        &[],
    );
}

#[test]
fn completion_repeats_ignore_descriptors_and_keeps_mappings_exclusive() {
    let t = Tmp::new();
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--ignore-from-fd", "3", "--ignore"],
        &["--ignore", "--ignore-from", "--ignore-from-fd"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--ignore-from-fd", "3", "--mapping"],
        &[],
    );
    for prefix in ["--mapping", "--ignore", "--src", "--as", "--pru"] {
        assert_completion_candidates(&t, &["syq", "cp", "--mapping-fd", "0", prefix], &[]);
    }
    assert_completion_candidates(
        &t,
        &["syq", "cp", "--mapping-fd", "0", "--into"],
        &["--into"],
    );
}

#[test]
fn completion_attached_value_ends_a_variadic_option() {
    // As in clap, `--src-dirs=tree` takes one value, so the next word is a
    // source; `--src-dirs tree` keeps taking directories.
    let t = Tmp::new();
    fs::create_dir_all(t.path("tree")).unwrap();
    fs::create_dir_all(t.path("fdir")).unwrap();
    write(&t.path("fab"), b"x");
    for command in ["cp", "map", "rm"] {
        assert_completion_candidates(
            &t,
            &["syq", command, "--src-dirs=tree", "f"],
            &["fab", "fdir/"],
        );
        assert_completion_candidates(&t, &["syq", command, "--src-dirs", "tree", "f"], &["fdir/"]);
    }
}

#[test]
fn directory_values_describe_only_the_directories_they_offer() {
    // Detail rows are padded to the rows shown, so a directory-only value
    // that describes files it then drops would pad its rows differently.
    let t = Tmp::new();
    fs::write(t.path("alpha"), vec![0; 2048]).unwrap();
    fs::create_dir(t.path("alpine")).unwrap();
    let detail = |option: &str| {
        let output = completion_command(
            &t,
            &["__complete", "zsh", "3", "--", "syq", "cp", option, "al"],
        )
        .env("SYQ_COMPLETION_DETAILS", "1")
        .current_dir(t.path(""))
        .run()
        .unwrap();
        assert_output_ok(&output);
        let records: Vec<_> = output
            .stdout
            .split(|b| *b == 0)
            .filter(|r| !r.is_empty())
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(records.len(), 2, "{option}: {output:?}");
        assert_eq!(records[0], b"palpine/", "{option}");
        records[1].clone()
    };
    let expected = detail("--pscope");
    for option in ["--src-dir", "--src-dirs", "--into-existing", "--root"] {
        assert_eq!(
            String::from_utf8_lossy(&detail(option)),
            String::from_utf8_lossy(&expected),
            "{option}"
        );
    }
}

#[test]
fn completion_bash_repeated_tabs_accept_option_fragments() {
    let t = Tmp::new();
    write(&t.path("--help"), b"literal filename");
    for (line, fragment, expected) in [
        ("syq --", "--", "--help"),
        ("syq --help", "--help", "--help"),
        ("syq -h", "-h", ""),
        ("syq help", "help", "help"),
        ("syq --version", "--version", "--version"),
        ("syq cp --", "--", "--dry-run"),
        ("syq cp --co", "--co", "--coordinate-at"),
        ("syq cp --coordinate-at=sr", "sr", "src"),
        ("syq cp -- --help", "--help", "--help"),
    ] {
        let backend = completion_command(&t, &["__complete-bash", fragment, "--", line])
            .current_dir(t.path(""))
            .env("SYQ_COMPLETION_DEBUG", "1")
            .run()
            .unwrap();
        assert_output_ok(&backend);
        assert!(backend.stderr.is_empty(), "{line:?}: {backend:?}");
        let values = completion_values(&backend.stdout);
        if !expected.is_empty() {
            assert!(
                values.iter().any(|(_, value)| value == expected.as_bytes()),
                "{line:?}: {values:?}"
            );
        }
        let output = Command::new("bash")
            .args([
                "--noprofile",
                "--norc",
                "-c",
                r#"
eval "$("$SYQ" completion bash)"
COMP_LINE=$1
COMP_POINT=${#COMP_LINE}
COMP_WORDS=(syq "$2")
COMP_CWORD=1
for ((tab=0; tab<3; tab++)); do
    _syq_complete
    for candidate in "${COMPREPLY[@]}"; do
        printf '%s\0' "$candidate"
    done
    printf '\0'
done
"#,
                "bash",
                line,
                fragment,
            ])
            .current_dir(t.path(""))
            .env("SYQ", env!("CARGO_BIN_EXE_syq"))
            .env("SYQ_COMPLETION_DEBUG", "1")
            .env("HOME", t.path("home"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env(
                "PATH",
                format!(
                    "{}:/usr/bin:/bin",
                    Path::new(env!("CARGO_BIN_EXE_syq"))
                        .parent()
                        .unwrap()
                        .display()
                ),
            )
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(output.stderr.is_empty(), "{line:?}: {output:?}");
        let mut frame = Vec::new();
        for (_, value) in values {
            frame.extend(value);
            frame.push(0);
        }
        frame.push(0);
        assert_eq!(output.stdout, frame.repeat(3), "{line:?}");
    }
}

#[test]
fn receiving_directory_options_complete_any_spelling_of_a_local_directory() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("work/sub")).unwrap();
    fs::create_dir(t.path("work/with space")).unwrap();
    write(&t.path("work/notes.txt"), b"file");
    fs::create_dir_all(t.path("home/Documents")).unwrap();
    write(&t.path("home/Doc.txt"), b"file");
    let work = t.s("work");
    for option in ["--auto-approve-root", "--root", "--cwd", "-C"] {
        let complete = |current: &str, expected: &[&str]| {
            assert_completion_candidates(
                &t,
                &["syq", "persist", "receive", "on", option, current],
                expected,
            )
        };
        complete("work/", &["work/sub/", "work/with space/"]);
        complete("work/w", &["work/with space/"]);
        complete("./work/s", &["./work/sub/"]);
        complete("work/sub/../w", &["work/sub/../with space/"]);
        complete("~/Doc", &["~/Documents/"]);
        complete("~", &["~/"]);
        complete(&format!("{work}/n"), &[]);
        complete(&format!("{work}/s"), &[&format!("{work}/sub/")]);
    }
    assert_completion_candidates(
        &t,
        &["syq", "persist", "receive", "on", "--auto-approve-root=~/D"],
        &["--auto-approve-root=~/Documents/"],
    );
}

#[test]
fn completion_adapters_and_local_filename_candidates_are_shell_safe() {
    let t = Tmp::new();
    write(&t.path("alpha file"), b"file");
    fs::create_dir(t.path("alpine")).unwrap();
    fs::create_dir(t.path("source-base")).unwrap();
    write(&t.path("source-base/beta"), b"based source");
    write(&t.path("éalpha"), b"unicode");
    write(&t.path("ébeta"), b"unicode");
    let raw_name = std::ffi::OsString::from_vec(b"raw-\xff".to_vec());
    let raw_names_supported = filesystem_accepts_non_utf8_names();
    if raw_names_supported {
        write(&t.path("").join(&raw_name), b"raw");
    }

    let bash = completion_command(&t, &["bash"]).run().unwrap();
    assert_output_ok(&bash);
    let mut syntax = Command::new("bash")
        .args(["-n"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    syntax
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&bash.stdout)
        .unwrap();
    let syntax = syntax.wait_with_output().unwrap();
    assert_output_ok(&syntax);

    let zsh = completion_command(&t, &["zsh"]).run().unwrap();
    assert_output_ok(&zsh);
    let zsh = String::from_utf8(zsh.stdout).unwrap();
    assert!(!zsh.contains("compadd -Q"), "{zsh}");
    assert!(zsh.contains("compadd -l -d descriptions --"), "{zsh}");
    assert!(
        zsh.contains("compadd -l -d prefix_descriptions -S '' --"),
        "{zsh}"
    );
    // zsh keeps the user's quoting in its words; syq gets them dequoted, and
    // a leading ~ stays outside compadd's quoting so the shell expands it.
    assert!(zsh.contains(r#"arguments=("${(Q)words[@]}")"#), "{zsh}");
    assert!(zsh.contains(r#"compset -P "${(b)tilde}""#), "{zsh}");
    let fish = completion_command(&t, &["fish"]).run().unwrap();
    assert_output_ok(&fish);
    let fish = String::from_utf8(fish.stdout).unwrap();
    assert!(
        fish.contains("set -l current (commandline -ct | string unescape)"),
        "{fish}"
    );

    let registered = Command::new("bash")
        .arg("-c")
        .arg(
            r#"eval "$("$SYQ" completion bash)"
COMP_LINE='FOO=x syq c'
COMP_POINT=${#COMP_LINE}
COMP_WORDS=(FOO=x syq c)
COMP_CWORD=2
_syq_complete
printf '%s\n' "${COMPREPLY[@]}"
complete -p syq"#,
        )
        .env("SYQ", env!("CARGO_BIN_EXE_syq"))
        .env(
            "PATH",
            format!(
                "{}:/usr/bin:/bin",
                Path::new(env!("CARGO_BIN_EXE_syq"))
                    .parent()
                    .unwrap()
                    .display()
            ),
        )
        .run()
        .unwrap();
    assert_output_ok(&registered);
    let registered = String::from_utf8(registered.stdout).unwrap();
    assert!(registered.lines().any(|line| line == "cp"), "{registered}");
    assert!(
        registered.lines().any(|line| line == "completion"),
        "{registered}"
    );
    assert!(registered.contains("complete -F _syq_complete syq"));

    let unicode = Command::new("bash")
        .arg("-c")
        .arg(
            r#"eval "$("$SYQ" completion bash)"
COMP_LINE='syq cp éa'
COMP_POINT=${#COMP_LINE}
COMP_WORDS=(syq cp éa)
COMP_CWORD=2
_syq_complete
printf '%s\n' "${COMPREPLY[@]}""#,
        )
        .current_dir(t.path(""))
        .env("LC_ALL", "C.utf8")
        .env("SYQ", env!("CARGO_BIN_EXE_syq"))
        .env("HOME", t.path("home"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .env(
            "PATH",
            format!(
                "{}:/usr/bin:/bin",
                Path::new(env!("CARGO_BIN_EXE_syq"))
                    .parent()
                    .unwrap()
                    .display()
            ),
        )
        .run()
        .unwrap();
    assert_output_ok(&unicode);
    assert_eq!(unicode.stdout, "éalpha\n".as_bytes());

    fs::create_dir_all(t.path("home/Documents")).unwrap();
    let receiving_root = Command::new("bash")
        .arg("-c")
        .arg(
            r#"eval "$("$SYQ" completion bash)"
COMP_LINE='syq persist receive on --auto-approve-root ~/Doc'
COMP_POINT=${#COMP_LINE}
COMP_WORDS=(syq persist receive on --auto-approve-root '~/Doc')
COMP_CWORD=5
_syq_complete
printf '%s\n' "${COMPREPLY[@]}""#,
        )
        .current_dir(t.path(""))
        .env("SYQ", env!("CARGO_BIN_EXE_syq"))
        .env("HOME", t.path("home"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_RUNTIME_DIR", t.runtime())
        .env(
            "PATH",
            format!(
                "{}:/usr/bin:/bin",
                Path::new(env!("CARGO_BIN_EXE_syq"))
                    .parent()
                    .unwrap()
                    .display()
            ),
        )
        .run()
        .unwrap();
    assert_output_ok(&receiving_root);
    assert_eq!(receiving_root.stdout, b"~/Documents/\n");

    let prefix = t.s("al");
    let output = completion_command(&t, &["__complete", "bash", "2", "--", "syq", "cp", &prefix])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(
        completion_values(&output.stdout),
        vec![
            (
                b'f',
                t.path("alpha file").as_os_str().as_encoded_bytes().to_vec(),
            ),
            (
                b'p',
                t.path("alpine/").as_os_str().as_encoded_bytes().to_vec(),
            ),
        ]
    );

    let raw_prefix = t.path("raw-");
    let raw = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "2",
            "--",
            "syq",
            "cp",
            raw_prefix.to_str().unwrap(),
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&raw);
    assert_eq!(
        completion_values(&raw.stdout),
        if raw_names_supported {
            vec![(
                b'f',
                t.path("")
                    .join(raw_name)
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            )]
        } else {
            Vec::new()
        }
    );

    let based = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "4",
            "--",
            "syq",
            "cp",
            "--cwd",
            &t.s("source-base"),
            "b",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&based);
    assert_eq!(
        completion_values(&based.stdout),
        vec![(b'f', b"beta".to_vec())]
    );

    let rooted = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "4",
            "--",
            "syq",
            "cp",
            "--root",
            &t.s("source-base"),
            "b",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&rooted);
    assert_eq!(
        completion_values(&rooted.stdout),
        vec![(b'f', b"beta".to_vec())]
    );

    let escaped_root = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "4",
            "--",
            "syq",
            "cp",
            "--root",
            &t.s("source-base"),
            "../al",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&escaped_root);
    assert!(completion_values(&escaped_root.stdout).is_empty());
}

#[test]
fn remote_completion_obeys_symlink_policy_types_and_literal_option_values() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    write(&t.path("remote-home/base/inside.txt"), b"inside");
    fs::create_dir(t.path("remote-home/base/inner-dir")).unwrap();
    std::os::unix::fs::symlink("base", t.path("remote-home/link")).unwrap();
    let ssh = fake_ssh(&t);
    let binary = env!("CARGO_BIN_EXE_syq");
    let base = t.s("remote-home/base");
    let link = format!("{}/in", t.s("remote-home/link"));
    let attached_base = format!("-C{base}");
    let remote_link = format!("fake.example:{link}");
    let link_prefix = t.s("remote-home/li");
    let link_path = t.s("remote-home/link");
    let mut cases = vec![
        (
            vec![
                "syq",
                "cp",
                "--syq-path",
                binary,
                "--from",
                "fake.example",
                &attached_base,
                "--src-dir",
                "in",
            ],
            vec!["inner-dir/".to_string()],
        ),
        (
            vec![
                "syq",
                "cp",
                "--syq-path",
                binary,
                "--from",
                "fake.example",
                &link,
            ],
            vec![],
        ),
        (
            vec![
                "syq",
                "cp",
                "--syq-path",
                binary,
                "--from",
                "fake.example",
                "--follow-src",
                &link,
            ],
            vec![format!("{}ner-dir/", link), format!("{}side.txt", link)],
        ),
        (
            vec![
                "syq",
                "cp",
                "--syq-path",
                binary,
                "--to",
                "fake.example",
                "--follow-dst",
                "--into",
                &link,
            ],
            vec![format!("{}ner-dir/", link)],
        ),
        // --rsh is the ignore pattern, so this must still perform the normal
        // remote completion through the test SSH transport.
        (
            vec![
                "syq",
                "rsync",
                "--rsync-path",
                binary,
                "--syq-ignore",
                "--rsh",
                &remote_link,
            ],
            vec![
                format!("{}ner-dir/", remote_link),
                format!("{}side.txt", remote_link),
            ],
        ),
    ];
    for command in ["cp", "rm", "map"] {
        for follow in ["--follow", "--follow-src"] {
            let endpoint = if command == "rm" { "--on" } else { "--from" };
            let common = vec![
                "syq",
                command,
                "--syq-path",
                binary,
                endpoint,
                "fake.example",
                follow,
            ];
            for selector in [
                "--src-dir",
                "--src-dirs",
                "--srcs-in",
                "--src",
                "--cwd",
                "--root",
            ] {
                let mut words = common.clone();
                words.extend([selector, &link_prefix]);
                let expected = if command != "rm" || ["--cwd", "--root"].contains(&selector) {
                    vec![format!("{link_path}/")]
                } else if selector == "--src" {
                    vec![link_path.clone()]
                } else {
                    vec![]
                };
                cases.push((words, expected));
            }
            let mut words = common;
            words.push(&link);
            cases.push((
                words,
                vec![format!("{link}ner-dir/"), format!("{link}side.txt")],
            ));
        }
    }
    for (words, expected) in cases {
        let index = (words.len() - 1).to_string();
        let mut args = vec!["__complete", "bash", &index, "--"];
        args.extend_from_slice(&words);
        let output = completion_command(&t, &args)
            .env_remove("SYQ_COMPLETION_DEBUG")
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(output.stderr.is_empty(), "{words:?}: {output:?}");
        let actual: Vec<Vec<u8>> = completion_values(&output.stdout)
            .into_iter()
            .map(|(_, value)| value)
            .collect();
        assert_eq!(
            actual,
            expected
                .iter()
                .map(|value| value.as_bytes().to_vec())
                .collect::<Vec<_>>(),
            "{words:?}"
        );
    }
}

#[test]
fn remote_completion_uses_normal_ssh_and_learns_a_disposable_endpoint() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    fs::create_dir_all(t.path("remote-home/data/nested")).unwrap();
    write(&t.path("remote-home/data/name with spaces"), b"remote");
    write(&t.path("from-local"), b"local");
    let ssh = fake_ssh(&t);
    // An SSH command starts in the remote account's home.
    let script = fs::read_to_string(&ssh)
        .unwrap()
        .replace("exec /bin/sh -c", "cd \"$HOME\" || exit 1\nexec /bin/sh -c");
    executable(&ssh, script.as_bytes());

    let path = format!("{}/n", t.s("remote-home/data"));
    let executable = env!("CARGO_BIN_EXE_syq");
    let output = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "6",
            "--",
            "syq",
            "cp",
            "--syq-path",
            executable,
            "--from",
            "fake.example",
            &path,
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert_eq!(
        completion_values(&output.stdout),
        vec![
            (
                b'f',
                t.path("remote-home/data/name with spaces")
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            ),
            (
                b'p',
                t.path("remote-home/data/nested/")
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            ),
        ]
    );
    let ssh_log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(ssh_log.contains("BatchMode=yes"), "{ssh_log}");
    assert!(ssh_log.contains("ConnectTimeout=3"), "{ssh_log}");

    let based = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "8",
            "--",
            "syq",
            "cp",
            "--syq-path",
            executable,
            "--from",
            "fake.example",
            "--cwd",
            &t.s("remote-home/data"),
            "n",
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .run()
    .unwrap();
    assert_output_ok(&based);
    assert_eq!(
        completion_values(&based.stdout),
        vec![
            (b'f', b"name with spaces".to_vec()),
            (b'p', b"nested/".to_vec()),
        ]
    );

    let rooted = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "8",
            "--",
            "syq",
            "cp",
            "--syq-path",
            executable,
            "--from",
            "fake.example",
            "--root",
            &t.s("remote-home/data"),
            "n",
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .run()
    .unwrap();
    assert_output_ok(&rooted);
    assert_eq!(
        completion_values(&rooted.stdout),
        vec![
            (b'f', b"name with spaces".to_vec()),
            (b'p', b"nested/".to_vec()),
        ]
    );

    fs::create_dir_all(t.path("go/local-only")).unwrap();
    fs::create_dir_all(t.path("remote-home/go/remote-only")).unwrap();
    for mode in ["__complete", "__complete-bash"] {
        let words = [
            "syq",
            "cp",
            "--syq-path",
            executable,
            "--src",
            "AGENTS.md",
            "--to",
            "fake.example",
            "--into",
            "go/",
        ];
        let line = shell_words::join(words);
        let args = if mode == "__complete-bash" {
            vec![mode, "go/", "--", &line]
        } else {
            let mut args = vec![mode, "bash", "9", "--"];
            args.extend(words);
            args
        };
        let output = completion_command(&t, &args)
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(
            completion_values(&output.stdout),
            vec![(b'p', b"go/remote-only/".to_vec())],
            "{mode}"
        );
    }

    let destination = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "7",
            "--",
            "syq",
            "cp",
            "--syq-path",
            executable,
            "--to",
            "fake.example",
            "--into",
            &path,
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .run()
    .unwrap();
    assert_output_ok(&destination);
    assert_eq!(
        completion_values(&destination.stdout),
        vec![(
            b'p',
            t.path("remote-home/data/nested/")
                .as_os_str()
                .as_encoded_bytes()
                .to_vec(),
        ),]
    );

    let remote_operand = format!("fake.example:{path}");
    let rsync = completion_command(
        &t,
        &[
            "__complete",
            "fish",
            "4",
            "--",
            "syq",
            "rsync",
            "--rsync-path",
            executable,
            &remote_operand,
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .run()
    .unwrap();
    assert_output_ok(&rsync);
    assert_eq!(
        rsync
            .stdout
            .split(|byte| *byte == 0)
            .filter(|candidate| !candidate.is_empty())
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>(),
        vec![
            format!("fake.example:{}/name with spaces", t.s("remote-home/data")).into_bytes(),
            format!("fake.example:{}/nested/", t.s("remote-home/data")).into_bytes(),
        ]
    );

    let bash_rsync_line = format!("syq rsync --rsync-path {executable} {remote_operand}");
    let bash_rsync = completion_command(&t, &["__complete-bash", &path, "--", &bash_rsync_line])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
        )
        .run()
        .unwrap();
    assert_output_ok(&bash_rsync);
    assert_eq!(
        completion_values(&bash_rsync.stdout),
        vec![
            (
                b'f',
                t.path("remote-home/data/name with spaces")
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            ),
            (
                b'p',
                t.path("remote-home/data/nested/")
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            ),
        ]
    );

    let ssh_log_length = fs::metadata(t.path("rsh.log")).unwrap().len();
    let explicit_rsh = completion_command(
        &t,
        &[
            "__complete",
            "fish",
            "5",
            "--",
            "syq",
            "rsync",
            "--rsync-path",
            executable,
            "-avefalse",
            &remote_operand,
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .run()
    .unwrap();
    assert_output_ok(&explicit_rsh);
    assert!(explicit_rsh.stdout.is_empty());
    assert_eq!(
        fs::metadata(t.path("rsh.log")).unwrap().len(),
        ssh_log_length
    );

    let after_terminator = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "5",
            "--",
            "syq",
            "rm",
            "--",
            "--on",
            "fake.example",
            &t.s("from-l"),
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .run()
    .unwrap();
    assert_output_ok(&after_terminator);
    assert_eq!(
        completion_values(&after_terminator.stdout),
        vec![(
            b'f',
            t.path("from-local").as_os_str().as_encoded_bytes().to_vec(),
        )]
    );
    assert_eq!(
        fs::metadata(t.path("rsh.log")).unwrap().len(),
        ssh_log_length
    );

    let escaped_root = completion_command(
        &t,
        &[
            "__complete",
            "fish",
            "8",
            "--",
            "syq",
            "cp",
            "--syq-path",
            executable,
            "--from",
            "fake.example",
            "--root",
            &t.s("remote-home/data"),
            "../n",
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .run()
    .unwrap();
    assert_output_ok(&escaped_root);
    assert!(escaped_root.stdout.is_empty());
    assert_eq!(
        fs::metadata(t.path("rsh.log")).unwrap().len(),
        ssh_log_length
    );

    let listed = completion_command(&t, &["cache", "list"]).run().unwrap();
    assert_output_ok(&listed);
    assert_eq!(listed.stdout, b"fake.example\n");
    let metadata = fs::metadata(t.path("cache/syq/completion-endpoints.json")).unwrap();
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    let suggested = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "3",
            "--",
            "syq",
            "cp",
            "--from",
            "fake",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&suggested);
    assert!(completion_values(&suggested.stdout)
        .iter()
        .any(|candidate| candidate == &(b'f', b"fake.example".to_vec())));

    let inline = completion_command(&t, &["__complete-bash", "fake", "--", "syq cp --from=fake"])
        .run()
        .unwrap();
    assert_output_ok(&inline);
    assert!(completion_values(&inline.stdout)
        .iter()
        .any(|candidate| candidate == &(b'f', b"fake.example".to_vec())));

    let user_endpoint = completion_command(
        &t,
        &["__complete-bash", "fake", "--", "syq cp --from=alice@fake"],
    )
    .run()
    .unwrap();
    assert_output_ok(&user_endpoint);
    assert!(completion_values(&user_endpoint.stdout)
        .iter()
        .any(|candidate| candidate == &(b'f', b"@fake.example".to_vec())));

    let forgotten = completion_command(&t, &["cache", "forget", "fake.example"])
        .run()
        .unwrap();
    assert_output_ok(&forgotten);
    assert_eq!(forgotten.stdout, b"forgot fake.example\n");
    let listed = completion_command(&t, &["cache", "list"]).run().unwrap();
    assert_output_ok(&listed);
    assert_eq!(listed.stdout, b"completion endpoint cache is empty\n");

    let cleared = completion_command(&t, &["cache", "clear"]).run().unwrap();
    assert_output_ok(&cleared);
    assert!(!t.path("cache/syq/completion-endpoints.json").exists());
}

/// Candidates reach the shell as soon as the listing arrives. Closing the
/// remote connection waits for the helper's exit status, a whole network
/// round trip on a distant host, so the completion process must print and
/// exit while that connection is still open.
#[test]
fn remote_completion_replies_before_the_remote_connection_closes() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    fs::create_dir_all(t.path("remote-home/data/nested")).unwrap();
    write(&t.path("remote-home/data/name"), b"remote");
    let ssh = fake_ssh(&t);
    // A remote helper that serves normally and then stays alive until it is
    // released, like an ssh session whose exit status has not come back yet.
    // The wait is bounded so a regression fails instead of hanging.
    let helper = t.path("lingering-syq");
    executable(
        &helper,
        format!(
            r#"#!/bin/sh
'{syq}' "$@"
status=$?
n=0
until [ -e '{release}' ] || [ "$n" -ge 400 ]; do
    sleep 0.05
    n=$((n + 1))
done
printf 'helper-exit\n' >> "$FAKE_RSH_LOG"
exit "$status"
"#,
            syq = env!("CARGO_BIN_EXE_syq"),
            release = t.s("release-helper"),
        )
        .as_bytes(),
    );
    let path = format!("{}/n", t.s("remote-home/data"));
    let output = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "6",
            "--",
            "syq",
            "cp",
            "--syq-path",
            &t.s("lingering-syq"),
            "--from",
            "fake.example",
            &path,
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env("FAKE_RSH_LOG", t.path("rsh.log"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    // The lingering helper inherits stderr; a captured pipe would keep this
    // wait open until the helper exits.
    .stderr(Stdio::null())
    .start()
    .unwrap()
    .wait_with_output()
    .unwrap();
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(
        completion_values(&output.stdout),
        vec![
            (
                b'f',
                t.path("remote-home/data/name")
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            ),
            (
                b'p',
                t.path("remote-home/data/nested/")
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec(),
            ),
        ]
    );
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(
        !log.contains("helper-exit"),
        "completion waited for the remote helper to exit:\n{log}"
    );

    write(&t.path("release-helper"), b"");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let log = fs::read_to_string(t.path("rsh.log")).unwrap();
        if log.contains("helper-exit") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "released remote helper never exited:\n{log}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn named_destination_offline_failure_settles_results_and_completes_names_locally() {
    let t = Tmp::new();
    write(&t.path("source"), b"source");
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "source",
            "--to",
            "@laptop",
            "--results",
            "result.ndjson",
        ])
        .env("HOME", t.path(""))
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .current_dir(t.path(""))
        .capture_output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
    let records: Vec<serde_json::Value> = fs::read_to_string(t.path("result.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.last().unwrap()["status"], "failed");
    // The completion route uses private local registration names only, without
    // attempting SSH or contacting the receiving laptop.
    write(&t.path(".syq-destinations-v3/laptop.json"), b"{}");
    let completion = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "completion",
            "__complete",
            "fish",
            "4",
            "--",
            "syq",
            "cp",
            "source",
            "--to",
            "@lap",
        ])
        .env("HOME", t.path(""))
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .current_dir(t.path(""))
        .capture_output()
        .unwrap();
    assert_output_ok(&completion);
    assert_eq!(completion.stdout, b"@laptop\0");
}

#[test]
fn offline_receiver_ownership_keeps_names_but_allows_remote_completion() {
    let t = Tmp::new();
    fs::create_dir_all(t.path("remote-home/data/nested")).unwrap();
    write(&t.path("home/.syq-destinations-v3/fake.owner"), b"{}");
    fs::set_permissions(
        t.path("home/.syq-destinations-v3"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let names = completion_command(
        &t,
        &[
            "__complete",
            "fish",
            "4",
            "--",
            "syq",
            "cp",
            "source",
            "--to",
            "@fake",
        ],
    )
    .capture_output()
    .unwrap();
    assert_output_ok(&names);
    assert_eq!(names.stdout, b"@fake\0");
    let ssh = fake_ssh(&t);
    let path = format!("{}/n", t.s("remote-home/data"));
    let output = completion_command(
        &t,
        &[
            "__complete",
            "bash",
            "9",
            "--",
            "syq",
            "cp",
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--src",
            "source",
            "--to",
            "fake",
            "--into",
            &path,
        ],
    )
    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
    .env(
        "PATH",
        format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
    )
    .capture_output()
    .unwrap();
    assert_output_ok(&output);
    assert_eq!(
        completion_values(&output.stdout),
        vec![(
            b'p',
            t.path("remote-home/data/nested/")
                .as_os_str()
                .as_encoded_bytes()
                .to_vec()
        )]
    );
}

#[test]
fn completion_details_keep_metadata_out_of_inserted_paths() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let t = Tmp::new();
    fs::write(t.path("alpha file"), vec![0; 2048]).unwrap();
    fs::set_permissions(t.path("alpha file"), fs::Permissions::from_mode(0o640)).unwrap();
    fs::create_dir(t.path("alpine")).unwrap();
    symlink("missing-target", t.path("alias")).unwrap();
    let plain = completion_command(&t, &["__complete", "bash", "2", "--", "syq", "cp", "al"])
        .current_dir(t.path(""))
        .run()
        .unwrap();
    assert_output_ok(&plain);
    assert_eq!(
        completion_values(&plain.stdout),
        vec![
            (b'f', b"alias".to_vec()),
            (b'f', b"alpha file".to_vec()),
            (b'p', b"alpine/".to_vec())
        ]
    );
    let detailed = completion_command(&t, &["__complete", "zsh", "2", "--", "syq", "cp", "al"])
        .env("SYQ_COMPLETION_DETAILS", "1")
        .current_dir(t.path(""))
        .run()
        .unwrap();
    assert_output_ok(&detailed);
    let records: Vec<_> = detailed
        .stdout
        .split(|b| *b == 0)
        .filter(|r| !r.is_empty())
        .collect();
    assert_eq!(records.len(), 6);
    assert_eq!(records[0], b"falias");
    assert!(String::from_utf8_lossy(records[1]).ends_with("alias -> missing-target"));
    assert_eq!(records[2], b"falpha file");
    let file = String::from_utf8_lossy(records[3]);
    assert!(file.starts_with("-rw-r----- "), "{file}");
    assert!(file.contains("2.0 KiB"), "{file}");
    assert!(file.contains(" UTC  alpha file"), "{file}");
    assert_eq!(records[4], b"palpine/");
    let directory = String::from_utf8_lossy(records[5]);
    assert!(
        directory.starts_with('d') && directory.contains('—'),
        "{directory}"
    );
    let bash = completion_command(&t, &["__complete-bash", "al", "--", "syq cp al"])
        .env("SYQ_COMPLETION_DETAILS", "1")
        .current_dir(t.path(""))
        .run()
        .unwrap();
    assert_output_ok(&bash);
    assert!(completion_values(&bash.stdout)
        .iter()
        .all(|(kind, _)| *kind == b'd'));
}

#[test]
fn return_via_completes_only_explicit_names_without_contacting_hosts() {
    let t = Tmp::new();
    write(&t.path(".syq-destinations-v3/laptop.json"), b"{}");
    fs::set_permissions(
        t.path(".syq-destinations-v3"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    executable(
        &t.path("bin/ssh"),
        b"#!/bin/sh\n: > \"$HOME/ssh-used\"\nexit 99\n",
    );
    for option in ["--auth-from"] {
        for (prefix, expected) in [
            ("lap", b"".as_slice()),
            ("@lap", b"@laptop\0"),
            ("absent", b""),
        ] {
            let output = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args([
                    "completion",
                    "__complete",
                    "fish",
                    "6",
                    "--",
                    "syq",
                    "cp",
                    "source",
                    "--to",
                    "backup",
                    option,
                    prefix,
                ])
                .env("HOME", t.path(""))
                .env("PATH", t.path("bin"))
                .env("SYQ_NO_UPDATE_CHECK", "1")
                .current_dir(t.path(""))
                .capture_output()
                .unwrap();
            assert_output_ok(&output);
            assert_eq!(output.stdout, expected, "{prefix}");
        }
    }
    assert!(!t.path("ssh-used").exists());
}

#[test]
fn automatic_authorization_completion_uses_ssh_but_never_prompts_receivers() {
    let t = Tmp::new();
    write(&t.path("local-folder/file"), b"payload");
    for name in ["laptop", "ssh"] {
        write(
            &t.path(&format!("home/.syq-destinations-v3/{name}.json")),
            b"{}",
        );
    }
    fs::set_permissions(
        t.path("home/.syq-destinations-v3"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    // A host inventory entry must remain an SSH provider, never become an
    // invented @receiving-name when completing that separate namespace.
    let key = ssh_key::PrivateKey::new(
        ssh_key::private::Ed25519Keypair::from_seed(&[9; 32]).into(),
        "",
    )
    .unwrap()
    .public_key()
    .to_openssh()
    .unwrap();
    write(
        &t.path("home/.ssh/known_hosts"),
        format!("ssh-fixture-authorization.invalid {key}\n").as_bytes(),
    );
    assert_completion_candidates(
        &t,
        &["syq", "cp", "source", "--auth-from", "ssh-fixture-"],
        &["ssh-fixture-authorization.invalid"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "cp", "source", "--auth-from", "alice@ssh-fixture-"],
        &["alice@ssh-fixture-authorization.invalid"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "persist", "auth-from", "@"],
        &["@laptop", "@ssh"],
    );
    assert_authorization_candidates(&t, &["syq", "persist", "auth-from", "ss"], &["ssh"]);
    assert_authorization_candidates(&t, &["syq", "persist", "auth-from", "@lap"], &["@laptop"]);
    assert_authorization_candidates(&t, &["syq", "persist", "auth-from", "au"], &["auto"]);
    assert_completion_candidates(&t, &["syq", "persist", "auth-from", "--r"], &["--reset"]);
    assert_completion_candidates(&t, &["syq", "cp", "source", "--auth-f"], &["--auth-from"]);
    assert_authorization_candidates(&t, &["syq", "cp", "source", "--auth-from", "ss"], &["ssh"]);
    assert_completion_candidates(
        &t,
        &["syq", "cp", "source", "--auth-from", "@ss"],
        &["@ssh"],
    );
    assert_authorization_candidates(&t, &["syq", "cp", "source", "--auth-from", "au"], &["auto"]);
    for (command, flag) in [
        ("rm", "--auth-from"),
        ("map", "--auth-from"),
        ("clean-partials", "--auth-from"),
        ("rsync", "--syq-auth-from"),
    ] {
        assert_authorization_candidates(&t, &["syq", command, flag, "@lap"], &["@laptop"]);
        assert_authorization_candidates(&t, &["syq", command, flag, "ss"], &["ssh"]);
    }
    assert_completion_candidates(
        &t,
        &["syq", "cp", "source", "--into", "local-f"],
        &["local-folder/"],
    );
    executable_support::write_executable(
        &t.path("bin/ssh"),
        b"#!/bin/sh\n: > \"$HOME/ssh-used\"\nexit 55\n",
        0o700,
    );
    for source in [false, true] {
        for selector in [
            vec![],
            vec!["--auth-from", "@laptop"],
            vec!["--auth-from", "auto"],
            vec!["--auth-from", "ssh"],
        ] {
            let uses_ssh = !selector.contains(&"@laptop");
            let mut words = if source {
                vec!["syq", "cp", "--from", "backup"]
            } else {
                vec!["syq", "cp", "source", "--to", "backup"]
            };
            words.extend(selector);
            if !source {
                words.push("--into");
            }
            words.push("anything");
            let index = (words.len() - 1).to_string();
            let mut args = vec!["__complete", "fish", &index, "--"];
            args.extend(words);
            let output = completion_command(&t, &args)
                .current_dir(t.path(""))
                .env("PATH", t.path("bin"))
                .capture_output()
                .unwrap();
            assert_output_ok(&output);
            assert!(output.stdout.is_empty(), "{output:?}");
            assert_eq!(t.path("home/ssh-used").exists(), uses_ssh);
            if uses_ssh {
                fs::remove_file(t.path("home/ssh-used")).unwrap();
            }
        }
    }
}

#[test]
fn ssh_completion_offers_auth_modes_without_probing_destinations() {
    let t = Tmp::new();
    write(&t.path("home/.syq-destinations-v3/laptop.json"), b"{}");
    fs::set_permissions(
        t.path("home/.syq-destinations-v3"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    executable_support::write_executable(
        &t.path("bin/ssh"),
        b"#!/bin/sh\n: > \"$HOME/ssh-used\"\nexit 55\n",
        0o700,
    );
    assert_completion_candidates(&t, &["syq", "ss"], &["ssh"]);
    assert_authorization_candidates(
        &t,
        &["syq", "ssh", "--auth-from", ""],
        &["@laptop", "auto", "ssh"],
    );
    assert_authorization_candidates(&t, &["syq", "ssh", "--auth-from", "auto"], &["auto"]);
    assert_authorization_candidates(&t, &["syq", "ssh", "--auth-from", "ssh"], &["ssh"]);
    assert_completion_candidates(&t, &["syq", "ssh", "--auth-from", "@laptop", "host"], &[]);
    assert_completion_candidates(
        &t,
        &["syq", "ssh", "--auth-from", "@laptop", "host", "--", "--he"],
        &[],
    );
    write(
        &t.path("home/.ssh/config"),
        b"Host provider-alias\n  HostName provider.invalid\n",
    );
    assert_completion_candidates(
        &t,
        &["syq", "ssh", "--auth-from", "provider-"],
        &["provider-alias"],
    );
    assert_completion_candidates(
        &t,
        &["syq", "persist", "auth-from", "provider-"],
        &["provider-alias"],
    );
    assert!(!t.path("home/ssh-used").exists());
}

#[test]
fn return_exec_completion_and_offline_selection_never_contact_ssh() {
    let t = Tmp::new();
    write(&t.path("home/.syq-destinations-v3/laptop.json"), b"{}");
    fs::set_permissions(
        t.path("home/.syq-destinations-v3"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert_completion_candidates(&t, &["syq", "ex"], &["exec"]);
    assert_completion_candidates(&t, &["syq", "exec", "--on", "lap"], &[]);
    assert_completion_candidates(&t, &["syq", "exec", "--on", "@lap"], &["@laptop"]);
    assert_completion_candidates(&t, &["syq", "exec", "--cw"], &["--cwd"]);
    assert_completion_candidates(&t, &["syq", "exec", "--on", "laptop", "--", "--he"], &[]);
    executable_support::write_executable(
        &t.path("bin/ssh"),
        b"#!/bin/sh\n: > \"$HOME/ssh-used\"\nexit 55\n",
        0o700,
    );
    for name in ["absent", "@absent", "user@host", "host:22"] {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["exec", "--on", name, "--", "true"])
            .env("HOME", t.path("home"))
            .env("PATH", t.path("bin"))
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .capture_output()
            .unwrap();
        assert!(!output.status.success());
        if name == "@absent" {
            let error = String::from_utf8_lossy(&output.stderr);
            assert!(
                error.contains(
                    "no receiving machine named @absent is connected to this server account; did you mean @laptop?"
                ),
                "{error}"
            );
            assert!(
                error.contains("run `syq persist connect HOST` on it"),
                "{error}"
            );
            assert!(
                !error.contains(".syq-destinations") && !error.contains("os error"),
                "{error}"
            );
        }
        assert!(!t.path("home/ssh-used").exists());
    }
    // An empty registry gives setup instructions instead of suggesting a name.
    fs::remove_file(t.path("home/.syq-destinations-v3/laptop.json")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["exec", "--on", "@laptop", "--", "true"])
        .env("HOME", t.path("home"))
        .env("PATH", t.path("bin"))
        .capture_output()
        .unwrap();
    assert!(!output.status.success());
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("no receiving machine named @laptop is connected to this server account."),
        "{error}"
    );
    assert!(
        error.contains("run `syq persist connect HOST` on it (for example your laptop)"),
        "{error}"
    );
    assert!(
        !error.contains("did you mean") && !error.contains("Names registered here"),
        "{error}"
    );
    // Other read failures still explain their cause rather than claiming absence.
    write(&t.path("home/.syq-destinations-v3/laptop.json"), b"{}");
    fs::set_permissions(
        t.path("home/.syq-destinations-v3/laptop.json"),
        fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["exec", "--on", "@laptop", "--", "true"])
        .env("HOME", t.path("home"))
        .env("PATH", t.path("bin"))
        .capture_output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        error.contains("cannot read the registration for @laptop"),
        "{error}"
    );
    assert!(!error.contains("no receiving machine"), "{error}");
    let output = completion_command(
        &t,
        &[
            "__complete",
            "fish",
            "5",
            "--",
            "syq",
            "exec",
            "--on",
            "laptop",
            "--cwd",
            "anything",
        ],
    )
    .env("PATH", t.path("bin"))
    .capture_output()
    .unwrap();
    assert_output_ok(&output);
    assert!(output.stdout.is_empty());
    assert!(!t.path("home/ssh-used").exists());
}

#[cfg(debug_assertions)]
#[test]
fn concurrent_identical_and_different_copies_publish_complete_files() {
    // Exercise publication and retained-basis races through isolated receiver
    // processes, without spending seconds encrypting bulk data in debug builds.
    // Pipes preserve the same file operations and multi-block fixtures.
    for identical in [true, false] {
        for existing in [false, true] {
            let t = Tmp::new();
            let mut first_data = vec![b'a'; 8 << 20];
            first_data[..4 << 20].fill(b'o');
            let second_data = if identical {
                first_data.clone()
            } else {
                vec![b'b'; 8 << 20]
            };
            write(&t.path("first"), &first_data);
            write(&t.path("second"), &second_data);
            if existing {
                write(&t.path("out"), &vec![b'o'; 8 << 20]);
            }
            let ready = t.path("ready");
            let continuation = t.path("continue");
            let (ready_env, continue_env) = if existing {
                ("SYQ_TEST_BASIS_READY_FILE", "SYQ_TEST_BASIS_CONTINUE_FILE")
            } else {
                (
                    "SYQ_TEST_PARTIAL_READY_FILE",
                    "SYQ_TEST_PARTIAL_CONTINUE_FILE",
                )
            };
            let mut first = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args([
                    "cp",
                    "--if-exists=update",
                    "--compare=hash",
                    "--no-tcp",
                    "--resource-limits",
                    "bandwidth=1G",
                    "--performance-tuning",
                    "workers=2",
                    "--no-progress",
                    &t.s("first"),
                    "--as",
                    &t.s("out"),
                ])
                .env("SYQ_TEST_PER_FILE_COMPARISON", "1")
                .env(ready_env, &ready)
                .env(continue_env, &continuation)
                // This barrier covers the second complete copy, including
                // hashing and publication on a loaded macOS CI runner.
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            wait_for_confinement_marker(
                &mut first,
                &ready,
                &format!(
                    "overlapping copy preparation (identical={identical}, existing={existing})"
                ),
            );
            let second_started = std::time::Instant::now();
            let second = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args([
                    "cp",
                    "--if-exists=update",
                    "--compare=hash",
                    "--no-tcp",
                    "--resource-limits",
                    "bandwidth=1G",
                    "--performance-tuning",
                    "workers=2",
                    "--no-progress",
                    &t.s("second"),
                    "--as",
                    &t.s("out"),
                ])
                .env("SYQ_TEST_PER_FILE_COMPARISON", "1")
                .run()
                .unwrap();
            let second_published = fs::read(t.path("out"));
            release_confinement_barrier(&continuation);
            let first = first.wait_with_output().unwrap();
            assert_output_ok(&second);
            assert!(
                first.status.success(),
                "first copy failed: identical={identical}, existing={existing}, \
                 competitor elapsed={:?}, first={first:?}, second={second:?}",
                second_started.elapsed(),
            );
            assert_eq!(
                second_published.unwrap(),
                second_data,
                "competitor publication: identical={identical}, existing={existing}"
            );
            assert_eq!(
                read(&t.path("out")),
                first_data,
                "identical={identical}, existing={existing}"
            );
            assert!(partial_files(&t.0).is_empty());
        }
    }
}

#[test]
fn legacy_ssh_names_can_be_forgotten_but_are_not_suggested_for_connections() {
    let t = Tmp::new();
    let cache = t.path("cache/syq/completion-endpoints.json");
    // Unchanged cache from two successful SSH listings with syq v0.12.0.
    let fixture = br#"{
  "endpoints": [
    {
      "user": "CORP\\alice",
      "host": "nas",
      "port": null,
      "last_success": 1797874965
    },
    {
      "user": null,
      "host": "work-nas",
      "port": null,
      "last_success": 1797874965
    }
  ]
}
"#;
    write_private(&cache, fixture);
    let list = || {
        let output = completion_command(&t, &["cache", "list"]).run().unwrap();
        assert_output_ok(&output);
        output.stdout
    };
    assert_eq!(list(), b"CORP\\alice@nas\nwork-nas\n");
    let suggestions = completion_command(
        &t,
        &["__complete", "bash", "3", "--", "syq", "cp", "--from", ""],
    )
    .run()
    .unwrap();
    assert_output_ok(&suggestions);
    let values = completion_values(&suggestions.stdout);
    assert!(!values.iter().any(|(_, name)| name == br"CORP\alice@nas"));
    assert!(values.iter().any(|(_, name)| name == b"work-nas"));
    assert_eq!(fs::read(&cache).unwrap(), fixture);
    let forgotten = completion_command(&t, &["cache", "forget", r"CORP\alice@nas"])
        .run()
        .unwrap();
    assert_output_ok(&forgotten);
    assert_eq!(forgotten.stdout, b"forgot CORP\\alice@nas\n");
    assert_eq!(list(), b"work-nas\n");
}

/// Pushing to a host that already heads the completion cache leaves the file
/// untouched. A damaged cache is replaced instead of blocking later updates.
#[test]
fn completion_cache_skips_repeated_hosts_and_replaces_damaged_files() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    let ssh = fake_ssh(&t);
    write(&t.path("source"), b"data");
    let cache = t.path("cache/syq/completion-endpoints.json");
    let push = |destination: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                "--no-progress",
                "--no-tcp",
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
            ])
            .arg(t.path("source"))
            .args(["--to", "fake.example", "--as"])
            .arg(t.path(destination))
            .env("HOME", t.path("home"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .run()
            .unwrap();
        assert_output_ok(&output);
    };

    push("first");
    let written = fs::metadata(&cache).unwrap().ino();
    push("second");
    assert_eq!(fs::metadata(&cache).unwrap().ino(), written);

    write(&cache, b"{");
    push("third");
    let listed = completion_command(&t, &["cache", "list"]).run().unwrap();
    assert_output_ok(&listed);
    assert_eq!(listed.stdout, b"fake.example\n");
}

// A recorded approved master with an owned live socket for readiness probes;
// the fake SSH command handles configuration and session execution.
struct ApprovedCompletionListener {
    stop: std::os::unix::net::UnixStream,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl ApprovedCompletionListener {
    fn bind(path: &Path) -> Self {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::{UnixListener, UnixStream};
        let listener = UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (stop, cancelled) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || loop {
            let mut events = [
                libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: cancelled.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let result = unsafe { libc::poll(events.as_mut_ptr(), events.len() as _, -1) };
            if result < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            assert!(result > 0, "poll completion fixture listener");
            if events[1].revents != 0 {
                break;
            }
            // Readiness probes only connect. Drain them so a long test does
            // not fill the socket backlog or need a fake ssh -O check.
            match listener.accept() {
                Ok((probe, _)) => drop(probe),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => panic!("accept completion readiness probe: {error}"),
            }
        });
        Self {
            stop,
            worker: Some(worker),
        }
    }
}

impl Drop for ApprovedCompletionListener {
    fn drop(&mut self) {
        self.stop.shutdown(std::net::Shutdown::Both).unwrap();
        self.worker.take().unwrap().join().unwrap();
    }
}
const APPROVED_LOCAL_CONFIG: &str =
    "user approved\nhostname resolved.example\nport 2222\nhostkeyalgorithms ssh-ed25519\n";
fn approved_completion_master(t: &Tmp, authorizer: &str) -> (PathBuf, ApprovedCompletionListener) {
    approved_completion_master_in(t, authorizer, None)
}

fn approved_completion_master_in(
    t: &Tmp,
    authorizer: &str,
    domain: Option<&Path>,
) -> (PathBuf, ApprovedCompletionListener) {
    let scope = ephemeral_scope(t);
    let parent = domain.unwrap_or_else(|| scope.parent().unwrap());
    let approved = parent.join(format!("approved-{authorizer}"));
    let index = parent.join("authorized-ssh-v1");
    fs::rename(&scope, &approved).unwrap();
    fs::create_dir_all(&index).unwrap();
    fs::set_permissions(&index, fs::Permissions::from_mode(0o700)).unwrap();
    let control = approved.join("s");
    if domain.is_some() {
        let generation = "c".repeat(64);
        for path in [
            index.join("account-generation"),
            control.with_extension("generation"),
        ] {
            write(&path, generation.as_bytes());
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let listener = ApprovedCompletionListener::bind(&control);
    #[derive(serde::Serialize)]
    struct Endpoint<'a> {
        user: Option<&'a str>,
        host: &'a str,
        port: Option<u16>,
    }
    #[derive(serde::Serialize)]
    struct Registration<'a> {
        version: u16,
        identity: &'a str,
        socket: PathBuf,
        secret: &'a str,
        program: Vec<u8>,
    }
    #[derive(serde::Serialize)]
    struct Policy<'a> {
        endpoint: Endpoint<'a>,
        host_algorithms: &'a str,
        known_hosts: String,
    }
    #[derive(serde::Serialize)]
    struct Selection<'a> {
        provider: String,
        policy: Policy<'a>,
        local: serde_json::Value,
    }
    let requested = Endpoint {
        user: None,
        host: "backup",
        port: None,
    };
    let registry = t.path("home/.syq-destinations-v3");
    fs::create_dir_all(&registry).unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o700)).unwrap();
    let registration = serde_json::to_vec(&Registration {
        version: 3,
        identity: "fixture-provider",
        socket: t.runtime().join("provider.sock"),
        secret: "fixture-secret",
        program: env!("CARGO_BIN_EXE_syq").as_bytes().to_vec(),
    })
    .unwrap();
    let registration_path = registry.join(format!("{authorizer}.json"));
    write(&registration_path, &registration);
    fs::set_permissions(registration_path, fs::Permissions::from_mode(0o600)).unwrap();
    let provider = blake3::hash(&registration).to_hex().to_string();
    let key = ssh_key::PrivateKey::new(
        ssh_key::private::Ed25519Keypair::from_seed(&[9; 32]).into(),
        "",
    )
    .unwrap()
    .public_key()
    .to_openssh()
    .unwrap();
    let config_digest = blake3::hash(APPROVED_LOCAL_CONFIG.as_bytes())
        .to_hex()
        .to_string();
    let selected = Selection {
        provider,
        local: serde_json::json!({
            "requested": requested,
            "endpoint": {"user": "approved", "host": "resolved.example", "port": 2222},
            "host_key_alias": null, "config_digest": config_digest,
            "route": "Direct", "host_key_algorithms": "ssh-ed25519", "hop": null,
        }),
        policy: Policy {
            endpoint: Endpoint {
                user: Some("approved"),
                host: "resolved.example",
                port: Some(2222),
            },
            host_algorithms: "ssh-ed25519",
            known_hosts: format!("syq-approved-peer {key}\n"),
        },
    };
    let peer = serde_json::json!({
        "user": "approved", "host": "resolved.example", "port": 2222,
        "known_hosts": format!("syq-copy-peer {key}\n"), "algorithms": "ssh-ed25519",
    });
    let peer_path = control.with_extension("peer.json");
    write(&peer_path, &serde_json::to_vec(&peer).unwrap());
    fs::set_permissions(peer_path, fs::Permissions::from_mode(0o600)).unwrap();
    let record = serde_json::json!({
        "version": 1, "authorizer": authorizer, "requested": requested,
        "endpoint": selected.policy.endpoint, "control": control,
    });
    let identity = serde_json::to_vec(&(
        "local-account-v1",
        authorizer,
        &requested,
        &selected.provider,
        &selected.policy,
        &config_digest,
    ))
    .unwrap();
    let path = index.join(format!("{}.json", blake3::hash(&identity).to_hex()));
    write(&path, &serde_json::to_vec(&record).unwrap());
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    let directory = index.join("resolution-v1");
    fs::create_dir_all(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let identity = serde_json::to_vec(&(authorizer, &requested, &selected.provider)).unwrap();
    let path = directory.join(format!("{}.json", blake3::hash(&identity).to_hex()));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let entry = serde_json::json!({"version": 1, "authorizer": authorizer, "requested": requested,
        "selected": selected, "checked": now, "attempted": now});
    write(&path, &serde_json::to_vec(&entry).unwrap());
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    (control, listener)
}

fn approved_completion_fixture(t: &Tmp) {
    fs::create_dir(t.runtime()).unwrap();
    fs::create_dir_all(t.path("remote-home/data/nested")).unwrap();
    let ssh = fake_ssh(t);
    let script = fs::read_to_string(&ssh).unwrap()
        .replacen("#!/bin/sh\n", &format!("#!/bin/sh\nif [ \"$1\" = -G ]; then printf '%s' '{}'; exit 0; fi\n", APPROVED_LOCAL_CONFIG), 1)
        .replace("-o|-l|-p|-S)", "-o|-l|-p|-S|-F)")
        .replace("shift\nHOME=", "shift\nif [ -n \"${FAKE_SSH_SESSION_STATUS:-}\" ]; then exit \"$FAKE_SSH_SESSION_STATUS\"; fi\nHOME=");
    executable(&ssh, script.as_bytes());
    assert_output_ok(&persistence_command(t, &["on"]).run().unwrap());
}

fn approved_completion_command(t: &Tmp, words: &[&str]) -> Command {
    let index = (words.len() - 1).to_string();
    let mut args = vec!["__complete", "bash", &index, "--"];
    args.extend_from_slice(words);
    let mut command = completion_command(t, &args);
    command
        .current_dir(t.path(""))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("PATH", format!("{}:/usr/bin:/bin", t.path("bin").display()))
        // These fixtures assert each invocation's authority selection. A
        // replacement pool spare must not write into the next invocation's
        // trace or inherit its predecessor's fake SSH failure setting.
        .env("SYQ_TEST_POOL_IDLE_SECS", "0")
        // Completion gives `ssh -G` 200 ms before it treats the approved
        // connection as unusable; a loaded runner can take longer to start
        // the fixture's shell script.
        .env("SYQ_TEST_CACHED_SSH_CONFIG_MS", "30000")
        .env("SYQ_COMPLETION_DEBUG", "1");
    command
}

#[test]
fn approved_completion_takes_ready_pool_without_foreground_ssh() {
    let t = Tmp::new();
    approved_completion_fixture(&t);
    let (control, master) = approved_completion_master(&t, "laptop");
    let ssh = t.path("bin/ssh");
    let script = fs::read_to_string(&ssh).unwrap().replacen(
        r#"printf '%s\n' "$*" >> "$FAKE_RSH_LOG""#,
        r#"if [ "${TEST_FORBID_NEW_SSH:-0}" = 1 ]; then
  : > "$HOME/forbidden-ssh"
  exit 91
fi
printf '%s\n' "$*" >> "$FAKE_RSH_LOG""#,
        1,
    );
    assert!(script.contains("TEST_FORBID_NEW_SSH"));
    executable(&ssh, script.as_bytes());
    let path = format!("{}/n", t.s("remote-home/data"));
    let words = [
        "syq",
        "cp",
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
        "--from",
        "backup",
        "--auth-from",
        "@laptop",
        &path,
    ];
    let first = approved_completion_command(&t, &words)
        .env("SYQ_TEST_POOL_IDLE_SECS", "5")
        .run()
        .unwrap();
    assert_output_ok(&first);
    assert!(!first.stdout.is_empty(), "{first:?}");
    // The first command's own session must not authenticate either, so only an
    // option that nothing but the pool passes tells that its helper is there.
    wait_for(
        "the approved completion pool's first helper",
        std::time::Duration::from_secs(10),
        || {
            fs::read_to_string(t.path("rsh.log"))
                .unwrap_or_default()
                .lines()
                .any(|line| {
                    line.contains("GSSAPIDelegateCredentials=no") && line.contains("--server")
                })
        },
    );
    // The existing pool inherited no prohibition. Only this invocation must
    // complete from its ready spare instead of opening a foreground session.
    // Local ssh -G remains available to validate the requester configuration.
    let second = approved_completion_command(&t, &words)
        .env("TEST_FORBID_NEW_SSH", "1")
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    // Losing the owned master stops its pool, including any replacement
    // helper. The five-second idle bound also covers an earlier test panic.
    drop(master);
    fs::remove_file(&control).unwrap();
    wait_for(
        "the approved completion pool to exit",
        std::time::Duration::from_secs(10),
        || {
            !control.with_extension("pool").exists()
                && !control.with_extension("pool.lock").exists()
        },
    );
    assert_output_ok(&second);
    assert_eq!(
        completion_values(&second.stdout),
        completion_values(&first.stdout)
    );
    assert!(
        stderr_of(&second).contains("control connection from the session pool"),
        "{second:?}"
    );
    assert!(
        !t.path("home/forbidden-ssh").exists(),
        "completion opened another SSH session"
    );
}

#[test]
fn approved_completion_respects_authorization_for_source_and_destination_paths() {
    let t = Tmp::new();
    approved_completion_fixture(&t);
    let (control, _master) = approved_completion_master(&t, "laptop");
    let path = format!("{}/n", t.s("remote-home/data"));
    for source in [false, true] {
        for mode in [None, Some("auto"), Some("@laptop"), Some("ssh")] {
            let mut words = vec!["syq", "cp", "--syq-path", env!("CARGO_BIN_EXE_syq")];
            if source {
                words.extend(["--from", "backup"]);
            } else {
                words.extend(["file", "--to", "backup"]);
            }
            if let Some(mode) = mode {
                words.extend(["--auth-from", mode]);
            }
            if !source {
                words.push("--into");
            }
            words.push(&path);
            let mut invocation = approved_completion_command(&t, &words);
            if mode != Some("@laptop") {
                // Refuse native login before it can warm the unrelated native
                // helper pool. This case checks routing, not that pool's lifecycle.
                invocation.env("FAKE_SSH_SESSION_STATUS", "55");
            }
            let output = invocation.run().unwrap();
            assert_output_ok(&output);
            if mode != Some("@laptop") {
                assert!(output.stdout.is_empty(), "{output:?}");
            } else {
                assert!(output.stderr.is_empty(), "{output:?}");
                assert_eq!(
                    completion_values(&output.stdout),
                    vec![(
                        b'p',
                        t.path("remote-home/data/nested/")
                            .into_os_string()
                            .into_vec()
                    )]
                );
            }
            let log = fs::read_to_string(t.path("rsh.log")).unwrap();
            if mode != Some("@laptop") {
                assert!(!log.contains("ProxyCommand=false"), "{log}");
                assert!(!log.contains("resolved.example"), "{log}");
                assert!(!log.contains("-O check"), "{log}");
                assert!(log.contains("backup"), "{log}");
            } else {
                assert!(log.contains(&format!("-S {}", control.display())), "{log}");
                assert!(log.contains("ProxyCommand=false"), "{log}");
                assert!(
                    log.contains("-l approved -p 2222 -- resolved.example"),
                    "{log}"
                );
                assert!(!log.contains("ControlMaster=auto"), "{log}");
                assert!(!log.contains("-- backup"), "{log}");
            }
            fs::remove_file(t.path("rsh.log")).unwrap();
        }
    }
    // Saved defaults and overrides also use the common path for other commands.
    write_private(
        &t.path("config/syq/auth-from.json"),
        br#"{"default":"ssh","hosts":{"backup":"@laptop"}}"#,
    );
    for (command, endpoint_flag) in [
        ("cp", "--from"),
        ("map", "--from"),
        ("rm", "--on"),
        ("clean-partials", "--on"),
    ] {
        let words = [
            "syq",
            command,
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            endpoint_flag,
            "backup",
            &path,
        ];
        let output = approved_completion_command(&t, &words).run().unwrap();
        assert_output_ok(&output);
        assert!(!output.stdout.is_empty(), "{command}: {output:?}");
        let log = fs::read_to_string(t.path("rsh.log")).unwrap();
        assert!(log.contains("ProxyCommand=false"), "{command}: {log}");
        fs::remove_file(t.path("rsh.log")).unwrap();
    }
    let remote_path = format!("backup:{path}");
    let output = approved_completion_command(
        &t,
        &[
            "syq",
            "rsync",
            "--rsync-path",
            env!("CARGO_BIN_EXE_syq"),
            &remote_path,
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert!(!output.stdout.is_empty(), "{output:?}");
    assert!(fs::read_to_string(t.path("rsh.log"))
        .unwrap()
        .contains("ProxyCommand=false"));
    fs::remove_file(t.path("rsh.log")).unwrap();
    for mode in ["@missing", "ssh", "auto"] {
        let output = approved_completion_command(
            &t,
            &[
                "syq",
                "rsync",
                "--rsync-path",
                env!("CARGO_BIN_EXE_syq"),
                "--syq-auth-from",
                mode,
                &remote_path,
            ],
        )
        .env("FAKE_SSH_SESSION_STATUS", "55")
        .run()
        .unwrap();
        assert_output_ok(&output);
        assert!(output.stdout.is_empty(), "{output:?}");
        if mode != "@missing" {
            let log = fs::read_to_string(t.path("rsh.log")).unwrap();
            assert!(!log.contains("ProxyCommand=false"), "{log}");
            assert!(!log.contains("-O check"), "{log}");
            fs::remove_file(t.path("rsh.log")).unwrap();
        } else {
            assert!(!t.path("rsh.log").exists());
        }
    }
}

#[test]
fn approved_completion_keeps_cached_policy_read_only_and_provider_bound() {
    let t = Tmp::new();
    approved_completion_fixture(&t);
    let (control, _master) = approved_completion_master(&t, "laptop");
    let directory = control
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("authorized-ssh-v1/resolution-v1");
    let cache_path = fs::read_dir(&directory)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut entry: serde_json::Value =
        serde_json::from_slice(&fs::read(&cache_path).unwrap()).unwrap();
    entry["checked"] = 0.into();
    entry["attempted"] = 0.into();
    let original = serde_json::to_vec(&entry).unwrap();
    write(&cache_path, &original);
    let path = format!("{}/n", t.s("remote-home/data"));
    let words = [
        "syq",
        "cp",
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
        "--from",
        "backup",
        "--auth-from",
        "@laptop",
        &path,
    ];
    let output = approved_completion_command(&t, &words).run().unwrap();
    assert_output_ok(&output);
    assert!(!output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fs::read(&cache_path).unwrap(), original);
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(
        log.lines().all(|line| line.contains("ProxyCommand=false")),
        "{log}"
    );
    fs::remove_file(t.path("rsh.log")).unwrap();

    let registration_path = t.path("home/.syq-destinations-v3/laptop.json");
    let registration = fs::read(&registration_path).unwrap();
    let mut changed: serde_json::Value = serde_json::from_slice(&registration).unwrap();
    changed["secret"] = "different-provider-generation".into();
    write(&registration_path, &serde_json::to_vec(&changed).unwrap());
    let output = approved_completion_command(&t, &words)
        .env_remove("SYQ_COMPLETION_DEBUG")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(!t.path("rsh.log").exists());
    assert_eq!(fs::read(&cache_path).unwrap(), original);

    write(&registration_path, &registration);
    write(&cache_path, b"{");
    let output = approved_completion_command(&t, &words)
        .env_remove("SYQ_COMPLETION_DEBUG")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(!t.path("rsh.log").exists());
    assert_eq!(fs::read(&cache_path).unwrap(), b"{");
}

#[test]
fn ordinary_provider_completion_never_establishes_a_provider_or_native_fallback() {
    let t = Tmp::new();
    approved_completion_fixture(&t);
    let _master = approved_completion_master(&t, "laptop");
    let path = format!("{}/n", t.s("remote-home/data"));
    let remote_path = format!("backup:{path}");
    for saved in [false, true] {
        if saved {
            write_private(
                &t.path("config/syq/auth-from.json"),
                br#"{"default":"helper@provider.example:2222"}"#,
            );
        }
        for (command, endpoint_flag) in [
            ("cp", "--from"),
            ("cp", "--to"),
            ("map", "--from"),
            ("rm", "--on"),
            ("clean-partials", "--on"),
            ("rsync", ""),
        ] {
            let rsync = command == "rsync";
            let mut words = vec![
                "syq",
                command,
                if rsync { "--rsync-path" } else { "--syq-path" },
                env!("CARGO_BIN_EXE_syq"),
            ];
            if !saved {
                words.extend([
                    if rsync {
                        "--syq-auth-from"
                    } else {
                        "--auth-from"
                    },
                    "helper@provider.example:2222",
                ]);
            }
            if endpoint_flag == "--to" {
                words.push("file");
            }
            if !rsync {
                words.extend([endpoint_flag, "backup"]);
            }
            if endpoint_flag == "--to" {
                words.push("--into");
            }
            words.push(if rsync { &remote_path } else { &path });
            let output = approved_completion_command(&t, &words)
                .env_remove("SYQ_COMPLETION_DEBUG")
                .run()
                .unwrap();
            assert_output_ok(&output);
            assert!(output.stdout.is_empty(), "{command}: {output:?}");
            assert!(output.stderr.is_empty(), "{command}: {output:?}");
            assert!(
                !t.path("rsh.log").exists(),
                "{command} unexpectedly ran SSH"
            );
        }
    }
}

#[test]
fn approved_completion_selected_and_unselected_masters_keep_their_routes() {
    let t = Tmp::new();
    approved_completion_fixture(&t);
    let (control, _master) = approved_completion_master(&t, "laptop");
    let path = format!("{}/n", t.s("remote-home/data"));
    let words = |mode| {
        vec![
            "syq",
            "cp",
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--from",
            "backup",
            "--auth-from",
            mode,
            &path,
        ]
    };
    let output = approved_completion_command(&t, &words("@missing"))
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no live approved account connection"),
        "{output:?}"
    );
    assert!(!t.path("rsh.log").exists());

    let _other = approved_completion_master(&t, "other");
    let output = approved_completion_command(&t, &words("auto"))
        .env("FAKE_SSH_SESSION_STATUS", "55")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert!(output.stdout.is_empty());
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("more than one laptop"),
        "{output:?}"
    );
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(!log.contains("-O check"), "{log}");
    assert!(!log.contains("ProxyCommand=false"), "{log}");
    assert!(!log.contains("resolved.example"), "{log}");
    assert!(log.contains("-- backup"), "{log}");
    fs::remove_file(t.path("rsh.log")).unwrap();

    let output = approved_completion_command(&t, &words("@laptop"))
        .env("FAKE_SSH_SESSION_STATUS", "55")
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert!(output.stdout.is_empty());
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(
        log.lines().all(|line| line.contains("ProxyCommand=false")),
        "{log}"
    );
    assert_eq!(
        log.lines()
            .filter(|line| !line.contains("-O check"))
            .count(),
        1,
        "{log}"
    );
    fs::remove_file(t.path("rsh.log")).unwrap();

    drop(_master);
    // Another test's concurrent fork can briefly retain the old listener.
    // Bind without listening to establish a stale socket independently of
    // those inherited descriptors, preserving the separate missing-path case.
    fs::remove_file(&control).unwrap();
    let stale = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
    stale
        .bind(&socket2::SockAddr::unix(&control).unwrap())
        .unwrap();
    drop(stale);
    assert!(control.exists(), "stale socket pathname must remain");
    for missing in [false, true] {
        if missing {
            fs::remove_file(&control).unwrap();
        }
        let output = approved_completion_command(&t, &words("@laptop"))
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(output.stdout.is_empty(), "missing={missing}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("no live approved account connection"),
            "missing={missing}: {output:?}"
        );
        assert!(!t.path("rsh.log").exists());
    }
}

#[test]
fn approved_completion_keeps_explicit_scope_and_remote_shell_meanings() {
    let t = Tmp::new();
    approved_completion_fixture(&t);
    let _master = approved_completion_master(&t, "laptop");
    write_private(
        &t.path("config/syq/auth-from.json"),
        br#"{"default":"@missing"}"#,
    );
    let scope = ephemeral_scope(&t);
    let path = format!("{}/n", t.s("remote-home/data"));
    for source in [false, true] {
        for scope_route in [false, true] {
            let mut words = vec!["syq", "cp", "--syq-path", env!("CARGO_BIN_EXE_syq")];
            if source {
                words.extend(["--from", "backup"]);
            } else {
                words.extend(["file", "--to", "backup"]);
            }
            if scope_route {
                words.extend(["--pscope", scope.to_str().unwrap()]);
            } else {
                words.extend(["--rsh", "custom-shell"]);
            }
            if !source {
                words.push("--into");
            }
            words.push(&path);
            let output = approved_completion_command(&t, &words)
                .env("FAKE_SSH_SESSION_STATUS", "55")
                .run()
                .unwrap();
            assert_output_ok(&output);
            assert!(output.stdout.is_empty(), "{output:?}");
            if scope_route {
                let log = fs::read_to_string(t.path("rsh.log")).unwrap();
                assert!(!log.contains("ProxyCommand=false"), "{log}");
                assert!(log.contains(scope.to_str().unwrap()), "{log}");
                fs::remove_file(t.path("rsh.log")).unwrap();
                // A global approved connection cannot satisfy an explicit
                // authorizer in a fresh scope, and must not trigger native login.
                let mut explicit = words.clone();
                // Keep --into adjacent to its path in the destination case.
                explicit.splice(2..2, ["--auth-from", "@laptop"]);
                let output = approved_completion_command(&t, &explicit).run().unwrap();
                assert_output_ok(&output);
                assert!(output.stdout.is_empty(), "{output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains("no live approved account connection"),
                    "{output:?}"
                );
                assert!(!t.path("rsh.log").exists());
            } else {
                assert!(output.stdout.is_empty(), "{output:?}");
                assert!(!t.path("rsh.log").exists());
            }
        }
    }
}

#[test]
fn approved_completion_uses_only_selected_domain_preferences_and_accounts() {
    let t = Tmp::new();
    approved_completion_fixture(&t);
    let (global, _global_master) = approved_completion_master(&t, "laptop");
    let scope = ephemeral_scope(&t);
    let (scoped, _scoped_master) = approved_completion_master_in(&t, "laptop", Some(&scope));
    write_private(
        &t.path("config/syq/auth-from.json"),
        br#"{"default":"@missing"}"#,
    );
    write_private(&scope.join("auth-from.json"), br#"{"default":"@laptop"}"#);
    let path = format!("{}/n", t.s("remote-home/data"));
    let remote_path = format!("backup:{path}");
    for (command, endpoint_flag) in [
        ("cp", "--from"),
        ("cp", "--to"),
        ("map", "--from"),
        ("rm", "--on"),
        ("clean-partials", "--on"),
        ("rsync", ""),
    ] {
        let rsync = command == "rsync";
        let mut words = vec![
            "syq",
            command,
            if rsync { "--rsync-path" } else { "--syq-path" },
            env!("CARGO_BIN_EXE_syq"),
            if rsync { "--syq-pscope" } else { "--pscope" },
            scope.to_str().unwrap(),
        ];
        if endpoint_flag == "--to" {
            words.push("file");
        }
        if !rsync {
            words.extend([endpoint_flag, "backup"]);
        }
        if endpoint_flag == "--to" {
            words.push("--into");
        }
        words.push(if rsync { &remote_path } else { &path });
        let output = approved_completion_command(&t, &words).run().unwrap();
        assert_output_ok(&output);
        assert!(!output.stdout.is_empty(), "{command}: {output:?}");
        assert!(output.stderr.is_empty(), "{command}: {output:?}");
        let log = fs::read_to_string(t.path("rsh.log")).unwrap();
        assert!(
            log.contains(&format!("-S {}", scoped.display())),
            "{command}: {log}"
        );
        assert!(!log.contains(global.to_str().unwrap()), "{command}: {log}");
        assert!(
            log.lines().all(|line| line.contains("ProxyCommand=false")),
            "{command}: {log}"
        );
        fs::remove_file(t.path("rsh.log")).unwrap();
    }
    // Explicit native choice overrides the scope's named default and master.
    let output = approved_completion_command(
        &t,
        &[
            "syq",
            "cp",
            "--pscope",
            scope.to_str().unwrap(),
            "--auth-from",
            "ssh",
            "--from",
            "backup",
            &path,
        ],
    )
    .env("FAKE_SSH_SESSION_STATUS", "55")
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert!(output.stdout.is_empty(), "{output:?}");
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(!log.contains("ProxyCommand=false"), "{log}");
    assert!(log.contains(scope.to_str().unwrap()), "{log}");
}

#[test]
fn approved_completion_auto_ignores_malformed_optional_state() {
    for damaged in [
        "unrelated-index",
        "persistence-with-index",
        "persistence-without-index",
    ] {
        let t = Tmp::new();
        approved_completion_fixture(&t);
        let master = (damaged != "persistence-without-index")
            .then(|| approved_completion_master(&t, "laptop"));
        let index = master.as_ref().map(|(control, _listener)| {
            control
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("authorized-ssh-v1")
        });
        if damaged == "unrelated-index" {
            let path = index.as_ref().unwrap().join("unrelated.json");
            write(&path, b"{");
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        } else {
            write(&t.path("config/syq/persistence.json"), b"{");
        }
        let path = format!("{}/n", t.s("remote-home/data"));
        // Auto never inspects account authority. Explicit provider selection
        // remains usable independently of ordinary persistence settings.
        let explicit_available = damaged == "persistence-with-index";
        let expected = vec![(
            b'p',
            t.path("remote-home/data/nested/")
                .into_os_string()
                .into_vec(),
        )];
        for source in [false, true] {
            let mut words = vec!["syq", "cp", "--syq-path", env!("CARGO_BIN_EXE_syq")];
            if source {
                words.extend(["--from", "backup"]);
            } else {
                words.extend(["file", "--to", "backup", "--into"]);
            }
            words.push(&path);
            // Refuse native login before Hello while proving that neither
            // optional persistence damage nor account records choose a provider.
            let output = approved_completion_command(&t, &words)
                .env("FAKE_SSH_SESSION_STATUS", "55")
                .run()
                .unwrap();
            assert_output_ok(&output);
            assert!(output.stdout.is_empty(), "{damaged}: {output:?}");
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert!(
                !diagnostic.contains("cannot inspect approved SSH"),
                "{diagnostic}"
            );
            assert_eq!(
                diagnostic.contains("warning:"),
                damaged != "unrelated-index",
                "{diagnostic}"
            );
            let log = fs::read_to_string(t.path("rsh.log")).unwrap();
            assert_eq!(log.lines().count(), 1, "{damaged}: {log}");
            assert!(log.contains("-- backup"), "{damaged}: {log}");
            assert!(!log.contains("-O check"), "{damaged}: {log}");
            assert!(!log.contains("ProxyCommand=false"), "{damaged}: {log}");
            assert!(!log.contains("resolved.example"), "{damaged}: {log}");
            fs::remove_file(t.path("rsh.log")).unwrap();
        }
        if damaged == "unrelated-index" {
            // Explicit selection must expose damage to its selected authority,
            // even though native auto never inspects that index.
            for entry in fs::read_dir(index.unwrap()).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|value| value == "json") {
                    write(&path, b"{");
                }
            }
        }
        let output = approved_completion_command(
            &t,
            &[
                "syq",
                "cp",
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--from",
                "backup",
                "--auth-from",
                "@laptop",
                &path,
            ],
        )
        .run()
        .unwrap();
        assert_output_ok(&output);
        if explicit_available {
            assert!(output.stderr.is_empty(), "{damaged}: {output:?}");
            assert_eq!(completion_values(&output.stdout), expected);
            let log = fs::read_to_string(t.path("rsh.log")).unwrap();
            assert!(
                log.contains("-l approved -p 2222 -- resolved.example"),
                "{damaged}: {log}"
            );
            assert!(
                log.lines().all(|line| line.contains("ProxyCommand=false")),
                "{damaged}: {log}"
            );
        } else {
            assert!(output.stdout.is_empty(), "{damaged}: {output:?}");
            assert!(!output.stderr.is_empty(), "{damaged}: {output:?}");
            assert!(!t.path("rsh.log").exists(), "{damaged}");
        }
    }
}

#[test]
fn approved_completion_explicit_scope_errors_remain_errors() {
    let t = Tmp::new();
    approved_completion_fixture(&t);
    let scope = t.s("missing-scope");
    let output = approved_completion_command(
        &t,
        &[
            "syq",
            "cp",
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--from",
            "backup",
            "--pscope",
            &scope,
            "anything",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(!output.stderr.is_empty(), "{output:?}");
    assert!(!t.path("rsh.log").exists());
}

#[test]
fn manifest_completes_both_manifest_file_and_tree_path() {
    let t = Tmp::new();
    write(&t.path("digest.ndjson"), b"{}\n");
    write(&t.path("base/inside.txt"), b"inside");
    write(&t.path("base/inner-dir/nested.txt"), b"nested");
    for action in ["create", "verify"] {
        assert_completion_candidates(&t, &["syq", "manifest", action, "di"], &["digest.ndjson"]);
        assert_completion_candidates(
            &t,
            &[
                "syq",
                "manifest",
                action,
                "digest.ndjson",
                "-C",
                "base",
                "in",
            ],
            &["inner-dir/", "inside.txt"],
        );
    }
}
