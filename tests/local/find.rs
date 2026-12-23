use super::*;

/// `src/a.rs`, `src/sub/b.rs`, `logs/x.log`, `top`, and `link -> src`.
fn tree(t: &Tmp) {
    write(&t.path("root/src/a.rs"), b"fn a() {}\n");
    write(&t.path("root/src/sub/b.rs"), b"");
    write(&t.path("root/logs/x.log"), b"log");
    write(&t.path("root/top"), b"top");
    std::os::unix::fs::symlink("src", t.path("root/link")).unwrap();
}

fn find_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(args)
        .current_dir(dir)
        .run()
        .unwrap()
}

fn lines(out: &Output) -> Vec<String> {
    assert_output_ok(out);
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn find_and_ls_list_the_current_directory_by_default() {
    let t = Tmp::new();
    tree(&t);
    let root = t.path("root");
    assert_eq!(
        lines(&find_in(&root, &["find"])),
        [
            "link",
            "logs",
            "logs/x.log",
            "src",
            "src/a.rs",
            "src/sub",
            "src/sub/b.rs",
            "top"
        ]
    );
    assert_eq!(
        lines(&find_in(&root, &["ls"])),
        ["link", "logs", "src", "top"]
    );
    assert_eq!(
        lines(&find_in(&root, &["ls", "--depth", "2", "src/"])),
        ["src/a.rs", "src/sub", "src/sub/b.rs"]
    );
    assert_eq!(
        lines(&find_in(&t.0, &["find", "-C", "root", "src", "top"])),
        ["src/a.rs", "src/sub", "src/sub/b.rs", "top"]
    );
    assert_eq!(
        lines(&find_in(
            &root,
            &["find", "--where", "kind = 'dir' or extension = 'log'"]
        )),
        ["logs", "logs/x.log", "src", "src/sub"]
    );
    assert_eq!(
        lines(&find_in(
            &root,
            &["find", "--ignore", "sub/", "--ignore=*.log", "src", "logs"]
        )),
        ["src/a.rs"]
    );
    let json = lines(&find_in(&root, &["ls", "--json", "logs"]));
    let record: serde_json::Value = serde_json::from_str(&json[0]).unwrap();
    assert_eq!(record["path"], "logs/x.log");
    assert_eq!(record["kind"], "file");
    assert_eq!(record["size"], 3);
    let out = find_in(&root, &["ls", "-0", "src"]);
    assert_output_ok(&out);
    assert_eq!(out.stdout, b"src/a.rs\0src/sub\0");
    let long = lines(&find_in(&root, &["ls", "-l", "link"]));
    assert!(long[0].starts_with("symlink "), "{long:?}");
    assert!(long[0].ends_with("  link -> src"), "{long:?}");
    assert_eq!(
        lines(&find_in(&root, &["ls", "--follow", "link"])),
        ["link/a.rs", "link/sub"]
    );
    let out = find_in(&root, &["find", "src", "missing"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing"));
}

#[test]
fn find_stops_quietly_when_its_reader_goes_away() {
    let t = Tmp::new();
    for i in 0..3000 {
        write(&t.path(&format!("root/d{}/f{i:05}", i % 7)), b"");
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["find"])
        .current_dir(t.path("root"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    let mut first = [0; 16];
    child.stdout.take().unwrap().read_exact(&mut first).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn pin_helper(t: &Tmp) {
    let helper = stored_remote_helper(t);
    fs::create_dir_all(helper.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_syq"), &helper).unwrap();
}

fn remote_find(t: &Tmp, rsh: &Path, args: &[&str]) -> Output {
    fs::create_dir_all(t.path("remote-home")).unwrap();
    fs::set_permissions(t.path("remote-home"), fs::Permissions::from_mode(0o700)).unwrap();
    Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(args)
        .arg("--rsh")
        .arg(rsh)
        .args(["--on", "fake"])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .current_dir(&t.0)
        .run()
        .unwrap()
}

/// The walk runs in the helper on the SSH endpoint and streams the same
/// output as a local walk, including entries it could not read.
#[test]
fn find_and_ls_over_ssh_match_a_local_listing() {
    let t = Tmp::new();
    tree(&t);
    let rsh = fake_rsh(&t);
    pin_helper(&t);
    let root = t.s("root");
    for args in [
        vec!["find", "-C", &root],
        vec!["ls", "-C", &root, "--json"],
        vec!["find", "-C", &root, "--sort", "depth:desc", "--limit", "3"],
        vec![
            "find",
            "-C",
            &root,
            "--where",
            "size > 0B and kind = 'file'",
            "--null",
        ],
        vec![
            "find", "-C", &root, "--depth", "1", "--long", "link", "logs",
        ],
        vec!["find", "-C", &root, "--follow", "--ignore", "b.rs", "link"],
    ] {
        let local = find_in(&t.0, &args);
        assert_output_ok(&local);
        let remote = remote_find(&t, &rsh, &args);
        assert_output_ok(&remote);
        assert_eq!(remote.stdout, local.stdout, "{args:?}");
    }
    // The listings ran through the remote shell.
    assert!(
        fs::read_to_string(t.path("rsh.log"))
            .unwrap()
            .lines()
            .count()
            >= 5
    );
    let out = remote_find(&t, &rsh, &["find", "--root", &root, "../escape"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("outside"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A directory the walk cannot read is reported, and the listing goes on
    // and fails at its end.
    let locked = t.path("root/logs");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read_dir(&locked).is_ok();
    let local = find_in(&t.0, &["find", "-C", &root]);
    let remote = remote_find(&t, &rsh, &["find", "-C", &root]);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    if !readable {
        for out in [&local, &remote] {
            assert!(!out.status.success());
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("logs\n") && stdout.contains("src/sub/b.rs"),
                "{stdout}"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("cannot read directory logs"), "{stderr}");
            assert!(stderr.contains("incomplete"), "{stderr}");
        }
        assert_eq!(local.stdout, remote.stdout);
    }
    if filesystem_accepts_non_utf8_names() {
        let name = std::ffi::OsString::from_vec(b"root/bad\xff".to_vec());
        write(&t.0.join(name), b"");
        let out = remote_find(&t, &rsh, &["ls", "-C", &root, "--json"]);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--null"));
        let out = remote_find(&t, &rsh, &["ls", "-C", &root, "--null"]);
        assert_output_ok(&out);
        assert!(out.stdout.windows(4).any(|w| w == b"bad\xff"));
    }
}

#[test]
fn find_orders_and_limits_across_paths() {
    let t = Tmp::new();
    for (name, size, seconds) in [
        ("a/same", 2, 6),
        ("b/same", 2, 5),
        ("a/z", 9, 4),
        ("a/w", 1, 3),
        ("b/y", 8, 2),
        ("b/x", 7, 1),
    ] {
        let path = t.path(name);
        write(&path, &vec![0; size]);
        set_mtime(&path, seconds + 1_000_000);
    }
    let find = |args: &[&str]| {
        let mut options = vec!["find", "--where", "kind = 'file'"];
        options.extend(args);
        find_in(&t.0, &options)
    };
    let top = lines(&find(&[
        "--json",
        "--sort",
        "size:desc",
        "--limit",
        "5",
        "b",
        "a",
    ]));
    let paths = top
        .iter()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).unwrap()["path"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(paths, ["a/z", "b/y", "b/x", "a/same", "b/same"]);
    assert_eq!(
        lines(&find(&["--sort", "mtime:asc"])),
        ["b/x", "b/y", "a/w", "a/z", "b/same", "a/same"]
    );
    assert_eq!(
        lines(&find(&["--sort", "name", "--limit", "2"])),
        ["a/same", "b/same"]
    );
    assert_eq!(
        lines(&find(&["--sort", "depth:desc", "a/z", "b"])),
        ["a/z", "b/same", "b/x", "b/y"]
    );
    assert_eq!(lines(&find(&["--limit", "1", "b", "a"])), ["b/same"]);
    for options in [vec!["--limit", "0"], vec!["--sort", "size", "--limit", "0"]] {
        assert!(lines(&find(&options)).is_empty());
    }
    let out = find(&["--sort", "path:desc", "--limit", "2", "--print0"]);
    assert_output_ok(&out);
    assert_eq!(out.stdout, b"b/y\0b/x\0");
    assert_eq!(
        lines(&find_in(&t.0, &["find", "--sort", "depth", "--limit", "2"])),
        ["a", "b"]
    );
    let early = find_in(
        &t.0,
        &["find", "--where", "path = 'a' or 1 / 0 = 0", "--limit", "1"],
    );
    assert_eq!(lines(&early), ["a"]);
    if filesystem_accepts_non_utf8_names() {
        let name = std::ffi::OsString::from_vec(b"b/\xff".to_vec());
        write(&t.0.join(name), b"");
        let out = find(&["--sort", "path:desc", "--limit", "1", "--print0"]);
        assert_output_ok(&out);
        assert_eq!(out.stdout, b"b/\xff\0");
        assert_eq!(
            lines(&find(&["--sort", "path:asc", "--limit", "1", "--json"])).len(),
            1
        );
    }
}

/// Under a streaming limit, partly inspected directories wait on a stack;
/// only some keep a descriptor, so a deep tree still finds its match under
/// a low descriptor limit. Each level holds more names than one batch.
#[test]
fn a_limit_finds_a_deep_match_with_few_descriptors() {
    let t = Tmp::new();
    let mut directory = t.path("tree");
    for _ in 0..45 {
        for index in 0..34 {
            write(&directory.join(format!("f{index:02}")), b"");
        }
        directory.push("0");
    }
    write(&directory.join("match"), b"");
    write(&t.path("tree/z/match"), b"");
    let args = ["find", "--where", "name = 'match'"];
    let unlimited = lines(&find_in(&t.path("tree"), &args));
    assert_eq!(unlimited.len(), 2);
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(args)
        .args(["--limit", "2"])
        .current_dir(t.path("tree"));
    set_child_nofile_limit(&mut command, 16);
    assert_eq!(lines(&command.run().unwrap()), unlimited);
}

/// Reading ahead takes descriptors where there are some, and does without
/// where the limit is low or other files are open.
#[test]
fn listings_and_comparisons_get_by_with_few_descriptors() {
    use std::os::unix::process::CommandExt as _;
    let t = Tmp::new();
    let mut expected = Vec::new();
    for tree in ["one", "two"] {
        for directory in 0..150 {
            for file in ["a", "b/c"] {
                let path = t.path(&format!("{tree}/{directory:03}/{file}"));
                write(&path, b"file");
                set_mtime(&path, 5);
            }
            if tree == "one" {
                let names = ["", "/a", "/b", "/b/c"];
                expected.extend(names.map(|name| format!("one/{directory:03}{name}")));
            }
        }
    }
    let find: &[&str] = &["find", "one"];
    // This opens each file besides.
    let filter: &[&str] = &["find", "one", "--where", "not has_xattr(\"user.none\")"];
    // This inspects a batch at a time, which several threads can share.
    let most = expected.len().to_string();
    let limited = [filter, &["--limit", &most]].concat();
    let limited = limited.as_slice();
    let diff: &[&str] = &["diff", "one", "two"];
    // The numbers of the files that are open can leave gaps.
    for (arguments, limit, others) in [
        (find, 24, 0..0),
        (find, 256, 0..0),
        (find, 256, 3..243),
        (find, 2048, 0..0),
        (filter, 24, 0..0),
        (filter, 256, 0..0),
        (filter, 256, 3..243),
        (filter, 256, 14..254),
        (filter, 2048, 0..0),
        (limited, 24, 0..0),
        (limited, 256, 3..243),
        (limited, 2048, 0..0),
        (diff, 64, 0..0),
        (diff, 256, 0..0),
        (diff, 2048, 0..0),
    ] {
        for network in [false, true] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args(arguments).current_dir(&t.0);
            if network {
                command.env("SYQ_TEST_NETWORK_FILESYSTEM", "1");
            }
            set_child_nofile_limit(&mut command, limit);
            let what = format!("{arguments:?}, limit {limit}, open {others:?}, network {network}");
            let others = others.clone();
            // SAFETY: dup2 is async-signal-safe.
            unsafe {
                command.pre_exec(move || {
                    for other in others.clone() {
                        if libc::dup2(0, other) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            let output = lines(&command.run().unwrap());
            if arguments == diff {
                assert!(output.is_empty(), "{what}: {output:?}");
            } else {
                assert_eq!(output, expected, "{what}");
            }
        }
    }
}
