use super::*;

fn timestamp(path: &Path, seconds: u64, nanos: u32) {
    File::open(path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::new(seconds, nanos),
        ))
        .unwrap();
}

#[test]
fn native_copy_detects_subsecond_and_older_timestamp_edits() {
    for size in [8, 128 << 10] {
        let t = Tmp::new();
        write(&t.path("src/file"), &vec![b'a'; size]);
        timestamp(&t.path("src/file"), 1_700_000_000, 100_000_000);
        let args = [
            "cp",
            "--if-exists=update",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ];
        run_native_ok(&args);
        for (byte, seconds, nanos) in [
            (b'b', 1_700_000_000, 200_000_000),
            (b'c', 1_699_999_000, 300_000_000),
        ] {
            write(&t.path("src/file"), &vec![byte; size]);
            timestamp(&t.path("src/file"), seconds, nanos);
            run_native_ok(&args);
            assert_eq!(read(&t.path("dst/file")), vec![byte; size]);
        }
    }
}

#[test]
fn prune_refuses_a_destination_containing_its_source() {
    let t = Tmp::new();
    write(&t.path("backup/import/file"), b"source contents");
    write(&t.path("backup/old"), b"old contents");
    let out = native_syq(&[
        "cp",
        "--prune",
        "--srcs-in",
        &t.s("backup/import"),
        "--into",
        &t.s("backup"),
    ]);
    assert!(!out.status.success());
    assert!(stderr_of(&out).contains("contains source"), "{out:?}");
    assert_eq!(read(&t.path("backup/import/file")), b"source contents");
    assert_eq!(read(&t.path("backup/old")), b"old contents");
    assert!(!t.path("backup/file").exists());
}

#[cfg(debug_assertions)]
#[test]
fn prune_is_suppressed_after_an_ordinary_file_read_failure() {
    let t = Tmp::new();
    write(&t.path("src/file"), &vec![b'n'; 128 << 10]);
    write(&t.path("dst/file"), b"previous complete file");
    write(&t.path("dst/extra"), b"keep after failure");
    let out = compat_command()
        .args([
            "-a",
            "--delete",
            "--performance-tuning=copy-path=ranges",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_TEST_FAIL_READ_RANGE", "1")
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr_of(&out).contains("skipping deletions"), "{out:?}");
    assert_eq!(read(&t.path("dst/file")), b"previous complete file");
    assert_eq!(read(&t.path("dst/extra")), b"keep after failure");
}

#[test]
fn prune_preserves_equivalent_existing_filename_spelling() {
    for dry_run in [true, false] {
        let t = Tmp::new();
        write(&t.path("src/sub/report.txt"), b"contents");
        write(&t.path("dst/SUB/REPORT.TXT"), b"contents");
        if !t.path("dst/sub/report.txt").exists() {
            eprintln!("skipping: test filesystem distinguishes case");
            return;
        }
        timestamp(&t.path("src/sub/report.txt"), 1_700_000_000, 0);
        timestamp(&t.path("dst/SUB/REPORT.TXT"), 1_700_000_000, 0);
        std::os::unix::fs::symlink("missing-target", t.path("src/sub/link")).unwrap();
        std::os::unix::fs::symlink("missing-target", t.path("dst/SUB/LINK")).unwrap();
        fs::create_dir_all(t.path("dst/EXTRA/nested")).unwrap();
        fs::hard_link(
            t.path("dst/SUB/REPORT.TXT"),
            t.path("dst/EXTRA/nested/other-link"),
        )
        .unwrap();
        write(&t.path("dst/EXTRA/extra"), b"extra");
        write(&t.path("dst/SUB/extra"), b"extra");
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec!["cp", "--prune", "--srcs-in", &src, "--into", &dst];
        if dry_run {
            args.push("--dry-run");
        }
        run_native_ok(&args);
        assert_eq!(read(&t.path("dst/sub/report.txt")), b"contents");
        assert_eq!(
            fs::read_link(t.path("dst/sub/link")).unwrap(),
            Path::new("missing-target")
        );
        // An alternate spelling cannot distinguish this extra hard link by
        // inode. Keep both possible matches, rather than risk deleting one.
        assert_eq!(read(&t.path("dst/EXTRA/nested/other-link")), b"contents");
        assert_eq!(t.path("dst/SUB/extra").exists(), dry_run);
        assert_eq!(t.path("dst/EXTRA/extra").exists(), dry_run);
    }
}

#[test]
fn prune_removes_extra_hardlinks_when_selected_spelling_matches() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"contents");
    write(&t.path("dst/file"), b"contents");
    timestamp(&t.path("src/file"), 1_700_000_000, 0);
    timestamp(&t.path("dst/file"), 1_700_000_000, 0);
    fs::hard_link(t.path("dst/file"), t.path("dst/extra-link")).unwrap();
    run_native_ok(&[
        "cp",
        "--prune",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
    ]);
    assert_eq!(read(&t.path("dst/file")), b"contents");
    assert!(!t.path("dst/extra-link").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn copy_and_prune_preserve_distinct_unix_filename_bytes() {
    let names = [
        b"Makefile".as_slice(),
        b"makefile",
        "é".as_bytes(),
        "e\u{301}".as_bytes(),
        "fullwidth-Ａ".as_bytes(),
        b"fullwidth-A",
        b"trailing",
        b"trailing.",
        b"trailing ",
        b"raw-\xff",
    ];
    for mode in ["auto", "ranges"] {
        let t = Tmp::new();
        let names: Vec<_> = names
            .iter()
            .map(|name| std::ffi::OsString::from_vec(name.to_vec()))
            .collect();
        for (i, name) in names.iter().enumerate() {
            write(&t.path("src").join(name), &[i as u8]);
        }
        // Includes the fused small-file path and the general planner, then
        // pruning on an existing tree. Run on the caller's test filesystem.
        let src = t.s("src");
        let dst = t.s("dst");
        let tuning = format!("--performance-tuning=copy-path={mode}");
        let mut args = vec!["cp", &tuning, "--srcs-in", &src, "--into", &dst];
        run_native_ok(&args);
        write(&t.path("dst/extra"), b"extra");
        args.push("--prune");
        run_native_ok(&args);
        for (i, name) in names.iter().enumerate() {
            assert_eq!(read(&t.path("dst").join(name)), [i as u8]);
        }
        assert!(!t.path("dst/extra").exists());
    }
}

#[test]
fn prune_refuses_destination_containing_source() {
    let t = Tmp::new();
    write(&t.path("backup/import/file"), b"source contents");
    let out = compat_command()
        .args(["-a", "--delete"])
        .arg(t.path("backup/import/"))
        .arg(t.path("backup/"))
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr_of(&out).contains("contains source"), "{out:?}");
    assert_eq!(read(&t.path("backup/import/file")), b"source contents");
    assert!(!t.path("backup/file").exists());
}

#[test]
fn prune_protects_an_exact_source_beneath_another_sources_destination() {
    let t = Tmp::new();
    write(&t.path("external/other"), b"other source");
    write(&t.path("backup/import/file"), b"selected source");
    let out = compat_command()
        .args(["-a", "--delete"])
        .args([t.s("external/"), t.s("backup/import/file"), t.s("backup/")])
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr_of(&out).contains("contains source"), "{out:?}");
    assert_eq!(read(&t.path("backup/import/file")), b"selected source");
    assert!(!t.path("backup/other").exists());
}

/// Each `(directory, place)` to bind-mount, arguments for syq, and a path in
/// the destination.
#[cfg(target_os = "linux")]
type MountedCase<'a> = (&'a [(&'a str, &'a str)], &'a [&'a str], &'a str);

/// Run syq in `t` with each `(directory, place)` bind-mounted, in a mount
/// namespace of its own that ends with it. None where this account may not
/// mount in one, except on GitHub, whose workflows allow it.
#[cfg(target_os = "linux")]
pub(super) fn syq_with_mounts(t: &Tmp, mounts: &[(&str, &str)], args: &[&str]) -> Option<Output> {
    let command = [&[env!("CARGO_BIN_EXE_syq")], args].concat();
    with_mounts(t, &["--map-root-user"], mounts, &command)
}

/// `syq_with_mounts` as this account and without its rights in the namespace,
/// so that it cannot read everything.
#[cfg(target_os = "linux")]
fn plain_syq_with_mounts(t: &Tmp, mounts: &[(&str, &str)], args: &[&str]) -> Option<Output> {
    if unsafe { libc::geteuid() } == 0 {
        return None; // no directory is closed to root
    }
    let command = ["setpriv", "--inh-caps=-all", "--bounding-set=-all"];
    let command = [&command[..], &[env!("CARGO_BIN_EXE_syq")], args].concat();
    with_mounts(t, &["--map-current-user", "--keep-caps"], mounts, &command)
}

#[cfg(target_os = "linux")]
fn with_mounts(
    t: &Tmp,
    user: &[&str],
    mounts: &[(&str, &str)],
    command: &[&str],
) -> Option<Output> {
    let run = |mounts: &[(&str, &str)], command: &[&str]| {
        let mut unshare = Command::new("unshare");
        unshare
            .arg("--user")
            .args(user)
            .args(["--mount", "--propagation", "private", "sh", "-euc"])
            .arg("while [ \"$1\" != -- ]; do mount --bind \"$1\" \"$2\"; shift 2; done; shift; exec \"$@\"")
            .arg("sh");
        for (directory, place) in mounts {
            unshare.args([directory, place]);
        }
        unshare.arg("--").args(command).current_dir(t.path(""));
        unshare.run()
    };
    static ALLOWED: OnceLock<bool> = OnceLock::new();
    let allowed = ALLOWED.get_or_init(|| {
        let probe = run(&[(".", ".")], &["true"]);
        let allowed = probe.as_ref().is_ok_and(|out| out.status.success());
        assert!(
            allowed || std::env::var_os("GITHUB_ACTIONS").is_none(),
            "CI must allow mounts in a user namespace (kernel.apparmor_restrict_unprivileged_userns=0): {probe:?}"
        );
        if !allowed {
            eprintln!("skipping bind mounts: not allowed here: {probe:?}");
        }
        allowed
    });
    if !allowed {
        return None;
    }
    Some(run(mounts, command).unwrap())
}

/// Creating a directory does not open it. A directory of another account that
/// takes its place in between gets nothing, whether the copy needs a new one
/// or not.
#[cfg(all(target_os = "linux", debug_assertions))]
#[test]
fn a_new_destination_swapped_for_another_accounts_directory_gets_nothing() {
    if unsafe { libc::geteuid() } == 0 {
        return; // system directories are root's own
    }
    // The mount stands in for a rename, which takes a second account.
    let script = r#"
"$@" 2> errors &
copy=$!
for try in $(seq 2000); do [ ! -e ready ] || break; sleep 0.01; done
[ -e ready ]
mount --bind /usr dst
touch continue
wait $copy"#;
    // A tree here, and one file to a server, which goes in the first request.
    for (upload, placement) in [
        (false, "--into"),
        (false, "--into-new"),
        (true, "--into"),
        (true, "--into-new"),
    ] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"private");
        let hook = "SYQ_TEST_CREATED_DIRECTORY";
        let mut command: Vec<String> = ["sh", "-euc", script, "sh", "env"]
            .map(String::from)
            .to_vec();
        command.extend([
            format!("{hook}_SUFFIX=dst"),
            format!("{hook}_READY_FILE={}", t.s("ready")),
            format!("{hook}_CONTINUE_FILE={}", t.s("continue")),
            format!("FAKE_REMOTE_HOME={}", t.s("remote-home")),
            format!("FAKE_REMOTE_BIN={}", t.s("remote-bin")),
            format!("FAKE_RSH_LOG={}", t.s("rsh.log")),
            format!("XDG_CONFIG_HOME={}", t.s("config")),
        ]);
        let syq = env!("CARGO_BIN_EXE_syq");
        let destination = t.s("dst");
        let rsh = fake_rsh(&t).display().to_string();
        let arguments = if upload {
            let remote = ["--to", "fake", "--no-tcp", "--rsh", &rsh];
            [&[syq, "cp", "src/file"], &remote[..], &["--syq-path", syq]].concat()
        } else {
            vec![syq, "cp", "--srcs-in", "src"]
        };
        command.extend(arguments.into_iter().map(String::from));
        command.extend([placement.to_owned(), destination]);
        let command: Vec<_> = command.iter().map(String::as_str).collect();
        let Some(out) = with_mounts(&t, &["--map-root-user"], &[], &command) else {
            return;
        };
        let errors = fs::read_to_string(t.path("errors")).unwrap();
        let case = format!("{upload} {placement}: {out:?} {errors}");
        assert_eq!(out.status.code(), Some(1), "{case}");
        assert!(
            errors.contains("another directory took the place of the new one"),
            "{case}"
        );
        assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 0);
    }
}

/// Some filesystems show another owner than the account that creates a file.
/// A new directory there is still the copy's own.
#[cfg(debug_assertions)]
#[test]
fn a_new_destination_may_show_another_owner_as_all_new_files_do() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"file");
    fs::create_dir(t.path("pipe")).unwrap();
    mkfifo(&t.path("pipe/file"));
    let other = (unsafe { libc::geteuid() } + 1).to_string();
    let syq = env!("CARGO_BIN_EXE_syq");
    for command in [
        "syq cp --srcs-in src --into-new a/b",
        "cat src/file > pipe/file & syq cp pipe/file --into-new c/d",
        "syq cp --src-fd 0 --as e/f/file < src/file",
        "syq mv src/file --into-new g/h",
    ] {
        let _ = fs::remove_file(t.path("probes"));
        let out = Command::new("sh")
            .args(["-c", &format!("syq() {{ '{syq}' \"$@\"; }}; {command}")])
            .current_dir(t.path(""))
            .env("SYQ_TEST_OWN_UID", &other)
            .env("SYQ_TEST_PROBE_LOG", t.path("probes"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        // What owner new files show was asked in each parent.
        let probes = fs::read_to_string(t.path("probes")).unwrap_or_default();
        assert!(probes.lines().count() >= 2, "{command}: {probes}");
    }
    for copy in ["a/b/file", "c/d/file", "e/f/file", "g/h/file"] {
        assert_eq!(read(&t.path(copy)), b"file", "{copy}");
    }
    let hidden = fs::read_dir(t.path("")).unwrap().filter_map(Result::ok);
    let hidden = hidden.filter(|entry| entry.file_name().to_string_lossy().starts_with(".syq"));
    assert_eq!(hidden.count(), 0);
}

/// A second mount gives a source directory a path in the destination that its
/// own path and parents do not show. Pruning there would delete the source.
#[cfg(target_os = "linux")]
#[test]
fn prune_refuses_to_delete_a_source_seen_through_another_mount() {
    let whole: &[&str] = &["--srcs-in", "src", "--into", "dst"];
    // What is mounted where, what is copied, and where the source shows.
    let cases: &[MountedCase] = &[
        (&[("src", "dst/m")], whole, "dst/m"),
        // Only a part of the source, or what holds the source.
        (&[("src/sub", "dst/m")], whole, "dst/m"),
        (
            &[("above", "dst/m")],
            &["--srcs-in", "above/src", "--into", "dst"],
            "dst/m/src",
        ),
        // The source lies in the destination, and its name is the mount.
        (
            &[("dst/real", "view")],
            &["--srcs-in", "view", "--into", "dst"],
            "dst/real",
        ),
        // As there, with nothing in the source but itself to delete.
        (
            &[("dst/empty", "view")],
            &["--srcs-in", "view", "--into", "dst"],
            "dst/empty",
        ),
        // The destination itself is a part of the source.
        (&[("src/sub", "dst")], whole, "dst"),
        // Another source directory lies where the copy of `sub` goes.
        (&[("src/other", "dst/sub")], whole, "dst/sub"),
        // One directory is mounted in both.
        (
            &[("above", "src/other"), ("above", "dst/m")],
            whole,
            "dst/m",
        ),
        // The directory of a file named as a source, beside another source.
        (
            &[("above", "dst/src/m")],
            &["src", "above/named", "--into", "dst"],
            "dst/src/m",
        ),
    ];
    for (mounts, copied, shown) in cases {
        for options in [
            &["cp", "--prune"][..],
            &["cp", "--prune-before"],
            &["cp", "--prune", "-n"],
        ] {
            // Here the copy would write into a directory while it reads it,
            // which can fail before it prunes.
            if options == ["cp", "--prune"] && ["dst", "dst/sub"].contains(shown) {
                continue;
            }
            let t = Tmp::new();
            // `src/sub/file` and `src/other/file` are where a copy of another
            // source file lands when its directory is mounted in the destination.
            let sources = [
                "src/file",
                "src/sub/file",
                "src/sub/only",
                "src/sub/deep/file",
                "src/other/file",
                "src/other/unmatched",
                "above/named",
                "above/src/file",
                "dst/real/file",
            ];
            for path in sources {
                write(&t.path(path), path.as_bytes());
            }
            write(&t.path("dst/extra"), b"extra");
            for directory in ["view", "dst/empty", "dst/m", "dst/sub", "dst/src/m"] {
                fs::create_dir_all(t.path(directory)).unwrap();
            }
            let args = [options, copied].concat();
            let Some(out) = syq_with_mounts(&t, mounts, &args) else {
                return;
            };
            // Pruning first finds this before the copy has written anything.
            let before = options.contains(&"--prune-before");
            let status = if before { 1 } else { 23 };
            assert_eq!(
                out.status.code(),
                Some(status),
                "{mounts:?} {args:?}: {out:?}"
            );
            let message = format!("the copy also reads from {shown:?}");
            assert!(
                stderr_of(&out).contains(&message),
                "{mounts:?} {args:?}: {out:?}"
            );
            for path in sources {
                assert_eq!(read(&t.path(path)), path.as_bytes(), "{mounts:?} {args:?}");
            }
            assert!(
                !before || !t.path("dst/file").exists(),
                "{mounts:?} {args:?}"
            );
            assert!(t.path("dst/empty").is_dir(), "{mounts:?} {args:?}");
            assert_eq!(read(&t.path("dst/extra")), b"extra", "{mounts:?} {args:?}");
        }
    }
}

/// What several sources put into one directory of the destination stays there: each
/// has it under another name, and finds the files of the others to be extra. Without
/// casefolding on Linux, `prune_keeps_the_files_of_every_source_mounted_in_one_place`
/// has much of this.
#[test]
fn prune_keeps_the_files_of_every_source_whose_names_are_one() {
    let t = Tmp::new();
    write(&t.path("probe"), b"");
    let native = t.path("PROBE").exists();
    write(&t.path("s/1/k/one"), b"one");
    write(&t.path("s/2/K/two"), b"two");
    write(&t.path("s/2/K/sub/three"), b"three");
    let script = r#"
        syq=$1; far="--syq-path $syq --no-tcp"
        check() {
            how=$1; to=$2; shift 2
            rm -rf d; mkdir d; [ "$native" ] || chattr +F d; mkdir -p d/k/SUB
            echo old >d/k/old; echo kept >d/k/kept; echo older >d/k/SUB/THREE
            for run in first second; do
                $syq $how -nv "$@" $to >preview 2>&1 || cat preview
                grep -i delet preview | grep -i -e one -e two -e three
                $syq $how "$@" $to >out 2>&1 || cat out
                echo "$how, $run:" $(cd d/k; find . -type f | tr A-Z a-z | sort); echo later >d/k/later
            done
        }
        for how in "cp --prune" "cp --prune-before" "cp --prune --widen-dirs=all"; do
            check "$how" "--into d" s/1/k s/2/K
            check "$how" "--into d" s/1/k --srcs-in s/2
            check "$how $far --rsh $2" "--to far --into $PWD/d" s/1/k s/2/K
        done
        check "cp --prune --ignore /kept" "--into d" s/1/k --srcs-in s/2
        check "rsync -a --delete" d s/1/k s/2/K
        check "rsync -a --delete" d s/1/k s/2/
        check "rsync -a --delete --rsync-path=$syq --syq-no-tcp -e $2" "far:$PWD/d" s/1/k s/2/K
    "#;
    let mut command = if native {
        let mut command = Command::new("sh");
        command.args(["-c", &format!("native=yes\n{script}")]);
        command
    } else {
        let mounted = format!(
            "native=; mkdir folded && mount -t tmpfs -o casefold tmpfs folded && mkdir folded/p && chattr +F folded/p && : >folded/p/x && [ -e folded/p/X ] || {{ echo unsupported; exit 0; }}\nmv s folded; cd folded\n{script}"
        );
        let mut command = Command::new("unshare");
        command.args(["--user", "--map-root-user", "--mount", "sh", "-c"]);
        command.arg(mounted);
        command
    };
    let output = command
        .args(["sh", env!("CARGO_BIN_EXE_syq")])
        .arg(fake_rsh(&t))
        .current_dir(&t.0)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .output();
    let stdout = output
        .as_ref()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    if !native && (stdout.is_empty() || stdout == "unsupported\n") {
        eprintln!("skipped: no filesystem that ignores case: {output:?}");
        return;
    }
    // An ignored file stays.
    let right = |line: &&str| {
        let left = line.rsplit(": ").next().unwrap();
        let kept = if line.contains("--ignore") {
            "./kept "
        } else {
            ""
        };
        left == format!("{kept}./one ./sub/three ./two")
    };
    let wrong: Vec<_> = stdout.lines().filter(|line| !right(line)).collect();
    assert!(wrong.is_empty(), "{stdout}{output:?}");
    assert_eq!(stdout.lines().count(), 2 * (3 * 3 + 1 + 3), "{stdout}");
}

/// A name that the destination spells differently is the same file there, whichever way
/// that is found out (`compared.rs`). So where it ignores case, no newer file is replaced.
#[cfg(debug_assertions)]
#[test]
fn a_name_in_another_case_is_not_taken_for_a_missing_one() {
    let t = Tmp::new();
    write(&t.path("probe"), b"");
    let native = t.path("PROBE").exists();
    let script = r#"
        syq=$1; rsh=$2
        mkdir -p src/d; for i in 1 2 3 4 5 6 7 8 9; do echo $i >src/d/f$i; done
        echo old >src/d/README; touch -t 202001010000 src/d/* src/d src
        check() {
            for compare in none all; do
                rm -rf to; mkdir to; [ "$native" ] || chattr +F to
                cp -Rp src/. to/; rm to/d/README
                echo "$1" >to/d/readme; touch -t "$2" to/d/readme; touch -t 202001010000 to/d
                rm -f log
                SYQ_TEST_COMPARE=$compare SYQ_TEST_COMPARED_DIRECTORIES=$PWD/log \
                    $syq $3 >out 2>&1
                status=$?
                [ $compare = none ] || grep -q told log || echo "nothing was compared"
                echo "$status $(sed 's/, 0:.*//' out | grep -v available | sort | tr '\n' ';')" \
                    "$(cat to/d/readme)"
            done
        }
        far="--rsh $rsh --syq-no-tcp --rsync-path $syq --no-progress src/ host:$PWD/to/"
        check newer 202501010000 "rsync -a -i -u $far"
        check newer 202501010000 "rsync -a -i -u -n $far"
        check newer 202501010000 "rsync -a -i --ignore-existing $far"
        check old 202001010000 "rsync -a -i $far"
        far="--rsh $rsh --no-tcp --syq-path $syq --no-progress --srcs-in src --to host --into $PWD/to"
        check newer 202501010000 "cp -v --if-exists=update-if-older $far"
        check newer 202501010000 "cp -v --if-exists=error $far"
        check newer 202501010000 "cp -v -n --if-exists=error $far"
    "#;
    let mut command = if native {
        let mut command = Command::new("sh");
        command.args(["-c", &format!("native=yes\n{script}")]);
        command
    } else {
        let mounted = format!(
            "native=; mkdir folded && mount -t tmpfs -o casefold tmpfs folded && mkdir folded/p && chattr +F folded/p && : >folded/p/x && [ -e folded/p/X ] || {{ echo unsupported; exit 0; }}\ncd folded\n{script}"
        );
        let mut command = Command::new("unshare");
        command.args(["--user", "--map-root-user", "--mount", "sh", "-c"]);
        command.arg(mounted);
        command
    };
    let output = command
        .args(["sh", env!("CARGO_BIN_EXE_syq")])
        .arg(fake_rsh(&t))
        .current_dir(&t.0)
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_SCAN_AHEAD_WAIT", "1")
        .env("SYQ_TEST_SCAN_BATCH_ENTRIES", "8")
        .output();
    let stdout = output
        .as_ref()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    if !native && (stdout.is_empty() || stdout == "unsupported\n") {
        eprintln!("skipped: no filesystem that ignores case: {output:?}");
        return;
    }
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 2 * 7, "{stdout}{output:?}");
    for both in lines.chunks(2) {
        assert_eq!(both[0], both[1], "{stdout}");
        assert!(
            both[0].ends_with("newer") || both[0].ends_with("old"),
            "{stdout}"
        );
    }
    assert_eq!(stdout.matches("old\n").count(), 2, "{stdout}");
}

/// As above, with one directory mounted in several places of the destination. What is
/// extra still goes, but not another link of a copied file there.
#[cfg(target_os = "linux")]
#[test]
fn prune_keeps_the_files_of_every_source_mounted_in_one_place() {
    let cases: [(&[&str], &[&str]); 5] = [
        (&["s/a", "s/b", "s/c"], &["d/a", "d/b"]),
        (&["s/a", "s/c", "--srcs-in", "s/in"], &["d/a", "d/b"]),
        // No other source.
        (&["--srcs-in", "s"], &["d/a", "d/b"]),
        // One inside the other.
        (&["s/a", "s/b", "s/c"], &["d/a", "d/b/sub"]),
        // The destination itself, of which only `b` and `c` are pruned.
        (&["s/one", "s/b", "s/c"], &["d/b"]),
    ];
    for (sources, places) in cases {
        let real = if places.len() == 1 { "d" } else { "real" };
        let mounts: Vec<_> = places.iter().map(|place| (real, *place)).collect();
        for options in [
            &["--prune"][..],
            &["--prune-before"],
            &["--prune", "--widen-dirs=all"],
        ] {
            for remote in [false, true] {
                let t = Tmp::new();
                for path in ["s/a/one", "s/one", "s/c/foo"] {
                    write(&t.path(path), b"source");
                }
                for path in ["s/b/two", "s/b/sub/two", "s/in/b/two"] {
                    write(&t.path(path), b"source");
                }
                for (real, place) in &mounts {
                    fs::create_dir_all(t.path(real)).unwrap();
                    fs::create_dir_all(t.path(place)).unwrap();
                }
                let real = t.path(real);
                let home = format!("FAKE_REMOTE_HOME={}", t.s("remote-home"));
                let (rsh, into) = (fake_rsh(&t), t.s("d"));
                let syq = env!("CARGO_BIN_EXE_syq");
                let mut args = [&["env", &home, syq, "cp"], options].concat();
                if remote {
                    args.extend(["--rsh", rsh.to_str().unwrap(), "--no-tcp"]);
                    args.extend(["--syq-path", syq]);
                }
                args.extend(sources);
                args.extend(remote.then_some(["--to", "far"]).iter().flatten());
                args.extend(["--into", &into]);
                for run in ["preview", "first", "second"] {
                    write(&real.join("old"), b"extra");
                    write(&t.path("d/c/FOO"), b"extra");
                    if run == "second" {
                        fs::hard_link(real.join("one"), real.join("link")).unwrap();
                    }
                    let mut args = args.clone();
                    if run == "preview" {
                        args.insert(4, "-nv");
                    }
                    let user = ["--map-root-user"];
                    let Some(out) = with_mounts(&t, &user, &mounts, &args) else {
                        return;
                    };
                    // In itself, the destination has its mount point, which cannot go.
                    let busy = places.len() == 1 && run != "preview";
                    let status = if busy { 23 } else { 0 };
                    assert_eq!(out.status.code(), Some(status), "{run} {args:?}: {out:?}");
                    assert_eq!(stderr_of(&out).contains("busy"), busy, "{out:?}");
                    if run == "preview" {
                        let text = String::from_utf8_lossy(&out.stdout);
                        let deletes = |name: &str| {
                            let mut lines = text.lines().filter(|line| line.starts_with("delete "));
                            lines.any(|line| line.contains(&format!("/{name} ")))
                        };
                        let told = ["old", "FOO", "one", "two", "foo"].map(deletes);
                        let expected = [true, true, false, false, false];
                        assert_eq!(told, expected, "{args:?}, {mounts:?}: {out:?}");
                        continue;
                    }
                    let left = ["one", "two", "old", "link"].map(|name| real.join(name).exists());
                    let expected = [true, true, false, run == "second"];
                    assert_eq!(left, expected, "{run} {args:?}, {mounts:?}: {out:?}");
                    let left = ["foo", "FOO"].map(|name| t.path("d/c").join(name).exists());
                    assert_eq!(left, [true, false], "{run} {args:?}, {mounts:?}: {out:?}");
                }
            }
        }
    }
}

/// If a source is mounted in two places, what looks extra in one is a copied file in the
/// other, and stays. It must still tell that the copy would write into its source.
#[cfg(target_os = "linux")]
#[test]
fn prune_refuses_a_source_that_is_mounted_in_two_places_of_the_destination() {
    for (options, status) in [
        (&["--prune-before"][..], 1),
        (&["--prune-before", "--widen-dirs=all"], 1),
        (&["--prune-before", "-n"], 1),
        (&["--prune", "-n"], 23),
    ] {
        let t = Tmp::new();
        // The first `two` would replace the second.
        let sources = ["src/a/one", "src/a/two", "src/b/two", "src/b/only"];
        for path in sources {
            write(&t.path(path), path.as_bytes());
        }
        for place in ["dst/a", "dst/b"] {
            fs::create_dir_all(t.path(place)).unwrap();
        }
        let mounts = [("src/b", "dst/a"), ("src/b", "dst/b")];
        let copied = ["--srcs-in", "src", "--into", "dst"];
        let args = [&["cp"], options, &copied].concat();
        let Some(out) = syq_with_mounts(&t, &mounts, &args) else {
            return;
        };
        assert_eq!(out.status.code(), Some(status), "{options:?}: {out:?}");
        let refused = stderr_of(&out).contains("the copy also reads from");
        assert!(refused, "{options:?}: {out:?}");
        for path in sources {
            assert_eq!(read(&t.path(path)), path.as_bytes(), "{options:?}");
        }
        assert!(!t.path("src/b/one").exists(), "{options:?}");
    }
}

/// Files that stay where the copy has directories are no names of one directory.
#[test]
fn prune_removes_another_link_of_files_that_are_in_the_way_of_directories() {
    for option in ["--prune", "--prune-before"] {
        let t = Tmp::new();
        write(&t.path("src/m/one"), b"one");
        write(&t.path("src/n/two"), b"two");
        write(&t.path("dst/src/m"), b"file");
        for link in ["dst/src/n", "dst/src/old"] {
            fs::hard_link(t.path("dst/src/m"), t.path(link)).unwrap();
        }
        let args = [option, "--if-exists=keep", "src", "--into", "dst"];
        let out = syq_cp_in(&t.path(""), &args, None);
        assert!(out.status.success(), "{option}: {out:?}");
        let left = ["m", "n", "old"].map(|name| t.path("dst/src").join(name).exists());
        assert_eq!(left, [true, true, false], "{option}: {out:?}");
    }
}

/// Syq looks up the copy's directories that no walk came across. If it may not, as in
/// `closed`, what the walks found of a source still counts, whichever found it.
#[cfg(target_os = "linux")]
#[test]
fn a_mounted_source_is_noticed_even_if_a_directory_of_the_copy_cannot_be_looked_up() {
    // With `all`, the walks come one after another. Then only a directory of another
    // account stays closed.
    let foreign = fs::read_dir("/root").is_err() && Path::new("/root").is_dir();
    for (place, widen) in [
        ("dst/one/m", "--widen-dirs=none"),
        ("dst/two/m", "--widen-dirs=none"),
        ("dst/one/m", "--widen-dirs=all"),
        ("dst/two/m", "--widen-dirs=all"),
    ] {
        let all = widen == "--widen-dirs=all";
        if all && !foreign {
            eprintln!("skipping {widen}: /root is not closed here");
            continue;
        }
        let t = Tmp::new();
        let sources = [
            "src/one/file",
            "src/two/file",
            "src/two/inner/only",
            "src/zero/closed/sub/file",
        ];
        for path in sources {
            write(&t.path(path), path.as_bytes());
        }
        // This is judged first, and then something is looked up.
        write(&t.path("dst/one/old"), b"extra");
        fs::create_dir_all(t.path(place)).unwrap();
        fs::create_dir_all(t.path("dst/zero/closed/sub")).unwrap();
        let closed = t.path("dst/zero/closed");
        let mut mounts = vec![("src/two/inner", place)];
        if all {
            mounts.push(("/root", "dst/zero/closed"));
        } else {
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let args = ["cp", "--prune-before", widen, "src/one", "src/two"];
        let args = [&args[..], &["src/zero", "--into", "dst"]].concat();
        let out = plain_syq_with_mounts(&t, &mounts, &args);
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
        let Some(out) = out else {
            return;
        };
        assert_refused_for_a_mounted_source(&t, &out, place, &sources);
    }
}

/// Several directories are searched together for what to prune. If that fails in
/// one, what was found in those before it still counts: the copy must not go on
/// and overwrite a source.
#[cfg(target_os = "linux")]
#[test]
fn a_mounted_source_is_noticed_even_if_a_later_directory_cannot_be_searched() {
    let t = Tmp::new();
    let sources = [
        "src/one/sub/file",
        "src/two/inner/file",
        "src/two/inner/only",
    ];
    for path in sources {
        write(&t.path(path), path.as_bytes());
    }
    fs::create_dir_all(t.path("dst/one/sub")).unwrap();
    let closed = t.path("dst/two/closed");
    write(&closed, b"extra");
    let path = std::ffi::CString::new(t.s("dst/two/closed")).unwrap();
    // Where there are no such attributes nothing fails, and the rest holds.
    unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"user.k".as_ptr(),
            c"v".as_ptr().cast(),
            1,
            0,
        )
    };
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let args = [
        "cp",
        "--prune-before",
        "--copy-metadata=xattrs",
        "src/one",
        "src/two",
        "--into",
        "dst",
    ];
    let mounts = [("src/two/inner", "dst/one/sub")];
    let Some(out) = plain_syq_with_mounts(&t, &mounts, &args) else {
        return;
    };
    assert_refused_for_a_mounted_source(&t, &out, "dst/one/sub", &sources);
}

/// Entering a directory without permissions changes them. If the same directory
/// is mounted at a later place too, what was found there before does not hold any
/// more, and must not keep the rest of that place from being judged.
#[cfg(target_os = "linux")]
#[test]
fn a_mounted_source_is_noticed_beside_a_directory_that_was_entered_elsewhere() {
    let t = Tmp::new();
    let sources = [
        "src/a/file",
        "src/b/sub/file",
        "src/c/inner/file",
        "src/c/inner/only",
    ];
    for path in sources {
        write(&t.path(path), path.as_bytes());
    }
    write(&t.path("dst/a/closed/old"), b"extra");
    for path in ["dst/b/sub", "dst/b/closed", "dst/c"] {
        fs::create_dir_all(t.path(path)).unwrap();
    }
    let closed = t.path("dst/a/closed");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let args = [
        "cp",
        "--prune-before",
        "--widen-dirs=all",
        "src/a",
        "src/b",
        "src/c",
        "--into",
        "dst",
    ];
    let mounts = [
        ("dst/a/closed", "dst/b/closed"),
        ("src/c/inner", "dst/b/sub"),
    ];
    let out = plain_syq_with_mounts(&t, &mounts, &args);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    let Some(out) = out else {
        return;
    };
    assert_refused_for_a_mounted_source(&t, &out, "dst/b/sub", &sources);
    assert!(t.path("dst/a/closed/old").exists());
}

/// The copy ended before it wrote anything, because the destination shows one
/// of its `sources` at `shown`.
#[cfg(target_os = "linux")]
fn assert_refused_for_a_mounted_source(t: &Tmp, out: &Output, shown: &str, sources: &[&str]) {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let message = format!("the copy also reads from {shown:?}");
    assert!(stderr_of(out).contains(&message), "{out:?}");
    for path in sources {
        assert_eq!(read(&t.path(path)), path.as_bytes(), "{path}");
    }
}

/// `syq rsync` prunes the same way, here in one source's copy inside another's.
#[cfg(target_os = "linux")]
#[test]
fn rsync_delete_refuses_a_mounted_source_in_a_nested_copy() {
    let t = Tmp::new();
    for path in ["src/sub/file", "named/file", "dst/named/extra", "dst/extra"] {
        write(&t.path(path), path.as_bytes());
    }
    fs::create_dir(t.path("dst/named/m")).unwrap();
    let args = ["rsync", "-a", "--delete", "named", "src/", "dst/"];
    let Some(out) = syq_with_mounts(&t, &[("src/sub", "dst/named/m")], &args) else {
        return;
    };
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert!(
        stderr_of(&out).contains("the copy also reads from \"dst/named/m\""),
        "{out:?}"
    );
    for path in ["src/sub/file", "dst/named/extra", "dst/extra"] {
        assert_eq!(read(&t.path(path)), path.as_bytes(), "{path}");
    }
}

/// Two paths on one SSH host can overlap through a mount as local ones can.
#[cfg(target_os = "linux")]
#[test]
fn prune_refuses_a_mounted_source_when_both_paths_are_on_one_ssh_host() {
    let t = Tmp::new();
    let rsh = t.path("rsh");
    executable(
        &rsh,
        b"#!/bin/sh\nshift\nHOME=\"${0%/*}/remote-home\" exec /bin/sh -c \"$1\"\n",
    );
    write(&t.path("src/sub/file"), b"source");
    write(&t.path("dst/extra"), b"extra");
    for directory in ["dst/m", "remote-home"] {
        fs::create_dir_all(t.path(directory)).unwrap();
    }
    let args = [
        "cp",
        "--prune",
        "--no-tcp",
        "--rsh",
        &t.s("rsh"),
        "--syq-path",
        env!("CARGO_BIN_EXE_syq"),
        "--from",
        "host",
        "--srcs-in",
        &t.s("src"),
        "--to",
        "host",
        "--into",
        &t.s("dst"),
    ];
    let Some(out) = syq_with_mounts(&t, &[("src", "dst/m")], &args) else {
        return;
    };
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert!(
        stderr_of(&out).contains(&format!("the copy also reads from {:?}", t.s("dst/m"))),
        "{out:?}"
    );
    assert_eq!(read(&t.path("src/sub/file")), b"source");
    assert_eq!(read(&t.path("dst/sub/file")), b"source");
    assert_eq!(read(&t.path("dst/extra")), b"extra");
}

/// Pruning does not delete an earlier snapshot that the copy links from
/// either, also when the source is on another machine.
#[cfg(target_os = "linux")]
#[test]
fn prune_refuses_to_delete_a_link_dest_directory_seen_through_another_mount() {
    for (mount, link_dest, shown) in [
        (("old", "dst/m"), "--link-dest=old", "dst/m"),
        (("dst/real", "view"), "--link-dest=view", "dst/real"),
    ] {
        for (prune, status) in [("--prune", 23), ("--prune-before", 1)] {
            for remote in [false, true] {
                let t = Tmp::new();
                executable(
                    &t.path("rsh"),
                    b"#!/bin/sh\nshift\nHOME=\"${0%/*}/remote-home\" exec /bin/sh -c \"$1\"\n",
                );
                let snapshots = ["old/file", "old/earlier", "dst/real/file"];
                for path in snapshots.iter().chain(&["src/file", "dst/extra"]) {
                    write(&t.path(path), path.as_bytes());
                }
                for directory in ["dst/m", "view", "remote-home"] {
                    fs::create_dir_all(t.path(directory)).unwrap();
                }
                let (rsh, src) = (t.s("rsh"), t.s("src"));
                let mut args = vec!["cp", prune, link_dest];
                if remote {
                    args.extend(["--syq-path", env!("CARGO_BIN_EXE_syq"), "--rsh", &rsh]);
                    args.extend(["--no-tcp", "--from", "host"]);
                }
                args.extend(["--srcs-in", &src, "--into", "dst"]);
                let Some(out) = syq_with_mounts(&t, &[mount], &args) else {
                    return;
                };
                assert_eq!(out.status.code(), Some(status), "{args:?}: {out:?}");
                assert!(
                    stderr_of(&out).contains(&format!("the copy also reads from {shown:?}")),
                    "{args:?}: {out:?}"
                );
                for path in snapshots.iter().chain(&["dst/extra"]) {
                    assert_eq!(read(&t.path(path)), path.as_bytes(), "{args:?}");
                }
                assert_eq!(t.path("dst/file").exists(), prune == "--prune");
            }
        }
    }
}

/// The copy can replace the symlink that led to the snapshot. Pruning keeps
/// the directory the copy linked from, not the one the symlink names now.
#[cfg(target_os = "linux")]
#[test]
fn prune_keeps_the_link_dest_directory_the_copy_started_with() {
    use std::os::unix::fs::symlink;
    for (mounts, status) in [(&[][..], 0), (&[("old", "dst/m")], 23)] {
        let t = Tmp::new();
        for path in ["old/file", "src/new/file", "dst/new/extra"] {
            write(&t.path(path), path.as_bytes());
        }
        fs::create_dir(t.path("dst/m")).unwrap();
        symlink("new", t.path("src/latest")).unwrap();
        symlink("../old", t.path("dst/latest")).unwrap();
        let args = [
            "cp",
            "--prune",
            "--follow-dst",
            "--link-dest=dst/latest",
            "--srcs-in",
            "src",
            "--into",
            "dst",
        ];
        let Some(out) = syq_with_mounts(&t, mounts, &args) else {
            return;
        };
        assert_eq!(out.status.code(), Some(status), "{mounts:?}: {out:?}");
        assert_eq!(
            fs::read_link(t.path("dst/latest")).unwrap(),
            Path::new("new")
        );
        assert_eq!(t.path("dst/new/extra").exists(), status != 0, "{out:?}");
        assert_eq!(read(&t.path("old/file")), b"old/file", "{out:?}");
    }
}

/// A mount of the source in the destination does not stop a prune that
/// deletes nothing there, nor does an ignored one that holds the destination.
#[cfg(target_os = "linux")]
#[test]
fn prune_deletes_beside_a_mounted_source() {
    let cases: &[MountedCase] = &[
        (&[("src/sub", "dst/sub")], &[], "dst"),
        (&[("src", "dst/m")], &["--ignore", "m"], "dst"),
        (
            &[("disk", "src/disk")],
            &["--ignore", "disk"],
            "disk/backup",
        ),
    ];
    for (mounts, options, destination) in cases {
        let t = Tmp::new();
        write(&t.path("src/file"), b"file");
        write(&t.path("src/sub/file"), b"nested");
        for directory in ["src/disk", "dst/sub", "dst/m", "disk/backup"] {
            fs::create_dir_all(t.path(directory)).unwrap();
        }
        let extra = t.path(destination).join("extra");
        write(&extra, b"extra");
        let copied = ["cp", "--prune", "--srcs-in", "src", "--into", destination];
        let args = [&copied, *options].concat();
        let Some(out) = syq_with_mounts(&t, mounts, &args) else {
            return;
        };
        assert_output_ok(&out);
        assert!(!extra.exists(), "{mounts:?}: {out:?}");
        assert_eq!(read(&t.path("src/file")), b"file");
        assert_eq!(read(&t.path("src/sub/file")), b"nested");
        assert_eq!(read(&t.path(destination).join("file")), b"file");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn prune_rechecks_names_after_destination_permissions_are_repaired() {
    let t = Tmp::new();
    write(&t.path("src/Report.txt"), b"keep these contents");
    write(&t.path("dst/extra"), b"remove this extra");
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o311)).unwrap();
    run_native_ok(&[
        "cp",
        "--prune",
        "--widen-dirs=all",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
    ]);
    assert_eq!(read(&t.path("dst/Report.txt")), b"keep these contents");
    assert!(!t.path("dst/extra").exists());
}

#[test]
fn copy_repairs_destination_directories_without_search_permission() {
    for directory in ["sub", "parent/sub"] {
        for mode in [0o600, 0o000] {
            for prune in [false, true] {
                let t = Tmp::new();
                let source = format!("src/{directory}/Report.txt");
                let destination = format!("dst/{directory}");
                write(&t.path(&source), b"copied contents");
                write(&t.path(&format!("{destination}/extra")), b"extra contents");
                fs::set_permissions(t.path(&destination), fs::Permissions::from_mode(mode))
                    .unwrap();
                let src = t.s("src");
                let dst = t.s("dst");
                let mut args = vec!["cp", "--widen-dirs=all", "--srcs-in", &src, "--into", &dst];
                if prune {
                    args.push("--prune");
                }
                let out = native_syq(&args);
                // The temporary repair must restore the existing mode when
                // permissions are not being copied from the source.
                let after = fs::metadata(t.path(&destination)).unwrap().mode() & 0o777;
                fs::set_permissions(t.path(&destination), fs::Permissions::from_mode(0o755))
                    .unwrap();
                assert_eq!(after, mode);
                if cfg!(target_os = "macos") && mode == 0 {
                    // Darwin's O_EVTONLY metadata handles still need read
                    // access. This is the pre-existing repair limitation;
                    // failure must leave both existing and source data alone.
                    assert!(!out.status.success(), "{out:?}");
                    assert!(stderr_of(&out).contains("Permission denied"), "{out:?}");
                    assert!(!t.path(&format!("{destination}/Report.txt")).exists());
                    assert_eq!(
                        read(&t.path(&format!("{destination}/extra"))),
                        b"extra contents"
                    );
                    assert_eq!(read(&t.path(&source)), b"copied contents");
                    continue;
                }
                assert_output_ok(&out);
                assert_eq!(
                    read(&t.path(&format!("{destination}/Report.txt"))),
                    b"copied contents"
                );
                assert_eq!(t.path(&format!("{destination}/extra")).exists(), !prune);
            }
        }
    }
}

/// A preview never widens: an owned directory it cannot search is reported
/// as not inspected instead of claiming its contents are missing.
#[test]
fn dry_run_leaves_unsearchable_destination_permissions_unchanged() {
    let root = unsafe { libc::geteuid() } == 0;
    for mode in [0o600, 0o000] {
        let t = Tmp::new();
        write(&t.path("src/sub/file"), b"new contents");
        write(&t.path("dst/sub/file"), b"old contents");
        fs::set_permissions(t.path("dst/sub"), fs::Permissions::from_mode(mode)).unwrap();
        let before = fs::metadata(t.path("dst/sub")).unwrap();
        let out = native_syq(&[
            "cp",
            "--dry-run",
            "-v",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ]);
        let after = fs::metadata(t.path("dst/sub")).unwrap();
        fs::set_permissions(t.path("dst/sub"), fs::Permissions::from_mode(0o755)).unwrap();
        if root {
            assert_output_ok(&out);
        } else {
            assert_eq!(out.status.code(), Some(23), "{out:?}");
            let stderr = stderr_of(&out);
            assert!(stderr.contains("sub: not inspected"), "{out:?}");
            assert!(stderr.contains("--widen-dirs=rsync may help"), "{out:?}");
            assert!(
                !String::from_utf8_lossy(&out.stdout).contains("sub/file"),
                "{out:?}"
            );
        }
        assert_eq!(after.mode(), before.mode());
        assert_eq!(
            (after.ctime(), after.ctime_nsec()),
            (before.ctime(), before.ctime_nsec()),
            "dry-run filename inspection changed destination permissions"
        );
        assert_eq!(read(&t.path("dst/sub/file")), b"old contents");
    }
}

#[test]
fn directory_type_conflicts_preserve_destination_and_prevent_prune() {
    for native in [false, true] {
        for dry_run in [false, true] {
            for (source_dir, destination_kind) in [
                (true, "file"),
                (true, "symlink"),
                (false, "empty_directory"),
                (false, "unreadable_directory"),
                (false, "nonempty_directory"),
            ] {
                for source_link in [false, true] {
                    if source_dir && source_link {
                        continue;
                    }
                    let t = Tmp::new();
                    fs::create_dir(t.path("src")).unwrap();
                    if source_dir {
                        write(&t.path("src/item/sub/file"), b"source contents");
                        fs::set_permissions(t.path("src/item"), fs::Permissions::from_mode(0o555))
                            .unwrap();
                    } else if source_link {
                        std::os::unix::fs::symlink("source-target", t.path("src/item")).unwrap();
                    } else {
                        write(&t.path("src/item"), b"source contents");
                    }
                    write(&t.path("dst/extra"), b"keep after failure");
                    write(&t.path("outside/sub/file"), b"outside contents");
                    match destination_kind {
                        "file" => write(&t.path("dst/item"), b"old contents"),
                        "symlink" => {
                            std::os::unix::fs::symlink(t.path("outside"), t.path("dst/item"))
                                .unwrap()
                        }
                        _ => fs::create_dir(t.path("dst/item")).unwrap(),
                    }
                    if destination_kind == "unreadable_directory" {
                        fs::set_permissions(t.path("dst/item"), fs::Permissions::from_mode(0o0))
                            .unwrap();
                    } else if destination_kind == "nonempty_directory" {
                        write(&t.path("dst/item/child"), b"keep child");
                    }
                    let before = fs::symlink_metadata(t.path("dst/item")).unwrap();
                    let out = if native {
                        let mut args =
                            vec!["cp", "--prune", "--copy-metadata=permissions", "--srcs-in"];
                        let src = t.s("src");
                        let dst = t.s("dst");
                        args.extend([&src, "--into", &dst]);
                        if dry_run {
                            args.push("--dry-run");
                        }
                        native_syq(&args)
                    } else {
                        syq(&[
                            if dry_run { "-an" } else { "-a" },
                            "--delete",
                            &t.s("src/"),
                            &t.s("dst/"),
                        ])
                    };
                    let after = fs::symlink_metadata(t.path("dst/item")).unwrap();
                    if destination_kind == "unreadable_directory" {
                        fs::set_permissions(t.path("dst/item"), fs::Permissions::from_mode(0o700))
                            .unwrap();
                    }
                    assert_eq!(out.status.code(), Some(23), "native={native}, dry={dry_run}, source_link={source_link}, dst={destination_kind}: {out:?}");
                    let stderr = stderr_of(&out);
                    assert!(stderr.contains("cannot replace"), "{stderr}");
                    assert!(!stderr.contains("Permission denied"), "{stderr}");
                    assert_eq!((before.ino(), before.mode()), (after.ino(), after.mode()));
                    assert_eq!(read(&t.path("dst/extra")), b"keep after failure");
                    assert_eq!(read(&t.path("outside/sub/file")), b"outside contents");
                    if destination_kind == "file" {
                        assert_eq!(read(&t.path("dst/item")), b"old contents");
                    } else if destination_kind == "nonempty_directory" {
                        assert_eq!(read(&t.path("dst/item/child")), b"keep child");
                    }
                }
            }
        }
    }
}

#[test]
fn prune_named_directory_inside_source_ancestor_is_safe() {
    let t = Tmp::new();
    write(&t.path("b/2024/photos/file"), b"source contents");
    write(&t.path("b/photos/extra"), b"remove this extra");
    write(&t.path("b/unrelated"), b"keep sibling");
    run_native_ok(&["cp", "--prune", &t.s("b/2024/photos"), "--into", &t.s("b")]);
    assert_eq!(read(&t.path("b/photos/file")), b"source contents");
    assert_eq!(read(&t.path("b/2024/photos/file")), b"source contents");
    assert_eq!(read(&t.path("b/unrelated")), b"keep sibling");
    assert!(!t.path("b/photos/extra").exists());
}

#[test]
fn prune_named_directory_cannot_remove_another_selected_source() {
    let t = Tmp::new();
    write(&t.path("external/photos/file"), b"external source");
    write(&t.path("b/photos/import/selected"), b"selected source");
    let out = native_syq(&[
        "cp",
        "--prune",
        &t.s("external/photos"),
        &t.s("b/photos/import"),
        "--into",
        &t.s("b"),
    ]);
    assert!(!out.status.success(), "{out:?}");
    assert!(stderr_of(&out).contains("contains source"), "{out:?}");
    assert_eq!(
        read(&t.path("b/photos/import/selected")),
        b"selected source"
    );
    assert!(!t.path("b/photos/file").exists());
}

/// Every selected source is compared with every directory the copy may
/// prune, but the destination looks up each directory once, not once for
/// each pair: the lookups grow with the number of sources, not its square.
#[cfg(debug_assertions)]
#[test]
fn prune_overlap_checks_grow_linearly_with_sources() {
    let lookups = |count: usize| {
        let t = Tmp::new();
        let mut args = vec!["cp".to_string(), "--prune".to_string()];
        for index in 0..count {
            let source = format!("src/d{index:03}");
            write(&t.path(&format!("{source}/file")), b"contents");
            args.push(t.s(&source));
        }
        args.extend(["--into".to_string(), t.s("dst"), "-q".to_string()]);
        let log = t.path("lookups");
        // The second copy finds every directory it may prune, so both sides
        // of each comparison are walked.
        for _ in 0..2 {
            let out = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(&args)
                .env("SYQ_TEST_ANCESTRY_LOOKUPS_LOG", &log)
                .run()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        }
        let lookups: Vec<u64> = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(|line| line.parse().unwrap())
            .collect();
        assert_eq!(lookups.len(), 2, "{lookups:?}");
        lookups.iter().sum::<u64>()
    };
    let (few, many) = (lookups(8), lookups(64));
    assert!(few > 0);
    // Eight times the sources: linear lookups grow about eightfold, while
    // walking every pair takes about 58 times as many.
    assert!(
        many < 16 * few,
        "{few} directory lookups for 8 sources, {many} for 64"
    );
}

#[test]
fn prune_preserves_replacement_recovery_entries_and_their_contents() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"current contents");
    write(&t.path("dst/nested/.syq-swap-123-1"), b"old file");
    write(
        &t.path("dst/nested/.syq-swap-123-2/child/file"),
        b"old directory contents",
    );
    std::os::unix::fs::symlink("old-target", t.path("dst/.syq-swap-123-3")).unwrap();
    write(&t.path("dst/extra"), b"remove extra");
    write(&t.path("dst/.syq-swap-not-a-recovery"), b"ordinary extra");
    run_native_ok(&[
        "cp",
        "--prune",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
    ]);
    assert_eq!(read(&t.path("dst/nested/.syq-swap-123-1")), b"old file");
    assert_eq!(
        read(&t.path("dst/nested/.syq-swap-123-2/child/file")),
        b"old directory contents"
    );
    assert_eq!(
        fs::read_link(t.path("dst/.syq-swap-123-3")).unwrap(),
        Path::new("old-target")
    );
    assert!(!t.path("dst/extra").exists());
    assert!(!t.path("dst/.syq-swap-not-a-recovery").exists());
}

#[test]
fn resume_accepts_pre_path_hash_partial_filename() {
    let t = Tmp::new();
    let data = prng(4 * 1024 * 1024, 327);
    write(&t.path("src/file"), &data);
    // Unchanged master 8618cf3 filename for basename "file" and copy ID [7; 16].
    // Kept literal so this test never regenerates the old writer's format.
    let partial = t.path("dst/.file.syq-tmp.hduynbiimayar6tk");
    write(&partial, &data);
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();
    run_native_ok(&[
        "cp",
        "--results",
        &t.s("results"),
        "--performance-tuning=copy-path=ranges",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
    ]);
    assert_eq!(read(&t.path("dst/file")), data);
    // Once the file is published, the old partial goes as a current one does.
    assert_earlier_partial_removed_where_possible(&partial);
    let records = fs::read_to_string(t.path("results")).unwrap();
    let result: serde_json::Value = serde_json::from_str(records.lines().last().unwrap()).unwrap();
    assert_eq!(result["bytes_transferred"], 0);
    assert_eq!(result["bytes_unchanged"], data.len() as u64);
}

#[cfg(debug_assertions)]
#[test]
fn prune_ancestry_permission_error_names_source_and_explains_skipping() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipping permission denial: running as root");
        return;
    }
    let t = Tmp::new();
    write(&t.path("ancestor/src/file"), b"source contents");
    write(&t.path("dst/extra"), b"keep");
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let child = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--prune",
            "--srcs-in",
            &t.s("ancestor/src"),
            "--into",
            &t.s("dst"),
        ])
        .env("SYQ_TEST_SOURCE_ROOTS_REGISTERED_FILE", &ready)
        .env("SYQ_TEST_SOURCE_ROOTS_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for(
        "source registration",
        std::time::Duration::from_secs(10),
        || ready.exists(),
    );
    fs::set_permissions(t.path("ancestor"), fs::Permissions::from_mode(0o000)).unwrap();
    fs::write(&continuation, b"continue").unwrap();
    let out = child.wait_with_output().unwrap();
    fs::set_permissions(t.path("ancestor"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!out.status.success());
    let stderr = stderr_of(&out);
    assert!(stderr.contains(&t.s("ancestor/src")), "{stderr}");
    assert!(
        stderr.contains("source ancestry could not be checked; skipping deletions"),
        "{stderr}"
    );
    assert!(!stderr.contains("copy reported errors"), "{stderr}");
    assert_eq!(read(&t.path("dst/file")), b"source contents");
    assert_eq!(read(&t.path("dst/extra")), b"keep");
}

#[cfg(debug_assertions)]
#[test]
fn prune_before_removes_extras_before_a_copy_failure() {
    for before in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/file"), &vec![b'n'; 128 << 10]);
        write(&t.path("dst/file"), b"previous complete file");
        write(&t.path("dst/extra"), b"extra");
        let prune = if before { "--prune-before" } else { "--prune" };
        let preview = syq_cp_in(
            &t.path(""),
            &[prune, "--srcs-in", "src", "--into", "dst", "-n"],
            None,
        );
        assert_output_ok(&preview);
        let plan = String::from_utf8(preview.stdout).unwrap();
        let early = "Will delete 1 entry before copying. A later failure will leave it deleted.";
        let late = "1 entry planned after a successful copy";
        assert_eq!(plan.contains(early), before, "{plan}");
        assert_eq!(plan.contains(late), !before, "{plan}");
        assert_eq!(read(&t.path("dst/extra")), b"extra");
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                prune,
                "--performance-tuning=copy-path=ranges",
                "--srcs-in",
                &t.s("src"),
                "--into",
                &t.s("dst"),
            ])
            .env("SYQ_TEST_FAIL_READ_RANGE", "1")
            .run()
            .unwrap();
        assert!(!out.status.success(), "{out:?}");
        assert_eq!(t.path("dst/extra").exists(), !before, "{out:?}");
        assert_eq!(read(&t.path("dst/file")), b"previous complete file");
    }
}

#[test]
fn prune_before_honors_preview_limits_and_protected_paths() {
    for extra in [vec![], vec!["--dry-run"], vec!["--max-delete", "0"]] {
        let t = Tmp::new();
        write(&t.path("src/new"), b"new");
        write(&t.path("dst/extra/old"), b"old");
        write(&t.path("dst/ignored/keep"), b"keep");
        let mut args = vec!["cp", "--prune-before", "--ignore=ignored", "--srcs-in"];
        let src = t.s("src");
        let dst = t.s("dst");
        args.extend([src.as_str(), "--into", dst.as_str()]);
        args.extend(extra.clone());
        let out = native_syq(&args);
        assert_eq!(
            out.status.code(),
            Some(if extra.contains(&"--max-delete") {
                25
            } else {
                0
            }),
            "{out:?}"
        );
        assert_eq!(
            t.path("dst/extra/old").exists(),
            !extra.is_empty(),
            "{out:?}"
        );
        assert_eq!(read(&t.path("dst/ignored/keep")), b"keep");
        assert_eq!(t.path("dst/new").exists(), !extra.contains(&"--dry-run"));
    }
}

#[test]
fn prune_before_preserves_extras_when_source_selection_fails() {
    let t = Tmp::new();
    write(&t.path("a/same"), b"one");
    write(&t.path("b/same"), b"two");
    write(&t.path("dst/extra"), b"keep");
    for source in [t.s("missing"), t.s("b/same")] {
        let out = native_syq(&[
            "cp",
            "--prune-before",
            &t.s("a/same"),
            &source,
            "--into",
            &t.s("dst"),
        ]);
        assert!(!out.status.success(), "{out:?}");
        assert_eq!(read(&t.path("dst/extra")), b"keep");
    }
}

#[test]
fn native_copy_leaves_existing_directory_permissions_alone_by_default() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for pruning in [None, Some("--prune"), Some("--prune-before")] {
        let t = Tmp::new();
        write(&t.path("src/new"), &vec![b'n'; 128 << 10]);
        write(&t.path("dst/extra"), b"keep");
        fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o500)).unwrap();
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec![
            "cp",
            "--performance-tuning=copy-path=ranges",
            "--srcs-in",
            &src,
            "--into",
            &dst,
        ];
        args.extend(pruning);
        let out = native_syq(&args);
        assert!(!out.status.success(), "{out:?}");
        assert_eq!(fs::metadata(t.path("dst")).unwrap().mode() & 0o777, 0o500);
        assert_eq!(read(&t.path("dst/extra")), b"keep");
        assert!(!t.path("dst/new").exists());
        assert!(
            stderr_of(&out).contains("--widen-dirs=rsync may help"),
            "{out:?}"
        );
    }
}

#[test]
fn temporary_directory_permissions_restore_nested_parents_after_copy_and_prune() {
    for pruning in [None, Some("--prune"), Some("--prune-before")] {
        let t = Tmp::new();
        write(&t.path("src/p/q/new"), b"new");
        write(&t.path("dst/p/q/extra"), b"extra");
        for name in ["dst/p/q", "dst/p"] {
            fs::set_permissions(t.path(name), fs::Permissions::from_mode(0o500)).unwrap();
        }
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec!["cp", "--widen-dirs=all", "--srcs-in", &src, "--into", &dst];
        args.extend(pruning);
        let out = native_syq(&args);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(read(&t.path("dst/p/q/new")), b"new");
        assert_eq!(t.path("dst/p/q/extra").exists(), pruning.is_none());
        for name in ["dst/p", "dst/p/q"] {
            assert_eq!(fs::metadata(t.path(name)).unwrap().mode() & 0o777, 0o500);
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn copy_does_not_restore_a_directory_it_never_widened() {
    for native in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/new"), b"new");
        fs::create_dir(t.path("dst")).unwrap();
        fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o755)).unwrap();
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_syq"));
        if native {
            cmd.args([
                "cp",
                "--widen-dirs=all",
                "--srcs-in",
                &t.s("src"),
                "--into",
                &t.s("dst"),
            ]);
        } else {
            cmd.args(["rsync", "-r", &format!("{}/", t.s("src")), &t.s("dst")]);
        }
        let child = cmd
            .env("SYQ_TEST_FINALIZATION_READY_FILE", &ready)
            .env("SYQ_TEST_FINALIZATION_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for(
            "copy finalization",
            std::time::Duration::from_secs(10),
            || ready.exists(),
        );
        fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&continuation, b"continue").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(fs::metadata(t.path("dst")).unwrap().mode() & 0o777, 0o700);
    }
}

/// `all` adds only the owner permission each directory needs: search to
/// pass through an ancestor and the directory an existing `--as` directory
/// is in, and write and search to fill a directory, with no read unless
/// pruning lists it. Seen while the copy waits before restoring them.
#[cfg(debug_assertions)]
#[test]
fn widening_adds_only_the_permission_each_directory_needs() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // Linux can change the mode of a directory it cannot read; macOS cannot.
    let tree = if cfg!(target_os = "linux") {
        0o100
    } else {
        0o500
    };
    for prune in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"new contents");
        fs::create_dir_all(t.path("anc/ro/tree")).unwrap();
        for (path, mode) in [("anc/ro/tree", tree), ("anc/ro", 0o400), ("anc", 0o400)] {
            fs::set_permissions(t.path(path), fs::Permissions::from_mode(mode)).unwrap();
        }
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--widen-dirs=all",
            "-q",
            &t.s("src"),
            "--as",
            &t.s("anc/ro/tree"),
        ]);
        if prune {
            command.arg("--prune");
        }
        let child = command
            .env("SYQ_TEST_FINALIZATION_READY_FILE", &ready)
            .env("SYQ_TEST_FINALIZATION_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for(
            "copy finalization",
            std::time::Duration::from_secs(10),
            || ready.exists(),
        );
        let mode = |path: &str| fs::metadata(t.path(path)).unwrap().mode() & 0o7777;
        let during = [mode("anc"), mode("anc/ro"), mode("anc/ro/tree")];
        fs::write(&continuation, b"continue").unwrap();
        let out = child.wait_with_output().unwrap();
        // Read the restored modes from the top, opening each to go on.
        let anc = mode("anc");
        fs::set_permissions(t.path("anc"), fs::Permissions::from_mode(0o700)).unwrap();
        let ro = mode("anc/ro");
        fs::set_permissions(t.path("anc/ro"), fs::Permissions::from_mode(0o700)).unwrap();
        let restored = mode("anc/ro/tree");
        fs::set_permissions(t.path("anc/ro/tree"), fs::Permissions::from_mode(0o700)).unwrap();
        assert_output_ok(&out);
        let filled = if prune { tree | 0o700 } else { tree | 0o300 };
        assert_eq!(during, [0o500, 0o500, filled], "prune={prune}");
        assert_eq!([anc, ro, restored], [0o400, 0o400, tree], "prune={prune}");
        assert_eq!(read(&t.path("anc/ro/tree/file")), b"new contents");
    }
}

#[cfg(debug_assertions)]
#[test]
fn temporary_directory_permissions_restore_after_copy_failure() {
    let t = Tmp::new();
    write(&t.path("src/new"), &vec![b'n'; 128 << 10]);
    fs::create_dir(t.path("dst")).unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o500)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--widen-dirs=all",
            "--performance-tuning=copy-path=ranges",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ])
        .env("SYQ_TEST_FAIL_READ_RANGE", "1")
        .run()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        stderr_of(&out).contains("test read-range failure"),
        "{out:?}"
    );
    assert_eq!(fs::metadata(t.path("dst")).unwrap().mode() & 0o777, 0o500);
}

/// What each mode widens, for every placement: `rsync` widens only
/// directories the copy includes, a contents copy's destination among them;
/// `all` also widens the directory the copy goes into and the owned
/// directories above it, including where missing parents are created. Under
/// `none` and `rsync` both commands refuse up front, previews too, a
/// destination they cannot search.
/// Every mode restores the exact mode afterwards, and no dry run changes
/// anything. `syq cp` widens nothing by default, `syq rsync` what rsync does.
/// A failure names the mode that would have avoided it.
fn widening_mode_chooses_which_directories_change(widen: &str) {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // Each case: the directory lacking owner access, its mode, the copy, and
    // the narrowest mode that widens it.
    let cases: &[(&str, &str, u32, &str)] = &[
        ("contents", "ro", 0o500, "rsync"),
        ("contents", "ro", 0o600, "all"),
        ("tree-as", "ro", 0o500, "rsync"),
        ("tree-as", "ro", 0o600, "all"),
        ("named", "ro", 0o500, "all"),
        ("file-into", "ro", 0o500, "all"),
        ("file-into", "ro", 0o600, "all"),
        ("file-as", "ro", 0o500, "all"),
        ("ancestor", "anc", 0o600, "all"),
        ("missing-parent", "anc", 0o500, "all"),
        ("rsync-contents", "ro", 0o500, "rsync"),
        ("rsync-contents", "ro", 0o600, "all"),
        ("rsync-named", "ro", 0o500, "all"),
    ];
    for &(case, restricted, mode, needed) in cases {
        let rsync = case.starts_with("rsync");
        for dry_run in [false, true] {
            let t = Tmp::new();
            write(&t.path("src/file"), b"new contents");
            fs::create_dir_all(t.path("ro")).unwrap();
            fs::create_dir_all(t.path("anc/dst")).unwrap();
            let restricted = t.path(restricted);
            fs::set_permissions(&restricted, fs::Permissions::from_mode(mode)).unwrap();
            let before = fs::metadata(&restricted).unwrap();
            let (src, src_file) = (t.s("src"), t.s("src/file"));
            let src_contents = format!("{src}/");
            let (ro, ro_slash) = (t.s("ro"), format!("{}/", t.s("ro")));
            let (ro_name, anc_dst, anc_new) = (t.s("ro/name"), t.s("anc/dst"), t.s("anc/new/dst"));
            let (mut args, written) = match case {
                "contents" => (vec!["cp", "--srcs-in", &src, "--into", &ro], "ro/file"),
                "tree-as" => (vec!["cp", &src, "--as", &ro], "ro/file"),
                "named" => (vec!["cp", &src, "--into", &ro], "ro/src/file"),
                "file-into" => (vec!["cp", &src_file, "--into", &ro], "ro/file"),
                "file-as" => (vec!["cp", &src_file, "--as", &ro_name], "ro/name"),
                "ancestor" => (vec!["cp", &src_file, "--into", &anc_dst], "anc/dst/file"),
                "missing-parent" => (
                    vec!["cp", &src_file, "--into", &anc_new],
                    "anc/new/dst/file",
                ),
                "rsync-contents" => (vec!["rsync", "-r", &src_contents, &ro_slash], "ro/file"),
                _ => (vec!["rsync", "-r", &src, &ro_slash], "ro/src/file"),
            };
            let option = match (widen, rsync) {
                ("default", _) => None,
                (_, false) => Some(format!("--widen-dirs={widen}")),
                (_, true) => Some(format!("--syq-widen-dirs={widen}")),
            };
            args.extend(option.as_deref());
            if dry_run {
                args.push("--dry-run");
            }
            let out = native_syq(&args);
            let after = fs::metadata(&restricted).unwrap();
            fs::set_permissions(&restricted, fs::Permissions::from_mode(0o700)).unwrap();
            let label = format!("{case} {mode:o}, {widen}, dry={dry_run}: {out:?}");
            let effective = match widen {
                "default" if rsync => "rsync",
                "default" => "none",
                other => other,
            };
            let widens = match needed {
                "rsync" => effective != "none",
                _ => effective == "all",
            };
            assert_eq!(after.mode() & 0o7777, mode, "{label}");
            // The destination itself cannot be searched: refused before
            // anything is planned, as rsync does, unless `all` widens it.
            let refused = restricted == t.path("ro") && mode & 0o100 == 0 && effective != "all";
            if refused {
                assert_eq!(out.status.code(), Some(1), "{label}");
                // The refused destination is one only `all` widens.
                let hint = format!("widen-dirs={needed} may help");
                assert!(stderr_of(&out).contains(&hint), "{label}");
            }
            if dry_run {
                assert_eq!(
                    (after.ctime(), after.ctime_nsec()),
                    (before.ctime(), before.ctime_nsec()),
                    "{label}"
                );
                assert!(!t.path(written).exists(), "{label}");
                continue;
            }
            assert_eq!(out.status.success(), widens, "{label}");
            assert_eq!(t.path(written).exists(), widens, "{label}");
            if !widens {
                assert_eq!(
                    (after.ctime(), after.ctime_nsec()),
                    (before.ctime(), before.ctime_nsec()),
                    "{label}"
                );
                // The hint names the narrowest mode that avoids the failure.
                let hint = format!("widen-dirs={needed} may help");
                assert!(stderr_of(&out).contains(&hint), "{label}");
            }
        }
    }
}

#[test]
fn directory_widening_modes_choose_which_directories_change_by_default() {
    widening_mode_chooses_which_directories_change("default");
}

#[test]
fn directory_widening_modes_choose_which_directories_change_without_widening() {
    widening_mode_chooses_which_directories_change("none");
}

#[test]
fn directory_widening_modes_choose_which_directories_change_widening_as_rsync() {
    widening_mode_chooses_which_directories_change("rsync");
}

#[test]
fn directory_widening_modes_choose_which_directories_change_widening_all() {
    widening_mode_chooses_which_directories_change("all");
}

/// Whatever owner access the directory a file goes into lacks, `all` widens
/// it for both placements, small and large files alike, and restores its
/// exact mode; `rsync` never touches it.
#[test]
fn file_destination_containers_widen_only_for_all() {
    let root = unsafe { libc::geteuid() } == 0;
    let modes: &[u32] = if cfg!(target_os = "macos") {
        &[0o500, 0o600]
    } else {
        &[0o000, 0o200, 0o400, 0o500, 0o600]
    };
    for &mode in modes {
        for placement in ["--into", "--as"] {
            for size in [3, 128 << 10] {
                for widen in ["--widen-dirs=rsync", "--widen-dirs=all"] {
                    // Refusal does not depend on the size.
                    if widen == "--widen-dirs=rsync" && size != 3 {
                        continue;
                    }
                    let t = Tmp::new();
                    let data = vec![b'n'; size];
                    write(&t.path("src/file"), &data);
                    fs::create_dir(t.path("dst")).unwrap();
                    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(mode)).unwrap();
                    let before = fs::metadata(t.path("dst")).unwrap();
                    let destination = if placement == "--into" {
                        "dst"
                    } else {
                        "dst/file"
                    };
                    let out =
                        native_syq(&["cp", widen, &t.s("src/file"), placement, &t.s(destination)]);
                    let after = fs::metadata(t.path("dst")).unwrap();
                    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
                    let case = format!("mode {mode:o}, {placement}, size {size}, {widen}");
                    assert_eq!(after.mode() & 0o777, mode, "{case}");
                    if widen == "--widen-dirs=all" || root {
                        assert!(out.status.success(), "{case}: {out:?}");
                        assert_eq!(read(&t.path("dst/file")), data, "{case}");
                    } else {
                        assert!(!out.status.success(), "{case}: {out:?}");
                        assert!(stderr_of(&out).contains("Permission denied"), "{out:?}");
                        assert_eq!(
                            (after.ctime(), after.ctime_nsec()),
                            (before.ctime(), before.ctime_nsec()),
                            "{case}"
                        );
                        assert!(!t.path("dst/file").exists(), "{case}");
                    }
                }
            }
        }
    }
}

/// `--in-place=new` writes an existing file no more than any copy does: in
/// a container whose write permission it lacks, the file is left as it is.
#[test]
fn in_place_updates_need_the_containers_write_permission() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    write(&t.path("src/file"), b"updated contents");
    write(&t.path("dst/file"), b"old");
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o100)).unwrap();
    let out = native_syq(&[
        "cp",
        "--in-place=new",
        &t.s("src/file"),
        "--as",
        &t.s("dst/file"),
    ]);
    let mode = fs::metadata(t.path("dst")).unwrap().mode() & 0o777;
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(mode, 0o100);
    assert_eq!(read(&t.path("dst/file")), b"old");
}

/// `syq rsync` widens what rsync does by default, so a failure in the
/// directory it copies into suggests `all`, which would widen it.
#[test]
fn rsync_container_failures_suggest_all() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    write(&t.path("src/file"), &vec![b'n'; 128 << 10]);
    fs::create_dir(t.path("dst")).unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o500)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["rsync", &t.s("src/file"), &t.s("dst/")])
        .run()
        .unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        stderr_of(&out).contains("--syq-widen-dirs=all may help"),
        "{out:?}"
    );
}

/// In-place lengths of interest beside a new length that is not a multiple
/// of any block: longer, equal and shorter old files.
#[cfg(all(debug_assertions, target_os = "linux"))]
const INPLACE_NEW_LEN: usize = (3 << 20) + 123;
#[cfg(all(debug_assertions, target_os = "linux"))]
const INPLACE_OLD_LENS: [usize; 3] = [5 << 20, INPLACE_NEW_LEN, 1 << 20];

/// `src/` copied into `dst/` in place: under `--in-place=update`, as
/// `syq rsync -a --inplace` does, or else under `--in-place=new`.
#[cfg(debug_assertions)]
fn in_place_copy(t: &Tmp, update: bool) -> Command {
    let mut command = if update {
        let mut command = compat_command();
        command
            .args(["-a", "--inplace"])
            .args([t.s("src/"), t.s("dst/")]);
        command
    } else {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--in-place=new", "--srcs-in"])
            .arg(t.s("src"))
            .arg("--into")
            .arg(t.s("dst"));
        command
    };
    command.arg("--no-progress");
    command
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_failed_inplace_local_copy_keeps_old_data_within_the_new_length() {
    for update in [false, true] {
        for old_len in INPLACE_OLD_LENS {
            // The kernel copy is refused, and then whatever replaces it
            // fails: the range writes, or the userspace copy after its
            // first write.
            for userspace in [false, true] {
                let t = Tmp::new();
                let new = prng(INPLACE_NEW_LEN, 71);
                let old = prng(old_len, 72);
                write(&t.path("src/file"), &new);
                // A distinct time, so that an equally long file is copied.
                set_mtime(&t.path("src/file"), 1_700_000_000);
                write(&t.path("dst/file"), &old);
                let inode = fs::metadata(t.path("dst/file")).unwrap().ino();
                let mut command = in_place_copy(&t, update);
                command.env("SYQ_TEST_COPY_LOCAL_EXDEV", "1");
                if userspace {
                    // A second file lets a refused kernel copy fall back to
                    // the userspace copy rather than to ranges.
                    write(&t.path("src/small"), b"another file");
                    command
                        .env("SYQ_TEST_COPY_LOCAL_FS", "local")
                        .env("SYQ_TEST_FAIL_COPY_LOCAL_AFTER_WRITE", "1");
                } else {
                    command
                        .env("SYQ_TEST_COPY_LOCAL_FS", "unsupported")
                        .env("SYQ_TEST_FAIL_WRITE_RANGE_NAME", "file");
                }
                let out = command.run().unwrap();
                let context = format!("update {update}, old {old_len}, userspace {userspace}");
                assert!(!out.status.success(), "{context}: {}", stderr_of(&out));
                assert_eq!(fs::metadata(t.path("dst/file")).unwrap().ino(), inode);
                let after = read(&t.path("dst/file"));
                if !update {
                    // Only a new file is written in place: the existing one
                    // is never touched, and a failed copy leaves it whole.
                    assert!(after == old, "{context}");
                    continue;
                }
                // A declined offload must not resize the file on the way
                // to ranges. A partial write keeps the unwritten suffix,
                // including bytes beyond the intended end.
                let kept = old_len.min(INPLACE_NEW_LEN);
                let written = if userspace { (1 << 20).min(kept) } else { 0 };
                assert_eq!(after.len(), old_len, "{context}");
                assert!(after[..written] == new[..written], "{context}");
                assert!(
                    after[written..] == old[written..],
                    "{context}: unwritten data was lost"
                );
                assert!(partial_files(&t.0).is_empty(), "{context}");
            }
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn inplace_local_copies_end_at_the_new_length() {
    // The kernel copy, a clone where this filesystem has one, the userspace
    // copy and the range copy each write a new file that replaces the old
    // under `--in-place=new`, and over the old file under `--in-place=update`.
    let paths: [(&str, &[(&str, &str)]); 4] = [
        ("kernel", &[]),
        ("clone", &[("SYQ_TEST_COPY_LOCAL_FS", "local")]),
        (
            "userspace",
            &[
                ("SYQ_TEST_COPY_LOCAL_FS", "local"),
                ("SYQ_TEST_COPY_LOCAL_EXDEV", "1"),
            ],
        ),
        (
            "ranges",
            &[
                ("SYQ_TEST_COPY_LOCAL_FS", "unsupported"),
                ("SYQ_TEST_COPY_LOCAL_EXDEV", "1"),
            ],
        ),
    ];
    for update in [false, true] {
        for (path, environment) in paths {
            for old_len in INPLACE_OLD_LENS.into_iter().chain([0]) {
                let t = Tmp::new();
                let new = prng(INPLACE_NEW_LEN, 73);
                write(&t.path("src/file"), &new);
                write(&t.path("src/small"), b"another file");
                set_mtime(&t.path("src/file"), 1_700_000_000);
                write(&t.path("dst/file"), &prng(old_len, 74));
                let inode = fs::metadata(t.path("dst/file")).unwrap().ino();
                let out = in_place_copy(&t, update)
                    .envs(environment.iter().copied())
                    .run()
                    .unwrap();
                assert_output_ok(&out);
                let context = format!("update {update}, {path}, old {old_len}");
                assert!(read(&t.path("dst/file")) == new, "{context}");
                let metadata = fs::metadata(t.path("dst/file")).unwrap();
                assert_eq!(metadata.ino() == inode, update, "{context}");
                assert_eq!(metadata.mtime(), 1_700_000_000, "{context}");
                assert!(partial_files(&t.0).is_empty(), "{context}");
            }
        }
    }
}

/// Probe the same range and destination length that the copy will use.
#[cfg(all(debug_assertions, target_os = "linux"))]
pub(super) fn clones_file_range(directory: &Path, length: u64, old_len: usize) -> bool {
    use std::os::fd::AsRawFd;
    write(&directory.join("probe-source"), &prng(INPLACE_NEW_LEN, 1));
    write(&directory.join("probe-destination"), &prng(old_len, 2));
    let source = File::open(directory.join("probe-source")).unwrap();
    let destination = OpenOptions::new()
        .write(true)
        .open(directory.join("probe-destination"))
        .unwrap();
    let range = libc::file_clone_range {
        src_fd: source.as_raw_fd().into(),
        src_offset: 0,
        src_length: length,
        dest_offset: 0,
    };
    let cloned = unsafe { libc::ioctl(destination.as_raw_fd(), libc::FICLONERANGE, &range) } == 0;
    fs::remove_file(directory.join("probe-source")).unwrap();
    fs::remove_file(directory.join("probe-destination")).unwrap();
    cloned
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn inplace_copy_of_a_shrinking_unaligned_file_still_clones() {
    for update in [false, true] {
        let t = Tmp::new();
        // Under `--in-place=new` the existing longer file is replaced, by a
        // new one the source is cloned into. Under `--in-place=update` a
        // clone of an unaligned length cannot end inside the longer file,
        // so clone every complete block and write the remaining bytes.
        let new = prng(INPLACE_NEW_LEN, 75);
        write(&t.path("src/file"), &new);
        let old_len = 5 << 20;
        write(&t.path("dst/file"), &prng(old_len, 76));
        let size = new.len() as u64;
        let block = fs::metadata(t.path("src/file")).unwrap().blksize().max(1);
        let cloned = if update { size - size % block } else { size };
        let probe_len = if update { old_len } else { 0 };
        if cloned == 0 || !clones_file_range(&t.path("dst"), cloned, probe_len) {
            continue;
        }
        let inode = fs::metadata(t.path("dst/file")).unwrap().ino();
        let mut command = in_place_copy(&t, update);
        // ZFS normally uses copy_file_range. Exercise its real selection
        // for an unaligned shrink, which needs an explicit prefix clone.
        let mount = syq_rooted::fs_caps::file_system_of(&File::open(&t.0).unwrap()).unwrap();
        if !update || mount.facts().kind != "zfs" {
            command.env("SYQ_TEST_COPY_LOCAL_FS", "local");
        }
        let out = command
            .env("SYQ_TEST_COPY_LOCAL_CLONES", t.path("clones"))
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert!(read(&t.path("dst/file")) == new, "update {update}");
        assert_eq!(
            fs::metadata(t.path("dst/file")).unwrap().ino() == inode,
            update
        );
        assert_eq!(
            fs::read_to_string(t.path("clones")).unwrap(),
            format!("clone {cloned}\n")
        );
    }
}

/// OpenZFS can clone old data of what was cut out of a source just before.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_source_on_zfs_is_settled_or_not_left_to_the_kernel() {
    for update in [false, true] {
        for zfs in ["synced", "unsynced"] {
            // As it is chosen, a clone first, and only `copy_file_range`.
            for route in [
                None,
                Some(("SYQ_TEST_COPY_LOCAL_FS", "local")),
                Some(("SYQ_TEST_LOCAL_READ_AHEAD", "1")),
            ] {
                let t = Tmp::new();
                let new = prng(3 << 20, 79);
                write(&t.path("src/file"), &new);
                write(&t.path("dst/file"), &prng(5 << 20, 80));
                let mut command = in_place_copy(&t, update);
                let out = command
                    .envs(route)
                    .env("SYQ_TEST_DESTINATION_ZFS", zfs)
                    .env("SYQ_TEST_SETTLED_SOURCES", t.path("settled"))
                    .env("SYQ_TEST_COPY_LOCAL_CLONES", t.path("clones"))
                    .run()
                    .unwrap();
                assert_output_ok(&out);
                let case = format!("update {update}, {zfs}, {route:?}");
                assert!(read(&t.path("dst/file")) == new, "{case}");
                let asked = fs::read_to_string(t.path("settled")).unwrap();
                let expected = if zfs == "synced" {
                    "settled"
                } else {
                    "refused"
                };
                assert!(
                    asked.lines().all(|line| line == expected),
                    "{case}: {asked}"
                );
                if zfs == "unsynced" {
                    assert!(!t.path("clones").exists(), "{case}");
                }
            }
        }
    }
}

/// A temporary file that is only removed again would cost time for each file.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn zfs_that_is_never_left_to_the_kernel_is_asked_about_once() {
    let t = Tmp::new();
    for i in 0..5 {
        write(&t.path(&format!("src/{i}")), &prng(3 << 20, i));
    }
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--performance-tuning", "workers=1"])
        .args([&t.s("src"), "--as", &t.s("dst")])
        .env("SYQ_TEST_COPY_LOCAL_FS", "unsupported")
        .env("SYQ_TEST_DESTINATION_ZFS", "unsynced")
        .env("SYQ_TEST_SETTLED_SOURCES", t.path("settled"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let asked = fs::read_to_string(t.path("settled")).unwrap();
    // For a clone and for `copy_file_range`, or only for that.
    assert!(
        matches!(asked.as_str(), "refused\n" | "refused\nrefused\n"),
        "{asked}"
    );
}

/// The same for an older file, of which blocks are used again.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn an_older_file_on_zfs_is_settled_or_not_left_to_the_kernel() {
    for zfs in ["synced", "unsynced"] {
        for clones in [false, true] {
            let t = Tmp::new();
            let mut new = prng(20 << 20, 81);
            write(&t.path("dst/file"), &new);
            set_mtime(&t.path("dst/file"), 1_600_000_000);
            new[9 << 20..][..100].fill(7);
            write(&t.path("src/file"), &new);
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command
                .args(["cp", "--transfer-strategy", "aligned-block", "--srcs-in"])
                .args([&t.s("src"), "--into", &t.s("dst")])
                .env("SYQ_TEST_DESTINATION_ZFS", zfs)
                .env("SYQ_TEST_SETTLED_SOURCES", t.path("settled"));
            if !clones {
                command.env("SYQ_TEST_BASIS_CLONE_UNSUPPORTED", "1");
            }
            assert_output_ok(&command.run().unwrap());
            let case = format!("{zfs}, clones {clones}");
            assert!(read(&t.path("dst/file")) == new, "{case}");
            if !clones && !holes_are_relied_on(&t.0) {
                // There the blocks are not left to the kernel in any case.
                continue;
            }
            let asked = fs::read_to_string(t.path("settled")).expect(&case);
            let expected = if zfs == "synced" {
                "settled"
            } else {
                "refused"
            };
            assert!(
                asked.lines().all(|line| line == expected),
                "{case}: {asked}"
            );
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn inplace_small_updates_write_before_cutting_and_keep_old_data_on_failure() {
    for update in [false, true] {
        for fail in [false, true] {
            for old_len in [60_000, 20_000, 0] {
                let t = Tmp::new();
                let new = prng(20_000, 77);
                let old = prng(old_len, 78);
                write(&t.path("src/file"), &new);
                set_mtime(&t.path("src/file"), 1_700_000_000);
                write(&t.path("dst/file"), &old);
                let inode = fs::metadata(t.path("dst/file")).unwrap().ino();
                let mut command = in_place_copy(&t, update);
                if fail && update {
                    // The file itself fails to be written, by ranges.
                    command
                        .env("SYQ_TEST_COPY_LOCAL_FS", "unsupported")
                        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
                        .env("SYQ_TEST_FAIL_WRITE_RANGE_NAME", "file");
                } else if fail {
                    // The stage that replaces it fails to be published.
                    command.env("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME", "file");
                }
                let out = command.run().unwrap();
                let context = format!("update {update}, old {old_len}, fail {fail}");
                assert_eq!(
                    out.status.success(),
                    !fail,
                    "{context}: {}",
                    stderr_of(&out)
                );
                let after = read(&t.path("dst/file"));
                if fail && update {
                    // Old bytes within the new length are kept.
                    let kept = old_len.min(new.len());
                    assert!(after[..kept] == old[..kept], "{context}");
                } else {
                    let expected = if fail { &old } else { &new };
                    assert!(after == *expected, "{context}");
                }
                assert_eq!(
                    fs::metadata(t.path("dst/file")).unwrap().ino() == inode,
                    fail || update,
                    "{context}"
                );
                assert!(partial_files(&t.0).is_empty(), "{context}");
            }
        }
    }
}

/// `all` lets a live copy enter, fill and prune an owned destination root
/// without search permission, and restores its mode, unless copied
/// permissions take precedence. `rsync`, as rsync does, requires the root to
/// be searchable already (see the mode matrix).
#[test]
fn explicit_directory_access_covers_tree_roots() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for (placement, widen) in [
        ("contents", "--widen-dirs=all"),
        ("as", "--widen-dirs=all"),
        ("into", "--widen-dirs=all"),
    ] {
        for pruning in [None, Some("--prune"), Some("--prune-before")] {
            let t = Tmp::new();
            write(&t.path("src/sub/file"), b"new contents");
            write(&t.path("src/existing"), b"changed contents");
            let copied = if placement == "into" {
                "dst/src"
            } else {
                "dst"
            };
            write(&t.path(&format!("{copied}/extra")), b"extra");
            write(&t.path(&format!("{copied}/existing")), b"old");
            fs::set_permissions(
                t.path(&format!("{copied}/existing")),
                fs::Permissions::from_mode(0o400),
            )
            .unwrap();
            fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o600)).unwrap();
            let src = t.s("src");
            let dst = t.s("dst");
            let mut args = vec!["cp", widen, "--copy-metadata=permissions"];
            match placement {
                "contents" => args.extend(["--srcs-in", &src, "--into", &dst]),
                "as" => args.extend([&src, "--as", &dst]),
                _ => args.extend([&src, "--into", &dst]),
            }
            args.extend(pruning);
            let out = native_syq(&args);
            let mode = fs::metadata(t.path("dst")).unwrap().mode() & 0o777;
            fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
            assert_output_ok(&out);
            if placement == "into" {
                assert_eq!(mode, 0o600, "{placement}, {pruning:?}");
            }
            assert_eq!(
                read(&t.path(&format!("{copied}/sub/file"))),
                b"new contents"
            );
            assert_eq!(
                t.path(&format!("{copied}/extra")).exists(),
                pruning.is_none()
            );
            assert_eq!(
                read(&t.path(&format!("{copied}/existing"))),
                b"changed contents"
            );
        }
    }
}

/// --if-exists=keep honors the option: it adds new entries to a read-only
/// directory, keeps existing files and restores the mode.
#[test]
fn keep_existing_policy_honors_temporary_directory_access() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for widen in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/sub/new"), b"new contents");
        write(&t.path("src/sub/kept"), b"source contents");
        write(&t.path("dst/sub/kept"), b"destination contents");
        fs::set_permissions(t.path("dst/sub"), fs::Permissions::from_mode(0o500)).unwrap();
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec!["cp", "--if-exists=keep", "--srcs-in", &src, "--into", &dst];
        if widen {
            args.push("--widen-dirs=all");
        }
        let out = native_syq(&args);
        let mode = fs::metadata(t.path("dst/sub")).unwrap().mode() & 0o777;
        fs::set_permissions(t.path("dst/sub"), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(mode, 0o500, "widen={widen}");
        assert_eq!(read(&t.path("dst/sub/kept")), b"destination contents");
        if widen {
            assert_output_ok(&out);
            assert_eq!(read(&t.path("dst/sub/new")), b"new contents");
        } else {
            assert_eq!(out.status.code(), Some(23), "{out:?}");
            assert!(
                stderr_of(&out).contains("--widen-dirs=rsync may help"),
                "{out:?}"
            );
            assert!(!t.path("dst/sub/new").exists());
        }
    }
}

#[test]
fn ancestry_rejection_restores_search_permission() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for dry_run in [false, true] {
        for widen in [false, true] {
            let t = Tmp::new();
            write(&t.path("src/file"), b"source contents");
            write(&t.path("src/dst/keep"), b"existing contents");
            fs::set_permissions(t.path("src/dst"), fs::Permissions::from_mode(0o600)).unwrap();
            let before = fs::metadata(t.path("src/dst")).unwrap();
            let src = t.s("src");
            let dst = t.s("src/dst");
            let mut args = vec!["cp", "--srcs-in", &src, "--into", &dst];
            if dry_run {
                args.push("--dry-run");
            }
            if widen {
                args.push("--widen-dirs=all");
            }
            let out = native_syq(&args);
            let after = fs::metadata(t.path("src/dst")).unwrap();
            fs::set_permissions(t.path("src/dst"), fs::Permissions::from_mode(0o700)).unwrap();
            assert!(!out.status.success(), "{out:?}");
            assert_eq!(after.mode() & 0o777, 0o600);
            if widen && !dry_run {
                assert!(stderr_of(&out).contains("maps inside source"), "{out:?}");
            } else {
                assert_eq!(
                    (before.ctime(), before.ctime_nsec()),
                    (after.ctime(), after.ctime_nsec())
                );
            }
            assert_eq!(read(&t.path("src/dst/keep")), b"existing contents");
            assert!(!t.path("src/dst/file").exists());
        }
    }
}

#[test]
fn destination_widening_does_not_change_source_permissions() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for dry_run in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"source contents");
        fs::create_dir(t.path("dst")).unwrap();
        fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o600)).unwrap();
        let before = fs::metadata(t.path("src")).unwrap();
        let src = t.s("src");
        let dst = t.s("dst");
        let mut args = vec!["cp", "--widen-dirs=all", "--srcs-in", &src, "--into", &dst];
        if dry_run {
            args.push("--dry-run");
        }
        let out = native_syq(&args);
        let after = fs::metadata(t.path("src")).unwrap();
        fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!out.status.success(), "{out:?}");
        assert_eq!(after.mode(), before.mode());
        assert_eq!(
            (after.ctime(), after.ctime_nsec()),
            (before.ctime(), before.ctime_nsec())
        );
        assert!(!t.path("dst/file").exists());
    }
}

#[test]
fn dry_run_compares_requested_modes_with_original_directory_permissions() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for source_mode in [0o500, 0o700] {
        let t = Tmp::new();
        fs::create_dir(t.path("src")).unwrap();
        fs::create_dir(t.path("dst")).unwrap();
        for (path, mode) in [("src", source_mode), ("dst", 0o500)] {
            timestamp(&t.path(path), 1_700_000_000, 0);
            fs::set_permissions(t.path(path), fs::Permissions::from_mode(mode)).unwrap();
        }
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                &t.s("src"),
                "--as",
                &t.s("dst"),
                "--dry-run",
                "-v",
                "--widen-dirs=all",
                "--copy-metadata=permissions",
            ])
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).contains("requested directory metadata differs"),
            source_mode != 0o500,
            "{out:?}"
        );
        assert_eq!(fs::metadata(t.path("dst")).unwrap().mode() & 0o777, 0o500);
        fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// Dry runs never change permissions, native or rsync, in any widening
/// mode: every mode and change time stays as it was, whatever the preview
/// could or could not inspect.
fn dry_runs_keep_directory_permissions(widen: &str) {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for restricted in ["dst", "dst/sub"] {
        for mode in [0o000, 0o100, 0o300, 0o400, 0o500, 0o600] {
            for selection in [
                "single",
                "tree",
                "contents",
                "prune",
                "rsync",
                "rsync-prune",
                "files-from",
            ] {
                let t = Tmp::new();
                write(&t.path("src/sub/file"), b"new");
                write(&t.path("dst/sub/file"), b"old");
                write(&t.path("dst/sub/extra"), b"extra");
                write(&t.path("manifest"), b"sub/file\n");
                let path = t.path(restricted);
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                let before = fs::metadata(&path).unwrap();
                let src = t.s("src");
                let src_contents = format!("{}/", t.s("src"));
                let dst = t.s("dst");
                let manifest = t.s("manifest");
                let source_file = t.s("src/sub/file");
                let destination_file = t.s("dst/sub/file");
                let native_option = format!("--widen-dirs={widen}");
                let rsync_option = format!("--syq-widen-dirs={widen}");
                let mut args = vec!["cp", "--dry-run"];
                match selection {
                    "single" => args.extend([&source_file, "--as", &destination_file]),
                    "tree" => args.extend([&src, "--as", &dst]),
                    "contents" => args.extend(["--srcs-in", &src, "--into", &dst]),
                    "prune" => args.extend(["--srcs-in", &src, "--into", &dst, "--prune"]),
                    "rsync" => args = vec!["rsync", "-rn", &src_contents, &dst],
                    "rsync-prune" => args = vec!["rsync", "-rn", "--delete", &src_contents, &dst],
                    _ => args = vec!["rsync", "-rn", "--files-from", &manifest, &src, &dst],
                }
                if widen != "default" {
                    args.push(if args[0] == "rsync" {
                        &rsync_option
                    } else {
                        &native_option
                    });
                }
                let output = native_syq(&args);
                let after = fs::metadata(&path).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
                let case = format!("{restricted} {mode:o}, {selection}, widen={widen}: {output:?}");
                assert_eq!(after.mode(), before.mode(), "{case}");
                assert_eq!(
                    (after.ctime(), after.ctime_nsec()),
                    (before.ctime(), before.ctime_nsec()),
                    "{case}"
                );
                assert_eq!(read(&t.path("dst/sub/file")), b"old", "{case}");
                assert_eq!(
                    listing(&t.path("dst")),
                    ["sub", "sub/extra", "sub/file"],
                    "{case}"
                );
            }
        }
    }
}

#[test]
fn dry_runs_never_change_directory_permissions_by_default() {
    dry_runs_keep_directory_permissions("default");
}

#[test]
fn dry_runs_never_change_directory_permissions_without_widening() {
    dry_runs_keep_directory_permissions("none");
}

#[test]
fn dry_runs_never_change_directory_permissions_widening_as_rsync() {
    dry_runs_keep_directory_permissions("rsync");
}

#[test]
fn dry_runs_never_change_directory_permissions_widening_all() {
    dry_runs_keep_directory_permissions("all");
}

// Observed with upstream rsync 3.2.7 and 3.5.1 as a non-root owner.
#[test]
fn rsync_single_file_does_not_widen_its_destination_container() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for mode in [0o100, 0o300, 0o500] {
        for dry_run in [false, true] {
            let t = Tmp::new();
            write(&t.path("src/file"), b"new contents");
            write(&t.path("dst/file"), b"old");
            fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(mode)).unwrap();
            let before = fs::metadata(t.path("dst")).unwrap();
            let src = t.s("src/file");
            let dst = t.s("dst/");
            let mut args = vec!["-a", &src, &dst];
            if dry_run {
                args.push("--dry-run");
            }
            let out = syq(&args);
            let after = fs::metadata(t.path("dst")).unwrap();
            fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
            let writable = mode & 0o200 != 0;
            assert_eq!(
                out.status.code(),
                Some(if dry_run || writable { 0 } else { 23 }),
                "{mode:o}, dry={dry_run}: {out:?}"
            );
            assert_eq!(after.mode(), before.mode());
            if dry_run || !writable {
                assert_eq!(
                    (after.ctime(), after.ctime_nsec()),
                    (before.ctime(), before.ctime_nsec())
                );
            }
            assert_eq!(
                read(&t.path("dst/file")),
                if dry_run || !writable {
                    b"old".as_slice()
                } else {
                    b"new contents".as_slice()
                }
            );
        }
    }
}

#[test]
fn rsync_refuses_unsearchable_destination_roots_without_chmod() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for selection in ["single", "contents", "files-from"] {
        for dry_run in [false, true] {
            let t = Tmp::new();
            write(&t.path("src/file"), b"new contents");
            write(&t.path("dst/file"), b"old");
            write(&t.path("list"), b"file\n");
            fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o600)).unwrap();
            let before = fs::metadata(t.path("dst")).unwrap();
            let src = t.s(if selection == "single" {
                "src/file"
            } else {
                "src/"
            });
            let dst = t.s("dst/");
            let list = t.s("list");
            let mut args = vec!["-a", &src, &dst];
            if selection == "files-from" {
                args.extend(["--files-from", &list]);
            }
            if dry_run {
                args.push("--dry-run");
            }
            let out = syq(&args);
            let after = fs::metadata(t.path("dst")).unwrap();
            fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o700)).unwrap();
            assert!(!out.status.success(), "{selection}, dry={dry_run}: {out:?}");
            assert!(stderr_of(&out).contains("Permission denied"), "{out:?}");
            assert_eq!(after.mode(), before.mode());
            assert_eq!(
                (after.ctime(), after.ctime_nsec()),
                (before.ctime(), before.ctime_nsec())
            );
            assert_eq!(read(&t.path("dst/file")), b"old");
        }
    }
}

#[test]
fn rsync_widens_copied_directories_but_never_during_previews() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // Both releases widen implied --files-from parents. With a read-only
    // copied directory lacking search access, 3.5.1 also completes without
    // 3.2.7's late cleanup error. Follow the current release for that case.
    for selection in ["named", "files-from"] {
        for mode in [0o400, 0o500] {
            for preserve in [false, true] {
                for dry_run in [false, true] {
                    let t = Tmp::new();
                    write(&t.path("src/sub/file"), b"new contents");
                    write(&t.path("dst/sub/file"), b"old");
                    write(&t.path("list"), b"sub/file\n");
                    fs::set_permissions(t.path("src/sub"), fs::Permissions::from_mode(0o750))
                        .unwrap();
                    fs::set_permissions(t.path("dst/sub"), fs::Permissions::from_mode(mode))
                        .unwrap();
                    let before = fs::metadata(t.path("dst/sub")).unwrap();
                    let src = t.s(if selection == "named" {
                        "src/sub"
                    } else {
                        "src/"
                    });
                    let dst = t.s("dst/");
                    let list = t.s("list");
                    let mut args = vec![if preserve { "-a" } else { "-r" }, &src, &dst];
                    if selection == "files-from" {
                        args.extend(["--files-from", &list]);
                    }
                    if dry_run {
                        args.push("--dry-run");
                    }
                    let out = syq(&args);
                    let after = fs::metadata(t.path("dst/sub")).unwrap();
                    fs::set_permissions(t.path("dst/sub"), fs::Permissions::from_mode(0o700))
                        .unwrap();
                    assert_eq!(
                        out.status.success(),
                        !dry_run || mode & 0o100 != 0,
                        "{selection}, {mode:o}, preserve={preserve}, dry={dry_run}: {out:?}"
                    );
                    assert_eq!(
                        after.mode() & 0o777,
                        if preserve && !dry_run { 0o750 } else { mode }
                    );
                    if dry_run {
                        assert_eq!(
                            (after.ctime(), after.ctime_nsec()),
                            (before.ctime(), before.ctime_nsec())
                        );
                    }
                    assert_eq!(
                        read(&t.path("dst/sub/file")),
                        if dry_run {
                            b"old".as_slice()
                        } else {
                            b"new contents".as_slice()
                        }
                    );
                }
            }
        }
    }
}

/// With the option, pruning widens owned destination-only directories it
/// must enter or empty, and removes them; a directory it keeps gets its mode
/// back. syq rsync, like rsync, empties readable ones but does not enter
/// unreadable ones. Dry runs and blocked deletions change nothing for good.
#[test]
fn pruning_widens_destination_only_directories_it_must_enter_or_empty() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // Darwin opens a directory to change its mode only with read access, so
    // there unreadable directories stay unlisted, as copies into them do.
    let unreadable = cfg!(target_os = "linux");
    let tree = |t: &Tmp, unreadable: bool| {
        write(&t.path("src/a"), b"a");
        write(&t.path("dst/kept/ignored.tmp"), b"ignored");
        write(&t.path("dst/kept/extra"), b"extra");
        write(&t.path("dst/e555/in/f"), b"f");
        write(&t.path("dst/e555/g"), b"g");
        let mut modes = vec![
            ("dst/e555/in", 0o555),
            ("dst/e555", 0o555),
            ("dst/kept", 0o555),
        ];
        if unreadable {
            write(&t.path("dst/e300/f"), b"f");
            write(&t.path("dst/e100/n300/f"), b"f");
            modes.extend([
                ("dst/e300", 0o300),
                ("dst/e100/n300", 0o300),
                ("dst/e100", 0o100),
            ]);
        }
        for (path, mode) in &modes {
            fs::set_permissions(t.path(path), fs::Permissions::from_mode(*mode)).unwrap();
        }
        modes
    };
    let restore = |t: &Tmp| {
        for path in [
            "dst/e100",
            "dst/e100/n300",
            "dst/e300",
            "dst/e555",
            "dst/e555/in",
            "dst/kept",
        ] {
            let _ = fs::set_permissions(t.path(path), fs::Permissions::from_mode(0o700));
        }
    };
    for pruning in ["--prune", "--prune-before"] {
        // Native copy with the option: everything extra goes.
        let t = Tmp::new();
        tree(&t, unreadable);
        let out = native_syq(&[
            "cp",
            "--widen-dirs=all",
            pruning,
            "--ignore",
            "*.tmp",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ]);
        let kept = fs::metadata(t.path("dst/kept")).unwrap().mode() & 0o777;
        restore(&t);
        assert_output_ok(&out);
        assert_eq!(kept, 0o555, "{pruning}");
        assert_eq!(
            listing(&t.path("dst")),
            ["a", "kept", "kept/ignored.tmp"],
            "{pruning}"
        );

        // Without the option nothing changes.
        let t = Tmp::new();
        let modes = tree(&t, unreadable);
        let out = native_syq(&[
            "cp",
            pruning,
            "--ignore",
            "*.tmp",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ]);
        let after: Vec<_> = modes
            .iter()
            .rev()
            .map(|(path, _)| fs::metadata(t.path(path)).unwrap().mode() & 0o777)
            .collect();
        restore(&t);
        assert_eq!(out.status.code(), Some(23), "{out:?}");
        assert_eq!(
            after,
            modes
                .iter()
                .rev()
                .map(|(_, mode)| *mode)
                .collect::<Vec<_>>()
        );
        assert!(t.path("dst/e555/g").exists());
        assert_eq!(t.path("dst/e300/f").exists(), unreadable);
        // Only `all` enters a directory it cannot read; `rsync` empties one
        // it can.
        let hint = if unreadable {
            "--widen-dirs=all may help"
        } else {
            "--widen-dirs=rsync may help"
        };
        assert!(stderr_of(&out).contains(hint), "{out:?}");
    }

    // syq rsync, and the `rsync` mode, empty readable directories, as rsync
    // does.
    let prune_as_rsync = |t: &Tmp, native: bool| {
        let (src, dst) = (t.s("src"), t.s("dst"));
        if native {
            native_syq(&[
                "cp",
                "--widen-dirs=rsync",
                "--prune",
                "--srcs-in",
                &src,
                "--into",
                &dst,
            ])
        } else {
            syq(&["-r", "--delete", &format!("{src}/"), &dst])
        }
    };
    for native in [false, true] {
        let t = Tmp::new();
        tree(&t, false);
        let out = prune_as_rsync(&t, native);
        restore(&t);
        assert_output_ok(&out);
        assert_eq!(listing(&t.path("dst")), ["a"], "native={native}");
        // They do not enter unreadable ones, so nothing is deleted.
        let t = Tmp::new();
        tree(&t, true);
        let out = prune_as_rsync(&t, native);
        let e300 = fs::metadata(t.path("dst/e300")).unwrap().mode() & 0o777;
        restore(&t);
        assert_eq!(out.status.code(), Some(23), "native={native}: {out:?}");
        assert_eq!(e300, 0o300);
        assert!(t.path("dst/e555/g").exists());
        assert!(
            stderr_of(&out).contains("widen-dirs=all may help"),
            "native={native}: {out:?}"
        );
    }

    // A dry run and a deletion limit leave every mode as it was.
    for extra in [vec!["--dry-run"], vec!["--max-delete", "1"]] {
        let t = Tmp::new();
        let modes = tree(&t, unreadable);
        let before: Vec<_> = modes
            .iter()
            .rev()
            .map(|(path, _)| fs::metadata(t.path(path)).unwrap())
            .collect();
        let mut args = vec!["cp", "--widen-dirs=all", "--prune", "--srcs-in"];
        let src = t.s("src");
        let dst = t.s("dst");
        args.extend([src.as_str(), "--into", dst.as_str()]);
        args.extend(extra.iter().copied());
        let out = native_syq(&args);
        let after: Vec<_> = modes
            .iter()
            .rev()
            .map(|(path, _)| fs::metadata(t.path(path)).unwrap())
            .collect();
        restore(&t);
        assert_eq!(
            out.status.success(),
            !unreadable && extra[0] == "--dry-run",
            "{extra:?}: {out:?}"
        );
        for (before, after) in before.iter().zip(&after) {
            assert_eq!(after.mode(), before.mode(), "{extra:?}");
            if extra[0] == "--dry-run" {
                assert_eq!(
                    (after.ctime(), after.ctime_nsec()),
                    (before.ctime(), before.ctime_nsec())
                );
            }
        }
        assert_eq!(t.path("dst/e300/f").exists(), unreadable);
        assert!(t.path("dst/e555/in/f").exists());
    }
}

/// A dry run names each owned directory a real copy could not change without
/// the option, once, using the modes its scan read. A real copy reports each
/// one once too, before its per-file errors, and still copies what it can.
#[test]
fn copies_name_each_directory_that_needs_temporary_access_once() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let note = "dst/ro: you own this directory, but it lacks owner write permission; \
                --widen-dirs=rsync may help";
    for dry_run in [true, false] {
        for widen in [false, true] {
            let t = Tmp::new();
            for name in ["a", "b", "c"] {
                write(&t.path(&format!("src/ro/{name}")), b"new");
            }
            write(&t.path("src/open/file"), b"new");
            fs::create_dir_all(t.path("dst/ro")).unwrap();
            fs::create_dir_all(t.path("dst/open")).unwrap();
            // A read-only directory with nothing to change needs no access.
            fs::create_dir_all(t.path("src/idle")).unwrap();
            fs::create_dir_all(t.path("dst/idle")).unwrap();
            for path in ["dst/ro", "dst/idle"] {
                fs::set_permissions(t.path(path), fs::Permissions::from_mode(0o555)).unwrap();
            }
            let src = t.s("src");
            let dst = t.s("dst");
            let mut args = vec!["cp", "--srcs-in", &src, "--into", &dst];
            if dry_run {
                args.push("--dry-run");
            }
            if widen {
                args.push("--widen-dirs=all");
            }
            let out = native_syq(&args);
            let modes: Vec<_> = ["dst/ro", "dst/idle"]
                .iter()
                .map(|path| fs::metadata(t.path(path)).unwrap().mode() & 0o777)
                .collect();
            for path in ["dst/ro", "dst/idle"] {
                fs::set_permissions(t.path(path), fs::Permissions::from_mode(0o755)).unwrap();
            }
            let stderr = stderr_of(&out);
            let case = format!("dry={dry_run}, widen={widen}: {out:?}");
            assert_eq!(modes, [0o555, 0o555], "{case}");
            assert_eq!(stderr.matches(note).count(), usize::from(!widen), "{case}");
            // The per-file errors that follow do not repeat the hint.
            assert_eq!(
                stderr.matches("--widen-dirs=rsync may help").count(),
                usize::from(!widen),
                "{case}"
            );
            assert!(!stderr.contains("dst/idle:"), "{case}");
            if dry_run || widen {
                assert_output_ok(&out);
            } else {
                assert_eq!(out.status.code(), Some(23), "{case}");
                // The note comes before the per-file errors it explains.
                assert!(
                    stderr.find(note) < stderr.find("Permission denied"),
                    "{case}"
                );
            }
            assert_eq!(t.path("dst/open/file").exists(), !dry_run, "{case}");
            assert_eq!(t.path("dst/ro/a").exists(), !dry_run && widen, "{case}");
        }
    }
}

/// A failure in the directory a file goes into suggests the option, whatever
/// the placement, and `all` then widens that directory and restores it.
#[test]
fn container_failures_suggest_the_option() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for (placement, size) in [("--as", 3), ("--as", 128 << 10), ("--into", 3)] {
        let t = Tmp::new();
        write(&t.path("src/file"), &vec![b'n'; size]);
        fs::create_dir(t.path("dst")).unwrap();
        fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o555)).unwrap();
        let destination = if placement == "--as" {
            t.s("dst/file")
        } else {
            t.s("dst")
        };
        let out = native_syq(&["cp", &t.s("src/file"), placement, &destination]);
        assert!(!out.status.success(), "{out:?}");
        assert!(
            stderr_of(&out).contains("--widen-dirs=all may help"),
            "{placement}, {size}: {out:?}"
        );
        let out = native_syq(&[
            "cp",
            "--widen-dirs=all",
            &t.s("src/file"),
            placement,
            &destination,
        ]);
        let mode = fs::metadata(t.path("dst")).unwrap().mode() & 0o777;
        fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_output_ok(&out);
        assert_eq!(mode, 0o555);
        assert_eq!(read(&t.path("dst/file")), vec![b'n'; size]);
    }
}

/// Several sources can reach the same directories in different batches:
/// each directory is still named once. `--in-place=new` replaces an
/// existing file as any copy does, so it needs the directory write too.
#[test]
fn directory_access_notes_stay_once_across_sources_and_cover_in_place_updates() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for dry_run in [true, false] {
        let t = Tmp::new();
        write(&t.path("one/ro/a"), b"new");
        write(&t.path("two/ro/b"), b"new");
        write(&t.path("one/closed/c"), b"new");
        write(&t.path("two/closed/d"), b"new");
        fs::create_dir_all(t.path("dst/ro")).unwrap();
        fs::create_dir_all(t.path("dst/closed")).unwrap();
        fs::set_permissions(t.path("dst/ro"), fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(t.path("dst/closed"), fs::Permissions::from_mode(0o600)).unwrap();
        let (one, two, dst) = (t.s("one"), t.s("two"), t.s("dst"));
        let mut args = vec!["cp", "--srcs-in", &one, "--srcs-in", &two, "--into", &dst];
        if dry_run {
            args.push("--dry-run");
        }
        let out = native_syq(&args);
        for path in ["dst/ro", "dst/closed"] {
            fs::set_permissions(t.path(path), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let stderr = stderr_of(&out);
        assert_eq!(
            stderr.matches("dst/ro: you own this directory").count(),
            1,
            "{out:?}"
        );
        let closed = if dry_run {
            "dst/closed: not inspected"
        } else {
            "dst/closed: you own this directory"
        };
        assert_eq!(stderr.matches(closed).count(), 1, "{out:?}");
    }

    let t = Tmp::new();
    write(&t.path("src/ro/file"), b"newer");
    write(&t.path("dst/ro/file"), b"old");
    fs::set_permissions(t.path("dst/ro"), fs::Permissions::from_mode(0o555)).unwrap();
    for dry_run in [true, false] {
        let (src, dst) = (t.s("src"), t.s("dst"));
        let mut args = vec!["cp", "--in-place=new", "--srcs-in", &src, "--into", &dst];
        if dry_run {
            args.push("--dry-run");
        }
        let out = native_syq(&args);
        assert_eq!(out.status.success(), dry_run, "{out:?}");
        assert_eq!(
            stderr_of(&out)
                .matches("dst/ro: you own this directory")
                .count(),
            1,
            "{out:?}"
        );
    }
    assert_eq!(read(&t.path("dst/ro/file")), b"old");
    let (src, dst) = (t.s("src"), t.s("dst"));
    run_native_ok(&[
        "cp",
        "--in-place=new",
        "--widen-dirs=rsync",
        "--srcs-in",
        &src,
        "--into",
        &dst,
    ]);
    fs::set_permissions(t.path("dst/ro"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(read(&t.path("dst/ro/file")), b"newer");
}

/// A preview names a directory that needs the option wherever it finds a
/// change there: a content comparison, a hard link, or an `--as` target
/// that is an existing directory.
#[test]
fn previews_name_directories_needing_access_for_compared_and_linked_files() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let note = |dir: &str| {
        format!(
            "{dir}: you own this directory, but it lacks owner write permission; \
             --widen-dirs=rsync may help"
        )
    };
    // Equal sizes and times: only the --compare hash comparison finds the change.
    let t = Tmp::new();
    write(&t.path("src/ro/file"), b"new1");
    write(&t.path("dst/ro/file"), b"old1");
    for path in ["src/ro/file", "dst/ro/file"] {
        timestamp(&t.path(path), 1_700_000_000, 0);
    }
    fs::set_permissions(t.path("dst/ro"), fs::Permissions::from_mode(0o555)).unwrap();
    let (src, dst, ro) = (t.s("src"), t.s("dst"), t.s("dst/ro"));
    let out = native_syq(&[
        "cp",
        "--compare=hash",
        "--dry-run",
        "--srcs-in",
        &src,
        "--into",
        &dst,
    ]);
    let exact = native_syq(&[
        "cp",
        "--compare=hash",
        "--dry-run",
        &t.s("src/ro"),
        "--as",
        &ro,
    ]);
    fs::set_permissions(t.path("dst/ro"), fs::Permissions::from_mode(0o755)).unwrap();
    for out in [&out, &exact] {
        assert_output_ok(out);
        assert_eq!(stderr_of(out).matches(&note(&ro)).count(), 1, "{out:?}");
    }

    // Hard links into a read-only directory, previewed and copied.
    let t = Tmp::new();
    write(&t.path("src/ro/one"), b"linked");
    fs::hard_link(t.path("src/ro/one"), t.path("src/ro/two")).unwrap();
    fs::create_dir_all(t.path("dst/ro")).unwrap();
    fs::set_permissions(t.path("dst/ro"), fs::Permissions::from_mode(0o555)).unwrap();
    let (src, dst, ro) = (t.s("src"), t.s("dst"), t.s("dst/ro"));
    for dry_run in [true, false] {
        let mut args = vec![
            "cp",
            "--copy-metadata=hardlinks",
            "--srcs-in",
            &src,
            "--into",
            &dst,
        ];
        if dry_run {
            args.push("--dry-run");
        }
        let out = native_syq(&args);
        assert_eq!(stderr_of(&out).matches(&note(&ro)).count(), 1, "{out:?}");
        assert_eq!(
            stderr_of(&out)
                .matches("--widen-dirs=rsync may help")
                .count(),
            1,
            "{out:?}"
        );
    }
    fs::set_permissions(t.path("dst/ro"), fs::Permissions::from_mode(0o755)).unwrap();
}

/// An existing directory named by `--as` belongs to the copy, so when it
/// cannot be searched the failure suggests the option. `rsync` requires it
/// searchable, as rsync requires its destination, and suggests `all`, which
/// widens it.
#[test]
fn exact_placement_onto_an_unsearchable_directory_suggests_and_takes_access() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    write(&t.path("src/a/file"), b"new");
    fs::create_dir_all(t.path("dst/a")).unwrap();
    fs::set_permissions(t.path("dst/a"), fs::Permissions::from_mode(0o600)).unwrap();
    let (src, dst) = (t.s("src/a"), t.s("dst/a"));
    let out = native_syq(&["cp", &src, "--as", &dst]);
    assert!(!out.status.success(), "{out:?}");
    assert!(
        stderr_of(&out).contains("--widen-dirs=all may help"),
        "{out:?}"
    );
    let out = native_syq(&["cp", "--widen-dirs=rsync", &src, "--as", &dst]);
    assert!(!out.status.success(), "{out:?}");
    assert!(
        stderr_of(&out).contains("--widen-dirs=all may help"),
        "{out:?}"
    );
    let out = native_syq(&["cp", "--widen-dirs=all", &src, "--as", &dst]);
    let mode = fs::metadata(t.path("dst/a")).unwrap().mode() & 0o777;
    fs::set_permissions(t.path("dst/a"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_output_ok(&out);
    assert_eq!(mode, 0o600);
    assert_eq!(read(&t.path("dst/a/file")), b"new");
}

/// Pruning enters nested unreadable directories one level at a time,
/// walking only beneath each newly widened one unless an anchored ignore
/// pattern needs the whole root; a preview names what it cannot inspect.
#[test]
fn pruning_enters_nested_unreadable_directories() {
    if unsafe { libc::geteuid() } == 0 || !cfg!(target_os = "linux") {
        return;
    }
    for ignore in ["*.tmp", "/keep/*.tmp"] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"a");
        write(&t.path("dst/keep/saved.tmp"), b"ignored");
        let chain = ["dst/x0", "dst/x0/x1", "dst/x0/x1/x2"];
        for directory in chain {
            write(&t.path(&format!("{directory}/f")), b"extra");
        }
        for directory in chain.iter().rev() {
            fs::set_permissions(t.path(directory), fs::Permissions::from_mode(0o100)).unwrap();
        }
        let (src, dst) = (t.s("src"), t.s("dst"));
        let preview = native_syq(&[
            "cp",
            "--widen-dirs=all",
            "--prune",
            "--ignore",
            ignore,
            "--dry-run",
            "--srcs-in",
            &src,
            "--into",
            &dst,
        ]);
        let out = native_syq(&[
            "cp",
            "--widen-dirs=all",
            "--prune",
            "--ignore",
            ignore,
            "--srcs-in",
            &src,
            "--into",
            &dst,
        ]);
        let _ = Command::new("chmod").args(["-R", "u+rwx", &dst]).status();
        assert_eq!(preview.status.code(), Some(23), "{preview:?}");
        let stderr = stderr_of(&preview);
        assert!(stderr.contains("dst/x0: not inspected: "), "{preview:?}");
        assert!(!stderr.contains("delete: scan:"), "{preview:?}");
        assert_output_ok(&out);
        assert_eq!(
            listing(&t.path("dst")),
            ["a", "keep", "keep/saved.tmp"],
            "{ignore}"
        );
    }
}

/// Walk warnings carry their paths as bytes, so pruning recognizes the
/// unreadable directories it widened whatever their names hold.
#[test]
fn pruning_enters_unreadable_directories_with_unusual_names() {
    use std::os::unix::ffi::OsStrExt;
    if unsafe { libc::geteuid() } == 0 || !cfg!(target_os = "linux") {
        return;
    }
    for name in [b"extra-\xff".as_slice(), b"extra: spaced".as_slice()] {
        let t = Tmp::new();
        write(&t.path("src/a"), b"a");
        let extra = t.path("dst").join(std::ffi::OsStr::from_bytes(name));
        fs::create_dir_all(extra.join("inner")).unwrap();
        fs::write(extra.join("inner/f"), b"extra").unwrap();
        fs::write(extra.join("g"), b"extra").unwrap();
        fs::set_permissions(extra.join("inner"), fs::Permissions::from_mode(0o100)).unwrap();
        fs::set_permissions(&extra, fs::Permissions::from_mode(0o100)).unwrap();
        let (src, dst) = (t.s("src"), t.s("dst"));
        let preview = native_syq(&[
            "cp",
            "--widen-dirs=all",
            "--prune",
            "--dry-run",
            "--srcs-in",
            &src,
            "--into",
            &dst,
        ]);
        let out = native_syq(&[
            "cp",
            "--widen-dirs=all",
            "--prune",
            "--srcs-in",
            &src,
            "--into",
            &dst,
        ]);
        let _ = Command::new("chmod").args(["-R", "u+rwx", &dst]).status();
        let case = String::from_utf8_lossy(name).into_owned();
        assert_eq!(preview.status.code(), Some(23), "{case}: {preview:?}");
        assert!(
            stderr_of(&preview).contains(": not inspected: "),
            "{case}: {preview:?}"
        );
        assert_output_ok(&out);
        assert!(!extra.exists(), "{case}");
        assert_eq!(listing(&t.path("dst")), ["a"], "{case}");
    }
}

/// Files and hard links the copy finds unchanged need no directory write,
/// so nothing suggests temporary access for them.
#[test]
fn unchanged_files_and_hard_links_do_not_suggest_temporary_access() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    write(&t.path("src/ro/one"), b"linked");
    fs::hard_link(t.path("src/ro/one"), t.path("src/ro/two")).unwrap();
    write(&t.path("src/ro/plain"), b"plain");
    let (src, dst) = (t.s("src"), t.s("dst"));
    run_native_ok(&[
        "cp",
        "--copy-metadata=hardlinks,mtime",
        "--srcs-in",
        &src,
        "--into",
        &dst,
    ]);
    fs::set_permissions(t.path("dst/ro"), fs::Permissions::from_mode(0o555)).unwrap();
    for extra in [
        vec![],
        vec!["--compare=hash"],
        vec!["--compare=hash", "--dry-run"],
    ] {
        let mut args = vec![
            "cp",
            "--copy-metadata=hardlinks,mtime",
            "--srcs-in",
            &src,
            "--into",
            &dst,
        ];
        args.extend(extra.iter().copied());
        let out = native_syq(&args);
        assert_output_ok(&out);
        assert!(!stderr_of(&out).contains("may help"), "{extra:?}: {out:?}");
    }
    fs::set_permissions(t.path("dst/ro"), fs::Permissions::from_mode(0o755)).unwrap();
}

/// An existing, empty directory named by `--as` is part of the copy: a
/// dry run names it when it lacks owner write, as the real copy does.
#[test]
fn exact_placement_onto_a_read_only_directory_is_named_in_previews() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    write(&t.path("src/a/file"), b"new");
    fs::create_dir_all(t.path("dst/a")).unwrap();
    fs::set_permissions(t.path("dst/a"), fs::Permissions::from_mode(0o500)).unwrap();
    let (src, dst) = (t.s("src/a"), t.s("dst/a"));
    let note = format!(
        "{dst}: you own this directory, but it lacks owner write permission; \
         --widen-dirs=rsync may help"
    );
    let preview = native_syq(&["cp", &src, "--as", &dst, "--dry-run"]);
    let out = native_syq(&["cp", &src, "--as", &dst]);
    fs::set_permissions(t.path("dst/a"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_output_ok(&preview);
    assert_eq!(stderr_of(&preview).matches(&note).count(), 1, "{preview:?}");
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert_eq!(stderr_of(&out).matches(&note).count(), 1, "{out:?}");
}

/// What is mounted inside a tree is removed with it, as `rm -r` does, except
/// for the places it is mounted at, which the kernel does not let go. A move
/// has copied what is below them, so it removes the same.
#[cfg(target_os = "linux")]
#[test]
fn removal_and_moves_reach_below_mounts_inside_a_tree() {
    for command in [
        &["rm", "--src-dir", "tree"][..],
        &["mv", "tree", "--into", "dst"],
    ] {
        let t = Tmp::new();
        for file in [
            "tree/dir/under",
            "tree/file",
            "tree/plain/a",
            "over/b",
            "over/in/c",
            "single",
        ] {
            write(&t.path(file), file.as_bytes());
        }
        // A move to a name that exists copies and removes.
        fs::create_dir_all(t.path("dst/tree")).unwrap();
        let mounts = [("over", "tree/dir"), ("single", "tree/file")];
        let Some(output) = syq_with_mounts(&t, &mounts, command) else {
            return;
        };
        assert_eq!(output.status.code(), Some(23), "{command:?}: {output:?}");
        let errors = String::from_utf8_lossy(&output.stderr);
        for place in ["tree/dir", "tree/file"] {
            let refused =
                format!("remove \"{place}\": remove pinned object: Device or resource busy");
            assert!(errors.contains(&refused), "{command:?}: {errors}");
        }
        assert!(
            !errors.contains("kept") && !errors.contains("changed identity"),
            "{errors}"
        );
        // Below the mount everything is gone, and under it nothing is.
        assert_eq!(
            fs::read_dir(t.path("over")).unwrap().count(),
            0,
            "{command:?}"
        );
        assert!(t.path("tree/dir/under").exists() && t.path("tree/file").exists());
        assert!(t.path("single").exists() && !t.path("tree/plain").exists());
        if command[0] == "mv" {
            for (copy, contents) in [("b", "over/b"), ("in/c", "over/in/c")] {
                let copy = t.path(&format!("dst/tree/dir/{copy}"));
                assert_eq!(read(&copy), contents.as_bytes());
            }
        }
    }
}

/// A move copies what is mounted over a file in the tree. If the mount is gone
/// by the time it removes the sources, the file that was under it shows, which
/// it has not copied.
#[cfg(all(target_os = "linux", debug_assertions))]
#[test]
fn a_move_keeps_a_file_that_a_mount_covered_while_it_copied() {
    let t = Tmp::new();
    write(&t.path("tree/file"), b"under the mount");
    write(&t.path("tree/other"), b"other");
    write(&t.path("mounted"), b"mounted");
    // A move to a name that exists copies and removes.
    fs::create_dir_all(t.path("dst/tree")).unwrap();
    let script = r#"
        SYQ_TEST_HOLD_MOVE_REMOVAL=removal \
        SYQ_TEST_MOVE_REMOVAL_READY_FILE=ready \
        SYQ_TEST_MOVE_REMOVAL_CONTINUE_FILE=continue \
            "$1" mv tree --into dst &
        for i in $(seq 1000); do [ -e ready ] && break; sleep 0.01; done
        umount tree/file
        : > continue
        wait $!
    "#;
    let command = ["sh", "-euc", script, "sh", env!("CARGO_BIN_EXE_syq")];
    let mounts = [("mounted", "tree/file")];
    let Some(output) = with_mounts(&t, &["--map-root-user"], &mounts, &command) else {
        return;
    };
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dst/tree/file")), b"mounted");
    assert_eq!(read(&t.path("tree/file")), b"under the mount");
    assert!(!t.path("tree/other").exists());
    assert!(stderr_of(&output).contains("kept 1 entry"), "{output:?}");
}

/// Only regular files are partial files. What counts is what is visible under
/// such a name, not what a mount covers.
#[cfg(target_os = "linux")]
#[test]
fn clean_partials_goes_by_what_is_mounted_over_a_name() {
    let partial = ".file.syq-tmp.abcdefgh234567ab";
    for (fifo_on_top, planned, code) in [(true, 0, 0), (false, 1, 23)] {
        let t = Tmp::new();
        fs::create_dir(t.path("tree")).unwrap();
        let (file, fifo) = if fifo_on_top {
            (format!("tree/{partial}"), "mounted".to_owned())
        } else {
            ("mounted".to_owned(), format!("tree/{partial}"))
        };
        write(&t.path(&file), b"x");
        mkfifo(&t.path(&fifo));
        let place = format!("tree/{partial}");
        let mounts = [("mounted", place.as_str())];
        let preview = ["clean-partials", "--dry-run", "-v", "tree"];
        let Some(output) = syq_with_mounts(&t, &mounts, &preview) else {
            return;
        };
        assert_output_ok(&output);
        let listed = [&output.stdout[..], &output.stderr[..]].concat();
        let listed = String::from_utf8_lossy(&listed).matches(partial).count();
        assert_eq!(listed, planned, "{output:?}");
        let output = syq_with_mounts(&t, &mounts, &["clean-partials", "tree"]).unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(t.path(&place).symlink_metadata().is_ok());
    }
}

/// Sources whose names are one for the destination find what those before
/// them left there, also if it was empty, and in no other order. The names
/// differ in case, or in the order of marks of which one becomes a letter.
#[cfg(target_os = "linux")]
#[test]
fn sources_with_one_name_find_each_other_where_case_is_ignored() {
    let t = Tmp::new();
    let script = r#"
        mkdir folded && mount -t tmpfs -o casefold tmpfs folded && chattr +F folded &&
            cd folded && : >x && [ -e X ] || { echo unsupported; exit 0; }
        fresh() {
            rm -rf ../s out; mkdir -p ../s/1 ../s/2 ../s/contents out
            [ $1 = empty ] || : >out/other
        }
        copy() { "$syq" cp -q --no-progress --copy-if "$@" --into out || echo failed; }
        for state in empty filled; do
            for other in PHOTO "$5"; do
                fresh $state; ln -s first "../s/contents/$other"
                echo 1 >../s/1/Photo; echo 2 >../s/2/photo
                [ "$other" = PHOTO ] || { rm ../s/?/*; echo 1 >"../s/1/$3"; echo 2 >"../s/2/$4"; }
                copy 'not dst.exists' --srcs-in ../s/contents ../s/1/* ../s/2/*
                readlink "out/$other"
            done
            fresh $state; echo 1 >../s/1/Photo; mkdir ../s/2/photo
            copy dst.exists ../s/1/Photo ../s/2/photo; [ -d out/Photo ] && echo directory
            fresh $state; mkdir "../s/1/$3" "../s/2/$4"
            ln -s first "../s/1/$3/link"; ln -s second "../s/2/$4/link"
            copy 'not dst.exists' "../s/1/$3" "../s/2/$4"; readlink "out/$4/link"
        done
    "#;
    let output = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
        .arg(format!("syq=$2; {script}"))
        .args(["sh", "", env!("CARGO_BIN_EXE_syq")])
        .args([
            "\u{1fb3}\u{363}",
            "\u{3b1}\u{3b9}\u{363}",
            "\u{1fbc}\u{363}",
        ])
        .current_dir(&t.0)
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .output();
    let stdout = output
        .as_ref()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    if stdout.is_empty() || stdout == "unsupported\n" {
        eprintln!("skipped: no filesystem that ignores case: {output:?}");
        return;
    }
    let expected = "first\nfirst\ndirectory\nfirst\n".repeat(2);
    assert_eq!(stdout, expected, "{output:?}");
}

/// `/proc`, like some FUSE filesystems, shows files that have contents with a size
/// of 0. A copy of one would be empty, and a move would then remove it.
#[cfg(target_os = "linux")]
#[test]
fn a_file_that_is_not_empty_as_its_size_says_fails() {
    const REFUSED: &str = "its size is shown as 0, but it has contents";
    let t = Tmp::new();
    write(&t.path("empty"), b"");
    write(&t.path("full"), b"contents");
    let sources = [
        "/proc/version",
        &t.s("empty"),
        &t.s("full"),
        "/proc/loadavg",
    ];
    let rsh = fake_rsh(&t);
    let syq = env!("CARGO_BIN_EXE_syq");
    let server = [
        "--rsh",
        rsh.to_str().unwrap(),
        "--syq-path",
        syq,
        "--no-tcp",
    ];
    for (case, before, after) in [
        ("local", &[][..], &[][..]),
        ("ranges", &["--performance-tuning", "copy-path=ranges"], &[]),
        ("limited", &["--resource-limits", "bandwidth=100M"], &[]),
        ("upload", &server, &["--to", "server"]),
        (
            "download",
            &[&server[..], &["--from", "server"]].concat(),
            &[],
        ),
        ("again", &[], &[]),
    ] {
        let into = t.path(if case == "again" { "local" } else { case });
        if case == "again" {
            // An empty copy from before is no match.
            write(&into.join("version"), b"");
        }
        let copied = Command::new(syq)
            .args(["cp", "--no-progress", "--compare", "hash"])
            .args(before)
            .args(sources)
            .args(after)
            .arg("--into")
            .arg(&into)
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .run()
            .unwrap();
        assert_eq!(copied.status.code(), Some(23), "{case}: {copied:?}");
        let errors = stderr_of(&copied);
        assert_eq!(errors.matches(REFUSED).count(), 2, "{case}: {errors}");
        assert_eq!(read(&into.join("empty")), b"", "{case}");
        assert_eq!(read(&into.join("full")), b"contents", "{case}");
        assert!(!into.join("loadavg").exists(), "{case}");
    }
    let moved = Command::new(syq)
        .args(["mv", "/proc/version", &t.s("full"), "--into", &t.s("moved")])
        .run()
        .unwrap();
    assert_eq!(moved.status.code(), Some(23), "{moved:?}");
    assert_eq!(read(&t.path("full")), b"contents");
    let streamed = Command::new(syq)
        .args(["cp", "/proc/version", "--as-fd", "1"])
        .run()
        .unwrap();
    assert!(!streamed.status.success(), "{streamed:?}");
    assert!(stderr_of(&streamed).contains(REFUSED), "{streamed:?}");
}

/// A file is replaced for its metadata alone where others share it. If the new
/// one cannot take its place, the old one has the right contents, but not what
/// the copy was asked for.
#[cfg(debug_assertions)]
#[test]
fn a_file_that_cannot_be_published_does_not_pass_for_copied() {
    let t = Tmp::new();
    for (path, mode) in [("src/file", 0o600), ("dst/file", 0o644)] {
        write(&t.path(path), &[7; 100_000]);
        timestamp(&t.path(path), 1_700_000_000, 0);
        fs::set_permissions(t.path(path), fs::Permissions::from_mode(mode)).unwrap();
    }
    fs::hard_link(t.path("dst/file"), t.path("other")).unwrap();
    let (ready, go_on) = (t.path("ready"), t.path("go-on"));
    let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--performance-tuning=copy-path=ranges,workers=1"])
        .args(["--copy-metadata=permissions", "--srcs-in", &t.s("src")])
        .args(["--into", &t.s("dst")])
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &go_on)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut copy, &ready, "the check before publication");
    let [stage] = &partial_files(&t.path("dst"))[..] else {
        panic!("the copy has no stage, or several");
    };
    fs::remove_file(stage).unwrap();
    release_confinement_barrier(&go_on);
    let output = copy.wait_with_output().unwrap();
    assert!(!output.status.success(), "{output:?}");
    let kept = fs::metadata(t.path("dst/file")).unwrap();
    assert_eq!((kept.mode() & 0o777, kept.nlink()), (0o644, 2));
}

/// A partial that an earlier copy left is resumed from, or at least does not
/// stand in the way, also for a file that has to be replaced.
#[test]
fn a_rerun_replaces_a_file_whatever_an_earlier_copy_left() {
    let data = prng(300_000, 41);
    for (mode, linked) in [(0o644, true), (0o444, false)] {
        for options in [
            &["--compare=hash", "--resource-limits=bandwidth=1G"][..],
            &["--compare=hash", "--performance-tuning=copy-path=ranges"],
            &[
                "--compare=hash",
                "--in-place=update",
                "--performance-tuning=copy-path=ranges",
            ],
        ] {
            let t = Tmp::new();
            let mut old = data.clone();
            old[7] ^= 1;
            write(&t.path("src/file"), &data);
            write(&t.path("dst/file"), &old);
            fs::set_permissions(t.path("dst/file"), fs::Permissions::from_mode(mode)).unwrap();
            if linked {
                fs::hard_link(t.path("dst/file"), t.path("other")).unwrap();
            }
            let left = t.path("dst/.file.syq-tmp.aaaaaaaaaaaaaaaa");
            write(&left, &data[..200_000]);
            fs::set_permissions(&left, fs::Permissions::from_mode(0o600)).unwrap();
            let output = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args([
                    "cp",
                    "--copy-metadata=permissions",
                    "--srcs-in",
                    &t.s("src"),
                ])
                .args(["--into", &t.s("dst")])
                .args(options)
                .run()
                .unwrap();
            assert_output_ok(&output);
            assert_eq!(read(&t.path("dst/file")), data, "{mode:o} {options:?}");
            if linked {
                assert_eq!(read(&t.path("other")), old, "{options:?}");
            }
        }
    }
}
