//! `syq cp --to a,b,c`: one copy per target, forwarded between targets.
use super::*;

const HOSTS: [&str; 4] = ["a", "b", "c", "d"];

/// A remote shell that gives each host a home directory of its own under
/// `$FAKE_HOMES` and starts there, as ssh does, so that relative paths on
/// different hosts are different directories. It logs the caller's home
/// directory name and the host, so a test can tell which machine connected
/// to which. `$FAKE_DOWN` names a host that refuses connections.
fn per_host_rsh(t: &Tmp) -> PathBuf {
    let path = t.path("per-host-rsh");
    executable(
        &path,
        br#"#!/bin/sh
host="$1"
shift
printf '%s %s\n' "${HOME##*/}" "$host" >> "$FAKE_RSH_LOG"
if [ "$host" = "${FAKE_DOWN:-}" ]; then
    echo "ssh: connect to host $host port 22: Connection refused" >&2
    exit 255
fi
HOME="$FAKE_HOMES/$host"
PATH=/usr/bin:/bin
export HOME PATH
unset SSH_CONNECTION SYQ_TEST_PLATFORM
cd "$HOME" || exit 255
exec /bin/sh -c "$1"
"#,
    );
    for host in HOSTS {
        fs::create_dir_all(t.path(&format!("homes/{host}"))).unwrap();
    }
    fs::create_dir_all(t.path("home")).unwrap();
    path
}

fn broadcast_command(t: &Tmp, arguments: &[&str]) -> Command {
    let rsh = per_host_rsh(t);
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("cp")
        .arg(format!("--rsh={}", rsh.display()))
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "--no-tcp"])
        .args(arguments)
        .env("HOME", t.path("home"))
        .env("FAKE_HOMES", t.path("homes"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TUNING_CACHE", "")
        .env_remove("SYQ_CP_OPTIONS");
    command
}

/// A source tree with nested directories, an empty directory, a symlink and
/// files of several sizes.
fn source_tree(t: &Tmp) -> PathBuf {
    let root = t.path("src/project");
    write(&root.join("big.bin"), &prng(3 << 20, 20));
    write(&root.join("notes.txt"), b"broadcast\n");
    write(&root.join("nested/deeper/small"), &prng(4097, 21));
    fs::create_dir_all(root.join("empty")).unwrap();
    std::os::unix::fs::symlink("notes.txt", root.join("link")).unwrap();
    root
}

/// Which machine connected to which, as `CALLER HOST` lines: `home` is this
/// machine and a host name is a target's copy coordinator.
fn connections(t: &Tmp) -> Vec<String> {
    fs::read_to_string(t.path("rsh.log"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_tree_reaches_four_targets_through_a_binomial_tree() {
    let t = Tmp::new();
    let source = source_tree(&t);
    let out = broadcast_command(
        &t,
        &[
            "-C",
            &t.s("src"),
            "project",
            "--to",
            "a,b,c,d",
            "--into-new",
            "backup",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&out);
    for host in HOSTS {
        assert_same_tree(&source, &t.path(&format!("homes/{host}/backup/project")));
    }
    let stderr = stderr_of(&out);
    for line in [
        "copying to 4 targets in 3 rounds",
        "round 1: local -> a: complete",
        "round 2: local -> b: complete",
        "round 2: a -> c: complete",
        "round 3: local -> d: complete",
        "all 4 targets have a complete copy, after 3 rounds",
    ] {
        assert!(stderr.contains(line), "{line:?} missing from:\n{stderr}");
    }
    let connections = connections(&t);
    // c's copy came from a, whose coordinator reached c; this machine sent
    // c no file data.
    assert!(connections.contains(&"a c".to_owned()), "{connections:?}");
    for host in ["a", "b", "d"] {
        assert!(
            connections.contains(&format!("home {host}")),
            "{connections:?}"
        );
    }
    for line in &connections {
        let (caller, _) = line.split_once(' ').unwrap();
        assert!(matches!(caller, "home" | "a"), "{connections:?}");
    }
}

#[test]
fn a_failed_target_forwards_nothing_and_the_others_still_get_copies() {
    let t = Tmp::new();
    let source = source_tree(&t);
    let out = broadcast_command(
        &t,
        &[
            "-C",
            &t.s("src"),
            "project",
            "--to",
            "a,b,c,d",
            "--into-new",
            "backup",
        ],
    )
    .env("FAKE_DOWN", "a")
    .run()
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(!t.path("homes/a/backup").exists());
    for host in ["b", "c", "d"] {
        assert_same_tree(&source, &t.path(&format!("homes/{host}/backup/project")));
    }
    let stderr = stderr_of(&out);
    for line in [
        "[a] ",
        "round 1: local -> a: failed: exit status",
        // a sends nothing on: the next rounds come from nodes with a copy.
        "round 2: local -> b: complete",
        "round 3: local -> c: complete",
        "round 3: b -> d: complete",
        "3 of 4 targets have a complete copy; 1 failed, 0 not attempted",
        "  a: failed (round 1, from local): exit status",
        "  d: succeeded (round 3, from b)",
    ] {
        assert!(stderr.contains(line), "{line:?} missing from:\n{stderr}");
    }
    let connections = connections(&t);
    assert!(connections.contains(&"b d".to_owned()), "{connections:?}");
    assert!(
        connections.iter().all(|line| !line.starts_with("a ")),
        "{connections:?}"
    );
}

#[test]
fn a_dry_run_lists_the_copies_and_contacts_no_target() {
    let t = Tmp::new();
    source_tree(&t);
    let out = broadcast_command(
        &t,
        &[
            "--dry-run",
            "-C",
            &t.s("src"),
            "project",
            "--to",
            "a,b,c,d",
            "--into-new",
            "backup",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&out);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "round 1: local -> a\nround 2: local -> b\nround 2: a -> c\nround 3: local -> d\n"
    );
    assert!(connections(&t).is_empty(), "{:?}", connections(&t));
}

#[test]
fn several_targets_refuse_a_destination_that_could_hold_other_entries() {
    let t = Tmp::new();
    source_tree(&t);
    let out = broadcast_command(
        &t,
        &[
            "-C",
            &t.s("src"),
            "project",
            "--to",
            "a,b",
            "--into",
            "backup",
        ],
    )
    .run()
    .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("add --prune, or use --into-new"),
        "{}",
        stderr_of(&out)
    );
    assert!(connections(&t).is_empty());
}

#[test]
fn one_target_is_still_one_ordinary_copy() {
    let t = Tmp::new();
    let source = source_tree(&t);
    let out = broadcast_command(
        &t,
        &[
            "-C",
            &t.s("src"),
            "project",
            "--to",
            "b",
            "--into",
            "backup",
        ],
    )
    .run()
    .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&source, &t.path("homes/b/backup/project"));
    assert!(!stderr_of(&out).contains("round"), "{}", stderr_of(&out));
    assert!(connections(&t).iter().all(|line| line == "home b"));
}
