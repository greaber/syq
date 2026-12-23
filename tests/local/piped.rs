//! The SSH logins of a copy from or to a pipe.
use super::*;

/// Stands in for OpenSSH: logs each login and each session on one. As with
/// `ControlPersist=no`, a login ends only after its sessions. The remote
/// command runs here.
fn ssh(t: &Tmp) -> PathBuf {
    let ssh = t.path("bin/ssh");
    let script = r#"#!/bin/sh
root=ROOT
for argument; do
    [ "$argument" = -G ] && exit 255
done
master=no
while [ "$1" != -- ]; do
    case "$1" in
        ControlMaster=yes) master=yes ;;
        -S) socket=$2 ;;
    esac
    shift
done
if [ "$master" = yes ]; then
    echo login >> $root/log
    : > "$socket"
    /bin/sh -c "$3"
    while ls $root/session-* >/dev/null 2>&1; do sleep 0.02; done
elif [ -e "$socket" ]; then
    echo session >> $root/log
    : > $root/session-$$
    /bin/sh -c "$3"
    rm $root/session-$$
else
    echo login >> $root/log
    exec /bin/sh -c "$3"
fi
"#;
    executable(&ssh, script.replace("ROOT", &t.s("")).as_bytes());
    ssh
}

/// Copies `input` through a pipe over SSH, and returns the logged lines. The
/// pipe stays open until there are `lines` of them.
fn copy(t: &Tmp, input: &[u8], lines: usize, arguments: &[&str]) -> (Vec<u8>, Vec<String>) {
    let _ = fs::remove_file(t.path("log"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-tcp", "--no-progress", "--syq-path"])
        .arg(env!("CARGO_BIN_EXE_syq"))
        .arg("--rsh")
        .arg(ssh(t))
        .args(arguments)
        .env("HOME", t.path(""))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let input = input.to_vec();
    let log = t.path("log");
    let logged = log.clone();
    let writer = std::thread::spawn(move || {
        stdin.write_all(&input).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while fs::read_to_string(&logged).map_or(0, |log| log.lines().count()) < lines {
            assert!(std::time::Instant::now() < deadline, "{lines} lines");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
    let output = child.wait_with_output().unwrap();
    assert_output_ok(&output);
    writer.join().unwrap();
    let log = fs::read_to_string(log).unwrap();
    (output.stdout, log.lines().map(str::to_owned).collect())
}

#[test]
fn a_short_stream_needs_no_login_of_its_own() {
    let t = Tmp::new();
    let target = t.s("target");
    let upload = ["--src-fd", "0", "--to", "server", "--as", &target];
    let (_, log) = copy(&t, b"", 0, &upload);
    assert_eq!(read(&t.path("target")), b"");
    // It may end before it needs a worker.
    assert!(log == ["login", "session"] || log == ["login"], "{log:?}");
    for size in [5, 4 << 20] {
        let data = prng(size, 3);
        let (_, log) = copy(&t, &data, 0, &upload);
        assert_eq!(read(&t.path("target")), data);
        assert_eq!(log, ["login", "session"], "{size}");
    }
    let (data, log) = copy(&t, b"", 0, &["--from", "server", &target, "--as-fd", "1"]);
    assert_eq!(data, prng(4 << 20, 3));
    assert_eq!(log, ["login", "session", "session"]);
}

#[test]
fn a_long_stream_gets_its_other_logins() {
    let t = Tmp::new();
    let data = prng(5 << 20, 4);
    let target = t.s("target");
    let (_, mut log) = copy(
        &t,
        &data,
        9,
        &["--src-fd", "0", "--to", "server", "--as", &target],
    );
    assert_eq!(read(&t.path("target")), data);
    log.sort();
    // Two workers use the first login.
    let expected = [&["login"; 7][..], &["session"; 2]].concat();
    assert_eq!(log, expected);
}

#[test]
fn a_set_number_of_workers_starts_at_once() {
    let t = Tmp::new();
    let target = t.s("target");
    let (_, log) = copy(
        &t,
        b"data",
        4,
        &[
            "--performance-tuning",
            "workers=3",
            "--src-fd",
            "0",
            "--to",
            "server",
            "--as",
            &target,
        ],
    );
    assert_eq!(log, ["login"; 4]);
}
