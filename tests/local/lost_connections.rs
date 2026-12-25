//! Connections that are lost in the middle of a file.

use super::*;
use std::time::Duration;

const SIZE: usize = 8 << 20;
const BLOCK: usize = 64 << 10;
const TUNING: &str = "request-size=64K,comparison-block-size=64K";

/// Copy in each way at the same time. All but "relay" send to a server.
fn for_each_way(test: impl Fn(&str) + Sync) {
    let ways = [
        "windowed", "streamed", "in place", "compared", "resumed", "relay",
    ];
    std::thread::scope(|scope| {
        for way in ways {
            let test = &test;
            scope.spawn(move || test(way));
        }
    });
}

fn contents() -> Vec<u8> {
    prng(SIZE, 1509)
}

/// Copy `src/file` with one worker, whose connection is lost as the server has
/// carried out its `nth` write.
fn losing_copy(t: &Tmp, way: &str, nth: usize) -> Command {
    let rsh = fake_rsh(t);
    let path = match way {
        "streamed" | "in place" | "relay" => "streaming",
        _ => "ranges",
    };
    let relay = way == "relay";
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(["cp", "--no-progress", "--rsh", rsh.to_str().unwrap()])
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
        .args(["--tcp-ports", EPHEMERAL_TCP_PORTS])
        .arg(format!(
            "--performance-tuning=workers=1,copy-path={path},{TUNING}"
        ))
        .args(["--coordinate-at", "local"].iter().filter(|_| relay))
        .args(["--from", "source@127.0.0.1"].iter().filter(|_| relay))
        .args((way == "in place").then_some("--in-place=update"))
        .args([&t.s("src/file"), "--to", "127.0.0.1"])
        .args(["--as", &t.s("dst/file")])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"));
    write(&t.path("src/file"), &contents());
    fs::create_dir_all(t.path("dst")).unwrap();
    // Two of three blocks are there already.
    let mut old = contents();
    let blocks = old.chunks_mut(BLOCK).step_by(3);
    blocks.for_each(|block| block.fill(1));
    match way {
        "in place" => write(&t.path("dst/file"), &vec![1; SIZE + 5]),
        "compared" => {
            write(&t.path("dst/file"), &old);
            set_mtime(&t.path("dst/file"), 1);
            command.env("SYQ_TEST_BASIS_CLONE_UNSUPPORTED", "1");
        }
        "resumed" => {
            let last = (SIZE - BLOCK).to_string();
            let failed = command.env("SYQ_TEST_FAIL_ONE_WRITE_AT", last).run();
            assert!(!failed.unwrap().status.success());
            command.env_remove("SYQ_TEST_FAIL_ONE_WRITE_AT");
            let partial = &partial_files(&t.path("dst"))[0];
            assert_eq!(fs::metadata(partial).unwrap().len(), SIZE as u64);
            write(partial, &old);
        }
        _ => {}
    }
    command
        .env("SYQ_TEST_DESTINATION_WRITES", t.path("writes"))
        .env("SYQ_TEST_DROP_AFTER_REQUEST", "write")
        .env("SYQ_TEST_DROP_AFTER_N_REQUESTS", nth.to_string())
        .env("SYQ_TEST_DROP_MARKER", t.path("dropped"));
    command
}

/// What the receiver has written of the ranges it was sent or found, in bytes.
fn written(t: &Tmp) -> usize {
    let writes = fs::read_to_string(t.path("writes")).unwrap_or_default();
    let length = |line: &str| line.rsplit(' ').next().unwrap().parse::<usize>().unwrap();
    writes.lines().map(length).sum()
}

fn lost(t: &Tmp, out: &Output) {
    assert!(t.path("dropped").exists(), "{out:?}");
    let stderr = stderr_of(out);
    assert!(stderr.contains("connection dropped; reopening"), "{stderr}");
}

/// Only what the receiver had not acknowledged is sent again. It can have written
/// some of that.
#[test]
fn a_loss_costs_only_what_was_not_acknowledged() {
    for_each_way(|way| {
        let t = Tmp::new();
        // Of these, the receiver writes the matching blocks of an old file as well.
        let (blocks, sent) = match way {
            "compared" => (SIZE / BLOCK, (SIZE / BLOCK).div_ceil(3)),
            "resumed" => [(SIZE / BLOCK).div_ceil(3); 2].into(),
            _ => [SIZE / BLOCK; 2].into(),
        };
        let out = losing_copy(&t, way, sent / 2).run().unwrap();
        assert_output_ok(&out);
        lost(&t, &out);
        assert!(read(&t.path("dst/file")) == contents(), "{way}");
        let again = written(&t) - blocks * BLOCK;
        // Answers that were on their way are lost with the connection.
        assert!(again <= 16 * BLOCK, "{way}: {again}");
    });
}

/// The same for a download, whose source is lost.
#[test]
fn a_download_does_not_ask_again_for_what_it_has_written() {
    let download = |path: &str| {
        let t = Tmp::new();
        let helper = t.path("helper");
        let syq = env!("CARGO_BIN_EXE_syq");
        let noted = t.s("helpers");
        executable(
            &helper,
            format!("#!/bin/sh\necho $$ >>'{noted}'\nexec '{syq}' \"$@\"\n").as_bytes(),
        );
        write(&t.path("src/file"), &contents());
        let mut child = Command::new(syq)
            .args(["cp", "--no-progress", "--no-tcp", "--rsh"])
            .arg(fake_rsh(&t))
            .arg("--syq-path")
            .arg(&helper)
            .arg(format!("--performance-tuning=workers=1,copy-path={path}"))
            .args(["--resource-limits=bandwidth=20M", "--from", "127.0.0.1"])
            .args([&t.s("src/file"), "--as", &t.s("copy")])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("SYQ_TEST_DESTINATION_WRITES", t.path("writes"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for("half of the file", Duration::from_secs(60), || {
            assert!(child.try_wait().unwrap().is_none(), "the copy has ended");
            written(&t) >= SIZE / 2
        });
        // The first one serves the control connection.
        let helpers = fs::read_to_string(t.path("helpers")).unwrap();
        let worker = helpers.lines().nth(1).unwrap().parse().unwrap();
        unsafe { libc::kill(worker, libc::SIGKILL) };
        let out = wait_for_child_output(child, Duration::from_secs(60));
        assert_output_ok(&out);
        let stderr = stderr_of(&out);
        assert!(stderr.contains("connection dropped; reopening"), "{stderr}");
        assert!(read(&t.path("copy")) == contents(), "{path}");
        assert_eq!(written(&t), SIZE, "{path}");
    };
    std::thread::scope(|scope| {
        for path in ["ranges", "streaming"] {
            scope.spawn(move || download(path));
        }
    });
}

/// A filesystem can tell the failure of a write to a later one, and only once. If
/// the answer to that is lost, the later write is sent again, and succeeds. The
/// earlier one was acknowledged, and is not.
#[test]
fn a_write_that_failed_fails_the_file_if_its_answer_is_lost() {
    for_each_way(|way| {
        let t = Tmp::new();
        // Only every third block of an old file is sent.
        let apart = if matches!(way, "compared" | "resumed") {
            3
        } else {
            1
        };
        let mut command = losing_copy(&t, way, 4);
        let fourth = 3 * apart * BLOCK;
        command.env("SYQ_TEST_FAIL_ONE_WRITE_AT", fourth.to_string());
        let out = command.run().unwrap();
        lost(&t, &out);
        assert!(!out.status.success(), "{way}: {out:?}");
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains("check destination writes"),
            "{way}: {stderr}"
        );
        assert!(stderr.contains("No space left"), "{way}: {stderr}");
        let kept = matches!(way, "in place" | "compared");
        assert_eq!(t.path("dst/file").exists(), kept, "{way}");
        command.env_remove("SYQ_TEST_FAIL_ONE_WRITE_AT");
        assert_output_ok(&command.args(["--compare", "hash"]).run().unwrap());
        assert!(read(&t.path("dst/file")) == contents(), "{way}");
    });
}

/// FUSE and others tell it to whatever closes the file next. That can be the
/// connection that was lost.
#[cfg(target_os = "linux")]
#[test]
fn a_write_that_was_not_kept_fails_the_file_after_a_loss() {
    for_each_way(|way| {
        let t = Tmp::new();
        let mut command = losing_copy(&t, way, 4);
        let out = command
            .env("SYQ_TEST_FAIL_FIRST_CLOSE", "100")
            .run()
            .unwrap();
        lost(&t, &out);
        assert!(!out.status.success(), "{way}: {out:?}");
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains("check destination writes"),
            "{way}: {stderr}"
        );
    });
}
