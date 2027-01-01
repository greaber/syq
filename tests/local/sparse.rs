use super::*;

fn sparse_data() -> Vec<u8> {
    let mut data = vec![0; 8 * 1024 * 1024 + 79];
    data[17..9001].copy_from_slice(&prng(9001 - 17, 893));
    data[4 * 1024 * 1024 + 11..4 * 1024 * 1024 + 7011].copy_from_slice(&prng(7000, 377));
    data
}

fn write_sparse_source(path: &Path, data: &[u8]) {
    use std::os::unix::fs::FileExt;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let file = fs::File::create(path).unwrap();
    file.set_len(data.len() as u64).unwrap();
    for (index, block) in data.chunks(4096).enumerate() {
        if block.iter().any(|byte| *byte != 0) {
            file.write_all_at(block, (index * 4096) as u64).unwrap();
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // Punch after writing data so APFS does not materialize delayed zero
        // allocations when the independently built source fixture is synced.
        for (index, block) in data.chunks(4096).enumerate() {
            if block.len() == 4096 && block.iter().all(|byte| *byte == 0) {
                let hole = libc::fpunchhole_t {
                    fp_flags: 0,
                    reserved: 0,
                    fp_offset: (index * 4096) as _,
                    fp_length: 4096,
                };
                assert_eq!(
                    unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &hole) },
                    0
                );
            }
        }
    }
    assert_sparse_copy(path, data);
}

fn assert_sparse_copy(path: &Path, expected: &[u8]) {
    // Filesystems can defer allocation accounting until dirty data is committed.
    fs::File::open(path).unwrap().sync_all().unwrap();
    let metadata = fs::metadata(path).unwrap();
    assert_eq!(metadata.len(), expected.len() as u64);
    assert!(
        metadata.blocks() * 512 < metadata.len() / 4,
        "{}: {} allocated bytes for {} logical bytes",
        path.display(),
        metadata.blocks() * 512,
        metadata.len()
    );
    assert_eq!(read(path), expected);
}

#[test]
fn descriptor_ranges_keep_sparse_files_and_only_replace_after_success() {
    use std::time::Duration;
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let mut data = sparse_data();
    data[65532..65540].fill(42);
    let input = t.path("input");
    write(&input, &data);
    fs::set_permissions(&input, fs::Permissions::from_mode(0o640)).unwrap();
    let modified = std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    File::open(&input).unwrap().set_modified(modified).unwrap();
    let cp = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .env("HOME", &t.0)
            .env("FAKE_REMOTE_HOME", &t.0)
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .args(["cp", "--no-tcp", "--rsh"])
            .arg(&rsh)
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")])
            .args([
                "--performance-tuning=workers=3,request-size=64K",
                "--integrity-checking=transfer=sha256",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    };
    for remote in [false, true] {
        let target = t.path(if remote { "remote" } else { "local" });
        write(&target, b"old");
        let old = File::open(&target).unwrap();
        let save = |policy: &str| {
            let mut command = cp();
            command.args([
                "--src-fd=0",
                "--sparse",
                "--copy-metadata=permissions,mtime",
                policy,
            ]);
            if remote {
                command.args(["--to", "server"]);
            }
            command
                .arg("--as")
                .arg(&target)
                .stdin(File::open(&input).unwrap())
                .start()
                .unwrap()
                .wait_with_output()
                .unwrap()
        };
        assert!(!save("--if-exists=error-if-different").status.success());
        assert_eq!(read(&target), b"old");
        assert_output_ok(&save("--if-exists=update"));
        let m = fs::metadata(&target).unwrap();
        assert_ne!(m.ino(), old.metadata().unwrap().ino());
        assert_eq!(m.mode() & 0o777, 0o640);
        assert_eq!(m.modified().unwrap(), modified);
        assert_sparse_copy(&target, &data);

        // The comparison reads the whole stage. A metadata change to a
        // multiply linked file then requires publishing that same stage.
        let alias = target.with_extension("alias");
        fs::hard_link(&target, &alias).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        assert_output_ok(&save("--if-exists=error-if-different"));
        assert_ne!(fs::metadata(&target).unwrap().ino(), m.ino());
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o640);
        assert_eq!(fs::metadata(&alias).unwrap().mode() & 0o777, 0o600);
        assert_sparse_copy(&target, &data);

        let accessed = std::time::UNIX_EPOCH + Duration::from_secs(900_000_000);
        File::open(&target)
            .unwrap()
            .set_times(fs::FileTimes::new().set_accessed(accessed))
            .unwrap();
        let mut command = cp();
        if remote {
            command.args(["--from", "server"]);
        }
        let output = command
            .arg("--open-noatime")
            .arg(&target)
            .arg("--as-fd=1")
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(output.stdout == data);
        if cfg!(target_os = "linux") {
            assert_eq!(fs::metadata(&target).unwrap().accessed().unwrap(), accessed);
        } else {
            assert!(stderr_of(&output).contains("--open-noatime unavailable"));
        }
    }
}

#[test]
fn sparse_small_batches_local_copies_and_ranges_preserve_contents_and_hardlinks() {
    let t = Tmp::new();
    let data = sparse_data();
    write_sparse_source(&t.path("src/large"), &data);
    write(&t.path("src/empty"), b"");
    write(&t.path("src/zeros"), &[0; 37]);
    write(&t.path("src/small"), &data[..65539]);
    fs::hard_link(t.path("src/large"), t.path("src/alias")).unwrap();
    for (index, tuning) in ["copy-path=auto", "copy-path=ranges"].iter().enumerate() {
        let destination = format!("dst-{index}");
        run_ok(&[
            "-aHS",
            "--checksum",
            &format!("--performance-tuning={tuning}"),
            &t.s("src/"),
            &t.s(&destination),
        ]);
        assert_sparse_copy(&t.path(&format!("{destination}/large")), &data);
        assert_eq!(read(&t.path(&format!("{destination}/zeros"))), vec![0; 37]);
        assert_eq!(read(&t.path(&format!("{destination}/empty"))), b"");
        assert_eq!(
            read(&t.path(&format!("{destination}/small"))),
            data[..65539]
        );
        assert_eq!(
            fs::metadata(t.path(&format!("{destination}/large")))
                .unwrap()
                .ino(),
            fs::metadata(t.path(&format!("{destination}/alias")))
                .unwrap()
                .ino()
        );
        // An unchanged checksum rerun keeps content, allocation and identity.
        let before = fs::metadata(t.path(&format!("{destination}/large"))).unwrap();
        run_ok(&["-aHSc", &t.s("src/"), &t.s(&destination)]);
        let after = fs::metadata(t.path(&format!("{destination}/large"))).unwrap();
        assert_eq!(before.ino(), after.ino());
        assert_sparse_copy(&t.path(&format!("{destination}/large")), &data);
    }
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--sparse", &t.s("src/large"), "--as", &t.s("native")])
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_sparse_copy(&t.path("native"), &data);
}

#[test]
fn growing_in_place_ranges_preserve_data_and_end_in_a_hole() {
    let t = Tmp::new();
    let mut data = sparse_data();
    // Leave room for filesystems that allocate a whole record for each
    // nonzero block, including ZFS with a 256 KiB record size.
    data.resize(24 << 20, 0);
    // Alternate ranges that end in a hole with ranges full of data.
    // Punching at EOF on ZFS can truncate a concurrent worker's write.
    for pair in data[..3 << 20].chunks_exact_mut(512 << 10) {
        pair[..64 << 10].fill(7);
        pair[256 << 10..].fill(9);
    }
    write(&t.path("src"), &data);
    write(&t.path("dst"), &[1; 8192]);
    let inode = fs::metadata(t.path("dst")).unwrap().ino();
    run_ok(&[
        "-aS",
        "--inplace",
        "--performance-tuning=workers=4,copy-path=ranges,request-size=256K,split-min-size=256K",
        &t.s("src"),
        &t.s("dst"),
    ]);
    assert_eq!(fs::metadata(t.path("dst")).unwrap().ino(), inode);
    assert_sparse_copy(&t.path("dst"), &data);
}

#[test]
#[cfg(target_os = "macos")]
fn sparse_growth_keeps_holes_across_requests() {
    let t = Tmp::new();
    let end = 2 << 20;
    let mut data = vec![0; end + 4];
    data[..4096].fill(1);
    data[end..].copy_from_slice(b"tail");
    write(&t.path("src"), &data);
    for (workers, size) in [(1, "1M"), (4, "256K")] {
        write(&t.path("dst"), &[2; 4096]);
        let inode = fs::metadata(t.path("dst")).unwrap().ino();
        run_ok(&[
            "-aS",
            "--inplace",
            &format!("--performance-tuning=workers={workers},copy-path=ranges,request-size={size},split-min-size=256K"),
            &t.s("src"),
            &t.s("dst"),
        ]);
        assert_eq!(fs::metadata(t.path("dst")).unwrap().ino(), inode);
        assert_sparse_copy(&t.path("dst"), &data);
    }
}

#[test]
fn sparse_updates_and_inplace_clear_old_nonzero_data() {
    let t = Tmp::new();
    let data = sparse_data();
    write(&t.path("src"), &data);
    for (inplace, block) in [(false, "64K"), (true, "1M"), (true, "64K")] {
        write(&t.path("dst"), &prng(data.len() + 777, 29));
        // Exercise holes in committed allocated data, not filesystem-specific
        // accounting for still-dirty records from fixture creation.
        fs::File::open(t.path("dst")).unwrap().sync_all().unwrap();
        let old_inode = fs::metadata(t.path("dst")).unwrap().ino();
        let block_option = format!("--block-size={block}");
        let mut args = vec![
            "-aSc",
            &block_option,
            "--performance-tuning=copy-path=ranges",
        ];
        if inplace {
            args.push("--inplace");
        }
        let source = t.s("src");
        let destination = t.s("dst");
        args.extend([source.as_str(), destination.as_str()]);
        run_ok(&args);
        // Hole punching preserves contents regardless of the filesystem's
        // record size, sharing and allocation accounting. Assert allocated
        // space for fresh outputs, where zero ranges were never written.
        // `--inplace` updates the file of the receiving account's where it
        // is.
        if inplace {
            assert_eq!(read(&t.path("dst")), data);
            assert_eq!(fs::metadata(t.path("dst")).unwrap().ino(), old_inode);
        } else {
            assert_sparse_copy(&t.path("dst"), &data);
        }
    }
}

/// Same-host in-place copies and small in-place puts write a new file at
/// its name, and write over an existing one before cutting it to length:
/// zeros over its old bytes must clear them rather than be skipped.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn sparse_inplace_local_copies_and_small_puts_hold_the_source() {
    let large = sparse_data();
    let mut small = vec![0; 48 << 10];
    small[100..4000].copy_from_slice(&prng(3900, 31));
    small[40 << 10..(40 << 10) + 900].copy_from_slice(&prng(900, 32));
    // The kernel clone where the filesystem has one, and the userspace copy.
    for refuse_kernel_copy in [false, true] {
        for old_extra in [Some(777), Some(0), None] {
            let t = Tmp::new();
            write_sparse_source(&t.path("src/large"), &large);
            write(&t.path("src/small"), &small);
            for name in ["large", "small"] {
                set_mtime(&t.path(&format!("src/{name}")), 1_700_000_000);
            }
            fs::create_dir_all(t.path("dst")).unwrap();
            if let Some(old_extra) = old_extra {
                write(&t.path("dst/large"), &prng(large.len() + old_extra, 33));
                write(&t.path("dst/small"), &prng(small.len() + old_extra, 34));
                for name in ["large", "small"] {
                    fs::File::open(t.path(&format!("dst/{name}")))
                        .unwrap()
                        .sync_all()
                        .unwrap();
                }
            }
            let inodes = ["large", "small"].map(|name| {
                fs::metadata(t.path(&format!("dst/{name}")))
                    .ok()
                    .map(|metadata| metadata.ino())
            });
            let out = compat_command()
                .args([
                    "-aS",
                    "--inplace",
                    "--no-progress",
                    &t.s("src/"),
                    &t.s("dst/"),
                ])
                .envs(refuse_kernel_copy.then_some(("SYQ_TEST_COPY_LOCAL_EXDEV", "1")))
                .run()
                .unwrap();
            assert_output_ok(&out);
            assert!(read(&t.path("dst/large")) == large);
            assert!(read(&t.path("dst/small")) == small);
            for (name, inode) in ["large", "small"].into_iter().zip(inodes) {
                let now = fs::metadata(t.path(&format!("dst/{name}"))).unwrap().ino();
                assert_eq!(Some(now) == inode, inode.is_some(), "{name}");
            }
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn sparse_capacity_estimates_are_advisory_and_report_unknown_allocation() {
    let t = Tmp::new();
    let data = sparse_data();
    write_sparse_source(&t.path("src/file"), &data);
    let out = compat_command()
        .args(["-aSn", &t.s("src/"), &t.s("dst")])
        .env("SYQ_TEST_AVAILABLE_BYTES", "1")
        .env("SYQ_TEST_AVAILABLE_INODES", "100")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("sparse allocation size unknown"));
    assert!(!t.path("dst").exists());
    let out = compat_command()
        .args(["-aS", &t.s("src/"), &t.s("dst")])
        .env("SYQ_TEST_AVAILABLE_BYTES", "1")
        .env("SYQ_TEST_AVAILABLE_INODES", "0")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_sparse_copy(&t.path("dst/file"), &data);
    fs::remove_dir_all(t.path("dst")).unwrap();
    let out = compat_command()
        .args(["-aS", &t.s("src/"), &t.s("dst")])
        .env("SYQ_TEST_AVAILABLE_BYTES", "1")
        .env("SYQ_TEST_AVAILABLE_INODES", "100")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_sparse_copy(&t.path("dst/file"), &data);
}

#[cfg(debug_assertions)]
#[test]
fn sparse_interrupted_small_copy_and_lost_finalize_reply_recover() {
    let t = Tmp::new();
    let data = sparse_data();
    write(&t.path("small"), &data[..16384]);
    let args = ["-aS", &t.s("small"), &t.s("small-dst")];
    let out = compat_command()
        .args(args)
        .env("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME", "small-dst")
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(!t.path("small-dst").exists());
    let small_partials = partial_files(&t.0);
    assert!(!small_partials.is_empty());
    run_ok(&args);
    assert_eq!(read(&t.path("small-dst")), data[..16384]);
    assert_eq!(partial_files(&t.0), small_partials);

    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    write(&t.path("source"), &data);
    let remote = format!("fake:{}", t.s("remote"));
    let marker = t.path("drop-once");
    let out = remote_syq_command(
        &t,
        &rsh,
        &[
            "-aS",
            "--syq-no-bootstrap",
            "--block-size=64K",
            &t.s("source"),
            &remote,
        ],
    )
    .env("SYQ_TEST_DROP_AFTER_REQUEST", "finalize")
    .env("SYQ_TEST_DROP_MARKER", &marker)
    .run()
    .unwrap();
    assert_output_ok(&out);
    assert!(marker.exists());
    assert_sparse_copy(&t.path("remote"), &data);
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn sparse_local_buffered_failure_resumes_from_partial_with_changed_source() {
    let t = Tmp::new();
    let mut data = sparse_data();
    write(&t.path("src/file"), &data);
    write(&t.path("dst/file"), b"old destination");
    let out = compat_command()
        .args(["-aS", &t.s("src/"), &t.s("dst/")])
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "local")
        .env("SYQ_TEST_FAIL_COPY_LOCAL_AFTER_WRITE", "1")
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(read(&t.path("dst/file")), b"old destination");
    let partials = partial_files(&t.path("dst"));
    assert!(!partials.is_empty());
    data[..65536].fill(0);
    data[2 * 1024 * 1024..2 * 1024 * 1024 + 43].fill(93);
    write(&t.path("src/file"), &data);
    run_ok(&[
        "-aSc",
        "--performance-tuning=copy-path=ranges",
        "--block-size=64K",
        &t.s("src/"),
        &t.s("dst/"),
    ]);
    assert_sparse_copy(&t.path("dst/file"), &data);
    for partial in &partials {
        assert_earlier_partial_removed_where_possible(partial);
    }
}

fn write_sparse_extents(path: &Path, total_len: u64, extents: &[(u64, &[u8])]) -> Vec<u8> {
    use std::os::unix::fs::FileExt;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let file = fs::File::create(path).unwrap();
    file.set_len(total_len).unwrap();
    let mut expected = vec![0u8; total_len as usize];
    for &(off, bytes) in extents {
        file.write_all_at(bytes, off).unwrap();
        expected[off as usize..off as usize + bytes.len()].copy_from_slice(bytes);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let block = 4096u64;
        let mut sorted: Vec<(u64, u64)> = extents
            .iter()
            .map(|&(off, bytes)| {
                let start = off - (off % block);
                let end = (off + bytes.len() as u64)
                    .next_multiple_of(block)
                    .min(total_len);
                (start, end)
            })
            .collect();
        sorted.sort_unstable();
        let mut cursor = 0u64;
        for (start, end) in sorted {
            if start > cursor {
                let hole = libc::fpunchhole_t {
                    fp_flags: 0,
                    reserved: 0,
                    fp_offset: cursor as _,
                    fp_length: (start - cursor) as _,
                };
                assert_eq!(
                    unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &hole) },
                    0
                );
            }
            cursor = cursor.max(end);
        }
        let aligned_end = total_len - (total_len % block);
        if aligned_end > cursor {
            let hole = libc::fpunchhole_t {
                fp_flags: 0,
                reserved: 0,
                fp_offset: cursor as _,
                fp_length: (aligned_end - cursor) as _,
            };
            assert_eq!(
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &hole) },
                0
            );
        }
    }
    assert_sparse_copy(path, &expected);
    expected
}

/// A remote shell that keeps what it passes on in `$WIRE_COUNT_DIR`. Like ssh, it ends
/// with the command. A pipeline would not, and the copy would wait for it forever.
pub(super) fn counting_rsh(t: &Tmp) -> PathBuf {
    let path = t.path("counting-rsh");
    executable(
        &path,
        br#"#!/usr/bin/env python3
import os, subprocess, sys, threading
env = dict(os.environ, HOME=os.environ["FAKE_REMOTE_HOME"])
env["PATH"] = os.environ.get("FAKE_REMOTE_BIN", "") + ":/usr/bin:/bin"
for name in "SYQ_TEST_PLATFORM", "SYQ_TEST_CONFINED_SOCKET_NODES", "SSH_CONNECTION":
    env.pop(name, None)
wires = {name: open(f"{env['WIRE_COUNT_DIR']}/{name}-{os.getpid()}", "wb")
         for name in ("in", "out")}
command = subprocess.Popen(["/bin/sh", "-c", sys.argv[2]], env=env,
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def relay(name, source, sink):
    try:
        while data := source.read1(1 << 16):
            for to in wires[name], sink:
                to.write(data)
                to.flush()
        sink.close()
    except Exception as error:
        if name == "in" and isinstance(error, BrokenPipeError):
            return  # The command has ended first.
        # One direction alone would leave the other end waiting.
        try:
            print("counting-rsh:", name, error, file=sys.stderr, flush=True)
        finally:
            command.kill()
            os._exit(1)
threading.Thread(target=relay, args=("in", sys.stdin.buffer, command.stdin), daemon=True).start()
relay("out", command.stdout, sys.stdout.buffer)
os._exit(command.wait() & 255)
"#,
    );
    path
}

pub(super) fn total_wire_bytes(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
}

#[test]
fn sparse_wire_transport_avoids_shipping_holes_and_preserves_integrity() {
    let t = Tmp::new();
    t.expose_remote_syq();
    let total_len = 32u64 << 20;
    let ext0 = prng(64 << 10, 901);
    let ext1 = prng(64 << 10, 902);
    let ext2 = prng(64 << 10, 903);
    let expected = write_sparse_extents(
        &t.path("src/sparse.bin"),
        total_len,
        &[(0, &ext0), ((16 << 20) + 4096, &ext1), (31 << 20, &ext2)],
    );
    let rsh = counting_rsh(&t);
    let scanned = holes_are_relied_on(&t.0);

    // Uncompressed SSH push & pull for both streaming and pipelined ranges
    // must ship only the 192 KiB of allocated data plus compact framing.
    for (label, pull, tuning, integrity) in [
        (
            "push-streaming-sha256",
            false,
            "copy-path=streaming",
            "transfer=sha256",
        ),
        (
            "pull-streaming-off",
            true,
            "copy-path=streaming",
            "transfer=off",
        ),
        (
            "push-ranges-blake3",
            false,
            "copy-path=ranges",
            "transfer=blake3",
        ),
        (
            "pull-ranges-xxh3",
            true,
            "copy-path=ranges",
            "transfer=xxh3-128",
        ),
    ] {
        let count_dir = t.path(&format!("wire-{label}"));
        fs::create_dir_all(&count_dir).unwrap();
        let dst = t.path(&format!("dst-{label}"));
        let src_arg = if pull {
            format!("fake:{}", t.s("src/sparse.bin"))
        } else {
            t.s("src/sparse.bin")
        };
        let dst_arg = if pull {
            dst.to_string_lossy().into_owned()
        } else {
            format!("fake:{}", dst.to_string_lossy())
        };
        let out = remote_syq_command(
            &t,
            &rsh,
            &[
                "-aS",
                "--no-compress",
                "--syq-no-bootstrap",
                "--block-size=2M",
                &format!("--performance-tuning={tuning}"),
                &format!("--integrity-checking={integrity}"),
                &src_arg,
                &dst_arg,
            ],
        )
        .env("WIRE_COUNT_DIR", &count_dir)
        .run()
        .unwrap();
        assert_output_ok(&out);
        assert_sparse_copy(&dst, &expected);
        let wire = total_wire_bytes(&count_dir);
        assert!(
            wire < (512 << 10) || !scanned,
            "{label}: sent {wire} uncompressed wire bytes for {total_len}-byte sparse file (expected < 512 KiB)"
        );
    }

    // Re-running with --checksum hashes logical zeros identically and keeps inode.
    let kept = t.path("dst-push-streaming-sha256");
    let before_ino = fs::metadata(&kept).unwrap().ino();
    let check_dir = t.path("wire-checksum");
    fs::create_dir_all(&check_dir).unwrap();
    let out = remote_syq_command(
        &t,
        &rsh,
        &[
            "-aSc",
            "--no-compress",
            "--syq-no-bootstrap",
            &t.s("src/sparse.bin"),
            &format!("fake:{}", kept.to_string_lossy()),
        ],
    )
    .env("WIRE_COUNT_DIR", &check_dir)
    .run()
    .unwrap();
    assert_output_ok(&out);
    assert_eq!(fs::metadata(&kept).unwrap().ino(), before_ino);

    // Loopback TCP (both unencrypted zero-copy RecordWriter and encrypted).
    let plain_rsh = fake_rsh(&t);
    for (label, plain_tcp, pull) in [
        ("tcp-plain-push", true, false),
        ("tcp-plain-pull", true, true),
        ("tcp-enc-pull", false, true),
    ] {
        let dst = t.path(&format!("dst-{label}"));
        let src_arg = if pull {
            format!("127.0.0.1:{}", t.s("src/sparse.bin"))
        } else {
            t.s("src/sparse.bin")
        };
        let dst_arg = if pull {
            dst.to_string_lossy().into_owned()
        } else {
            format!("127.0.0.1:{}", dst.to_string_lossy())
        };
        let mut cmd = compat_command();
        cmd.args([
            "-aS",
            "--no-compress",
            "--no-progress",
            "-e",
            plain_rsh.to_str().unwrap(),
            "--syq-no-bootstrap",
            "--syq-tcp-ports",
            EPHEMERAL_TCP_PORTS,
            "--performance-tuning=workers=1,copy-path=streaming",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("SYQ_TEST_REQUIRE_TCP", "1");
        if plain_tcp {
            cmd.arg("--syq-no-tcp-encryption");
        }
        let out = cmd.args([&src_arg, &dst_arg]).run().unwrap();
        assert_output_ok(&out);
        assert_sparse_copy(&dst, &expected);
    }

    // Native expected_hash validates full logical zero bytes at Finalize.
    let digest = blake3::hash(&expected).to_hex().to_string();
    let ok_map = super::hashing::expected_mapping(
        &t,
        "sparse.bin",
        "dst-expected-ok",
        Some(&format!("blake3:{digest}")),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--sparse",
            "--no-compress",
            "--no-progress",
            "--performance-tuning=copy-path=ranges",
            "--mapping",
            &ok_map,
            "-C",
            &t.s("src"),
            "--into",
            &t.s(""),
        ])
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_sparse_copy(&t.path("dst-expected-ok"), &expected);

    let bad_digest = format!(
        "{}{}",
        if digest.starts_with('0') { '1' } else { '0' },
        &digest[1..]
    );
    let bad_map = super::hashing::expected_mapping(
        &t,
        "sparse.bin",
        "dst-expected-bad",
        Some(&format!("blake3:{bad_digest}")),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--sparse",
            "--no-compress",
            "--no-progress",
            "--performance-tuning=copy-path=ranges",
            "--mapping",
            &bad_map,
            "-C",
            &t.s("src"),
            "--into",
            &t.s(""),
        ])
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(!t.path("dst-expected-bad").exists());
}

#[test]
fn sparse_wire_holes_follow_destination_allocation_mode_without_fallocate() {
    let t = Tmp::new();
    let len = 64 << 20;
    let data = write_sparse_extents(
        &t.path("src"),
        len,
        &[(4096, b"start"), (len - 4096, b"end")],
    );
    // Transparent compression can store even explicit zero writes as holes.
    let control = t.path("dense-control");
    fs::write(&control, &data).unwrap();
    let control = fs::File::open(control).unwrap();
    control.sync_all().unwrap();
    let dense_writes_allocate = control.metadata().unwrap().blocks() * 512 >= len;
    for path in ["ranges", "streaming"] {
        for sparse in [false, true] {
            let destination = t.s(&format!("dest-{path}-{sparse}"));
            let mut command = compat_command();
            command
                .args([
                    "-a",
                    "--block-size=2M",
                    &format!("--performance-tuning=copy-path={path}"),
                ])
                .env("SYQ_TEST_FALLOCATE_ERRNO", "unsupported");
            if sparse {
                command.arg("--sparse");
            }
            let out = command.args([&t.s("src"), &destination]).run().unwrap();
            assert_output_ok(&out);
            let dst = Path::new(&destination);
            if sparse {
                assert_sparse_copy(dst, &data);
            } else {
                let file = fs::File::open(dst).unwrap();
                file.sync_all().unwrap();
                let allocated = file.metadata().unwrap().blocks() * 512;
                if dense_writes_allocate {
                    assert!(
                        allocated >= len,
                        "{path}: {allocated} allocated for {len} bytes"
                    );
                }
                assert!(read(dst) == data);
            }
        }
    }
}

#[test]
fn sparse_in_place_update_overwrites_nonzero_data_over_wire() {
    let t = Tmp::new();
    let total_len = 16u64 << 20;
    let ext0 = prng(64 << 10, 911);
    let ext1 = prng(64 << 10, 912);
    let expected = write_sparse_extents(
        &t.path("src/file"),
        total_len,
        &[(0, &ext0), ((8 << 20) + 17, &ext1)],
    );
    let ssh = fake_ssh(&t);
    for (sparse_flag, strategy) in [
        (true, "whole-file"),
        (false, "whole-file"),
        (true, "locality"),
        (false, "locality"),
    ] {
        let dst = t.path("dst/file");
        // A new one each time: XFS can reserve blocks beyond the end of a file that
        // is written again and again, and `st_blocks` counts them.
        let _ = fs::remove_file(&dst);
        write(&dst, &vec![0x5au8; total_len as usize]);
        fs::File::open(&dst).unwrap().sync_all().unwrap();
        let before_ino = fs::metadata(&dst).unwrap().ino();

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_syq"));
        cmd.args([
            "cp",
            "--in-place=update",
            "--no-compress",
            "--no-progress",
            "--no-tcp",
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
            "--transfer-strategy",
            strategy,
            "--performance-tuning=workers=1,copy-path=streaming",
            "--srcs-in",
            &t.s("src"),
            "--to",
            "fake.example",
            "--into",
            &t.s("dst"),
        ])
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
        );
        if sparse_flag {
            cmd.arg("--sparse");
        }
        let out = cmd.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(
            fs::metadata(&dst).unwrap().ino(),
            before_ino,
            "sparse={sparse_flag} strategy={strategy}"
        );
        if sparse_flag {
            assert_sparse_copy(&dst, &expected);
        } else {
            assert!(
                read(&dst) == expected,
                "old non-zero bytes remained for sparse={sparse_flag} strategy={strategy}"
            );
        }
    }
}

/// Whether a copy on one machine relies on this filesystem for the holes of a file: ext4
/// with extents, XFS and btrfs.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn tells_holes(dir: &Path) -> bool {
    [0xef53, 0x5846_5342, 0x9123_683e].contains(&file_system_magic(dir)) && holes_are_relied_on(dir)
}

/// Whether syq reserves room there. On compressed btrfs that would end compression, so
/// a copy without `--sparse` reads and writes everything, or the kernel clones it.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn reserves_room(dir: &Path) -> bool {
    let probe = dir.join("probe-compression");
    let file = File::create(&probe).unwrap();
    fs::remove_file(probe).unwrap();
    !syq_rooted::fs_traits::uses_btrfs_compression(&file)
}

/// How many bytes of holes a copy went past (`SYQ_TEST_COPY_LOCAL_HOLES`).
#[cfg(all(debug_assertions, target_os = "linux"))]
fn holes_passed(events: &Path) -> u64 {
    let events = fs::read_to_string(events).unwrap_or_default();
    let holes = events.lines().map(|line| {
        let (at, end) = line.split_once(' ').unwrap();
        end.parse::<u64>().unwrap() - at.parse::<u64>().unwrap()
    });
    holes.sum()
}

/// A copy on one machine reads and writes only the data of a file with holes. These stay
/// holes, except that `syq rsync` without `-S` leaves a file with room for them. Only
/// `--sparse` makes holes of the zeros in the data.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn local_copies_skip_the_holes_of_their_source() {
    const MIB: u64 = 1 << 20;
    let t = Tmp::new();
    // Holes at the start, in the middle, across the 64 MiB that are looked at
    // together, and at the end, which is not at the end of a block.
    let total = 150 * MIB + 77;
    let extents: [(u64, Vec<u8>); 4] = [
        (3 * MIB + 5, prng(70_000, 1)),
        (
            9 * MIB,
            [prng(4096, 2), vec![0; 1 << 20], prng(9000, 3)].concat(),
        ),
        (63 * MIB, prng(2 << 20, 4)),
        (140 * MIB + 4095, prng(2, 5)),
    ];
    let slices: Vec<_> = extents.iter().map(|(at, data)| (*at, &data[..])).collect();
    let expected = write_sparse_extents(&t.path("src"), total, &slices);
    let zfs = file_system_magic(&t.0) == 0x2fc1_2fc1;
    let reserves = reserves_room(&t.0);
    let mut runs = 0;
    for (command, sparse) in [("rsync", false), ("cp", false), ("cp", true)] {
        let keeps = command == "cp" && tells_holes(&t.0) || sparse;
        for refuse_kernel_copy in [false, true] {
            for old in [None, Some(MIB as usize + 100), Some(total as usize + 5000)] {
                runs += 1;
                let name = format!("{command} {sparse} {refuse_kernel_copy} {old:?}");
                let (destination, events) = (t.path("dst"), t.path(&format!("events{runs}")));
                let _ = fs::remove_file(&destination);
                if let Some(old) = old {
                    write(&destination, &prng(old, 6));
                }
                let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"));
                copy.args([command, "--no-progress", &t.s("src")])
                    // A clone has the holes anyway.
                    .env("SYQ_TEST_LOCAL_READ_AHEAD", "1")
                    .env("SYQ_TEST_COPY_LOCAL_HOLES", &events);
                match command {
                    "cp" => copy.args(["--as", &t.s("dst")]),
                    _ => copy.arg(t.s("dst")),
                };
                if old.is_some() {
                    copy.arg(match command {
                        "cp" => "--in-place=update",
                        _ => "--inplace",
                    });
                }
                if sparse {
                    copy.arg("--sparse");
                }
                if refuse_kernel_copy {
                    copy.env("SYQ_TEST_COPY_LOCAL_EXDEV", "1");
                }
                let out = copy.run().unwrap();
                assert_output_ok(&out);
                assert!(read(&destination) == expected, "{name}");
                fs::File::open(&destination).unwrap().sync_all().unwrap();
                let allocated = fs::metadata(&destination).unwrap().blocks() * 512;
                if !zfs && (sparse || reserves) {
                    assert_eq!(allocated < 8 * MIB, keeps, "{name}: {allocated} bytes");
                    // XFS clones what the kernel copies at the start, a hole here.
                    let room = keeps || allocated >= total - MIB;
                    assert!(room, "{name}: {allocated} bytes");
                    let zeros = sparse || !reserves || allocated > 3 * MIB;
                    assert!(zeros, "{name}: {allocated} bytes");
                }
                // Without `--sparse`, files that the kernel does not copy go in ranges.
                if tells_holes(&t.0) && (sparse || reserves && !refuse_kernel_copy) {
                    let passed = holes_passed(&events);
                    assert!(passed > 140 * MIB, "{name}: {passed} bytes");
                }
            }
        }
    }
}

/// Check that a copy is right and has the holes of its source. Returns whether the `zeros`
/// that are data take up space, or `None` if the filesystem does not let one see that.
#[cfg(debug_assertions)]
fn assert_holes_kept(t: &Tmp, path: &str, expected: &[u8], zeros: u64) -> Option<bool> {
    let file = fs::File::open(t.path(path)).unwrap();
    file.sync_all().unwrap();
    assert!(read(&t.path(path)) == expected, "{path}");
    let taken = file.metadata().unwrap().blocks() * 512;
    #[cfg(target_os = "linux")]
    let (told, compressed) = (tells_holes(&t.0), !reserves_room(&t.0));
    #[cfg(target_os = "macos")]
    let (told, compressed) = (true, false);
    let few = taken < zeros + (1 << 20);
    assert!(few || !told, "{path} takes up {taken} bytes");
    (told && !compressed).then_some(taken >= zeros)
}

/// The holes of a file that is too large for a patch (64 MiB) also stay holes on the way
/// to and from another machine, unless `syq rsync` fills them.
#[cfg(debug_assertions)]
#[test]
fn holes_stay_holes_between_machines() {
    const MIB: u64 = 1 << 20;
    let t = Tmp::new();
    let zeros = 2 * MIB;
    let data = [prng(9000, 31), vec![0; zeros as usize], prng(9000, 32)].concat();
    let image = |path: &str, seed| {
        write_sparse_extents(
            &t.path(path),
            70 * MIB + 77,
            &[(5 * MIB + 5, &data), (60 * MIB, &prng(10, seed))],
        )
    };
    let run = |command: &str, args: &[&str]| {
        let arguments = [&[command, "--no-progress"], args].concat();
        let out = super::mv::remote_verb(&t, &arguments).run().unwrap();
        assert_output_ok(&out);
    };
    let up = [
        "--srcs-in",
        &t.s("src"),
        "--to",
        "fake",
        "--into",
        &t.s("dst"),
    ];
    let down = [
        "--from",
        "fake",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
    ];
    for (command, options, has_old) in [
        ("cp", &up[..], false),
        ("cp", &down[..], false),
        ("cp", &[&up[..], &["--in-place=update"]].concat(), true),
        ("cp", &[&down[..], &["--in-place=new"]].concat(), false),
        (
            "cp",
            &[&up[..], &["--transfer-strategy=whole-file"]].concat(),
            true,
        ),
        ("mv", &up[..], false),
    ] {
        let expected = image("src/image", 33);
        let _ = fs::remove_dir_all(t.path("dst"));
        if has_old {
            write(&t.path("dst/image"), &prng(80 * MIB as usize, 35));
        }
        run(command, options);
        // APFS fills holes when a file that is written in place grows.
        if cfg!(target_os = "macos") && options.last().is_some_and(|o| o.contains("in-place")) {
            assert!(read(&t.path("dst/image")) == expected);
            continue;
        }
        let kept = assert_holes_kept(&t, "dst/image", &expected, zeros);
        assert_ne!(kept, Some(false), "only `--sparse` makes holes of zeros");
    }
    // A newer version of the source, of which most is at the destination already. There,
    // zeros in the blocks that are reused can become holes.
    let expected = image("src/image", 37);
    run("cp", &up);
    assert_holes_kept(&t, "dst/image", &expected, zeros);
    // The same if the matching blocks are known first and are copied into a new file.
    let expected = image("src/image", 38);
    let arguments = [&["cp", "--no-progress"], &up[..], &["--compare", "hash"]].concat();
    let out = super::mv::remote_verb(&t, &arguments)
        .env("SYQ_TEST_BASIS_CLONE_UNSUPPORTED", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_holes_kept(&t, "dst/image", &expected, zeros);

    t.expose_remote_syq();
    let (from, to) = (t.s("src/image"), t.path("filled"));
    let remote = format!("fake:{}", to.display());
    let arguments = ["-a", "--syq-no-bootstrap", &from, &remote];
    assert_output_ok(&remote_syq(&t, &fake_rsh(&t), &arguments));
    assert!(read(&to) == expected);
    #[cfg(target_os = "linux")]
    if reserves_room(&t.0) && file_system_magic(&t.0) != 0x2fc1_2fc1 {
        let taken = fs::metadata(&to).unwrap().blocks() * 512;
        assert!(taken >= expected.len() as u64, "{taken} bytes");
    }
}

/// Copies in place left cloning to the kernel, which a hole in the source must not end.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_sparse_source_is_cloned_in_place_too() {
    let t = Tmp::new();
    let total = 40 << 20;
    let data = prng(300_000, 7);
    let expected = write_sparse_extents(&t.path("src"), total, &[(5 << 20, &data)]);
    let clones = data_safety::clones_file_range(&t.0, 4096, 0);
    for option in ["--in-place=new", "--in-place=update"] {
        for sparse in [false, true] {
            let (destination, events) = (t.path("dst"), t.path("events"));
            for path in [&destination, &events] {
                let _ = fs::remove_file(path);
            }
            if option.ends_with("update") {
                write(&destination, &prng(9 << 20, 8));
            }
            let out = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(["cp", "--no-progress", &t.s("src"), "--as", &t.s("dst")])
                .arg(option)
                .args(sparse.then_some("--sparse"))
                .env("SYQ_TEST_COPY_LOCAL_CLONES", &events)
                .run()
                .unwrap();
            assert_output_ok(&out);
            assert!(read(&destination) == expected, "{option} {sparse}");
            if clones && tells_holes(&t.0) {
                assert!(events.exists(), "{option} {sparse}: {out:?}");
                assert_sparse_copy(&destination, &expected);
            }
        }
    }
}

/// What a copy on one machine found out about the holes of its source can be out of date
/// when it gets there. A source that has got shorter is copied again. If it is gone as well,
/// a copy in place leaves a file that takes up no more than it is long.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_source_whose_holes_change_during_a_local_copy_loses_nothing() {
    use std::os::unix::fs::FileExt;
    const MIB: u64 = 1 << 20;
    let (fills, shrinks, goes) = ("fills", "shrinks", "goes");
    for (command, option, change) in [
        ("cp", "", fills),
        ("cp", "", shrinks),
        ("cp", "", goes),
        ("cp", "--sparse", fills),
        ("cp", "--sparse", shrinks),
        ("cp", "--in-place=new", fills),
        ("cp", "--in-place=new", shrinks),
        ("cp", "--in-place=new", goes),
        ("cp", "--in-place=update", shrinks),
        ("cp", "--in-place=update", goes),
        // These fill the holes.
        ("rsync", "", fills),
        ("rsync", "", shrinks),
        ("rsync", "", goes),
        ("rsync", "--inplace", fills),
        ("rsync", "--inplace", shrinks),
        ("rsync", "--inplace", goes),
    ] {
        let in_place = option.contains("place");
        let t = Tmp::new();
        if option == "--in-place=update" {
            write(&t.path("dst"), b"");
        }
        let mut expected = write_sparse_extents(
            &t.path("src"),
            48 * MIB,
            &[(0, &prng(2 << 20, 11)), (40 * MIB, &prng(5000, 12))],
        );
        let (ready, resume, events) = (t.path("ready"), t.path("continue"), t.path("holes"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([command, "--no-progress", &t.s("src")])
            .args((command == "cp").then_some("--as"))
            .arg(t.s("dst"))
            .args(Some(option).filter(|option| !option.is_empty()))
            .env("SYQ_TEST_LOCAL_READ_AHEAD", "1")
            // At the first hole, after 64 MiB of the source were looked at.
            .env("SYQ_TEST_COPY_LOCAL_HOLE_READY_FILE", &ready)
            .env("SYQ_TEST_COPY_LOCAL_HOLE_CONTINUE_FILE", &resume)
            .env("SYQ_TEST_COPY_LOCAL_HOLES", &events)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !ready.exists()
            && child.try_wait().unwrap().is_none()
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let paused = ready.exists();
        if paused {
            let file = OpenOptions::new().write(true).open(t.path("src")).unwrap();
            if change != fills {
                file.set_len(30 * MIB).unwrap();
                expected.truncate(30 << 20);
                if change == goes {
                    fs::remove_file(t.path("src")).unwrap();
                }
            } else {
                let late = prng(70_000, 13);
                file.write_all_at(&late, 20 * MIB + 3).unwrap();
                expected[(20 << 20) + 3..][..late.len()].copy_from_slice(&late);
            }
        }
        write(&resume, b"continue");
        let out = child.wait_with_output().unwrap();
        let name = format!("{command} {option}, {change}: {out:?}");
        let reserves = command == "cp" || reserves_room(&t.0);
        let looks = tells_holes(&t.0) && (reserves || in_place);
        assert_eq!(paused, looks, "{name}");
        if paused && reserves {
            // It went past the hole as it had seen it.
            assert!(holes_passed(&events) >= 38 * MIB, "{name}");
        }
        if paused && change == goes {
            assert_eq!(out.status.code(), Some(23), "{name}");
            let error = "source shortened while copying";
            assert!(stderr_of(&out).contains(error), "{name}");
            if !in_place {
                assert!(!t.path("dst").exists(), "{name}");
            } else {
                let left = fs::metadata(t.path("dst")).unwrap();
                let (taken, len) = (left.blocks() * 512, left.len());
                assert!(taken < len + MIB, "{name}: {taken} for {len} bytes");
            }
        } else {
            assert_output_ok(&out);
            assert!(read(&t.path("dst")) == expected, "{name}");
            let retries = stderr_of(&out).contains("changed during transfer, retrying");
            assert!(retries || !paused, "{name}");
        }
    }
}

/// A copy that fills holes and has no room for them fails. One that cannot reserve room
/// writes zeros. One that keeps them needs no room.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_local_copy_without_room_for_holes_is_not_published() {
    let t = Tmp::new();
    let total = 40 << 20;
    let expected = write_sparse_extents(&t.path("src"), total, &[(9 << 20, &prng(9000, 21))]);
    for (command, errno, sparse) in [
        ("rsync", libc::ENOSPC, false),
        ("rsync", libc::ENOSPC, true),
        ("rsync", libc::EOPNOTSUPP, false),
        ("cp", libc::ENOSPC, false),
        ("cp", libc::EOPNOTSUPP, false),
    ] {
        let _ = fs::remove_file(t.path("dst"));
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([command, "--no-progress", &t.s("src")])
            .args((command == "cp").then_some("--as"))
            .arg(t.s("dst"))
            .args(sparse.then_some("--sparse"))
            .env("SYQ_TEST_LOCAL_READ_AHEAD", "1")
            .env("SYQ_TEST_FALLOCATE_ERRNO", errno.to_string())
            .run()
            .unwrap();
        let fills = command == "rsync" && !sparse;
        if errno == libc::ENOSPC && fills && tells_holes(&t.0) && reserves_room(&t.0) {
            assert!(!out.status.success(), "{out:?}");
            assert!(!t.path("dst").exists());
            assert!(stderr_of(&out).contains("No space left on device"));
            continue;
        }
        assert_output_ok(&out);
        assert!(read(&t.path("dst")) == expected);
    }
}

/// On NFS a short hole takes longer than its zeros.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn only_long_holes_are_made_on_nfs() {
    const MIB: u64 = 1 << 20;
    let t = Tmp::new();
    // Holes of 200 KiB up to 8 MiB, and long ones after that.
    let pieces: Vec<_> = (0..32)
        .map(|i| (i * MIB / 4, prng(50 << 10, i)))
        .chain([(20 * MIB, prng(9000, 40))])
        .collect();
    let slices: Vec<_> = pieces.iter().map(|(at, data)| (*at, &data[..])).collect();
    let expected = write_sparse_extents(&t.path("src"), 40 * MIB, &slices);
    for ranges in [false, true] {
        write(&t.path("dst"), &prng(30 << 20, 41));
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--no-progress", "--in-place=update"])
            .args([&t.s("src"), "--as", &t.s("dst")])
            // A clone has the holes anyway.
            .env("SYQ_TEST_LOCAL_READ_AHEAD", "1")
            .env("SYQ_TEST_DESTINATION_NFS", "1")
            .envs(ranges.then_some(("SYQ_TEST_COPY_LOCAL_EXDEV", "1")))
            .run()
            .unwrap();
        assert_output_ok(&out);
        let file = File::open(t.path("dst")).unwrap();
        file.sync_all().unwrap();
        assert!(read(&t.path("dst")) == expected, "ranges {ranges}");
        let taken = file.metadata().unwrap().blocks() * 512;
        // The kernel can share blocks instead, and holes with them.
        let copies = ranges || !data_safety::clones_file_range(&t.0, 4096, 0);
        if copies && tells_holes(&t.0) && reserves_room(&t.0) {
            assert!(
                (7 * MIB..10 * MIB).contains(&taken),
                "ranges {ranges}: {taken} bytes"
            );
        }
    }
}

/// An update in place writes zeros if there is no room to clear or make a hole, but a
/// failed write, which the attempt may be the first to report, ends the copy.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_write_error_at_a_hole_ends_an_update_in_place() {
    let t = Tmp::new();
    let total = 40 << 20;
    let expected = write_sparse_extents(&t.path("src"), total, &[(9 << 20, &prng(9000, 22))]);
    let (from, to) = (t.s("src"), t.s("dst"));
    let cp = ["cp", "--in-place=update", &from, "--as", &to];
    for (arguments, ranges, asks) in [
        (&cp[..], false, tells_holes(&t.0)),
        // As from another machine.
        (&cp, true, holes_are_relied_on(&t.0)),
        (
            &["rsync", "--inplace", &from, &to],
            false,
            tells_holes(&t.0) && reserves_room(&t.0),
        ),
    ] {
        for errno in [libc::ENOSPC, libc::EDQUOT, libc::EOPNOTSUPP, libc::EIO] {
            write(&t.path("dst"), &prng(30 << 20, 23));
            let out = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args(arguments)
                .arg("--no-progress")
                // A clone has the holes anyway.
                .env("SYQ_TEST_LOCAL_READ_AHEAD", "1")
                .envs(ranges.then_some(("SYQ_TEST_COPY_LOCAL_EXDEV", "1")))
                .env("SYQ_TEST_FALLOCATE_ERRNO", errno.to_string())
                .run()
                .unwrap();
            if errno == libc::EIO && asks {
                assert!(!out.status.success(), "{out:?}");
                assert!(stderr_of(&out).contains("Input/output error"), "{out:?}");
            } else {
                assert_output_ok(&out);
                assert!(
                    read(&t.path("dst")) == expected,
                    "{arguments:?} {ranges} {errno}"
                );
            }
        }
    }
}

/// Without extents, as in a file that is left from ext3, `SEEK_DATA` can miss data that is
/// not written out yet.
#[cfg(target_os = "linux")]
#[test]
fn new_data_in_a_file_without_extents_is_copied() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileExt;
    let t = Tmp::new();
    if file_system_magic(&t.0) != 0xef53 {
        return;
    }
    for (run, option) in [
        "--sparse",
        "--performance-tuning=copy-path=ranges",
        "--in-place=new",
    ]
    .iter()
    .enumerate()
    {
        let source = t.path(&format!("src{run}"));
        let file = File::create(&source).unwrap();
        let mut flags: libc::c_int = 0;
        // SAFETY: both requests take an int, whatever their numbers say.
        let changed = unsafe {
            let fd = file.as_raw_fd();
            libc::ioctl(fd, libc::FS_IOC_GETFLAGS, &mut flags) == 0 && {
                flags &= !FS_EXTENT_FL;
                libc::ioctl(fd, libc::FS_IOC_SETFLAGS, &flags) == 0
            }
        };
        if !changed {
            // A filesystem with bigalloc cannot do without.
            return;
        }
        file.set_len(20 << 20).unwrap();
        file.write_all_at(&prng(9000, 5), 3 << 20).unwrap();
        let destination = t.path(&format!("dst{run}"));
        let (from, to) = (source.to_str().unwrap(), destination.to_str().unwrap());
        run_native_ok(&["cp", option, from, "--as", to]);
        assert!(read(&source) == read(&destination), "{option}");
    }
}
