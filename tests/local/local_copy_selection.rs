//! Selection coverage, kept separate from receiver dispatch tests.
use super::*;

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn local_batch_boundary_and_scheduler_agree() {
    for connections in ["1", "4"] {
        let t = Tmp::new();
        let sizes = [0, 1, 65535, 65536, 65537, 1 << 20, 4 << 20];
        for (index, size) in sizes.into_iter().enumerate() {
            write(
                &t.path(&format!("src/file{index}")),
                &prng(size, index as u64),
            );
        }
        let out = compat_command()
            .args([
                "-a",
                "--syq-no-tcp",
                "--performance-tuning",
                &format!("workers={connections}"),
                "--block-size=4M",
                "--performance-tuning=request-size=4M",
                "--no-progress",
                &t.s("src/"),
                &t.s("dst/"),
            ])
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_WORKER_EVENTS", t.path("workers"))
            .env("SYQ_TUNING_HISTORY", t.path("history.sqlite"))
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", "local")
            .run()
            .unwrap();
        assert_output_ok(&out);
        // Every requested worker starts. One that starts after the others
        // have finished every file exits without connecting.
        let (started, _) = started_workers(&t.path("history.sqlite"));
        assert_eq!(started, connections.parse::<i64>().unwrap());
        let workers = fs::read_to_string(t.path("workers")).unwrap();
        let connected = workers
            .lines()
            .filter(|line| line.starts_with("connected "))
            .count();
        assert!((1..=started as usize).contains(&connected), "{workers}");
        assert_same_tree(&t.path("src"), &t.path("dst"));
        let observed = tuning_observed(&out);
        // The smallest of the three goes with others where both ends are
        // known local storage.
        let alone = 3 - u64::from(batches_checked_files(&t));
        assert_eq!(observed["local_whole_files"], alone, "{out:?}");
        assert_eq!(observed["range_requests"], 0);
        assert!(observed["small_batches"].as_u64().unwrap() > 0);
        assert!(partial_files(&t.0).is_empty());
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn cross_fs_copy_selects_medium_files_in_mixed_trees() {
    let t = Tmp::new();
    for (i, size) in [16 << 10, 2 << 20, (2 << 20) + 1].into_iter().enumerate() {
        write(&t.path(&format!("src/{i}")), &prng(size, i as u64));
    }
    let modes: &[(&str, &[&str], u64)] = &[
        ("auto", &[], 2),
        ("one", &["--performance-tuning=workers=1"], 2),
        ("several", &["--performance-tuning=workers=2"], 1),
        ("ranges", &["--performance-tuning=copy-path=ranges"], 0),
        ("paced", &["--resource-limits=bandwidth=1G"], 0),
        ("inplace", &["--in-place=new"], 1),
    ];
    for &(dst, args, whole) in modes {
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                "--no-progress",
                "--srcs-in",
                &t.s("src"),
                "--into",
                &t.s(dst),
            ])
            .args(args)
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", "zfs-xfs")
            .run()
            .unwrap();
        assert_output_ok(&out);
        let observed = tuning_observed(&out);
        assert_eq!(observed["local_whole_files"], whole, "{dst}: {observed}");
        if matches!(dst, "auto" | "several") {
            assert!(observed["small_batches"].as_u64().unwrap() > 0);
            assert_eq!(
                observed["range_requests"].as_u64().unwrap() > 0,
                dst == "several"
            );
        }
        for i in 0..3 {
            assert_eq!(
                read(&t.path(&format!("{dst}/{i}"))),
                read(&t.path(&format!("src/{i}")))
            );
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn nfs_tree_reads_keep_ranges_for_single_files_and_explicit_parallelism() {
    let t = Tmp::new();
    let data = prng((4 << 20) + 1, 23);
    let other = prng((4 << 20) + 1, 29);
    write(&t.path("src/file"), &data);
    let modes: &[(&str, &[&str], u64)] = &[
        ("single", &[], 0),
        ("auto", &[], 2),
        ("one", &["--performance-tuning=workers=1"], 2),
        ("several", &["--performance-tuning=workers=2"], 0),
        ("inplace", &["--in-place=new"], 0),
        ("sync", &[], 0),
    ];
    for &(dst, args, whole) in modes {
        if dst == "auto" {
            write(&t.path("src/other"), &other);
        }
        let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"));
        copy.args([
            "cp",
            "--no-progress",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s(dst),
        ])
        .args(args)
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "local")
        .env("SYQ_TEST_COPY_LOCAL_SOURCE_NFS", "1");
        if dst == "sync" {
            copy.env("SYQ_TEST_COPY_LOCAL_NFS_SYNC", "1");
        }
        let out = copy.run().unwrap();
        assert_output_ok(&out);
        let observed = tuning_observed(&out);
        assert_eq!(observed["local_whole_files"], whole, "{dst}: {observed}");
        assert_eq!(
            observed["range_requests"].as_u64().unwrap() > 0,
            whole == 0,
            "{dst}: {observed}"
        );
        assert_eq!(read(&t.path(&format!("{dst}/file"))), data);
        if dst != "single" {
            assert_eq!(read(&t.path(&format!("{dst}/other"))), other);
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn single_tmpfs_source_uses_one_writer_only_for_eligible_xfs_copies() {
    let t = Tmp::new();
    let data = prng((4 << 20) + 1, 21);
    write(&t.path("src/file"), &data);
    let modes: &[(&str, &[&str], u64)] = &[
        ("auto", &[], 1),
        ("one", &["--performance-tuning=workers=1"], 1),
        ("several", &["--performance-tuning=workers=2"], 0),
        ("inplace", &["--in-place=new"], 0),
        ("sync", &[], 0),
    ];
    for &(dst, args, whole) in modes {
        let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"));
        copy.args([
            "cp",
            "--no-progress",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s(dst),
        ])
        .args(args)
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "tmpfs-xfs");
        if dst == "sync" {
            copy.env("SYQ_TEST_COPY_LOCAL_NFS_SYNC", "1");
        }
        let out = copy.run().unwrap();
        assert_output_ok(&out);
        let observed = tuning_observed(&out);
        assert_eq!(observed["local_whole_files"], whole, "{dst}: {observed}");
        assert_eq!(observed["range_requests"].as_u64().unwrap() > 0, whole == 0);
        assert_eq!(read(&t.path(&format!("{dst}/file"))), data);
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn local_files_with_holes_keep_range_reads_without_sparse_output() {
    let t = Tmp::new();
    let path = t.path("src/file");
    write(&path, b"start");
    let file = OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len((4 << 20) + 1).unwrap();
    let meta = file.metadata().unwrap();
    drop(file);
    for pair in ["tmpfs-xfs", "zfs-xfs"] {
        if pair == "zfs-xfs" {
            // The XFS/ZFS policy only applies with several files.
            write(&t.path("src/tiny"), b"small");
        }
        let out = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                "--no-progress",
                "--srcs-in",
                &t.s("src"),
                "--into",
                &t.s(pair),
            ])
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", pair)
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path(&format!("{pair}/file"))), read(&path));
        if meta.blocks() * 512 < meta.len() {
            let observed = tuning_observed(&out);
            assert_eq!(observed["local_whole_files"], 0, "{pair}: {observed}");
            assert!(observed["range_requests"].as_u64().unwrap() > 0);
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn small_existing_files_are_replaced_in_batches() {
    let t = Tmp::new();
    for i in 0..8 {
        write(&t.path(&format!("src/file{i}")), &prng(1000, i));
        // The same length with other contents and an older time: only
        // reading the destination could tell, and a same-host copy does not.
        write(&t.path(&format!("dst/file{i}")), &prng(1000, 50 + i));
        set_mtime(&t.path(&format!("dst/file{i}")), 1_000_000_000);
    }
    let out = compat_command()
        .args([
            "-a",
            "--syq-no-tcp",
            "--no-progress",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    assert!(partial_files(&t.0).is_empty());
    let observed = tuning_observed(&out);
    assert!(observed["small_batches"].as_u64().unwrap() > 0, "{out:?}");
    assert_eq!(observed["local_whole_files"], 0);
    assert_eq!(observed["range_requests"], 0);
}

/// The two directories hold the same files and nothing else.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn assert_same_files(source: &Path, destination: &Path) {
    let names = |directory: &Path| {
        let mut names: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(source), names(destination));
    for name in names(source) {
        assert_same_tree(&source.join(&name), &destination.join(&name));
    }
}

/// A copy that clones small files, or has the receiver copy them where the
/// filesystem cannot, as between two places on one btrfs filesystem.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn cloning_copy(t: &Tmp, destination: &str, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .args(["cp", "--no-progress", "--srcs-in", &t.s("src")])
        .args(args)
        .args(["--into", destination])
        .env("SYQ_TEST_CLONE_SMALL_FILES", "1")
        .env("SYQ_TEST_SMALL_CLONES", t.path("clones"))
        .env("SYQ_TEST_SOURCE_READ_EVENTS", t.path("reads"));
    command
}

/// How many files the receiver took from the source since last asked, and how
/// many were read to be sent.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn taken_and_read(t: &Tmp) -> [usize; 2] {
    ["clones", "reads"].map(|events| {
        let events = t.path(events);
        let count = fs::read_to_string(&events).map_or(0, |events| events.lines().count());
        let _ = fs::remove_file(events);
        count
    })
}

#[cfg(all(debug_assertions, target_os = "linux"))]
fn batches_checked_files(t: &Tmp) -> bool {
    use syq_rooted::fs_traits::{file_system_key, file_system_traits};

    let dir = fs::File::open(&t.0).unwrap();
    let mount = syq_rooted::fs_caps::file_system_of(&dir).unwrap();
    let key = file_system_key(&dir, dir.metadata().unwrap().dev());
    !file_system_traits(&dir, key).synchronous
        && mount.fsid().iter().any(|b| *b != 0)
        && matches!(
            mount.facts().kind,
            "ext" | "xfs" | "btrfs" | "tmpfs" | "zfs"
        )
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn ordinary_local_batches_let_the_receiver_read_the_larger_files() {
    let t = Tmp::new();
    let dir = fs::File::open(&t.0).unwrap();
    let mount = syq_rooted::fs_caps::file_system_of(&dir).unwrap();
    let buffered = batches_checked_files(&t) && mount.facts().kind != "btrfs";
    for (i, kb) in [4, 15, 16, 32, 64].into_iter().enumerate() {
        write(&t.path(&format!("src/{i}")), &prng(kb << 10, i as u64));
    }
    for (dst, args) in [
        ("parallel", &["--performance-tuning=workers=4"][..]),
        ("automatic", &[]),
        ("hash", &["--compare", "hash"]),
        ("tuned", &["--performance-tuning=batch-files=128"]),
        ("one", &["--performance-tuning=workers=1"]),
        ("two", &["--performance-tuning=workers=2"]),
        ("cap", &["--resource-limits=workers=2"]),
        ("limited", &["--resource-limits=bandwidth=1G"]),
        ("sparse", &["--sparse"]),
        ("inplace", &["--in-place=new"]),
        ("sync", &["--performance-tuning=workers=4"]),
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args([
                "cp",
                "--no-progress",
                "--srcs-in",
                &t.s("src"),
                "--into",
                &t.s(dst),
            ])
            .args(args)
            .env("SYQ_TEST_SMALL_CLONES", t.path("clones"));
        if dst == "parallel" {
            command.args(["--stats", "--results", &t.s("results")]);
        }
        if dst == "sync" {
            command.env("SYQ_TEST_COPY_LOCAL_NFS_SYNC", "1");
        }
        assert_output_ok(&command.run().unwrap());
        assert_same_files(&t.path("src"), &t.path(dst));
        let mut sizes: Vec<_> = fs::read_to_string(t.path("clones"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.strip_prefix("read "))
            .map(|size| size.parse::<usize>().unwrap())
            .collect();
        taken_and_read(&t);
        sizes.sort_unstable();
        if dst == "parallel" && buffered {
            assert_eq!(sizes, [16384, 32768, 65536]);
            let records = fs::read_to_string(t.path("results")).unwrap();
            let activity = records
                .lines()
                .rev()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .find_map(|record| record.get("activity").cloned())
                .expect("activity with --stats");
            let read: u64 = activity["endpoints"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| {
                    row["label"]
                        .as_str()
                        .unwrap()
                        .starts_with("destination worker")
                })
                .flat_map(|row| row["cumulative_actors"].as_array().unwrap())
                .map(|actor| actor["bytes"]["source_read"].as_u64().unwrap_or(0))
                .sum();
            assert_eq!(read, (16 + 32 + 64) << 10, "{activity}");
        } else if dst != "parallel" {
            assert!(sizes.is_empty(), "{dst}: {sizes:?}");
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn ordinary_local_batches_recheck_the_source_before_using_its_permissions() {
    recheck_sources_before_using_their_permissions(32768);
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn larger_files_copied_together_get_the_permissions_of_their_replacements() {
    recheck_sources_before_using_their_permissions(100_000);
}

#[cfg(all(debug_assertions, target_os = "linux"))]
fn recheck_sources_before_using_their_permissions(size: usize) {
    let t = Tmp::new();
    let dir = fs::File::open(&t.0).unwrap();
    let mount = syq_rooted::fs_caps::file_system_of(&dir).unwrap();
    if !batches_checked_files(&t) || mount.facts().kind == "btrfs" {
        return;
    }
    // Give each worker a file. With only one active worker the sender reads.
    let files = ["a", "b", "c", "d"];
    let replacement = prng(size, 2);
    for name in files {
        let file = t.path(&format!("src/{name}"));
        let next = t.path(name);
        write(&file, &prng(size, 1));
        write(&next, &replacement);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o664)).unwrap();
        fs::set_permissions(&next, fs::Permissions::from_mode(0o600)).unwrap();
        set_mtime(&file, 1_600_000_000);
        set_mtime(&next, 1_600_000_000);
    }
    let (ready, go_on) = (t.path("ready"), t.path("go-on"));
    let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--no-progress",
            "--copy-metadata=permissions",
            "--performance-tuning=workers=4",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("out"),
        ])
        .env("SYQ_TEST_SMALL_CLONES", t.path("clones"))
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &go_on)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut copy, &ready, "the receiver's source recheck");
    let modes: Vec<_> = partial_files(&t.path("out"))
        .iter()
        .map(|p| fs::metadata(p).unwrap().mode() & 0o077)
        .collect();
    // All workers pause before publishing. Replace each file, whichever
    // of them was the first one staged.
    for name in files {
        fs::rename(t.path(name), t.path(&format!("src/{name}"))).unwrap();
    }
    release_confinement_barrier(&go_on);
    let out = copy.wait_with_output().unwrap();
    assert_output_ok(&out);
    assert!(!modes.is_empty());
    assert!(modes.iter().all(|&m| m == 0), "{modes:?}");
    assert!(taken_and_read(&t)[0] > 0);
    for name in files {
        let dst = t.path(&format!("out/{name}"));
        assert_eq!(read(&dst), replacement);
        assert_eq!(fs::metadata(dst).unwrap().mode() & 0o777, 0o600);
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_local_receiver_copies_several_larger_files_for_one_request() {
    let t = Tmp::new();
    let local = batches_checked_files(&t);
    let together = [65537, 65537, 100_000, 300_000, 512 << 10];
    for (i, size) in together
        .into_iter()
        .chain([4096, (512 << 10) + 1])
        .enumerate()
    {
        let file = t.path(&format!("src/{i}"));
        write(&file, &prng(size, i as u64));
        set_mtime(&file, 1_600_000_000);
    }
    for (dst, args, grouped) in [
        ("automatic", &[][..], true),
        ("one", &["--performance-tuning=workers=1"], true),
        ("hash", &["--compare", "hash"], true),
        ("limited", &["--resource-limits=bandwidth=1G"], false),
        ("ranges", &["--performance-tuning=copy-path=ranges"], false),
        ("sparse", &["--sparse"], false),
        ("inplace", &["--in-place=new"], false),
        // The destination turns out to be a mount that writes synchronously.
        ("sync", &[], false),
        ("existing", &[], false),
    ] {
        if dst == "existing" {
            for i in 0..7 {
                write(&t.path(&format!("existing/{i}")), b"older");
            }
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--no-progress", "--srcs-in", &t.s("src")])
            .args(["--into", &t.s(dst)])
            .args(args)
            .env("SYQ_TEST_SMALL_CLONES", t.path("clones"));
        if dst == "sync" {
            command.env("SYQ_TEST_COPY_LOCAL_NFS_SYNC", "1");
        }
        assert_output_ok(&command.run().unwrap());
        assert_same_files(&t.path("src"), &t.path(dst));
        assert!(partial_files(&t.path(dst)).is_empty());
        let mut sizes: Vec<usize> = fs::read_to_string(t.path("clones"))
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.starts_with("read "))
            .map(|line| line.split_once(' ').unwrap().1.parse().unwrap())
            .filter(|size| *size > 65536)
            .collect();
        taken_and_read(&t);
        sizes.sort_unstable();
        let expected = if grouped && local { &together[..] } else { &[] };
        assert_eq!(sizes, expected, "{dst}");
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn larger_files_copied_together_keep_their_holes() {
    use std::os::unix::fs::FileExt;
    let t = Tmp::new();
    let size = 300 << 10;
    for name in ["a", "b"] {
        write(&t.path(&format!("src/{name}")), b"");
        let file = File::options()
            .write(true)
            .open(t.path(&format!("src/{name}")))
            .unwrap();
        file.write_all_at(b"data", 200 << 10).unwrap();
        file.set_len(size).unwrap();
    }
    // The only file of a copy keeps to its own path, too.
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-progress", &t.s("src/a"), "--into", &t.s("one")])
        .env("SYQ_TEST_SMALL_CLONES", t.path("clones"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src/a"), &t.path("one/a"));
    assert_eq!(taken_and_read(&t)[0], 0);
    write(&t.path("src/dense"), &prng(size as usize, 3));
    // Where a filesystem compresses this one, it has few blocks as well.
    write(&t.path("src/text"), &b"words ".repeat(50_000));
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-progress", "--srcs-in", &t.s("src")])
        .args(["--into", &t.s("dst")])
        // The filesystem refuses to clone.
        .env("SYQ_TEST_DESTINATION_ZFS", "unsynced")
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_files(&t.path("src"), &t.path("dst"));
    let file = File::open(t.path("src/a")).unwrap();
    let mount = syq_rooted::fs_caps::file_system_of(&file).unwrap();
    if batches_checked_files(&t) && matches!(mount.facts().kind, "xfs" | "ext" | "zfs") {
        // The two with a hole are copied by themselves, and no other.
        let observed = tuning_observed(&out);
        let alone = ["local_whole_files", "range_requests"].map(|key| observed[key].as_u64());
        assert_eq!(alone.iter().flatten().sum::<u64>(), 2, "{observed}");
    }
    if matches!(mount.facts().kind, "xfs" | "ext") {
        for name in ["a", "b"] {
            let blocks = fs::metadata(t.path("dst").join(name)).unwrap().blocks();
            assert!(blocks * 512 < size / 2, "{name}: {blocks}");
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn the_receiver_checks_its_copies_of_small_mapped_files_before_publication() {
    let t = Tmp::new();
    let local = batches_checked_files(&t);
    let mut mapping = String::new();
    for (name, data) in [("good", b"abc"), ("bad", b"xyz")] {
        write(&t.path(&format!("src/{name}")), data);
        let file =
            hashing::expected_mapping(&t, name, name, Some("md5:900150983cd24fb0d6963f7d28e17f72"));
        mapping.push_str(&fs::read_to_string(file).unwrap());
        mapping.push('\n');
    }
    write(&t.path("mapping"), mapping.as_bytes());
    for (dst, args) in [
        ("new", &[][..]),
        ("refused", &[][..]),
        ("sync", &[][..]),
        ("sparse", &["--sparse"][..]),
        ("ranges", &["--performance-tuning=copy-path=ranges"][..]),
        ("limited", &["--resource-limits=bandwidth=1G"][..]),
    ] {
        let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"));
        if dst == "refused" {
            copy.env("SYQ_TEST_DESTINATION_ZFS", "unsynced")
                .env("SYQ_TEST_SETTLED_SOURCES", t.path("settled"));
        } else if dst == "sync" {
            copy.env("SYQ_TEST_COPY_LOCAL_NFS_SYNC", "1");
        }
        let out = copy
            .args([
                "cp",
                "--no-progress",
                "--open-noatime",
                "--mapping",
                &t.s("mapping"),
            ])
            .args(["-C", &t.s("src"), "--into", &t.s(dst)])
            .args(args)
            .env("SYQ_TEST_SMALL_CLONES", t.path("clones"))
            .run()
            .unwrap();
        assert_eq!(out.status.code(), Some(23), "{dst}: {out:?}");
        assert_eq!(read(&t.path(dst).join("good")), b"abc");
        assert!(!t.path(dst).join("bad").exists());
        let taken = taken_and_read(&t)[0];
        if dst == "sync" || !args.is_empty() {
            assert_eq!(taken, 0, "{dst}");
        } else if local {
            assert_eq!(taken, 2, "{dst}");
            if dst == "refused" {
                let attempts = fs::read_to_string(t.path("settled")).unwrap();
                assert!(attempts.lines().count() >= 2 && attempts.lines().all(|l| l == "refused"));
            }
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_checked_small_file_keeps_its_hole_when_a_clone_is_refused() {
    let t = Tmp::new();
    let path = t.path("src/file");
    write(&path, b"");
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(65536)
        .unwrap();
    let mapping = hashing::expected_mapping(
        &t,
        "file",
        "file",
        Some("md5:fcd6bcb56c1689fcef28b57c22475bad"),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-progress", "--mapping", &mapping])
        .args(["-C", &t.s("src"), "--into", &t.s("dst")])
        .env("SYQ_TEST_DESTINATION_ZFS", "unsynced")
        .env("SYQ_TEST_SMALL_CLONES", t.path("clones"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    let dst = t.path("dst/file");
    assert!(read(&dst) == vec![0; 65536]);
    // On XFS even the ordinary local path copies around holes. A
    // buffered fallback inside the batch would have allocated every byte.
    let file = fs::File::open(&path).unwrap();
    let mount = syq_rooted::fs_caps::file_system_of(&file).unwrap();
    if mount.facts().kind == "xfs" && file.metadata().unwrap().blocks() == 0 {
        assert_eq!(taken_and_read(&t)[0], 0);
        assert!(fs::metadata(dst).unwrap().blocks() * 512 < 65536);
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_checked_small_copy_rechecks_its_source_name_before_publication() {
    // Replace the source with a different inode before the recheck.
    // The expected MD5 is that of "abc".
    for (before, after, replacement_mode, same_time) in [
        (b"abc", b"xyz", 0o664, false),
        (b"xyz", b"abc", 0o664, false),
        // The retry must not publish the new inode with the original's
        // wider permissions just because size and mtime match.
        (b"xyz", b"abc", 0o600, true),
    ] {
        let t = Tmp::new();
        if same_time && !batches_checked_files(&t) {
            // Only a refused checked clone has stronger evidence of a
            // change than the matching size and time of the replacement.
            continue;
        }
        let file = t.path("src/file");
        write(&file, before);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o664)).unwrap();
        set_mtime(&file, 1_600_000_000);
        let mapping = hashing::expected_mapping(
            &t,
            "file",
            "file",
            Some("md5:900150983cd24fb0d6963f7d28e17f72"),
        );
        let (ready, go_on) = (t.path("ready"), t.path("go-on"));
        let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args([
                "cp",
                "--no-progress",
                "--copy-metadata=permissions",
                "--mapping",
                &mapping,
            ])
            .args(["-C", &t.s("src"), "--into", &t.s("out")])
            .env("SYQ_TEST_SMALL_CLONES", t.path("clones"))
            .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
            .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &go_on)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_confinement_marker(&mut copy, &ready, "the checked file's source recheck");
        let stages = partial_files(&t.path("out"));
        let modes: Vec<_> = stages
            .iter()
            .map(|p| fs::metadata(p).unwrap().mode() & 0o077)
            .collect();
        fs::rename(&file, t.path("old")).unwrap();
        write(&file, after);
        fs::set_permissions(&file, fs::Permissions::from_mode(replacement_mode)).unwrap();
        if same_time {
            set_mtime(&file, 1_600_000_000);
        }
        release_confinement_barrier(&go_on);
        let out = copy.wait_with_output().unwrap();
        assert_eq!(modes, [0]);
        let dst = t.path("out/file");
        if same_time {
            assert!(taken_and_read(&t)[0] > 0);
        }
        if after == b"abc" {
            assert!(out.status.success(), "{out:?}");
            assert_eq!(read(&dst), b"abc");
            assert_eq!(fs::metadata(dst).unwrap().mode() & 0o777, replacement_mode);
        } else {
            assert_eq!(out.status.code(), Some(23), "{out:?}");
            assert!(!dst.exists());
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn the_receiver_takes_small_files_from_the_source() {
    let t = Tmp::new();
    for i in 0..300 {
        let size = [0, 1, 100, 4096, 5000, 65536][i % 6];
        write(
            &t.path(&format!("src/d{}/file{i}", i / 40)),
            &prng(size, i as u64),
        );
    }
    let copy = |dst: &str, args: &[&str]| {
        assert_output_ok(&cloning_copy(&t, &t.s(dst), args).run().unwrap());
        for directory in fs::read_dir(t.path("src")).unwrap() {
            let name = directory.unwrap().file_name();
            assert_same_files(&t.path("src").join(&name), &t.path(dst).join(&name));
        }
        taken_and_read(&t)
    };
    // Empty files have nothing to clone.
    assert_eq!(copy("new", &[]), [250, 0]);
    // So are files that replace others, also of the same size.
    for i in 0..300 {
        let old = t.path(&format!("new/d{}/file{i}", i / 40));
        let size = if i % 2 == 0 {
            fs::metadata(&old).unwrap().len()
        } else {
            3
        };
        write(&old, &prng(size as usize, 1000 + i as u64));
    }
    assert_eq!(
        copy("new", &["--transfer-strategy", "whole-file"]),
        [250, 0]
    );
    // What needs the contents to pass through this process reads them, and a
    // clone would keep the zeros that are to become holes.
    for (dst, args) in [
        ("inplace", "--in-place=new"),
        ("limited", "--resource-limits=bandwidth=1G"),
        ("sparse", "--sparse"),
    ] {
        assert_eq!(copy(dst, &[args]), [0, 250], "{dst}");
    }
}

/// Sources that change before the receiver has cloned them are copied as they
/// are then, and whatever is wrong with one is reported as if nothing had been
/// cloned.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn small_files_the_receiver_cannot_take_from_the_source_are_read() {
    let t = Tmp::new();
    for i in 0..300 {
        write(&t.path(&format!("src/file{i:03}")), &prng(4096, i as u64));
    }
    // Whoever may read everything copies this one too.
    let unreadable = t.path("src/file250");
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::File::open(&unreadable).is_ok();
    let (ready, continuation) = (t.path("ready"), t.path("continue"));
    let tuning = "--performance-tuning=workers=1";
    let mut child = cloning_copy(&t, &t.s("dst"), &[tuning])
        .env("SYQ_TEST_SMALL_STAGE_READY_FILE", &ready)
        .env("SYQ_TEST_SMALL_STAGE_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "small stages before their contents");
    write(&t.path("src/file007"), &prng(5000, 1007));
    fs::remove_file(t.path("src/file100")).unwrap();
    fs::remove_file(t.path("src/file200")).unwrap();
    write(&t.path("src/file200"), &prng(4096, 1000));
    release_confinement_barrier(&continuation);
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(errors.contains("syq: file100: read: "), "{errors}");
    assert!(
        readable || errors.contains("syq: file250: read: "),
        "{errors}"
    );
    // All others are cloned.
    let taken = 297 - usize::from(!readable);
    assert_eq!(taken_and_read(&t)[0], taken, "{errors}");
    assert!(!t.path("dst/file100").exists());
    assert_eq!(t.path("dst/file250").exists(), readable);
    fs::remove_file(&unreadable).unwrap();
    let _ = fs::remove_file(t.path("dst/file250"));
    assert_same_files(&t.path("src"), &t.path("dst"));

    // One that cannot be read leaves the same behind and is reported alike,
    // cloned or not.
    write(&unreadable, &prng(4096, 250));
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let reports = [true, false].map(|clone| {
        let destination = t.s(&format!("again-{clone}"));
        let results = t.s(&format!("results-{clone}"));
        let args = ["--transfer-strategy=aligned-block", "--results", &results];
        let mut command = cloning_copy(&t, &destination, &args);
        if !clone {
            command.env("SYQ_TEST_CLONE_SMALL_FILES", "0");
        }
        let out = command.run().unwrap();
        assert_eq!(taken_and_read(&t)[0] > 0, clone);
        assert_eq!(out.status.success(), readable);
        let mut names: Vec<_> = fs::read_dir(&destination)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        let records = fs::read_to_string(&results).unwrap();
        let mut records: Vec<serde_json::Value> = records
            .lines()
            .filter(|line| line.contains("file250"))
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|record: &serde_json::Value| record["type"] == "operation_result")
            .collect();
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0]["attempts"], 1, "{records:?}");
        records[0].as_object_mut().unwrap().retain(|name, _| {
            ["disposition", "attempts", "message", "class", "retryable"].contains(&&name[..])
        });
        (names, records)
    });
    assert_eq!(reports[0], reports[1]);
}

/// The open source does not show that its directory was replaced, but its path
/// does.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn a_directory_replaced_while_its_files_are_cloned_is_copied_as_it_is_then() {
    let t = Tmp::new();
    let files = |directory: &str, seed: u64| {
        for i in 0..200 {
            let path = t.path(&format!("{directory}/file{i:03}"));
            write(&path, &prng(4096, seed + i));
        }
    };
    files("src/d", 0);
    let (ready, continuation) = (t.path("ready"), t.path("continue"));
    let tuning = "--performance-tuning=workers=1";
    let mut child = cloning_copy(&t, &t.s("dst"), &[tuning])
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "clones before their sources' recheck");
    fs::rename(t.path("src/d"), t.path("elsewhere")).unwrap();
    files("src/d", 1000);
    release_confinement_barrier(&continuation);
    assert_output_ok(&child.wait_with_output().unwrap());
    assert_same_files(&t.path("src/d"), &t.path("dst/d"));
}

/// Nothing is cloned to another filesystem, so the first such file ends that
/// for all from its device, and the sender sees how long reads take. Those from
/// elsewhere are still cloned.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn small_files_are_read_after_one_was_on_another_filesystem() {
    let t = Tmp::new();
    let other = Path::new("/dev/shm");
    let device = |path: &Path| fs::metadata(path).map(|metadata| metadata.dev()).ok();
    if device(other).is_none() || device(other) == device(&t.0) {
        eprintln!("skipping: /dev/shm is not another filesystem");
        return;
    }
    let destination = tempfile::tempdir_in(other).unwrap();
    let near = tempfile::tempdir_in(other).unwrap();
    for i in 0..1000 {
        write(&t.path(&format!("src/file{i:03}")), &prng(4096, i as u64));
        let near = near.path().join(format!("near{i:03}"));
        write(&near, &prng(4096, 1000 + i as u64));
    }
    let into = destination.path().to_str().unwrap();
    let near = near.path().to_str().unwrap();
    let args = ["--performance-tuning=workers=1", "--srcs-in", near];
    assert_output_ok(&cloning_copy(&t, into, &args).run().unwrap());
    for i in 0..1000 {
        for (name, seed) in [("file", i), ("near", 1000 + i)] {
            let copied = fs::read(destination.path().join(format!("{name}{i:03}"))).unwrap();
            assert!(copied == prng(4096, seed as u64), "{name}{i:03}");
        }
    }
    let [taken, read] = taken_and_read(&t);
    assert_eq!(taken + read, 2000);
    // Of those from the other filesystem, the ones staged with the first.
    assert!((1001..=1064).contains(&taken), "{taken}");
}

/// Files of a directory that are taken in their order all fit into a batch.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn larger_files_among_small_ones_do_not_end_batches_with_small_requests() {
    let t = Tmp::new();
    for i in 0..200 {
        let size = if i % 2 == 0 { 1 << 10 } else { 32 << 10 };
        write(&t.path(&format!("src/file{i:03}")), &prng(size, i as u64));
    }
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--no-progress", "--srcs-in", &t.s("src")])
        .args(["--into", &t.s("dst")])
        .arg("--performance-tuning=workers=1,request-size=8K")
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_files(&t.path("src"), &t.path("dst"));
    let batches = tuning_observed(&out)["small_batches"].as_u64().unwrap();
    assert!((1..=4).contains(&batches), "{batches}");
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn unsupported_offload_is_attempted_once_not_for_every_file() {
    let t = Tmp::new();
    for i in 0..6 {
        write(&t.path(&format!("src/file{i}")), &prng(200 << 10, i));
        write(&t.path(&format!("dst/file{i}")), &prng(100 << 10, 50 + i));
    }
    let out = compat_command()
        .args([
            "-a",
            "--syq-no-tcp",
            "--performance-tuning=workers=1",
            "--no-progress",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "unsupported")
        .env("SYQ_TEST_COPY_LOCAL_DISCARDS", t.path("discards"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    assert!(partial_files(&t.0).is_empty());
    // The first file discovers that this pair cannot offload. Later files
    // must not create a sidecar just to remove it again.
    let discards = fs::read_to_string(t.path("discards")).unwrap();
    assert_eq!(discards.lines().count(), 1, "{discards}");
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn local_medium_unsupported_keeps_full_size_range_requests() {
    let t = Tmp::new();
    for i in 0..2 {
        write(&t.path(&format!("src/file{i}")), &prng(4 << 20, i));
    }
    let out = compat_command()
        .args([
            "-a",
            "--syq-no-tcp",
            "--performance-tuning=workers=2",
            "--block-size=4M",
            "--performance-tuning=request-size=4M",
            "--no-progress",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "unsupported")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 0);
    assert_eq!(observed["small_batches"], 0);
    assert_eq!(observed["max_request_bytes"], 4 << 20);
    assert!(partial_files(&t.0).is_empty());
}

#[test]
fn paced_medium_files_keep_batches() {
    let t = Tmp::new();
    write(&t.path("src/file"), &prng(1 << 20, 80));
    let out = compat_command()
        .args([
            "-a",
            "--syq-no-tcp",
            "--performance-tuning=workers=1",
            "--no-progress",
            "--resource-limits=bandwidth=1G",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 0);
    assert_eq!(observed["range_requests"], 0);
    assert_eq!(observed["small_batches"], 1);
}

/// A content check decides which files are copied, not how.
#[cfg(target_os = "linux")]
#[test]
fn checksum_keeps_the_local_copy_path() {
    let t = Tmp::new();
    let data = prng(1 << 20, 81);
    write(&t.path("src/file"), &data);
    set_mtime(&t.path("src/file"), 1_600_000_000);
    let run = || {
        compat_command()
            .args([
                "-a",
                "--syq-no-tcp",
                "--performance-tuning=workers=1",
                "--no-progress",
                "--checksum",
                &t.s("src/"),
                &t.s("dst/"),
            ])
            .env("SYQ_DEBUG", "1")
            .run()
            .unwrap()
    };

    // A fresh file has nothing to compare and takes the whole-file copy.
    let out = run();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 1, "{out:?}");
    assert_eq!(observed["range_requests"], 0);

    // An identical file is compared and left in place.
    let before = fs::metadata(t.path("dst/file")).unwrap();
    let out = run();
    assert_output_ok(&out);
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 0, "{out:?}");
    assert_eq!(observed["range_requests"], 0);
    assert_eq!(
        fs::metadata(t.path("dst/file")).unwrap().ino(),
        before.ino()
    );

    // A changed file with matching size and time is compared, then copied
    // whole like any other changed local file.
    let mut changed = data.clone();
    changed[data.len() / 2] ^= 0xff;
    write(&t.path("dst/file"), &changed);
    set_mtime(&t.path("dst/file"), 1_600_000_000);
    let out = run();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/file")), data);
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 1, "{out:?}");
    assert_eq!(observed["range_requests"], 0);
    assert!(partial_files(&t.0).is_empty());
}

/// When the receiver cannot copy directly, the range fallback reuses the
/// equality probe's verdict instead of hashing both files again.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn checksum_compares_once_when_local_copy_is_unsupported() {
    let t = Tmp::new();
    for i in 0..2 {
        let data = prng(4 << 20, i);
        write(&t.path(&format!("src/file{i}")), &data);
        let mut changed = data.clone();
        changed[i as usize * 1024] ^= 0xff;
        write(&t.path(&format!("dst/file{i}")), &changed);
        set_mtime(&t.path(&format!("src/file{i}")), 1_600_000_000);
        set_mtime(&t.path(&format!("dst/file{i}")), 1_600_000_000);
    }
    let out = compat_command()
        .args([
            "-a",
            "--syq-no-tcp",
            "--performance-tuning=workers=2",
            "--block-size=4M",
            "--performance-tuning=request-size=4M",
            "--no-progress",
            "--checksum",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "unsupported")
        .env("SYQ_TEST_BASIS_HASH_EVENTS", t.path("hashes"))
        .env("SYQ_TEST_PER_FILE_COMPARISON", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 0);
    assert_eq!(observed["small_batches"], 0);
    let hashes = fs::read_to_string(t.path("hashes")).unwrap();
    assert_eq!(hashes.lines().count(), 2, "{hashes}");
    assert!(partial_files(&t.0).is_empty());
}

#[test]
fn remote_medium_files_keep_batches() {
    for pull in [false, true] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        write(&t.path("src/file"), &prng(4 << 20, 81));
        let src = if pull {
            format!("fake:{}/", t.s("src"))
        } else {
            t.s("src/")
        };
        let dst = if pull {
            t.s("dst/")
        } else {
            format!("fake:{}/", t.s("dst"))
        };
        let out = remote_syq_command(
            &t,
            &rsh,
            &[
                "-a",
                "--rsync-path",
                env!("CARGO_BIN_EXE_syq"),
                "--syq-no-bootstrap",
                "--block-size=4M",
                "--performance-tuning=request-size=4M",
                &src,
                &dst,
            ],
        )
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
        assert_output_ok(&out);
        assert_same_tree(&t.path("src"), &t.path("dst"));
        let observed = tuning_observed(&out);
        assert_eq!(observed["local_whole_files"], 0);
        assert_eq!(observed["range_requests"], 0);
        assert_eq!(observed["small_batches"], 1);
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn medium_failure_keeps_old_destination_and_resumes_changed_source() {
    let t = Tmp::new();
    write(&t.path("src/small"), b"parallel file work");
    let original = prng(2 << 20, 456);
    write(&t.path("src/file"), &original);
    write(&t.path("dst/file"), b"old destination");
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src/"), &t.s("dst/")])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "zfs-xfs")
        .env("SYQ_TEST_FAIL_COPY_LOCAL_AFTER_WRITE", "1")
        .run()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr_of(&out).contains("test local-copy write failure"));
    assert_eq!(read(&t.path("dst/file")), b"old destination");
    let partials = partial_files(&t.path("dst"));
    assert_eq!(partials.len(), 1);
    assert_eq!(fs::metadata(&partials[0]).unwrap().len(), 1 << 20);
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 0);
    assert_eq!(observed["range_requests"], 0);

    // The failed userspace write is a resumable basis, not authority to skip
    // checking bytes that changed in the source before the retry.
    let mut changed = original;
    changed[..1 << 20].fill(b'c');
    write(&t.path("src/file"), &changed);
    // ENOSPC can stop the companion before it completes. Reproduce that state
    // deterministically: a rerun with multiple pending files must still
    // select ranges for the file with a partial.
    if t.path("dst/small").exists() {
        fs::remove_file(t.path("dst/small")).unwrap();
    }
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src/"), &t.s("dst/")])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "zfs-xfs")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst/file")), changed);
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 0);
    assert!(observed["range_requests"].as_u64().unwrap() > 0);
    assert_earlier_partial_removed_where_possible(&partials[0]);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn platforms_without_medium_file_offload_keep_batches() {
    let t = Tmp::new();
    write(&t.path("src/file"), &prng(1 << 20, 82));
    let out = compat_command()
        .args([
            "-a",
            "--syq-no-tcp",
            "--no-progress",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 0);
    assert_eq!(observed["range_requests"], 0);
    assert_eq!(observed["small_batches"], 1);
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn fresh_medium_failure_does_not_publish_and_changed_source_resumes() {
    let t = Tmp::new();
    let mut contents = prng(2 << 20, 83);
    write(&t.path("src/file"), &contents);
    write(
        &t.path("src/tiny"),
        b"another file enables the local sequential fallback",
    );
    let run = || {
        let mut command = compat_command();
        command
            .args([
                "-a",
                "--syq-no-tcp",
                "--no-progress",
                &t.s("src/"),
                &t.s("dst/"),
            ])
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", "local");
        command
    };
    let failed = run()
        .env("SYQ_TEST_COPY_AFTER_PLANNING", "1")
        .env("SYQ_TEST_FAIL_COPY_LOCAL_AFTER_WRITE", "1")
        .run()
        .unwrap();
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert!(stderr_of(&failed).contains("test local-copy write failure"));
    assert!(!t.path("dst/file").exists());
    let partials = partial_files(&t.path("dst"));
    assert_eq!(partials.len(), 1);
    assert_eq!(fs::metadata(&partials[0]).unwrap().len(), 1 << 20);

    contents[..1 << 20].fill(b'x');
    write(&t.path("src/file"), &contents);
    // Keep the companion pending as it may be after ENOSPC, and explicitly
    // select ranges to test reuse rather than the multi-file direct-copy path.
    if t.path("dst/tiny").exists() {
        fs::remove_file(t.path("dst/tiny")).unwrap();
    }
    let resumed = run()
        .arg("--performance-tuning=copy-path=ranges")
        .run()
        .unwrap();
    assert_output_ok(&resumed);
    assert_earlier_partial_removed_where_possible(&partials[0]);
    // Cleanup changes the containing directory's mtime. Check copied directory
    // metadata before cleanup, and compare each payload independently of donors.
    let source_dir = fs::metadata(t.path("src")).unwrap();
    let destination_dir = fs::metadata(t.path("dst")).unwrap();
    assert_eq!(source_dir.mtime(), destination_dir.mtime());
    assert_eq!(source_dir.mode() & 0o7777, destination_dir.mode() & 0o7777);
    for name in ["file", "tiny"] {
        assert_same_tree(
            &t.path(&format!("src/{name}")),
            &t.path(&format!("dst/{name}")),
        );
    }
    run_native_ok(&["clean-partials", &t.s("dst")]);
    assert!(partial_files(&t.path("dst")).is_empty());
    assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 2);
    let observed = tuning_observed(&resumed);
    assert_eq!(observed["local_whole_files"], 0);
    assert!(observed["range_requests"].as_u64().unwrap() > 0);
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_copies_without_reading_ranges_and_preserves_metadata() {
    if !macos_clone_support::available() {
        return;
    }
    for native in [false, true] {
        for tcp in [false, true] {
            let t = Tmp::new();
            let data = prng(5 << 20, 990);
            write(&t.path("src/file"), &data);
            fs::set_permissions(t.path("src/file"), fs::Permissions::from_mode(0o440)).unwrap();
            set_mtime(&t.path("src/file"), 1_600_000_000);
            let mut command = if native {
                Command::new(env!("CARGO_BIN_EXE_syq"))
            } else {
                compat_command()
            };
            if native {
                command.args(["cp", "--srcs-in", &t.s("src"), "--into", &t.s("dst")]);
            } else {
                command.args(["-a", &t.s("src/"), &t.s("dst/")]);
            }
            if !tcp {
                command.arg(if native { "--no-tcp" } else { "--syq-no-tcp" });
            }
            let out = command
                .args(["--no-progress", "--stats"])
                .env("SYQ_DEBUG", "1")
                .env("SYQ_TEST_FAIL_READ_RANGE", "1")
                .run()
                .unwrap();
            assert_output_ok(&out);
            assert_eq!(read(&t.path("dst/file")), data);
            assert_eq!(
                fs::metadata(t.path("dst/file")).unwrap().mode() & 0o777,
                0o440
            );
            assert_eq!(
                fs::metadata(t.path("dst/file")).unwrap().mtime(),
                1_600_000_000
            );
            let observed = tuning_observed(&out);
            assert_eq!(observed["local_whole_files"], 1);
            assert_eq!(observed["range_requests"], 0);
            assert!(partial_files(&t.0).is_empty());
        }
    }
}

#[cfg(all(debug_assertions, any(target_os = "linux", target_os = "macos")))]
#[test]
fn ineligible_local_copies_do_not_claim_source_capabilities() {
    let mut options = vec!["--bwlimit=1G", "--performance-tuning=copy-path=ranges"];
    if cfg!(target_os = "macos") {
        options.push("--inplace");
    }
    for option in options {
        let t = Tmp::new();
        let data = prng(5 << 20, 1234);
        write(&t.path("src"), &data);
        let out = compat_command()
            .args(["-a", "--no-progress", option, &t.s("src"), &t.s("dst")])
            .env("SYQ_TEST_REJECT_COPY_SOURCES", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), data);
    }
    // Positive control: an eligible copy really reaches the guarded
    // initializer, and a content check leaves the copy eligible.
    for option in [None, Some("--checksum")] {
        let t = Tmp::new();
        write(&t.path("src"), &prng(5 << 20, 1235));
        let out = compat_command()
            .args(["-a", "--no-progress"])
            .args(option)
            .args([&t.s("src"), &t.s("dst")])
            .env("SYQ_TEST_REJECT_COPY_SOURCES", "1")
            .run()
            .unwrap();
        assert!(!out.status.success());
        assert!(stderr_of(&out).contains("test rejected unnecessary copy-source capabilities"));
    }
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_preserves_copy_controls_and_no_preserve_metadata() {
    if !macos_clone_support::available() {
        return;
    }
    for args in [
        vec!["--inplace"],
        vec!["--bwlimit=1G"],
        vec!["--performance-tuning=copy-path=ranges"],
    ] {
        let t = Tmp::new();
        write(&t.path("src"), &prng(5 << 20, 991));
        let out = compat_command()
            .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
            .args(args)
            .env("SYQ_DEBUG", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("src")), read(&t.path("dst")));
        assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
    }
    let t = Tmp::new();
    write(&t.path("src"), &prng(5 << 20, 992));
    write(&t.path("dst"), b"old destination");
    set_mtime(&t.path("src"), 1_600_000_000);
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o640)).unwrap();
    let out = compat_command()
        .args(["--no-progress", &t.s("src"), &t.s("dst")])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_FAIL_READ_RANGE", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(tuning_observed(&out)["local_whole_files"], 1);
    assert_eq!(read(&t.path("src")), read(&t.path("dst")));
    let metadata = fs::metadata(t.path("dst")).unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o640);
    assert!(metadata.mtime() > 1_600_000_000);
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_prepublication_failures_clean_up_and_fall_back() {
    if !macos_clone_support::available() {
        return;
    }
    for (hook, errno) in [
        ("SYQ_TEST_FAIL_CLONE_AFTER_CREATE", "ENOSPC"),
        ("SYQ_TEST_FAIL_CLONE_CLEAR_FLAGS", "EPERM"),
    ] {
        let t = Tmp::new();
        let data = prng(5 << 20, 993);
        write(&t.path("src"), &data);
        write(&t.path("dst"), b"old destination");
        let out = compat_command()
            .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
            .env(hook, errno)
            .env("SYQ_DEBUG", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), data);
        assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
        assert!(tuning_observed(&out)["range_requests"].as_u64().unwrap() > 0);
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 2);
    }
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_immutable_clone_open_failure_cleans_up_and_streams() {
    if !macos_clone_support::available() {
        return;
    }
    use std::os::fd::AsRawFd;
    use std::os::macos::fs::MetadataExt;
    for flags in [libc::UF_IMMUTABLE, libc::UF_APPEND] {
        let t = Tmp::new();
        let data = prng(5 << 20, 999);
        write(&t.path("src"), &data);
        write(&t.path("dst"), b"old destination");
        let source = fs::File::open(t.path("src")).unwrap();
        assert_eq!(unsafe { libc::fchflags(source.as_raw_fd(), flags) }, 0);
        let result = compat_command()
            .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
            .env("SYQ_TEST_CLONE_OPEN_EMFILE", "EMFILE")
            .env("SYQ_TEST_CLONE_ATTEMPTS", t.path("attempts"))
            .env("SYQ_DEBUG", "1")
            .run();
        let source_flags = source.metadata().unwrap().st_flags();
        // Always unlock the source fixture before checking the child result.
        assert_eq!(unsafe { libc::fchflags(source.as_raw_fd(), 0) }, 0);
        let out = result.unwrap();
        assert_output_ok(&out);
        assert_eq!(source_flags, flags);
        assert_eq!(read(&t.path("src")), data);
        assert_eq!(read(&t.path("dst")), data);
        assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
        assert!(tuning_observed(&out)["range_requests"].as_u64().unwrap() > 0);
        assert_eq!(read(&t.path("attempts")), b"clone\n");
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 3);
    }
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_descriptor_pressure_preserves_ordinary_copy() {
    for force_ranges in [false, true] {
        let t = Tmp::new();
        let data = prng(5 << 20, 992);
        write(&t.path("source"), &data);
        let mut command = compat_command();
        command
            .args(["-a", "--no-progress", &t.s("source"), &t.s("destination")])
            .env("SYQ_DEBUG", "1")
            .env("SYQ_TEST_COPY_LOCAL_REQUESTS", t.path("requests"));
        if force_ranges {
            command.arg("--performance-tuning=copy-path=ranges");
        }
        command.arg("--performance-tuning=workers=64");
        // A fixed 64-worker copy needs current_open + 1444 slots
        // without cloning, and 192 more with it. Both copies must fit the
        // same limit; disabling an optimization must not require fewer workers.
        set_child_nofile_limit(&mut command, 1536);
        let out = command.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("destination")), data);
        assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
        assert!(tuning_observed(&out)["range_requests"].as_u64().unwrap() > 0);
        assert!(!t.path("requests").exists());
        if !force_ranges {
            assert!(stderr_of(&out)
                .contains("source descriptor budget leaves no room for clone claims"));
        }
    }
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_observations_count_only_successful_logical_bytes() {
    if !macos_clone_support::available() {
        return;
    }
    for fallback in [false, true] {
        let t = Tmp::new();
        let data = prng(5 << 20, 993);
        write(&t.path("source"), &data);
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args([
                "cp",
                "--src",
                &t.s("source"),
                "--as",
                &t.s("destination"),
                "--results",
                &t.s("results.ndjson"),
                "--no-progress",
                "--performance-tuning=workers=1",
            ])
            .env("SYQ_DEBUG", "1");
        if fallback {
            command.env("SYQ_TEST_CLONE_ERROR", "EIO");
        }
        let out = command.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("destination")), data);
        assert_eq!(
            tuning_observed(&out)["local_whole_files"],
            u64::from(!fallback)
        );
        let records: Vec<serde_json::Value> = fs::read_to_string(t.path("results.ndjson"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let activity = &records
            .iter()
            .rev()
            .find(|record| record["type"] == "progress")
            .unwrap()["activity"];
        let copied_bytes: u64 = activity["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|endpoint| endpoint["cumulative_actors"].as_array().unwrap())
            .map(|actor| actor["bytes"]["filesystem_copy"].as_u64().unwrap_or(0))
            .sum();
        assert_eq!(
            copied_bytes,
            if fallback { 0 } else { data.len() as u64 },
            "{activity}"
        );
    }
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_preserves_previous_run_partial() {
    if !macos_clone_support::available() {
        return;
    }
    let t = Tmp::new();
    let data = prng(8 << 20, 994);
    write(&t.path("src"), &data);
    let partial = interrupted_partial(&["-a", "--bwlimit=1G", &t.s("src"), &t.s("dst")], &t.0);
    write(&partial, &data[..4 << 20]);
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), data);
    assert_eq!(tuning_observed(&out)["local_whole_files"], 1);
    assert_eq!(tuning_observed(&out)["range_requests"], 0);
    assert_eq!(read(&partial), data[..4 << 20]);
    assert_eq!(partial_files(&t.0), vec![partial]);
    run_native_ok(&["clean-partials", &t.s("")]);
    assert!(partial_files(&t.0).is_empty());
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_directory_setup_failure_cleans_up_and_unsafe_mode_falls_back() {
    if !macos_clone_support::available() {
        return;
    }
    for (hook, value) in [
        ("SYQ_TEST_FAIL_CLONE_AFTER_MKDIR", "EIO"),
        ("SYQ_TEST_CLONE_PUBLIC_DIRECTORY", "1"),
    ] {
        let t = Tmp::new();
        let data = prng(5 << 20, 995);
        write(&t.path("src"), &data);
        write(&t.path("dst"), b"old destination");
        let out = compat_command()
            .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
            .env(hook, value)
            .env("SYQ_DEBUG", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), data);
        assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 2);
    }
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_volume_refusal_falls_back_across_directories() {
    if !macos_clone_support::available() {
        return;
    }
    let t = Tmp::new();
    for i in 0..4 {
        write(&t.path(&format!("src/file{i}")), &prng(5 << 20, i));
    }
    for i in 0..8 {
        write(
            &t.path(&format!("src/subdir{i}/nested/child")),
            &prng(5 << 20, i + 4),
        );
    }
    let out = compat_command()
        .args([
            "-a",
            "--syq-no-tcp",
            "--performance-tuning=workers=1",
            "--no-progress",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_TEST_CLONE_UNSUPPORTED_VOLUME", "1")
        .env("SYQ_TEST_CLONE_ATTEMPTS", t.path("attempts"))
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
    assert!(!t.path("attempts").exists());
    assert!(partial_files(&t.path("dst")).is_empty());
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_syscall_errors_are_diagnosable_and_do_not_disable_siblings() {
    if !macos_clone_support::available() {
        return;
    }
    for (error, code) in [
        ("EIO", libc::EIO),
        ("EPERM", libc::EPERM),
        ("EXDEV", libc::EXDEV),
        ("ENOTSUP", libc::ENOTSUP),
        ("ENOSYS", libc::ENOSYS),
    ] {
        for debug in [false, true] {
            for once in [false, true] {
                let t = Tmp::new();
                for i in 0..3 {
                    write(&t.path(&format!("src/file{i}")), &prng(5 << 20, i));
                }
                let mut command = compat_command();
                command
                    .args([
                        "-a",
                        "--syq-no-tcp",
                        "--performance-tuning=workers=1",
                        "--no-progress",
                        "--stats",
                        "--performance-tuning=request-size=4M",
                        &t.s("src/"),
                        &t.s("dst/"),
                    ])
                    .env("SYQ_TEST_CLONE_ERROR", error)
                    .env("SYQ_TEST_CLONE_ATTEMPTS", t.path("attempts"))
                    .env_remove("SYQ_DEBUG");
                if once {
                    command.env("SYQ_TEST_CLONE_ERROR_ONCE", t.path("failed-once"));
                }
                if debug {
                    command.env("SYQ_DEBUG", "1");
                }
                unsafe {
                    command.pre_exec(|| {
                        libc::umask(0o022);
                        Ok(())
                    });
                }
                let out = command.run().unwrap();
                assert_output_ok(&out);
                assert_same_tree(&t.path("src"), &t.path("dst"));
                assert_eq!(
                    fs::read_to_string(t.path("attempts"))
                        .unwrap()
                        .lines()
                        .count(),
                    3
                );
                assert_eq!(
                    tuning_observed(&out)["local_whole_files"],
                    if once { 2 } else { 0 }
                );
                let diagnostic = stderr_of(&out);
                let fallbacks: Vec<_> = diagnostic
                    .lines()
                    .filter(|line| line.contains("unavailable; using byte copying"))
                    .collect();
                assert_eq!(
                    fallbacks.len(),
                    if debug {
                        if once {
                            1
                        } else {
                            3
                        }
                    } else {
                        0
                    },
                    "{diagnostic}"
                );
                for line in fallbacks {
                    assert!(line.contains("clone local file"), "{line}");
                    assert!(
                        line.contains(&std::io::Error::from_raw_os_error(code).to_string()),
                        "{line}"
                    );
                    assert!(line.contains("file"), "{line}");
                }
                assert!(partial_files(&t.path("dst")).is_empty());
                assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 3);
            }
        }
    }
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_source_growth_requeues_without_a_file_error() {
    if !macos_clone_support::available() {
        return;
    }
    let t = Tmp::new();
    write(&t.path("src"), &prng(5 << 20, 996));
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = compat_command()
        .args([
            "-a",
            "--syq-no-tcp",
            "--performance-tuning=workers=1",
            "--no-progress",
            &t.s("src"),
            &t.s("dst"),
        ])
        .env("SYQ_TEST_COPY_LOCAL_READY_FILE", &ready)
        .env("SYQ_TEST_COPY_LOCAL_OPEN_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "local clone source growth");
    OpenOptions::new()
        .append(true)
        .open(t.path("src"))
        .unwrap()
        .write_all(&prng(1 << 20, 997))
        .unwrap();
    release_confinement_barrier(&continuation);
    let out = wait_for_child_output(child, std::time::Duration::from_secs(30));
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), read(&t.path("src")));
    assert!(partial_files(&t.0).is_empty());
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_medium_files_keep_batches_when_cloning_is_unavailable() {
    // This test deliberately works on non-clone-capable TMPDIRs too.
    let t = Tmp::new();
    for (i, size) in [65537, 1 << 20, 4 << 20].into_iter().enumerate() {
        write(&t.path(&format!("src/file{i}")), &prng(size, i as u64));
    }
    let out = compat_command()
        .args([
            "-a",
            "--syq-no-tcp",
            "--performance-tuning=workers=1",
            "--block-size=4M",
            "--performance-tuning=request-size=4M",
            "--no-progress",
            &t.s("src/"),
            &t.s("dst/"),
        ])
        .env("SYQ_TEST_CLONE_ERROR", "EXDEV")
        .env("SYQ_TEST_CLONE_ATTEMPTS", t.path("attempts"))
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    let observed = tuning_observed(&out);
    assert_eq!(observed["local_whole_files"], 0);
    assert_eq!(observed["range_requests"], 0);
    assert!(observed["small_batches"].as_u64().unwrap() > 0);
    assert!(!t.path("attempts").exists());
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_mkdir_permission_and_link_limits_fall_back() {
    if !macos_clone_support::available() {
        return;
    }
    for error in ["EACCES", "EPERM", "EMLINK", "EIO"] {
        let t = Tmp::new();
        write(&t.path("src"), &prng(5 << 20, 998));
        let out = compat_command()
            .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
            .env("SYQ_TEST_CLONE_MKDIR_ERROR", error)
            .env("SYQ_DEBUG", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), read(&t.path("src")));
        assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 2);
    }
    // Real ACL case: adding files is allowed, adding subdirectories is denied.
    let t = Tmp::new();
    write(&t.path("src/file"), &prng(5 << 20, 999));
    fs::create_dir(t.path("dst")).unwrap();
    assert!(Command::new("/bin/chmod")
        .args(["+a", "everyone deny add_subdirectory"])
        .arg(t.path("dst"))
        .status_guarded()
        .unwrap()
        .success());
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src/"), &t.s("dst/")])
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_same_tree(&t.path("src"), &t.path("dst"));
    assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
    assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 1);
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_reports_copy_and_cleanup_errors() {
    if !macos_clone_support::available() {
        return;
    }
    let t = Tmp::new();
    write(&t.path("src"), &prng(5 << 20, 1000));
    write(&t.path("dst"), b"old destination");
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
        .env("SYQ_TEST_FAIL_CLONE_AFTER_CREATE", "ENOSPC")
        .env("SYQ_TEST_FAIL_CLONE_CLEANUP", "EACCES")
        .run()
        .unwrap();
    assert!(!out.status.success());
    let error = stderr_of(&out);
    assert!(error.contains("No space left on device"), "{error}");
    assert!(
        error.find("test clone failure").unwrap()
            < error.find("test clone cleanup failure").unwrap(),
        "{error}"
    );
    assert_eq!(read(&t.path("dst")), b"old destination");
    assert_eq!(fs::read_dir(&t.0).unwrap().count(), 2);
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_rmdir_failure_keeps_complete_partial_for_resume() {
    if !macos_clone_support::available() {
        return;
    }
    let t = Tmp::new();
    let data = prng(5 << 20, 1003);
    write(&t.path("src"), &data);
    write(&t.path("dst"), b"old destination");
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
        .env("SYQ_TEST_FAIL_CLONE_RMDIR", "EACCES")
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(stderr_of(&out).contains("test clone staging rmdir failure"));
    assert_eq!(read(&t.path("dst")), b"old destination");
    let partials = partial_files(&t.0);
    assert_eq!(partials.len(), 1);
    assert_eq!(read(&partials[0]), data);
    let staging: Vec<_> = fs::read_dir(&t.0)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".syq-swap-")
        })
        .collect();
    assert_eq!(staging.len(), 1);
    assert_eq!(fs::read_dir(&staging[0]).unwrap().count(), 0);
    // The process has exited; remove only this test's empty staging directory.
    fs::remove_dir(&staging[0]).unwrap();
    let out = compat_command()
        .args([
            "-a",
            "--no-progress",
            "--performance-tuning=copy-path=ranges",
            &t.s("src"),
            &t.s("dst"),
        ])
        // Comparison reads the source, but a complete partial needs no payload
        // transfer or destination range writes.
        .env("SYQ_TEST_FAIL_WRITE_RANGE_NAME", "dst")
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(tuning_observed(&out)["range_requests"], 0);
    assert_eq!(read(&t.path("dst")), data);
    assert_eq!(partial_files(&t.0), partials);
    assert_eq!(read(&partials[0]), data);
    run_native_ok(&["clean-partials", &t.s("")]);
    assert!(partial_files(&t.0).is_empty());
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_strips_quarantine_without_reading_ranges() {
    use std::os::fd::AsRawFd;
    if !macos_clone_support::available() {
        return;
    }
    let t = Tmp::new();
    let data = prng(5 << 20, 1001);
    write(&t.path("src"), &data);
    let source = File::open(t.path("src")).unwrap();
    let value = b"0081;66000000;syq;";
    assert_eq!(
        unsafe {
            libc::fsetxattr(
                source.as_raw_fd(),
                c"com.apple.quarantine".as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                0,
            )
        },
        0
    );
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
        .env("SYQ_TEST_FAIL_READ_RANGE", "1")
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), data);
    assert_eq!(tuning_observed(&out)["local_whole_files"], 1);
    assert_eq!(tuning_observed(&out)["range_requests"], 0);
    let destination = File::open(t.path("dst")).unwrap();
    macos_clone_support::assert_xattr(&destination, c"com.apple.quarantine", None);
    macos_clone_support::assert_xattr(&source, c"com.apple.quarantine", Some(value));
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_compressed_source_keeps_logical_bytes_through_fallback() {
    use std::os::macos::fs::MetadataExt;
    if !macos_clone_support::available() {
        return;
    }
    let t = Tmp::new();
    let data = b"compressible test data\n".repeat(250_000);
    write(&t.path("original"), &data);
    let compressed = Command::new("/usr/bin/ditto")
        .arg("--hfsCompression")
        .args([&t.s("original"), &t.s("compressed")])
        .run()
        .unwrap();
    assert_output_ok(&compressed);
    assert_ne!(
        fs::metadata(t.path("compressed")).unwrap().st_flags() & libc::UF_COMPRESSED,
        0,
        "fixture must actually use filesystem compression"
    );
    assert_eq!(read(&t.path("compressed")), data);
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("compressed"), &t.s("dst")])
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(tuning_observed(&out)["local_whole_files"], 0);
    assert_eq!(read(&t.path("dst")), data);
    assert_eq!(read(&t.path("compressed")), data);
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_inplace_starts_full_workers_without_claims_or_requests() {
    let t = Tmp::new();
    let data = prng(8 << 20, 1100);
    write(&t.path("src"), &data);
    let mut command = compat_command();
    command
        .args(["-a", "--stats", "--no-progress", &t.s("src"), &t.s("dst")])
        .env("SYQ_TEST_REJECT_COPY_SOURCES", "1")
        .env("SYQ_TEST_COPY_LOCAL_REQUESTS", t.path("requests"));
    command.arg("--inplace");
    let out = command.run().unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), data);
    assert!(!t.path("requests").exists());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "connections: auto: settled at {0} (path {0}, peak {0})",
            expected_local_start()
        )),
        "{stdout}"
    );
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_unremovable_clone_is_a_visible_cleanup_failure() {
    if !macos_clone_support::available() {
        return;
    }
    use std::os::fd::AsRawFd;
    let t = Tmp::new();
    write(&t.path("src"), &prng(5 << 20, 1101));
    write(&t.path("dst"), b"old destination");
    let source = File::open(t.path("src")).unwrap();
    assert_eq!(
        unsafe { libc::fchflags(source.as_raw_fd(), libc::UF_IMMUTABLE) },
        0
    );
    // Model an unprivileged receiver being unable to clear a raced system flag.
    let result = compat_command()
        .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
        .env("SYQ_TEST_FAIL_CLONE_CLEAR_FLAGS", "EPERM")
        .run();
    assert_eq!(unsafe { libc::fchflags(source.as_raw_fd(), 0) }, 0);
    let swaps: Vec<_> = fs::read_dir(&t.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".syq-swap-")
        })
        .collect();
    // Restore mutability of our user-flag fixture even if assertions fail.
    for swap in &swaps {
        let clone = File::open(swap.join("data")).unwrap();
        assert_eq!(unsafe { libc::fchflags(clone.as_raw_fd(), 0) }, 0);
        fs::remove_dir_all(swap).unwrap();
    }
    let out = result.unwrap();
    assert!(!out.status.success());
    assert_eq!(swaps.len(), 1);
    let error = stderr_of(&out);
    assert!(error.contains("test clear clone flags failure"), "{error}");
    assert!(error.contains("remove unpublished clone"), "{error}");
    assert_eq!(read(&t.path("dst")), b"old destination");
}

#[cfg(all(debug_assertions, target_os = "macos"))]
#[test]
fn macos_clone_normalizes_staging_permissions_under_restrictive_umasks() {
    if !macos_clone_support::available() {
        return;
    }
    for mask in [0o022, 0o077, 0o400, 0o200, 0o100, 0o777] {
        let can_open_staging = mask & 0o100 == 0 || unsafe { libc::geteuid() } == 0;
        let t = Tmp::new();
        let data = prng(5 << 20, 1200);
        write(&t.path("src"), &data);
        fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o640)).unwrap();
        let mut command = compat_command();
        command
            .args(["-a", "--no-progress", &t.s("src"), &t.s("dst")])
            .env("SYQ_DEBUG", "1");
        if can_open_staging {
            command.env("SYQ_TEST_FAIL_READ_RANGE", "1");
        }
        // Keep the test harness and its other threads' file creation unchanged.
        unsafe {
            command.pre_exec(move || {
                libc::umask(mask);
                Ok(())
            });
        }
        let out = command.run().unwrap();
        assert_output_ok(&out);
        assert_eq!(
            tuning_observed(&out)["local_whole_files"],
            u64::from(can_open_staging),
            "umask {mask:o}: {out:?}"
        );
        assert_eq!(read(&t.path("dst")), data);
        assert_eq!(fs::metadata(t.path("dst")).unwrap().mode() & 0o777, 0o640);
        assert_eq!(fs::read_dir(&t.0).unwrap().count(), 2, "umask {mask:o}");
    }
}

#[test]
fn many_named_sources_with_several_workers_claim_every_source() {
    // Each receiver worker claims every named source (its directory and the
    // exact file) over one broker connection.
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    fs::create_dir(t.path("dst")).unwrap();
    let names: Vec<String> = (0..300).map(|index| format!("f{index:03}")).collect();
    for (index, name) in names.iter().enumerate() {
        write(&t.path("src").join(name), &prng(4096, index as u64));
    }
    let sources: Vec<String> = names
        .iter()
        .map(|name| t.path("src").join(name).to_string_lossy().into_owned())
        .collect();
    // The rejection hook exists only in debug builds.
    let cases: &[bool] = if cfg!(debug_assertions) {
        &[true, false]
    } else {
        &[false]
    };
    for &reject in cases {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--no-progress", "--performance-tuning=workers=4"])
            .args(&sources)
            .args(["--into", &t.s("dst")]);
        if reject {
            // Positive control: these workers really claim copy sources.
            command.env("SYQ_TEST_REJECT_COPY_SOURCES", "1");
            let out = command.run().unwrap();
            assert!(!out.status.success());
            assert!(stderr_of(&out).contains("test rejected unnecessary copy-source capabilities"));
            continue;
        }
        let out = command.run().unwrap();
        assert_output_ok(&out);
        for (index, name) in names.iter().enumerate() {
            assert_eq!(read(&t.path("dst").join(name)), prng(4096, index as u64));
        }
    }
}
