use super::*;

/// Run a native copy with `umask`, which is also its receiver's.
fn native_copy_with_umask(umask: libc::mode_t, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.args(args);
    unsafe {
        command.pre_exec(move || {
            libc::umask(umask);
            Ok(())
        });
    }
    command.run().unwrap()
}

fn permission_bits(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

#[cfg(target_os = "linux")]
#[test]
fn native_copies_limit_new_entries_by_a_default_acl_or_else_the_umask() {
    use std::os::unix::ffi::OsStrExt;
    // A directory's default ACL replaces the umask for new entries, whether
    // a native copy writes them in place, stages them or creates them
    // directly: one granting everyone everything lets the source's mode
    // through a restrictive umask, and a narrower one limits it below a
    // permissive umask.
    let t = Tmp::new();
    write(&t.path("src/small"), b"small");
    write(&t.path("src/large"), &prng(3 << 20, 7));
    fs::create_dir(t.path("src/directory")).unwrap();
    mkfifo(&t.path("src/fifo"));
    for name in ["small", "large", "fifo", "directory"] {
        let mode = if name == "directory" { 0o777 } else { 0o666 };
        fs::set_permissions(t.path("src").join(name), fs::Permissions::from_mode(mode)).unwrap();
    }
    // version 2; USER_OBJ, GROUP_OBJ and OTHER with these permissions.
    let acl = |permissions: [u16; 3]| {
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permissions) in [1u16, 4, 32].into_iter().zip(permissions) {
            acl.extend(tag.to_le_bytes());
            acl.extend(permissions.to_le_bytes());
            acl.extend(u32::MAX.to_le_bytes());
        }
        acl
    };
    let src = t.s("src");
    let cases = [
        (
            "permissive",
            Some(acl([7, 7, 7])),
            0o077,
            ["666", "666", "666", "777"],
        ),
        (
            "narrow",
            Some(acl([7, 5, 0])),
            0o022,
            ["640", "640", "640", "750"],
        ),
        ("none", None, 0o022, ["644", "644", "644", "755"]),
    ];
    for (default_acl, acl, umask, expected) in cases {
        for variant in ["inplace", "staged", "ranges"] {
            let dst = t.path(&format!("{default_acl}-{variant}"));
            fs::create_dir(&dst).unwrap();
            if let Some(acl) = &acl {
                let path = std::ffi::CString::new(dst.as_os_str().as_bytes()).unwrap();
                if unsafe {
                    libc::setxattr(
                        path.as_ptr(),
                        c"system.posix_acl_default".as_ptr(),
                        acl.as_ptr().cast(),
                        acl.len(),
                        0,
                    )
                } != 0
                {
                    eprintln!(
                        "skipped: this filesystem rejected a default ACL: {}",
                        std::io::Error::last_os_error()
                    );
                    return;
                }
            }
            let mut args = vec![
                "cp",
                "--no-progress",
                "--copy-metadata=specials",
                "--srcs-in",
                &src,
                "--into",
                dst.to_str().unwrap(),
            ];
            match variant {
                "inplace" => args.push("--in-place=new"),
                "ranges" => {
                    args.extend(["--in-place=new", "--performance-tuning", "copy-path=ranges"])
                }
                _ => {}
            }
            let output = native_copy_with_umask(umask, &args);
            assert_output_ok(&output);
            let modes = ["small", "large", "fifo", "directory"]
                .map(|name| format!("{:o}", permission_bits(&dst.join(name))));
            assert_eq!(modes, expected, "{default_acl} {variant}");
        }
    }
}

#[test]
fn new_read_only_directories_follow_cp_and_rsync() {
    // Without -p a new directory gets its source's mode and owner access,
    // limited by the umask. `syq rsync` removes the owner access again after
    // its contents when the source lacks it, as rsync does; native cp keeps
    // it, so a later copy can update the directory. An existing directory
    // keeps its mode.
    let t = Tmp::new();
    let names = [
        "read-only",
        "read-only/inner",
        "owner-only",
        "owner-only/inner",
    ];
    let set_modes = |root: &Path, modes: [u32; 4]| {
        // Deepest first, so the outer directories are still writable.
        for (name, mode) in names.iter().zip(modes).rev() {
            fs::set_permissions(root.join(name), fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    for name in names {
        write(&t.path("src").join(name).join("file"), b"contents");
    }
    set_modes(&t.path("src"), [0o555, 0o555, 0o500, 0o500]);
    let src = format!("{}/", t.s("src"));
    for (interface, expected) in [
        ("cp", ["755", "755", "700", "700"]),
        ("rsync", ["755", "555", "500", "500"]),
    ] {
        let dst = t.path(interface);
        fs::create_dir_all(dst.join("read-only")).unwrap();
        fs::set_permissions(dst.join("read-only"), fs::Permissions::from_mode(0o755)).unwrap();
        let dst_arg = format!("{}/", dst.display());
        let args = match interface {
            "cp" => vec!["cp", "--no-progress", "--srcs-in", &src, "--into", &dst_arg],
            _ => vec!["rsync", "-r", &src, &dst_arg],
        };
        let output = native_copy_with_umask(0o022, &args);
        assert_output_ok(&output);
        assert_eq!(read(&dst.join("owner-only/inner/file")), b"contents");
        let modes = names.map(|name| format!("{:o}", permission_bits(&dst.join(name))));
        assert_eq!(modes, expected, "{interface}: {names:?}");
        set_modes(&dst, [0o755; 4]);
    }
    // A destination root this copy creates for a source directory follows
    // the same rules, except that native cp creates the destination of
    // --srcs-in with the default mode; one that only contains named sources
    // keeps the default too.
    let read_only = t.s("src/read-only");
    let owner_only = format!("{}/", t.s("src/owner-only"));
    let roots = [
        (
            "cp-as",
            vec!["cp", "--no-progress", &read_only, "--as"],
            "755",
        ),
        ("rsync-contents", vec!["rsync", "-r", &owner_only], "500"),
        // Hard links make the copy create the root after its scan.
        (
            "rsync-contents-hardlinks",
            vec!["rsync", "-r", "-H", &owner_only],
            "500",
        ),
        (
            "cp-srcs-in",
            vec!["cp", "--no-progress", "--srcs-in", &owner_only, "--into"],
            "755",
        ),
        (
            "cp-into",
            vec!["cp", "--no-progress", &read_only, "--into"],
            "755",
        ),
    ];
    for (name, mut args, expected) in roots {
        let root = t.path(name);
        let root_arg = format!("{}/", root.display());
        args.push(&root_arg);
        let output = native_copy_with_umask(0o022, &args);
        assert_output_ok(&output);
        assert_eq!(format!("{:o}", permission_bits(&root)), expected, "{name}");
        if name == "cp-into" {
            assert_eq!(permission_bits(&root.join("read-only")), 0o755, "{name}");
            fs::set_permissions(
                root.join("read-only/inner"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            fs::set_permissions(root.join("read-only"), fs::Permissions::from_mode(0o755)).unwrap();
        } else {
            fs::set_permissions(root.join("inner"), fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    set_modes(&t.path("src"), [0o755; 4]);
}

#[test]
fn in_place_updates_keep_existing_set_id_bits() {
    // Writing to a file clears its set-ID bits; without -p an existing
    // file keeps its whole mode, so the copy restores them.
    let t = Tmp::new();
    for (name, size) in [("small", 100), ("large", 3 << 20)] {
        write(&t.path("src").join(name), &prng(size, 1));
    }
    let src = t.s("src");
    for variant in ["automatic", "ranges"] {
        let dst = t.path(variant);
        for (name, size, mode) in [("small", 100, 0o4755), ("large", 3 << 20, 0o2755)] {
            write(&dst.join(name), &prng(size, 2));
            fs::set_permissions(dst.join(name), fs::Permissions::from_mode(mode)).unwrap();
        }
        let mut args = vec![
            "cp",
            "--no-progress",
            "--in-place=new",
            "--srcs-in",
            &src,
            "--into",
            dst.to_str().unwrap(),
        ];
        if variant == "ranges" {
            args.extend(["--performance-tuning", "copy-path=ranges"]);
        }
        let output = native_copy_with_umask(0o022, &args);
        assert_output_ok(&output);
        for name in ["small", "large"] {
            assert_eq!(read(&dst.join(name)), read(&t.path("src").join(name)));
        }
        let modes =
            ["small", "large"].map(|name| format!("{name} {:o}", permission_bits(&dst.join(name))));
        assert_eq!(modes, ["small 4755", "large 2755"], "{variant}");
    }
}

/// A copy without -p that replaces a file with set-ID bits gives the new
/// file that file's mode, keeping each set-ID bit only with the owner or
/// group it is for. The new file is this process's, in its group, so it
/// keeps the setuid bit of a file of its own and loses the setgid bit of
/// one in another of its groups: through `syq cp`, `syq rsync`,
/// `--in-place=update`, which replaces such a file, and a stream
/// (`--src-fd`).
#[test]
fn replacements_keep_set_id_bits_only_with_their_owner_and_group() {
    let Some(group) = another_group() else {
        eprintln!("skipped: this process has no second group");
        return;
    };
    let t = Tmp::new();
    for (name, size) in [("small", 100), ("large", 3 << 20), ("ours", 100)] {
        write(&t.path("src").join(name), &prng(size, 1));
        fs::set_permissions(t.path("src").join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let src = t.s("src");
    // name, group, mode, mode after the copy; a stream writes only "stream"
    let files = [
        ("small", Some(group), 0o6755, 0o4755),
        ("large", Some(group), 0o6755, 0o4755),
        ("stream", Some(group), 0o6755, 0o4755),
        ("ours", None, 0o6755, 0o6755),
    ];
    for variant in ["cp", "rsync", "in-place-update", "stream"] {
        let dst = t.path(variant);
        fs::create_dir(&dst).unwrap();
        // New files take this process's group here.
        std::os::unix::fs::chown(&dst, None, Some(unsafe { libc::getegid() })).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
        let compared = files
            .into_iter()
            .filter(|(name, ..)| (variant == "stream") == (*name == "stream"));
        for (name, group, mode, _) in compared.clone() {
            let size = if name == "large" { 3 << 20 } else { 100 };
            write(&dst.join(name), &prng(size, 2));
            std::os::unix::fs::chown(dst.join(name), None, group).unwrap();
            fs::set_permissions(dst.join(name), fs::Permissions::from_mode(mode)).unwrap();
        }
        let dst_s = dst.to_str().unwrap();
        let output = match variant {
            "cp" => {
                native_copy_with_umask(0o022, &["cp", "-q", "--srcs-in", &src, "--into", dst_s])
            }
            "rsync" => syq(&["-r", &format!("{src}/"), &format!("{dst_s}/")]),
            "in-place-update" => native_copy_with_umask(
                0o022,
                &[
                    "cp",
                    "-q",
                    "--in-place=update",
                    "--srcs-in",
                    &src,
                    "--into",
                    dst_s,
                ],
            ),
            _ => syq_cp_in(
                &dst,
                &["-q", "--src-fd", "0", "--as", "stream"],
                Some(&prng(100, 4)),
            ),
        };
        assert_output_ok(&output);
        for (name, _, _, expected) in compared {
            assert_eq!(
                permission_bits(&dst.join(name)),
                expected,
                "{variant} {name}"
            );
        }
    }
}

/// On Linux a new file takes this process's group, not that of a
/// directory that is not setgid: replacing a file of this process's group
/// in a directory of another group keeps its setgid bit, small or large.
#[cfg(target_os = "linux")]
#[test]
fn replacements_in_another_groups_directory_keep_setgid_for_their_own_group() {
    let Some(group) = another_group() else {
        eprintln!("skipped: this process has no second group");
        return;
    };
    let t = Tmp::new();
    let dst = t.path("dst");
    fs::create_dir(&dst).unwrap();
    std::os::unix::fs::chown(&dst, None, Some(group)).unwrap();
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
    let own_group = unsafe { libc::getegid() };
    // Check whether this filesystem uses BSD/grpid group inheritance (ext4
    // `-o grpid`), in which case newly created files inherit `dst`'s `group`
    // rather than `own_group` and a replacement drops `setgid`.
    let probe = dst.join(".group-probe");
    write(&probe, b"");
    let expected_mode = if fs::metadata(&probe).unwrap().gid() == own_group {
        0o6755
    } else {
        0o4755
    };
    fs::remove_file(&probe).unwrap();
    for (name, size) in [("small", 100), ("large", 3 << 20)] {
        write(&t.path("src").join(name), &prng(size, 1));
        write(&dst.join(name), &prng(size, 2));
        std::os::unix::fs::chown(dst.join(name), None, Some(own_group)).unwrap();
        fs::set_permissions(dst.join(name), fs::Permissions::from_mode(0o6755)).unwrap();
        set_mtime(&dst.join(name), 1_600_000_000);
    }
    let output = native_copy_with_umask(
        0o022,
        &[
            "cp",
            "-q",
            "--srcs-in",
            &t.s("src"),
            "--into",
            dst.to_str().unwrap(),
        ],
    );
    assert_output_ok(&output);
    for name in ["small", "large"] {
        assert_eq!(read(&dst.join(name)), read(&t.path("src").join(name)));
        assert_eq!(permission_bits(&dst.join(name)), expected_mode, "{name}");
    }
}

/// The default ACL of `directory`, as the kernel stores one: (tag,
/// permissions, id) entries.
#[cfg(target_os = "linux")]
fn set_default_acl(directory: &Path, entries: &[(u16, u16, u32)]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in entries {
        acl.extend(tag.to_le_bytes());
        acl.extend(permissions.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    let path = std::ffi::CString::new(directory.as_os_str().as_bytes()).unwrap();
    let set = unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"system.posix_acl_default".as_ptr(),
            acl.as_ptr().cast(),
            acl.len(),
            0,
        )
    };
    if set != 0 {
        eprintln!(
            "skipped: this filesystem rejected a default ACL: {}",
            std::io::Error::last_os_error()
        );
    }
    set == 0
}

/// How an in-place copy of one file is run: batched, in ranges, or as a
/// local whole-file copy, and stopped after the file is created and
/// written to, or run to the end.
#[cfg(all(debug_assertions, target_os = "linux"))]
struct InplaceRun<'a> {
    args: &'a [&'a str],
    path: &'a str,
    stopped: bool,
}

#[cfg(all(debug_assertions, target_os = "linux"))]
impl InplaceRun<'_> {
    /// The source file's name and size for the path.
    fn source(&self) -> (&'static str, usize) {
        if self.path == "batched" {
            ("small", 100)
        } else {
            ("large", 3 << 20)
        }
    }

    /// Run the copy into `dst` and return the destination file's mode,
    /// observed while a stopped run holds or after it fails.
    fn run(&self, t: &Tmp, dst: &Path) -> u32 {
        let (name, _) = self.source();
        let context = format!("{:?}, {}, stopped={}", self.args, self.path, self.stopped);
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args(self.args).arg("--no-progress");
        if self.args[0] == "cp" {
            command.args(["--srcs-in", &t.s("src"), "--into", dst.to_str().unwrap()]);
        } else {
            command.args([format!("{}/", t.s("src")), format!("{}/", dst.display())]);
        }
        if self.path == "ranges" {
            command.args(["--performance-tuning", "copy-path=ranges"]);
        }
        let (ready, resume) = (t.path("written"), t.path("continue"));
        let _ = fs::remove_file(&ready);
        let _ = fs::remove_file(&resume);
        if self.stopped {
            match self.path {
                "batched" => command.env("SYQ_TEST_FAIL_INPLACE_PUT", "1"),
                "ranges" => command.env("SYQ_TEST_FAIL_WRITE_RANGE_NAME", name),
                _ => command
                    .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
                    .env("SYQ_TEST_COPY_LOCAL_FS", "local")
                    .env("SYQ_TEST_COPY_LOCAL_WRITTEN_FILE", &ready)
                    .env("SYQ_TEST_COPY_LOCAL_CONTINUE_FILE", &resume),
            };
        }
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o022);
                Ok(())
            });
        }
        let file = dst.join(name);
        if self.stopped && self.path == "local" {
            let mut child = command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            wait_for(
                "the local copy's first write",
                std::time::Duration::from_secs(30),
                || ready.exists() || child.try_wait().unwrap().is_some(),
            );
            assert!(ready.exists(), "{context}: no local copy was held");
            let observed = permission_bits(&file);
            write(&resume, b"continue");
            assert_output_ok(&child.wait_with_output().unwrap());
            return observed;
        }
        let output = command.run().unwrap();
        assert_eq!(
            output.status.success(),
            !self.stopped,
            "{context}: {}",
            stderr_of(&output)
        );
        if !self.stopped {
            assert_eq!(read(&file), read(&t.path("src").join(name)), "{context}");
        }
        permission_bits(&file)
    }
}

/// A source tree of one `0644` file for `run`, and a second file that lets a
/// local copy write its file sequentially.
#[cfg(all(debug_assertions, target_os = "linux"))]
fn inplace_source(t: &Tmp, run: &InplaceRun<'_>) {
    let (name, size) = run.source();
    write(&t.path("src").join(name), &prng(size, 5));
    fs::set_permissions(t.path("src").join(name), fs::Permissions::from_mode(0o644)).unwrap();
    write(&t.path("src/other"), b"other");
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn new_in_place_files_are_written_private_until_their_group_or_acl_is_set() {
    // A file --inplace creates gets its copied group or ACL only when it is
    // finalized. Until then its group bits would let the group it was
    // created with read it, when that group is not its final one, or, as
    // the mask of an ACL it inherited, the named user of its directory's
    // default ACL. Each stopped run is held, or fails its writes, after the
    // file is created and written to.
    // USER_OBJ rwx, USER 12345 rwx, GROUP_OBJ r-x, MASK rwx, OTHER r-x.
    let named = [
        (1, 7, u32::MAX),
        (2, 7, 12345),
        (4, 5, u32::MAX),
        (16, 7, u32::MAX),
        (32, 5, u32::MAX),
    ];
    let group = crate::directory_privacy::other_group();
    if group.is_none() {
        eprintln!("skipped the group change: this process has no other group");
    }
    for metadata in ["ownership", "acls"] {
        if metadata == "ownership" && group.is_none() {
            continue;
        }
        for path in ["batched", "ranges", "local"] {
            let t = Tmp::new();
            let copy_metadata = format!("--copy-metadata={metadata}");
            let args = ["cp", "--in-place=new", copy_metadata.as_str()];
            for stopped in [true, false] {
                let run = InplaceRun {
                    args: &args,
                    path,
                    stopped,
                };
                inplace_source(&t, &run);
                if let Some(group) = group.filter(|_| metadata == "ownership") {
                    let (name, _) = run.source();
                    std::os::unix::fs::chown(t.path("src").join(name), None, Some(group)).unwrap();
                }
                let dst = t.path(if stopped { "stopped" } else { "finished" });
                fs::create_dir(&dst).unwrap();
                if metadata == "acls" && !set_default_acl(&dst, &named) {
                    return;
                }
                let context = format!("{metadata}, {path}, stopped={stopped}");
                let observed = run.run(&t, &dst);
                if stopped {
                    assert_eq!(observed & 0o077, 0, "{context}: {observed:o}");
                } else {
                    assert_eq!(observed, 0o644, "{context}: {observed:o}");
                    if let Some(group) = group.filter(|_| metadata == "ownership") {
                        let (name, _) = run.source();
                        assert_eq!(fs::metadata(dst.join(name)).unwrap().gid(), group);
                    }
                }
            }
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn an_interrupted_in_place_copy_that_keeps_the_group_ends_with_the_normal_mode() {
    // A new in-place file whose copied group is the one it is created with
    // has its final mode from the start, so a copy stopped part way, and the
    // copy that then finishes it, leave it as an uninterrupted copy does.
    let commands: [&[&str]; 2] = [
        &["cp", "--in-place=new", "--copy-metadata=ownership"],
        &["rsync", "-rg", "--inplace"],
    ];
    for args in commands {
        for path in ["batched", "ranges"] {
            let t = Tmp::new();
            let context = format!("{args:?}, {path}");
            let stopped = InplaceRun {
                args,
                path,
                stopped: true,
            };
            inplace_source(&t, &stopped);
            let dst = t.path("dst");
            fs::create_dir(&dst).unwrap();
            assert_eq!(stopped.run(&t, &dst), 0o644, "{context}: stopped");
            let rerun = InplaceRun {
                args,
                path,
                stopped: false,
            };
            assert_eq!(rerun.run(&t, &dst), 0o644, "{context}: rerun");
        }
    }
}

#[test]
fn new_remote_entries_use_the_receivers_umask() {
    // The copy runs with umask 022 and its receiver with 077: without -p,
    // new entries get the source's permission bits limited by the
    // receiver's umask, and an existing file keeps its mode.
    let t = Tmp::new();
    write(&t.path("src/file"), b"new");
    write(&t.path("src/existing"), b"new");
    fs::create_dir(t.path("src/directory")).unwrap();
    fs::set_permissions(t.path("src/file"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(t.path("src/existing"), fs::Permissions::from_mode(0o644)).unwrap();
    write(&t.path("dst/existing"), b"older");
    fs::set_permissions(t.path("dst/existing"), fs::Permissions::from_mode(0o640)).unwrap();
    let rsh = fake_rsh(&t);
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .env("FAKE_REMOTE_HOME", &t.0)
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("FAKE_REMOTE_UMASK", "077")
        .args(["cp", "--rsh"])
        .arg(&rsh)
        .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "--no-progress"])
        .args([
            "--srcs-in",
            &t.s("src"),
            "--to",
            "127.0.0.1",
            "--into",
            &t.s("dst"),
        ]);
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o022);
            Ok(())
        });
    }
    let output = command.run().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for path in ["dst/file", "dst/existing"] {
        assert_eq!(fs::read(t.path(path)).unwrap(), b"new", "{path}");
    }
    for (path, mode) in [
        ("dst/file", 0o700),
        ("dst/directory", 0o700),
        ("dst/existing", 0o640),
    ] {
        assert_eq!(
            fs::metadata(t.path(path)).unwrap().mode() & 0o7777,
            mode,
            "{path}"
        );
    }
}

#[test]
fn native_preserve_specials_copies_or_visibly_skips_socket_nodes() {
    let t = Tmp::new();
    write(&t.path("src/nested/ordinary"), b"ordinary");
    let _source_socket =
        std::os::unix::net::UnixListener::bind(t.path("src/nested/socket")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--copy-metadata=specials",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
            "--no-progress",
        ])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dst/nested/ordinary")), b"ordinary");

    #[cfg(target_os = "linux")]
    assert!(fs::symlink_metadata(t.path("dst/nested/socket"))
        .unwrap()
        .file_type()
        .is_socket());

    #[cfg(target_os = "macos")]
    {
        assert!(!t.path("dst/nested/socket").exists());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("skipping socket"), "{stderr}");
        assert!(stderr.contains("confined destination"), "{stderr}");
    }
}

// Pinning a mode-000 file without opening it needs Linux `O_PATH`; macOS
// `O_EVTONLY` still fails the permission check, so the copy fails visibly.
#[cfg(target_os = "linux")]
#[test]
fn archive_copies_mode_zero_empty_file_without_opening_source() {
    let t = Tmp::new();
    let src = t.path("src/empty");
    write(&src, b"");
    fs::set_permissions(&src, fs::Permissions::from_mode(0o000)).unwrap();

    let output = run_ok(&["-a", "--stats", &t.s("src/empty"), &t.s("dst/empty")]);

    let dst = fs::metadata(t.path("dst/empty")).unwrap();
    assert_eq!(dst.len(), 0);
    assert_eq!(dst.mode() & 0o777, 0);
    assert!(
        output.contains("connections: auto: settled at 1 (path 1, peak 1)"),
        "{output}"
    );
}

#[test]
fn metadata_preserved_with_archive() {
    let t = Tmp::new();
    make_tree(&t.path("src"));
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    let d = t.path("dst");
    // Explicit spot checks in addition to the tree comparison.
    let md = fs::metadata(d.join("hello.txt")).unwrap();
    assert_eq!(md.mode() & 0o777, 0o640);
    assert_eq!(md.mtime(), 1_577_934_245);
    assert_eq!(fs::metadata(d.join("a")).unwrap().mode() & 0o777, 0o750);
    assert_eq!(
        fs::read_link(d.join("badlink")).unwrap(),
        PathBuf::from("/nonexistent/target")
    );
    assert_eq!(
        fs::read_link(d.join("link")).unwrap(),
        PathBuf::from("hello.txt")
    );
    assert!(std::os::unix::fs::FileTypeExt::is_fifo(
        &fs::symlink_metadata(d.join("fifo")).unwrap().file_type()
    ));
    assert_eq!(fs::metadata(d.join("a/b/c/zero")).unwrap().len(), 0);
    assert!(d.join("empty").is_dir());
    assert_eq!(fs::read_dir(d.join("empty")).unwrap().count(), 0);
    // Directory mtimes survive their children being written.
    assert_eq!(
        fs::metadata(d.join("a")).unwrap().mtime(),
        1_577_934_245 + 5
    );
    assert_eq!(
        fs::metadata(d.join("a/b")).unwrap().mtime(),
        1_577_934_245 + 4
    );
    assert_eq!(
        fs::metadata(d.join("a/b/c")).unwrap().mtime(),
        1_577_934_245 + 3
    );
    assert_eq!(
        fs::metadata(d.join("empty")).unwrap().mtime(),
        1_577_934_245 + 6
    );
    assert_eq!(fs::metadata(&d).unwrap().mtime(), 1_577_934_245 + 7);
    assert_same_tree(&t.path("src"), &d);
}

#[test]
fn no_op_copy_does_not_mutate_directory_metadata() {
    let t = Tmp::new();
    write(&t.path("src/nested/file"), b"same");
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    let before: Vec<(i64, i64)> = [
        t.path("dst"),
        t.path("dst/nested"),
        t.path("dst/nested/file"),
    ]
    .iter()
    .map(|path| {
        let metadata = fs::symlink_metadata(path).unwrap();
        (metadata.ctime(), metadata.ctime_nsec())
    })
    .collect();

    std::thread::sleep(std::time::Duration::from_millis(10));
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    let after: Vec<(i64, i64)> = [
        t.path("dst"),
        t.path("dst/nested"),
        t.path("dst/nested/file"),
    ]
    .iter()
    .map(|path| {
        let metadata = fs::symlink_metadata(path).unwrap();
        (metadata.ctime(), metadata.ctime_nsec())
    })
    .collect();

    assert_eq!(after, before);
}

#[test]
fn skip_reconciles_mode() {
    let t = Tmp::new();
    write(&t.path("src"), b"data");
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::copy(t.path("src"), t.path("dst")).unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o644)).unwrap();
    set_mtime(&t.path("src"), 1_000_000_000);
    set_mtime(&t.path("dst"), 1_000_000_000);
    // content is skipped, but -a must still fix the mode
    run_ok(&["-a", &t.s("src"), &t.s("dst")]);
    let m = fs::symlink_metadata(t.path("dst")).unwrap().mode() & 0o777;
    assert_eq!(m, 0o600, "mode should be reconciled on skip");
}

#[test]
fn archive_into_readonly_dest_dir() {
    let t = Tmp::new();
    write(&t.path("src/sub/f"), b"hi");
    run_ok(&["-a", &t.s("src"), &t.s("d")]);
    fs::set_permissions(t.path("d/src"), fs::Permissions::from_mode(0o555)).unwrap();
    write(&t.path("src/sub/g"), b"more");
    run_ok(&["-a", &t.s("src/"), &t.s("d/src/")]);
    assert_eq!(read(&t.path("d/src/sub/g")), b"more");
}

#[test]
fn control_file_names_preserve_non_utf8_bytes() {
    if !filesystem_accepts_non_utf8_names() {
        eprintln!("skipping: this filesystem rejects file names that are not valid UTF-8");
        return;
    }
    let t = Tmp::new();
    write(&t.path("src/keep"), b"keep");
    write(&t.path("src/drop"), b"drop");
    let rules = t
        .path("")
        .join(std::ffi::OsString::from_vec(b"rules-\xff".to_vec()));
    let list = t
        .path("")
        .join(std::ffi::OsString::from_vec(b"list-\xfe".to_vec()));
    write(&rules, b"drop\n");
    write(&list, b"keep\n");

    let native = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["cp", "--ignore-from"])
        .arg(&rules)
        .arg("--srcs-in")
        .arg(t.path("src"))
        .arg("--into")
        .arg(t.path("native"))
        .arg("-q")
        .run()
        .unwrap();
    assert_output_ok(&native);
    assert_eq!(listing(&t.path("native")), ["keep"]);

    let compatible = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["rsync", "-a", "--syq-ignore-from"])
        .arg(&rules)
        .arg(t.s("src/"))
        .arg(t.path("compatible"))
        .arg("--no-progress")
        .run()
        .unwrap();
    assert_output_ok(&compatible);
    assert_eq!(listing(&t.path("compatible")), ["keep"]);

    let listed = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["rsync", "-a", "--files-from"])
        .arg(&list)
        .arg(t.path("src"))
        .arg(t.path("listed"))
        .arg("--no-progress")
        .run()
        .unwrap();
    assert_output_ok(&listed);
    assert_eq!(listing(&t.path("listed")), ["keep"]);
}

// A read-only source root: the copy succeeds, the root ends up 0555, and a
// rerun into the now read-only destination works too.
#[test]
fn readonly_root_copies_and_reruns() {
    let t = Tmp::new();
    write(&t.path("src/f"), b"data");
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o555)).unwrap();
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(fs::metadata(t.path("dst")).unwrap().mode() & 0o777, 0o555);
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(fs::metadata(t.path("dst")).unwrap().mode() & 0o777, 0o555);
    // No implicit history: deleting a destination file makes the next run
    // restore it from the read-only source.
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_file(t.path("dst/f")).unwrap();
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(read(&t.path("dst/f")), b"data");
}

#[test]
fn native_copies_need_no_writable_source_or_home() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    write(&t.path("source/nested/file"), b"read-only source");
    for directory in ["home", "home/.cache", "home/.config"] {
        fs::create_dir_all(t.path(directory)).unwrap();
    }
    fs::set_permissions(
        t.path("source/nested/file"),
        fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    for directory in [
        "source/nested",
        "source",
        "home/.cache",
        "home/.config",
        "home",
    ] {
        fs::set_permissions(t.path(directory), fs::Permissions::from_mode(0o555)).unwrap();
    }
    for route in ["local", "push", "pull"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args([
                "cp",
                "--no-progress",
                "--no-tcp",
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--rsh",
                ssh.to_str().unwrap(),
                "--performance-tuning",
                "workers=1",
            ])
            .env("HOME", t.path("home"))
            .env("XDG_CACHE_HOME", t.path("home/.cache"))
            .env("XDG_CONFIG_HOME", t.path("home/.config"))
            .env("FAKE_REMOTE_HOME", t.path("home"))
            .env("FAKE_REMOTE_BIN", t.path("bin"))
            .env("FAKE_RSH_LOG", t.path("ssh.log"));
        if route == "pull" {
            command.args(["--from", "host"]);
        }
        command.args(["--srcs-in", &t.s("source")]);
        if route == "push" {
            command.args(["--to", "host"]);
        }
        command.args(["--into", &t.s(&format!("destination-{route}"))]);
        let output = command.run().unwrap();
        assert_output_ok(&output);
        assert_eq!(
            read(&t.path(&format!("destination-{route}/nested/file"))),
            b"read-only source"
        );
    }
    assert_eq!(read(&t.path("source/nested/file")), b"read-only source");
    assert_eq!(listing(&t.path("source")), ["nested", "nested/file"]);
    assert_eq!(
        fs::metadata(t.path("source/nested/file")).unwrap().mode() & 0o777,
        0o444
    );
    assert_eq!(
        fs::metadata(t.path("source")).unwrap().mode() & 0o777,
        0o555
    );
    assert_eq!(fs::read_dir(t.path("home/.cache")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(t.path("home/.config")).unwrap().count(), 0);
}

// Optional caches live under the home directory, but syq never creates the
// home directory itself.
#[test]
fn copies_do_not_create_a_missing_home() {
    let t = Tmp::new();
    fake_ssh(&t);
    write(&t.path("source/file"), b"no home");
    for route in ["local", "push"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args([
                "cp",
                "--no-progress",
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
            ])
            .env("HOME", t.path("missing-home"))
            .env_remove("XDG_CACHE_HOME")
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("PATH", format!("{}:/usr/bin:/bin", t.s("bin")))
            .env("FAKE_REMOTE_HOME", t.path("missing-home"))
            .env("FAKE_REMOTE_BIN", t.path("bin"))
            .env("FAKE_RSH_LOG", t.path("ssh.log"));
        command.args(["--srcs-in", &t.s("source")]);
        if route == "push" {
            command.args(["--to", "host"]);
        }
        command.args(["--into", &t.s(&format!("destination-{route}"))]);
        let output = command.run().unwrap();
        assert_output_ok(&output);
        assert_eq!(
            read(&t.path(&format!("destination-{route}/file"))),
            b"no home"
        );
    }
    assert!(!t.path("missing-home").exists());
}

// Several content sources map onto the destination root; the last one's
// metadata wins, as for any other directory.
#[test]
fn multiple_content_sources_root_meta() {
    let t = Tmp::new();
    write(&t.path("A/a"), b"a");
    write(&t.path("B/b"), b"b");
    fs::set_permissions(t.path("A"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(t.path("B"), fs::Permissions::from_mode(0o555)).unwrap();
    run_ok(&["-a", &t.s("A/"), &t.s("B/"), &t.s("dest/")]);
    assert_eq!(fs::metadata(t.path("dest")).unwrap().mode() & 0o777, 0o555);
    assert_eq!(read(&t.path("dest/a")), b"a");
    assert_eq!(read(&t.path("dest/b")), b"b");
}

// Directories syq had to open up (no owner write bit) get their own mode back
// at the end when nothing else sets it (no -p); with -p the source mode wins.
#[test]
fn opened_up_directories_get_their_mode_back() {
    let t = Tmp::new();
    write(&t.path("src/sub/f"), b"data");
    fs::set_permissions(t.path("src/sub"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(t.path("dst/sub")).unwrap();
    fs::set_permissions(t.path("dst/sub"), fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o555)).unwrap();
    run_ok(&["-r", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(read(&t.path("dst/sub/f")), b"data");
    assert_eq!(
        fs::metadata(t.path("dst/sub")).unwrap().mode() & 0o777,
        0o555
    );
    assert_eq!(fs::metadata(t.path("dst")).unwrap().mode() & 0o777, 0o555);
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(
        fs::metadata(t.path("dst/sub")).unwrap().mode() & 0o777,
        0o755
    );
}

// A directory metadata failure is a copy error (exit 23), not a footnote.
#[cfg(debug_assertions)]
#[test]
fn root_meta_failure_is_visible() {
    let t = Tmp::new();
    write(&t.path("src/f"), b"data");
    let out = compat_command()
        .args(["-a", "--no-progress", &t.s("src/"), &t.s("dst")])
        .env("SYQ_TEST_FAIL_SETMETA", "dst")
        .run()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(23), "stderr: {err}");
    assert!(err.contains("injected"), "stderr: {err}");
    assert_eq!(read(&t.path("dst/f")), b"data");
}

// A dry run creates nothing, not even the destination directory.
#[test]
fn dry_run_creates_nothing() {
    let t = Tmp::new();
    write(&t.path("src/f"), b"data");
    let out = syq(&["-a", "-n", &t.s("src/"), &t.s("dst/")]);
    assert!(out.status.success());
    assert!(
        !t.path("dst").exists(),
        "--dry-run must not create the destination"
    );
}

#[test]
fn three_claimants_are_validated_as_a_group() {
    let t = Tmp::new();
    write(&t.path("dst/x"), b"dest content");
    fs::create_dir_all(t.path("a")).unwrap();
    fs::hard_link(t.path("dst/x"), t.path("a/x")).unwrap();
    write(&t.path("b/x"), b"from b");
    write(&t.path("c/x"), b"from c");
    // a/x is the destination file; b/x and c/x are two different contents.
    let out = syq(&["-r", &t.s("a/"), &t.s("b/"), &t.s("c/"), &t.s("dst")]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(stderr_of(&out).contains("3 sources map to the same destination"));
    assert_eq!(read(&t.path("dst/x")), b"dest content");
    // Even one other content is a conflict: dst/x was named as a source.
    let out = syq(&["-r", &t.s("b/"), &t.s("a/"), &t.s("dst")]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(read(&t.path("dst/x")), b"dest content");
}

#[test]
fn native_cp_activity_covers_short_copies_and_preserves_terminal_order() {
    let t = Tmp::new();
    write(&t.path("src/a"), &vec![7; 2 * 1024 * 1024]);
    let out = syq_cp_in(
        &t.path(""),
        &[
            "--srcs-in",
            "src",
            "--into",
            "dst",
            "--results",
            "activity.ndjson",
            "--stats",
            "--no-progress",
        ],
        None,
    );
    assert!(out.status.success(), "{}", stderr_of(&out));
    assert_eq!(read(&t.path("src/a")), read(&t.path("dst/a")));
    let content = String::from_utf8(read(&t.path("activity.ndjson"))).unwrap();
    assert_automation_stream(&automation_validator(), &content, "activity copy");
    let records: Vec<serde_json::Value> = content
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.last().unwrap()["type"], "result");
    let activity = &records
        .iter()
        .rev()
        .find(|r| r["type"] == "progress")
        .unwrap()["activity"];
    assert!(activity["workers"]["observed"].as_u64().unwrap() > 0);
    assert_eq!(activity["workers"]["active"], 0);
    let fractions = activity["workers"]["cumulative_fractions"]
        .as_object()
        .unwrap();
    assert!((fractions.values().map(|v| v.as_f64().unwrap()).sum::<f64>() - 1.0).abs() < 1e-9);
    assert!(activity["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["actors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["observed_ns"].as_u64().unwrap() > 0)));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("Observed worker time:"), "{stderr}");
    assert!(stderr.contains("worker 0 (process "), "{stderr}");
    assert!(stderr.contains("bytes"), "{stderr}");
    assert!(stderr.contains("CPU: user"), "{stderr}");
    assert!(!stderr.contains("1 workers"), "{stderr}");
}

#[test]
fn forgetting_offline_owner_recreates_missing_lock() {
    let t = Tmp::new();
    write(&t.path(".syq-destinations-v3/laptop.owner"), b"{}");
    fs::set_permissions(
        t.path(".syq-destinations-v3"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args(["persist", "destinations", "forget", "laptop"])
        .env("HOME", t.path(""))
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .capture_output()
        .unwrap();
    assert_output_ok(&output);
    assert!(!t.path(".syq-destinations-v3/laptop.owner").exists());
    assert_eq!(
        fs::metadata(t.path(".syq-destinations-v3/laptop.lock"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
}

#[test]
fn native_only_new_stamps_its_new_destination_root() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for deferred in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/sub/file"), b"new");
        for path in ["src", "src/sub"] {
            fs::set_permissions(t.path(path), fs::Permissions::from_mode(0o750)).unwrap();
            set_mtime(&t.path(path), 1_500_000_000);
        }
        let src = t.s("src");
        let dst = t.s("dst");
        let extra = t.s("extra");
        let mut args = vec![
            "cp",
            "--if-exists=keep",
            "--copy-metadata=permissions",
            "--srcs-in",
            &src,
            "--into",
            &dst,
        ];
        if deferred {
            write(&t.path("extra"), b"extra");
            args.splice(5..5, ["--src", &extra]);
        }
        run_native_ok(&args);
        for path in ["dst", "dst/sub"] {
            let metadata = fs::metadata(t.path(path)).unwrap();
            assert_eq!(metadata.mode() & 0o777, 0o750, "{path}");
            assert_eq!(metadata.mtime(), 1_500_000_000, "{path}");
        }
        fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o711)).unwrap();
        set_mtime(&t.path("dst"), 1_600_000_000);
        run_native_ok(&args);
        let metadata = fs::metadata(t.path("dst")).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o711);
        assert_eq!(metadata.mtime(), 1_600_000_000);
    }
}

#[test]
fn native_only_new_later_sources_stamp_directories_created_by_this_copy() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let t = Tmp::new();
    for (source, mode, time) in [("a", 0o750, 1_500_000_000), ("b", 0o711, 1_600_000_000)] {
        write(
            &t.path(&format!("{source}/shared/{source}")),
            source.as_bytes(),
        );
        for dir in [source.to_owned(), format!("{source}/shared")] {
            fs::set_permissions(t.path(&dir), fs::Permissions::from_mode(mode)).unwrap();
            set_mtime(&t.path(&dir), time);
        }
    }
    for only_new in [false, true] {
        let dst = if only_new { "missing-only" } else { "ordinary" };
        let a = t.s("a");
        let b = t.s("b");
        let destination = t.s(dst);
        let mut args = vec![
            "cp",
            "--copy-metadata=permissions",
            "--srcs-in",
            &a,
            "--srcs-in",
            &b,
            "--into",
            &destination,
        ];
        if only_new {
            args.insert(1, "--if-exists=keep");
        }
        run_native_ok(&args);
        for dir in [dst.to_owned(), format!("{dst}/shared")] {
            let meta = fs::metadata(t.path(&dir)).unwrap();
            assert_eq!(meta.mode() & 0o777, 0o711, "{dir}");
            assert_eq!(meta.mtime(), 1_600_000_000, "{dir}");
        }
        for source in ["a", "b"] {
            assert_eq!(
                read(&t.path(&format!("{dst}/shared/{source}"))),
                source.as_bytes()
            );
        }
    }
}

#[test]
fn native_mtime_uses_destination_decimal_precision() {
    // Different same-size bytes make an accidental copy/skip observable. Set
    // exact timestamps to emulate destination truncation without mounting a FS.
    for (source_nsec, destination_nsec, source_seconds, same_size, skipped) in [
        (123_456_789, 123_456_789, 10, true, true),
        (123_456_789, 123_456_788, 10, true, false),
        (123_456_789, 123_456_700, 10, true, true),
        (123_456_789, 123_456_800, 10, true, false),
        (123_456_789, 120_000_000, 10, true, true),
        (129_999_999, 120_000_000, 10, true, true),
        (130_000_000, 120_000_000, 10, true, false),
        (120_000_000, 123_456_789, 10, true, false),
        (999_999_999, 0, 10, true, true),
        (0, 0, 10, true, true),
        (123_456_789, 0, 11, true, false),
        (123_456_789, 0, 9, true, false),
        (123_456_789, 120_000_000, 10, false, false),
    ] {
        let t = Tmp::new();
        write(&t.path("src"), b"new");
        write(&t.path("dst"), if same_size { b"old" } else { b"older" });
        for (name, seconds, nanos) in [
            ("src", source_seconds, source_nsec),
            ("dst", 10, destination_nsec),
        ] {
            let time = std::time::UNIX_EPOCH + std::time::Duration::new(seconds, nanos);
            File::options()
                .write(true)
                .open(t.path(name))
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(time))
                .unwrap();
        }
        run_native_ok(&["cp", "--if-exists=update", &t.s("src"), "--as", &t.s("dst")]);
        assert_eq!(
            read(&t.path("dst")),
            if skipped { b"old" } else { b"new" },
            "source={source_seconds}.{source_nsec:09}, destination=10.{destination_nsec:09}"
        );
        if skipped {
            // Content verification must bypass the inferred-precision shortcut.
            run_native_ok(&[
                "cp",
                "--if-exists=update",
                "--compare=hash",
                &t.s("src"),
                "--as",
                &t.s("dst"),
            ]);
            assert_eq!(read(&t.path("dst")), b"new");
        }
    }
}

#[test]
fn descriptor_copies_preserve_bytes_offsets_flags_and_publication() {
    let output = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/descriptor-copies.py"
        ))
        .arg(env!("CARGO_BIN_EXE_syq"))
        .capture_output()
        .expect("run descriptor-copy fixture");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn fresh_descendants_preserve_existing_root_metadata() {
    for direction in ["local", "push", "pull"] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        t.expose_remote_syq();
        write(&t.path("source/nested/file"), b"payload");
        fs::set_permissions(t.path("source"), fs::Permissions::from_mode(0o711)).unwrap();
        for (label, options, expected_root_mode) in
            [("default", "-rlt", 0o750), ("perms", "-rlpt", 0o711)]
        {
            let fresh = format!("{label}-fresh");
            let reference = format!("{label}-reference");
            for destination in [&fresh, &reference] {
                fs::create_dir(t.path(destination)).unwrap();
                fs::set_permissions(t.path(destination), fs::Permissions::from_mode(0o750))
                    .unwrap();
            }
            // Force the reference through ordinary destination lookup.
            write(&t.path(&format!("{reference}/sentinel")), b"keep");
            for destination in [&fresh, &reference] {
                let source = t.s("source/");
                let destination = format!("{}/", t.s(destination));
                if direction != "local" {
                    let source = if direction == "pull" {
                        format!("host:{source}")
                    } else {
                        source
                    };
                    let destination = if direction == "push" {
                        format!("host:{destination}")
                    } else {
                        destination
                    };
                    let output = remote_syq_command(
                        &t,
                        &rsh,
                        &["--syq-no-bootstrap", options, &source, &destination],
                    )
                    .run()
                    .unwrap();
                    assert_output_ok(&output);
                } else {
                    run_ok(&[options, &source, &destination]);
                }
            }
            assert_eq!(
                fs::metadata(t.path(&fresh)).unwrap().mode() & 0o777,
                expected_root_mode
            );
            for name in ["", "nested", "nested/file"] {
                let a = fs::metadata(t.path(&format!("{fresh}/{name}"))).unwrap();
                let b = fs::metadata(t.path(&format!("{reference}/{name}"))).unwrap();
                assert_eq!(
                    (a.mode(), a.mtime(), a.mtime_nsec()),
                    (b.mode(), b.mtime(), b.mtime_nsec())
                );
            }
            assert_eq!(read(&t.path(&format!("{fresh}/nested/file"))), b"payload");
            assert_eq!(read(&t.path(&format!("{reference}/sentinel"))), b"keep");
        }
    }
}

fn set_access_time(path: &Path, seconds: i64, nanos: i64) {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: seconds as _,
            tv_nsec: nanos as _,
        },
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT as _,
        },
    ];
    assert_eq!(
        unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                path.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
}

fn access_time(path: &Path) -> (i64, i64) {
    let m = fs::symlink_metadata(path).unwrap();
    (m.atime(), m.atime_nsec())
}

#[test]
fn unchanged_symlink_access_time_is_restored_after_target_comparison() {
    let t = Tmp::new();
    fs::create_dir(t.path("source")).unwrap();
    std::os::unix::fs::symlink("missing", t.path("source/link")).unwrap();
    for _ in 0..2 {
        set_access_time(&t.path("source/link"), 700_000_000, 123_456_789);
        let expected = access_time(&t.path("source/link"));
        // On a rerun the destination already has this time, but reading its
        // target can update it after the planner's initial stat (e.g. on XFS).
        run_ok(&["-aHU", &t.s("source/"), &t.s("destination/")]);
        assert_eq!(access_time(&t.path("destination/link")), expected);
    }
}

#[test]
fn access_times_survive_copy_updates_checksums_and_hardlinks() {
    let t = Tmp::new();
    write(&t.path("src/small"), b"small file");
    write(&t.path("src/nested/large"), &vec![43; 4 * 1024 * 1024]);
    fs::hard_link(t.path("src/nested/large"), t.path("src/alias")).unwrap();
    std::os::unix::fs::symlink("small", t.path("src/link")).unwrap();
    mkfifo(&t.path("src/fifo"));
    let paths = [
        "small",
        "nested/large",
        "alias",
        "link",
        "fifo",
        "nested",
        "",
    ];
    for phase in 0..4 {
        if phase == 1 {
            write(&t.path("src/small"), b"changed file");
        }
        let mut expected = Vec::new();
        for path in paths {
            set_access_time(
                &t.path(&format!("src/{path}")),
                1_000_000_000 + phase,
                123_456_789,
            );
            expected.push(access_time(&t.path(&format!("src/{path}"))));
        }
        let mut args = vec!["-aHU", "--performance-tuning=batch-bytes=64K"];
        if phase == 2 {
            args.push("--checksum");
        }
        if phase == 3 {
            args.pop(); // range copies do not use small-file batch controls
            args.extend([
                "--inplace",
                "--checksum",
                "--performance-tuning=copy-path=ranges",
            ]);
        }
        let src = t.s("src/");
        let dst = t.s("dst/");
        args.extend([src.as_str(), dst.as_str()]);
        run_ok(&args);
        // Verify timestamps before any content or readlink checks can change them.
        for (path, expected) in paths.iter().zip(expected) {
            assert_eq!(
                access_time(&t.path(&format!("dst/{path}"))),
                expected,
                "phase {phase}: {path}"
            );
        }
        assert_eq!(
            fs::metadata(t.path("dst/alias")).unwrap().ino(),
            fs::metadata(t.path("dst/nested/large")).unwrap().ino()
        );
        assert_eq!(
            read(&t.path("dst/small")),
            if phase == 0 {
                b"small file".as_slice()
            } else {
                b"changed file".as_slice()
            }
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn repeated_atimes_and_native_noatime_leave_source_file_access_time_unchanged() {
    let t = Tmp::new();
    write(&t.path("src/file"), &vec![29; 2 * 1024 * 1024]);
    for (index, options) in [
        vec!["-aUU"],
        vec![
            "-aUU",
            "--checksum",
            "--performance-tuning=copy-path=ranges",
        ],
    ]
    .iter()
    .enumerate()
    {
        set_access_time(&t.path("src/file"), 900_000_000 + index as i64, 321_000_000);
        let expected = access_time(&t.path("src/file"));
        let src = t.s("src/");
        let dst = t.s("dst/");
        let mut args = options.clone();
        args.extend([src.as_str(), dst.as_str()]);
        run_ok(&args);
        assert_eq!(access_time(&t.path("src/file")), expected);
        assert_eq!(access_time(&t.path("dst/file")), expected);
    }
    set_access_time(&t.path("src/file"), 800_000_000, 111_000_000);
    let expected = access_time(&t.path("src/file"));
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--open-noatime",
            "--copy-metadata=atimes",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("native"),
            "--no-progress",
        ])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_eq!(access_time(&t.path("src/file")), expected);
    assert_eq!(access_time(&t.path("native/file")), expected);
}

#[test]
fn access_times_are_opt_in_and_dry_run_does_not_restore_them() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"same");
    set_access_time(&t.path("src/file"), 800_000_000, 0);
    let source_time = access_time(&t.path("src/file"));
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_ne!(access_time(&t.path("dst/file")), source_time);
    set_access_time(&t.path("src/file"), source_time.0, source_time.1);
    let destination_time = access_time(&t.path("dst/file"));
    run_ok(&["-aUn", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(access_time(&t.path("dst/file")), destination_time);
    run_ok(&["-aU", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(access_time(&t.path("dst/file")), source_time);
}

#[cfg(debug_assertions)]
#[test]
fn access_time_restored_after_lost_finalize_reply_and_resume() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    let data = vec![31; 2 * 1024 * 1024];
    write(&t.path("src"), &data);
    set_access_time(&t.path("src"), 800_000_000, 333_000_000);
    let expected = access_time(&t.path("src"));
    let remote = format!("fake:{}", t.s("dst"));
    let marker = t.path("drop-finalize-once");
    let out = remote_syq_command(
        &t,
        &rsh,
        &[
            "-aU",
            "--syq-no-bootstrap",
            "--block-size=64K",
            &t.s("src"),
            &remote,
        ],
    )
    .env("SYQ_TEST_DROP_AFTER_REQUEST", "finalize")
    .env("SYQ_TEST_DROP_MARKER", &marker)
    .run()
    .unwrap();
    assert_output_ok(&out);
    assert!(marker.exists());
    assert_eq!(access_time(&t.path("dst")), expected);
    assert_eq!(read(&t.path("dst")), data);

    write(&t.path("small"), b"staged bytes");
    set_access_time(&t.path("small"), 700_000_000, 444_000_000);
    let args = ["-aUU", &t.s("small"), &t.s("resumed")];
    let out = compat_command()
        .args(args)
        .env("SYQ_TEST_FAIL_PUT_SMALL_BEFORE_RENAME", "resumed")
        .run()
        .unwrap();
    assert!(!out.status.success());
    assert!(!t.path("resumed").exists());
    assert!(!partial_files(&t.0).is_empty());
    // macOS cannot prevent the failed attempt from updating the source atime.
    // A rerun preserves the value observed at the start of that rerun.
    let expected = access_time(&t.path("small"));
    run_ok(&args);
    assert_eq!(access_time(&t.path("resumed")), expected);
    assert_eq!(read(&t.path("resumed")), b"staged bytes");
}

#[cfg(target_os = "linux")]
#[test]
fn birth_times_reject_linux_destination_before_creation() {
    // The reason is the only complaint: the receiver does not also report the
    // pipe that the copy closed after the refusal.
    let refused = |out: &std::process::Output| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(
            stderr.contains("birth-time preservation requires a macOS destination"),
            "{stderr}"
        );
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
    };
    let t = Tmp::new();
    write(&t.path("source"), b"data");
    let out = syq(&["-aN", &t.s("source"), &t.s("rsync-copy")]);
    refused(&out);
    assert!(!t.path("rsync-copy").exists());
    let out = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--copy-metadata=crtimes",
            &t.s("source"),
            "--as",
            &t.s("native-copy"),
        ])
        .run()
        .unwrap();
    refused(&out);
    assert!(!t.path("native-copy").exists());
}

#[cfg(target_os = "macos")]
fn set_birth_time(path: &Path, seconds: i64, nanos: i64) {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut attributes = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT as _,
        reserved: 0,
        commonattr: libc::ATTR_CMN_CRTIME,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut time = libc::timespec {
        tv_sec: seconds as _,
        tv_nsec: nanos as _,
    };
    assert_eq!(
        unsafe {
            libc::setattrlist(
                path.as_ptr(),
                (&mut attributes as *mut libc::attrlist).cast(),
                (&mut time as *mut libc::timespec).cast(),
                std::mem::size_of_val(&time),
                libc::FSOPT_NOFOLLOW as _,
            )
        },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn birth_times_follow_mtime_and_survive_reruns_and_inode_types() {
    let t = Tmp::new();
    write(&t.path("src/nested/file"), &vec![37; 2 * 1024 * 1024]);
    write(&t.path("src/small"), b"small");
    fs::hard_link(t.path("src/nested/file"), t.path("src/alias")).unwrap();
    std::os::unix::fs::symlink("small", t.path("src/link")).unwrap();
    mkfifo(&t.path("src/fifo"));
    let paths = [
        "nested/file",
        "alias",
        "small",
        "link",
        "fifo",
        "nested",
        "",
    ];
    for phase in 0..3 {
        if phase == 1 {
            write(&t.path("src/small"), b"updated");
        }
        let mut expected = Vec::new();
        for path in paths {
            let path = t.path(&format!("src/{path}"));
            set_mtime(&path, 800_000_000 + phase);
            set_birth_time(&path, 1_000_000_000 + phase, 123_456_789);
            expected.push(fs::symlink_metadata(path).unwrap().created().unwrap());
        }
        let src = t.s("src/");
        let dst = t.s("dst/");
        let mut args = vec!["-aHUN", "--performance-tuning=batch-bytes=64K", &src, &dst];
        if phase == 2 {
            args.extend(["--checksum", "--inplace"]);
        }
        run_ok(&args);
        for (path, expected) in paths.iter().zip(expected) {
            assert_eq!(
                fs::symlink_metadata(t.path(&format!("dst/{path}")))
                    .unwrap()
                    .created()
                    .unwrap(),
                expected,
                "phase {phase}: {path}"
            );
        }
    }
}

#[test]
fn access_time_of_explicit_symlink_is_captured_before_reading_its_target() {
    let t = Tmp::new();
    std::os::unix::fs::symlink("missing", t.path("link")).unwrap();
    for native in [false, true] {
        set_access_time(&t.path("link"), 700_000_000, 123_456_789);
        let expected = access_time(&t.path("link"));
        let out = if native {
            Command::new(env!("CARGO_BIN_EXE_syq"))
                .args([
                    "cp",
                    "--copy-metadata=atimes",
                    "--src-non-dir",
                    &t.s("link"),
                    "--as",
                    &t.s("native-link"),
                ])
                .run()
                .unwrap()
        } else {
            syq(&["-lU", &t.s("link"), &t.s("rsync-link")])
        };
        assert_output_ok(&out);
        assert_eq!(
            access_time(&t.path(if native { "native-link" } else { "rsync-link" })),
            expected
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn incompatible_acl_models_are_rejected_before_destination_creation() {
    let t = Tmp::new();
    fs::create_dir(t.path("source")).unwrap();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    let remote = format!("fake:{}", t.s("destination"));
    let other = if cfg!(target_os = "macos") {
        "linux-x86_64"
    } else {
        "macos-aarch64"
    };
    let output = remote_syq_command(
        &t,
        &rsh,
        &["-aA", "--syq-no-bootstrap", &t.s("source/"), &remote],
    )
    .env("FAKE_REMOTE_PLATFORM", other)
    .run()
    .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("ACL conversion is unsupported"),
        "{output:?}"
    );
    assert!(!t.path("destination").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn inplace_local_copy_finalizes_a_new_readonly_file() {
    let t = Tmp::new();
    let data = prng(2 << 20, 94);
    write(&t.path("source"), &data);
    fs::set_permissions(t.path("source"), fs::Permissions::from_mode(0o400)).unwrap();
    set_mtime(&t.path("source"), 1_577_934_245);
    let args = ["-a", "--inplace", &t.s("source"), &t.s("destination")];
    run_ok(&args);
    assert_eq!(read(&t.path("destination")), data);
    let metadata = fs::metadata(t.path("destination")).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o400);
    assert_eq!(metadata.mtime(), 1_577_934_245);

    // An existing destination is never written in place: a later
    // invocation replaces it, read-only or not.
    fs::set_permissions(t.path("destination"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(t.path("destination"), b"existing read-only data").unwrap();
    fs::set_permissions(t.path("destination"), fs::Permissions::from_mode(0o400)).unwrap();
    let inode = fs::metadata(t.path("destination")).unwrap().ino();
    let output = syq(&args);
    assert_output_ok(&output);
    assert_eq!(read(&t.path("destination")), data);
    assert_ne!(fs::metadata(t.path("destination")).unwrap().ino(), inode);
}

#[test]
fn checksum_inplace_rerun_accepts_matching_readonly_destination() {
    let t = Tmp::new();
    let data = prng(2 << 20, 95);
    write(&t.path("source"), &data);
    write(&t.path("destination"), &data);
    for name in ["source", "destination"] {
        fs::set_permissions(t.path(name), fs::Permissions::from_mode(0o400)).unwrap();
        set_mtime(&t.path(name), 1_577_934_245);
    }
    let inode = fs::metadata(t.path("destination")).unwrap().ino();
    run_ok(&["-ac", "--inplace", &t.s("source"), &t.s("destination")]);
    assert_eq!(read(&t.path("destination")), data);
    let metadata = fs::metadata(t.path("destination")).unwrap();
    assert_eq!(metadata.ino(), inode);
    assert_eq!(metadata.mode() & 0o7777, 0o400);
    assert_eq!(metadata.mtime(), 1_577_934_245);
}

fn check_new_readonly_inplace_copy(native: bool, fallback: bool, umask: libc::mode_t) {
    let t = Tmp::new();
    fs::create_dir(t.path("dst")).unwrap();
    let data = prng(16 << 20, 96);
    // Two files also cover the cached unsupported-filesystem result after
    // the first CopyLocal probe falls back to ranges.
    for name in ["a", "b"] {
        let path = t.path(&format!("src/{name}"));
        write(&path, &data);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        set_mtime(&path, 1_577_934_245);
    }
    let mut command = if native {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args([
            "cp",
            "--if-exists=update",
            "--no-tcp",
            "--srcs-in",
            &t.s("src"),
            "--into",
            &t.s("dst"),
        ]);
        command
    } else {
        let mut command = compat_command();
        command.args(["-a", "--syq-no-tcp", &t.s("src/"), &t.s("dst/")]);
        command
    };
    command.args([
        if native {
            "--in-place=new"
        } else {
            "--inplace"
        },
        "--performance-tuning=comparison-block-size=1M",
        "--no-progress",
    ]);
    if fallback {
        command
            .arg("--performance-tuning=workers=1")
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", "unsupported");
    } else {
        command.arg("--performance-tuning=copy-path=ranges,workers=4,split-min-size=1M");
    }
    // Set only the child umask; other tests keep their process-wide setting.
    unsafe {
        command.pre_exec(move || {
            libc::umask(umask);
            Ok(())
        });
    }
    let output = command.env("SYQ_DEBUG", "1").run().unwrap();
    assert_output_ok(&output);
    let observed = tuning_observed(&output);
    assert_eq!(observed["local_whole_files"], 0);
    assert!(observed["range_requests"].as_u64().unwrap() > 1);
    for name in ["a", "b"] {
        let destination = t.path(&format!("dst/{name}"));
        assert_eq!(read(&destination), data);
        let metadata = fs::metadata(&destination).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o400);
        assert_eq!(metadata.mtime(), 1_577_934_245);
    }
    // Temporary write permission belongs only to fresh files. A later copy
    // writes nothing into an existing read-only destination: it replaces it.
    fs::set_permissions(t.path("src/a"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(t.path("src/a"), b"changed source").unwrap();
    let inode = fs::metadata(t.path("dst/a")).unwrap().ino();
    let output = command.run().unwrap();
    assert_output_ok(&output);
    assert_eq!(read(&t.path("dst/a")), b"changed source");
    assert_ne!(fs::metadata(t.path("dst/a")).unwrap().ino(), inode);
}

#[test]
fn inplace_ranges_create_readonly_files_with_parallel_writers() {
    for native in [false, true] {
        for umask in [0o022, 0o222] {
            check_new_readonly_inplace_copy(native, false, umask);
        }
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn inplace_copy_local_fallback_creates_readonly_files() {
    for native in [false, true] {
        for umask in [0o022, 0o222] {
            check_new_readonly_inplace_copy(native, true, umask);
        }
    }
}

#[test]
fn rsync_new_remote_files_use_receiver_umask() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let wrapper = t.path("receiver");
    executable(
        &wrapper,
        format!(
            "#!/bin/sh\numask 077\nexec '{}' \"$@\"\n",
            env!("CARGO_BIN_EXE_syq")
        )
        .as_bytes(),
    );
    write(&t.path("src/file"), &prng(2 << 20, 772));
    write(&t.path("src/program"), b"program");
    fs::set_permissions(t.path("src/file"), fs::Permissions::from_mode(0o666)).unwrap();
    fs::set_permissions(t.path("src/program"), fs::Permissions::from_mode(0o777)).unwrap();
    let mut command = remote_syq_command(
        &t,
        &rsh,
        &[
            "-r",
            "--rsync-path",
            wrapper.to_str().unwrap(),
            &t.s("src/file"),
            &t.s("src/program"),
            &format!("fake:{}/", t.s("dst")),
        ],
    );
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o022);
            Ok(())
        });
    }
    assert_output_ok(&command.run().unwrap());
    for (name, mode) in [("", 0o700), ("file", 0o600), ("program", 0o700)] {
        assert_eq!(
            fs::metadata(t.path(&format!("dst/{name}"))).unwrap().mode() & 0o777,
            mode,
            "{name}"
        );
    }
    assert_eq!(read(&t.path("dst/file")), read(&t.path("src/file")));
}

#[test]
fn native_mtime_metadata_is_explicit_on_unchanged_files() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"contents");
    set_mtime(&t.path("src/file"), 123);
    run_native_ok(&["cp", &t.s("src/file"), "--as", &t.s("dst/file")]);
    assert_eq!(fs::metadata(t.path("dst/file")).unwrap().mtime(), 123);
    set_mtime(&t.path("dst/file"), 456);
    let inode = fs::metadata(t.path("dst/file")).unwrap().ino();
    run_native_ok(&[
        "cp",
        &t.s("src/file"),
        "--as",
        &t.s("dst/file"),
        "--compare=hash",
    ]);
    assert_eq!(fs::metadata(t.path("dst/file")).unwrap().mtime(), 456);
    assert_eq!(fs::metadata(t.path("dst/file")).unwrap().ino(), inode);
    run_native_ok(&[
        "cp",
        &t.s("src/file"),
        "--as",
        &t.s("dst/file"),
        "--compare=hash",
        "--copy-metadata=mtime",
    ]);
    assert_eq!(fs::metadata(t.path("dst/file")).unwrap().mtime(), 123);
}

#[cfg(debug_assertions)]
#[test]
fn a_network_destination_gives_a_few_directories_their_metadata_at_once() {
    // On a network filesystem each change waits a round trip, so even a few
    // directories take their final metadata in parallel. The receiver fails
    // each change to a `together` directory unless all four start at once.
    let t = Tmp::new();
    for index in 0..4 {
        write(&t.path(&format!("src/together{index}/file")), b"x");
        set_mtime(&t.path(&format!("src/together{index}")), 1_000_000_000);
    }
    let output = compat_command()
        .args(["-rt", "--no-progress", &t.s("src/"), &t.s("dst/")])
        .env("SYQ_TEST_NETWORK_FILESYSTEM", "1")
        .env("SYQ_TEST_CONCURRENT_SET_META_PREFIX", "together")
        .env("SYQ_TEST_CONCURRENT_SET_META_COUNT", "4")
        .run()
        .unwrap();
    assert_output_ok(&output);
    for index in 0..4 {
        let path = t.path(&format!("dst/together{index}"));
        assert_eq!(fs::metadata(&path).unwrap().mtime(), 1_000_000_000);
        assert_eq!(read(&path.join("file")), b"x");
    }
}

/// `--as` registers the target's parent, here on a local filesystem, while
/// the target itself is a network mount: the receiver goes by the target.
#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn an_exact_placement_onto_a_network_mount_gives_a_few_directories_their_metadata_at_once() {
    let t = Tmp::new();
    for index in 0..4 {
        write(&t.path(&format!("src/together{index}/file")), b"x");
        set_mtime(&t.path(&format!("src/together{index}")), 1_000_000_000);
    }
    fs::create_dir(t.path("mount")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--copy-metadata=times",
            &t.s("src"),
            "--as",
            &t.s("mount"),
            "--no-progress",
        ])
        .env(
            "SYQ_TEST_NETWORK_DIRECTORY",
            fs::canonicalize(t.path("mount")).unwrap(),
        )
        .env("SYQ_TEST_CONCURRENT_SET_META_PREFIX", "together")
        .env("SYQ_TEST_CONCURRENT_SET_META_COUNT", "4")
        .run()
        .unwrap();
    assert_output_ok(&output);
    for index in 0..4 {
        let path = t.path(&format!("mount/together{index}"));
        assert_eq!(fs::metadata(&path).unwrap().mtime(), 1_000_000_000);
        assert_eq!(read(&path.join("file")), b"x");
    }
}

#[test]
fn later_sources_stamp_every_shared_directory() {
    // Enough shared directories that the receiver applies their final
    // metadata in parallel; each still ends with the later source's.
    later_sources_stamp_shared_directories(40, false);
}

#[cfg(debug_assertions)]
#[test]
fn later_sources_stamp_shared_directories_on_a_network_filesystem() {
    later_sources_stamp_shared_directories(2, true);
}

#[test]
fn a_later_source_changes_only_the_shared_directory_metadata_it_sets() {
    // `--copy-if` leaves out the later source's root, so for the shared
    // destination root that source sets only the mode it would have been
    // created with. The earlier source's time stays.
    let t = Tmp::new();
    for (source, mode, time) in [("a", 0o750, 1_000_000_000), ("b", 0o711, 1_600_000_000)] {
        write(&t.path(&format!("{source}/{source}")), source.as_bytes());
        set_mtime(&t.path(&format!("{source}/{source}")), 1_000_000_000);
        fs::set_permissions(t.path(source), fs::Permissions::from_mode(mode)).unwrap();
        set_mtime(&t.path(source), time);
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.args([
        "cp",
        "--copy-metadata=permissions",
        "--copy-if",
        r#"src.mtime < timestamp("2020-01-01T00:00:00Z")"#,
        "--srcs-in",
        &t.s("a"),
        "--srcs-in",
        &t.s("b"),
        "--into",
        &t.s("dst"),
        "--no-progress",
    ]);
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o022);
            Ok(())
        });
    }
    assert_output_ok(&command.run().unwrap());
    let meta = fs::metadata(t.path("dst")).unwrap();
    assert_eq!((meta.mode() & 0o777, meta.mtime()), (0o755, 1_000_000_000));
    for source in ["a", "b"] {
        assert_eq!(read(&t.path(&format!("dst/{source}"))), source.as_bytes());
    }
}

fn later_sources_stamp_shared_directories(count: usize, network: bool) {
    use std::os::unix::fs::PermissionsExt;
    let t = Tmp::new();
    for (source, mode, time) in [("a", 0o750, 1_500_000_000), ("b", 0o711, 1_600_000_000)] {
        for index in 0..count {
            let dir = format!("{source}/d{index}");
            write(&t.path(&format!("{dir}/{source}")), source.as_bytes());
            fs::set_permissions(t.path(&dir), fs::Permissions::from_mode(mode)).unwrap();
            set_mtime(&t.path(&dir), time);
        }
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command.args([
        "cp",
        "--copy-metadata=permissions",
        "--srcs-in",
        &t.s("a"),
        "--srcs-in",
        &t.s("b"),
        "--into",
        &t.s("dst"),
        "--no-progress",
    ]);
    if network {
        command.env("SYQ_TEST_NETWORK_FILESYSTEM", "1");
    }
    assert_output_ok(&command.run().unwrap());
    for index in 0..count {
        let dir = format!("dst/d{index}");
        let meta = fs::metadata(t.path(&dir)).unwrap();
        assert_eq!(
            (meta.mode() & 0o777, meta.mtime()),
            (0o711, 1_600_000_000),
            "{dir}"
        );
        for source in ["a", "b"] {
            assert_eq!(read(&t.path(&format!("{dir}/{source}"))), source.as_bytes());
        }
    }
}

/// Start `syq rsync -a src/ dst/` and wait until it is about to give the
/// directories it copied their final metadata. Returns the copy and the
/// file whose creation lets it continue.
#[cfg(debug_assertions)]
fn copy_held_before_directory_metadata(t: &Tmp) -> (std::process::Child, PathBuf) {
    let ready = t.path("metadata-ready");
    let continuation = t.path("metadata-continue");
    let mut child = compat_command()
        .args(["-a", &t.s("src/"), &t.s("dst/"), "--no-progress"])
        .env("SYQ_TEST_DIRECTORY_METADATA_READY_FILE", &ready)
        .env("SYQ_TEST_DIRECTORY_METADATA_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "final directory metadata");
    (child, continuation)
}

#[cfg(debug_assertions)]
#[test]
fn final_directory_metadata_refuses_a_file_put_in_the_directorys_place() {
    // Someone who can rename entries in the destination swaps a file of
    // their own in for a directory the copy created and filled. The
    // directory's metadata must not reach that file: as root it would give
    // it the directory's owner and group, and a setgid directory mode would
    // make it a setgid program.
    let t = Tmp::new();
    write(&t.path("src/directory/file"), b"contents");
    fs::set_permissions(t.path("src/directory"), fs::Permissions::from_mode(0o750)).unwrap();
    set_mtime(&t.path("src/directory"), 1_500_000_000);
    let (child, continuation) = copy_held_before_directory_metadata(&t);

    fs::rename(t.path("dst/directory"), t.path("moved")).unwrap();
    write(&t.path("dst/directory"), b"planted");
    fs::set_permissions(t.path("dst/directory"), fs::Permissions::from_mode(0o644)).unwrap();
    set_mtime(&t.path("dst/directory"), 1_600_000_000);
    release_confinement_barrier(&continuation);

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    assert!(
        stderr_of(&output).contains("no longer a directory"),
        "{}",
        stderr_of(&output)
    );
    let planted = fs::symlink_metadata(t.path("dst/directory")).unwrap();
    assert!(planted.is_file());
    assert_eq!(planted.mode() & 0o7777, 0o644);
    assert_eq!(planted.mtime(), 1_600_000_000);
    assert_eq!(read(&t.path("dst/directory")), b"planted");
}

#[cfg(debug_assertions)]
#[test]
fn final_directory_metadata_refuses_another_directory_put_in_place_of_an_existing_one() {
    // The final metadata of a directory that was already there goes only to
    // the directory the copy found, not to one swapped in for it.
    let t = Tmp::new();
    write(&t.path("src/directory/file"), b"contents");
    fs::set_permissions(t.path("src/directory"), fs::Permissions::from_mode(0o750)).unwrap();
    set_mtime(&t.path("src/directory"), 1_500_000_000);
    fs::create_dir_all(t.path("dst/directory")).unwrap();
    let (child, continuation) = copy_held_before_directory_metadata(&t);

    fs::rename(t.path("dst/directory"), t.path("moved")).unwrap();
    fs::create_dir(t.path("dst/directory")).unwrap();
    fs::set_permissions(t.path("dst/directory"), fs::Permissions::from_mode(0o755)).unwrap();
    set_mtime(&t.path("dst/directory"), 1_600_000_000);
    release_confinement_barrier(&continuation);

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    let planted = fs::symlink_metadata(t.path("dst/directory")).unwrap();
    assert_eq!(planted.mode() & 0o7777, 0o755);
    assert_eq!(planted.mtime(), 1_600_000_000);
    assert!(fs::read_dir(t.path("dst/directory"))
        .unwrap()
        .next()
        .is_none());
}

/// `syq rsync OPTIONS src/ dst/` to a local destination, or to the same one
/// through a remote shell, recording each final directory metadata request
/// (`final_metadata_requests`).
#[cfg(debug_assertions)]
fn copy_recording_final_metadata(t: &Tmp, options: &str, remote: bool) -> Command {
    let (src, dst) = (t.s("src/"), t.s("dst/"));
    let mut command = if remote {
        let host_dst = format!("host:{dst}");
        remote_syq_command(
            t,
            &fake_rsh(t),
            &[
                options,
                "--rsync-path",
                env!("CARGO_BIN_EXE_syq"),
                &src,
                &host_dst,
            ],
        )
    } else {
        let mut command = compat_command();
        command.args([options, "--no-progress", &src, &dst]);
        command
    };
    command.env(
        "SYQ_TEST_DIRECTORY_METADATA_REQUESTS",
        t.path("final-requests"),
    );
    command
}

/// For each final directory metadata request the copy sent, in order: how
/// many directories it changes, and how many earlier requests were still
/// unanswered when it was sent.
#[cfg(debug_assertions)]
fn final_metadata_requests(t: &Tmp) -> Vec<(usize, usize)> {
    fs::read_to_string(t.path("final-requests"))
        .unwrap_or_default()
        .lines()
        .map(|line| {
            let (directories, unanswered) = line.split_once(' ').unwrap();
            (directories.parse().unwrap(), unanswered.parse().unwrap())
        })
        .collect()
}

/// An upload of a few files sends the final metadata of their directories
/// behind the last of them, without waiting for the reply to these. The
/// receiver applies that only if it could write them all.
#[cfg(debug_assertions)]
#[test]
fn directories_get_their_metadata_right_behind_a_few_files() {
    let t = Tmp::new();
    let directories = ["", "/a", "/a/b", "/c"];
    let settle = |second: i64| {
        for (index, directory) in directories.iter().enumerate() {
            set_mtime(&t.path(&format!("src{directory}")), second + index as i64);
        }
    };
    for directory in directories {
        for file in 0..3 {
            write(
                &t.path(&format!("src{directory}/f{file}")),
                format!("contents of {directory}/{file}").as_bytes(),
            );
        }
    }
    fs::set_permissions(t.path("src/a"), fs::Permissions::from_mode(0o750)).unwrap();
    let rsh = fake_rsh(&t);
    let copy = |env: &[(&str, &str)]| {
        let _ = fs::remove_file(t.path("behind"));
        let output = compat_command()
            .args(["-a", "--no-progress", "--syq-no-tcp", "-e"])
            .arg(&rsh)
            .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")])
            .args([t.s("src/"), format!("host:{}", t.s("dst/"))])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_METADATA_BEHIND_FILES", t.path("behind"))
            .env("SYQ_TEST_NO_SENT_AHEAD", "1")
            // Workers wait for planning in proportion to this, before they connect
            // and the files no longer go over the first connection.
            .env("SYQ_TEST_SSH_SETUP_MS", "10000")
            .envs(env.iter().copied())
            .run()
            .unwrap();
        assert_output_ok(&output);
        for directory in directories {
            let of = |side: &str| fs::metadata(t.path(&format!("{side}{directory}"))).unwrap();
            let (wanted, found) = (of("src"), of("dst"));
            assert_eq!(found.mtime(), wanted.mtime(), "{directory}");
            assert_eq!(found.mode(), wanted.mode(), "{directory}");
        }
        fs::read_to_string(t.path("behind")).unwrap_or_default()
    };
    settle(1_500_000_000);
    assert_eq!(copy(&[]), "used\n");
    // Nothing was sent, so there is nothing to follow.
    assert_eq!(copy(&[]), "");

    // As many as such a copy can have, which go in several requests.
    for file in 0..100 {
        write(&t.path(&format!("src/a/b/more{file}")), &prng(1000, file));
    }
    settle(1_505_000_000);
    assert_eq!(copy(&[]), "used\n");

    // One that is replaced, one with other contents of the same size, and one
    // with another time only.
    write(
        &t.path("src/a/b/f0"),
        b"longer contents than before, so it is copied whole",
    );
    write(&t.path("src/a/f1"), b"contents of /A/1");
    set_mtime(&t.path("src/a/f1"), 1_600_000_000);
    set_mtime(&t.path("src/c/f2"), 1_600_000_000);
    settle(1_510_000_000);
    assert_eq!(copy(&[]), "used\n");
    assert_eq!(read(&t.path("dst/a/f1")), b"contents of /A/1");

    // A file that changes as it is read is copied again, after the rest, whose
    // replies are then not the last.
    write(&t.path("src/c/new"), b"new");
    write(&t.path("src/c/changes"), b"old");
    settle(1_520_000_000);
    let (ready, resume) = (t.s("ready"), t.s("continue"));
    let behind = std::thread::scope(|scope| {
        scope.spawn(|| {
            wait_for("the contents", std::time::Duration::from_secs(30), || {
                t.path("ready").exists()
            });
            fs::write(t.path("src/c/changes"), "changed since").unwrap();
            set_mtime(&t.path("src/c"), 1_520_000_003);
            release_confinement_barrier(&t.path("continue"));
        });
        copy(&[
            ("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready),
            ("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &resume),
        ])
    });
    assert_eq!(behind, "");
    assert_eq!(read(&t.path("dst/c/changes")), b"changed since");

    // A directory that takes no files once it has its mode.
    write(&t.path("src/c/f0"), b"changed once more");
    settle(1_530_000_000);
    fs::set_permissions(t.path("src/c"), fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(copy(&[]), "used\n");
    fs::set_permissions(t.path("dst/c"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(t.path("src/c"), fs::Permissions::from_mode(0o755)).unwrap();
}

/// `syq mv` can have to look at files again at the end.
#[cfg(debug_assertions)]
#[test]
fn a_directory_stays_searchable_until_the_end() {
    for (mode, behind) in [(0o500, "used\n"), (0o600, "")] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"contents");
        fs::create_dir(t.path("src/closed")).unwrap();
        fs::set_permissions(t.path("src/closed"), fs::Permissions::from_mode(mode)).unwrap();
        let mapping = [
            entry_line("closed", "directory", Some("dir")),
            entry_line("file", "directory/file", Some("file")),
        ];
        write(&t.path("mapping"), (mapping.join("\n") + "\n").as_bytes());
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(["cp", "--no-progress", "--mapping", &t.s("mapping")])
            .args(["--copy-metadata=permissions", "--no-tcp", "--rsh"])
            .arg(fake_rsh(&t))
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq"), "-C", &t.s("src")])
            .args(["--to", "fake", "--into", &t.s("dst")])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_METADATA_BEHIND_FILES", t.path("behind"))
            // Workers wait for planning in proportion to this.
            .env("SYQ_TEST_SSH_SETUP_MS", "10000")
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(
            fs::read_to_string(t.path("behind")).unwrap_or_default(),
            behind,
            "{mode:o}"
        );
        let directory = t.path("dst/directory");
        assert_eq!(fs::metadata(&directory).unwrap().mode() & 0o777, mode);
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(read(&directory.join("file")), b"contents");
    }
}

/// `count` empty directories `dNNNNN` below `root`, each with its own time.
#[cfg(debug_assertions)]
fn timed_directories(t: &Tmp, root: &str, count: i64, first_time: i64) {
    for index in 0..count {
        let directory = t.path(&format!("{root}/d{index:05}"));
        fs::create_dir_all(&directory).unwrap();
        set_mtime(&directory, first_time + index);
    }
}

#[cfg(debug_assertions)]
fn directory_time(t: &Tmp, root: &str, index: i64) -> i64 {
    fs::metadata(t.path(&format!("{root}/d{index:05}")))
        .unwrap()
        .mtime()
}

#[cfg(debug_assertions)]
fn final_directory_metadata_goes_ahead_of_the_replies(remote: bool) {
    // 135 directories and the destination itself take five requests of at
    // most 32 directories (via the debug batch-size hook). The receiver, a
    // process of its own even for a local destination, is sent four before
    // the first is answered and the fifth when that reply arrives. Every
    // directory gets its time.
    const BATCH: usize = 32;
    const DIRS: i64 = 135;
    let t = Tmp::new();
    timed_directories(&t, "src", DIRS, 1_500_000_000);
    set_mtime(&t.path("src"), 1_400_000_000);
    let out = copy_recording_final_metadata(&t, "-a", remote)
        .env("SYQ_TEST_FINAL_METADATA_BATCH", BATCH.to_string())
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(
        final_metadata_requests(&t),
        [(BATCH, 0), (BATCH, 1), (BATCH, 2), (BATCH, 3), (8, 3)],
        "remote={remote}"
    );
    for index in 0..DIRS {
        assert_eq!(
            directory_time(&t, "dst", index),
            1_500_000_000 + index,
            "remote={remote}, d{index:05}"
        );
    }
    assert_eq!(
        fs::metadata(t.path("dst")).unwrap().mtime(),
        1_400_000_000,
        "remote={remote}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn final_directory_metadata_is_sent_ahead_of_the_replies_to_a_server() {
    final_directory_metadata_goes_ahead_of_the_replies(true);
}

#[cfg(debug_assertions)]
#[test]
fn final_directory_metadata_is_sent_ahead_of_the_replies_locally() {
    final_directory_metadata_goes_ahead_of_the_replies(false);
}

#[cfg(debug_assertions)]
fn a_full_destination_ends_final_directory_metadata(remote: bool) {
    // The first request reports that the destination is full. Three more
    // had been sent by then: those are answered, and their directories keep
    // the times they were given. The fifth request is not sent.
    const BATCH: usize = 32;
    const DIRS: i64 = 135;
    let t = Tmp::new();
    timed_directories(&t, "src", DIRS, 1_500_000_000);
    timed_directories(&t, "dst", DIRS, 1_000_000_000);
    let out = copy_recording_final_metadata(&t, "-a", remote)
        .env("SYQ_TEST_FINAL_METADATA_BATCH", BATCH.to_string())
        .env("SYQ_TEST_FAIL_APPLY_ENOSPC", "/d00000")
        .run()
        .unwrap();
    assert!(!out.status.success(), "remote={remote}: {out:?}");
    assert!(
        stderr_of(&out).contains("No space left on device"),
        "remote={remote}: {}",
        stderr_of(&out)
    );
    assert_eq!(
        final_metadata_requests(&t),
        [(BATCH, 0), (BATCH, 1), (BATCH, 2), (BATCH, 3)],
        "remote={remote}"
    );
    let changed = |index| directory_time(&t, "dst", index) == 1_500_000_000 + index;
    // The first request: the directory that failed, and another.
    assert!(!changed(0), "remote={remote}");
    assert!(changed((BATCH - 1) as i64), "remote={remote}");
    // The requests sent before its reply arrived.
    assert!(changed(BATCH as i64), "remote={remote}");
    assert!(changed((4 * BATCH - 1) as i64), "remote={remote}");
    // The request never sent.
    assert!(!changed((4 * BATCH) as i64), "remote={remote}");
}

#[cfg(debug_assertions)]
#[test]
fn a_full_destination_ends_final_directory_metadata_after_the_requests_already_sent_to_a_server() {
    a_full_destination_ends_final_directory_metadata(true);
}

#[cfg(debug_assertions)]
#[test]
fn a_full_destination_ends_final_directory_metadata_after_the_requests_already_sent_locally() {
    a_full_destination_ends_final_directory_metadata(false);
}

#[cfg(debug_assertions)]
#[test]
fn a_failure_in_a_later_final_metadata_request_names_its_directory() {
    // A file takes the place of a directory in the third request once the
    // copy has filled it. The four requests sent before any reply are each
    // matched to their own directories: only that one fails, by name, and
    // the rest, in every request, get their times.
    const BATCH: usize = 32;
    const DIRS: i64 = 135;
    const PLANTED: i64 = 75;
    let t = Tmp::new();
    timed_directories(&t, "src", DIRS, 1_500_000_000);
    let ready = t.path("metadata-ready");
    let continuation = t.path("metadata-continue");
    let mut child = copy_recording_final_metadata(&t, "-a", true)
        .env("SYQ_TEST_FINAL_METADATA_BATCH", BATCH.to_string())
        .env("SYQ_TEST_DIRECTORY_METADATA_READY_FILE", &ready)
        .env("SYQ_TEST_DIRECTORY_METADATA_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "final directory metadata");
    let planted_name = format!("d{PLANTED:05}");
    let planted_path = t.path(&format!("dst/{planted_name}"));
    fs::remove_dir(&planted_path).unwrap();
    write(&planted_path, b"planted");
    release_confinement_barrier(&continuation);

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(23), "{}", stderr_of(&output));
    let errors: Vec<String> = stderr_of(&output)
        .lines()
        .filter(|line| line.contains("/d"))
        .map(str::to_owned)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains(&planted_name) && errors[0].contains("no longer a directory"),
        "{errors:?}"
    );
    assert_eq!(
        final_metadata_requests(&t),
        [(BATCH, 0), (BATCH, 1), (BATCH, 2), (BATCH, 3), (8, 3)]
    );
    assert_eq!(read(&planted_path), b"planted");
    for index in (0..DIRS).filter(|index| *index != PLANTED) {
        assert_eq!(
            directory_time(&t, "dst", index),
            1_500_000_000 + index,
            "d{index:05}"
        );
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn every_failure_is_reported_when_the_errors_of_long_paths_would_overfill_a_reply() {
    use std::os::unix::ffi::OsStrExt;
    // 1,000 directories below thirteen named with 255 bytes that are not
    // UTF-8. Each one's error names its path, which the receiver shows at
    // three bytes for each of those: about 10 KiB. Their destination is
    // moved away once the copy has filled it, so every one fails. A reply
    // carries a request's errors and holds 8 MiB, less than 1,000 of these:
    // the requests end before their errors could overfill it, and each
    // directory's failure is reported.
    let t = Tmp::new();
    let long = std::ffi::OsStr::from_bytes(&[0xff; 255]);
    let parent = (0..13).fold(PathBuf::new(), |path, _| path.join(long));
    for index in 0..1000 {
        fs::create_dir_all(t.path("src").join(&parent).join(format!("d{index:04}"))).unwrap();
    }
    let ready = t.path("metadata-ready");
    let continuation = t.path("metadata-continue");
    let mut child = copy_recording_final_metadata(&t, "-a", false)
        .env("SYQ_TEST_DIRECTORY_METADATA_READY_FILE", &ready)
        .env("SYQ_TEST_DIRECTORY_METADATA_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "final directory metadata");
    fs::rename(t.path("dst").join(long), t.path("moved")).unwrap();
    release_confinement_barrier(&continuation);

    let output = child.wait_with_output().unwrap();
    let stderr = stderr_of(&output);
    let missing = stderr
        .lines()
        .filter(|line| line.contains("No such file or directory"))
        .count();
    assert_eq!(
        (output.status.code(), missing),
        // The 1,000 directories and the thirteen above them.
        (Some(23), 1013),
        "{}",
        stderr.lines().rev().take(3).collect::<Vec<_>>().join("\n")
    );
    let requests = final_metadata_requests(&t);
    // With the destination itself, which is still there.
    assert_eq!(
        requests.iter().map(|request| request.0).sum::<usize>(),
        1014
    );
    assert!(
        requests.len() >= 6 && requests.iter().all(|request| request.0 <= 200),
        "{requests:?}"
    );
}

#[cfg(debug_assertions)]
#[test]
fn a_directory_loses_search_access_only_once_the_requests_before_it_are_answered() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    // Without -p the receiver opens the read-only `closed` to fill it and
    // gives it its mode back at the end. That waits in a request of its own
    // behind the 4,300 directories inside, which could not be reached after
    // it: the receiver runs the three requests in the order sent, though it
    // has all of them before it answers the first.
    let t = Tmp::new();
    timed_directories(&t, "src/closed", 4300, 1_500_000_000);
    fs::create_dir_all(t.path("dst/closed")).unwrap();
    fs::set_permissions(t.path("dst/closed"), fs::Permissions::from_mode(0o400)).unwrap();
    let out = copy_recording_final_metadata(&t, "-rt", true)
        .run()
        .unwrap();
    let mode = fs::metadata(t.path("dst/closed")).unwrap().mode() & 0o777;
    fs::set_permissions(t.path("dst/closed"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_output_ok(&out);
    assert_eq!(mode, 0o400);
    assert_eq!(
        final_metadata_requests(&t),
        // `closed` goes with the destination itself, which is above it.
        [(4096, 0), (204, 1), (2, 2)]
    );
    for index in 0..4300 {
        assert_eq!(
            directory_time(&t, "dst/closed", index),
            1_500_000_000 + index,
            "d{index:05}"
        );
    }
}

#[test]
fn new_destination_directories_follow_the_umask() {
    // Under umask 0002 a new --into directory and the missing directory
    // above it are 775, as mkdir makes them: locally, on the private-root
    // path that copies metadata after filling it, and on a remote receiver
    // with its own umask. `syq rsync`, like rsync, gives a new destination
    // its source's mode limited by the umask, and needs its parent to exist.
    let t = Tmp::new();
    write(&t.path("src/file"), b"data");
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o777)).unwrap();
    let rsh = fake_rsh(&t);
    let cases: [(&str, Vec<String>); 4] = [
        ("cp", vec!["cp".into()]),
        ("rsync", vec![]),
        (
            "private",
            vec!["cp".into(), "--copy-metadata=ownership".into()],
        ),
        (
            "remote",
            vec![
                "cp".into(),
                "--rsh".into(),
                rsh.to_string_lossy().into_owned(),
                "--syq-path".into(),
                env!("CARGO_BIN_EXE_syq").into(),
            ],
        ),
    ];
    for (name, prefix) in cases {
        let parent = t.path(&format!("out-{name}"));
        let root = parent.join("new");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .env("FAKE_REMOTE_HOME", &t.0)
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("FAKE_REMOTE_UMASK", "0002");
        if name == "rsync" {
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o775)).unwrap();
            command.args(["rsync", "-r", "--no-progress"]);
            command
                .arg(t.path("src/"))
                .arg(format!("{}/", root.display()));
        } else {
            command
                .args(&prefix)
                .arg("--no-progress")
                .arg("--srcs-in")
                .arg(t.path("src"));
            if name == "remote" {
                command.args(["--to", "127.0.0.1"]);
            }
            command.arg("--into").arg(&root);
        }
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o002);
                Ok(())
            });
        }
        let output = command.run().unwrap();
        assert!(
            output.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        for directory in [&parent, &root] {
            assert_eq!(
                fs::metadata(directory).unwrap().mode() & 0o7777,
                0o775,
                "{name}: {}",
                directory.display()
            );
        }
        assert_eq!(read(&root.join("file")), b"data");
    }
}

/// A directory may need write access while it is being filled. The final
/// mode can match either the original mode or the temporary one.
#[test]
fn report_only_permanent_changes_to_widened_directories() {
    if unsafe { libc::geteuid() } == 0 {
        return; // Root never widens a directory.
    }
    for wanted in [0o500, 0o700] {
        let t = Tmp::new();
        write(&t.path("src/sub/child"), b"new data");
        fs::create_dir_all(t.path("dest/sub")).unwrap();
        let dir = t.path("dest/sub");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(t.path("src/sub"), fs::Permissions::from_mode(wanted)).unwrap();
        for flag in ["-nv", "-v", "-v"] {
            let before = permission_bits(&dir);
            let out = Command::new(env!("CARGO_BIN_EXE_syq"))
                .current_dir(&t.0)
                .args([
                    "cp",
                    "src",
                    "--as",
                    "dest",
                    "--copy-metadata=permissions",
                    "--widen-dirs=all",
                    flag,
                ])
                .run()
                .unwrap();
            assert_output_ok(&out);
            let text = String::from_utf8(out.stdout).unwrap();
            let preview = flag == "-nv";
            let changed = before != wanted;
            let name = if preview {
                "update metadata dest/sub/"
            } else {
                "updated metadata dest/sub/"
            };
            let count = if preview {
                "metadata-only entry"
            } else {
                "updated metadata on 1 entry"
            };
            assert_eq!(text.contains(name), changed, "{text}");
            assert_eq!(text.contains(count), changed, "{text}");
            assert_eq!(permission_bits(&dir), if preview { before } else { wanted });
            assert_eq!(dir.join("child").exists(), !preview);
        }
        assert_eq!(read(&dir.join("child")), b"new data");
    }
}

fn metadata_copy(t: &Tmp, ssh: Option<&Path>, source: &Path, dst: &Path, extra: &[&str]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("cp")
        .arg(source)
        .arg("--as")
        .arg(dst)
        .arg("-v")
        .args(extra);
    if let Some(ssh) = ssh {
        command
            .args([
                "--to",
                "host",
                "--no-tcp",
                "--syq-path",
                env!("CARGO_BIN_EXE_syq"),
                "--rsh",
            ])
            .arg(ssh)
            .env("SYQ_DEBUG", "1")
            .env("FAKE_REMOTE_HOME", t.path("home"))
            .env("FAKE_REMOTE_BIN", t.path("bin"))
            .env("FAKE_RSH_LOG", t.path("ssh.log"));
    }
    let out = command.run().unwrap();
    assert_output_ok(&out);
    String::from_utf8(out.stdout).unwrap()
}

fn assert_mtime_updates(stdout: &str, expected: u64) {
    let result: serde_json::Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
    assert_eq!(result["metadata_updates"], expected, "{result}");
    assert_eq!(result["files_transferred"], 0, "{result}");
    assert_eq!(result["files_unchanged"], 1, "{result}");
}

#[test]
fn matching_contents_keep_truncated_mtimes_and_other_names() {
    // Both the grouped comparison and a larger, individually compared file
    // must keep the inode. Even a single name must keep the observed time.
    for (size, linked, remote, compare) in [
        (10, false, false, "--compare=hash"),
        (10, true, false, "--compare=hash"),
        (6 << 20, true, false, "--compare=hash"),
        (10, true, true, "--compare=hash"),
        (10, true, true, "--compare=metadata"),
    ] {
        let t = Tmp::new();
        let ssh = remote.then(|| fake_ssh(&t));
        let src = t.path("src");
        let dst = t.path("dst");
        let bytes = vec![7; size];
        write(&src, &bytes);
        write(&dst, &bytes);
        let time = std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 123_456_789);
        File::open(&src).unwrap().set_modified(time).unwrap();
        set_mtime(&dst, 1_700_000_000);
        if linked {
            fs::hard_link(&dst, t.path("other")).unwrap();
        }
        let before = fs::metadata(&dst).unwrap();
        for flag in ["-n", "--no-progress"] {
            let args = [compare, "--copy-metadata=mtime", "--results-fd", "1", flag];
            let out = metadata_copy(&t, ssh.as_deref(), &src, &dst, &args);
            assert_mtime_updates(&out, 0);
            let after = fs::metadata(&dst).unwrap();
            assert_eq!(after.ino(), before.ino());
            assert_eq!(after.nlink(), before.nlink());
            assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn in_place_retry_applies_mtime_when_the_written_bytes_match() {
    for mode in ["--in-place=update", "--in-place=new"] {
        for metadata in [
            "--copy-metadata=atimes,mtime,hardlinks",
            "--copy-metadata=atimes",
            "--copy-metadata=mtime,atimes",
        ] {
            let t = Tmp::new();
            let src = t.path("src");
            let dst = t.path("dst");
            let bytes = vec![7; 128 << 10];
            write_private(&src, &bytes);
            if metadata.ends_with("hardlinks") {
                fs::hard_link(&src, t.path("other-source-name")).unwrap();
            }
            set_mtime(&src, 1_600_000_000);
            if mode == "--in-place=update" {
                write_private(&dst, b"old");
            }
            let ready = t.path("written");
            let resume = t.path("publish");
            let mut child = Command::new(env!("CARGO_BIN_EXE_syq"))
                .args([
                    "cp",
                    mode,
                    metadata,
                    "--transfer-strategy=aligned-block",
                    "--performance-tuning=copy-path=ranges,workers=1,comparison-block-size=64K",
                    "--results-fd",
                    "1",
                    "--no-progress",
                    "--no-tcp",
                    "--syq-path",
                    env!("CARGO_BIN_EXE_syq"),
                    "--rsh",
                ])
                .arg(fake_rsh(&t))
                .arg(&src)
                .args(["--to", "fake", "--as"])
                .arg(&dst)
                .env("FAKE_REMOTE_HOME", t.path("home"))
                .env("FAKE_RSH_LOG", t.path("ssh.log"))
                .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
                .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &resume)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            wait_for_confinement_marker(&mut child, &ready, "source recheck before publication");
            // Copying access times makes the recheck notice a ctime change.
            // The retry finds the bytes in place before Finalize has set mtime.
            fs::set_permissions(&src, fs::Permissions::from_mode(0o640)).unwrap();
            release_confinement_barrier(&resume);
            let out = child.wait_with_output().unwrap();
            assert_output_ok(&out);
            assert_eq!(fs::metadata(&dst).unwrap().mtime(), 1_600_000_000, "{mode}");
            assert!(read(&dst) == bytes, "{mode}");
            let stdout = String::from_utf8(out.stdout).unwrap();
            let records = stdout
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .collect::<Vec<_>>();
            let result = records.last().unwrap();
            assert_eq!(result["files_transferred"], 1, "{stdout}");
            assert_eq!(result["files_unchanged"], 0, "{stdout}");
            assert_eq!(result["bytes_transferred"], bytes.len(), "{stdout}");
            assert_eq!(result["bytes_unchanged"], 0, "{stdout}");
            assert_eq!(result["metadata_updates"], 0, "{stdout}");
            assert!(
                records.iter().any(|r| r["type"] == "operation_result"
                    && r["action"] == "transfer_file"
                    && r["attempts"] == 2),
                "{stdout}"
            );
        }
    }
}

/// Run `command` from `src` to `dst`, to another machine (`up`), from one (`down`) or
/// `local`. Make `change` once `dst/file` is written in place and before `Finalize`,
/// so that the copy tries again. What `appears` comes to that name after the scan.
#[cfg(debug_assertions)]
fn retry_in_place(
    t: &Tmp,
    (command, way): (&[&str], &str),
    appears: Option<&[u8]>,
    change: impl FnOnce(),
) -> Output {
    retry_in_place_and(t, (command, way), &[], appears, change, &mut [])
}

/// The same with these `settings`, and then take each of these `steps` as the copy has
/// written `dst/file` again.
#[cfg(debug_assertions)]
fn retry_in_place_and(
    t: &Tmp,
    (command, way): (&[&str], &str),
    settings: &[(&str, &str)],
    appears: Option<&[u8]>,
    change: impl FnOnce(),
    steps: &mut [&mut dyn FnMut()],
) -> Output {
    let (written, publish) = (t.path("written"), t.path("publish"));
    let (preparing, prepare) = (t.path("preparing"), t.path("prepare"));
    let (from, to) = (t.s("src/"), t.s("dst/"));
    let mut copy = Command::new(env!("CARGO_BIN_EXE_syq"));
    copy.args(command).arg("--no-progress");
    if command[0] == "rsync" {
        copy.arg("-e")
            .arg(fake_rsh(t))
            .args(["--rsync-path", env!("CARGO_BIN_EXE_syq")]);
        let remote = |path: &str, is: bool| match is {
            true => format!("127.0.0.1:{path}"),
            false => path.to_string(),
        };
        copy.args([remote(&from, way == "down"), remote(&to, way == "up")]);
    } else {
        copy.arg("--rsh")
            .arg(fake_rsh(t))
            .args(["--syq-path", env!("CARGO_BIN_EXE_syq")]);
        if way == "down" {
            copy.args(["--from", "127.0.0.1"]);
        }
        copy.args(["--srcs-in", &from]);
        if way == "up" {
            copy.args(["--to", "127.0.0.1"]);
        }
        copy.args(["--into", &to]);
    }
    copy.env("FAKE_REMOTE_HOME", t.path("home"))
        .env("FAKE_RSH_LOG", t.path("ssh.log"))
        // Files compared in groups are written and finished in one step.
        .env("SYQ_TEST_PER_FILE_COMPARISON", "1")
        .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &written)
        .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &publish)
        .envs(settings.iter().copied());
    if appears.is_some() {
        copy.env("SYQ_TEST_HOLD_REQUEST", "prepare")
            .env("SYQ_TEST_HOLD_REQUEST_READY_FILE", &preparing)
            .env("SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE", &prepare)
            .env("SYQ_TEST_COPY_LOCAL_READY_FILE", &preparing)
            .env("SYQ_TEST_COPY_LOCAL_OPEN_CONTINUE_FILE", &prepare);
    }
    unsafe {
        copy.pre_exec(|| {
            libc::umask(0o022);
            Ok(())
        });
    }
    let mut child = copy
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    if let Some(contents) = appears {
        wait_for_confinement_marker(&mut child, &preparing, "preparing the file");
        write(&t.path("dst/file"), contents);
        release_confinement_barrier(&prepare);
    }
    wait_for_confinement_marker(&mut child, &written, "source recheck before publication");
    change();
    for step in steps {
        fs::remove_file(&written).unwrap();
        // The copy removes it again and waits for the next one.
        write(&t.path("once"), b"once");
        fs::rename(t.path("once"), &publish).unwrap();
        wait_for_confinement_marker(&mut child, &written, "the same once more");
        step();
    }
    release_confinement_barrier(&publish);
    let out = child.wait_with_output().unwrap();
    let log = stderr_of(&out);
    let retried = log.contains("changed during transfer, retrying");
    assert!(retried, "{command:?} {way}: {log}");
    out
}

/// While it is written in place, a file is writable by its owner, whatever mode it
/// gets in the end.
#[cfg(debug_assertions)]
#[test]
fn in_place_retry_gives_a_file_its_mode_when_the_written_bytes_match() {
    let new = &["cp", "--in-place=new"][..];
    let update = &["cp", "--in-place=update"][..];
    let rsync = &["rsync", "-rt", "--inplace"][..];
    let set_id = &["cp", "--in-place=new", "--copy-metadata=permissions"][..];
    let moved = &["mv", "--in-place=new"][..];
    let hashed = &[
        "cp",
        "--in-place=new",
        "--compare=hash",
        "--transfer-strategy=whole-file",
    ][..];
    for (command, source, existing, wanted) in [
        (new, 0o444, None, 0o444),
        (update, 0o555, None, 0o555),
        (rsync, 0o400, None, 0o400),
        (hashed, 0o444, None, 0o444),
        (set_id, 0o4555, None, 0o4555),
        (moved, 0o444, None, 0o444),
        // One that was there keeps its mode.
        (update, 0o444, Some(0o640), 0o640),
        (rsync, 0o444, Some(0o640), 0o640),
    ] {
        for way in ["up", "down", "local"] {
            if command[0] == "mv" && way != "up" {
                // It is renamed here, and --rsh moves nothing from a server.
                continue;
            }
            let case = format!("{command:?} {source:o} {existing:?} {way}");
            let t = Tmp::new();
            let (src, dst) = (t.path("src/file"), t.path("dst/file"));
            let bytes = prng(5 << 20, 31);
            write(&src, &bytes);
            fs::set_permissions(&src, fs::Permissions::from_mode(source)).unwrap();
            if let Some(mode) = existing {
                write(&dst, b"old");
                fs::set_permissions(&dst, fs::Permissions::from_mode(mode)).unwrap();
            }
            let out = retry_in_place(&t, (command, way), None, || {
                assert!(read(&dst) == bytes, "{case}: not written yet");
                set_mtime(&src, 1_600_000_000);
            });
            assert_output_ok(&out);
            let after = fs::metadata(&dst).unwrap();
            assert_eq!(after.mode() & 0o7777, wanted, "{case}");
            assert_eq!(after.mtime(), 1_600_000_000, "{case}");
            assert!(read(&dst) == bytes, "{case}");
        }
    }
}

/// A source can get other contents that fewer may read while it is copied. They never go
/// into a file that lets others read them, such as the one that the copy has created.
#[cfg(debug_assertions)]
#[test]
fn in_place_retry_lets_nobody_read_what_only_the_first_mode_allowed() {
    let new = &["cp", "--in-place=new"][..];
    let update = &["cp", "--in-place=update"][..];
    let set = &["cp", "--in-place=update", "--copy-metadata=permissions"][..];
    let rsync = &["rsync", "-rt", "--inplace"][..];
    let blocks = &["cp", "--in-place=new", "--transfer-strategy=aligned-block"][..];
    let hashed = &["cp", "--in-place=new", "--compare=hash"][..];
    // Each has a connection of its own, which could keep the first file open.
    let workers = &[
        "cp",
        "--in-place=new",
        "--performance-tuning=copy-path=ranges,workers=4",
    ][..];
    for (command, last) in [
        (workers, 0o644),
        (new, 0o600),
        (new, 0o644),
        (blocks, 0o644),
        (hashed, 0o644),
        (update, 0o644),
        (set, 0o640),
        (rsync, 0o644),
    ] {
        for way in ["up", "down", "local"] {
            let case = format!("{command:?} {last:o} {way}");
            let t = Tmp::new();
            let (src, dst) = (t.path("src/file"), t.path("dst/file"));
            let set_mode = |mode| fs::set_permissions(&src, fs::Permissions::from_mode(mode));
            let change = |contents: &[u8], mode: u32| {
                set_mode(0o600).unwrap();
                write(&src, contents);
                // Some filesystems count time in steps longer than this takes.
                set_mtime(&src, 1_600_000_000 + i64::from(contents[0]));
                set_mode(mode).unwrap();
            };
            // The modes of what holds these contents now, under whatever name.
            let modes_of = |contents: &[u8]| {
                let files = fs::read_dir(t.path("dst")).unwrap();
                let files = files.map(|file| file.unwrap().path());
                let holding = files.filter(|file| read(file) == contents);
                let mode = |file: PathBuf| fs::metadata(file).unwrap().mode() & 0o7777;
                holding.map(mode).collect::<Vec<_>>()
            };
            let size = if command == workers {
                40 << 20
            } else {
                5 << 20
            };
            let [first, second, third] = [41, 42, 43].map(|seed| prng(size, seed));
            write(&src, &first);
            set_mode(0o644).unwrap();
            let out = retry_in_place_and(
                &t,
                (command, way),
                &[],
                None,
                || {
                    assert_eq!(modes_of(&first), [0o644], "{case}");
                    change(&second, 0o600);
                },
                &mut [
                    &mut || {
                        assert_eq!(modes_of(&second), [0o600], "{case}");
                        change(&third, last);
                    },
                    &mut || {
                        // What more may read it can wait until all of it is there.
                        let modes = modes_of(&third);
                        assert_eq!(modes.len(), 1, "{case}");
                        assert_eq!(modes[0] & !last, 0, "{case}: {:o}", modes[0]);
                    },
                ],
            );
            assert_output_ok(&out);
            assert_eq!(modes_of(&third), [last], "{case}");
            assert!(read(&dst) == third, "{case}");
            assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 1, "{case}");
        }
    }
}

/// The copy may not hear that the receiver has begun the file anew, or finished it, as the
/// connection is lost.
#[cfg(debug_assertions)]
#[test]
fn in_place_retry_goes_on_after_a_lost_reply() {
    let new = &["cp", "--in-place=new"][..];
    let update = &["cp", "--in-place=update"][..];
    let rsync = &["rsync", "-rt", "--inplace"][..];
    for command in [new, update, rsync] {
        for (request, nth) in [("prepare", "2"), ("finalize", "1")] {
            let case = format!("{command:?} {request}");
            let t = Tmp::new();
            let (src, dst) = (t.path("src/file"), t.path("dst/file"));
            let [first, second] = [51, 52].map(|seed| prng(5 << 20, seed));
            write(&src, &first);
            fs::set_permissions(&src, fs::Permissions::from_mode(0o644)).unwrap();
            let change = || {
                fs::set_permissions(&src, fs::Permissions::from_mode(0o600)).unwrap();
                write(&src, &second);
                set_mtime(&src, 1_600_000_000);
            };
            let dropped = t.s("dropped");
            let settings = [
                ("SYQ_TEST_DROP_AFTER_REQUEST", request),
                ("SYQ_TEST_DROP_AFTER_N_REQUESTS", nth),
                ("SYQ_TEST_DROP_MARKER", &dropped),
            ];
            let finished = request == "finalize";
            let mut later = || {
                if finished {
                    // The copy asks once more whether the source is as it was.
                    assert!(t.path("dropped").exists(), "{case}");
                    change();
                }
            };
            let mut written = || assert!(t.path("dropped").exists(), "{case}");
            let steps: &mut [&mut dyn FnMut()] = match finished {
                true => &mut [&mut later, &mut written],
                false => &mut [&mut written],
            };
            let out = retry_in_place_and(
                &t,
                (command, "up"),
                &settings,
                None,
                || {
                    if !finished {
                        change();
                    }
                },
                steps,
            );
            assert_output_ok(&out);
            assert!(read(&dst) == second, "{case}");
            assert_eq!(fs::metadata(&dst).unwrap().mode() & 0o7777, 0o600, "{case}");
            assert_eq!(fs::read_dir(t.path("dst")).unwrap().count(), 1, "{case}");
        }
    }
}

/// An update in place cuts a longer file only in the end. If the source has grown by
/// then to what the file holds, nothing is left to cut.
#[cfg(debug_assertions)]
#[test]
fn in_place_retry_keeps_the_old_end_of_a_file_when_the_source_has_it_too() {
    let update = &["cp", "--in-place=update"][..];
    let rsync = &["rsync", "-rt", "--inplace"][..];
    let hashed = &[
        "cp",
        "--in-place=update",
        "--compare=hash",
        "--transfer-strategy=whole-file",
    ][..];
    let blocks = &[
        "cp",
        "--in-place=update",
        "--transfer-strategy=aligned-block",
    ][..];
    for command in [update, rsync, hashed, blocks] {
        for way in ["up", "down", "local"] {
            let case = format!("{command:?} {way}");
            let t = Tmp::new();
            let (src, dst) = (t.path("src/file"), t.path("dst/file"));
            let whole = prng(6 << 20, 32);
            let (start, _) = whole.split_at(5 << 20);
            write(&src, start);
            let mut old = whole.clone();
            old[..5 << 20].fill(1);
            write(&dst, &old);
            let out = retry_in_place(&t, (command, way), None, || {
                assert!(read(&dst) == whole, "{case}: not written yet");
                write(&src, &whole);
            });
            assert_output_ok(&out);
            assert!(read(&dst) == whole, "{case}: {}", read(&dst).len());
        }
    }
}

/// If another file takes the name first, the copy writes beside it. A retry that finds
/// the other one right must not publish what an earlier attempt wrote.
#[cfg(debug_assertions)]
#[test]
fn in_place_retry_leaves_a_file_that_appeared_when_it_matches_the_source() {
    let new = &["cp", "--in-place=new"][..];
    let update = &["cp", "--in-place=update"][..];
    let rsync = &["rsync", "-rt", "--inplace"][..];
    let hashed = &[
        "cp",
        "--in-place=new",
        "--compare=hash",
        "--transfer-strategy=whole-file",
    ][..];
    for command in [new, update, rsync, hashed] {
        for way in ["up", "down", "local"] {
            let case = format!("{command:?} {way}");
            let t = Tmp::new();
            let (src, dst) = (t.path("src/file"), t.path("dst/file"));
            let (first, second) = (prng(5 << 20, 33), prng(5 << 20, 34));
            write(&src, &first);
            fs::create_dir(t.path("dst")).unwrap();
            let out = retry_in_place(&t, (command, way), Some(&second), || {
                write(&src, &second);
            });
            assert!(read(&dst) == second, "{case}");
            let log = stderr_of(&out);
            let refused = log.contains("changed after it was compared");
            assert!(out.status.success() || refused, "{case}: {log}");
        }
    }
}

#[test]
fn size_match_repairs_mtime_without_replacing_contents() {
    let t = Tmp::new();
    let src = t.path("src");
    let dst = t.path("dst");
    write(&src, b"new");
    write(&dst, b"old");
    set_mtime(&src, 1_700_000_000);
    set_mtime(&dst, 1_600_000_000);
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o400)).unwrap();
    let before = fs::metadata(&dst).unwrap();
    for (flag, expected, mtime) in [
        ("-n", 1, 1_600_000_000),
        ("--no-progress", 1, 1_700_000_000),
        ("--no-progress", 0, 1_700_000_000),
    ] {
        let args = [
            "--compare=size",
            "--copy-metadata=mtime",
            "--results-fd",
            "1",
            flag,
        ];
        assert_mtime_updates(&metadata_copy(&t, None, &src, &dst, &args), expected);
        let after = fs::metadata(&dst).unwrap();
        assert_eq!(after.ino(), before.ino());
        assert_eq!(after.mode(), before.mode());
        assert_eq!(after.mtime(), mtime);
        assert_eq!(read(&dst), b"old");
    }
}

#[test]
fn matching_contents_still_take_an_exact_mapping_mtime() {
    let t = Tmp::new();
    for name in ["src/file", "dst/file"] {
        write(&t.path(name), b"same");
        set_mtime(&t.path(name), 1_700_000_000);
    }
    let mut entry: serde_json::Value =
        serde_json::from_str(&entry_line("file", "file", Some("file"))).unwrap();
    entry["metadata"] = serde_json::json!({"mtime":1_700_000_000, "mtime_nsec":123_456_789});
    for (flag, expected) in [("-nq", 1), ("-q", 1), ("-q", 0)] {
        let out = syq_cp_in(
            &t.path(""),
            &[
                "-C",
                "src",
                "--mapping-fd",
                "0",
                "--into",
                "dst",
                "--compare=hash",
                "--results-fd",
                "1",
                flag,
            ],
            Some(entry.to_string().as_bytes()),
        );
        assert_output_ok(&out);
        assert_mtime_updates(&String::from_utf8(out.stdout).unwrap(), expected);
        let after = fs::metadata(t.path("dst/file")).unwrap();
        assert_eq!(after.mtime(), 1_700_000_000);
        assert_eq!(
            after.mtime_nsec(),
            if flag == "-q" { 123_456_789 } else { 0 }
        );
    }
}

/// Read a system-owned executable as a source to exercise the receiver's
/// unprivileged ownership policy without requiring root or changing users.
#[test]
fn an_unprivileged_owner_request_is_not_a_confirmed_update() {
    let source = Path::new("/usr/bin/true");
    let Ok(src) = fs::symlink_metadata(source) else {
        return;
    };
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || !src.is_file() || src.uid() == uid || src.mode() & 0o6000 != 0 {
        return;
    }
    let t = Tmp::new();
    let dst = t.path("copy");
    let ssh = fake_ssh(&t);
    let request = "--copy-metadata=ownership,mtime,permissions";
    metadata_copy(&t, None, source, &dst, &[request]);
    let original = fs::metadata(&dst).unwrap();
    let group_kept = original.gid() != src.gid();
    // Exercise both the small SSH upload and the ordinary transfer engine.
    for (remote, option) in [
        (None, None),
        (None, Some("--compare=hash")),
        (Some(ssh.as_path()), None),
        (Some(ssh.as_path()), Some("--widen-dirs=all")),
        (Some(ssh.as_path()), Some("--compare=hash")),
    ] {
        let copy = |preview| {
            let mut args = vec![request];
            args.extend(option);
            if preview {
                args.push("-n");
            }
            metadata_copy(&t, remote, source, &dst, &args)
        };
        let preview = copy(true);
        assert!(!preview.contains("unconfirmed"), "{preview}");
        let prediction = if remote.is_some() {
            "ownership subject to permissions on 1 entry"
        } else {
            "owner kept on 1 entry"
        };
        assert!(preview.contains(prediction), "{preview}");
        assert!(!preview.contains("metadata-only entry"), "{preview}");

        // Local copies can transfer a file again when its time differs.
        // A hash comparison and a small upload both compare its contents.
        let check_time = option == Some("--compare=hash") || (remote.is_some() && option.is_none());
        for repair in ["none", "permissions"]
            .into_iter()
            .chain(check_time.then_some("mtime"))
        {
            match repair {
                "permissions" => {
                    fs::set_permissions(&dst, fs::Permissions::from_mode(0o600)).unwrap()
                }
                "mtime" => set_mtime(&dst, src.mtime() - 10),
                _ => {}
            }
            let text = copy(false);
            assert!(
                !text.contains("unconfirmed") && !text.contains("subject to permissions"),
                "{text}"
            );
            assert!(text.contains("owner kept on 1 entry"), "{text}");
            assert_eq!(text.contains("group kept on 1 entry"), group_kept, "{text}");
            assert_eq!(
                text.contains("updated metadata on 1 entry"),
                repair != "none",
                "{text}"
            );
            if repair == "none" {
                assert!(!text.contains("updated metadata"), "{text}");
            }
            let after = fs::metadata(&dst).unwrap();
            assert_eq!(
                (after.uid(), after.gid(), after.ino()),
                (uid, original.gid(), original.ino())
            );
            assert_eq!(after.mode() & 0o7777, src.mode() & 0o7777);
            assert_eq!(after.mtime(), src.mtime());
            assert_eq!(read(&dst), read(source));
        }
    }
}

#[test]
fn small_upload_reports_confirmed_repairs_when_ownership_already_matches() {
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    write(&t.path("src"), b"small");
    write(&t.path("dst"), b"small");
    for name in ["src", "dst"] {
        set_mtime(&t.path(name), 1_000_000_000);
    }
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o644)).unwrap();
    let run =
        |metadata: &str| metadata_copy(&t, Some(&ssh), &t.path("src"), &t.path("dst"), &[metadata]);
    for (time, metadata) in [
        (1_000_000_000, "--copy-metadata=permissions,ownership"),
        (1_100_000_000, "--copy-metadata=mtime,ownership"),
    ] {
        set_mtime(&t.path("src"), time);
        let text = run(metadata);
        assert!(text.contains("updated metadata on 1 entry"), "{text}");
        assert!(
            !text.contains("unconfirmed") && !text.contains("kept"),
            "{text}"
        );
        assert_eq!(permission_bits(&t.path("dst")), 0o600);
        assert_eq!(fs::metadata(t.path("dst")).unwrap().mtime(), time);
        let rerun = run(metadata);
        assert!(
            !rerun.contains("unconfirmed") && !rerun.contains("updated metadata"),
            "{rerun}"
        );
    }
}

#[test]
fn a_group_change_is_a_confirmed_directory_update() {
    let Some(group) = another_group() else { return };
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    fs::create_dir(t.path("dst")).unwrap();
    std::os::unix::fs::chown(t.path("src"), None, Some(group)).unwrap();
    std::os::unix::fs::chown(t.path("dst"), None, Some(unsafe { libc::getegid() })).unwrap();
    let preview = syq_cp_in(
        &t.0,
        &["src", "--as", "dst", "--copy-metadata=ownership", "-nv"],
        None,
    );
    assert_output_ok(&preview);
    let text = String::from_utf8(preview.stdout).unwrap();
    assert!(
        text.contains("group change subject to permissions for dst/")
            && !text.contains("unconfirmed"),
        "{text}"
    );
    let ssh = fake_ssh(&t);
    for remote in [None, Some(ssh.as_path())] {
        std::os::unix::fs::chown(t.path("dst"), None, Some(unsafe { libc::getegid() })).unwrap();
        for first in [true, false] {
            let text = metadata_copy(
                &t,
                remote,
                &t.path("src"),
                &t.path("dst"),
                &["--copy-metadata=ownership"],
            );
            assert_eq!(
                text.contains("updated metadata on 1 entry"),
                first,
                "{text}"
            );
            assert!(
                !text.contains("kept") && !text.contains("unconfirmed"),
                "{text}"
            );
            assert_eq!(fs::metadata(t.path("dst")).unwrap().gid(), group);
        }
    }
}

#[test]
fn a_group_change_is_a_confirmed_file_update_on_quick_and_content_matches() {
    let Some(group) = another_group() else { return };
    let t = Tmp::new();
    let ssh = fake_ssh(&t);
    let (src, dst) = (t.path("src"), t.path("dst"));
    for file in [&src, &dst] {
        write(file, b"same");
        set_mtime(file, 1_000_000_000);
    }
    std::os::unix::fs::chown(&src, None, Some(group)).unwrap();
    let inode = fs::metadata(&dst).unwrap().ino();
    for remote in [None, Some(ssh.as_path())] {
        for compare in [None, Some("--compare=hash")] {
            std::os::unix::fs::chown(&dst, None, Some(unsafe { libc::getegid() })).unwrap();
            let mut args = vec!["--copy-metadata=ownership"];
            args.extend(compare);
            for first in [true, false] {
                let text = metadata_copy(&t, remote, &src, &dst, &args);
                assert_eq!(
                    text.contains("updated metadata on 1 entry"),
                    first,
                    "{text}"
                );
                assert!(
                    !text.contains("unconfirmed") && !text.contains("kept"),
                    "{text}"
                );
                let after = fs::metadata(&dst).unwrap();
                assert_eq!((after.gid(), after.ino()), (group, inode));
            }
        }
    }
    std::os::unix::fs::chown(&dst, None, Some(unsafe { libc::getegid() })).unwrap();
    let out = syq(&["-tgi", &t.s("src"), &t.s("dst")]);
    assert_output_ok(&out);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains(".f.....g...") && text.contains("updated metadata on 1 entry"),
        "{text}"
    );
    assert_eq!(fs::metadata(&dst).unwrap().gid(), group);
}

#[test]
fn a_hardlink_representative_reports_its_group_update_once() {
    let Some(group) = another_group() else { return };
    for compare in [None, Some("--compare=hash")] {
        let t = Tmp::new();
        for name in ["src/a", "dst/a"] {
            write(&t.path(name), b"same");
            set_mtime(&t.path(name), 1_000_000_000);
        }
        fs::hard_link(t.path("src/a"), t.path("src/b")).unwrap();
        std::os::unix::fs::chown(t.path("src/a"), None, Some(group)).unwrap();
        std::os::unix::fs::chown(t.path("dst/a"), None, Some(unsafe { libc::getegid() })).unwrap();
        let inode = fs::metadata(t.path("dst/a")).unwrap().ino();
        let mut args = vec![
            "src/a",
            "src/b",
            "--into",
            "dst",
            "--copy-metadata=ownership,hardlinks",
            "-v",
        ];
        args.extend(compare);
        let out = syq_cp_in(&t.0, &args, None);
        assert_output_ok(&out);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.contains("updated metadata on 1 entry") && !text.contains("unconfirmed"),
            "{text}"
        );
        for name in ["dst/a", "dst/b"] {
            let stat = fs::metadata(t.path(name)).unwrap();
            assert_eq!((stat.gid(), stat.ino()), (group, inode));
        }
    }
}

#[test]
fn an_itemized_owner_difference_is_explained_when_the_owner_will_be_kept() {
    let source = "/usr/bin/true";
    let Ok(src) = fs::symlink_metadata(source) else {
        return;
    };
    let uid = unsafe { libc::geteuid() };
    if uid == 0 || !src.is_file() || src.uid() == uid {
        return;
    }
    let t = Tmp::new();
    let target = t.s("copy");
    assert_output_ok(&syq(&["-t", source, &target]));
    for flag in ["-toni", "-toi"] {
        let out = syq(&[flag, source, &target]);
        assert_output_ok(&out);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(".f....o...."), "{text}");
        assert!(
            text.contains("owner kept on 1 entry") && !text.contains("changes: none"),
            "{text}"
        );
        assert!(
            !text.contains("updated metadata") && !text.contains("unconfirmed"),
            "{text}"
        );
        assert_eq!(fs::metadata(&target).unwrap().uid(), uid);
    }
}

/// A copy does not ask the receiver to change an owner or a group that it cannot set, for
/// files, and with comparing also for directories. Such a request would fail here.
#[cfg(debug_assertions)]
#[test]
fn nothing_is_requested_for_an_owner_that_cannot_be_set() {
    let Some(source) = tree_of_another_user(false) else {
        return;
    };
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let mut files = Vec::new();
    let mut left = vec![source.clone()];
    while let Some(path) = left.pop() {
        for entry in fs::read_dir(&path).unwrap() {
            let entry = entry.unwrap();
            match entry.file_type().unwrap() {
                kind if kind.is_dir() => left.push(entry.path()),
                kind if kind.is_file() => files.push(entry.path()),
                _ => {}
            }
        }
    }
    let file = files[files.len() / 2].file_name().unwrap();
    // macOS does not say which groups an account is in.
    let what = match cfg!(target_os = "linux") {
        true => &["-a"][..],
        false => &["-rlt", "-o"],
    };
    for remote in [false, true] {
        let dst = t.path(if remote { "far" } else { "near" });
        let copy = |fails: &std::ffi::OsStr| {
            let from = format!("{}/", source.display());
            let to = match remote {
                true => format!("host:{}/", dst.display()),
                false => format!("{}/", dst.display()),
            };
            let mut args = vec!["rsync"];
            args.extend(what);
            args.extend([&from, &to].map(String::as_str));
            match remote {
                true => {
                    args.extend(["--rsync-path", env!("CARGO_BIN_EXE_syq")]);
                    remote_syq_command(&t, &rsh, &args[1..])
                }
                false => {
                    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                    command.args(&args);
                    command
                }
            }
            .env("SYQ_TEST_FAIL_SETMETA", fails)
            .run()
            .unwrap()
        };
        assert_output_ok(&copy(std::ffi::OsStr::new("")));
        let again = copy(file);
        assert_output_ok(&again);
        let said = String::from_utf8_lossy(&again.stdout);
        assert!(said.contains("transferred 0 files"), "{said}");
        assert!(said.contains("owner kept on"), "{said}");
        // It is requested for another change, and fails then.
        for file in files.iter().filter(|it| it.file_name() == Some(file)) {
            let copied = dst.join(file.strip_prefix(&source).unwrap());
            fs::set_permissions(copied, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let changed = copy(file);
        let fails = changed.status.code() == Some(23);
        assert_eq!(fails, what == ["-a"], "{remote}: {changed:?}");
    }
}
