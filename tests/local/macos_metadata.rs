use super::*;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

fn set_attr(path: &Path, name: &str, value: &[u8]) {
    let original = fs::symlink_metadata(path).unwrap();
    let restore = !original.file_type().is_symlink() && original.mode() & 0o200 == 0;
    if restore {
        fs::set_permissions(path, fs::Permissions::from_mode(original.mode() | 0o200)).unwrap();
    }
    let pathname = path;
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = CString::new(name).unwrap();
    assert_eq!(
        unsafe {
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    if restore {
        fs::set_permissions(pathname, original.permissions()).unwrap();
    }
}
fn attr(path: &Path, name: &str) -> Option<Vec<u8>> {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = CString::new(name).unwrap();
    let mut value = vec![0; 1024 * 1024];
    let count = unsafe {
        libc::getxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    if count < 0 {
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOATTR)
        );
        None
    } else {
        value.truncate(count as usize);
        Some(value)
    }
}
fn chmod(path: &Path, arguments: &[&str]) {
    // Apple's chmod opens FIFO ACL targets for reading. Keep both ends open
    // while constructing the fixture so that utility cannot wait for a writer.
    let _fifo = if fs::symlink_metadata(path).unwrap().file_type().is_fifo() {
        Some(
            OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
                .unwrap(),
        )
    } else {
        None
    };
    let output = Command::new("/bin/chmod")
        .args(arguments)
        .arg(path)
        .run()
        .unwrap();
    assert_output_ok(&output);
}
fn acl(path: &Path) -> Vec<String> {
    // -n prints each entry's stored principal GUID. Name rendering depends on
    // directory-service lookups, which can fail briefly on a freshly booted
    // host and make identical ACLs compare unequal.
    let output = Command::new("/bin/ls")
        .arg("-lden")
        .arg(path)
        .run()
        .unwrap();
    assert_output_ok(&output);
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .skip(1)
        .map(str::to_owned)
        .collect()
}
fn verify(source: &Path, destination: &Path) {
    assert_eq!(
        acl(source),
        acl(destination),
        "ACL {}",
        destination.display()
    );
    for name in [
        "org.syq.binary",
        "org.syq.empty",
        "user.literal",
        "com.apple.ResourceFork",
        "com.apple.FinderInfo",
    ] {
        assert_eq!(
            attr(source, name),
            attr(destination, name),
            "{} {name}",
            destination.display()
        );
    }
    let (a, b) = (
        fs::symlink_metadata(source).unwrap(),
        fs::symlink_metadata(destination).unwrap(),
    );
    assert_eq!(a.mode() & 0o7777, b.mode() & 0o7777);
    assert_eq!((a.mtime(), a.mtime_nsec()), (b.mtime(), b.mtime_nsec()));
}

#[test]
fn native_acl_and_xattrs_cover_clones_ranges_hardlinks_and_reconciliation() {
    for tuning in ["copy-path=auto", "copy-path=ranges"] {
        let t = Tmp::new();
        write(&t.path("src/nested/large"), &prng(5 << 20, 11));
        write(&t.path("src/small"), b"small");
        fs::hard_link(t.path("src/nested/large"), t.path("src/alias")).unwrap();
        // Directory inheritance is observable independently through chmod/ls.
        chmod(&t.path("src/nested"), &["+a", "everyone allow read,readattr,readextattr,readsecurity,file_inherit,directory_inherit"]);
        for name in ["nested/large", "small"] {
            let path = t.path(&format!("src/{name}"));
            chmod(&path, &["+a", "everyone deny execute"]);
            chmod(
                &path,
                &[
                    "+a",
                    "everyone allow read,readattr,readextattr,readsecurity",
                ],
            );
            set_attr(&path, "org.syq.binary", &[0, 255, 4, 0]);
            set_attr(&path, "org.syq.empty", b"");
            set_attr(&path, "user.literal", b"namespace stays literal on macOS");
            set_attr(&path, "com.apple.ResourceFork", &prng(8192, 73));
            set_attr(&path, "com.apple.FinderInfo", &[37; 32]);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o440)).unwrap();
        }
        let from = t.s("src/");
        let to = t.s("dst/");
        let tuning = format!("--performance-tuning={tuning}");
        let args = ["-aHAX", &tuning, &from, &to];
        run_ok(&args);
        for name in ["nested", "nested/large", "small", "alias"] {
            verify(
                &t.path(&format!("src/{name}")),
                &t.path(&format!("dst/{name}")),
            );
        }
        assert_eq!(
            fs::metadata(t.path("dst/alias")).unwrap().ino(),
            fs::metadata(t.path("dst/nested/large")).unwrap().ino()
        );
        let before = fs::metadata(t.path("dst/nested/large")).unwrap();
        set_attr(&t.path("dst/small"), "org.syq.stale", b"remove");
        chmod(&t.path("src/small"), &["-N"]);
        chmod(&t.path("src/nested"), &["-N"]);
        set_attr(&t.path("src/small"), "org.syq.binary", b"metadata only");
        run_ok(&args);
        assert_eq!(attr(&t.path("dst/small"), "org.syq.stale"), None);
        for name in ["nested", "nested/large", "small"] {
            verify(
                &t.path(&format!("src/{name}")),
                &t.path(&format!("dst/{name}")),
            );
        }
        assert_eq!(
            before.ino(),
            fs::metadata(t.path("dst/nested/large")).unwrap().ino()
        );
        fs::set_permissions(t.path("src/small"), fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(t.path("dst/small"), fs::Permissions::from_mode(0o640)).unwrap();
        // In-place copies require writable destinations, including unchanged
        // representatives opened for range comparison. Final metadata restores
        // the source's read-only mode on this shared destination inode.
        fs::set_permissions(t.path("dst/alias"), fs::Permissions::from_mode(0o640)).unwrap();
        write(&t.path("src/small"), b"changed bytes");
        run_ok(&["-aHAXc", "--inplace", &from, &to]);
        assert_eq!(read(&t.path("dst/small")), b"changed bytes");
        verify(&t.path("src/small"), &t.path("dst/small"));
    }
}

#[test]
fn native_metadata_on_links_fifos_and_inherited_directories() {
    let t = Tmp::new();
    write(&t.path("src/target"), b"target");
    fs::create_dir(t.path("src/empty")).unwrap();
    std::os::unix::fs::symlink("target", t.path("src/link")).unwrap();
    mkfifo(&t.path("src/fifo"));
    for name in ["link", "fifo", "empty", ""] {
        let path = t.path(&format!("src/{name}"));
        set_attr(&path, "org.syq.binary", &[7, 0, 255]);
        chmod(
            &path,
            &[
                "-h",
                "+a",
                "everyone allow readattr,readextattr,readsecurity",
            ],
        );
    }
    fs::create_dir(t.path("dst")).unwrap();
    chmod(
        &t.path("dst"),
        &[
            "+a",
            "everyone allow read,readattr,file_inherit,directory_inherit",
        ],
    );
    run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
    for name in ["link", "fifo", "empty", "target", ""] {
        verify(
            &t.path(&format!("src/{name}")),
            &t.path(&format!("dst/{name}")),
        );
    }
    assert_eq!(
        fs::read_link(t.path("dst/link")).unwrap(),
        Path::new("target")
    );
    assert!(fs::metadata(t.path("dst/fifo"))
        .unwrap()
        .file_type()
        .is_fifo());
}

#[cfg(debug_assertions)]
#[test]
fn native_metadata_survives_lost_publication_reply_and_plain_copy_does_not_select_it() {
    let t = Tmp::new();
    write(&t.path("source"), &prng(2 << 20, 55));
    set_attr(&t.path("source"), "org.syq.binary", &[9, 0, 8]);
    chmod(&t.path("source"), &["+a", "everyone allow read,readattr"]);
    run_ok(&["-a", &t.s("source"), &t.s("plain")]);
    assert_eq!(attr(&t.path("plain"), "org.syq.binary"), None);
    assert!(acl(&t.path("plain")).is_empty());
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    let remote = format!("fake:{}", t.s("remote"));
    let marker = t.path("drop-once");
    let output = remote_syq_command(
        &t,
        &rsh,
        &[
            "-aAX",
            "--performance-tuning=copy-path=ranges",
            "--syq-no-bootstrap",
            &t.s("source"),
            &remote,
        ],
    )
    .env("SYQ_TEST_DROP_AFTER_REQUEST", "finalize")
    .env("SYQ_TEST_DROP_MARKER", &marker)
    .run()
    .unwrap();
    assert_output_ok(&output);
    assert!(marker.exists());
    verify(&t.path("source"), &t.path("remote"));
    assert_eq!(read(&t.path("source")), read(&t.path("remote")));
}

#[test]
fn compressed_storage_is_excluded_and_resource_fork_conflicts_fail_without_corruption() {
    use std::os::macos::fs::MetadataExt;
    let t = Tmp::new();
    let data = b"compressible metadata test\n".repeat(200_000);
    write(&t.path("original"), &data);
    let output = Command::new("/usr/bin/ditto")
        .arg("--hfsCompression")
        .args([&t.s("original"), &t.s("compressed")])
        .run()
        .unwrap();
    assert_output_ok(&output);
    assert_ne!(
        fs::metadata(t.path("compressed")).unwrap().st_flags() & libc::UF_COMPRESSED,
        0
    );
    run_ok(&[
        "-a",
        "--performance-tuning=copy-path=ranges",
        &t.s("compressed"),
        &t.s("ranged-copy"),
    ]);
    assert!(read(&t.path("ranged-copy")) == data);
    set_attr(&t.path("compressed"), "org.syq.binary", b"public attribute");
    run_ok(&["-aAX", &t.s("compressed"), &t.s("copy")]);
    assert_eq!(read(&t.path("copy")), data);
    assert_eq!(
        fs::metadata(t.path("copy")).unwrap().st_flags() & libc::UF_COMPRESSED,
        0
    );
    assert_eq!(
        attr(&t.path("copy"), "org.syq.binary"),
        Some(b"public attribute".to_vec())
    );
    set_attr(
        &t.path("original"),
        "com.apple.ResourceFork",
        b"user resource fork",
    );
    let output = compat_command()
        .args(["-aXc", &t.s("original"), &t.s("compressed")])
        .run()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("resource fork on a compressed destination"),
        "{output:?}"
    );
    assert_eq!(read(&t.path("compressed")), data);
}

#[test]
fn an_acl_denying_deletion_can_be_published() {
    let t = Tmp::new();
    write(&t.path("source"), b"protected content");
    chmod(&t.path("source"), &["+a", "everyone deny delete"]);
    let expected = acl(&t.path("source"));
    let output = compat_command()
        .args(["-aA", &t.s("source"), &t.s("copy")])
        .run()
        .unwrap();
    let copied = t.path("copy").exists().then(|| acl(&t.path("copy")));
    // Remove the fixture's deletion denial even when publication failed.
    chmod(&t.path("source"), &["-N"]);
    if copied.is_some() {
        chmod(&t.path("copy"), &["-N"]);
    }
    assert_output_ok(&output);
    assert_eq!(copied, Some(expected));
    assert_eq!(read(&t.path("copy")), b"protected content");
}

#[test]
fn hardlinks_with_deletion_denial_are_rejected_before_copying() {
    let t = Tmp::new();
    write(&t.path("src/one"), b"protected content");
    fs::hard_link(t.path("src/one"), t.path("src/two")).unwrap();
    chmod(&t.path("src/one"), &["+a", "everyone deny delete"]);
    let expected = acl(&t.path("src/one"));
    chmod(&t.path("src/one"), &["-N"]);
    for options in [&["-aHA"][..], &["-naHA"], &["-aHA", "--inplace"]] {
        write(&t.path("existing/one"), b"old one");
        write(&t.path("existing/two"), b"old two");
        for destination in ["fresh", "existing"] {
            chmod(&t.path("src/one"), &["+a", "everyone deny delete"]);
            let output = compat_command()
                .args(options)
                .args([&t.s("src/"), &t.s(destination)])
                .run()
                .unwrap();
            let source_acl = acl(&t.path("src/one"));
            chmod(&t.path("src/one"), &["-N"]);
            // Clear unexpected copied ACLs before assertions so a regression
            // cannot leave deletion-protected fixtures on the runner.
            for name in ["one", "two"] {
                let path = t.path(&format!("{destination}/{name}"));
                if path.exists() {
                    chmod(&path, &["-N"]);
                }
            }
            assert_eq!(source_acl, expected);
            assert!(!output.status.success(), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("cannot preserve hardlinks with a macOS ACL that denies deletion"),
                "{output:?}"
            );
        }
        assert!(!t.path("fresh").exists());
        assert_eq!(read(&t.path("existing/one")), b"old one");
        assert_eq!(read(&t.path("existing/two")), b"old two");
    }
    // One selected name is safe, even if the inode has other source names.
    chmod(&t.path("src/one"), &["+a", "everyone deny delete"]);
    let single = compat_command()
        .args(["-aHA", &t.s("src/one"), &t.s("single")])
        .run()
        .unwrap();
    let single_acl = t.path("single").exists().then(|| acl(&t.path("single")));
    let independent = compat_command()
        .args(["-aA", &t.s("src/"), &t.s("independent")])
        .run()
        .unwrap();
    let independent_acls: Vec<_> = ["one", "two"]
        .map(|name| t.path(&format!("independent/{name}")))
        .iter()
        .map(|path| path.exists().then(|| acl(path)))
        .collect();
    chmod(&t.path("src/one"), &["-N"]);
    for name in ["single", "independent/one", "independent/two"] {
        if t.path(name).exists() {
            chmod(&t.path(name), &["-N"]);
        }
    }
    assert_output_ok(&single);
    assert_eq!(single_acl, Some(expected.clone()));
    assert_output_ok(&independent);
    assert_eq!(independent_acls, vec![Some(expected); 2]);
    assert_ne!(
        fs::metadata(t.path("independent/one")).unwrap().ino(),
        fs::metadata(t.path("independent/two")).unwrap().ino()
    );
}

#[cfg(debug_assertions)]
#[test]
fn acl_staging_is_private_before_small_and_ranged_writes() {
    for native in [true, false] {
        for ranges in [false, true] {
            for inherited in [false, true] {
                let t = Tmp::new();
                let bytes = prng(32 * 1024, 918);
                write(&t.path("source"), &bytes);
                fs::set_permissions(t.path("source"), fs::Permissions::from_mode(0o644)).unwrap();
                chmod(&t.path("source"), &["+a", "user:nobody deny read"]);
                fs::create_dir(t.path("destination")).unwrap();
                if inherited {
                    chmod(&t.path("destination"), &["+a", "everyone allow read,readattr,readextattr,readsecurity,file_inherit,directory_inherit"]);
                }
                let ready = t.path("ready");
                let continuation = t.path("continue");
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                if native {
                    command.args([
                        "cp",
                        "--copy-metadata=acls",
                        &t.s("source"),
                        "--as",
                        &t.s("destination/file"),
                    ]);
                } else {
                    command.args(["rsync", "-aA", &t.s("source"), &t.s("destination/file")]);
                }
                command.arg("--no-progress");
                if ranges {
                    command.arg("--performance-tuning=copy-path=ranges,workers=1");
                }
                command
                    .env(
                        if ranges {
                            "SYQ_TEST_PARTIAL_READY_FILE"
                        } else {
                            "SYQ_TEST_SMALL_STAGE_READY_FILE"
                        },
                        &ready,
                    )
                    .env(
                        if ranges {
                            "SYQ_TEST_PARTIAL_CONTINUE_FILE"
                        } else {
                            "SYQ_TEST_SMALL_STAGE_CONTINUE_FILE"
                        },
                        &continuation,
                    )
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut child = command.start().unwrap();
                wait_for_confinement_marker(&mut child, &ready, "ACL stage before data");
                let stages = partial_files(&t.path("destination"));
                assert_eq!(stages.len(), 1);
                let mode = fs::metadata(&stages[0]).unwrap().mode() & 0o777;
                let staged_acl = acl(&stages[0]);
                release_confinement_barrier(&continuation);
                let output = child.wait_with_output().unwrap();
                assert_output_ok(&output);
                assert_eq!(read(&t.path("destination/file")), bytes);
                assert_eq!(acl(&t.path("source")), acl(&t.path("destination/file")));
                assert_eq!(
                    mode, 0o600,
                    "native={native}, ranges={ranges}, inherited={inherited}"
                );
                assert!(
                    staged_acl.is_empty(),
                    "inherited access on stage: {staged_acl:?}"
                );
            }
        }
    }
}

/// Without -A a new sidecar takes its directory's inheritable ACL entries
/// whatever its mode, so it can be readable by someone who could not read
/// the old file or an earlier copy's partial. Neither one's own bytes may be
/// copied into it then; a partial that inherited the same entries may.
#[cfg(debug_assertions)]
#[test]
fn an_inheriting_sidecar_takes_no_bytes_its_readers_could_not_read() {
    let half = 4 << 20;
    // No partial; one from before the directory's policy; one under it.
    for partial in [None, Some(false), Some(true)] {
        let t = Tmp::new();
        fs::create_dir(t.path("dst")).unwrap();
        let old = [vec![b'a'; half], vec![b's'; half]].concat();
        let new = [vec![b'b'; half], vec![b's'; half]].concat();
        write(&t.path("dst/file"), &old);
        fs::set_permissions(t.path("dst/file"), fs::Permissions::from_mode(0o600)).unwrap();
        set_mtime(&t.path("dst/file"), 1);
        write(&t.path("src"), &new);
        fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o600)).unwrap();
        let stale = t.path("dst/.file.syq-tmp.abcdefghijklmnop");
        let leave_partial = || {
            write(&stale, &vec![b'c'; 2 * half]);
            fs::set_permissions(&stale, fs::Permissions::from_mode(0o600)).unwrap();
        };
        if partial == Some(false) {
            leave_partial();
        }
        chmod(
            &t.path("dst"),
            &["+a", "user:nobody allow read,file_inherit"],
        );
        if partial == Some(true) {
            leave_partial();
        }
        assert!(acl(&t.path("dst/file")).is_empty());
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut child = compat_command()
            .args([
                "-a",
                "--no-progress",
                "--no-whole-file",
                "--performance-tuning=workers=1,copy-path=ranges",
                &t.s("src"),
                &t.s("dst/file"),
            ])
            .env("SYQ_TEST_STAGED_BASIS_READY_FILE", &ready)
            .env("SYQ_TEST_STAGED_BASIS_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "staged comparison basis");
        let stages: Vec<_> = partial_files(&t.path("dst"))
            .into_iter()
            .filter(|path| *path != stale)
            .collect();
        assert_eq!(stages.len(), 1, "{stages:?}");
        let staged = read(&stages[0]);
        let staged_acl = acl(&stages[0]);
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst/file")), new);
        assert!(!staged_acl.is_empty(), "the sidecar inherited no entry");
        assert!(!staged.contains(&b'a'), "the old file's bytes were staged");
        let seeded = staged.iter().filter(|byte| **byte == b'c').count();
        assert_eq!(
            seeded,
            if partial == Some(true) { 2 * half } else { 0 },
            "partial {partial:?}"
        );
    }
}

/// The same goes for contents that a search moves, and for the blocks beside
/// them.
#[cfg(debug_assertions)]
#[test]
fn an_inheriting_sidecar_takes_no_moved_contents_its_readers_could_not_read() {
    let secret = vec![b's'; 256 << 10];
    for mib in [6, 70] {
        for inherits in [false, true] {
            let kept = prng(mib << 20, 967);
            let middle = kept.len() / 2;
            let old = [&kept[..middle], &secret, &kept[middle..]].concat();
            let new = [
                b"inserted",
                &kept[..middle],
                &prng(secret.len(), 968),
                &kept[middle..],
            ]
            .concat();
            let copy = super::block_reuse::Replacement::new(&new, &old, false);
            let t = &copy.t;
            let file = t.path("dst/file");
            fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
            if inherits {
                chmod(
                    &t.path("dst"),
                    &["+a", "user:nobody allow read,file_inherit"],
                );
            }
            assert!(acl(&file).is_empty());
            // The first block that differs is sent after the search has ended.
            let (held, go_on) = (t.path("held"), t.path("go-on"));
            let mut child = copy
                .command("results", &[])
                .env("SYQ_TEST_HOLD_REQUEST", "write")
                .env("SYQ_TEST_HOLD_REQUEST_READY_FILE", &held)
                .env("SYQ_TEST_HOLD_REQUEST_CONTINUE_FILE", &go_on)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .start()
                .unwrap();
            wait_for_confinement_marker(&mut child, &held, "a write after the search");
            let stages = partial_files(&t.path("dst"));
            assert_eq!(stages.len(), 1, "{stages:?}");
            let staged = read(&stages[0]);
            assert_eq!(acl(&stages[0]).is_empty(), !inherits);
            release_confinement_barrier(&go_on);
            let output = child.wait_with_output().unwrap();
            assert_output_ok(&output);
            assert!(read(&file) == new);
            assert!(stderr_of(&output).contains("\nfound "), "{output:?}");
            let shown = staged.windows(4096).any(|part| part == &secret[..4096]);
            assert!(
                !(inherits && shown),
                "{mib}: the old file's bytes were staged"
            );
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn new_in_place_files_are_private_before_their_acl_is_set() {
    // A new file takes its directory's inheritable ACL entries whatever its
    // mode. With --copy-metadata=acls a file written in place gets its own
    // ACL only when it is finalized, so it is created inside a private
    // directory and moved into place, as a stage is. A stopped copy fails
    // its writes and leaves the file as it was while they were made.
    for ranges in [false, true] {
        for stopped in [true, false] {
            let context = format!("ranges={ranges}, stopped={stopped}");
            let t = Tmp::new();
            let bytes = prng(32 * 1024, 919);
            write(&t.path("source"), &bytes);
            fs::set_permissions(t.path("source"), fs::Permissions::from_mode(0o644)).unwrap();
            chmod(&t.path("source"), &["+a", "user:nobody deny read"]);
            fs::create_dir(t.path("destination")).unwrap();
            chmod(&t.path("destination"), &["+a", "everyone allow read,readattr,readextattr,readsecurity,file_inherit,directory_inherit"]);
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args([
                "cp",
                "--in-place=new",
                "--copy-metadata=acls",
                "--no-progress",
                &t.s("source"),
                "--as",
                &t.s("destination/file"),
            ]);
            if ranges {
                command.arg("--performance-tuning=copy-path=ranges,workers=1");
            }
            if stopped {
                if ranges {
                    command.env("SYQ_TEST_FAIL_WRITE_RANGE_NAME", "file");
                } else {
                    command.env("SYQ_TEST_FAIL_INPLACE_PUT", "1");
                }
            }
            let output = command.run().unwrap();
            assert_eq!(output.status.success(), !stopped, "{context}: {output:?}");
            let file = t.path("destination/file");
            if stopped {
                let mode = fs::metadata(&file).unwrap().mode() & 0o777;
                assert_eq!(mode, 0o600, "{context}");
                let entries = acl(&file);
                assert!(
                    entries.is_empty(),
                    "{context}: inherited access {entries:?}"
                );
            } else {
                assert_eq!(read(&file), bytes, "{context}");
                assert_eq!(acl(&t.path("source")), acl(&file), "{context}");
            }
        }
    }
}

#[cfg(debug_assertions)]
#[test]
#[ignore = "requires root to exercise recovery reads through mode-000 publication"]
fn acl_restoration_failure_cannot_be_accepted_as_a_content_match() {
    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "run this focused regression as root"
    );
    for persistent in [true, false] {
        let t = Tmp::new();
        let data = prng(2 << 20, 919);
        write(&t.path("source"), &data);
        fs::set_permissions(t.path("source"), fs::Permissions::from_mode(0o640)).unwrap();
        chmod(&t.path("source"), &["+a", "user:nobody deny read"]);
        let args = [
            "cp",
            "--copy-metadata=acls",
            "--performance-tuning=copy-path=ranges,workers=1",
            &t.s("source"),
            "--as",
            &t.s("destination"),
            "--no-progress",
        ];
        let failure = if persistent {
            "always".to_owned()
        } else {
            t.s("failed-once")
        };
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .args(args)
            .env("SYQ_TEST_FAIL_MACOS_ACL_RESTORE", failure)
            .run()
            .unwrap();
        assert_eq!(
            read(&t.path("destination")),
            data,
            "must reach publication before failure"
        );
        if persistent {
            assert!(
                !output.status.success(),
                "ACL restoration failure reported success: {output:?}"
            );
            assert!(
                stderr_of(&output).contains("injected macOS ACL restoration failure"),
                "{output:?}"
            );
            assert_output_ok(
                &Command::new(env!("CARGO_BIN_EXE_syq"))
                    .args(args)
                    .run()
                    .unwrap(),
            );
        } else {
            assert_output_ok(&output);
        }
        assert_eq!(acl(&t.path("source")), acl(&t.path("destination")));
        assert_eq!(
            fs::metadata(t.path("destination")).unwrap().mode() & 0o777,
            0o640
        );
    }
}

#[cfg(debug_assertions)]
#[test]
#[ignore = "requires root to preserve ownership of an ACL-denied owner"]
fn acl_staging_stays_private_when_ownership_changes() {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let t = Tmp::new();
    let data = prng(32 * 1024, 921);
    write(&t.path("source"), &data);
    fs::set_permissions(t.path("source"), fs::Permissions::from_mode(0o644)).unwrap();
    let nobody = unsafe { libc::getpwnam(c"nobody".as_ptr()) };
    assert!(!nobody.is_null());
    let uid = unsafe { (*nobody).pw_uid };
    std::os::unix::fs::chown(t.path("source"), Some(uid), None).unwrap();
    chmod(&t.path("source"), &["+a", "user:nobody deny read"]);
    fs::create_dir(t.path("destination")).unwrap();
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = compat_command()
        .args([
            "-aA",
            "--no-progress",
            &t.s("source"),
            &t.s("destination/file"),
        ])
        .env("SYQ_TEST_ACL_OWNER_READY_FILE", &ready)
        .env("SYQ_TEST_ACL_OWNER_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "ACL stage after ownership change");
    let stages = partial_files(&t.path("destination"));
    assert_eq!(stages.len(), 1);
    let metadata = fs::metadata(&stages[0]).unwrap();
    release_confinement_barrier(&continuation);
    assert_output_ok(&child.wait_with_output().unwrap());
    assert_eq!(metadata.uid(), uid);
    assert_eq!(
        metadata.mode() & 0o777,
        0,
        "ownership change exposed the staging payload"
    );
    assert_eq!(read(&t.path("destination/file")), data);
    assert_eq!(acl(&t.path("source")), acl(&t.path("destination/file")));
}

#[cfg(debug_assertions)]
#[test]
fn macos_acl_and_xattr_repair_refuse_raced_file_and_parent_symlinks() {
    for parent_swap in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/sub/file"), b"data");
        write(&t.path("outside/file"), b"outside");
        run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
        set_attr(&t.path("src/sub/file"), "org.syq.marker", b"source");
        chmod(&t.path("src/sub/file"), &["+a", "user:nobody allow read"]);
        set_attr(&t.path("outside/file"), "org.syq.marker", b"outside");
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut child = compat_command()
            .args(["-aAX", "--no-progress", &t.s("src/"), &t.s("dst/")])
            .env("SYQ_TEST_QUICK_META_READY_FILE", &ready)
            .env("SYQ_TEST_QUICK_META_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "macOS ACL/xattr metadata repair");
        if parent_swap {
            fs::rename(t.path("dst/sub"), t.path("dst/sub-orig")).unwrap();
            std::os::unix::fs::symlink(t.path("outside"), t.path("dst/sub")).unwrap();
        } else {
            fs::remove_file(t.path("dst/sub/file")).unwrap();
            std::os::unix::fs::symlink(t.path("outside/file"), t.path("dst/sub/file")).unwrap();
        }
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(
            !output.status.success(),
            "parent_swap={parent_swap}: {output:?}"
        );
        assert_eq!(read(&t.path("outside/file")), b"outside");
        assert_eq!(
            attr(&t.path("outside/file"), "org.syq.marker"),
            Some(b"outside".to_vec())
        );
        assert!(acl(&t.path("outside/file")).is_empty());
    }
}

#[cfg(debug_assertions)]
#[test]
fn macos_directory_acl_and_xattr_refuse_raced_symlink_and_parent_swap() {
    for parent_swap in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/parent/sub/keep"), b"keep");
        fs::set_permissions(t.path("src/parent/sub"), fs::Permissions::from_mode(0o750)).unwrap();
        run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
        set_attr(&t.path("src/parent/sub"), "org.syq.marker", b"source");
        chmod(&t.path("src/parent/sub"), &["+a", "user:nobody allow read"]);
        fs::create_dir_all(t.path("outside/sub")).unwrap();
        set_attr(&t.path("outside/sub"), "org.syq.marker", b"outside");
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut command = compat_command();
        command.args(["-aAX", "--no-progress", &t.s("src/"), &t.s("dst/")]);
        if parent_swap {
            command
                .env("SYQ_TEST_DESTINATION_MUTATION_SUFFIX", "dst/parent/sub")
                .env("SYQ_TEST_DESTINATION_MUTATION_READY_FILE", &ready)
                .env("SYQ_TEST_DESTINATION_MUTATION_CONTINUE_FILE", &continuation);
        } else {
            command
                .env("SYQ_TEST_DIRECTORY_METADATA_READY_FILE", &ready)
                .env("SYQ_TEST_DIRECTORY_METADATA_CONTINUE_FILE", &continuation);
        }
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "macOS directory ACL/xattr apply");
        if parent_swap {
            fs::rename(t.path("dst/parent"), t.path("dst/parent-orig")).unwrap();
            std::os::unix::fs::symlink(t.path("outside"), t.path("dst/parent")).unwrap();
        } else {
            fs::rename(t.path("dst/parent/sub"), t.path("dst/parent/sub-orig")).unwrap();
            std::os::unix::fs::symlink(t.path("outside/sub"), t.path("dst/parent/sub")).unwrap();
        }
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(
            !output.status.success(),
            "parent_swap={parent_swap}: {output:?}"
        );
        assert_eq!(
            attr(&t.path("outside/sub"), "org.syq.marker"),
            Some(b"outside".to_vec())
        );
        assert!(acl(&t.path("outside/sub")).is_empty());
    }
}

#[cfg(debug_assertions)]
#[test]
fn macos_symlink_and_fifo_acl_and_xattr_never_reach_outside_target() {
    // Symlink metadata applies strictly to the symlink inode on fresh copy and
    // metadata-only recreation, never to its outside target.
    {
        let t = Tmp::new();
        write(&t.path("outside"), b"outside");
        set_attr(&t.path("outside"), "org.syq.marker", b"outside");
        fs::create_dir(t.path("src")).unwrap();
        std::os::unix::fs::symlink("../outside", t.path("src/link")).unwrap();
        set_attr(&t.path("src/link"), "org.syq.marker", b"link-v1");
        chmod(
            &t.path("src/link"),
            &[
                "-h",
                "+a",
                "everyone allow readattr,readextattr,readsecurity",
            ],
        );
        run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
        assert_eq!(
            attr(&t.path("dst/link"), "org.syq.marker"),
            Some(b"link-v1".to_vec())
        );
        assert_eq!(acl(&t.path("dst/link")), acl(&t.path("src/link")));
        assert_eq!(
            attr(&t.path("outside"), "org.syq.marker"),
            Some(b"outside".to_vec())
        );
        assert!(acl(&t.path("outside")).is_empty());

        let before_ino = fs::symlink_metadata(t.path("dst/link")).unwrap().ino();
        set_attr(&t.path("src/link"), "org.syq.marker", b"link-v2");
        run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
        assert_ne!(
            fs::symlink_metadata(t.path("dst/link")).unwrap().ino(),
            before_ino
        );
        assert_eq!(
            attr(&t.path("dst/link"), "org.syq.marker"),
            Some(b"link-v2".to_vec())
        );
        assert_eq!(
            attr(&t.path("outside"), "org.syq.marker"),
            Some(b"outside".to_vec())
        );
        assert!(acl(&t.path("outside")).is_empty());
    }

    // Raced parent swap before symlink metadata update fails without escaping.
    {
        let t = Tmp::new();
        write(&t.path("outside"), b"outside");
        set_attr(&t.path("outside"), "org.syq.marker", b"outside");
        fs::create_dir_all(t.path("src/parent")).unwrap();
        std::os::unix::fs::symlink("target", t.path("src/parent/link")).unwrap();
        set_attr(&t.path("src/parent/link"), "org.syq.marker", b"v1");
        run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
        fs::create_dir_all(t.path("outside_parent")).unwrap();
        std::os::unix::fs::symlink("../outside", t.path("outside_parent/link")).unwrap();
        set_attr(
            &t.path("outside_parent/link"),
            "org.syq.marker",
            b"outside-link",
        );
        set_attr(&t.path("src/parent/link"), "org.syq.marker", b"v2");
        chmod(
            &t.path("src/parent/link"),
            &[
                "-h",
                "+a",
                "everyone allow readattr,readextattr,readsecurity",
            ],
        );
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut child = compat_command()
            .args(["-aAX", "--no-progress", &t.s("src/"), &t.s("dst/")])
            .env("SYQ_TEST_DESTINATION_MUTATION_SUFFIX", "dst/parent/link")
            .env("SYQ_TEST_DESTINATION_MUTATION_READY_FILE", &ready)
            .env("SYQ_TEST_DESTINATION_MUTATION_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "macOS symlink metadata update");
        fs::rename(t.path("dst/parent"), t.path("dst/parent-orig")).unwrap();
        std::os::unix::fs::symlink(t.path("outside_parent"), t.path("dst/parent")).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(
            attr(&t.path("outside_parent/link"), "org.syq.marker"),
            Some(b"outside-link".to_vec())
        );
        assert!(acl(&t.path("outside_parent/link")).is_empty());
        assert_eq!(
            attr(&t.path("outside"), "org.syq.marker"),
            Some(b"outside".to_vec())
        );
        assert!(acl(&t.path("outside")).is_empty());
    }

    // Raced leaf symlink planted at a FIFO path during fresh creation and
    // matched metadata update never receives the FIFO's ACL or xattr.
    {
        let t = Tmp::new();
        fs::create_dir(t.path("src")).unwrap();
        fs::create_dir(t.path("dst")).unwrap();
        mkfifo(&t.path("src/fifo"));
        set_attr(&t.path("src/fifo"), "org.syq.marker", b"fifo-v1");
        chmod(
            &t.path("src/fifo"),
            &[
                "-h",
                "+a",
                "everyone allow readattr,readextattr,readsecurity",
            ],
        );
        write(&t.path("outside/victim"), b"outside");
        set_attr(&t.path("outside/victim"), "org.syq.marker", b"outside");
        let ready = t.path("fresh-ready");
        let continuation = t.path("fresh-continue");
        let mut child = compat_command()
            .args(["-aAX", "--no-progress", &t.s("src/"), &t.s("dst/")])
            .env("SYQ_TEST_DESTINATION_MUTATION_SUFFIX", "dst/fifo")
            .env("SYQ_TEST_DESTINATION_MUTATION_READY_FILE", &ready)
            .env("SYQ_TEST_DESTINATION_MUTATION_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "macOS fresh FIFO creation");
        std::os::unix::fs::symlink(t.path("outside/victim"), t.path("dst/fifo")).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        assert!(fs::symlink_metadata(t.path("dst/fifo"))
            .unwrap()
            .file_type()
            .is_fifo());
        assert_eq!(
            attr(&t.path("dst/fifo"), "org.syq.marker"),
            Some(b"fifo-v1".to_vec())
        );
        assert_eq!(acl(&t.path("dst/fifo")), acl(&t.path("src/fifo")));
        assert_eq!(read(&t.path("outside/victim")), b"outside");
        assert_eq!(
            attr(&t.path("outside/victim"), "org.syq.marker"),
            Some(b"outside".to_vec())
        );
        assert!(acl(&t.path("outside/victim")).is_empty());

        set_attr(&t.path("src/fifo"), "org.syq.marker", b"fifo-v2");
        let ready = t.path("update-ready");
        let continuation = t.path("update-continue");
        let mut child = compat_command()
            .args(["-aAX", "--no-progress", &t.s("src/"), &t.s("dst/")])
            .env("SYQ_TEST_DESTINATION_MUTATION_SUFFIX", "dst/fifo")
            .env("SYQ_TEST_DESTINATION_MUTATION_READY_FILE", &ready)
            .env("SYQ_TEST_DESTINATION_MUTATION_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "macOS FIFO metadata update");
        fs::remove_file(t.path("dst/fifo")).unwrap();
        std::os::unix::fs::symlink(t.path("outside/victim"), t.path("dst/fifo")).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(read(&t.path("outside/victim")), b"outside");
        assert_eq!(
            attr(&t.path("outside/victim"), "org.syq.marker"),
            Some(b"outside".to_vec())
        );
        assert!(acl(&t.path("outside/victim")).is_empty());
    }
}

#[test]
fn macos_acl_and_xattr_repair_replace_planted_hardlink_without_touching_outside() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"shared");
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    fs::create_dir(t.path("outside")).unwrap();
    fs::hard_link(t.path("dst/file"), t.path("outside/file")).unwrap();
    let outside_ino = fs::metadata(t.path("outside/file")).unwrap().ino();
    set_attr(&t.path("outside/file"), "org.syq.marker", b"outside");
    set_attr(&t.path("src/file"), "org.syq.marker", b"source");
    chmod(&t.path("src/file"), &["+a", "user:nobody allow read"]);
    run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
    assert_ne!(fs::metadata(t.path("dst/file")).unwrap().ino(), outside_ino);
    assert_eq!(
        attr(&t.path("dst/file"), "org.syq.marker"),
        Some(b"source".to_vec())
    );
    assert_eq!(acl(&t.path("dst/file")), acl(&t.path("src/file")));
    assert_eq!(
        fs::metadata(t.path("outside/file")).unwrap().ino(),
        outside_ino
    );
    assert_eq!(
        attr(&t.path("outside/file"), "org.syq.marker"),
        Some(b"outside".to_vec())
    );
    assert!(acl(&t.path("outside/file")).is_empty());
}

#[cfg(debug_assertions)]
#[test]
fn macos_inplace_and_staged_acl_xattr_stay_confined_on_symlink_swap() {
    // In-place new file: moving the created file away and planting a symlink
    // keeps writes, xattrs, and ACLs on the created descriptor and fails.
    {
        let t = Tmp::new();
        let data = prng(64 * 1024, 941);
        write(&t.path("src/file"), &data);
        set_attr(&t.path("src/file"), "org.syq.marker", b"source");
        chmod(&t.path("src/file"), &["+a", "user:nobody allow read"]);
        fs::create_dir(t.path("dst")).unwrap();
        write(&t.path("outside/file"), b"victim");
        set_attr(&t.path("outside/file"), "org.syq.marker", b"outside");
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut child = compat_command()
            .args([
                "-aAX",
                "--inplace",
                "--no-progress",
                "--performance-tuning=copy-path=ranges,workers=1",
                &t.s("src/"),
                &t.s("dst/"),
            ])
            .env("SYQ_TEST_INPLACE_CREATED_READY_FILE", &ready)
            .env("SYQ_TEST_INPLACE_CREATED_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(&mut child, &ready, "macOS in-place file creation");
        fs::rename(t.path("dst/file"), t.path("dst/moved")).unwrap();
        std::os::unix::fs::symlink(t.path("outside/file"), t.path("dst/file")).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(read(&t.path("outside/file")), b"victim");
        assert_eq!(
            attr(&t.path("outside/file"), "org.syq.marker"),
            Some(b"outside".to_vec())
        );
        assert!(acl(&t.path("outside/file")).is_empty());
        assert_eq!(read(&t.path("dst/moved")), data);
        assert_eq!(
            attr(&t.path("dst/moved"), "org.syq.marker"),
            Some(b"source".to_vec())
        );
        assert_eq!(acl(&t.path("dst/moved")), acl(&t.path("src/file")));
    }

    // Staged finalize: swapping the parent directory to a symlink before
    // metadata application and publication refuses to touch the outside tree.
    {
        let t = Tmp::new();
        let data = prng(64 * 1024, 942);
        write(&t.path("src/sub/file"), &data);
        set_attr(&t.path("src/sub/file"), "org.syq.marker", b"source");
        chmod(&t.path("src/sub/file"), &["+a", "user:nobody allow read"]);
        fs::create_dir_all(t.path("dst/sub")).unwrap();
        write(&t.path("outside/file"), b"victim");
        set_attr(&t.path("outside/file"), "org.syq.marker", b"outside");
        let ready = t.path("ready");
        let continuation = t.path("continue");
        let mut child = compat_command()
            .args([
                "-aAX",
                "--no-progress",
                "--performance-tuning=copy-path=ranges,workers=1",
                &t.s("src/"),
                &t.s("dst/"),
            ])
            .env("SYQ_TEST_SOURCE_RECHECK_READY_FILE", &ready)
            .env("SYQ_TEST_SOURCE_RECHECK_CONTINUE_FILE", &continuation)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .start()
            .unwrap();
        wait_for_confinement_marker(
            &mut child,
            &ready,
            "macOS source recheck before publication",
        );
        assert_eq!(
            fs::symlink_metadata(t.path("dst/sub/file"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound,
            "the destination file must still be unpublished"
        );
        fs::rename(t.path("dst/sub"), t.path("dst/sub-orig")).unwrap();
        std::os::unix::fs::symlink(t.path("outside"), t.path("dst/sub")).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(read(&t.path("outside/file")), b"victim");
        assert_eq!(
            attr(&t.path("outside/file"), "org.syq.marker"),
            Some(b"outside".to_vec())
        );
        assert!(acl(&t.path("outside/file")).is_empty());
    }
}
