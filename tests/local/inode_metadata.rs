use super::*;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

fn attr(path: &Path, name: &str) -> Option<Vec<u8>> {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = CString::new(name).unwrap();
    let mut value = vec![0u8; 65536];
    let count = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if count < 0 {
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENODATA)
        );
        return None;
    }
    value.truncate(count as usize);
    Some(value)
}

pub(super) fn set_attr(path: &Path, name: &str, value: &[u8]) {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = CString::new(name).unwrap();
    assert_eq!(
        unsafe {
            libc::lsetxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
}

fn remove_attr(path: &Path, name: &str) {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let name = CString::new(name).unwrap();
    assert_eq!(
        unsafe { libc::lremovexattr(path.as_ptr(), name.as_ptr()) },
        0
    );
}

// Linux's public POSIX ACL xattr format: version, followed by tag/perms/id.
fn acl(named_permissions: u16, mask: u16) -> Vec<u8> {
    let mut bytes = 2u32.to_le_bytes().to_vec();
    for (tag, permissions, id) in [
        (1u16, 7u16, u32::MAX),
        (2, named_permissions, 12345),
        (4, 5, u32::MAX),
        (16, mask, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        bytes.extend(tag.to_le_bytes());
        bytes.extend(permissions.to_le_bytes());
        bytes.extend(id.to_le_bytes());
    }
    bytes
}

fn verify_metadata(source: &Path, destination: &Path) {
    for name in ["user.binary", "user.empty", "system.posix_acl_access"] {
        assert_eq!(
            attr(source, name),
            attr(destination, name),
            "{}: {name}",
            destination.display()
        );
    }
    let a = fs::symlink_metadata(source).unwrap();
    let b = fs::symlink_metadata(destination).unwrap();
    assert_eq!(a.mode() & 0o7777, b.mode() & 0o7777);
    assert_eq!((a.uid(), a.gid()), (b.uid(), b.gid()));
    assert_eq!((a.mtime(), a.mtime_nsec()), (b.mtime(), b.mtime_nsec()));
}

#[test]
fn archival_metadata_covers_batches_local_copy_ranges_and_inplace() {
    for options in [
        vec![],
        vec!["--performance-tuning=copy-path=ranges"],
        vec!["--inplace"],
    ] {
        let t = Tmp::new();
        write(&t.path("src/small"), b"binary data");
        write(&t.path("src/large"), &prng(5 << 20, 5));
        fs::hard_link(t.path("src/large"), t.path("src/alias")).unwrap();
        for name in ["small", "large"] {
            set_attr(
                &t.path(&format!("src/{name}")),
                "user.binary",
                &[0, 255, 2, 0, 3],
            );
            set_attr(&t.path(&format!("src/{name}")), "user.empty", b"");
            set_attr(
                &t.path(&format!("src/{name}")),
                "system.posix_acl_access",
                &acl(6, 4),
            );
        }
        set_attr(&t.path("src"), "system.posix_acl_default", &acl(4, 4));
        let from = t.s("src/");
        let to = t.s("dst/");
        let mut command = vec!["-aHAX", "--numeric-ids"];
        command.extend(options);
        command.extend([from.as_str(), to.as_str()]);
        run_ok(&command);
        for name in ["small", "large", "alias"] {
            verify_metadata(
                &t.path(&format!("src/{name}")),
                &t.path(&format!("dst/{name}")),
            );
        }
        assert_eq!(
            fs::metadata(t.path("dst/large")).unwrap().ino(),
            fs::metadata(t.path("dst/alias")).unwrap().ino()
        );
        assert_eq!(
            attr(&t.path("src"), "system.posix_acl_default"),
            attr(&t.path("dst"), "system.posix_acl_default")
        );
        for name in ["small", "large"] {
            set_attr(&t.path(&format!("dst/{name}")), "user.stale", b"remove me");
            set_attr(
                &t.path(&format!("src/{name}")),
                "user.binary",
                b"new metadata only",
            );
            set_attr(
                &t.path(&format!("src/{name}")),
                "system.posix_acl_access",
                &acl(7, 5),
            );
        }
        run_ok(&command);
        for name in ["small", "large", "alias"] {
            verify_metadata(
                &t.path(&format!("src/{name}")),
                &t.path(&format!("dst/{name}")),
            );
            assert_eq!(attr(&t.path(&format!("dst/{name}")), "user.stale"), None);
        }
        write(&t.path("src/large"), &prng(6 << 20, 7));
        run_ok(&command);
        assert_eq!(read(&t.path("dst/alias")), read(&t.path("src/large")));
        verify_metadata(&t.path("src/large"), &t.path("dst/large"));
    }
}

#[test]
fn basic_acl_reconciliation_removes_stale_and_inherited_entries() {
    let t = Tmp::new();
    write(&t.path("src/unchanged"), b"same");
    write(&t.path("src/new"), b"new");
    fs::create_dir(t.path("dst")).unwrap();
    set_attr(&t.path("dst"), "system.posix_acl_default", &acl(7, 7));
    run_ok(&["-a", &t.s("src/unchanged"), &t.s("dst/")]);
    assert!(attr(&t.path("dst/unchanged"), "system.posix_acl_access").is_some());
    run_ok(&["-aA", &t.s("src/"), &t.s("dst/")]);
    for name in ["unchanged", "new"] {
        assert_eq!(
            attr(&t.path(&format!("dst/{name}")), "system.posix_acl_access"),
            None
        );
        verify_metadata(
            &t.path(&format!("src/{name}")),
            &t.path(&format!("dst/{name}")),
        );
    }
    assert_eq!(attr(&t.path("dst"), "system.posix_acl_default"), None);
}

#[test]
fn xattr_selection_reconciles_empty_values_and_keeps_acl_scope_separate() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"data");
    set_attr(&t.path("src/file"), "user.empty", b"");
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(attr(&t.path("dst/file"), "user.empty"), None);
    set_attr(&t.path("dst/file"), "system.posix_acl_access", &acl(7, 7));
    run_ok(&["-aX", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(attr(&t.path("dst/file"), "user.empty"), Some(Vec::new()));
    assert!(attr(&t.path("dst/file"), "system.posix_acl_access").is_some());
    remove_attr(&t.path("src/file"), "user.empty");
    run_ok(&["-aX", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(attr(&t.path("dst/file"), "user.empty"), None);
}

#[test]
fn xattr_only_change_is_visible_in_dry_run_without_mutation() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"data");
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    set_attr(&t.path("src/file"), "user.binary", b"new");
    let output = syq(&["-naX", &t.s("src/"), &t.s("dst/")]);
    assert_output_ok(&output);
    assert_eq!(attr(&t.path("dst/file"), "user.binary"), None);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("metadata-only"), "{text}");
}

/// Give the two trees distinct inodes with matching content, mtime and
/// attributes. Hard links keep a many-entry lookup fixture inexpensive.
#[cfg(debug_assertions)]
fn matching_lookup_trees(t: &Tmp, subdir: &str, count: usize, attribute: &[u8]) {
    for side in ["src", "dst"] {
        let dir = t.path(side).join(subdir);
        fs::create_dir_all(&dir).unwrap();
        let seed = t.path(&format!("{side}-seed"));
        let file = fs::File::create(&seed).unwrap();
        set_attr(&seed, "user.lookup", attribute);
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000))
            .unwrap();
        for index in 0..count {
            fs::hard_link(&seed, dir.join(format!("f{index:05}"))).unwrap();
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn early_lookups_with_long_paths_fall_back_to_chunked_rich_stats() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // Even 4,096 of these paths need more than one 8 MiB request.
    let subdir = format!("{}/", "a".repeat(220)).repeat(10);
    matching_lookup_trees(&t, &subdir, 10_000, b"same");
    let output = super::early_lookups::copy(&t, &rsh, &["--copy-metadata=mtime,xattrs"]);
    assert_output_ok(&output);
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("unchanged (10,000 files)"), "{out}");
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    let chunks: Vec<usize> = lookups
        .lines()
        .filter_map(|line| line.strip_prefix("stat "))
        .map(|count| count.parse().unwrap())
        .collect();
    assert!(chunks.iter().sum::<usize>() >= 4096, "{lookups}");
    assert!(chunks.iter().all(|&count| count < 4096), "{lookups}");
}

#[cfg(debug_assertions)]
#[test]
fn early_lookups_after_a_deferred_rich_reply_use_chunked_stats() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    matching_lookup_trees(&t, "a", 12_000, &[0x5a; 3072]);
    let output = super::early_lookups::copy(&t, &rsh, &["--copy-metadata=mtime,xattrs"]);
    assert_output_ok(&output);
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("unchanged (12,000 files)"), "{out}");

    // Each full scan batch exceeds the 6 MiB reply budget. After the
    // first deferral even the final, shorter batch uses ordinary stats.
    let lookups = fs::read_to_string(t.path("lookups")).unwrap();
    let mut lines = lookups.lines();
    assert!(lines.any(|line| line == "deferred"), "{lookups}");
    let mut leaves = 0;
    for line in lines {
        assert!(!line.starts_with("batch "), "{lookups}");
        if let Some(count) = line.strip_prefix("stat ") {
            leaves += count.parse::<usize>().unwrap();
        }
    }
    assert!(leaves > 8192, "{lookups}");
}

#[test]
fn rich_metadata_is_batched_and_unchanged_reruns_are_empty() {
    let t = Tmp::new();
    // Every value fits even filesystems with one small xattr block, while the
    // whole scan/stat population exceeds the metadata frame size.
    for i in 0..5000 {
        let path = t.path(&format!("src/{i:05}"));
        write(&path, b"x");
        set_attr(&path, "user.binary", &vec![(i % 251) as u8; 2048]);
    }
    run_ok(&["-aX", &t.s("src/"), &t.s("dst/")]);
    for i in 0..5000 {
        let name = format!("{i:05}");
        assert_eq!(
            attr(&t.path(&format!("dst/{name}")), "user.binary"),
            Some(vec![(i % 251) as u8; 2048])
        );
    }
    let output = syq(&["-naX", &t.s("src/"), &t.s("dst/")]);
    assert_output_ok(&output);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("changes: none"), "{text}");
}

#[test]
fn acl_mapping_mode_controls_mask_and_rerun_comparison() {
    let t = Tmp::new();
    write(&t.path("src/a"), b"data");
    set_attr(&t.path("src/a"), "system.posix_acl_access", &acl(7, 7));
    let manifest=serde_json::json!({"src":{"encoding":"utf-8","value":"a"},"dst":{"encoding":"utf-8","value":"a"},"metadata":{"mode":416}}).to_string();
    let output = syq_cp_in(
        &t.path(""),
        &[
            "--copy-metadata=acls",
            "--mapping-fd",
            "0",
            "-C",
            "src",
            "--into",
            "dst",
        ],
        Some(manifest.as_bytes()),
    );
    assert_output_ok(&output);
    assert_eq!(fs::metadata(t.path("dst/a")).unwrap().mode() & 0o777, 0o640);
    let acl = attr(&t.path("dst/a"), "system.posix_acl_access").unwrap();
    assert_eq!(&acl[4 + 8..4 + 16], &[2, 0, 7, 0, 57, 48, 0, 0]);
    let output = syq_cp_in(
        &t.path(""),
        &[
            "--dry-run",
            "--copy-metadata=acls",
            "--mapping-fd",
            "0",
            "-C",
            "src",
            "--into",
            "dst",
        ],
        Some(manifest.as_bytes()),
    );
    assert_output_ok(&output);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(text.contains("changes: none"), "{text}");
}

#[test]
fn xattrs_preserve_readonly_files_and_directory_permissions() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"data");
    for name in ["src", "src/file"] {
        set_attr(&t.path(name), "user.binary", b"readonly");
    }
    fs::set_permissions(t.path("src/file"), fs::Permissions::from_mode(0o440)).unwrap();
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o550)).unwrap();
    run_ok(&["-aX", &t.s("src/"), &t.s("dst/")]);
    for name in ["", "file"] {
        assert_eq!(
            attr(&t.path(&format!("dst/{name}")), "user.binary"),
            Some(b"readonly".to_vec())
        );
        assert_eq!(
            fs::metadata(t.path(&format!("src/{name}"))).unwrap().mode() & 0o777,
            fs::metadata(t.path(&format!("dst/{name}"))).unwrap().mode() & 0o777
        );
    }
    // Keep a named destination ACL while reconciling only user attributes.
    fs::set_permissions(t.path("src"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(t.path("src/file"), fs::Permissions::from_mode(0o640)).unwrap();
    set_attr(&t.path("src/file"), "user.binary", b"updated");
    fs::set_permissions(t.path("src/file"), fs::Permissions::from_mode(0o440)).unwrap();
    set_attr(&t.path("dst/file"), "system.posix_acl_access", &acl(4, 4));
    fs::set_permissions(t.path("dst/file"), fs::Permissions::from_mode(0o440)).unwrap();
    let before = attr(&t.path("dst/file"), "system.posix_acl_access");
    run_ok(&["-aX", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(
        attr(&t.path("dst/file"), "user.binary"),
        Some(b"updated".to_vec())
    );
    assert_eq!(attr(&t.path("dst/file"), "system.posix_acl_access"), before);
    fs::set_permissions(t.path("dst"), fs::Permissions::from_mode(0o750)).unwrap();
}

/// A directory that a copy has to make writable for a while keeps its mode, as
/// without `-p`, and still gets what else the copy sets.
#[test]
fn a_read_only_directory_gets_its_xattrs_along_with_its_mode() {
    let t = Tmp::new();
    write(&t.path("src/directory/file"), b"data");
    fs::create_dir_all(t.path("dst/directory")).unwrap();
    fs::set_permissions(t.path("dst/directory"), fs::Permissions::from_mode(0o555)).unwrap();
    set_attr(&t.path("src/directory"), "user.binary", b"value");
    run_ok(&["-rX", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(fs::read(t.path("dst/directory/file")).unwrap(), b"data");
    assert_eq!(
        attr(&t.path("dst/directory"), "user.binary"),
        Some(b"value".to_vec())
    );
    let mode = fs::metadata(t.path("dst/directory")).unwrap().mode();
    assert_eq!(mode & 0o777, 0o555);
    fs::set_permissions(t.path("dst/directory"), fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn symlink_metadata_never_comes_from_its_target() {
    let t = Tmp::new();
    write(&t.path("outside"), b"outside");
    fs::create_dir(t.path("src")).unwrap();
    set_attr(&t.path("outside"), "user.binary", b"outside attribute");
    std::os::unix::fs::symlink("../outside", t.path("src/link")).unwrap();
    run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(
        fs::read_link(t.path("dst/link")).unwrap(),
        Path::new("../outside")
    );
    assert_eq!(attr(&t.path("dst/link"), "user.binary"), None);
    assert_eq!(
        attr(&t.path("outside"), "user.binary"),
        Some(b"outside attribute".to_vec())
    );
}

#[cfg(debug_assertions)]
#[test]
fn xattr_repair_refuses_a_destination_replaced_with_a_symlink() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"data");
    write(&t.path("outside"), b"outside");
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    set_attr(&t.path("src/file"), "user.binary", b"source");
    set_attr(&t.path("outside"), "user.binary", b"outside");
    let ready = t.path("ready");
    let continuation = t.path("continue");
    let mut child = compat_command()
        .args(["-aX", "--no-progress", &t.s("src/"), &t.s("dst/")])
        .env("SYQ_TEST_QUICK_META_READY_FILE", &ready)
        .env("SYQ_TEST_QUICK_META_CONTINUE_FILE", &continuation)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for_confinement_marker(&mut child, &ready, "xattr metadata repair");
    fs::remove_file(t.path("dst/file")).unwrap();
    std::os::unix::fs::symlink(t.path("outside"), t.path("dst/file")).unwrap();
    release_confinement_barrier(&continuation);
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert_eq!(
        attr(&t.path("outside"), "user.binary"),
        Some(b"outside".to_vec())
    );
}

#[cfg(debug_assertions)]
#[test]
fn acl_and_xattr_repair_refuse_raced_file_and_parent_symlinks() {
    for parent_swap in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/sub/file"), b"data");
        write(&t.path("outside/file"), b"outside");
        run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
        set_attr(&t.path("src/sub/file"), "user.binary", b"source");
        set_attr(
            &t.path("src/sub/file"),
            "system.posix_acl_access",
            &acl(6, 4),
        );
        set_attr(&t.path("outside/file"), "user.binary", b"outside");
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
        wait_for_confinement_marker(&mut child, &ready, "ACL/xattr metadata repair");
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
            attr(&t.path("outside/file"), "user.binary"),
            Some(b"outside".to_vec())
        );
        assert_eq!(
            attr(&t.path("outside/file"), "system.posix_acl_access"),
            None
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn directory_acl_and_xattr_refuse_raced_symlink_and_parent_swap() {
    for parent_swap in [false, true] {
        let t = Tmp::new();
        write(&t.path("src/parent/sub/keep"), b"keep");
        // Match acl(7, 5)'s mode bits (0750) so no early mode-narrowing SetMeta
        // fires before the final ACL/xattr SetMeta.
        fs::set_permissions(t.path("src/parent/sub"), fs::Permissions::from_mode(0o750)).unwrap();
        run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
        set_attr(&t.path("src/parent/sub"), "user.binary", b"source");
        set_attr(
            &t.path("src/parent/sub"),
            "system.posix_acl_access",
            &acl(7, 5),
        );
        set_attr(
            &t.path("src/parent/sub"),
            "system.posix_acl_default",
            &acl(4, 4),
        );
        fs::create_dir_all(t.path("outside/sub")).unwrap();
        set_attr(&t.path("outside/sub"), "user.binary", b"outside");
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
        wait_for_confinement_marker(&mut child, &ready, "directory ACL/xattr apply");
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
            attr(&t.path("outside/sub"), "user.binary"),
            Some(b"outside".to_vec())
        );
        assert_eq!(
            attr(&t.path("outside/sub"), "system.posix_acl_access"),
            None
        );
        assert_eq!(
            attr(&t.path("outside/sub"), "system.posix_acl_default"),
            None
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn symlink_and_fifo_acl_and_xattr_never_reach_outside_target() {
    // Raced parent swap before symlink metadata update fails without escaping.
    {
        let t = Tmp::new();
        write(&t.path("outside"), b"outside");
        set_attr(&t.path("outside"), "user.binary", b"outside");
        fs::create_dir_all(t.path("src/parent")).unwrap();
        std::os::unix::fs::symlink("target", t.path("src/parent/link")).unwrap();
        set_mtime(&t.path("src/parent/link"), 1_600_000_000);
        run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
        fs::create_dir_all(t.path("outside_parent")).unwrap();
        std::os::unix::fs::symlink("../outside", t.path("outside_parent/link")).unwrap();
        set_mtime(&t.path("outside_parent/link"), 1_600_000_000);
        set_mtime(&t.path("src/parent/link"), 1_700_000_000);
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
        wait_for_confinement_marker(&mut child, &ready, "symlink metadata update");
        fs::rename(t.path("dst/parent"), t.path("dst/parent-orig")).unwrap();
        std::os::unix::fs::symlink(t.path("outside_parent"), t.path("dst/parent")).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(
            fs::symlink_metadata(t.path("outside_parent/link"))
                .unwrap()
                .mtime(),
            1_600_000_000
        );
        assert_eq!(
            attr(&t.path("outside"), "user.binary"),
            Some(b"outside".to_vec())
        );
        assert_eq!(attr(&t.path("outside"), "system.posix_acl_access"), None);
    }

    // Raced leaf symlink planted at a FIFO path during fresh creation and
    // matched metadata update never receives the FIFO's POSIX ACL.
    {
        let t = Tmp::new();
        fs::create_dir(t.path("src")).unwrap();
        fs::create_dir(t.path("dst")).unwrap();
        mkfifo(&t.path("src/fifo"));
        set_attr(&t.path("src/fifo"), "system.posix_acl_access", &acl(7, 7));
        write(&t.path("outside/victim"), b"outside");
        set_attr(&t.path("outside/victim"), "user.binary", b"outside");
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
        wait_for_confinement_marker(&mut child, &ready, "fresh FIFO creation");
        std::os::unix::fs::symlink(t.path("outside/victim"), t.path("dst/fifo")).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert_output_ok(&output);
        assert!(fs::symlink_metadata(t.path("dst/fifo"))
            .unwrap()
            .file_type()
            .is_fifo());
        assert_eq!(
            attr(&t.path("dst/fifo"), "system.posix_acl_access"),
            attr(&t.path("src/fifo"), "system.posix_acl_access")
        );
        assert_eq!(read(&t.path("outside/victim")), b"outside");
        assert_eq!(
            attr(&t.path("outside/victim"), "user.binary"),
            Some(b"outside".to_vec())
        );
        assert_eq!(
            attr(&t.path("outside/victim"), "system.posix_acl_access"),
            None
        );

        set_attr(&t.path("src/fifo"), "system.posix_acl_access", &acl(6, 4));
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
        wait_for_confinement_marker(&mut child, &ready, "FIFO metadata update");
        fs::remove_file(t.path("dst/fifo")).unwrap();
        std::os::unix::fs::symlink(t.path("outside/victim"), t.path("dst/fifo")).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(read(&t.path("outside/victim")), b"outside");
        assert_eq!(
            attr(&t.path("outside/victim"), "user.binary"),
            Some(b"outside".to_vec())
        );
        assert_eq!(
            attr(&t.path("outside/victim"), "system.posix_acl_access"),
            None
        );
    }
}

#[test]
fn acl_and_xattr_repair_replace_planted_hardlink_without_touching_outside() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"shared");
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    fs::create_dir(t.path("outside")).unwrap();
    fs::hard_link(t.path("dst/file"), t.path("outside/file")).unwrap();
    let outside_ino = fs::metadata(t.path("outside/file")).unwrap().ino();
    set_attr(&t.path("outside/file"), "user.binary", b"outside");
    set_attr(&t.path("src/file"), "user.binary", b"source");
    set_attr(&t.path("src/file"), "system.posix_acl_access", &acl(6, 4));
    run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
    assert_ne!(fs::metadata(t.path("dst/file")).unwrap().ino(), outside_ino);
    assert_eq!(
        attr(&t.path("dst/file"), "user.binary"),
        Some(b"source".to_vec())
    );
    assert_eq!(
        attr(&t.path("dst/file"), "system.posix_acl_access"),
        attr(&t.path("src/file"), "system.posix_acl_access")
    );
    assert_eq!(
        fs::metadata(t.path("outside/file")).unwrap().ino(),
        outside_ino
    );
    assert_eq!(
        attr(&t.path("outside/file"), "user.binary"),
        Some(b"outside".to_vec())
    );
    assert_eq!(
        attr(&t.path("outside/file"), "system.posix_acl_access"),
        None
    );
}

#[cfg(debug_assertions)]
#[test]
fn inplace_and_staged_acl_xattr_stay_confined_on_symlink_swap() {
    // In-place new file: moving the created file away and planting a symlink
    // keeps writes, xattrs, and ACLs on the created descriptor and fails.
    {
        let t = Tmp::new();
        let data = prng(64 * 1024, 941);
        write(&t.path("src/file"), &data);
        set_attr(&t.path("src/file"), "user.binary", b"source");
        set_attr(&t.path("src/file"), "system.posix_acl_access", &acl(6, 4));
        fs::create_dir(t.path("dst")).unwrap();
        write(&t.path("outside/file"), b"victim");
        set_attr(&t.path("outside/file"), "user.binary", b"outside");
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
        wait_for_confinement_marker(&mut child, &ready, "in-place file creation");
        fs::rename(t.path("dst/file"), t.path("dst/moved")).unwrap();
        std::os::unix::fs::symlink(t.path("outside/file"), t.path("dst/file")).unwrap();
        release_confinement_barrier(&continuation);
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert_eq!(read(&t.path("outside/file")), b"victim");
        assert_eq!(
            attr(&t.path("outside/file"), "user.binary"),
            Some(b"outside".to_vec())
        );
        assert_eq!(
            attr(&t.path("outside/file"), "system.posix_acl_access"),
            None
        );
        assert_eq!(read(&t.path("dst/moved")), data);
        assert_eq!(
            attr(&t.path("dst/moved"), "user.binary"),
            Some(b"source".to_vec())
        );
        assert_eq!(
            attr(&t.path("dst/moved"), "system.posix_acl_access"),
            attr(&t.path("src/file"), "system.posix_acl_access")
        );
    }

    // Staged finalize: swapping the parent directory to a symlink before
    // metadata application and publication refuses to touch the outside tree.
    {
        let t = Tmp::new();
        let data = prng(64 * 1024, 942);
        write(&t.path("src/sub/file"), &data);
        set_attr(&t.path("src/sub/file"), "user.binary", b"source");
        set_attr(
            &t.path("src/sub/file"),
            "system.posix_acl_access",
            &acl(6, 4),
        );
        fs::create_dir_all(t.path("dst/sub")).unwrap();
        write(&t.path("outside/file"), b"victim");
        set_attr(&t.path("outside/file"), "user.binary", b"outside");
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
        wait_for_confinement_marker(&mut child, &ready, "source recheck before publication");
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
            attr(&t.path("outside/file"), "user.binary"),
            Some(b"outside".to_vec())
        );
        assert_eq!(
            attr(&t.path("outside/file"), "system.posix_acl_access"),
            None
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn inode_metadata_keeps_local_copy_and_recovers_after_interruption() {
    let t = Tmp::new();
    let data = prng(5 << 20, 83);
    write(&t.path("src/companion"), b"another scheduled file");
    write(&t.path("src/file"), &data);
    fs::hard_link(t.path("src/file"), t.path("src/alias")).unwrap();
    set_attr(&t.path("src/file"), "user.binary", b"before retry");
    set_attr(&t.path("src/file"), "system.posix_acl_access", &acl(6, 4));
    let arguments = [
        "-aHAX",
        "--no-progress",
        "--performance-tuning=batch-bytes=64K",
        &t.s("src/"),
        &t.s("dst/"),
    ];
    let failed = compat_command()
        .args(arguments)
        .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
        .env("SYQ_TEST_COPY_LOCAL_FS", "local")
        .env("SYQ_TEST_FAIL_COPY_LOCAL_AFTER_WRITE", "1")
        .run()
        .unwrap();
    assert!(!failed.status.success(), "{failed:?}");
    assert!(stderr_of(&failed).contains("test local-copy write failure"));
    assert!(!t.path("dst/alias").exists());
    assert!(!t.path("dst/file").exists());
    let partials = partial_files(&t.path("dst"));
    assert_eq!(partials.len(), 1);
    assert_eq!(fs::metadata(&partials[0]).unwrap().len(), 1 << 20);
    // Resume must use current source metadata, independently of reusable bytes.
    set_attr(&t.path("src/file"), "user.binary", b"after retry");
    let mut resume = arguments.to_vec();
    resume[2] = "--performance-tuning=copy-path=ranges";
    let resumed = compat_command()
        .args(resume)
        .env("SYQ_DEBUG", "1")
        .run()
        .unwrap();
    assert_output_ok(&resumed);
    assert!(
        tuning_observed(&resumed)["range_requests"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(read(&t.path("dst/file")), data);
    verify_metadata(&t.path("src/file"), &t.path("dst/file"));
    assert_eq!(
        fs::metadata(t.path("dst/file")).unwrap().ino(),
        fs::metadata(t.path("dst/alias")).unwrap().ino()
    );
    fs::remove_file(t.path("src/companion")).unwrap();
    let copied = compat_command()
        .args([
            "-aHAX",
            "--no-progress",
            "--performance-tuning=batch-bytes=64K",
            &t.s("src/"),
            &t.s("cloned/"),
        ])
        .env("SYQ_DEBUG", "1")
        .env("SYQ_TEST_FAIL_READ_RANGE", "1")
        .run()
        .unwrap();
    assert_output_ok(&copied);
    assert_eq!(tuning_observed(&copied)["local_whole_files"], 1);
    assert_eq!(tuning_observed(&copied)["range_requests"], 0);
    verify_metadata(&t.path("src/file"), &t.path("cloned/file"));
}

#[test]
fn posix_acls_cover_fifo_inodes() {
    let t = Tmp::new();
    fs::create_dir(t.path("src")).unwrap();
    let path = CString::new(t.s("src/fifo")).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o640) }, 0);
    set_attr(&t.path("src/fifo"), "system.posix_acl_access", &acl(6, 4));
    run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
    verify_metadata(&t.path("src/fifo"), &t.path("dst/fifo"));
    remove_attr(&t.path("src/fifo"), "system.posix_acl_access");
    run_ok(&["-aAX", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(attr(&t.path("dst/fifo"), "system.posix_acl_access"), None);
}

#[test]
fn xattrs_preserve_long_listings_and_large_and_empty_values() {
    let t = Tmp::new();
    write(&t.path("source"), b"payload");
    // Exceed the 256-byte read buffer while keeping the full attribute set
    // within filesystems that store all xattrs in a single 4 KiB block.
    let large = prng(1024, 811);
    for index in 0..40 {
        set_attr(
            &t.path("source"),
            &format!("user.attribute_{index:02}"),
            b"small",
        );
    }
    set_attr(&t.path("source"), "user.large", &large);
    set_attr(&t.path("source"), "user.empty", b"");
    let command = ["-aAX", &t.s("source"), &t.s("destination")];
    run_ok(&command);
    for index in 0..40 {
        let name = format!("user.attribute_{index:02}");
        assert_eq!(
            attr(&t.path("source"), &name),
            attr(&t.path("destination"), &name)
        );
    }
    assert_eq!(attr(&t.path("destination"), "user.large"), Some(large));
    assert_eq!(attr(&t.path("destination"), "user.empty"), Some(Vec::new()));
    remove_attr(&t.path("source"), "user.large");
    run_ok(&command);
    assert_eq!(attr(&t.path("destination"), "user.large"), None);
    assert_eq!(attr(&t.path("destination"), "user.empty"), Some(Vec::new()));
}

#[test]
fn archival_reruns_repair_hardlinks_inside_readonly_directories() {
    for options in [
        vec![],
        vec!["--performance-tuning=copy-path=ranges"],
        vec!["--inplace"],
    ] {
        let t = Tmp::new();
        let data = prng(2 << 20, 93);
        write(&t.path("src/left/a"), &data);
        fs::create_dir_all(t.path("src/right")).unwrap();
        for name in ["right/b", "alias"] {
            fs::hard_link(t.path("src/left/a"), t.path(&format!("src/{name}"))).unwrap();
        }
        let source = t.path("src/left/a");
        set_attr(&source, "user.binary", b"initial");
        set_attr(&source, "user.empty", b"");
        set_attr(&source, "system.posix_acl_access", &acl(6, 4));
        fs::set_permissions(&source, fs::Permissions::from_mode(0o400)).unwrap();
        for name in ["left", "right"] {
            let path = t.path(&format!("src/{name}"));
            set_attr(&path, "system.posix_acl_default", &acl(4, 4));
            fs::set_permissions(path, fs::Permissions::from_mode(0o500)).unwrap();
        }
        let from = t.s("src/");
        let to = t.s("dst/");
        let mut args = vec!["-aHAX", "--performance-tuning=workers=4"];
        args.extend(options);
        args.extend([from.as_str(), to.as_str()]);
        for phase in 0..4 {
            match phase {
                1 => {
                    // Change only metadata on a read-only hardlink group.
                    fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
                    set_attr(&source, "user.binary", b"metadata-only update");
                    remove_attr(&source, "user.empty");
                    fs::set_permissions(&source, fs::Permissions::from_mode(0o400)).unwrap();
                    for name in ["left", "right"] {
                        remove_attr(&t.path(&format!("src/{name}")), "system.posix_acl_default");
                    }
                }
                2 => {
                    // Repair both a damaged representative and a missing alias,
                    // reopening destination parents only for the update.
                    let destination = t.path("dst/left/a");
                    fs::set_permissions(&destination, fs::Permissions::from_mode(0o600)).unwrap();
                    fs::write(&destination, b"damaged contents").unwrap();
                    set_attr(&destination, "user.stale", b"remove me");
                    // An existing file is replaced, with --inplace too, which
                    // needs no permission to write it.
                    fs::set_permissions(&destination, fs::Permissions::from_mode(0o400)).unwrap();
                    fs::set_permissions(t.path("dst/right"), fs::Permissions::from_mode(0o700))
                        .unwrap();
                    fs::remove_file(t.path("dst/right/b")).unwrap();
                    fs::set_permissions(t.path("dst/right"), fs::Permissions::from_mode(0o500))
                        .unwrap();
                }
                3 => args.insert(0, "--checksum"),
                _ => {}
            }
            run_ok(&args);
            let expected_inode = fs::metadata(t.path("dst/left/a")).unwrap().ino();
            for name in ["left/a", "right/b", "alias"] {
                let destination = t.path(&format!("dst/{name}"));
                assert_eq!(read(&destination), data, "phase {phase}: {name}");
                assert_eq!(fs::metadata(&destination).unwrap().ino(), expected_inode);
                verify_metadata(&source, &destination);
                assert_eq!(attr(&destination, "user.stale"), None);
            }
            for name in ["left", "right"] {
                let source = t.path(&format!("src/{name}"));
                let destination = t.path(&format!("dst/{name}"));
                verify_metadata(&source, &destination);
                assert_eq!(
                    attr(&source, "system.posix_acl_default"),
                    attr(&destination, "system.posix_acl_default")
                );
            }
        }
    }
}

#[test]
fn rsync_new_files_follow_destination_default_acls_without_preserving_modes() {
    use std::os::unix::process::CommandExt;
    for transport in ["local", "ssh", "tcp"] {
        for inplace in [false, true] {
            let t = Tmp::new();
            write(&t.path("src/file"), &prng(2 << 20, 918));
            write(&t.path("src/program"), b"program");
            fs::create_dir(t.path("src/directory")).unwrap();
            fs::set_permissions(t.path("src/file"), fs::Permissions::from_mode(0o666)).unwrap();
            fs::set_permissions(t.path("src/program"), fs::Permissions::from_mode(0o777)).unwrap();
            fs::set_permissions(t.path("src/directory"), fs::Permissions::from_mode(0o777))
                .unwrap();
            fs::create_dir(t.path("parent")).unwrap();
            // The named user's full grant is limited by the inherited ACL mask.
            set_attr(&t.path("parent"), "system.posix_acl_default", &acl(7, 5));
            let shell = fake_rsh(&t);
            t.expose_remote_syq();
            let destination = if transport == "local" {
                t.s("parent/container/")
            } else {
                format!("127.0.0.1:{}", t.s("parent/container/"))
            };
            let arguments = [
                "-r",
                "--no-progress",
                &t.s("src/file"),
                &t.s("src/program"),
                &t.s("src/directory"),
                &destination,
            ];
            let mut command = compat_command();
            command.args(arguments);
            if transport != "local" {
                fs::create_dir(t.path("remote-home")).unwrap();
                command
                    .arg("-e")
                    .arg(&shell)
                    .arg("--syq-no-bootstrap")
                    .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                    .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                    .env("FAKE_RSH_LOG", t.path("rsh.log"))
                    .env("XDG_CONFIG_HOME", t.path("config"))
                    .env("XDG_CACHE_HOME", t.path("cache"));
            }
            if transport == "ssh" {
                command.arg("--syq-no-tcp");
            } else if transport == "tcp" {
                command.env("SYQ_TEST_REQUIRE_TCP", "1");
            }
            if inplace {
                command.arg("--inplace");
            }
            // Both the local process and the fake remote helper inherit this
            // restrictive mask; the parent ACL must take precedence over it.
            unsafe {
                command.pre_exec(|| {
                    libc::umask(0o077);
                    Ok(())
                });
            }
            assert_output_ok(&command.run().unwrap());
            for (name, mode) in [
                ("", 0o750),
                ("directory", 0o750),
                ("file", 0o640),
                ("program", 0o750),
            ] {
                let path = t.path(&format!("parent/container/{name}"));
                assert_eq!(
                    fs::metadata(&path).unwrap().mode() & 0o777,
                    mode,
                    "{transport}, inplace={inplace}, {name}"
                );
                assert!(attr(&path, "system.posix_acl_access").is_some());
            }
            assert_eq!(
                read(&t.path("src/file")),
                read(&t.path("parent/container/file"))
            );
            // Existing files keep their destination modes, even when bytes change.
            fs::set_permissions(
                t.path("parent/container/file"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            write(&t.path("src/file"), b"changed");
            assert_output_ok(&command.run().unwrap());
            assert_eq!(read(&t.path("parent/container/file")), b"changed");
            assert_eq!(
                fs::metadata(t.path("parent/container/file"))
                    .unwrap()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }
}

#[test]
fn default_acls_limit_new_files_unless_permissions_are_copied() {
    use std::os::unix::process::CommandExt;
    for kind in ["native", "native-ranges", "preserve", "acl", "plain"] {
        let t = Tmp::new();
        write(&t.path("src/file"), b"contents");
        fs::set_permissions(t.path("src/file"), fs::Permissions::from_mode(0o666)).unwrap();
        fs::create_dir(t.path("parent")).unwrap();
        if kind != "plain" {
            set_attr(&t.path("parent"), "system.posix_acl_default", &acl(7, 5));
        }
        let mut command = if kind.starts_with("native") {
            let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
            command.args(["cp", &t.s("src/file"), "--into", &t.s("parent")]);
            if kind == "native-ranges" {
                command.arg("--performance-tuning=copy-path=ranges");
            }
            command
        } else {
            let mut command = compat_command();
            command.args([
                match kind {
                    "preserve" => "-p",
                    "acl" => "-A",
                    _ => "-r",
                },
                &t.s("src/file"),
                &t.s("parent/"),
            ]);
            command
        };
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o077);
                Ok(())
            });
        }
        assert_output_ok(&command.run().unwrap());
        // The parent's default ACL limits a new file's permissions in place
        // of the umask, unless they are copied.
        let expected = match kind {
            "preserve" | "acl" => 0o666,
            "plain" => 0o600,
            _ => 0o640,
        };
        assert_eq!(
            fs::metadata(t.path("parent/file")).unwrap().mode() & 0o777,
            expected,
            "{kind}"
        );
        assert_eq!(read(&t.path("parent/file")), b"contents");
    }
}

#[cfg(debug_assertions)]
#[test]
fn failed_inode_metadata_is_visible_and_resumes_with_current_metadata() {
    for failed_attribute in ["system.posix_acl_access", "user.binary"] {
        for path in ["batch", "ranges", "local", "inplace"] {
            let t = Tmp::new();
            let data = prng(if path == "batch" { 8192 } else { 2 << 20 }, 927);
            write(&t.path("src/file"), &data);
            // Two independent small files exercise batched publication; the
            // other paths exercise a representative and its hardlink alias.
            if path == "batch" {
                write(&t.path("src/alias"), &data);
            } else {
                fs::hard_link(t.path("src/file"), t.path("src/alias")).unwrap();
            }
            for name in ["file", "alias"] {
                let file = t.path(&format!("src/{name}"));
                fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
                set_attr(&file, "user.binary", b"before failure");
                set_attr(&file, "user.empty", b"");
                set_attr(&file, "system.posix_acl_access", &acl(4, 4));
                fs::set_permissions(&file, fs::Permissions::from_mode(0o440)).unwrap();
            }
            let tuning = match path {
                "batch" => "batch-bytes=64K,workers=1",
                "ranges" => "copy-path=ranges,workers=1",
                _ => "workers=1",
            };
            let mut args = vec!["-aHAX", "--no-progress", "--performance-tuning", tuning];
            if path == "inplace" {
                args.push("--inplace");
            }
            let source = t.s("src/");
            let destination = t.s("dst/");
            args.extend([source.as_str(), destination.as_str()]);
            let failed = compat_command()
                .args(&args)
                .env("SYQ_TEST_FAIL_XATTR", failed_attribute)
                .run()
                .unwrap();
            assert!(!failed.status.success(), "{path}: {failed:?}");
            assert!(
                stderr_of(&failed).contains("injected attribute reconciliation failure"),
                "{path}: {failed:?}"
            );
            let written = if path == "inplace" {
                ["file", "alias"]
                    .iter()
                    .map(|name| t.path(&format!("dst/{name}")))
                    .filter(|file| file.exists())
                    .collect::<Vec<_>>()
            } else {
                assert!(!t.path("dst/file").exists());
                assert!(!t.path("dst/alias").exists());
                partial_files(&t.path("dst"))
            };
            assert!(
                !written.is_empty(),
                "must reach writing before failure: {path}"
            );
            for file in written {
                assert_eq!(read(&file), data, "{path}");
                if failed_attribute == "user.binary" {
                    assert_eq!(
                        fs::metadata(file).unwrap().mode() & 0o777,
                        0o440,
                        "temporary owner-write must be restored after an xattr error"
                    );
                }
            }
            // A retry must capture new metadata, not accept matching bytes as
            // proof that the earlier metadata failure has been repaired.
            for name in ["file", "alias"] {
                let file = t.path(&format!("src/{name}"));
                fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
                set_attr(&file, "user.binary", b"after failure");
                set_attr(&file, "system.posix_acl_access", &acl(6, 4));
                fs::set_permissions(&file, fs::Permissions::from_mode(0o440)).unwrap();
            }
            assert_output_ok(&compat_command().args(&args).run().unwrap());
            for name in ["file", "alias"] {
                let file = t.path(&format!("dst/{name}"));
                assert_eq!(read(&file), data);
                verify_metadata(&t.path(&format!("src/{name}")), &file);
            }
            if path != "batch" {
                assert_eq!(
                    fs::metadata(t.path("dst/file")).unwrap().ino(),
                    fs::metadata(t.path("dst/alias")).unwrap().ino()
                );
            }
        }
    }
}

#[test]
fn expressions_keep_unselected_container_attributes() {
    let t = Tmp::new();
    write(&t.path("src/new/keep"), b"selected");
    write(&t.path("src/existing/keep"), b"selected");
    fs::create_dir_all(t.path("dst/existing")).unwrap();
    for directory in ["src/new", "src/existing"] {
        set_attr(&t.path(directory), "user.expression", b"excluded source");
    }
    set_attr(&t.path("dst/existing"), "user.expression", b"receiver");
    fs::set_permissions(t.path("dst/existing"), fs::Permissions::from_mode(0o555)).unwrap();
    let output = native_syq(&[
        "cp",
        "--widen-dirs=all",
        "--srcs-in",
        &t.s("src"),
        "--into",
        &t.s("dst"),
        "--where",
        "src.kind = 'file'",
        "--copy-if",
        "src.kind != 'dir'",
        "--copy-metadata=permissions,xattrs",
    ]);
    let mode = fs::metadata(t.path("dst/existing")).unwrap().mode() & 0o7777;
    fs::set_permissions(t.path("dst/existing"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_output_ok(&output);
    assert_eq!(mode, 0o555);
    assert_eq!(attr(&t.path("dst/new"), "user.expression"), None);
    assert_eq!(
        attr(&t.path("dst/existing"), "user.expression"),
        Some(b"receiver".to_vec())
    );
    assert_eq!(read(&t.path("dst/new/keep")), b"selected");
    assert_eq!(read(&t.path("dst/existing/keep")), b"selected");
}

#[test]
fn remote_pull_with_xattrs_tolerates_its_own_writes_to_the_destination_root() {
    // Copying starts while later batches are still planned, so this copy's
    // workers add entries to the destination root between batches. Checking
    // the root's identity must not read its xattrs, whose change guard would
    // trip on those additions. tmpfs updates directory ctimes promptly enough
    // to expose that race with a few thousand files; skip without it.
    let shm = Path::new("/dev/shm");
    let Ok(destination_parent) = tempfile::Builder::new()
        .prefix("syq-root-identity-")
        .tempdir_in(shm)
    else {
        eprintln!("skipping: /dev/shm is not available for a tmpfs destination");
        return;
    };
    let probe = destination_parent.path().join("probe");
    fs::write(&probe, b"").unwrap();
    let name = CString::new("user.probe").unwrap();
    let path = CString::new(probe.as_os_str().as_bytes()).unwrap();
    if unsafe { libc::lsetxattr(path.as_ptr(), name.as_ptr(), b"x".as_ptr().cast(), 1, 0) } != 0 {
        eprintln!("skipping: /dev/shm does not support user extended attributes");
        return;
    }
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();
    fs::create_dir(t.path("remote-home")).unwrap();
    let value = [0u8, 0xff].repeat(1536);
    fs::create_dir(t.path("src")).unwrap();
    for index in 0..5000 {
        let file = t.path(&format!("src/{index}"));
        write(&file, b"data");
        set_attr(&file, "user.rich", &value);
    }
    let destination = destination_parent.path().join("copy");
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .args([
            "cp",
            "--copy-metadata=xattrs",
            "--from",
            "host",
            "--srcs-in",
            &t.s("src"),
            "--into",
            destination.to_str().unwrap(),
            "--rsh",
            rsh.to_str().unwrap(),
            "--no-bootstrap",
            "--no-tcp",
            "--no-progress",
        ])
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env("XDG_CONFIG_HOME", t.path("config"))
        .env("XDG_CACHE_HOME", t.path("cache"))
        .run()
        .unwrap();
    assert_output_ok(&output);
    for index in [0, 2500, 4999] {
        assert_eq!(
            attr(&destination.join(index.to_string()), "user.rich").as_deref(),
            Some(&value[..])
        );
    }
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 5000);
}

/// A file an `--inplace` copy creates is never wider than its final mode,
/// even while its contents are written: the directory's default ACL, or
/// else the umask, limits it as it is created.
#[cfg(debug_assertions)]
#[test]
fn inplace_files_are_created_within_their_final_mode() {
    use std::os::unix::process::CommandExt;
    let default_acl = |permissions: [u16; 3]| {
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, permissions) in [1u16, 4, 32].into_iter().zip(permissions) {
            acl.extend(tag.to_le_bytes());
            acl.extend(permissions.to_le_bytes());
            acl.extend(u32::MAX.to_le_bytes());
        }
        acl
    };
    let cases = [
        (Some(default_acl([7, 7, 7])), 0o077, 0o666),
        (Some(default_acl([7, 5, 0])), 0o022, 0o640),
        (None, 0o077, 0o600),
    ];
    for ((acl, umask, expected), fail) in cases
        .into_iter()
        .flat_map(|case| [true, false].map(|fail| (case.clone(), fail)))
    {
        let t = Tmp::new();
        // A second file keeps the receiver's sequential local copy in use.
        write(&t.path("src/small"), b"parallel file work");
        write(&t.path("src/file"), &vec![7; 2 << 20]);
        for name in ["small", "file"] {
            fs::set_permissions(t.path("src").join(name), fs::Permissions::from_mode(0o666))
                .unwrap();
        }
        fs::create_dir(t.path("dst")).unwrap();
        if let Some(acl) = &acl {
            set_attr(&t.path("dst"), "system.posix_acl_default", acl);
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .args(["cp", "--in-place=new", "--no-progress", "--srcs-in"])
            .args([t.s("src"), "--into".into(), t.s("dst")])
            .env("SYQ_TEST_COPY_LOCAL_EXDEV", "1")
            .env("SYQ_TEST_COPY_LOCAL_FS", "local");
        if fail {
            command.env("SYQ_TEST_FAIL_COPY_LOCAL_AFTER_WRITE", "1");
        }
        unsafe {
            command.pre_exec(move || {
                libc::umask(umask);
                Ok(())
            });
        }
        let out = command.run().unwrap();
        let mode = fs::metadata(t.path("dst/file")).unwrap().mode() & 0o7777;
        if fail {
            // Stopped after its first write, before finalization.
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            assert!(stderr_of(&out).contains("test local-copy write failure"));
            assert_eq!(fs::metadata(t.path("dst/file")).unwrap().len(), 1 << 20);
        } else {
            assert_output_ok(&out);
            assert_eq!(read(&t.path("dst/file")), vec![7; 2 << 20]);
        }
        assert_eq!(mode, expected, "{umask:o} fail={fail}: {mode:o}");
    }
}

/// Deletions plan from a destination scan that reads inode metadata
/// beneath the destination root it anchored, by that root's own names.
#[test]
fn a_scan_reading_inode_metadata_finds_the_entries_it_prunes() {
    let t = Tmp::new();
    write(&t.path("src/file"), b"file");
    write(&t.path("dst/extra"), b"extra");
    let output = syq(&["-aX", "--delete", &t.s("src/"), &t.s("dst/")]);
    assert_output_ok(&output);
    assert!(!t.path("dst/extra").exists());
    assert_eq!(read(&t.path("dst/file")), b"file");
}

#[test]
fn files_from_recursive_preserves_and_repairs_descendant_xattrs() {
    for (list_body, include_b) in [("a\n", false), ("a\nb\n", true)] {
        for remote in [false, true] {
            let t = Tmp::new();
            let rsh = fake_rsh(&t);
            write(&t.path("src/a/file"), b"alpha");
            write(&t.path("src/a/sub/child"), b"nested");
            write(&t.path("src/b/file"), b"beta");
            for i in 0..1050 {
                write(&t.path(&format!("src/a/many/m{i:04}")), b"m");
            }
            let mut targets = vec![
                "a".to_string(),
                "a/file".to_string(),
                "a/sub".to_string(),
                "a/sub/child".to_string(),
                "a/many".to_string(),
                "a/many/m0000".to_string(),
                "a/many/m1049".to_string(),
            ];
            if include_b {
                targets.extend(["b".to_string(), "b/file".to_string()]);
            }
            for rel in &targets {
                set_attr(&t.path(&format!("src/{rel}")), "user.test", b"initial");
            }
            write(&t.path("list"), list_body.as_bytes());

            let run_copy = || {
                let mut cmd = compat_command();
                cmd.args(["-aX", "-r", "--files-from"])
                    .arg(t.path("list"))
                    .arg("--no-progress");
                if remote {
                    cmd.args(["-e"])
                        .arg(&rsh)
                        .args(["--rsync-path", env!("CARGO_BIN_EXE_syq"), "--syq-no-tcp"])
                        .arg(t.path("src"))
                        .arg(format!("host:{}", t.s("dst")))
                        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
                        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
                        .env("FAKE_RSH_LOG", t.path("rsh.log"))
                        .env("XDG_CONFIG_HOME", t.path("config"))
                        .env("XDG_CACHE_HOME", t.path("cache"));
                } else {
                    cmd.arg(t.path("src")).arg(t.path("dst"));
                }
                cmd.run().unwrap()
            };

            assert_output_ok(&run_copy());
            for rel in &targets {
                assert_eq!(
                    attr(&t.path(&format!("dst/{rel}")), "user.test").as_deref(),
                    Some(&b"initial"[..]),
                    "fresh copy: list={list_body:?} remote={remote} rel={rel}"
                );
            }
            if !include_b {
                assert!(!t.path("dst/b").exists());
            }

            for rel in &targets {
                set_attr(&t.path(&format!("src/{rel}")), "user.test", b"updated");
            }
            let rerun = run_copy();
            assert_output_ok(&rerun);
            let out = String::from_utf8_lossy(&rerun.stdout);
            assert!(
                out.contains("transferred 0 files"),
                "list={list_body:?} remote={remote}: {out}"
            );
            for rel in &targets {
                assert_eq!(
                    attr(&t.path(&format!("dst/{rel}")), "user.test").as_deref(),
                    Some(&b"updated"[..]),
                    "metadata rerun: list={list_body:?} remote={remote} rel={rel}"
                );
            }
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn files_from_overlap_keeps_earlier_walk_before_later_xattr_failure() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    for path in ["src/first/nested", "src/other/sub", "dst"] {
        fs::create_dir_all(t.path(path)).unwrap();
    }
    let denied = t.path("src/second/file");
    write(&denied, b"data");
    set_attr(&denied, "user.test", b"value");
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).unwrap();
    write(&t.path("list"), b"first\nsecond\nother\nother/sub\n");
    let output =
        super::early_lookups::files_from_copy_with(&t, &rsh, &t.path("list"), &["-rX"], &[]);
    assert!(!output.status.success());
    let err = stderr_of(&output);
    assert!(err.contains("Permission denied"), "{err}");
    assert!(t.path("dst/first/nested").is_dir(), "{err}");
}

#[cfg(debug_assertions)]
#[test]
fn files_from_reports_earlier_missing_path_before_later_source_stat_failure() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    write(&t.path("src/ok"), b"data");
    write(&t.path("list"), b"ok\n");
    let copy =
        || super::early_lookups::files_from_copy_with(&t, &rsh, &t.path("list"), &["-X"], &[]);
    assert_output_ok(&copy());

    // The first unchanged chunk enables read-ahead. Preparing the third
    // chunk fails because the source's user xattr can't be read.
    let denied = t.path("src/denied");
    write(&denied, b"data");
    set_attr(&denied, "user.test", b"value");
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o000)).unwrap();
    let list = format!(
        "{}missing\n{}denied\n",
        "ok\n".repeat(4096),
        "ok\n".repeat(4095)
    );
    write(&t.path("list"), list.as_bytes());
    let output = copy();
    assert!(!output.status.success());
    let err = stderr_of(&output);
    let (_, after_missing) = err
        .split_once("missing: no such file or directory")
        .unwrap_or_else(|| panic!("{err}"));
    assert!(after_missing.contains("Permission denied"), "{err}");
}

#[test]
fn snapshots_with_different_xattrs_or_acls_keep_their_metadata() {
    let tree = Tmp::new();
    for name in ["xattr", "acl"] {
        for dir in ["src", "old"] {
            let path = tree.path(&format!("{dir}/{name}"));
            write(&path, b"content");
            set_mtime(&path, 1_700_000_000);
        }
    }
    set_attr(&tree.path("old/xattr"), "user.version", b"old");
    set_attr(&tree.path("src/xattr"), "user.version", b"new");
    set_attr(&tree.path("old/acl"), "system.posix_acl_access", &acl(4, 5));
    set_attr(&tree.path("src/acl"), "system.posix_acl_access", &acl(5, 5));
    let output = syq_cp_in(
        &tree.0,
        &[
            "--copy-metadata=permissions,xattrs,acls",
            "--link-dest=old",
            "--srcs-in",
            "src",
            "--into",
            "dst",
        ],
        None,
    );
    assert_output_ok(&output);
    for (name, attribute) in [
        ("xattr", "user.version"),
        ("acl", "system.posix_acl_access"),
    ] {
        let old = tree.path(&format!("old/{name}"));
        let src = tree.path(&format!("src/{name}"));
        let dst = tree.path(&format!("dst/{name}"));
        assert_ne!(old.metadata().unwrap().ino(), dst.metadata().unwrap().ino());
        assert_eq!(attr(&src, attribute), attr(&dst, attribute));
        assert_ne!(attr(&old, attribute), attr(&dst, attribute));
    }
}

/// A copy that does not copy extended attributes writes none, so a link
/// must not bring the earlier snapshot's: they can hold data, or grant
/// access, the source never had.
#[test]
fn link_dest_does_not_link_a_file_with_attributes_a_copy_would_not_have() {
    let tree = Tmp::new();
    for name in ["plain", "tagged"] {
        for dir in ["src", "old"] {
            let path = tree.path(&format!("{dir}/{name}"));
            write(&path, b"content");
            set_mtime(&path, 1_700_000_000);
        }
    }
    set_attr(&tree.path("old/tagged"), "user.secret", b"old");
    let output = syq_cp_in(
        &tree.0,
        &["--link-dest=old", "--srcs-in", "src", "--into", "dst"],
        None,
    );
    assert_output_ok(&output);
    let inode = |path: &str| tree.path(path).metadata().unwrap().ino();
    assert_eq!(inode("old/plain"), inode("dst/plain"));
    assert_ne!(inode("old/tagged"), inode("dst/tagged"));
    assert_eq!(attr(&tree.path("dst/tagged"), "user.secret"), None);
    assert_eq!(read(&tree.path("dst/tagged")), b"content");
}

#[test]
fn widened_directory_compares_the_original_acl_and_keeps_real_changes() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    write(&t.path("src/sub/child"), b"new data");
    let dst = t.path("dest/sub");
    fs::create_dir_all(&dst).unwrap();
    let access = "system.posix_acl_access";
    for dir in [t.path("src/sub"), dst.clone()] {
        set_attr(&dir, access, &acl(4, 5));
        fs::set_permissions(dir, fs::Permissions::from_mode(0o550)).unwrap();
    }
    for change in [false, true] {
        let source = t.path("src/sub");
        if change {
            set_attr(&source, access, &acl(5, 5));
            fs::set_permissions(&source, fs::Permissions::from_mode(0o550)).unwrap();
        }
        let wanted = attr(&source, access).unwrap();
        for flag in ["-nv", "-v", "-v"] {
            let before = attr(&dst, access).unwrap();
            let out = syq_cp_in(
                &t.0,
                &[
                    "src",
                    "--as",
                    "dest",
                    "--copy-metadata=acls",
                    "--widen-dirs=all",
                    flag,
                ],
                None,
            );
            assert_output_ok(&out);
            let text = String::from_utf8(out.stdout).unwrap();
            assert_eq!(
                text.contains("metadata dest/sub/"),
                before != wanted,
                "{text}"
            );
            assert_eq!(
                attr(&dst, access).unwrap(),
                if flag == "-nv" {
                    before
                } else {
                    wanted.clone()
                }
            );
            assert_eq!(fs::metadata(&dst).unwrap().mode() & 0o777, 0o550);
        }
    }
    assert_eq!(read(&dst.join("child")), b"new data");
}
