use super::*;

#[test]
fn native_as_existing_updates_a_same_type_symlink() {
    use std::os::unix::fs::symlink;

    let t = Tmp::new();
    symlink("new-target", t.path("source-link")).unwrap();
    symlink("old-target", t.path("destination-link")).unwrap();

    run_native_ok(&[
        "cp",
        "--if-exists=update",
        "--src-non-dir",
        &t.s("source-link"),
        "--as-existing",
        &t.s("destination-link"),
    ]);

    assert_eq!(
        fs::read_link(t.path("destination-link")).unwrap(),
        Path::new("new-target")
    );
}

#[test]
fn native_in_place_new_replaces_an_existing_file_and_writes_a_new_one_at_its_name() {
    let t = Tmp::new();
    let expected = vec![b'n'; 5 * 1024 * 1024];
    write(&t.path("src/file"), &expected);
    write(&t.path("src/new"), &expected);
    write(&t.path("dst/file"), &vec![b'o'; expected.len()]);
    fs::hard_link(t.path("dst/file"), t.path("outside")).unwrap();
    set_mtime(&t.path("src/file"), 1_700_000_000);
    set_mtime(&t.path("dst/file"), 1_600_000_000);
    let inode = fs::metadata(t.path("dst/file")).unwrap().ino();

    run_native_ok(&[
        "cp",
        "--if-exists=update",
        "--in-place=new",
        "--srcs-in",
        &t.s("src"),
        "--into-existing",
        &t.s("dst"),
    ]);

    // Only a file the copy creates is written in place: the existing one is
    // replaced, and its other name keeps the old contents.
    assert_eq!(read(&t.path("dst/file")), expected);
    assert_eq!(read(&t.path("dst/new")), expected);
    assert_ne!(fs::metadata(t.path("dst/file")).unwrap().ino(), inode);
    assert_eq!(read(&t.path("outside")), vec![b'o'; expected.len()]);
    assert!(partial_files(&t.path("dst")).is_empty());
}

#[test]
fn background_bootstrap_installs_the_command_quietly() {
    for upload in [false, true] {
        let t = Tmp::new();
        fs::create_dir(t.runtime()).unwrap();
        write(&t.path("remote-home/data/name"), b"remote");
        setup_release_bootstrap(&t);
        if upload {
            executable(&t.path("remote-bin/curl"), b"#!/bin/sh\nexit 22\n");
        }
        let ssh = fake_ssh(&t);
        let path = t.s("remote-home/data/n");
        let mut command = completion_command(
            &t,
            &[
                "__complete",
                "bash",
                "4",
                "--",
                "syq",
                "cp",
                "--from",
                "fake.example",
                &path,
            ],
        );
        let output = command
            .env("HOME", t.path("home"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("XDG_RUNTIME_DIR", t.runtime())
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("FAKE_RSH_LOG", t.path("rsh.log"))
            .env("FAKE_REMOTE_RELEASE_ARCHIVE", t.path("release.gz"))
            .env(
                "FAKE_REMOTE_RELEASE_MANIFEST",
                t.path("release-manifest.json"),
            )
            .env("FAKE_CURL_LOG", t.path("curl.log"))
            .env("SYQ_COMPLETION_DEBUG", "1")
            .env("SYQ_TEST_RELEASE_BUILD", "1")
            .env(
                "SYQ_TEST_RELEASE_PUBLIC_KEY",
                fs::read_to_string(t.path("release-public-key"))
                    .unwrap()
                    .trim(),
            )
            .env(
                "SYQ_TEST_RELEASE_DOWNLOADS",
                "https://release.invalid/download",
            )
            .env("SYQ_TEST_FIXTURES", &t.0)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
            )
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert_eq!(
            completion_values(&output.stdout),
            vec![(
                b'f',
                t.path("remote-home/data/name")
                    .as_os_str()
                    .as_encoded_bytes()
                    .to_vec()
            )],
            "upload={upload}: {output:?}"
        );
        assert!(
            stored_remote_helper(&t).is_file(),
            "upload={upload}: {output:?}"
        );
        assert_eq!(
            read(&t.path("remote-home/.local/bin/syq")),
            read(&stored_remote_helper(&t))
        );
        assert!(t.path("remote-home/.local/bin/.syq-install.json").is_file());
        let log = fs::read_to_string(t.path("rsh.log")).unwrap();
        assert!(log.contains("--install-remote-command"), "{log}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("installed syq"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("syq-remote-install-notice:"));
    }
}

#[test]
fn bootstrap_disconnect_relays_install_notices_without_wire_tags() {
    for (upload, quiet) in [(false, false), (true, false), (false, true), (true, true)] {
        let t = Tmp::new();
        setup_release_bootstrap(&t);
        if upload {
            executable(&t.path("remote-bin/curl"), b"#!/bin/sh\nexit 22\n");
        }
        let rsh = fake_rsh(&t);
        let script = fs::read_to_string(&rsh).unwrap().replace(
            "exec /bin/sh -c \"$1\"",
            r#"case "$1" in
    *--install-remote-command*)
        /bin/sh -c "$1"
        status=$?
        [ "$status" -eq 0 ] || exit "$status"
        echo 'SSH connection closed after bootstrap' >&2
        exit 255
        ;;
esac
exec /bin/sh -c "$1""#,
        );
        executable(&rsh, script.as_bytes());
        write(&t.path("src"), b"payload");
        let remote = format!("fake:{}", t.s("dst"));
        let mut command = remote_syq_command(&t, &rsh, &[&t.s("src"), &remote]);
        if quiet {
            command.arg("--quiet");
        }
        let output = command.capture_output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        assert!(stored_remote_helper(&t).is_file(), "{output:?}");
        assert!(t.path("remote-home/.local/bin/syq").is_file(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("SSH connection closed after bootstrap"),
            "{stderr}"
        );
        assert!(stderr.contains("255"), "{stderr}");
        assert!(!stderr.contains("syq-remote-install-notice:"), "{stderr}");
        assert_eq!(
            stderr.contains("syq: fake: installed syq"),
            !quiet,
            "{stderr}"
        );
    }
}

#[test]
fn managed_remote_helper_is_installed_once_and_reused() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let script = fs::read_to_string(&rsh).unwrap();
    executable(
        &rsh,
        script
            .replace(
                "#!/bin/sh\n",
                "#!/bin/sh\nprintf 'unrelated SSH banner' >&2\n",
            )
            .as_bytes(),
    );
    setup_release_bootstrap(&t);

    write(&t.path("src"), b"first");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-avv", &t.s("src"), &remote]);
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"first");
    assert!(stored_remote_helper(&t).is_file());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("syq: fake: unrelated SSH banner"));
    for line in stderr
        .lines()
        .filter(|line| line.contains("installed syq") || line.contains("on your shell PATH"))
    {
        assert!(
            line.starts_with("syq: fake: "),
            "missing host label: {line}"
        );
    }
    let installed = t.path("remote-home/.local/bin/syq");
    assert_eq!(read(&installed), read(&stored_remote_helper(&t)));
    assert!(String::from_utf8_lossy(&out.stderr).contains("installed syq"));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("ensure ~/.local/bin is on your shell PATH")
    );
    // Updating the interactive command must leave the helper usable.
    write(&installed, b"user-managed replacement");

    assert_eq!(read(&t.path("curl.log")), b"fetch\nfetch\n");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!(
            "helper: {} (managed; installed now)",
            binary_identity("--build-identity")
        )),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let probes = fs::read_to_string(t.path("rsh.log"))
        .unwrap()
        .matches("syq-helper-target:")
        .count();
    assert_eq!(probes, 1);

    write(&t.path("src"), b"second");
    let log_before = fs::read_to_string(t.path("rsh.log")).unwrap().len();
    let out = remote_syq(&t, &rsh, &["-avv", &t.s("src"), &remote]);
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"second");
    // Only the first session asks the host for its platform; later ones
    // launch the helper its handshake identified.
    let launches = fs::read_to_string(t.path("rsh.log")).unwrap()[log_before..].to_owned();
    assert_eq!(launches.matches("uname").count(), 1, "{launches}");
    assert!(
        launches.contains(&format!("target={}\n", helper_target())),
        "{launches}"
    );
    assert_eq!(read(&t.path("curl.log")), b"fetch\nfetch\n");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!(
            "helper: {} (managed; already installed)",
            binary_identity("--build-identity")
        )),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let probes = fs::read_to_string(t.path("rsh.log"))
        .unwrap()
        .matches("syq-helper-target:")
        .count();
    assert_eq!(probes, 1, "cache hit should not probe the platform again");

    // The command's receipt does not suppress recovery of a missing helper.
    let receipt = installed.with_file_name(".syq-install.json");
    let saved_receipt = read(&receipt);
    fs::remove_file(&installed).unwrap();
    fs::remove_file(stored_remote_helper(&t)).unwrap();
    write(&t.path("src"), b"third");
    let out = remote_syq(&t, &rsh, &["-avv", &t.s("src"), &remote]);
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"third");
    assert_eq!(
        read(&stored_remote_helper(&t)),
        read(Path::new(env!("CARGO_BIN_EXE_syq")))
    );
    assert!(
        !installed.exists(),
        "preserve a deliberately removed command"
    );
    assert_eq!(read(&receipt), saved_receipt);
}

#[test]
fn remote_helper_optional_command_install_failure_does_not_fail_copy() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    write(&t.path("remote-home/.local/bin"), b"not a directory");
    write(&t.path("src"), b"copy succeeds");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"copy succeeds");
    assert!(String::from_utf8_lossy(&out.stderr).contains("could not install ~/.local/bin/syq"));
}

/// Keeping a downloaded helper in the local binary store only saves later
/// downloads. When the store cannot be written, the upload still happens from
/// a download verified in memory.
#[test]
fn helper_upload_works_without_a_writable_local_store_or_config() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    executable(&t.path("remote-bin/curl"), b"#!/bin/sh\nexit 22\n");
    for directory in ["home", "cache", "config"] {
        fs::create_dir_all(t.path(directory)).unwrap();
        fs::set_permissions(t.path(directory), fs::Permissions::from_mode(0o555)).unwrap();
    }

    write(&t.path("src"), b"unstored helper");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", "-q", &t.s("src"), &remote]);
    for directory in ["home", "cache", "config"] {
        fs::set_permissions(t.path(directory), fs::Permissions::from_mode(0o755)).unwrap();
    }

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"unstored helper");
    assert_eq!(
        read(&stored_remote_helper(&t)),
        read(Path::new(env!("CARGO_BIN_EXE_syq")))
    );
    assert!(!stored_local_helper(&t).exists());
    assert_eq!(fs::read_dir(t.path("config")).unwrap().count(), 0);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot store the downloaded remote helper"),
        "{stderr}"
    );
}

/// A helper downloaded for uploading is not stored under a home directory
/// that belongs to another user, as root running with that user's HOME would
/// have it; the upload goes ahead from the download verified in memory.
#[test]
fn helper_upload_does_not_store_under_another_users_home() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    executable(&t.path("remote-bin/curl"), b"#!/bin/sh\nexit 22\n");
    write(&t.path("src"), b"not stored");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq_command(&t, &rsh, &["-q", &t.s("src"), &remote])
        .env("SYQ_TEST_OWN_UID", "4294967294")
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"not stored");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "cannot store the downloaded remote helper (HOME ({}) belongs to ",
            t.path("home").display()
        )),
        "{stderr}"
    );
    assert!(!t.path("home/.local").exists());
}

#[test]
fn corrupted_local_stored_helper_is_discarded_and_refetched() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    executable(
        &t.path("remote-bin/curl"),
        br#"#!/bin/sh
exit 22
"#,
    );
    let mut corrupt = read(Path::new(env!("CARGO_BIN_EXE_syq")));
    let middle = corrupt.len() / 2;
    corrupt[middle] ^= 1;
    fs::create_dir_all(stored_local_helper(&t).parent().unwrap()).unwrap();
    write(&stored_local_helper(&t), &corrupt);

    write(&t.path("src"), b"local store repair");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", "-q", &t.s("src"), &remote]);

    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"local store repair");
    assert_eq!(
        read(&stored_local_helper(&t)),
        read(Path::new(env!("CARGO_BIN_EXE_syq")))
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("stored remote helper failed integrity verification"),
        "{stderr}"
    );
    assert!(stderr.contains("discarding it"), "{stderr}");
}

#[test]
fn development_build_uploads_itself_and_reuses_cached_helper() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    executable(
        &t.path("remote-bin/curl"),
        b"#!/bin/sh\necho unexpected-download >> \"$FAKE_CURL_LOG\"\nexit 1\n",
    );
    write(&t.path("src"), b"offline source build");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"offline source build");
    assert_eq!(
        read(&stored_remote_helper(&t)),
        read(Path::new(env!("CARGO_BIN_EXE_syq")))
    );
    assert!(!t.path("remote-home/.local/bin/syq").exists());
    assert!(!t.path("curl.log").exists());
    assert!(!stored_local_helper(&t).exists());

    write(&t.path("rsh.log"), b"");
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);
    assert_output_ok(&out);
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(
        !log.contains("syq-helper-target:"),
        "cache hit probed: {log}"
    );
    assert!(!log.contains(".upload"), "cache hit uploaded: {log}");
}

#[test]
fn source_build_can_download_helpers_without_installing_a_command() {
    for upload in [false, true] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        setup_release_bootstrap(&t);
        if upload {
            executable(&t.path("remote-bin/curl"), b"#!/bin/sh\nexit 22\n");
        }
        write(&t.path("src"), b"source client with release helpers");
        let remote = format!("fake:{}", t.s("dst"));
        let out = remote_syq_command(&t, &rsh, &["-a", &t.s("src"), &remote])
            .env("SYQ_TEST_RELEASE_BUILD", "0")
            .env("SYQ_TEST_RELEASE_HELPERS", "1")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), read(&t.path("src")));
        assert!(stored_remote_helper(&t).exists());
        assert!(!t.path("remote-home/.local/bin/syq").exists());
        if upload {
            // Falling back must download a verified release locally, not send
            // the source executable merely because it is the same platform.
            assert!(stored_local_helper(&t).exists());
        } else {
            assert!(!read(&t.path("curl.log")).is_empty());
        }
    }
}

#[test]
fn development_build_attempts_upload_for_an_unlisted_platform() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    executable(
        &t.path("remote-bin/uname"),
        b"#!/bin/sh\ncase \"$1\" in -s) echo Linux;; -m) echo riscv64;; -sm) echo Linux riscv64;; esac\n",
    );
    write(&t.path("src"), b"custom target");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), read(&t.path("src")));
    assert!(!t.path("remote-home/.local/bin/syq").exists());
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);
    assert_output_ok(&out);
}

#[test]
fn development_build_rejects_cross_platform_upload() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    let other_os = if cfg!(target_os = "linux") {
        "Darwin"
    } else {
        "Linux"
    };
    executable(
        &t.path("remote-bin/uname"),
        format!("#!/bin/sh\ncase \"$1\" in -s) echo {other_os};; -m) echo x86_64;; -sm) echo {other_os} x86_64;; esac\n")
            .as_bytes(),
    );
    write(&t.path("src"), b"must not copy");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot automatically install a source-built helper"),
        "{stderr}"
    );
    assert!(stderr.contains("--syq-path"), "{stderr}");
    assert!(!t.path("dst").exists());
    assert!(!t.path("remote-home/.local/lib/syq").exists());
}

#[test]
fn development_build_does_not_install_an_unrunnable_upload() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    // Model an unlisted host on which the uploaded binary cannot execute.
    executable(
        &t.path("remote-bin/uname"),
        b"#!/bin/sh\ncase \"$1\" in -s) echo Linux;; -m) echo riscv64;; -sm) echo Linux riscv64;; esac\n",
    );
    executable(&t.path("remote-bin/chmod"), b"#!/bin/sh\nexit 0\n");
    write(&t.path("src"), b"must not copy");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("uploaded helper cannot run on this host"),
        "{stderr}"
    );
    assert!(stderr.contains("Linux riscv64"), "{stderr}");
    assert!(!t.path("dst").exists());
    let helper = stored_remote_helper(&t)
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("self/syq");
    assert!(!helper.exists());
    assert_eq!(fs::read_dir(helper.parent().unwrap()).unwrap().count(), 0);
}

#[test]
fn no_bootstrap_uses_remote_path_without_managed_store() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    t.expose_remote_syq();

    write(&t.path("src"), b"preinstalled");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq(
        &t,
        &rsh,
        &["-a", "--syq-no-bootstrap", &t.s("src"), &remote],
    );
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"preinstalled");
    assert!(!t.path("remote-home/.local/lib/syq").exists());
}

/// Helpers are installed in the binary store on both machines; nothing is
/// written to the cache where earlier releases kept them.
#[test]
fn helpers_are_stored_outside_the_cache() {
    for case in ["download", "upload", "development"] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        if case != "development" {
            setup_release_bootstrap(&t);
        }
        if case == "upload" {
            executable(&t.path("remote-bin/curl"), b"#!/bin/sh\nexit 22\n");
        }
        fs::create_dir_all(t.path("home")).unwrap();
        write(&t.path("src"), b"stored helper");
        let remote = format!("fake:{}", t.s("dst"));
        // Without XDG_CACHE_HOME, the cache would be in the home directory.
        let out = remote_syq_command(&t, &rsh, &["-a", "-q", &t.s("src"), &remote])
            .env("HOME", t.path("home"))
            .env_remove("XDG_CACHE_HOME")
            .run()
            .unwrap();
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), b"stored helper", "{case}");
        assert_eq!(
            read(&stored_remote_helper(&t)),
            read(Path::new(env!("CARGO_BIN_EXE_syq"))),
            "{case}"
        );
        assert_eq!(stored_local_helper(&t).exists(), case == "upload", "{case}");
        for home in ["home", "remote-home"] {
            assert!(
                !t.path(&format!("{home}/.cache/syq/helpers")).exists(),
                "{case}: {home}"
            );
        }
    }
}

/// Before the binary store, helpers lived in the server's cache, for example
/// `~/.cache/syq/helpers/v0.7.1-release/linux-x86_64/syq` for 0.7.1. A server
/// that has only such a helper, even one for this very build, gets the helper
/// installed again in the store, and the old file is left alone.
#[test]
fn helper_in_the_old_cache_layout_is_installed_again_in_the_store() {
    for case in ["download", "upload", "development"] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        if case != "development" {
            setup_release_bootstrap(&t);
        }
        if case == "upload" {
            executable(&t.path("remote-bin/curl"), b"#!/bin/sh\nexit 22\n");
        }
        let old = t.path(&format!(
            "remote-home/.cache/syq/helpers/{}-release/{}/syq",
            binary_identity("--build-identity"),
            helper_target()
        ));
        fs::create_dir_all(old.parent().unwrap()).unwrap();
        fs::copy(env!("CARGO_BIN_EXE_syq"), &old).unwrap();
        let before = read(&old);
        write(&t.path("src"), b"reinstalled helper");
        let remote = format!("fake:{}", t.s("dst"));
        let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), b"reinstalled helper", "{case}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("installing"), "{case}: {stderr}");
        assert!(
            fs::read_to_string(t.path("rsh.log"))
                .unwrap()
                .contains("syq-helper-target:"),
            "{case}"
        );
        assert_eq!(
            read(&stored_remote_helper(&t)),
            read(Path::new(env!("CARGO_BIN_EXE_syq"))),
            "{case}"
        );
        assert_eq!(read(&old), before, "{case}");
    }
}

#[cfg(debug_assertions)]
#[test]
fn sparse_updates_recover_batched_reads_and_writes_without_losing_unchanged_bytes() {
    for (pull, drop_request) in [(false, "write"), (true, "read")] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        t.expose_remote_syq();
        let original = vec![17; 2 * 1024 * 1024];
        let mut edited = original.clone();
        for offset in (0..edited.len()).step_by(256 * 1024) {
            edited[offset..offset + 4096].fill(91);
        }
        write(&t.path("src"), &edited);
        write(&t.path("dst"), &original);
        let marker = t.path("drop-once");
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command.args(["cp", "--if-exists=update", "--compare=hash", "--stats", "--no-progress", "--rsh", rsh.to_str().unwrap(), "--syq-path", env!("CARGO_BIN_EXE_syq"), "--no-tcp", "--performance-tuning=comparison-block-size=64K,request-size=4M,copy-path=ranges,workers=1"]);
        if pull {
            command.args(["--from", "fake"]);
        }
        command.arg(t.path("src"));
        if !pull {
            command.args(["--to", "fake"]);
        }
        let output = command
            .args(["--as", &t.s("dst")])
            .env("FAKE_REMOTE_HOME", t.path("remote-home"))
            .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
            .env("XDG_CONFIG_HOME", t.path("config"))
            .env("XDG_CACHE_HOME", t.path("cache"))
            .env("SYQ_TEST_DROP_AFTER_REQUEST", drop_request)
            .env("SYQ_TEST_DROP_MARKER", &marker)
            .run()
            .unwrap();
        assert_output_ok(&output);
        assert!(marker.exists());
        assert_eq!(read(&t.path("dst")), edited);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("connection dropped; reopening"),
            "{output:?}"
        );
    }
}

#[test]
fn copy_paths_copy_and_update_with_both_interfaces() {
    for interface in ["cp", "rsync"] {
        for engine in ["auto", "ranges"] {
            let t = Tmp::new();
            for (name, size) in [("empty", 0), ("small", 4194), ("nested/large", 2 << 20)] {
                write(&t.path(&format!("source/{name}")), &prng(size, 350));
            }
            let copy = || {
                let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
                command.args([
                    interface,
                    "--no-progress",
                    "--stats",
                    "--performance-tuning",
                    "workers=2",
                    &format!("--performance-tuning=copy-path={engine}"),
                ]);
                if interface == "cp" {
                    command.args([
                        "--compare=hash",
                        "--if-exists=update",
                        "--copy-metadata=permissions,mtime",
                    ]);
                    command.args(["--srcs-in", &t.s("source"), "--into", &t.s("destination")]);
                } else {
                    command.args(["-a", "--checksum", &t.s("source/"), &t.s("destination")]);
                }
                let out = command.run().unwrap();
                assert_output_ok(&out);
                assert_same_tree(&t.path("source"), &t.path("destination"));
            };
            copy(); // Fresh files, including batch-eligible and range work.
            copy(); // Existing matching files.
            write(&t.path("source/small"), &prng(4194, 351));
            write(&t.path("source/nested/large"), &prng(2 << 20, 351));
            copy(); // Same-size changed destinations require fresh metadata.
        }
    }
}

#[test]
fn updates_changed_file_and_skips_symlink_only_when_same() {
    let t = Tmp::new();
    write(&t.path("src/f.txt"), b"v1");
    std::os::unix::fs::symlink("f.txt", t.path("src/l")).unwrap();
    run_ok(&["-a", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(read(&t.path("dst/f.txt")), b"v1");
    write(&t.path("src/f.txt"), b"v2 longer");
    set_mtime(&t.path("src/f.txt"), 1_700_000_000);
    fs::remove_file(t.path("src/l")).unwrap();
    std::os::unix::fs::symlink("other", t.path("src/l")).unwrap();
    let out = run_ok(&["-av", &t.s("src/"), &t.s("dst/")]);
    assert_eq!(transferred(&out), 1);
    assert_eq!(read(&t.path("dst/f.txt")), b"v2 longer");
    assert_eq!(
        fs::read_link(t.path("dst/l")).unwrap(),
        PathBuf::from("other")
    );
    assert_same_tree(&t.path("src"), &t.path("dst"));
}

#[test]
fn update_skips_files_newer_on_the_destination() {
    let t = Tmp::new();
    write(&t.path("src/newer"), b"src-new");
    write(&t.path("src/older"), b"src-old");
    write(&t.path("dst/newer"), b"dst-old");
    write(&t.path("dst/older"), b"dst-new");
    set_mtime(&t.path("src/newer"), 2000);
    set_mtime(&t.path("dst/newer"), 1000);
    set_mtime(&t.path("src/older"), 1000);
    set_mtime(&t.path("dst/older"), 2000);
    let so = run_ok(&["-a", "-u", &t.s("src/"), &t.s("dst")]);
    assert_eq!(transferred(&so), 1);
    assert_eq!(read(&t.path("dst/newer")), b"src-new");
    assert_eq!(read(&t.path("dst/older")), b"dst-new");
    // Without -u the older destination file is replaced too.
    run_ok(&["-a", &t.s("src/"), &t.s("dst")]);
    assert_eq!(read(&t.path("dst/older")), b"src-old");
}

#[test]
fn existing_updates_through_a_destination_root_symlink_to_a_dir() {
    // A destination that is a symlink to a directory *is* that directory (as
    // for rsync), so --existing updates the file there and leaves the link.
    let t = Tmp::new();
    write(&t.path("src/f"), b"new");
    write(&t.path("src/missing"), b"m");
    write(&t.path("elsewhere/f"), b"old");
    set_mtime(&t.path("src/f"), 2000);
    set_mtime(&t.path("elsewhere/f"), 1000);
    std::os::unix::fs::symlink(t.path("elsewhere"), t.path("dst")).unwrap();
    let so = run_ok(&["-a", "--existing", &t.s("src/"), &t.s("dst")]);
    assert_eq!(read(&t.path("elsewhere/f")), b"new", "{so}");
    assert!(!t.path("elsewhere/missing").exists());
    assert!(t.path("dst").symlink_metadata().unwrap().is_symlink());
}

#[test]
fn persist_connect_prepares_helper_without_selecting_copy_data() {
    let t = Tmp::new();
    fs::create_dir(t.runtime()).unwrap();
    let ssh = fake_ssh(&t);
    let rejected = persistence_command(&t, &["connect", "@laptop"])
        .run()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(!t.path("config/syq/persistence.json").exists());
    assert_output_ok(&persistence_command(&t, &["receive", "off"]).run().unwrap());
    let mut connect = persistence_command(
        &t,
        &[
            "connect",
            "alice@backup.example:2222",
            "--syq-path",
            env!("CARGO_BIN_EXE_syq"),
        ],
    );
    connect
        .env("FAKE_REMOTE_HOME", t.path("remote-home"))
        .env("FAKE_REMOTE_BIN", t.path("remote-bin"))
        .env("FAKE_RSH_LOG", t.path("rsh.log"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", ssh.parent().unwrap().display()),
        );
    let output = connect.run().unwrap();
    assert_output_ok(&output);
    assert!(String::from_utf8_lossy(&output.stdout).contains("ready; receiving is disabled"));
    let log = fs::read_to_string(t.path("rsh.log")).unwrap();
    assert!(log.contains("ControlPersist=yes"), "{log}");
    assert!(log.contains("ServerAliveInterval=15"), "{log}");
    assert!(log.contains("ServerAliveCountMax=3"), "{log}");
    assert!(log.contains("--server"), "{log}");
    assert_persistent_masters_forward_nothing(&log);
    let status = persistence_command(&t, &["status", "--json"])
        .run()
        .unwrap();
    assert_output_ok(&status);
    let state: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(state["enabled"], true);
    assert_eq!(state["connections"].as_array().unwrap().len(), 1);
    assert_eq!(
        state["connections"][0]["endpoint"],
        "alice@backup.example:2222"
    );
    assert_eq!(state["connections"][0]["receiving_enabled"], false);
    assert!(!t.path("remote-home/.syq-destinations-v3").exists());
    assert_output_ok(&persistence_command(&t, &["off"]).run().unwrap());
    assert!(!Path::new(state["scope"].as_str().unwrap()).exists());
}

#[test]
fn transfer_timing_separates_connection_setup_and_helper_installation() {
    for engine in [false, true] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        setup_release_bootstrap(&t);
        let script = fs::read_to_string(&rsh).unwrap().replace(
            "exec /bin/sh -c \"$1\"",
            r#"case "$1" in
    *--install-remote-command*) sleep 2 ;;
    *) if [ ! -f "$FAKE_REMOTE_HOME/connected" ]; then
           touch "$FAKE_REMOTE_HOME/connected"
           sleep 1
       fi ;;
esac
exec /bin/sh -c "$1""#,
        );
        executable(&rsh, script.as_bytes());
        write(&t.path("src"), &[42; 4096]);
        // Reuse bootstrap fixture environment for both native copy engines.
        let fixture = remote_syq_command(&t, &rsh, &[]);
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        for (key, value) in fixture.get_envs() {
            if let Some(value) = value {
                command.env(key, value);
            } else {
                command.env_remove(key);
            }
        }
        command.args(["cp", "--rsh"]).arg(&rsh).args([
            "--no-tcp",
            "--src",
            &t.s("src"),
            "--to",
            "fake",
            "--as",
            &t.s("dst"),
            "--performance-tuning",
            "workers=1",
            "--stats",
            "--progress",
            "--results",
            &t.s("result.ndjson"),
        ]);
        if engine {
            command.args(["--performance-tuning", "copy-path=ranges"]);
        }
        let output = command.run().unwrap();
        assert_output_ok(&output);
        assert_eq!(read(&t.path("dst")), read(&t.path("src")));
        let records: Vec<serde_json::Value> = fs::read_to_string(t.path("result.ndjson"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let terminal = records.last().unwrap();
        let elapsed = terminal["timings"]["total_ms"].as_u64().unwrap();
        let setup = terminal["timings"]["setup_ms"].as_u64().unwrap();
        let transfer = terminal["timings"]["transfer_ms"].as_u64().unwrap();
        assert!(
            setup >= 900,
            "initial connection excluded from setup: {terminal}"
        );
        assert!(
            elapsed >= setup + 1900 && transfer < elapsed - 1900,
            "installation counted: {terminal}"
        );
        assert!(
            terminal["timings"]["helper_install_ms"].as_u64().unwrap() >= 1900,
            "{terminal}"
        );
        let final_progress = records
            .iter()
            .rev()
            .find(|r| r["type"] == "progress")
            .unwrap();
        assert_eq!(
            final_progress["timings"]["transfer_ms"],
            terminal["timings"]["transfer_ms"]
        );
        assert_eq!(
            final_progress["timings"]["setup_ms"],
            terminal["timings"]["setup_ms"]
        );
        assert_eq!(final_progress["timings"], terminal["timings"]);
        let stdout = String::from_utf8_lossy(&output.stdout);
        // The timing line shows setup until file work began: the initial
        // connection, without installation or anything after it.
        let shown = stdout
            .split_once("timing: setup ")
            .and_then(|(_, rest)| rest.split_once('s'))
            .and_then(|(seconds, _)| seconds.parse::<f64>().ok())
            .unwrap_or_else(|| panic!("no timing line: {stdout}"));
        assert!(
            shown >= 0.9 && shown <= setup as f64 / 1000.0,
            "{stdout}{terminal}"
        );
        // The summary and progress display both round to the nearest second.
        let seconds = (transfer + 500) / 1000;
        let duration = format!("{}:{:02}", seconds / 60, seconds % 60);
        assert!(stdout.contains(&format!(", {duration} at ")), "{stdout}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(&format!("elapsed {duration}")), "{stderr}");
    }
}

/// Put a `zstd` on the fake remote's `PATH` when the fixture's own does not
/// reach this host's, and say whether there is one.
fn remote_zstd(t: &Tmp) -> bool {
    if ["/usr/bin/zstd", "/bin/zstd"]
        .iter()
        .any(|path| Path::new(path).exists())
    {
        return true;
    }
    let Some(found) = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|directory| directory.join("zstd"))
            .find(|candidate| candidate.is_file())
    }) else {
        eprintln!("skipping: this host has no zstd for the remote to decompress with");
        return false;
    };
    std::os::unix::fs::symlink(found, t.path("remote-bin/zstd")).unwrap();
    true
}

/// A server that has `zstd` downloads the release's zstd archive, and the
/// client verifies it against the signed zstd listing the server relays.
#[test]
fn remote_download_prefers_the_zstd_archive_when_the_server_has_zstd() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    if !remote_zstd(&t) {
        return;
    }
    write(&t.path("src"), b"zstd helper");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq_command(&t, &rsh, &["-a", &t.s("src"), &remote])
        .env(
            "FAKE_REMOTE_RELEASE_ZSTD_MANIFEST",
            t.path("release-zstd-manifest.json"),
        )
        .env("FAKE_REMOTE_RELEASE_ZSTD_ARCHIVE", t.path("release.zst"))
        // A gzip download would fail.
        .env("FAKE_REMOTE_RELEASE_ARCHIVE", t.path("missing.gz"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"zstd helper");
    assert_eq!(
        read(&stored_remote_helper(&t)),
        read(Path::new(env!("CARGO_BIN_EXE_syq")))
    );
    // The manifest, the zstd listing, and the zstd archive.
    assert_eq!(read(&t.path("curl.log")), b"fetch\nfetch\nfetch\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("uploading"), "{stderr}");
    assert!(!stored_local_helper(&t).exists(), "{stderr}");
}

/// The digest of a zstd download is checked against the signed zstd listing,
/// not the gzip archive's, and a mismatch is discarded for an upload.
#[test]
fn remote_zstd_download_that_fails_verification_is_replaced_by_an_upload() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    if !remote_zstd(&t) {
        return;
    }
    // Valid zstd data, but not the archive the listing signs.
    let substituted = zstd::bulk::compress(&read(Path::new(env!("CARGO_BIN_EXE_syq"))), 2).unwrap();
    write(&t.path("substituted.zst"), &substituted);
    write(&t.path("src"), b"verified upload");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq_command(&t, &rsh, &["-a", &t.s("src"), &remote])
        .env(
            "FAKE_REMOTE_RELEASE_ZSTD_MANIFEST",
            t.path("release-zstd-manifest.json"),
        )
        .env(
            "FAKE_REMOTE_RELEASE_ZSTD_ARCHIVE",
            t.path("substituted.zst"),
        )
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"verified upload");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "remote helper download failed integrity verification (expected SHA-256 {}, got {})",
            sha256_hex(&read(&t.path("release.zst"))),
            sha256_hex(&substituted)
        )),
        "{stderr}"
    );
    assert!(stderr.contains("uploading the verified helper"), "{stderr}");
    assert_eq!(
        read(&stored_remote_helper(&t)),
        read(Path::new(env!("CARGO_BIN_EXE_syq")))
    );
}

/// A signed zstd listing can name an archive whose own digest checks out but
/// which unpacks to another executable than the signed helper. The server
/// checks the unpacked helper against the main manifest and never runs it,
/// and the client uploads the verified helper instead.
#[test]
fn remote_zstd_archive_of_another_executable_is_never_run() {
    let t = Tmp::new();
    let rsh = fake_rsh(&t);
    setup_release_bootstrap(&t);
    if !remote_zstd(&t) {
        return;
    }
    let fixture = release_bootstrap_fixture();
    // Of the signed helper's size, so only its digest tells them apart.
    let size = read(Path::new(env!("CARGO_BIN_EXE_syq"))).len();
    let mut other = format!("#!/bin/sh\n: > '{}'\nexit 0\n", t.s("ran")).into_bytes();
    other.resize(size, b'#');
    let archive = zstd::bulk::compress(&other, 1).unwrap();
    write(&t.path("other.zst"), &archive);
    write(
        &t.path("other-zstd-manifest.json"),
        &signed_zstd_listing(fixture.asset, &archive),
    );
    write(&t.path("src"), b"verified upload");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq_command(&t, &rsh, &["-a", &t.s("src"), &remote])
        .env(
            "FAKE_REMOTE_RELEASE_ZSTD_MANIFEST",
            t.path("other-zstd-manifest.json"),
        )
        .env("FAKE_REMOTE_RELEASE_ZSTD_ARCHIVE", t.path("other.zst"))
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"verified upload");
    assert!(!t.path("ran").exists(), "the unsigned executable ran");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("warning")
            && stderr.contains("unpacked remote helper failed SHA-256 verification")
            && stderr.contains("uploading the verified helper"),
        "{stderr}"
    );
    assert_eq!(
        read(&stored_remote_helper(&t)),
        read(Path::new(env!("CARGO_BIN_EXE_syq")))
    );
}

/// Copy to `t` with a bad zstd archive that both the server and the client's
/// own download see, under `listing` (the fixture's when `None`), and check
/// that the upload falls back to the gzip archive.
fn assert_bad_zstd_archive_is_replaced_by_gzip(
    t: &Tmp,
    archive: &[u8],
    listing: Option<Vec<u8>>,
    expected: &str,
) {
    let rsh = fake_rsh(t);
    let asset = release_bootstrap_fixture().asset;
    write(&t.path(&format!("{asset}.zst")), archive);
    if let Some(listing) = listing {
        write(&t.path("syq-release-zstd.json"), &listing);
        write(&t.path("release-zstd-manifest.json"), &listing);
    }
    write(&t.path("src"), b"verified upload");
    let remote = format!("fake:{}", t.s("dst"));
    let out = remote_syq_command(t, &rsh, &["-a", &t.s("src"), &remote])
        .env(
            "FAKE_REMOTE_RELEASE_ZSTD_MANIFEST",
            t.path("release-zstd-manifest.json"),
        )
        .env(
            "FAKE_REMOTE_RELEASE_ZSTD_ARCHIVE",
            t.path(&format!("{asset}.zst")),
        )
        .run()
        .unwrap();
    assert_output_ok(&out);
    assert_eq!(read(&t.path("dst")), b"verified upload");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(expected) && stderr.contains("uploading the verified helper"),
        "{stderr}"
    );
    for helper in [stored_remote_helper(t), stored_local_helper(t)] {
        assert_eq!(read(&helper), read(Path::new(env!("CARGO_BIN_EXE_syq"))));
    }
}

/// A zstd archive with another digest than its signed listing gives is not
/// downloaded again for the upload, which uses gzip.
#[test]
fn remote_zstd_archive_with_another_digest_is_uploaded_from_gzip() {
    let t = Tmp::new();
    setup_release_bootstrap(&t);
    if !remote_zstd(&t) {
        return;
    }
    let substituted = zstd::bulk::compress(&read(Path::new(env!("CARGO_BIN_EXE_syq"))), 2).unwrap();
    assert_bad_zstd_archive_is_replaced_by_gzip(
        &t,
        &substituted,
        None,
        "remote helper download failed integrity verification",
    );
}

/// A zstd archive that matches its signed listing but does not unpack is not
/// downloaded again for the upload, which uses gzip.
#[test]
fn remote_zstd_archive_that_does_not_unpack_is_uploaded_from_gzip() {
    let t = Tmp::new();
    setup_release_bootstrap(&t);
    if !remote_zstd(&t) {
        return;
    }
    let fixture = release_bootstrap_fixture();
    let truncated = &fixture.zstd_archive[..fixture.zstd_archive.len() / 2];
    assert_bad_zstd_archive_is_replaced_by_gzip(
        &t,
        truncated,
        Some(signed_zstd_listing(fixture.asset, truncated)),
        "remote helper decompression with zstd failed",
    );
}

/// The helper the client downloads for an upload comes from the zstd archive
/// of a release that lists one, and from gzip for a release from before.
#[test]
fn uploaded_helper_downloads_zstd_or_gzip_by_what_the_release_lists() {
    let asset = release_bootstrap_fixture().asset;
    for zstd in [true, false] {
        let t = Tmp::new();
        let rsh = fake_rsh(&t);
        setup_release_bootstrap(&t);
        executable(&t.path("remote-bin/curl"), b"#!/bin/sh\nexit 22\n");
        // Remove the archive that should not be used, and with gzip, the
        // zstd listing, as for a release from before zstd archives.
        if zstd {
            fs::remove_file(t.path(&format!("{asset}.gz"))).unwrap();
        } else {
            fs::remove_file(t.path("syq-release-zstd.json")).unwrap();
            fs::remove_file(t.path(&format!("{asset}.zst"))).unwrap();
        }
        write(&t.path("src"), b"uploaded");
        let remote = format!("fake:{}", t.s("dst"));
        let out = remote_syq(&t, &rsh, &["-a", &t.s("src"), &remote]);
        assert_output_ok(&out);
        assert_eq!(read(&t.path("dst")), b"uploaded");
        for helper in [stored_remote_helper(&t), stored_local_helper(&t)] {
            assert_eq!(
                read(&helper),
                read(Path::new(env!("CARGO_BIN_EXE_syq"))),
                "zstd={zstd}"
            );
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("warning"), "zstd={zstd}: {stderr}");
    }
}
