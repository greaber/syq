use super::*;
use serde_json::Value;
use std::os::unix::fs::symlink;

fn run(t: &Tmp, args: &[&str], code: i32) -> Output {
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .current_dir(&t.0)
        .args(args)
        .run()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
    output
}

fn records(output: &Output) -> Vec<Value> {
    std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn diff_reports_sorted_changes_with_exact_names_and_both_sides() {
    let t = Tmp::new();
    write(&t.path("left/removed"), b"gone");
    write(&t.path("right/added"), b"new");
    write(&t.path("left/file"), b"old");
    write(&t.path("right/file"), b"longer");
    write(&t.path("left/type"), b"");
    fs::create_dir(t.path("right/type")).unwrap();
    symlink("one", t.path("left/link")).unwrap();
    symlink("two", t.path("right/link")).unwrap();
    let differences = records(&run(&t, &["diff", "--json", "left", "right"], 1));
    let names: Vec<_> = differences
        .iter()
        .map(|d| {
            (
                d["kind"].as_str().unwrap(),
                d["path"]["value"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        names,
        [
            ("added", "added"),
            ("modified", "file"),
            ("modified", "link"),
            ("removed", "removed"),
            ("type_changed", "type")
        ]
    );
    assert!(differences[0]["left"].is_null());
    assert_eq!(differences[1]["left"]["size"], 3);
    assert_eq!(differences[1]["right"]["size"], 6);
    assert_eq!(differences[2]["right"]["target"]["value"], "two");
    let empty = run(&t, &["diff", "--hash", "--json", "left", "left"], 0);
    assert!(empty.stdout.is_empty());
    let summary = run(&t, &["diff", "left", "right"], 1);
    assert!(summary.stdout.ends_with(b"5 differences\n"));
}

#[test]
fn diff_quick_check_hash_and_permissions_are_independent() {
    let t = Tmp::new();
    write(&t.path("a"), b"123");
    write(&t.path("b"), b"124");
    let time = fs::metadata(t.path("a")).unwrap().modified().unwrap();
    File::open(t.path("b")).unwrap().set_modified(time).unwrap();
    fs::set_permissions(t.path("a"), fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(t.path("b"), fs::Permissions::from_mode(0o600)).unwrap();
    run(&t, &["diff", "a", "b"], 0);
    let modes = records(&run(&t, &["diff", "--metadata", "--json", "a", "b"], 1));
    assert_eq!(modes[0]["kind"], "metadata_changed");
    let output = records(&run(&t, &["diff", "--hash", "--json", "a", "b"], 1));
    assert_eq!(output[0]["display"], ".");
    assert_eq!(
        output[0]["left"]["hash"],
        blake3::hash(b"123").to_hex().as_str()
    );
    let output = records(&run(
        &t,
        &[
            "diff",
            "--hash",
            "--hash-algo",
            "sha256",
            "--json",
            "a",
            "b",
        ],
        1,
    ));
    assert_eq!(output[0]["left"]["hash"], sha256_hex(b"123"));
    // Same content with different mtimes passes content comparison.
    fs::write(t.path("b"), b"123").unwrap();
    File::open(t.path("b"))
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH)
        .unwrap();
    run(&t, &["diff", "a", "b"], 1);
    run(&t, &["diff", "--hash", "a", "b"], 0);
}

#[test]
fn diff_distinguishes_errors_from_differences() {
    let t = Tmp::new();
    for operand in ["missing", "user@host:path", "s3://bucket/key"] {
        let out = run(&t, &["diff", "--json", ".", operand], 2);
        let errors = records(&out);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["kind"], "error");
        assert_eq!(errors[0]["side"], "right");
        if operand != "missing" {
            assert!(errors[0]["message"]
                .as_str()
                .unwrap()
                .contains("local paths"));
        }
    }
    run(&t, &["diff", "--hash-algo", "md5", ".", "."], 2);
    run(&t, &["verify", "--write", "--allow-extra", "m", "."], 2);
}

#[test]
fn verify_readonly_tree_and_deterministic_manifest() {
    let t = Tmp::new();
    write(&t.path("tree/z"), b"abc");
    fs::create_dir(t.path("tree/a")).unwrap();
    symlink("../missing", t.path("tree/a/link")).unwrap();
    fs::set_permissions(t.path("tree/z"), fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(t.path("tree"), fs::Permissions::from_mode(0o555)).unwrap();
    for name in ["one", "two"] {
        run(
            &t,
            &["verify", "--write", "--hash-algo", "sha256", name, "tree"],
            0,
        );
        run(&t, &["verify", name, "tree"], 0);
    }
    let before = fs::read(t.path("one")).unwrap();
    assert_eq!(before, fs::read(t.path("two")).unwrap());
    let rows: Vec<Value> = std::str::from_utf8(&before)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        rows[0],
        serde_json::json!({"version":1,"hash_algorithm":"sha256"})
    );
    assert_eq!(rows[1]["kind"], "dir");
    assert_eq!(rows[3]["target"]["value"], "../missing");
    assert_eq!(rows[4]["hash"], sha256_hex(b"abc"));
    run(&t, &["verify", "--write", "one", "tree"], 2);
    assert_eq!(before, fs::read(t.path("one")).unwrap());
    run(&t, &["verify", "--write", "tree/manifest", "tree"], 2);
    assert!(!t.path("tree/manifest").exists());
    run(&t, &["diff", "--metadata", "--hash", "tree", "tree"], 0);
}

#[test]
fn verify_detects_drift_and_prunes_allowed_extra_directories() {
    let t = Tmp::new();
    for name in ["bytes", "missing", "mode", "size"] {
        write(&t.path(&format!("tree/{name}")), b"a");
    }
    symlink("absent", t.path("tree/link")).unwrap();
    run(&t, &["verify", "--write", "m", "tree"], 0);
    write(&t.path("tree/extra/child"), b"");
    fs::set_permissions(t.path("tree/extra"), fs::Permissions::from_mode(0o000)).unwrap();
    run(&t, &["verify", "m", "tree"], 1);
    run(&t, &["verify", "--allow-extra", "m", "tree"], 0);
    fs::remove_file(t.path("tree/missing")).unwrap();
    fs::write(t.path("tree/bytes"), b"z").unwrap();
    fs::write(t.path("tree/size"), b"longer").unwrap();
    fs::set_permissions(t.path("tree/mode"), fs::Permissions::from_mode(0o400)).unwrap();
    fs::remove_file(t.path("tree/link")).unwrap();
    symlink("other", t.path("tree/link")).unwrap();
    let out = run(&t, &["verify", "--allow-extra", "m", "tree"], 1);
    let report = String::from_utf8(out.stdout).unwrap();
    for (kind, name) in [
        ("modified", "bytes"),
        ("modified", "size"),
        ("removed", "missing"),
        ("modified", "link"),
        ("metadata_changed", "mode"),
    ] {
        assert!(report.contains(&format!("{kind:16} {name}\n")), "{report}");
    }
    run(&t, &["verify", "m", "missing-root"], 1);
}

#[test]
fn verify_checks_symlinks_as_entries() {
    let t = Tmp::new();
    write(&t.path("tree/dir/child"), b"original");
    run(&t, &["verify", "--write", "m", "tree"], 0);
    fs::rename(t.path("tree/dir"), t.path("outside")).unwrap();
    symlink("../outside", t.path("tree/dir")).unwrap();
    let report =
        String::from_utf8(run(&t, &["verify", "--allow-extra", "m", "tree"], 1).stdout).unwrap();
    assert!(report.contains("type_changed     dir\n"), "{report}");
    assert!(report.contains("removed          dir/child\n"), "{report}");
    symlink("tree", t.path("alias")).unwrap();
    run(&t, &["verify", "m", "alias"], 1);
    for args in [
        &["diff", "alias/dir", "tree/dir"][..],
        &["verify", "m", "alias/dir"],
    ] {
        let out = run(&t, args, 2);
        let message = stderr_of(&out);
        assert!(
            message.contains("symlink") && message.contains("alias"),
            "{message}"
        );
        assert!(!message.contains("--follow"), "{message}");
    }
    run(&t, &["verify", "--write", "link-manifest", "tree/dir"], 0);
    run(&t, &["verify", "link-manifest", "tree/dir"], 0);
}

#[test]
fn manifest_byte_names_and_symlink_targets_round_trip() {
    if !filesystem_accepts_non_utf8_names() {
        return;
    }
    let t = Tmp::new();
    fs::create_dir(t.path("tree")).unwrap();
    let name = std::ffi::OsString::from_vec(vec![0xff]);
    let target = std::ffi::OsString::from_vec(vec![0xfe]);
    symlink(&target, t.path("tree").join(&name)).unwrap();
    run(&t, &["verify", "--write", "m", "tree"], 0);
    run(&t, &["verify", "m", "tree"], 0);
    fs::create_dir(t.path("empty")).unwrap();
    let diff = records(&run(&t, &["diff", "--json", "empty", "tree"], 1));
    assert_eq!(
        diff[0]["path"],
        serde_json::json!({"encoding":"base64","value":"/w=="})
    );
    assert_eq!(
        diff[0]["right"]["target"],
        serde_json::json!({"encoding":"base64","value":"/g=="})
    );
    fs::remove_file(t.path("tree").join(&name)).unwrap();
    run(&t, &["verify", "m", "tree"], 1);
}

#[test]
fn signed_manifest_requires_the_selected_key_and_authenticates_the_exact_payload() {
    use ssh_key::{Algorithm, LineEnding, PrivateKey};
    let t = Tmp::new();
    write(&t.path("tree/file"), b"abc");
    let key = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
    key.write_openssh_file(&t.path("key"), LineEnding::LF)
        .unwrap();
    key.public_key()
        .write_openssh_file(&t.path("key.pub"))
        .unwrap();
    let public = key.public_key().to_openssh().unwrap();
    run(
        &t,
        &["verify", "--write", "--sign-key", "key", "m", "tree"],
        0,
    );
    for trusted in ["key.pub", public.as_str()] {
        assert!(
            run(&t, &["verify", "--verify-key", trusted, "m", "tree"], 0)
                .stderr
                .is_empty()
        );
    }
    let embedded = run(&t, &["verify", "m", "tree"], 0);
    assert!(stderr_of(&embedded).contains("embedded key only"));
    assert_eq!(stderr_of(&embedded).lines().count(), 1);
    let other = PrivateKey::random(&mut ssh_key::rand_core::OsRng, Algorithm::Ed25519).unwrap();
    run(
        &t,
        &[
            "verify",
            "--verify-key",
            &other.public_key().to_openssh().unwrap(),
            "m",
            "tree",
        ],
        2,
    );
    let bytes = fs::read(t.path("m")).unwrap();
    let start = bytes.iter().position(|&b| b == b'\n').unwrap() + 1;
    let payload = &bytes[start..];
    let record: Value = serde_json::from_slice(&bytes[..start]).unwrap();
    let pem = record["signature"].as_str().unwrap();
    let sig = ssh_key::SshSig::from_pem(pem).unwrap();
    key.public_key()
        .verify("syq-manifest-v1@greaber.github", payload, &sig)
        .unwrap();
    assert_eq!(sig.to_pem(LineEnding::LF).unwrap(), pem);
    let noncanonical = pem.replace('\n', "\r\n");
    let mut bad = serde_json::to_vec(&serde_json::json!({"signature":noncanonical})).unwrap();
    bad.push(b'\n');
    bad.extend_from_slice(payload);
    fs::write(t.path("noncanonical"), bad).unwrap();
    run(
        &t,
        &["verify", "--verify-key", "key.pub", "noncanonical", "tree"],
        2,
    );
    let mut tampered = bytes.clone();
    tampered.insert(start, b' ');
    fs::write(t.path("tampered"), &tampered).unwrap();
    run(
        &t,
        &["verify", "--verify-key", "key.pub", "tampered", "tree"],
        2,
    );
    fs::write(t.path("unsigned"), payload).unwrap();
    run(
        &t,
        &["verify", "--verify-key", "key.pub", "unsigned", "tree"],
        2,
    );
    run(&t, &["verify", "unsigned", "tree"], 0);
    let wrong = key
        .sign("another-namespace", ssh_key::HashAlg::Sha512, payload)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();
    let mut wrong_file = serde_json::to_vec(&serde_json::json!({"signature":wrong})).unwrap();
    wrong_file.push(b'\n');
    wrong_file.extend_from_slice(payload);
    fs::write(t.path("wrong-domain"), wrong_file).unwrap();
    run(
        &t,
        &["verify", "--verify-key", "key.pub", "wrong-domain", "tree"],
        2,
    );
}

#[test]
fn verify_rejects_unsafe_paths_even_when_extra_entries_are_allowed() {
    let t = Tmp::new();
    write(&t.path("tree/child"), b"x");
    run(&t, &["verify", "--write", "valid", "tree"], 0);
    let valid = fs::read_to_string(t.path("valid")).unwrap();
    for invalid in ["../escape", "/etc/passwd"] {
        let bad = valid.replace("\"value\":\"child\"", &format!("\"value\":\"{invalid}\""));
        assert_ne!(bad, valid);
        fs::write(t.path("bad"), bad).unwrap();
        run(&t, &["verify", "--allow-extra", "bad", "tree"], 2);
    }
}

#[test]
fn verify_ignores_recorded_symlink_mode() {
    let t = Tmp::new();
    symlink("target", t.path("link")).unwrap();
    run(&t, &["verify", "--write", "m", "link"], 0);
    let bytes = fs::read_to_string(t.path("m")).unwrap();
    let (header, row) = bytes.split_once('\n').unwrap();
    let mut row: Value = serde_json::from_str(row).unwrap();
    row["mode"] = (row["mode"].as_u64().unwrap() ^ 0o077).into();
    fs::write(t.path("m"), format!("{header}\n{row}\n")).unwrap();
    run(&t, &["verify", "m", "link"], 0);
}

#[test]
fn manifest_and_key_inputs_must_be_bounded_regular_files() {
    let t = Tmp::new();
    write(&t.path("file"), b"content");
    run(&t, &["verify", "--write", "m", "file"], 0);
    mkfifo(&t.path("fifo"));
    File::create(t.path("large"))
        .unwrap()
        .set_len(256 * 1024 * 1024 + 1)
        .unwrap();
    for (input, message) in [("fifo", "regular file"), ("large", "exceeds")] {
        for args in [
            &["verify", input, "file"][..],
            &["verify", "--verify-key", input, "m", "file"],
            &["verify", "--write", "--sign-key", input, "new", "file"],
        ] {
            let out = run(&t, args, 2);
            assert!(stderr_of(&out).contains(message), "{out:?}");
        }
    }
    OpenOptions::new()
        .write(true)
        .open(t.path("large"))
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    let out = run(&t, &["verify", "--verify-key", "large", "m", "file"], 2);
    assert!(stderr_of(&out).contains("exceeds"), "{out:?}");
    assert!(!t.path("new").exists());
}

#[test]
fn write_checks_the_destination_and_signer_before_scanning() {
    let t = Tmp::new();
    fs::create_dir(t.path("tree")).unwrap();
    // Encountering the FIFO during a record scan would give a different error.
    mkfifo(&t.path("tree/fifo"));
    write(&t.path("existing"), b"keep");
    write(&t.path("bad-key"), b"invalid key");
    fs::create_dir(t.path("tree/sub")).unwrap();
    symlink("tree/sub", t.path("alias")).unwrap();
    for (args, reason) in [
        (
            &["verify", "--write", "existing", "tree"][..],
            "already exists",
        ),
        (
            &["verify", "--write", "alias/m", "tree"],
            "outside the tree",
        ),
        (
            &["verify", "--write", "missing/m", "tree"],
            "manifest directory",
        ),
        (
            &["verify", "--write", "--sign-key", "bad-key", "new", "tree"],
            "signing key",
        ),
    ] {
        let out = run(&t, args, 2);
        let message = stderr_of(&out);
        assert!(
            message.contains(reason) && !message.contains("unsupported file type"),
            "{message}"
        );
    }
    assert_eq!(fs::read(t.path("existing")).unwrap(), b"keep");
    assert!(!t.path("tree/sub/m").exists());
    assert!(!t.path("new").exists());
}

#[test]
fn manifest_output_respects_the_process_umask() {
    let t = Tmp::new();
    write(&t.path("file"), b"abc");
    for (name, mask, mode) in [("shared", 0o027, 0o640), ("private", 0o077, 0o600)] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
        command
            .current_dir(&t.0)
            .args(["verify", "--write", name, "file"]);
        unsafe {
            command.pre_exec(move || {
                libc::umask(mask);
                Ok(())
            });
        }
        assert_output_ok(&command.run().unwrap());
        assert_eq!(fs::metadata(t.path(name)).unwrap().mode() & 0o777, mode);
    }
}

#[cfg(debug_assertions)]
#[test]
fn manifest_writeback_failure_leaves_no_output_or_temporary() {
    let t = Tmp::new();
    write(&t.path("file"), b"content");
    fs::create_dir(t.path("out")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_syq"))
        .current_dir(&t.0)
        .env("SYQ_TEST_FAIL_WRITER_CLOSE", "manifest")
        .args(["verify", "--write", "out/manifest", "file"])
        .run()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(stderr_of(&output).contains("check destination writes"));
    assert_eq!(fs::read_dir(t.path("out")).unwrap().count(), 0);
}

#[test]
fn closed_diff_stdout_preserves_comparison_status() {
    let t = Tmp::new();
    write(&t.path("left"), b"one");
    write(&t.path("right"), b"longer");
    for (args, code) in [
        (&["diff", "left", "right"][..], 1),
        (&["diff", "--json", "left", "right"], 1),
        (&["diff", "left", "left"], 0),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = Command::new(env!("CARGO_BIN_EXE_syq"))
            .current_dir(&t.0)
            .args(args)
            .stdout(writer)
            .stderr(Stdio::piped())
            .start()
            .unwrap()
            .wait_with_output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
    }
}
