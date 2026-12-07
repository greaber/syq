use super::*;

fn pack_command(t: &Tmp, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_syq"));
    command
        .arg("pack")
        .args(args)
        .current_dir(&t.0)
        .env("SYQ_NO_UPDATE_CHECK", "1");
    command
}

fn tree(t: &Tmp) {
    fs::create_dir_all(t.path("src/dir/sub")).unwrap();
    fs::write(t.path("src/dir/sub/tiny"), b"tiny").unwrap();
    fs::write(t.path("src/empty"), b"").unwrap();
    fs::write(t.path("src/dir/large"), vec![7u8; 1 << 20]).unwrap();
    std::os::unix::fs::symlink("dir/sub/tiny", t.path("src/link")).unwrap();
}

#[test]
fn pack_streams_through_a_pipe_and_lists_names_exactly() {
    let t = Tmp::new();
    tree(&t);
    let mut create = pack_command(&t, &["create", "src", "-o", "-", "--compress", "lz4"]);
    create.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut create = create.start().unwrap();
    let pipe = create.stdout.take().unwrap();
    let extract = pack_command(&t, &["extract", "-", "--into", "out"])
        .stdin(Stdio::from(pipe))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .start()
        .unwrap()
        .wait_with_output()
        .unwrap();
    let created = create.wait_with_output().unwrap();
    assert_output_ok(&created);
    assert_output_ok(&extract);
    for path in ["dir/sub/tiny", "empty", "dir/large"] {
        assert_eq!(
            fs::read(t.path("src").join(path)).unwrap(),
            fs::read(t.path("out/src").join(path)).unwrap(),
            "{path}"
        );
    }
    assert_eq!(
        fs::read_link(t.path("out/src/link")).unwrap(),
        Path::new("dir/sub/tiny")
    );

    let created = pack_command(&t, &["create", "--srcs-in", "src", "-o", "src.syqpack"])
        .run()
        .unwrap();
    assert_output_ok(&created);
    let listed = pack_command(&t, &["list", "-0", "src.syqpack"])
        .run()
        .unwrap();
    assert_output_ok(&listed);
    assert_eq!(
        listed.stdout,
        b"dir/\0dir/large\0dir/sub/\0dir/sub/tiny\0empty\0link\0"
    );
}

#[test]
fn pack_failures_are_visible() {
    let t = Tmp::new();
    tree(&t);
    let created = pack_command(&t, &["create", "src", "-o", "whole.syqpack"])
        .run()
        .unwrap();
    assert_output_ok(&created);
    let whole = fs::read(t.path("whole.syqpack")).unwrap();
    fs::write(t.path("cut.syqpack"), &whole[..whole.len() - 40]).unwrap();
    let extracted = pack_command(&t, &["extract", "cut.syqpack", "--into", "out"])
        .run()
        .unwrap();
    assert_eq!(extracted.status.code(), Some(1));
    let stderr = stderr_of(&extracted);
    assert!(stderr.starts_with("syq pack: "), "{stderr}");
    assert!(stderr.contains("the pack is truncated"), "{stderr}");

    let usage = pack_command(&t, &["extract", "whole.syqpack"])
        .run()
        .unwrap();
    assert_eq!(usage.status.code(), Some(2), "{}", stderr_of(&usage));
    assert!(stderr_of(&usage).contains("--into <DIR>"));
}

#[test]
fn pack_refuses_a_fifo_without_waiting_for_a_writer() {
    let t = Tmp::new();
    tree(&t);
    let fifo = std::ffi::CString::new(t.path("src/dir/pipe").into_os_string().into_vec()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let mut child = pack_command(&t, &["create", "src", "-o", "out.syqpack"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .start()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("syq pack create blocked on a FIFO");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr_of(&output).contains("src/dir/pipe: it is a FIFO"));
    assert!(!t.path("out.syqpack").exists());
}

/// Naming many files, as a shell pattern does, holds one directory open at
/// a time rather than one for each file.
#[test]
fn pack_names_more_files_than_the_descriptor_limit() {
    let t = Tmp::new();
    fs::create_dir(t.path("many")).unwrap();
    let names: Vec<String> = (0..400)
        .map(|index| format!("many/{index:03}.jpg"))
        .collect();
    for name in &names {
        fs::write(t.path(name), name.as_bytes()).unwrap();
    }
    let mut args = vec!["create", "-o", "many.syqpack"];
    args.extend(names.iter().map(String::as_str));
    let mut command = pack_command(&t, &args);
    set_child_nofile_limit(&mut command, 256);
    assert_output_ok(&command.run().unwrap());
    let listed = pack_command(&t, &["list", "many.syqpack"]).run().unwrap();
    assert_output_ok(&listed);
    assert_eq!(listed.stdout.split(|byte| *byte == b'\n').count(), 401);
}

/// `-o /dev/stdout`, or any link to where standard output goes, is refused
/// rather than replaced; `-o -` writes to standard output.
#[test]
fn pack_refuses_to_replace_a_link_to_standard_output() {
    let t = Tmp::new();
    tree(&t);
    if fs::symlink_metadata("/dev/stdout").is_ok() {
        let created = pack_command(&t, &["create", "src", "-o", "/dev/stdout"])
            .run()
            .unwrap();
        assert_eq!(created.status.code(), Some(1), "{}", stderr_of(&created));
        assert!(
            stderr_of(&created).contains("refusing to replace /dev/stdout")
                && stderr_of(&created).contains("use -o -"),
            "{}",
            stderr_of(&created)
        );
        assert!(created.stdout.is_empty());
    }
    // Standard output redirected to a file, and a link to that file.
    std::os::unix::fs::symlink("captured", t.path("link")).unwrap();
    let captured = fs::File::create(t.path("captured")).unwrap();
    let created = pack_command(&t, &["create", "src", "-o", "link"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(captured))
        .stderr(Stdio::piped())
        .start()
        .unwrap()
        .wait_with_output()
        .unwrap();
    assert_eq!(created.status.code(), Some(1), "{}", stderr_of(&created));
    assert!(
        stderr_of(&created).contains("standard input, output or error"),
        "{}",
        stderr_of(&created)
    );
    assert!(fs::symlink_metadata(t.path("link")).unwrap().is_symlink());
    assert!(fs::read(t.path("captured")).unwrap().is_empty());
}

/// A write error that only shows when the file is closed, as on NFS,
/// fails the command before the file replaces anything. The failure is
/// injected by a hook only debug builds have.
#[cfg(debug_assertions)]
#[test]
fn pack_delayed_write_errors_replace_nothing() {
    let t = Tmp::new();
    tree(&t);
    fs::write(t.path("victim.syqpack"), b"old pack").unwrap();
    let created = pack_command(&t, &["create", "src", "-o", "victim.syqpack"])
        .env("SYQ_TEST_FAIL_WRITER_CLOSE", "victim")
        .run()
        .unwrap();
    assert_eq!(created.status.code(), Some(1), "{}", stderr_of(&created));
    assert!(stderr_of(&created).contains("victim.syqpack"));
    assert_eq!(fs::read(t.path("victim.syqpack")).unwrap(), b"old pack");
    assert_eq!(
        fs::read_dir(t.path("")).unwrap().count(),
        2,
        "a temporary file was left"
    );

    assert_output_ok(
        &pack_command(&t, &["create", "src", "-o", "whole.syqpack"])
            .run()
            .unwrap(),
    );
    fs::create_dir_all(t.path("out/src/dir/sub")).unwrap();
    fs::write(t.path("out/src/dir/sub/tiny"), b"old").unwrap();
    let extracted = pack_command(&t, &["extract", "whole.syqpack", "--into", "out"])
        .env("SYQ_TEST_FAIL_WRITER_CLOSE", "sub/tiny")
        .run()
        .unwrap();
    assert_eq!(
        extracted.status.code(),
        Some(1),
        "{}",
        stderr_of(&extracted)
    );
    assert!(stderr_of(&extracted).contains("src/dir/sub/tiny"));
    assert_eq!(fs::read(t.path("out/src/dir/sub/tiny")).unwrap(), b"old");
    assert_eq!(
        fs::read_dir(t.path("out/src/dir/sub")).unwrap().count(),
        1,
        "a temporary file was left"
    );
}
