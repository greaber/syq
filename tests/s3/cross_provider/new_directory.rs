use super::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Stdio};

/// A download from `source` into a directory beneath `temp`, started.
fn start(temp: &Path, source: &Store, args: &[&str], env: &[(&str, PathBuf)]) -> Child {
    let other = Store::start("destination-key", &[]);
    let mut command = syq(temp);
    configure(&mut command, source, &other);
    command
        .args(["cp", "--no-progress", "--from", "src://data"])
        .args(args)
        .envs(env.iter().map(|(name, value)| (name, value)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn_guarded()
        .unwrap()
}

/// Holds back the reads of keys that start with `prefix` until it is set.
fn hold(source: &Store, prefix: &'static str) -> Arc<AtomicBool> {
    let released = Arc::new(AtomicBool::new(false));
    source.faults.lock().unwrap().hold_reads = Some((prefix, released.clone()));
    released
}

fn wait_until(child: &mut Child, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(child.try_wait().unwrap().is_none(), "the copy ended early");
        assert!(std::time::Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
}

fn tree() -> Store {
    let seeds: Vec<Seed<'_>> = ["tree/first", "tree/held/one", "tree/held/two"]
        .map(|key| ("data", key, key.as_bytes(), &[][..]))
        .to_vec();
    Store::start("source-key", &seeds)
}

/// The name of a new directory can come to lead to another one while objects
/// are still being read. All of them go to the directory that the first one
/// made syq create.
#[test]
fn a_download_stays_in_the_directory_it_created() {
    // The directory itself moves, or the one it is in.
    for (placement, moves) in [("--into", "new"), ("--into-new", "new/dst")] {
        let temp = crate::test_support::tempdir().unwrap();
        let path = |name: &str| temp.path().join(name);
        let source = tree();
        let released = hold(&source, "tree/held/");
        let args = ["--srcs-in", "tree", placement, "new/dst"];
        let mut child = start(temp.path(), &source, &args, &[]);
        wait_until(&mut child, || path("new/dst/first").exists());
        std::fs::rename(path(moves), path("moved")).unwrap();
        std::fs::create_dir_all(path("new/dst/held")).unwrap();
        released.store(true, Ordering::SeqCst);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        let ours = path(if moves == "new" { "moved/dst" } else { "moved" });
        for name in ["first", "held/one", "held/two"] {
            let copied = std::fs::read(ours.join(name)).unwrap();
            assert_eq!(copied, format!("tree/{name}").into_bytes(), "{placement}");
        }
        let held = std::fs::read_dir(path("new/dst/held")).unwrap();
        assert_eq!(held.count(), 0, "{placement}");
        assert_eq!(std::fs::read_dir(path("new/dst")).unwrap().count(), 1);
    }
}

/// A new directory that is gone before syq has opened it ends the download.
/// What has its name later gets nothing, and nobody waits for objects that
/// have nowhere to go.
#[cfg(debug_assertions)]
#[test]
fn a_download_ends_once_its_new_directory_is_lost() {
    for (lost, placement, replaced, stalls) in [
        ("new", "--into", true, false),
        ("new", "--into-new", false, false),
        ("new/dst", "--into-new", true, true),
        ("new/dst", "--into", false, false),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let path = |name: &str| temp.path().join(name);
        let source = tree();
        let released = hold(&source, "tree/held/");
        let env = [
            ("SYQ_TEST_CREATED_PARENT_SUFFIX", PathBuf::from(lost)),
            ("SYQ_TEST_CREATED_PARENT_READY_FILE", path("ready")),
            ("SYQ_TEST_CREATED_PARENT_CONTINUE_FILE", path("continue")),
            ("SYQ_TEST_LOST_DESTINATION", path("lost")),
        ];
        let args = ["--srcs-in", "tree", placement, "new/dst"];
        let mut child = start(temp.path(), &source, &args, &env);
        wait_until(&mut child, || path("ready").exists());
        std::fs::rename(path(lost), path("moved")).unwrap();
        if replaced {
            std::fs::write(path(lost), b"").unwrap();
        }
        std::fs::write(path("continue"), b"").unwrap();
        // It may end before anything else can be tried.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !path("lost").exists() {
            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        if replaced {
            std::fs::remove_file(path(lost)).unwrap();
        }
        std::fs::create_dir_all(path("new/dst")).unwrap();
        released.store(!stalls, Ordering::SeqCst);
        let began = std::time::Instant::now();
        let output = child.wait_with_output().unwrap();
        let took = began.elapsed();
        released.store(true, Ordering::SeqCst);
        let text = output_text(&output);
        let case = format!("{lost} {placement} {took:?}: {text}");
        assert_eq!(output.status.code(), Some(1), "{case}");
        assert!(text.contains("open a new directory"), "{case}");
        // The server holds a read for a minute.
        assert!(took < Duration::from_secs(20), "{case}");
        for directory in ["new/dst", "moved"] {
            let entries = std::fs::read_dir(path(directory)).unwrap();
            assert_eq!(entries.count(), 0, "{directory}: {case}");
        }
    }
}

/// A directory that must be new is not taken from another program, also when
/// all that the download has for it is a directory marker.
#[test]
fn a_download_leaves_alone_a_directory_that_should_have_been_new() {
    for (keys, args) in [
        (&["tree/"][..], ["tree", "--as-new", "new"]),
        (&["tree/", "tree/file"], ["tree", "--as-new", "new"]),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let new = temp.path().join("new");
        let seeds: Vec<Seed<'_>> = keys
            .iter()
            .map(|key| ("data", *key, &b""[..], &[][..]))
            .collect();
        let source = Store::start("source-key", &seeds);
        let released = hold(&source, "tree/");
        let mut child = start(temp.path(), &source, &args, &[]);
        // The marker's metadata is read once syq has found nothing here.
        let read = || source.log().iter().any(|r| r.key == "tree/");
        wait_until(&mut child, read);
        std::fs::create_dir(&new).unwrap();
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o711)).unwrap();
        released.store(true, Ordering::SeqCst);
        let output = child.wait_with_output().unwrap();
        let text = output_text(&output);
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(text.contains("has to be new"), "{text}");
        let mode = std::fs::metadata(&new).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o711, "{text}");
        assert_eq!(std::fs::read_dir(&new).unwrap().count(), 0, "{text}");
    }
}
