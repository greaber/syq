//! In a network filesystem, other threads than those that make requests put files
//! above 128 KiB in place. What happens to these files, and what is told about it,
//! must be the same as on a local disk.
use super::*;
use std::os::unix::fs::MetadataExt;
use std::process::Stdio;
use std::time::{Instant, UNIX_EPOCH};

const SIZE: usize = 300_000;
const OLD: i64 = 1_000;

/// How a copy ended, its errors, and each file with its size and time.
#[derive(Debug, PartialEq)]
struct End {
    code: Option<i32>,
    errors: String,
    files: Vec<(String, u64, i64)>,
}

/// Download the object `large`. Before that, `prepare` the destination, and do
/// `meanwhile` there once the object is being read.
fn download(args: &[&str], envs: &[(&str, &str)], prepare: fn(&Path), meanwhile: fn(&Path)) -> End {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("new");
    std::fs::create_dir(&directory).unwrap();
    prepare(&directory);
    let body = vec![b'n'; SIZE];
    let source = Store::start("source-key", &[("data", "large", &body, &[])]);
    let other = Store::start("destination-key", &[]);
    let released = Arc::new(AtomicBool::new(false));
    source.faults.lock().unwrap().hold_reads = Some(("", released.clone()));
    let mut command = syq(temp.path());
    configure(&mut command, &source, &other);
    let mut child = command
        .args(["cp", "--no-progress", "--from", "src://data", "large"])
        .args(["--into", "new"])
        .args(args)
        .envs(envs.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn_guarded()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !source.log().iter().any(Request::reads_object) {
        let ended = child.try_wait().unwrap();
        assert!(ended.is_none(), "{args:?} ended early");
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    meanwhile(&directory);
    released.store(true, Ordering::SeqCst);
    let output = child.wait_with_output().unwrap();
    let errors = String::from_utf8(output.stderr).unwrap();
    // The name of the temporary file is random.
    let random = |word: &str| word.starts_with(".syq-s3-") && word.ends_with(".partial");
    let words = errors.split_whitespace();
    let words: Vec<_> = words
        .map(|w| if random(w) { "TEMPORARY" } else { w })
        .collect();
    let files = std::fs::read_dir(&directory).unwrap().map(|entry| {
        let (name, about) = entry.map(|e| (e.file_name(), e.metadata())).unwrap();
        let about = about.unwrap();
        let size = if about.is_dir() { 0 } else { about.len() };
        (name.into_string().unwrap(), size, about.mtime())
    });
    End {
        code: output.status.code(),
        errors: words.join(" "),
        files: files.collect(),
    }
}

fn make_old(path: &Path) {
    let time = UNIX_EPOCH + Duration::from_secs(OLD as u64);
    std::fs::File::open(path)
        .unwrap()
        .set_modified(time)
        .unwrap();
}
fn nothing(_: &Path) {}
fn old_file(directory: &Path) {
    std::fs::write(directory.join("large"), b"old").unwrap();
    make_old(&directory.join("large"));
}
fn old_directory(directory: &Path) {
    std::fs::create_dir(directory.join("large")).unwrap();
    make_old(&directory.join("large"));
}

#[test]
fn larger_files_end_in_a_network_mount_as_on_a_local_disk() {
    let fails = ("SYQ_TEST_FAIL_WRITER_CLOSE", "large");
    let fine = ("SYQ_TEST_FAIL_WRITER_CLOSE", "");
    let error = "--if-exists=error";
    let keep = "--if-exists=keep";
    let update = "--if-exists=update";
    let new = Some((SIZE as u64, None));
    let old = Some((3, Some(OLD)));
    type Change = fn(&Path);
    for (policy, close, prepare, meanwhile, told, left) in [
        (update, fine, nothing as Change, nothing as Change, "", new),
        (update, fine, old_file, nothing, "", new),
        (
            update,
            fails,
            nothing,
            nothing,
            "check destination writes large",
            None,
        ),
        (
            update,
            fails,
            old_file,
            nothing,
            "check destination writes large",
            old,
        ),
        // It cannot get its name.
        (
            update,
            fine,
            nothing,
            old_directory,
            "publish confined path large",
            Some((0, Some(OLD))),
        ),
        (
            error,
            fine,
            nothing,
            old_file,
            "TEMPORARY as large: File exists",
            old,
        ),
        (
            keep,
            fine,
            nothing,
            old_file,
            "TEMPORARY as large: File exists",
            old,
        ),
    ] {
        let end = |more: &[(&str, &str)]| {
            download(&[policy], &[&[close], more].concat(), prepare, meanwhile)
        };
        let local = end(&[]);
        let code = if told.is_empty() { 0 } else { 23 };
        assert_eq!(local.code, Some(code), "{local:?}");
        assert!(local.errors.contains(told), "{local:?}");
        // No temporary file stays.
        assert_eq!(local.files.len(), usize::from(left.is_some()), "{local:?}");
        for ((_, size, time), (left, old)) in local.files.iter().zip(left) {
            assert_eq!(*size, left, "{local:?}");
            assert!(old.is_none_or(|old| old == *time), "{local:?}");
        }
        for threads in ["2", "8", "16"] {
            let network = ("SYQ_TEST_NETWORK_FILESYSTEM", "1");
            let there = end(&[network, ("SYQ_TEST_S3_THREADS", threads)]);
            assert_eq!(there, local, "{threads} threads");
        }
    }
}

/// A copy can make a directory writable, and gives its permissions back in the end. If
/// it is interrupted, a file that is being created there has to be removed before.
#[test]
fn an_interrupted_copy_removes_a_new_file_before_its_directory_is_protected() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for threads in ["2", "8"] {
        let temp = crate::test_support::tempdir().unwrap();
        let path = |name: &str| temp.path().join(name);
        let directory = path("new");
        let mode = || directory.metadata().unwrap().mode() & 0o777;
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, PermissionsExt::from_mode(0o500)).unwrap();
        let body = vec![b'n'; SIZE];
        let source = Store::start("source-key", &[("data", "large", &body, &[])]);
        let other = Store::start("destination-key", &[]);
        // With 8 threads, the interrupt may only be noticed once the file is created. A
        // copy may finish a file it has begun, so its contents must not all be there yet.
        let released = Arc::new(AtomicBool::new(false));
        source.faults.lock().unwrap().halt_range = Some((0, released.clone()));
        let mut command = syq(temp.path());
        configure(&mut command, &source, &other);
        let mut child = command
            .args(["cp", "--no-progress", "--from", "src://data", "large"])
            .args(["--into", "new", "--widen-dirs=all"])
            .env("SYQ_TEST_NETWORK_FILESYSTEM", "1")
            .env("SYQ_TEST_S3_THREADS", threads)
            .env("SYQ_TEST_S3_CREATED_READY_FILE", path("created"))
            .env("SYQ_TEST_S3_CREATED_CONTINUE_FILE", path("continue"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn_guarded()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !path("created").exists() {
            let ended = child.try_wait().unwrap();
            assert!(ended.is_none() && Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
        // Time enough for a copy that does not wait to end.
        thread::sleep(Duration::from_millis(300));
        let protected = mode() == 0o500;
        std::fs::write(path("continue"), b"").unwrap();
        let output = child.wait_with_output().unwrap();
        released.store(true, Ordering::SeqCst);
        let errors = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{errors}");
        assert!(errors.contains("interrupted"), "{errors}");
        let left = std::fs::read_dir(&directory).unwrap().count();
        assert_eq!((left, mode()), (0, 0o500), "{threads} threads: {errors}");
        assert!(!protected, "{threads} threads");
    }
}
