use super::*;

/// The name of a new directory can come to lead to another one while objects
/// are still being read. All of them go to the directory that the first one
/// made syq create.
#[test]
fn a_download_stays_in_the_directory_it_created() {
    for placement in ["--into", "--into-new"] {
        let temp = crate::test_support::tempdir().unwrap();
        let seeds: Vec<Seed<'_>> = ["tree/first", "tree/held/one", "tree/held/two"]
            .map(|key| ("data", key, key.as_bytes(), &[][..]))
            .to_vec();
        let source = Store::start("source-key", &seeds);
        let other = Store::start("destination-key", &[]);
        let released = Arc::new(AtomicBool::new(false));
        source.faults.lock().unwrap().hold_reads = Some(("tree/held/", released.clone()));
        let mut command = syq(temp.path());
        configure(&mut command, &source, &other);
        let mut child = command
            .args(["cp", "--no-progress", "--from", "src://data"])
            .args(["--srcs-in", "tree", placement, "new/dst"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn_guarded()
            .unwrap();
        let path = |name: &str| temp.path().join(name);
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !path("new/dst/first").exists() {
            assert!(child.try_wait().unwrap().is_none());
            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        std::fs::rename(path("new"), path("moved")).unwrap();
        std::fs::create_dir_all(path("new/dst/held")).unwrap();
        released.store(true, Ordering::SeqCst);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        for name in ["first", "held/one", "held/two"] {
            let copied = std::fs::read(path("moved/dst").join(name)).unwrap();
            assert_eq!(copied, format!("tree/{name}").into_bytes(), "{placement}");
        }
        let held = std::fs::read_dir(path("new/dst/held")).unwrap();
        assert_eq!(held.count(), 0, "{placement}");
        assert_eq!(std::fs::read_dir(path("new/dst")).unwrap().count(), 1);
    }
}
