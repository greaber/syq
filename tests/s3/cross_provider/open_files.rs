//! Copies of files in parts and many small ones, where syq may open few files.
//! Each request takes a moment here, so that as many as syq allows are in flight
//! together. None may fail, as there are no retries.
use super::*;

/// The names that files in parts start with and how many there are, the number of
/// small ones, and how many files syq may open.
const COPIES: [(&str, usize, usize, libc::rlim_t); 3] = [
    ("the last", 1, 600, 208),
    ("first", 24, 300, 208),
    ("first", 24, 0, 112),
];

fn files(name: &str, large: usize, small: usize) -> BTreeMap<String, Vec<u8>> {
    let large = (0..large).map(|i| (format!("{name}{i:02}"), vec![b'b'; (6 << 20) + i]));
    let small = (0..small).map(|i| (format!("small{i:03}"), vec![b'a'; i]));
    large.chain(small).collect()
}

fn store(access_key: &'static str, bucket: &str, files: &BTreeMap<String, Vec<u8>>) -> Store {
    let keys: Vec<_> = files.keys().map(|name| format!("tree/{name}")).collect();
    let objects = keys.iter().zip(files.values());
    let seeds: Vec<Seed<'_>> = objects
        .map(|(key, data)| (bucket, &key[..], &data[..], &[][..]))
        .collect();
    Store::start_counting(access_key, &seeds, Some(Arc::default()))
}

/// Copy `tree` between these places with so many `open` files.
fn copy(temp: &Path, stores: [&Store; 2], from: &str, to: &str, open: libc::rlim_t) {
    let mut command = syq(temp);
    configure(&mut command, stores[0], stores[1]);
    command.args(["cp", "--no-progress"]);
    // This store cannot copy parts of its own objects.
    if (&from[..3], &to[..3]) != ("src", "src") {
        command.arg("--performance-tuning=s3-part-size=5M");
    }
    if from.contains("://") {
        command.args(["--from", from, "tree"]);
    } else {
        command.arg(from);
    }
    command.args(if to.contains("://") {
        ["--to", to]
    } else {
        ["--into", to]
    });
    nofile::set_child_nofile_limit(&mut command, open);
    let output = command.capture_output().unwrap();
    assert!(
        output.status.success(),
        "{from} {to}: {}",
        output_text(&output)
    );
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(!text.contains("warning"), "{from} {to}: {text}");
}

fn assert_holds(store: &Store, bucket: &str, files: &BTreeMap<String, Vec<u8>>) {
    for (name, data) in files {
        let object = store.object(bucket, &format!("tree/{name}"));
        assert!(object.is_some_and(|object| object.body == *data), "{name}");
    }
}

#[test]
fn uploads_of_small_files_and_parts_fit_a_low_open_file_limit() {
    for (name, large, small, open) in COPIES {
        let (temp, files) = (
            crate::test_support::tempdir().unwrap(),
            files(name, large, small),
        );
        std::fs::create_dir(temp.path().join("tree")).unwrap();
        for (name, data) in &files {
            std::fs::write(temp.path().join("tree").join(name), data).unwrap();
        }
        let source = store("source-key", "data", &BTreeMap::new());
        let destination = store("destination-key", "backup", &BTreeMap::new());
        let stores = [&source, &destination];
        copy(temp.path(), stores, "tree", "dst://backup", open);
        assert_holds(&destination, "backup", &files);
    }
}

#[test]
fn downloads_of_small_files_and_parts_fit_a_low_open_file_limit() {
    for (name, large, small, open) in COPIES {
        let (temp, files) = (
            crate::test_support::tempdir().unwrap(),
            files(name, large, small),
        );
        let source = store("source-key", "data", &files);
        let destination = store("destination-key", "backup", &BTreeMap::new());
        let stores = [&source, &destination];
        copy(temp.path(), stores, "src://data", "out", open);
        for (name, data) in &files {
            let copied = std::fs::read(temp.path().join("out/tree").join(name)).unwrap();
            assert!(copied == *data, "{name}");
        }
    }
}

#[test]
fn copies_between_buckets_of_small_files_and_parts_fit_a_low_open_file_limit() {
    for (name, large, small, open) in COPIES {
        let (temp, files) = (
            crate::test_support::tempdir().unwrap(),
            files(name, large, small),
        );
        let source = store("source-key", "data", &files);
        let destination = store("destination-key", "backup", &BTreeMap::new());
        let stores = [&source, &destination];
        copy(temp.path(), stores, "src://data", "dst://backup", open);
        assert_holds(&destination, "backup", &files);
        copy(temp.path(), stores, "src://data", "src://backup", open);
        assert_holds(&source, "backup", &files);
    }
}
