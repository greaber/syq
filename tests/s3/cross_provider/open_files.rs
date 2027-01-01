//! Copies of many small files beside one in parts, where syq may open few
//! files. Each request takes a moment here, so that as many as syq allows are
//! in flight together. None may fail, as there are no retries.
use super::*;

const SMALL: usize = 600;

fn files() -> BTreeMap<String, Vec<u8>> {
    let small = (0..SMALL).map(|i| (format!("{i:03}"), vec![b'a'; i]));
    small
        .chain([("large".into(), vec![b'b'; 11 << 20])])
        .collect()
}

fn store(access_key: &'static str, bucket: &str, files: &BTreeMap<String, Vec<u8>>) -> Store {
    let keys: Vec<_> = files.keys().map(|name| format!("tree/{name}")).collect();
    let objects = keys.iter().zip(files.values());
    let seeds: Vec<Seed<'_>> = objects
        .map(|(key, data)| (bucket, &key[..], &data[..], &[][..]))
        .collect();
    Store::start_counting(access_key, &seeds, Some(Arc::default()))
}

/// Copy `tree` between these places with 208 open files.
fn copy(temp: &Path, stores: [&Store; 2], from: &str, to: &str) {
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
    nofile::set_child_nofile_limit(&mut command, 208);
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
fn an_upload_of_small_files_and_parts_fits_a_low_open_file_limit() {
    let (temp, files) = (crate::test_support::tempdir().unwrap(), files());
    std::fs::create_dir(temp.path().join("tree")).unwrap();
    for (name, data) in &files {
        std::fs::write(temp.path().join("tree").join(name), data).unwrap();
    }
    let source = store("source-key", "data", &BTreeMap::new());
    let destination = store("destination-key", "backup", &BTreeMap::new());
    copy(temp.path(), [&source, &destination], "tree", "dst://backup");
    assert_holds(&destination, "backup", &files);
}

#[test]
fn a_download_of_small_files_and_parts_fits_a_low_open_file_limit() {
    let (temp, files) = (crate::test_support::tempdir().unwrap(), files());
    let source = store("source-key", "data", &files);
    let destination = store("destination-key", "backup", &BTreeMap::new());
    copy(temp.path(), [&source, &destination], "src://data", "out");
    for (name, data) in &files {
        let copied = std::fs::read(temp.path().join("out/tree").join(name)).unwrap();
        assert!(copied == *data, "{name}");
    }
}

#[test]
fn copies_between_buckets_of_small_files_and_parts_fit_a_low_open_file_limit() {
    let (temp, files) = (crate::test_support::tempdir().unwrap(), files());
    let source = store("source-key", "data", &files);
    let destination = store("destination-key", "backup", &BTreeMap::new());
    let stores = [&source, &destination];
    copy(temp.path(), stores, "src://data", "dst://backup");
    assert_holds(&destination, "backup", &files);
    copy(temp.path(), stores, "src://data", "src://backup");
    assert_holds(&source, "backup", &files);
}
