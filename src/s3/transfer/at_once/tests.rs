use super::*;

#[test]
fn files_are_new_once() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("notes");
    let note = |place: &str, keys: &[&str]| note(&directory, place, keys).unwrap();
    assert_eq!(note("one", &["a", "b"]), [true, true]);
    assert_eq!(note("one", &["b", "c"]), [false, true]);
    assert_eq!(note("two", &["b"]), [true]);
    assert_eq!(note("one", &["a", "c"]), [false, false]);
    // They start over once they are long.
    let keys: Vec<_> = (0..NOTES / 8).map(|key| key.to_string()).collect();
    note("one", &keys.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(note("one", &["a", "1", "d"]), [true, false, true]);
    // Notes that nothing was added to for long make room for others.
    let old = SystemTime::now() - KEEP - Duration::from_secs(60);
    let files = || std::fs::read_dir(&directory).unwrap().map(Result::unwrap);
    for file in files() {
        let file = std::fs::File::options().write(true).open(file.path());
        file.unwrap().set_modified(old).unwrap();
    }
    assert_eq!(files().count(), 2);
    note("three", &["a"]);
    assert_eq!(files().count(), 1);
}
