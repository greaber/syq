use super::*;

#[test]
fn names_are_new_once_where_there_are_notes() {
    let temp = crate::test_support::tempdir().unwrap();
    let directory = temp.path().join("notes");
    let note =
        |bucket: &str, keys: &[&str]| note(&directory, bucket, keys.iter().copied()).unwrap();
    assert!(!note("one", &["a", "b"]));
    assert!(note("one", &["c", "d"]));
    assert!(!note("one", &["a", "e"]));
    assert!(!note("one", &["e"]));
    assert!(!note("two", &["f"]));
    // What was written halfway counts for nothing.
    for file in std::fs::read_dir(&directory).unwrap() {
        let mut file = std::fs::File::options()
            .append(true)
            .open(file.unwrap().path())
            .unwrap();
        file.write_all(b"half").unwrap();
    }
    assert!(note("one", &["g"]));
    assert!(!note("one", &["a"]) && !note("one", &["g"]));
    // They start over once they are long.
    let keys: Vec<_> = (0..NOTES / 8).map(|key| key.to_string()).collect();
    assert!(note(
        "one",
        &keys.iter().map(String::as_str).collect::<Vec<_>>()
    ));
    assert!(!note("one", &["1"]));
    assert!(note("one", &["a"]));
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
