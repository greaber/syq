//! Downloads that begin while their source is still being listed.
use super::*;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

/// A store with these objects, whose contents are their names, that lists `page`
/// of them at a time.
fn listed(keys: &[&str], page: usize) -> Store {
    let store = Store::new();
    for key in keys {
        store.put(key, key.as_bytes(), &[]);
    }
    store.state.page.store(page, Ordering::Relaxed);
    store
}

impl Store {
    fn put(&self, key: &str, bytes: &[u8], metadata: &[(&str, &str)]) {
        let metadata = metadata.iter();
        let object = Stored {
            bytes: bytes.to_vec(),
            modified: START,
            parts: false,
            metadata: metadata
                .map(|(name, value)| (format!("syq-{name}"), (*value).to_owned()))
                .collect(),
        };
        let mut objects = self.state.objects.lock().unwrap();
        objects.insert(key.to_owned(), object);
    }
    /// Let each page after the first come only once `ready` says so. It is told how
    /// many keys come before the page.
    fn hold(&self, ready: impl Fn(&State, usize) -> bool + Send + Sync + 'static) {
        self.hold_all(move |state, _, from| from.is_none_or(|from| ready(state, from)));
    }
    fn hold_all(&self, held: impl Fn(&State, &str, Option<usize>) -> bool + Send + Sync + 'static) {
        *self.state.held.lock().unwrap() = Some(Arc::new(held));
    }
    /// The requests of the last copy.
    fn log(&self) -> Vec<String> {
        self.state.log.lock().unwrap().clone()
    }
    /// Check that `name` holds a file for each of `keys`, and nothing else.
    fn holds(&self, name: &str, keys: &[&str]) {
        fn walk(directory: &Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                match path.is_dir() {
                    true => walk(&path, found),
                    false => found.push(path),
                }
            }
        }
        let root = self.path(name);
        let mut found = Vec::new();
        walk(&root, &mut found);
        found.sort();
        let mut wanted: Vec<_> = keys.iter().map(|key| root.join(&key[2..])).collect();
        wanted.sort();
        assert_eq!(found, wanted, "{:?}", self.log());
        for key in keys {
            let contents = std::fs::read(root.join(&key[2..])).unwrap();
            assert_eq!(contents, key.as_bytes(), "{key}");
        }
    }
}

const KEYS: [&str; 7] = ["d/a", "d/b", "d/c", "d/e/f", "d/g", "d/h/i", "d/j"];

/// Whether all files among the first `count` keys are being read.
fn read(state: &State, count: usize) -> bool {
    let log = state.log.lock().unwrap().clone();
    let objects = state.objects.lock().unwrap();
    let files = objects.keys().take(count).filter(|key| !key.ends_with('/'));
    let mut files = files.map(|key| format!("GET {key}"));
    files.all(|read| log.contains(&read))
}

/// Each page is copied while the store still holds the next one back. That is so
/// however the source is named, and for a copy that repeats an earlier one.
#[test]
fn a_download_copies_each_page_before_the_next_one_comes() {
    for source in [&["d"][..], &["--src-dir=d"], &["--srcs-in=d"]] {
        let store = listed(&KEYS, 3);
        store.hold(read);
        let at = if source == ["--srcs-in=d"] {
            "--into"
        } else {
            "--as"
        };
        for out in ["one", "two"] {
            let args = [&["--from", "s3://bucket"][..], source, &[at, out]].concat();
            let counts = store.cp(&args);
            assert_eq!(asked(&counts, "LIST"), 3, "{args:?}");
            assert_eq!(asked(&counts, "GET"), KEYS.len(), "{args:?}");
            store.holds(out, &KEYS);
        }
    }
}

/// So does one that goes on where an earlier one was interrupted.
#[test]
fn a_download_that_goes_on_copies_what_is_missing_from_the_first_page() {
    let store = listed(&KEYS, 3);
    let copy = || store.cp(&["--from", "s3://bucket", "d", "--as", "out"]);
    copy();
    for key in ["b", "c", "j"] {
        std::fs::remove_file(store.path("out").join(key)).unwrap();
    }
    store.hold(|state, _| {
        let log = state.log.lock().unwrap();
        ["GET d/b", "GET d/c"]
            .iter()
            .all(|read| log.iter().any(|entry| entry == read))
    });
    assert_eq!(asked(&copy(), "GET"), 3);
    store.holds("out", &KEYS);
}

/// The same without directories, which are listed by themselves.
const FLAT: [&str; 7] = ["d/a", "d/b", "d/c", "d/e", "d/g", "d/h", "d/j"];

/// Whether so many pages of objects have been asked for.
fn pages(state: &State, count: usize) -> bool {
    let log = state.log.lock().unwrap();
    let pages = log.iter().filter(|entry| entry.starts_with("LIST d/"));
    pages.filter(|entry| entry.ends_with('*')).count() >= count
}

/// Where a copy lists beside asking whether its source is an object, the answer to
/// that can come last. Everything that was listed by then is copied.
#[test]
fn a_download_copies_everything_if_its_source_is_confirmed_last() {
    for keys in [FLAT, KEYS] {
        let store = listed(&keys, 3);
        let copy = || store.cp(&["--from", "s3://bucket", "d", "--as", "out"]);
        copy();
        for key in &keys[1..] {
            std::fs::remove_file(store.path("out").join(&key[2..])).unwrap();
        }
        // Three pages show them all, however they are listed.
        store.hold_all(|state, request, _| request != "HEAD d" || pages(state, 3));
        assert_eq!(asked(&copy(), "GET"), keys.len() - 1);
        let log = store.log();
        let asked = log.iter().position(|entry| entry == "HEAD d");
        let listed = log.iter().rposition(|entry| entry.starts_with("LIST"));
        assert!(listed < asked, "{log:?}");
        store.holds("out", &keys);
    }
}

/// A name turns out to be an object's while what lies beneath it is listed, as
/// where the destination is a directory. None of that is copied.
#[test]
fn what_lies_beneath_an_object_that_is_copied_is_not() {
    for (keys, count) in [(FLAT, 2), (FLAT, 3), (KEYS, 3)] {
        let store = listed(&keys, 3);
        store.put("d", b"an object", &[]);
        std::fs::create_dir_all(store.path("out/d")).unwrap();
        std::fs::write(store.path("out/d/old"), "").unwrap();
        // The answer comes once so many pages are there.
        store.hold_all(move |state, request, _| request != "HEAD d" || pages(state, count));
        let output = store.run(&["--from", "s3://bucket", "d", "--into", "out"]);
        let text = output_text(&output);
        assert!(!output.status.success(), "{text}");
        assert!(text.contains("refusing to replace a directory"), "{text}");
        assert!(!store.log().iter().any(|entry| entry.starts_with("GET")));
        let left = std::fs::read_dir(store.path("out/d")).unwrap();
        assert_eq!(left.count(), 1);
    }
}

/// A key that no copy can place ends a download that has begun. What has been
/// copied by then stays.
#[test]
fn a_name_that_no_file_can_have_ends_a_download_that_has_begun() {
    for (key, problem) in [
        ("d/x//y", "nonempty components"),
        ("d/b/z", "file/directory collision"),
    ] {
        let store = listed(&[&KEYS[..], &[key]].concat(), 2);
        let first = store.path("out/a");
        store.hold(move |_, _| first.exists());
        let output = store.run(&["--from", "s3://bucket", "d", "--as", "out"]);
        let text = output_text(&output);
        assert!(!output.status.success(), "{key}: {text}");
        assert!(text.contains(problem), "{key}: {text}");
        assert_eq!(std::fs::read(store.path("out/a")).unwrap(), b"d/a", "{key}");
        let left = std::fs::read_dir(store.path("out")).unwrap();
        for entry in left {
            let name = entry.unwrap().file_name().into_string().unwrap();
            assert!(!name.contains("syq"), "{key}: {name} is left over");
        }
    }
}

/// So does a listing that fails. The directories filled by then are finished: a
/// new one is open to others as usual, unless its marker says otherwise.
#[test]
fn a_listing_that_fails_ends_a_download_that_has_begun() {
    let store = listed(&["d/p/f", "d/q/", "d/q/f", "d/r/f", "d/s/f"], 2);
    store.put("d/q/", b"", &PRIVATE);
    let first = store.path("out/p/f");
    store.hold(move |_, _| first.exists());
    store.state.refused.store(2, Ordering::Relaxed);
    let output = store.run(&["--from", "s3://bucket", "d", "--as", "out"]);
    let text = output_text(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("AccessDenied"), "{text}");
    let mode = |name| std::fs::metadata(store.path(name)).unwrap().mode() & 0o777;
    assert_eq!(std::fs::read(store.path("out/p/f")).unwrap(), b"d/p/f");
    assert_eq!(mode("out/p") & 0o700, 0o700);
    assert_eq!(mode("out/p"), mode("out"));
    if store.path("out/q").exists() {
        assert_eq!(mode("out/q"), 0o700);
    }
    // The rest follows once that works.
    store.state.refused.store(usize::MAX, Ordering::Relaxed);
    store.cp(&["--from", "s3://bucket", "d", "--as", "out"]);
    store.holds("out", &["d/p/f", "d/q/f", "d/r/f", "d/s/f"]);
}

/// The metadata of a directory that only its owner may enter.
const PRIVATE: [(&str, &str); 7] = [
    ("format", "1"),
    ("kind", "dir"),
    ("mode", "448"),
    ("uid", "0"),
    ("gid", "0"),
    ("mtime", "1700000000"),
    ("mtime-nsec", "0"),
];

/// Run a copy, and see which modes the directory `name` has meanwhile.
fn modes(store: &Store, name: &str, args: &[&str]) -> (Output, Vec<u32>) {
    let directory = store.path(name);
    std::thread::scope(|scope| {
        let copy = scope.spawn(|| store.run(args));
        let mut seen = std::collections::BTreeSet::new();
        while !copy.is_finished() {
            if let Ok(found) = std::fs::metadata(&directory) {
                seen.insert(found.permissions().mode() & 0o777);
            }
            thread::sleep(Duration::from_micros(200));
        }
        (copy.join().unwrap(), seen.into_iter().collect())
    })
}

/// A directory whose marker comes on a later page is private from the start.
#[test]
fn a_directory_is_never_more_open_than_its_marker_on_a_later_page() {
    let store = listed(&["d/a", "d/b", "d/c", "d/p/", "d/p/f", "d/p/g", "d/p/h"], 2);
    store.put("d/p/", b"", &PRIVATE);
    store.hold(read);
    let args = ["--from", "s3://bucket", "d", "--as", "out"];
    let (output, seen) = modes(&store, "out/p", &args);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(seen, [0o700]);
    store.holds("out", &["d/a", "d/b", "d/c", "d/p/f", "d/p/g", "d/p/h"]);
}

/// The same where the marker is listed beside the directories that an earlier
/// copy found. Those are copied while a new one is still being listed, whether
/// that works out or not.
#[test]
fn a_directory_is_never_more_open_than_its_marker_beside_known_directories() {
    let files = |d: &'static str, count| (0..count).map(move |f| format!("d/{d}/{f:03}"));
    let known: Vec<_> = ["e0", "e1", "e2"]
        .into_iter()
        .flat_map(|d| files(d, 200))
        .collect();
    let known: Vec<_> = known.iter().map(String::as_str).collect();
    for fails in [false, true] {
        let store = listed(&known, 500);
        store.put("d/", b"", &PRIVATE);
        let copy = |out| {
            let some = "--where=src.path glob '**/[0-6]00'";
            modes(
                &store,
                out,
                &["--from", "s3://bucket", "d", some, "--as", out],
            )
        };
        assert!(copy("one").0.status.success());
        for file in files("new", 700) {
            store.put(&file, file.as_bytes(), &[]);
        }
        store.state.log.lock().unwrap().clear();
        // The new directory has two pages. Six files in the others are copied, and
        // five on its first page.
        store.hold_all(|state, request, from| {
            let log = state.log.lock().unwrap();
            let reads = log.iter().filter(|entry| entry.starts_with("GET")).count();
            !request.starts_with("LIST d/n") || reads >= from.map_or(6, |_| 11)
        });
        if fails {
            store.state.refused.store(500, Ordering::Relaxed);
        }
        let (output, seen) = copy("two");
        let (text, log) = (output_text(&output), store.log());
        // A refusal can be meant for such listings only.
        assert_eq!(log.contains(&"LIST d/*".to_owned()), fails, "{log:?}");
        assert_eq!(output.status.success(), !fails, "{text}");
        assert_eq!(seen, [0o700], "{fails}");
        assert_eq!(text.contains("AccessDenied"), fails, "{text}");
        assert!(store.path("two/e0/000").exists());
        assert!(store.path("two/new/400").exists());
    }
}

/// A store that lists these in this order, among them the marker of the private
/// directory `d/p`. The other pages come once what is on the first is copied.
fn late(order: &[&'static str], page: usize) -> Store {
    let store = listed(order, page);
    let marker = order.iter().find(|key| key.ends_with('/')).unwrap();
    store.put(marker, b"", &PRIVATE);
    *store.state.order.lock().unwrap() = order.to_vec();
    let (out, first) = (store.path("out"), order[..page].to_vec());
    store.hold(move |_, _| first.iter().all(|key| out.join(&key[2..]).exists()));
    store
}

/// A marker can still come after what is in its directory: from a store that only
/// sorts within a page, or if its name ends in more than one slash. Then its
/// directory gets what the marker asks for as well, and keeps what it inherited.
#[test]
fn a_marker_that_comes_late_still_counts() {
    for (order, page) in [
        (&["d/a", "d/p/f", "d/p/", "d/z"][..], 2),
        (&["d/p/!f", "d/p//", "d/p/g"], 1),
    ] {
        let store = late(order, page);
        // Not every system passes this on, nor lets every user set it.
        let _ = std::fs::set_permissions(store.path(""), std::fs::Permissions::from_mode(0o2755));
        std::fs::create_dir(store.path("probe")).unwrap();
        let mode = |name| std::fs::metadata(store.path(name)).unwrap().mode() & 0o7777;
        store.cp(&["--from", "s3://bucket", "d", "--as", "out"]);
        assert_eq!(mode("out/p"), mode("probe") & 0o7000 | 0o700, "{order:?}");
        assert_eq!(time(&store.path("out/p")), 1_700_000_000, "{order:?}");
        let files = order.iter().filter(|key| !key.ends_with('/'));
        store.holds("out", &files.copied().collect::<Vec<_>>());
    }
}

/// From when it is listed, that directory is private, also if the copy then ends
/// at once.
#[test]
fn a_marker_that_comes_late_counts_even_if_the_listing_fails_then() {
    for (order, page, refused, problem) in [
        // The third page fails, or a name on the second.
        (
            &["d/a", "d/p/f", "d/p/", "d/y", "d/z"][..],
            2,
            4,
            "AccessDenied",
        ),
        (
            &["d/p/!e", "d/p/!f", "d/p//", "d/p//g"],
            2,
            usize::MAX,
            "nonempty components",
        ),
    ] {
        let store = late(order, page);
        store.state.refused.store(refused, Ordering::Relaxed);
        let output = store.run(&["--from", "s3://bucket", "d", "--as", "out"]);
        let text = output_text(&output);
        assert!(!output.status.success() && text.contains(problem), "{text}");
        let found = std::fs::metadata(store.path("out/p")).unwrap();
        assert_eq!(found.mode() & 0o777, 0o700, "{order:?}");
        // What else the marker asks for may have been applied by then.
        let applied = found.mtime() == 1_700_000_000;
        assert!(applied || text.contains("p stays private"), "{text}");
    }
}

/// Where a store lists in another order than bytes, a marker could come after
/// what is in its directory. Then the copy waits for the whole listing.
#[test]
fn a_download_waits_for_a_listing_in_another_order() {
    let store = Store::listing(true);
    for key in KEYS {
        store.put(key, key.as_bytes(), &[]);
    }
    store.state.page.store(3, Ordering::Relaxed);
    store.cp(&["--from", "s3://bucket", "d", "--as", "out"]);
    store.holds("out", &KEYS);
    let log = store.log();
    let first = log.iter().position(|entry| entry.starts_with("GET"));
    let last = log.iter().rposition(|entry| entry.starts_with("LIST"));
    assert!(last < first, "{log:?}");
}

/// A policy refuses the listings of directories that take the place of one of
/// everything. That starts over, and nothing is copied or counted twice.
#[test]
fn a_listing_that_starts_over_copies_nothing_twice() {
    let directories = (0..40).flat_map(|d| (0..80).map(move |f| format!("d/e{d:02}/{f:02}")));
    let keys: Vec<_> = ["d/a".into(), "d/b".into()]
        .into_iter()
        .chain(directories)
        .collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let store = listed(&keys, 0);
    *store.state.only.lock().unwrap() = Some("d/");
    let some = "--where=src.name = 'a' or src.path glob '**/e0?/79'";
    let counts = store.cp(&["--from", "s3://bucket", "d", some, "--as", "out"]);
    let log = store.log();
    let apart = log.iter().any(|entry| entry.starts_with("LIST d/e"));
    assert!(apart, "not by directory: {log:?}");
    let copied: Vec<_> = (0..10).map(|d| format!("d/e{d:02}/79")).collect();
    let copied: Vec<_> = copied.iter().map(String::as_str).chain(["d/a"]).collect();
    assert_eq!(asked(&counts, "GET"), copied.len());
    store.holds("out", &copied);
    let said = store.said.lock().unwrap().clone();
    assert!(said.contains("3,191"), "{said}");
}

/// So does a listing of several directories at once, those included that began
/// before the first object was copied.
#[test]
fn a_request_limit_holds_for_listings_of_directories_beside_copies() {
    let directories = (0..40).flat_map(|d| (0..80).map(move |f| format!("d/e{d:02}/{f:02}")));
    let keys: Vec<_> = directories.collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let store = listed(&keys, 0);
    store.state.slow.store(10, Ordering::Relaxed);
    // All directories but the first few take long, until those are copied.
    store.hold_all(|state, request, _| {
        let log = state.log.lock().unwrap();
        let reads = log.iter().filter(|entry| entry.starts_with("GET")).count();
        !request.starts_with("LIST d/e") || request.starts_with("LIST d/e0") || reads >= 8
    });
    // The first few of each directory.
    let some = "--where=src.path glob '**/0[0-7]'";
    let limit = "--resource-limits=s3-requests=4";
    let counts = store.cp(&["--from", "s3://bucket", "d", some, limit, "--as", "out"]);
    assert_eq!(asked(&counts, "GET"), 40 * 8);
    let log = store.log();
    let apart = |entry: &&String| entry.starts_with("LIST d/e");
    assert!(log.iter().filter(apart).count() > 3, "not by directory");
    assert_eq!(store.state.most.load(Ordering::Relaxed), 4);
}

/// A copy that knows its directories from an earlier one begins before it has
/// listed them all, too.
#[test]
fn a_download_that_knows_its_directories_begins_before_they_are_listed() {
    let directories = (0..3).flat_map(|d| (0..700).map(move |f| format!("d/e{d}/{f:03}")));
    let keys: Vec<_> = directories.collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let store = listed(&keys, 500);
    let some = "--where=src.path glob '**/[0-6]00'";
    let copy = |out| store.cp(&["--from", "s3://bucket", "d", some, "--as", out]);
    copy("one");
    // The first page of each directory shows five of these.
    store.hold(|state, _| {
        let log = state.log.lock().unwrap();
        log.iter().filter(|entry| entry.starts_with("GET")).count() >= 5
    });
    assert_eq!(asked(&copy("two"), "GET"), 21);
    let log = store.log();
    assert!(!log.contains(&"LIST d/*".to_owned()), "{log:?}");
    let copied: Vec<_> = keys
        .iter()
        .filter(|key| key.ends_with("00"))
        .copied()
        .collect();
    store.holds("two", &copied);
}

/// What is wrong with a name there is wrong however it is listed. So the listing
/// does not start over, and the reason is the same as in any other copy.
#[test]
fn a_name_that_collides_in_a_known_directory_ends_the_copy() {
    let files = (0..3).flat_map(|d| (0..200).map(move |f| format!("d/e{d}/{f:03}")));
    let keys: Vec<_> = files.collect();
    let store = listed(&keys.iter().map(String::as_str).collect::<Vec<_>>(), 150);
    let some = "--where=src.path glob '**/005*'";
    let args = |out| ["--from", "s3://bucket", "d", some, "--as", out];
    store.cp(&args("one"));
    store.put("d/e1/005/x", b"", &[]);
    store.state.log.lock().unwrap().clear();
    let output = store.run(&args("two"));
    let (text, log) = (output_text(&output), store.log());
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("file/directory collision"), "{text}");
    assert!(!log.contains(&"LIST d/*".to_owned()), "{log:?}");
}

/// Pages after the first count against a limit that the user sets.
#[test]
fn a_request_limit_holds_for_a_listing_beside_copies() {
    let store = listed(&KEYS, 2);
    store.state.slow.store(20, Ordering::Relaxed);
    // The last page comes once something was copied.
    store.hold(|state, from| from < 6 || read(state, 1));
    let limit = "--resource-limits=s3-requests=2";
    let args = ["--from", "s3://bucket", "--srcs-in", ".", "--into", "out"];
    store.cp(&[&args[..], &[limit]].concat());
    assert_eq!(store.state.most.load(Ordering::Relaxed), 2);
}

/// Pruning needs the whole plan, several sources are all looked up first, and a
/// preview begins nothing. A condition can ask for the time of a directory, which
/// changes with what is copied into it.
#[test]
fn other_downloads_list_everything_first() {
    let newer = "--copy-if=not dst.exists or src.mtime > dst.mtime";
    for options in [&["--prune"][..], &["other"], &["--dry-run"], &[newer]] {
        let store = listed(&[&KEYS[..], &["other/k"]].concat(), 3);
        let args = [
            &["--from", "s3://bucket", "d"][..],
            options,
            &["--into", "out"],
        ];
        store.cp(&args.concat());
        let log = store.log();
        let first = log.iter().position(|entry| entry.starts_with("GET"));
        let last = log.iter().rposition(|entry| entry.starts_with("LIST"));
        assert!(first.is_none() || last < first, "{options:?} {log:?}");
    }
}
