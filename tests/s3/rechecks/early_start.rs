//! Downloads that begin while their source is still being listed.
use super::*;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

/// A store with these objects, whose contents are their names, that lists `page`
/// of them at a time.
fn listed(keys: &[&str], page: usize) -> Store {
    listed_in(WAYS[0], keys, page)
}
/// Whether syq takes the store to list in byte order. It can list in parts then.
const WAYS: [&str; 2] = ["0", "1"];
fn listed_in(divides: &'static str, keys: &[&str], page: usize) -> Store {
    let mut store = Store::new();
    store.divides = divides;
    for key in keys {
        store.put(key, key.as_bytes(), &[]);
    }
    store.state.page.store(page, Ordering::Relaxed);
    store
}

impl Store {
    pub fn put(&self, key: &str, bytes: &[u8], metadata: &[(&str, &str)]) {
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
    pub fn log(&self) -> Vec<String> {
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
    for divides in WAYS {
        for source in [&["d"][..], &["--src-dir=d"], &["--srcs-in=d"]] {
            let store = listed_in(divides, &KEYS, 3);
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
}

/// The same without directories, which are listed by themselves.
const FLAT: [&str; 7] = ["d/a", "d/b", "d/c", "d/e", "d/g", "d/h", "d/j"];

/// One that goes on where an earlier one was interrupted could replace files. So it
/// waits for the whole listing, and copies nothing if that fails.
#[test]
fn a_download_that_could_replace_files_waits_for_the_whole_listing() {
    let store = listed(&FLAT, 3);
    let args = ["--from", "s3://bucket", "d", "--as", "out"];
    store.cp(&args);
    for key in ["b", "c", "j"] {
        std::fs::remove_file(store.path("out").join(key)).unwrap();
    }
    store.hold(|_, _| true);
    store.state.refused.store(6, Ordering::Relaxed);
    assert!(!store.run(&args).status.success());
    assert!(!store.path("out/b").exists());
    store.state.refused.store(usize::MAX, Ordering::Relaxed);
    assert_eq!(asked(&store.cp(&args), "GET"), 3);
    let log = store.log();
    let first = log.iter().position(|entry| entry.starts_with("GET"));
    let last = log.iter().rposition(|entry| entry.starts_with("LIST"));
    assert!(last < first, "{log:?}");
    store.holds("out", &FLAT);
}

/// What counts is where the source goes. Something else beside that does not matter,
/// and an empty directory there is there.
#[test]
fn a_download_into_a_directory_begins_early_if_it_adds_one() {
    for there in [false, true] {
        let store = listed(&FLAT, 3);
        std::fs::create_dir(store.path("in")).unwrap();
        std::fs::write(store.path("in/other"), "").unwrap();
        if there {
            std::fs::create_dir(store.path("in/d")).unwrap();
        } else {
            store.hold(read);
        }
        store.cp(&["--from", "s3://bucket", "d", "--into", "in"]);
        let log = store.log();
        let first = log.iter().position(|entry| entry.starts_with("GET"));
        let last = log.iter().rposition(|entry| entry.starts_with("LIST"));
        assert_eq!(last < first, there, "{log:?}");
        store.holds("in/d", &FLAT);
    }
}

/// Whether so many pages of objects have been asked for.
fn pages(state: &State, count: usize) -> bool {
    let log = state.log.lock().unwrap();
    let pages = log.iter().filter(|entry| entry.starts_with("LIST d/"));
    pages.filter(|entry| entry.ends_with('*')).count() >= count
}

/// A copy that remembers objects from earlier ones lists them beside asking whether
/// its source is an object. The answer to that can come last. Then everything that
/// was listed is copied if it is none, and only the object otherwise.
#[test]
fn what_is_listed_is_copied_once_the_source_is_no_object() {
    let keys = (0..3).flat_map(|d| (0..200).map(move |f| format!("d/e{d}/{f:03}")));
    let keys: Vec<_> = keys.collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let some = "--where=src.name = 'd' or src.path glob '**/[01]00'";
    for (object, count) in [(false, 3), (true, 2), (true, 3)] {
        let store = listed(&keys, 0);
        let copy = |out| store.cp(&["--from", "s3://bucket", "d", some, "--as", out]);
        copy("one");
        store.wait(10);
        copy("one");
        if object {
            store.put("d", b"an object", &[]);
        }
        // There are three pages of objects.
        store.hold_all(move |state, request, _| request != "HEAD d" || pages(state, count));
        let reads = asked(&copy("two"), "GET");
        let log = store.log();
        let asked = log.iter().position(|entry| entry == "HEAD d");
        let listed = log.iter().position(|entry| entry.starts_with("LIST"));
        assert!(listed < asked, "{log:?}");
        if object {
            assert_eq!(reads, 1, "{log:?}");
            assert_eq!(std::fs::read(store.path("two")).unwrap(), b"an object");
        } else {
            let copied = keys.iter().filter(|key| key.ends_with("00")).copied();
            store.holds("two", &copied.collect::<Vec<_>>());
        }
    }
}

/// A key that no copy can place ends a download that has begun. What has been
/// copied by then stays.
#[test]
fn a_name_that_no_file_can_have_ends_a_download_that_has_begun() {
    for divides in WAYS {
        for (key, problem) in [
            ("d/x//y", "nonempty components"),
            ("d/b/z", "file/directory collision"),
        ] {
            let store = listed_in(divides, &[&KEYS[..], &[key]].concat(), 2);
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
}

/// So does a listing that fails. The directories filled by then are finished: a
/// new one is open to others as usual, unless its marker says otherwise.
#[test]
fn a_listing_that_fails_ends_a_download_that_has_begun() {
    for divides in WAYS {
        let store = listed_in(divides, &["d/p/f", "d/q/", "d/q/f", "d/r/f", "d/s/f"], 2);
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
    modes_of(store, name, store.command(args))
}
fn modes_of(store: &Store, name: &str, mut command: Command) -> (Output, Vec<u32>) {
    let directory = store.path(name);
    std::thread::scope(|scope| {
        let copy = scope.spawn(move || command.capture_output().unwrap());
        let mut seen = std::collections::BTreeSet::new();
        let look = || std::fs::metadata(&directory).ok();
        while !copy.is_finished() {
            seen.extend(look().map(|found| found.mode() & 0o777));
            thread::sleep(Duration::from_micros(200));
        }
        // On a busy machine, the copy can end before this thread runs.
        seen.extend(look().map(|found| found.mode() & 0o777));
        (copy.join().unwrap(), seen.into_iter().collect())
    })
}

/// A directory whose marker comes on a later page is private from the start.
#[test]
fn a_directory_is_never_more_open_than_its_marker_on_a_later_page() {
    for divides in WAYS {
        let store = listed_in(
            divides,
            &["d/a", "d/b", "d/c", "d/p/", "d/p/f", "d/p/g", "d/p/h"],
            2,
        );
        store.put("d/p/", b"", &PRIVATE);
        store.hold(read);
        let args = ["--from", "s3://bucket", "d", "--as", "out"];
        let (output, seen) = modes(&store, "out/p", &args);
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(seen, [0o700]);
        store.holds("out", &["d/a", "d/b", "d/c", "d/p/f", "d/p/g", "d/p/h"]);
    }
}

/// The same where the marker is listed beside the directories that an earlier
/// copy found. Those are copied while a new one is still being listed, whether
/// that works out or not.
#[test]
fn a_directory_is_never_more_open_than_its_marker_beside_known_directories() {
    for divides in WAYS {
        let files = |d: &'static str, count| (0..count).map(move |f| format!("d/{d}/{f:03}"));
        let known: Vec<_> = ["e0", "e1", "e2"]
            .into_iter()
            .flat_map(|d| files(d, 200))
            .collect();
        let known: Vec<_> = known.iter().map(String::as_str).collect();
        for fails in [false, true] {
            let store = listed_in(divides, &known, 500);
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
            // The new directory has two pages. Six files in the others are copied before
            // the first one comes, and five on that before the second.
            let copied: Vec<_> = (0..3)
                .flat_map(|d| [0, 100].map(|f| format!("two/e{d}/{f:03}")))
                .chain((0..5).map(|f| format!("two/new/{f}00")))
                .map(|file| store.path(&file))
                .collect();
            let files = copied.clone();
            store.hold_all(move |_, request, from| {
                let files = &files[..from.map_or(6, |_| 11)];
                !request.starts_with("LIST d/n") || files.iter().all(|file| file.exists())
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
            assert!(copied.iter().all(|file| file.exists()));
        }
    }
}

/// The same where parts of the listing reach directories before the rest does.
#[test]
fn a_directory_is_never_more_open_than_its_marker_in_a_listing_in_ranges() {
    let directories = ["", "q/"].map(|q| (0..10).map(move |d| format!("d/p{d}/{q}")));
    let directories: Vec<_> = directories.into_iter().flatten().collect();
    let files = |directory: &String| {
        let directory = directory.clone();
        (0..700).map(move |f| format!("{directory}{f:03}"))
    };
    let files: Vec<_> = directories.iter().flat_map(files).collect();
    let files: Vec<_> = files.iter().map(String::as_str).collect();
    let store = listed_in(WAYS[1], &files, 0);
    for directory in &directories {
        store.put(directory, b"", &PRIVATE);
    }
    store.state.slow.store(5, Ordering::Relaxed);
    let some = "--where=src.path glob '**/[0-6]00'";
    let args = ["--from", "s3://bucket", "d", some, "--as", "out"];
    for directory in ["out/p0/q", "out/p4", "out/p9/q"] {
        let _ = std::fs::remove_dir_all(store.path("out"));
        store.forget();
        store.state.log.lock().unwrap().clear();
        let (output, seen) = modes(&store, directory, &args);
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(seen, [0o700], "{directory}");
        let log = store.log();
        // It has 15 pages.
        let lists = log.iter().filter(|entry| *entry == "LIST d/*");
        assert!(lists.count() > 15, "not in ranges: {log:?}");
        let first = log.iter().position(|entry| entry.starts_with("GET"));
        let last = log.iter().rposition(|entry| entry.starts_with("LIST"));
        assert!(first < last, "{log:?}");
    }
    let copied = files.iter().filter(|key| key.ends_with("00")).copied();
    store.holds("out", &copied.collect::<Vec<_>>());
}

/// Some services tell only at the end of a page whether others follow. There, copies begin with
/// what is in the directories while that page is still on its way. The marker of the directory
/// that is copied is on it, and that is private from the start all the same.
#[test]
fn a_download_begins_in_its_directories_before_the_first_page_is_there() {
    let files = |d| (0..30).map(move |f| format!("d/p{d:02}/{f:02}"));
    let files: Vec<_> = (0..20).flat_map(files).collect();
    let files: Vec<_> = files.iter().map(String::as_str).collect();
    for service in [
        "account.r2.cloudflarestorage.com",
        "s3.eu-central-003.backblazeb2.com",
    ] {
        let store = listed(&files, 0);
        let copy = || {
            let mut command = store.command(&["--from", "s3://bucket", "d", "--as", "out"]);
            let known = format!("{}={service}", store.address);
            command.env("SYQ_TEST_S3_KNOWN_AS", known);
            command
        };
        for directory in ["d/", "d/p19/"] {
            store.put(directory, b"", &PRIVATE);
        }
        store.hold_all(|state, request, from| {
            let log = state.log.lock().unwrap();
            let copies = log.iter().any(|entry| entry.starts_with("GET d/p"));
            copies || request != "LIST d/*" || from.is_some()
        });
        for directory in ["out", "out/p19"] {
            let _ = std::fs::remove_dir_all(store.path("out"));
            store.forget();
            store.state.log.lock().unwrap().clear();
            let (output, seen) = modes_of(&store, directory, copy());
            let log = store.log();
            assert!(output.status.success(), "{log:?} {}", output_text(&output));
            assert_eq!(seen, [0o700], "{service} {directory}");
            store.holds("out", &files);
        }
        // A check of what is there knows where the keys are, so the directories are no use.
        *store.state.held.lock().unwrap() = None;
        store.state.log.lock().unwrap().clear();
        assert!(copy().capture_output().unwrap().status.success());
        let log = store.log();
        let listed = |what: &str| log.iter().any(|entry| entry == what);
        assert!(listed("LIST d/*") && !listed("LIST d/"), "{log:?}");
    }
}

/// A copy of a few objects that is repeated asks for one page each time, and not for
/// directories.
#[test]
fn a_repeated_copy_of_a_few_objects_takes_one_list_request() {
    let files: Vec<_> = (0..60)
        .map(|f| format!("d/p{:02}/{f:02}", f % 20))
        .collect();
    let store = listed(&files.iter().map(String::as_str).collect::<Vec<_>>(), 0);
    store.wait(10);
    let down = ["--from", "s3://bucket", "d", "--as", "out"];
    let up = ["out", "--to", "s3://bucket", "--as", "up"];
    for (args, more) in [
        (down, &[][..]),
        (down, &["--prune"]),
        (up, &[]),
        (up, &["--prune"]),
    ] {
        for run in 0..3 {
            let mut command = store.command(&[&args[..], more].concat());
            let known = format!("{}=account.r2.cloudflarestorage.com", store.address);
            command.env("SYQ_TEST_S3_KNOWN_AS", known);
            store.state.log.lock().unwrap().clear();
            let output = command.capture_output().unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            let log = store.log();
            let lists = log.iter().filter(|entry| entry.starts_with("LIST"));
            let first = more.is_empty() && run == 0;
            let lists = lists.count();
            assert!(
                first || lists == 1,
                "{args:?} {more:?} {run}: {lists} in {log:?}"
            );
            store.wait(10);
        }
    }
}

/// The marker of that directory can have another name, which only the first page shows.
#[test]
fn a_directory_is_never_more_open_than_another_marker_of_it() {
    let files: Vec<_> = (0..40).map(|f| format!("d/p{f:02}/f")).collect();
    let files: Vec<_> = files.iter().map(String::as_str).collect();
    for marker in ["d//", "d/./"] {
        let store = listed(&files, 0);
        store.put(marker, b"", &PRIVATE);
        let first = std::sync::OnceLock::new();
        store.hold_all(move |_, request, from| {
            let asked = first.get_or_init(std::time::Instant::now);
            request != "LIST d/*" || from.is_some() || asked.elapsed() > Duration::from_millis(300)
        });
        let mut command = store.command(&["--from", "s3://bucket", "d", "--as", "out"]);
        let known = format!("{}=account.r2.cloudflarestorage.com", store.address);
        command.env("SYQ_TEST_S3_KNOWN_AS", known);
        let (output, seen) = modes_of(&store, "out", command);
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(seen, [0o700], "{marker}");
        store.holds("out", &files);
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
/// directory gets what the marker asks for as well, and keeps what it inherited. It
/// is as new to a condition as it would be otherwise.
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
        let new = "--copy-if=not dst.exists";
        store.cp(&["--from", "s3://bucket", "d", new, "--as", "out"]);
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

/// `syq find` can start over if the first page is out of order. It has printed nothing
/// by then, not even a marker.
#[test]
fn a_find_starts_over_after_a_first_page_in_another_order() {
    let keys = ["d/z", "d/p/", "d/a", "d/b"];
    let store = listed(&keys, 2);
    store.put("d/p/", b"", &[]);
    *store.state.order.lock().unwrap() = keys.to_vec();
    let mut find = store.command_of("find", &["--on", "s3://bucket", "d/"]);
    let output = find.capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let mut found: Vec<_> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .collect();
    found.sort_unstable();
    assert_eq!(found, ["d/a", "d/b", "d/p", "d/z"]);
}

/// Once the order has turned out wrong, the marker of another directory can come before
/// that of the one around it. That is then not made before its marker is known.
#[test]
fn a_directory_is_never_more_open_than_a_marker_that_comes_after_one_in_it() {
    // Nothing is copied of one that is left out.
    let left_out = ["d/a", "d/p/q/skip", "d/z", "d/p/q/", "d/b", "d/p/"];
    open_directory(&["d/a", "d/z", "d/p/q/", "d/b", "d/p/"], 2);
    open_directory(&left_out, 3);
}
fn open_directory(order: &[&'static str], page: usize) {
    let store = listed(order, page);
    store.put("d/p/q/", b"", &PRIVATE);
    store.put("d/p/", b"", &PRIVATE);
    *store.state.order.lock().unwrap() = order.to_vec();
    let (waits, out) = (std::sync::OnceLock::new(), store.path("out"));
    store.hold_all(move |state, _, from| {
        // What begins then has the time to.
        let again = state.starts.load(Ordering::Relaxed) > 1;
        let waited = || waits.get_or_init(std::time::Instant::now).elapsed();
        (from.is_none() || out.join("z").exists())
            && (!again || waited() > Duration::from_millis(200))
    });
    let some = "--where=src.name != 'skip'";
    let args = ["--from", "s3://bucket", "d", some, "--as", "out"];
    let (output, seen) = modes(&store, "out/p", &args);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(seen, [0o700], "{order:?}");
    store.holds("out", &["d/a", "d/b", "d/z"]);
}

/// If only one page is out of order, it does not matter how much of it came first.
#[test]
fn a_find_takes_an_only_page_in_any_order() {
    let mut keys: Vec<_> = (0..1000).map(|i| format!("d/{i:03}")).collect();
    keys.swap(700, 701);
    let keys: &[&'static str] = &keys.into_iter().map(|key| &*key.leak()).collect::<Vec<_>>();
    let store = listed(keys, 0);
    *store.state.order.lock().unwrap() = keys.to_vec();
    let mut find = store.command_of("find", &["--on", "s3://bucket", "d/"]);
    let output = find.capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(output.stdout.split(|byte| *byte == b'\n').count(), 1001);
}

/// What it has printed cannot be taken back. Then it stops, and the user hears why.
#[test]
fn a_find_that_has_printed_tells_of_a_later_page_in_another_order() {
    let keys = ["d/a", "d/b", "d/z", "d/c"];
    let store = listed(&keys, 2);
    *store.state.order.lock().unwrap() = keys.to_vec();
    let mut find = store.command_of("find", &["--on", "s3://bucket", "d/"]);
    let output = find.capture_output().unwrap();
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        String::from_utf8_lossy(&output.stdout).starts_with("d/a\nd/b\n"),
        "{text}"
    );
    let link = "https://report.syq.christmas/#event=s3-listing-order&at=src/s3/find.rs:";
    assert_eq!(text.matches(link).count(), 1, "{text}");
    assert!(!text.contains("Listing again"), "{text}");
}

/// Also if nothing can be listed any more once the order has turned out wrong.
#[test]
fn a_marker_that_comes_late_counts_even_if_the_listing_cannot_start_over() {
    for order in [
        ["d/a", "d/p/f", "d/p/", "d/z"],
        ["d/a", "d/p/f", "d/p//", "d/z"],
    ] {
        cannot_start_over(late(&order, 2));
    }
}
fn cannot_start_over(store: Store) {
    let first = store.state.held.lock().unwrap().clone().unwrap();
    store.hold_all(move |state, request, from| {
        if request == "LIST d/*" && from.is_none() {
            let again = state.starts.load(Ordering::Relaxed) > 0;
            state.unlisted.store(again, Ordering::Relaxed);
        }
        first(state, request, from)
    });
    let output = store.run(&["--from", "s3://bucket", "d", "--as", "out"]);
    let text = output_text(&output);
    assert!(
        !output.status.success() && text.contains("AccessDenied"),
        "{text}"
    );
    let found = std::fs::metadata(store.path("out/p")).unwrap();
    assert_eq!(found.mode() & 0o777, 0o700, "{text}");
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

/// A service lists in another order what comes after a key, or refuses that. Then the
/// listing starts over, or goes on without. Nothing is copied or counted twice. Once the
/// order has turned out wrong, what the copy did not have yet waits for all markers.
#[test]
fn a_listing_that_starts_over_copies_nothing_twice() {
    for backwards in [true, false] {
        for ceph in [false, true] {
            starts_over(backwards, ceph);
        }
    }
}
fn starts_over(backwards: bool, ceph: bool) {
    let directories = (0..40).flat_map(|d| (0..80).map(move |f| format!("d/e{d:02}/{f:02}")));
    let keys: Vec<_> = ["d/a".into(), "d/b".into()]
        .into_iter()
        .chain(directories)
        .collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let mut store = listed(&keys, 0);
    if ceph {
        // Its order only shows with the first page.
        store.ordered = "0";
        *store.state.server.lock().unwrap() = "Ceph Object Gateway (squid)";
    }
    let state = &store.state;
    state.backwards.store(backwards, Ordering::Relaxed);
    state.from_start_only.store(!backwards, Ordering::Relaxed);
    // Some of it takes longer. What is listed meanwhile could be copied.
    let (waits, early) = (std::sync::OnceLock::new(), Arc::new(AtomicBool::new(false)));
    let copies = early.clone();
    store.hold_all(move |state, request, _| {
        if request != "LIST d/e2*" {
            return true;
        }
        let log = state.log.lock().unwrap();
        let copied = log.iter().any(|entry| entry.starts_with("GET d/e3"));
        copies.fetch_or(copied, Ordering::Relaxed);
        waits.get_or_init(std::time::Instant::now).elapsed() > Duration::from_millis(200)
    });
    let some = "--where=src.name = 'a' or src.path glob '**/e0?/79' or src.path glob '**/e3?/79'";
    let counts = store.cp(&["--from", "s3://bucket", "d", some, "--as", "out"]);
    // The user hears of it, once.
    let said = store.said.lock().unwrap().clone();
    let warned = said.matches("in another order than syq relies on").count();
    assert_eq!(warned, usize::from(backwards), "{said}");
    let link = "https://report.syq.christmas/#event=s3-listing-order&at=src/s3/client.rs:";
    assert_eq!(said.matches(link).count(), warned, "{said}");
    assert_eq!(said.matches("&service=other&").count(), warned, "{said}");
    let log = store.log();
    let whole = log.iter().filter(|entry| *entry == "LIST d/*").count();
    let starts = store.state.starts.load(Ordering::Relaxed);
    assert!(whole > 1, "{log:?}");
    assert_eq!(starts > 1, backwards, "{starts} listings");
    assert!(!early.load(Ordering::Relaxed), "{log:?}");
    assert_eq!(log.iter().any(|entry| entry == "LIST d/e2*"), backwards);
    let copied = (0..10).chain(30..40).map(|d| format!("d/e{d:02}/79"));
    let copied: Vec<_> = copied.collect();
    let copied: Vec<_> = copied.iter().map(String::as_str).chain(["d/a"]).collect();
    assert_eq!(asked(&counts, "GET"), copied.len());
    store.holds("out", &copied);
    let said = store.said.lock().unwrap().clone();
    assert!(said.contains("3,181"), "{said}");
}

/// Ranges rely on the order of the keys, so they are for services that are known to
/// keep to one. What `syq find` has printed cannot be taken back, so there it has to
/// be certain.
#[test]
fn listings_are_in_ranges_only_where_the_order_is_known() {
    let keys: Vec<_> = (0..3000).map(|f| format!("d/{f:04}")).collect();
    let store = listed(&keys.iter().map(String::as_str).collect::<Vec<_>>(), 0);
    store.state.slow.store(20, Ordering::Relaxed);
    for (service, copies, finds) in [
        ("s3.example.com", false, false),
        ("storage.googleapis.com", true, true),
        ("t3.storage.dev", true, true),
        ("s3.eu-central-003.backblazeb2.com", true, true),
        ("account.r2.cloudflarestorage.com", true, false),
        ("r2.cloudflarestorage.com.example.com", false, false),
        ("notgoogleapis.com", false, false),
    ] {
        let copy = ["--dry-run", "--from", "s3://bucket", "d", "--as", "out"];
        let find = ["--on", "s3://bucket", "d"];
        for (name, args, ranges) in [("cp", &copy[..], copies), ("find", &find, finds)] {
            store.state.after_key.store(0, Ordering::Relaxed);
            let mut command = store.command_of(name, args);
            let known = format!("{}={service}", store.address);
            command.env("SYQ_TEST_S3_KNOWN_AS", known);
            let output = command.capture_output().unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            let asked = store.state.after_key.load(Ordering::Relaxed);
            assert_eq!(asked > 0, ranges, "{name} {service}: {asked}");
            if name == "find" {
                let printed = String::from_utf8_lossy(&output.stdout);
                let printed: std::collections::BTreeSet<_> = printed.lines().collect();
                assert!(printed.iter().eq(&keys), "{service}: {}", printed.len());
            }
        }
    }
}

/// Also when the listing has to start over: it first waits for what it has asked.
#[test]
fn a_request_limit_holds_for_a_listing_that_starts_over_beside_copies() {
    let keys: Vec<_> = (0..4000).map(|f| format!("d/{f:04}")).collect();
    let store = listed(&keys.iter().map(String::as_str).collect::<Vec<_>>(), 0);
    store.state.slow.store(40, Ordering::Relaxed);
    store.state.backwards.store(true, Ordering::Relaxed);
    let some = "--where=src.path glob '**/0[0-3]*'";
    let limit = "--resource-limits=s3-requests=4";
    let counts = store.cp(&["--from", "s3://bucket", "d", some, limit, "--as", "out"]);
    assert_eq!(asked(&counts, "GET"), 400);
    assert!(store.state.starts.load(Ordering::Relaxed) > 1);
    assert_eq!(store.state.most.load(Ordering::Relaxed), 4);
}

/// A listing in ranges relies on the order of keys, which most services do not document.
/// So before pruning deletes the copy of an object that was not listed, the source is
/// listed once more in another way. If that shows it, nothing is deleted.
#[test]
fn pruning_deletes_nothing_that_the_source_still_has() {
    for (documented, checks) in [("0", true), ("1", false)] {
        let keys: Vec<_> = (0..1500).map(|f| format!("d/{f:04}")).collect();
        let keys: Vec<_> = keys.iter().map(String::as_str).collect();
        // One has a name with an accent, and one is the marker of a directory.
        let keys = [&keys[..], &["d/e\u{301}", "d/private//"]].concat();
        for missed in ["d/0700", "d/e\u{301}", "d/private//"] {
            let store = listed_in(documented, &keys, 0);
            store.put("d/private//", b"", &PRIVATE);
            let copy = ["--from", "s3://bucket", "d", "--as", "out"];
            store.cp(&copy);
            let local = store.path(&format!("out/{}", missed[2..].trim_end_matches('/')));
            let extra = store.path("out/old/extra");
            let state = &store.state;
            state.unlisted_once.store(true, Ordering::Relaxed);
            let prune = |more: &[&str]| {
                state.starts.store(0, Ordering::Relaxed);
                let output = store.run(&[&copy[..], &["--prune"], more].concat());
                let listings = state.starts.load(Ordering::Relaxed);
                (output.status.success(), output_text(&output), listings)
            };
            // With nothing to delete, one listing is enough.
            let (done, text, listings) = prune(&[]);
            assert!(done && listings == 1, "{listings} {text}");

            std::fs::create_dir(store.path("out/old")).unwrap();
            std::fs::write(&extra, "x").unwrap();
            *state.unlisted_key.lock().unwrap() = Some(missed);
            for more in [&["--dry-run"][..], &["--prune-before"], &[]] {
                if more.is_empty() && !checks {
                    continue;
                }
                let (done, text, listings) = prune(more);
                let case = format!("{missed} {more:?} {listings} {text}");
                assert_eq!(done, !checks, "{case}");
                assert_eq!(listings, 1 + usize::from(checks), "{case}");
                assert_eq!(text.contains("nothing was deleted"), checks, "{case}");
                let left = checks || more.contains(&"--dry-run");
                assert_eq!((local.exists(), extra.exists()), (left, left), "{case}");
            }
            // What is really gone is deleted.
            *state.unlisted_key.lock().unwrap() = None;
            let (done, text, _) = prune(&[]);
            assert!(done && !extra.exists() && local.exists(), "{text}");
        }
    }
}

/// The same for a copy between buckets. There an object can have the name of a directory,
/// and keeping the one says nothing about the other.
#[test]
fn pruning_a_bucket_deletes_nothing_that_the_source_still_has() {
    let keys: Vec<_> = (0..1200).map(|f| format!("backup/tree/{f:04}")).collect();
    let store = listed(&keys.iter().map(String::as_str).collect::<Vec<_>>(), 0);
    let prune = ["--srcs-in", "backup/tree", "--prune"];
    store.between(&prune);
    store.put("copy/0700/below", b"x", &[]);
    *store.state.unlisted_key.lock().unwrap() = Some("backup/tree/0700");
    store.state.unlisted_once.store(true, Ordering::Relaxed);
    store.state.starts.store(0, Ordering::Relaxed);
    let places = ["--into", "copy", "--to", "s3://bucket"];
    let output = store.run(&[&["--from", "s3://bucket"][..], &prune, &places].concat());
    let text = output_text(&output);
    let refused = !output.status.success() && text.contains("nothing was deleted");
    assert!(refused && text.contains("\"copy/0700\""), "{text}");
    // The fixture cannot delete several objects at once.
    *store.state.unlisted_key.lock().unwrap() = None;
    store.between(&[&prune[..], &["--dry-run"]].concat());
    let said = store.said.lock().unwrap().clone();
    assert!(said.contains("1 deletion planned"), "{said}");
}

/// So does a listing in ranges, those included that began before the first object
/// was copied.
#[test]
fn a_request_limit_holds_for_a_listing_in_ranges_beside_copies() {
    let directories = (0..40).flat_map(|d| (0..400).map(move |f| format!("d/e{d:02}/{f:03}")));
    let keys: Vec<_> = directories.collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    let store = listed(&keys, 0);
    store.state.slow.store(10, Ordering::Relaxed);
    // All pages but the first take long, until some of that one is copied.
    store.hold_all(|state, request, from| {
        let log = state.log.lock().unwrap();
        let reads = log.iter().filter(|entry| entry.starts_with("GET")).count();
        request != "LIST d/*" || from.is_none() || reads >= 8
    });
    // The first few of each directory.
    let some = "--where=src.path glob '**/00[0-7]'";
    let limit = "--resource-limits=s3-requests=4";
    let counts = store.cp(&["--from", "s3://bucket", "d", some, limit, "--as", "out"]);
    assert_eq!(asked(&counts, "GET"), 40 * 8);
    let ranges = store.state.after_key.load(Ordering::Relaxed);
    assert!(ranges > 2, "not in ranges: {ranges}");
    assert_eq!(store.state.most.load(Ordering::Relaxed), 4);
}

/// So does listing the destination to prune it, while the source's service has not yet
/// answered a request that the copy no longer needs.
#[test]
fn a_request_limit_holds_for_pruning_beside_a_late_answer() {
    let source = (0..1200).map(|f| format!("d/sub/{f:05}"));
    let there = (0..5400).map(|f| format!("copy/sub/{f:05}"));
    let keys: Vec<_> = source.chain(there).collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    for ways in WAYS {
        let store = listed_in(ways, &keys, 0);
        store.state.slow.store(20, Ordering::Relaxed);
        store.hold_all(|state, request, _| {
            let log = state.log.lock().unwrap();
            let pages = log.iter().filter(|entry| entry.starts_with("LIST copy/"));
            request != "LIST d/" || pages.count() >= 4
        });
        let prune = ["--prune-before", "--dry-run", "--where=src.name = '00000'"];
        let limit = "--resource-limits=s3-requests=3";
        store.between(&[&["--srcs-in", "d", limit][..], &prune].concat());
        let (log, most) = (store.log(), store.state.most.load(Ordering::Relaxed));
        assert!(log.iter().any(|entry| entry == "LIST d/"), "{ways} {log:?}");
        assert!(most <= 3, "{ways}: {most}");
    }
}

/// A large prefix gets more requests at a time than other listings, but not more than the
/// user allows.
#[test]
fn a_request_limit_holds_for_a_large_listing_in_ranges() {
    let keys: Vec<_> = (0..40_000).map(|f| format!("d/{f:05}")).collect();
    let store = listed(&keys.iter().map(String::as_str).collect::<Vec<_>>(), 0);
    store.state.slow.store(50, Ordering::Relaxed);
    std::fs::create_dir(store.path("new")).unwrap();
    std::fs::write(store.path("new/file"), "x").unwrap();
    let most = |name: &str, args: &[&str]| {
        store.state.most.store(0, Ordering::Relaxed);
        let output = store.command_of(name, args).capture_output().unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        store.state.most.load(Ordering::Relaxed)
    };
    let some = "--where=src.name = '00000'";
    let down = [
        "--dry-run",
        "--from",
        "s3://bucket",
        "d",
        some,
        "--as",
        "out",
    ];
    let find = ["--on", "s3://bucket", "d/", "--where", "name = '00000'"];
    let up = ["--dry-run", "--srcs-in", "new", "--to", "s3://bucket"];
    let up = [&up[..], &["--into", "d", "--prune"]].concat();
    let (limit, fixed) = ("--resource-limits", "--performance-tuning");
    for (name, args, limits, without) in [
        // One more looks up the name.
        ("cp", &down[..], &[limit, fixed][..], 65),
        ("find", &find, &[fixed], 64),
        ("cp", &up, &[limit, fixed], 33),
    ] {
        let found = most(name, args);
        assert!(found > 12 && found <= without, "{name} {args:?}: {found}");
        for option in limits {
            let limits = format!("{option}=s3-requests=12");
            let found = most(name, &[args, &[&limits]].concat());
            assert!(found <= 12, "{name} {args:?} {limits}: {found}");
        }
    }
}

/// Where a policy lets only the prefix itself be listed, `syq find` lists that one page
/// after another, also where it could list ranges.
#[test]
fn a_find_that_starts_over_with_one_request_lists_no_ranges() {
    let keys: Vec<_> = (0..4000)
        .map(|f| format!("d/e{}/{f:04}", f / 500))
        .collect();
    let store = listed(&keys.iter().map(String::as_str).collect::<Vec<_>>(), 0);
    *store.state.only.lock().unwrap() = Some("d/");
    store.state.slow.store(5, Ordering::Relaxed);
    let args = ["--on", "s3://bucket", "d/", "--where"];
    let mut find = store.command_of("find", &[&args[..], &["path glob 'd/e3/**'"]].concat());
    let output = find.capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    let found = String::from_utf8_lossy(&output.stdout);
    let objects = found.lines().filter(|path| path.len() > "d/e3".len());
    assert_eq!(objects.count(), 500, "{found}");
    assert_eq!(store.state.after_key.load(Ordering::Relaxed), 0);
}

/// Checking the name and requesting the first page take a slot each.
#[test]
fn a_request_limit_of_one_includes_the_check_of_a_directory_name() {
    check_one_slot("--src-dir=one", "--as");
    check_one_slot("--srcs-in=one", "--into");
}

fn check_one_slot(source: &str, placement: &str) {
    let store = Store::new();
    store.put("one/file", b"x", &[]);
    let args = ["--from", "s3://bucket", source, placement, "copies"];
    store.setup_copy(&args);
    store.state.slow.store(25, Ordering::Relaxed);
    for limit in [
        "--resource-limits=s3-requests=1",
        "--performance-tuning=s3-requests=1",
    ] {
        store.state.most.store(0, Ordering::Relaxed);
        store.cp(&[&args[..], &[limit]].concat());
        let log = store.log();
        assert!(log.iter().any(|name| name == "HEAD one"), "{log:?}");
        assert!(log.iter().any(|name| name == "LIST one/*"), "{log:?}");
        assert_eq!(
            store.state.most.load(Ordering::Relaxed),
            1,
            "{source} {limit}: {log:?}"
        );
    }
}

/// The service can still be working on a request to learn the directory
/// names when the last page has shown all the objects under the first name.
#[test]
fn a_late_directory_answer_still_counts_against_the_request_limit() {
    for limit in [
        "--performance-tuning=s3-requests=3",
        "--resource-limits=s3-requests=3",
    ] {
        let store = Store::new();
        // Two short pages, too few keys to note where to divide them.
        store.state.page.store(120, Ordering::Relaxed);
        for root in ["one", "two"] {
            for dir in ["a", "b"] {
                for i in 0..100 {
                    store.put(&format!("{root}/{dir}/{i:05}"), b"x", &[]);
                }
            }
        }
        store.put("small/file", b"x", &[]);
        store.wait(10);
        let args = [
            "--from",
            "s3://bucket",
            "--src-dirs",
            "one",
            "two",
            "small",
            "--into",
            "copies",
        ];
        store.setup_copy(&args);
        store.state.slow.store(25, Ordering::Relaxed);
        // Delay the delimiter request, leaving the recursive pages free to
        // finish. Three more requests can be ready as soon as they do.
        let started = AtomicBool::new(false);
        store.hold_all(move |state, request, from| {
            // Arrange for the last recursive page to arrive first, even
            // if the mock service accepted the two requests out of order.
            if request == "LIST one/*" && from.is_some() {
                return started.load(Ordering::Relaxed);
            }
            if request != "LIST one/" {
                return true;
            }
            started.store(true, Ordering::Relaxed);
            // The first page of two/ can come early. Its continuation
            // needs a slot after one/ has finished its recursive listing.
            let log = state.log.lock().unwrap();
            log.iter().filter(|name| *name == "LIST one/*").count() >= 2
                && log.iter().filter(|name| *name == "LIST two/*").count() >= 2
        });
        store.state.most.store(0, Ordering::Relaxed);
        let counts = store.cp(&[&args[..], &[limit]].concat());
        assert_eq!(asked(&counts, "GET"), 0);
        // The copy can finish before the service writes its last answer.
        // This service logs a request after releasing the hold.
        let until = std::time::Instant::now() + Duration::from_secs(3);
        while !store.log().iter().any(|name| name == "LIST one/")
            && std::time::Instant::now() < until
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        let most = store.state.most.load(Ordering::Relaxed);
        assert!(most <= 3, "{limit}: {most}, {:?}", store.log());
        let log = store.log();
        let delayed = log.iter().filter(|name| *name == "LIST one/").count();
        assert_eq!(delayed, 1, "{limit}: {log:?}");
    }
}

/// A copy that knows its directories from an earlier one begins before it has
/// listed them all, too.
#[test]
fn a_download_that_knows_its_directories_begins_before_they_are_listed() {
    for divides in WAYS {
        let directories = (0..3).flat_map(|d| (0..700).map(move |f| format!("d/e{d}/{f:03}")));
        let keys: Vec<_> = directories.collect();
        let keys: Vec<_> = keys.iter().map(String::as_str).collect();
        let store = listed_in(divides, &keys, 500);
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

/// A download begins with the first objects of a page, while the rest is on its way.
/// From then on, that page counts, too.
#[test]
fn a_download_begins_within_the_first_page_and_keeps_to_a_request_limit() {
    // Also if that is the only one.
    for count in [1500, 300] {
        let keys: Vec<_> = (0..count).map(|f| format!("d/{f:04}")).collect();
        let store = listed(&keys.iter().map(String::as_str).collect::<Vec<_>>(), 0);
        store.state.slow.store(5, Ordering::Relaxed);
        store.state.halves.store(16, Ordering::Relaxed);
        let some = "--where=src.path glob '**/00*'";
        let limit = "--resource-limits=s3-requests=4";
        let counts = store.cp(&["--from", "s3://bucket", "d", some, limit, "--as", "out"]);
        assert_eq!(asked(&counts, "GET"), 100);
        assert_eq!(store.state.most.load(Ordering::Relaxed), 4);
    }
}

/// Ceph, which many storage providers run, shows with the first page that it is that. Then
/// the rest is listed in ranges. An earlier copy has noted it.
#[test]
fn a_service_that_turns_out_to_be_ceph_is_listed_in_ranges() {
    let keys: Vec<_> = (0..6000).map(|f| format!("d/{f:04}")).collect();
    let keys: Vec<_> = keys.iter().map(String::as_str).collect();
    for (server, ceph) in [
        ("Ceph Object Gateway (squid)", true),
        ("tx00000c10b4c2d9542a427-006b37d306-9b2a60e3-zone-1", true),
        ("tx00000c10b4c2d9542a427-006b37d306", false),
        ("MinIO", false),
    ] {
        let mut store = listed(&keys, 0);
        store.ordered = "0";
        *store.state.server.lock().unwrap() = server;
        let after = || store.state.after_key.swap(0, Ordering::Relaxed);
        // A look whether the directory is there can tell, too.
        let whole: Vec<_> = ["d"].into_iter().chain(keys.iter().copied()).collect();
        for (at, all) in [
            (&["--on", "s3://bucket", "d/"][..], &keys),
            (&["--on", "s3://bucket"], &whole),
        ] {
            let output = store.command_of("find", at).capture_output().unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            let mut found: Vec<_> = std::str::from_utf8(&output.stdout)
                .unwrap()
                .lines()
                .collect();
            found.sort_unstable();
            assert_eq!((&found, after() > 0), (all, ceph), "{server}");
        }

        let some = "--where=src.path glob '**/??00'";
        let args = ["--from", "s3://bucket", "d", some, "--as", "out"];
        store.cp(&args);
        assert_eq!(after() > 0, ceph, "{server}");
        // All parts at once, without a look at the first page.
        store.cp(&args);
        let after = after();
        assert_eq!(after > 20, ceph, "{server}: {after}");
        // Before something is deleted, all is listed again, as the order is not documented.
        std::fs::write(store.path("out/extra"), "x").unwrap();
        store.state.starts.store(0, Ordering::Relaxed);
        store.cp(&[&args[..], &["--prune"]].concat());
        assert!(!store.path("out/extra").exists());
        let listings = store.state.starts.load(Ordering::Relaxed);
        assert_eq!(listings, 1 + usize::from(ceph), "{server}");
        // Another service can be there later. Its first answers show that.
        *store.state.server.lock().unwrap() = "MinIO";
        store.put("d/x000", b"d/x000", &[]);
        store.state.after_key.store(0, Ordering::Relaxed);
        store.cp(&args);
        assert!(store.path("out/x000").exists());
        store.state.after_key.store(0, Ordering::Relaxed);
        store.cp(&args);
        assert_eq!(store.state.after_key.load(Ordering::Relaxed), 0);
    }
}

/// How a move runs its copy.
const MOVES: &str = "--compare-contents";

/// Pruning needs the whole plan, several sources are all looked up first, a preview
/// begins nothing, and a move removes the sources that its copy has found.
#[test]
fn other_downloads_list_everything_first() {
    let options = [&["--prune"][..], &["other"], &["--dry-run"], &[MOVES]];
    for options in options {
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
