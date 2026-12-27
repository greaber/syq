//! `syq map` of a bucket path whose store documents byte order, and copies
//! between buckets that plan as they read a mapping
//! (`s3::transfer::streaming::mapped`), between two services and inside one.
use super::*;
use std::io::Write as _;

#[path = "../../support/inherit.rs"]
mod inherit;

/// Lets a debug build take a loopback server to list in documented byte
/// order, as AWS does.
const DOCUMENTED: (&str, &str) = ("SYQ_TEST_S3_DIVIDE_LISTINGS", "1");
/// Makes a debug build say how a copy between buckets plans.
const REPORT_PLAN: (&str, &str) = ("SYQ_TEST_S3_REPORT_PLAN", "1");
/// Makes a debug build list everything before copying.
const LIST_FIRST: (&str, &str) = ("SYQ_TEST_S3_LIST_FIRST", "1");
/// The entries a debug build checks a mapping whole up to, and looks back
/// over in a larger one, in place of 65,536.
const WINDOW: &str = "SYQ_TEST_S3_MAPPING_WINDOW";

/// Where a copy's two buckets are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// Two services: this machine relays each object.
    Relay,
    /// One service, which copies each object itself.
    Server,
}
const ROUTES: [Route; 2] = [Route::Relay, Route::Server];

/// The metadata syq stores with a symlink.
const LINK: &[(&str, &str)] = &[
    ("x-amz-meta-syq-format", "1"),
    ("x-amz-meta-syq-kind", "symlink"),
    ("x-amz-meta-syq-mode", "511"),
    ("x-amz-meta-syq-uid", "1000"),
    ("x-amz-meta-syq-gid", "1000"),
    ("x-amz-meta-syq-mtime", "1700000000"),
    ("x-amz-meta-syq-mtime-nsec", "0"),
];

/// Files whose names sort around the `/` of a directory.
const FILES: &[Seed<'static>] = &[
    ("data", "other/x", b"outside", &[]),
    ("data", "tree/a", b"aaaa", &[]),
    ("data", "tree/a-b", b"x", &[]),
    ("data", "tree/a.txt", b"alpha", &[]),
    ("data", "tree/b/one", b"1", &[]),
    ("data", "tree/b/two", b"22", &[]),
    ("data", "tree/d/file", b"dddd", &[]),
    ("data", "tree/z", b"zz", &[]),
];

/// The same, with directory markers and a symlink.
const TREE: &[Seed<'static>] = &[
    ("data", "other/x", b"outside", &[]),
    ("data", "tree/a", b"aaaa", &[]),
    ("data", "tree/a-b", b"x", &[]),
    ("data", "tree/a.txt", b"alpha", &[]),
    ("data", "tree/b/", b"", &[]),
    ("data", "tree/b/one", b"1", &[]),
    ("data", "tree/b/two", b"22", &[]),
    ("data", "tree/c/", b"", &[]),
    ("data", "tree/d/deep/", b"", &[]),
    ("data", "tree/d/file", b"dddd", &[]),
    ("data", "tree/link", b"target", LINK),
    ("data", "tree/z", b"zz", &[]),
];

/// The paths of [`FILES`] beneath `tree`, with their sizes.
const SIZES: [(&str, u64); 7] = [
    ("a", 4),
    ("a-b", 1),
    ("a.txt", 5),
    ("b/one", 1),
    ("b/two", 2),
    ("d/file", 4),
    ("z", 2),
];

/// A mapping line that copies `src` to `dst`, with other `fields`.
fn entry(src: &str, dst: &str, fields: serde_json::Value) -> String {
    let mut entry = serde_json::json!({
        "src": {"encoding": "utf-8", "value": src},
        "dst": {"encoding": "utf-8", "value": dst},
    });
    for (name, value) in fields.as_object().unwrap() {
        entry[name] = value.clone();
    }
    format!("{entry}\n")
}

/// A mapping line that copies `path` to the same path.
fn line(path: &str, fields: serde_json::Value) -> String {
    entry(path, path, fields)
}

/// A line that gives the object's size, as `syq map --include size` does.
fn sized(path: &str, size: u64) -> String {
    line(path, serde_json::json!({ "size": size }))
}

/// A mapping of [`FILES`] with their sizes.
fn sizes() -> String {
    SIZES
        .iter()
        .map(|(path, size)| sized(path, *size))
        .collect()
}

/// The two ends of a copy from the `data` bucket's `tree` to the `backup`
/// bucket's.
struct Ends {
    route: Route,
    temp: std::path::PathBuf,
    source: Store,
    destination: Store,
}

impl Ends {
    fn new(route: Route, temp: &Path, source: &[Seed<'_>], destination: &[Seed<'_>]) -> Self {
        // A service that copies inside itself holds both buckets.
        let (source, destination) = match route {
            Route::Relay => (
                Store::start("source-key", source),
                Store::start("destination-key", destination),
            ),
            Route::Server => {
                let objects: Vec<Seed<'_>> = source.iter().chain(destination).copied().collect();
                (
                    Store::start("source-key", &objects),
                    Store::start("destination-key", &[]),
                )
            }
        };
        Self {
            route,
            temp: temp.to_owned(),
            source,
            destination,
        }
    }

    /// The service that holds the destination bucket.
    fn holder(&self) -> &Store {
        match self.route {
            Route::Relay => &self.destination,
            Route::Server => &self.source,
        }
    }

    fn command(&self) -> Command {
        let mut command = syq(&self.temp);
        configure(&mut command, &self.source, &self.destination);
        command
            .env(DOCUMENTED.0, DOCUMENTED.1)
            .env(REPORT_PLAN.0, REPORT_PLAN.1);
        command
    }

    /// A copy of what `mapping` names beneath `tree`.
    fn copy(&self, mapping: Option<&str>, options: &[&str]) -> Command {
        let to = match self.route {
            Route::Relay => "dst://backup",
            Route::Server => "src://backup",
        };
        let mut command = self.command();
        command
            .args(["cp", "--no-progress", "--from", "src://data", "-C", "tree"])
            .args(mapping.map_or(["--mapping-fd", "0"], |file| ["--mapping", file]))
            .args(["--to", to, "--into", "tree"])
            .args(options);
        command
    }

    /// Copy what the mapping `lines` names: from a file, or from standard
    /// input.
    fn cp(&self, lines: &str, stdin: bool, options: &[&str]) -> Output {
        let file = self.temp.join("mapping.ndjson");
        std::fs::write(&file, lines).unwrap();
        if stdin {
            from_stdin(&mut self.copy(None, options), &file)
        } else {
            self.copy(Some("mapping.ndjson"), options)
                .capture_output()
                .unwrap()
        }
    }

    /// What `syq map` writes for the `data` bucket with `arguments`.
    fn map(&self, arguments: &[&str]) -> Output {
        self.command()
            .args(["map", "--from", "src://data"])
            .args(arguments)
            .capture_output()
            .unwrap()
    }

    /// The destination bucket's keys beneath `tree`, with their contents
    /// and whether syq recorded each as a symlink.
    fn copied(&self) -> BTreeMap<String, (Vec<u8>, bool)> {
        let state = self.holder().state.lock().unwrap();
        state
            .objects
            .iter()
            .filter(|((bucket, _), _)| bucket == "backup")
            .map(|((_, key), stored)| {
                let link = stored
                    .headers
                    .get("x-amz-meta-syq-kind")
                    .is_some_and(|kind| kind == "symlink");
                (key.clone(), (stored.body.clone(), link))
            })
            .collect()
    }

    /// The requests about the source bucket.
    fn asked_of_source(&self) -> Vec<Request> {
        self.source
            .log()
            .into_iter()
            .filter(|request| request.bucket == "data")
            .collect()
    }

    fn clear_logs(&self) {
        self.source.clear_log();
        self.destination.clear_log();
    }
}

/// Run `command` with `file` as its standard input.
fn from_stdin(command: &mut Command, file: &Path) -> Output {
    command
        .stdin(std::fs::File::open(file).unwrap())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn_guarded()
        .unwrap()
        .wait_with_output()
        .unwrap()
}

fn lists(request: &Request) -> bool {
    request.query.contains_key("list-type")
}

/// Whether a request reads an object's contents.
fn reads(request: &Request) -> bool {
    request.method == "GET"
        && !request.key.is_empty()
        && request.query.keys().all(|name| name == "x-id")
}

/// The keys asked about with a HEAD, in order.
fn heads(requests: &[Request]) -> Vec<String> {
    let mut keys: Vec<String> = requests
        .iter()
        .filter(|request| request.method == "HEAD" && !request.key.is_empty())
        .map(|request| request.key.clone())
        .collect();
    keys.sort();
    keys
}

fn planned_as_it_read(output: &Output) -> bool {
    output_text(output).contains("test hook: copy plans as it reads its mapping")
}

/// The contents of [`FILES`] beneath `tree`, as a copy leaves them.
fn files_copied() -> BTreeMap<String, (Vec<u8>, bool)> {
    FILES
        .iter()
        .filter(|(_, key, _, _)| key.starts_with("tree/"))
        .map(|(_, key, body, _)| ((*key).to_owned(), (body.to_vec(), false)))
        .collect()
}

/// A tree of `directories` directories of `files` files each, with names
/// that sort around the `/` of a directory.
fn wide(directories: usize, files: usize) -> Vec<(String, Vec<u8>)> {
    let mut objects = Vec::new();
    for directory in 0..directories {
        objects.push((format!("tree/d{directory:03}"), b"file".to_vec()));
        objects.push((format!("tree/d{directory:03}.txt"), b"t".to_vec()));
        for file in 0..files {
            objects.push((
                format!("tree/d{directory:03}/sub/f{file:03}"),
                vec![b'x'; file % 7],
            ));
        }
        objects.push((format!("tree/d{directory:03}/sub/empty/"), Vec::new()));
    }
    objects
}

fn seeds(objects: &[(String, Vec<u8>)]) -> Vec<Seed<'_>> {
    objects
        .iter()
        .map(|(key, body)| ("data", key.as_str(), body.as_slice(), &[][..]))
        .collect()
}

fn assert_map_documented_order_matches_paged(
    objects: &[(String, Vec<u8>)],
    page: Option<usize>,
    selector: &[&str],
    include: &[&str],
) {
    let temp = crate::test_support::tempdir().unwrap();
    let ends = Ends::new(Route::Relay, temp.path(), &seeds(objects), &[]);
    {
        // How far a long listing is divided depends on when it learns
        // the directories: here, while most of it is still ahead.
        let mut faults = ends.source.faults.lock().unwrap();
        faults.page_size = page;
        faults.directories_before_third_page = (objects.len() == 12_000).then(Default::default);
    }
    let arguments = [selector, include].concat();
    let ordered = ends.map(&arguments);
    ends.source
        .faults
        .lock()
        .unwrap()
        .directories_before_third_page = None;
    assert!(ordered.status.success(), "{}", output_text(&ordered));
    let starts: Vec<String> = ends
        .asked_of_source()
        .iter()
        .filter_map(|request| request.query.get("start-after").cloned())
        .collect();
    ends.clear_logs();
    // Without the documented order, one page after another.
    let paged = ends
        .command()
        .env_remove(DOCUMENTED.0)
        .args(["map", "--from", "src://data"])
        .args(&arguments)
        .capture_output()
        .unwrap();
    assert!(paged.status.success(), "{}", output_text(&paged));
    assert!(!ends
        .asked_of_source()
        .iter()
        .any(|request| request.query.contains_key("start-after")));
    assert_eq!(
        String::from_utf8_lossy(&ordered.stdout),
        String::from_utf8_lossy(&paged.stdout),
        "{selector:?} {include:?}"
    );
    let entries = ordered.stdout.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(entries, objects.len(), "{selector:?}");
    // The listing goes on with its first page's continuation
    // token, and a long one starts ranges ahead, each after a
    // directory's name: never after a key it has read.
    assert!(
        starts.iter().all(|start| start.ends_with('/')),
        "{starts:?}"
    );
    if objects.len() == 12_000 {
        assert!(starts.len() >= 2, "{starts:?}");
    }
}

fn long_documented_order_tree() -> Vec<(String, Vec<u8>)> {
    // Forty directories of three hundred objects: twelve full pages of keys,
    // which a listing in a documented order divides into ranges.
    (0..40)
        .flat_map(|d| (0..300).map(move |f| (format!("tree/d{d:02}/f{f:03}"), b"x".to_vec())))
        .collect()
}

#[test]
fn map_lists_a_documented_order_in_ranges_and_writes_the_same_mapping_long_plain() {
    let long = long_documented_order_tree();
    assert_map_documented_order_matches_paged(&long, None, &["--srcs-in", "tree"], &[]);
}

#[test]
fn map_lists_a_documented_order_in_ranges_and_writes_the_same_mapping_long_with_metadata() {
    let long = long_documented_order_tree();
    assert_map_documented_order_matches_paged(
        &long,
        None,
        &["--srcs-in", "tree"],
        &["--include", "size,s3_last_modified"],
    );
}

#[test]
fn map_lists_a_documented_order_in_ranges_and_writes_the_same_mapping_named_prefix() {
    let objects = wide(3, 400);
    for include in [&[][..], &["--include", "size,s3_last_modified"][..]] {
        assert_map_documented_order_matches_paged(&objects, None, &["tree"], include);
    }
}

#[test]
fn map_lists_a_documented_order_in_ranges_and_writes_the_same_mapping_many_small_pages() {
    let objects = wide(40, 30);
    for include in [&[][..], &["--include", "size,s3_last_modified"][..]] {
        assert_map_documented_order_matches_paged(
            &objects,
            Some(7),
            &["--srcs-in", "tree"],
            include,
        );
    }
}

#[test]
fn map_lists_a_documented_order_in_ranges_and_writes_the_same_mapping_single_small_page() {
    let objects = wide(1, 5);
    for include in [&[][..], &["--include", "size,s3_last_modified"][..]] {
        assert_map_documented_order_matches_paged(
            &objects,
            Some(7),
            &["--srcs-in", "tree"],
            include,
        );
    }
}

#[test]
fn map_lists_a_documented_order_in_ranges_and_writes_the_same_mapping_src_dir_small_pages() {
    let objects = wide(60, 2);
    for include in [&[][..], &["--include", "size,s3_last_modified"][..]] {
        assert_map_documented_order_matches_paged(
            &objects,
            Some(3),
            &["--src-dir", "tree"],
            include,
        );
    }
}

#[test]
fn map_finds_an_object_and_its_marker_however_it_lists() {
    let temp = crate::test_support::tempdir().unwrap();
    // `a` and the marker `a/` map to one path, with keys between them.
    let mut objects = wide(2, 20);
    objects.extend([
        ("tree/m".to_owned(), b"file".to_vec()),
        ("tree/m-1".to_owned(), b"1".to_vec()),
        ("tree/m.txt".to_owned(), b"2".to_vec()),
        ("tree/m/".to_owned(), Vec::new()),
        ("tree/m/under".to_owned(), b"3".to_vec()),
    ]);
    for documented in [true, false] {
        let ends = Ends::new(Route::Relay, temp.path(), &seeds(&objects), &[]);
        ends.source.faults.lock().unwrap().page_size = Some(2);
        let mut command = ends.command();
        if !documented {
            command.env_remove(DOCUMENTED.0);
        }
        let output = command
            .args(["map", "--from", "src://data", "--srcs-in", "tree"])
            .capture_output()
            .unwrap();
        assert!(!output.status.success(), "{documented}");
        assert!(
            output_text(&output).contains("S3 objects map to the same destination \"m\""),
            "{documented}: {}",
            output_text(&output)
        );
    }
}

#[test]
fn map_falls_back_before_it_writes_and_fails_after() {
    let temp = crate::test_support::tempdir().unwrap();
    let objects = wide(2, 6);
    // One page, with its first key last: out of order before anything is
    // written. The mapping lists the keys one page after another instead.
    let ends = Ends::new(Route::Relay, temp.path(), &seeds(&objects), &[]);
    ends.source.faults.lock().unwrap().first_listed_last = true;
    let output = ends.map(&["--srcs-in", "tree"]);
    assert!(output.status.success(), "{}", output_text(&output));
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(
        text.contains(
            "S3 listing returned keys out of UTF-8 byte order; listing one page after another instead"
        ),
        "{text}"
    );
    assert_eq!(
        output.stdout.iter().filter(|&&b| b == b'\n').count(),
        objects.len()
    );
    let paged = ends
        .command()
        .env_remove(DOCUMENTED.0)
        .args(["map", "--from", "src://data", "--srcs-in", "tree"])
        .capture_output()
        .unwrap();
    assert_eq!(output.stdout, paged.stdout);

    // Pages of three keys: the first is in order and written, and the
    // listing that goes on after it ends with a key from before the rest.
    let ends = Ends::new(Route::Relay, temp.path(), &seeds(&objects), &[]);
    {
        let mut faults = ends.source.faults.lock().unwrap();
        faults.first_listed_last = true;
        faults.page_size = Some(3);
    }
    let output = ends.map(&["--srcs-in", "tree"]);
    assert!(!output.status.success());
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(
        text.contains("S3 listing returned keys out of UTF-8 byte order after")
            && text.contains("the mapping is incomplete and must not be used"),
        "{text}"
    );
    assert!(!text.contains("listing one page after another instead"));

    // Four keys in pages of three: the first page is in order, and the
    // first key comes behind its continuation token. A listing that went
    // on after the first page's last key would never be given it, and
    // would write a mapping without it.
    let few: Vec<(String, Vec<u8>)> = ["a", "b", "c", "d"]
        .iter()
        .map(|name| (format!("tree/{name}"), b"x".to_vec()))
        .collect();
    let ends = Ends::new(Route::Relay, temp.path(), &seeds(&few), &[]);
    {
        let mut faults = ends.source.faults.lock().unwrap();
        faults.first_listed_last = true;
        faults.page_size = Some(3);
    }
    let output = ends.map(&["--srcs-in", "tree"]);
    assert!(!output.status.success(), "{}", output_text(&output));
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(
        text.contains(
            "S3 listing returned keys out of UTF-8 byte order after 3 mapping entries were written"
        ),
        "{text}"
    );
    assert!(!ends
        .asked_of_source()
        .iter()
        .any(|request| request.query.contains_key("start-after")));
}

#[test]
fn entries_with_sizes_are_planned_without_asking_the_source() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        for stdin in [false, true] {
            let ends = Ends::new(route, temp.path(), FILES, &[]);
            let mapped = ends.map(&["--srcs-in", "tree", "--include", "size,s3_last_modified"]);
            assert!(mapped.status.success(), "{}", output_text(&mapped));
            let mapping = String::from_utf8(mapped.stdout).unwrap();
            assert_eq!(mapping.lines().count(), SIZES.len());
            assert!(mapping.contains("\"size\":4,\"s3_last_modified\":1735689600"));
            ends.clear_logs();

            let output = ends.cp(&mapping, stdin, &[]);
            assert!(output.status.success(), "{}", output_text(&output));
            assert!(planned_as_it_read(&output), "{route:?}");
            assert_eq!(ends.copied(), files_copied(), "{route:?} {stdin}");
            let asked = ends.asked_of_source();
            assert!(!asked.iter().any(lists), "{route:?}: {asked:?}");
            let keys: Vec<String> = SIZES
                .iter()
                .map(|(path, _)| format!("tree/{path}"))
                .collect();
            match route {
                // The first GET of each object brings what a HEAD would.
                Route::Relay => {
                    assert_eq!(heads(&asked), [""; 0], "{stdin}");
                    let mut read: Vec<String> = asked
                        .iter()
                        .filter(|request| reads(request))
                        .map(|request| request.key.clone())
                        .collect();
                    read.sort();
                    assert_eq!(read, keys);
                    assert_eq!(asked.len(), keys.len());
                }
                // A copy inside one service asks about each object as it
                // copies it, and never while planning.
                Route::Server => {
                    assert_eq!(heads(&asked), keys, "{stdin}");
                    assert_eq!(asked.len(), keys.len());
                    assert!(!ends.source.log().iter().any(reads));
                }
            }

            // A copy of the same path without a mapping asks the source
            // for no fewer objects, and for its listing besides.
            let plain = Ends::new(route, temp.path(), FILES, &[]);
            let to = match route {
                Route::Relay => "dst://backup/tree",
                Route::Server => "src://backup/tree",
            };
            let output = plain
                .command()
                .args([
                    "cp",
                    "--no-progress",
                    "--from",
                    "src://data/tree",
                    "--to",
                    to,
                ])
                .capture_output()
                .unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            assert_eq!(plain.copied(), ends.copied(), "{route:?}");
            // But for the one that tells whether `tree` names an object.
            let listed: Vec<String> = heads(&plain.asked_of_source())
                .into_iter()
                .filter(|key| key.starts_with("tree/"))
                .collect();
            assert_eq!(
                listed,
                heads(&asked),
                "{route:?}: a mapping with sizes costs no more HEADs than a listing"
            );
        }
    }
}

#[test]
fn mapping_fd_reads_once_from_the_inherited_offset() {
    use std::io::{Seek, SeekFrom};

    let temp = crate::test_support::tempdir().unwrap();
    let ends = Ends::new(Route::Relay, temp.path(), FILES, &[]);
    let path = temp.path().join("mapping.ndjson");
    // A regular mapping path would be rewound for a second pass. This
    // descriptor starts after a line that cannot be parsed as a mapping.
    let prefix = "already consumed\n";
    std::fs::write(&path, format!("{prefix}{}", sizes())).unwrap();
    let mut input = std::fs::File::open(path).unwrap();
    input.seek(SeekFrom::Start(prefix.len() as u64)).unwrap();
    let mut command = ends.command();
    let fd = inherit::file(&mut command, &input);
    let output = command
        .env(WINDOW, "2")
        .args(["cp", "--no-progress", "--from", "src://data", "-C", "tree"])
        .args(["--mapping-fd", &fd])
        .args(["--to", "dst://backup", "--into", "tree"])
        .capture_output()
        .unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(ends.copied(), files_copied());
    // The streaming planner can use the sizes without a preliminary HEAD.
    assert!(heads(&ends.asked_of_source()).is_empty());
    assert_eq!(
        input.stream_position().unwrap(),
        input.metadata().unwrap().len()
    );
}

#[test]
fn a_mapping_made_first_and_split_in_two_copies_what_one_copy_does() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        // What a copy of the path leaves, without a mapping.
        let plain = Ends::new(route, temp.path(), TREE, &[]);
        let to = match route {
            Route::Relay => "dst://backup/tree",
            Route::Server => "src://backup/tree",
        };
        let output = plain
            .command()
            .args([
                "cp",
                "--no-progress",
                "--from",
                "src://data/tree",
                "--to",
                to,
            ])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(plain.copied().len(), TREE.len() - 1);
        assert_eq!(plain.copied()["tree/link"], (b"target".to_vec(), true));

        let ends = Ends::new(route, temp.path(), TREE, &[]);
        let mapped = ends.map(&["--srcs-in", "tree", "--include", "size,s3_last_modified"]);
        assert!(mapped.status.success(), "{}", output_text(&mapped));
        let mapping = String::from_utf8(mapped.stdout).unwrap();
        // Every other line to each of two copies, as two machines take them.
        let mut halves = [String::new(), String::new()];
        for (index, entry) in mapping.lines().enumerate() {
            halves[index % 2].push_str(entry);
            halves[index % 2].push('\n');
        }
        for (half, stdin) in halves.iter().zip([false, true]) {
            let output = ends.cp(half, stdin, &[]);
            assert!(output.status.success(), "{}", output_text(&output));
            assert!(planned_as_it_read(&output));
        }
        assert_eq!(ends.copied(), plain.copied(), "{route:?}");
    }
}

#[test]
fn an_object_that_changed_size_is_looked_up_and_copied_as_it_is_now() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        for stdin in [false, true] {
            let ends = Ends::new(route, temp.path(), FILES, &[]);
            // `a` has grown since the mapping was made and `a.txt` shrunk,
            // one of them to nothing.
            let mapping: String = SIZES
                .iter()
                .map(|&(path, size)| match path {
                    "a" => sized(path, 1),
                    "a.txt" => sized(path, 900),
                    _ => sized(path, size),
                })
                .collect();
            ends.source.put("data", "tree/b/two", b"");
            let output = ends.cp(&mapping, stdin, &["--results", "results.ndjson"]);
            assert!(output.status.success(), "{}", output_text(&output));
            let mut expected = files_copied();
            expected.insert("tree/b/two".into(), (Vec::new(), false));
            assert_eq!(ends.copied(), expected, "{route:?} {stdin}");
            // Only the objects whose size the mapping had wrong are asked
            // about, once each.
            let asked = heads(&ends.asked_of_source());
            match route {
                Route::Relay => assert_eq!(asked, ["tree/a", "tree/a.txt", "tree/b/two"]),
                Route::Server => assert_eq!(asked.len(), SIZES.len(), "{asked:?}"),
            }
            // The results give each object's size as it was copied.
            let results = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
            std::fs::remove_file(temp.path().join("results.ndjson")).unwrap();
            let bytes = |path: &str| {
                results
                    .lines()
                    .map(|record| serde_json::from_str::<serde_json::Value>(record).unwrap())
                    .find(|record| record["dst"]["value"] == path)
                    .unwrap_or_else(|| panic!("{path}: {results}"))["bytes"]
                    .clone()
            };
            assert_eq!(bytes("tree/a"), 4);
            assert_eq!(bytes("tree/a.txt"), 5);
            assert_eq!(bytes("tree/b/two"), 0);
        }
    }
}

#[test]
fn an_object_that_now_takes_parts_or_no_longer_does_is_copied_as_it_is_now() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let part = ["--performance-tuning", "s3-part-size=5M"];
    // The mapping says a few bytes, and the object takes three parts.
    let source = source_store(&big);
    let ends = Ends {
        route: Route::Relay,
        temp: temp.path().to_owned(),
        source,
        destination: Store::start("destination-key", &[]),
    };
    let copy = |mapping: &str| {
        std::fs::write(temp.path().join("mapping.ndjson"), mapping).unwrap();
        let mut command = ends.command();
        command
            .args(["cp", "--no-progress", "--from", "src://data", "-C", "logs"])
            .args(["--mapping", "mapping.ndjson", "--to", "dst://backup"])
            .args(["--into", "logs"])
            .args(part);
        command.capture_output().unwrap()
    };
    let output = copy(&sized("big.bin", 5));
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        ends.destination
            .object("backup", "logs/big.bin")
            .unwrap()
            .body
            == big
    );
    assert_eq!(heads(&ends.asked_of_source()), ["logs/big.bin"]);
    assert!(ends
        .destination
        .log()
        .iter()
        .any(|request| request.query.contains_key("partNumber")));

    // The mapping says three parts, or more parts than an upload may have,
    // and the object is now a few bytes, or none at all.
    for (said, now) in [
        (BIG as u64, &b"small"[..]),
        (BIG as u64, b""),
        (60 << 30, b"small"),
    ] {
        ends.source.put("data", "logs/big.bin", now);
        ends.destination.remove("backup", "logs/big.bin");
        ends.clear_logs();
        let output = copy(&sized("big.bin", said));
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(
            ends.destination
                .object("backup", "logs/big.bin")
                .unwrap()
                .body,
            now
        );
        assert_eq!(heads(&ends.asked_of_source()), ["logs/big.bin"]);
        let state = ends.destination.state.lock().unwrap();
        assert!(state.uploads.is_empty(), "no upload is left unfinished");
    }
}

#[test]
fn a_missing_object_or_another_kind_fails_its_entry_and_the_others_copy() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        for stdin in [false, true] {
            let ends = Ends::new(route, temp.path(), FILES, &[]);
            let mapping = sizes()
                // Gone since the mapping gave its size.
                + &sized("gone", 3)
                // Never there, and asked about when planned.
                + &line("absent", serde_json::json!({}))
                // A file, where the mapping says a directory.
                + &entry("b/one", "as-dir", serde_json::json!({"kind": "dir"}))
                + &entry("z", "as-file", serde_json::json!({"kind": "file"}));
            let output = ends.cp(&mapping, stdin, &[]);
            assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
            let text = output_text(&output);
            assert!(
                text.contains("S3 tree/absent: --mapping line 9: S3 mapping source object or directory marker is missing"),
                "{route:?}: {text}"
            );
            assert!(
                text.contains(
                    "S3 tree/as-dir: --mapping line 10: S3 source type does not match mapping"
                ),
                "{route:?}: {text}"
            );
            assert!(text.contains("S3 tree/gone: "), "{route:?}: {text}");
            let mut expected = files_copied();
            expected.insert("tree/as-file".into(), (b"zz".to_vec(), false));
            assert_eq!(ends.copied(), expected, "{route:?} {stdin}");
            // An entry with a kind is asked about when it is planned, and
            // one that is missing as an object and as a marker.
            let asked = heads(&ends.asked_of_source());
            for key in ["tree/absent", "tree/absent/", "tree/b/one", "tree/z"] {
                assert!(asked.iter().any(|asked| asked == key), "{key}: {asked:?}");
            }
        }
    }
}

#[test]
fn a_source_that_refuses_the_copy_stops_it_after_its_first_objects() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        let objects: Vec<(String, Vec<u8>)> = (0..3000)
            .map(|index| (format!("tree/f{index:04}"), b"x".to_vec()))
            .collect();
        let ends = Ends::new(route, temp.path(), &seeds(&objects), &[]);
        let mapping: String = (0..3000)
            .map(|index| sized(&format!("f{index:04}"), 1))
            .collect();
        std::fs::write(temp.path().join("mapping.ndjson"), &mapping).unwrap();
        // The source's key is not the one it accepts.
        let refused = |mapping: &str| {
            ends.copy(Some(mapping), &[])
                .env(
                    "SYQ_S3_ACCESS_KEY_ID",
                    "src=another-key|dst=destination-key",
                )
                .capture_output()
                .unwrap()
        };
        let output = refused("mapping.ndjson");
        let text = output_text(&output);
        assert!(!output.status.success(), "{route:?}: {text}");
        assert!(ends.copied().is_empty());
        // Far fewer objects were tried than the mapping names.
        let tried = text.matches("S3 tree/f").count();
        assert!(tried < 1000, "{route:?}: {tried} tried");
        match route {
            // The first reads say that the key is not one the source
            // knows: the 32, and those that were in flight with them.
            Route::Relay => {
                assert!(
                    text.contains("storage refused the credentials, region or bucket for each of the first 32 objects the copy tried and none was copied, so the copy stopped without trying the rest of the mapping"),
                    "{text}"
                );
                assert!(tried >= 32, "{tried} tried");
            }
            // One service refuses the listing of the destination, before
            // any object.
            Route::Server => assert!(text.contains("InvalidAccessKeyId"), "{text}"),
        }

        // A mapping of fewer objects than that fails each of them.
        if route == Route::Relay {
            let few: String = (0..5)
                .map(|index| sized(&format!("f{index:04}"), 1))
                .collect();
            std::fs::write(temp.path().join("few.ndjson"), few).unwrap();
            let output = refused("few.ndjson");
            let text = output_text(&output);
            assert_eq!(output.status.code(), Some(23), "{text}");
            assert_eq!(text.matches("S3 tree/f").count(), 5, "{text}");
            assert!(ends.copied().is_empty());
        }
    }
}

#[test]
fn objects_refused_one_by_one_do_not_stop_the_copy_of_the_others() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        // A policy denies every object under `secret/`, as it would deny
        // objects under a key the caller may not use, or answer for missing
        // ones that the caller may not list.
        let mut objects: Vec<(String, Vec<u8>)> = (0..60)
            .map(|index| (format!("tree/secret/f{index:02}"), b"x".to_vec()))
            .collect();
        objects.extend(
            FILES
                .iter()
                .map(|(_, key, body, _)| ((*key).to_owned(), body.to_vec())),
        );
        let ends = Ends::new(route, temp.path(), &seeds(&objects), &[]);
        ends.source.faults.lock().unwrap().deny_objects = Some("tree/secret/".into());
        let mapping: String = (0..60)
            .map(|index| sized(&format!("secret/f{index:02}"), 1))
            .collect::<String>()
            + &sizes();
        // One object at a time, so that the 60 refusals come first.
        let output = ends.cp(&mapping, false, &["--performance-tuning=s3-requests=1"]);
        let text = output_text(&output);
        assert_eq!(output.status.code(), Some(23), "{route:?}: {text}");
        assert_eq!(
            text.matches("S3 tree/secret/f").count(),
            60,
            "{route:?}: {text}"
        );
        assert!(!text.contains("storage refused"), "{route:?}: {text}");
        assert_eq!(ends.copied(), files_copied(), "{route:?}");
    }
}

#[test]
fn a_filter_on_the_time_of_an_entry_without_one_asks_the_source() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        for filter in ["--where", "--copy-if"] {
            for (expression, copied) in [
                ("src.s3_last_modified is not null", true),
                ("src.s3_last_modified is null", false),
                (
                    "src.s3_last_modified < timestamp('2030-01-01T00:00:00Z')",
                    true,
                ),
            ] {
                // The mapping gives sizes, and no S3 time.
                let ends = Ends::new(route, temp.path(), FILES, &[]);
                let output = ends.cp(&sizes(), false, &[filter, expression]);
                let case = format!("{route:?} {filter} {expression}");
                assert!(output.status.success(), "{case}: {}", output_text(&output));
                let expected = if copied {
                    files_copied()
                } else {
                    BTreeMap::new()
                };
                assert_eq!(ends.copied(), expected, "{case}");
                // Each object was asked about: its entry does not say.
                assert_eq!(heads(&ends.asked_of_source()).len(), SIZES.len(), "{case}");
            }
        }
        // An entry that gives the time is planned from it: one it rules
        // out costs no request.
        let ends = Ends::new(route, temp.path(), FILES, &[]);
        let timed: String = SIZES
            .iter()
            .map(|(path, size)| {
                line(
                    path,
                    serde_json::json!({"size": size, "s3_last_modified": 1735689600}),
                )
            })
            .collect();
        let old = "src.s3_last_modified < timestamp('2020-01-01T00:00:00Z')";
        let output = ends.cp(&timed, false, &["--where", old]);
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(ends.copied().is_empty(), "{route:?}");
        assert!(ends.asked_of_source().is_empty(), "{route:?}");
    }
}

#[test]
fn a_path_that_became_a_directory_is_copied_as_its_marker() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        for (options, marker) in [
            (&[][..], true),
            (&["--s3-directory-markers=none"][..], false),
        ] {
            // The mapping gives `z` a file's size; it is a directory now.
            let ends = Ends::new(route, temp.path(), FILES, &[]);
            ends.source.remove("data", "tree/z");
            ends.source.put("data", "tree/z/", b"");
            let output = ends.cp(&sizes(), false, options);
            let case = format!("{route:?} {options:?}");
            assert!(output.status.success(), "{case}: {}", output_text(&output));
            let mut expected = files_copied();
            expected.remove("tree/z");
            if marker {
                expected.insert("tree/z/".into(), (Vec::new(), false));
            }
            assert_eq!(ends.copied(), expected, "{case}");
        }
        // Neither an object nor a marker: the entry fails, and the others
        // copy.
        let ends = Ends::new(route, temp.path(), FILES, &[]);
        ends.source.remove("data", "tree/z");
        let output = ends.cp(&sizes(), false, &[]);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert!(output_text(&output).contains("S3 tree/z: "), "{route:?}");
        assert_eq!(ends.copied().len(), SIZES.len() - 1, "{route:?}");
    }
}

/// What a destination holds before a copy of [`FILES`]: some of its keys,
/// of the same sizes and other contents, written later than the source.
const HELD: &[Seed<'static>] = &[
    ("backup", "tree/a", b"AAAA", &[]),
    ("backup", "tree/b/two", b"BB", &[]),
    ("backup", "tree/extra", b"extra", &[]),
    ("backup", "tree/z", b"ZZ", &[]),
];

#[test]
fn entries_in_any_order_never_take_an_existing_object_for_an_absent_one() {
    let temp = crate::test_support::tempdir().unwrap();
    // The entries in an order of no kind, as a shuffled mapping has them.
    let order = [5, 0, 6, 2, 4, 1, 3];
    let shuffled: String = order
        .iter()
        .map(|&index| sized(SIZES[index].0, SIZES[index].1))
        .collect();
    let reversed: String = SIZES
        .iter()
        .rev()
        .map(|(path, size)| sized(path, *size))
        .collect();
    let kept: BTreeMap<String, (Vec<u8>, bool)> = HELD
        .iter()
        .map(|(_, key, body, _)| ((*key).to_owned(), (body.to_vec(), false)))
        .collect();
    for route in ROUTES {
        for documented in [true, false] {
            for mapping in [&shuffled, &reversed, &sizes()] {
                for (options, replaces) in [
                    // These leave what the destination holds: it is of the
                    // same size, kept, or newer.
                    (&["--compare", "size"][..], false),
                    (&["--if-exists=keep"][..], false),
                    (&["--if-exists=update-if-older"][..], false),
                    (&["--only-existing", "--compare", "size"][..], false),
                    // The default compares contents, which differ.
                    (&[][..], true),
                ] {
                    let ends = Ends::new(route, temp.path(), FILES, &[]);
                    for (bucket, key, body, _) in HELD {
                        ends.holder().put(bucket, key, body);
                    }
                    // Pages of two keys: the destination listing takes
                    // several requests to pass the mapping's keys.
                    ends.holder().faults.lock().unwrap().page_size = Some(2);
                    let mut command = ends.copy(Some("mapping.ndjson"), options);
                    if !documented {
                        command.env_remove(DOCUMENTED.0);
                    }
                    std::fs::write(temp.path().join("mapping.ndjson"), mapping).unwrap();
                    let output = command.capture_output().unwrap();
                    let case = format!("{route:?} {documented} {options:?}");
                    assert!(output.status.success(), "{case}: {}", output_text(&output));
                    assert!(planned_as_it_read(&output), "{case}");
                    let copied = ends.copied();
                    let mut expected = if options.contains(&"--only-existing") {
                        BTreeMap::new()
                    } else {
                        files_copied()
                    };
                    expected.insert("tree/extra".into(), (b"extra".to_vec(), false));
                    for (key, held) in &kept {
                        if !replaces || key == "tree/extra" {
                            expected.insert(key.clone(), held.clone());
                        }
                    }
                    assert_eq!(copied, expected, "{case}");
                }
            }
        }
    }
}

#[test]
fn a_destination_listed_out_of_order_is_asked_about_each_key_instead() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        let ends = Ends::new(route, temp.path(), FILES, HELD);
        // The listing's first page ends with its first key.
        ends.holder().faults.lock().unwrap().first_listed_last = true;
        let output = ends.cp(&sizes(), false, &["--compare", "size"]);
        let text = output_text(&output);
        assert!(output.status.success(), "{route:?}: {text}");
        assert!(
            text.contains("S3 listing returned keys out of UTF-8 byte order; checking each destination key with its own request instead"),
            "{route:?}: {text}"
        );
        // What the destination held stays, of the same size as the source's.
        let copied = ends.copied();
        assert_eq!(copied["tree/a"].0, b"AAAA", "{route:?}");
        assert_eq!(copied["tree/z"].0, b"ZZ", "{route:?}");
        assert_eq!(copied["tree/a.txt"].0, b"alpha", "{route:?}");
        assert_eq!(copied.len(), SIZES.len() + 1);
    }
}

/// Lines `count` in number that copy `a` to as many paths.
fn many(count: usize) -> String {
    (0..count)
        .map(|index| {
            entry(
                "a",
                &format!("copies/{index:04}"),
                serde_json::json!({"size": 4}),
            )
        })
        .collect()
}

/// Entries are looked up ahead of the plan while earlier ones are copied, and
/// both need the source's request slots. With more entries than the job queue
/// holds, the plan waits for the workers. The lookups must not keep the slots
/// that these need, or the copy never ends.
#[test]
fn lookups_ahead_of_a_long_mapping_leave_the_copy_its_request_slots() {
    // More than the jobs the copy sizes itself from and those that queue.
    const ENTRIES: usize = 2600;
    let temp = crate::test_support::tempdir().unwrap();
    let ends = Ends::new(Route::Server, temp.path(), FILES, &[]);
    // A kind to check takes a lookup.
    let mapping = many(ENTRIES).replace("\"size\":4", "\"kind\":\"file\"");
    std::fs::write(temp.path().join("mapping.ndjson"), &mapping).unwrap();
    let limit = "--performance-tuning=s3-requests=2";
    let mut command = ends.copy(Some("mapping.ndjson"), &[limit]);
    let output = command.env(WINDOW, "8").capture_output().unwrap();
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(planned_as_it_read(&output), "{}", output_text(&output));
    assert_eq!(ends.copied().len(), ENTRIES);
}

#[test]
fn a_mapping_is_checked_before_anything_is_copied_as_far_as_it_can_be() {
    let temp = crate::test_support::tempdir().unwrap();
    let long = format!(
        "{{\"src\":{{\"encoding\":\"utf-8\",\"value\":\"a\"}},\"dst\":{{\"encoding\":\"utf-8\",\"value\":\"long\"}},\"size\":4{}}}\n",
        " ".repeat(1024 * 1024)
    );
    for (bad, error, far) in [
        ("{\"src\":\n".to_owned(), "--mapping line 31: ", false),
        (sized("../a", 4), "--mapping line 31: ", false),
        (long, "--mapping line 31: line exceeds 1 MiB", false),
        (
            many(30).lines().nth(29).unwrap().to_owned() + "\n",
            "--mapping line 31: duplicate destination copies/0029",
            false,
        ),
        // Thirty lines after the entry it repeats: found in a mapping
        // checked whole.
        (
            many(1),
            "--mapping line 31: duplicate destination copies/0000",
            true,
        ),
    ] {
        for route in ROUTES {
            // A file is read through before anything is copied, whatever
            // its size; standard input is checked whole up to the window.
            for (window, stdin) in [("8", false), ("65536", false), ("65536", true)] {
                if far && window == "8" {
                    continue;
                }
                let ends = Ends::new(route, temp.path(), FILES, &[]);
                let mapping = many(30) + &bad;
                std::fs::write(temp.path().join("mapping.ndjson"), &mapping).unwrap();
                let mut command = ends.copy((!stdin).then_some("mapping.ndjson"), &[]);
                command.env(WINDOW, window);
                let output = if stdin {
                    from_stdin(&mut command, &temp.path().join("mapping.ndjson"))
                } else {
                    command.capture_output().unwrap()
                };
                let text = output_text(&output);
                let case = format!("{route:?} window {window} stdin {stdin}");
                assert!(!output.status.success(), "{case}: {text}");
                assert!(text.contains(error), "{case}: {text}");
                assert!(ends.copied().is_empty(), "{case}");
                assert!(ends.asked_of_source().is_empty(), "{case}");
                assert!(!text.contains("the copy had begun"), "{case}: {text}");
            }
        }
    }
}

fn expected(body: &[u8]) -> serde_json::Value {
    serde_json::json!({"algorithm": "md5", "value": md5_hex(body)})
}

#[test]
fn server_copies_refuse_expected_hashes_before_reading_any_object() {
    for (stdin, window, list_first) in [
        (false, "8", false),
        (false, "65536", false),
        (true, "65536", false),
        (false, "65536", true),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let ends = Ends::new(Route::Server, temp.path(), FILES, &[]);
        let mapping =
            many(30) + &line("a", serde_json::json!({"expected_hash": expected(b"aaaa")}));
        let file = temp.path().join("mapping.ndjson");
        std::fs::write(&file, mapping).unwrap();
        let mut command = ends.copy((!stdin).then_some("mapping.ndjson"), &[]);
        command.env(WINDOW, window);
        if list_first {
            command.env(LIST_FIRST.0, LIST_FIRST.1);
        }
        let output = if stdin {
            from_stdin(&mut command, &file)
        } else {
            command.capture_output().unwrap()
        };
        let text = output_text(&output);
        assert!(!output.status.success(), "{text}");
        assert!(
            text.contains("server-side S3 copies do not support mapping expected hashes"),
            "{text}"
        );
        assert!(!text.contains("the copy had begun"), "{text}");
        assert_eq!(planned_as_it_read(&output), !list_first);
        assert!(ends.asked_of_source().is_empty());
        assert!(ends.copied().is_empty());
    }
}

#[test]
fn relay_checks_expected_hashes_before_put_and_reports_them_in_both_plans() {
    for (stdin, list_first) in [(false, false), (true, false), (false, true)] {
        let temp = crate::test_support::tempdir().unwrap();
        let ends = Ends::new(
            Route::Relay,
            temp.path(),
            FILES,
            &[("backup", "tree/z", b"old", &[])],
        );
        let mapping = line("a", serde_json::json!({"size": 4, "expected_hash": expected(b"aaaa")}))
            + &line("a.txt", serde_json::json!({"expected_hash": expected(b"alpha"), "metadata": {"mode": 416}}))
            // Stale size forces the streaming plan to look up this entry again.
            + &line("z", serde_json::json!({"size": 1, "expected_hash": expected(b"xx")}))
            + &line("d/file", serde_json::json!({"size": 4, "expected_hash": expected(b"bad")}));
        let mut options = vec!["--results", "results.jsonl"];
        if list_first {
            options.push("--s3-directory-markers=empty");
        }
        let output = ends.cp(&mapping, stdin, &options);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert_eq!(planned_as_it_read(&output), !list_first);
        let copied = ends.copied();
        assert_eq!(copied.len(), 3);
        assert_eq!(copied["tree/a"].0, b"aaaa");
        assert_eq!(copied["tree/a.txt"].0, b"alpha");
        assert_eq!(copied["tree/z"].0, b"old");
        assert!(!ends
            .destination
            .log()
            .iter()
            .any(|r| r.writes() && matches!(r.key.as_str(), "tree/z" | "tree/d/file")));
        let records = parsed_results(temp.path());
        for (key, body, disposition) in [
            ("tree/a", &b"aaaa"[..], "succeeded"),
            ("tree/a.txt", b"alpha", "succeeded"),
            ("tree/z", b"xx", "failed"),
            ("tree/d/file", b"bad", "failed"),
        ] {
            let record = records.iter().find(|r| r["dst"]["value"] == key).unwrap();
            assert_eq!(record["disposition"], disposition, "{record}");
            assert_eq!(record["expected_hash"], expected(body), "{record}");
            if disposition == "failed" {
                assert_eq!(record["class"], "conflict", "{record}");
                assert_eq!(record["retryable"], "no");
            }
        }
    }
}

#[test]
fn expected_hash_requires_a_file_and_survives_relay_lookup_failures() {
    let temp = crate::test_support::tempdir().unwrap();
    let ends = Ends::new(Route::Relay, temp.path(), TREE, &[]);
    let checked = |src: &str, dst: &str, size: Option<u64>| {
        entry(
            src,
            dst,
            serde_json::json!({"size": size, "expected_hash": expected(b"target")}),
        )
    };
    let mapping = checked("absent", "missing", None)
        + &checked("c", "dir", None)
        + &checked("c", "was-file", Some(6))
        + &checked("link", "link", Some(6))
        + &checked("link", "named", None);
    let output = ends.cp(&mapping, false, &["--results", "results.jsonl"]);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert!(ends.copied().is_empty());
    let records = parsed_results(temp.path());
    assert_eq!(records.last().unwrap()["errors"], 5, "{records:?}");
    for record in records.iter().filter(|r| r["disposition"] == "failed") {
        assert_eq!(record["expected_hash"], expected(b"target"));
        if record["dst"]["value"] != "tree/missing" {
            assert_eq!(record["class"], "conflict", "{record}");
        }
    }
}

#[test]
fn a_relay_checks_the_current_destination_but_reads_the_planned_source_version() {
    let temp = crate::test_support::tempdir().unwrap();
    let ends = Ends::new(
        Route::Relay,
        temp.path(),
        FILES,
        &[("backup", "tree/a", b"xxxx", &[])],
    );
    // Both buckets tell the version but refuse requests that name it.
    ends.source.faults.lock().unwrap().unreadable_version = Some(1);
    ends.destination.faults.lock().unwrap().unreadable_version = Some(2);
    let mapping = line("a", serde_json::json!({"expected_hash": expected(b"aaaa")}));
    let output = ends.cp(&mapping, false, &["--compare=size"]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(ends.copied()["tree/a"].0, b"aaaa");
    let versions = |store: &Store| {
        let log = store.log();
        log.iter()
            .filter(|r| r.reads_object())
            .map(|r| r.query.get("versionId").cloned())
            .collect::<Vec<_>>()
    };
    assert_eq!(versions(&ends.destination), [None]);
    assert_eq!(versions(&ends.source), [Some("1".to_owned()), None]);
}

#[test]
fn a_match_cannot_rely_on_a_previous_destination_version() {
    let big = big();
    for body in [&b"small"[..], &big] {
        let temp = crate::test_support::tempdir().unwrap();
        let ends = Ends::new(
            Route::Relay,
            temp.path(),
            &[("data", "tree/a", body, &[])],
            &[("backup", "tree/a", body, &[])],
        );
        // A rewrite with identical contents changes only the version. The
        // old version can still be fetched and would pass every check.
        {
            let mut faults = ends.destination.faults.lock().unwrap();
            faults.unreadable_version = Some(2);
            faults.read_previous_versions = true;
            faults.rewrite_after = Some(("HEAD", "tree/a"));
        }
        let hash = blake3::hash(body).to_hex().to_string();
        let mapping = line(
            "a",
            serde_json::json!({"expected_hash": {"algorithm": "blake3", "value": hash}}),
        );
        let output = ends.cp(
            &mapping,
            false,
            &[
                "--compare=size",
                "--if-exists=error-if-different",
                "--performance-tuning=s3-part-size=5M,s3-requests=2,s3-parts-per-object=2",
            ],
        );
        let text = output_text(&output);
        assert_eq!(output.status.code(), Some(23), "{text}");
        assert!(text.contains("changed during the copy"), "{text}");
        let log = ends.destination.log();
        assert!(!log.iter().any(Request::writes));
        assert!(!log.iter().any(Request::names_version));
        assert!(log
            .iter()
            .any(|r| r.reads_object()
                && r.headers.contains_key("range") == (body.len() > resume::PART)));
    }
}

#[test]
fn relay_verifies_a_match_before_skipping_or_changing_metadata() {
    let temp = crate::test_support::tempdir().unwrap();
    let ends = Ends::new(Route::Relay, temp.path(), FILES, &[]);
    ends.destination.put("backup", "tree/a", b"xxxx");
    let mapping = line(
        "a",
        serde_json::json!({"size": 4, "expected_hash": expected(b"aaaa")}),
    );
    let reads_from = |store: &Store| store.log().iter().filter(|r| r.reads_object()).count();
    for policy in [
        "--dry-run",
        "--if-exists=keep",
        "--if-exists=update-if-older",
    ] {
        ends.clear_logs();
        let output = ends.cp(&mapping, false, &[policy, "--compare=size"]);
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(
            (reads_from(&ends.source), reads_from(&ends.destination)),
            (0, 0),
            "{policy}"
        );
        assert!(!ends.destination.log().iter().any(Request::writes));
    }
    let protected = ends.cp(
        &mapping,
        false,
        &["--compare=size", "--if-exists=error-if-different"],
    );
    assert_eq!(
        protected.status.code(),
        Some(23),
        "{}",
        output_text(&protected)
    );
    assert_eq!(
        (reads_from(&ends.source), reads_from(&ends.destination)),
        (0, 1)
    );
    assert!(!ends.destination.log().iter().any(Request::writes));

    ends.clear_logs();
    let output = ends.cp(&mapping, false, &["--compare=size"]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert_eq!(
        (reads_from(&ends.source), reads_from(&ends.destination)),
        (1, 1)
    );
    assert_eq!(ends.copied()["tree/a"].0, b"aaaa");

    ends.clear_logs();
    let output = ends.cp(&mapping, false, &["--compare=size", "-vv"]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(
        output_text(&output).contains("hash match"),
        "{}",
        output_text(&output)
    );
    assert_eq!(
        (reads_from(&ends.source), reads_from(&ends.destination)),
        (0, 1)
    );
    assert!(!ends.destination.log().iter().any(Request::writes));

    // Both sides match by size and time. A bad expectation must also
    // prevent the provider-side rewrite that would apply this mode.
    ends.clear_logs();
    let wrong = line(
        "a",
        serde_json::json!({"expected_hash": expected(b"xxxx"), "metadata": {"mode": 416}}),
    );
    let output = ends.cp(&wrong, false, &[]);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert_eq!(
        (reads_from(&ends.source), reads_from(&ends.destination)),
        (1, 1)
    );
    assert!(!ends.destination.log().iter().any(Request::writes));
}

#[test]
fn a_long_mapping_from_standard_input_is_checked_as_it_arrives() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        // More entries than are checked whole, and then a line that is not
        // a mapping entry: the copy has begun when it is read.
        let ends = Ends::new(route, temp.path(), FILES, &[]);
        let mapping = many(40) + "not an entry\n";
        std::fs::write(temp.path().join("mapping.ndjson"), &mapping).unwrap();
        let output = from_stdin(
            ends.copy(None, &[]).env(WINDOW, "8"),
            &temp.path().join("mapping.ndjson"),
        );
        let text = output_text(&output);
        assert!(!output.status.success(), "{route:?}: {text}");
        assert!(text.contains("--mapping line 41: "), "{route:?}: {text}");
        // Whatever was copied is whole, and under the mapping's paths.
        for (key, (body, _)) in ends.copied() {
            assert!(key.starts_with("tree/copies/"), "{key}");
            assert_eq!(body, b"aaaa");
        }

        // Two entries of one destination are found when they are within
        // the window of each other, and not when they are further apart.
        for (apart, found) in [(5, true), (30, false)] {
            let ends = Ends::new(route, temp.path(), FILES, &[]);
            let mut lines: Vec<String> = many(40).lines().map(str::to_owned).collect();
            lines[35] = lines[35 - apart].clone();
            let mapping = lines.join("\n") + "\n";
            std::fs::write(temp.path().join("mapping.ndjson"), &mapping).unwrap();
            let output = from_stdin(
                ends.copy(None, &[]).env(WINDOW, "8"),
                &temp.path().join("mapping.ndjson"),
            );
            let text = output_text(&output);
            assert_eq!(output.status.success(), !found, "{route:?} {apart}: {text}");
            assert_eq!(
                text.contains("--mapping line 36: duplicate destination"),
                found,
                "{route:?} {apart}: {text}"
            );
        }
    }
}

#[test]
fn a_file_with_something_beneath_it_is_refused() {
    let temp = crate::test_support::tempdir().unwrap();
    // `a` is a file, and the mapping's last entry is copied beneath its
    // path.
    let beneath = sizes() + &many(20) + &entry("z", "a/under", serde_json::json!({"size": 2}));
    for route in ROUTES {
        for stdin in [false, true] {
            // A mapping checked whole copies nothing when it is refused.
            let ends = Ends::new(route, temp.path(), FILES, &[]);
            let output = ends.cp(&beneath, stdin, &[]);
            let text = output_text(&output);
            assert!(!output.status.success(), "{route:?}: {text}");
            assert!(
                text.contains("file/directory collision at \"tree/a\""),
                "{route:?}: {text}"
            );
            assert!(ends.copied().is_empty(), "{route:?} {stdin}");
            assert!(!text.contains("the copy had begun"), "{route:?}: {text}");
        }
        // In a longer one, a file is found among the entries before the
        // one beneath it, after the copy has begun.
        for (dst, found) in [("copies/0019/under", true), ("a/under", false)] {
            let ends = Ends::new(route, temp.path(), FILES, &[]);
            let mapping = sizes() + &many(20) + &entry("z", dst, serde_json::json!({"size": 2}));
            std::fs::write(temp.path().join("mapping.ndjson"), mapping).unwrap();
            let output = ends
                .copy(Some("mapping.ndjson"), &[])
                .env(WINDOW, "8")
                .capture_output()
                .unwrap();
            let text = output_text(&output);
            assert_eq!(output.status.success(), !found, "{route:?} {dst}: {text}");
            assert_eq!(
                text.contains("file/directory collision at \"tree/copies/0019\""),
                found,
                "{route:?}: {text}"
            );
        }
    }
}

#[test]
fn one_bucket_is_planned_as_it_is_read_only_where_no_key_is_both_read_and_written() {
    let temp = crate::test_support::tempdir().unwrap();
    let within = |ends: &Ends, mapping: &str, from: &str, into: &str| {
        std::fs::write(temp.path().join("mapping.ndjson"), mapping).unwrap();
        ends.command()
            .env(WINDOW, "8")
            .args(["cp", "--no-progress", "--from", "src://data", "-C", from])
            .args(["--mapping", "mapping.ndjson", "--to", "src://data"])
            .args(["--into", into])
            .capture_output()
            .unwrap()
    };
    // Source and destination paths that lie apart share no key.
    let ends = Ends::new(Route::Server, temp.path(), FILES, &[]);
    let output = within(&ends, &sizes(), "tree", "copy");
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(planned_as_it_read(&output));
    assert_eq!(
        ends.source.object("data", "copy/a.txt").unwrap().body,
        b"alpha"
    );
    assert_eq!(ends.source.keys("data").len(), FILES.len() + SIZES.len());

    // Paths that are one, or lie one in the other, may: the whole mapping
    // is checked first, however long it is. Here one key is written by the
    // first entry and read by the last, far more entries apart than a copy
    // that plans as it reads looks back over.
    for (from, into, first, last, objects) in [
        (
            "all",
            "all",
            ("v1/x", "v2/x"),
            ("v2/x", "v3/x"),
            ["all/v1/x", "all/v2/x", "all/filler"],
        ),
        (
            "all",
            "all/in",
            ("x", "v2"),
            ("in/v2", "v3"),
            ["all/x", "all/in/v2", "all/filler"],
        ),
        (
            "all/in",
            "all",
            ("x", "in/v2"),
            ("v2", "v3"),
            ["all/in/x", "all/in/v2", "all/in/filler"],
        ),
    ] {
        let stored: Vec<Seed<'_>> = objects
            .iter()
            .map(|key| ("data", *key, &b"old"[..], &[][..]))
            .collect();
        let ends = Ends::new(Route::Server, temp.path(), &stored, &[]);
        let before = ends.source.keys("data");
        let filler: String = (0..40)
            .map(|index| {
                entry(
                    "filler",
                    &format!("fill/{index:02}"),
                    serde_json::json!({"size": 3}),
                )
            })
            .collect();
        let mapping = entry(first.0, first.1, serde_json::json!({"size": 3}))
            + &filler
            + &entry(last.0, last.1, serde_json::json!({"size": 3}));
        let output = within(&ends, &mapping, from, into);
        let text = output_text(&output);
        let case = format!("{from} {into}");
        assert!(!output.status.success(), "{case}: {text}");
        assert!(!planned_as_it_read(&output), "{case}");
        assert!(
            text.contains("S3 source and destination paths overlap in the same bucket"),
            "{case}: {text}"
        );
        // Nothing was written: every object is as it was.
        assert_eq!(ends.source.keys("data"), before, "{case}");
        assert!(!ends.source.log().iter().any(Request::writes), "{case}");
    }
}

#[test]
fn the_mapping_is_read_no_further_ahead_than_the_copy_has_room_for() {
    let temp = crate::test_support::tempdir().unwrap();
    let ends = Ends::new(Route::Relay, temp.path(), FILES, &[]);
    // No read of an object is answered until the test says.
    let released = Arc::new(AtomicBool::new(false));
    ends.source.faults.lock().unwrap().hold_reads = Some(("", released.clone()));
    let total = 40_000;
    let mut child = ends
        .copy(None, &[])
        .env(WINDOW, "64")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn_guarded()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let written = Arc::new(AtomicUsize::new(0));
    let counted = written.clone();
    let writer = thread::spawn(move || {
        for index in 0..total {
            let entry = entry(
                "a",
                &format!("copies/{index:05}"),
                serde_json::json!({"size": 4}),
            );
            if input.write_all(entry.as_bytes()).is_err() {
                return;
            }
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    // The copy starts, and its workers wait for the source.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !ends.source.log().iter().any(reads) {
        assert!(std::time::Instant::now() < deadline, "the copy never began");
        thread::sleep(Duration::from_millis(10));
    }
    // With its queues full, it stops reading the mapping: the writer waits
    // with most of the mapping still unwritten.
    let mut before = usize::MAX;
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(100));
        let now = written.load(Ordering::SeqCst);
        if now == before {
            break;
        }
        before = now;
    }
    let read = written.load(Ordering::SeqCst);
    assert!(
        read < total / 4,
        "{read} of {total} entries were read ahead"
    );
    assert!(child.try_wait().unwrap().is_none());
    // Interrupted, the copy stops though the mapping has not ended.
    assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGINT) }, 0);
    released.store(true, Ordering::SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the copy kept waiting for its mapping after it was interrupted"
        );
        thread::sleep(Duration::from_millis(10));
    };
    assert!(!status.success());
    writer.join().unwrap();
}

#[test]
fn a_protected_destination_that_cannot_be_checked_reports_the_read_failure() {
    let big = big();
    let hash = blake3::hash(&big).to_hex().to_string();
    let mapping = line(
        "big",
        serde_json::json!({"expected_hash": {"algorithm": "blake3", "value": hash}}),
    );
    for list_first in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let ends = Ends::new(
            Route::Relay,
            temp.path(),
            &[("data", "tree/big", &big, &[])],
            &[("backup", "tree/big", &big, &[])],
        );
        ends.destination.faults.lock().unwrap().refuse_range_once = Some(resume::PART);
        let mut options = vec![
            "--compare=size",
            "--if-exists=error-if-different",
            "--performance-tuning=s3-part-size=5M,s3-requests=2,s3-parts-per-object=2",
            "--results",
            "results.jsonl",
        ];
        if list_first {
            options.push("--s3-directory-markers=empty");
        }
        let output = ends.cp(&mapping, false, &options);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert_eq!(planned_as_it_read(&output), !list_first);
        assert!(!ends.source.log().iter().any(Request::reads_object));
        assert!(!ends.destination.log().iter().any(Request::writes));
        let records = parsed_results(temp.path());
        let failure = records
            .iter()
            .find(|r| r["disposition"] == "failed")
            .unwrap();
        assert_eq!(failure["class"], "transport", "{failure}");
        assert_eq!(failure["retryable"], "yes", "{failure}");
    }
}

#[test]
fn matching_stored_hashes_do_not_replace_the_mappings_check_of_destination_bytes() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let hash = blake3::hash(&big).to_hex().to_string();
    let mut metadata = LINK.to_vec();
    metadata[1] = ("x-amz-meta-syq-kind", "file");
    metadata.push(("x-amz-meta-syq-blake3", &hash));
    let mut corrupt = big.clone();
    corrupt[resume::PART] ^= 1;
    let ends = Ends::new(
        Route::Relay,
        temp.path(),
        &[("data", "tree/big", &big, &metadata)],
        &[("backup", "tree/big", &corrupt, &metadata)],
    );
    let mapping = line(
        "big",
        serde_json::json!({"expected_hash": {"algorithm": "blake3", "value": hash}}),
    );
    let options = ["--compare=hash", "--performance-tuning=s3-part-size=5M"];
    let output = ends.cp(&mapping, false, &options);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(ends.copied()["tree/big"].0 == big);
    assert!(ends.destination.log().iter().any(Request::reads_object));
    ends.clear_logs();
    let output = ends.cp(&mapping, false, &options);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(!ends.source.log().iter().any(Request::reads_object));
    assert!(ends.destination.log().iter().any(Request::reads_object));
    assert!(!ends.destination.log().iter().any(Request::writes));
}

#[test]
fn multipart_relay_checks_stored_and_expected_hashes_after_retries_before_completion() {
    let big = big();
    let hash = blake3::hash(&big).to_hex().to_string();
    let wrong = blake3::hash(b"wrong").to_hex().to_string();
    for (stored, expected, succeeds) in [
        (&hash, expected(&big), true),
        (&wrong, expected(&big), false),
        (
            &hash,
            serde_json::json!({"algorithm":"blake3", "value":wrong}),
            false,
        ),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let mut metadata = LINK.to_vec();
        metadata[1] = ("x-amz-meta-syq-kind", "file");
        metadata.push(("x-amz-meta-syq-blake3", stored));
        let ends = Ends::new(
            Route::Relay,
            temp.path(),
            &[("data", "tree/big", &big, &metadata)],
            &[("backup", "tree/big", b"old", &[])],
        );
        let mapping = line("big", serde_json::json!({"expected_hash": expected}));
        std::fs::write(temp.path().join("mapping.ndjson"), mapping).unwrap();
        if succeeds {
            ends.source.faults.lock().unwrap().wrong_get_once =
                Some((resume::PART, WrongGet::FailsItsChecksum));
            ends.destination.faults.lock().unwrap().fail_part_once = Some(1);
        }
        let output = ends
            .copy(
                Some("mapping.ndjson"),
                &[
                    "--s3-directory-markers=empty",
                    "--integrity-checking=transfer=sha256",
                    "--performance-tuning=s3-part-size=5M",
                ],
            )
            .env("SYQ_S3_RETRIES", "src=1|dst=1")
            .capture_output()
            .unwrap();
        let text = output_text(&output);
        assert_eq!(
            output.status.code(),
            Some(if succeeds { 0 } else { 23 }),
            "{text}"
        );
        let copy = ends.destination.object("backup", "tree/big").unwrap();
        let state = ends.destination.state.lock().unwrap();
        assert!(state.uploads.is_empty());
        if succeeds {
            assert!(copy.body == big);
            assert_eq!(syq_metadata(&copy)["blake3"], hash);
            assert_eq!(
                resume::offsets_read(&ends.source.log()),
                [0, resume::PART, resume::PART, 2 * resume::PART]
            );
            assert_eq!(resume::parts_written(&state.log), [1, 1, 2, 3]);
            assert_eq!(state.completions.len(), 1);
            assert!(state.completions[0].contains(&base64_sha256(&big[..resume::PART])));
        } else {
            assert_eq!(copy.body, b"old");
            assert!(state.completions.is_empty());
            assert_eq!(state.aborted, ["tree/big"]);
            assert!(databases(temp.path()).is_empty());
        }
    }
}

fn relay_one_part_at_a_time(ends: &Ends, mapping: &str) -> Output {
    std::fs::write(ends.temp.join("mapping.ndjson"), mapping).unwrap();
    ends.copy(
        Some("mapping.ndjson"),
        &["--performance-tuning=s3-part-size=5M"],
    )
    .env("SYQ_TEST_S3_RELAY_MEMORY", resume::PART.to_string())
    .capture_output()
    .unwrap()
}

fn save_first_relay_part(ends: &Ends, mapping: &str) {
    ends.destination.faults.lock().unwrap().throttle_part = Some(2);
    let output = relay_one_part_at_a_time(ends, mapping);
    assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
    assert_eq!(ends.destination.state.lock().unwrap().uploads.len(), 1);
    ends.destination.faults.lock().unwrap().throttle_part = None;
    ends.clear_logs();
}

fn replace_big_with_marker(ends: &Ends) {
    let old = ends
        .source
        .state
        .lock()
        .unwrap()
        .objects
        .remove(&("data".into(), "tree/big".into()));
    assert!(old.is_some());
    ends.source.put("data", "tree/big/", b"");
}

#[test]
fn a_marker_supersedes_an_unfinished_upload_even_when_the_mapping_omits_size() {
    let big = big();
    // A small plan, a copy already streaming, a suppressed marker and a
    // copy that lists first must all find the old file's pair of keys.
    for (markers, window, filtered) in [
        ("all", "8", false),
        ("all", "1", false),
        ("none", "8", false),
        ("empty", "8", false),
        ("all", "8", true),
        ("empty", "8", true),
    ] {
        let temp = crate::test_support::tempdir().unwrap();
        let ends = Ends::new(
            Route::Relay,
            temp.path(),
            &[
                ("data", "tree/big", &big, &[]),
                ("data", "tree/a", b"a", &[]),
            ],
            &[],
        );
        let mapping =
            entry("big", "renamed", serde_json::json!({})) + &line("a", serde_json::json!({}));
        let copy = |lines: &str, extra: &[&str]| {
            std::fs::write(temp.path().join("mapping.ndjson"), lines).unwrap();
            ends.copy(
                Some("mapping.ndjson"),
                &["--performance-tuning=s3-part-size=5M"],
            )
            .arg(format!("--s3-directory-markers={markers}"))
            .args(filtered.then_some("--copy-if=src.kind = \"file\""))
            .args(extra)
            .env(WINDOW, window)
            .env("SYQ_TEST_S3_RELAY_MEMORY", resume::PART.to_string())
            .capture_output()
            .unwrap()
        };
        ends.destination.faults.lock().unwrap().throttle_part = Some(2);
        let output = copy(&mapping, &[]);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert_eq!(ends.destination.state.lock().unwrap().uploads.len(), 1);
        ends.destination.faults.lock().unwrap().throttle_part = None;
        replace_big_with_marker(&ends);
        ends.clear_logs();

        if window == "8" {
            // A later collision invalidates the plan before any changes.
            let invalid = mapping.clone() + &entry("a", "a/child", serde_json::json!({}));
            let output = copy(&invalid, &[]);
            assert!(!output.status.success());
            assert!(!ends.destination.log().iter().any(Request::writes));
        }
        let preview = copy(&mapping, &["--dry-run"]);
        assert!(preview.status.success(), "{}", output_text(&preview));
        assert!(!ends.destination.log().iter().any(Request::writes));
        assert_eq!(ends.destination.state.lock().unwrap().uploads.len(), 1);

        let output = copy(&mapping, &[]);
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(planned_as_it_read(&output), markers != "empty");
        assert_eq!(
            ends.destination.object("backup", "tree/renamed/").is_some(),
            markers != "none" && !filtered
        );
        let state = ends.destination.state.lock().unwrap();
        assert_eq!(
            state.aborted,
            ["tree/renamed"],
            "{markers} window={window} filtered={filtered}"
        );
        assert!(state.uploads.is_empty());
        assert!(databases(temp.path()).is_empty());
    }
}

#[test]
fn a_refused_destination_listing_keeps_the_upload_of_a_file_that_became_a_marker() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let ends = Ends::new(
        Route::Relay,
        temp.path(),
        &[
            ("data", "tree/big", &big, &[]),
            ("data", "tree/a", b"a", &[]),
        ],
        &[],
    );
    // Two jobs require a destination listing before either can start.
    let mapping = line("big", serde_json::json!({})) + &sized("a", 1);
    save_first_relay_part(&ends, &mapping);
    replace_big_with_marker(&ends);
    ends.destination.faults.lock().unwrap().deny_listing = true;
    let output = relay_one_part_at_a_time(&ends, &mapping);
    assert!(!output.status.success(), "{}", output_text(&output));
    let requests = ends.destination.log();
    assert!(requests.iter().any(|r| r.query.contains_key("list-type")));
    assert!(!requests.iter().any(Request::writes));
    assert_eq!(ends.destination.state.lock().unwrap().uploads.len(), 1);
}

#[test]
fn a_declared_file_that_became_a_marker_discards_only_its_own_upload() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let ends = Ends::new(
        Route::Relay,
        temp.path(),
        &[
            ("data", "tree/big", &big, &[]),
            ("data", "tree/other/", b"", &[]),
        ],
        &[],
    );
    let file = |src| entry(src, "renamed", serde_json::json!({"kind": "file"}));
    save_first_relay_part(&ends, &file("big"));
    replace_big_with_marker(&ends);

    // The mapping filename and destination are the same in both retries.
    // Only the original source may retire the upload.
    for src in ["other", "big"] {
        let output = relay_one_part_at_a_time(&ends, &file(src));
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert!(ends.copied().is_empty());
        let state = ends.destination.state.lock().unwrap();
        assert_eq!(state.uploads.len(), usize::from(src == "other"));
        assert_eq!(state.aborted.len(), usize::from(src == "big"));
    }
    assert!(databases(temp.path()).is_empty());
}

#[test]
fn a_checked_relay_discards_an_unfinished_upload_when_the_file_becomes_a_link() {
    let big = big();
    // The new kind can turn up while planning, in a HEAD before copying,
    // or when an absent destination leads straight to resuming the upload.
    for (size, extra) in [(None, false), (Some(BIG), false), (Some(BIG), true)] {
        let temp = crate::test_support::tempdir().unwrap();
        let ends = Ends::new(
            Route::Relay,
            temp.path(),
            &[
                ("data", "tree/big", &big, &[]),
                ("data", "tree/a", b"a", &[]),
            ],
            &[],
        );
        let mut mapping = line(
            "big",
            serde_json::json!({"size": size, "expected_hash": expected(&big)}),
        );
        if extra {
            mapping.push_str(&sized("a", 1));
        }
        save_first_relay_part(&ends, &mapping);
        ends.source.put("data", "tree/big", b"target");
        {
            let mut state = ends.source.state.lock().unwrap();
            let link = state
                .objects
                .get_mut(&("data".into(), "tree/big".into()))
                .unwrap();
            link.headers = LINK.iter().map(|&(k, v)| (k.into(), v.into())).collect();
        }
        if size.is_none() {
            // A later placement conflict fails the whole plan. Nothing
            // may change, including the parts the destination still holds.
            let invalid = mapping.clone()
                + &sized("a", 1)
                + &entry("a", "a/under", serde_json::json!({"size": 1}));
            let output = relay_one_part_at_a_time(&ends, &invalid);
            assert!(!output.status.success());
            assert!(!ends.destination.log().iter().any(Request::writes));
            assert_eq!(ends.destination.state.lock().unwrap().uploads.len(), 1);
        }
        let output = relay_one_part_at_a_time(&ends, &mapping);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        assert!(ends.destination.object("backup", "tree/big").is_none());
        let state = ends.destination.state.lock().unwrap();
        assert_eq!(state.aborted, ["tree/big"], "size={size:?} extra={extra}");
        assert!(state.uploads.is_empty());
        assert!(databases(temp.path()).is_empty());
    }
}

#[test]
fn resumed_relay_checks_expected_hash_over_the_parts_it_will_publish() {
    #[derive(PartialEq)]
    enum Case {
        Unchanged,
        Changed,
        Mismatch,
        AddedHash,
    }
    use Case::*;
    let big = big();
    for case in [Unchanged, Changed, Mismatch, AddedHash] {
        let mismatch = case == Mismatch;
        let temp = crate::test_support::tempdir().unwrap();
        let ends = Ends::new(
            Route::Relay,
            temp.path(),
            &[("data", "tree/big", &big, &[])],
            &[],
        );
        let mapping = line(
            "big",
            serde_json::json!({
                "size": BIG, "expected_hash": expected(if mismatch { b"wrong" } else { &big })
            }),
        );
        // Simulate a bad first read with the same ETag. A later correct
        // read must not vouch for the wrong bytes in the unfinished upload.
        let change_first = || {
            let mut state = ends.source.state.lock().unwrap();
            state.objects.values_mut().next().unwrap().body[0] ^= 1;
        };
        if case == Changed {
            change_first();
        }
        if case == AddedHash {
            // No checksum was saved for the earlier, unchecked part.
            save_first_relay_part(&ends, &sized("big", BIG as u64));
        } else {
            save_first_relay_part(&ends, &mapping);
        }
        if case == Changed {
            change_first();
        }
        let output = relay_one_part_at_a_time(&ends, &mapping);
        let text = output_text(&output);
        assert_eq!(
            output.status.code(),
            Some(if mismatch { 23 } else { 0 }),
            "{text}"
        );
        assert_eq!(
            resume::offsets_read(&ends.source.log()),
            [0, resume::PART, 2 * resume::PART]
        );
        let parts = resume::parts_written(&ends.destination.log());
        assert_eq!(
            parts,
            if matches!(case, Changed | AddedHash) {
                vec![1, 2, 3]
            } else {
                vec![2, 3]
            }
        );
        assert!(databases(temp.path()).is_empty());
        if mismatch {
            assert!(ends.copied().is_empty());
            let state = ends.destination.state.lock().unwrap();
            assert_eq!(state.aborted, ["tree/big"]);
            assert!(state.completions.is_empty());
        } else {
            assert!(ends.copied()["tree/big"].0 == big);
            let state = ends.destination.state.lock().unwrap();
            assert!(!state.completions[0].contains("ChecksumSHA256"));
        }
    }
}

#[test]
fn a_multipart_upload_goes_on_in_a_rerun_of_the_mapping() {
    const PART: usize = 5 * 1024 * 1024;
    let big = big();
    // The rerun's mapping gives the object's size, or one from before the
    // object was what it is: of one request, or of parts cut elsewhere.
    for rerun_size in [BIG as u64, 1, PART as u64 + 1] {
        let temp = crate::test_support::tempdir().unwrap();
        let ends = Ends {
            route: Route::Relay,
            temp: temp.path().to_owned(),
            source: source_store(&big),
            destination: Store::start("destination-key", &[]),
        };
        let mapping = |size: u64| {
            std::fs::write(
                temp.path().join("mapping.ndjson"),
                sized("big.bin", size) + &sized("a.txt", 5),
            )
            .unwrap();
        };
        let copy = || {
            let mut command = ends.command();
            command
                .args(["cp", "--no-progress", "--from", "src://data", "-C", "logs"])
                .args(["--mapping", "mapping.ndjson", "--to", "dst://backup"])
                .args(["--into", "logs"])
                .args(["--performance-tuning", "s3-part-size=5M"]);
            command
        };
        // Interrupted once the first part is recorded, while the read of the
        // second waits out a throttle.
        mapping(BIG as u64);
        ends.source.faults.lock().unwrap().throttle_range_from = Some(PART);
        let (status, text, _) = interrupt(
            copy().env("SYQ_S3_RETRIES", "src=3|dst=0"),
            temp.path(),
            || resume::recorded_first_part(temp.path(), &ends.source),
        );
        assert!(!status.success(), "{text}");
        assert!(text.contains("rerun the command to continue"), "{text}");
        assert_eq!(ends.destination.state.lock().unwrap().uploads.len(), 1);
        assert_eq!(databases(temp.path()).len(), 1);
        ends.source.faults.lock().unwrap().throttle_range_from = None;
        ends.clear_logs();

        mapping(rerun_size);
        let output = copy().capture_output().unwrap();
        assert!(
            output.status.success(),
            "{rerun_size}: {}",
            output_text(&output)
        );
        assert!(planned_as_it_read(&output));
        assert!(
            ends.destination
                .object("backup", "logs/big.bin")
                .unwrap()
                .body
                == big,
            "{rerun_size}"
        );
        assert_eq!(
            ends.destination
                .object("backup", "logs/a.txt")
                .unwrap()
                .body,
            b"alpha"
        );
        // The upload goes on, whatever size the mapping gave: it is not
        // aborted, no other begins, and the first part is neither read
        // nor written again.
        let log = ends.destination.log();
        assert!(
            !log.iter()
                .any(|r| r.method == "POST" && r.query.contains_key("uploads")),
            "{rerun_size}: {log:?}"
        );
        let mut parts: Vec<&str> = log
            .iter()
            .filter(|r| r.method == "PUT")
            .filter_map(|r| r.query.get("partNumber").map(String::as_str))
            .collect();
        parts.sort_unstable();
        assert_eq!(parts, ["2", "3"], "{rerun_size}");
        assert!(
            !ends.source.log().iter().any(|r| r
                .headers
                .get("range")
                .is_some_and(|range| range.starts_with("bytes=0-"))),
            "{rerun_size}"
        );
        let state = ends.destination.state.lock().unwrap();
        assert!(
            state.aborted.is_empty(),
            "{rerun_size}: {:?}",
            state.aborted
        );
        assert!(state.uploads.is_empty(), "{rerun_size}");
    }
}

#[test]
fn a_copy_that_cannot_plan_as_it_reads_lists_everything_first() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        for (options, environment) in [
            (&["--s3-directory-markers=empty"][..], None),
            (&[][..], Some(LIST_FIRST)),
        ] {
            let ends = Ends::new(route, temp.path(), FILES, &[]);
            std::fs::write(temp.path().join("mapping.ndjson"), sizes()).unwrap();
            let mut command = ends.copy(Some("mapping.ndjson"), options);
            if let Some((name, value)) = environment {
                command.env(name, value);
            }
            let output = command.capture_output().unwrap();
            assert!(output.status.success(), "{}", output_text(&output));
            assert!(!planned_as_it_read(&output), "{route:?} {options:?}");
            assert_eq!(ends.copied(), files_copied(), "{route:?} {options:?}");
        }
    }
}

#[test]
fn an_entry_with_metadata_is_copied_with_it_and_reported_with_it() {
    let temp = crate::test_support::tempdir().unwrap();
    for route in ROUTES {
        let ends = Ends::new(route, temp.path(), FILES, &[]);
        let mapping = line(
            "a",
            serde_json::json!({"size": 4, "metadata": {"mode": 416, "mtime": 123}}),
        ) + &sized("z", 2);
        let output = ends.cp(&mapping, false, &["--results", "results.ndjson"]);
        assert!(output.status.success(), "{}", output_text(&output));
        let stored = ends.holder().object("backup", "tree/a").unwrap();
        let metadata = syq_metadata(&stored);
        assert_eq!(metadata["mode"], "416", "{route:?}");
        assert_eq!(metadata["mtime"], "123", "{route:?}");
        let results = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
        std::fs::remove_file(temp.path().join("results.ndjson")).unwrap();
        let record = results
            .lines()
            .map(|record| serde_json::from_str::<serde_json::Value>(record).unwrap())
            .find(|record| record["dst"]["value"] == "tree/a")
            .unwrap();
        assert_eq!(record["metadata"]["mode"], 416, "{route:?}: {record}");
        assert_eq!(record["metadata"]["mtime"], 123, "{route:?}: {record}");

        // An entry that fails when it is planned is reported with the
        // metadata it asked for too.
        let ends = Ends::new(route, temp.path(), FILES, &[]);
        let mapping = line("absent", serde_json::json!({"metadata": {"mode": 416}}));
        let output = ends.cp(&mapping, false, &["--results", "results.ndjson"]);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        let results = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
        std::fs::remove_file(temp.path().join("results.ndjson")).unwrap();
        let record = results
            .lines()
            .map(|record| serde_json::from_str::<serde_json::Value>(record).unwrap())
            .find(|record| record["dst"]["value"] == "tree/absent")
            .unwrap();
        assert_eq!(record["disposition"], "failed", "{route:?}: {record}");
        assert_eq!(record["metadata"]["mode"], 416, "{route:?}: {record}");
    }
}

#[test]
fn mapped_failures_preserve_permission_missing_and_conflict_details() {
    for route in ROUTES {
        let temp = crate::test_support::tempdir().unwrap();
        let ends = Ends::new(route, temp.path(), FILES, &[]);
        ends.source.faults.lock().unwrap().deny_objects = Some("tree/secret/".into());
        let mapping = line("secret/blocked", serde_json::json!({}))
            + &line("absent", serde_json::json!({}))
            + &entry("b/one", "as-dir", serde_json::json!({"kind": "dir"}))
            + &sized("a", 4);
        let output = ends.cp(&mapping, false, &["--results", "results.jsonl"]);
        assert_eq!(output.status.code(), Some(23), "{}", output_text(&output));
        let records = parsed_results(temp.path());
        assert_eq!(records.last().unwrap()["errors"], 3, "{records:?}");
        for (path, class, os, retry) in [
            ("tree/secret/blocked", "io", Some("permission_denied"), "no"),
            ("tree/absent", "io", Some("not_found"), "unknown"),
            ("tree/as-dir", "conflict", None, "no"),
        ] {
            let failed = records.iter().find(|r| r["dst"]["value"] == path).unwrap();
            assert_eq!(failed["disposition"], "failed");
            assert_eq!(failed["class"], class, "{records:?}");
            assert_eq!(failed["os_kind"].as_str(), os);
            assert_eq!(failed["retryable"], retry);
            assert!(records.iter().any(|r| r["type"] == "error"
                && r["class"] == class
                && r["os_kind"] == failed["os_kind"]
                && r["message"] == failed["message"]));
        }
    }
}

#[test]
fn a_per_object_denial_during_planning_fails_only_its_entry() {
    let temp = crate::test_support::tempdir().unwrap();
    let files: &[Seed<'_>] = &[
        ("data", "tree/secret/blocked", b"nope", &[]),
        ("data", "tree/a", b"aaaa", &[]),
    ];
    for route in ROUTES {
        let ends = Ends::new(route, temp.path(), files, &[]);
        ends.source.faults.lock().unwrap().deny_objects = Some("tree/secret/".into());
        let mapping = line(
            "secret/blocked",
            serde_json::json!({"size": 4, "metadata": {"mode": 416}}),
        ) + &sized("a", 4);
        let output = ends.cp(
            &mapping,
            false,
            &[
                "--where",
                "src.s3_last_modified is not null",
                "--results",
                "results.ndjson",
            ],
        );
        let text = output_text(&output);
        assert_eq!(output.status.code(), Some(23), "{route:?}: {text}");
        assert_eq!(
            ends.holder().object("backup", "tree/a").unwrap().body,
            b"aaaa",
            "{route:?}"
        );
        let results = std::fs::read_to_string(temp.path().join("results.ndjson")).unwrap();
        std::fs::remove_file(temp.path().join("results.ndjson")).unwrap();
        let record = results
            .lines()
            .map(|record| serde_json::from_str::<serde_json::Value>(record).unwrap())
            .find(|record| record["dst"]["value"] == "tree/secret/blocked")
            .unwrap();
        assert_eq!(record["disposition"], "failed", "{route:?}: {record}");
        assert_eq!(record["metadata"]["mode"], 416, "{route:?}: {record}");
    }
}

#[test]
fn a_mapping_size_above_the_relay_part_limit_is_refreshed_before_refusal() {
    let temp = crate::test_support::tempdir().unwrap();
    let ends = Ends::new(Route::Relay, temp.path(), FILES, &[]);
    // 11 TiB forces part_size() above the 1 GiB relay buffer cap; because
    // the size is only from the mapping, the relay must refresh live first.
    // A second entry has the empty destination listed, so the first is
    // planned from its mapping's size and reaches the relay with it. An
    // entry on its own is looked up at the source before that.
    let mapping = sized("a", 11 * (1u64 << 40)) + &sized("z", 2);
    let output = ends.cp(&mapping, false, &[]);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(planned_as_it_read(&output));
    assert_eq!(
        ends.destination.object("backup", "tree/a").unwrap().body,
        b"aaaa"
    );
    assert_eq!(
        ends.destination.object("backup", "tree/z").unwrap().body,
        b"zz"
    );
}

#[test]
fn a_resumed_multipart_replaced_by_a_directory_marker_copies_the_marker() {
    const PART: usize = 5 << 20;
    const BIG: usize = 2 * PART + 7;
    let big: Vec<u8> = (0..BIG).map(|i| (i % 251) as u8).collect();
    // Cover both a 1-entry mapping (prepare_copy HEAD path) and a 2-entry
    // mapping (Listed::Absent -> relay_parts -> resume_relay path).
    for extra in [false, true] {
        let temp = crate::test_support::tempdir().unwrap();
        let mut seeds: Vec<Seed<'_>> = vec![("data", "logs/big.bin", &big, &[])];
        let mut mapping = sized("big.bin", BIG as u64);
        if extra {
            seeds.push(("data", "logs/a.txt", b"alpha", &[]));
            mapping.push_str(&sized("a.txt", 5));
        }
        let ends = Ends::new(Route::Relay, temp.path(), &seeds, &[]);
        std::fs::write(temp.path().join("mapping.ndjson"), &mapping).unwrap();
        let copy = || {
            let mut command = ends.command();
            command
                .args(["cp", "--no-progress", "--from", "src://data", "-C", "logs"])
                .args(["--mapping", "mapping.ndjson", "--to", "dst://backup"])
                .args(["--into", "logs"])
                .args(["--performance-tuning", "s3-part-size=5M"]);
            command
        };
        ends.source.faults.lock().unwrap().throttle_range_from = Some(PART);
        let (status, text, _) = interrupt(
            copy().env("SYQ_S3_RETRIES", "src=3|dst=0"),
            temp.path(),
            || resume::recorded_first_part(temp.path(), &ends.source),
        );
        assert!(!status.success(), "extra={extra}: {text}");
        assert_eq!(ends.destination.state.lock().unwrap().uploads.len(), 1);
        ends.source.faults.lock().unwrap().throttle_range_from = None;
        {
            let mut state = ends.source.state.lock().unwrap();
            state
                .objects
                .remove(&("data".to_owned(), "logs/big.bin".to_owned()));
        }
        ends.source.put("data", "logs/big.bin/", b"");
        let output = copy().capture_output().unwrap();
        assert!(
            output.status.success(),
            "extra={extra}: {}",
            output_text(&output)
        );
        assert!(
            ends.destination.object("backup", "logs/big.bin/").is_some(),
            "extra={extra}"
        );
        assert!(
            ends.destination.state.lock().unwrap().uploads.is_empty(),
            "extra={extra}"
        );
    }
}
