//! Copies between buckets that plan as they list (`s3::transfer::streaming`),
//! between two services and inside one. They do where the stores document
//! byte order, as these fixtures are taken to ([`DOCUMENTED`]).
use super::*;

/// Lets a debug build take a loopback server to list in documented byte
/// order, as the fixtures do.
const DOCUMENTED: (&str, &str) = ("SYQ_TEST_S3_DIVIDE_LISTINGS", "1");
/// And makes it list everything before copying all the same.
const LIST_FIRST: (&str, &str) = ("SYQ_TEST_S3_LIST_FIRST", "1");
/// Makes a debug build say when a copy plans as it lists.
const REPORT_PLAN: (&str, &str) = ("SYQ_TEST_S3_REPORT_PLAN", "1");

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

/// A source tree whose names sort around the `/` of a directory, with
/// directory markers, a symlink, and a key outside the tree.
const SOURCE: &[Seed<'static>] = &[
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
    ("data", "tree/e/keep", b"keep", &[]),
    ("data", "tree/e/skip.tmp", b"tmp", &[]),
    ("data", "tree/link", b"target", LINK),
    ("data", "tree/z", b"zz", &[]),
];

/// What a destination holds before a copy: keys the source lacks, keys it
/// has with other contents, markers with and without anything kept beneath
/// them, and keys beneath the names of source files.
const DESTINATION: &[Seed<'static>] = &[
    ("backup", "elsewhere", b"outside", &[]),
    ("backup", "tree/a", b"old!", &[]),
    ("backup", "tree/a/under", b"beneath a file", &[]),
    ("backup", "tree/a.txt", b"other", &[]),
    ("backup", "tree/b/", b"", &[]),
    ("backup", "tree/b/old", b"old", &[]),
    ("backup", "tree/extra", b"extra", &[]),
    ("backup", "tree/gone/", b"", &[]),
    ("backup", "tree/gone/x", b"x", &[]),
    ("backup", "tree/kept/", b"", &[]),
    ("backup", "tree/kept/note.tmp", b"note", &[]),
    ("backup", "tree/z/under", b"beneath a file", &[]),
    ("backup", "tree0", b"after the tree", &[]),
];

/// Where a copy's two buckets are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    /// Two services: this machine relays each object.
    Relay,
    /// One service, which copies each object itself.
    Server,
}

struct Copied {
    output: Output,
    /// The destination bucket's keys, each with its contents and whether
    /// syq recorded it as a symlink.
    objects: BTreeMap<String, (Vec<u8>, bool)>,
    /// The requests the destination's service received, and the source's.
    destination: Vec<Request>,
    source: Vec<Request>,
}

impl Copied {
    fn text(&self) -> String {
        output_text(&self.output)
    }

    fn keys(&self) -> Vec<&str> {
        self.objects.keys().map(String::as_str).collect()
    }

    /// Whether the copy planned as it listed.
    fn planned_as_it_listed(&self) -> bool {
        self.text().contains("test hook: copy plans as it lists")
    }

    /// Requests to the destination's bucket: both buckets share a service
    /// when it copies inside itself.
    fn listings(&self) -> Vec<&Request> {
        self.destination
            .iter()
            .filter(|request| request.query.contains_key("list-type"))
            .collect()
    }

    fn heads(&self) -> Vec<&str> {
        self.destination
            .iter()
            .filter(|request| request.method == "HEAD" && !request.key.is_empty())
            .map(|request| request.key.as_str())
            .collect()
    }
}

/// One copy from `source` to `destination` objects, with the faults `prepare`
/// sets on the two stores.
struct Copy<'a> {
    route: Route,
    source: &'a [Seed<'a>],
    destination: &'a [Seed<'a>],
    arguments: Vec<&'a str>,
    environment: Vec<(&'a str, &'a str)>,
    prepare: &'a dyn Fn(&Store, &Store),
    /// Only the source's service documents its order.
    source_alone_documented: bool,
}

impl<'a> Copy<'a> {
    fn new(route: Route, arguments: &[&'a str]) -> Self {
        Self {
            route,
            source: SOURCE,
            destination: &[],
            arguments: arguments.to_vec(),
            environment: Vec::new(),
            prepare: &|_, _| {},
            source_alone_documented: false,
        }
    }

    /// From the source tree to the destination's, with `options`.
    fn tree(route: Route, options: &[&'a str]) -> Self {
        let to = match route {
            Route::Relay => "dst://backup/tree",
            Route::Server => "src://backup/tree",
        };
        let mut arguments = vec!["--from", "src://data/tree", "--to", to];
        arguments.extend_from_slice(options);
        Self::new(route, &arguments)
    }

    fn onto(mut self, destination: &'a [Seed<'a>]) -> Self {
        self.destination = destination;
        self
    }

    /// To a service that does not document the order of its listings, as
    /// from AWS to another provider.
    fn onto_an_undocumented_order(mut self) -> Self {
        assert_eq!(self.route, Route::Relay);
        self.source_alone_documented = true;
        self
    }

    /// The same copy, listing everything first.
    fn listing_first(mut self) -> Self {
        self.environment.push(LIST_FIRST);
        self
    }

    fn prepared(mut self, prepare: &'a dyn Fn(&Store, &Store)) -> Self {
        self.prepare = prepare;
        self
    }

    fn run(&self) -> Copied {
        let temp = crate::test_support::tempdir().unwrap();
        // A service that copies inside itself holds both buckets.
        let (source, destination) = match self.route {
            Route::Relay => (
                Store::start("source-key", self.source),
                Store::start("destination-key", self.destination),
            ),
            Route::Server => {
                let objects: Vec<Seed<'_>> = self
                    .source
                    .iter()
                    .chain(self.destination)
                    .copied()
                    .collect();
                (
                    Store::start("source-key", &objects),
                    Store::start("destination-key", &[]),
                )
            }
        };
        (self.prepare)(&source, &destination);
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        command
            .env(DOCUMENTED.0, DOCUMENTED.1)
            .env(REPORT_PLAN.0, REPORT_PLAN.1)
            .args(["cp", "--no-progress"])
            .args(&self.arguments);
        if self.source_alone_documented {
            command.env(DOCUMENTED.0, &source.address);
        }
        for (name, value) in &self.environment {
            command.env(name, value);
        }
        let output = command.capture_output().unwrap();
        let holder = match self.route {
            Route::Relay => &destination,
            Route::Server => &source,
        };
        let objects = holder
            .state
            .lock()
            .unwrap()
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
            .collect();
        Copied {
            output,
            objects,
            destination: holder.log(),
            source: source.log(),
        }
    }
}

const ROUTES: [Route; 2] = [Route::Relay, Route::Server];

/// How finely objects are divided depends on all that a copy holds, which its
/// first keys do not tell.
#[test]
fn a_copy_that_goes_on_listing_keeps_the_usual_parts() {
    let large = vec![7; 20 << 20];
    // These services take a moment to answer. For nearby ones, parts are large.
    let slow = || Some(Arc::<Concurrency>::default());
    let objects: &[Seed<'_>] = &[
        ("data", "tree/a", &large, &[]),
        ("data", "tree/b", b"b", &[]),
        ("data", "tree/c", b"c", &[]),
    ];
    let source = Store::start_counting("source-key", objects, slow());
    for (goes_on, parts) in [(false, vec![1, 2, 3, 4]), (true, vec![1, 2, 3])] {
        let temp = crate::test_support::tempdir().unwrap();
        let destination = Store::start_counting("destination-key", &[], slow());
        {
            let mut faults = source.faults.lock().unwrap();
            faults.page_size = goes_on.then_some(2);
            // Longer than the copy waits for more keys before it plans.
            faults.slow_continued_listing = goes_on.then_some(Duration::from_millis(1500));
        }
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        let output = command
            .env(DOCUMENTED.0, DOCUMENTED.1)
            .args(["cp", "--no-progress", "--from", "src://data/tree"])
            .args(["--to", "dst://backup/tree"])
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        assert_eq!(destination.keys("backup").len(), 3);
        let written = resume::parts_written(&destination.log());
        assert_eq!(written, parts, "goes on: {goes_on}");
    }
}

#[test]
fn a_fresh_copy_a_rerun_and_a_prune_join_the_two_listings() {
    for route in ROUTES {
        // Pages of three keys make each listing take several requests.
        let paged: &dyn Fn(&Store, &Store) = &|source, destination| {
            source.faults.lock().unwrap().page_size = Some(3);
            destination.faults.lock().unwrap().page_size = Some(3);
        };
        // Nothing at the destination: every object is copied, with no
        // request about any one of them.
        let fresh = Copy::tree(route, &[]).prepared(paged).run();
        assert!(fresh.output.status.success(), "{route:?}: {}", fresh.text());
        assert_eq!(
            fresh.keys(),
            [
                "tree/a",
                "tree/a-b",
                "tree/a.txt",
                "tree/b/",
                "tree/b/one",
                "tree/b/two",
                "tree/c/",
                "tree/d/deep/",
                "tree/d/file",
                "tree/e/keep",
                "tree/e/skip.tmp",
                "tree/link",
                "tree/z",
            ],
            "{route:?}"
        );
        assert_eq!(fresh.objects["tree/a.txt"], (b"alpha".to_vec(), false));
        assert_eq!(fresh.objects["tree/link"], (b"target".to_vec(), true));
        assert_eq!(fresh.objects["tree/c/"], (Vec::new(), false));

        // Onto a destination that holds other things, pruning: what the
        // source lacks goes, with the markers nothing is left beneath.
        let pruned = Copy::tree(route, &["--prune", "--ignore", "*.tmp"])
            .onto(DESTINATION)
            .prepared(paged)
            .run();
        assert!(
            pruned.output.status.success(),
            "{route:?}: {}",
            pruned.text()
        );
        assert_eq!(
            pruned.keys(),
            [
                "elsewhere",
                "tree/a",
                "tree/a-b",
                "tree/a.txt",
                "tree/b/",
                "tree/b/one",
                "tree/b/two",
                "tree/c/",
                "tree/d/deep/",
                "tree/d/file",
                "tree/e/keep",
                // Ignored at both ends: not copied, and kept with the
                // marker above it.
                "tree/kept/",
                "tree/kept/note.tmp",
                "tree/link",
                "tree/z",
                "tree0",
            ],
            "{route:?}: {}",
            pruned.text()
        );
        assert_eq!(pruned.objects["tree/a"].0, b"aaaa");
        assert_eq!(pruned.objects["tree/a.txt"].0, b"alpha");
        assert!(
            pruned.text().contains("6 deletions planned, 6 removed"),
            "{route:?}: {}",
            pruned.text()
        );
        // One listing of the destination served both the copy and the
        // prune. Inside one service the log holds the source's too.
        if route == Route::Server {
            continue;
        }
        let listed: BTreeSet<&str> = pruned
            .listings()
            .iter()
            .filter(|request| request.query["prefix"] == "tree/")
            .filter_map(|request| request.query.get("continuation-token").map(String::as_str))
            .collect();
        let pages = pruned
            .listings()
            .iter()
            .filter(|request| request.query["prefix"] == "tree/")
            .count();
        assert_eq!(
            listed.len() + 1,
            pages,
            "{route:?}: a page was listed twice"
        );
    }
}

#[test]
fn a_rerun_copies_nothing_and_asks_only_about_keys_it_finds() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = Store::start("source-key", SOURCE);
    let destination = Store::start("destination-key", &[]);
    let copy = |options: &[&str]| {
        let mut command = syq(temp.path());
        configure(&mut command, &source, &destination);
        command
            .env(DOCUMENTED.0, DOCUMENTED.1)
            .args(["cp", "--no-progress"])
            .args(["--from", "src://data/tree", "--to", "dst://backup/tree"])
            .args(options)
            .capture_output()
            .unwrap()
    };
    let first = copy(&[]);
    assert!(first.status.success(), "{}", output_text(&first));
    assert!(destination
        .log()
        .iter()
        .all(|request| request.method != "HEAD"));
    source.put("data", "tree/new", b"new");
    destination.clear_log();
    let second = copy(&["--prune"]);
    assert!(second.status.success(), "{}", output_text(&second));
    let log = destination.log();
    let written: Vec<&str> = log
        .iter()
        .filter(|request| request.method == "PUT")
        .map(|request| request.key.as_str())
        .collect();
    assert_eq!(written, ["tree/new"]);
    // The new key falls between two the destination lists: it is absent.
    assert!(
        !log.iter()
            .any(|request| request.method == "HEAD" && request.key == "tree/new"),
        "{log:?}"
    );
    assert!(output_text(&second).contains("No deletions planned"));
}

/// What two copies of one command leave behind and report.
fn same_outcome(name: &str, streamed: &Copied, listed: &Copied) {
    // A command that is refused shows nothing about either plan.
    assert_ne!(
        streamed.output.status.code(),
        Some(2),
        "{name}: {}",
        streamed.text()
    );
    assert_eq!(
        streamed.output.status.code(),
        listed.output.status.code(),
        "{name}: planning as it lists:\n{}\nlisting first:\n{}",
        streamed.text(),
        listed.text()
    );
    assert_eq!(
        streamed.objects,
        listed.objects,
        "{name}: planning as it lists:\n{}\nlisting first:\n{}",
        streamed.text(),
        listed.text()
    );
    // The lines that count what was done, without the time it took.
    let counts = |copied: &Copied| -> Vec<String> {
        String::from_utf8_lossy(&copied.output.stdout)
            .lines()
            .map(|line| line.split(" in ").next().unwrap().to_owned())
            .collect()
    };
    assert_eq!(counts(streamed), counts(listed), "{name}");
    let written = |copied: &Copied| -> BTreeSet<(String, String)> {
        copied
            .destination
            .iter()
            .filter(|request| request.writes())
            .filter(|request| !request.query.contains_key("delete"))
            .map(|request| (request.method.clone(), request.key.clone()))
            .collect()
    };
    assert_eq!(written(streamed), written(listed), "{name}");
}

/// Option groups whose copies must come out the same whichever way they are
/// planned, onto an empty destination and onto [`DESTINATION`].
const BASIC_OPTIONS: &[&[&str]] = &[
    &[],
    &["--dry-run"],
    &["--prune"],
    &["--prune", "--dry-run"],
    &["--prune", "--max-delete", "2"],
];

const EXPRESSION_OPTIONS: &[&[&str]] = &[
    &["--where", "src.size > 2B"],
    &["--where", "src.size > 2B", "--prune"],
    &["--where", "src.name = 'one'", "--prune"],
    &["--copy-if", "src.size > 2B"],
    &["--copy-if", "src.size > 2B", "--prune"],
];

const IGNORE_OPTIONS: &[&[&str]] = &[
    &["--ignore", "*.tmp"],
    &["--ignore", "*.tmp", "--prune"],
    &["--ignore", "b", "--ignore", "a*", "--prune"],
    &["--ignore", "/e", "--prune"],
];

const MARKER_OPTIONS: &[&[&str]] = &[
    &["--s3-directory-markers", "empty"],
    &["--s3-directory-markers", "empty", "--prune"],
    &[
        "--s3-directory-markers",
        "empty",
        "--ignore",
        "one",
        "--ignore",
        "two",
    ],
    &[
        "--s3-directory-markers",
        "empty",
        "--where",
        "src.size > 2B",
    ],
    &["--s3-directory-markers", "none"],
    &["--s3-directory-markers", "none", "--prune"],
];

const UPDATE_OPTIONS: &[&[&str]] = &[
    &["--if-exists=keep"],
    &["--if-exists=keep", "--prune"],
    &["--if-exists=update-if-older"],
    &["--if-exists=update-if-older", "--prune"],
];

const EXISTENCE_OPTIONS: &[&[&str]] = &[
    &["--if-exists=error"],
    &["--if-exists=error-if-different"],
    &["--only-existing"],
    &["--only-existing", "--prune"],
];

/// Representative subset that takes each kind of decision once, for the copies
/// where the whole list would mostly repeat requests: each request is a
/// connection to the fixture.
const FEW: &[&[&str]] = &[
    &[],
    &["--prune"],
    &["--prune", "--dry-run"],
    &["--where", "src.size > 2B", "--prune"],
    &["--ignore", "*.tmp", "--prune"],
    &["--s3-directory-markers", "empty", "--prune"],
    &["--s3-directory-markers", "none", "--prune"],
    &["--if-exists=keep", "--prune"],
    &["--if-exists=update-if-older", "--prune"],
    &["--only-existing", "--prune"],
];

/// And those that do not prune, which a copy to a service that does not
/// document its order still plans as it lists.
const UNPRUNED: &[&[&str]] = &[
    &[],
    &["--dry-run"],
    &["--where", "src.size > 2B"],
    &["--ignore", "*.tmp"],
    &["--s3-directory-markers", "empty"],
    &["--if-exists=keep"],
    &["--if-exists=update-if-older"],
    &["--if-exists=error-if-different"],
    &["--only-existing"],
];

/// Each of `options` copies alike whichever way it is planned, onto
/// `destination`, whose service documents its order or not.
fn options_decide_alike(
    route: Route,
    options: &[&[&str]],
    destination: &[Seed<'_>],
    documented: bool,
) {
    for options in options {
        // Pages of three keys make each listing take several requests. A
        // copy that does not prune lists its destination only as far as
        // that saves requests, which depends on how much of the plan is
        // known by then, and a dry run counts a symlink it need not ask
        // about as a file. One page decides every key either way.
        let pruning = options.contains(&"--prune");
        let paged: &dyn Fn(&Store, &Store) = &|source, target| {
            source.faults.lock().unwrap().page_size = Some(3);
            target.faults.lock().unwrap().page_size = pruning.then_some(3);
        };
        let copy = || {
            let copy = Copy::tree(route, options).onto(destination).prepared(paged);
            if documented {
                copy
            } else {
                copy.onto_an_undocumented_order()
            }
        };
        let streamed = copy().run();
        let listed = copy().listing_first().run();
        let name = format!(
            "{route:?} {options:?} onto {} keys, destination order documented: {documented}",
            destination.len()
        );
        assert!(
            !streamed.text().contains("out of UTF-8 byte order")
                && !streamed.text().contains("Usage:"),
            "{name}: {}",
            streamed.text()
        );
        // Pruning joins the destination's listing, which must then be in a
        // documented order too; and markers for directories with nothing
        // selected beneath them need the whole plan when `--where` or
        // `--copy-if` decides what is selected.
        let whole_plan = options.contains(&"empty")
            && (options.contains(&"--where") || options.contains(&"--copy-if"));
        let expected = !whole_plan && (documented || !options.contains(&"--prune"));
        assert_eq!(streamed.planned_as_it_listed(), expected, "{name}");
        assert!(!listed.planned_as_it_listed(), "{name}");
        same_outcome(&name, &streamed, &listed);
    }
}

#[test]
fn every_option_decides_as_the_plan_listed_first_does_basic_and_prune() {
    options_decide_alike(Route::Relay, BASIC_OPTIONS, DESTINATION, true);
}

#[test]
fn every_option_decides_as_the_plan_listed_first_does_expressions() {
    options_decide_alike(Route::Relay, EXPRESSION_OPTIONS, DESTINATION, true);
}

#[test]
fn every_option_decides_as_the_plan_listed_first_does_ignores() {
    options_decide_alike(Route::Relay, IGNORE_OPTIONS, DESTINATION, true);
}

#[test]
fn every_option_decides_as_the_plan_listed_first_does_directory_markers() {
    options_decide_alike(Route::Relay, MARKER_OPTIONS, DESTINATION, true);
}

#[test]
fn every_option_decides_as_the_plan_listed_first_does_if_exists_keep_and_update() {
    options_decide_alike(Route::Relay, UPDATE_OPTIONS, DESTINATION, true);
}

#[test]
fn every_option_decides_as_the_plan_listed_first_does_if_exists_error_and_only_existing() {
    options_decide_alike(Route::Relay, EXISTENCE_OPTIONS, DESTINATION, true);
}

#[test]
fn copies_onto_an_empty_destination_decide_as_the_plan_listed_first_does() {
    let options: &[&[&str]] = &[
        &[],
        &["--prune"],
        &["--prune", "--dry-run"],
        &["--s3-directory-markers", "empty", "--prune"],
        &["--if-exists=keep", "--prune"],
    ];
    options_decide_alike(Route::Relay, options, &[], true);
}

#[test]
fn copies_inside_a_service_decide_as_the_plan_listed_first_does() {
    options_decide_alike(Route::Server, FEW, DESTINATION, true);
}

#[test]
fn copies_onto_an_undocumented_order_decide_as_the_plan_listed_first_does() {
    options_decide_alike(Route::Relay, UNPRUNED, DESTINATION, false);
    // One that prunes lists everything first there.
    options_decide_alike(Route::Relay, &[&["--prune"]], DESTINATION, false);
}

#[test]
fn sources_named_in_every_way_decide_as_the_plan_listed_first_does() {
    for route in ROUTES {
        let to = match route {
            Route::Relay => "dst://backup",
            Route::Server => "src://backup",
        };
        let into = format!("{to}/x/");
        let mut cases: Vec<Vec<&str>> = vec![
            // Named sources: a prefix, a file and a symlink.
            vec![
                "--from",
                "src://data/tree",
                "b",
                "a.txt",
                "link",
                "--to",
                &into,
            ],
            vec![
                "--from",
                "src://data",
                "tree/b",
                "tree/e",
                "--to",
                to,
                "--into",
                "tree",
                "--prune",
            ],
            vec![
                "--from",
                "src://data",
                "tree/b",
                "--to",
                to,
                "--as",
                "tree/b",
                "--prune",
            ],
            // The whole bucket.
            vec![
                "--from",
                "src://data",
                "--srcs-in",
                ".",
                "--to",
                &into,
                "--prune",
            ],
        ];
        if route == Route::Relay {
            cases.extend([
                vec![
                    "--from",
                    "src://data",
                    "tree",
                    "--to",
                    to,
                    "--into",
                    ".",
                    "--prune",
                ],
                vec![
                    "--from",
                    "src://data",
                    "tree/a.txt",
                    "--to",
                    to,
                    "--as",
                    "renamed",
                ],
                vec![
                    "--from",
                    "src://data",
                    "-C",
                    "tree",
                    "b",
                    "d",
                    "--to",
                    to,
                    "--into",
                    "tree",
                ],
                vec![
                    "--from",
                    "src://data",
                    "-C",
                    "tree",
                    "--src-dir",
                    "b",
                    "--to",
                    to,
                ],
                vec![
                    "--from",
                    "src://data",
                    "-C",
                    "tree",
                    "--src-non-dir",
                    "a",
                    "--to",
                    to,
                ],
                // A prefix that holds nothing, and names that are not what
                // they are said to be.
                vec!["--from", "src://data/none", "--to", &into],
                vec![
                    "--from",
                    "src://data",
                    "tree/b",
                    "tree/none",
                    "--to",
                    to,
                    "--into",
                    "x",
                ],
                vec!["--from", "src://data", "--src-dir", "tree/a", "--to", to],
                vec![
                    "--from",
                    "src://data",
                    "--src-non-dir",
                    "tree/b",
                    "--to",
                    to,
                ],
            ]);
        }
        for case in cases {
            let copy = || Copy::new(route, &case).onto(DESTINATION);
            let streamed = copy().run();
            let listed = copy().listing_first().run();
            assert!(!streamed.text().contains("Usage:"), "{}", streamed.text());
            assert!(!listed.planned_as_it_listed(), "{route:?} {case:?}");
            same_outcome(&format!("{route:?} {case:?}"), &streamed, &listed);
        }
    }
}

#[test]
fn a_refused_destination_listing_leaves_keep_copies_to_their_heads() {
    // Enough objects that the copy tries the request that shows an empty
    // destination.
    let names: Vec<String> = (0..80).map(|index| format!("tree/k{index:03}")).collect();
    let source: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("data", name.as_str(), &b"contents"[..], &[][..]))
        .collect();
    let existing: &[Seed<'static>] = &[("backup", "tree/k007", b"kept", &[])];
    let denied: &dyn Fn(&Store, &Store) = &|_, destination| {
        destination.faults.lock().unwrap().deny_listing = true;
    };
    let copy = |options: &[&'static str]| {
        let mut copy = Copy::tree(Route::Relay, options)
            .onto(existing)
            .prepared(denied);
        copy.source = &source;
        copy.run()
    };
    // The policy needs only access to the objects: each key is asked about.
    for options in [&["--if-exists=keep"][..], &["--only-existing"]] {
        let copied = copy(options);
        assert!(copied.output.status.success(), "{}", copied.text());
        assert_eq!(copied.heads().len(), 80, "{options:?}");
        assert_eq!(copied.listings().len(), 1, "{options:?}");
        let expected = if options == ["--if-exists=keep"] {
            // The existing object is kept, and the others are written.
            assert_eq!(copied.objects["tree/k007"].0, b"kept");
            80
        } else {
            assert_eq!(copied.objects["tree/k007"].0, b"contents");
            1
        };
        assert_eq!(copied.objects.len(), expected, "{options:?}");
    }
    // A copy that relies on its destination listing fails, as it does when
    // the plan is listed first.
    let copied = copy(&[]);
    assert!(!copied.output.status.success(), "{}", copied.text());
    assert_eq!(copied.objects.len(), 1);
    // And one that prunes reports the listing, copies, and deletes nothing.
    let copied = copy(&["--prune"]);
    assert_eq!(copied.output.status.code(), Some(23), "{}", copied.text());
    assert!(
        copied.text().contains("list S3 destination"),
        "{}",
        copied.text()
    );
    assert!(
        copied.text().contains("skipping deletions"),
        "{}",
        copied.text()
    );
    assert_eq!(copied.objects.len(), 80);
}

#[test]
fn keys_out_of_order_behind_a_token_fall_back_without_losing_or_pruning_any() {
    let source: &[Seed<'static>] = &[
        ("data", "tree/a", b"from a", &[]),
        ("data", "tree/m", b"from m", &[]),
        ("data", "tree/z", b"from z", &[]),
    ];
    let existing: &[Seed<'static>] = &[
        ("backup", "tree/a", b"old a", &[]),
        ("backup", "tree/extra", b"extra", &[]),
        ("backup", "tree/z", b"old z", &[]),
    ];
    for route in ROUTES {
        // Each store in turn returns its first key last: `z` on the first
        // page and `a` behind its continuation token. No object's copy has
        // begun by then.
        for (misordered, options, destination) in [
            ("source", &["--prune"][..], existing),
            ("destination", &["--prune"], existing),
            ("source", &["--prune", "--dry-run"], existing),
            ("destination", &["--prune", "--dry-run"], existing),
            // The copy that starts afresh creates each object once.
            ("source", &["--if-exists=error"], &[]),
        ] {
            let prepare: &dyn Fn(&Store, &Store) = &|source, destination| {
                // Inside one service the source holds both buckets.
                let store = if misordered == "source" || route == Route::Server {
                    source
                } else {
                    destination
                };
                let mut faults = store.faults.lock().unwrap();
                faults.page_size = Some(2);
                faults.first_listed_last = true;
            };
            let copy = || {
                let mut copy = Copy::tree(route, options)
                    .onto(destination)
                    .prepared(prepare);
                copy.source = source;
                copy
            };
            let copied = copy().run();
            let name = format!("{route:?} {options:?}, {misordered} out of order");
            assert!(copied.output.status.success(), "{name}: {}", copied.text());
            assert!(copied.planned_as_it_listed(), "{name}");
            let warnings = copied
                .text()
                .matches("out of UTF-8 byte order; listing every key before copying instead")
                .count();
            assert_eq!(warnings, 1, "{name}: {}", copied.text());
            // Nothing is counted or written twice: the copy reports what one
            // that listed everything first reports.
            same_outcome(&name, &copied, &copy().listing_first().run());
            if options.contains(&"--dry-run") {
                assert!(
                    copied
                        .text()
                        .contains("1 deletion planned after a successful copy"),
                    "{name}: {}",
                    copied.text()
                );
                assert_eq!(copied.objects["tree/a"].0, b"old a", "{name}");
                continue;
            }
            // Every source key arrived, and only the key the source lacks
            // went: `a`, which the listings showed late, is neither lost
            // nor deleted.
            assert_eq!(
                copied.keys(),
                ["tree/a", "tree/m", "tree/z"],
                "{name}: {}",
                copied.text()
            );
            for key in ["a", "m", "z"] {
                assert_eq!(
                    copied.objects[&format!("tree/{key}")].0,
                    format!("from {key}").as_bytes(),
                    "{name}"
                );
            }
            if options.contains(&"--prune") {
                assert!(
                    copied.text().contains("1 deletion planned, 1 removed"),
                    "{name}: {}",
                    copied.text()
                );
            }
            // A continuation token is never replaced by a start.
            for request in copied.source.iter().chain(&copied.destination) {
                assert!(
                    !(request.query.contains_key("continuation-token")
                        && request.query.contains_key("start-after")),
                    "{name}: {request:?}"
                );
            }
        }
    }
}

#[test]
fn a_listing_that_fails_part_way_fails_the_copy_and_prunes_nothing() {
    for failing in ["source", "destination"] {
        let prepare: &dyn Fn(&Store, &Store) = &|source, destination| {
            let store = if failing == "source" {
                source
            } else {
                destination
            };
            let mut faults = store.faults.lock().unwrap();
            faults.page_size = Some(4);
            faults.fail_continued_listing = true;
        };
        let copied = Copy::tree(Route::Relay, &["--prune"])
            .onto(DESTINATION)
            .prepared(prepare)
            .run();
        let name = format!("{failing} listing fails");
        assert!(!copied.output.status.success(), "{name}: {}", copied.text());
        assert!(
            copied.text().contains("injected listing failure"),
            "{name}: {}",
            copied.text()
        );
        // Nothing the destination alone holds was deleted.
        for key in ["tree/extra", "tree/gone/x", "tree/b/old", "tree/z/under"] {
            assert!(copied.objects.contains_key(key), "{name}: {key}");
        }
        assert!(
            !copied
                .destination
                .iter()
                .any(|request| request.method == "DELETE" || request.query.contains_key("delete")),
            "{name}"
        );
    }
}

#[test]
fn sources_whose_destinations_meet_are_checked_over_the_whole_plan() {
    let source: &[Seed<'static>] = &[
        ("data", "one/a", b"file", &[]),
        ("data", "two/a/child", b"child", &[]),
    ];
    for route in ROUTES {
        let to = match route {
            Route::Relay => "dst://backup",
            Route::Server => "src://backup",
        };
        // The file `joined/a` and the directory `joined/a/` collide.
        let arguments = [
            "--from",
            "src://data",
            "one/a",
            "two/a",
            "--to",
            to,
            "--into",
            "joined",
        ];
        let mut copy = Copy::new(route, &arguments);
        copy.source = source;
        let copied = copy.run();
        assert!(
            !copied.output.status.success(),
            "{route:?}: {}",
            copied.text()
        );
        assert!(
            copied
                .text()
                .contains("file/directory collision at \"joined/a\""),
            "{route:?}: {}",
            copied.text()
        );
        assert!(copied.objects.is_empty(), "{route:?}");
        // An ignored file claims nothing: the directory is copied.
        let mut arguments = arguments.to_vec();
        arguments.extend(["--ignore", "a"]);
        let mut copy = Copy::new(route, &arguments);
        copy.source = source;
        let copied = copy.run();
        assert!(
            copied.output.status.success(),
            "{route:?}: {}",
            copied.text()
        );
        assert_eq!(copied.keys(), ["joined/a/child"], "{route:?}");
    }
}

#[test]
fn a_collision_inside_one_source_stops_the_copy_before_any_deletion() {
    // Many names sort between the file and what lies beneath it.
    let mut names: Vec<String> = vec!["tree/q".into()];
    names.extend((0..40).map(|index| format!("tree/q-{index:02}")));
    names.push("tree/q/r".into());
    let source: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("data", name.as_str(), &b"x"[..], &[][..]))
        .collect();
    for route in ROUTES {
        let paged: &dyn Fn(&Store, &Store) = &|source, _| {
            source.faults.lock().unwrap().page_size = Some(7);
        };
        let mut copy = Copy::tree(route, &["--prune"])
            .onto(DESTINATION)
            .prepared(paged);
        copy.source = &source;
        let copied = copy.run();
        assert!(
            !copied.output.status.success(),
            "{route:?}: {}",
            copied.text()
        );
        assert!(
            copied
                .text()
                .contains("file/directory collision at \"tree/q\""),
            "{route:?}: {}",
            copied.text()
        );
        assert!(copied.objects.contains_key("tree/extra"), "{route:?}");
        assert!(!copied.objects.contains_key("tree/q/r"), "{route:?}");
    }
}

#[test]
fn a_copy_of_one_object_lists_nothing_at_the_destination() {
    let source: &[Seed<'static>] = &[("data", "tree/only", b"one", &[])];
    let mut copy = Copy::tree(Route::Relay, &[]);
    copy.source = source;
    let copied = copy.run();
    assert!(copied.output.status.success(), "{}", copied.text());
    assert_eq!(copied.keys(), ["tree/only"]);
    assert!(copied.listings().is_empty(), "{:?}", copied.destination);
    assert_eq!(copied.heads(), ["tree/only"]);
}

#[test]
fn a_documented_order_is_listed_in_ranges_ahead_of_the_copy() {
    // Forty directories of three hundred objects: twelve pages of keys.
    let names: Vec<String> = (0..40)
        .flat_map(|d| (0..300).map(move |f| format!("tree/d{d:02}/f{f:03}")))
        .collect();
    let source: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("data", name.as_str(), &b"x"[..], &[][..]))
        .collect();
    let existing: Vec<Seed<'_>> = names
        .iter()
        .step_by(7)
        .map(|name| ("backup", name.as_str(), &b"y"[..], &[][..]))
        .chain([("backup", "tree/d20/gone", &b"z"[..], &[][..])])
        .collect();
    for options in [&["--dry-run"][..], &["--dry-run", "--prune"]] {
        let mut copy = Copy::tree(Route::Relay, options).onto(&existing);
        copy.source = &source;
        let copied = copy.run();
        assert!(copied.output.status.success(), "{}", copied.text());
        assert!(
            copied.text().contains("Would copy 12,000 objects"),
            "{}",
            copied.text()
        );
        if options.contains(&"--prune") {
            assert!(
                copied
                    .text()
                    .contains("1 deletion planned after a successful copy"),
                "{}",
                copied.text()
            );
        }
        let listings: Vec<&Request> = copied
            .source
            .iter()
            .filter(|request| request.query.contains_key("list-type"))
            .collect();
        // Ranges start after a directory's name; every other page of keys
        // continues the one before.
        let starts: Vec<&str> = listings
            .iter()
            .filter_map(|request| request.query.get("start-after").map(String::as_str))
            .collect();
        assert!(!starts.is_empty(), "the listing was never divided");
        assert!(
            starts.iter().all(|start| start.ends_with('/')),
            "{starts:?}"
        );
        assert!(listings.iter().all(|request| {
            !(request.query.contains_key("start-after")
                && request.query.contains_key("continuation-token"))
        }));
        // Within the share of extra requests the listing allows itself.
        let pages = listings
            .iter()
            .filter(|request| !request.query.contains_key("delimiter"))
            .count();
        assert!(
            listings.len() <= 12 + 12 / 4 + 4,
            "{} requests",
            listings.len()
        );
        assert!(pages >= 12);
    }
}

#[test]
fn a_destination_without_documented_order_is_listed_whole_or_asked_about() {
    // Enough objects for a listing of the destination to be worth making.
    let names: Vec<String> = (0..100).map(|index| format!("tree/k{index:03}")).collect();
    let source: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("data", name.as_str(), &b"contents"[..], &[][..]))
        .collect();
    let few: &[Seed<'static>] = &[
        ("backup", "tree/k010", b"old", &[]),
        ("backup", "tree/other", b"other", &[]),
        ("backup", "tree/others", b"others", &[]),
    ];
    let many: Vec<String> = (0..50).map(|index| format!("tree/z{index:03}")).collect();
    let many: Vec<Seed<'_>> = many
        .iter()
        .map(|name| ("backup", name.as_str(), &b"other"[..], &[][..]))
        .collect();
    let paged: &dyn Fn(&Store, &Store) = &|_, destination| {
        destination.faults.lock().unwrap().page_size = Some(10);
    };
    let copy = |destination: &[Seed<'_>]| {
        let mut copy = Copy::tree(Route::Relay, &[])
            .onto(destination)
            .prepared(paged)
            .onto_an_undocumented_order();
        copy.source = &source;
        let copied = copy.run();
        assert!(copied.output.status.success(), "{}", copied.text());
        assert!(copied.planned_as_it_listed(), "{}", copied.text());
        assert!(names
            .iter()
            .all(|name| copied.objects[name].0 == b"contents"));
        copied
    };
    // A destination that a few requests list to its end shows which keys
    // are absent, whatever order it lists in: none of them is asked about.
    let copied = copy(few);
    assert_eq!(copied.listings().len(), 2, "{:?}", copied.listings());
    assert!(copied.heads().is_empty(), "{:?}", copied.heads());
    assert!(copied
        .listings()
        .iter()
        .all(|request| !request.query.contains_key("start-after")));
    // One that takes more shows nothing: a key's place between two others
    // means nothing there, so every key is asked about.
    let copied = copy(&many);
    assert_eq!(copied.listings().len(), 3, "{:?}", copied.listings());
    assert_eq!(copied.heads().len(), 100);
}

#[test]
fn a_listing_out_of_order_after_copies_began_stops_the_copy() {
    // The source returns its first key last, behind a continuation token
    // that takes a while to answer: the first page's objects are copied
    // before the key out of order shows.
    let source: &[Seed<'static>] = &[
        ("data", "tree/a", b"from a", &[]),
        ("data", "tree/b", b"from b", &[]),
        ("data", "tree/c", b"from c", &[]),
        ("data", "tree/d", b"from d", &[]),
    ];
    let existing: &[Seed<'static>] = &[("backup", "tree/extra", b"extra", &[])];
    let misordered: &dyn Fn(&Store, &Store) = &|source, _| {
        let mut faults = source.faults.lock().unwrap();
        faults.page_size = Some(2);
        faults.first_listed_last = true;
        faults.slow_continued_listing = Some(Duration::from_secs(3));
    };
    for (options, destination, kept) in [
        (
            &["--prune"][..],
            existing,
            &["tree/b", "tree/c", "tree/extra"][..],
        ),
        // A copy that started afresh would refuse the objects this one
        // created.
        (&["--if-exists=error"], &[], &["tree/b", "tree/c"]),
    ] {
        let mut copy = Copy::tree(Route::Relay, options)
            .onto(destination)
            .prepared(misordered);
        copy.source = source;
        let copied = copy.run();
        assert_eq!(
            copied.output.status.code(),
            Some(1),
            "{options:?}: {}",
            copied.text()
        );
        assert!(
            copied
                .text()
                .contains("out of UTF-8 byte order after the copy began"),
            "{options:?}: {}",
            copied.text()
        );
        assert!(
            !copied.text().contains("listing every key before copying"),
            "{options:?}: {}",
            copied.text()
        );
        // What was copied stays. Nothing else was copied, nothing was
        // copied or asked about again, and nothing was deleted.
        assert_eq!(copied.keys(), kept, "{options:?}: {}", copied.text());
        let mut written: Vec<&str> = copied
            .destination
            .iter()
            .filter(|request| request.writes())
            .map(|request| request.key.as_str())
            .collect();
        written.sort_unstable();
        assert_eq!(written, ["tree/b", "tree/c"], "{options:?}");
        assert!(
            copied.text().contains("Copied 2 objects")
                && copied.text().contains("Copy incomplete")
                && !copied.text().contains("matched"),
            "{options:?}: {}",
            copied.text()
        );
        assert!(
            !copied.text().contains("already exists"),
            "{options:?}: {}",
            copied.text()
        );
    }
}

/// One relay planned both ways, which must come out the same.
fn both<'a>(
    name: &str,
    source: &'a [Seed<'a>],
    destination: &'a [Seed<'a>],
    arguments: &[&'a str],
    prepare: &'a dyn Fn(&Store, &Store),
) -> Copied {
    let copy = || {
        let mut copy = Copy::new(Route::Relay, arguments)
            .onto(destination)
            .prepared(prepare);
        copy.source = source;
        copy
    };
    let streamed = copy().run();
    let listed = copy().listing_first().run();
    assert!(
        !streamed.text().contains("Usage:"),
        "{name}: {}",
        streamed.text()
    );
    assert!(
        streamed.planned_as_it_listed(),
        "{name}: {}",
        streamed.text()
    );
    assert!(!listed.planned_as_it_listed(), "{name}");
    same_outcome(name, &streamed, &listed);
    streamed
}

/// A source named as a directory, into the bucket's root: its keys go
/// under `tree/`, and an object at its own path goes to `tree`.
const DIRECTORY: [&str; 8] = [
    "--from",
    "src://data",
    "--src-dir",
    "tree",
    "--to",
    "dst://backup",
    "--into",
    ".",
];

#[test]
fn keys_spelled_another_way_than_their_paths_copy_to_the_keys_of_their_paths() {
    let nothing: &dyn Fn(&Store, &Store) = &|_, _| {};
    // The destination holds a newer object at the source's own path, which
    // is no key of the listing of what lies beneath it.
    let newer: &dyn Fn(&Store, &Store) = &|_, destination| {
        destination.put("backup", "tree", b"newer");
    };
    let judged = [&DIRECTORY[..], &["--prune", "--if-exists=update-if-older"]].concat();
    // An object named as the source's prefix, and one named `.`, are files
    // at the source's own path.
    for key in ["tree/", "tree/."] {
        let source: &[Seed<'_>] = &[("data", key, b"older", &[])];
        let copied = both(key, source, &[], &judged, newer);
        assert!(copied.output.status.success(), "{key}: {}", copied.text());
        assert_eq!(copied.objects["tree"].0, b"newer", "{key}");
        // Where nothing is there, the file is copied to that path.
        let copied = both(key, source, &[], &judged, nothing);
        assert_eq!(copied.objects["tree"].0, b"older", "{key}");
    }
    // Such a file has nothing beneath it, whichever is listed first.
    for keys in [["tree/", "tree/x"], ["tree/!a", "tree/."]] {
        let source: Vec<Seed<'_>> = keys
            .iter()
            .map(|key| ("data", *key, &b"contents"[..], &[][..]))
            .collect();
        let copied = both(keys[1], &source, &[], &DIRECTORY, nothing);
        assert!(!copied.output.status.success(), "{keys:?}");
        assert!(
            copied
                .text()
                .contains("file/directory collision at \"tree\""),
            "{keys:?}: {}",
            copied.text()
        );
        assert!(copied.objects.is_empty(), "{keys:?}");
    }
    // Markers with one slash and with two are one directory.
    let source: &[Seed<'_>] = &[
        ("data", "tree/a/", b"", &[]),
        ("data", "tree/a/!b", b"contents", &[]),
        ("data", "tree/a//", b"", &[]),
    ];
    let copied = both("a/ and a//", source, &[], &DIRECTORY, nothing);
    assert!(!copied.output.status.success());
    assert!(
        copied.text().contains("multiple sources map to \"tree/a\""),
        "{}",
        copied.text()
    );
    // One with two slashes alone is the directory's marker: it is listed
    // after keys of its directory, which is then not empty, and it keeps
    // the destination's marker of one slash.
    let source: &[Seed<'_>] = &[
        ("data", "tree/a/!b", b"contents", &[]),
        ("data", "tree/a//", b"", &[]),
    ];
    let empty = [&DIRECTORY[..], &["--s3-directory-markers", "empty"]].concat();
    let copied = both("a// with a key before it", source, &[], &empty, nothing);
    assert_eq!(copied.keys(), ["tree/a/!b"], "{}", copied.text());
    let existing: &[Seed<'_>] = &[
        ("backup", "tree/a/", b"", &[]),
        ("backup", "tree/a/old", b"old", &[]),
    ];
    let pruned = [&DIRECTORY[..], &["--prune"]].concat();
    let copied = both("a// onto a/", source, existing, &pruned, nothing);
    assert_eq!(copied.keys(), ["tree/a/", "tree/a/!b"], "{}", copied.text());
    // A file at the source's own path that `--where` leaves to its
    // destination keeps everything there, the keys listed before it too.
    let source: &[Seed<'_>] = &[("data", "tree/.", b"contents", &[])];
    let existing: &[Seed<'_>] = &[
        ("backup", "tree/!old", b"old", &[]),
        ("backup", "tree/zold", b"old", &[]),
    ];
    let selected = [&DIRECTORY[..], &["--prune", "--where", "src.size > 0B"]].concat();
    let copied = both(". with --where", source, existing, &selected, nothing);
    assert!(copied.output.status.success(), "{}", copied.text());
    assert_eq!(copied.keys(), ["tree", "tree/!old", "tree/zold"]);
}

#[test]
fn an_ignored_directory_marker_keeps_the_file_of_its_path() {
    let nothing: &dyn Fn(&Store, &Store) = &|_, _| {};
    let source: &[Seed<'_>] = &[("data", "tree/z", b"contents", &[])];
    // The file `a` is listed before the marker `a/` that the rule matches,
    // with other keys between them.
    let existing: &[Seed<'_>] = &[
        ("backup", "tree/a", b"file", &[]),
        ("backup", "tree/a-b", b"other", &[]),
        ("backup", "tree/a/", b"", &[]),
        ("backup", "tree/a/under", b"under", &[]),
    ];
    let ignored = [&DIRECTORY[..], &["--prune", "--ignore", "a/"]].concat();
    let copied = both("ignored marker", source, existing, &ignored, nothing);
    assert!(copied.output.status.success(), "{}", copied.text());
    assert_eq!(
        copied.keys(),
        ["tree/a", "tree/a/", "tree/a/under", "tree/z"],
        "{}",
        copied.text()
    );
    let preview = [&ignored[..], &["--dry-run"]].concat();
    let copied = both(
        "ignored marker, dry run",
        source,
        existing,
        &preview,
        nothing,
    );
    assert!(
        copied
            .text()
            .contains("1 deletion planned after a successful copy"),
        "{}",
        copied.text()
    );
    // Without the marker, the rule matches no key of the file's path.
    let existing: &[Seed<'_>] = &[
        ("backup", "tree/a", b"file", &[]),
        ("backup", "tree/a/under", b"under", &[]),
    ];
    let copied = both("ignored directory", source, existing, &ignored, nothing);
    assert_eq!(
        copied.keys(),
        ["tree/a/under", "tree/z"],
        "{}",
        copied.text()
    );
}

#[test]
fn a_pruning_copy_of_one_object_asks_about_it() {
    // What the destination listing shows absent is copied unasked, and a
    // dry run then takes a symlink for a file. One planned object is asked
    // about, even when filters removed sibling keys, matching list-first.
    let source: &[Seed<'_>] = &[("data", "tree/link", b"target", LINK)];
    let options = [&DIRECTORY[..], &["--prune", "--dry-run", "-v"]].concat();
    let copied = both("one symlink", source, &[], &options, &|_, _| {});
    assert!(copied.output.status.success(), "{}", copied.text());
    assert!(
        copied.text().contains("Would copy 1 object (6 B)")
            && copied.text().contains("tree/link · symlink"),
        "{}",
        copied.text()
    );

    let filtered: &[Seed<'_>] = &[
        ("data", "tree/link", b"target", LINK),
        ("data", "tree/skipped.tmp", b"skip", &[]),
    ];
    let filtered_opts = [
        &DIRECTORY[..],
        &["--ignore", "*.tmp", "--prune", "--dry-run", "-v"],
    ]
    .concat();
    let copied = both(
        "filtered to one symlink",
        filtered,
        &[],
        &filtered_opts,
        &|_, _| {},
    );
    assert!(copied.output.status.success(), "{}", copied.text());
    assert!(
        copied.text().contains("Would copy 1 object (6 B)")
            && copied.text().contains("tree/link · symlink"),
        "{}",
        copied.text()
    );
}

#[test]
fn non_pruning_destination_inversion_falls_back_or_stops() {
    // 142 keys on 70-key pages puts the misplaced first key on page 3, past
    // `discovery::PAGES_BEFORE_COPY` (2): the fallback list-first copy must
    // also distrust destination order and check keys with HEAD instead of
    // declaring the misplaced key absent before page 3 arrives.
    let names: Vec<String> = (0..142).map(|i| format!("tree/k{i:03}")).collect();
    let source: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("data", name.as_str(), &b"same"[..], &[][..]))
        .collect();
    let destination: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("backup", name.as_str(), &b"same"[..], &[][..]))
        .collect();

    // Before previews begin: falls back cleanly to list-first with a warning
    // and exact counts (0 to copy, 142 matched).
    let early: &dyn Fn(&Store, &Store) = &|_, destination| {
        let mut faults = destination.faults.lock().unwrap();
        faults.page_size = Some(70);
        faults.first_listed_last = true;
    };
    let mut copy = Copy::tree(Route::Relay, &["--compare", "size", "--dry-run"])
        .onto(&destination)
        .prepared(early);
    copy.source = &source;
    let copied = copy.run();
    assert!(copied.output.status.success(), "{}", copied.text());
    assert!(
        copied.text().contains("listing every key before copying"),
        "{}",
        copied.text()
    );
    assert!(copied.text().contains("Up to date"), "{}", copied.text());
    assert!(copied.text().contains("142 matched"), "{}", copied.text());

    // After previews begin: fails loudly instead of silently reporting wrong
    // counts with exit 0.
    let late: &dyn Fn(&Store, &Store) = &|_, destination| {
        let mut faults = destination.faults.lock().unwrap();
        faults.page_size = Some(70);
        faults.first_listed_last = true;
        faults.slow_continued_listing = Some(Duration::from_millis(1200));
    };
    let mut copy = Copy::tree(Route::Relay, &["--compare", "size", "--dry-run"])
        .onto(&destination)
        .prepared(late);
    copy.source = &source[..72];
    copy.destination = &destination[..72];
    let copied = copy.run();
    assert!(!copied.output.status.success(), "{}", copied.text());
    assert!(
        copied
            .text()
            .contains("out of UTF-8 byte order after the preview began"),
        "{}",
        copied.text()
    );
}

#[test]
fn early_fallback_drops_abandoned_destination_listing_error() {
    let source: &[Seed<'_>] = &[
        ("data", "tree/a", b"a", &[]),
        ("data", "tree/b", b"b", &[]),
        ("data", "tree/c", b"c", &[]),
    ];
    let existing: &[Seed<'_>] = &[("backup", "tree/extra", b"extra", &[])];
    // Allow listing the bucket root, deny listing `tree/`, and return source
    // keys out of order before any preview begins. Streaming hits the 403 on
    // `tree/`, then falls back cleanly to list-first (which lists the root and
    // succeeds with 1 deletion planned and 0 errors).
    let prepare: &dyn Fn(&Store, &Store) = &|source, destination| {
        {
            let mut faults = source.faults.lock().unwrap();
            faults.page_size = Some(2);
            faults.first_listed_last = true;
        }
        destination.faults.lock().unwrap().deny_listing_prefix = Some("tree/".into());
    };
    let mut copy = Copy::new(
        Route::Relay,
        &[
            "--from",
            "src://data",
            "--src-dir",
            "tree",
            "--to",
            "dst://backup",
            "--into",
            ".",
            "--prune",
            "--dry-run",
        ],
    )
    .onto(existing)
    .prepared(prepare);
    copy.source = source;
    let copied = copy.run();
    assert!(copied.output.status.success(), "{}", copied.text());
    assert!(
        copied.text().contains("listing every key before copying"),
        "{}",
        copied.text()
    );
    assert!(
        !copied.text().contains("list S3 destination"),
        "{}",
        copied.text()
    );
    assert!(
        copied
            .text()
            .contains("1 deletion planned after a successful copy"),
        "{}",
        copied.text()
    );
}

#[test]
fn misorder_restart_pages_unordered_sides_without_splitting() {
    // 60 keys across 6 subdirectories on 5-key pages (12 pages) is large
    // enough for `parts` enumeration to split into ranges if concurrency > 1.
    // Moving the first key (`tree/a/k00`) to the very end would be missed by
    // a split range stopping at `tree/b/`.
    let mut names = Vec::new();
    for dir in ['a', 'b', 'c', 'd', 'e', 'f'] {
        for i in 0..10 {
            names.push(format!("tree/{dir}/k{i:02}"));
        }
    }
    let all_src: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("data", name.as_str(), &b"same"[..], &[][..]))
        .collect();
    let all_dst: Vec<Seed<'_>> = names
        .iter()
        .map(|name| ("backup", name.as_str(), &b"same"[..], &[][..]))
        .collect();

    // Unordered source with identical destination: restart must page source
    // sequentially and keep all 60 objects with 0 deletions.
    let source_misordered: &dyn Fn(&Store, &Store) = &|source, _| {
        let mut faults = source.faults.lock().unwrap();
        faults.page_size = Some(5);
        faults.first_listed_last = true;
    };
    let mut copy = Copy::tree(Route::Server, &["--prune", "--dry-run"])
        .onto(&all_dst)
        .prepared(source_misordered);
    copy.source = &all_src;
    let copied = copy.run();
    assert!(copied.output.status.success(), "{}", copied.text());
    assert!(
        copied.text().contains("listing every key before copying"),
        "{}",
        copied.text()
    );
    assert!(
        copied.text().contains("No deletions planned"),
        "{}",
        copied.text()
    );
    assert!(copied.text().contains("60 matched"), "{}", copied.text());

    // Healthy source (missing `tree/a/k00`) with unordered destination:
    // restart must page destination sequentially and still find `tree/a/k00`
    // to prune.
    let dst_misordered: &dyn Fn(&Store, &Store) = &|_, destination| {
        let mut faults = destination.faults.lock().unwrap();
        faults.page_size = Some(5);
        faults.first_listed_last = true;
    };
    let mut copy = Copy::tree(Route::Relay, &["--compare", "size", "--prune", "--dry-run"])
        .onto(&all_dst)
        .prepared(dst_misordered);
    copy.source = &all_src[1..];
    let copied = copy.run();
    assert!(copied.output.status.success(), "{}", copied.text());
    assert!(
        copied.text().contains("listing every key before copying"),
        "{}",
        copied.text()
    );
    assert!(
        copied
            .text()
            .contains("1 deletion planned after a successful copy"),
        "{}",
        copied.text()
    );
    assert!(copied.text().contains("59 matched"), "{}", copied.text());
}

#[path = "watermark.rs"]
mod watermark;
