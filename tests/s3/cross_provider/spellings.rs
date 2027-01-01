//! Cloudflare takes two names for one object if they only differ in how letters with
//! accents are encoded. Names that other services and file systems tell apart.
use super::provider_copies::{store_at, CLOUDFLARE};
use super::*;

/// The way that Cloudflare itself encodes them, and another one. In byte order, which is
/// that of listings, the other one comes first in the first pair and last in the others.
/// The third is the sign for Kelvin, and a name in ASCII.
const NAMES: [[&str; 2]; 3] = [
    ["caf\u{e9}", "cafe\u{301}"],
    ["\u{c5}", "\u{212b}"],
    ["300K", "300\u{212a}"],
];

fn both_ways() -> impl Iterator<Item = [&'static str; 2]> {
    NAMES.into_iter().flat_map(|[a, b]| [[a, b], [b, a]])
}

struct Cloudflare {
    temp: tempfile::TempDir,
    store: Store,
    known_as: String,
    other: Store,
}

impl Cloudflare {
    fn start(objects: &[Seed<'_>]) -> Self {
        let temp = crate::test_support::tempdir().unwrap();
        let (store, known_as) = store_at(CLOUDFLARE, objects, &[]);
        let other = Store::start("destination-key", objects);
        Self {
            temp,
            store,
            known_as,
            other,
        }
    }

    /// Put `files` into `tree`, and return whether the file system tells them apart.
    fn write(&self, files: &[(&str, &str)]) -> bool {
        let tree = self.temp.path().join("tree");
        std::fs::create_dir(&tree).unwrap();
        for (name, contents) in files {
            let path = tree.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, contents).unwrap();
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            let old = std::time::UNIX_EPOCH + Duration::from_secs(1);
            file.set_modified(old).unwrap();
        }
        let read = |(name, contents): &(&str, &str)| {
            std::fs::read(tree.join(name)).unwrap() == contents.as_bytes()
        };
        files.iter().all(read)
    }

    fn run(&self, args: &[&str], environment: &[(&str, &str)]) -> Output {
        let mut command = syq(self.temp.path());
        configure(&mut command, &self.store, &self.other);
        command
            .env("SYQ_TEST_S3_KNOWN_AS", &self.known_as)
            .envs(environment.iter().copied())
            .args(args)
            .arg("--no-progress")
            .capture_output()
            .unwrap()
    }

    /// No request has changed anything.
    fn assert_untouched(&self, case: &str) {
        for store in [&self.store, &self.other] {
            let log = store.log();
            assert!(!log.iter().any(Request::writes), "{case}{log:?}");
        }
    }
}

#[test]
fn files_whose_names_are_one_stay_where_they_are() {
    for [a, b] in both_ways() {
        for command in ["cp", "mv"] {
            let cloudflare = Cloudflare::start(&[]);
            if !cloudflare.write(&[(a, "one"), (b, "two")]) {
                return;
            }
            let files = || {
                let tree = cloudflare.temp.path().join("tree");
                std::fs::read_dir(tree).unwrap().count()
            };
            let copy = |to| cloudflare.run(&[command, "--srcs-in", "tree", "--to", to], &[]);
            let output = copy("src://backup");
            let case = format!("{command} {a:?} {b:?}\n{}", output_text(&output));
            assert!(!output.status.success(), "{case}");
            assert!(case.contains("for one object"), "{case}");
            cloudflare.assert_untouched(&case);
            assert_eq!(files(), 2, "{case}");

            let output = copy("dst://backup");
            let case = format!("{command} {a:?} {b:?}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            let copied = cloudflare.other.keys("backup");
            assert_eq!(copied, [a, b].map(str::to_owned).into(), "{case}");
            assert_eq!(files(), if command == "mv" { 0 } else { 2 }, "{case}");
        }
    }
}

/// Two directories are no object, and a file that is not copied replaces none.
#[test]
fn names_that_become_no_object_do_not_matter() {
    for [a, b] in both_ways() {
        for (command, markers) in [
            ("cp", "all"),
            ("cp", "none"),
            ("cp", "empty"),
            ("mv", "all"),
        ] {
            let cloudflare = Cloudflare::start(&[]);
            let [one, two] = [format!("{a}/one"), format!("{b}/two")];
            cloudflare.write(&[(&one, "one"), (&two, "two")]);
            let mode = format!("--s3-directory-markers={markers}");
            let args = [command, "--srcs-in", "tree", &mode, "--to", "src://backup"];
            let output = cloudflare.run(&args, &[]);
            let case = format!("{command} {markers} {a:?} {b:?}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            let keys = cloudflare.store.keys("backup");
            for file in ["/one", "/two"] {
                let copied = keys.iter().filter(|key| key.ends_with(file)).count();
                assert_eq!(copied, 1, "{case}{keys:?}");
            }
        }
        let keys = [a, b].map(|name| format!("tree/{name}"));
        let objects: [Seed<'_>; 2] = [
            ("data", &keys[0], b"small", &[]),
            ("data", &keys[1], b"much larger", &[]),
        ];
        for from in [&[][..], &["--from", "dst://data"]] {
            let cloudflare = Cloudflare::start(&objects);
            if !cloudflare.write(&[(a, "small"), (b, "much larger")]) {
                continue;
            }
            let selected = ["--where", "src.size > 5B", "--srcs-in", "tree"];
            let to = ["--to", "src://backup"];
            let output = cloudflare.run(&[&["cp"], from, &selected, &to].concat(), &[]);
            let case = format!("{from:?} {a:?} {b:?}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            let object = cloudflare.store.object("backup", b).unwrap();
            assert_eq!(object.body, b"much larger", "{case}");
        }
    }
}

#[test]
fn an_object_is_not_moved_onto_itself() {
    for [a, b] in both_ways() {
        for command in ["cp", "mv"] {
            let key = |name: &str| format!("{name}/file");
            let cloudflare = Cloudflare::start(&[("data", &key(a), b"ours", &[])]);
            for (source, from, placement, to) in [
                ("--src-non-dir", key(a), "--as", key(b)),
                ("--src-dir", a.to_owned(), "--as", b.to_owned()),
                ("--srcs-in", a.to_owned(), "--into", format!("{b}/new")),
            ] {
                let from_it = [command, "--from", "src://data", source, &from];
                let to_it = ["--to", "src://data", placement, &to];
                let output = cloudflare.run(&[&from_it[..], &to_it].concat(), &[]);
                let case = format!("{command} {from:?} {to:?}\n{}", output_text(&output));
                assert!(!output.status.success(), "{case}");
                assert!(case.contains("overlap"), "{case}");
                assert!(case.contains("Cloudflare R2 takes two names"), "{case}");
                cloudflare.assert_untouched(&case);
            }
        }
    }
}

/// Objects of a service that tells them apart.
#[test]
fn objects_whose_names_are_one_do_not_replace_each_other() {
    for [a, b] in both_ways() {
        let keys = [a, b].map(|name| format!("tree/{name}"));
        let objects: [Seed<'_>; 2] = [
            ("data", &keys[0], b"one", &[]),
            ("data", &keys[1], b"two", &[]),
        ];
        let path = |path: &str| serde_json::json!({"encoding": "utf-8", "value": path});
        let entry = |key: &str| serde_json::json!({"src": path(key), "dst": path(key)});
        let mapping = format!("{}\n{}\n", entry(&keys[0]), entry(&keys[1]));
        let tree = ["--srcs-in", "tree"];
        let mapped = ["--mapping", "mapping"];
        for (command, what, lists_first) in [
            ("mv", &tree, ""),
            ("cp", &tree, "1"),
            ("cp", &tree, ""),
            ("cp", &mapped, "1"),
            ("cp", &mapped, ""),
        ] {
            let cloudflare = Cloudflare::start(&objects);
            std::fs::write(cloudflare.temp.path().join("mapping"), &mapping).unwrap();
            let from = [command, "--from", "dst://data"];
            let to = ["--to", "src://backup", "--into", "."];
            let environment = [
                // As AWS does, and Cloudflare does not promise.
                (
                    "SYQ_TEST_S3_DIVIDE_LISTINGS",
                    cloudflare.other.address.as_str(),
                ),
                ("SYQ_TEST_S3_REPORT_PLAN", "1"),
                ("SYQ_TEST_S3_LIST_FIRST", lists_first),
            ];
            let output = cloudflare.run(&[&from, &what[..], &to].concat(), &environment);
            let case = format!(
                "{command} {what:?} {lists_first} {a:?} {b:?}\n{}",
                output_text(&output)
            );
            assert_eq!(cloudflare.other.keys("data").len(), 2, "{case}");
            // A copy that does not hold its whole plan does not notice, as the docs say.
            let notices = command == "mv" || lists_first == "1";
            assert_eq!(case.contains("copy plans as it"), !notices, "{case}");
            assert_eq!(output.status.success(), !notices, "{case}");
            if notices {
                assert!(case.contains("for one object"), "{case}");
                cloudflare.assert_untouched(&case);
            }
        }
    }
}

/// An object that has just been copied, or is up to date, can have another name in the
/// listing that shows what has no source.
#[test]
fn pruning_keeps_an_object_under_its_other_name() {
    for [ours, theirs] in both_ways() {
        for contents in ["new", "old"] {
            for way in [
                &["--prune"][..],
                &["--prune-before"],
                &["--if-exists=keep", "--prune"],
            ] {
                for from in ["", "src://data", "dst://data"] {
                    let (source, there) = (format!("tree/{ours}"), format!("tree/{theirs}"));
                    // An accent alone does not save what has no source.
                    let gone = format!("tree/{}x", NAMES[0][1]);
                    let objects: [Seed<'_>; 5] = [
                        ("data", &source, contents.as_bytes(), &[]),
                        ("data", "tree/z", b"z", &[]),
                        ("backup", &there, b"old", &[]),
                        ("backup", &gone, b"gone", &[]),
                        ("backup", "tree/gone", b"gone", &[]),
                    ];
                    let cloudflare = Cloudflare::start(&objects);
                    let mut args = vec!["cp"];
                    if from.is_empty() {
                        cloudflare.write(&[(ours, contents), ("z", "z")]);
                    } else {
                        args.extend(["--from", from]);
                    }
                    args.extend(way);
                    args.extend([
                        "--srcs-in",
                        "tree",
                        "--to",
                        "src://backup",
                        "--into",
                        "tree",
                    ]);
                    let output = cloudflare.run(&args, &[]);
                    let case = format!(
                        "{ours:?} {theirs:?} {contents:?} {way:?} {from}\n{}",
                        output_text(&output)
                    );
                    assert!(output.status.success(), "{case}");
                    let left = cloudflare.store.keys("backup");
                    let object = [&source, &there]
                        .into_iter()
                        .find(|key| left.contains(*key));
                    let object = object.unwrap_or_else(|| panic!("{case}{left:?}"));
                    assert_eq!(left, [object, "tree/z"].map(str::to_owned).into(), "{case}");
                    let keeps = way.contains(&"--if-exists=keep");
                    let expected = if keeps { "old" } else { contents };
                    let body = cloudflare.store.object("backup", object).unwrap().body;
                    assert_eq!(body, expected.as_bytes(), "{case}");
                }
            }
        }
    }
}

/// A folder is the same one under both names, and so is the object that marks it.
#[test]
fn a_folder_under_its_other_name_is_the_same() {
    for [ours, theirs] in both_ways() {
        let [keep, more, source] = ["keep", "more", "new"].map(|name| format!("{ours}/{name}"));
        let [marker, there, old] = ["", "keep", "old"].map(|name| format!("tree/{theirs}/{name}"));
        let objects: [Seed<'_>; 5] = [
            ("data", &keep, b"keep", &[]),
            ("data", &more, b"more", &[]),
            ("backup", &marker, b"", &[]),
            ("backup", &there, b"keep", &[]),
            ("backup", &old, b"old", &[]),
        ];
        let cloudflare = Cloudflare::start(&objects);
        let files = |cloudflare: &Cloudflare| {
            let keys = cloudflare.store.keys("backup").into_iter();
            let names = keys.map(|key| key.rsplit('/').next().unwrap().to_owned());
            names
                .filter(|name| !name.is_empty())
                .collect::<BTreeSet<_>>()
        };
        let to = ["--to", "src://backup", "--into", "tree"];
        let from = ["cp", "--prune", "--from", "dst://data", "--src-dir", ours];
        let output = cloudflare.run(&[&from[..], &to].concat(), &[]);
        let case = format!("{ours:?} {theirs:?}\n{}", output_text(&output));
        assert!(output.status.success(), "{case}");
        assert_eq!(
            files(&cloudflare),
            ["keep", "more"].map(str::to_owned).into(),
            "{case}"
        );

        let cloudflare = Cloudflare::start(&objects[2..]);
        cloudflare.write(&[(&source, "new"), ("z", "z")]);
        let from = ["cp", "--prune", "--if-exists=error", "--srcs-in", "tree"];
        let output = cloudflare.run(&[&from[..], &to].concat(), &[]);
        let case = format!("{ours:?} {theirs:?}\n{}", output_text(&output));
        assert!(output.status.success(), "{case}");
        assert_eq!(
            files(&cloudflare),
            ["new", "z"].map(str::to_owned).into(),
            "{case}"
        );
    }
}

/// A listing does not show either that a policy about what is there has nothing to keep.
#[test]
fn a_policy_finds_an_object_under_its_other_name() {
    const NEW: &str = "tree/300K \u{f6}";
    for [ours, theirs] in both_ways() {
        let (source, there) = (format!("tree/{ours}"), format!("tree/{theirs}"));
        let old: &[(&str, &str)] = &[
            ("x-amz-meta-syq-format", "1"),
            ("x-amz-meta-syq-kind", "file"),
            ("x-amz-meta-syq-mode", "420"),
            ("x-amz-meta-syq-uid", "1000"),
            ("x-amz-meta-syq-gid", "1000"),
            ("x-amz-meta-syq-mtime", "1"),
            ("x-amz-meta-syq-mtime-nsec", "0"),
        ];
        let mut objects: Vec<Seed<'_>> = vec![
            ("data", &source, b"ours", old),
            ("data", "tree/z", b"z", old),
            ("data", NEW, b"new", old),
            ("backup", &there, b"newer", &[]),
            ("backup", "tree/z", b"z", &[]),
        ];
        // For fewer, a copy that lists as it goes asks about each.
        let others: Vec<_> = (0..100).map(|i| format!("tree/a{i:02}")).collect();
        for other in &others {
            objects.extend([
                ("data", &**other, &b"a"[..], old),
                ("backup", other, b"a", &[]),
            ]);
        }
        for (from, as_it_lists) in [("", false), ("dst://data", false), ("dst://data", true)] {
            for (policy, keeps) in [
                ("--if-exists=update-if-older", true),
                ("--if-exists=keep", true),
                ("--only-existing", false),
            ] {
                for prune in [&[][..], &["--prune"]] {
                    let cloudflare = Cloudflare::start(&objects);
                    let mut args = vec!["cp", policy];
                    args.extend(prune);
                    if from.is_empty() {
                        cloudflare.write(&[(ours, "ours"), ("z", "z"), (&NEW[5..], "new")]);
                    } else {
                        args.extend(["--from", from]);
                    }
                    args.extend([
                        "--srcs-in",
                        "tree",
                        "--to",
                        "src://backup",
                        "--into",
                        "tree",
                    ]);
                    let address = cloudflare.other.address.as_str();
                    let environment = [
                        ("SYQ_TEST_S3_DIVIDE_LISTINGS", address),
                        ("SYQ_TEST_S3_REPORT_PLAN", "1"),
                    ];
                    let environment = if as_it_lists { &environment[..] } else { &[] };
                    let output = cloudflare.run(&args, environment);
                    let case = format!(
                        "{ours:?} {theirs:?} {from} {policy} {prune:?}\n{}",
                        output_text(&output)
                    );
                    assert!(output.status.success(), "{case}");
                    let as_it_lists = as_it_lists && prune.is_empty();
                    assert_eq!(
                        case.contains("copy plans as it lists"),
                        as_it_lists,
                        "{case}"
                    );
                    let object = if keeps { &there } else { &source };
                    let object = cloudflare.store.object("backup", object);
                    let body = object.unwrap_or_else(|| panic!("{case}")).body;
                    let expected = if keeps { "newer" } else { "ours" };
                    assert_eq!(body, expected.as_bytes(), "{case}");
                    // A listing for pruning is complete, and shows that this is new.
                    let log = cloudflare.store.log();
                    let asked = log.iter().any(|r| r.method == "HEAD" && r.key == NEW);
                    let listed = policy.ends_with("older") && !prune.is_empty();
                    assert!(!(asked && listed), "{case}{log:?}");
                    let new = cloudflare.store.object("backup", NEW);
                    assert_eq!(new.is_some(), keeps, "{case}");
                }
            }
        }
    }
}

/// Two addresses for one bucket do not hide that it is the source that would go.
#[test]
fn pruning_finds_a_source_under_its_other_name() {
    for [a, b] in both_ways() {
        let keys = [a, b].map(|name| format!("tree/sub/{name}"));
        let objects: [Seed<'_>; 2] = [
            ("data", "other/file", b"other", &[]),
            ("data", &keys[0], b"ours", &[]),
        ];
        let cloudflare = Cloudflare::start(&objects);
        let address = &cloudflare.store.address;
        let endpoints = format!(
            "src={address}|dst={}",
            address.replace("127.0.0.1", "localhost")
        );
        let secrets = format!("src={SOURCE_SECRET}|dst={SOURCE_SECRET}");
        let from = ["cp", "--prune-before", "--from", "dst://data"];
        let sources = ["--srcs-in", "other", "--src-non-dir", &keys[1]];
        let to = ["--to", "src://data", "--into", "tree"];
        let output = cloudflare.run(
            &[from, sources, to].concat(),
            &[
                ("SYQ_S3_ENDPOINT", &endpoints),
                ("SYQ_S3_ACCESS_KEY_ID", "src=source-key|dst=source-key"),
                ("SYQ_S3_SECRET_ACCESS_KEY", &secrets),
            ],
        );
        let case = format!("{a:?} {b:?}\n{}", output_text(&output));
        assert!(!output.status.success(), "{case}");
        assert!(case.contains("one bucket under two names"), "{case}");
        cloudflare.assert_untouched(&case);
    }
}
