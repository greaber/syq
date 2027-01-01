//! Cloudflare takes two names for one object if they only differ in how letters with
//! accents are encoded. Names that other services and file systems tell apart.
use super::provider_copies::{store_at, CLOUDFLARE};
use super::*;

/// The way that Cloudflare itself encodes them, and another one. In byte order, which is
/// that of listings, the other one comes first in the first pair and last in the second.
const NAMES: [[&str; 2]; 2] = [["caf\u{e9}", "cafe\u{301}"], ["\u{c5}", "\u{212b}"]];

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
            assert!(!log.iter().any(|r| r.method == "DELETE"), "{case}{log:?}");
        }
    }
}

#[test]
fn files_whose_names_are_one_stay_where_they_are() {
    for [a, b] in both_ways() {
        for command in ["cp", "mv"] {
            let cloudflare = Cloudflare::start(&[]);
            let path = cloudflare.temp.path().join("tree");
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join(a), "one").unwrap();
            std::fs::write(path.join(b), "two").unwrap();
            if std::fs::read_dir(&path).unwrap().count() == 1 {
                // This file system takes them for one, too.
                return;
            }
            let copy = |to| cloudflare.run(&[command, "--srcs-in", "tree", "--to", to], &[]);
            let output = copy("src://backup");
            let case = format!("{command} {a:?} {b:?}\n{}", output_text(&output));
            assert!(!output.status.success(), "{case}");
            assert!(case.contains("Cloudflare R2 takes two names"), "{case}");
            cloudflare.assert_untouched(&case);
            assert_eq!(std::fs::read_dir(&path).unwrap().count(), 2, "{case}");

            let output = copy("dst://backup");
            let case = format!("{command} {a:?} {b:?}\n{}", output_text(&output));
            assert!(output.status.success(), "{case}");
            assert_eq!(
                cloudflare.other.keys("backup"),
                [a, b].map(Into::into).into()
            );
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
                let output = cloudflare.run(
                    &[
                        command,
                        "--from",
                        "src://data",
                        source,
                        &from,
                        "--to",
                        "src://data",
                        placement,
                        &to,
                    ],
                    &[],
                );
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
        let entry = |key: &str, name: &str| serde_json::json!({"src": path(key), "dst": path(&format!("tree/{name}"))});
        let mapping = format!("{}\n{}\n", entry(&keys[0], a), entry(&keys[1], b));
        let tree = ["--srcs-in", "tree"];
        for (command, what, lists_first) in [
            ("cp", &tree[..], false),
            ("cp", &tree, true),
            ("mv", &tree, false),
            ("cp", &["--mapping", "mapping"], false),
            ("cp", &["--mapping", "mapping"], true),
        ] {
            let cloudflare = Cloudflare::start(&objects);
            std::fs::write(cloudflare.temp.path().join("mapping"), &mapping).unwrap();
            let into = if what == tree { "tree" } else { "." };
            let from = [command, "--from", "dst://data"];
            let to = ["--to", "src://backup", "--into", into];
            let address = cloudflare.other.address.as_str();
            let environment = [
                // As AWS does, and Cloudflare does not promise.
                ("SYQ_TEST_S3_DIVIDE_LISTINGS", address),
                ("SYQ_TEST_S3_REPORT_PLAN", "1"),
                ("SYQ_TEST_S3_LIST_FIRST", if lists_first { "1" } else { "" }),
            ];
            let output = cloudflare.run(&[&from, what, &to].concat(), &environment);
            let case = format!(
                "{command} {what:?} {lists_first} {a:?} {b:?}\n{}",
                output_text(&output)
            );
            let as_it_lists = command == "cp" && what == tree && !lists_first;
            assert_eq!(
                case.contains("copy plans as it lists"),
                as_it_lists,
                "{case}"
            );
            if as_it_lists && NAMES[1].contains(&a) {
                // The one case that it misses.
                assert!(output.status.success(), "{case}");
                continue;
            }
            assert!(!output.status.success(), "{case}");
            assert!(case.contains("Cloudflare R2 takes two names"), "{case}");
            assert_eq!(cloudflare.other.keys("data").len(), 2, "{case}");
            assert!(cloudflare.store.keys("backup").len() <= 1, "{case}");
        }
    }
}

/// An object that has just been copied, or is up to date, can have another name in the
/// listing that shows what has no source.
#[test]
fn pruning_keeps_an_object_under_its_other_name() {
    for [ours, theirs] in both_ways() {
        for contents in [b"new", b"old"] {
            for way in [
                &["--prune"][..],
                &["--prune-before"],
                &["--if-exists=keep", "--prune"],
            ] {
                for from in ["", "src", "dst"] {
                    // An accent alone does not save what has no source.
                    let gone = format!("tree/{}x", NAMES[0][1]);
                    let (source, there) = (format!("tree/{ours}"), format!("tree/{theirs}"));
                    let objects: [Seed<'_>; 5] = [
                        ("data", &source, contents, &[]),
                        ("data", "tree/z", b"z", &[]),
                        ("backup", &there, b"old", &[]),
                        ("backup", &gone, b"gone", &[]),
                        ("backup", "tree/gone", b"gone", &[]),
                    ];
                    let cloudflare = Cloudflare::start(&objects);
                    let bucket = format!("{from}://data");
                    let mut args = vec!["cp"];
                    if from.is_empty() {
                        let tree = cloudflare.temp.path().join("tree");
                        std::fs::create_dir(&tree).unwrap();
                        std::fs::write(tree.join(ours), contents).unwrap();
                        std::fs::write(tree.join("z"), "z").unwrap();
                    } else {
                        args.extend(["--from", &bucket]);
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
                    let expected = match way.contains(&"--if-exists=keep") {
                        true => b"old",
                        false => contents,
                    };
                    let body = cloudflare.store.object("backup", object).unwrap().body;
                    assert_eq!(body, expected, "{case}");
                    assert_eq!(left, [object, "tree/z"].map(str::to_owned).into(), "{case}");
                }
            }
        }
    }
}
