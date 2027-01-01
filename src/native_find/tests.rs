use super::*;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

fn options(base: &Path) -> Options {
    Options {
        cwd: Some(base.as_os_str().as_bytes().to_vec()),
        root: None,
        paths: Vec::new(),
        follow: false,
        depth: None,
        sort: None,
        limit: None,
        ignore: Vec::new(),
        where_expression: None,
        expression_now: 0,
        format: Format::Plain,
        include: None,
    }
}

/// The tree every test lists:
///
/// ```text
/// Cargo.toml
/// link -> src
/// logs/2026/b.txt
/// logs/a.log
/// src/main.rs
/// src/sub/deep/x.rs
/// ```
fn tree() -> tempfile::TempDir {
    let temp = crate::test_support::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir_all(root.join("src/sub/deep")).unwrap();
    std::fs::create_dir_all(root.join("logs/2026")).unwrap();
    std::fs::write(root.join("Cargo.toml"), "[package]\n").unwrap();
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(root.join("src/sub/deep/x.rs"), "").unwrap();
    std::fs::write(root.join("logs/2026/b.txt"), "b").unwrap();
    std::fs::write(root.join("logs/a.log"), "aa").unwrap();
    std::os::unix::fs::symlink("src", root.join("link")).unwrap();
    temp
}

/// Output, and the reports of skipped entries.
#[derive(Default)]
struct Captured {
    out: Vec<u8>,
    skipped: Vec<String>,
    remove_on_first_write: Vec<std::path::PathBuf>,
}

impl Write for Captured {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        for path in self.remove_on_first_write.drain(..) {
            std::fs::remove_file(path)?;
        }
        self.out.write(data)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Sink for Captured {
    fn unreadable(&mut self, message: String) -> Result<()> {
        self.skipped.push(message);
        Ok(())
    }
}

fn captured(options: &Options) -> Result<Captured> {
    let mut captured = Captured::default();
    write_local(options, &mut captured)?;
    Ok(captured)
}

fn list(options: &Options) -> Result<(String, Vec<String>)> {
    let captured = captured(options)?;
    Ok((String::from_utf8(captured.out).unwrap(), captured.skipped))
}

fn lines(options: &Options) -> Vec<String> {
    let (out, skipped) = list(options).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    out.lines().map(str::to_owned).collect()
}

#[test]
fn lists_beneath_the_base_in_byte_order_without_following_links() {
    let temp = tree();
    assert_eq!(
        lines(&options(temp.path())),
        [
            "Cargo.toml",
            "link",
            "logs",
            "logs/2026",
            "logs/2026/b.txt",
            "logs/a.log",
            "src",
            "src/main.rs",
            "src/sub",
            "src/sub/deep",
            "src/sub/deep/x.rs",
        ]
    );
}

/// Directories too wide to be inspected at once hold others, whose contents
/// follow them.
#[test]
fn wide_directories_list_in_walk_order() {
    let temp = crate::test_support::tempdir().unwrap();
    let mut expected = vec!["wide".to_owned()];
    for index in 0..6000 {
        let path = format!("wide/{index:04}");
        expected.push(path.clone());
        if index % 9 != 0 {
            std::fs::write(temp.path().join(&path), "").unwrap();
            continue;
        }
        std::fs::create_dir_all(temp.path().join(&path).join("in")).unwrap();
        for name in ["in/a", "in/b.tmp", "z"] {
            std::fs::write(temp.path().join(&path).join(name), "").unwrap();
        }
        // This sorts between the directory and its contents by whole path.
        std::fs::write(temp.path().join(format!("{path}-")), "").unwrap();
        expected.extend(["/in", "/in/a", "/z", "-"].map(|name| path.clone() + name));
    }
    let mut options = options(temp.path());
    options.ignore = vec!["*.tmp".into()];
    assert_eq!(lines(&options), expected);
    options.where_expression = Some("size < 1MiB or kind = \"dir\"".into());
    assert_eq!(lines(&options), expected);
    options.depth = Some(2);
    expected.retain(|path| path.matches('/').count() < 2);
    assert_eq!(lines(&options), expected);
}

#[test]
fn sorting_keeps_errors_only_for_rows_that_will_print() {
    let rows = |paths: &[&[u8]], limit| {
        let mut opts = options(Path::new("."));
        opts.format = Format::Json;
        opts.sort = Some("path".parse().unwrap());
        opts.limit = limit;
        let mut matches = Matches::new(&opts, false);
        let mut output = Vec::new();
        for path in paths {
            let record = Record::new(path, Kind::File);
            matches
                .push(&mut output, &record, || 1, None, None)
                .unwrap();
        }
        assert!(output.is_empty());
        let result = matches.finish(&mut output);
        (output, result)
    };

    // An unprintable name may lose its place, or never make the cut.
    for paths in [[b"x\xff".as_slice(), b"ab"], [b"ab".as_slice(), b"x\xff"]] {
        let (output, result) = rows(&paths, Some(1));
        result.unwrap();
        let printed: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(printed["path"], "ab");
    }

    // A replacement may also bring an error into the selected rows.
    for limit in [None, Some(2)] {
        let (output, result) = rows(&[b"zz", b"ab", b"x\xff"], limit);
        assert!(result.unwrap_err().to_string().contains("--null"));
        let printed: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(printed["path"], "ab");
    }
}

#[test]
fn sorted_limits_keep_nanoseconds_paths_and_kinds_in_order() {
    // Put the directory last so it must replace the object at the cutoff.
    let input = [
        ("d", Kind::File, None),
        ("a", Kind::File, Some((-2, 3))),
        ("c", Kind::File, Some((-1, 0))),
        ("b", Kind::File, Some((-2, 4))),
        ("b", Kind::Dir, Some((-2, 4))),
    ];
    let expected = [
        ("c", "file"),
        ("b", "dir"),
        ("b", "file"),
        ("a", "file"),
        ("d", "file"),
    ];
    for limit in std::iter::once(None).chain((0..=input.len() + 1).map(Some)) {
        let mut opts = options(Path::new("."));
        opts.sort = Some("mtime:desc".parse().unwrap());
        opts.limit = limit;
        opts.format = Format::Json;
        opts.include = Some(vec![Field::Kind]);
        let mut matches = Matches::new(&opts, true);
        let mut output = Vec::new();
        for (path, kind, time) in input {
            let record = Record::new(path.as_bytes(), kind);
            matches
                .push(&mut output, &record, || 1, None, time)
                .unwrap();
        }
        matches.finish(&mut output).unwrap();
        let printed: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&output)
            .into_iter()
            .collect::<Result<_, _>>()
            .unwrap();
        let actual: Vec<_> = printed
            .iter()
            .map(|r| (r["path"].as_str().unwrap(), r["kind"].as_str().unwrap()))
            .collect();
        let n = limit.unwrap_or(input.len()).min(input.len());
        assert_eq!(actual, &expected[..n]);
    }
}

#[test]
fn sorting_by_basename_breaks_ties_by_the_full_path() {
    let paths = ["z/end", "a/", "bare", "a/end", "/", "end", "x/y/last"];
    let expected = ["x/y/last", "a/end", "end", "z/end", "bare", "/", "a/"];
    for limit in [None, Some(3), Some(paths.len()), Some(usize::MAX)] {
        let mut opts = options(Path::new("."));
        opts.sort = Some("name:desc".parse().unwrap());
        opts.limit = limit;
        opts.format = Format::Long;
        let mut matches = Matches::new(&opts, false);
        let mut output = Vec::new();
        for path in paths {
            let record = Record::new(path.as_bytes(), Kind::File);
            matches
                .push(&mut output, &record, || 1, None, None)
                .unwrap();
        }
        matches.finish(&mut output).unwrap();
        let printed = String::from_utf8(output).unwrap();
        let names: Vec<_> = printed
            .lines()
            .map(|line| line.split_whitespace().next_back().unwrap())
            .collect();
        let n = limit.unwrap_or(paths.len()).min(paths.len());
        assert_eq!(names, &expected[..n]);
    }
}

#[test]
fn a_limit_resumes_siblings_across_groups_and_uninspected_names() {
    let temp = crate::test_support::tempdir().unwrap();
    let mut expected = Vec::new();
    let batch = crate::scan::FIRST_BATCH;
    for i in 0..batch + 3 * LIMIT_BATCH {
        let name = format!("f{i:06}");
        let path = temp.path().join(&name);
        if [batch - 3, batch + 1, batch + LIMIT_BATCH + 1].contains(&i) {
            std::fs::create_dir_all(path.join("in")).unwrap();
            for child in ["a", "in/b", "z"] {
                std::fs::write(path.join(child), "x").unwrap();
                expected.push(format!("{name}/{child}"));
            }
            std::fs::write(path.join("in/c.tmp"), "x").unwrap();
        } else if i < 2 * LIMIT_BATCH {
            // Leave enough misses to inspect more names after the first groups.
            std::fs::write(path, "").unwrap();
        } else {
            std::fs::write(path, "x").unwrap();
            expected.push(name);
        }
    }
    let mut opts = options(temp.path());
    opts.ignore = vec!["*.tmp".into()];
    opts.where_expression = Some("size > 0B".into());
    assert_eq!(lines(&opts), expected);
    for limit in [batch + 4, batch + LIMIT_BATCH] {
        opts.limit = Some(limit);
        assert_eq!(lines(&opts), &expected[..limit]);
    }
}

#[test]
fn depth_counts_levels_beneath_each_root() {
    let temp = tree();
    let mut options = options(temp.path());
    options.depth = Some(1);
    assert_eq!(lines(&options), ["Cargo.toml", "link", "logs", "src"]);
    options.depth = Some(2);
    options.paths = vec![b"src/".to_vec(), b"logs".to_vec()];
    assert_eq!(
        lines(&options),
        [
            "src/main.rs",
            "src/sub",
            "src/sub/deep",
            "logs/2026",
            "logs/2026/b.txt",
            "logs/a.log",
        ]
    );
    options.depth = Some(0);
    assert!(list(&options).is_err());
}

#[test]
fn roots_print_as_given_and_a_file_lists_itself() {
    let temp = tree();
    let mut options = options(temp.path());
    options.paths = vec![b"./src/sub".to_vec(), b"Cargo.toml".to_vec(), b".".to_vec()];
    options.depth = Some(1);
    assert_eq!(
        lines(&options),
        [
            "./src/sub/deep",
            "Cargo.toml",
            "Cargo.toml",
            "link",
            "logs",
            "src"
        ]
    );
    // An absolute root keeps its own spelling, and `/` is not doubled.
    let absolute = temp.path().join("logs");
    options.cwd = None;
    options.paths = vec![absolute.as_os_str().as_bytes().to_vec()];
    assert_eq!(
        lines(&options),
        [
            format!("{}/2026", absolute.display()),
            format!("{}/a.log", absolute.display())
        ]
    );
    assert_eq!(join(b"/", b"etc"), b"/etc");
    assert_eq!(root_display(b"/"), b"/");
    assert_eq!(root_display(b"logs//"), b"logs");
    assert_eq!(root_display(b"./"), b"");
}

#[test]
fn temporary_paths_match_kept_paths_when_reused_for_different_names() {
    let mut buffer = Vec::new();
    for (root, path) in [
        (b"prefix".as_slice(), b"longer/name".as_slice()),
        (b"root/", b"\xff"),
        (b"/", b"from-root"),
        (b"root", b""),
        (b"", b"as-is"),
        (b"", b""),
        (b".", b"a"),
    ] {
        assert_eq!(joined(root, path, &mut buffer), join(root, path));
    }
}

#[test]
fn a_missing_root_fails_before_any_output() {
    let temp = tree();
    let mut options = options(temp.path());
    options.paths = vec![b"src".to_vec(), b"missing".to_vec()];
    let mut out = Captured::default();
    let error = write_local(&options, &mut out).unwrap_err();
    assert!(out.out.is_empty());
    assert!(
        format!("{error:#}").contains("cannot list missing"),
        "{error:#}"
    );
}

#[test]
fn symlinks_are_followed_only_when_given_and_asked() {
    let temp = tree();
    let mut options = options(temp.path());
    options.paths = vec![b"link".to_vec()];
    assert_eq!(lines(&options), ["link"]);
    options.follow = true;
    assert_eq!(
        lines(&options),
        [
            "link/main.rs",
            "link/sub",
            "link/sub/deep",
            "link/sub/deep/x.rs"
        ]
    );
    // A link inside a directory is listed, never followed.
    options.paths = vec![b".".to_vec()];
    options.depth = Some(2);
    assert!(!lines(&options).iter().any(|line| line.starts_with("link/")));
    // A link in the middle of a path is refused without --follow.
    options.follow = false;
    options.paths = vec![b"link/sub".to_vec()];
    assert!(list(&options).is_err());
}

#[test]
fn root_confines_paths_beneath_it() {
    let temp = tree();
    let mut options = options(temp.path());
    options.root = options
        .cwd
        .take()
        .map(|base| [base, b"/src".to_vec()].concat());
    options.paths = vec![b"sub".to_vec()];
    assert_eq!(lines(&options), ["sub/deep", "sub/deep/x.rs"]);
    options.paths = vec![b"../logs".to_vec()];
    assert!(list(&options).is_err());
    options.paths = vec![temp.path().as_os_str().as_bytes().to_vec()];
    assert!(list(&options).is_err());
}

#[test]
fn ignore_rules_prune_subtrees_relative_to_each_root() {
    let temp = tree();
    let mut options = options(temp.path());
    options.ignore = vec!["sub/".into(), "*.log".into()];
    assert_eq!(
        lines(&options),
        [
            "Cargo.toml",
            "link",
            "logs",
            "logs/2026",
            "logs/2026/b.txt",
            "src",
            "src/main.rs",
        ]
    );
    // A named file is matched by its basename.
    options.paths = vec![b"logs/a.log".to_vec(), b"src".to_vec()];
    assert_eq!(lines(&options), ["src/main.rs"]);
    // Rules are anchored at each root.
    options.ignore = vec!["/deep".into()];
    options.paths = vec![b"src/sub".to_vec()];
    assert!(lines(&options).is_empty());
}

#[test]
fn where_filters_directories_too_and_sees_the_printed_path() {
    let temp = tree();
    let mut options = options(temp.path());
    options.where_expression = Some("kind = 'dir'".into());
    assert_eq!(
        lines(&options),
        ["logs", "logs/2026", "src", "src/sub", "src/sub/deep"]
    );
    options.where_expression = Some("path glob 'src/**' and src.kind = 'file'".into());
    assert_eq!(lines(&options), ["src/main.rs", "src/sub/deep/x.rs"]);
    options.where_expression = Some("name = 'link' and link_target = 'src'".into());
    assert_eq!(lines(&options), ["link"]);
    options.paths = vec![b"logs".to_vec()];
    options.where_expression = Some("path = 'logs/a.log' or extension = 'txt'".into());
    assert_eq!(lines(&options), ["logs/2026/b.txt", "logs/a.log"]);
    options.where_expression = Some("size > 0B".into());
    assert_eq!(lines(&options), ["logs/2026/b.txt", "logs/a.log"]);
    options.where_expression = Some("size <= 1MiB".into());
    assert_eq!(lines(&options), ["logs/2026/b.txt", "logs/a.log"]);
    options.where_expression = Some("size is null".into());
    assert_eq!(lines(&options), ["logs/2026"]);
    options.where_expression = Some("dst.size > 0B".into());
    assert!(list(&options).is_err());
}

#[test]
fn json_long_and_null_formats() {
    let temp = tree();
    let mut options = options(temp.path());
    options.paths = vec![b"logs".to_vec(), b"link".to_vec()];
    options.format = Format::Json;
    let records: Vec<serde_json::Value> = lines(&options)
        .iter()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records[0]["path"], "logs/2026");
    assert_eq!(records[0]["kind"], "dir");
    assert!(records[0].get("size").is_none());
    assert!(records[0]["mtime"].is_i64());
    assert_eq!(records[2]["path"], "logs/a.log");
    assert_eq!(records[2]["size"], 2);
    // Keys come in a fixed order, path first; a symlink has no size.
    assert!(
        lines(&options)[3].starts_with(r#"{"path":"link","kind":"symlink","mtime":"#),
        "{:?}",
        lines(&options)
    );
    options.include = Some(vec![Field::LinkTarget, Field::Mode, Field::Kind]);
    let record: serde_json::Value = serde_json::from_str(&lines(&options)[3]).unwrap();
    assert_eq!(record["link_target"], "src");
    assert_eq!(record["kind"], "symlink");
    assert!(record.get("mtime").is_none());
    assert!(record["mode"].is_u64());
    options.include = Some(vec![Field::Etag]);
    assert!(list(&options).is_err());

    options.include = None;
    options.format = Format::Long;
    let long = lines(&options);
    assert!(long[0].starts_with("dir             - 20"), "{long:?}");
    assert!(long[2].starts_with("file          2 B 20"), "{long:?}");
    assert!(long[2].ends_with("  logs/a.log"), "{long:?}");
    assert!(long[3].ends_with("  link -> src"), "{long:?}");

    options.format = Format::Null;
    let (out, _) = list(&options).unwrap();
    assert_eq!(out, "logs/2026\0logs/2026/b.txt\0logs/a.log\0link\0");
}

#[test]
fn long_dates_keep_the_year_and_pad_each_two_digit_field() {
    for (seconds, expected) in [
        (-62_198_755_200, "-001-01-01 00:00:00"),
        (-62_135_596_800, "0001-01-01 00:00:00"),
        (-1, "1969-12-31 23:59:59"),
        (951_793_445, "2000-02-29 03:04:05"),
        (253_402_300_799, "9999-12-31 23:59:59"),
    ] {
        let mut out = Vec::new();
        write_utc(&mut out, Some(seconds), false).unwrap();
        assert_eq!(out, expected.as_bytes());
        out.clear();
        write_utc(&mut out, Some(seconds), true).unwrap();
        assert_eq!(out, format!("{expected} UTC").as_bytes());
    }
    for seconds in [None, Some(i64::MAX), Some(i64::MIN)] {
        let mut out = Vec::new();
        write_utc(&mut out, seconds, false).unwrap();
        assert_eq!(out, b"-                  ");
        out.clear();
        write_utc(&mut out, seconds, true).unwrap();
        assert_eq!(out, b"-                      ");
    }
}

#[test]
fn long_listings_label_real_timestamps_only_on_terminals() {
    let record = Record {
        size: Some(1),
        mtime: Some(0),
        s3_last_modified: Some(1),
        ..Record::new(b"name", Kind::File)
    };
    let line = |format, s3, record: &Record| {
        let printer = Printer {
            format,
            fields: Vec::new(),
            s3,
        };
        let mut out = Vec::new();
        printer.write(&mut out, record).unwrap();
        String::from_utf8(out).unwrap()
    };
    assert_eq!(
        line(Format::Long, false, &record),
        "file          1 B 1970-01-01 00:00:00  name\n"
    );
    assert_eq!(
        line(Format::TerminalLong, false, &record),
        "file          1 B 1970-01-01 00:00:00 UTC  name\n"
    );
    let s3 = line(Format::TerminalLong, true, &record);
    assert!(s3.ends_with("1970-01-01 00:00:01 UTC  name\n"));
    let missing = line(
        Format::TerminalLong,
        true,
        &Record {
            s3_last_modified: None,
            ..record
        },
    );
    assert!(!missing.contains("UTC"));
    assert_eq!(missing.find("name"), s3.find("name"));
}

#[test]
fn terminal_listings_escape_each_path_and_link_target_before_framing() {
    let temp = crate::test_support::tempdir().unwrap();
    std::os::unix::fs::symlink("target\tname", temp.path().join("two\nlines")).unwrap();
    let mut options = options(temp.path());
    options.sort = Some("path".parse().unwrap());
    options.format = Format::TerminalPlain;
    assert_eq!(lines(&options), [r#""two\nlines""#]);
    options.format = Format::TerminalLong;
    let long = lines(&options);
    assert_eq!(long.len(), 1);
    assert!(
        long[0].ends_with(r#"  "two\nlines" -> "target\tname""#),
        "{long:?}"
    );
    options.format = Format::Long;
    assert!(captured(&options)
        .unwrap()
        .out
        .ends_with(b"  two\nlines -> target\tname\n"));
    options.format = Format::Null;
    assert_eq!(captured(&options).unwrap().out, b"two\nlines\0");
    options.format = Format::Json;
    let row: serde_json::Value = serde_json::from_slice(&captured(&options).unwrap().out).unwrap();
    assert_eq!(row["path"], "two\nlines");
}

#[test]
fn names_that_are_not_utf8_print_raw_but_not_as_json() {
    if !crate::test_support::filesystem_accepts_non_utf8_names() {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    let name = std::ffi::OsString::from_vec(b"bad\xff\nname".to_vec());
    std::fs::write(temp.path().join(&name), "").unwrap();
    let mut options = options(temp.path());
    options.format = Format::Null;
    assert_eq!(captured(&options).unwrap().out, b"bad\xff\nname\0");
    options.format = Format::Plain;
    assert_eq!(captured(&options).unwrap().out, b"bad\xff\nname\n");
    options.format = Format::Json;
    let error = captured(&options).err().unwrap();
    assert!(format!("{error:#}").contains("--null"), "{error:#}");
}

/// Remove two names after enumeration but before the next batch is inspected.
/// The error before the last match counts, and the one after it does not.
#[test]
fn a_limit_reports_only_inspection_errors_reached_in_walk_order() {
    let temp = crate::test_support::tempdir().unwrap();
    for index in 0..LIMIT_BATCH {
        std::fs::write(temp.path().join(format!("a{index:02}")), "").unwrap();
    }
    // Use symlinks for `b` and `d` so inspection reads their link targets on
    // both Linux and macOS (where `getattrlistbulk` caches stat metadata for
    // regular files during enumeration).
    for name in ["b", "d"] {
        std::os::unix::fs::symlink("target", temp.path().join(name)).unwrap();
    }
    std::fs::write(temp.path().join("c"), "").unwrap();
    let mut opts = options(temp.path());
    opts.limit = Some(2);
    opts.where_expression = Some("name = 'a00' or name = 'c'".into());
    let mut sink = Captured {
        remove_on_first_write: vec![temp.path().join("b"), temp.path().join("d")],
        ..Captured::default()
    };
    assert_eq!(write_local(&opts, &mut sink).unwrap(), 1);
    assert_eq!(sink.out, b"a00\nc\n");
    assert_eq!(sink.skipped.len(), 1);
    assert!(
        sink.skipped[0].starts_with("cannot read b:"),
        "{:?}",
        sink.skipped
    );
}

#[test]
fn an_unreadable_directory_is_reported_and_skipped() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tree();
    let locked = temp.path().join("logs/2026");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root can read it anyway.
    let readable = std::fs::read_dir(&locked).is_ok();
    let mut options = options(temp.path());
    options.paths = vec![b"logs".to_vec()];
    let result = list(&options);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (out, skipped) = result.unwrap();
    if readable {
        return;
    }
    assert_eq!(out, "logs/2026\nlogs/a.log\n");
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(skipped[0].contains("logs/2026"), "{skipped:?}");
}

/// Output from a slow walk is flushed while the walk goes on, not only at
/// its end, at most once per interval.
#[test]
fn a_slow_walk_flushes_its_output_as_it_goes() {
    /// Takes a while over each entry, and notes how much output each
    /// flush found.
    #[derive(Default)]
    struct Slow {
        out: Vec<u8>,
        flushes: Vec<usize>,
    }
    impl Write for Slow {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if data == b"\n" {
                std::thread::sleep(Duration::from_millis(25));
            }
            self.out.write(data)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes.push(self.out.len());
            Ok(())
        }
    }
    impl Sink for Slow {
        fn unreadable(&mut self, message: String) -> Result<()> {
            panic!("{message}");
        }
    }
    let temp = tree();
    let mut slow = Slow::default();
    let started = Instant::now();
    write_local(&options(temp.path()), &mut slow).unwrap();
    let elapsed = started.elapsed();
    let total = slow.out.len();
    assert!(
        slow.flushes
            .iter()
            .any(|&flushed| 0 < flushed && flushed < total),
        "{:?} of {total}",
        slow.flushes
    );
    // Each flush has something new to send, and they are at least an
    // interval apart.
    assert!(
        slow.flushes.windows(2).all(|pair| pair[0] < pair[1]),
        "{:?}",
        slow.flushes
    );
    let most = (elapsed.as_millis() / FLUSH_INTERVAL.as_millis()) as usize;
    assert!(
        slow.flushes.len() <= most,
        "{:?} in {elapsed:?}",
        slow.flushes
    );
}

/// A helper receives the options over the wire, so it checks them itself.
#[test]
fn helper_refuses_bad_roots_and_fields() {
    let temp = tree();
    let mut options = options(temp.path());
    options.paths = vec![b"a\0b".to_vec()];
    assert!(list(&options).is_err());
    options.paths = vec![Vec::new()];
    assert!(list(&options).is_err());
    options.paths = Vec::new();
    options.root = options.cwd.clone();
    assert!(list(&options).is_err());
    options.root = None;
    options.include = Some(vec![Field::S3LastModified]);
    assert!(list(&options).is_err());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn xattrs_read_the_selected_inode_and_preserve_binary_values() {
    use std::os::fd::AsRawFd;
    let temp = tree();
    let dir = std::fs::File::open(temp.path().join("src")).unwrap();
    let name = c"user.syq-test";
    let bytes = b"\xff\0";
    #[cfg(target_os = "linux")]
    let status = unsafe {
        libc::fsetxattr(
            dir.as_raw_fd(),
            name.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
        )
    };
    #[cfg(target_os = "macos")]
    let status = unsafe {
        libc::fsetxattr(
            dir.as_raw_fd(),
            name.as_ptr(),
            bytes.as_ptr().cast(),
            bytes.len(),
            0,
            0,
        )
    };
    if status < 0 {
        let error = std::io::Error::last_os_error();
        assert_eq!(error.raw_os_error(), Some(libc::ENOTSUP), "{error}");
        return;
    }
    let mut opts = options(temp.path());
    opts.where_expression =
        Some(r"has_xattr('user.syq-test') and xattr('user.syq-test') = '\xff\x00'".to_owned());
    assert_eq!(lines(&opts), ["src"]);
    opts.paths = vec![b"link".to_vec()];
    opts.where_expression =
        Some("not has_xattr('user.syq-test') and s3_tag('a') is null and etag is null".into());
    assert_eq!(lines(&opts), ["link"]);
}

/// Set `user.syq-test` on `path`, or return false where the filesystem
/// keeps no extended attributes.
#[cfg(target_os = "linux")]
fn set_test_xattr(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open(path).unwrap();
    let name = c"user.syq-test";
    let status =
        unsafe { libc::fsetxattr(file.as_raw_fd(), name.as_ptr(), b"x".as_ptr().cast(), 1, 0) };
    if status < 0 {
        let error = std::io::Error::last_os_error();
        assert_eq!(error.raw_os_error(), Some(libc::ENOTSUP), "{error}");
        return false;
    }
    true
}

/// The filter sees the spelling of the search root. Attribute reads use
/// its resolved location, including when a small batch defers the filter.
#[cfg(target_os = "linux")]
#[test]
fn deferred_attributes_use_the_resolved_name_and_keep_the_displayed_name() {
    let temp = tree();
    if !set_test_xattr(&temp.path().join("src/main.rs")) {
        return;
    }
    let mut opts = options(temp.path());
    opts.paths = vec![b"link/".to_vec(), b"link/main.rs".to_vec()];
    opts.follow = true;
    opts.where_expression = Some("path = 'link/main.rs' and has_xattr('user.syq-test')".into());
    for limit in [None, Some(1), Some(2)] {
        opts.limit = limit;
        assert_eq!(lines(&opts), vec!["link/main.rs"; limit.unwrap_or(2)]);
    }
}

/// An entry whose attributes cannot be read is reported and skipped, and
/// the walk goes on. Linux refuses to read the user attributes of a file
/// that its owner cannot read.
#[cfg(target_os = "linux")]
#[test]
fn unreadable_xattrs_are_reported_and_the_walk_goes_on() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = crate::test_support::tempdir().unwrap();
    for name in ["a", "b"] {
        std::fs::write(temp.path().join(name), "").unwrap();
        if !set_test_xattr(&temp.path().join(name)) {
            return;
        }
    }
    let locked = temp.path().join("a");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut opts = options(temp.path());
    opts.where_expression = Some("has_xattr('user.syq-test')".into());
    let result = list(&opts);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (out, skipped) = result.unwrap();
    assert_eq!(out, "b\n");
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(
        skipped[0].starts_with("cannot read extended attributes of a:"),
        "{skipped:?}"
    );
}

/// Attributes are read ahead of the walk, by several threads or a batch at a
/// time. The output, and what is reported in it, stays in the walk's order, and
/// what comes after the last match of a limit is not reported.
#[cfg(target_os = "linux")]
#[test]
fn attributes_read_ahead_keep_the_order_of_matches_and_reports() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    /// Reports go where the output does, without the reason.
    struct Together(Vec<u8>);
    impl Write for Together {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.write(data)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Sink for Together {
        fn unreadable(&mut self, message: String) -> Result<()> {
            let (what, _) = message.split_once(": ").unwrap();
            writeln!(self.0, "{what}")?;
            Ok(())
        }
    }
    let temp = crate::test_support::tempdir().unwrap();
    let mut expected = Vec::new();
    for index in 0..600 {
        let name = format!("d{}/f{index:03}", index / 100);
        let path = temp.path().join(&name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "").unwrap();
        if index % 7 == 0 {
            if !set_test_xattr(&path) {
                return;
            }
            expected.push(name.clone());
        }
        if index % 50 == 49 {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
            if index % 7 == 0 {
                expected.pop();
            }
            expected.push(format!("cannot read extended attributes of {name}"));
        }
    }
    let mut opts = options(temp.path());
    opts.where_expression = Some("has_xattr('user.syq-test')".into());
    let run = |opts: &Options| {
        let mut sink = Together(Vec::new());
        let skipped = write_local(opts, &mut sink).unwrap();
        let shown = String::from_utf8(sink.0).unwrap();
        let shown: Vec<_> = shown.lines().map(str::to_owned).collect();
        (shown, skipped)
    };
    let reported = |line: &&String| line.starts_with("cannot");
    assert_eq!(run(&opts), (expected.clone(), 12));
    let matches = expected.iter().filter(|line| !reported(line)).count();
    // The last of 7 is in one batch with an entry that cannot be read.
    for limit in [1, 7, 8, 40, matches] {
        let last = expected
            .iter()
            .enumerate()
            .filter(|(_, line)| !reported(line))
            .nth(limit - 1);
        let expected = &expected[..=last.unwrap().0];
        opts.limit = Some(limit);
        let skipped = expected.iter().filter(reported).count();
        assert_eq!(run(&opts), (expected.to_vec(), skipped), "limit {limit}");
    }
}

/// A socket's attributes read as absent on every platform, though macOS
/// cannot open one to read them.
#[test]
fn a_socket_has_no_attributes() {
    let temp = crate::test_support::short_tempdir().unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(temp.path().join("s")).unwrap();
    let mut opts = options(temp.path());
    opts.where_expression =
        Some("not has_xattr('user.syq-test') and xattr('user.syq-test') is null".into());
    assert_eq!(lines(&opts), ["s"]);
}
