use super::format::{
    compare_paths, craft, path_problem, Compression, Entry, Kind, Structure, Totals,
};
use super::{create, extract};
use std::cmp::Ordering;
use std::ffi::OsStr;
use std::fs;
use std::io::Cursor;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MODES: [Compression; 3] = [Compression::None, Compression::Zstd, Compression::Lz4];

fn pack(sources: &[PathBuf], srcs_in: &[PathBuf], compression: Compression) -> Vec<u8> {
    let dir = crate::test_support::tempdir().unwrap();
    let output = dir.path().join("out.syqpack");
    create::run(sources, srcs_in, &output, compression).unwrap();
    fs::read(output).unwrap()
}

fn extract_bytes(pack: &[u8], into: &Path) -> anyhow::Result<Totals> {
    extract::extract(Box::new(Cursor::new(pack.to_vec())), into)
}

fn list(pack: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut output = Vec::new();
    extract::list(Box::new(Cursor::new(pack.to_vec())), false, &mut output)?;
    Ok(output)
}

fn error_text(result: anyhow::Result<impl std::fmt::Debug>) -> String {
    format!("{:#}", result.expect_err("the pack must be refused"))
}

fn set_mtime(path: &Path, sec: i64, nsec: i64) {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: sec as libc::time_t,
            tv_nsec: nsec as _,
        },
        libc::timespec {
            tv_sec: sec as libc::time_t,
            tv_nsec: nsec as _,
        },
    ];
    let result = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
}

/// A tree with nested and empty directories, empty, tiny and 1 MiB files,
/// file and directory links, and unusual permissions and times.
fn sample_tree(root: &Path) {
    fs::create_dir_all(root.join("nested/deeper/deepest")).unwrap();
    fs::create_dir_all(root.join("empty-dir")).unwrap();
    fs::write(root.join("empty"), b"").unwrap();
    for index in 0..20 {
        fs::write(
            root.join("nested").join(format!("tiny-{index:02}")),
            format!("tiny file {index}\n"),
        )
        .unwrap();
    }
    let large: Vec<u8> = (0..1 << 20)
        .map(|index: u32| (index.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    fs::write(root.join("nested/deeper/large.bin"), &large).unwrap();
    fs::write(root.join("nested/deeper/deepest/leaf"), b"leaf").unwrap();
    std::os::unix::fs::symlink("../empty", root.join("nested/link-to-file")).unwrap();
    std::os::unix::fs::symlink("deeper", root.join("nested/link-to-dir")).unwrap();
    std::os::unix::fs::symlink("/nonexistent/absolute", root.join("dangling")).unwrap();
    fs::write(root.join("script"), b"#!/bin/sh\n").unwrap();
    fs::set_permissions(root.join("script"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(root.join("private"), b"secret").unwrap();
    fs::set_permissions(root.join("private"), fs::Permissions::from_mode(0o400)).unwrap();
    set_mtime(&root.join("nested/tiny-03"), 1_000_000_000, 123_456_789);
    set_mtime(&root.join("nested/link-to-file"), 1_100_000_000, 5);
    set_mtime(&root.join("empty-dir"), 1_200_000_000, 0);
    fs::create_dir(root.join("read-only-dir")).unwrap();
    fs::write(root.join("read-only-dir/inside"), b"inside").unwrap();
    fs::set_permissions(
        root.join("read-only-dir"),
        fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    if crate::test_support::filesystem_accepts_non_utf8_names() {
        let name = OsStr::from_bytes(b"latin1-\xe9t\xe9");
        fs::write(root.join(name), b"non-UTF-8 name").unwrap();
        fs::create_dir(root.join("nested").join(OsStr::from_bytes(b"dir-\xff"))).unwrap();
        fs::write(
            root.join("nested")
                .join(OsStr::from_bytes(b"dir-\xff"))
                .join("x"),
            b"x",
        )
        .unwrap();
    }
}

/// Make a tree writable again so that its temporary directory can go.
fn writable(root: &Path) {
    for entry in walk(root) {
        let path = root.join(&entry);
        let metadata = fs::symlink_metadata(&path).unwrap();
        if metadata.is_dir() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}

/// Every relative path beneath `root`, sorted.
fn walk(root: &Path) -> Vec<PathBuf> {
    fn visit(root: &Path, relative: &Path, out: &mut Vec<PathBuf>) {
        let mut names: Vec<_> = fs::read_dir(root.join(relative))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        for name in names {
            let path = relative.join(&name);
            out.push(path.clone());
            if fs::symlink_metadata(root.join(&path)).unwrap().is_dir() {
                visit(root, &path, out);
            }
        }
    }
    let mut out = Vec::new();
    visit(root, Path::new(""), &mut out);
    out
}

/// The trees hold the same names, kinds, contents, link targets and
/// modification times, and permissions as limited by the umask.
fn assert_same_tree(source: &Path, copy: &Path) {
    let umask = crate::fsops::process_umask();
    let names = walk(source);
    assert_eq!(names, walk(copy));
    for name in names {
        let (left, right) = (source.join(&name), copy.join(&name));
        let (l, r) = (
            fs::symlink_metadata(&left).unwrap(),
            fs::symlink_metadata(&right).unwrap(),
        );
        assert_eq!(l.file_type(), r.file_type(), "{name:?}");
        assert_eq!(
            (l.mtime(), l.mtime_nsec()),
            (r.mtime(), r.mtime_nsec()),
            "{name:?}"
        );
        if l.file_type().is_symlink() {
            assert_eq!(
                fs::read_link(&left).unwrap(),
                fs::read_link(&right).unwrap()
            );
            continue;
        }
        assert_eq!(l.mode() & 0o777 & !umask, r.mode() & 0o777, "{name:?}");
        if l.is_file() {
            assert_eq!(
                fs::read(&left).unwrap(),
                fs::read(&right).unwrap(),
                "{name:?}"
            );
        }
    }
}

#[test]
fn round_trips_a_tree_in_every_mode() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    sample_tree(&source);
    for compression in MODES {
        let bytes = pack(&[], std::slice::from_ref(&source), compression);
        let out = dir.path().join(format!("out-{compression:?}"));
        let totals = extract_bytes(&bytes, &out).unwrap();
        assert_eq!(totals.entries as usize, walk(&source).len());
        assert_same_tree(&source, &out);
        writable(&out);
    }
    // A named source keeps its name, and nothing is left beside the output.
    let bytes = pack(std::slice::from_ref(&source), &[], Compression::Zstd);
    let out = dir.path().join("named");
    extract_bytes(&bytes, &out).unwrap();
    assert_same_tree(&source, &out.join("source"));
    writable(&out);
    writable(&source);
}

#[test]
fn packs_are_deterministic_and_list_in_walk_order() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    sample_tree(&source);
    for compression in MODES {
        let first = pack(&[], std::slice::from_ref(&source), compression);
        let second = pack(&[], std::slice::from_ref(&source), compression);
        assert!(first == second, "{compression:?} packs differ");
    }
    let listed = list(&pack(&[], std::slice::from_ref(&source), Compression::None)).unwrap();
    let expected: Vec<u8> = walk(&source)
        .iter()
        .flat_map(|path| {
            let mut line = path.as_os_str().as_bytes().to_vec();
            if fs::symlink_metadata(source.join(path)).unwrap().is_dir() {
                line.push(b'/');
            }
            line.push(b'\n');
            line
        })
        .collect();
    // `walk` sorts each directory's names, as the pack does.
    assert_eq!(
        String::from_utf8_lossy(&listed),
        String::from_utf8_lossy(&expected)
    );
    writable(&source);
}

#[test]
fn reads_a_read_only_source_tree_and_never_packs_its_own_output() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir_all(source.join("sub")).unwrap();
    fs::write(source.join("sub/file"), b"data").unwrap();
    fs::set_permissions(source.join("sub/file"), fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(source.join("sub"), fs::Permissions::from_mode(0o555)).unwrap();
    let output = dir.path().join("out.syqpack");
    create::run(
        &[],
        std::slice::from_ref(&source),
        &output,
        Compression::Zstd,
    )
    .unwrap();
    assert_eq!(
        list(&fs::read(&output).unwrap()).unwrap(),
        b"sub/\nsub/file\n"
    );
    fs::set_permissions(source.join("sub"), fs::Permissions::from_mode(0o755)).unwrap();

    // Written into the tree it packs, the pack leaves out its own
    // temporary file, and replaces itself on the next run.
    let inside = source.join("inside.syqpack");
    create::run(
        &[],
        std::slice::from_ref(&source),
        &inside,
        Compression::None,
    )
    .unwrap();
    assert_eq!(
        list(&fs::read(&inside).unwrap()).unwrap(),
        b"sub/\nsub/file\n"
    );
    let names: Vec<_> = fs::read_dir(&source)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

#[test]
fn special_files_are_refused_without_being_opened() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a"), b"a").unwrap();
    let fifo = std::ffi::CString::new(source.join("pipe").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let output = dir.path().join("out.syqpack");
    // A FIFO with no writer would block an open for reading.
    for (sources, srcs_in) in [
        (vec![], vec![source.clone()]),
        (vec![source.join("pipe")], vec![]),
    ] {
        let message = error_text(create::run(&sources, &srcs_in, &output, Compression::Zstd));
        assert!(message.contains("pipe: it is a FIFO"), "{message}");
        assert!(!output.exists());
    }
    let socket = source.join("socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket);
    if socket.exists() {
        fs::remove_file(source.join("pipe")).unwrap();
        let message = error_text(create::run(
            &[],
            std::slice::from_ref(&source),
            &output,
            Compression::Zstd,
        ));
        assert!(message.contains("socket: it is a socket"), "{message}");
    }
    // Nothing is left beside the output.
    let names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [OsStr::new("source")]);
}

#[test]
fn sources_that_would_share_a_name_are_refused() {
    let dir = crate::test_support::tempdir().unwrap();
    for side in ["one", "two"] {
        fs::create_dir_all(dir.path().join(side).join("same")).unwrap();
    }
    let output = dir.path().join("out.syqpack");
    let message = error_text(create::run(
        &[dir.path().join("one/same"), dir.path().join("two/same")],
        &[],
        &output,
        Compression::None,
    ));
    assert!(
        message.contains("would both be packed as same"),
        "{message}"
    );
    let message = error_text(create::run(
        &[PathBuf::from(".")],
        &[],
        &output,
        Compression::None,
    ));
    assert!(message.contains("--srcs-in"), "{message}");
}

/// A small pack holding a directory, files and a link.
fn small_pack(compression: Compression) -> (Vec<u8>, tempfile::TempDir) {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir_all(source.join("d")).unwrap();
    fs::write(source.join("d/a"), b"alpha").unwrap();
    fs::write(source.join("d/b"), b"").unwrap();
    fs::write(source.join("z"), vec![b'z'; 300]).unwrap();
    std::os::unix::fs::symlink("d/a", source.join("l")).unwrap();
    (pack(&[], &[source], compression), dir)
}

#[test]
fn every_truncation_is_refused() {
    for compression in MODES {
        let (bytes, _dir) = small_pack(compression);
        list(&bytes).unwrap();
        for length in 0..bytes.len() {
            let message = error_text(list(&bytes[..length]));
            assert!(
                message.contains("truncated")
                    || message.contains("not a syq pack")
                    || message.contains("cannot read the pack"),
                "{compression:?} at {length}: {message}"
            );
        }
    }
}

#[test]
fn trailing_data_is_refused() {
    for compression in MODES {
        let (bytes, _dir) = small_pack(compression);
        for extra in [&b"\0"[..], b"garbage", &bytes[..]] {
            let mut longer = bytes.clone();
            longer.extend_from_slice(extra);
            let message = error_text(list(&longer));
            assert!(
                message.contains("data after its end"),
                "{compression:?}: {message}"
            );
        }
        // Data after the end record, inside the compressed frame.
        let records = [craft::record(&file("f", 1), b"x")];
        let totals = Totals {
            entries: 1,
            content_bytes: 1,
        };
        list(&craft::pack(compression, &records, totals, b"")).unwrap();
        let message = error_text(list(&craft::pack(compression, &records, totals, b"more")));
        assert!(
            message.contains("data after its end"),
            "{compression:?}: {message}"
        );
    }
}

#[test]
fn every_bit_flip_in_a_stored_pack_is_refused() {
    let (bytes, _dir) = small_pack(Compression::None);
    for index in 0..bytes.len() {
        for bit in 0..8 {
            let mut damaged = bytes.clone();
            damaged[index] ^= 1 << bit;
            assert!(
                list(&damaged).is_err(),
                "flip of bit {bit} at {index} went unnoticed"
            );
        }
    }
}

#[test]
fn bit_flips_in_compressed_packs_are_refused_or_harmless() {
    for compression in [Compression::Zstd, Compression::Lz4] {
        let (bytes, _dir) = small_pack(compression);
        let original = list(&bytes).unwrap();
        let mut refused = 0;
        for index in 0..bytes.len() {
            for bit in [0, 3, 7] {
                let mut damaged = bytes.clone();
                damaged[index] ^= 1 << bit;
                // A success means every digest matched: the decompressed
                // pack is the original, as from a flip in an unused frame
                // header bit.
                match list(&damaged) {
                    Ok(listed) => assert_eq!(listed, original),
                    Err(_) => refused += 1,
                }
            }
        }
        assert!(
            refused * 10 > bytes.len() * 3 * 9,
            "{compression:?}: {refused} refused"
        );
    }
}

#[test]
fn a_damaged_file_never_replaces_an_existing_one() {
    let dir = crate::test_support::tempdir().unwrap();
    let records = [craft::record(&file("f", 5), b"fresh")];
    let totals = Totals {
        entries: 1,
        content_bytes: 5,
    };
    let mut bytes = craft::pack(Compression::None, &records, totals, b"");
    let content = bytes
        .windows(5)
        .position(|window| window == b"fresh")
        .unwrap();
    bytes[content] ^= 1;
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    fs::write(out.join("f"), b"old").unwrap();
    let message = error_text(extract_bytes(&bytes, &out));
    assert!(message.contains("does not match its digest"), "{message}");
    assert_eq!(fs::read(out.join("f")).unwrap(), b"old");
    assert_eq!(
        walk(&out),
        [PathBuf::from("f")],
        "a temporary file was left"
    );
}

fn entry(kind: Kind, path: &str) -> Entry {
    Entry {
        kind,
        mode: if kind == Kind::Directory {
            0o755
        } else {
            0o644
        },
        mtime_sec: 1_600_000_000,
        mtime_nsec: 0,
        size: 0,
        path: path.as_bytes().to_vec(),
        target: Vec::new(),
    }
}

fn file(path: &str, size: u64) -> Entry {
    Entry {
        size,
        ..entry(Kind::File, path)
    }
}

fn link(path: &str, target: &str) -> Entry {
    Entry {
        target: target.as_bytes().to_vec(),
        ..entry(Kind::Symlink, path)
    }
}

/// Extract a crafted pack of `entries`, each file holding one byte, into
/// `dir/out`, and return the error.
fn refuse(dir: &Path, entries: &[Entry]) -> String {
    let records: Vec<_> = entries
        .iter()
        .map(|entry| craft::record(entry, &vec![b'x'; entry.size as usize]))
        .collect();
    let totals = Totals {
        entries: entries.len() as u64,
        content_bytes: entries.iter().map(|entry| entry.size).sum(),
    };
    for compression in MODES {
        let bytes = craft::pack(compression, &records, totals, b"");
        assert!(list(&bytes).is_err());
    }
    let bytes = craft::pack(Compression::None, &records, totals, b"");
    error_text(extract_bytes(&bytes, &dir.join("out")))
}

#[test]
fn unsafe_paths_and_structures_are_refused() {
    let dir = crate::test_support::tempdir().unwrap();
    let outside = dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    for (entries, expected) in [
        (vec![file("../outside/escape", 1)], "\"..\" component"),
        (
            vec![
                entry(Kind::Directory, "d"),
                file("d/../../outside/escape", 1),
            ],
            "\"..\" component",
        ),
        (
            vec![file(&format!("{}/abs", outside.display()), 1)],
            "path is absolute",
        ),
        (vec![file("a\0b", 1)], "NUL byte"),
        (vec![file("", 1)], "empty path"),
        (
            vec![entry(Kind::Directory, "d"), file("d//f", 1)],
            "empty component",
        ),
        (vec![entry(Kind::Directory, "d/")], "empty component"),
        (
            vec![entry(Kind::Directory, "d"), file("d/./f", 1)],
            "\".\" component",
        ),
        (vec![file("same", 1), file("same", 1)], "appears twice"),
        (
            vec![entry(Kind::Directory, "d"), entry(Kind::Directory, "d")],
            "appears twice",
        ),
        (vec![file("b", 1), file("a", 1)], "out of order"),
        (vec![file("orphan/f", 1)], "parent directory"),
        (vec![file("f", 1), file("f/g", 1)], "parent directory"),
        // A link in the pack is never a parent, wherever it points.
        (
            vec![link("l", "../outside"), file("l/escape", 1)],
            "parent directory",
        ),
        (
            vec![link("l", "/"), entry(Kind::Directory, "l/etc")],
            "parent directory",
        ),
        (
            vec![Entry {
                mode: 0o17777,
                ..file("f", 1)
            }],
            "more than permission bits",
        ),
        (
            vec![Entry {
                mtime_nsec: 1_000_000_000,
                ..file("f", 1)
            }],
            "nanoseconds",
        ),
        (
            vec![Entry {
                size: 1,
                ..entry(Kind::Directory, "d")
            }],
            "only a file can have content",
        ),
        (vec![link("l", "")], "empty target"),
        (vec![link("l", "a\0b")], "NUL byte"),
        (
            vec![Entry {
                target: b"t".to_vec(),
                ..file("f", 1)
            }],
            "only a symbolic link",
        ),
        (
            vec![file(&format!("{}n", "n/".repeat(2048)), 1)],
            "longer than 4096 bytes",
        ),
    ] {
        let message = refuse(dir.path(), &entries);
        assert!(message.contains(expected), "{entries:?}: {message}");
        assert!(walk(&outside).is_empty(), "{entries:?} wrote outside");
        let _ = fs::remove_dir_all(dir.path().join("out"));
    }
}

#[test]
fn extraction_never_writes_through_existing_links() {
    let dir = crate::test_support::tempdir().unwrap();
    let outside = dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("target"), b"keep").unwrap();
    let records = [
        craft::record(&entry(Kind::Directory, "d"), b""),
        craft::record(&file("d/escape", 1), b"x"),
        craft::record(&file("f", 1), b"y"),
    ];
    let totals = Totals {
        entries: 3,
        content_bytes: 2,
    };
    let bytes = craft::pack(Compression::Zstd, &records, totals, b"");

    // A directory entry whose name is a link to a directory is refused.
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    std::os::unix::fs::symlink(&outside, out.join("d")).unwrap();
    let message = error_text(extract_bytes(&bytes, &out));
    assert!(message.contains("cannot create directory d"), "{message}");
    assert!(message.contains("not a directory"), "{message}");
    assert_eq!(walk(&outside), [PathBuf::from("target")]);

    // A file entry replaces a link at its name, not the link's target.
    fs::remove_file(out.join("d")).unwrap();
    std::os::unix::fs::symlink(outside.join("target"), out.join("f")).unwrap();
    extract_bytes(&bytes, &out).unwrap();
    assert!(fs::symlink_metadata(out.join("f")).unwrap().is_file());
    assert_eq!(fs::read(out.join("f")).unwrap(), b"y");
    assert_eq!(fs::read(outside.join("target")).unwrap(), b"keep");

    // Nor does a file replace a directory.
    fs::remove_file(out.join("f")).unwrap();
    fs::create_dir(out.join("f")).unwrap();
    let message = error_text(extract_bytes(&bytes, &out));
    assert!(
        message.contains("a directory already has that name"),
        "{message}"
    );
    assert!(out.join("f").is_dir());
    assert_eq!(
        walk(&out).len(),
        3,
        "a temporary file was left: {:?}",
        walk(&out)
    );
}

#[test]
fn oversized_headers_and_windows_are_refused_without_allocating() {
    let dir = crate::test_support::tempdir().unwrap();
    for compression in MODES {
        let mut body = vec![b'E'];
        body.extend_from_slice(&u32::MAX.to_le_bytes());
        let mut bytes = craft::prelude_for(compression).to_vec();
        bytes.extend(craft::compress(compression, &body));
        let message = error_text(list(&bytes));
        assert!(message.contains("claims 4294967295 bytes"), "{message}");
    }
    // A zstd frame that needs a 128 MiB window.
    let records = [craft::record(&file("f", 1), b"x")];
    let mut good = craft::pack(
        Compression::Zstd,
        &records,
        Totals {
            entries: 1,
            content_bytes: 1,
        },
        b"",
    );
    let body = {
        let mut decoder = zstd::stream::read::Decoder::new(&good[12..]).unwrap();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut body).unwrap();
        body
    };
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    encoder.window_log(27).unwrap();
    encoder.include_contentsize(false).unwrap();
    std::io::Write::write_all(&mut encoder, &body).unwrap();
    good.truncate(12);
    good.extend(encoder.finish().unwrap());
    let message = error_text(extract_bytes(&good, &dir.path().join("out")));
    assert!(
        message.contains("cannot read the pack: Frame requires too much memory"),
        "{message}"
    );
}

#[test]
fn foreign_and_newer_data_is_refused() {
    let (bytes, _dir) = small_pack(Compression::None);
    let mut newer = bytes.clone();
    newer[7] = 2;
    assert!(error_text(list(&newer)).contains("format version 2"));
    let mut unknown = bytes.clone();
    unknown[8] = 9;
    assert!(error_text(list(&unknown)).contains("unknown compression 9"));
    assert!(error_text(list(b"PK\x03\x04 a zip file")).contains("not a syq pack"));
    assert!(error_text(list(b"")).contains("not a syq pack"));
}

#[test]
fn paths_order_component_by_component() {
    let mut paths = [&b"a-b"[..], b"a/c", b"a", b"a/b/c", b"a/b", b"b", b"a.b"];
    paths.sort_by(|left, right| compare_paths(left, right));
    assert_eq!(
        paths,
        [&b"a"[..], b"a/b", b"a/b/c", b"a/c", b"a-b", b"a.b", b"b"]
    );
    assert_eq!(compare_paths(b"x/y", b"x/y"), Ordering::Equal);
    for valid in [&b"a"[..], b"a/b", b"...", b".hidden/x", b"a\\b"] {
        assert_eq!(path_problem(valid), None);
    }
    let mut structure = Structure::default();
    assert_eq!(structure.admit(b"a", true), Ok(0));
    assert_eq!(structure.admit(b"a/b", true), Ok(0));
    assert_eq!(structure.admit(b"a/b/c", false), Ok(0));
    assert_eq!(structure.admit(b"a/d", false), Ok(1));
    assert_eq!(structure.admit(b"e", false), Ok(1));
    assert_eq!(structure.finish(), 0);
}

#[test]
fn temporary_names_are_partial_names_clean_partials_removes() {
    let mut names = super::TempNames::new().unwrap();
    let first = names.next(b"file.txt");
    let second = names.next(b"file.txt");
    assert_ne!(first, second);
    assert!(first.starts_with(b".file.txt.syq-tmp."));
    let long = names.next(&[b'n'; 255]);
    assert!(long.len() <= 255);
    for name in [first, second, long] {
        assert!(crate::fsops::is_partial_name(OsStr::from_bytes(&name)));
    }
}
