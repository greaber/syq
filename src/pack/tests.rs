use super::format::{
    compare_paths, craft, path_problem, Compression, Entry, Kind, PackWriter, Structure, Totals,
};
use super::{create, extract};
use std::cmp::Ordering;
use std::ffi::OsStr;
use std::fs;
use std::io::Cursor;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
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
    // temporary file, and on the next run leaves out the pack it replaces.
    let inside = source.join("inside.syqpack");
    for _ in 0..2 {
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
    }
    // Named as a source, the pack being replaced is an error.
    let before = fs::read(&inside).unwrap();
    let message = error_text(create::run(
        &[inside.clone(), source.join("sub")],
        &[],
        &inside,
        Compression::None,
    ));
    assert!(
        message.contains("inside.syqpack: it is the pack being written"),
        "{message}"
    );
    assert_eq!(fs::read(&inside).unwrap(), before);
    let names: Vec<_> = fs::read_dir(&source)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode()
}

fn mkfifo(path: &Path) {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}

#[test]
fn a_rewritten_pack_keeps_its_permissions() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("f"), b"f").unwrap();
    let output = dir.path().join("out.syqpack");
    let create = || {
        create::run(
            std::slice::from_ref(&source),
            &[],
            &output,
            Compression::Zstd,
        )
    };
    create().unwrap();
    let umask = crate::fsops::process_umask();
    assert_eq!(mode_of(&output) & 0o7777, 0o666 & !umask);
    // A private pack stays private whatever the umask, and special bits
    // are dropped.
    for (existing, expected) in [(0o600, 0o600), (0o640, 0o640), (0o4755, 0o755)] {
        fs::set_permissions(&output, fs::Permissions::from_mode(existing)).unwrap();
        create().unwrap();
        assert_eq!(mode_of(&output) & 0o7777, expected, "{existing:o}");
    }
    // Permissions changed while the pack is written are the ones kept.
    fs::set_permissions(&output, fs::Permissions::from_mode(0o644)).unwrap();
    let (staged, mut file) = create::Output::stage(create::Target::find(&output).unwrap()).unwrap();
    std::io::Write::write_all(&mut file, b"new").unwrap();
    fs::set_permissions(&output, fs::Permissions::from_mode(0o600)).unwrap();
    staged.commit(file).unwrap();
    assert_eq!(fs::read(&output).unwrap(), b"new");
    assert_eq!(mode_of(&output) & 0o7777, 0o600);
    // A link at the name is replaced, not followed.
    fs::remove_file(&output).unwrap();
    fs::write(dir.path().join("target"), b"keep").unwrap();
    std::os::unix::fs::symlink("target", &output).unwrap();
    create().unwrap();
    assert!(fs::symlink_metadata(&output).unwrap().is_file());
    assert_eq!(fs::read(dir.path().join("target")).unwrap(), b"keep");
}

#[test]
fn special_files_and_directories_are_never_replaced() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("f"), b"f").unwrap();

    // By `create -o`.
    let output = dir.path().join("out.syqpack");
    mkfifo(&output);
    let message = error_text(create::run(
        std::slice::from_ref(&source),
        &[],
        &output,
        Compression::Zstd,
    ));
    assert!(
        message.contains("refusing to replace") && message.contains("it is a FIFO"),
        "{message}"
    );
    assert!(fs::symlink_metadata(&output).unwrap().file_type().is_fifo());
    fs::remove_file(&output).unwrap();
    fs::create_dir(&output).unwrap();
    let message = error_text(create::run(
        std::slice::from_ref(&source),
        &[],
        &output,
        Compression::Zstd,
    ));
    assert!(message.contains("out.syqpack is a directory"), "{message}");
    fs::remove_dir(&output).unwrap();
    assert_eq!(
        walk(dir.path()),
        [PathBuf::from("source"), "source/f".into()]
    );

    // By extraction.
    let bytes = pack(&[], std::slice::from_ref(&source), Compression::Zstd);
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    mkfifo(&out.join("f"));
    let message = error_text(extract_bytes(&bytes, &out));
    assert!(
        message.contains("cannot create f: a FIFO already has that name"),
        "{message}"
    );
    assert!(fs::symlink_metadata(out.join("f"))
        .unwrap()
        .file_type()
        .is_fifo());
    assert_eq!(
        walk(&out),
        [PathBuf::from("f")],
        "a temporary file was left"
    );
}

/// The directories the caller names are found by following links, except
/// a link another account made in a sticky directory anyone can write to,
/// such as /tmp, which is refused as the kernel refuses it.
#[test]
fn caller_paths_do_not_follow_another_accounts_link_in_tmp() {
    let temp = crate::test_support::tempdir().unwrap();
    let target = temp.path().join("target");
    fs::create_dir_all(target.join("src")).unwrap();
    fs::write(target.join("src/file"), b"file").unwrap();
    let Some(shared) = crate::test_support::SharedDirectoryLink::new(&target) else {
        eprintln!("skipped: no sticky directory another account owns");
        return;
    };
    let through = |name: &str| shared.0.join(name);
    let attempts = |expect_ok: bool| {
        let results = [
            create::run(
                &[through("src")],
                &[],
                &target.join("named.syqpack"),
                Compression::None,
            ),
            create::run(
                &[],
                &[through("src")],
                &target.join("contents.syqpack"),
                Compression::None,
            ),
            create::run(
                &[target.join("src")],
                &[],
                &through("output.syqpack"),
                Compression::None,
            ),
        ];
        let bytes = pack(&[target.join("src")], &[], Compression::None);
        let extracted = [
            extract_bytes(&bytes, &shared.0).map(|_| ()),
            extract_bytes(&bytes, &through("missing/deeper")).map(|_| ()),
        ];
        for result in results.into_iter().chain(extracted) {
            match result {
                Ok(()) => assert!(expect_ok),
                Err(error) => {
                    let message = format!("{error:#}");
                    assert!(!expect_ok, "{message}");
                    assert!(message.contains("anyone can write to"), "{message}");
                }
            }
        }
    };
    let other = crate::rooted::own_uid().wrapping_add(1);
    crate::rooted::FOLLOWER_FOR_TEST.with(|cell| cell.set(Some(other)));
    attempts(false);
    crate::rooted::FOLLOWER_FOR_TEST.with(|cell| cell.set(None));
    assert_eq!(walk(&target), [PathBuf::from("src"), "src/file".into()]);
    attempts(true);
    assert!(target.join("missing/deeper/src/file").is_file());
    assert!(target.join("output.syqpack").is_file());
}

#[test]
fn extraction_checks_the_pack_before_creating_its_destination() {
    let dir = crate::test_support::tempdir().unwrap();
    let into = dir.path().join("new");
    let message = error_text(extract_bytes(b"not a pack at all", &into));
    assert!(message.contains("not a syq pack"), "{message}");
    assert!(!into.exists());
    // A valid pack creates every missing directory.
    let (bytes, _source) = small_pack(Compression::Lz4);
    extract_bytes(&bytes, &into.join("a/b")).unwrap();
    assert!(into.join("a/b/z").is_file());
    let message = error_text(extract_bytes(&bytes, &into.join("a/b/z")));
    assert!(message.contains("a/b/z is not a directory"), "{message}");
    let message = error_text(extract_bytes(&bytes, &into.join("a/b/z/deeper")));
    assert!(message.contains("is not a directory"), "{message}");
    writable(&into);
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

/// `-o` names a file: a spelling that names a directory is refused even
/// when a file has that name.
#[test]
fn an_output_spelled_as_a_directory_is_refused() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("f"), b"f").unwrap();
    let archive = dir.path().join("archive");
    fs::write(&archive, b"keep").unwrap();
    let spelled = archive.as_os_str().as_bytes();
    for suffix in [&b"/"[..], b"/.", b"/./", b"//"] {
        let output = PathBuf::from(OsStr::from_bytes(&[spelled, suffix].concat()));
        let message = error_text(create::run(
            std::slice::from_ref(&source),
            &[],
            &output,
            Compression::None,
        ));
        assert!(message.contains("does not name a file"), "{message}");
    }
    assert_eq!(fs::read(&archive).unwrap(), b"keep");
    assert_eq!(
        walk(dir.path()),
        ["archive", "source", "source/f"].map(PathBuf::from)
    );
}

/// A link at `-o` that leads to a FIFO, socket or device, as `/dev/stdout`
/// does on Linux, stands for where the pack should go, and is refused
/// rather than replaced.
#[test]
fn an_output_link_to_a_special_file_is_refused() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("f"), b"f").unwrap();
    mkfifo(&dir.path().join("fifo"));
    let output = dir.path().join("out.syqpack");
    for (target, kind) in [
        (Path::new("/dev/null"), "a character device"),
        (Path::new("fifo"), "a FIFO"),
    ] {
        std::os::unix::fs::symlink(target, &output).unwrap();
        let message = error_text(create::run(
            std::slice::from_ref(&source),
            &[],
            &output,
            Compression::None,
        ));
        assert!(
            message.contains(&format!("it is a symbolic link to {kind}"))
                && message.contains("use -o -"),
            "{message}"
        );
        assert!(fs::symlink_metadata(&output).unwrap().is_symlink());
        fs::remove_file(&output).unwrap();
    }
    assert_eq!(
        walk(dir.path()),
        ["fifo", "source", "source/f"].map(PathBuf::from)
    );
    // A link that leads nowhere, or to a directory, is replaced.
    for target in ["missing", "source"] {
        std::os::unix::fs::symlink(target, &output).unwrap();
        create::run(
            std::slice::from_ref(&source),
            &[],
            &output,
            Compression::None,
        )
        .unwrap();
        assert!(fs::symlink_metadata(&output).unwrap().is_file());
        fs::remove_file(&output).unwrap();
    }
}

/// A link at `-o`, which the pack replaces, is never packed: met in a
/// directory being packed it is left out, and naming it is an error.
#[test]
fn an_output_link_is_never_packed() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("f"), b"f").unwrap();
    let output = source.join("out.syqpack");
    std::os::unix::fs::symlink("f", &output).unwrap();
    create::run(
        &[],
        std::slice::from_ref(&source),
        &output,
        Compression::None,
    )
    .unwrap();
    assert_eq!(list(&fs::read(&output).unwrap()).unwrap(), b"f\n");

    fs::remove_file(&output).unwrap();
    std::os::unix::fs::symlink("f", &output).unwrap();
    let message = error_text(create::run(
        std::slice::from_ref(&output),
        &[],
        &output,
        Compression::None,
    ));
    assert!(
        message.contains("out.syqpack: it is the pack being written"),
        "{message}"
    );
    assert!(fs::symlink_metadata(&output).unwrap().is_symlink());
}

/// The pack a rerun replaces is left out before names are compared, so it
/// does not collide with a file of the same name in another `--srcs-in`
/// directory.
#[test]
fn a_refreshed_pack_does_not_collide_with_another_source() {
    let dir = crate::test_support::tempdir().unwrap();
    let (one, two) = (dir.path().join("one"), dir.path().join("two"));
    fs::create_dir(&one).unwrap();
    fs::create_dir(&two).unwrap();
    fs::write(one.join("a"), b"a").unwrap();
    fs::write(two.join("x.syqpack"), b"not the output").unwrap();
    let output = one.join("x.syqpack");
    for _ in 0..2 {
        create::run(&[], &[one.clone(), two.clone()], &output, Compression::None).unwrap();
        assert_eq!(
            list(&fs::read(&output).unwrap()).unwrap(),
            b"a\nx.syqpack\n"
        );
    }
    let out = dir.path().join("out");
    extract_bytes(&fs::read(&output).unwrap(), &out).unwrap();
    assert_eq!(fs::read(out.join("x.syqpack")).unwrap(), b"not the output");
}

/// The directories the caller names are found through links, and missing
/// `--into` directories are created through a link to a directory but not
/// through a link that leads nowhere.
#[test]
fn caller_paths_follow_links_to_directories() {
    let dir = crate::test_support::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir_all(real.join("source/sub")).unwrap();
    fs::write(real.join("source/sub/f"), b"f").unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink("real", &link).unwrap();
    let output = link.join("out.syqpack");
    create::run(
        &[link.join("source/sub/f")],
        &[],
        &output,
        Compression::None,
    )
    .unwrap();
    let bytes = fs::read(real.join("out.syqpack")).unwrap();
    assert_eq!(list(&bytes).unwrap(), b"f\n");
    create::run(
        &[],
        &[link.join("source/sub/../sub")],
        &output,
        Compression::None,
    )
    .unwrap();
    assert_eq!(list(&fs::read(&output).unwrap()).unwrap(), b"f\n");

    extract_bytes(&bytes, &link.join("new/deeper")).unwrap();
    assert_eq!(fs::read(real.join("new/deeper/f")).unwrap(), b"f");
    let dangling = dir.path().join("dangling");
    std::os::unix::fs::symlink("nowhere/else", &dangling).unwrap();
    let message = error_text(extract_bytes(&bytes, &dangling.join("new")));
    assert!(
        message.contains("exists and is not a directory"),
        "{message}"
    );
    assert!(!dir.path().join("nowhere").exists());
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

/// An LZ4 frame with block checksums, as another LZ4 writer may make it,
/// followed by more data.
#[test]
fn trailing_data_after_a_checksummed_lz4_frame_is_refused() {
    let records = [craft::record(&file("f", 300), &[b'x'; 300])];
    let totals = Totals {
        entries: 1,
        content_bytes: 300,
    };
    // The body, its stream digest covering an LZ4 prelude.
    let body = {
        let pack = craft::pack(Compression::Lz4, &records, totals, b"");
        let mut decoder = lz4::Decoder::new(&pack[12..]).unwrap();
        let mut body = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut body).unwrap();
        body
    };
    for content in [
        lz4::ContentChecksum::NoChecksum,
        lz4::ContentChecksum::ChecksumEnabled,
    ] {
        let mut encoder = lz4::EncoderBuilder::new()
            .block_checksum(lz4::liblz4::BlockChecksum::BlockChecksumEnabled)
            .checksum(content)
            .build(Vec::new())
            .unwrap();
        std::io::Write::write_all(&mut encoder, &body).unwrap();
        let (frame, result) = encoder.finish();
        result.unwrap();
        let mut bytes = craft::prelude_for(Compression::Lz4).to_vec();
        bytes.extend(frame);
        assert_eq!(list(&bytes).unwrap(), b"f\n");
        for extra in [&b"\0"[..], b"x", b"more data"] {
            let mut longer = bytes.clone();
            longer.extend_from_slice(extra);
            let message = error_text(list(&longer));
            assert!(message.contains("data after its end"), "{message}");
        }
        for length in 12..bytes.len() {
            assert!(list(&bytes[..length]).is_err(), "{length}");
        }
    }
}

/// A SYQPACK version 1 pack laid out by hand, with digests computed apart
/// from the encoder, so that the writer and the reader cannot change
/// together: a directory `d` (0755), a file `d/f` (0640, "hello", modified
/// 5 ns after a second) and a link `l` to `d/f`.
const GOLDEN: &[&str] = &[
    // Prelude: magic, version 1, stored, reserved.
    "5359515041434b01",
    "00",
    "000000",
    // 'E', header length 30, kind 2, mode 0755, mtime 1600000000.0,
    // size 0, path length 1, target length 0, "d", digest.
    "45",
    "1e000000",
    "02",
    "ed010000",
    "00105e5f00000000",
    "00000000",
    "0000000000000000",
    "0100",
    "0000",
    "64",
    "9f941b1dfc93d8483d43af8efcd3e5ecd05815f8676104285f1df49295a6e7c3",
    // 'E', 32, kind 1, mode 0640, mtime 1600000001.000000005, size 5,
    // "d/f", "hello", digest.
    "45",
    "20000000",
    "01",
    "a0010000",
    "01105e5f00000000",
    "05000000",
    "0500000000000000",
    "0300",
    "0000",
    "642f66",
    "68656c6c6f",
    "e3d4ae5adc2558fa0b7fae146b2cc072edaac07f3a7f42cde7c1685cf1bc55e7",
    // 'E', 33, kind 3, mode 0777, mtime 1600000002.0, size 0, "l", "d/f",
    // digest.
    "45",
    "21000000",
    "03",
    "ff010000",
    "02105e5f00000000",
    "00000000",
    "0000000000000000",
    "0100",
    "0300",
    "6c",
    "642f66",
    "8165a0526ed462da483a8c33ae9f740373df096f2ffcbfa80d3cd2a319b4a75a",
    // 'Z', 3 entries, 5 content bytes, stream digest.
    "5a",
    "0300000000000000",
    "0500000000000000",
    "0c5475f354405cb745916655815704fc5d992ac1aef5a13fcd053d2047777767",
];

#[test]
fn the_version_1_layout_is_fixed() {
    let golden: Vec<u8> = GOLDEN
        .concat()
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let entries = [
        Entry {
            kind: Kind::Directory,
            mode: 0o755,
            mtime_sec: 1_600_000_000,
            mtime_nsec: 0,
            size: 0,
            path: b"d".to_vec(),
            target: Vec::new(),
        },
        Entry {
            kind: Kind::File,
            mode: 0o640,
            mtime_sec: 1_600_000_001,
            mtime_nsec: 5,
            size: 5,
            path: b"d/f".to_vec(),
            target: Vec::new(),
        },
        Entry {
            kind: Kind::Symlink,
            mode: 0o777,
            mtime_sec: 1_600_000_002,
            mtime_nsec: 0,
            size: 0,
            path: b"l".to_vec(),
            target: b"d/f".to_vec(),
        },
    ];
    let mut writer = PackWriter::new(Vec::new(), Compression::None).unwrap();
    let mut buffer = vec![0; 64];
    for entry in &entries {
        let mut content: &[u8] = if entry.kind == Kind::File {
            b"hello"
        } else {
            b""
        };
        let content = (entry.kind == Kind::File).then_some(&mut content as &mut dyn std::io::Read);
        writer.add(entry, content, &mut buffer).unwrap();
    }
    let (written, totals) = writer.finish().unwrap();
    assert_eq!(
        totals,
        Totals {
            entries: 3,
            content_bytes: 5
        }
    );
    assert!(written == golden, "the writer's layout changed");

    assert_eq!(list(&golden).unwrap(), b"d/\nd/f\nl\n");
    let dir = crate::test_support::tempdir().unwrap();
    let out = dir.path().join("out");
    extract_bytes(&golden, &out).unwrap();
    let umask = crate::fsops::process_umask();
    assert_eq!(mode_of(&out.join("d")) & 0o777, 0o755 & !umask);
    assert_eq!(mode_of(&out.join("d/f")) & 0o777, 0o640 & !umask);
    assert_eq!(fs::read(out.join("d/f")).unwrap(), b"hello");
    let metadata = fs::metadata(out.join("d/f")).unwrap();
    assert_eq!(
        (metadata.mtime(), metadata.mtime_nsec()),
        (1_600_000_001, 5)
    );
    assert_eq!(fs::read_link(out.join("l")).unwrap(), Path::new("d/f"));
}

#[test]
fn placed_entries_catch_another_name_for_the_same_file() {
    let mut placed = extract::Placed::default();
    placed.insert((1, 10), b"Foo");
    placed.check((1, 11), b"d/foo").unwrap();
    placed.check((2, 10), b"d/foo").unwrap();
    let message = format!("{:#}", placed.check((1, 10), b"d/foo").unwrap_err());
    assert!(message.contains("same name as d/Foo"), "{message}");
    let message = format!("{:#}", placed.check((1, 10), b"foo").unwrap_err());
    assert!(message.contains("same name as Foo,"), "{message}");
}

/// Files the destination already had are replaced, as ever, even when
/// they are hard links to each other: only this pack's own entries count
/// as earlier entries.
#[test]
fn existing_hard_links_are_not_mistaken_for_earlier_entries() {
    let dir = crate::test_support::tempdir().unwrap();
    let records = [
        craft::record(&file("a", 1), b"a"),
        craft::record(&file("b", 1), b"b"),
    ];
    let totals = Totals {
        entries: 2,
        content_bytes: 2,
    };
    let bytes = craft::pack(Compression::None, &records, totals, b"");
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    fs::write(out.join("a"), b"old").unwrap();
    fs::hard_link(out.join("a"), out.join("b")).unwrap();
    extract_bytes(&bytes, &out).unwrap();
    assert_eq!(fs::read(out.join("a")).unwrap(), b"a");
    assert_eq!(fs::read(out.join("b")).unwrap(), b"b");
}

/// On a filesystem that ignores case, as macOS's usually does, names that
/// differ only in case would replace or merge with an earlier entry.
#[test]
fn names_a_case_insensitive_filesystem_treats_as_one_are_refused() {
    let dir = crate::test_support::tempdir().unwrap();
    fs::write(dir.path().join("Probe"), b"").unwrap();
    let insensitive = dir.path().join("probe").exists();
    fs::remove_file(dir.path().join("Probe")).unwrap();
    if !insensitive {
        eprintln!("skipped: this filesystem tells case apart");
        return;
    }
    let directory = |path| entry(Kind::Directory, path);
    for (entries, earlier) in [
        (vec![file("Foo", 1), file("foo", 1)], "Foo"),
        (
            vec![
                directory("Foo"),
                file("Foo/a", 1),
                directory("foo"),
                file("foo/b", 1),
            ],
            "Foo",
        ),
        (vec![directory("D"), file("d", 1)], "D"),
        (vec![file("A", 1), link("a", "A")], "A"),
        (vec![directory("x"), file("x/A", 1), file("x/a", 1)], "x/A"),
    ] {
        let records: Vec<_> = entries
            .iter()
            .map(|entry| craft::record(entry, &vec![b'x'; entry.size as usize]))
            .collect();
        let totals = Totals {
            entries: entries.len() as u64,
            content_bytes: entries.iter().map(|entry| entry.size).sum(),
        };
        let bytes = craft::pack(Compression::None, &records, totals, b"");
        let out = dir.path().join("out");
        let message = error_text(extract_bytes(&bytes, &out));
        assert!(
            message.contains(&format!("same name as {earlier},")),
            "{entries:?}: {message}"
        );
        let names = walk(&out);
        assert!(
            names
                .iter()
                .all(|name| !crate::fsops::is_partial_name(name.file_name().unwrap())),
            "a temporary file was left: {names:?}"
        );
        fs::remove_dir_all(&out).unwrap();
    }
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
    let first = names.next(b"file.txt", 255);
    let second = names.next(b"file.txt", 255);
    assert_ne!(first, second);
    assert!(first.starts_with(b".file.txt.syq-tmp."));
    let long = names.next(&[b'n'; 255], 255);
    assert_eq!(long.len(), 255);
    // A long UTF-8 name is shortened between characters: 125 two-byte
    // characters, then a final one cut at every possible length.
    let utf8 = "é".repeat(125);
    assert_eq!(utf8.len(), 250);
    let mut shortened = Vec::new();
    for limit in [255, 254, 143, 60, 27] {
        let name = names.next(utf8.as_bytes(), limit);
        assert!(name.len() <= limit, "{limit}: {}", name.len());
        assert!(std::str::from_utf8(&name).is_ok(), "{limit}: {name:?}");
        shortened.push(name);
    }
    for name in [first, second, long].into_iter().chain(shortened) {
        assert!(crate::fsops::is_partial_name(OsStr::from_bytes(&name)));
    }
}

/// A long multi-byte UTF-8 name round-trips, and its temporary name stays
/// valid UTF-8 within the name limit.
#[test]
fn long_utf8_names_extract() {
    let dir = crate::test_support::tempdir().unwrap();
    let source = dir.path().join("source");
    fs::create_dir(&source).unwrap();
    // 84 three-byte characters: 252 bytes.
    let name = "€".repeat(84);
    fs::write(source.join(&name), b"euro").unwrap();
    let bytes = pack(&[], std::slice::from_ref(&source), Compression::Zstd);
    let out = dir.path().join("out");
    extract_bytes(&bytes, &out).unwrap();
    assert_eq!(fs::read(out.join(&name)).unwrap(), b"euro");
    assert_eq!(walk(&out), [PathBuf::from(&name)]);
}
