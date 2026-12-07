//! Tests of the planner, the baseline file and the tree operations.

use super::plan::{
    decide, path_order, reconcile, resolve, Action, ConflictKind, Kind, Obs, Policy, Row, Side,
};
use super::state::{self, Base, Baseline, PathKey, Seen, Stamp};
use super::tree::{self, Scanned, Touched, Tree};
use super::{conflict_name, parse_limit, utc_time, Limit, Options, INTERRUPT_KEEP_BOTH};
use std::cmp::Ordering;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const F: Obs = Obs::Changed(Kind::File);
const D: Obs = Obs::Changed(Kind::Dir);
const S: Obs = Obs::Changed(Kind::Symlink);
const U: Obs = Obs::Unchanged;
const A: Obs = Obs::Absent;
const TO_LEFT: Action = Action::Copy { to: Side::Left };
const TO_RIGHT: Action = Action::Copy { to: Side::Right };
const DELETE_LEFT: Action = Action::Delete { on: Side::Left };
const DELETE_RIGHT: Action = Action::Delete { on: Side::Right };

/// Baseline kind, left and right observations, whether two changed sides
/// hold the same contents, and the expected decision.
type Case = (Option<Kind>, Obs, Obs, bool, (Action, Option<ConflictKind>));

/// The three-way table: one row per (baseline, left, right) observation,
/// with whether two changed sides hold the same contents.
#[test]
fn every_three_way_case_has_the_expected_action() {
    use ConflictKind::{BothChanged, BothCreated, ChangedDeleted, Directory};
    let file = Some(Kind::File);
    let dir = Some(Kind::Dir);
    let link = Some(Kind::Symlink);
    let conflict = |kind| (Action::Unresolved, Some(kind));
    let plain = |action| (action, None);
    let deleted = |side| ChangedDeleted { deleted: side };
    #[rustfmt::skip]
    let cases: &[Case] = &[
        // Unchanged on both sides.
        (file, U, U, false, plain(Action::Keep)),
        (dir, U, U, false, plain(Action::Keep)),
        (link, U, U, false, plain(Action::Keep)),
        // Changed on one side only: copied to the other.
        (file, F, U, false, plain(TO_RIGHT)),
        (file, U, F, false, plain(TO_LEFT)),
        (link, S, U, false, plain(TO_RIGHT)),
        (link, U, S, false, plain(TO_LEFT)),
        // Type changes on one side are changes too.
        (file, D, U, false, plain(TO_RIGHT)),
        (file, U, S, false, plain(TO_LEFT)),
        (dir, F, U, false, plain(TO_RIGHT)),
        (dir, U, S, false, plain(TO_LEFT)),
        (link, U, D, false, plain(TO_LEFT)),
        // Deleted on one side, unchanged on the other: deleted there.
        (file, A, U, false, plain(DELETE_RIGHT)),
        (file, U, A, false, plain(DELETE_LEFT)),
        (dir, A, U, false, plain(DELETE_RIGHT)),
        (link, U, A, false, plain(DELETE_LEFT)),
        // Deleted on both sides: forgotten.
        (file, A, A, false, plain(Action::Drop)),
        (dir, A, A, false, plain(Action::Drop)),
        // Changed on both sides, identically: converged.
        (file, F, F, true, plain(Action::Converge)),
        (link, S, S, true, plain(Action::Converge)),
        (file, D, D, true, plain(Action::Converge)),
        (file, D, D, false, plain(Action::Converge)),
        // Changed on both sides, differently: a conflict.
        (file, F, F, false, conflict(BothChanged)),
        (link, S, S, false, conflict(BothChanged)),
        (file, S, F, false, conflict(BothChanged)),
        (dir, F, S, false, conflict(BothChanged)),
        // ... a directory against anything else.
        (file, D, F, false, conflict(Directory)),
        (link, S, D, false, conflict(Directory)),
        // Changed on one side, deleted on the other: a conflict.
        (file, F, A, false, conflict(deleted(Side::Right))),
        (file, A, F, false, conflict(deleted(Side::Left))),
        (dir, A, F, false, conflict(deleted(Side::Left))),
        (link, S, A, false, conflict(deleted(Side::Right))),
        // No baseline: created on one side, copied to the other.
        (None, F, A, false, plain(TO_RIGHT)),
        (None, A, F, false, plain(TO_LEFT)),
        (None, D, A, false, plain(TO_RIGHT)),
        (None, A, S, false, plain(TO_LEFT)),
        // Created on both sides.
        (None, F, F, true, plain(Action::Converge)),
        (None, D, D, false, plain(Action::Converge)),
        (None, S, S, true, plain(Action::Converge)),
        (None, F, F, false, conflict(BothCreated)),
        (None, S, F, false, conflict(BothCreated)),
        (None, D, F, false, conflict(Directory)),
        (None, S, D, false, conflict(Directory)),
    ];
    for (base, left, right, same, expected) in cases {
        assert_eq!(
            decide(*base, *left, *right, *same, false),
            *expected,
            "{base:?} {left:?} {right:?} same={same}"
        );
    }
    // --no-delete turns each deletion into a skipped one and nothing else.
    assert_eq!(
        decide(file, A, U, false, true),
        (Action::SkipDelete { on: Side::Right }, None)
    );
    assert_eq!(
        decide(dir, U, A, false, true),
        (Action::SkipDelete { on: Side::Left }, None)
    );
    assert_eq!(decide(file, A, A, false, true), (Action::Drop, None));
}

fn observations(base: Option<Kind>) -> Vec<Obs> {
    let mut all = vec![Obs::Absent];
    if base.is_some() {
        all.push(Obs::Unchanged);
    }
    for kind in [Kind::File, Kind::Dir, Kind::Symlink] {
        // A directory that is still a directory is unchanged.
        if base != Some(Kind::Dir) || kind != Kind::Dir {
            all.push(Obs::Changed(kind));
        }
    }
    all
}

/// Across every combination, whatever the conflict policy: a changed side
/// is never deleted or overwritten unless the other side holds the same
/// contents or the user chose that side to lose, a deletion is carried only
/// from an unchanged side, and a conflict is reported exactly when both
/// sides changed differently.
#[test]
fn no_combination_loses_a_change_silently() {
    let policies = [
        Policy::Error,
        Policy::KeepBoth,
        Policy::Left,
        Policy::Right,
        Policy::Newer,
    ];
    let mut checked = 0;
    for base in [None, Some(Kind::File), Some(Kind::Dir), Some(Kind::Symlink)] {
        for left in observations(base) {
            for right in observations(base) {
                if base.is_none() && left == Obs::Absent && right == Obs::Absent {
                    continue;
                }
                for same in [false, true] {
                    for no_delete in [false, true] {
                        let (raw, conflict) = decide(base, left, right, same, no_delete);
                        let changed = |obs: Obs| matches!(obs, Obs::Changed(_));
                        let converge = left == right && (left == D || same);
                        let one_deleted = base.is_some()
                            && ((changed(left) && right == A) || (changed(right) && left == A));
                        let differ = (changed(left) && changed(right) && !converge) || one_deleted;
                        assert_eq!(
                            conflict.is_some(),
                            differ,
                            "{base:?} {left:?} {right:?} same={same}"
                        );
                        for policy in policies {
                            for newer in [Ordering::Less, Ordering::Equal, Ordering::Greater] {
                                let action = match conflict {
                                    Some(kind) => resolve(kind, policy, Some(newer)),
                                    None => raw,
                                };
                                checked += 1;
                                let case = format!(
                                    "{base:?} {left:?} {right:?} same={same} \
                                     no_delete={no_delete} {policy:?} {newer:?} -> {action:?}"
                                );
                                if no_delete {
                                    assert!(!matches!(action, Action::Delete { .. }), "{case}");
                                }
                                if let Action::Delete { on } = action {
                                    let deleted_side = match on {
                                        Side::Left => left,
                                        Side::Right => right,
                                    };
                                    assert_eq!(deleted_side, Obs::Unchanged, "{case}");
                                }
                                if let Action::Copy { to } = action {
                                    let (overwritten, kept) = match to {
                                        Side::Left => (left, right),
                                        Side::Right => (right, left),
                                    };
                                    assert!(changed(kept), "{case}");
                                    // Overwriting a change needs a conflict
                                    // the user resolved for the other side.
                                    if changed(overwritten) {
                                        assert!(conflict.is_some(), "{case}");
                                        assert_ne!(policy, Policy::Error, "{case}");
                                        assert_ne!(policy, Policy::KeepBoth, "{case}");
                                    }
                                }
                                if conflict.is_some() && policy == Policy::Error {
                                    assert_eq!(action, Action::Unresolved, "{case}");
                                }
                                if conflict == Some(ConflictKind::Directory) {
                                    assert_eq!(action, Action::Unresolved, "{case}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(checked > 2000, "{checked}");
}

#[test]
fn policies_settle_conflicts() {
    use ConflictKind::{BothChanged, BothCreated, ChangedDeleted, Directory};
    let newer_left = Some(Ordering::Greater);
    let newer_right = Some(Ordering::Less);
    let tie = Some(Ordering::Equal);
    for kind in [BothChanged, BothCreated] {
        assert_eq!(resolve(kind, Policy::Error, newer_left), Action::Unresolved);
        assert_eq!(resolve(kind, Policy::Left, newer_right), TO_RIGHT);
        assert_eq!(resolve(kind, Policy::Right, newer_left), TO_LEFT);
        assert_eq!(resolve(kind, Policy::Newer, newer_left), TO_RIGHT);
        assert_eq!(resolve(kind, Policy::Newer, newer_right), TO_LEFT);
        assert_eq!(resolve(kind, Policy::Newer, tie), Action::Unresolved);
        assert_eq!(
            resolve(kind, Policy::KeepBoth, newer_right),
            Action::KeepBoth { loser: Side::Left }
        );
        assert_eq!(
            resolve(kind, Policy::KeepBoth, tie),
            Action::KeepBoth { loser: Side::Right }
        );
    }
    // A change is restored over a deletion, even when the deleting side
    // would otherwise win.
    let deleted_left = ChangedDeleted {
        deleted: Side::Left,
    };
    for policy in [Policy::KeepBoth, Policy::Left, Policy::Right, Policy::Newer] {
        assert_eq!(resolve(deleted_left, policy, newer_left), TO_LEFT);
        assert_eq!(resolve(Directory, policy, newer_left), Action::Unresolved);
    }
    assert_eq!(
        resolve(deleted_left, Policy::Error, newer_left),
        Action::Unresolved
    );
}

fn row(path: &str, left: Option<Kind>, right: Option<Kind>, action: Action) -> Row {
    Row {
        path: path.as_bytes().to_vec(),
        left,
        right,
        action,
        conflict: None,
    }
}

fn sorted(mut rows: Vec<Row>) -> Vec<Row> {
    rows.sort_by(|a, b| path_order(&a.path, &b.path));
    rows
}

fn actions(rows: &[Row]) -> Vec<(String, Action)> {
    rows.iter()
        .map(|row| (String::from_utf8_lossy(&row.path).into_owned(), row.action))
        .collect()
}

#[test]
fn paths_sort_with_each_directory_before_its_contents() {
    let mut paths = vec!["a.txt", "a/b", "a", "a/b/c", "a-b", "b"];
    paths.sort_by(|a, b| path_order(a.as_bytes(), b.as_bytes()));
    assert_eq!(paths, ["a", "a/b", "a/b/c", "a-b", "a.txt", "b"]);
}

#[test]
fn a_deleted_directory_is_recreated_for_new_contents_from_the_other_side() {
    let dir = Some(Kind::Dir);
    let file = Some(Kind::File);
    let mut rows = sorted(vec![
        row("d", None, dir, DELETE_RIGHT),
        row("d/old", None, file, DELETE_RIGHT),
        row("d/sub", None, dir, DELETE_RIGHT),
        row("d/sub/new", None, file, TO_LEFT),
    ]);
    reconcile(&mut rows);
    assert_eq!(
        actions(&rows),
        [
            ("d".into(), TO_LEFT),
            ("d/old".into(), DELETE_RIGHT),
            ("d/sub".into(), TO_LEFT),
            ("d/sub/new".into(), TO_LEFT),
        ]
    );
}

#[test]
fn a_deleted_directory_stays_while_a_conflict_inside_it_stays() {
    let dir = Some(Kind::Dir);
    let file = Some(Kind::File);
    let mut rows = sorted(vec![
        row("d", None, dir, DELETE_RIGHT),
        row("d/changed", None, file, Action::Unresolved),
        row("d/old", None, file, DELETE_RIGHT),
    ]);
    reconcile(&mut rows);
    assert_eq!(rows[0].action, Action::Pending);
    assert_eq!(rows[1].action, Action::Unresolved);
    assert_eq!(rows[2].action, DELETE_RIGHT);
}

#[test]
fn a_directory_replaced_while_its_contents_changed_is_a_conflict() {
    let dir = Some(Kind::Dir);
    let file = Some(Kind::File);
    // Replaced by a file on the left; everything inside was unchanged on
    // the right, so the replacement goes ahead.
    let mut rows = sorted(vec![
        row("d", file, dir, TO_RIGHT),
        row("d/old", None, file, DELETE_RIGHT),
    ]);
    reconcile(&mut rows);
    assert_eq!(rows[0].action, TO_RIGHT);
    assert_eq!(rows[1].action, DELETE_RIGHT);
    // Something new on the right inside it: the user decides.
    let mut rows = sorted(vec![
        row("d", file, dir, TO_RIGHT),
        row("d/new", None, file, TO_LEFT),
        row("d/old", None, file, DELETE_RIGHT),
    ]);
    reconcile(&mut rows);
    assert_eq!(rows[0].action, Action::Unresolved);
    assert_eq!(rows[0].conflict, Some(ConflictKind::Directory));
    assert_eq!(rows[1].action, Action::Covered);
    assert_eq!(rows[2].action, Action::Covered);
}

#[test]
fn a_directory_conflict_freezes_everything_inside_it() {
    let dir = Some(Kind::Dir);
    let file = Some(Kind::File);
    let mut rows = sorted(vec![
        row("d", dir, file, Action::Unresolved),
        row("d/a", file, None, TO_RIGHT),
        row("d/b", dir, None, TO_RIGHT),
        row("d/b/c", file, None, TO_RIGHT),
        row("e", file, None, TO_RIGHT),
    ]);
    reconcile(&mut rows);
    assert_eq!(
        actions(&rows),
        [
            ("d".into(), Action::Unresolved),
            ("d/a".into(), Action::Covered),
            ("d/b".into(), Action::Covered),
            ("d/b/c".into(), Action::Covered),
            ("e".into(), TO_RIGHT),
        ]
    );
}

#[test]
fn a_path_left_alone_freezes_everything_inside_it() {
    let dir = Some(Kind::Dir);
    let file = Some(Kind::File);
    let special = Some(Kind::Special);
    // `d` became a FIFO on the left: what the baseline had inside it must
    // not look deleted there and be deleted on the right.
    let mut rows = sorted(vec![
        row("d", special, dir, Action::Skip),
        row("d/file", None, file, DELETE_RIGHT),
        row("d/sub", None, dir, DELETE_RIGHT),
        row("d/sub/new", None, file, TO_LEFT),
        row("e", file, None, TO_RIGHT),
    ]);
    reconcile(&mut rows);
    assert_eq!(
        actions(&rows),
        [
            ("d".into(), Action::Skip),
            ("d/file".into(), Action::Covered),
            ("d/sub".into(), Action::Covered),
            ("d/sub/new".into(), Action::Covered),
            ("e".into(), TO_RIGHT),
        ]
    );
}

#[test]
fn a_kept_deletion_still_gets_a_directory_for_new_contents() {
    let dir = Some(Kind::Dir);
    let file = Some(Kind::File);
    let mut rows = sorted(vec![
        row("d", None, dir, Action::SkipDelete { on: Side::Right }),
        row("d/new", None, file, TO_LEFT),
        row("e", None, dir, Action::SkipDelete { on: Side::Right }),
        row("e/old", None, file, Action::SkipDelete { on: Side::Right }),
    ]);
    reconcile(&mut rows);
    assert_eq!(rows[0].action, TO_LEFT);
    assert_eq!(rows[2].action, Action::SkipDelete { on: Side::Right });
}

fn stamp(n: u64) -> Stamp {
    Stamp {
        size: n,
        mtime: 1_700_000_000 + n as i64,
        mtime_nsec: 999_999_999,
        ctime: -5,
        ctime_nsec: 0,
        ino: n * 7,
    }
}

#[test]
fn the_baseline_survives_a_round_trip_with_raw_names() {
    let mut baseline = Baseline::new();
    baseline.insert(PathKey(b"dir".to_vec()), Base::Dir);
    baseline.insert(
        PathKey(b"dir/caf\xe9".to_vec()),
        Base::File {
            hash: [7; 32],
            left: Seen {
                stamp: stamp(1),
                racy: true,
            },
            right: Seen {
                stamp: stamp(2),
                racy: false,
            },
        },
    );
    baseline.insert(
        PathKey(b"link".to_vec()),
        Base::Symlink {
            target: b"../\xff\xfe".to_vec(),
        },
    );
    let left = Path::new(std::ffi::OsStr::from_bytes(b"/left\x80"));
    let loaded = state::round_trip(left, Path::new("/right"), &baseline).unwrap();
    assert_eq!(loaded.left, b"/left\x80");
    assert_eq!(loaded.right, b"/right");
    assert_eq!(loaded.entries, baseline);
}

#[test]
fn times_past_2262_survive_the_baseline() {
    let mut late = stamp(3);
    // 2300-01-01, beyond what nanoseconds in an i64 can hold.
    late.mtime = 10_413_792_000;
    late.ctime = i64::MAX;
    let mut baseline = Baseline::new();
    baseline.insert(
        PathKey(b"f".to_vec()),
        Base::File {
            hash: [1; 32],
            left: Seen {
                stamp: late,
                racy: false,
            },
            right: Seen {
                stamp: late,
                racy: false,
            },
        },
    );
    let loaded = state::round_trip(Path::new("/l"), Path::new("/r"), &baseline).unwrap();
    assert_eq!(loaded.entries, baseline);
}

#[test]
fn a_damaged_or_newer_baseline_is_refused() {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("baseline.json");
    let record = |version: u32, entries: &str| {
        format!(
            r#"{{"format":"syq.bisync.baseline","version":{version},
            "left":{{"encoding":"utf-8","value":"/l"}},
            "right":{{"encoding":"utf-8","value":"/r"}},"entries":[{entries}]}}"#
        )
    };
    let dir_entry =
        |path: &str| format!(r#"{{"path":{{"encoding":"utf-8","value":"{path}"}},"kind":"dir"}}"#);
    let write = |text: &str| {
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
    };
    write(&record(1, &dir_entry("ok/fine")));
    assert_eq!(state::load(&path).unwrap().unwrap().entries.len(), 1);
    for bad in [
        record(0, ""),
        record(1, &dir_entry("../escape")),
        record(1, &dir_entry("/absolute")),
        record(1, &dir_entry("a//b")),
        record(1, &format!("{},{}", dir_entry("a"), dir_entry("a"))),
        record(
            1,
            r#"{"path":{"encoding":"utf-8","value":"f"},"kind":"file"}"#,
        ),
        "{}".into(),
        // Truncated.
        record(1, &dir_entry("ok/fine"))[..60].to_string(),
    ] {
        write(&bad);
        let error = state::load(&path).err().unwrap_or_else(|| panic!("{bad}"));
        let error = format!("{error:#}");
        assert!(error.contains("damaged"), "{error}");
        assert!(error.contains("--resync"), "{error}");
        // A resync replaces it without reading it.
        state::check_replaceable(&path).unwrap();
    }
    // A newer version is reported as such, even when its entries differ.
    write(&record(2, r#"{"new":"shape"}"#));
    let error = format!("{:#}", state::load(&path).err().unwrap());
    assert!(error.contains("newer syq"), "{error}");
    assert!(!error.contains("damaged"), "{error}");
    assert!(error.contains("--resync"), "{error}");
    state::check_replaceable(&path).unwrap();
    // Others must not be able to write a baseline this run trusts, or
    // replaces.
    write(&record(1, ""));
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
    assert!(state::load(&path).is_err());
    assert!(state::check_replaceable(&path).is_err());
    std::fs::remove_file(&path).unwrap();
    state::check_replaceable(&path).unwrap();
}

#[test]
fn a_baseline_rejects_out_of_range_nanosecond_parts_on_either_side() {
    let root = crate::test_support::tempdir().unwrap();
    let path = root.path().join("baseline.json");
    let seen = Seen {
        stamp: stamp(1),
        racy: false,
    };
    let baseline = Baseline::from([(
        PathKey(b"f".to_vec()),
        Base::File {
            hash: [1; 32],
            left: seen,
            right: seen,
        },
    )]);
    state::save(&path, Path::new("/l"), Path::new("/r"), &baseline).unwrap();
    let original: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for (side, field, nanos) in [
        ("left", "mtime_nsec", 1_000_000_000u32),
        ("right", "ctime_nsec", u32::MAX),
    ] {
        let mut damaged = original.clone();
        damaged["entries"][0][side][field] = nanos.into();
        std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
        let error = format!("{:#}", state::load(&path).err().unwrap());
        assert!(
            error.contains("damaged") && error.contains("--resync") && error.contains("nanosecond"),
            "{error}"
        );
    }
}

#[test]
fn the_default_baseline_depends_on_both_directories_in_order() {
    let a = state::default_path(Path::new("/a"), Path::new("/b"));
    let b = state::default_path(Path::new("/b"), Path::new("/a"));
    if let (Ok(a), Ok(b)) = (a, b) {
        assert_ne!(a, b);
        assert!(a.ends_with(a.file_name().unwrap()));
        assert!(a.parent().unwrap().ends_with("syq/bisync"));
        let name = a.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), "0123456789abcdef0123456789abcdef.json".len());
    }
}

#[test]
fn conflict_names_avoid_taken_names_and_stay_within_name_limits() {
    let none = |_: &[u8]| false;
    assert_eq!(
        conflict_name(b"dir/notes.txt", "20261207T101500Z", Side::Right, &none),
        b"dir/notes.txt.syq-conflict-20261207T101500Z-right"
    );
    let taken = |name: &[u8]| name == b"a.syq-conflict-T-left";
    assert_eq!(
        conflict_name(b"a", "T", Side::Left, &taken),
        b"a.syq-conflict-T-left-2"
    );
    let long = "é".repeat(127);
    let name = conflict_name(long.as_bytes(), "20261207T101500Z", Side::Left, &none);
    assert!(name.len() <= 255);
    let text = std::str::from_utf8(&name).expect("still UTF-8");
    assert!(text.ends_with(".syq-conflict-20261207T101500Z-left"));
    // Staging names are shortened the same way, and stay staging names.
    for leaf in [long.clone(), "x".repeat(255), format!("a{long}")] {
        let name = tree::temporary_name(leaf.as_bytes()).unwrap();
        let name = name.to_bytes();
        assert!(name.len() <= 255, "{}", name.len());
        std::str::from_utf8(name).expect("still UTF-8");
        assert!(crate::fsops::is_resumable_partial_name(
            std::ffi::OsStr::from_bytes(name)
        ));
    }
    assert_eq!(tree::truncated("aé".as_bytes(), 2), b"a");
    assert_eq!(tree::truncated(b"abc", 5), b"abc");
}

#[test]
fn utc_times_are_formatted_from_the_epoch() {
    assert_eq!(utc_time(0), "19700101T000000Z");
    assert_eq!(utc_time(951_782_400_000_000_000), "20000229T000000Z");
    assert_eq!(utc_time(1_000_000_000_000_000_000), "20010909T014640Z");
    assert_eq!(utc_time(-1_000_000_000), "19691231T235959Z");
}

#[test]
fn max_delete_takes_a_count_or_a_percentage() {
    assert_eq!(parse_limit("50%"), Ok(Limit::Percent(50)));
    assert_eq!(parse_limit("0"), Ok(Limit::Count(0)));
    assert_eq!(parse_limit("120"), Ok(Limit::Count(120)));
    assert!(parse_limit("101%").is_err());
    assert!(parse_limit("-1").is_err());
    assert!(parse_limit("many").is_err());
}

fn listing(tree: &Tree) -> tree::Listing {
    let mut entries = tree::Listing::new();
    tree.walk_tree(Some(&mut entries), |_, _| Ok(())).unwrap();
    entries
}

fn listing_names(tree: &Tree) -> Vec<(Vec<u8>, Scanned)> {
    listing(tree)
        .into_iter()
        .map(|(key, scanned)| (key.0, scanned))
        .collect()
}

#[test]
fn a_scan_keeps_raw_names_and_symlinks_and_skips_staging_files() {
    let root = crate::test_support::tempdir().unwrap();
    let outside = crate::test_support::tempdir().unwrap();
    std::fs::write(outside.path().join("secret"), b"x").unwrap();
    let base = root.path();
    std::fs::create_dir(base.join("dir")).unwrap();
    std::fs::write(base.join("dir/file"), b"data").unwrap();
    std::os::unix::fs::symlink(outside.path(), base.join("link")).unwrap();
    std::fs::write(base.join(".file.syq-tmp.abcdefghijklmnop"), b"partial").unwrap();
    let raw = std::ffi::OsStr::from_bytes(b"caf\xe9");
    let raw_supported = std::fs::write(base.join(raw), b"").is_ok();
    let tree = Tree::open(base).unwrap();
    let listed = listing_names(&tree);
    let mut names: Vec<Vec<u8>> = listed.iter().map(|(name, _)| name.clone()).collect();
    let mut expected = vec![b"dir".to_vec(), b"dir/file".to_vec(), b"link".to_vec()];
    if raw_supported {
        expected.push(b"caf\xe9".to_vec());
    }
    names.sort();
    expected.sort();
    assert_eq!(names, expected);
    let link = listed.iter().find(|(name, _)| name == b"link").unwrap();
    assert!(
        matches!(&link.1, Scanned::Symlink { target, .. } if target == outside.path().as_os_str().as_bytes())
    );
}

fn scanned(tree: &Tree, path: &str) -> Option<Scanned> {
    listing(tree)
        .get(&PathKey(path.as_bytes().to_vec()))
        .cloned()
}

#[test]
fn a_copy_preserves_contents_and_time_and_never_replaces_a_late_change() {
    let left_root = crate::test_support::tempdir().unwrap();
    let right_root = crate::test_support::tempdir().unwrap();
    std::fs::write(left_root.path().join("f"), b"left version").unwrap();
    std::fs::write(right_root.path().join("f"), b"right").unwrap();
    let left = Tree::open(left_root.path()).unwrap();
    let right = Tree::open(right_root.path()).unwrap();
    let from = scanned(&left, "f").unwrap();
    let existing = scanned(&right, "f").unwrap();
    // The right file changes after the scan: the copy must not replace it.
    std::fs::write(right_root.path().join("f"), b"edited meanwhile").unwrap();
    let mut touched = Touched::default();
    let error = tree::copy_file(
        &left,
        b"f",
        &right,
        b"f",
        &from,
        Some(&existing),
        &mut touched,
    )
    .err()
    .unwrap();
    assert!(error.contains("changed"), "{error}");
    assert_eq!(
        std::fs::read(right_root.path().join("f")).unwrap(),
        b"edited meanwhile"
    );
    // Nothing staged is left behind.
    assert_eq!(std::fs::read_dir(right_root.path()).unwrap().count(), 1);
    // With the current state it goes ahead.
    let existing = scanned(&right, "f").unwrap();
    let copied = tree::copy_file(
        &left,
        b"f",
        &right,
        b"f",
        &from,
        Some(&existing),
        &mut touched,
    )
    .unwrap();
    touched.sync().unwrap();
    assert_eq!(
        std::fs::read(right_root.path().join("f")).unwrap(),
        b"left version"
    );
    assert_eq!(copied.hash, *blake3::hash(b"left version").as_bytes());
    let left_meta = std::fs::metadata(left_root.path().join("f")).unwrap();
    let right_meta = std::fs::metadata(right_root.path().join("f")).unwrap();
    assert_eq!(
        (left_meta.mtime(), left_meta.mtime_nsec()),
        (right_meta.mtime(), right_meta.mtime_nsec())
    );
    assert_eq!(copied.destination.stamp.ino, right_meta.ino());
    // A file changed after the scan is not removed either.
    let scanned_left = scanned(&left, "f").unwrap();
    std::fs::write(left_root.path().join("f"), b"changed again").unwrap();
    assert!(left.remove(b"f", &scanned_left, &mut touched).is_err());
    assert!(left_root.path().join("f").exists());
}

#[test]
fn a_symlink_planted_inside_a_tree_is_never_followed() {
    let left_root = crate::test_support::tempdir().unwrap();
    let right_root = crate::test_support::tempdir().unwrap();
    let outside = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(left_root.path().join("d")).unwrap();
    std::fs::write(left_root.path().join("d/f"), b"data").unwrap();
    std::fs::create_dir(right_root.path().join("d")).unwrap();
    let left = Tree::open(left_root.path()).unwrap();
    let right = Tree::open(right_root.path()).unwrap();
    let from = scanned(&left, "d/f").unwrap();
    // After the scan, the right directory becomes a symlink out of the tree.
    std::fs::remove_dir(right_root.path().join("d")).unwrap();
    std::os::unix::fs::symlink(outside.path(), right_root.path().join("d")).unwrap();
    let mut touched = Touched::default();
    assert!(tree::copy_file(&left, b"d/f", &right, b"d/f", &from, None, &mut touched).is_err());
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[test]
fn a_copy_goes_where_the_directory_is_now_not_where_it_was_looked_up() {
    let left_root = crate::test_support::tempdir().unwrap();
    let right_root = crate::test_support::tempdir().unwrap();
    std::fs::create_dir(left_root.path().join("d")).unwrap();
    std::fs::write(left_root.path().join("d/f"), b"new").unwrap();
    std::fs::create_dir(right_root.path().join("d")).unwrap();
    std::fs::write(right_root.path().join("d/old"), b"old").unwrap();
    let left = Tree::open(left_root.path()).unwrap();
    let right = Tree::open(right_root.path()).unwrap();
    let from = scanned(&left, "d/f").unwrap();
    // Reading through the right `d` remembers it...
    let old = scanned(&right, "d/old").unwrap();
    let Scanned::File { stamp, .. } = old else {
        panic!("{old:?}")
    };
    right.hash(b"d/old", &stamp).unwrap();
    // ...and then it moves away and another `d` takes its place.
    std::fs::rename(right_root.path().join("d"), right_root.path().join("moved")).unwrap();
    std::fs::create_dir(right_root.path().join("d")).unwrap();
    let mut touched = Touched::default();
    tree::copy_file(&left, b"d/f", &right, b"d/f", &from, None, &mut touched).unwrap();
    touched.sync().unwrap();
    assert_eq!(
        std::fs::read(right_root.path().join("d/f")).unwrap(),
        b"new"
    );
    assert!(!right_root.path().join("moved/f").exists());
}

#[test]
fn removing_every_name_of_a_file_is_not_taken_for_a_change() {
    let root = crate::test_support::tempdir().unwrap();
    std::fs::write(root.path().join("a"), b"shared").unwrap();
    std::fs::hard_link(root.path().join("a"), root.path().join("b")).unwrap();
    let tree = Tree::open(root.path()).unwrap();
    let a = scanned(&tree, "a").unwrap();
    let b = scanned(&tree, "b").unwrap();
    let mut touched = Touched::default();
    tree.remove(b"a", &a, &mut touched).unwrap();
    // Removing `a` changed the shared file's change time.
    tree.remove(b"b", &b, &mut touched).unwrap();
    touched.sync().unwrap();
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn a_timestamp_preserving_edit_after_a_hardlink_unlink_is_kept() {
    let root = crate::test_support::tempdir().unwrap();
    let (a, b) = (root.path().join("a"), root.path().join("b"));
    std::fs::write(&a, b"before").unwrap();
    std::fs::hard_link(&a, &b).unwrap();
    let original_mtime = std::fs::metadata(&b).unwrap().modified().unwrap();
    let tree = Tree::open(root.path()).unwrap();
    let list = listing(&tree);
    let mut touched = Touched::default();
    tree.remove(b"a", &list[&PathKey(b"a".to_vec())], &mut touched)
        .unwrap();
    let after_unlink = std::fs::metadata(&b).unwrap();
    let file = std::fs::File::options().write(true).open(&b).unwrap();
    std::fs::write(&b, b"edited").unwrap();
    file.set_modified(original_mtime).unwrap();
    // Filesystems differ in ctime granularity. Wait for a distinguishable
    // change before checking whether bisync detects it.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let edited = file.metadata().unwrap();
        if (edited.ctime(), edited.ctime_nsec())
            != (after_unlink.ctime(), after_unlink.ctime_nsec())
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "ctime did not advance"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
        file.set_modified(original_mtime).unwrap();
    }
    let error = tree
        .remove(b"b", &list[&PathKey(b"b".to_vec())], &mut touched)
        .unwrap_err();
    assert!(error.contains("changed"), "{error}");
    assert_eq!(std::fs::read(&b).unwrap(), b"edited");
}

#[test]
fn failed_second_conflict_copy_preserves_both_originals() {
    let root = crate::test_support::tempdir().unwrap();
    let left = root.path().join("left");
    let right = root.path().join("right");
    std::fs::create_dir(&left).unwrap();
    std::fs::create_dir(&right).unwrap();
    std::fs::write(left.join("f"), b"winning").unwrap();
    std::fs::write(right.join("f"), b"losing").unwrap();
    let trees = super::Trees {
        left: Tree::open(&left).unwrap(),
        right: Tree::open(&right).unwrap(),
    };
    let mut entry = super::Entry {
        path: b"f".to_vec(),
        base: None,
        left: scanned(&trees.left, "f"),
        right: scanned(&trees.right, "f"),
        left_hash: None,
        right_hash: None,
        saved_as: Some(b"conflict".to_vec()),
        result: None,
        saved_result: None,
        outcome: super::Outcome::Planned,
    };
    // The conflict name on the winning side was claimed after planning.
    std::fs::write(left.join("conflict"), b"occupied").unwrap();
    super::keep_both(&trees, &mut entry, Side::Right, &mut Touched::default());
    assert!(
        matches!(entry.outcome, super::Outcome::Failed(ref e) if e.contains("copying conflict to the left"))
    );
    assert!(entry.result.is_none() && entry.saved_result.is_none());
    assert_eq!(std::fs::read(left.join("f")).unwrap(), b"winning");
    assert_eq!(std::fs::read(right.join("f")).unwrap(), b"losing");
    assert_eq!(std::fs::read(right.join("conflict")).unwrap(), b"losing");
    assert_eq!(std::fs::read(left.join("conflict")).unwrap(), b"occupied");
}

#[test]
fn a_scan_refuses_the_other_root_or_an_existing_state_ancestor() {
    let root = crate::test_support::tempdir().unwrap();
    let left = root.path().join("left");
    let inner = left.join("a/b");
    let right = root.path().join("right");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::create_dir(&right).unwrap();
    let trees = super::Trees {
        left: Tree::open(&left).unwrap(),
        right: Tree::open(&right).unwrap(),
    };
    let missing = inner.join("syq/bisync/baseline.json");
    let state = super::existing_state_directory(&missing).unwrap();
    assert_eq!(state.0, inner);
    let error = trees.walk(state, None).unwrap_err().to_string();
    assert!(
        error.contains("a/b is the baseline directory or its ancestor"),
        "{error}"
    );
    let nested = super::Trees {
        left: trees.left,
        right: Tree::open(&inner).unwrap(),
    };
    let outside = root.path().join("baseline.json");
    let error = nested
        .walk(super::existing_state_directory(&outside).unwrap(), None)
        .unwrap_err()
        .to_string();
    assert!(error.contains("a/b reaches a shared directory"), "{error}");
}

#[test]
fn a_deep_scan_reopens_the_directories_it_closed() {
    let root = crate::test_support::tempdir().unwrap();
    let mut deep = root.path().to_path_buf();
    let mut expected = Vec::new();
    let mut path = String::new();
    for level in 0..20 {
        let name = format!("d{level}");
        deep.push(&name);
        path = if path.is_empty() {
            name
        } else {
            format!("{path}/{name}")
        };
        std::fs::create_dir(&deep).unwrap();
        std::fs::write(deep.join("f"), b"x").unwrap();
        expected.push(path.clone().into_bytes());
        expected.push(format!("{path}/f").into_bytes());
        // A file beside each directory, listed after it returns.
        std::fs::write(deep.with_file_name(format!("after{level}")), b"y").unwrap();
        let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
        expected.push(if parent.is_empty() {
            format!("after{level}").into_bytes()
        } else {
            format!("{parent}/after{level}").into_bytes()
        });
    }
    let tree = Tree::open(root.path()).unwrap();
    let mut names: Vec<Vec<u8>> = listing_names(&tree).into_iter().map(|(n, _)| n).collect();
    names.sort();
    expected.sort();
    assert_eq!(names, expected);
}

/// Retrying the interrupted resync preserves both versions. An ordinary
/// sync instead compares the edits with the old baseline.
#[test]
fn retrying_an_interrupted_resync_uses_the_selected_baseline() {
    use std::time::{Duration, SystemTime};
    for (step, resync) in [(1, true), (2, true), (1, false), (2, false)] {
        let root = crate::test_support::tempdir().unwrap();
        let (left, right) = (root.path().join("left"), root.path().join("right"));
        std::fs::create_dir(&left).unwrap();
        std::fs::create_dir(&right).unwrap();
        for side in [&left, &right] {
            std::fs::write(side.join("f"), b"baseline").unwrap();
            std::fs::write(side.join("g"), b"unrelated").unwrap();
        }
        let options = |resync: bool, policy: Policy| Options {
            left: left.clone(),
            right: right.clone(),
            state: Some(root.path().join("baseline.json")),
            resync,
            policy,
            no_delete: false,
            max_delete: Limit::Percent(50),
            force: false,
            hash: false,
            dry_run: false,
            json: false,
            verbose: false,
            quiet: true,
        };
        assert_eq!(super::sync(&options(true, Policy::Error)).unwrap(), 0);
        // The left keeps the baseline's contents with a newer time, so it
        // wins; the right holds an older-dated edit.
        let set = |path: &Path, ago: u64| {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(SystemTime::now() - Duration::from_secs(ago))
                .unwrap();
        };
        set(&left.join("f"), 10);
        std::fs::write(right.join("f"), b"edited").unwrap();
        set(&right.join("f"), 1000);
        let state = std::fs::read(root.path().join("baseline.json")).unwrap();
        INTERRUPT_KEEP_BOTH.with(|stop| stop.set(step));
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            super::sync(&options(true, Policy::KeepBoth))
        }));
        INTERRUPT_KEEP_BOTH.with(|stop| stop.set(0));
        let panic = interrupted.expect_err("the test must interrupt keep-both");
        assert_eq!(
            panic.downcast_ref::<String>().unwrap(),
            &format!("interrupted after keep-both step {step}")
        );
        assert_eq!(
            std::fs::read(root.path().join("baseline.json")).unwrap(),
            state
        );
        // Each side still holds its own original under the original name.
        assert_eq!(std::fs::read(left.join("f")).unwrap(), b"baseline");
        assert_eq!(std::fs::read(right.join("f")).unwrap(), b"edited");
        let policy = if resync {
            Policy::KeepBoth
        } else {
            Policy::Error
        };
        let code = super::sync(&options(resync, policy)).unwrap();
        assert_eq!(code, 0, "step {step}");
        let contents = |side: &Path| {
            let mut all: Vec<(String, Vec<u8>)> = std::fs::read_dir(side)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    (
                        entry.file_name().into_string().unwrap(),
                        std::fs::read(entry.path()).unwrap(),
                    )
                })
                .collect();
            all.sort();
            all
        };
        let left_contents = contents(&left);
        assert_eq!(left_contents, contents(&right), "step {step}");
        let original = if resync {
            b"baseline".as_slice()
        } else {
            // Only the right changed relative to the old baseline.
            b"edited".as_slice()
        };
        let [first, conflicts @ .., last] = left_contents.as_slice() else {
            panic!("missing files after step {step}: {left_contents:?}");
        };
        assert_eq!(first, &("f".into(), original.to_vec()));
        assert_eq!(last, &("g".into(), b"unrelated".to_vec()));
        assert!(
            !conflicts.is_empty(),
            "missing conflict copy after step {step}"
        );
        for (name, bytes) in conflicts {
            assert!(
                name.starts_with("f.syq-conflict-") && name.contains("-right"),
                "{name}"
            );
            assert_eq!(bytes, b"edited");
        }
    }
}
