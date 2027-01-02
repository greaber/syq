use super::*;
use crate::s3::tuning;

/// Admit copies of objects of these `sizes`, without actually sending any requests. They go to
/// the same service, or `between` two.
async fn admit(
    between: bool,
    sizes: impl Iterator<Item = u64>,
    tuning: Option<&str>,
) -> Arc<Engine> {
    let mut args = vec![
        "cp", "--from", "s3://src", "tree", "--to", "s3://dst", "--as", "tree",
    ];
    if let Some(tuning) = tuning {
        args.extend(["--performance-tuning", tuning]);
    }
    let mut engine = super::super::tests::engine(&args);
    if between {
        engine.options.route = Route::Relay {
            source_bucket: "src".into(),
        };
    }
    let engine = Arc::new(engine);
    engine.tuning.observe_control(Duration::from_millis(150));
    let sizes: Vec<_> = sizes.collect();
    let (sender, receiver) = mpsc::channel(sizes.len());
    for size in sizes {
        let job = Download {
            expression_path: String::new(),
            expression_destination_path: String::new(),
            kind: ObjectKind::File,
            key: String::new(),
            path: String::new(),
            size,
            listed: None,
            mapping: None,
            copy_source: None,
            source_object: None,
        };
        sender
            .try_send(Work {
                job,
                listed: Listed::Unknown,
                ticket: None,
            })
            .unwrap();
    }
    drop(sender);
    let started = Arc::new(Started::default());
    started.close();
    engine
        .stream_jobs(receiver, started, None, None)
        .await
        .unwrap();
    engine
}

/// As many copies stay in progress as a fixed number of requests needs, however much they
/// hold, until one takes several requests.
#[tokio::test]
async fn copies_keep_to_a_fixed_number_of_requests() {
    crate::raise_nofile();
    const MIB: u64 = 1 << 20;
    // Few open files may not leave room for more in the first place.
    let roomy = tuning::small_object_capacity(0).unwrap() > fast::PARTS_IN_PROGRESS;
    for (between, in_parts) in [
        (false, fast::PARTS_IN_PROGRESS),
        (true, fast::MULTIPART_OBJECTS),
    ] {
        for (later, drops) in [(vec![MIB; 100], false), (vec![MIB, 8 << 30], true)] {
            let sizes = std::iter::repeat_n(MIB, SAMPLE).chain(later);
            let engine = admit(between, sizes, Some("s3-requests=900")).await;
            let objects = engine.tuning.requests.objects();
            assert_eq!(objects, (drops && roomy).then_some(in_parts), "{between}");
            assert_eq!(engine.tuning.request_limit(), 900, "{between}");
        }
    }
    // No more than usual changes nothing between services.
    let sizes = std::iter::repeat_n(4096, SAMPLE).chain([64 * MIB]);
    let engine = admit(true, sizes, Some("s3-requests=128")).await;
    assert_eq!(engine.tuning.requests.objects(), None);
}

#[tokio::test]
async fn server_copies_fit_a_larger_object_after_the_sample() {
    crate::raise_nofile();
    // The last object in the sample and those that arrive afterwards
    // share one allowance. The sample must count exactly once.
    for (sample, later, fixed, drops) in [
        (4096, &[4096][..], false, false),
        (4096, &[8 << 30], false, true),
        (4096, &[8 << 30], true, false),
        (4096, &[960 << 10], false, false),
        (8 << 20, &[8 << 20], false, false),
        (8 << 20, &[8 << 20, 65 << 10], false, true),
    ] {
        let sizes = std::iter::repeat_n(4096, SAMPLE - 1)
            .chain([sample])
            .chain(later.iter().copied());
        let fixed_to = fixed.then_some("s3-requests=512,s3-objects=512");
        let engine = admit(false, sizes, fixed_to).await;
        let capacity = engine.tuning.request_capacity();
        if fixed {
            assert_eq!(capacity, 512);
        } else if drops {
            assert_eq!(capacity, 256);
        } else if tuning::initial_memory() >= 3 << 30 {
            let room = tuning::small_object_capacity(0).unwrap();
            if room >= 1024 {
                assert!(capacity >= 512);
            }
            assert!(capacity <= 256.max(room / 2));
        }
    }
}

fn paths(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn destinations_that_meet_are_related() {
    for (names, expected) in [
        (&["a", "b"][..], false),
        (&["joined/a", "joined/b"], false),
        (&["a", "a-b", "a.b", "ab"], false),
        (&["a", "a"], true),
        (&["joined/a", "joined/a/child"], true),
        (&["x/y/z", "x"], true),
        (&["", "a"], true),
        (&[""], false),
        (&["a"], false),
    ] {
        assert_eq!(local::related(&paths(names)), expected, "{names:?}");
    }
}

/// Claim `keys`, which are in byte order, as the planner does.
fn claim(keys: &[&str]) -> Result<()> {
    let mut claims = Claims::default();
    for key in keys {
        claims.leave(key);
        let directory = key.ends_with('/');
        claims.claim("dst", key.trim_end_matches('/'), directory)?;
    }
    Ok(())
}

#[test]
fn collisions_are_found_however_many_keys_lie_between() {
    assert!(claim(&["a", "a-b", "a.c", "ab", "b/", "b/c", "b/c-d"]).is_ok());
    // Keys that start with a file's name and sort before its directory.
    let error = claim(&["a", "a!", "a-b", "a-b-c", "a.", "a/b"]).unwrap_err();
    assert_eq!(error.to_string(), "file/directory collision at \"dst/a\"");
    let error = claim(&["a", "a-b", "a-b/c"]).unwrap_err();
    assert_eq!(error.to_string(), "file/directory collision at \"dst/a-b\"");
    let error = claim(&["x/a", "x/a-b", "x/a/b/c"]).unwrap_err();
    assert_eq!(error.to_string(), "file/directory collision at \"dst/x/a\"");
    // A file and a directory marker of one name.
    let error = claim(&["a", "a-b", "a/"]).unwrap_err();
    assert_eq!(error.to_string(), "multiple sources map to \"dst/a\"");
    // A file that the listing has left no longer collides.
    assert!(claim(&["a", "a0", "b/a/b"]).is_ok());
}

#[test]
fn files_waiting_for_a_collision_stay_few() {
    let mut claims = Claims::default();
    for index in 0..10_000 {
        let key = format!("dir/file-{index:05}");
        claims.leave(&key);
        claims.claim("", &key, false).unwrap();
        assert!(claims.claimed.len() <= 2);
    }
}

/// Claim each key's path as the planner does: `(key, path, directory)`,
/// with the keys in byte order and each path as `key_path` spells it.
fn claim_spelled(entries: &[(&str, &str, bool)]) -> Result<()> {
    let mut claims = Claims::default();
    for (key, path, directory) in entries {
        claims.leave(key);
        claims.claim("dst", path, *directory)?;
    }
    Ok(())
}

#[test]
fn paths_spelled_another_way_than_their_keys_collide_as_paths() {
    // A file named as the source prefix is the source's own path, which
    // everything else lies beneath.
    let error = claim_spelled(&[("", "", false), ("x", "x", false)]).unwrap_err();
    assert_eq!(error.to_string(), "file/directory collision at \"dst\"");
    // `.` is that path too, and is listed after keys beneath it.
    let error = claim_spelled(&[("!a", "!a", false), (".", "", false)]).unwrap_err();
    assert_eq!(error.to_string(), "file/directory collision at \"dst\"");
    let error = claim_spelled(&[("", "", false), (".", "", false)]).unwrap_err();
    assert_eq!(error.to_string(), "multiple sources map to \"dst\"");
    // The source's own marker is a directory, with anything beneath it.
    assert!(claim_spelled(&[("", "", true), ("!a", "!a", false), ("x/", "x", true)]).is_ok());
    let error = claim_spelled(&[("", "", true), ("!a", "!a", false), ("/", "", true)]).unwrap_err();
    assert_eq!(error.to_string(), "multiple sources map to \"dst\"");
    // Markers with one slash and with two are one directory, however many
    // keys of it lie between them.
    let error = claim_spelled(&[
        ("a/", "a", true),
        ("a/!b", "a/!b", false),
        ("a/-c/", "a/-c", true),
        ("a//", "a", true),
    ])
    .unwrap_err();
    assert_eq!(error.to_string(), "multiple sources map to \"dst/a\"");
    assert!(claim_spelled(&[
        ("a/", "a", true),
        ("a/b", "a/b", false),
        ("a0/", "a0", true)
    ])
    .is_ok());
}

#[test]
fn a_protected_directory_keeps_the_file_of_its_path() {
    let mut kept = Kept::default();
    let mut found = Vec::new();
    // The file `a` is the destination's alone, and so are those after it.
    kept.leave("p/", "a", &mut found);
    kept.files.push(key("p/a"));
    kept.leave("p/", "a-b", &mut found);
    kept.files.push(key("p/a-b"));
    assert!(found.is_empty());
    // The marker `a/` follows them, and pruning keeps it: `a` stays.
    kept.leave("p/", "a/", &mut found);
    assert_eq!(found.len(), 1);
    kept.protect("p/", "a");
    assert!(kept.files.is_empty());
    assert!(kept.shields("a/x"));
    // A file nothing keeps is found once the join has left it.
    kept.leave("p/", "b", &mut found);
    kept.files.push(key("p/b"));
    kept.leave("p/", "c", &mut found);
    assert_eq!(found.len(), 2);
}

#[test]
fn a_remote_mapping_failure_stops_admission_before_the_planner_wakes() {
    for copied in [false, true] {
        let (stop, failed) = tokio::sync::watch::channel(false);
        let started = Started {
            mapping_failed: Some(failed),
            ..Started::default()
        };
        if copied {
            assert_eq!(started.begin(), Begin::Trusting);
        }
        stop.send_replace(true);
        drop(stop);
        assert_eq!(started.begin(), Begin::Never);
        assert_eq!(started.close(), copied);
    }
}

#[test]
fn a_plan_that_fails_starts_afresh_only_before_any_copy_began() {
    // No job began: none will, and the copy can start afresh.
    let started = Started::default();
    assert!(!started.close());
    assert_eq!(started.begin(), Begin::Never);
    // One began: the others still queued do not.
    let started = Started::default();
    assert_eq!(started.begin(), Begin::Trusting);
    assert_eq!(started.begin(), Begin::Trusting);
    assert!(started.close());
    assert_eq!(started.begin(), Begin::Never);
}

#[test]
fn a_plan_whose_word_is_distrusted_before_any_job_began_has_every_job_ask() {
    // Every job begins, and asks about its own key.
    let started = Started::default();
    assert!(started.distrust());
    assert_eq!(started.begin(), Begin::Distrusting);
    assert_eq!(started.begin(), Begin::Distrusting);
    assert!(started.distrust());
    // A plan that fails afterwards had jobs that began.
    assert!(started.close());
    assert_eq!(started.begin(), Begin::Never);
    // One that fails before any job began had none: its error does not say
    // that the copy had begun.
    let started = Started::default();
    assert!(started.distrust());
    assert!(!started.close());
    // Once a job has begun on the plan's word, that word cannot be taken
    // back.
    let started = Started::default();
    assert_eq!(started.begin(), Begin::Trusting);
    assert!(!started.distrust());
    assert_eq!(started.begin(), Begin::Trusting);
}

#[test]
fn a_job_learns_that_the_plan_is_distrusted_from_the_answer_that_lets_it_begin() {
    // The job is told with the same answer, so a plan that fails between
    // the two cannot make it rely on what was distrusted.
    for _ in 0..200 {
        let started = Arc::new(Started::default());
        assert!(started.distrust());
        let closing = started.clone();
        let closer = std::thread::spawn(move || closing.close());
        let begun = started.begin();
        closer.join().unwrap();
        assert_ne!(begun, Begin::Trusting);
    }
}

fn key(key: &str) -> Key {
    Key {
        shown: None,
        key: key.into(),
        size: 0,
        last_modified: None,
    }
}

#[test]
fn destination_markers_wait_for_what_is_kept_beneath_them() {
    let deleted = |found: &[pruning::Candidate]| found.len();
    let mut kept = Kept::default();
    let mut found = Vec::new();
    // A marker with a source key beneath it stays.
    kept.leave("p/", "a/", &mut found);
    kept.markers.push(key("p/a/"));
    kept.leave("p/", "a/x", &mut found);
    kept.claim();
    // One with nothing kept beneath it goes once the join has left it.
    kept.leave("p/", "b/", &mut found);
    kept.markers.push(key("p/b/"));
    kept.leave("p/", "b/c/", &mut found);
    kept.markers.push(key("p/b/c/"));
    assert_eq!(deleted(&found), 0);
    kept.leave("p/", "b0", &mut found);
    assert_eq!(deleted(&found), 2);
    // A protected path keeps itself and what lies beneath it, and the
    // markers above it.
    kept.leave("p/", "d/", &mut found);
    kept.markers.push(key("p/d/"));
    kept.leave("p/", "d/keep", &mut found);
    kept.protect("p/", "d/keep");
    assert!(kept.shields("d/keep"));
    assert!(kept.shields("d/keep/deep/er"));
    assert!(!kept.shields("d/keep-not"));
    assert!(!kept.shields("d"));
    kept.leave("p/", "d/keep-not", &mut found);
    assert!(kept.shields("d/keep/x"));
    kept.leave("p/", "e", &mut found);
    assert!(!kept.shields("d/keep/x"));
    assert_eq!(deleted(&found), 2);
    // The end of the prefix settles the markers still waiting.
    kept.leave("p/", "z/", &mut found);
    kept.markers.push(key("p/z/"));
    kept.leave("p/", "", &mut found);
    assert_eq!(deleted(&found), 3);
}

mod follower {
    use super::super::lookup::{Follower, Stopped};
    use super::*;
    use crate::s3::listing::engine::{Entry, Page, Store};
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeSet;
    use std::ops::Bound;

    /// A store of 100-key pages that lists in byte order.
    struct Memory {
        keys: BTreeSet<String>,
        /// Each request's continuation token and start.
        calls: RefCell<Vec<(Option<String>, Option<String>)>>,
        fail_at: Cell<usize>,
        /// Return the keys of the page after the first in reverse.
        misorder: Cell<bool>,
        /// Give no token with a page that has keys after it, and do not
        /// say that the listing ends with it.
        undecided: Cell<bool>,
    }

    impl Memory {
        fn new(keys: impl IntoIterator<Item = String>) -> Self {
            Self {
                keys: keys.into_iter().collect(),
                calls: RefCell::default(),
                fail_at: Cell::new(0),
                misorder: Cell::new(false),
                undecided: Cell::new(false),
            }
        }
    }

    impl Store for Memory {
        fn divides(&self) -> bool {
            true
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            start_after: Option<&str>,
        ) -> Result<Page> {
            assert!(!delimiter);
            assert!(token.is_none() || start_after.is_none());
            self.calls
                .borrow_mut()
                .push((token.map(str::to_owned), start_after.map(str::to_owned)));
            anyhow::ensure!(
                self.calls.borrow().len() != self.fail_at.get(),
                "the store failed"
            );
            let after = token.or(start_after).unwrap_or(prefix).to_owned();
            let mut entries: Vec<Entry> = self
                .keys
                .range((Bound::Excluded(after), Bound::Unbounded))
                .filter(|key| key.starts_with(prefix))
                .take(100)
                .map(|key| Entry {
                    key: key.clone(),
                    size: key.len() as u64,
                    last_modified: None,
                    etag: None,
                    storage_class: None,
                    revision: None,
                })
                .collect();
            let more = entries.last().is_some_and(|last| {
                self.keys
                    .range((Bound::Excluded(last.key.clone()), Bound::Unbounded))
                    .any(|key| key.starts_with(prefix))
            });
            let next = more.then(|| entries.last().unwrap().key.clone());
            if self.misorder.get() && token.is_some() {
                entries.reverse();
            }
            if more && self.undecided.get() {
                return Ok(Page {
                    entries,
                    ..Page::default()
                });
            }
            Ok(Page {
                entries,
                prefixes: Vec::new(),
                complete: next.is_none(),
                next,
            })
        }
    }

    /// Ask about `keys` in turn, each knowing how many follow.
    async fn follow(store: &Memory, keys: &[String]) -> Vec<Listed> {
        let mut follower = Follower::new("dst/".into());
        let mut listed = Vec::new();
        for (index, key) in keys.iter().enumerate() {
            let remaining = Some(keys.len() - index - 1);
            listed.push(follower.lookup(store, key, remaining).await.unwrap());
        }
        listed
    }

    /// Ask about `keys` in the order given, as a mapping's entries come.
    async fn follow_any_order(store: &Memory, keys: &[String]) -> Vec<Listed> {
        let mut follower = Follower::new("dst/".into()).in_any_order();
        let mut listed = Vec::new();
        for key in keys {
            listed.push(follower.lookup(store, key, None).await.unwrap());
        }
        listed
    }

    /// Whatever order keys are asked about in, a key the store holds is
    /// never taken for an absent one, nor an absent one for one it holds.
    fn assert_never_wrong(store: &Memory, keys: &[String], listed: &[Listed]) {
        for (key, listed) in keys.iter().zip(listed) {
            match listed {
                Listed::Unknown => {}
                Listed::Absent => assert!(!store.keys.contains(key), "{key}"),
                Listed::Present(size) | Listed::Copied(size) => {
                    assert!(store.keys.contains(key), "{key}");
                    assert_eq!(*size, key.len() as u64);
                }
            }
        }
    }

    #[tokio::test]
    async fn keys_in_sorted_runs_are_decided_by_a_listing_that_starts_again() {
        let store = Memory::new(numbered(0..2000, 2));
        // Two runs, each in order, as two selectors' entries are.
        let mut asked = numbered(0..2000, 1);
        asked.extend(numbered(0..2000, 1));
        let listed = follow_any_order(&store, &asked).await;
        assert_never_wrong(&store, &asked, &listed);
        // Every key of both runs is decided: the listing started again at
        // the second run's first key.
        assert!(listed.iter().all(|listed| *listed != Listed::Unknown));
        let starts = store
            .calls
            .borrow()
            .iter()
            .filter(|(token, _)| token.is_none())
            .count();
        assert_eq!(starts, 2);
    }

    #[tokio::test]
    async fn keys_in_no_order_end_the_listing_after_a_few_pages() {
        let store = Memory::new(numbered(0..4000, 2));
        // Each key far from the one before, as in a shuffled mapping.
        let asked: Vec<String> = (0..4000)
            .map(|index| format!("dst/k{:05}", (index * 1777) % 4000))
            .collect();
        let listed = follow_any_order(&store, &asked).await;
        assert_never_wrong(&store, &asked, &listed);
        // Pages that decide a key or two each are not worth their cost:
        // the listing stops, and the keys are asked about on their own.
        assert!(
            store.calls.borrow().len() <= 8,
            "{:?}",
            store.calls.borrow().len()
        );
        assert!(listed[100..]
            .iter()
            .all(|listed| *listed == Listed::Unknown));

        // The same keys in reverse order: each sorts before the last.
        let store = Memory::new(numbered(0..4000, 2));
        let asked: Vec<String> = numbered(0..4000, 1).into_iter().rev().collect();
        let listed = follow_any_order(&store, &asked).await;
        assert_never_wrong(&store, &asked, &listed);
        assert!(store.calls.borrow().len() <= 8);
    }

    #[tokio::test]
    async fn a_listing_in_one_order_leaves_a_key_behind_it_to_its_own_request() {
        let store = Memory::new(numbered(0..400, 2));
        let mut follower = Follower::new("dst/".into());
        let ahead = follower.lookup(&store, "dst/k00300", None).await.unwrap();
        assert_eq!(ahead, Listed::Present(10));
        // Behind the listing: it does not start again for it.
        let behind = follower.lookup(&store, "dst/k00100", None).await.unwrap();
        assert_eq!(behind, Listed::Unknown);
        assert_eq!(store.calls.borrow().len(), 1);
    }

    fn numbered(range: std::ops::Range<usize>, step: usize) -> Vec<String> {
        range
            .step_by(step)
            .map(|index| format!("dst/k{index:05}"))
            .collect()
    }

    #[tokio::test]
    async fn a_dense_plan_is_decided_by_pages_that_follow_their_tokens() {
        let store = Memory::new(numbered(0..1000, 2));
        let planned = numbered(0..1000, 1);
        let listed = follow(&store, &planned).await;
        for (index, listed) in listed.iter().enumerate() {
            let expected = if index % 2 == 0 {
                Listed::Present("dst/k00000".len() as u64)
            } else {
                Listed::Absent
            };
            assert_eq!(*listed, expected, "{}", planned[index]);
        }
        let calls = store.calls.borrow();
        assert_eq!(calls.len(), 5);
        // The first request starts just before the first key; the others
        // continue from the page before.
        assert_eq!(calls[0], (None, Some("dst/k0000/".into())));
        assert!(calls[1..]
            .iter()
            .all(|(token, start)| token.is_some() && start.is_none()));
    }

    #[tokio::test]
    async fn a_sparse_plan_skips_ahead_and_then_gives_up() {
        // Ten planned keys among a hundred thousand destination keys.
        let store = Memory::new(numbered(0..100_000, 1));
        let planned = numbered(0..100_000, 10_000);
        let listed = follow(&store, &planned).await;
        assert_eq!(listed[0], Listed::Present(10));
        // A page that decides one key does not pay: with nine keys left,
        // the rest are asked about.
        assert!(listed[1..].iter().all(|listed| *listed == Listed::Unknown));
        assert_eq!(store.calls.borrow().len(), 1);

        // A larger plan starts again at each key while its pages may yet
        // pay, and stops within the slack.
        let store = Memory::new(numbered(0..100_000, 1));
        let planned = numbered(0..100_000, 150);
        let listed = follow(&store, &planned).await;
        let decided = listed
            .iter()
            .filter(|listed| **listed != Listed::Unknown)
            .count();
        let calls = store.calls.borrow();
        assert!(calls.len() <= 4, "{} requests", calls.len());
        assert_eq!(decided, calls.len());
        assert!(calls
            .iter()
            .all(|(token, start)| token.is_none() && start.is_some()));
    }

    #[tokio::test]
    async fn the_end_of_the_destination_decides_every_key_after_it() {
        let store = Memory::new(numbered(0..50, 1));
        let planned = numbered(40..400, 1);
        let listed = follow(&store, &planned).await;
        assert!(listed[..10]
            .iter()
            .all(|listed| matches!(listed, Listed::Present(_))));
        assert!(listed[10..].iter().all(|listed| *listed == Listed::Absent));
        assert_eq!(store.calls.borrow().len(), 1);
    }

    #[tokio::test]
    async fn a_key_behind_the_listing_is_asked_about() {
        let store = Memory::new(numbered(0..1000, 1));
        let mut follower = Follower::new("dst/".into());
        let mut ask = async |key: &str| follower.lookup(&store, key, None).await.unwrap();
        assert_eq!(ask("dst/k00500").await, Listed::Present(10));
        assert_eq!(ask("dst/k00100").await, Listed::Unknown);
        assert_eq!(ask("dst/k00501").await, Listed::Present(10));
        assert_eq!(store.calls.borrow().len(), 1);
        // Keys of another source start the listing again where they are.
        follower.restart();
        assert_eq!(
            follower.lookup(&store, "dst/k00100", None).await.unwrap(),
            Listed::Present(10)
        );
        assert_eq!(store.calls.borrow().len(), 2);
    }

    #[tokio::test]
    async fn pages_out_of_order_fail_the_lookup_as_misordered() {
        let store = Memory::new(numbered(0..1000, 1));
        store.misorder.set(true);
        let mut follower = Follower::new("dst/".into());
        let mut ok = 0;
        let mut misordered = None;
        for key in numbered(0..1000, 1) {
            match follower.lookup(&store, &key, None).await {
                Ok(Listed::Present(_)) => ok += 1,
                Err(Stopped::Fatal(error)) => {
                    misordered = Some(error);
                    break;
                }
                other => panic!("unexpected lookup result: {other:?}"),
            }
        }
        assert_eq!(ok, 100);
        assert!(unordered(&misordered.expect("expected misordered error")));
        assert_eq!(store.calls.borrow().len(), 2);
    }

    /// A page without a token that does not say the listing ends with it
    /// decides nothing about the keys after it.
    #[tokio::test]
    async fn a_page_that_neither_continues_nor_ends_the_listing_shows_no_absence() {
        let store = Memory::new(numbered(0..1000, 1));
        store.undecided.set(true);
        let mut follower = Follower::new("dst/".into());
        match follower.lookup(&store, "dst/k00150", None).await {
            Err(Stopped::Fatal(error)) => assert!(
                format!("{error:#}").contains("incomplete S3 listing"),
                "{error:#}"
            ),
            other => panic!("unexpected lookup result: {other:?}"),
        }
        // The store holds this key, after the page it gave.
        assert_eq!(
            follower.lookup(&store, "dst/k00500", None).await.unwrap(),
            Listed::Unknown
        );
    }

    #[tokio::test]
    async fn only_the_first_pages_fail_the_copy() {
        for (fail_at, fatal) in [(1, true), (2, true), (3, false)] {
            let store = Memory::new(numbered(0..1000, 1));
            store.fail_at.set(fail_at);
            let mut follower = Follower::new("dst/".into());
            let mut stopped = None;
            for key in numbered(0..1000, 1) {
                match follower.lookup(&store, &key, None).await {
                    Ok(Listed::Unknown) if stopped.is_some() => {}
                    Ok(listed) => assert!(stopped.is_none(), "{listed:?} after stopping"),
                    Err(error) => {
                        assert!(stopped.is_none());
                        stopped = Some(error);
                    }
                }
            }
            match stopped.unwrap() {
                Stopped::Fatal(_) => assert!(fatal),
                Stopped::Later(_) => assert!(!fatal),
            }
        }
    }
}
