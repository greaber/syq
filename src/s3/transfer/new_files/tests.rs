use super::*;
use futures_util::FutureExt;
use std::fs;
use std::os::unix::fs::PermissionsExt;

/// A download to what counts as a network filesystem, with a directory `many`.
struct Copy {
    tree: tempfile::TempDir,
    engine: Arc<Engine>,
    root: Arc<Root>,
}

impl Copy {
    fn new(options: &[&str]) -> Self {
        apart::start_over_for_test();
        let tree = crate::test_support::tempdir().unwrap();
        fs::create_dir(tree.path().join("many")).unwrap();
        let target = tree.path().to_str().unwrap();
        let mut argv = vec!["cp", "--from", "s3://bucket", "--srcs-in", "prefix"];
        argv.extend(["--into", target]);
        argv.extend(options);
        let engine = Arc::new(super::super::tests::engine(&argv));
        let root = Arc::new(Root::open(tree.path()).unwrap());
        root.assume_network_file_system_for_test();
        Self { tree, engine, root }
    }

    /// A file that contains its name.
    fn file(&self, name: &str) -> NewFile {
        let contents = bytes::Bytes::from(name.to_owned());
        NewFile {
            engine: self.engine.clone(),
            root: self.root.clone(),
            path: RelativePath::new(format!("many/{name}").as_bytes()).unwrap(),
            is_new: true,
            size: contents.len() as u64,
            chunks: vec![contents],
            metadata: Metadata {
                kind: ObjectKind::File,
                mode: 0o640,
                uid: 0,
                gid: 0,
                mtime: 5,
                nsec: 0,
                hash: None,
                hash_algorithm: HashAlgorithm::Blake3,
            },
            replaced: None,
            explicit: Default::default(),
        }
    }

    /// Put a file as a download does.
    async fn place(&self, name: &str) -> Result<()> {
        let partial = format!("many/.syq-s3-{name}.partial");
        let partial = RelativePath::new(partial.as_bytes())?;
        self.file(name).place(partial, None).await
    }

    async fn join(&self, name: &str) -> Option<(NewFile, Inside)> {
        let gathering = self.engine.gathering.clone();
        gathering.join(self.file(name)).await.unwrap()
    }

    /// Four files that go on by themselves, each counted by the others.
    async fn crowd(&self) -> Vec<(Inside, Run<'_>)> {
        let mut crowd = Vec::new();
        for index in 0..ENOUGH {
            let (file, inside) = self.join(&format!("crowd{index}")).await.unwrap();
            let run = Run::begin(&self.engine.gathering.runs, &self.root, &file.path);
            crowd.push((inside, run));
        }
        crowd
    }

    /// The files in `many`, each with its own name in it, and its metadata.
    fn published(&self) -> Vec<String> {
        let mut names = Vec::new();
        for entry in fs::read_dir(self.tree.path().join("many")).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            let metadata = entry.metadata().unwrap();
            assert!(metadata.is_file(), "{name}");
            let mode = metadata.permissions().mode() & 0o777;
            assert_eq!((metadata.nlink(), metadata.mtime(), mode), (1, 5, 0o640));
            assert_eq!(fs::read_to_string(entry.path()).unwrap(), name);
            names.push(name);
        }
        names.sort();
        names
    }

    fn waiting(&self) -> usize {
        let queue = self.engine.gathering.queue.lock().unwrap();
        let waits = |files: &Files| files.waiting.len() + files.left.len();
        queue.places.values().map(waits).sum()
    }

    /// Whether nothing is left of the copy's files.
    fn is_done(&self) -> bool {
        let queue = self.engine.gathering.queue.lock().unwrap();
        (queue.busy, queue.places.len()) == (0, 0)
    }
}

fn names(files: usize) -> Vec<String> {
    (100..100 + files).map(|n| n.to_string()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_for_a_crowded_directory_are_put_together() {
    let copy = Copy::new(&[]);
    let crowd = copy.crowd().await;
    let names = names(2 * MANY);
    let joined = names.iter().map(|name| copy.join(name));
    let joined = futures_util::future::join_all(joined).await;
    assert!(joined.iter().all(Option::is_none));
    assert_eq!(copy.published(), names);
    // Each run has given its threads back.
    let pools = copy.engine.gathering.pools.lock().unwrap().len();
    assert!((1..=2).contains(&pools), "{pools}");
    drop(crowd);
    assert!(copy.is_done());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_wait_until_there_are_many_or_one_leaves_the_directory() {
    let copy = Copy::new(&[]);
    let mut crowd = copy.crowd().await;
    let names = names(apart::LEAST + 1);
    let joined = names.iter().map(|name| copy.join(name));
    let mut joined = Box::pin(futures_util::future::join_all(joined));
    assert!((&mut joined).now_or_never().is_none());
    assert_eq!(copy.waiting(), names.len());
    assert_eq!(copy.engine.gathering.most(), None);
    // The first takes the place that gets free, and the others go together.
    crowd.pop();
    let joined = joined.await;
    assert!(joined[0].is_some() && joined[1..].iter().all(Option::is_none));
    assert_eq!(copy.published(), names[1..]);
    // Fewer do not go together, but one by one.
    let mut waits = Box::pin(copy.join("another"));
    assert!((&mut waits).now_or_never().is_none());
    crowd.pop();
    assert!(waits.now_or_never().flatten().is_some());
    assert_eq!(copy.waiting(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_whose_name_is_taken_goes_on_by_itself() {
    let copy = Copy::new(&[]);
    let crowd = copy.crowd().await;
    let names = names(MANY);
    fs::write(copy.tree.path().join("many/102"), "taken").unwrap();
    let joined = names.iter().map(|name| copy.join(name));
    let joined = futures_util::future::join_all(joined).await;
    for (name, alone) in names.iter().zip(&joined) {
        assert_eq!(alone.is_some(), name == "102", "{name}");
    }
    let taken = fs::read_to_string(copy.tree.path().join("many/102")).unwrap();
    assert_eq!(taken, "taken");
    drop((joined, crowd));
    // Then the policy for existing files says what happens.
    copy.place("102").await.unwrap();
    assert_eq!(copy.published(), names);
    let copy = Copy::new(&["--if-exists=keep"]);
    fs::write(copy.tree.path().join("many/102"), "taken").unwrap();
    copy.place("102").await.unwrap_err();
    let left = fs::read_dir(copy.tree.path().join("many")).unwrap();
    assert_eq!(left.count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_file_waits_when_going_together_is_not_worth_it() {
    let copy = Copy::new(&[]);
    let _crowd = copy.crowd().await;
    apart::give_up_for_test();
    let alone = copy.join("1").now_or_never().flatten();
    assert!(alone.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_copy_puts_no_more_files_and_leaves_nothing() {
    let copy = Copy::new(&[]);
    let crowd = copy.crowd().await;
    copy.engine.cancel();
    let names = names(MANY);
    let placed = names.iter().map(|name| copy.place(name));
    let placed = futures_util::future::join_all(placed);
    drop(crowd);
    for result in placed.await {
        assert!(format!("{:#}", result.unwrap_err()).contains("cancelled"));
    }
    assert!(copy.published().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_files_at_once_all_get_their_names() {
    let copy = Arc::new(Copy::new(&[]));
    let names = names(400);
    let mut tasks = tokio::task::JoinSet::new();
    for name in names.clone() {
        let copy = copy.clone();
        tasks.spawn(async move { copy.place(&name).await });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap().unwrap();
    }
    assert_eq!(copy.published(), names);
    assert!(copy.is_done());
}

/// A file that has arrived makes room for another one (`Budget::arrived`), also
/// while it waits for others to go together with, or for room. One that was kept
/// from a comparison does not, as it holds space that others need for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_that_wait_have_arrived_unless_they_were_compared() {
    let copy = Copy::new(&[]);
    let (engine, root) = (&copy.engine, &copy.root);
    engine.tuning.requests.count_arrived(256);
    let arrived = || engine.tuning.requests.beside_arrived(0);
    let crowd = copy.crowd().await;
    let download = |name: String, body: SingleBody, size: u64| async move {
        let object = Object {
            key: name.clone(),
            size,
            etag: "\"object\"".into(),
            version: None,
            metadata: None,
            checksums: Default::default(),
            mtime: 1,
            metageneration: None,
        };
        let path = RelativePath::new(format!("many/{name}").as_bytes()).unwrap();
        let metadata = object.metadata_or_plain();
        let validation = (&metadata, None, Default::default());
        let put = engine.download_single(&object, root, &path, validation, (None, None), body);
        put.await.unwrap()
    };
    let mut downloads = Vec::new();
    for index in 0..8 {
        let (body, size) = if index < 5 {
            (SingleBody::Request(None, None), 0)
        } else {
            let space = engine.comparison_space(1, true).unwrap();
            let bytes = vec![b'x'];
            let body = ComparedBody {
                bytes,
                _space: space,
            };
            let slot = engine.tuning.requests.acquire().await;
            (SingleBody::Compared(body, slot), 1)
        };
        let mut download = Box::pin(download(index.to_string(), body, size));
        assert!(futures_util::poll!(&mut download).is_pending());
        downloads.push(download);
        assert_eq!((copy.waiting(), arrived()), (index + 1, 5.min(index + 1)));
    }
    drop(crowd);
    let sizes = futures_util::future::join_all(downloads).await;
    assert_eq!(sizes.into_iter().flatten().sum::<u64>(), 3);
    assert_eq!(arrived(), 0);
    let put = fs::read_dir(copy.tree.path().join("many")).unwrap();
    assert_eq!(put.count(), 8);
    assert!(copy.is_done());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn downloads_that_end_early_let_the_others_go_on() {
    let copy = Copy::new(&[]);
    let crowd = copy.crowd().await;
    let mut dropped = Box::pin(copy.join("dropped"));
    assert!((&mut dropped).now_or_never().is_none());
    let mut waits = Box::pin(copy.join("waits"));
    assert!((&mut waits).now_or_never().is_none());
    drop(dropped);
    drop(crowd);
    assert!(waits.await.is_some());
    assert!(copy.is_done());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_directory_that_no_run_can_have_one_beside_is_not_tried_again() {
    let copy = Copy::new(&[]);
    let many = copy.tree.path().join("many");
    let entries = [(0x01, 7, !0), (0x04, 5, !0), (0x20, 0, !0)];
    let acl = crate::fsops::posix_acl(&entries);
    if !crate::fsops::set_acl_or_skip(&many, c"system.posix_acl_default", &acl) {
        return;
    }
    let crowd = copy.crowd().await;
    let names = names(MANY);
    let joined = names.iter().map(|name| copy.join(name));
    let joined = futures_util::future::join_all(joined).await;
    // As there is no other way, not only a few at a time go there.
    assert!(joined.iter().all(Option::is_some));
    let place = Some(b"many".to_vec());
    let state = |copy: &Copy| {
        let queue = copy.engine.gathering.queue.lock().unwrap();
        (queue.places[&place].never_together, queue.runs, queue.busy)
    };
    assert_eq!(state(&copy), (true, 0, ENOUGH + MANY));
    // No threads were started for it.
    assert!(copy.engine.gathering.pools.lock().unwrap().is_empty());
    drop((joined, crowd));
    assert!(copy.is_done());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_that_cannot_be_linked_go_on_like_any_others() {
    let copy = Arc::new(Copy::new(&[]));
    copy.root.assume_profile_for_test(crate::fsops::Profile {
        hard_links: false,
        ..crate::fsops::Profile::LOCAL
    });
    let crowd = copy.crowd().await;
    // Not so many that it is tried again.
    let names = names(200);
    let mut tasks = tokio::task::JoinSet::new();
    for name in names.clone() {
        let copy = copy.clone();
        tasks.spawn(async move { copy.place(&name).await });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap().unwrap();
    }
    assert_eq!(apart::most(), 0);
    assert_eq!(copy.published(), names);
    drop(crowd);
    assert!(copy.is_done());
}

/// Downloads are dropped together when a copy ends early. Each file then
/// makes room for the next one, which nobody waits for either.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn any_number_of_waiting_downloads_can_be_dropped() {
    let copy = Copy::new(&[]);
    // Those that go on first are dropped first, or last, when all others in
    // the queue are gone already.
    for (gave_up, last_first) in [(false, false), (false, true), (true, false), (true, true)] {
        if gave_up {
            apart::give_up_for_test();
        }
        let mut waiting: Vec<_> = (0..20_000).map(|_| Box::pin(copy.join("file"))).collect();
        for join in &mut waiting {
            // It keeps its place until it is dropped.
            let _ = futures_util::poll!(join);
        }
        assert!(copy.waiting() > 19_000);
        if last_first {
            waiting.reverse();
        }
        let small = std::thread::Builder::new().stack_size(256 << 10);
        std::thread::scope(|scope| {
            small.spawn_scoped(scope, || drop(waiting)).unwrap();
        });
        assert!(copy.is_done());
    }
}

struct Simulated<'a> {
    copy: &'a Copy,
    queue: Queue,
    /// Keeps the files waiting.
    told: Vec<oneshot::Receiver<Told>>,
}

impl<'a> Simulated<'a> {
    fn new(copy: &'a Copy) -> Self {
        Self {
            copy,
            queue: Queue::default(),
            told: Vec::new(),
        }
    }

    fn join(&mut self, place: &Place, files: usize) {
        for _ in 0..files {
            let (told, receiver) = oneshot::channel();
            let file = self.copy.file("file");
            self.queue.join(place.clone(), Waits { file, told });
            self.told.push(receiver);
        }
    }

    /// Who goes on: how many files by themselves in each place, and how many
    /// together.
    fn next(&mut self) -> (BTreeMap<Place, usize>, Vec<(Place, usize)>) {
        let (mut alone, mut together) = (BTreeMap::new(), Vec::new());
        while let Some((place, is_run, files)) = self.queue.next() {
            if is_run {
                together.push((place, files.len()));
            } else {
                *alone.entry(place).or_insert(0) += files.len();
            }
        }
        (alone, together)
    }

    /// Each place is in each list only once, and those that need not be in one
    /// are not.
    fn check(&self) {
        let queue = &self.queue;
        assert!(queue.busy <= AT_ONCE, "{}", queue.busy);
        for (list, turn) in [
            (&queue.alone, (|files| files.alone) as fn(&Files) -> _),
            (&queue.together, |files| files.together),
        ] {
            let turns = |(place, files)| Some((turn(files)?, Place::clone(place)));
            let known: BTreeMap<_, _> = queue.places.iter().filter_map(turns).collect();
            assert_eq!(known, list.places);
        }
        for (place, files) in &queue.places {
            let waits = files.waiting.len() + files.left.len();
            assert!(waits > 0 || files.inside > 0 && files.alone.is_none());
            let can = place.is_some() && files.waiting.len() >= apart::LEAST;
            assert!(can || files.together.is_none());
        }
    }
}

fn place(directory: usize) -> Place {
    Some(directory.to_string().into_bytes())
}

#[tokio::test]
async fn files_go_together_only_with_room_that_no_other_directory_can_use() {
    let copy = Copy::new(&[]);
    let mut simulated = Simulated::new(&copy);
    (0..16).for_each(|directory| simulated.join(&place(directory), 30));
    let (alone, together) = simulated.next();
    assert_eq!((alone.len(), simulated.queue.busy), (16, AT_ONCE));
    assert!(alone.values().all(|&files| files == ENOUGH));
    assert!(together.is_empty());
    // Nobody else has any use for what gets free, except in that directory.
    simulated.queue.leave(&place(3), false);
    let one = BTreeMap::from([(place(3), 1)]);
    assert_eq!(simulated.next(), (one, Vec::new()));
    simulated.check();
    // With fewer directories there is room to go together.
    let mut simulated = Simulated::new(&copy);
    simulated.join(&place(0), 30);
    let (alone, together) = simulated.next();
    assert_eq!(alone, BTreeMap::from([(place(0), ENOUGH)]));
    assert_eq!(together, [(place(0), MANY)]);
    // Ten are left, which is enough once there is no other use for the room.
    simulated.queue.leave(&place(0), true);
    assert_eq!(simulated.next().1, [(place(0), 10)]);
    simulated.check();
    // Files that replace others need only room.
    let mut simulated = Simulated::new(&copy);
    simulated.join(&None, AT_ONCE + 1);
    let (alone, together) = simulated.next();
    assert_eq!(alone, BTreeMap::from([(None, AT_ONCE)]));
    assert!(together.is_empty());
    simulated.check();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fewer_objects_are_in_progress_while_the_room_is_taken() {
    let copy = Copy::new(&[]);
    apart::give_up_for_test();
    let mut inside = Vec::new();
    for index in 0..AT_ONCE {
        let is_full = index + apart::WRITES > AT_ONCE;
        let most = copy.engine.gathering.most();
        assert_eq!(most, is_full.then_some(IN_PROGRESS), "{index}");
        inside.push(copy.join(&index.to_string()).await.unwrap());
    }
    drop(inside);
    assert_eq!(copy.engine.gathering.most(), None);
}

#[tokio::test]
async fn there_are_never_more_files_than_there_is_room_for() {
    let copy = Copy::new(&[]);
    let mut simulated = Simulated::new(&copy);
    // Files for ten directories leave room for three runs, and not for four.
    (0..10).for_each(|directory| simulated.join(&place(directory), 100));
    let (alone, together) = simulated.next();
    assert_eq!((alone.len(), together.len()), (10, 3));
    let busy = 10 * ENOUGH + 3 * apart::WRITES;
    assert_eq!((simulated.queue.busy, simulated.queue.runs), (busy, 3));
    simulated.check();
    // What a run could not put waits like any other file.
    let (told, _receiver) = oneshot::channel();
    let file = copy.file("file");
    let (one, _) = &together[0];
    simulated.queue.give_back(one, vec![Waits { file, told }]);
    assert_eq!(simulated.next(), Default::default());
    // Nor are there more runs than may be.
    let mut simulated = Simulated::new(&copy);
    simulated.join(&place(0), 1000);
    simulated.queue.runs = apart::most() - 1;
    assert_eq!(simulated.next().1.len(), 1);
    apart::give_up_for_test();
    simulated.queue.leave(&place(0), true);
    let (alone, together) = simulated.next();
    assert_eq!((alone[&place(0)], together.len()), (AT_ONCE - ENOUGH, 0));
    simulated.check();
}

#[tokio::test]
async fn a_file_that_a_run_left_goes_before_a_new_run() {
    let copy = Copy::new(&[]);
    let mut simulated = Simulated::new(&copy);
    simulated.join(&place(0), 200);
    simulated.join(&place(1), 10);
    simulated.next();
    assert_eq!(simulated.queue.busy, AT_ONCE);
    let (told, _receiver) = oneshot::channel();
    let file = copy.file("left");
    let left = vec![Waits { file, told }];
    simulated.queue.give_back(&place(0), left);
    assert!(simulated.queue.next().is_none());
    // Another run could begin now, and there always is one that can.
    simulated.queue.leave(&place(0), true);
    let (at, is_run, files) = simulated.queue.next().unwrap();
    assert_eq!((at, is_run), (place(0), false));
    assert_eq!(files[0].file.path.as_bytes(), b"many/left");
    simulated.check();
}

#[tokio::test]
async fn the_lists_of_places_do_not_grow_with_the_copy() {
    let copy = Copy::new(&[]);
    for gave_up in [false, true] {
        if gave_up {
            apart::give_up_for_test();
        }
        let mut simulated = Simulated::new(&copy);
        let mut inside: VecDeque<(Place, bool)> = VecDeque::new();
        // Any order of files that come, are dropped, fail in a run and end.
        let mut random = 1_u64;
        for _ in 0..50_000 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let directory = (random >> 8) as usize % 12;
            let to = place(directory).filter(|_| directory != 0);
            match random % 8 {
                0..4 => simulated.join(&to, 1),
                4 if !simulated.told.is_empty() => {
                    let one = (random >> 16) as usize % simulated.told.len();
                    drop(simulated.told.swap_remove(one));
                }
                _ => {
                    if let Some((place, is_run)) = inside.pop_front() {
                        simulated.queue.leave(&place, is_run);
                    }
                }
            }
            while let Some((place, is_run, mut files)) = simulated.queue.next() {
                if is_run && random & 64 == 0 {
                    files.truncate(3);
                    simulated.queue.give_back(&place, files);
                }
                inside.push_back((place, is_run));
            }
            simulated.check();
        }
        // In the end nothing is left.
        while let Some((place, is_run)) = inside.pop_front() {
            simulated.queue.leave(&place, is_run);
            while let Some((place, is_run, _)) = simulated.queue.next() {
                inside.push_back((place, is_run));
            }
        }
        let Queue { busy, places, .. } = &simulated.queue;
        assert_eq!((*busy, places.len()), (0, 0));
        simulated.check();
    }
}
