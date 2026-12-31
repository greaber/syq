use super::*;
use futures_util::FutureExt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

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
        queue.places.values().map(|files| files.waiting.len()).sum()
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

/// How often a directory was made in `path` meanwhile.
struct Watch(std::os::fd::OwnedFd);

impl Watch {
    fn new(path: &Path) -> Self {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: a new descriptor, owned from here, and a path that is
        // NUL-terminated and outlives the call.
        unsafe {
            let fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
            let fd = OwnedFd::from_raw_fd(fd);
            assert!(libc::inotify_add_watch(fd.as_raw_fd(), path.as_ptr(), libc::IN_CREATE) >= 0);
            Self(fd)
        }
    }

    fn directories(self) -> usize {
        use std::io::Read;
        let (mut file, mut events) = (File::from(self.0), vec![0; 1 << 20]);
        let length = file.read(&mut events).unwrap_or(0);
        let mut events = &events[..length];
        let mut count = 0;
        while events.len() >= 16 {
            let field = |at: usize| u32::from_ne_bytes(events[at..at + 4].try_into().unwrap());
            count += usize::from(field(4) & libc::IN_ISDIR != 0);
            events = &events[16 + field(12) as usize..];
        }
        count
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_for_a_crowded_directory_are_put_together() {
    let copy = Copy::new(&[]);
    let watch = Watch::new(&copy.tree.path().join("many"));
    let crowd = copy.crowd().await;
    let names = names(2 * MANY);
    let joined = names.iter().map(|name| copy.join(name));
    let joined = futures_util::future::join_all(joined).await;
    assert!(joined.iter().all(Option::is_none));
    assert_eq!(copy.published(), names);
    assert_eq!(watch.directories(), 2);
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
async fn files_go_together_only_with_room_that_no_other_directory_can_use() {
    let copy = Copy::new(&[]);
    let place = |directory: usize| Some(directory.to_string().into_bytes());
    let mut queue = Queue::default();
    let join = |queue: &mut Queue, directory: usize, files: usize| {
        for _ in 0..files {
            let (placed, _) = oneshot::channel();
            let file = copy.file("file");
            queue.join(place(directory), Waits { file, placed });
        }
    };
    // How many files go on, by their directories, and how many together.
    let next = |queue: &mut Queue| {
        let (mut alone, mut together) = (BTreeMap::new(), Vec::new());
        while let Some((place, busy, files)) = queue.next() {
            let place = String::from_utf8(place.unwrap()).unwrap();
            match files.len() {
                1 => *alone.entry(place).or_insert(0) += busy,
                many => together.push((place, many, busy)),
            }
        }
        (alone, together)
    };
    (0..16).for_each(|directory| join(&mut queue, directory, 30));
    let (alone, together) = next(&mut queue);
    assert_eq!((alone.len(), queue.busy), (16, AT_ONCE));
    assert!(alone.values().all(|&files| files == ENOUGH));
    assert!(together.is_empty());
    // Nobody else has any use for what gets free, except in that directory.
    queue.leave(place(3), 1);
    let one = BTreeMap::from([("3".to_owned(), 1)]);
    assert_eq!(next(&mut queue), (one, Vec::new()));
    // With fewer directories there is room to go together.
    let mut queue = Queue::default();
    join(&mut queue, 0, 30);
    let (alone, together) = next(&mut queue);
    assert_eq!(alone, BTreeMap::from([("0".to_owned(), ENOUGH)]));
    assert_eq!(together, [("0".to_owned(), MANY, apart::WRITES)]);
    // Ten are left, which is enough once there is no other use for the room.
    queue.leave(place(0), apart::WRITES);
    assert_eq!(next(&mut queue).1, [("0".to_owned(), 10, apart::WRITES)]);
    // Files that replace others need only room.
    let mut queue = Queue::default();
    for _ in 0..AT_ONCE + 1 {
        let (placed, _) = oneshot::channel();
        queue.join(
            None,
            Waits {
                file: copy.file("file"),
                placed,
            },
        );
    }
    let begun = std::iter::from_fn(|| queue.next()).count();
    assert_eq!((begun, queue.busy), (AT_ONCE, AT_ONCE));
}
