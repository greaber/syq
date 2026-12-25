//! [`read`] over a service of a few lines.
use super::super::super::listing::engine::{Entry, Page};
use super::*;
use std::sync::Mutex;

const NOW: i64 = 1_790_000_000;

#[test]
fn only_an_entirely_tiny_plan_can_use_the_extra_connections() {
    use tuning::TinyUploads::{All, Most};

    let files = std::iter::repeat_n(4096, FIRST);
    assert_eq!(tiny_uploads(256, 256, files.clone()), Some(All));
    let bounds = [1, tuning::FIRST_TRIP];
    assert_eq!(tiny_uploads(2, 2, bounds.into_iter()), Some(All));
    for other in [0, tuning::FIRST_TRIP + 1] {
        let mixed = files.clone().chain([other]);
        assert_eq!(tiny_uploads(256, 256, mixed), Some(Most));
    }
    let sizes = [1, tuning::FIRST_TRIP, 4096, 0];
    assert_eq!(tiny_uploads(4, 3, sizes.into_iter()), Some(Most));
    assert_eq!(tiny_uploads(4, 2, [1, 4096, 0, 0].into_iter()), None);
    assert_eq!(tiny_uploads(0, 0, std::iter::empty()), None);
}

fn entry(key: &str) -> Entry {
    Entry {
        key: key.into(),
        size: 4,
        last_modified: Some((NOW, 0)),
        etag: Some("1".into()),
        storage_class: None,
    }
}

struct Service {
    keys: Vec<String>,
    directory_bucket: bool,
    /// The start of each page asked for.
    asked: Mutex<Vec<Option<String>>>,
}
impl Store for Service {
    fn slash_only(&self) -> bool {
        self.directory_bucket
    }
    async fn page(
        &self,
        prefix: &str,
        _: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<Page> {
        assert!(!self.directory_bucket || start_after.is_none());
        self.asked
            .lock()
            .unwrap()
            .push(start_after.map(str::to_owned));
        let keys = self.keys.iter().filter(|key| {
            key.starts_with(prefix) && start_after.is_none_or(|after| key.as_str() > after)
        });
        // A token is the last key of the page before and where that began.
        let from: usize = token.map_or(0, |token| token.parse().unwrap());
        let keys: Vec<_> = keys.collect();
        let end = keys.len().min(from + 1000);
        Ok(Page {
            entries: keys[from..end].iter().map(|key| entry(key)).collect(),
            prefixes: Vec::new(),
            next: (end < keys.len()).then(|| end.to_string()),
            complete: end == keys.len(),
        })
    }
}

/// How many of `expected` one reading of `service` finds, and in how many
/// requests.
async fn found(service: &mut Service, expected: &[String]) -> (usize, usize) {
    let temp = crate::test_support::tempdir().unwrap();
    let open = || Seen::open_in(temp.path(), "p/");
    let seen = open();
    for key in expected {
        let object = Object {
            key: key.clone(),
            size: 4,
            etag: "1".into(),
            version: None,
            metadata: None,
            checksums: Default::default(),
            mtime: NOW,
        };
        seen.learn(&object, NOW + 60);
    }
    seen.save();
    let seen = open();
    let mut keys: Vec<_> = expected.iter().map(String::as_str).collect();
    keys.sort_unstable();
    service.asked.get_mut().unwrap().clear();
    read(
        service,
        "p/",
        &keys,
        &seen,
        (PAGE, 4, &AtomicBool::new(false)),
    )
    .await
    .unwrap();
    let found = keys.iter().filter(|key| seen.current(key, true).is_some());
    (found.count(), service.asked.lock().unwrap().len())
}

fn keys(name: &str, count: usize) -> Vec<String> {
    (0..count).map(|i| format!("p/{name}{i:06}")).collect()
}

#[tokio::test]
async fn pages_are_read_where_the_expected_keys_are() {
    let expected = keys("m", 3000);
    let mut service = Service {
        // Twenty pages of other keys come first, and others after.
        keys: [keys("a", 20_000), expected.clone(), keys("z", 5000)].concat(),
        directory_bucket: false,
        asked: Mutex::default(),
    };
    assert_eq!(found(&mut service, &expected).await, (3000, 4));
    assert_eq!(found(&mut service, &expected[..20]).await, (20, 1));
    // A few more than fit with room for others still take one page.
    assert_eq!(found(&mut service, &expected[..990]).await, (990, 1));
}

#[tokio::test]
async fn other_keys_between_cost_pages_only_while_they_pay() {
    let expected = keys("m", 950);
    let between = |each: usize| {
        let mut all = Vec::new();
        for key in &expected {
            all.extend((0..each).map(|i| format!("{key}x{i:04}")));
        }
        all.extend_from_slice(&expected);
        all.sort_unstable();
        Service {
            keys: all,
            directory_bucket: false,
            asked: Mutex::default(),
        }
    };
    // Two others for each expected key: three pages, each worth reading.
    assert_eq!(found(&mut between(2), &expected).await, (950, 3));
    // Many: the first page shows too few to wait for another.
    let (some, pages) = found(&mut between(20), &expected).await;
    assert!(some < PAGE / DENSE && pages == 1, "{some} {pages}");
}

/// Directory buckets list in no useful order and refuse to start after a key.
#[tokio::test]
async fn a_directory_bucket_is_listed_once_from_its_start() {
    let expected = keys("m", 3000);
    let mut service = Service {
        keys: [expected.clone(), keys("a", 2500)].concat(),
        directory_bucket: true,
        asked: Mutex::default(),
    };
    assert_eq!(found(&mut service, &expected).await, (3000, 3));
    // But no further than a few files are worth.
    let few = &expected[..24];
    service.keys.reverse();
    assert_eq!(found(&mut service, few).await, (0, 1));
}

#[test]
fn pages_are_small_while_they_all_run_at_once() {
    for (keys, requests, most, pages) in [
        (100, 32, 250, 1),
        (2000, 32, 250, 9),
        (8000, 32, 264, 32),
        (20_000, 32, 658, 32),
        (100_000, 32, 1000, 106),
        (2000, 1, 1000, 3),
    ] {
        let size = page_size(keys, requests);
        let room = size / ROOM;
        let read = (keys - room).div_ceil(size - room);
        assert_eq!((size, read), (most, pages), "{keys} {requests}");
    }
}

/// A file of several pages counts as in memory only if all of them are.
#[cfg(target_os = "linux")]
#[test]
fn a_file_in_memory_is_recognized() {
    use std::io::Write as _;
    use std::os::fd::FromRawFd as _;
    let memory = unsafe { libc::memfd_create(c"pages".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(memory >= 0);
    let mut file = unsafe { File::from_raw_fd(memory) };
    file.write_all(&[1; 100_000]).unwrap();
    assert!(in_memory(&file, 100_000));
    // Pages that were never written are in nobody's memory.
    file.set_len(200_000).unwrap();
    assert!(!in_memory(&file, 200_000));
}
