use super::*;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

#[test]
fn a_fast_network_nearby_is_not_worth_searching_for() {
    let link = |micros: Option<u64>, speed_mbps| Link {
        round_trip: micros.map(std::time::Duration::from_micros),
        speed_mbps,
    };
    for (micros, speed, searches) in [
        (Some(200), None, false),
        (Some(200), Some(10_000), false),
        (Some(200), Some(1000), true),
        (None, None, false),
        (Some(5000), None, true),
        (Some(5000), Some(10_000), true),
        (Some(5000), Some(25_000), false),
    ] {
        assert_eq!(link(micros, speed).slower_than_searching(), searches);
    }
}

/// How much of the old file is listed in all if nothing is ever found.
fn listed_in_vain(size: u64, old_size: u64) -> u64 {
    let mut search = Search::new(0, size, old_size, 1024);
    let (mut listed, mut start) = (0, 0);
    while start < size {
        let end = search.window_end(start);
        let needed = search.old_needed(end);
        listed += needed.saturating_sub(search.old.asked);
        search.old.asked = search.old.asked.max(needed);
        if let Some(to) = search.jump(start, 0, end - start) {
            search.jumped = true;
            search.shift = search.longer();
            search.old.asked = to;
            continue;
        }
        start = end;
    }
    listed
}

#[test]
fn a_small_file_has_little_of_a_large_old_one_read() {
    // A log that was cut: what it kept is at the end of the old one.
    assert!(listed_in_vain(2 * MIB, 100 * GIB) <= 16 * MIB);
    assert!(listed_in_vain(100 * MIB, 100 * GIB) <= 400 * MIB);
    // At most twice what the new file has, and a few windows.
    for (size, old_size) in [(GIB, GIB + 1), (GIB, 3 * GIB), (3 * GIB, GIB)] {
        let listed = listed_in_vain(size, old_size);
        assert!(listed <= 2 * size.min(old_size) + 512 * MIB, "{listed}");
    }
}

#[test]
fn windows_end_where_blocks_do() {
    let search = Search::new(5 * MIB, 3 * GIB + 5, GIB, 1024);
    assert_eq!(search.window, 64 * MIB);
    assert_eq!(search.window_end(5 * MIB), 64 * MIB);
    assert_eq!(search.window_end(64 * MIB), 128 * MIB);
    assert_eq!(search.window_end(3 * GIB), 3 * GIB + 5);
    assert_eq!(Search::new(0, 3 * MIB, MIB, 1024).window, 4 * MIB);
    let size = 100 * MIB + 5;
    let missing = [
        (10, 20),
        (3 * UNIT + 1, 30 * UNIT + 7),
        (40 * UNIT, 41 * UNIT),
        (size - MIB, size),
    ];
    let (mut short, long) = divide(&missing, size);
    let last = (size - MIB).next_multiple_of(UNIT);
    assert_eq!(long, [(4 * UNIT, 30 * UNIT), (last, size)]);
    // Together they are what was missing.
    short.extend(&long);
    short.sort_unstable();
    let mut joined = Vec::new();
    for (start, end) in short {
        chunks::add_range(&mut joined, start, end);
    }
    assert_eq!(joined, missing);
}

/// A search that goes on for another one does not know what was inserted
/// before.
#[test]
fn a_search_from_the_middle_looks_before_its_place() {
    let begins = |from, size, old_size| Search::new(from, size, old_size, 1024).old.begins;
    assert_eq!(begins(GIB, 2 * GIB + 5 * MIB, 2 * GIB), Some(GIB - 5 * MIB));
    assert_eq!(begins(0, 2 * GIB + 5 * MIB, 2 * GIB), Some(0));
    assert_eq!(begins(GIB, 2 * GIB, 2 * GIB + 5 * MIB), Some(GIB));
    // Not all of what was inserted, if that is much.
    assert_eq!(begins(3 * GIB, 6 * GIB, 4 * GIB), Some(3 * GIB - 256 * MIB));
}

#[test]
fn pieces_go_in_requests_of_a_bounded_size() {
    let many: Vec<_> = (0..5000).map(|i| (i * 100, i * 100 + 50)).collect();
    let mut all = Vec::new();
    for (batch, bytes) in batches(&[&many[..], &[(MIB, 4 * MIB + 9)]].concat()) {
        assert!(batch.len() <= chunks::PIECES && bytes <= chunks::PIECES_BYTES);
        assert_eq!(
            batch.iter().map(|part| u64::from(part.1)).sum::<u64>(),
            bytes
        );
        all.extend(batch);
    }
    assert_eq!(all[..5000].iter().map(|part| part.0).collect::<Vec<_>>(), {
        many.iter().map(|part| part.0).collect::<Vec<_>>()
    });
    assert_eq!(
        all[5000..].iter().map(|p| u64::from(p.1)).sum::<u64>(),
        3 * MIB + 9
    );
}

#[test]
fn a_unit_answers_for_what_it_did_not_give_away() {
    let unit = |given| Unit {
        start: 10 * UNIT,
        end: 20 * UNIT,
        given,
        waiting: 0,
        reused: 0,
        sent: 0,
        again: false,
    };
    assert_eq!(unit(vec![]).own(), [(10 * UNIT, 20 * UNIT)]);
    let given = vec![(10 * UNIT, 12 * UNIT), (15 * UNIT, 20 * UNIT)];
    assert_eq!(unit(given).own(), [(12 * UNIT, 15 * UNIT)]);
    assert!(unit(vec![(10 * UNIT, 20 * UNIT)]).own().is_empty());
}

#[test]
fn one_shared_run_does_not_keep_the_search_going() {
    let mut search = Search::new(0, 100 * GIB, 100 * GIB + 1, 1024);
    // Two unrelated files with some zeros each.
    for found in [600_000, 0, 0] {
        search.judged.push_back((found, 64 * MIB));
        assert!(!search.brings_little(), "too early to tell");
    }
    search.judged.push_back((600_000, 64 * MIB));
    assert!(search.brings_little());
    assert_eq!(search.windows_ahead(), WINDOWS_AHEAD);
    search.judged.pop_front();
    search.judged.push_back((64 * MIB, 64 * MIB));
    assert!(!search.brings_little());
    assert_eq!(search.windows_ahead(), MORE_WINDOWS_AHEAD);
}

/// A connection that answers with what the test gives it.
struct Answers(VecDeque<Response>);

impl Conn for Answers {
    fn send(&mut self, _: Request) -> Result<()> {
        Ok(())
    }
    fn recv(&mut self) -> Result<Response> {
        self.0.pop_front().context("no answer left")
    }
    fn scan(
        &mut self,
        _: &[u8],
        _: Option<&RegisteredPath>,
        _: bool,
        _: &[String],
        _: bool,
        _: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        _: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        _: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        unreachable!()
    }
    fn native_remove(
        &mut self,
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: &[NativeRemoveSelection],
        _: bool,
        _: bool,
        _: usize,
        _: &mut dyn FnMut(Vec<String>) -> Result<()>,
        _: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        unreachable!()
    }
}

fn worker(source: Vec<Response>) -> (Worker, WorkerJob) {
    let sched = Arc::new(Sched::new(65536, MIB));
    sched.push_file(crate::sched::tests::test_job(b"file", 8 * MIB));
    let job = sched.jobs.lock().unwrap().snapshot(0);
    let unused = Arc::new(Mutex::new(Default::default()));
    let mut worker = super::super::tests::pipeline_worker(&sched, &unused, &unused, true);
    worker.src = Box::new(Answers(source.into()));
    worker.dst = Box::new(Answers(VecDeque::new()));
    (worker, job)
}

fn search_with(expected: Option<FromDestination>) -> Search {
    let mut search = Search::new(0, 8 * MIB, 8 * MIB + 5, 1024);
    search.units.push_back(Unit {
        start: 0,
        end: 8 * MIB,
        given: Vec::new(),
        waiting: 2,
        reused: 0,
        sent: 0,
        again: false,
    });
    search.destination.extend(expected);
    search
}

/// Such a reply means that the two sides no longer agree on what was asked, so
/// the connection must not serve another file.
#[test]
fn replies_that_do_not_match_end_the_copy() {
    let (mut worker, job) = worker(Vec::new());
    let found = || vec![(0, 100), (200, 300)];
    let seeded = |parts| Response::MovedSeeded(parts);
    let mut fatal = |expected, reply| {
        let mut search = search_with(expected);
        let error = worker
            .take_destination(&job, 0, &mut search, reply)
            .unwrap_err();
        assert!(error.is::<RangeReplyMismatch>(), "{error:#}");
    };
    fatal(None, Response::Ok);
    fatal(Some(FromDestination::Staged), Response::Ok);
    fatal(Some(FromDestination::List { to: MIB }), Response::Ok);
    let written = FromDestination::Written { unit: 0, bytes: 0 };
    fatal(Some(written), seeded(vec![]));
    for changed in [
        vec![(0, 101)],
        vec![(150, 160)],
        vec![(50, 50)],
        vec![(0, 50), (0, 50)],
        vec![(200, 250), (0, 50)],
    ] {
        let expected = FromDestination::Seeded {
            unit: 0,
            found: found(),
        };
        fatal(Some(expected), seeded(changed));
    }
    let expected = FromDestination::Seeded {
        unit: 0,
        found: found(),
    };
    fatal(Some(expected), Response::Ok);
    let mut search = search_with(Some(FromDestination::Seeded {
        unit: 0,
        found: found(),
    }));
    worker
        .take_destination(&job, 0, &mut search, seeded(vec![]))
        .unwrap();
    assert_eq!(search.unit(0).reused, 200);
}

#[test]
fn a_list_that_does_not_cover_its_window_ends_the_search() {
    let list = |start, lens: &[u32]| Response::Chunks {
        start,
        chunks: lens
            .iter()
            .map(|&len| Chunk {
                len,
                digest: [0; 32],
            })
            .collect(),
    };
    let whole = 8 * MIB as u32;
    for (reply, goes_on) in [
        (list(0, &[whole]), true),
        (list(0, &[whole - 1]), false),
        (list(0, &[whole, 1]), false),
        (list(1, &[whole - 1]), false),
        (list(0, &[]), false),
        (Response::Err("gone".into()), false),
    ] {
        let (mut worker, job) = worker(vec![reply]);
        let mut search = search_with(None);
        search.source.push_back(FromSource::List);
        worker.take_source(&job, 0, &mut search).unwrap();
        assert_eq!(!search.stopped, goes_on);
        assert_eq!(search.new.known, if goes_on { 8 * MIB } else { 0 });
    }
    let pieces = |data: &[u8]| Response::Pieces {
        hash: [0; 32],
        data: data.to_vec().into(),
    };
    let expected = || FromSource::Pieces {
        unit: 0,
        ranges: vec![(0, 4)],
        bytes: 4,
    };
    for reply in [pieces(b"abc"), pieces(b"abcde"), Response::Ok] {
        let (mut worker, job) = worker(vec![reply]);
        let mut search = search_with(None);
        search.reading = 4;
        search.source.push_back(expected());
        let error = worker.take_source(&job, 0, &mut search).unwrap_err();
        assert!(error.is::<RangeReplyMismatch>(), "{error:#}");
    }
}
