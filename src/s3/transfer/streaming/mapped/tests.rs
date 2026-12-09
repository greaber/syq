use super::*;
use std::io::Cursor;

fn line(src: &str, dst: &str, more: &str) -> String {
    format!(
        r#"{{"src":{{"encoding":"utf-8","value":"{src}"}},"dst":{{"encoding":"utf-8","value":"{dst}"}}{more}}}
"#
    )
}

/// Lines that copy `a` to `count` paths.
fn lines(count: usize) -> String {
    (0..count)
        .map(|index| line("a", &format!("d/{index:05}"), r#","size":1"#))
        .collect()
}

/// What a reader hands over: the totals it gave, and the lines of its
/// entries.
#[derive(Debug, Default, PartialEq, Eq)]
struct Handed {
    totals: Vec<u64>,
    lines: Vec<u64>,
}

impl Handed {
    fn take(&mut self, read: Read) -> Result<()> {
        match read {
            Read::Total(total) => self.totals.push(total),
            Read::Entry(line, _) => self.lines.push(line),
            Read::End => unreachable!("the reader's thread says when it ended"),
        }
        Ok(())
    }
}

fn once(mapping: &str, window: usize) -> (Result<()>, Handed) {
    let mut handed = Handed::default();
    let read = read_once(
        Cursor::new(mapping.as_bytes()),
        window,
        &AtomicBool::new(false),
        |read| handed.take(read),
    );
    (read, handed)
}

fn twice(mapping: &str, window: usize) -> (Result<()>, Handed) {
    let mut handed = Handed::default();
    let read = read_twice(
        Cursor::new(mapping.as_bytes()),
        window,
        &AtomicBool::new(false),
        |read| handed.take(read),
    );
    (read, handed)
}

#[test]
fn a_mapping_within_the_window_is_checked_whole_before_any_entry_is_handed_over() {
    for read in [once, twice] {
        // Blank lines are passed over, and keep their numbers.
        let mapping = format!("{}\n{}", lines(3), lines(2).replace("d/", "e/"));
        let (result, handed) = read(&mapping, 8);
        result.unwrap();
        assert_eq!(handed.totals, [5]);
        assert_eq!(handed.lines, [1, 2, 3, 5, 6]);

        for (bad, error) in [
            ("{\n".to_owned(), "--mapping line 4: "),
            (line("a", "../up", ""), "--mapping line 4: dst path"),
            (line("a", "d/00000", ""), "--mapping line 4: duplicate destination d/00000"),
            (
                line("a", "d/00001/under", ""),
                "--mapping line 4: destination ancestor d/00001 of d/00001/under is mapped with kind \"file\", not dir",
            ),
            (
                line("a", "h", r#","expected_hash":{"algorithm":"md5","value":"900150983cd24fb0d6963f7d28e17f72"}"#),
                "mapping expected hashes require reading object contents",
            ),
        ] {
            let mapping = lines(3).replace(r#""size":1"#, r#""size":1,"kind":"file""#) + &bad;
            let (result, handed) = read(&mapping, 8);
            let message = format!("{:#}", result.unwrap_err());
            assert!(message.contains(error), "{message}");
            assert_eq!(handed, Handed::default(), "{error}");
        }
    }
}

#[test]
fn a_file_is_checked_to_its_end_however_long_and_then_read_again() {
    // Longer than the window, with a line that is no entry at its end.
    let (result, handed) = twice(&(lines(40) + "no entry\n"), 8);
    assert!(format!("{:#}", result.unwrap_err()).contains("--mapping line 41: "));
    assert_eq!(handed, Handed::default());

    let (result, handed) = twice(&lines(40), 8);
    result.unwrap();
    assert_eq!(handed.totals, [40]);
    assert_eq!(handed.lines, (1..=40).collect::<Vec<u64>>());
}

#[test]
fn input_read_once_is_handed_over_as_it_is_read_beyond_the_window() {
    // Within the window: nothing is handed over before the end.
    let (result, handed) = once(&(lines(8) + "no entry\n"), 8);
    assert!(result.is_err());
    assert_eq!(handed, Handed::default());

    // Beyond it: the entries read so far were handed over, and no total.
    let (result, handed) = once(&(lines(40) + "no entry\n"), 8);
    assert!(format!("{:#}", result.unwrap_err()).contains("--mapping line 41: "));
    assert!(handed.totals.is_empty());
    assert_eq!(handed.lines, (1..=40).collect::<Vec<u64>>());

    let (result, handed) = once(&lines(9), 8);
    result.unwrap();
    assert!(handed.totals.is_empty());
    assert_eq!(handed.lines.len(), 9);
}

#[test]
fn a_destination_is_found_twice_within_the_window_and_not_beyond_it() {
    for read in [once, twice] {
        let repeated = |apart: usize| {
            let mut all: Vec<String> = lines(40).lines().map(str::to_owned).collect();
            all[30] = all[30 - apart].clone();
            all.join("\n") + "\n"
        };
        // The window is the entries before the one in hand.
        let (result, _) = read(&repeated(8), 8);
        assert!(format!("{:#}", result.unwrap_err())
            .contains("--mapping line 31: duplicate destination d/00022"));
        let (result, _) = read(&repeated(9), 8);
        result.unwrap();
    }
}

#[test]
fn the_checks_hold_no_more_than_the_window() {
    let mut checks = Checks::new(16);
    for index in 0..10_000u64 {
        let entry = crate::mapping::parse_manifest_entry(
            line("a", &format!("d/{index:05}"), "").trim_end(),
        )
        .unwrap();
        checks.entry(index + 1, &entry).unwrap();
        assert!(checks.recent.len() <= 16 && checks.seen.len() <= 16);
    }
    assert!(checks.whole.is_none());
    checks.end().unwrap();
}

#[test]
fn reading_stops_when_the_copy_is_cancelled() {
    let cancelled = AtomicBool::new(false);
    let mut seen = 0;
    let result = read_once(Cursor::new(lines(100).as_bytes()), 8, &cancelled, |_| {
        seen += 1;
        cancelled.store(seen == 20, Relaxed);
        Ok(())
    });
    assert_eq!(result.unwrap_err().to_string(), "S3 copy cancelled");
    assert!(seen < 100);
}

#[test]
fn a_reader_waits_while_the_plan_has_all_it_takes_ahead() {
    // The reader hands entries to a queue of a few, and nothing takes
    // them: it reads no further than the window it holds and the queue.
    struct Counted<R>(R, Arc<AtomicUsize>);
    impl<R: std::io::Read> std::io::Read for Counted<R> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            // One line at a time, so that the count is of lines taken.
            let read = self.0.read(&mut buffer[..1])?;
            if buffer[..read] == [b'\n'] {
                self.1.fetch_add(1, Relaxed);
            }
            Ok(read)
        }
    }
    let read_lines = Arc::new(AtomicUsize::new(0));
    let (sender, mut receiver) = mpsc::channel(4);
    let mapping = lines(5_000);
    let counted = read_lines.clone();
    let reader = std::thread::spawn(move || {
        let input = std::io::BufReader::with_capacity(
            1,
            Counted(Cursor::new(mapping.into_bytes()), counted),
        );
        read_once(input, 8, &AtomicBool::new(false), |read| {
            sender
                .blocking_send(read)
                .map_err(|_| anyhow::anyhow!("S3 copy cancelled"))
        })
    });
    // It reads past the window, and then only as far as the queue holds.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while read_lines.load(Relaxed) < 9 {
        assert!(
            std::time::Instant::now() < deadline,
            "the reader never began"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(300));
    // The window's entries, those in the queue, and the one in hand.
    let ahead = read_lines.load(Relaxed);
    assert!(ahead <= 16, "{ahead} lines read ahead");
    let mut taken = 0;
    while receiver.blocking_recv().is_some() {
        taken += 1;
    }
    assert_eq!(taken, 5_000);
    reader.join().unwrap().unwrap();
}

#[test]
fn recent_claims_look_back_over_the_window() {
    // A file with something beneath it, among the entries still held.
    let mut recent = Recent::new(4);
    recent.claim("s/a", "d/a", false, false).unwrap();
    assert_eq!(
        recent
            .claim("s/b", "d/a/under", false, false)
            .unwrap_err()
            .to_string(),
        "file/directory collision at \"d/a\""
    );
    // A directory may hold others.
    let mut recent = Recent::new(4);
    recent.claim("s/a/", "d/a", true, false).unwrap();
    recent.claim("s/b", "d/a/under", false, false).unwrap();
    assert_eq!(
        recent
            .claim("s/c", "d/a/under", false, false)
            .unwrap_err()
            .to_string(),
        "multiple sources map to \"d/a/under\""
    );
    // Beyond the window the file is forgotten, and no more is held.
    let mut recent = Recent::new(4);
    recent.claim("s/a", "d/a", false, true).unwrap();
    for index in 0..1000 {
        recent
            .claim(&format!("s/{index}"), &format!("d/{index}"), false, true)
            .unwrap();
        assert!(recent.order.len() <= 5 && recent.claims.len() <= 5);
        assert!(recent.sources.len() <= 5 && recent.targets.len() <= 5);
    }
    recent.claim("s/z", "d/a/under", false, true).unwrap();
}

#[test]
fn one_bucket_is_not_read_and_written_at_one_key() {
    let overlap = "S3 source and destination paths overlap in the same bucket";
    // An object onto itself.
    let mut recent = Recent::new(8);
    assert_eq!(
        recent.claim("k", "k", false, true).unwrap_err().to_string(),
        overlap
    );
    // A key written that an earlier entry read, and one read that an
    // earlier entry wrote.
    let mut recent = Recent::new(8);
    recent.claim("a", "b", false, true).unwrap();
    assert_eq!(
        recent.claim("c", "a", false, true).unwrap_err().to_string(),
        overlap
    );
    assert_eq!(
        recent.claim("b", "d", false, true).unwrap_err().to_string(),
        overlap
    );
    // A marker is written at its path with a slash.
    let mut recent = Recent::new(8);
    recent.claim("m/", "n", true, true).unwrap();
    recent.claim("n", "o", false, true).unwrap();
    assert_eq!(
        recent.claim("n/", "p", true, true).unwrap_err().to_string(),
        overlap
    );
    // One object may be read for several destinations.
    let mut recent = Recent::new(8);
    recent.claim("a", "x", false, true).unwrap();
    recent.claim("a", "y", false, true).unwrap();
    // Two buckets share no key.
    let mut recent = Recent::new(8);
    recent.claim("k", "k", false, false).unwrap();
}

#[test]
fn refusals_stop_a_copy_that_nothing_has_accepted() {
    let refusal = || {
        Err(anyhow::Error::new(std::io::Error::other("refused"))
            .context(client::RequestFailure::refused_for_test("S3 HEAD")))
    };
    // Refused from the first object on: the copy stops.
    let refusals = Refusals::default();
    for _ in 1..REFUSALS {
        refusals.answered(&refusal()).unwrap();
    }
    let stopped = refusals.answered(&refusal()).unwrap_err().to_string();
    assert!(stopped.contains("storage refused each of the first 32 objects"));

    // Other failures say nothing of the copy as a whole.
    let refusals = Refusals::default();
    for _ in 0..REFUSALS * 4 {
        refusals
            .answered(&Err(anyhow::anyhow!("S3 copy source disappeared")))
            .unwrap();
    }
    // Once an object has been copied or found unchanged, a refusal is that
    // object's alone.
    for accepted in [Ok(Some(1)), Ok(None)] {
        let refusals = Refusals::default();
        for _ in 0..REFUSALS / 2 {
            refusals.answered(&refusal()).unwrap();
        }
        refusals.answered(&accepted).unwrap();
        for _ in 0..REFUSALS * 4 {
            refusals.answered(&refusal()).unwrap();
        }
    }
}
