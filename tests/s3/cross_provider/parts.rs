//! The parts of an object that is copied between services
//! (`s3::transfer::cross_copy`) are written while they are read, each on its
//! own. The object has three.
use super::resume::{big_copy, offsets_read, parts_written, PART};
use super::*;

fn wait_until(what: &str, ready: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !ready() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The body of the second part stops halfway, until the returned flag is set.
fn halt_second_part(source: &Store) -> Arc<AtomicBool> {
    let released = Arc::<AtomicBool>::default();
    source.faults.lock().unwrap().halt_range = Some((PART, released.clone()));
    released
}

#[test]
fn a_part_is_written_while_it_is_read_and_holds_up_no_other() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let released = halt_second_part(&source);
    let mut copy = big_copy(temp.path(), &source, &destination)
        .spawn_guarded()
        .unwrap();
    wait_until("the other parts wait for the second", || {
        let state = destination.state.lock().unwrap();
        let mut uploads = state.uploads.values();
        uploads.any(|upload| upload.parts.keys().eq(&[1, 3])) && state.arriving.contains(&2)
    });
    released.store(true, Ordering::SeqCst);
    assert!(copy.wait().unwrap().success());
    assert!(destination.object("backup", "big.bin").unwrap().body == big);
}

/// The rest of the part is asked for again, which is refused at first. The
/// write of the part does not notice, and has no retries.
#[test]
fn a_read_that_breaks_off_goes_on_where_it_was() {
    let big = big();
    // With one request at a time, the read has to get its turn back.
    for limit in [None, Some("--resource-limits=s3-requests=1")] {
        let temp = crate::test_support::tempdir().unwrap();
        let source = source_store(&big);
        let destination = Store::start("destination-key", &[]);
        let half = PART + PART / 2;
        {
            let mut faults = source.faults.lock().unwrap();
            faults.break_range_once = Some(PART);
            faults.refuse_range_once = Some(half);
        }
        let output = big_copy(temp.path(), &source, &destination)
            .env("SYQ_S3_RETRIES", "src=2|dst=0")
            .args(limit)
            .capture_output()
            .unwrap();
        assert!(output.status.success(), "{}", output_text(&output));
        assert!(destination.object("backup", "big.bin").unwrap().body == big);
        let read = [0, PART, half, half, 2 * PART];
        assert_eq!(offsets_read(&source.log()), read, "{limit:?}");
        assert_eq!(parts_written(&destination.log()), [1, 2, 3], "{limit:?}");
    }
}

/// While the source is stuck, the destination may close the connection. The
/// part is not sent again before all of it is there.
#[test]
fn a_write_that_is_cut_off_waits_for_the_whole_part() {
    let temp = crate::test_support::tempdir().unwrap();
    let big = big();
    let source = source_store(&big);
    let destination = Store::start("destination-key", &[]);
    let released = halt_second_part(&source);
    destination.faults.lock().unwrap().drop_part_once = Some(2);
    let mut copy = big_copy(temp.path(), &source, &destination)
        .env("SYQ_S3_RETRIES", "src=0|dst=1")
        .spawn_guarded()
        .unwrap();
    let attempts = || {
        let state = destination.state.lock().unwrap();
        state.arriving.iter().filter(|&&part| part == 2).count()
    };
    wait_until("the second part is not written", || attempts() > 0);
    // Longer than it takes to send it again.
    thread::sleep(Duration::from_secs(2));
    assert_eq!(attempts(), 1);
    released.store(true, Ordering::SeqCst);
    assert!(copy.wait().unwrap().success());
    assert_eq!(attempts(), 2);
    assert!(destination.object("backup", "big.bin").unwrap().body == big);
}

/// A service cannot have stored a part that it accepts before all of it was
/// sent.
#[test]
fn a_part_accepted_while_it_is_read_fails_the_copy() {
    let temp = crate::test_support::tempdir().unwrap();
    let source = source_store(&big());
    let destination = Store::start("destination-key", &[]);
    let released = halt_second_part(&source);
    destination.faults.lock().unwrap().accept_part_early = Some(2);
    let output = big_copy(temp.path(), &source, &destination)
        .capture_output()
        .unwrap();
    released.store(true, Ordering::SeqCst);
    let text = output_text(&output);
    assert_eq!(output.status.code(), Some(23), "{text}");
    assert!(text.contains("before all of it was sent"), "{text}");
    let state = destination.state.lock().unwrap();
    assert!(state.completions.is_empty());
    assert_eq!(state.aborted, ["big.bin"]);
}
