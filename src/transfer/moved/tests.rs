use super::*;

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

#[test]
fn a_fast_network_nearby_is_not_worth_searching_for() {
    for (micros, speed, searches) in [
        (Some(200), None, false),
        (Some(200), Some(10_000), false),
        (Some(200), Some(1000), true),
        (None, None, false),
        (Some(5000), None, true),
        // What a card advertises says nothing about a long way.
        (Some(5000), Some(100_000), true),
    ] {
        let time = micros.map(Duration::from_micros);
        assert_eq!(slower_than_searching(time, speed), searches);
    }
}

fn search(from: u64, size: u64, old_size: u64) -> Search {
    Search::new(from, size, old_size, LEAST_CHUNK, size <= 32 * MIB)
}

/// Contents of a window that all come from elsewhere.
fn whole((start, end): Span, shift: i64) -> Vec<Piece> {
    vec![Piece {
        to: start,
        from: start.saturating_add_signed(shift),
        len: end - start,
    }]
}

/// Search a file of which `finds` tells what is found in a window. Returns the
/// windows, what is left, and how much of the old file is listed.
fn searched(
    mut search: Search,
    size: u64,
    finds: impl Fn(Span) -> Vec<Piece>,
) -> (Vec<Span>, Span, u64) {
    let mut left = (search.begin, size);
    let (mut windows, mut listed) = (Vec::new(), std::collections::BTreeSet::new());
    loop {
        while let Some(window) = search.next(&mut left) {
            listed.extend(search.segments(window));
            windows.push(window);
            search.judge(window, &finds(window));
        }
        if !search.turn() {
            return (windows, left, listed.len() as u64 * SEGMENT);
        }
    }
}

#[test]
fn a_search_that_finds_everything_covers_the_file_from_its_end() {
    for size in [3 * MIB + 7, 40 * MIB, 5 * GIB + 12_345] {
        let old = size - 100;
        let (windows, left, listed) = searched(search(0, size, old), size, |w| whole(w, -100));
        assert_eq!(left.0, left.1);
        assert_eq!(windows[0].1, size);
        assert!(windows.windows(2).all(|pair| pair[0].0 == pair[1].1));
        assert!(windows
            .iter()
            .all(|w| w.0.is_multiple_of(UNIT) && w.1 - w.0 < WINDOW + UNIT));
        assert!(listed <= old.next_multiple_of(SEGMENT));
    }
}

/// A rewritten file costs little, however large it and the old one are.
#[test]
fn a_search_in_vain_ends_soon() {
    for (size, old) in [
        (GIB, GIB + 1),
        (GIB, 100 * GIB),
        (100 * GIB, 10 * GIB),
        (2 * MIB, 100 * GIB),
    ] {
        let (windows, _, listed) = searched(search(0, size, old), size, |_| Vec::new());
        let new: u64 = windows.iter().map(|w| w.1 - w.0).sum();
        assert!(new <= 2 * FIRST_WINDOW + UNIT, "{size} {old}: {new}");
        assert!(listed <= 160 * MIB, "{size} {old}: {listed}");
    }
}

/// Once a search went well, it goes on over a part that is new, and expects
/// what comes behind that where the old file goes on.
#[test]
fn a_search_goes_on_over_a_part_that_is_new() {
    let (old, new) = (4 * GIB, 200 * MIB);
    let (size, at) = (old + new, 2 * GIB);
    let found = |(start, end): Span| {
        let mut pieces = Vec::new();
        if start < at {
            pieces.extend(whole((start, end.min(at)), 0));
        }
        if end > at + new {
            pieces.extend(whole((start.max(at + new), end), -(new as i64)));
        }
        pieces
    };
    let (_, left, listed) = searched(search(0, size, old), size, found);
    assert_eq!(left.0, left.1);
    assert_eq!(listed, old, "each part once");
}

#[test]
fn windows_begin_where_blocks_do() {
    let search = search(5 * UNIT, GIB + 5, GIB);
    let mut left = (5 * UNIT, GIB + 5);
    let first = search.next(&mut left).unwrap();
    assert_eq!(first.1, GIB + 5);
    assert_eq!(left, (5 * UNIT, first.0));
    assert!(first.0.is_multiple_of(UNIT) && first.1 - first.0 >= FIRST_WINDOW);
    // What is left at the end is taken whole.
    let mut left = (5 * UNIT, 7 * UNIT);
    assert_eq!(search.next(&mut left), Some((5 * UNIT, 7 * UNIT)));
    assert_eq!(search.next(&mut left), None);
}
