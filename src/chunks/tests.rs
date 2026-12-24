use super::*;

const SIZES: Sizes = Sizes {
    least: 1024,
    average: 4096,
};

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}

fn with_cutter<T>(bytes: &[u8], sizes: Sizes, run: impl FnOnce(Cutter<'_>) -> T) -> T {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("file");
    std::fs::write(&path, bytes).unwrap();
    let file = File::open(path).unwrap();
    run(Cutter {
        file: &file,
        sizes,
        algorithm: HashAlgorithm::Blake3,
        stopped: &|| false,
    })
}

fn listed(bytes: &[u8], sizes: Sizes) -> Vec<Chunk> {
    with_cutter(bytes, sizes, |cutter| {
        cutter.list(0, bytes.len() as u64).unwrap()
    })
}

fn placed(chunks: Vec<Chunk>) -> Vec<(u64, Chunk)> {
    let mut at = 0;
    let place = |chunk: Chunk| {
        at += u64::from(chunk.len);
        (at - u64::from(chunk.len), chunk)
    };
    chunks.into_iter().map(place).collect()
}

/// Put `new` together in windows, as a copy does, and return the bytes it had
/// to send.
fn rebuild(old: &[u8], new: &[u8], sizes: Sizes) -> u64 {
    let mut table = Table::default();
    table.add(0, &listed(old, sizes));
    let chunks = placed(listed(new, sizes));
    let mut built = vec![0; new.len()];
    let mut sent = 0;
    let window = (new.len() / 3).max(1);
    for start in (0..new.len()).step_by(window) {
        let part = (start as u64, (start + window).min(new.len()) as u64);
        let reuse = find(&table, chunks.iter().cloned(), part, sizes.least);
        let mut found = Vec::new();
        for piece in &reuse.pieces {
            let mut to = piece.to;
            for (from, len, _) in table.run(piece.from, piece.count).unwrap() {
                let end = to + u64::from(len);
                let clip = (to.max(part.0), end.min(part.1));
                let from = from + clip.0 - to;
                let len = (clip.1 - clip.0) as usize;
                built[clip.0 as usize..clip.1 as usize]
                    .copy_from_slice(&old[from as usize..from as usize + len]);
                add_range(&mut found, clip.0, clip.1);
                to = end;
            }
        }
        assert_eq!(found, reuse.found);
        for &(start, end) in &reuse.missing {
            let range = start as usize..end as usize;
            built[range.clone()].copy_from_slice(&new[range]);
        }
        // Each byte comes from one place.
        let mut all = [reuse.found, reuse.missing.clone()].concat();
        all.sort_unstable();
        let mut at = part.0;
        for (start, end) in all {
            assert!(start == at && end > start);
            at = end;
        }
        assert_eq!(at, part.1);
        sent += bytes(&reuse.missing);
    }
    assert!(built == new);
    sent
}

#[test]
fn chunks_keep_to_their_sizes_and_cover_the_file() {
    for bytes in [noise(3 << 20, 9), vec![0; 1 << 20], noise(500, 3), vec![]] {
        let chunks = listed(&bytes, SIZES);
        let total: usize = chunks.iter().map(|chunk| chunk.len as usize).sum();
        assert_eq!(total, bytes.len());
        for (i, chunk) in chunks.iter().enumerate() {
            assert!(chunk.len as usize <= SIZES.most());
            assert!(chunk.len >= SIZES.least || i + 1 == chunks.len());
        }
    }
    let mean = (8 << 20) / listed(&noise(8 << 20, 5), SIZES).len();
    assert!((2048..8192).contains(&mean), "{mean}");
}

#[test]
fn changes_anywhere_send_only_the_chunks_around_them() {
    let old = noise(6 << 20, 1);
    let most = SIZES.most() as u64;
    let inserted = [&old[..100], b"new", &old[100..]].concat();
    assert!(rebuild(&old, &inserted, SIZES) <= 2 * most);
    let removed = [&old[..1 << 20], &old[(1 << 20) + 12_345..]].concat();
    assert!(rebuild(&old, &removed, SIZES) <= 2 * most);
    let appended = [&old[..], &noise(50_000, 2)].concat();
    assert!(rebuild(&old, &appended, SIZES) <= 50_000 + 2 * most);
    let swapped = [&old[3 << 20..], &old[..3 << 20]].concat();
    assert!(rebuild(&old, &swapped, SIZES) <= 4 * most);
    assert_eq!(rebuild(&old, &old, SIZES), 0);
    let other = noise(1 << 20, 77);
    assert_eq!(rebuild(&old, &other, SIZES), 1 << 20);
}

/// However many threads and requests it takes, a file has one list of chunks.
/// Otherwise something of each part would be sent again.
#[test]
fn a_file_is_cut_alike_in_any_parts() {
    let large = Sizes {
        least: 65536,
        average: 131_072,
    };
    let half = [vec![7; 9 << 20], noise(9 << 20, 3)].concat();
    for (bytes, sizes) in [
        (noise((SEGMENT * 2 + 12_345) as usize, 4), SIZES),
        (noise((SEGMENT * 3) as usize, 5), large),
        (half, SIZES),
        (vec![0; (SEGMENT + 999) as usize], large),
    ] {
        with_cutter(&bytes, sizes, |cutter| {
            let len = bytes.len() as u64;
            let whole = cutter.chain(0, len, len, &mut Vec::new()).unwrap();
            assert!(cutter.list(0, len).unwrap() == whole);
            let mut parts = Vec::new();
            let mut at = 0;
            for to in (0..=len).step_by(5 << 20).skip(1).chain([len]) {
                let part = cutter.list(at, to).unwrap();
                at += part.iter().map(|c| u64::from(c.len)).sum::<u64>();
                assert!(at >= to);
                parts.extend(part);
            }
            assert!(parts == whole);
        });
    }
}

#[test]
fn large_chunks_cost_no_more_than_the_ones_around_a_change() {
    let sizes = Sizes::for_file(100 << 30, 65536);
    let old = noise((SEGMENT * 3) as usize, 6);
    let new = [b"8 bytes.", &old[..]].concat();
    assert!(rebuild(&old, &new, sizes) <= 2 * sizes.most() as u64);
    let new = [&noise(5 << 20, 7), &old[..]].concat();
    assert!(rebuild(&old, &new, sizes) <= (5 << 20) + 2 * sizes.most() as u64);
}

#[test]
fn repeated_contents_are_found() {
    let page = noise(20_000, 8);
    let repeated = page.repeat(100);
    let longer = [&page[..700], &repeated[..]].concat();
    assert!(rebuild(&repeated, &longer, SIZES) <= 4 * SIZES.most() as u64);
}

fn chunk(byte: u8, len: u32) -> Chunk {
    Chunk {
        len,
        digest: [byte; 32],
    }
}

#[test]
fn short_chunks_are_never_found() {
    let mut old = Table::default();
    old.add(0, &[chunk(1, 5000), chunk(3, 5000), chunk(4, 20)]);
    let missing = |new: Vec<Chunk>| {
        let len = new.iter().map(|c| u64::from(c.len)).sum();
        find(&old, placed(new), (0, len), 1024).missing
    };
    // A source could otherwise try what the last bytes of the old file are.
    assert_eq!(missing(vec![chunk(1, 5000), chunk(4, 20)]), [(5000, 5020)]);
    assert_eq!(missing(vec![chunk(4, 20), chunk(3, 5000)]), [(0, 20)]);
    // The same digest for another length is not the same chunk.
    assert_eq!(missing(vec![chunk(1, 4999)]), [(0, 4999)]);
    assert_eq!(missing(vec![chunk(1, 5000)]), []);
}

#[test]
fn a_table_forgets_what_lies_before() {
    let mut table = Table::default();
    table.add(0, &[chunk(1, 10), chunk(2, 10), chunk(1, 10)]);
    table.add(50, &[chunk(3, 10)]);
    assert_eq!(
        (table.len(), table.last(1), table.last(4)),
        (4, Some(50), Some(0))
    );
    assert_eq!(table.run(0, 3).unwrap().len(), 3);
    // There is a gap, or no chunk begins there.
    assert!(table.run(20, 2).is_none() && table.run(5, 1).is_none());
    table.forget(10);
    assert!(table.run(0, 1).is_none());
    // An equal chunk further on is still found.
    assert_eq!(table.find(&chunk(1, 10), None), Some(20));
    table.forget(50);
    assert_eq!(table.find(&chunk(1, 10), None), None);
    assert_eq!((table.len(), table.places.len()), (1, 1));
}

#[test]
fn sizes_follow_the_file_and_stay_valid() {
    for least in [1024, 65536] {
        for len in [0, 1 << 20, 100 << 20, 1 << 30, 1 << 40, u64::MAX / 2] {
            let sizes = Sizes::for_file(len, least);
            assert!(sizes.valid() && sizes.least >= least, "{len} {sizes:?}");
        }
    }
    assert_eq!(Sizes::for_file(1 << 20, 1024), SIZES);
    assert_eq!(Sizes::for_file(1 << 30, 1024).average, 32768);
    // Larger ones would cost more around each change than they save.
    assert_eq!(Sizes::for_file(1 << 40, 1024).average, 65536);
    assert_eq!(Sizes::for_file(1 << 40, 65536).average, 131_072);
    let bad = |least, average| !Sizes { least, average }.valid();
    assert!(bad(0, 4096) && bad(8192, 4096) && bad(1024, 5000) && bad(1024, 1024));
}

#[test]
fn only_a_changed_old_end_seems_moved() {
    // `ends` blocks at the old end differ, and before them one in ten.
    let compared = |held: usize, ends: usize, added: usize| {
        let matching: Vec<bool> = (0..held + added)
            .map(|i| i < held - ends && i % 10 != 9)
            .collect();
        seem_moved(&matching, held, 64 << 10)
    };
    // It grew, or was changed in place, also at its end.
    assert!(!compared(1000, 0, 500));
    assert!(!compared(1000, 1, 500));
    assert!(!compared(1000, 20, 0));
    // So little is sent sooner than it is found.
    assert!(!compared(100, 14, 100));
    // Something was inserted, or removed.
    assert!(compared(1000, 400, 1));
    assert!(compared(1000, 40, 0));
    assert!(compared(20, 20, 0));
    assert!(!seem_moved(&[], 0, 64 << 10));
    assert!(!seem_moved(&[false], 2, 1 << 30));
}
