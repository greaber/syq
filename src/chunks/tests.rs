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

fn listed(bytes: &[u8], sizes: Sizes) -> Vec<Chunk> {
    let dir = crate::test_support::tempdir().unwrap();
    let path = dir.path().join("file");
    std::fs::write(&path, bytes).unwrap();
    let file = File::open(path).unwrap();
    list(
        &file,
        0,
        bytes.len() as u64,
        sizes,
        HashAlgorithm::Blake3,
        &|| false,
    )
    .unwrap()
}

/// Put `new` together as a copy does, and return the bytes it had to send.
fn rebuild(old: &[u8], new: &[u8], sizes: Sizes) -> u64 {
    let (old_chunks, new_chunks) = (listed(old, sizes), listed(new, sizes));
    let mut starts = Vec::new();
    let mut at = 0;
    for chunk in &old_chunks {
        starts.push(at);
        at += chunk.len as usize;
    }
    assert_eq!(at, old.len());
    let reuse = find(&old_chunks, &new_chunks, sizes.least);
    let mut built = vec![0; new.len()];
    let mut covered = 0;
    for (piece, len) in reuse.pieces.iter().zip(&reuse.lens) {
        let (from, to, len) = (
            starts[piece.first as usize],
            piece.to as usize,
            *len as usize,
        );
        built[to..to + len].copy_from_slice(&old[from..from + len]);
        covered += len;
    }
    let mut sent = 0;
    for &(start, end) in &reuse.missing {
        let (start, end) = (start as usize, end as usize);
        assert!(start < end);
        built[start..end].copy_from_slice(&new[start..end]);
        sent += end - start;
    }
    assert_eq!(covered + sent, new.len(), "each byte comes from one place");
    assert!(built == new);
    sent as u64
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

#[test]
fn segments_and_repeated_contents_are_put_together_in_order() {
    // More than one segment, listed by several threads.
    let old = noise((SEGMENT * 2 + 12_345) as usize, 4);
    let new = [b"x", &old[..]].concat();
    assert!(rebuild(&old, &new, SIZES) <= 6 * SIZES.most() as u64);
    let page = noise(20_000, 8);
    let repeated = page.repeat(100);
    let longer = [&page[..700], &repeated[..]].concat();
    assert!(rebuild(&repeated, &longer, SIZES) <= 4 * SIZES.most() as u64);
}

#[test]
fn short_chunks_are_found_only_where_both_files_end() {
    let chunk = |byte: u8, len| Chunk {
        len,
        digest: [byte; 32],
    };
    let old = [chunk(1, 5000), chunk(2, 10), chunk(3, 5000), chunk(4, 20)];
    let found = |new: &[Chunk]| find(&old, new, 1024).missing;
    // A source could otherwise try what a few bytes of the old file are.
    assert_eq!(found(&[chunk(2, 10), chunk(1, 5000)]), [(0, 10)]);
    assert_eq!(found(&[chunk(1, 5000), chunk(2, 10)]), [(5000, 5010)]);
    assert_eq!(
        found(&[chunk(1, 5000), chunk(2, 10), chunk(3, 5000)]),
        [(5000, 5010)]
    );
    assert_eq!(found(&[chunk(1, 5000), chunk(4, 20)]), []);
    // The same digest for another length is not the same chunk.
    assert_eq!(found(&[chunk(1, 4999)]), [(0, 4999)]);
}

#[test]
fn no_piece_is_larger_than_one_request_puts_in_place() {
    let chunks: Vec<Chunk> = (0..10u8)
        .map(|byte| Chunk {
            len: 15 << 20,
            digest: [byte; 32],
        })
        .collect();
    let reuse = find(&chunks, &chunks, 1024);
    assert_eq!(reuse.lens, [60 << 20, 60 << 20, 30 << 20]);
    assert_eq!(reuse.pieces[1].to, 60 << 20);
    assert_eq!((reuse.pieces[1].first, reuse.pieces[1].count), (4, 4));
    assert!(reuse.missing.is_empty());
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
