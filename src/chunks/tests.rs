use super::*;
use std::io::Write as _;

const SIZES: Sizes = Sizes {
    least: 1024,
    average: 4096,
};

fn random(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let words = std::iter::repeat_with(|| {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB)
    });
    let bytes = words.flat_map(|z| (z ^ (z >> 31)).to_le_bytes());
    bytes.take(len).collect()
}

fn listed(data: &[u8], sizes: Sizes, span: (u64, u64)) -> Vec<Part> {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(data).unwrap();
    list(&file, sizes, span, &|| false).unwrap()
}

fn all(data: &[u8]) -> Vec<Part> {
    listed(data, SIZES, (0, u64::MAX / 2))
}

fn ends(parts: &[Part]) -> Vec<u64> {
    let places = parts.iter().flat_map(Part::places);
    places.map(|(at, c)| at + u64::from(c.len)).collect()
}

#[test]
fn chunks_cover_a_file_and_keep_to_their_sizes() {
    for len in [0, 1, 1023, 1024, 5000, 100_000, 3 << 20] {
        let data = random(len, 1);
        let parts = all(&data);
        let mut at = 0;
        for (start, chunk) in parts.iter().flat_map(Part::places) {
            assert_eq!(start, at);
            at += u64::from(chunk.len);
            let last = at == len as u64;
            assert!(chunk.len <= 4 * 4096 && (last || chunk.len >= 1024));
        }
        assert_eq!(at, len as u64);
    }
    let count = ends(&all(&random(4 << 20, 2))).len();
    assert!((500..2000).contains(&count), "{count}");
}

/// Neither where a list begins nor how it is divided makes a difference, but
/// for the chunk around a border now and then.
#[test]
fn lists_agree_wherever_they_begin() {
    let data = random((2 * SEGMENT + SEGMENT / 2) as usize, 3);
    let whole = ends(&all(&data));
    assert_eq!(all(&data).len(), 3);
    // The segments follow each other without a gap, and none comes twice.
    assert!(whole.is_sorted_by(|a, b| a < b));
    assert_eq!(whole.last(), Some(&(data.len() as u64)));
    let known: std::collections::HashSet<_> = whole.iter().collect();
    let mut strange = 0;
    for from in (0..60).map(|i| i * 77_777) {
        let part = ends(&listed(&data, SIZES, (from, from + 500_000)));
        assert!(part[0] > from && part[0] <= from + 4 * 4096);
        strange += part.iter().filter(|end| !known.contains(end)).count();
    }
    assert!(strange <= 4, "{strange}");
}

#[test]
fn a_file_that_ends_early_or_a_stop_ends_a_list() {
    let data = random(50_000, 4);
    assert!(listed(&data, SIZES, (50_000, 90_000)).is_empty());
    assert_eq!(ends(&listed(&data, SIZES, (0, 90_000))), ends(&all(&data)));
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&data).unwrap();
    assert!(list(&file, SIZES, (0, 50_000), &|| true).is_err());
}

/// Fill what `find` returned with the bytes of the old file.
fn filled(pieces: &[Piece], old: &[u8], len: usize) -> Vec<Option<u8>> {
    let mut new = vec![None; len];
    for piece in pieces {
        for i in 0..piece.len {
            new[(piece.to + i) as usize] = Some(old[(piece.from + i) as usize]);
        }
    }
    new
}

#[test]
fn moved_contents_are_found_in_whole_blocks() {
    let old = random(3 << 20, 5);
    let mut new = old.clone();
    new.splice(100_000..100_000, random(777, 6));
    new.drain(1_000_000..1_010_000);
    new[2_000_000] ^= 1;
    let len = new.len() as u64;
    let (chunks, parts) = (all(&old), all(&new));
    let half = len / 2 / BLOCK * BLOCK;
    let pieces: Vec<Piece> = [(0, half), (half, len)]
        .into_iter()
        .flat_map(|window| {
            let pieces = find(chunks.iter(), &parts, window, 1024);
            assert!(pieces
                .iter()
                .all(|p| window.0 <= p.to && p.to + p.len <= window.1));
            pieces
        })
        .collect();
    let filled = filled(&pieces, &old, new.len());
    // Three changes, each in one block or two.
    let blocks = filled.chunks(BLOCK as usize);
    assert!(blocks.clone().filter(|b| b.contains(&None)).count() <= 6);
    for (block, new) in blocks.zip(new.chunks(BLOCK as usize)) {
        if block.contains(&None) {
            assert!(block.iter().all(Option::is_none), "only whole blocks");
        } else {
            assert!(block.iter().copied().eq(new.iter().copied().map(Some)));
        }
    }
}

/// Whoever lists the chunks could guess at the few bytes at the end of a file.
#[test]
fn a_short_chunk_is_never_found() {
    let old = random(3 * BLOCK as usize + 10, 7);
    let chunk = |at: usize, len: usize| Chunk {
        len: len as u32,
        hash: xxhash_rust::xxh3::xxh3_64(&old[at..at + len]),
    };
    let block = BLOCK as usize;
    let part = Part {
        start: 0,
        chunks: vec![
            chunk(0, block),
            chunk(block, 2 * block),
            chunk(3 * block, 10),
        ],
    };
    let window = (0, old.len() as u64);
    let found = find(
        [&part].into_iter(),
        std::slice::from_ref(&part),
        window,
        BLOCK as u32,
    );
    assert_eq!(
        found,
        [Piece {
            to: 0,
            from: 0,
            len: 3 * BLOCK
        }]
    );
    let found = find([&part].into_iter(), std::slice::from_ref(&part), window, 1);
    assert_eq!(found[0].len, old.len() as u64);
}

/// A list can come from a machine that is up to no good.
#[test]
fn strange_lists_do_no_harm() {
    let chunk = |len, hash| Chunk { len, hash };
    let old = Part {
        start: 0,
        chunks: (0..64).map(|i| chunk(1 << 16, i)).collect(),
    };
    let new = [
        Part {
            start: u64::MAX - 5,
            chunks: vec![chunk(u32::MAX, 1), chunk(1 << 16, 2)],
        },
        Part {
            start: 1 << 20,
            chunks: vec![chunk(1 << 16, 3), chunk(0, 0), chunk(1 << 16, 4)],
        },
        Part {
            start: 1,
            chunks: vec![chunk(1 << 16, 5); 3],
        },
    ];
    let window = (1 << 20, 2 << 20);
    for parts in [&new[..], &new[1..], &[new[2].clone(), new[1].clone()]] {
        for piece in find([&old].into_iter(), parts, window, 1) {
            assert!(window.0 <= piece.to && piece.to + piece.len <= window.1);
            assert!(piece.from + piece.len <= 64 << 16);
        }
    }
    // The same place again and again, in one list and in several.
    let again = |start: u64| Part {
        start,
        chunks: vec![chunk(4 << 16, 9), chunk(0, 1), chunk(4 << 16, 9)],
    };
    let old = Part {
        start: 0,
        chunks: vec![chunk(4 << 16, 9)],
    };
    let new: Vec<Part> = (0..1000).map(|i| again((1 << 20) + i % 7)).collect();
    let found = find([&old].into_iter(), &new, window, 1);
    let written: u64 = found.iter().map(|piece| piece.len).sum();
    assert!(written <= window.1 - window.0, "{written}");
}

#[test]
fn contents_seem_to_have_moved_if_nothing_matches_up_to_the_end() {
    let block = 65536;
    let same = |matching: &[(bool, usize)]| -> Vec<bool> {
        let parts = matching.iter();
        parts.flat_map(|&(same, n)| vec![same; n]).collect()
    };
    for (matching, held, moved) in [
        // An insertion near the start, and one near the end.
        (same(&[(true, 2), (false, 98)]), 100, true),
        (same(&[(true, 80), (false, 20)]), 100, true),
        // Changed in place, and grown.
        (same(&[(false, 50), (true, 50)]), 100, false),
        (same(&[(true, 100), (false, 60)]), 100, false),
        (same(&[(true, 95), (false, 5)]), 100, false),
        // A tail of a large file that is small beside it.
        (same(&[(true, 960), (false, 40)]), 1000, true),
        (same(&[(true, 980), (false, 20)]), 1000, false),
        (same(&[(false, 5)]), 9, false),
        (Vec::new(), 0, false),
    ] {
        assert_eq!(seem_moved(&matching, held, block), moved, "{held}");
    }
}
