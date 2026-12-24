//! Filling a staged file with contents that probably moved inside the file it
//! replaces (`transfer::moved`).

use super::*;
use crate::chunks::{self, Part, Piece, Sizes};

const COPY_BYTES: u64 = 1 << 20;

impl FsOps {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn list_chunks(
        &mut self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        attempt: u32,
        old: bool,
        (from, to): (u64, u64),
        sizes: Sizes,
    ) -> Result<Vec<Part>> {
        anyhow::ensure!(
            sizes.valid()
                && !self.whole_unit_writes
                && to.saturating_sub(from) <= chunks::MOST_LISTED,
            "invalid request for chunks"
        );
        let stop = self.stop.clone();
        let stopped = || stop.is_set();
        let listed = if old {
            let target = self.destination_mutation_target(path)?;
            let file = target.root.open_regular_read(&target.relative)?;
            chunks::list(&file, sizes, (from, to), &stopped)
        } else {
            let reader = self.source_reader(&resolve(path), source, attempt)?;
            chunks::list(reader.file(), sizes, (from, to), &stopped)
        };
        stop.check()?;
        Ok(listed?)
    }

    /// `Request::SeedMoved`.
    pub(super) fn seed_moved(
        &mut self,
        path: &[u8],
        copy_id: &CopyId,
        attempt: u32,
        (window, fill): ((u64, u64), bool),
        pieces: &[Piece],
    ) -> Result<()> {
        anyhow::ensure!(!self.whole_unit_writes, "invalid request to move contents");
        let target = self.destination_mutation_target(path)?;
        let stage = stages::get(stages::of(self.stage_scope, &target, copy_id, false))?
            .context("no output to move contents to")?;
        #[cfg(debug_assertions)]
        anyhow::ensure!(
            std::env::var("SYQ_TEST_SPOIL_SEARCH").as_deref() != Ok("refuse"),
            "test refusal to move contents"
        );
        #[cfg(debug_assertions)]
        let pieces = &spoilt_for_test(pieces, window)[..];
        let old = target.root.open_regular_read(&target.relative)?;
        anyhow::ensure!(
            SeedAccess::new(&stage.file).admits(&old),
            "the output could be read by more users than the existing file"
        );
        let metadata = old.metadata()?;
        let sparse = self.sparse || metadata.blocks().saturating_mul(512) < metadata.len();
        // A source must not have the short end of the old file hashed.
        let same = metadata.len() / chunks::BLOCK * chunks::BLOCK;
        let mut buffer = Vec::new();
        let mut copy = |ops: &mut Self, piece: Piece| -> Result<()> {
            for at in (0..piece.len).step_by(COPY_BYTES as usize) {
                ops.stop.check()?;
                buffer.resize(COPY_BYTES.min(piece.len - at) as usize, 0);
                old.read_exact_at(&mut buffer, piece.from.saturating_add(at))
                    .context("read contents to reuse")?;
                let target = PartialTarget { path, id: copy_id };
                let to = piece.to.saturating_add(at);
                ops.write_range_bytes(target, false, attempt, to, &buffer, sparse)?;
            }
            Ok(())
        };
        let mut at = window.0;
        for &piece in pieces {
            let end = piece.to.saturating_add(piece.len);
            anyhow::ensure!(
                window.0 <= piece.to && end <= window.1,
                "contents to reuse are outside the part to fill"
            );
            if fill && at < piece.to.min(same) {
                copy(self, in_place(at, piece.to.min(same)))?;
            }
            copy(self, piece)?;
            at = at.max(end);
        }
        if fill && at < window.1.min(same) {
            copy(self, in_place(at, window.1.min(same)))?;
        }
        Ok(())
    }
}

fn in_place(start: u64, end: u64) -> Piece {
    Piece {
        to: start,
        from: start,
        len: end - start,
    }
}

/// Mislead the copy as a search that is wrong would: with contents from other
/// places, only some of them, or none, though it says that they are there.
#[cfg(debug_assertions)]
fn spoilt_for_test(pieces: &[Piece], window: (u64, u64)) -> Vec<Piece> {
    let mut pieces = pieces.to_vec();
    match std::env::var("SYQ_TEST_SPOIL_SEARCH").as_deref() {
        Ok("places") => {
            for piece in &mut pieces {
                piece.from = piece.from.saturating_sub(4096);
            }
        }
        Ok("order") => {
            let from: Vec<u64> = pieces.iter().rev().map(|piece| piece.from).collect();
            for (piece, from) in pieces.iter_mut().zip(from) {
                piece.from = from / 3;
            }
        }
        Ok("half") => pieces.truncate(pieces.len() / 2),
        Ok("ends") => {
            for piece in &mut pieces {
                piece.len = piece.len.div_ceil(3);
            }
        }
        Ok("window") if (window.0 / (64 << 20)).is_multiple_of(2) => pieces.clear(),
        _ => {}
    }
    pieces
}
