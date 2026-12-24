//! Reuse of contents that moved inside the file a copy replaces.

use super::*;
use crate::chunks::{self, Chunk, Cutter, Piece, Sizes, Table};

/// Most bytes read and written at once.
const COPY_BYTES: u64 = 1 << 20;
const THREADS: usize = 4;

/// The final file whose chunks are listed, and those that the sender may
/// still ask for.
pub(super) struct Basis {
    location: FileLocation,
    file: File,
    chunks: Table,
    /// Where the next list goes on.
    next: u64,
}

/// Chunks that follow each other in both files.
struct Run {
    to: u64,
    from: u64,
    chunks: Vec<(u32, ContentDigest)>,
}

/// What `Request::SeedMoved` asks for.
pub(super) struct Seed<'a> {
    pub window: (u64, u64),
    pub clear: bool,
    pub pieces: &'a [Piece],
}

impl FsOps {
    pub(super) fn read_pieces(
        &mut self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        attempt: u32,
        ranges: &[(u64, u32)],
    ) -> Result<Response> {
        let bytes: u64 = ranges.iter().map(|(_, len)| u64::from(*len)).sum();
        anyhow::ensure!(
            bytes <= chunks::PIECES_BYTES && ranges.len() <= chunks::PIECES,
            "too many pieces to read at once"
        );
        let path = resolve(path);
        let mut data = Vec::with_capacity(bytes as usize);
        let mut reader = self.source_reader(&path, source, attempt)?;
        for &(off, len) in ranges {
            let piece = reader
                .dense_block(off, len, false)
                .with_context(|| format!("read {} @{off}+{len}", path.display()))?;
            data.extend_from_slice(&piece);
        }
        Ok(Response::Pieces {
            hash: self.dense_range_hash(&data),
            data: data.into(),
        })
    }

    pub(super) fn write_pieces(
        &mut self,
        target: PartialTarget<'_>,
        attempt: u32,
        ranges: &[(u64, u32)],
        hash: ContentDigest,
        data: &[u8],
    ) -> Result<()> {
        self.check_payload(data, hash)?;
        let mut rest = data;
        for &(off, len) in ranges {
            let (piece, after) = rest
                .split_at_checked(len as usize)
                .context("pieces are shorter than their ranges")?;
            rest = after;
            let target = PartialTarget {
                path: target.path,
                id: target.id,
            };
            self.write_range_bytes(target, false, attempt, off, piece, self.sparse)?;
        }
        anyhow::ensure!(rest.is_empty(), "pieces are longer than their ranges");
        Ok(())
    }

    /// Returns where the first chunk starts, too.
    pub(super) fn list_chunks(
        &mut self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        hold: bool,
        (from, to): (Option<u64>, u64),
        sizes: Sizes,
    ) -> Result<(u64, Vec<Chunk>)> {
        anyhow::ensure!(
            sizes.valid() && !self.whole_unit_writes,
            "invalid chunk request"
        );
        let algorithm = self.hash_policy.algorithm;
        let stop = self.stop.clone();
        let list = |file: &File, next: Option<u64>| -> Result<(u64, Vec<Chunk>, u64)> {
            let from = from.or(next).context("no list to go on with")?;
            anyhow::ensure!(
                to.saturating_sub(from) <= chunks::WINDOW,
                "too many chunks to list at once"
            );
            let stopped = || stop.is_set();
            let cutter = Cutter {
                file,
                sizes,
                algorithm,
                stopped: &stopped,
            };
            let listed = cutter.list(from, to);
            stop.check()?;
            let listed = listed?;
            #[cfg(debug_assertions)]
            let listed = short_for_test(hold, from, listed);
            let next = from + listed.iter().map(|c| u64::from(c.len)).sum::<u64>();
            Ok((from, listed, next))
        };
        if !hold {
            let next = self
                .listed_source
                .take()
                .filter(|(listed, _)| listed == path)
                .map(|(_, next)| next);
            let file = match self.source_content_target(source)? {
                Some((_, target)) => {
                    open_registered_source(&target, self.inode_preservation.open_noatime)?
                }
                None => {
                    let file = open_existing_regular(&resolve(path), false)?;
                    crate::inode_metadata::prepare_read(
                        &file,
                        self.inode_preservation.open_noatime,
                    );
                    file
                }
            };
            let (start, listed, next) = list(&file, next)?;
            self.listed_source = Some((path.to_vec(), next));
            return Ok((start, listed));
        }
        let target = self.destination_mutation_target(path)?;
        let location = target.location();
        let mut basis = match self.moved_basis.take() {
            Some(basis) if basis.location == location => basis,
            _ => {
                anyhow::ensure!(from.is_some(), "no file is held to list its chunks");
                Basis {
                    location,
                    file: target.root.open_regular_read(&target.relative)?,
                    chunks: Table::default(),
                    next: 0,
                }
            }
        };
        let (start, listed, next) = list(&basis.file, Some(basis.next))?;
        basis.chunks.add(start, &listed);
        basis.next = next;
        self.moved_basis = Some(basis);
        Ok((start, listed))
    }

    /// Put chunks of the held file into a window of the output. Only bytes
    /// that hash as listed get there: they are part of the new contents, so
    /// the output may hold them whoever can read it. Returns what did not.
    pub(super) fn seed_moved(
        &mut self,
        target: PartialTarget<'_>,
        attempt: u32,
        seed: Seed<'_>,
    ) -> Result<Vec<(u64, u64)>> {
        let PartialTarget { path, id: copy_id } = target;
        let (start, end) = seed.window;
        if start == end {
            anyhow::ensure!(seed.pieces.is_empty(), "nowhere to put reused contents");
            return Ok(Vec::new());
        }
        let target = self.destination_mutation_target(path)?;
        let basis = self
            .moved_basis
            .as_ref()
            .filter(|basis| basis.location == target.location())
            .context("no file is held to reuse its chunks")?;
        let input = basis.file.try_clone()?;
        let mut runs: Vec<Run> = Vec::new();
        for piece in seed.pieces {
            let chunks = basis
                .chunks
                .run(piece.from, piece.count)
                .context("unknown chunks to reuse")?;
            let mut to = piece.to;
            let mut bytes = u64::MAX;
            for (from, len, digest) in chunks {
                bytes = bytes.saturating_add(u64::from(len));
                if bytes > COPY_BYTES {
                    bytes = u64::from(len);
                    runs.push(Run {
                        to,
                        from,
                        chunks: Vec::new(),
                    });
                }
                runs.last_mut()
                    .expect("pushed above")
                    .chunks
                    .push((len, digest));
                to = to.checked_add(u64::from(len)).context("invalid piece")?;
            }
        }
        let scope = self.stage_scope;
        let output = with_rooted_partial(&target, copy_id, |relative, label| {
            let held = stages::of(scope, &target, copy_id, false);
            let (file, _) = self.cached_held(label, held, relative, attempt)?;
            anyhow::ensure!(
                start < end && file.declared().is_some_and(|len| end <= len),
                "reused contents reach past the end of the file"
            );
            Ok(file.file().try_clone()?)
        })?
        .2;
        if seed.clear {
            clear(&output, start, end - start)?;
            #[cfg(debug_assertions)]
            record_test_event(
                "SYQ_TEST_WINDOWS_CLEARED",
                format_args!("clear {start} {end}"),
            )?;
        }
        let algorithm = self.hash_policy.algorithm;
        let stop = self.stop.clone();
        #[cfg(target_os = "linux")]
        let pace = writeback::Target::on_file(&output, output.metadata()?.dev());
        let next = std::sync::atomic::AtomicUsize::new(0);
        let work = || -> Result<Vec<(u64, u64)>> {
            let mut changed = Vec::new();
            let mut buffer = Vec::new();
            #[cfg(target_os = "linux")]
            let mut written = pace.map(writeback::Target::stream);
            while let Some(run) = runs.get(next.fetch_add(1, Relaxed)) {
                stop.check()?;
                let len: usize = run.chunks.iter().map(|(len, _)| *len as usize).sum();
                buffer.resize(len, 0);
                let mut at = 0;
                let same = input.read_exact_at(&mut buffer, run.from).is_ok()
                    && run.chunks.iter().all(|(len, digest)| {
                        let chunk = &buffer[at..at + *len as usize];
                        at += *len as usize;
                        algorithm.hash(chunk) == *digest
                    });
                let part = (run.to.max(start), (run.to + len as u64).min(end));
                if part.0 >= part.1 {
                    continue;
                }
                if !same {
                    changed.push(part);
                    continue;
                }
                let bytes = &buffer[(part.0 - run.to) as usize..(part.1 - run.to) as usize];
                output
                    .write_all_at(bytes, part.0)
                    .context("write reused contents")?;
                #[cfg(target_os = "linux")]
                if let Some(written) = &mut written {
                    written.piece(&output, bytes.len() as u64, false)?;
                }
            }
            #[cfg(target_os = "linux")]
            if let Some(mut written) = written {
                written.finish(&output)?;
            }
            Ok(changed)
        };
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| (n.get() / 2).clamp(1, THREADS))
            .min(runs.len());
        let mut changed = std::thread::scope(|scope| {
            // What a thread that could not be started would do, the others do.
            let others: Vec<_> = (1..threads)
                .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok())
                .collect();
            let mut changed = work();
            for other in others {
                let more = other
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                changed = changed.and_then(|mut changed| {
                    changed.extend(more?);
                    Ok(changed)
                });
            }
            changed
        })?;
        changed.sort_unstable();
        Ok(changed)
    }

    /// The sender asks for no chunk before `keep_from` again, nor for any if
    /// it is done.
    pub(super) fn forget_moved(&mut self, keep_from: u64, done: bool) {
        if done {
            self.moved_basis = None;
        } else if let Some(basis) = &mut self.moved_basis {
            basis.chunks.forget(keep_from);
        }
    }
}

/// List a source as if it had ended at an offset for a moment.
#[cfg(debug_assertions)]
fn short_for_test(hold: bool, from: u64, mut listed: Vec<Chunk>) -> Vec<Chunk> {
    let end = std::env::var("SYQ_TEST_SHORT_SOURCE_LIST").ok();
    if let Some(end) = end
        .filter(|_| !hold)
        .and_then(|end| end.parse::<u64>().ok())
    {
        let mut at = from;
        if from < end {
            listed.retain(|chunk| {
                at += u64::from(chunk.len);
                at <= end
            });
        }
    }
    listed
}

/// Take what a clone left there out of a window whose parts others choose. A
/// source could otherwise have a few old bytes hashed among its own.
fn clear(output: &File, start: u64, len: u64) -> Result<()> {
    use crate::sparse::HoleWrite;
    match HoleWrite::Punch.writer(output).gap(start, len) {
        Err(error) if crate::sparse::extent_unsupported(&error) => {
            HoleWrite::dense(output).writer(output).gap(start, len)
        }
        result => result,
    }
    .context("clear a part of the output")?;
    Ok(())
}
