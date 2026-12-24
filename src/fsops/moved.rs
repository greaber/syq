//! Reuse of contents that moved inside the file a copy replaces.

use super::*;
use crate::chunks::{self, Piece, Sizes};

/// Most bytes read and written at once.
const COPY_BYTES: usize = 1 << 20;

/// The final file whose chunks were listed.
pub(super) struct Basis {
    location: FileLocation,
    file: File,
    /// Where each chunk starts, how long it is, and its digest.
    chunks: Vec<(u64, u32, ContentDigest)>,
    /// The output started as a clone of it.
    cloned: bool,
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

    pub(super) fn list_chunks(
        &mut self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        hold: bool,
        (off, len): (u64, u64),
        sizes: Sizes,
    ) -> Result<Vec<chunks::Chunk>> {
        anyhow::ensure!(
            sizes.valid()
                && len <= chunks::WINDOW
                && off.is_multiple_of(chunks::WINDOW)
                && !self.whole_unit_writes,
            "invalid chunk request"
        );
        let algorithm = self.hash_policy.algorithm;
        let stop = self.stop.clone();
        let list = |file: &File| -> Result<Vec<chunks::Chunk>> {
            let listed = chunks::list(file, off, len, sizes, algorithm, &|| stop.is_set());
            stop.check()?;
            Ok(listed?)
        };
        if !hold {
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
            return list(&file);
        }
        let target = self.destination_mutation_target(path)?;
        let location = target.location();
        let mut basis = match self.moved_basis.take() {
            Some(basis) if off > 0 && basis.location == location => basis,
            _ => {
                anyhow::ensure!(off == 0, "no file is held to list its chunks");
                Basis {
                    location,
                    file: target.root.open_regular_read(&target.relative)?,
                    chunks: Vec::new(),
                    cloned: false,
                }
            }
        };
        let listed = list(&basis.file)?;
        let mut at = off;
        for chunk in &listed {
            basis.chunks.push((at, chunk.len, chunk.digest));
            at += u64::from(chunk.len);
        }
        self.moved_basis = Some(basis);
        Ok(listed)
    }

    /// Only bytes that hash as listed get into the output. They are part of
    /// the new contents, so the output may hold them whoever can read it.
    pub(super) fn seed_moved(
        &mut self,
        target: PartialTarget<'_>,
        len: u64,
        attempt: u32,
        create: Option<bool>,
        pieces: &[Piece],
    ) -> Result<Vec<u32>> {
        let PartialTarget { path, id: copy_id } = target;
        let target = self.destination_mutation_target(path)?;
        let mut basis = self
            .moved_basis
            .take()
            .filter(|basis| basis.location == target.location())
            .context("no file is held to reuse its chunks")?;
        let result = self.seed_from(&mut basis, &target, copy_id, (len, attempt), create, pieces);
        self.moved_basis = Some(basis);
        result
    }

    fn seed_from(
        &mut self,
        basis: &mut Basis,
        target: &RootedTarget,
        copy_id: &CopyId,
        (len, attempt): (u64, u32),
        create: Option<bool>,
        pieces: &[Piece],
    ) -> Result<Vec<u32>> {
        let scope = self.stage_scope;
        if let Some(clone) = create {
            let _changing = stages::changing(stages::of(scope, target, copy_id, false));
            let stage = self.open_stage(target, copy_id, StagePolicy::new(Sidecar::Partial))?;
            let output = stage.file;
            // What an earlier attempt left would be taken for new contents.
            output.set_len(0)?;
            // The old contents that a clone also holds until they are
            // replaced must be as private there.
            #[cfg(target_os = "linux")]
            let cloned = clone
                && shares_blocks_safely(&output)
                && partial::SeedAccess::new(&output).admits(&basis.file)
                && super::basis_copy::try_clone(
                    &basis.file,
                    &output,
                    reusable_len(basis.file.metadata()?.len(), len, false),
                );
            #[cfg(not(target_os = "linux"))]
            let cloned = {
                let _ = clone;
                false
            };
            basis.cloned = cloned;
            if !cloned {
                self.preallocate_new_partial(&output, len)?;
            }
            ensure_copy_length(&output, len)?;
            let in_use = stages::hold(
                stages::of(scope, target, copy_id, false),
                &stage.relative,
                &output,
                None,
                true,
                len,
            )?;
            let location = FileLocation::Rooted {
                root: target.root.identity(),
                relative: stage.relative,
            };
            self.cache_entry(
                location,
                attempt,
                true,
                CachedFile::held(output, in_use, len),
            );
        }
        let algorithm = self.hash_policy.algorithm;
        let stop = self.stop.clone();
        let output = with_rooted_partial(target, copy_id, |relative, label| {
            let held = stages::of(scope, target, copy_id, false);
            let (file, _) = self.cached_held(label, held, relative, attempt)?;
            Ok(file.file().try_clone()?)
        })?
        .2;
        #[cfg(target_os = "linux")]
        let mut written = writeback::Target::on_file(&output, output.metadata()?.dev())
            .map(writeback::Target::stream);
        let mut changed = Vec::new();
        let mut buffer = Vec::new();
        for (number, piece) in pieces.iter().enumerate() {
            let end = (piece.first as usize).checked_add(piece.count as usize);
            let chunks = end
                .and_then(|end| basis.chunks.get(piece.first as usize..end))
                .context("unknown chunks to reuse")?;
            let bytes: u64 = chunks.iter().map(|(_, n, _)| u64::from(*n)).sum();
            anyhow::ensure!(
                piece.to.checked_add(bytes).is_some_and(|end| end <= len),
                "reused chunks reach past the end of the file"
            );
            let mut to = piece.to;
            let mut rest = chunks;
            while let Some(&(from, ..)) = rest.first() {
                stop.check()?;
                let mut n = 0;
                let run = rest
                    .iter()
                    .take_while(|(_, len, _)| {
                        let fits = n == 0 || n + *len as usize <= COPY_BYTES;
                        n += if fits { *len as usize } else { 0 };
                        fits
                    })
                    .count();
                buffer.resize(n, 0);
                let mut at = 0;
                let in_place = basis.cloned && from == to;
                let held = if in_place { &output } else { &basis.file };
                let same = held.read_exact_at(&mut buffer, from).is_ok()
                    && rest[..run].iter().all(|(_, len, digest)| {
                        let chunk = &buffer[at..at + *len as usize];
                        at += *len as usize;
                        algorithm.hash(chunk) == *digest
                    });
                if !same {
                    changed.push(number as u32);
                    break;
                }
                if !in_place {
                    output
                        .write_all_at(&buffer, to)
                        .context("write reused contents")?;
                    #[cfg(target_os = "linux")]
                    if let Some(written) = &mut written {
                        written.piece(&output, n as u64, false)?;
                    }
                }
                to += n as u64;
                rest = &rest[run..];
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(mut written) = written {
            written.finish(&output)?;
        }
        Ok(changed)
    }
}
