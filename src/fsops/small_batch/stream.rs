//! A patch whose new data is too large to hold for a batch is streamed:
//! `PatchBegin` opens its stage, each `PatchData` piece is written into it as
//! it arrives, and `PatchEnd` publishes it or abandons it. The stage is
//! seeded from the file it replaces under the same checks as a batch
//! patch's (`seed_patch_stage`), or takes that file's reused blocks as the
//! pieces around them arrive. Either way it holds that file's bytes for as long as the
//! stream lasts, so it is always a new file, created exclusively, and stays
//! private until publication. A new file containing only source bytes
//! can leave a resumable prefix on disconnect, or a complete partial
//! when the final source check prevents publication. Failed writes and
//! abandoned incomplete streams are discarded.
//!
//! A compact in-place update instead collects at most one ordinary
//! patch's worth of new data. No file is opened for writing until commit,
//! when the normal batch path verifies and applies the complete update.
use super::*;

/// Bytes of reused blocks read, checked and written at once when a stage is
/// not seeded from the file it replaces.
const REUSED_RUN_BYTES: u64 = 1 << 20;

/// Unseeded pieces, including reused blocks, arrive in order. A new
/// file can resume at the end of the received prefix on disconnect.
#[derive(Default)]
struct Prefix {
    #[cfg(target_os = "macos")]
    trailing: Option<std::ops::Range<u64>>,
}

impl Prefix {
    fn write(&mut self, file: &File, data: &[u8], off: u64, sparse: bool) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        if sparse {
            return crate::sparse::append_piece(file, data, off, &mut self.trailing);
        }
        write_data(file, data, off, sparse)
    }
}

/// The streamed patch open on a connection.
pub(in crate::fsops) struct PatchStream {
    /// An in-place patch collects its new data here. A staged one carries none.
    patch: SmallPatch,
    /// How the stage is published.
    put: SmallPut,
    /// The new bytes the patch's pieces carry in all, and those received.
    data_len: u64,
    received: u64,
    /// For a new file only, the copy that may resume a dropped connection.
    streaming: Option<stages::Streaming>,
    /// No retry uses the stage's name (`stage_copy_id`), or would replace it.
    own_stage: bool,
    stop: Stop,
    prefix: Prefix,
    #[cfg(target_os = "linux")]
    writeback: Option<writeback::Stream>,
    stage: Option<SmallStage>,
    /// The file whose blocks are reused.
    old: Option<File>,
    /// The stage already holds the reused blocks, cloned or copied from the
    /// file it replaces.
    seeded: bool,
    /// The next block to place.
    next: usize,
    buffer: Vec<u8>,
    /// The destination no longer met the patch's target condition.
    stale: bool,
    /// Why the patch failed. Its stage is gone; its end reports this.
    failure: Option<SmallPatchError>,
}

impl Drop for PatchStream {
    fn drop(&mut self) {
        // An open stream can outlive a disconnected worker. A failed
        // piece or a discarded stream has already lost its stage.
        let Some(stage) = self.stage.take() else {
            return;
        };
        let _changing = self.streaming.as_ref().map(stages::Streaming::changing);
        if let Some(stream) = self
            .streaming
            .as_ref()
            .filter(|_| self.received >= RESUMABLE_PARTIAL_MIN)
        {
            // A retry can already have replaced this sidecar and even
            // published it. Do not retain an unlinked file in that case.
            let Ok(Some(named)) = stage.target.root.metadata_optional(&stage.partial) else {
                return;
            };
            if (named.dev, named.ino) != (stage.created.dev(), stage.created.ino()) {
                return;
            }
            // Release any space reserved past the received prefix. A
            // retry may finish with a shorter version of the source.
            #[cfg(target_os = "linux")]
            if named.len == self.received && self.received < self.data_len {
                let _ = stage.file.set_len(self.received);
            }
            stages::hold_interrupted(
                stream,
                &stage.partial,
                &stage.file,
                stage.created,
                self.data_len,
            );
        } else if self.own_stage {
            discard_stage(&stage);
        } else {
            // A retry replaces it, once this connection is given up.
            self.stop.unless_set(|| discard_stage(&stage));
        }
    }
}

/// Remove a stage that will not be published, if its name still holds it.
pub(super) fn discard_stage(stage: &SmallStage) {
    let _ = discard_safe_rooted_partial_if_same(
        &stage.target.root,
        &stage.partial,
        stage.created.dev(),
        stage.created.ino(),
        &stage.label,
    );
}

impl PatchStream {
    /// What a begin or a piece replies: `Ok`, or the failure that will end
    /// the patch, so that its sender stops sending pieces.
    fn reply(&self) -> Response {
        match &self.failure {
            None => Response::Ok,
            Some(failure) => Response::PatchedBatch(vec![Err(failure.clone())]),
        }
    }
}

/// Check that a streamed patch describes its file consistently, as
/// `check_patch_layout` checks a batch patch, with its data declared rather
/// than carried.
fn check_stream_layout(patch: &SmallPatch, data_len: u64) -> Result<()> {
    if !patch.data.is_empty() {
        bail!("a streamed patch carries its data in pieces");
    }
    if patch.expected_hash.is_some() {
        bail!("a file with an expected hash is not streamed");
    }
    if patch.keep_only {
        bail!("a patch that may only keep its file carries no new data");
    }
    if patch.update_in_place && patch.len > MAX_DIFFERING_FILE_BYTES {
        bail!("an in-place update exceeds the single-patch limit");
    }
    if patch.len > MAX_PATCH_FILE_BYTES {
        bail!("invalid patch of {} bytes", patch.len);
    }
    let blocks = block_count(patch.len, patch.block)?;
    if patch.reuse.len() != blocks {
        bail!(
            "patch of {} bytes lists {} blocks, not {blocks}",
            patch.len,
            patch.reuse.len()
        );
    }
    let new = patch.new_bytes();
    if data_len != new || new == 0 {
        bail!("streamed patch declares {data_len} new bytes for blocks of {new} bytes");
    }
    Ok(())
}

impl FsOps {
    /// Whether a streamed patch is open, so that the connection carries
    /// nothing else until it ends.
    pub(crate) fn patch_stream_open(&self) -> bool {
        self.patch_stream.is_some()
    }

    /// Fail the open streamed patch, as when a piece of it was refused
    /// before it reached this receiver: its stage is removed, and its end
    /// reports `error`.
    pub(crate) fn fail_patch_stream(&mut self, error: &str) {
        if let Some(mut stream) = self.patch_stream.take() {
            self.fail_stream(&mut stream, anyhow!("{error}"));
            self.patch_stream = Some(stream);
        }
    }

    /// Abandon the open streamed patch without publishing it.
    pub(crate) fn abandon_patch_stream(&mut self) {
        if let Some(mut stream) = self.patch_stream.take() {
            self.fail_stream(&mut stream, anyhow!("the streamed patch was abandoned"));
        }
    }

    fn fail_stream(&mut self, stream: &mut PatchStream, error: anyhow::Error) {
        if stream.failure.is_none() {
            stream.failure = Some(SmallPatchError {
                error: wire_error(&error),
                matched: false,
                stale_condition: stream.stale,
                written: false,
            });
        }
        stream.old = None;
        if let Some(stage) = stream.stage.take() {
            let _changing = stream.streaming.as_ref().map(stages::Streaming::changing);
            self.uncache_rooted(&stage.target.root, &stage.partial);
            discard_stage(&stage);
        }
    }

    /// Open a patch whose new data follows in pieces. Any failure is kept
    /// for its end to report; the patch stays open until then.
    pub(in crate::fsops) fn begin_patch_stream(
        &mut self,
        patch: &SmallPatch,
        data_len: u64,
        compared_in: u64,
    ) -> Response {
        let put = SmallPut {
            path: patch.path.clone(),
            copy_id: patch.copy_id,
            data: Vec::new(),
            hash: [0; 32],
            meta: patch.meta.clone(),
            flags: patch.flags,
            inplace: false,
            condition: patch.condition,
            replaces: true,
            scanned: ScannedDestination::Unknown,
            expected_hash: None,
        };
        let mut stream = Box::new(PatchStream {
            patch: patch.clone(),
            put,
            data_len,
            received: 0,
            streaming: None,
            own_stage: self.whole_unit_writes,
            stop: self.stop.clone(),
            prefix: Prefix::default(),
            #[cfg(target_os = "linux")]
            writeback: None,
            stage: None,
            old: None,
            seeded: false,
            next: 0,
            buffer: Vec::new(),
            stale: false,
            failure: None,
        });
        if let Err(error) = self.open_patch_stream(&mut stream, compared_in) {
            self.fail_stream(&mut stream, error);
        }
        let reply = stream.reply();
        self.patch_stream = Some(stream);
        reply
    }

    /// Create a streamed patch's stage and, with enough of the file it
    /// replaces reused, seed it from that file as a batch patch's stage is
    /// seeded. The reused blocks of a stage that is not seeded are read,
    /// checked and written as the pieces around them arrive.
    fn open_patch_stream(&mut self, stream: &mut PatchStream, compared_in: u64) -> Result<()> {
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_FAIL_PATCH_STREAM_BEGIN").is_some() {
            bail!("injected streamed patch begin failure");
        }
        let patch = &stream.patch;
        check_stream_layout(patch, stream.data_len)?;
        if patch.update_in_place {
            // Reserve only after validating both the file and its layout.
            // These updates stay on the connection that took the guard.
            stream
                .patch
                .data
                .try_reserve_exact(stream.data_len as usize)?;
            return Ok(());
        }
        // Another worker's connection may have compared the file
        // (`transfer::small_compare`): the guard its comparison took
        // serves here too.
        let key = self.compared_key(&patch.path);
        let guard = self.compared_files.take(key.as_ref(), Some(compared_in));
        let target = self.destination_mutation_target(&patch.path)?;
        if patch.reuse.iter().any(Option::is_some) {
            let old = target
                .root
                .open_regular_read(&target.relative)
                .with_context(|| format!("open {} to reuse its blocks", target.label.display()))?;
            if let Err(error) = require_open_target(&old, &target.label, patch.condition) {
                stream.stale = true;
                return Err(error);
            }
            reuses_own_end(patch, old.metadata()?.len())?;
            stream.old = Some(old);
        }
        let reused = patch.len - stream.data_len;
        let source = match (&stream.old, patch.basis) {
            (Some(old), Some(basis))
                if reused >= CLONE_MIN_REUSED
                    && reused * 2 >= patch.len
                    && reuses_within(patch, basis.len) =>
            {
                // That connection may have dropped it, as when its next
                // batch began.
                let guard = match guard {
                    Some(guard) => Some(guard),
                    None => guard_compared_elsewhere(old, basis.len, patch.len),
                };
                seed_from(old, basis, guard)?.map(|(seed, guard)| PatchSource {
                    old: seed,
                    basis,
                    patch,
                    guard,
                })
            }
            _ => None,
        };
        // A sender cannot make a replacement's reused bytes resumable
        // by labelling it new. The checked layout must be all new data.
        let resumable = compared_in == NEW_FILE_STREAM
            && stream.data_len == patch.len
            && patch.len >= RESUMABLE_PARTIAL_MIN
            && patch.basis.is_none()
            && patch.condition == TargetCondition::Any
            && !self.restricted_destination();
        let changing = resumable.then(|| {
            stages::changing(stages::of(
                self.stage_scope,
                &target,
                &stream.put.copy_id,
                false,
            ))
        });
        stream.streaming = changing
            .as_ref()
            .map(stages::Changing::start_stream)
            .transpose()?;
        let stage = self.create_stream_stage(&stream.put, source.as_ref(), target, resumable)?;
        drop(changing);
        let stage = &*stream.stage.insert(stage);
        // As a batch patch's stage is seeded, and trusted or checked.
        let seeded = match &source {
            Some(source) => self.seed_patch_stage(source, stage)?,
            None => false,
        };
        // Keep a resumable file's length at its received prefix. A new
        // exclusive stage already starts empty.
        #[cfg(target_os = "linux")]
        if resumable || !self.sparse {
            let key = file_system_key(&stage.file, stage.created.dev());
            let traits = file_system_traits(&stage.file, key);
            if resumable {
                reserve_stream_space(&stage.file, traits, patch.len)?;
            }
            if !self.sparse {
                stream.writeback = writeback::Stream::new(traits.file_system_type);
            }
        }
        if !resumable && !seeded {
            stage.file.set_len(0)?;
            self.preallocate_stage(stage, patch.len)?;
        }
        // A cloned stage can be shorter than the patch. It is private
        // and never resumable, so size it once before receiving pieces.
        #[cfg(target_os = "macos")]
        if seeded && self.sparse {
            ensure_copy_length(&stage.file, patch.len)?;
        }
        #[cfg(test)]
        if seeded {
            CLONED_PATCHES.set(CLONED_PATCHES.get() + 1);
        }
        stream.seeded = seeded;
        Ok(())
    }

    /// Create a streamed patch's stage: a new file, created exclusively in
    /// place of anything left at its name, private until publication. On
    /// macOS a seeded stage is made as a clone of the file it replaces. A
    /// creation refused for want of descriptors reduces small-file staging,
    /// as a batch's does, and is tried once more when other bursts have
    /// closed their files.
    fn create_stream_stage(
        &mut self,
        put: &SmallPut,
        source: Option<&PatchSource<'_>>,
        target: RootedTarget,
        resumable: bool,
    ) -> Result<SmallStage> {
        let (root, relative) = (target.root.clone(), target.relative.clone());
        let create = |ops: &mut Self, target| {
            if resumable {
                ops.open_small_stage(target, &put.copy_id, StagePolicy::new(Sidecar::Partial))
            } else {
                ops.create_stage(put, source, target, PRIVATE_PARTIAL_MODE, true, false)
            }
        };
        let created = {
            let _turn = root.mutation_turn(&relative).ok();
            #[cfg(debug_assertions)]
            let refused = std::env::var("SYQ_TEST_STAGING_LIMIT").as_deref() == Ok("0");
            #[cfg(not(debug_assertions))]
            let refused = false;
            if refused {
                Err(std::io::Error::from_raw_os_error(libc::EMFILE).into())
            } else {
                create(self, target)
            }
        };
        match created {
            Err(error)
                if retry_stage_open(&error, || {
                    root.resolve_parent(&relative).ok().is_some_and(|parent| {
                        parent.directory().metadata().ok().is_some_and(|meta| {
                            on_network_file_system(parent.directory(), meta.dev())
                        })
                    })
                }) =>
            {
                STAGING_ADMISSION.reduce();
                // Other workers must publish and close their bursts first.
                drop(STAGING_ADMISSION.enter());
                let target = self.destination_mutation_target(&put.path)?;
                let _turn = root.mutation_turn(&relative).ok();
                create(self, target)
            }
            created => created,
        }
    }

    /// Write the next piece of the open streamed patch.
    pub(in crate::fsops) fn patch_stream_data(
        &mut self,
        data: &[u8],
        hash: ContentDigest,
    ) -> Result<Response> {
        let mut stream = self
            .patch_stream
            .take()
            .context("no streamed patch is open")?;
        if stream.failure.is_none() {
            if let Err(error) = self.write_patch_piece(&mut stream, data, hash) {
                self.fail_stream(&mut stream, error);
            }
        }
        let reply = stream.reply();
        self.patch_stream = Some(stream);
        Ok(reply)
    }

    fn write_patch_piece(
        &self,
        stream: &mut PatchStream,
        data: &[u8],
        hash: ContentDigest,
    ) -> Result<()> {
        self.check_payload(data, hash)?;
        let received = stream
            .received
            .checked_add(data.len() as u64)
            .filter(|received| *received <= stream.data_len)
            .context("streamed patch data runs past its declared length")?;
        if stream.patch.update_in_place {
            // Only the last block of the file can be short.
            if received != stream.data_len && !received.is_multiple_of(stream.patch.block) {
                bail!("streamed patch piece ends inside a block");
            }
            stream.patch.data.extend_from_slice(data);
            stream.received = received;
            return Ok(());
        }
        let writing = self
            .operation
            .span(crate::transfer_observations::Stage::DestinationWrite);
        let mut written = 0;
        let mut taken = 0;
        while taken < data.len() {
            written += self.place_reused(stream)?;
            // The run of new blocks from here that this piece fills.
            let patch = &stream.patch;
            let start = stream.next;
            let (mut end, mut run) = (start, 0);
            while let Some(None) = patch.reuse.get(end) {
                let len = patch.block.min(patch.len - end as u64 * patch.block) as usize;
                if taken + run + len > data.len() {
                    break;
                }
                run += len;
                end += 1;
            }
            if run == 0 {
                bail!("streamed patch piece ends inside a block or past the file");
            }
            let off = start as u64 * patch.block;
            let bytes = &data[taken..taken + run];
            let stage = stream
                .stage
                .as_ref()
                .context("streamed patch has no stage")?;
            if stream.seeded {
                write_over(&stage.file, bytes, off, self.sparse)
            } else {
                stream.prefix.write(&stage.file, bytes, off, self.sparse)
            }
            .with_context(|| format!("write {} @{off}", stage.label.display()))?;
            #[cfg(target_os = "linux")]
            if let Some(plan) = &mut stream.writeback {
                plan.piece(&stage.file, run as u64, off + run as u64 == patch.len)?;
            }
            taken += run;
            written += run as u64;
            stream.next = end;
        }
        writing.bytes(written);
        stream.received = received;
        Ok(())
    }

    /// Place the reused blocks from the next one on, up to the next new
    /// block. A seeded stage holds them already; otherwise each is read from
    /// the file it replaces, which must still hash as compared. Returns the
    /// bytes written.
    fn place_reused(&self, stream: &mut PatchStream) -> Result<u64> {
        let patch = &stream.patch;
        let mut written = 0;
        while let Some(Some(_)) = patch.reuse.get(stream.next) {
            let first = stream.next;
            let mut end = first + 1;
            if stream.seeded {
                while let Some(Some(_)) = patch.reuse.get(end) {
                    end += 1;
                }
                stream.next = end;
                continue;
            }
            let run = REUSED_RUN_BYTES.max(patch.block) / patch.block;
            while (end - first) as u64 * patch.block < run * patch.block
                && matches!(patch.reuse.get(end), Some(Some(_)))
            {
                end += 1;
            }
            let off = first as u64 * patch.block;
            let len = ((end as u64 * patch.block).min(patch.len) - off) as usize;
            if stream.buffer.len() < len {
                stream.buffer.resize(len, 0);
            }
            let bytes = &mut stream.buffer[..len];
            let old = stream.old.as_ref().context("no file to reuse blocks of")?;
            if !self.holds_blocks(old, off, bytes, patch.block, &patch.reuse[first..end])? {
                bail!("the destination changed after it was compared");
            }
            let stage = stream
                .stage
                .as_ref()
                .context("streamed patch has no stage")?;
            let length = self.stage_length(stage)?;
            let taking = length.as_ref().map(|length| length.alone());
            stream
                .prefix
                .write(&stage.file, bytes, off, self.sparse)
                .with_context(|| format!("write {} @{off}", stage.label.display()))?;
            drop(taking);
            #[cfg(target_os = "linux")]
            if let Some(plan) = &mut stream.writeback {
                plan.piece(&stage.file, len as u64, off + len as u64 == patch.len)?;
            }
            written += len as u64;
            stream.next = end;
        }
        Ok(written)
    }

    /// End the open streamed patch: publish it, once all of its data has
    /// arrived, or abandon it.
    pub(in crate::fsops) fn end_patch_stream(&mut self, commit: bool) -> Result<Response> {
        let mut stream = self
            .patch_stream
            .take()
            .context("no streamed patch is open")?;
        if stream.patch.update_in_place
            && commit
            && stream.received == stream.data_len
            && stream.failure.is_none()
        {
            // Each piece has passed its transport check. The ordinary patch
            // also checks the source's aggregate digest and revalidates the
            // destination before touching it.
            return self
                .patch_small_batch(std::slice::from_ref(&stream.patch))
                .map(Response::PatchedBatch);
        }
        if !commit
            && stream.streaming.is_some()
            && stream.received == stream.data_len
            && stream.failure.is_none()
        {
            // A failed source recheck leaves a complete private partial.
            // There is no disconnected worker to resume this attempt.
            // Close it now so a batch of changed sources holds no files
            // while waiting for the new attempts to start.
            drop(stream.stage.take());
        }
        let result = match stream.failure.clone() {
            Some(failure) => Err(failure),
            None => match self.publish_patch_stream(&mut stream, commit) {
                Ok(identity) => Ok(SmallPatched {
                    kept: None,
                    identity,
                    replaced: None,
                }),
                Err(error) => {
                    self.fail_stream(&mut stream, error);
                    Err(stream
                        .failure
                        .clone()
                        .expect("the failure was just recorded"))
                }
            },
        };
        Ok(Response::PatchedBatch(vec![result]))
    }

    fn publish_patch_stream(
        &mut self,
        stream: &mut PatchStream,
        commit: bool,
    ) -> Result<Option<(u64, u64)>> {
        if !commit {
            bail!("the sender abandoned the streamed patch");
        }
        if stream.received != stream.data_len {
            bail!("streamed patch data ended early");
        }
        {
            let writing = self
                .operation
                .span(crate::transfer_observations::Stage::DestinationWrite);
            writing.bytes(self.place_reused(stream)?);
        }
        if stream.next != stream.patch.reuse.len() {
            bail!("streamed patch data ended early");
        }
        #[cfg(debug_assertions)]
        test_race_barrier(
            "SYQ_TEST_PATCH_STREAM_END_READY_FILE",
            "SYQ_TEST_PATCH_STREAM_END_CONTINUE_FILE",
            "streamed patch before publication",
        )?;
        let _changing = stream.streaming.as_ref().map(stages::Streaming::changing);
        let stage = stream
            .stage
            .as_mut()
            .context("streamed patch has no stage")?;
        ensure_copy_length(&stage.file, stream.patch.len)?;
        #[cfg(target_os = "linux")]
        if let Some(plan) = &mut stream.writeback {
            plan.finish(&stage.file)?;
        }
        check_written_file(
            &stage.target.root,
            Some(stage.created.dev()),
            &stage.file,
            &stage.label,
        )?;
        // The file a seeded patch reuses is open, so its mode is known.
        let scanned = match &stream.old {
            Some(old) => ScannedDestination::File(old.metadata()?.mode() & 0o7777),
            // The planner saw no destination for a new file. A file that
            // appeared since cannot widen the source's creation mode.
            None if stream.streaming.is_some() => ScannedDestination::Absent,
            None => ScannedDestination::Unknown,
        };
        stage.replaced = self.resolve_publication(
            &stage.target,
            &mut stream.put.meta,
            &mut stream.put.flags,
            &mut None,
            scanned,
        )?;
        set_meta_written_file_for_publication(
            &stage.file,
            &stream.put.meta,
            stream.put.flags,
            &stage.created,
            stage.replaced,
        )
        .with_context(|| format!("set metadata {}", stage.label.display()))?;
        #[cfg(debug_assertions)]
        fail_put_small_before_rename_for_test(&stage.target.label)?;
        // The file the patch reused may no longer meet its condition after
        // the data arrived: the file is then compared again, as a batch
        // patch's would be.
        if stream.patch.condition != TargetCondition::Any {
            if let Err(error) = observe_rooted_condition(&stage.target, stream.patch.condition) {
                stream.stale = true;
                return Err(error);
            }
        }
        let published = {
            let root = stage.target.root.clone();
            let _replacement = root.replacement_turn();
            let _turn = root.mutation_turn(&stage.target.relative).ok();
            self.publish_small_stage(&stream.put, stage)?
        };
        stream.old = None;
        let stage = stream.stage.take().expect("the stage was just published");
        self.finish_small_stage(&stream.put, stage, published)
    }
}

/// Whether every block a patch reuses lies within the first `len` bytes of
/// the file it replaces, as a clone or copy of that file must hold them.
pub(super) fn reuses_within(patch: &SmallPatch, len: u64) -> bool {
    patch
        .reuse
        .iter()
        .enumerate()
        .filter(|(_, reuse)| reuse.is_some())
        .all(|(index, _)| (index as u64 * patch.block + patch.block).min(patch.len) <= len)
}
