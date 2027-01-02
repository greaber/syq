use super::*;

pub struct LocalConn {
    batches: crate::scan::Batching,
    pub(super) rpc_observation: Option<RpcObservation>,
    pub(super) ops: FsOps,
    pub(super) pending: VecDeque<Response>,
    pub(super) role: LocalConnectionRole,
    pub(super) read_stream: Option<ReadStreamRequest>,
    pub(super) read_stream_limit: u64,
    pub(super) read_stream_done_sent: bool,
    pub(super) write_stream: Option<crate::streaming::Completions>,
    /// Sources whose scans have begun (`queue_scans`).
    pub(super) named: Option<crate::scan::NamedRoots>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LocalConnectionRole {
    Control,
    SourceWorker,
    DestinationWorker,
    StreamWorker,
}

impl From<&ConnectionRole> for LocalConnectionRole {
    fn from(role: &ConnectionRole) -> Self {
        match role {
            ConnectionRole::Control => Self::Control,
            ConnectionRole::SourceWorker { .. } => Self::SourceWorker,
            ConnectionRole::DestinationWorker { .. } => Self::DestinationWorker,
            ConnectionRole::StreamWorker { .. } => Self::StreamWorker,
            ConnectionRole::FilesAhead | ConnectionRole::Pacer { .. } => {
                unreachable!("only for remote copies")
            }
        }
    }
}

impl LocalConn {
    /// Scan a registered source: `Conn::scan`, or `Conn::scan_ahead` when
    /// `upcoming` is given.
    #[allow(clippy::too_many_arguments)]
    fn scan_source(
        &mut self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        follow_root: bool,
        ignore: &[String],
        report_ignored: bool,
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        upcoming: Option<crate::scan::Upcoming<'_>>,
        ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        warn: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        let mut capture = |mut batch: Vec<Entry>| {
            self.ops
                .capture_scan_metadata(root, source, follow_root, &mut batch)?;
            sink(batch)
        };
        let named = self
            .named
            .take_if(|named| named.is_next(root, source, (ignore, report_ignored)));
        if let Some(mut named) = named {
            named.set_batches(self.batches);
            // After a failure, others are scanned by themselves.
            let left_out = named.scan_next(&mut capture, upcoming, ignored, warn)?;
            self.named = Some(named);
            return Ok(left_out);
        }
        if let Some(source) = self.ops.source_scan_root(source)? {
            return crate::scan::scan_descriptor_ahead(
                source.root,
                &source.relative,
                source.expected_leaf,
                false,
                false,
                ignore,
                report_ignored,
                &mut capture,
                self.batches,
                upcoming,
                ignored,
                warn,
            );
        }
        // Every destination is served by a receiver process, so a local
        // connection only scans registered sources.
        bail!("scan names neither a registered source nor a destination root")
    }

    pub(super) fn new(
        role: &ConnectionRole,
        descriptor_session: crate::descriptor_broker::DescriptorSessionSlot,
    ) -> Self {
        let mut ops = FsOps::with_descriptor_session(descriptor_session);
        ops.shares_lookups = true;
        LocalConn {
            batches: Default::default(),
            ops,
            pending: VecDeque::new(),
            role: role.into(),
            read_stream: None,
            read_stream_limit: 0,
            read_stream_done_sent: false,
            rpc_observation: None,
            write_stream: None,
            named: None,
        }
    }
}

impl Conn for LocalConn {
    fn observe(
        &mut self,
        observations: &crate::transfer_observations::Observations,
        actor: &std::sync::Arc<crate::transfer_observations::Actor>,
        source: bool,
        worker_id: usize,
    ) -> Result<()> {
        if self.rpc_observation.is_none() {
            self.ops.observations.enable();
            observations.local(
                format!(
                    "{} worker {worker_id}",
                    if source { "source" } else { "destination" }
                ),
                self.ops.observations.clone(),
            );
        }
        self.rpc_observation = Some(RpcObservation {
            actor: actor.clone(),
            source,
        });
        Ok(())
    }

    fn send(&mut self, req: Request) -> Result<()> {
        self.send_recycling(req).map(|_| ())
    }
    fn send_recycling(&mut self, mut req: Request) -> Result<Option<Vec<u8>>> {
        let _wait = self.rpc_observation.as_ref().map(|o| o.span(true));
        anyhow::ensure!(
            self.write_stream.is_none()
                || matches!(
                    req,
                    Request::WriteRange { .. } | Request::WriteSparseRange { .. }
                ),
            "only range writes are valid during streaming writes"
        );
        anyhow::ensure!(
            self.read_stream.is_none()
                || matches!(
                    req,
                    Request::StopReadStream | Request::ShrinkReadStream { .. }
                ),
            "only stop and shrink requests are valid during a read stream"
        );
        if self.role != LocalConnectionRole::Control && req.control_only() {
            self.pending.push_back(Response::Err(
                "request is allowed only on the control connection".into(),
            ));
            return Ok(None);
        }
        if self.role == LocalConnectionRole::SourceWorker && !req.allowed_on_source_worker() {
            self.pending.push_back(Response::Err(
                "request is not valid on a source worker".into(),
            ));
            return Ok(None);
        }
        match req {
            Request::ReadStream(stream) => {
                if self.role != LocalConnectionRole::SourceWorker || self.read_stream.is_some() {
                    self.pending.push_back(Response::Err(
                        "read stream requires an idle source worker".into(),
                    ));
                } else if let Err(error) = stream.validate() {
                    self.pending.push_back(Response::Err(error.to_string()));
                } else {
                    self.ops.begin_source_range(stream.off..stream.end);
                    self.read_stream_limit = stream.end;
                    self.read_stream_done_sent = false;
                    self.read_stream = Some(stream);
                    self.pending.push_back(Response::Ok);
                }
                return Ok(None);
            }
            Request::ShrinkReadStream { end } => {
                if self.read_stream.is_none() {
                    self.pending
                        .push_back(Response::Err("no read stream is active".into()));
                    return Ok(None);
                }
                crate::streaming::shrink_limit(&mut self.read_stream_limit, end)?;
                self.ops.shrink_source_range(end);
                return Ok(None);
            }
            Request::StopReadStream => {
                self.ops.end_source_range();
                if self.read_stream.take().is_none() {
                    self.pending
                        .push_back(Response::Err("no read stream is active".into()));
                } else if !self.read_stream_done_sent {
                    self.pending.push_back(Response::ReadStreamDone);
                }
                return Ok(None);
            }
            _ => {}
        }
        let resp = self.ops.handle_in_place(&mut req);
        if let Some(state) = &mut self.write_stream {
            state.record(&resp);
        } else {
            self.pending.push_back(resp);
        }
        Ok(match req {
            Request::WriteRange { data, .. } => data.into_recyclable_vec(),
            _ => None,
        })
    }
    fn reuse_read_buffer(&mut self, buffer: Vec<u8>) {
        self.ops.reuse_read_buffer(buffer);
    }
    fn release_read_buffer(&mut self) {
        self.ops.release_read_buffer();
    }
    fn recv(&mut self) -> Result<Response> {
        let _wait = self.rpc_observation.as_ref().map(|o| o.span(false));
        if self.pending.is_empty() {
            if let Some(stream) = &mut self.read_stream {
                if stream.off < self.read_stream_limit {
                    let response = self.ops.handle_in_place(&mut stream.next_request());
                    match &response {
                        Response::Block { data, .. } => stream.off += data.len() as u64,
                        Response::SparseBlock { len, .. } => stream.off += u64::from(*len),
                        _ => {
                            stream.off = stream.end;
                            self.ops.end_source_range();
                        }
                    }
                    return Ok(response);
                }
                // Match the server's early completion without pre-reading data
                // or adding a local producer thread. Stop still clears the
                // active mode, and never queues a second completion marker.
                if !self.read_stream_done_sent {
                    self.ops.end_source_range();
                    self.read_stream_done_sent = true;
                    return Ok(Response::ReadStreamDone);
                }
            }
        }
        self.pending
            .pop_front()
            .ok_or_else(|| anyhow!("no pending response"))
    }
    fn supports_request_pipelining(&self) -> bool {
        false
    }
    fn reply_ready(&self) -> bool {
        !self.pending.is_empty()
    }
    fn begin_streaming_writes(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.pending.is_empty() && self.write_stream.is_none(),
            "streaming writes require an idle connection"
        );
        self.write_stream = Some(crate::streaming::Completions::default());
        Ok(())
    }
    fn check_streaming_writes(&mut self) -> Result<()> {
        streaming_result(
            self.write_stream
                .as_ref()
                .context("no streaming writes are active")?
                .error
                .clone(),
        )
    }
    fn fence_streaming_writes(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.write_stream.is_some(),
            "no streaming writes are active"
        );
        Ok(())
    }
    fn finish_streaming_writes(&mut self, sent: u64, fence: Result<()>) -> Result<()> {
        let state = self
            .write_stream
            .take()
            .context("no streaming writes are active")?;
        fence?;
        anyhow::ensure!(
            state.count == sent,
            "streaming write completion count mismatch"
        );
        streaming_result(state.error)?;
        self.ops.check_stream_writes()
    }
    fn limit_small_read(&mut self, limit: Option<std::time::Duration>) {
        self.ops.small_read_limit = limit;
    }
    fn set_scan_batches(&mut self, batches: crate::scan::Batching) {
        self.batches = batches;
    }

    fn queue_scans(
        &mut self,
        roots: Vec<ScanRoot>,
        left_out: crate::scan::LeftOut<'_>,
    ) -> Result<()> {
        // They may be under way (`scan_in_advance`).
        if (self.named.as_ref()).is_some_and(|named| named.is_of(&roots, left_out)) {
            return Ok(());
        }
        // Those before are done with, or their threads would run on.
        self.named = None;
        #[cfg(debug_assertions)]
        crate::fsops::record_test_event("SYQ_TEST_SCAN_WINDOWS", format_args!("{}", roots.len()))?;
        self.named = Some(self.ops.named_roots(roots, left_out, self.batches, false)?);
        Ok(())
    }

    fn scan_in_advance(&mut self, roots: Vec<ScanRoot>, ignore: &[String]) -> Result<()> {
        self.named = None;
        let named = self
            .ops
            .named_roots(roots, (ignore, false), self.batches, true)?;
        self.named = Some(named);
        Ok(())
    }

    fn peek_scans(
        &mut self,
        most: usize,
        until: std::time::Instant,
    ) -> crate::scan::Peeked<Vec<Vec<&Entry>>> {
        match &mut self.named {
            Some(named) => named.peek(most, until),
            None => crate::scan::Peeked::No,
        }
    }

    fn peek_scan_part(
        &mut self,
        number: usize,
        until: std::time::Instant,
    ) -> crate::scan::PeekedPart<'_> {
        match &mut self.named {
            Some(named) => named.peek_part(number, until),
            None => crate::scan::PeekedPart::No,
        }
    }

    fn scanned_in_advance(
        &self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        ignore: &[String],
    ) -> bool {
        let named = self.named.as_ref();
        named.is_some_and(|named| named.is_next(root, source, (ignore, false)))
    }

    fn read_listed(
        &mut self,
        listed: &[(&RegisteredPath, &Entry)],
        wanted: &crate::proto::ContentsAhead,
    ) -> Result<Vec<(usize, Option<crate::proto::SmallBlock>)>> {
        let files = self.ops.read_listed(listed, wanted)?;
        #[cfg(debug_assertions)]
        if !files.is_empty() {
            crate::fsops::record_test_event(
                "SYQ_TEST_LISTED_CONTENTS",
                format_args!("sent {}", files.iter().flat_map(|(_, it)| it).count()),
            )?;
        }
        Ok(files)
    }

    fn scan(
        &mut self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        follow_root: bool,
        ignore: &[String],
        report_ignored: bool,
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        warn: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        self.scan_source(
            root,
            source,
            follow_root,
            ignore,
            report_ignored,
            sink,
            None,
            ignored,
            warn,
        )
    }

    fn scan_ahead(
        &mut self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        follow_root: bool,
        ignore: &[String],
        report_ignored: bool,
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        upcoming: Option<crate::scan::Upcoming<'_>>,
        ignored: &mut dyn FnMut(Vec<PathBytes>) -> Result<()>,
        warn: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<u64> {
        self.scan_source(
            root,
            source,
            follow_root,
            ignore,
            report_ignored,
            sink,
            upcoming,
            ignored,
            warn,
        )
    }

    fn scan_selected(
        &mut self,
        root: &[u8],
        source: &RegisteredPath,
        selections: &[PathBytes],
        sink: &mut dyn FnMut(Vec<Entry>) -> Result<()>,
        upcoming: Option<crate::scan::Upcoming<'_>>,
        warn: &mut dyn FnMut(crate::proto::ScanWarning),
    ) -> Result<bool> {
        let Some(scan_root) = self.ops.source_scan_root(Some(source))? else {
            return Ok(false);
        };
        if scan_root.expected_leaf.is_some() {
            return Ok(false);
        }
        let mut capture = |mut batch: Vec<Entry>| {
            self.ops
                .capture_scan_metadata(root, Some(source), false, &mut batch)?;
            sink(batch)
        };
        crate::scan::scan_descriptor_selected(
            scan_root.root,
            &scan_root.relative,
            selections,
            &mut capture,
            self.batches,
            upcoming,
            warn,
        )?;
        Ok(true)
    }

    fn read_tree(
        &mut self,
        tree: crate::diff::Tree,
        wants: &mut crate::diff::Wants,
        sink: &mut dyn FnMut(crate::diff::Reply) -> Result<()>,
    ) -> Result<()> {
        if self.role != LocalConnectionRole::Control {
            bail!("a tree is read only on the control connection");
        }
        crate::diff::read(&self.ops, &tree, &|| false, wants, sink)
    }

    fn native_remove(
        &mut self,
        cwd: Option<&[u8]>,
        root: Option<&[u8]>,
        selections: &[NativeRemoveSelection],
        follow_symlinks: bool,
        dry_run: bool,
        workers: usize,
        trace: &mut dyn FnMut(Vec<String>) -> Result<()>,
        sink: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        if self.role != LocalConnectionRole::Control {
            bail!("native removal is allowed only on the control connection");
        }
        crate::native_rm::remove(
            cwd,
            root,
            selections,
            follow_symlinks,
            dry_run,
            workers,
            trace,
            sink,
        )
    }

    fn native_remove_listed(
        &mut self,
        cwd: Option<&[u8]>,
        root: Option<&[u8]>,
        selections: &[NativeRemoveSelection],
        follow_symlinks: bool,
        workers: usize,
        listed: std::sync::Arc<crate::native_rm::Listed>,
        trace: &mut dyn FnMut(Vec<String>) -> Result<()>,
        sink: &mut dyn FnMut(Vec<NativeRemoveOutcome>) -> Result<()>,
    ) -> Result<()> {
        if self.role != LocalConnectionRole::Control {
            bail!("native removal is allowed only on the control connection");
        }
        crate::native_rm::remove_listed(
            cwd,
            root,
            selections,
            follow_symlinks,
            false,
            workers,
            Some(listed),
            trace,
            sink,
        )
    }
}
