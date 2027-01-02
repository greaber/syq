//! Ephemeral read authority for one approved source selection.
//!
//! This uses the native source descriptor registry rather than granting
//! authority to request pathnames. The caller constructs the policy from an
//! approved request; this module neither obtains approval nor accepts policy
//! from a worker. No enrollment, signed-grant, or durable-state format changes.
//!
//! Server integration must retain a `SourceConnection` per admitted connection,
//! initialize its executor before HelloOk, use `register` for source registration,
//! and call `authorize` before every
//! other request (including each generated ReadRange in a ReadStream). Call
//! `check_response` before emitting ordinary replies and `record_scan` before
//! emitting scan/ignored batches. FsOps still executes the approved requests:
//! its registered descriptors enforce symlink and exact-leaf confinement.
//! FileHash must execute through `file_hash`, which checks each hashing chunk.
//! Data listeners and sender budgets use only the approved transport settings.

use crate::delegation::CopyLimits;
use crate::descriptor_broker::{DescriptorSessionSlot, DescriptorTicket, RegisteredRootId};
use crate::fsops::FsOps;
use crate::proto::{
    ConnectionRole, OperatorSymlinkPolicy, RegisteredPath, RegisteredSourceRoot, Request, Response,
    SourceRootBase, SourceRootSelection, Which,
};
use anyhow::{bail, ensure, Context, Result};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Clone, Debug)]
pub(crate) struct SourcePolicy {
    pub base: SourceRootBase,
    pub selections: Vec<SourceRootSelection>,
    pub selection_types: Vec<crate::cli::SourceSelection>,
    /// Where `base` is on this machine, when this process works elsewhere
    /// than where its relative paths start: the coordinator registers the
    /// base as its command names it, and this executor reads from here.
    pub resolved_base: Option<Vec<u8>>,
    pub symlink_policy: OperatorSymlinkPolicy,
    pub hashing: crate::hashing::HashPolicy,
    pub preservation: crate::inode_metadata::Selection,
    pub sparse: bool,
    pub compressed: bool,
    pub transport: SourceTransport,
    pub send_rate: Option<u64>,
    pub limits: CopyLimits,
    /// For a dry run: the sources may be listed, and their files compared
    /// by whole-file hash, as a preview does, but no request that returns
    /// file contents, or block hashes, is served.
    pub preview: bool,
    /// A directory the base must resolve beneath (`FsOps::set_source_outer_root`).
    pub outer_root: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub(crate) struct SourceTransport {
    /// Direct connections the approved command permits.
    pub permission: crate::delegation::DataPermission,
    pub port_lo: u16,
    pub port_hi: u16,
    pub congestion_control: Option<String>,
}

impl SourceTransport {
    /// No TCP at all, as with `--no-tcp`.
    #[cfg(test)]
    pub(crate) fn refused() -> Self {
        Self {
            permission: crate::delegation::DataPermission::Refused,
            port_lo: 0,
            port_hi: 0,
            congestion_control: None,
        }
    }
}

struct State {
    open: bool,
    control_admitted: bool,
    live_connections: u16,
    roots: HashMap<RegisteredRootId, RegisteredSourceRoot>,
    /// One `PathDigest` for each distinct path any request has named.
    paths: HashSet<PathDigest>,
    requested_bytes: u64,
    tcp_listener_started: bool,
    udp_listener_started: bool,
    send_budget: Option<DescriptorTicket>,
    /// Channels a receiving machine opened for this source, from before
    /// their hello until they close (`open_channel`).
    open_channels: u16,
}

pub(crate) struct SourceAuthority {
    policy: SourcePolicy,
    /// Keys `PathDigest`; random for each authority and never sent anywhere.
    path_key: [u8; 32],
    /// When the reads end.
    deadline: Instant,
    state: Mutex<State>,
    worker_changed: std::sync::Condvar,
    pub(super) udp_retired: std::sync::atomic::AtomicBool,
    /// The approved selections, resolved before the receiver confined itself
    /// (`pin_selections`), for the control connection's registration.
    pinned: Mutex<Pins>,
    /// Anonymous backing file for a rate-limited source's shared pacing
    /// counter, opened before Landlock confinement so temporary-file fallback
    /// works even when an outer service blocks `memfd_create`.
    prepared_budget_file: Mutex<Option<std::fs::File>>,
}

/// How far a source's approved selections were resolved in advance.
#[derive(Default)]
enum Pins {
    /// Not resolved in advance: registration resolves them itself.
    #[default]
    Unresolved,
    /// Resolved, for the control connection's registration.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Ready(Vec<Result<crate::rooted::PinnedPath>>),
    /// Handed to a registration. The receiver's sandbox names the objects
    /// they pinned, so a registration that failed is not repeated with
    /// selections resolved afresh.
    Used,
}

/// A path's identity in the entry count: the first 128 bits of BLAKE3 keyed
/// with `SourceAuthority::path_key`, over the root ID's 8 bytes and then the
/// relative path. The fixed-width root makes the encoding unambiguous, so two
/// paths share a digest only by a collision. A collision would count two paths
/// as one. Without the key, a coordinator cannot compute digests or search for
/// a collision offline; choosing paths helps it no more than chance. If it
/// names N distinct paths in one copy, counted or refused at the limit, the
/// chance that any two share a digest is below N^2 / 2^129: about 2^-69 for a
/// billion paths, and 2^-49 for a trillion, the largest limit a grant accepts.
type PathDigest = u128;

/// One open channel to a source (`SourceAuthority::open_channel`).
pub(crate) struct ChannelPermit(Arc<SourceAuthority>);
impl Drop for ChannelPermit {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().open_channels -= 1;
        self.0.worker_changed.notify_all();
    }
}

/// Dropping the control permit revokes the whole authority. Already admitted
/// bounded operations may finish; later requests and stream chunks fail.
pub(crate) struct SourceConnection {
    authority: Arc<SourceAuthority>,
    control: bool,
    /// The last single path this connection had counted. Each chunk of a file
    /// read in pieces names the same path, and the count already includes it.
    /// The buffer is reused, so a new path allocates only when it is longer.
    last_path: RefCell<Option<(RegisteredRootId, Vec<u8>)>>,
}

impl SourceAuthority {
    pub(crate) fn new(policy: SourcePolicy, deadline: Instant) -> Result<Arc<Self>> {
        policy.base.validate()?;
        ensure!(
            !policy.selections.is_empty(),
            "source approval has no selections"
        );
        ensure!(
            policy.selection_types.len() == policy.selections.len(),
            "source selection types differ in length"
        );
        ensure!(
            policy.limits.max_connections > 0,
            "source connection limit is zero"
        );
        ensure!(policy.limits.max_entries > 0, "source entry limit is zero");
        ensure!(policy.send_rate != Some(0), "source sender rate is zero");
        ensure!(
            policy
                .resolved_base
                .as_ref()
                .is_none_or(|base| base.starts_with(b"/") && !base.contains(&0)),
            "a source's resolved base must be an absolute path"
        );
        ensure!(
            policy.transport.port_lo <= policy.transport.port_hi,
            "source TCP port range is reversed"
        );
        for selection in &policy.selections {
            ensure!(
                !selection.path.is_empty() && !selection.path.contains(&0),
                "source approval contains an invalid selection"
            );
        }
        let mut path_key = [0; 32];
        getrandom::fill(&mut path_key).context("generate the source path key")?;
        Ok(Arc::new(Self {
            policy,
            path_key,
            deadline,
            worker_changed: std::sync::Condvar::new(),
            udp_retired: std::sync::atomic::AtomicBool::new(false),
            state: Mutex::new(State {
                open: true,
                control_admitted: false,
                live_connections: 0,
                roots: HashMap::new(),
                paths: HashSet::new(),
                requested_bytes: 0,
                tcp_listener_started: false,
                udp_listener_started: false,
                send_budget: None,
                open_channels: 0,
            }),
            pinned: Mutex::new(Pins::Unresolved),
            prepared_budget_file: Mutex::new(None),
        }))
    }

    pub(crate) fn close(&self) {
        self.state.lock().unwrap().open = false;
        self.worker_changed.notify_all();
    }

    pub(super) fn reverse_udp_started(&self) {
        self.state.lock().unwrap().udp_listener_started = true;
    }

    /// Resolve the approved selections as registration will and keep them
    /// for registration, so the receiver's Linux sandbox and its registration
    /// name the same objects even if a path is replaced in between, and each
    /// selection is resolved once. A base that does not resolve leaves
    /// nothing pinned, for registration to report.
    #[cfg(target_os = "linux")]
    pub(crate) fn pin_selections(&self) {
        let policy = &self.policy;
        let mut base = policy.base.clone();
        if let Some(resolved) = &policy.resolved_base {
            base.path = Some(resolved.clone());
        }
        if let Ok(pinned) = crate::fsops::resolve_source_selections(
            &base,
            policy.outer_root.as_deref(),
            policy.symlink_policy,
            &policy.selections,
        ) {
            *self.pinned.lock().unwrap() = Pins::Ready(pinned);
        }
    }

    /// Let `inspect` see the selections `pin_selections` resolved, if it did.
    #[cfg(target_os = "linux")]
    pub(crate) fn inspect_pinned<R>(
        &self,
        inspect: impl FnOnce(&[Result<crate::rooted::PinnedPath>]) -> R,
    ) -> Option<R> {
        match &*self.pinned.lock().unwrap() {
            Pins::Ready(pinned) => Some(inspect(pinned)),
            Pins::Unresolved | Pins::Used => None,
        }
    }

    pub(crate) fn allows_udp(&self) -> bool {
        self.policy.transport.permission.allows_udp()
    }

    /// Admit the one TCP listener a receiving machine sets up by dialing the
    /// coordinator, as `SourceConnection::authorize` admits `TcpListen`.
    pub(crate) fn authorize_reverse_tcp(
        &self,
        ports: (u16, u16),
        congestion_control: &Option<String>,
    ) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        self.check_open(&state)?;
        ensure!(state.control_admitted, "source control has not opened");
        let tcp = &self.policy.transport;
        // The receiving machine dials it, always with a key of its own.
        tcp.permission.check_allowed()?;
        ensure!(
            ports == (tcp.port_lo, tcp.port_hi) && *congestion_control == tcp.congestion_control,
            "source TCP settings differ from approval"
        );
        ensure!(
            !state.tcp_listener_started,
            "approved source TCP listener already started"
        );
        state.tcp_listener_started = true;
        Ok(())
    }

    /// Admit one channel before its hello, so that channels waiting to say
    /// hello count against the approved connections too.
    pub(crate) fn open_channel(self: &Arc<Self>) -> Result<ChannelPermit> {
        let mut state =
            super::wait_for_slot(&self.worker_changed, self.state.lock().unwrap(), |state| {
                state.udp_listener_started
                    && state.open
                    && state.open_channels >= self.policy.limits.max_connections
            });
        self.check_open(&state)?;
        ensure!(
            state.open_channels < self.policy.limits.max_connections,
            "source connection limit exceeded"
        );
        state.open_channels += 1;
        Ok(ChannelPermit(Arc::clone(self)))
    }

    pub(crate) fn is_open(&self) -> bool {
        self.check_open(&self.state.lock().unwrap()).is_ok()
    }

    /// Open the backing file for a rate-limited source's pacing counter before
    /// Landlock confinement so that temporary-file fallback works even when an
    /// outer syscall filter refuses `memfd_create`.
    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_send_budget(&self) {
        if self.policy.send_rate.is_none() {
            return;
        }
        let mut slot = self.prepared_budget_file.lock().unwrap();
        if slot.is_none() {
            if let Ok(file) = crate::bwlimit::transport::Budget::prepare_shared_file() {
                *slot = Some(file);
            }
        }
    }

    /// The descriptor session owns one rate and one budget across TCP and SSH
    /// workers. Worker omission of a ticket never disables the approved rate.
    pub(crate) fn sending_budget(
        &self,
        session: &DescriptorSessionSlot,
    ) -> Result<Option<(Arc<crate::bwlimit::transport::Budget>, DescriptorTicket)>> {
        let mut state = self.state.lock().unwrap();
        self.check_open(&state)?;
        let Some(rate) = self.policy.send_rate else {
            return Ok(None);
        };
        let prepared = self.prepared_budget_file.lock().unwrap().take();
        let (budget, ticket) = session.send_budget_with_file(rate, prepared)?;
        state.send_budget = Some(ticket.clone());
        Ok(Some((budget, ticket)))
    }

    pub(crate) fn check_response(&self, response: &Response) -> Result<()> {
        if matches!(
            response,
            Response::Err(_) | Response::EndpointError(_) | Response::ReadStreamDone
        ) {
            return Ok(());
        }
        let state = self.state.lock().unwrap();
        self.check_open(&state)?;
        let largest = match response {
            Response::FileHash { size, .. } => *size,
            Response::FileHashBatch(files) => {
                files.iter().flatten().map(|file| file.0).max().unwrap_or(0)
            }
            _ => 0,
        };
        ensure!(
            largest <= self.policy.limits.max_file_bytes,
            "source per-file byte limit exceeded"
        );
        Ok(())
    }

    fn check_open(&self, state: &State) -> Result<()> {
        ensure!(state.open, "source authorization is closed");
        ensure!(
            Instant::now() <= self.deadline,
            "source authorization expired"
        );
        Ok(())
    }

    pub(crate) fn acquire(
        self: &Arc<Self>,
        role: &ConnectionRole,
        compressed: bool,
    ) -> Result<SourceConnection> {
        let mut state =
            super::wait_for_slot(&self.worker_changed, self.state.lock().unwrap(), |state| {
                state.udp_listener_started
                    && state.open
                    && state.live_connections >= self.policy.limits.max_connections
            });
        self.check_open(&state)?;
        ensure!(
            compressed == self.policy.compressed,
            "source compression differs from approval"
        );
        ensure!(
            state.live_connections < self.policy.limits.max_connections,
            "source connection limit exceeded"
        );
        let control = match role {
            ConnectionRole::Control => {
                ensure!(
                    !state.control_admitted,
                    "source control connection already admitted"
                );
                state.control_admitted = true;
                true
            }
            ConnectionRole::SourceWorker { roots, send_budget } => {
                if let Some(ticket) = send_budget {
                    let approved = state
                        .send_budget
                        .as_ref()
                        .context("source sender budget was not issued")?;
                    ensure!(
                        ticket.is_bandwidth()
                            && ticket.same_session(approved)
                            && ticket.root_id() == approved.root_id(),
                        "source worker sender budget differs from approval"
                    );
                }
                ensure!(!roots.is_empty(), "source worker has no approved roots");
                let mut seen = HashSet::new();
                for root in roots {
                    root.validate()?;
                    ensure!(
                        seen.insert(root.selection.root()),
                        "duplicate source worker root"
                    );
                    let approved = state
                        .roots
                        .get(&root.selection.root())
                        .context("source worker root was not approved")?;
                    ensure!(
                        root.ticket.same_session(&approved.ticket)
                            && root.selection == approved.selection
                            && root.expected_leaf == approved.expected_leaf
                            && match (&root.leaf_ticket, &approved.leaf_ticket) {
                                (Some(actual), Some(expected)) =>
                                    actual.same_session(expected)
                                        && actual.root_id() == expected.root_id(),
                                (None, None) => true,
                                _ => false,
                            },
                        "source worker capability differs from approval"
                    );
                }
                false
            }
            _ => bail!("connection role is not valid on an approved source"),
        };
        state.live_connections += 1;
        Ok(SourceConnection {
            authority: Arc::clone(self),
            control,
            last_path: RefCell::new(None),
        })
    }

    fn check_path(&self, state: &State, source: &RegisteredPath) -> Result<()> {
        let root = state
            .roots
            .get(&source.root())
            .context("source root was not approved")?;
        ensure!(
            root.selection.relative().is_empty() || root.selection == *source,
            "exact source selection does not authorize another path"
        );
        Ok(())
    }

    fn path_digest(&self, source: &RegisteredPath) -> PathDigest {
        let mut hasher = blake3::Hasher::new_keyed(&self.path_key);
        hasher.update(&source.root().get().to_le_bytes());
        hasher.update(source.relative());
        let mut digest = [0; 16];
        hasher.finalize_xof().fill(&mut digest);
        PathDigest::from_le_bytes(digest)
    }

    fn record_paths<'a>(
        &self,
        state: &mut State,
        paths: impl IntoIterator<Item = (&'a RegisteredPath, PathDigest)>,
    ) -> Result<()> {
        let mut additions = HashSet::new();
        for (source, key) in paths {
            self.check_path(state, source)?;
            if !state.paths.contains(&key) {
                additions.insert(key);
            }
        }
        ensure!(
            (state.paths.len() as u64).saturating_add(additions.len() as u64)
                <= self.policy.limits.max_entries,
            "source entry limit exceeded"
        );
        state.paths.extend(additions);
        Ok(())
    }
}

impl SourceConnection {
    /// Install approved read settings even when the client omits their optional
    /// configuration requests. Workers receive the same settings as control.
    pub(crate) fn initialize(&self, ops: &mut FsOps) -> Result<()> {
        self.authority
            .check_open(&self.authority.state.lock().unwrap())?;
        let policy = &self.authority.policy;
        ops.set_hash_policy(policy.hashing);
        ops.set_source_outer_root(policy.outer_root.clone());
        let response = ops.handle_in_place(&mut Request::ConfigurePreservation {
            selection: policy.preservation,
            sparse: policy.sparse,
            destination: false,
            follows_rsync: false,
            own_links: false,
            skips_unmet_conditions: false,
            unchecked_keep: false,
            sets_groups: false,
        });
        match response {
            Response::Ok => Ok(()),
            Response::Err(error) => bail!("configure approved source: {error}"),
            Response::EndpointError(error) => bail!("configure approved source: {}", error.message),
            _ => bail!("unexpected approved-source configuration response"),
        }
    }

    /// Only this trusted executor may turn the approved path selections into
    /// capabilities. Never accept a registration response supplied by a peer.
    pub(crate) fn register(&self, ops: &mut FsOps, request: &Request) -> Result<Response> {
        ensure!(
            self.control,
            "source registration requires the control connection"
        );
        self.initialize(ops)?;
        let mut state = self.authority.state.lock().unwrap();
        self.authority.check_open(&state)?;
        ensure!(
            state.roots.is_empty(),
            "approved source roots are already registered"
        );
        let Request::RegisterSourceRoots {
            base,
            selections,
            symlink_policy,
            shared_workers,
            independent_handoff_workers,
        } = request
        else {
            bail!("expected approved source registration")
        };
        let policy = &self.authority.policy;
        ensure!(
            base == &policy.base
                && *symlink_policy == policy.symlink_policy
                && selections.len() == policy.selections.len()
                && selections
                    .iter()
                    .zip(&policy.selections)
                    .all(|(actual, approved)| actual.path == approved.path
                        && actual.follow_root == approved.follow_root),
            "source registration differs from approval"
        );
        // These are separate descriptor-capacity estimates, not two sets of
        // live workers: TCP workers may also need an independent SSH handoff.
        // Actual admission below remains shared across every transport.
        ensure!(
            *shared_workers < usize::from(policy.limits.max_connections)
                && *independent_handoff_workers < usize::from(policy.limits.max_connections),
            "source registration exceeds the connection limit"
        );
        let mut executed = request.clone();
        if let (
            Some(resolved),
            Request::RegisterSourceRoots {
                base: SourceRootBase { path, .. },
                ..
            },
        ) = (&policy.resolved_base, &mut executed)
        {
            *path = Some(resolved.clone());
        }
        {
            let mut pins = self.authority.pinned.lock().unwrap();
            ensure!(
                !matches!(*pins, Pins::Used),
                "approved source registration already failed on this connection"
            );
            if let Pins::Ready(pinned) = std::mem::take(&mut *pins) {
                *pins = Pins::Used;
                ops.use_pinned_sources(pinned);
            }
        }
        let response = ops.handle_in_place(&mut executed);
        if let Response::SourceRootsRegistered(roots) = &response {
            for (root, kind) in roots.iter().zip(&policy.selection_types) {
                root.validate()?;
                match kind {
                    crate::cli::SourceSelection::File => ensure!(
                        root.expected_leaf.is_some(),
                        "approved exact source is a directory"
                    ),
                    crate::cli::SourceSelection::Directory
                    | crate::cli::SourceSelection::Contents => ensure!(
                        root.expected_leaf.is_none(),
                        "approved source directory is a non-directory entry"
                    ),
                    _ => {}
                }
            }
            for root in roots {
                state.roots.insert(root.selection.root(), root.clone());
            }
        }
        self.authority.check_open(&state)?;
        Ok(response)
    }

    /// Admit one request before execution. Payload limits count requested
    /// bytes, including retries and requests that subsequently fail, just as
    /// the destination's transfer limit counts submitted writes. Hashing has
    /// its own per-file bound and does not consume the payload allowance.
    pub(crate) fn authorize<'r>(&self, request: &'r Request) -> Result<()> {
        if matches!(
            request,
            Request::Shutdown | Request::StopReadStream | Request::ShrinkReadStream { .. }
        ) {
            return Ok(());
        }
        let mut state = self.authority.state.lock().unwrap();
        self.authority.check_open(&state)?;
        let policy = &self.authority.policy;
        // A request names either one path or a batch of them.
        let mut path = None;
        let mut paths = Vec::new();
        let mut bytes = 0u64;
        ensure!(
            !self.control
                || !matches!(
                    request,
                    Request::ReadRange { .. }
                        | Request::ReadComparedRange { .. }
                        | Request::ReadSmallBatch(_)
                        | Request::ReadDifferingBatch { .. }
                        | Request::ReadCompactDifferingBatch { .. }
                        | Request::ReadStream(_)
                ),
            "source payload requires a direct data worker"
        );
        ensure!(
            !policy.preview
                || !matches!(
                    request,
                    Request::ReadRange { .. }
                        | Request::ReadComparedRange { .. }
                        | Request::ReadSmallBatch(_)
                        | Request::ReadDifferingBatch { .. }
                        | Request::ReadCompactDifferingBatch { .. }
                        | Request::ReadStream(_)
                        | Request::HashBlocks { .. }
                ),
            "a dry run was approved to list and compare these files, not to read them"
        );
        let source = |source: &'r Option<RegisteredPath>| -> Result<&'r RegisteredPath> {
            source
                .as_ref()
                .context("approved source request omitted its registered reference")
        };
        let range = |off: u64, len: u64| -> Result<()> {
            ensure!(
                off.checked_add(len).is_some_and(
                    |end| end <= policy.limits.max_file_bytes && end <= i64::MAX as u64
                ),
                "source per-file byte limit exceeded"
            );
            Ok(())
        };
        match request {
            Request::TcpListen {
                key,
                token,
                port_lo,
                port_hi,
                congestion_control,
                send_rate,
            } => {
                ensure!(
                    self.control,
                    "source TCP listener requires the control connection"
                );
                let tcp = &policy.transport;
                tcp.permission.check_tcp_listener(key.as_deref(), token)?;
                ensure!(
                    (*port_lo, *port_hi) == (tcp.port_lo, tcp.port_hi)
                        && congestion_control == &tcp.congestion_control
                        && *send_rate == policy.send_rate,
                    "source TCP settings differ from approval"
                );
                ensure!(
                    !state.tcp_listener_started,
                    "approved source TCP listener already started"
                );
                state.tcp_listener_started = true;
            }
            Request::UdpListen { .. } => {
                let transport = &policy.transport;
                transport.permission.check_udp_listener(
                    request,
                    self.control,
                    (transport.port_lo, transport.port_hi),
                    policy.send_rate,
                )?;
                ensure!(
                    !state.udp_listener_started,
                    "approved source UDP listener already started"
                );
                state.udp_listener_started = true;
            }
            Request::CreateSendBudget { rate, gently } => {
                ensure!(
                    self.control && Some(*rate) == policy.send_rate && !gently,
                    "source sender budget differs from approval"
                );
            }
            Request::ConfigureHashing(hashing) | Request::ConfigureTransferHashing(hashing) => {
                ensure!(
                    *hashing == policy.hashing,
                    "source hashing differs from approval"
                );
            }
            Request::ConfigurePreservation {
                selection,
                sparse,
                destination,
                ..
            } => {
                ensure!(
                    !destination && *selection == policy.preservation && *sparse == policy.sparse,
                    "source metadata policy differs from approval"
                );
            }
            Request::Scan {
                source: reference, ..
            } => {
                path = Some(source(reference)?);
            }
            Request::StatMany {
                paths: labels,
                sources,
                ..
            } => {
                paths = sources
                    .as_ref()
                    .context("source stat omitted registered references")?
                    .iter()
                    .collect();
                ensure!(
                    paths.len() == labels.len(),
                    "source stat reference count differs"
                );
            }
            Request::ReadRange {
                source: reference,
                off,
                len,
                ..
            }
            | Request::ReadComparedRange {
                source: reference,
                off,
                len,
                ..
            } => {
                range(*off, u64::from(*len))?;
                bytes = u64::from(*len);
                ensure!(
                    bytes <= crate::proto::MAX_READ_BYTES,
                    "source read exceeds frame limit"
                );
                path = Some(source(reference)?);
            }
            Request::ReadSmallBatch(reads) => {
                for read in reads {
                    range(0, u64::from(read.len))?;
                    bytes = bytes
                        .checked_add(u64::from(read.len))
                        .context("source byte count overflow")?;
                    paths.push(source(&read.source)?);
                }
                ensure!(
                    bytes <= crate::proto::MAX_READ_BYTES,
                    "source batch exceeds frame limit"
                );
            }
            // Grouped comparison of small files reads each whole file and
            // returns at most its differing blocks; charge the whole length.
            Request::ReadDifferingBatch { reads, .. }
            | Request::ReadCompactDifferingBatch { reads, .. } => {
                for read in reads {
                    range(0, u64::from(read.len))?;
                    bytes = bytes
                        .checked_add(u64::from(read.len))
                        .context("source byte count overflow")?;
                    paths.push(source(&read.source)?);
                }
                ensure!(
                    bytes <= crate::proto::MAX_READ_BYTES,
                    "source batch exceeds frame limit"
                );
            }
            Request::ReadStream(stream) => {
                stream.validate()?;
                range(stream.off, stream.end - stream.off)?;
                path = Some(source(&stream.source)?);
                // Each generated ReadRange must be admitted separately. This
                // permits cancellation and charges only the requested chunks.
            }
            Request::HashBlocks {
                source: reference,
                off,
                len,
                block,
                which,
                ..
            } => {
                ensure!(
                    matches!(which, Which::Final),
                    "approved source cannot hash a partial"
                );
                ensure!(
                    *block == policy.limits.hash_block_bytes
                        && crate::proto::hash_response_fits(*block, *len),
                    "source hash block policy differs from approval"
                );
                range(*off, *len)?;
                path = Some(source(reference)?);
            }
            Request::FileHash {
                source: reference, ..
            } => {
                path = Some(source(reference)?);
            }
            Request::TransportStats => {}
            _ => bail!("request is not valid on an approved source"),
        }
        let requested_bytes = state
            .requested_bytes
            .checked_add(bytes)
            .context("source byte count overflow")?;
        ensure!(
            requested_bytes <= policy.limits.max_total_bytes,
            "source total-byte limit exceeded"
        );
        match path {
            Some(path) => {
                let mut last = self.last_path.borrow_mut();
                if last.as_ref().is_some_and(|(root, relative)| {
                    *root == path.root() && relative.as_slice() == path.relative()
                }) {
                    // Counted before and never uncounted; the root and
                    // selection checks still apply.
                    self.authority.check_path(&state, path)?;
                } else {
                    let digest = self.authority.path_digest(path);
                    self.authority.record_paths(&mut state, [(path, digest)])?;
                    let (root, relative) = last.get_or_insert_with(|| (path.root(), Vec::new()));
                    *root = path.root();
                    relative.clear();
                    relative.extend_from_slice(path.relative());
                }
            }
            None => self.authority.record_paths(
                &mut state,
                paths
                    .into_iter()
                    .map(|path| (path, self.authority.path_digest(path))),
            )?,
        }
        state.requested_bytes = requested_bytes;
        Ok(())
    }

    /// Scan entries are relative to the already-authorized scan root. Count
    /// distinct paths across connections, including reported ignored entries.
    pub(crate) fn record_scan<'a>(
        &self,
        root: &RegisteredPath,
        entries: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<()> {
        let mut state = self.authority.state.lock().unwrap();
        self.authority.check_open(&state)?;
        self.authority.check_path(&state, root)?;
        let paths = entries
            .into_iter()
            .map(|entry| root.join(entry))
            .collect::<Result<Vec<_>>>()?;
        self.authority.record_paths(
            &mut state,
            paths
                .iter()
                .map(|path| (path, self.authority.path_digest(path))),
        )
    }

    /// Whole-file hashing has no length in its wire request. Bound it while
    /// reading, rather than learning that it exceeded approval after EOF. A
    /// batch is authorized and bounded file by file, as that many requests.
    pub(crate) fn file_hash(&self, ops: &mut FsOps, request: &Request) -> Result<Response> {
        match request {
            Request::FileHash { path, source } => {
                let (size, hash) = self.hash_one(ops, path, source.as_ref())?;
                Ok(Response::FileHash { size, hash })
            }
            Request::FileHashBatch(files) => {
                ensure!(
                    files.len() <= crate::proto::MAX_HASHED_FILES,
                    "a batch names too many files to hash"
                );
                let hashes = files
                    .iter()
                    .map(|file| {
                        self.hash_one(ops, &file.path, file.source.as_ref())
                            .map_err(|error| crate::fsops::wire_error(&error))
                    })
                    .collect();
                // An approval that ended meanwhile refuses the batch, as it
                // refuses a single request, and keeps the connection.
                self.authority
                    .check_open(&self.authority.state.lock().unwrap())?;
                Ok(Response::FileHashBatch(hashes))
            }
            _ => bail!("expected an approved source file hash"),
        }
    }

    fn hash_one(
        &self,
        ops: &mut FsOps,
        path: &[u8],
        source: Option<&RegisteredPath>,
    ) -> Result<(u64, crate::proto::ContentDigest)> {
        self.authorize(&Request::FileHash {
            path: path.to_vec(),
            source: source.cloned(),
        })?;
        let mut first = true;
        ops.whole_file_hash(path, source, &mut |file, size| {
            let state = self.authority.state.lock().unwrap();
            self.authority.check_open(&state)?;
            drop(state);
            if first {
                ensure!(
                    file.metadata()?.len() <= self.authority.policy.limits.max_file_bytes,
                    "source per-file byte limit exceeded"
                );
                first = false;
            }
            ensure!(
                size <= self.authority.policy.limits.max_file_bytes,
                "source per-file byte limit exceeded"
            );
            Ok(())
        })
    }
}

impl Drop for SourceConnection {
    fn drop(&mut self) {
        let mut state = self.authority.state.lock().unwrap();
        state.live_connections -= 1;
        if self.control {
            state.open = false;
        }
        self.authority.worker_changed.notify_all();
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::approved_file;
