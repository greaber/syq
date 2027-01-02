//! Session-scoped descriptor registration and exact cross-process handoff.
//!
//! A control process owns the registry and keeps every registered root and
//! exact source-leaf object open. Threads in that process clone descriptors
//! directly; independent workers use a private, secret-authenticated Unix
//! socket and receive the same open file descriptions with `SCM_RIGHTS`. No
//! worker reopens an operator pathname.
//!
//! The same socket takes connections the other way: a process that an SSH
//! session started for a worker hands the session's pipes (or a local
//! coordinator hands one end of a socket pair) to the control process, which
//! serves the connection on a thread of its own, as it serves a TCP worker.
//! Every worker of a copy then runs in the process that holds the copy's
//! state.

use crate::private_broker::{
    BrokerBase, BrokerDirectory, BrokerTicket, PrivateBroker, PrivateBrokerConfig, TrackedStream,
    TICKET_SECRET_LEN,
};
#[cfg(test)]
use crate::process::CommandExt as _;
use crate::server::ClientGone;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const HANDOFF_MAGIC: &[u8; 8] = b"SYQFD001";
const SECRET_LEN: usize = TICKET_SECRET_LEN;
/// Every request carries the session secret, a registered root's identifier
/// and a descriptor kind (or, first on a connection, asks to hand it over).
const HANDOFF_REQUEST_LEN: usize = HANDOFF_MAGIC.len() + SECRET_LEN + size_of::<u64>() + 1;
const RESPONSE_OK: u8 = 0;
const RESPONSE_REJECTED: u8 = 1;
const RESPONSE_INTERNAL: u8 = 2;
/// The kind byte of a request that hands over a connection to serve rather
/// than claiming a descriptor.
const CONNECTION_REQUEST: u8 = 0x80;
/// The bytes a handing-over process may already have read from its
/// connection: the peer's preamble and Hello, and what a buffered read took
/// past them.
const MAX_HANDED_PREFIX: usize = crate::proto::MAX_HANDSHAKE_FRAME + (64 << 10);
/// How a served connection ended, sent to the process that handed it over.
const CONNECTION_ENDED: u8 = 0;
const CONNECTION_FAILED: u8 = 1;
/// Its client has left (`ClientGone`).
const CONNECTION_LEFT: u8 = 2;
/// Longest failure text sent back to the process that handed over a
/// connection.
const MAX_ENDING_MESSAGE: usize = 64 << 10;
const BROKER_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Most source selections one copy registers with an endpoint session. Every
/// worker connection carries and holds every root, so setup time, memory and
/// the receiver's decoding budget grow with roots times workers, and pruning
/// compares every pair of roots. This many still fit at the
/// `MAX_WORKER_CONNECTIONS` one receiver serves; about three times as many
/// exhaust the decoding budget at 32 workers.
pub(crate) const MAX_SOURCE_ROOTS: usize = 1024;
/// Roots one session holds: the sources, plus the few directories and
/// streams it registers besides.
pub(crate) const DEFAULT_MAX_ROOTS: usize = MAX_SOURCE_ROOTS + 256;
const DEFAULT_MAX_CONNECTIONS: usize = 256;
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub(crate) struct RegisteredRootId(u64);

impl RegisteredRootId {
    pub(crate) fn get(self) -> u64 {
        self.0
    }
}

struct RegisteredRoot {
    descriptor: File,
    kind: RegisteredDescriptorKind,
    source_leaf: Option<File>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum RegisteredDescriptorKind {
    Directory,
    SourceLeaf,
    StreamRead,
    StreamWrite,
    Bandwidth,
}

impl RegisteredDescriptorKind {
    fn wire_byte(self) -> u8 {
        match self {
            Self::Directory => 0,
            Self::SourceLeaf => 1,
            Self::StreamRead => 2,
            Self::StreamWrite => 3,
            Self::Bandwidth => 4,
        }
    }

    fn from_wire_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Directory),
            1 => Some(Self::SourceLeaf),
            2 => Some(Self::StreamRead),
            3 => Some(Self::StreamWrite),
            4 => Some(Self::Bandwidth),
            _ => None,
        }
    }
}

struct RegistryState {
    next_id: u64,
    roots: HashMap<RegisteredRootId, RegisteredRoot>,
}

#[derive(Clone)]
pub(crate) struct RegisteredRootRegistry {
    state: Arc<Mutex<RegistryState>>,
    max_roots: usize,
}

impl RegisteredRootRegistry {
    fn new(max_roots: usize) -> Result<Self> {
        if max_roots == 0 {
            bail!("descriptor session needs at least one root slot");
        }
        Ok(Self {
            state: Arc::new(Mutex::new(RegistryState {
                next_id: 1,
                roots: HashMap::new(),
            })),
            max_roots,
        })
    }

    #[cfg(test)]
    pub(crate) fn register(&self, directory: File) -> Result<RegisteredRootId> {
        Ok(self.register_many(vec![directory])?.remove(0))
    }

    pub(crate) fn register_many(&self, directories: Vec<File>) -> Result<Vec<RegisteredRootId>> {
        if directories.is_empty() {
            return Ok(Vec::new());
        }
        for directory in &directories {
            let metadata = directory
                .metadata()
                .context("inspect directory registered with descriptor session")?;
            if !metadata.is_dir() {
                bail!("only directories may be registered as session roots");
            }
        }
        self.register_entries(
            directories
                .into_iter()
                .map(|directory| RegisteredRoot {
                    descriptor: directory,
                    kind: RegisteredDescriptorKind::Directory,
                    source_leaf: None,
                })
                .collect(),
        )
    }

    fn register_source_handles(
        &self,
        handles: Vec<(File, Option<File>)>,
    ) -> Result<Vec<RegisteredRootId>> {
        crate::fsops::look_up_each(&handles, |(directory, source_leaf)| {
            let metadata = directory
                .metadata()
                .context("inspect source directory registered with descriptor session")?;
            if !metadata.is_dir() {
                bail!("source authority roots must be directories");
            }
            if let Some(source_leaf) = source_leaf {
                let metadata = source_leaf
                    .metadata()
                    .context("inspect source leaf registered with descriptor session")?;
                if metadata.is_dir() {
                    bail!("exact source objects must not be directories");
                }
            }
            Ok(())
        })
        .into_iter()
        .collect::<Result<()>>()?;
        self.register_entries(
            handles
                .into_iter()
                .map(|(directory, source_leaf)| RegisteredRoot {
                    descriptor: directory,
                    kind: RegisteredDescriptorKind::Directory,
                    source_leaf,
                })
                .collect(),
        )
    }

    fn register_entries(&self, roots: Vec<RegisteredRoot>) -> Result<Vec<RegisteredRootId>> {
        if roots.is_empty() {
            return Ok(Vec::new());
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The single session budget is not a filesystem authority root.
        let new_len = state
            .roots
            .values()
            .chain(roots.iter())
            .filter(|entry| entry.kind != RegisteredDescriptorKind::Bandwidth)
            .count();
        if new_len > self.max_roots {
            bail!(
                "descriptor session root limit ({}) exceeded; split the operation into fewer distinct roots",
                self.max_roots
            );
        }
        let count = u64::try_from(roots.len()).context("too many session roots")?;
        let next_id = state
            .next_id
            .checked_add(count)
            .context("descriptor session exhausted root identifiers")?;
        let first_id = state.next_id;
        state.next_id = next_id;
        let mut ids = Vec::with_capacity(roots.len());
        for (offset, root) in roots.into_iter().enumerate() {
            let id = RegisteredRootId(first_id + offset as u64);
            state.roots.insert(id, root);
            ids.push(id);
        }
        Ok(ids)
    }

    #[cfg(test)]
    pub(crate) fn acquire(&self, id: RegisteredRootId) -> Result<File> {
        self.acquire_optional(id, RegisteredDescriptorKind::Directory)?
            .with_context(|| format!("unknown descriptor session root {}", id.0))
    }

    fn acquire_optional(
        &self,
        id: RegisteredRootId,
        kind: RegisteredDescriptorKind,
    ) -> Result<Option<File>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .roots
            .get(&id)
            .and_then(|root| match kind {
                kind if kind == root.kind => Some(&root.descriptor),
                RegisteredDescriptorKind::SourceLeaf => root.source_leaf.as_ref(),
                _ => None,
            })
            .map(File::try_clone)
            .transpose()
            .context("duplicate registered session descriptor")
    }

    fn contains(&self, id: RegisteredRootId, kind: RegisteredDescriptorKind) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .roots
            .get(&id)
            .is_some_and(|root| match kind {
                kind if kind == root.kind => true,
                RegisteredDescriptorKind::SourceLeaf => root.source_leaf.is_some(),
                _ => false,
            })
    }
}

/// A registered descriptor another process can claim: the session's broker,
/// which every process finds in this account's own directory
/// ([`BrokerBase::Account`]), and the entry it registered there.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DescriptorTicket {
    broker: BrokerTicket,
    root_id: RegisteredRootId,
    kind: RegisteredDescriptorKind,
}

impl DescriptorTicket {
    pub(crate) fn root_id(&self) -> RegisteredRootId {
        self.root_id
    }

    /// Tickets belong to the same endpoint session only when both the private
    /// broker's name and unguessable session secret match. Root IDs restart
    /// per registry and therefore cannot establish this relationship alone.
    pub(crate) fn same_session(&self, other: &Self) -> bool {
        self.broker == other.broker
    }

    pub(crate) fn is_bandwidth(&self) -> bool {
        self.kind == RegisteredDescriptorKind::Bandwidth
    }

    pub(crate) fn is_directory(&self) -> bool {
        self.kind == RegisteredDescriptorKind::Directory
    }

    pub(crate) fn is_source_leaf(&self) -> bool {
        self.kind == RegisteredDescriptorKind::SourceLeaf
    }

    pub(crate) fn stream_write(&self) -> Result<bool> {
        match self.kind {
            RegisteredDescriptorKind::StreamRead => Ok(false),
            RegisteredDescriptorKind::StreamWrite => Ok(true),
            _ => bail!("stream worker requires an exact stream file ticket"),
        }
    }

    /// The broker request that claims this ticket's descriptor.
    fn claim_request(&self) -> [u8; HANDOFF_REQUEST_LEN] {
        let mut request = [0u8; HANDOFF_REQUEST_LEN];
        request[..HANDOFF_MAGIC.len()].copy_from_slice(HANDOFF_MAGIC);
        let secret_start = HANDOFF_MAGIC.len();
        let root_start = secret_start + SECRET_LEN;
        let root_end = root_start + size_of::<u64>();
        request[secret_start..root_start].copy_from_slice(self.broker.secret());
        request[root_start..root_end].copy_from_slice(&self.root_id.0.to_be_bytes());
        request[root_end] = self.kind.wire_byte();
        request
    }

    #[cfg(test)]
    pub(crate) fn broker_path(&self) -> std::path::PathBuf {
        self.broker.socket_path(BrokerBase::Account)
    }
}

/// A connection another process handed to this process to serve, with the
/// bytes it had already read from the connection.
pub(crate) struct HandedConnection {
    pub(crate) prefix: Vec<u8>,
    pub(crate) transport: HandedTransport,
    /// The handing-over process waits on this socket until the connection
    /// ends; `report_end` tells it how.
    pub(crate) control: TrackedStream,
}

pub(crate) enum HandedTransport {
    /// An SSH session's input and output.
    Pipes { input: File, output: File },
    /// One end of a socket pair a local coordinator made.
    Socket(UnixStream),
}

impl HandedConnection {
    /// Tell the process handing this connection over that this process
    /// serves it. The handler sends this, or `refuse`, exactly once.
    pub(crate) fn accept(control: &mut TrackedStream) -> io::Result<()> {
        control.write_all(&[RESPONSE_OK])
    }

    /// Tell the process handing this connection over that this process will
    /// not serve it.
    pub(crate) fn refuse(self) {
        let mut control = self.control;
        let _ = control.write_all(&[RESPONSE_REJECTED]);
    }

    /// Tell the process that handed this connection over how it ended, so
    /// that it exits as a process serving the connection itself would have.
    pub(crate) fn report_end(mut control: impl Write, result: &Result<()>) {
        let mut ending = Vec::new();
        match result {
            Ok(()) => ending.push(CONNECTION_ENDED),
            Err(error) if error.is::<ClientGone>() => ending.push(CONNECTION_LEFT),
            Err(error) => {
                let mut message = format!("{error:#}").into_bytes();
                message.truncate(MAX_ENDING_MESSAGE);
                ending.push(CONNECTION_FAILED);
                ending.extend_from_slice(&(message.len() as u32).to_be_bytes());
                ending.extend_from_slice(&message);
            }
        }
        let _ = control.write_all(&ending);
    }
}

/// Serves a connection handed to this process: it accepts the connection
/// and serves it on a thread of its own, or refuses it.
pub(crate) type ConnectionHandler = Arc<dyn Fn(HandedConnection) -> Result<()> + Send + Sync>;

type HandlerCell = Arc<Mutex<Option<ConnectionHandler>>>;

/// Owns the endpoint session's roots and its independent-worker handoff
/// broker. Dropping it closes the broker before releasing the registered roots.
pub(crate) struct DescriptorSession {
    /// Kept until the session drops, and dropped before `registry`.
    _broker: PrivateBroker,
    registry: RegisteredRootRegistry,
    /// What joins the broker; every ticket of this session carries it.
    ticket: BrokerTicket,
}

impl DescriptorSession {
    #[cfg(test)]
    pub(crate) fn start(max_roots: usize, max_connections: usize) -> Result<Self> {
        Self::start_inner(max_roots, max_connections, false, HandlerCell::default())
    }

    fn start_inner(
        max_roots: usize,
        max_connections: usize,
        managed: bool,
        connections: HandlerCell,
    ) -> Result<Self> {
        let registry = RegisteredRootRegistry::new(max_roots)?;
        let secret: [u8; SECRET_LEN] = crate::tcp_records::random_bytes(SECRET_LEN)
            .try_into()
            .map_err(|_| anyhow!("generated descriptor broker secret has the wrong length"))?;
        let server_registry = registry.clone();
        let server_secret = secret;
        let config = PrivateBrokerConfig {
            directory: BrokerDirectory::Ticketed {
                prefix: "fd-",
                base: BrokerBase::Account,
            },
            listener_thread: "syq-fd-listener",
            client_thread: "syq-fd-client",
            inline_on_thread_failure: true,
            max_connections,
            io_timeout: BROKER_IO_TIMEOUT,
        };
        let handler = move |stream: TrackedStream, _connections| {
            let _ = serve_request(stream, &server_registry, &server_secret, &connections);
        };
        let broker = if managed {
            PrivateBroker::start_managed(config, handler)?
        } else {
            PrivateBroker::start(config, handler)?
        };
        let ticket = broker.ticket(secret)?;
        Ok(Self {
            _broker: broker,
            registry,
            ticket,
        })
    }

    #[cfg(test)]
    pub(crate) fn registry(&self) -> RegisteredRootRegistry {
        self.registry.clone()
    }

    #[cfg(test)]
    pub(crate) fn register(&self, directory: File) -> Result<RegisteredRootId> {
        self.registry.register(directory)
    }

    pub(crate) fn ticket(&self, root_id: RegisteredRootId) -> Result<DescriptorTicket> {
        self.ticket_for(root_id, RegisteredDescriptorKind::Directory)
    }

    fn source_leaf_ticket(&self, root_id: RegisteredRootId) -> Result<DescriptorTicket> {
        self.ticket_for(root_id, RegisteredDescriptorKind::SourceLeaf)
    }

    fn ticket_for(
        &self,
        root_id: RegisteredRootId,
        kind: RegisteredDescriptorKind,
    ) -> Result<DescriptorTicket> {
        if !self.registry.contains(root_id, kind) {
            bail!("unknown descriptor session root {}", root_id.0);
        }
        Ok(DescriptorTicket {
            broker: self.ticket.clone(),
            root_id,
            kind,
        })
    }

    fn acquire(&self, ticket: &DescriptorTicket) -> Result<File> {
        if ticket.broker != self.ticket {
            bail!("descriptor ticket does not belong to this endpoint session");
        }
        self.registry
            .acquire_optional(ticket.root_id, ticket.kind)?
            .with_context(|| format!("unknown descriptor session root {}", ticket.root_id.0))
    }
}

type SendBudget = (Arc<crate::bwlimit::transport::Budget>, DescriptorTicket);

/// A process-local view of one endpoint session. The control connection
/// creates the descriptor broker lazily when it registers a root. TCP workers
/// share this slot and clone the root directly; a fresh independent-worker
/// process has an empty slot and acquires the same root over the broker socket.
#[derive(Clone)]
pub(crate) struct DescriptorSessionSlot {
    session: Arc<Mutex<Option<DescriptorSession>>>,
    bandwidth: Arc<Mutex<Option<SendBudget>>>,
    /// Directory snapshots belong to this copy, shared by its local workers.
    pub(crate) partials: Arc<crate::fsops::PartialDirectories>,
    /// So do its opened sources.
    pub(crate) sources: Arc<crate::fsops::SharedSources>,
    /// And what is known of the link to its client.
    pub(crate) link: crate::compression::Link,
    closed: Arc<AtomicBool>,
    /// Serves connections other processes hand to this one; without it the
    /// broker refuses them.
    connections: HandlerCell,
    max_roots: usize,
    max_connections: usize,
}

impl Default for DescriptorSessionSlot {
    fn default() -> Self {
        Self {
            session: Arc::new(Mutex::new(None)),
            bandwidth: Arc::new(Mutex::new(None)),
            partials: Arc::default(),
            sources: Arc::default(),
            link: Default::default(),
            closed: Arc::new(AtomicBool::new(false)),
            connections: HandlerCell::default(),
            max_roots: DEFAULT_MAX_ROOTS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }
}

impl DescriptorSessionSlot {
    /// The caller handles signals and must close this session before exit.
    pub(crate) fn managed() -> Result<Self> {
        let connections = HandlerCell::default();
        Ok(Self {
            session: Arc::new(Mutex::new(Some(DescriptorSession::start_inner(
                DEFAULT_MAX_ROOTS,
                DEFAULT_MAX_CONNECTIONS,
                true,
                connections.clone(),
            )?))),
            connections,
            ..Self::default()
        })
    }

    /// Serve the worker connections other processes hand to this session
    /// with `handler`. `close` drops it again.
    pub(crate) fn serve_handed_connections(&self, handler: ConnectionHandler) {
        *self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(handler);
    }

    fn start_session(&self) -> Result<DescriptorSession> {
        DescriptorSession::start_inner(
            self.max_roots,
            self.max_connections,
            false,
            self.connections.clone(),
        )
    }

    /// All sending helpers in this endpoint session debit the same budget.
    pub(crate) fn send_budget(&self, rate: u64) -> Result<SendBudget> {
        self.send_budget_with_file(rate, None)
    }

    /// The one that this session has, if it does.
    pub(crate) fn budget(&self) -> Option<Arc<crate::bwlimit::transport::Budget>> {
        let budget = self.bandwidth.lock().unwrap();
        budget.as_ref().map(|(budget, _)| budget.clone())
    }

    /// Like [`Self::send_budget`], using a backing file already opened before
    /// Landlock confinement when one was prepared.
    pub(crate) fn send_budget_with_file(
        &self,
        rate: u64,
        prepared: Option<File>,
    ) -> Result<SendBudget> {
        anyhow::ensure!(rate > 0, "bandwidth rate must be positive");
        let mut budget = self.bandwidth.lock().unwrap();
        if let Some((existing, ticket)) = budget.as_ref() {
            anyhow::ensure!(!self.is_closed(), "descriptor session is closed");
            anyhow::ensure!(
                existing.limit() == rate,
                "session bandwidth rate is already configured"
            );
            return Ok((existing.clone(), ticket.clone()));
        }
        let (shared, file) = match prepared {
            Some(file) => crate::bwlimit::transport::Budget::shared_in(file, rate)?,
            None => crate::bwlimit::transport::Budget::shared(rate)?,
        };
        let ticket = self.register_file(file, RegisteredDescriptorKind::Bandwidth)?;
        let shared = Arc::new(shared);
        *budget = Some((shared.clone(), ticket.clone()));
        Ok((shared, ticket))
    }

    /// Stream tickets carry only one already-open regular file, never a path
    /// or directory authority. The kind fixes the worker's read/write direction.
    pub(crate) fn register_stream(&self, file: File, write: bool) -> Result<DescriptorTicket> {
        self.register_file(
            file,
            if write {
                RegisteredDescriptorKind::StreamWrite
            } else {
                RegisteredDescriptorKind::StreamRead
            },
        )
    }

    fn register_file(
        &self,
        file: File,
        kind: RegisteredDescriptorKind,
    ) -> Result<DescriptorTicket> {
        anyhow::ensure!(
            file.metadata()?.is_file(),
            "descriptor capability requires a regular file"
        );
        anyhow::ensure!(
            !self.closed.load(Ordering::Acquire),
            "descriptor session is closed"
        );
        let mut session = self.session.lock().unwrap_or_else(|p| p.into_inner());
        anyhow::ensure!(
            !self.closed.load(Ordering::Acquire),
            "descriptor session is closed"
        );
        if session.is_none() {
            *session = Some(self.start_session()?);
        }
        let session = session.as_ref().unwrap();
        let id = session
            .registry
            .register_entries(vec![RegisteredRoot {
                descriptor: file,
                kind,
                source_leaf: None,
            }])?
            .remove(0);
        session.ticket_for(id, kind)
    }

    /// Release a completed entry without reusing its capability identifier.
    pub(crate) fn release_stream(&self, ticket: &DescriptorTicket) {
        let session = self.session.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(session) = session.as_ref() {
            if ticket.broker == session.ticket && ticket.stream_write().is_ok() {
                session
                    .registry
                    .state
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .roots
                    .remove(&ticket.root_id);
            }
        }
    }

    pub(crate) fn register(&self, directory: File) -> Result<DescriptorTicket> {
        Ok(self.register_many(vec![directory])?.remove(0))
    }

    pub(crate) fn register_many(&self, directories: Vec<File>) -> Result<Vec<DescriptorTicket>> {
        if directories.is_empty() {
            return Ok(Vec::new());
        }
        if self.closed.load(Ordering::Acquire) {
            bail!("descriptor session is closed");
        }
        let mut session = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.closed.load(Ordering::Acquire) {
            bail!("descriptor session is closed");
        }
        if session.is_none() {
            *session = Some(self.start_session()?);
        }
        let session = session.as_ref().expect("descriptor session initialized");
        session
            .registry
            .register_many(directories)?
            .into_iter()
            .map(|root_id| session.ticket(root_id))
            .collect()
    }

    /// Atomically register each source authority directory together with its
    /// optional exact-leaf object. Both tickets share one opaque root ID but
    /// carry distinct descriptor kinds, so neither can be substituted for the
    /// other during worker initialization.
    pub(crate) fn register_source_handles(
        &self,
        handles: Vec<(File, Option<File>)>,
    ) -> Result<Vec<(DescriptorTicket, Option<DescriptorTicket>)>> {
        if handles.is_empty() {
            return Ok(Vec::new());
        }
        if self.closed.load(Ordering::Acquire) {
            bail!("descriptor session is closed");
        }
        let mut session = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.closed.load(Ordering::Acquire) {
            bail!("descriptor session is closed");
        }
        if session.is_none() {
            *session = Some(self.start_session()?);
        }
        let session = session.as_ref().expect("descriptor session initialized");
        let has_leaf: Vec<_> = handles.iter().map(|(_, leaf)| leaf.is_some()).collect();
        session
            .registry
            .register_source_handles(handles)?
            .into_iter()
            .zip(has_leaf)
            .map(|(root_id, has_leaf)| {
                Ok((
                    session.ticket(root_id)?,
                    has_leaf
                        .then(|| session.source_leaf_ticket(root_id))
                        .transpose()?,
                ))
            })
            .collect()
    }

    pub(crate) fn acquire(&self, ticket: &DescriptorTicket) -> Result<File> {
        Ok(self.acquire_many(&[ticket])?.remove(0))
    }

    /// Acquire several descriptors of one endpoint session: cloned from this
    /// process's registry when it owns the session, otherwise claimed over a
    /// single broker connection.
    pub(crate) fn acquire_many(&self, tickets: &[&DescriptorTicket]) -> Result<Vec<File>> {
        let session = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(session) = session.as_ref() {
            return tickets
                .iter()
                .map(|ticket| session.acquire(ticket))
                .collect();
        }
        drop(session);
        if self.closed.load(Ordering::Acquire) {
            bail!("descriptor session is closed");
        }
        acquire_descriptors(tickets)
    }

    /// End the control session even if its detached TCP listener still holds
    /// a clone of this slot. This synchronously stops the broker and releases
    /// its private socket directory.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        // The handler may hold a clone of this slot.
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some((budget, _)) = self.bandwidth.lock().unwrap().take() {
            budget.close();
        }
        let session = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        drop(session);
        self.sources.clear();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Connections this session's broker has accepted so far.
    #[cfg(test)]
    pub(crate) fn broker_connections(&self) -> u64 {
        self.session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map_or(0, |session| session._broker.opened_connections())
    }
}

/// Claim a registered root from an independent process. The returned
/// descriptor refers to the exact registered object even if its original
/// pathname has been renamed or replaced.
#[cfg(test)]
pub(crate) fn acquire_descriptor(ticket: &DescriptorTicket) -> Result<File> {
    Ok(acquire_descriptors(&[ticket])?.remove(0))
}

/// The process that owns a ticket's session is not on this machine: it has
/// ended, or the copy started it on another.
#[derive(Debug)]
pub(crate) struct NoHelper;

impl std::fmt::Display for NoHelper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot reach the helper that this copy started with")
    }
}

/// Connect to the process that owns `ticket`'s session.
fn connect_to_helper(ticket: &DescriptorTicket) -> Result<UnixStream> {
    ticket.broker.connect(BrokerBase::Account).map_err(|error| {
        // One that was killed leaves its socket, which refuses.
        let absent = error.chain().any(|cause| {
            let kind = cause.downcast_ref::<io::Error>().map(io::Error::kind);
            matches!(
                kind,
                Some(io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused)
            )
        });
        let error = error.context("connect to descriptor broker");
        if absent {
            error.context(NoHelper)
        } else {
            error
        }
    })
}

/// Claim several registered descriptors of one endpoint session over a
/// single broker connection, in order. Each claim is a complete request with
/// the session secret; the broker checks every one exactly as it checks a
/// claim on a connection of its own, and closes the connection after the
/// first one it refuses.
pub(crate) fn acquire_descriptors(tickets: &[&DescriptorTicket]) -> Result<Vec<File>> {
    let Some(first) = tickets.first() else {
        return Ok(Vec::new());
    };
    if tickets.iter().any(|ticket| !ticket.same_session(first)) {
        bail!("descriptor tickets belong to different endpoint sessions");
    }
    let mut stream = connect_to_helper(first)?;
    stream.set_read_timeout(Some(BROKER_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(BROKER_IO_TIMEOUT))?;
    let mut descriptors = Vec::with_capacity(tickets.len());
    for ticket in tickets {
        stream.write_all(&ticket.claim_request())?;
        // One claim at a time: a reply is read before the next claim is
        // sent, so replies never queue up and run together on the socket.
        let (status, descriptor) = receive_descriptor(&stream)?;
        descriptors.push(match (status, descriptor) {
            (RESPONSE_OK, Some(descriptor)) => descriptor,
            (RESPONSE_OK, None) => {
                bail!("descriptor broker returned success without a descriptor")
            }
            (RESPONSE_REJECTED, None) => {
                bail!("descriptor broker rejected the session root request")
            }
            (RESPONSE_INTERNAL, None) => {
                bail!("descriptor broker could not duplicate the session root")
            }
            (_, Some(_)) => bail!("descriptor broker attached a descriptor to an error response"),
            (status, None) => bail!("descriptor broker returned unknown status {status}"),
        });
    }
    Ok(descriptors)
}

/// A connection handed to the process that owns its descriptor session. The
/// handing-over process waits here until that process has served it.
pub(crate) struct HandedOff(UnixStream);

impl HandedOff {
    /// Wait for the connection to end. An error carries the failure the
    /// serving process reported, or says that it ended without reporting.
    pub(crate) fn wait(mut self) -> Result<()> {
        // macOS refuses to change the timeout once the receiver has closed
        // its end, as when the connection already ended; what it sent is
        // still there to read.
        if let Err(error) = self.0.set_read_timeout(None) {
            if error.raw_os_error() != Some(libc::EINVAL) {
                return Err(error.into());
            }
        }
        let mut status = [0u8];
        if self.0.read_exact(&mut status).is_err() {
            bail!("the receiver ended while serving this connection");
        }
        match status[0] {
            CONNECTION_ENDED => Ok(()),
            CONNECTION_LEFT => Err(anyhow::Error::msg(ClientGone)),
            CONNECTION_FAILED => {
                let mut length = [0u8; 4];
                self.0.read_exact(&mut length)?;
                let length = (u32::from_be_bytes(length) as usize).min(MAX_ENDING_MESSAGE);
                let mut message = vec![0; length];
                self.0.read_exact(&mut message)?;
                Err(anyhow!("{}", String::from_utf8_lossy(&message)))
            }
            status => bail!("the receiver reported unknown connection status {status}"),
        }
    }
}

/// Hand this process's standard input and output, an SSH session's, over
/// `socket`, which its listener has already admitted, and wait until the
/// listening process has served them.
pub(crate) fn hand_over_standard_streams(socket: UnixStream) -> Result<()> {
    let handed = hand_over_streams(socket, 0, 1)?;
    release_standard_streams()?;
    handed.wait()
}

/// Hand a connection's `input` and `output` over `socket`, which its
/// listener has already admitted, once the listening process takes them.
pub(crate) fn hand_over_streams(
    socket: UnixStream,
    input: RawFd,
    output: RawFd,
) -> Result<HandedOff> {
    socket.set_read_timeout(Some(BROKER_IO_TIMEOUT))?;
    socket.set_write_timeout(Some(BROKER_IO_TIMEOUT))?;
    send_message(socket.as_raw_fd(), &[CONNECTION_REQUEST], &[input, output])?;
    let mut handed = HandedOff(socket);
    let mut response = [0u8];
    match handed.0.read_exact(&mut response) {
        Ok(()) if response[0] == RESPONSE_OK => Ok(handed),
        Ok(()) => bail!("the receiver refused the worker connection"),
        Err(error) => Err(error).context("the receiver did not take the worker connection"),
    }
}

/// Receive the standard input and output a worker's SSH session process
/// hands over `socket` (`hand_over_standard_streams`).
pub(crate) fn receive_standard_streams(socket: &UnixStream) -> Result<(File, File)> {
    let (payload, mut descriptors) = receive_message(socket, 1)?;
    anyhow::ensure!(
        payload == [CONNECTION_REQUEST] && descriptors.len() == 2,
        "malformed worker connection handoff"
    );
    let output = descriptors.pop().unwrap();
    let input = descriptors.pop().unwrap();
    Ok((input, output))
}

/// Point standard input and output at /dev/null once another process serves
/// the connection they carried: only that process then holds the session's
/// input and output, so it alone reads and answers them, and they close when
/// it is done.
pub(crate) fn release_standard_streams() -> Result<()> {
    let null = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("open /dev/null")?;
    for descriptor in [0, 1] {
        if unsafe { libc::dup2(null.as_raw_fd(), descriptor) } < 0 {
            return Err(io::Error::last_os_error()).context("release the worker connection");
        }
    }
    Ok(())
}

/// Hand the connection whose input is `input` and output `output` to the
/// process that owns `ticket`'s session, with the bytes already read from it.
pub(crate) fn hand_off_pipes(
    ticket: &DescriptorTicket,
    prefix: &[u8],
    input: RawFd,
    output: RawFd,
) -> Result<HandedOff> {
    hand_off(ticket, prefix, &[input, output])
}

/// Hand `socket`, a connection nothing has read from yet, to the process that
/// owns `ticket`'s session.
pub(crate) fn hand_off_socket(ticket: &DescriptorTicket, socket: RawFd) -> Result<HandedOff> {
    hand_off(ticket, &[], &[socket])
}

fn hand_off(ticket: &DescriptorTicket, prefix: &[u8], descriptors: &[RawFd]) -> Result<HandedOff> {
    anyhow::ensure!(
        prefix.len() <= MAX_HANDED_PREFIX,
        "connection prefix is too long to hand over"
    );
    let mut stream = connect_to_helper(ticket)?;
    stream.set_read_timeout(Some(BROKER_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(BROKER_IO_TIMEOUT))?;
    let mut request = [0u8; HANDOFF_REQUEST_LEN];
    request[..HANDOFF_MAGIC.len()].copy_from_slice(HANDOFF_MAGIC);
    let secret_start = HANDOFF_MAGIC.len();
    request[secret_start..secret_start + SECRET_LEN].copy_from_slice(ticket.broker.secret());
    request[HANDOFF_REQUEST_LEN - 1] = CONNECTION_REQUEST;
    stream.write_all(&request)?;
    send_message(
        stream.as_raw_fd(),
        &(prefix.len() as u32).to_be_bytes(),
        descriptors,
    )?;
    stream.write_all(prefix)?;
    let mut response = [0u8];
    match stream.read_exact(&mut response) {
        Ok(()) if response[0] == RESPONSE_OK => Ok(HandedOff(stream)),
        Ok(()) => bail!("the receiver refused the worker connection"),
        Err(error) => Err(error).context("the receiver did not take the worker connection"),
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::HandedOff;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    /// The input of a handed-over SSH session, closed as sshd closes it
    /// once the session's process has exited: when that process is told the
    /// connection is over, or its socket closes.
    pub(crate) struct SessionInput(Arc<Mutex<Option<std::io::PipeWriter>>>);

    impl SessionInput {
        pub(crate) fn closed_after(input: std::io::PipeWriter, handed: HandedOff) -> Self {
            let input = Arc::new(Mutex::new(Some(input)));
            let closing = input.clone();
            std::thread::spawn(move || {
                let _ = handed.wait();
                closing.lock().unwrap().take();
            });
            Self(input)
        }
    }

    impl Drop for SessionInput {
        fn drop(&mut self) {
            self.0.lock().unwrap().take();
        }
    }

    impl Write for SessionInput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            match self.0.lock().unwrap().as_mut() {
                Some(input) => input.write(bytes),
                None => Err(io::ErrorKind::BrokenPipe.into()),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            match self.0.lock().unwrap().as_mut() {
                Some(input) => input.flush(),
                None => Ok(()),
            }
        }
    }
}

fn serve_request(
    mut stream: TrackedStream,
    registry: &RegisteredRootRegistry,
    secret: &[u8; SECRET_LEN],
    connections: &HandlerCell,
) -> Result<()> {
    let mut request = [0u8; HANDOFF_REQUEST_LEN];
    stream.read_exact(&mut request)?;
    if authenticated(&request, secret) && request[HANDOFF_REQUEST_LEN - 1] == CONNECTION_REQUEST {
        return accept_connection(stream, connections);
    }
    // A connection may carry any number of claims, each authenticated on
    // its own. Only a connection's first request can hand it over.
    while serve_claim(&mut stream, &request, secret, registry)? {
        if !read_request(&mut stream, &mut request)? {
            break;
        }
    }
    Ok(())
}

fn authenticated(request: &[u8; HANDOFF_REQUEST_LEN], secret: &[u8; SECRET_LEN]) -> bool {
    let secret_start = HANDOFF_MAGIC.len();
    request[..secret_start] == *HANDOFF_MAGIC
        && bool::from(subtle::ConstantTimeEq::ct_eq(
            &request[secret_start..secret_start + SECRET_LEN],
            secret.as_slice(),
        ))
}

/// Read the next request on a connection. False when the client closed it
/// between requests.
fn read_request(
    stream: &mut TrackedStream,
    request: &mut [u8; HANDOFF_REQUEST_LEN],
) -> io::Result<bool> {
    let first = loop {
        match stream.read(request) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => break result?,
        }
    };
    if first == 0 {
        return Ok(false);
    }
    stream.read_exact(&mut request[first..])?;
    Ok(true)
}

/// Take a connection another process hands over: its descriptors, then the
/// bytes it already read from it. The handler serves it from here on.
fn accept_connection(stream: TrackedStream, connections: &HandlerCell) -> Result<()> {
    let handler = connections
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let socket = stream.try_clone()?;
    let (header, mut descriptors) = receive_message(&socket, size_of::<u32>())?;
    let mut stream = stream;
    let Some(handler) = handler else {
        stream.write_all(&[RESPONSE_REJECTED])?;
        return Ok(());
    };
    let length = header
        .as_slice()
        .try_into()
        .map(u32::from_be_bytes)
        .context("malformed connection handoff")? as usize;
    anyhow::ensure!(
        length <= MAX_HANDED_PREFIX,
        "handed connection prefix is too long"
    );
    let mut prefix = vec![0; length];
    stream.read_exact(&mut prefix)?;
    let transport = match descriptors.len() {
        2 => {
            let output = descriptors.pop().unwrap();
            let input = descriptors.pop().unwrap();
            HandedTransport::Pipes { input, output }
        }
        1 if prefix.is_empty() => {
            let socket = descriptors.pop().unwrap();
            anyhow::ensure!(
                socket.metadata()?.file_type().is_socket(),
                "a handed socket must be a socket"
            );
            HandedTransport::Socket(UnixStream::from(std::os::fd::OwnedFd::from(socket)))
        }
        _ => {
            stream.write_all(&[RESPONSE_REJECTED])?;
            return Ok(());
        }
    };
    handler(HandedConnection {
        prefix,
        transport,
        control: stream,
    })
}

/// Answer one claim request. Returns whether it was granted; the connection
/// ends after a refused claim.
fn serve_claim(
    stream: &mut TrackedStream,
    request: &[u8; HANDOFF_REQUEST_LEN],
    secret: &[u8; SECRET_LEN],
    registry: &RegisteredRootRegistry,
) -> Result<bool> {
    if !authenticated(request, secret) {
        stream.write_all(&[RESPONSE_REJECTED])?;
        return Ok(false);
    }
    let root_start = HANDOFF_MAGIC.len() + SECRET_LEN;
    let root_end = root_start + size_of::<u64>();
    let root_id = RegisteredRootId(u64::from_be_bytes(
        request[root_start..root_end]
            .try_into()
            .expect("request root identifier has a fixed length"),
    ));
    let Some(kind) = RegisteredDescriptorKind::from_wire_byte(request[root_end]) else {
        stream.write_all(&[RESPONSE_REJECTED])?;
        return Ok(false);
    };
    match registry.acquire_optional(root_id, kind) {
        Ok(Some(directory)) => {
            send_message(stream.as_raw_fd(), &[RESPONSE_OK], &[directory.as_raw_fd()])?;
            Ok(true)
        }
        Ok(None) => {
            stream.write_all(&[RESPONSE_REJECTED])?;
            Ok(false)
        }
        Err(_) => {
            stream.write_all(&[RESPONSE_INTERNAL])?;
            Ok(false)
        }
    }
}

const MAX_MESSAGE_DESCRIPTORS: usize = 3;
const MESSAGE_CONTROL_LEN: usize = unsafe {
    libc::CMSG_SPACE((MAX_MESSAGE_DESCRIPTORS * size_of::<RawFd>()) as libc::c_uint) as usize
};

#[repr(C)]
union MessageControl {
    _align: libc::cmsghdr,
    bytes: [u8; MESSAGE_CONTROL_LEN],
}

/// Send one payload together with up to three descriptors, as the session
/// pool hands a session over. Payload and descriptors travel in one message,
/// so a reader cannot consume one without the other.
pub(crate) fn send_message(socket: RawFd, payload: &[u8], descriptors: &[RawFd]) -> io::Result<()> {
    if payload.is_empty() || descriptors.len() > MAX_MESSAGE_DESCRIPTORS {
        return Err(io::Error::other("unsupported descriptor message"));
    }
    let mut payload = payload.to_vec();
    let mut iovec = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut control = MessageControl {
        bytes: [0; MESSAGE_CONTROL_LEN],
    };
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1;
    if !descriptors.is_empty() {
        let data_len = std::mem::size_of_val(descriptors);
        message.msg_control = unsafe { control.bytes.as_mut_ptr().cast() };
        message.msg_controllen = unsafe { libc::CMSG_SPACE(data_len as libc::c_uint) } as _;
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&message);
            if header.is_null() {
                return Err(io::Error::other("SCM_RIGHTS control buffer is too small"));
            }
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(data_len as libc::c_uint) as _;
            for (index, descriptor) in descriptors.iter().enumerate() {
                std::ptr::write_unaligned(
                    libc::CMSG_DATA(header).cast::<RawFd>().add(index),
                    *descriptor,
                );
            }
        }
    }
    loop {
        let sent = unsafe { libc::sendmsg(socket, &message, 0) };
        if sent == payload.len() as isize {
            return Ok(());
        }
        if sent >= 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "descriptor message was sent incompletely",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Receive one payload of at most `max_payload` bytes and the descriptors
/// sent with it, each wrapped exactly once and close-on-exec.
pub(crate) fn receive_message(
    socket: &UnixStream,
    max_payload: usize,
) -> io::Result<(Vec<u8>, Vec<File>)> {
    #[cfg(target_os = "macos")]
    return receive_message_waiting(socket, max_payload);
    #[cfg(not(target_os = "macos"))]
    loop {
        match receive_message_once(socket.as_raw_fd(), max_payload, 0) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

// Darwin cannot receive SCM_RIGHTS with close-on-exec set atomically. Only
// the nonblocking receive and descriptor protection belong under the launch
// guard; waiting for a slow pool must not serialize unrelated child launches.
#[cfg(any(target_os = "macos", test))]
fn receive_message_waiting(
    socket: &UnixStream,
    max_payload: usize,
) -> io::Result<(Vec<u8>, Vec<File>)> {
    use std::time::Instant;
    let deadline = socket
        .read_timeout()?
        .map(|timeout| Instant::now() + timeout);
    let flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let nonblocking = flags & libc::O_NONBLOCK != 0;
    loop {
        let result = crate::process::with_inheritance_guard(|| {
            receive_message_once(socket.as_raw_fd(), max_payload, libc::MSG_DONTWAIT)
        });
        match result {
            Err(error) if error.kind() == io::ErrorKind::Interrupted && nonblocking => continue,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && !nonblocking => {}
            result => return result,
        }
        loop {
            let milliseconds = match deadline {
                None => -1,
                Some(deadline) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    remaining
                        .as_nanos()
                        .div_ceil(1_000_000)
                        .min(i32::MAX as u128) as i32
                }
            };
            let mut poll = libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut poll, 1, milliseconds) };
            if ready > 0 {
                break;
            }
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            // A signal or an early timeout must not restart the socket's budget.
        }
    }
}

fn receive_message_once(
    socket: RawFd,
    max_payload: usize,
    flags: libc::c_int,
) -> io::Result<(Vec<u8>, Vec<File>)> {
    let mut payload = vec![0u8; max_payload];
    let mut iovec = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut control = MessageControl {
        bytes: [0; MESSAGE_CONTROL_LEN],
    };
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &mut iovec;
    message.msg_iovlen = 1;
    message.msg_control = unsafe { control.bytes.as_mut_ptr().cast() };
    message.msg_controllen = MESSAGE_CONTROL_LEN as _;
    #[cfg(target_os = "linux")]
    let flags = flags | libc::MSG_CMSG_CLOEXEC;
    let received = unsafe { libc::recvmsg(socket, &mut message, flags) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed without a message",
        ));
    }
    payload.truncate(received as usize);
    let mut descriptors = Vec::new();
    let mut malformed = message.msg_flags & libc::MSG_CTRUNC != 0;
    // SAFETY: recvmsg filled `control` through `message` and set
    // `msg_controllen` to the bytes it wrote, which bounds the header walk.
    // Every SCM_RIGHTS payload holds descriptors this process now owns; each
    // is wrapped exactly once so a later rejection closes all of them.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let header_len = libc::CMSG_LEN(0) as usize;
            let control_len = (*header).cmsg_len as usize;
            if (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_RIGHTS
                && control_len >= header_len
            {
                let data_len = control_len - header_len;
                malformed |= data_len == 0 || !data_len.is_multiple_of(size_of::<RawFd>());
                for index in 0..data_len / size_of::<RawFd>() {
                    let raw = std::ptr::read_unaligned(
                        libc::CMSG_DATA(header).cast::<RawFd>().add(index),
                    );
                    descriptors.push(File::from_raw_fd(raw));
                }
            } else {
                malformed = true;
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    if malformed || descriptors.len() > MAX_MESSAGE_DESCRIPTORS {
        drop(descriptors);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "descriptor message carried malformed ancillary data",
        ));
    }
    for descriptor in &descriptors {
        set_close_on_exec(descriptor)?;
    }
    Ok((payload, descriptors))
}

/// Receive the broker's one-byte status and the descriptor sent with it.
fn receive_descriptor(socket: &UnixStream) -> io::Result<(u8, Option<File>)> {
    // Room for a second byte detects an oversized response.
    let (status, mut descriptors) =
        receive_message(socket, 2).map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "descriptor broker closed without a response",
            ),
            io::ErrorKind::InvalidData => io::Error::new(
                io::ErrorKind::InvalidData,
                "descriptor broker returned malformed ancillary data",
            ),
            _ => error,
        })?;
    if status.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "descriptor broker returned an oversized response",
        ));
    }
    if descriptors.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "descriptor broker returned malformed ancillary data",
        ));
    }
    Ok((status[0], descriptors.pop()))
}

fn set_close_on_exec(file: &File) -> io::Result<()> {
    let flags = loop {
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        if flags >= 0 {
            break flags;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    loop {
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;
    use std::os::unix::fs::MetadataExt;
    use std::process::Command;

    const CHILD_ENV: &str = "SYQ_TEST_DESCRIPTOR_BROKER_CHILD";
    const CHILD_TEST: &str =
        "descriptor_broker::tests::independent_process_receives_exact_registered_descriptor";

    fn read_at(directory: &File, name: &CStr) -> Vec<u8> {
        let descriptor = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(
            descriptor >= 0,
            "openat failed: {}",
            io::Error::last_os_error()
        );
        let mut file = unsafe { File::from_raw_fd(descriptor) };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn stream_tickets_preserve_direction_across_the_broker() {
        use std::fs;
        use std::os::unix::fs::FileExt;
        let temporary = crate::test_support::tempdir().unwrap();
        let path = temporary.path().join("file");
        fs::write(&path, b"old").unwrap();
        let session = DescriptorSessionSlot::default();
        let ticket = session
            .register_stream(
                fs::OpenOptions::new().write(true).open(&path).unwrap(),
                true,
            )
            .unwrap();
        assert!(ticket.stream_write().unwrap());
        acquire_descriptor(&ticket)
            .unwrap()
            .write_all_at(b"new", 0)
            .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        for kind in [
            RegisteredDescriptorKind::Directory,
            RegisteredDescriptorKind::SourceLeaf,
            RegisteredDescriptorKind::StreamRead,
        ] {
            let mut wrong = ticket.clone();
            wrong.kind = kind;
            assert!(acquire_descriptor(&wrong).is_err());
        }
        let read = session
            .register_stream(File::open(&path).unwrap(), false)
            .unwrap();
        assert!(!read.stream_write().unwrap());
        assert!(acquire_descriptor(&read)
            .unwrap()
            .write_all_at(b"bad", 0)
            .is_err());
        session.close();
        assert!(acquire_descriptor(&ticket).is_err());
    }

    fn ticket_from_environment() -> DescriptorTicket {
        DescriptorTicket {
            broker: BrokerTicket::parse(&std::env::var("SYQ_TEST_DESCRIPTOR_BROKER").unwrap())
                .unwrap(),
            root_id: RegisteredRootId(
                std::env::var("SYQ_TEST_DESCRIPTOR_BROKER_ROOT")
                    .unwrap()
                    .parse()
                    .unwrap(),
            ),
            kind: RegisteredDescriptorKind::Directory,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn shared_process_workers_clone_the_registered_root() {
        let temp = crate::test_support::tempdir().unwrap();
        let selected = temp.path().join("selected");
        std::fs::create_dir(&selected).unwrap();
        std::fs::write(selected.join("marker"), b"original").unwrap();
        let original = File::open(&selected).unwrap();
        let identity = original.metadata().unwrap();
        let session = DescriptorSessionSlot::default();
        let ticket = session.register(original).unwrap();

        std::fs::rename(&selected, temp.path().join("moved")).unwrap();
        std::fs::create_dir(&selected).unwrap();
        std::fs::write(selected.join("marker"), b"replacement").unwrap();

        let local_session = session.clone();
        let local_ticket = ticket.clone();
        let local = std::thread::spawn(move || local_session.acquire(&local_ticket).unwrap());
        let tcp = std::thread::spawn(move || session.acquire(&ticket).unwrap());
        for directory in [local.join().unwrap(), tcp.join().unwrap()] {
            let metadata = directory.metadata().unwrap();
            assert_eq!(
                (metadata.dev(), metadata.ino()),
                (identity.dev(), identity.ino())
            );
            assert_eq!(read_at(&directory, c"marker"), b"original");
        }
    }

    #[test]
    fn source_parent_and_object_are_distinct_repeatable_capabilities() {
        let temp = crate::test_support::tempdir().unwrap();
        let selected = temp.path().join("selected");
        std::fs::write(&selected, b"selected").unwrap();
        let object = File::open(&selected).unwrap();
        let object_identity = object.metadata().unwrap();
        let session = DescriptorSessionSlot::default();
        let mut registrations = session
            .register_source_handles(vec![(File::open(temp.path()).unwrap(), Some(object))])
            .unwrap();
        let (directory_ticket, leaf_ticket) = registrations.remove(0);
        let leaf_ticket = leaf_ticket.unwrap();
        assert!(directory_ticket.is_directory());
        assert!(leaf_ticket.is_source_leaf());
        assert_eq!(directory_ticket.root_id(), leaf_ticket.root_id());
        assert!(directory_ticket.same_session(&leaf_ticket));

        // An empty slot takes the independent-worker SCM_RIGHTS path. Both
        // kinds can be acquired repeatedly and each receipt is close-on-exec.
        let fresh = DescriptorSessionSlot::default();
        let directory = fresh.acquire(&directory_ticket).unwrap();
        assert!(directory.metadata().unwrap().is_dir());
        for object in [
            fresh.acquire(&leaf_ticket).unwrap(),
            fresh.acquire(&leaf_ticket).unwrap(),
        ] {
            let metadata = object.metadata().unwrap();
            assert_eq!(
                (metadata.dev(), metadata.ino()),
                (object_identity.dev(), object_identity.ino())
            );
            assert_ne!(
                unsafe { libc::fcntl(object.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
        }

        let mut missing_object = session.register(File::open(temp.path()).unwrap()).unwrap();
        missing_object.kind = RegisteredDescriptorKind::SourceLeaf;
        assert!(acquire_descriptor(&missing_object)
            .unwrap_err()
            .to_string()
            .contains("rejected"));
    }

    #[test]
    fn independent_process_receives_exact_registered_descriptor() {
        if std::env::var_os(CHILD_ENV).is_some() {
            let ticket = ticket_from_environment();
            let directory = acquire_descriptor(&ticket).unwrap();
            let metadata = directory.metadata().unwrap();
            let expected_dev: u64 = std::env::var("SYQ_TEST_DESCRIPTOR_BROKER_DEV")
                .unwrap()
                .parse()
                .unwrap();
            let expected_ino: u64 = std::env::var("SYQ_TEST_DESCRIPTOR_BROKER_INO")
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(
                (metadata.dev(), metadata.ino()),
                (expected_dev, expected_ino)
            );
            assert_eq!(read_at(&directory, c"marker"), b"original");
            assert_ne!(
                unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
            return;
        }

        let temp = crate::test_support::tempdir().unwrap();
        let selected = temp.path().join("selected");
        std::fs::create_dir(&selected).unwrap();
        std::fs::write(selected.join("marker"), b"original").unwrap();
        let original = File::open(&selected).unwrap();
        let identity = original.metadata().unwrap();
        let session = DescriptorSessionSlot::default();
        let ticket = session.register(original).unwrap();

        std::fs::rename(&selected, temp.path().join("moved")).unwrap();
        std::fs::create_dir(&selected).unwrap();
        std::fs::write(selected.join("marker"), b"replacement").unwrap();

        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", CHILD_TEST, "--nocapture"])
            .env(CHILD_ENV, "1")
            .env("SYQ_TEST_DESCRIPTOR_BROKER", ticket.broker.encode())
            .env(
                "SYQ_TEST_DESCRIPTOR_BROKER_ROOT",
                ticket.root_id.0.to_string(),
            )
            .env("SYQ_TEST_DESCRIPTOR_BROKER_DEV", identity.dev().to_string())
            .env("SYQ_TEST_DESCRIPTOR_BROKER_INO", identity.ino().to_string())
            .status_guarded()
            .unwrap();
        assert!(status.success(), "descriptor handoff subprocess failed");
    }

    #[test]
    fn one_connection_claims_every_descriptor_in_order() {
        // An independent worker claims all of its source descriptors over one
        // broker connection. Each comes back in request order as the exact
        // registered object; a ticket presented twice is answered twice, as it
        // would be on a connection of its own.
        let temp = crate::test_support::tempdir().unwrap();
        let mut handles = Vec::new();
        let mut identities = Vec::new();
        for index in 0..40 {
            let directory = temp.path().join(format!("d{index}"));
            std::fs::create_dir(&directory).unwrap();
            let leaf = directory.join("f");
            std::fs::write(&leaf, b"leaf").unwrap();
            let identity = |path: &std::path::Path| {
                let metadata = std::fs::symlink_metadata(path).unwrap();
                (metadata.dev(), metadata.ino())
            };
            identities.push(identity(&directory));
            identities.push(identity(&leaf));
            handles.push((
                File::open(&directory).unwrap(),
                Some(File::open(&leaf).unwrap()),
            ));
        }
        let slot = DescriptorSessionSlot::default();
        let registrations = slot.register_source_handles(handles).unwrap();
        let mut tickets: Vec<&DescriptorTicket> = registrations
            .iter()
            .flat_map(|(directory, leaf)| [directory, leaf.as_ref().unwrap()])
            .collect();
        tickets.push(tickets[1]);
        identities.push(identities[1]);

        let fresh = DescriptorSessionSlot::default();
        let opened = slot.broker_connections();
        let descriptors = fresh.acquire_many(&tickets).unwrap();
        assert_eq!(slot.broker_connections() - opened, 1);
        assert_eq!(descriptors.len(), identities.len());
        for (descriptor, identity) in descriptors.iter().zip(&identities) {
            let metadata = descriptor.metadata().unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), *identity);
            assert_ne!(
                unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
        }
    }

    #[test]
    fn a_claim_that_was_not_granted_fails_the_whole_batch() {
        let temp = crate::test_support::tempdir().unwrap();
        let slot = DescriptorSessionSlot::default();
        let granted = slot.register(File::open(temp.path()).unwrap()).unwrap();
        // A root this session never registered, and a registered directory
        // asked for as an exact source object it does not have.
        let mut unknown = granted.clone();
        unknown.root_id = RegisteredRootId(granted.root_id.0 + 100);
        let mut wrong_kind = granted.clone();
        wrong_kind.kind = RegisteredDescriptorKind::SourceLeaf;
        for bad in [&unknown, &wrong_kind] {
            for batch in [[&granted, bad, &granted], [bad, &granted, &granted]] {
                let error = acquire_descriptors(&batch).unwrap_err().to_string();
                assert!(error.contains("rejected"), "{error}");
            }
        }

        // A ticket from another session, or with a forged secret, cannot join
        // a connection that another ticket authenticated.
        let other = DescriptorSessionSlot::default();
        let foreign = other.register(File::open(temp.path()).unwrap()).unwrap();
        let mut forged = granted.clone();
        forged.broker.secret_mut()[0] ^= 1;
        for bad in [&foreign, &forged] {
            let error = acquire_descriptors(&[&granted, bad])
                .unwrap_err()
                .to_string();
            assert!(error.contains("different endpoint sessions"), "{error}");
        }
        let error = acquire_descriptors(&[&forged]).unwrap_err().to_string();
        assert!(error.contains("rejected"), "{error}");
    }

    #[test]
    fn broker_ends_a_connection_after_a_refused_claim() {
        // Every claim on a connection is authenticated on its own. A later
        // claim with a forged secret, for a root the registry does not hold,
        // or asking to hand over the connection is refused, and the
        // connection ends: the client cannot go on asking.
        let temp = crate::test_support::tempdir().unwrap();
        let slot = DescriptorSessionSlot::default();
        let granted = slot.register(File::open(temp.path()).unwrap()).unwrap();
        let mut forged = granted.clone();
        forged.broker.secret_mut()[0] ^= 1;
        let mut unknown = granted.clone();
        unknown.root_id = RegisteredRootId(granted.root_id.0 + 100);
        let mut handoff = granted.claim_request();
        handoff[HANDOFF_REQUEST_LEN - 1] = CONNECTION_REQUEST;
        for refused in [forged.claim_request(), unknown.claim_request(), handoff] {
            let mut stream = granted.broker.connect(BrokerBase::Account).unwrap();
            stream.set_read_timeout(Some(BROKER_IO_TIMEOUT)).unwrap();
            stream.write_all(&granted.claim_request()).unwrap();
            let (status, descriptor) = receive_descriptor(&stream).unwrap();
            assert_eq!(status, RESPONSE_OK);
            assert!(descriptor.unwrap().metadata().unwrap().is_dir());

            stream.write_all(&refused).unwrap();
            let (status, descriptor) = receive_descriptor(&stream).unwrap();
            assert_eq!(status, RESPONSE_REJECTED);
            assert!(descriptor.is_none());
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn broker_rejects_bad_secrets_and_unknown_roots() {
        let temp = crate::test_support::tempdir().unwrap();
        let session = DescriptorSession::start(2, 2).unwrap();
        let root = session.register(File::open(temp.path()).unwrap()).unwrap();

        let mut bad_secret = session.ticket(root).unwrap();
        bad_secret.broker.secret_mut()[0] ^= 1;
        assert!(acquire_descriptor(&bad_secret)
            .unwrap_err()
            .to_string()
            .contains("rejected"));

        let mut unknown = session.ticket(root).unwrap();
        unknown.root_id = RegisteredRootId(root.0 + 1);
        assert!(acquire_descriptor(&unknown)
            .unwrap_err()
            .to_string()
            .contains("rejected"));
    }

    #[test]
    fn handed_connections_need_the_secret_and_their_descriptors() {
        // The broker takes a connection only with the session's secret, as
        // two pipes with the bytes already read or one socket without any,
        // and only while the session serves handed connections.
        let temp = crate::test_support::tempdir().unwrap();
        let slot = DescriptorSessionSlot::default();
        let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = served.clone();
        slot.serve_handed_connections(Arc::new(move |connection: HandedConnection| {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut control = connection.control;
            HandedConnection::accept(&mut control)?;
            HandedConnection::report_end(control, &Ok(()));
            Ok(())
        }));
        let ticket = slot.register(File::open(temp.path()).unwrap()).unwrap();
        let (socket, _peer) = UnixStream::pair().unwrap();
        let socket = socket.as_raw_fd();
        let (input, _input) = std::io::pipe().unwrap();
        let (_output, output) = std::io::pipe().unwrap();
        let pipes = [input.as_raw_fd(), output.as_raw_fd()];

        let mut wrong = ticket.clone();
        wrong.broker.secret_mut()[0] ^= 1;
        assert!(hand_off_socket(&wrong, socket).is_err());
        for (prefix, descriptors) in [
            (&b""[..], &[socket, socket, socket][..]),
            (b"hello", &[socket]),
            (b"", &[]),
        ] {
            assert!(
                hand_off(&ticket, prefix, descriptors).is_err(),
                "{} descriptors, {} bytes",
                descriptors.len(),
                prefix.len()
            );
        }
        assert_eq!(served.load(Ordering::SeqCst), 0);

        hand_off_socket(&ticket, socket).unwrap().wait().unwrap();
        hand_off_pipes(&ticket, b"hello", pipes[0], pipes[1])
            .unwrap()
            .wait()
            .unwrap();
        assert_eq!(served.load(Ordering::SeqCst), 2);

        // A session that no longer serves them refuses them.
        slot.connections.lock().unwrap().take();
        assert!(hand_off_socket(&ticket, socket).is_err());
        assert_eq!(served.load(Ordering::SeqCst), 2);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn descriptor_handoffs_survive_client_thread_refusal() {
        const CHILD: &str = "SYQ_TEST_DESCRIPTOR_BROKER_INLINE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "descriptor_broker::tests::descriptor_handoffs_survive_client_thread_refusal",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("SYQ_TEST_REFUSE_BROKER_THREAD", "syq-fd-client")
                .status_guarded()
                .unwrap();
            assert!(status.success(), "thread-refusal subprocess failed");
            return;
        }

        // Exercise the real protocol, including repeatable identity, access
        // mode, close-on-exec, and rejection, with every client spawn refused.
        source_parent_and_object_are_distinct_repeatable_capabilities();
        independent_process_receives_exact_registered_descriptor();
        broker_rejects_bad_secrets_and_unknown_roots();
        stream_tickets_preserve_direction_across_the_broker();
        one_connection_claims_every_descriptor_in_order();
        a_claim_that_was_not_granted_fails_the_whole_batch();
        broker_ends_a_connection_after_a_refused_claim();

        // A stalled inline client must not make broker teardown wait for the
        // I/O timeout. Also prove the hook reached the listener fallback.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let broker = PrivateBroker::start_managed(
            PrivateBrokerConfig {
                directory: BrokerDirectory::Temporary {
                    prefix: "syq-inline-test-",
                    socket: "broker.sock",
                },
                listener_thread: "syq-inline-test-listener",
                client_thread: "syq-fd-client",
                inline_on_thread_failure: true,
                max_connections: 1,
                io_timeout: Duration::from_secs(30),
            },
            move |mut stream, _| {
                assert_eq!(
                    std::thread::current().name(),
                    Some("syq-inline-test-listener")
                );
                entered_tx.send(()).unwrap();
                assert!(stream.read_exact(&mut [0]).is_err());
            },
        )
        .unwrap();
        let directory = broker.socket_path().parent().unwrap().to_path_buf();
        let mut stalled = UnixStream::connect(broker.socket_path()).unwrap();
        stalled
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let (closed_tx, closed_rx) = std::sync::mpsc::channel();
        let closer = std::thread::spawn(move || {
            drop(broker);
            closed_tx.send(()).unwrap();
        });
        closed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        closer.join().unwrap();
        assert_eq!(stalled.read(&mut [0]).unwrap(), 0);
        assert!(!directory.exists());
    }

    #[test]
    fn registration_requires_explicit_root_reuse_and_enforces_the_limit() {
        let temp = crate::test_support::tempdir().unwrap();
        let first = temp.path().join("first");
        std::fs::create_dir(&first).unwrap();
        let session = DescriptorSession::start(1, 1).unwrap();
        let first_id = session.register(File::open(&first).unwrap()).unwrap();
        assert!(session.registry().acquire(first_id).is_ok());
        let error = session.register(File::open(&first).unwrap()).unwrap_err();
        assert!(error.to_string().contains("root limit (1) exceeded"));
    }

    #[test]
    fn batch_registration_checks_capacity_before_consuming_any_root_id() {
        let temp = crate::test_support::tempdir().unwrap();
        let session = DescriptorSession::start(1, 1).unwrap();
        let error = session
            .registry()
            .register_many(vec![
                File::open(temp.path()).unwrap(),
                File::open(temp.path()).unwrap(),
            ])
            .unwrap_err();
        assert!(error.to_string().contains("root limit (1) exceeded"));

        let id = session.register(File::open(temp.path()).unwrap()).unwrap();
        assert_eq!(id.get(), 1);
    }

    #[test]
    fn repeated_inode_registrations_keep_distinct_authority_ids() {
        let temp = crate::test_support::tempdir().unwrap();
        let session = DescriptorSession::start(2, 1).unwrap();
        let ids = session
            .registry()
            .register_many(vec![
                File::open(temp.path()).unwrap(),
                File::open(temp.path()).unwrap(),
            ])
            .unwrap();
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn populated_slot_rejects_another_sessions_ticket() {
        let temp = crate::test_support::tempdir().unwrap();
        let first = DescriptorSessionSlot::default();
        first.register(File::open(temp.path()).unwrap()).unwrap();
        let second = DescriptorSessionSlot::default();
        let foreign = second.register(File::open(temp.path()).unwrap()).unwrap();

        let error = first.acquire(&foreign).unwrap_err();
        assert!(error.to_string().contains("does not belong"));
    }

    #[test]
    fn explicit_close_removes_broker_while_slot_clones_remain() {
        let temp = crate::test_support::tempdir().unwrap();
        let session = DescriptorSessionSlot::default();
        let listener_clone = session.clone();
        let ticket = session.register(File::open(temp.path()).unwrap()).unwrap();
        let broker_directory = ticket.broker_path().parent().unwrap().to_path_buf();
        assert!(broker_directory.exists());

        session.close();

        assert!(listener_clone.is_closed());
        assert!(!broker_directory.exists());
        assert!(listener_clone.acquire(&ticket).is_err());
    }

    #[test]
    fn bandwidth_budget_is_shared_typed_and_revoked_with_its_session() {
        let slot = DescriptorSessionSlot {
            max_roots: 1,
            ..Default::default()
        };
        assert!(slot.send_budget(0).is_err());
        let (owner, ticket) = slot.send_budget(1024).unwrap();
        let (again, same) = slot.send_budget(1024).unwrap();
        assert!(Arc::ptr_eq(&owner, &again));
        assert_eq!(ticket.root_id(), same.root_id());
        assert!(slot.send_budget(2048).is_err());
        // A bandwidth allocation must not consume the last filesystem root slot.
        let temp = crate::test_support::tempdir().unwrap();
        slot.register(File::open(temp.path()).unwrap()).unwrap();
        let mut wrong = ticket.clone();
        wrong.kind = RegisteredDescriptorKind::StreamWrite;
        assert!(acquire_descriptor(&wrong).is_err());
        assert!(ticket.stream_write().is_err());
        let independent =
            crate::bwlimit::transport::Budget::from_shared(&acquire_descriptor(&ticket).unwrap())
                .unwrap();
        assert_eq!(independent.rate(), 1024);
        slot.close();
        assert!(independent.wait(1, || false).is_err());
        assert!(acquire_descriptor(&ticket).is_err());
    }

    #[test]
    fn ticket_debug_output_does_not_expose_the_secret() {
        let temp = crate::test_support::tempdir().unwrap();
        let session = DescriptorSession::start(1, 1).unwrap();
        let root = session.register(File::open(temp.path()).unwrap()).unwrap();
        let ticket = session.ticket(root).unwrap();
        let debug = format!("{ticket:?}");
        assert!(debug.contains("root_id"));
        assert!(!debug.contains(&hex(ticket.broker.secret())));
    }
}

#[cfg(test)]
mod message_receive_tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Instant;

    #[test]
    fn claim_response_accepts_one_status_and_at_most_one_descriptor() {
        let temporary = crate::test_support::tempdir().unwrap();
        let file = File::create(temporary.path().join("payload")).unwrap();
        let receive = |payload: &[u8], descriptors: &[RawFd]| {
            let (receiver, sender) = UnixStream::pair().unwrap();
            send_message(sender.as_raw_fd(), payload, descriptors).unwrap();
            drop(sender);
            receive_descriptor(&receiver)
        };

        let (status, descriptor) = receive(&[RESPONSE_OK], &[file.as_raw_fd()]).unwrap();
        assert_eq!(status, RESPONSE_OK);
        let flags = unsafe { libc::fcntl(descriptor.unwrap().as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        let (status, descriptor) = receive(&[RESPONSE_REJECTED], &[]).unwrap();
        assert_eq!((status, descriptor.is_none()), (RESPONSE_REJECTED, true));

        let error = receive(&[RESPONSE_OK, 0], &[]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "descriptor broker returned an oversized response"
        );
        let error = receive(&[RESPONSE_OK], &[file.as_raw_fd(), file.as_raw_fd()]).unwrap_err();
        assert_eq!(
            error.to_string(),
            "descriptor broker returned malformed ancillary data"
        );
        let (receiver, sender) = UnixStream::pair().unwrap();
        drop(sender);
        let error = receive_descriptor(&receiver).unwrap_err();
        assert_eq!(
            error.to_string(),
            "descriptor broker closed without a response"
        );
    }

    #[test]
    fn delayed_message_keeps_descriptors_protected_and_socket_flags_unchanged() {
        let (receiver, sender) = UnixStream::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let flags = unsafe { libc::fcntl(receiver.as_raw_fd(), libc::F_GETFL) };
        let temporary = crate::test_support::tempdir().unwrap();
        let file = File::create(temporary.path().join("payload")).unwrap();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            send_message(sender.as_raw_fd(), b"reply", &[file.as_raw_fd()]).unwrap();
        });
        let (message, descriptors) = receive_message_waiting(&receiver, 32).unwrap();
        assert_eq!(message, b"reply");
        assert_eq!(descriptors.len(), 1);
        assert_ne!(
            unsafe { libc::fcntl(descriptors[0].as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        assert_eq!(
            unsafe { libc::fcntl(receiver.as_raw_fd(), libc::F_GETFL) },
            flags
        );
        assert_eq!(
            receiver.read_timeout().unwrap(),
            Some(Duration::from_secs(2))
        );
        sender.join().unwrap();
    }

    #[test]
    fn silent_peer_obeys_socket_timeout_and_nonblocking_mode() {
        let (receiver, _sender) = UnixStream::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let start = Instant::now();
        assert_eq!(
            receive_message_waiting(&receiver, 32).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(start.elapsed() >= Duration::from_millis(40));
        assert!(start.elapsed() < Duration::from_secs(2));
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        receiver.set_nonblocking(true).unwrap();
        let start = Instant::now();
        assert_eq!(
            receive_message_waiting(&receiver, 32).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn peer_eof_is_not_a_timeout() {
        let (receiver, sender) = UnixStream::pair().unwrap();
        drop(sender);
        assert_eq!(
            receive_message_waiting(&receiver, 32).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn waiting_for_a_message_does_not_block_child_launches() {
        let (receiver, sender) = UnixStream::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let receiving = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            receive_message_waiting(&receiver, 32)
        });
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        let start = Instant::now();
        let status = std::process::Command::new("/usr/bin/true")
            .status_guarded()
            .unwrap();
        let elapsed = start.elapsed();
        send_message(sender.as_raw_fd(), b"ready", &[]).unwrap();
        assert!(status.success());
        assert_eq!(receiving.join().unwrap().unwrap().0, b"ready");
        assert!(
            elapsed < Duration::from_secs(1),
            "child launch waited for a silent peer: {elapsed:?}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn received_descriptors_share_the_child_launch_guard() {
        let (receiver, sender) = UnixStream::pair().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let temporary = crate::test_support::tempdir().unwrap();
        let file = File::create(temporary.path().join("payload")).unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let receiving = crate::process::with_inheritance_guard(|| {
            send_message(sender.as_raw_fd(), b"ready", &[file.as_raw_fd()]).unwrap();
            let receiving = std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                let result = receive_message(&receiver, 32);
                done_tx.send(()).unwrap();
                result
            });
            started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(
                done_rx.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            receiving
        });
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let (_, descriptors) = receiving.join().unwrap().unwrap();
        assert_eq!(descriptors.len(), 1);
        assert_ne!(
            unsafe { libc::fcntl(descriptors[0].as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }
}
