use super::*;
use crate::lock_file::LockFile;
use std::os::fd::AsFd;
use std::time::Duration;

/// The enrollment's state directory and its configuration, for the account
/// this receiver runs as.
fn receiver_state(id: EnrollmentId) -> Result<(PathBuf, ReceiverEnrollment)> {
    let (login, home) = current_account()?;
    let state = enrollment_state(&home, id);
    let config = read_receiver_config(&state)?.with_context(|| {
        format!("this server has no state for enrollment {id}; run `syq receiver enroll {login}@HOST` on your machine to set restricted copying up again")
    })?;
    if config.id != id {
        bail!("restricted receiver configuration does not match enrollment");
    }
    Ok((state, config))
}

/// How many sessions an entry key may have open on one enrollment before
/// they have shown a verified directive or a running copy's worker ticket.
/// A server that ran an earlier copy may still hold the entry key, so this
/// bounds what it can start without a fresh directive: each such session
/// holds at most one first frame ([`MAX_ADMISSION_BYTES`]) for at most
/// [`ADMISSION_TIMEOUT`] before its signature is checked. A coordinator
/// sets up at most this many workers at once; a worker refused for a slot is
/// retried by its coordinator.
const UNVERIFIED_SESSIONS: usize = crate::conn::MAX_CONCURRENT_CONNECTS;
/// How many of those sessions may come from one source (see
/// [`session_source`]) at once, so that one lingering holder of the entry
/// key cannot take them all: half. While one source holds its share, any
/// other source can still start as many sessions as that holder has, and a
/// smaller share would leave a coordinator, itself one source, fewer than
/// the rest. A coordinator whose own workers are refused retries them, and
/// its first refusal halves how many it starts at once, to this share.
const UNVERIFIED_SESSIONS_PER_SOURCE: usize = UNVERIFIED_SESSIONS / 2;
/// How long a session has to send its first frame.
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest worker ticket (`ssh::ticket_parts`) and results token
/// (`destination_results::relay::valid_token`) a frame may carry.
pub(super) const MAX_TICKET_BYTES: usize = 128;
pub(super) const MAX_TOKEN_BYTES: usize = 64;
/// Every first frame starts with this, then the sending syq's build
/// identity, then its kind, in every frame format to come. A receiver
/// refuses a session from another build for that ([`OtherBuild`]) before it
/// reads anything else, unless it is a worker joining a running copy, whose
/// frame keeps its layout across builds. Frames from builds before this
/// start with a byte of 0 to 2.
pub(super) const FRAME_MAGIC: &[u8; 4] = b"SYQA";
/// The longest build identity a frame may carry.
pub(super) const MAX_FRAME_BUILD_BYTES: usize = 255;
/// The largest first frame a session may send: a coordinating source's two
/// signed directives, the destination's entry key, its token and width, and
/// the frame's magic, build, kind and field lengths.
pub(super) const MAX_ADMISSION_BYTES: usize = FRAME_MAGIC.len()
    + 1
    + MAX_FRAME_BUILD_BYTES
    + 1
    + 5 * 4
    + 2 * crate::directive::MAX_SIGNED_BYTES
    + crate::remote_to_remote::MAX_ENTRY_KEY_BYTES
    + MAX_TOKEN_BYTES
    + 2;

/// The kinds of first frame.
pub(super) const COPY_FRAME: u8 = 1;
const WORKER_FRAME: u8 = 2;
const COORDINATE_FRAME: u8 = 3;

/// The first frame of every session an entry key starts, before any other
/// byte. The command a client asks sshd for is only data: the line's forced
/// command runs whatever it asked.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Start a copy with this signed directive.
    Copy(Vec<u8>),
    /// Join a running copy as an SSH worker, with its ticket.
    Worker(String),
    /// Run a copy from this account to another server's receiver, as the
    /// copy's coordinator.
    Coordinate(Box<Coordinate>),
}

/// A copy between two servers that this account's receiver coordinates.
/// After the frame, the session's input carries the requester's marker, and
/// then nothing more until the requester ends.
#[derive(PartialEq, Eq)]
pub(crate) struct Coordinate {
    /// This enrollment's signed directive.
    pub source: Vec<u8>,
    /// The destination's signed directive, which its own receiver verifies.
    pub destination: Vec<u8>,
    /// The destination's entry key, which only starts its receiver.
    pub entry_key: Vec<u8>,
    /// Marks the lines of the coordinator's output that carry its results,
    /// for the requester.
    pub results_token: String,
    /// The requester's terminal width, when it shows progress.
    pub progress_width: Option<u16>,
}

impl Drop for Coordinate {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.entry_key);
    }
}

impl fmt::Debug for Coordinate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Coordinate").finish_non_exhaustive()
    }
}

impl Admission {
    /// The frame: a 4-byte big-endian length of the rest; [`FRAME_MAGIC`];
    /// this build's identity, after its length in one byte; the kind, one
    /// byte; then each field as a 4-byte big-endian length and its bytes. A
    /// coordinating source's frame carries an entry key, so it is built in
    /// one allocation, which the caller wipes.
    pub(crate) fn frame(&self) -> Result<Vec<u8>> {
        self.frame_from(crate::identity::build())
    }

    /// The frame as the syq of build `build` sends it.
    pub(super) fn frame_from(&self, build: &str) -> Result<Vec<u8>> {
        let width;
        let (kind, fields): (u8, Vec<&[u8]>) = match self {
            Self::Copy(directive) => (COPY_FRAME, vec![directive]),
            Self::Worker(ticket) => (WORKER_FRAME, vec![ticket.as_bytes()]),
            Self::Coordinate(frame) => {
                width = frame.progress_width.map(u16::to_be_bytes);
                (
                    COORDINATE_FRAME,
                    vec![
                        &frame.source,
                        &frame.destination,
                        &frame.entry_key,
                        frame.results_token.as_bytes(),
                        width.as_ref().map_or(&[][..], |width| width.as_slice()),
                    ],
                )
            }
        };
        if build.len() > MAX_FRAME_BUILD_BYTES {
            bail!("this build's identity is too long for the admission frame");
        }
        let length = FRAME_MAGIC.len()
            + 1
            + build.len()
            + 1
            + fields.iter().map(|field| 4 + field.len()).sum::<usize>();
        if length > MAX_ADMISSION_BYTES {
            bail!("the admission frame exceeds its size limit");
        }
        let mut out = Vec::with_capacity(4 + length);
        out.extend_from_slice(&(length as u32).to_be_bytes());
        out.extend_from_slice(FRAME_MAGIC);
        out.push(build.len() as u8);
        out.extend_from_slice(build.as_bytes());
        out.push(kind);
        for field in fields {
            out.extend_from_slice(&(field.len() as u32).to_be_bytes());
            out.extend_from_slice(field);
        }
        Ok(out)
    }

    /// Read exactly one frame from `input` by `deadline`, and nothing after
    /// it: what follows belongs to the session. A frame from another build,
    /// in this format or an earlier one, is refused as [`OtherBuild`] first,
    /// except a worker joining a running copy.
    /// Nothing else in the frame is interpreted here: each field is read
    /// into a buffer of its own, bounded by its kind and by the frame's
    /// length, so a session holds at most one frame's bytes until its
    /// directive's signature is checked.
    pub(super) fn read(
        input: &mut (impl Read + std::os::fd::AsRawFd),
        deadline: Instant,
    ) -> Result<Self> {
        let mut input = crate::destination::DeadlineIo {
            inner: input,
            deadline,
            cancelled: None,
        };
        let mut length = [0u8; 4];
        input
            .read_exact(&mut length)
            .context("read the session's first frame")?;
        let length = u32::from_be_bytes(length) as usize;
        // Another build's frame is refused as that, whatever its length,
        // unless it is a worker's (below).
        let mut magic = [0u8; FRAME_MAGIC.len()];
        if length < magic.len() {
            return Err(OtherBuild::refuse(None).into());
        }
        input
            .read_exact(&mut magic)
            .context("read the session's first frame")?;
        if &magic != FRAME_MAGIC {
            return Err(OtherBuild::refuse(None).into());
        }
        let mut frame = FrameFields {
            input: &mut input,
            remaining: length - magic.len(),
        };
        let mut build = [0u8];
        frame.read(&mut build)?;
        let mut build = vec![0; usize::from(build[0])];
        frame.read(&mut build)?;
        // A worker joins a copy that is already running, whose own receiver
        // serves it whatever build this one is, as after an update; only a
        // new copy needs this build. So the worker frame keeps its layout.
        let ours = build == crate::identity::build().as_bytes();
        let mut kind = [0u8];
        if !ours {
            if frame.remaining == 0 {
                return Err(OtherBuild::refuse(Some(&build)).into());
            }
            frame.read(&mut kind)?;
            if kind[0] != WORKER_FRAME {
                return Err(OtherBuild::refuse(Some(&build)).into());
            }
        }
        if length > MAX_ADMISSION_BYTES {
            bail!("the session's first frame has an unsupported length");
        }
        if ours {
            frame.read(&mut kind)?;
        }
        let signed = crate::directive::MAX_SIGNED_BYTES;
        let admission = match kind[0] {
            COPY_FRAME => Self::Copy(frame.field(signed)?),
            WORKER_FRAME => Self::Worker(text(frame.field(MAX_TICKET_BYTES)?)?),
            COORDINATE_FRAME => {
                let source = frame.field(signed)?;
                let destination = frame.field(signed)?;
                // Wiped if the rest of the frame is refused.
                let mut entry_key = zeroize::Zeroizing::new(
                    frame.field(crate::remote_to_remote::MAX_ENTRY_KEY_BYTES)?,
                );
                let results_token = text(frame.field(MAX_TOKEN_BYTES)?)?;
                let progress_width = match frame.field(2)?.as_slice() {
                    [] => None,
                    [high, low] => Some(u16::from_be_bytes([*high, *low])),
                    _ => bail!("the session's first frame is malformed"),
                };
                Self::Coordinate(Box::new(Coordinate {
                    source,
                    destination,
                    entry_key: std::mem::take(&mut *entry_key),
                    results_token,
                    progress_width,
                }))
            }
            _ => bail!("the session's first frame is malformed"),
        };
        if frame.remaining != 0 {
            bail!("the session's first frame has trailing bytes");
        }
        Ok(admission)
    }
}

/// The rest of a first frame, `remaining` bytes of `input`.
struct FrameFields<'a, R> {
    input: &'a mut R,
    remaining: usize,
}

impl<R: Read> FrameFields<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<()> {
        if buffer.len() > self.remaining {
            bail!("the session's first frame is malformed");
        }
        self.input
            .read_exact(buffer)
            .context("read the session's first frame")?;
        self.remaining -= buffer.len();
        Ok(())
    }

    /// One field of at most `maximum` bytes. A field cut short is wiped: it
    /// may be part of an entry key.
    fn field(&mut self, maximum: usize) -> Result<Vec<u8>> {
        let mut length = [0u8; 4];
        self.read(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if length > maximum || length > self.remaining {
            bail!("the session's first frame is malformed");
        }
        let mut field = zeroize::Zeroizing::new(vec![0; length]);
        self.read(&mut field)?;
        Ok(std::mem::take(&mut *field))
    }
}

fn text(field: Vec<u8>) -> Result<String> {
    String::from_utf8(field).map_err(|_| anyhow!("the session's first frame is malformed"))
}

/// Where a session comes from, for its share of the unverified-session
/// slots, from `SSH_CONNECTION`, which sshd sets after anything the client
/// sends: an IPv4 address, or an IPv6 address's /64 network, since one host
/// can usually use any address in its /64. A session with no address syq
/// can read counts as one unknown source.
pub(super) fn session_source(connection: Option<&str>) -> String {
    use std::net::{IpAddr, Ipv6Addr};
    let address = connection
        .and_then(|connection| connection.split_whitespace().next())
        // A link-local address names its interface after a `%`.
        .and_then(|address| address.split('%').next())
        .and_then(|address| address.parse::<IpAddr>().ok());
    match address.map(|address| address.to_canonical()) {
        Some(IpAddr::V4(address)) => address.to_string(),
        Some(IpAddr::V6(address)) => {
            let [a, b, c, d, ..] = address.segments();
            format!("{}/64", Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        None => UNKNOWN_SOURCE.to_owned(),
    }
}

pub(super) const UNKNOWN_SOURCE: &str = "unknown";

/// One of the enrollment's slots for sessions that have not been verified
/// yet, held until the session is: a lock on one of the files
/// `session-slot-N` in its state directory, and on one of its source's files
/// `session-source-SOURCE-N`. Dropping it removes the source's file and
/// closes both, which releases the locks, as exiting does.
pub(super) struct UnverifiedSlot {
    _total: LockFile,
    _source: SourceSlot,
}

impl UnverifiedSlot {
    /// Take one of the `slots`, and one of `per_source` slots for `source`,
    /// or refuse the session at once when either is full. Each lock is tried
    /// once, without waiting, so a session either holds its slots or exits:
    /// no more than `slots` unverified sessions run, and no more than
    /// `per_source` from one source.
    pub(super) fn take(
        state: &Path,
        (slots, per_source): (usize, usize),
        source: &str,
    ) -> Result<Self> {
        let retry = "try again shortly, or replace its entry key with `syq receiver revoke` and enroll again if this persists";
        let name: String = source.bytes().map(|byte| format!("{byte:02x}")).collect();
        let mut taken = None;
        for slot in 0..per_source {
            taken = SourceSlot::take(state.join(format!("session-source-{name}-{slot}")))?;
            if taken.is_some() {
                break;
            }
        }
        let Some(source_slot) = taken else {
            let label = if source == UNKNOWN_SOURCE {
                "an unknown address"
            } else {
                source
            };
            return Err(SessionsFull(format!(
                "{per_source} other connections from {label} are starting copies on this enrollment; {retry}"
            ))
            .into());
        };
        for slot in 0..slots {
            let file = open_slot_file(&state.join(format!("session-slot-{slot}")))?.0;
            if lock_slot_file(&file)? {
                return Ok(Self {
                    _total: file,
                    _source: source_slot,
                });
            }
        }
        Err(SessionsFull(format!(
            "{slots} other connections are starting copies on this enrollment; {retry}"
        ))
        .into())
    }
}

/// A source's slot: a lock on a file that exists while some session holds
/// it, and is removed when it is released.
struct SourceSlot {
    _file: LockFile,
    path: PathBuf,
}

/// What locking a source's slot file found.
pub(super) enum SourceLock {
    /// Another session holds it.
    Held,
    /// This session does.
    Taken(LockFile),
    /// Its holder released it, and removed it, after it was opened: the
    /// name now names another file, or none.
    Moved,
}

impl SourceSlot {
    /// Lock the file at `path`, creating it if needed, unless another
    /// session holds it.
    fn take(path: PathBuf) -> Result<Option<Self>> {
        // A few tries settle a slot that changes hands meanwhile; one that
        // keeps changing hands counts as held.
        for _ in 0..8 {
            let (file, metadata) = open_slot_file(&path)?;
            match lock_source_file(&path, file, &metadata)? {
                SourceLock::Held => return Ok(None),
                SourceLock::Taken(file) => return Ok(Some(Self { _file: file, path })),
                SourceLock::Moved => {}
            }
        }
        Ok(None)
    }
}

/// Lock `file`, opened at `path` with `metadata`, as a source's slot.
pub(super) fn lock_source_file(
    path: &Path,
    file: LockFile,
    metadata: &fs::Metadata,
) -> Result<SourceLock> {
    if !lock_slot_file(&file)? {
        return Ok(SourceLock::Held);
    }
    match fs::symlink_metadata(path) {
        Ok(named) if (named.dev(), named.ino()) == (metadata.dev(), metadata.ino()) => {
            Ok(SourceLock::Taken(file))
        }
        Ok(_) => Ok(SourceLock::Moved),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(SourceLock::Moved),
        Err(error) => Err(error).context("inspect a session slot"),
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        // Removed while still locked: the next session from this source
        // creates the file again.
        let _ = fs::remove_file(&self.path);
    }
}

/// Open one of the enrollment's private slot files, creating it on first
/// use. A source's slot file can have just been removed by the session
/// releasing it, and so have no name.
pub(super) fn open_slot_file(path: &Path) -> Result<(LockFile, fs::Metadata)> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .context("open the enrollment's session slots")?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() > 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
    {
        bail!("the enrollment's session slots must be private, singly linked regular files");
    }
    Ok((LockFile::adopt(file), metadata))
}

/// Lock `file` exclusively if no other session holds it, without waiting.
fn lock_slot_file(file: &LockFile) -> Result<bool> {
    file.try_exclusive().context("lock a session slot")
}

/// Every slot for unverified sessions was taken, so the session was refused.
/// The receiver exits with [`SESSIONS_FULL_EXIT`], and a coordinator that
/// sees it reports this error, which it retries soon: the slots free as
/// soon as other connections finish starting.
#[derive(Debug)]
pub(crate) struct SessionsFull(pub(crate) String);

impl fmt::Display for SessionsFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SessionsFull {}

/// The exit status of a session refused for [`SessionsFull`].
pub(crate) const SESSIONS_FULL_EXIT: i32 = 73;

/// A copy the receiver refused before serving it, so it wrote nothing. The
/// receiver prints the reason itself and exits with [`REFUSED_EXIT`].
#[derive(Debug)]
pub(crate) struct Refused(pub(crate) anyhow::Error);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for Refused {}

/// The exit status of a copy the receiver [`Refused`].
pub(crate) const REFUSED_EXIT: i32 = 74;

/// A session starting a copy from another syq build than the receiver's,
/// refused before anything it sent was read but its build and kind, or a
/// copy approved for another build. Nothing is recorded. The receiver prints why and exits with
/// [`OTHER_BUILD_EXIT`]; a client that sees that status reports this error,
/// which no retry on its own can fix: one of the two builds must change.
#[derive(Debug)]
pub(crate) struct OtherBuild(pub(crate) String);

impl OtherBuild {
    /// The refusal of a session whose frame names `build`, when it names
    /// one this receiver can show.
    fn refuse(build: Option<&[u8]>) -> Self {
        let theirs = build
            .filter(|build| !build.is_empty() && build.iter().all(u8::is_ascii_graphic))
            .map_or_else(
                || "another build".to_owned(),
                |build| String::from_utf8_lossy(build).into_owned(),
            );
        Self(format!(
            "this receiver runs syq {}, and the syq connecting to it is {theirs}; \
             a restricted copy needs the same syq build on the machine that connects \
             and on the machine that approves the copy, whose build this receiver \
             follows: update syq on whichever of them is older",
            crate::identity::build()
        ))
    }
}

impl fmt::Display for OtherBuild {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OtherBuild {}

/// The exit status of a session refused for [`OtherBuild`].
pub(crate) const OTHER_BUILD_EXIT: i32 = 79;

pub(crate) fn is_other_build(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<OtherBuild>())
}

/// What the coordinator reports when the receiver exited with
/// [`REFUSED_EXIT`]: the receiver's own message, already shown, says why.
#[derive(Debug)]
pub(crate) struct CopyRefused(pub(crate) String);

impl fmt::Display for CopyRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CopyRefused {}

pub(crate) fn is_sessions_full(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<SessionsFull>())
}

/// What a session the forced command started may go on to do.
pub(crate) enum Session {
    /// Serve a copy a verified directive allows: its writes as the copy's
    /// destination, or, as its source, the reads it allows to the server
    /// that started the copy.
    Serve(super::Checker),
    /// This session's input and output were handed to the running copy its
    /// worker ticket names, which has served them.
    Worker,
    /// Run the copy a verified directive for this account as a coordinating
    /// source allows.
    Coordinate(Box<Coordinating>),
}

/// A verified copy that this account's receiver coordinates.
pub(crate) struct Coordinating {
    /// The signed command, with the ignore rules it read from files.
    pub args: crate::cli::Args,
    pub peer: crate::directive::Peer,
    /// The approving machine's limits.
    pub caps: Option<crate::directive::Caps>,
    pub frame: Box<Coordinate>,
}

/// Admit a session of the forced command of syq's line,
/// `--restricted-receiver --enrollment=ID --generation=N`: take a slot,
/// read the first frame, and then either verify a new copy's directive or
/// hand the session to the running copy whose worker ticket it shows.
pub(crate) fn admit_session(enrollment: &str, generation: &str) -> Result<Session> {
    let enrollment_name = enrollment;
    let enrollment = EnrollmentId::parse(enrollment)?;
    let generation: u64 = generation
        .parse()
        .context("restricted receiver generation must be a number")?;
    let deadline = Instant::now() + ADMISSION_TIMEOUT;
    let (state, config) = receiver_state(enrollment)?;
    // A revoked enrollment starts nothing, even while its revocation runs.
    active::require_not_revoked(&state)?;
    let (_, home) = current_account()?;
    let connection = std::env::var("SSH_CONNECTION").ok();
    let source = audit_source(connection.as_deref());
    let names = (
        enrollment_name,
        config.target_login.as_str(),
        source.as_str(),
    );
    // The session's unverified slot, held until its directive verifies or
    // its refusal is recorded, so that receivers waiting to record
    // refusals are no more than the slots.
    let mut slot = None;
    let mut took_slot = false;
    // With the account's audit log on, every new copy is recorded, and one
    // that cannot be is refused. A worker joins a copy already admitted, so
    // its session neither reads nor writes the log.
    let mut log = None;
    let mut worker = false;
    let admitted = (|| {
        slot = Some(UnverifiedSlot::take(
            &state,
            (UNVERIFIED_SESSIONS, UNVERIFIED_SESSIONS_PER_SOURCE),
            &session_source(connection.as_deref()),
        )?);
        took_slot = true;
        // Read exactly the frame from the session's input, unbuffered, so the
        // copy's own protocol after it stays where the server reads it.
        let mut input = File::from(
            std::io::stdin()
                .as_fd()
                .try_clone_to_owned()
                .context("take the session's input")?,
        );
        let admission = Admission::read(&mut input, deadline)?;
        if let Admission::Worker(ticket) = admission {
            worker = true;
            // A worker joins a copy that is already running, which continues
            // whatever has changed since it started, this receiver's build
            // included.
            ssh::enter_state_directory(&state)?;
            let socket = ssh::join(&ticket)?;
            slot = None;
            crate::descriptor_broker::hand_over_standard_streams(socket)
                .context("hand the restricted SSH worker to the receiver")?;
            return Ok(Session::Worker);
        }
        // Before the directive is recorded as used, so that a log that
        // cannot be written leaves it for another attempt.
        let audit = log
            .insert(crate::audit_log::AuditLog::open(&home)?)
            .as_ref()
            .map(|log| Audit { log, names });
        match admission {
            Admission::Worker(_) => unreachable!("a worker joined above"),
            Admission::Copy(directive) => admit(
                &state,
                &config,
                (generation, crate::identity::build()),
                &directive,
                &mut slot,
                (enrollment_name, audit.as_ref()),
            ),
            Admission::Coordinate(frame) => Ok(Session::Coordinate(admit_coordinator(
                &state,
                &config,
                (generation, crate::identity::build()),
                frame,
                &mut slot,
                (enrollment_name, audit.as_ref()),
            )?)),
        }
    })();
    match admitted {
        Err(error) if !worker => Err(record_refusal(
            error,
            log,
            took_slot.then_some(slot),
            &home,
            names,
        )),
        admitted => admitted,
    }
}

/// Record in the account's audit log, when it has one, that a new copy was
/// refused for `error`, and return the refusal, with why it was not recorded
/// when it was not. `slot` is `None` for a session refused before it took
/// an unverified slot, as when they were all taken: it records the refusal
/// only when no other receiver is writing the log, so that a flood of
/// sessions cannot leave receivers waiting on it beyond the slots' limit.
/// Every other waits its turn, still holding its slot when its directive
/// never verified.
pub(super) fn record_refusal(
    error: anyhow::Error,
    log: Option<Option<crate::audit_log::AuditLog>>,
    slot: Option<Option<UnverifiedSlot>>,
    home: &Path,
    names: (&str, &str, &str),
) -> anyhow::Error {
    use crate::audit_log::{AuditLog, Event, Wait};
    let wait = if slot.is_some() {
        Wait::Turn
    } else {
        Wait::Never
    };
    let recorded = log
        .map_or_else(|| AuditLog::open(home), Ok)
        .and_then(|log| match log {
            Some(log) => log.append(&Event::refused(names, &format!("{error:#}")), wait),
            None => Ok(true),
        });
    drop(slot);
    match recorded {
        Ok(true) => error,
        Ok(false) => error.context(
            "the refusal was not recorded in the audit log, which another receiver was writing",
        ),
        Err(logging) => error.context(format!("{logging:#}")),
    }
}

/// The account's audit log, with what each of this session's entries
/// names: its enrollment, account and source.
pub(super) struct Audit<'a> {
    pub(super) log: &'a crate::audit_log::AuditLog,
    pub(super) names: (&'a str, &'a str, &'a str),
}

impl Audit<'_> {
    /// Record that the directive `verified` allows a new copy, as `role`,
    /// writing at `destination`, before it starts. The directive is already
    /// recorded as used, so when this fails its copy never runs, and must
    /// be approved again.
    pub(super) fn allowed(
        &self,
        config: &ReceiverEnrollment,
        verified: &delegation::VerifiedDirective,
        (role, destination): (&str, Option<&[u8]>),
    ) -> Result<()> {
        let policy = config.signer_policy()?;
        self.log.append(
            &crate::audit_log::Event {
                role: Some(role.to_owned()),
                request_id: Some(verified.request_id.hex()),
                destination: destination.map(crate::audit_log::TaggedPath::new),
                signers: verified.signers.clone(),
                required_signers: Some(policy.required()),
                trusted_signers: Some(policy.trusted()),
                ..crate::audit_log::Event::new(crate::audit_log::Outcome::Allowed, self.names)
            },
            crate::audit_log::Wait::Turn,
        )?;
        Ok(())
    }
}

/// The client address and port of a session, as sshd reports them.
fn audit_source(connection: Option<&str>) -> String {
    let mut parts = connection.unwrap_or_default().split_whitespace();
    match (parts.next(), parts.next()) {
        (Some(address), Some(port)) if address.len() + port.len() < 128 => {
            format!("{address} {port}")
        }
        _ => UNKNOWN_SOURCE.to_owned(),
    }
}

/// Admit a coordinating source's directive, and the destination's directive
/// presented with it: verified as [`admit`] verifies a destination's, and
/// recorded as used only when the destination's is the one approved with
/// it. The session's `slot` is released once it is verified.
fn admit_coordinator(
    state: &Path,
    config: &ReceiverEnrollment,
    receiver: (u64, &str),
    frame: Box<Coordinate>,
    slot: &mut Option<UnverifiedSlot>,
    (enrollment, audit): (&str, Option<&Audit<'_>>),
) -> Result<Box<Coordinating>> {
    // A coordinating source runs the copy, so it is held to a destination's
    // rule.
    refuse_privileged_receiver(Some(enrollment))?;
    let observed_state = fs::symlink_metadata(state).context("inspect receiver enrollment")?;
    let (_, home) = current_account()?;
    let (coordinating, verified) = verify_coordination(state, config, receiver, &frame)?;
    *slot = None;
    let (args, peer, caps) = coordinating;
    // Revocation and the copy's finish-by time end this receiver and the
    // coordinator it runs, which stays in its process group.
    active::watch(
        &home,
        state,
        (observed_state.dev(), observed_state.ino()),
        verified.execution_deadline,
        || require_same_signers(state, config),
    )?;
    if let Some(audit) = audit {
        audit.allowed(
            config,
            &verified,
            ("coordinating-source", Some(&peer.destination)),
        )?;
    }
    Ok(Box::new(Coordinating {
        args,
        peer,
        caps,
        frame,
    }))
}

/// What a verified coordinating source's directive allows: its command, the
/// destination's receiver and the approving machine's limits.
pub(super) type Coordination = (
    crate::cli::Args,
    crate::directive::Peer,
    Option<crate::directive::Caps>,
);

/// Verify a coordinating source's `frame`: its own directive as [`verify`]
/// verifies a destination's, recorded as used only when the destination's
/// directive is the one approved with it. The rest of the frame is read only
/// once the source's directive is known to be signed.
pub(super) fn verify_coordination(
    state: &Path,
    config: &ReceiverEnrollment,
    receiver: (u64, &str),
    frame: &Coordinate,
) -> Result<(Coordination, delegation::VerifiedDirective)> {
    verify_with(state, config, receiver, &frame.source, |source| {
        if !crate::destination_results::relay::valid_token(&frame.results_token) {
            bail!("invalid results token");
        }
        if frame.entry_key.len() > crate::remote_to_remote::MAX_ENTRY_KEY_BYTES {
            bail!("the destination's entry key is too long");
        }
        crate::restricted::parse_entry_key(&frame.entry_key)?;
        let destination = crate::directive::Signed::decode(&frame.destination)
            .context("decode the destination's directive")?
            .directive;
        let mut args = crate::directive::coordination(source, &destination)?;
        // The ignore rules the command read from files, which this machine
        // cannot read.
        args.ignore_lines = source.inputs.ignore.clone();
        let crate::directive::Role::CoordinatingSource(peer) = &source.binding.role else {
            unreachable!("coordination checks the role");
        };
        Ok((args, peer.clone(), source.caps))
    })
}

/// What a verified directive for one end of a copy allows.
pub(super) enum Rules {
    Destination(Box<DestinationRules>),
    Source(Box<crate::restricted::source::SourcePolicy>),
}

impl Rules {
    /// The end of the copy these rules serve, as the directive's role names
    /// it.
    pub(super) fn role(&self) -> crate::directive::Role {
        match self {
            Rules::Destination(_) => crate::directive::Role::Destination,
            Rules::Source(_) => crate::directive::Role::Source,
        }
    }
}

/// Admit a new copy's directive and set up its authority: refused by a
/// receiver of another generation or build, then checked against the
/// trusted login key and its policy, its rules derived from its command for
/// the end of the copy it is signed for, and only then recorded as used. The
/// session's `slot` is released once the directive is verified.
fn admit(
    state: &Path,
    config: &ReceiverEnrollment,
    (generation, build): (u64, &str),
    directive: &[u8],
    slot: &mut Option<UnverifiedSlot>,
    (enrollment, audit): (&str, Option<&Audit<'_>>),
) -> Result<Session> {
    let observed_state = fs::symlink_metadata(state).context("inspect receiver enrollment")?;
    let (_, home) = current_account()?;
    let canonical_home = fs::canonicalize(&home)
        .with_context(|| format!("resolve receiver home {}", home.display()))?;
    let protected = receiver_control_paths(&canonical_home, None, ControlPaths::Here)?;
    let (rules, verified) = verify_rules(
        state,
        config,
        (generation, build),
        directive,
        (&home, &canonical_home),
    )?;
    *slot = None;
    // Writing as root could set any owner, create device files or write
    // privileged attributes; reading as root reads only what the signed
    // command names.
    if privilege::refuses_privileged(&rules.role()) {
        refuse_privileged_receiver(Some(enrollment))?;
    }
    let scope = match &rules {
        Rules::Destination(rules) => ("destination", Some(rules.copy.destination.clone())),
        Rules::Source(_) => ("source", None),
    };
    let session = session_for(
        rules,
        &verified,
        state,
        (&home, &canonical_home),
        &protected,
    )?;
    ssh::enter_state_directory(state)?;
    // Verification does not hold the lifecycle lock or permit mutations. A
    // revoke during verification is caught when this receiver tries to enter.
    active::watch(
        &home,
        state,
        (observed_state.dev(), observed_state.ino()),
        verified.execution_deadline,
        || require_same_signers(state, config),
    )?;
    if let Some(audit) = audit {
        audit.allowed(config, &verified, (scope.0, scope.1.as_deref()))?;
    }
    Ok(session)
}

/// The authority that serves `rules`, derived from the directive verified
/// as `verified`, for the account whose home is `home` as it is named and
/// where it really is: a copy's writes beneath its destination, or the
/// reads a source's command names.
pub(super) fn session_for(
    rules: Rules,
    verified: &delegation::VerifiedDirective,
    state: &Path,
    (home, canonical_home): (&Path, &Path),
    protected: &[ReceiverControlPath],
) -> Result<Session> {
    let rules = match rules {
        Rules::Destination(rules) => *rules,
        // Reads follow the signed command, as the account's own would: the
        // approving machine's prompt showed what it names.
        Rules::Source(reads) => {
            return Ok(Session::Serve(super::Checker::source(
                super::source::SourceAuthority::new(*reads, verified.execution_deadline)?,
            )));
        }
    };
    let results_key = load_results_key(state)?;
    let root = ConfinedRoot::resolve(
        &rules.copy.destination,
        protected,
        rules.copy.options.follow_dst,
        Some((home, canonical_home)),
    )?;
    Ok(Session::Serve(super::Checker::Destination(
        std::sync::Arc::new(RestrictedAuthority::new(
            root,
            rules,
            verified.digest,
            results_key,
            verified.execution_deadline,
            protected,
        )?),
    )))
}

/// Verify a new copy's directive and derive its rules for the end of the
/// copy it is signed for, recording it as used only when everything passes.
/// A coordinating source's directive comes only with its destination's.
/// `home` is the account's home directory as it is named, and where it
/// really is, with symlinks resolved.
pub(super) fn verify_rules(
    state: &Path,
    config: &ReceiverEnrollment,
    receiver: (u64, &str),
    directive: &[u8],
    (home, canonical_home): (&Path, &Path),
) -> Result<(Rules, delegation::VerifiedDirective)> {
    verify_with(
        state,
        config,
        receiver,
        directive,
        |directive| match &directive.binding.role {
            crate::directive::Role::Destination => Ok(Rules::Destination(Box::new(
                crate::directive::destination_rules(directive, home)?,
            ))),
            crate::directive::Role::Source => Ok(Rules::Source(Box::new(
                crate::directive::source_rules(directive, canonical_home)?,
            ))),
            crate::directive::Role::CoordinatingSource(_) => {
                bail!("a coordinating source's directive comes with its destination's")
            }
        },
    )
}

/// Verify a destination's directive and derive its rules, recording it as
/// used only when everything passes.
#[cfg(test)]
pub(super) fn verify(
    state: &Path,
    config: &ReceiverEnrollment,
    (generation, build): (u64, &str),
    directive: &[u8],
    home: &Path,
) -> Result<(DestinationRules, delegation::VerifiedDirective)> {
    verify_with(state, config, (generation, build), directive, |directive| {
        crate::directive::destination_rules(directive, home)
    })
}

/// Verify a directive as [`verify_rules`] does, deriving with `derive`.
fn verify_with<T>(
    state: &Path,
    config: &ReceiverEnrollment,
    (generation, build): (u64, &str),
    directive: &[u8],
    derive: impl FnOnce(&crate::directive::Directive) -> Result<T>,
) -> Result<(T, delegation::VerifiedDirective)> {
    require_current_receiver(config, generation, build)?;
    let replay = delegation::ReplayStore::open(&state.join("replay")).with_context(|| {
        format!(
            "this server cannot read its record of used authorizations for enrollment {}; run `syq receiver enroll {}@HOST` on your machine to recreate it",
            config.id, config.target_login
        )
    })?;
    let context = delegation::ReceiverContext {
        enrollment_id: config.id,
        generation: config.generation,
        target_login: &config.target_login,
        build,
        clock: delegation::ClockObservation {
            unix_seconds: crate::directive::now()?,
            monotonic: Instant::now(),
        },
        clock_skew_seconds: CLOCK_SKEW_SECONDS,
    };
    let policy = config.signer_policy()?;
    let verified =
        delegation::verify_and_redeem(directive, &context, &policy, &replay, |directive| {
            require_issued_since_record(config, directive)?;
            derive(directive)
        })?;
    // `config` is the state as the session read it when it started, up to
    // `ADMISSION_TIMEOUT` before its first frame. A refresh since then can
    // have recreated the record of used directives, which then holds no
    // trace of this one if it ran before, and the session's state has no
    // `record_since` for it. A refresh writes the enrollment's new
    // generation before the new record, so the state read now, after the
    // directive was recorded, shows it: refuse then. The directive stays
    // recorded, and runs nowhere.
    let current = read_receiver_config(state)?.with_context(|| {
        format!(
            "this server's state for enrollment {} was removed while the copy started",
            config.id
        )
    })?;
    require_current_receiver(&current, generation, build)?;
    Ok(verified)
}

/// Refuse a copy whose enrollment, read again now, trusts other keys, or
/// needs another number of them, than the state `verified_with` that its
/// directive was verified against: a refresh changed who signs its copies
/// since the session read it, up to [`ADMISSION_TIMEOUT`] before. Run under
/// the lifecycle lock, which a refresh holds while it writes the change, so
/// none can come between this check and the copy's start.
pub(super) fn require_same_signers(state: &Path, verified_with: &ReceiverEnrollment) -> Result<()> {
    let current = read_receiver_config(state)?.with_context(|| {
        format!(
            "this server's state for enrollment {} was removed while the copy started",
            verified_with.id
        )
    })?;
    if current.signer != verified_with.signer || current.threshold != verified_with.threshold {
        bail!(
            "the keys that sign copies for enrollment {} changed while this copy started; run the copy again",
            verified_with.id
        );
    }
    Ok(())
}

/// Refuse a directive issued before this server recreated its record of the
/// directives that ran: it may have run against the record that was lost.
/// Both times are in whole seconds, so one issued in the second the record
/// was recreated may be from before it, and is refused too.
pub(super) fn require_issued_since_record(
    config: &ReceiverEnrollment,
    directive: &crate::directive::Directive,
) -> Result<()> {
    if config
        .record_since
        .is_some_and(|since| directive.issued_at <= since)
    {
        bail!(
            "this copy was approved before this server recreated its record of the copies enrollment {} ran, so it may have run already and is not run again; run the copy again",
            config.id
        );
    }
    Ok(())
}

/// A connection started from an older line still runs the forced command it
/// had: another generation, or another build. Refuse a new copy from it
/// before anything is recorded.
pub(super) fn require_current_receiver(
    config: &ReceiverEnrollment,
    generation: u64,
    build: &str,
) -> Result<()> {
    if config.generation != generation || config.release != build {
        bail!(
            "this connection runs an outdated receiver for enrollment {} (generation {generation} of {build}, now generation {} of {}); start a new connection",
            config.id,
            config.generation,
            config.release
        );
    }
    Ok(())
}

/// The signing threshold `syq receiver enroll` sets: with `--co-signer` or
/// `--required-signers`, the keys they name and how many must sign (all of
/// them unless it says), none with `--required-signers 1` alone; without
/// either, the one already recorded.
fn enrollment_threshold(options: &clap::ArgMatches) -> Result<SetThreshold> {
    let files: Vec<&String> = options
        .get_many::<String>("co-signer")
        .map(Iterator::collect)
        .unwrap_or_default();
    let required = options.get_one::<usize>("required-signers").copied();
    if files.is_empty() && required.is_none() {
        return Ok(SetThreshold::Keep);
    }
    let co_signers = files
        .into_iter()
        .map(|file| co_signer(Path::new(file)))
        .collect::<Result<Vec<_>>>()?;
    let required_signers = required.unwrap_or(co_signers.len() + 1);
    if required_signers == 0 {
        bail!("--required-signers must be at least 1");
    }
    if co_signers.is_empty() {
        if required_signers != 1 {
            bail!("--required-signers {required_signers} needs as many keys: name the others with --co-signer");
        }
        return Ok(SetThreshold::To(None));
    }
    Ok(SetThreshold::To(Some(delegation::Threshold {
        co_signers,
        required_signers,
    })))
}

/// The key in the OpenSSH public key `file`, trusted to sign with the login
/// key. A FIDO key must show a touch.
fn co_signer(file: &Path) -> Result<delegation::TrustedSigner> {
    let key = ssh_key::PublicKey::read_openssh_file(file)
        .with_context(|| format!("read the public key {}", file.display()))?;
    let security_key = matches!(
        key.algorithm(),
        ssh_key::Algorithm::SkEd25519 | ssh_key::Algorithm::SkEcdsaSha2NistP256
    );
    delegation::TrustedSigner::new(
        &key,
        security_key.then_some(delegation::SK_USER_PRESENCE),
        None,
    )
    .with_context(|| format!("use the key in {} to sign copies", file.display()))
}

/// `[USER@]HOST` as `syq receiver enroll` takes it, with the login the
/// user's SSH configuration selects.
fn enrollment_account(value: &str) -> Result<(String, String)> {
    let endpoint = SshEndpoint::parse(value)?;
    let (user, host) = match endpoint.as_str().split_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, endpoint.as_str()),
    };
    // Only the login: enrolling checks the host's key as the user's `ssh`
    // does.
    let policy = crate::agent_broker::resolve_known_policy_at("ssh", user, host, None)?;
    Ok((policy.login_user, host.to_owned()))
}

/// A notice when `home` holds state from enrollments syq 0.7.1 and earlier
/// made, which this version neither lists nor removes: their enrolling
/// machine's records or a server's state. It says how to remove them; syq
/// does not remove them itself.
pub(super) fn released_enrollment_notice(home: &Path) -> Option<String> {
    let path = [".local/state/syq/restricted", ".local/share/syq/restricted"]
        .into_iter()
        .map(|path| home.join(path))
        .find(|path| path.exists())?;
    Some(format!(
        "syq: {} holds enrollments made by syq 0.7.1 and earlier, which this version does not list or use. \
         To remove them, revoke them with that older syq, or delete them by hand:\n\
         - On each server account, delete the lines in ~/.ssh/authorized_keys whose command runs \
         ~/.local/libexec/syq-receiver, written with the account's full home directory path \
         (keep the lines that run syq from ~/.local/lib/syq), then delete the directory \
         ~/.local/share/syq/restricted and the file ~/.local/libexec/syq-receiver.\n\
         - On the machine that enrolled them, delete the directory ~/.local/state/syq/restricted.",
        path.display()
    ))
}

/// `syq receiver enroll|list|revoke`: the receiver enrollment system is one
/// subcommand with its verbs beneath it.
pub(crate) fn dispatch_receiver_command(argv: &[OsString]) -> Option<Result<i32>> {
    if argv.get(1)?.to_str()? != "receiver" {
        return None;
    }
    let matches = crate::help::receiver()
        .try_get_matches_from(
            std::iter::once(OsString::from("syq receiver")).chain(argv[2..].iter().cloned()),
        )
        .unwrap_or_else(|error| crate::output::exit_with(error));
    crate::fsops::reserve_startup_descriptors();
    let (command, options) = matches.subcommand().expect("subcommand required");
    let via = || -> Result<Option<SshEndpoint>> {
        options
            .get_one::<String>("via")
            .map(|value| SshEndpoint::parse(value))
            .transpose()
    };
    match command {
        "list" => Some((|| {
            if let Some(notice) = released_enrollment_notice(&current_account()?.1) {
                crate::output::diagnostic!("{notice}");
            }
            let records = load_enrollment_records()?;
            for (metadata, _) in records.active {
                let target = endpoint(&metadata.target_login, &metadata.host, metadata.port)?;
                crate::output::command_println!(
                    "{}\tactive\t{}\t{}\t{}",
                    metadata.id,
                    target.label(),
                    metadata.release,
                    metadata.signer.fingerprint()?
                );
            }
            for (pending, _) in records.pending {
                let target = endpoint(&pending.target_login, &pending.host, pending.port)?;
                crate::output::command_println!("{}\tpending\t{}", pending.id, target.label());
            }
            for record in records.unusable {
                match record.account_label() {
                    Some(label) => {
                        crate::output::command_println!("{}\tunusable\t{label}", record.name())
                    }
                    None => crate::output::command_println!("{}\tunusable", record.name()),
                }
                crate::output::diagnostic!("syq: this syq build cannot use {}", record.explain());
            }
            Ok(0)
        })()),
        "enroll" => Some((|| {
            let account = options
                .get_one::<String>("account")
                .expect("account required");
            let (login, host) = enrollment_account(account)?;
            let via = via()?;
            let threshold = enrollment_threshold(options)?;
            let (metadata, _, _) = enroll(
                &host,
                None,
                &login,
                (via.as_ref(), false),
                Refresh::Always,
                None,
                threshold,
            )?;
            crate::output::command_println!(
                "enrolled {} for {}",
                metadata.id,
                endpoint(&metadata.target_login, &metadata.host, metadata.port)?.label(),
            );
            Ok(0)
        })()),
        "verify-audit" => Some(crate::audit_log::verify_command(
            Path::new(options.get_one::<String>("log").expect("log required")),
            options.get_one::<String>("public-key").map(Path::new),
        )),
        "revoke" => Some((|| {
            let id = EnrollmentId::parse(options.get_one::<String>("id").expect("ID required"))?;
            let via = via()?;
            let records = load_enrollment_records()?;
            let active = records
                .active
                .into_iter()
                .find(|(metadata, _)| metadata.id == id);
            let (target_login, host, port, directory) = match active {
                Some((metadata, directory)) => (
                    metadata.target_login,
                    metadata.host,
                    metadata.port,
                    directory,
                ),
                None => match records
                    .pending
                    .into_iter()
                    .find(|(pending, _)| pending.id == id)
                {
                    Some((pending, directory)) => {
                        (pending.target_login, pending.host, pending.port, directory)
                    }
                    None => match records
                        .unusable
                        .iter()
                        .find(|record| record.name() == id.to_string())
                    {
                        Some(record) => {
                            bail!("this syq build cannot revoke {}", record.explain())
                        }
                        None => bail!("no local enrollment has that ID"),
                    },
                },
            };
            let entry_key = load_entry_key(&directory)?;
            let request = RevokeRequest {
                version: CONFIG_VERSION,
                id,
                target_login: target_login.clone(),
                entry_public_key: entry_key.public_key().to_openssh()?,
            };
            let target = endpoint(&target_login, &host, port)?;
            over_routes(
                "revoking",
                via.as_ref(),
                || None,
                |route| revoke_over_route(&target, route, id, &request),
            )?;
            remove_local_enrollment(&directory)?;
            crate::output::command_println!("revoked {id} from {}", target.label());
            Ok(0)
        })()),
        _ => unreachable!("receiver subcommand validated by clap"),
    }
}
