//! The directive: the command one copy was approved for, bound to one
//! enrollment and signed by the user's login key.
//!
//! A directive carries the command as it was run, not rules: every party
//! derives the rules from it with the same parser and the same functions
//! below, so what a receiver enforces is what the command says. Facts the
//! command cannot state travel beside it: the ignore rules and the mapping it
//! read from files, and the key that encrypts the destination's results for
//! the copy's initiator.
//!
//! The encoding is canonical postcard behind a fixed header. A receiver
//! decodes it, encodes it again and requires the same bytes, so there is one
//! spelling of each directive; unknown variants and trailing bytes are
//! refused. Verification and the record of used directives are in
//! `delegation`.
//!
//! An enrollment that trusts one login key takes one signature over the
//! payload. One with a signing threshold (`delegation::Threshold`) takes a
//! threshold frame instead: the same body, with several signatures in
//! [`THRESHOLD_NAMESPACE`] over [`threshold_message`], which also binds the
//! enrollment's signer policy. Neither kind of signature is accepted in
//! place of the other.

use crate::cli::{Args, Existence, Location, Placement};
use crate::delegation::{
    self, CopyLimits, CopyOperation, CopyOptions, CopyPolicy, DeletionPolicy, DestinationPlacement,
    DestinationRules, ExistingDestinationPolicy, FilterPolicy, MutationScope, PublicationPolicy,
    RequestId, RootExistence,
};
use crate::enrollment::EnrollmentId;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// The SSHSIG namespace of directives. No login, Git signature or other syq
/// signature uses it.
pub(crate) const NAMESPACE: &str = "syq-directive@greaber.github";
/// The SSHSIG namespace of each signature in a threshold frame. A signature
/// in it is never a whole approval alone, and no login, Git signature or
/// other syq signature uses it.
pub(crate) const THRESHOLD_NAMESPACE: &str = "syq-directive-threshold@greaber.github";
const MAGIC: &[u8; 8] = b"SYQDIR1\0";
/// The magic of a threshold frame: the body, then a count of signatures and
/// each signature with its length.
const THRESHOLD_MAGIC: &[u8; 8] = b"SYQDIRM\0";
/// What a threshold signature's message starts with, before the signer
/// policy's digest and the payload.
const THRESHOLD_MESSAGE_MAGIC: &[u8; 8] = b"SYQTHR1\0";
const HEADER_LEN: usize = MAGIC.len() + 4 + 4;
const MAX_BODY_BYTES: usize = 512 * 1024;
/// The most bytes a threshold frame's signatures, with their lengths, take.
const MAX_THRESHOLD_SIGNATURE_BYTES: usize = 4 * delegation::MAX_SIGNATURE_BYTES;
/// The longest signed directive a receiver reads.
pub(crate) const MAX_SIGNED_BYTES: usize =
    HEADER_LEN + MAX_BODY_BYTES + MAX_THRESHOLD_SIGNATURE_BYTES;
const MAX_BUILD_BYTES: usize = 256;
const MAX_CWD_BYTES: usize = 4096;
const MAX_IGNORE_RULES: usize = 4096;
const MAX_IGNORE_RULE_BYTES: usize = 4096;
/// A directive must be used within this long of being issued.
pub(crate) const VALIDITY_SECONDS: i64 = 24 * 60 * 60;
/// A copy must finish within this long of its directive being issued.
pub(crate) const FINISH_WINDOW_SECONDS: i64 = 7 * 24 * 60 * 60;
/// How far a receiver's clock may differ from the signing machine's.
pub(crate) const CLOCK_SKEW_SECONDS: i64 = 60;

/// One approved copy, as its initiator ran it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Directive {
    /// The build that signed it. A receiver of another build refuses it
    /// before recording anything.
    pub build: String,
    pub request_id: RequestId,
    pub issued_at: i64,
    pub not_before: i64,
    /// The copy must start by this wall-clock time.
    pub start_by: i64,
    /// The copy must finish by this wall-clock time.
    pub finish_by: i64,
    pub binding: Binding,
    /// The initiator's arguments after the program name, with options from
    /// its environment applied.
    pub command: Vec<Vec<u8>>,
    /// The initiator's working directory, for display only.
    pub cwd: String,
    pub inputs: Inputs,
    /// The approving machine's own limits, when it approved a server's
    /// command; a command run on the signing machine has none.
    pub caps: Option<Caps>,
    /// The initiator's key for this copy's results from the destination.
    pub results_key: [u8; 32],
}

/// What ties a directive to one receiver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Binding {
    pub enrollment: EnrollmentId,
    /// The enrollment's generation when it was signed: a directive from
    /// before a refresh is refused after it.
    pub generation: u64,
    /// The server account.
    pub account: String,
    pub role: Role,
}

/// Which end of the copy the receiver is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Role {
    Destination,
    /// The source of a copy between two servers that a third one started.
    /// The source's own receiver coordinates it: it runs the command and
    /// reaches `Peer`, the destination's receiver, itself.
    CoordinatingSource(Peer),
    /// The source of a copy that the server that started it coordinates,
    /// to itself: the receiver serves only what the command reads.
    Source,
}

/// The destination's receiver a coordinating source reaches, as the signing
/// machine approved it for this copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Peer {
    pub enrollment: EnrollmentId,
    pub generation: u64,
    /// The destination's server account.
    pub account: String,
    /// The destination directive's request: the one directive this
    /// source's may be presented with.
    pub request: RequestId,
    /// Where the destination's rules write there, as an absolute path.
    pub destination: Vec<u8>,
    /// What the signing machine's known_hosts files list for the
    /// destination, which the source's SSH configuration adds to its own.
    pub known_hosts: String,
}

/// The longest known_hosts text a coordinating source's directive carries.
pub(crate) const MAX_KNOWN_HOSTS_BYTES: usize = 64 * 1024;
const MAX_PEER_DESTINATION_BYTES: usize = 4096;

/// What the command read from files, which a receiver cannot read. Ignore
/// rules only narrow the copy. A mapping limits it to the entries it lists,
/// and can also set their permissions and group (`mapping::Metadata`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Inputs {
    /// The ordered ignore rules, from `--ignore` and `--ignore-from`.
    pub ignore: Vec<String>,
    /// The size and digest of the `--mapping` manifest.
    pub mapping: Option<crate::mapping::Authorization>,
}

/// An approving machine's limits on a copy it approved for a server: they
/// lower what the command asks for, never raise it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Caps {
    pub max_bytes: u64,
    pub max_entries: u64,
    /// The approving machine's `--max-delete`.
    pub max_delete: u64,
}

impl Caps {
    /// The most deletions the copy `args` states may make under these
    /// limits, as [`Caps::apply`] leaves its rules.
    pub(crate) fn command_deletion_ceiling(&self, args: &Args) -> u64 {
        let entries = args
            .receiver_max_entries
            .unwrap_or(DEFAULT_MAX_ENTRIES)
            .min(self.max_entries);
        self.max_delete.min(entries)
    }

    /// The most deletions `copy` may make under these limits: the
    /// approving machine's `--max-delete`, within the copy's entry limit.
    pub(crate) fn deletion_ceiling(&self, copy: &CopyOperation) -> u64 {
        self.max_delete.min(copy.limits.max_entries)
    }

    /// Fit `copy` within these limits, or refuse it. `dry_run_prunes` marks a
    /// dry run of a pruning copy, refused where pruning is off as the copy
    /// itself would be.
    pub(crate) fn apply(&self, copy: &mut CopyOperation, dry_run_prunes: bool) -> Result<()> {
        copy.limits.max_total_bytes = copy.limits.max_total_bytes.min(self.max_bytes);
        copy.limits.max_file_bytes = copy.limits.max_file_bytes.min(self.max_bytes);
        copy.limits.max_entries = copy.limits.max_entries.min(self.max_entries);
        let ceiling = self.deletion_ceiling(copy);
        copy.limits.max_deletions = copy.limits.max_deletions.min(ceiling);
        let prunes =
            dry_run_prunes || copy.policy.deletion == DeletionPolicy::DeleteDestinationOnly;
        if prunes && ceiling == 0 {
            bail!("pruning needs a positive --max-delete on the approving machine: `syq persist receive on --max-delete N`");
        }
        Ok(())
    }
}

impl Directive {
    /// Bounds a receiver checks before anything else.
    fn validate(&self) -> Result<()> {
        if self.build.is_empty() || self.build.len() > MAX_BUILD_BYTES {
            bail!("directive build is outside the supported range");
        }
        self.request_id.validate()?;
        self.binding.enrollment.validate()?;
        delegation::validate_identity("account", &self.binding.account)?;
        if let Role::CoordinatingSource(peer) = &self.binding.role {
            peer.enrollment.validate()?;
            peer.request.validate()?;
            delegation::validate_identity("destination account", &peer.account)?;
            if peer.enrollment == self.binding.enrollment || peer.request == self.request_id {
                bail!("a coordinating source's peer must be another receiver's directive");
            }
            if !peer.destination.starts_with(b"/")
                || peer.destination.len() > MAX_PEER_DESTINATION_BYTES
                || peer.destination.contains(&0)
            {
                bail!("the peer's destination is outside the supported range");
            }
            if peer.known_hosts.len() > MAX_KNOWN_HOSTS_BYTES || peer.known_hosts.contains('\0') {
                bail!("the peer's known hosts are outside the supported range");
            }
        }
        for (name, value) in [
            ("issued-at", self.issued_at),
            ("not-before", self.not_before),
            ("start-by", self.start_by),
            ("finish-by", self.finish_by),
        ] {
            if !(0..=delegation::MAX_UNIX_TIMESTAMP).contains(&value) {
                bail!("directive {name} time is out of range");
            }
        }
        if self.not_before > self.issued_at
            || self.issued_at > self.start_by
            || self.start_by > self.finish_by
        {
            bail!("directive times must satisfy not-before <= issued <= start-by <= finish-by");
        }
        let validity = self.start_by - self.not_before;
        if validity == 0 || validity > VALIDITY_SECONDS {
            bail!("a directive must be usable for between 1 second and 24 hours");
        }
        if self.finish_by - self.issued_at > FINISH_WINDOW_SECONDS {
            bail!("a directive's copy must finish within 7 days of its issue");
        }
        if self.command.is_empty()
            || self.command.iter().map(|arg| arg.len() + 1).sum::<usize>()
                > crate::approval_command::MAX_COMMAND_BYTES
        {
            bail!("directive command is outside the supported range");
        }
        if self.cwd.len() > MAX_CWD_BYTES {
            bail!("directive working directory is too long");
        }
        if self.inputs.ignore.len() > MAX_IGNORE_RULES
            || self
                .inputs
                .ignore
                .iter()
                .any(|rule| rule.len() > MAX_IGNORE_RULE_BYTES || rule.contains('\0'))
        {
            bail!("directive ignore rules are outside the supported range");
        }
        Ok(())
    }
}

/// The bytes the login key signs: the magic, then the canonical body.
fn payload(body: &[u8]) -> Vec<u8> {
    [MAGIC.as_slice(), body].concat()
}

/// The message each key of a threshold enrollment signs, in
/// [`THRESHOLD_NAMESPACE`]: the directive's `payload` bound to the digest
/// of the enrollment's signer policy (`delegation::SignerPolicy::digest`).
pub(crate) fn threshold_message(policy: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    [THRESHOLD_MESSAGE_MAGIC.as_slice(), policy, payload].concat()
}

/// Sign `directive` with `sign`, which signs the payload in [`NAMESPACE`],
/// and encode it for a receiver.
pub(crate) fn sign(
    directive: &Directive,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    directive.validate()?;
    let body = postcard::to_stdvec(directive).context("encode the directive")?;
    if body.len() > MAX_BODY_BYTES {
        bail!("the directive exceeds {MAX_BODY_BYTES} bytes");
    }
    let signature = sign(&payload(&body))?;
    delegation::validate_canonical_sshsig(&signature)?;
    let mut out = Vec::with_capacity(HEADER_LEN + body.len() + signature.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&(signature.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&signature);
    Ok(out)
}

/// Sign `directive` for a threshold enrollment whose signer policy has the
/// digest `policy`: `sign` signs the [`threshold_message`] with each key it
/// can, in [`THRESHOLD_NAMESPACE`], and returns their armored signatures.
pub(crate) fn sign_threshold(
    directive: &Directive,
    policy: &[u8; 32],
    sign: impl FnOnce(&[u8]) -> Result<Vec<Vec<u8>>>,
) -> Result<Vec<u8>> {
    directive.validate()?;
    let body = postcard::to_stdvec(directive).context("encode the directive")?;
    if body.len() > MAX_BODY_BYTES {
        bail!("the directive exceeds {MAX_BODY_BYTES} bytes");
    }
    let signatures = sign(&threshold_message(policy, &payload(&body)))?;
    if signatures.is_empty() || signatures.len() > delegation::MAX_TRUSTED_SIGNERS {
        bail!(
            "a threshold directive carries between 1 and {} signatures",
            delegation::MAX_TRUSTED_SIGNERS
        );
    }
    let mut section = Vec::new();
    for signature in &signatures {
        delegation::validate_canonical_sshsig(signature)?;
        section.extend_from_slice(&(signature.len() as u32).to_be_bytes());
        section.extend_from_slice(signature);
    }
    if section.len() > MAX_THRESHOLD_SIGNATURE_BYTES {
        bail!("the directive's signatures exceed {MAX_THRESHOLD_SIGNATURE_BYTES} bytes");
    }
    let mut out = Vec::with_capacity(HEADER_LEN + body.len() + section.len());
    out.extend_from_slice(THRESHOLD_MAGIC);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&(signatures.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(&section);
    Ok(out)
}

/// A decoded directive with the bytes its signature covers.
#[derive(Debug)]
pub(crate) struct Signed {
    pub directive: Directive,
    pub payload: Vec<u8>,
}

/// The signatures a directive carries, each armored in its one canonical
/// spelling.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Signatures<'a> {
    /// One signature over the payload in [`NAMESPACE`].
    Single(&'a [u8]),
    /// Signatures over the [`threshold_message`] in [`THRESHOLD_NAMESPACE`],
    /// in the order the frame carries them.
    Threshold(Vec<&'a [u8]>),
}

/// A signed directive split at its fixed header, with its body not yet
/// decoded: what a receiver checks the signature of before it reads
/// anything the body says.
pub(crate) struct Framed<'a> {
    /// The bytes the login key signs: the magic, then the body. A threshold
    /// frame's signatures cover them through [`threshold_message`].
    pub payload: Vec<u8>,
    pub signatures: Signatures<'a>,
}

impl<'a> Framed<'a> {
    /// Split `bytes` by the lengths in its fixed header, and check that
    /// every signature is canonical armor. Nothing in the body is read.
    pub(crate) fn split(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_SIGNED_BYTES {
            bail!("the directive exceeds its size limit");
        }
        let threshold = match bytes.get(..MAGIC.len()) {
            Some(magic) if magic == MAGIC => false,
            Some(magic) if magic == THRESHOLD_MAGIC => true,
            _ => bail!("not a syq directive"),
        };
        if bytes.len() < HEADER_LEN {
            bail!("not a syq directive");
        }
        let body_len = u32::from_be_bytes(bytes[8..12].try_into().expect("fixed header")) as usize;
        let last = u32::from_be_bytes(bytes[12..16].try_into().expect("fixed header")) as usize;
        if body_len == 0 || body_len > MAX_BODY_BYTES || bytes.len() - HEADER_LEN < body_len {
            bail!("the directive's lengths are noncanonical");
        }
        let payload = payload(&bytes[HEADER_LEN..HEADER_LEN + body_len]);
        let rest = &bytes[HEADER_LEN + body_len..];
        if !threshold {
            let signature_len = last;
            if signature_len == 0
                || signature_len > delegation::MAX_SIGNATURE_BYTES
                || rest.len() != signature_len
            {
                bail!("the directive's lengths are noncanonical");
            }
            delegation::validate_canonical_sshsig(rest)?;
            return Ok(Self {
                payload,
                signatures: Signatures::Single(rest),
            });
        }
        let count = last;
        if count == 0
            || count > delegation::MAX_TRUSTED_SIGNERS
            || rest.len() > MAX_THRESHOLD_SIGNATURE_BYTES
        {
            bail!("the directive's lengths are noncanonical");
        }
        let mut signatures = Vec::with_capacity(count);
        let mut remaining = rest;
        for _ in 0..count {
            let Some((length, after)) = remaining.split_first_chunk::<4>() else {
                bail!("the directive's lengths are noncanonical");
            };
            let length = u32::from_be_bytes(*length) as usize;
            if length == 0 || length > delegation::MAX_SIGNATURE_BYTES || after.len() < length {
                bail!("the directive's lengths are noncanonical");
            }
            let (signature, after) = after.split_at(length);
            delegation::validate_canonical_sshsig(signature)?;
            signatures.push(signature);
            remaining = after;
        }
        if !remaining.is_empty() {
            bail!("the directive's lengths are noncanonical");
        }
        Ok(Self {
            payload,
            signatures: Signatures::Threshold(signatures),
        })
    }

    /// Decode the body: exactly one canonical directive, within bounds.
    pub(crate) fn decode(self) -> Result<Signed> {
        let body = &self.payload[MAGIC.len()..];
        let (directive, rest): (Directive, &[u8]) =
            postcard::take_from_bytes(body).context("decode the directive")?;
        if !rest.is_empty() || postcard::to_stdvec(&directive)? != body {
            bail!("the directive uses a noncanonical encoding");
        }
        directive.validate()?;
        Ok(Signed {
            directive,
            payload: self.payload,
        })
    }
}

impl Signed {
    /// Decode `bytes` without checking its signature. A receiver that
    /// checks a directive's signature does so first, through [`Framed`].
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        Framed::split(bytes)?.decode()
    }

    /// The digest that binds the destination's results to this directive.
    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"syq-directive-transcript@greaber.github\0");
        hasher.update(&(self.payload.len() as u64).to_be_bytes());
        hasher.update(&self.payload);
        *hasher.finalize().as_bytes()
    }
}

pub(crate) fn now() -> Result<i64> {
    i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
        .context("current time exceeds the signed time range")
}

/// A directive for `command` issued now, with the standard validity.
pub(crate) fn issue(
    binding: Binding,
    command: Vec<Vec<u8>>,
    cwd: String,
    (inputs, caps): (Inputs, Option<Caps>),
    results_key: [u8; 32],
) -> Result<Directive> {
    let issued_at = now()?;
    made(
        (
            issued_at,
            issued_at.saturating_sub(CLOCK_SKEW_SECONDS),
            issued_at
                .checked_add(VALIDITY_SECONDS - CLOCK_SKEW_SECONDS)
                .context("directive start-by overflow")?,
        ),
        binding,
        command,
        cwd,
        (inputs, caps),
        results_key,
    )
}

/// A directive for a copy to this machine, issued now, that this machine
/// keeps for itself rather than signs: no other clock reads it, and its copy
/// must start within `start_within`.
pub(crate) fn issue_here(
    binding: Binding,
    command: Vec<Vec<u8>>,
    cwd: String,
    (inputs, caps): (Inputs, Option<Caps>),
    results_key: [u8; 32],
    start_within: std::time::Duration,
) -> Result<Directive> {
    let issued_at = now()?;
    let start_within = i64::try_from(start_within.as_secs()).context("directive start window")?;
    made(
        (
            issued_at,
            issued_at,
            issued_at
                .checked_add(start_within)
                .context("directive start-by overflow")?,
        ),
        binding,
        command,
        cwd,
        (inputs, caps),
        results_key,
    )
}

fn made(
    (issued_at, not_before, start_by): (i64, i64, i64),
    binding: Binding,
    command: Vec<Vec<u8>>,
    cwd: String,
    (inputs, caps): (Inputs, Option<Caps>),
    results_key: [u8; 32],
) -> Result<Directive> {
    let directive = Directive {
        build: crate::identity::build().to_owned(),
        request_id: RequestId::fresh(issued_at)?,
        issued_at,
        not_before,
        start_by,
        finish_by: issued_at
            .checked_add(FINISH_WINDOW_SECONDS)
            .context("directive finish-by overflow")?,
        binding,
        command,
        cwd,
        inputs,
        caps,
        results_key,
    };
    // Out of bounds is refused when a directive is made, before any prompt
    // shows it, as well as when it is signed or read.
    directive.validate()?;
    Ok(directive)
}

/// The digest that binds a machine's results to a directive it issued for a
/// copy to itself (`issue_here`). Such a directive is never signed or sent,
/// so its size is bounded only by the request that carried its command.
pub(crate) fn issued_digest(directive: &Directive) -> Result<[u8; 32]> {
    let body = postcard::to_stdvec(directive).context("encode the directive")?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"syq-issued-directive-transcript@greaber.github\0");
    hasher.update(&(body.len() as u64).to_be_bytes());
    hasher.update(&body);
    Ok(*hasher.finalize().as_bytes())
}

/// The rules for the destination of `directive`, on an account whose home
/// is `home`. The receiver and the signing machine both call this, so the
/// signing machine checks exactly what the receiver will enforce.
pub(crate) fn destination_rules(directive: &Directive, home: &Path) -> Result<DestinationRules> {
    let args = destination_command(directive)?;
    ensure!(
        matches!(
            crate::route::classify(&args),
            crate::route::Route::Upload | crate::route::Route::Between
        ),
        "the directive's command is not a copy to a server of the files of the server that asks or of another server"
    );
    let destination = args.locations.last().expect("a destination's command");
    let destination_path = normalize_absolute(OsStr::from_bytes(&destination.path), home)?
        .into_os_string()
        .into_vec();
    rules_at(
        directive,
        &args,
        &destination_path,
        args.follows_native_destination_paths(),
    )
}

/// The rules for a copy to this machine that it approved itself with
/// `directive`, writing at `destination`: the absolute path where this
/// machine resolved the command's destination. It follows the command's
/// `--follow-dst` when it resolves that path, so the rules follow no link at
/// the destination; the coordinator refuses one it finds there.
pub(crate) fn receiving_rules(
    directive: &Directive,
    destination: &[u8],
) -> Result<DestinationRules> {
    let args = destination_command(directive)?;
    check_receiving(&args)?;
    rules_at(directive, &args, destination, false)
}

/// Check that `args` is a copy to a receiving machine that it can approve
/// itself, as the server that asks checks it (`destination::check_to_named`).
pub(crate) fn check_receiving(args: &Args) -> Result<()> {
    // Its data comes over this machine's own connection, or TCP it dials
    // itself, which is always encrypted.
    ensure!(
        !args.no_tcp_encryption,
        "copies to a receiving machine always encrypt their data; leave out --no-tcp-encryption"
    );
    crate::destination::check_to_named(args)
}

/// As `receiving_rules`, for the copy `args` states, in place of the command
/// `directive` carries.
#[cfg(test)]
pub(crate) fn rules_for_args(
    directive: &Directive,
    args: &Args,
    destination: &[u8],
) -> Result<DestinationRules> {
    rules_at(directive, args, destination, false)
}

/// The command of a destination's `directive`, which names its destination
/// last.
fn destination_command(directive: &Directive) -> Result<Args> {
    ensure!(
        directive.binding.role == Role::Destination,
        "the directive is not for a copy's destination"
    );
    let args = crate::approval_command::parse(&directive.command)?;
    ensure!(
        args.interface == crate::cli::Interface::NativeCp && args.s3.is_none(),
        "a directive's command must be a syq cp between file systems"
    );
    validate_restricted_args(&args)?;
    let destination = args
        .locations
        .last()
        .context("the directive's command names no destination")?;
    ensure!(
        destination.is_remote(),
        "the directive's command copies to this machine, not to a server"
    );
    ensure!(
        args.native_mapping.is_some() == directive.inputs.mapping.is_some(),
        "the directive's mapping does not match its command"
    );
    Ok(args)
}

/// The rules of `directive`, whose command is `args`, for a destination at
/// the absolute path `destination_path`.
fn rules_at(
    directive: &Directive,
    args: &Args,
    destination_path: &[u8],
    follow_dst: bool,
) -> Result<DestinationRules> {
    let (_, sources) = args
        .locations
        .split_last()
        .context("the directive's command names no destination")?;
    let sources = crate::transfer::distinct_native_sources(sources);
    let mut copy = copy_operation(args, &sources, destination_path)?;
    copy.options.follow_dst = follow_dst;
    if let Some(caps) = &directive.caps {
        caps.apply(&mut copy, args.dry_run && requests_pruning(args))?;
    }
    // A bandwidth limit is a preference, not part of the authorization: the
    // sender paces network bytes, as for an ordinary copy.
    let mut rules = DestinationRules {
        enrollment_id: directive.binding.enrollment,
        request_id: directive.request_id,
        filters: FilterPolicy {
            ignore: directive.inputs.ignore.clone(),
            destination_roots: filter_destination_roots(args, &sources, destination_path)?,
            delete_excluded: args.delete_excluded,
        },
        copy,
        root_existence: root_existence_for(args.target_existence),
        results_recipient: directive.results_key,
        tcp_congestion: args.tcp_congestion.clone(),
        tcp: delegation::TcpPermission::of(args),
        mapping: directive.inputs.mapping.clone(),
        hashing: crate::hashing::CopyHashing::from_args(args),
    };
    delegation::validate_rules(&mut rules)?;
    Ok(rules)
}

/// What the source of `directive` may read, on an account whose home
/// directory is at `home`, with any symlinks on its way resolved: the
/// sources its command names, read from its -C or --root directory there,
/// which is in the home unless it is absolute. A login starts in its home
/// directory without walking the path that names it, so the command's
/// symlink policy applies only to the paths the command gives. The receiver
/// and the signing machine both call this, as for a destination's rules.
pub(crate) fn source_rules(
    directive: &Directive,
    home: &Path,
) -> Result<crate::restricted::source::SourcePolicy> {
    ensure!(
        directive.binding.role == Role::Source,
        "the directive is not for a copy's source"
    );
    let args = crate::approval_command::parse(&directive.command)?;
    crate::destination::pull::eligible_target(&args)?;
    ensure!(
        args.native_mapping.is_some() == directive.inputs.mapping.is_some(),
        "the directive's mapping does not match its command"
    );
    let mut request = crate::destination::pull::source_request(&args, directive.caps.as_ref())?;
    // The receiver works in its state directory, so relative paths start in
    // the home directory, as they do for the account's own logins. A leading
    // `~` is the home directory already, as `HOME` names it, as for a login.
    let base = request.base.path.as_deref();
    if !base.is_some_and(|base| base.starts_with(b"/") || base == b"~" || base.starts_with(b"~/")) {
        let home = home.as_os_str().as_bytes();
        request.resolved_base = Some(match base {
            None => home.to_vec(),
            Some(base) => crate::fsops::join(home, base),
        });
    }
    crate::destination::pull::validate(&request)?;
    Ok(request)
}

/// The source and destination of `args` when it is a copy between two
/// servers that the source's receiver can coordinate: one source account,
/// another destination account, and none of the options that choose another
/// route or connection.
pub(crate) fn coordinated_endpoints(args: &Args) -> Result<(&Location, &Location)> {
    ensure!(
        args.interface == crate::cli::Interface::NativeCp && args.s3.is_none(),
        "a copy between two servers must be a syq cp between file systems"
    );
    let (destination, sources) = args
        .locations
        .split_last()
        .context("the command names no destination")?;
    let source = sources.first().context("the command names no source")?;
    ensure!(
        crate::route::classify(args) == crate::route::Route::Between
            && sources.iter().all(|s| s.same_host(source)),
        "a copy between two servers needs its sources on one SSH server and its destination on another"
    );
    ensure!(
        !source.same_host(destination),
        "the source and destination of a copy between two servers must be different accounts"
    );
    crate::route::refuse_options(crate::route::Route::Between, args)?;
    // The approving machine never sees a mapping's contents, and on the
    // source a mapping chooses which files are read.
    ensure!(
        args.native_mapping.is_none(),
        "a copy between two servers approved by another machine cannot use --mapping: the approving machine cannot see which files on the source a mapping chooses"
    );
    validate_restricted_args(args)?;
    Ok((source, destination))
}

/// The command a coordinating source's receiver runs for `source`, its own
/// verified directive, when `destination` is the destination directive it
/// was presented with. The destination's receiver verifies `destination`
/// itself; this only checks that it is the one approved with `source`, for
/// the same command.
pub(crate) fn coordination(source: &Directive, destination: &Directive) -> Result<Args> {
    let Role::CoordinatingSource(peer) = &source.binding.role else {
        bail!("the directive is not for a source that coordinates its copy");
    };
    ensure!(
        destination.binding.role == Role::Destination
            && destination.binding.enrollment == peer.enrollment
            && destination.binding.generation == peer.generation
            && destination.binding.account == peer.account
            && destination.request_id == peer.request,
        "the destination's directive is not the one approved with this copy"
    );
    ensure!(
        destination.build == source.build
            && destination.command == source.command
            && destination.cwd == source.cwd
            && destination.inputs == source.inputs
            && destination.caps == source.caps,
        "the destination's directive approves a different copy"
    );
    let args = crate::approval_command::parse(&source.command)?;
    coordinated_endpoints(&args)?;
    ensure!(
        source.inputs.mapping.is_none(),
        "the directive's mapping does not match its command"
    );
    Ok(args)
}

/// `path` as an absolute path on an account whose home is `home`: `~`,
/// `~/…` and relative paths are in the home directory.
pub(crate) fn normalize_absolute(path: &OsStr, home: &Path) -> Result<std::path::PathBuf> {
    let bytes = path.as_bytes();
    let raw = if bytes == b"~" {
        home.to_path_buf()
    } else if let Some(rest) = bytes.strip_prefix(b"~/") {
        home.join(OsStr::from_bytes(rest))
    } else if bytes.starts_with(b"/") {
        std::path::PathBuf::from(path)
    } else {
        home.join(path)
    };
    let mut normalized = std::path::PathBuf::from("/");
    for component in raw.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(component) => normalized.push(component),
            std::path::Component::ParentDir => {
                bail!("restricted destination must not contain .. components")
            }
            std::path::Component::Prefix(_) => bail!("unsupported destination prefix"),
        }
    }
    Ok(normalized)
}

pub(crate) fn root_existence_for(existence: Existence) -> RootExistence {
    match existence {
        Existence::Any => RootExistence::Any,
        Existence::New => RootExistence::New,
        Existence::Existing => RootExistence::Existing,
    }
}

pub(crate) fn validate_restricted_args(args: &Args) -> Result<()> {
    if let Some(input) = &args.mapping_contents {
        input.validate_restricted_bounds()?;
    }
    if args.follows_native_destination_paths()
        && args.placement == Placement::Into
        && args.widen_dirs == crate::cli::WidenDirs::All
    {
        bail!("--widen-dirs all cannot be combined with --follow-dst on a restricted destination");
    }
    // Range-check every ceiling here, before automatic enrollment can touch
    // the server, rather than leaving it to the receiver.
    if args
        .receiver_max_entries
        .is_some_and(|entries| entries == 0 || entries > delegation::MAX_ENTRIES)
    {
        bail!(
            "--receiver-max-entries must be between 1 and {}",
            delegation::MAX_ENTRIES
        );
    }
    if args
        .receiver_max_bytes
        .is_some_and(|bytes| bytes == 0 || bytes > delegation::MAX_COPY_BYTES)
    {
        bail!("--receiver-max-bytes must be at least 1 byte");
    }
    if args.connections_opt.is_some() && args.connections > usize::from(delegation::MAX_CONNECTIONS)
    {
        bail!(
            "restricted transfers support at most {} connections",
            usize::from(delegation::MAX_CONNECTIONS)
        );
    }
    crate::conn::parse_ports(&args.tcp_ports)?;
    if let Some(maximum) = args.max_size.as_deref() {
        crate::cli::parse_size(maximum)?;
    }
    Ok(())
}

/// Whether `args` asks to delete destination extras. `--max-delete 0` means
/// nothing may be deleted, which the rules state directly as a forbidding
/// policy rather than a zero budget.
pub(crate) fn requests_pruning(args: &Args) -> bool {
    args.delete && args.max_delete != Some(0)
}

pub(crate) const DEFAULT_MAX_ENTRIES: u64 = 100_000_000;
pub(crate) const DEFAULT_MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024 * 1024;

/// What a copy of `sources` to `destination` may do there, as `args`
/// states it.
pub(crate) fn copy_operation(
    args: &Args,
    sources: &[Location],
    destination: &[u8],
) -> Result<CopyOperation> {
    validate_restricted_args(args)?;
    let read_only = args.dry_run;
    let deletion = if !read_only && requests_pruning(args) {
        DeletionPolicy::DeleteDestinationOnly
    } else {
        DeletionPolicy::Forbid
    };
    let max_entries = args.receiver_max_entries.unwrap_or(DEFAULT_MAX_ENTRIES);
    let max_total_bytes = args.receiver_max_bytes.unwrap_or(DEFAULT_MAX_BYTES);
    let max_file_bytes = args
        .max_size
        .as_deref()
        .map(crate::cli::parse_size)
        .transpose()?
        .unwrap_or(DEFAULT_MAX_BYTES)
        .min(max_total_bytes);
    // Without --max-delete, pruning may remove as many entries as the copy
    // may touch, as an ordinary copy's pruning is unlimited.
    let max_deletions = match deletion {
        DeletionPolicy::Forbid => 0,
        DeletionPolicy::DeleteDestinationOnly => {
            args.max_delete.unwrap_or(max_entries).min(max_entries)
        }
    };
    let copies_contents = sources.iter().any(Location::copies_contents);
    let placement = match args.placement {
        Placement::As => DestinationPlacement::ExactPath,
        Placement::Into | Placement::Rsync if copies_contents => {
            DestinationPlacement::DirectoryContents
        }
        Placement::Into | Placement::Rsync => DestinationPlacement::DirectoryAsChild,
    };
    let destination_bytes = destination.to_vec();
    let mut mutation_scopes = match placement {
        DestinationPlacement::ExactPath | DestinationPlacement::DirectoryContents => {
            vec![MutationScope {
                path: destination_bytes.clone(),
                descendants: args.recursive,
            }]
        }
        DestinationPlacement::DirectoryAsChild => {
            let mut scopes = vec![MutationScope {
                path: destination_bytes.clone(),
                descendants: false,
            }];
            for source in sources {
                let basename = source.basename();
                if basename.is_empty() {
                    bail!("named source has no destination basename");
                }
                scopes.push(MutationScope {
                    path: crate::fsops::join(&destination_bytes, &basename),
                    descendants: args.recursive,
                });
            }
            scopes
        }
    };
    mutation_scopes.sort_by(|left, right| left.path.cmp(&right.path));
    mutation_scopes.dedup_by(|left, right| left.path == right.path);
    if mutation_scopes.len() > delegation::MAX_MUTATION_SCOPES {
        bail!(
            "this copy names {} sources, more than the {} its approval can list; {}",
            sources.len(),
            delegation::MAX_MUTATION_SCOPES - 1,
            crate::fsops::FEWER_SOURCES
        );
    }
    // Per-object policy only. The placement root's own precondition
    // (`--into-existing` and friends) is the separate root-existence rule;
    // folding it in here would forbid creating files inside an existing
    // directory. Timestamp selection is a coordinator policy based on source
    // metadata; the receiver enforces only the independently observable
    // write authority.
    let existing = if args.only_new_native_entries() {
        ExistingDestinationPolicy::Skip
    } else if args.existing {
        ExistingDestinationPolicy::MustExist
    } else if args.ignore_existing {
        ExistingDestinationPolicy::KeepFiles
    } else {
        ExistingDestinationPolicy::Replace
    };
    let (tcp_port_lo, tcp_port_hi) = crate::conn::parse_ports(&args.tcp_ports)?;
    Ok(CopyOperation {
        destination: destination_bytes,
        mutation_scopes,
        policy: CopyPolicy {
            placement,
            existing,
            deletion,
            publication: if args.in_place_update {
                PublicationPolicy::InPlaceUpdate
            } else if args.inplace {
                PublicationPolicy::InPlaceNew
            } else {
                PublicationPolicy::AtomicStaged
            },
        },
        options: CopyOptions {
            recursive: args.recursive,
            preserve_symlinks: args.links,
            preserve_permissions: args.perms,
            receiver_managed_modes: !args.perms,
            preserve_times: args.times,
            preserve_owner: args.owner,
            preserve_group: args.group,
            preserve_devices: args.devices,
            dry_run: args.dry_run,
            compressed_transport: args.compress,
            tcp_port_lo,
            tcp_port_hi,
            hardlinks: args.hardlinks,
            acls: args.acls,
            xattrs: args.xattrs,
            atimes: args.atimes > 0,
            crtimes: args.crtimes,
            sparse: args.sparse,
            open_noatime: args.open_noatime || args.atimes > 1,
            widen_dirs: args.widen_dirs.into(),
            follow_dst: args.follows_native_destination_paths(),
        },
        limits: CopyLimits {
            max_entries,
            max_total_bytes,
            max_file_bytes,
            hash_block_bytes: args.block_size,
            // A ceiling the copy chose (`--resource-limits workers`), not
            // the count a benchmark fixes (`--performance-tuning workers`).
            max_connections: u16::try_from(
                args.resource_limits
                    .as_ref()
                    .and_then(|limits| limits.workers)
                    .unwrap_or(usize::from(delegation::MAX_CONNECTIONS))
                    .min(usize::from(delegation::MAX_CONNECTIONS)),
            )
            .context("connection maximum exceeds the supported range")?,
            max_deletions,
        },
    })
}

pub(crate) fn filter_destination_roots(
    args: &Args,
    sources: &[Location],
    destination: &[u8],
) -> Result<Vec<Vec<u8>>> {
    let mut roots = Vec::with_capacity(sources.len());
    for source in sources {
        if args.placement == Placement::As || source.copies_contents() {
            roots.push(destination.to_vec());
        } else {
            let basename = source.basename();
            if basename.is_empty() {
                bail!("named source has no destination basename for filters");
            }
            roots.push(crate::fsops::join(destination, &basename));
        }
    }
    roots.sort();
    roots.dedup();
    Ok(roots)
}

pub(crate) fn mapping_authorization(args: &Args) -> Result<Option<crate::mapping::Authorization>> {
    args.mapping_contents
        .as_ref()
        .map(|input| input.authorization())
        .transpose()
}

#[cfg(test)]
mod tests;
