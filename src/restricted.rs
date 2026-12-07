//! Enrollments and the receivers that enforce restricted copies.

use crate::delegation::{
    self, CopyOperation, DeletionPolicy, DestinationPlacement, DestinationRules, DirectoryWidening,
    ExistingDestinationPolicy, MutationScope, RequestId, RootExistence,
};
use crate::directive::{CLOCK_SKEW_SECONDS, FINISH_WINDOW_SECONDS};
use crate::enrollment::{
    self, AuthorizedKeyEntry, AuthorizedKeysChange, EnrollmentId, EnrollmentPublicKey,
    EnrollmentRoute, SshEndpoint,
};
use crate::proto::{self, Op, Request};
use crate::rooted::{RelativePath, Root, RootMetadata};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use ssh_key::private::Ed25519Keypair;
use ssh_key::{LineEnding, PrivateKey};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

mod active;
mod authority;
mod checker;
mod enroll;
mod install;
mod issue;
mod keys;
mod privilege;
mod receiver;
pub(crate) mod source;
mod ssh;
mod statefs;

pub(crate) use keys::parse_entry_key;

pub(crate) use authority::*;
pub(crate) use checker::Checker;
use enroll::*;
pub(crate) use install::*;
pub(crate) use issue::*;
use keys::*;
pub(crate) use privilege::{refuse_privileged_approved_receiver, refuse_privileged_receiver};
pub(crate) use receiver::*;
pub(crate) use ssh::start as start_ssh_workers;
use statefs::*;

/// The effective account's login name, for messages; `None` if unknown.
pub(crate) fn current_account_name() -> Option<String> {
    current_account().ok().map(|(name, _)| name)
}

// Generation 7: one enrollment per account, whose directives the user's own login
// key signs. Released enrollments (generations 3 to 6, from v0.4.0 to v0.7.1)
// keep their state in other directories; this build never reads them.
const CONFIG_VERSION: u16 = 7;
/// The version of an enrollment's records when it has a signing threshold,
/// and only then. Builds before thresholds refuse to read or rewrite such
/// records, rather than drop the threshold and accept one key's signature.
/// An enrollment without one keeps [`CONFIG_VERSION`] and its records stay
/// exactly as those builds wrote them.
const THRESHOLD_CONFIG_VERSION: u16 = 8;

/// The version of the records of an enrollment with `threshold`.
fn config_version(threshold: Option<&delegation::Threshold>) -> u16 {
    if threshold.is_some() {
        THRESHOLD_CONFIG_VERSION
    } else {
        CONFIG_VERSION
    }
}

/// Where an enrolled server keeps each enrollment's protected state, below
/// the account's home directory.
const SERVER_STATE: [&str; 4] = [".local", "share", "syq", "enrollments"];
/// Where the enrolling machine keeps its enrollments, below its home.
const LOCAL_STATE: [&str; 4] = [".local", "state", "syq", "enrollments"];

const MAX_STATE_FILE: usize = 256 * 1024;
const MAX_AUTHORIZED_KEYS: usize = 16 * 1024 * 1024;

/// An enrollment's protected state on the server, in
/// `~/.local/share/syq/enrollments/<id>/config.json`. It records no device
/// or inode: each copy resolves its destination when it starts.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ReceiverEnrollment {
    version: u16,
    pub(crate) id: EnrollmentId,
    pub(crate) target_login: String,
    /// Raised each time syq's `authorized_keys` line changes. The line starts
    /// the receiver with the generation it was written for, and a receiver
    /// started for another generation refuses new copies.
    pub(crate) generation: u64,
    /// The build of the receiver the line runs.
    pub(crate) release: String,
    pub(crate) receiver_path: String,
    pub(crate) entry_public_key: String,
    /// The login key that signs this enrollment's directives.
    pub(crate) signer: delegation::TrustedSigner,
    /// Further keys that sign with it, and how many must; only in records
    /// of [`THRESHOLD_CONFIG_VERSION`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) threshold: Option<delegation::Threshold>,
    /// When this server last recreated the record of the directives that
    /// ran, in seconds since the Unix epoch by its own clock. A directive
    /// issued before then, or in that second, may have run against the
    /// record it replaced, so receivers refuse it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) record_since: Option<i64>,
    /// Fields this build does not know, which a newer syq wrote. A refresh
    /// keeps them, so switching builds does not drop what the newer one
    /// recorded.
    ///
    /// An older build keeps them unchanged through whatever it changes: a
    /// new generation, login key or build, or a recreated record of used
    /// directives. So a field added here must stay correct, or make its
    /// build refuse, after such a rewrite, and goes at the top level: one
    /// inside `signer` is dropped. A field that grants access needs a new
    /// `CONFIG_VERSION` instead, which older builds refuse to rewrite, as
    /// `threshold` has.
    #[serde(flatten)]
    pub(crate) unknown: serde_json::Map<String, serde_json::Value>,
}

impl ReceiverEnrollment {
    /// Which keys must sign this enrollment's directives.
    pub(crate) fn signer_policy(&self) -> Result<delegation::SignerPolicy> {
        delegation::SignerPolicy::new(&self.signer, self.threshold.as_ref())
    }
}

/// The enrolling machine's request to set up or refresh an enrollment, sent
/// over the user's own login to a staged copy of its syq.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct InstallRequest {
    version: u16,
    id: EnrollmentId,
    target_login: String,
    entry_public_key: String,
    signer: delegation::TrustedSigner,
    /// The keys that sign with `signer`, and how many must.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    threshold: Option<delegation::Threshold>,
    /// The enrollment exists already: its server state must still be there.
    refresh: bool,
    /// An enrollment whose server state was lost, which this one replaces.
    /// Its line goes when its state is still missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaces: Option<ReplacedEnrollment>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReplacedEnrollment {
    id: EnrollmentId,
    entry_public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "kebab-case")]
enum InstallResponse {
    Installed {
        version: u16,
        id: EnrollmentId,
        target_login: String,
        remote_home: String,
        generation: u64,
        release: String,
        receiver_path: String,
        /// The server's own key for the header of its results.
        results_public_key: String,
        /// Whether the line or state changed.
        changed: bool,
    },
    /// A refresh found no server state: nothing changed, and the enrolling
    /// machine enrolls under a new ID instead of re-creating the old one.
    StateMissing { version: u16, id: EnrollmentId },
    /// The server refused the enrollment, for `reason`, before this request
    /// wrote anything of it. State or an `authorized_keys` line that an
    /// earlier request wrote may remain.
    Refused {
        version: u16,
        id: EnrollmentId,
        reason: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RevokeRequest {
    version: u16,
    id: EnrollmentId,
    target_login: String,
    entry_public_key: String,
}

/// An enrollment on the enrolling machine, in
/// `~/.local/state/syq/enrollments/<id>/enrollment.json`, beside its entry key.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct LocalEnrollment {
    version: u16,
    id: EnrollmentId,
    host: String,
    #[serde(default)]
    port: Option<u16>,
    target_login: String,
    remote_home: String,
    generation: u64,
    release: String,
    receiver_path: String,
    results_public_key: String,
    signer: delegation::TrustedSigner,
    /// The keys that sign with `signer`, and how many must; only in records
    /// of [`THRESHOLD_CONFIG_VERSION`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    threshold: Option<delegation::Threshold>,
    /// The login key's unencrypted key file, for signing without an agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_file: Option<PathBuf>,
    /// Where the server keeps its receiving state, for refusing a
    /// destination there before anything changes on the server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    receiving_state: Vec<PathBuf>,
    /// Fields this build does not know, which a newer syq wrote. Rewriting
    /// the record keeps them (`complete_local_enrollment`), on the terms
    /// [`ReceiverEnrollment::unknown`] gives. Builds that cannot use a
    /// record read `host`, `port` and `target_login` from it to know which
    /// account it is for, so those keep their names in every version.
    #[serde(flatten)]
    unknown: serde_json::Map<String, serde_json::Value>,
}

impl LocalEnrollment {
    /// Which keys must sign this enrollment's directives.
    fn signer_policy(&self) -> Result<delegation::SignerPolicy> {
        delegation::SignerPolicy::new(&self.signer, self.threshold.as_ref())
    }
}

/// An enrollment whose installation has started but not yet been confirmed,
/// in `pending.json` beside its entry key. A later enrollment retries it.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingEnrollment {
    version: u16,
    id: EnrollmentId,
    host: String,
    #[serde(default)]
    port: Option<u16>,
    target_login: String,
    /// The signing threshold its installation sends, so that a retry sends
    /// it too; only in records of [`THRESHOLD_CONFIG_VERSION`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    threshold: Option<delegation::Threshold>,
}

pub(crate) struct PreparedTransfer {
    /// The entry key, which the coordinating server uses for every SSH
    /// connection to the receiver.
    pub(crate) entry_key: PrivateKey,
    /// The destination as the directive's rules name it; empty for a
    /// source.
    pub(crate) destination: Vec<u8>,
    /// The signed directive, base64url-encoded.
    pub(crate) directive: String,
    pub(crate) enrollment_id: EnrollmentId,
    /// The enrollment's generation the directive is for.
    pub(crate) generation: u64,
    /// The directive's nonce; the results must name it.
    pub(crate) request_id: RequestId,
    /// Verifier for the header of hostB's results.
    pub(crate) results_public_key: String,
    /// This copy's recipient key for hostB's results, named in the
    /// directive, when this machine made it.
    pub(crate) recipient_secret: Option<crate::destination_results::RecipientSecret>,
    pub(crate) digest: [u8; 32],
}

#[cfg(test)]
pub(crate) mod tests;
