//! Signed standalone release updates and remote-helper artifact verification.
//!
//! Package-manager and source installs deliberately have no install receipt,
//! so this module will never replace them; an executable that a Python
//! package installed is refused even when a receipt names its path. Homebrew
//! installs still receive update reminders that point at `brew upgrade`.
//! Official release builds embed
//! the Ed25519 public key supplied by the release workflow at compile time.

use crate::lock_file::LockFile;
use crate::remote_helper::Target;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use flate2::read::GzDecoder;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, IsTerminal, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const REPOSITORY: &str = "https://github.com/greaber/syq";
/// Maintainer-run download host. It records each request and redirects to
/// the GitHub release asset; the signed manifest verified below is what makes
/// the bytes trustworthy, not the host.
const RELEASE_DOWNLOADS: &str = "https://dl.syq.christmas";
const LATEST_DOWNLOADS: &str = "https://dl.syq.christmas/latest";
const MANIFEST_NAME: &str = "syq-release-manifest.json";
/// The signed list of a release's zstd archives. It is a separate file
/// because releases before it parse their manifest strictly, so a field added
/// to `MANIFEST_NAME` would make them refuse every later release. Older
/// releases have no such file and only gzip archives.
pub(crate) const ZSTD_MANIFEST_NAME: &str = "syq-release-zstd.json";
const RECEIPT_SCHEMA: u32 = 1;
const MANIFEST_SCHEMA: u32 = 1;
const ZSTD_MANIFEST_SCHEMA: u32 = 1;
const MANIFEST_SIGNATURE_SCHEME: &str = "ed25519-jcs-v1";
const MAX_SAFE_JSON_INTEGER: u64 = (1 << 53) - 1;
/// Ceiling for a release manifest download. Signed manifests are a few
/// kilobytes; this bounds what an unverified response can write before its
/// signature is checked.
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// How long an interactive download may wait for the response, or for more
/// of its body, before it fails and is tried again.
const DOWNLOAD_STALL: Duration = Duration::from_secs(30);
const RELEASE_PUBLIC_KEY: Option<&str> = option_env!("SYQ_RELEASE_PUBLIC_KEY");

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InstallReceipt {
    schema: u32,
    provider: String,
    version: String,
    target: String,
    binary: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReleaseManifest {
    schema: u32,
    repository: String,
    version: String,
    tag: String,
    artifacts: BTreeMap<String, ReleaseArtifact>,
    installer: ReleaseFile,
    homebrew_formula: ReleaseFile,
    signature_scheme: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReleaseArtifact {
    binary: ReleaseFile,
    archive: ReleaseFile,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReleaseFile {
    name: String,
    sha256: String,
    size: u64,
}

/// `ZSTD_MANIFEST_NAME`. Strict parsing keeps it and `ReleaseManifest` apart
/// although the same key signs both: each requires fields the other lacks
/// and refuses fields it does not know.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ZstdManifest {
    schema: u32,
    repository: String,
    version: String,
    tag: String,
    archives: BTreeMap<String, ReleaseFile>,
    signature_scheme: String,
}

struct VerifiedRelease {
    manifest: ReleaseManifest,
    version: Version,
    /// The key that verified `manifest`, which must also sign the release's
    /// zstd archives.
    public_key: String,
}

/// Target-specific release metadata whose manifest signature has been checked
/// by the running client. It can authorize either a remote download or a
/// locally downloaded helper uploaded over SSH.
pub(crate) struct TrustedCurrentHelper {
    tag: String,
    target: Target,
    binary: ReleaseFile,
    archive: ReleaseFile,
    /// The zstd archive, once its signed listing has been read; until then
    /// a download looks it up (`download_helper`).
    zstd_archive: Option<ReleaseFile>,
    /// Download the gzip archive even if the release lists a zstd one.
    gzip_only: bool,
    public_key: String,
}

impl TrustedCurrentHelper {
    /// The archive a remote download fetched: zstd when the remote relayed
    /// the signed zstd listing with the manifest, and gzip otherwise.
    pub fn remote_archive_sha256(&self) -> &str {
        &self.zstd_archive.as_ref().unwrap_or(&self.archive).sha256
    }

    /// The SHA-256 of the helper itself, as the signed manifest states it.
    pub fn binary_sha256(&self) -> &str {
        &self.binary.sha256
    }

    /// The size of the helper itself, as the signed manifest states it.
    pub fn binary_size(&self) -> u64 {
        self.binary.size
    }

    /// Download the gzip archive from now on, as when a remote found that
    /// the zstd archive has another digest, does not unpack, or unpacks to
    /// another helper.
    pub fn use_gzip(&mut self) {
        self.gzip_only = true;
    }
}

#[derive(Clone, Copy)]
enum FetchMode {
    Interactive,
    BackgroundCheck,
}

/// Install the latest release when this executable came from the standalone
/// installer. A package-manager binary cannot accidentally overwrite itself.
pub fn self_update() -> Result<()> {
    // Before the receipt: one left by an earlier standalone install may still
    // name this path after a Python package manager wrote its own file there.
    if is_python_package_executable(&canonical_current_exe()?) {
        bail!(
            "this syq was installed as a Python package, so self-update will not replace it; {PYTHON_UPGRADE}"
        );
    }
    let (receipt_path, mut receipt) = managed_receipt().context(
        "self-update is only available for installs made by the standalone installer; Homebrew installs should use `brew upgrade syq`, and source builds should be rebuilt or replaced with a standalone install",
    )?;
    // An install from before 0.6.0 gets its receipt beside the executable
    // now, read from the old one, which stays (`managed_receipt`). Until
    // that works, the old one keeps serving.
    if matches!(fs::symlink_metadata(&receipt_path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        if let Err(error) = write_receipt(&receipt_path, &receipt) {
            crate::output::diagnostic!(
                "syq: could not copy the install receipt beside syq: {error:#}"
            );
        }
    }
    let client = ReleaseClient::interactive();
    let release = fetch_latest(&client)?;
    match release.version.cmp(&current_version()?) {
        std::cmp::Ordering::Less => bail!(
            "refusing to downgrade from {} to {}",
            env!("CARGO_PKG_VERSION"),
            release.version
        ),
        std::cmp::Ordering::Equal => {
            crate::output::command_println!(
                "syq {} is already the newest release",
                release.version
            );
            // The image running now, never the receipt's spelling of it.
            switch_receiving(&std::env::current_exe().context("locate the syq executable")?);
            return Ok(());
        }
        std::cmp::Ordering::Greater => {}
    }
    match install_release(&client, &release, &receipt_path, &mut receipt)? {
        Installed::Now(installed) => {
            crate::output::command_println!("updated syq to {}", release.version);
            // The file installation wrote, never the receipt's spelling of
            // it, which may name another file by now.
            switch_receiving(&installed);
        }
        Installed::Already(version) => crate::output::command_println!(
            "another update installed syq {version} meanwhile; leaving it in place"
        ),
    }
    Ok(())
}

/// What `install_release` did.
enum Installed {
    /// It installed the release at this path.
    Now(PathBuf),
    /// Another update installed this version, as new as the release or
    /// newer, while this one downloaded, so it left that in place.
    Already(Version),
}

/// Have the syq installed at `binary` replace the idle receiving services an
/// older syq left running, which cannot follow an update by themselves, so
/// that updating needs no other command. It says nothing when every service
/// is current; a failure is its own to report, and leaves the update done.
fn switch_receiving(binary: &Path) {
    let _ = std::process::Command::new(binary)
        .args(["persist", "receive", "switch-outdated"])
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .stdin(std::process::Stdio::null())
        .status();
}

/// Called by the generated installer after the verified binary has reached its
/// final path. Keeping receipt creation inside syq avoids shell JSON escaping.
pub fn register_standalone_install() -> Result<()> {
    register_standalone_install_at(canonical_current_exe()?)
}

pub(crate) fn register_standalone_install_at(binary: PathBuf) -> Result<()> {
    if !crate::identity::is_release_build() {
        bail!("source builds must be rebuilt or replaced with a standalone install");
    }
    embedded_public_key()?;
    let target = local_target()?;
    let path = receipt_path_for(&binary)?;
    let receipt = InstallReceipt {
        schema: RECEIPT_SCHEMA,
        provider: "standalone".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        target: target.key.into(),
        binary,
    };
    write_receipt(&path, &receipt)
}

/// This host's release target.
fn local_target() -> Result<Target> {
    Target::local().ok_or_else(|| {
        anyhow!(
            "standalone releases do not support {} {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )
    })
}

/// An installation receipt records that this command was already installed. If its
/// executable was removed, remote bootstrap preserves that choice. A receipt
/// for a different executable (or malformed metadata) is not such a record.
pub(crate) fn was_standalone_install(binary: &Path) -> Result<bool> {
    let (parent, name) = install_path_parts(binary)?;
    let path = receipt_read_path(receipt_path(parent, name))?;
    match fs::metadata(&path) {
        Ok(metadata) if !metadata.is_file() => return Ok(false),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("inspect previous standalone install receipt"),
    }
    let bytes = match receipt_bytes(&path) {
        Ok(bytes) => bytes,
        Err(_) if is_legacy_receipt(&path) => return Ok(false),
        Err(error) => return Err(error).context("read previous standalone install receipt"),
    };
    let Ok(receipt) = parse_receipt(&bytes) else {
        return Ok(false);
    };
    // Resolve the parent separately: the executable itself may have been deleted.
    let expected = canonical_or_original(parent).join(name);
    Ok(canonical_or_original(&receipt.binary) == expected)
}

/// Check at most once per day after a successful interactive command and print
/// an update notice when needed. Errors never change the command's exit status.
pub fn after_success(quiet: bool) {
    if !should_check_for_updates(
        quiet,
        std::io::stderr().is_terminal(),
        update_checks_disabled(),
    ) {
        return;
    }
    let Ok(stamp) = check_stamp_path() else {
        return;
    };
    if !check_is_due(&stamp) {
        return;
    }
    let Some(install) = reminded_install() else {
        return;
    };
    // Mark before networking so an outage does not delay every invocation.
    if touch_check_stamp(&stamp).is_err() {
        return;
    }
    let release = match fetch_latest(&ReleaseClient::new(FetchMode::BackgroundCheck)) {
        Ok(release) => release,
        Err(_) => return,
    };
    let Ok(current) = current_version() else {
        return;
    };
    if release.version <= current {
        return;
    }
    crate::output::diagnostic!(
        "syq: update {} is available; run `{}`",
        release.version,
        install.upgrade_command()
    );
}

/// How to upgrade a syq that a Python package installed. pip, uv, and pipx
/// leave the same files next to the executable, so the hint names all three.
const PYTHON_UPGRADE: &str = "upgrade the syq Python package with the tool that installed it, such as `pip install --upgrade syq`, `uv tool upgrade syq`, or `pipx upgrade syq`";

/// Installations that receive update reminders, each with its own upgrade
/// command. Source builds have neither a receipt nor a Homebrew path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemindedInstall {
    Standalone,
    Homebrew,
}

impl RemindedInstall {
    fn upgrade_command(self) -> &'static str {
        match self {
            RemindedInstall::Standalone => "syq --self-update",
            RemindedInstall::Homebrew => "brew upgrade syq",
        }
    }
}

fn reminded_install() -> Option<RemindedInstall> {
    if managed_receipt().is_ok() {
        return Some(RemindedInstall::Standalone);
    }
    let executable = canonical_current_exe().ok()?;
    is_homebrew_keg_path(&executable).then_some(RemindedInstall::Homebrew)
}

/// Whether a Python package manager installed this resolved executable. A
/// wheel puts it at `<prefix>/bin/syq` and lists it as `../../../bin/syq` in
/// the package's record of installed files,
/// `<prefix>/lib/python*/site-packages/syq-<version>.dist-info/RECORD`,
/// whether the prefix is a virtual environment (as pipx, `uv tool`, and `uvx`
/// make), the `pip install --user` directory, or the interpreter's own. Some
/// systems name the directories `lib64` or `dist-packages`. Versions of the
/// package that shipped no executable do not list one, so a syq beside them
/// is not theirs.
fn is_python_package_executable(executable: &Path) -> bool {
    if !executable.ends_with("bin/syq") {
        return false;
    }
    let Some(prefix) = executable.parent().and_then(Path::parent) else {
        return false;
    };
    ["lib", "lib64"].iter().any(|lib| {
        entries_named(&prefix.join(lib), |name| name.starts_with("python")).any(|python| {
            ["site-packages", "dist-packages"].iter().any(|packages| {
                entries_named(&python.join(packages), |name| {
                    name.starts_with("syq-") && name.ends_with(".dist-info")
                })
                .any(|metadata| {
                    fs::read_to_string(metadata.join("RECORD")).is_ok_and(|record| {
                        record
                            .lines()
                            .any(|line| line.starts_with("../../../bin/syq,"))
                    })
                })
            })
        })
    })
}

/// The entries of `directory` whose names `matches` accepts; none when it
/// cannot be read.
fn entries_named(
    directory: &Path,
    matches: impl Fn(&str) -> bool,
) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter(move |entry| entry.file_name().to_str().is_some_and(&matches))
        .map(|entry| entry.path())
}

/// Homebrew installs the formula's binary as `<prefix>/Cellar/syq/<version>/bin/syq`
/// and links it from `<prefix>/bin`, so the resolved executable path identifies
/// a Homebrew install without any receipt.
fn is_homebrew_keg_path(executable: &Path) -> bool {
    let components: Vec<&std::ffi::OsStr> = executable
        .components()
        .map(|component| component.as_os_str())
        .collect();
    matches!(
        components.as_slice(),
        [.., cellar, formula, _version, bin, name]
            if *cellar == "Cellar" && *formula == "syq" && *bin == "bin" && *name == "syq"
    )
}

fn should_check_for_updates(quiet: bool, stderr_is_terminal: bool, disabled: bool) -> bool {
    !quiet && stderr_is_terminal && !disabled
}

/// `SYQ_NO_UPDATE_CHECK` is syq's own switch; `DO_NOT_TRACK` is the shared
/// console convention, honored because the check reaches a maintainer-run host.
fn update_checks_disabled() -> bool {
    std::env::var_os("SYQ_NO_UPDATE_CHECK").is_some()
        || std::env::var_os("DO_NOT_TRACK").is_some_and(|value| !value.is_empty() && value != "0")
}

/// Return the artifact metadata for this exact release after verifying its
/// signed manifest. Remote bootstrap never trusts metadata downloaded by the
/// remote host itself.
pub(crate) fn trusted_current_helper(
    client: &ReleaseClient,
    target: Target,
) -> Result<TrustedCurrentHelper> {
    crate::identity::require_release_helpers()?;
    let tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    let release = fetch_verified(client, &format!("{}/{tag}", release_downloads()))?;
    current_helper_from_release(target, release)
}

/// Verify a manifest relayed by the remote host, and the zstd listing when
/// the remote downloaded the zstd archive, and return the target metadata.
/// Only the signed contents are trusted; SSH transport does not authorize
/// release metadata by itself.
pub(crate) fn trusted_current_helper_from_manifest(
    target: Target,
    manifest_bytes: &[u8],
    zstd_manifest_bytes: Option<&[u8]>,
) -> Result<TrustedCurrentHelper> {
    crate::identity::require_release_helpers()?;
    let key = embedded_public_key()?;
    let manifest = verified_manifest(manifest_bytes, key.as_ref())?;
    let version = validate_manifest(&manifest)?;
    let mut helper = current_helper_from_release(
        target,
        VerifiedRelease {
            manifest,
            version,
            public_key: key.into_owned(),
        },
    )?;
    if let Some(bytes) = zstd_manifest_bytes {
        helper.zstd_archive = Some(
            zstd_archive_from(&helper, bytes).context("verify the remote zstd release manifest")?,
        );
    }
    Ok(helper)
}

fn current_helper_from_release(
    target: Target,
    release: VerifiedRelease,
) -> Result<TrustedCurrentHelper> {
    if release.version != current_version()? {
        bail!("signed release manifest does not describe this syq build");
    }
    helper_from_release(target, &release)
}

fn helper_from_release(target: Target, release: &VerifiedRelease) -> Result<TrustedCurrentHelper> {
    let artifact = release
        .manifest
        .artifacts
        .get(target.key)
        .ok_or_else(|| anyhow!("release has no artifact for {}", target.key))?;
    if artifact.binary.name != target.asset {
        bail!("release artifact name does not match target {}", target.key);
    }
    Ok(TrustedCurrentHelper {
        tag: release.manifest.tag.clone(),
        target,
        binary: artifact.binary.clone(),
        archive: artifact.archive.clone(),
        zstd_archive: None,
        gzip_only: false,
        public_key: release.public_key.clone(),
    })
}

/// The helper's zstd archive, from its release's signed zstd listing. A
/// release without one, from before zstd archives, has only gzip; a listing
/// that cannot be fetched or verified leaves gzip, which the main manifest
/// signs, as the download. Neither fails the download.
fn zstd_archive(client: &ReleaseClient, helper: &TrustedCurrentHelper) -> Option<ReleaseFile> {
    let url = format!(
        "{}/{}/{ZSTD_MANIFEST_NAME}",
        release_downloads(),
        helper.tag
    );
    let found = client
        .fetch_optional(&url, MAX_MANIFEST_BYTES)
        .and_then(|bytes| {
            bytes
                .map(|bytes| zstd_archive_from(helper, &bytes))
                .transpose()
        });
    match found {
        Ok(archive) => archive,
        Err(error) => {
            crate::output::diagnostic!(
                "syq: warning: cannot use the zstd release archive ({error:#}); downloading the gzip archive instead"
            );
            None
        }
    }
}

/// Verify a zstd listing with the key that verified the helper's release and
/// return the helper's archive from it.
fn zstd_archive_from(helper: &TrustedCurrentHelper, bytes: &[u8]) -> Result<ReleaseFile> {
    let manifest: ZstdManifest =
        verified_document(bytes, &helper.public_key, "zstd release manifest")?;
    validate_zstd_manifest(&manifest, &helper.tag)?;
    let archive = manifest.archives.get(helper.target.key).ok_or_else(|| {
        anyhow!(
            "zstd release manifest has no archive for {}",
            helper.target.key
        )
    })?;
    if archive.name != format!("{}.zst", helper.binary.name) {
        bail!(
            "zstd archive name does not match binary name for {}",
            helper.target.key
        );
    }
    Ok(archive.clone())
}

fn validate_zstd_manifest(manifest: &ZstdManifest, tag: &str) -> Result<()> {
    if manifest.schema != ZSTD_MANIFEST_SCHEMA {
        bail!(
            "unsupported zstd release manifest schema {}",
            manifest.schema
        );
    }
    if manifest.repository != REPOSITORY {
        bail!("zstd release manifest names an unexpected repository");
    }
    if manifest.signature_scheme != MANIFEST_SIGNATURE_SCHEME {
        bail!(
            "unsupported zstd release manifest signature scheme {}",
            manifest.signature_scheme
        );
    }
    if manifest.tag != tag || manifest.tag != format!("v{}", manifest.version) {
        bail!("zstd release manifest describes another release");
    }
    for (target, archive) in &manifest.archives {
        validate_release_file(target, archive)?;
    }
    Ok(())
}

/// Return a verified, uncompressed helper. The archive and binary hashes both
/// come from the signed manifest, so this is safe for a different target from
/// the client and never uploads the running executable. Keeping the download
/// in the binary store only saves later downloads: when the store cannot be
/// read or written, the helper is downloaded and verified in memory instead.
pub(crate) fn verified_current_helper(
    client: &ReleaseClient,
    helper: &TrustedCurrentHelper,
) -> Result<Vec<u8>> {
    let store = binary_store().ok();
    let path = store
        .as_deref()
        .map(|store| stored_helper_path(store, helper));
    if let Some(binary) = path.as_deref().and_then(|path| stored_helper(path, helper)) {
        return Ok(binary);
    }
    let binary = download_helper(client, helper, REMOTE_HELPER)?;
    if let (Some(store), Some(path)) = (&store, &path) {
        if let Err(error) = store_helper(store, path, &binary, REMOTE_HELPER) {
            crate::output::diagnostic!(
                "syq: warning: cannot store the downloaded remote helper ({error:#}); continuing without storing it"
            );
        }
    }
    Ok(binary)
}

/// A stored helper to upload, read once within its signed size and verified in
/// memory, so the bytes sent are the bytes checked. One that fails the check
/// is discarded so it is downloaded again.
fn stored_helper(path: &Path, helper: &TrustedCurrentHelper) -> Option<Vec<u8>> {
    if !path.is_file() {
        return None;
    }
    match read_verified(path, &helper.binary, "stored remote helper") {
        Ok(binary) => Some(binary),
        Err(error) => {
            crate::output::diagnostic!(
                "syq: warning: stored remote helper failed integrity verification ({error}); discarding it"
            );
            let _ = fs::remove_file(path);
            None
        }
    }
}

/// Read a file once, within its signed size, and verify the bytes in memory.
fn read_verified(path: &Path, expected: &ReleaseFile, description: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(expected.size as usize + 1);
    File::open(path)
        .with_context(|| format!("open {description}"))?
        .take(expected.size + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {description}"))?;
    verify_bytes_as(&bytes, expected, description)?;
    Ok(bytes)
}

/// The stored release for `--use-version` when it cannot be started directly.
/// An existing executable is hashed against the signed manifest, since it may
/// have been stored without a manifest, for example as a remote helper, or by
/// someone else; one that is missing or does not match is downloaded,
/// verified, and stored.
fn stored_release_path(
    client: &ReleaseClient,
    store: &Path,
    helper: &TrustedCurrentHelper,
) -> Result<PathBuf> {
    let path = stored_helper_path(store, helper);
    if path.is_file() {
        match verify_file_as(&path, &helper.binary, "stored syq release") {
            Ok(()) => return Ok(path),
            Err(error) => {
                crate::output::diagnostic!(
                    "syq: warning: stored syq release failed integrity verification ({error}); discarding it"
                );
                let _ = fs::remove_file(&path);
            }
        }
    }
    let binary = download_helper(client, helper, SYQ_RELEASE)?;
    store_helper(store, &path, &binary, SYQ_RELEASE)?;
    Ok(path)
}

/// Whether the store holds all of a release's files.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StoredRelease {
    Complete,
    Incomplete,
}

/// Check a release's directories, from the store root down, and its
/// `files`.
/// Each one that exists must be a real directory or file, not a symbolic link,
/// owned by this user, that group and others cannot write, by its mode or a
/// macOS access control list; syq creates them that way. The store root alone
/// may be a symbolic link, for example to a larger disk, and then the
/// directory it leads to gets the same check.
/// Anything else is refused rather than verified and run, because whoever
/// could change it could also change it again between a check and the `exec`.
///
/// The directories above the store are trusted: anyone who can write them can
/// replace the store, just as anyone who can write `~/.local/bin` can replace
/// syq, so they should be writable only by the user.
pub(crate) fn stored_release(
    store: &Path,
    directory: &Path,
    files: &[&str],
) -> Result<StoredRelease> {
    use std::os::unix::fs::MetadataExt;
    let below = directory
        .strip_prefix(store)
        .context("a release directory is outside the binary store")?;
    let user = crate::rooted::own_uid();
    // Whether `path` exists, after refusing it if it is not private.
    let check = |path: &Path, is_directory: bool| -> Result<bool> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
        };
        let kind = if is_directory { "directory" } else { "file" };
        if metadata.file_type().is_symlink() {
            bail!(
                "{} is a symbolic link, but only the store root {} may be one; replace it with a {kind}, or remove it and syq will install the release again",
                path.display(),
                store.display()
            );
        }
        if metadata.uid() != user {
            // Deleting it would only let this account recreate it and lock
            // its owner out, as root running with another user's HOME would.
            let owner = crate::completion_details::account_name(metadata.uid(), false);
            bail!(
                "{} belongs to {owner}; run syq as {owner}, or with HOME set to your own home directory",
                path.display()
            );
        }
        let problem = if is_directory && !metadata.is_dir() {
            "is not a directory"
        } else if !is_directory && !metadata.is_file() {
            "is not a regular file"
        } else if metadata.mode() & 0o022 != 0 {
            "is writable by group or others"
        } else {
            use crate::inode_metadata::{AclAccess, AclGroups};
            match crate::inode_metadata::acl_lets_others_change(path, AclGroups::Untrusted)? {
                None => return Ok(true),
                Some(AclAccess::Own) => "has an access control list that lets others change it",
                Some(AclAccess::Inherited) => bail!(
                    "{path} has an access control list that lets others change it, which it inherited from a directory above it, so deleting it alone would not help: syq would store the release again with the same entry; find that directory with `ls -le` and remove its inheritable entry with `chmod -N`, then delete {path} and syq will install the release again",
                    path = path.display()
                ),
            }
        };
        bail!(
            "{} must be a {kind} that you own and nobody else can write, but it {problem}; fix its permissions, or delete it and syq will install the release again",
            path.display(),
        )
    };
    let mut path = match fs::symlink_metadata(store) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let target = match fs::canonicalize(store) {
                Ok(target) => target,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!(
                    "{} is a symbolic link to a missing directory; create that directory, or remove the link and syq will install the release again",
                    store.display()
                ),
                Err(error) => {
                    return Err(error).with_context(|| format!("resolve {}", store.display()))
                }
            };
            // The link, not HOME, chose this directory.
            let owner = fs::metadata(&target)
                .with_context(|| format!("inspect {}", target.display()))?
                .uid();
            if owner != user {
                let owner = crate::completion_details::account_name(owner, false);
                bail!(
                    "{} links to {}, which belongs to {owner}; link it to a directory you own, or remove the link and syq will install the release again",
                    store.display(),
                    target.display()
                );
            }
            target
        }
        _ => store.to_path_buf(),
    };
    if !check(&path, true)? {
        return Ok(StoredRelease::Incomplete);
    }
    for component in below.components() {
        path.push(component);
        if !check(&path, true)? {
            return Ok(StoredRelease::Incomplete);
        }
    }
    let mut complete = true;
    for name in files {
        complete &= check(&path.join(name), false)?;
    }
    Ok(if complete {
        StoredRelease::Complete
    } else {
        StoredRelease::Incomplete
    })
}

// What a stored executable is for, as named in messages about it.
const REMOTE_HELPER: &str = "remote helper";
const SYQ_RELEASE: &str = "syq release";

/// Download, verify, and decompress a helper in memory, from its zstd
/// archive when its release has one: that is smaller and unpacks faster than
/// gzip. The signed sizes bound both the download and the decompressed
/// result, and only an archive that matches its signed hash is decompressed.
fn download_helper(
    client: &ReleaseClient,
    helper: &TrustedCurrentHelper,
    what: &str,
) -> Result<Vec<u8>> {
    let zstd = if helper.gzip_only {
        None
    } else {
        helper
            .zstd_archive
            .clone()
            .or_else(|| zstd_archive(client, helper))
    };
    let expected = zstd.as_ref().unwrap_or(&helper.archive);
    let url = format!("{}/{}/{}", release_downloads(), helper.tag, expected.name);
    let archive = client.fetch(&url, expected.size)?;
    verify_bytes_as(&archive, expected, &format!("downloaded {what} archive"))?;
    // Reserved at the signed size, so the buffer is never copied as it grows.
    let mut binary = Vec::with_capacity(helper.binary.size as usize + 1);
    if zstd.is_some() {
        // In one pass into the buffer, which also serves as zstd's window,
        // instead of streaming through a window of its own. More than the
        // buffer holds fails.
        zstd::bulk::Decompressor::new()
            .and_then(|mut decompressor| decompressor.decompress_to_buffer(&archive, &mut binary))
            .with_context(|| format!("decompress the {what}"))?;
    } else {
        GzDecoder::new(archive.as_slice())
            .take(helper.binary.size + 1)
            .read_to_end(&mut binary)
            .with_context(|| format!("decompress the {what}"))?;
    }
    verify_bytes_as(&binary, &helper.binary, &format!("downloaded {what}"))?;
    Ok(binary)
}

/// Store an executable. This checks nothing itself: callers pass only bytes
/// that `download_helper` verified. It is written to a temporary file, synced,
/// and renamed into place, so the store never holds a partly written executable.
fn store_helper(store: &Path, path: &Path, binary: &[u8], what: &str) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("the {what} path has no parent directory"))?;
    create_store_directory(store, parent)?;
    let temporary = write_sealed(TempFile::new(parent, ".bin")?, binary, what)?;
    fs::rename(temporary.path(), path)
        .with_context(|| format!("store verified {what} at {}", path.display()))?;
    sync_parent(parent)
}

/// Write `binary` to `temporary`, sync it, and seal it as an executable that
/// can no longer be written through this process, ready to be renamed into
/// place.
fn write_sealed(temporary: TempFile, binary: &[u8], what: &str) -> Result<TempFile> {
    let mut output = temporary.writer()?;
    output
        .write_all(binary)
        .with_context(|| format!("write the {what}"))?;
    output
        .sync_all()
        .with_context(|| format!("sync the {what}"))?;
    drop(output);
    temporary.seal_executable()
}

/// Create a directory in the binary store. Directories above the store follow
/// the umask, like other programs' files there. The store's own directories
/// are owner-only, so a release stored in them passes the `privately_stored`
/// check even under a group-writable umask.
pub(crate) fn create_store_directory(store: &Path, directory: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    require_own_home(store)?;
    if let Some(above) = store.parent() {
        fs::create_dir_all(above).with_context(|| format!("create {}", above.display()))?;
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .with_context(|| format!("create {}", directory.display()))
}

/// Refuse to put anything in the store under a home directory that belongs to
/// another user, as when root runs syq with that user's `HOME`. The store
/// would belong to the wrong user, and its owner would be locked out of it.
/// Where the filesystem fixes owners when it is mounted, the owner it shows
/// means nothing, so there is nothing to refuse.
fn require_own_home(store: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let depth = Path::new(crate::user_dirs::BINARY_STORE_IN_HOME)
        .components()
        .count();
    let Some(home) = store.ancestors().nth(depth) else {
        return Ok(());
    };
    let owner = fs::metadata(home)
        .with_context(|| format!("inspect {}", home.display()))?
        .uid();
    if owner != crate::rooted::own_uid() && !crate::fsops::fixed_owners_and_modes(home) {
        let owner = crate::completion_details::account_name(owner, false);
        bail!(
            "HOME ({}) belongs to {owner}; run syq as {owner}, or set HOME to your own home directory",
            home.display()
        );
    }
    Ok(())
}

/// An explicit version selection stores the release beside its signed
/// manifest. A download is checked against the manifest's signature, sizes, and
/// hashes, and the release must report the expected version and build identity,
/// before the manifest is stored. Finding both files in a private store
/// (`stored_release`) therefore means the release passed those checks, so later
/// runs start it directly without reading either file or checking online for
/// freshness: release tags are immutable, and selecting a release deliberately
/// permits running an older version. A release with a missing file is
/// completed with the full checks; one that is not private is refused; and one
/// on a filesystem that cannot show who may change it (FAT, exFAT, NTFS, SMB)
/// is verified in full on every run. This does not replace the normal
/// installation.
pub(crate) fn release_executable(version: &Version) -> Result<PathBuf> {
    let target = Target::local().context("official releases do not support this platform")?;
    let tag = format!("v{version}");
    let store = binary_store()?;
    let directory = release_directory(&store, &tag, target);
    let manifest_path = directory.join(MANIFEST_NAME);
    let executable = directory.join(STORED_EXECUTABLE);
    // Where owners and modes are fixed when the filesystem is mounted, they
    // cannot show that only this user can change the release, so it is
    // verified in full on every run instead, as before stored releases were
    // started directly.
    if !crate::fsops::fixed_owners_and_modes(&store) {
        match stored_release(&store, &directory, &[MANIFEST_NAME, STORED_EXECUTABLE])
            .with_context(|| format!("cannot start syq {version} from the binary store"))?
        {
            StoredRelease::Complete => return Ok(executable),
            // Refuse before downloading anything that could not be stored.
            StoredRelease::Incomplete => require_own_home(&store)?,
        }
    }
    // The manifest, zstd listing, and archive share its connection.
    let client = ReleaseClient::interactive();
    // Only explicit selection opts every build into the official trust anchor.
    let key = embedded_public_key()
        .unwrap_or_else(|_| Cow::Borrowed(include_str!("release-public-key.txt").trim()));
    let stored = match fs::read(&manifest_path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("read stored release manifest"),
    };
    let bytes = match &stored {
        Some(bytes) => bytes.clone(),
        None => client
            .fetch(
                &format!("{}/{tag}/{MANIFEST_NAME}", release_downloads()),
                MAX_MANIFEST_BYTES,
            )
            .map_err(|error| selection_download_error(version, error))?,
    };
    let manifest = verified_manifest(&bytes, key.as_ref())?;
    let found = validate_manifest(&manifest)?;
    if found != *version {
        bail!("signed release manifest describes {found}, but {version} was requested");
    }
    let release = VerifiedRelease {
        manifest,
        version: found,
        public_key: key.into_owned(),
    };
    let helper = helper_from_release(target, &release)?;
    let executable = stored_release_path(&client, &store, &helper)?;
    // What was just stored can have taken an access control list from the
    // store's directories: check it as later runs will before running it.
    if !crate::fsops::fixed_owners_and_modes(&store) {
        stored_release(&store, &directory, &[MANIFEST_NAME, STORED_EXECUTABLE])
            .with_context(|| format!("cannot start syq {version} from the binary store"))?;
    }
    if stored.is_none() {
        verify_executable(&executable, &release)?;
        let temporary = TempFile::new(&directory, ".json")?;
        let mut file = temporary.writer()?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(temporary.path(), &manifest_path)?;
        sync_parent(&directory)?;
    }
    Ok(executable)
}

fn selection_download_error(version: &Version, error: anyhow::Error) -> anyhow::Error {
    if matches!(
        error.downcast_ref::<ureq::Error>(),
        Some(ureq::Error::StatusCode(404))
    ) {
        anyhow!("official syq release {version} is not available; check the version passed to --use-version")
    } else {
        error.context(format!("fetch official syq release {version}"))
    }
}

#[cfg(test)]
mod selection_tests {
    use super::*;

    #[test]
    fn missing_release_has_an_actionable_error_but_other_failures_keep_their_cause() {
        let version = Version::new(9, 9, 9);
        let missing = selection_download_error(
            &version,
            anyhow::Error::new(ureq::Error::StatusCode(404)).context("request URL"),
        );
        assert_eq!(missing.to_string(), "official syq release 9.9.9 is not available; check the version passed to --use-version");
        let unavailable =
            selection_download_error(&version, anyhow::Error::new(ureq::Error::StatusCode(503)));
        assert!(matches!(
            unavailable.downcast_ref::<ureq::Error>(),
            Some(ureq::Error::StatusCode(503))
        ));
    }
}

fn current_version() -> Result<Version> {
    Version::parse(env!("CARGO_PKG_VERSION")).context("parse the current syq version")
}

fn fetch_latest(client: &ReleaseClient) -> Result<VerifiedRelease> {
    fetch_verified(client, &latest_downloads())
}

fn fetch_verified(client: &ReleaseClient, base_url: &str) -> Result<VerifiedRelease> {
    let key = embedded_public_key()?;
    let manifest_bytes =
        client.fetch(&format!("{base_url}/{MANIFEST_NAME}"), MAX_MANIFEST_BYTES)?;
    let manifest = verified_manifest(&manifest_bytes, key.as_ref())?;
    let version = validate_manifest(&manifest)?;
    Ok(VerifiedRelease {
        manifest,
        version,
        public_key: key.into_owned(),
    })
}

fn embedded_public_key() -> Result<Cow<'static, str>> {
    #[cfg(any(test, debug_assertions))]
    if let Some(key) = std::env::var_os("SYQ_TEST_RELEASE_PUBLIC_KEY").filter(|v| !v.is_empty()) {
        return Ok(Cow::Owned(key.to_string_lossy().into_owned()));
    }
    RELEASE_PUBLIC_KEY
        .or_else(|| {
            // Release preflight checks this public trust anchor against the
            // repository variable used to build official releases.
            // Source builds opting into official helpers need no private key.
            (crate::identity::compiled_release_helpers() && !crate::identity::is_release_build())
                .then_some(include_str!("release-public-key.txt"))
        })
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .map(Cow::Borrowed)
        .ok_or_else(|| {
            anyhow!(
                "this syq build has no official release verification key; update it with its package manager"
            )
        })
}

fn verified_manifest(bytes: &[u8], public_key_b64: &str) -> Result<ReleaseManifest> {
    verified_document(bytes, public_key_b64, "release manifest")
}

/// Check the embedded signature over the rest of a signed JSON document, then
/// parse it.
fn verified_document<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    public_key_b64: &str,
    what: &str,
) -> Result<T> {
    let mut value: serde_json::Value =
        serde_json::from_slice(bytes).with_context(|| format!("parse signed {what}"))?;
    let signature = value
        .as_object_mut()
        .and_then(|object| object.remove("signature"))
        .and_then(|signature| signature.as_str().map(str::to_owned))
        .ok_or_else(|| anyhow!("signed {what} has no embedded signature"))?;
    let canonical = serde_json_canonicalizer::to_vec(&value)
        .with_context(|| format!("canonicalize signed {what}"))?;
    verify_signature(&canonical, &signature, public_key_b64)?;
    serde_json::from_value(value).with_context(|| format!("parse verified {what}"))
}

fn verify_signature(payload: &[u8], signature_b64: &str, public_key_b64: &str) -> Result<()> {
    let public = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64.trim())
        .context("decode the embedded release public key")?;
    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| anyhow!("the embedded release public key is not 32 bytes"))?;
    let key = VerifyingKey::from_bytes(&public).context("parse the release public key")?;
    let signature = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .context("decode the release manifest signature")?;
    let signature =
        Signature::from_slice(&signature).context("parse the release manifest signature")?;
    key.verify_strict(payload, &signature)
        .context("release manifest signature verification failed")
}

fn validate_manifest(manifest: &ReleaseManifest) -> Result<Version> {
    if manifest.schema != MANIFEST_SCHEMA {
        bail!("unsupported release manifest schema {}", manifest.schema);
    }
    if manifest.repository != REPOSITORY {
        bail!("release manifest names an unexpected repository");
    }
    if manifest.signature_scheme != MANIFEST_SIGNATURE_SCHEME {
        bail!(
            "unsupported release manifest signature scheme {}",
            manifest.signature_scheme
        );
    }
    let version = Version::parse(&manifest.version).context("invalid release version")?;
    if manifest.tag != format!("v{version}") {
        bail!("release tag does not match its version");
    }
    for (target, artifact) in &manifest.artifacts {
        validate_release_file(target, &artifact.binary)?;
        validate_release_file(target, &artifact.archive)?;
        if artifact.archive.name != format!("{}.gz", artifact.binary.name) {
            bail!("archive name does not match binary name for {target}");
        }
    }
    validate_release_file("installer", &manifest.installer)?;
    validate_release_file("Homebrew formula", &manifest.homebrew_formula)?;
    if manifest.installer.name != "install.sh" || manifest.homebrew_formula.name != "syq.rb" {
        bail!("release distribution metadata has unexpected file names");
    }
    Ok(version)
}

fn validate_release_file(target: &str, file: &ReleaseFile) -> Result<()> {
    if file.name.is_empty()
        || file.name == "."
        || file.name == ".."
        || file.name.contains('/')
        || file.name.contains('\\')
    {
        bail!("release has an unsafe file name for {target}");
    }
    if file.size == 0 {
        bail!("release has an empty file for {target}");
    }
    if file.size > MAX_SAFE_JSON_INTEGER {
        bail!("release file size is outside the JCS safe integer range for {target}");
    }
    if file.sha256.len() != 64
        || !file
            .sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        bail!("release has an invalid SHA-256 for {target}");
    }
    Ok(())
}

fn install_release(
    client: &ReleaseClient,
    release: &VerifiedRelease,
    receipt_path: &Path,
    receipt: &mut InstallReceipt,
) -> Result<Installed> {
    let target = local_target()?;
    if receipt.target != target.key {
        bail!(
            "standalone install receipt is for {}, but this host is {}",
            receipt.target,
            target.key
        );
    }
    let artifact = helper_from_release(target, release)?;

    let executable = canonical_current_exe()?;
    let parent = executable
        .parent()
        .ok_or_else(|| anyhow!("the syq executable has no parent directory"))?;
    // Beside the executable, so that it can replace it by renaming, and
    // made before the download, so that a directory it cannot be made in
    // fails first.
    let temporary = TempFile::new(parent, ".bin")?;
    // The downloaded bytes go once they are written, before the probes and
    // any wait for the directory lock.
    let binary = write_sealed(
        temporary,
        &download_helper(client, &artifact, SYQ_RELEASE)?,
        SYQ_RELEASE,
    )?;
    // The file that runs and replaces the executable is the one verified.
    verify_file_as(binary.path(), &artifact.binary, "written syq release")?;
    verify_executable(binary.path(), release)?;

    // Updates take turns replacing the executable, and each replaces only
    // an older one: another may have installed a newer release since this
    // one started, and an older release must never replace it.
    let _lock = lock_directory(parent)?;
    if let Some(installed) = installed_version(&executable)? {
        if installed >= release.version {
            return Ok(Installed::Already(installed));
        }
    }
    fs::rename(binary.path(), &executable).with_context(|| {
        format!(
            "replace {} (is its directory writable?)",
            executable.display()
        )
    })?;
    sync_parent(parent)?;
    receipt.version = release.version.to_string();
    write_receipt(receipt_path, receipt)?;
    Ok(Installed::Now(executable))
}

/// Lock `directory` until the returned file is dropped, waiting for
/// another syq that holds it. Where the filesystem cannot lock a directory,
/// as some network filesystems cannot, the update goes ahead unlocked, and
/// says so.
fn lock_directory(directory: &Path) -> Result<Option<LockFile>> {
    let lock = LockFile::adopt(
        File::open(directory).with_context(|| format!("open {}", directory.display()))?,
    );
    let failed = |error: std::io::Error| -> Result<Option<LockFile>> {
        if !locking_unsupported(&error) {
            return Err(error).with_context(|| format!("lock {}", directory.display()));
        }
        crate::output::diagnostic!(
            "syq: warning: cannot lock {} ({error}), so another syq update running at the same time could replace this one's result",
            directory.display()
        );
        Ok(None)
    };
    match lock.try_exclusive() {
        Ok(true) => return Ok(Some(lock)),
        Ok(false) => {}
        Err(error) => return failed(error),
    }
    crate::output::diagnostic!(
        "syq: waiting for another syq update in {} to finish",
        directory.display()
    );
    match lock.exclusive() {
        Ok(()) => Ok(Some(lock)),
        Err(error) => failed(error),
    }
}

/// Whether a failure to lock a directory means that its filesystem cannot
/// lock one. NFS clients lock through a lock that needs a descriptor open
/// for writing, which a directory cannot have, and fail with `EBADF`.
fn locking_unsupported(error: &std::io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        [
            libc::ENOLCK,
            libc::EOPNOTSUPP,
            libc::ENOTSUP,
            libc::ENOSYS,
            libc::EBADF,
        ]
        .contains(&code)
    })
}

/// Run `executable` with `argument` alone, as `what`, within 10 seconds
/// and 4 KiB of output.
fn probe(executable: &Path, what: &str, argument: &str) -> std::io::Result<std::process::Output> {
    crate::process::capture_output_bounded(
        what,
        Command::new(executable)
            .arg(argument)
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .stdin(Stdio::null()),
        std::time::Instant::now() + Duration::from_secs(10),
        &|| false,
        4096,
    )
}

/// The version of the syq at `executable` now, if any. Unless another update
/// has replaced it since this process started, that is this process's own.
fn installed_version(executable: &Path) -> Result<Option<Version>> {
    let metadata = match fs::metadata(executable) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("inspect {}", executable.display()))
        }
    };
    if crate::process::running_image() == Some(crate::process::file_identity(&metadata)) {
        return current_version().map(Some);
    }
    let changed = || {
        anyhow!(
            "{} changed during the update and does not report its version; run `syq --self-update` again",
            executable.display()
        )
    };
    let output = probe(executable, "version check", "--version").map_err(|_| changed())?;
    if !output.status.success() {
        return Err(changed());
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .strip_prefix("syq ")
        .and_then(|version| Version::parse(version).ok())
        .map(Some)
        .ok_or_else(changed)
}

fn release_downloads() -> Cow<'static, str> {
    #[cfg(any(test, debug_assertions))]
    if let Some(url) = std::env::var_os("SYQ_TEST_RELEASE_DOWNLOADS").filter(|v| !v.is_empty()) {
        return Cow::Owned(url.to_string_lossy().into_owned());
    }
    Cow::Borrowed(RELEASE_DOWNLOADS)
}

fn latest_downloads() -> Cow<'static, str> {
    #[cfg(debug_assertions)]
    if let Some(url) = std::env::var_os("SYQ_TEST_LATEST_DOWNLOADS").filter(|v| !v.is_empty()) {
        return Cow::Owned(url.to_string_lossy().into_owned());
    }
    Cow::Borrowed(LATEST_DOWNLOADS)
}

/// Emit the RFC 8785 signing payload of a release manifest or zstd listing
/// for release tooling. The signature field is the only field excluded; every
/// other present field is authenticated.
pub fn write_manifest_signing_payload(path: &Path) -> Result<()> {
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let mut value: serde_json::Value =
        serde_json::from_slice(&bytes).context("parse release manifest signing input")?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| anyhow!("release manifest signing input is not a JSON object"))?;
    if object
        .get("signature")
        .is_some_and(|signature| !signature.is_string())
    {
        bail!("release manifest signature is not a string");
    }
    object.remove("signature");
    let mut output = BufWriter::new(crate::output::stdout().lock());
    serde_json_canonicalizer::to_writer(&value, &mut output)
        .context("canonicalize release manifest signing input")?;
    output
        .flush()
        .context("write release manifest signing payload")
}

fn verify_bytes_as(bytes: &[u8], expected: &ReleaseFile, description: &str) -> Result<()> {
    if bytes.len() as u64 != expected.size {
        bail!(
            "{description} has size {}, expected {}",
            bytes.len(),
            expected.size
        );
    }
    let actual: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if actual != expected.sha256 {
        bail!("{description} failed SHA-256 verification");
    }
    Ok(())
}

fn verify_file_as(path: &Path, expected: &ReleaseFile, description: &str) -> Result<()> {
    let metadata = fs::metadata(path).with_context(|| format!("stat {description}"))?;
    if metadata.len() != expected.size {
        bail!(
            "{description} has size {}, expected {}",
            metadata.len(),
            expected.size
        );
    }
    let mut input = BufReader::new(
        File::open(path).with_context(|| format!("open {description} for hashing"))?,
    );
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 128 * 1024];
    loop {
        let count = input
            .read(&mut buffer)
            .with_context(|| format!("hash {description}"))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if actual != expected.sha256 {
        bail!("{description} failed SHA-256 verification");
    }
    Ok(())
}

fn verify_executable(path: &Path, release: &VerifiedRelease) -> Result<()> {
    let version =
        probe(path, "version check", "--version").context("run the downloaded syq update")?;
    if !version.status.success()
        || String::from_utf8_lossy(&version.stdout).trim() != format!("syq {}", release.version)
    {
        bail!("downloaded executable reports an unexpected version");
    }
    let identity = probe(path, "build identity check", "--build-identity")
        .context("read the downloaded syq build identity")?;
    if !identity.status.success()
        || String::from_utf8_lossy(&identity.stdout).trim() != release.manifest.tag
    {
        bail!("downloaded executable reports an unexpected build identity");
    }
    Ok(())
}

/// A response body exceeded the caller's byte ceiling. Retrying cannot help.
#[derive(Debug)]
struct DownloadTooLarge {
    limit: u64,
}

impl std::fmt::Display for DownloadTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "response exceeds the expected {} bytes", self.limit)
    }
}

impl std::error::Error for DownloadTooLarge {}

/// A response body stopped arriving.
#[derive(Debug)]
struct DownloadStalled {
    after: Duration,
}

impl std::fmt::Display for DownloadStalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no data arrived for {} s", self.after.as_secs())
    }
}

impl std::error::Error for DownloadStalled {}

/// `copy_bounded`, failing when `source` gives nothing for `stall`. A
/// blocking read cannot be interrupted, so a thread reads; one that stalls
/// is left behind, holding only the connection, and ends with it.
fn copy_bounded_watched(
    source: impl Read + Send + 'static,
    destination: &mut dyn Write,
    limit: u64,
    stall: Duration,
) -> Result<u64> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(4);
    std::thread::Builder::new()
        .name("syq-download".into())
        .spawn(move || {
            let mut source = source.take(limit.saturating_add(1));
            loop {
                let mut chunk = vec![0; 64 * 1024];
                let result = match source.read(&mut chunk) {
                    Ok(count) => {
                        chunk.truncate(count);
                        Ok(chunk)
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => Err(error),
                };
                let done = !matches!(&result, Ok(chunk) if !chunk.is_empty());
                if sender.send(result).is_err() || done {
                    return;
                }
            }
        })
        .context("start a download thread")?;
    let mut copied = 0u64;
    loop {
        let chunk = match receiver.recv_timeout(stall) {
            Ok(chunk) => chunk?,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                bail!(DownloadStalled { after: stall })
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                bail!("the download thread ended unexpectedly")
            }
        };
        if chunk.is_empty() {
            return Ok(copied);
        }
        copied += chunk.len() as u64;
        if copied > limit {
            bail!(DownloadTooLarge { limit });
        }
        destination.write_all(&chunk)?;
    }
}

/// Copy at most `limit` bytes; a longer source fails instead of being
/// truncated to something that might still look complete. Only test
/// fixtures are copied without a stall watch.
#[cfg(any(test, debug_assertions))]
fn copy_bounded(source: &mut impl Read, destination: &mut impl Write, limit: u64) -> Result<u64> {
    let copied = std::io::copy(&mut source.take(limit.saturating_add(1)), destination)?;
    if copied > limit {
        bail!(DownloadTooLarge { limit });
    }
    Ok(copied)
}

/// The HTTPS client for one release download operation, such as an update or
/// fetching a helper. Its requests share one agent, and with it a connection
/// to each host, so the manifest, zstd listing, and archive do not each pay
/// for a new TCP connection and TLS handshake. Make one for each operation:
/// dropping it closes the connections. The agent is built on the first
/// request, so an operation served from the store or from test fixtures
/// builds none.
pub(crate) struct ReleaseClient {
    mode: FetchMode,
    agent: std::cell::OnceCell<ureq::Agent>,
}

impl ReleaseClient {
    fn new(mode: FetchMode) -> Self {
        Self {
            mode,
            agent: std::cell::OnceCell::new(),
        }
    }

    /// A client for a download someone asked for, which may take as long as
    /// the connection needs.
    pub(crate) fn interactive() -> Self {
        Self::new(FetchMode::Interactive)
    }

    fn agent(&self) -> &ureq::Agent {
        self.agent.get_or_init(|| {
            // An interactive download may take as long as the connection
            // needs, but not wait for ever on one that stopped
            // (`DOWNLOAD_STALL`).
            let (connect_timeout, global_timeout) = match self.mode {
                FetchMode::Interactive => (Duration::from_secs(10), None),
                FetchMode::BackgroundCheck => {
                    (Duration::from_secs(2), Some(Duration::from_secs(5)))
                }
            };
            let config = crate::tls::config_builder()
                .https_only(true)
                .timeout_connect(Some(connect_timeout))
                .timeout_recv_response(Some(DOWNLOAD_STALL))
                .timeout_global(global_timeout)
                .user_agent(concat!("syq/", env!("CARGO_PKG_VERSION")))
                .build();
            crate::connect::agent(config)
        })
    }

    /// Download `url` into memory, at most `limit` bytes. The caller passes the
    /// signed size for an archive and a fixed ceiling for a manifest, so an
    /// unverified response cannot grow without bound before its signature or
    /// digest is checked.
    fn fetch(&self, url: &str, limit: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        #[cfg(any(test, debug_assertions))]
        if let Some(root) = std::env::var_os("SYQ_TEST_FIXTURES").filter(|value| !value.is_empty())
        {
            let name = url
                .rsplit('/')
                .next()
                .filter(|name| !name.is_empty() && !matches!(*name, "." | ".."))
                .ok_or_else(|| anyhow!("test release URL has no fixture name"))?;
            bytes.clear();
            copy_bounded(
                &mut File::open(PathBuf::from(root).join(name))?,
                &mut bytes,
                limit,
            )
            .with_context(|| format!("copy test release fixture {name}"))?;
            return Ok(bytes);
        }

        let attempts = match self.mode {
            FetchMode::Interactive => 3,
            FetchMode::BackgroundCheck => 1,
        };
        let agent = self.agent();

        // Lets the download host count requests by platform and tell background
        // reminder checks from explicit updates, without any identifier.
        let target = crate::remote_helper::Target::local().map(|target| target.key);
        let purpose = match self.mode {
            FetchMode::BackgroundCheck => "check",
            FetchMode::Interactive => "interactive",
        };
        let mut last_error = None;
        for attempt in 0..attempts {
            let result = (|| -> Result<()> {
                let mut request = agent.get(url).header("x-syq-purpose", purpose);
                if let Some(target) = target {
                    request = request.header("x-syq-target", target);
                }
                let response = request.call().with_context(|| format!("request {url}"))?;
                bytes.clear();
                copy_bounded_watched(
                    response.into_body().into_reader(),
                    &mut bytes,
                    limit,
                    DOWNLOAD_STALL,
                )
                .with_context(|| format!("download {url}"))?;
                Ok(())
            })();
            match result {
                Ok(()) => return Ok(bytes),
                Err(error) => {
                    let retryable = error.downcast_ref::<DownloadTooLarge>().is_none()
                        && !matches!(
                            error.downcast_ref::<ureq::Error>(),
                            Some(ureq::Error::StatusCode(code))
                                if *code < 500 && !matches!(*code, 408 | 429)
                        );
                    last_error = Some(error);
                    if !retryable || attempt + 1 == attempts {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250 * (attempt as u64 + 1)));
                }
            }
        }
        Err(crate::tls::download_error(last_error.unwrap()))
            .with_context(|| format!("download {url}"))
    }

    /// Download `url` like `fetch`, or `None` when it does not exist.
    fn fetch_optional(&self, url: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        match self.fetch(url, limit) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if is_missing(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Whether a download failed because the file does not exist: a 404, or a
/// missing test fixture.
fn is_missing(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<ureq::Error>(),
            Some(ureq::Error::StatusCode(404))
        ) || (cfg!(any(test, debug_assertions))
            && cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound))
    })
}

/// The receipt for this executable, and the path beside it where updates
/// write it. That is where it is read from too, except for an install whose
/// only receipt is the one releases before 0.6.0 kept in the configuration
/// directory, which every later release went on updating there; a
/// self-update writes that one beside the executable (`self_update`).
fn managed_receipt() -> Result<(PathBuf, InstallReceipt)> {
    // Replacing an installed release with a custom build must not let a stale
    // receipt turn that custom executable back into an upstream release.
    if !crate::identity::is_release_build() {
        bail!("source builds must be rebuilt or replaced with a standalone install");
    }
    let current = canonical_current_exe()?;
    let adjacent = receipt_path_for(&current)?;
    let receipt = read_receipt(&receipt_read_path(adjacent.clone())?)?;
    if canonical_or_original(&receipt.binary) != current {
        bail!(
            "standalone install receipt belongs to {}, not {}",
            receipt.binary.display(),
            current.display()
        );
    }
    Ok((adjacent, receipt))
}

fn read_receipt(path: &Path) -> Result<InstallReceipt> {
    parse_receipt(&receipt_bytes(path)?)
        .with_context(|| format!("read standalone install receipt {}", path.display()))
}

/// The bytes of the receipt at `path`: the one releases before 0.6.0 kept in
/// the configuration directory, read as `read_legacy_receipt` reads it, or
/// one beside an executable.
fn receipt_bytes(path: &Path) -> Result<Vec<u8>> {
    if is_legacy_receipt(path) {
        read_legacy_receipt(path)
    } else {
        fs::read(path).with_context(|| format!("read {}", path.display()))
    }
}

/// The most a receipt may hold; one is a few hundred bytes.
const MAX_RECEIPT_BYTES: u64 = 64 * 1024;

fn is_legacy_receipt(path: &Path) -> bool {
    legacy_receipt_path().is_ok_and(|legacy| legacy == path)
}

/// Read the receipt that releases before 0.6.0 kept in the configuration
/// directory, away from the executable it names. It must be a regular file
/// of this user's that group and others cannot write, as syq wrote it, and
/// is read without following a link: whoever could put it there could
/// otherwise choose which executable an update replaces.
fn read_legacy_receipt(path: &Path) -> Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect {}", path.display()))?;
    if !metadata.is_file()
        || metadata.uid() != crate::rooted::own_uid()
        || metadata.mode() & 0o022 != 0
    {
        bail!(
            "{} must be a regular file that you own and nobody else can write",
            path.display()
        );
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECEIPT_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.len() as u64 > MAX_RECEIPT_BYTES {
        bail!("{} is too large to be an install receipt", path.display());
    }
    Ok(bytes)
}

fn parse_receipt(bytes: &[u8]) -> Result<InstallReceipt> {
    let receipt: InstallReceipt =
        serde_json::from_slice(bytes).context("parse standalone install receipt")?;
    if receipt.schema != RECEIPT_SCHEMA || receipt.provider != "standalone" {
        bail!("unrecognized standalone install receipt");
    }
    Ok(receipt)
}

fn write_receipt(path: &Path, receipt: &InstallReceipt) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("install receipt has no parent directory"))?;
    // This directory also contains the executable; never chmod it as config.
    let temporary = TempFile::new(parent, ".receipt")?;
    let file = temporary.writer()?;
    let mut file = BufWriter::new(file);
    serde_json::to_writer_pretty(&mut file, receipt).context("serialize install receipt")?;
    file.write_all(b"\n").context("write install receipt")?;
    file.flush().context("flush install receipt")?;
    file.get_ref().sync_all().context("sync install receipt")?;
    temporary.check_path()?;
    fs::rename(temporary.path(), path).context("replace install receipt")?;
    sync_parent(parent)
}

fn install_path_parts(binary: &Path) -> Result<(&Path, &std::ffi::OsStr)> {
    let parent = binary
        .parent()
        .context("installed executable has no parent")?;
    let name = binary
        .file_name()
        .context("installed executable has no filename")?;
    Ok((parent, name))
}

fn receipt_path(parent: &Path, binary_name: &std::ffi::OsStr) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(binary_name);
    name.push("-install.json");
    parent.join(name)
}

fn receipt_path_for(binary: &Path) -> Result<PathBuf> {
    let (parent, name) = install_path_parts(binary)?;
    Ok(receipt_path(parent, name))
}

fn receipt_read_path(adjacent: PathBuf) -> Result<PathBuf> {
    // Releases before 0.6.0 stored their receipt in XDG_CONFIG_HOME, and
    // later ones updated it there. Read it only when no adjacent receipt
    // exists, keeping malformed new state visible.
    match fs::symlink_metadata(&adjacent) {
        Ok(_) => Ok(adjacent),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => legacy_receipt_path(),
        Err(error) => Err(error).context("inspect standalone install receipt"),
    }
}

fn legacy_receipt_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("install.json"))
}

fn check_stamp_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("last-update-check"))
}

fn config_dir() -> Result<PathBuf> {
    let base = crate::user_dirs::config_dir().ok_or_else(|| {
        anyhow!("cannot locate the standalone install receipt: no home directory or absolute XDG_CONFIG_HOME")
    })?;
    Ok(base.join("syq"))
}

/// The executable's name in its release directory.
pub(crate) const STORED_EXECUTABLE: &str = "syq";

/// The store of versioned executables, `~/.local/lib/syq`. It holds releases
/// selected with `--use-version` and helpers downloaded for SSH servers, in
/// the same layout that servers use for their own helpers. Unlike a cache,
/// nothing in it is removed automatically.
fn binary_store() -> Result<PathBuf> {
    crate::user_dirs::binary_store()
        .ok_or_else(|| anyhow!("cannot locate the syq binary store: no home directory"))
}

/// One directory per release tag, and below it one per target, so a home
/// directory shared by machines of different platforms keeps each one's
/// executable apart.
fn release_directory(store: &Path, tag: &str, target: Target) -> PathBuf {
    store.join(tag).join(target.key)
}

fn stored_helper_path(store: &Path, helper: &TrustedCurrentHelper) -> PathBuf {
    release_directory(store, &helper.tag, helper.target).join(STORED_EXECUTABLE)
}

fn canonical_current_exe() -> Result<PathBuf> {
    let path = std::env::current_exe().context("locate the current syq executable")?;
    fs::canonicalize(&path)
        .with_context(|| format!("resolve the current executable {}", path.display()))
}

fn canonical_or_original(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn check_is_due(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .and_then(|modified| modified.elapsed().map_err(std::io::Error::other))
        .map_or(true, |elapsed| elapsed >= CHECK_INTERVAL)
}

/// Record that a check ran now: a new private file, renamed over the stamp,
/// so that whatever is at its name, even a link to another file, is
/// replaced rather than written through.
fn touch_check_stamp(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("update check stamp has no parent directory"))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .with_context(|| format!("create {}", parent.display()))?;
    let temporary = TempFile::new(parent, ".stamp")?;
    temporary.check_path()?;
    fs::rename(temporary.path(), path).context("write update check stamp")
}

fn sync_parent(parent: &Path) -> Result<()> {
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("sync directory {}", parent.display()))
}

struct TempFile {
    path: PathBuf,
    file: File,
}

impl TempFile {
    fn new(parent: &Path, suffix: &str) -> Result<Self> {
        for _ in 0..16 {
            let mut random = [0u8; 12];
            getrandom::fill(&mut random)
                .map_err(|e| anyhow!("generate a temporary file name: {e}"))?;
            let token: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = parent.join(format!(".syq-{}-{token}{suffix}", std::process::id()));
            use std::os::unix::fs::OpenOptionsExt;
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok(Self { path, file }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("create temporary file in {}", parent.display()))
                }
            }
        }
        bail!(
            "could not create a unique temporary file in {}",
            parent.display()
        )
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn check_path(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let current = fs::symlink_metadata(&self.path)?;
        let held = self.file.metadata()?;
        if !current.is_file() || current.dev() != held.dev() || current.ino() != held.ino() {
            bail!("temporary update file was replaced");
        }
        Ok(())
    }

    fn writer(&self) -> Result<File> {
        self.check_path()?;
        let mut file = self.file.try_clone()?;
        file.set_len(0)?;
        file.rewind()?;
        Ok(file)
    }

    fn seal_executable(mut self) -> Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        self.check_path()?;
        self.file
            .set_permissions(fs::Permissions::from_mode(0o755))?;
        // Linux refuses to execute an inode while a writable handle is open.
        // Reopen only for reading, verify identity, then close our writer.
        let read_only = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path)?;
        let held = self.file.metadata()?;
        let reopened = read_only.metadata()?;
        if held.dev() != reopened.dev() || held.ino() != reopened.ino() {
            bail!("temporary update file was replaced");
        }
        self.file = read_only;
        Ok(self)
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.check_path().is_ok() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn manifest() -> ReleaseManifest {
        ReleaseManifest {
            schema: 1,
            repository: REPOSITORY.into(),
            version: "1.2.3".into(),
            tag: "v1.2.3".into(),
            artifacts: BTreeMap::from([(
                "linux-x86_64".into(),
                ReleaseArtifact {
                    binary: ReleaseFile {
                        name: "syq-linux-x86_64".into(),
                        sha256: "a".repeat(64),
                        size: 10,
                    },
                    archive: ReleaseFile {
                        name: "syq-linux-x86_64.gz".into(),
                        sha256: "b".repeat(64),
                        size: 8,
                    },
                },
            )]),
            installer: ReleaseFile {
                name: "install.sh".into(),
                sha256: "c".repeat(64),
                size: 12,
            },
            homebrew_formula: ReleaseFile {
                name: "syq.rb".into(),
                sha256: "d".repeat(64),
                size: 13,
            },
            signature_scheme: MANIFEST_SIGNATURE_SCHEME.into(),
        }
    }

    #[test]
    fn verifies_a_signed_manifest_and_rejects_tampering() {
        let signing = SigningKey::from_bytes(&[7; 32]);
        let mut value = serde_json::to_value(manifest()).unwrap();
        let canonical = serde_json_canonicalizer::to_vec(&value).unwrap();
        let signature = signing.sign(&canonical);
        let signature = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        value["signature"] = signature.into();
        let bytes = serde_json::to_vec_pretty(&value).unwrap();
        let public =
            base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().to_bytes());
        verified_manifest(&bytes, &public).unwrap();
        value["schema"] = 2.into();
        let tampered = serde_json::to_vec_pretty(&value).unwrap();
        assert!(verified_manifest(&tampered, &public).is_err());
    }

    fn sign(signing: &SigningKey, mut value: serde_json::Value) -> Vec<u8> {
        let canonical = serde_json_canonicalizer::to_vec(&value).unwrap();
        value["signature"] = base64::engine::general_purpose::STANDARD
            .encode(signing.sign(&canonical).to_bytes())
            .into();
        serde_json::to_vec_pretty(&value).unwrap()
    }

    fn public_key(signing: &SigningKey) -> String {
        base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().to_bytes())
    }

    fn zstd_listing() -> serde_json::Value {
        serde_json::json!({
            "schema": 1,
            "repository": REPOSITORY,
            "version": "1.2.3",
            "tag": "v1.2.3",
            "archives": {
                "linux-x86_64": {"name": "syq-linux-x86_64.zst", "sha256": "e".repeat(64), "size": 7}
            },
            "signature_scheme": MANIFEST_SIGNATURE_SCHEME
        })
    }

    fn helper_for(signing: &SigningKey) -> TrustedCurrentHelper {
        let release = VerifiedRelease {
            manifest: manifest(),
            version: Version::new(1, 2, 3),
            public_key: public_key(signing),
        };
        helper_from_release(Target::from_uname("Linux", "x86_64").unwrap(), &release).unwrap()
    }

    /// A manifest published before zstd archives, unchanged: it still
    /// verifies against the release key and leaves gzip as every download.
    #[test]
    fn a_published_gzip_only_manifest_still_verifies() {
        let bytes = include_bytes!("../tests/fixtures/release-manifest-v0.10.1.json");
        let key = include_str!("release-public-key.txt").trim();
        let manifest = verified_manifest(bytes, key).unwrap();
        let version = validate_manifest(&manifest).unwrap();
        assert_eq!(version, Version::new(0, 10, 1));
        let release = VerifiedRelease {
            manifest,
            version,
            public_key: key.into(),
        };
        for (os, arch) in [
            ("Linux", "x86_64"),
            ("Linux", "aarch64"),
            ("Darwin", "x86_64"),
            ("Darwin", "arm64"),
        ] {
            let helper =
                helper_from_release(Target::from_uname(os, arch).unwrap(), &release).unwrap();
            assert!(helper.zstd_archive.is_none());
            assert_eq!(helper.remote_archive_sha256(), helper.archive.sha256);
            assert_eq!(helper.archive.name, format!("{}.gz", helper.binary.name));
        }
    }

    /// The same key signs both documents, so neither may be accepted as the
    /// other; releases before zstd archives parse the main manifest with the
    /// same strict `ReleaseManifest`.
    #[test]
    fn a_zstd_listing_and_a_release_manifest_cannot_stand_in_for_each_other() {
        let signing = SigningKey::from_bytes(&[9; 32]);
        let key = public_key(&signing);
        let listing = sign(&signing, zstd_listing());
        let main = sign(&signing, serde_json::to_value(manifest()).unwrap());
        verified_document::<ZstdManifest>(&listing, &key, "zstd release manifest").unwrap();
        verified_manifest(&main, &key).unwrap();
        let error = verified_manifest(&listing, &key).unwrap_err();
        assert!(format!("{error:#}").contains("parse verified"), "{error:#}");
        let error =
            verified_document::<ZstdManifest>(&main, &key, "zstd release manifest").unwrap_err();
        assert!(format!("{error:#}").contains("parse verified"), "{error:#}");
    }

    #[test]
    fn a_zstd_listing_must_match_its_release_target_name_and_key() {
        let signing = SigningKey::from_bytes(&[9; 32]);
        let helper = helper_for(&signing);
        let archive = zstd_archive_from(&helper, &sign(&signing, zstd_listing())).unwrap();
        assert_eq!(archive.name, "syq-linux-x86_64.zst");
        assert_eq!(archive.sha256, "e".repeat(64));

        let other = SigningKey::from_bytes(&[10; 32]);
        let error = zstd_archive_from(&helper, &sign(&other, zstd_listing())).unwrap_err();
        assert!(format!("{error:#}").contains("signature"), "{error:#}");
        let mut tampered: serde_json::Value =
            serde_json::from_slice(&sign(&signing, zstd_listing())).unwrap();
        tampered["archives"]["linux-x86_64"]["size"] = 8.into();
        let error =
            zstd_archive_from(&helper, &serde_json::to_vec(&tampered).unwrap()).unwrap_err();
        assert!(format!("{error:#}").contains("signature"), "{error:#}");

        for (change, expected) in [
            (
                serde_json::json!({"version": "1.2.4", "tag": "v1.2.4"}),
                "another release",
            ),
            (serde_json::json!({"schema": 2}), "schema"),
            (
                serde_json::json!({"repository": "https://example.invalid/syq"}),
                "repository",
            ),
            (
                serde_json::json!({"archives": {"linux-x86_64": {
                    "name": "syq-linux-x86_64.gz", "sha256": "e".repeat(64), "size": 7}}}),
                "does not match binary name",
            ),
            (
                serde_json::json!({"archives": {"macos-arm64": {
                    "name": "syq-macos-arm64.zst", "sha256": "e".repeat(64), "size": 7}}}),
                "no archive for linux-x86_64",
            ),
            (
                serde_json::json!({"archives": {"linux-x86_64": {
                    "name": "syq-linux-x86_64.zst", "sha256": "E".repeat(64), "size": 7}}}),
                "invalid SHA-256",
            ),
        ] {
            let mut listing = zstd_listing();
            for (field, value) in change.as_object().unwrap() {
                listing[field] = value.clone();
            }
            let error = zstd_archive_from(&helper, &sign(&signing, listing)).unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "{expected}: {error:#}"
            );
        }
    }

    #[test]
    fn a_missing_file_is_absent_but_other_failures_are_errors() {
        let missing = anyhow::Error::new(ureq::Error::StatusCode(404)).context("request URL");
        assert!(is_missing(&missing));
        assert!(!is_missing(&anyhow::Error::new(ureq::Error::StatusCode(
            403
        ))));
        assert!(!is_missing(&anyhow::Error::new(ureq::Error::StatusCode(
            500
        ))));
        let fixture = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(is_missing(
            &anyhow::Error::new(fixture).context("open fixture")
        ));
    }

    #[test]
    fn pins_the_release_signature_canonical_json_contract() {
        let value = serde_json::json!({"n": 1e30, "b": 2, "a": "€"});
        let canonical = serde_json_canonicalizer::to_vec(&value).unwrap();
        assert_eq!(canonical, r#"{"a":"€","b":2,"n":1e+30}"#.as_bytes());
    }

    #[test]
    fn validates_release_identity_and_safe_file_names() {
        let mut value = manifest();
        assert_eq!(validate_manifest(&value).unwrap(), Version::new(1, 2, 3));
        value
            .artifacts
            .get_mut("linux-x86_64")
            .unwrap()
            .archive
            .name = "../syq.gz".into();
        assert!(validate_manifest(&value).is_err());
    }

    #[test]
    fn rejects_a_tag_or_signature_scheme_from_another_release() {
        let mut value = manifest();
        value.tag = "v1.2.4".into();
        assert!(validate_manifest(&value).is_err());
        value.tag = "v1.2.3".into();
        value.signature_scheme = "unknown".into();
        assert!(validate_manifest(&value).is_err());
    }

    #[test]
    fn rejects_file_sizes_outside_the_jcs_safe_integer_range() {
        let mut value = manifest();
        value.installer.size = MAX_SAFE_JSON_INTEGER + 1;
        assert!(validate_manifest(&value).is_err());
    }

    #[test]
    fn deleted_command_requires_a_matching_standalone_receipt() {
        let root = crate::test_support::tempdir().unwrap();
        let binary = root.path().join("syq");
        let path = receipt_path_for(&binary).unwrap();
        assert!(!was_standalone_install(&binary).unwrap());
        let mut receipt = InstallReceipt {
            schema: RECEIPT_SCHEMA,
            provider: "standalone".into(),
            version: "0.5.2".into(),
            target: "linux-x86_64".into(),
            binary: root.path().join("other-syq"),
        };
        write_receipt(&path, &receipt).unwrap();
        assert!(!was_standalone_install(&binary).unwrap());
        receipt.binary = canonical_or_original(root.path()).join("syq");
        write_receipt(&path, &receipt).unwrap();
        assert!(was_standalone_install(&binary).unwrap());
        receipt.provider = "other".into();
        write_receipt(&path, &receipt).unwrap();
        assert!(!was_standalone_install(&binary).unwrap());
        fs::write(&path, b"malformed receipt").unwrap();
        assert!(!was_standalone_install(&binary).unwrap());
    }

    #[test]
    fn homebrew_kegs_are_recognized_by_their_cellar_path() {
        for path in [
            "/opt/homebrew/Cellar/syq/0.6.0/bin/syq",
            "/usr/local/Cellar/syq/0.6.0/bin/syq",
            "/home/linuxbrew/.linuxbrew/Cellar/syq/0.6.0/bin/syq",
        ] {
            assert!(is_homebrew_keg_path(Path::new(path)), "{path}");
        }
        for path in [
            "/opt/homebrew/bin/syq",
            "/home/user/.local/bin/syq",
            "/opt/homebrew/Cellar/other/1.0/bin/syq",
            "/srv/Cellar/syq",
            "/opt/homebrew/Cellar/syq/0.6.0/syq",
            "/home/Cellar/syq/tools/bin/rsync",
        ] {
            assert!(!is_homebrew_keg_path(Path::new(path)), "{path}");
        }
        assert_eq!(
            RemindedInstall::Homebrew.upgrade_command(),
            "brew upgrade syq"
        );
        assert_eq!(
            RemindedInstall::Standalone.upgrade_command(),
            "syq --self-update"
        );
    }

    #[test]
    fn python_package_executables_are_recognized_by_their_package_record() {
        const LISTED: &str = "../../../bin/syq,sha256=abc,10\nsyq/__init__.py,sha256=def,20\n";
        let dir = crate::test_support::tempdir().unwrap();
        let package = |name: &str, metadata: &str, record: Option<&str>| {
            let prefix = dir.path().join(name);
            fs::create_dir_all(prefix.join(metadata)).unwrap();
            if let Some(record) = record {
                fs::write(prefix.join(metadata).join("RECORD"), record).unwrap();
            }
            prefix
        };
        for (name, metadata) in [
            ("user", "lib/python3.13/site-packages/syq-0.10.1.dist-info"),
            (
                "fedora",
                "lib64/python3.13/site-packages/syq-0.10.1.dist-info",
            ),
            ("debian", "lib/python3/dist-packages/syq-0.10.1.dist-info"),
            ("framework", "lib/python/site-packages/syq-0.10.1.dist-info"),
        ] {
            let prefix = package(name, metadata, Some(LISTED));
            assert!(
                is_python_package_executable(&prefix.join("bin/syq")),
                "{name}"
            );
            assert!(
                !is_python_package_executable(&prefix.join("bin/other")),
                "{name}"
            );
            assert!(
                !is_python_package_executable(&prefix.join("sbin/syq")),
                "{name}"
            );
        }
        for (name, metadata, record) in [
            ("empty", "bin", None),
            // A version of the package that shipped no executable.
            (
                "no-executable",
                "lib/python3.11/site-packages/syq-0.6.0.dist-info",
                Some("syq/__init__.py,sha256=def,20\n"),
            ),
            (
                "no-record",
                "lib/python3.13/site-packages/syq-0.10.1.dist-info",
                None,
            ),
            (
                "other-package",
                "lib/python3.13/site-packages/syq_tools-1.0.dist-info",
                Some(LISTED),
            ),
            (
                "not-python",
                "lib/syq/site-packages/syq-0.10.1.dist-info",
                Some(LISTED),
            ),
        ] {
            let prefix = package(name, metadata, record);
            assert!(
                !is_python_package_executable(&prefix.join("bin/syq")),
                "{name}"
            );
        }
        assert!(!is_python_package_executable(Path::new("/syq")));
        assert!(!is_python_package_executable(Path::new("/bin/syq")));
    }

    #[test]
    fn update_checks_require_an_unsuppressed_interactive_command() {
        assert!(should_check_for_updates(false, true, false));
        assert!(!should_check_for_updates(true, true, false));
        assert!(!should_check_for_updates(false, false, false));
        assert!(!should_check_for_updates(false, true, true));
    }

    #[test]
    fn replaced_update_temp_cannot_truncate_or_remove_another_file() {
        let dir = crate::test_support::tempdir().unwrap();
        let temporary = TempFile::new(dir.path(), ".bin").unwrap();
        temporary.writer().unwrap().write_all(b"original").unwrap();
        let victim = dir.path().join("victim");
        fs::write(&victim, b"untouched").unwrap();
        fs::remove_file(temporary.path()).unwrap();
        std::os::unix::fs::symlink(&victim, temporary.path()).unwrap();
        let path = temporary.path().to_owned();
        assert!(temporary.writer().is_err());
        drop(temporary);
        assert!(path.is_symlink());
        assert_eq!(fs::read(victim).unwrap(), b"untouched");
    }

    #[test]
    fn the_update_check_stamp_replaces_a_link_instead_of_writing_through_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::test_support::tempdir().unwrap();
        let victim = dir.path().join("victim");
        fs::write(&victim, b"untouched").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        let stamp = dir.path().join("config/syq/last-update-check");
        fs::create_dir_all(stamp.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, &stamp).unwrap();
        touch_check_stamp(&stamp).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        let metadata = fs::symlink_metadata(&stamp).unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert!(!check_is_due(&stamp));
        // A missing directory is created private.
        let fresh = dir.path().join("fresh/syq/last-update-check");
        touch_check_stamp(&fresh).unwrap();
        assert_eq!(
            fs::metadata(fresh.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(fs::read_dir(stamp.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn updates_take_turns_with_the_install_directory_lock() {
        let dir = crate::test_support::tempdir().unwrap();
        let held = lock_directory(dir.path()).unwrap();
        assert!(held.is_some());
        let path = dir.path().to_owned();
        let (locked, waiting) = std::sync::mpsc::channel();
        let second = std::thread::spawn(move || {
            let lock = lock_directory(&path).unwrap();
            locked.send(()).unwrap();
            lock.is_some()
        });
        assert!(waiting.recv_timeout(Duration::from_millis(200)).is_err());
        drop(held);
        assert!(second.join().unwrap());
        // Only a filesystem that cannot lock lets an update go ahead
        // unlocked; any other failure stops it.
        for code in [libc::ENOLCK, libc::EOPNOTSUPP, libc::EBADF] {
            assert!(locking_unsupported(&std::io::Error::from_raw_os_error(
                code
            )));
        }
        for code in [libc::EIO, libc::EACCES, libc::EDEADLK] {
            assert!(!locking_unsupported(&std::io::Error::from_raw_os_error(
                code
            )));
        }
    }

    #[test]
    fn bounded_copies_fail_instead_of_truncating() {
        let mut output = Vec::new();
        assert_eq!(
            copy_bounded(&mut &b"abcdef"[..], &mut output, 6).unwrap(),
            6
        );
        let error = copy_bounded(&mut &b"abcdef"[..], &mut Vec::new(), 5).unwrap_err();
        assert!(
            error.downcast_ref::<DownloadTooLarge>().is_some(),
            "{error}"
        );
    }

    #[test]
    fn a_download_that_stops_arriving_fails_instead_of_waiting_for_ever() {
        /// Gives `data`, then blocks until the test ends.
        struct Stalling {
            data: Option<Vec<u8>>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl Read for Stalling {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if let Some(data) = self.data.take() {
                    buffer[..data.len()].copy_from_slice(&data);
                    return Ok(data.len());
                }
                let _ = self.release.recv();
                Ok(0)
            }
        }
        let (release, blocked) = std::sync::mpsc::channel();
        let source = Stalling {
            data: Some(b"partial".to_vec()),
            release: blocked,
        };
        let mut output = Vec::new();
        let error =
            copy_bounded_watched(source, &mut output, 100, Duration::from_millis(200)).unwrap_err();
        assert!(error.downcast_ref::<DownloadStalled>().is_some(), "{error}");
        assert_eq!(output, b"partial");
        drop(release);
        // A source that keeps arriving copies in full, within its bound.
        let mut output = Vec::new();
        assert_eq!(
            copy_bounded_watched(&b"abcdef"[..], &mut output, 6, Duration::from_secs(5)).unwrap(),
            6
        );
        assert_eq!(output, b"abcdef");
        let error =
            copy_bounded_watched(&b"abcdef"[..], &mut Vec::new(), 5, Duration::from_secs(5))
                .unwrap_err();
        assert!(
            error.downcast_ref::<DownloadTooLarge>().is_some(),
            "{error}"
        );
    }

    #[test]
    fn stored_upload_helper_keeps_a_match_and_discards_a_mismatch() {
        let dir = crate::test_support::tempdir().unwrap();
        let path = dir.path().join("syq");
        let contents = b"cached helper";
        let helper = TrustedCurrentHelper {
            tag: "v1.2.3".into(),
            target: Target::from_uname("Linux", "x86_64").unwrap(),
            binary: ReleaseFile {
                name: "syq-linux-x86_64".into(),
                sha256: Sha256::digest(contents)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                size: contents.len() as u64,
            },
            archive: manifest().artifacts["linux-x86_64"].archive.clone(),
            zstd_archive: None,
            gzip_only: false,
            public_key: String::new(),
        };
        assert_eq!(stored_helper(&path, &helper), None);
        fs::write(&path, contents).unwrap();
        assert_eq!(stored_helper(&path, &helper).unwrap(), contents);
        assert_eq!(fs::read(&path).unwrap(), contents);
        for corrupt in [&b"cached helpe!"[..], b"cached helper!"] {
            fs::write(&path, corrupt).unwrap();
            assert_eq!(stored_helper(&path, &helper), None);
            assert!(!path.exists());
        }
    }

    /// Run `chmod` with `arguments`, as on macOS to change an ACL.
    #[cfg(target_os = "macos")]
    fn chmod(arguments: &[&std::ffi::OsStr]) {
        assert!(Command::new("chmod")
            .args(arguments)
            .status()
            .unwrap()
            .success());
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn a_stored_release_that_an_acl_lets_others_change_is_refused() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let dir = crate::test_support::tempdir().unwrap();
        let store = dir.path().join("store");
        let release = store.join("v1.2.3/macos-arm64");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&release)
            .unwrap();
        let files = [MANIFEST_NAME, STORED_EXECUTABLE];
        for name in files {
            fs::write(release.join(name), b"stored").unwrap();
            fs::set_permissions(release.join(name), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let check = || stored_release(&store, &release, &files);
        assert_eq!(check().unwrap(), StoredRelease::Complete);
        let executable = release.join(STORED_EXECUTABLE);
        // An entry for this user changes nothing.
        let user = Command::new("id").arg("-un").output().unwrap().stdout;
        let user = format!(
            "user:{} allow write",
            String::from_utf8(user).unwrap().trim()
        );
        chmod(&["+a".as_ref(), user.as_ref(), executable.as_os_str()]);
        assert_eq!(check().unwrap(), StoredRelease::Complete);
        for (entry, path) in [
            ("everyone allow write", &executable),
            ("group:staff allow write", &executable),
            ("everyone allow add_file,delete_child", &release),
        ] {
            chmod(&["+a".as_ref(), entry.as_ref(), path.as_os_str()]);
            let error = check().unwrap_err().to_string();
            assert!(error.contains("access control list"), "{entry}: {error}");
            assert!(!error.contains("inherited"), "{entry}: {error}");
            chmod(&["-N".as_ref(), path.as_os_str()]);
            assert_eq!(check().unwrap(), StoredRelease::Complete);
        }
        // An entry only for what is created later gives no access to the
        // directories or to what they already hold.
        let inherited =
            "everyone allow add_file,delete_child,file_inherit,directory_inherit,only_inherit";
        for directory in [&store, &release] {
            chmod(&["+a".as_ref(), inherited.as_ref(), directory.as_os_str()]);
        }
        assert_eq!(check().unwrap(), StoredRelease::Complete);
    }

    #[test]
    fn release_fetches_reject_plain_http() {
        let error = ReleaseClient::new(FetchMode::BackgroundCheck)
            .fetch("http://127.0.0.1:1/release", MAX_MANIFEST_BYTES)
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<ureq::Error>(),
            Some(ureq::Error::RequireHttpsOnly(_))
        ));
    }
}
