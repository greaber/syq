//! Local tree comparison and versioned, optionally signed integrity manifests.
use crate::completion_details::display_bytes;
use crate::fsops::join;
use crate::hashing::{Digest, HashAlgorithm};
use crate::proto::OperatorSymlinkPolicy;
use crate::rooted::{
    root_metadata_from_std, OperatorFinalComponent, OperatorResolver, PinnedPath, RelativePath,
    Root, RootMetadata,
};
use anyhow::{ensure, Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser};
use serde::{Deserialize, Serialize};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub(crate) const DIFF_ABOUT: &str = "Compare two local files or directory trees";
pub(crate) const VERIFY_ABOUT: &str = "Create or check a local file integrity manifest";
const NAMESPACE: &str = "syq-manifest-v1@syq";

#[derive(Parser)]
#[command(name = "syq diff", bin_name = "syq diff", about = DIFF_ABOUT, version = crate::identity::version())]
struct Diff {
    /// Local file or tree used as the baseline
    left: PathBuf,
    /// Local file or tree to compare against the baseline
    right: PathBuf,
    /// Compare regular files by content (BLAKE3 by default)
    #[arg(long)]
    hash: bool,
    /// Hash algorithm for content comparison
    #[arg(long, requires = "hash")]
    hash_algo: Option<ManifestHash>,
    /// Also compare Unix permission bits
    #[arg(long)]
    metadata: bool,
    /// Print one JSON record per difference or scan error
    #[arg(long)]
    json: bool,
}

#[derive(Parser)]
#[command(name = "syq verify", bin_name = "syq verify", about = VERIFY_ABOUT, version = crate::identity::version())]
struct Verify {
    /// Manifest to check, or to create with --write
    manifest: PathBuf,
    /// Local file, directory, or symlink to inspect
    root: PathBuf,
    /// Create a new manifest outside the tree
    #[arg(long)]
    write: bool,
    /// Hash algorithm for the new manifest (default blake3)
    #[arg(long, requires = "write")]
    hash_algo: Option<ManifestHash>,
    /// Allow entries absent from the manifest
    #[arg(long, conflicts_with = "write")]
    allow_extra: bool,
    /// Sign with an unencrypted OpenSSH Ed25519 private key
    #[arg(long, requires = "write", value_name = "FILE")]
    sign_key: Option<PathBuf>,
    /// Require a signature from this OpenSSH Ed25519 public key or public-key file
    #[arg(long, conflicts_with = "write", value_name = "KEY")]
    verify_key: Option<OsString>,
}

pub(crate) fn diff_command() -> clap::Command {
    crate::help::configure(Diff::command().long_about("Compare two local files or directory trees. Exit 0 for a match, 1 for differences, or 2 for an error."))
}

pub(crate) fn verify_command() -> clap::Command {
    crate::help::configure(Verify::command().long_about("Create or check a local file integrity manifest. Exit 0 on success, 1 for differences, or 2 for a usage, I/O, manifest, or signature error."))
}

pub(crate) fn run(name: &str, argv: &[OsString]) -> Result<i32> {
    if name == "diff" {
        let options = Diff::from_arg_matches(&diff_command().try_get_matches_from(argv)?)?;
        let algorithm = options.hash.then(|| options.hash_algo.unwrap_or_default());
        let read = |side: &str, operand: &Path| -> Result<Tree> {
            let result = scan(operand, algorithm, None)
                .with_context(|| format!("reading {side} operand {operand:?}"));
            if let Err(error) = &result {
                if options.json {
                    let path = error.downcast_ref::<ScanPath>().map_or(&[][..], |p| &p.0);
                    let record = serde_json::json!({"kind":"error", "side":side,
                        "path":crate::results::tagged(path), "display":display_path(path),
                        "message":format!("{error:#}")});
                    crate::output::write_stdout(format_args!("{record}"))?;
                }
            }
            result
        };
        let left = read("left", &options.left)?;
        let right = read("right", &options.right)?;
        compare(
            &left,
            &right,
            algorithm,
            options.metadata,
            false,
            options.json,
        )
    } else {
        let options = Verify::from_arg_matches(&verify_command().try_get_matches_from(argv)?)?;
        local_operand(&options.manifest)?;
        if options.write {
            write_manifest(&options)?;
            Ok(0)
        } else {
            let bytes = fs::read(&options.manifest)
                .with_context(|| format!("read manifest {:?}", options.manifest))?;
            let payload = authenticated_payload(&bytes, options.verify_key.as_deref())?;
            let (algorithm, expected) = parse_manifest(payload)?;
            let actual = scan(&options.root, Some(algorithm), Some(&expected))
                .with_context(|| format!("reading root {:?}", options.root))?;
            compare(
                &expected,
                &actual,
                Some(algorithm),
                true,
                options.allow_extra,
                false,
            )
        }
    }
}

#[derive(Clone, Copy, Default, clap::ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ManifestHash {
    #[default]
    Blake3,
    Sha256,
}

impl From<ManifestHash> for HashAlgorithm {
    fn from(value: ManifestHash) -> Self {
        match value {
            ManifestHash::Blake3 => Self::Blake3,
            ManifestHash::Sha256 => Self::Sha256,
        }
    }
}

// Use the same lossless tagged paths as syq's mapping and result records.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "crate::mapping::WirePath")]
struct Bytes(Vec<u8>);

impl TryFrom<crate::mapping::WirePath> for Bytes {
    type Error = anyhow::Error;
    fn try_from(value: crate::mapping::WirePath) -> Result<Self> {
        Ok(Self(value.into_bytes("manifest")?))
    }
}

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        crate::results::tagged(&self.0).serialize(serializer)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    File,
    Dir,
    Symlink,
    // Observed when a special file replaces a manifest entry or is extra.
    #[serde(skip)]
    Special,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    kind: Kind,
    mode: u32,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<Bytes>,
    #[serde(skip)]
    mtime: (i64, u32),
}

impl Entry {
    fn from_metadata(meta: RootMetadata) -> Self {
        let kind = if meta.is_file() {
            Kind::File
        } else if meta.is_dir() {
            Kind::Dir
        } else if meta.is_symlink() {
            Kind::Symlink
        } else {
            Kind::Special
        };
        Self {
            kind,
            mode: meta.mode & 0o7777,
            size: if kind == Kind::Dir { 0 } else { meta.len },
            hash: None,
            target: None,
            mtime: (meta.mtime, meta.mtime_nsec),
        }
    }
}

fn hash_file(
    root: &Root,
    relative: &RelativePath,
    expected: RootMetadata,
    algorithm: ManifestHash,
) -> Result<String> {
    let mut file = root.open_regular_read(relative)?;
    let check = |file: &fs::File| -> Result<()> {
        ensure!(
            expected.same_except_access_time(root_metadata_from_std(&file.metadata()?)?),
            "file changed while hashing"
        );
        Ok(())
    };
    check(&file)?;
    let algorithm = HashAlgorithm::from(algorithm);
    let digest = algorithm.hash_reader(&mut file)?;
    check(&file)?;
    Ok(Digest::from_hash(algorithm, &digest).value)
}

type Tree = BTreeMap<Vec<u8>, Entry>;

fn display_path(path: &[u8]) -> String {
    if path.is_empty() {
        ".".into()
    } else {
        display_bytes(path)
    }
}

#[derive(Debug)]
struct ScanPath(Vec<u8>);
impl std::fmt::Display for ScanPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&display_path(&self.0))
    }
}

fn local_operand(path: &Path) -> Result<()> {
    // A colon before the first slash is rsync's remote operand syntax.
    let first = path
        .as_os_str()
        .as_bytes()
        .split(|&b| b == b'/')
        .next()
        .unwrap_or_default();
    ensure!(
        !first.contains(&b':'),
        "only local paths are supported: {path:?} (use ./ for a local name containing a colon)"
    );
    Ok(())
}

fn scan(operand: &Path, algorithm: Option<ManifestHash>, expected: Option<&Tree>) -> Result<Tree> {
    local_operand(operand)?;
    let selection = OperatorResolver::resolve_process(
        operand.as_os_str().as_bytes(),
        OperatorSymlinkPolicy::Refuse,
        OperatorFinalComponent::Entry {
            follow_symlink: false,
        },
        expected.is_some(),
        &mut Vec::new(),
    )?;
    // A named directory is its own authority boundary. A named leaf stays
    // relative to its pinned parent, but has the same logical root path "".
    let (parent, first, initial, _pin) = match selection {
        PinnedPath::Directory(dir) => {
            let meta = dir.metadata();
            (dir.into_parts().0, Vec::new(), meta, None)
        }
        PinnedPath::Leaf(leaf) => {
            let (dir, name, meta, pin) = leaf.into_parts();
            (dir, name.into_bytes(), meta, pin)
        }
        PinnedPath::Missing(_) => return Ok(Tree::new()),
        PinnedPath::OpenFile(_) => unreachable!("entry selection never follows a magic link"),
    };
    let root = Root::from_directory(parent)?;
    let mut tree = Tree::new();
    let mut pending = vec![(Vec::new(), initial)];
    while let Some((path, meta)) = pending.pop() {
        let relative = RelativePath::new(if path.is_empty() { &first } else { &path })?;
        let mut entry = Entry::from_metadata(meta);
        let at_path = || ScanPath(path.clone());
        // A change of type or an extra entry is already a difference. Never
        // open such a file or descend into such a directory during verification.
        if expected.is_none_or(|entries| entries.get(&path).is_some_and(|e| e.kind == entry.kind)) {
            match entry.kind {
                Kind::File => {
                    if let Some(algorithm) = algorithm {
                        entry.hash = Some(
                            hash_file(&root, &relative, meta, algorithm).with_context(at_path)?,
                        );
                    }
                }
                Kind::Dir => {
                    let dir = root
                        .open_directory_verified(&relative, meta)
                        .with_context(at_path)?;
                    for name in root.read_open_directory(&dir).with_context(at_path)? {
                        let child = join(&path, &name);
                        let metadata = root
                            .metadata_in_directory(&dir, &name)
                            .with_context(|| ScanPath(child.clone()))?;
                        pending.push((child, metadata));
                    }
                }
                Kind::Symlink => {
                    let target = root.read_link(&relative).with_context(at_path)?;
                    if !meta
                        .same_except_access_time(root.metadata(&relative).with_context(at_path)?)
                    {
                        return Err(anyhow::anyhow!("symlink changed while reading"))
                            .with_context(at_path);
                    }
                    entry.size = target.len() as u64;
                    entry.target = Some(Bytes(target));
                }
                Kind::Special => {
                    return Err(anyhow::anyhow!("unsupported file type")).with_context(at_path)
                }
            }
        }
        tree.insert(path, entry);
    }
    Ok(tree)
}

fn difference(
    left: Option<&Entry>,
    right: Option<&Entry>,
    hash: bool,
    metadata: bool,
) -> Option<&'static str> {
    let (left, right) = match (left, right) {
        (None, _) => return Some("added"),
        (_, None) => return Some("removed"),
        (Some(l), Some(r)) => (l, r),
    };
    if left.kind != right.kind {
        Some("type_changed")
    } else if left.size != right.size
        || left.target != right.target
        || (left.kind == Kind::File
            && if hash {
                left.hash != right.hash
            } else {
                left.mtime != right.mtime
            })
    {
        Some("modified")
    } else if metadata && left.mode != right.mode {
        Some("metadata_changed")
    } else {
        None
    }
}

fn compare(
    left: &Tree,
    right: &Tree,
    algorithm: Option<ManifestHash>,
    metadata: bool,
    allow_extra: bool,
    json: bool,
) -> Result<i32> {
    let mut count = 0usize;
    for path in left.keys().chain(right.keys()).collect::<BTreeSet<_>>() {
        let (l, r) = (left.get(path), right.get(path));
        let Some(kind) = difference(l, r, algorithm.is_some(), metadata) else {
            continue;
        };
        if allow_extra && l.is_none() {
            continue;
        }
        count += 1;
        let display = display_path(path);
        if json {
            let side = |entry: &Entry| {
                let mut value = serde_json::to_value(entry)?;
                if entry.kind == Kind::File {
                    value["mtime"] = serde_json::json!(entry.mtime.0);
                    value["mtime_nsec"] = serde_json::json!(entry.mtime.1);
                }
                Ok::<_, serde_json::Error>(value)
            };
            let record = serde_json::json!({"kind":kind,"path":crate::results::tagged(path),"display":display,
                "left":l.map(side).transpose()?, "right":r.map(side).transpose()?, "hash_algorithm":algorithm});
            crate::output::write_stdout(format_args!("{record}"))?;
        } else {
            crate::output::write_stdout(format_args!("{kind:16} {display}"))?;
        }
    }
    if !json {
        let noun = if count == 1 {
            "difference"
        } else {
            "differences"
        };
        crate::output::write_stdout(format_args!("{count} {noun}"))?;
    }
    Ok(i32::from(count != 0))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u32,
    hash_algorithm: ManifestHash,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    path: Bytes,
    #[serde(flatten)]
    entry: Entry,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    signature: String,
}

fn json_line(out: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}

fn write_manifest(options: &Verify) -> Result<()> {
    let algorithm = options.hash_algo.unwrap_or_default();
    let tree = scan(&options.root, Some(algorithm), None)
        .with_context(|| format!("reading root {:?}", options.root))?;
    let parent = options
        .manifest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if tree[&Vec::new()].kind == Kind::Dir {
        ensure!(
            !parent
                .canonicalize()?
                .starts_with(options.root.canonicalize()?),
            "write the manifest outside the tree it describes"
        );
    }
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    let header = Header {
        version: 1,
        hash_algorithm: algorithm,
    };
    let serialize = |out: &mut dyn Write| -> Result<()> {
        let mut out = std::io::BufWriter::new(out);
        json_line(&mut out, &header)?;
        for (path, entry) in tree {
            json_line(
                &mut out,
                &Row {
                    path: Bytes(path),
                    entry,
                },
            )?;
        }
        out.flush()?;
        Ok(())
    };
    if let Some(path) = &options.sign_key {
        let key = PrivateKey::read_openssh_file(path)
            .with_context(|| format!("read signing key {path:?}"))?;
        ensure!(
            key.algorithm() == Algorithm::Ed25519 && !key.is_encrypted(),
            "signing requires an unencrypted OpenSSH Ed25519 private key"
        );
        let mut payload = Vec::new();
        serialize(&mut payload)?;
        let signature = key
            .sign(NAMESPACE, HashAlg::Sha512, &payload)?
            .to_pem(LineEnding::LF)?;
        json_line(&mut output, &Signature { signature })?;
        output.write_all(&payload)?;
    } else {
        serialize(&mut output)?;
    }
    output
        .persist_noclobber(&options.manifest)
        .with_context(|| format!("create new manifest {:?}", options.manifest))?;
    Ok(())
}

fn trusted_key(value: &OsStr) -> Result<PublicKey> {
    let key = match value.to_str().filter(|s| s.starts_with("ssh-ed25519 ")) {
        Some(text) => PublicKey::from_openssh(text)?,
        None => PublicKey::read_openssh_file(Path::new(value))
            .with_context(|| format!("read verification key {value:?}"))?,
    };
    ensure!(
        key.algorithm() == Algorithm::Ed25519,
        "verification requires an OpenSSH Ed25519 public key"
    );
    Ok(key)
}

fn authenticated_payload<'a>(bytes: &'a [u8], key: Option<&OsStr>) -> Result<&'a [u8]> {
    let end = bytes
        .iter()
        .position(|&b| b == b'\n')
        .context("manifest header is incomplete")?;
    let Ok(record) = serde_json::from_slice::<Signature>(&bytes[..end]) else {
        ensure!(key.is_none(), "manifest has no valid signature");
        return Ok(bytes);
    };
    crate::delegation::validate_canonical_sshsig(record.signature.as_bytes())?;
    let signature = SshSig::from_pem(&record.signature).context("parse manifest signature")?;
    ensure!(
        signature.algorithm() == Algorithm::Ed25519,
        "manifest requires an Ed25519 signature"
    );
    ensure!(
        serde_json::to_vec(&record)? == bytes[..end],
        "noncanonical signature record"
    );
    let public = match key {
        Some(key) => trusted_key(key)?,
        None => PublicKey::from(signature.public_key().clone()),
    };
    let payload = &bytes[end + 1..];
    public
        .verify(NAMESPACE, payload, &signature)
        .context("verify manifest signature")?;
    Ok(payload)
}

fn parse_manifest(bytes: &[u8]) -> Result<(ManifestHash, Tree)> {
    let bytes = bytes
        .strip_suffix(b"\n")
        .context("incomplete manifest line")?;
    let mut lines = bytes.split(|&b| b == b'\n');
    let header: Header = serde_json::from_slice(lines.next().context("missing manifest header")?)?;
    ensure!(
        header.version == 1,
        "unsupported manifest version {}",
        header.version
    );
    let mut tree = Tree::new();
    for (i, line) in lines.enumerate() {
        let Row {
            path: Bytes(path),
            entry,
        } = serde_json::from_slice(line)
            .with_context(|| format!("invalid manifest entry on line {}", i + 2))?;
        let relative = RelativePath::new(&path)?;
        if !relative.is_empty() {
            let parent = relative.leaf()?.0;
            ensure!(
                tree.get(parent).is_some_and(|e| e.kind == Kind::Dir),
                "manifest path has no directory parent"
            );
        }
        ensure!(
            tree.last_key_value().is_none_or(|(last, _)| last < &path),
            "duplicate or out-of-order manifest path"
        );
        ensure!(entry.mode <= 0o7777, "invalid manifest mode");
        match entry.kind {
            Kind::Dir => ensure!(
                entry.size == 0 && entry.hash.is_none() && entry.target.is_none(),
                "invalid directory entry"
            ),
            Kind::File => {
                let hash = entry.hash.as_ref().context("missing file hash")?;
                Digest::new(header.hash_algorithm.into(), hash.clone())?;
                ensure!(
                    hash.bytes().all(|b| !b.is_ascii_uppercase()) && entry.target.is_none(),
                    "invalid file entry"
                );
            }
            Kind::Symlink => {
                let target = &entry.target.as_ref().context("missing symlink target")?.0;
                ensure!(
                    entry.hash.is_none()
                        && !target.is_empty()
                        && !target.contains(&0)
                        && entry.size == target.len() as u64,
                    "invalid symlink entry"
                );
            }
            Kind::Special => unreachable!("special files cannot be deserialized"),
        }
        tree.insert(path, entry);
    }
    ensure!(tree.contains_key(&Vec::new()), "manifest has no root entry");
    Ok((header.hash_algorithm, tree))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn dir(path: &str) -> Value {
        json!({"path":{"encoding":"utf-8","value":path}, "kind":"dir", "size":0, "mode":493})
    }

    fn manifest(rows: &[Value]) -> Vec<u8> {
        let mut bytes = br#"{"version":1,"hash_algorithm":"blake3"}"#.to_vec();
        bytes.push(b'\n');
        for entry in rows {
            json_line(&mut bytes, entry).unwrap();
        }
        bytes
    }

    #[test]
    fn manifest_requires_a_complete_sorted_tree_of_strict_relative_paths() {
        assert!(parse_manifest(&manifest(&[dir(""), dir("a"), dir("a/b")])).is_ok());
        for rows in [
            vec![],
            vec![dir("a")],
            vec![dir(""), dir("")],
            vec![dir(""), dir("b"), dir("a")],
            vec![dir(""), dir("missing/a")],
        ] {
            assert!(parse_manifest(&manifest(&rows)).is_err(), "{rows:?}");
        }
        for path in [
            "../escape",
            "/etc/passwd",
            "a/../b",
            "./x",
            "a//b",
            "a/",
            "a\0b",
        ] {
            assert!(
                parse_manifest(&manifest(&[dir(""), dir(path)])).is_err(),
                "{path:?}"
            );
        }
        let link = json!({"path":{"encoding":"utf-8","value":""},"kind":"symlink",
            "mode":511,"size":2,"target":{"encoding":"utf-8","value":".."}});
        assert!(parse_manifest(&manifest(&[link, dir("child")])).is_err());
    }

    #[test]
    fn manifest_rejects_malformed_records_before_comparing_files() {
        for (field, value) in [
            ("mode", json!(65535)),
            ("kind", json!("device")),
            ("size", json!(5)),
            ("hash", json!("bogus")),
            ("target", json!({"encoding":"utf-8","value":"a"})),
            ("typo", json!(123)),
            ("path", json!({"encoding":"base64","value":"?"})),
        ] {
            let mut row = dir("");
            row[field] = value;
            assert!(parse_manifest(&manifest(&[row])).is_err(), "{field}");
        }
        let mut file = dir("");
        file["kind"] = json!("file");
        assert!(parse_manifest(&manifest(&[file.clone()])).is_err());
        file["hash"] = json!("not a digest");
        assert!(parse_manifest(&manifest(&[file])).is_err());
        let valid = String::from_utf8(manifest(&[dir("")])).unwrap();
        for malformed in [
            valid.replace("blake3", "md5"),
            valid.replace("\"version\":1", "\"version\":2"),
            valid.trim_end().to_owned(),
        ] {
            assert!(parse_manifest(malformed.as_bytes()).is_err());
        }
    }
}
