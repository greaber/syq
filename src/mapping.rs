//! Mapping manifest parsing shared by the planner and restricted authorizer.

mod metadata;
pub(crate) use metadata::Metadata;

use crate::completion_details::display_bytes as display;
use crate::proto::{Kind, PathBytes};
use anyhow::{bail, Context, Result};

/// One parsed `--mapping` manifest entry.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct ManifestEntry {
    #[serde(with = "key")]
    pub src: PathBytes,
    #[serde(with = "key")]
    pub dst: PathBytes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<DeclaredKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<crate::hashing::Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Metadata>,
    /// The size the mapping gives for the source, and S3's modification
    /// time for it in Unix seconds. A copy between buckets plans from them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub s3_last_modified: Option<i64>,
}

// Only service-to-service copies serialize the parsed entry. Both paths
// have passed the storage key checks, so they can travel as JSON strings.
mod key {
    use serde::{Deserialize, Deserializer, Serializer};
    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(std::str::from_utf8(bytes).map_err(serde::ser::Error::custom)?)
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        Ok(String::deserialize(d)?.into_bytes())
    }
}

/// The manifest's `kind` field: disambiguation of the request, not a
/// precondition. A mismatch fails that entry the way a missing source does.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) enum DeclaredKind {
    File,
    Dir,
    Symlink,
    Special,
}

impl DeclaredKind {
    pub(crate) fn matches(self, kind: Kind) -> bool {
        match self {
            DeclaredKind::File => kind == Kind::File,
            DeclaredKind::Dir => kind == Kind::Dir,
            DeclaredKind::Symlink => kind == Kind::Symlink,
            DeclaredKind::Special => matches!(
                kind,
                Kind::Fifo | Kind::Socket | Kind::CharDev | Kind::BlockDev
            ),
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            DeclaredKind::File => "file",
            DeclaredKind::Dir => "dir",
            DeclaredKind::Symlink => "symlink",
            DeclaredKind::Special => "special",
        }
    }
}

/// Typed wire fields shared by pathname and live-stream mappings.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WirePath {
    encoding: String,
    value: String,
    #[serde(default)]
    #[allow(dead_code)]
    display: Option<String>,
}
impl WirePath {
    pub(crate) fn decode(self, which: &str) -> Result<PathBytes> {
        let bytes = self.into_bytes(which)?;
        validate_manifest_path(&bytes, which)?;
        Ok(bytes)
    }

    pub(crate) fn into_bytes(self, which: &str) -> Result<PathBytes> {
        use base64::Engine as _;
        let bytes = match self.encoding.as_str() {
            "utf-8" => self.value.into_bytes(),
            "base64" => base64::engine::general_purpose::STANDARD
                .decode(self.value.as_bytes())
                .map_err(|e| anyhow::anyhow!("{which}: invalid base64 path: {e}"))?,
            other => bail!("{which}: unknown path encoding {other:?}"),
        };
        Ok(bytes)
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireEntry<P> {
    pub src: P,
    pub dst: P,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    pub expected_hash: Option<crate::hashing::Digest>,
    #[serde(default)]
    pub metadata: Option<Metadata>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    #[allow(dead_code)]
    mtime: Option<i64>,
    #[serde(default)]
    pub s3_last_modified: Option<i64>,
}
impl<P> WireEntry<P> {
    pub(crate) fn validate(&self) -> Result<Option<DeclaredKind>> {
        let kind = match self.kind.as_deref() {
            None => None,
            Some("file") => Some(DeclaredKind::File),
            Some("dir") => Some(DeclaredKind::Dir),
            Some("symlink") => Some(DeclaredKind::Symlink),
            Some("special") => Some(DeclaredKind::Special),
            Some(other) => bail!("unknown kind {other:?}"),
        };
        if let Some(metadata) = &self.metadata {
            metadata.validate()?;
            if matches!(kind, Some(DeclaredKind::Symlink)) {
                metadata.validate_kind(Kind::Symlink)?;
            }
        }
        if let Some(digest) = &self.expected_hash {
            digest.validate()?;
            if kind.is_some_and(|kind| !matches!(kind, DeclaredKind::File)) {
                bail!("expected_hash requires a regular file");
            }
        }
        Ok(kind)
    }
}
pub(crate) fn parse_manifest_entry(text: &str) -> Result<ManifestEntry> {
    let entry: WireEntry<WirePath> = serde_json::from_str(text)?;
    let kind = entry.validate()?;
    Ok(ManifestEntry {
        src: entry.src.decode("src")?,
        dst: entry.dst.decode("dst")?,
        kind,
        expected_hash: entry.expected_hash,
        metadata: entry.metadata,
        size: entry.size,
        s3_last_modified: entry.s3_last_modified,
    })
}

/// A mapping read one entry at a time, for a copy that plans as it reads.
/// It holds one line, of at most [`CHUNK_BYTES`]: no entry `syq map` writes
/// comes near that, and input that never ends a line cannot fill memory.
pub(crate) struct Reader<R> {
    input: R,
    line: Vec<u8>,
    number: u64,
    /// Bytes of the lines read so far.
    pub bytes: u64,
}

impl<R: std::io::BufRead> Reader<R> {
    pub(crate) fn new(input: R) -> Self {
        Self {
            input,
            line: Vec::new(),
            number: 0,
            bytes: 0,
        }
    }

    /// The next entry with its line number, or `None` at the end. Blank
    /// lines are passed over, as [`read_mapping_manifest`] passes them.
    pub(crate) fn next(&mut self) -> Result<Option<(u64, ManifestEntry)>> {
        use std::io::{BufRead as _, Read as _};
        loop {
            self.line.clear();
            let read = (&mut self.input)
                .take(CHUNK_BYTES as u64 + 1)
                .read_until(b'\n', &mut self.line)
                .map_err(|e| anyhow::anyhow!("--mapping: read: {e}"))?;
            if read == 0 {
                return Ok(None);
            }
            self.number += 1;
            self.bytes += read as u64;
            let number = self.number;
            if read > CHUNK_BYTES {
                bail!("--mapping line {number}: line exceeds 1 MiB");
            }
            let text = std::str::from_utf8(&self.line)
                .map_err(|_| anyhow::anyhow!("--mapping line {number}: line is not valid UTF-8"))?
                .trim_end_matches('\n')
                .trim_end_matches('\r');
            if text.is_empty() {
                continue;
            }
            let entry = parse_manifest_entry(text)
                .map_err(|e| anyhow::anyhow!("--mapping line {number}: {e}"))?;
            return Ok(Some((number, entry)));
        }
    }
}

pub(crate) fn validate_manifest_path(path: &[u8], which: &str) -> Result<()> {
    if path.is_empty() {
        bail!("{which} path is empty");
    }
    if path[0] == b'/' {
        bail!(
            "{which} path {:?} is absolute; mapping entries are root-relative",
            String::from_utf8_lossy(path)
        );
    }
    if path.contains(&0) {
        bail!("{which} path contains NUL");
    }
    for component in path.split(|&byte| byte == b'/') {
        if component.is_empty() || component == b"." || component == b".." {
            bail!(
                "{which} path {:?} contains an empty, `.`, or `..` component",
                String::from_utf8_lossy(path)
            );
        }
    }
    Ok(())
}

/// Immutable input shared by authorization and remote coordination. Bounds
/// are checked while parsing, but enforced only when selecting a restricted
/// receiver; ordinary mappings do not acquire new size limits.
#[derive(Clone, Debug)]
pub(crate) struct Input {
    pub contents: Vec<u8>,
    restricted_bounds_error: Option<String>,
}

impl Input {
    pub(crate) fn validate_restricted_bounds(&self) -> Result<()> {
        if let Some(error) = &self.restricted_bounds_error {
            bail!("{error}");
        }
        Ok(())
    }

    pub(crate) fn authorization(&self) -> Result<Authorization> {
        self.validate_restricted_bounds()?;
        Ok(Authorization::from_contents(&self.contents))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedManifest {
    pub input: Input,
    pub entries: Vec<(u64, ManifestEntry)>,
}

/// Phase-1 manifest read for `--mapping`: parse every line and run the
/// parse-level preflight (duplicate destinations; an entry whose destination
/// is a strict ancestor of another entry's destination must not declare a
/// non-directory kind) before anything is written. Whether an undeclared
/// ancestor really is a directory is only knowable from the source and is
/// checked during execution.
pub(crate) fn read_mapping_manifest(contents: Vec<u8>) -> Result<ParsedManifest> {
    use std::io::BufRead;
    let mut reader = std::io::Cursor::new(&contents);
    let mut restricted_bounds_error = None;
    let mut entries: Vec<(u64, ManifestEntry)> = Vec::new();
    let mut line_number = 0u64;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| anyhow::anyhow!("--mapping: read: {e}"))?;
        if n == 0 {
            break;
        }
        line_number += 1;
        if n > CHUNK_BYTES && restricted_bounds_error.is_none() {
            restricted_bounds_error = Some(format!(
                "--mapping line {line_number}: restricted mapping line exceeds 1 MiB"
            ));
        }
        let text = line.trim_end_matches('\n').trim_end_matches('\r');
        if text.is_empty() {
            continue;
        }
        let entry = parse_manifest_entry(text)
            .map_err(|e| anyhow::anyhow!("--mapping line {line_number}: {e}"))?;
        if entry.dst.len() > crate::delegation::MAX_PATH_BYTES && restricted_bounds_error.is_none()
        {
            restricted_bounds_error = Some(format!(
                "--mapping line {line_number}: restricted mapping destination exceeds {} bytes",
                crate::delegation::MAX_PATH_BYTES
            ));
        }
        entries.push((line_number, entry));
    }
    parsed_manifest(contents, entries, restricted_bounds_error)
}

pub(crate) fn validate_destinations<'a>(
    entries: impl IntoIterator<Item = (u64, &'a [u8], Option<DeclaredKind>)>,
) -> Result<()> {
    let mut declared = std::collections::HashMap::new();
    for (line, path, kind) in entries {
        if declared.insert(path, (line, kind)).is_some() {
            bail!("--mapping line {line}: duplicate destination {} (duplicate entries are errors; deduplicate in the generator)", display(path));
        }
    }
    for (&path, &(line, _)) in &declared {
        for (i, &byte) in path.iter().enumerate() {
            if byte != b'/' {
                continue;
            }
            if let Some((_, kind)) = declared.get(&path[..i]) {
                if let Some(kind) = kind.filter(|kind| !matches!(kind, DeclaredKind::Dir)) {
                    bail!("--mapping line {line}: destination ancestor {} of {} is mapped with kind {:?}, not dir", display(&path[..i]), display(path), kind.label());
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn parsed_manifest(
    contents: Vec<u8>,
    entries: Vec<(u64, ManifestEntry)>,
    restricted_bounds_error: Option<String>,
) -> Result<ParsedManifest> {
    validate_destinations(
        entries
            .iter()
            .map(|(line, entry)| (*line, entry.dst.as_slice(), entry.kind)),
    )?;
    Ok(ParsedManifest {
        input: Input {
            contents,
            restricted_bounds_error,
        },
        entries,
    })
}

/// A named mapping may be reopened by its owner. An inherited descriptor
/// supplies exactly one stream, even when it points at a regular file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MappingInput {
    Path(Vec<u8>),
    Descriptor(crate::cli::InputFd),
    /// Validated entries on the session with the machine running the
    /// command. The digest distinguishes named inputs for resume.
    Remote([u8; 32]),
}

impl MappingInput {
    pub(crate) fn checkpoint_key(&self) -> &[u8] {
        match self {
            Self::Descriptor(_) => b"-",
            Self::Path(path) if path == b"-" => b"./-",
            Self::Path(path) => path,
            Self::Remote(key) => key,
        }
    }
}

/// Reuse an already validated in-process mapping without a JSON round trip.
pub(crate) fn load(args: &crate::cli::Args) -> Result<std::sync::Arc<ParsedManifest>> {
    if let Some(parsed) = &args.mapping.parsed {
        return Ok(parsed.clone());
    }
    let contents = read_input(args)?;
    Ok(std::sync::Arc::new(read_mapping_manifest(contents)?))
}

/// Read a whole mapping for an ordinary copy or one with stream callbacks.
pub(crate) fn read_input(args: &crate::cli::Args) -> Result<Vec<u8>> {
    use std::io::Read;
    let input = args.mapping.input.as_ref().context("missing mapping")?;
    let path = match input {
        MappingInput::Remote(_) => bail!("a remote storage mapping needs its signing session"),
        MappingInput::Descriptor(fd) => {
            return fd
                .read()
                .with_context(|| format!("cannot read --mapping-fd {}", fd.0))
        }
        MappingInput::Path(path) => path,
    };
    let context = || {
        format!(
            "cannot read --mapping {}",
            crate::output::display_name(path)
        )
    };
    let mut contents = Vec::new();
    crate::fsops::open_operator_file_read(
        path,
        if args.native.follow {
            crate::proto::OperatorSymlinkPolicy::FollowAll
        } else {
            crate::proto::OperatorSymlinkPolicy::Refuse
        },
    )
    .with_context(context)?
    .read_to_end(&mut contents)
    .with_context(context)?;
    Ok(contents)
}

/// The exact manifest authorized by the invoking/receiving machine. Contents
/// travel separately so manifest size does not consume the signed grant budget.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Authorization {
    pub bytes: u64,
    pub digest: [u8; 32],
}

impl Authorization {
    pub(crate) fn from_contents(contents: &[u8]) -> Self {
        Self {
            bytes: contents.len() as u64,
            digest: *blake3::hash(contents).as_bytes(),
        }
    }
}

/// Destination entries are exact, including explicitly listed directories.
/// Ancestors only authorize directory creation, never arbitrary child paths.
#[derive(Debug)]
pub(crate) struct Permissions {
    expected_hashes: std::collections::HashMap<PathBytes, crate::hashing::Digest>,
    /// The metadata entries set explicitly, which the receiver applies when
    /// a request carries exactly these values.
    metadata: std::collections::HashMap<PathBytes, Metadata>,
    entries: std::collections::HashMap<PathBytes, Option<DeclaredKind>>,
    parents: std::collections::HashSet<PathBytes>,
}

impl Permissions {
    fn new() -> Self {
        Self {
            expected_hashes: Default::default(),
            metadata: Default::default(),
            entries: Default::default(),
            parents: [Vec::new()].into(),
        }
    }

    fn insert(&mut self, entry: ManifestEntry, max_entries: u64) -> Result<()> {
        // The grant's absolute paths already have this bound. Apply it before
        // expanding ancestor paths, whose total storage grows with depth.
        if entry.dst.len() > crate::delegation::MAX_PATH_BYTES {
            bail!(
                "restricted mapping destination exceeds {} bytes",
                crate::delegation::MAX_PATH_BYTES
            );
        }
        if self.entries.contains_key(&entry.dst) {
            bail!("duplicate mapping destination {}", display(&entry.dst));
        }
        if entry
            .kind
            .is_some_and(|kind| !matches!(kind, DeclaredKind::Dir))
            && self.parents.contains(&entry.dst)
        {
            bail!("mapping destination ancestor is not a directory");
        }
        for (i, byte) in entry.dst.iter().enumerate() {
            if *byte == b'/' {
                let parent = &entry.dst[..i];
                if self
                    .entries
                    .get(parent)
                    .is_some_and(|kind| kind.is_some_and(|kind| !matches!(kind, DeclaredKind::Dir)))
                {
                    bail!("mapping destination ancestor is not a directory");
                }
                if !self.entries.contains_key(parent) {
                    self.parents.insert(parent.to_vec());
                    self.check_limit(max_entries)?;
                }
            }
        }
        self.parents.remove(&entry.dst);
        if let Some(expected) = entry.expected_hash {
            self.expected_hashes.insert(entry.dst.clone(), expected);
        }
        if let Some(metadata) = entry.metadata {
            self.metadata.insert(entry.dst.clone(), metadata);
        }
        self.entries.insert(entry.dst, entry.kind);
        self.check_limit(max_entries)
    }

    fn check_limit(&self, max_entries: u64) -> Result<()> {
        if (self.entries.len() + self.parents.len()) as u64 > max_entries {
            bail!("mapping exceeds the signed destination entry limit");
        }
        Ok(())
    }

    pub(crate) fn allows(&self, path: &[u8], directory: Option<bool>) -> bool {
        self.entries.contains_key(path) || (directory != Some(false) && self.parents.contains(path))
    }

    pub(crate) fn implicit_directory(&self, path: &[u8]) -> bool {
        self.parents.contains(path)
    }

    /// The metadata the entry at `path` sets explicitly.
    pub(crate) fn metadata(&self, path: &[u8]) -> Option<&Metadata> {
        self.metadata.get(path)
    }
}

#[derive(Debug)]
pub(crate) struct Admission {
    authorization: Authorization,
    received: u64,
    hasher: blake3::Hasher,
    line: Vec<u8>,
    max_entries: u64,
    pending: Option<Permissions>,
    permissions: Option<Permissions>,
}

impl Admission {
    pub(crate) fn new(authorization: Authorization, max_entries: u64) -> Self {
        Self {
            authorization,
            received: 0,
            hasher: blake3::Hasher::new(),
            line: Vec::new(),
            max_entries,
            pending: Some(Permissions::new()),
            permissions: None,
        }
    }

    fn finish_line(&mut self) -> Result<()> {
        let text = std::str::from_utf8(&self.line)?
            .trim_end_matches('\n')
            .trim_end_matches('\r');
        if !text.is_empty() {
            self.pending
                .as_mut()
                .context("mapping admission is closed")?
                .insert(parse_manifest_entry(text)?, self.max_entries)?;
        }
        self.line.clear();
        Ok(())
    }

    pub(crate) fn append(&mut self, offset: u64, data: &[u8], finish: bool) -> Result<()> {
        if self.pending.is_none() {
            bail!("mapping admission is already closed");
        }
        let result = (|| {
            if offset != self.received {
                bail!("mapping chunk is out of order");
            }
            if data.len() > CHUNK_BYTES {
                bail!("mapping chunk exceeds size limit");
            }
            let end = offset
                .checked_add(data.len() as u64)
                .context("mapping length overflow")?;
            if end > self.authorization.bytes {
                bail!("mapping exceeds its signed length");
            }
            // Keep only one bounded line and the destination index. Even a
            // signed manifest cannot bypass the receiver's entry budget or
            // consume memory proportional to unbounded source/display fields.
            for part in data.split_inclusive(|byte| *byte == b'\n') {
                if self.line.len() + part.len() > CHUNK_BYTES {
                    bail!("restricted mapping line exceeds 1 MiB");
                }
                self.line.extend_from_slice(part);
                if part.ends_with(b"\n") {
                    self.finish_line()?;
                }
            }
            self.hasher.update(data);
            self.received = end;
            if finish {
                if self.received != self.authorization.bytes
                    || self.hasher.finalize().as_bytes() != &self.authorization.digest
                {
                    bail!("mapping does not match the signed manifest");
                }
                self.finish_line()?;
                self.permissions = self.pending.take();
                self.line = Vec::new();
            }
            Ok(())
        })();
        if result.is_err() {
            self.pending = None;
            self.line = Vec::new();
        }
        result
    }

    pub(crate) fn expected_hash(&self, path: &[u8]) -> Result<Option<&crate::hashing::Digest>> {
        Ok(self.permissions()?.expected_hashes.get(path))
    }

    pub(crate) fn permissions(&self) -> Result<&Permissions> {
        self.permissions
            .as_ref()
            .context("the signed mapping must be verified before filesystem access")
    }
}

pub(crate) const CHUNK_BYTES: usize = 1024 * 1024;

pub(crate) fn send(contents: &[u8], connection: &mut dyn crate::conn::Conn) -> Result<()> {
    let mut offset = 0;
    loop {
        let end = (offset + CHUNK_BYTES).min(contents.len());
        let finish = end == contents.len();
        crate::conn::ok(
            connection.call(crate::proto::Request::MappingChunk {
                offset: offset as u64,
                data: contents[offset..end].to_vec(),
                finish,
            })?,
            "admit mapping manifest",
        )?;
        if finish {
            return Ok(());
        }
        offset = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(src: &str, dst: &str) -> String {
        format!(
            r#"{{"src":{{"encoding":"utf-8","value":"{src}"}},"dst":{{"encoding":"utf-8","value":"{dst}"}}}}
"#
        )
    }

    #[test]
    fn old_expected_digest_field_is_rejected() {
        let old = r#"{"src":{"encoding":"utf-8","value":"a"},"dst":{"encoding":"utf-8","value":"b"},"expected_digest":{"algorithm":"md5","value":"900150983cd24fb0d6963f7d28e17f72"}}"#;
        assert!(parse_manifest_entry(old)
            .unwrap_err()
            .to_string()
            .contains("unknown field `expected_digest`"));
    }

    #[test]
    fn a_reader_takes_one_entry_at_a_time_and_carries_what_a_copy_plans_from() {
        let sized = r#"{"src":{"encoding":"utf-8","value":"a"},"dst":{"encoding":"utf-8","value":"b"},"size":7,"mtime":3,"s3_last_modified":1700000000}"#;
        let parsed = parse_manifest_entry(sized).unwrap();
        assert_eq!(
            (parsed.size, parsed.s3_last_modified),
            (Some(7), Some(1700000000))
        );
        let plain = parse_manifest_entry(entry("a", "b").trim_end()).unwrap();
        assert_eq!((plain.size, plain.s3_last_modified), (None, None));

        // Blank lines and either line ending are passed over; a last line
        // needs no newline.
        let text = format!("\n{}\r\n\r\n{sized}", entry("a", "c").trim_end());
        let mut reader = Reader::new(std::io::Cursor::new(text.as_bytes()));
        let (line, first) = reader.next().unwrap().unwrap();
        assert_eq!((line, first.dst.as_slice()), (2, &b"c"[..]));
        let (line, second) = reader.next().unwrap().unwrap();
        assert_eq!((line, second.size), (4, Some(7)));
        assert!(reader.next().unwrap().is_none());
        assert_eq!(reader.bytes, text.len() as u64);

        let mut reader = Reader::new(std::io::Cursor::new(&b"\n{\n"[..]));
        let error = reader.next().unwrap_err().to_string();
        assert!(error.starts_with("--mapping line 2: "), "{error}");
        let mut reader = Reader::new(std::io::Cursor::new(&b"\xff\n"[..]));
        assert_eq!(
            reader.next().unwrap_err().to_string(),
            "--mapping line 1: line is not valid UTF-8"
        );
    }

    #[test]
    fn a_reader_holds_no_line_longer_than_a_chunk() {
        // A line of exactly the limit, its newline included, is read.
        let base = entry("s", "d");
        let base = base.trim_end();
        let fits = format!("{base}{}\n", " ".repeat(CHUNK_BYTES - base.len() - 1));
        assert_eq!(fits.len(), CHUNK_BYTES);
        let mut reader = Reader::new(std::io::Cursor::new(fits.as_bytes()));
        assert!(reader.next().unwrap().is_some());
        // One byte more is refused, and input that never ends a line is
        // refused once that much of it has been read.
        let long = format!("{base}{}\n", " ".repeat(CHUNK_BYTES - base.len()));
        let mut reader = Reader::new(std::io::Cursor::new(long.as_bytes()));
        assert_eq!(
            reader.next().unwrap_err().to_string(),
            "--mapping line 1: line exceeds 1 MiB"
        );
        let endless = std::io::BufReader::new(std::io::repeat(b'x'));
        let mut reader = Reader::new(endless);
        assert_eq!(
            reader.next().unwrap_err().to_string(),
            "--mapping line 1: line exceeds 1 MiB"
        );
        assert!(reader.line.capacity() <= 4 * CHUNK_BYTES);
    }

    #[test]
    fn mapping_preflight_mirrors_receiver_bounds_with_line_numbers() {
        for contents in [
            "\n".to_owned() + &entry("a", &"d".repeat(crate::delegation::MAX_PATH_BYTES + 1)),
            "\n".to_owned() + &entry(&"s".repeat(CHUNK_BYTES), "d"),
            "\n".to_owned() + &"\r".repeat(CHUNK_BYTES + 1),
        ] {
            // Ordinary parsing still accepts these inputs. Only restricted
            // authorization enforces the receiver bounds, before signing.
            let parsed = read_mapping_manifest(contents.as_bytes().to_vec()).unwrap();
            let error = parsed.input.authorization().unwrap_err().to_string();
            assert!(error.contains("--mapping line 2:"), "{error}");
            let mut admission =
                Admission::new(Authorization::from_contents(contents.as_bytes()), 10000);
            let result: Result<()> = contents
                .as_bytes()
                .chunks(CHUNK_BYTES)
                .enumerate()
                .try_for_each(|(i, chunk)| {
                    admission.append(
                        (i * CHUNK_BYTES) as u64,
                        chunk,
                        (i + 1) * CHUNK_BYTES >= contents.len(),
                    )
                });
            assert!(result.is_err());
        }
        for ending in ["", "\n", "\r\n"] {
            let base = entry("s", &"d".repeat(crate::delegation::MAX_PATH_BYTES));
            let base = base.trim_end();
            let contents = format!(
                "{base}{}{ending}",
                " ".repeat(CHUNK_BYTES - base.len() - ending.len())
            );
            let parsed = read_mapping_manifest(contents.as_bytes().to_vec()).unwrap();
            let mut admission = Admission::new(parsed.input.authorization().unwrap(), 10000);
            admission.append(0, contents.as_bytes(), true).unwrap();
            assert_eq!(parsed.entries.len(), 1);
        }
    }

    #[test]
    fn signed_mapping_admits_large_manifests_and_exact_destinations() {
        let contents: String = (0..12_000)
            .map(|i| entry("source", &format!("nested/file-{i}")))
            .collect();
        assert!(contents.len() > CHUNK_BYTES);
        let mut admission =
            Admission::new(Authorization::from_contents(contents.as_bytes()), 20_000);
        assert!(admission.permissions().is_err());
        let chunks: Vec<_> = contents.as_bytes().chunks(CHUNK_BYTES).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            admission
                .append((i * CHUNK_BYTES) as u64, chunk, i + 1 == chunks.len())
                .unwrap();
        }
        let permissions = admission.permissions().unwrap();
        assert!(permissions.allows(b"nested/file-11999", Some(false)));
        assert!(permissions.allows(b"nested", Some(true)));
        assert!(!permissions.allows(b"nested", Some(false)));
        assert!(!permissions.allows(b"nested/unlisted", Some(false)));
        assert!(!permissions.allows(b"nested/file-1/child", Some(true)));
        assert!(admission.append(0, b"", true).is_err());
    }

    #[test]
    fn signed_mapping_rejects_changed_truncated_reordered_and_excess_input() {
        let contents = entry("source", "destination");
        let authorization = Authorization::from_contents(contents.as_bytes());
        let mut admission = Admission::new(authorization.clone(), 10);
        assert!(admission.append(1, contents.as_bytes(), true).is_err());
        assert!(admission.append(0, contents.as_bytes(), true).is_err());
        let mut admission = Admission::new(authorization.clone(), 10);
        assert!(admission
            .append(0, &contents.as_bytes()[..10], true)
            .is_err());
        let mut admission = Admission::new(authorization.clone(), 10);
        let altered = contents.replace("source", "forged");
        assert!(admission.append(0, altered.as_bytes(), true).is_err());
        let mut admission = Admission::new(authorization, 10);
        assert!(admission
            .append(0, (contents + "extra").as_bytes(), true)
            .is_err());
        assert!(admission.permissions().is_err());
    }

    #[test]
    fn signed_mapping_bounds_index_and_line_memory() {
        let contents = entry("a", "parent/one") + &entry("b", "parent/two");
        let mut admission = Admission::new(Authorization::from_contents(contents.as_bytes()), 3);
        assert!(admission.append(0, contents.as_bytes(), true).is_err());
        assert!(admission.permissions().is_err());
        let long_path = entry("a", &format!("{}z", "a/".repeat(2500)));
        let mut admission =
            Admission::new(Authorization::from_contents(long_path.as_bytes()), 10_000);
        assert!(admission.append(0, long_path.as_bytes(), true).is_err());
        assert!(admission.permissions().is_err());
        let oversized = vec![b' '; CHUNK_BYTES + 1];
        let mut admission = Admission::new(Authorization::from_contents(&oversized), 10);
        admission
            .append(0, &oversized[..CHUNK_BYTES], false)
            .unwrap();
        assert!(admission
            .append(CHUNK_BYTES as u64, &oversized[CHUNK_BYTES..], true)
            .is_err());
        assert!(admission.permissions().is_err());
        for contents in [
            entry("a", "parent/child")
                + &entry("b", "parent").replace("}}", "},\"kind\":\"file\"}"),
            entry("b", "parent").replace("}}", "},\"kind\":\"file\"}")
                + &entry("a", "parent/child"),
        ] {
            let mut admission =
                Admission::new(Authorization::from_contents(contents.as_bytes()), 10);
            assert!(admission.append(0, contents.as_bytes(), true).is_err());
            assert!(admission.permissions().is_err());
        }
    }

    #[test]
    fn signed_mapping_validation_precedes_any_permissions() {
        for contents in [
            entry("a", "../escape"),
            entry("a", "/absolute"),
            entry("a", "x") + &entry("b", "x"),
            "{truncated".into(),
        ] {
            let mut admission =
                Admission::new(Authorization::from_contents(contents.as_bytes()), 20_000);
            assert!(admission.append(0, contents.as_bytes(), true).is_err());
            assert!(admission.permissions().is_err());
        }
        let mut admission = Admission::new(Authorization::from_contents(b""), 10);
        admission.append(0, b"", true).unwrap();
        let permissions = admission.permissions().unwrap();
        assert!(permissions.allows(b"", Some(true)));
        assert!(!permissions.allows(b"anything", Some(false)));
    }
}
