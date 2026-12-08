//! `--s3-inventory`: the source's keys from an S3 Inventory report instead
//! of a listing of the bucket.
//!
//! A report is a `manifest.json` that names CSV data files, gzip-compressed
//! or not, without a header row: each row holds the fields the manifest's
//! `fileSchema` names, quoted, with the key URL-encoded. Rows of versions
//! other than the latest, and delete markers, are skipped. AWS does not sort
//! a report's rows by key, so the copy reads them in the files' order and
//! checks each destination object by itself.
//!
//! A manifest in a bucket names data files in that bucket. A local manifest
//! names data files beside it, by their file names, as a download of the
//! report's directories leaves them. Data files are read as a stream and
//! never written to disk.
use anyhow::{bail, Context, Result};
use std::io::{BufRead, Read};
use tokio::sync::mpsc;

/// Manifests are small; refuse anything far larger than any report needs.
const MANIFEST_LIMIT: u64 = 64 << 20;
/// The longest row read; a longer one is refused rather than held. A key is
/// at most 1,024 bytes, three times that URL-encoded.
const ROW_LIMIT: usize = 1 << 20;
/// Rows read ahead of the copy, in batches of [`BATCH`].
const BATCHES_AHEAD: usize = 4;
const BATCH: usize = 1000;

/// Where `--s3-inventory` finds its manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Location {
    Local(std::path::PathBuf),
    /// In a bucket of the source's storage service.
    Bucket {
        bucket: String,
        key: String,
    },
}

impl Location {
    /// `text` is `PREFIX://BUCKET/KEY`, with the prefix of the copy's source,
    /// or a local path.
    pub(crate) fn parse(text: &str, source_prefix: &str) -> Result<Self> {
        anyhow::ensure!(!text.is_empty(), "--s3-inventory needs a manifest");
        if !super::prefix::is_storage(text) {
            return Ok(Self::Local(text.into()));
        }
        let endpoint = super::prefix::Endpoint::parse(text)?;
        anyhow::ensure!(
            endpoint.prefix == source_prefix,
            "--s3-inventory must name a manifest in a bucket of the source's storage, {source_prefix}://BUCKET/KEY"
        );
        let key = endpoint
            .path
            .filter(|path| !path.is_empty())
            .context("--s3-inventory needs the key of the manifest, as in PREFIX://BUCKET/KEY")?;
        Ok(Self::Bucket {
            bucket: endpoint.bucket,
            key,
        })
    }
}

/// The columns of an inventory's rows that the copy reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Columns {
    count: usize,
    bucket: Option<usize>,
    key: usize,
    size: usize,
    latest: Option<usize>,
    delete_marker: Option<usize>,
    modified: Option<usize>,
}

#[derive(Clone, Debug)]
pub(super) struct Manifest {
    pub source_bucket: Option<String>,
    pub columns: Columns,
    /// The data files' keys.
    pub files: Vec<String>,
    /// What identifies this report for a copy's recovery record: the
    /// manifest's contents, which name each data file's MD5 checksum, and
    /// for a local report each data file's size and modification time, so
    /// that a replaced report starts a copy afresh.
    pub identity: Vec<u8>,
}

pub(super) fn parse_manifest(text: &[u8]) -> Result<Manifest> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        source_bucket: Option<String>,
        file_format: String,
        file_schema: String,
        files: Vec<File>,
    }
    #[derive(serde::Deserialize)]
    struct File {
        key: String,
    }
    let raw: Raw = serde_json::from_slice(text).context("read the S3 inventory manifest")?;
    if !raw.file_format.eq_ignore_ascii_case("csv") {
        bail!(
            "the S3 inventory is in {} format; syq reads CSV inventories",
            raw.file_format
        );
    }
    let names: Vec<&str> = raw.file_schema.split(',').map(str::trim).collect();
    let find = |name: &str| {
        names
            .iter()
            .position(|column| column.eq_ignore_ascii_case(name))
    };
    let columns = Columns {
        count: names.len(),
        bucket: find("Bucket"),
        key: find("Key").context("the S3 inventory's fileSchema has no Key field")?,
        size: find("Size").context(
            "the S3 inventory's fileSchema has no Size field; add Size to the inventory configuration",
        )?,
        latest: find("IsLatest"),
        delete_marker: find("IsDeleteMarker"),
        modified: find("LastModifiedDate"),
    };
    anyhow::ensure!(
        !raw.files.is_empty(),
        "the S3 inventory manifest lists no data files"
    );
    Ok(Manifest {
        source_bucket: raw.source_bucket,
        columns,
        files: raw.files.into_iter().map(|file| file.key).collect(),
        identity: blake3::hash(text).as_bytes().to_vec(),
    })
}

/// One current object of the inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Row {
    pub bucket: Option<String>,
    pub key: String,
    pub size: u64,
    pub last_modified: Option<(i64, u32)>,
}

/// The fields of one CSV line: each quoted, with `""` for a quote, or bare.
fn fields(line: &str) -> Result<Vec<String>> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        let mut field = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next() {
                    Some('"') if chars.peek() == Some(&'"') => {
                        chars.next();
                        field.push('"');
                    }
                    Some('"') => break,
                    Some(c) => field.push(c),
                    None => bail!("unterminated quoted field"),
                }
            }
            match chars.next() {
                Some(',') => {
                    fields.push(field);
                    continue;
                }
                None => {
                    fields.push(field);
                    return Ok(fields);
                }
                Some(c) => bail!("unexpected {c:?} after a quoted field"),
            }
        }
        loop {
            match chars.next() {
                Some(',') => break,
                Some('"') => bail!("a quote inside an unquoted field"),
                Some(c) => field.push(c),
                None => {
                    fields.push(field);
                    return Ok(fields);
                }
            }
        }
        fields.push(field);
    }
}

/// A key as an inventory writes it: URL-encoded, with `+` for a space.
fn decode_key(text: &str) -> Result<String> {
    Ok(
        percent_encoding::percent_decode_str(&text.replace('+', " "))
            .decode_utf8()
            .context("an S3 inventory key is not UTF-8")?
            .into_owned(),
    )
}

/// The row a CSV line holds, or `None` for an older version or a delete
/// marker.
pub(super) fn parse_row(line: &str, columns: &Columns) -> Result<Option<Row>> {
    let fields = fields(line)?;
    anyhow::ensure!(
        fields.len() == columns.count,
        "has {} fields where the manifest's fileSchema names {}",
        fields.len(),
        columns.count
    );
    let flag =
        |column: Option<usize>| column.map(|column| fields[column].eq_ignore_ascii_case("true"));
    if flag(columns.latest) == Some(false) || flag(columns.delete_marker) == Some(true) {
        return Ok(None);
    }
    let size = fields[columns.size]
        .parse()
        .with_context(|| format!("invalid Size {:?}", fields[columns.size]))?;
    let last_modified = match columns.modified.map(|column| fields[column].as_str()) {
        None | Some("") => None,
        Some(text) => {
            let time =
                time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
                    .with_context(|| format!("invalid LastModifiedDate {text:?}"))?;
            Some((time.unix_timestamp(), time.nanosecond()))
        }
    };
    Ok(Some(Row {
        bucket: columns.bucket.map(|column| fields[column].clone()),
        key: decode_key(&fields[columns.key])?,
        size,
        last_modified,
    }))
}

/// Read the manifest at `location`.
pub(super) async fn read_manifest(
    client: &aws_sdk_s3::Client,
    location: &Location,
) -> Result<Manifest> {
    let text = match location {
        Location::Local(path) => {
            let path = path.clone();
            return tokio::task::spawn_blocking(move || {
                let file = std::fs::File::open(&path).with_context(|| {
                    format!("open the S3 inventory manifest {}", path.display())
                })?;
                let mut text = Vec::new();
                file.take(MANIFEST_LIMIT).read_to_end(&mut text)?;
                let mut manifest = parse_manifest(&text)?;
                // Data files beside the manifest, as they stand now.
                let mut identity = blake3::Hasher::new();
                identity.update(&manifest.identity);
                let directory = data_directory(&path)?;
                for file in &manifest.files {
                    let metadata = directory
                        .metadata(&data_file(file)?)
                        .with_context(|| format!("the S3 inventory data file {file:?}"))?;
                    for value in [
                        metadata.len as i64,
                        metadata.mtime,
                        i64::from(metadata.mtime_nsec),
                        metadata.ino as i64,
                    ] {
                        identity.update(&value.to_le_bytes());
                    }
                }
                manifest.identity = identity.finalize().as_bytes().to_vec();
                Ok(manifest)
            })
            .await?;
        }
        Location::Bucket { bucket, key } => {
            let output = client
                .get_object()
                .bucket(bucket)
                .key(key)
                .send()
                .await
                .map_err(super::client::get_error)
                .with_context(|| format!("read the S3 inventory manifest {key:?}"))?;
            let mut body = output.body.into_async_read();
            let mut text = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(
                &mut tokio::io::AsyncReadExt::take(&mut body, MANIFEST_LIMIT),
                &mut text,
            )
            .await?;
            text
        }
    };
    parse_manifest(&text)
}

/// The directory of a local manifest, where its data files are.
fn data_directory(manifest: &std::path::Path) -> Result<crate::rooted::Root> {
    let directory = match manifest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    crate::rooted::Root::open(directory)
        .with_context(|| format!("open the S3 inventory directory {}", directory.display()))
}

/// A data file of a local report: the file name of its key.
fn data_file(key: &str) -> Result<crate::rooted::RelativePath> {
    let name = std::path::Path::new(key)
        .file_name()
        .with_context(|| format!("the S3 inventory data file {key:?} has no name"))?;
    crate::rooted::RelativePath::new(std::os::unix::ffi::OsStrExt::as_bytes(name))
}

/// The rows of one data file, numbered from 0 in the file's order, as they
/// are read.
pub(super) struct Rows {
    receiver: mpsc::Receiver<Result<Vec<(u64, Row)>>>,
    buffer: std::collections::VecDeque<(u64, Row)>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Rows {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Bytes arriving from an S3 response, read as a blocking stream.
struct Chunks {
    receiver: std::sync::mpsc::Receiver<std::io::Result<bytes::Bytes>>,
    current: bytes::Bytes,
}

impl Read for Chunks {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        while self.current.is_empty() {
            match self.receiver.recv() {
                Ok(chunk) => self.current = chunk?,
                Err(_) => return Ok(0),
            }
        }
        let length = self.current.len().min(buffer.len());
        buffer[..length].copy_from_slice(&self.current[..length]);
        bytes::Buf::advance(&mut self.current, length);
        Ok(length)
    }
}

impl Rows {
    pub fn start(
        client: aws_sdk_s3::Client,
        location: &Location,
        manifest: &Manifest,
        file: &str,
    ) -> Result<Self> {
        let (sender, receiver) = mpsc::channel(BATCHES_AHEAD);
        let columns = manifest.columns.clone();
        let name = file.to_owned();
        let mut tasks = Vec::new();
        let source: Box<dyn FnOnce() -> Result<Box<dyn Read + Send>> + Send> = match location {
            Location::Local(manifest) => {
                let name = data_file(file)?;
                let manifest = manifest.clone();
                let file = file.to_owned();
                Box::new(move || {
                    // Only a regular file in the manifest's directory, never
                    // a symlink out of it.
                    let opened = data_directory(&manifest)?
                        .open_regular_read(&name)
                        .with_context(|| format!("open the S3 inventory data file {file:?}"))?;
                    Ok(Box::new(opened) as Box<dyn Read + Send>)
                })
            }
            Location::Bucket { bucket, .. } => {
                let (chunks, receiver) = std::sync::mpsc::sync_channel(4);
                let (bucket, key) = (bucket.clone(), file.to_owned());
                tasks.push(tokio::spawn(async move {
                    let output = client.get_object().bucket(&bucket).key(&key).send().await;
                    let mut body = match output {
                        Ok(output) => output.body,
                        Err(error) => {
                            let error = super::client::get_error(error);
                            let _ = chunks.send(Err(std::io::Error::other(format!(
                                "read the S3 inventory data file {key:?}: {error:#}"
                            ))));
                            return;
                        }
                    };
                    loop {
                        let chunk = match body.try_next().await {
                            Ok(Some(chunk)) => Ok(chunk),
                            Ok(None) => return,
                            Err(error) => Err(std::io::Error::other(error)),
                        };
                        let failed = chunk.is_err();
                        // The reader blocks while this waits for room.
                        let chunks = chunks.clone();
                        let sent = tokio::task::spawn_blocking(move || chunks.send(chunk)).await;
                        if failed || !matches!(sent, Ok(Ok(()))) {
                            return;
                        }
                    }
                }));
                Box::new(move || {
                    Ok(Box::new(Chunks {
                        receiver,
                        current: bytes::Bytes::new(),
                    }) as Box<dyn Read + Send>)
                })
            }
        };
        tasks.push(tokio::task::spawn_blocking(move || {
            let result = (|| {
                let mut input = std::io::BufReader::with_capacity(1 << 16, source()?);
                let gzip = input.fill_buf()?.starts_with(&[0x1f, 0x8b]);
                let mut lines: Box<dyn BufRead> = if gzip {
                    Box::new(std::io::BufReader::with_capacity(
                        1 << 16,
                        flate2::bufread::MultiGzDecoder::new(input),
                    ))
                } else {
                    Box::new(input)
                };
                let mut line = Vec::new();
                let mut number = 0u64;
                let mut batch = Vec::with_capacity(BATCH);
                loop {
                    line.clear();
                    let read = (&mut lines)
                        .take(ROW_LIMIT as u64 + 1)
                        .read_until(b'\n', &mut line)?;
                    if read == 0 {
                        break;
                    }
                    anyhow::ensure!(
                        line.len() <= ROW_LIMIT || line.ends_with(b"\n"),
                        "row {} of the S3 inventory data file {name:?} is longer than {ROW_LIMIT} bytes",
                        number + 1
                    );
                    let text = std::str::from_utf8(&line)
                        .context("an S3 inventory row is not UTF-8")?
                        .trim_end_matches(['\n', '\r']);
                    if !text.is_empty() {
                        let row = parse_row(text, &columns).with_context(|| {
                            format!("row {} of the S3 inventory data file {name:?}", number + 1)
                        })?;
                        if let Some(row) = row {
                            batch.push((number, row));
                        }
                    }
                    number += 1;
                    if batch.len() == BATCH
                        && sender
                            .blocking_send(Ok(std::mem::take(&mut batch)))
                            .is_err()
                    {
                        return Ok(());
                    }
                }
                if !batch.is_empty() {
                    let _ = sender.blocking_send(Ok(batch));
                }
                Ok::<_, anyhow::Error>(())
            })();
            if let Err(error) = result {
                let _ = sender.blocking_send(Err(error));
            }
        }));
        Ok(Self {
            receiver,
            buffer: Default::default(),
            tasks,
        })
    }

    pub async fn next(&mut self) -> Result<Option<(u64, Row)>> {
        while self.buffer.is_empty() {
            match self.receiver.recv().await {
                Some(batch) => self.buffer.extend(batch?),
                None => return Ok(None),
            }
        }
        Ok(self.buffer.pop_front())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST: &str = r#"{
        "sourceBucket": "source",
        "destinationBucket": "arn:aws:s3:::inventory",
        "version": "2016-11-30",
        "creationTimestamp": "1514944800000",
        "fileFormat": "CSV",
        "fileSchema": "Bucket, Key, VersionId, IsLatest, IsDeleteMarker, Size, LastModifiedDate, ETag",
        "files": [{"key": "inv/source/config/data/one.csv.gz", "size": 10, "MD5checksum": "x"}]
    }"#;

    #[test]
    fn reads_an_aws_csv_manifest() {
        let manifest = parse_manifest(MANIFEST.as_bytes()).unwrap();
        assert_eq!(manifest.source_bucket.as_deref(), Some("source"));
        assert_eq!(manifest.files, ["inv/source/config/data/one.csv.gz"]);
        assert_eq!(
            manifest.columns,
            Columns {
                count: 8,
                bucket: Some(0),
                key: 1,
                size: 5,
                latest: Some(3),
                delete_marker: Some(4),
                modified: Some(6),
            }
        );
        let parquet = MANIFEST.replace("\"CSV\"", "\"Parquet\"");
        assert!(parse_manifest(parquet.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("CSV"));
        let sizeless = MANIFEST.replace("Size, ", "");
        assert!(parse_manifest(sizeless.as_bytes())
            .unwrap_err()
            .to_string()
            .contains("Size"));
    }

    #[test]
    fn rows_skip_old_versions_and_delete_markers_and_decode_keys() {
        let columns = parse_manifest(MANIFEST.as_bytes()).unwrap().columns;
        let row = parse_row(
            r#""source","dir/a+b%2Bc%C3%A9.txt","v1","true","false","12","2026-01-02T03:04:05.678Z","abc""#,
            &columns,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            row,
            Row {
                bucket: Some("source".into()),
                key: "dir/a b+cé.txt".into(),
                size: 12,
                last_modified: Some((1_767_323_045, 678_000_000)),
            }
        );
        for skipped in [
            r#""source","k","v0","false","false","1","2026-01-02T03:04:05.000Z","e""#,
            r#""source","k","v2","true","true","","2026-01-02T03:04:05.000Z","""#,
        ] {
            assert_eq!(parse_row(skipped, &columns).unwrap(), None, "{skipped}");
        }
        assert!(parse_row(r#""source","k""#, &columns).is_err());
        assert!(parse_row(r#""source","k","v","true","false","x","","e""#, &columns).is_err());
    }

    #[test]
    fn csv_fields_take_quotes_and_bare_values() {
        assert_eq!(fields(r#""a","b""c",d,"#).unwrap(), ["a", "b\"c", "d", ""]);
        assert_eq!(fields("").unwrap(), [""]);
        assert!(fields(r#""a"#).is_err());
        assert!(fields(r#""a"b"#).is_err());
        assert!(fields(r#"a"b"#).is_err());
    }

    #[test]
    fn locations_name_a_file_or_a_bucket_of_the_source_service() {
        assert_eq!(
            Location::parse("inventory/manifest.json", "s3").unwrap(),
            Location::Local("inventory/manifest.json".into())
        );
        assert_eq!(
            Location::parse("r2://reports/inv/manifest.json", "r2").unwrap(),
            Location::Bucket {
                bucket: "reports".into(),
                key: "inv/manifest.json".into()
            }
        );
        assert!(Location::parse("s3://reports/inv/manifest.json", "r2").is_err());
        assert!(Location::parse("s3://reports", "s3").is_err());
    }

    #[tokio::test]
    async fn local_data_files_are_read_beside_their_manifest_compressed_or_not() {
        use std::io::Write as _;
        let temp = crate::test_support::tempdir().unwrap();
        let manifest_path = temp.path().join("manifest.json");
        std::fs::write(&manifest_path, MANIFEST).unwrap();
        let manifest = parse_manifest(MANIFEST.as_bytes()).unwrap();
        let rows = "\"source\",\"a\",\"\",\"true\",\"false\",\"1\",\"\",\"e\"\n\"source\",\"b\",\"\",\"false\",\"false\",\"2\",\"\",\"e\"\r\n\"source\",\"c\",\"\",\"true\",\"false\",\"3\",\"\",\"e\"";
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(rows.as_bytes()).unwrap();
        std::fs::write(temp.path().join("one.csv.gz"), gzip.finish().unwrap()).unwrap();
        let config = aws_sdk_s3::Config::builder()
            .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
            .build();
        let client = aws_sdk_s3::Client::from_conf(config);
        let location = Location::Local(manifest_path.clone());
        for name in ["inv/data/one.csv.gz", "one.csv.gz"] {
            let mut read = Rows::start(client.clone(), &location, &manifest, name).unwrap();
            let mut keys = Vec::new();
            while let Some((number, row)) = read.next().await.unwrap() {
                keys.push((number, row.key));
            }
            assert_eq!(keys, [(0, "a".to_owned()), (2, "c".to_owned())]);
        }
        std::fs::write(temp.path().join("plain.csv"), rows).unwrap();
        let mut read = Rows::start(client, &location, &manifest, "x/plain.csv").unwrap();
        let mut count = 0;
        while read.next().await.unwrap().is_some() {
            count += 1;
        }
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn local_data_files_are_regular_files_beside_the_manifest_with_bounded_rows() {
        let temp = crate::test_support::tempdir().unwrap();
        let report = temp.path().join("report");
        std::fs::create_dir(&report).unwrap();
        let manifest_path = report.join("manifest.json");
        std::fs::write(&manifest_path, MANIFEST).unwrap();
        let manifest = parse_manifest(MANIFEST.as_bytes()).unwrap();
        let client = aws_sdk_s3::Client::from_conf(
            aws_sdk_s3::Config::builder()
                .behavior_version(aws_sdk_s3::config::BehaviorVersion::latest())
                .build(),
        );
        let location = Location::Local(manifest_path);
        let read = |name: &str| {
            let (client, location, manifest, name) = (
                client.clone(),
                location.clone(),
                manifest.clone(),
                name.to_owned(),
            );
            async move {
                let mut rows = Rows::start(client, &location, &manifest, &name)?;
                let mut count = 0;
                while rows.next().await?.is_some() {
                    count += 1;
                }
                Ok::<_, anyhow::Error>(count)
            }
        };
        // A symlink beside the manifest is not followed out of its directory.
        let outside = temp.path().join("outside.csv");
        std::fs::write(
            &outside,
            "\"source\",\"a\",\"\",\"true\",\"false\",\"1\",\"\",\"e\"\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, report.join("linked.csv")).unwrap();
        assert!(read("inv/linked.csv").await.is_err());
        // A row past the limit is refused rather than held.
        let long = format!("\"source\",\"{}\"\n", "k".repeat(ROW_LIMIT));
        std::fs::write(report.join("long.csv"), long).unwrap();
        let error = read("inv/long.csv").await.unwrap_err();
        assert!(format!("{error:#}").contains("longer than"), "{error:#}");
        std::fs::write(report.join("plain.csv"), std::fs::read(&outside).unwrap()).unwrap();
        assert_eq!(read("inv/plain.csv").await.unwrap(), 1);
    }
}
