//! `--s3-inventory`: the keys of a copy between buckets, read from an AWS S3
//! Inventory instead of from a listing of the source bucket.
//!
//! An inventory is a manifest, `manifest.json`, and the data files it
//! names: CSV, usually compressed with gzip, with a row for each object the
//! bucket held when the inventory was taken
//! (https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-inventory-location.html).
//! The manifest is a local file or an object. Its data files are found
//! where it was: in the manifest's directory or bucket, each at the key the
//! manifest gives it.
//!
//! The inventory supplies only the keys. It is hours or days old, so each
//! key it lists is looked up in the bucket before it is planned
//! (`streaming::Planner::inventory`), and a copy decides from the object's
//! size and time as they are now, as a copy that lists the bucket does.
//!
//! A manifest and its data files are read as untrusted input: a local
//! manifest is no symlink, its data files are opened beneath its directory
//! without following symlinks, and the manifest's length and each row's are
//! bounded. Data files are read one after another, a row at a time, and the
//! rows wait in a bounded queue, so the memory this takes does not grow
//! with the inventory.
use super::*;
use crate::s3::shard::Shard;
use md5::Digest as _;
use std::io::{BufRead, Read};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use tokio::sync::mpsc;

/// The longest manifest read. One names its data files, a few hundred bytes
/// each: this allows a few hundred thousand of them.
const MANIFEST_LIMIT: u64 = 64 << 20;
/// The longest row read. A key is at most 1024 bytes, three times that when
/// URL-encoded, and the other fields are short.
const ROW_LIMIT: usize = 1 << 20;

/// A key the inventory lists for the copy.
pub(super) struct Row {
    pub key: String,
    /// The number of the data file that listed it.
    pub file: usize,
}

/// Where the manifest is, and its data files with it.
pub(super) enum Location {
    Local(PathBuf),
    Bucket {
        client: Client,
        bucket: String,
        key: String,
        /// The runtime the requests run on.
        runtime: tokio::runtime::Handle,
    },
}

/// Which of the inventory's rows the copy takes.
pub(super) struct Selection {
    /// The copy's source bucket, which the inventory must be of.
    pub bucket: String,
    /// The source prefix, with its slash.
    pub prefix: String,
    pub shard: Option<Shard>,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    #[serde(rename = "sourceBucket")]
    source_bucket: String,
    #[serde(rename = "fileFormat")]
    file_format: String,
    #[serde(rename = "fileSchema")]
    file_schema: String,
    files: Vec<DataFile>,
}

#[derive(Debug, Deserialize)]
struct DataFile {
    key: String,
    #[serde(rename = "MD5checksum")]
    md5: Option<String>,
}

/// The positions of the fields a copy reads, in every row.
#[derive(Debug, PartialEq, Eq)]
struct Columns {
    count: usize,
    bucket: usize,
    key: usize,
    is_latest: Option<usize>,
    is_delete_marker: Option<usize>,
}

impl Columns {
    /// The fields `schema` names, as a CSV inventory's manifest lists them:
    /// `Bucket, Key, VersionId, IsLatest, ...`.
    fn parse(schema: &str) -> Result<Self> {
        let names: Vec<&str> = schema.split(',').map(str::trim).collect();
        let position = |name: &str| names.iter().position(|field| *field == name);
        let required = |name: &str| {
            position(name)
                .with_context(|| format!("S3 inventory schema {schema:?} has no {name} field"))
        };
        Ok(Self {
            count: names.len(),
            bucket: required("Bucket")?,
            key: required("Key")?,
            is_latest: position("IsLatest"),
            is_delete_marker: position("IsDeleteMarker"),
        })
    }
}

impl Manifest {
    fn parse(bytes: &[u8], bucket: &str) -> Result<(Self, Columns)> {
        let manifest: Self =
            serde_json::from_slice(bytes).context("S3 inventory manifest is not valid")?;
        anyhow::ensure!(
            manifest.source_bucket == bucket,
            "S3 inventory is of bucket {:?}, not of the source bucket {bucket:?}",
            manifest.source_bucket
        );
        anyhow::ensure!(
            manifest.file_format.eq_ignore_ascii_case("CSV"),
            "S3 inventory format {} is not supported; configure the inventory to write CSV (its data files are .csv.gz or .csv)",
            manifest.file_format
        );
        let columns = Columns::parse(&manifest.file_schema)?;
        Ok((manifest, columns))
    }
}

/// The key a row gives, as the inventory encodes it: URL-encoded, with a
/// space as `+`.
fn decode_key(field: &str) -> Result<String> {
    Ok(
        percent_encoding::percent_decode_str(&field.replace('+', " "))
            .decode_utf8()
            .with_context(|| format!("S3 inventory key {field:?} is not UTF-8"))?
            .into_owned(),
    )
}

fn flag(field: &str, name: &str) -> Result<bool> {
    match field {
        "true" | "TRUE" | "True" => Ok(true),
        "false" | "FALSE" | "False" => Ok(false),
        _ => bail!("S3 inventory row has {name} {field:?}, neither true nor false"),
    }
}

/// Read the next CSV record into `record`, without its line ending. False
/// at the end of the file. A quoted field may hold a line ending.
fn next_record(reader: &mut impl BufRead, record: &mut Vec<u8>) -> Result<bool> {
    record.clear();
    let mut quoted = false;
    loop {
        let buffer = reader.fill_buf().context("read S3 inventory data")?;
        if buffer.is_empty() {
            anyhow::ensure!(!quoted, "S3 inventory data ends inside a quoted field");
            return Ok(!record.is_empty());
        }
        let mut end = None;
        for (index, byte) in buffer.iter().enumerate() {
            match byte {
                // A doubled quote inside a quoted field closes and opens.
                b'"' => quoted = !quoted,
                b'\n' if !quoted => {
                    end = Some(index);
                    break;
                }
                _ => {}
            }
        }
        let taken = end.unwrap_or(buffer.len());
        anyhow::ensure!(
            record.len() + taken <= ROW_LIMIT,
            "S3 inventory row is longer than {ROW_LIMIT} bytes"
        );
        record.extend_from_slice(&buffer[..taken]);
        let consumed = taken + usize::from(end.is_some());
        reader.consume(consumed);
        if end.is_some() {
            if record.last() == Some(&b'\r') {
                record.pop();
            }
            return Ok(true);
        }
    }
}

/// Split a record into its fields, in `fields`.
fn split_fields(record: &[u8], fields: &mut Vec<String>) -> Result<()> {
    fields.clear();
    let text = std::str::from_utf8(record).context("S3 inventory row is not UTF-8")?;
    let mut rest = text;
    loop {
        let (field, after) = match rest.strip_prefix('"') {
            Some(quoted) => {
                // The closing quote is the first one not doubled.
                let mut field = String::new();
                let mut scan = quoted;
                let after = loop {
                    let quote = scan
                        .find('"')
                        .context("S3 inventory row has an unclosed quote")?;
                    field.push_str(&scan[..quote]);
                    scan = &scan[quote + 1..];
                    match scan.strip_prefix('"') {
                        Some(more) => {
                            field.push('"');
                            scan = more;
                        }
                        None => break scan,
                    }
                };
                (field, after)
            }
            None => {
                let end = rest.find(',').unwrap_or(rest.len());
                anyhow::ensure!(
                    !rest[..end].contains('"'),
                    "S3 inventory row has a quote inside an unquoted field"
                );
                (rest[..end].to_owned(), &rest[end..])
            }
        };
        fields.push(field);
        match after.strip_prefix(',') {
            Some(more) => rest = more,
            None => {
                anyhow::ensure!(
                    after.is_empty(),
                    "S3 inventory row has text after a quoted field"
                );
                return Ok(());
            }
        }
    }
}

/// Reads through to another reader, hashing what passes.
struct Hashed<R> {
    inner: R,
    md5: std::rc::Rc<std::cell::RefCell<md5::Md5>>,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.md5.borrow_mut().update(&buffer[..read]);
        Ok(read)
    }
}

/// An object's body, read from the thread that parses it.
struct Body {
    body: ByteStream,
    chunk: bytes::Bytes,
    runtime: tokio::runtime::Handle,
}

impl Read for Body {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        while self.chunk.is_empty() {
            match self.runtime.block_on(self.body.try_next()) {
                Ok(Some(chunk)) => self.chunk = chunk,
                Ok(None) => return Ok(0),
                Err(error) => return Err(std::io::Error::other(error)),
            }
        }
        let length = buffer.len().min(self.chunk.len());
        buffer[..length].copy_from_slice(&self.chunk.split_to(length));
        Ok(length)
    }
}

impl Location {
    /// The directory of a local manifest, which bounds what it may name,
    /// and the manifest's name in it.
    fn local(path: &std::path::Path) -> Result<(Root, RelativePath)> {
        use std::os::unix::ffi::OsStrExt;
        let name = path
            .file_name()
            .with_context(|| format!("S3 inventory manifest {} names no file", path.display()))?;
        let directory = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => std::path::Path::new("."),
        };
        Ok((Root::open(directory)?, RelativePath::new(name.as_bytes())?))
    }

    fn manifest(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        match self {
            Self::Local(path) => {
                let (root, name) = Self::local(path)?;
                let file = root
                    .open_regular_read(&name)
                    .with_context(|| format!("open S3 inventory manifest {}", path.display()))?;
                file.take(MANIFEST_LIMIT + 1).read_to_end(&mut bytes)?;
            }
            Self::Bucket { key, .. } => {
                self.object(key)?
                    .take(MANIFEST_LIMIT + 1)
                    .read_to_end(&mut bytes)
                    .with_context(|| format!("read S3 inventory manifest {key:?}"))?;
            }
        }
        anyhow::ensure!(
            bytes.len() as u64 <= MANIFEST_LIMIT,
            "S3 inventory manifest is longer than {MANIFEST_LIMIT} bytes"
        );
        Ok(bytes)
    }

    fn object(&self, key: &str) -> Result<Body> {
        let Self::Bucket {
            client,
            bucket,
            runtime,
            ..
        } = self
        else {
            unreachable!("a local inventory holds no objects")
        };
        let output = runtime
            .block_on(client.get_object().bucket(bucket).key(key).send())
            .map_err(client::get_error)
            .with_context(|| format!("read S3 inventory object {key:?}"))?;
        Ok(Body {
            body: output.body,
            chunk: bytes::Bytes::new(),
            runtime: runtime.clone(),
        })
    }

    /// One of the manifest's data files, found where the manifest is.
    fn data(&self, key: &str) -> Result<Box<dyn Read>> {
        Ok(match self {
            Self::Local(path) => {
                let (root, _) = Self::local(path)?;
                // A key that climbs out of the manifest's directory, or
                // passes through a symlink, is refused.
                let relative = RelativePath::new(key.as_bytes()).with_context(|| {
                    format!("S3 inventory data file {key:?} is not a path beneath its manifest")
                })?;
                Box::new(root.open_regular_read(&relative).with_context(|| {
                    format!(
                        "open S3 inventory data file {key:?} beneath {}",
                        path.parent().unwrap_or(path).display()
                    )
                })?)
            }
            Self::Bucket { .. } => Box::new(self.object(key)?),
        })
    }
}

/// Read every row of one data file, handing `row` each key that names an
/// object to copy. Returns the number of rows under the selection's prefix,
/// whichever shard owns them.
fn read_file(
    source: Box<dyn Read>,
    file: &DataFile,
    columns: &Columns,
    selection: &Selection,
    mut row: impl FnMut(String) -> Result<()>,
) -> Result<u64> {
    let md5 = std::rc::Rc::new(std::cell::RefCell::new(md5::Md5::new()));
    let hashed = Hashed {
        inner: source,
        md5: md5.clone(),
    };
    let mut reader: Box<dyn BufRead> = if file.key.ends_with(".gz") {
        // Several gzip members in a row are one file.
        Box::new(std::io::BufReader::new(flate2::read::MultiGzDecoder::new(
            hashed,
        )))
    } else {
        Box::new(std::io::BufReader::new(hashed))
    };
    let mut record = Vec::new();
    let mut fields = Vec::new();
    let mut matched = 0;
    while next_record(&mut reader, &mut record)? {
        if record.is_empty() {
            continue;
        }
        split_fields(&record, &mut fields)?;
        anyhow::ensure!(
            fields.len() == columns.count,
            "S3 inventory row has {} fields where its schema names {}",
            fields.len(),
            columns.count
        );
        if fields[columns.bucket] != selection.bucket {
            continue;
        }
        // Only an object's current version is copied, and a delete marker
        // is no object.
        if let Some(at) = columns.is_latest {
            if !flag(&fields[at], "IsLatest")? {
                continue;
            }
        }
        if let Some(at) = columns.is_delete_marker {
            if flag(&fields[at], "IsDeleteMarker")? {
                continue;
            }
        }
        let key = decode_key(&fields[columns.key])?;
        let Some(relative) = key.strip_prefix(selection.prefix.as_str()) else {
            continue;
        };
        matched += 1;
        if selection.shard.is_none_or(|shard| shard.owns_key(relative)) {
            row(key)?;
        }
    }
    drop(reader);
    if let Some(expected) = &file.md5 {
        let found: String = md5
            .borrow_mut()
            .finalize_reset()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        anyhow::ensure!(
            found.eq_ignore_ascii_case(expected),
            "the MD5 checksum {found} of the data read does not match the manifest's {expected}; the objects its rows named were copied as the source bucket holds them"
        );
    }
    Ok(matched)
}

/// Read the inventory, sending `out` each key that names an object to copy,
/// one data file after another. Runs on a thread that may block. Returns
/// the number of rows under the selection's prefix, whichever shard owns
/// them.
pub(super) fn read(
    location: &Location,
    selection: &Selection,
    cancelled: &AtomicBool,
    out: &mpsc::Sender<Row>,
) -> Result<u64> {
    let (manifest, columns) = Manifest::parse(&location.manifest()?, &selection.bucket)?;
    let mut matched = 0;
    for (number, file) in manifest.files.iter().enumerate() {
        let source = location.data(&file.key)?;
        matched += read_file(source, file, &columns, selection, |key| {
            anyhow::ensure!(!cancelled.load(Relaxed), "S3 copy cancelled");
            out.blocking_send(Row { key, file: number })
                // The plan has ended, and says why.
                .map_err(|_| anyhow::anyhow!("S3 copy plan has ended"))
        })
        .with_context(|| format!("S3 inventory data file {:?}", file.key))?;
    }
    Ok(matched)
}

impl Engine {
    /// Where this copy's inventory is read from. A manifest in a bucket is
    /// read by a client of its own, with the settings of the bucket's
    /// prefix: the bucket may be in another region, or another service,
    /// than the copy's source and destination.
    pub(super) async fn inventory_location(&self) -> Result<Option<Location>> {
        let Some(inventory) = &self.options.inventory else {
            return Ok(None);
        };
        let Some((bucket, key, _)) = &inventory.bucket else {
            return Ok(Some(Location::Local(PathBuf::from(&inventory.manifest))));
        };
        let mut options = self
            .options
            .for_inventory()
            .context("S3 inventory bucket has no settings")?;
        let (client, _) = client::connect(&mut options, Default::default(), self.uploads.clone())
            .await
            .with_context(|| format!("connect to S3 inventory bucket {bucket:?}"))?;
        Ok(Some(Location::Bucket {
            client,
            bucket: bucket.clone(),
            key: key.clone(),
            runtime: tokio::runtime::Handle::current(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const SCHEMA: &str =
        "Bucket, Key, VersionId, IsLatest, IsDeleteMarker, Size, LastModifiedDate, ETag";

    fn selection(prefix: &str) -> Selection {
        Selection {
            bucket: "data".into(),
            prefix: prefix.into(),
            shard: None,
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn md5_hex(bytes: &[u8]) -> String {
        md5::Md5::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// The keys a data file of `bytes`, named `name`, gives the copy.
    fn keys(
        name: &str,
        bytes: &[u8],
        md5: Option<String>,
        selection: &Selection,
    ) -> Result<(Vec<String>, u64)> {
        let file = DataFile {
            key: name.into(),
            md5,
        };
        let mut found = Vec::new();
        let matched = read_file(
            Box::new(std::io::Cursor::new(bytes.to_vec())),
            &file,
            &Columns::parse(SCHEMA)?,
            selection,
            |key| {
                found.push(key);
                Ok(())
            },
        )?;
        Ok((found, matched))
    }

    #[test]
    fn a_manifest_names_its_bucket_format_and_fields() {
        let manifest = |bucket: &str, format: &str, schema: &str| {
            serde_json::json!({
                "sourceBucket": bucket,
                "destinationBucket": "arn:aws:s3:::inventories",
                "version": "2016-11-30",
                "fileFormat": format,
                "fileSchema": schema,
                "files": [{"key": "data/a.csv.gz", "size": 7, "MD5checksum": "abc"}],
            })
            .to_string()
        };
        let (parsed, columns) =
            Manifest::parse(manifest("data", "CSV", SCHEMA).as_bytes(), "data").unwrap();
        assert_eq!(parsed.files[0].key, "data/a.csv.gz");
        assert_eq!(parsed.files[0].md5.as_deref(), Some("abc"));
        assert_eq!(
            columns,
            Columns {
                count: 8,
                bucket: 0,
                key: 1,
                is_latest: Some(3),
                is_delete_marker: Some(4),
            }
        );
        // An inventory of current versions names neither version field.
        let (_, columns) =
            Manifest::parse(manifest("data", "CSV", "Bucket,Key").as_bytes(), "data").unwrap();
        assert_eq!(columns.is_latest, None);
        assert_eq!(columns.count, 2);
        for (bucket, format, schema, message) in [
            ("other", "CSV", SCHEMA, "is of bucket \"other\""),
            (
                "data",
                "Parquet",
                SCHEMA,
                "configure the inventory to write CSV",
            ),
            ("data", "ORC", SCHEMA, "format ORC is not supported"),
            ("data", "CSV", "Bucket, Size", "has no Key field"),
            ("data", "CSV", "Key, Size", "has no Bucket field"),
        ] {
            let error =
                Manifest::parse(manifest(bucket, format, schema).as_bytes(), "data").unwrap_err();
            assert!(format!("{error:#}").contains(message), "{error:#}");
        }
        let error = Manifest::parse(b"{\"sourceBucket\": 1}", "data").unwrap_err();
        assert!(format!("{error:#}").contains("manifest is not valid"));
    }

    #[test]
    fn rows_give_the_current_objects_under_the_prefix_with_decoded_keys() {
        let rows = concat!(
            "\"data\",\"logs/a.txt\",\"v1\",\"true\",\"false\",\"5\",\"2025-01-01T00:00:00.000Z\",\"e1\"\n",
            "\"data\",\"logs/with%20space+plus%2Bsign.txt\",\"v1\",\"true\",\"false\",\"5\",\"t\",\"e\"\n",
            "\"data\",\"logs/sub%2Fdeep/%C3%BCn%C3%AF.txt\",\"v1\",\"true\",\"false\",\"5\",\"t\",\"e\"\r\n",
            "\"data\",\"logs/old.txt\",\"v0\",\"false\",\"false\",\"5\",\"t\",\"e\"\n",
            "\"data\",\"logs/gone.txt\",\"v2\",\"true\",\"true\",\"\",\"t\",\"\"\n",
            "\"data\",\"other/x.txt\",\"v1\",\"true\",\"false\",\"5\",\"t\",\"e\"\n",
            "\"elsewhere\",\"logs/b.txt\",\"v1\",\"true\",\"false\",\"5\",\"t\",\"e\"\n",
            "\n",
            "data,logs/plain.txt,v1,true,false,5,t,e",
        );
        let expected = [
            "logs/a.txt",
            "logs/with space plus+sign.txt",
            "logs/sub/deep/ünï.txt",
            "logs/plain.txt",
        ];
        let (found, matched) = keys("a.csv", rows.as_bytes(), None, &selection("logs/")).unwrap();
        assert_eq!(found, expected);
        assert_eq!(matched, 4);
        // Compressed, in two gzip members, and checked against its MD5.
        let (first, second) = rows.split_at(rows.find("\"data\",\"logs/old").unwrap());
        let mut compressed = gzip(first.as_bytes());
        compressed.extend(gzip(second.as_bytes()));
        let checksum = md5_hex(&compressed).to_uppercase();
        let (found, _) =
            keys("a.csv.gz", &compressed, Some(checksum), &selection("logs/")).unwrap();
        assert_eq!(found, expected);
        // The whole bucket.
        let (found, matched) = keys("a.csv", rows.as_bytes(), None, &selection("")).unwrap();
        assert_eq!(found.len(), 5);
        assert_eq!(matched, 5);
    }

    #[test]
    fn a_shard_takes_the_rows_whose_names_it_owns() {
        let rows: String = (0..40)
            .map(|name| {
                format!("data,logs/d{name}/x,v,true,false,1,t,e\ndata,logs/d{name},v,true,false,1,t,e\n")
            })
            .collect();
        let mut all = Vec::new();
        for index in 1..=4 {
            let mut selection = selection("logs/");
            selection.shard = Some(format!("{index}/4").parse().unwrap());
            let (found, matched) = keys("a.csv", rows.as_bytes(), None, &selection).unwrap();
            // Every shard sees that the prefix holds objects.
            assert_eq!(matched, 80);
            assert!(!found.is_empty());
            for key in &found {
                let name = key
                    .strip_prefix("logs/")
                    .unwrap()
                    .split('/')
                    .next()
                    .unwrap();
                assert!(found.contains(&format!("logs/{name}")));
                assert!(found.contains(&format!("logs/{name}/x")));
            }
            all.extend(found);
        }
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 80);
    }

    #[test]
    fn damaged_data_fails() {
        let row = "data,logs/a.txt,v,true,false,1,t,e\n";
        let failure = |name: &str, bytes: &[u8], md5: Option<String>| {
            let error = keys(name, bytes, md5, &selection("")).unwrap_err();
            format!("{error:#}")
        };
        let compressed = gzip(row.repeat(1000).as_bytes());
        // Cut short, and with a byte changed.
        let truncated = &compressed[..compressed.len() / 2];
        assert!(!failure("a.csv.gz", truncated, None).is_empty());
        let mut flipped = compressed.clone();
        let middle = flipped.len() / 2;
        flipped[middle] ^= 0xff;
        assert!(!failure("a.csv.gz", &flipped, None).is_empty());
        assert!(!failure("a.csv.gz", row.as_bytes(), None).is_empty());
        // Whole, but not what the manifest names.
        let wrong = failure("a.csv.gz", &compressed, Some(md5_hex(b"other")));
        assert!(wrong.contains("does not match the manifest's"), "{wrong}");
        let wrong = failure("a.csv", row.as_bytes(), Some(md5_hex(b"other")));
        assert!(wrong.contains("does not match the manifest's"), "{wrong}");
        for (rows, message) in [
            ("data,logs/a.txt,v,true,false,1,t\n", "has 7 fields"),
            ("data,logs/a.txt,v,true,false,1,t,e,more\n", "has 9 fields"),
            (
                "data,logs/a.txt,v,maybe,false,1,t,e\n",
                "neither true nor false",
            ),
            ("data,logs/a.txt,v,true,,1,t,e\n", "neither true nor false"),
            (
                "data,\"logs/a.txt,v,true,false,1,t,e\n",
                "inside a quoted field",
            ),
            (
                "data,\"logs\"x,v,true,false,1,t,e\n",
                "text after a quoted field",
            ),
            (
                "data,lo\"g\"s,v,true,false,1,t,e\n",
                "quote inside an unquoted field",
            ),
            ("data,lo\"gs,v,true,false,1,t,e\n", "inside a quoted field"),
            ("data,logs/%ff,v,true,false,1,t,e\n", "is not UTF-8"),
        ] {
            let error = failure("a.csv", rows.as_bytes(), None);
            assert!(error.contains(message), "{rows:?}: {error}");
        }
        let error = failure("a.csv", b"data,logs/\xff,v,true,false,1,t,e\n", None);
        assert!(error.contains("row is not UTF-8"), "{error}");
    }

    #[test]
    fn a_row_longer_than_the_limit_is_refused_before_it_is_held() {
        // A reader that never ends its row.
        struct Endless;
        impl Read for Endless {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                buffer.fill(b'a');
                Ok(buffer.len())
            }
        }
        let file = DataFile {
            key: "a.csv".into(),
            md5: None,
        };
        let error = read_file(
            Box::new(Endless),
            &file,
            &Columns::parse(SCHEMA).unwrap(),
            &selection(""),
            |_| Ok(()),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("row is longer than"),
            "{error:#}"
        );
        // A row at the limit is read.
        let mut record = Vec::new();
        let long = format!("{}\nnext\n", "k".repeat(ROW_LIMIT));
        let mut reader = std::io::BufReader::new(long.as_bytes());
        assert!(next_record(&mut reader, &mut record).unwrap());
        assert_eq!(record.len(), ROW_LIMIT);
        assert!(next_record(&mut reader, &mut record).unwrap());
        assert_eq!(record, b"next");
        assert!(!next_record(&mut reader, &mut record).unwrap());
    }

    #[test]
    fn quoted_fields_keep_commas_quotes_and_line_endings() {
        let mut record = Vec::new();
        let mut fields = Vec::new();
        let mut reader = std::io::BufReader::new(
            &b"\"a,b\",\"say \"\"hi\"\"\",\"two\nlines\",,plain\r\nx\n"[..],
        );
        assert!(next_record(&mut reader, &mut record).unwrap());
        split_fields(&record, &mut fields).unwrap();
        assert_eq!(fields, ["a,b", "say \"hi\"", "two\nlines", "", "plain"]);
        assert!(next_record(&mut reader, &mut record).unwrap());
        split_fields(&record, &mut fields).unwrap();
        assert_eq!(fields, ["x"]);
    }

    /// A local inventory: its manifest, and data files beneath it.
    fn local(files: &[(&str, &[u8])], listed: &[&str]) -> (tempfile::TempDir, PathBuf) {
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path().join("inventory");
        for (name, bytes) in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        let manifest = serde_json::json!({
            "sourceBucket": "data",
            "fileFormat": "CSV",
            "fileSchema": SCHEMA,
            "files": listed.iter().map(|key| serde_json::json!({"key": key})).collect::<Vec<_>>(),
        });
        let path = root.join("manifest.json");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&path, manifest.to_string()).unwrap();
        (temp, path)
    }

    fn read_local(manifest: &std::path::Path) -> Result<Vec<(String, usize)>> {
        let (sender, mut receiver) = mpsc::channel(1024);
        read(
            &Location::Local(manifest.to_owned()),
            &selection(""),
            &AtomicBool::new(false),
            &sender,
        )?;
        drop(sender);
        let mut rows = Vec::new();
        while let Ok(row) = receiver.try_recv() {
            rows.push((row.key, row.file));
        }
        Ok(rows)
    }

    #[test]
    fn a_local_manifest_reads_its_data_files_beneath_its_directory() {
        let row = |key: &str| format!("data,{key},v,true,false,1,t,e\n");
        let (_temp, manifest) = local(
            &[
                ("one.csv", row("a").as_bytes()),
                ("inv/data/two.csv.gz", &gzip(row("b").as_bytes())),
            ],
            &["one.csv", "inv/data/two.csv.gz"],
        );
        assert_eq!(
            read_local(&manifest).unwrap(),
            [("a".to_owned(), 0), ("b".to_owned(), 1)]
        );
    }

    #[test]
    fn a_local_manifest_cannot_name_files_outside_its_directory() {
        let row = b"data,a,v,true,false,1,t,e\n";
        for key in [
            "../outside.csv",
            "/etc/passwd",
            "inv/../../outside.csv",
            "a//b.csv",
        ] {
            let (temp, manifest) = local(&[("one.csv", row)], &[key]);
            std::fs::write(temp.path().join("outside.csv"), row).unwrap();
            let error = format!("{:#}", read_local(&manifest).unwrap_err());
            assert!(
                error.contains("not a path beneath its manifest"),
                "{key:?}: {error}"
            );
        }
        // The directory itself is no data file.
        let (_temp, manifest) = local(&[("one.csv", row)], &[""]);
        assert!(read_local(&manifest).is_err());
        // Nor through a symlink, to a file or to a directory.
        let (temp, manifest) = local(&[("one.csv", row)], &["link.csv"]);
        std::fs::write(temp.path().join("outside.csv"), row).unwrap();
        std::os::unix::fs::symlink(
            temp.path().join("outside.csv"),
            manifest.with_file_name("link.csv"),
        )
        .unwrap();
        assert!(read_local(&manifest).is_err());
        let (temp, manifest) = local(&[("one.csv", row)], &["away/outside.csv"]);
        std::fs::write(temp.path().join("outside.csv"), row).unwrap();
        std::os::unix::fs::symlink(temp.path(), manifest.with_file_name("away")).unwrap();
        assert!(read_local(&manifest).is_err());
    }

    #[test]
    fn a_local_manifest_is_a_regular_file_of_bounded_length() {
        let (temp, manifest) = local(&[("one.csv", b"data,a,v,true,false,1,t,e\n")], &["one.csv"]);
        let link = temp.path().join("link.json");
        std::os::unix::fs::symlink(&manifest, &link).unwrap();
        let error = format!("{:#}", read_local(&link).unwrap_err());
        assert!(error.contains("open S3 inventory manifest"), "{error}");
        assert!(read_local(temp.path()).is_err());
        assert!(read_local(&temp.path().join("missing.json")).is_err());
        let long = std::fs::File::create(&manifest).unwrap();
        long.set_len(MANIFEST_LIMIT + 1).unwrap();
        let error = format!("{:#}", read_local(&manifest).unwrap_err());
        assert!(error.contains("manifest is longer than"), "{error}");
    }
}
