use super::*;
use anyhow::bail;
use serde::de::DeserializeOwned;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::path::Path;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    syq_manifest: u32,
    hash_algorithm: HashAlgorithm,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct End {
    entries: u64,
}

fn line(out: &mut impl Write, value: &impl Serialize) -> Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}

pub(super) fn write(
    path: &Path,
    operand: &Operand,
    algorithm: HashAlgorithm,
    rows: impl Iterator<Item = Result<Entry>>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().context("manifest needs a filename")?;
    ensure!(
        !path.as_os_str().as_bytes().ends_with(b"/"),
        "manifest needs a filename"
    );
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(parent)?;
    let loc = &operand.args.native.locations[0];
    if operand.args.storage.options.is_none() && !loc.is_remote() {
        let cwd = operand.args.native.source_cwd.as_deref().unwrap_or(b".");
        let src = Path::new(std::ffi::OsStr::from_bytes(cwd))
            .join(std::ffi::OsStr::from_bytes(&loc.path));
        if std::fs::symlink_metadata(&src)?.is_dir() {
            ensure!(
                !parent.canonicalize()?.starts_with(src.canonicalize()?),
                "write the manifest outside the tree it describes"
            );
        }
    }
    use crate::state_file::{Durability, Publish};
    let published = crate::state_file::write_atomic_at_with(
        &dir,
        name,
        0o600,
        Publish::NoClobber,
        Durability::FileSynced,
        |f| -> Result<()> {
            let mut out = BufWriter::new(f);
            line(
                &mut out,
                &Header {
                    syq_manifest: 1,
                    hash_algorithm: algorithm,
                },
            )?;
            let mut count = 0;
            let mut previous = None;
            for row in rows {
                let mut row = row?;
                ensure!(
                    previous.as_ref().is_none_or(|p| p < &row.path),
                    "manifest scan returned duplicate or out-of-order paths"
                );
                if let Value::File(file) = &mut row.value {
                    ensure!(file.digest.is_some(), "manifest entry missing digest");
                    file.etag = None;
                    file.mtime = None;
                }
                line(&mut out, &row)?;
                previous = Some(row.path);
                count += 1;
            }
            line(&mut out, &End { entries: count })?;
            out.flush()?;
            Ok(())
        },
    )?;
    ensure!(published, "manifest {path:?} already exists");
    Ok(())
}

pub(super) struct Reader {
    pub(super) algorithm: HashAlgorithm,
    file: BufReader<std::fs::File>,
    count: u64,
    done: bool,
    buffer: Vec<u8>,
}
fn next_line<T: DeserializeOwned>(file: &mut impl BufRead, buf: &mut Vec<u8>) -> Result<T> {
    buf.clear();
    let mut limited = file.take(16 << 20);
    limited.read_until(b'\n', buf)?;
    ensure!(
        buf.ends_with(b"\n"),
        "truncated or oversized manifest record"
    );
    Ok(serde_json::from_slice(buf)?)
}
impl Reader {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
            .with_context(|| format!("open manifest {path:?}"))?;
        ensure!(
            file.metadata()?.is_file(),
            "manifest must be a regular file"
        );
        let mut file = BufReader::new(file);
        let mut buffer = Vec::new();
        let header: Header = next_line(&mut file, &mut buffer)?;
        ensure!(
            header.syq_manifest == 1,
            "unsupported manifest version {}",
            header.syq_manifest
        );
        ensure!(
            matches!(
                header.hash_algorithm,
                HashAlgorithm::Sha256 | HashAlgorithm::Blake3
            ),
            "unsupported manifest algorithm"
        );
        Ok(Self {
            algorithm: header.hash_algorithm,
            file,
            count: 0,
            done: false,
            buffer,
        })
    }
    fn row(&mut self) -> Result<Option<Entry>> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Record {
            Entry(Entry),
            End(End),
        }
        match next_line(&mut self.file, &mut self.buffer)? {
            Record::Entry(mut entry) => {
                crate::proto::validate_relative_path(&entry.path)?;
                if let Value::File(file) = &mut entry.value {
                    let digest = file.digest.take().context("manifest file lacks digest")?;
                    file.digest = Some(crate::hashing::Digest::new(self.algorithm, digest)?.value);
                }
                self.count += 1;
                Ok(Some(entry))
            }
            Record::End(end) => {
                ensure!(
                    end.entries == self.count,
                    "manifest entry count differs from footer"
                );
                if !self.file.fill_buf()?.is_empty() {
                    bail!("data after manifest footer");
                }
                Ok(None)
            }
        }
    }
}
impl Iterator for Reader {
    type Item = Result<Entry>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let row = self.row().transpose();
        self.done = !matches!(row, Some(Ok(_)));
        row
    }
}
