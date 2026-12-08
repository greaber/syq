use super::*;
use anyhow::bail;
use serde::de::DeserializeOwned;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read};
use std::os::fd::AsRawFd;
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

pub(super) fn write<I: Iterator<Item = Result<Entry>>>(
    path: &Path,
    operand: &Operand,
    algorithm: HashAlgorithm,
    scan: impl FnOnce(Option<(u64, u64)>) -> Result<I>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let leaf = path
        .as_os_str()
        .as_bytes()
        .rsplit(|b| *b == b'/')
        .next()
        .unwrap_or_default();
    let name = std::ffi::OsStr::from_bytes(leaf);
    ensure!(
        !matches!(leaf, b"" | b"." | b".."),
        "manifest needs a filename"
    );
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(parent)?;
    let leaf = std::ffi::CString::new(leaf)?;
    match crate::rooted::metadata_at(dir.as_raw_fd(), &leaf) {
        Ok(_) => bail!("manifest {path:?} already exists"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspect manifest {path:?}")),
    }
    let loc = &operand.args.native.locations[0];
    let mut output_parent = None;
    if operand.args.storage.options.is_none() && !loc.is_remote() {
        use std::os::unix::fs::MetadataExt;
        let cwd = operand.args.native.source_cwd.as_deref().unwrap_or(b".");
        let src = Path::new(std::ffi::OsStr::from_bytes(cwd))
            .join(std::ffi::OsStr::from_bytes(&loc.path));
        let root = if operand.args.native.follow {
            std::fs::metadata(&src)?
        } else {
            std::fs::symlink_metadata(&src)?
        };
        if root.is_dir() {
            let mut ancestor = dir.try_clone()?;
            let parent = ancestor.metadata()?;
            let mut id = (parent.dev(), parent.ino());
            output_parent = Some(id);
            loop {
                ensure!(
                    id != (root.dev(), root.ino()),
                    "write the manifest outside the tree it describes"
                );
                ancestor = crate::rooted::open_operator_directory_at(&ancestor, b"..")?;
                let parent = ancestor.metadata()?;
                let next = (parent.dev(), parent.ino());
                if next == id {
                    break;
                }
                id = next;
            }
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
            for row in scan(output_parent)? {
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
    previous: Option<Vec<u8>>,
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
    pub(super) fn open(path: &Path, follow: bool) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(
                (if follow { 0 } else { libc::O_NOFOLLOW }) | libc::O_NONBLOCK | libc::O_NOCTTY,
            )
            .open(path)
            .with_context(|| format!("open manifest {path:?}"))?;
        ensure!(
            file.metadata()?.is_file(),
            "manifest must be a regular file"
        );
        let mut file = BufReader::new(file);
        let mut buffer = Vec::new();
        let header: Header = next_line(&mut file, &mut buffer).context("manifest line 1")?;
        ensure!(
            header.syq_manifest == 1,
            "manifest line 1: unsupported manifest version {}",
            header.syq_manifest
        );
        ensure!(
            matches!(
                header.hash_algorithm,
                HashAlgorithm::Sha256 | HashAlgorithm::Blake3
            ),
            "manifest line 1: unsupported manifest algorithm"
        );
        Ok(Self {
            algorithm: header.hash_algorithm,
            file,
            count: 0,
            done: false,
            previous: None,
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
                ensure!(
                    self.previous.as_ref().is_none_or(|p| p < &entry.path),
                    "duplicate or out-of-order manifest path"
                );
                self.previous = Some(entry.path.clone());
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
        let line = self.count + 2;
        let row = self
            .row()
            .with_context(|| format!("manifest line {line}"))
            .transpose();
        self.done = !matches!(row, Some(Ok(_)));
        row
    }
}
