//! Read-only comparison of filesystem and object storage entries.
mod merge;

use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    #[serde(with = "bytes")]
    pub(crate) path: Vec<u8>,
    pub(crate) value: Value,
    #[serde(skip)]
    pub(crate) storage: Option<Box<crate::s3::compare::Stored>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Value {
    File(File),
    Directory,
    Symlink {
        #[serde(with = "bytes")]
        target: Vec<u8>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct File {
    pub(crate) size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mtime: Option<(i64, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) digest: Option<String>,
}

fn display(path: &[u8]) -> String {
    if path.is_empty() {
        ".".to_owned()
    } else {
        crate::completion_details::display_bytes(path)
    }
}

mod bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        crate::results::tagged(bytes).serialize(s)
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        crate::mapping::WirePath::deserialize(d)?
            .into_bytes("manifest")
            .map_err(serde::de::Error::custom)
    }
}

mod endpoint;
mod filesystem;
mod manifest;
use crate::hashing::HashAlgorithm;
use anyhow::{ensure, Context};
pub(crate) use endpoint::{read, row_size, Row, Tree};
pub(crate) use merge::Mode;
use std::io::{BufWriter, Write};
use std::path::PathBuf;

pub(crate) struct Operand {
    pub(crate) args: crate::cli::Args,
    pub(crate) directory: bool,
}

pub(crate) enum Operation<T = Box<Operand>> {
    Pair(T),
    Write(PathBuf),
    Check(PathBuf),
}

impl<T> Operation<T> {
    pub(crate) fn other_tree(&self) -> Option<&T> {
        match self {
            Self::Pair(tree) => Some(tree),
            Self::Write(_) | Self::Check(_) => None,
        }
    }
}

pub(crate) struct Comparison {
    pub(crate) left: Operand,
    pub(crate) operation: Operation,
    pub(crate) mode: Mode,
    pub(crate) algorithm: Option<HashAlgorithm>,
    pub(crate) json: bool,
    pub(crate) rehash: bool,
}

impl Operand {
    fn stream<'scope>(
        &'scope self,
        scope: &'scope std::thread::Scope<'scope, '_>,
        mode: Mode,
        algorithm: HashAlgorithm,
        rehash: bool,
        manifest_parent: Option<(u64, u64)>,
    ) -> Result<impl Iterator<Item = Result<Entry>> + 'scope> {
        // A filesystem sends its entries by the batch, S3 as each is known.
        let s3 = self.args.storage.options.is_some();
        let (tx, rx) = std::sync::mpsc::sync_channel(if s3 { 256 } else { 4 });
        let join = std::thread::Builder::new()
            .name("syq-compare-scan".into())
            .spawn_scoped(scope, move || {
                let send = |rows: Vec<Entry>| {
                    tx.send(rows)
                        .map_err(|_| anyhow::anyhow!("comparison ended"))
                };
                if s3 {
                    crate::s3::compare::scan(self, mode, algorithm, rehash, |row| send(vec![row]))
                } else {
                    filesystem::scan(self, mode, algorithm, manifest_parent, send)
                }
            })?;
        // Closing the channel alone does not mean success: inspect the
        // producer's terminal result before reporting a complete scan.
        let mut task = Some(join);
        let mut rows = Vec::new().into_iter();
        Ok(std::iter::from_fn(move || loop {
            if let Some(row) = rows.next() {
                return Some(Ok(row));
            }
            match rx.recv() {
                Ok(batch) => rows = batch.into_iter(),
                Err(_) => {
                    return task
                        .take()?
                        .join()
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("comparison scan panicked")))
                        .err()
                        .map(Err)
                }
            }
        }))
    }
}

pub(crate) fn run(name: &str, argv: &[std::ffi::OsString]) -> Result<i32> {
    let Comparison {
        left,
        operation,
        mode,
        algorithm,
        json,
        rehash,
    } = crate::cli::compare::parse(name, argv)?;
    if left.args.native.locations[0].is_remote()
        || operation
            .other_tree()
            .is_some_and(|other| other.args.native.locations[0].is_remote())
    {
        crate::agent_socket::repair_from_tmux();
    }
    let manifest = if let Operation::Check(path) = &operation {
        Some(manifest::Reader::open(path, left.args.native.follow)?)
    } else {
        None
    };
    let algorithm = if let Some(reader) = &manifest {
        ensure!(
            algorithm.is_none_or(|a| a == reader.algorithm),
            "requested algorithm differs from manifest"
        );
        reader.algorithm
    } else {
        algorithm.unwrap_or_default()
    };
    std::thread::scope(|scope| {
        if let Operation::Write(path) = &operation {
            manifest::write(path, &left, algorithm, |parent| {
                left.stream(scope, mode, algorithm, rehash, parent)
            })?;
            return Ok(0);
        }
        let a = left.stream(scope, mode, algorithm, rehash, None)?;
        let mut out = BufWriter::new(crate::output::command_stdout());
        let check = manifest.is_some();
        let emit = |change: merge::Change, path: &[u8]| -> Result<()> {
            let status = match (check, change) {
                (true, merge::Change::Left) => "missing",
                (true, merge::Change::Right) => "extra",
                (true, merge::Change::Hash) => "hash-mismatch",
                (true, merge::Change::Size) => "size-mismatch",
                (_, merge::Change::Left) => "only-left",
                (_, merge::Change::Right) => "only-right",
                (_, merge::Change::Kind) => "kind-changed",
                _ => "modified",
            };
            if json {
                serde_json::to_writer(
                    &mut out,
                    &serde_json::json!({"status":status,"path":crate::results::tagged(path)}),
                )?;
                writeln!(out)?;
            } else {
                writeln!(out, "{status}\t{}", display(path))?;
            }
            Ok(())
        };
        let count = if let Operation::Pair(other) = &operation {
            let b = other.stream(scope, mode, algorithm, rehash, None)?;
            merge::compare(a, b, mode, emit)?
        } else {
            merge::compare(manifest.context("missing manifest")?, a, mode, emit)?
        };
        out.flush()?;
        Ok(i32::from(count > 0))
    })
}
