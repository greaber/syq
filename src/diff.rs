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

/// Takes the entries of a scan in path order, by the batch. `None` says that
/// they were all, which no scan that just ends does.
pub(crate) type Rows = tokio::sync::mpsc::Sender<Result<Option<Vec<Entry>>>>;

/// A tree, or the manifest of one, as it is read.
struct Reading<'scope> {
    entries: Box<dyn Iterator<Item = Result<Entry>> + Send + 'scope>,
    /// Asks about its objects, if they are in S3.
    questions: Option<crate::s3::compare::Questions>,
}

impl Operand {
    fn read<'scope>(
        &'scope self,
        scope: &'scope std::thread::Scope<'scope, '_>,
        mode: Mode,
        algorithm: HashAlgorithm,
        rehash: bool,
        manifest_parent: Option<(u64, u64)>,
    ) -> Result<Reading<'scope>> {
        let (send, mut receive) = tokio::sync::mpsc::channel(4);
        let (questions, asked) = crate::s3::compare::questions();
        let s3 = self.args.storage.options.is_some();
        let task = std::thread::Builder::new()
            .name("syq-compare-scan".into())
            .spawn_scoped(scope, move || {
                let batch = |rows| {
                    let sent = send.blocking_send(Ok(rows));
                    sent.map_err(|_| anyhow::anyhow!("comparison ended"))
                };
                let scanned = if s3 {
                    crate::s3::compare::scan(self, mode, algorithm, rehash, &send, asked)
                } else {
                    filesystem::scan(self, mode, algorithm, manifest_parent, |rows| {
                        batch(Some(rows))
                    })
                    .and_then(|()| batch(None))
                };
                if let Err(error) = scanned {
                    let _ = send.blocking_send(Err(error));
                }
            })?;
        let mut task = Some(task);
        let mut rows = Vec::new().into_iter();
        let mut done = false;
        let entries = std::iter::from_fn(move || loop {
            if let Some(row) = rows.next() {
                return Some(Ok(row));
            }
            if done {
                return None;
            }
            let failed = match receive.blocking_recv() {
                Some(Ok(Some(batch))) => {
                    rows = batch.into_iter();
                    continue;
                }
                Some(Ok(None)) => None,
                Some(Err(error)) => Some(Err(error)),
                None => {
                    let panicked = task.take().is_some_and(|task| task.join().is_err());
                    let how = if panicked { "panicked" } else { "ended early" };
                    Some(Err(anyhow::anyhow!("comparison scan {how}")))
                }
            };
            done = true;
            return failed;
        });
        Ok(Reading {
            entries: Box::new(entries),
            questions: s3.then_some(questions),
        })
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
                let tree = left.read(scope, mode, algorithm, rehash, parent)?;
                merge::with_digests(scope, tree)
            })?;
            return Ok(0);
        }
        let a = left.read(scope, mode, algorithm, rehash, None)?;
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
            let b = other.read(scope, mode, algorithm, rehash, None)?;
            merge::compare(a, b, mode, emit)?
        } else {
            let recorded = Reading {
                entries: Box::new(manifest.context("missing manifest")?),
                questions: None,
            };
            merge::compare(recorded, a, mode, emit)?
        };
        out.flush()?;
        Ok(i32::from(count > 0))
    })
}
