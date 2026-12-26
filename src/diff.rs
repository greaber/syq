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

mod batches;
mod endpoint;
mod filesystem;
mod manifest;
pub(crate) mod mapped;
mod reading;
use crate::hashing::HashAlgorithm;
use anyhow::{ensure, Context};
pub(crate) use endpoint::{read, row_size, OnRequest, Reply, Row, Tree, Wanted, Wants};
#[cfg(test)]
pub(crate) use endpoint::{Paths, LOCAL_WINDOW, UNASKED};
pub(crate) use merge::Mode;
use reading::{Asker, Digests, Entries, Reading, Source};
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

/// Which files a scan of a filesystem hashes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hashes {
    None,
    All,
    /// Those that the merge finds to matter.
    OnRequest(OnRequest),
}

impl Operand {
    /// Whether comparing this tree takes no other machine.
    fn is_local(&self) -> bool {
        self.args.storage.options.is_none() && !self.args.native.locations[0].is_remote()
    }

    /// Start to read the tree. All files of a filesystem are hashed, or, if
    /// `unasked` is given, those that the reader needs and so much ahead.
    fn read<'scope>(
        &'scope self,
        scope: &'scope std::thread::Scope<'scope, '_>,
        mode: Mode,
        algorithm: HashAlgorithm,
        rehash: bool,
        unasked: Option<u64>,
        manifest_parent: Option<(u64, u64)>,
    ) -> Result<Reading<'scope>> {
        let (wanted, unwanted) = tokio::sync::oneshot::channel();
        let s3 = self.args.storage.options.is_some();
        let window = if self.is_local() {
            endpoint::LOCAL_WINDOW
        } else {
            endpoint::REMOTE_WINDOW
        };
        let hashes = match unasked {
            _ if s3 || mode != Mode::Content => Hashes::None,
            None => Hashes::All,
            Some(unasked) => Hashes::OnRequest(OnRequest { window, unasked }),
        };
        // Digests come behind rows on one connection, so nothing may keep it
        // from being read. The scan itself then bounds the rows.
        let on_request = matches!(hashes, Hashes::OnRequest(_));
        // Each batch has a row, and then there is the end.
        let room = if on_request {
            endpoint::window_rows(window) + 1
        } else {
            4
        };
        let (send, receive) = tokio::sync::mpsc::channel(room);
        let (questions, asked) = crate::s3::compare::questions();
        let (want, requests) = std::sync::mpsc::channel();
        let (hashed, digests) = std::sync::mpsc::channel();
        let task = std::thread::Builder::new()
            .name("syq-compare-scan".into())
            .spawn_scoped(scope, move || {
                let scanned = if s3 {
                    crate::s3::compare::scan(self, mode, algorithm, rehash, &send, asked, unwanted)
                } else {
                    let wants = filesystem::Requests {
                        hashes,
                        wanted: requests,
                        hashed: &hashed,
                    };
                    filesystem::scan(self, algorithm, wants, manifest_parent, &send)
                };
                if let Err(error) = scanned {
                    // Whoever waits for either has to hear of it.
                    let _ = hashed.send(Err(anyhow::anyhow!("{error:#}")));
                    let _ = send.blocking_send(Err(error));
                }
            })?;
        let asker = if s3 {
            Asker::Objects(questions)
        } else if on_request {
            Asker::Files(reading::Requests::new(want, window))
        } else {
            Asker::Known
        };
        Ok(Reading {
            entries: Entries::new(Source::Scan(receive, Some(task))),
            asker,
            digests: on_request.then(|| Digests::new(digests, algorithm)),
            wanted: Some(wanted),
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
                let tree = left.read(scope, mode, algorithm, rehash, None, parent)?;
                merge::with_digests(scope, tree)
            })?;
            return Ok(0);
        }
        // What is hashed unasked saves a round trip or the time to connect. There
        // is neither to save within this process.
        let other = operation.other_tree();
        let local = left.is_local() && other.is_none_or(|other| other.is_local());
        let unasked = Some(if local { 0 } else { endpoint::UNASKED });
        let mut out = BufWriter::new(crate::output::command_stdout());
        let check = manifest.is_some();
        let mut emit = |change: merge::Change, path: &[u8], dst: Option<&[u8]>| -> Result<()> {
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
                let path = crate::results::tagged(path);
                let row = match dst {
                    Some(dst) => serde_json::json!({
                        "status": status, "src": path, "dst": crate::results::tagged(dst)
                    }),
                    None => serde_json::json!({"status": status, "path": path}),
                };
                serde_json::to_writer(&mut out, &row)?;
                writeln!(out)?;
            } else if let Some(dst) = dst {
                writeln!(out, "{status}\t{}\t{}", display(path), display(dst))?;
            } else {
                writeln!(out, "{status}\t{}", display(path))?;
            }
            Ok(())
        };
        if let Operation::Pair(right) = &operation {
            if left.args.mapping.input.is_some() {
                let different =
                    mapped::compare(&left, right, mode, algorithm, rehash, |change, src, dst| {
                        emit(change, src, Some(dst))
                    })?;
                out.flush()?;
                return Ok(i32::from(different));
            }
        }
        let emit = |change, path: &[u8]| emit(change, path, None);
        let a = left.read(scope, mode, algorithm, rehash, unasked, None)?;
        let count = if let Operation::Pair(other) = &operation {
            let b = other.read(scope, mode, algorithm, rehash, unasked, None)?;
            merge::compare(a, b, mode, emit)?
        } else {
            let recorded = manifest.context("missing manifest")?;
            let recorded = Reading {
                entries: Entries::new(Source::Manifest(recorded)),
                asker: Asker::Known,
                digests: None,
                wanted: None,
            };
            merge::compare(recorded, a, mode, emit)?
        };
        out.flush()?;
        Ok(i32::from(count > 0))
    })
}
