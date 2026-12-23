use super::*;
use crate::{
    hashing::Digest,
    proto::{ContentDigest, Kind},
};
use anyhow::{anyhow, bail, ensure, Context};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};

/// Which files to hash, and how the merge asks for them.
pub(super) struct Requests<'a> {
    pub(super) hashes: Hashes,
    pub(super) wanted: Receiver<Vec<bool>>,
    pub(super) hashed: &'a Sender<Result<Vec<ContentDigest>>>,
}

pub(super) fn scan(
    operand: &Operand,
    algorithm: HashAlgorithm,
    requests: Requests,
    manifest_parent: Option<(u64, u64)>,
    send: &Rows,
) -> Result<()> {
    let Requests {
        hashes,
        wanted,
        hashed,
    } = requests;
    let on_request = hashes == Hashes::OnRequest;
    let args = &operand.args;
    let location = &args.native.locations[0];
    let endpoint = crate::transfer::endpoint(location, args)?;
    let mut ctl = crate::transfer::connect_ctl(&endpoint, args)?;
    let roots = crate::transfer::register_source_roots(
        &mut *ctl,
        std::slice::from_ref(location),
        args,
        0,
        0,
    )?;
    let tree = Tree {
        source: roots[0].selection.clone(),
        path: location.path.clone(),
        directory: operand.directory,
        ignore: args.selection.ignore_lines.clone(),
        where_expression: args.selection.where_expression.clone(),
        expression_now: args.selection.expressions.now,
        digest: (hashes != Hashes::None).then_some(algorithm),
        on_request,
    };
    // The selection can leave out a named file, but never a directory.
    let selects = !tree.ignore.is_empty() || tree.where_expression.is_some();
    let named_file = !operand.directory && roots[0].expected_leaf.is_some();
    let mut found = named_file && selects;
    let send = |rows| {
        let sent = send.blocking_send(Ok(rows));
        sent.map_err(|_| anyhow!("comparison ended"))
    };
    let end = |found| {
        ensure!(found, "the scan of {} is empty", display(&location.path));
        send(None)
    };
    let mut wants = move |wait| {
        Ok(match wanted.recv_timeout(wait) {
            Ok(wanted) => Wanted::Rows(wanted),
            Err(RecvTimeoutError::Timeout) => Wanted::Nothing,
            Err(RecvTimeoutError::Disconnected) => Wanted::End,
        })
    };
    ctl.read_tree(tree, &mut wants, &mut |reply| {
        let rows = match reply {
            Reply::Digests(digests) => {
                let sent = hashed.send(Ok(digests));
                return sent.map_err(|_| anyhow!("comparison ended"));
            }
            Reply::Rows(rows) if on_request && rows.is_empty() => return end(found),
            Reply::Rows(rows) => rows,
        };
        found = true;
        let row = |(entry, digest): Row| -> Result<Entry> {
            let hashed = hashes == Hashes::All && entry.kind == Kind::File;
            ensure!(
                digest.is_some() == hashed,
                "unexpected digest reply for {}",
                display(&entry.path)
            );
            if entry.kind == Kind::Dir {
                ensure!(
                    manifest_parent != Some((entry.dev, entry.ino)),
                    "write the manifest outside the tree it describes"
                );
            }
            let value = match entry.kind {
                Kind::File => Value::File(File {
                    size: entry.size,
                    mtime: Some((entry.mtime, entry.mtime_nsec)),
                    etag: None,
                    digest: digest.map(|hash| Digest::from_hash(algorithm, &hash).value),
                }),
                Kind::Dir => Value::Directory,
                Kind::Symlink => Value::Symlink {
                    target: entry.link.context("missing symlink target")?,
                },
                kind => bail!(
                    "unsupported entry kind {kind:?} at {}",
                    display(&entry.path)
                ),
            };
            Ok(Entry {
                path: entry.path,
                value,
                storage: None,
            })
        };
        send(Some(rows.into_iter().map(row).collect::<Result<_>>()?))
    })?;
    if on_request {
        return Ok(());
    }
    end(found)
}
