use super::*;
use crate::{
    hashing::Digest,
    proto::{ContentDigest, Kind},
};
use anyhow::{anyhow, bail, ensure, Context};
use std::collections::VecDeque;
use std::sync::{
    mpsc::{Receiver, RecvTimeoutError, Sender},
    Mutex,
};

/// Which files to hash, and how the merge asks for them.
pub(super) struct Requests<'a> {
    pub(super) hashes: Hashes,
    pub(super) wanted: Receiver<Vec<bool>>,
    pub(super) hashed: &'a Sender<Result<Vec<ContentDigest>>>,
}

/// What a helper has sent ahead. Nothing here keeps it waiting, so it must keep
/// to its window and to what it was asked for.
#[derive(Default)]
pub(super) struct Ahead {
    /// The room of the rows without a decision, and whether they have a digest.
    rows: VecDeque<(usize, bool)>,
    /// The room of those whose digests were asked for and have not come.
    asked: VecDeque<usize>,
    /// What all of them take.
    size: usize,
}

impl Ahead {
    pub(super) fn sent(&mut self, rows: &[Row], window: usize) -> Result<()> {
        let taken = |(entry, digest): &Row| (endpoint::room(entry), digest.is_some());
        self.rows.extend(rows.iter().map(taken));
        self.size += rows.iter().map(|row| taken(row).0).sum::<usize>();
        ensure!(self.size <= window, "more entries than may be sent ahead");
        Ok(())
    }
    pub(super) fn decided(&mut self, wanted: &[bool]) {
        for ((size, hashed), wanted) in self.rows.drain(..wanted.len()).zip(wanted) {
            if *wanted && !hashed {
                self.asked.push_back(size);
            } else {
                self.size -= size;
            }
        }
    }
    pub(super) fn hashed(&mut self, digests: usize) -> Result<()> {
        ensure!(
            (1..=self.asked.len()).contains(&digests),
            "not the digests that were asked for"
        );
        self.size -= self.asked.drain(..digests).sum::<usize>();
        Ok(())
    }
}

pub(super) fn register(
    operand: &Operand,
) -> Result<(
    Box<dyn crate::conn::Conn>,
    crate::proto::RegisteredSourceRoot,
)> {
    let args = &operand.args;
    let location = &args.native.locations[0];
    let endpoint = crate::transfer::endpoint(location, args)?;
    let mut ctl = crate::transfer::connect_ctl(&endpoint, args)?;
    let mut roots = crate::transfer::register_source_roots(
        &mut *ctl,
        std::slice::from_ref(location),
        args,
        0,
        0,
    )?;
    Ok((ctl, roots.pop().context("missing comparison root")?))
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
    let on_request = match hashes {
        Hashes::OnRequest(on_request) => Some(on_request),
        Hashes::None | Hashes::All => None,
    };
    let args = &operand.args;
    let location = &args.native.locations[0];
    let (mut ctl, root) = register(operand)?;
    let tree = Tree {
        source: root.selection,
        mapped: None,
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
    let named_file = !operand.directory && root.expected_leaf.is_some();
    let mut found = named_file && selects;
    let mut ended = false;
    let send = |rows| {
        let sent = send.blocking_send(Ok(rows));
        sent.map_err(|_| anyhow!("comparison ended"))
    };
    let end = |found| {
        ensure!(found, "the scan of {} is empty", display(&location.path));
        send(None)
    };
    let ahead = &Mutex::new(Ahead::default());
    let mut wants = move |wait| {
        Ok(match wanted.recv_timeout(wait) {
            Ok(wanted) if wanted.is_empty() => Wanted::End,
            Ok(wanted) => {
                ahead.lock().unwrap().decided(&wanted);
                Wanted::Rows(wanted)
            }
            Err(RecvTimeoutError::Timeout) => Wanted::Nothing,
            // The merge has failed, and all that was asked for is in vain.
            Err(RecvTimeoutError::Disconnected) => bail!("comparison ended"),
        })
    };
    ctl.read_tree(tree, &mut wants, &mut |reply| {
        let rows = match reply {
            Reply::Digests(digests) => {
                ahead.lock().unwrap().hashed(digests.len())?;
                let sent = hashed.send(Ok(digests));
                return sent.map_err(|_| anyhow!("comparison ended"));
            }
            Reply::End if on_request.is_some() => {
                // No digests at all say that it is complete.
                let _ = hashed.send(Ok(Vec::new()));
                return Ok(());
            }
            Reply::End => return end(found),
            Reply::Rows(_) if ended => bail!("entries after the last one"),
            Reply::Rows(rows) if on_request.is_some() && rows.is_empty() => {
                ended = true;
                return end(found);
            }
            Reply::Rows(rows) => rows,
        };
        found |= !rows.is_empty();
        if let Some(on_request) = on_request {
            ahead.lock().unwrap().sent(&rows, on_request.window)?;
        }
        let row = |(entry, digest): Row| -> Result<Entry> {
            let hashed = match hashes {
                Hashes::None => digest.is_none(),
                Hashes::All => digest.is_some() == (entry.kind == Kind::File),
                Hashes::OnRequest(_) => digest.is_none() || entry.kind == Kind::File,
            };
            ensure!(
                hashed,
                "unexpected digest reply for {}",
                display(&entry.path)
            );
            if entry.kind == Kind::Dir {
                ensure!(
                    manifest_parent != Some((entry.dev, entry.ino)),
                    "write the manifest outside the tree it describes"
                );
            }
            convert((entry, digest), algorithm)
        };
        send(Some(rows.into_iter().map(row).collect::<Result<_>>()?))
    })
}

pub(super) fn convert((entry, digest): Row, algorithm: HashAlgorithm) -> Result<Entry> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_helper_keeps_to_its_window_and_to_what_it_was_asked() {
        let row = |hashed: bool| -> Row {
            let root = std::path::Path::new("/");
            let metadata = std::fs::metadata(root).unwrap();
            let entry = crate::fsops::entry_from_meta(vec![b'a'; 776], root, &metadata).unwrap();
            (entry, hashed.then_some([1; 32]))
        };
        let rows = |count| (0..count).map(|_| row(false)).collect::<Vec<_>>();
        assert_eq!(endpoint::room(&row(false).0), 1000);
        let mut ahead = Ahead::default();
        ahead.sent(&rows(2), 3500).unwrap();
        ahead.sent(&rows(1), 3500).unwrap();
        ahead.decided(&[true, false]);
        // The digest is still to come, so just the other one has made room.
        ahead.sent(&rows(1), 3500).unwrap();
        // Few rows with long paths take as much room as many others.
        assert!(ahead.sent(&rows(1), 3500).is_err());
        let mut ahead = Ahead::default();
        ahead.sent(&rows(3), 3500).unwrap();
        ahead.decided(&[true, false, true]);
        assert!(ahead.hashed(0).is_err());
        assert!(ahead.hashed(3).is_err());
        ahead.hashed(1).unwrap();
        ahead.sent(&rows(2), 3500).unwrap();
        ahead.hashed(1).unwrap();
        assert!(ahead.hashed(1).is_err());
        // A digest that came along does not come again.
        let mut ahead = Ahead::default();
        ahead
            .sent(&[row(true), row(true), row(false)], 3500)
            .unwrap();
        ahead.decided(&[true, true, true]);
        ahead.sent(&rows(2), 3500).unwrap();
        ahead.hashed(1).unwrap();
        assert!(ahead.hashed(1).is_err());
    }
}
