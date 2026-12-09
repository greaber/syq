use super::*;
use crate::{
    conn::{ok, Conn},
    hashing::Digest,
    proto::{Kind, Request, Response},
};
use anyhow::{bail, ensure, Context};
use rayon::prelude::*;

pub(super) fn scan(
    operand: &Operand,
    mode: Mode,
    algorithm: HashAlgorithm,
    manifest_parent: Option<(u64, u64)>,
    mut send: impl FnMut(Entry) -> Result<()>,
) -> Result<()> {
    let args = &operand.args;
    let location = &args.native.locations[0];
    let endpoint = crate::transfer::endpoint(location, args)?;
    let mut ctl = crate::transfer::connect_ctl(&endpoint, args)?;
    // Only a comparison of contents opens connections to hash files on. The
    // others read everything from the scan, and reserve no descriptors for
    // workers they never start.
    let count = if mode == Mode::Content {
        std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(16)
    } else {
        0
    };
    let roots = crate::transfer::register_source_roots(
        &mut *ctl,
        std::slice::from_ref(location),
        args,
        count,
        count,
    )?;
    let selection = &roots[0].selection;
    let ignore = crate::scan::build_ignore(&args.selection.ignore_lines)?;
    let mut workers: Vec<Option<Box<dyn Conn>>> = (0..count).map(|_| None).collect();
    let mut warning = None;
    ctl.send_expecting_ok(Request::ConfigureComparison, "configure ordered scan")?;
    ctl.scan(
        &location.path,
        Some(selection),
        false,
        &args.selection.ignore_lines,
        false,
        &mut |batch| {
            let mut rows = Vec::with_capacity(batch.len());
            for entry in batch {
                if entry.path.is_empty() && operand.directory {
                    if entry.kind == Kind::Symlink {
                        bail!(
                            "{} is a symlink; pass --follow to compare its directory",
                            display(&location.path)
                        );
                    }
                    ensure!(
                        entry.kind == Kind::Dir,
                        "expected a directory at {}",
                        display(&location.path)
                    );
                }
                if entry.kind == Kind::Dir {
                    ensure!(
                        manifest_parent != Some((entry.dev, entry.ino)),
                        "write the manifest outside the tree it describes"
                    );
                }
                let selected = if entry.path.is_empty() && entry.kind != Kind::Dir {
                    if crate::scan::selected_file_is_ignored(ignore.as_ref(), &location.path) {
                        continue;
                    }
                    crate::cli::native_basename(&location.path).unwrap_or(&entry.path)
                } else {
                    &entry.path
                };
                if !args
                    .selection
                    .expressions
                    .selects(&crate::expression::file_from_entry(&entry), selected)?
                {
                    continue;
                }
                let value = match entry.kind {
                    Kind::File => Value::File(File {
                        size: entry.size,
                        mtime: Some((entry.mtime, entry.mtime_nsec)),
                        etag: None,
                        digest: None,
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
                rows.push(Entry {
                    path: entry.path,
                    value,
                    storage: None,
                });
            }
            if mode == Mode::Content && !rows.is_empty() {
                let mut files: Vec<_> = rows
                    .iter_mut()
                    .filter_map(|row| {
                        if let Value::File(file) = &mut row.value {
                            Some((&row.path, file))
                        } else {
                            None
                        }
                    })
                    .collect();
                // Start expensive files first, without changing output order.
                files.sort_unstable_by_key(|(_, file)| std::cmp::Reverse(file.size));
                let lanes = count.min(files.len());
                let width = files.len().div_ceil(count).clamp(1, 32);
                let queue = std::sync::Mutex::new(files.as_mut_slice());
                workers[..lanes]
                    .par_iter_mut()
                    .try_for_each(|worker| -> Result<()> {
                        loop {
                            let files = {
                                let mut pending = queue.lock().unwrap();
                                let Some((_, first)) = pending.first() else {
                                    return Ok(());
                                };
                                // Pipeline small files to amortize SSH round trips. Hand
                                // larger files out individually, including sequential SHA-256.
                                let n = if first.size >= 64 << 10 {
                                    1
                                } else {
                                    width.min(pending.len())
                                };
                                pending.split_off_mut(..n).unwrap()
                            };
                            if worker.is_none() {
                                let mut conn = endpoint.connect_with_sources(
                                    false,
                                    roots.clone(),
                                    false,
                                    None,
                                )?;
                                let mut policy = args.hashing;
                                policy.algorithm = algorithm;
                                conn.send_expecting_ok(
                                    Request::ConfigureHashing(policy),
                                    "select comparison digest",
                                )?;
                                conn.send_expecting_ok(
                                    Request::ConfigureComparison,
                                    "configure parallel hashing",
                                )?;
                                *worker = Some(conn);
                            }
                            let conn = worker.as_mut().unwrap();
                            let depth = conn.reply_queue().unwrap_or(16).clamp(1, 32);
                            for group in files.chunks_mut(depth) {
                                for (path, _) in group.iter() {
                                    conn.send(Request::FileHash {
                                        path: crate::fsops::join(&location.path, path),
                                        source: Some(selection.join(path)?),
                                    })?;
                                }
                                for (path, file) in group {
                                    let Response::FileHash { size, hash } =
                                        ok(conn.recv()?, "hash source")?
                                    else {
                                        bail!("unexpected FileHash reply");
                                    };
                                    ensure!(
                                        size == file.size,
                                        "size changed while hashing {}",
                                        display(path)
                                    );
                                    file.digest = Some(Digest::from_hash(algorithm, &hash).value);
                                }
                            }
                        }
                    })?;
            }
            for row in rows {
                send(row)?;
            }
            Ok(())
        },
        &mut |_| Ok(()),
        &mut |error| {
            warning = Some(error.message);
        },
    )?;
    if let Some(message) = warning {
        bail!("{message}");
    }
    Ok(())
}
