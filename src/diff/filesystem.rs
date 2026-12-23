use super::*;
use crate::{hashing::Digest, proto::Kind};
use anyhow::{bail, ensure, Context};

pub(super) fn scan(
    operand: &Operand,
    mode: Mode,
    algorithm: HashAlgorithm,
    manifest_parent: Option<(u64, u64)>,
    mut send: impl FnMut(Vec<Entry>) -> Result<()>,
) -> Result<()> {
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
        false,
    )?;
    let tree = Tree {
        source: roots[0].selection.clone(),
        path: location.path.clone(),
        directory: operand.directory,
        ignore: args.selection.ignore_lines.clone(),
        where_expression: args.selection.where_expression.clone(),
        expression_now: args.selection.expressions.now,
        digest: (mode == Mode::Content).then_some(algorithm),
    };
    // The selection can leave out a named file, but never a directory.
    let selects = !tree.ignore.is_empty() || tree.where_expression.is_some();
    let named_file = !operand.directory && roots[0].expected_leaf.is_some();
    let mut found = named_file && selects;
    ctl.read_tree(tree, &mut |rows| {
        found |= !rows.is_empty();
        let row = |(entry, digest): Row| -> Result<Entry> {
            let hashed = mode == Mode::Content && entry.kind == Kind::File;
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
        send(rows.into_iter().map(row).collect::<Result<_>>()?)
    })?;
    ensure!(found, "the scan of {} is empty", display(&location.path));
    Ok(())
}
