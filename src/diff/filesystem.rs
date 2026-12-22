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
    )?;
    let tree = Tree {
        source: roots[0].selection.clone(),
        path: location.path.clone(),
        ignore: args.selection.ignore_lines.clone(),
        where_expression: args.selection.where_expression.clone(),
        expression_now: args.selection.expressions.now,
        digest: (mode == Mode::Content).then_some(algorithm),
    };
    ctl.read_tree(tree, &mut |rows| {
        let row = |(entry, digest): Row| -> Result<Entry> {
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
    })
}
