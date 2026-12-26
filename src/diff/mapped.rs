//! A mapping pairs names that need not sort alike, and one source can have
//! several destinations. Visit those pairs in destination order. Keep the
//! control connections open across batches and ask for contents only after
//! both entries are known.
use super::{
    display, endpoint::Paths, filesystem, merge, Entry, Mode, Operand, Reply, Row, Tree, Value,
    Wanted,
};
use crate::{
    conn::Conn,
    expression::Policy,
    hashing::HashAlgorithm,
    mapping::DeclaredKind,
    proto::{Kind, PathBytes, RegisteredPath},
    s3::compare::{Details, Mapped},
};
use anyhow::{bail, ensure, Context, Result};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Copy)]
pub(crate) struct Name<'a> {
    pub path: &'a [u8],
    pub kind: Option<DeclaredKind>,
    line: u64,
}

impl Name<'_> {
    pub(crate) fn check(&self, kind: Kind) -> Result<()> {
        if let Some(declared) = self.kind {
            ensure!(
                declared.matches(kind),
                "--mapping line {}: source {} does not have the declared kind {}",
                self.line,
                display(self.path),
                declared.label()
            );
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) enum Lookup {
    Missing,
    Excluded,
    Found(Entry),
}

struct Directory {
    ctl: Box<dyn Conn>,
    source: RegisteredPath,
    path: PathBytes,
    algorithm: HashAlgorithm,
}

impl Directory {
    fn read<'a>(
        &mut self,
        names: impl Iterator<Item = &'a [u8]>,
        hash: bool,
    ) -> Result<HashMap<PathBytes, Row>> {
        let names = names.collect::<BTreeSet<_>>();
        let mut rows = HashMap::new();
        if names.is_empty() {
            return Ok(rows);
        }
        let tree = Tree {
            source: self.source.clone(),
            path: self.path.clone(),
            mapped: Some(Paths(names.iter().map(|name| name.to_vec()).collect())),
            directory: true,
            ignore: Vec::new(),
            where_expression: None,
            expression_now: 0,
            digest: hash.then_some(self.algorithm),
            on_request: None,
        };
        let mut root = false;
        self.ctl
            .read_tree(tree, &mut |_| Ok(Wanted::End), &mut |reply| {
                let entries = match reply {
                    Reply::End => {
                        ensure!(root, "missing mapping directory");
                        return Ok(());
                    }
                    Reply::Rows(entries) => entries,
                    Reply::Digests(_) => bail!("unexpected mapping digests"),
                };
                for (entry, digest) in entries {
                    if !root {
                        ensure!(
                            entry.path.is_empty() && entry.kind == Kind::Dir,
                            "expected mapping directory"
                        );
                        root = true;
                        continue;
                    }
                    ensure!(
                        names.contains(entry.path.as_slice()),
                        "unexpected path in mapping reply"
                    );
                    ensure!(
                        digest.is_some() == (hash && entry.kind == Kind::File),
                        "unexpected mapping digest"
                    );
                    let path = entry.path.clone();
                    ensure!(
                        rows.insert(path, (entry, digest)).is_none(),
                        "duplicate mapping reply"
                    );
                }
                Ok(())
            })?;
        Ok(rows)
    }

    fn lookup(&mut self, names: &[Name], policy: &Policy) -> Result<Vec<Lookup>> {
        let entries = self.read(names.iter().map(|name| name.path), false)?;
        names
            .iter()
            .map(|name| {
                let Some(row) = entries.get(name.path) else {
                    return Ok(Lookup::Missing);
                };
                name.check(row.0.kind)?;
                if !policy.selects(&crate::expression::file_from_entry(&row.0), name.path)? {
                    return Ok(Lookup::Excluded);
                }
                Ok(Lookup::Found(filesystem::convert(
                    row.clone(),
                    self.algorithm,
                )?))
            })
            .collect()
    }

    fn complete(&mut self, wanted: Vec<(&mut Entry, Details)>) -> Result<()> {
        let names = wanted
            .iter()
            .filter(|(_, details)| details.digest)
            .map(|(entry, _)| entry.path.as_slice());
        let hashed = self.read(names, true)?;
        for (entry, details) in wanted {
            if !details.digest {
                continue;
            }
            let changed = || format!("file changed while comparing {}", display(&entry.path));
            let (current, digest) = hashed.get(&entry.path).with_context(changed)?;
            let Value::File(file) = &mut entry.value else {
                unreachable!()
            };
            ensure!(
                current.kind == Kind::File && current.size == file.size,
                "{}",
                changed()
            );
            file.digest = Some(
                crate::hashing::Digest::from_hash(
                    self.algorithm,
                    &digest.context("missing digest")?,
                )
                .value,
            );
        }
        Ok(())
    }
}

enum Endpoint {
    Files(Directory),
    Bucket(Box<Mapped>),
}

impl Endpoint {
    fn open<'a>(
        operand: &Operand,
        names: impl Iterator<Item = &'a [u8]>,
        algorithm: HashAlgorithm,
        rehash: bool,
        failure: tokio::sync::watch::Receiver<Option<String>>,
    ) -> Result<Self> {
        let args = &operand.args;
        if args.storage.options.is_some() {
            return Ok(Self::Bucket(Box::new(Mapped::open(
                operand, names, algorithm, rehash, failure,
            )?)));
        }
        let location = &args.native.locations[0];
        let (ctl, root) = filesystem::register(operand)?;
        if root
            .expected_leaf
            .as_ref()
            .is_some_and(|leaf| leaf.symlink_target.is_some())
        {
            bail!(
                "{} is a symlink; pass --follow to compare its directory",
                display(&location.path)
            );
        }
        ensure!(
            root.expected_leaf.is_none(),
            "expected a mapping directory at {}",
            display(&location.path)
        );
        Ok(Self::Files(Directory {
            ctl,
            source: root.selection,
            path: location.path.clone(),
            algorithm,
        }))
    }

    fn lookup(&mut self, names: &[Name], policy: &Policy) -> Result<Vec<Lookup>> {
        match self {
            Self::Files(dir) => dir.lookup(names, policy),
            Self::Bucket(bucket) => bucket.lookup(names, policy),
        }
    }

    fn complete(&mut self, wanted: Vec<(&mut Entry, Details)>) -> Result<()> {
        if wanted.is_empty() {
            return Ok(());
        }
        match self {
            Self::Files(dir) => dir.complete(wanted),
            Self::Bucket(bucket) => bucket.complete(wanted),
        }
    }
}

// All copies of an object must use the same kind and timestamp. In a
// mixed comparison these come from metadata, even if a listing happens
// to match one copy. Bucket-to-bucket listing and size modes stay cheap.
fn details(mode: Mode, entry: &Entry, other: &Entry) -> Option<Details> {
    let asks = mode.asks(entry, other);
    if entry.storage.is_none() {
        return asks.filter(|ask| ask.digest);
    }
    if mode == Mode::Metadata && !matches!(other.value, Value::Directory) {
        return Some(asks.unwrap_or_default());
    }
    asks
}

// Neither the connection nor the digest requests depend on the other
// endpoint's reply. As in a tree comparison both can be in flight together.
fn both<T: Send, U>(
    left: impl FnOnce() -> Result<T> + Send,
    right: impl FnOnce() -> Result<U>,
) -> Result<(T, U)> {
    std::thread::scope(|scope| {
        let first = std::thread::Builder::new().spawn_scoped(scope, left)?;
        let second = right();
        Ok((first.join().unwrap()?, second?))
    })
}

pub(super) fn compare(
    left: &Operand,
    right: &Operand,
    mode: Mode,
    algorithm: HashAlgorithm,
    rehash: bool,
    mut emit: impl FnMut(merge::Change, &[u8], &[u8]) -> Result<()>,
) -> Result<bool> {
    let input = crate::mapping::read_input(&left.args)?;
    let mut pairs = crate::mapping::read_mapping_manifest(input)?.entries;
    pairs.sort_unstable_by(|(_, a), (_, b)| a.dst.cmp(&b.dst));
    // Drop an in-flight S3 listing as soon as the other endpoint fails.
    let (failure, _) = tokio::sync::watch::channel(None);
    let open = |operand: &Operand, path: fn(&crate::mapping::ManifestEntry) -> &[u8]| {
        let names = pairs.iter().map(|(_, m)| path(m));
        let result = Endpoint::open(operand, names, algorithm, rehash, failure.subscribe());
        if let Err(error) = &result {
            failure.send_replace(Some(format!("{error:#}")));
        }
        result
    };
    let (mut a, mut b) = both(|| open(left, |m| &m.src), || open(right, |m| &m.dst))?;
    let mut different = false;
    // Bound both the number of lookups and the encoded paths in each
    // helper request, including mappings with unusually long names.
    let mut remaining = pairs.as_slice();
    while !remaining.is_empty() {
        let mut bytes = 0;
        let count = remaining
            .iter()
            .take(crate::scan::BATCH)
            .take_while(|(_, m)| {
                bytes += m.src.len().max(m.dst.len()) + 8;
                bytes <= crate::proto::METADATA_BATCH_BYTES
            })
            .count()
            .max(1);
        let (batch, rest) = remaining.split_at(count);
        remaining = rest;
        let names: Vec<_> = batch
            .iter()
            .map(|(line, m)| Name {
                path: &m.src,
                kind: m.kind,
                line: *line,
            })
            .collect();
        let sources = a.lookup(&names, &left.args.selection.expressions)?;
        let mut selected: Vec<_> = batch
            .iter()
            .zip(sources)
            .filter(|(_, entry)| !matches!(entry, Lookup::Excluded))
            .collect();
        let destinations: Vec<_> = selected
            .iter()
            .map(|((line, m), _)| Name {
                path: &m.dst,
                kind: None,
                line: *line,
            })
            .collect();
        let mut targets = b.lookup(&destinations, &Policy::default())?;
        let (mut first, mut second) = (Vec::new(), Vec::new());
        for ((_, source), target) in selected.iter_mut().zip(&mut targets) {
            if let (Lookup::Found(src), Lookup::Found(dst)) = (source, target) {
                let asks = (details(mode, src, dst), details(mode, dst, src));
                first.extend(asks.0.map(|details| (src, details)));
                second.extend(asks.1.map(|details| (dst, details)));
            }
        }
        if first.is_empty() || second.is_empty() {
            a.complete(first)?;
            b.complete(second)?;
        } else {
            both(|| a.complete(first), || b.complete(second))?;
        }
        for (((line, pair), source), target) in selected.into_iter().zip(targets) {
            let change = match (source, target) {
                (Lookup::Found(a), Lookup::Found(b)) => {
                    merge::difference(&a.value, &b.value, mode)?
                }
                (Lookup::Found(_), Lookup::Missing) => Some(merge::Change::Left),
                (Lookup::Missing, Lookup::Found(_)) => Some(merge::Change::Right),
                (Lookup::Missing, Lookup::Missing) => bail!(
                    "--mapping line {line}: both {} and {} are missing",
                    display(&pair.src),
                    display(&pair.dst)
                ),
                _ => unreachable!("excluded entries have no pair"),
            };
            if let Some(change) = change {
                emit(change, &pair.src, &pair.dst)?;
                different = true;
            }
        }
    }
    Ok(different)
}
