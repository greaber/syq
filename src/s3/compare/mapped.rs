//! A bucket listing is ordered by key, not by the other side's names.
//! Keep only the entries the mapping names, including virtual directories.
//! A missing key is conclusive only after the listing has finished.
use super::*;
use crate::diff::mapped::{Lookup, Name};
use futures_util::TryStreamExt;
use std::collections::HashMap;

pub(crate) struct Mapped {
    entries: HashMap<Vec<u8>, Option<Object>>,
    reader: Arc<Reader>,
    runtime: tokio::runtime::Runtime,
}

impl Mapped {
    pub(crate) fn prefix(operand: &Operand) -> Result<String> {
        let args = &operand.args;
        let path = crate::native_find::root_display(&args.native.locations[0].path);
        let mut prefix = local::join(&base(args)?, &local::key_path(path)?);
        if !prefix.is_empty() {
            prefix.push('/');
        }
        Ok(prefix)
    }

    pub(crate) fn open<'a>(
        operand: &Operand,
        names: impl Iterator<Item = &'a [u8]>,
        algorithm: HashAlgorithm,
        rehash: bool,
    ) -> Result<Self> {
        let prefix = Self::prefix(operand)?;
        let mut wanted = BTreeSet::new();
        for path in names {
            local::key_path(path)?;
            ensure!(
                prefix.len() + path.len() <= 1024,
                "S3 key exceeds 1024 bytes"
            );
            wanted.insert(path);
        }
        // Even stores restricted to slash-terminated prefixes can skip
        // everything outside the common parent of the mapped names.
        let Some((&first, &last)) = wanted.first().zip(wanted.last()) else {
            anyhow::bail!("no mapped paths")
        };
        let shared = first.iter().zip(last).take_while(|(a, b)| a == b).count();
        let mut listing = prefix.clone();
        if let Some(at) = first[..shared].iter().rposition(|b| *b == b'/') {
            listing.push_str(std::str::from_utf8(&first[..=at])?);
        }
        let runtime = crate::s3::runtime()?;
        let reader = runtime.block_on(connect(&operand.args, algorithm, rehash))?;
        let store = reader.store();
        let mut entries = HashMap::new();
        let mut previous = None;
        let record = |object: Object| {
            if !store.slash_only() {
                ensure!(
                    previous.as_ref().is_none_or(|key| key < &object.key),
                    "duplicate or out-of-order S3 key {:?}",
                    object.key
                );
                previous = Some(object.key.clone());
            }
            ensure!(
                object.key.starts_with(&listing),
                "key outside comparison prefix"
            );
            let path = object
                .key
                .strip_prefix(&prefix)
                .context("key outside comparison prefix")?;
            for (at, _) in path.match_indices('/') {
                let parent = &path.as_bytes()[..at];
                if wanted.contains(parent) {
                    ensure!(
                        path.len() != at + 1 || object.size == 0,
                        "nonempty object at directory marker"
                    );
                    ensure!(
                        entries.entry(parent.to_vec()).or_insert(None).is_none(),
                        "S3 key is both an object and a directory: {:?}",
                        &path[..at]
                    );
                }
            }
            if wanted.contains(path.as_bytes()) {
                ensure!(
                    entries
                        .insert(path.as_bytes().to_vec(), Some(object))
                        .is_none(),
                    "duplicate S3 object or key is both an object and a directory"
                );
            }
            Ok(())
        };
        runtime.block_on(engine::enumerate_prefix(
            &Complete(&store),
            &listing,
            1,
            None,
            record,
        ))?;
        Ok(Self {
            entries,
            reader,
            runtime,
        })
    }

    pub(crate) fn lookup<'a>(&self, names: &[Name<'a>], policy: &Policy) -> Result<Vec<Lookup>> {
        let scan = Scan {
            reader: self.reader.clone(),
            asks: true,
            policy,
            ignore: None,
        };
        let look = |&name: &Name<'a>| {
            let scan = &scan;
            async move {
                let Some(object) = self.entries.get(name.path) else {
                    return Ok(Lookup::Missing);
                };
                let row = scan
                    .row((name.path.to_vec(), object.clone()), Some(name))
                    .await?;
                Ok(row.map_or(Lookup::Excluded, Lookup::Found))
            }
        };
        self.runtime.block_on(
            stream::iter(names)
                .map(look)
                .buffered(QUESTIONS)
                .try_collect(),
        )
    }

    pub(crate) fn complete(&self, wanted: Vec<(&mut Entry, Details)>) -> Result<()> {
        let sizes = wanted
            .iter()
            .filter_map(|(entry, _)| entry.storage.as_ref().map(|s| s.object.size));
        let workers = self
            .reader
            .workers(sizes, wanted.iter().any(|(_, details)| details.digest))?;
        self.runtime.block_on(async {
            stream::iter(wanted)
                .map(Ok)
                .try_for_each_concurrent(workers.limit(), |(entry, details)| async move {
                    let stored = entry.storage.take().context("missing S3 listing entry")?;
                    entry.value = stored.answer(&self.reader, details).await?;
                    Ok(())
                })
                .await
        })
    }
}
