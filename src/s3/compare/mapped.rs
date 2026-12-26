//! A bucket listing is ordered by key, not by the other side's names.
//! Keep only the entries the mapping names, including virtual directories.
//! A missing key is conclusive only after the listing has finished.
use super::*;
use crate::diff::mapped::{Lookup, Name};
use futures_util::TryStreamExt;
use std::collections::HashMap;

// Save conflicts for lookup. A source filter may leave the corresponding
// destination out of the comparison entirely.
type Listed = std::result::Result<Option<Object>, &'static str>;
type Entries = HashMap<Vec<u8>, Listed>;

fn record(entries: &mut Entries, path: &[u8], object: Option<Object>, invalid_marker: bool) {
    if invalid_marker {
        entries.insert(path.to_vec(), Err("nonempty object at directory marker"));
        return;
    }
    match entries.get_mut(path) {
        None => {
            entries.insert(path.to_vec(), Ok(object));
        }
        Some(Err(_)) => {}
        Some(Ok(None)) if object.is_none() => {}
        Some(slot) => *slot = Err("duplicate object or key is both an object and a directory"),
    }
}

pub(crate) struct Mapped {
    entries: Entries,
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
        mut failure: tokio::sync::watch::Receiver<Option<String>>,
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
        let runtime = crate::s3::runtime()?;
        let open = async {
            let reader = connect(&operand.args, algorithm, rehash).await?;
            let entries = list(&reader.store(), &prefix, &wanted).await?;
            Ok((reader, entries))
        };
        let (reader, entries) = runtime.block_on(async {
            tokio::select! {
                biased;
                Ok(error) = failure.wait_for(Option::is_some) => {
                    Err(anyhow::anyhow!("{}", error.as_deref().unwrap()))
                }
                opened = open => opened,
            }
        })?;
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
                    return Ok::<_, anyhow::Error>(Lookup::Missing);
                };
                let object = object.as_ref().map_err(|why| {
                    anyhow::anyhow!("{}: {why}", crate::output::display_name(name.path))
                })?;
                let row = scan
                    .row((name.path.to_vec(), object.clone()), Some(name))
                    .await?;
                Ok(row.map_or(Lookup::Excluded, Lookup::Found))
            }
        };
        // A declared kind or a selection can require a HEAD before we know
        // which pairs need contents. Keep distinct kind assertions separate.
        let mut positions = HashMap::new();
        let mut unique = Vec::new();
        let order: Vec<_> = names
            .iter()
            .map(|name| {
                let key = (name.path, name.kind.map(|kind| kind.label()));
                *positions.entry(key).or_insert_with(|| {
                    unique.push(name);
                    unique.len() - 1
                })
            })
            .collect();
        let rows: Vec<_> = self.runtime.block_on(
            stream::iter(unique)
                .map(look)
                .buffered(QUESTIONS)
                .try_collect(),
        )?;
        if rows.len() == names.len() {
            return Ok(rows);
        }
        Ok(order.into_iter().map(|i| rows[i].clone()).collect())
    }

    pub(crate) fn complete(&self, wanted: Vec<(&mut Entry, Details)>) -> Result<()> {
        // A source can be copied to many names. Read it once per batch,
        // asking for everything that any of its comparisons needs.
        let mut groups = HashMap::new();
        for (entry, details) in wanted {
            let mut stored = entry.storage.take().context("missing S3 listing entry")?;
            let known = stored.known.take();
            let (listed, asks, copies) = groups
                .entry(entry.path.clone())
                .or_insert_with(|| (stored, Details::default(), Vec::new()));
            if listed.known.is_none() {
                listed.known = known;
            }
            asks.digest |= details.digest;
            asks.target |= details.target;
            copies.push(entry);
        }
        let sizes = groups.values().map(|(stored, _, _)| stored.object.size);
        let workers = self
            .reader
            .workers(sizes, groups.values().any(|(_, asks, _)| asks.digest))?;
        self.runtime.block_on(async {
            stream::iter(groups.into_values())
                .map(Ok)
                .try_for_each_concurrent(workers.limit(), |(stored, asks, copies)| async move {
                    let value = stored.answer(&self.reader, asks).await?;
                    for entry in copies {
                        entry.value = value.clone();
                    }
                    Ok(())
                })
                .await
        })
    }
}

async fn list(store: &listing::S3, base: &str, wanted: &BTreeSet<&[u8]>) -> Result<Entries> {
    let Some((&first, &last)) = wanted.first().zip(wanted.last()) else {
        // Check listing access. An empty copy creates no key at the prefix.
        store.first_keys(base).await?.ensure_decided()?;
        return Ok(Entries::new());
    };
    let shared = first.iter().zip(last).take_while(|(a, b)| a == b).count();
    if let Some(at) = first[..shared].iter().rposition(|b| *b == b'/') {
        let prefix = format!("{base}{}", std::str::from_utf8(&first[..=at])?);
        match under(store, base, &prefix, wanted).await {
            // Some policies allow listing exactly the stated base.
            Err(error) if find::denied(&error) => {}
            result => return result,
        }
    }
    under(store, base, base, wanted).await
}

async fn under(
    store: &listing::S3,
    base: &str,
    prefix: &str,
    wanted: &BTreeSet<&[u8]>,
) -> Result<Entries> {
    let sparse = wanted.len() <= client::LISTING_REQUESTS && !store.slash_only();
    let mut pages = if sparse || store.slash_only() {
        Pages::Following(Some(None))
    } else {
        Pages::start(store, prefix).await?
    };
    let mut entries = Entries::new();
    let mut previous = None;
    let mut first = true;
    while let Some((objects, more)) = pages.next(store, prefix).await? {
        // When the whole mapping fits in one wave of requests, try to
        // settle it without walking an arbitrarily large common prefix.
        if first && more && sparse {
            match exact(store, base, wanted).await {
                Ok(Some(found)) => return Ok(found),
                Ok(None) => {}
                Err(error) if find::denied(&error) => {}
                Err(error) => return Err(error),
            }
        }
        first = false;
        for object in objects {
            if !store.slash_only() {
                ensure!(
                    previous.as_ref().is_none_or(|key| key < &object.key),
                    "duplicate or out-of-order S3 key {:?}",
                    object.key
                );
                previous = Some(object.key.clone());
            }
            let path = object
                .key
                .strip_prefix(base)
                .context("key outside comparison prefix")?;
            for (at, _) in path.match_indices('/') {
                let parent = &path.as_bytes()[..at];
                if wanted.contains(parent) {
                    record(
                        &mut entries,
                        parent,
                        None,
                        path.len() == at + 1 && object.size != 0,
                    );
                }
            }
            if let Some(&name) = wanted.get(path.as_bytes()) {
                record(&mut entries, name, Some(object), false);
            }
        }
    }
    Ok(entries)
}

/// A complete page for each literal prefix answers both questions: is
/// there an object with this name, and does it name a directory too?
/// If a page is truncated, resume the original listing.
async fn exact(
    store: &listing::S3,
    base: &str,
    wanted: &BTreeSet<&[u8]>,
) -> Result<Option<Entries>> {
    let mut requests = stream::iter(wanted.iter().copied())
        .map(|name| async move {
            let key = format!("{base}{}", std::str::from_utf8(name)?);
            let page = engine::read(&Complete(store), &key, false, None).await?;
            Ok::<_, anyhow::Error>((name, key, page))
        })
        .buffer_unordered(client::LISTING_REQUESTS);
    let mut entries = Entries::new();
    while let Some((name, key, page)) = requests.try_next().await? {
        if page.next.is_some() {
            return Ok(None);
        }
        for object in page.entries {
            if object.key == key {
                record(&mut entries, name, Some(object), false);
            } else if object.key.as_bytes().get(key.len()) == Some(&b'/') {
                record(
                    &mut entries,
                    name,
                    None,
                    object.key.len() == key.len() + 1 && object.size != 0,
                );
            }
        }
    }
    Ok(Some(entries))
}
