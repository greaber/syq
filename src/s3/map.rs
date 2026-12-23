//! Source-only S3 mapping generation. HEAD requests are needed only for
//! selector disambiguation or requested metadata.
//!
//! Where the store documents that it lists keys in UTF-8 byte order
//! (`listing::lists_in_byte_order`), a prefix is listed in ranges side by
//! side ([`Listing`]) and its keys still arrive one after another in that
//! order. Elsewhere its pages are read one at a time, each asked for with the
//! continuation token of the one before.
use super::listing::ordered::{Listing, Misordered, Object as Key};
use super::{
    client, listing, local,
    lookups::{Lookups, AHEAD},
};
use crate::cli::{Args, SourceSelection};
use crate::native_map::{Emitter, Field, Options};
use anyhow::{bail, Context, Result};
use aws_sdk_s3::operation::head_object::HeadObjectOutput;
use futures_util::{stream, StreamExt, TryStreamExt};
use std::{collections::HashSet, io::Write};

pub(crate) fn run(args: &Args, options: &Options, out: &mut impl Write) -> Result<()> {
    let mut storage = args.storage.options.clone().expect("S3 map options");
    let destinations = options.destinations()?;
    let base = local::key_path(
        options
            .root
            .as_deref()
            .or(options.cwd.as_deref())
            .unwrap_or(b"."),
    )?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let (client, note, lookups) = Lookups::connect(&mut storage, None).await?;
            if let Some(note) = note {
                crate::output::diagnostic!("syq map: {note}");
            }
            let store = listing::S3 {
                client: client.clone(),
                bucket: storage.bucket.as_str().into(),
                // Pages read here are read one by one. A listing in ranges
                // is a `Listing`, which takes the bucket for itself.
                divides: false,
            };
            // Check every selector before writing anything: a mapping cut
            // short by a later selector's error still reads as complete to
            // `syq cp --mapping-fd 0` when the shell ignores the producer's
            // status. The emitting pass reuses each check's HEAD, and the
            // first listing pages while they hold at most KEPT_ENTRIES in all,
            // so few selectors cost no extra requests and many stay bounded.
            // Up to CHECKS selectors are checked at once, in order.
            const KEPT_ENTRIES: usize = 10_000;
            const CHECKS: usize = 16;
            let (checked_base, checked_client, bucket, checked_store) =
                (&base, &client, &storage.bucket, &store);
            let mut checks = stream::iter(&options.sources)
                .map(|source| async move {
                    let key = local::join(checked_base, &local::key_path(&source.path)?);
                    let directory = matches!(
                        source.selection,
                        SourceSelection::Contents | SourceSelection::Directory
                    );
                    let exact = if key.is_empty() {
                        None
                    } else {
                        client::head_output(checked_client, bucket, &key, None).await?
                    };
                    if let Some(output) = exact {
                        if directory {
                            bail!("S3 selector requires a prefix but an object exists at {key:?}");
                        }
                        return Ok(Checked::Object(Box::new(output)));
                    }
                    if source.selection == SourceSelection::File {
                        bail!("S3 source object {key:?} is missing");
                    }
                    let prefix = if key.is_empty() {
                        String::new()
                    } else {
                        format!("{key}/")
                    };
                    let mut page =
                        listing::engine::read(checked_store, &prefix, false, None).await?;
                    while page.entries.is_empty() {
                        let Some(token) = page.next.take() else {
                            bail!("S3 source prefix {key:?} contains no objects");
                        };
                        page = listing::engine::read(checked_store, &prefix, false, Some(&token))
                            .await?;
                    }
                    Ok::<_, anyhow::Error>(Checked::Prefix(prefix, Some(page)))
                })
                .buffered(CHECKS);
            let mut kept = 0;
            let mut checked = Vec::with_capacity(options.sources.len());
            while let Some(check) = checks.try_next().await? {
                checked.push(match check {
                    Checked::Prefix(prefix, Some(page)) => {
                        kept += page.entries.len();
                        Checked::Prefix(prefix, (kept <= KEPT_ENTRIES).then_some(page))
                    }
                    other => other,
                });
            }
            drop(checks);
            let mut mapping = Mapping {
                args,
                options,
                client: &client,
                store: &store,
                lookups: &lookups,
                bucket: &storage.bucket,
                concurrency: storage.concurrency.min(client::LISTING_REQUESTS),
                base: &base,
                destinations: &destinations,
                emitter: Emitter {
                    out,
                    fields: &options.include,
                    policy: args.selection.expressions.clone(),
                },
                written: 0,
            };
            let ordered =
                listing::lists_in_byte_order(storage.endpoint.as_deref(), &storage.bucket);
            match mapping.write(&mut checked, ordered).await {
                Err(error) if ordered && misordered(&error) => {
                    // The entries written came from a listing in ranges,
                    // which may have passed over keys the store returned
                    // out of order: nothing shows which.
                    if mapping.written != 0 {
                        bail!(
                            "{} after {} mapping entries were written; the mapping is incomplete and must not be used",
                            error.root_cause(),
                            mapping.written
                        );
                    }
                    crate::output::diagnostic!(
                        "syq map: {}; listing one page after another instead",
                        error.root_cause()
                    );
                    mapping.write(&mut checked, false).await
                }
                written => written,
            }
        })
}

/// What checking a selector found: the object it names, or its prefix and,
/// when kept, the first nonempty listing page beneath it.
enum Checked {
    Object(Box<HeadObjectOutput>),
    Prefix(String, Option<listing::engine::Page>),
}

/// Whether a store listed keys out of byte order.
fn misordered(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Misordered>())
}

/// The keys under a selector's prefix, in the order the mapping lists them.
enum Keys<'a> {
    /// One page after another, each asked for with the token of the one
    /// before.
    Pages {
        store: &'a listing::S3,
        prefix: &'a str,
        page: std::vec::IntoIter<listing::engine::Entry>,
        /// Continues the listing. `None` with `more` asks for its first page.
        token: Option<String>,
        more: bool,
    },
    /// Ranges listed side by side, in byte order.
    Ordered(Listing),
}

impl Keys<'_> {
    async fn next(&mut self) -> Result<Option<Key>> {
        let key = |entry: listing::engine::Entry| Key {
            shown: None,
            key: entry.key,
            size: entry.size,
            last_modified: entry.last_modified,
        };
        match self {
            Self::Pages {
                store,
                prefix,
                page,
                token,
                more,
            } => loop {
                if let Some(entry) = page.next() {
                    return Ok(Some(key(entry)));
                }
                if !*more {
                    return Ok(None);
                }
                let next = listing::engine::read(*store, prefix, false, token.as_deref()).await?;
                *token = next.next;
                *more = token.is_some();
                *page = next.entries.into_iter();
            },
            Self::Ordered(listing) => listing.next().await,
        }
    }
}

/// Destination paths already written that a later key could repeat: an
/// object and the directory marker of the same name map to one path.
enum Claims {
    /// Every path written, for keys that come in no one order.
    All(HashSet<Vec<u8>>),
    /// The paths beneath one prefix that start the key the listing is at,
    /// each starting the next. In byte order every key that starts with
    /// another follows it before any other key, so these are all that a
    /// later key can repeat, however many keys the prefix holds.
    Ordered(Vec<String>),
}

impl Claims {
    /// Claim `dst` for the key `relative` of the selector's prefix, whose
    /// path beneath the prefix is `path`. False when it is already claimed.
    fn claim(&mut self, relative: &str, path: &str, dst: &[u8]) -> bool {
        match self {
            Self::All(claimed) => claimed.insert(dst.to_vec()),
            Self::Ordered(claimed) => {
                while claimed
                    .last()
                    .is_some_and(|earlier| !relative.starts_with(earlier.as_str()))
                {
                    claimed.pop();
                }
                if claimed.iter().any(|earlier| earlier == path) {
                    return false;
                }
                claimed.push(path.to_owned());
                true
            }
        }
    }
}

/// One selected object on its way to the output.
struct Record {
    /// The key and path beneath the selector's prefix.
    relative: String,
    path: String,
    src: Vec<u8>,
    dst: Vec<u8>,
    size: u64,
    object: Option<client::Object>,
    object_time: Option<(i64, u32)>,
    marker: bool,
}

struct Mapping<'a, W> {
    args: &'a Args,
    options: &'a Options,
    client: &'a aws_sdk_s3::Client,
    store: &'a listing::S3,
    lookups: &'a Lookups,
    bucket: &'a str,
    /// The most listing requests at a time.
    concurrency: usize,
    base: &'a str,
    destinations: &'a [Vec<u8>],
    emitter: Emitter<'a, W>,
    /// Entries written so far.
    written: u64,
}

impl<W: Write> Mapping<'_, W> {
    /// Write every selector's entries. `ordered` lists prefixes in ranges
    /// side by side, and fails with [`Misordered`] if the store returns keys
    /// out of byte order.
    async fn write(&mut self, checked: &mut [Checked], ordered: bool) -> Result<()> {
        let options = self.options;
        // One prefix listed in byte order needs only the paths that start
        // the key it is at.
        let mut claims = if ordered && matches!(checked, [Checked::Prefix(..)]) {
            Claims::Ordered(Vec::new())
        } else {
            Claims::All(HashSet::new())
        };
        let destinations = self.destinations;
        for ((source, destination), checked) in options
            .sources
            .iter()
            .zip(destinations)
            .zip(checked.iter_mut())
        {
            match checked {
                Checked::Object(output) => self.object(source, destination, output, &mut claims)?,
                Checked::Prefix(prefix, first) => {
                    let first = first.take();
                    self.prefix(source, destination, prefix, first, ordered, &mut claims)
                        .await?
                }
            }
        }
        Ok(())
    }

    /// Write the entry of a selector that names one object.
    fn object(
        &mut self,
        source: &crate::native_map::Source,
        destination: &[u8],
        output: &HeadObjectOutput,
        claims: &mut Claims,
    ) -> Result<()> {
        let expressions = &self.args.selection.expressions;
        let key = local::join(self.base, &local::key_path(&source.path)?);
        let size = u64::try_from(
            output
                .content_length()
                .context("S3 HEAD omitted Content-Length")?,
        )?;
        let object_time = output
            .last_modified()
            .map(|time| (time.secs(), time.subsec_nanos()));
        let expression_path = crate::expression::source_path(&source.path, b"");
        let selected = expressions.selects_known(
            crate::expression::Facts::S3Listing {
                size,
                directory_marker: client::is_directory_marker(&key, size),
                last_modified: object_time,
            },
            expression_path,
        )?;
        if selected == Some(false) {
            return Ok(());
        }
        let object = (self.details() || selected.is_none())
            .then(|| client::from_head(&key, output))
            .transpose()?;
        if selected.is_none()
            && !expressions.selects(
                &object
                    .as_ref()
                    .expect("expression metadata")
                    .expression_file(),
                expression_path,
            )?
        {
            return Ok(());
        }
        self.emit(
            claims,
            Record {
                relative: String::new(),
                path: String::new(),
                src: source.path.clone(),
                dst: destination.to_vec(),
                size,
                object,
                object_time,
                marker: false,
            },
        )
    }

    /// Whether the mapping includes fields that only a HEAD shows.
    fn details(&self) -> bool {
        self.options
            .include
            .iter()
            .any(|field| matches!(field, Field::Kind | Field::Mtime))
    }

    /// Write the entries of everything under a selector's prefix. `first`
    /// is its first nonempty page, when checking the selector kept it.
    async fn prefix(
        &mut self,
        source: &crate::native_map::Source,
        destination: &[u8],
        prefix: &str,
        first: Option<listing::engine::Page>,
        ordered: bool,
        claims: &mut Claims,
    ) -> Result<()> {
        let (args, client, bucket) = (self.args, self.client, self.bucket);
        let (store, lookups) = (self.store, self.lookups);
        let details = self.details();
        let selection = args.selection.expressions.requirements();
        // Without lookups, entries are written as soon as they are listed.
        let ahead = match details || selection.needs_s3_head {
            true => AHEAD,
            false => 1,
        };
        let service_time = self.options.include.contains(&Field::S3LastModified)
            || args.selection.expressions.uses_source_s3_time();
        let source_path = local::key_path(&source.path)?;
        let destination = std::str::from_utf8(destination)?;
        let contents = source.selection == SourceSelection::Contents;
        let keys = if ordered {
            // The page that checking the selector kept is the listing's
            // first: the listing checks its order and follows its
            // continuation token. One that started after the page's last
            // key instead would never see a key the store returned out of
            // order behind that token.
            let (client, bucket, prefix) = (client.clone(), bucket.to_owned(), prefix.to_owned());
            Keys::Ordered(match first {
                Some(page) => {
                    Listing::start_with(client, bucket, true, prefix, page, self.concurrency)
                }
                None => Listing::start(client, bucket, true, prefix, None, self.concurrency),
            })
        } else {
            let (entries, token, more) = match first {
                Some(page) => {
                    let more = page.next.is_some();
                    (page.entries, page.next, more)
                }
                None => (Vec::new(), None, true),
            };
            Keys::Pages {
                store: self.store,
                prefix,
                page: entries.into_iter(),
                token,
                more,
            }
        };
        let source_path = &source_path;
        // Each entry as the listing shows it. One that needs a lookup comes
        // with its key, and with whether the lookup decides if it is selected.
        let show = &|entry: Key| {
            let marker = client::is_directory_marker(&entry.key, entry.size);
            if contents && entry.key == prefix {
                return Ok(None);
            }
            let relative = entry
                .key
                .strip_prefix(prefix)
                .context("S3 listing returned a key outside the requested prefix")?;
            let suffix = if marker {
                relative.strip_suffix('/').unwrap_or(relative)
            } else {
                relative
            };
            let src = if contents {
                suffix.to_owned()
            } else {
                local::join(source_path, suffix)
            };
            let dst = local::join(destination, suffix);
            let object_time = entry.last_modified.filter(|_| service_time);
            let expression_path =
                crate::expression::source_path(source_path.as_bytes(), suffix.as_bytes());
            let selected = args.selection.expressions.selects_known(
                crate::expression::Facts::S3Listing {
                    size: entry.size,
                    directory_marker: marker,
                    last_modified: object_time,
                },
                expression_path,
            )?;
            if selected == Some(false) {
                return Ok(None);
            }
            let record = Record {
                path: suffix.to_owned(),
                relative: relative.to_owned(),
                src: src.into_bytes(),
                dst: dst.into_bytes(),
                size: entry.size,
                object: None,
                object_time,
                marker,
            };
            let lookup = (details || selected.is_none()).then_some((entry.key, selected.is_none()));
            Ok::<_, anyhow::Error>(Some((record, lookup)))
        };
        // A key that cannot be a mapping path, or that the selection fails on,
        // ends the listing where it is met, before any request for the keys
        // after it. Keys that are ruled out take no place among those ahead.
        let listed = stream::try_unfold(keys, |mut keys| async move {
            while let Some(key) = keys.next().await? {
                if key.key.ends_with('/') && !client::is_directory_marker(&key.key, key.size) {
                    bail!("S3 object {:?} ends in '/' but is not a directory marker and cannot be represented as a mapping path", key.key);
                }
                if let Some(shown) = show(key)? {
                    return Ok(Some((shown, keys)));
                }
            }
            Ok::<_, anyhow::Error>(None)
        });
        // As in `find`, one entry at a time waits for a slot.
        let records = listed
            .then(|listed| async move {
                let slot = match &listed {
                    Ok((_, Some(_))) => Some(lookups.slot().await),
                    _ => None,
                };
                (listed, slot)
            })
            .map(|(listed, slot)| async move {
                let (mut record, lookup) = listed?;
                let Some((key, undecided)) = lookup else {
                    return Ok(Some(record));
                };
                let head = lookups.head(store, &key, slot).await?;
                let head = head.context("S3 source disappeared during mapping generation")?;
                let object = client::from_head(&key, &head)?;
                let (root, relative) = (source_path.as_bytes(), record.path.as_bytes());
                let path = crate::expression::source_path(root, relative);
                let expressions = &args.selection.expressions;
                if undecided && !expressions.selects(&object.expression_file(), path)? {
                    return Ok(None);
                }
                record.object = Some(object);
                Ok::<_, anyhow::Error>(Some(record))
            })
            .buffered(ahead);
        let mut records = std::pin::pin!(records);
        while let Some(record) = records.try_next().await? {
            if let Some(record) = record {
                self.emit(claims, record)?;
            }
        }
        Ok(())
    }

    fn emit(&mut self, claims: &mut Claims, record: Record) -> Result<()> {
        let (src, dst) = (record.src.as_slice(), record.dst.as_slice());
        crate::mapping::validate_manifest_path(src, "src")?;
        crate::mapping::validate_manifest_path(dst, "dst")?;
        if !claims.claim(&record.relative, &record.path, dst) {
            bail!(
                "S3 objects map to the same destination {:?}",
                String::from_utf8_lossy(dst)
            );
        }
        let object = record.object.as_ref();
        let kind = object
            .map(|object| object.kind().as_str())
            .or(record.marker.then_some("dir"));
        let mtime = object.and_then(|object| object.metadata.as_ref().map(|m| m.mtime));
        self.emitter.entry(
            src,
            dst,
            kind,
            (!record.marker).then_some(record.size),
            mtime,
            record.object_time.map(|(seconds, _)| seconds),
        )?;
        self.written += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Claims;

    /// The paths a listing in byte order has to remember are those that
    /// start the key it is at: an object, and later its name's marker.
    #[test]
    fn ordered_claims_find_an_object_and_its_marker_in_byte_order() {
        let mut ordered = Claims::Ordered(Vec::new());
        let mut all = Claims::All(Default::default());
        // In byte order: `a`, `a-b`, `a.txt`, `a/`, `a/b`, `a/b/`, `b`.
        for (relative, path, new) in [
            ("a", "a", true),
            ("a-b", "a-b", true),
            ("a.txt", "a.txt", true),
            ("a/", "a", false),
            ("a/b", "a/b", true),
            ("a/b/", "a/b", false),
            ("b", "b", true),
            ("c/", "c", true),
            ("c/d", "c/d", true),
        ] {
            assert_eq!(
                ordered.claim(relative, path, path.as_bytes()),
                new,
                "{relative}"
            );
            assert_eq!(
                all.claim(relative, path, path.as_bytes()),
                new,
                "{relative}"
            );
        }
        // Only the claims that start the last key are still held.
        let Claims::Ordered(held) = ordered else {
            unreachable!()
        };
        assert_eq!(held, ["c", "c/d"]);
    }

    /// However many keys a prefix holds, the claims held are those of the
    /// key's own ancestors.
    #[test]
    fn ordered_claims_stay_bounded() {
        let mut claims = Claims::Ordered(Vec::new());
        let mut most = 0;
        for directory in 0..200 {
            for file in 0..200 {
                let key = format!("d{directory:03}/f{file:03}");
                assert!(claims.claim(&key, &key, key.as_bytes()));
                if let Claims::Ordered(held) = &claims {
                    most = most.max(held.len());
                }
            }
        }
        assert_eq!(most, 1);
    }
}
