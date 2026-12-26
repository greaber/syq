//! The S3 side of a comparison: list a tree in path order, and answer what the
//! comparison then asks about its objects. The requests for that are those of
//! `transfer::comparison`. No object data is staged on this machine's disks.
use super::{
    admission, client, find,
    listing::{
        self,
        engine::{self, Entry as Object, Store},
    },
    local,
    transfer::comparison::Reader,
};
use crate::{
    diff::{Entry, File, Mode, Operand, Rows, Value},
    expression::{Facts, Policy},
    hashing::HashAlgorithm,
};
use anyhow::{ensure, Context, Result};
mod mapped;
use futures_util::{stream, StreamExt};
pub(crate) use mapped::Mapped;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};

/// Entries found by the listing that may wait for their selection.
const FOUND: usize = 1024;
/// The most entries that a scan sends together.
const BATCH: usize = 256;
/// Questions that may wait for a request.
const QUESTIONS: usize = 256;

/// An object as it was listed, and as a request has described it if the
/// selection needed one.
#[derive(Clone)]
pub(crate) struct Stored {
    object: Object,
    known: Option<client::Object>,
}

#[cfg(test)]
impl Stored {
    pub(crate) fn of_test() -> Self {
        let object = Object {
            key: "object".into(),
            size: 1,
            last_modified: None,
            etag: None,
            storage_class: None,
        };
        let known = None;
        Self { object, known }
    }
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Stored").field(&self.object.key).finish()
    }
}

/// What a comparison needs of an object beyond its kind and its times.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Details {
    pub(crate) digest: bool,
    /// Where it leads, if it is a symlink.
    pub(crate) target: bool,
}

pub(crate) struct Question {
    stored: Box<Stored>,
    wanted: Details,
    answer: oneshot::Sender<Result<Value>>,
}

/// Asks about the objects that a scan has listed.
pub(crate) struct Questions(mpsc::Sender<Question>);

pub(crate) fn questions() -> (Questions, mpsc::Receiver<Question>) {
    let (send, receive) = mpsc::channel(QUESTIONS);
    (Questions(send), receive)
}

impl Questions {
    /// Whether the next question has to wait for others to be taken up.
    pub(crate) fn wait(&self) -> bool {
        self.0.capacity() == 0
    }
    /// Ask what an object is. The answer comes while the caller goes on.
    pub(crate) fn ask(&self, stored: Box<Stored>, wanted: Details) -> Result<Answer> {
        let (answer, receive) = oneshot::channel();
        let question = Question {
            stored,
            wanted,
            answer,
        };
        let sent = self.0.blocking_send(question);
        sent.ok().context("the S3 comparison ended")?;
        Ok(Answer(receive))
    }
}

pub(crate) struct Answer(oneshot::Receiver<Result<Value>>);

impl Answer {
    pub(crate) fn wait(self) -> Result<Value> {
        self.0.blocking_recv().context("the S3 comparison ended")?
    }
}

impl Stored {
    pub(crate) fn has_metadata(&self) -> bool {
        self.known.is_some()
    }

    async fn answer(self, reader: &Reader, wanted: Details) -> Result<Value> {
        let listed = self.object;
        let found = reader.describe(&listed, self.known, wanted).await;
        let found = found.with_context(|| format!("read S3 object {:?}", listed.key))?;
        if found.object.kind() == client::ObjectKind::Symlink {
            // Without a target, the length alone tells it from the others. No
            // real one holds a zero byte.
            let unknown = || vec![0; found.object.size as usize];
            let target = found.target.unwrap_or_else(unknown);
            return Ok(Value::Symlink { target });
        }
        let metadata = found.object.metadata;
        Ok(Value::File(File {
            size: found.object.size,
            mtime: metadata.map(|m| (m.mtime, m.nsec)).or(listed.last_modified),
            etag: Some(found.object.etag),
            digest: found.digest,
        }))
    }
}

// Only a positively completed enumeration can establish that a tree matches.
struct Complete<'a>(&'a listing::S3);
impl Store for Complete<'_> {
    fn ordered(&self) -> bool {
        self.0.ordered()
    }
    fn slash_only(&self) -> bool {
        self.0.slash_only()
    }
    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<engine::Page> {
        let page = self.0.page(prefix, delimiter, token, start_after).await?;
        page.ensure_decided()?;
        Ok(page)
    }
}

/// A path in the tree, with its object unless it is a directory.
type Found = (Vec<u8>, Option<Object>);

struct Scan<'a> {
    reader: Arc<Reader>,
    /// Whether the comparison may ask about the objects.
    asks: bool,
    policy: &'a Policy,
    ignore: Option<ignore::gitignore::Gitignore>,
}

impl Scan<'_> {
    /// The entry for what the listing found, unless the selection leaves it
    /// out.
    async fn row(
        &self,
        (path, object): Found,
        mapped: Option<crate::diff::mapped::Name<'_>>,
    ) -> Result<Option<Entry>> {
        let directory = object.is_none();
        let ignored = |path: &[u8]| {
            self.ignore
                .as_ref()
                .is_some_and(|g| crate::scan::path_is_ignored(g, path, directory))
        };
        let Some(o) = object else {
            if let Some(name) = mapped {
                name.check(crate::proto::Kind::Dir)?;
            }
            if ignored(&path) {
                return Ok(None);
            }
            return Ok(Some(Entry {
                path,
                value: Value::Directory,
                storage: None,
            }));
        };
        let selected = if path.is_empty() {
            o.key.rsplit('/').next().unwrap_or("").as_bytes()
        } else {
            &path
        };
        if ignored(selected) {
            return Ok(None);
        }

        let facts = Facts::S3Listing {
            size: o.size,
            directory_marker: false,
            last_modified: o.last_modified,
        };
        // The listing alone cannot distinguish a symlink from a file.
        let selection = if mapped.is_some_and(|name| name.kind.is_some()) {
            None
        } else {
            self.policy.selects_known(facts, selected)?
        };
        let known = match selection {
            Some(false) => return Ok(None),
            None => {
                // Its own task, since nothing polls this one while entries wait
                // to be sent, and it holds one of the requests that reading the
                // objects sent before needs as well.
                let mut head = JoinSet::new();
                let (reader, listed) = (self.reader.clone(), o.clone());
                head.spawn(async move { reader.head(&listed).await });
                let object = head.join_next().await.expect("one request")?;
                let object = object.with_context(|| format!("read S3 object {:?}", o.key))?;
                let file = object.expression_file();
                if let Some(name) = mapped {
                    name.check(file.kind.context("unknown S3 object kind")?)?;
                }
                if !self.policy.selects(&file, selected)? {
                    return Ok(None);
                }
                Some(object)
            }
            Some(true) => None,
        };
        let value = Value::File(File {
            size: o.size,
            mtime: o.last_modified,
            etag: Some(o.etag.clone().context("S3 listing omitted ETag")?),
            digest: None,
        });
        let storage = self.asks.then(|| Box::new(Stored { object: o, known }));
        Ok(Some(Entry {
            path,
            value,
            storage,
        }))
    }

    async fn page(
        &self,
        store: &listing::S3,
        prefix: &str,
        objects: Vec<Object>,
        more: bool,
        state: &mut Order,
        found: &mpsc::Sender<Found>,
    ) -> Result<()> {
        let mut rows: BTreeMap<Vec<u8>, Option<Object>> = BTreeMap::new();
        let mut last = None;
        for obj in objects {
            let raw = obj
                .key
                .strip_prefix(prefix)
                .context("key outside comparison prefix")?;
            ensure!(
                last.as_deref()
                    .or(state.after.as_deref())
                    .is_none_or(|previous: &str| previous < raw),
                "duplicate or out-of-order S3 key {:?}",
                obj.key
            );
            last = Some(raw.to_owned());
            if raw.is_empty() {
                ensure!(obj.size == 0, "nonempty object at directory marker");
                continue;
            }
            let marker = client::is_directory_marker(&obj.key, obj.size);
            let path = if marker {
                raw.strip_suffix('/').unwrap()
            } else {
                raw
            };
            crate::proto::validate_relative_path(path.as_bytes())?;
            // Only a prefix of this key can still acquire both file and
            // directory semantics after its object has been emitted.
            state.files.retain(|p| {
                p.as_str() >= raw
                    || (raw.starts_with(p.as_str())
                        && raw.as_bytes().get(p.len()).is_some_and(|b| *b <= b'/'))
            });
            for at in raw.match_indices('/').map(|(at, _)| at) {
                let parent = &raw[..at];
                ensure!(
                    !state.files.contains(parent),
                    "S3 key is both an object and a directory: {parent:?}"
                );
                if state
                    .after
                    .as_deref()
                    .is_none_or(|previous| parent > previous)
                {
                    rows.entry(parent.as_bytes().to_vec()).or_default();
                }
            }
            if !marker {
                let path = path.to_owned();
                state.files.insert(path.clone());
                ensure!(
                    rows.insert(path.into_bytes(), Some(obj)).is_none(),
                    "S3 key is both an object and a directory"
                );
            }
        }
        // A virtual directory "a" must precede "a-", although "a/" is
        // listed later. Only prefixes of the final key at a page boundary
        // can still introduce an earlier name.
        if more {
            if let Some(raw) = &last {
                for (i, _) in raw.char_indices().filter(|(i, c)| *i > 0 && *c < '/') {
                    let p = &raw[..i];
                    if p.ends_with('/')
                        || state.after.as_deref().is_some_and(|previous| p <= previous)
                        || rows.contains_key(p.as_bytes())
                    {
                        continue;
                    }
                    if find::holds_keys(store, &format!("{prefix}{p}/")).await? {
                        ensure!(
                            !state.files.contains(p),
                            "S3 key is both an object and a directory: {p:?}"
                        );
                        rows.insert(p.as_bytes().to_vec(), None);
                    }
                }
            }
        }
        if last.is_some() {
            state.after = last;
        }
        for row in rows {
            found.send(row).await.context("comparison ended")?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Order {
    after: Option<String>,
    files: BTreeSet<String>,
}

/// The listing of a prefix, page by page in key order.
enum Pages {
    /// One page, which is all there is.
    All(Option<Vec<Object>>),
    /// The token of the next page, if there is another.
    Following(Option<Option<String>>),
    Divided(ordered::Pages),
}

impl Pages {
    async fn start(store: &listing::S3, prefix: &str) -> Result<Self> {
        if store.slash_only() {
            // AWS directory buckets explicitly return unordered pages.
            let mut all = Vec::new();
            engine::enumerate_prefix(
                &Complete(store),
                prefix,
                client::LISTING_REQUESTS,
                None,
                |o| {
                    all.push(o);
                    Ok(())
                },
            )
            .await?;
            all.sort_unstable_by(|a, b| a.key.cmp(&b.key));
            return Ok(Self::All(Some(all)));
        }
        if !store.divides {
            // Without a documented order, StartAfter shards could omit keys
            // outside their intervals. Follow every continuation and check it.
            return Ok(Self::Following(Some(None)));
        }
        Ok(Self::Divided(ordered::pages(store, prefix).await?))
    }

    /// The next page, and whether others may follow.
    async fn next(
        &mut self,
        store: &listing::S3,
        prefix: &str,
    ) -> Result<Option<(Vec<Object>, bool)>> {
        match self {
            Self::All(objects) => Ok(objects.take().map(|objects| (objects, false))),
            Self::Following(token) => {
                let Some(from) = token.take() else {
                    return Ok(None);
                };
                let page = engine::read(&Complete(store), prefix, false, from.as_deref()).await?;
                *token = page.next.map(Some);
                Ok(Some((page.entries, token.is_some())))
            }
            Self::Divided(pages) => pages.next().await,
        }
    }
}

async fn connect(
    args: &crate::cli::Args,
    algorithm: HashAlgorithm,
    rehash: bool,
) -> Result<Arc<Reader>> {
    let mut connection = args.clone();
    // It is for the other tree, which is on an SSH server.
    connection.auth_from = Default::default();
    let (reader, note) = Reader::connect(connection, algorithm, rehash).await?;
    if let Some(note) = note {
        crate::output::diagnostic!("syq: {note}");
    }
    Ok(Arc::new(reader))
}

fn base(args: &crate::cli::Args) -> Result<String> {
    local::key_path(crate::native_find::root_display(
        args.native
            .source_root
            .as_deref()
            .or(args.native.source_cwd.as_deref())
            .unwrap_or(b"."),
    ))
}

/// Send the entries of the tree at `operand` to `rows`, and answer
/// `questions` about them until nobody can ask any more. This ends at once when
/// the other end of `wanted` is dropped.
pub(crate) fn scan(
    operand: &Operand,
    mode: Mode,
    algorithm: HashAlgorithm,
    rehash: bool,
    rows: &Rows,
    questions: mpsc::Receiver<Question>,
    wanted: oneshot::Receiver<()>,
) -> Result<()> {
    let args = &operand.args;
    let base = base(args)?;
    let path = &args.native.locations[0].path;
    let work = async {
        let reader = connect(args, algorithm, rehash).await?;
        let store = reader.store();
        let scan = Scan {
            reader: reader.clone(),
            asks: matches!(mode, Mode::Metadata | Mode::Content),
            policy: &args.selection.expressions,
            ignore: crate::scan::build_ignore(&args.selection.ignore_lines)?,
        };
        if !base.is_empty() && crate::native_find::root_display(path).is_empty() {
            ensure!(
                find::holds_keys(&store, &format!("{base}/")).await?,
                "no objects in S3 base directory {base:?}"
            );
        }
        let (root, prefix, mut pages) = match find::resolve(&store, &base, path).await? {
            find::Root::Object { entry, .. } => {
                ensure!(
                    !operand.directory,
                    "expected an S3 directory at {}",
                    String::from_utf8_lossy(path)
                );
                (Some(entry), String::new(), Pages::All(None))
            }
            find::Root::Directory { prefix, .. } => {
                let pages = Pages::start(&store, &prefix).await?;
                (None, prefix, pages)
            }
        };
        let mut page = pages.next(&store, &prefix).await?;
        while matches!(&page, Some((objects, true)) if objects.is_empty()) {
            // It would say nothing about the objects to expect.
            page = pages.next(&store, &prefix).await?;
        }
        let first = page.iter().flat_map(|(objects, _)| objects);
        let sizes = root.iter().chain(first).map(|object| object.size);
        let workers = reader.workers(sizes, mode == Mode::Content)?;

        let lookups = workers.objects.clamp(1, FOUND);

        // Listing, selecting and answering all go on at the same time.
        let (found, mut listed) = mpsc::channel(FOUND);
        let list = async {
            let found = found;
            let root = (Vec::new(), root);
            found.send(root).await.context("comparison ended")?;
            let mut state = Order::default();
            while let Some((objects, more)) = page {
                scan.page(&store, &prefix, objects, more, &mut state, &found)
                    .await?;
                page = pages.next(&store, &prefix).await?;
            }
            Ok(())
        };
        let select = async {
            let mut entries = stream::poll_fn(|cx| listed.poll_recv(cx))
                .map(|found| scan.row(found, None))
                .buffered(lookups)
                .ready_chunks(BATCH);
            while let Some(batch) = entries.next().await {
                let batch = batch.into_iter().filter_map(Result::transpose);
                let batch = batch.collect::<Result<Vec<_>>>()?;
                if batch.is_empty() {
                    continue;
                }
                rows.send(Ok(Some(batch)))
                    .await
                    .context("comparison ended")?;
            }
            Ok(())
        };
        let entries = async {
            let ended = tokio::select! {
                ended = async { tokio::try_join!(list, select) } => ended.map(|_| None),
                () = rows.closed() => return,
            };
            let _ = rows.send(ended).await;
        };
        let answers = admission::parallel_stream(questions, Vec::new(), workers, |question| {
            let reader = reader.clone();
            async move {
                let Question {
                    stored,
                    wanted,
                    mut answer,
                } = question;
                let value = tokio::select! {
                    value = stored.answer(&reader, wanted) => value,
                    // Nobody waits for it any more.
                    () = answer.closed() => return Ok(()),
                };
                let _ = answer.send(value);
                Ok(())
            }
        });
        tokio::join!(entries, answers).1
    };
    super::runtime()?.block_on(async {
        tokio::select! {
            ended = work => ended,
            _ = wanted => Ok(()),
        }
    })
}
mod ordered;
