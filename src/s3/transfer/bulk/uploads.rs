//! Small files, symlinks and the markers of directories whose keys nothing at the destination
//! has yet.
use super::*;
use crate::s3::{lanes::Receipt, seen::Learning};

/// What is to know of the last request for a file: the hash of its contents, what the service may say
/// of them and whether it has, and when it was made by the service's clock and by this machine's.
#[derive(Default)]
pub(super) struct Sent {
    hash: Option<blake3::Hash>,
    sums: lanes::Sums,
    receipt: Receipt,
    sending: i64,
    started: Option<Instant>,
}

/// Backblaze takes about 0.3 s to store a small file, and about so many at a time. It refuses some if
/// there are more, and everything for 10 to 20 s after some 30,000 within a minute or two. Others with
/// the same account may notice that, too. And a few files take many seconds, so none waits for another
/// there.
const BACKBLAZE: usize = 2_000;

struct Uploads {
    engine: Arc<Engine>,
    template: RwLock<Arc<Template>>,
    receipts: lanes::Receipts,
    jobs: Jobs<Source, Sent>,
    /// Somebody has to look what is there.
    refused: Mutex<Vec<Refused>>,
}

impl Uploads {
    /// Add what is stored for `source` to `text`.
    fn read(held: &mut Option<HeldParent>, source: &Source, text: &mut Vec<u8>) -> Result<()> {
        match source.kind() {
            ObjectKind::File => source.read_held(held, text)?,
            _ => text.extend_from_slice(&source.bytes()?),
        }
        Ok(())
    }
    fn contents(held: &mut Option<HeldParent>, source: &Source) -> Result<Vec<u8>> {
        let mut contents = Vec::new();
        Self::read(held, source, &mut contents)?;
        Ok(contents)
    }

    /// Read the file and add its request to what `writing` has. Returns where its head and
    /// the contents are there.
    fn request(
        &self,
        held: &mut Option<HeldParent>,
        source: &Source,
        sent: &mut Sent,
        template: &Template,
        stamp: &Stamp,
        writing: &mut Writing,
    ) -> Result<(std::ops::Range<usize>, std::ops::Range<usize>)> {
        sent.sending = self.engine.tuning.service_clock();
        sent.started = Some(Instant::now());
        let start = writing.text.len();
        Self::read(held, source, &mut writing.text)?;
        let body = start..writing.text.len();
        let contents = &writing.text[body.clone()];
        sent.hash = (source.kind() != ObjectKind::Dir).then(|| blake3::hash(contents));
        let metadata = source.metadata(sent.hash.map(|hash| hash.to_hex().to_string()));
        let md5 = template
            .wants_md5()
            .then(|| Algorithm::Md5.digest(contents));
        let own = Own {
            length: body.len() as u64,
            md5: md5.as_ref().and_then(Option::as_deref),
            metadata: Some(&metadata),
        };
        template.write(stamp, source.key.as_bytes(), own, writing);
        Ok((body.end..writing.text.len(), body))
    }

    fn settle(&self, source: &Source, result: &Result<Outcome>) {
        let (label, key) = (source.label(), &source.key);
        self.engine.settle(&label, key, source.kind(), result, None);
    }

    /// The object is there. See that it is what the file still holds.
    fn stored(
        &self,
        held: &mut Option<HeldParent>,
        learning: &mut Option<Learning<'_>>,
        job: &<Self as Work>::Job,
        head: &[u8],
    ) -> Result<Outcome> {
        let (engine, source, sent) = (&self.engine, job.what(), &job.sent);
        match source.kind() {
            ObjectKind::File => source.is_still_there(held)?,
            _ => drop(source.bytes()?),
        }
        let size = source.object_size();
        if let Some(learning) = learning {
            let now = engine.tuning.service_clock();
            let took = sent
                .started
                .map_or(0, |started| started.elapsed().as_secs());
            // Without a response before this one, the upload tells the time itself.
            let times = match sent.sending {
                i64::MIN => now.saturating_sub(took as i64 + 1)..=now,
                sending => sending..=now,
            };
            let mut headers = lanes::headers(head);
            let etag = headers.find(|(name, _)| name.eq_ignore_ascii_case(b"etag"));
            let etag = etag.and_then(|(_, value)| std::str::from_utf8(value).ok());
            let metadata = source.metadata(sent.hash.map(|hash| hash.to_hex().to_string()));
            learning.uploaded(&source.key, size, etag, &metadata, times);
        }
        engine.progress.add_bytes(size);
        Ok(Outcome::Copied(size))
    }
}

impl Work for Uploads {
    type Job = Job<Source, Sent>;
    const READS: bool = false;

    fn expects(&self, _: &Self::Job) -> usize {
        0
    }

    fn prepare(&self, most: usize, requests: &mut Requests<Self::Job>) -> Prepared {
        let (jobs, prepared) = self.jobs.take(most);
        if jobs.is_empty() {
            return prepared;
        }
        let template = self.template.read().unwrap().clone();
        let stamp = template.stamp();
        let mut writing = Writing::default();
        writing.text = std::mem::take(&mut requests.bytes);
        let mut held = None;
        for mut job in jobs {
            if self.engine.cancelled.load(Relaxed) {
                self.jobs.done(1);
                continue;
            }
            if job.what().kind() == ObjectKind::Dir && !template.suits_markers() {
                // That was possible when it was found, with other credentials.
                self.jobs.leave(job);
                continue;
            }
            (job.template, job.signed) = (template.number, Some(SystemTime::now()));
            let start = writing.text.len();
            let source = &job.group[job.index as usize];
            let (sent, held) = (&mut job.sent, &mut held);
            match self.request(held, source, sent, &template, &stamp, &mut writing) {
                Ok((head, body)) => requests.each.push_back(Request {
                    alone: job.alone,
                    tries: job.tries,
                    job,
                    head,
                    body,
                }),
                Err(error) => {
                    writing.text.truncate(start);
                    self.settle(source, &Err(error));
                    self.jobs.done(1);
                }
            }
        }
        let contents = |request: &Request<Self::Job>| &writing.text[request.body.clone()];
        let contents: Vec<_> = requests.each.iter().map(contents).collect();
        let sums = self.receipts.sums(&contents);
        for (request, sums) in requests.each.iter_mut().zip(sums) {
            request.job.sent.sums = sums;
        }
        requests.bytes = writing.text;
        prepared
    }

    fn look_at(&self, job: &mut Self::Job, status: u16, head: &[u8]) -> Order {
        if !(200..300).contains(&status) {
            return Order::Kept;
        }
        job.sent.receipt = self.receipts.look_at(head, &job.sent.sums);
        if job.sent.receipt == Receipt::AnotherSum {
            // That takes its time, but otherwise nobody would know yet whether what comes next counts.
            if let Ok(contents) = Self::contents(&mut None, job.what()) {
                job.sent.receipt = self.receipts.compare(head, &contents);
            }
        }
        match job.sent.receipt {
            Receipt::Fits | Receipt::Silent | Receipt::AnotherSum => Order::Kept,
            // Nobody can mistake the answer to one that went alone.
            Receipt::Unclear if job.alone => Order::Kept,
            Receipt::Unclear | Receipt::OtherEtag => Order::Doubtful,
            Receipt::OtherContents => Order::Broken,
        }
    }

    fn finish(&self, answers: &mut Answers<Self::Job>) {
        self.engine.note_time(answers);
        let Answers { bytes, each } = answers;
        // One directory after the other.
        each.sort_unstable_by(|a, b| a.job.what().key.cmp(&b.job.what().key));
        let (mut held, mut responded, mut done) = (None, false, 0);
        // What is learned is put down together.
        let mut learning = self.engine.seen.get().map(|seen| seen.learning());
        for answer in each.drain(..) {
            match &answer.result {
                Ok(reply) if (200..300).contains(&reply.status) => {
                    let head = &bytes[reply.head.clone()];
                    let mut job = answer.job;
                    let mut receipt = job.sent.receipt;
                    if receipt == Receipt::AnotherSum {
                        receipt = match Self::contents(&mut held, job.what()) {
                            Ok(contents) => self.receipts.compare(head, &contents),
                            Err(error) => {
                                self.settle(job.what(), &Err(error));
                                done += 1;
                                continue;
                            }
                        };
                    }
                    job.damaged |= receipt == Receipt::OtherContents;
                    if job.damaged && receipt != Receipt::Fits {
                        // Where it must be new, a second one would only meet the first.
                        match self.receipts.may_repeat() {
                            true => self.try_again(job, Ending::OtherContents, false, None),
                            false => self.jobs.fail(job, Ending::OtherContents),
                        }
                        continue;
                    }
                    responded = true;
                    match receipt {
                        Receipt::Unclear | Receipt::OtherEtag if !job.alone => {
                            job.alone = true;
                            self.jobs.put_back(job, None);
                            continue;
                        }
                        // So the service just does not show it for this one.
                        Receipt::Unclear => self.jobs.is_odd(),
                        Receipt::OtherEtag => {
                            self.jobs.does_not_suit(job);
                            continue;
                        }
                        _ => {}
                    }
                    let job = &job;
                    let result = self.stored(&mut held, &mut learning, job, head);
                    self.settle(job.what(), &result);
                    done += 1;
                }
                _ => responded |= self.went_wrong(answer, bytes),
            }
        }
        drop(learning);
        self.jobs.done(done);
        if responded {
            self.jobs.responded();
        }
    }

    fn waiting(&self) -> usize {
        self.jobs.count.load(Relaxed)
    }

    fn expected(&self) -> usize {
        self.jobs.expected.load(Relaxed)
    }

    fn is_over(&self) -> bool {
        self.jobs.is_over()
    }

    fn unreachable(&self, _: io::Error) {
        // The usual way tells the user what is wrong, if it does not get through either.
        self.jobs.give_up(ALL);
    }
}

impl Bulk for Uploads {
    type What = Source;
    type Sent = Sent;
    fn jobs(&self) -> &Jobs<Source, Sent> {
        &self.jobs
    }
    fn template(&self) -> &RwLock<Arc<Template>> {
        &self.template
    }
    fn key(source: &Source) -> &str {
        &source.key
    }
    async fn error(&self, source: &Source, ending: Ending) -> anyhow::Error {
        if let Ending::OtherContents = ending {
            return anyhow::anyhow!(
                "the service confirmed this with the checksum of other contents, so what it has \
                 stored may be damaged"
            );
        }
        let kind = self.template.read().unwrap().kind;
        let engine = &self.engine;
        let put = client::Put {
            bucket: &engine.options.bucket,
            key: &source.key,
            body: ByteStream::from_static(b""),
            length: 0,
            sha256: None,
            md5: None,
            metadata: &source.metadata(None),
            must_be_new: matches!(
                kind,
                Kind::Put {
                    must_be_new: true,
                    ..
                }
            ),
        };
        let config = client::upload_config().http_client(ending.client());
        match put.request(&engine.client, config).send().await {
            Err(error) => client::put_error(error),
            Ok(_) => anyhow::anyhow!("the upload failed"),
        }
    }
    fn failed(&self, source: &Source, error: anyhow::Error) {
        self.settle(source, &Err(error));
    }
    fn failed_as_taken(&self, source: &Source, error: anyhow::Error, maybe_own: bool) {
        let kind = self.template.read().unwrap().kind;
        let Kind::Put {
            must_be_new: true, ..
        } = kind
        else {
            return self.failed(source, error);
        };
        self.refused.lock().unwrap().push(Refused {
            source: source.clone(),
            error,
            maybe_own,
            recorded: None,
            counted: (0, 0),
        });
    }
}

/// Where files had been in the plan before others were taken out of it, if any were.
pub(in crate::s3::transfer) struct Places(Option<Vec<usize>>);
impl Places {
    pub fn of(&self, index: usize) -> usize {
        self.0.as_ref().map_or(index, |places| places[index])
    }
    #[cfg(test)]
    pub const AS_THEY_ARE: Self = Self(None);
}

/// Uploads in bulk that have begun to open connections.
pub(in crate::s3::transfer) struct Uploading(UnderWay<Uploads>);

/// The sources of an upload, while they are being found.
#[derive(Default)]
pub(in crate::s3::transfer) struct Finding {
    so_far: AtomicUsize,
    /// This takes files as soon as they are found, once it is known that nothing is where they
    /// go. Those that it has taken count here.
    takes: OnceLock<Box<Takes>>,
    files: AtomicUsize,
    bytes: AtomicU64,
}
type Takes = dyn Fn(&mut Vec<Source>) + Send + Sync;

impl Finding {
    /// These `sources` have been found since the last time, or were left over then.
    pub fn found(&self, sources: &mut Vec<Source>) {
        let count = |sources: &[Source]| {
            let files = self.files.load(Relaxed) + sources.len();
            self.so_far.store(files, Relaxed);
        };
        // Debug builds let the S3 suite have files go ahead however soon all are found.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_S3_SEND_EARLY").is_some_and(|v| v == "1") {
            count(sources);
            let since = Instant::now();
            while self.takes.get().is_none() && since.elapsed() < Duration::from_millis(500) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        if let Some(takes) = self.takes.get() {
            takes(sources);
        }
        count(sources);
    }

    /// How many files have been taken, and their bytes.
    pub fn taken(&self) -> (usize, u64) {
        (self.files.load(Relaxed), self.bytes.load(Relaxed))
    }
}

impl Engine {
    /// Whether a new object for `source` can be made this way.
    fn suits_bulk(&self, source: &Source) -> bool {
        source.object_size() <= SMALL && source.selected.expected_hash.is_none()
    }

    /// Whether files may be sent before all of them have been found, if nothing is there yet.
    /// That is as for downloads ([`Self::may_begin_early`]).
    pub(super) fn may_send_early(&self) -> bool {
        let args = &self.args;
        // Which directories are empty shows once everything in them has been found.
        self.options.directory_markers != crate::s3::DirectoryMarkers::Empty
            // If the source cannot be read to its end, a second attempt would find these.
            && !args.protects_existing_contents()
            && args.native.locations.len() == 2
            && args.mapping.input.is_none()
            && args.native.target_existence == Existence::Any
            && discovery::trusts_absence(args)
            && !args.delete
            && !args.dry_run
            && !args.selection.expressions.active()
            && self.progress.results_writer().is_none()
    }

    /// Begin to open connections while the `planning` goes on, if enough files have been found.
    /// If nothing is there yet, they are sent as well. Returns what the planning comes to.
    pub(in crate::s3::transfer) async fn expect_bulk<T>(
        self: &Arc<Self>,
        uploading: &mut Option<Uploading>,
        finding: &Arc<Finding>,
        mut planning: impl Future<Output = T> + Unpin,
    ) -> T {
        // Small trees are done sooner than that.
        const OFTEN: Duration = Duration::from_millis(10);
        while finding.so_far.load(Relaxed) < few() {
            tokio::select! {
                biased;
                planned = &mut planning => return planned,
                () = tokio::time::sleep(OFTEN) => {}
            }
        }
        let files = finding.so_far.load(Relaxed);
        *uploading = self.open_for_uploads(files, usize::MAX).await;
        let Some(Uploading(begun)) = uploading else {
            return planning.await;
        };
        let (work, lanes) = (begun.work.clone(), begun.lanes.clone());
        let begin = |files: usize| {
            lanes.begin_with(files.min(FIRST), self.tuning.control_latency());
        };
        let looking = async {
            self.look_at_destination().await;
            begin(finding.so_far.load(Relaxed));
            if self.may_send_early() && self.is_destination_empty() {
                self.send_early(finding, work.clone(), lanes.clone());
            }
        };
        let expecting = async {
            loop {
                tokio::time::sleep(OFTEN).await;
                let files = finding.so_far.load(Relaxed);
                if finding.taken().0 == 0 {
                    work.jobs.expect(files);
                }
                begin(files);
            }
        };
        let planned = begun.meanwhile(async {
            tokio::select! {
                (planned, ()) = async { tokio::join!(planning, looking) } => planned,
                () = expecting => unreachable!("it goes on"),
            }
        });
        planned.await
    }

    /// Have `finding` hand over files as soon as they are found.
    fn send_early(
        self: &Arc<Self>,
        finding: &Arc<Finding>,
        work: Arc<Uploads>,
        lanes: Caller<Arc<Uploads>>,
    ) {
        let markers = self.options.directory_markers == crate::s3::DirectoryMarkers::All
            && !self.args.protects_existing_contents()
            && work.template.read().unwrap().suits_markers();
        // What later copies go by, which this one has not opened yet.
        self.open_notes();
        drop(self.progress.copying_interval());
        let (engine, counts) = (self.clone(), Arc::downgrade(finding));
        let takes = move |sources: &mut Vec<Source>| {
            let suits = |source: &mut Source| {
                // Another file may have the same name for the service. That shows once all are known.
                engine.suits_bulk(source)
                    && !engine.spelling.hides(source.key.as_bytes())
                    && (markers || source.kind() != ObjectKind::Dir)
            };
            let taken: Vec<_> = sources.extract_if(.., suits).collect();
            let files = taken
                .iter()
                .filter(|source| source.kind() == ObjectKind::File);
            let bytes = files.map(|source| source.meta.len).sum::<u64>();
            if let Some(finding) = counts.upgrade() {
                finding.files.fetch_add(taken.len(), Relaxed);
                finding.bytes.fetch_add(bytes, Relaxed);
            }
            let progress = &engine.progress;
            progress.files_total.fetch_add(taken.len() as u64, Relaxed);
            progress.bytes_total.fetch_add(bytes, Relaxed);
            work.jobs.add(taken);
            lanes.arrived();
        };
        let _ = finding.takes.set(Box::new(takes));
    }

    /// Whether the small files of this upload may go their own way.
    pub(in crate::s3::transfer) fn may_upload_in_bulk(&self) -> bool {
        self.suits_lanes() && self.allows_bulk_uploads()
    }
    pub(super) fn allows_bulk_uploads(&self) -> bool {
        self.options.route == Route::Upload
            // Whoever sets a condition wants it to be looked at, also if nothing is there.
            && self.args.selection.expressions.update.is_none()
            && !self.args.existing
            && !self.args.checksum
            && !self.args.hashing.transfer_integrity
            && !self.args.copy_policy.moving
    }

    /// Open the first connections for so many `files`, if these can be uploaded in bulk. There
    /// may be so many in `all`. Nothing is sent yet.
    async fn open_for_uploads(self: &Arc<Self>, files: usize, all: usize) -> Option<Uploading> {
        if !self.may_upload_in_bulk() {
            return None;
        }
        let must_be_new = self.args.ignore_existing
            || self.args.native.target_existence == Existence::New
            || self.args.protects_existing_contents();
        let kind = Kind::Put {
            must_be_new,
            md5: self.content_md5.load(Relaxed),
        };
        let template = Arc::new(self.template(kind).await?);
        let setup = Setup {
            jobs: all,
            first: files.min(FIRST),
            guess: false,
            most: match self.options.is_backblaze() {
                true => self.room_for_lanes().min(BACKBLAZE),
                false => self.room_for_lanes(),
            },
            largest: SMALL as usize,
            // If a connection ends, nobody knows which of its requests the service has dealt with.
            // Files that may not be sent twice are on their way one by one, as with the SDK.
            deepest: match must_be_new || self.options.retries == 0 || self.options.is_backblaze() {
                true => 1,
                false => usize::MAX,
            },
            together: together(),
            memory: memory_for_lanes(),
            retries: self.options.retries,
        };
        let work = Arc::new(Uploads {
            engine: self.clone(),
            template: RwLock::new(template.clone()),
            receipts: lanes::Receipts::new(!must_be_new && self.options.retries > 0),
            jobs: Jobs::new(self.options.retries, &self.outage, files),
            refused: Mutex::default(),
        });
        let lanes = Lanes::start(work.clone(), &template, setup).ok()?;
        self.in_bulk.store(true, Relaxed);
        let (engine, caller, of) = (self.clone(), lanes.caller(), work.clone());
        Some(Uploading(UnderWay {
            work,
            lanes: caller,
            done: Box::pin(async move { engine.until_done(&*of, lanes).await }),
            result: None,
        }))
    }

    /// Have all files go the usual way, if nothing has gone another way yet. Connections are
    /// closed then, and leave their descriptors to others.
    async fn without_bulk(&self, uploading: &mut Option<Uploading>) {
        self.in_bulk.store(false, Relaxed);
        if let Some(Uploading(unused)) = uploading.take() {
            let _ = unused.end().await;
        }
    }

    /// Get ready to upload the small files of `plan` in bulk, if that is possible and worth it.
    pub(in crate::s3::transfer) async fn begin_bulk(
        self: &Arc<Self>,
        uploading: &mut Option<Uploading>,
        plan: &[Source],
    ) {
        if uploading.is_none() && !self.may_upload_in_bulk() {
            return;
        }
        let files = plan.iter().filter(|source| self.suits_bulk(source)).count();
        match uploading {
            Some(Uploading(begun)) if begun.work.jobs.has_begun() => {}
            _ if files < few() => self.without_bulk(uploading).await,
            Some(Uploading(begun)) => {
                begun.work.jobs.expect(files);
                let latency = self.tuning.control_latency();
                begun.lanes.begin_with(files.min(FIRST), latency);
            }
            None => *uploading = self.open_for_uploads(files, files).await,
        }
    }

    /// Divide `plan` into what can be uploaded in bulk and everything else. Files in bulk are those
    /// that the destination lacks.
    pub(in crate::s3::transfer) async fn divide_uploads(
        &self,
        plan: Vec<Source>,
        uploading: &mut Option<Uploading>,
    ) -> (Vec<Source>, Vec<Source>, Places) {
        let work = uploading.as_ref().map(|Uploading(begun)| &begun.work);
        let markers = work.is_some_and(|it| it.template.read().unwrap().suits_markers());
        let has_begun = work.is_some_and(|work| work.jobs.has_begun());
        let absent = |(index, source): &(usize, &Source)| {
            self.suits_bulk(source)
                && (markers || source.kind() != ObjectKind::Dir)
                && self.known(*index, &source.key) == Some(Listed::Absent)
        };
        let least = few();
        let too_few = || plan.iter().enumerate().filter(absent).take(least).count() < least;
        if !has_begun && (uploading.is_none() || too_few()) {
            self.without_bulk(uploading).await;
            return (Vec::new(), plan, Places(None));
        }
        let (mut bulk, mut others, mut places) = (Vec::new(), Vec::new(), Vec::new());
        for (index, source) in plan.into_iter().enumerate() {
            if absent(&(index, &source)) {
                bulk.push(source);
            } else {
                others.push(source);
                places.push(index);
            }
        }
        (bulk, others, Places(Some(places)))
    }

    /// Upload `files` in bulk, and the rest of those that have gone ahead. Returns what has to
    /// go the usual way, and those that had to be new, but something has their names.
    pub(in crate::s3::transfer) async fn upload_in_bulk(
        &self,
        uploading: Option<Uploading>,
        files: Vec<Source>,
    ) -> Result<(Vec<Source>, Vec<Refused>)> {
        let Some(Uploading(uploading)) = uploading else {
            return Ok((files, Vec::new()));
        };
        let _interval = self.progress.copying_interval();
        // By now, the service has answered something.
        let latency = self.tuning.control_latency();
        uploading.lanes.begin_with(files.len().min(FIRST), latency);
        uploading.work.jobs.add(files);
        let work = uploading.work.clone();
        let left = uploading.end().await?;
        let maybe = std::mem::take(&mut *work.jobs.maybe_stored.lock().unwrap());
        let keys = maybe.into_iter().map(|source| source.key);
        self.maybe_stored.lock().unwrap().extend(keys);
        let refused = std::mem::take(&mut *work.refused.lock().unwrap());
        Ok((left, refused))
    }
}
