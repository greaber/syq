//! Small objects for which there is nothing at the destination yet.
use super::*;
use bytes::Bytes;

/// An object to fetch.
#[derive(Clone)]
pub(super) struct Fetch {
    job: Download,
    /// What the listing said about its contents. Only the order of answers tells which object
    /// each is about, so this makes sure of it.
    listed: Box<ListedContents>,
}

/// When an object was asked for, by the service's clock.
#[derive(Default)]
pub(super) struct Asked(i64);

/// Whether there is nothing at a path, or not even its directory.
fn is_absent(error: &anyhow::Error) -> bool {
    let mut causes = error.chain().filter_map(|cause| cause.downcast_ref());
    causes.any(|cause: &io::Error| cause.kind() == io::ErrorKind::NotFound)
}

/// What came of writing a file.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum Put {
    There,
    /// Something else has its name.
    Taken,
    /// It has to be done in another way.
    NotSo,
}

/// Why what the service has sent is not the file that was asked for.
enum Odd {
    /// Its checksum is another than the service says.
    Damaged,
    /// It is another object than the one that was listed. The usual way can deal with that.
    Another,
    /// It is a symlink, which listings do not show. That goes the usual way, too.
    NoFile,
    Fails(anyhow::Error),
}

pub(super) struct Downloads {
    engine: Arc<Engine>,
    destination: Arc<Destination>,
    directories: Arc<Directories>,
    /// Explains why a file could not be written.
    fills_destination: bool,
    /// The service has some names of its own for headers.
    google: bool,
    /// The filesystem cannot create files without a name.
    #[cfg(target_os = "linux")]
    needs_names: AtomicBool,
    template: RwLock<Arc<Template>>,
    jobs: Jobs<Fetch, Asked>,
}

impl Downloads {
    fn settle(&self, job: &Download, result: &Result<Outcome>) {
        let (key, path) = (job.key.as_bytes(), &job.path);
        self.engine.settle(key, path, job.kind, result, None);
    }

    /// Whether something is there already, so that it takes more than writing a file. `held`
    /// keeps the directory open for the next one, and `missing` remembers it if it is not there.
    fn is_taken<'a>(
        &self,
        held: &mut Option<HeldParent>,
        missing: &mut Option<&'a str>,
        job: &'a Download,
    ) -> bool {
        let parent = job.path.rsplit_once('/').map_or("", |(parent, _)| parent);
        if *missing == Some(parent) {
            return false;
        }
        let found = RelativePath::new(job.path.as_bytes())
            .and_then(|path| self.destination.root.metadata_held(&path, held));
        match found {
            Err(error) if is_absent(&error) => {
                *missing = held.is_none().then_some(parent);
                false
            }
            // The usual way tells what is wrong, if anything is.
            _ => true,
        }
    }

    /// The object that the service has sent, if it is the right one and undamaged.
    fn judge(&self, fetch: &Fetch, head: &[u8], contents: &[u8]) -> Result<Object, Odd> {
        let job = &fetch.job;
        let etags = lanes::headers(head).filter(|(name, _)| name.eq_ignore_ascii_case(b"etag"));
        let listed = fetch.listed.etag.trim_matches('"').as_bytes();
        let is_listed = |(_, etag): (_, &[u8])| {
            let etag = etag.strip_prefix(b"\"").unwrap_or(etag);
            etag.strip_suffix(b"\"").unwrap_or(etag) == listed
        };
        // It may also have another size, or be about something else altogether. With two of them,
        // nobody knows.
        if !etags.into_iter().all(is_listed) {
            return Err(Odd::Another);
        }
        let headers = lanes::headers(head);
        let object = client::from_headers(&job.key, job.size, self.google, headers);
        let object = object.map_err(Odd::Fails)?;
        if object.kind() != ObjectKind::File {
            return Err(Odd::NoFile);
        }
        let checks = self.template.read().unwrap().wants_checksums();
        if checks && !lanes::are_intact(head, contents) {
            return Err(Odd::Damaged);
        }
        Ok(object)
    }

    /// Write a file that has no name until it is complete, which is the fastest way. `held` keeps
    /// the directory open for the next one.
    #[cfg(target_os = "linux")]
    fn put_at_once(
        &self,
        held: &mut Option<HeldParent>,
        path: &RelativePath,
        object: &Object,
        contents: &[u8],
    ) -> Result<Put> {
        use std::io::Write as _;
        let (engine, root) = (&self.engine, &self.destination.root);
        if engine.args.sparse || self.needs_names.load(Relaxed) {
            return Ok(Put::NotSo);
        }
        if !root.holds_parent(path, held)? {
            self.directories.create_missing_parents(root, path)?;
        }
        let parent = root.held_parent(path, held)?;
        // Elsewhere it takes more to find out that all was written, or longer to give it a name.
        let dev = parent.metadata()?.dev();
        if root.close_reports_writes_on(dev) || !root.names_soon_on(dev) {
            return Ok(Put::NotSo);
        }
        let mut file = match parent.create_unnamed(0o600) {
            Ok(file) => file,
            Err(error) => {
                // What else can go wrong, the other way tells.
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::EISDIR | libc::EINVAL | libc::ENOSYS)
                ) {
                    self.needs_names.store(true, Relaxed);
                }
                return Ok(Put::NotSo);
            }
        };
        file.write_all(contents)?;
        local::apply_file_metadata(
            &file,
            &object.metadata_or_plain(),
            &engine.args,
            None,
            Default::default(),
            || parent.creation_permissions(),
        )?;
        engine.check_cancelled()?;
        match parent.give_name(&file, path.leaf()?.1) {
            Ok(()) => Ok(Put::There),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(Put::Taken),
            Err(_) => {
                // That would happen to all.
                self.needs_names.store(true, Relaxed);
                Ok(Put::NotSo)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    fn put_at_once(
        &self,
        _: &mut Option<HeldParent>,
        _: &RelativePath,
        _: &Object,
        _: &[u8],
    ) -> Result<Put> {
        Ok(Put::NotSo)
    }

    /// Write the file, unless there is something by now.
    fn place(
        &self,
        held: &mut Option<HeldParent>,
        (fetch, asked): (&Fetch, &Asked),
        object: &Object,
        contents: &[u8],
    ) -> Result<Option<Outcome>> {
        let (engine, root) = (&self.engine, &self.destination.root);
        engine.learn(object, asked.0);
        engine.check_cancelled()?;
        let path = RelativePath::new(fetch.job.path.as_bytes())?;
        match self.put_at_once(held, &path, object, contents)? {
            Put::There => {
                engine.progress.add_bytes(object.size);
                return Ok(Some(Outcome::Copied(object.size)));
            }
            Put::Taken => return Ok(None),
            Put::NotSo => {}
        }
        self.directories.create_missing_parents(root, &path)?;
        let parent = fetch.job.path.rsplit_once('/');
        let parent = parent.map_or("", |(parent, _)| parent);
        let mut random = [0u8; 16];
        getrandom::fill(&mut random)?;
        let partial = local::join(parent, &crate::s3::prune::partial_name(&random));
        let partial = RelativePath::new(partial.as_bytes())?;
        let file = new_files::NewFile {
            engine: engine.clone(),
            root: root.clone(),
            path,
            is_new: true,
            chunks: vec![Bytes::copy_from_slice(contents)],
            size: object.size,
            metadata: object.metadata_or_plain(),
            replaced: None,
            explicit: Default::default(),
        };
        file.put_beside(&partial, None)?;
        engine.progress.add_bytes(object.size);
        Ok(Some(Outcome::Copied(object.size)))
    }

    /// Write an object that has arrived, and report it. Returns false if there is something in its
    /// place by now. What becomes of that depends on what the user wants, so it goes the usual way.
    fn store(
        &self,
        held: &mut Option<HeldParent>,
        fetch: (&Fetch, &Asked),
        object: &Object,
        contents: &[u8],
    ) -> bool {
        let (job, destination) = (&fetch.0.job, &self.destination);
        let Some(result) = self.place(held, fetch, object, contents).transpose() else {
            return false;
        };
        let result = result.map_err(|error| {
            let fills = self.fills_destination;
            self.engine.explain_download(destination, job, fills, error)
        });
        self.settle(job, &result);
        if result.is_err() && destination.root.destination_lost().is_some() {
            // Nor can any other object be written.
            self.engine.cancel();
        }
        true
    }
}

impl Work for Downloads {
    type Job = Job<Fetch, Asked>;
    const READS: bool = true;

    fn expects(&self, job: &Self::Job) -> usize {
        job.what().job.size as usize
    }

    fn prepare(&self, most: usize, requests: &mut Requests<Self::Job>) -> Prepared {
        let (jobs, prepared) = self.jobs.take(most);
        if jobs.is_empty() {
            return prepared;
        }
        let template = self.template.read().unwrap().clone();
        let stamp = template.stamp();
        let (sending, signed) = (self.engine.tuning.service_clock(), SystemTime::now());
        let mut writing = Writing::default();
        writing.text = std::mem::take(&mut requests.bytes);
        let (mut held, mut missing) = (None, None);
        let mut taken = Vec::with_capacity(jobs.len());
        for job in &jobs {
            taken.push(self.is_taken(&mut held, &mut missing, &job.what().job));
        }
        for (mut job, taken) in jobs.into_iter().zip(taken) {
            if self.engine.cancelled.load(Relaxed) {
                self.jobs.done(1);
                continue;
            }
            if taken {
                self.jobs.leave(job);
                continue;
            }
            (job.template, job.signed) = (template.number, Some(signed));
            job.sent = Asked(sending);
            let start = writing.text.len();
            let key = job.what().job.key.as_bytes();
            template.write(&stamp, key, Own::default(), &mut writing);
            let end = writing.text.len();
            requests.each.push_back(Request {
                tries: job.tries,
                job,
                head: start..end,
                body: end..end,
                alone: false,
            });
        }
        requests.bytes = writing.text;
        prepared
    }

    /// The listing tells, once what has arrived is looked at.
    fn look_at(&self, _: &mut Self::Job, _: u16, _: &[u8]) -> Order {
        Order::Kept
    }

    fn finish(&self, answers: &mut Answers<Self::Job>) {
        self.engine.note_time(answers);
        let Answers { bytes, each } = answers;
        // One directory after the other.
        each.sort_unstable_by(|a, b| a.job.what().job.path.cmp(&b.job.what().job.path));
        let (mut held, mut responded, mut done) = (None, false, 0);
        for answer in each.drain(..) {
            match &answer.result {
                Ok(reply) if reply.status == 200 => {
                    let fetch = answer.job.what();
                    let contents = &bytes[reply.body.clone()];
                    let found = self.judge(fetch, &bytes[reply.head.clone()], contents);
                    responded |= !matches!(found, Err(Odd::Damaged));
                    match found {
                        Ok(object) => {
                            let asked = &answer.job.sent;
                            match self.store(&mut held, (fetch, asked), &object, contents) {
                                true => done += 1,
                                false => self.jobs.leave(answer.job),
                            }
                        }
                        Err(Odd::Damaged) => {
                            let ending = Ending::of(&answer, bytes);
                            self.jobs.try_again(answer.job, ending, false, None);
                        }
                        Err(Odd::Another) => self.jobs.does_not_suit(answer.job),
                        Err(Odd::NoFile) => self.jobs.leave(answer.job),
                        Err(Odd::Fails(error)) => {
                            self.settle(&fetch.job, &Err(error));
                            done += 1;
                        }
                    }
                }
                _ => responded |= self.went_wrong(answer, bytes),
            }
        }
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

impl Bulk for Downloads {
    type What = Fetch;
    type Sent = Asked;
    fn jobs(&self) -> &Jobs<Fetch, Asked> {
        &self.jobs
    }
    fn template(&self) -> &RwLock<Arc<Template>> {
        &self.template
    }
    fn key(fetch: &Fetch) -> &str {
        &fetch.job.key
    }
    async fn error(&self, fetch: &Fetch, ending: Ending) -> anyhow::Error {
        let (engine, key) = (&self.engine, &fetch.job.key);
        let error = engine.get_error(key, ending).await;
        engine.archive_error(key, error).await
    }
    fn failed(&self, fetch: &Fetch, error: anyhow::Error) {
        self.settle(&fetch.job, &Err(error));
    }
}

/// Downloads in bulk that have begun to open connections.
pub(in crate::s3::transfer) struct Downloading {
    under_way: UnderWay<Downloads>,
    /// Small files so far.
    files: usize,
}

/// Connections that are opened before anything is known of the objects, if the service is far
/// away. The first page of a listing can show four times as many.
const EARLY: usize = 256;

impl Downloading {
    /// Wait for something else, without leaving alone what comes up here.
    pub async fn meanwhile<T>(&mut self, other: impl Future<Output = T>) -> T {
        self.under_way.meanwhile(other).await
    }

    /// Wait until everything is done, once there are no more objects. Returns those that have
    /// to go the usual way.
    pub async fn end(self) -> Result<Vec<Download>> {
        let left = self.under_way.end().await?;
        Ok(left.into_iter().map(|fetch| fetch.job).collect())
    }
}

impl Engine {
    /// Whether the small files of a download that begins early may go their own way. Nothing but
    /// where they go may matter, and there can be nothing that they would replace.
    pub(in crate::s3::transfer) fn may_download_in_bulk(
        &self,
        destination: &Arc<Destination>,
    ) -> bool {
        let holds_something = || {
            let place = self.place_of(&self.args.native.locations[0], &destination.prefix);
            place.map_or(true, |path| recall::holds_files(Some(destination), &path))
        };
        self.suits_lanes()
            && self.allows_bulk_downloads()
            && !self.suits_directories(&destination.root)
            && !holds_something()
    }
    pub(super) fn allows_bulk_downloads(&self) -> bool {
        let expressions = &self.args.selection.expressions;
        self.options.route == Route::Download
            && !self.args.existing
            && !self.args.checksum
            && !self.args.hashing.transfer_integrity
            && !self.args.copy_policy.moving
            && !expressions.active()
            && expressions.update.is_none()
            // Each directory would have to be made writable first.
            && self.args.widen_dirs == WidenDirs::None
    }

    /// Get ready to download small files in bulk, if that is possible.
    pub(in crate::s3::transfer) async fn begin_bulk_downloads(
        self: &Arc<Self>,
        destination: &Arc<Destination>,
        directories: &Arc<Directories>,
        fills_destination: bool,
    ) -> Option<Downloading> {
        // What a listing says of contents is only kept for this.
        self.in_bulk.store(false, Relaxed);
        let template = Arc::new(self.template(Kind::Get).await?);
        let setup = Setup {
            // It is not known how many there are.
            jobs: usize::MAX,
            first: EARLY,
            guess: true,
            most: self.room_for_lanes(),
            largest: SMALL as usize,
            // If a connection ends, those behind the first one would be asked for again.
            deepest: match self.options.retries {
                0 => 1,
                _ => usize::MAX,
            },
            together: together(),
            memory: memory_for_lanes(),
            retries: self.options.retries,
        };
        let work = Arc::new(Downloads {
            engine: self.clone(),
            destination: destination.clone(),
            directories: directories.clone(),
            fills_destination,
            google: self.options.is_google(),
            #[cfg(target_os = "linux")]
            needs_names: AtomicBool::new(false),
            template: RwLock::new(template.clone()),
            jobs: Jobs::new(self.options.retries, &self.outage, EARLY),
        });
        let lanes = Lanes::start(work.clone(), &template, setup).ok()?;
        self.in_bulk.store(true, Relaxed);
        let (engine, caller) = (self.clone(), lanes.caller());
        Some(Downloading {
            under_way: UnderWay {
                work: work.clone(),
                lanes: caller,
                done: Box::pin(async move { engine.until_done(&*work, lanes).await }),
                result: None,
            },
            files: 0,
        })
    }

    /// Download those of `jobs` in bulk that this suits, and return the others. Whether all
    /// are known by then decides if they are worth it.
    pub(in crate::s3::transfer) async fn divide_downloads(
        &self,
        downloading: &mut Option<Downloading>,
        jobs: Vec<Download>,
        whole: bool,
    ) -> Vec<Download> {
        let Some(bulk) = downloading else {
            return jobs;
        };
        let suits = |job: &Download| {
            job.kind == ObjectKind::File
                && job.size <= SMALL
                && job.mapping.is_none()
                && job.copy_source.is_none()
                && job.source_object.is_none()
                && job.listed.is_some()
                && !job.key.ends_with('/')
        };
        let least = few();
        let too_few = || jobs.iter().filter(|job| suits(job)).take(least).count() < least;
        if whole && bulk.files == 0 && too_few() {
            self.in_bulk.store(false, Relaxed);
            if let Some(unused) = downloading.take() {
                // Its connections are closed then, and leave their descriptors to others.
                let _ = unused.end().await;
            }
            return jobs;
        }
        let UnderWay { work, lanes, .. } = &bulk.under_way;
        if work.jobs.gave_up.load(Relaxed) != 0 {
            return jobs;
        }
        let (small, others): (Vec<_>, Vec<_>) = jobs.into_iter().partition(suits);
        if !small.is_empty() {
            bulk.files += small.len();
            lanes.begin_with(bulk.files.min(FIRST), self.tuning.control_latency());
            let fetch = |mut job: Download| Fetch {
                listed: job.listed.take().expect("it suits"),
                job,
            };
            work.jobs.add(small.into_iter().map(fetch).collect());
            lanes.arrived();
        }
        others
    }

    /// The error that the SDK gives if the last request for `key` comes to this `ending`.
    async fn get_error(&self, key: &str, ending: Ending) -> anyhow::Error {
        let get = self
            .client
            .get_object()
            .bucket(&self.options.bucket)
            .key(key);
        let config = client::without_sdk_retries().http_client(ending.client());
        let mut body = match get.customize().config_override(config).send().await {
            Err(error) => return client::get_error(error),
            Ok(output) => output.body,
        };
        // Then the contents are not what they should be.
        loop {
            match next_body_chunk(&mut body).await {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return anyhow::anyhow!("the connection ended before all of it had arrived");
                }
                Err(error) => return error,
            }
        }
    }
}
