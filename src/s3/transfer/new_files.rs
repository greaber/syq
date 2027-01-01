//! Small files that have arrived whole, and are to get their names.
//!
//! On a network filesystem, changes to one directory are made one after
//! another, and each waits a round trip. Objects arrive much faster than that.
//! So only a few files at a time go to one directory, while there are others to
//! go to. If there are too few, files gather, and a run puts them by way of a
//! directory of its own, which spares the shared one half of its changes
//! (`fsops::apart`).
use super::*;
use crate::fsops::{apart, apart::Run, ApartRuns};
use tokio::sync::oneshot;

#[cfg(target_os = "linux")]
mod together;
#[cfg(not(target_os = "linux"))]
impl Group {
    /// Elsewhere there is none.
    fn link(&self) -> Option<Vec<bool>> {
        None
    }
}

/// So many files at a time are put on a network filesystem. That keeps
/// healthy servers busy. Some become slower with more to do at once.
const AT_ONCE: usize = 64;

/// So many files keep a directory busy, and let a run stage others apart.
const ENOUGH: usize = apart::OTHERS + 1;

/// So many files at most go together. With more, the last ones of a copy or a
/// directory wait longer.
const MANY: usize = 16;

/// So many objects at most are in progress while the room is taken. More would
/// only wait here with their contents, on connections of their own.
const IN_PROGRESS: usize = 4 * AT_ONCE;

/// The files that a copy puts on a network filesystem.
#[derive(Default)]
pub(super) struct Gathering {
    /// Those that go together stop with these.
    pub runs: ApartRuns,
    queue: std::sync::Mutex<Queue>,
    /// There is no room for another run.
    is_full: std::sync::atomic::AtomicBool,
    /// Threads that runs have used before.
    #[cfg(target_os = "linux")]
    pools: std::sync::Mutex<Vec<rayon::ThreadPool>>,
}

/// The directory of new files, or none for those that replace others. These
/// cannot go together, and only need room.
type Place = Option<Vec<u8>>;

#[derive(Default)]
struct Queue {
    /// How many files are written at a time.
    busy: usize,
    /// How many runs there are.
    runs: usize,
    places: HashMap<Place, Files>,
    /// Places with files that can go on by themselves, and those with enough
    /// to go together.
    alone: Turns,
    together: Turns,
    /// Somebody is letting files go on, and sees what changes meanwhile.
    served: bool,
}

/// Places in turn.
#[derive(Default)]
struct Turns {
    places: BTreeMap<u64, Place>,
    given: u64,
}

impl Turns {
    /// Have `place` in it at the end or not at all, or leave it where it is if
    /// it already has a `turn`.
    fn set(&mut self, turn: &mut Option<u64>, place: &Place, is_in: bool) {
        match turn {
            None if is_in => {
                self.given += 1;
                self.places.insert(self.given, place.clone());
                *turn = Some(self.given);
            }
            Some(number) if !is_in => {
                self.places.remove(number);
                *turn = None;
            }
            _ => {}
        }
    }
}

#[derive(Default)]
struct Files {
    /// The files that go on by themselves, and the runs.
    inside: usize,
    waiting: VecDeque<Waits>,
    /// Those that a run could not put.
    left: VecDeque<Waits>,
    /// No run can put files here.
    never_together: bool,
    /// Its turns among those with files that can go on by themselves, or
    /// together.
    alone: Option<u64>,
    together: Option<u64>,
}

struct Waits {
    file: NewFile,
    told: oneshot::Sender<Told>,
}

/// What a file that waits is told.
enum Told {
    /// It has been put.
    Placed,
    /// It is to go on by itself.
    Alone(NewFile, Inside),
    /// It is to see to it that these are put, of which it is one. Then it is
    /// told again. If it is gone, the others learn that before they go on.
    Together(oneshot::Receiver<Told>, Group),
}

impl Files {
    /// The next one to go on by itself, if its download still waits for that.
    fn next(&mut self) -> Option<Waits> {
        std::iter::from_fn(|| self.left.pop_front().or_else(|| self.waiting.pop_front()))
            .find(|file| !file.told.is_closed())
    }
}

impl Queue {
    fn join(&mut self, place: Place, file: Waits) {
        let files = self.places.entry(place.clone()).or_default();
        files.never_together |= place.is_none();
        files.waiting.push_back(file);
        self.changed(&place, MANY);
    }

    /// A run could not put these `files` for `place`.
    fn give_back(&mut self, place: &Place, files: Vec<Waits>) {
        let found = self.places.get_mut(place).expect("the run is inside");
        found.left.extend(files);
        self.changed(place, MANY);
    }

    fn leave(&mut self, place: &Place, is_run: bool) {
        self.busy -= if is_run { apart::WRITES } else { 1 };
        self.runs -= usize::from(is_run);
        self.places.get_mut(place).expect("it was inside").inside -= 1;
        self.changed(place, apart::LEAST);
    }

    /// Give `place` its turns if it has files for them. It gets one for files
    /// to go together once `enough` wait.
    fn changed(&mut self, place: &Place, enough: usize) {
        let files = self.places.get_mut(place).expect("it is there");
        let waits = !files.waiting.is_empty() || !files.left.is_empty();
        self.alone.set(&mut files.alone, place, waits);
        let least = files.together.map_or(enough, |_| apart::LEAST);
        let together = !files.never_together && files.waiting.len() >= least;
        self.together.set(&mut files.together, place, together);
        if files.inside == 0 && !waits {
            self.places.remove(place);
        }
    }

    /// Who goes on next, if there is room and use for any: one file by itself
    /// where it need not wait for others, or else several together.
    fn next(&mut self) -> Option<(Place, bool, Vec<Waits>)> {
        let most = apart::most();
        while self.busy < AT_ONCE {
            let Some((_, place)) = self.alone.places.pop_first() else {
                break;
            };
            let files = self.places.get_mut(&place).expect("it has files");
            files.alone = None;
            // Where files can go together, more by themselves would only wait
            // for each other. This place is back once one of them is done. But
            // one that a run left goes before others can take the room again.
            let is_full = files.inside >= ENOUGH && files.left.is_empty();
            if most > 0 && !files.never_together && is_full {
                continue;
            }
            let next = files.next();
            files.inside += usize::from(next.is_some());
            self.busy += usize::from(next.is_some());
            self.changed(&place, MANY);
            if let Some(file) = next {
                return Some((place, false, vec![file]));
            }
        }
        while self.runs < most && self.busy + apart::WRITES <= AT_ONCE {
            let (_, place) = self.together.places.pop_first()?;
            let files = self.places.get_mut(&place).expect("it has files");
            files.together = None;
            files.waiting.retain(|file| !file.told.is_closed());
            let mut together = Vec::new();
            if files.waiting.len() >= apart::LEAST {
                let many = files.waiting.len().min(MANY);
                together.extend(files.waiting.drain(..many));
                files.inside += 1;
                self.busy += apart::WRITES;
                self.runs += 1;
            }
            self.changed(&place, MANY);
            if !together.is_empty() {
                return Some((place, true, together));
            }
        }
        None
    }
}

/// Held by one that is inside a directory.
struct Inside {
    gathering: Arc<Gathering>,
    place: Place,
    is_run: bool,
}

impl Drop for Inside {
    fn drop(&mut self) {
        let (place, is_run) = (&self.place, self.is_run);
        self.gathering.go_on(|queue| queue.leave(place, is_run));
    }
}

/// Files that go to a directory together.
struct Group {
    /// What is left here goes on by itself.
    files: Vec<Waits>,
    inside: Inside,
}

impl Group {
    /// Put the files. Those that this does not work for go on by themselves,
    /// which finds out what is wrong with them.
    fn put(mut self) {
        let linked = self.link().unwrap_or_default().into_iter();
        let files = std::mem::take(&mut self.files).into_iter();
        for (file, is_linked) in files.zip(linked.chain(std::iter::repeat(false))) {
            if is_linked {
                let _ = file.told.send(Told::Placed);
            } else {
                self.files.push(file);
            }
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let files = std::mem::take(&mut self.files);
        if !files.is_empty() {
            let Inside {
                gathering, place, ..
            } = &self.inside;
            gathering.go_on(|queue| queue.give_back(place, files));
        }
    }
}

impl Gathering {
    /// Wait until `file` has been put with others, or return it to go on by
    /// itself, with what to hold until that is done.
    async fn join(self: &Arc<Self>, file: NewFile) -> Result<Option<(NewFile, Inside)>> {
        let directory = file.path.leaf()?.0.to_vec();
        let place = file.is_new.then_some(directory);
        let (told, mut receiver) = oneshot::channel();
        self.go_on(|queue| queue.join(place, Waits { file, told }));
        loop {
            let told = receiver.await.context("putting downloaded files failed")?;
            match told {
                Told::Placed => return Ok(None),
                Told::Alone(file, inside) => return Ok(Some((file, inside))),
                Told::Together(next, group) => {
                    tokio::task::spawn_blocking(move || group.put()).await?;
                    receiver = next;
                }
            }
        }
    }

    /// After a `change`, let as many files go on as there is room and use for.
    fn go_on(self: &Arc<Self>, change: impl FnOnce(&mut Queue)) {
        let mut queue = self.queue.lock().unwrap();
        change(&mut queue);
        // This gets back here if nobody hears what is told. Who is at it already
        // then goes on with that, however many there are.
        if std::mem::replace(&mut queue.served, true) {
            return;
        }
        while let Some((place, is_run, mut files)) = queue.next() {
            drop(queue);
            let inside = Inside {
                gathering: self.clone(),
                place,
                is_run,
            };
            let _ = if is_run {
                let (told, receiver) = oneshot::channel();
                let first = std::mem::replace(&mut files[0].told, told);
                first.send(Told::Together(receiver, Group { files, inside }))
            } else {
                let Waits { file, told } = files.remove(0);
                told.send(Told::Alone(file, inside))
            };
            queue = self.queue.lock().unwrap();
        }
        queue.served = false;
        let is_full = queue.busy + apart::WRITES > AT_ONCE;
        self.is_full.store(is_full, Relaxed);
    }

    /// How many objects may be in progress, if this is what they wait for.
    pub fn most(&self) -> Option<usize> {
        self.is_full.load(Relaxed).then_some(IN_PROGRESS)
    }
}

/// A file, once its contents were found right.
pub(super) struct NewFile {
    pub engine: Arc<Engine>,
    pub root: Arc<Root>,
    pub path: RelativePath,
    /// No file was there.
    pub is_new: bool,
    pub chunks: Vec<bytes::Bytes>,
    pub size: u64,
    pub metadata: Metadata,
    pub replaced: Option<crate::fsops::Replaced>,
    pub explicit: crate::mapping::Metadata,
}

impl NewFile {
    /// Put it, by way of `partial` beside its name if no others go with it.
    pub async fn place(self, partial: RelativePath, replaces: Option<MatchedFile>) -> Result<()> {
        let (file, inside) = if self.engine.suits_directories(&self.root) {
            let gathering = self.engine.gathering.clone();
            let Some((file, inside)) = gathering.join(self).await? else {
                return Ok(());
            };
            (file, Some(inside))
        } else {
            (self, None)
        };
        let put = move || {
            let _inside = inside;
            file.put_beside(&partial, replaces)
        };
        tokio::task::spawn_blocking(put).await?
    }

    /// Write it into the new `file`, with its metadata.
    fn write(&self, file: &File) -> Result<()> {
        let engine = &self.engine;
        if engine.args.sparse {
            file.set_len(self.size)?;
            crate::sparse::write_at(file, &self.chunks.concat(), 0, false)?;
        } else {
            crate::s3::writer::write_chunks(file, &self.chunks)?;
        }
        crate::fsops::check_destination_writes(file, &self.path.to_path_buf())?;
        local::apply_file_metadata(
            file,
            &self.metadata,
            &engine.args,
            self.replaced,
            self.explicit,
            || {
                local::CreationPermissions::shared_for_file(
                    &engine.file_permissions,
                    &self.root,
                    &self.path,
                )
            },
        )
    }

    pub fn put_beside(&self, partial: &RelativePath, replaces: Option<MatchedFile>) -> Result<()> {
        let Self { engine, root, .. } = self;
        engine.check_cancelled()?;
        // Where files can go together, others count this one, and it pauses
        // while one of them measures.
        let shares = engine.suits_directories(root);
        let run = shares.then(|| Run::begin(&engine.gathering.runs, root, &self.path));
        let turn = || shares.then(|| root.mutation_turn(&self.path).ok());
        let step = || run.as_ref().map(Run::step);
        let file = {
            let _turn = turn();
            let _step = step();
            root.create_file(partial, 0o600)?
        };
        let (identity, cleanup) = {
            let _step = step();
            let m = file.metadata()?;
            let identity = (m.dev(), m.ino());
            let cleanup = PartialCleanup::new(root, partial.clone(), identity);
            self.write(&file)?;
            (identity, cleanup)
        };
        let _turn = turn();
        let _step = step();
        engine.check_cancelled()?;
        engine.publish_download(root, partial, &self.path, identity, replaces)?;
        cleanup.disarm();
        if let Some(run) = &run {
            run.note(1);
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
