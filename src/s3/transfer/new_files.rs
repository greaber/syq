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

/// So many files at a time are put on a network filesystem. That keeps
/// healthy servers busy. Some become slower with more to do at once.
const AT_ONCE: usize = 64;

/// So many files keep a directory busy, and let a run stage others apart.
const ENOUGH: usize = apart::OTHERS + 1;

/// So many files at most go together. With more, the last ones of a copy or a
/// directory wait longer.
const MANY: usize = 16;

/// The files that a copy puts on a network filesystem.
#[derive(Default)]
pub(super) struct Gathering {
    /// Those that go together stop with these.
    pub runs: ApartRuns,
    queue: std::sync::Mutex<Queue>,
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
    places: HashMap<Place, Files>,
    /// Places that may have files to go on by themselves, and those that may
    /// have enough to go together, in turn. What changed since shows once it is
    /// their turn.
    alone: VecDeque<Place>,
    together: VecDeque<Place>,
}

#[derive(Default)]
struct Files {
    /// The files that go on by themselves, and the runs.
    inside: usize,
    waiting: VecDeque<Waits>,
}

struct Waits {
    file: NewFile,
    /// Told that it has been put, or given the file to go on by itself.
    placed: oneshot::Sender<Option<(NewFile, Inside)>>,
}

impl Queue {
    fn join(&mut self, place: Place, file: Waits) {
        let waiting = &mut self.places.entry(place.clone()).or_default().waiting;
        waiting.push_back(file);
        if waiting.len().is_multiple_of(MANY) {
            self.together.push_back(place.clone());
        }
        self.alone.push_back(place);
    }

    /// One that kept `busy` files busy leaves `place`.
    fn leave(&mut self, place: Place, busy: usize) {
        self.busy -= busy;
        let files = self.places.get_mut(&place).expect("it was inside");
        files.inside -= 1;
        match files.waiting.len() {
            0 if files.inside == 0 => drop(self.places.remove(&place)),
            0 => {}
            waiting => {
                if waiting >= apart::LEAST {
                    self.together.push_back(place.clone());
                }
                self.alone.push_back(place);
            }
        }
    }

    /// Who goes on next, if there is room and use for any: one file by itself
    /// where it need not wait for others, or else several together.
    fn next(&mut self) -> Option<(Place, usize, Vec<Waits>)> {
        if self.busy >= AT_ONCE {
            return None;
        }
        let gathers = apart::may_be_worth_it();
        while let Some(place) = self.alone.pop_front() {
            let Some(files) = self.places.get_mut(&place) else {
                continue;
            };
            if gathers && place.is_some() && files.inside >= ENOUGH {
                continue;
            }
            if let Some(file) = files.waiting.pop_front() {
                files.inside += 1;
                self.busy += 1;
                self.alone.push_back(place.clone());
                return Some((place, 1, vec![file]));
            }
        }
        while let Some(place) = self.together.pop_front() {
            let files = self.places.get_mut(&place).filter(|_| place.is_some());
            let enough = |files: &&mut Files| files.waiting.len() >= apart::LEAST;
            let Some(files) = files.filter(enough) else {
                continue;
            };
            let many = files.waiting.len().min(MANY);
            let together = files.waiting.drain(..many).collect();
            files.inside += 1;
            self.busy += apart::WRITES;
            return Some((place, apart::WRITES, together));
        }
        None
    }
}

/// Held by one that is inside a directory.
struct Inside {
    gathering: Arc<Gathering>,
    place: Place,
    busy: usize,
}

impl Drop for Inside {
    fn drop(&mut self) {
        let (place, busy) = (self.place.take(), self.busy);
        self.gathering.go_on(|queue| queue.leave(place, busy));
    }
}

impl Gathering {
    /// Have a run put `file`, or return it to go on by itself, with what to
    /// hold until that is done.
    async fn join(self: &Arc<Self>, file: NewFile) -> Result<Option<(NewFile, Inside)>> {
        let directory = file.path.leaf()?.0.to_vec();
        let place = file.is_new.then_some(directory);
        let (placed, told) = oneshot::channel();
        self.go_on(|queue| queue.join(place, Waits { file, placed }));
        told.await.context("putting downloaded files failed")
    }

    /// After a `change`, let as many files go on as there is room and use for.
    fn go_on(self: &Arc<Self>, change: impl FnOnce(&mut Queue)) {
        let next: Vec<_> = {
            let mut queue = self.queue.lock().unwrap();
            change(&mut queue);
            std::iter::from_fn(|| queue.next()).collect()
        };
        // If its download was dropped, so is what a file is given here, which
        // gets back to this. That is why the lock is not held.
        for (place, busy, mut files) in next {
            let inside = Inside {
                gathering: self.clone(),
                place,
                busy,
            };
            if files.len() == 1 {
                let Waits { file, placed } = files.remove(0);
                let _ = placed.send(Some((file, inside)));
                continue;
            }
            // Without a runtime the copy is over, and nobody waits for these.
            #[cfg(target_os = "linux")]
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn_blocking(move || inside.put_together(files));
            }
        }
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
        let (file, inside) = if self.root.on_network_file_system() {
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

    fn put_beside(&self, partial: &RelativePath, replaces: Option<MatchedFile>) -> Result<()> {
        let Self { engine, root, .. } = self;
        engine.check_cancelled()?;
        // On a network filesystem, others count this one, and it pauses while
        // one of them measures.
        let run = Run::begin(&engine.gathering.runs, root, &self.path);
        let turn = || {
            let network = root.on_network_file_system();
            network.then(|| root.mutation_turn(&self.path).ok())
        };
        let file = {
            let _turn = turn();
            let _step = run.step();
            root.create_file(partial, 0o600)?
        };
        let (identity, cleanup) = {
            let _step = run.step();
            let m = file.metadata()?;
            let identity = (m.dev(), m.ino());
            let cleanup = PartialCleanup::new(root, partial.clone(), identity);
            self.write(&file)?;
            (identity, cleanup)
        };
        let _turn = turn();
        let _step = run.step();
        engine.check_cancelled()?;
        engine.publish_download(root, partial, &self.path, identity, replaces)?;
        cleanup.disarm();
        run.note(1);
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
