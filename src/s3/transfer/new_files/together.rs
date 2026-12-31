//! Runs of new files that go to one directory together.
use super::*;
use crate::fsops::apart::{NewFiles, OwnDirectory, Staged};

impl Inside {
    /// Put `files`. Those that this does not work for go on by themselves,
    /// which finds out what is wrong with them.
    pub(super) fn put_together(self, files: Vec<Waits>) {
        let mut linked = self.link(&Together(&files)).into_iter();
        for Waits { file, placed } in files {
            let is_linked = linked.next().flatten().is_some();
            let _ = placed.send((!is_linked).then(|| (file, self.another())));
        }
    }

    /// Hold the same directory for one more file.
    fn another(&self) -> Self {
        let mut queue = self.gathering.queue.lock().unwrap();
        queue.busy += 1;
        let files = queue.places.get_mut(&self.place);
        files.expect("this one is inside").inside += 1;
        Self {
            gathering: self.gathering.clone(),
            place: self.place.clone(),
            busy: 1,
        }
    }

    /// Return which of `files` have got their names.
    fn link(&self, files: &Together) -> Vec<Option<std::fs::Metadata>> {
        let gathering = &self.gathering;
        let first = &files.0[0].file;
        let run = Run::begin(&gathering.runs, &first.root, &first.path);
        let used = gathering.pools.lock().unwrap().pop();
        let Some(pool) = used.or_else(crate::fsops::small_writers) else {
            return Vec::new();
        };
        let begin = |most| gathering.runs.begin(most);
        let own = OwnDirectory::create(&first.root, files, &run, begin);
        let linked = own.map(|own| {
            let written = own.write(files, &pool);
            own.link(&first.root, files, written, &pool).0
        });
        gathering.pools.lock().unwrap().push(pool);
        linked.unwrap_or_default()
    }
}

struct Together<'a>(&'a [Waits]);

impl NewFiles for Together<'_> {
    fn count(&self) -> usize {
        self.0.len()
    }

    fn path(&self, index: usize) -> &RelativePath {
        &self.0[index].file.path
    }

    fn mode(&self, _: usize) -> u32 {
        0o600
    }

    fn write(&self, index: usize, staged: Staged) -> Result<crate::write_gate::HeldFile> {
        self.0[index].file.write(&staged.file)?;
        Ok(staged.file.into())
    }
}
