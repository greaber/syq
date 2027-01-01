//! Runs of new files that go to one directory together.
use super::*;
use crate::fsops::apart::{NewFiles, OwnDirectory, Staged};

impl Group {
    /// Return which of the files have got their names. None if they could not
    /// go this way.
    pub(super) fn link(&self) -> Option<Vec<bool>> {
        let (gathering, files) = (&self.inside.gathering, Together(&self.files));
        let first = &self.files[0].file;
        let run = Run::begin(&gathering.runs, &first.root, &first.path);
        let apart = gathering.runs.begin(apart::most())?;
        let own = OwnDirectory::create(&first.root, &first.path, &run, apart);
        let pool = own.as_ref().and_then(|_| {
            let used = gathering.pools.lock().unwrap().pop();
            used.or_else(crate::fsops::small_writers)
        });
        let Some((own, pool)) = own.zip(pool) else {
            // Unless this holds for all directories, others need not try it.
            if apart::most() > 0 {
                let mut queue = gathering.queue.lock().unwrap();
                let files = queue.places.get_mut(&self.inside.place);
                files.expect("this run is inside").never_together = true;
            }
            return None;
        };
        let written = own.write(&files, &pool);
        let (linked, _) = own.link(&first.root, &files, written, &pool);
        gathering.pools.lock().unwrap().push(pool);
        Some(linked.iter().map(Option::is_some).collect())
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
