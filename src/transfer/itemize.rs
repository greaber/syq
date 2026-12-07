//! `syq rsync -i`: one rsync-style line for each change, `YXcstpoguax NAME`.
//!
//! Every column reports only what syq compared. `u`/`n`/`b` (access and
//! creation times), `a` and `x` show changes only when the copy preserves
//! those attributes, since only then does the scan read them.

use super::Opts;
use crate::proto::{flags, Entry, Kind};
use crate::sched::WorkerJob;

/// Rsync's first column: what the change does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Update {
    /// A regular file's contents are written (`>`, or `<` to a remote
    /// destination).
    Transfer,
    /// A directory, symlink, device or special file is created or replaced
    /// (`c`).
    Local,
    /// Only attributes change (`.`).
    Attributes,
}

/// The type column.
fn kind_char(kind: Kind) -> char {
    match kind {
        Kind::File => 'f',
        Kind::Dir => 'd',
        Kind::Symlink => 'L',
        Kind::CharDev | Kind::BlockDev => 'D',
        Kind::Fifo | Kind::Socket => 'S',
        Kind::Other => '?',
    }
}

impl Opts {
    /// The itemized line for a change of `source` over `destination` (what
    /// the destination held before; none for a new entry). `name` is the
    /// path below the destination root. `contents_differ` sets `c` for a
    /// regular file whose contents a checksum comparison found different.
    pub(crate) fn itemized(
        &self,
        update: Update,
        source: &Entry,
        destination: Option<&Entry>,
        name: &[u8],
        contents_differ: bool,
    ) -> String {
        let mut code = String::with_capacity(11);
        code.push(match update {
            Update::Transfer if self.dst_remote => '<',
            Update::Transfer => '>',
            Update::Local => 'c',
            Update::Attributes => '.',
        });
        code.push(kind_char(source.kind));
        match destination.filter(|destination| destination.kind == source.kind) {
            // A new entry, or one that replaces another kind.
            None => code.push_str("+++++++++"),
            Some(destination) => code.push_str(&self.changed_columns(
                update,
                source,
                destination,
                name,
                contents_differ,
            )),
        }
        itemized_line(&code, source, name)
    }

    /// The line for a regular file a worker wrote. With -c, `c` shows a
    /// file the comparison found different: one of another size, or one
    /// copied although nothing but its contents made the copy replace it.
    pub(crate) fn itemized_job(&self, job: &WorkerJob, matched: bool) -> String {
        let destination = job.dst_entry.as_deref();
        let contents_differ = self.checksum
            && !matched
            && destination.is_some_and(|d| d.size != job.entry.size || !job.replace);
        self.itemized(
            if matched {
                Update::Attributes
            } else {
                Update::Transfer
            },
            &job.entry,
            destination,
            job.rel_bytes(),
            contents_differ,
        )
    }

    /// The line for a finished regular file, if anything changed: a written
    /// file, or a `matched` one (its contents already at the destination)
    /// whose metadata the copy updated.
    pub(crate) fn itemized_completion(&self, job: &WorkerJob, matched: bool) -> Option<String> {
        if matched {
            let destination = job.dst_entry.as_deref()?;
            let changed = self.metadata_fix_flags(job.rel_bytes(), &job.entry, destination) != 0
                || self.inode_metadata_differs(job.rel_bytes(), &job.entry, destination);
            if !changed {
                return None;
            }
        }
        Some(self.itemized_job(job, matched))
    }

    fn changed_columns(
        &self,
        update: Update,
        source: &Entry,
        destination: &Entry,
        name: &[u8],
        contents_differ: bool,
    ) -> String {
        let changed = self.metadata_fix_flags(name, source, destination);
        let value_differs = match source.kind {
            Kind::File => contents_differ,
            Kind::Symlink => source.link != destination.link,
            Kind::CharDev | Kind::BlockDev => source.rdev != destination.rdev,
            _ => false,
        };
        let size_differs = source.kind == Kind::File && source.size != destination.size;
        let rewritten = matches!(update, Update::Transfer | Update::Local);
        let time = if self.time_differs(name, source, destination, changed) {
            't'
        } else if rewritten && self.flags & flags::TIMES == 0 && source.kind != Kind::Dir {
            // Without -t a rewritten entry gets the time of the copy.
            'T'
        } else {
            '.'
        };
        let wanted = self.metadata_for(name, source).inode_metadata;
        let current = destination.inode_metadata.as_deref();
        let acl = wanted
            .as_deref()
            .is_some_and(|wanted| self.inode_preservation.acls && wanted.acl_differs(current));
        let xattrs = wanted.as_deref().is_some_and(|wanted| {
            self.inode_preservation.xattrs
                && wanted.xattrs != current.and_then(|current| current.xattrs.clone())
        });
        // Access and creation times, read only when the copy keeps them.
        let differs = |wanted: Option<crate::inode_metadata::Timestamp>,
                       current: Option<crate::inode_metadata::Timestamp>| {
            wanted.is_some() && wanted != current
        };
        let atime = wanted
            .as_deref()
            .is_some_and(|wanted| differs(wanted.atime, current.and_then(|current| current.atime)));
        let crtime = wanted.as_deref().is_some_and(|wanted| {
            differs(wanted.crtime, current.and_then(|current| current.crtime))
        });
        let use_time = match (atime, crtime) {
            (true, true) => 'b',
            (true, false) => 'u',
            (false, true) => 'n',
            (false, false) => '.',
        };
        [
            (value_differs, 'c'),
            (size_differs, 's'),
            (time != '.', time),
            (changed & flags::MODE != 0, 'p'),
            (changed & flags::OWNER != 0, 'o'),
            (changed & flags::GROUP != 0, 'g'),
            (use_time != '.', use_time),
            (acl, 'a'),
            (xattrs, 'x'),
        ]
        .into_iter()
        .map(|(set, letter)| if set { letter } else { '.' })
        .collect()
    }
}

impl Opts {
    /// Whether the copy sets the modification time: a regular file's is
    /// compared as the quick check compares it, anything else's to the
    /// precision the destination keeps, as its metadata update does.
    fn time_differs(&self, name: &[u8], source: &Entry, destination: &Entry, changed: u8) -> bool {
        if source.kind == Kind::File {
            return changed & flags::TIMES != 0;
        }
        if self.matching_flags_for(name) & flags::TIMES == 0
            || (source.kind == Kind::Symlink && !self.symlink_times())
        {
            return false;
        }
        let wanted = self.metadata_for(name, source);
        if self.two_second_mtimes() {
            !super::two_second_mtime_matches(wanted.mtime, destination.mtime)
        } else {
            wanted.mtime != destination.mtime
                || !crate::fsops::destination_fraction_matches(
                    wanted.mtime_nsec,
                    destination.mtime_nsec,
                )
        }
    }
}

/// `CODE NAME`, with `/` after a directory's name and ` -> TARGET` after a
/// symlink's, as rsync prints them.
fn itemized_line(code: &str, source: &Entry, name: &[u8]) -> String {
    let mut shown = if name.is_empty() {
        ".".to_string()
    } else {
        String::from_utf8_lossy(name).into_owned()
    };
    if source.kind == Kind::Dir {
        shown.push('/');
    }
    if let (Kind::Symlink, Some(target)) = (source.kind, &source.link) {
        shown.push_str(" -> ");
        shown.push_str(&String::from_utf8_lossy(target));
    }
    format!("{code} {shown}")
}

/// The line for a directory the copy creates; `name` is empty for the
/// destination itself.
pub(crate) fn new_directory(name: &[u8]) -> String {
    if name.is_empty() {
        "cd+++++++++ ./".to_string()
    } else {
        format!("cd+++++++++ {}/", String::from_utf8_lossy(name))
    }
}

/// The line for a deleted destination entry.
pub(crate) fn deleting(name: &str) -> String {
    format!("{:<11} {name}", "*deleting")
}

/// The line for a hard link to an already copied file.
pub(crate) fn hardlink(name: &[u8], target: &[u8]) -> String {
    format!(
        "hf+++++++++ {} => {}",
        String::from_utf8_lossy(name),
        String::from_utf8_lossy(target)
    )
}
