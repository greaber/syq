use super::*;
use crate::rooted::HeldParent;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The entry that `md` is about. It fails if that is a link whose target can't be read.
pub fn entry_from_meta(rel: PathBytes, full: &Path, md: &fs::Metadata) -> io::Result<Entry> {
    let ft = md.file_type();
    let kind = if ft.is_dir() {
        Kind::Dir
    } else if ft.is_file() {
        Kind::File
    } else if ft.is_symlink() {
        Kind::Symlink
    } else {
        use std::os::unix::fs::FileTypeExt;
        if ft.is_fifo() {
            Kind::Fifo
        } else if ft.is_socket() {
            Kind::Socket
        } else if ft.is_char_device() {
            Kind::CharDev
        } else if ft.is_block_device() {
            Kind::BlockDev
        } else {
            Kind::Other
        }
    };
    let link = if kind == Kind::Symlink {
        Some(fs::read_link(full)?.into_os_string().into_vec())
    } else {
        None
    };
    Ok(Entry {
        path: rel,
        kind,
        size: if kind == Kind::File { md.len() } else { 0 },
        mtime: md.mtime(),
        mtime_nsec: md.mtime_nsec() as u32,
        mode: md.mode(),
        uid: md.uid(),
        gid: md.gid(),
        rdev: md.rdev(),
        dev: md.dev(),
        ino: md.ino(),
        ctime: md.ctime(),
        atime: crate::inode_metadata::Timestamp {
            seconds: md.atime(),
            nanoseconds: md.atime_nsec() as u32,
        },
        inode_metadata: None,
        nlink: md.nlink(),
        ctime_nsec: md.ctime_nsec() as u32,
        link,
    })
}

/// The kind of entry with this file type (`S_IFMT` bits).
pub(crate) fn entry_kind(file_type: u32) -> Kind {
    match file_type {
        MODE_DIRECTORY => Kind::Dir,
        MODE_REGULAR => Kind::File,
        MODE_SYMLINK => Kind::Symlink,
        MODE_FIFO => Kind::Fifo,
        MODE_SOCKET => Kind::Socket,
        MODE_CHAR => Kind::CharDev,
        MODE_BLOCK => Kind::BlockDev,
        _ => Kind::Other,
    }
}

pub(crate) fn rooted_entry(
    root: &Root,
    relative: &RelativePath,
    path: PathBytes,
    metadata: RootMetadata,
) -> Result<Entry> {
    let kind = entry_kind(metadata.file_type());
    let link = if kind == Kind::Symlink {
        let target = root.read_link(relative)?;
        let after = root.metadata(relative)?;
        if (after.dev, after.ino, after.file_type())
            != (metadata.dev, metadata.ino, metadata.file_type())
        {
            bail!("symlink changed while reading its target");
        }
        Some(target)
    } else {
        None
    };
    Ok(entry_from_root_metadata(path, metadata, kind, link))
}

/// Build an entry for a registered source. An exact symlink's target is the
/// descriptor-bound registration snapshot: reading it through `relative`
/// would let a same-inode A -> B -> A name race return B's target.
pub(crate) fn rooted_source_entry(
    root: &Root,
    relative: &RelativePath,
    path: PathBytes,
    metadata: RootMetadata,
    expected: Option<&SourceLeafIdentity>,
) -> Result<Entry> {
    let Some(expected) = expected else {
        return rooted_entry(root, relative, path, metadata);
    };
    require_source_leaf_identity(expected, metadata)?;
    if metadata.is_symlink() {
        let target = expected
            .symlink_target
            .clone()
            .context("registered source symlink is missing its pinned target")?;
        let mut metadata = metadata;
        if let Some(atime) = expected.symlink_atime {
            metadata.atime = atime;
        }
        return Ok(entry_from_root_metadata(
            path,
            metadata,
            Kind::Symlink,
            Some(target),
        ));
    }
    if expected.symlink_target.is_some() {
        bail!("registered non-symlink source carries a symlink target");
    }
    rooted_entry(root, relative, path, metadata)
}

/// Build an entry relative to a directory already opened by a descriptor
/// scanner. Symlink target reads and the confirming stat use that same parent
/// descriptor, so neither operation has to rewalk a possibly renamed path.
/// Name-only mappings can omit the target and its consistency check; callers
/// that copy links or evaluate their targets must request it.
pub(crate) fn rooted_entry_in_directory(
    root: &Root,
    directory: &File,
    name: &[u8],
    path: PathBytes,
    metadata: RootMetadata,
    read_symlink_target: bool,
) -> Result<Entry> {
    let kind = entry_kind(metadata.file_type());
    let link = if read_symlink_target && kind == Kind::Symlink {
        let target = root.read_link_in_directory(directory, name)?;
        let after = root.metadata_in_directory(directory, name)?;
        if (after.dev, after.ino, after.file_type())
            != (metadata.dev, metadata.ino, metadata.file_type())
        {
            bail!("symlink changed while reading its target");
        }
        Some(target)
    } else {
        None
    };
    Ok(entry_from_root_metadata(path, metadata, kind, link))
}

pub(super) fn entry_from_root_metadata(
    path: PathBytes,
    metadata: RootMetadata,
    kind: Kind,
    link: Option<PathBytes>,
) -> Entry {
    Entry {
        path,
        kind,
        size: if kind == Kind::File { metadata.len } else { 0 },
        mtime: metadata.mtime,
        mtime_nsec: metadata.mtime_nsec,
        mode: metadata.mode,
        uid: metadata.uid,
        gid: metadata.gid,
        rdev: metadata.rdev,
        dev: metadata.dev,
        ino: metadata.ino,
        ctime: metadata.ctime,
        atime: metadata.atime,
        inode_metadata: None,
        nlink: metadata.nlink,
        ctime_nsec: metadata.ctime_nsec,
        link,
    }
}

/// The metadata that a scan made `entry` from, given the length it found.
pub(crate) fn root_metadata_of(entry: &Entry, len: u64) -> RootMetadata {
    RootMetadata {
        dev: entry.dev,
        ino: entry.ino,
        mode: entry.mode,
        nlink: entry.nlink,
        len,
        mtime: entry.mtime,
        mtime_nsec: entry.mtime_nsec,
        atime: entry.atime,
        ctime: entry.ctime,
        ctime_nsec: entry.ctime_nsec,
        uid: entry.uid,
        gid: entry.gid,
        rdev: entry.rdev,
    }
}

#[cfg(test)]
pub fn lstat_entry(rel: PathBytes, full: &Path) -> io::Result<Entry> {
    let md = fs::symlink_metadata(full)?;
    entry_from_meta(rel, full, &md)
}

impl FsOps {
    pub(crate) fn preserving_inode_metadata(&self) -> bool {
        self.inode_preservation.any()
    }
    pub(crate) fn capture_scan_metadata(
        &self,
        root: &[u8],
        source: Option<&RegisteredPath>,
        follow_root: bool,
        entries: &mut [Entry],
    ) -> Result<()> {
        if !self.inode_preservation.any() {
            return Ok(());
        }
        let network = if let Some(source) = source {
            let handle = self.registered_source_handle(source)?;
            handle.root.on_network_file_system()
        } else {
            // A scan of a mount beneath the destination root names it first.
            self.destination_root.as_ref().is_some_and(|directory| {
                let device = directory.identity().dev;
                let top = root.split(|byte| *byte == b'/').next().unwrap_or_default();
                directory.on_network_file_system()
                    || entries.first().is_some_and(|entry| entry.dev != device)
                        && !top.is_empty()
                        && directory.entry_on_network_file_system(top)
            })
        };
        let readers = Readers::of(network);
        let captured = self.capture_in_parallel(entries, readers, |held, entry| {
            let path = join(root, &entry.path);
            let reference = source.map(|s| s.join(&entry.path)).transpose()?;
            let follow = follow_root && entry.path.is_empty();
            self.entry_metadata(&path, reference.as_ref(), follow, entry, held)
        });
        for (entry, metadata) in entries.iter_mut().zip(captured) {
            entry.inode_metadata = metadata?;
        }
        Ok(())
    }

    /// `capture` for each of `items`, in order. ACLs, extended attributes and
    /// birth times are read on the metadata pool, as they wait on the
    /// filesystem for each file. Access times alone come from the stats
    /// before this. `capture` can keep a parent directory open for the next
    /// item of its thread's share.
    fn capture_in_parallel<T: Sync>(
        &self,
        items: &[T],
        readers: Readers,
        capture: impl Fn(&mut Option<HeldParent>, &T) -> Result<CapturedMetadata> + Sync,
    ) -> Vec<Result<CapturedMetadata>> {
        let reads_files = self.inode_preservation.acls
            || self.inode_preservation.xattrs
            || self.inode_preservation.crtimes;
        let (minimum, threads) = match readers {
            Readers::ThisThread => (usize::MAX, 1),
            // Threads that open files on local storage mostly wait for the
            // process's descriptor table: more of them take little less time
            // and several times the CPU time. Below the minimum, waking the
            // pool takes longer than the reads.
            Readers::Local => (256, LOCAL_READERS),
            // Each thread holds a directory and an entry open.
            Readers::Network if nofile_limits().is_ok_and(|limits| limits.rlim_cur < 1024) => {
                (parallel_minimum(true), LOCAL_READERS)
            }
            Readers::Network => (parallel_minimum(true), PAR_THREADS),
        };
        let threads = if reads_files && items.len() >= minimum {
            threads
        } else {
            1
        };
        let shares: Vec<_> = items.chunks(items.len().div_ceil(threads).max(1)).collect();
        parallel_map_from(2, &shares, |share| {
            let mut held = None;
            share
                .iter()
                .map(|item| capture(&mut held, item))
                .collect::<Vec<_>>()
        })
        .into_iter()
        .flatten()
        .collect()
    }

    /// The inode metadata this copy preserves of `entry`, found at `path`.
    fn entry_metadata(
        &self,
        path: &[u8],
        source: Option<&RegisteredPath>,
        follow: bool,
        entry: &Entry,
        held: &mut Option<HeldParent>,
    ) -> Result<CapturedMetadata> {
        if !self.inode_preservation.any() {
            return Ok(None);
        }
        if !self.inode_preservation.acls
            && !self.inode_preservation.xattrs
            && !self.inode_preservation.crtimes
        {
            // Access time was observed before scanning a directory or reading
            // a symlink. Do not replace it with a post-read stat value.
            return Ok(Some(Box::new(crate::inode_metadata::InodeMetadata {
                atime: self.inode_preservation.atimes.then_some(entry.atime),
                ..Default::default()
            })));
        }
        let rooted = if let Some(source) = source {
            let handle = self.registered_source_handle(source)?;
            Some((&handle.root, RelativePath::new(source.relative())?))
        } else if let Some(root) = &self.destination_root {
            Some((root, RelativePath::new(path)?))
        } else {
            None
        };
        let file = if let Some((root, relative)) = rooted {
            root.open_metadata_held(&relative, held)?
        } else {
            #[cfg(target_os = "linux")]
            {
                OpenOptions::new()
                    .read(true)
                    .custom_flags(
                        libc::O_PATH | libc::O_CLOEXEC | if follow { 0 } else { libc::O_NOFOLLOW },
                    )
                    .open(resolve(path))?
            }
            #[cfg(not(target_os = "linux"))]
            {
                OpenOptions::new()
                    .read(true)
                    .custom_flags(
                        libc::O_EVTONLY
                            | libc::O_CLOEXEC
                            | if follow { 0 } else { libc::O_SYMLINK },
                    )
                    .open(resolve(path))?
            }
        };
        inode_metadata_of(&file, path, entry, self.inode_preservation)
    }

    /// `entry_metadata` for the entries found at `paths`.
    pub(super) fn capture_found(
        &self,
        paths: &[PathBytes],
        sources: Option<&[RegisteredPath]>,
        follow: bool,
        readers: Readers,
        entries: &mut [Option<Entry>],
    ) -> Result<()> {
        let found: Vec<_> = (0..entries.len())
            .filter(|&index| entries[index].is_some())
            .collect();
        let captured = {
            let entries = &*entries;
            self.capture_in_parallel(&found, readers, |held, &index: &usize| {
                let entry = entries[index].as_ref().expect("selected above");
                let source = sources.map(|s| &s[index]);
                self.entry_metadata(&paths[index], source, follow, entry, held)
            })
        };
        for (index, metadata) in found.into_iter().zip(captured) {
            entries[index]
                .as_mut()
                .expect("selected above")
                .inode_metadata = metadata?;
        }
        Ok(())
    }

    /// Enrich only a bounded single-frame reply. If capture fails, let the
    /// planner inspect the paths it actually needs after directory handling,
    /// where it reports the ordinary capture error.
    pub(super) fn capture_plan_entries(
        &mut self,
        paths: &[PathBytes],
        entries: &mut [Option<Entry>],
        bytes: &mut usize,
    ) -> bool {
        const LIMIT: usize = crate::proto::METADATA_BATCH_BYTES;
        *bytes += entries
            .iter()
            .map(|entry| entry.as_ref().map_or(1, Entry::size_hint))
            .sum::<usize>();
        let found: Vec<_> = (0..entries.len())
            .filter(|&index| entries[index].is_some())
            .collect();
        if *bytes > LIMIT || found.is_empty() {
            return *bytes <= LIMIT;
        }
        let readers = self.destination_readers(paths, entries);
        // Threads share the count, so that all of them stop reading once the
        // reply has outgrown its frame or one of them has failed.
        let used = AtomicUsize::new(*bytes);
        let captured = {
            let entries = &*entries;
            self.capture_in_parallel(&found, readers, |held, &index: &usize| {
                anyhow::ensure!(used.load(Ordering::Relaxed) <= LIMIT, "reply is full");
                let entry = entries[index].as_ref().expect("selected above");
                let metadata = self.entry_metadata(&paths[index], None, false, entry, held);
                let size = match &metadata {
                    Ok(metadata) => metadata.as_ref().map_or(0, |m| m.size_hint()),
                    Err(_) => LIMIT + 1,
                };
                used.fetch_add(size, Ordering::Relaxed);
                metadata
            })
        };
        *bytes = used.into_inner();
        if *bytes > LIMIT {
            return false;
        }
        for (index, metadata) in found.into_iter().zip(captured) {
            let Ok(metadata) = metadata else {
                return false;
            };
            entries[index]
                .as_mut()
                .expect("selected above")
                .inode_metadata = metadata;
        }
        true
    }

    /// The threads to read the entries found at `paths` with. Only entries on
    /// another device than the destination root's can be on a network
    /// filesystem when the root is not.
    fn destination_readers(&mut self, paths: &[PathBytes], entries: &[Option<Entry>]) -> Readers {
        let Some(root) = &self.destination_root else {
            return Readers::Local;
        };
        let device = root.identity().dev;
        let mut mounted: Vec<&[u8]> = Vec::new();
        for (path, entry) in paths.iter().zip(entries) {
            if entry.as_ref().is_some_and(|entry| entry.dev != device) {
                let top = path.split(|byte| *byte == b'/').next().unwrap_or_default();
                if mounted.last() != Some(&top) {
                    mounted.push(top);
                }
            }
        }
        Readers::of(self.destination_on_network_file_system(&mounted))
    }

    /// What of this was found.
    #[cfg(test)]
    pub(super) fn stat_many_request(
        &mut self,
        paths: &[PathBytes],
        sources: Option<&[RegisteredPath]>,
        follow: bool,
    ) -> Result<Vec<Option<Entry>>> {
        let lookups = self.stat_sources_request(paths, sources, follow, false)?;
        Ok(lookups.found)
    }

    /// `Request::StatMany`, where `read_here` says that this thread has just
    /// read every registered source named: those are statted on it as well.
    pub(super) fn stat_sources_request(
        &mut self,
        paths: &[PathBytes],
        sources: Option<&[RegisteredPath]>,
        follow: bool,
        read_here: bool,
    ) -> Result<Lookups> {
        #[cfg(debug_assertions)]
        if sources.is_none() {
            crate::fsops::record_test_event(
                "SYQ_TEST_DESTINATION_LOOKUPS",
                format_args!("stat {}", paths.len()),
            )?;
        } else {
            crate::fsops::record_test_event(
                "SYQ_TEST_REGISTERED_STATS",
                format_args!("{}", paths.len()),
            )?;
        }
        let lookups = self.stat_many_unadorned_request(paths, sources, follow, read_here)?;
        let (mut entries, unread) = (lookups.found, lookups.unread);
        if let Some(sources) = sources {
            for (source, entry) in sources.iter().zip(&entries) {
                if let Some(entry) = entry.as_ref().filter(|entry| entry.size == 0) {
                    self.refuse_understated_size(source, entry)?;
                }
            }
        }
        if !self.inode_preservation.any() {
            return Ok(Lookups {
                found: entries,
                unread,
            });
        }
        // As for the stats, sources this thread has just read are captured
        // on it too.
        let readers = match sources {
            Some(_) if read_here => Readers::ThisThread,
            Some(sources) => Readers::of(sources.iter().any(|source| {
                self.registered_source_handle(source)
                    .is_ok_and(|handle| handle.root.on_network_file_system())
            })),
            None => self.destination_readers(paths, &entries),
        };
        self.capture_found(paths, sources, follow, readers, &mut entries)?;
        Ok(Lookups {
            found: entries,
            unread,
        })
    }
}

impl FsOps {
    /// `refuse_understated_size` for a source seen as `entry`, where its size may
    /// not be right.
    fn refuse_understated_size(&self, source: &RegisteredPath, entry: &Entry) -> Result<()> {
        if entry.kind != Kind::File {
            return Ok(());
        }
        let target = self.registered_source_target(source)?;
        if !target.root.may_understate_sizes_on(entry.dev) {
            return Ok(());
        }
        let file = open_registered_source(&target, self.inode_preservation.open_noatime);
        refuse_understated_size(&file.context("see whether it is empty")?)
    }
}

/// Fail if `file`, whose size is 0, holds something all the same, or if that
/// can't be told. Nothing reads it otherwise: the copy would be empty, and a move
/// would then remove the file.
pub(crate) fn refuse_understated_size(file: &File) -> Result<()> {
    // Some files in `/proc` would wait for something to happen.
    // SAFETY: the descriptor is open, and only its own flags change.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    let found = loop {
        match file.read_at(&mut [0], 0) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            found => break found.context("see whether it is empty")?,
        }
    };
    anyhow::ensure!(
        found == 0,
        "its size is shown as 0, but it has contents; copy it with --src-fd 0 instead"
    );
    Ok(())
}

#[cfg(test)]
#[test]
fn a_file_counts_as_empty_only_if_reading_says_so() {
    let directory = crate::test_support::tempdir().unwrap();
    let path = directory.path().join("file");
    let written = File::create(&path).unwrap();
    refuse_understated_size(&File::open(&path).unwrap()).unwrap();
    // It is not open for reading.
    let error = refuse_understated_size(&written).unwrap_err();
    assert!(format!("{error:#}").starts_with("see whether it is empty"));
    written.write_all_at(b"x", 0).unwrap();
    let error = refuse_understated_size(&File::open(&path).unwrap()).unwrap_err();
    assert!(error.to_string().contains("but it has contents"));
}

const LOCAL_READERS: usize = 8;

/// The threads that read a batch's inode metadata.
#[derive(Clone, Copy)]
pub(super) enum Readers {
    /// The caller, which has just read the files themselves.
    ThisThread,
    Local,
    Network,
}

impl Readers {
    fn of(network: bool) -> Self {
        if network {
            Self::Network
        } else {
            Self::Local
        }
    }
}

/// The inode metadata a copy preserves of one entry, or `None` for none.
type CapturedMetadata = Option<Box<crate::inode_metadata::InodeMetadata>>;

#[cfg(test)]
thread_local! {
    /// Runs once on this thread after a file's inode metadata has been read.
    pub(super) static AFTER_READING: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

/// The inode metadata `preservation` selects of `file`, opened at `path`,
/// which must still be the object `entry` describes.
fn inode_metadata_of(
    file: &File,
    path: &[u8],
    entry: &Entry,
    preservation: crate::inode_metadata::Selection,
) -> Result<CapturedMetadata> {
    let captured = crate::inode_metadata::capture(file, entry.mode, preservation, entry.atime);
    #[cfg(test)]
    if let Some(change) = AFTER_READING.take() {
        change();
    }
    // The file was open all along, so one look afterwards shows both that it is
    // the one described and that nothing has changed since then.
    let now = file.metadata()?;
    anyhow::ensure!(
        (now.dev(), now.ino(), now.ctime(), now.ctime_nsec() as u32)
            == (entry.dev, entry.ino, entry.ctime, entry.ctime_nsec),
        "{} changed before or while reading inode metadata",
        resolve(path).display()
    );
    captured.with_context(|| format!("read inode metadata: {}", resolve(path).display()))
}
