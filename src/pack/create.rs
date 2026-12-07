//! Walk local trees into a pack.
//!
//! The walk opens every name relative to its parent directory's descriptor
//! and never follows a symbolic link below a named source: a link is packed
//! as a link. It learns each name's type before opening it, so FIFOs, sockets
//! and devices are refused without being opened. The directories named on
//! the command line, and the one the pack is written into, are found as
//! `super::open_caller_directory` finds them.

use super::format::{Changed, Compression, Entry, Kind, PackWriter, IO_BUFFER};
use super::{directory_type, fstat, identity, stat_at, Existing, Identity, TempNames};
use anyhow::{bail, Context, Result};
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{IsTerminal, Write};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Where a top-level name is found.
enum Parent {
    /// A named source's parent directory, as given. It is opened when the
    /// source's turn comes, so that naming many files, as a shell pattern
    /// does, holds one descriptor at a time.
    Named(PathBuf),
    /// A `--srcs-in` directory, opened to list it.
    Listed(Rc<File>),
}

/// One top-level name: a named source, or one name in a `--srcs-in`
/// directory.
struct Top {
    parent: Parent,
    name: Vec<u8>,
    /// Where the name lives, for messages: its parent's path as given.
    base: PathBuf,
    hint: u8,
}

pub(super) fn run(
    sources: &[PathBuf],
    contents_of: &[PathBuf],
    output: &Path,
    compression: Compression,
) -> Result<()> {
    let mut tops = Vec::new();
    for source in sources {
        let Some(name) = source.file_name() else {
            bail!(
                "cannot pack {} under its own name; use --srcs-in to pack a directory's contents",
                source.display()
            );
        };
        let base = source.parent().unwrap_or(Path::new("")).to_path_buf();
        tops.push(Top {
            parent: Parent::Named(base.clone()),
            name: name.as_bytes().to_vec(),
            base,
            hint: libc::DT_UNKNOWN,
        });
    }
    for directory in contents_of {
        let parent = Rc::new(super::open_caller_directory(directory)?);
        let names =
            read_names(&parent).with_context(|| format!("cannot list {}", directory.display()))?;
        for (name, hint) in names {
            tops.push(Top {
                parent: Parent::Listed(Rc::clone(&parent)),
                name,
                base: directory.clone(),
                hint,
            });
        }
    }
    let target = if output.as_os_str() == "-" {
        None
    } else {
        let target = Target::find(output)?;
        leave_out_replaced(&mut tops, &target)?;
        Some(target)
    };
    tops.sort_by(|left, right| left.name.cmp(&right.name));
    if let Some(pair) = tops.windows(2).find(|pair| pair[0].name == pair[1].name) {
        bail!(
            "{} and {} would both be packed as {}",
            pair[0]
                .base
                .join(OsStr::from_bytes(&pair[0].name))
                .display(),
            pair[1]
                .base
                .join(OsStr::from_bytes(&pair[1].name))
                .display(),
            crate::completion_details::display_bytes(&pair[0].name)
        );
    }

    let (destination, sink) = Destination::open(target)?;
    let writer = PackWriter::new(sink, compression)?;
    let mut walk = Walk {
        writer,
        buffer: vec![0; IO_BUFFER],
        path: Vec::new(),
        skip: destination.identities(),
        base: PathBuf::new(),
        named: false,
    };
    let mut named_parent: Option<(&Path, Rc<File>)> = None;
    for top in &tops {
        let parent = match &top.parent {
            Parent::Listed(parent) => Rc::clone(parent),
            Parent::Named(path) => match &named_parent {
                Some((open, parent)) if open == path => Rc::clone(parent),
                _ => {
                    let directory = if path.as_os_str().is_empty() {
                        Path::new(".")
                    } else {
                        path
                    };
                    let parent = Rc::new(super::open_caller_directory(directory)?);
                    named_parent = Some((path, Rc::clone(&parent)));
                    parent
                }
            },
        };
        walk.path.clear();
        walk.path.extend_from_slice(&top.name);
        walk.base.clone_from(&top.base);
        walk.named = matches!(top.parent, Parent::Named(_));
        walk.visit(&parent, top.hint)?;
    }
    drop(named_parent);
    let (sink, _) = walk.writer.finish()?;
    destination.commit(sink)
}

/// Leave out a `--srcs-in` name that is the file the pack replaces, before
/// names are compared, so that refreshing a pack does not find its old
/// copy sharing a name with another source. Naming that file is an error.
fn leave_out_replaced(tops: &mut Vec<Top>, target: &Target) -> Result<()> {
    let Some(replaced) = target.replaces.as_ref().map(identity) else {
        return Ok(());
    };
    let name = target.name.as_bytes();
    let mut index = 0;
    while index < tops.len() {
        let top = &tops[index];
        if top.name != name || top.identity() != Some(replaced) {
            index += 1;
            continue;
        }
        if matches!(top.parent, Parent::Named(_)) {
            bail!(
                "cannot pack {}: it is the pack being written",
                top.base.join(OsStr::from_bytes(&top.name)).display()
            );
        }
        // The names are sorted next.
        tops.swap_remove(index);
    }
    Ok(())
}

impl Top {
    /// The file the name leads to, without following a link, when it
    /// can be inspected; the walk reports any problem.
    fn identity(&self) -> Option<Identity> {
        let name = CString::new(self.name.as_slice()).ok()?;
        let stat = match &self.parent {
            Parent::Listed(parent) => stat_at(parent.as_raw_fd(), &name),
            Parent::Named(path) => {
                let path = if path.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    path
                };
                let parent = super::open_caller_directory(path).ok()?;
                stat_at(parent.as_raw_fd(), &name)
            }
        };
        stat.ok().map(|stat| identity(&stat))
    }
}

struct Walk {
    writer: PackWriter<Sink>,
    buffer: Vec<u8>,
    /// The path of the entry being visited, within the pack.
    path: Vec<u8>,
    /// The pack being written, and the file it replaces, which are never
    /// packed.
    skip: Vec<Identity>,
    /// The current top-level name's parent, for messages.
    base: PathBuf,
    /// Whether the current top-level name was named on the command line.
    named: bool,
}

impl Walk {
    fn shown(&self) -> String {
        self.base
            .join(OsStr::from_bytes(&self.path))
            .display()
            .to_string()
    }

    /// Pack the name at the end of `self.path`, found in `parent`, and
    /// everything beneath it. `hint` is its type from the directory listing.
    fn visit(&mut self, parent: &File, hint: u8) -> Result<()> {
        let name = super::format::file_name(&self.path);
        let name = CString::new(name).expect("directory entries have no NUL");
        let kind = match hint {
            libc::DT_UNKNOWN => {
                let stat = stat_at(parent.as_raw_fd(), &name)
                    .with_context(|| format!("cannot inspect {}", self.shown()))?;
                directory_type(crate::sys::stat_mode(&stat))
            }
            hint => hint,
        };
        match kind {
            libc::DT_REG | libc::DT_DIR => {
                let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
                match crate::sys::open_at(parent.as_raw_fd(), &name, flags, 0) {
                    Ok(file) => self.opened(file),
                    // Replaced by a link since the listing.
                    Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
                        self.symlink(parent, &name)
                    }
                    Err(error) => {
                        Err(error).with_context(|| format!("cannot open {}", self.shown()))
                    }
                }
            }
            libc::DT_LNK => self.symlink(parent, &name),
            other => self.refuse(other),
        }
    }

    fn opened(&mut self, file: File) -> Result<()> {
        let stat =
            fstat(file.as_raw_fd()).with_context(|| format!("cannot inspect {}", self.shown()))?;
        let mode = crate::sys::stat_mode(&stat);
        match directory_type(mode) {
            libc::DT_REG => {
                if self.skip.contains(&identity(&stat)) {
                    return self.leave_out();
                }
                let entry = self.entry(Kind::File, &stat, Vec::new());
                let mut file = file;
                let added = self.writer.add(&entry, Some(&mut file), &mut self.buffer);
                added.map_err(|error| {
                    if error.is::<Changed>() {
                        anyhow::anyhow!("cannot pack {}: {error}", self.shown())
                    } else {
                        error.context(format!("cannot pack {}", self.shown()))
                    }
                })
            }
            libc::DT_DIR => {
                let entry = self.entry(Kind::Directory, &stat, Vec::new());
                self.writer.add(&entry, None, &mut self.buffer)?;
                let mut names =
                    read_names(&file).with_context(|| format!("cannot list {}", self.shown()))?;
                names.sort_unstable_by(|left, right| left.0.cmp(&right.0));
                for (name, hint) in names {
                    let length = self.path.len();
                    self.path.push(b'/');
                    self.path.extend_from_slice(&name);
                    self.visit(&file, hint)?;
                    self.path.truncate(length);
                }
                Ok(())
            }
            other => self.refuse(other),
        }
    }

    fn symlink(&mut self, parent: &File, name: &CStr) -> Result<()> {
        let stat = stat_at(parent.as_raw_fd(), name)
            .with_context(|| format!("cannot inspect {}", self.shown()))?;
        if directory_type(crate::sys::stat_mode(&stat)) != libc::DT_LNK {
            bail!(
                "cannot pack {}: it changed while it was being packed",
                self.shown()
            );
        }
        if self.skip.contains(&identity(&stat)) {
            return self.leave_out();
        }
        let target = read_link_at(parent, name)
            .with_context(|| format!("cannot read symbolic link {}", self.shown()))?;
        let entry = self.entry(Kind::Symlink, &stat, target);
        self.writer.add(&entry, None, &mut self.buffer)
    }

    /// Leave out the pack being written, or the file or link it replaces,
    /// met in a directory being packed. Naming it is an error.
    fn leave_out(&self) -> Result<()> {
        if self.named && !self.path.contains(&b'/') {
            bail!("cannot pack {}: it is the pack being written", self.shown());
        }
        Ok(())
    }

    fn refuse(&self, kind: u8) -> Result<()> {
        let what = super::special_kind(kind);
        bail!(
            "cannot pack {}: it is {what}; packs hold only files, directories and symbolic links",
            self.shown()
        )
    }

    fn entry(&self, kind: Kind, stat: &libc::stat, target: Vec<u8>) -> Entry {
        Entry {
            kind,
            mode: crate::sys::stat_mode(stat) & 0o7777,
            mtime_sec: stat.st_mtime,
            mtime_nsec: stat.st_mtime_nsec as u32,
            size: if kind == Kind::File {
                stat.st_size as u64
            } else {
                0
            },
            path: self.path.clone(),
            target,
        }
    }
}

fn read_link_at(parent: &File, name: &CStr) -> std::io::Result<Vec<u8>> {
    // One byte more than a pack holds, so that a longer target is refused
    // rather than cut short.
    let mut target = vec![0u8; super::format::MAX_TARGET + 1];
    // SAFETY: readlinkat writes at most `target.len()` bytes.
    let length = unsafe {
        libc::readlinkat(
            parent.as_raw_fd(),
            name.as_ptr(),
            target.as_mut_ptr().cast(),
            target.len(),
        )
    };
    if length < 0 {
        return Err(std::io::Error::last_os_error());
    }
    target.truncate(length as usize);
    Ok(target)
}

/// A directory's names, without `.` and `..`, with their types from the
/// listing (`DT_UNKNOWN` where the filesystem does not say).
fn read_names(directory: &File) -> std::io::Result<Vec<(Vec<u8>, u8)>> {
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            // SAFETY: the stream came from fdopendir and is closed once.
            unsafe { libc::closedir(self.0) };
        }
    }
    // A listing of its own, so that its read offset is not shared.
    let listing = crate::sys::open_at(
        directory.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )?
    .into_raw_fd();
    // SAFETY: fdopendir takes over the descriptor when it succeeds.
    let stream = unsafe { libc::fdopendir(listing) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed, so the descriptor is still ours.
        unsafe { libc::close(listing) };
        return Err(error);
    }
    let stream = Stream(stream);
    let mut names = Vec::new();
    loop {
        crate::sys::set_errno(0);
        // SAFETY: the stream is open; the entry stays valid until the next
        // readdir on it.
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            match crate::sys::get_errno() {
                0 => break,
                errno => return Err(std::io::Error::from_raw_os_error(errno)),
            }
        }
        let (name, kind) = unsafe {
            (
                CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes(),
                (*entry).d_type,
            )
        };
        if name != b"." && name != b".." {
            names.push((name.to_vec(), kind));
        }
    }
    Ok(names)
}

/// What the pack is written to.
enum Sink {
    File(File),
    Stdout(crate::output::CommandStdout),
}

impl Write for Sink {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::File(file) => file.write(buffer),
            Self::Stdout(stdout) => stdout.write(buffer),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::File(file) => file.flush(),
            Self::Stdout(stdout) => stdout.flush(),
        }
    }
}

/// Where the pack goes: standard output, or a temporary file beside the
/// named one that replaces it once the pack is complete.
enum Destination {
    /// Standard output, and the file it writes to when it is one.
    Stdout(Option<Identity>),
    File(Output),
}

impl Destination {
    /// Standard output, or the named file `target` when there is one.
    fn open(target: Option<Target>) -> Result<(Self, Sink)> {
        let Some(target) = target else {
            let stdout = std::io::stdout();
            if stdout.is_terminal() {
                bail!("refusing to write a pack to a terminal; use -o FILE or redirect standard output");
            }
            let identity = fstat(stdout.as_raw_fd())
                .ok()
                .filter(|stat| directory_type(crate::sys::stat_mode(stat)) == libc::DT_REG)
                .map(|stat| identity(&stat));
            let sink = Sink::Stdout(crate::output::command_stdout());
            return Ok((Self::Stdout(identity), sink));
        };
        let (output, file) = Output::stage(target)?;
        Ok((Self::File(output), Sink::File(file)))
    }

    fn identities(&self) -> Vec<Identity> {
        match self {
            Self::Stdout(identity) => identity.iter().copied().collect(),
            Self::File(output) => std::iter::once(output.staged)
                .chain(output.replaces)
                .collect(),
        }
    }

    fn commit(self, sink: Sink) -> Result<()> {
        match (self, sink) {
            (Self::File(output), Sink::File(file)) => output.commit(file),
            (Self::Stdout(_), mut sink) => Ok(sink.flush()?),
            (Self::File(_), Sink::Stdout(_)) => unreachable!("a file destination writes a file"),
        }
    }
}

/// The file `-o` names: its directory, held open from here until the pack
/// is renamed into place, and what is at its name now.
pub(super) struct Target {
    /// The name as given, for messages.
    path: PathBuf,
    parent: File,
    name: CString,
    /// The file or symbolic link the pack replaces, if there is one.
    replaces: Option<libc::stat>,
}

impl Target {
    pub(super) fn find(path: &Path) -> Result<Self> {
        // `Path::file_name` ignores a trailing `/` or `/.`, which name a
        // directory, not a file to replace.
        let spelled = path.as_os_str().as_bytes();
        let name = path
            .file_name()
            .filter(|_| !spelled.ends_with(b"/") && !spelled.ends_with(b"/."));
        let Some(name) = name else {
            bail!("{} does not name a file", path.display());
        };
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let parent = super::open_caller_directory(parent)?;
        let name = CString::new(name.as_bytes()).expect("paths from arguments have no NUL");
        let replaces = replaceable(&parent, &name, path)?;
        Ok(Self {
            path: path.to_path_buf(),
            parent,
            name,
            replaces,
        })
    }
}

/// A pack being written to a temporary file in the named file's
/// directory, which is held open from the file's creation until it is
/// renamed into place or removed.
pub(super) struct Output {
    /// The name as given, for messages.
    path: PathBuf,
    parent: File,
    name: CString,
    temporary: CString,
    /// The temporary file.
    staged: Identity,
    /// The file or symbolic link the pack replaces, if there is one.
    replaces: Option<Identity>,
    committed: bool,
}

impl Output {
    pub(super) fn stage(target: Target) -> Result<(Self, File)> {
        let Target {
            path,
            parent,
            name,
            replaces,
        } = target;
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // Private until it is complete; `commit` sets its permissions.
        let (file, temporary) = TempNames::new()?
            .create(parent.as_raw_fd(), name.as_bytes(), |temporary| {
                crate::sys::open_at(parent.as_raw_fd(), temporary, flags, 0o600)
            })
            .with_context(|| format!("cannot write {}", path.display()))?;
        let staged = identity(&fstat(file.as_raw_fd())?);
        let output = Self {
            path,
            parent,
            name,
            temporary,
            staged,
            replaces: replaces.as_ref().map(identity),
            committed: false,
        };
        Ok((output, file))
    }

    /// Whether the temporary name still holds this pack's file.
    fn still_staged(&self) -> bool {
        stat_at(self.parent.as_raw_fd(), &self.temporary)
            .is_ok_and(|stat| identity(&stat) == self.staged)
    }

    pub(super) fn commit(mut self, file: File) -> Result<()> {
        let shown = self.path.display();
        crate::fsops::check_destination_writes(&file, &self.path)?;
        // The permissions of the file the pack replaces as it is now, so
        // that a change made while the pack was written is kept, or the
        // usual ones for a new file.
        let mode = match replaceable(&self.parent, &self.name, &self.path)? {
            Some(stat) if directory_type(crate::sys::stat_mode(&stat)) == libc::DT_REG => {
                crate::sys::stat_mode(&stat) & 0o777
            }
            _ => 0o666 & !crate::fsops::process_umask(),
        };
        // SAFETY: fchmod on a descriptor this function holds.
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("cannot set the permissions of {shown}"));
        }
        drop(file);
        if !self.still_staged() {
            bail!("cannot write {shown}: its temporary file was replaced while it was written");
        }
        let parent = self.parent.as_raw_fd();
        // SAFETY: both names are single NUL-terminated components in `parent`.
        let renamed =
            unsafe { libc::renameat(parent, self.temporary.as_ptr(), parent, self.name.as_ptr()) };
        if renamed != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("cannot write {shown}"));
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.committed && self.still_staged() {
            // SAFETY: removes the temporary name this command created.
            unsafe { libc::unlinkat(self.parent.as_raw_fd(), self.temporary.as_ptr(), 0) };
        }
    }
}

/// What is at the pack's name, which the pack may replace only when it is
/// a file or a symbolic link.
fn replaceable(parent: &File, name: &CStr, path: &Path) -> Result<Option<libc::stat>> {
    let existing = super::existing_at(parent.as_raw_fd(), name)
        .with_context(|| format!("cannot inspect {}", path.display()))?;
    match existing {
        Existing::Missing => Ok(None),
        Existing::Replaceable(stat) => {
            if directory_type(crate::sys::stat_mode(&stat)) == libc::DT_LNK {
                check_link(parent, name, path)?;
            }
            Ok(Some(stat))
        }
        Existing::Directory(_) => bail!("{} is a directory", path.display()),
        Existing::Special(_, kind) => bail!(
            "refusing to replace {}: it is {kind}; a pack replaces only a file or a symbolic link",
            path.display()
        ),
    }
}

/// Refuse to replace a symbolic link that leads to a FIFO, socket or
/// device, or to this command's standard input, output or error. Such a
/// name, like `/dev/stdout` on Linux, stands for where the caller wants
/// the pack to go; replacing the link would leave a file in its place
/// (in /dev itself, for root) and write nothing there.
fn check_link(parent: &File, name: &CStr, path: &Path) -> Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstatat writes a complete stat on success.
    let followed =
        unsafe { libc::fstatat(parent.as_raw_fd(), name.as_ptr(), stat.as_mut_ptr(), 0) };
    if followed != 0 {
        let error = std::io::Error::last_os_error();
        // A link that leads nowhere is replaced like any other.
        if matches!(
            error.raw_os_error(),
            Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
        ) {
            return Ok(());
        }
        return Err(error)
            .with_context(|| format!("cannot inspect what {} links to", path.display()));
    }
    // SAFETY: fstatat succeeded.
    let stat = unsafe { stat.assume_init() };
    let what = match directory_type(crate::sys::stat_mode(&stat)) {
        libc::DT_REG => {
            let target = identity(&stat);
            let standard = (0..=2).any(|fd| fstat(fd).is_ok_and(|stat| identity(&stat) == target));
            if !standard {
                return Ok(());
            }
            "a file this command has open as standard input, output or error"
        }
        libc::DT_DIR => return Ok(()),
        kind => super::special_kind(kind),
    };
    bail!(
        "refusing to replace {}: it is a symbolic link to {what}; use -o - to write the pack to standard output",
        path.display()
    )
}
