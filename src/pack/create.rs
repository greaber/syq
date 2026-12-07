//! Walk local trees into a pack.
//!
//! The walk opens every name relative to its parent directory's descriptor
//! and never follows a symbolic link below a named source: a link is packed
//! as a link. It learns each name's type before opening it, so FIFOs, sockets
//! and devices are refused without being opened.

use super::format::{Changed, Compression, Entry, Kind, PackWriter, IO_BUFFER};
use super::TempNames;
use anyhow::{bail, Context, Result};
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{IsTerminal, Write};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// One top-level name: a named source, or one name in a `--srcs-in`
/// directory.
struct Top {
    parent: Rc<File>,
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
        let parent = if base.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &base
        };
        tops.push(Top {
            parent: Rc::new(open_directory(parent)?),
            name: name.as_bytes().to_vec(),
            base,
            hint: libc::DT_UNKNOWN,
        });
    }
    for directory in contents_of {
        let parent = Rc::new(open_directory(directory)?);
        let names =
            read_names(&parent).with_context(|| format!("cannot list {}", directory.display()))?;
        for (name, hint) in names {
            tops.push(Top {
                parent: Rc::clone(&parent),
                name,
                base: directory.clone(),
                hint,
            });
        }
    }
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

    let mut destination = Destination::open(output)?;
    let writer = PackWriter::new(destination.writer()?, compression)?;
    let mut walk = Walk {
        writer,
        buffer: vec![0; IO_BUFFER],
        path: Vec::new(),
        skip: destination.identity,
        base: PathBuf::new(),
    };
    for top in &tops {
        walk.path.clear();
        walk.path.extend_from_slice(&top.name);
        walk.base.clone_from(&top.base);
        walk.visit(&top.parent, top.hint)?;
    }
    let (mut sink, _) = walk.writer.finish()?;
    sink.flush()?;
    drop(sink);
    destination.commit()
}

fn open_directory(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(path)
        .with_context(|| format!("cannot open directory {}", path.display()))
}

struct Walk {
    writer: PackWriter<Box<dyn Write>>,
    buffer: Vec<u8>,
    /// The path of the entry being visited, within the pack.
    path: Vec<u8>,
    /// The device and inode of the pack being written, which is never
    /// packed into itself.
    skip: Option<(u64, u64)>,
    /// The current top-level name's parent, for messages.
    base: PathBuf,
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
                let stat = stat_at(parent, &name)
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
        let stat = fstat(&file).with_context(|| format!("cannot inspect {}", self.shown()))?;
        let mode = crate::sys::stat_mode(&stat);
        match directory_type(mode) {
            libc::DT_REG => {
                if self.skip == Some((crate::sys::stat_dev(&stat), stat.st_ino)) {
                    return Ok(());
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
        let stat =
            stat_at(parent, name).with_context(|| format!("cannot inspect {}", self.shown()))?;
        if directory_type(crate::sys::stat_mode(&stat)) != libc::DT_LNK {
            bail!(
                "cannot pack {}: it changed while it was being packed",
                self.shown()
            );
        }
        let target = read_link_at(parent, name)
            .with_context(|| format!("cannot read symbolic link {}", self.shown()))?;
        let entry = self.entry(Kind::Symlink, &stat, target);
        self.writer.add(&entry, None, &mut self.buffer)
    }

    fn refuse(&self, kind: u8) -> Result<()> {
        let what = match kind {
            libc::DT_FIFO => "a FIFO",
            libc::DT_SOCK => "a socket",
            libc::DT_CHR => "a character device",
            libc::DT_BLK => "a block device",
            _ => "not a file, directory or symbolic link",
        };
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

fn directory_type(mode: u32) -> u8 {
    match mode & crate::sys::MODE_TYPE_MASK {
        crate::sys::MODE_REGULAR => libc::DT_REG,
        crate::sys::MODE_DIRECTORY => libc::DT_DIR,
        crate::sys::MODE_SYMLINK => libc::DT_LNK,
        crate::sys::MODE_FIFO => libc::DT_FIFO,
        crate::sys::MODE_SOCKET => libc::DT_SOCK,
        crate::sys::MODE_CHAR => libc::DT_CHR,
        crate::sys::MODE_BLOCK => libc::DT_BLK,
        _ => libc::DT_UNKNOWN,
    }
}

fn fstat(file: &impl AsRawFd) -> std::io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes a complete stat on success.
    if unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

fn stat_at(parent: &File, name: &CStr) -> std::io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstatat writes a complete stat on success.
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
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

/// Where the pack goes: standard output, or a temporary file beside the
/// named one that replaces it once the pack is complete.
struct Destination {
    file: Option<(File, PathBuf, PathBuf)>,
    identity: Option<(u64, u64)>,
    committed: bool,
}

impl Destination {
    fn open(output: &Path) -> Result<Self> {
        if output.as_os_str() == "-" {
            let stdout = std::io::stdout();
            if stdout.is_terminal() {
                bail!("refusing to write a pack to a terminal; use -o FILE or redirect standard output");
            }
            let stat = fstat(&stdout).ok();
            let identity = stat
                .filter(|stat| directory_type(crate::sys::stat_mode(stat)) == libc::DT_REG)
                .map(|stat| (crate::sys::stat_dev(&stat), stat.st_ino));
            return Ok(Self {
                file: None,
                identity,
                committed: false,
            });
        }
        let Some(name) = output.file_name() else {
            bail!("{} does not name a file", output.display());
        };
        let parent = match output.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let mut names = TempNames::new()?;
        let (file, temporary) = loop {
            let temporary = parent.join(OsStr::from_bytes(&names.next(name.as_bytes())));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
            {
                Ok(file) => break (file, temporary),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("cannot write {}", output.display()))
                }
            }
        };
        let stat = fstat(&file)?;
        Ok(Self {
            identity: Some((crate::sys::stat_dev(&stat), stat.st_ino)),
            file: Some((file, temporary, output.to_path_buf())),
            committed: false,
        })
    }

    fn writer(&mut self) -> Result<Box<dyn Write>> {
        Ok(match &self.file {
            Some((file, _, _)) => Box::new(file.try_clone()?),
            None => Box::new(crate::output::command_stdout()),
        })
    }

    fn commit(mut self) -> Result<()> {
        if let Some((_, temporary, output)) = &self.file {
            std::fs::rename(temporary, output)
                .with_context(|| format!("cannot write {}", output.display()))?;
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for Destination {
    fn drop(&mut self) {
        if let (false, Some((_, temporary, _))) = (self.committed, &self.file) {
            let _ = std::fs::remove_file(temporary);
        }
    }
}
