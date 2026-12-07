//! `syq pack`: bundle a tree of files into one compact stream, and extract
//! it again. Many small files then travel, or sit in storage, as one object.
//!
//! The stream format lives in `format`; `create` walks local trees into a
//! pack, and `extract` recreates a pack's entries beneath a directory.

use anyhow::{bail, Context, Result};
use clap::{Arg, ArgAction, ArgGroup, Command};
use std::ffi::{CStr, CString, OsString};
use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

mod create;
mod extract;
mod format;
#[cfg(test)]
mod tests;

pub(crate) use format::Compression;

pub(crate) fn command_for_help() -> Command {
    let pack = || {
        Arg::new("pack")
            .required(true)
            .value_name("PACK")
            .value_parser(clap::value_parser!(PathBuf))
            .help("Pack file to read, or - for standard input")
    };
    crate::help::configure(
        Command::new("syq pack")
            .about("Bundle files into one compact stream, and extract it again")
            .long_about("Bundle files, directories and symbolic links into one compact stream, and extract it again. A pack keeps many small files together as one file or pipe, and checks every entry when it is read.")
            .subcommand_required(true)
            .subcommand(
                Command::new("create")
                    .about("Write files and directories into a pack")
                    .group(
                        ArgGroup::new("selection")
                            .args(["sources", "srcs_in"])
                            .required(true)
                            .multiple(true),
                    )
                    .arg(
                        Arg::new("sources")
                            .value_name("SOURCE")
                            .num_args(1..)
                            .value_parser(clap::value_parser!(PathBuf))
                            .help("File, directory or symbolic link to pack under its own name"),
                    )
                    .arg(
                        Arg::new("srcs_in")
                            .long("srcs-in")
                            .value_name("DIR")
                            .action(ArgAction::Append)
                            .value_parser(clap::value_parser!(PathBuf))
                            .help("Pack a directory's contents rather than the directory (repeatable)"),
                    )
                    .arg(
                        Arg::new("output")
                            .short('o')
                            .long("output")
                            .required(true)
                            .value_name("PACK")
                            .value_parser(clap::value_parser!(PathBuf))
                            .help("Write the pack to this file, or - for standard output"),
                    )
                    .arg(
                        Arg::new("compress")
                            .long("compress")
                            .value_name("MODE")
                            .default_value("zstd")
                            .value_parser(["zstd", "lz4", "none"])
                            .help("Compress the pack with zstd, with lz4, or not at all"),
                    ),
            )
            .subcommand(
                Command::new("extract")
                    .about("Recreate a pack's files and directories inside a directory")
                    .arg(pack())
                    .arg(
                        Arg::new("into")
                            .long("into")
                            .required(true)
                            .value_name("DIR")
                            .value_parser(clap::value_parser!(PathBuf))
                            .help("Extract into DIR, creating it if needed"),
                    ),
            )
            .subcommand(
                Command::new("list")
                    .about("Print a pack's paths, checking every entry")
                    .arg(pack())
                    .arg(
                        Arg::new("null")
                            .short('0')
                            .long("null")
                            .action(ArgAction::SetTrue)
                            .help("End each path with NUL instead of a newline, keeping names exactly"),
                    ),
            ),
    )
}

pub(crate) fn run(args: &[OsString]) -> Result<i32> {
    let matches = match command_for_help().try_get_matches_from(
        std::iter::once(OsString::from("syq pack")).chain(args.iter().cloned()),
    ) {
        Ok(matches) => matches,
        Err(error) => {
            let code = error.exit_code();
            error.print()?;
            return Ok(code);
        }
    };
    crate::fsops::reserve_startup_descriptors();
    match matches.subcommand() {
        Some(("create", args)) => {
            let paths = |name| {
                args.get_many::<PathBuf>(name)
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect::<Vec<_>>()
            };
            let compression = args
                .get_one::<String>("compress")
                .and_then(|name| Compression::parse(name))
                .expect("clap limits --compress to known modes");
            let output = args.get_one::<PathBuf>("output").unwrap();
            create::run(&paths("sources"), &paths("srcs_in"), output, compression)?;
        }
        Some(("extract", args)) => {
            let input = open_input(args.get_one::<PathBuf>("pack").unwrap())?;
            extract::extract(input, args.get_one::<PathBuf>("into").unwrap())?;
        }
        Some(("list", args)) => {
            let input = open_input(args.get_one::<PathBuf>("pack").unwrap())?;
            let mut output = std::io::BufWriter::new(crate::output::command_stdout());
            extract::list(input, args.get_flag("null"), &mut output)?;
            std::io::Write::flush(&mut output)?;
        }
        _ => unreachable!("clap requires a subcommand"),
    }
    Ok(0)
}

fn open_input(path: &std::path::Path) -> Result<Box<dyn Read>> {
    if path.as_os_str() == "-" {
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            bail!(
                "refusing to read a pack from a terminal; name a file or redirect standard input"
            );
        }
        return Ok(Box::new(stdin.lock()));
    }
    let file = std::fs::File::open(path)
        .with_context(|| format!("cannot open pack {}", path.display()))?;
    Ok(Box::new(file))
}

/// A file's device and inode.
pub(crate) type Identity = (u64, u64);

pub(crate) fn identity(stat: &libc::stat) -> Identity {
    (crate::sys::stat_dev(stat), stat.st_ino)
}

pub(crate) fn fstat(fd: RawFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes a complete stat on success.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

/// `name` in the directory `parent`, not following a symbolic link.
pub(crate) fn stat_at(parent: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstatat writes a complete stat on success.
    let result = unsafe {
        libc::fstatat(
            parent,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { stat.assume_init() })
}

/// The `DT_*` type of a file mode.
pub(crate) fn directory_type(mode: u32) -> u8 {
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

/// A file that is neither a regular file, a directory nor a symbolic
/// link, described for messages.
pub(crate) fn special_kind(kind: u8) -> &'static str {
    match kind {
        libc::DT_FIFO => "a FIFO",
        libc::DT_SOCK => "a socket",
        libc::DT_CHR => "a character device",
        libc::DT_BLK => "a block device",
        _ => "not a file, directory or symbolic link",
    }
}

/// What a file being published would replace at its name.
pub(crate) enum Existing {
    Missing,
    /// A regular file or a symbolic link, which publication replaces.
    Replaceable(libc::stat),
    Directory(libc::stat),
    /// A FIFO, socket or device, which is never replaced.
    Special(libc::stat, &'static str),
}

pub(crate) fn existing_at(parent: RawFd, name: &CStr) -> io::Result<Existing> {
    let stat = match stat_at(parent, name) {
        Ok(stat) => stat,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Existing::Missing),
        Err(error) => return Err(error),
    };
    Ok(match directory_type(crate::sys::stat_mode(&stat)) {
        libc::DT_REG | libc::DT_LNK => Existing::Replaceable(stat),
        libc::DT_DIR => Existing::Directory(stat),
        other => Existing::Special(stat, special_kind(other)),
    })
}

/// Open a directory named by a path the caller gave. Symbolic links in the
/// path are followed as the kernel follows them, except a link that another
/// user owns in a sticky directory anyone can write to, such as /tmp, which
/// is refused: that link could lead anywhere its owner chose.
pub(crate) fn open_caller_directory(path: &Path) -> Result<File> {
    find_caller_directory(path).map_err(|error| caller_directory_error(error, path))
}

/// `open_caller_directory`, with the resolver's own errors. Each component
/// is opened relative to the directory before it, so the directory opened
/// is the one whose links were checked, whatever changes in the path
/// meanwhile.
pub(crate) fn find_caller_directory(path: &Path) -> Result<File> {
    use crate::rooted::{OperatorFinalComponent, OperatorResolver, PinnedPath};
    let selected = OperatorResolver::resolve_process(
        path.as_os_str().as_bytes(),
        crate::proto::OperatorSymlinkPolicy::FollowAll,
        OperatorFinalComponent::Directory,
        false,
        &mut Vec::new(),
    )?;
    let PinnedPath::Directory(directory) = selected else {
        return Err(io::Error::from_raw_os_error(libc::ENOTDIR).into());
    };
    // The resolver's descriptor may only locate the directory; open the
    // same directory through it for listing and creating names.
    let (directory, _) = directory.into_parts();
    Ok(crate::sys::open_at(
        directory.as_raw_fd(),
        c".",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        0,
    )?)
}

/// The system error behind a resolver error, if there is one.
pub(crate) fn io_error(error: &anyhow::Error) -> Option<&io::Error> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
}

/// A `find_caller_directory` error, for messages.
pub(crate) fn caller_directory_error(error: anyhow::Error, path: &Path) -> anyhow::Error {
    let opening = || format!("cannot open directory {}", path.display());
    match io_error(&error).and_then(io::Error::raw_os_error) {
        Some(libc::ENOTDIR) => anyhow::anyhow!("{} is not a directory", path.display()),
        Some(code) => anyhow::Error::new(io::Error::from_raw_os_error(code)).context(opening()),
        None => error.context(opening()),
    }
}

/// Temporary names beside a final name, in the `.NAME.syq-tmp.RANDOM` form
/// that `syq clean-partials` removes. One random seed per process keeps
/// per-file names unpredictable without a system call for each.
pub(crate) struct TempNames {
    seed: [u8; 10],
    counter: u64,
}

impl TempNames {
    pub(crate) fn new() -> Result<Self> {
        let mut seed = [0; 10];
        getrandom::fill(&mut seed)
            .map_err(|error| anyhow::anyhow!("cannot choose temporary names: {error}"))?;
        Ok(Self { seed, counter: 0 })
    }

    /// Make a temporary name beside `name` in the directory `parent` with
    /// `create`, which fails with `AlreadyExists` when the name is taken.
    /// The name fits the common 255-byte limit, or the directory's smaller
    /// one once a longer name has been refused.
    pub(crate) fn create<T>(
        &mut self,
        parent: RawFd,
        name: &[u8],
        mut create: impl FnMut(&CStr) -> io::Result<T>,
    ) -> io::Result<(T, CString)> {
        let mut limit = crate::sys::COMMON_NAME_MAX;
        loop {
            let temporary = CString::new(self.next(name, limit)).expect("names have no NUL");
            match create(&temporary) {
                Ok(made) => return Ok((made, temporary)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) if error.raw_os_error() == Some(libc::ENAMETOOLONG) => {
                    let actual = name_max(parent);
                    if actual >= limit {
                        return Err(error);
                    }
                    limit = actual;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The next temporary name for `name`, at most `limit` bytes long where
    /// the limit leaves room for the marker and the random suffix. A
    /// shortened UTF-8 name keeps whole characters.
    pub(crate) fn next(&mut self, name: &[u8], limit: usize) -> Vec<u8> {
        const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        let mut random = self.seed;
        for (byte, count) in random.iter_mut().zip(self.counter.to_le_bytes()) {
            *byte ^= count;
        }
        self.counter += 1;
        let bits = random
            .iter()
            .fold(0u128, |bits, byte| (bits << 8) | u128::from(*byte));
        let marker = crate::fsops::PARTIAL_MARKER.as_bytes();
        let keep = crate::fsops::safe_prefix_len(name, limit.saturating_sub(1 + marker.len() + 16));
        let mut temporary = Vec::with_capacity(1 + keep + marker.len() + 16);
        temporary.push(b'.');
        temporary.extend_from_slice(&name[..keep]);
        temporary.extend_from_slice(marker);
        temporary.extend(
            (0..16)
                .rev()
                .map(|index| ALPHABET[((bits >> (index * 5)) & 31) as usize]),
        );
        temporary
    }
}

/// The longest name the directory `parent` takes.
fn name_max(parent: RawFd) -> usize {
    // SAFETY: fpathconf only inspects the descriptor.
    let limit = unsafe { libc::fpathconf(parent, libc::_PC_NAME_MAX) };
    usize::try_from(limit)
        .ok()
        .filter(|limit| *limit > 0)
        .unwrap_or(crate::sys::COMMON_NAME_MAX)
}
