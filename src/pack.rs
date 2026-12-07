//! `syq pack`: bundle a tree of files into one compact stream, and extract
//! it again. Many small files then travel, or sit in storage, as one object.
//!
//! The stream format lives in `format`; `create` walks local trees into a
//! pack, and `extract` recreates a pack's entries beneath a directory.

use anyhow::{bail, Context, Result};
use clap::{Arg, ArgAction, ArgGroup, Command};
use std::ffi::OsString;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;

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

    pub(crate) fn next(&mut self, name: &[u8]) -> Vec<u8> {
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
        // Keep the whole name within the common 255-byte limit.
        let keep = name.len().min(255 - 1 - marker.len() - 16);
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
