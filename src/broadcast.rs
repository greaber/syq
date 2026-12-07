//! A copy to several SSH servers: `syq cp SOURCE --to a,b,c --into DIR`.
//!
//! The copies run in rounds that form a binomial tree. The source is node 0
//! and the targets are nodes 1 to N, in the order given. In round `r`
//! (counting from 0), each node `i` below `2^r` that holds a complete copy
//! sends it to node `i + 2^r`, so every target has one after
//! `ceil(log2(N + 1))` rounds. Each copy is an ordinary `syq cp` with one
//! destination, started as a process of its own: from the source, the
//! user's command with that target; from a target, a copy between two
//! servers of what the first copy wrote there, with the user's options. A
//! target sends its copy on only after its own copy has finished without
//! error, and the next round starts when every copy of the round before has
//! ended.
//!
//! A target whose copy fails sends nothing on. The targets it would have
//! served wait for the next round, which pairs every node holding a
//! complete copy (in node order) with the targets still waiting; without
//! failures this pairing is exactly the binomial tree. When two rounds in a
//! row end without a complete copy, the source or the network is probably
//! at fault, and the remaining targets are not attempted.
//!
//! Forwarding is only correct when what a target forwards is what the
//! source sent it, so `parse` refuses copies that could leave a directory
//! with other entries (unless the destination is new or pruned), that copy
//! only some source entries, or whose options a forwarded copy cannot apply
//! as the first copy did.

use crate::cli::{Args, Existence, IfExists, Location, PeerAuth, Placement, SourceSelection};
use anyhow::{bail, Context, Result};
use std::ffi::OsString;
use std::io::{BufRead, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

/// Where `--to` appears among the arguments after `cp`: the word that is
/// `--to` or `--to=VALUE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ToArgument {
    index: usize,
    attached: bool,
}

/// The words before any `--`, which are options and their values.
fn options_end(argv: &[OsString]) -> usize {
    argv.iter()
        .position(|word| word.as_bytes() == b"--")
        .unwrap_or(argv.len())
}

/// The `--to` argument and its value, when the value lists several
/// targets. Words after `--` are operands. A command with `--to` more than
/// once is left to the parser, which refuses it, as is the coordinator that
/// another syq starts for a copy between servers.
pub(crate) fn several_targets(argv: &[OsString]) -> Option<(ToArgument, String)> {
    let end = options_end(argv);
    if argv[..end]
        .iter()
        .any(|word| word.as_bytes() == b"--delegated-operands-b64")
    {
        return None;
    }
    let mut found = None;
    for (index, word) in argv[..end].iter().enumerate() {
        let word = word.as_bytes();
        let (attached, value) = if word == b"--to" {
            (false, argv[..end].get(index + 1)?.as_bytes())
        } else if let Some(value) = word.strip_prefix(b"--to=") {
            (true, value)
        } else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        found = Some((ToArgument { index, attached }, value));
    }
    let (to, value) = found?;
    let value = std::str::from_utf8(value).ok()?;
    value.contains(',').then(|| (to, value.to_owned()))
}

/// The targets a `--to` list names, refusing empty and repeated entries.
pub(crate) fn split_targets(value: &str) -> Result<Vec<String>> {
    let mut targets: Vec<String> = Vec::new();
    for target in value.split(',') {
        if target.is_empty() {
            bail!("--to {value:?} has an empty target; separate SSH servers with single commas");
        }
        if targets.iter().any(|seen| seen == target) {
            bail!("--to names {target} more than once");
        }
        targets.push(target.to_owned());
    }
    Ok(targets)
}

/// A checked copy to several targets.
#[derive(Clone, Debug)]
pub(crate) struct Request {
    /// The command line after `cp`, with each `--ignore-from` replaced by
    /// the patterns read from it.
    argv: Vec<OsString>,
    to: ToArgument,
    targets: Vec<String>,
    /// How hop descriptions name the source.
    source: String,
    relay: Relay,
    dry_run: bool,
    quiet: bool,
}

/// What a copy from one target to another adds to the user's options.
#[derive(Clone, Debug, Default)]
struct Relay {
    /// The user's options, spelled out (`cli::broadcast_relay_options`),
    /// with what `parse` changes for a forwarded copy.
    options: Vec<OsString>,
    /// The source options naming what the first copy wrote on a target.
    selection: Vec<OsString>,
    /// The user's placement option and its path.
    placement: OsString,
}

/// `--option=VALUE` for a path value of any bytes.
fn attached(option: &str, value: &[u8]) -> OsString {
    let mut word = format!("{option}=").into_bytes();
    word.extend_from_slice(value);
    OsString::from_vec(word)
}

/// `argv`, the arguments after `cp`, with `--to` naming only `target`.
fn with_target(argv: &[OsString], to: ToArgument, target: &str) -> Vec<OsString> {
    let mut argv = argv.to_vec();
    if to.attached {
        argv[to.index] = OsString::from(format!("--to={target}"));
    } else {
        argv[to.index + 1] = OsString::from(target);
    }
    argv
}

impl Request {
    /// The arguments after `cp` of the copy from the source to `target`:
    /// the user's own, with that one destination.
    fn source_copy(&self, target: &str) -> Vec<OsString> {
        with_target(&self.argv, self.to, target)
    }

    /// The arguments after `cp` of the copy from target `from` to target
    /// `to`: the user's options, then what the first copy wrote on `from`
    /// as the source, and the same placement on `to`.
    fn relay_copy(&self, from: &str, to: &str) -> Vec<OsString> {
        let mut argv = self.relay.options.clone();
        argv.push(OsString::from(format!("--from={from}")));
        argv.extend(self.relay.selection.iter().cloned());
        argv.push(OsString::from(format!("--to={to}")));
        argv.push(self.relay.placement.clone());
        argv
    }

    /// The arguments after `cp` of `hop`'s copy, which shows no progress
    /// display: several run at once with their output prefixed.
    pub(crate) fn hop_arguments(&self, hop: Hop) -> Vec<OsString> {
        let target = &self.targets[hop.to - 1];
        let mut argv = if hop.from == SOURCE {
            self.source_copy(target)
        } else {
            self.relay_copy(&self.targets[hop.from - 1], target)
        };
        // Once, before any `--`, in place of the user's own choice: the
        // option may be given only once.
        let mut end = options_end(&argv);
        let mut index = 0;
        while index < end {
            if matches!(argv[index].as_bytes(), b"--progress" | b"--no-progress") {
                argv.remove(index);
                end -= 1;
            } else {
                index += 1;
            }
        }
        argv.insert(end, OsString::from("--no-progress"));
        argv
    }

    /// How hop descriptions name `node`.
    fn label(&self, node: usize) -> &str {
        if node == SOURCE {
            &self.source
        } else {
            &self.targets[node - 1]
        }
    }
}

/// Parse a `syq cp` command line whose `--to` lists several targets, and
/// check every copy it can start before starting any. The returned
/// arguments are those of the copy to the first target, with the request
/// that replaces it.
pub(crate) fn parse(argv: &[OsString], to: ToArgument, value: &str) -> Result<Args> {
    let targets = split_targets(value)?;
    let mut endpoints = Vec::with_capacity(targets.len());
    for target in &targets {
        if target.starts_with('@') {
            bail!("receiving machine {target} cannot be one of several targets; copy to it on its own");
        }
        if target.starts_with("s3://") {
            bail!("{target} cannot be one of several targets; --to lists SSH servers only");
        }
        let endpoint =
            crate::cli::parse_native_endpoint(Some(target))?.context("target has no endpoint")?;
        // Only the same spelling of a login is found: SSH aliases, or a
        // user or port left to the SSH configuration, can still name one
        // server twice.
        if let Some(seen) = endpoints.iter().position(|seen| *seen == endpoint) {
            bail!(
                "--to names one server twice, as {} and {target}",
                targets[seen]
            );
        }
        endpoints.push(endpoint);
    }
    let mut args = crate::cli::parse_native_copy_with(
        &with_target(argv, to, &targets[0]),
        crate::cli::SourceProbe::Filesystem,
    )?;
    let destination = args
        .locations
        .last()
        .context("copy has no destination")?
        .clone();
    if destination.host.as_deref() != Some(endpoints[0].host.as_str())
        || destination.user != endpoints[0].user
        || destination.port != endpoints[0].port
    {
        bail!("internal error: could not find --to on the command line");
    }
    refuse_unsupported(&args)?;
    // Every copy uses the patterns read here, once: reading the file again
    // in each copy could give later copies other patterns, or none from a
    // pipe.
    let ignore_files = args.read_ignore_files()?;
    let argv = replace_ignore_files(argv, &ignore_files)?;
    let to = several_targets(&argv)
        .context("internal error: could not find --to on the command line")?
        .0;
    let mut check = crate::cli::parse_native_copy_with(
        &with_target(&argv, to, &targets[0]),
        crate::cli::SourceProbe::Filesystem,
    )?;
    if !check.read_ignore_files()?.is_empty()
        || !check
            .ignore_lines
            .iter()
            .filter(has_effect)
            .eq(args.ignore_lines.iter().filter(has_effect))
    {
        bail!("internal error: could not pass on the --ignore-from patterns");
    }
    let ignore = crate::scan::build_ignore(&args.ignore_lines)?;
    let selection = relay_selection(&args, ignore.as_ref())?;
    if !selection.exact && args.target_existence != Existence::New && !args.delete {
        let fix = match args.placement {
            Placement::As => "add --prune, or use --as-new so it starts out empty",
            // Pruning a home or current directory would remove everything
            // else in it.
            _ if destination.path == b"." => "name a new destination with --into-new DIR",
            _ => "add --prune, or use --into-new so it starts out empty",
        };
        bail!(
            "with several targets, each target that finishes sends its copy on, so the destination must hold exactly what the source does: {fix}"
        );
    }
    let mut options = crate::cli::broadcast_relay_options(&argv)?;
    if !selection.keeps_ignore_rules {
        options.retain(|word| !word.as_bytes().starts_with(b"--ignore="));
    }
    if !selection.exact && args.target_existence != Existence::New {
        // A pruned destination keeps syq's partial files and recovery
        // entries, which the source did not send. These rules come before
        // the user's, which decide any name that both match.
        let first = options
            .iter()
            .position(|word| word.as_bytes().starts_with(b"--ignore="))
            .unwrap_or(options.len());
        options.splice(
            first..first,
            left_by_syq().map(|pattern| attached("--ignore", pattern.as_bytes())),
        );
    }
    if args.follows_native_destination_paths() {
        // What the first copy wrote is the source of the next, at the same
        // path: follow symlinks in that path there too, but not
        // `--ignore-from` paths here, as `--follow` would.
        options.extend(["--follow-src", "--follow-dst"].map(OsString::from));
    }
    let request = Request {
        relay: Relay {
            options,
            selection: selection.words,
            placement: attached(
                crate::remote_to_remote::native_placement_arg(&args)?,
                &destination.path,
            ),
        },
        source: source_label(args.locations.first()),
        dry_run: args.dry_run,
        quiet: args.quiet,
        argv,
        to,
        targets,
    };
    // Every copy the plan can start parses and can be started, whichever
    // node it comes from. Two targets are both served by the source.
    let relays = request.targets.len() > 2;
    for (index, target) in request.targets.iter().enumerate() {
        let other = usize::from(index == 0) + 1;
        for from in [SOURCE, other] {
            let hop = Hop {
                round: 0,
                from,
                to: index + 1,
            };
            let arguments = request.hop_arguments(hop);
            crate::cli::parse_native_copy_with(&arguments, crate::cli::SourceProbe::Filesystem)
                .and_then(|_| ensure_copy_fits(&arguments, relays && from != SOURCE))
                .with_context(|| format!("checking the copy to {target}"))?;
        }
    }
    args.broadcast = Some(Box::new(request));
    Ok(args)
}

/// Ignore rules for exactly the entries that pruning keeps because syq
/// left them: files named as partial files (`fsops::is_resumable_partial_name`)
/// and recovery entries of any kind (`fsops::is_recovery_name`).
fn left_by_syq() -> impl Iterator<Item = String> {
    let base32 = "[a-z2-7]".repeat(16);
    let hex = "[0-9a-f]".repeat(64);
    let partials = [
        format!(".*.syq-tmp.{base32}"),
        format!(".syq-tmp.{base32}"),
        format!(".syq-s3-{hex}.partial"),
    ];
    let directories: Vec<String> = partials.iter().map(|name| format!("!{name}/")).collect();
    partials.into_iter().chain(directories).chain(
        [
            // `.syq-swap-PROCESS-COUNTER`, in decimal: names with another
            // character after the prefix, or another `-`, are not.
            ".syq-swap-[0-9]*-[0-9]*",
            "!.syq-swap-*[!0-9-]*",
            "!.syq-swap-*-*-*",
        ]
        .map(str::to_owned),
    )
}

/// Whether an ignore line is a rule: comments and lines of nothing but
/// spaces match nothing (`ignore::gitignore::GitignoreBuilder::add_line`).
fn has_effect(line: &impl AsRef<str>) -> bool {
    let line = line.as_ref();
    !line.starts_with('#') && !line.bytes().all(|byte| byte == b' ')
}

/// `argv` with each `--ignore-from FILE` replaced by an `--ignore=PATTERN`
/// for each of `files`' rules, the file's in command-line order. Its
/// comments and blank lines, which every copy would carry on its command
/// line, are left out.
fn replace_ignore_files(argv: &[OsString], files: &[Vec<String>]) -> Result<Vec<OsString>> {
    let end = options_end(argv);
    let mut files = files.iter();
    let mut replaced = Vec::with_capacity(argv.len());
    let mut index = 0;
    while index < argv.len() {
        let word = argv[index].as_bytes();
        let words = if index >= end {
            0
        } else if word == b"--ignore-from" {
            2
        } else if word.starts_with(b"--ignore-from=") {
            1
        } else {
            0
        };
        if words == 0 {
            replaced.push(argv[index].clone());
            index += 1;
            continue;
        }
        let patterns = files
            .next()
            .context("internal error: could not find --ignore-from on the command line")?;
        replaced.extend(
            patterns
                .iter()
                .filter(has_effect)
                .map(|pattern| attached("--ignore", pattern.as_bytes())),
        );
        index += words;
    }
    if files.next().is_some() {
        bail!("internal error: could not find --ignore-from on the command line");
    }
    Ok(replaced)
}

/// The longest argument Linux passes to a program, with its terminating
/// NUL.
const MAX_ARGUMENT: usize = 128 * 1024;

/// Refuse a copy whose arguments, which carry every ignore rule, cannot
/// start it, before any copy starts rather than after some targets have
/// changed. A copy between targets also puts the rules on the command line
/// of the syq it starts on a server (`remote_to_remote`), which has a
/// limit of its own.
fn ensure_copy_fits(argv: &[OsString], between_targets: bool) -> Result<()> {
    const RULES: &str =
        "with several targets, every copy carries each ignore rule on its command line";
    if let Some(word) = argv.iter().find(|word| word.len() >= MAX_ARGUMENT) {
        bail!(
            "{RULES}, and one of {} KiB is more than the 128 KiB a program accepts",
            word.len().div_ceil(1024)
        );
    }
    // Each argument and environment string takes a pointer as well, and
    // the program's own path is at most PATH_MAX.
    let size = |length: usize| length + 1 + std::mem::size_of::<*const libc::c_char>();
    let environment: usize = std::env::vars_os()
        .map(|(name, value)| size(name.len() + 1 + value.len()))
        .sum();
    let command: usize = [libc::PATH_MAX as usize, "cp".len()]
        .into_iter()
        .chain(argv.iter().map(|word| word.len()))
        .map(size)
        .sum();
    // As xargs does, leave 2 KiB for what the system adds.
    let limit = usize::try_from(unsafe { libc::sysconf(libc::_SC_ARG_MAX) })
        .unwrap_or(0)
        .max(MAX_ARGUMENT)
        .saturating_sub(2048);
    if environment + command > limit {
        bail!(
            "{RULES}, which makes it {} KiB with the environment, more than the {} KiB this system allows; use fewer ignore rules",
            (environment + command).div_ceil(1024),
            limit / 1024
        );
    }
    if between_targets {
        let rules: usize = argv
            .iter()
            .filter(|word| word.as_bytes().starts_with(b"--ignore="))
            .map(|word| shell_words::quote(&word.to_string_lossy()).len() + 1)
            .sum();
        if rules > crate::remote_to_remote::MAX_COORDINATOR_COMMAND {
            bail!(
                "{RULES}, and a copy between two targets passes them on to the syq it starts on a server, whose command line they would make more than the 128 KiB a server accepts ({} KiB); use fewer ignore rules",
                rules.div_ceil(1024)
            );
        }
    }
    Ok(())
}

/// Refuse what a copy to several targets cannot do.
fn refuse_unsupported(args: &Args) -> Result<()> {
    let sources = args.locations.split_last().map_or(&[][..], |(_, s)| s);
    let refused = if args.descriptor_copy.is_some() {
        Some("a stream source or destination")
    } else if args.native_mapping.is_some() {
        Some("--mapping")
    } else if args.native_results.is_some() || args.native_results_fd.is_some() {
        Some("--results and --results-fd")
    } else if args.detach {
        Some("--detach")
    } else if args.where_expression.is_some() || args.copy_if.is_some() || args.existing {
        // A forwarded copy would select from what the first copy wrote,
        // not from the source.
        Some("--where, --copy-if and --only-existing")
    } else if matches!(
        args.if_exists,
        Some(IfExists::Keep | IfExists::UpdateIfOlder)
    ) {
        // A target could keep its own version and send that on.
        Some("--if-exists=keep and --if-exists=update-if-older")
    } else if matches!(args.peer_auth, PeerAuth::Broker | PeerAuth::FullAgent) {
        // Every target that passes its copy on would get this access to
        // the user's agent, not only the server they named with --from.
        Some("--peer-auth broker and --peer-auth full-agent")
    } else if args.follows_native_destination_paths()
        && !args.follows_native_source_paths()
        && sources
            .iter()
            .any(|source| source.selection == SourceSelection::File)
    {
        // A symlink named with --src-non-dir is copied as a link; the
        // forwarded copy, which follows symlinks in the path the first copy
        // wrote, would follow it and send what it points to instead.
        Some("--follow-dst with --src-non-dir")
    } else {
        None
    };
    if let Some(refused) = refused {
        bail!("{refused} cannot be used with several targets in --to");
    }
    Ok(())
}

/// What a copy from one target to another names as its source.
struct Selection {
    /// The source options naming what the first copy wrote there.
    words: Vec<OsString>,
    /// Whether that is exactly what the source holds whatever the
    /// destination held before: it is when every source is a
    /// non-directory, which leaves no room for other entries.
    exact: bool,
    /// Whether the forwarded copy applies the ignore rules. A copy matches
    /// them against a named non-directory's own name, which a forwarded
    /// copy of a renamed one does not have.
    keeps_ignore_rules: bool,
}

fn relay_selection(
    args: &Args,
    ignore: Option<&ignore::gitignore::Gitignore>,
) -> Result<Selection> {
    let (destination, sources) = args
        .locations
        .split_last()
        .context("copy has no destination")?;
    // Where the first copy wrote: a destination such as `./~/d` is read as
    // `~/d`, in the home directory, which a source keeps literal.
    let target = &crate::transfer::clean_root(&destination.path);
    match args.placement {
        Placement::Into if sources.iter().any(Location::copies_contents) => {
            // Rules starting with or holding a `/` match from each source's
            // own top, which a forwarded copy of all of them at once has
            // only for directory contents.
            if ignore.is_some() && !sources.iter().all(Location::copies_contents) {
                bail!("--ignore and --ignore-from cannot be used with several targets in --to when --srcs-in is combined with named sources");
            }
            Ok(Selection {
                words: vec![attached("--srcs-in", target)],
                exact: false,
                keeps_ignore_rules: true,
            })
        }
        Placement::Into => {
            let mut words = vec![attached("--cwd", target)];
            let mut exact = true;
            for source in sources {
                let kind = relay_kind(args, source);
                if crate::scan::selected_file_is_ignored(ignore, &source.path) {
                    match kind {
                        // The first copy skips it, so there is nothing to send.
                        Kind::NonDirectory => continue,
                        Kind::Directory => {}
                        Kind::Unknown => bail!(unknown_kind_ignored(source)),
                    }
                }
                let name = crate::cli::native_basename(&source.path)
                    .context("named source has no target basename")?;
                exact &= kind == Kind::NonDirectory;
                words.push(attached(kind.option(), &relative(name)));
            }
            if words.len() == 1 {
                bail!("the ignore rules skip every source");
            }
            Ok(Selection {
                words,
                exact,
                keeps_ignore_rules: true,
            })
        }
        Placement::As => {
            let [source] = sources else {
                bail!("--as requires exactly one source");
            };
            let kind = relay_kind(args, source);
            let renamed =
                crate::cli::native_basename(&source.path) != crate::cli::native_basename(target);
            let ignored = crate::scan::selected_file_is_ignored(ignore, &source.path);
            match kind {
                Kind::NonDirectory if ignored => bail!("the ignore rules skip the source"),
                Kind::Unknown if ignored => bail!(unknown_kind_ignored(source)),
                Kind::Unknown if ignore.is_some() && renamed => bail!(
                    "with several targets and ignore rules, name a source you rename with --src-non-dir or --src-dir"
                ),
                _ => {}
            }
            Ok(Selection {
                words: vec![attached(kind.option(), target)],
                exact: kind == Kind::NonDirectory,
                // The source is not ignored, and a non-directory has no
                // entries that the rules could match.
                keeps_ignore_rules: kind != Kind::NonDirectory,
            })
        }
        Placement::Rsync => bail!("copy has no placement"),
    }
}

/// Why a named source of unknown kind whose name the ignore rules match
/// cannot be forwarded: whether the first copy skips it depends on whether
/// it is a directory.
fn unknown_kind_ignored(source: &Location) -> String {
    format!(
        "with several targets, name {} with --src-non-dir or --src-dir: the ignore rules skip it unless it is a directory",
        String::from_utf8_lossy(&source.path)
    )
}

/// `name`, a name in a directory, as a path that leaves it there: a
/// leading `~` would name a home directory.
fn relative(name: &[u8]) -> Vec<u8> {
    if name.starts_with(b"~") {
        [b"./", name].concat()
    } else {
        name.to_vec()
    }
}

/// What a named source's copy on a target is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    NonDirectory,
    Directory,
    /// A remote source named without a kind.
    Unknown,
}

impl Kind {
    /// The source option that names the copy as this kind, so that a
    /// forwarded copy fails rather than sending another kind.
    fn option(self) -> &'static str {
        match self {
            Kind::NonDirectory => "--src-non-dir",
            Kind::Directory => "--src-dir",
            Kind::Unknown => "--src",
        }
    }
}

/// The kind of a source's copy on a target. A local source named without
/// a kind is checked here; its copy is then named as that kind, so that if
/// the source changes kind before the copy, the forwarding fails rather
/// than sending entries the destination already had.
fn relay_kind(args: &Args, source: &Location) -> Kind {
    match source.selection {
        SourceSelection::File => Kind::NonDirectory,
        SourceSelection::Directory => Kind::Directory,
        _ => match local_is_directory(args, source) {
            Some(true) => Kind::Directory,
            Some(false) => Kind::NonDirectory,
            None => Kind::Unknown,
        },
    }
}

/// Whether a local named source is a directory now, when it can be checked.
/// An S3 source names no host: its bucket is in `args.s3`.
fn local_is_directory(args: &Args, source: &Location) -> Option<bool> {
    if source.is_remote() || args.s3.is_some() || args.native_source_root.is_some() {
        return None;
    }
    let mut path = Vec::new();
    if !source.path.starts_with(b"/") {
        if let Some(cwd) = &args.native_source_cwd {
            path.extend_from_slice(cwd);
            path.push(b'/');
        }
    }
    path.extend_from_slice(&source.path);
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(&path));
    let metadata = if args.follows_native_source_paths() {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    };
    metadata.ok().map(|metadata| metadata.is_dir())
}

fn source_label(source: Option<&Location>) -> String {
    match source.and_then(|source| source.host.as_deref().map(|host| (source, host))) {
        Some((source, host)) if source.is_ssh_server() => {
            crate::cli::endpoint_label(source.user.as_deref(), host, source.port)
        }
        Some((_, host)) => host.to_owned(),
        None => "local".to_owned(),
    }
}

/// The source's node.
pub(crate) const SOURCE: usize = 0;

/// One copy: node `from` sends to target node `to` in round `round`, all
/// counted from 0. Node 0 is the source; target `t` is node `t + 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Hop {
    pub(crate) round: usize,
    pub(crate) from: usize,
    pub(crate) to: usize,
}

/// The rounds a binomial tree takes to reach `targets` targets:
/// `ceil(log2(targets + 1))`.
pub(crate) fn rounds(targets: usize) -> usize {
    (usize::BITS - targets.leading_zeros()) as usize
}

/// One round's copies: each node holding a complete copy, in node order,
/// sends to the next target still waiting.
fn round_hops(round: usize, holders: &[usize], waiting: &[usize]) -> Vec<Hop> {
    holders
        .iter()
        .zip(waiting)
        .map(|(&from, &to)| Hop { round, from, to })
        .collect()
}

/// Every copy to `targets` targets when all succeed, by round.
pub(crate) fn plan(targets: usize) -> Vec<Hop> {
    let mut holders = vec![SOURCE];
    let mut waiting: Vec<usize> = (1..=targets).collect();
    let mut hops = Vec::new();
    let mut round = 0;
    while !waiting.is_empty() {
        let next = round_hops(round, &holders, &waiting);
        waiting.drain(..next.len());
        holders.extend(next.iter().map(|hop| hop.to));
        holders.sort_unstable();
        hops.extend(next);
        round += 1;
    }
    hops
}

/// What happened to one target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    /// Its copy finished without error.
    Succeeded(Hop),
    /// Its copy failed, was interrupted, or could not start.
    Failed(Hop, String),
    /// No copy to it started.
    NotAttempted(String),
}

/// Runs one round's copies.
pub(crate) trait Runner {
    /// Run `hops` at the same time and return each one's result, in order.
    fn run(&mut self, hops: &[Hop]) -> Vec<Result<(), String>>;
    /// Whether the copy was interrupted: start no more rounds.
    fn cancelled(&self) -> bool;
}

/// Each target's status, in order, after running the copies round by round.
pub(crate) fn execute(targets: usize, runner: &mut dyn Runner) -> Vec<Status> {
    let mut statuses: Vec<Option<Status>> = vec![None; targets];
    let mut holders = vec![SOURCE];
    let mut waiting: Vec<usize> = (1..=targets).collect();
    let mut rounds_without_copy = 0;
    let mut round = 0;
    let mut stopped = None;
    while !waiting.is_empty() {
        if runner.cancelled() {
            stopped = Some("the copy was interrupted".to_owned());
            break;
        }
        let hops = round_hops(round, &holders, &waiting);
        waiting.drain(..hops.len());
        let results = runner.run(&hops);
        assert_eq!(results.len(), hops.len(), "a result for every copy");
        let mut completed = 0;
        for (hop, result) in hops.iter().zip(results) {
            statuses[hop.to - 1] = Some(match result {
                Ok(()) => {
                    holders.push(hop.to);
                    completed += 1;
                    Status::Succeeded(*hop)
                }
                Err(reason) => Status::Failed(*hop, reason),
            });
        }
        holders.sort_unstable();
        rounds_without_copy = if completed == 0 {
            rounds_without_copy + 1
        } else {
            0
        };
        round += 1;
        if rounds_without_copy == 2 && !waiting.is_empty() {
            stopped = Some("two rounds in a row ended without a complete copy".to_owned());
            break;
        }
    }
    for target in waiting {
        statuses[target - 1] = Some(Status::NotAttempted(stopped.clone().unwrap_or_default()));
    }
    statuses
        .into_iter()
        .map(|status| status.expect("every target has a status"))
        .collect()
}

/// The final report, one line per target after a headline; only the
/// headline when every target succeeded.
pub(crate) fn summary(request: &Request, statuses: &[Status]) -> Vec<String> {
    let succeeded = statuses
        .iter()
        .filter(|status| matches!(status, Status::Succeeded(_)))
        .count();
    let failed = statuses
        .iter()
        .filter(|status| matches!(status, Status::Failed(..)))
        .count();
    let not_attempted = statuses.len() - succeeded - failed;
    if succeeded == statuses.len() {
        let rounds = statuses
            .iter()
            .map(|status| match status {
                Status::Succeeded(hop) => hop.round + 1,
                _ => 0,
            })
            .max()
            .unwrap_or(0);
        return vec![format!(
            "all {succeeded} targets have a complete copy, after {rounds} round{}",
            if rounds == 1 { "" } else { "s" }
        )];
    }
    let mut lines = vec![format!(
        "{succeeded} of {} targets have a complete copy; {failed} failed, {not_attempted} not attempted",
        statuses.len()
    )];
    for (index, status) in statuses.iter().enumerate() {
        let target = &request.targets[index];
        lines.push(match status {
            Status::Succeeded(hop) => format!(
                "  {target}: succeeded (round {}, from {})",
                hop.round + 1,
                request.label(hop.from)
            ),
            Status::Failed(hop, reason) => format!(
                "  {target}: failed (round {}, from {}): {reason}",
                hop.round + 1,
                request.label(hop.from)
            ),
            Status::NotAttempted(reason) => format!("  {target}: not attempted: {reason}"),
        });
    }
    lines
}

fn describe(request: &Request, hop: Hop) -> String {
    format!(
        "round {}: {} -> {}",
        hop.round + 1,
        request.label(hop.from),
        request.label(hop.to)
    )
}

/// Run the copies, or with `--dry-run` list them, and return the exit
/// status: 0 when every target has a complete copy.
pub(crate) fn run(request: &Request) -> Result<i32> {
    let targets = request.targets.len();
    if request.dry_run {
        for hop in plan(targets) {
            crate::output::command_println!("{}", describe(request, hop));
        }
        if !request.quiet {
            crate::output::diagnostic!(
                "syq: dry run: no copy started; each round starts when the one before it has ended, and a target whose copy fails sends nothing on"
            );
        }
        return Ok(0);
    }
    if !request.quiet {
        crate::output::diagnostic!(
            "syq: copying to {targets} targets in {} rounds; each target that finishes sends its copy on to another",
            rounds(targets)
        );
    }
    let cancel = Cancel::listen().context("listen for interruption")?;
    let mut runner = Processes {
        request,
        cancel: &cancel,
        command: Box::new(|hop: Hop| {
            let mut command = crate::process::self_command()?;
            command.arg("cp").args(request.hop_arguments(hop));
            Ok(command)
        }),
        poll: Duration::from_millis(20),
    };
    let statuses = execute(targets, &mut runner);
    let complete = statuses
        .iter()
        .all(|status| matches!(status, Status::Succeeded(_)));
    if !complete || !request.quiet {
        for line in summary(request, &statuses) {
            crate::output::diagnostic!("syq: {line}");
        }
    }
    Ok(match cancel.signal() {
        Some(signal) => 128 + signal,
        None if complete => 0,
        None => 1,
    })
}

/// The termination signal this process received, if any.
pub(crate) struct Cancel {
    received: Arc<AtomicUsize>,
    _listeners: Option<crate::process::signals::Owned<crate::process::signals::Registrations>>,
}

impl Cancel {
    /// Note SIGINT, SIGTERM and SIGHUP instead of ending at once, except
    /// those inherited as ignored.
    fn listen() -> std::io::Result<Self> {
        use crate::process::signals;
        let received = Arc::new(AtomicUsize::new(0));
        let mut wanted = Vec::new();
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            if !signals::inherited_is_ignored(signal)? {
                wanted.push(signal);
            }
        }
        let listeners = signals::owned(&wanted, || {
            let mut registrations = signals::Registrations::default();
            for &signal in &wanted {
                registrations.push(signal_hook::flag::register_usize(
                    signal,
                    Arc::clone(&received),
                    signal as usize,
                )?);
            }
            Ok(registrations)
        })?;
        Ok(Self {
            received,
            _listeners: Some(listeners),
        })
    }

    #[cfg(test)]
    pub(crate) fn manual() -> Self {
        Self {
            received: Arc::new(AtomicUsize::new(0)),
            _listeners: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn raise(&self, signal: i32) {
        self.received.store(signal as usize, Ordering::SeqCst);
    }

    pub(crate) fn signal(&self) -> Option<i32> {
        match self.received.load(Ordering::SeqCst) {
            0 => None,
            signal => Some(signal as i32),
        }
    }
}

/// A builder of one hop's process.
type HopCommand<'a> = Box<dyn Fn(Hop) -> std::io::Result<Command> + 'a>;

/// Runs each copy as a process, with its output lines prefixed with
/// `[TARGET] `.
pub(crate) struct Processes<'a> {
    pub(crate) request: &'a Request,
    pub(crate) cancel: &'a Cancel,
    pub(crate) command: HopCommand<'a>,
    pub(crate) poll: Duration,
}

/// How long a copy may take to end after it was told to stop before it is
/// killed. A syq copy ends within a second.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// How long a copy's output may stay open after the copy and everything
/// else in its process group have ended, held by a process that left the
/// group. Output already written is read at once.
const OUTPUT_GRACE: Duration = Duration::from_secs(1);

/// The longest output line forwarded whole; a longer one is forwarded in
/// parts of this size, each on a line of its own.
const MAX_LINE: usize = 64 * 1024;

struct Running {
    group: crate::process::group::ProcessGroup,
    /// For each output reader, a channel that closes when it ends.
    output: Vec<mpsc::Receiver<()>>,
    status: Option<ExitStatus>,
}

impl Running {
    /// Signal the copy and whatever it started. Its leader is not reaped
    /// before the status is known, so the group is still its own.
    fn signal(&self, signal: libc::c_int) {
        if let Ok(pid) = libc::pid_t::try_from(self.group.child.id()) {
            unsafe { libc::kill(-pid, signal) };
        }
    }
}

impl Processes<'_> {
    fn start(&self, hop: Hop) -> std::io::Result<Running> {
        use crate::process::CommandExt as _;
        let mut command = (self.command)(hop)?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Each copy runs in a session of its own, without this terminal:
        // copies running at once cannot share it, and one that read it
        // while another had it would stop until someone noticed. SSH then
        // fails at once rather than asking for a new host key or a
        // passphrase. Whatever the copy starts stays in its group, which
        // ending the copy ends.
        let child = crate::process::new_session(&mut command).spawn_guarded()?;
        let mut group = crate::process::group::ProcessGroup::leading(child);
        let prefix = format!("[{}] ", self.request.label(hop.to)).into_bytes();
        let mut output = Vec::new();
        if let Some(stdout) = group.child.stdout.take() {
            output.push(forward_lines(stdout, prefix.clone(), std::io::stdout()));
        }
        if let Some(stderr) = group.child.stderr.take() {
            output.push(forward_lines(stderr, prefix, std::io::stderr()));
        }
        Ok(Running {
            group,
            output,
            status: None,
        })
    }
}

impl Runner for Processes<'_> {
    fn run(&mut self, hops: &[Hop]) -> Vec<Result<(), String>> {
        if !self.request.quiet {
            for &hop in hops {
                crate::output::diagnostic!("syq: {}", describe(self.request, hop));
            }
        }
        reap_children_here();
        let mut running: Vec<std::io::Result<Running>> =
            hops.iter().map(|&hop| self.start(hop)).collect();
        let mut stopped_at: Option<Instant> = None;
        let mut killed = false;
        loop {
            let mut waiting = false;
            for process in running.iter_mut().flatten() {
                if process.status.is_none() {
                    // Once the copy has ended, this also kills whatever it
                    // left in its group.
                    match process.group.poll() {
                        Ok(Some(status)) => process.status = Some(status),
                        Ok(None) => waiting = true,
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                            waiting = true;
                        }
                        // Unreachable for a child this process started and
                        // reaps itself (`reap_children_here`); `close`
                        // reports it.
                        Err(_) => process.status = process.group.close().ok(),
                    }
                }
            }
            if !waiting {
                break;
            }
            if self.cancel.signal().is_some() && stopped_at.is_none() {
                for process in running.iter().flatten() {
                    if process.status.is_none() {
                        process.signal(libc::SIGTERM);
                    }
                }
                stopped_at = Some(Instant::now());
            }
            if !killed && stopped_at.is_some_and(|at| at.elapsed() > STOP_GRACE) {
                for process in running.iter_mut().flatten() {
                    if process.status.is_none() {
                        process.status = process.group.close().ok();
                    }
                }
                killed = true;
            }
            std::thread::sleep(self.poll);
        }
        let drained_by = Instant::now() + OUTPUT_GRACE;
        hops.iter()
            .zip(running)
            .map(|(&hop, process)| {
                let result = match process {
                    Err(error) => Err(format!("could not start the copy: {error}")),
                    Ok(process) => {
                        wait_for_output(&process.output, drained_by);
                        match process.status {
                            Some(status) if status.success() => Ok(()),
                            Some(status) => Err(describe_status(status)),
                            None => Err("could not wait for the copy".to_owned()),
                        }
                    }
                };
                if let Err(reason) = &result {
                    crate::output::diagnostic!(
                        "syq: {}: failed: {reason}",
                        describe(self.request, hop)
                    );
                } else if !self.request.quiet {
                    crate::output::diagnostic!("syq: {}: complete", describe(self.request, hop));
                }
                result
            })
            .collect()
    }

    fn cancelled(&self) -> bool {
        self.cancel.signal().is_some()
    }
}

/// Have this process reap the copies it starts. With SIGCHLD inherited as
/// ignored, or with `SA_NOCLDWAIT`, the system would reap each copy as it
/// ends, so that its process ID, which is also its group's, could name
/// another process before the copy's group is signalled. The copies, and
/// what they start, then also wait for their own children as usual.
fn reap_children_here() {
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut current) != 0 {
            return;
        }
        if current.sa_sigaction == libc::SIG_IGN || current.sa_flags & libc::SA_NOCLDWAIT != 0 {
            let mut default: libc::sigaction = std::mem::zeroed();
            default.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut default.sa_mask);
            libc::sigaction(libc::SIGCHLD, &default, std::ptr::null_mut());
        }
    }
}

/// Wait until every reader of `output` has ended, or until `deadline`;
/// a reader still running then is left to end on its own.
fn wait_for_output(output: &[mpsc::Receiver<()>], deadline: Instant) {
    for ended in output {
        let _ = ended.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
}

fn describe_status(status: ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt as _;
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit status {code}"),
        (None, Some(signal)) => format!("ended by signal {signal}"),
        (None, None) => format!("{status}"),
    }
}

/// Copy lines from a copy's output to `output`, each after `prefix` and in
/// one write, on a thread of its own. After a write fails, keep reading, so
/// the copy never blocks on its output. The returned channel closes when
/// the input does.
fn forward_lines(
    input: impl std::io::Read + Send + 'static,
    prefix: Vec<u8>,
    mut output: impl Write + Send + 'static,
) -> mpsc::Receiver<()> {
    let (ended, ended_receiver) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        let _ended = ended;
        let mut input = std::io::BufReader::new(input);
        let mut line = Vec::new();
        let mut failed = false;
        let mut write = |line: &mut Vec<u8>| {
            if !failed && !line.is_empty() {
                if !line.ends_with(b"\n") {
                    line.push(b'\n');
                }
                let mut prefixed = prefix.clone();
                prefixed.extend_from_slice(line);
                failed = output
                    .write_all(&prefixed)
                    .and_then(|()| output.flush())
                    .is_err();
            }
            line.clear();
        };
        loop {
            let (used, complete) = match input.fill_buf() {
                Ok([]) => break,
                Ok(available) => {
                    let room = MAX_LINE - line.len();
                    match available.iter().position(|&byte| byte == b'\n') {
                        // A newline right after a full part ends it.
                        Some(at) if at <= room => {
                            line.extend_from_slice(&available[..=at]);
                            (at + 1, true)
                        }
                        // A full part, which the next byte did not end.
                        _ if room == 0 => (0, true),
                        _ => {
                            let used = available.len().min(room);
                            line.extend_from_slice(&available[..used]);
                            (used, false)
                        }
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            input.consume(used);
            if complete {
                write(&mut line);
            }
        }
        write(&mut line);
    });
    ended_receiver
}
