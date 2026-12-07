//! `syq mv` takes `syq cp`'s arguments, less the options that would let the
//! copy leave out sources that the removal would still delete, and is checked
//! by the same parser before anything runs.
use super::{
    parse_native_copy, reject_detached_dash_native_values, validate_native_copy_argument_order,
    Args, IfExists, NativeCopyCommand,
};
use anyhow::{bail, Result};
use clap::{parser::ValueSource, CommandFactory, ValueEnum};
use std::ffi::OsString;

/// Copy options that `syq mv` refuses: each would leave out sources that the
/// removal would delete, or would end the copy before its result is known.
const REFUSED: &[&str] = &[
    "src_fd",
    "as_fd",
    "mapping",
    "prune",
    "prune_before",
    "max_delete",
    "where_expression",
    "copy_if",
    "ignore",
    "ignore_from",
    "results",
    "results_fd",
    "detach",
];

/// Internal copy options that belong to other callers.
const INTERNAL: &[&str] = &[
    "stream_commit_fd",
    "delegated_operands_b64",
    "suppress_summary",
    "relay_results",
    "stream_mapping_fd",
    "stream_concurrency",
    "existing",
    "inplace",
    "compare_contents",
];

/// Selectors that name an object without saying whether it is a directory.
const NAMED: &[&str] = &["src", "srcs", "sources"];

pub(crate) fn command() -> clap::Command {
    let mut command = NativeCopyCommand::command()
        .name("syq mv")
        .about("Move files and directories locally, over SSH, or to, from, and between S3 buckets.\n\nWithin one filesystem, syq renames each source when its destination does not\nexist yet. Otherwise it copies as syq cp does and removes the sources only after\nthe whole copy succeeded. Placement works as in syq cp.")
        .long_about("Move files and directories locally, over SSH, or to, from, and between S3 buckets.\n\nWhen the sources and the destination are on the same local filesystem and no destination entry exists yet, syq renames each source, keeping everything about it. Otherwise syq copies as syq cp does, with the same options, and then removes the sources. It removes nothing unless the whole copy succeeded with nothing left out; after a failure, fix the problem and run the same command again. It removes only what the sources held when the move began: entries added while the copy runs stay where they are.\n\nPlacement works as in syq cp: --into DIR puts selected names inside DIR; --as PATH moves one named object to that exact path. Existing destination files are replaced when their contents differ, which syq checks by comparing contents; --if-exists=error or error-if-different refuses that. Name S3 sources with --src-dir, --src-non-dir, or --srcs-in.")
        .before_help("Examples:\n  syq mv report.txt --into archive\n  syq mv photos --to nas --into /backup\n  syq mv --from nas --src-dir old-logs --into logs\n  syq mv results --to s3://bucket --into runs")
        .override_usage("syq mv [OPTIONS] SOURCE... PLACEMENT");
    for id in REFUSED {
        command = command.mut_arg(*id, |arg| arg.hide(true));
    }
    command = command.mut_arg("from", |arg| {
        arg.help("Source endpoint ([USER@]HOST[:PORT] or s3://BUCKET); omitted means local")
    });
    command = command.mut_arg("if_exists", |arg| {
        arg.value_parser(clap::builder::PossibleValuesParser::new(
            IfExists::value_variants()
                .iter()
                .filter(|policy| allowed_policy(**policy))
                .filter_map(ValueEnum::to_possible_value),
        ))
    });
    crate::help::filesystem(command)
}

/// `keep` and `update-if-older` leave a source unmoved when its destination
/// exists, and the removal would then delete it.
fn allowed_policy(policy: IfExists) -> bool {
    matches!(
        policy,
        IfExists::ErrorIfDifferent | IfExists::Error | IfExists::Update
    )
}

/// A parsed move: the copy it would run, and the arguments as given, for
/// spelling the copy and removal commands.
pub(crate) struct Request {
    pub(crate) copy: Args,
    pub(crate) command: clap::Command,
    pub(crate) matches: clap::ArgMatches,
}

impl Request {
    pub(crate) fn from(&self) -> Option<&str> {
        self.matches.get_one::<String>("from").map(String::as_str)
    }
}

pub(crate) fn parse(argv: &[OsString]) -> Result<Request> {
    reject_detached_dash_native_values(argv)?;
    let mut command = command();
    let matches = command.try_get_matches_from_mut(
        std::iter::once(OsString::from("syq mv")).chain(argv.iter().cloned()),
    )?;
    validate_native_copy_argument_order(&matches)?;
    let given = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
    let spelling = |id: &str| {
        command
            .get_arguments()
            .find(|arg| arg.get_id() == id)
            .and_then(|arg| arg.get_long())
            .map(|long| format!("--{long}"))
            .unwrap_or_else(|| id.to_owned())
    };
    for id in REFUSED {
        if given(id) {
            bail!(
                "{} is not available: a move must copy every selected source before removing them",
                spelling(id)
            );
        }
    }
    for id in INTERNAL {
        if given(id) {
            bail!("{} is not available", spelling(id));
        }
    }
    let from = matches.get_one::<String>("from").map(String::as_str);
    if let Some(name) = from.and_then(|from| from.strip_prefix('@')) {
        bail!("cannot remove sources on receiving machine @{name}; run syq mv on that machine instead");
    }
    if from.is_some() && given("rsh") {
        bail!("--rsh cannot be used with a source on a server, because removing the sources does not support it");
    }
    if from.is_some_and(|from| from.starts_with("s3://")) && NAMED.iter().any(|id| given(id)) {
        bail!("name S3 sources with --src-dir, --src-non-dir, or --srcs-in, so that syq mv knows which keys to remove");
    }
    let copy = parse_native_copy(argv)?;
    if copy
        .s3
        .as_ref()
        .is_some_and(|s3| s3.directory_markers == crate::s3::DirectoryMarkers::None)
    {
        bail!("--s3-directory-markers=none is not available: empty source directories would not reach the bucket, and the removal would still delete them");
    }
    if copy.descriptor_copy.is_some() {
        bail!("named pipes and descriptors cannot be moved; syq mv moves files and directories");
    }
    super::reject_receiving_names("mv", &copy)?;
    Ok(Request {
        copy,
        command,
        matches,
    })
}

/// The arguments for the `syq rm` that removes the sources once the copy has
/// taken all of them. `--any-kind` makes a named source select whatever it
/// is, as the copy did, rather than only a non-directory.
pub(crate) fn removal_arguments(request: &Request) -> Vec<OsString> {
    let mut ids = vec![
        ("from", "on"),
        ("cwd", "cwd"),
        ("root", "root"),
        ("follow", "follow"),
        ("follow_src", "follow-src"),
        ("src", "src"),
        ("srcs", "src"),
        ("sources", "src"),
        ("src_non_dir", "src-non-dir"),
        ("src_non_dirs", "src-non-dir"),
        ("src_dir", "src-dir"),
        ("src_dirs", "src-dir"),
        ("srcs_in", "srcs-in"),
        ("dry_run", "dry-run"),
        ("verbose", "verbose"),
        ("quiet", "quiet"),
        ("progress", "progress"),
        ("no_progress", "no-progress"),
    ];
    // The removal runs where the sources are; `syq rm` refuses connection
    // options for a local endpoint, so they go along only with a remote one.
    match request.from() {
        Some(from) if from.starts_with("s3://") => ids.extend([
            ("auth_from", "auth-from"),
            ("s3_endpoint", "s3-endpoint"),
            ("s3_region", "s3-region"),
            ("s3_profile", "s3-profile"),
            ("s3_header", "s3-header"),
            ("s3_retries", "s3-retries"),
        ]),
        Some(_) => ids.extend([
            ("auth_from", "auth-from"),
            ("syq_path", "syq-path"),
            ("no_bootstrap", "no-bootstrap"),
            ("pscope", "pscope"),
        ]),
        None => {}
    }
    let mut forwarded = vec![OsString::from("--any-kind")];
    forwarded.extend(super::forward_options(
        &request.command,
        &request.matches,
        &ids,
    ));
    forwarded
}
