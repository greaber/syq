//! `syq mv` takes `syq cp`'s arguments, less the options that would let the
//! copy leave out sources that the removal would still delete, and is checked
//! by the same parser before anything runs.
use super::{
    diagnostics, parse_native_copy_with_env, reject_detached_dash_native_values,
    validate_native_copy_argument_order, Args, CoordinateAt, IfExists, Location, NativeCopyCommand,
    PeerAuth, SourceSelection,
};
use anyhow::{bail, Result};
use clap::{parser::ValueSource, CommandFactory, ValueEnum};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

/// Copy options that `syq mv` refuses: each would leave out sources that the
/// removal would delete, or would end the copy before its result is known.
const REFUSED: &[&str] = &[
    "src_fd",
    "as_fd",
    "mapping",
    "mapping_fd",
    "prune",
    "prune_before",
    "link_dest",
    "dedupe",
    "max_delete",
    "where_expression",
    "copy_if",
    "ignore",
    "ignore_from",
    "ignore_from_fd",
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
    "rename_sources",
    "move_results",
];

/// Selectors that name an object without saying whether it is a directory.
const NAMED: &[&str] = &["src", "srcs", "sources"];

pub(crate) fn command() -> clap::Command {
    let mut command = NativeCopyCommand::command()
        .name("syq mv")
        .long_about("Move files and directories locally, over SSH, or to, from, and between S3 buckets.\n\nSyq renames each source that is on the same local filesystem as the destination, keeping everything about it and replacing an existing file. Tigris renames objects that stay in their bucket. Otherwise, and to merge a directory into an existing one, syq copies as syq cp does, with the same options, and then removes the sources. It removes nothing unless the whole copy succeeded with nothing left out; after a failure, fix the problem and move the sources again. It removes only what the sources held when the move began and the copy took: entries added while it runs stay where they are, and so do any that were away when it looked. It also keeps files and objects if it finds that they were written to or replaced meanwhile. It names what stays, and still exits with status 0.\n\nPlacement works as in syq cp: --into DIR puts selected names inside DIR; --as PATH moves one named object to that exact path. Existing destination files are replaced; --if-exists=error or error-if-different refuses that. Name S3 sources with --src-dir, --src-non-dir, or --srcs-in.")
        .before_long_help("Examples:\n  syq mv report.txt --into archive\n  syq mv photos --to nas --into /backup\n  syq mv --from nas --src-dir old-logs --into logs\n  syq mv results --to s3://bucket --into runs")
        .override_usage("syq mv [OPTIONS] SOURCE... [--into DIR | --as PATH]");
    command = command.mut_arg("compare", |arg| {
        arg.value_parser(super::CopyCompare::parser(true))
            .default_value("hash")
            .hide_default_value(true)
            .help("Compare existing files by digest before removing sources (default: BLAKE3; between buckets, any stored syq hash or whole-object checksum)")
    });
    for id in REFUSED {
        command = command.mut_arg(*id, |arg| arg.hide(true));
    }
    // A move also lists and removes sources over a separate connection.
    for id in ["data_via", "link"] {
        command = command.mut_arg(id, |arg| arg.hide(true));
    }
    command = command.mut_arg("s3_version_id", |arg| arg.hide(true));
    command = command.mut_arg("results_fd", |arg| {
        arg.help("Write NDJSON results to an open descriptor. Use 1 for stdout (messages go to stderr) or a descriptor above 2 for a separate stream. With a local source or destination, syq refuses results files with multiple hard links")
    });
    command = command.mut_arg("from", |arg| {
        arg.help("Source endpoint ([USER@]HOST[:PORT], or s3://BUCKET or another configured PREFIX://BUCKET); omitted means local")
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

    /// Whether the options ask for metadata, which a copy sets and a rename
    /// keeps as it is.
    pub(crate) fn asks_for_metadata(&self) -> bool {
        self.matches.value_source("copy_metadata") == Some(ValueSource::CommandLine)
    }

    /// Keep the copy's argument boundaries, including the end of a variadic
    /// selector. Replace the caller's results option in place. Native option
    /// values starting with -- have to be attached, and after -- every word
    /// is a source.
    pub(crate) fn copy_arguments(&self, argv: &[OsString], fd: i32) -> Vec<OsString> {
        let mut args = vec![
            OsString::from("cp"),
            format!("--results-fd={fd}").into(),
            "--compare-contents".into(),
            "--rename-sources".into(),
        ];
        let mut words = argv.iter();
        if self.copy.output.results.is_some() {
            for word in words.by_ref() {
                let bytes = word.as_bytes();
                if bytes == b"--" {
                    args.push(word.clone());
                    break;
                }
                if matches!(bytes, b"--results" | b"--results-fd") {
                    words.next();
                } else if !bytes.starts_with(b"--results=") && !bytes.starts_with(b"--results-fd=")
                {
                    args.push(word.clone());
                    continue;
                }
                args.push("--move-results".into());
                break;
            }
        }
        args.extend(words.cloned());
        args
    }

    /// The arguments for the same move of `sources` alone.
    pub(crate) fn arguments_for(&self, sources: &[Location]) -> Vec<OsString> {
        let options: Vec<(&str, &str)> = self
            .command
            .get_arguments()
            .filter(|arg| super::source_selector(arg.get_id().as_str()).is_none())
            .filter_map(|arg| Some((arg.get_id().as_str(), arg.get_long()?)))
            .collect();
        // The parser wants sources before the destination.
        let mut arguments: Vec<OsString> = sources
            .iter()
            .map(|source| {
                let mut argument = OsString::from(match source.selection {
                    SourceSelection::Contents => "--srcs-in=",
                    SourceSelection::Directory => "--src-dir=",
                    SourceSelection::File => "--src-non-dir=",
                    SourceSelection::Named
                    | SourceSelection::NamedNoFollow
                    | SourceSelection::Rsync => "--src=",
                });
                argument.push(OsStr::from_bytes(&source.path));
                argument
            })
            .collect();
        arguments.extend(super::forward_options(
            &self.command,
            &self.matches,
            &options,
        ));
        arguments
    }
}

pub(crate) fn parse(argv: &[OsString]) -> Result<Request> {
    reject_detached_dash_native_values(argv)?;
    let mut command = command();
    let matches = diagnostics::parse(&mut command, argv)?;
    validate_native_copy_argument_order(&matches)?;
    let given = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
    if given("data_via") || given("link") {
        bail!("--data-via and --link are available with syq cp only");
    }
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
    if given("s3_version_id") {
        bail!("--s3-version-id is not available: the removal would delete the key's current object, not the version the copy read; copy it with syq cp and then remove it with syq rm --s3-version-id");
    }
    let from = matches.get_one::<String>("from").map(String::as_str);
    if let Some(name) = from.and_then(|from| from.strip_prefix('@')) {
        bail!("cannot remove sources on receiving machine @{name}; run syq mv on that machine instead");
    }
    if from.is_some() && given("rsh") {
        bail!("--rsh cannot be used with a source on a server, because removing the sources does not support it");
    }
    let bucket = from.is_some_and(crate::s3::prefix::is_storage);
    if bucket
        && crate::s3::prefix::Endpoint::parse(from.unwrap())?
            .path
            .is_some()
    {
        bail!("syq mv takes --from PREFIX://BUCKET without a key prefix; select the prefix with -C and the sources with --src-dir, --src-non-dir, or --srcs-in, so that syq mv knows which keys to remove");
    }
    if bucket && NAMED.iter().any(|id| given(id)) {
        bail!("name S3 sources with --src-dir, --src-non-dir, or --srcs-in, so that syq mv knows which keys to remove");
    }
    // Listing the keys, copying them, and removing them would each ask the
    // receiving machine for approval, and the copy's would say that machine
    // may then disconnect.
    if bucket && given("auth_from") {
        bail!("--auth-from cannot move sources out of S3: listing, copying, and removing them would each need the receiving machine's approval; copy them with syq cp and then remove them with syq rm, or run syq mv where storage credentials are available");
    }
    let copy = parse_native_copy_with_env("mv", argv, super::SourceProbe::Filesystem, &|name| {
        std::env::var_os(name)
    })?;
    if copy.streams.http_source.is_some() {
        bail!("HTTP(S) URLs cannot be moved; download them with syq cp");
    }
    // The destination server would reach the source as its own SSH
    // configuration says, which can be another account or server than the
    // one this machine removes the sources from. A brokered login is bound
    // to the account and host key this machine resolved.
    if copy.route.coordinate_at == CoordinateAt::Dst
        && matches!(
            copy.route.peer_auth,
            PeerAuth::OwnCredentials | PeerAuth::FullAgent
        )
    {
        bail!(
            "--coordinate-at dst cannot be used with --peer-auth {}: the destination server would reach the source through its own SSH configuration, possibly as another account or on another server than the one syq mv removes the sources from; use --peer-auth broker, or let the source coordinate",
            copy.route
                .peer_auth
                .to_possible_value()
                .map_or_else(String::new, |value| value.get_name().to_owned())
        );
    }
    if copy
        .storage
        .options
        .as_ref()
        .is_some_and(|s3| s3.directory_markers == crate::s3::DirectoryMarkers::None)
    {
        bail!("--s3-directory-markers=none is not available: empty source directories would not reach the bucket, and the removal would still delete them");
    }
    if copy.streams.plan.is_some() {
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
/// The settings the copy resolved for the prefix of the source bucket.
fn removal_service(request: &Request) -> Option<crate::s3::prefix::Service> {
    let options = request
        .copy
        .storage
        .options
        .as_ref()
        .filter(|_| request.from().is_some_and(crate::s3::prefix::is_storage))?;
    Some(match &options.source_service {
        Some(service) => (**service).clone(),
        None => crate::s3::prefix::Service {
            prefix: options.prefix.clone(),
            endpoint: options.endpoint.clone(),
            region: options.region.clone(),
            profile: options.profile.clone(),
            headers: options.headers.clone(),
            write_headers: Vec::new(),
            retries: Some(options.retries),
            credentials: options.credentials.clone(),
        },
    })
}

/// The source bucket's headers for the removal, one value for each name, as
/// the requests would carry them: those that contain `|`, which can come
/// only from options and cannot pass through a variable, and the others.
fn removal_headers(service: &crate::s3::prefix::Service) -> (Vec<String>, Vec<String>) {
    let mut last: Vec<(&str, &str)> = Vec::new();
    for crate::s3::Header(name, value) in &service.headers {
        last.retain(|(earlier, _)| earlier != name);
        last.push((name, value));
    }
    last.into_iter()
        .map(|(name, value)| format!("{}={name}: {value}", service.prefix))
        .partition(|header| header.contains('|'))
}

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
    // A bucket's settings go in the environment (`removal_environment`).
    match request.from() {
        Some(from) if crate::s3::prefix::is_storage(from) => {}
        Some(_) => {
            // Toward a bucket, --auth-from @NAME authorizes only the
            // bucket: the copy reaches the server with this machine's own
            // SSH access, and so must the removal (ignoring SYQ_AUTH_FROM or
            // a saved SSH account preference).
            if request.copy.storage.options.is_none() {
                ids.push(("auth_from", "auth-from"));
            }
            ids.extend([
                ("syq_path", "syq-path"),
                ("no_bootstrap", "no-bootstrap"),
                ("pscope", "pscope"),
            ]);
        }
        None => {}
    }
    let mut forwarded = vec![OsString::from("--any-kind")];
    if request
        .from()
        .is_some_and(|from| !crate::s3::prefix::is_storage(from))
        && request.copy.storage.options.is_some()
    {
        forwarded.push(OsString::from("--auth-from=ssh"));
    }
    forwarded.extend(super::forward_options(
        &request.command,
        &request.matches,
        &ids,
    ));
    if let Some(service) = removal_service(request) {
        // The removal looks its sources up side by side, so it needs the
        // copy's limit as well.
        let transfer = &request.copy.transfer;
        let fixed = transfer.tuning_options.and_then(|t| t.s3_requests);
        let ceiling = transfer.resource_limits.as_ref();
        let ceiling = ceiling.and_then(|limits| limits.s3_requests);
        if let Some(requests) = fixed.or(ceiling) {
            forwarded.push(OsString::from(format!("--move-requests={requests}")));
        }
        let (piped, _) = removal_headers(&service);
        forwarded.extend(
            piped
                .into_iter()
                .map(|header| OsString::from(format!("--s3-header={header}"))),
        );
    }
    forwarded
}

/// The `SYQ_S3_*` variables for the `syq rm` that removes the sources from
/// a bucket: the settings the copy resolved for the source's prefix, each
/// naming that prefix, and nothing else. The removal names one prefix where
/// the copy may name two, so it must not resolve the command's options and
/// variables again: an entry without a prefix that applied only to `s3://`
/// in the copy would apply to the source's prefix too, and an option for the
/// destination's prefix would be refused. Values stay out of the command
/// line, where other users could read keys, except headers containing `|`,
/// which came from it.
pub(crate) fn removal_environment(
    request: &Request,
) -> Result<Vec<(&'static str, Option<String>)>> {
    const VARIABLES: [&str; 9] = [
        "SYQ_S3_ENDPOINT",
        "SYQ_S3_REGION",
        "SYQ_S3_PROFILE",
        "SYQ_S3_RETRIES",
        "SYQ_S3_HEADER",
        "SYQ_S3_WRITE_HEADER",
        "SYQ_S3_ACCESS_KEY_ID",
        "SYQ_S3_SECRET_ACCESS_KEY",
        "SYQ_S3_SESSION_TOKEN",
    ];
    let Some(service) = removal_service(request) else {
        return Ok(Vec::new());
    };
    let prefix = &service.prefix;
    let scoped = |value: &str| -> Result<String> {
        anyhow::ensure!(
            !value.contains('|'),
            "syq mv cannot pass an S3 setting for {prefix}:// that contains | to its removal; run syq cp and then syq rm"
        );
        Ok(format!("{prefix}={value}"))
    };
    let mut values: std::collections::BTreeMap<&str, String> = Default::default();
    let mut set = |name, value: Option<String>| -> Result<()> {
        if let Some(value) = value {
            values.insert(name, scoped(&value)?);
        }
        Ok(())
    };
    set("SYQ_S3_ENDPOINT", service.endpoint.clone())?;
    set("SYQ_S3_REGION", service.region.clone())?;
    set("SYQ_S3_PROFILE", service.profile.clone())?;
    set("SYQ_S3_RETRIES", service.retries.map(|n| n.to_string()))?;
    if let Some(credentials) = &service.credentials {
        set(
            "SYQ_S3_ACCESS_KEY_ID",
            Some(credentials.access_key_id.clone()),
        )?;
        set(
            "SYQ_S3_SECRET_ACCESS_KEY",
            Some(credentials.secret_access_key.clone()),
        )?;
        set("SYQ_S3_SESSION_TOKEN", credentials.session_token.clone())?;
    }
    // Headers whose values contain `|` go on the command line instead
    // (`removal_arguments`); they came from it.
    let (_, headers) = removal_headers(&service);
    if !headers.is_empty() {
        values.insert("SYQ_S3_HEADER", headers.join("|"));
    }
    Ok(VARIABLES
        .into_iter()
        .map(|name| (name, values.remove(name)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(arguments: &[&str]) -> Result<Request> {
        parse(&arguments.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn a_move_cannot_omit_the_data_path_on_its_removal_connection() {
        for flag in ["--data-via=near", "--link=src->dst,transport=ssh"] {
            let result = request(&["file", flag, "--to", "host", "--into", "out"]);
            assert!(result.err().unwrap().to_string().contains("syq cp only"));
        }
    }

    fn removal(arguments: &[&str]) -> Vec<String> {
        removal_arguments(&request(arguments).unwrap())
            .into_iter()
            .map(|argument| argument.into_string().unwrap())
            .collect()
    }

    /// A move of some sources keeps every option, also those given several
    /// times and values that look like options.
    #[test]
    fn a_move_of_some_sources_keeps_the_other_arguments() {
        let whole = request(&[
            "-C",
            "base",
            "--src=-odd",
            "tree",
            "--srcs-in",
            "in",
            "--src-non-dir",
            "link",
            "--into-existing=-dest",
            "--copy-metadata=xattrs,acls",
            "--copy-metadata=mtime",
            "--if-exists=error",
            "--widen-dirs=all",
            "--resource-limits=bandwidth=5M",
            "--no-progress",
            "-vv",
            "-n",
        ])
        .unwrap();
        let (_, sources) = whole.copy.native.locations.split_last().unwrap();
        let again = parse(&whole.arguments_for(sources)).unwrap();
        // Each parse notes the time that expressions compare with.
        let mut expected = whole.copy.clone();
        expected.selection.expressions = again.copy.selection.expressions.clone();
        assert_eq!(format!("{expected:?}"), format!("{:?}", again.copy));

        let some = parse(&whole.arguments_for(&sources[..1])).unwrap();
        assert_eq!(some.copy.native.locations.len(), 2);
    }

    /// `--auth-from @NAME` names the SSH access to a server, except toward a
    /// bucket, where it authorizes only the bucket; the removal then reaches
    /// the server as the copy does, with this machine's own access.
    #[test]
    fn the_removal_takes_auth_from_only_where_it_names_ssh_access() {
        let to_here = removal(&[
            "--from",
            "nas",
            "tree",
            "--into",
            "dest",
            "--auth-from",
            "@laptop",
        ]);
        assert!(
            to_here.contains(&"--auth-from=@laptop".to_owned()),
            "{to_here:?}"
        );
        let to_bucket = removal(&[
            "--from",
            "nas",
            "--src-dir",
            "tree",
            "--to",
            "s3://bucket",
            "--s3-region",
            "us-east-1",
            "--into",
            "dest",
            "--auth-from",
            "@laptop",
        ]);
        assert!(
            to_bucket.contains(&"--auth-from=ssh".to_owned()),
            "{to_bucket:?}"
        );
        assert!(
            !to_bucket.contains(&"--auth-from=@laptop".to_owned()),
            "{to_bucket:?}"
        );
        assert!(to_bucket.contains(&"--on=nas".to_owned()), "{to_bucket:?}");
        let to_bucket_default = removal(&[
            "--from",
            "nas",
            "--src-dir",
            "tree",
            "--to",
            "s3://bucket",
            "--s3-region",
            "us-east-1",
            "--into",
            "dest",
        ]);
        assert!(
            to_bucket_default.contains(&"--auth-from=ssh".to_owned()),
            "{to_bucket_default:?}"
        );
    }

    /// The removal sends no more S3 requests at once than the copy may.
    #[test]
    fn the_removal_keeps_to_the_copys_request_limit() {
        let from_bucket = [
            "--from",
            "s3://bucket",
            "--src-dir",
            "logs",
            "--into",
            "moved",
        ];
        let limit = |options: &[&str]| {
            let arguments = removal(&[&from_bucket, options].concat());
            let mut limits = arguments.into_iter().filter(|a| a.contains("requests"));
            let limit = limits.next();
            assert_eq!(limits.next(), None);
            limit
        };
        assert_eq!(limit(&[]), None);
        for option in ["--performance-tuning", "--resource-limits"] {
            assert_eq!(
                limit(&[option, "s3-requests=3"]).as_deref(),
                Some("--move-requests=3"),
                "{option}"
            );
            let mut arguments = vec!["rm".into(), "--on=s3://bucket".into(), "key".into()];
            arguments.extend(limit(&[option, "s3-requests=3"]).map(OsString::from));
            let removal = Args::parse_args(&arguments).unwrap();
            let limit = crate::deletion::Concurrency::s3(&removal);
            assert_eq!((limit.maximum, limit.automatic), (3, true), "{option}");
        }
        let arguments = ["tree", "--to", "s3://bucket", "--into", "moved"];
        let limits = ["--resource-limits", "s3-requests=3"];
        let to_bucket = removal(&[&arguments[..], &limits].concat());
        assert!(
            !to_bucket.iter().any(|a| a.contains("requests")),
            "{to_bucket:?}"
        );
    }

    /// The removal gets the settings the copy resolved for the source's
    /// prefix, each naming it, and none of the command's own options or
    /// variables, which it would resolve for one prefix rather than two.
    #[test]
    fn the_removal_takes_only_the_source_settings_the_copy_resolved() {
        let request = request(&[
            "--from",
            "src://data",
            "--src-dir",
            "logs",
            "--to",
            "dst://backup",
            "--into",
            "moved",
            "--s3-profile",
            "src=source-account",
            "--s3-profile",
            "dst=destination-account",
            "--s3-region",
            "src=us-east-1",
            "--s3-region",
            "dst=auto",
            "--s3-header",
            "src=X-Source: 1",
            "--s3-retries",
            "dst=3",
        ])
        .unwrap();
        let arguments = removal_arguments(&request);
        assert!(
            !arguments
                .iter()
                .any(|argument| argument.to_string_lossy().starts_with("--s3-")),
            "{arguments:?}"
        );
        let environment: std::collections::BTreeMap<_, _> =
            removal_environment(&request).unwrap().into_iter().collect();
        assert_eq!(
            environment.len(),
            9,
            "every SYQ_S3_ variable is set or removed"
        );
        assert_eq!(
            environment["SYQ_S3_PROFILE"].as_deref(),
            Some("src=source-account")
        );
        assert_eq!(
            environment["SYQ_S3_REGION"].as_deref(),
            Some("src=us-east-1")
        );
        assert_eq!(
            environment["SYQ_S3_HEADER"].as_deref(),
            Some("src=x-source: 1")
        );
        // The source's retries were not set; neither are the destination's.
        for removed in [
            "SYQ_S3_ENDPOINT",
            "SYQ_S3_RETRIES",
            "SYQ_S3_WRITE_HEADER",
            "SYQ_S3_ACCESS_KEY_ID",
            "SYQ_S3_SECRET_ACCESS_KEY",
            "SYQ_S3_SESSION_TOKEN",
        ] {
            assert_eq!(environment[removed], None, "{removed}");
        }
        // A header containing |, which only an option can give, goes on the
        // command line; others stay in the variable, one value for each name.
        let piped = request_from(&[
            "--from",
            "src://data",
            "--src-dir",
            "logs",
            "--to",
            "dst://backup",
            "--into",
            "moved",
            "--s3-profile",
            "src=one",
            "--s3-profile",
            "dst=two",
            "--s3-header",
            "src=X-Pipe: a|b",
            "--s3-header",
            "src=X-Plain: c",
            "--s3-header",
            "src=X-Plain: d",
        ]);
        let arguments: Vec<String> = removal_arguments(&piped)
            .into_iter()
            .map(|argument| argument.into_string().unwrap())
            .collect();
        assert!(
            arguments.contains(&"--s3-header=src=x-pipe: a|b".to_owned()),
            "{arguments:?}"
        );
        assert_eq!(
            arguments.iter().filter(|a| a.starts_with("--s3-")).count(),
            1,
            "{arguments:?}"
        );
        let environment: std::collections::BTreeMap<_, _> =
            removal_environment(&piped).unwrap().into_iter().collect();
        assert_eq!(
            environment["SYQ_S3_HEADER"].as_deref(),
            Some("src=x-plain: d")
        );
        // A local source's removal needs no storage settings.
        let local = request_from(&[
            "tree",
            "--to",
            "dst://backup",
            "--into",
            "moved",
            "--s3-profile",
            "dst=one",
        ]);
        assert!(removal_environment(&local).unwrap().is_empty());
    }

    fn request_from(arguments: &[&str]) -> Request {
        request(arguments).unwrap()
    }

    /// Sources in a bucket would need the receiving machine's approval three
    /// times, and the copy's would tell it that it may disconnect.
    #[test]
    fn sources_in_a_bucket_cannot_move_with_auth_from() {
        let error = request(&[
            "--from",
            "s3://bucket",
            "--s3-region",
            "us-east-1",
            "--src-dir",
            "tree",
            "--into",
            "dest",
            "--auth-from",
            "@laptop",
        ])
        .err()
        .unwrap();
        assert!(
            format!("{error:#}").contains("--auth-from cannot move sources out of S3"),
            "{error:#}"
        );
        // Without it, this machine's storage credentials serve every step.
        request(&[
            "--from",
            "s3://bucket",
            "--s3-region",
            "us-east-1",
            "--src-dir",
            "tree",
            "--into",
            "dest",
        ])
        .unwrap();
    }

    /// The removal names keys, not versions, and cannot remove a URL.
    #[test]
    fn one_object_version_or_an_http_url_cannot_move() {
        let error = request(&[
            "--from",
            "s3://bucket",
            "--s3-region",
            "us-east-1",
            "--src-non-dir",
            "key",
            "--s3-version-id",
            "v1",
            "--into",
            "dest",
        ])
        .err()
        .unwrap();
        assert!(
            format!("{error:#}").contains("--s3-version-id is not available"),
            "{error:#}"
        );
        let error = request(&["https://example.com/file", "--into", "dest"])
            .err()
            .unwrap();
        assert!(
            format!("{error:#}").contains("HTTP(S) URLs cannot be moved"),
            "{error:#}"
        );
    }
}
