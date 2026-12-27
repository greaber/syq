//! Help presentation built from the same commands used for parsing/completion.
use clap::{Arg, ArgAction, Command};

/// Short and long flag spellings intentionally select the same view. Only
/// --help-all expands the reference; hide_short_help never hides completion.
pub(crate) fn configure(command: Command) -> Command {
    let name = command.get_name().to_owned();
    configure_at(command, &name)
}

fn advanced_description(path: &str) -> Option<&'static str> {
    match path {
        "syq map" => Some("Print source-to-destination mappings as NDJSON"),
        "syq receiver" => Some("Manage restricted copying on server accounts"),
        "syq receiver enroll" => Some("Manually enroll or refresh a server account"),
        "syq persist destinations" => Some("On a server, list or release receiving names"),
        "syq persist receive wait" | "syq persist destinations wait" => {
            Some("Wait for a connection with a deadline")
        }
        "syq completion cache" => Some("Inspect or clear cached endpoint suggestions"),
        _ => None,
    }
}

fn configure_at(mut command: Command, path: &str) -> Command {
    for child in command.get_subcommands_mut() {
        *child = configure_at(child.clone(), &format!("{path} {}", child.get_name()));
    }
    // Keep every public command discoverable. Advanced commands get a brief
    // label here; long help retains their full description.
    if let Some(brief) = advanced_description(path) {
        if command.get_long_about().is_none() {
            if let Some(about) = command.get_about().cloned() {
                command = command.long_about(about);
            }
        }
        command = command.about(format!("Advanced: {brief}"));
    }
    // Filesystem commands are classified below. On the management commands,
    // required operands stay visible and only everyday options enter short help.
    if !matches!(
        path,
        "syq cp"
            | "syq mv"
            | "syq rm"
            | "syq clean-partials"
            | "syq map"
            | "syq diff"
            | "syq manifest create"
            | "syq manifest verify"
            | "syq find"
            | "syq ls"
            | "syq rsync"
    ) {
        command = command.mut_args(|arg| {
            let common = arg.is_positional()
                || arg.is_required_set()
                || matches!(arg.get_id().as_str(), "help" | "version" | "self_update")
                || match path {
                    "syq exec" => matches!(arg.get_id().as_str(), "on" | "cwd"),
                    "syq persist connect" => arg.get_id() == "timeout",
                    "syq persist auth-from" => matches!(arg.get_id().as_str(), "host" | "reset"),
                    "syq persist receive on" => matches!(
                        arg.get_id().as_str(),
                        "auto_approve_root"
                            | "no_auto_approve_root"
                            | "connection"
                            | "all_connections"
                            | "notifications"
                            | "name"
                            | "cwd"
                            | "auto_cwd"
                            | "root"
                            | "no_root"
                    ),
                    "syq persist receive off" | "syq persist receive status" => {
                        arg.get_id() == "name"
                    }
                    "syq persist receive pending" => {
                        matches!(arg.get_id().as_str(), "wait" | "timeout")
                    }
                    "syq persist receive wait" | "syq persist destinations wait" => {
                        matches!(arg.get_id().as_str(), "timeout" | "name")
                    }
                    "syq doctor" => matches!(arg.get_id().as_str(), "path" | "json"),
                    "syq job run" => {
                        matches!(arg.get_id().as_str(), "cwd" | "name" | "terminal")
                    }
                    "syq job list" => arg.get_id() == "json",
                    "syq job log" => arg.get_id() == "follow",
                    _ => false,
                };
            arg.hide_short_help(!common)
        });
    }
    let has_commands = command.get_subcommands().any(|child| !child.is_hide_set());
    let more = if has_commands {
        "All commands, options, and details"
    } else {
        "All options and details"
    };
    // Clap's command list always uses the brief `about`, even in long help.
    // Expand advanced descriptions in the long footer using the same metadata.
    let mut details = String::new();
    for child in command
        .get_subcommands()
        .filter(|child| !child.is_hide_set())
    {
        if advanced_description(&format!("{path} {}", child.get_name())).is_some() {
            if let Some(about) = child.get_long_about() {
                if details.is_empty() {
                    details.push_str("Advanced commands:\n");
                }
                details.push_str(&format!("  {path} {}: {about}\n\n", child.get_name()));
            }
        }
    }
    if let Some((_, variable)) = crate::cli::EnvironmentOptions::VARIABLES
        .iter()
        .find(|(command, _)| format!("syq {command}") == path)
    {
        details.push_str(&format!(
            "Environment: {variable} holds extra arguments, inserted before those on the command line.\n\n"
        ));
    }
    details.push_str("Documentation: https://greaber.github.io/syq/");
    let rsync = path == "syq rsync";
    command = command.disable_help_flag(true);
    let mut help = Arg::new("help")
        .long("help")
        .action(ArgAction::HelpShort)
        .help("Show common usage and options")
        .help_heading("Help and version");
    if !rsync {
        help = help.short('h');
    }
    if command.get_arguments().any(|arg| arg.get_id() == "help") {
        command = command.mut_arg("help", |_| help);
    } else {
        command = command.arg(help);
    }
    if command.get_version().is_some() {
        command = command.disable_version_flag(true);
        let version = Arg::new("version")
            .short('V')
            .long("version")
            .action(ArgAction::Version)
            .help("Print version")
            .help_heading("Help and version");
        command = if command.get_arguments().any(|arg| arg.get_id() == "version") {
            command.mut_arg("version", |_| version)
        } else {
            command.arg(version)
        };
    }
    command
        .arg(
            Arg::new("help_all")
                .long("help-all")
                .action(ArgAction::HelpLong)
                .help("Show all options and details")
                .help_heading("Help and version"),
        )
        .after_help(format!("{more}: {path} --help-all"))
        .after_long_help(details)
}

// The examples and their effects fit together on a typical terminal. Keep
// the complete, grouped option reference in clap's long help.
const COPY_HELP: &str = "\
Local copies need --into or --as. A trailing slash
does not change placement. Directories copy recursively.
  syq cp project --into backup -nv        → backup/project
  syq cp --srcs-in project --into backup  → contents only
  syq cp report.txt --as final.txt        → final.txt
  syq cp project --to nas --into backup
  syq cp --from nas backup/project --into restore

  -n, --dry-run     Preview. Remote setup may install syq.
  -v, --verbose     List paths. Try -nv to see the plan.
  --results FILE    New NDJSON file even in a preview.
  --results-fd 1    NDJSON on stdout. Messages on stderr.
  --compare hash    Check contents. Default is size + mtime.
  --if-exists keep  Skip existing files. Default is update.
  --ignore PATTERN  Skip matches. See also --ignore-from.
  --where EXPR      Filter files, keeping directories.
  --prune           Delete extras after a successful copy.
  --max-delete N    Block all pruning above N removals.
  --follow-src      Follow symlinks in source paths.
  --no-progress     Hide the progress bar.
Rerun a normal copy to resume. More in syq cp --help-all.";

const MOVE_HELP: &str = "\
Local moves need --into or --as. Preview with -nv.
  syq mv project --into backup -nv        → backup/project
  syq mv report.txt --as final.txt        → final.txt
  syq mv project --to nas --into backup

On one local filesystem, syq renames each source, and
replaces existing files. To merge directories, or move
elsewhere, it copies first and removes the sources only
after that whole copy succeeds.

  -n, --dry-run      Preview. Remote setup may install syq.
  -v, --verbose      List paths.
  --if-exists error  Refuse an existing file.

All options and examples: syq mv --help-all";

/// Unclassified public options remain visible in the complete reference.
pub(crate) fn filesystem(command: Command) -> Command {
    // `syq mv` takes the copy options, so it shares their presentation.
    let cp = matches!(command.get_name(), "syq cp" | "syq mv");
    let rsync = command.get_name() == "syq rsync";
    let map = command.get_name() == "syq map";
    let clean = command.get_name() == "syq clean-partials";
    let removal = command.get_name() == "syq rm";
    let rm = removal || clean;
    let find = matches!(command.get_name(), "syq find" | "syq ls");
    let command = command.mut_args(|arg| {
        if arg.is_hide_set() {
            return arg;
        }
        let id_owned = arg.get_id().to_string();
        let id = id_owned.as_str();
        if find {
            let (common, heading) = find_heading(id);
            return arg.hide_short_help(!common).help_heading(heading);
        }
        let common = if rsync {
            matches!(
                id,
                "paths"
                    | "archive"
                    | "dry_run"
                    | "verbose"
                    | "quiet"
                    | "checksum"
                    | "ignore"
                    | "exclude"
                    | "delete"
                    | "bwlimit"
                    | "no_progress"
                    | "help"
                    | "version"
            )
        } else {
            matches!(
                id,
                "sources"
                    | "src_fd"
                    | "as_fd"
                    | "srcs_in"
                    | "from"
                    | "cwd"
                    | "to"
                    | "into"
                    | "as"
                    | "dry_run"
                    | "verbose"
                    | "quiet"
                    | "ignore"
                    | "copy_metadata"
                    | "if_exists"
                    | "compare"
                    | "bwlimit"
                    | "no_progress"
                    | "follow"
                    | "follow_src"
                    | "follow_dst"
                    | "prune"
                    | "help"
                    | "version"
            ) || (map && id == "include")
                || (rm && id == "root")
                || (clean && matches!(id, "trees" | "on"))
        };
        let heading = if cp {
            copy_heading(id).0
        } else {
            match id {
                "trees" | "on" | "paths" | "from" | "cwd" | "root" | "follow" | "follow_src"
                | "src_fd" | "relative" => "Sources and selection",
                id if crate::cli::source_selector(id).is_some() => "Sources and selection",
                "to" | "follow_dst" | "as_fd" => "Destination placement",
                id if crate::cli::placement_option(id).is_some() => "Destination placement",
                "results" | "results_fd" | "progress" | "no_progress" | "stats" => {
                    "Progress and results"
                }
                "include" if map => "Output fields",
                "s3_endpoint"
                | "s3_region"
                | "s3_profile"
                | "s3_header"
                | "s3_write_header"
                | "s3_directory_markers"
                | "s3_retries"
                | "s3_all_versions"
                | "s3_version_id"
                    if map || rm =>
                {
                    "Object storage"
                }
                "resource_limits_arg" => "Resource limits",
                "integrity_checking_arg" | "compare" => "Integrity checking",
                "performance_tuning" | "block_size" | "whole_file" | "no_whole_file" => {
                    "Performance tuning"
                }
                "auth_from" | "rsh" | "syq_path" | "no_bootstrap" | "no_tcp" | "no_udp"
                | "no_tcp_encryption" | "tcp_ports" | "tcp_congestion" | "pscope" | "compress"
                | "no_compress" => "SSH and transport",
                "data_via" | "link" => "Data path",
                "coordinate_at"
                | "detach"
                | "peer_auth"
                | "receiver_max_entries"
                | "receiver_max_bytes" => "Remote-to-remote transfers",
                "help" | "version" => "Help and version",
                "dry_run" | "verbose" | "quiet" | "itemize_changes" => "Preview and output",
                _ => "Copy policy and filtering",
            }
        };
        let mut arg = arg.hide_short_help(!common).help_heading(heading);
        // Keep detailed rsync semantics in the full reference.
        if rsync && matches!(id, "ignore" | "delete") {
            if arg.get_long_help().is_none() {
                if let Some(help) = arg.get_help().cloned() {
                    arg = arg.long_help(help);
                }
            }
            arg = arg.help(if id == "ignore" {
                "Skip paths matching a gitignore-style pattern (repeatable)"
            } else {
                "Remove destination-only paths after copying; ignored paths stay protected"
            });
        }
        // Shared parser fields need command-specific explanations.
        if removal {
            if let Some((_, help)) = REMOVAL_SELECTION_HELP.iter().find(|(name, _)| *name == id) {
                arg = arg.help(*help).long_help(None::<&'static str>);
            }
        }
        if rm && id == "verbose" {
            arg = arg.help("List removed paths, escaping control characters");
        } else if rm && id == "performance_tuning" {
            // Removal accepts only its own concurrency key, never the copy keys.
            arg = arg.long_help(if clean {
                "Fix the number of filesystem removal workers, which syq otherwise adjusts as it runs: workers=N, 1..65536. Leave it unset unless you are investigating a performance problem."
            } else {
                "Fix removal concurrency, which syq otherwise adjusts as it runs. Keys:\n\nworkers=N: filesystem removal workers, 1..65536.\ns3-requests=N: simultaneous S3 delete requests, 1..65536.\n\nLeave it unset unless you are investigating a performance problem."
            });
        } else if id == "verbose" && !map {
            arg = arg.help("List files with -v; show connection details with -vv");
        }
        arg
    });
    // Clap emits custom headings in argument insertion order.
    let command = if cp {
        let mut args: Vec<_> = command.get_arguments().cloned().collect();
        args.sort_by_key(|arg| copy_heading(arg.get_id().as_str()).1);
        let mut args = args.into_iter();
        command.mut_args(|_| args.next().expect("one entry per argument"))
    } else {
        command
    };
    let command = configure(command);
    match command.get_name() {
        "syq cp" | "syq mv" => {
            let guide = if command.get_name() == "syq cp" {
                COPY_HELP
            } else {
                MOVE_HELP
            };
            command
                .about(None::<&'static str>)
                .mut_args(|arg| arg.hide_short_help(true))
                .after_help(guide)
        }
        _ => command,
    }
}

/// `syq rm` shares the copy selection options; this is what they mean there.
pub(crate) const REMOVAL_SELECTION_HELP: &[(&str, &str)] = &[
    ("cwd", "Resolve relative paths from DIR on the removal endpoint"),
    ("root", "Confine resolution and removal beneath DIR"),
    ("follow", "Like --follow-src; also follow symlinks in the --results path"),
    (
        "follow_src",
        "Follow symlinks in --cwd, --root, and the parent directories of selected paths; a selected symlink itself is always removed as a link",
    ),
    ("src", "Select a non-directory object (repeatable)"),
    (
        "srcs_in",
        "Recursively select a directory's contents, keeping the directory (repeatable)",
    ),
    ("src_non_dir", "Select a non-directory object (repeatable)"),
    ("src_dir", "Select a directory tree (repeatable)"),
    ("src_non_dirs", "Select several non-directory objects"),
    ("src_dirs", "Select several directory trees"),
    ("srcs", "Select several non-directory objects"),
    ("sources", "Selected objects (shorthand for --src)"),
];

/// Whether a `find` or `ls` option is in short help, and its heading.
fn find_heading(id: &str) -> (bool, &'static str) {
    match id {
        "paths" | "on" | "cwd" => (true, "What to list"),
        "root" | "follow" | "follow_src" => (false, "What to list"),
        "depth" | "sort" | "limit" | "where_expression" | "ignore" => (true, "Selection"),
        "ignore_from" | "ignore_from_fd" => (false, "Selection"),
        "long" | "json" | "null" => (true, "Output"),
        "include" => (false, "Output"),
        "s3_endpoint" | "s3_region" | "s3_profile" | "s3_header" | "s3_retries" => {
            (false, "Object storage")
        }
        "auth_from" | "rsh" | "syq_path" | "no_bootstrap" | "pscope" => {
            (false, "SSH and transport")
        }
        "performance_tuning" => (false, "Performance tuning"),
        "help" | "version" => (true, "Help and version"),
        _ => (false, "Other options"),
    }
}

/// Group copy options by the decisions a user makes, independently of parser layout.
fn copy_heading(id: &str) -> (&'static str, usize) {
    match id {
        "src_fd" | "from" | "cwd" | "root" | "ignore" | "ignore_from" | "ignore_from_fd"
        | "min_size" | "max_size" | "where_expression" => ("Sources and filtering", 0),
        id if crate::cli::source_selector(id).is_some() => ("Sources and filtering", 0),
        "to" | "as_fd" | "mapping" | "mapping_fd" => ("Destination and mapping", 1),
        id if crate::cli::placement_option(id).is_some() => ("Destination and mapping", 1),
        "if_exists" | "ignore_existing" | "existing" | "update" | "copy_if" | "in_place"
        | "prune" | "prune_before" | "max_delete" => ("Updates and deletion", 2),
        "copy_metadata" | "widen_dirs" | "sparse" | "open_noatime" | "follow" | "follow_src"
        | "follow_dst" => ("Metadata and symlinks", 3),
        "integrity_checking_arg" | "compare" | "hash_or_copy" => ("Verification", 4),
        "auth_from"
        | "rsh"
        | "syq_path"
        | "no_bootstrap"
        | "no_tcp"
        | "no_udp"
        | "no_tcp_encryption"
        | "tcp_ports"
        | "tcp_congestion"
        | "pscope"
        | "no_compress"
        | "data_via"
        | "link"
        | "coordinate_at"
        | "detach"
        | "peer_auth"
        | "receiver_max_entries"
        | "receiver_max_bytes" => ("Connections and remote execution", 5),
        "s3_endpoint"
        | "s3_region"
        | "s3_profile"
        | "s3_header"
        | "s3_write_header"
        | "s3_directory_markers"
        | "s3_retries"
        | "s3_version_id" => ("S3 connection settings", 6),
        "performance_tuning"
        | "resource_limits_arg"
        | "transfer_strategy"
        | "link_dest"
        | "dedupe" => ("Performance and resource limits", 7),
        "dry_run" | "verbose" | "quiet" | "results" | "results_fd" | "progress" | "no_progress"
        | "stats" => ("Preview, progress, and results", 8),
        "help" | "version" => ("Help and version", 9),
        _ => ("Other options", 10),
    }
}

pub(crate) fn root() -> Command {
    configure(Command::new("syq")
        .about("Copy files and directories locally, over SSH, or with S3")
        .override_usage("syq [--version-is EXPR] [--use-version VERSION] <COMMAND> [OPTIONS]\n       syq --self-update")
        .before_help("Examples:\n  syq cp project --into backup -nv\n  syq cp project --into backup\n  syq ls -l backup/project\n  syq diff project --into backup --compare hash\n  syq cp project --to nas --into backup\n  syq rsync -avhn project/ backup/")
        .arg(Arg::new("version").short('V').long("version").action(ArgAction::Version).help("Print version"))
        .version(crate::identity::version())
        .arg(Arg::new("version_is").long("version-is").value_name("EXPR")
            .help("Stop unless the syq you invoked matches EXPR (before the command and other options)")
            .long_help("Stop with an error, before doing anything else, unless the syq you invoked matches EXPR. Bare x.y.z means exactly that version; operators: == != < <= > >=. Commas mean AND; | means OR, with AND binding more tightly. Quote expressions in the shell. Development builds always fail the check. Put --version-is and --use-version before the command, in either order."))
        .arg(Arg::new("use_version").long("use-version").value_name("VERSION")
            .help("Run an exact official release, downloading it if needed (before the command and other options)"))
        .arg(Arg::new("self_update").long("self-update").action(ArgAction::SetTrue)
            .help("Install the newest signed release (standalone installs); Homebrew: brew upgrade syq"))
        .disable_help_subcommand(true)
        .subcommand(Command::new("cp").about("Copy files and directories, optionally removing destination-only files"))
        .subcommand(Command::new("mv").about("Move files and directories: rename them, or copy them and remove the sources"))
        .subcommand(Command::new("ssh").about("Open an SSH shell or run a command, using your own or approved SSH access"))
        .subcommand(Command::new("exec").about("From a server, run a command on a receiving machine after it approves"))
        .subcommand(Command::new("job").about("Run commands that go on without you, on servers or here, and follow and stop them"))
        .subcommand(Command::new("rm").about("Remove selected files and directory trees"))
        .subcommand(Command::new("clean-partials").about("Delete partial files that interrupted syq copies left in directory trees"))
        .subcommand(Command::new("diff").about("Compare two files or directory trees"))
        .subcommand(Command::new("manifest").about("Create or verify a portable file manifest"))
        .subcommand(Command::new("find").about("List files and directories beneath paths, locally, over SSH, or in S3"))
        .subcommand(Command::new("ls").about("List the entries directly in a directory (find --depth 1)"))
        .subcommand(Command::new("map").about("Print source-to-destination mappings as NDJSON"))
        .subcommand(Command::new("rsync").about("Copy using rsync-compatible syntax"))
        .subcommand(Command::new("persist").about("Keep SSH connections open, and receive files and requests from connected servers"))
        .subcommand(Command::new("completion").about("Generate shell completion and manage cached endpoint suggestions"))
        .subcommand(Command::new("tuning-cache").about("Inspect and clear local transfer tuning history"))
        .subcommand(Command::new("receiver").about("Set up, list, or revoke restricted copying on server accounts"))
        .subcommand(Command::new("doctor").about("Check how this machine is set up for syq: limits, SSH, caches, and filesystems"))
        .subcommand(Command::new("help").about("Show help for a command, e.g. syq help cp")))
}

/// Keep inspection commands out of common help without hiding completion.
pub(crate) fn root_for_help(full: bool) -> Command {
    root().mut_subcommand("tuning-cache", |command| command.hide(!full))
}

pub(crate) fn lifecycle() -> Command {
    configure(Command::new("syq")
        .about("Install the newest signed syq release")
        .override_usage("syq --self-update")
        .before_help("Standalone (curl installer) installs: syq --self-update\nHomebrew installs: brew upgrade syq\nPython package installs: upgrade the syq package with pip, uv, or pipx.\nSource builds: rebuild or reinstall.\n\nStandalone and Homebrew installs show new-version reminders at most daily after\nsuccessful filesystem commands when stderr is a terminal and quiet mode is off.\nSet SYQ_NO_UPDATE_CHECK or DO_NOT_TRACK to disable reminders; explicit self-update still works.\nUpdates verify signed release metadata and never install as a side effect of copying.")
        .arg(Arg::new("self_update").long("self-update").action(ArgAction::SetTrue).exclusive(true)
            .help("Update the executable registered by the standalone installer"))
        .arg(Arg::new("register_standalone_install").long("register-standalone-install")
            .action(ArgAction::SetTrue).exclusive(true).hide(true)))
        .after_help("All options and details: syq --self-update --help-all")
}

/// Receiver management shares a parser-backed help surface with other commands.
pub(crate) fn receiver() -> Command {
    let via = || {
        Arg::new("via")
            .long("via")
            .value_name("ENDPOINT")
            .help("Retry through this SSH jump host if the connection along your SSH configuration's route fails")
    };
    configure(
        Command::new("syq receiver")
            .about("Manage restricted copying on server accounts")
            .long_about("Manage restricted copying, which lets another server copy files into a server account without getting a login there; this machine authorizes each copy. Each account set up for it is an enrollment.")
            .subcommand_required(true)
            .subcommand(
                Command::new("enroll")
                    .about("Set up restricted copying on a server account, or refresh it")
                    .before_help("Copies normally enroll accounts automatically. Use this command for manual setup or refresh.")
                    .long_about("Set up restricted copying on a server account, or refresh it. Copies normally enroll accounts automatically. Use this command for manual setup, to refresh the account's receiver after changing syq builds, or to trust the login key you use now.")
                    .arg(
                        Arg::new("account")
                            .required(true)
                            .value_name("[USER@]HOST")
                            .help("Server account, e.g. alice@nas"),
                    )
                    .arg(via()),
            )
            .subcommand(Command::new("list").about("List this machine's enrollments: active, pending, and any this syq cannot use"))
            .subcommand(
                Command::new("revoke")
                    .about("Stop an enrollment's active copies and remove it from both machines")
                    .arg(
                        Arg::new("id")
                            .required(true)
                            .value_name("ENROLLMENT-ID")
                            .help("Enrollment ID printed by syq receiver list"),
                    )
                    .arg(via()),
            ),
    )
}

/// Only the explicit `syq help ...` route uses this topic lookup. Transfer
/// operands are never searched for help-like strings.
pub(crate) fn show_topic(topics: &[std::ffi::OsString]) -> anyhow::Result<()> {
    let mut topics = topics
        .iter()
        .map(|s| {
            s.to_str()
                .ok_or_else(|| anyhow::anyhow!("help topic is not UTF-8"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let full = matches!(topics.last(), Some(&"--help-all"));
    if full || matches!(topics.last(), Some(&"--help" | &"-h")) {
        topics.pop();
    }
    let mut command = match topics.first().copied() {
        None => root_for_help(full),
        Some("ssh") => crate::destination::ssh::command_for_help(),
        Some("exec") => crate::destination::exec::command_for_help(),
        Some("persist") => crate::persistence::command_for_help(),
        Some("completion") => crate::completion::command_for_help(),
        Some("receiver") => receiver(),
        Some("tuning-cache") => crate::tune::history::command_for_help(),
        Some("doctor") => crate::doctor::command_for_help(),
        Some("job") => crate::job::front::command_for_help(),
        Some("--self-update") => lifecycle(),
        Some(name) => crate::cli::command_for_completion(name)
            .ok_or_else(|| anyhow::anyhow!("unknown help topic {name:?}"))?,
    };
    for topic in topics.iter().skip(1) {
        let parent = command
            .get_bin_name()
            .unwrap_or(command.get_name())
            .to_owned();
        command = command
            .find_subcommand(topic)
            .filter(|child| !child.is_hide_set())
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("unknown help topic {topic:?}"))?
            .bin_name(format!("{parent} {topic}"));
    }
    let printed = if full {
        command.print_long_help()
    } else {
        command.print_help()
    };
    // As other command output: quiet for a closed stdout, and otherwise
    // reported once, failing the command when it exits.
    if let Err(error) = printed {
        crate::output::command_stdout_failed(&error);
    }
    Ok(())
}
