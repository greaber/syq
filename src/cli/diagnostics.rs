//! Explain rejected arguments without changing what the native commands accept.
use super::{native_basename, parse_native_endpoint, Location};
use crate::transfer::shell_word;
use clap::error::{ContextKind, ContextValue, ErrorKind};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

pub(super) const RESULTS_HINT: &str = "Write NDJSON to stdout with --results-fd 1 or to a new file with --results FILE. --results=- creates a file named \"-\". For a separate stream use --results-fd 3 3>run.ndjson.";
const REMOVE_TREE_HINT: &str = "Choose what to remove. Both commands are previews.
    syq rm -nv --src-dir DIR  # Remove the directory and its contents
    syq rm -nv --srcs-in DIR  # Empty it and keep the directory";

/// Leave classification to clap. Option values and paths after `--` can
/// legitimately have the same spelling as an unsupported option. Return
/// errors to callers that parse approval requests without exiting.
pub(super) fn parse(
    command: &mut clap::Command,
    argv: &[OsString],
) -> Result<clap::ArgMatches, clap::Error> {
    let name = OsString::from(command.get_name());
    command
        .try_get_matches_from_mut(std::iter::once(name).chain(argv.iter().cloned()))
        .map_err(|mut error| {
            if error.kind() != ErrorKind::UnknownArgument {
                return error;
            }
            let Some(ContextValue::String(argument)) = error.get(ContextKind::InvalidArg) else {
                return error;
            };
            let name = command.get_name();
            let hint = if let Some((word, hint)) = dash_path(name, argument, argv) {
                error.insert(ContextKind::InvalidArg, ContextValue::String(word));
                hint
            } else if let Some(hint) = suggestion(name, argument, argv) {
                hint
            } else {
                // In particular, keep clap's spelling corrections for typos.
                return error;
            };
            error.remove(ContextKind::SuggestedArg);
            error.insert(
                ContextKind::Suggested,
                ContextValue::StyledStrs(vec![hint.into()]),
            );
            error
        })
}

// For a short option clap names only the rejected letter. Recover the
// word before deciding whether -r means recursion or e.g. -receipt.
fn dash_path(command: &str, argument: &str, argv: &[OsString]) -> Option<(String, String)> {
    if !matches!(command, "syq cp" | "syq mv" | "syq rm" | "syq map") {
        return None;
    }
    let letter = argument.strip_prefix('-').filter(|s| s.len() == 1)?;
    let index = argv.iter().position(|word| {
        word.to_str()
            .and_then(|s| s.strip_prefix('-'))
            .is_some_and(|s| s.trim_start_matches(['n', 'q', 'v']).starts_with(letter))
    })?;
    let word = argv[index].to_str()?;
    let quoted = shell_word(word.as_bytes())?;
    if let Some(option) = index.checked_sub(1).and_then(|i| argv[i].to_str()) {
        if option == "--mapping" || super::attached_value_option(option.as_bytes()) {
            let option = if option == "-C" { "--cwd" } else { option };
            return Some((
                word.into(),
                format!("For a value starting with a dash, use {option}={quoted}"),
            ));
        }
    }
    let letters = &word[1..];
    if command == "syq rm"
        && letters.contains(['r', 'R'])
        && letters.chars().all(|c| "fnqvrR".contains(c))
    {
        return Some((word.into(), REMOVE_TREE_HINT.into()));
    }
    if command == "syq cp" && letters.chars().all(|c| "afhLnpqruvRz".contains(c)) {
        if letters.contains('a') {
            return None;
        }
        if letters.contains('f') {
            return Some((word.into(), "Directories copy recursively. By default syq updates files that differ. Preview with -nv and choose how to handle existing files with --if-exists.".into()));
        }
        if letters.contains('p') {
            return Some((word.into(), "Directories copy recursively. Use --copy-metadata to choose which permissions, times and other attributes to preserve.".into()));
        }
    }
    if letters.len() == 1 || letters.chars().all(|c| "afhLnpqruvRz".contains(c)) {
        return None;
    }
    Some((
        word.into(),
        format!("For a filename starting with a dash, use ./{quoted} or --src={quoted}"),
    ))
}

fn suggestion(command: &str, argument: &str, argv: &[OsString]) -> Option<String> {
    let tip = match (command, argument) {
        ("syq cp", "-r" | "-R" | "--recursive") => "Directories copy recursively by default. Use --srcs-in DIR for just the contents.",
        ("syq mv", "-r" | "-R" | "--recursive") => "Directories move recursively by default.",
        ("syq rm", "--recursive") => REMOVE_TREE_HINT,
        ("syq rm", "-f") => "Preview removal with syq rm -nv FILE. Use --src-dir DIR to include a directory and its contents.",
        ("syq cp", "-u") => "To leave newer destination files in place, use --if-exists update-if-older.",
        ("syq cp", "-L") => "To copy what source symlinks point to, use --follow-src.",
        ("syq cp", "-a" | "--archive") => "Directories copy recursively. Use --copy-metadata to choose metadata or syq rsync -a for rsync archive mode, which preserves different metadata.",
        ("syq cp", "--no-clobber") => "Use --if-exists keep to skip existing files or --as-new PATH to fail if that name exists. -n previews the copy.",
        ("syq cp", "--resume") => "Rerun the same ordinary copy to resume. A -new destination or --if-exists error can refuse files the first run created.",
        ("syq cp", "--verify") => "To check an existing copy, run syq diff project --into backup --compare hash. To check data in transit, add --integrity-checking transfer=blake3 to syq cp.",
        ("syq cp", "--delete") => "Preview with syq cp project --into backup --prune -nv. After a successful copy, --prune deletes extras inside backup/project.",
        ("syq cp", "--exclude" | "--exclude-from") => "Use --ignore '*.tmp' or --ignore-from FILE. Patterns use gitignore syntax relative to each selected directory.",
        ("syq cp" | "syq mv" | "syq rm" | "syq clean-partials", "--json") => RESULTS_HINT,
        ("syq ls" | "syq find", "-a" | "--all") => "Dotfiles are already included. Use syq ls -l for types, readable sizes and UTC times. -h shows help.",
        ("syq ls" | "syq find", "--from") => return Some(format!("List a server with {command} --on server or a bucket with {command} --on s3://bucket.")),
        ("syq cp", "--hash") => "use --compare hash to compare existing files by BLAKE3",
        ("syq cp", "--only-new") => "--only-new is not a syq cp option; use --if-exists=keep to leave existing files unchanged",
        ("syq cp", "--skip-newer") => "--skip-newer is not a syq cp option; use --if-exists=update-if-older to keep newer destination files",
        ("syq cp", "--preserve") if argv.iter().any(|arg| arg == "--preserve=-mtime")
            || argv.windows(2).any(|args| args[0] == "--preserve" && args[1] == "-mtime") =>
            "--preserve=-mtime is not a syq cp option; creating or updating file contents sets the source timestamp and cannot be disabled",
        ("syq cp", "--preserve") => "--preserve is not a syq cp option; use --copy-metadata to select source metadata to apply, including on unchanged files",
        ("syq cp", "--tcp-plain") => "--tcp-plain is not a syq cp option; use --no-tcp-encryption for unencrypted TCP data connections on trusted networks",
        ("syq cp", "--receiver-receipt") => "--receiver-receipt is not a syq cp option; per-file hashes are no longer reported. Copies through an enrolled receiver always check the destination's own reports, and --results FILE saves them",
        _ => return None,
    };
    Some(tip.into())
}

// Only rewrite a pair of plain positional arguments. Reconstructing a
// more complex command could drop a filter, a base, or an overwrite policy.
fn preview_paths(argv: &[OsString], sources: &[Location]) -> Option<(String, String, String)> {
    let [src, dst] = sources else { return None };
    if argv.len() != 2 || argv.iter().any(|arg| arg.as_bytes().starts_with(b"-")) {
        return None;
    }
    let name = native_basename(&src.path)?;
    Some((
        shell_word(&src.path)?,
        shell_word(&dst.path)?,
        shell_word(&crate::fsops::join(&dst.path, name))?,
    ))
}

pub(super) fn placement(verb: &str, argv: &[OsString], sources: &[Location]) -> anyhow::Error {
    let action = if verb == "mv" { "move" } else { "copy" };
    if let Some((source, target, inside)) = preview_paths(argv, sources) {
        return anyhow::anyhow!(
            "choose where to {action} {source}. Both commands are previews.
  syq {verb} {source} --into {target} -nv  → {inside}
  syq {verb} {source} --as {target} -nv    → {target}
Directories {action} recursively."
        );
    }
    if sources.iter().any(Location::copies_contents) {
        anyhow::anyhow!("choose the destination directory with --into DIR. Preview with -nv")
    } else {
        anyhow::anyhow!(
            "choose where to {action} with --into DIR to keep the source names, or --as PATH to give one source an exact name. Preview with syq {verb} project --into backup -nv"
        )
    }
}

pub(super) fn endpoint(error: anyhow::Error, spec: Option<&str>, source: bool) -> anyhow::Error {
    let Some((host, path)) = spec.and_then(|s| s.rsplit_once(':')) else {
        return error;
    };
    if host.is_empty()
        || host.starts_with('@')
        || path.starts_with("//")
        || path.bytes().all(|c| c.is_ascii_digit())
        || parse_native_endpoint(Some(host)).is_err()
    {
        return error;
    }
    let separator = if path.starts_with('-') { "=" } else { " " };
    let (Some(host), Some(path)) = (shell_word(host.as_bytes()), shell_word(path.as_bytes()))
    else {
        return error;
    };
    if source {
        anyhow::anyhow!("--from takes an SSH host and optional port. Please pass paths separately. Select the path with --from {host} --src{separator}{path} or use --cwd{separator}{path} as the base for other sources.")
    } else {
        anyhow::anyhow!("--to takes an SSH host and optional port. For a directory on that host use --to {host} --into{separator}{path}")
    }
}
