//! A server's copy, forward, or storage request carries the syq command that
//! produced it. The receiving machine parses that command itself and derives the
//! request it would authorize, so the approval prompt can show the command and
//! still mean exactly what is enforced. Both machines run the same build.
use anyhow::{Context, Result};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

/// The longest command an approval carries, counting a terminator for each
/// argument. It bounds a copy on an approval to as many named sources as
/// fit, which `docs/copy-files.md` states, and keeps a hostile request cheap
/// to reject.
pub(crate) const MAX_COMMAND_BYTES: usize = 256 * 1024;

fn command_bytes(command: &[Vec<u8>]) -> usize {
    command.iter().map(|arg| arg.len() + 1).sum()
}

/// The requesting process's public command line, after options taken from the
/// environment, without the program name.
pub(crate) fn current() -> Result<Vec<Vec<u8>>> {
    Ok(crate::destination::handoff::command_line()?
        .iter()
        .skip(1)
        .map(|arg| arg.as_bytes().to_vec())
        .collect())
}

/// This process's command for a copy's approval, refused with advice before
/// anything is asked when an approval cannot carry it.
pub(crate) fn copy_command(args: &crate::cli::Args) -> Result<Vec<Vec<u8>>> {
    let command = current()?;
    ensure_command_fits(&command, args.native.locations.len().saturating_sub(1))?;
    Ok(command)
}

fn ensure_command_fits(command: &[Vec<u8>], sources: usize) -> Result<()> {
    let length = command_bytes(command);
    anyhow::ensure!(
        length <= MAX_COMMAND_BYTES,
        "this copy names {sources} sources, which make its command {} KiB, more than the {} KiB its approval can carry; {}",
        length.div_ceil(1024),
        MAX_COMMAND_BYTES / 1024,
        crate::fsops::FEWER_SOURCES
    );
    Ok(())
}

/// Parse a requesting command without reading its input files, descriptors,
/// this machine's filesystem, or its environment options.
pub(crate) fn parse(command: &[Vec<u8>]) -> Result<crate::cli::Args> {
    parse_with(command, crate::cli::SourceProbe::AssumeFiles)
}

fn parse_with(command: &[Vec<u8>], sources: crate::cli::SourceProbe) -> Result<crate::cli::Args> {
    anyhow::ensure!(
        command_bytes(command) <= MAX_COMMAND_BYTES,
        "requesting command is too long"
    );
    let argv: Vec<OsString> = command
        .iter()
        .map(|arg| OsString::from_vec(arg.clone()))
        .collect();
    let mut args = crate::cli::Args::parse_requesting_command(&argv, sources)
        .map_err(|error| anyhow::anyhow!("{error:#}"))
        .context("cannot parse the requesting command")?;
    args.normalize();
    Ok(args)
}

fn ensure_same<T: serde::Serialize>(requested: &T, derived: &T) -> Result<()> {
    anyhow::ensure!(
        serde_json::to_value(requested)? == serde_json::to_value(derived)?,
        "the request does not match the command that produced it"
    );
    Ok(())
}

/// Parse `command` and check it as `check_receiving_command` does.
#[cfg(test)]
pub(crate) fn receiving_command(command: &[Vec<u8>], receiver: &str) -> Result<crate::cli::Args> {
    let args = parse(command)?;
    check_receiving_command(&args, receiver)?;
    Ok(args)
}

/// Check `args`, the copy a server asks this machine, the receiving machine
/// `receiver`, to approve: a `syq cp` to `@receiver`. This machine derives
/// what the copy may do from the command (`directive::receiving_rules`). The
/// server supplies ignore rules and the mapping's digest, which this machine
/// does not check. Neither reaches beyond the scopes, policy and limits the
/// command states, and ignore rules only narrow a copy, but a mapping's
/// entries can also set the permissions and group of the files they list
/// without the matching copy option. The prompt warns of that
/// (`receive_approval::copy_warnings`).
pub(crate) fn check_receiving_command(args: &crate::cli::Args, receiver: &str) -> Result<()> {
    anyhow::ensure!(
        args.native.interface == crate::cli::Interface::NativeCp && args.storage.options.is_none(),
        "copy requests must come from syq cp"
    );
    let destination = args
        .native
        .locations
        .last()
        .context("copy destination missing")?;
    anyhow::ensure!(
        destination.host.as_deref() == Some(&format!("@{receiver}")),
        "the requesting command copies to a different destination"
    );
    crate::directive::check_receiving(args)
}

/// Validate the authorizer chosen on the requesting host. An omitted or `auto`
/// flag can select this registered receiving name without consulting this
/// machine's preferences; an explicit name must match the addressed receiver.
pub(crate) fn check_authorizer(args: &crate::cli::Args, receiver: &str) -> Result<()> {
    anyhow::ensure!(
        matches!(args.auth_from, crate::cli::AuthFrom::Auto)
            || matches!(&args.auth_from, crate::cli::AuthFrom::Provider(crate::auth_from::Provider::Return(name)) if name == receiver),
        "the requesting command authorizes from a different machine"
    );
    Ok(())
}

/// Validate the authorizer chosen on the requesting host when an SSH
/// authorization provider approves its copy. The command names the provider
/// by an address that only the requester's SSH configuration resolves, so
/// the provider cannot check it is the one named; an omitted or `auto` flag
/// can select it by a saved choice. It must not name a receiving machine or
/// the requester's own SSH access.
pub(crate) fn check_provider_authorizer(args: &crate::cli::Args) -> Result<()> {
    anyhow::ensure!(
        matches!(
            args.auth_from,
            crate::cli::AuthFrom::Auto
                | crate::cli::AuthFrom::Provider(crate::auth_from::Provider::Ssh { .. })
        ),
        "the requesting command authorizes from a different machine"
    );
    Ok(())
}

/// Storage authorization. The server may take the endpoint from its
/// environment when the command does not name one. A pathname source is a
/// stream upload when it is a pipe on the server, so either reading matches.
pub(crate) fn check_storage(
    command: &[Vec<u8>],
    request: &crate::s3::authorization::Request,
    receiver: &str,
) -> Result<()> {
    use crate::cli::SourceProbe;
    let files = check_storage_as(command, request, receiver, SourceProbe::AssumeFiles);
    if files.is_err()
        && check_storage_as(command, request, receiver, SourceProbe::AssumePipes).is_ok()
    {
        return Ok(());
    }
    files
}

fn check_storage_as(
    command: &[Vec<u8>],
    request: &crate::s3::authorization::Request,
    receiver: &str,
    sources: crate::cli::SourceProbe,
) -> Result<()> {
    let args = parse_with(command, sources)?;
    let options = args
        .storage
        .options
        .as_ref()
        .context("storage requests must name s3://")?;
    anyhow::ensure!(
        matches!(&args.auth_from, crate::cli::AuthFrom::Provider(crate::auth_from::Provider::Return(name)) if name == receiver),
        "the requesting command authorizes from a different machine"
    );
    let mut derived = match &args.streams.plan {
        Some(plan) => crate::s3::stream::authorization_request(
            &args,
            options,
            plan.key.as_deref().context("storage stream key missing")?,
            plan.placement.existence,
        ),
        None => crate::s3::authorization::request_for(&args, options)?,
    };
    if options.endpoint.is_none() {
        if let Some(endpoint) = &request.endpoint {
            crate::s3::validate_endpoint(endpoint)?;
        }
        derived.endpoint = request.endpoint.clone();
    }
    ensure_same(request, &derived)
}

/// Display text for one argument. Plain words stay as typed; anything else is
/// quoted with control, formatting, and invalid bytes escaped.
/// The requesting process's working directory, with its home directory
/// shortened to `~`. It travels with the command so the receiving machine can
/// show where relative source names resolve; that machine escapes it for
/// display like any other remote text.
pub(crate) fn current_directory() -> String {
    let cwd = std::env::current_dir()
        .map(|path| path.into_os_string().into_vec())
        .unwrap_or_default();
    String::from_utf8_lossy(&abbreviate_home(&cwd, std::env::var_os("HOME").as_deref()))
        .into_owned()
}

/// `path` with `home` and paths under it shortened to `~`.
pub(crate) fn abbreviate_home(path: &[u8], home: Option<&OsStr>) -> Vec<u8> {
    let home = home.map(OsStr::as_bytes).filter(|home| !home.is_empty());
    match home {
        Some(home) if path == home => b"~".to_vec(),
        Some(home) if path.starts_with(home) && path[home.len()..].starts_with(b"/") => {
            [b"~", &path[home.len()..]].concat()
        }
        _ => path.to_vec(),
    }
}

pub(crate) fn display_arg(arg: &[u8]) -> String {
    if !arg.is_empty()
        && arg
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:=@%+,~".contains(b))
    {
        String::from_utf8_lossy(arg).into_owned()
    } else {
        format!("{:?}", OsStr::from_bytes(arg))
    }
}

/// A name the server supplies, always quoted, with unusual bytes and control
/// characters escaped, so that no name can read as a prompt's own text.
pub(crate) fn quote_arg(arg: &[u8]) -> String {
    format!("{:?}", OsStr::from_bytes(arg))
}

/// Displayed arguments, with customer-provided encryption keys in S3 headers
/// replaced: prompts can persist in desktop notification history.
pub(crate) fn display(command: &[Vec<u8>]) -> Vec<String> {
    if command.is_empty() {
        return Vec::new();
    }
    const HEADERS: [&[u8]; 2] = [b"--s3-header", b"--s3-write-header"];
    let mut shown = vec!["syq".to_owned()];
    let mut header = false;
    for arg in command {
        let value = if header {
            Some(arg.as_slice())
        } else {
            HEADERS.iter().find_map(|option| {
                arg.strip_prefix(*option)
                    .and_then(|rest| rest.strip_prefix(b"="))
            })
        };
        shown.push(match value.filter(|value| secret_header(value)) {
            Some(value) => {
                let name = value.split(|b| *b == b':').next().unwrap_or_default();
                let prefix = &arg[..arg.len() - value.len()];
                display_arg(&[prefix, name, b": <redacted>"].concat())
            }
            None => display_arg(arg),
        });
        header = HEADERS.contains(&arg.as_slice());
    }
    shown
}

fn secret_header(header: &[u8]) -> bool {
    let name = header.split(|b| *b == b':').next().unwrap_or_default();
    // Perhaps after the `PREFIX=` of the buckets that it is for.
    let name = name.rsplit(|b| *b == b'=').next().unwrap_or_default();
    let name = name.trim_ascii().to_ascii_lowercase();
    name.ends_with(b"server-side-encryption-customer-key") || name == b"x-goog-encryption-key"
}

/// Join displayed arguments, styling the values of options naming files the
/// server reads and this machine does not check: ignore rules and mapping
/// files. With a `limit`, keep about that many characters, so a long command
/// cannot push the rest of a prompt out of view.
pub(crate) fn render(
    display: &[String],
    limit: Option<usize>,
    plain: impl Fn(&str) -> String,
    server_input: impl Fn(&str) -> String,
) -> String {
    const OPTIONS: [&str; 5] = [
        "--mapping",
        "--mapping-fd",
        "--ignore",
        "--ignore-from",
        "--ignore-from-fd",
    ];
    let mut words = Vec::with_capacity(display.len());
    let mut value = false;
    let mut length = 0;
    for word in display {
        length += word.chars().count() + 1;
        if limit.is_some_and(|limit| length > limit) {
            words.push(plain("… (full command in syq persist receive pending)"));
            break;
        }
        // A quoted argument keeps its ASCII option name after the opening quote.
        let bare = word.strip_prefix('"').unwrap_or(word);
        let inline = OPTIONS.iter().any(|option| {
            bare.strip_prefix(option)
                .is_some_and(|v| v.starts_with('='))
        });
        words.push(if value || inline {
            server_input(word)
        } else {
            plain(word)
        });
        value = OPTIONS.contains(&word.as_str());
    }
    words.join(" ")
}

#[cfg(test)]
mod tests;
