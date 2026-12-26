//! Dynamic shell completion and its disposable local endpoint cache.
//!
//! Shell-specific code is intentionally tiny: shells pass their command words
//! here and consume NUL-delimited candidates. Bash passes its current command
//! line because its built-in word array splits SSH syntax at `:`, `@`, and `=`;
//! the other shells pass their already-tokenized words. All command awareness,
//! endpoint selection, and local/remote directory discovery remains in Rust.

use crate::cli::{parse_native_endpoint, AuthFrom, NativeEndpoint};
use crate::conn::{Conn, RemoteConn, RemoteSpec, SshMultiplexer};
use crate::lock_file::LockFile;
use crate::proto::{CompletionEntry, OperatorSymlinkPolicy, Request, Response};
use anyhow::{anyhow, bail, Context, Result};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CACHE_FILE: &str = "completion-endpoints.json";
const CACHE_LOCK: &str = ".completion-endpoints.lock";
const MAX_CACHED_ENDPOINTS: usize = 100;
const MAX_CACHE_BYTES: u64 = 1024 * 1024;
const MAX_DIRECTORY_CANDIDATES: u16 = 1_000;
const REMOTE_COMPLETION_DEADLINE: Duration = Duration::from_secs(40);
const COMPLETION_DETAILS_DEADLINE: Duration = Duration::from_secs(2);

#[derive(Parser, Debug)]
#[command(
    name = "syq completion",
    about = "Generate shell completion and manage its disposable local cache",
    long_about = "Generate dynamic shell completion and manage its disposable local endpoint cache. Path completion includes permissions, ownership, size and modification time in match lists. The cache contains suggestions learned from successful SSH connections. It is safe to clear and never contains paths, credentials, or transfer history."
)]
struct CompletionCommand {
    #[command(subcommand)]
    action: CompletionAction,
}

#[derive(Subcommand, Debug)]
enum CompletionAction {
    /// Print the Bash completion script
    Bash,
    /// Print the Zsh completion script
    Zsh,
    /// Print the fish completion script
    Fish,
    /// Inspect or clear disposable local endpoint suggestions
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Internal dynamic-completion entry point
    #[command(name = "__complete", hide = true)]
    Complete {
        #[arg(value_enum)]
        shell: CompletionShell,
        /// Zero-based index of the word containing the cursor
        index: usize,
        /// Dequoted command words, including argv[0]
        #[arg(last = true, allow_hyphen_values = true)]
        words: Vec<OsString>,
    },
    /// Internal Bash entry point that preserves SSH word-break characters
    #[command(name = "__complete-bash", hide = true)]
    CompleteBash {
        /// Current fragment that Readline will replace
        replacement: OsString,
        /// Command line through the cursor, already sliced by Bash
        #[arg(last = true, allow_hyphen_values = true)]
        line: OsString,
    },
}

#[derive(Subcommand, Debug)]
enum CacheAction {
    /// List learned endpoint suggestions, most recently used first
    List,
    /// Forget one SSH endpoint, spelled exactly as listed
    Forget {
        /// Endpoint to forget: [USER@]HOST[:PORT], e.g. alice@nas:2222
        endpoint: String,
    },
    /// Remove all learned endpoint suggestions
    Clear,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CachedEndpoint {
    user: Option<String>,
    host: String,
    port: Option<u16>,
    last_success: u64,
}

impl CachedEndpoint {
    fn from_parts(user: Option<&str>, host: &str, port: Option<u16>) -> Self {
        Self {
            user: user.map(str::to_owned),
            host: host.to_owned(),
            port,
            last_success: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }

    fn endpoint(&self) -> NativeEndpoint {
        NativeEndpoint {
            user: self.user.clone(),
            host: self.host.clone(),
            port: self.port,
        }
    }

    fn matches(&self, endpoint: &NativeEndpoint) -> bool {
        self.user == endpoint.user && self.host == endpoint.host && self.port == endpoint.port
    }

    fn label(&self) -> String {
        crate::cli::endpoint_label(self.user.as_deref(), &self.host, self.port)
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CompletionCache {
    endpoints: Vec<CachedEndpoint>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Candidate {
    value: Vec<u8>,
    /// Completing this value should leave the cursor attached. Directories
    /// already end in `/`; rsync endpoints already end in `:`.
    no_space: bool,
    detail: Option<String>,
}

impl Candidate {
    fn text(value: impl Into<Vec<u8>>) -> Self {
        Self {
            value: value.into(),
            no_space: false,
            detail: None,
        }
    }

    fn prefix(value: impl Into<Vec<u8>>) -> Self {
        Self {
            value: value.into(),
            no_space: true,
            detail: None,
        }
    }
}

fn parse_action(argv: &[OsString]) -> Result<CompletionAction, clap::Error> {
    // The installed Bash adapter sends exactly REPLACEMENT -- LINE. Both
    // payloads are arbitrary shell text: even `--`, `--help`, and `help` are
    // data here. Decode that fixed envelope before clap can interpret them.
    if let [action, replacement, separator, line] = argv {
        if action == "__complete-bash" && separator == "--" {
            return Ok(CompletionAction::CompleteBash {
                replacement: replacement.clone(),
                line: line.clone(),
            });
        }
    }
    let mut full_argv = vec![OsString::from("syq completion")];
    full_argv.extend_from_slice(argv);
    let matches = command_for_help().try_get_matches_from(full_argv)?;
    Ok(CompletionCommand::from_arg_matches(&matches)?.action)
}

pub(crate) fn run(argv: &[OsString]) -> Result<i32> {
    let action = parse_action(argv).unwrap_or_else(|error| crate::output::exit_with(error));
    match action {
        CompletionAction::Bash => crate::output::command_print!("{BASH_ADAPTER}"),
        CompletionAction::Zsh => crate::output::command_print!("{ZSH_ADAPTER}"),
        CompletionAction::Fish => crate::output::command_print!("{FISH_ADAPTER}"),
        CompletionAction::Cache { action } => run_cache(action)?,
        CompletionAction::Complete {
            shell,
            index,
            words,
        } => {
            // A speculative Tab must never put a diagnostic into the editing
            // buffer. Opt-in debugging keeps failures inspectable.
            if std::env::var_os("SYQ_COMPLETION_DEBUG").is_none() {
                silence_stderr()?;
            }
            let candidates = match candidates(index, &words) {
                Ok(candidates) => candidates,
                Err(error) => {
                    if std::env::var_os("SYQ_COMPLETION_DEBUG").is_some() {
                        crate::output::diagnostic!("syq completion: {error:#}");
                    }
                    Vec::new()
                }
            };
            write_candidates(shell, candidates)?;
        }
        CompletionAction::CompleteBash { replacement, line } => {
            if std::env::var_os("SYQ_COMPLETION_DEBUG").is_none() {
                silence_stderr()?;
            }
            let (index, words) = bash_command_words(line.as_bytes());
            let current = words.get(index).cloned().unwrap_or_default();
            let words: Vec<OsString> = words.into_iter().map(OsString::from_vec).collect();
            let candidates = match candidates(index, &words) {
                Ok(candidates) => {
                    bash_replacement_candidates(candidates, &current, replacement.as_bytes())
                }
                Err(error) => {
                    if std::env::var_os("SYQ_COMPLETION_DEBUG").is_some() {
                        crate::output::diagnostic!("syq completion: {error:#}");
                    }
                    Vec::new()
                }
            };
            write_candidates(CompletionShell::Bash, candidates)?;
        }
    }
    Ok(0)
}

fn silence_stderr() -> Result<()> {
    let null = OpenOptions::new().write(true).open("/dev/null")?;
    if unsafe { libc::dup2(null.as_raw_fd(), libc::STDERR_FILENO) } < 0 {
        return Err(std::io::Error::last_os_error()).context("silence completion diagnostics");
    }
    Ok(())
}

fn run_cache(action: CacheAction) -> Result<()> {
    match action {
        CacheAction::List => {
            let cache = read_cache()?;
            if cache.endpoints.is_empty() {
                crate::output::command_println!("completion endpoint cache is empty");
            } else {
                for endpoint in cache.endpoints {
                    crate::output::command_println!("{}", endpoint.label());
                }
            }
        }
        CacheAction::Forget { endpoint } => {
            // Older versions cached names we no longer accept for connections.
            // Keep normalizing valid input, but always allow an exact listing
            // to be forgotten without trying to connect to it.
            let canonical = parse_native_endpoint(Some(&endpoint)).map(|parsed| {
                parsed
                    .expect("an explicitly supplied endpoint parses to Some")
                    .label()
            });
            let label = canonical.as_deref().unwrap_or(&endpoint);
            let removed = update_cache(|cache| {
                let before = cache.endpoints.len();
                cache.endpoints.retain(|cached| cached.label() != label);
                before != cache.endpoints.len()
            })?;
            if removed {
                crate::output::command_human_stdout!("forgot {label}");
            } else {
                crate::output::command_println!("{} was not cached", canonical?);
            }
        }
        CacheAction::Clear => {
            let path = cache_path()?;
            let Some(parent) = path.parent() else {
                bail!("completion cache path has no parent");
            };
            let _lock = match open_cache_directory(parent, false)? {
                Some(directory) => Some(lock_cache(parent, &directory)?),
                None => None,
            };
            match std::fs::remove_file(&path) {
                Ok(()) => crate::output::command_println!("completion endpoint cache cleared"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    crate::output::command_println!("completion endpoint cache was already empty")
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("remove {}", path.display()))
                }
            }
        }
    }
    Ok(())
}

/// Record an endpoint without ever allowing disposable completion state to
/// affect the operation that successfully connected to it.
pub(crate) fn remember_endpoint_best_effort(user: Option<&str>, host: &str, port: Option<u16>) {
    if let Err(error) = remember_endpoint(user, host, port) {
        if std::env::var_os("SYQ_COMPLETION_DEBUG").is_some() {
            crate::output::diagnostic!("syq completion cache: {error:#}");
        }
    }
}

fn remember_endpoint(user: Option<&str>, host: &str, port: Option<u16>) -> Result<()> {
    // Reuse the public endpoint validator before putting anything on disk.
    let label = crate::cli::endpoint_label(user, host, port);
    let endpoint = parse_native_endpoint(Some(&label))?
        .ok_or_else(|| anyhow!("validated endpoint unexpectedly became local"))?;
    update_cache(|cache| {
        // Repeated commands to the same host leave the file untouched.
        if cache
            .endpoints
            .first()
            .is_some_and(|cached| cached.matches(&endpoint))
        {
            return false;
        }
        cache.endpoints.retain(|cached| !cached.matches(&endpoint));
        cache.endpoints.insert(
            0,
            CachedEndpoint::from_parts(endpoint.user.as_deref(), &endpoint.host, endpoint.port),
        );
        cache.endpoints.truncate(MAX_CACHED_ENDPOINTS);
        true
    })?;
    Ok(())
}

fn cache_path() -> Result<PathBuf> {
    let root = crate::user_dirs::cache_dir()
        .context("cannot locate completion cache: no home directory or absolute XDG_CACHE_HOME")?;
    Ok(root.join("syq").join(CACHE_FILE))
}

fn open_cache_directory(path: &Path, create: bool) -> Result<Option<File>> {
    if create {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create completion cache directory {}", path.display()))?;
        }
    }
    match crate::state_file::open_private_dir(
        path,
        "completion cache directory",
        create,
        crate::state_file::DirRule::Tighten,
    ) {
        Err(error)
            if !create
                && error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.raw_os_error() == Some(libc::ENOTDIR))
                }) =>
        {
            Ok(None)
        }
        result => result,
    }
}

fn lock_cache(parent: &Path, _directory: &File) -> Result<LockFile> {
    let path = parent.join(CACHE_LOCK);
    let lock = LockFile::open(&path, true)
        .with_context(|| format!("open completion cache lock {}", path.display()))?;
    if !lock
        .try_exclusive()
        .with_context(|| format!("lock completion cache {}", path.display()))?
    {
        bail!("completion cache is busy; try again");
    }
    Ok(lock)
}

fn read_cache() -> Result<CompletionCache> {
    let path = cache_path()?;
    let file = match crate::state_file::open_private(&path) {
        Ok(file) => file,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(CompletionCache::default())
        }
        Err(error) => return Err(error).with_context(|| format!("open {}", path.display())),
    };
    let bytes = crate::state_file::read_open(
        file,
        &format_args!("completion cache {}", path.display()),
        MAX_CACHE_BYTES as usize,
        crate::state_file::FileRule::NoGroupOther,
    )?;
    let mut cache: CompletionCache = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse completion cache {}", path.display()))?;
    cache.endpoints.truncate(MAX_CACHED_ENDPOINTS);
    Ok(cache)
}

fn update_cache(mut update: impl FnMut(&mut CompletionCache) -> bool) -> Result<bool> {
    let path = cache_path()?;
    let parent = path.parent().expect("cache file has a parent");
    let directory = open_cache_directory(parent, true)?.expect("created cache directory");
    let _lock = lock_cache(parent, &directory)?;
    // A cache damaged by a crash is replaced rather than blocking updates.
    let mut cache = match read_cache() {
        Err(error) if error.downcast_ref::<serde_json::Error>().is_some() => {
            CompletionCache::default()
        }
        cache => cache?,
    };
    let changed = update(&mut cache);
    if !changed {
        return Ok(false);
    }
    // The cache is disposable: the rename keeps it whole, and it is not
    // synced, because that would delay every remote command that updates it.
    // Serialize first: writing JSON straight to the file costs a system call
    // per token.
    let mut bytes = serde_json::to_vec_pretty(&cache)?;
    bytes.push(b'\n');
    crate::state_file::write_atomic_at(
        &directory,
        path.file_name().expect("cache file has a name"),
        &bytes,
        0o600,
        crate::state_file::Publish::Replace,
        crate::state_file::Durability::RenameOnly,
    )
    .with_context(|| format!("replace completion cache {}", path.display()))?;
    Ok(true)
}

fn details_requested() -> bool {
    std::env::var_os("SYQ_COMPLETION_DETAILS").is_some_and(|value| value == "1")
}

fn write_candidates(shell: CompletionShell, candidates: Vec<Candidate>) -> Result<()> {
    let mut stdout = crate::output::command_stdout();
    let mut seen = HashSet::new();
    for candidate in candidates {
        if candidate.value.contains(&0) || !seen.insert(candidate.value.clone()) {
            continue;
        }
        if details_requested() && matches!(shell, CompletionShell::Bash) {
            // Bash asks for display-only matches with COMP_TYPE=63. These
            // records must never be returned to an insertion request.
            stdout.write_all(b"d")?;
            let name = crate::completion_details::display_bytes(&candidate.value);
            let row = candidate.detail.as_ref().map_or(name.clone(), |detail| {
                crate::completion_details::display_row(detail, &candidate.value)
            });
            stdout.write_all(row.as_bytes())?;
        } else {
            if !matches!(shell, CompletionShell::Fish) {
                stdout.write_all(if candidate.no_space { b"p" } else { b"f" })?;
            }
            stdout.write_all(&candidate.value)?;
            if details_requested() {
                if matches!(shell, CompletionShell::Fish) {
                    if let Some(detail) = &candidate.detail {
                        // Fish reserves tabs/newlines in its description protocol.
                        if !candidate.value.contains(&b'\t') && !candidate.value.contains(&b'\n') {
                            stdout.write_all(b"\t")?;
                            stdout.write_all(detail.as_bytes())?;
                        }
                    }
                } else {
                    stdout.write_all(&[0])?;
                    let name = crate::completion_details::display_bytes(&candidate.value);
                    let row = candidate.detail.as_ref().map_or(name.clone(), |detail| {
                        crate::completion_details::display_row(detail, &candidate.value)
                    });
                    stdout.write_all(row.as_bytes())?;
                }
            }
        }
        stdout.write_all(&[0])?;
    }
    Ok(())
}

fn candidates(index: usize, words: &[OsString]) -> Result<Vec<Candidate>> {
    // Shells can omit the empty word at the cursor, but an index beyond that
    // is not a usable request. Do not allocate based on an unchecked index.
    if index > words.len() {
        return Ok(Vec::new());
    }
    let mut words: Vec<Vec<u8>> = words.iter().map(|word| word.as_bytes().to_vec()).collect();
    if words.len() == index {
        words.push(Vec::new());
    }
    let Some(command_start) = words
        .iter()
        .take(index.saturating_add(1))
        .position(|word| !is_shell_assignment(word))
    else {
        return Ok(Vec::new());
    };
    let index = index.saturating_sub(command_start);
    let words = &words[command_start..];
    if index <= 1 {
        return Ok(root_candidates(&words[index]));
    }
    // The global launcher prefix does not change the command's argument
    // positions. Completion never checks the version or starts another release.
    let mut prefix = 0;
    loop {
        let consumed = match words.get(prefix + 1).map(Vec::as_slice) {
            Some(b"--use-version" | b"--version-is") => 2,
            Some(word)
                if word.starts_with(b"--use-version=") || word.starts_with(b"--version-is=") =>
            {
                1
            }
            _ => break,
        };
        prefix += consumed;
        if index <= prefix {
            return Ok(Vec::new());
        }
    }
    let words = &words[prefix..];
    let index = index - prefix;
    let current = &words[index];
    if index == 1 {
        return Ok(root_candidates(current));
    }
    let Some(command) = words.get(1).and_then(|word| std::str::from_utf8(word).ok()) else {
        return Ok(Vec::new());
    };
    let args_before = &words[2..index];
    match command {
        "completion" | "persist" | "receiver" | "exec" | "ssh" | "tuning-cache" | "doctor"
        | "manifest" => management_candidates(command, args_before, current),
        "help" => Ok(help_candidates(args_before, current)),
        "cp" | "mv" | "rm" | "clean-partials" | "map" | "diff" | "find" | "ls" | "rsync" => {
            filesystem_command_candidates(command, args_before, current)
        }
        _ => Ok(Vec::new()),
    }
}

fn is_shell_assignment(word: &[u8]) -> bool {
    let Some(separator) = word.iter().position(|byte| *byte == b'=') else {
        return false;
    };
    let name = &word[..separator];
    name.first()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
        && name[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// Parse the portion of a Bash command line before the cursor without relying
/// on bash-completion's `_get_comp_words_by_ref`. This intentionally performs
/// lexical quote removal, not expansion: the result is the same kind of word
/// spelling that Bash exposes to programmable completion.
fn bash_command_words(line: &[u8]) -> (usize, Vec<Vec<u8>>) {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Quote {
        None,
        Single,
        Double,
    }

    let mut words = Vec::new();
    let mut word = Vec::new();
    let mut started = false;
    let mut quote = Quote::None;
    let mut index = 0;
    while index < line.len() {
        let byte = line[index];
        match quote {
            Quote::Single => {
                if byte == b'\'' {
                    quote = Quote::None;
                } else {
                    word.push(byte);
                }
                started = true;
            }
            Quote::Double => {
                if byte == b'"' {
                    quote = Quote::None;
                } else if byte == b'\\' && index + 1 < line.len() {
                    let escaped = line[index + 1];
                    if matches!(escaped, b'$' | b'`' | b'"' | b'\\') {
                        word.push(escaped);
                        index += 1;
                    } else if escaped == b'\n' {
                        index += 1;
                    } else {
                        word.push(byte);
                    }
                } else {
                    word.push(byte);
                }
                started = true;
            }
            Quote::None => match byte {
                b'\'' => {
                    quote = Quote::Single;
                    started = true;
                }
                b'"' => {
                    quote = Quote::Double;
                    started = true;
                }
                b'\\' if index + 1 < line.len() => {
                    let escaped = line[index + 1];
                    if escaped != b'\n' {
                        word.push(escaped);
                        started = true;
                    }
                    index += 1;
                }
                b' ' | b'\t' => {
                    if started {
                        words.push(std::mem::take(&mut word));
                        started = false;
                    }
                }
                b'\n' | b';' | b'|' | b'&' | b'(' | b')' => {
                    if started {
                        words.push(std::mem::take(&mut word));
                        started = false;
                    }
                    words.clear();
                }
                _ => {
                    word.push(byte);
                    started = true;
                }
            },
        }
        index += 1;
    }
    if started {
        words.push(word);
    } else {
        words.push(Vec::new());
    }
    (words.len().saturating_sub(1), words)
}

/// The completion engine works with the complete dequoted token, so trim the
/// prefix Readline leaves in place before returning matches to Bash.
fn bash_replacement_candidates(
    mut candidates: Vec<Candidate>,
    current: &[u8],
    replacement: &[u8],
) -> Vec<Candidate> {
    let Some(prefix_length) = current
        .strip_suffix(replacement)
        .map(|prefix| prefix.len())
        .filter(|length| *length > 0)
    else {
        return candidates;
    };
    // Bash includes `@` in the span it replaces even though COMP_WORDS omits
    // it from the current fragment. Keep that final byte in returned matches.
    let prefix_length = prefix_length
        .checked_sub(usize::from(current[..prefix_length].ends_with(b"@")))
        .expect("a suffix byte can only be removed from a nonempty prefix");
    let prefix = &current[..prefix_length];
    for candidate in &mut candidates {
        if candidate.value.starts_with(prefix) {
            candidate.value.drain(..prefix_length);
        }
    }
    candidates
}

fn root_candidates(current: &[u8]) -> Vec<Candidate> {
    [
        "cp",
        "mv",
        "ssh",
        "exec",
        "rm",
        "clean-partials",
        "diff",
        "manifest",
        "find",
        "ls",
        "map",
        "rsync",
        "persist",
        "completion",
        "receiver",
        "doctor",
        "help",
        "--help",
        "--help-all",
        "--version",
        "--self-update",
        "--use-version",
        "--version-is",
    ]
    .into_iter()
    .filter(|value| value.as_bytes().starts_with(current))
    .map(|value| Candidate::text(value.as_bytes().to_vec()))
    .collect()
}

fn public_command(name: &str) -> Option<clap::Command> {
    match name {
        "completion" => Some(command_for_help()),
        "persist" => Some(crate::persistence::command_for_help()),
        "receiver" => Some(crate::help::receiver()),
        "ssh" => Some(crate::destination::ssh::command_for_help()),
        "exec" => Some(crate::destination::exec::command_for_help()),
        "--self-update" => Some(crate::help::lifecycle()),
        "tuning-cache" => Some(crate::tune::history::command_for_help()),
        "doctor" => Some(crate::doctor::command_for_help()),
        _ => crate::cli::command_for_completion(name),
    }
}

fn subcommand_candidates(meta: &clap::Command, current: &[u8]) -> Vec<Candidate> {
    meta.get_subcommands()
        .filter(|child| !child.is_hide_set())
        .filter(|child| child.get_name().as_bytes().starts_with(current))
        .map(|child| Candidate::text(child.get_name().as_bytes().to_vec()))
        .collect()
}

fn help_candidates(args: &[Vec<u8>], current: &[u8]) -> Vec<Candidate> {
    let Some(first) = args.first() else {
        let mut values = subcommand_candidates(&crate::help::root(), current);
        values.retain(|candidate| candidate.value != b"help");
        if b"--self-update".starts_with(current) {
            values.push(Candidate::text(b"--self-update".to_vec()));
        }
        return values;
    };
    let Some(mut meta) = std::str::from_utf8(first).ok().and_then(public_command) else {
        return Vec::new();
    };
    for topic in &args[1..] {
        let Some(child) = std::str::from_utf8(topic)
            .ok()
            .and_then(|topic| meta.find_subcommand(topic))
            .filter(|child| !child.is_hide_set())
            .cloned()
        else {
            return Vec::new();
        };
        meta = child;
    }
    let mut values = subcommand_candidates(&meta, current);
    values.extend(
        ["--help", "--help-all"]
            .into_iter()
            .filter(|value| value.as_bytes().starts_with(current))
            .map(|value| Candidate::text(value.as_bytes().to_vec())),
    );
    values
}

fn management_candidates(
    command: &str,
    args: &[Vec<u8>],
    current: &[u8],
) -> Result<Vec<Candidate>> {
    let mut meta = public_command(command).expect("public management command");
    meta.build();
    let mut rest = args;
    while let Some(child) = rest
        .first()
        .and_then(|word| std::str::from_utf8(word).ok())
        .and_then(|word| meta.find_subcommand(word))
        .filter(|child| !child.is_hide_set())
        .cloned()
    {
        if child.get_name() == "help" {
            let mut topics = vec![command.as_bytes().to_vec()];
            topics.extend_from_slice(&args[..args.len() - rest.len()]);
            topics.extend_from_slice(&rest[1..]);
            return Ok(help_candidates(&topics, current));
        }
        meta = child;
        rest = &rest[1..];
    }
    let context = CompletionContext::scan(&meta, rest);
    if !context.terminated {
        if let Some((arg, _)) = context.pending {
            if arg.is_allow_hyphen_values_set() || !current.starts_with(b"-") {
                return complete_argument(command, &context, &meta, arg, current);
            }
        }
        if let Some((arg, value, prefix)) = attached_value(&meta, current) {
            let mut values = complete_argument(command, &context, &meta, arg, value)?;
            for candidate in &mut values {
                let mut full = prefix.to_vec();
                full.extend_from_slice(&candidate.value);
                candidate.value = full;
            }
            return Ok(values);
        }
        if current.starts_with(b"-") {
            return Ok(option_candidates(command, &meta, &context, current));
        }
    }
    if context.positional_count != 0
        && !matches!(
            (command, meta.get_name()),
            ("manifest", "create" | "verify")
        )
    {
        return Ok(Vec::new());
    }
    let subcommands = subcommand_candidates(&meta, current);
    if meta.get_subcommands().any(|child| !child.is_hide_set()) {
        return Ok(subcommands);
    }
    match (command, meta.get_name()) {
        ("manifest", "create" | "verify") => {
            if context.positional_count == 0 {
                Ok(local_path_candidates_at(
                    current,
                    false,
                    None,
                    path_policy(command, &context.options, true, true),
                ))
            } else if context.positional_count == 1 && !context.present.contains("srcs_in") {
                complete_path_for(command, &context.options, current, true, false)
            } else {
                Ok(Vec::new())
            }
        }
        ("completion", "forget") => Ok(endpoint_candidates(current, EndpointSyntax::Native, None)),
        ("persist", "auth-from") => Ok(auth_from_candidates(
            current,
            pscope_from_args(command, args),
        )),
        ("persist", "connect" | "ssh-config") => Ok(endpoint_candidates(
            current,
            EndpointSyntax::Native,
            pscope_from_args(command, args),
        )),
        ("persist", "wait" | "forget")
            if args.first().is_some_and(|arg| arg == b"destinations") =>
        {
            Ok(crate::destination::registered_names()
                .into_iter()
                .map(String::into_bytes)
                .filter(|name| name.starts_with(current))
                .map(Candidate::text)
                .collect())
        }
        ("persist", "remove")
            if args.first().is_some_and(|arg| arg == b"receive")
                && args.get(1).is_some_and(|arg| arg == b"permissions") =>
        {
            let domain =
                crate::persistence::Domain::select(pscope_from_args(command, args).map(Path::new))?;
            let accounts = crate::receive_approval::accounts::list(&domain)
                .unwrap_or_default()
                .into_iter()
                .map(|item| item.id);
            let providers = crate::receive_approval::provider_accounts::list(&domain)
                .unwrap_or_default()
                .into_iter()
                .map(|item| item.id);
            Ok(accounts
                .chain(providers)
                .map(String::into_bytes)
                .filter(|id| id.starts_with(current))
                .map(Candidate::text)
                .collect())
        }
        ("persist", "remove") if args.first().is_some_and(|arg| arg == b"receive") => Ok(
            crate::receive_service::profile_names(&crate::persistence::Domain::select(
                pscope_from_args(command, args).map(Path::new),
            )?)
            .into_iter()
            .map(String::into_bytes)
            .filter(|name| name.starts_with(current))
            .map(Candidate::text)
            .collect(),
        ),
        ("receiver", "enroll") => Ok(endpoint_candidates(current, EndpointSyntax::Rsync, None)),
        _ => Ok(Vec::new()),
    }
}

#[derive(Clone, Copy)]
enum EndpointSyntax {
    Native,
    Rsync,
}

enum ValueCompletion {
    ReceivingProfile,
    AuthFrom,
    ReturnName,
    NamedOrSshDestination,
    Endpoint(EndpointSyntax),
    SourcePath { apply_base: bool },
    DestinationPath,
    LocalPath { directories_only: bool },
    None,
}

#[derive(Clone, Copy)]
enum SourceBase<'a> {
    Cwd(&'a [u8]),
    Root(&'a [u8]),
}

struct CompletionDirectory {
    path: Vec<u8>,
    confined_root: Option<Vec<u8>>,
}

/// Parse the completed portion without requiring an otherwise valid command.
/// Metadata supplies arity, aliases, short clusters, and hyphen-value rules.
/// Encode values inline in `options` so later lookups never mistake value
/// bytes for flags or the option terminator.
#[derive(Default)]
struct CompletionContext<'a> {
    options: Vec<Vec<u8>>,
    // Completed options only. An option waiting for its first value still
    // needs that value completed, unless an earlier occurrence forbids it.
    present: HashSet<&'a str>,
    pending: Option<(&'a clap::Arg, usize)>,
    positional_count: usize,
    selector_count: usize,
    source_prefix: bool,
    http_source: bool,
    terminated: bool,
}

fn option_arg<'a>(meta: &'a clap::Command, name: &[u8]) -> Option<&'a clap::Arg> {
    if let Some(long) = name.strip_prefix(b"--") {
        meta.get_arguments().find(|arg| {
            arg.get_long().is_some_and(|name| name.as_bytes() == long)
                || arg
                    .get_all_aliases()
                    .is_some_and(|aliases| aliases.iter().any(|alias| alias.as_bytes() == long))
        })
    } else {
        let [b'-', short] = name else { return None };
        meta.get_arguments()
            .find(|arg| arg.get_short() == Some(char::from(*short)))
    }
}

fn option_name(arg: &clap::Arg) -> Vec<u8> {
    arg.get_long()
        .map(|long| format!("--{long}"))
        .unwrap_or_else(|| format!("-{}", arg.get_short().unwrap()))
        .into_bytes()
}

/// Source options; positional sources are counted separately.
fn selector_id(id: &str) -> bool {
    id == "src_fd"
        || crate::cli::source_selector(id).is_some_and(|selector| selector.option.is_some())
}

fn is_http_url(value: &[u8]) -> bool {
    value
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
        || value
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
}

impl<'a> CompletionContext<'a> {
    fn value(&mut self, arg: &'a clap::Arg, value: &[u8], count: usize) {
        self.present.insert(arg.get_id().as_str());
        let mut encoded = option_name(arg);
        encoded.push(b'=');
        encoded.extend_from_slice(value);
        self.options.push(encoded);
        let selector = selector_id(arg.get_id().as_str());
        self.selector_count += usize::from(selector);
        self.http_source |= (selector || arg.get_id() == "from") && is_http_url(value);
        let max = arg.get_num_args().map_or(1, |range| range.max_values());
        self.pending = (count < max).then_some((arg, count));
    }

    fn scan(meta: &'a clap::Command, args: &[Vec<u8>]) -> Self {
        let mut context = Self::default();
        for word in args {
            if let Some((arg, count)) = context.pending.take() {
                if arg.is_allow_hyphen_values_set() || !word.starts_with(b"-") || word == b"-" {
                    context.value(arg, word, count + 1);
                    continue;
                }
            }
            if context.terminated {
                context.positional_count += 1;
                context.selector_count += 1;
                continue;
            }
            if word == b"--" {
                context.terminated = true;
                continue;
            }
            let mut parsed = Vec::new();
            if word.starts_with(b"--") {
                let (name, value) = split_inline_option(word)
                    .map_or((word.as_slice(), None), |(name, value)| (name, Some(value)));
                if let Some(arg) = option_arg(meta, name) {
                    parsed.push((arg, value));
                }
            } else if word.starts_with(b"-") && word.len() > 1 {
                for index in 1..word.len() {
                    let Some(arg) = option_arg(meta, &[b'-', word[index]]) else {
                        break;
                    };
                    if arg.get_action().takes_values() {
                        let tail = &word[index + 1..];
                        parsed.push((
                            arg,
                            (!tail.is_empty()).then(|| tail.strip_prefix(b"=").unwrap_or(tail)),
                        ));
                        break;
                    }
                    parsed.push((arg, None));
                }
            }
            if parsed.is_empty() {
                if !word.starts_with(b"-") || word == b"-" {
                    context.positional_count += 1;
                    context.selector_count += 1;
                    context.http_source |= is_http_url(word);
                }
                continue;
            }
            for (arg, value) in parsed {
                if let Some(value) = value {
                    context.value(arg, value, 1);
                    // Like clap, an attached value is the option's only one,
                    // so the next word is not another value.
                    context.pending = None;
                } else if arg.get_action().takes_values() {
                    context.pending = Some((arg, 0));
                } else {
                    context.present.insert(arg.get_id().as_str());
                    context.options.push(option_name(arg));
                }
            }
        }
        context
    }

    fn allowed(&self, command: &str, meta: &clap::Command, arg: &clap::Arg) -> bool {
        let id = arg.get_id().as_str();
        if self.present.contains(id)
            && !matches!(
                arg.get_action(),
                clap::ArgAction::Append | clap::ArgAction::Count
            )
            && !meta.is_args_override_self()
        {
            return false;
        }
        if meta.get_groups().any(|group| {
            group.get_args().any(|member| member == arg.get_id())
                && group
                    .get_args()
                    .any(|member| member != arg.get_id() && self.present.contains(member.as_str()))
                && !group.clone().is_multiple()
        }) {
            return false;
        }
        if meta.get_arg_conflicts_with(arg).iter().any(|other| {
            other.get_id() != arg.get_id() && self.present.contains(other.get_id().as_str())
        }) || meta.get_arguments().any(|other| {
            other.get_id() != arg.get_id()
                && self.present.contains(other.get_id().as_str())
                && meta
                    .get_arg_conflicts_with(other)
                    .iter()
                    .any(|conflict| conflict.get_id() == arg.get_id())
        }) {
            return false;
        }
        if command == "cp" && self.http_source {
            // HTTP selects a single file and only supports local placement.
            return crate::cli::placement_option(id).is_some()
                || matches!(
                    id,
                    "dry_run"
                        | "quiet"
                        | "no_progress"
                        | "verbose"
                        | "if_exists"
                        | "existing"
                        | "follow_dst"
                        | "help"
                        | "help_all"
                        | "version"
                );
        }
        if matches!(command, "cp" | "mv") {
            return self.copy_option_allowed(id);
        }
        if command == "diff"
            && ((self.source_prefix && matches!(id, "cwd" | "root" | "srcs_in"))
                || (self.selector_count >= 2 && matches!(id, "into" | "as_path" | "srcs_in"))
                || (self.selector_count > 0 && matches!(id, "mapping" | "mapping_fd")))
        {
            return false;
        }
        if command == "map" {
            if self.present.contains("srcs_in") && (selector_id(id) || id == "as") {
                return false;
            }
            if id == "srcs_in" && (self.selector_count > 0 || self.present.contains("as")) {
                return false;
            }
            if id == "as" && self.selector_count > 1 {
                return false;
            }
            if selector_id(id) && self.present.contains("as") && self.selector_count >= 1 {
                return false;
            }
        }
        true
    }

    fn has_mapping(&self) -> bool {
        self.present.contains("mapping") || self.present.contains("mapping_fd")
    }

    // Beyond clap's conflicts, source order and selection constrain placement.
    fn copy_option_allowed(&self, id: &str) -> bool {
        if self.destination_started()
            && (selector_id(id) || matches!(id, "from" | "cwd" | "root" | "mapping" | "mapping_fd"))
        {
            return false;
        }
        if (self.has_mapping() && selector_id(id))
            || (matches!(id, "mapping" | "mapping_fd" | "src_fd") && self.selector_count > 0)
            || (self.source_prefix && matches!(id, "cwd" | "root" | "srcs_in"))
        {
            return false;
        }
        let stream = self.present.contains("src_fd") || self.present.contains("as_fd");
        if stream
            && matches!(
                id,
                "compare"
                    | "ignore"
                    | "ignore_from"
                    | "ignore_from_fd"
                    | "prune"
                    | "prune_before"
                    | "max_delete"
            )
        {
            return false;
        }
        let contents =
            self.present.contains("srcs_in") || (self.source_prefix && self.selector_count == 0);
        let exact = self.selector_count <= 1 && !contents && !self.has_mapping();
        if let Some(placement) = crate::cli::placement_option(id) {
            return if placement.directories_only() {
                !self.present.contains("src_fd")
            } else {
                exact
            };
        }
        if id == "as_fd" {
            return exact
                && !self.present.contains("src_dir")
                && !self.present.contains("src_dirs");
        }
        true
    }

    fn storage_path(&self, option: &[u8]) -> bool {
        find_option_value(&self.options, option)
            .filter(|text| crate::s3::prefix::is_storage(text))
            .is_some_and(|text| {
                crate::s3::prefix::Endpoint::parse(text)
                    .is_ok_and(|endpoint| endpoint.path.is_some())
            })
    }

    fn destination_started(&self) -> bool {
        self.present.iter().any(|id| crate::cli::destination_id(id))
            || self
                .pending
                .is_some_and(|(arg, _)| crate::cli::destination_id(arg.get_id().as_str()))
    }

    fn sources_allowed(&self, command: &str) -> bool {
        !(command == "cp" && self.http_source
            || matches!(command, "cp" | "mv")
                && (self.destination_started()
                    || self.has_mapping()
                    || self.present.contains("src_fd"))
            || command == "map"
                && (self.present.contains("srcs_in")
                    || self.present.contains("as") && self.selector_count >= 1))
    }
}

/// Return the argument, its value, and the exact prefix to preserve for an
/// attached value, including short clusters such as `-nvCdir`.
fn attached_value<'a, 'b>(
    meta: &'a clap::Command,
    current: &'b [u8],
) -> Option<(&'a clap::Arg, &'b [u8], &'b [u8])> {
    if let Some((name, value)) = split_inline_option(current) {
        let arg = option_arg(meta, name)?;
        return arg
            .get_action()
            .takes_values()
            .then_some((arg, value, &current[..name.len() + 1]));
    }
    if current.starts_with(b"--") || !current.starts_with(b"-") {
        return None;
    }
    for index in 1..current.len() {
        let arg = option_arg(meta, &[b'-', current[index]])?;
        if arg.get_action().takes_values() {
            let mut start = index + 1;
            if current.get(start) == Some(&b'=') {
                start += 1;
            }
            return Some((arg, &current[start..], &current[..start]));
        }
    }
    None
}

fn filesystem_command_candidates(
    command: &str,
    args: &[Vec<u8>],
    current: &[u8],
) -> Result<Vec<Candidate>> {
    let mut meta = crate::cli::command_for_completion(command)
        .ok_or_else(|| anyhow!("missing completion metadata for {command}"))?;
    meta.build();
    let mut context = CompletionContext::scan(&meta, args);
    if matches!(command, "cp" | "mv" | "diff") {
        // A bucket path in --to implies --into. With no other selectors a
        // bucket path in --from selects contents, otherwise it sets the base.
        if context.storage_path(b"--to") {
            context.present.insert("into");
        }
        context.source_prefix = context.storage_path(b"--from");
    }
    if !context.terminated {
        if let Some((arg, _)) = context.pending {
            if arg.is_allow_hyphen_values_set() || !current.starts_with(b"-") {
                return complete_argument(command, &context, &meta, arg, current);
            }
        }
        if let Some((arg, value, prefix)) = attached_value(&meta, current) {
            let mut values = complete_argument(command, &context, &meta, arg, value)?;
            for candidate in &mut values {
                let mut full = prefix.to_vec();
                full.extend_from_slice(&candidate.value);
                candidate.value = full;
            }
            return Ok(values);
        }
        if current.starts_with(b"-") {
            return Ok(option_candidates(command, &meta, &context, current));
        }
    }
    match command {
        "diff" if context.has_mapping() => Ok(Vec::new()),
        "diff" => {
            if context.selector_count == 0 {
                complete_path_for(command, &context.options, current, true, false)
            } else if context.selector_count == 1
                && !["into", "as_path"]
                    .iter()
                    .any(|id| context.present.contains(*id))
            {
                complete_path_for(command, &context.options, current, false, false)
            } else {
                Ok(Vec::new())
            }
        }
        "cp" | "mv" | "rm" | "clean-partials" | "map" | "find" | "ls"
            if context.sources_allowed(command) =>
        {
            complete_path_for(command, &context.options, current, true, false)
        }
        "rsync" => complete_rsync_operand(&context.options, current),
        _ => Ok(Vec::new()),
    }
}

fn complete_argument(
    command: &str,
    context: &CompletionContext<'_>,
    meta: &clap::Command,
    arg: &clap::Arg,
    current: &[u8],
) -> Result<Vec<Candidate>> {
    if !context.allowed(command, meta, arg) {
        return Ok(Vec::new());
    }
    if let Some(values) = arg.get_value_parser().possible_values() {
        let split = arg
            .get_value_delimiter()
            .filter(|delimiter| delimiter.is_ascii())
            .and_then(|delimiter| current.iter().rposition(|byte| *byte == delimiter as u8))
            .map_or(0, |index| index + 1);
        return Ok(values
            .filter(|value| {
                !value.is_hide_set() && value.get_name().as_bytes().starts_with(&current[split..])
            })
            .map(|value| {
                let mut full = current[..split].to_vec();
                full.extend_from_slice(value.get_name().as_bytes());
                Candidate::text(full)
            })
            .collect());
    }
    if arg.get_id() == "integrity_checking_arg" {
        use crate::hashing::HashAlgorithm;
        return Ok(std::iter::once("off")
            .chain(
                HashAlgorithm::value_variants()
                    .iter()
                    .map(|algorithm| algorithm.as_str()),
            )
            .map(|value| format!("transfer={value}"))
            .filter(|value| value.as_bytes().starts_with(current))
            .map(|value| Candidate::text(value.into_bytes()))
            .collect());
    }
    let name = option_name(arg);
    let kind = value_completion(command, &name, meta).unwrap_or(ValueCompletion::None);
    let directories_only = directories_only_id(arg.get_id().as_str());
    let mut values = complete_value(command, &context.options, current, kind, directories_only)?;
    if directories_only {
        // A remote listing has no type filter.
        values.retain(|candidate| candidate.value.ends_with(b"/"));
    }
    Ok(values)
}

/// Copy options whose path completion also serves sources and destinations,
/// but whose value must be a directory.
fn directories_only_id(id: &str) -> bool {
    matches!(id, "cwd" | "root" | "link_dest")
        || crate::cli::source_selector(id).is_some_and(crate::cli::SourceSelector::directories_only)
        || crate::cli::placement_option(id)
            .is_some_and(crate::cli::PlacementOption::directories_only)
}

fn split_inline_option(current: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = current.iter().position(|byte| *byte == b'=')?;
    let option = &current[..at];
    option
        .starts_with(b"--")
        .then_some((option, &current[at + 1..]))
}

fn value_completion(
    command: &str,
    option: &[u8],
    command_meta: &clap::Command,
) -> Option<ValueCompletion> {
    let known = match command {
        "ssh" => match option {
            b"--pscope" => Some(ValueCompletion::LocalPath {
                directories_only: true,
            }),
            b"--auth-from" => Some(ValueCompletion::AuthFrom),
            _ => None,
        },
        "exec" => match option {
            b"--on" => Some(ValueCompletion::ReturnName),
            _ => None,
        },
        "doctor" => match option {
            b"--path" => Some(ValueCompletion::LocalPath {
                directories_only: true,
            }),
            _ => None,
        },
        "diff" if option == b"--to" => Some(ValueCompletion::Endpoint(EndpointSyntax::Native)),
        "manifest" if option == b"--on" => Some(ValueCompletion::Endpoint(EndpointSyntax::Native)),
        "cp" | "mv" | "diff" | "manifest" => match option {
            b"--from" => Some(ValueCompletion::Endpoint(EndpointSyntax::Native)),
            b"--to" => Some(ValueCompletion::NamedOrSshDestination),
            b"--auth-from" => Some(ValueCompletion::AuthFrom),
            b"-C" | b"--cwd" | b"--root" => Some(ValueCompletion::SourcePath { apply_base: false }),
            option if crate::cli::source_selector_option(option) => {
                Some(ValueCompletion::SourcePath { apply_base: true })
            }
            option if crate::cli::placement_option_name(option) => {
                Some(ValueCompletion::DestinationPath)
            }
            b"--mapping" | b"--results" | b"--ignore-from" => Some(ValueCompletion::LocalPath {
                directories_only: false,
            }),
            b"--link-dest" => Some(ValueCompletion::DestinationPath),
            b"--pscope" => Some(ValueCompletion::LocalPath {
                directories_only: true,
            }),
            _ => None,
        },
        "find" | "ls" => match option {
            b"--auth-from" => Some(ValueCompletion::AuthFrom),
            b"--on" => Some(ValueCompletion::Endpoint(EndpointSyntax::Native)),
            b"-C" | b"--cwd" | b"--root" => Some(ValueCompletion::SourcePath { apply_base: false }),
            b"--ignore-from" => Some(ValueCompletion::LocalPath {
                directories_only: false,
            }),
            b"--pscope" => Some(ValueCompletion::LocalPath {
                directories_only: true,
            }),
            _ => None,
        },
        "rm" | "clean-partials" => match option {
            b"--auth-from" => Some(ValueCompletion::AuthFrom),
            b"--results" => Some(ValueCompletion::LocalPath {
                directories_only: false,
            }),
            b"--on" => Some(ValueCompletion::Endpoint(EndpointSyntax::Native)),
            b"-C" | b"--cwd" | b"--root" => Some(ValueCompletion::SourcePath { apply_base: false }),
            option if crate::cli::source_selector_option(option) => {
                Some(ValueCompletion::SourcePath { apply_base: true })
            }
            b"--pscope" => Some(ValueCompletion::LocalPath {
                directories_only: true,
            }),
            _ => None,
        },
        "map" => match option {
            b"--pscope" => Some(ValueCompletion::LocalPath {
                directories_only: true,
            }),
            b"--auth-from" => Some(ValueCompletion::AuthFrom),
            b"--from" => Some(ValueCompletion::Endpoint(EndpointSyntax::Native)),
            b"-C" | b"--cwd" | b"--root" => Some(ValueCompletion::SourcePath { apply_base: false }),
            option if crate::cli::source_selector_option(option) => {
                Some(ValueCompletion::SourcePath { apply_base: true })
            }
            b"--as" => Some(ValueCompletion::LocalPath {
                directories_only: false,
            }),
            _ => None,
        },
        "persist" => match option {
            b"--auth-from" => Some(ValueCompletion::AuthFrom),
            b"--name" => Some(ValueCompletion::ReceivingProfile),
            b"--pscope" | b"--cwd" | b"-C" | b"--root" | b"--auto-approve-root" => {
                Some(ValueCompletion::LocalPath {
                    directories_only: true,
                })
            }
            _ => None,
        },
        "receiver" => match option {
            b"--via" => Some(ValueCompletion::Endpoint(EndpointSyntax::Native)),
            _ => None,
        },
        "rsync" => match option {
            b"--syq-auth-from" => Some(ValueCompletion::AuthFrom),
            b"--files-from" | b"--syq-ignore-from" | b"--exclude-from" | b"--include-from" => {
                Some(ValueCompletion::LocalPath {
                    directories_only: false,
                })
            }
            b"--syq-pscope" => Some(ValueCompletion::LocalPath {
                directories_only: true,
            }),
            _ => None,
        },
        _ => None,
    };
    known.or_else(|| option_takes_value(command_meta, option).then_some(ValueCompletion::None))
}

fn option_takes_value(command: &clap::Command, option: &[u8]) -> bool {
    command.get_arguments().any(|argument| {
        if argument.is_hide_set() || !argument.get_action().takes_values() {
            return false;
        }
        argument
            .get_long()
            .is_some_and(|long| option == format!("--{long}").as_bytes())
            || argument
                .get_short()
                .is_some_and(|short| option == format!("-{short}").as_bytes())
    })
}

fn return_name_candidates(current: &[u8]) -> impl Iterator<Item = Candidate> + '_ {
    crate::destination::registered_names()
        .into_iter()
        .map(|name| format!("@{name}").into_bytes())
        .filter(move |name| name.starts_with(current))
        .map(Candidate::text)
}

fn complete_value(
    command: &str,
    args: &[Vec<u8>],
    current: &[u8],
    kind: ValueCompletion,
    directories_only: bool,
) -> Result<Vec<Candidate>> {
    match kind {
        ValueCompletion::ReceivingProfile => Ok(crate::receive_service::profile_names(
            &crate::persistence::Domain::select(pscope_from_args(command, args).map(Path::new))?,
        )
        .into_iter()
        .map(String::into_bytes)
        .filter(|name| name.starts_with(current))
        .map(Candidate::text)
        .collect()),
        ValueCompletion::AuthFrom => Ok(auth_from_candidates(
            current,
            pscope_from_args(command, args),
        )),
        ValueCompletion::ReturnName => Ok(return_name_candidates(current).collect()),
        ValueCompletion::NamedOrSshDestination => {
            let mut candidates = endpoint_candidates(
                current,
                EndpointSyntax::Native,
                pscope_from_args(command, args),
            );
            candidates.extend(return_name_candidates(current));
            Ok(candidates)
        }
        ValueCompletion::Endpoint(syntax) => Ok(endpoint_candidates(
            current,
            syntax,
            pscope_from_args(command, args),
        )),
        ValueCompletion::SourcePath { apply_base } => {
            complete_source_path(command, args, current, apply_base, directories_only)
        }
        ValueCompletion::DestinationPath => {
            complete_path_for(command, args, current, false, directories_only)
        }
        ValueCompletion::LocalPath {
            directories_only: kind_directories_only,
        } => Ok(local_path_candidates(
            current,
            kind_directories_only || directories_only,
        )),
        ValueCompletion::None => Ok(Vec::new()),
    }
}

// Keep the initial copy menu short, with placement first. As soon as
// someone types a name, search every public option, including advanced ones.
const COPY_MENU: &[&str] = &[
    "into",
    "as",
    "to",
    "from",
    "srcs_in",
    "cwd",
    "dry_run",
    "verbose",
    "compare",
    "if_exists",
    "ignore",
    "prune",
    "max_delete",
    "help_all",
];

fn option_candidates(
    command: &str,
    meta: &clap::Command,
    context: &CompletionContext<'_>,
    current: &[u8],
) -> Vec<Candidate> {
    let copy = matches!(command, "cp" | "mv");
    let menu = copy && matches!(current, b"-" | b"--");
    let has_sources = context.selector_count > 0
        || context.source_prefix
        || context.http_source
        || context.present.contains("src_fd")
        || context.has_mapping();
    let mut values = Vec::new();
    for arg in meta.get_arguments() {
        if arg.is_hide_set() || arg.is_positional() {
            continue;
        }
        let id = arg.get_id().as_str();
        let rank = if copy {
            COPY_MENU.iter().position(|name| *name == id)
        } else {
            None
        };
        if menu
            && ((!has_sources && crate::cli::destination_id(id))
                || (id == "prune" && context.present.contains("prune_before"))
                || (id == "max_delete"
                    && !context.present.contains("prune")
                    && !context.present.contains("prune_before")))
        {
            continue;
        }
        let short = arg.get_short().map(|name| format!("-{name}"));
        let long = arg
            .get_long()
            .filter(|_| !menu || rank.is_some())
            .map(|name| format!("--{name}"));
        for name in short.into_iter().chain(long) {
            if name.as_bytes().starts_with(current) && context.allowed(command, meta, arg) {
                values.push((rank.unwrap_or(usize::MAX), name));
            }
        }
    }
    values.sort_unstable();
    // Complete the everyday placement directly (e.g. --int -> --into).
    // --inte and --into- still reach the integrity and existence options.
    if copy
        && matches!(current, b"--int" | b"--into" | b"--as")
        && values
            .first()
            .is_some_and(|(_, name)| matches!(name.as_str(), "--into" | "--as"))
        && values.get(1).is_some_and(|(rank, _)| *rank == usize::MAX)
    {
        values.truncate(1);
    }
    values
        .into_iter()
        .map(|(_, name)| Candidate::text(name.into_bytes()))
        .collect()
}

#[derive(Clone, Copy)]
struct PathCompletionPolicy {
    parents: OperatorSymlinkPolicy,
    follow_final_symlinks: bool,
}

impl PathCompletionPolicy {
    fn new(parents: OperatorSymlinkPolicy, follow_final_symlinks: bool) -> Self {
        Self {
            parents,
            follow_final_symlinks,
        }
    }
}

fn path_policy(
    command: &str,
    args: &[Vec<u8>],
    source: bool,
    follow_final_symlinks: bool,
) -> PathCompletionPolicy {
    if command == "rsync" {
        return PathCompletionPolicy::new(
            OperatorSymlinkPolicy::TrustedOwner,
            follow_final_symlinks,
        );
    }
    if contains_option(args, b"--follow")
        || contains_option(
            args,
            if source {
                b"--follow-src"
            } else {
                b"--follow-dst"
            },
        )
    {
        PathCompletionPolicy::new(OperatorSymlinkPolicy::FollowAll, follow_final_symlinks)
    } else {
        PathCompletionPolicy::new(OperatorSymlinkPolicy::Refuse, follow_final_symlinks)
    }
}

fn complete_path_for(
    command: &str,
    args: &[Vec<u8>],
    current: &[u8],
    source: bool,
    directories_only: bool,
) -> Result<Vec<Candidate>> {
    if source {
        return complete_source_path(command, args, current, true, directories_only);
    }
    let Some(endpoint_text) = find_option_value(args, b"--to") else {
        return Ok(local_path_candidates_at(
            current,
            directories_only,
            None,
            path_policy(command, args, false, true),
        ));
    };
    if crate::s3::prefix::is_storage(endpoint_text) {
        // S3 keys are not SSH paths. Tab must not open an SSH connection or
        // start a credential-provider process just to complete an object key.
        return Ok(Vec::new());
    }
    let Some(endpoint) = parse_native_endpoint(Some(endpoint_text))? else {
        return Ok(local_path_candidates_at(
            current,
            directories_only,
            None,
            path_policy(command, args, false, true),
        ));
    };
    if endpoint.host.starts_with('@') {
        return Ok(Vec::new());
    }
    remote_path_candidates(
        command,
        args,
        endpoint,
        current,
        Vec::new(),
        None,
        path_policy(command, args, false, true),
    )
}

fn complete_source_path(
    command: &str,
    args: &[Vec<u8>],
    current: &[u8],
    apply_base: bool,
    directories_only: bool,
) -> Result<Vec<Candidate>> {
    // Removal follows parent paths when requested, but selects the final link
    // itself. --cwd and --root still resolve their complete directory paths.
    let policy = path_policy(
        command,
        args,
        true,
        !matches!(command, "rm" | "clean-partials") || !apply_base,
    );
    let base = if apply_base { source_base(args) } else { None };
    let Some(endpoint_text) = find_option_value(
        args,
        if matches!(
            command,
            "rm" | "clean-partials" | "find" | "ls" | "manifest"
        ) {
            b"--on"
        } else {
            b"--from"
        },
    ) else {
        return Ok(local_path_candidates_at(
            current,
            directories_only,
            base,
            policy,
        ));
    };
    if crate::s3::prefix::is_storage(endpoint_text) {
        // S3 keys are not SSH paths. Tab must not open an SSH connection or
        // start a credential-provider process just to complete an object key.
        return Ok(Vec::new());
    }
    let Some(endpoint) = parse_native_endpoint(Some(endpoint_text))? else {
        return Ok(local_path_candidates_at(
            current,
            directories_only,
            base,
            policy,
        ));
    };
    remote_path_candidates(command, args, endpoint, current, Vec::new(), base, policy)
}

fn source_base(args: &[Vec<u8>]) -> Option<SourceBase<'_>> {
    find_option_bytes(args, b"--root")
        .map(SourceBase::Root)
        .or_else(|| find_option_bytes(args, b"--cwd").map(SourceBase::Cwd))
        .or_else(|| find_option_bytes(args, b"-C").map(SourceBase::Cwd))
}

fn complete_rsync_operand(args: &[Vec<u8>], current: &[u8]) -> Result<Vec<Candidate>> {
    if let Some((authority, path)) = split_rsync_remote(current) {
        let authority_text =
            std::str::from_utf8(authority).context("remote endpoint is not UTF-8")?;
        let Some(endpoint) = parse_native_endpoint(Some(authority_text))? else {
            return Ok(Vec::new());
        };
        if endpoint.port.is_some() {
            return Ok(Vec::new());
        }
        let mut wrapper = authority.to_vec();
        wrapper.push(b':');
        return remote_path_candidates(
            "rsync",
            args,
            endpoint,
            path,
            wrapper,
            None,
            PathCompletionPolicy::new(OperatorSymlinkPolicy::TrustedOwner, true),
        );
    }
    let mut candidates = local_path_candidates_at(
        current,
        false,
        None,
        PathCompletionPolicy::new(OperatorSymlinkPolicy::TrustedOwner, true),
    );
    candidates.extend(endpoint_candidates(
        current,
        EndpointSyntax::Rsync,
        pscope_from_args("rsync", args),
    ));
    Ok(candidates)
}

fn split_rsync_remote(value: &[u8]) -> Option<(&[u8], &[u8])> {
    if value.starts_with(b"/") || value.starts_with(b"./") || value.starts_with(b"../") {
        return None;
    }
    let slash = value.iter().position(|byte| *byte == b'/');
    let separator = if let Some(open) = value.iter().position(|byte| *byte == b'[') {
        let close = value[open + 1..]
            .iter()
            .position(|byte| *byte == b']')
            .map(|relative| open + 1 + relative)?;
        value
            .get(close + 1)
            .is_some_and(|byte| *byte == b':')
            .then_some(close + 1)
    } else {
        value.iter().position(|byte| *byte == b':')
    }?;
    if slash.is_some_and(|slash| slash < separator)
        || separator == 0
        || value.get(separator + 1) == Some(&b':')
    {
        return None;
    }
    Some((&value[..separator], &value[separator + 1..]))
}

fn remote_path_candidates(
    command: &str,
    args: &[Vec<u8>],
    endpoint: NativeEndpoint,
    current: &[u8],
    wrapper: Vec<u8>,
    base: Option<SourceBase<'_>>,
    policy: PathCompletionPolicy,
) -> Result<Vec<Candidate>> {
    if has_explicit_rsh(command, args) || endpoint.host.starts_with('@') {
        return Ok(Vec::new());
    }
    let (directory, typed_directory, prefix) = split_path(current);
    let Some(directory) = apply_path_base(base, &directory) else {
        return Ok(Vec::new());
    };
    let syq_path = find_option_value(
        args,
        if command == "rsync" {
            b"--rsync-path"
        } else {
            b"--syq-path"
        },
    )
    .map(str::to_owned);
    let no_bootstrap = contains_option(
        args,
        if command == "rsync" {
            b"--syq-no-bootstrap"
        } else {
            b"--no-bootstrap"
        },
    );
    let pscope = pscope_from_args(command, args).map(PathBuf::from);
    let explicit = find_option_bytes(
        args,
        if command == "rsync" {
            b"--syq-auth-from"
        } else {
            b"--auth-from"
        },
    )
    .map(std::str::from_utf8)
    .transpose()?
    .map(crate::cli::parse_auth_from)
    .transpose()?;
    let domain = crate::persistence::Domain::select(pscope.as_deref())?;
    let auth_from = crate::auth_from::resolve(&domain, &endpoint.host, explicit)?;
    // Before the listing thread starts ssh, and before any thread.
    crate::agent_socket::repair_from_tmux();
    let endpoint_for_thread = endpoint.clone();
    let directory_for_thread = directory.path;
    let root_for_thread = directory.confined_root;
    let prefix_for_thread = prefix.clone();
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let connection = connect_completion_endpoint(
            endpoint_for_thread,
            &domain,
            auth_from,
            syq_path,
            no_bootstrap,
        );
        match connection {
            Ok(mut connection) => {
                let detailed = details_requested();
                let result = start_remote_listing(
                    &mut connection,
                    directory_for_thread.clone(),
                    root_for_thread.clone(),
                    prefix_for_thread.clone(),
                    policy,
                    detailed,
                );
                let names_available = result.is_ok();
                let _ = sender.send(result);
                if names_available && detailed {
                    let result = receive_remote_entries(&mut connection, &prefix_for_thread);
                    let _ = sender.send(result);
                }
                // Return entries before connection teardown, which can cost
                // another network round trip. Process exit retires this worker.
                drop(connection);
            }
            Err(error) => {
                let _ = sender.send(Err(error));
            }
        }
    });
    let (entries, details) = receive_remote_listing(receiver, details_requested())?;
    let mut candidates = path_candidates_from_entries(&wrapper, &typed_directory, &prefix, entries);
    for (candidate, detail) in candidates.iter_mut().zip(details) {
        candidate.detail = Some(detail);
    }
    Ok(candidates)
}

fn connect_completion_endpoint(
    mut endpoint: NativeEndpoint,
    domain: &crate::persistence::Domain,
    auth_from: AuthFrom,
    syq_path: Option<String>,
    no_bootstrap: bool,
) -> Result<RemoteConn> {
    let cached = crate::destination::ssh::persistent::select_cached(domain, &endpoint, &auth_from)?;
    let mut rsh = vec!["ssh".into()];
    let ssh_multiplexer = if let Some(cached) = cached {
        endpoint = cached.endpoint().clone();
        rsh.extend(
            cached
                .options()
                .into_iter()
                .map(|option| {
                    option
                        .into_string()
                        .map_err(|_| anyhow!("approved SSH option is not UTF-8"))
                })
                .collect::<Result<Vec<_>>>()?,
        );
        // These options require the existing approved master. Neither the
        // completion helper nor a disappearing socket may start a new login.
        Some(Arc::new(SshMultiplexer::approved(cached.control(), None)))
    } else {
        if let AuthFrom::Provider(provider) = auth_from {
            bail!("no live approved account connection for {} through {provider}; connect first with syq persist connect {} --auth-from {provider}", endpoint.label(), endpoint.label());
        }
        let persistent = crate::persistence::scope_for_implicit_ssh(domain.explicit_path())
            .and_then(|scope| {
                scope
                    .map(|scope| {
                        SshMultiplexer::persistent(
                            &scope,
                            endpoint.user.as_deref(),
                            &endpoint.host,
                            endpoint.port,
                            None,
                        )
                    })
                    .transpose()
            });
        let persistent = match persistent {
            Ok(multiplexer) => multiplexer,
            Err(error) if domain.is_default() => {
                crate::output::diagnostic!("syq: warning: cannot use persistent SSH connections ({error:#}); continuing without persistence");
                None
            }
            Err(error) => return Err(error),
        };
        Some(Arc::new(match persistent {
            Some(multiplexer) => multiplexer,
            None => SshMultiplexer::new()?,
        }))
    };
    for option in [
        "BatchMode=yes",
        "ConnectTimeout=3",
        "ConnectionAttempts=1",
        "ServerAliveInterval=5",
        "ServerAliveCountMax=1",
    ] {
        rsh.extend(["-o".into(), option.into()]);
    }
    let spec = RemoteSpec {
        syq_path: syq_path.clone(),
        bootstrap_helper: syq_path.is_none() && !no_bootstrap,
        ssh_multiplexer,
        quiet: true,
        ..RemoteSpec::new(endpoint.user, endpoint.host, endpoint.port, rsh)
    };
    spec.connect_completion()
}

type RemoteEntries = (Vec<CompletionEntry>, Vec<String>);

fn receive_remote_listing(
    receiver: std::sync::mpsc::Receiver<Result<RemoteEntries>>,
    detailed: bool,
) -> Result<RemoteEntries> {
    let (mut entries, mut details) = receiver
        .recv_timeout(REMOTE_COMPLETION_DEADLINE)
        .map_err(|_| anyhow!("remote completion timed out after 40 seconds"))??;
    if detailed {
        match receiver.recv_timeout(COMPLETION_DETAILS_DEADLINE) {
            Ok(Ok(result)) => (entries, details) = result,
            _ => details = vec!["[metadata unavailable]".into(); entries.len()],
        }
    }
    Ok((entries, details))
}

fn start_remote_listing(
    connection: &mut RemoteConn,
    directory: Vec<u8>,
    confined_root: Option<Vec<u8>>,
    prefix: Vec<u8>,
    policy: PathCompletionPolicy,
    include_details: bool,
) -> Result<RemoteEntries> {
    // Both requests may cross the network together. The server's ordered
    // replies still make names available before optional metadata, so slow
    // metadata retains its separate timeout without another request round trip.
    connection.send(remote_listing_request(
        directory.clone(),
        confined_root.clone(),
        prefix.clone(),
        policy,
        false,
    ))?;
    if include_details {
        // Metadata is optional; a failed send must not discard a names
        // response that the peer may already have sent.
        let _ = connection.send(remote_listing_request(
            directory,
            confined_root,
            prefix.clone(),
            policy,
            true,
        ));
    }
    receive_remote_entries(connection, &prefix)
}

fn remote_listing_request(
    directory: Vec<u8>,
    confined_root: Option<Vec<u8>>,
    prefix: Vec<u8>,
    policy: PathCompletionPolicy,
    detailed: bool,
) -> Request {
    Request::ListDir {
        directory,
        confined_root,
        prefix,
        limit: MAX_DIRECTORY_CANDIDATES,
        symlink_policy: policy.parents,
        detailed,
        follow_final_symlinks: policy.follow_final_symlinks,
    }
}

fn receive_remote_entries(connection: &mut RemoteConn, prefix: &[u8]) -> Result<RemoteEntries> {
    match connection.recv()? {
        Response::DirectoryEntries { entries, .. } => {
            Ok((validate_completion_entries(entries, prefix)?, Vec::new()))
        }
        Response::DetailedDirectoryEntries {
            entries,
            mut details,
            truncated,
        } => {
            if entries.len() != details.len() || details.iter().any(|detail| detail.len() > 16384) {
                bail!("invalid remote completion details");
            }
            let entries = validate_completion_entries(entries, prefix)?;
            if truncated {
                if let Some(last) = details.last_mut() {
                    last.push_str(" [listing limited; narrow the prefix]");
                }
            }
            let details = details
                .iter()
                .map(|detail| crate::completion_details::display_bytes(detail.as_bytes()))
                .collect();
            Ok((entries, details))
        }
        Response::EndpointError(error) => Err(crate::conn::endpoint_error(error)),
        Response::Err(error) => bail!("list remote directory: {error}"),
        response => bail!("unexpected remote completion response: {response:?}"),
    }
}

fn validate_completion_entries(
    entries: Vec<CompletionEntry>,
    prefix: &[u8],
) -> Result<Vec<CompletionEntry>> {
    if entries.len() > usize::from(MAX_DIRECTORY_CANDIDATES) {
        bail!("remote completion returned too many entries");
    }
    for entry in &entries {
        if entry.name.is_empty()
            || entry.name == b"."
            || entry.name == b".."
            || entry.name.contains(&0)
            || entry.name.contains(&b'/')
            || !entry.name.starts_with(prefix)
        {
            bail!("remote completion returned an unsafe directory entry");
        }
    }
    Ok(entries)
}

fn local_path_candidates(current: &[u8], directories_only: bool) -> Vec<Candidate> {
    local_path_candidates_at(
        current,
        directories_only,
        None,
        PathCompletionPolicy::new(OperatorSymlinkPolicy::FollowAll, true),
    )
}

fn local_path_candidates_at(
    current: &[u8],
    directories_only: bool,
    base: Option<SourceBase<'_>>,
    policy: PathCompletionPolicy,
) -> Vec<Candidate> {
    if current == b"~" && !matches!(base, Some(SourceBase::Root(_))) {
        return std::env::var_os("HOME")
            .map(|_| vec![Candidate::prefix(b"~/".to_vec())])
            .unwrap_or_default();
    }
    if current.starts_with(b"~") && !current.starts_with(b"~/") {
        return Vec::new();
    }
    let (directory, typed_directory, prefix) = split_path(current);
    let Some(directory) = apply_path_base(base, &directory) else {
        return Vec::new();
    };
    // Local completion lists the whole directory and leaves out entries it
    // cannot read, where an endpoint caps its reply and fails instead.
    let Ok((entries, _)) = crate::fsops::list_completion_directory(
        &directory.path,
        directory.confined_root.as_deref(),
        &prefix,
        usize::MAX,
        policy.parents,
        policy.follow_final_symlinks,
        directories_only,
        true,
    ) else {
        return Vec::new();
    };
    let details = if details_requested() {
        let path = crate::fsops::resolve(&directory.path);
        let detail_entries = entries.clone();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let _ = sender.send(crate::completion_details::describe(&path, &detail_entries));
        });
        receiver
            .recv_timeout(COMPLETION_DETAILS_DEADLINE)
            .unwrap_or_else(|_| vec!["[metadata unavailable]".into(); entries.len()])
    } else {
        Vec::new()
    };
    let mut candidates = path_candidates_from_entries(&[], &typed_directory, &prefix, entries);
    for (candidate, detail) in candidates.iter_mut().zip(details) {
        candidate.detail = Some(detail);
    }
    candidates
}

fn apply_path_base(base: Option<SourceBase<'_>>, directory: &[u8]) -> Option<CompletionDirectory> {
    let Some(base) = base else {
        return Some(CompletionDirectory {
            path: directory.to_vec(),
            confined_root: None,
        });
    };
    let (base, confined_root) = match base {
        SourceBase::Cwd(base) => {
            if directory.starts_with(b"/")
                || directory == b"~"
                || directory.starts_with(b"~/")
                || base.is_empty()
            {
                return Some(CompletionDirectory {
                    path: directory.to_vec(),
                    confined_root: None,
                });
            }
            (base, None)
        }
        SourceBase::Root(root) => {
            if !root_relative_directory_is_safe(directory) {
                return None;
            }
            (root, Some(root.to_vec()))
        }
    };
    if directory == b"." {
        return Some(CompletionDirectory {
            path: base.to_vec(),
            confined_root,
        });
    }
    let mut joined = base.to_vec();
    if !joined.is_empty() && !joined.ends_with(b"/") {
        joined.push(b'/');
    }
    joined.extend_from_slice(directory);
    Some(CompletionDirectory {
        path: joined,
        confined_root,
    })
}

fn root_relative_directory_is_safe(directory: &[u8]) -> bool {
    if directory.starts_with(b"/") || directory == b"~" || directory.starts_with(b"~/") {
        return false;
    }
    let mut depth = 0usize;
    for component in directory.split(|byte| *byte == b'/') {
        match component {
            b"" | b"." => {}
            b".." if depth == 0 => return false,
            b".." => depth -= 1,
            _ => depth += 1,
        }
    }
    true
}

fn split_path(value: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    match value.iter().rposition(|byte| *byte == b'/') {
        Some(separator) => {
            let typed_directory = value[..=separator].to_vec();
            let directory = if separator == 0 {
                b"/".to_vec()
            } else {
                value[..separator].to_vec()
            };
            (directory, typed_directory, value[separator + 1..].to_vec())
        }
        None => (b".".to_vec(), Vec::new(), value.to_vec()),
    }
}

fn path_candidates_from_entries(
    wrapper: &[u8],
    typed_directory: &[u8],
    prefix: &[u8],
    entries: Vec<CompletionEntry>,
) -> Vec<Candidate> {
    let mut candidates = Vec::new();
    for entry in entries {
        if !entry.name.starts_with(prefix) {
            continue;
        }
        let mut value = Vec::with_capacity(
            wrapper.len() + typed_directory.len() + entry.name.len() + usize::from(entry.directory),
        );
        value.extend_from_slice(wrapper);
        value.extend_from_slice(typed_directory);
        value.extend_from_slice(&entry.name);
        if entry.directory {
            value.push(b'/');
            candidates.push(Candidate::prefix(value));
        } else {
            candidates.push(Candidate::text(value));
        }
    }
    candidates
}

fn auth_from_candidates(current: &[u8], explicit_scope: Option<&str>) -> Vec<Candidate> {
    [b"auto".to_vec(), b"ssh".to_vec()]
        .into_iter()
        .filter(|value| value.starts_with(current))
        .map(Candidate::text)
        .chain(return_name_candidates(current))
        .chain(endpoint_candidates(
            current,
            EndpointSyntax::Native,
            explicit_scope,
        ))
        .collect()
}

fn endpoint_candidates(
    current: &[u8],
    syntax: EndpointSyntax,
    explicit_scope: Option<&str>,
) -> Vec<Candidate> {
    // A leading @ selects a registered receiving name, never an empty SSH
    // username. Do not turn ordinary host inventory into receiving names.
    if current.starts_with(b"@") {
        return Vec::new();
    }
    let typed = std::str::from_utf8(current).unwrap_or_default();
    let typed_user = typed.rsplit_once('@').map(|(user, _)| user);
    let mut endpoints = Vec::new();
    let scope = explicit_scope.map(Path::new);
    if let Ok(records) = crate::persistence::completion_endpoints(scope) {
        endpoints.extend(records.into_iter().map(|record| NativeEndpoint {
            user: record.user,
            host: record.host,
            port: record.port,
        }));
    }
    if let Ok(cache) = read_cache() {
        endpoints.extend(cache.endpoints.into_iter().map(|cached| cached.endpoint()));
    }
    endpoints.extend(ssh_config_endpoints());
    endpoints.extend(known_hosts());

    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for mut endpoint in endpoints {
        if endpoint.user.is_none() {
            endpoint.user = typed_user.map(str::to_owned);
        }
        if typed_user.is_some() && endpoint.user.as_deref() != typed_user {
            continue;
        }
        let Some(mut label) = endpoint_candidate_value(&endpoint, typed, syntax) else {
            continue;
        };
        if !seen.insert(label.clone()) {
            continue;
        }
        if matches!(syntax, EndpointSyntax::Rsync) {
            label.push(':');
            candidates.push(Candidate::prefix(label.into_bytes()));
        } else {
            candidates.push(Candidate::text(label.into_bytes()));
        }
    }
    candidates
}

fn endpoint_candidate_value(
    endpoint: &NativeEndpoint,
    typed: &str,
    syntax: EndpointSyntax,
) -> Option<String> {
    if matches!(syntax, EndpointSyntax::Rsync) && endpoint.port.is_some() {
        return None;
    }
    let label = endpoint.label();
    if !label.starts_with(typed) || parse_native_endpoint(Some(&label)).is_err() {
        return None;
    }
    Some(label)
}

fn ssh_config_endpoints() -> Vec<NativeEndpoint> {
    let mut paths = vec![PathBuf::from("/etc/ssh/ssh_config")];
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        paths.insert(0, PathBuf::from(home).join(".ssh/config"));
    }
    let mut endpoints = Vec::new();
    for path in paths {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or_default();
            let Ok(words) = shell_words::split(line) else {
                continue;
            };
            if words
                .first()
                .is_some_and(|word| word.eq_ignore_ascii_case("host"))
            {
                for host in words.into_iter().skip(1).filter(|host| {
                    !host.is_empty() && !host.bytes().any(|byte| matches!(byte, b'*' | b'?' | b'!'))
                }) {
                    if let Ok(Some(endpoint)) = parse_native_endpoint(Some(&host)) {
                        endpoints.push(endpoint);
                    }
                }
            }
        }
    }
    endpoints
}

fn known_hosts() -> Vec<NativeEndpoint> {
    let mut paths = vec![PathBuf::from("/etc/ssh/ssh_known_hosts")];
    if let Some(home) = std::env::var_os("HOME").filter(|value| !value.is_empty()) {
        let ssh = PathBuf::from(home).join(".ssh");
        paths.insert(0, ssh.join("known_hosts2"));
        paths.insert(0, ssh.join("known_hosts"));
    }
    let mut endpoints = Vec::new();
    for path in paths {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines() {
            let mut fields = line.split_ascii_whitespace();
            let Some(first) = fields.next() else {
                continue;
            };
            if first.starts_with('#') {
                continue;
            }
            let hosts = if first.starts_with('@') {
                fields.next().unwrap_or_default()
            } else {
                first
            };
            for host in hosts.split(',') {
                if host.is_empty()
                    || host.starts_with('|')
                    || host.bytes().any(|byte| matches!(byte, b'*' | b'?' | b'!'))
                {
                    continue;
                }
                let spelling = if host.matches(':').count() > 1 && !host.starts_with('[') {
                    format!("[{host}]")
                } else {
                    host.to_owned()
                };
                if let Ok(Some(endpoint)) = parse_native_endpoint(Some(&spelling)) {
                    endpoints.push(endpoint);
                }
            }
        }
    }
    endpoints
}

fn has_explicit_rsh(command: &str, args: &[Vec<u8>]) -> bool {
    let names: &[&[u8]] = if command == "rsync" {
        &[b"-e", b"--rsh"]
    } else {
        &[b"--rsh"]
    };
    option_arguments(args).any(|argument| {
        (command == "rsync" && rsync_short_cluster_has_rsh(argument))
            || names.contains(&argument)
            || names.iter().any(|name| {
                name.starts_with(b"--")
                    && argument.starts_with(name)
                    && argument.get(name.len()) == Some(&b'=')
            })
    })
}

fn rsync_short_cluster_has_rsh(argument: &[u8]) -> bool {
    let Some(cluster) = argument.strip_prefix(b"-") else {
        return false;
    };
    if cluster.is_empty() || cluster.starts_with(b"-") {
        return false;
    }
    for option in cluster {
        match option {
            b'e' => return true,
            // `-B` consumes the rest of its token, so an `e` there is data.
            b'B' => return false,
            _ => {}
        }
    }
    false
}

fn pscope_from_args<'a>(command: &str, args: &'a [Vec<u8>]) -> Option<&'a str> {
    find_option_value(
        args,
        if command == "rsync" {
            b"--syq-pscope"
        } else {
            b"--pscope"
        },
    )
}

fn find_option_value<'a>(args: &'a [Vec<u8>], option: &[u8]) -> Option<&'a str> {
    find_option_bytes(args, option).and_then(|value| std::str::from_utf8(value).ok())
}

fn find_option_bytes<'a>(args: &'a [Vec<u8>], option: &[u8]) -> Option<&'a [u8]> {
    let mut found = None;
    let mut index = 0;
    while index < args.len() {
        if args[index] == b"--" {
            break;
        }
        if args[index] == option {
            if let Some(value) = args.get(index + 1) {
                if value == b"--" {
                    break;
                }
                found = Some(value.as_slice());
            }
            index += 2;
            continue;
        }
        if args[index].starts_with(option) && args[index].get(option.len()) == Some(&b'=') {
            found = Some(&args[index][option.len() + 1..]);
        }
        index += 1;
    }
    found
}

fn contains_option(args: &[Vec<u8>], option: &[u8]) -> bool {
    option_arguments(args).any(|argument| argument == option)
}

fn option_arguments(args: &[Vec<u8>]) -> impl Iterator<Item = &[u8]> {
    args.iter()
        .map(Vec::as_slice)
        .take_while(|argument| *argument != b"--")
}

const BASH_ADAPTER: &str = r#"# syq dynamic completion
_syq_complete() {
    local record kind no_space=0 details=0 width
    [[ ${COMP_TYPE-} == 63 ]] && details=1
    COMPREPLY=()
    while IFS= read -r -d '' record; do
        kind=${record:0:1}
        if [[ $kind == d && $details == 1 ]]; then
            # A row wider than half the terminal forces one match per line.
            width=$(( ${COLUMNS:-80} / 2 + 1 ))
            printf -v record '%-*s' "$width" "${record:1}"
            COMPREPLY+=("$record")
        elif [[ $kind != d ]]; then
            COMPREPLY+=("${record:1}")
        fi
        [[ $kind == p ]] && no_space=1
    done < <(SYQ_COMPLETION_DETAILS=$details command syq completion __complete-bash "${COMP_WORDS[COMP_CWORD]-}" -- "${COMP_LINE:0:COMP_POINT}")
    if (( details )); then
        compopt +o filenames -o nosort 2>/dev/null || true
    else
        compopt -o filenames 2>/dev/null || true
    fi
    (( no_space )) && compopt -o nospace 2>/dev/null || true
}
complete -F _syq_complete syq
"#;

const ZSH_ADAPTER: &str = r#"#compdef syq
_syq_complete() {
    local record kind description tilde=
    local -a values prefixes descriptions prefix_descriptions arguments
    # Send words with the shell's quoting removed, as Bash and fish do. The
    # current word stops at the cursor; inside an open quote, PREFIX already
    # has the quote removed.
    arguments=("${(Q)words[@]}")
    if [[ -n $compstate[quote] ]]; then
        arguments[CURRENT]=$PREFIX
    else
        arguments[CURRENT]=${(Q)PREFIX}
    fi
    # compadd would quote a leading ~, also after --option=, so the shell or
    # syq no longer expands it. Keep that ~ on the line and add only what
    # follows it.
    if [[ -z $compstate[quote] && $PREFIX == (|--[^=]#=)\~* ]]; then
        tilde=${PREFIX%%/*}
        compset -P "${(b)tilde}"
    fi
    while IFS= read -r -d $'\0' record; do
        kind=${record[1]}
        IFS= read -r -d $'\0' description || break
        record=${record[2,-1]}
        if [[ -n $tilde && ${record[1,$#tilde]} == "$tilde" ]]; then
            record=${record[$#tilde+1,-1]}
        fi
        if [[ $kind == p ]]; then
            prefixes+=("$record")
            prefix_descriptions+=("$description")
        else
            values+=("$record")
            descriptions+=("$description")
        fi
    done < <(SYQ_COMPLETION_DETAILS=1 command syq completion __complete zsh "$((CURRENT - 1))" -- "${arguments[@]}")
    (( ${#values} )) && compadd -l -d descriptions -- "${values[@]}"
    (( ${#prefixes} )) && compadd -l -d prefix_descriptions -S '' -- "${prefixes[@]}"
}
compdef _syq_complete syq
"#;

const FISH_ADAPTER: &str = r#"# syq dynamic completion
function __syq_complete
    set -l words (commandline -opc)
    set -l index (count $words)
    # Match what fish compares candidates with: the token without quoting.
    set -l current (commandline -ct | string unescape)
    SYQ_COMPLETION_DETAILS=1 command syq completion __complete fish $index -- $words "$current" | string split0
end
complete -c syq -f -a '(__syq_complete)'
"#;

pub(crate) fn command_for_help() -> clap::Command {
    crate::help::configure(CompletionCommand::command())
}

#[cfg(test)]
mod tests;
