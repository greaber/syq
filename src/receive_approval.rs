//! Local approval decisions. Remote requests cannot submit decisions;
//! only the receiving user's private control socket and owned desktop UI can.
use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) mod accounts;
pub(crate) mod provider_accounts;
pub(crate) use accounts::{AccountIdentity, AccountPermission};
pub(crate) use provider_accounts::ProviderLoginPermission;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountDecision {
    Session,
    Remember,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Deny,
    Allow,
    Remember,
}

pub(crate) const TIMEOUT: Duration = Duration::from_secs(300);
/// Desktop prompts show about this much of a requesting command;
/// `persist receive pending` shows all of it.
const DESKTOP_COMMAND_CHARS: usize = 400;
/// Desktop prompts list this many of a request's sources, then how many
/// more there are; `persist receive pending` lists them all.
const DESKTOP_SOURCES: usize = 3;
/// Longer titles are truncated by the macOS dialog; the directory then moves
/// into the body.
const TITLE_CHARS: usize = 40;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    #[default]
    Ask,
    Always,
}
impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ask => "approval required",
            Self::Always => "automatic approval",
        })
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Notifications {
    #[default]
    Desktop,
    Off,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    #[default]
    Copy,
    Command,
    Ssh,
    ProviderSsh,
    Storage,
    Source,
    Send,
}
impl Kind {
    pub(crate) fn is_copy(&self) -> bool {
        *self == Self::Copy
    }
}

/// Who is asking: the server as this machine names it, and the receiving
/// profile the request arrived on. Both come from local configuration.
#[derive(Clone, Debug)]
pub(crate) struct Requester {
    pub server: String,
    pub profile: String,
    /// For a login to this SSH authorization provider, the provider's own
    /// account. The provider cannot tell which server made the login, so
    /// `server` names only the account.
    pub provider_account: Option<String>,
}
impl Requester {
    /// A login to this SSH authorization provider's account `user`, on
    /// receiving profile `profile`.
    pub(crate) fn provider_login(user: &str, profile: &str) -> Self {
        Self {
            server: format!("a server logged in to provider account {user}"),
            profile: profile.into(),
            provider_account: Some(user.into()),
        }
    }
}
impl std::fmt::Display for Requester {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // As a provider's account-access prompts name it.
        let kind = match self.provider_account {
            Some(_) => "provider",
            None => "receiving",
        };
        write!(f, "{} ({kind} profile @{})", self.server, self.profile)
    }
}

/// What a prompt for a request through an SSH authorization provider says
/// about who asks: the provider knows only that a login to `account` sent it.
fn unconfirmed_requester(account: &str) -> String {
    format!(
        "syq can't confirm which server is asking: any machine that can log in to provider account {account} over SSH can send this request. Only the login that sent it receives what approving it signs"
    )
}

/// The other server a copy approved here goes to, and what approving it
/// sets up there first.
#[derive(Clone, Copy)]
pub(crate) struct Remote<'a> {
    pub target: &'a str,
    pub enrollment: crate::restricted::EnrollmentState,
    /// For a copy between two other servers, the source, which runs the
    /// copy, and what approving it sets up there first.
    pub source: Option<(&'a str, crate::restricted::EnrollmentState)>,
}

/// `path`, a source the command names, as it is read: inside `base`, the
/// command's -C or --root directory, unless it is absolute or in the home
/// directory. The source expands an exact `~` or a leading `~/` to its own
/// home before looking at `base`, so those stay as written, in the source's
/// home; `./~/x` is an ordinary relative path.
fn source_path(base: Option<&[u8]>, path: &[u8]) -> Vec<u8> {
    let in_home = path == b"~" || path.starts_with(b"~/");
    let Some(base) = base.filter(|_| !path.starts_with(b"/") && !in_home) else {
        return path.to_vec();
    };
    let mut relative = path;
    while let Some(rest) = relative.strip_prefix(b"./") {
        relative = rest;
    }
    if relative.is_empty() || relative == b"." {
        return base.to_vec();
    }
    [base.strip_suffix(b"/").unwrap_or(base), b"/", relative].concat()
}

/// `path`, a source the command names on `server`, as it is read there,
/// with the server: `user@host:/path`.
fn on_server(server: &crate::cli::NativeEndpoint, base: Option<&[u8]>, path: &[u8]) -> String {
    let label = match &server.user {
        Some(user) => format!("{user}@{}", server.host),
        None => server.host.clone(),
    };
    crate::approval_command::display_arg(
        &[label.as_bytes(), b":", &source_path(base, path)].concat(),
    )
}

/// What approving a copy sets up on `target` before it starts, after the
/// copy's own `permission`.
fn setup_text(target: &str, enrollment: crate::restricted::EnrollmentState) -> String {
    match enrollment {
        crate::restricted::EnrollmentState::Missing => format!(
            "Also sets up restricted copying on {target:?}: adds a key to its ~/.ssh/authorized_keys that can only start syq's receiver for copies you approve, and installs syq {} in ~/.local/lib/syq. Remove it with `syq receiver revoke`",
            crate::identity::build()
        ),
        crate::restricted::EnrollmentState::Outdated => format!(
            "Also updates restricted copying on {target:?}: installs syq {} in ~/.local/lib/syq and rewrites syq's line in its ~/.ssh/authorized_keys, whose key can only start syq's receiver for copies you approve",
            crate::identity::build()
        ),
        crate::restricted::EnrollmentState::Ready => format!("Signs this copy with your SSH login key for {target:?}; the server keeps a key that can only start syq's receiver there"),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Summary {
    pub id: String,
    pub from: String,
    pub expires_at: u64,
    pub notification: String,
    /// The requesting command, one displayed argument per element. Commands
    /// run on this machine keep their literal arguments in `argv`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    // Local desktop presentation only: preserve the released pending JSON shape.
    #[serde(skip)]
    server: String,
    /// The requesting process's working directory, as the server showed it.
    #[serde(skip)]
    server_cwd: String,
    /// The prompt's request: "wants to download" "to" where, the notes,
    /// then "from" what. The destination and the notes come first, so that
    /// a long list of sources cannot push them out of view. Copy sources
    /// stay as the command named them, quoted; the destination is resolved.
    #[serde(skip)]
    verb: &'static str,
    #[serde(skip)]
    preposition: &'static str,
    #[serde(skip)]
    target: String,
    /// Facts the command does not show, such as how long storage requests
    /// stay valid.
    #[serde(skip)]
    notes: Vec<String>,
    /// The word that introduces `sources`, if any.
    #[serde(skip)]
    sources_heading: &'static str,
    #[serde(skip)]
    sources: Vec<String>,
    #[serde(flatten)]
    pub details: Details,
}
// Preserve the released copy JSON fields. Commands have their own explicit
// kind and no fabricated copy fields: old copy-only readers reject them.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Details {
    /// Files this machine sends to the requesting server.
    Send {
        kind: SendKind,
        /// The exact paths on this machine, each with what it may be.
        paths: Vec<String>,
        permission: String,
        max_bytes: u64,
        max_entries: u64,
    },
    Source {
        kind: SourceKind,
        source: String,
        scopes: Vec<String>,
        permission: String,
        max_bytes: u64,
        max_entries: u64,
    },
    ProviderSsh {
        kind: ProviderSshKind,
        destination: String,
        permission: String,
        provider_account: ProviderLoginPermission,
    },
    Ssh {
        kind: SshKind,
        reusable: bool,
        destination: String,
        permission: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<AccountPermission>,
    },
    Storage {
        kind: StorageKind,
        description: String,
    },
    Command {
        kind: CommandKind,
        argv: Vec<String>,
        cwd: String,
        permission: String,
    },
    Copy {
        destination: String,
        permission: String,
        max_bytes: u64,
        max_entries: u64,
        max_delete: u64,
        preserve_permissions: bool,
        /// What the server could do with the requested options or its
        /// mapping file that a copy of plain files cannot, each completing
        /// "The server ...". Absent when there is nothing to warn about,
        /// unless the copy preserves permissions: then an empty list tells
        /// this request from one stored by an earlier release, which had no
        /// list and shows the permissions warning.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        warnings: Option<Vec<String>>,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CommandKind {
    Command,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SshKind {
    Ssh,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProviderSshKind {
    ProviderSsh,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StorageKind {
    Storage,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SourceKind {
    Source,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SendKind {
    Send,
}
impl Summary {
    fn new(
        from: &Requester,
        command: &[Vec<u8>],
        cwd: &str,
        request: &crate::destination::CopyRequest,
        lifetime: Duration,
        remote: Option<Remote<'_>>,
    ) -> Result<Self> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("approval ID: {e}"))?;
        let permission = if request.rules.copy.options.dry_run {
            "Preview only; no filesystem changes"
        } else {
            use crate::delegation::ExistingDestinationPolicy::*;
            match request.rules.copy.policy.existing {
                Replace | KeepFiles => "May create and overwrite matching entries",
                Skip => "May create new entries; keep existing entries",
                MustExist => "May change existing entries only",
            }
        };
        // Debug formatting preserves unusual bytes and escapes terminal
        // control characters. Do not interpret remote text as UI markup.
        // A copy to another server keeps its requested path; the operation's
        // own destination is a placeholder until that server resolves it.
        let (destination, permission) = match remote {
            None => (
                format!(
                    "{:?}",
                    std::ffi::OsStr::from_bytes(&request.rules.copy.destination)
                ),
                permission.to_owned(),
            ),
            // Automatic approval of writes to this machine does not authorize
            // use of its SSH credentials on another host; say what that use is.
            Some(Remote {
                target,
                enrollment,
                source,
            }) => (
                format!(
                    "{:?} on {target:?} using your SSH access",
                    std::ffi::OsStr::from_bytes(&remote_path(&request.destination))
                ),
                match source {
                    None => format!("{permission}. {}", setup_text(target, enrollment)),
                    // The source runs the copy with its own receiver, which
                    // reads only what the command names there.
                    Some((source, source_enrollment)) => format!(
                        "{permission}. {source:?} runs the copy and sends the files the command names directly to {target:?}. {}. {}",
                        setup_text(source, source_enrollment),
                        setup_text(target, enrollment)
                    ),
                },
            ),
        };
        // Sources stay as the command wrote them, relative to `cwd` on the
        // server; only the destination is resolved, by this machine.
        let parsed = crate::approval_command::parse(command).ok();
        // Files on another server are named with it, where the command reads
        // them: from its -C or --root directory there.
        let source_server = remote
            .and_then(|remote| remote.source)
            .and_then(|(source, _)| {
                crate::cli::parse_native_endpoint(Some(source))
                    .ok()
                    .flatten()
            });
        let sources = parsed
            .as_ref()
            .map(|args| {
                let count = args.native.locations.len().saturating_sub(1);
                let base = args
                    .native
                    .source_root
                    .as_deref()
                    .or(args.native.source_cwd.as_deref());
                args.native
                    .locations
                    .iter()
                    .take(count)
                    .map(|location| match &source_server {
                        None => crate::approval_command::quote_arg(&location.path),
                        Some(server) => on_server(server, base, &location.path),
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let mut notes = copy_notes(request, remote.is_some());
        // On another server, the receiver follows links in the destination
        // path wherever they lead in the account, as the account would.
        if remote.is_some()
            && parsed
                .as_ref()
                .is_some_and(|args| args.follows_native_destination_paths())
        {
            notes.push(
                "follows symlinks in the destination path, so it can write where they lead rather than to the path shown"
                    .to_owned(),
            );
        }
        // Who asks comes first, in the prompt and in the permission that
        // `persist receive pending` shows, which has no notes.
        let unconfirmed = from.provider_account.as_deref().map(unconfirmed_requester);
        let permission = match &unconfirmed {
            Some(unconfirmed) => format!("{unconfirmed}. {permission}"),
            None => permission,
        };
        notes.splice(0..0, unconfirmed);
        if let Some(server) = &source_server {
            if let Some(port) = server.port {
                notes.push(format!("the source's SSH port is {port}"));
            }
            if parsed
                .as_ref()
                .is_some_and(|args| args.follows_native_source_paths())
            {
                notes.push(
                    "follows symlinks in the sources, so it can send files outside the paths shown"
                        .to_owned(),
                );
            }
        }
        let prunes = parsed.as_ref().is_some_and(|args| args.delete);
        let target = match remote {
            None => local_path(&request.rules.copy.destination),
            Some(Remote { target, .. }) => crate::approval_command::display_arg(
                &[
                    target.as_bytes(),
                    b":",
                    remote_path(&request.destination).as_slice(),
                ]
                .concat(),
            ),
        };
        Ok(Self {
            id: id.iter().map(|b| format!("{b:02x}")).collect(),
            from: format!("{:?}", from.to_string()),
            server: from.server.clone(),
            server_cwd: shown_directory(cwd),
            verb: if prunes {
                "wants to sync"
            } else if remote.is_some() {
                "wants to copy"
            } else {
                "wants to download"
            },
            preposition: "to",
            target,
            notes,
            sources_heading: "from",
            sources,
            details: Details::Copy {
                destination,
                permission,
                max_bytes: request.rules.copy.limits.max_total_bytes,
                max_entries: request.rules.copy.limits.max_entries,
                max_delete: request.rules.copy.limits.max_deletions,
                preserve_permissions: request.rules.copy.options.preserve_permissions,
                // Plain copies keep the released shape. Without the field, a
                // request that preserves permissions reads as one stored by an
                // earlier release, so it records even an empty list.
                warnings: Some(copy_warnings(request)).filter(|warnings| {
                    !warnings.is_empty() || request.rules.copy.options.preserve_permissions
                }),
            },
            expires_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
                + lifetime.as_secs(),
            notification: "starting".into(),
            command: crate::approval_command::display(command),
        })
    }
    /// The server and, when it fits the title bar, its working directory;
    /// otherwise the directory becomes the first line of the body. A
    /// directory that needed quoting stays in the body, where it is escaped.
    fn title_and_directory(&self) -> (String, Option<&str>) {
        let short = format!("syq on {}", self.server);
        if self.server_cwd.is_empty() {
            return (short, None);
        }
        let long = format!("{short} in {}", self.server_cwd);
        if long.chars().count() <= TITLE_CHARS && !self.server_cwd.starts_with('"') {
            (long, None)
        } else {
            (short, Some(&self.server_cwd))
        }
    }
    fn title(&self) -> String {
        self.title_and_directory().0
    }
    pub(crate) fn kind(&self) -> Kind {
        match self.details {
            Details::Source { .. } => Kind::Source,
            Details::Send { .. } => Kind::Send,
            Details::Copy { .. } => Kind::Copy,
            Details::Command { .. } => Kind::Command,
            Details::Ssh { .. } => Kind::Ssh,
            Details::ProviderSsh { .. } => Kind::ProviderSsh,
            Details::Storage { .. } => Kind::Storage,
        }
    }
    pub(crate) fn account(&self) -> Option<&AccountPermission> {
        match &self.details {
            Details::Ssh { account, .. } => account.as_ref(),
            _ => None,
        }
    }
    pub(crate) fn provider_account(&self) -> Option<&ProviderLoginPermission> {
        match &self.details {
            Details::ProviderSsh {
                provider_account, ..
            } => Some(provider_account),
            _ => None,
        }
    }
    pub(crate) fn can_remember(&self) -> bool {
        self.account_permission().is_some()
    }
    fn account_permission(&self) -> Option<AccountPermissionRef<'_>> {
        self.account()
            .map(AccountPermissionRef::Return)
            .or_else(|| self.provider_account().map(AccountPermissionRef::Provider))
    }
    /// The requesting command. `server_input` styles arguments naming files that
    /// the server reads and this machine cannot check.
    fn command_text(
        &self,
        limit: Option<usize>,
        plain: impl Fn(&str) -> String,
        server_input: impl Fn(&str) -> String,
    ) -> String {
        crate::approval_command::render(&self.command, limit, plain, server_input)
    }
    /// Keep the decision visible; the full description remains available in
    /// `persist receive pending` on both platforms. With `markup`, the text is
    /// escaped for notify-send and server inputs are italic.
    ///
    /// The title is the subject, "syq on hetz ... wants to download to",
    /// unless a directory line comes between. Where, then the notes, then
    /// the first few of what moves: the decision's facts stay in view
    /// however many sources the server names. Where and what sit indented on
    /// their own lines; the server's command comes last.
    fn desktop_description(&self, markup: bool) -> String {
        let text = |text: &str| {
            if markup {
                escape_markup(text)
            } else {
                text.to_owned()
            }
        };
        let (_, directory) = self.title_and_directory();
        let mut request = if directory.is_some() {
            format!("syq {}", self.verb)
        } else {
            self.verb.to_owned()
        };
        if !self.target.is_empty() {
            if !self.preposition.is_empty() {
                request.push(' ');
                request.push_str(self.preposition);
            }
            request.push_str(&format!("\n\n    {}", self.target));
        }
        for note in &self.notes {
            request.push_str(&format!("\n\n{note}"));
        }
        if !self.sources.is_empty() && !self.sources_heading.is_empty() {
            request.push_str(&format!("\n\n{}", self.sources_heading));
        }
        for source in self.sources.iter().take(DESKTOP_SOURCES) {
            request.push_str(&format!("\n\n    {source}"));
        }
        if self.sources.len() > DESKTOP_SOURCES {
            request.push_str(&format!(
                "\n\n    and {} more, which syq persist receive pending lists",
                self.sources.len() - DESKTOP_SOURCES
            ));
        }
        let command = self.desktop_command(markup);
        directory
            .map(|directory| text(&format!("in {directory}")))
            .into_iter()
            .chain([text(&request)])
            .chain((!command.is_empty()).then_some(command))
            .collect::<Vec<_>>()
            .join("\n\n")
    }
    fn desktop_command(&self, markup: bool) -> String {
        let text = |text: &str| {
            if markup {
                escape_markup(text)
            } else {
                text.to_owned()
            }
        };
        self.command_text(Some(DESKTOP_COMMAND_CHARS), text, |word| {
            if markup {
                format!("<i>{}</i>", escape_markup(word))
            } else {
                word.to_owned()
            }
        })
    }
    /// What `persist receive pending` shows: the facts first, then full
    /// lists of what moves, then the server's command, which can be long.
    fn details_description(&self, server_input: impl Fn(&str) -> String) -> String {
        let command = if self.command.is_empty() {
            String::new()
        } else {
            format!(
                "\n{} command: {}",
                if self.kind() == Kind::ProviderSsh {
                    "Requester"
                } else {
                    "Server"
                },
                self.command_text(None, str::to_owned, server_input)
            )
        };
        let body = match &self.details {
            Details::Source { source, scopes, permission, max_bytes, max_entries, .. } => format!("{source}\n{permission}\n{}\nPaths:\n{}", transfer_limits(*max_bytes, *max_entries), scopes.iter().map(|scope| format!("  {scope}")).collect::<Vec<_>>().join("\n")),
            Details::Send { paths, permission, max_bytes, max_entries, .. } => format!("{permission}\n{}\nFiles on this machine:\n{}", transfer_limits(*max_bytes, *max_entries), paths.iter().map(|path| format!("  {path}")).collect::<Vec<_>>().join("\n")),
            Details::Storage { description, .. } => description.clone(),
            Details::Ssh { destination, permission, .. }
            | Details::ProviderSsh { destination, permission, .. } => format!("{destination}\n{permission}"),
            Details::Copy { destination, permission, max_bytes, max_entries, max_delete, preserve_permissions, warnings } => {
                // A request from before warnings were recorded still says
                // what preserving permissions allows.
                let derived = [PERMISSIONS_WARNING.to_owned()];
                let warnings = match warnings {
                    Some(warnings) => &warnings[..],
                    None if *preserve_permissions => &derived[..],
                    None => &[],
                };
                let warnings: String = warnings.iter().map(|warning| format!("The server {warning}.\n")).collect();
                let limits = transfer_limits(*max_bytes, *max_entries);
                let deletions = match max_delete {
                    0 => "no deletions".to_owned(),
                    1 => "at most 1 deletion".to_owned(),
                    n => format!("at most {} deletions", crate::progress::commas(*n)),
                };
                format!("Destination: {destination}\n{permission}\n{limits} · {deletions}\n{warnings}Source contents have not been inspected by this machine.")
            }
            Details::Command { argv, cwd, permission, .. } =>
                format!("Working directory: {cwd}\n{permission}\nScripts and build files used by this command have not been inspected by syq.\nCommand (literal arguments): {}", argv.join(" ")),
        };
        format!("From: {}\n{body}{command}", self.from)
    }
    /// `server_input` styles arguments naming files that the server reads.
    pub(crate) fn description(
        &self,
        domain: &crate::persistence::Domain,
        server_input: impl Fn(&str) -> String,
    ) -> String {
        let question = match self.kind() {
            Kind::Source => "Allow these source reads once?",
            Kind::Send => "Send these files to the server once?",
            Kind::Copy => "Allow this copy once?",
            Kind::Command => "Run this command once?",
            Kind::Ssh | Kind::ProviderSsh => "Allow access to this SSH account?",
            Kind::Storage => "Authorize this storage access?",
        };
        let commands = match decision_prefix(domain) {
            Some(prefix) => {
                let id = shell_words::quote(&self.id);
                let approve = format!("{prefix} approve {id}");
                let mut commands = format!("Approve: {approve}\nDeny:    {prefix} deny {id}");
                if self.can_remember() {
                    commands.push_str(&format!(
                        "\nRemember this account permission: {approve} --remember"
                    ));
                }
                commands
            }
            None => {
                let mut instructions = format!(
                    "Approve or deny request {} using `syq persist receive approve` or `syq persist receive deny`, with the same --pscope argument used to list it.",
                    crate::approval_command::display_arg(self.id.as_bytes())
                );
                if self.can_remember() {
                    instructions.push_str("\nTo remember this account permission, also pass --remember when approving.");
                }
                instructions
            }
        };
        format!(
            "{}\n\n{question}\n{commands}",
            self.details_description(server_input),
        )
    }

    pub(crate) fn expiry(&self, now: SystemTime) -> String {
        let Ok(now) = now.duration_since(UNIX_EPOCH) else {
            return "Approval time remaining unknown".into();
        };
        match self.expires_at.saturating_sub(now.as_secs()) {
            0 => "Approval deadline reached".into(),
            seconds @ 1..60 => format!("Expires in {seconds}s"),
            seconds => format!("Expires in {}m {:02}s", seconds / 60, seconds % 60),
        }
    }
}

fn decision_prefix(domain: &crate::persistence::Domain) -> Option<String> {
    let mut command = "syq persist".to_owned();
    if let Some(scope) = domain.explicit_path() {
        // A lossy path could point at another domain. Non-UTF-8 scopes
        // instead get instructions to repeat the caller's original flag.
        command.push_str(&format!(
            " --pscope {}",
            shell_words::quote(scope.to_str()?)
        ));
    }
    Some(format!("{command} receive"))
}

/// Never round an authorization limit. Use a larger unit only when exact.
fn transfer_limits(mut bytes: u64, entries: u64) -> String {
    use crate::progress::commas;
    let mut unit = if bytes == 1 { "byte" } else { "bytes" };
    for larger in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if bytes == 0 || !bytes.is_multiple_of(1024) {
            break;
        }
        bytes /= 1024;
        unit = larger;
    }
    let noun = if entries == 1 { "entry" } else { "entries" };
    format!(
        "Limits: {} {unit} · {} {noun}",
        commas(bytes),
        commas(entries)
    )
}

/// A server's working directory as sent, escaped here like any other remote
/// text: quoted with control characters escaped when it is not plain.
fn shown_directory(cwd: &str) -> String {
    if cwd.is_empty() {
        String::new()
    } else {
        crate::approval_command::display_arg(cwd.as_bytes())
    }
}
/// A path on this machine, with its home shortened to `~`.
fn local_path(path: &[u8]) -> String {
    crate::approval_command::display_arg(&crate::approval_command::abbreviate_home(
        path,
        std::env::var_os("HOME").as_deref(),
    ))
}
/// A path on this machine that the server named, with its home shortened
/// to `~`, always quoted.
fn quoted_local_path(path: &[u8]) -> String {
    crate::approval_command::quote_arg(&crate::approval_command::abbreviate_home(
        path,
        std::env::var_os("HOME").as_deref(),
    ))
}
/// Whether `path` is outside `start`, the profile's directory, or leads
/// there through `..`, and whether it is hidden: a name below where it
/// leaves `start`'s path starts with a dot, as `.env` or `~/.ssh/key` does.
/// A path in the home, `home` as `HOME` names it and where it really is, is
/// compared where the home really is, as `start` is.
fn notable_path(
    path: &[u8],
    start: &std::path::Path,
    home: Option<(&std::path::Path, &std::path::Path)>,
) -> (bool, bool) {
    use std::path::Component;
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
    let really = home.and_then(|(named, real)| Some(real.join(path.strip_prefix(named).ok()?)));
    let path = really.as_deref().unwrap_or(path);
    let common = path
        .components()
        .zip(start.components())
        .take_while(|(a, b)| a == b)
        .count();
    let below: Vec<_> = path.components().skip(common).collect();
    let outside = common < start.components().count() || below.contains(&Component::ParentDir);
    let hidden = below
        .iter()
        .any(|part| matches!(part, Component::Normal(name) if name.as_bytes().starts_with(b".")));
    (outside, hidden)
}
/// A path on another server as its receiver takes it
/// (`directive::normalize_absolute`), with that account's home shown as `~`:
/// `~//data` is `/data`, and a relative path is in the home directory.
fn remote_path(path: &[u8]) -> Vec<u8> {
    let rest = if path == b"~" {
        &b""[..]
    } else {
        path.strip_prefix(b"~/").unwrap_or(path)
    };
    let mut shown = if rest.starts_with(b"/") {
        Vec::new()
    } else {
        b"~".to_vec()
    };
    for component in rest
        .split(|byte| *byte == b'/')
        .filter(|component| !component.is_empty() && *component != b".")
    {
        shown.push(b'/');
        shown.extend_from_slice(component);
    }
    if shown.is_empty() {
        shown.push(b'/');
    }
    shown
}

/// What this copy does beyond moving files: only facts that differ between
/// requests, such as a preview, a non-default overwrite policy, deletions, or
/// an existing destination. For a local destination, the named mutation
/// roots are inspected (never their children or contents). This is a local
/// hint, not a restriction on the approved policy or a promise that names
/// cannot change before execution. Another server is not contacted using the
/// receiving machine's credentials before approval.
fn copy_notes(request: &crate::destination::CopyRequest, remote: bool) -> Vec<String> {
    use crate::delegation::{ExistingDestinationPolicy, RootExistence};
    let options = &request.rules.copy.options;
    let mut notes = Vec::new();
    if options.dry_run {
        notes.push("preview only".to_owned());
    } else {
        match request.rules.copy.policy.existing {
            ExistingDestinationPolicy::Skip => notes.push("keeps existing files".to_owned()),
            ExistingDestinationPolicy::MustExist => {
                notes.push("changes existing files only".to_owned())
            }
            _ if remote || request.rules.root_existence == RootExistence::New => {}
            _ => match destination_exists(request) {
                Some(true) => notes.push("replaces existing files".to_owned()),
                Some(false) => {}
                None => notes.push("may replace existing files".to_owned()),
            },
        }
    }
    notes.extend(copy_warnings(request));
    notes
}

const PERMISSIONS_WARNING: &str =
    "can make files readable or writable by others or create programs that run as you";

/// The warning for `--no-tcp-encryption`, which the copy's command chose.
const UNENCRYPTED_TCP_WARNING: &str = "sends the files over TCP without encryption, so anyone on the network between the servers can read or change them";

/// The warning for `--in-place=update`, shown first.
const UPDATE_IN_PLACE_WARNING: &str = "can write new contents into your existing files in place, where anyone who already has one open can read them, and an interruption leaves a file partly updated";

/// What the server's mapping file can do that the copy's own options do not
/// already allow. A mapping entry can set the permissions, set-user-ID and
/// set-group-ID bits included, and the group of the entry it lists without
/// the matching copy option, and the receiver applies them
/// (`RestrictedAuthority::mapped_grants`). This machine has only the
/// mapping's size and digest when it approves, never its contents, so any
/// mapping warns. Owners and modification times add nothing: approved
/// copies are never written as root, and every copy that can carry a mapping
/// already sets modification times from the source, which the server supplies.
fn mapping_warning(request: &crate::destination::CopyRequest) -> Option<&'static str> {
    request.rules.mapping.as_ref()?;
    let options = &request.rules.copy.options;
    match (options.preserve_permissions, options.preserve_group) {
        (false, false) => Some("can use its mapping file to make the files it lists readable or writable by others, create programs that run as you, or give them to any group you belong to"),
        (false, true) => Some("can use its mapping file to make the files it lists readable or writable by others or create programs that run as you"),
        (true, false) => Some("can use its mapping file to give the files it lists to any group you belong to"),
        (true, true) => None,
    }
}

/// One short line for each requested option, or the server's mapping file,
/// that lets the server do more than copy plain files, each completing
/// "The server ...".
fn copy_warnings(request: &crate::destination::CopyRequest) -> Vec<String> {
    let options = &request.rules.copy.options;
    if options.dry_run {
        return Vec::new();
    }
    let deletions = request.rules.copy.limits.max_deletions;
    [
        request
            .rules
            .copy
            .policy
            .publication
            .updates_existing_files_in_place()
            .then(|| UPDATE_IN_PLACE_WARNING.to_owned()),
        (request.rules.transport == crate::delegation::DataPermission::Unencrypted)
            .then(|| UNENCRYPTED_TCP_WARNING.to_owned()),
        (deletions > 0).then(|| {
            format!("can delete up to {deletions} files or folders anywhere in the destination")
        }),
        options
            .preserve_permissions
            .then(|| PERMISSIONS_WARNING.to_owned()),
        options
            .preserve_group
            .then(|| "can give files to any group you belong to".to_owned()),
        mapping_warning(request).map(str::to_owned),
        options
            .acls
            .then(|| "can give other users access to files".to_owned()),
        options
            .xattrs
            .then(|| "can set extended attributes, which some programs act on".to_owned()),
        options
            .hardlinks
            .then(|| "can link new names to files already in the destination".to_owned()),
        request
            .rules
            .copy
            .policy
            .publication
            .writes_new_files_in_place()
            .then(|| {
                "can show new files under their final names before they are complete".to_owned()
            }),
        widens_existing_folders(request)
            // Under `all`, or `rsync` with deletion, it can add read too,
            // which shows the names inside, and through comparisons more.
            .then(|| "can temporarily open folders you own to read or change them".to_owned()),
    ]
    .into_iter()
    .flatten()
    .collect()
}
/// Whether the copy can widen a folder that is already there. A copy that
/// keeps existing files (`--if-exists=keep`) widens none of the folders it
/// includes, so `rsync` then widens nothing; `all` still widens the folder
/// the copy goes into and the one that holds the destination
/// (`RestrictedAuthority`'s `WidenDirectories` and `PrepareDestinationPath`).
fn widens_existing_folders(request: &crate::destination::CopyRequest) -> bool {
    use crate::delegation::{DirectoryWidening, ExistingDestinationPolicy};
    match request.rules.copy.options.widen_dirs {
        DirectoryWidening::None => false,
        DirectoryWidening::Rsync => {
            request.rules.copy.policy.existing != ExistingDestinationPolicy::Skip
        }
        DirectoryWidening::All => true,
    }
}

/// Whether any named mutation root exists on this machine, or `None` when
/// that cannot be told cheaply. Existing directory scopes need no recursive
/// inspection: merging into them can overwrite children whose names are not
/// yet known.
fn destination_exists(request: &crate::destination::CopyRequest) -> Option<bool> {
    let scopes = &request.rules.copy.mutation_scopes;
    if scopes.is_empty() || scopes.len() > 32 {
        return None;
    }
    let root = crate::rooted::Root::open(std::path::Path::new("/")).ok()?;
    for scope in scopes {
        let relative = scope.path.strip_prefix(b"/")?;
        if relative.split(|byte| *byte == b'/').count() > 32 {
            return None;
        }
        let relative = crate::rooted::RelativePath::new(relative).ok()?;
        match root.metadata(&relative) {
            Ok(_) => return Some(true),
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                }) => {}
            Err(_) => return None,
        }
    }
    Some(false)
}

/// What a storage authorization lets the server do, in the prompt's shape.
struct StorageRequest {
    verb: &'static str,
    preposition: &'static str,
    target: String,
    /// The facts that differ between requests.
    notes: Vec<String>,
    sources_heading: &'static str,
    sources: Vec<String>,
}

/// What a storage authorization lets the server do, in the prompt's shape:
/// the verb, where, the facts that differ between requests, and what.
fn storage_request(
    command: &[Vec<u8>],
    request: &crate::s3::authorization::Request,
) -> StorageRequest {
    use crate::s3::authorization::{Removal, Scope};
    fn locations(bucket: &str, scopes: &[Scope]) -> Vec<String> {
        scopes
            .iter()
            .map(|scope| {
                crate::approval_command::display_arg(
                    format!("s3://{bucket}/{}", scope.key).as_bytes(),
                )
            })
            .collect()
    }
    // A destination, shown on its own indented lines.
    fn target(mut locations: Vec<String>) -> String {
        if locations.len() > DESKTOP_SOURCES {
            let more = locations.len() - DESKTOP_SOURCES;
            locations.truncate(DESKTOP_SOURCES);
            locations.push(format!("and {more} more"));
        }
        locations.join("\n    ")
    }
    // The command names the operation and its operands outside storage:
    // files on the requesting machine, or on the SSH server it runs the
    // copy on. A dry run clears the request's write flags, so they cannot
    // say the direction.
    let parsed = crate::approval_command::parse(command).ok();
    let local = parsed
        .as_ref()
        .map(|args| {
            args.native
                .locations
                .iter()
                .filter(|location| location.host.is_none() || location.is_ssh_server())
                .map(|location| match &location.host {
                    Some(host) => crate::approval_command::quote_arg(
                        &[host.as_bytes(), b":", &location.path].concat(),
                    ),
                    None => crate::approval_command::quote_arg(&location.path),
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let (removes, uploads, prunes, dry_run) = match &parsed {
        Some(args) => (
            args.native.rm,
            matches!(
                args.storage.options.as_ref().map(|options| &options.route),
                Some(crate::s3::Route::Upload | crate::s3::Route::ServerCopy { .. })
            ),
            args.delete,
            args.dry_run,
        ),
        None => (
            request.delete && !request.upload,
            request.upload,
            false,
            false,
        ),
    };
    let storage = locations(&request.bucket, &request.scopes);
    let (verb, sources, preposition, target) = if removes {
        ("wants to delete", Vec::new(), "", target(storage))
    } else if let Some(source) = &request.source {
        (
            if prunes {
                "wants to sync"
            } else {
                "wants to copy"
            },
            locations(&source.bucket, &source.scopes),
            "to",
            target(storage),
        )
    } else if uploads {
        (
            if prunes {
                "wants to sync"
            } else {
                "wants to upload"
            },
            local,
            "to",
            target(storage),
        )
    } else {
        let destination = local.last().cloned().unwrap_or_default();
        ("wants to download", storage, "to", destination)
    };
    let mut notes = Vec::new();
    if let Some(path) = parsed
        .as_ref()
        .and_then(|args| args.route.path.as_ref())
        .filter(|path| !path.via.is_empty())
    {
        let hops = path
            .via
            .iter()
            .map(|hop| match hop {
                crate::data_path::Hop::Here => "requesting machine".to_owned(),
                crate::data_path::Hop::Server(host) => {
                    crate::approval_command::display_arg(host.label().as_bytes())
                }
            })
            .collect::<Vec<_>>()
            .join(" → ");
        notes.push(format!(
            "data via {hops}. The machine next to storage can read the data and signed requests"
        ));
    }
    if let Some(version) = &request.source_version {
        notes.push(format!(
            "source version {}",
            crate::approval_command::display_arg(version.as_bytes())
        ));
    }
    if dry_run {
        notes.push("preview only".to_owned());
    }
    if request.delete
        && matches!(
            request.removal,
            Some(Removal::Version(_) | Removal::AllVersions)
        )
    {
        notes.push("deleting versions is permanent".to_owned());
    }
    if request.deletes_temporary() == Some(true)
        && (!request.delete || request.max_delete.is_some())
    {
        notes.push("may delete temporary objects of this or an earlier copy".to_owned());
    }
    // An endpoint from the server's environment is invisible in the command.
    if let Some(endpoint) = &request.endpoint {
        if !command.iter().any(|arg| arg.starts_with(b"--s3-endpoint")) {
            notes.push(format!(
                "endpoint {}",
                crate::approval_command::display_arg(endpoint.as_bytes())
            ));
        }
    }
    StorageRequest {
        verb,
        preposition,
        target,
        notes,
        sources_heading: "from",
        sources,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccountPermissionRef<'a> {
    Return(&'a AccountPermission),
    Provider(&'a ProviderLoginPermission),
}

struct Pending {
    summary: Summary,
    deadline: Instant,
    decision: Option<Answer>,
}
#[derive(Default)]
pub(crate) struct Queue {
    domain: crate::persistence::Domain,
    pending: Mutex<BTreeMap<String, Pending>>,
    // Background profiles update future prompt delivery without replacing the
    // receiver, its pending approvals, or its authenticated sessions.
    notifications: Mutex<Option<Notifications>>,
}
impl Queue {
    pub(crate) fn new(domain: crate::persistence::Domain) -> Self {
        Self {
            domain,
            pending: Mutex::default(),
            notifications: Mutex::default(),
        }
    }
    pub(crate) fn set_notifications(&self, notifications: Notifications) {
        *self.notifications.lock().unwrap() = Some(notifications);
    }
    pub(crate) fn notifications(&self, fallback: Notifications) -> Notifications {
        self.notifications.lock().unwrap().unwrap_or(fallback)
    }
    pub(crate) fn account_remembered(&self, permission: &AccountPermission) -> Result<bool> {
        accounts::remembered(&self.domain, permission)
    }
    pub(crate) fn provider_account_remembered(
        &self,
        permission: &ProviderLoginPermission,
    ) -> Result<bool> {
        provider_accounts::remembered(&self.domain, permission)
    }
    pub(crate) fn snapshots(&self) -> Vec<Summary> {
        self.pending
            .lock()
            .unwrap()
            .values()
            .filter(|p| p.decision.is_none() && Instant::now() < p.deadline)
            .map(|p| p.summary.clone())
            .collect()
    }
    #[cfg(test)]
    pub(crate) fn decide(&self, id: &str, allow: bool, kind: Kind) -> Result<()> {
        self.decide_with_remember(id, allow, kind, false)
    }
    pub(crate) fn decide_with_remember(
        &self,
        id: &str,
        allow: bool,
        kind: Kind,
        remember: bool,
    ) -> Result<()> {
        self.decide_using(id, allow, kind, remember, |permission| match permission {
            AccountPermissionRef::Return(permission) => {
                accounts::remember(&self.domain, permission)
            }
            AccountPermissionRef::Provider(permission) => {
                provider_accounts::remember(&self.domain, permission)
            }
        })
    }
    fn decide_using(
        &self,
        id: &str,
        allow: bool,
        kind: Kind,
        remember: bool,
        save: impl FnOnce(AccountPermissionRef<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut pending = self.pending.lock().unwrap();
        let entry = pending
            .get_mut(id)
            .context("approval is unknown, expired, or already answered")?;
        if entry.decision.is_some() || Instant::now() >= entry.deadline {
            bail!("approval is expired or already answered");
        }
        if entry.summary.kind() != kind {
            bail!(
                "approval request kind differs; use a matching syq client to inspect and decide it"
            );
        }
        if remember {
            anyhow::ensure!(
                allow && matches!(kind, Kind::Ssh | Kind::ProviderSsh),
                "--remember applies only to SSH account approval"
            );
            let account = entry.summary.account_permission().context("this SSH request does not support remembered permissions; update syq and reconnect receiving")?;
            save(account)
                .context("remember account permission; the request is still awaiting approval")?;
        }
        entry.decision = Some(if !allow {
            Answer::Deny
        } else if remember {
            Answer::Remember
        } else {
            Answer::Allow
        });
        Ok(())
    }
    fn notification_status(&self, id: &str, status: String) {
        if let Some(pending) = self.pending.lock().unwrap().get_mut(id) {
            pending.summary.notification = status;
        }
    }
    pub(crate) fn request(
        &self,
        from: &Requester,
        command: &[Vec<u8>],
        cwd: &str,
        request: &crate::destination::CopyRequest,
        notifications: Notifications,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        self.wait(
            Summary::new(from, command, cwd, request, TIMEOUT, None)?,
            notifications,
            TIMEOUT,
            cancelled,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn request_remote(
        &self,
        from: &Requester,
        command: &[Vec<u8>],
        cwd: &str,
        remote: Remote<'_>,
        request: &crate::destination::CopyRequest,
        notifications: Notifications,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        self.wait(
            Summary::new(from, command, cwd, request, TIMEOUT, Some(remote))?,
            notifications,
            TIMEOUT,
            cancelled,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn request_command(
        &self,
        from: &Requester,
        argv: &[Vec<u8>],
        cwd: &std::path::Path,
        command: &[Vec<u8>],
        server_cwd: &str,
        notifications: Notifications,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("approval ID: {e}"))?;
        self.wait(Summary {
            id: id.iter().map(|b| format!("{b:02x}")).collect(),
            from: format!("{:?}", from.to_string()),
            server: from.server.clone(),
            expires_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + TIMEOUT.as_secs(),
            notification: "starting".into(),
            command: crate::approval_command::display(command),
            server_cwd: shown_directory(server_cwd),
            verb: "wants to run",
            preposition: "in",
            target: local_path(cwd.as_os_str().as_bytes()),
            notes: Vec::new(),
            sources_heading: "the command",
            sources: vec![argv
                .iter()
                .map(|arg| crate::approval_command::quote_arg(arg))
                .collect::<Vec<_>>()
                .join(" ")],
            details: Details::Command {
                kind: CommandKind::Command,
                argv: argv.iter().map(|arg| format!("{:?}", std::ffi::OsStr::from_bytes(arg))).collect(),
                cwd: format!("{cwd:?}"),
                permission: "Runs as your local user with access to your files, programs and credentials. Copy root and copy limits do not contain this command. Stdin is closed.".into(),
            },
        }, notifications, TIMEOUT, cancelled)
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn request_account(
        &self,
        from: &Requester,
        command: &[Vec<u8>],
        cwd: &str,
        account: &AccountPermission,
        notifications: Notifications,
        cancelled: impl Fn() -> bool,
    ) -> Result<AccountDecision> {
        anyhow::ensure!(
            account.profile == from.profile,
            "account permission differs from the receiving profile"
        );
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("approval ID: {e}"))?;
        let target = account.destination.label();
        let removal = match self.domain.explicit_path() {
            None => "syq persist receive permissions remove ID".into(),
            Some(scope) => match scope.to_str() {
                Some(scope) => format!(
                    "syq persist --pscope {} receive permissions remove ID",
                    shell_words::quote(scope)
                ),
                None => "syq persist receive permissions remove ID with the same --pscope argument"
                    .into(),
            },
        };
        self.wait_decision(Summary {
            id: id.iter().map(|b| format!("{b:02x}")).collect(),
            from: format!("{:?}", from.to_string()), server: from.server.clone(),
            expires_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + TIMEOUT.as_secs(),
            notification: "starting".into(), command: crate::approval_command::display(command),
            server_cwd: shown_directory(cwd), verb: "wants SSH account access",
            sources_heading: "for", sources: vec![account.source.label()],
            preposition: "to", target: target.clone(),
            notes: vec![
                "Allow grants account access until this laptop's receiving connection to the source ends. It is not limited to the displayed command.".into(),
                format!("Remember also permits future authentications for these accounts through this receiving profile while the laptop is available. Remove it with {removal}; already authenticated sessions may continue."),
            ],
            details: Details::Ssh { kind: SshKind::Ssh, reusable: true, destination: target.clone(),
                permission: format!("Provider-trusted host: {}. Requester-supplied connection route: {}. {} may use this destination account's full authority for commands and copies. Allow lasts until this laptop's receiving connection to the source ends. Remember also permits future authentications for these accounts through profile @{} while the laptop is available. Removing a remembered permission stops future authentications; already authenticated sessions may continue. Copy roots and limits do not apply. Session traffic travels directly between the servers.", target, account.destination.route_label(), account.source.label(), account.profile),
                account: Some(account.clone()),
            },
        }, notifications, TIMEOUT, cancelled)
    }

    /// The provider supplies its verified local identity and destination policy.
    /// Command/cwd are requester context, never proof of an originating host.
    pub(crate) fn request_provider_account(
        &self,
        command: &[Vec<u8>],
        cwd: &str,
        account: &ProviderLoginPermission,
        notifications: Notifications,
        cancelled: impl Fn() -> bool,
    ) -> Result<AccountDecision> {
        account.validate()?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("approval ID: {e}"))?;
        let target = account.destination.label();
        let origin = account.provider.label();
        let authority = format!("Provider-trusted host: {target}. Requester-supplied connection route: {}. May use this destination account's full authority for commands and copies. Copy roots and limits do not apply; the displayed command is context, not a restriction.", account.destination.route_label());
        let allow = "Allow lasts for this provider-issued authorization session.";
        let remember = format!("Remember also permits future SSH logins to this provider account through profile @{} to request the same destination account. It does not identify a requesting source machine. Removing a remembered permission requires new approval for future authentications; already authenticated sessions may continue.", account.profile);
        let identity = format!(
            "Provider receiving identity: {} (not an SSH host key).",
            account.provider.receiver_identity
        );
        let mut notes = vec![
            authority.clone(),
            allow.into(),
            remember.clone(),
            identity.clone(),
        ];
        if !cwd.is_empty() {
            notes.push(format!(
                "Requester's reported directory: {}",
                shown_directory(cwd)
            ));
        }
        self.wait_decision(
            Summary {
                id: id.iter().map(|byte| format!("{byte:02x}")).collect(),
                from: format!("{origin} (provider profile @{})", account.profile),
                server: format!("provider account {}", account.provider.user),
                expires_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
                    + TIMEOUT.as_secs(),
                notification: "starting".into(),
                command: crate::approval_command::display(command),
                server_cwd: String::new(),
                verb: "requests SSH account access",
                sources_heading: "from",
                sources: vec![origin.clone()],
                preposition: "to",
                target: target.clone(),
                notes,
                details: Details::ProviderSsh {
                    kind: ProviderSshKind::ProviderSsh,
                    destination: target,
                    permission: format!("{origin}. {authority} {allow} {remember} {identity}"),
                    provider_account: account.clone(),
                },
            },
            notifications,
            TIMEOUT,
            cancelled,
        )
    }

    /// A copy from `source`, another server, to the requesting one, and
    /// what approving it sets up there: `request` is what the source's
    /// receiver will allow it to read.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn request_source(
        &self,
        from: &Requester,
        command: &[Vec<u8>],
        cwd: &str,
        (target, enrollment, as_root): (&str, crate::restricted::EnrollmentState, bool),
        request: &crate::restricted::source::SourcePolicy,
        notifications: Notifications,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("approval ID: {e}"))?;
        // The files are named with their server, where they are read: from
        // the command's -C or --root directory there.
        let server = crate::cli::parse_native_endpoint(Some(target))
            .ok()
            .flatten();
        let base = request.base.path.as_deref();
        let shown = |path: &[u8]| match &server {
            Some(server) => on_server(server, base, path),
            None => crate::approval_command::quote_arg(path),
        };
        let scopes = request.scopes(shown);
        let sources = request
            .selections
            .iter()
            .map(|selection| shown(&selection.path))
            .collect();
        let root = match base {
            Some(base) if request.base.confined => format!(
                " Reads stay inside {}.",
                crate::approval_command::display_arg(base)
            ),
            _ => String::new(),
        };
        let as_root = if as_root {
            format!(" This machine logs in to {target:?} as root, so file permissions there do not limit what it can read.")
        } else {
            String::new()
        };
        // The command's own choice, which the source's receiver allows only
        // because the command asks for it.
        let unencrypted = if crate::approval_command::parse(command)
            .is_ok_and(|args| args.no_tcp_encryption && !args.no_tcp && !args.dry_run)
        {
            " The files go over TCP without encryption, so anyone on the network between the servers can read or change them."
        } else {
            ""
        };
        let permission = if request.preview {
            format!("Preview only (a dry run): may list the selected directory trees or exact non-directory entries and compare files by their hashes, but not read their contents.{root} It cannot write or remove anything on {target:?}.{as_root} {}.", setup_text(target, enrollment))
        } else {
            format!("May list and read the selected directory trees or exact non-directory entries. Filters narrow the copy, not this read permission.{root} The files go directly to the server that asks.{unencrypted} The copy only reads: it cannot write or remove anything on {target:?}.{as_root} {}.", setup_text(target, enrollment))
        };
        let mut notes = vec![
            permission.clone(),
            "Read authority ends when this copy closes, or after seven days.".into(),
        ];
        if request.preview {
            notes.insert(0, "preview only".to_owned());
        }

        if let Some(port) = server.as_ref().and_then(|server| server.port) {
            notes.push(format!("the source's SSH port is {port}"));
        }
        if crate::approval_command::parse(command)
            .is_ok_and(|args| args.follows_native_source_paths())
        {
            notes.push(
                "follows symlinks in the sources, so it can send files outside the paths shown"
                    .to_owned(),
            );
        }
        self.wait(
            Summary {
                id: id.iter().map(|b| format!("{b:02x}")).collect(),
                from: format!("{:?}", from.to_string()),
                server: from.server.clone(),
                expires_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
                    + TIMEOUT.as_secs(),
                notification: "starting".into(),
                command: crate::approval_command::display(command),
                server_cwd: shown_directory(cwd),
                verb: "wants to read",
                preposition: "from",
                target: target.into(),
                notes,
                sources_heading: "",
                sources,
                details: Details::Source {
                    kind: SourceKind::Source,
                    source: target.into(),
                    scopes,
                    permission,
                    max_bytes: request.limits.max_total_bytes,
                    max_entries: request.limits.max_entries,
                },
            },
            notifications,
            TIMEOUT,
            cancelled,
        )
    }

    /// Files this machine would send to the requesting server: `paths` are
    /// the exact paths, each with what it may be, `start` the profile's
    /// directory, `confined` the directory reads stay inside, when they must,
    /// and `follows_symlinks` whether symlinks in those paths lead to what
    /// is read.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn request_send(
        &self,
        from: &Requester,
        command: &[Vec<u8>],
        cwd: &str,
        paths: &[(Vec<u8>, &'static str)],
        start: &std::path::Path,
        confined: Option<&[u8]>,
        follows_symlinks: bool,
        (limits, preview): (&crate::delegation::CopyLimits, bool),
        notifications: Notifications,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("approval ID: {e}"))?;
        let inside = confined
            .map(|root| {
                format!(
                    " Reads stay inside {}.",
                    crate::approval_command::display_arg(root)
                )
            })
            .unwrap_or_default();
        let follows = if follows_symlinks {
            " Symlinks in these paths are followed, so the files read may be elsewhere."
        } else {
            ""
        };
        let permission = if preview {
            format!("Preview only (a dry run): {} may list these files and compare them with its own by their hashes, but not read their contents.{follows}{inside} Nothing on this machine is changed.", from.server)
        } else {
            format!("These files leave this machine: {} may list and read them and receives their contents. Filters narrow the copy, not this read permission.{follows}{inside} Nothing on this machine is changed.", from.server)
        };
        let shown = |path: String, scope: &str| format!("{path} ({scope})");
        // The desktop prompt lists only a few paths: those outside the
        // profile's directory or hidden come first, and the notes count them.
        // `~/` paths name the home as `HOME` does, the directory where it
        // really is.
        let home = crate::destination::home_directory();
        let home = home
            .as_ref()
            .map(|(named, real)| (named.as_path(), real.as_path()));
        let notable: Vec<_> = paths
            .iter()
            .map(|(path, _)| notable_path(path, start, home))
            .collect();
        // The directory as `HOME` names it, so the note reads `~/...`.
        let start_shown = local_path(
            home.and_then(|(named, real)| Some(named.join(start.strip_prefix(real).ok()?)))
                .as_deref()
                .unwrap_or(start)
                .as_os_str()
                .as_bytes(),
        );
        let mut order: Vec<usize> = (0..paths.len()).collect();
        order.sort_by_key(|&index| notable[index] == (false, false));
        let mut notes = vec![permission.clone()];
        if preview {
            notes.insert(0, "preview only".to_owned());
        }
        let count = |which: fn(&(bool, bool)) -> bool| notable.iter().filter(|n| which(n)).count();
        match count(|(outside, _)| *outside) {
            0 => {}
            1 => notes.push(format!("1 of these is outside {start_shown}")),
            outside => notes.push(format!("{outside} of these are outside {start_shown}")),
        }
        match count(|(_, hidden)| *hidden) {
            0 => {}
            1 => notes.push("1 of these is a hidden file or in a hidden folder".to_owned()),
            hidden => notes.push(format!(
                "{hidden} of these are hidden files or in hidden folders"
            )),
        }
        self.wait(
            Summary {
                id: id.iter().map(|b| format!("{b:02x}")).collect(),
                from: format!("{:?}", from.to_string()),
                server: from.server.clone(),
                expires_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
                    + TIMEOUT.as_secs(),
                notification: "starting".into(),
                command: crate::approval_command::display(command),
                server_cwd: shown_directory(cwd),
                verb: "wants files from this machine",
                // The server is the title's subject, and the notes say the
                // files go to it.
                preposition: "",
                target: String::new(),
                notes,
                sources_heading: "",
                sources: order
                    .iter()
                    .map(|&index| {
                        let (path, scope) = &paths[index];
                        shown(quoted_local_path(path), scope)
                    })
                    .collect(),
                details: Details::Send {
                    kind: SendKind::Send,
                    paths: paths
                        .iter()
                        .map(|(path, scope)| shown(crate::approval_command::quote_arg(path), scope))
                        .collect(),
                    permission,
                    max_bytes: limits.max_total_bytes,
                    max_entries: limits.max_entries,
                },
            },
            notifications,
            TIMEOUT,
            cancelled,
        )
    }

    pub(crate) fn request_storage(
        &self,
        from: &Requester,
        command: &[Vec<u8>],
        cwd: &str,
        request: &crate::s3::authorization::Request,
        notifications: Notifications,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|e| anyhow::anyhow!("approval ID: {e}"))?;
        let scopes = request
            .scopes
            .iter()
            .map(|scope| {
                format!(
                    "{:?}{}",
                    scope.key,
                    if scope.descendants {
                        " and descendants"
                    } else {
                        ""
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let source = request
            .source
            .as_ref()
            .map(|source| {
                format!(
                    "\nCopy source bucket: {:?}\nRead source objects and tags:\n{}",
                    source.bucket,
                    source
                        .scopes
                        .iter()
                        .map(|scope| format!(
                            "{:?}{}",
                            scope.key,
                            if scope.descendants {
                                " and descendants"
                            } else {
                                ""
                            }
                        ))
                        .collect::<Vec<_>>()
                        .join("\n")
                )
            })
            .unwrap_or_default();
        let removal = match &request.removal {
            Some(crate::s3::authorization::Removal::AllVersions) => "\nSelection: all versions and delete markers. Version discovery may list names sharing the selected key prefix.".to_owned(),
            Some(crate::s3::authorization::Removal::Version(id)) => format!("\nSelected version or delete marker: {id:?}. Version discovery may list names sharing the selected key prefix."),
            _ => String::new(),
        };
        let permanence = if request.delete
            && matches!(
                request.removal,
                Some(
                    crate::s3::authorization::Removal::Version(_)
                        | crate::s3::authorization::Removal::AllVersions
                )
            ) {
            "\nDeleting selected versions or delete markers is permanent."
        } else {
            ""
        };
        let acl = if request.acl.is_empty() {
            String::new()
        } else {
            format!("\nApproved object ACL headers: {:?}", request.acl)
        };
        let temporary = match request.deletes_temporary() {
            Some(true) => "; also deletes temporary objects of this or an earlier copy",
            None => "; on Google Cloud Storage, also deletes temporary objects of this or an earlier copy",
            Some(false) => "",
        };
        // What the request permits and its warnings come before the paths,
        // which can be many.
        let description = format!("Bucket: {:?}\nEndpoint: {:?}\nCredential profile on this machine: {:?}\nPermission: {}{}{}.{removal}{permanence}{acl}\nRequested lifetime: {} seconds (credentials or provider policies may shorten it).\nIssued requests can be reused until expiry, even after this machine disconnects or receiving stops. Copy roots and aggregate limits do not apply. Source contents are not inspected.\nPaths:\n{scopes}{source}",
            request.bucket, request.endpoint.as_deref().unwrap_or("configured AWS/S3 endpoint"), request.profile.as_deref().unwrap_or("default"),
            if request.upload { "read and upload" } else { "read" },
            if request.create_only { ", create-only writes" } else if request.upload { ", may overwrite" } else { "" },
            match (request.delete, request.max_delete) {
                (true, Some(0)) => format!(", no object deletion (--max-delete 0){temporary}"),
                (true, Some(limit)) => format!(", may delete at most {limit} objects{temporary}"),
                (true, None) => ", may delete".to_owned(),
                (false, _) => format!(", no object deletion{temporary}"),
            },
            request.lifetime);
        let StorageRequest {
            verb,
            preposition,
            target,
            notes,
            sources_heading,
            sources,
        } = storage_request(command, request);
        self.wait(
            Summary {
                id: id.iter().map(|b| format!("{b:02x}")).collect(),
                from: format!("{:?}", from.to_string()),
                server: from.server.clone(),
                expires_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()
                    + TIMEOUT.as_secs(),
                notification: "starting".into(),
                command: crate::approval_command::display(command),
                server_cwd: shown_directory(cwd),
                verb,
                preposition,
                target,
                notes,
                sources_heading,
                sources,
                details: Details::Storage {
                    kind: StorageKind::Storage,
                    description,
                },
            },
            notifications,
            TIMEOUT,
            cancelled,
        )
    }
    fn wait(
        &self,
        summary: Summary,
        notifications: Notifications,
        lifetime: Duration,
        cancelled: impl Fn() -> bool,
    ) -> Result<()> {
        self.wait_decision(summary, notifications, lifetime, cancelled)
            .map(|_| ())
    }
    fn wait_decision(
        &self,
        summary: Summary,
        notifications: Notifications,
        lifetime: Duration,
        cancelled: impl Fn() -> bool,
    ) -> Result<AccountDecision> {
        if cancelled() {
            bail!("request disconnected before approval");
        }
        let id = summary.id.clone();
        let deadline = Instant::now() + lifetime;
        {
            let mut pending = self.pending.lock().unwrap();
            if pending.len() >= 8 {
                bail!("too many requests awaiting approval");
            }
            pending.insert(
                id.clone(),
                Pending {
                    summary: summary.clone(),
                    deadline,
                    decision: None,
                },
            );
        }
        struct Remove<'a> {
            queue: &'a Queue,
            id: String,
        }
        impl Drop for Remove<'_> {
            fn drop(&mut self) {
                self.queue.pending.lock().unwrap().remove(&self.id);
            }
        }
        let _remove = Remove {
            queue: self,
            id: id.clone(),
        };
        let mut notification = if self.notifications(notifications) == Notifications::Desktop {
            match Notification::spawn(&summary, lifetime) {
                Ok(notification) => {
                    self.notification_status(&id, "desktop prompt requested; use local syq persist receive approve/deny if it is not visible".into());
                    Some(notification)
                }
                Err(error) => {
                    self.notification_status(
                        &id,
                        format!(
                            "unavailable: {error:#}; use local syq persist receive approve/deny"
                        ),
                    );
                    None
                }
            }
        } else {
            self.notification_status(
                &id,
                "disabled; use local syq persist receive approve/deny".into(),
            );
            None
        };
        loop {
            if cancelled() {
                bail!("request disconnected or receiving stopped while awaiting approval");
            }
            if Instant::now() >= deadline {
                bail!(
                    "request approval expired after {} seconds",
                    lifetime.as_secs()
                );
            }
            if let Some(answer) = self
                .pending
                .lock()
                .unwrap()
                .get(&id)
                .and_then(|p| p.decision)
            {
                if answer == Answer::Deny {
                    bail!("request denied on the receiving machine");
                }
                // An answer that races disconnect/expiry cannot survive it.
                if cancelled() || Instant::now() >= deadline {
                    bail!("request approval expired or was cancelled");
                }
                return Ok(if answer == Answer::Remember {
                    AccountDecision::Remember
                } else {
                    AccountDecision::Session
                });
            }
            if let Some(process) = notification.as_mut() {
                // Some notify-send versions keep waiting after reporting a
                // desktop error. Surface it without granting permission or
                // waiting for that process to exit.
                if process.error_seen.load(Ordering::Acquire) {
                    self.notification_status(
                        &id,
                        "desktop reported an error; use local syq persist receive approve/deny"
                            .into(),
                    );
                }
                if let Some(result) = process.poll() {
                    notification.take();
                    match result {
                        Ok(Some(answer)) => {
                            if let Err(error) = self.decide_with_remember(&id, answer != Answer::Deny,
                                summary.kind(), answer == Answer::Remember) {
                                self.notification_status(&id, format!("decision failed: {error:#}; use local syq persist receive approve/deny"));
                            }
                        }
                        Ok(None) => self.notification_status(
                            &id,
                            "dismissed; use local syq persist receive approve/deny".into(),
                        ),
                        Err(error) => self.notification_status(
                            &id,
                            format!("unavailable: {error:#}; use local syq persist receive approve/deny"),
                        ),
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

fn escape_markup(text: &str) -> String {
    // notify-send applies g_strcompress to its body argument before passing
    // it to D-Bus. Preserve escaped filename bytes through that extra parser.
    text.replace('\\', "\\\\")
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
#[cfg(target_os = "macos")]
const APPLESCRIPT: &str = r#"on run argv
    try
        set remainingSeconds to item 2 of argv as integer
        if (item 4 of argv) is "account" then
            set answer to display dialog (item 1 of argv) with title (item 3 of argv) buttons {"Remember", "Allow", "Deny"} default button "Deny" cancel button "Deny" giving up after remainingSeconds
        else
            set answer to display dialog (item 1 of argv) with title (item 3 of argv) buttons {"Allow once", "Deny"} default button "Deny" cancel button "Deny" giving up after remainingSeconds
        end if
        if gave up of answer then return "expired"
        if button returned of answer is "Remember" then return "remember"
        if button returned of answer is "Allow" then return "allow"
        if button returned of answer is "Allow once" then return "allow"
        return "deny"
    on error number -128
        return "deny"
    end try
end run"#;
fn notification_command(summary: &Summary, lifetime: Duration) -> Command {
    let description = summary.desktop_description(cfg!(not(target_os = "macos")));
    let title = summary.title();
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.args([
            "-e",
            APPLESCRIPT,
            "--",
            &description,
            &lifetime.as_secs().max(1).to_string(),
            &title,
            if summary.can_remember() {
                "account"
            } else {
                "once"
            },
        ]);
        cmd
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut cmd = Command::new("/usr/bin/notify-send");
        cmd.args(["--app-name=syq", "--wait"]);
        if summary.can_remember() {
            cmd.args(["--action=allow=Allow", "--action=remember=Remember"]);
        } else {
            cmd.arg("--action=allow=Allow once");
        }
        cmd.arg("--action=deny=Deny")
            .arg(format!("--expire-time={}", lifetime.as_millis()))
            .arg("--")
            .arg(&title)
            .arg(description);
        cmd
    }
}
fn capture(
    mut input: impl Read + Send + 'static,
    seen: Option<Arc<AtomicBool>>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut output = Vec::new();
        let mut buffer = [0; 1024];
        while let Ok(count) = input.read(&mut buffer) {
            if count == 0 {
                break;
            }
            if let Some(seen) = &seen {
                seen.store(true, Ordering::Release);
            }
            let keep = count.min(4096_usize.saturating_sub(output.len()));
            output.extend_from_slice(&buffer[..keep]);
        }
        output
    })
}
struct Notification {
    child: crate::process_group::ProcessGroup,
    error_seen: Arc<AtomicBool>,
    output: Option<std::thread::JoinHandle<Vec<u8>>>,
    errors: Option<std::thread::JoinHandle<Vec<u8>>>,
}
impl Notification {
    fn spawn(summary: &Summary, lifetime: Duration) -> Result<Self> {
        Self::spawn_command(notification_command(summary, lifetime))
    }
    fn spawn_command(mut command: std::process::Command) -> Result<Self> {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = crate::process_group::ProcessGroup::spawn(&mut command)
            .context("start desktop approval prompt")?;
        let error_seen = Arc::new(AtomicBool::new(false));
        let output = Some(capture(child.child.stdout.take().unwrap(), None));
        let errors = Some(capture(
            child.child.stderr.take().unwrap(),
            Some(error_seen.clone()),
        ));
        Ok(Self {
            child,
            error_seen,
            output,
            errors,
        })
    }
    fn close(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.close()
    }
    fn poll(&mut self) -> Option<Result<Option<Answer>>> {
        let status = match self.child.poll() {
            Ok(None) => return None,
            Ok(Some(status)) => status,
            Err(error) => return Some(Err(error.into())),
        };
        let output = self.output.take().unwrap().join().unwrap_or_default();
        let errors = self.errors.take().unwrap().join().unwrap_or_default();
        Some(if !status.success() {
            Err(anyhow::anyhow!(
                "desktop prompt exited {status}: {:?}",
                String::from_utf8_lossy(&errors)
            ))
        } else {
            match output.as_slice() {
                b"allow\n" => Ok(Some(Answer::Allow)),
                b"deny\n" => Ok(Some(Answer::Deny)),
                b"remember\n" => Ok(Some(Answer::Remember)),
                _ => Ok(None),
            }
        })
    }
}
impl Drop for Notification {
    fn drop(&mut self) {
        let _ = self.close();
        if let Some(reader) = self.output.take() {
            let _ = reader.join();
        }
        if let Some(reader) = self.errors.take() {
            let _ = reader.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn summary() -> Summary {
        Summary {
            id: "request".into(),
            from: "\"server (receiving profile @laptop)\"".into(),
            server: "server".into(),
            details: Details::Copy {
                destination: "/tmp/receiving".into(),
                permission: "May create and overwrite".into(),
                max_bytes: 100,
                max_entries: 3,
                max_delete: 0,
                preserve_permissions: false,
                warnings: None,
            },
            expires_at: 0,
            notification: String::new(),
            command: Vec::new(),
            server_cwd: "~/rt-bench".into(),
            verb: "wants to download",
            preposition: "to",
            target: "~/Downloads/server/dbg".into(),
            notes: Vec::new(),
            sources_heading: "from",
            sources: vec!["\"dbg\"".into()],
        }
    }
    fn requester() -> Requester {
        Requester {
            server: "server".into(),
            profile: "laptop".into(),
            provider_account: None,
        }
    }
    fn copy_request(path: &std::path::Path) -> crate::destination::CopyRequest {
        use crate::delegation::*;
        let path = path.as_os_str().as_bytes().to_vec();
        crate::destination::CopyRequest {
            destination: path.clone(),
            rules: DestinationRules::for_test(CopyOperation {
                destination: path.clone(),
                mutation_scopes: vec![MutationScope {
                    path,
                    descendants: true,
                }],
                policy: CopyPolicy {
                    placement: DestinationPlacement::ExactPath,
                    existing: ExistingDestinationPolicy::Replace,
                    deletion: DeletionPolicy::Forbid,
                    publication: PublicationPolicy::AtomicStaged,
                },
                options: CopyOptions {
                    recursive: true,
                    preserve_symlinks: true,
                    preserve_permissions: false,
                    receiver_managed_modes: true,
                    preserve_times: true,
                    preserve_owner: false,
                    preserve_group: false,
                    preserve_devices: false,
                    dry_run: false,
                    compressed_transport: true,
                    tcp_port_lo: 47600,
                    tcp_port_hi: 47699,
                    hardlinks: false,
                    acls: false,
                    xattrs: false,
                    atimes: false,
                    crtimes: false,
                    sparse: false,
                    open_noatime: false,
                    widen_dirs: DirectoryWidening::None,
                    follow_dst: false,
                },
                limits: CopyLimits {
                    max_entries: 100,
                    max_total_bytes: 1000,
                    max_file_bytes: 1000,
                    hash_block_bytes: 4096,
                    max_connections: 1,
                    max_deletions: 0,
                },
            }),
        }
    }

    #[test]
    fn pending_shows_exact_limits_and_time_left_without_changing_json() {
        let mut request = summary();
        request.expires_at = 300;
        if let Details::Copy {
            max_bytes,
            max_entries,
            ..
        } = &mut request.details
        {
            *max_bytes = 100 << 30;
            *max_entries = 1_000_000;
        }
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["max_bytes"], 107_374_182_400_u64);
        assert_eq!(json["max_entries"], 1_000_000);
        assert_eq!(json["expires_at"], 300);
        let pending: Summary = serde_json::from_value(json).unwrap();
        let text = pending.description(&crate::persistence::Domain::default(), str::to_owned);
        assert!(
            text.contains("Limits: 100 GiB · 1,000,000 entries · no deletions"),
            "{text}"
        );
        assert!(!text.contains("--remember"));
        assert_eq!(transfer_limits(1025, 1), "Limits: 1,025 bytes · 1 entry");
        assert_eq!(transfer_limits(1, 0), "Limits: 1 byte · 0 entries");
        let after = |seconds| pending.expiry(UNIX_EPOCH + Duration::from_secs(seconds));
        assert_eq!(after(58), "Expires in 4m 02s");
        assert_eq!(after(299), "Expires in 1s");
        assert_eq!(after(301), "Approval deadline reached");
    }

    #[test]
    fn approval_instructions_select_the_listed_domain_and_quote_its_path() {
        use crate::persistence::Domain;
        let mut summary = summary();
        summary.details = Details::Ssh {
            kind: SshKind::Ssh,
            reusable: true,
            destination: "alice@destination:22".into(),
            permission: "account access".into(),
            account: Some(account_permission()),
        };
        for domain in [
            Domain::default(),
            Domain::Explicit("/tmp/scope 'quoted' $(untrusted)".into()),
        ] {
            let description = summary.description(&domain, str::to_owned);
            let mut expected = vec!["syq", "persist"];
            if let Some(scope) = domain.explicit_path() {
                expected.extend(["--pscope", scope.to_str().unwrap()]);
            }
            let mut expected_deny = expected.clone();
            expected_deny.extend(["receive", "deny", "request"]);
            let deny = description
                .lines()
                .find_map(|line| line.strip_prefix("Deny:"))
                .unwrap();
            assert_eq!(shell_words::split(deny).unwrap(), expected_deny);
            expected.extend(["receive", "approve", "request"]);
            let approve = description
                .lines()
                .find_map(|line| line.strip_prefix("Approve: "))
                .unwrap();
            assert_eq!(shell_words::split(approve).unwrap(), expected);
            if domain.is_default() {
                assert_eq!(approve, "syq persist receive approve request");
            }
            let remember = description
                .lines()
                .find_map(|line| line.strip_prefix("Remember this account permission: "))
                .unwrap();
            expected.push("--remember");
            assert_eq!(shell_words::split(remember).unwrap(), expected);
        }
    }

    #[test]
    fn approval_instructions_do_not_render_a_lossy_scope_as_a_command() {
        use std::os::unix::ffi::OsStringExt;
        let path = std::ffi::OsString::from_vec(b"/tmp/non-utf8-\xff".to_vec());
        let domain = crate::persistence::Domain::Explicit(path.into());
        let description = summary().description(&domain, str::to_owned);
        assert!(description.contains("Approve or deny request request"));
        assert!(description.contains("same --pscope argument"));
        assert!(!description.contains("syq persist receive deny request"));
        assert!(!description.contains("syq persist receive approve request"));
        assert!(!description.contains('\u{fffd}'));
    }

    #[test]
    fn copy_approvals_warn_once_for_each_risky_option() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("data");
        let mut request = copy_request(&path);
        let plain = Summary::new(&requester(), &[], "~", &request, TIMEOUT, None).unwrap();
        assert!(!plain
            .description(&crate::persistence::Domain::default(), str::to_owned)
            .contains("The server can"));
        request.rules.copy.options.preserve_permissions = true;
        request.rules.copy.options.receiver_managed_modes = false;
        request.rules.copy.options.preserve_group = true;
        request.rules.copy.limits.max_deletions = 4;
        request.rules.copy.options.acls = true;
        request.rules.copy.options.hardlinks = true;
        request.rules.copy.options.xattrs = true;
        request.rules.copy.options.widen_dirs = crate::delegation::DirectoryWidening::All;
        request.rules.copy.policy.publication = crate::delegation::PublicationPolicy::InPlaceNew;
        let warnings = [
            "can delete up to 4 files or folders anywhere in the destination",
            "can make files readable or writable by others or create programs that run as you",
            "can give files to any group you belong to",
            "can give other users access to files",
            "can set extended attributes, which some programs act on",
            "can link new names to files already in the destination",
            "can show new files under their final names before they are complete",
            "can temporarily open folders you own to read or change them",
        ];
        let summary = Summary::new(&requester(), &[], "~", &request, TIMEOUT, None).unwrap();
        let desktop = summary.desktop_description(false);
        let details = summary.description(&crate::persistence::Domain::default(), str::to_owned);
        for warning in warnings {
            assert_eq!(desktop.matches(warning).count(), 1, "{desktop}");
            assert!(
                details.contains(&format!("\nThe server {warning}.\n")),
                "{details}"
            );
        }
        // Listing pending approvals reads the stored request.
        let stored: Summary =
            serde_json::from_value(serde_json::to_value(&summary).unwrap()).unwrap();
        assert_eq!(
            stored.description(&crate::persistence::Domain::default(), str::to_owned),
            details
        );
        // A preview changes nothing, so it warns of nothing.
        request.rules.copy.options.dry_run = true;
        let preview = Summary::new(&requester(), &[], "~", &request, TIMEOUT, None).unwrap();
        assert!(!preview
            .description(&crate::persistence::Domain::default(), str::to_owned)
            .contains("The server can"));
        // A request stored before warnings existed still names permissions.
        let released: Summary = serde_json::from_str(r#"{"id":"fixture","from":"server","expires_at":123,"notification":"off","destination":"backup","permission":"copy","max_bytes":100,"max_entries":10,"max_delete":0,"preserve_permissions":true}"#).unwrap();
        assert!(released
            .description(&crate::persistence::Domain::default(), str::to_owned)
            .contains(&format!("The server {PERMISSIONS_WARNING}.")));
    }

    /// A copy that may update existing files in place says so first, and
    /// still says that it can show new files before they are complete.
    #[test]
    fn copy_approvals_name_in_place_updates_first() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("data");
        let mut request = copy_request(&path);
        request.rules.copy.limits.max_deletions = 4;
        request.rules.copy.policy.publication = crate::delegation::PublicationPolicy::InPlaceNew;
        let new = Summary::new(&requester(), &[], "~", &request, TIMEOUT, None).unwrap();
        let details = new.description(&crate::persistence::Domain::default(), str::to_owned);
        assert!(!details.contains(UPDATE_IN_PLACE_WARNING), "{details}");
        request.rules.copy.policy.publication = crate::delegation::PublicationPolicy::InPlaceUpdate;
        let update = Summary::new(&requester(), &[], "~", &request, TIMEOUT, None).unwrap();
        let details = update.description(&crate::persistence::Domain::default(), str::to_owned);
        let warnings: Vec<&str> = details
            .lines()
            .filter_map(|line| line.strip_prefix("The server "))
            .collect();
        assert_eq!(
            warnings,
            [
                &format!("{UPDATE_IN_PLACE_WARNING}.")[..],
                "can delete up to 4 files or folders anywhere in the destination.",
                "can show new files under their final names before they are complete.",
            ],
            "{details}"
        );
        assert_eq!(
            update
                .desktop_description(false)
                .matches(UPDATE_IN_PLACE_WARNING)
                .count(),
            1
        );
    }

    /// The warnings a copy request shows, checked to read the same in the
    /// desktop prompt, `persist receive pending`, and its JSON.
    fn shown_warnings(summary: &Summary) -> Vec<String> {
        let details = summary.description(&crate::persistence::Domain::default(), str::to_owned);
        let warnings: Vec<String> = details
            .lines()
            .filter_map(|line| line.strip_prefix("The server "))
            .map(|line| line.strip_suffix('.').unwrap().to_owned())
            .collect();
        let desktop = summary.desktop_description(false);
        for warning in &warnings {
            assert_eq!(desktop.matches(warning.as_str()).count(), 1, "{desktop}");
        }
        let json = serde_json::to_value(summary).unwrap();
        if warnings.is_empty() {
            assert!(json.get("warnings").is_none(), "{json}");
        } else {
            assert_eq!(json["warnings"], serde_json::json!(warnings), "{json}");
        }
        warnings
    }

    /// A copy whose command sends its data unencrypted says so, unless it
    /// only previews.
    #[test]
    fn copy_approvals_warn_of_unencrypted_tcp() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("data");
        let mut request = copy_request(&path);
        request.rules.transport = crate::delegation::DataPermission::Unencrypted;
        let warnings = |request: &crate::destination::CopyRequest| {
            shown_warnings(&Summary::new(&requester(), &[], "~", request, TIMEOUT, None).unwrap())
        };
        assert_eq!(warnings(&request), [UNENCRYPTED_TCP_WARNING]);
        request.rules.copy.options.dry_run = true;
        assert!(warnings(&request).is_empty());
    }

    /// `syq rsync --ignore-existing` keeps existing files but still changes
    /// existing folders, and its approval says what a replacing copy's does.
    #[test]
    fn keeping_files_is_approved_as_a_replacing_copy() {
        use crate::delegation::ExistingDestinationPolicy;
        let temp = crate::test_support::tempdir().unwrap();
        let file = temp.path().canonicalize().unwrap().join("file");
        std::fs::write(&file, b"keep").unwrap();
        let replace = copy_request(&file);
        let mut keep = replace.clone();
        keep.rules.copy.policy.existing = ExistingDestinationPolicy::KeepFiles;
        let shown = |request| {
            let mut summary = serde_json::to_value(
                Summary::new(&requester(), &[], "~", request, TIMEOUT, None).unwrap(),
            )
            .unwrap();
            summary.as_object_mut().unwrap().remove("id");
            summary.as_object_mut().unwrap().remove("expires_at");
            summary
        };
        assert_eq!(shown(&keep), shown(&replace));
        for remote in [false, true] {
            assert_eq!(copy_notes(&keep, remote), copy_notes(&replace, remote));
        }
        assert_eq!(copy_notes(&keep, false), ["replaces existing files"]);
    }

    /// A copy that keeps existing files widens none of the folders it
    /// includes, so approving `rsync` widening for it warns of nothing; `all`
    /// still widens the folder the copy goes into, and warns.
    #[test]
    fn copy_approvals_warn_of_widening_only_where_a_folder_can_be_widened() {
        use crate::delegation::{DirectoryWidening, ExistingDestinationPolicy};
        const WIDENING: &str = "can temporarily open folders you own to read or change them";
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("data");
        let mut request = copy_request(&path);
        let mut warnings = |existing, widen_dirs| {
            request.rules.copy.policy.existing = existing;
            request.rules.copy.options.widen_dirs = widen_dirs;
            shown_warnings(&Summary::new(&requester(), &[], "~", &request, TIMEOUT, None).unwrap())
        };
        for existing in [
            ExistingDestinationPolicy::Replace,
            ExistingDestinationPolicy::MustExist,
            ExistingDestinationPolicy::Skip,
            ExistingDestinationPolicy::KeepFiles,
        ] {
            let keeps = existing == ExistingDestinationPolicy::Skip;
            assert!(warnings(existing, DirectoryWidening::None).is_empty());
            assert_eq!(
                warnings(existing, DirectoryWidening::Rsync),
                if keeps { vec![] } else { vec![WIDENING] },
                "{existing:?}"
            );
            assert_eq!(
                warnings(existing, DirectoryWidening::All),
                [WIDENING],
                "{existing:?}"
            );
        }
    }

    const MAPPING_WARNING: &str = "can use its mapping file to make the files it lists readable or writable by others, create programs that run as you, or give them to any group you belong to";

    /// A server's mapping file can set the permissions, set-ID bits
    /// included, and the group of the files it lists without the matching
    /// copy options. This machine sees only the mapping's digest, so any
    /// mapping warns, of what the copy's options do not already allow.
    #[test]
    fn copy_approvals_warn_of_what_the_servers_mapping_can_set() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("data");
        let mut request = copy_request(&path);
        let warnings = |request: &crate::destination::CopyRequest| {
            shown_warnings(&Summary::new(&requester(), &[], "~", request, TIMEOUT, None).unwrap())
        };
        let none: [&str; 0] = [];
        assert_eq!(warnings(&request), none);
        let entry = r#"{"src":{"encoding":"utf-8","value":"tool"},"dst":{"encoding":"utf-8","value":"tool"}"#;
        for contents in [
            format!("{entry}}}\n"),
            format!("{entry},\"metadata\":{{\"mode\":{}}}}}\n", 0o4755),
        ] {
            request.rules.mapping = Some(crate::mapping::Authorization::from_contents(
                contents.as_bytes(),
            ));
            assert_eq!(warnings(&request), [MAPPING_WARNING]);
        }
        // What the options already allow is said once, without the mapping.
        request.rules.copy.options.preserve_permissions = true;
        request.rules.copy.options.receiver_managed_modes = false;
        assert_eq!(
            warnings(&request),
            [
                PERMISSIONS_WARNING,
                "can use its mapping file to give the files it lists to any group you belong to",
            ]
        );
        request.rules.copy.options.preserve_group = true;
        assert_eq!(
            warnings(&request),
            [
                PERMISSIONS_WARNING,
                "can give files to any group you belong to"
            ]
        );
        request.rules.copy.options.preserve_permissions = false;
        request.rules.copy.options.receiver_managed_modes = true;
        assert_eq!(
            warnings(&request),
            [
                "can give files to any group you belong to",
                "can use its mapping file to make the files it lists readable or writable by others or create programs that run as you",
            ]
        );
        // A preview changes nothing.
        request.rules.copy.options.dry_run = true;
        assert_eq!(warnings(&request), none);
        // One that copies permissions lists none, rather than leaving out the
        // list and reading as a request stored before warnings existed.
        request.rules.copy.options.preserve_permissions = true;
        let preview = Summary::new(&requester(), &[], "~", &request, TIMEOUT, None).unwrap();
        assert_eq!(
            serde_json::to_value(&preview).unwrap()["warnings"],
            serde_json::json!([])
        );
    }

    /// Both routes a server's `cp --mapping` takes to an approval here: to
    /// this machine, and to another server this machine signs for. The server
    /// reads the mapping, here one that makes a set-user-ID program, and only
    /// its size and digest arrive with the command.
    #[test]
    fn server_mapping_copies_warn_on_both_approval_routes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let temp = crate::test_support::tempdir().unwrap();
        let mapping = temp.path().join("mapping.ndjson");
        std::fs::write(
            &mapping,
            format!(
                "{}\n",
                serde_json::json!({
                    "src": {"encoding": "utf-8", "value": "tool"},
                    "dst": {"encoding": "utf-8", "value": "bin/tool"},
                    "metadata": {"mode": 0o4755},
                })
            ),
        )
        .unwrap();
        let mapping = mapping.to_str().unwrap();
        let command = |destination: &str| -> Vec<Vec<u8>> {
            [
                "cp",
                "--mapping",
                mapping,
                "--to",
                destination,
                "--into",
                "runs",
            ]
            .iter()
            .map(|arg| arg.as_bytes().to_vec())
            .collect()
        };

        // To this machine: the rules this machine derives from the command
        // and what the server read from its files.
        let to_laptop = command("@laptop");
        let argv: Vec<OsString> = to_laptop
            .iter()
            .map(|arg| OsString::from_vec(arg.clone()))
            .collect();
        let mut args = crate::cli::Args::parse_args(&argv).unwrap();
        args.normalize();
        crate::persistence::mark_explicit_scope(&mut args).unwrap();
        args.read_copy_inputs().unwrap();
        args.mapping.contents = Some(std::sync::Arc::new(
            std::sync::Arc::unwrap_or_clone(crate::mapping::load(&args).unwrap()).input,
        ));
        let inputs = crate::directive::Inputs {
            ignore: args.selection.ignore_lines.clone(),
            mapping: crate::directive::mapping_authorization(&args).unwrap(),
        };
        let issued = crate::directive::issue_here(
            crate::directive::Binding {
                enrollment: crate::enrollment::EnrollmentId::random(),
                generation: 0,
                account: "@laptop".into(),
                role: crate::directive::Role::Destination,
            },
            to_laptop.clone(),
            "~".into(),
            (inputs.clone(), None),
            [1; 32],
            Duration::from_secs(60),
        )
        .unwrap();
        let rules = crate::directive::receiving_rules(&issued, b"/home/me/runs").unwrap();
        let request = crate::destination::CopyRequest {
            destination: b"runs".to_vec(),
            rules,
        };
        let summary = Summary::new(&requester(), &to_laptop, "~", &request, TIMEOUT, None).unwrap();
        assert_eq!(shown_warnings(&summary), [MAPPING_WARNING]);

        // To another server: the rules that server's receiver will derive,
        // as the approval previews them.
        let to_server = command("host-b");
        let preview = crate::directive::issue(
            crate::directive::Binding {
                enrollment: crate::enrollment::EnrollmentId::random(),
                generation: 1,
                account: "preview".into(),
                role: crate::directive::Role::Destination,
            },
            to_server.clone(),
            "~".into(),
            (
                crate::directive::Inputs {
                    ignore: Vec::new(),
                    mapping: inputs.mapping,
                },
                None,
            ),
            [1; 32],
        )
        .unwrap();
        let rules =
            crate::directive::destination_rules(&preview, std::path::Path::new("/home/backup"))
                .unwrap();
        let forwarded = crate::destination::CopyRequest {
            destination: b"runs".to_vec(),
            rules,
        };
        let summary = Summary::new(
            &requester(),
            &to_server,
            "~",
            &forwarded,
            TIMEOUT,
            Some(Remote {
                target: "host-b",
                enrollment: crate::restricted::EnrollmentState::Ready,
                source: None,
            }),
        )
        .unwrap();
        assert_eq!(shown_warnings(&summary), [MAPPING_WARNING]);
    }

    #[test]
    fn v0_6_0_pending_json_remains_compatible() {
        // Unchanged released copy/command envelopes; storage does not reuse
        // their kind or add fields to their serialized form.
        for (raw, kind) in [
            (
                r#"{"id":"fixture","from":"server","expires_at":123,"notification":"off","destination":"backup","permission":"copy","max_bytes":100,"max_entries":10,"max_delete":0,"preserve_permissions":false}"#,
                Kind::Copy,
            ),
            (
                r#"{"id":"fixture","from":"server","expires_at":123,"notification":"off","kind":"command","argv":["true"],"cwd":"/tmp","permission":"run"}"#,
                Kind::Command,
            ),
        ] {
            let expected: serde_json::Value = serde_json::from_str(raw).unwrap();
            let summary: Summary = serde_json::from_str(raw).unwrap();
            assert_eq!(summary.kind(), kind);
            assert_eq!(serde_json::to_value(summary).unwrap(), expected);
        }
        let storage: Summary = serde_json::from_str(r#"{"id":"fixture","from":"server","expires_at":123,"notification":"off","kind":"storage","description":"read bucket/path"}"#).unwrap();
        assert_eq!(storage.kind(), Kind::Storage);
    }

    #[test]
    fn prompts_show_command_sources_and_the_resolved_destination() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("dbg");
        let request = copy_request(&path);
        let command: Vec<Vec<u8>> = ["cp", "rt-bench/dbg", "--to", "@laptop", "--as", "dbg"]
            .iter()
            .map(|arg| arg.as_bytes().to_vec())
            .collect();
        let summary = Summary::new(
            &requester(),
            &command,
            "~/rt-bench",
            &request,
            TIMEOUT,
            None,
        )
        .unwrap();
        assert_eq!(summary.title(), "syq on server in ~/rt-bench");
        assert_eq!(
            summary.desktop_description(false),
            format!(
                "wants to download to\n\n    {}\n\nfrom\n\n    \"rt-bench/dbg\"\n\nsyq cp rt-bench/dbg --to @laptop --as dbg",
                path.display()
            )
        );
        // No presentation-only field enters the released pending JSON contract:
        // the released copy fields plus the command.
        let json = serde_json::to_value(&summary).unwrap();
        assert_eq!(json.as_object().unwrap().len(), 11);
        assert_eq!(json["from"], "\"server (receiving profile @laptop)\"");
        assert_eq!(
            json["permission"],
            "May create and overwrite matching entries"
        );
        let old_shape: Summary = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(serde_json::to_value(old_shape).unwrap(), json);

        // Another host is never inspected; the destination keeps its host and
        // the requested path, not the placeholder that host later resolves.
        let mut forwarded = request.clone();
        forwarded.rules.copy.destination = b"/SYQ-RECEIVE".to_vec();
        let remote = Summary::new(
            &requester(),
            &command,
            "~/rt-bench",
            &forwarded,
            TIMEOUT,
            Some(Remote {
                target: "backup",
                enrollment: crate::restricted::EnrollmentState::Ready,
                source: None,
            }),
        )
        .unwrap();
        assert!(remote.desktop_description(false).starts_with(&format!(
            "wants to copy to\n\n    backup:{}\n\nfrom\n\n    \"rt-bench/dbg\"\n\n",
            path.display()
        )));
        let details = remote.details_description(str::to_owned);
        assert!(
            details.contains(&format!("Destination: {:?} on \"backup\"", path)),
            "{details}"
        );
        assert!(!details.contains("SYQ-RECEIVE"), "{details}");
        assert!(details.contains("May create and overwrite matching entries. Signs this copy with your SSH login key for \"backup\"; the server keeps a key that can only start syq's receiver there\n"));
        let first = Summary::new(
            &requester(),
            &command,
            "~/rt-bench",
            &forwarded,
            TIMEOUT,
            Some(Remote {
                target: "backup",
                enrollment: crate::restricted::EnrollmentState::Missing,
                source: None,
            }),
        )
        .unwrap()
        .details_description(str::to_owned);
        assert!(
            first.contains("Also sets up restricted copying on \"backup\": adds a key to its ~/.ssh/authorized_keys that can only start syq's receiver for copies you approve"),
            "{first}"
        );
        let outdated = Summary::new(
            &requester(),
            &command,
            "~/rt-bench",
            &forwarded,
            TIMEOUT,
            Some(Remote {
                target: "backup",
                enrollment: crate::restricted::EnrollmentState::Outdated,
                source: None,
            }),
        )
        .unwrap()
        .details_description(str::to_owned);
        assert!(
            outdated.contains(&format!("Also updates restricted copying on \"backup\": installs syq {} in ~/.local/lib/syq and rewrites syq's line in its ~/.ssh/authorized_keys", crate::identity::build())),
            "{outdated}"
        );

        // A copy between two other servers names its files on the source,
        // says that the source runs it, and sets up both ends.
        let between = Summary::new(
            &requester(),
            &command,
            "~/rt-bench",
            &forwarded,
            TIMEOUT,
            Some(Remote {
                target: "backup",
                enrollment: crate::restricted::EnrollmentState::Ready,
                source: Some(("reader@source", crate::restricted::EnrollmentState::Missing)),
            }),
        )
        .unwrap();
        assert!(
            between
                .desktop_description(false)
                .contains("from\n\n    reader@source:rt-bench/dbg\n\n"),
            "{}",
            between.desktop_description(false)
        );
        // Sources read from a -C or --root directory there show it; the
        // port and followed symlinks get notes of their own.
        let rooted = |source: &str, command: &[&str]| {
            Summary::new(
                &requester(),
                &command
                    .iter()
                    .map(|arg| arg.as_bytes().to_vec())
                    .collect::<Vec<_>>(),
                "~",
                &forwarded,
                TIMEOUT,
                Some(Remote {
                    target: "backup",
                    enrollment: crate::restricted::EnrollmentState::Ready,
                    source: Some((source, crate::restricted::EnrollmentState::Ready)),
                }),
            )
            .unwrap()
            .desktop_description(false)
        };
        let desktop = rooted(
            "reader@source:2222",
            &[
                "cp",
                "--from",
                "reader@source:2222",
                "-C",
                "/home/other",
                "--srcs-in",
                ".",
                "--src",
                "./a",
                "--src",
                "/etc/b",
                "--to",
                "backup",
                "--into",
                "out",
            ],
        );
        for expected in [
            "    reader@source:/home/other\n",
            "    reader@source:/home/other/a\n",
            "    reader@source:/etc/b\n",
            "the source's SSH port is 2222",
        ] {
            assert!(desktop.contains(expected), "{expected}: {desktop}");
        }
        assert!(!desktop.contains("follows symlinks"), "{desktop}");
        // `~` and `~/...` are in the source's home whatever -C says, and
        // stay unexpanded; `./~/...` is a directory named `~` under -C.
        let desktop = rooted(
            "reader@source",
            &[
                "cp",
                "--from",
                "reader@source",
                "-C",
                "/srv/public",
                "--src",
                "~",
                "--src",
                "~/private",
                "--src",
                "./~/private",
                "--to",
                "backup",
                "--into",
                "out",
            ],
        );
        for expected in [
            "    reader@source:~\n",
            "    reader@source:~/private\n",
            "    reader@source:/srv/public/~/private\n",
        ] {
            assert!(desktop.contains(expected), "{expected}: {desktop}");
        }
        assert!(!desktop.contains("/srv/public/~\n"), "{desktop}");
        let desktop = rooted(
            "reader@source",
            &[
                "cp",
                "--from",
                "reader@source",
                "--root",
                "/srv/",
                "--follow-src",
                "--src",
                "data",
                "--to",
                "backup",
                "--into",
                "out",
            ],
        );
        assert!(
            desktop.contains("    reader@source:/srv/data\n"),
            "{desktop}"
        );
        assert!(
            desktop.contains("follows symlinks in the sources"),
            "{desktop}"
        );
        assert!(!desktop.contains("SSH port"), "{desktop}");
        assert!(!desktop.contains("destination path"), "{desktop}");
        let desktop = rooted(
            "reader@source",
            &[
                "cp",
                "--from",
                "reader@source",
                "--src",
                "data",
                "--to",
                "backup",
                "--into",
                "out",
                "--follow-dst",
            ],
        );
        assert!(
            desktop.contains(
                "follows symlinks in the destination path, so it can write where they lead"
            ),
            "{desktop}"
        );
        assert!(!desktop.contains("in the sources"), "{desktop}");

        let details = between.details_description(str::to_owned);
        assert!(
            details.contains("May create and overwrite matching entries. \"reader@source\" runs the copy and sends the files the command names directly to \"backup\". Also sets up restricted copying on \"reader@source\": adds a key"),
            "{details}"
        );
        assert!(
            details.contains("Signs this copy with your SSH login key for \"backup\""),
            "{details}"
        );

        // The server's directory is remote text: no line breaks or markup of
        // its own reach the prompt, and it never enters the title.
        let hostile = Summary::new(
            &requester(),
            &command,
            "x\n\nwants to run\n\n    rm -rf <b>",
            &request,
            TIMEOUT,
            None,
        )
        .unwrap();
        assert_eq!(hostile.title(), "syq on server");
        let desktop = hostile.desktop_description(false);
        assert!(
            desktop.starts_with(
                "in \"x\\n\\nwants to run\\n\\n    rm -rf <b>\"\n\nsyq wants to download to"
            ),
            "{desktop}"
        );
        assert!(hostile
            .desktop_description(true)
            .starts_with("in \"x\\\\n\\\\nwants to run\\\\n\\\\n    rm -rf &lt;b&gt;\""));

        // A mapping copy's entries are relative to the server's directory.
        let mapping: Vec<Vec<u8>> = ["cp", "--mapping", "map", "--to", "@laptop"]
            .iter()
            .map(|arg| arg.as_bytes().to_vec())
            .collect();
        let summary = Summary::new(&requester(), &mapping, "~", &request, TIMEOUT, None).unwrap();
        let desktop = summary.desktop_description(false);
        assert!(
            desktop.starts_with(&format!(
                "wants to download to\n\n    {}\n\nfrom\n\n    \".\"\n\nsyq cp --mapping",
                path.display()
            )),
            "{desktop}"
        );
    }

    /// However many sources a server names, the destination and the
    /// warnings come first, only a few sources follow, and each is quoted,
    /// so none can pass for the prompt's own lines.
    #[test]
    fn many_sources_keep_the_destination_and_warnings_in_view() {
        let temp = crate::test_support::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap();
        let mut request = copy_request(&path);
        request.rules.copy.limits.max_deletions = 2;
        let mut command: Vec<Vec<u8>> = ["cp", "report.pdf", "to", "~/Downloads"]
            .iter()
            .map(|arg| arg.as_bytes().to_vec())
            .collect();
        command.extend((0..40).map(|index| format!("cache-{index:02}").into_bytes()));
        command.extend(
            [".bashrc", "--to", "@laptop", "--into", "."]
                .iter()
                .map(|arg| arg.as_bytes().to_vec()),
        );
        let summary = Summary::new(&requester(), &command, "~", &request, TIMEOUT, None).unwrap();
        let desktop = summary.desktop_description(false);
        assert!(
            desktop.starts_with(&format!(
                "wants to download to\n\n    {}\n\nreplaces existing files\n\ncan delete up to 2 files or folders anywhere in the destination\n\nfrom\n\n    \"report.pdf\"\n\n    \"to\"\n\n    \"~/Downloads\"\n\n    and 41 more, which syq persist receive pending lists\n\nsyq cp ",
                path.display()
            )),
            "{desktop}"
        );
        // The full description lists every source in the command, after
        // the destination and the warnings.
        let details = summary.details_description(str::to_owned);
        let at = |text: &str| {
            details
                .find(text)
                .unwrap_or_else(|| panic!("{text}: {details}"))
        };
        assert!(at("Destination:") < at("The server can delete up to 2"));
        assert!(at("The server can delete up to 2") < at("Server command:"));
        assert!(details.contains(".bashrc --to @laptop"), "{details}");
    }

    /// A destination on another server is shown where its receiver writes:
    /// `~//` starts at the root there, and a relative path in the home.
    #[test]
    fn remote_destinations_show_where_the_receiver_writes() {
        for (spelled, shown) in [
            ("~//data", "/data"),
            ("~", "~"),
            ("~/", "~"),
            ("data", "~/data"),
            ("~/./a//b", "~/a/b"),
            ("/srv/./x/", "/srv/x"),
            ("/", "/"),
            ("~user/x", "~/~user/x"),
        ] {
            assert_eq!(
                String::from_utf8(remote_path(spelled.as_bytes())).unwrap(),
                shown,
                "{spelled}"
            );
        }
        let temp = crate::test_support::tempdir().unwrap();
        let mut request = copy_request(&temp.path().join("unused"));
        request.destination = b"~//data".to_vec();
        let command: Vec<Vec<u8>> = ["cp", "dbg", "--to", "backup:~//data"]
            .iter()
            .map(|arg| arg.as_bytes().to_vec())
            .collect();
        let remote = Summary::new(
            &requester(),
            &command,
            "~",
            &request,
            TIMEOUT,
            Some(Remote {
                target: "backup",
                enrollment: crate::restricted::EnrollmentState::Ready,
                source: None,
            }),
        )
        .unwrap();
        assert!(remote
            .desktop_description(false)
            .starts_with("wants to copy to\n\n    backup:/data\n\n"));
        assert!(remote
            .details_description(str::to_owned)
            .contains("Destination: \"/data\" on \"backup\""));
    }

    fn wait_pending(queue: &Queue) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while queue.snapshots().is_empty() {
            assert!(Instant::now() < deadline, "approval did not become pending");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    #[test]
    fn prompts_lead_with_the_server_command_and_mark_server_files() {
        let mut summary = summary();
        summary.command = crate::approval_command::display(&[
            b"cp".to_vec(),
            b"--mapping".to_vec(),
            b"<map>".to_vec(),
            b"--to".to_vec(),
            b"@laptop".to_vec(),
        ]);
        let plain = summary.desktop_description(false);
        assert_eq!(
            plain,
            "wants to download to\n\n    ~/Downloads/server/dbg\n\nfrom\n\n    \"dbg\"\n\nsyq cp --mapping \"<map>\" --to @laptop"
        );
        assert_eq!(summary.title(), "syq on server in ~/rt-bench");
        let markup = summary.desktop_description(true);
        assert_eq!(
            markup,
            "wants to download to\n\n    ~/Downloads/server/dbg\n\nfrom\n\n    \"dbg\"\n\nsyq cp --mapping <i>\"&lt;map&gt;\"</i> --to @laptop"
        );
        assert!(!markup.contains("<map>"));
        let details = summary.details_description(|word| format!("[{word}]"));
        assert!(details.contains("Server command: syq cp --mapping [\"<map>\"] --to @laptop"));
        // The command enters the pending JSON for local clients.
        let json = serde_json::to_value(&summary).unwrap();
        assert_eq!(json["command"][0], "syq");
    }
    /// A send lists paths outside the profile's directory, or hidden, first
    /// and counts them, so they show among the few a desktop prompt lists.
    #[test]
    fn send_prompts_lead_with_outside_and_hidden_paths() {
        let start = std::path::Path::new("/home/me/project");
        let paths: Vec<(Vec<u8>, &'static str)> = [
            "/home/me/project/a",
            "/home/me/project/b",
            "/home/me/project/c",
            "/home/me/project/d",
            "/home/me/.ssh/id_ed25519",
            "/etc/hosts",
            "/home/me/project/.env",
            "/home/me/project/link/../x",
        ]
        .iter()
        .map(|path| (path.as_bytes().to_vec(), "a file or other non-directory"))
        .collect();
        assert_eq!(
            notable_path(b"/home/me/project/sub/.cache/x", start, None),
            (false, true)
        );
        assert_eq!(
            notable_path(b"/home/me/project", start, None),
            (false, false)
        );
        assert_eq!(
            notable_path(b"/home/me/projects/x", start, None),
            (true, false)
        );
        // A `HOME` that leads through a link names the same directories as
        // the profile's directory, which is saved where it really is.
        let real_start = std::path::Path::new("/var/home/me/project");
        let home = Some((
            std::path::Path::new("/home/me"),
            std::path::Path::new("/var/home/me"),
        ));
        assert_eq!(
            notable_path(b"/home/me/project/a", real_start, home),
            (false, false)
        );
        assert_eq!(
            notable_path(b"/home/me/.ssh/id_ed25519", real_start, home),
            (true, true)
        );
        assert_eq!(
            notable_path(b"/var/home/me/project/a", real_start, home),
            (false, false)
        );
        let queue = Arc::new(Queue::default());
        let asking = Arc::clone(&queue);
        let task = std::thread::spawn(move || {
            asking.request_send(
                &requester(),
                &[],
                "",
                &paths,
                start,
                None,
                true,
                (
                    &crate::delegation::CopyLimits {
                        max_entries: 10,
                        max_total_bytes: 10,
                        max_file_bytes: 10,
                        hash_block_bytes: 4096,
                        max_connections: 1,
                        max_deletions: 0,
                    },
                    false,
                ),
                Notifications::Off,
                || false,
            )
        });
        wait_pending(&queue);
        let summary = queue.snapshots().remove(0);
        let desktop = summary.desktop_description(false);
        assert!(
            desktop.contains(
                "\n\n3 of these are outside /home/me/project\n\n2 of these are hidden files or in hidden folders\n\n    \"/home/me/.ssh/id_ed25519\" (a file or other non-directory)\n\n    \"/etc/hosts\" (a file or other non-directory)\n\n    \"/home/me/project/.env\" (a file or other non-directory)\n\n    and 5 more, which syq persist receive pending lists"
            ),
            "{desktop}"
        );
        // `persist receive pending` keeps the request's order.
        let Details::Send { paths, .. } = &summary.details else {
            panic!("not a send");
        };
        assert!(paths[0].starts_with("\"/home/me/project/a\" "), "{paths:?}");
        queue.decide(&summary.id, false, Kind::Send).unwrap();
        assert!(task.join().unwrap().is_err());
    }

    /// A dry run's request for this machine's files asks for a preview,
    /// and says so instead of saying the files leave this machine.
    #[test]
    fn a_dry_run_send_asks_for_a_preview() {
        let queue = Arc::new(Queue::default());
        let asking = Arc::clone(&queue);
        let task = std::thread::spawn(move || {
            asking.request_send(
                &requester(),
                &[],
                "",
                &[(b"/home/me/a".to_vec(), "a file or other non-directory")],
                std::path::Path::new("/home/me"),
                None,
                false,
                (
                    &crate::delegation::CopyLimits {
                        max_entries: 10,
                        max_total_bytes: 10,
                        max_file_bytes: 10,
                        hash_block_bytes: 4096,
                        max_connections: 1,
                        max_deletions: 0,
                    },
                    true,
                ),
                Notifications::Off,
                || false,
            )
        });
        wait_pending(&queue);
        let summary = queue.snapshots().remove(0);
        let desktop = summary.desktop_description(false);
        assert!(
            desktop.contains("preview only")
                && desktop.contains("Preview only (a dry run)")
                && desktop.contains("but not read their contents")
                && !desktop.contains("leave this machine"),
            "{desktop}"
        );
        queue.decide(&summary.id, false, Kind::Send).unwrap();
        assert!(task.join().unwrap().is_err());
    }

    /// `persist receive pending` shows what a storage request permits, and
    /// its warnings, before its paths, which can be many.
    #[test]
    fn storage_details_put_what_is_permitted_before_the_paths() {
        use crate::s3::authorization::{Removal, Request, Scope};
        let request = Request {
            bucket: "bucket".into(),
            endpoint: None,
            region: None,
            profile: None,
            scopes: (0..50)
                .map(|index| Scope {
                    key: format!("runs/{index}"),
                    descendants: true,
                })
                .collect(),
            source: None,
            source_version: None,
            removal: Some(Removal::AllVersions),
            acl: Default::default(),
            upload: false,
            delete: true,
            create_only: false,
            conditional: false,
            lifetime: 60,
            headers: Default::default(),
            max_delete: None,
        };
        let queue = Arc::new(Queue::default());
        let asking = Arc::clone(&queue);
        let task = std::thread::spawn(move || {
            asking.request_storage(&requester(), &[], "", &request, Notifications::Off, || {
                false
            })
        });
        wait_pending(&queue);
        let summary = queue.snapshots().remove(0);
        let details = summary.details_description(str::to_owned);
        let at = |text: &str| {
            details
                .find(text)
                .unwrap_or_else(|| panic!("{text}: {details}"))
        };
        for fact in [
            "Permission: read, may delete.",
            "Selection: all versions",
            "is permanent",
            "Requested lifetime: 60 seconds",
        ] {
            assert!(at(fact) < at("Paths:\n"), "{fact}: {details}");
        }
        assert!(at("Paths:\n") < at("\"runs/49\""), "{details}");
        queue.decide(&summary.id, false, Kind::Storage).unwrap();
        assert!(task.join().unwrap().is_err());
    }

    /// An upload to Google Cloud Storage deletes what has a temporary name, whatever else
    /// it may delete.
    #[test]
    fn storage_prompts_tell_of_temporary_objects() {
        use crate::s3::authorization::{Request, Scope};
        let google = Some("https://storage.googleapis.com");
        let temporary = "also deletes temporary objects";
        for (endpoint, upload, delete, max_delete, expected) in [
            (google, true, false, None, Some("no object deletion; also")),
            (google, true, true, Some(0), Some("(--max-delete 0); also")),
            (google, true, true, Some(5), Some("at most 5 objects; also")),
            (google, true, true, None, None),
            (google, false, false, None, None),
            (
                None,
                true,
                false,
                None,
                Some("; on Google Cloud Storage, also"),
            ),
            (Some("https://storage.example"), true, false, None, None),
        ] {
            let request = Request {
                bucket: "bucket".into(),
                endpoint: endpoint.map(Into::into),
                region: None,
                profile: None,
                scopes: vec![Scope {
                    key: "runs".into(),
                    descendants: true,
                }],
                source: None,
                source_version: None,
                removal: None,
                acl: Default::default(),
                upload,
                delete,
                create_only: false,
                conditional: false,
                lifetime: 60,
                headers: Default::default(),
                max_delete,
            };
            let queue = Arc::new(Queue::default());
            let asking = Arc::clone(&queue);
            let asked = request.clone();
            let task = std::thread::spawn(move || {
                let off = Notifications::Off;
                asking.request_storage(&requester(), &[], "", &asked, off, || false)
            });
            wait_pending(&queue);
            let summary = queue.snapshots().remove(0);
            let details = summary.details_description(str::to_owned);
            assert_eq!(details.contains(temporary), expected.is_some(), "{details}");
            assert!(details.contains(expected.unwrap_or_default()), "{details}");
            let StorageRequest { notes, .. } = storage_request(&[], &request);
            let told = notes.iter().any(|note| note.contains("temporary objects"));
            assert_eq!(told, expected.is_some() && endpoint == google, "{notes:?}");
            queue.decide(&summary.id, false, Kind::Storage).unwrap();
            assert!(task.join().unwrap().is_err());
        }
    }

    #[test]
    fn storage_prompts_name_the_operation_and_its_validity() {
        use crate::s3::authorization::{Removal, Request, Scope};
        let scope = |key: &str| Scope {
            key: key.into(),
            descendants: true,
        };
        let mut request = Request {
            bucket: "bucket".into(),
            endpoint: Some("https://storage.example".into()),
            region: None,
            profile: None,
            scopes: vec![scope("runs")],
            source: None,
            source_version: None,
            removal: None,
            acl: Default::default(),
            upload: true,
            delete: false,
            create_only: false,
            conditional: false,
            lifetime: crate::s3::authorization::DEFAULT_LIFETIME,
            headers: Default::default(),
            max_delete: None,
        };
        let command = |parts: &[&str]| -> Vec<Vec<u8>> {
            parts.iter().map(|part| part.as_bytes().to_vec()).collect()
        };
        let upload = command(&["cp", "results", "--to", "s3://bucket", "--into", "runs"]);
        let StorageRequest {
            verb,
            preposition,
            target,
            notes,
            sources_heading,
            sources,
        } = storage_request(&upload, &request);
        assert_eq!(verb, "wants to upload");
        assert_eq!(
            (sources_heading, &sources[..]),
            ("from", &["\"results\"".to_owned()][..])
        );
        assert_eq!((preposition, target.as_str()), ("to", "s3://bucket/runs"));
        assert_eq!(notes, ["endpoint https://storage.example"]);
        let via = command(&[
            "cp",
            "results",
            "--data-via",
            "first",
            "--data-via",
            "distant",
            "--to",
            "s3://bucket",
            "--into",
            "runs",
            "--auth-from",
            "@laptop",
        ]);
        let routed = storage_request(&via, &request);
        assert!(routed
            .notes
            .iter()
            .any(|note| note.contains("first → distant") && note.contains("signed requests")));
        let named = command(&[
            "cp",
            "results",
            "--to",
            "s3://bucket",
            "--into",
            "runs",
            "--s3-endpoint=https://storage.example",
        ]);
        assert!(storage_request(&named, &request).notes.is_empty());
        // Files on a server the requesting machine runs the copy on are
        // shown with that server's name.
        let server = command(&[
            "cp",
            "--from",
            "server",
            "results",
            "--to",
            "s3://bucket",
            "--into",
            "runs",
            "--auth-from",
            "@laptop",
        ]);
        let StorageRequest { verb, sources, .. } = storage_request(&server, &request);
        assert_eq!(
            (verb, &sources[..]),
            ("wants to upload", &["\"server:results\"".to_owned()][..])
        );
        let pruning = command(&[
            "cp",
            "results",
            "--to",
            "s3://bucket",
            "--into",
            "runs",
            "--prune",
        ]);
        let StorageRequest { verb, notes, .. } = storage_request(&pruning, &request);
        assert_eq!(verb, "wants to sync");
        assert_eq!(notes, ["endpoint https://storage.example"]);
        // A copy between buckets prunes too.
        let mut between = request.clone();
        between.source = Some(crate::s3::authorization::ReadAccess {
            bucket: "source".into(),
            scopes: vec![scope("tree")],
        });
        let mirror = command(&[
            "cp",
            "--srcs-in",
            "tree",
            "--from",
            "s3://source",
            "--to",
            "s3://bucket",
            "--into",
            "runs",
            "--prune",
        ]);
        let StorageRequest {
            verb,
            sources,
            target,
            ..
        } = storage_request(&mirror, &between);
        assert_eq!(verb, "wants to sync");
        assert_eq!(sources, ["s3://source/tree"]);
        assert_eq!(target, "s3://bucket/runs");
        let plain = command(&[
            "cp",
            "--srcs-in",
            "tree",
            "--from",
            "s3://source",
            "--to",
            "s3://bucket",
            "--into",
            "runs",
        ]);
        assert_eq!(storage_request(&plain, &between).verb, "wants to copy");
        request.endpoint = None;

        // A dry run clears the request's write flags; the command still says
        // which way the data goes.
        request.upload = false;
        let preview = command(&[
            "cp",
            "results",
            "--to",
            "s3://bucket",
            "--into",
            "runs",
            "--dry-run",
        ]);
        let StorageRequest {
            verb,
            sources,
            target,
            notes,
            ..
        } = storage_request(&preview, &request);
        assert_eq!(verb, "wants to upload");
        assert_eq!(sources, ["\"results\""]);
        assert_eq!(target, "s3://bucket/runs");
        assert_eq!(notes, ["preview only"]);

        let download = command(&["cp", "runs", "--from", "s3://bucket", "--into", "archive"]);
        let StorageRequest {
            verb,
            sources,
            target,
            notes,
            ..
        } = storage_request(&download, &request);
        assert_eq!(verb, "wants to download");
        assert_eq!(sources, ["s3://bucket/runs"]);
        assert_eq!(target, "\"archive\"");
        assert!(notes.is_empty());

        request.delete = true;
        request.removal = Some(Removal::AllVersions);
        request.scopes = ["a", "b", "c", "d", "e"].map(scope).to_vec();
        request.lifetime = 60;
        let StorageRequest {
            verb,
            preposition,
            target,
            notes,
            sources,
            ..
        } = storage_request(&command(&["rm", "--on", "s3://bucket"]), &request);
        assert_eq!((verb, preposition), ("wants to delete", ""));
        assert_eq!(
            target,
            "s3://bucket/a\n    s3://bucket/b\n    s3://bucket/c\n    and 2 more"
        );
        assert!(sources.is_empty());
        assert_eq!(notes, ["deleting versions is permanent"]);

        let mut summary = summary();
        summary.command = crate::approval_command::display(&upload);
        summary.verb = verb;
        summary.preposition = preposition;
        summary.target = target;
        summary.notes = notes;
        summary.sources = sources;
        assert_eq!(
            summary.desktop_description(false),
            "wants to delete\n\n    s3://bucket/a\n    s3://bucket/b\n    s3://bucket/c\n    and 2 more\n\ndeleting versions is permanent\n\nsyq cp results --to s3://bucket --into runs"
        );
    }
    #[test]
    fn copy_notes_say_only_what_differs_between_requests() {
        use crate::delegation::{ExistingDestinationPolicy, RootExistence};
        use std::os::unix::fs::symlink;
        let temp = crate::test_support::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let missing = root.join("missing");
        let none: [&str; 0] = [];
        assert_eq!(copy_notes(&copy_request(&missing), false), none);
        assert_eq!(
            copy_notes(&copy_request(&missing.join("child")), false),
            none
        );

        let file = root.join("file");
        std::fs::write(&file, b"keep").unwrap();
        let directory = root.join("directory");
        std::fs::create_dir(&directory).unwrap();
        let link = root.join("link");
        symlink(&missing, &link).unwrap();
        for path in [&file, &directory, &link] {
            assert_eq!(
                copy_notes(&copy_request(path), false),
                ["replaces existing files"]
            );
        }
        // A parent symlink is not followed, even when its target is missing;
        // unknown existence is said as such.
        assert_eq!(
            copy_notes(&copy_request(&link.join("child")), false),
            ["may replace existing files"]
        );
        assert_eq!(
            copy_notes(&copy_request(&file.join("child")), false),
            ["may replace existing files"]
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"keep");
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        let mut many = copy_request(&missing);
        many.rules.copy.mutation_scopes = vec![many.rules.copy.mutation_scopes[0].clone(); 33];
        assert_eq!(copy_notes(&many, false), ["may replace existing files"]);
        // Another server is never inspected, so nothing is claimed about it.
        assert_eq!(copy_notes(&copy_request(&file), true), none);

        let mut request = copy_request(&file);
        request.rules.copy.options.dry_run = true;
        assert_eq!(copy_notes(&request, false), ["preview only"]);
        request.rules.copy.options.dry_run = false;
        request.rules.copy.policy.existing = ExistingDestinationPolicy::Skip;
        assert_eq!(copy_notes(&request, false), ["keeps existing files"]);
        assert_eq!(copy_notes(&request, true), ["keeps existing files"]);
        request.rules.copy.policy.existing = ExistingDestinationPolicy::MustExist;
        assert_eq!(copy_notes(&request, false), ["changes existing files only"]);
        request.rules.copy.policy.existing = ExistingDestinationPolicy::Replace;
        request.rules.root_existence = RootExistence::New;
        assert_eq!(copy_notes(&request, false), none);
        request.rules.root_existence = RootExistence::Any;
        request.rules.copy.limits.max_deletions = 3;
        assert_eq!(
            copy_notes(&request, false),
            [
                "replaces existing files",
                "can delete up to 3 files or folders anywhere in the destination"
            ]
        );
        assert_eq!(
            copy_notes(&request, true),
            ["can delete up to 3 files or folders anywhere in the destination"]
        );

        let summary = Summary::new(
            &requester(),
            &[b"cp".to_vec(), b"file".to_vec()],
            "~",
            &request,
            TIMEOUT,
            None,
        )
        .unwrap();
        assert!(summary.desktop_description(false).ends_with(&format!(
            "to\n\n    {}\n\nreplaces existing files\n\ncan delete up to 3 files or folders anywhere in the destination\n\nsyq cp file",
            file.display()
        )));
        // Pruning is a sync, whichever way it goes.
        let pruning: Vec<Vec<u8>> = ["cp", "file", "--to", "@laptop", "--as", "file", "--prune"]
            .iter()
            .map(|arg| arg.as_bytes().to_vec())
            .collect();
        let sync = Summary::new(&requester(), &pruning, "~", &request, TIMEOUT, None).unwrap();
        assert!(sync
            .desktop_description(false)
            .starts_with("wants to sync to\n\n"));
        let sync = Summary::new(
            &requester(),
            &pruning,
            "~",
            &request,
            TIMEOUT,
            Some(Remote {
                target: "backup",
                enrollment: crate::restricted::EnrollmentState::Ready,
                source: None,
            }),
        )
        .unwrap();
        assert!(sync
            .desktop_description(false)
            .starts_with("wants to sync to\n\n"));
    }
    #[test]
    fn long_directories_move_from_the_title_to_the_body() {
        let mut summary = summary();
        summary.command = crate::approval_command::display(&[b"cp".to_vec(), b"dbg".to_vec()]);
        assert_eq!(summary.title(), "syq on server in ~/rt-bench");
        let body =
            "wants to download to\n\n    ~/Downloads/server/dbg\n\nfrom\n\n    \"dbg\"\n\nsyq cp dbg";
        assert_eq!(summary.desktop_description(false), body);
        summary.server_cwd = "~/projects/very-long-directory-name".into();
        assert_eq!(summary.title(), "syq on server");
        assert_eq!(
            summary.desktop_description(false),
            format!("in ~/projects/very-long-directory-name\n\nsyq {body}")
        );
        summary.server_cwd = String::new();
        assert_eq!(summary.title(), "syq on server");
        assert_eq!(summary.desktop_description(false), body);
        // Limits stay in the full description only.
        if let Details::Copy { max_delete, .. } = &mut summary.details {
            *max_delete = 2;
        }
        assert!(!summary.desktop_description(false).contains("deletions"));
        let details = summary.description(&crate::persistence::Domain::default(), str::to_owned);
        assert!(details.contains("100 bytes · 3 entries · at most 2 deletions"));
        assert!(details.contains("not been inspected"));
    }
    #[test]
    fn ssh_access_requires_its_own_explicit_approval_kind() {
        let queue = Arc::new(Queue::default());
        let waiter = queue.clone();
        let task = std::thread::spawn(move || {
            waiter.request_account(
                &requester(),
                &[b"ssh".to_vec(), b"destination".to_vec()],
                "/tmp/project",
                &account_permission(),
                Notifications::Off,
                || false,
            )
        });
        wait_pending(&queue);
        let pending = queue.snapshots().pop().unwrap();
        assert_eq!(pending.kind(), Kind::Ssh);
        let json = serde_json::to_value(&pending).unwrap();
        assert_eq!(json["kind"], "ssh");
        assert!(json.get("max_bytes").is_none());
        for other in [Kind::Copy, Kind::Command, Kind::Storage] {
            assert!(queue.decide(&pending.id, true, other).is_err());
        }
        queue.decide(&pending.id, false, Kind::Ssh).unwrap();
        assert!(task.join().unwrap().is_err());
    }

    fn account_permission() -> AccountPermission {
        let identity = |host: &str| {
            AccountIdentity::new(
                crate::cli::NativeEndpoint {
                    user: Some("alice".into()),
                    host: host.into(),
                    port: Some(22),
                },
                vec![ssh_key::Fingerprint::Sha256([1; 32]).to_string()],
            )
            .unwrap()
        };
        AccountPermission::new("laptop".into(), identity("source"), identity("destination"))
            .unwrap()
    }

    #[test]
    fn account_prompt_uses_provider_trust_name_and_separately_identifies_requester_route() {
        for provider in [false, true] {
            let queue = Arc::new(Queue::default());
            let waiter = queue.clone();
            let task = std::thread::spawn(move || {
                let mut account = account_permission();
                account.destination.endpoint.host = "staging.example".into();
                account.destination = account
                    .destination
                    .with_trusted_host("production.example")
                    .unwrap();
                if provider {
                    let mut permission = provider_permission();
                    permission.destination = account.destination;
                    waiter.request_provider_account(
                        &[],
                        "",
                        &permission,
                        Notifications::Off,
                        || false,
                    )
                } else {
                    waiter.request_account(
                        &requester(),
                        &[],
                        "",
                        &account,
                        Notifications::Off,
                        || false,
                    )
                }
            });
            wait_pending(&queue);
            let pending = queue.snapshots().pop().unwrap();
            assert_eq!(pending.target, "alice@production.example");
            assert!(pending
                .desktop_description(false)
                .contains("alice@production.example"));
            let encoded = serde_json::to_value(&pending).unwrap();
            assert_eq!(encoded["destination"], "alice@production.example");
            let decoded: Summary = serde_json::from_value(encoded).unwrap();
            let details =
                decoded.description(&crate::persistence::Domain::default(), str::to_owned);
            assert!(details.contains("Provider-trusted host: alice@production.example"));
            assert!(
                details.contains("Requester-supplied connection route: alice@staging.example:22")
            );
            queue.decide(&pending.id, false, pending.kind()).unwrap();
            assert!(task.join().unwrap().is_err());
        }
    }

    #[test]
    fn account_approval_distinguishes_session_and_remembered_authority() {
        for remember in [false, true] {
            let queue = Arc::new(Queue::default());
            let waiter = queue.clone();
            let task = std::thread::spawn(move || {
                waiter.request_account(
                    &requester(),
                    &[b"ssh".to_vec(), b"destination".to_vec()],
                    "/tmp/project",
                    &account_permission(),
                    Notifications::Off,
                    || false,
                )
            });
            wait_pending(&queue);
            let pending = queue.snapshots().pop().unwrap();
            assert_eq!(pending.kind(), Kind::Ssh);
            assert_eq!(pending.account(), Some(&account_permission()));
            let desktop = pending.desktop_description(false);
            assert!(desktop.contains("alice@source:22"));
            assert!(desktop.contains("alice@destination:22"));
            assert!(desktop.contains("receiving connection to the source ends"));
            assert!(desktop.contains("Remember also permits future authentications"));
            let decoded: Summary =
                serde_json::from_value(serde_json::to_value(&pending).unwrap()).unwrap();
            let details =
                decoded.description(&crate::persistence::Domain::default(), str::to_owned);
            assert!(details.contains("commands and copies"));
            assert!(details.contains("Remember also permits future authentications"));
            assert!(details.contains("already authenticated sessions may continue"));
            assert!(details.contains("--remember"));
            let notification = notification_command(&pending, TIMEOUT);
            let args: Vec<_> = notification
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            #[cfg(not(target_os = "macos"))]
            assert!(args.iter().any(|arg| arg == "--action=remember=Remember"));
            #[cfg(target_os = "macos")]
            assert_eq!(args.last().unwrap(), "account");
            let mut saved = false;
            queue
                .decide_using(&pending.id, true, Kind::Ssh, remember, |permission| {
                    assert_eq!(
                        permission,
                        AccountPermissionRef::Return(&account_permission())
                    );
                    saved = true;
                    Ok(())
                })
                .unwrap();
            assert_eq!(saved, remember);
            assert_eq!(
                task.join().unwrap().unwrap(),
                if remember {
                    AccountDecision::Remember
                } else {
                    AccountDecision::Session
                }
            );
            assert!(queue
                .decide_with_remember(&pending.id, true, Kind::Ssh, true)
                .is_err());
        }
    }

    fn provider_permission() -> ProviderLoginPermission {
        ProviderLoginPermission::new(
            "provider".into(),
            provider_accounts::ProviderIdentity::new(
                "alice".into(),
                ssh_key::Fingerprint::Sha256([7; 32]).to_string(),
            )
            .unwrap(),
            account_permission().destination,
        )
        .unwrap()
    }

    #[test]
    fn provider_approval_has_distinct_origin_and_session_or_remember_decisions() {
        let temporary = crate::test_support::short_tempdir().unwrap();
        for remember in [false, true] {
            let scope = temporary
                .path()
                .join(if remember { "remember" } else { "session" });
            crate::persistence::initialize_scope(&scope).unwrap();
            let domain = crate::persistence::Domain::select(Some(&scope)).unwrap();
            let queue = Arc::new(Queue::new(domain.clone()));
            let waiter = queue.clone();
            let task = std::thread::spawn(move || {
                waiter.request_provider_account(
                    &[b"ssh".to_vec(), b"destination".to_vec()],
                    "/claimed/source-directory",
                    &provider_permission(),
                    Notifications::Off,
                    || false,
                )
            });
            wait_pending(&queue);
            let pending = queue.snapshots().pop().unwrap();
            assert_eq!(pending.kind(), Kind::ProviderSsh);
            assert_eq!(pending.account(), None);
            assert_eq!(pending.provider_account(), Some(&provider_permission()));
            assert!(pending.can_remember());
            assert!(!pending.title().contains("claimed"));
            let desktop = pending.desktop_description(false);
            assert!(desktop.contains("SSH logins to this provider account"));
            assert!(desktop.contains("Requester's reported directory"));
            assert!(desktop.contains("provider-issued authorization session"));
            assert!(desktop.contains("not an SSH host key"));
            let json = serde_json::to_value(&pending).unwrap();
            assert_eq!(json["kind"], "provider_ssh");
            assert!(json.get("account").is_none());
            assert!(json["provider_account"].get("source").is_none());
            let decoded: Summary = serde_json::from_value(json).unwrap();
            let details =
                decoded.description(&crate::persistence::Domain::default(), str::to_owned);
            assert!(details.contains("commands and copies"));
            assert!(details.contains("future SSH logins to this provider account"));
            assert!(details.contains("already authenticated sessions may continue"));
            assert!(details.contains("--remember"));
            let notification = notification_command(&pending, TIMEOUT);
            let args: Vec<_> = notification
                .get_args()
                .map(|arg| arg.to_string_lossy())
                .collect();
            #[cfg(not(target_os = "macos"))]
            assert!(args.iter().any(|arg| arg == "--action=remember=Remember"));
            #[cfg(target_os = "macos")]
            assert_eq!(args.last().unwrap(), "account");
            for wrong_kind in [
                Kind::Ssh,
                Kind::Copy,
                Kind::Command,
                Kind::Source,
                Kind::Storage,
            ] {
                assert!(queue.decide(&pending.id, true, wrong_kind).is_err());
            }
            assert!(!queue
                .provider_account_remembered(&provider_permission())
                .unwrap());
            queue
                .decide_with_remember(&pending.id, true, Kind::ProviderSsh, remember)
                .unwrap();
            assert_eq!(
                task.join().unwrap().unwrap(),
                if remember {
                    AccountDecision::Remember
                } else {
                    AccountDecision::Session
                }
            );
            assert_eq!(
                queue
                    .provider_account_remembered(&provider_permission())
                    .unwrap(),
                remember
            );
            assert!(accounts::list(&domain).unwrap().is_empty());
            assert!(!domain
                .config_file("account-permissions-v1.json")
                .unwrap()
                .exists());
            if remember {
                provider_accounts::remove(&domain, &provider_permission().id()).unwrap();
                assert!(!queue
                    .provider_account_remembered(&provider_permission())
                    .unwrap());
            }
            assert!(queue.decide(&pending.id, true, Kind::ProviderSsh).is_err());
        }
    }

    #[test]
    fn provider_remember_failure_and_session_disconnect_never_approve() {
        let queue = Arc::new(Queue::default());
        let waiter = queue.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let cancelled = stopped.clone();
        let task = std::thread::spawn(move || {
            waiter.request_provider_account(
                &[],
                "",
                &provider_permission(),
                Notifications::Off,
                || cancelled.load(Ordering::Acquire),
            )
        });
        wait_pending(&queue);
        let pending = queue.snapshots().pop().unwrap();
        let error = queue
            .decide_using(&pending.id, true, Kind::ProviderSsh, true, |permission| {
                assert_eq!(
                    permission,
                    AccountPermissionRef::Provider(&provider_permission())
                );
                bail!("provider permissions are unreadable")
            })
            .unwrap_err();
        assert!(format!("{error:#}").contains("still awaiting approval"));
        assert_eq!(queue.snapshots().len(), 1);
        stopped.store(true, Ordering::Release);
        assert!(task.join().unwrap().is_err());
        assert!(queue.snapshots().is_empty());
        assert!(queue.decide(&pending.id, true, Kind::ProviderSsh).is_err());
    }

    #[test]
    fn failed_remember_does_not_answer_the_pending_account_request() {
        let queue = Arc::new(Queue::default());
        let waiter = queue.clone();
        let task = std::thread::spawn(move || {
            waiter.request_account(
                &requester(),
                &[],
                "~",
                &account_permission(),
                Notifications::Off,
                || false,
            )
        });
        wait_pending(&queue);
        let pending = queue.snapshots().pop().unwrap();
        let error = queue
            .decide_using(&pending.id, true, Kind::Ssh, true, |_| {
                bail!("unsupported saved permission version")
            })
            .unwrap_err();
        assert!(format!("{error:#}").contains("still awaiting approval"));
        assert_eq!(queue.snapshots().len(), 1);
        queue.decide(&pending.id, false, Kind::Ssh).unwrap();
        assert!(task.join().unwrap().is_err());
    }

    #[test]
    fn remember_is_unavailable_for_old_ssh_and_non_account_approvals() {
        // Unchanged PR #711 one-login SSH pending envelope. Its ordinary local
        // decision keeps the old one-use meaning and does not gain Remember.
        let old = r#"{"id":"fixture","from":"server","expires_at":123,"notification":"off","kind":"ssh","reusable":false,"destination":"alice@destination:22","permission":"May use this account's full authority for this SSH login."}"#;
        let legacy: Summary = serde_json::from_str(old).unwrap();
        assert_eq!(
            serde_json::to_value(&legacy).unwrap(),
            serde_json::from_str::<serde_json::Value>(old).unwrap()
        );
        for pending in [legacy, summary()] {
            let id = pending.id.clone();
            let kind = pending.kind();
            let command = notification_command(&pending, TIMEOUT);
            assert!(!command
                .get_args()
                .any(|arg| arg.to_string_lossy().contains("--action=remember")));
            let queue = Queue::default();
            queue.pending.lock().unwrap().insert(
                id.clone(),
                Pending {
                    summary: pending,
                    deadline: Instant::now() + TIMEOUT,
                    decision: None,
                },
            );
            assert!(queue
                .decide_using(&id, true, kind, true, |_| panic!(
                    "must not save non-account approval"
                ))
                .is_err());
            assert_eq!(queue.snapshots().len(), 1);
            queue.decide(&id, true, kind).unwrap();
            assert_eq!(
                queue.pending.lock().unwrap().get(&id).unwrap().decision,
                Some(Answer::Allow)
            );
        }
    }

    #[test]
    fn command_prompts_show_the_program_and_its_directory() {
        let mut summary = summary();
        summary.command = crate::approval_command::display(&[
            b"exec".to_vec(),
            b"--on".to_vec(),
            b"@laptop".to_vec(),
            b"--".to_vec(),
            b"make".to_vec(),
            b"-j8".to_vec(),
        ]);
        summary.verb = "wants to run";
        summary.sources_heading = "the command";
        summary.sources = vec!["\"make\" \"-j8\"".into()];
        summary.preposition = "in";
        summary.target = "~/project".into();
        summary.details = Details::Command {
            kind: CommandKind::Command,
            argv: vec!["\"make\"".into(), "\"-j8\"".into()],
            cwd: "\"/home/me/project\"".into(),
            permission: String::new(),
        };
        assert_eq!(summary.title(), "syq on server in ~/rt-bench");
        assert_eq!(
            summary.desktop_description(false),
            "wants to run in\n\n    ~/project\n\nthe command\n\n    \"make\" \"-j8\"\n\nsyq exec --on @laptop -- make -j8"
        );
        summary.server_cwd = "~/projects/very-long-directory-name".into();
        assert!(summary
            .desktop_description(false)
            .starts_with("in ~/projects/very-long-directory-name\n\nsyq wants to run in\n\n"));
    }
    #[test]
    fn exited_prompt_closes_descendant_output_before_reaping() {
        let mut command = std::process::Command::new("sh");
        command.args(["-c", "sleep 30 & printf 'allow\\n'"]);
        let mut prompt = Notification::spawn_command(command).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(result) = prompt.poll() {
                assert_eq!(result.unwrap(), Some(Answer::Allow));
                break;
            }
            assert!(Instant::now() < deadline, "prompt did not exit");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(prompt.child.poll().unwrap().is_some());
    }
    #[test]
    fn decisions_are_local_one_use_and_expire() {
        for allow in [true, false] {
            let queue = Arc::new(Queue::default());
            let waiter = queue.clone();
            let task = std::thread::spawn(move || {
                waiter.wait(
                    summary(),
                    Notifications::Off,
                    Duration::from_secs(2),
                    || false,
                )
            });
            wait_pending(&queue);
            assert!(queue.decide("unknown", true, Kind::Copy).is_err());
            queue.decide("request", allow, Kind::Copy).unwrap();
            assert!(queue.decide("request", !allow, Kind::Copy).is_err());
            assert_eq!(task.join().unwrap().is_ok(), allow);
            assert!(queue.snapshots().is_empty());
        }
        let queue = Queue::default();
        assert!(queue
            .wait(
                summary(),
                Notifications::Off,
                Duration::from_millis(30),
                || false
            )
            .is_err());
        assert!(queue.decide("request", true, Kind::Copy).is_err());
        assert!(queue.snapshots().is_empty());
    }
    #[test]
    fn disconnect_cancels_unanswered_and_racing_decisions() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let queue = Arc::new(Queue::default());
        let waiter = queue.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let cancellation = stopped.clone();
        let task = std::thread::spawn(move || {
            waiter.wait(
                summary(),
                Notifications::Off,
                Duration::from_secs(2),
                || cancellation.load(Ordering::Acquire),
            )
        });
        wait_pending(&queue);
        stopped.store(true, Ordering::Release);
        let _ = queue.decide("request", true, Kind::Copy);
        assert!(task.join().unwrap().is_err());
        assert!(queue.snapshots().is_empty());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_dialog_script_compiles_without_opening_a_prompt() {
        let temp = crate::test_support::tempdir().unwrap();
        use crate::process::CommandExt as _;
        let output = Command::new("/usr/bin/osacompile")
            .arg("-o")
            .arg(temp.path().join("approval.scpt"))
            .args(["-e", APPLESCRIPT])
            .capture_output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    #[test]
    fn remote_text_is_data_in_desktop_commands() {
        let text = "<a>&\"; do shell script \"touch /tmp/not-code\"";
        let mut summary = summary();
        summary.from = text.into();
        summary.server = text.into();
        summary.command = crate::approval_command::display(&[b"cp".to_vec()]);
        let command = notification_command(&summary, TIMEOUT);
        let args: Vec<_> = command
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        #[cfg(not(target_os = "macos"))]
        {
            assert_eq!(args[args.len() - 2], summary.title());
            assert!(args[args.len() - 2].contains(text));
            assert_eq!(*args.last().unwrap(), summary.desktop_description(true));
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(args[0], "-e");
            assert_eq!(args[1], APPLESCRIPT);
            assert_eq!(args[3], summary.desktop_description(false));
            assert_eq!(args[5], summary.title());
            assert!(args[5].contains(text));
            assert!(!APPLESCRIPT.contains(text));
        }
    }
}
