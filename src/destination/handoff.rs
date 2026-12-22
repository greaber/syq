//! Stable local discovery and exec handoff; transfer protocols remain build-pinned.
use super::*;
use std::sync::OnceLock;

const HANDOFF: &str = "--return-handoff-v1";
static ACCEPTED: OnceLock<Guard> = OnceLock::new();
static ACCOUNT_PREFLIGHT_DONE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) fn finish_account_preflight() {
    ACCOUNT_PREFLIGHT_DONE.store(true, std::sync::atomic::Ordering::Release);
}
// Process-local timing only: keep the released argv guard and registration
// formats unchanged. CLOCK_MONOTONIC has the same origin across a local exec.
const COPY_START_ENV: &str = "SYQ_RETURN_COPY_START_NS";
static COPY_START: OnceLock<u64> = OnceLock::new();

fn monotonic_ns() -> Option<u64> {
    let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: clock_gettime initializes the timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, time.as_mut_ptr()) } != 0 {
        return None;
    }
    let time = unsafe { time.assume_init() };
    u64::try_from(time.tv_sec)
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(u64::try_from(time.tv_nsec).ok()?)
}

pub(crate) fn copy_start() -> std::time::Instant {
    let now = std::time::Instant::now();
    let Some(ticks) = monotonic_ns() else {
        return now;
    };
    let start = *COPY_START.get_or_init(|| ticks);
    ticks
        .checked_sub(start)
        .and_then(|elapsed| now.checked_sub(Duration::from_nanos(elapsed)))
        .unwrap_or(now)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Kind {
    Copy,
    Forward,
    Pull,
    Send,
    Command,
    Ssh,
    SshPersistent,
    Account,
}

#[derive(Clone)]
pub(crate) struct Selection {
    pub(super) name: String,
    pub(super) registration: Registration,
    pub(super) kind: Kind,
}

impl std::fmt::Debug for Selection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Registration includes the private return credential.
        f.debug_struct("Selection")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Selection {
    pub(super) fn new(name: String, registration: Registration, kind: Kind) -> Self {
        Self {
            name,
            registration,
            kind,
        }
    }

    fn guard(&self) -> Result<Guard> {
        Ok(Guard {
            name: self.name.clone(),
            identity: self.registration.identity.clone(),
            kind: self.kind,
            registration: digest(&self.registration)?,
        })
    }
}

// This small argv contract and registration v3 are shared across builds. No
// serialized transfer arguments, signed authority, or credentials enter argv.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Guard {
    name: String,
    identity: String,
    kind: Kind,
    registration: String,
}

fn digest(registration: &Registration) -> Result<String> {
    Ok(blake3::hash(&serde_json::to_vec(registration)?)
        .to_hex()
        .to_string())
}

impl Guard {
    fn validate(&self) -> Result<()> {
        if self.identity != crate::identity::build() {
            bail!(super::notices::reconnect(
                "registered return helper has a different build",
                super::notices::here()
            ));
        }
        let registration = load_registration(&self.name)?;
        if self.registration != digest(&registration)? {
            bail!("return registration changed during handoff; retry the command");
        }
        Ok(())
    }
}

/// Strip the private prefix before public CLI parsing. Validate the guard in
/// preflight so copy failures can settle the requested automation stream.
pub(crate) fn enter(mut argv: Vec<OsString>) -> Result<Vec<OsString>> {
    let inherited_start = std::env::var(COPY_START_ENV).ok();
    // SAFETY: main calls enter before starting any threads. Do not let this
    // private value reach remote helpers or unrelated child commands.
    unsafe { std::env::remove_var(COPY_START_ENV) };
    if argv.get(1).is_none_or(|arg| arg != HANDOFF) {
        return Ok(argv);
    }
    let encoded = argv.get(2).context("return handoff guard missing")?;
    if encoded.len() > MAX_MESSAGE {
        bail!("return handoff guard too large");
    }
    let guard: Guard = serde_json::from_slice(encoded.as_bytes())?;
    if !accepts_command(guard.kind, argv.get(3..).unwrap_or_default()) {
        bail!("invalid return handoff command");
    }
    if matches!(
        guard.kind,
        Kind::Copy | Kind::Forward | Kind::Pull | Kind::Send | Kind::Account
    ) {
        if let Some(start) = inherited_start.and_then(|value| value.parse().ok()) {
            let _ = COPY_START.set(start);
        }
    }
    ACCEPTED
        .set(guard)
        .map_err(|_| anyhow::anyhow!("return handoff already accepted"))?;
    argv.drain(1..3);
    Ok(argv)
}

fn accepts_command(kind: Kind, argv: &[OsString]) -> bool {
    match (kind, argv.first().and_then(|arg| arg.to_str())) {
        (Kind::Copy | Kind::Forward | Kind::Pull | Kind::Send, Some("cp"))
        | (Kind::Command, Some("exec"))
        | (Kind::Ssh, Some("ssh"))
        | (Kind::Account, Some("ssh" | "cp" | "rm" | "rsync" | "map" | "clean-partials")) => true,
        (Kind::SshPersistent | Kind::Account, Some("persist")) => {
            // Global persistence options may precede the action. Use the same
            // grammar as public parsing, without opening the selected scope.
            crate::persistence::command_for_help()
                .try_get_matches_from(argv)
                .is_ok_and(|matches| matches.subcommand_name() == Some("connect"))
        }
        _ => false,
    }
}

/// Whether this process runs a command another build handed off to it.
pub(crate) fn handed_off() -> bool {
    ACCEPTED.get().is_some()
}

pub(crate) fn validate_account_selection(mode: &crate::cli::AuthFrom) -> Result<()> {
    let Some(guard) = ACCEPTED.get().filter(|guard| guard.kind == Kind::Account) else {
        return Ok(());
    };
    guard.validate()?;
    anyhow::ensure!(
        matches!(mode, crate::cli::AuthFrom::Provider(crate::auth_from::Provider::Return(name)) if *name == guard.name),
        "account authorizer changed during handoff; retry the command"
    );
    Ok(())
}

pub(super) fn selected_name(kind: Kind) -> Option<&'static str> {
    ACCEPTED
        .get()
        .filter(|guard| guard.kind == kind)
        .map(|guard| guard.name.as_str())
}

pub(super) fn check_selection(selection: &Selection) -> Result<()> {
    if let Some(guard) = ACCEPTED.get() {
        guard.validate()?;
        if *guard != selection.guard()? {
            bail!("return route changed during handoff; retry the command");
        }
    }
    Ok(())
}

/// The public command line after `enter` and environment options, recorded
/// by main. A re-executed helper receives exactly this, so arguments taken
/// from the environment reach it even when it predates that feature, and the
/// variables themselves, already removed from the environment, are not
/// applied a second time.
static COMMAND_LINE: OnceLock<Vec<OsString>> = OnceLock::new();

pub(crate) fn record_command_line(argv: &[OsString]) {
    COMMAND_LINE
        .set(argv.to_vec())
        .expect("command line recorded once");
}

pub(crate) fn command_line() -> Result<&'static [OsString]> {
    Ok(COMMAND_LINE.get().context("command line not recorded")?)
}

// Keep invoking descriptors out of all children, including probes. Only the
// local exec that replaces us with the selected build receives them again.
static COPY_INPUT_FDS: OnceLock<Vec<crate::cli::InputFd>> = OnceLock::new();

pub(crate) fn protect_copy_inputs(args: &crate::cli::Args) -> Result<()> {
    crate::cli::check_standard_streams(args)?;
    if handed_off()
        && matches!(&args.mapping.input, Some(crate::mapping::MappingInput::Path(path)) if path == b"-")
    {
        // We always pass ./- below. An older caller meant stdin and reading
        // a file instead could select entirely different sources.
        bail!(
            "an older syq handed off an ambiguous mapping input. Update the invoking syq and retry"
        );
    }
    let mut fds = Vec::new();
    for (fd, option) in args.copy_input_descriptors() {
        fd.protect().with_context(|| format!("{option} {}", fd.0))?;
        fds.push(fd);
    }
    if !fds.is_empty() {
        COPY_INPUT_FDS.set(fds).expect("copy inputs recorded once");
    }
    Ok(())
}

/// Older local helpers interpret a bare mapping filename "-" as stdin.
fn helper_arguments(argv: &[OsString]) -> Vec<OsString> {
    let mut words = argv.to_vec();
    if words.first().is_some_and(|word| word == "cp") {
        let mut mapping = false;
        for word in &mut words {
            if word == "--" {
                break;
            }
            if mapping && word == "-" {
                *word = "./-".into();
            } else if word == "--mapping=-" {
                *word = "--mapping=./-".into();
            }
            mapping = word == "--mapping";
        }
    }
    words
}

fn supports_requester_ssh_policy(program: &std::ffi::OsStr) -> bool {
    Command::new(program)
        .arg("--requester-ssh-policy-probe")
        .env("SYQ_NO_UPDATE_CHECK", "1")
        .capture_output()
        .is_ok_and(|output| output.status.success())
}

/// Run the command with the helper @NAME's receiving connection installed
/// when that is another build than this one, saying so unless `quiet`.
pub(super) fn maybe_exec(selection: &Selection, quiet: bool) -> Result<()> {
    check_selection(selection)?;
    if selection.registration.identity == crate::identity::build() {
        return Ok(());
    }
    let program = std::ffi::OsStr::from_bytes(&selection.registration.program);
    if selection.kind == Kind::Pull {
        let supported = Command::new(program)
            .arg("--return-source-probe")
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .capture_output()
            .is_ok_and(|output| output.status.success());
        if !supported {
            bail!(super::notices::outdated(
                &selection.name,
                "source authorization"
            ));
        }
    }
    if selection.kind == Kind::Send {
        let supported = Command::new(program)
            .arg("--return-send-probe")
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .capture_output()
            .is_ok_and(|output| output.status.success());
        if !supported {
            bail!(super::notices::outdated(
                &selection.name,
                "copies from it to this server"
            ));
        }
    }
    if selection.kind == Kind::Account {
        anyhow::ensure!(!ACCOUNT_PREFLIGHT_DONE.load(std::sync::atomic::Ordering::Acquire),
            "receiving connection changed after account preflight; retry the command to use its matching helper");
        if !supports_requester_ssh_policy(program) {
            bail!(super::notices::outdated(
                &selection.name,
                "requester-selected SSH configuration"
            ));
        }
    }
    if matches!(selection.kind, Kind::Ssh | Kind::SshPersistent) {
        // Help is a read-only capability probe. Older helpers do not know the
        // new guard kind; give a recovery step before handing them this argv.
        let supported = Command::new(program)
            .args(["help", "ssh"])
            .env("SYQ_NO_UPDATE_CHECK", "1")
            .capture_output()
            .is_ok_and(|output| output.status.success());
        if !supported {
            bail!(super::notices::outdated(&selection.name, "syq ssh"));
        }
    }
    if !quiet {
        super::notices::other_build(&selection.name, &selection.registration.identity);
    }
    let guard = serde_json::to_string(&selection.guard()?)?;
    let argv = command_line()?;
    let mut command = Command::new(program);
    if let Some(start) = COPY_START.get() {
        command.env(COPY_START_ENV, start.to_string());
    }
    command
        .arg(HANDOFF)
        .arg(guard)
        .args(helper_arguments(&argv[1..]));
    let inputs = COPY_INPUT_FDS.get().map(Vec::as_slice).unwrap_or_default();
    // SAFETY: the hook calls only fcntl and checks errno, with no allocation
    // or locks. If exec returns, re-protect every input before continuing.
    unsafe {
        command.pre_exec(move || {
            for fd in inputs {
                fd.inherit(true)?;
            }
            Ok(())
        });
    }
    let error = command.exec();
    for fd in inputs {
        fd.inherit(false)?;
    }
    Err(error).with_context(|| {
        super::notices::reconnect(
            &format!(
                "start matching return helper {} for @{}",
                Path::new(program).display(),
                selection.name
            ),
            super::notices::here(),
        )
    })
}

pub(crate) fn copy(
    args: &mut crate::cli::Args,
    progress: &crate::progress::Progress,
) -> Result<()> {
    if args.native.interface != crate::cli::Interface::NativeCp {
        return Ok(());
    }
    if let Some(guard) = ACCEPTED.get() {
        guard.validate()?;
    }
    let selection = select_copy(args, Some(progress))?;
    if let Some(selection) = &selection {
        if !matches!(selection.kind, Kind::Pull | Kind::Send) {
            refuse_unsupported_preservation(args)?;
        }
        maybe_exec(selection, args.quiet)?;
    } else if ACCEPTED
        .get()
        .is_some_and(|guard| guard.kind != Kind::Account)
    {
        bail!("return route disappeared during handoff; retry the command");
    }
    // Some(None) records ordinary SSH/local copying; prepare must not discover
    // a different authorizer after output files or stdin have been consumed.
    args.route.return_selection = Some(selection);
    finish_account_preflight();
    Ok(())
}

/// Refuse what a copy a receiving machine or provider approves cannot
/// preserve or do, except a download or a copy of the approver's own files.
pub(super) fn refuse_unsupported_preservation(args: &crate::cli::Args) -> Result<()> {
    if args.hardlinks
        || args.acls
        || args.xattrs
        || args.atimes > 0
        || args.crtimes
        || args.open_noatime
        || args.sparse
    {
        bail!("hardlink, ACL, xattr, access-time and birth-time preservation, no-atime reads and sparse allocation are not supported by named or receiving destinations");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accepts(kind: Kind, words: &[&str]) -> bool {
        accepts_command(kind, &words.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn handing_off_a_literal_mapping_dash_keeps_its_meaning_on_older_builds() {
        for (original, expected) in [
            (
                &["cp", "--mapping", "-", "--into", "out"][..],
                &["cp", "--mapping", "./-", "--into", "out"][..],
            ),
            (
                &["cp", "--mapping=-", "--into", "out"],
                &["cp", "--mapping=./-", "--into", "out"],
            ),
            (
                &["cp", "--mapping-fd", "0", "--into", "out"],
                &["cp", "--mapping-fd", "0", "--into", "out"],
            ),
            (
                &["cp", "--into", "out", "--", "--mapping=-"],
                &["cp", "--into", "out", "--", "--mapping=-"],
            ),
            (&["exec", "--mapping=-"], &["exec", "--mapping=-"]),
        ] {
            let argv = original.iter().map(OsString::from).collect::<Vec<_>>();
            assert_eq!(helper_arguments(&argv), expected);
        }
    }

    #[test]
    fn account_handoff_accepts_operations_but_never_other_persistence_actions() {
        for command in ["ssh", "cp", "rm", "rsync", "map", "clean-partials"] {
            assert!(accepts(Kind::Account, &[command]));
        }
        assert!(accepts(Kind::Account, &["persist", "connect", "host"]));
        for command in ["exec", "completion", "--self-update", "unknown"] {
            assert!(!accepts(Kind::Account, &[command]));
        }
        for action in ["off", "receive", "auth-from", "ssh-config"] {
            assert!(!accepts(Kind::Account, &["persist", action]));
        }
        assert!(!accepts(Kind::Account, &["persist"]));
        assert!(!accepts(Kind::Copy, &["rm"]));
        assert!(!accepts(Kind::Command, &["ssh"]));
    }

    #[test]
    fn persistence_handoff_uses_global_option_grammar_without_opening_scope() {
        for kind in [Kind::Account, Kind::SshPersistent] {
            for words in [
                vec![
                    "persist",
                    "--pscope",
                    "/requester-only/scope",
                    "connect",
                    "host",
                    "--auth-from",
                    "@laptop",
                ],
                vec![
                    "persist",
                    "--pscope=/requester-only/scope",
                    "connect",
                    "host",
                    "--auth-from=@laptop",
                ],
                vec![
                    "persist",
                    "connect",
                    "--pscope",
                    "/requester-only/scope",
                    "host",
                    "--auth-from",
                    "@laptop",
                ],
                vec![
                    "persist",
                    "connect",
                    "host",
                    "--pscope=/requester-only/scope",
                    "--auth-from",
                    "@laptop",
                ],
                vec![
                    "persist",
                    "connect",
                    "host",
                    "--auth-from",
                    "@laptop",
                    "--pscope",
                    "/requester-only/scope",
                ],
            ] {
                assert!(accepts(kind, &words), "{kind:?}: {words:?}");
            }
            for words in [
                vec!["persist", "--pscope", "connect", "off"],
                vec!["persist", "--pscope=/requester-only/scope", "off"],
                vec![
                    "persist",
                    "--pscope",
                    "/requester-only/scope",
                    "receive",
                    "on",
                ],
                vec![
                    "persist",
                    "--pscope",
                    "--auth-from",
                    "@laptop",
                    "connect",
                    "host",
                ],
                vec!["persist", "--pscope"],
                vec!["persist", "-p", "/requester-only/scope", "connect", "host"],
            ] {
                assert!(!accepts(kind, &words), "{kind:?}: {words:?}");
            }
        }
        // Scope paths are opaque local paths, not UTF-8 protocol names.
        use std::os::unix::ffi::OsStringExt;
        assert!(accepts_command(
            Kind::Account,
            &[
                "persist".into(),
                "--pscope".into(),
                OsString::from_vec(b"/requester-only/\xff".to_vec()),
                "connect".into(),
                "host".into(),
                "--auth-from".into(),
                "@laptop".into(),
            ]
        ));
    }

    #[test]
    fn older_account_probe_does_not_claim_requester_policy_support() {
        let temp = crate::test_support::tempdir().unwrap();
        let helper = temp.path().join("old-helper");
        crate::test_support::write_executable(
            &helper,
            "#!/bin/sh\n[ \"$#\" = 1 ] && [ \"$1\" = --account-ssh-probe ]\n",
            0o700,
        );
        assert!(Command::new(&helper)
            .arg("--account-ssh-probe")
            .capture_output()
            .unwrap()
            .status
            .success());
        assert!(!supports_requester_ssh_policy(helper.as_os_str()));
    }

    #[test]
    fn existing_handoff_guard_json_remains_readable_and_unchanged() {
        // Fixed JSON from the e4c130af guard format: do not regenerate these
        // fixtures from the serializer whose compatibility they check.
        for encoded in [
            r#"{"name":"laptop","identity":"old-build","kind":"Copy","registration":"old-registration-digest"}"#,
            r#"{"name":"laptop","identity":"old-build","kind":"Forward","registration":"old-registration-digest"}"#,
            r#"{"name":"laptop","identity":"old-build","kind":"Command","registration":"old-registration-digest"}"#,
        ] {
            let guard: Guard = serde_json::from_str(encoded).unwrap();
            assert_eq!(serde_json::to_string(&guard).unwrap(), encoded);
            assert_ne!(guard.kind, Kind::Ssh);
        }
    }
}
