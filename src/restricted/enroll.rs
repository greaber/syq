//! The enrolling machine's side of enrollment: one enrollment per server
//! account, set up and refreshed over the user's own login.
use super::*;
use std::io::BufRead as _;

pub(super) fn local_state_base() -> Result<PathBuf> {
    let (_, home) = current_account()?;
    ensure_private_chain(&home, &LOCAL_STATE).context("validate enrollment state on this machine")
}

pub(super) const ENROLLMENT_FILE: &str = "enrollment.json";
pub(super) const PENDING_FILE: &str = "pending.json";
/// Present, and empty, while a refresh of an active enrollment has not been
/// confirmed, or once its receiver refused a copy for running another build
/// than the record says. The server may have applied the refresh, as when
/// the reply was lost, or another build may have updated it, so the next
/// copy logs in to refresh it even if the recorded key can still sign.
pub(super) const REFRESH_FILE: &str = "refreshing";

/// Whether an active enrollment must log in again before a copy uses it:
/// it runs another build, or a refresh of it was never confirmed, or its
/// receiver was found to run another build than the record says.
pub(super) fn needs_refresh(metadata: &LocalEnrollment, directory: &Path) -> bool {
    metadata.release != crate::identity::build() || directory.join(REFRESH_FILE).exists()
}

/// This machine's enrollment records, from the enrollment directories below
/// its state directory. Only this version's are used: state that released
/// versions before 0.8.0 wrote lives elsewhere and is never read.
#[derive(Default)]
pub(super) struct EnrollmentRecords {
    pub(super) active: Vec<(LocalEnrollment, PathBuf)>,
    pub(super) pending: Vec<(PendingEnrollment, PathBuf)>,
    /// Records this build cannot use, sorted by directory.
    pub(super) unusable: Vec<UnusableRecord>,
}

/// An enrollment directory whose record this build cannot use: it cannot
/// read or decode it, or another syq version wrote it. Its enrollment may
/// still have a working line in the server's `authorized_keys`, which only
/// the build that made it can revoke. So it is reported, and no other
/// enrollment is made for its account while it is there: one would leave
/// that line where `syq receiver list` and `revoke` cannot see it.
#[derive(Debug)]
pub(super) struct UnusableRecord {
    pub(super) directory: PathBuf,
    /// The account the record names, when it can be read: host, port and
    /// login.
    pub(super) account: Option<(String, Option<u16>, String)>,
    /// The enrollment the record names, when that is not its directory's.
    pub(super) record_id: Option<EnrollmentId>,
    /// Whether the record could not be read at all, as after its owner or
    /// mode changed, rather than read and not understood.
    pub(super) unread: bool,
    pub(super) reason: String,
}

impl UnusableRecord {
    /// The directory's name, which is the enrollment's ID.
    pub(super) fn name(&self) -> String {
        self.directory
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// Whether it may be the enrollment of `host:port` as `login`: it names
    /// that account, or none that can be read.
    fn may_be_for(&self, host: &str, port: Option<u16>, login: &str) -> bool {
        self.account
            .as_ref()
            .is_none_or(|(record_host, record_port, record_login)| {
                record_host == host && *record_port == port && record_login == login
            })
    }

    /// The account it names, for messages.
    pub(super) fn account_label(&self) -> Option<String> {
        let (host, port, login) = self.account.as_ref()?;
        endpoint(login, host, *port)
            .ok()
            .map(|target| target.label())
    }

    /// Which enrollment it is, what is wrong with it, and how to clear it.
    pub(super) fn explain(&self) -> String {
        let name = self.name();
        let directory = self.directory.display();
        let mut explanation = format!(
            "enrollment {name}{account}, recorded in {directory}: {reason}.",
            account = self
                .account_label()
                .map(|label| format!(" for {label}"))
                .unwrap_or_default(),
            reason = self.reason,
        );
        if let Some(id) = self.record_id {
            // Which of the two IDs its server line has is not known here;
            // under its own name, the record says what to do.
            explanation.push_str(&format!(
                " If its directory was renamed, rename it back to {id} and run `syq receiver list` again"
            ));
            return explanation;
        }
        if self.unread {
            explanation.push_str(
                " If only its owner or permissions changed, make it yours again, with mode 0700 \
                 for the directory and 0600 for its files.",
            );
        }
        let (line, file) = if self.account.is_some() {
            (
                "its line in the server's ~/.ssh/authorized_keys still works",
                "the server's ~/.ssh/authorized_keys",
            )
        } else {
            (
                "its line, if it has one, still works in ~/.ssh/authorized_keys on the server account it was made for",
                "that file",
            )
        };
        explanation.push_str(&format!(
            " If another syq build made it, {line}: revoke it with that build \
             (`syq receiver revoke {name}`), or delete the line containing `{prefix}{name}` \
             from {file}, and then delete {directory}",
            prefix = crate::enrollment::COMMENT_PREFIX,
        ));
        explanation
    }
}

/// What one record file in an enrollment directory holds.
enum Record<T> {
    Missing,
    Usable(T),
    Unusable(UnusableRecord),
}

/// The record `file` in `directory`, which is named `name`, as
/// [`EnrollmentRecords`] reads it.
fn read_record<T: serde::de::DeserializeOwned>(
    directory: &Path,
    name: &str,
    file: &str,
    label: &str,
    version: impl Fn(&T) -> (u16, EnrollmentId, bool),
) -> Record<T> {
    let path = directory.join(file);
    let unusable = |account, record_id, unread, reason| {
        Record::Unusable(UnusableRecord {
            directory: directory.to_owned(),
            account,
            record_id,
            unread,
            reason,
        })
    };
    let encoded = match delegation::read_private_regular(&path, label, MAX_STATE_FILE) {
        Ok(encoded) => encoded,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Record::Missing
        }
        Err(error) => return unusable(None, None, true, format!("{error:#}")),
    };
    let (record_id, reason) = match serde_json::from_slice::<T>(&encoded) {
        Ok(record) => {
            let (record_version, id, threshold) = version(&record);
            // Another ID than its directory's, in a record of any version.
            let record_id = (id.to_string() != name).then_some(id);
            // A threshold only in the version that older builds refuse,
            // and that version only with one, as on the server.
            let expected = if threshold {
                THRESHOLD_CONFIG_VERSION
            } else {
                CONFIG_VERSION
            };
            match (record_version, record_id) {
                (version, None) if version == expected => return Record::Usable(record),
                (CONFIG_VERSION | THRESHOLD_CONFIG_VERSION, None) => (
                    None,
                    format!(
                        "it has version {record_version}, which does not match whether it has a signing threshold"
                    ),
                ),
                (CONFIG_VERSION | THRESHOLD_CONFIG_VERSION, Some(id)) => (
                    record_id,
                    format!("its record names enrollment {id}, not its directory's"),
                ),
                (record_version, _) => (
                    record_id,
                    format!(
                        "it has version {record_version}, which another syq version wrote; this one reads versions {CONFIG_VERSION} and {THRESHOLD_CONFIG_VERSION}"
                    ),
                ),
            }
        }
        Err(error) => (None, format!("decode {}: {error}", path.display())),
    };
    // The account it names, as far as it can be read, to know which
    // account it may be the enrollment of. One no account could have, as
    // in a damaged record, names none.
    let account = serde_json::from_slice::<serde_json::Value>(&encoded)
        .ok()
        .and_then(|value| {
            let port = match value.get("port") {
                None | Some(serde_json::Value::Null) => None,
                Some(port) => Some(u16::try_from(port.as_u64()?).ok()?),
            };
            Some((
                value.get("host")?.as_str()?.to_owned(),
                port,
                value.get("target_login")?.as_str()?.to_owned(),
            ))
        })
        .filter(|(host, port, login)| endpoint(login, host, *port).is_ok());
    unusable(account, record_id, false, reason)
}

pub(super) fn load_enrollment_records() -> Result<EnrollmentRecords> {
    load_enrollment_records_in(&local_state_base()?)
}

pub(super) fn load_enrollment_records_in(base: &Path) -> Result<EnrollmentRecords> {
    let mut records = EnrollmentRecords::default();
    for entry in fs::read_dir(base).with_context(|| format!("list {}", base.display()))? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let directory = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Err(error) = delegation::validate_private_directory_path(&directory) {
            // Only one that may hold a record may have a line on a server.
            let may_hold_record = [ENROLLMENT_FILE, PENDING_FILE].iter().any(|file| {
                !matches!(
                    fs::symlink_metadata(directory.join(file)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                )
            });
            if may_hold_record {
                records.unusable.push(UnusableRecord {
                    directory,
                    account: None,
                    record_id: None,
                    unread: true,
                    reason: format!("{error:#}"),
                });
            }
            continue;
        }
        let pending = || {
            read_record(
                &directory,
                &name,
                PENDING_FILE,
                "pending local enrollment",
                |record: &PendingEnrollment| {
                    (record.version, record.id, record.threshold.is_some())
                },
            )
        };
        let unusable = match read_record(
            &directory,
            &name,
            ENROLLMENT_FILE,
            "local enrollment",
            |record: &LocalEnrollment| (record.version, record.id, record.threshold.is_some()),
        ) {
            // A pending record beside it is left from before the enrollment
            // completed, and changes nothing about it.
            Record::Usable(record) => {
                records.active.push((record, directory));
                continue;
            }
            Record::Unusable(mut unusable) => {
                // The pending record may still name the account.
                if unusable.account.is_none() {
                    unusable.account = match pending() {
                        Record::Usable(pending) => {
                            Some((pending.host, pending.port, pending.target_login))
                        }
                        Record::Unusable(pending) => pending.account,
                        Record::Missing => None,
                    };
                }
                unusable
            }
            Record::Missing => match pending() {
                Record::Usable(pending) => {
                    records.pending.push((pending, directory));
                    continue;
                }
                Record::Unusable(unusable) => unusable,
                // Only an entry key, stored before the request was sent, or
                // nothing: the server has no line for it.
                Record::Missing => continue,
            },
        };
        records.unusable.push(unusable);
    }
    records
        .active
        .sort_by_key(|(record, _)| record.id.to_string());
    records
        .pending
        .sort_by_key(|(record, _)| record.id.to_string());
    records
        .unusable
        .sort_by(|left, right| left.directory.cmp(&right.directory));
    Ok(records)
}

pub(super) fn load_local_enrollments() -> Result<Vec<(LocalEnrollment, PathBuf)>> {
    load_local_enrollments_in(&local_state_base()?)
}

pub(super) fn load_local_enrollments_in(base: &Path) -> Result<Vec<(LocalEnrollment, PathBuf)>> {
    Ok(load_enrollment_records_in(base)?.active)
}

/// Refuse to make an enrollment for `host:port` as `login` beside one whose
/// record this build cannot use and that may be that account's.
pub(super) fn refuse_beside_unusable(
    unusable: &[UnusableRecord],
    (host, port, login): (&str, Option<u16>, &str),
) -> Result<()> {
    if let Some(record) = unusable
        .iter()
        .find(|record| record.may_be_for(host, port, login))
    {
        let target = endpoint(login, host, port)?;
        let has = if record.account.is_some() {
            "it has"
        } else {
            "it may have"
        };
        bail!(
            "restricted copying is not set up on {} while {has} an enrollment this syq build cannot use: {}",
            target.label(),
            record.explain(),
        );
    }
    Ok(())
}

/// Write an enrollment's record. Fields the record there has that this
/// build does not know, which a newer syq wrote, are kept.
pub(super) fn complete_local_enrollment(
    directory: &Path,
    metadata: &LocalEnrollment,
) -> Result<()> {
    let mut metadata = metadata.clone();
    if let Record::Usable(previous) = read_record(
        directory,
        &metadata.id.to_string(),
        ENROLLMENT_FILE,
        "local enrollment",
        |record: &LocalEnrollment| (record.version, record.id, record.threshold.is_some()),
    ) {
        for (key, value) in previous.unknown {
            metadata.unknown.entry(key).or_insert(value);
        }
    }
    atomic_write(
        directory,
        ENROLLMENT_FILE,
        &serde_json::to_vec(&metadata)?,
        0o600,
    )?;
    let directory = open_directory(directory)?;
    let _lock = lock_directory(&directory)?;
    remove_leaf_locked(&directory, PENDING_FILE)?;
    remove_leaf_locked(&directory, REFRESH_FILE)
}

/// Remove an enrollment's local state, after it was revoked or its server
/// state was found missing.
pub(super) fn remove_local_enrollment(directory: &Path) -> Result<()> {
    delegation::validate_private_directory_path(directory)?;
    fs::remove_dir_all(directory)
        .with_context(|| format!("remove local enrollment {}", directory.display()))
}

#[derive(Debug)]
pub(super) struct EnrollmentSshError {
    pub(super) message: String,
    pub(super) transport: bool,
}

impl fmt::Display for EnrollmentSshError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for EnrollmentSshError {}

pub(super) fn enrollment_ssh_error(
    target: &SshEndpoint,
    transport: bool,
    message: impl fmt::Display,
) -> anyhow::Error {
    anyhow::Error::new(EnrollmentSshError {
        message: format!(
            "restricted enrollment SSH to {} failed: {message}",
            target.label()
        ),
        transport,
    })
}

/// What SSH itself said when it failed (`ssh_failed`: exit status 255, or
/// no output from the remote command): the last lines of its trace that are
/// not debug output, such as "Permission denied (publickey)." or a host name
/// it could not resolve. Logging to a file, SSH writes these only there.
/// When SSH worked and the remote command failed, those lines are only its
/// progress, so there is none.
pub(super) fn ssh_reason(trace: &str, ssh_failed: bool) -> Option<String> {
    if !ssh_failed {
        return None;
    }
    let lines: Vec<&str> = trace
        .lines()
        .filter(|line| {
            !line.trim().is_empty()
                && !line.starts_with("debug")
                // An indented line continues a debug line, such as the
                // open channels listed when the session closes.
                && !line.starts_with(char::is_whitespace)
                // The progress SSH reports at this log level.
                && !line.starts_with("Authenticated to ")
                && !line.starts_with("Transferred: ")
                && !line.starts_with("Bytes per second: ")
        })
        .map(str::trim)
        .collect();
    let reason = lines[lines.len().saturating_sub(3)..]
        .iter()
        .map(|line| line.chars().take(300).collect::<String>())
        .collect::<Vec<_>>()
        .join("; ");
    (!reason.is_empty()).then_some(reason)
}

pub(super) fn is_enrollment_transport_failure(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<EnrollmentSshError>()
            .is_some_and(|failure| failure.transport)
    })
}

/// Shell commands that make the store's directory `$d` and stage the
/// uploaded syq at `$p` in it, removed again when the shell exits. An empty
/// upload, as when the enrolling machine could not get the build, is
/// refused rather than run as an empty script.
/// Directories above the store follow the umask; the store's own are the
/// owner's alone.
fn stage_commands(stage: &str) -> String {
    format!(
        "d=\"$HOME/{store}\"; p=\"$d/{stage}\"; mkdir -p -- \"$HOME/.local/lib\"; umask 077; mkdir -p -- \"$d\"; trap 'rm -f -- \"$p\"' EXIT; trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM; cat >\"$p\"; if [ ! -s \"$p\" ]; then echo 'syq: the uploaded syq is empty' >&2; exit 1; fi; chmod 700 \"$p\"",
        store = crate::user_dirs::BINARY_STORE_IN_HOME,
    )
}

/// What runs on the server once a session has the build: the installer, or
/// the revoker.
#[derive(Clone, Copy)]
pub(super) enum ManagementAction {
    Install,
    Revoke,
}

impl ManagementAction {
    pub(super) fn argument(self) -> &'static str {
        match self {
            Self::Install => "--restricted-install",
            Self::Revoke => "--restricted-revoke",
        }
    }
}

/// What a session's greeting reports; see [`install_remote_command`].
struct Greeting {
    os: String,
    arch: String,
    home: String,
    uid: String,
    name: String,
    config_home: String,
    runtime_dir: String,
    tmpdir: String,
    /// The platforms the server's store has this build for.
    stored: String,
    authorized: Vec<u8>,
}

/// A session over the user's own login, past its greeting. Dropping it
/// ends the login, and the remote shell with it, as `ProcessGroup` does.
struct ManagementSession {
    group: crate::process_group::ProcessGroup,
    stdout: std::io::BufReader<std::process::ChildStdout>,
    input: std::process::ChildStdin,
    trace_path: PathBuf,
    _temporary: tempfile::TempDir,
    greeting: Greeting,
}

/// How a session ended once the request was sent.
struct Finished {
    /// Sending the request and the build.
    write: Result<()>,
    /// Why the build to upload could not be fetched, when it could not.
    unsent: Option<String>,
    response: Vec<u8>,
    status: std::process::ExitStatus,
    /// What SSH itself said, when the session failed.
    reason: Option<String>,
}

/// Log in to the server with the user's own SSH and start the session that
/// ends in `action`, reading its greeting. An error before the greeting
/// counts as a transport failure when SSH says so.
fn open_session(
    target: &SshEndpoint,
    route: EnrollmentRoute<'_>,
    (unattended, in_this_group): (Option<enrollment::Unattended>, bool),
    id: EnrollmentId,
    action: ManagementAction,
) -> Result<ManagementSession> {
    let temporary = crate::private_broker::private_temp_dir("syq-enroll-")?;
    let trace_path = temporary.path().join("ssh.log");
    let stage = stage_name(id)?;
    let remote = in_sh(&install_remote_command(&stage, action));
    let mut command = Command::new("ssh");
    // The trace goes to the file alone. With -v, OpenSSH would also start a
    // configured jump with -v, which writes its own trace to stderr.
    command
        .args([
            "-o",
            "LogLevel=DEBUG3",
            "-o",
            "FingerprintHash=sha256",
            "-E",
        ])
        .arg(&trace_path);
    command
        .args(enrollment::enrollment_ssh_args_raw(
            target, route, &remote, unattended,
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    // In this process's group, the login gets this process's signals and
    // terminal and never needs the terminal handed over. A batch login
    // stays here so that the receiving service ends it with its setup
    // child's whole group, at its deadline or when the requester goes;
    // revoking stays here so that Ctrl-C ends the login with syq, and the
    // login may write to the terminal throughout. An interactive install
    // takes its own group, since syq asks for a PIN once SSH has
    // authenticated.
    let mut group = if in_this_group {
        crate::process_group::ProcessGroup::spawn_in_this_group(&mut command)
    } else {
        crate::process_group::ProcessGroup::spawn(&mut command)
    }
    .map_err(|error| enrollment_ssh_error(target, true, error))?;
    let foreground = group
        .foreground()
        .context("give enrollment SSH access to the terminal")?;
    let mut stdout = std::io::BufReader::new(
        group
            .child
            .stdout
            .take()
            .context("enrollment SSH output missing")?,
    );
    let input = group
        .child
        .stdin
        .take()
        .context("enrollment SSH input missing")?;
    let mut greeted = false;
    let greeting = (|| -> Result<_> {
        // Any output, including an oversized or malformed first line, means
        // the remote command started. Only an empty stream warrants waiting
        // for SSH's transport-failure status before trying another route.
        greeted = !std::io::BufRead::fill_buf(&mut stdout)?.is_empty();
        let os = read_enrollment_line(&mut stdout)?;
        let arch = read_enrollment_line(&mut stdout)?;
        let home = read_enrollment_line(&mut stdout)?;
        let uid = read_enrollment_line(&mut stdout)?;
        let name = read_enrollment_line(&mut stdout)?;
        let config_home = read_enrollment_line(&mut stdout)?;
        let runtime_dir = read_enrollment_line(&mut stdout)?;
        let tmpdir = read_enrollment_line(&mut stdout)?;
        let stored = read_enrollment_line(&mut stdout)?;
        let length: usize = read_enrollment_line(&mut stdout)?
            .parse()
            .context("authorized_keys byte count")?;
        if length > MAX_AUTHORIZED_KEYS {
            bail!("authorized_keys is too large to inspect");
        }
        let mut authorized = vec![0u8; length];
        stdout.read_exact(&mut authorized)?;
        Ok(Greeting {
            os,
            arch,
            home,
            uid,
            name,
            config_home,
            runtime_dir,
            tmpdir,
            stored,
            authorized,
        })
    })();
    drop(foreground);
    match greeting {
        Ok(greeting) => Ok(ManagementSession {
            group,
            stdout,
            input,
            trace_path,
            _temporary: temporary,
            greeting,
        }),
        Err(error) => {
            drop(input);
            // Before a greeting, EOF means SSH failed to connect/authenticate.
            // Malformed or excessive output after a greeting must be stopped
            // rather than waiting while the SSH pipe could still be full.
            let status = if greeted {
                group.close()?
            } else {
                group.wait()?
            };
            let ssh_failed = !greeted || status.code() == Some(255);
            let reason = fs::read_to_string(&trace_path)
                .ok()
                .and_then(|trace| ssh_reason(&trace, ssh_failed));
            Err(enrollment_ssh_error(
                target,
                status.code() == Some(255),
                match reason {
                    Some(reason) => format!("{error:#} ({reason})"),
                    None => format!("{error:#}"),
                },
            ))
        }
    }
}

impl ManagementSession {
    /// The build this machine would install on the server's platform and,
    /// when the server's store has a build for that platform, the offer to
    /// start that one instead: the platform and the SHA-256 of this build.
    /// The session starts the stored build only when it is exactly this one.
    fn offered_build(&self) -> Result<(Option<(&'static str, String)>, ManagementBuild)> {
        let platform =
            crate::remote_helper::Target::for_bootstrap(&self.greeting.os, &self.greeting.arch)
                .context("unsupported receiver platform")?;
        let build = ManagementBuild::select(platform)?;
        let offer = self
            .greeting
            .stored
            .split_whitespace()
            .any(|key| key == platform.key)
            .then(|| build.sha256().map(|digest| (platform.key, digest)))
            .transpose()?;
        Ok((offer, build))
    }

    /// Send `request`, then the build as the session asks for it, and read
    /// the response until the session ends.
    fn finish(
        mut self,
        request: &impl serde::Serialize,
        (offer, build): (Option<(&str, String)>, ManagementBuild),
    ) -> Result<Finished> {
        let input = &mut self.input;
        let stdout = &mut self.stdout;
        // A build that cannot be fetched is never sent, and the session
        // runs nothing without one.
        let mut unsent = None;
        let write = (|| -> Result<()> {
            let mut build = Some(build);
            let mut fetch = |build: ManagementBuild| {
                build
                    .bytes()
                    .inspect_err(|error| unsent = Some(format!("{error:#}")))
            };
            serde_json::to_writer(&mut *input, request)?;
            match &offer {
                Some((target, digest)) => writeln!(input, "\n{target}\n{digest}")?,
                None => {
                    input.write_all(b"\n\n\n")?;
                    // Nothing to compare: the session needs this build.
                    let bytes = fetch(build.take().expect("the build is sent once"))?;
                    input.write_all(&bytes)?;
                }
            }
            input.flush()?;
            // The session says whether it started the stored build or needs
            // this one, which is fetched only then.
            match read_enrollment_line(stdout)?.as_str() {
                "stored" => {}
                "upload" => {
                    if let Some(build) = build.take() {
                        input.write_all(&fetch(build)?)?;
                    }
                }
                _ => bail!("the enrollment session gave an unexpected answer"),
            }
            Ok(())
        })();
        drop(self.input);
        let mut response = Vec::new();
        self.stdout
            .take((MAX_STATE_FILE + 1) as u64)
            .read_to_end(&mut response)?;
        if response.len() > MAX_STATE_FILE {
            bail!("enrollment response too large");
        }
        let status = self.group.wait()?;
        let reason = (!status.success())
            .then(|| fs::read_to_string(&self.trace_path).ok())
            .flatten()
            .and_then(|trace| ssh_reason(&trace, status.code() == Some(255)));
        Ok(Finished {
            write,
            unsent,
            response,
            status,
            reason,
        })
    }
}

/// Run `attempt` along the route the user's SSH configuration gives and,
/// when that cannot connect, through `jump`. `doing` names the work for the
/// error, as "enrolling"; `retry_state`, when it has something to say, what
/// a failure leaves.
pub(super) fn over_routes<T>(
    doing: &str,
    jump: Option<&SshEndpoint>,
    retry_state: impl Fn() -> Option<String>,
    mut attempt: impl FnMut(EnrollmentRoute<'_>) -> Result<T>,
) -> Result<T> {
    match (attempt(EnrollmentRoute::Configured), jump) {
        (Ok(value), _) => Ok(value),
        (Err(configured_error), Some(jump))
            if is_enrollment_transport_failure(&configured_error) =>
        {
            attempt(EnrollmentRoute::ProxyJump { jump }).map_err(|error| {
                let also = format!(
                    "{doing} along your SSH configuration's route also failed: {configured_error:#}"
                );
                match retry_state() {
                    Some(state) => error.context(format!("{state}; {also}")),
                    None => error.context(also),
                }
            })
        }
        (Err(error), _) => Err(match retry_state() {
            Some(state) => error.context(state),
            None => error,
        }),
    }
}

/// Revoke enrollment `id` on the server in one session over the user's own
/// login, which starts the stored build when it is exactly this machine's
/// and has this machine upload it otherwise.
pub(super) fn revoke_over_route(
    target: &SshEndpoint,
    route: EnrollmentRoute<'_>,
    id: EnrollmentId,
    request: &RevokeRequest,
) -> Result<()> {
    let session = open_session(target, route, (None, true), id, ManagementAction::Revoke)?;
    let offered = session.offered_build()?;
    let finished = session.finish(request, offered)?;
    // Without the build, the session ran nothing that revokes.
    if finished.write.is_err() {
        if let Some(unsent) = finished.unsent {
            bail!(unsent);
        }
    }
    if !finished.status.success() {
        // Revoking again is harmless, so whenever SSH itself failed (255),
        // even after the greeting, the revocation may go through `--via`.
        return Err(enrollment_ssh_error(
            target,
            finished.status.code() == Some(255),
            format_args!(
                "{}{}",
                finished.status,
                finished
                    .reason
                    .map(|reason| format!(": {reason}"))
                    .unwrap_or_default()
            ),
        ));
    }
    finished.write
}

fn stage_name(id: EnrollmentId) -> Result<String> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).context("generate receiver staging filename")?;
    Ok(format!(
        ".syq-stage-{}-{:016x}",
        id,
        u64::from_le_bytes(nonce)
    ))
}

/// The syq this machine installs on a server of a given platform: this
/// executable, or the official release's helper.
pub(super) enum ManagementBuild {
    Local(File),
    Release(Box<crate::update::TrustedCurrentHelper>),
}

impl ManagementBuild {
    pub(super) fn select(target: crate::remote_helper::Target) -> Result<Self> {
        // A source build opting into release helpers must use the verified
        // upstream helper even on its own platform. Official releases keep
        // their offline path.
        if (crate::identity::uses_release_helpers() && !crate::identity::is_release_build())
            || !target.can_upload_self()
        {
            if crate::identity::uses_release_helpers() {
                return Ok(Self::Release(Box::new(
                    crate::update::trusted_current_helper(
                        &crate::update::ReleaseClient::interactive(),
                        target,
                    )?,
                )));
            }
            bail!("cannot install a source-built restricted receiver for {} from {}; use an official release or enroll from a compatible host", target.key, crate::identity::platform());
        }
        // Same-platform enrollment and revocation retain their existing
        // offline upload path, including official releases.
        #[cfg(target_os = "linux")]
        let executable = PathBuf::from("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let executable = std::env::current_exe().context("resolve local syq executable")?;
        Ok(Self::Local(open_local_management_executable(&executable)?))
    }

    /// Its SHA-256: of this executable, read a block at a time, or as the
    /// release's signed manifest states it, without downloading the helper.
    pub(super) fn sha256(&self) -> Result<String> {
        match self {
            Self::Local(file) => sha256_file(file),
            Self::Release(helper) => Ok(helper.binary_sha256().to_owned()),
        }
    }

    /// Its bytes, only for an upload: this executable read whole, or the
    /// release helper downloaded and verified, or taken from this machine's
    /// store.
    pub(super) fn bytes(self) -> Result<Vec<u8>> {
        // Tests stand for a release helper that cannot be downloaded.
        #[cfg(debug_assertions)]
        if std::env::var_os("SYQ_TEST_MANAGEMENT_BUILD_UNAVAILABLE").is_some() {
            bail!("download the syq to install: unavailable (test)");
        }
        match self {
            Self::Local(file) => read_all(&file),
            // Its own connection: this can be long after the manifest.
            Self::Release(helper) => crate::update::verified_current_helper(
                &crate::update::ReleaseClient::interactive(),
                &helper,
            ),
        }
    }
}

#[cfg(test)]
pub(super) fn read_local_management_executable(path: &Path) -> Result<Vec<u8>> {
    read_all(&open_local_management_executable(path)?)
}

/// The local syq to upload, opened once: on Linux `/proc/self/exe` opens
/// the running executable itself, whatever has replaced its path since.
pub(super) fn open_local_management_executable(path: &Path) -> Result<File> {
    let binary = File::open(path)
        .with_context(|| format!("open local syq executable {}", path.display()))?;
    let metadata = binary
        .metadata()
        .with_context(|| format!("inspect local syq executable {}", path.display()))?;
    if !metadata.is_file() {
        bail!(
            "local syq executable {} must be a regular file",
            fs::canonicalize(path)
                .unwrap_or_else(|_| path.to_path_buf())
                .display()
        );
    }
    Ok(binary)
}

/// Read `file` from its start, whatever was read from it before.
fn read_all(file: &File) -> Result<Vec<u8>> {
    use std::os::unix::fs::FileExt as _;
    let mut bytes = Vec::with_capacity(file.metadata()?.len() as usize);
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        match file.read_at(&mut buffer, bytes.len() as u64) {
            Ok(0) => return Ok(bytes),
            Ok(read) => bytes.extend_from_slice(&buffer[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error).context("read local syq executable"),
        }
    }
}

/// The SHA-256 of `file`, read a block at a time from its start.
fn sha256_file(file: &File) -> Result<String> {
    use sha2::Digest as _;
    use std::os::unix::fs::FileExt as _;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    let mut offset = 0u64;
    loop {
        match file.read_at(&mut buffer, offset) {
            Ok(0) => break,
            Ok(read) => {
                hasher.update(&buffer[..read]);
                offset += read as u64;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error).context("hash local syq executable"),
        }
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

pub(super) fn endpoint(login: &str, host: &str, port: Option<u16>) -> Result<SshEndpoint> {
    SshEndpoint::from_parts(login, host, port)
}

/// The SSH agent the user's configuration selects for the enrollment's
/// login (its `IdentityAgent`, else `SSH_AUTH_SOCK`), and whether it would
/// ask about a host key nobody knows.
pub(super) fn configured_agent(
    target: &SshEndpoint,
    route: EnrollmentRoute<'_>,
    unattended: Option<enrollment::Unattended>,
) -> Result<(Option<PathBuf>, bool)> {
    let config = configuration(
        target,
        &enrollment::enrollment_ssh_options(route, unattended),
    )?;
    Ok((
        crate::agent_broker::configured_agent_socket(config.text().as_bytes())?,
        enrollment::asks_about_new_host_keys(config.text().as_bytes()),
    ))
}

/// Whether the configuration would ask about a host key of `endpoint`
/// that nobody knows.
fn asks_about_new_host_keys(endpoint: &SshEndpoint) -> Result<bool> {
    let config = configuration(endpoint, &[] as &[&str])?;
    Ok(enrollment::asks_about_new_host_keys(
        config.text().as_bytes(),
    ))
}

/// This machine's SSH configuration for `endpoint`. Nothing here has a
/// deadline of its own: the receiving service ends a setup child's group
/// at its deadline, and someone enrolling at a terminal can interrupt it,
/// so the lookup stays in this process's group. Allow what the other
/// lookups made in the foreground allow.
fn configuration(
    endpoint: &SshEndpoint,
    options: &[impl AsRef<std::ffi::OsStr>],
) -> Result<crate::ssh_config::SshConfig> {
    crate::ssh_config::SshConfig::query(
        "ssh",
        options,
        None,
        endpoint.port(),
        endpoint.as_str(),
        crate::ssh_config::Group::Callers,
        std::time::Instant::now() + std::time::Duration::from_secs(30),
        &|| false,
    )
}

/// What one enrollment session sets up: a new enrollment, a retry of one
/// whose installation was not confirmed, or a refresh of an existing one.
pub(super) struct Plan {
    pub(super) id: EnrollmentId,
    pub(super) directory: PathBuf,
    /// The entry key, unless a new enrollment makes one for the login key.
    pub(super) entry_key: Option<PrivateKey>,
    pub(super) refresh: bool,
    pub(super) replaces: Option<ReplacedEnrollment>,
    /// The signing threshold to install: the one [`enroll`] sets, else the
    /// one this machine recorded for the enrollment or its pending
    /// installation, where an attempt records one before it sends it.
    pub(super) threshold: Option<delegation::Threshold>,
}

/// The signing threshold [`enroll`] gives an enrollment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SetThreshold {
    /// The one this machine recorded for it, if any.
    Keep,
    /// This one, or none.
    To(Option<delegation::Threshold>),
}

enum Session {
    Installed(Box<(LocalEnrollment, LoginSigner)>),
    StateMissing,
}

/// What a copy checks once a session knows the server's home directory,
/// receiving state and user ID, before anything is installed: that the
/// account may serve it (a copy that writes or coordinates is refused for
/// user ID 0) and that its destination is not a path the receiver protects.
pub(super) type DestinationCheck<'a> = Option<&'a dyn Fn(&Path, &[PathBuf], &str) -> Result<()>>;

/// When [`enroll`] refreshes an enrollment this machine has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refresh {
    /// When it runs another build, or a refresh did not finish.
    IfOutdated,
    /// Always, as to find the login key again.
    Always,
}

/// The enrollment for `login@host:port`, set up when there is none, and
/// refreshed as `refresh` says. Returns the login key's signer when this
/// logged in to the server. With `batch`, SSH never prompts; where the SSH
/// configuration would ask about a host key nobody knows, it accepts it the
/// first time, as `accept-new` does.
pub(super) fn enroll(
    host: &str,
    port: Option<u16>,
    login: &str,
    (jump, batch): (Option<&SshEndpoint>, bool),
    refresh: Refresh,
    check: DestinationCheck<'_>,
    threshold: SetThreshold,
) -> Result<(LocalEnrollment, PathBuf, Option<LoginSigner>)> {
    let base = local_state_base()?;
    let base_lock = open_directory(&base)?;
    let _lock = lock_directory(&base_lock)?;
    let account = |metadata_host: &str, metadata_port: Option<u16>, target_login: &str| {
        metadata_host == host && metadata_port == port && target_login == login
    };
    let target = endpoint(login, host, port)?;
    let plan = match plan_enrollment(&base, (host, port, login), refresh, threshold)? {
        Planned::Current(metadata, directory) => return Ok((metadata, directory, None)),
        Planned::Session(plan) => plan,
    };
    let lost = (
        plan.refresh,
        plan.id,
        plan.directory.clone(),
        plan.threshold.clone(),
    );
    let (metadata, directory, signer) =
        match run_session(&target, (jump, batch), (host, port, login), plan, check)? {
            (Session::Installed(installed), directory) => {
                let (metadata, signer) = *installed;
                (metadata, directory, signer)
            }
            (Session::StateMissing, _) => {
                // The server lost this enrollment's state. Enroll under a new ID
                // instead of re-creating the old one, so no grant can be replayed
                // against an empty record, and remove the old line.
                let (_, old_id, old_directory, threshold) = lost;
                let old_key = load_entry_key(&old_directory)?;
                crate::output::diagnostic!(
                    "syq: {} has lost the state of enrollment {old_id}; enrolling again",
                    target.label()
                );
                let replaced = ReplacedEnrollment {
                    id: old_id,
                    entry_public_key: old_key.public_key().to_openssh()?,
                };
                let records = load_enrollment_records_in(&base)?;
                refuse_beside_unusable(&records.unusable, (host, port, login))?;
                let pending = records.pending.into_iter().find(|(pending, _)| {
                    account(&pending.host, pending.port, &pending.target_login)
                });
                match run_session(
                    &target,
                    (jump, batch),
                    (host, port, login),
                    replacement_plan(&base, pending, replaced, threshold)?,
                    check,
                )? {
                    (Session::Installed(installed), directory) => {
                        // Keep the old record until its replacement is installed,
                        // so a failure here can still name the line to remove.
                        remove_local_enrollment(&old_directory)?;
                        let (metadata, signer) = *installed;
                        (metadata, directory, signer)
                    }
                    (Session::StateMissing, _) => {
                        bail!("the server reported missing state for a new enrollment")
                    }
                }
            }
        };
    Ok((metadata, directory, Some(signer)))
}

/// What [`enroll`] does for an account.
pub(super) enum Planned {
    /// Use the active enrollment as it is.
    Current(LocalEnrollment, PathBuf),
    /// Log in to the server to set up or refresh one.
    Session(Plan),
}

/// What [`enroll`] does for `login@host:port`, from this machine's records
/// below `base`, whose lock the caller holds, setting `threshold`.
pub(super) fn plan_enrollment(
    base: &Path,
    (host, port, login): (&str, Option<u16>, &str),
    refresh: Refresh,
    threshold: SetThreshold,
) -> Result<Planned> {
    let account = |metadata_host: &str, metadata_port: Option<u16>, target_login: &str| {
        metadata_host == host && metadata_port == port && target_login == login
    };
    let records = load_enrollment_records_in(base)?;
    let active = records
        .active
        .into_iter()
        .find(|(metadata, _)| account(&metadata.host, metadata.port, &metadata.target_login));
    if let Some((metadata, directory)) = active {
        if refresh == Refresh::IfOutdated && !needs_refresh(&metadata, &directory) {
            return Ok(Planned::Current(metadata, directory));
        }
        let threshold = match threshold {
            SetThreshold::To(threshold) => threshold,
            // The recorded one, which an unconfirmed refresh that installs
            // a threshold records before it sends it: the server may hold it.
            SetThreshold::Keep => metadata.threshold,
        };
        return Ok(Planned::Session(Plan {
            id: metadata.id,
            entry_key: Some(load_entry_key(&directory)?),
            directory,
            refresh: true,
            replaces: None,
            threshold,
        }));
    }
    // Anything but a refresh of the active enrollment installs a line for
    // another one.
    refuse_beside_unusable(&records.unusable, (host, port, login))?;
    Ok(Planned::Session(
        match records
            .pending
            .into_iter()
            .find(|(pending, _)| account(&pending.host, pending.port, &pending.target_login))
        {
            Some((pending, directory)) => Plan {
                id: pending.id,
                entry_key: Some(load_entry_key(&directory)?),
                directory,
                refresh: false,
                replaces: None,
                // The server may hold the threshold the earlier attempt sent.
                threshold: match threshold {
                    SetThreshold::To(threshold) => threshold,
                    SetThreshold::Keep => pending.threshold,
                },
            },
            None => new_plan(
                base,
                None,
                match threshold {
                    SetThreshold::To(threshold) => threshold,
                    SetThreshold::Keep => None,
                },
            ),
        },
    ))
}

/// Record, before a refresh of the enrollment `id` in `directory` sends its
/// request, that the server may hold what it sends once it has: the empty
/// [`REFRESH_FILE`] marker, as syq 0.11.0 writes it, and, when the refresh
/// installs a signing threshold the record lacks, the record with that
/// threshold. A record with one has a version that syq 0.11.0 and earlier
/// refuse, so none of them refreshes the enrollment back to one key before
/// the reply is in; the next refresh installs it again. A refresh that
/// removes the threshold leaves the record's, which the next copy installs
/// again until a removal is confirmed.
pub(super) fn mark_refreshing(
    directory: &Path,
    id: EnrollmentId,
    threshold: Option<&delegation::Threshold>,
) -> Result<()> {
    // The marker first: a record of a threshold that no request sent,
    // without it, would sign copies the server refuses.
    atomic_write(directory, REFRESH_FILE, b"", 0o600)?;
    let Some(threshold) = threshold else {
        return Ok(());
    };
    let mut record = match read_record(
        directory,
        &id.to_string(),
        ENROLLMENT_FILE,
        "local enrollment",
        |record: &LocalEnrollment| (record.version, record.id, record.threshold.is_some()),
    ) {
        Record::Usable(record) => record,
        Record::Missing => bail!("the record of enrollment {id} is missing"),
        Record::Unusable(record) => bail!(record.explain()),
    };
    if record.threshold.as_ref() == Some(threshold) {
        return Ok(());
    }
    record.version = THRESHOLD_CONFIG_VERSION;
    record.threshold = Some(threshold.clone());
    atomic_write(
        directory,
        ENROLLMENT_FILE,
        &serde_json::to_vec(&record)?,
        0o600,
    )
}

/// The enrollment that replaces one whose server state was lost: one whose
/// installation started before and was never confirmed, as when the reply
/// to an earlier replacement was lost, else a new one. Reusing it keeps a
/// lost reply from leaving another enrollment behind on the server.
/// It keeps the lost enrollment's `threshold`.
pub(super) fn replacement_plan(
    base: &Path,
    pending: Option<(PendingEnrollment, PathBuf)>,
    replaced: ReplacedEnrollment,
    threshold: Option<delegation::Threshold>,
) -> Result<Plan> {
    Ok(match pending {
        Some((pending, directory)) => Plan {
            id: pending.id,
            entry_key: Some(load_entry_key(&directory)?),
            directory,
            refresh: false,
            replaces: Some(replaced),
            threshold,
        },
        None => new_plan(base, Some(replaced), threshold),
    })
}

fn new_plan(
    base: &Path,
    replaces: Option<ReplacedEnrollment>,
    threshold: Option<delegation::Threshold>,
) -> Plan {
    let id = EnrollmentId::random();
    Plan {
        id,
        directory: base.join(id.to_string()),
        entry_key: None,
        refresh: false,
        replaces,
        threshold,
    }
}

/// Run one enrollment session, directly or, when that cannot connect,
/// through `jump`.
fn run_session(
    target: &SshEndpoint,
    (jump, batch): (Option<&SshEndpoint>, bool),
    account: (&str, Option<u16>, &str),
    plan: Plan,
    check: DestinationCheck<'_>,
) -> Result<(Session, PathBuf)> {
    let id = plan.id;
    // What is left after a failure: a refresh keeps the active enrollment;
    // a new one is pending only once its entry key is stored, which a check
    // that refuses the copy never reaches.
    let pending = plan.directory.join(PENDING_FILE);
    let retry_state = || {
        if plan.refresh {
            Some(format!(
                "enrollment {id} remains active with its previous state; the refresh can be retried"
            ))
        } else if pending.exists() {
            Some(format!("enrollment {id} remains pending for a safe retry"))
        } else {
            None
        }
    };
    // The user's own login first, along the route the SSH configuration
    // gives; then through `jump` when that cannot connect.
    let session = over_routes("enrolling", jump, retry_state, |route| {
        install_over_route(target, route, account, (&plan, batch), check)
    })?;
    Ok((session, plan.directory))
}

/// Log in to the server with the user's own SSH, find the key that
/// authenticated and check that it can sign, then install. The login stays
/// open throughout: this is the authentication that installs the receiver,
/// not a separate probe that could have selected a different key.
fn install_over_route(
    target: &SshEndpoint,
    route: EnrollmentRoute<'_>,
    (host, port, login): (&str, Option<u16>, &str),
    (plan, batch): (&Plan, bool),
    check: DestinationCheck<'_>,
) -> Result<Session> {
    // Nobody watches a batch login: where the configuration would ask about
    // a host key nobody knows, accept it the first time, as `accept-new`
    // does, for this login and for the jump syq makes.
    let (agent, login_asks) =
        configured_agent(target, route.clone(), batch.then(Default::default))?;
    let unattended = match &route {
        _ if !batch => None,
        EnrollmentRoute::ProxyJump { jump } => Some(enrollment::Unattended {
            login_accepts_new: login_asks,
            jump_accepts_new: asks_about_new_host_keys(jump)?,
        }),
        EnrollmentRoute::Configured => Some(enrollment::Unattended {
            login_accepts_new: login_asks,
            jump_accepts_new: false,
        }),
    };
    let session = open_session(
        target,
        route,
        (unattended, batch),
        plan.id,
        ManagementAction::Install,
    )?;
    let greeting = &session.greeting;
    let (home, uid, name) = (&greeting.home, &greeting.uid, &greeting.name);
    let receiving = server_receiving_state(
        Path::new(home),
        uid,
        &greeting.os,
        (
            &greeting.config_home,
            &greeting.runtime_dir,
            &greeting.tmpdir,
        ),
    );
    // Everything before the request is checked with nothing installed: an
    // error ends the session, and the remote shell with it.
    // Whether this attempt stored the pending record, which it removes when
    // the server is found to have installed nothing.
    let mut stored_pending = false;
    let prepared = (|| -> Result<_> {
        // A copy the receiver would refuse leaves no enrollment.
        if let Some(check) = check {
            check(Path::new(home), &receiving, uid)?;
        }
        // The server knows the account by the name it gives the user ID,
        // which its receiver and every directive name. Another name for the
        // same user ID, such as `toor` for root, cannot enroll.
        if name != login {
            let given = endpoint(login, host, port)?.label();
            let mut message = match endpoint(name, host, port) {
                _ if name.is_empty() => format!("{given} logs in with user ID {uid}, which has no account name on that server; restricted copying needs one"),
                Ok(named) => format!("{given} logs in as user ID {uid}, which that server calls {name}; restricted copying works only under that name, so use {} instead", named.label()),
                Err(_) => format!("{given} logs in as user ID {uid}, which that server calls {name}; restricted copying works only under that name"),
            };
            // Earlier builds stored the entry key before the server refused
            // this name, which it does before changing anything, and `syq
            // receiver revoke` refuses it the same way: nothing on the
            // server uses that pending enrollment, so it goes. Without a
            // name, as while the server's account lookup fails, an earlier
            // attempt may have installed it, so it stays.
            if !name.is_empty()
                && plan.entry_key.is_some()
                && !plan.refresh
                && plan.replaces.is_none()
            {
                remove_local_enrollment(&plan.directory)?;
                message.push_str(&format!(
                    "; removed enrollment {}, which an earlier attempt left pending",
                    plan.id
                ));
            }
            bail!(message);
        }
        let trace = fs::read_to_string(&session.trace_path)
            .context("read enrollment SSH authentication trace")?;
        keys::require_openssh_server(&trace)?;
        let login_key = keys::discover(
            &trace,
            &greeting.authorized,
            agent.as_deref(),
            plan.id.to_string().as_bytes(),
        )?;
        // The login key with the keys that sign with it, before anything
        // is stored or installed.
        delegation::SignerPolicy::new(&login_key.trusted, plan.threshold.as_ref())
            .context("check the keys that sign this enrollment's copies")?;
        // The server may apply a refresh whose reply never arrives. Only a
        // valid one is recorded, so that a copy never retries one the
        // server would refuse.
        if plan.refresh {
            mark_refreshing(&plan.directory, plan.id, plan.threshold.as_ref())?;
        }
        let offered = session.offered_build()?;
        let pending = || {
            serde_json::to_vec(&PendingEnrollment {
                version: config_version(plan.threshold.as_ref()),
                id: plan.id,
                host: host.to_owned(),
                port,
                target_login: login.to_owned(),
                threshold: plan.threshold.clone(),
            })
        };
        let entry_key = match &plan.entry_key {
            Some(key) => {
                // A retry of a pending installation: its record names the
                // threshold this attempt sends, which the server may hold
                // once it is sent, so that the next retry sends it again.
                if !plan.refresh && plan.threshold.is_some() {
                    atomic_write(&plan.directory, PENDING_FILE, &pending()?, 0o600)?;
                }
                key.clone()
            }
            None => {
                let key = keys::generate_entry_key(&login_key.trusted.key()?, plan.id)?;
                // The entry key is durable before installation starts, so a
                // failed installation is retried, or revoked, with it.
                ensure_directory(&plan.directory, 0o700)?;
                keys::store_entry_key(&plan.directory, &key)?;
                atomic_write(&plan.directory, PENDING_FILE, &pending()?, 0o600)?;
                stored_pending = true;
                key
            }
        };
        let request = InstallRequest {
            version: CONFIG_VERSION,
            id: plan.id,
            target_login: login.to_owned(),
            entry_public_key: entry_key.public_key().to_openssh()?,
            signer: login_key.trusted.clone(),
            threshold: plan.threshold.clone(),
            refresh: plan.refresh,
            replaces: plan.replaces.clone(),
        };
        Ok((login_key, offered, request))
    })();
    let (login_key, offered, request) = prepared?;
    let Finished {
        write,
        unsent,
        response,
        status,
        reason,
    } = session.finish(&request, offered)?;
    // Nothing on the server names an entry key it refused, or one that no
    // build arrived to install, so a pending record this attempt stored
    // goes. Its retry is a new enrollment.
    let refused = match serde_json::from_slice(&response) {
        Ok(InstallResponse::Refused {
            version,
            id,
            reason,
        }) if version == CONFIG_VERSION && id == plan.id && write.is_ok() => Some(format!(
            "{} refused the enrollment: {reason}",
            target.label()
        )),
        _ => unsent.filter(|_| write.is_err()),
    };
    if let Some(error) = refused {
        if stored_pending {
            remove_local_enrollment(&plan.directory)?;
            bail!(error);
        }
        // An earlier attempt may have installed what this one did not.
        bail!("{error}; retry, or run `syq receiver revoke {}`", plan.id);
    }
    if !status.success() {
        let reason = reason
            .map(|reason| format!(": {reason}"))
            .unwrap_or_default();
        bail!(
            "installation over SSH failed ({status}){reason}; retry, or run `syq receiver revoke {}`",
            plan.id
        );
    }
    write?;
    match serde_json::from_slice(&response).context("decode the enrollment response")? {
        InstallResponse::StateMissing { version, id }
            if version == CONFIG_VERSION && id == plan.id && plan.refresh =>
        {
            Ok(Session::StateMissing)
        }
        InstallResponse::Installed {
            version,
            id,
            target_login,
            remote_home,
            generation,
            release,
            receiver_path,
            results_public_key,
            changed: _,
        } if version == CONFIG_VERSION && id == plan.id && target_login == login => {
            let metadata = LocalEnrollment {
                version: config_version(plan.threshold.as_ref()),
                id,
                host: host.to_owned(),
                port,
                target_login,
                remote_home,
                generation,
                release,
                receiver_path,
                results_public_key,
                signer: login_key.trusted.clone(),
                threshold: plan.threshold.clone(),
                identity_file: login_key.identity_file.clone(),
                receiving_state: receiving.clone(),
                unknown: Default::default(),
            };
            complete_local_enrollment(&plan.directory, &metadata)?;
            Ok(Session::Installed(Box::new((metadata, login_key.signer))))
        }
        _ => bail!("the enrollment response did not match the request"),
    }
}

/// The enrollment session's commands, for `sh`. The greeting reports the
/// platform, the account's user ID and name, where it keeps syq's state, the platforms the store
/// has this build for, and `authorized_keys` (empty when revoking). The session then reads the
/// request and, when the enrolling machine offers a stored build, its
/// platform and the SHA-256 of the build that machine would install. It
/// answers `stored` when it starts that stored build, or `upload` when it
/// reads the syq that follows and starts that instead, either one to do
/// what `action` says: install, or revoke.
///
/// A stored build is listed only when it passes the binary store's rules:
/// its directories and file belong to the account and nobody else can write
/// them, and only the store's root may be a symbolic link. Owners and modes
/// show nothing on a filesystem that fixes them when it is mounted, such as
/// SMB or exFAT, so the session also hashes the stored build just before it
/// would start it and starts it only when it is exactly the offered build;
/// without a SHA-256 tool, it asks for the upload. The checks use `test -O`
/// and `test -L`, which dash, bash, zsh and busybox `sh` all have though
/// POSIX does not require `-O`, `find -perm`, and the SHA-256 tools the
/// helper bootstrap uses. The script is one line, so any login shell can
/// pass it to `sh -c`.
pub(super) fn install_remote_command(stage: &str, action: ManagementAction) -> String {
    [
        "set -eu".to_owned(),
        "uname -s".to_owned(),
        "uname -m".to_owned(),
        "printf '%s\\n' \"$HOME\" \"$(id -u)\" \"$(id -un)\" \"${XDG_CONFIG_HOME-}\" \"${XDG_RUNTIME_DIR-}\" \"${TMPDIR-}\"".to_owned(),
        format!(
            "r=\"$HOME/{store}\"; s=\"$r/\"{build}",
            store = crate::user_dirs::BINARY_STORE_IN_HOME,
            build = shell_words::quote(crate::identity::build()),
        ),
        "private() { [ -O \"$1\" ] || return 1; w=$(find ${2:+\"$2\"} \"$1\" -prune \\( -perm -020 -o -perm -002 \\) -print) || return 1; [ -z \"$w\" ]; }".to_owned(),
        "stored() { [ -n \"$1\" ] && [ -d \"$r\" ] && private \"$r\" -H || return 1; for q in \"$s\" \"$s/$1\" \"$s/$1/syq\"; do [ ! -L \"$q\" ] && private \"$q\" || return 1; done; [ -f \"$s/$1/syq\" ] && [ -x \"$s/$1/syq\" ]; }".to_owned(),
        "digest() { if command -v sha256sum >/dev/null 2>&1; then o=$(sha256sum < \"$1\") || return 1; elif command -v shasum >/dev/null 2>&1; then o=$(shasum -a 256 < \"$1\") || return 1; elif command -v openssl >/dev/null 2>&1; then o=$(openssl dgst -sha256 < \"$1\") || return 1; o=${o##* }; else return 1; fi; printf '%s' \"${o%%[[:space:]]*}\"; }".to_owned(),
        "for f in \"$s\"/*/syq; do t=${f%/syq}; t=${t##*/}; if stored \"$t\"; then printf '%s ' \"$t\"; fi; done".to_owned(),
        "printf '\\n'".to_owned(),
        match action {
            // One read of the file gives both the count and the bytes, so a
            // file rewritten meanwhile cannot make them disagree. The `x`
            // keeps trailing newlines, which `$(...)` drops, and a failed
            // `cat` still stops the script.
            ManagementAction::Install => "if test -f \"$HOME/.ssh/authorized_keys\"; then k=$(cat \"$HOME/.ssh/authorized_keys\" && printf x); k=${k%x}; printf '%s' \"$k\" | wc -c; printf '%s' \"$k\"; else printf '0\\n'; fi",
            // Revoking finds no login key, and the revoker reads the file
            // itself, under its lock.
            ManagementAction::Revoke => "printf '0\\n'",
        }
        .to_owned(),
        "IFS= read -r request; IFS= read -r target; IFS= read -r expected".to_owned(),
        format!(
            "if [ -n \"$target\" ] && stored \"$target\" && h=$(digest \"$s/$target/syq\") && [ \"$h\" = \"$expected\" ]; then echo stored; printf '%s' \"$request\" | \"$s/$target/syq\" {action}; else echo upload; {stage}; printf '%s' \"$request\" | \"$p\" {action}; fi",
            stage = stage_commands(stage),
            action = action.argument(),
        ),
    ]
    .join("; ")
}

/// A command for the account's login shell to run with `sh`, whatever that
/// login shell is: zsh, for one, stops at a glob that matches nothing, and
/// fish and tcsh do not take `sh` syntax at all.
pub(super) fn in_sh(command: &str) -> String {
    format!("sh -c {}", shell_words::quote(command))
}

/// The SHA-256 of `bytes` in lowercase hexadecimal, as `sha256sum` prints it.
#[cfg(test)]
pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn read_enrollment_line(input: &mut impl std::io::BufRead) -> Result<String> {
    let mut line = String::new();
    input.take(1024).read_line(&mut line)?;
    if !line.ends_with('\n') {
        bail!("incomplete receiver enrollment greeting");
    }
    Ok(line.trim().to_owned())
}
