use super::*;

/// How ssh exits if it, and not the remote command, fails.
const SSH_FAILED: i32 = 255;

impl RemoteSpec {
    /// Install a matching release asset or upload this source-built executable.
    pub fn install_helper(&self) -> Result<()> {
        let mut installed = self.helper_install.lock().unwrap();
        if *installed {
            return Ok(());
        }

        let started = std::time::Instant::now();
        let result: Result<()> = (|| {
            let bootstrap = self.remote_bootstrap()?;
            let target = bootstrap.target;
            if !self.quiet {
                crate::output::diagnostic!(
                    "syq: {}: installing {} helper for {}",
                    self.label(),
                    remote_helper::helper_identity(),
                    target.key
                );
            }
            self.bootstrap_helper(bootstrap).with_context(|| {
                format!(
                    "could not install the matching {} helper on {} ({})",
                    remote_helper::helper_identity(),
                    self.label(),
                    target.key
                )
            })?;
            Ok(())
        })();
        self.diagnostics.lock().unwrap().helper_installation =
            Some((started, std::time::Instant::now()));
        result?;
        *installed = true;
        Ok(())
    }

    /// The connection for a command that looks for the helper or installs it.
    /// That is the login that found the helper missing, if it is still open.
    /// If it was to end then, and this command's is like it, this one stays
    /// open for what follows.
    fn setup_connection(&self, command: &str) -> SshConnection {
        let mux = self.ssh_multiplexer.as_ref();
        // Everything on an approved login goes to its socket anyway.
        let Some(mux) = mux.filter(|mux| !mux.existing_only) else {
            return SshConnection::Independent;
        };
        if crate::persistence::socket_is_ready(&mux.path).unwrap_or(true) {
            return SshConnection::Worker;
        }
        let key = || {
            let mut login = self.ssh_command(SshConnection::Control, false);
            login.arg(command);
            self.login_key(&login, None)
        };
        if mux
            .kept
            .as_ref()
            .is_some_and(|kept| kept.keep_if_noted(key))
        {
            SshConnection::Control
        } else {
            SshConnection::Independent
        }
    }

    /// The login that this command shares or has taken over does not work for it,
    /// or has ended just then. What follows makes another one.
    pub(super) fn give_up_login(&self) {
        // Or a signal has ended ssh, and is about to end syq.
        crate::process::termination::wait_if_terminating();
        if let Some(mux) = &self.ssh_multiplexer {
            mux.forget_login();
        }
    }

    fn start_setup(
        &self,
        command: &str,
        connection: SshConnection,
        input: fn() -> Stdio,
    ) -> Result<std::process::Child> {
        let mut login = self.ssh_command(connection, false);
        login.arg(command);
        self.start_login(connection, login, |login| {
            login
                .stdin(input())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        })
    }

    /// Run such a command, feeding it `input` when given.
    fn run_setup(&self, command: &str, input: Option<&[u8]>) -> Result<CapturedOutput> {
        let stdin = if input.is_some() {
            Stdio::piped
        } else {
            Stdio::null
        };
        let run = |connection| capture(self.start_setup(command, connection, stdin)?, input);
        let connection = self.setup_connection(command);
        let out = run(connection)?;
        if connection == SshConnection::Worker && out.status.code() == Some(SSH_FAILED) {
            self.give_up_login();
            return run(SshConnection::Independent);
        }
        Ok(out)
    }

    pub(super) fn remote_bootstrap(&self) -> Result<RemoteBootstrap> {
        let out = self
            .run_setup(remote_helper::probe_command(), None)
            .with_context(|| format!("probe platform on {}", self.label()))?;
        if !out.status.success() {
            let message = format!(
                "could not detect the platform on {} ({}){}",
                self.label(),
                out.status,
                output_suffix(&out.stderr.bytes)
            );
            // ssh's own failure: say when it rejected the login.
            if let Some(failure) = (out.status.code() == Some(SSH_FAILED))
                .then(|| ssh_auth::classify(&out.stderr.bytes))
                .flatten()
            {
                return Err(anyhow::Error::new(BootstrapLoginRejected(failure)).context(message));
            }
            bail!(message);
        }
        if out.stdout.truncated {
            bail!(
                "{}: platform probe printed more than {MAX_BOOTSTRAP_OUTPUT_BYTES} bytes",
                self.label()
            );
        }
        let text = String::from_utf8_lossy(&out.stdout.bytes);
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix("syq-helper-target:"))
            .ok_or_else(|| anyhow!("{}: platform probe returned no target", self.label()))?;
        let (os, arch) = value
            .split_once(':')
            .ok_or_else(|| anyhow!("{}: malformed platform response {value:?}", self.label()))?;
        let target = Target::for_bootstrap(os, arch).ok_or_else(|| {
            anyhow!(
                "{}: automatic remote helpers do not support {os} {arch}",
                self.label()
            )
        })?;
        let remote_download = text
            .lines()
            .find_map(|line| line.strip_prefix("syq-helper-tools:"))
            .is_some_and(|tools| {
                let mut tools = tools.split(':');
                tools.next().is_some_and(|tool| !tool.is_empty())
                    && tools.next().is_some_and(|tool| !tool.is_empty())
                    && tools.next().is_some_and(|tool| !tool.is_empty())
                    && tools.next().is_none()
            });
        Ok(RemoteBootstrap {
            target,
            remote_download,
        })
    }

    pub(super) fn bootstrap_helper(&self, bootstrap: RemoteBootstrap) -> Result<()> {
        if !crate::identity::uses_release_helpers() {
            if !bootstrap.target.can_upload_self() {
                bail!(
                    "cannot automatically install a source-built helper for {} from {}; \
                     run syq from a compatible host, use an official release, or install a matching \
                     build on the remote and select it with --syq-path (--rsync-path for syq rsync)",
                    bootstrap.target.key,
                    crate::identity::platform()
                );
            }
            // On Linux this refers to the running image even if a rebuild has
            // replaced or removed its original path.
            #[cfg(target_os = "linux")]
            let executable = std::path::PathBuf::from("/proc/self/exe");
            #[cfg(not(target_os = "linux"))]
            let executable =
                std::env::current_exe().context("locate the running syq executable")?;
            let binary =
                std::fs::read(&executable).context("read the running syq for helper upload")?;
            if !self.quiet {
                crate::output::diagnostic!(
                    "syq: {}: uploading this source build over SSH",
                    self.label()
                );
            }
            // The upload script runs the temporary helper and checks its build
            // identity before renaming it into the store. OS/CPU agreement alone
            // does not guarantee compatible dynamic libraries or CPU features.
            return self.upload_helper(bootstrap.target, &binary);
        }
        let mut trusted = None;
        if bootstrap.remote_download {
            match self.try_remote_download(bootstrap.target)? {
                RemoteDownloadOutcome::Installed => return Ok(()),
                RemoteDownloadOutcome::Fallback { detail, helper } => {
                    trusted = helper;
                    if !self.quiet {
                        crate::output::diagnostic!(
                            "syq: {}: remote download unavailable{}; uploading the verified helper over SSH",
                            self.label(),
                            parenthesized_detail(&detail)
                        );
                    }
                }
                RemoteDownloadOutcome::Integrity { warning, helper } => {
                    trusted = helper;
                    crate::output::diagnostic!(
                        "syq: warning: {}: {}; the remote download was discarded; uploading the verified helper over SSH",
                        self.label(),
                        warning
                    );
                }
            }
        } else if !self.quiet {
            crate::output::diagnostic!(
                "syq: {}: remote download prerequisites unavailable; uploading the verified helper over SSH",
                self.label()
            );
        }

        // The manifest and the helper share one connection.
        let client = crate::update::ReleaseClient::interactive();
        let helper = match trusted {
            Some(helper) => helper,
            None => crate::update::trusted_current_helper(&client, bootstrap.target)
                .context("download and verify the signed release manifest")?,
        };
        let binary = crate::update::verified_current_helper(&client, &helper)
            .context("download and verify the helper for SSH upload")?;
        self.upload_helper(bootstrap.target, &binary)
    }

    fn try_remote_download(&self, target: Target) -> Result<RemoteDownloadOutcome> {
        let script = remote_helper::download_script(target);
        let command = format!("sh -c {}", shell_words::quote(&script));
        self.remote_download(target, &command, self.setup_connection(&command))
    }

    fn remote_download(
        &self,
        target: Target,
        command: &str,
        connection: SshConnection,
    ) -> Result<RemoteDownloadOutcome> {
        let mut child = self
            .start_setup(command, connection, Stdio::piped)
            .with_context(|| format!("start helper download on {}", self.label()))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("remote helper download stdin was not piped"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("remote helper download stdout was not piped"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| anyhow!("remote helper download stderr was not piped"))?;
        let stderr_reader = capture_stream(stderr);

        let report = read_remote_download_report(&mut BufReader::new(stdout));
        let mut helper = None;
        let mut integrity_warning = None;
        let mut protocol_detail = None;
        let mut authorized = false;
        let mut remote_used_zstd = false;
        match report {
            Ok(Some(report)) if valid_sha256(&report.sha256) => {
                remote_used_zstd = report.zstd_manifest.is_some();
                match crate::update::trusted_current_helper_from_manifest(
                    target,
                    &report.manifest,
                    report.zstd_manifest.as_deref(),
                ) {
                    Ok(trusted) => {
                        if report.sha256 == trusted.remote_archive_sha256() {
                            authorized = true;
                        } else {
                            integrity_warning = Some(format!(
                                "remote helper download failed integrity verification (expected SHA-256 {}, got {})",
                                trusted.remote_archive_sha256(),
                                report.sha256
                            ));
                        }
                        helper = Some(trusted);
                    }
                    Err(error) => {
                        integrity_warning = Some(format!(
                            "remote release manifest failed integrity verification or validation ({error})"
                        ));
                    }
                }
            }
            Ok(Some(_)) => {
                protocol_detail = Some("the remote hasher returned no valid digest".into());
            }
            Ok(None) => {
                protocol_detail =
                    Some("the remote returned no download verification report".into());
            }
            Err(error) => {
                protocol_detail = Some(format!(
                    "could not read the remote verification report: {error}"
                ));
            }
        }
        // The remote checks the unpacked helper against the signed binary
        // before running it, since the digest it reported is the archive's.
        let decision = match helper.as_ref().filter(|_| authorized) {
            Some(trusted) => format!(
                "install {} {}\n",
                trusted.binary_size(),
                trusted.binary_sha256()
            ),
            None => "discard\n".to_owned(),
        };
        let write_result = stdin.write_all(decision.as_bytes());
        drop(stdin);

        let status = child
            .wait()
            .with_context(|| format!("wait for helper download on {}", self.label()))?;
        let stderr = stderr_reader
            .join()
            .map_err(|_| anyhow!("remote helper stderr reader panicked"))?
            .map(|captured| captured.bytes)
            .unwrap_or_default();
        let detail = output_message(&stderr);
        if authorized {
            self.relay_install_notices(&stderr);
        }
        // A remote that fetched the zstd archive but did not install from it
        // found the archive with another digest, could not unpack it, or
        // unpacked another helper. The upload then uses gzip, which the main
        // manifest signs together with the helper, instead of the same
        // archive. A remote without zstd, or that could not download it,
        // reported nothing about the archive and leaves the choice alone.
        if remote_used_zstd && !(authorized && status.success()) {
            if let Some(helper) = helper.as_mut() {
                helper.use_gzip();
            }
        }
        if status.success() {
            write_result.context("authorize the verified remote helper")?;
            return if authorized {
                Ok(RemoteDownloadOutcome::Installed)
            } else {
                Ok(RemoteDownloadOutcome::Fallback {
                    detail: protocol_detail
                        .unwrap_or_else(|| "the remote ignored a discard decision".into()),
                    helper,
                })
            };
        }
        match status.code() {
            Some(remote_helper::REMOTE_DOWNLOAD_FALLBACK_EXIT) => {
                Ok(RemoteDownloadOutcome::Fallback {
                    detail: if detail.is_empty() {
                        protocol_detail.unwrap_or_default()
                    } else {
                        detail
                    },
                    helper,
                })
            }
            // As in `run_setup`, unless the server has reported something.
            // This server may be the only one that can reach the release.
            Some(SSH_FAILED)
                if connection == SshConnection::Worker
                    && helper.is_none()
                    && integrity_warning.is_none() =>
            {
                self.give_up_login();
                self.remote_download(target, command, SshConnection::Independent)
            }
            Some(remote_helper::REMOTE_DOWNLOAD_INTEGRITY_EXIT) => match integrity_warning {
                Some(warning) => Ok(RemoteDownloadOutcome::Integrity { warning, helper }),
                // The authorized archive unpacked to something other than
                // the signed helper.
                None if authorized => Ok(RemoteDownloadOutcome::Integrity {
                    warning: if detail.is_empty() {
                        "the unpacked remote helper failed integrity verification".into()
                    } else {
                        detail
                    },
                    helper,
                }),
                None => Ok(RemoteDownloadOutcome::Fallback {
                    detail: protocol_detail.unwrap_or(detail),
                    helper,
                }),
            },
            _ => {
                bail!(
                    "remote download exited {}{}",
                    status,
                    output_suffix(&stderr)
                );
            }
        }
    }

    pub(super) fn relay_install_notices(&self, stderr: &[u8]) {
        if !self.quiet {
            for notice in install_notices(stderr) {
                crate::output::diagnostic!("syq: {}: {notice}", self.label());
            }
        }
    }

    pub(super) fn upload_helper(&self, target: Target, binary: &[u8]) -> Result<()> {
        let script = remote_helper::upload_script(target);
        let command = format!("sh -c {}", shell_words::quote(&script));
        let out = self
            .run_setup(&command, Some(binary))
            .with_context(|| format!("run helper upload to {}", self.label()))?;
        self.relay_install_notices(&out.stderr.bytes);
        if !out.status.success() {
            bail!(
                "remote helper upload exited {}{}",
                out.status,
                output_suffix(&out.stderr.bytes)
            );
        }
        match out.input_error {
            Some(error) => Err(error).with_context(|| format!("upload helper to {}", self.label())),
            None => Ok(()),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct RemoteBootstrap {
    pub(super) target: Target,
    pub(super) remote_download: bool,
}

pub(super) enum RemoteDownloadOutcome {
    Installed,
    Fallback {
        detail: String,
        helper: Option<crate::update::TrustedCurrentHelper>,
    },
    Integrity {
        warning: String,
        helper: Option<crate::update::TrustedCurrentHelper>,
    },
}

#[derive(Debug)]
pub(super) struct RemoteDownloadReport {
    pub(super) manifest: Vec<u8>,
    /// The signed zstd listing, present when the remote downloaded the zstd
    /// archive instead of gzip.
    pub(super) zstd_manifest: Option<Vec<u8>>,
    pub(super) sha256: String,
}

/// Bound on each captured stream of a bootstrap command: the platform probe,
/// the remote download report's stderr, and the helper upload. Legitimate
/// output is a few lines; the bound keeps a faulty or hostile remote from
/// growing local memory without limit. Streams are drained past the bound so
/// the child never blocks on a full pipe.
pub(super) const MAX_BOOTSTRAP_OUTPUT_BYTES: usize = 1024 * 1024;

/// Largest remote release manifest accepted from the download report.
pub(super) const MAX_MANIFEST_SIZE: usize = 1024 * 1024;

/// Longest report line buffered before it is checked. A manifest data line may
/// carry the whole manifest after its framing prefix.
pub(super) const MAX_REPORT_LINE_BYTES: usize = MAX_MANIFEST_SIZE + 1024;

pub(super) struct CapturedStream {
    pub(super) bytes: Vec<u8>,
    /// The stream produced more than the retained bytes; the rest was discarded.
    pub(super) truncated: bool,
}

/// Read a stream keeping at most `limit` bytes, then drain and discard the
/// remainder so a child process writing to it never blocks.
pub(super) fn read_capped(mut reader: impl Read, limit: usize) -> std::io::Result<CapturedStream> {
    let mut bytes = Vec::new();
    reader.by_ref().take(limit as u64).read_to_end(&mut bytes)?;
    let discarded = std::io::copy(&mut reader, &mut std::io::sink())?;
    Ok(CapturedStream {
        bytes,
        truncated: discarded > 0,
    })
}

pub(super) fn capture_stream(
    reader: impl Read + Send + 'static,
) -> std::thread::JoinHandle<std::io::Result<CapturedStream>> {
    std::thread::spawn(move || read_capped(reader, MAX_BOOTSTRAP_OUTPUT_BYTES))
}

pub(super) struct CapturedOutput {
    pub(super) status: std::process::ExitStatus,
    pub(super) stdout: CapturedStream,
    pub(super) stderr: CapturedStream,
    /// Writing `input` to the child's stdin failed. Reported after the exit
    /// status, which usually explains why the child stopped reading.
    pub(super) input_error: Option<std::io::Error>,
}

/// Wait for a bootstrap command, feeding it `input` when given, with both
/// output streams captured under `MAX_BOOTSTRAP_OUTPUT_BYTES`. The command must
/// have piped stdout and stderr, and stdin when there is input.
pub(super) fn capture(
    mut child: std::process::Child,
    input: Option<&[u8]>,
) -> Result<CapturedOutput> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("command stdout was not piped"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("command stderr was not piped"))?;
    let stdout_reader = capture_stream(stdout);
    let stderr_reader = capture_stream(stderr);
    let input_error = match input {
        Some(bytes) => {
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| anyhow!("command stdin was not piped"))?;
            stdin.write_all(bytes).err()
        }
        None => None,
    };
    let status = child.wait().context("wait for command")?;
    let stdout = stdout_reader
        .join()
        .map_err(|_| anyhow!("stdout reader panicked"))?
        .context("read command stdout")?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| anyhow!("stderr reader panicked"))?
        .context("read command stderr")?;
    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
        input_error,
    })
}

/// Read one report line into `line`, refusing lines longer than
/// `MAX_REPORT_LINE_BYTES` before they are buffered in full.
pub(super) fn read_report_line(
    reader: &mut impl BufRead,
    line: &mut Vec<u8>,
) -> std::io::Result<usize> {
    line.clear();
    let read = reader
        .by_ref()
        .take(MAX_REPORT_LINE_BYTES as u64 + 1)
        .read_until(b'\n', line)?;
    if read > MAX_REPORT_LINE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "remote helper report line exceeded the size limit",
        ));
    }
    Ok(read)
}

pub(super) fn read_remote_download_report(
    reader: &mut impl BufRead,
) -> std::io::Result<Option<RemoteDownloadReport>> {
    let mut line = Vec::new();
    if read_report_line(reader, &mut line)? == 0 {
        return Ok(None);
    }
    if protocol_line(&line) != b"syq-helper-manifest-begin" {
        return Ok(None);
    }
    let manifest = read_report_manifest(reader, &mut line)?;

    if read_report_line(reader, &mut line)? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "remote helper digest was missing",
        ));
    }
    let mut zstd_manifest = None;
    if protocol_line(&line) == b"syq-helper-zstd-manifest-begin" {
        zstd_manifest = Some(read_report_manifest(reader, &mut line)?);
        if read_report_line(reader, &mut line)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "remote helper digest was missing",
            ));
        }
    }
    let digest = protocol_line(&line)
        .strip_prefix(b"syq-helper-sha256:")
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "remote helper digest marker was missing",
            )
        })?;
    let sha256 = String::from_utf8_lossy(digest).into_owned();
    if read_report_line(reader, &mut line)? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "remote helper report was not terminated",
        ));
    }
    if protocol_line(&line) != b"syq-helper-report-end" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "remote helper report contained trailing or malformed protocol data",
        ));
    }
    Ok(Some(RemoteDownloadReport {
        manifest,
        zstd_manifest,
        sha256,
    }))
}

/// Read framed manifest lines up to their end marker, after a begin marker.
fn read_report_manifest(reader: &mut impl BufRead, line: &mut Vec<u8>) -> std::io::Result<Vec<u8>> {
    let mut manifest = Vec::new();
    loop {
        if read_report_line(reader, line)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "remote manifest was not terminated",
            ));
        }
        let framed = protocol_line(line);
        if framed == b"syq-helper-manifest-end" {
            return Ok(manifest);
        }
        let data = framed
            .strip_prefix(b"syq-helper-manifest-data:")
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "remote manifest contained unframed protocol data",
                )
            })?;
        if manifest.len().saturating_add(data.len() + 1) > MAX_MANIFEST_SIZE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "remote manifest exceeded 1 MiB",
            ));
        }
        manifest.extend_from_slice(data);
        manifest.push(b'\n');
    }
}

pub(super) fn protocol_line(mut line: &[u8]) -> &[u8] {
    if let Some(value) = line.strip_suffix(b"\n") {
        line = value;
    }
    line.strip_suffix(b"\r").unwrap_or(line)
}

pub(super) enum BootstrapStderrLine<'a> {
    Notice(std::borrow::Cow<'a, str>),
    Diagnostic(std::borrow::Cow<'a, str>),
}

pub(super) fn bootstrap_stderr_lines(
    stderr: &[u8],
) -> impl Iterator<Item = BootstrapStderrLine<'_>> {
    stderr.split(|byte| *byte == b'\n').map(|line| {
        let line = protocol_line(line);
        match line.strip_prefix(crate::remote_user_install::NOTICE_PREFIX.as_bytes()) {
            Some(notice) => BootstrapStderrLine::Notice(String::from_utf8_lossy(notice)),
            None => BootstrapStderrLine::Diagnostic(String::from_utf8_lossy(line)),
        }
    })
}

pub(super) fn install_notices(stderr: &[u8]) -> impl Iterator<Item = std::borrow::Cow<'_, str>> {
    bootstrap_stderr_lines(stderr).filter_map(|line| match line {
        BootstrapStderrLine::Notice(notice) => Some(notice),
        BootstrapStderrLine::Diagnostic(_) => None,
    })
}

pub(super) fn output_suffix(stderr: &[u8]) -> String {
    let message = output_message(stderr);
    if message.is_empty() {
        String::new()
    } else {
        format!(": {message}")
    }
}

pub(super) fn output_message(stderr: &[u8]) -> String {
    let mut diagnostics = Vec::new();
    for line in bootstrap_stderr_lines(stderr) {
        match line {
            BootstrapStderrLine::Diagnostic(message) => diagnostics.push(message),
            BootstrapStderrLine::Notice(_) => {
                // Each notice adds one leading newline; preserve other spacing.
                if diagnostics.last().is_some_and(|line| line.is_empty()) {
                    diagnostics.pop();
                }
            }
        }
    }
    let message = diagnostics.join("\n");
    message
        .trim()
        .strip_prefix("syq: ")
        .unwrap_or_else(|| message.trim())
        .to_owned()
}

pub(super) fn parenthesized_detail(detail: &str) -> String {
    if detail.is_empty() {
        String::new()
    } else {
        format!(" ({detail})")
    }
}

pub(super) fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}
