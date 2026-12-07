//! Native local/S3 and server-side S3 copies. Delegated request signing leaves
//! long-lived credentials with the authorizer; file data goes directly to storage.
mod admission;
pub(crate) mod authorization;
mod cancel;
mod checksum;
mod client;
mod delete;
mod diagnostics;
mod dns;
#[cfg(test)]
mod dst;
mod file_body;
pub(crate) mod find;
pub(crate) mod listing;
mod local;
pub(crate) mod map;
mod metadata_copy;
pub(crate) mod metadata_fields;
pub(crate) mod outage;
mod remove;
pub(crate) use remove::RemoveFlags;
mod prune;
mod read_recovery;
mod retry;
mod state;
pub(crate) mod stream;
mod transfer;
mod tuning;
mod upload_send;
mod writer;

use anyhow::{bail, Context, Result};
use clap::parser::ValueSource;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

use crate::cli::Args;
use crate::progress::{human, Progress};

#[derive(Clone)]
pub(crate) struct Header(pub String, pub String);
impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Header")
            .field(&self.0)
            .field(&"[redacted]")
            .finish()
    }
}
impl std::str::FromStr for Header {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let (name, value) = text.split_once(':').ok_or("expected NAME: VALUE")?;
        let name = http::HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|_| "invalid header name")?;
        let value = value.trim();
        http::HeaderValue::from_str(value).map_err(|_| "invalid header value")?;
        let name = name.as_str();
        if matches!(
            name,
            "authorization"
                | "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "range"
                | "if-match"
                | "if-none-match"
                | "content-md5"
                | "x-amz-content-sha256"
                | "x-amz-date"
                | "x-amz-security-token"
        ) || name.starts_with("x-amz-copy-source")
            || matches!(name, "x-amz-metadata-directive" | "x-amz-tagging-directive")
            || name.starts_with("x-amz-checksum-")
            || name.starts_with("x-amz-meta-syq-")
        {
            return Err(format!("header {name} is managed by syq"));
        }
        Ok(Self(name.to_owned(), value.to_owned()))
    }
}

#[derive(clap::Args, Debug, Default)]
pub(crate) struct Flags {
    /// S3 API endpoint URL (also AWS_ENDPOINT_URL_S3 or AWS_ENDPOINT_URL)
    #[arg(long, value_name = "URL", help_heading = "Object storage")]
    s3_endpoint: Option<String>,
    /// S3 signing region, used as given (otherwise syq asks AWS where the bucket is)
    #[arg(long, value_name = "REGION", help_heading = "Object storage")]
    s3_region: Option<String>,
    /// AWS shared configuration/credentials profile
    #[arg(long, value_name = "NAME", help_heading = "Object storage")]
    s3_profile: Option<String>,
    /// Add a header before signing every S3 request (repeatable; S3-to-S3 metadata/tag overrides are refused)
    #[arg(long, value_name = "NAME: VALUE", help_heading = "Object storage")]
    s3_header: Vec<Header>,
    /// Retry each S3 request up to N times after a transient failure or throttling, 0..100 (default 10; 0 disables retries)
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(0..=100), help_heading = "Object storage")]
    s3_retries: Option<u32>,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DirectoryMarkers {
    /// Create 0-byte dir/ markers for every copied directory (preserves empty directories and directory metadata)
    #[default]
    All,
    /// Create 0-byte dir/ markers only for copied directories with no selected entries beneath them (before --if-exists/--copy-if)
    Empty,
    /// Create no 0-byte dir/ markers
    None,
}

impl DirectoryMarkers {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Empty => "empty",
            Self::None => "none",
        }
    }
}

/// Copy-only headers; removal and listing never create objects.
#[derive(clap::Args, Debug, Default)]
pub(crate) struct WriteFlags {
    /// Read one exact source object at this S3 version
    #[arg(long, value_name = "ID", help_heading = "Object storage")]
    s3_version_id: Option<String>,
    /// Add a header to S3 requests that create or replace objects (repeatable; S3-to-S3 metadata/tag overrides are refused)
    #[arg(long, value_name = "NAME: VALUE", help_heading = "Object storage")]
    s3_write_header: Vec<Header>,
    /// Which directories get 0-byte dir/ marker objects on an S3 destination
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        default_value_t = DirectoryMarkers::All,
        help_heading = "Object storage"
    )]
    s3_directory_markers: DirectoryMarkers,
}

/// Requests that create or replace an object and so carry its settings:
/// PutObject, CopyObject (including metadata-only updates), and
/// CreateMultipartUpload. Part uploads, completion, tagging, and reads do not.
/// The SDK's `x-id` operation marker is not an S3 subresource.
pub(crate) fn writes_object(
    method: &str,
    query: impl IntoIterator<Item = impl AsRef<str>>,
) -> bool {
    let mut query = query.into_iter().filter(|name| name.as_ref() != "x-id");
    match method {
        "PUT" => query.next().is_none(),
        "POST" => {
            query.next().is_some_and(|name| name.as_ref() == "uploads") && query.next().is_none()
        }
        _ => false,
    }
}

/// Every-request headers, then object-writing headers when the request writes
/// an object, so that the latter replace same-named headers on those requests.
pub(crate) fn applicable_headers<'h, 'q>(
    every: &'h [Header],
    write: &'h [Header],
    method: &str,
    query: impl IntoIterator<Item = &'q str>,
) -> impl Iterator<Item = &'h Header> {
    let writes = writes_object(method, query);
    every.iter().chain(write.iter().filter(move |_| writes))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    Upload,
    Download,
    ServerCopy { source_bucket: String },
}
impl Route {
    pub fn is_server_copy(&self) -> bool {
        matches!(self, Self::ServerCopy { .. })
    }

    pub fn source_bucket(&self) -> Option<&str> {
        match self {
            Self::ServerCopy { source_bucket } => Some(source_bucket),
            Self::Upload | Self::Download => None,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Options {
    pub source_version: Option<String>,
    pub bucket: String,
    pub route: Route,
    pub endpoint: Option<String>,
    pub region: Option<String>,
    pub profile: Option<String>,
    pub headers: Vec<Header>,
    pub write_headers: Vec<Header>,
    pub concurrency: usize,
    pub part_size: u64,
    pub retries: u32,
    pub automatic_concurrency: bool,
    pub automatic_part_size: bool,
    pub directory_markers: DirectoryMarkers,
    pub extra_destination_paths: Vec<String>,
}
impl Options {
    pub fn is_tigris(&self) -> bool {
        self.endpoint
            .as_deref()
            .and_then(|s| url::Url::parse(s).ok())
            .and_then(|u| u.host_str().map(str::to_owned))
            .is_some_and(|host| {
                host == "t3.storage.dev"
                    || host == "fly.storage.tigris.dev"
                    || host.ends_with(".tigris.dev")
            })
    }

    pub fn headers_for<'a>(
        &self,
        method: &str,
        query: impl IntoIterator<Item = &'a str>,
    ) -> impl Iterator<Item = &Header> {
        applicable_headers(&self.headers, &self.write_headers, method, query)
    }

    pub fn parse(
        flags: Flags,
        from: Option<&str>,
        to: Option<&str>,
        matches: &clap::ArgMatches,
    ) -> Result<Option<Self>> {
        Self::parse_between(flags, from, to, matches, false)
    }

    /// As `parse`. With `server`, the copy's other endpoint is an SSH server,
    /// which runs the copy while this machine signs its storage requests.
    pub fn parse_between(
        flags: Flags,
        from: Option<&str>,
        to: Option<&str>,
        matches: &clap::ArgMatches,
        server: bool,
    ) -> Result<Option<Self>> {
        Self::parse_between_with_env(flags, from, to, matches, server, &|name| {
            std::env::var_os(name)
        })
    }

    pub(crate) fn parse_between_with_env(
        flags: Flags,
        from: Option<&str>,
        to: Option<&str>,
        matches: &clap::ArgMatches,
        server: bool,
        env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Option<Self>> {
        let tuning = matches
            .try_get_many::<String>("performance_tuning")
            .ok()
            .flatten()
            .map(|v| v.cloned().collect::<Vec<_>>().join(","))
            .map(|v| {
                v.parse::<crate::transfer_tuning::TransferTuning>()
                    .context("invalid --performance-tuning")
            })
            .transpose()?
            .unwrap_or_default();
        let explicit = |id: &str| {
            matches.try_contains_id(id).unwrap_or(false)
                && matches.value_source(id) == Some(ValueSource::CommandLine)
        };
        let removal = matches.try_contains_id("s3_all_versions").unwrap_or(false);
        let source_version = if !removal && explicit("s3_version_id") {
            let id = matches.get_one::<String>("s3_version_id").unwrap();
            anyhow::ensure!(
                !id.is_empty() && from.is_some(),
                "--s3-version-id requires a nonempty ID and one exact S3 source object"
            );
            Some(id.clone())
        } else {
            None
        };
        let endpoint_help = if removal {
            "--on s3://BUCKET"
        } else {
            "--from s3://BUCKET or --to s3://BUCKET"
        };
        let operation = if removal { "removal" } else { "copies" };
        if from.is_none() && to.is_none() {
            if tuning.has_s3_controls() {
                bail!("S3 performance tuning requires {endpoint_help}");
            }
            if [
                "s3_endpoint",
                "s3_region",
                "s3_profile",
                "s3_header",
                "s3_write_header",
                "s3_directory_markers",
                "s3_retries",
            ]
            .iter()
            .any(|id| explicit(id))
            {
                bail!("S3 options require {endpoint_help}");
            }
            return Ok(None);
        }
        if server && explicit("detach") {
            bail!("--detach is not supported for copies between an SSH server and S3: the machine that starts the copy passes on or signs the server's storage requests and must stay connected");
        }
        // A copy that the machine at the other end of the SSH session started
        // and signs for arrives as a delegated command.
        let started_elsewhere = env(authorization::started::SIGNING_ENV).is_some() && !removal;
        if explicit("auth_from")
            && !matches!(
                matches.get_one::<crate::cli::AuthFrom>("auth_from"),
                Some(crate::cli::AuthFrom::Provider(
                    crate::auth_from::Provider::Return(_)
                ))
            )
        {
            bail!("S3 authorization requires --auth-from @NAME; omit it to use local storage credentials");
        }
        for id in [
            "in_place",
            "transfer_strategy",
            "via",
            "coordinate_at",
            "rsh",
            "syq_path",
            "no_bootstrap",
            "no_tcp_encryption",
            "no_tcp",
            "tcp_ports",
            "tcp_congestion",
            "detach",
            "peer_auth",
            "pscope",
            "receiver_max_entries",
            "receiver_max_bytes",
            "delegated_operands_b64",
            "suppress_summary",
            "relay_results",
        ] {
            let allowed = match id {
                // How this machine reaches the server.
                "rsh" | "syq_path" | "no_bootstrap" | "pscope" => server,
                "delegated_operands_b64" | "relay_results" => started_elsewhere,
                _ => false,
            };
            if explicit(id) && !allowed {
                bail!(
                    "--{} is not supported for S3 {operation}",
                    id.replace('_', "-")
                );
            }
        }
        let write_headers = matches
            .try_get_many::<Header>("s3_write_header")
            .ok()
            .flatten()
            .map_or_else(Vec::new, |headers| headers.cloned().collect());
        if to.is_none() && !write_headers.is_empty() {
            bail!("--s3-write-header requires an S3 destination; downloads create no objects");
        }
        if to.is_none() && explicit("s3_directory_markers") {
            bail!("--s3-directory-markers requires an S3 destination; downloads create no objects");
        }
        let directory_markers = matches
            .try_get_one::<DirectoryMarkers>("s3_directory_markers")
            .ok()
            .flatten()
            .copied()
            .unwrap_or_default();
        if from.is_some() && to.is_some() {
            let headers = (flags.s3_header.iter().map(|h| ("--s3-header", h)))
                .chain(write_headers.iter().map(|h| ("--s3-write-header", h)));
            for (flag, Header(name, _)) in headers {
                if name.starts_with("x-amz-meta-")
                    || matches!(
                        name.as_str(),
                        "content-type"
                            | "content-encoding"
                            | "content-language"
                            | "content-disposition"
                            | "cache-control"
                            | "expires"
                            | "x-amz-tagging"
                            | "x-amz-website-redirect-location"
                    )
                {
                    bail!("{flag} {name} is not supported for S3-to-S3 copies: metadata and tag overrides behave differently for single-request and multipart copies");
                }
            }
        }
        let bucket = to.or(from).unwrap().strip_prefix("s3://").unwrap();
        for endpoint in [from, to].into_iter().flatten() {
            let name = endpoint.strip_prefix("s3://").unwrap();
            anyhow::ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c)),
                "S3 endpoints must be s3://BUCKET; select keys with source and placement options"
            );
        }
        let concurrency = tuning.s3_part_workers.unwrap_or(64);
        let part_size = tuning.s3_part_size.unwrap_or(16 << 20);
        if let Some(endpoint) = &flags.s3_endpoint {
            validate_endpoint(endpoint)?;
        }
        Ok(Some(Self {
            source_version,
            bucket: bucket.to_owned(),
            route: match (from, to) {
                (Some(source), Some(_)) => Route::ServerCopy {
                    source_bucket: source.strip_prefix("s3://").unwrap().to_owned(),
                },
                (None, Some(_)) => Route::Upload,
                (Some(_), None) => Route::Download,
                (None, None) => unreachable!("S3 route requires an S3 endpoint"),
            },
            endpoint: flags.s3_endpoint,
            region: flags.s3_region,
            profile: flags.s3_profile,
            headers: flags.s3_header,
            write_headers,
            automatic_concurrency: tuning.s3_part_workers.is_none(),
            automatic_part_size: tuning.s3_part_size.is_none(),
            concurrency,
            part_size,
            retries: flags.s3_retries.unwrap_or(DEFAULT_RETRIES),
            directory_markers,
            extra_destination_paths: Vec::new(),
        }))
    }
}

/// Retries of each S3 request without `--s3-retries`.
pub(crate) const DEFAULT_RETRIES: u32 = 10;

pub(crate) fn validate_endpoint(endpoint: &str) -> Result<()> {
    let url = url::Url::parse(endpoint).context("invalid S3 endpoint URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("S3 endpoint must be an HTTP(S) URL without credentials, query, or fragment");
    }
    Ok(())
}

pub(crate) fn run(mut args: Args) -> Result<i32> {
    // Checking a file's hash, often against one stored with the object,
    // costs less than an upload or download, so --hash-or-copy compares.
    args.checksum |= std::mem::take(&mut args.hash_or_copy);
    if args.native.rm {
        return remove::run(args);
    }
    if args
        .native
        .locations
        .iter()
        .any(crate::cli::Location::is_ssh_server)
    {
        return run_on_server(args);
    }
    let writer = crate::results::start(
        &args,
        crate::results::RunMode::Cp {
            prune: args.delete,
            mapping: args.mapping.path.is_some(),
        },
    )?;
    let progress = Progress::new(!args.quiet && !args.no_progress, args.progress, None);
    if let Some(writer) = writer {
        progress.set_results(writer);
    }
    let ticker = progress.spawn_ticker();
    let result = (|| {
        args.read_copy_inputs()?;
        // A copy another machine started here takes its storage signatures
        // from that machine.
        authorization::started::attach(&mut args)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(
                std::thread::available_parallelism()
                    .map_or(4, |n| n.get())
                    .min(32),
            )
            .build()?;
        runtime.block_on(async {
            let engine = transfer::Engine::new(Arc::new(args.clone()), progress.clone()).await?;
            engine.run().await
        })
    })();
    diagnostics::finish();
    let unreachable = args
        .storage
        .authorization
        .as_deref()
        .and_then(authorization::started::unreachable_hint)
        .filter(|_| result.is_err() || progress.errors.load(Relaxed) != 0);
    let limited = result
        .as_ref()
        .err()
        .is_some_and(|e| e.is::<prune::Limit>());
    let fatal = result.is_err();
    if let Err(error) = result {
        if limited {
            progress.eprintln(&format!("syq: {error:#}"));
        } else {
            progress.error(&format!("syq: {error:#}"));
        }
    }
    if let Some(hint) = unreachable {
        progress.eprintln(&hint);
    }
    progress.scan_done.store(true, Relaxed);
    let errors = progress.errors.load(Relaxed);
    let code = if limited {
        25
    } else if fatal {
        1
    } else if errors != 0 {
        23
    } else {
        0
    };
    progress.finish(code == 0);
    if let Some(ticker) = ticker {
        ticker
            .join()
            .map_err(|_| anyhow::anyhow!("progress thread panicked"))?;
    }
    if let Some(writer) = progress.results_writer() {
        let status = match code {
            0 => crate::results::Status::Success,
            23 => crate::results::Status::Partial,
            25 => crate::results::Status::Refused,
            _ => crate::results::Status::Failed,
        };
        writer.emit_result(&progress.result_record(status, code, args.dry_run, args.delete, false));
        if writer.is_dead() {
            bail!("S3 result stream could not be completed");
        }
    }
    if !args.quiet {
        if args.delete {
            progress.println(&format!(
                "{} deletions planned, {} {}, {} blocked",
                progress.deletions_planned.load(Relaxed),
                progress.deletions_completed.load(Relaxed),
                if args.dry_run {
                    "would be removed"
                } else {
                    "removed"
                },
                progress.deletions_blocked.load(Relaxed),
            ));
        }
        let elapsed = progress.start.elapsed().as_secs_f64().max(0.001);
        progress.println(&format!(
            "{}{} files, {} transferred, {} unchanged, {} errors in {:.2}s ({}/s)",
            if args.dry_run {
                "Would copy "
            } else {
                "Copied "
            },
            progress.files_done.load(Relaxed),
            human(progress.bytes_done.load(Relaxed)),
            progress.files_unchanged.load(Relaxed),
            errors,
            elapsed,
            human((progress.bytes_done.load(Relaxed) as f64 / elapsed) as u64)
        ));
    }
    Ok(code)
}

/// A copy between an SSH server and a bucket, typed on this machine: the
/// server runs it, and this machine signs its storage requests and relays
/// its output and results.
fn run_on_server(mut args: Args) -> Result<i32> {
    // As for a copy run here, an unreadable input is an argument error and
    // opens no results stream.
    if let Err(error) = args.read_copy_inputs() {
        crate::output::diagnostic!("syq: {error:#}");
        return Ok(2);
    }
    // Only for the elapsed time of a failed run's final result.
    let clock = Progress::new(false, false, None);
    let writer = crate::results::start(
        &args,
        crate::results::RunMode::Cp {
            prune: args.delete,
            mapping: false,
        },
    )?;
    let outcome = crate::remote_to_remote::run_storage(&args, writer.clone());
    if let (Err(error), Some(writer)) = (&outcome, &writer) {
        // A failure before or outside the server's own results still settles
        // the stream; one that already settled it ignores these records.
        writer.emit_error_classified(&format!("syq: {error:#}"), None, None);
        writer.emit_result(&crate::results::ResultRecord {
            errors: 1,
            timings: clock.timings(),
            deletions_planned: args.delete.then_some(0),
            deletions_completed: args.delete.then_some(0),
            deletions_blocked: args.delete.then_some(0),
            ..crate::results::ResultRecord::new(crate::results::Status::Failed, 1, args.dry_run)
        });
    }
    outcome
}

pub(super) async fn backoff(attempt: u32) {
    tokio::time::sleep(retry::delay(attempt, false)).await;
}

#[cfg(test)]
mod write_header_tests {
    use super::writes_object;

    #[test]
    fn object_writes_are_puts_copies_and_multipart_starts() {
        for (method, query, writes) in [
            ("PUT", &[][..], true),
            ("PUT", &["x-id"][..], true),
            ("POST", &["uploads"][..], true),
            ("POST", &["uploads", "x-id"][..], true),
            ("PUT", &["partNumber", "uploadId", "x-id"][..], false),
            ("POST", &["uploadId"][..], false),
            ("PUT", &["tagging"][..], false),
            ("GET", &[][..], false),
            ("HEAD", &[][..], false),
            ("DELETE", &[][..], false),
            ("POST", &["delete"][..], false),
            ("GET", &["list-type", "prefix"][..], false),
        ] {
            assert_eq!(
                writes_object(method, query.iter().copied()),
                writes,
                "{method} {query:?}"
            );
        }
    }
}

#[cfg(test)]
mod directory_marker_tests {
    use super::DirectoryMarkers;
    use crate::cli::Args;
    use std::ffi::OsString;

    fn parse(words: &[&str]) -> anyhow::Result<Args> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        Args::parse_args(&words)
    }

    #[test]
    fn cli_validates_s3_directory_markers_destination_and_mode() {
        let default_upload = parse(&["cp", "src", "--to", "s3://bucket", "--into", "dst"]).unwrap();
        assert_eq!(
            default_upload
                .storage
                .options
                .as_ref()
                .unwrap()
                .directory_markers,
            DirectoryMarkers::All
        );

        for (mode_arg, expected) in [
            ("all", DirectoryMarkers::All),
            ("empty", DirectoryMarkers::Empty),
            ("none", DirectoryMarkers::None),
        ] {
            let flag = format!("--s3-directory-markers={mode_arg}");
            let upload =
                parse(&["cp", "src", "--to", "s3://bucket", "--into", "dst", &flag]).unwrap();
            assert_eq!(
                upload.storage.options.as_ref().unwrap().directory_markers,
                expected
            );

            let server_copy = parse(&[
                "cp", "--from", "s3://src", "a", "--to", "s3://dst", "--into", "out", &flag,
            ])
            .unwrap();
            assert_eq!(
                server_copy
                    .storage
                    .options
                    .as_ref()
                    .unwrap()
                    .directory_markers,
                expected
            );

            let download =
                parse(&["cp", "--from", "s3://bucket", "a", "--into", "dst", &flag]).unwrap_err();
            assert!(
                download
                    .to_string()
                    .contains("--s3-directory-markers requires an S3 destination"),
                "{download:#}"
            );
        }

        let no_s3 =
            parse(&["cp", "src", "--into", "dst", "--s3-directory-markers=empty"]).unwrap_err();
        assert!(
            no_s3
                .to_string()
                .contains("S3 options require --from s3://BUCKET or --to s3://BUCKET"),
            "{no_s3:#}"
        );

        let descriptor = parse(&[
            "cp",
            "--src-fd",
            "3",
            "--to",
            "s3://bucket",
            "--as",
            "obj",
            "--s3-directory-markers=none",
        ]);
        assert!(descriptor.is_err());
        let err = descriptor.err().unwrap();
        assert!(
            err.to_string()
                .contains("--s3-directory-markers is not supported with descriptor copies"),
            "{err:#}"
        );
    }
}
