//! Native local/S3 and server-side S3 copies. Delegated request signing leaves
//! long-lived credentials with the authorizer; file data goes directly to storage.
mod admission;
mod annotations;
mod arriving;
pub(crate) mod authorization;
mod aws;
mod cancel;
mod checksum;
mod client;
mod condition;
pub(crate) use client::path::{
    limits_requests, request_limit, serve as serve_path, Gateway, Target as StorageTarget,
};
pub(crate) mod compare;
mod delete;
mod diagnostics;
mod dns;
#[cfg(test)]
mod dst;
mod file_body;
pub(crate) mod find;
mod google;
pub(crate) mod listing;
mod local;
mod lookups;
pub(crate) mod map;
mod metadata_copy;
pub(crate) mod metadata_fields;
mod multipart;
pub(crate) mod outage;
pub(crate) mod part_sum;
pub(crate) mod prefix;
mod remove;
mod rename;
pub(crate) use remove::RemoveFlags;
mod prune;
mod read_recovery;
mod report;
pub(crate) use report::CopyDisplay;
mod retry;
mod seen;
mod source_version;
mod spelling;
mod stall;
mod surprises;
pub(crate) use diagnostics::finish as finish_diagnostics;
pub(crate) use stall::{stalled_line, stalled_ms};
pub(crate) mod state;
pub(crate) mod stream;
mod stuck;
mod transfer;
pub(crate) use transfer::{out_of_space, seed_download_parts};
pub(crate) use transfer::{read_mapping, MappingRecord};
mod tuning;
mod upload_send;
mod writer;

use anyhow::{bail, Context, Result};
use clap::parser::ValueSource;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

use crate::cli::Args;
use crate::progress::Progress;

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
                | "cf-copy-destination-if-match"
                | "cf-copy-destination-if-none-match"
                | "content-md5"
                | "x-amz-content-sha256"
                | "x-amz-date"
                | "x-amz-security-token"
        ) || name.starts_with("x-amz-copy-source")
            || matches!(name, "x-amz-metadata-directive" | "x-amz-tagging-directive")
            || name.starts_with("x-amz-checksum-")
            || name.starts_with("x-amz-meta-syq-")
            // The same in the form of Google Cloud Storage.
            || matches!(name, "x-goog-content-sha256" | "x-goog-date")
            || matches!(name, "x-goog-if-generation-match" | "x-goog-metadata-directive")
            || name.starts_with("x-goog-copy-source")
            || name.starts_with("x-goog-meta-syq-")
        {
            return Err(format!("header {name} is managed by syq"));
        }
        Ok(Self(name.to_owned(), value.to_owned()))
    }
}

fn endpoint_host(endpoint: &str) -> Option<String> {
    // Tests can have their server pass for one of a certain service.
    #[cfg(debug_assertions)]
    if let Ok(known) = std::env::var("SYQ_TEST_S3_KNOWN_AS") {
        if let Some(host) = known.strip_prefix(endpoint) {
            return host.strip_prefix('=').map(str::to_owned);
        }
    }
    let endpoint = url::Url::parse(endpoint).ok()?;
    let host = endpoint.host_str()?;
    Some(host.strip_suffix('.').unwrap_or(host).to_owned())
}

/// Whether `endpoint` is that of Google Cloud Storage.
fn is_google(endpoint: &str) -> bool {
    endpoint_host(endpoint).is_some_and(|host| host.ends_with(".googleapis.com"))
}

/// Whether `endpoint` is that of Cloudflare R2.
fn is_cloudflare(endpoint: &str) -> bool {
    endpoint_host(endpoint).is_some_and(|host| host.ends_with(".r2.cloudflarestorage.com"))
}

#[derive(clap::Args, Clone, Debug, Default)]
pub(crate) struct Flags {
    /// S3 API endpoint URL; PREFIX=URL sets it for PREFIX:// buckets (repeatable; also SYQ_S3_ENDPOINT, and for s3:// AWS_ENDPOINT_URL_S3 or AWS_ENDPOINT_URL)
    #[arg(long, value_name = "[PREFIX=]URL", help_heading = "Object storage")]
    s3_endpoint: Vec<prefix::Scoped>,
    /// S3 signing region, used as given (otherwise syq asks AWS where the bucket is); PREFIX=REGION sets it for PREFIX:// buckets (repeatable; also SYQ_S3_REGION)
    #[arg(long, value_name = "[PREFIX=]REGION", help_heading = "Object storage")]
    s3_region: Vec<prefix::Scoped>,
    /// AWS shared configuration/credentials profile; PREFIX=NAME sets it for PREFIX:// buckets (repeatable; also SYQ_S3_PROFILE)
    #[arg(long, value_name = "[PREFIX=]NAME", help_heading = "Object storage")]
    s3_profile: Vec<prefix::Scoped>,
    /// Add a header before signing every S3 request; PREFIX=NAME: VALUE adds it for PREFIX:// buckets (repeatable; also SYQ_S3_HEADER; S3-to-S3 metadata/tag overrides are refused)
    #[arg(
        long,
        value_name = "[PREFIX=]NAME: VALUE",
        help_heading = "Object storage"
    )]
    s3_header: Vec<prefix::ScopedHeader>,
    /// Retry each S3 request up to N times after a transient failure or throttling, 0..100 (default 10; 0 disables retries); PREFIX=N sets it for PREFIX:// buckets (repeatable; also SYQ_S3_RETRIES)
    #[arg(long, value_name = "[PREFIX=]N", help_heading = "Object storage")]
    s3_retries: Vec<prefix::ScopedRetries>,
}

impl From<Flags> for prefix::Given {
    fn from(flags: Flags) -> Self {
        Self {
            endpoint: flags.s3_endpoint,
            region: flags.s3_region,
            profile: flags.s3_profile,
            retries: flags.s3_retries,
            headers: flags.s3_header,
            write_headers: Vec::new(),
        }
    }
}

impl Flags {
    /// Resolve both sides together so scoped options and credentials name
    /// exactly the same services as they do for a copy.
    pub(crate) fn comparison_options(
        self,
        endpoints: [Option<&str>; 2],
    ) -> Result<[Option<Options>; 2]> {
        let parse = |ep: Option<&str>| {
            ep.filter(|s| prefix::is_storage(s))
                .map(prefix::Endpoint::parse)
                .transpose()
        };
        let endpoints = [parse(endpoints[0])?, parse(endpoints[1])?];
        let mut prefixes: Vec<_> = endpoints
            .iter()
            .flatten()
            .map(|ep| ep.prefix.as_str())
            .collect();
        prefixes.dedup();
        if prefixes.is_empty() {
            anyhow::ensure!(
                self.s3_endpoint.is_empty()
                    && self.s3_region.is_empty()
                    && self.s3_profile.is_empty()
                    && self.s3_retries.is_empty()
                    && self.s3_header.is_empty(),
                "S3 options require a PREFIX://BUCKET endpoint"
            );
            return Ok([None, None]);
        }
        let resolved = prefix::resolve(&self.into(), &prefixes, &|name| std::env::var_os(name))?;
        Ok(endpoints.map(|ep| {
            ep.map(|ep| Options::for_bucket(ep.bucket, resolved.get(&ep.prefix).clone()))
        }))
    }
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
    /// Add a header to S3 requests that create or replace objects; PREFIX=NAME: VALUE adds it for PREFIX:// buckets (repeatable; also SYQ_S3_WRITE_HEADER; S3-to-S3 metadata/tag overrides are refused)
    #[arg(
        long,
        value_name = "[PREFIX=]NAME: VALUE",
        help_heading = "Object storage"
    )]
    s3_write_header: Vec<prefix::ScopedHeader>,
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
    /// Between buckets of one prefix, inside the storage service.
    ServerCopy {
        source_bucket: String,
    },
    /// Between buckets of two prefixes: this machine reads each object from
    /// the source service and writes it to the destination service.
    Relay {
        source_bucket: String,
    },
}
impl Route {
    pub fn is_server_copy(&self) -> bool {
        matches!(self, Self::ServerCopy { .. })
    }

    pub fn is_relay(&self) -> bool {
        matches!(self, Self::Relay { .. })
    }

    /// A copy from one bucket to another, inside a service or between two.
    pub fn between_buckets(&self) -> bool {
        matches!(self, Self::ServerCopy { .. } | Self::Relay { .. })
    }

    pub fn source_bucket(&self) -> Option<&str> {
        match self {
            Self::ServerCopy { source_bucket } | Self::Relay { source_bucket } => {
                Some(source_bucket)
            }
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
    /// Connections send from memory that is short: the kernel is to keep little
    /// beside what is on its way.
    pub short_of_memory: bool,
    pub directory_markers: DirectoryMarkers,
    pub extra_destination_paths: Vec<String>,
    /// The prefix that names the bucket, such as `s3` or `r2`.
    pub prefix: String,
    /// Access keys from `SYQ_S3_ACCESS_KEY_ID` and its companions.
    pub credentials: Option<prefix::Credentials>,
    /// For a copy between two prefixes, the source's settings.
    pub source_service: Option<Box<prefix::Service>>,
    pub gateway: Option<Arc<Gateway>>,
    pub source_gateway: Option<Arc<Gateway>>,
    // Independent rates on the HTTP edges, whether a helper or this
    // process connects to the provider.
    pub provider_rate: u64,
    pub source_rate: u64,
}
impl Options {
    fn for_bucket(bucket: String, service: prefix::Service) -> Self {
        Self {
            source_version: None,
            bucket,
            route: Route::Download,
            endpoint: service.endpoint,
            region: service.region,
            profile: service.profile,
            headers: service.headers,
            write_headers: service.write_headers,
            automatic_concurrency: true,
            automatic_part_size: true,
            short_of_memory: false,
            concurrency: 64,
            part_size: 16 << 20,
            retries: service.retries.unwrap_or(DEFAULT_RETRIES),
            directory_markers: DirectoryMarkers::default(),
            extra_destination_paths: Vec::new(),
            prefix: service.prefix,
            credentials: service.credentials,
            source_service: None,
            gateway: None,
            source_gateway: None,
            provider_rate: 0,
            source_rate: 0,
        }
    }
    /// Whether requests share a limited rate, here or at a helper.
    fn paced_link(&self) -> bool {
        self.provider_rate > 0 || self.gateway.as_ref().is_some_and(|path| path.paced)
    }

    /// Settings for a client of the source bucket in a copy between two
    /// prefixes, which reads objects as a download does.
    pub fn for_source(&self) -> Option<Self> {
        let service = self.source_service.as_deref()?;
        Some(Self {
            bucket: self.route.source_bucket()?.to_owned(),
            route: Route::Download,
            endpoint: service.endpoint.clone(),
            region: service.region.clone(),
            profile: service.profile.clone(),
            headers: service.headers.clone(),
            write_headers: Vec::new(),
            retries: service.retries.unwrap_or(DEFAULT_RETRIES),
            prefix: service.prefix.clone(),
            credentials: service.credentials.clone(),
            source_service: None,
            gateway: self.source_gateway.clone(),
            source_gateway: None,
            provider_rate: self.source_rate,
            source_rate: 0,
            extra_destination_paths: Vec::new(),
            ..self.clone()
        })
    }

    /// Whether this client may use the machine's AWS configuration.
    pub fn ambient(&self) -> bool {
        self.prefix == prefix::DEFAULT
    }

    /// Whether a copy between two prefixes may read and write one bucket,
    /// as far as the settings show before connecting: their endpoints
    /// reach the same service and the buckets have one name. For `s3://`
    /// without an endpoint or region of its own, the AWS environment's
    /// counts.
    pub fn source_may_share_bucket(&self) -> bool {
        let (Some(service), Some(source_bucket)) =
            (self.source_service.as_deref(), self.route.source_bucket())
        else {
            return false;
        };
        // The engine compares what its clients actually reach; this earlier
        // check follows the variables that the SDK reads, unless told to
        // ignore them. A region that only a profile names is not known
        // here, and such a client is taken to reach any AWS partition.
        let ignored = std::env::var("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS")
            .is_ok_and(|value| value.eq_ignore_ascii_case("true"));
        let ambient = |prefix: &str, names: [&str; 2]| {
            (prefix == prefix::DEFAULT)
                .then(|| names.iter().find_map(|name| std::env::var(name).ok()))
                .flatten()
        };
        let settings = |prefix: &str, endpoint: &Option<String>, region: &Option<String>| {
            let endpoint = endpoint.clone().or_else(|| {
                (!ignored)
                    .then(|| ambient(prefix, ["AWS_ENDPOINT_URL_S3", "AWS_ENDPOINT_URL"]))
                    .flatten()
            });
            let region = region
                .clone()
                .or_else(|| ambient(prefix, ["AWS_REGION", "AWS_DEFAULT_REGION"]));
            (endpoint, region)
        };
        let source = settings(&service.prefix, &service.endpoint, &service.region);
        let destination = settings(&self.prefix, &self.endpoint, &self.region);
        source_bucket == self.bucket
            && prefix::same_storage(
                prefix::Reached {
                    endpoint: source.0.as_deref(),
                    region: source.1.as_deref(),
                },
                prefix::Reached {
                    endpoint: destination.0.as_deref(),
                    region: destination.1.as_deref(),
                },
            )
    }

    fn endpoint_host(&self) -> Option<String> {
        endpoint_host(self.endpoint.as_deref()?)
    }

    pub fn is_tigris(&self) -> bool {
        self.endpoint_host().is_some_and(|host| {
            host == "t3.storage.dev"
                // Railway's buckets.
                || host == "t3.storageapi.dev"
                || host == "fly.storage.tigris.dev"
                || host.ends_with(".tigris.dev")
        })
    }

    /// Backblaze B2 takes a request that sets an object's tags for an upload:
    /// it replaces the contents with the list of tags, and reports success.
    pub fn is_backblaze(&self) -> bool {
        self.endpoint_host()
            .is_some_and(|host| host.ends_with(".backblazeb2.com"))
    }

    /// Whether the service takes longer to copy a large object in one request than to copy
    /// its parts at the same time. 1 GiB took 14, 16 and 22 s in one request at these, and 1, 2 and
    /// 5 s in parts of 64 MiB. Backblaze B2 refuses many of these requests and is no faster, and
    /// Google Cloud Storage has none.
    pub fn copies_parts_sooner(&self) -> bool {
        listing::aws_bucket(self.endpoint.as_deref(), &self.bucket)
            || self.is_tigris()
            || self.is_cloudflare()
    }

    /// Whether an upload in parts may count from when it began, and not from when it was
    /// completed ([`multipart::is_there`]). These services go by the completion.
    fn may_count_from_beginning(&self) -> bool {
        !(self.is_cloudflare() || self.is_google() || self.is_tigris())
    }

    /// The same for an upload in a single request. AWS goes by the end of that, and Backblaze B2
    /// by its beginning, too. Of a copy inside AWS in a single request, it isn't known.
    fn may_count_requests_from_beginning(&self) -> bool {
        self.may_count_from_beginning()
            && !listing::aws_bucket(self.endpoint.as_deref(), &self.bucket)
    }

    /// Whether the service is known to refuse an upload that must not replace
    /// anything (`If-None-Match: *`, or what [`google`] makes of it) where there is
    /// something. Not every bucket of AWS is known to: some stand for something else,
    /// such as a function.
    pub fn keeps_what_is_there(&self) -> bool {
        listing::aws_bucket(self.endpoint.as_deref(), &self.bucket)
            || self.is_cloudflare()
            || self.is_tigris()
            || self.is_google()
    }

    /// Refuse a copy to Backblaze B2 that must not replace objects. The service cannot
    /// create an object only if there is none, and refuses each write that asks for it,
    /// a large one once all of it is sent. An endpoint that the AWS settings name, or
    /// another machine, is known once the copy has connected.
    pub fn ensure_replaces_nothing(
        &self,
        if_exists: Option<crate::cli::IfExists>,
        existence: crate::cli::Existence,
    ) -> Result<()> {
        use crate::cli::{Existence, IfExists};
        let option = match if_exists {
            _ if existence == Existence::New => "--as-new or --into-new",
            Some(IfExists::Keep) => "--if-exists=keep",
            Some(IfExists::Error) => "--if-exists=error",
            Some(IfExists::ErrorIfDifferent) => "--if-exists=error-if-different",
            _ => return Ok(()),
        };
        anyhow::ensure!(
            self.route == Route::Download || !self.is_backblaze(),
            "cannot use {option} with Backblaze B2: it has no way to create a file only if nothing is there yet"
        );
        Ok(())
    }

    /// Refuse to copy settings of objects that the service ignores without a word.
    fn ensure_stores(&self, selected: &metadata_fields::Selection) -> Result<()> {
        for (name, selected) in [
            ("tags", selected.tags),
            ("website-redirect", selected.website_redirect),
        ] {
            anyhow::ensure!(
                !(selected && self.is_google()),
                "cannot use --copy-metadata={name} with Google Cloud Storage: it stores none for objects"
            );
        }
        Ok(())
    }

    pub fn is_google(&self) -> bool {
        self.endpoint.as_deref().is_some_and(is_google)
    }

    pub fn is_cloudflare(&self) -> bool {
        self.endpoint.as_deref().is_some_and(is_cloudflare)
    }

    /// How the service that a copy writes to tells names apart.
    fn spelling(&self) -> spelling::Spelling {
        match self.route != Route::Download && self.is_cloudflare() {
            true => spelling::Spelling::Composed,
            false => spelling::Spelling::Exact,
        }
    }

    /// Whether the user has given headers for any requests.
    pub fn has_headers(&self) -> bool {
        !self.headers.is_empty() || !self.write_headers.is_empty()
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
            "no_udp",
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
                "rsh" | "syq_path" | "no_bootstrap" | "pscope" => server || explicit("data_via"),
                "no_tcp" | "no_udp" | "tcp_ports" | "tcp_congestion" => explicit("data_via"),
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
        let given_write_headers = matches
            .try_get_many::<prefix::ScopedHeader>("s3_write_header")
            .ok()
            .flatten()
            .map_or_else(Vec::new, |headers| headers.cloned().collect());
        if to.is_none() && !given_write_headers.is_empty() {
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
        let parse_endpoint = |text: &str| {
            let endpoint = prefix::Endpoint::parse(text)?;
            anyhow::ensure!(
                endpoint.path.is_none(),
                "S3 endpoints here must be PREFIX://BUCKET; select keys with source and placement options"
            );
            Ok::<_, anyhow::Error>(endpoint)
        };
        let source = from.map(parse_endpoint).transpose()?;
        let destination = to.map(parse_endpoint).transpose()?;
        let mut prefixes: Vec<&str> = Vec::new();
        for endpoint in [&source, &destination].into_iter().flatten() {
            if !prefixes.contains(&endpoint.prefix.as_str()) {
                prefixes.push(&endpoint.prefix);
            }
        }
        let given = prefix::Given {
            write_headers: given_write_headers,
            ..flags.into()
        };
        // A delegated copy gets both services and their signing scopes
        // from the command machine. No credentials or headers are taken
        // from the environment of the machine running this copy.
        let delegated = started_elsewhere && explicit("delegated_operands_b64");
        let resolved = if delegated {
            prefix::delegated(&given, &prefixes)?
        } else {
            prefix::resolve(&given, &prefixes, env)?
        };
        if (server && !explicit("data_via") || explicit("auth_from"))
            && prefixes.iter().any(|prefix| *prefix != prefix::DEFAULT)
        {
            bail!("only s3:// buckets can be used with --auth-from or with an SSH server; name the bucket as s3://BUCKET and set its endpoint with --s3-endpoint");
        }
        let main = destination.as_ref().or(source.as_ref()).unwrap();
        let service = resolved.get(&main.prefix).clone();
        if source.is_some() && destination.is_some() {
            // Every write to the destination carries these headers; a copy
            // within one service also sends them on its CopyObject requests.
            let headers = (service.headers.iter().map(|h| ("--s3-header", h))).chain(
                service
                    .write_headers
                    .iter()
                    .map(|h| ("--s3-write-header", h)),
            );
            for (flag, Header(name, _)) in headers {
                if name.starts_with("x-amz-meta-")
                    || name.starts_with("x-goog-meta-")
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
                            | "x-goog-custom-time"
                    )
                {
                    bail!("{flag} {name} (or its SYQ_S3_* variable) is not supported for S3-to-S3 copies: metadata and tag overrides behave differently for single-request and multipart copies");
                }
            }
        }
        let concurrency = tuning.s3_part_workers.unwrap_or(64);
        let part_size = tuning.s3_part_size.unwrap_or(16 << 20);
        let route = match (&source, &destination) {
            (Some(source), Some(destination)) if source.prefix == destination.prefix => {
                Route::ServerCopy {
                    source_bucket: source.bucket.clone(),
                }
            }
            (Some(source), Some(_)) => Route::Relay {
                source_bucket: source.bucket.clone(),
            },
            (None, Some(_)) => Route::Upload,
            (Some(_), None) => Route::Download,
            (None, None) => unreachable!("S3 route requires an S3 endpoint"),
        };
        let source_service = match (&route, &source) {
            (Route::Relay { .. }, Some(source)) => {
                Some(Box::new(resolved.get(&source.prefix).clone()))
            }
            _ => None,
        };
        Ok(Some(Self {
            source_version,
            route,
            source_service,
            directory_markers,
            automatic_concurrency: tuning.s3_part_workers.is_none(),
            automatic_part_size: tuning.s3_part_size.is_none(),
            concurrency,
            part_size,
            ..Self::for_bucket(main.bucket.clone(), service)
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

/// How many threads make a command's requests and hash what they return. Asking the
/// system takes long, as it reads the limits of a container.
fn threads() -> usize {
    static THREADS: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        #[cfg(any(test, debug_assertions))]
        if let Ok(threads) = std::env::var("SYQ_TEST_S3_THREADS") {
            return threads.parse().expect("SYQ_TEST_S3_THREADS");
        }
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
        threads.min(32)
    });
    *THREADS
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all().worker_threads(threads());
    Ok(stuck::count_threads(&mut runtime).build()?)
}

/// What ran on `runtime` has gone through, and only its `clients` are left. Let go of them. If
/// ports pile up, services get to close their connections first, which frees the ports. A
/// signal ends the wait for that, and nobody waits after one.
pub(crate) fn let_close(runtime: &tokio::runtime::Runtime, clients: impl Sized) {
    let_close_if(client::pile_up, runtime, clients);
}
fn let_close_if(
    pile_up: impl FnOnce(&[std::net::SocketAddr]) -> bool,
    runtime: &tokio::runtime::Runtime,
    clients: impl Sized,
) {
    use crate::process::signals;
    runtime.block_on(async move {
        let towards = client::used(&client::open_to());
        if towards.is_empty() {
            return;
        }
        // Everything is copied, so no signal ends syq without its result while it looks or waits.
        let listeners = (signals::interrupt_and_terminate(), signals::hang_up());
        let (Ok(mut signals), Ok(mut hang_up)) = listeners else {
            return;
        };
        // One may have come just before this. The listeners know of any that comes later.
        if signals::operation_is_cancelled() || !pile_up(&towards) {
            return;
        }
        let (interrupt, terminate) = &mut *signals;
        tokio::select! {
            () = client::let_close(clients) => {}
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
            _ = hang_up.recv() => {}
        }
    });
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
        || crate::data_path::storage_engine(&args).is_some()
    {
        return run_on_server(args);
    }
    let writer = crate::results::start(
        &args,
        crate::results::RunMode::Cp {
            prune: args.delete,
            mapping: args.mapping.input.is_some(),
        },
    )?;
    let mut progress = Progress::new(!args.quiet && !args.no_progress, args.progress, None);
    Arc::get_mut(&mut progress).unwrap().object_copy =
        Some(Box::new(CopyDisplay::new(args.dry_run)));
    if let Some(writer) = writer {
        progress.set_results(writer);
    }
    let ticker = progress.spawn_ticker();
    let result = (|| {
        args.read_copy_inputs()?;
        crate::data_path::prepare(&mut args)?;
        let runtime = runtime()?;
        let clients = runtime.block_on(async {
            // A copy another machine started here takes its storage signatures
            // from that machine.
            authorization::started::attach(&mut args)?;
            let engine = transfer::Engine::new(Arc::new(args.clone()), progress.clone()).await?;
            let clients = engine.clients();
            engine.run().await?;
            // A relay signs as it streams, including metadata discovered
            // while reading and any multipart cleanup on the destination.
            if args.storage.source_authorization.is_some() {
                args.storage
                    .authorization
                    .as_ref()
                    .unwrap()
                    .finish()
                    .await?;
            }
            anyhow::Ok(clients)
        })?;
        let_close(&runtime, clients);
        anyhow::Ok(())
    })();
    // The files of a mapping with streams are in the report of those.
    if args.output.results_override.is_none() {
        diagnostics::finish();
    }
    let unreachable = args
        .storage
        .authorization
        .as_deref()
        .and_then(|authorization| {
            authorization::started::unreachable_hint(
                authorization,
                args.storage
                    .options
                    .as_ref()
                    .is_some_and(|options| options.gateway.is_some()),
            )
        })
        .filter(|_| result.is_err() || progress.errors.load(Relaxed) != 0);
    let limited = result
        .as_ref()
        .err()
        .is_some_and(|e| e.is::<prune::Limit>());
    let fatal = result.is_err();
    if let Err(error) = result {
        let error = match args.delete {
            true => listing::before_deleting(error),
            false => error,
        };
        report::explain_error(&args, &error);
        if limited {
            progress.eprintln(&format!("syq: {error:#}"));
        } else {
            let message = format!("syq: {error:#}");
            if let Some((class, _, os_kind)) = transfer::failure_details(&error) {
                progress.error_classified(&message, Some(class), os_kind);
            } else {
                progress.error(&message);
            }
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
    if let Some(ticker) = ticker {
        ticker
            .join()
            .map_err(|_| anyhow::anyhow!("progress thread panicked"))?;
    }
    progress.finish(code == 0);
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
        progress
            .object_copy
            .as_ref()
            .unwrap()
            .summarize(&args, &progress, code);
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
            mapping: args.mapping.input.is_some(),
        },
    )?;
    let outcome = crate::data_path::prepare(&mut args)
        .and_then(|()| crate::remote_to_remote::run_storage(&args, writer.clone()));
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

#[cfg(test)]
mod let_close_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Shells can have SIGINT ignored in the background.
    fn signal() {
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
    }
    /// Of a client with more than 300 connections, which services don't close.
    fn time(pile_up: impl FnOnce() -> bool) -> Duration {
        let (client, open) = client::client_with(200);
        let runtime = runtime().unwrap();
        let began = Instant::now();
        let look = |towards: &[std::net::SocketAddr]| {
            assert_eq!(towards.len(), 2);
            pile_up()
        };
        let_close_if(look, &runtime, client);
        let took = began.elapsed();
        drop(open);
        took
    }
    const WAIT: Duration = Duration::from_millis(450);

    #[test]
    fn syq_waits_only_if_ports_pile_up() {
        assert!(time(|| false) < WAIT);
        assert!(time(|| true) > WAIT);
        // A few connections are not worth looking.
        let (client, _open) = client::client_with(150);
        let_close_if(|_| panic!(), &runtime().unwrap(), client);
    }

    #[test]
    fn a_signal_ends_the_wait() {
        let took = time(|| {
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                signal();
            });
            true
        });
        assert!(
            (Duration::from_millis(50)..WAIT).contains(&took),
            "{took:?}"
        );
        // Nobody waits for the connections of another client that ends after that.
        let (client, _open) = client::client_with(200);
        drop(client);
        assert_eq!(client::left(), 0);
    }

    /// It does not end syq either.
    #[test]
    fn nobody_waits_after_a_signal_while_syq_looks() {
        let looks = || {
            signal();
            true
        };
        assert!(time(looks) < WAIT);
        // And nobody looks after one.
        assert!(time(|| panic!()) < WAIT);
    }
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
    fn backblaze_is_known_by_its_endpoint() {
        for (endpoint, expected) in [
            ("https://s3.eu-central-003.backblazeb2.com", true),
            ("https://s3.us-west-004.backblazeb2.com/", true),
            ("https://S3.us-west-004.BackblazeB2.com.:443", true),
            ("https://backblazeb2.com.example.org", false),
            ("https://t3.storage.dev", false),
        ] {
            let endpoint = format!("--s3-endpoint={endpoint}");
            let args = parse(&["cp", "a", "--to", "s3://bucket", "--as", "b", &endpoint]).unwrap();
            assert_eq!(
                args.storage.options.as_ref().unwrap().is_backblaze(),
                expected,
                "{endpoint}"
            );
        }
    }

    #[test]
    fn only_uploads_to_backblaze_are_refused_for_what_it_cannot_protect() {
        use crate::cli::{Existence, IfExists};
        const BACKBLAZE: &str = "https://s3.us-west-004.backblazeb2.com";
        const TIGRIS: &str = "https://t3.storage.dev";
        for (endpoint, upload, if_exists, existence, refused) in [
            (BACKBLAZE, true, IfExists::Keep, Existence::Any, true),
            (BACKBLAZE, true, IfExists::Error, Existence::Any, true),
            (
                BACKBLAZE,
                true,
                IfExists::ErrorIfDifferent,
                Existence::Any,
                true,
            ),
            (BACKBLAZE, true, IfExists::Update, Existence::New, true),
            (BACKBLAZE, true, IfExists::Update, Existence::Any, false),
            (
                BACKBLAZE,
                true,
                IfExists::Update,
                Existence::Existing,
                false,
            ),
            (
                BACKBLAZE,
                true,
                IfExists::UpdateIfOlder,
                Existence::Any,
                false,
            ),
            (BACKBLAZE, false, IfExists::Keep, Existence::New, false),
            (TIGRIS, true, IfExists::Keep, Existence::New, false),
        ] {
            let endpoint = format!("--s3-endpoint={endpoint}");
            let args = match upload {
                true => parse(&["cp", "a", "--to", "s3://bucket", "--as", "b", &endpoint]),
                false => parse(&["cp", "a", "--from", "s3://bucket", "--as", "b", &endpoint]),
            };
            let options = args.unwrap().storage.options.unwrap();
            let result = options.ensure_replaces_nothing(Some(if_exists), existence);
            let case = format!("{endpoint} {upload} {if_exists:?} {existence:?}");
            assert_eq!(result.is_err(), refused, "{case}");
        }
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
