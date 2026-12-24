//! S3 endpoints named by prefix. `s3://BUCKET` uses the AWS configuration
//! of the machine, as it always has. Any other prefix, such as `r2://BUCKET`,
//! is a storage service the user named in `SYQ_S3_*` variables or
//! `--s3-* PREFIX=VALUE` options, and uses only those settings: nothing from
//! the AWS environment reaches it.
//!
//! Every setting takes the same `[PREFIX=]VALUE` form on the command line
//! and in its variable. An option takes one entry and can be repeated; a
//! variable holds entries separated by `|`, a character that no endpoint,
//! region, profile, key, or ordinary header value needs.
use super::Header;
use anyhow::{bail, Context, Result};
use std::ffi::OsString;

/// The prefix that uses the machine's AWS configuration.
pub(crate) const DEFAULT: &str = "s3";

/// URL schemes that never name object storage.
const RESERVED: [&str; 4] = ["http", "https", "file", "ssh"];

/// Whether `text` can be a prefix: a lowercase letter, then lowercase
/// letters, digits, `+` or `-`, as in a URL scheme.
pub(crate) fn valid(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'+' || byte == b'-'
        })
}

/// The prefix and the rest of `text` when it names object storage, as
/// `PREFIX://...` with any valid prefix but a reserved URL scheme.
pub(crate) fn split(text: &str) -> Option<(&str, &str)> {
    let (prefix, rest) = text.split_once("://")?;
    (valid(prefix) && !RESERVED.contains(&prefix)).then_some((prefix, rest))
}

/// Whether an endpoint argument names an S3 bucket.
pub(crate) fn is_storage(text: &str) -> bool {
    split(text).is_some()
}

/// The prefix and bucket of a location's host, `PREFIX://BUCKET`.
pub(crate) fn host_bucket(host: &str) -> Option<(&str, &str)> {
    split(host)
}

/// What a client's requests reach: the endpoint URL it was given, if any,
/// and the region it signs for, when that is known.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Reached<'a> {
    pub endpoint: Option<&'a str>,
    pub region: Option<&'a str>,
}

/// Whether two clients reach the same storage service, so that buckets of
/// the same name behind two prefixes are one bucket. No endpoint means AWS,
/// as does an AWS S3 endpoint URL ([`super::aws::endpoint`]): a bucket name
/// is one bucket throughout an AWS partition, whichever of its endpoints a
/// request goes to. The URL names the partition; without one the region
/// does, and without a region either the client may reach any partition.
/// Other URLs match when their scheme, host, port and path do.
pub(crate) fn same_storage(a: Reached, b: Reached) -> bool {
    #[derive(PartialEq)]
    enum Service {
        /// AWS, in this partition when it is known.
        Aws(Option<super::aws::Partition>),
        Other(String),
    }
    fn service(reached: Reached) -> Service {
        let Some(endpoint) = reached.endpoint else {
            return Service::Aws(reached.region.map(super::aws::Partition::of_region));
        };
        let Ok(url) = url::Url::parse(endpoint) else {
            return Service::Other(endpoint.to_owned());
        };
        // A fully qualified name's final dot names the same host.
        let host = url
            .host_str()
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        match super::aws::endpoint(&host) {
            Some(aws) => Service::Aws(Some(aws.partition)),
            None => Service::Other(format!(
                "{}://{host}:{}{}",
                url.scheme(),
                url.port_or_known_default().unwrap_or_default(),
                url.path().trim_end_matches('/')
            )),
        }
    }
    match (service(a), service(b)) {
        // A client that may reach any partition may reach the other's.
        (Service::Aws(a), Service::Aws(b)) => a.is_none() || b.is_none() || a == b,
        (a, b) => a == b,
    }
}

/// `PREFIX://BUCKET[/PATH]`, as given to `--from`, `--to` or `--on`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub prefix: String,
    pub bucket: String,
    /// The key prefix after the bucket, without surrounding slashes.
    pub path: Option<String>,
}

impl Endpoint {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let (prefix, rest) = split(text).context("expected PREFIX://BUCKET")?;
        // A bucket name never contains a slash, so the first one ends it.
        let (bucket, path) = match rest.split_once('/') {
            Some((bucket, path)) => (bucket, Some(path.trim_matches('/'))),
            None => (rest, None),
        };
        anyhow::ensure!(
            !bucket.is_empty()
                && bucket
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c)),
            "S3 endpoints must be PREFIX://BUCKET or PREFIX://BUCKET/PATH, such as s3://{}",
            if bucket.is_empty() { "BUCKET" } else { bucket }
        );
        let path = match path.filter(|path| !path.is_empty()) {
            Some(path) => Some(
                super::local::key_path(path.as_bytes())
                    .with_context(|| format!("invalid key prefix in {text}"))?,
            ),
            None => None,
        };
        Ok(Self {
            prefix: prefix.to_owned(),
            bucket: bucket.to_owned(),
            path,
        })
    }

    /// `PREFIX://BUCKET`, without the path.
    pub(crate) fn host(&self) -> String {
        format!("{}://{}", self.prefix, self.bucket)
    }
}

/// Access keys from `SYQ_S3_ACCESS_KEY_ID`, `SYQ_S3_SECRET_ACCESS_KEY` and
/// `SYQ_S3_SESSION_TOKEN`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &"[redacted]")
            .field("secret_access_key", &"[redacted]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

impl Credentials {
    pub(crate) fn provider(&self) -> aws_credential_types::provider::SharedCredentialsProvider {
        aws_credential_types::provider::SharedCredentialsProvider::new(
            aws_credential_types::Credentials::new(
                &self.access_key_id,
                &self.secret_access_key,
                self.session_token.clone(),
                None,
                "syq-environment",
            ),
        )
    }
}

/// The access keys that `SYQ_S3_*` variables give `s3://` buckets, as a
/// command naming only `s3://` would resolve them.
pub(crate) fn default_credentials(
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Option<Credentials>> {
    Ok(resolve(&Given::default(), &[DEFAULT], env)?
        .get(DEFAULT)
        .credentials
        .clone())
}

/// The settings for one prefix.
#[derive(Clone, Debug, Default)]
pub(crate) struct Service {
    pub prefix: String,
    pub endpoint: Option<String>,
    pub region: Option<String>,
    pub profile: Option<String>,
    pub headers: Vec<Header>,
    pub write_headers: Vec<Header>,
    pub retries: Option<u32>,
    pub credentials: Option<Credentials>,
}

/// One `[PREFIX=]VALUE` entry. `PREFIX=` counts only when the text before
/// the first `=` is a valid prefix and a value follows that does not begin
/// with `=`, so that a base64 secret ending in `=` or `==` is never read as
/// a prefix and an empty value.
fn scoped(entry: &str) -> (Option<&str>, &str) {
    match entry.split_once('=') {
        Some((prefix, value)) if valid(prefix) && !value.is_empty() && !value.starts_with('=') => {
            (Some(prefix), value)
        }
        _ => (None, entry),
    }
}

/// A value of an S3 option that takes `[PREFIX=]VALUE`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Scoped(pub Option<String>, pub String);

impl std::str::FromStr for Scoped {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let (prefix, value) = scoped(text);
        if value.is_empty() {
            return Err("expected [PREFIX=]VALUE".into());
        }
        Ok(Self(prefix.map(str::to_owned), value.to_owned()))
    }
}

/// A value of `--s3-retries`: `[PREFIX=]N` with N from 0 to 100.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ScopedRetries(pub Scoped);

impl std::str::FromStr for ScopedRetries {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let scoped: Scoped = text.parse()?;
        retries(&scoped.1)?;
        Ok(Self(scoped))
    }
}

fn retries(value: &str) -> std::result::Result<u32, String> {
    match value.parse::<u32>() {
        Ok(n) if n <= 100 => Ok(n),
        _ => Err(format!("{value} is not a retry count from 0 to 100")),
    }
}

/// A value of `--s3-header` or `--s3-write-header`: `[PREFIX=]NAME: VALUE`.
/// A header name cannot contain `=`, so the text before an `=` that belongs
/// to the header always holds its colon and is never a prefix.
#[derive(Clone, Debug)]
pub(crate) struct ScopedHeader(pub Option<String>, pub Header);

impl std::str::FromStr for ScopedHeader {
    type Err = String;
    fn from_str(text: &str) -> std::result::Result<Self, Self::Err> {
        let (prefix, header) = scoped(text);
        Ok(Self(prefix.map(str::to_owned), header.parse()?))
    }
}

/// The settings given on the command line.
#[derive(Clone, Debug, Default)]
pub(crate) struct Given {
    pub endpoint: Vec<Scoped>,
    pub region: Vec<Scoped>,
    pub profile: Vec<Scoped>,
    pub retries: Vec<ScopedRetries>,
    pub headers: Vec<ScopedHeader>,
    pub write_headers: Vec<ScopedHeader>,
}

/// Where a setting came from, for messages.
#[derive(Clone, Copy)]
enum Source {
    Option(&'static str),
    Variable(&'static str),
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Option(name) => write!(f, "--{name}"),
            Self::Variable(name) => f.write_str(name),
        }
    }
}

/// Entries of one setting, from one source.
struct Entries<'a> {
    source: Source,
    entries: Vec<(Option<&'a str>, &'a str)>,
}

fn variable(env: &dyn Fn(&str) -> Option<OsString>, name: &str) -> Result<Option<String>> {
    env(name)
        .map(|value| {
            value
                .into_string()
                .map_err(|_| anyhow::anyhow!("{name} must be UTF-8"))
        })
        .transpose()
}

/// The `[PREFIX=]VALUE` entries of a variable, separated by `|`.
fn variable_entries(text: &str) -> Vec<(Option<&str>, &str)> {
    text.split('|')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(scoped)
        .collect()
}

/// What the settings resolve to for the prefixes a command uses.
#[derive(Debug)]
pub(crate) struct Resolved {
    pub services: Vec<Service>,
}

impl Resolved {
    pub(crate) fn get(&self, prefix: &str) -> &Service {
        self.services
            .iter()
            .find(|service| service.prefix == prefix)
            .expect("a resolved prefix")
    }
}

/// A copy signed elsewhere receives all private settings over its signing
/// channel. Only the retry counts are part of the delegated command.
pub(super) fn delegated(given: &Given, prefixes: &[&str]) -> Result<Resolved> {
    let services = prefixes
        .iter()
        .map(|&prefix| {
            let retries = given
                .retries
                .iter()
                .find(|ScopedRetries(Scoped(name, _))| {
                    name.as_deref()
                        .map_or(prefixes.len() == 1, |name| name == prefix)
                })
                .map(|ScopedRetries(Scoped(_, count))| count.parse::<u32>())
                .transpose()?;
            anyhow::Ok(Service {
                prefix: prefix.to_owned(),
                retries,
                ..Service::default()
            })
        })
        .collect::<Result<_>>()?;
    Ok(Resolved { services })
}

/// Resolve the settings of each prefix in `prefixes`, the distinct prefixes
/// a command names. For each prefix, a value comes from the first of:
///
/// 1. an option naming the prefix, such as `--s3-endpoint r2=URL`;
/// 2. an option without a prefix, when the command names one prefix;
/// 3. an entry naming the prefix in a variable, such as
///    `SYQ_S3_ENDPOINT=r2=URL`;
/// 4. a variable entry without a prefix, for `s3` or when the command
///    names one prefix.
///
/// Variables may name prefixes the command does not use, since a shell can
/// set them for many commands. Options may not.
pub(crate) fn resolve(
    given: &Given,
    prefixes: &[&str],
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Resolved> {
    debug_assert!(!prefixes.is_empty());
    let single = prefixes.len() == 1;
    fn multiple<'a>(name: &'static str, values: &'a [Scoped]) -> Entries<'a> {
        Entries {
            source: Source::Option(name),
            entries: values
                .iter()
                .map(|Scoped(prefix, value)| (prefix.as_deref(), value.as_str()))
                .collect(),
        }
    }
    fn header_options<'a>(
        name: &'static str,
        values: &'a [ScopedHeader],
    ) -> (Source, Vec<(Option<&'a str>, Header)>) {
        (
            Source::Option(name),
            values
                .iter()
                .map(|ScopedHeader(prefix, header)| (prefix.as_deref(), header.clone()))
                .collect(),
        )
    }
    let retries_given: Vec<Scoped> = given.retries.iter().map(|r| r.0.clone()).collect();
    let options = [
        multiple("s3-endpoint", &given.endpoint),
        multiple("s3-region", &given.region),
        multiple("s3-profile", &given.profile),
        multiple("s3-retries", &retries_given),
    ];
    let header_options = [
        header_options("s3-header", &given.headers),
        header_options("s3-write-header", &given.write_headers),
    ];
    // Options must name prefixes the command uses, and without a prefix
    // they must be unambiguous.
    for Entries { source, entries } in &options {
        check_option_prefixes(*source, entries.iter().map(|(prefix, _)| *prefix), prefixes)?;
    }
    for (source, entries) in &header_options {
        check_option_prefixes(*source, entries.iter().map(|(prefix, _)| *prefix), prefixes)?;
    }

    let variables = [
        "SYQ_S3_ENDPOINT",
        "SYQ_S3_REGION",
        "SYQ_S3_PROFILE",
        "SYQ_S3_RETRIES",
        "SYQ_S3_ACCESS_KEY_ID",
        "SYQ_S3_SECRET_ACCESS_KEY",
        "SYQ_S3_SESSION_TOKEN",
    ]
    .map(|name| variable(env, name).map(|value| (name, value)));
    let variables = variables.into_iter().collect::<Result<Vec<_>>>()?;
    let header_variables = ["SYQ_S3_HEADER", "SYQ_S3_WRITE_HEADER"]
        .map(|name| variable(env, name).map(|value| (name, value)))
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let variable_lists: Vec<Entries> = variables
        .iter()
        .map(|(name, value)| Entries {
            source: Source::Variable(name),
            entries: value.as_deref().map(variable_entries).unwrap_or_default(),
        })
        .collect();
    let mut header_variable_entries = Vec::new();
    for (name, value) in &header_variables {
        let mut headers = Vec::new();
        for (prefix, text) in value.as_deref().map(variable_entries).unwrap_or_default() {
            // Validate only what this command uses; another command's
            // headers are that command's business.
            let used = match prefix {
                Some(prefix) => prefixes.contains(&prefix),
                None => single || prefixes.contains(&DEFAULT),
            };
            if used {
                // Header values can be secrets, such as encryption keys.
                let header = text.parse::<Header>().map_err(|error| {
                    let header_name = text.split_once(':').map_or("", |(name, _)| name.trim());
                    anyhow::anyhow!("{name}: header {header_name:?}: {error}")
                })?;
                headers.push((prefix, header));
            }
        }
        header_variable_entries.push((Source::Variable(name), headers));
    }

    let mut services = Vec::new();
    for &prefix in prefixes {
        let pick = |option: &Entries, variable: &Entries| -> Result<Option<String>> {
            for (entries, unscoped) in [(option, single), (variable, single || prefix == DEFAULT)] {
                for scope in [Some(prefix), None] {
                    if scope.is_none() && !unscoped {
                        continue;
                    }
                    let mut found: Option<&str> = None;
                    for (entry_prefix, value) in &entries.entries {
                        if *entry_prefix != scope {
                            continue;
                        }
                        match found {
                            Some(previous) if previous != *value => {
                                bail!(
                                "{} gives {} two different values{}; give each prefix one value",
                                entries.source,
                                describe(scope),
                                if scope.is_some() { "" } else { " without a prefix" }
                            )
                            }
                            _ => found = Some(value),
                        }
                    }
                    if let Some(value) = found {
                        return Ok(Some(value.to_owned()));
                    }
                }
            }
            Ok(None)
        };
        let [endpoint, region, profile, retries_option] = &options;
        let [endpoint_variable, region_variable, profile_variable, retries_variable, key_variable, secret_variable, token_variable] =
            &variable_lists[..]
        else {
            unreachable!("seven variables")
        };
        let endpoint = pick(endpoint, endpoint_variable)?;
        if let Some(endpoint) = &endpoint {
            super::validate_endpoint(endpoint)
                .with_context(|| format!("S3 endpoint for {prefix}://"))?;
        }
        let region = pick(region, region_variable)?;
        let profile = pick(profile, profile_variable)?;
        let retries = pick(retries_option, retries_variable)?
            .map(|value| retries(&value).map_err(|error| anyhow::anyhow!("{error}")))
            .transpose()?;
        let none = Entries {
            source: Source::Variable(""),
            entries: Vec::new(),
        };
        let access_key_id = pick(&none, key_variable)?;
        let secret_access_key = pick(&none, secret_variable)?;
        let session_token = pick(&none, token_variable)?;
        let credentials = match (access_key_id, secret_access_key) {
            (Some(access_key_id), Some(secret_access_key)) => Some(Credentials {
                access_key_id,
                secret_access_key,
                session_token,
            }),
            (None, None) => {
                anyhow::ensure!(
                    session_token.is_none(),
                    "SYQ_S3_SESSION_TOKEN gives {} a session token without SYQ_S3_ACCESS_KEY_ID and SYQ_S3_SECRET_ACCESS_KEY",
                    describe(Some(prefix))
                );
                None
            }
            (Some(_), None) => bail!(
                "SYQ_S3_ACCESS_KEY_ID gives {} an access key, but SYQ_S3_SECRET_ACCESS_KEY has no secret for it",
                describe(Some(prefix))
            ),
            (None, Some(_)) => bail!(
                "SYQ_S3_SECRET_ACCESS_KEY gives {} a secret, but SYQ_S3_ACCESS_KEY_ID has no access key for it",
                describe(Some(prefix))
            ),
        };
        let headers_for = |index: usize| {
            let (_, variable) = &header_variable_entries[index];
            let (_, option) = &header_options[index];
            // Later headers replace earlier ones of the same name: options
            // over variables, and a header naming the prefix over one that
            // does not.
            let mut headers = Vec::new();
            for (entries, unscoped) in [(variable, single || prefix == DEFAULT), (option, single)] {
                for scope in [None, Some(prefix)] {
                    if scope.is_none() && !unscoped {
                        continue;
                    }
                    headers.extend(
                        entries
                            .iter()
                            .filter(|(entry_prefix, _)| *entry_prefix == scope)
                            .map(|(_, header)| header.clone()),
                    );
                }
            }
            headers
        };
        let headers = headers_for(0);
        let write_headers = headers_for(1);
        let service = Service {
            prefix: prefix.to_owned(),
            endpoint,
            region,
            profile,
            headers,
            write_headers,
            retries,
            credentials,
        };
        if prefix != DEFAULT {
            check_configured(&service)?;
        }
        services.push(service);
    }
    Ok(Resolved { services })
}

fn describe(scope: Option<&str>) -> String {
    match scope {
        Some(prefix) => format!("{prefix}://"),
        None => "the default".into(),
    }
}

fn check_option_prefixes<'a>(
    source: Source,
    scopes: impl Iterator<Item = Option<&'a str>>,
    prefixes: &[&str],
) -> Result<()> {
    for scope in scopes {
        match scope {
            Some(scope) if !prefixes.contains(&scope) => bail!(
                "{source} {scope}=...: this command uses no {scope}:// bucket; it uses {}",
                prefixes
                    .iter()
                    .map(|p| format!("{p}://"))
                    .collect::<Vec<_>>()
                    .join(" and ")
            ),
            None if prefixes.len() > 1 => bail!(
                "{source} without a prefix is ambiguous between {}; write it as {}",
                prefixes
                    .iter()
                    .map(|p| format!("{p}://"))
                    .collect::<Vec<_>>()
                    .join(" and "),
                prefixes
                    .iter()
                    .map(|p| format!("{source} {p}=..."))
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
            _ => {}
        }
    }
    Ok(())
}

/// A prefix other than `s3` uses only its own settings, so it needs at
/// least credentials, which come from access keys or a profile.
fn check_configured(service: &Service) -> Result<()> {
    let prefix = &service.prefix;
    if service.credentials.is_some() || service.profile.is_some() {
        return Ok(());
    }
    let configured = service.endpoint.is_some()
        || service.region.is_some()
        || service.retries.is_some()
        || !service.headers.is_empty()
        || !service.write_headers.is_empty();
    bail!(
        "{prefix}://BUCKET {}. Set its credentials and endpoint, for example\n  \
         SYQ_S3_ACCESS_KEY_ID={prefix}=KEY_ID\n  \
         SYQ_S3_SECRET_ACCESS_KEY={prefix}=SECRET\n  \
         SYQ_S3_ENDPOINT={prefix}=https://storage.example.com\n\
         or select an AWS profile with --s3-profile {prefix}=NAME (or SYQ_S3_PROFILE={prefix}=NAME). \
         Use s3:// for buckets that your AWS configuration reaches",
        if configured {
            "has settings but no credentials"
        } else {
            "names a storage service that is not configured"
        }
    )
}

#[cfg(test)]
mod tests;
