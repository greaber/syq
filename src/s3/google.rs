//! Google Cloud Storage's own form of a request, for one that must create its object or
//! replace a certain version of it only, and for one with a header of Google's own.
//!
//! It accepts the condition that other services take for a new object (`If-None-Match:
//! *`), but replaces one that is there all the same. It keeps its own condition,
//! [`IF_GENERATION`]. A request with that, or with any other `x-goog-` header that the
//! user gives, can have no `x-amz-` header. So they are all translated, and the request is
//! signed the way Google signs, with the same access key. Google answers as it does to
//! requests for S3, but for the names of some more headers ([`Answers`]).
//!
//! Another machine that signs for a copy does that in a link, which covers all of these
//! headers. Google refuses such a request if one is missing, other or not covered.
//!
//! Only the request that completes an upload in parts does not keep it either: see
//! [`super::multipart`].
use super::authorization::Unsigned;
use super::client;
use crate::delegation::hex;
use anyhow::{Context, Result};
use aws_credential_types::Credentials;
use aws_lc_rs::hmac;
use aws_runtime::auth::sigv4::SigV4AuthScheme;
use aws_sdk_s3::{
    config::ConfigBag,
    error::SdkError,
    operation::head_object::{HeadObjectError, HeadObjectOutput},
    Client,
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        auth::{AuthScheme, AuthSchemeEndpointConfig, AuthSchemeId, Sign},
        identity::{Identity, SharedIdentityResolver},
        interceptors::{
            context::{
                BeforeDeserializationInterceptorContextMut,
                BeforeDeserializationInterceptorContextRef, BeforeTransmitInterceptorContextRef,
            },
            Intercept,
        },
        orchestrator::HttpRequest,
        runtime_components::{GetIdentityResolver, RuntimeComponents},
    },
    http::{Headers, NonUtf8HeaderHandling},
};
use aws_smithy_types::{
    config_bag::{Storable, StoreReplace},
    date_time::Format,
    DateTime,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    num::NonZeroU64,
    sync::{Arc, Mutex},
};

/// The version that an object must have, or 0 for one that must be new.
pub(super) const IF_GENERATION: &str = "x-goog-if-generation-match";

/// Whether the name of a header is Google's own. It takes none of these beside those of S3.
pub(super) fn is_own(name: &str) -> bool {
    name.starts_with("x-goog-")
}

/// Signs as other services ask for, except for what needs Google's own form.
#[derive(Debug, Default)]
pub(super) struct Signing(SigV4AuthScheme);
impl AuthScheme for Signing {
    fn scheme_id(&self) -> AuthSchemeId {
        self.0.scheme_id()
    }
    fn identity_resolver(&self, all: &dyn GetIdentityResolver) -> Option<SharedIdentityResolver> {
        self.0.identity_resolver(all)
    }
    fn signer(&self) -> &dyn Sign {
        self
    }
}
impl Sign for Signing {
    fn sign_http_request(
        &self,
        request: &mut HttpRequest,
        identity: &Identity,
        endpoint: AuthSchemeEndpointConfig<'_>,
        components: &RuntimeComponents,
        config: &ConfigBag,
    ) -> Result<(), BoxError> {
        // Its signature also tells the region and the time, for which the SDK
        // allows for a clock that is wrong.
        let signer = self.0.signer();
        signer.sign_http_request(request, identity, endpoint, components, config)?;
        let writes = matches!(request.method(), "PUT" | "POST");
        let new = request.headers().contains_key("if-none-match");
        let own = request.headers().iter().any(|(name, _)| is_own(name));
        if writes && new || own {
            let credentials = identity.data::<Credentials>().context("no access key")?;
            translate(request, credentials)?;
        }
        Ok(())
    }
}

/// What Google calls an `x-amz-` header, without the prefix that it has there. It
/// ignores all others in a request of the other kind.
fn is_shared(name: &str) -> bool {
    name.starts_with("meta-")
        || matches!(
            name,
            "acl"
                | "content-sha256"
                | "copy-source"
                | "copy-source-if-match"
                | "metadata-directive"
                | "storage-class"
        )
}

/// What a header for S3 is in Google's own form.
fn translated(name: &str, value: &str) -> Vec<(String, String)> {
    let own = |name: &str, value: &str| (format!("x-goog-{name}"), value.to_owned());
    if name == "if-none-match" {
        return vec![(IF_GENERATION.into(), "0".into())];
    }
    let Some(name) = name.strip_prefix("x-amz-") else {
        return vec![(name.into(), value.into())];
    };
    if !is_shared(name) {
        return Vec::new();
    }
    match value.split_once("?versionId=") {
        Some((source, generation)) if name == "copy-source" => {
            vec![own(name, source), own("copy-source-generation", generation)]
        }
        _ => vec![own(name, value)],
    }
}

fn is_for_s3(name: &str) -> bool {
    name.starts_with("x-amz-") || name == "if-none-match"
}

/// The `headers` of a request for S3 in Google's own form. What the user has set with a
/// header of Google's own goes before the same setting for S3.
fn own_form<'a>(
    headers: impl Iterator<Item = (&'a str, &'a str)>,
) -> Result<BTreeMap<String, String>> {
    let (own, others): (Vec<_>, Vec<_>) = headers.partition(|(name, _)| is_own(name));
    let own = own.into_iter().map(|(n, v)| (n.to_owned(), v.to_owned()));
    let mut form: BTreeMap<String, String> = own.collect();
    for (name, value) in others.into_iter().flat_map(|(n, v)| translated(n, v)) {
        // Only one would be signed, perhaps not the one that was checked.
        let decides = name == IF_GENERATION || name.starts_with("x-goog-copy-source");
        anyhow::ensure!(
            !decides || !form.contains_key(&name),
            "two headers of a request mean {name}"
        );
        form.entry(name).or_insert(value);
    }
    Ok(form)
}

/// Turn the headers of a request for S3 into those of Google's own form.
fn translate_headers(headers: &mut Headers) -> Result<()> {
    let form = own_form(headers.iter())?;
    let theirs = headers.iter().filter(|(name, _)| is_for_s3(name));
    let theirs: Vec<String> = theirs.map(|(name, _)| name.into()).collect();
    for name in theirs {
        headers.remove(name);
    }
    for (name, value) in form.into_iter().filter(|(name, _)| is_own(name)) {
        headers.try_insert(name, value)?;
    }
    Ok(())
}

/// Refuse headers for S3 that the user has given and Google would not apply. It ignores
/// some, and stores an object without the key that was to encrypt it. Beside one of
/// Google's own, syq would leave out the others that it has no name for. Later `headers`
/// take the place of earlier ones.
pub(super) fn check_headers<'a>(headers: impl Iterator<Item = &'a super::Header>) -> Result<()> {
    let headers = headers.map(|super::Header(name, value)| (name.as_str(), value.as_str()));
    let headers: BTreeMap<_, _> = headers.collect();
    let own = headers.keys().any(|name| is_own(name));
    for (name, value) in headers {
        let lost = name.strip_prefix("x-amz-").is_some_and(|name| match name {
            // Google does this to all objects.
            "server-side-encryption" => value != "AES256",
            "tagging" | "website-redirect-location" | "object-lock-legal-hold" => true,
            _ if name.starts_with("grant-") => true,
            _ if name.starts_with("server-side-encryption-") => true,
            _ => own && !is_shared(name),
        });
        anyhow::ensure!(
            !lost,
            "Google Cloud Storage would not apply the header {name}; use its own, which start with x-goog-"
        );
    }
    Ok(())
}

/// Google would do what has a `query` without regard to the condition.
fn check_condition(new: Option<&str>, generation: bool, writes_object: bool) -> Result<()> {
    anyhow::ensure!(
        writes_object || new.is_none() && !generation,
        "Google Cloud Storage keeps no condition for this request"
    );
    anyhow::ensure!(
        new.is_none_or(|tag| tag == "*"),
        "Google Cloud Storage keeps no such condition"
    );
    Ok(())
}

/// The fields of a `query` as they have to be signed.
fn canonical(query: &str) -> Result<String> {
    let strict = |text: &str| -> Result<String> {
        let text = percent_encoding::percent_decode_str(text).decode_utf8()?;
        Ok(percent_encoding::utf8_percent_encode(&text, QUERY).to_string())
    };
    let fields = query.split('&').filter(|field| !field.is_empty());
    let fields = fields.map(|field| {
        let (name, value) = field.split_once('=').unwrap_or((field, ""));
        Ok(format!("{}={}", strict(name)?, strict(value)?))
    });
    let mut fields = fields.collect::<Result<Vec<_>>>()?;
    fields.sort_unstable();
    Ok(fields.join("&"))
}
const QUERY: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Turn a signed `request` into Google's own form.
fn translate(request: &mut HttpRequest, credentials: &Credentials) -> Result<()> {
    let (address, query) = request.uri().split_once('?').unwrap_or((request.uri(), ""));
    // Without a name that the SDK gives the operation.
    let fields = query.split('&').filter(|field| !field.starts_with("x-id="));
    let (address, query) = (address.to_owned(), fields.collect::<Vec<_>>().join("&"));
    let method = request.method().to_owned();
    let headers = request.headers();
    check_condition(
        headers.get("if-none-match"),
        headers.contains_key(IF_GENERATION),
        method == "PUT" && query.is_empty(),
    )?;
    let (scheme, rest) = address.split_once("://").context("no scheme")?;
    let (host, _) = rest.split_once('/').context("no path")?;
    let path = &rest[host.len()..];
    let default = if scheme == "https" { ":443" } else { ":80" };
    let host = host.strip_suffix(default).unwrap_or(host);
    request.set_uri(match query.as_str() {
        "" => address.clone(),
        query => format!("{address}?{query}"),
    })?;
    let query = canonical(&query)?;

    let headers = request.headers_mut();
    let signed = headers.remove("authorization").context("not signed")?;
    let time = headers.remove("x-amz-date").context("no time")?;
    // `... Credential=ID/DATE/REGION/s3/aws4_request, ...`
    let scope = signed.split(", ").next().unwrap_or_default();
    let region = scope.rsplit('/').nth(2).context("no region")?;

    translate_headers(headers)?;
    headers.try_insert("x-goog-date", time.clone())?;

    // Something on the way may change these.
    let covered = headers
        .iter()
        .filter(|(name, _)| !matches!(*name, "user-agent" | "transfer-encoding"));
    let mut covered: BTreeMap<&str, &str> = covered.collect();
    covered.insert("host", host);
    let target = (method.as_str(), path, query.as_str());
    let authorization = sign(target, &covered, &time, region, credentials)?;
    headers.try_insert("authorization", authorization)?;
    Ok(())
}

/// The `authorization` of a request with this method, path and query, and these `headers`.
fn sign(
    target: (&str, &str, &str),
    headers: &BTreeMap<&str, &str>,
    time: &str,
    region: &str,
    credentials: &Credentials,
) -> Result<String> {
    let contents = headers.get("x-goog-content-sha256");
    let contents = contents.context("no word about the contents")?;
    let scope = scope(time, region)?;
    let signature = signature(target, headers, contents, time, &scope, credentials)?;
    let (id, names) = (credentials.access_key_id(), names(headers));
    Ok(format!(
        "{ALGORITHM} Credential={id}/{scope}, SignedHeaders={names}, Signature={signature}"
    ))
}

/// Whether a `request` has to have Google's own form.
pub(super) fn needs_own_form(request: &Unsigned) -> bool {
    let new = request.headers.contains_key("if-none-match");
    let creates = request.method == "PUT" && request.query.is_empty();
    creates && new || request.headers.keys().any(|name| is_own(name))
}

/// Make a `request` that [needs Google's own form](needs_own_form) fit the [`link`] to send
/// it to.
pub(super) fn send_to_link(request: &mut HttpRequest) -> Result<()> {
    // The link says that it does not cover the contents.
    request.headers_mut().remove("x-amz-content-sha256");
    translate_headers(request.headers_mut())
}

/// The `address` of a `request` that [needs Google's own form](needs_own_form), signed with
/// its headers and its query, which takes the place of that in `address`. It lasts for a
/// number of seconds from `now`.
pub(super) fn link(
    address: &str,
    request: &Unsigned,
    (now, lasts): (u64, u64),
    region: &str,
    credentials: &Credentials,
) -> Result<String> {
    check_condition(
        request.headers.get("if-none-match").map(String::as_str),
        request.headers.contains_key(IF_GENERATION),
        request.method == "PUT" && request.query.is_empty(),
    )?;
    let address = address.split('?').next().unwrap_or_default();
    let url = url::Url::parse(address)?;
    let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
    // Only this is as it will be sent: the parser would resolve dots in a key.
    let after = address.split_once("://").context("no scheme")?.1;
    let path = &after[after.find('/').context("no path")?..];

    let headers = request.headers.iter();
    let headers = own_form(headers.map(|(n, v)| (n.as_str(), v.as_str())))?;
    let covered = headers.iter().map(|(n, v)| (n.as_str(), v.as_str()));
    let mut covered: BTreeMap<&str, &str> = covered.collect();
    covered.insert("host", host);

    let time = DateTime::from_secs(i64::try_from(now)?);
    let time = time.fmt(Format::DateTime)?.replace(['-', ':'], "");
    let scope = scope(&time, region)?;
    let id = credentials.access_key_id();
    let (credential, lasts, names) = (format!("{id}/{scope}"), lasts.to_string(), names(&covered));
    let fields = [
        ("X-Goog-Algorithm", ALGORITHM),
        ("X-Goog-Credential", &credential),
        ("X-Goog-Date", &time),
        ("X-Goog-Expires", &lasts),
        ("X-Goog-SignedHeaders", &names),
    ];
    let asked = request.query.iter().map(|(n, v)| (n.as_str(), v.as_str()));
    let fields = fields.into_iter().chain(asked).map(|(name, value)| {
        let strict = |text| percent_encoding::utf8_percent_encode(text, QUERY);
        format!("{}={}", strict(name), strict(value))
    });
    let mut fields: Vec<_> = fields.collect();
    fields.sort_unstable();
    let query = fields.join("&");
    let contents = "UNSIGNED-PAYLOAD";
    let signature = signature(
        (&request.method, path, &query),
        &covered,
        contents,
        &time,
        &scope,
        credentials,
    )?;
    Ok(format!("{address}?{query}&X-Goog-Signature={signature}"))
}

const ALGORITHM: &str = "GOOG4-HMAC-SHA256";

fn scope(time: &str, region: &str) -> Result<String> {
    let date = time.get(..8).context("no date")?;
    Ok(format!("{date}/{region}/storage/goog4_request"))
}

fn names(headers: &BTreeMap<&str, &str>) -> String {
    let names: Vec<_> = headers.keys().copied().collect();
    names.join(";")
}

/// The signature of a request to `path` with a `query` and these `headers`. See
/// <https://cloud.google.com/storage/docs/authentication/signatures>.
fn signature(
    (method, path, query): (&str, &str, &str),
    headers: &BTreeMap<&str, &str>,
    contents: &str,
    time: &str,
    scope: &str,
    credentials: &Credentials,
) -> Result<String> {
    let mut canonical = format!("{method}\n{path}\n{query}\n");
    for (name, value) in headers {
        // Each run of blanks counts as one space.
        let value: Vec<_> = value.split_ascii_whitespace().collect();
        writeln!(canonical, "{name}:{}", value.join(" "))?;
    }
    write!(canonical, "\n{}\n{contents}", names(headers))?;

    let hash = hex(&Sha256::digest(canonical));
    let text = format!("{ALGORITHM}\n{time}\n{scope}\n{hash}");
    let mut key = format!("GOOG4{}", credentials.secret_access_key()).into_bytes();
    for step in scope.split('/').chain([text.as_str()]) {
        let with = hmac::Key::new(hmac::HMAC_SHA256, &key);
        key = hmac::sign(&with, step.as_bytes()).as_ref().to_vec();
    }
    Ok(hex(&key))
}

/// Whether a request names the version of its object. Only then does the answer to one for
/// S3 name it, too.
#[derive(Debug)]
struct Versioned(bool);
impl Storable for Versioned {
    type Storer = StoreReplace<Self>;
}

/// Tells each version of an object from all others, and how often that one was given
/// metadata. Only an object of Google has this. Listings show it, and the answers to
/// requests with Google's own address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Revision(NonZeroU64);
impl Revision {
    /// Google's numbers, as they are written.
    pub fn new(generation: &str, metageneration: &str) -> Self {
        let mut hasher = blake3::Hasher::new();
        for part in [generation, " ", metageneration] {
            hasher.update(part.as_bytes());
        }
        let hash = hasher.finalize();
        let bytes = *hash.as_bytes().first_chunk().unwrap();
        Self::from_bytes(bytes).unwrap_or(Self(NonZeroU64::MAX))
    }
    /// What an answer told by way of [`Answers`]: the SDK calls it when an object `expires`.
    pub fn told(expires: Option<&str>) -> Option<Self> {
        let (metageneration, generation) = expires?.strip_prefix(REVISION)?.split_once(' ')?;
        (!metageneration.is_empty()).then(|| Self::new(generation, metageneration))
    }
    /// None is for eight zeros.
    pub fn from_bytes(bytes: [u8; 8]) -> Option<Self> {
        NonZeroU64::new(u64::from_le_bytes(bytes)).map(Self)
    }
    pub fn to_bytes(this: Option<Self>) -> [u8; 8] {
        this.map_or(0, |it| it.0.get()).to_le_bytes()
    }
}
/// The header that carries it to the SDK, which has no field for it, and how that starts
/// then. The metageneration comes before the generation, and can be missing. Google sends
/// nothing under this name.
const EXPIRES: &str = "x-amz-expiration";
const REVISION: &str = "google revision ";
/// The version among them, as a write names it ([`IF_GENERATION`]).
pub(super) fn generation(head: &HeadObjectOutput) -> Option<&str> {
    let (_, generation) = head.expiration()?.strip_prefix(REVISION)?.split_once(' ')?;
    Some(generation)
}

/// Gives headers of Google's answers the names that they have for S3. It calls the class of
/// an object by its own name in any case, and others in answers to its own form.
#[derive(Clone, Copy, Debug)]
pub(super) struct Answers;
impl Intercept for Answers {
    fn name(&self) -> &'static str {
        "SyqS3GoogleAnswers"
    }
    fn read_before_signing(
        &self,
        context: &BeforeTransmitInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        config: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let query = context.request().uri().split_once('?');
        let mut fields = query.map_or("", |(_, query)| query).split('&');
        let versioned = fields.any(|field| field.starts_with("versionId="));
        config.interceptor_state().store_put(Versioned(versioned));
        Ok(())
    }
    fn modify_before_deserialization(
        &self,
        context: &mut BeforeDeserializationInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        config: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let versioned = config
            .load::<Versioned>()
            .is_some_and(|versioned| versioned.0);
        let headers = context.response_mut().headers_mut();
        let skips = matches!(
            config.load::<NonUtf8HeaderHandling>(),
            Some(NonUtf8HeaderHandling::Skip)
        );
        let unreadable = headers.iter_bytes().find(|(name, value)| {
            !skips && name.starts_with("x-goog-meta-") && std::str::from_utf8(value).is_err()
        });
        if let Some((name, _)) = unreadable {
            // Or a copy would lose it without a word.
            return Err(format!("the Metadata of the object has an unreadable {name}").into());
        }
        let mut named = Vec::new();
        if let Some(generation) = headers.get("x-goog-generation") {
            let count = headers.get("x-goog-metageneration").unwrap_or_default();
            named.push((EXPIRES.into(), format!("{REVISION}{count} {generation}")));
        }
        for (name, value) in headers.iter() {
            if let Some(name) = name.strip_prefix("x-goog-meta-") {
                named.push((format!("x-amz-meta-{name}"), value.to_owned()));
            } else if name == "x-goog-storage-class" {
                named.push(("x-amz-storage-class".into(), value.to_owned()));
            } else if name == "x-goog-generation" && versioned {
                named.push(("x-amz-version-id".into(), value.to_owned()));
            } else if name == "x-goog-hash" {
                let sums = value
                    .split(',')
                    .filter_map(|sum| sum.trim().strip_prefix("crc32c="));
                named.extend(sums.map(|sum| ("x-amz-checksum-crc32c".into(), sum.to_owned())));
            }
        }
        for (name, value) in named {
            if !headers.contains_key(name.as_str()) {
                headers.try_insert(name, value)?;
            }
        }
        Ok(())
    }
}

/// What Google says of an object in headers of its own.
#[derive(Clone, Debug, Default)]
pub(super) struct Found {
    pub etag: Option<String>,
    /// Which version of the object it is.
    pub generation: Option<String>,
    pub class: Option<String>,
}

/// Learns it from the answer to a request.
#[derive(Clone, Debug, Default)]
pub(super) struct Look(Arc<Mutex<Found>>);
impl Intercept for Look {
    fn name(&self) -> &'static str {
        "SyqS3Google"
    }
    fn read_after_transmit(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let said = |name| context.response().headers().get(name).map(str::to_owned);
        *self.0.lock().unwrap() = Found {
            etag: said("etag"),
            generation: said("x-goog-generation"),
            class: said("x-goog-storage-class"),
        };
        Ok(())
    }
}

impl Look {
    pub fn found(self) -> Found {
        self.0.lock().unwrap().clone()
    }
}

/// What the object `key` is, or a `version` of it.
pub(super) async fn find(
    client: &Client,
    bucket: &str,
    key: &str,
    version: Option<String>,
) -> Result<Found, SdkError<HeadObjectError>> {
    let look = Look::default();
    let head = client.head_object().bucket(bucket).key(key);
    let head = head.set_version_id(version).customize();
    head.interceptor(look.clone()).send().await?;
    Ok(look.found())
}

/// The version of an object, if it still has `etag`.
pub(super) async fn version(
    client: &Client,
    bucket: &str,
    key: &str,
    etag: &str,
) -> Result<String> {
    let found = find(client, bucket, key, None).await;
    let found = found.map_err(|error| client::request_error("S3 HEAD", error))?;
    if found.etag.as_deref() != Some(etag) {
        return Err(client::source_changed("S3 server-side copy"));
    }
    let generation = found.generation;
    generation.context("Google Cloud Storage omitted the object's generation")
}

#[cfg(test)]
mod tests;
