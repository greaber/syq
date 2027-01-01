//! Google Cloud Storage's own form of a request that must create its object, or
//! replace a certain version of it only.
//!
//! It accepts the condition that other services take for a new object (`If-None-Match:
//! *`), but replaces one that is there all the same. It keeps its own condition,
//! [`IF_GENERATION`]. A request with that can have no `x-amz-` header, so they are all
//! translated, and the request is signed the way Google signs, with the same access key.
//! Another machine that signs for a copy does that in a link, which covers all of these
//! headers. Google refuses such a request if one is missing, other or not covered.
//!
//! Only the request that completes an upload in parts does not keep it either: see
//! [`super::multipart`].
use super::authorization::Unsigned;
use super::client;
use crate::delegation::hex;
use anyhow::{bail, Context, Result};
use aws_credential_types::Credentials;
use aws_lc_rs::hmac;
use aws_runtime::auth::sigv4::SigV4AuthScheme;
use aws_sdk_s3::{
    config::ConfigBag, error::SdkError, operation::head_object::HeadObjectError, Client,
};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        auth::{AuthScheme, AuthSchemeEndpointConfig, AuthSchemeId, Sign},
        identity::{Identity, SharedIdentityResolver},
        interceptors::{context::BeforeDeserializationInterceptorContextRef, Intercept},
        orchestrator::HttpRequest,
        runtime_components::{GetIdentityResolver, RuntimeComponents},
    },
    http::Headers,
};
use aws_smithy_types::{date_time::Format, DateTime};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, Mutex},
};

/// The version that an object must have, or 0 for one that must be new.
pub(super) const IF_GENERATION: &str = "x-goog-if-generation-match";

/// Signs as other services ask for, except for writes with a condition.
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
        let has = |name: &str| request.headers().contains_key(name);
        if writes && (has("if-none-match") || has(IF_GENERATION)) {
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

/// What a header for S3 is in a request whose condition Google keeps.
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

/// Turn the headers of a request for S3 into those of one whose condition Google keeps.
fn translate_headers(headers: &mut Headers) -> Result<()> {
    let theirs = headers.iter().filter(|(name, _)| is_for_s3(name));
    let theirs: Vec<(String, String)> = theirs.map(|(n, v)| (n.into(), v.into())).collect();
    for (name, _) in &theirs {
        headers.remove(name.as_str());
    }
    for (name, value) in theirs.iter().flat_map(|(n, v)| translated(n, v)) {
        headers.try_insert(name, value)?;
    }
    Ok(())
}

/// Turn a signed `request` with a condition into one whose condition Google keeps.
fn translate(request: &mut HttpRequest, credentials: &Credentials) -> Result<()> {
    let (address, query) = request.uri().split_once('?').unwrap_or((request.uri(), ""));
    // A name that the SDK gives the operation. Any other query is of a request that
    // Google would do without regard to the condition.
    let writes_object = query.is_empty() || query.starts_with("x-id=") && !query.contains('&');
    let condition = request.headers().get("if-none-match");
    if request.method() != "PUT" || !writes_object || condition.is_some_and(|tag| tag != "*") {
        bail!("Google Cloud Storage keeps no condition for this request");
    }
    let address = address.to_owned();
    let (scheme, rest) = address.split_once("://").context("no scheme")?;
    let (host, _) = rest.split_once('/').context("no path")?;
    let path = &rest[host.len()..];
    let default = if scheme == "https" { ":443" } else { ":80" };
    let host = host.strip_suffix(default).unwrap_or(host);
    request.set_uri(address.as_str())?;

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
    let authorization = sign(path, &covered, &time, region, credentials)?;
    headers.try_insert("authorization", authorization)?;
    Ok(())
}

/// The `authorization` of a PUT with these `headers`.
fn sign(
    path: &str,
    headers: &BTreeMap<&str, &str>,
    time: &str,
    region: &str,
    credentials: &Credentials,
) -> Result<String> {
    let contents = headers.get("x-goog-content-sha256");
    let contents = contents.context("no word about the contents")?;
    let scope = scope(time, region)?;
    let signature = signature((path, ""), headers, contents, time, &scope, credentials)?;
    let (id, names) = (credentials.access_key_id(), names(headers));
    Ok(format!(
        "{ALGORITHM} Credential={id}/{scope}, SignedHeaders={names}, Signature={signature}"
    ))
}

/// Whether Google keeps the condition of a `request` only in its own form.
pub(super) fn has_condition(request: &Unsigned) -> bool {
    let has = |name| request.headers.contains_key(name);
    request.method == "PUT"
        && request.query.is_empty()
        && (has("if-none-match") || has(IF_GENERATION))
}

/// Make a `request` that [has a condition](has_condition) fit the [`link`] to send it to.
pub(super) fn send_to_link(request: &mut HttpRequest) -> Result<()> {
    // The link says that it does not cover the contents.
    request.headers_mut().remove("x-amz-content-sha256");
    translate_headers(request.headers_mut())
}

/// The `address` of a `request` that [has a condition](has_condition), signed with its
/// headers. It lasts for a number of seconds from `now`.
pub(super) fn link(
    address: &str,
    request: &Unsigned,
    (now, lasts): (u64, u64),
    region: &str,
    credentials: &Credentials,
) -> Result<String> {
    let new = request.headers.get("if-none-match");
    anyhow::ensure!(
        new.is_none_or(|tag| tag == "*"),
        "Google Cloud Storage keeps no condition for this request"
    );
    let url = url::Url::parse(address)?;
    let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
    // Only this is as it will be sent: the parser would resolve dots in a key.
    let after = address.split_once("://").context("no scheme")?.1;
    let path = &after[after.find('/').context("no path")?..];

    let mut headers = BTreeMap::new();
    for (name, value) in request.headers.iter().flat_map(|(n, v)| translated(n, v)) {
        // Only one of them would be signed, perhaps not the one that was checked.
        if let Some(other) = headers.insert(name.clone(), value) {
            bail!("two headers of a request mean {name}, one of them {other:?}");
        }
    }
    let covered = headers.iter().map(|(n, v)| (n.as_str(), v.as_str()));
    let mut covered: BTreeMap<&str, &str> = covered.collect();
    covered.insert("host", host);

    let time = DateTime::from_secs(i64::try_from(now)?);
    let time = time.fmt(Format::DateTime)?.replace(['-', ':'], "");
    let scope = scope(&time, region)?;
    let id = credentials.access_key_id();
    // In the order of their names, as they have to be signed.
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("X-Goog-Algorithm", ALGORITHM)
        .append_pair("X-Goog-Credential", &format!("{id}/{scope}"))
        .append_pair("X-Goog-Date", &time)
        .append_pair("X-Goog-Expires", &lasts.to_string())
        .append_pair("X-Goog-SignedHeaders", &names(&covered))
        .finish();
    let contents = "UNSIGNED-PAYLOAD";
    let signature = signature(
        (path, &query),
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

/// The signature of a PUT to `path` with a `query` and these `headers`. See
/// <https://cloud.google.com/storage/docs/authentication/signatures>.
fn signature(
    (path, query): (&str, &str),
    headers: &BTreeMap<&str, &str>,
    contents: &str,
    time: &str,
    scope: &str,
    credentials: &Credentials,
) -> Result<String> {
    let mut canonical = format!("PUT\n{path}\n{query}\n");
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
