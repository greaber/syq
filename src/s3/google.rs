//! Google Cloud Storage's own form of a request that must create its object.
//!
//! It accepts the condition that other services take for that (`If-None-Match: *`),
//! but replaces an object that is there all the same. It keeps its own condition,
//! `x-goog-if-generation-match: 0`. A request with that can have no `x-amz-` header,
//! so they are all translated, and the request is signed the way Google signs, with
//! the same access key.
//!
//! Only the request that completes an upload in parts does not keep it either: see
//! [`super::multipart`].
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
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, Mutex},
};

/// Signs as other services ask for, except for what must create its object.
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
        if writes && request.headers().contains_key("if-none-match") {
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
            "acl" | "copy-source" | "copy-source-if-match" | "metadata-directive" | "storage-class"
        )
}

/// Turn a signed `request` to create an object into one that Google keeps to.
fn translate(request: &mut HttpRequest, credentials: &Credentials) -> Result<()> {
    let (address, query) = request.uri().split_once('?').unwrap_or((request.uri(), ""));
    // A name that the SDK gives the operation. Any other query is of a request that
    // Google would do without regard to the condition.
    if request.method() != "PUT" || !(query.is_empty() || query.starts_with("x-id=")) {
        bail!("Google Cloud Storage has no form of this request that replaces nothing");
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

    headers.remove("if-none-match");
    let theirs: Vec<(String, String)> = headers
        .iter()
        .filter_map(|(name, value)| Some((name.strip_prefix("x-amz-")?.into(), value.into())))
        .collect();
    for (name, value) in theirs {
        headers.remove(format!("x-amz-{name}"));
        if !is_shared(&name) {
            continue;
        }
        let version = value.split_once("?versionId=");
        if let Some((source, generation)) = version.filter(|_| name == "copy-source") {
            headers.try_insert("x-goog-copy-source", source.to_owned())?;
            headers.try_insert("x-goog-copy-source-generation", generation.to_owned())?;
        } else {
            headers.try_insert(format!("x-goog-{name}"), value)?;
        }
    }
    headers.insert("x-goog-if-generation-match", "0");
    headers.insert("x-goog-content-sha256", UNSIGNED);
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

/// TLS protects the contents, as in all of syq's requests.
const UNSIGNED: &str = "UNSIGNED-PAYLOAD";

/// The `authorization` of a PUT with these `headers`. See
/// <https://cloud.google.com/storage/docs/authentication/signatures>.
fn sign(
    path: &str,
    headers: &BTreeMap<&str, &str>,
    time: &str,
    region: &str,
    credentials: &Credentials,
) -> Result<String> {
    let mut canonical = format!("PUT\n{path}\n\n");
    for (name, value) in headers {
        // Each run of blanks counts as one space.
        let value: Vec<_> = value.split_ascii_whitespace().collect();
        writeln!(canonical, "{name}:{}", value.join(" "))?;
    }
    let names: Vec<_> = headers.keys().copied().collect();
    let names = names.join(";");
    write!(canonical, "\n{names}\n{UNSIGNED}")?;

    let date = time.get(..8).context("no date")?;
    let scope = format!("{date}/{region}/storage/goog4_request");
    let hash = hex(&Sha256::digest(canonical));
    let text = format!("GOOG4-HMAC-SHA256\n{time}\n{scope}\n{hash}");
    let mut key = format!("GOOG4{}", credentials.secret_access_key()).into_bytes();
    for step in [date, region, "storage", "goog4_request", &text] {
        let with = hmac::Key::new(hmac::HMAC_SHA256, &key);
        key = hmac::sign(&with, step.as_bytes()).as_ref().to_vec();
    }
    let (id, signature) = (credentials.access_key_id(), hex(&key));
    Ok(format!(
        "GOOG4-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders={names}, Signature={signature}"
    ))
}

/// What Google says of an object in headers of its own.
#[derive(Clone, Debug, Default)]
pub(super) struct Found {
    pub etag: Option<String>,
    /// Which version of the object it is.
    pub generation: Option<String>,
    pub class: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct Look(Arc<Mutex<Found>>);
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

/// What the object `key` is.
pub(super) async fn find(
    client: &Client,
    bucket: &str,
    key: &str,
) -> Result<Found, SdkError<HeadObjectError>> {
    let look = Look::default();
    let head = client.head_object().bucket(bucket).key(key).customize();
    head.interceptor(look.clone()).send().await?;
    let found = look.0.lock().unwrap().clone();
    Ok(found)
}

/// The version of an object, if it still has `etag`.
pub(super) async fn version(
    client: &Client,
    bucket: &str,
    key: &str,
    etag: &str,
) -> Result<String> {
    let found = find(client, bucket, key).await;
    let found = found.map_err(|error| client::request_error("S3 HEAD", error))?;
    if found.etag.as_deref() != Some(etag) {
        return Err(client::source_changed("S3 server-side copy"));
    }
    let generation = found.generation;
    generation.context("Google Cloud Storage omitted the object's generation")
}

#[cfg(test)]
mod tests;
