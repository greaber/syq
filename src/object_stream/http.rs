use super::{response_within, uri::service_url, Input, Object, Store, READ_TIMEOUT};
use anyhow::{anyhow, bail, ensure, Context, Result};
use aws_sdk_s3::primitives::ByteStream;
use aws_smithy_types::{body::SdkBody, date_time::Format, DateTime};
use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{
        connect::{capture_connection, HttpConnector},
        Client,
    },
    rt::TokioExecutor,
};
use std::time::{Duration, SystemTime};

// Contains credentials. Neither the URL nor the request/error body may appear
// in diagnostics (a service may echo the SAS query or Authorization header).
pub(super) struct HttpObject {
    client: Client<HttpsConnector<HttpConnector>, SdkBody>,
    uri: http::Uri,
    bearer: Option<HeaderValue>,
    azure: bool,
}

impl HttpObject {
    pub fn connect(object: &Object, env: &dyn Fn(&str) -> Result<Option<String>>) -> Result<Self> {
        let (endpoint, bearer, sas, components) = match &object.store {
            Store::Gcs(bucket) => {
                let token = match env("SYQ_GCS_ACCESS_TOKEN")? {
                    Some(token) => token,
                    None => env("GOOGLE_OAUTH_ACCESS_TOKEN")?
                        .context("set SYQ_GCS_ACCESS_TOKEN or GOOGLE_OAUTH_ACCESS_TOKEN")?,
                };
                (
                    env("SYQ_GCS_ENDPOINT")?
                        .unwrap_or_else(|| "https://storage.googleapis.com".into()),
                    Some(token),
                    None,
                    vec![bucket.as_str()],
                )
            }
            Store::Azure { account, container } => {
                let endpoint = env("SYQ_AZURE_ENDPOINT")?;
                let mut components = Vec::new();
                // Account is a subdomain on Azure and a path on Azurite.
                if endpoint.is_some() {
                    components.push(account.as_str());
                }
                components.push(container.as_str());
                let bearer = env("SYQ_AZURE_STORAGE_TOKEN")?;
                let sas = if bearer.is_none() {
                    Some(
                        env("AZURE_STORAGE_SAS_TOKEN")?
                            .context("set SYQ_AZURE_STORAGE_TOKEN or AZURE_STORAGE_SAS_TOKEN")?,
                    )
                } else {
                    None
                };
                (
                    endpoint.unwrap_or_else(|| format!("https://{account}.blob.core.windows.net")),
                    bearer,
                    sas,
                    components,
                )
            }
            Store::S3(_) => unreachable!(),
        };
        let mut url = service_url(&endpoint)?;
        url.path_segments_mut()
            .map_err(|_| anyhow!("invalid object storage endpoint"))?
            .pop_if_empty()
            .extend(components)
            .extend(object.key.split('/'));
        if let Some(sas) = sas {
            let query = sas.strip_prefix('?').unwrap_or(&sas);
            ensure!(
                !query.contains(['#', '?']) && query.bytes().all(|c| c.is_ascii_graphic()),
                "invalid Azure SAS token"
            );
            let mut signed = false;
            let mut unknown = Vec::new();
            for parameter in query.split('&').filter(|p| !p.is_empty()) {
                match parameter.split_once('=') {
                    Some(("sig", value)) => signed |= !value.is_empty(),
                    Some((name, _)) if SAS_PARAMETERS.contains(&name) => {}
                    // Name only what looks like a parameter name, never a
                    // value or a stray key pasted without its name.
                    Some((name, _))
                        if name.len() <= 16 && name.bytes().all(|c| c.is_ascii_alphanumeric()) =>
                    {
                        unknown.push(name)
                    }
                    _ => unknown.push("(malformed)"),
                }
            }
            ensure!(
                unknown.is_empty(),
                "invalid Azure SAS token: unrecognized parameter {}",
                unknown.join(", ")
            );
            ensure!(signed, "invalid Azure SAS token: no signature (sig)");
            url.set_query(Some(query));
        }
        let bearer = bearer
            .map(|value| {
                ensure!(
                    !value.is_empty() && value.bytes().all(|c| c.is_ascii_graphic()),
                    "invalid storage bearer token"
                );
                let mut header = HeaderValue::from_str(&format!("Bearer {value}"))
                    .map_err(|_| anyhow!("invalid storage bearer token"))?;
                header.set_sensitive(true);
                Ok::<_, anyhow::Error>(header)
            })
            .transpose()?;
        let mut transport = HttpConnector::new();
        transport.enforce_http(false);
        transport.set_connect_timeout(Some(Duration::from_secs(15)));
        let connector = HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(rustls::crypto::aws_lc_rs::default_provider())
            .context("load trusted roots for storage HTTPS")?
            .https_or_http()
            .enable_http1()
            .wrap_connector(transport);
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            uri: url
                .as_str()
                .parse()
                .map_err(|_| anyhow!("invalid storage request URI"))?,
            bearer,
            azure: matches!(object.store, Store::Azure { .. }),
        })
    }

    async fn request(
        &self,
        method: Method,
        length: Option<u64>,
        body: SdkBody,
    ) -> Result<Response<Incoming>> {
        let put = method == Method::PUT;
        let mut request = Request::builder().method(method).uri(&self.uri);
        if let Some(value) = &self.bearer {
            request = request.header(header::AUTHORIZATION, value);
        }
        if self.azure {
            request = request.header("x-ms-version", "2023-11-03").header(
                "x-ms-date",
                DateTime::from(SystemTime::now())
                    .set_subsec_nanos(0)
                    .fmt(Format::HttpDate)?,
            );
            if put {
                request = request.header("x-ms-blob-type", "BlockBlob");
            }
        } else if !put {
            // Keep the stored bytes for gzip-encoded objects. Hyper does no decoding.
            request = request.header(header::ACCEPT_ENCODING, "gzip");
        }
        if let Some(length) = length {
            request = request
                .header(header::CONTENT_LENGTH, length)
                .header(header::CONTENT_TYPE, "application/octet-stream");
        }
        let mut request = request
            .body(body)
            .map_err(|_| anyhow!("invalid storage request"))?;
        let connection = (length == Some(0)).then(|| capture_connection(&mut request));
        let send = async {
            self.client
                .request(request)
                .await
                .map_err(|_| anyhow!("object storage connection failed"))
        };
        let response = if let Some(mut connection) = connection {
            // With no body frames, use the connection (including TLS) to
            // distinguish a stalled handshake from a slow service response.
            tokio::pin!(send);
            tokio::select! {
                result = &mut send => result,
                _ = connection.wait_for_connection_metadata() => response_within(send).await,
                _ = tokio::time::sleep(READ_TIMEOUT) => bail!("object storage connection timed out"),
            }
        } else {
            send.await
        }?;
        let status = response.status();
        ensure!(
            !status.is_redirection(),
            "object storage redirect refused (HTTP {})",
            status.as_u16()
        );
        let expected = if put && self.azure {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        if status != expected {
            let code = if self.azure {
                response
                    .headers()
                    .get("x-ms-error-code")
                    .and_then(|value| value.to_str().ok())
                    .filter(|code| AZURE_ERROR_CODES.contains(code))
            } else {
                None
            };
            let code = code.map(|code| format!(", {code}")).unwrap_or_default();
            bail!(
                "object storage request failed (HTTP {}{code})",
                status.as_u16()
            );
        }
        Ok(response)
    }

    pub async fn get(&self) -> Result<Input> {
        let response = response_within(self.request(Method::GET, None, SdkBody::empty())).await?;
        let headers = response.headers();
        ensure!(
            !headers.contains_key(header::CONTENT_RANGE),
            "unexpected partial object response"
        );
        let number = |name| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
        };
        let length = number(header::CONTENT_LENGTH.as_str())
            .context("object response requires a valid Content-Length")?;
        // GCS names the stored size, which differs if it transcoded the object.
        if headers.contains_key("x-goog-stored-content-length") {
            ensure!(
                number("x-goog-stored-content-length") == Some(length),
                "GCS response length differs from the stored object"
            );
        }
        Ok(Input::new(
            length,
            ByteStream::from_body_1_x(response.into_body()).into_async_read(),
        ))
    }

    /// Input::send bounds the upload by its progress and then its response.
    pub async fn put(&self, length: u64, body: SdkBody) -> Result<()> {
        self.request(Method::PUT, Some(length), body).await?;
        Ok(())
    }
}

// Diagnostics may show these literals. A service can echo credentials in any
// other response header value, including short alphanumeric strings.
const AZURE_ERROR_CODES: &[&str] = &[
    "AuthenticationFailed",
    "AuthorizationFailure",
    "AuthorizationPermissionMismatch",
    "AuthorizationServiceMismatch",
    "AuthorizationResourceTypeMismatch",
    "BlobAlreadyExists",
    "BlobNotFound",
    "BlobTypeNotSupported",
    "ConditionNotMet",
    "ContainerNotFound",
    "InvalidAuthenticationInfo",
    "InvalidBlobType",
    "OperationTimedOut",
    "RequestBodyTooLarge",
    "ResourceNotFound",
    "ServerBusy",
];

const SAS_PARAMETERS: &[&str] = &[
    "sv", "ss", "srt", "sp", "st", "se", "spr", "sip", "si", "sr", "skoid", "sktid", "skt", "ske",
    "sks", "skv", "saoid", "suoid", "scid", "sdd", "ses", "rscc", "rscd", "rsce", "rscl", "rsct",
];
