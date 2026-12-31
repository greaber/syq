//! Google Cloud Storage accepts the condition that a write must create its object
//! (`If-None-Match: *`), but replaces an object that is there all the same. So syq
//! asks for the object right before such a write, and answers itself as another
//! service would if it is there. Only an object that another program creates after
//! that, while the write is under way, can still be replaced.
use super::*;
use crate::s3::retry::Permanent;
use aws_sdk_s3::config::Builder;
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpClient, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;

/// Whether the service at `endpoint` replaces an object despite the condition.
pub(in crate::s3) fn replaces_regardless(endpoint: Option<&str>) -> bool {
    #[cfg(debug_assertions)]
    if endpoint.is_some_and(|endpoint| {
        std::env::var_os("SYQ_TEST_S3_REPLACES_REGARDLESS").is_some_and(|v| v == endpoint)
    }) {
        return true;
    }
    endpoint
        .and_then(|endpoint| url::Url::parse(endpoint).ok())
        .and_then(|url| url.host_str().map(str::to_owned))
        .is_some_and(|host| host.ends_with(".googleapis.com"))
}

/// Has the client of `builder` ask for the object first.
pub(super) fn ask_first(builder: Builder) -> Builder {
    // It has the original transport, so its requests are signed, counted and
    // tried again as all others are.
    let asking = Client::from_conf(builder.clone().build());
    let transport = asking
        .config()
        .http_client()
        .expect("S3 HTTP client configured");
    builder.http_client(http_client_fn(move |settings, components| {
        SharedHttpConnector::new(AskFirst {
            inner: transport.http_connector(settings, components),
            asking: asking.clone(),
        })
    }))
}

#[derive(Debug)]
struct AskFirst {
    inner: SharedHttpConnector,
    asking: Client,
}

impl HttpConnector for AskFirst {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        if request.headers().get("if-none-match") != Some("*") {
            return self.inner.call(request);
        }
        let (inner, asking) = (self.inner.clone(), self.asking.clone());
        HttpConnectorFuture::new(async move {
            if exists(&asking, request.uri())
                .await
                .map_err(Permanent::connector)?
            {
                let body = "<Error><Code>PreconditionFailed</Code><Message>The object exists already</Message></Error>";
                let status = 412.try_into().expect("a valid status");
                return Ok(HttpResponse::new(status, SdkBody::from(body)));
            }
            inner.call(request).await
        })
    }
}

/// Whether the object that a write to `uri` would create is there.
async fn exists(client: &Client, uri: &str) -> Result<bool> {
    let (bucket, key) = written(uri).context("the storage request names no object")?;
    let asked = client.head_object().bucket(bucket).key(key).send().await;
    let Err(error) = asked else { return Ok(true) };
    match error.raw_response().map(|r| r.status().as_u16()) {
        Some(404) => Ok(false),
        // It is there, but the SDK cannot read what the service says about it.
        Some(200) => Ok(true),
        _ => Err(request_error("S3 HeadObject", error))
            .context("ask whether the object exists, before creating it"),
    }
}

/// The bucket and the key in the address of a request with the bucket in its path.
fn written(uri: &str) -> Option<(String, String)> {
    let uri: http::Uri = uri.parse().ok()?;
    let (bucket, key) = uri.path().strip_prefix('/')?.split_once('/')?;
    let decode = |text| {
        let text = percent_encoding::percent_decode_str(text).decode_utf8();
        text.ok().filter(|t| !t.is_empty()).map(|t| t.into_owned())
    };
    Some((decode(bucket)?, decode(key)?))
}

#[cfg(test)]
mod tests;
