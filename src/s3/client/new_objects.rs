//! Google Cloud Storage accepts the condition that a write must create its object
//! (`If-None-Match: *`), but replaces an object that is there all the same. So syq
//! looks for the object right before such a write, and answers itself as another
//! service would if it is there. Only an object that another program creates after
//! that, while the write is under way, can still be replaced.
use super::*;
use crate::s3::retry::Permanent;
use aws_sdk_s3::{
    config::{Builder, IdentityCache},
    error::SdkError,
    operation::head_object::HeadObjectError,
};
use aws_smithy_runtime_api::client::{
    http::{http_client_fn, HttpClient, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
    orchestrator::{HttpRequest, HttpResponse},
    result::ConnectorError,
};
use aws_smithy_types::body::SdkBody;
use tokio::task::JoinSet;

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
        .is_some_and(|host| host.trim_end_matches('.').ends_with(".googleapis.com"))
}

/// Has the client of `builder` look for the object first.
pub(super) fn look_first(builder: Builder) -> Builder {
    // Both clients load the credentials once.
    let builder = builder.identity_cache(IdentityCache::lazy().build());
    // It has the original transport, so its requests are signed and cancelled as
    // all others are. A failure is one of the write, which is then tried again.
    let looking = builder.clone().retry_config(RetryConfig::disabled());
    let looking = Client::from_conf(looking.build());
    let transport = looking
        .config()
        .http_client()
        .expect("S3 HTTP client configured");
    builder.http_client(http_client_fn(move |settings, components| {
        SharedHttpConnector::new(LookFirst {
            inner: transport.http_connector(settings, components),
            looking: looking.clone(),
        })
    }))
}

#[derive(Debug)]
struct LookFirst {
    inner: SharedHttpConnector,
    looking: Client,
}

impl HttpConnector for LookFirst {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        if request.headers().get("if-none-match") != Some("*") {
            return self.inner.call(request);
        }
        let (inner, looking) = (self.inner.clone(), self.looking.clone());
        HttpConnectorFuture::new(async move {
            let object = request.uri().split('?').next().unwrap_or_default();
            // In a task of its own, since what this one knows about the request that
            // it makes, such as how often it was sent, is about the write.
            let mut look = JoinSet::new();
            look.spawn(whole_object(0, look_for(looking, object.to_owned())));
            let found = match look.join_next().await.expect("one task") {
                Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                found => found.map_err(Permanent::connector)??,
            };
            match found {
                None => inner.call(request).await,
                Some(answer) => Ok(answer),
            }
        })
    }
}

/// What to answer to the write that would create `object`, unless it isn't there.
async fn look_for(client: Client, object: String) -> Result<Option<HttpResponse>, ConnectorError> {
    // The address of the write replaces that of these names.
    let look = client.head_object().bucket("bucket").key("key").customize();
    let look = look.map_request(move |mut request| {
        request.set_uri(object.as_str())?;
        Ok::<_, aws_smithy_runtime_api::http::HttpError>(request)
    });
    let error = match look.send().await {
        Ok(_) => return Ok(Some(answer(412, "PreconditionFailed", "The object exists"))),
        Err(error) => error,
    };
    match error.raw_response().map(|r| r.status().as_u16()) {
        Some(404) => Ok(None),
        // It is there, but the SDK cannot read what the service says about it.
        Some(200..=299) => Ok(Some(answer(412, "PreconditionFailed", "The object exists"))),
        Some(403) => Ok(Some(answer(
            403,
            "AccessDenied",
            "Not allowed to look whether the object exists before creating it",
        ))),
        _ => passed_on(error).map(Some),
    }
}

fn answer(status: u16, code: &str, message: &str) -> HttpResponse {
    let body = format!("<Error><Code>{code}</Code><Message>{message}</Message></Error>");
    let status = status.try_into().expect("a valid status");
    HttpResponse::new(status, SdkBody::from(body))
}

/// The answer to the look, or why there is none, as that to the write.
fn passed_on(
    error: SdkError<HeadObjectError, HttpResponse>,
) -> Result<HttpResponse, ConnectorError> {
    if let Some(answer) = error.raw_response() {
        // An answer to HEAD has no body, and the SDK may have tried to read it.
        let mut passed_on = HttpResponse::new(answer.status(), SdkBody::empty());
        *passed_on.headers_mut() = answer.headers().clone();
        return Ok(passed_on);
    }
    let failure = match error {
        SdkError::DispatchFailure(ref failure) => failure,
        SdkError::TimeoutError(_) => return Err(ConnectorError::timeout(error.into())),
        _ => return Err(Permanent::connector(error)),
    };
    let (timeout, io, user) = (failure.is_timeout(), failure.is_io(), failure.is_user());
    let other = failure.as_other();
    Err(match error.into() {
        error if timeout => ConnectorError::timeout(error),
        error if io => ConnectorError::io(error),
        error if user => ConnectorError::user(error),
        error => ConnectorError::other(error, other),
    })
}

#[cfg(test)]
mod tests;
