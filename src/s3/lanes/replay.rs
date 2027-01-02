//! Has the SDK say what an answer means that syq got without it.
//!
//! A request that cannot succeed ends in an error, and what users and scripts get to see of
//! that should not depend on who has sent it. So the SDK makes the request once more, and is
//! given what came of it before. Nothing is sent.
use super::exchange::{Answer, Lost};
use crate::s3::{retry, stall};
use aws_smithy_runtime_api::client::{
    http::{
        http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpClient, SharedHttpConnector,
    },
    orchestrator::{HttpRequest, HttpResponse},
    result::ConnectorError,
};
use aws_smithy_types::body::SdkBody;
use std::{io, sync::Arc, time::Duration};

/// What to do about an answer that is no success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::s3) enum Verdict {
    /// Ask again. The service may have said that there were too many requests, and how long
    /// to wait.
    Again {
        throttled: bool,
        wait: Option<Duration>,
    },
    /// Requests may have to look different: state another time, or come with a checksum.
    Disputed,
    /// The SDK, or syq's usual way with it, can do something about it: look for the bucket in
    /// another region or get other credentials.
    TheUsualWay,
    /// Something has the name of an object that must be new.
    Taken,
    /// That is the answer.
    Final,
}

/// Codes for contents that are not what the request said of them. Sending them again helps.
const DAMAGED: [&str; 3] = [
    "BadDigest",
    "XAmzContentChecksumMismatch",
    "XAmzContentSHA256Mismatch",
];

/// What came of a request in the end.
#[derive(Clone, Debug)]
pub(in crate::s3) enum Ending {
    Reply {
        status: u16,
        head: Vec<u8>,
        body: Vec<u8>,
    },
    Lost(Arc<io::Error>),
    /// The service confirmed an upload with the checksum of something else ([`super::Receipts`]).
    OtherContents,
}

impl Ending {
    /// What an answer to a job says, whose batch has these `bytes`.
    pub fn of<J>(answer: &Answer<J>, bytes: &[u8]) -> Self {
        match &answer.result {
            Ok(reply) | Err(Lost::Cut(reply)) => Self::Reply {
                status: reply.status,
                head: bytes[reply.head.clone()].to_vec(),
                body: bytes[reply.body.clone()].to_vec(),
            },
            Err(Lost::Unknown(error) | Lost::Behind(error)) => Self::Lost(error.clone()),
            Err(Lost::Unread) => Self::Lost(Arc::new(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the service closed the connection before it took the request",
            ))),
        }
    }

    /// Whether the service may have stored an upload in spite of this. Nobody knows the rest of an answer,
    /// or it says itself that it has failed ([`crate::s3::upload_send::may_be_stored`]).
    pub fn may_be_stored(&self) -> bool {
        match self {
            Self::Reply { status, .. } => !(300..500).contains(status),
            Self::Lost(_) | Self::OtherContents => true,
        }
    }

    /// The same for whoever watches if the copy stands still.
    pub fn failure(&self) -> stall::Failure {
        match self {
            Self::Reply { status, .. } => {
                let error = io::Error::other("the service answered with an error");
                stall::Failure::new(Some(*status), &error)
            }
            Self::Lost(error) => stall::Failure::new(None, &**error),
            Self::OtherContents => {
                let error = io::Error::other("the service confirmed other contents");
                stall::Failure::new(None, &error)
            }
        }
    }

    /// What this calls for.
    pub fn verdict(&self) -> Verdict {
        use aws_runtime::retries::classifiers::{THROTTLING_ERRORS, TRANSIENT_ERRORS};
        let Self::Reply { status, head, body } = self else {
            return Verdict::Again {
                throttled: false,
                wait: None,
            };
        };
        let code = code(body).unwrap_or_default();
        let transient = crate::s3::outage::transient_status(*status);
        if transient || THROTTLING_ERRORS.contains(&code) || TRANSIENT_ERRORS.contains(&code) {
            let response = self.response().ok();
            return Verdict::Again {
                throttled: retry::throttled(Some(code), Some(*status)) || *status == 503,
                wait: response.as_ref().and_then(retry::server_delay),
            };
        }
        // Another upload to the same name was under way, and this one was not stored.
        if DAMAGED.contains(&code) || code == "ConditionalRequestConflict" {
            return Verdict::Again {
                throttled: false,
                wait: None,
            };
        }
        let elsewhere = || {
            let mut headers = super::http1::headers(head);
            headers.any(|(name, _)| name.eq_ignore_ascii_case(b"x-amz-bucket-region"))
        };
        match (*status, code) {
            (200..=399, _)
            | (
                _,
                "AuthorizationHeaderMalformed"
                | "PermanentRedirect"
                | "TemporaryRedirect"
                | "ExpiredToken"
                | "RequestExpired"
                | "TokenRefreshRequired",
            ) => Verdict::TheUsualWay,
            // The SDK corrects the time for these.
            (400, "InvalidRequest")
            | (
                _,
                "RequestTimeTooSkewed"
                | "InvalidSignatureException"
                | "SignatureDoesNotMatch"
                | "AuthFailure"
                | "AccessDeniedException",
            ) => Verdict::Disputed,
            (400, _) if elsewhere() => Verdict::TheUsualWay,
            (412, _) | (_, "PreconditionFailed") => Verdict::Taken,
            _ => Verdict::Final,
        }
    }

    /// Whether the service may want a checksum with each upload, as buckets do in which objects
    /// are locked.
    pub fn wants_checksum(&self) -> bool {
        matches!(self, Self::Reply { status: 400, body, .. } if code(body) == Some("InvalidRequest"))
    }

    /// The code of the error that the service gives, if it gives any.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Reply { body, .. } => code(body),
            Self::Lost(_) | Self::OtherContents => None,
        }
    }

    /// The same if contents have arrived as something else than what was sent.
    pub fn says_damaged(&self) -> Option<&str> {
        match self {
            Self::OtherContents => Some("checksum mismatch"),
            _ => self.code().filter(|code| DAMAGED.contains(code)),
        }
    }

    /// A client that gives every request this answer.
    pub fn client(&self) -> SharedHttpClient {
        let connector = SharedHttpConnector::new(self.clone());
        http_client_fn(move |_, _| connector.clone())
    }

    fn response(&self) -> Result<HttpResponse, ConnectorError> {
        let (status, head, body) = match self {
            Self::Reply { status, head, body } => (*status, head, body),
            Self::OtherContents => {
                let error = io::Error::other("the service confirmed other contents");
                return Err(ConnectorError::io(error.into()));
            }
            Self::Lost(error) => {
                let error = io::Error::new(error.kind(), error.to_string());
                return Err(match error.kind() {
                    io::ErrorKind::TimedOut => ConnectorError::timeout(error.into()),
                    _ => ConnectorError::io(error.into()),
                });
            }
        };
        let status = status
            .try_into()
            .map_err(|error| ConnectorError::other(Box::new(error), None))?;
        let mut response = HttpResponse::new(status, SdkBody::from(body.clone()));
        for (name, value) in super::http1::headers(head) {
            let text = |text: &[u8]| std::str::from_utf8(text).ok().map(str::to_owned);
            // The body is there in full now, whatever form it came in.
            if let (Some(name), Some(value)) = (text(name), text(value)) {
                if !name.eq_ignore_ascii_case("transfer-encoding") {
                    let _ = response
                        .headers_mut()
                        .try_append(name.to_ascii_lowercase(), value);
                }
            }
        }
        Ok(response)
    }
}

/// The code of the error that `body` describes.
fn code(body: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(body).ok()?;
    let (_, rest) = text.split_once("<Code>")?;
    rest.split_once("</Code>").map(|(code, _)| code.trim())
}

impl HttpConnector for Ending {
    fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
        HttpConnectorFuture::ready(self.response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(status: u16, code: &str, header: &str) -> Ending {
        Ending::Reply {
            status,
            head: format!("HTTP/1.1 {status} X\r\n{header}Content-Length: 1\r\n\r\n").into(),
            body: format!("<?xml version=\"1.0\"?><Error><Code>{code}</Code></Error>").into(),
        }
    }
    fn again(throttled: bool, wait: Option<u64>) -> Verdict {
        Verdict::Again {
            throttled,
            wait: wait.map(Duration::from_millis),
        }
    }

    #[test]
    fn tells_what_an_answer_calls_for() {
        for (status, code, header, expected) in [
            (503, "SlowDown", "", again(true, None)),
            (
                503,
                "SlowDown",
                "Retry-After: 2\r\n",
                again(true, Some(2000)),
            ),
            (429, "", "x-amz-retry-after: 70\r\n", again(true, Some(70))),
            (500, "InternalError", "", again(false, None)),
            (408, "", "", again(false, None)),
            // Some services put this into an ordinary refusal.
            (400, "RequestTimeout", "", again(false, None)),
            (400, "Throttling", "", again(true, None)),
            (403, "AccessDenied", "", Verdict::Final),
            (404, "NoSuchKey", "", Verdict::Final),
            (412, "PreconditionFailed", "", Verdict::Taken),
            (409, "ConditionalRequestConflict", "", again(false, None)),
            (403, "InvalidAccessKeyId", "", Verdict::Final),
            (400, "EntityTooLarge", "", Verdict::Final),
            (400, "BadDigest", "", again(false, None)),
            (400, "InvalidRequest", "", Verdict::Disputed),
            (301, "PermanentRedirect", "", Verdict::TheUsualWay),
            (307, "", "", Verdict::TheUsualWay),
            (206, "", "", Verdict::TheUsualWay),
            (403, "RequestTimeTooSkewed", "", Verdict::Disputed),
            (400, "ExpiredToken", "", Verdict::TheUsualWay),
            (
                400,
                "",
                "x-amz-bucket-region: eu-west-1\r\n",
                Verdict::TheUsualWay,
            ),
        ] {
            let found = reply(status, code, header).verdict();
            assert_eq!(found, expected, "{status} {code} {header}");
        }
        let lost = Ending::Lost(Arc::new(io::ErrorKind::ConnectionReset.into()));
        assert_eq!(lost.verdict(), again(false, None));
        // AWS has stored some that it answered with HTTP 503. And an answer can end in the middle.
        for (status, may_be) in [(503, true), (200, true), (409, false), (429, false)] {
            assert_eq!(reply(status, "", "").may_be_stored(), may_be, "{status}");
        }
        assert!(lost.may_be_stored());
        assert_eq!(code(b"<Error><Code> A </Code><Code>B</Code>"), Some("A"));
        assert_eq!(code(b"<html>429</html>"), None);
    }

    /// The SDK reads from it what it would have read from the service.
    #[tokio::test]
    async fn the_sdk_tells_the_error() {
        let config = aws_sdk_s3::config::Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("r"))
            .credentials_provider(aws_sdk_s3::config::Credentials::new(
                "a", "b", None, None, "c",
            ));
        let client = aws_sdk_s3::Client::from_conf(config.build());
        let told = async |ending: Ending| {
            let config = crate::s3::client::without_sdk_retries().http_client(ending.client());
            let get = client.get_object().bucket("b").key("k").customize();
            let error = get.config_override(config).send().await.unwrap_err();
            let detail = crate::s3::client::failure("S3 GET", &error);
            (detail.to_string(), detail.classification)
        };
        let (text, class) = told(reply(404, "NoSuchKey", "")).await;
        assert_eq!(text, "S3 GET failed (HTTP 404)");
        assert_eq!(class, ("io", "unknown", Some("not_found")));
        let (text, class) = told(reply(403, "AccessDenied", "")).await;
        assert_eq!(text, "S3 GET failed (HTTP 403)");
        assert_eq!(class, ("io", "no", Some("permission_denied")));
        let lost = Ending::Lost(Arc::new(io::Error::other("gone")));
        assert_eq!(told(lost).await.1, ("transport", "unknown", None));
    }
}
