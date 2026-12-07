use aws_credential_types::{
    provider::{self, error::CredentialsError, future::ProvideCredentials},
    Credentials,
};
use aws_sdk_s3::{
    config::{Builder, IdentityCache},
    types::SessionMode,
    Client,
};
use std::{
    future::Future,
    time::{Duration, SystemTime},
};
use tokio::sync::Mutex;

/// A directory bucket, or an access point alias for one, which uses S3
/// Express sessions.
pub(super) fn directory_bucket(bucket: &str) -> bool {
    ["--x-s3", "--xa-s3"].into_iter().any(|suffix| {
        bucket
            .strip_suffix(suffix)
            .and_then(|s| s.rsplit_once("--"))
            .is_some_and(|(base, zone)| !base.is_empty() && !zone.is_empty())
    })
}

pub(super) fn client(config: Builder, bucket: &str, mode: SessionMode) -> Client {
    if !directory_bucket(bucket) {
        return Client::from_conf(config.build());
    }
    let iam = Client::from_conf(config.clone().build());
    Client::from_conf(
        config
            .disable_s3_express_session_auth(false)
            .express_credentials_provider(Session {
                iam,
                bucket: bucket.into(),
                mode,
                cached: Mutex::default(),
            })
            // This provider owns refresh. The IAM client retains its ordinary cache.
            .identity_cache(IdentityCache::no_cache())
            .build(),
    )
}

// One slot per endpoint/client, bucket and access mode. No cache is shared
// between accounts even when their bucket names and endpoints coincide.
struct Session {
    iam: Client,
    bucket: String,
    mode: SessionMode,
    cached: Mutex<Option<Credentials>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("S3 Express session provider")
    }
}

async fn cached_session(
    slot: &Mutex<Option<Credentials>>,
    now: impl Fn() -> SystemTime,
    load: impl Future<Output = provider::Result>,
) -> provider::Result {
    let mut slot = slot.lock().await;
    if let Some(value) = slot.as_ref().filter(|v| {
        v.expiry().is_some_and(|expiry| {
            expiry.duration_since(now()).unwrap_or_default() > Duration::from_secs(30)
        })
    }) {
        return Ok(value.clone());
    }
    let credentials = load.await?;
    if credentials.expiry().is_none_or(|t| t <= now()) {
        return Err(CredentialsError::provider_error(
            "expired S3 Express session",
        ));
    }
    *slot = Some(credentials.clone());
    Ok(credentials)
}

impl provider::ProvideCredentials for Session {
    fn provide_credentials<'a>(&'a self) -> ProvideCredentials<'a>
    where
        Self: 'a,
    {
        ProvideCredentials::new(cached_session(&self.cached, SystemTime::now, async {
            let session = self
                .iam
                .create_session()
                .bucket(&self.bucket)
                .session_mode(self.mode.clone())
                .send()
                .await
                .map_err(|_| CredentialsError::provider_error("S3 Express CreateSession failed"))?;
            let credentials = session.credentials.ok_or_else(|| {
                CredentialsError::provider_error("missing S3 Express credentials")
            })?;
            Credentials::try_from(credentials)
                .map_err(|_| CredentialsError::provider_error("invalid S3 Express credentials"))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn directory_requests_sign_with_the_scoped_session() {
        use aws_smithy_runtime_api::client::{
            http::{http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpConnector},
            orchestrator::{HttpRequest, HttpResponse},
        };
        use aws_smithy_types::body::SdkBody;
        use std::sync::{Arc, Mutex as StdMutex};

        #[derive(Clone, Debug, Default)]
        struct Service(Arc<StdMutex<Vec<String>>>);
        impl HttpConnector for Service {
            fn call(&self, req: HttpRequest) -> HttpConnectorFuture {
                let body = if req.uri().contains("?session") {
                    let mode = req.headers().get("x-amz-create-session-mode").unwrap();
                    self.0.lock().unwrap().push(mode.to_string());
                    SdkBody::from("<CreateSessionResult><Credentials><AccessKeyId>test-session</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>scoped-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></CreateSessionResult>")
                } else {
                    assert_eq!(
                        req.headers().get("x-amz-s3session-token"),
                        Some("scoped-token")
                    );
                    assert!(req
                        .headers()
                        .get("authorization")
                        .unwrap()
                        .contains("test-session/"));
                    SdkBody::empty()
                };
                HttpConnectorFuture::new(async move {
                    Ok(HttpResponse::new(200.try_into().unwrap(), body))
                })
            }
        }
        let service = Service::default();
        let http = service.clone();
        let config = Builder::new()
            .behavior_version_latest()
            .region(aws_sdk_s3::config::Region::new("us-west-2"))
            .credentials_provider(Credentials::new("iam", "secret", None, None, "fixture"))
            .http_client(http_client_fn(move |_, _| {
                SharedHttpConnector::new(http.clone())
            }));
        // A directory bucket and an access point alias for one.
        for bucket in ["data--usw2-az1--x-s3", "point--usw2-az1--xa-s3"] {
            for mode in [SessionMode::ReadOnly, SessionMode::ReadWrite] {
                let client = client(config.clone(), bucket, mode);
                for _ in 0..2 {
                    client
                        .get_object()
                        .bucket(bucket)
                        .key("file")
                        .send()
                        .await
                        .unwrap();
                }
            }
        }
        assert_eq!(
            *service.0.lock().unwrap(),
            ["ReadOnly", "ReadWrite", "ReadOnly", "ReadWrite"]
        );
    }

    #[tokio::test]
    async fn sessions_reuse_then_refresh_before_expiry() {
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(10000);
        let slot = Mutex::default();
        for (elapsed, key, expected) in [
            (0, "a", "a"),
            (269, "b", "a"),
            (270, "c", "c"),
            (600, "d", "d"),
        ] {
            let now = start + Duration::from_secs(elapsed);
            let session = cached_session(&slot, || now, async {
                Ok(Credentials::new(
                    key,
                    "secret",
                    Some("token".into()),
                    Some(now + Duration::from_secs(300)),
                    "fixture",
                ))
            })
            .await
            .unwrap();
            assert_eq!(session.access_key_id(), expected);
        }
        assert!(directory_bucket("data--usw2-az1--x-s3"));
        assert!(directory_bucket("point--usw2-az1--xa-s3"));
        for name in [
            "data",
            "data--x-s3",
            "data----x-s3",
            "point--xa-s3",
            "data--usw2-az1--x-s3-not",
        ] {
            assert!(!directory_bucket(name));
        }
    }
}
