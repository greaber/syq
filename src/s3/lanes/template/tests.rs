use super::*;
use aws_sdk_s3::config::Region;

fn client(
    change: impl FnOnce(aws_sdk_s3::config::Builder) -> aws_sdk_s3::config::Builder,
    token: Option<&str>,
) -> (Client, Credentials) {
    let credentials = Credentials::new(
        "AKIDEXAMPLE",
        "a secret/with+signs",
        token.map(Into::into),
        None,
        "test",
    );
    let config = aws_sdk_s3::config::Builder::new()
        .behavior_version_latest()
        .region(Region::new("eu-central-1"))
        .credentials_provider(credentials.clone())
        .request_checksum_calculation(aws_sdk_s3::config::RequestChecksumCalculation::WhenRequired);
    (Client::from_conf(change(config).build()), credentials)
}

fn kinds() -> impl Iterator<Item = Kind> {
    let puts = [(false, false), (false, true), (true, false), (true, true)];
    let puts = puts.map(|(must_be_new, md5)| Kind::Put { must_be_new, md5 });
    [Kind::Get].into_iter().chain(puts)
}

/// Each kind of address, with and without a token: the two agree on every request.
#[tokio::test]
async fn writes_and_signs_requests_as_the_sdk_does() {
    for token in [None, Some("a token/that+goes=along")] {
        for endpoint in [
            None,
            Some("https://storage.example"),
            Some("http://127.0.0.1:9000"),
            Some("https://storage.example:8443/some/base/"),
            Some("http://[::1]:9000"),
        ] {
            for kind in kinds() {
                let (client, credentials) = client(
                    |config| match endpoint {
                        Some(endpoint) => config.endpoint_url(endpoint).force_path_style(true),
                        None => config,
                    },
                    token,
                );
                let learned =
                    Template::learn(&client, "bucket", kind, || Some(credentials.clone()));
                let template = learned
                    .await
                    .unwrap_or_else(|e| panic!("{endpoint:?} {kind:?} {}: {e:#}", token.is_some()));
                let service = &template.service;
                let (secure, host, port) = match endpoint {
                    None => (true, "bucket.s3.eu-central-1.amazonaws.com", 443),
                    Some("http://127.0.0.1:9000") => (false, "127.0.0.1", 9000),
                    Some("http://[::1]:9000") => (false, "::1", 9000),
                    Some("https://storage.example") => (true, "storage.example", 443),
                    _ => (true, "storage.example", 8443),
                };
                let expected = Service {
                    secure,
                    host: host.into(),
                    port,
                };
                assert_eq!(*service, expected);
            }
        }
    }
}

/// What a user wants in every request is in those that a template writes.
#[tokio::test]
async fn keeps_the_headers_of_the_user() {
    #[derive(Debug)]
    struct Adds(&'static str, &'static str);
    impl aws_sdk_s3::config::Intercept for Adds {
        fn name(&self) -> &'static str {
            "Adds"
        }
        fn modify_before_signing(
            &self,
            context: &mut aws_sdk_s3::config::interceptors::BeforeTransmitInterceptorContextMut<'_>,
            _: &aws_sdk_s3::config::RuntimeComponents,
            _: &mut aws_sdk_s3::config::ConfigBag,
        ) -> Result<(), aws_sdk_s3::error::BoxError> {
            context.request_mut().headers_mut().insert(self.0, self.1);
            Ok(())
        }
    }
    let (client, credentials) = client(
        |config| {
            config
                .interceptor(Adds("x-amz-request-payer", "requester"))
                .interceptor(Adds("a-first-header", "with   spaces  inside"))
                .interceptor(Adds("x-amz-storage-class", "STANDARD_IA"))
        },
        None,
    );
    for kind in kinds() {
        let learned = Template::learn(&client, "bucket", kind, || Some(credentials.clone()));
        let template = learned.await.unwrap();
        let (_, _, metadata) = probe(false, false);
        let own = Own {
            length: 5,
            md5: Some("md5"),
            metadata: Some(&metadata),
        };
        let mut writing = Writing::default();
        template.write(&template.stamp(), b"some/key", own, &mut writing);
        let text = String::from_utf8(writing.text).unwrap();
        for line in [
            "x-amz-request-payer: requester",
            "a-first-header: with   spaces  inside",
            "x-amz-storage-class: STANDARD_IA",
            "host: bucket.s3.eu-central-1.amazonaws.com",
        ] {
            assert!(text.contains(&format!("\r\n{line}\r\n")), "{text}");
        }
        assert!(text.contains("/some/key?x-id="), "{text}");
        assert!(text.ends_with("\r\n\r\n") && text.matches("\r\n\r\n").count() == 1);
    }
}

/// A header that changes from request to request for reasons unknown here means that this
/// cannot write them, and the SDK has to.
#[tokio::test]
async fn refuses_what_it_does_not_understand() {
    #[derive(Debug, Default)]
    struct Counts(std::sync::atomic::AtomicU32);
    impl aws_sdk_s3::config::Intercept for Counts {
        fn name(&self) -> &'static str {
            "Counts"
        }
        fn modify_before_signing(
            &self,
            context: &mut aws_sdk_s3::config::interceptors::BeforeTransmitInterceptorContextMut<'_>,
            _: &aws_sdk_s3::config::RuntimeComponents,
            _: &mut aws_sdk_s3::config::ConfigBag,
        ) -> Result<(), aws_sdk_s3::error::BoxError> {
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let headers = context.request_mut().headers_mut();
            headers.insert("x-amz-number", n.to_string());
            Ok(())
        }
    }
    let (numbered, credentials) = client(|config| config.interceptor(Counts::default()), None);
    let learn = |client: Client, credentials: Credentials| async move {
        let learned = Template::learn(&client, "bucket", Kind::Get, || Some(credentials.clone()));
        format!("{:#}", learned.await.err().expect("it is refused"))
    };
    let error = learn(numbered, credentials.clone()).await;
    assert!(error.contains("x-amz-number differs"), "{error}");
    // Nor can it sign with other credentials than the SDK.
    let (usual, _) = client(|config| config, None);
    let other = Credentials::new("AKIDEXAMPLE", "another secret", None, None, "test");
    let error = learn(usual.clone(), other).await;
    assert!(error.contains("another signature"), "{error}");
    let other = Credentials::new("AKIDOTHER", "a secret/with+signs", None, None, "test");
    let error = learn(usual, other).await;
    assert!(error.contains("another identity"), "{error}");
}

#[test]
fn takes_apart_what_authorizes_a_request() {
    let text = "AWS4-HMAC-SHA256 Credential=ID/20270101/r/s3/aws4_request, \
                SignedHeaders=host;x-amz-date, Signature=00ff";
    let expected = ("ID/20270101/r/s3/aws4_request", "host;x-amz-date", "00ff");
    assert_eq!(parts(text).unwrap(), expected);
    for other in [
        "GOOG4-HMAC-SHA256 Credential=a, SignedHeaders=b, Signature=c",
        "AWS4-HMAC-SHA256 Credential=a, Signature=c",
        "AWS4-HMAC-SHA256 Credential=a, SignedHeaders=b, Signature=c, More=d",
        "AWS4-ECDSA-P256-SHA256 Credential=a, SignedHeaders=b, Signature=c",
    ] {
        assert!(parts(other).is_err(), "{other}");
    }
}
