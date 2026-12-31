use super::*;
use crate::s3::{transfer, tuning};
use aws_credential_types::{
    provider::{future, ProvideCredentials},
    Credentials,
};
use std::sync::{atomic::Ordering::Relaxed, Arc, Mutex};

const GOOGLE: &str = "https://storage.googleapis.com";

/// How a service answers a HEAD.
#[derive(Clone, Copy, Debug)]
enum Head {
    Status(u16),
    NoAnswer,
    NotSigned,
}

/// A service that accepts every write.
#[derive(Clone, Debug)]
struct Service {
    head: Head,
    requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl HttpConnector for Service {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        assert!(request.headers().get("authorization").is_some());
        let uri = request.uri().split('?').next().unwrap().to_owned();
        let method = request.method().to_owned();
        // As the client does that observes outages.
        tuning::sends(&method);
        let looks = method == "HEAD";
        self.requests.lock().unwrap().push((method, uri));
        let status = match self.head {
            _ if !looks => {
                // The look was not an attempt at the write.
                assert!(!tuning::callback_retry());
                200
            }
            Head::Status(status) => status,
            Head::NoAnswer => {
                let error = std::io::Error::other("connection reset");
                return HttpConnectorFuture::ready(Err(ConnectorError::io(error.into())));
            }
            Head::NotSigned => {
                let error = Permanent::connector("the signature was refused");
                return HttpConnectorFuture::ready(Err(error));
            }
        };
        let mut response = HttpResponse::new(status.try_into().unwrap(), SdkBody::empty());
        response.headers_mut().insert("retry-after", "7");
        // The SDK cannot read this one.
        if looks && matches!(status, 200 | 203) {
            response.headers_mut().insert("content-length", "none");
        }
        HttpConnectorFuture::ready(Ok(response))
    }
}

/// Credentials that can be loaded only once.
#[derive(Debug, Default)]
struct Once(AtomicBool);

impl ProvideCredentials for Once {
    fn provide_credentials<'a>(&'a self) -> future::ProvideCredentials<'a>
    where
        Self: 'a,
    {
        assert!(!self.0.swap(true, Relaxed), "loaded twice");
        let credentials = Credentials::new("test", "test", None, None, "fixture");
        future::ProvideCredentials::ready(Ok(credentials))
    }
}

fn client(endpoint: &str, head: Head) -> (Client, Service) {
    let service = Service {
        head,
        requests: Arc::default(),
    };
    let answering = service.clone();
    let builder = Builder::new()
        .behavior_version_latest()
        .region(Region::new("auto"))
        .credentials_provider(Once::default())
        .retry_config(RetryConfig::disabled())
        .endpoint_url(endpoint)
        .force_path_style(true)
        .http_client(http_client_fn(move |_, _| {
            SharedHttpConnector::new(answering.clone())
        }));
    (Client::from_conf(look_first(builder).build()), service)
}

#[tokio::test]
async fn a_write_that_must_create_its_object_looks_for_it_first() {
    const KEY: &str = "/odd key/ü+&?#%2F";
    const PATH: &str = "/bucket//odd%20key/%C3%BC%2B%26%3F%23%252F";
    // An endpoint can have a path of its own.
    for endpoint in [GOOGLE, "https://storage.googleapis.com/below/"] {
        // Whether the object is written, and if not, what the write says and whether
        // it may be tried again.
        for (head, written, says, again) in [
            (Head::Status(404), true, None, false),
            (Head::Status(200), false, Some(412), false),
            (Head::Status(203), false, Some(412), false),
            (Head::Status(204), false, Some(412), false),
            // Nobody knows if it is there.
            (Head::Status(403), false, Some(403), false),
            (Head::Status(503), false, Some(503), true),
            (Head::NoAnswer, false, None, true),
            (Head::NotSigned, false, None, false),
        ] {
            let case = format!("{endpoint} {head:?}");
            let (client, service) = client(endpoint, head);
            let put = client.put_object().bucket("bucket").key(KEY);
            let budget = Arc::new(tuning::Budget::new(Some(1), None));
            let slot = budget.acquire().await;
            let result = slot.run(put.if_none_match("*").send()).await;
            assert_eq!(result.is_ok(), written, "{case}");
            if let Err(error) = result {
                let status = error.raw_response().map(|r| r.status().as_u16());
                assert_eq!(status, says, "{case}");
                // The service's own answer keeps what it asks for.
                let after = error
                    .raw_response()
                    .and_then(|r| r.headers().get("retry-after"));
                assert_eq!(after, (says == Some(503)).then_some("7"), "{case}");
                assert_eq!(transfer::retryable(&error), again, "{case} {error:?}");
            }
            let uri = format!("{}{PATH}", endpoint.trim_end_matches('/'));
            let mut requests = vec![("HEAD".to_owned(), uri.clone())];
            requests.extend(written.then(|| ("PUT".to_owned(), uri)));
            assert_eq!(*service.requests.lock().unwrap(), requests, "{case}");
        }
    }
}

#[tokio::test]
async fn copies_and_uploads_in_parts_look_as_well_and_other_writes_do_not() {
    for there in [false, true] {
        let (client, service) = client(GOOGLE, Head::Status(if there { 200 } else { 404 }));
        let copy = client.copy_object().copy_source("source/object");
        let copy = copy.bucket("bucket").key("copy").customize();
        let copy = copy.mutate_request(|request| {
            request.headers_mut().insert("if-none-match", "*");
        });
        let _ = copy.send().await;
        let complete = client.complete_multipart_upload().bucket("bucket");
        let complete = complete.key("parts").upload_id("id").if_none_match("*");
        let _ = complete.send().await;
        let put = client.put_object().bucket("bucket").key("plain");
        put.send().await.unwrap();
        let requests = service.requests.lock().unwrap();
        let sent = requests
            .iter()
            .map(|(method, uri)| (method.as_str(), uri.rsplit('/').next().unwrap()));
        let expected = [
            ("HEAD", "copy"),
            ("PUT", "copy"),
            ("HEAD", "parts"),
            ("POST", "parts"),
            ("PUT", "plain"),
        ];
        let expected = expected
            .into_iter()
            .filter(|(method, key)| !there || *method == "HEAD" || *key == "plain");
        assert!(
            sent.clone().eq(expected),
            "{there} {:?}",
            sent.collect::<Vec<_>>()
        );
    }
}

#[test]
fn only_google_replaces_objects_regardless() {
    for (endpoint, expected) in [
        (Some(GOOGLE), true),
        (Some("https://Storage.GoogleAPIs.com."), true),
        (
            Some("https://storage.europe-west3.rep.googleapis.com/"),
            true,
        ),
        (Some("https://storage.googleapis.com.example.org"), false),
        (Some("https://example.org/storage.googleapis.com"), false),
        (Some("not a URL"), false),
        (None, false),
    ] {
        assert_eq!(replaces_regardless(endpoint), expected, "{endpoint:?}");
    }
}
