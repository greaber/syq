use super::*;
use std::sync::{Arc, Mutex};

/// A service that answers a HEAD with `head`, and accepts every write.
#[derive(Clone, Debug)]
struct Service {
    head: u16,
    requests: Arc<Mutex<Vec<(String, String)>>>,
}

impl HttpConnector for Service {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let uri = request.uri().split('?').next().unwrap().to_owned();
        let method = request.method().to_owned();
        let status = if method == "HEAD" { self.head } else { 200 };
        self.requests.lock().unwrap().push((method, uri));
        let mut response = HttpResponse::new(status.try_into().unwrap(), SdkBody::empty());
        // The SDK cannot read this one.
        if status == 200 {
            response.headers_mut().insert("content-length", "none");
        }
        HttpConnectorFuture::ready(Ok(response))
    }
}

fn client(head: u16) -> (Client, Service) {
    let service = Service {
        head,
        requests: Arc::default(),
    };
    let answering = service.clone();
    let builder = Builder::new()
        .behavior_version_latest()
        .region(Region::new("auto"))
        .credentials_provider(aws_sdk_s3::config::Credentials::new(
            "test", "test", None, None, "fixture",
        ))
        .retry_config(RetryConfig::disabled())
        .endpoint_url("https://storage.googleapis.com")
        .force_path_style(true)
        .http_client(http_client_fn(move |_, _| {
            SharedHttpConnector::new(answering.clone())
        }));
    (Client::from_conf(ask_first(builder).build()), service)
}

#[tokio::test]
async fn a_write_that_must_create_its_object_asks_for_it_first() {
    const KEY: &str = "/odd key/ü+&?#%2F";
    const URI: &str = "https://storage.googleapis.com/bucket//odd%20key/%C3%BC%2B%26%3F%23%252F";
    // What HEAD answers, whether the object is written, and what the write says.
    for (head, written, expected) in [
        (404, true, None),
        (200, false, Some(412)),
        (204, false, Some(412)),
        // Nobody knows if it is there.
        (403, false, None),
        (503, false, None),
    ] {
        let (client, service) = client(head);
        let put = client.put_object().bucket("bucket").key(KEY);
        let result = put.if_none_match("*").send().await;
        assert_eq!(result.is_ok(), written, "{head}");
        if let Err(error) = result {
            let status = error.raw_response().map(|r| r.status().as_u16());
            assert_eq!(status, expected, "{head}");
            // The HEAD has been tried again as often as it may be.
            let permanent = crate::s3::retry::permanent(&error);
            assert_eq!(permanent, expected.is_none(), "{head}");
        }
        let mut requests = vec![("HEAD".to_owned(), URI.to_owned())];
        requests.extend(written.then(|| ("PUT".to_owned(), URI.to_owned())));
        assert_eq!(*service.requests.lock().unwrap(), requests, "{head}");
    }
}

#[tokio::test]
async fn copies_and_uploads_in_parts_ask_as_well_and_other_writes_do_not() {
    let (client, service) = client(404);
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
    let requests: Vec<_> = requests
        .iter()
        .map(|(method, uri)| (method.as_str(), uri.rsplit('/').next().unwrap()))
        .collect();
    assert_eq!(
        requests,
        [
            ("HEAD", "copy"),
            ("PUT", "copy"),
            ("HEAD", "parts"),
            ("POST", "parts"),
            ("PUT", "plain"),
        ]
    );
}

#[test]
fn only_google_replaces_objects_regardless() {
    for (endpoint, expected) in [
        (Some("https://storage.googleapis.com"), true),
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
