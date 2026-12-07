use super::*;

#[test]
fn object_uri_decodes_exactly_once_and_validates_components() {
    assert_eq!(
        Object::parse("gs://a.bucket/dir/caf%C3%A9%23%3F%252f")
            .unwrap()
            .key,
        "dir/café#?%2f"
    );
    assert_eq!(
        Object::parse("az://account123/our-container/dir/a+b")
            .unwrap()
            .key,
        "dir/a+b"
    );
    assert_eq!(
        Object::parse("az://account123/$root/blob").unwrap().store,
        Store::Azure {
            account: "account123".into(),
            container: "$root".into()
        }
    );
    for invalid in [
        "gs://bucket/a[b]",
        "gcs://bucket/key",
        "GS://bucket/key",
        "gs://bucket",
        "gs://bucket/",
        "gs://bucket/../k",
        "gs://bucket/a/%2E%2e/k",
        "gs://bucket/a%2Fb",
        "gs://bucket/a%5cb",
        "gs://bucket/a//b",
        "gs://bucket/a?sig=private",
        "gs://bucket/k#frag",
        "gs://user@bucket/k",
        "gs://bucket/k%0",
        "gs://bucket/%GG",
        "gs://bucket/%FF",
        "gs://bucket/x%00",
        "gs://bucket/a b",
        "gs://127.0.0.1/x",
        "gs://ab/x",
        "az://a/cnt/key",
        "az://account/a--b/key",
        "az://Account/abc/key",
        "az://account/c/key",
        "az://account/$other/key",
        "az://account/$ROOT/key",
        "az://account/container/",
        "az://account/container",
        "s3://bucket/../key",
    ] {
        assert!(Object::parse(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn gcs_alias_names_the_standard_scheme() {
    for argv in [
        vec!["cp", "file", "--to", "gcs://bucket/key"],
        vec!["cp", "--from", "gcs://bucket/key", "--as", "out"],
        vec!["cp", "file", "--to", "gcs://bucket"],
        vec!["cp", "--from", "gcs://bucket", "--as", "out"],
    ] {
        let failure =
            crate::cli::Args::parse_args(&argv.into_iter().map(Into::into).collect::<Vec<_>>())
                .err()
                .unwrap();
        assert_eq!(
            format!("{failure:#}"),
            "use gs://BUCKET/OBJECT for Google Cloud Storage"
        );
    }
}

#[test]
fn stream_cli_refuses_implicit_relay_and_file_policies() {
    for argv in [
        vec![
            "cp",
            "--from",
            "az://account/container/a",
            "--to",
            "gs://bucket/b",
        ],
        vec!["cp", "--dry-run", "file", "--to", "gs://bucket/key"],
        vec![
            "cp",
            "--object-stream",
            "--from",
            "s3://source/key",
            "--to",
            "server",
        ],
        vec![
            "cp",
            "--auth-from",
            "@laptop",
            "--from",
            "gs://bucket/key",
            "--as",
            "out",
        ],
        vec![
            "cp",
            "--source-endpoint",
            "https://example.org",
            "--from",
            "gs://bucket/key",
            "--as",
            "out",
        ],
    ] {
        assert!(crate::cli::Args::parse_args(
            &argv.into_iter().map(Into::into).collect::<Vec<_>>()
        )
        .is_err());
    }
}

#[tokio::test]
async fn credentials_never_appear_in_display_or_debug_errors() {
    for (uri, name, token, code, show_code) in [
        (
            "gs://bucket/key",
            "SYQ_GCS_ACCESS_TOKEN",
            "test-bearer",
            "BlobNotFound",
            false,
        ),
        (
            "az://account/container/key",
            "AZURE_STORAGE_SAS_TOKEN",
            "sv=1&sig=test-sas",
            "test-sas",
            false,
        ),
        (
            "az://account/container/key",
            "SYQ_AZURE_STORAGE_TOKEN",
            "test-azure-bearer",
            "test-azure-bearer",
            false,
        ),
        (
            "az://account/container/key",
            "SYQ_AZURE_STORAGE_TOKEN",
            "test-azure-bearer",
            "AuthorizationPermissionMismatch",
            true,
        ),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let client = http::HttpObject::connect(&Object::parse(uri).unwrap(), &|key| {
            Ok(if key == name {
                Some(token.into())
            } else if key.ends_with("_ENDPOINT") {
                Some(endpoint.clone())
            } else {
                None
            })
        })
        .unwrap();
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(socket.read_u8().await.unwrap());
            }
            assert!(String::from_utf8_lossy(&headers).contains(token));
            let response = format!(
                "HTTP/1.1 403 Forbidden\r\nx-ms-error-code: {code}\r\nContent-Length: {}\r\n\r\n{}",
                token.len(),
                token
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        };
        let (response, ()) = tokio::join!(client.get(), server);
        let failure = response.err().expect("expected denied request");
        for formatted in [format!("{failure:#}"), format!("{failure:?}")] {
            assert!(formatted.contains("403"));
            assert_eq!(formatted.contains(code), show_code, "{formatted}");
            assert!(!formatted.contains(token) && !formatted.contains("sig="));
        }
    }
}

#[tokio::test]
async fn input_checks_zero_length_overrun_and_truncated_final_frame() {
    let mut empty = Input::new(0, &b""[..]);
    assert!(empty.chunk(CHUNK).await.unwrap().is_none());
    for (length, data) in [(0, &b"x"[..]), (3, &b"four"[..]), (4, &b"one"[..])] {
        let mut input = Input::new(length, data);
        loop {
            match input.chunk(CHUNK).await {
                Err(_) => break,
                Ok(Some(_)) => continue,
                Ok(None) => panic!("accepted incorrect length"),
            }
        }
    }
}

#[test]
fn stream_endpoints_require_private_transport_for_credentials() {
    for endpoint in [
        "https://user:pass@example.com",
        "https://example.com/a?sig=key",
        "http://example.net",
        "file:///tmp",
        "https://example.com/#fragment",
    ] {
        assert!(uri::service_url(endpoint).is_err());
    }
    for endpoint in [
        "http://[::1]:8000/base",
        "http://127.0.0.1",
        "https://example.org",
    ] {
        assert!(uri::service_url(endpoint).is_ok());
    }
}

#[tokio::test]
async fn local_source_changed_before_last_frame_is_refused() {
    use std::os::unix::fs::FileExt;
    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("source");
    std::fs::write(&path, vec![1; 2 * CHUNK + 1]).unwrap();
    let mut input = Input::file(std::fs::File::open(&path).unwrap()).unwrap();
    assert!(input.chunk(CHUNK).await.unwrap().is_some());
    // The same size, rewritten in place after the first frame.
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.write_all_at(&[2; 16], 0).unwrap();
    file.set_modified(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1))
        .unwrap();
    let failure = loop {
        match input.chunk(CHUNK).await {
            Ok(Some(_)) => continue,
            Ok(None) => panic!("released the last frame of a changed source"),
            Err(failure) => break failure,
        }
    };
    assert_eq!(
        failure.to_string(),
        "source file changed during object stream"
    );
}

async fn frames(mut body: SdkBody, pause: Duration) -> Vec<u8> {
    use http_body_util::BodyExt;
    let mut received = Vec::new();
    while let Some(frame) = body.frame().await {
        received.extend_from_slice(frame.unwrap().data_ref().unwrap());
        tokio::time::sleep(pause).await;
    }
    received
}

#[tokio::test(start_paused = true)]
async fn uploads_are_bounded_by_progress_rather_than_duration() {
    // Accepting a frame every 59 seconds takes longer than REQUEST_TIMEOUT.
    let data = vec![7; 70 * CHUNK];
    let length = data.len() as u64;
    let (_, received) = Input::new(length, std::io::Cursor::new(data.clone()))
        .send(length, |body| async move {
            Ok(frames(body, Duration::from_secs(59)).await)
        })
        .await
        .unwrap();
    assert_eq!(received, data);

    // A destination that stops reading fails after a minute.
    let failure = Input::new(length, std::io::Cursor::new(data.clone()))
        .send(length, |mut body| async move {
            use http_body_util::BodyExt;
            body.frame().await;
            std::future::pending::<Result<()>>().await
        })
        .await
        .err()
        .unwrap();
    assert_eq!(
        failure.to_string(),
        "destination stopped accepting object data"
    );

    // The response must arrive within REQUEST_TIMEOUT of the last frame.
    let start = tokio::time::Instant::now();
    let failure = Input::new(length, std::io::Cursor::new(data))
        .send(length, |body| async move {
            frames(body, Duration::ZERO).await;
            std::future::pending::<Result<()>>().await
        })
        .await
        .err()
        .unwrap();
    assert_eq!(failure.to_string(), "object storage request timed out");
    assert_eq!(start.elapsed(), REQUEST_TIMEOUT);
}

#[test]
fn sas_errors_name_unknown_parameters_without_values() {
    for (token, expected) in [
        (
            "sv=1&sig=test-sas&extra=hidden-value",
            "invalid Azure SAS token: unrecognized parameter extra",
        ),
        (
            "sv=1&sig=test-sas&hidden-value",
            "invalid Azure SAS token: unrecognized parameter (malformed)",
        ),
        ("sv=1&se=2", "invalid Azure SAS token: no signature (sig)"),
    ] {
        let failure = http::HttpObject::connect(
            &Object::parse("az://account/container/key").unwrap(),
            &|key| Ok((key == "AZURE_STORAGE_SAS_TOKEN").then(|| token.into())),
        )
        .err()
        .unwrap();
        assert_eq!(format!("{failure:#}"), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn destination_that_never_reads_the_body_fails_within_a_minute() {
    let start = tokio::time::Instant::now();
    let failure = Input::new(1, &b"x"[..])
        .send(1, |body| async move {
            let _held = body;
            std::future::pending::<Result<()>>().await
        })
        .await
        .err()
        .unwrap();
    assert_eq!(
        failure.to_string(),
        "destination stopped accepting object data"
    );
    assert_eq!(start.elapsed(), READ_TIMEOUT);
}

#[tokio::test]
async fn empty_put_bounds_tls_setup_and_allows_a_slow_connected_response() {
    for uri in ["gs://bucket/key", "az://account/container/key"] {
        for stall_tls in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let scheme = if stall_tls { "https" } else { "http" };
            let endpoint = format!("{scheme}://{}", listener.local_addr().unwrap());
            let client = http::HttpObject::connect(&Object::parse(uri).unwrap(), &|name| {
                Ok(Some(if name.ends_with("_ENDPOINT") {
                    endpoint.clone()
                } else {
                    "token".into()
                }))
            })
            .unwrap();
            let put = Input::new(0, &b""[..]).send(0, |body| client.put(0, body));
            let peer = async {
                let (mut socket, _) = listener.accept().await.unwrap();
                if stall_tls {
                    // The client has started its TLS handshake.
                    assert_eq!(socket.read_u8().await.unwrap(), 0x16);
                } else {
                    let mut headers = Vec::new();
                    while !headers.ends_with(b"\r\n\r\n") {
                        headers.push(socket.read_u8().await.unwrap());
                    }
                    assert!(headers.starts_with(b"PUT "));
                }
                tokio::time::pause();
                tokio::time::advance(READ_TIMEOUT + Duration::from_secs(1)).await;
                if !stall_tls {
                    let status = if uri.starts_with("az:") {
                        "201 Created"
                    } else {
                        "200 OK"
                    };
                    socket
                        .write_all(
                            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                        )
                        .await
                        .unwrap();
                }
                // Keep the connection open while the client observes the result.
                socket
            };
            let (result, _socket) = tokio::join!(put, peer);
            tokio::time::resume();
            if stall_tls {
                assert_eq!(
                    result.err().unwrap().to_string(),
                    "object storage connection timed out"
                );
            } else {
                result.unwrap();
            }
        }
    }
}
