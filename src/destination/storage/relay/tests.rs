use super::*;
use crate::destination::read_message;
use std::io::{Read, Write};

#[tokio::test]
async fn mapping_and_signing_make_progress_when_either_reader_pauses() {
    use crate::destination::storage::{serve, Signer};
    use crate::s3::authorization::started::Authority;
    let temp = crate::test_support::tempdir().unwrap();
    let path = temp.path().join("input");
    let count = 2 * mapping::CAPACITY + 17;
    let mut manifest = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
    for i in 0..count {
        writeln!(manifest, r#"{{"src":{{"encoding":"utf-8","value":"key"}},"dst":{{"encoding":"utf-8","value":"dir/{i}"}},"size":4}}"#).unwrap();
    }
    manifest.flush().unwrap();
    let args = crate::cli::Args::parse_args(
        &[
            "cp",
            "--from",
            "first://same",
            "--root",
            "in",
            "--mapping",
            path.to_str().unwrap(),
            "--data-via",
            "west",
            "--to",
            "second://same",
            "--into",
            "out",
            "--s3-profile",
            "first=one",
            "--s3-profile",
            "second=two",
            "--s3-endpoint",
            "first=https://first.example",
            "--s3-endpoint",
            "second=https://second.example",
        ]
        .into_iter()
        .map(Into::into)
        .collect::<Vec<_>>(),
    )
    .unwrap();
    let (writer, reader) =
        Authority::for_copy(&args, args.storage.options.as_ref().unwrap()).unwrap();
    let (client, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let relay = Relay::new(client, true).unwrap();
    let signer = tokio::task::spawn_blocking(move || {
        let inputs = mapping::Inputs::start(mapping::Selection {
            requests: peer.try_clone().unwrap(),
            args: Box::new(args),
            results: None,
        })
        .unwrap();
        let result = serve(
            &mut peer,
            &Signer::fixture(writer.request),
            Some(&Signer::fixture(reader.unwrap().request)),
            Some(inputs),
            || false,
        );
        assert_eq!(result.unwrap(), None);
    });
    // Nothing has read a record yet. The session can still authorize a GET.
    let url = relay
        .sign(true, Unsigned::new("GET", "in/key"))
        .await
        .unwrap();
    assert!(url
        .parse::<http::Uri>()
        .unwrap()
        .path()
        .ends_with("/in/key"));
    let (paused, waiting) = oneshot::channel();
    let (resume, next) = oneshot::channel();
    let mapping = relay.clone();
    let plan = tokio::task::spawn_blocking(move || {
        let mut barrier = Some((paused, next));
        let mut seen = 0;
        mapping
            .read_mapping(|record| {
                match record {
                    MappingRecord::Total(total) => assert_eq!(total, count as u64),
                    MappingRecord::Entry(line, entry) => {
                        assert_eq!(line, seen + 1);
                        assert_eq!(entry.src, b"key");
                        assert_eq!(entry.dst, format!("dir/{seen}").as_bytes());
                        assert_eq!(entry.size, Some(4));
                        seen += 1;
                        if seen == mapping::CAPACITY as u64 {
                            let (paused, next) = barrier.take().unwrap();
                            paused.send(()).unwrap();
                            next.blocking_recv().unwrap();
                        }
                    }
                    MappingRecord::End => unreachable!(),
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, count as u64);
    });
    waiting.await.unwrap();
    let url = relay
        .sign(false, Unsigned::new("PUT", "out/dir/1"))
        .await
        .unwrap();
    assert!(url
        .parse::<http::Uri>()
        .unwrap()
        .path()
        .ends_with("/out/dir/1"));
    resume.send(()).unwrap();
    plan.await.unwrap();
    relay.finish().await.unwrap();
    signer.await.unwrap();
}

#[tokio::test]
async fn a_selection_failure_leaves_signing_available_for_cleanup() {
    for failed_input in [true, false] {
        let (client, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let relay = Relay::new(client, true).unwrap();
        let signer = tokio::task::spawn_blocking(move || {
            assert!(matches!(
                read_message(&mut peer).unwrap(),
                SigningRequest::More
            ));
            write_message(
                &mut peer,
                &SigningReply::Mapping(vec![MappingRecord::Total(1)]),
            )
            .unwrap();
            if failed_input {
                write_message(&mut peer, &SigningReply::MappingFailed).unwrap();
            }
            let SigningRequest::Sign(batch) = read_message(&mut peer).unwrap() else {
                panic!("expected cleanup request");
            };
            assert_eq!(batch[0].method, "DELETE");
            if !failed_input {
                // This was already in flight when the planner stopped.
                write_message(&mut peer, &SigningReply::Mapping(vec![MappingRecord::End])).unwrap();
            }
            write_message(&mut peer, &SigningReply::Signed(vec!["cleanup".into()])).unwrap();
            assert!(matches!(
                read_message(&mut peer).unwrap(),
                SigningRequest::Finish
            ));
            write_message(&mut peer, &SigningReply::Finished).unwrap();
        });
        if failed_input {
            // The plan must learn about the failure even while it has
            // not taken a single entry from the queue.
            let mut failed = relay.mapping_failure().unwrap();
            assert!(*failed.wait_for(|failed| *failed).await.unwrap());
        }
        let reader = relay.clone();
        let result = tokio::task::spawn_blocking(move || {
            reader.read_mapping(|_| {
                ensure!(failed_input, "planner stopped");
                Ok(())
            })
        })
        .await
        .unwrap();
        let error = result.unwrap_err();
        if failed_input {
            assert!(
                error.to_string().contains("initiating machine"),
                "{error:#}"
            );
        } else {
            assert!(error.to_string().contains("planner stopped"), "{error:#}");
        }
        assert_eq!(
            relay
                .sign(
                    false,
                    Unsigned::new("DELETE", "out/object").query("uploadId", "id")
                )
                .await
                .unwrap(),
            "cleanup"
        );
        relay.finish().await.unwrap();
        signer.await.unwrap();
    }
}

#[tokio::test]
async fn a_disconnected_mapping_is_never_an_empty_selection() {
    let (client, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let relay = Relay::new(client, true).unwrap();
    write_message(
        &mut peer,
        &SigningReply::Mapping(vec![MappingRecord::Total(0)]),
    )
    .unwrap();
    drop(peer);
    let result = tokio::task::spawn_blocking(move || relay.read_mapping(|_| Ok(())))
        .await
        .unwrap();
    assert!(result.unwrap_err().to_string().contains("ended before"));
}

#[tokio::test]
async fn an_unrequested_mapping_cannot_take_the_place_of_a_signature() {
    let (relay, mut peer) = session();
    write_message(&mut peer, &SigningReply::Mapping(vec![MappingRecord::End])).unwrap();
    let error = relay
        .sign(true, Unsigned::new("GET", "key"))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("unexpected storage mapping"));
}

fn session() -> (Relay, std::os::unix::net::UnixStream) {
    let (client, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let timeout = Some(std::time::Duration::from_secs(10));
    peer.set_read_timeout(timeout).unwrap();
    peer.set_write_timeout(timeout).unwrap();
    (Relay::new(client, false).unwrap(), peer)
}

#[tokio::test]
async fn the_next_grant_can_send_before_the_first_signer_reply() {
    let (relay, mut peer) = session();
    let (seen, first) = oneshot::channel();
    let signer = tokio::task::spawn_blocking(move || {
        let SigningRequest::SignSource(batch) = read_message(&mut peer).unwrap() else {
            panic!("expected source request");
        };
        assert_eq!(batch, [Unsigned::new("GET", "same")]);
        seen.send(()).unwrap();
        // Wait for the next batch before replying to the first one.
        let SigningRequest::Sign(batch) = read_message(&mut peer).unwrap() else {
            panic!("expected destination requests");
        };
        assert_eq!(
            batch,
            [Unsigned::new("GET", "same"), Unsigned::new("GET", "next")]
        );
        for url in ["cancelled", "destination", "second"] {
            write_message(&mut peer, &SigningReply::Signed(vec![url.into()])).unwrap();
        }
        assert!(matches!(
            read_message(&mut peer).unwrap(),
            SigningRequest::Finish
        ));
        write_message(&mut peer, &SigningReply::Finished).unwrap();
    });

    let mut cancelled = Box::pin(relay.sign(true, Unsigned::new("GET", "same")));
    assert!(futures_util::poll!(&mut cancelled).is_pending());
    first.await.unwrap();
    drop(cancelled);
    // Both are queued on this turn of the single-threaded executor.
    let (one, two) = tokio::join!(
        relay.sign(false, Unsigned::new("GET", "same")),
        relay.sign(false, Unsigned::new("GET", "next")),
    );
    assert_eq!(one.unwrap(), "destination");
    assert_eq!(two.unwrap(), "second");
    relay.finish().await.unwrap();
    signer.await.unwrap();
}

#[tokio::test]
async fn invalid_replies_stop_the_session_and_release_every_waiter() {
    for reply in [
        SigningReply::Finished,
        SigningReply::Signed(vec![]),
        SigningReply::Signed(vec!["one".into(), "extra".into()]),
    ] {
        let (relay, mut peer) = session();
        let signer = tokio::task::spawn_blocking(move || {
            let _: SigningRequest = read_message(&mut peer).unwrap();
            write_message(&mut peer, &reply).unwrap();
        });
        let (a, b) = tokio::join!(
            relay.sign(true, Unsigned::new("GET", "first")),
            relay.sign(false, Unsigned::new("GET", "second")),
        );
        assert!(a.is_err() && b.is_err());
        assert!(relay.finish().await.is_err());
        signer.await.unwrap();
    }
}

#[tokio::test]
async fn every_queued_request_gets_the_reason_for_a_refusal() {
    let (relay, mut peer) = session();
    let signer = tokio::task::spawn_blocking(move || {
        for _ in 0..2 {
            let _: SigningRequest = read_message(&mut peer).unwrap();
        }
        write_message(&mut peer, &SigningReply::Error("outside grant".into())).unwrap();
    });
    let (a, b) = tokio::join!(
        relay.sign(true, Unsigned::new("GET", "first")),
        relay.sign(false, Unsigned::new("GET", "second")),
    );
    for result in [a, b] {
        assert!(result.unwrap_err().to_string().contains("outside grant"));
    }
    signer.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_request_left_in_the_queue_observes_session_failure() {
    let (requests, mut queue) = mpsc::channel(1);
    let (end, done) = watch::channel(None);
    let relay = Relay {
        requests,
        done,
        selection: None,
    };
    let fail = async {
        let queued = queue.recv().await.unwrap();
        end.send_replace(Some(Err("storage signer disconnected".into())));
        // Keep the reply sender alive as if it missed the final drain.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        drop(queued);
    };
    let (result, ()) = tokio::join!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            relay.sign(true, Unsigned::new("GET", "key"))
        ),
        fail
    );
    assert_eq!(
        result.unwrap().unwrap_err().to_string(),
        "storage signer disconnected"
    );
}

#[tokio::test]
async fn oversized_replies_are_rejected_before_reading_the_body() {
    let (relay, mut peer) = session();
    let signer = tokio::task::spawn_blocking(move || {
        let _: SigningRequest = read_message(&mut peer).unwrap();
        peer.write_all(&u32::MAX.to_be_bytes()).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    });
    let error = relay
        .sign(false, Unsigned::new("PUT", "key"))
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("invalid signing reply size"),
        "{error}"
    );
    signer.await.unwrap();
}
