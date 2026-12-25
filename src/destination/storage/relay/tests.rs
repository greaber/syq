use super::*;
use crate::destination::read_message;
use std::io::{Read, Write};

fn session() -> (Relay, std::os::unix::net::UnixStream) {
    let (client, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let timeout = Some(std::time::Duration::from_secs(10));
    peer.set_read_timeout(timeout).unwrap();
    peer.set_write_timeout(timeout).unwrap();
    (Relay::new(client).unwrap(), peer)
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
    let relay = Relay { requests, done };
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
