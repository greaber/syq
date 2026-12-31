use super::*;
use http_body_util::BodyExt;
use std::sync::Arc;
use tokio::time::{sleep, Duration, Instant};

fn xml(value: &str) -> String {
    format!(
        r#"<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>test</Name><IsTruncated>true</IsTruncated><NextContinuationToken>{value}</NextContinuationToken><Contents><Key>data, with ü</Key></Contents></ListBucketResult>"#
    )
}

#[test]
fn an_opaque_token_after_a_complete_header() {
    let data = xml("x/abc+a&amp;b%20=");
    let end = data.find("<Contents>").unwrap() + "<Contents>".len();
    for n in 0..data.len() {
        let actual = token(&data.as_bytes()[..n]);
        if n < end {
            assert!(actual.is_none());
        } else {
            assert_eq!(actual.as_deref(), Some("x/abc+a&b%20="));
        }
    }
    let with_prolog = format!(r#"<?xml version="1.0" encoding="UTF-8"?>{data}"#);
    assert_eq!(
        token(with_prolog.as_bytes()).as_deref(),
        Some("x/abc+a&b%20=")
    );
    let different = data
        .replace("<IsTruncated>true</IsTruncated>", "")
        .replace("<Contents>", "<IsTruncated>true</IsTruncated><Contents>");
    assert_eq!(token(different.as_bytes()), Some("x/abc+a&b%20=".into()));
    for invalid in [
        xml(""),
        xml("x&#13;y"),
        xml("x<Other>n</Other>"),
        xml("x<!--comment-->y"),
        xml("x&what;"),
        data.replace("true", "false"),
        data.replace("true", "true<A/>"),
        data.replace("true", "true</IsTruncated><IsTruncated>true"),
        data.replace("ListBucketResult", "Foo"),
        data.replace("<Name>", "<CommonPrefixes><Name>"),
        data.replace("<Name>", "<Name><Other>"),
        data.replace(
            "<NextContinuationToken>",
            "<Contents><NextContinuationToken>",
        ),
        data.replace(
            "<Contents>",
            "<NextContinuationToken>duplicate</NextContinuationToken><Contents>",
        ),
        data.replace("</IsTruncated>", ""),
        data.replace("</NextContinuationToken>", ""),
    ] {
        assert_eq!(token(invalid.as_bytes()), None, "{invalid}");
    }
}

async fn header(data: &str) {
    let body = watch(http_body_util::Full::new(Bytes::copy_from_slice(
        data.as_bytes(),
    )));
    assert_eq!(
        body.collect().await.unwrap().to_bytes().as_ref(),
        data.as_bytes()
    );
}

#[tokio::test]
async fn only_the_first_response_can_offer_a_page() {
    assert!(!interested());
    header(&xml("unused")).await;
    for (first, expected) in [
        (xml("first"), Some("first")),
        (xml(""), None),
        (xml(&"x".repeat(LIMIT)), None),
    ] {
        let (send, recv) = oneshot::channel();
        INTERESTED
            .scope(Cell::new(Some(send)), async {
                assert!(interested());
                header(&first).await;
                header(&xml("second")).await;
            })
            .await;
        assert_eq!(recv.await.ok().as_deref(), expected);
        assert!(!interested());
    }
}

fn listing(next: Option<&str>) -> Result<Page> {
    Ok(Page {
        next: next.map(str::to_owned),
        complete: next.is_none(),
        ..Page::default()
    })
}

#[tokio::test(start_paused = true)]
async fn overlaps_the_next_page_and_delivers_it_only_in_order() {
    let began = Instant::now();
    for (delay, expected) in [(25, 100), (250, 250)] {
        let stream = Continuations::default();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let start = began.elapsed();
        let send = |name: String| {
            let calls = calls.clone();
            async move {
                calls.lock().unwrap().push(name.clone());
                match name.as_str() {
                    "A" => {
                        header(&xml("B")).await;
                        sleep(Duration::from_millis(100)).await;
                        listing(Some("B"))
                    }
                    "B" => {
                        let response = sleep(Duration::from_millis(delay));
                        submitted().await;
                        response.await;
                        listing(None)
                    }
                    _ => unreachable!(),
                }
            }
        };
        let page = stream.page("A", send).await.unwrap();
        assert_eq!(page.next.as_deref(), Some("B"));
        assert_eq!(began.elapsed() - start, Duration::from_millis(100));
        assert_eq!(*calls.lock().unwrap(), ["A", "B"]);
        assert!(stream.page("B", send).await.unwrap().complete);
        assert_eq!(began.elapsed() - start, Duration::from_millis(expected));
        assert_eq!(*calls.lock().unwrap(), ["A", "B"]);
    }
}

#[tokio::test(start_paused = true)]
async fn an_error_belongs_to_its_own_page() {
    for fail_first in [false, true] {
        let stream = Continuations::default();
        let send = |name: String| async move {
            if name == "A" {
                header(&xml("B")).await;
                sleep(Duration::from_millis(50)).await;
                if !fail_first {
                    return listing(Some("B"));
                }
            }
            submitted().await;
            anyhow::bail!("refused {name}");
        };
        let page = stream.page("A", send).await;
        if fail_first {
            assert_eq!(page.unwrap_err().to_string(), "refused A");
            assert!(stream.saved.lock().unwrap().is_none());
        } else {
            assert_eq!(page.unwrap().next.as_deref(), Some("B"));
            let second = stream
                .page("B", |_| std::future::pending())
                .await
                .unwrap_err();
            assert_eq!(second.to_string(), "refused B");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_discarded_page_leaves_no_work_behind() {
    for hint in ["A", "B"] {
        for actual in [Some("B"), Some("C"), None] {
            let stream = Continuations::default();
            let open = Arc::new(());
            let started = Arc::new(Mutex::new(Vec::new()));
            let calls = |name: String| {
                let started = started.clone();
                let open = open.clone();
                async move {
                    let _until_cancelled = open;
                    started.lock().unwrap().push(name.clone());
                    if name == "A" {
                        header(&xml(hint)).await;
                        sleep(Duration::from_millis(10)).await;
                        return listing(actual);
                    }
                    submitted().await;
                    std::future::pending().await
                }
            };
            assert_eq!(
                stream.page("A", calls).await.unwrap().next.as_deref(),
                actual
            );
            assert_eq!(
                started.lock().unwrap().len(),
                if hint == "A" { 1 } else { 2 }
            );
            assert_eq!(
                Arc::strong_count(&open),
                if hint == "B" && actual == Some("B") {
                    2
                } else {
                    1
                }
            );
            assert!(
                stream
                    .page("other", |_| std::future::ready(listing(None)))
                    .await
                    .unwrap()
                    .complete
            );
            assert_eq!(Arc::strong_count(&open), 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn cancelling_the_walk_drops_both_requests() {
    let stream = Continuations::default();
    let open = Arc::new(());
    let live = open.clone();
    {
        let work = stream.page("A", move |name: String| {
            let live = live.clone();
            async move {
                let _until_cancelled = live;
                if name == "A" {
                    header(&xml("B")).await;
                }
                submitted().await;
                std::future::pending().await
            }
        });
        tokio::pin!(work);
        tokio::select! {
            _ = &mut work => panic!("both requests should be pending"),
            _ = sleep(Duration::from_millis(10)) => assert_eq!(Arc::strong_count(&open), 4),
        }
    }
    assert_eq!(Arc::strong_count(&open), 1);
}

#[tokio::test(start_paused = true)]
async fn fresh_listings_ignore_pages_from_an_earlier_walk() {
    let stream = Continuations::default();
    let first = |name: String| async move {
        if name == "A" {
            header(&xml("B")).await;
            sleep(Duration::from_millis(50)).await;
            return listing(Some("B"));
        }
        submitted().await;
        anyhow::bail!("earlier walk");
    };
    stream.page("A", first).await.unwrap();
    assert!(stream.saved.lock().unwrap().is_some());
    stream.clear();
    assert!(
        stream
            .page("B", |_| async { listing(None) })
            .await
            .unwrap()
            .complete
    );
}

#[tokio::test(start_paused = true)]
async fn never_starts_a_third_page_while_the_first_is_pending() {
    let stream = Continuations::default();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let start = |name: String| {
        let calls = calls.clone();
        async move {
            calls.lock().unwrap().push(name.clone());
            submitted().await;
            let (next, wait) = match name.as_str() {
                "A" => ("B", 50),
                "B" => ("C", 100),
                "C" => return listing(None),
                _ => unreachable!(),
            };
            header(&xml(next)).await;
            sleep(Duration::from_millis(wait)).await;
            listing(Some(next))
        }
    };
    let a = stream.page("A", start).await.unwrap();
    assert_eq!(*calls.lock().unwrap(), ["A", "B"]);
    let b = stream
        .page(a.next.as_deref().unwrap(), start)
        .await
        .unwrap();
    assert_eq!(*calls.lock().unwrap(), ["A", "B", "C"]);
    assert!(
        stream
            .page(b.next.as_deref().unwrap(), start)
            .await
            .unwrap()
            .complete
    );
    assert_eq!(*calls.lock().unwrap(), ["A", "B", "C"]);
}

#[tokio::test(start_paused = true)]
async fn only_the_first_shared_attempt_can_start_before_the_previous_page_finishes() {
    for spare in [false, true] {
        let stream = Continuations::default();
        let began = Instant::now();
        let times = Arc::new(Mutex::new(Vec::new()));
        let request = |name: String| {
            let times = times.clone();
            async move {
                if name == "A" {
                    header(&xml("B")).await;
                    sleep(Duration::from_millis(60)).await;
                    return listing(Some("B"));
                }
                for _ in 0..2 {
                    if !spare && previewing() {
                        std::future::pending::<()>().await;
                    }
                    times.lock().unwrap().push(began.elapsed().as_millis());
                    submitted().await;
                }
                listing(None)
            }
        };
        stream.page("A", request).await.unwrap();
        assert_eq!(times.lock().unwrap().len(), usize::from(spare));
        assert!(stream.page("B", request).await.unwrap().complete);
        assert_eq!(*times.lock().unwrap(), [if spare { 0 } else { 60 }, 60]);
    }
}
