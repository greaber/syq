//! Pipelining one more page of a sequential listing.
//!
//! Some stores give the next token before the first key. Make the ordinary
//! SDK request as soon as the token arrives. The result still goes through
//! the normal page checks and never takes effect before the previous page.
//! A failed page may cost one unused attempt. Dropping the walk cancels
//! both requests, since it polls them in the same task.
use super::super::listing::engine::Page;
use anyhow::Result;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use std::{cell::Cell, sync::Mutex};
use tokio::{sync::oneshot, time::Instant};

tokio::task_local! {
    static INTERESTED: Cell<Option<oneshot::Sender<String>>>;
    static PREVIEW: Cell<bool>;
}

pub(super) fn listing<B>(request: &http::Request<B>) -> bool {
    request.method() == http::Method::GET
        && request
            .uri()
            .query()
            .is_some_and(|query| query.split('&').any(|pair| pair == "list-type=2"))
}

pub(super) fn can_watch<B>(sent: Option<Instant>, response: &http::Response<B>) -> bool {
    sent.is_some_and(|sent| sent.elapsed() >= crate::s3::tuning::HIGH_LATENCY)
        && response.status() == http::StatusCode::OK
        && !response
            .headers()
            .contains_key(http::header::CONTENT_ENCODING)
}

pub(super) fn interested() -> bool {
    INTERESTED.try_with(|_| ()).is_ok()
}

pub(in crate::s3) fn previewing() -> bool {
    PREVIEW.try_with(|_| ()).is_ok()
}

/// Stop the first poll at submission. The connection driver can send and
/// buffer a response while the SDK waits for the caller to need it.
/// Only then can the SDK prepare a retry.
pub(super) async fn submitted() {
    if PREVIEW.try_with(|sent| sent.set(true)).is_ok() {
        tokio::task::yield_now().await;
    }
}

// Inspect a bounded prefix. Require a complete pair of simple fields, then
// the beginning of a Contents element. A split or missing header just leaves
// the ordinary continuation to the caller. Nothing here changes the SDK body.
const LIMIT: usize = 8192;

fn token(bytes: &[u8]) -> Option<String> {
    use aws_smithy_xml::decode::{try_data, Document};
    let text = match std::str::from_utf8(bytes) {
        Ok(all) => all,
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&bytes[..e.valid_up_to()]).ok()?,
        _ => return None,
    };
    let (header, _) = text.split_once("<Contents>")?;
    if header.contains("<!")
        || !header.contains("</NextContinuationToken>")
        || !header.contains("</IsTruncated>")
    {
        return None;
    }
    let mut doc = Document::new(&text[..header.len() + "<Contents>".len()]);
    let mut root = doc.root_element().ok()?;
    if !root.start_el().matches("ListBucketResult") {
        return None;
    }
    let mut answer = None;
    let mut truncated = false;
    while let Some(mut item) = root.next_tag() {
        match item.start_el().local() {
            "NextContinuationToken" if answer.is_none() => {
                let value = try_data(&mut item).ok()?;
                if item.next().is_some()
                    || value.is_empty()
                    || value.chars().any(|c| c.is_control())
                {
                    return None;
                }
                answer = Some(value.into_owned());
            }
            "IsTruncated" if !truncated => {
                if try_data(&mut item).ok()?.trim() != "true" || item.next().is_some() {
                    return None;
                }
                truncated = true;
            }
            "Contents" if truncated => return answer,
            "Contents" | "CommonPrefixes" | "IsTruncated" | "NextContinuationToken" => return None,
            _ => {}
        }
    }
    None
}

// Only the first answer to this call may start a speculative request. The
// usual deserializer and SDK retry policy remain responsible for the call.
pub(super) fn watch<B>(body: B) -> impl http_body::Body<Data = Bytes, Error = B::Error>
where
    B: http_body::Body<Data = Bytes>,
{
    use http_body_util::BodyExt;
    let mut notify = INTERESTED.try_with(Cell::take).ok().flatten();
    body.map_frame(move |frame| {
        if let Some(data) = frame.data_ref().filter(|d| !d.is_empty()) {
            if let Some(tx) = notify.take() {
                if let Some(value) = token(&data[..data.len().min(LIMIT)]) {
                    let _ = tx.send(value);
                }
            }
        }
        frame
    })
}

struct Read<'a> {
    token: String,
    next: oneshot::Receiver<String>,
    result: BoxFuture<'a, Result<Page>>,
}

#[derive(Default)]
pub(super) struct Continuations<'a> {
    // One listing, one fixed root. Dropping the listing cancels the read.
    saved: Mutex<Option<Read<'a>>>,
}

impl<'a> Continuations<'a> {
    pub(super) fn clear(&self) {
        let _ = self.saved.lock().unwrap().take();
    }

    pub(super) async fn page<F>(&self, token: &str, request: impl Fn(String) -> F) -> Result<Page>
    where
        F: std::future::Future<Output = Result<Page>> + Send + 'a,
    {
        let start = |value: String| {
            let (send, next) = oneshot::channel();
            let result = Box::pin(INTERESTED.scope(Cell::new(Some(send)), request(value.clone())));
            Read {
                token: value,
                next,
                result,
            }
        };
        let saved = self.saved.lock().unwrap().take();
        let mut current = saved
            .filter(|read| read.token == token)
            .unwrap_or_else(|| start(token.to_owned()));
        let hint = tokio::select! {
            biased;
            page = &mut current.result => return page,
            hint = &mut current.next => hint.ok(),
        };
        let Some(value) = hint.filter(|value| value != token) else {
            return current.result.await;
        };
        let mut next = start(value);
        // Try once on an existing connection. If preparation or sending
        // would have to wait, discard the attempt. In particular
        // do not hold a signed request until the preceding page finishes.
        let sent = PREVIEW
            .scope(Cell::new(false), async {
                futures_util::poll!(&mut next.result).is_pending() && PREVIEW.with(Cell::get)
            })
            .await;
        if !sent {
            drop(next);
            return current.result.await;
        }
        let page = current.result.await?;
        if page.next.as_ref() == Some(&next.token) {
            *self.saved.lock().unwrap() = Some(next);
        }
        Ok(page)
    }
}

#[cfg(test)]
mod tests;
