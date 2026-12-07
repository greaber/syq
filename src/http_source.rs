//! Download one HTTP resource into a staged local file.
use crate::{cli::Args, descriptor_copy::StreamPlacement};
use anyhow::{bail, ensure, Context, Result};
use http::{header, HeaderName, HeaderValue, Response, StatusCode};
use std::time::Duration;
use url::Url;

#[derive(Clone, Debug)]
pub(crate) struct Plan {
    pub url: Url,
    pub destination: Vec<u8>,
    pub placement: StreamPlacement,
}

pub(crate) fn validate(url: &Url) -> Result<()> {
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.host().is_some(),
        "expected an HTTP(S) URL"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "HTTP source URLs with embedded credentials are unsupported"
    );
    Ok(())
}

fn redirect(from: &Url, location: &str) -> Result<Url> {
    let next = from
        .join(location)
        .context("invalid HTTP redirect location")?;
    validate(&next)?;
    ensure!(
        from.scheme() != "https" || next.scheme() == "https",
        "refusing an HTTPS to HTTP redirect"
    );
    Ok(next)
}

/// Conditional headers identify the representation inspected at this URL.
/// A redirect starts a request for a different resource.
fn request(
    agent: &ureq::Agent,
    url: &mut Url,
    head: bool,
    mut condition: Option<(HeaderName, HeaderValue)>,
    redirects: &mut usize,
) -> Result<Response<ureq::Body>> {
    loop {
        let mut req = if head {
            agent.head(url.as_str())
        } else {
            agent.get(url.as_str())
        };
        if let Some((name, value)) = condition.take() {
            req = req.header(name, value);
        }
        let response = req
            .header(header::ACCEPT_ENCODING, "identity")
            .call()
            .context("HTTP source request failed")?;
        if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            return Ok(response);
        }
        ensure!(*redirects < 10, "HTTP source exceeded 10 redirects");
        *redirects += 1;
        *url = redirect(
            url,
            response
                .headers()
                .get(header::LOCATION)
                .context("HTTP redirect omitted Location")?
                .to_str()?,
        )?;
    }
}

fn last_modified(headers: &http::HeaderMap) -> Option<i64> {
    use aws_smithy_types::{date_time::Format, DateTime};
    DateTime::from_str(
        headers.get(header::LAST_MODIFIED)?.to_str().ok()?,
        Format::HttpDate,
    )
    .ok()
    .map(|t| t.secs())
}

fn content_length(headers: &http::HeaderMap) -> Result<Option<u64>> {
    headers
        .get(header::CONTENT_LENGTH)
        .map(|v| -> Result<u64> { Ok(v.to_str()?.parse()?) })
        .transpose()
        .context("invalid HTTP Content-Length")
}

fn complete(status: StatusCode) -> Result<()> {
    // An unsolicited 206 can have a perfectly valid length for only part
    // of the file. Publishing that response would silently truncate it.
    ensure!(
        status == StatusCode::OK,
        "HTTP source returned {status}, expected 200 OK"
    );
    Ok(())
}

pub(crate) fn download(plan: Plan, args: &Args) -> Result<i32> {
    let agent = crate::tls::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .build()
        .new_agent();
    let mut url = plan.url;
    let mut redirects = 0;
    let head = request(&agent, &mut url, true, None, &mut redirects)?;
    // GET-only signed URLs can reject HEAD with 403, even when GET is
    // permitted. The GET response is authoritative if HEAD was unavailable.
    let inspected = (head.status() == StatusCode::OK).then_some(head);
    let mut inspected_length = None;
    let mut response = match inspected {
        Some(head) if args.dry_run => head,
        inspected => {
            let condition = inspected.as_ref().and_then(|response| {
                let headers = response.headers();
                if let Some(tag) = headers
                    .get(header::ETAG)
                    .filter(|tag| tag.as_bytes().starts_with(b"\""))
                {
                    Some((header::IF_MATCH, tag.clone()))
                } else {
                    last_modified(headers)?;
                    Some((
                        header::IF_UNMODIFIED_SINCE,
                        headers[header::LAST_MODIFIED].clone(),
                    ))
                }
            });
            let inspected_url = url.clone();
            let get = request(&agent, &mut url, false, condition.clone(), &mut redirects)?;
            if get.status() == StatusCode::PRECONDITION_FAILED {
                bail!("HTTP source changed between HEAD and GET; retry the copy");
            }
            complete(get.status())?;
            if let Some((head, (name, value))) =
                inspected.zip(condition).filter(|_| inspected_url == url)
            {
                inspected_length = content_length(head.headers())?;
                let header = if name == header::IF_MATCH {
                    header::ETAG
                } else {
                    header::LAST_MODIFIED
                };
                ensure!(
                    get.headers().get(header).is_none_or(|v| v == value),
                    "HTTP source changed between HEAD and GET; retry the copy"
                );
            }
            get
        }
    };
    let length = content_length(response.headers())?;
    if let (Some(head), Some(get)) = (inspected_length, length) {
        ensure!(
            head == get,
            "HTTP source Content-Length changed between HEAD and GET"
        );
    }
    let length = length.or(inspected_length);
    if args.verbose != 0 && !args.quiet {
        if let Some(tag) = response.headers().get(header::ETAG) {
            crate::output::diagnostic!("HTTP ETag {tag:?}");
        }
    }
    let time = last_modified(response.headers());
    ensure!(
        !args.update || time.is_some(),
        "--if-exists=update-if-older requires an HTTP Last-Modified timestamp"
    );
    let metadata = time.map(|mtime| crate::proto::Meta {
        inode_metadata: None,
        mode: 0o666,
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        mtime,
        mtime_nsec: 0,
    });
    let copied = crate::descriptor_copy::write_local_stream(
        args,
        &plan.destination,
        &plan.placement,
        metadata,
        |stage| {
            let bytes = std::io::copy(&mut response.body_mut().as_reader(), stage)
                .context("HTTP download did not complete")?;
            ensure!(
                length.is_none_or(|size| bytes == size),
                "HTTP download length differs from Content-Length"
            );
            Ok(bytes)
        },
    )?;
    if !args.quiet {
        if let Some(bytes) = copied {
            crate::output::diagnostic!("Downloaded {bytes} bytes");
        } else if args.dry_run {
            crate::output::diagnostic!("HTTP download preview complete");
        } else {
            crate::output::diagnostic!("Skipped HTTP download under the destination policy");
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_downgrades_and_non_http_redirects() {
        let url = Url::parse("https://example.test/a").unwrap();
        assert!(redirect(&url, "http://example.test/b").is_err());
        assert!(redirect(&url, "file:///etc/hosts").is_err());
        assert_eq!(
            redirect(&url, "../b").unwrap().as_str(),
            "https://example.test/b"
        );
    }
}
