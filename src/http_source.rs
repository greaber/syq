//! Download one HTTP resource into a staged local file.
mod parts;
mod report;
mod resume;

use crate::process::signals;
use crate::{
    bwlimit::BandwidthLimit,
    cli::Args,
    descriptor_copy::{StreamPlacement, StreamWrite},
    output::display_name,
    progress::{human, Progress},
};
use anyhow::{ensure, Context, Result};
use http::{header, HeaderName, HeaderValue, Response, StatusCode};
use std::sync::{
    atomic::{AtomicBool, Ordering::Relaxed},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use url::Url;

#[derive(Clone, Debug)]
pub(crate) struct Plan {
    pub url: Url,
    pub destination: Vec<u8>,
    pub placement: StreamPlacement,
}

impl Plan {
    /// Use only the resolved local name. The original and redirected URLs
    /// can both contain signed queries.
    fn destination_name(&self) -> String {
        let mut path = self.destination.clone();
        if let Some(name) = &self.placement.name {
            if !path.ends_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(name);
        }
        display_name(&path).into_owned()
    }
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

/// Follow redirects from `url`, leaving it where they led. Also returns how
/// long the last server took to answer.
fn request(
    agent: &ureq::Agent,
    url: &mut Url,
    head: bool,
    headers: &[(HeaderName, HeaderValue)],
) -> Result<(Response<ureq::Body>, Duration)> {
    let mut redirects = 0;
    loop {
        // Fragments identify positions within the same HTTP resource.
        url.set_fragment(None);
        let mut req = if head {
            agent.head(url.as_str())
        } else {
            agent.get(url.as_str())
        };
        for (name, value) in headers {
            req = req.header(name, value);
        }
        let asked = Instant::now();
        let response = req
            .header(header::ACCEPT_ENCODING, "identity")
            .call()
            .map_err(request_error)
            .context("HTTP source request failed")?;
        if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            return Ok((response, asked.elapsed()));
        }
        ensure!(redirects < 10, "HTTP source exceeded 10 redirects");
        redirects += 1;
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

fn request_error(error: ureq::Error) -> anyhow::Error {
    // Neither the signed request URI nor the names from a failed certificate
    // check belong in diagnostics. TLS handshakes can fail within socket I/O.
    let tls = match &error {
        ureq::Error::BadUri(_) | ureq::Error::RequireHttpsOnly(_) => {
            return anyhow::anyhow!("invalid HTTP source address");
        }
        ureq::Error::Rustls(tls) => Some(tls),
        ureq::Error::Io(io) => io.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()),
        _ => None,
    };
    if matches!(
        tls,
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidForNameContext { .. }
        ))
    ) {
        return anyhow::anyhow!("TLS certificate is not valid for the HTTP server name");
    }
    error.into()
}

fn last_modified(headers: &http::HeaderMap) -> Option<i64> {
    http_date(headers.get(header::LAST_MODIFIED)?)
}

fn http_date(value: &HeaderValue) -> Option<i64> {
    use aws_smithy_types::{date_time::Format, DateTime};
    DateTime::from_str(value.to_str().ok()?, Format::HttpDate)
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

/// Whether the body says itself where it ends.
fn framed(headers: &http::HeaderMap) -> bool {
    let codings = headers
        .get_all(header::TRANSFER_ENCODING)
        .iter()
        .next_back();
    codings.is_some_and(|codings| {
        codings
            .as_bytes()
            .to_ascii_lowercase()
            .ends_with(b"chunked")
    })
}

/// The length that HEAD gives for the file at `url`. A response that only
/// ends with its connection does not show whether it is complete.
fn length_from_head(agent: &ureq::Agent, url: &Url, get: &http::HeaderMap) -> Result<Option<u64>> {
    let mut inspected = url.clone();
    let (head, _) = request(agent, &mut inspected, true, &[])
        .context("check the length of an HTTP source that did not announce it")?;
    let status = head.status();
    // The server may not answer HEAD here. One that has a problem may have
    // had that before the end of the file.
    let problem = status.is_server_error() && status != StatusCode::NOT_IMPLEMENTED;
    ensure!(
        !problem && status != StatusCode::TOO_MANY_REQUESTS,
        "HTTP source did not announce its length, and returned {status} when asked for it"
    );
    if status != StatusCode::OK || inspected != *url {
        return Ok(None);
    }
    let head = head.headers();
    let same = [header::ETAG, header::LAST_MODIFIED]
        .iter()
        .all(|name| (get.get(name).zip(head.get(name))).is_none_or(|(a, b)| a == b));
    ensure!(
        same,
        "HTTP source changed during the download; retry the copy"
    );
    content_length(head)
}

/// Do something that waits for the network, unless a signal ends the download
/// first. The thread then ends with the process.
fn cancellable<T: Send + 'static>(
    cancelled: &AtomicBool,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    use std::sync::mpsc::{sync_channel, RecvTimeoutError};
    let (sender, result) = sync_channel(1);
    std::thread::Builder::new()
        .name("http-request".into())
        .spawn(move || sender.send(work()))?;
    loop {
        check_cancelled(cancelled)?;
        match result.recv_timeout(Duration::from_millis(100)) {
            Ok(result) => return result,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => anyhow::bail!("an HTTP request thread ended"),
        }
    }
}

struct Transfer<'a> {
    progress: &'a Progress,
    limit: Option<Arc<BandwidthLimit>>,
    cancelled: Arc<AtomicBool>,
}

impl Transfer<'_> {
    /// Like filesystem copies, count only the bytes to download toward
    /// progress and ETA. Starting over keeps the same network budget.
    fn start_attempt(&self, size: u64, reused: u64) {
        self.progress.bytes_done.store(0, Relaxed);
        self.progress.bytes_total.store(size - reused, Relaxed);
        self.progress.bytes_unchanged.store(reused, Relaxed);
    }
}

/// Write the whole file from one response, which `length` and what HEAD says
/// have to agree with.
fn copy_whole(
    agent: &ureq::Agent,
    url: &Url,
    response: Response<ureq::Body>,
    length: Option<u64>,
    stage: &mut std::fs::File,
    transfer: &Transfer<'_>,
) -> Result<u64> {
    let (parts, body) = response.into_parts();
    let headers = parts.headers;
    let bytes = copy_body(body, stage, transfer)?;
    let length = match length {
        None if !framed(&headers) => {
            let (agent, url) = (agent.clone(), url.clone());
            cancellable(&transfer.cancelled, move || {
                length_from_head(&agent, &url, &headers)
            })?
        }
        length => length,
    };
    ensure!(
        length.is_none_or(|size| bytes == size),
        "HTTP download length differs from Content-Length"
    );
    Ok(bytes)
}

/// The server has another version of the file now.
#[derive(Debug)]
struct Changed;
impl std::fmt::Display for Changed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HTTP source changed during the download; retry the copy")
    }
}
impl std::error::Error for Changed {}

/// Begin the download at `url` anew with a single response, after parts of it
/// could not be had. Fails unless that is of the version and `size` that the
/// `first` response had.
fn begin_anew(
    agent: &ureq::Agent,
    url: &Url,
    (first, size): (&http::HeaderMap, u64),
    stage: &mut std::fs::File,
    transfer: &Transfer<'_>,
) -> Result<u64> {
    use std::io::Seek;
    let (response, url) = {
        let (agent, mut url) = (agent.clone(), url.clone());
        cancellable(&transfer.cancelled, move || {
            let (response, _) = request(&agent, &mut url, false, &[])?;
            Ok((response, url))
        })?
    };
    complete(response.status())?;
    let headers = response.headers();
    let same = [header::ETAG, header::LAST_MODIFIED]
        .iter()
        .all(|name| headers.get(name) == first.get(name));
    let length = content_length(headers)?;
    ensure!(same && length.is_none_or(|length| length == size), Changed);
    // What is there already is the same.
    stage.rewind()?;
    // The full response replaces all the ranges, even those from a previous run.
    transfer.start_attempt(size, 0);
    // Without a length of its own, being as long as before does not show that
    // it is complete.
    let bytes = copy_whole(agent, &url, response, length, stage, transfer)?;
    ensure!(bytes == size, Changed);
    Ok(bytes)
}

pub(crate) fn download(plan: &Plan, args: &Args) -> Result<i32> {
    let progress = report::start(args)?;
    let transfer = Transfer {
        progress: &progress,
        limit: (args.transfer.bwlimit_bytes > 0)
            .then(|| Arc::new(BandwidthLimit::new(args.transfer.bwlimit_bytes))),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let ticker = progress.spawn_ticker();
    let outcome = download_file(plan, args, &transfer);
    drop(ticker);
    report::finish(args, plan, &progress, &outcome);
    outcome.map(|_| 0)
}

fn download_file(plan: &Plan, args: &Args, transfer: &Transfer<'_>) -> Result<StreamWrite> {
    let config = crate::tls::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .max_idle_connections(parts::MOST)
        .max_idle_connections_per_host(parts::MOST)
        .build();
    let agent = crate::connect::agent(config);
    let mut url = plan.url.clone();
    // GET-only signed URLs can reject HEAD with 403, even when GET is
    // permitted, so a preview then asks for the file without reading it.
    let head = (args.dry_run)
        .then(|| request(&agent, &mut url, true, &[]))
        .transpose()?
        .filter(|(head, _)| head.status() == StatusCode::OK);
    let (response, setup) = match head {
        Some(head) => head,
        None => {
            url = plan.url.clone();
            let get = request(&agent, &mut url, false, &[])?;
            complete(get.0.status())?;
            get
        }
    };
    let length = content_length(response.headers())?;
    transfer.progress.scanned.store(1, Relaxed);
    if let Some(size) = length {
        transfer.progress.bytes_total.store(size, Relaxed);
        transfer.progress.scan_done.store(true, Relaxed);
    }
    if args.verbose != 0 && !args.quiet && response.headers().contains_key(header::ETAG) {
        // A server can echo signed URL parameters in the ETag.
        crate::output::diagnostic!("HTTP server supplied an ETag");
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
    // From here a private stage can exist. A signal ends the download through
    // the error path, which removes it, or records what it holds.
    let cancelled = &transfer.cancelled;
    let _signals = cancel_on_signals(cancelled)?;
    let source = length.and_then(|size| {
        parts::Source::new(&agent, (&plan.url, &url), response.headers(), size, setup)
    });
    let mut recovery = None;
    let mut kept = 0;
    let copied = crate::descriptor_copy::write_local_stream(
        args,
        &plan.destination,
        &plan.placement,
        metadata,
        || check_cancelled(cancelled),
        |stage, place| {
            recovery = resume::Recovery::open(&plan.url, place, source.as_ref());
            let anew = |why: &str| {
                if !args.quiet {
                    let name = plan.destination_name();
                    crate::output::diagnostic!("Starting {name} over: {why}");
                }
            };
            let Some(source) = source else {
                if recovery
                    .as_ref()
                    .is_some_and(|recovery| recovery.has_earlier())
                {
                    anew("the server does not offer the rest alone any more");
                }
                return copy_whole(&agent, &url, response, length, stage, transfer);
            };
            let size = source.size();
            let check = || check_cancelled(cancelled);
            let (first, body) = response.into_parts();
            let mut body = Some(body);
            let mut before = resume::Written::default();
            if let Some(recovery) = &mut recovery {
                match recovery.donor(stage) {
                    Some(Ok(donor)) => {
                        // It would bring the whole file once more.
                        body = None;
                        let seeded = recovery.seed(stage, donor, &check);
                        kept = recovery.kept();
                        place.keep.set(recovery.keeps_stage());
                        before = seeded?;
                    }
                    Some(Err(why)) => anew(why),
                    None => {}
                }
            }
            transfer.start_attempt(size, before.bytes());
            if before.bytes() > 0 && !args.quiet {
                crate::output::diagnostic!(
                    "Resuming {}: {} of {} downloaded before",
                    plan.destination_name(),
                    human(before.bytes()),
                    human(size)
                );
            }
            if let Err(error) = crate::fsops::preallocate_download(stage, size) {
                // It can have got a part of the room.
                if let Some(recovery) = &recovery {
                    recovery.trim(stage);
                }
                return Err(error);
            }
            let (began, resumed) = (Instant::now(), before.bytes() > 0);
            let written = Arc::new(Mutex::new(before));
            // Writing it all to the disk can take long. A signal during that ends
            // the download too, and then what took long to get here is kept.
            let flush = |stage: &std::fs::File| {
                if resumed || began.elapsed() >= resume::worth_keeping() {
                    stage.sync_all()?;
                    #[cfg(debug_assertions)]
                    crate::fsops::test_race_barrier(
                        "SYQ_TEST_HTTP_FLUSHED_READY_FILE",
                        "SYQ_TEST_HTTP_FLUSHED_CONTINUE_FILE",
                        "HTTP download flush",
                    )?;
                }
                check()
            };
            let fetch = || {
                let failed = parts::download(source, body, stage, &written, transfer)?;
                if failed.is_none() {
                    flush(stage)?;
                }
                Ok(failed)
            };
            let result = match &mut recovery {
                Some(recovery) => {
                    let complete = |result: &Result<_>| matches!(result, Ok(None));
                    let result = recovery.during(stage, &written, fetch, complete);
                    kept = recovery.kept();
                    place.keep.set(recovery.keeps_stage());
                    if result.is_err() {
                        recovery.trim(stage);
                    }
                    result
                }
                None => fetch(),
            };
            let Some(error) = result? else {
                kept = 0;
                return Ok(size);
            };
            let whole = begin_anew(&agent, &plan.url, (&first.headers, size), stage, transfer)
                .and_then(|bytes| flush(stage).map(|()| bytes));
            if whole.as_ref().is_err_and(|error| error.is::<Changed>()) {
                // Nothing can complete what is there any more.
                kept = 0;
                place.keep.set(false);
            } else if let (Err(_), Some(recovery)) = (&whole, &recovery) {
                recovery.trim(stage);
            }
            check()?;
            let whole = whole.with_context(|| {
                format!("HTTP download did not complete ({error:#}), nor did another attempt")
            })?;
            kept = 0;
            Ok(whole)
        },
    );
    if let Some(recovery) = recovery {
        if copied.is_ok() || (kept == 0 && !recovery.has_earlier()) {
            recovery.end();
        }
    }
    if let (Err(_), Some(size), 1.., false) = (&copied, length, kept, args.quiet) {
        crate::output::diagnostic!("{}", resume::message(kept, size));
    }
    let copied = copied.with_context(|| format!("HTTP download to {}", plan.destination_name()))?;
    if !args.quiet {
        let destination = plan.destination_name();
        match copied {
            StreamWrite::Written(bytes) | StreamWrite::Unchanged(bytes) => {
                crate::output::diagnostic!("Downloaded {} → {destination}", human(bytes));
            }
            StreamWrite::Preview { .. } => {
                let plan = match length {
                    Some(bytes) => format!("Would download {} → {destination}", human(bytes)),
                    None => format!("Would download → {destination} · size unknown"),
                };
                crate::output::diagnostic!("{plan} · write access not tested");
            }
            StreamWrite::Skipped => {
                let reason = if args.ignore_existing {
                    "destination already exists"
                } else if args.existing {
                    "destination missing"
                } else {
                    "destination is newer"
                };
                let action = if args.dry_run {
                    "Would skip"
                } else {
                    "Skipped"
                };
                crate::output::diagnostic!("{action} {destination} · {reason}");
            }
        }
    }
    Ok(copied)
}

fn cancel_on_signals(
    cancelled: &Arc<AtomicBool>,
) -> std::io::Result<signals::Owned<signals::Registrations>> {
    let mut handled = Vec::new();
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // An inherited ignored signal (nohup) stays ignored.
        if !signals::inherited_is_ignored(signal)? {
            handled.push(signal);
        }
    }
    signals::owned(&handled, || {
        let mut registrations = signals::Registrations::default();
        for signal in &handled {
            registrations.push(signal_hook::flag::register(*signal, cancelled.clone())?);
            // This only sets a flag, too.
            let stop =
                unsafe { signal_hook::low_level::register(*signal, crate::output::stop_waiting) }?;
            registrations.push(stop);
        }
        Ok(registrations)
    })
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<()> {
    ensure!(!cancelled.load(Relaxed), "HTTP download cancelled");
    Ok(())
}

/// Reads go in 256 KiB chunks.
const CHUNK: usize = 256 * 1024;

/// Copy the body into the stage. A reader thread does the network reads, so
/// a signal during a stalled read still ends the download promptly; the
/// thread ends with the process.
fn copy_body(body: ureq::Body, stage: &mut std::fs::File, transfer: &Transfer<'_>) -> Result<u64> {
    use std::io::{ErrorKind, Read, Write};
    use std::sync::mpsc::{sync_channel, RecvTimeoutError};
    let (sender, chunks) = sync_channel::<std::io::Result<Vec<u8>>>(2);
    let limit = transfer.limit.clone();
    std::thread::Builder::new()
        .name("http-download".into())
        .spawn(move || {
            let mut reader = body.into_reader();
            let chunk_size = limit.as_ref().map_or(CHUNK, |limit| {
                limit.burst_bytes().min(CHUNK as u64) as usize
            });
            loop {
                let mut chunk = vec![0; chunk_size];
                let mut filled = 0;
                let result = loop {
                    match reader.read(&mut chunk[filled..]) {
                        Ok(0) => break Ok(()),
                        Ok(read) => {
                            if let Some(limit) = &limit {
                                limit.wait(read as u64);
                            }
                            filled += read;
                            if filled == chunk_size {
                                break Ok(());
                            }
                        }
                        Err(error) if error.kind() == ErrorKind::Interrupted => {}
                        Err(error) => break Err(error),
                    }
                };
                chunk.truncate(filled);
                let end = filled < chunk_size || result.is_err();
                if filled > 0 && sender.send(Ok(chunk)).is_err() {
                    return;
                }
                if let Err(error) = result {
                    let _ = sender.send(Err(error));
                }
                if end {
                    return;
                }
            }
        })?;
    let mut copied = 0;
    loop {
        check_cancelled(&transfer.cancelled)?;
        match chunks.recv_timeout(Duration::from_millis(100)) {
            Ok(Ok(chunk)) => {
                stage.write_all(&chunk)?;
                copied += chunk.len() as u64;
                transfer.progress.add_bytes(chunk.len() as u64);
            }
            Ok(Err(error)) => {
                return Err(request_error(error.into())).context("HTTP download did not complete");
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(copied),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancellation_after_the_last_write_keeps_the_destination() {
        use std::{ffi::OsString, io::Write};
        let dir = crate::test_support::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"existing").unwrap();
        let args = Args::parse_args(&[
            OsString::from("cp"),
            "https://example.test/data".into(),
            "--as".into(),
            target.clone().into_os_string(),
        ])
        .unwrap();
        let plan = args.streams.http_source.as_ref().unwrap();
        let cancelled = AtomicBool::new(false);
        let error = crate::descriptor_copy::write_local_stream(
            &args,
            &plan.destination,
            &plan.placement,
            None,
            || check_cancelled(&cancelled),
            |stage, _| {
                stage.write_all(b"new")?;
                cancelled.store(true, Relaxed);
                Ok(3)
            },
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "HTTP download cancelled");
        assert_eq!(std::fs::read(target).unwrap(), b"existing");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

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
