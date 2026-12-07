//! Explicit single-object byte streams, local to the invoking process.
mod express;
mod http;
mod s3;
#[cfg(test)]
mod tests;
mod uri;

use anyhow::{anyhow, bail, ensure, Context, Result};
use aws_smithy_types::body::SdkBody;
use bytes::Bytes;
use clap::{parser::ValueSource, ArgMatches};
use futures_util::stream;
use http_body::Frame;
use http_body_util::StreamBody;
use std::{ffi::OsString, future::Future, os::unix::ffi::OsStrExt, path::PathBuf, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use uri::{Object, Store};

const CHUNK: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60 * 60);

#[derive(clap::Args, Debug)]
pub(crate) struct ObjectStreamFlags {
    /// Stream one exact object through this machine, copying only its bytes
    #[arg(long)]
    object_stream: bool,
    /// S3 endpoint URL for the source of an object stream
    #[arg(long, value_name = "URL")]
    source_endpoint: Option<String>,
    /// S3 endpoint URL for the destination of an object stream
    #[arg(long, value_name = "URL")]
    dest_endpoint: Option<String>,
}

#[derive(Clone, Debug)]
enum Location {
    File(PathBuf),
    Object(Object),
}

#[derive(Clone, Debug)]
pub(crate) struct Plan {
    source: Location,
    destination: Location,
    source_endpoint: Option<String>,
    dest_endpoint: Option<String>,
}

impl Plan {
    pub fn parse(command: &clap::Command, matches: &ArgMatches) -> Result<Option<Self>> {
        let text = |id| matches.get_one::<String>(id).map(String::as_str);
        let from = text("from");
        let to = text("to");
        let explicit = matches.get_flag("object_stream");
        let new_provider = |uri: &str| {
            uri.split_once("://").is_some_and(|(scheme, _)| {
                ["gcs", "gs", "az"]
                    .iter()
                    .any(|name| scheme.eq_ignore_ascii_case(name))
            })
        };
        if !explicit
            && ![from, to].into_iter().flatten().any(new_provider)
            && text("source_endpoint").is_none()
            && text("dest_endpoint").is_none()
        {
            return Ok(None);
        }
        // Never ignore file policy, authority, mapping or internal delegation
        // options when selecting this local, bytes-only route.
        for id in command
            .get_arguments()
            .map(clap::Arg::get_id)
            .filter(|id| matches.value_source(id.as_str()) == Some(ValueSource::CommandLine))
        {
            if !matches!(
                id.as_str(),
                "sources"
                    | "src"
                    | "as"
                    | "from"
                    | "to"
                    | "object_stream"
                    | "source_endpoint"
                    | "dest_endpoint"
            ) {
                bail!(
                    "{} is unsupported for an exact object stream",
                    id.as_str().replace('_', "-")
                );
            }
        }
        let paths: Vec<_> = ["sources", "src"]
            .into_iter()
            .flat_map(|id| matches.get_many::<OsString>(id).into_iter().flatten())
            .collect();
        let source = match (from, paths.as_slice()) {
            (Some(uri), []) => Location::Object(Object::parse(uri)?),
            (None, [path]) => Location::File(PathBuf::from(path)),
            _ => bail!("specify one local source file or --from with an exact object URI"),
        };
        let destination = match (to, matches.get_one::<OsString>("as")) {
            (Some(uri), None) => Location::Object(Object::parse(uri)?),
            (None, Some(path)) => Location::File(path.into()),
            _ => bail!("specify --as FILE or --to with an exact object URI"),
        };
        match (&source, &destination) {
            (Location::File(_), Location::File(_)) => bail!("object stream requires a storage URI"),
            (Location::Object(_), Location::Object(_)) if !explicit => {
                bail!("use --object-stream to relay object bytes through this machine")
            }
            _ => {}
        }
        for (id, location) in [
            ("source_endpoint", &source),
            ("dest_endpoint", &destination),
        ] {
            if let Some(value) = text(id) {
                ensure!(
                    matches!(
                        location,
                        Location::Object(Object {
                            store: Store::S3(_),
                            ..
                        })
                    ),
                    "per-side endpoint options require an S3 URI on that side"
                );
                uri::service_url(value)?;
            }
        }
        Ok(Some(Self {
            source,
            destination,
            source_endpoint: text("source_endpoint").map(str::to_owned),
            dest_endpoint: text("dest_endpoint").map(str::to_owned),
        }))
    }

    pub fn run(self) -> Result<i32> {
        crate::process::signals::mark_operation_cancels_on_signals();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let result = runtime.block_on(async {
            let mut signals = crate::process::signals::interrupt_and_terminate()?;
            let (sigint, term) = &mut *signals;
            let unfinished = s3::Unfinished::default();
            // Each branch drops the copy first, removing a download's stage.
            tokio::select! {
                result = self.copy(&unfinished) => result,
                _ = sigint.recv() => unfinished.cancel().await,
                _ = term.recv() => unfinished.cancel().await,
            }
        });
        // Do not wait for a blocking file read or write that was cancelled.
        runtime.shutdown_background();
        result.map(|()| 0)
    }

    async fn copy(self, unfinished: &s3::Unfinished) -> Result<()> {
        let input = match self.source {
            Location::File(path) => {
                let crate::rooted::PinnedPath::Leaf(leaf) = crate::descriptor_copy::resolve_source(
                    path.as_os_str().as_bytes(),
                    None,
                    false,
                )?
                else {
                    bail!("object stream source must be a regular file")
                };
                ensure!(
                    leaf.metadata().is_file(),
                    "object stream source must be a regular file"
                );
                Input::file(leaf.open_read()?)?
            }
            Location::Object(object) => match &object.store {
                Store::S3(bucket) => {
                    s3::S3Object::connect(bucket, &object.key, self.source_endpoint, false)
                        .await?
                        .get(None)
                        .await?
                }
                _ => {
                    http::HttpObject::connect(&object, &environment)?
                        .get()
                        .await?
                }
            },
        };
        let length = input.length;
        match self.destination {
            Location::File(path) => {
                let (stage, file) =
                    crate::descriptor_copy::ObjectDownload::stage(path.as_os_str().as_bytes())?;
                let mut file = tokio::fs::File::from_std(file);
                let mut input = input;
                while let Some(bytes) = input.chunk(CHUNK).await? {
                    file.write_all(&bytes).await?;
                }
                file.flush().await?;
                stage.publish()
            }
            Location::Object(object) => match &object.store {
                Store::S3(bucket) => {
                    s3::S3Object::connect(bucket, &object.key, self.dest_endpoint, true)
                        .await?
                        .put_verified(input, unfinished)
                        .await
                }
                _ => {
                    let dest = http::HttpObject::connect(&object, &environment)?;
                    input.send(length, |body| dest.put(length, body)).await?;
                    Ok(())
                }
            },
        }
    }
}

fn environment(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => bail!("{name} must be UTF-8"),
    }
}

type Check = Box<dyn Fn() -> Result<()> + Send + Sync>;

struct Input {
    reader: Box<dyn AsyncRead + Send + Sync + Unpin>,
    length: u64,
    remaining: u64,
    checked_end: bool,
    // Only a destination that reads the object back compares a digest.
    hash: Option<blake3::Hasher>,
    // Runs before the last frame is released.
    unchanged: Option<Check>,
}

/// Where an upload body stands, for telling a stalled destination from a
/// slow source, which has its own read timeout.
#[derive(Clone, Copy, PartialEq)]
enum Upload {
    Reading,
    Waiting,
    Sent,
}

impl Input {
    fn new(length: u64, reader: impl AsyncRead + Send + Sync + Unpin + 'static) -> Self {
        Self {
            reader: Box::new(reader),
            length,
            remaining: length,
            checked_end: false,
            hash: None,
            unchanged: None,
        }
    }

    /// A local source must keep its size and timestamps until the last frame,
    /// so an in-place edit cannot publish a mix of old and new bytes.
    fn file(file: std::fs::File) -> Result<Self> {
        let original = file.metadata()?;
        let probe = file.try_clone()?;
        let mut input = Self::new(original.len(), tokio::fs::File::from_std(file));
        input.unchanged = Some(Box::new(move || {
            crate::descriptor_copy::source_unchanged(&probe, &original, "object stream")
        }));
        Ok(input)
    }

    fn with_digest(mut self) -> Self {
        self.hash = Some(blake3::Hasher::new());
        self
    }

    fn digest(&self) -> Option<blake3::Hash> {
        self.hash.as_ref().map(blake3::Hasher::finalize)
    }

    fn check_unchanged(&self) -> Result<()> {
        if let Some(check) = &self.unchanged {
            check()?;
        }
        Ok(())
    }

    async fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        tokio::time::timeout(READ_TIMEOUT, self.reader.read(buf))
            .await
            .context("object read timed out")?
            .map_err(|_| anyhow!("failed reading object body"))
    }

    // Withhold the last frame until EOF and any transport checksum/trailers
    // have been checked. A truncated source cannot complete a destination PUT.
    async fn chunk(&mut self, maximum: usize) -> Result<Option<Bytes>> {
        let size = self.remaining.min(maximum.min(CHUNK) as u64) as usize;
        let mut buf = vec![0; size];
        if size > 0 {
            let count = self.read(&mut buf).await?;
            ensure!(count > 0, "source ended before Content-Length");
            self.remaining -= count as u64;
            buf.truncate(count);
            if let Some(hash) = &mut self.hash {
                hash.update(&buf);
            }
        }
        if self.remaining == 0 && !self.checked_end {
            ensure!(
                self.read(&mut [0]).await? == 0,
                "source exceeds Content-Length"
            );
            self.check_unchanged()?;
            self.checked_end = true;
        }
        Ok((!buf.is_empty()).then(|| buf.into()))
    }

    // Hyper pulls one bounded frame as its socket becomes writable. The
    // receipt also detects a successful HTTP response sent before consumption.
    async fn send<T, F: Future<Output = Result<T>>>(
        mut self,
        count: u64,
        put: impl FnOnce(SdkBody) -> F,
    ) -> Result<(Self, T)> {
        if count == 0 {
            self.chunk(1).await?;
            // No frame is polled for an empty body. The HTTP client bounds
            // connection setup and the response, and S3 has its SDK timeout.
            let response = put(SdkBody::empty()).await?;
            return Ok((self, response));
        }
        let (done, mut receipt) = tokio::sync::oneshot::channel();
        // The destination must connect and ask for the first frame in time.
        let (state, mut progress) = tokio::sync::watch::channel(Upload::Waiting);
        let frames = stream::try_unfold(Some((self, count, done, state)), |slot| async move {
            let Some((mut input, left, done, state)) = slot else {
                return Ok(None);
            };
            state.send_replace(Upload::Reading);
            let chunk = input.chunk(left.min(CHUNK as u64) as usize).await;
            match chunk {
                Ok(Some(bytes)) => {
                    let left = left - bytes.len() as u64;
                    let next = if left == 0 {
                        let _ = done.send(Ok(input));
                        state.send_replace(Upload::Sent);
                        None
                    } else {
                        state.send_replace(Upload::Waiting);
                        Some((input, left, done, state))
                    };
                    Ok(Some((Frame::data(bytes), next)))
                }
                result => {
                    let _ = done.send(Err(result
                        .err()
                        .unwrap_or_else(|| anyhow!("unexpected end of object"))));
                    Err(std::io::Error::other("object stream interrupted"))
                }
            }
        });
        let result = upload(
            put(SdkBody::from_body_1_x(StreamBody::new(frames))),
            &mut progress,
        )
        .await;
        match receipt.try_recv() {
            Ok(input) => Ok((input?, result?)),
            Err(_) => {
                result?;
                bail!("destination responded before consuming the complete object")
            }
        }
    }
}

/// Bound an upload by its progress rather than its total duration: the
/// destination must accept each frame within READ_TIMEOUT, and the response
/// window starts once the last frame has been handed to the connection.
async fn upload<T>(
    request: impl Future<Output = Result<T>>,
    progress: &mut tokio::sync::watch::Receiver<Upload>,
) -> Result<T> {
    tokio::pin!(request);
    loop {
        let limit = match *progress.borrow_and_update() {
            Upload::Sent => break,
            Upload::Reading => None,
            Upload::Waiting => Some(READ_TIMEOUT),
        };
        let changed = async {
            match limit {
                Some(limit) => tokio::time::timeout(limit, progress.changed()).await.ok(),
                None => Some(progress.changed().await),
            }
        };
        tokio::select! {
            result = &mut request => return result,
            changed = changed => match changed {
                None => bail!("destination stopped accepting object data"),
                // The body ended, completely or with an error the request reports.
                Some(Err(_)) => break,
                Some(Ok(())) => {}
            },
        }
    }
    response_within(request).await
}

async fn response_within<T>(request: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(REQUEST_TIMEOUT, request)
        .await
        .context("object storage request timed out")?
}
