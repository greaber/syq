//! Carry every syq session for one filesystem endpoint over the selected
//! circuit. This includes planning, which can return inline file contents,
//! as well as range workers and small-file batches.
use super::{mux, Pipe};
use crate::process::CommandExt as _;
use anyhow::{ensure, Context, Result};
use bytes::{Bytes, BytesMut};
use h2::{client::SendRequest, RecvStream, SendStream};
use std::future::Future;
use std::os::{fd::OwnedFd, unix::net::UnixStream};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

#[derive(Clone, Debug)]
pub(crate) struct Client(mpsc::UnboundedSender<UnixStream>);

impl Client {
    pub(super) fn start(pipe: Pipe) -> Result<Self> {
        let (opened, ready) = std::sync::mpsc::sync_channel(1);
        let (incoming, mut sessions) = mpsc::unbounded_channel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("file-path".into())
            .spawn(move || {
                runtime.block_on(async move {
                    let request = match mux::client(pipe).await {
                        Err(error) => {
                            let _ = opened.send(Err(error));
                            return;
                        }
                        Ok(request) => request,
                    };
                    if opened.send(Ok(())).is_err() {
                        return;
                    }
                    while let Some(socket) = sessions.recv().await {
                        let request = request.clone();
                        tokio::spawn(async move {
                            let _ = connect(socket, request).await;
                        });
                    }
                });
            })?;
        ready.recv()??;
        Ok(Self(incoming))
    }

    pub(crate) fn session(&self) -> Result<UnixStream> {
        let (client, handle) = UnixStream::pair()?;
        handle.set_nonblocking(true)?;
        self.0.send(handle).context("filesystem data path closed")?;
        Ok(client)
    }
}

async fn connect(socket: UnixStream, request: SendRequest<Bytes>) -> Result<()> {
    let socket = tokio::net::UnixStream::from_std(socket)?;
    let start = http::Request::post("https://syq/files").body(())?;
    let (response, sender) = request.ready().await?.send_request(start, false)?;
    // Send the session greeting in the same trip as the stream open.
    let response = async {
        let response = response.await?;
        ensure!(
            response.status() == 200,
            "filesystem helper refused session"
        );
        Ok(response.into_body())
    };
    copy(socket, response, sender).await
}

async fn copy(
    socket: tokio::net::UnixStream,
    incoming: impl Future<Output = Result<RecvStream>>,
    mut outgoing: SendStream<Bytes>,
) -> Result<()> {
    let (mut input, mut output) = socket.into_split();
    let send = async {
        let mut bytes = BytesMut::new();
        loop {
            bytes.reserve(128 << 10);
            if input.read_buf(&mut bytes).await? == 0 {
                outgoing.send_data(Bytes::new(), true)?;
                return Ok::<_, anyhow::Error>(());
            }
            mux::send(&mut outgoing, bytes.split().freeze(), false).await?;
        }
    };
    let receive = async {
        let mut incoming = incoming.await?;
        while let Some(bytes) = incoming.data().await {
            let bytes = bytes?;
            output.write_all(&bytes).await?;
            incoming.flow_control().release_capacity(bytes.len())?;
        }
        output.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(send, receive)?;
    Ok(())
}

/// At 1 KiB/s even the first DATA frame can take longer than the
/// restricted receiver's admission timeout. Read the bounded envelope
/// before starting its clock. Only the receiver interprets and verifies
/// it. Keep any following greeting bytes in the last frame too.
async fn admission(incoming: &mut RecvStream, rate: u64) -> Result<Vec<u8>> {
    use crate::restricted::{ADMISSION_TIMEOUT, MAX_ADMISSION_BYTES};
    let allowance = Duration::from_secs((MAX_ADMISSION_BYTES as u64 + 4).div_ceil(rate));
    tokio::time::timeout(ADMISSION_TIMEOUT + allowance, async {
        let mut frame = Vec::new();
        loop {
            let bytes = incoming.data().await.context("missing admission frame")??;
            frame.extend_from_slice(&bytes);
            incoming.flow_control().release_capacity(bytes.len())?;
            if frame.len() >= 4 {
                let size = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
                ensure!(size <= MAX_ADMISSION_BYTES, "invalid admission length");
                if frame.len() >= size + 4 {
                    return Ok(frame);
                }
            }
        }
    })
    .await?
}

#[tokio::test(start_paused = true)]
async fn paced_admission_keeps_the_greeting_and_releases_flow_control() {
    let (a, b) = tokio::io::duplex(8192);
    let (client, server) = tokio::join!(h2::client::handshake(a), h2::server::handshake(b));
    let (mut client, driver) = client.unwrap();
    let mut server: h2::server::Connection<_, Bytes> = server.unwrap();
    let client_task = tokio::spawn(driver);
    let request = http::Request::post("https://syq/files").body(()).unwrap();
    let (_response, mut send) = client.send_request(request, false).unwrap();
    let (request, _reply) = server.accept().await.unwrap().unwrap();
    let server_task = tokio::spawn(async move { server.accept().await });
    let mut incoming = request.into_body();
    // Split the length field. The rest exceeds the default stream window,
    // followed by a greeting in the same DATA frame as the last byte.
    let mut frame = crate::restricted::Admission::Copy(vec![1; 100 << 10])
        .frame()
        .unwrap();
    frame.extend_from_slice(b"hello");
    let produce = async {
        mux::send(&mut send, Bytes::copy_from_slice(&frame[..2]), false)
            .await
            .unwrap();
        tokio::time::sleep(crate::restricted::ADMISSION_TIMEOUT + Duration::from_secs(1)).await;
        mux::send(&mut send, Bytes::copy_from_slice(&frame[2..]), false)
            .await
            .unwrap();
    };
    let (received, ()) = tokio::join!(admission(&mut incoming, 1024), produce);
    let mut received = received.unwrap();
    // h2 may split the greeting from the last fragment.
    while received.len() < frame.len() {
        received.extend_from_slice(&incoming.data().await.unwrap().unwrap());
    }
    assert_eq!(received, frame);
    send.send_data(Bytes::from_static(&[255; 4]), false)
        .unwrap();
    assert!(admission(&mut incoming, 1024)
        .await
        .unwrap_err()
        .to_string()
        .contains("invalid admission length"));
    client_task.abort();
    server_task.abort();
}

async fn session(
    mut incoming: RecvStream,
    sender: SendStream<Bytes>,
    receiver: Option<(String, u64)>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    rate: u64,
) -> Result<()> {
    let mut command = crate::process::self_command()?;
    let mut prefix = Vec::new();
    if let Some((id, generation)) = receiver {
        if rate > 0 {
            prefix = admission(&mut incoming, rate).await?;
        }
        command.args([
            "--restricted-receiver",
            &format!("--enrollment={id}"),
            &format!("--generation={generation}"),
        ]);
    } else {
        command.arg("--server");
    }
    let (client, server) = UnixStream::pair()?;
    client.set_nonblocking(true)?;
    let mut client = tokio::net::UnixStream::from_std(client)?;
    let mut child = command
        .stdin(Stdio::from(OwnedFd::from(server.try_clone()?)))
        .stdout(Stdio::from(OwnedFd::from(server)))
        .spawn_guarded()?;
    drop(command);
    tokio::task::spawn_blocking(move || {
        let _ = child.wait();
        drop(permit);
    });
    client.write_all(&prefix).await?;
    drop(prefix);
    // Either peer can close a running stream. Only opening the session
    // needs a separate diagnostic from this helper.
    let _ = copy(client, std::future::ready(Ok(incoming)), sender).await;
    Ok(())
}

pub(super) fn serve(pipe: Pipe, receiver: Option<(String, u64)>) -> Result<()> {
    // The usual SSH server entry point owns the descriptor broker, staging
    // and cleanup for its session. Its command is fixed by this executable.
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let rate = pipe.path_rate;
            let (mut connection, _lifetime) = mux::server(pipe).await?;
            // A restricted endpoint must apply a bound before spawning
            // anything, even before the child reads a signed admission.
            let sessions = receiver.as_ref().map(|_| {
                std::sync::Arc::new(tokio::sync::Semaphore::new(
                    usize::from(crate::delegation::MAX_CONNECTIONS) + 1,
                ))
            });
            while let Some(request) = connection.accept().await {
                let (request, mut response) = request?;
                ensure!(
                    request.method() == http::Method::POST && request.uri().path() == "/files",
                    "unexpected filesystem stream"
                );
                let permit = match sessions
                    .as_ref()
                    .map(|slots| slots.clone().try_acquire_owned())
                    .transpose()
                {
                    Ok(permit) => permit,
                    Err(_) => {
                        response.send_reset(h2::Reason::REFUSED_STREAM);
                        continue;
                    }
                };
                let sender = response.send_response(http::Response::new(()), false)?;
                let receiver = receiver.clone();
                tokio::spawn(async move {
                    if let Err(error) =
                        session(request.into_body(), sender, receiver, permit, rate).await
                    {
                        crate::output::diagnostic!("syq: open a filesystem session: {error:#}");
                    }
                });
            }
            Ok(())
        })
}
