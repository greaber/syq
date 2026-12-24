//! Carry every syq session for one filesystem endpoint over the selected
//! circuit. This includes planning, which can return inline file contents,
//! as well as range workers and small-file batches.
use super::{mux, Pipe};
use crate::process::CommandExt as _;
use anyhow::{ensure, Context, Result};
use bytes::{Bytes, BytesMut};
use h2::{client::SendRequest, RecvStream, SendStream};
use std::os::{fd::OwnedFd, unix::net::UnixStream};
use std::process::{Command, Stdio};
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
    let response = response.await?;
    ensure!(
        response.status() == 200,
        "filesystem helper refused session"
    );
    copy(socket, response.into_body(), sender).await
}

async fn copy(
    socket: tokio::net::UnixStream,
    mut incoming: RecvStream,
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

pub(super) fn serve(pipe: Pipe) -> Result<()> {
    // The usual SSH server entry point owns the descriptor broker, staging
    // and cleanup for its session. Its command is fixed by this executable.
    let binary = std::env::current_exe().context("find filesystem helper")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let (mut connection, _lifetime) = mux::server(pipe).await?;
            while let Some(request) = connection.accept().await {
                let (request, mut response) = request?;
                ensure!(
                    request.method() == http::Method::POST && request.uri().path() == "/files",
                    "unexpected filesystem stream"
                );
                let (client, server) = UnixStream::pair()?;
                client.set_nonblocking(true)?;
                let client = tokio::net::UnixStream::from_std(client)?;
                let mut child = Command::new(&binary)
                    .arg("--server")
                    .stdin(Stdio::from(OwnedFd::from(server.try_clone()?)))
                    .stdout(Stdio::from(OwnedFd::from(server)))
                    .spawn_guarded()?;
                tokio::task::spawn_blocking(move || {
                    let _ = child.wait();
                });
                let sender = response.send_response(http::Response::new(()), false)?;
                tokio::spawn(async move {
                    let _ = copy(client, request.into_body(), sender).await;
                });
            }
            Ok(())
        })
}
