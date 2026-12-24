//! Independent, flow-controlled streams over the authenticated circuit.
//! A storage request or one native syq worker occupies one stream.
use super::{pipe::Lifetime, Pipe};
use anyhow::{Context, Result};
use bytes::Bytes;
use h2::{client::SendRequest, SendStream};
use std::future::poll_fn;

const CONNECTION_WINDOW: u32 = 64 << 20;
const STREAM_WINDOW: u32 = 8 << 20;
const STREAMS: u32 = 8192;
const FRAME: u32 = 128 << 10;
const HEADERS: u32 = 256 << 10;

pub(crate) async fn client(pipe: Pipe) -> Result<SendRequest<Bytes>> {
    let (io, lifetime) = pipe.into_async()?;
    let (send, connection) = h2::client::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .initial_max_send_streams(STREAMS as usize)
        .max_frame_size(FRAME)
        .max_header_list_size(HEADERS)
        .max_send_buffer_size(FRAME as usize)
        .enable_push(false)
        .handshake(io)
        .await?;
    tokio::spawn(async move {
        let _lifetime = lifetime;
        let _ = connection.await;
    });
    Ok(send)
}

pub(crate) async fn server(
    pipe: Pipe,
) -> Result<(
    h2::server::Connection<tokio::net::UnixStream, Bytes>,
    Lifetime,
)> {
    let (io, lifetime) = pipe.into_async()?;
    let connection = h2::server::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_concurrent_streams(STREAMS)
        .max_frame_size(FRAME)
        .max_header_list_size(HEADERS)
        .max_send_buffer_size(FRAME as usize)
        .handshake(io)
        .await?;
    Ok((connection, lifetime))
}

pub(crate) async fn send(sender: &mut SendStream<Bytes>, mut data: Bytes, end: bool) -> Result<()> {
    while !data.is_empty() {
        sender.reserve_capacity(data.len().min(FRAME as usize));
        if sender.capacity() == 0 {
            poll_fn(|cx| sender.poll_capacity(cx))
                .await
                .context("data stream closed")??;
            continue;
        }
        let chunk = data.split_to(data.len().min(sender.capacity()));
        sender.send_data(chunk, data.is_empty() && end)?;
    }
    Ok(())
}
