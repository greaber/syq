//! Independent, flow-controlled streams over the authenticated circuit.
//! A storage stream can carry one request or a group of short ones.
use super::{pipe::Lifetime, Pipe};
use anyhow::{Context, Result};
use bytes::Bytes;
use h2::{client::SendRequest, SendStream};
use std::future::poll_fn;

const CONNECTION_WINDOW: u32 = 64 << 20;
const STREAM_WINDOW: u32 = 8 << 20;
const STREAMS: u32 = 8192;
pub(crate) const FRAME: u32 = 128 << 10;
pub(crate) const HEADERS: u32 = 256 << 10;

/// HTTP/2 exposes a DATA frame only once the entire frame has arrived.
/// A default frame takes two minutes at the slowest selectable rate.
/// Two seconds of work per stream leaves headroom for the round trip.
/// HTTP/2 requires peers to accept frames of at least 16 KiB.
fn windows(rate: u64) -> (u32, u32, u32) {
    if rate == 0 {
        return (FRAME, STREAM_WINDOW, CONNECTION_WINDOW);
    }
    let bytes = u32::try_from(rate).unwrap_or(u32::MAX).saturating_mul(2);
    let frame = bytes.clamp(16 << 10, FRAME);
    let stream = bytes.clamp(frame, STREAM_WINDOW);
    let connection = bytes.saturating_mul(2).clamp(65535, CONNECTION_WINDOW);
    (frame, stream, connection)
}

pub(crate) async fn client(pipe: Pipe) -> Result<SendRequest<Bytes>> {
    let (frame, stream_window, connection_window) = windows(pipe.path_rate);
    let (io, lifetime) = pipe.into_async()?;
    let (send, connection) = h2::client::Builder::new()
        .initial_window_size(stream_window)
        .initial_connection_window_size(connection_window)
        .initial_max_send_streams(STREAMS as usize)
        .max_frame_size(frame)
        .max_header_list_size(HEADERS)
        .max_send_buffer_size(frame as usize)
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
    let (frame, stream_window, connection_window) = windows(pipe.path_rate);
    let (io, lifetime) = pipe.into_async()?;
    let connection = h2::server::Builder::new()
        .initial_window_size(stream_window)
        .initial_connection_window_size(connection_window)
        .max_concurrent_streams(STREAMS)
        .max_frame_size(frame)
        .max_header_list_size(HEADERS)
        .max_send_buffer_size(frame as usize)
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

#[test]
fn frames_show_progress_even_at_one_kib_per_second() {
    assert_eq!(windows(1024), (16384, 16384, 65535));
    assert_eq!(windows(32 << 10), (65536, 65536, 131072));
    assert_eq!(windows(0), (FRAME, STREAM_WINDOW, CONNECTION_WINDOW));
    assert_eq!(windows(u64::MAX), windows(0));
}
