//! One length-prefixed list of signed requests, then one-byte cancellation
//! or flow-control updates. The helper sends length-prefixed records in any
//! order, keeping the order of the records for an individual request.
use super::{Bytes, Pool, RecvStream, Result, COUNT, SHORT};
use anyhow::ensure;
use bytes::{Buf, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request};
use serde::{Deserialize, Serialize};

pub(super) const CREDIT: u8 = 0x80;
// The usual request is much shorter. Keep oversized headers or paths on
// individual streams. Allow the same response headers as the HTTP/2 link.
pub(super) const COMMAND: usize = 32 << 10;
pub(super) const REQUEST: usize = COMMAND * COUNT + 1;
pub(super) const REPLY: usize = crate::data_path::mux::HEADERS as usize + SHORT + 64;

#[derive(Serialize, Deserialize)]
pub(super) struct Fields<'a>(#[serde(borrow)] Vec<(&'a str, &'a serde_bytes::Bytes)>);

impl<'a> From<&'a HeaderMap> for Fields<'a> {
    fn from(map: &'a HeaderMap) -> Self {
        Self(
            map.iter()
                .map(|(name, value)| (name.as_str(), serde_bytes::Bytes::new(value.as_bytes())))
                .collect(),
        )
    }
}

impl Fields<'_> {
    pub(super) fn decode(self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        for (name, value) in self.0 {
            let name = HeaderName::from_bytes(name.as_bytes())?;
            let mut value = HeaderValue::from_bytes(value)?;
            if matches!(name.as_str(), "authorization" | "x-amz-security-token") {
                value.set_sensitive(true);
            }
            headers.try_append(name, value)?;
        }
        Ok(headers)
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Command<'a> {
    pub id: u8,
    pub callback: bool,
    pub put: bool,
    pub uri: &'a str,
    #[serde(borrow)]
    pub fields: Fields<'a>,
    #[serde(borrow, with = "serde_bytes")]
    pub data: &'a [u8],
}

impl Command<'_> {
    pub(super) fn decode(self, packet: &Bytes) -> Result<(Pool, Request<Bytes>)> {
        ensure!(self.data.len() <= SHORT);
        let mut r = Request::builder()
            .method(if self.put { Method::PUT } else { Method::GET })
            .uri(self.uri)
            .body(packet.slice_ref(self.data))?;
        *r.headers_mut() = self.fields.decode()?;
        Ok((
            if self.callback {
                Pool::Callback
            } else {
                Pool::Small
            },
            r,
        ))
    }
}

#[derive(Serialize, Deserialize)]
pub(super) enum Reply<'a> {
    Head {
        status: u16,
        #[serde(borrow)]
        fields: Fields<'a>,
        // Ready responses up to SHORT need no further messages.
        complete: Option<&'a serde_bytes::Bytes>,
    },
    Data(#[serde(borrow, with = "serde_bytes")] &'a [u8]),
    Trailers(Fields<'a>),
    End,
    Reset(u32),
}

pub(super) fn pack(record: &impl Serialize, limit: usize) -> Result<Bytes> {
    let mut buffer = postcard::to_extend(record, vec![0_u8; 4])?;
    let size = buffer.len() - 4;
    ensure!(size <= limit);
    buffer[..4].copy_from_slice(&(size as u32).to_be_bytes());
    Ok(buffer.into())
}

pub(super) fn unpack<'a, T: Deserialize<'a>>(data: &'a [u8]) -> Result<T> {
    let (value, rest) = postcard::take_from_bytes(data)?;
    ensure!(rest.is_empty());
    Ok(value)
}

#[derive(Default)]
pub(super) struct Reader(Bytes);
impl Reader {
    // When a frame holds the record, split it in place. Otherwise allocate
    // once for the known size. Release flow control even on partial records.
    async fn need(&mut self, stream: &mut RecvStream, size: usize) -> Result<bool> {
        let mut pieces = BytesMut::new();
        while pieces.len() + self.0.len() < size {
            if !self.0.is_empty() {
                if pieces.is_empty() {
                    pieces.reserve(size);
                }
                pieces.extend_from_slice(&self.0);
            }
            let Some(bytes) = stream.data().await else {
                ensure!(pieces.is_empty(), "incomplete record");
                return Ok(false);
            };
            self.0 = bytes?;
            stream.flow_control().release_capacity(self.0.len())?;
        }
        if !pieces.is_empty() {
            pieces.extend_from_slice(&self.0);
            self.0 = pieces.freeze();
        }
        Ok(true)
    }

    pub(super) async fn count(&mut self, stream: &mut RecvStream) -> Result<usize> {
        // Postcard encodes a list of at most COUNT (< 128) with a single
        // count byte. Check it before receiving or allocating the full list.
        ensure!(self.need(stream, 5).await?);
        let count = self.0[4] as usize;
        ensure!((1..=COUNT).contains(&count));
        Ok(count)
    }

    pub(super) async fn next(
        &mut self,
        stream: &mut RecvStream,
        limit: usize,
    ) -> Result<Option<Bytes>> {
        if !self.need(stream, 4).await? {
            return Ok(None);
        }
        let n = u32::from_be_bytes(*self.0.first_chunk::<4>().unwrap()) as usize;
        ensure!(n <= limit);
        ensure!(self.need(stream, n + 4).await?);
        self.0.advance(4);
        Ok(Some(self.0.split_to(n)))
    }

    pub(super) fn remaining(self) -> Bytes {
        self.0
    }
}
