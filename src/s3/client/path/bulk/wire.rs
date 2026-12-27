//! One length-prefixed list of signed requests, then one-byte cancellation
//! or flow-control updates. The helper sends length-prefixed records in any
//! order, keeping the order of the records for an individual request.
use super::{Bytes, Pool, RecvStream, Result, COUNT, SHORT};
use anyhow::ensure;
use bytes::{Buf, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request};
use serde::{Deserialize, Serialize};

mod authorization;

pub(super) const START: u8 = 0x40;
pub(super) const CREDIT: u8 = 0x80;
// The usual request is much shorter. Keep oversized headers or paths on
// individual streams. Allow the same response headers as the HTTP/2 link.
pub(super) const COMMAND: usize = 32 << 10;
// One length prefix, one count byte, at most one cancellation per member
// and one dispatch marker. The link can still split a frame for flow control.
pub(super) const GROUP: usize = crate::data_path::mux::FRAME as usize - 4 - 1 - COUNT - 1;
pub(super) const REQUEST: usize = GROUP + 1;
pub(super) const REPLY: usize = crate::data_path::mux::HEADERS as usize + SHORT + 64;

// Within one group only, refer back to the same position in the first
// non-empty block. Metadata arrives in arbitrary map order. A stable sort
// groups fields by name and keeps the order of every repeated header.
// One position can be used only once per block. Bodies, sensitive values
// and trailers never use references.
#[derive(Serialize, Deserialize)]
enum Field<'a> {
    Same,
    Value(&'a serde_bytes::Bytes),
    Pair(&'a str, &'a serde_bytes::Bytes),
    Private(&'a str, &'a serde_bytes::Bytes),
    Authorization(#[serde(borrow)] Box<authorization::Encoded<'a>>),
}
#[derive(Serialize, Deserialize)]
pub(super) struct Fields<'a>(#[serde(borrow)] Vec<Field<'a>>);

#[derive(Default)]
pub(super) struct Template(Vec<(HeaderName, HeaderValue)>);

fn sensitive(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "authorization" | "proxy-authorization" | "x-amz-security-token" | "cookie" | "set-cookie"
    )
}

// The per-record limit also includes room for a body. Check the decoded
// header size separately, before using it as a template for other requests.
pub(super) fn check_headers(map: &HeaderMap) -> Result<()> {
    let size = map
        .iter()
        .map(|(k, v)| k.as_str().len() + v.len() + 32)
        .sum::<usize>();
    ensure!(size <= crate::data_path::mux::HEADERS as usize);
    Ok(())
}

fn ordered(map: &HeaderMap) -> Vec<(&HeaderName, &HeaderValue)> {
    let mut fields: Vec<_> = map.iter().collect();
    fields.sort_by_key(|(name, _)| name.as_str());
    fields
}

impl Template {
    pub(super) fn request<'a>(&self, map: &'a HeaderMap) -> Fields<'a> {
        self.fields(map, true)
    }

    pub(super) fn encode<'a>(&self, map: &'a HeaderMap) -> Fields<'a> {
        self.fields(map, false)
    }

    fn fields<'a>(&self, map: &'a HeaderMap, request: bool) -> Fields<'a> {
        Fields(
            ordered(map)
                .into_iter()
                .enumerate()
                .map(|(i, (key, value))| {
                    if request && key == http::header::AUTHORIZATION {
                        if let Some(short) = authorization::Encoded::encode(value) {
                            return Field::Authorization(Box::new(short));
                        }
                    }
                    let bytes = serde_bytes::Bytes::new(value.as_bytes());
                    if value.is_sensitive() && !sensitive(key) {
                        return Field::Private(key.as_str(), bytes);
                    }
                    match self.0.get(i) {
                        Some((k, v)) if k == key => {
                            if !value.is_sensitive() && !v.is_sensitive() && v == value {
                                Field::Same
                            } else {
                                Field::Value(bytes)
                            }
                        }
                        _ => Field::Pair(key.as_str(), bytes),
                    }
                })
                .collect(),
        )
    }

    pub(super) fn first(&mut self, map: &HeaderMap) {
        if self.0.is_empty() {
            self.0.extend(
                ordered(map)
                    .into_iter()
                    .take(64)
                    .map(|(n, v)| (n.clone(), v.clone())),
            );
            for (name, value) in &mut self.0 {
                if sensitive(name) {
                    value.set_sensitive(true);
                }
            }
        }
    }
}

impl<'a> From<&'a HeaderMap> for Fields<'a> {
    fn from(map: &'a HeaderMap) -> Self {
        Template::default().encode(map)
    }
}

impl Field<'_> {
    fn decode(
        &self,
        base: Option<&(HeaderName, HeaderValue)>,
    ) -> Result<(HeaderName, HeaderValue)> {
        let (name, mut value) = match (self, base) {
            (Self::Pair(k, v) | Self::Private(k, v), _) => (
                HeaderName::from_bytes(k.as_bytes())?,
                HeaderValue::from_bytes(v)?,
            ),
            (Self::Authorization(short), _) => (http::header::AUTHORIZATION, short.decode()?),
            (Self::Value(v), Some((k, _))) => (k.clone(), HeaderValue::from_bytes(v)?),
            (Self::Same, Some((k, v))) if !v.is_sensitive() => return Ok((k.clone(), v.clone())),
            _ => anyhow::bail!("missing storage header field"),
        };
        if sensitive(&name) || matches!(self, Self::Private(..)) {
            value.set_sensitive(true);
        }
        Ok((name, value))
    }
}

impl Fields<'_> {
    // Capture in wire order, independent of how HeaderMap iterates after
    // reconstruction. An empty set leaves the template empty at both ends.
    pub(super) fn remember(&self, table: &mut Template) -> Result<()> {
        if table.0.is_empty() {
            for field in self.0.iter().take(64) {
                table.0.push(field.decode(None)?);
            }
        }
        Ok(())
    }

    pub(super) fn decode(self, table: &Template) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        let mut size = 0;
        for (i, field) in self.0.into_iter().enumerate() {
            let (name, value) = field.decode(table.0.get(i))?;
            size += name.as_str().len() + value.len() + 32;
            ensure!(size <= crate::data_path::mux::HEADERS as usize);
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
    pub(super) fn decode(self, packet: &Bytes, table: &Template) -> Result<(Pool, Request<Bytes>)> {
        ensure!(self.data.len() <= SHORT);
        let mut r = Request::builder()
            .method(if self.put { Method::PUT } else { Method::GET })
            .uri(self.uri)
            .body(packet.slice_ref(self.data))?;
        *r.headers_mut() = self.fields.decode(table)?;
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
pub(super) struct Reader {
    data: Bytes,
    tail: Bytes,
}
impl Reader {
    // When a frame holds the record, split it in place. Otherwise allocate
    // once for the known size. Release flow control even on partial records.
    async fn need(&mut self, stream: &mut RecvStream, size: usize) -> Result<bool> {
        let mut pieces = BytesMut::new();
        while pieces.len() + self.data.len() < size {
            if !self.data.is_empty() {
                if pieces.is_empty() {
                    pieces.reserve(size);
                }
                pieces.extend_from_slice(&self.data);
            }
            if !self.tail.is_empty() {
                self.data = std::mem::take(&mut self.tail);
                continue;
            }
            let Some(bytes) = stream.data().await else {
                ensure!(pieces.is_empty(), "incomplete record");
                return Ok(false);
            };
            self.data = bytes?;
            stream.flow_control().release_capacity(self.data.len())?;
        }
        if !pieces.is_empty() {
            // The final frame can hold several more replies. Keep them
            // in place instead of copying a whole frame for a few bytes.
            pieces.extend_from_slice(&self.data.split_to(size - pieces.len()));
            self.tail = std::mem::replace(&mut self.data, pieces.freeze());
        }
        Ok(true)
    }

    pub(super) async fn count(&mut self, stream: &mut RecvStream) -> Result<usize> {
        // Postcard encodes a list of at most COUNT (< 128) with a single
        // count byte. Check it before receiving or allocating the full list.
        ensure!(self.need(stream, 5).await?);
        let count = self.data[4] as usize;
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
        let n = u32::from_be_bytes(*self.data.first_chunk::<4>().unwrap()) as usize;
        ensure!(n <= limit);
        ensure!(self.need(stream, n + 4).await?);
        self.data.advance(4);
        Ok(Some(self.data.split_to(n)))
    }

    pub(super) async fn start(&mut self, stream: &mut RecvStream) -> Result<[bool; COUNT]> {
        let mut cancelled = [false; COUNT];
        loop {
            ensure!(self.need(stream, 1).await?);
            let id = self.data.get_u8();
            if id == START {
                return Ok(cancelled);
            }
            ensure!((id as usize) < COUNT && !std::mem::replace(&mut cancelled[id as usize], true));
        }
    }

    pub(super) fn remaining(self) -> Bytes {
        // Called immediately after consuming the one-byte START marker.
        debug_assert!(self.tail.is_empty());
        self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_references_preserve_order_repetitions_and_changed_values() {
        let mut send = Template::default();
        let mut receive = Template::default();
        let mut first = HeaderMap::new();
        first.append("x-a", "one".parse().unwrap());
        first.append("x-a", "two".parse().unwrap());
        first.insert("x-b", "three".parse().unwrap());
        let mut different = HeaderMap::new();
        different.append("x-b", "three".parse().unwrap());
        different.append("x-a", "one".parse().unwrap());
        different.append("x-a", "changed".parse().unwrap());
        different.append("x-c", HeaderValue::from_bytes(b"opaque\xff").unwrap());
        for map in [HeaderMap::new(), first.clone(), different, first] {
            let encoded = send.encode(&map);
            let record = pack(&encoded, REPLY).unwrap();
            send.first(&map);
            let fields: Fields<'_> = unpack(&record[4..]).unwrap();
            fields.remember(&mut receive).unwrap();
            let copy = fields.decode(&receive).unwrap();
            assert_eq!(copy, map);
            assert!(copy.get_all("x-a").iter().eq(map.get_all("x-a").iter()));
        }
    }

    #[test]
    fn never_reuse_a_sensitive_value_or_a_missing_field() {
        let mut map = HeaderMap::new();
        for key in [
            "authorization",
            "x-amz-security-token",
            "proxy-authorization",
            "cookie",
            "set-cookie",
        ] {
            map.insert(key, "sample".parse().unwrap());
        }
        let mut sensitive = HeaderValue::from_static("test");
        sensitive.set_sensitive(true);
        map.insert("x-private", sensitive);
        let mut table = Template::default();
        assert!(Fields(vec![Field::Same]).remember(&mut table).is_err());
        assert!(
            Fields(vec![Field::Value(serde_bytes::Bytes::new(b"missing"))])
                .decode(&table)
                .is_err()
        );
        table.first(&map);
        let again = table.encode(&map);
        assert!(again
            .0
            .iter()
            .all(|v| matches!(v, Field::Value(_) | Field::Private(..))));
        assert!(Fields(vec![Field::Same]).decode(&table).is_err());
        let copy = again.decode(&table).unwrap();
        assert_eq!(copy, map);
        assert!(copy["authorization"].is_sensitive());
        assert!(copy["cookie"].is_sensitive());
        assert!(copy["x-private"].is_sensitive());
    }
}
