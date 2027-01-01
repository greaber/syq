//! Reading a page of a listing while it arrives.
//!
//! The SDK collects a response before it looks at it, and then builds strings
//! for every element. A page of a thousand objects has some 300 kB. From far
//! away most of its time can go into the arrival, when the names at its start
//! already show where else to list. So the body is read here on its way, by an
//! interceptor ([`Reader`]), and the SDK gets a response without any objects.
//!
//! It gets the original body when that holds anything unexpected. Then the SDK
//! decides what to make of it, or reports what is wrong with it.
use super::engine::Entry;
use anyhow::{Context as _, Result};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        interceptors::{context::BeforeDeserializationInterceptorContextMut, Intercept},
        runtime_components::RuntimeComponents,
    },
};
use aws_smithy_types::{body::SdkBody, config_bag::ConfigBag};
use bytes::Bytes;
use http_body::{Body, Frame};
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
};
use tokio::sync::oneshot;

/// What a response to ListObjectsV2 holds.
#[derive(Debug, Default, Clone, PartialEq)]
pub(super) struct Listed {
    pub entries: Vec<Entry>,
    pub prefixes: Vec<String>,
    pub truncated: Option<bool>,
    pub token: Option<String>,
    /// Whether the response said that keys and prefixes are URL-encoded. They
    /// are kept as they came ([`Listed::decode`]).
    pub encoded: bool,
}

/// URL encoding lets keys hold characters XML cannot carry.
pub(super) fn decoded(value: &str) -> Result<String> {
    if !value.bytes().any(|byte| matches!(byte, b'%' | b'+')) {
        return Ok(value.to_owned());
    }
    let value = value.replace('+', " ");
    let value = percent_encoding::percent_decode_str(&value).decode_utf8();
    let value = value.context("S3 listing returned a key that is not UTF-8")?;
    Ok(value.into_owned())
}

impl Listed {
    /// Decode the keys if the response said that they are encoded: a provider
    /// that ignores the request for it returns keys as stored, and those can
    /// contain '%' and '+'.
    pub fn decode(&mut self) -> Result<()> {
        if self.encoded {
            let keys = self.entries.iter_mut().map(|entry| &mut entry.key);
            for key in keys.chain(&mut self.prefixes) {
                if key.bytes().any(|byte| matches!(byte, b'%' | b'+')) {
                    *key = decoded(key)?;
                }
            }
        }
        Ok(())
    }
    /// Whether it is certain what the keys are, although more may follow.
    fn certain(&self) -> bool {
        let plain = |entry: &Entry| !entry.key.bytes().any(|byte| matches!(byte, b'%' | b'+'));
        self.encoded || self.entries.iter().all(plain)
    }
}

/// An element, or what ends one.
enum Tag<'a> {
    Start(&'a str),
    /// Without contents.
    Empty(&'a str),
    End(&'a str),
}

/// The rest of a document. Every step returns `None` at the end of what has
/// arrived, and for anything that needs a real XML parser: comments and CDATA,
/// attributes, and names in a namespace that has a prefix.
struct Rest<'a>(&'a str);

impl<'a> Rest<'a> {
    /// The text up to the next tag, and the tag.
    fn next(&mut self) -> Option<(&'a str, Tag<'a>)> {
        let (text, rest) = self.0.split_once('<')?;
        let (tag, rest) = rest.split_once('>')?;
        let (name, tag) = match (tag.strip_prefix('/'), tag.strip_suffix('/')) {
            (Some(name), _) => (name, Tag::End(name)),
            (_, Some(name)) => (name.trim_ascii_end(), Tag::Empty(name.trim_ascii_end())),
            _ => (tag, Tag::Start(tag)),
        };
        let plain = !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_alphanumeric());
        plain.then_some(())?;
        self.0 = rest;
        Some((text, tag))
    }
    /// What comes before the contents of the element `name`, the only one that can
    /// have attributes here.
    fn open(&mut self, name: &str) -> Option<()> {
        let mut rest = self.0.trim_ascii_start();
        if let Some(declaration) = rest.strip_prefix("<?xml ") {
            rest = declaration.split_once("?>")?.1.trim_ascii_start();
        }
        let (tag, rest) = rest.split_once('>')?;
        let mut attributes = tag.strip_prefix('<')?.strip_prefix(name)?;
        while !attributes.is_empty() {
            let (name, value) = attributes.strip_prefix(' ')?.split_once('=')?;
            // Google Cloud Storage takes the other one.
            let quote = value
                .chars()
                .next()
                .filter(|quote| ['"', '\''].contains(quote))?;
            let plain = |byte: u8| byte.is_ascii_alphabetic() || byte == b':';
            let (value, more) = value[1..].split_once(quote)?;
            let known = !name.is_empty() && name.bytes().all(plain) && !value.contains(['&', '<']);
            known.then_some(())?;
            attributes = more;
        }
        self.0 = rest;
        Some(())
    }
    /// The text of the element `name`, which has begun and holds only that.
    fn text(&mut self, name: &str) -> Option<&'a str> {
        match self.next()? {
            (text, Tag::End(end)) if end == name => Some(text),
            _ => None,
        }
    }
    /// Skip the rest of the element `name`, which has begun.
    fn skip(&mut self, name: &'a str) -> Option<()> {
        let mut open = vec![name];
        while let Some(name) = open.last() {
            match self.next()?.1 {
                Tag::Start(inner) => open.push(inner),
                Tag::End(end) if end == *name => drop(open.pop()),
                Tag::End(_) => return None,
                Tag::Empty(_) => {}
            }
        }
        Some(())
    }
}

/// Text with its entities replaced.
fn unescaped(text: &str) -> Option<String> {
    if !text.contains('&') {
        return Some(text.to_owned());
    }
    let mut out = String::with_capacity(text.len());
    let mut pieces = text.split('&');
    out.push_str(pieces.next()?);
    for piece in pieces {
        let (entity, rest) = piece.split_once(';')?;
        out.push(match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number = entity.strip_prefix('#')?;
                let number = match number.strip_prefix('x') {
                    Some(hex) => u32::from_str_radix(hex, 16),
                    None => number.parse(),
                };
                char::from_u32(number.ok()?)?
            }
        });
        out.push_str(rest);
    }
    Some(out)
}

/// The time `2018-07-09T20:39:21.000Z`, in seconds and nanoseconds since the
/// Unix epoch.
fn time(text: &str) -> Option<(i64, u32)> {
    let (date, fraction) = text.strip_suffix('Z')?.split_at_checked(19)?;
    let bytes = date.as_bytes();
    let marks = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if marks.iter().any(|&(at, mark)| bytes[at] != mark) {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<i64> {
        let digits = bytes[from..to].iter();
        digits.copied().try_fold(0, |number, byte| {
            let digit = byte.is_ascii_digit().then(|| i64::from(byte - b'0'))?;
            Some(number * 10 + digit)
        })
    };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let days = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=12).contains(&month) || !(1..=days).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Days since 1970, counting years from March (Howard Hinnant's algorithm).
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    let nanos = match fraction.strip_prefix('.') {
        None if fraction.is_empty() => 0,
        Some(digits) if (1..=9).contains(&digits.len()) => {
            let digits = digits
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then_some(digits)?;
            digits.parse::<u32>().ok()? * 10_u32.pow(9 - digits.len() as u32)
        }
        _ => return None,
    };
    Some((days * 86_400 + hour * 3600 + minute * 60 + second, nanos))
}

/// An object, whose element has begun.
fn object(rest: &mut Rest) -> Option<Entry> {
    let (mut key, mut size) = (None, None);
    let (mut last_modified, mut etag, mut storage_class) = (None, None, None);
    loop {
        match rest.next()?.1 {
            Tag::End("Contents") => break,
            Tag::Start("Key") => key = Some(unescaped(rest.text("Key")?)?),
            Tag::Start("Size") => size = Some(rest.text("Size")?.parse().ok()?),
            Tag::Start("LastModified") => last_modified = Some(time(rest.text("LastModified")?)?),
            Tag::Start("ETag") => etag = Some(unescaped(rest.text("ETag")?)?),
            Tag::Start("StorageClass") => {
                storage_class = Some(unescaped(rest.text("StorageClass")?)?.as_str().into());
            }
            // This is only there if asked for.
            Tag::Start("RestoreStatus") => return None,
            Tag::Start(other) => rest.skip(other)?,
            // The SDK takes an empty element for an empty value. Leave that to it.
            Tag::Empty(_) | Tag::End(_) => return None,
        }
    }
    Some(Entry {
        key: key?,
        size: size?,
        last_modified,
        etag,
        storage_class,
    })
}

/// A directory, whose element has begun.
fn common_prefix(rest: &mut Rest) -> Option<String> {
    let mut prefix = None;
    loop {
        match rest.next()?.1 {
            Tag::End("CommonPrefixes") => return prefix,
            Tag::Start("Prefix") => prefix = Some(unescaped(rest.text("Prefix")?)?),
            Tag::Start(other) => rest.skip(other)?,
            Tag::Empty(_) | Tag::End(_) => return None,
        }
    }
}

/// Reads a document piece by piece.
#[derive(Debug, Default)]
struct Parser {
    listed: Listed,
    /// The bytes of the document read so far.
    used: usize,
    /// Whether its root element has begun, and ended.
    begun: bool,
    ended: bool,
    /// Whether it holds something else than what this knows.
    unknown: bool,
}

/// More than an element directly in the root has.
const LONG: usize = 32 << 10;

impl Parser {
    /// Read on in `document`, which still starts with all that was there before.
    fn read(&mut self, document: &[u8]) {
        if self.ended || self.unknown {
            return;
        }
        let unread = &document[self.used..];
        // The last character may not be all there.
        let whole = match std::str::from_utf8(unread) {
            Ok(text) => text.len(),
            Err(error) => error.valid_up_to(),
        };
        let mut text = std::str::from_utf8(&unread[..whole]).unwrap_or_default();
        while !self.ended && !self.unknown {
            let mut rest = Rest(text);
            if self.element(&mut rest).is_none() {
                self.unknown = text.len() > LONG;
                break;
            }
            self.used += text.len() - rest.0.len();
            text = rest.0;
        }
    }
    /// Read one element directly in the root, or the start or end of that.
    fn element(&mut self, rest: &mut Rest) -> Option<()> {
        if !self.begun {
            rest.open("ListBucketResult")?;
            self.begun = true;
            return Some(());
        }
        let tag = rest.next()?.1;
        let listed = &mut self.listed;
        match tag {
            Tag::End("ListBucketResult") => self.ended = true,
            Tag::Start("Contents") => listed.entries.push(object(rest)?),
            Tag::Start("CommonPrefixes") => listed.prefixes.push(common_prefix(rest)?),
            Tag::Start(name @ "IsTruncated") => {
                listed.truncated = Some(rest.text(name)?.parse().ok()?);
            }
            Tag::Start(name @ "NextContinuationToken") => {
                listed.token = Some(unescaped(rest.text(name)?)?);
            }
            Tag::Start(name @ "EncodingType") => {
                listed.encoded = rest.text(name)?.eq("url").then_some(true)?;
            }
            Tag::Start(
                name @ ("Name" | "Prefix" | "Delimiter" | "StartAfter" | "ContinuationToken"),
            ) => {
                rest.text(name)?;
            }
            // The SDK refuses what is not a number there.
            Tag::Start(name @ ("MaxKeys" | "KeyCount")) => {
                rest.text(name)?.parse::<i32>().ok()?;
            }
            Tag::Start(other) => rest.skip(other)?,
            Tag::Empty("Prefix" | "Delimiter" | "StartAfter" | "ContinuationToken" | "Marker") => {}
            Tag::Empty(_) | Tag::End(_) => return None,
        }
        Some(())
    }
}

/// Objects that make the start of a page worth telling.
const ENOUGH: usize = 16;

#[derive(Debug, Default)]
struct Shared {
    listed: Option<Listed>,
    /// Told once what a page begins with.
    begun: Option<oneshot::Sender<Vec<Entry>>>,
}

/// Takes the place of the SDK in reading the response to ListObjectsV2.
#[derive(Debug, Clone)]
pub(super) struct Reader(Arc<Mutex<Shared>>);

impl Reader {
    pub fn new(begun: Option<oneshot::Sender<Vec<Entry>>>) -> Self {
        let listed = None;
        Self(Arc::new(Mutex::new(Shared { listed, begun })))
    }
    /// What the response held, unless it was left to the SDK.
    pub fn listed(&self) -> Option<Listed> {
        self.0.lock().unwrap().listed.take()
    }
}

impl Intercept for Reader {
    fn name(&self) -> &'static str {
        "SyqS3ListingReader"
    }
    fn modify_before_deserialization(
        &self,
        context: &mut BeforeDeserializationInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        // The one before may have ended halfway.
        self.0.lock().unwrap().listed = None;
        let response = context.response_mut();
        if response.status().as_u16() == 200 && !response.headers().contains_key("content-encoding")
        {
            let body = std::mem::replace(response.body_mut(), SdkBody::taken());
            *response.body_mut() = SdkBody::from_body_1_x(Arriving {
                body,
                document: Vec::new(),
                parser: Parser::default(),
                shared: self.0.clone(),
                left: None,
            });
        }
        Ok(())
    }
}

/// All that is left for the SDK.
const NOTHING: &[u8] = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";

struct Arriving {
    body: SdkBody,
    document: Vec<u8>,
    parser: Parser,
    shared: Arc<Mutex<Shared>>,
    /// What the SDK gets, once the body has ended.
    left: Option<Option<Bytes>>,
}

impl Arriving {
    fn read(&mut self, data: &[u8]) {
        self.document.extend_from_slice(data);
        self.parser.read(&self.document);
        self.tell();
    }
    /// Tell what the page begins with, once it is certain that more pages follow
    /// and what its names are. Cloudflare R2 only says both at the end.
    fn tell(&self) {
        let listed = &self.parser.listed;
        let enough = listed.entries.len() >= ENOUGH && listed.truncated == Some(true);
        let enough = enough && listed.prefixes.is_empty();
        if !enough || self.parser.ended || !listed.certain() {
            return;
        }
        if let Some(begun) = self.shared.lock().unwrap().begun.take() {
            let mut shown = Listed {
                entries: listed.entries.clone(),
                encoded: listed.encoded,
                ..Listed::default()
            };
            if shown.decode().is_ok() {
                // Nobody may be waiting any more.
                let _ = begun.send(shown.entries);
            }
        }
    }
    fn end(&mut self) -> Bytes {
        let document = std::mem::take(&mut self.document);
        let after = document.get(self.parser.used..).unwrap_or_default();
        if !self.parser.ended || !after.trim_ascii().is_empty() {
            return document.into();
        }
        let listed = std::mem::take(&mut self.parser.listed);
        self.shared.lock().unwrap().listed = Some(listed);
        Bytes::from_static(NOTHING)
    }
}

impl Body for Arriving {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        loop {
            if let Some(left) = &mut self.left {
                return Poll::Ready(left.take().map(|left| Ok(Frame::data(left))));
            }
            match ready!(Pin::new(&mut self.body).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        self.read(data);
                    }
                }
                Some(Err(error)) => return Poll::Ready(Some(Err(error))),
                None => self.left = Some(Some(self.end())),
            }
        }
    }
}

#[cfg(test)]
mod tests;
