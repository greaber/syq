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
use super::{
    block::{Block, Object},
    engine::Begun,
};
use crate::s3::google::Revision;
use anyhow::{Context as _, Result};
use aws_smithy_runtime_api::{
    box_error::BoxError,
    client::{
        interceptors::{
            context::{
                BeforeDeserializationInterceptorContextMut, BeforeTransmitInterceptorContextMut,
                BeforeTransmitInterceptorContextRef, FinalizerInterceptorContextRef,
            },
            Intercept,
        },
        runtime_components::RuntimeComponents,
    },
};
use aws_smithy_types::{body::SdkBody, config_bag::ConfigBag};
use bytes::Bytes;
use http_body::{Body, Frame};
use memchr::{memchr, memchr2};
use std::{
    borrow::Cow,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
};
use tokio::sync::mpsc::UnboundedSender;

/// A copy can start on the next source while a request for the previous one
/// still holds a slot. Dropping the copy aborts any that are left.
#[derive(Default, Clone)]
pub(in crate::s3) struct Pending(Arc<Mutex<tokio::task::JoinSet<()>>>);

tokio::task_local! {
    /// The slot lent to the next SDK call by a limited copy.
    static SLOT: (Pending, Arc<super::super::tuning::Permit>);
}

impl Pending {
    pub fn run<F: std::future::Future>(
        &self,
        slot: super::super::tuning::Permit,
        page: F,
    ) -> impl std::future::Future<Output = F::Output> + use<F> {
        SLOT.scope((self.clone(), Arc::new(slot)), page)
    }
}

/// A page can wait for admission or a retry without a request outstanding.
/// If it is discarded during an attempt, that attempt is the last.
#[derive(Debug, Default)]
enum Attempt {
    #[default]
    Idle,
    Sent,
    Last,
}

impl Reader {
    pub async fn request<T: Send + 'static>(
        &self,
        page: impl std::future::Future<Output = T> + Send + 'static,
    ) -> T {
        let Ok((pending, slot)) = SLOT.try_with(Clone::clone) else {
            return page.await;
        };
        // The SDK future owns its arguments, unlike the rest of the listing.
        struct Asking<'a, T: Send + 'static> {
            reader: &'a Reader,
            pending: Pending,
            page: Option<futures_util::future::BoxFuture<'static, T>>,
        }
        impl<T: Send + 'static> Drop for Asking<'_, T> {
            fn drop(&mut self) {
                let Some(page) = self.page.take() else { return };
                let mut shared = self.reader.0.lock().unwrap();
                if !matches!(shared.attempt, Attempt::Sent) {
                    return;
                }
                shared.attempt = Attempt::Last;
                drop(shared);
                let mut tasks = self.pending.0.lock().unwrap();
                while tasks.try_join_next().is_some() {}
                tasks.spawn(async move { drop(page.await) });
            }
        }

        let mut asking = Asking {
            reader: self,
            pending,
            page: Some(Box::pin(async move { slot.run(page).await })),
        };
        let answer = asking.page.as_mut().unwrap().await;
        asking.page = None;
        answer
    }
}

/// What a response to ListObjectsV2 holds.
#[derive(Debug, Default, Clone, PartialEq)]
pub(super) struct Listed {
    pub objects: Block,
    /// How many of this response were told before.
    pub told: usize,
    pub prefixes: Vec<String>,
    pub truncated: Option<bool>,
    pub token: Option<String>,
    /// Whether the response said that keys and prefixes are URL-encoded. They
    /// are kept as they came ([`Listed::decode`]).
    pub encoded: bool,
}

/// URL encoding lets keys hold characters XML cannot carry.
fn decoded(value: &str) -> Result<Cow<'_, str>> {
    if !value.bytes().any(|byte| matches!(byte, b'%' | b'+')) {
        return Ok(value.into());
    }
    let value = value.replace('+', " ");
    let value = percent_encoding::percent_decode_str(&value).decode_utf8();
    let value = value.context("S3 listing returned a key that is not UTF-8")?;
    Ok(value.into_owned().into())
}

/// Append `value`, decoded.
fn decode(value: &str, to: &mut String) -> Result<()> {
    let (start, mut rest) = (to.len(), value);
    while let Some(at) = memchr2(b'%', b'+', rest.as_bytes()) {
        to.push_str(&rest[..at]);
        let byte = match rest.as_bytes()[at] {
            b'+' => Some((b' ', 1)),
            _ => {
                let hex = rest.get(at + 1..at + 3).filter(|hex| !hex.starts_with('+'));
                hex.and_then(|hex| Some((u8::from_str_radix(hex, 16).ok()?, 3)))
            }
        };
        let Some((byte, length)) = byte.filter(|(byte, _)| byte.is_ascii()) else {
            // Part of another character, or no code.
            to.truncate(start);
            to.push_str(&decoded(value)?);
            return Ok(());
        };
        to.push(char::from(byte));
        rest = &rest[at + length..];
    }
    to.push_str(rest);
    Ok(())
}

impl Listed {
    /// Decode the keys if the response said that they are encoded: a provider
    /// that ignores the request for it returns keys as stored, and those can
    /// contain '%' and '+'.
    pub fn decode(&mut self) -> Result<()> {
        if self.encoded {
            if !self.plain() {
                self.objects = self.objects.with_keys(decode)?;
            }
            for prefix in &mut self.prefixes {
                if let Cow::Owned(name) = decoded(prefix)? {
                    *prefix = name;
                }
            }
        }
        Ok(())
    }
    /// Whether no key looks encoded.
    fn plain(&self) -> bool {
        let plain = |text: &str| memchr2(b'%', b'+', text.as_bytes()).is_none();
        plain(self.objects.text()) || self.objects.iter().all(|object| plain(object.key))
    }
    /// Whether it is certain what the keys are, although more may follow.
    fn certain(&self) -> bool {
        self.encoded || self.plain()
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
        let (text, tag) = self.0.split_at(memchr(b'<', self.0.as_bytes())?);
        let tag = &tag[1..];
        let (ends, tag) = tag
            .strip_prefix('/')
            .map_or((false, tag), |tag| (true, tag));
        let plain = |byte: &u8| byte.is_ascii_alphanumeric();
        let (name, rest) = tag.split_at(tag.bytes().position(|byte| !plain(&byte))?);
        let tag = match (ends, rest.strip_prefix('>')) {
            _ if name.is_empty() => return None,
            (true, Some(_)) => Tag::End(name),
            (false, Some(_)) => Tag::Start(name),
            (true, None) => return None,
            (false, None) => {
                let rest = rest.trim_ascii_start();
                self.0 = rest.strip_prefix("/>")?;
                return Some((text, Tag::Empty(name)));
            }
        };
        self.0 = &rest[1..];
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
        let (text, end) = self.0.split_at(memchr(b'<', self.0.as_bytes())?);
        self.0 = end
            .strip_prefix("</")?
            .strip_prefix(name)?
            .strip_prefix('>')?;
        Some(text)
    }
    /// Skip the rest of the element `name`, which has begun.
    fn skip(&mut self, name: &'a str) -> Option<()> {
        // Most hold only text.
        let mut simple = Rest(self.0);
        if simple.text(name).is_some() {
            *self = simple;
            return Some(());
        }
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

/// Append `text` with its entities replaced.
fn unescape(mut text: &str, out: &mut String) -> Option<()> {
    while let Some(at) = memchr(b'&', text.as_bytes()) {
        out.push_str(&text[..at]);
        let (entity, rest) = text[at + 1..].split_once(';')?;
        out.push(match entity {
            "quot" => '"',
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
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
        text = rest;
    }
    out.push_str(text);
    Some(())
}
fn unescaped(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    unescape(text, &mut out).map(|()| out)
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

/// Add an object, whose element has begun, to `objects`.
fn object(rest: &mut Rest, objects: &mut Block) -> Option<()> {
    let (mut key, mut size) = (None, None);
    let (mut last_modified, mut etag, mut storage_class) = (None, None, None);
    let (mut generation, mut metageneration) = (None, None);
    // Nothing is there twice.
    let once = |text: &mut Option<_>, new| text.replace(new).is_none().then_some(());
    loop {
        match rest.next()?.1 {
            Tag::End("Contents") => break,
            Tag::Start("Key") => once(&mut key, rest.text("Key")?)?,
            Tag::Start("Size") => size = Some(rest.text("Size")?.parse().ok()?),
            Tag::Start("LastModified") => last_modified = Some(time(rest.text("LastModified")?)?),
            Tag::Start("ETag") => once(&mut etag, rest.text("ETag")?)?,
            Tag::Start("StorageClass") => once(&mut storage_class, rest.text("StorageClass")?)?,
            // Google's own.
            Tag::Start("Generation") => once(&mut generation, rest.text("Generation")?)?,
            Tag::Start("MetaGeneration") => {
                once(&mut metageneration, rest.text("MetaGeneration")?)?;
            }
            // This is only there if asked for.
            Tag::Start("RestoreStatus") => return None,
            Tag::Start(other) => rest.skip(other)?,
            // The SDK takes an empty element for an empty value. Leave that to it.
            Tag::Empty(_) | Tag::End(_) => return None,
        }
    }
    let object = Object {
        key: key?,
        size: size?,
        last_modified,
        etag,
        storage_class,
        revision: generation
            .zip(metageneration)
            .map(|(generation, metageneration)| Revision::new(generation, metageneration)),
    };
    objects.push(object, unescape)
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
            Tag::Start("Contents") => object(rest, &mut listed.objects)?,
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

/// Objects that are worth telling before the rest of a page.
const ENOUGH: usize = 16;

#[derive(Debug, Default)]
struct Shared {
    attempt: Attempt,
    listed: Option<Listed>,
    /// Told of the objects of the first response as they come.
    begun: Option<UnboundedSender<Begun>>,
    /// Only if other pages follow.
    only_more: bool,
    /// What was asked for.
    uri: String,
}

/// Takes the place of the SDK in reading the response to ListObjectsV2.
#[derive(Debug, Clone)]
pub(super) struct Reader(Arc<Mutex<Shared>>);

impl Reader {
    pub fn new(begun: Option<UnboundedSender<Begun>>, only_more: bool) -> Self {
        Self(Arc::new(Mutex::new(Shared {
            attempt: Attempt::Idle,
            listed: None,
            begun,
            only_more,
            uri: String::new(),
        })))
    }
    /// What the response held, unless it was left to the SDK.
    pub fn listed(&self) -> Option<Listed> {
        self.0.lock().unwrap().listed.take()
    }
}

/// The request is going to storage. Before this point a listing can still
/// give up on it, for instance while another machine signs it.
pub(in crate::s3) fn sent(request: &aws_smithy_runtime_api::client::orchestrator::HttpRequest) {
    if let Some(reader) = request.extension::<Reader>() {
        reader.0.lock().unwrap().attempt = Attempt::Sent;
    }
}

impl Intercept for Reader {
    fn name(&self) -> &'static str {
        "SyqS3ListingReader"
    }
    fn modify_before_transmit(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        if SLOT.try_with(|_| ()).is_ok() {
            context.request_mut().add_extension(self.clone());
        }
        Ok(())
    }
    fn read_after_attempt(
        &self,
        _: &FinalizerInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        let mut shared = self.0.lock().unwrap();
        if matches!(shared.attempt, Attempt::Last) {
            // This runs before the SDK decides whether to retry. It can
            // otherwise start the next attempt in the very same poll.
            crate::s3::client::last_listing_attempt(cfg);
        } else {
            shared.attempt = Attempt::Idle;
        }
        Ok(())
    }
    fn read_before_transmit(
        &self,
        context: &BeforeTransmitInterceptorContextRef<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        context
            .request()
            .uri()
            .clone_into(&mut self.0.lock().unwrap().uri);
        Ok(())
    }
    fn modify_before_deserialization(
        &self,
        context: &mut BeforeDeserializationInterceptorContextMut<'_>,
        _: &RuntimeComponents,
        _: &mut ConfigBag,
    ) -> Result<(), BoxError> {
        // The one before may have ended halfway. Then this one has all of the page.
        let mut shared = self.0.lock().unwrap();
        shared.listed = None;
        let response = context.response_mut();
        if response.status().as_u16() == 200 {
            super::note_service(&shared.uri, response.headers());
        }
        if response.status().as_u16() == 200 && !response.headers().contains_key("content-encoding")
        {
            let length = response.headers().get("content-length");
            // Only what is used of it takes memory.
            let length = length.and_then(|length| length.parse().ok());
            let length = length.unwrap_or(LARGE);
            let body = std::mem::replace(response.body_mut(), SdkBody::taken());
            *response.body_mut() = SdkBody::from_body_1_x(Arriving {
                body,
                document: Vec::with_capacity(length.min(LARGE)),
                parser: Parser::default(),
                shared: self.0.clone(),
                begun: shared.begun.take(),
                only_more: shared.only_more,
                told: 0,
                left: None,
            });
        }
        Ok(())
    }
}

/// More than a page has.
const LARGE: usize = 1 << 20;

/// All that is left for the SDK.
const NOTHING: &[u8] = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";

struct Arriving {
    body: SdkBody,
    document: Vec<u8>,
    parser: Parser,
    shared: Arc<Mutex<Shared>>,
    begun: Option<UnboundedSender<Begun>>,
    only_more: bool,
    told: usize,
    /// What the SDK gets, once the body has ended.
    left: Option<Option<Bytes>>,
}

impl Arriving {
    fn read(&mut self, data: &[u8]) {
        self.document.extend_from_slice(data);
        self.parser.read(&self.document);
        self.tell();
    }
    /// Tell what has come, once it is certain whether other pages follow and what the
    /// names are. Cloudflare R2 only says both at the end.
    fn tell(&mut self) {
        let listed = &mut self.parser.listed;
        let (Some(begun), Some(more)) = (&self.begun, listed.truncated) else {
            return;
        };
        let enough = listed.objects.len() >= ENOUGH && listed.prefixes.is_empty();
        let done = self.parser.ended || self.parser.unknown;
        if !enough || done || !listed.certain() || (self.only_more && !more) {
            return;
        }
        let mut some = Listed {
            objects: std::mem::take(&mut listed.objects),
            encoded: listed.encoded,
            ..Listed::default()
        };
        // A name that is wrong fails with the rest of the page.
        match some.decode() {
            Ok(()) => {
                let next = listed.token.clone().filter(|_| more && self.told == 0);
                self.told += some.objects.len();
                let objects = some.objects.into();
                // Nobody may be waiting any more.
                let _ = begun.send(Begun {
                    objects,
                    more,
                    next,
                });
            }
            Err(_) => {
                listed.objects = some.objects;
                self.begun = None;
            }
        }
    }
    fn end(&mut self) -> Bytes {
        let document = std::mem::take(&mut self.document);
        let after = document.get(self.parser.used..).unwrap_or_default();
        if !self.parser.ended || !after.trim_ascii().is_empty() {
            return document.into();
        }
        let mut listed = std::mem::take(&mut self.parser.listed);
        listed.told = self.told;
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
