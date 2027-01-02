//! ListObjectsV2 listings: `find` and `ls`, `map`, and copy, download and
//! removal planning.
mod arriving;
pub(super) mod block;
pub(super) mod engine;
pub(super) mod ordered;
pub(super) mod pattern;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result};
pub(super) use arriving::{sent, Pending};
use arriving::{Listed, Reader};
use block::Block;
use engine::{Begun, Entry, Keys, Order, Page, Store};
#[cfg(test)]
use pattern::Pattern;
use std::collections::BTreeSet;
use tokio::sync::mpsc::UnboundedSender;

/// ListObjectsV2 pages for every S3 listing: `find` and `ls`, `map`, and
/// copy, download and removal planning.
pub(super) struct S3 {
    pub(super) client: aws_sdk_s3::Client,
    /// Owned, so that a listing can run as a task.
    pub(super) bucket: std::sync::Arc<str>,
    /// Whether listings may be divided into parts: [`lists_in_byte_order`]
    /// for the endpoint the client uses and this bucket.
    pub(super) divides: bool,
}
/// Directory buckets do not promise lexicographic LIST order.
pub(super) fn lists_in_key_order(bucket: &str) -> bool {
    !bucket.ends_with("--x-s3")
}

/// Whether listings of `bucket` at `endpoint` may be divided into parts
/// (`engine::Store::divides`): the provider must document that ListObjectsV2
/// returns keys in UTF-8 byte order. `None` is the AWS endpoint the SDK
/// chooses.
///
/// Of the providers checked, only AWS documents it: "List results are always
/// returned in UTF-8 binary order" (https://docs.aws.amazon.com/AmazonS3/latest/userguide/ListingKeysUsingAPIs.html),
/// for general purpose buckets. Directory buckets are not in lexicographic
/// order (https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html),
/// and Object Lambda access points can return a LIST response of their own
/// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/olap-writing-lambda.html),
/// so only names of general purpose buckets divide.
///
/// Left out: Cloudflare R2, whose S3 API documentation states no order and
/// for which a different order was reported
/// (https://community.cloudflare.com/t/r2-listobjectsv2-returns-keys-in-non-standard-lexicographical-order/941399);
/// Google Cloud Storage, which says "lexicographically by name" without
/// saying by bytes (https://cloud.google.com/storage/docs/xml-api/get-bucket-list);
/// Backblaze B2, "sorted alphabetically by key"
/// (https://www.backblaze.com/apidocs/s3-list-objects-v2); Tigris, whose
/// S3 compatibility page states no order (https://www.tigrisdata.com/docs/api/s3/);
/// and every self-hosted or unrecognized endpoint.
pub(super) fn lists_in_byte_order(endpoint: Option<&str>, bucket: &str) -> bool {
    aws_bucket(endpoint, bucket)
        || general_purpose_bucket(bucket) && endpoint.is_some_and(test_divides_at)
}

/// The buckets that Ceph has listed, as the URLs that were asked ([`listed_at`]).
static CEPH: std::sync::RwLock<BTreeSet<String>> = std::sync::RwLock::new(BTreeSet::new());

/// Note that a listing at `uri` came from Ceph, if it has such `headers`. Many storage
/// providers run that.
fn note_service(uri: &str, headers: &aws_smithy_runtime_api::http::Headers) {
    let header = |name| headers.get(name).unwrap_or_default();
    let ceph = header("server").starts_with("Ceph Object Gateway")
        || is_ceph_request(header("x-amz-request-id"));
    let Some(bucket) = listed_at(uri, "").filter(|_| ceph) else {
        return;
    };
    if !CEPH.read().unwrap().contains(&bucket) {
        CEPH.write().unwrap().insert(bucket);
    }
}
/// Whether Ceph makes such request IDs: tx00000c10b4c2d9542a427-006b37d306-9b2a60e3-zone.
/// The first number has 64 bits. Those of OpenStack Swift look the same, but are random
/// all through.
fn is_ceph_request(id: &str) -> bool {
    let mut parts = id
        .strip_prefix("tx00000")
        .unwrap_or_default()
        .splitn(4, '-');
    let mut hex = |length: Option<usize>| {
        let part = parts.next().unwrap_or_default();
        length.is_none_or(|length| part.len() == length)
            && !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    let (number, time, instance) = (hex(Some(16)), hex(Some(10)), hex(None));
    number && time && instance && parts.next().is_some_and(|zone| !zone.is_empty())
}
/// The URL at which `bucket` is listed at `endpoint`, without what is asked for. A bucket is
/// in the path at any endpoint that the user names.
fn listed_at(endpoint: &str, bucket: &str) -> Option<String> {
    let mut url = url::Url::parse(endpoint).ok()?;
    url.set_query(None);
    let url = format!("{}/{bucket}", url.as_str().trim_end_matches('/'));
    Some(url.trim_end_matches('/').to_owned())
}
fn runs_ceph(endpoint: &str, bucket: &str) -> bool {
    let known = CEPH.read().unwrap();
    !known.is_empty() && listed_at(endpoint, bucket).is_some_and(|at| known.contains(&at))
}

/// Whether the first page of a listing can still tell the order of others
/// ([`note_service`]).
pub(super) fn may_tell_order(endpoint: Option<&str>, bucket: &str) -> bool {
    endpoint.is_some() && general_purpose_bucket(bucket) && order(endpoint, bucket).is_none()
}

/// The order of listings of `bucket` at `endpoint`, if it is known well enough to list
/// in ranges ([`engine::Store::order`]). AWS documents it. I have seen the others
/// keep to it, and start after any string, with thousands of names of all kinds.
///
/// Left out on purpose: MinIO and its relatives. They keep to the order of bytes, but
/// read the whole directory for each listing that starts after a key, so that many of
/// them take longer than one.
pub(super) fn order(endpoint: Option<&str>, bucket: &str) -> Option<Order> {
    if lists_in_byte_order(endpoint, bucket) {
        return Some(Order::Documented);
    }
    let host = super::endpoint_host(endpoint?).filter(|_| general_purpose_bucket(bucket))?;
    if within(&host, CLOUDFLARE) {
        return Some(Order::Composed);
    }
    let bytes = ["googleapis.com", "tigris.dev", "t3.storage.dev", BACKBLAZE];
    let known = bytes.into_iter().any(|name| within(&host, name)) || test_is_ordered(endpoint?);
    (known || runs_ceph(endpoint?, bucket)).then_some(Order::Bytes)
}

const CLOUDFLARE: &str = "r2.cloudflarestorage.com";
const BACKBLAZE: &str = "backblazeb2.com";

/// Whether `host` is `name` or a part of it.
fn within(host: &str, name: &str) -> bool {
    let sub = host.strip_suffix(name);
    sub.is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))
}

/// Whether the service at `endpoint` sends the keys of a page first, and at the end whether
/// others follow ([`engine::Store::tells_last`]). Others begin with that.
pub(super) fn tells_last(endpoint: Option<&str>) -> bool {
    let host = endpoint.and_then(super::endpoint_host);
    host.is_some_and(|host| [CLOUDFLARE, BACKBLAZE].iter().any(|of| within(&host, of)))
}

/// Whether `bucket` is a general purpose bucket of AWS. `None` is the AWS endpoint
/// the SDK chooses.
pub(super) fn aws_bucket(endpoint: Option<&str>, bucket: &str) -> bool {
    general_purpose_bucket(bucket) && endpoint.is_none_or(aws_endpoint)
}

/// Whether a debug build takes the test server at `endpoint` to list in
/// byte order: every loopback server ([`test_divides`]), or the one the
/// variable names, for a copy between a store that does and one that does
/// not.
fn test_divides_at(endpoint: &str) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_S3_DIVIDE_LISTINGS").is_some_and(|v| v == endpoint) {
        return loopback(endpoint);
    }
    test_divides() && loopback(endpoint)
}

/// Whether a debug build takes the test server at `endpoint` to be a service whose
/// order of keys is known.
fn test_is_ordered(endpoint: &str) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_S3_ORDERED_LISTINGS").is_some_and(|v| v == "1") {
        return loopback(endpoint) && std::env::var_os("SYQ_TEST_S3_KNOWN_AS").is_none();
    }
    let _ = endpoint;
    false
}

/// The test servers are not AWS. Debug builds let them divide listings: they
/// listen on a loopback address.
fn test_divides() -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_S3_DIVIDE_LISTINGS").is_some_and(|v| v == "1") {
        return true;
    }
    false
}

/// Whether a debug build reports that a listing was split by directory, so
/// that the S3 suite can confirm it against a real server.
#[cfg(debug_assertions)]
pub(super) fn test_reports_splits() -> bool {
    std::env::var_os("SYQ_TEST_S3_REPORT_SPLITS").is_some_and(|v| v == "1")
}

fn loopback(endpoint: &str) -> bool {
    url::Url::parse(endpoint).is_ok_and(|url| match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    })
}

/// Whether `bucket` names a general purpose bucket rather than an ARN or an
/// alias with a suffix AWS reserves: directory buckets (`--x-s3`) and their
/// access points (`--xa-s3`), Object Lambda (`--ol-s3`), Outposts (`--op-s3`),
/// access point and multi-Region access point aliases (`-s3alias`, `.mrap`),
/// and table buckets (`--table-s3`)
/// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html).
fn general_purpose_bucket(bucket: &str) -> bool {
    !bucket.contains(':')
        && ![
            "--x-s3",
            "--xa-s3",
            "--ol-s3",
            "--op-s3",
            "-s3alias",
            ".mrap",
            "--table-s3",
        ]
        .iter()
        .any(|suffix| bucket.ends_with(suffix))
}

/// Whether `endpoint` is the base URL of an AWS S3 endpoint for general
/// purpose buckets, which the client addresses path-style
/// ([`super::aws::Endpoint::general_purpose`]). Hosts that already name a
/// bucket, access points, Object Lambda, Outposts, directory buckets
/// (`s3express`) and multi-Region access points are not.
pub(super) fn aws_endpoint(endpoint: &str) -> bool {
    let Ok(url) = url::Url::parse(endpoint) else {
        return false;
    };
    // A path would come before the bucket's: another bucket, and a key. The
    // SDK sends the path as given, so check it before any normalization.
    let Some((_, rest)) = endpoint.split_once("://") else {
        return false;
    };
    let path = rest.find(['/', '\\']).map_or("", |at| &rest[at..]);
    if !matches!(path, "" | "/") || url.path() != "/" {
        return false;
    }
    let Some(url::Host::Domain(host)) = url.host() else {
        return false;
    };
    super::aws::endpoint(host).is_some_and(|endpoint| endpoint.general_purpose)
}

/// How many keys a request asks for that only looks whether a prefix holds
/// any, or no more than so many. Two, since MinIO answers a request for one
/// key with what it knows of the prefix's own directory marker, and says that
/// the listing is complete whatever else the prefix holds: with the marker, or
/// with nothing if it has expired.
pub(super) const FIRST_KEYS: usize = 2;

/// The request [`S3::first_keys`] sends, as storage signing names it.
pub(super) fn first_keys_request(prefix: &str) -> super::authorization::Unsigned {
    super::authorization::Unsigned::new("GET", "")
        .query("list-type", "2")
        .query("prefix", prefix)
        .query("max-keys", &FIRST_KEYS.to_string())
        .query("encoding-type", "url")
}

/// The request [`S3::page`] sends for a page of `prefix` without a delimiter
/// or continuation token, as storage signing names it, so that a copy can have
/// it signed before sending it.
pub(super) fn first_page_request(
    prefix: &str,
    start_after: Option<&str>,
) -> super::authorization::Unsigned {
    let request = super::authorization::Unsigned::new("GET", "")
        .query("list-type", "2")
        .query("prefix", prefix)
        .query("max-keys", "1000")
        .query("encoding-type", "url");
    match start_after {
        Some(after) => request.query("start-after", after),
        None => request,
    }
}

/// A response that does not say whether the listing goes on, or contradicts
/// itself about that. More keys may follow, so no listing may end with it: a
/// copy or a move would leave the rest out, and then delete it.
///
/// An optional delimiter probe can ignore this response and keep listing from
/// a page it already holds. A lookup that takes no key to be absent can use
/// what the page shows ([`Page::shown`]).
#[derive(Debug)]
pub(super) struct InvalidPagination(&'static str, Option<Page>);
impl InvalidPagination {
    pub(super) fn new(problem: &'static str) -> Self {
        Self(problem, None)
    }
}
impl std::fmt::Display for InvalidPagination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for InvalidPagination {}

/// What a command that deletes says about `error`. It lists everything before
/// it deletes anything, so a listing that was incomplete has stopped it in time.
pub(super) fn before_deleting(error: anyhow::Error) -> anyhow::Error {
    match error.is::<InvalidPagination>() {
        true => error.context("nothing was deleted"),
        false => error,
    }
}

/// What an answer shows.
struct Shown {
    objects: Block,
    /// How many were told before.
    told: usize,
    prefixes: Vec<String>,
    next: Option<String>,
    complete: bool,
}
impl From<Shown> for Page {
    fn from(shown: Shown) -> Self {
        Self {
            entries: shown.objects.iter().map(|object| object.entry()).collect(),
            prefixes: shown.prefixes,
            next: shown.next,
            complete: shown.complete,
        }
    }
}

/// A response that the SDK has read.
fn read_by_sdk(
    response: &aws_sdk_s3::operation::list_objects_v2::ListObjectsV2Output,
) -> Result<Listed> {
    let mut entries = Vec::new();
    for object in response.contents() {
        entries.push(Entry {
            key: object.key().context("S3 listing omitted key")?.to_owned(),
            size: u64::try_from(object.size().context("S3 listing omitted size")?)
                .context("S3 listing returned a negative size")?,
            last_modified: object
                .last_modified()
                .map(|time| (time.secs(), time.subsec_nanos())),
            etag: object.e_tag().map(str::to_owned),
            storage_class: object.storage_class().cloned(),
            // The SDK does not tell.
            revision: None,
        });
    }
    let prefixes = response.common_prefixes().iter().map(|prefix| {
        let prefix = prefix.prefix();
        Ok(prefix
            .context("S3 listing omitted common prefix")?
            .to_owned())
    });
    Ok(Listed {
        objects: entries.into_iter().collect(),
        told: 0,
        prefixes: prefixes.collect::<Result<_>>()?,
        truncated: response.is_truncated(),
        token: response.next_continuation_token().map(str::to_owned),
        encoded: response.encoding_type() == Some(&aws_sdk_s3::types::EncodingType::Url),
    })
}

impl Store for S3 {
    fn ordered(&self) -> bool {
        lists_in_key_order(&self.bucket)
    }

    fn slash_only(&self) -> bool {
        self.bucket.ends_with("--x-s3") || self.bucket.ends_with("--xa-s3")
    }

    fn divides(&self) -> bool {
        self.divides
    }

    async fn page(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
    ) -> Result<Page> {
        self.request(prefix, delimiter, token, start_after, 1000)
            .await
    }

    async fn keys(
        &self,
        prefix: &str,
        token: Option<&str>,
        start_after: Option<&str>,
        most: usize,
        begun: UnboundedSender<Begun>,
    ) -> Result<Keys> {
        self.pieces(prefix, token, start_after, most, (begun, false))
            .await
    }
}

impl S3 {
    /// [`Store::keys`], which can tell `begun` of objects only if other pages follow.
    pub(super) async fn pieces(
        &self,
        prefix: &str,
        token: Option<&str>,
        start_after: Option<&str>,
        most: usize,
        (begun, only_more): (UnboundedSender<Begun>, bool),
    ) -> Result<Keys> {
        let reader = Reader::new(Some(begun), only_more);
        let shown = self.ask(prefix, false, token, start_after, most as i32, reader);
        let shown = shown.await?;
        Ok(Keys {
            objects: shown.objects.into(),
            told: shown.told,
            next: shown.next,
            complete: shown.complete,
        })
    }

    /// The first [`FIRST_KEYS`] keys under `prefix`, if any, and whether more
    /// follow: the request [`first_keys_request`] names.
    pub(super) async fn first_keys(&self, prefix: &str) -> Result<Page> {
        self.request(prefix, false, None, None, FIRST_KEYS as i32)
            .await
    }

    /// A page of at most `max_keys` keys.
    pub(super) async fn request(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
        max_keys: i32,
    ) -> Result<Page> {
        let reader = Reader::new(None, false);
        let shown = self.ask(prefix, delimiter, token, start_after, max_keys, reader);
        Ok(shown.await?.into())
    }

    /// Ask for a page with `reader`.
    async fn ask(
        &self,
        prefix: &str,
        delimiter: bool,
        token: Option<&str>,
        start_after: Option<&str>,
        max_keys: i32,
        reader: Reader,
    ) -> Result<Shown> {
        // Tigris returns nothing for a delimiter listing that starts after a
        // key ending in '/'; syq never sends StartAfter with a delimiter.
        assert!(!(delimiter && start_after.is_some()));
        let request = self
            .client
            .list_objects_v2()
            .bucket(&*self.bucket)
            .prefix(prefix)
            .max_keys(max_keys)
            .encoding_type(aws_sdk_s3::types::EncodingType::Url)
            .set_delimiter(delimiter.then(|| "/".into()))
            .set_continuation_token(token.map(str::to_owned))
            .set_start_after(start_after.map(str::to_owned))
            .customize()
            .interceptor(reader.clone())
            .send();
        // Keep a listing future from holding another copy of the large SDK
        // call for every way a page can run.
        let request = Box::pin(request);
        let response = reader
            .request(request)
            .await
            .map_err(super::client::listing_failure)?;
        let mut listed = match reader.listed() {
            Some(listed) => listed,
            None => read_by_sdk(&response)?,
        };
        listed.decode()?;
        // Check before returning a page. Destination lookups as well as
        // enumerations rely on a missing next page when deciding absence.
        let continuation = listed.token.as_deref().filter(|token| !token.is_empty());
        let next = if listed.truncated == Some(true) {
            Some(
                continuation
                    .ok_or(InvalidPagination::new(
                        "truncated S3 listing omitted continuation token",
                    ))?
                    .to_owned(),
            )
        } else {
            if continuation.is_some() {
                return Err(InvalidPagination::new(
                    "incomplete S3 listing: continuation token without IsTruncated=true",
                )
                .into());
            }
            None
        };
        // Preserve the stricter proof of completion for decisions based
        // on absence. Even an empty token field precludes that proof.
        let complete = listed.truncated == Some(false) && listed.token.is_none();
        let page = Shown {
            objects: listed.objects,
            told: listed.told,
            prefixes: listed.prefixes,
            next,
            complete,
        };
        // Here, where every page comes from, so that no listing can forget it.
        if !delimiter && !page.prefixes.is_empty() {
            return Err(InvalidPagination(
                "incomplete S3 listing: the service named directories instead of the objects in them",
                Some(Page {
                    next: None,
                    complete: false,
                    ..page.into()
                }),
            )
            .into());
        }
        if page.next.is_none() && listed.truncated.is_none() {
            return Err(InvalidPagination(
                "incomplete S3 listing: the service did not say whether more objects follow. Try again, and tell the storage provider if it keeps happening",
                Some(page.into()),
            )
            .into());
        }
        Ok(page)
    }
}
