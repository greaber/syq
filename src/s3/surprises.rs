//! What a service should never do. syq goes on without it or fails safely, and
//! asks the user to tell us, since only reports show which services do it.

use super::listing::engine::{self, Misfit};
use super::Options;
use crate::unexpected::{surprise, Detail};
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

const KINDS: [&str; 6] = [
    "aws",
    "backblaze",
    "cloudflare",
    "google",
    "tigris",
    "other",
];

/// The kinds of the services that this process has connected to, as bits.
static USED: AtomicU8 = AtomicU8::new(0);
/// The kind that a copy between two services reads from, as such a bit.
static SOURCE: AtomicU8 = AtomicU8::new(0);

fn kind(options: &Options) -> u8 {
    let host = options.endpoint_host();
    let amazon = |host: String| super::aws::endpoint(&host).is_some();
    let is = [
        options.endpoint.is_none() || host.is_some_and(amazon),
        options.is_backblaze(),
        options.is_cloudflare(),
        options.is_google(),
        options.is_tigris(),
    ];
    1 << is.iter().position(|is| *is).unwrap_or(is.len())
}

/// Note the service of `options`, whose endpoint is settled.
pub(super) fn uses(options: &Options) {
    USED.fetch_or(kind(options), Relaxed);
}

/// Note that a copy to another service reads from this one.
pub(super) fn reads_from(options: &Options) {
    SOURCE.store(kind(options), Relaxed);
}

/// The service, or the two of a copy between services.
fn services() -> Vec<(&'static str, Detail)> {
    told(USED.load(Relaxed), SOURCE.load(Relaxed))
}

fn told(used: u8, source: u8) -> Vec<(&'static str, Detail)> {
    let named = |name: &'static str, bits: u8| {
        let kinds = KINDS.iter().enumerate();
        let kinds = kinds.filter(move |(at, _)| bits >> at & 1 == 1);
        kinds.map(move |(_, kind)| (name, Detail::Word(kind)))
    };
    if source == 0 {
        return named("service", used).collect();
    }
    // Both can be of one kind.
    let to = if used == source { used } else { used & !source };
    named("from", source).chain(named("to", to)).collect()
}

/// What the user may have done to cause it, if nothing else can.
const CHANGING: &str = "If nobody was changing the bucket at the time";

/// A listing failed because the keys did not come as it relies on. syq lists `again`
/// unless it has printed some.
#[track_caller]
pub(super) fn listed_out_of_order(error: &anyhow::Error, again: bool) {
    if !engine::is_out_of_order(error) {
        return;
    }
    let again = if again {
        " Listing again in a slower way."
    } else {
        ""
    };
    match error.downcast_ref::<Misfit>() {
        Some(misfit) if !misfit.disorder => surprise(
            "s3-listing-fit",
            &services(),
            format_args!("{misfit}. That can happen while objects are being added or deleted.{again}"),
            Some(CHANGING),
        ),
        _ => surprise(
            "s3-listing-order",
            &services(),
            format_args!("this S3 service lists names in another order than syq relies on.{again} Other runs could miss some."),
            None,
        ),
    }
}

/// A listing left out an object that is there.
#[track_caller]
pub(super) fn left_out() {
    surprise(
        "s3-listing-missed",
        &services(),
        format_args!("an S3 listing left out an object that is there."),
        Some(CHANGING),
    );
}

/// Whether an answer names what was stored, as one of S3 does by an ETag. A gateway can
/// answer for the service, with a page that asks who you are or says that it refused.
pub(super) fn names_what_is_stored(has_etag: bool, content_type: Option<&[u8]>) -> bool {
    let html = |kind: &[u8]| kind.to_ascii_lowercase().starts_with(b"text/html");
    has_etag && !content_type.is_some_and(html)
}

/// A service reported success for an upload of which some was still to be sent. The
/// upload fails. It is only a surprise if the answer names what is `stored`.
/// Later checks only fail the upload, since they no longer see the whole answer.
#[track_caller]
pub(super) fn accepted_early(stored: bool) {
    // A helper that uploads has not connected to a service by itself, and leaves this
    // to the side that knows which it is.
    let services = services();
    if stored && !services.is_empty() {
        surprise(
            "s3-accepted-early",
            &services,
            format_args!(
                "an S3 service said that it had stored an upload before syq had sent all of it."
            ),
            None,
        );
    }
}

/// A service confirmed an upload with a checksum of something else, `by` the name of that. The
/// file goes again. Or the service mixed up its answers: only their order tells which upload each
/// is for.
#[track_caller]
pub(super) fn confirmed_other_contents(by: &'static str) {
    let mut details = services();
    details.push(("by", Detail::Word(by)));
    surprise(
        "s3-other-contents",
        &details,
        format_args!(
            "an S3 service confirmed an upload with the checksum of other contents. Uploading the file again."
        ),
        None,
    );
}

/// Look whether an answer about the same object as before brings bytes outside of those
/// from `start` to `end`, which syq asked for. A part of them is allowed, and so is an
/// answer without a range: some services ignore them.
#[track_caller]
pub(super) fn check_bytes(content_range: Option<&str>, start: u64, end: u64) {
    let Some((first, last)) = content_range.and_then(bytes) else {
        return;
    };
    if start >= end || (start <= first && last < end) {
        return;
    }
    let mut details = services();
    details.extend([
        ("asked-from", Detail::Number(start)),
        ("asked-to", Detail::Number(end - 1)),
        ("got-from", Detail::Number(first)),
        ("got-to", Detail::Number(last)),
    ]);
    surprise(
        "s3-wrong-range",
        &details,
        format_args!("an S3 service sent another part of an object than syq had asked for."),
        None,
    );
}

/// The first and the last byte that a `Content-Range` names.
fn bytes(content_range: &str) -> Option<(u64, u64)> {
    let (range, _) = content_range.strip_prefix("bytes ")?.split_once('/')?;
    let (first, last) = range.split_once('-')?;
    let (first, last) = (first.parse().ok()?, last.parse().ok()?);
    (first <= last && last < u64::MAX).then_some((first, last))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_is_told_by_its_kind_alone() {
        let used = |endpoint: Option<&str>| {
            let service = crate::s3::prefix::Service {
                endpoint: endpoint.map(str::to_owned),
                ..Default::default()
            };
            kind(&Options::for_bucket("bucket".into(), service))
        };
        for (endpoint, kind) in [
            (None, "aws"),
            (Some("https://s3.eu-west-1.amazonaws.com"), "aws"),
            (Some("https://s3-accelerate.amazonaws.com"), "aws"),
            (Some("https://s3.eusc-de-east-1.amazonaws.eu"), "aws"),
            // Somebody's own server there.
            (
                Some("https://ec2-192-0-2-1.compute-1.amazonaws.com"),
                "other",
            ),
            (Some("https://storage.googleapis.com"), "google"),
            (Some("https://fly.storage.tigris.dev"), "tigris"),
            (Some("https://s3.us-west-004.backblazeb2.com"), "backblaze"),
            (Some("https://0123.r2.cloudflarestorage.com"), "cloudflare"),
            (Some("https://storage.secret.example:9000"), "other"),
        ] {
            assert_eq!(
                words(told(used(endpoint), 0)),
                ["service", kind],
                "{endpoint:?}"
            );
        }
    }

    fn words(told: Vec<(&str, Detail)>) -> Vec<String> {
        let words = told.into_iter();
        words
            .flat_map(|(name, kind)| [name.to_owned(), kind.to_string()])
            .collect()
    }

    #[test]
    fn a_copy_between_services_says_which_is_which() {
        let (aws, google) = (1, 1 << 3);
        assert_eq!(
            words(told(aws | google, google)),
            ["from", "google", "to", "aws"]
        );
        assert_eq!(words(told(aws, aws)), ["from", "aws", "to", "aws"]);
        assert_eq!(words(told(0, 0)), [""; 0]);
    }

    #[test]
    fn a_page_names_nothing_that_was_stored() {
        for (has_etag, content_type, stored) in [
            (true, None, true),
            (true, Some("application/xml"), true),
            (true, Some("Text/HTML; charset=utf-8"), false),
            (false, None, false),
        ] {
            let named = names_what_is_stored(has_etag, content_type.map(str::as_bytes));
            assert_eq!(named, stored, "{has_etag} {content_type:?}");
        }
    }

    #[test]
    fn only_a_range_says_which_bytes_came() {
        assert_eq!(bytes("bytes 0-99/5000"), Some((0, 99)));
        assert_eq!(bytes("bytes 5-5/*"), Some((5, 5)));
        for other in [
            "",
            "bytes */5000",
            "bytes 9-5/20",
            "items 0-9/20",
            "bytes 0-x/20",
        ] {
            assert_eq!(bytes(other), None, "{other}");
        }
    }
}
