//! What a service should never do. syq goes on without it or fails safely, and
//! asks the user to tell us, since only reports show which services do it.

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

/// Note the service of `options`, whose endpoint is settled.
pub(super) fn uses(options: &Options) {
    let endpoint = options.endpoint.as_deref();
    let is = [
        endpoint.is_none_or(super::listing::aws_endpoint),
        options.is_backblaze(),
        options.is_cloudflare(),
        options.is_google(),
        options.is_tigris(),
    ];
    let kind = is.iter().position(|is| *is).unwrap_or(is.len());
    USED.fetch_or(1 << kind, Relaxed);
}

fn services() -> impl Iterator<Item = (&'static str, Detail)> {
    let used = USED.load(Relaxed);
    let used = KINDS
        .iter()
        .enumerate()
        .filter(move |(at, _)| used >> at & 1 == 1);
    used.map(|(_, kind)| ("service", Detail::Word(kind)))
}

/// What the user may have done to cause it, if nothing else can.
const CHANGING: &str = "If nobody was changing the bucket at the time";

/// A listing in ranges did not fit together, in one of two ways.
#[track_caller]
pub(super) fn listed_out_of_order(misfit: &super::listing::engine::Misfit) {
    let details: Vec<_> = services().collect();
    if misfit.disorder {
        surprise(
            "s3-listing-order",
            &details,
            format_args!("{misfit}. Listing again in a slower way. Other runs could miss some."),
            None,
        );
    } else {
        surprise(
            "s3-listing-fit",
            &details,
            format_args!("{misfit}. Listing again in a slower way."),
            Some(CHANGING),
        );
    }
}

/// A listing left out an object that is there.
#[track_caller]
pub(super) fn left_out() {
    surprise(
        "s3-listing-missed",
        &services().collect::<Vec<_>>(),
        format_args!("an S3 listing left out an object that is there."),
        Some(CHANGING),
    );
}

/// A service reported success for an upload of which some was still to be sent. The
/// upload fails. A helper that uploads has not connected to a service by itself, and
/// leaves this to the side that knows which it is.
#[track_caller]
pub(super) fn accepted_early() {
    let details: Vec<_> = services().collect();
    if !details.is_empty() {
        surprise(
            "s3-accepted-early",
            &details,
            format_args!(
                "an S3 service said that it had stored an upload before syq had sent all of it."
            ),
            None,
        );
    }
}

/// Look whether an answer about the same object as before brings other bytes than those
/// from `start` to `end`. One without a range is not meant: some services ignore them.
#[track_caller]
pub(super) fn check_bytes(content_range: Option<&str>, start: u64, end: u64) {
    let Some((first, last)) = content_range.and_then(bytes) else {
        return;
    };
    if (first, last + 1) == (start, end) {
        return;
    }
    let mut details: Vec<_> = services().collect();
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
            USED.store(0, Relaxed);
            let service = crate::s3::prefix::Service {
                endpoint: endpoint.map(str::to_owned),
                ..Default::default()
            };
            uses(&Options::for_bucket("bucket".into(), service));
            services()
                .map(|(_, kind)| kind.to_string())
                .collect::<Vec<_>>()
        };
        for (endpoint, kind) in [
            (None, "aws"),
            (Some("https://s3.eu-west-1.amazonaws.com"), "aws"),
            (Some("https://storage.googleapis.com"), "google"),
            (Some("https://fly.storage.tigris.dev"), "tigris"),
            (Some("https://s3.us-west-004.backblazeb2.com"), "backblaze"),
            (Some("https://0123.r2.cloudflarestorage.com"), "cloudflare"),
            (Some("https://storage.secret.example:9000"), "other"),
        ] {
            assert_eq!(used(endpoint), [kind], "{endpoint:?}");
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
