//! Lookups against a service in memory, in virtual time.
use super::*;
use crate::native_find::{Field, Format};
use crate::s3::{client::throttling_tests, tuning::ControlSamples, DEFAULT_RETRIES};
use aws_smithy_runtime_api::client::{
    http::{HttpConnector, HttpConnectorFuture},
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;

const ROUND_TRIP: Duration = Duration::from_millis(25);

/// Lists `keys` objects, a thousand a page, and answers every request after a
/// round trip. Every tenth object has the user metadata and the tag
/// `owner=me`.
#[derive(Clone, Debug)]
struct Service {
    keys: usize,
    /// The most lookups it accepts at once.
    most: usize,
    /// How long HEAD of the first object takes.
    first: Duration,
    seen: Arc<Mutex<Seen>>,
}
#[derive(Debug, Default)]
struct Seen {
    lists: usize,
    heads: usize,
    tags: usize,
    refused: usize,
    /// Requests in flight, lookups among them that were accepted, and the most
    /// requests there were at once.
    now: usize,
    accepted: usize,
    peak: usize,
}
impl Service {
    fn new(keys: usize) -> Self {
        Self {
            keys,
            most: usize::MAX,
            first: ROUND_TRIP,
            seen: Arc::default(),
        }
    }
    fn page(&self, uri: &str) -> String {
        let value = |name| {
            let (_, rest) = uri.split_once(name)?;
            rest.split('&').next()
        };
        let start = match (value("continuation-token="), value("start-after=")) {
            (Some(token), _) => token.parse().unwrap(),
            (_, Some(after)) => {
                let passed = |key: &usize| format!("{key:05}").as_str() <= after;
                (0..self.keys).take_while(passed).count()
            }
            _ => 0,
        };
        let end = self.keys.min(start + 1000);
        let mut body = format!(
            "<ListBucketResult><IsTruncated>{}</IsTruncated>",
            end < self.keys
        );
        if end < self.keys {
            body += &format!("<NextContinuationToken>{end}</NextContinuationToken>");
        }
        for key in start..end {
            body += &format!("<Contents><Key>{key:05}</Key><Size>1</Size></Contents>");
        }
        body + "</ListBucketResult>"
    }
}
/// A request in flight, until it is answered or given up.
struct Now(Arc<Mutex<Seen>>);
impl Drop for Now {
    fn drop(&mut self) {
        self.0.lock().unwrap().now -= 1;
    }
}
impl HttpConnector for Service {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let service = self.clone();
        let uri = request.uri().to_owned();
        let head = request.method() == "HEAD";
        let list = uri.contains("list-type=");
        let mut seen = self.seen.lock().unwrap();
        seen.now += 1;
        seen.peak = seen.peak.max(seen.now);
        *match (list, head) {
            (true, _) => &mut seen.lists,
            (_, true) => &mut seen.heads,
            _ => &mut seen.tags,
        } += 1;
        let accepted = list || seen.accepted < self.most;
        if accepted && !list {
            seen.accepted += 1;
        } else if !accepted {
            seen.refused += 1;
        }
        drop(seen);
        let now = Now(self.seen.clone());
        HttpConnectorFuture::new(async move {
            let key = uri.split('?').next().unwrap().rsplit('/').next().unwrap();
            let first = head && key == "00000";
            tokio::time::sleep(if first { service.first } else { ROUND_TRIP }).await;
            if accepted && !list {
                service.seen.lock().unwrap().accepted -= 1;
            }
            drop(now);
            let mine = key.ends_with('0');
            let body = if list {
                service.page(&uri)
            } else if head || !accepted {
                String::new()
            } else {
                let tag = "<Tag><Key>owner</Key><Value>me</Value></Tag>";
                let tag = if mine { tag } else { "" };
                format!("<Tagging><TagSet>{tag}</TagSet></Tagging>")
            };
            let status = if accepted { 200 } else { 503 };
            let mut response = HttpResponse::new(status.try_into().unwrap(), SdkBody::from(body));
            let headers = response.headers_mut();
            if head && accepted {
                headers.insert("content-length", "1");
                headers.insert("etag", "\"tag\"");
                if mine {
                    headers.insert("x-amz-meta-owner", "me");
                }
            }
            Ok(response)
        })
    }
}

fn options(expression: &str) -> Options {
    Options {
        cwd: None,
        root: None,
        paths: Vec::new(),
        follow: false,
        depth: None,
        sort: None,
        limit: None,
        ignore: Vec::new(),
        where_expression: Some(expression.into()),
        expression_now: 0,
        format: Format::Plain,
        include: None,
    }
}

/// List the bucket with `fixed` requests at a time, or as many as syq finds.
/// Returns the keys found, how long it took, and what the service saw.
async fn find(
    service: Service,
    options: Options,
    fixed: Option<usize>,
) -> (Vec<String>, Duration, Seen) {
    // The request limit leaves room for open files, as in the command.
    crate::raise_nofile();
    let client = throttling_tests::client(service.clone());
    let control = Arc::<ControlSamples>::default();
    control.observe(ROUND_TRIP);
    let policy = Policy::compile_listing(options.where_expression.as_deref()).unwrap();
    let store = listing::S3 {
        client,
        bucket: "bucket".into(),
        divides: false,
    };
    let (start, mut out) = (Instant::now(), Vec::new());
    let result = Finder {
        store: &store,
        endpoint: None,
        unlimited: true,
        matches: RefCell::new(Matches::new(&options, true)),
        found: Cell::new(false),
        policy,
        directories: false,
        pushdown: Vec::new(),
        ignore: None,
        depth: None,
        concurrency: fixed.unwrap_or(client::LISTING_REQUESTS),
        fixed: fixed.is_some(),
        requests: Lookups::new(fixed, DEFAULT_RETRIES, control),
        heads: options.include.is_some(),
        lookups: true,
        out: RefCell::new(&mut out),
    }
    .list(Root::Directory {
        prefix: String::new(),
        display: Vec::new(),
    })
    .await;
    if let Err(error) = result {
        assert!(error.is::<LimitReached>(), "{error:#}");
    }
    let found = String::from_utf8(out).unwrap();
    let mut found: Vec<_> = found.lines().map(str::to_owned).collect();
    // Only the pages of a long listing come in any order.
    assert!(found.is_sorted() || (service.keys > 1000 && fixed != Some(1)));
    found.sort();
    let seen = std::mem::take(&mut *service.seen.lock().unwrap());
    (found, start.elapsed(), seen)
}

/// The keys of every tenth object, in order.
fn owned(keys: usize) -> Vec<String> {
    (0..keys)
        .step_by(10)
        .map(|key| format!("{key:05}"))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn lookups_start_with_as_many_requests_as_copies() {
    for expression in ["s3_meta('owner') = 'me'", "has_s3_tag('owner')"] {
        let (found, took, seen) = find(Service::new(3000), options(expression), None).await;
        assert_eq!(found, owned(3000));
        assert_eq!(seen.heads + seen.tags, 3000);
        assert!(seen.peak >= 256, "{seen:?}");
        assert!(took < 20 * ROUND_TRIP, "{took:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_fixed_count_covers_listing_and_lookups() {
    for fixed in [1, 8] {
        let options = options("s3_meta('owner') = 'me'");
        let (found, _, seen) = find(Service::new(1500), options, Some(fixed)).await;
        assert_eq!(found, owned(1500));
        assert_eq!((seen.heads, seen.peak), (1500, fixed));
        assert!((2..=fixed.max(2)).contains(&seen.lists), "{seen:?}");
    }
    // Two lookups that an object always needs then follow each other.
    let both = options("s3_meta('owner') = s3_tag('owner')");
    let (found, _, seen) = find(Service::new(1500), both, Some(1)).await;
    assert_eq!(found, owned(1500));
    assert_eq!((seen.heads, seen.tags, seen.peak), (1500, 1500, 1));
}

#[tokio::test(start_paused = true)]
async fn refused_lookups_take_turns() {
    for expression in ["s3_meta('owner') = 'me'", "has_s3_tag('owner')"] {
        let service = Service {
            most: 8,
            ..Service::new(1000)
        };
        let (found, took, seen) = find(service, options(expression), None).await;
        assert_eq!(found, owned(1000));
        // Eight at a time need 125 round trips. All but eight of the first
        // 256 are refused, and far fewer than one for each lookup after that.
        assert!(took < 2 * 125 * ROUND_TRIP, "{took:?}");
        assert!((248..600).contains(&seen.refused), "{seen:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_limit_looks_up_little_more_than_it_needs() {
    // Every object matches, and only its output needs a HEAD request.
    let every = Options {
        limit: Some(300),
        format: Format::Json,
        include: Some(vec![Field::Mtime]),
        where_expression: None,
        ..options("true")
    };
    let (found, took, seen) = find(Service::new(2000), every, None).await;
    assert_eq!((found.len(), seen.heads), (300, 300));
    assert!(took < 5 * ROUND_TRIP, "{took:?}");
    // The match is the last object of all, or the first of many.
    for (expression, needed) in [("path = '00990'", 991), ("path = '00000'", 1)] {
        let options = Options {
            limit: Some(1),
            ..options(&format!("s3_meta('owner') = 'me' and {expression}"))
        };
        let (found, took, seen) = find(Service::new(2000), options, None).await;
        assert_eq!(found.len(), 1);
        assert!(
            (needed..=needed + LIMIT_AHEAD).contains(&seen.heads),
            "{seen:?}"
        );
        assert!(took < 45 * ROUND_TRIP, "{took:?}");
    }
}

/// A match on a later page needs no lookup, and would print first.
#[tokio::test(start_paused = true)]
async fn a_limit_lists_no_further_while_a_lookup_may_reach_it() {
    let looked_up = "path in ('00989', '00990') and s3_meta('owner') = 'me'";
    let options = Options {
        limit: Some(1),
        ..options(&format!("path = '01000' or {looked_up}"))
    };
    let (found, _, seen) = find(Service::new(2000), options, None).await;
    assert_eq!(found, ["00990"]);
    assert_eq!((seen.lists, seen.heads), (1, 2));
}

#[tokio::test(start_paused = true)]
async fn an_object_that_always_needs_both_lookups_gets_them_at_once() {
    let both = options("s3_meta('owner') = s3_tag('owner')");
    let (found, took, seen) = find(Service::new(100), both, None).await;
    assert_eq!(found, owned(100));
    assert_eq!((seen.heads, seen.tags), (100, 100));
    // The listing, and then one round trip.
    assert!(took < 3 * ROUND_TRIP, "{took:?}");
    // Tags are read only for objects whose metadata did not rule them out.
    let one = options("s3_meta('owner') is not null and has_s3_tag('owner')");
    let (found, _, seen) = find(Service::new(100), one, None).await;
    assert_eq!(found, owned(100));
    assert_eq!((seen.heads, seen.tags), (100, 10));
    // Metadata that was read already is not asked for again.
    let decoded = options("s3_meta('owner') is not null and (mtime is null) = has_s3_tag('owner')");
    let (found, _, seen) = find(Service::new(100), decoded, None).await;
    assert_eq!(found, owned(100));
    assert_eq!((seen.heads, seen.tags), (100, 10));
}

/// Output keeps the listed order, so results wait for a slow object before
/// them. That holds up neither other lookups nor, until many wait, listing.
#[tokio::test(start_paused = true)]
async fn results_behind_a_slow_object_are_bounded() {
    let service = Service {
        first: Duration::from_secs(5),
        ..Service::new(60_000)
    };
    let seen = service.seen.clone();
    let search = find(service, options("s3_meta('owner') = 'me'"), None);
    let waiting = async {
        tokio::time::sleep(Duration::from_secs(4)).await;
        let seen = seen.lock().unwrap();
        (seen.lists, seen.heads, seen.now)
    };
    let ((found, ..), (lists, heads, now)) = tokio::join!(search, waiting);
    assert_eq!(found, owned(60_000));
    // Only the slow request is left, and listing has stopped.
    assert_eq!((heads, now), (AHEAD, 1));
    // That had up to 32 pages on their way.
    assert!(lists < 45, "{lists}");
}
