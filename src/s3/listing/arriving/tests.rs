//! The reader against the SDK's own, on responses in pieces of any size.
use super::*;
use crate::s3::listing::{
    engine::{self, Entry, Keys, Page, Store},
    read_by_sdk, S3,
};
use aws_smithy_runtime_api::{
    client::{
        http::{HttpConnector, HttpConnectorFuture},
        orchestrator::{HttpRequest, HttpResponse},
        result::ConnectorError,
    },
    http::StatusCode,
};
use std::{collections::VecDeque, future::Future, time::Duration};
use tokio::sync::mpsc::unbounded_channel;

/// A body that comes in pieces, each after a while. It can break off.
struct Pieces {
    pieces: VecDeque<Bytes>,
    breaks: bool,
    ended: bool,
    wait: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl Body for Pieces {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.ended {
            return Poll::Ready(None);
        }
        let sleep = || Box::pin(tokio::time::sleep(Duration::from_millis(1)));
        ready!(self.wait.get_or_insert_with(sleep).as_mut().poll(cx));
        self.wait = None;
        self.ended = self.pieces.is_empty();
        Poll::Ready(match self.pieces.pop_front() {
            Some(piece) => Some(Ok(Frame::data(piece))),
            None if self.breaks => Some(Err("the connection was lost".into())),
            None => None,
        })
    }
}

/// Answers every request with the next of these documents, in pieces of so many
/// bytes. One that is not whole breaks off, and [`REFUSED`] is refused for now.
#[derive(Debug, Clone)]
struct Answers(Arc<Mutex<VecDeque<(String, bool)>>>, usize);
const REFUSED: &str = "<Error><Code>SlowDown</Code></Error>";
impl HttpConnector for Answers {
    fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
        let Some((document, whole)) = self.0.lock().unwrap().pop_front() else {
            return HttpConnectorFuture::ready(Err(ConnectorError::user("no more".into())));
        };
        let status = if document == REFUSED { 503 } else { 200 };
        let pieces = document.as_bytes().chunks(self.1);
        let body = Pieces {
            pieces: pieces.map(Bytes::copy_from_slice).collect(),
            breaks: !whole,
            ended: false,
            wait: None,
        };
        let body = SdkBody::from_body_1_x(body);
        HttpConnectorFuture::ready(Ok(HttpResponse::new(
            StatusCode::try_from(status).unwrap(),
            body,
        )))
    }
}

fn store(documents: impl IntoIterator<Item = (String, bool)>, piece: usize) -> S3 {
    let answers = Answers(Arc::new(Mutex::new(documents.into_iter().collect())), piece);
    let client = crate::s3::client::throttling_tests::client(answers);
    S3 {
        client,
        bucket: "bucket".into(),
        divides: false,
    }
}

/// What the SDK makes of a document. Its fields of each object have to be in the block.
async fn by_sdk(document: &str) -> Option<Listed> {
    let store = store([(document.to_owned(), true)], 1 << 20);
    let response = store.client.list_objects_v2().bucket("bucket");
    let response = response.send().await.ok()?;
    let mut listed = read_by_sdk(&response).ok()?;
    for (object, sdk) in listed.objects.iter().zip(response.contents()) {
        let time = sdk.last_modified().map(|t| (t.secs(), t.subsec_nanos()));
        let class = sdk.storage_class().map(|class| class.as_str());
        assert_eq!(
            (Some(object.key), object.etag, object.storage_class),
            (sdk.key(), sdk.e_tag(), class)
        );
        assert_eq!(
            (Some(object.size as i64), object.last_modified),
            (sdk.size(), time)
        );
    }
    listed.decode().ok()?;
    Some(listed)
}

/// What the reader makes of it, if it does not leave it to the SDK.
fn by_reader(document: &str, piece: usize) -> Option<Listed> {
    let (mut parser, mut arrived) = (Parser::default(), Vec::new());
    for piece in document.as_bytes().chunks(piece) {
        arrived.extend_from_slice(piece);
        parser.read(&arrived);
    }
    let whole = parser.ended && arrived[parser.used..].trim_ascii().is_empty();
    let mut listed = whole.then_some(parser.listed)?;
    listed.decode().ok()?;
    Some(listed)
}

fn page(head: &str, objects: &str, tail: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{head}{objects}{tail}</ListBucketResult>"
    )
}
const MORE: &str = "<Name>bucket</Name><Prefix>p/</Prefix><NextContinuationToken>1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=</NextContinuationToken><KeyCount>2</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>true</IsTruncated>";
const LAST: &str = "<IsTruncated>false</IsTruncated>";
const OBJECT: &str = "<Contents><Key>p/a</Key><LastModified>2018-07-09T20:39:21.000Z</LastModified><ETag>&quot;0123456789abcdef0123456789abcdef&quot;</ETag><ChecksumAlgorithm>CRC32</ChecksumAlgorithm><ChecksumType>FULL_OBJECT</ChecksumType><Size>42</Size><StorageClass>STANDARD</StorageClass></Contents>";

#[tokio::test]
async fn reads_what_the_sdk_reads() {
    let read = [
        page(MORE, OBJECT, ""),
        page("", "", LAST),
        // Backblaze B2 indents, Cloudflare R2 says at the end how it encodes.
        page("\n  <Name>b</Name>\n", "  <Contents>\n    <ETag>\"x\"</ETag>\n    <Key>p/a b</Key>\n    <LastModified>2027-01-01T06:53:56.700Z</LastModified>\n    <Size>1</Size>\n  </Contents>\n", "<IsTruncated>false</IsTruncated>\n"),
        page("<Name>b</Name>", "<Contents><Key>p%2Fa%20b%25</Key><Size>1</Size></Contents><Contents><Key>p%2Fc+d%2B</Key><Size>2</Size></Contents>", "<IsTruncated>false</IsTruncated><EncodingType>url</EncodingType>"),
        // Names as they are, which look encoded.
        page("", "<Contents><Key>p/100%25+1</Key><Size>1</Size></Contents>", LAST),
        page("<EncodingType>url</EncodingType>", "<Contents><Key>p/%C3%A9%F0%9F%98%80</Key><Size>1</Size></Contents>", LAST),
        page("", "<Contents><Key>p/é&amp;&lt;&gt;&apos;&#x1F600;&#233;</Key><Size>1</Size></Contents>", LAST),
        // Codes of characters, of other bytes, and none at all.
        page("<EncodingType>url</EncodingType>", "<Contents><Key>p%2f%25%2B+%zz%2%</Key><Size>1</Size></Contents><Contents><Key>%F0%9F%98%80a%2Fb%</Key><Size>1</Size></Contents><Contents><Key>%+1%4</Key><Size>1</Size></Contents>", LAST),
        page(MORE, "<CommonPrefixes><Prefix>p/a/</Prefix></CommonPrefixes><CommonPrefixes><Prefix>p/b/</Prefix></CommonPrefixes>", ""),
        page("<Prefix/><Delimiter/>", "<Contents><Owner><ID>1</ID><DisplayName>me</DisplayName></Owner><Key>k</Key><Size>18446744073709551</Size><StorageClass>GLACIER</StorageClass></Contents>", LAST),
        // Neither truncated nor not.
        page("", OBJECT, ""),
        page("", "<Contents><Key>k</Key><Size>1</Size><LastModified>1999-12-31T23:59:59Z</LastModified></Contents><Contents><Key>l</Key><Size>1</Size><LastModified>2024-02-29T00:00:00.123456789Z</LastModified></Contents>", LAST),
        page("<IsTruncated>true</IsTruncated><NextContinuationToken></NextContinuationToken>", OBJECT, ""),
        page("", &OBJECT.replace("STANDARD", "A&amp;B"), LAST),
        page("", "<Contents><Key>k</Key><Size>1</Size><ETag></ETag><StorageClass></StorageClass></Contents>", LAST),
        page("", OBJECT, LAST).replace("<ListBucketResult ", "<ListBucketResult xmlns:x=\"b\" "),
        page("", OBJECT, LAST) + "\n",
        page("", OBJECT, LAST).replace("\"?>", "\" standalone=\"yes\"?>"),
    ];
    for document in &read {
        let expected = by_sdk(document).await;
        assert!(expected.is_some(), "{document}");
        for piece in [1, 7, 100, 1 << 20] {
            assert_eq!(by_reader(document, piece), expected, "{piece}: {document}");
        }
    }
}

/// Google Cloud Storage tells more than others, which the SDK leaves out.
#[tokio::test]
async fn reads_which_revision_google_tells() {
    let document = "<?xml version='1.0' encoding='UTF-8'?><ListBucketResult xmlns='http://doc.s3.amazonaws.com/2006-03-01'><Name>b</Name><Prefix>p%2F</Prefix><MaxKeys>1000</MaxKeys><EncodingType>url</EncodingType><IsTruncated>false</IsTruncated><Contents><Key>p%2Fa</Key><Generation>1767225600000000</Generation><MetaGeneration>1</MetaGeneration><LastModified>2027-01-01T08:00:00.123Z</LastModified><ETag>\"0123456789abcdef0123456789abcdef\"</ETag><Size>4</Size></Contents><KeyCount>1</KeyCount></ListBucketResult>";
    let revision = "<Generation>1767225600000000</Generation><MetaGeneration>1</MetaGeneration>";
    for (text, read) in [
        (revision, Some(Revision::new("1767225600000000", "1"))),
        ("<Generation>5</Generation>", None),
        ("<MetaGeneration>1</MetaGeneration>", None),
        ("", None),
    ] {
        let document = document.replace(revision, text);
        let expected = by_sdk(&document).await;
        for piece in [1, 7, 100, 1 << 20] {
            let listed = by_reader(&document, piece).unwrap();
            let object = listed.objects.get(0);
            assert_eq!(object.revision, read, "{text}");
            let other = Object {
                revision: None,
                ..object
            };
            let objects = [other.entry()].into_iter().collect();
            assert_eq!(Some(Listed { objects, ..listed }), expected, "{text}");
        }
    }
}

#[tokio::test]
async fn leaves_to_the_sdk_what_it_does_not_know() {
    let left = [
        page("<!-- > -->", OBJECT, LAST),
        page("", "<Contents><Key><![CDATA[a<b]]></Key><Size>1</Size></Contents>", LAST),
        page("", "<Contents><Key>k</Key><Size>-1</Size></Contents>", LAST),
        page("", "<Contents><Key>k</Key></Contents>", LAST),
        page("", "<Contents><Size>1</Size></Contents>", LAST),
        page("", "<Contents><Key/><Size>1</Size></Contents>", LAST),
        page("", "<Contents><Key>k&nbsp;</Key><Key>k</Key><Size>1</Size></Contents>", LAST),
        page("", &OBJECT.replace("<Size>", "<ETag>1</ETag><Size>"), LAST),
        page("", &OBJECT.replace("<Size>", "<StorageClass>1</StorageClass><Size>"), LAST),
        page("", "<Contents><Key>k</Key><Size>1</Size><LastModified>2018-07-09T20:39:21+02:00</LastModified></Contents>", LAST),
        page("", "<Contents><Key>k</Key><Size>1</Size><LastModified>yesterday</LastModified></Contents>", LAST),
        page("<IsTruncated>maybe</IsTruncated>", OBJECT, ""),
        page("<IsTruncated>false</IsTruncated><NextContinuationToken/>", OBJECT, ""),
        page("", "<Contents><Key>a&nbsp;b</Key><Size>1</Size></Contents>", LAST),
        "<Error><Code>InternalError</Code></Error>".to_owned(),
        page("", OBJECT, LAST).replace("ListBucketResult", "s3:ListBucketResult"),
        page("", OBJECT, LAST).replace("</ListBucketResult>", ""),
        page("", OBJECT, LAST) + "<Error/>",
        page("", OBJECT, LAST).replace("<ListBucketResult ", "<ListBucketResult xmlns:x=\"a>b\" "),
        // A name with a prefix can stand for the same.
        page("", &OBJECT.replace("Contents", "s3:Contents"), LAST),
        page("", &OBJECT.replace("<Key>", "<Key info=\"a>b\">"), LAST),
        page("<EncodingType>&#117;rl</EncodingType>", &OBJECT.replace("p/a", "p/a%20b"), LAST),
        page("", &OBJECT.replace("<Size>", "<A><B></A></B><Size>"), LAST),
        page("", &OBJECT.replace("2018-07-09", "2018-02-29"), LAST),
        page("", OBJECT, LAST).replace("<ListBucketResult ", "<ListBucketResult broken "),
        page("", OBJECT, LAST).replace("<ListBucketResult ", "<ListBucketResult a='b\" "),
        page("", OBJECT, LAST).replace("<ListBucketResult ", "<ListBucketResult a=\"&b;\" "),
        page("", OBJECT, LAST).replace("<ListBucketResult ", "<ListBucketResult 1=\"b\" "),
        page("", OBJECT, LAST).replace("<ListBucketResult ", "<ListBucketResult a=\"<\" "),
        page("<MaxKeys>many</MaxKeys>", OBJECT, LAST),
        page(&format!("<Prefix>{OBJECT}</Prefix>"), "", LAST),
        page("", &OBJECT.replace("<Size>", "<RestoreStatus><IsRestoreInProgress>so</IsRestoreInProgress></RestoreStatus><Size>"), LAST),
        String::new(),
    ];
    for document in &left {
        for piece in [1, 50, 1 << 20] {
            assert_eq!(by_reader(document, piece), None, "{document}");
        }
        // Nothing is lost on the way to the SDK.
        let retries = std::iter::repeat_n((document.clone(), true), 3);
        let listed = store(retries, 10)
            .request("", false, None, None, 1000)
            .await;
        let expected = by_sdk(document).await;
        let expected = expected.filter(|listed| listed.truncated.is_some());
        let keys = |page: Page| -> Vec<_> { page.entries.into_iter().map(|it| it.key).collect() };
        let names = |listed: Listed| -> Vec<_> {
            let objects = listed.objects.iter();
            objects.map(|object| object.key.to_owned()).collect()
        };
        assert_eq!(listed.ok().map(keys), expected.map(names), "{document}");
    }
}

/// What it cannot read is not looked at again with each piece that arrives.
#[test]
fn gives_up_once() {
    let document = many(1000).replace("<Name>", "<!-- --><Name>");
    let (mut parser, mut looked) = (Parser::default(), 0);
    for end in (0..document.len()).step_by(1000) {
        looked += usize::from(!parser.unknown);
        parser.read(&document.as_bytes()[..end]);
    }
    assert!(parser.unknown && looked < 50, "{looked}");
}

fn many(count: usize) -> String {
    let object = |i| OBJECT.replace("p/a", &format!("p/{i:04}"));
    page(MORE, &(0..count).map(object).collect::<String>(), "")
}

/// The same page, if no other follows.
fn last(document: &str) -> String {
    let token = "<NextContinuationToken>1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=</NextContinuationToken>";
    assert!(document.contains(token));
    let document = document.replace(token, "");
    document.replace("<IsTruncated>true", "<IsTruncated>false")
}

/// What is told of a page before the rest of it, the time of the first of that, and the
/// rest.
async fn arriving(store: &S3) -> (Vec<Begun>, Duration, Result<Keys>) {
    let (begun, mut told) = unbounded_channel();
    let started = tokio::time::Instant::now();
    let told = async {
        let (mut all, mut first) = (Vec::new(), Duration::ZERO);
        while let Some(some) = told.recv().await {
            if all.is_empty() {
                first = started.elapsed();
            }
            all.push(some);
        }
        (all, first)
    };
    let (keys, (told, first)) = tokio::join!(store.keys("p/", None, None, 1000, begun), told);
    (told, first, keys)
}
fn names<'a>(told: &'a [Begun], rest: &'a Keys) -> Vec<&'a str> {
    let told = told.iter().flat_map(|some| some.objects.keys());
    told.chain(rest.objects.keys()).collect()
}
fn entries(told: &[Begun], rest: &Keys) -> Vec<Entry> {
    let told = told.iter().flat_map(|some| some.objects.iter());
    told.chain(rest.objects.iter())
        .map(|object| object.entry())
        .collect()
}

/// From far away, the rest of a page takes much longer than its start.
#[tokio::test(start_paused = true)]
async fn tells_what_a_page_has_as_it_comes() {
    for more in [true, false] {
        let mut document = many(1000);
        if !more {
            document = last(&document);
        }
        let expected = by_sdk(&document).await.unwrap().objects;
        let started = tokio::time::Instant::now();
        let (told, first, rest) = arriving(&store([(document, true)], 8192)).await;
        let (rest, whole) = (rest.unwrap(), started.elapsed());
        assert!(told.len() > 20 && first * 10 < whole, "{first:?} {whole:?}");
        assert!(told
            .iter()
            .all(|some| some.more == more && some.objects.len() >= ENOUGH));
        assert!(rest.told > 900 && rest.next.is_some() == more);
        // That of the next page comes with the first of them, if it is there by then.
        assert_eq!(told[0].next, rest.next);
        assert!(told[1..].iter().all(|some| some.next.is_none()));
        let expected: Vec<_> = expected.iter().map(|object| object.entry()).collect();
        assert!(expected.len() == 1000 && entries(&told, &rest) == expected);
    }
}

/// `syq find` cannot take back what it has printed of a page that turns out wrong.
#[tokio::test]
async fn an_only_page_can_come_whole() {
    for more in [true, false] {
        let document = many(1000);
        let document = match more {
            true => document,
            false => last(&document),
        };
        let store = store([(document, true)], 8192);
        let (begun, mut told) = unbounded_channel();
        let page = store.pieces("p/", None, None, 1000, (begun, true)).await;
        let page = page.unwrap();
        assert_eq!((told.try_recv().is_ok(), page.told > 0), (more, more));
        assert_eq!(page.told + page.objects.len(), 1000);
    }
}

/// It is only told once it is certain whether others follow and what the names are.
#[tokio::test]
async fn what_is_uncertain_is_not_told() {
    const MORE: &str =
        "<IsTruncated>true</IsTruncated><NextContinuationToken>t</NextContinuationToken>";
    const URL: &str = "<EncodingType>url</EncodingType>";
    for (head, name, tail, certain) in [
        (MORE, "p/", "", true),
        ("", "p/", MORE, false),
        (LAST, "p/", "", true),
        (MORE, "p%2F", URL, false),
        (&format!("{URL}{MORE}"), "p%2F", "", true),
    ] {
        let object = |i| OBJECT.replace("p/a", &format!("{name}{i:04}"));
        let document = page(head, &(0..50).map(object).collect::<String>(), tail);
        let (told, _, rest) = arriving(&store([(document.clone(), true)], 4096)).await;
        let rest = rest.unwrap();
        assert_eq!(
            (!told.is_empty(), rest.told > 0),
            (certain, certain),
            "{document}"
        );
        let all: Vec<_> = (0..50).map(|i| format!("p/{i:04}")).collect();
        assert_eq!(names(&told, &rest), all);
    }
}

/// A response that breaks off is asked for again. The next one is whole, and nothing of it
/// is told before.
#[tokio::test]
async fn a_page_that_breaks_off_is_read_anew() {
    let half = many(700);
    let half = half[..half.len() / 2].to_owned();
    let store = store([(half, false), (many(300), true)], 5000);
    let (told, _, rest) = arriving(&store).await;
    let rest = rest.unwrap();
    assert!(rest.told == 0 && rest.objects.len() == 300);
    assert!(told.iter().map(|some| some.objects.len()).sum::<usize>() > 300);
}

/// One that was refused at first is as good as any.
#[tokio::test]
async fn a_page_that_was_refused_at_first_is_told_as_it_comes() {
    let store = store([(REFUSED.to_owned(), true), (many(1000), true)], 8192);
    let (told, _, rest) = arriving(&store).await;
    let rest = rest.unwrap();
    assert!(told.len() > 20 && rest.told > 900 && rest.told + rest.objects.len() == 1000);
}

/// Let a discarded request have its answer before its slot is taken again,
/// but never retry it, even when the answer asks for a retry.
#[tokio::test]
async fn only_the_outstanding_attempt_has_to_finish() {
    use tokio::sync::Notify;

    #[derive(Debug, Clone, Default)]
    struct Hold {
        sent: Arc<Notify>,
        release: Arc<Notify>,
    }
    #[derive(Debug, Clone)]
    struct Service(Answers, Hold);
    impl HttpConnector for Service {
        fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
            let reply = self.0.call(request);
            let held = self.1.clone();
            HttpConnectorFuture::new(async move {
                held.sent.notify_one();
                held.release.notified().await;
                reply.await
            })
        }
    }

    for (refused, fixed) in [(false, true), (true, true), (true, false)] {
        let response = page("", OBJECT, LAST);
        let first = if refused {
            REFUSED.to_owned()
        } else {
            response.clone()
        };
        let documents = VecDeque::from([(first, true), (response, true)]);
        let answers = Answers(Arc::new(Mutex::new(documents)), 64);
        let held = Hold::default();
        let service = Service(answers.clone(), held.clone());
        let store = S3 {
            client: crate::s3::client::throttling_tests::client(service),
            bucket: "bucket".into(),
            divides: false,
        };
        let budget = Arc::new(crate::s3::tuning::Budget::new(
            fixed.then_some(1),
            (!fixed).then_some(1),
        ));
        let pending = Pending::default();
        let request = store.page("p/", false, None, None);
        let mut listing = Box::pin(pending.run(budget.acquire().await, request));
        tokio::select! {
            _ = &mut listing => panic!("finished before the service answered"),
            () = held.sent.notified() => {}
        }
        drop(listing);
        assert_eq!(budget.in_flight(), 1);
        let mut finishing = std::mem::take(&mut *pending.0.lock().unwrap());
        held.release.notify_one();
        finishing.join_next().await.unwrap().unwrap();
        assert_eq!(budget.in_flight(), 0);
        assert_eq!(answers.0.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_discarded_page_skips_an_attempt_it_has_not_sent() {
    use aws_smithy_runtime_api::client::http::{http_client_fn, SharedHttpConnector};

    // Like a connector waiting on another machine for a signature. The
    // SDK is ready to transmit, but the storage transport has seen nothing.
    #[derive(Debug, Clone, Default)]
    struct Signing(Arc<tokio::sync::Notify>);
    impl HttpConnector for Signing {
        fn call(&self, _: HttpRequest) -> HttpConnectorFuture {
            self.0.notify_one();
            HttpConnectorFuture::new(std::future::pending())
        }
    }

    let mut store = store([], 64);
    let signing = Signing::default();
    let asked = signing.0.clone();
    let transport = http_client_fn(move |_, _| SharedHttpConnector::new(signing.clone()));
    let config = store.client.config().to_builder().http_client(transport);
    store.client = aws_sdk_s3::Client::from_conf(config.build());
    let budget = Arc::new(crate::s3::tuning::Budget::new(Some(1), None));
    let pending = Pending::default();
    let unsent = store.page("p/", true, None, None);
    let mut listing = Box::pin(pending.run(budget.acquire().await, unsent));
    tokio::select! {
        _ = &mut listing => panic!("finished before signing"),
        () = asked.notified() => {}
    }
    drop(listing);
    assert_eq!(budget.in_flight(), 0);
    assert!(pending.0.lock().unwrap().is_empty());
}

/// What the reader cannot read is left to the SDK with all that was told.
#[tokio::test]
async fn a_page_that_turns_out_unusual_is_whole() {
    let (at, document) = (20_000, many(1000));
    let at = at + document[at..].find("<Contents>").unwrap();
    let document = format!("{}<!-- -->{}", &document[..at], &document[at..]);
    let (told, _, rest) = arriving(&store([(document, true)], 5000)).await;
    let rest = rest.unwrap();
    assert!(!told.is_empty() && rest.told == 0 && rest.objects.len() == 1000);
}

/// A page with more objects than were asked for is refused, in however many pieces it comes.
#[tokio::test]
async fn a_page_with_too_many_objects_is_refused() {
    struct Ranged(S3);
    impl Store for Ranged {
        fn order(&self) -> Option<engine::Order> {
            Some(engine::Order::Bytes)
        }
        async fn page(
            &self,
            prefix: &str,
            delimiter: bool,
            token: Option<&str>,
            after: Option<&str>,
        ) -> Result<Page> {
            self.0.page(prefix, delimiter, token, after).await
        }
        async fn keys(
            &self,
            prefix: &str,
            token: Option<&str>,
            after: Option<&str>,
            most: usize,
            begun: UnboundedSender<Begun>,
        ) -> Result<Keys> {
            self.0.keys(prefix, token, after, most, begun).await
        }
    }
    for (count, piece) in [(1000, 8192), (1001, 8192), (1001, 1 << 20), (5000, 8192)] {
        let last = last(&many(count));
        let store = Ranged(store([(last, true)], piece));
        let listed = engine::enumerate_prefix(&store, "p/", 8, None, |_| Ok(())).await;
        match listed {
            Ok(_) => assert_eq!(count, 1000),
            Err(error) => assert!(count > 1000 && error.to_string().contains("page size")),
        }
    }
}

/// As long as the rest arrives, the copy does not only wait for answers to its uploads. Nobody may
/// want it any more.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_page_is_in_flight_until_it_has_arrived_or_is_dropped() {
    use crate::s3::stall::tests::others;
    for dropped in [false, true] {
        let store = store([(many(1000), true)], 5000);
        let (begun, mut told) = unbounded_channel();
        let mut page = Box::pin(store.keys("p/", None, None, 1000, begun));
        tokio::select! {
            _ = &mut page => panic!("it told nothing before the end"),
            begun = told.recv() => assert!(begun.is_some()),
        }
        assert_eq!(others(), 1);
        if !dropped {
            page.as_mut().await.unwrap();
        }
        drop(page);
        assert_eq!(others(), 0);
    }
}
