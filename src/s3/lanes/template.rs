//! What the requests for small objects look like, learned from the SDK.
//!
//! The SDK knows where a bucket is, who signs for it, and what the user wants in every
//! request. All of that stays with it: it builds two requests for objects that do not exist,
//! which go no further than this file. A template is made of what they have in common. It is
//! only used if it can write both of them itself, each with the signature that the SDK gave
//! it. Otherwise copies use the SDK for every object.
//!
//! Requests made from a template leave out what the SDK says about itself and about its
//! attempts.
use super::sign::{self, encode, DayKey, Identity, Stamp};
use crate::s3::client::{self, Metadata, ObjectKind};
use anyhow::{bail, ensure, Context, Result};
use aws_credential_types::Credentials;
use aws_sdk_s3::{primitives::ByteStream, Client};
use aws_smithy_runtime_api::client::{
    http::{
        http_client_fn, HttpConnector, HttpConnectorFuture, SharedHttpClient, SharedHttpConnector,
    },
    orchestrator::{HttpRequest, HttpResponse},
};
use aws_smithy_types::body::SdkBody;
use std::{
    sync::{
        atomic::{AtomicU32, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// What the SDK says about itself and about attempts, which differs between requests.
const ABOUT_ITSELF: [&str; 4] = [
    "amz-sdk-invocation-id",
    "amz-sdk-request",
    "user-agent",
    "x-amz-user-agent",
];
const AGENT: &str = concat!("syq/", env!("CARGO_PKG_VERSION"));
/// Every kind of character that a path may have to name in another way.
const ODD_KEY: &str = "syq !\"#$%&'()*+,-./0:;<=>?@A[\\]^_`a{|}~\u{e9}\u{1f4be}";

/// The value of a header.
#[derive(Clone, Debug, PartialEq)]
enum Value {
    /// The same for all objects.
    Same(String),
    Time,
    Length,
    Md5,
    Kind,
    Mode,
    Owner,
    Group,
    Modified,
    Nanoseconds,
    Hash,
}

/// What differs between the requests for two objects, besides their keys.
#[derive(Clone, Copy, Default)]
pub(in crate::s3) struct Own<'a> {
    pub length: u64,
    /// For services that want it with each upload.
    pub md5: Option<&'a str>,
    /// What to store with an upload. It has a hash, unless it is for a directory.
    pub metadata: Option<&'a Metadata>,
}

/// Which requests a template is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::s3) enum Kind {
    Get,
    Put {
        /// Only if nothing has this key yet.
        must_be_new: bool,
        /// With a Content-MD5.
        md5: bool,
    },
}

/// Where requests go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::s3) struct Service {
    pub secure: bool,
    pub host: String,
    pub port: u16,
}

pub(in crate::s3) struct Template {
    pub service: Service,
    method: &'static str,
    authority: String,
    /// What the path has before the key, and the query.
    before: String,
    query: String,
    /// The headers that are signed, in the order of their names, and the names.
    signed: Vec<(String, Value)>,
    names: String,
    /// The hash of the contents, or what says that they are not signed.
    payload: String,
    identity: Identity,
    keys: DayKey,
    /// How far the service's clock is ahead of this machine's, as the SDK sees it, in seconds.
    ahead: i64,
    /// When the credentials stop working.
    pub expires: Option<SystemTime>,
    pub kind: Kind,
    /// Tells it from others.
    pub number: u32,
    /// The same for the markers of directories, which have no hash.
    marker: Option<Box<Template>>,
}

static NUMBER: AtomicU32 = AtomicU32::new(1);

/// A request that the SDK would have sent.
#[derive(Clone, Debug)]
struct Seen {
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    /// This machine's time.
    at: u64,
}

fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |since| since.as_secs())
}

/// Takes requests instead of sending them. Each gets an answer that nobody takes for a
/// failure of the service.
#[derive(Clone, Debug, Default)]
struct Taken(Arc<Mutex<Vec<Seen>>>);
impl HttpConnector for Taken {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let headers = request.headers().iter();
        self.0.lock().unwrap().push(Seen {
            method: request.method().to_owned(),
            uri: request.uri().to_owned(),
            headers: headers
                .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
                .collect(),
            at: now(),
        });
        let mut response = HttpResponse::new(200.try_into().expect("a status"), SdkBody::empty());
        response.headers_mut().insert("etag", "\"none\"");
        response.headers_mut().insert("content-length", "0");
        HttpConnectorFuture::ready(Ok(response))
    }
}
impl Taken {
    fn client(&self) -> SharedHttpClient {
        let connector = SharedHttpConnector::new(self.clone());
        http_client_fn(move |_, _| connector.clone())
    }
}

/// One of the two files that requests are made for, or of the two directories.
fn probe(second: bool, marker: bool) -> (String, &'static [u8], Metadata) {
    let (length, n) = (if second { 11 } else { 3 }, u32::from(second));
    let metadata = Metadata {
        kind: match (marker, second) {
            (true, _) => ObjectKind::Dir,
            (false, false) => ObjectKind::File,
            (false, true) => ObjectKind::Symlink,
        },
        mode: 0o640 + n,
        uid: 123 + n,
        gid: 4567 + n,
        mtime: 1_234_567_890 + i64::from(n),
        nsec: 987_654_321 - n,
        hash: (!marker).then(|| ["a5", "5a"][n as usize].repeat(32)),
        hash_algorithm: crate::hashing::HashAlgorithm::Blake3,
    };
    let end = if marker { "/" } else { "" };
    (
        format!("{}{ODD_KEY}{end}", ["", "another/"][n as usize]),
        &b"syq syq syq"[..if marker { 0 } else { length }],
        metadata,
    )
}
const MD5S: [&str; 2] = ["cmFuZG9tIGRhdGEgaGVyZQ==", "b3RoZXIgcmFuZG9tIGRhdA=="];

impl Template {
    /// Learn what `client` sends for objects in `bucket`. `credentials` gives those that it
    /// signed with last.
    pub async fn learn(
        client: &Client,
        bucket: &str,
        kind: Kind,
        credentials: impl Fn() -> Option<Credentials>,
    ) -> Result<Self> {
        let learn = |marker| Self::learn_either(client, bucket, kind, marker, &credentials);
        let mut template = learn(false).await?;
        if matches!(kind, Kind::Put { .. }) {
            // The credentials can have changed in between.
            let marker = learn(true).await.ok();
            let marker = marker.filter(|marker| marker.identity == template.identity);
            template.marker = marker.map(Box::new);
        }
        Ok(template)
    }

    /// For the markers of directories or for everything else.
    async fn learn_either(
        client: &Client,
        bucket: &str,
        kind: Kind,
        marker: bool,
        credentials: &impl Fn() -> Option<Credentials>,
    ) -> Result<Self> {
        let taken = Taken::default();
        for second in [false, true] {
            let (key, body, metadata) = probe(second, marker);
            match kind {
                Kind::Get => {
                    let config = client::without_sdk_retries().http_client(taken.client());
                    let get = client.get_object().bucket(bucket).key(&key);
                    get.customize().config_override(config).send().await?;
                }
                Kind::Put { must_be_new, md5 } => {
                    let upload = client::Put {
                        bucket,
                        key: &key,
                        body: ByteStream::from_static(body),
                        length: body.len() as u64,
                        sha256: None,
                        md5: md5.then(|| MD5S[usize::from(second)].to_owned()),
                        metadata: &metadata,
                        must_be_new,
                    };
                    let config = client::upload_config().http_client(taken.client());
                    upload.request(client, config).send().await?;
                }
            }
        }
        let credentials = credentials().context("no credentials are known")?;
        let seen = std::mem::take(&mut *taken.0.lock().unwrap());
        let [first, second] = seen
            .try_into()
            .map_err(|_| anyhow::anyhow!("the SDK sent something else as well"))?;
        Self::new(kind, marker, &first, &second, &credentials)
    }

    fn new(
        kind: Kind,
        marker: bool,
        first: &Seen,
        second: &Seen,
        credentials: &Credentials,
    ) -> Result<Self> {
        let (key, _, _) = probe(false, marker);
        let mut encoded = Vec::new();
        encode(key.as_bytes(), &mut encoded);
        let encoded = String::from_utf8(encoded)?;
        let url = url::Url::parse(&first.uri)?;
        let host = url.host_str().context("the request has no host")?;
        let port = url.port_or_known_default().context("no port")?;
        // As in the request, which the parser may have changed.
        let (scheme, rest) = first.uri.split_once("://").context("no scheme")?;
        let start = rest.find('/').context("no path")?;
        let (authority, target) = rest.split_at(start);
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let before = path
            .strip_suffix(&encoded)
            .context("the key has another form in requests")?;

        let header = |seen: &Seen, name: &str| -> Result<String> {
            let mut values = seen.headers.iter().filter(|(n, _)| n == name);
            let (_, value) = values.next().with_context(|| format!("no {name}"))?;
            ensure!(values.next().is_none(), "two headers {name}");
            Ok(value.clone())
        };
        let authorization = header(first, "authorization")?;
        let (scope, names, _) = parts(&authorization)?;
        let (id, scope) = scope.split_once('/').context("no scope")?;
        ensure!(
            id == credentials.access_key_id(),
            "another identity signs requests"
        );
        let scope: Vec<_> = scope.split('/').collect();
        let [_, region, service, "aws4_request"] = scope[..] else {
            bail!("another kind of signature");
        };
        let identity = Identity {
            id: id.into(),
            secret: credentials.secret_access_key().to_owned().into(),
            region: region.into(),
            service: service.into(),
        };
        let time = sign::second(header(first, "x-amz-date")?.as_bytes()).context("no time")?;
        let mut signed = Vec::new();
        for name in names
            .split(';')
            .filter(|name| !ABOUT_ITSELF.contains(name) && *name != "host")
        {
            let puts = matches!(kind, Kind::Put { .. });
            let value = match name {
                "x-amz-date" => Value::Time,
                "content-length" => Value::Length,
                "content-md5" if matches!(kind, Kind::Put { md5: true, .. }) => Value::Md5,
                // Whatever a user asks for.
                _ if !puts => Value::Same(header(first, name)?),
                "x-amz-meta-syq-kind" => Value::Kind,
                "x-amz-meta-syq-mode" => Value::Mode,
                "x-amz-meta-syq-uid" => Value::Owner,
                "x-amz-meta-syq-gid" => Value::Group,
                "x-amz-meta-syq-mtime" => Value::Modified,
                "x-amz-meta-syq-mtime-nsec" => Value::Nanoseconds,
                "x-amz-meta-syq-blake3" => Value::Hash,
                _ => Value::Same(header(first, name)?),
            };
            signed.push((name.to_owned(), value));
        }
        let mut template = Self {
            service: Service {
                secure: match scheme {
                    "https" => true,
                    "http" => false,
                    _ => bail!("unknown scheme {scheme}"),
                },
                host: host.trim_matches(['[', ']']).to_owned(),
                port,
            },
            method: match kind {
                Kind::Get => "GET",
                Kind::Put { .. } => "PUT",
            },
            authority: authority.into(),
            before: before.into(),
            query: query.into(),
            names: String::new(),
            payload: header(first, "x-amz-content-sha256")?,
            signed,
            identity,
            keys: DayKey::default(),
            // What takes a moment to arrive here is not worth correcting.
            ahead: match time as i64 - first.at as i64 {
                -2..=2 => 0,
                ahead => ahead,
            },
            expires: credentials.expiry(),
            kind,
            number: NUMBER.fetch_add(1, Relaxed),
            marker: None,
        };
        template.names = template.all_names();
        for (seen, second) in [(first, false), (second, true)] {
            template
                .agrees(marker, seen, second)
                .context("requests cannot be written like the SDK's")?;
        }
        Ok(template)
    }

    /// The names of the signed headers and `host`, in order.
    fn all_names(&self) -> String {
        let mut names: Vec<_> = self.signed.iter().map(|(name, _)| name.as_str()).collect();
        names.push("host");
        names.sort_unstable();
        names.join(";")
    }

    /// Check that this writes what the SDK did for a probe, and signs it the same way.
    fn agrees(&self, marker: bool, seen: &Seen, second: bool) -> Result<()> {
        ensure!(seen.method == self.method, "another method");
        let header = |name: &str| {
            let found = seen.headers.iter().find(|(n, _)| n == name);
            found.map(|(_, value)| value.as_str())
        };
        // The SDK signs what it says about itself as well, so this is its own list.
        let (scope, names, signature) = parts(header("authorization").context("unsigned")?)?;
        let time = header("x-amz-date").context("no time")?;
        let at = sign::second(time.as_bytes()).context("no time")?;
        let stamp = Stamp::new(&self.identity, &self.keys, at);
        ensure!(
            scope == format!("{}/{}", self.identity.id, stamp.scope),
            "another scope"
        );
        let (_, rest) = seen.uri.split_once("://").context("no scheme")?;
        let (authority, target) = rest.split_at(rest.find('/').context("no path")?);
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut canonical = format!("{}\n{path}\n{query}\n", seen.method);
        for name in names.split(';') {
            let value = match name {
                "host" => header(name).unwrap_or(authority),
                _ => header(name).with_context(|| format!("no {name}"))?,
            };
            canonical += &format!("{name}:{}\n", single_spaced(value));
        }
        canonical += &format!("\n{names}\n{}", self.payload);
        let mut ours = Vec::new();
        stamp.sign(canonical.as_bytes(), &mut ours);
        ensure!(ours == signature.as_bytes(), "another signature");

        // And what this writes instead has everything else in it, and nothing new.
        let (key, body, metadata) = probe(second, marker);
        let puts = matches!(self.kind, Kind::Put { .. });
        let own = Own {
            length: body.len() as u64,
            md5: self.wants_md5().then_some(MD5S[usize::from(second)]),
            metadata: puts.then_some(&metadata),
        };
        let mut writing = Writing::default();
        self.write(&stamp, key.as_bytes(), own, &mut writing);
        let text = String::from_utf8(writing.text)?;
        let text = text.strip_suffix("\r\n\r\n").context("no end")?;
        let (line, lines) = text.split_once("\r\n").context("no headers")?;
        ensure!(
            line == format!("{} {target} HTTP/1.1", self.method),
            "another request: {line}"
        );
        let mut written: Vec<_> = lines
            .split("\r\n")
            .map(|line| line.split_once(": ").context("a strange header"))
            .collect::<Result<_>>()?;
        written.retain(|(name, _)| !matches!(*name, "host" | "user-agent" | "authorization"));
        written.sort_unstable();
        let mut wanted: Vec<_> = seen
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .filter(|(name, _)| {
                !ABOUT_ITSELF.contains(name) && !matches!(*name, "host" | "authorization")
            })
            .collect();
        wanted.sort_unstable();
        // Without its value: it can be a secret.
        if let Some((name, _)) = written
            .iter()
            .chain(&wanted)
            .find(|&header| !(written.contains(header) && wanted.contains(header)))
        {
            bail!("the header {name} differs between requests in an unknown way");
        }
        ensure!(written.len() == wanted.len(), "a header is there twice");
        Ok(())
    }

    /// Whether the service is asked for a checksum of contents, which are checked then.
    pub fn wants_checksums(&self) -> bool {
        let asks = |(name, _): &(String, Value)| name == "x-amz-checksum-mode";
        self.signed.iter().any(asks)
    }

    /// What requests made now have in common.
    pub fn stamp(&self) -> Stamp {
        let at = now().saturating_add_signed(self.ahead);
        Stamp::new(&self.identity, &self.keys, at)
    }

    /// Whether its requests state a time so different that it matters to services. The SDK
    /// draws the line here as well.
    pub fn differs_in_time(&self, other: &Self) -> bool {
        self.ahead.abs_diff(other.ahead) > 4 * 60
    }

    /// Whether it also is for the markers of directories.
    pub fn suits_markers(&self) -> bool {
        self.marker.is_some()
    }

    /// Whether uploads come with a Content-MD5.
    pub fn wants_md5(&self) -> bool {
        matches!(self.kind, Kind::Put { md5: true, .. })
    }

    /// Add the head of the request for `key` to what `writing` has.
    pub fn write(&self, stamp: &Stamp, key: &[u8], own: Own<'_>, writing: &mut Writing) {
        if let Some(marker) = &self.marker {
            if own.metadata.is_some_and(|it| it.kind == ObjectKind::Dir) {
                return marker.write(stamp, key, own, writing);
            }
        }
        let Writing {
            text,
            canonical,
            number,
        } = writing;
        text.extend_from_slice(self.method.as_bytes());
        text.push(b' ');
        let path = text.len();
        text.extend_from_slice(self.before.as_bytes());
        encode(key, text);
        canonical.clear();
        canonical.extend_from_slice(self.method.as_bytes());
        canonical.push(b'\n');
        canonical.extend_from_slice(&text[path..]);
        canonical.push(b'\n');
        canonical.extend_from_slice(self.query.as_bytes());
        canonical.push(b'\n');
        if !self.query.is_empty() {
            text.push(b'?');
            text.extend_from_slice(self.query.as_bytes());
        }
        text.extend_from_slice(b" HTTP/1.1\r\nhost: ");
        text.extend_from_slice(self.authority.as_bytes());
        text.extend_from_slice(b"\r\nuser-agent: ");
        text.extend_from_slice(AGENT.as_bytes());
        text.extend_from_slice(b"\r\n");
        let mut host = Some(&self.authority);
        for (name, value) in &self.signed {
            if name.as_str() > "host" {
                if let Some(host) = host.take() {
                    add_host(host, canonical);
                }
            }
            let metadata = || own.metadata.expect("an upload has metadata");
            let mut decimal = |n: i64| {
                use std::io::Write as _;
                number.clear();
                let _ = write!(number, "{n}");
            };
            let value = match value {
                Value::Same(value) => value.as_bytes(),
                Value::Time => &stamp.time,
                Value::Md5 => own.md5.expect("it is known").as_bytes(),
                Value::Kind => metadata().kind.as_str().as_bytes(),
                Value::Hash => metadata().hash.as_ref().expect("it has one").as_bytes(),
                other => {
                    decimal(match other {
                        Value::Length => own.length as i64,
                        Value::Mode => metadata().mode.into(),
                        Value::Owner => metadata().uid.into(),
                        Value::Group => metadata().gid.into(),
                        Value::Modified => metadata().mtime,
                        _ => metadata().nsec.into(),
                    });
                    number.as_slice()
                }
            };
            text.extend_from_slice(name.as_bytes());
            text.extend_from_slice(b": ");
            text.extend_from_slice(value);
            text.extend_from_slice(b"\r\n");
            canonical.extend_from_slice(name.as_bytes());
            canonical.push(b':');
            match std::str::from_utf8(value) {
                Ok(value) => canonical.extend_from_slice(single_spaced(value).as_bytes()),
                Err(_) => canonical.extend_from_slice(value),
            }
            canonical.push(b'\n');
        }
        if let Some(host) = host {
            add_host(host, canonical);
        }
        canonical.push(b'\n');
        canonical.extend_from_slice(self.names.as_bytes());
        canonical.push(b'\n');
        canonical.extend_from_slice(self.payload.as_bytes());
        text.extend_from_slice(b"authorization: AWS4-HMAC-SHA256 Credential=");
        text.extend_from_slice(self.identity.id.as_bytes());
        text.push(b'/');
        text.extend_from_slice(stamp.scope.as_bytes());
        text.extend_from_slice(b", SignedHeaders=");
        text.extend_from_slice(self.names.as_bytes());
        text.extend_from_slice(b", Signature=");
        stamp.sign(canonical, text);
        text.extend_from_slice(b"\r\n\r\n");
    }
}

/// Where requests are written, and what that needs meanwhile.
#[derive(Default)]
pub(in crate::s3) struct Writing {
    pub text: Vec<u8>,
    canonical: Vec<u8>,
    number: Vec<u8>,
}

fn add_host(host: &str, canonical: &mut Vec<u8>) {
    canonical.extend_from_slice(b"host:");
    canonical.extend_from_slice(host.as_bytes());
    canonical.push(b'\n');
}

/// The credential and scope, the names of the signed headers and the signature.
fn parts(authorization: &str) -> Result<(&str, &str, &str)> {
    let rest = authorization
        .strip_prefix("AWS4-HMAC-SHA256 ")
        .context("another kind of signature")?;
    let mut found = [None; 3];
    for part in rest.split(',') {
        let (name, value) = part.trim().split_once('=').context("a strange signature")?;
        let at = ["Credential", "SignedHeaders", "Signature"]
            .iter()
            .position(|known| *known == name)
            .context("a strange signature")?;
        found[at] = Some(value);
    }
    let [Some(credential), Some(names), Some(signature)] = found else {
        bail!("an incomplete signature");
    };
    Ok((credential, names, signature))
}

/// Signatures count each run of spaces as one.
fn single_spaced(value: &str) -> std::borrow::Cow<'_, str> {
    let value = value.trim();
    if !value.contains("  ") {
        return value.into();
    }
    let words: Vec<_> = value.split(' ').filter(|word| !word.is_empty()).collect();
    words.join(" ").into()
}

#[cfg(test)]
mod tests;
