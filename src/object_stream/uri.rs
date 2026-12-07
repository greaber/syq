use anyhow::{bail, ensure, Context, Result};
use percent_encoding::percent_decode_str;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Store {
    Gcs(String),
    Azure { account: String, container: String },
    S3(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Object {
    pub store: Store,
    pub key: String,
}

fn lower_digit(c: u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

fn bounded_name(name: &str, extra: &[u8]) -> bool {
    name.as_bytes().first().copied().is_some_and(lower_digit)
        && name.as_bytes().last().copied().is_some_and(lower_digit)
        && name.bytes().all(|c| lower_digit(c) || extra.contains(&c))
}

impl Object {
    pub fn parse(uri: &str) -> Result<Self> {
        // Parse before any URL library can normalize dot segments or userinfo.
        ensure!(!uri.contains(['?', '#', '\\']) && !uri.chars().any(|c| c.is_control() || c.is_whitespace()),
            "object URIs require percent-encoded special characters and cannot contain a query or fragment");
        let (scheme, path) = uri.split_once("://").context("expected an object URI")?;
        if scheme == "gcs" {
            bail!("use gs://BUCKET/OBJECT for Google Cloud Storage");
        }
        let (name, key) = path
            .split_once('/')
            .context("object URI requires an exact key")?;
        let (store, key) = match scheme {
            "gs" => {
                ensure!(
                    (3..=222).contains(&name.len())
                        && bounded_name(name, b"-._")
                        && name
                            .split('.')
                            .all(|label| !label.is_empty() && label.len() <= 63)
                        && name.parse::<std::net::Ipv4Addr>().is_err()
                        && !name.starts_with("goog")
                        && !name.contains("google"),
                    "invalid GCS bucket name"
                );
                (Store::Gcs(name.to_owned()), key)
            }
            "az" => {
                let (container, key) = key
                    .split_once('/')
                    .context("expected az://ACCOUNT/CONTAINER/BLOB")?;
                ensure!(
                    (3..=24).contains(&name.len()) && name.bytes().all(lower_digit),
                    "invalid Azure storage account"
                );
                // Azure also reserves three names that start with `$`.
                ensure!(
                    matches!(container, "$root" | "$web" | "$logs")
                        || (3..=63).contains(&container.len())
                            && bounded_name(container, b"-")
                            && !container.contains("--"),
                    "invalid Azure container"
                );
                (
                    Store::Azure {
                        account: name.to_owned(),
                        container: container.to_owned(),
                    },
                    key,
                )
            }
            "s3" => {
                ensure!(
                    (3..=63).contains(&name.len())
                        && bounded_name(name, b".-")
                        && !name.contains("..")
                        && name.parse::<std::net::Ipv4Addr>().is_err(),
                    "invalid S3 bucket name"
                );
                (Store::S3(name.to_owned()), key)
            }
            _ => bail!("expected a gs://, az:// or s3:// object URI"),
        };
        let mut segments = Vec::new();
        for segment in key.split('/') {
            let bytes = segment.as_bytes();
            ensure!(
                bytes.iter().all(|c| !c.is_ascii()
                    || c.is_ascii_alphanumeric()
                    || b"-._~!$&'()*+,;=:@%".contains(c)),
                "object key contains an unescaped URI character"
            );
            ensure!(
                bytes.iter().enumerate().all(|(i, b)| *b != b'%'
                    || bytes
                        .get(i + 1..i + 3)
                        .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))),
                "invalid percent escape in object key"
            );
            let decoded = percent_decode_str(segment)
                .decode_utf8()
                .context("object key must be UTF-8")?;
            ensure!(
                !matches!(&*decoded, "" | "." | "..")
                    && !decoded.contains(['/', '\\'])
                    && !decoded.chars().any(char::is_control),
                "invalid object key component"
            );
            segments.push(decoded);
        }
        let key = segments.join("/");
        let length = if matches!(store, Store::Azure { .. }) {
            key.chars().count()
        } else {
            key.len()
        };
        ensure!(length <= 1024, "object key exceeds provider length limit");
        Ok(Self { store, key })
    }
}

/// A custom service URL is trusted to receive the credentials for this side.
/// Only a literal loopback address can carry them over cleartext HTTP.
pub(super) fn service_url(raw: &str) -> Result<url::Url> {
    let url = url::Url::parse(raw).map_err(|_| anyhow::anyhow!("invalid storage endpoint URL"))?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    ensure!(
        url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && (url.scheme() == "https" || url.scheme() == "http" && loopback),
        "storage endpoint requires HTTPS (or loopback HTTP) without credentials, query or fragment"
    );
    Ok(url)
}
