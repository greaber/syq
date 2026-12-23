use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::Digest;

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex<const N: usize>(value: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()?;
    (bytes.len() == N).then(|| to_hex(&bytes))
}

/// Whole-object checksums reported by S3 with `ChecksumType::FullObject`, and
/// an ETag that is one, decoded to lowercase hexadecimal. Malformed or composite values are ignored
/// so comparisons fall back cleanly.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct ProviderChecksums {
    pub sha256: Option<String>,
    pub crc64_nvme: Option<String>,
    /// From an ETag of that form, unless the service says that it encrypted the
    /// object in a way that makes it something else.
    pub md5: Option<String>,
}

impl ProviderChecksums {
    pub fn from_head(head: &aws_sdk_s3::operation::head_object::HeadObjectOutput) -> Self {
        use aws_sdk_s3::types::{ChecksumType, ServerSideEncryption};
        let keyed = match head.server_side_encryption() {
            None | Some(ServerSideEncryption::Aes256) => head.sse_customer_algorithm().is_some(),
            Some(_) => true,
        };
        let etag = head.e_tag().map(|etag| etag.trim_matches('"'));
        let whole = head.checksum_type() == Some(&ChecksumType::FullObject);
        Self {
            sha256: head
                .checksum_sha256()
                .filter(|_| whole)
                .and_then(decode_hex::<32>),
            crc64_nvme: head
                .checksum_crc64_nvme()
                .filter(|_| whole)
                .and_then(decode_hex::<8>),
            md5: etag
                .filter(|etag| !keyed && super::seen::can_be_md5(etag))
                .map(str::to_ascii_lowercase),
        }
    }
}

/// Algorithm used to compare a local file against an S3 object's stored syq
/// hash or full-object provider checksum. Kept separate from
/// [`crate::hashing::HashAlgorithm`] so `CRC64NVME` does not enter helper
/// protocols, signed grants, CLI flags, or syq object metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ComparisonAlgorithm {
    Hash(crate::hashing::HashAlgorithm),
    Crc64Nvme,
}

impl ComparisonAlgorithm {
    pub fn hasher(self) -> ComparisonHasher {
        match self {
            Self::Hash(algorithm) => ComparisonHasher::Hash(algorithm, algorithm.hasher()),
            Self::Crc64Nvme => ComparisonHasher::Crc64Nvme(
                aws_smithy_checksums::ChecksumAlgorithm::Crc64Nvme.into_impl(),
            ),
        }
    }

    #[cfg(test)]
    pub fn digest_bytes(self, bytes: &[u8]) -> String {
        let mut hasher = self.hasher();
        hasher.update(bytes);
        hasher.finish()
    }
}

pub(super) enum ComparisonHasher {
    Hash(crate::hashing::HashAlgorithm, crate::hashing::Hasher),
    Crc64Nvme(Box<dyn aws_smithy_checksums::http::HttpChecksum>),
}

impl ComparisonHasher {
    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Hash(_, hasher) => hasher.update(bytes),
            Self::Crc64Nvme(checksum) => checksum.update(bytes),
        }
    }

    pub fn finish(self) -> String {
        match self {
            Self::Hash(algorithm, hasher) => {
                crate::hashing::Digest::from_hash(algorithm, &hasher.finalize()).value
            }
            Self::Crc64Nvme(checksum) => to_hex(&checksum.finalize()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ComparisonDigest {
    pub algorithm: ComparisonAlgorithm,
    pub value: String,
}

impl From<crate::hashing::Digest> for ComparisonDigest {
    fn from(digest: crate::hashing::Digest) -> Self {
        Self {
            algorithm: ComparisonAlgorithm::Hash(digest.algorithm),
            value: digest.value,
        }
    }
}

/// Reuse the native single-PUT checksum in SigV4's payload field. Some services
/// store the additional SHA256 checksum without validating it on PutObject, but
/// validate the signed payload hash. This only converts the existing digest;
/// it never reads or hashes a request body.
pub(super) fn single_put_payload(
    method: &str,
    multipart: bool,
    checksum: Option<&str>,
) -> anyhow::Result<Option<String>> {
    if method != "PUT" || multipart {
        return Ok(None);
    }
    let Some(checksum) = checksum else {
        return Ok(None);
    };
    let bytes = base64::engine::general_purpose::STANDARD.decode(checksum)?;
    anyhow::ensure!(bytes.len() == 32, "invalid SHA256 upload checksum length");
    Ok(Some(to_hex(&bytes)))
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Algorithm {
    #[default]
    Sha256,
    Md5,
    /// No precomputed request checksum. HTTPS protects the transfer, and
    /// comparisons use syq's stored whole-file hash if the object has one.
    None,
}
impl Algorithm {
    /// Storage authorization keeps a cryptographic digest, so each signed
    /// request covers the approved bytes. Ordinary uploads send no checksum
    /// unless the provider rejects an upload without one; see [`requires_checksum`].
    pub fn for_upload(endpoint: Option<&str>, delegated: bool) -> Self {
        if delegated {
            Self::cryptographic(endpoint)
        } else {
            Self::None
        }
    }
    pub fn cryptographic(endpoint: Option<&str>) -> Self {
        // R2 accepts Content-MD5 on UploadPart but rejects the additional
        // SHA-256 checksum header. Keep other providers' recovery protocol.
        if endpoint
            .and_then(|s| url::Url::parse(s).ok())
            .and_then(|url| url.host_str().map(str::to_owned))
            .is_some_and(|host| host.ends_with(".r2.cloudflarestorage.com"))
        {
            Self::Md5
        } else {
            Self::Sha256
        }
    }
    pub fn is_sha256(&self) -> bool {
        *self == Self::Sha256
    }
    /// The checksum when `self` is the header's algorithm, for optional SDK setters.
    pub fn header(self, header: Self, checksum: Option<&str>) -> Option<String> {
        checksum.filter(|_| self == header).map(str::to_owned)
    }
    pub fn schema(self) -> u32 {
        match self {
            Self::Sha256 => 1,
            Self::Md5 => 2,
            Self::None => 3,
        }
    }
    pub fn hasher(self) -> Option<Hasher> {
        match self {
            Self::Sha256 => Some(Hasher::Sha256(sha2::Sha256::new())),
            Self::Md5 => Some(Hasher::Md5(md5::Md5::new())),
            Self::None => None,
        }
    }
    pub fn digest(self, bytes: &[u8]) -> Option<String> {
        let mut hash = self.hasher()?;
        hash.update(bytes);
        Some(hash.finish())
    }
}
pub(super) enum Hasher {
    Sha256(sha2::Sha256),
    Md5(md5::Md5),
}
impl Hasher {
    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(bytes),
            Self::Md5(h) => h.update(bytes),
        }
    }
    pub fn finish(self) -> String {
        let engine = base64::engine::general_purpose::STANDARD;
        match self {
            Self::Sha256(h) => engine.encode(h.finalize()),
            Self::Md5(h) => engine.encode(h.finalize()),
        }
    }
}

/// Plain HTTP carries only TCP's weak checksum and no authentication. Uploads
/// over it send Content-MD5 from the start: the destination checks it, and the
/// request signature covers it, so the bytes cannot be changed in transit.
pub(super) fn plain_http(endpoint: Option<&str>) -> bool {
    // The local test servers speak plain HTTP; this lets them exercise the
    // HTTPS behavior too.
    #[cfg(debug_assertions)]
    if std::env::var_os("SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    endpoint
        .and_then(|s| url::Url::parse(s).ok())
        .is_some_and(|url| url.scheme() == "http")
}

/// The destination received bytes that differ from the request's checksum.
/// A resend usually succeeds; the caller warns so repeated corruption shows.
pub(super) fn corrupted<E: aws_sdk_s3::error::ProvideErrorMetadata>(
    error: &aws_sdk_s3::error::SdkError<
        E,
        aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >,
) -> Option<&str> {
    error
        .as_service_error()
        .and_then(|e| e.code())
        .filter(|code| {
            matches!(
                *code,
                "BadDigest" | "XAmzContentChecksumMismatch" | "XAmzContentSHA256Mismatch"
            )
        })
}

/// Some buckets, such as AWS buckets with an Object Lock default retention
/// period, reject uploads without Content-MD5 or a checksum. Any other cause of
/// the same error recurs on the Content-MD5 retry and is reported then.
pub(super) fn requires_checksum<E: aws_sdk_s3::error::ProvideErrorMetadata>(
    error: &aws_sdk_s3::error::SdkError<
        E,
        aws_smithy_runtime_api::client::orchestrator::HttpResponse,
    >,
) -> bool {
    error
        .raw_response()
        .is_some_and(|r| r.status().as_u16() == 400)
        && error
            .as_service_error()
            .and_then(|e| e.code())
            .is_some_and(|code| code == "InvalidRequest")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_etag_is_an_md5_unless_something_says_otherwise() {
        use aws_sdk_s3::operation::head_object::HeadObjectOutput;
        use aws_sdk_s3::types::ServerSideEncryption;
        let md5 = "0123456789abcdef0123456789abcdef";
        let head = |etag: &str| HeadObjectOutput::builder().e_tag(etag);
        let found = |head: &HeadObjectOutput| ProviderChecksums::from_head(head).md5;
        for etag in [md5, &format!("\"{md5}\""), &md5.to_uppercase()] {
            assert_eq!(found(&head(etag).build()).as_deref(), Some(md5));
        }
        let plain = ServerSideEncryption::Aes256;
        assert!(found(&head(md5).server_side_encryption(plain).build()).is_some());
        for other in [
            head(&format!("{md5}-2")),
            head(md5).server_side_encryption(ServerSideEncryption::AwsKms),
            head(md5).sse_customer_algorithm("AES256"),
        ] {
            assert_eq!(found(&other.build()), None);
        }
    }
    #[test]
    fn payload_hash_reuses_only_single_put_sha256() {
        let checksum = Algorithm::Sha256.digest(b"abc").unwrap();
        assert_eq!(
            single_put_payload("PUT", false, Some(&checksum))
                .unwrap()
                .as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        for (method, multipart, checksum) in [
            ("GET", false, Some("unused")),
            ("PUT", true, Some("unused")),
            ("PUT", false, None),
        ] {
            assert_eq!(
                single_put_payload(method, multipart, checksum).unwrap(),
                None
            );
        }
        for checksum in ["invalid base64!", "YWJj"] {
            assert!(single_put_payload("PUT", false, Some(checksum)).is_err());
        }
    }
    #[test]
    fn ordinary_uploads_send_no_checksum_and_authorization_keeps_digests() {
        for endpoint in [None, Some("https://account.r2.cloudflarestorage.com")] {
            assert_eq!(Algorithm::for_upload(endpoint, false), Algorithm::None);
        }
        assert_eq!(Algorithm::for_upload(None, true), Algorithm::Sha256);
        assert_eq!(
            Algorithm::for_upload(Some("https://account.r2.cloudflarestorage.com"), true),
            Algorithm::Md5
        );
        assert!(Algorithm::None.hasher().is_none());
        assert_eq!(Algorithm::Md5.header(Algorithm::Sha256, Some("x")), None);
        assert_eq!(serde_json::to_value(Algorithm::None).unwrap(), "none");
    }
    #[test]
    fn only_plain_http_endpoints_send_content_md5_from_the_start() {
        if std::env::var_os("SYQ_TEST_S3_TREAT_HTTP_AS_HTTPS").is_some() {
            return;
        }
        for (endpoint, plain) in [
            (None, false),
            (Some("https://storage.example"), false),
            (Some("http://127.0.0.1:9000"), true),
            (Some("HTTP://storage.example"), true),
            (Some("not a url"), false),
        ] {
            assert_eq!(plain_http(endpoint), plain, "{endpoint:?}");
        }
    }
    #[test]
    fn r2_uses_content_md5_including_jurisdiction_endpoints() {
        for endpoint in [
            "https://account.r2.cloudflarestorage.com",
            "https://account.eu.r2.cloudflarestorage.com",
        ] {
            assert_eq!(Algorithm::cryptographic(Some(endpoint)), Algorithm::Md5);
        }
        for endpoint in [
            None,
            Some("https://t3.storage.dev"),
            Some("https://account.r2.cloudflarestorage.com.example.org"),
        ] {
            assert_eq!(Algorithm::cryptographic(endpoint), Algorithm::Sha256);
        }
        assert_eq!(
            Algorithm::Md5.digest(b"abc").unwrap(),
            "kAFQmDzST7DWlj99KOF/cg=="
        );
    }

    #[test]
    fn provider_checksums_decode_only_valid_full_object_sha256_and_crc64nvme() {
        use aws_sdk_s3::{operation::head_object::HeadObjectOutput, types::ChecksumType};
        let sha256_b64 = Algorithm::Sha256.digest(b"abc").unwrap();
        let full = HeadObjectOutput::builder()
            .checksum_type(ChecksumType::FullObject)
            .checksum_sha256(&sha256_b64)
            .checksum_crc64_nvme("rosUhgp5mIg=")
            .build();
        let parsed = ProviderChecksums::from_head(&full);
        assert_eq!(
            parsed.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(parsed.crc64_nvme.as_deref(), Some("ae8b14860a799888"));

        // Composite or absent checksum types are ignored.
        for kind in [Some(ChecksumType::Composite), None] {
            let head = HeadObjectOutput::builder()
                .set_checksum_type(kind)
                .checksum_sha256(&sha256_b64)
                .checksum_crc64_nvme("rosUhgp5mIg=")
                .build();
            assert_eq!(ProviderChecksums::from_head(&head), Default::default());
        }

        // Malformed base64, composite suffixes, and wrong widths yield None.
        let malformed = HeadObjectOutput::builder()
            .checksum_type(ChecksumType::FullObject)
            .checksum_sha256(format!("{sha256_b64}-3"))
            .checksum_crc64_nvme("AAAA")
            .build();
        assert_eq!(ProviderChecksums::from_head(&malformed), Default::default());

        let wrong_sha = HeadObjectOutput::builder()
            .checksum_type(ChecksumType::FullObject)
            .checksum_sha256("kAFQmDzST7DWlj99KOF/cg==")
            .checksum_crc64_nvme("not base64!")
            .build();
        assert_eq!(ProviderChecksums::from_head(&wrong_sha), Default::default());
    }

    #[test]
    fn comparison_crc64nvme_matches_nvme_check_vector_and_streaming() {
        assert_eq!(
            ComparisonAlgorithm::Crc64Nvme.digest_bytes(b""),
            "0000000000000000"
        );
        assert_eq!(
            ComparisonAlgorithm::Crc64Nvme.digest_bytes(b"123456789"),
            "ae8b14860a799888"
        );
        let mut streamed = ComparisonAlgorithm::Crc64Nvme.hasher();
        streamed.update(b"1234");
        streamed.update(b"56789");
        assert_eq!(streamed.finish(), "ae8b14860a799888");
    }
}
