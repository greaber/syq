//! A short spelling of a common list of public names in a signed request.
//! Forward all other bytes literally, including credentials and signatures.
//! No matching against another request or its header values.
use super::{Bytes, HeaderValue, Result};
use anyhow::ensure;
use serde::{Deserialize, Serialize};

const PREFIX: &str = "AWS4-HMAC-SHA256 Credential=";
const NAMES_START: &str = ", SignedHeaders=";
const NAMES_END: &str = ", Signature=";

// The bit positions are private to one build. This list only determines
// which requests get the shorter representation. It need not be exhaustive.
const NAMES: &[&str] = &[
    "accept-encoding",
    "amz-sdk-invocation-id",
    "amz-sdk-request",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-length",
    "content-md5",
    "content-type",
    "expires",
    "host",
    "if-match",
    "if-none-match",
    "range",
    "x-amz-acl",
    "x-amz-checksum-crc32",
    "x-amz-checksum-crc32c",
    "x-amz-checksum-mode",
    "x-amz-checksum-sha256",
    "x-amz-content-sha256",
    "x-amz-date",
    "x-amz-decoded-content-length",
    "x-amz-expected-bucket-owner",
    "x-amz-meta-syq-blake3",
    "x-amz-meta-syq-copy-id",
    "x-amz-meta-syq-format",
    "x-amz-meta-syq-gid",
    "x-amz-meta-syq-hash",
    "x-amz-meta-syq-hash-algorithm",
    "x-amz-meta-syq-kind",
    "x-amz-meta-syq-mode",
    "x-amz-meta-syq-mtime",
    "x-amz-meta-syq-mtime-nsec",
    "x-amz-meta-syq-uid",
    "x-amz-request-payer",
    "x-amz-sdk-checksum-algorithm",
    "x-amz-security-token",
    "x-amz-server-side-encryption",
    "x-amz-server-side-encryption-aws-kms-key-id",
    "x-amz-server-side-encryption-bucket-key-enabled",
    "x-amz-server-side-encryption-context",
    "x-amz-server-side-encryption-customer-algorithm",
    "x-amz-server-side-encryption-customer-key",
    "x-amz-server-side-encryption-customer-key-md5",
    "x-amz-storage-class",
    "x-amz-tagging",
    "x-amz-trailer",
    "x-amz-user-agent",
    "x-amz-website-redirect-location",
];
const _: () = assert!(NAMES.len() < u64::BITS as usize);

#[derive(Serialize, Deserialize)]
pub(super) struct Encoded<'a> {
    #[serde(borrow)]
    credential: &'a serde_bytes::Bytes,
    fields: u64,
    suffix: &'a serde_bytes::Bytes,
}

impl<'a> Encoded<'a> {
    pub(super) fn encode(value: &'a HeaderValue) -> Option<Self> {
        let rest = value.to_str().ok()?.strip_prefix(PREFIX)?;
        let (credential, rest) = rest.split_once(NAMES_START)?;
        let (names, suffix) = rest.split_once(NAMES_END)?;
        // Advance only. A duplicate, reordered or unknown name must leave
        // the entire value literal to preserve the signed bytes.
        let mut available = NAMES.iter().copied().enumerate();
        let mut fields = 0;
        for name in names.split(';') {
            let (i, _) = available.find(|&(_, public)| public == name)?;
            fields |= 1 << i;
        }
        Some(Self {
            credential: serde_bytes::Bytes::new(credential.as_bytes()),
            fields,
            suffix: serde_bytes::Bytes::new(suffix.as_bytes()),
        })
    }

    pub(super) fn decode(&self) -> Result<HeaderValue> {
        let mut fields = self.fields;
        ensure!(
            fields != 0 && fields >> NAMES.len() == 0,
            "invalid signed header names"
        );
        // A bit expands once. Count the bytes before allocating so a long
        // list of metadata fields still needs only one allocation.
        let names = std::iter::from_fn(move || {
            if fields == 0 {
                return None;
            }
            let name = NAMES[fields.trailing_zeros() as usize];
            fields &= fields - 1;
            Some(name)
        });
        let name_bytes = names.clone().map(|name| name.len() + 1).sum::<usize>() - 1;
        let size = PREFIX.len()
            + self.credential.len()
            + NAMES_START.len()
            + name_bytes
            + NAMES_END.len()
            + self.suffix.len();
        let mut value = Vec::with_capacity(size);
        value.extend_from_slice(PREFIX.as_bytes());
        value.extend_from_slice(self.credential);
        value.extend_from_slice(NAMES_START.as_bytes());
        for (i, name) in names.enumerate() {
            if i != 0 {
                value.push(b';');
            }
            value.extend_from_slice(name.as_bytes());
        }
        value.extend_from_slice(NAMES_END.as_bytes());
        value.extend_from_slice(self.suffix);
        Ok(HeaderValue::from_maybe_shared(Bytes::from(value))?)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{pack, unpack, Field, Fields, Template, COMMAND};
    use super::*;
    use http::{header::AUTHORIZATION, HeaderMap};

    fn authorization(who: &str, names: &str, signature: &str) -> HeaderValue {
        format!("AWS4-HMAC-SHA256 Credential={who}, SignedHeaders={names}, Signature={signature}")
            .parse()
            .unwrap()
    }

    #[test]
    fn public_names_round_trip_and_bad_bits_fail() {
        assert!(NAMES.windows(2).all(|pair| pair[0] < pair[1]));
        let all = NAMES.join(";");
        for names in NAMES.iter().copied().chain([all.as_str()]) {
            let original = authorization("test", names, "example");
            let mut short = Encoded::encode(&original).unwrap();
            assert_eq!(short.decode().unwrap(), original);
            for invalid in [0, 1 << NAMES.len(), u64::MAX] {
                short.fields = invalid;
                assert!(short.decode().is_err());
            }
        }
    }

    #[test]
    fn only_a_known_list_in_its_original_order_uses_the_short_form() {
        for names in [
            "",
            "host;",
            "host;host",
            "host;content-type",
            "HOST",
            "host;x-custom",
        ] {
            check_literal(authorization("test", names, "example"));
        }
        for other in [
            HeaderValue::from_static("Bearer example"),
            HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=test, SignedHeaders=host"),
            HeaderValue::from_bytes(b"opaque-\x80").unwrap(),
        ] {
            check_literal(other);
        }
    }

    fn check_literal(original: HeaderValue) {
        let mut map = HeaderMap::new();
        map.insert(AUTHORIZATION, original);
        let mut table = Template::default();
        table.first(&map);
        let fields = table.request(&map);
        assert!(matches!(fields.0.as_slice(), [Field::Value(_)]));
        let copy = fields.decode(&table).unwrap();
        assert_eq!(copy, map);
        assert!(copy[AUTHORIZATION].is_sensitive());
    }

    #[test]
    fn each_command_keeps_its_own_sensitive_values() {
        let mut sender = Template::default();
        let mut receiver = Template::default();
        for who in ["first", "second", "first"] {
            let names = "host;x-amz-content-sha256;x-amz-date;x-amz-security-token";
            let mut map = HeaderMap::new();
            map.insert(AUTHORIZATION, authorization(who, names, who));
            map.insert("x-amz-security-token", who.parse().unwrap());
            let fields = sender.request(&map);
            assert!(matches!(fields.0[0], Field::Authorization(_)));
            let packet = pack(&fields, COMMAND).unwrap();
            assert!(packet.len() < pack(&sender.encode(&map), COMMAND).unwrap().len());
            sender.first(&map);
            let fields: Fields<'_> = unpack(&packet[4..]).unwrap();
            fields.remember(&mut receiver).unwrap();
            let copy = fields.decode(&receiver).unwrap();
            assert_eq!(copy, map);
            assert!(copy[AUTHORIZATION].is_sensitive());
            assert!(copy["x-amz-security-token"].is_sensitive());
            assert!(Fields(vec![Field::Same]).decode(&receiver).is_err());
        }
    }
}
