//! Whether contents are those that the service has a checksum of.
use super::http1::headers;
use aws_smithy_checksums::ChecksumAlgorithm::{self, Crc32, Crc32c, Crc64Nvme, Sha1, Sha256};
use base64::Engine as _;

/// In the order in which the SDK prefers them.
const CHECKSUMS: [(&str, ChecksumAlgorithm); 5] = [
    ("x-amz-checksum-crc64nvme", Crc64Nvme),
    ("x-amz-checksum-crc32c", Crc32c),
    ("x-amz-checksum-crc32", Crc32),
    ("x-amz-checksum-sha1", Sha1),
    ("x-amz-checksum-sha256", Sha256),
];

/// Whether `contents` have the checksum that the service sent in `head`, if it sent one of
/// them. As with the SDK, only the first one that it knows counts, and one of an object's
/// parts tells nothing. Google sends its own in another header.
pub(in crate::s3) fn are_intact(head: &[u8], contents: &[u8]) -> bool {
    const START: &[u8] = b"x-amz-checksum-";
    const GOOGLE: &[u8] = b"x-goog-hash";
    let checksums = headers(head).filter_map(|(name, value)| {
        if name.eq_ignore_ascii_case(GOOGLE) {
            let mut sums = value.split(|byte| *byte == b',').map(<[u8]>::trim_ascii);
            let sum = sums.find_map(|sum| sum.strip_prefix(b"crc32c="))?;
            return Some((1, sum));
        }
        let may_be = name.len() > START.len() && name[..START.len()].eq_ignore_ascii_case(START);
        let is = |(known, _): &(&str, _)| name.eq_ignore_ascii_case(known.as_bytes());
        let rank = may_be.then(|| CHECKSUMS.iter().position(is))??;
        Some((rank, value))
    });
    let Some((rank, value)) = checksums.min_by_key(|(rank, _)| *rank) else {
        return true;
    };
    let algorithm = CHECKSUMS[rank].1;
    if value.contains(&b'-') {
        return true;
    }
    let Ok(expected) = base64::engine::general_purpose::STANDARD.decode(value) else {
        return true;
    };
    let mut checksum = algorithm.into_impl();
    checksum.update(contents);
    checksum.finalize() == expected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notices_contents_with_another_checksum() {
        let text = b"syq";
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        for (name, algorithm) in CHECKSUMS {
            let mut checksum = algorithm.into_impl();
            checksum.update(text);
            let value = encode(&checksum.finalize());
            let head =
                |value: &str| format!("HTTP/1.1 200 OK\r\nETag: \"a\"\r\n{name}: {value}\r\n\r\n");
            assert!(are_intact(head(&value).as_bytes(), text), "{name}");
            assert!(!are_intact(head(&value).as_bytes(), b"SYQ"), "{name}");
            // That of a large object's parts, and something that is none.
            let of_parts = format!("{value}-3");
            assert!(are_intact(head(&of_parts).as_bytes(), b"SYQ"), "{name}");
            assert!(are_intact(head("?").as_bytes(), b"SYQ"), "{name}");
        }
        assert!(are_intact(b"HTTP/1.1 200 OK\r\n\r\n", text));
        // The one that the SDK prefers decides.
        let mut best = Crc64Nvme.into_impl();
        best.update(text);
        let best = encode(&best.finalize());
        let wrong = encode(&[0; 32]);
        let head = format!(
            "HTTP/1.1 200 OK\r\nx-amz-checksum-sha256: {wrong}\r\nX-Amz-Checksum-Crc64nvme: {best}\r\n\r\n"
        );
        assert!(are_intact(head.as_bytes(), text));
    }
}
