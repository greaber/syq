//! Whether contents are those that the service has a checksum of.
use super::http1::headers;
use crate::s3::surprises::confirmed_other_contents;
use aws_smithy_checksums::ChecksumAlgorithm::{self, Crc32, Crc32c, Crc64Nvme, Sha1, Sha256};
use base64::Engine as _;
use bytes::Bytes;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering::Relaxed};

/// In the order in which the SDK prefers them.
const CHECKSUMS: [(&str, ChecksumAlgorithm); 5] = [
    ("x-amz-checksum-crc64nvme", Crc64Nvme),
    ("x-amz-checksum-crc32c", Crc32c),
    ("x-amz-checksum-crc32", Crc32),
    ("x-amz-checksum-sha1", Sha1),
    ("x-amz-checksum-sha256", Sha256),
];

/// The checksum that the service sent in `head`, if it sent one of [`CHECKSUMS`], and which one it
/// is. As with the SDK, only the first one that it knows counts, and one of an object's parts tells
/// nothing. Google sends its own in another header.
fn told(head: &[u8]) -> Option<(usize, Vec<u8>)> {
    const START: &[u8] = b"x-amz-checksum-";
    const GOOGLE: &[u8] = b"x-goog-hash";
    let checksums = headers(head).filter_map(|(name, value)| {
        if name.eq_ignore_ascii_case(GOOGLE) {
            let mut sums = value.split(|byte| *byte == b',').map(<[u8]>::trim_ascii);
            let sum = sums.find_map(|sum| sum.strip_prefix(b"crc32c="))?;
            return Some((CRC32C, sum));
        }
        let may_be = name.len() > START.len() && name[..START.len()].eq_ignore_ascii_case(START);
        let is = |(known, _): &(&str, _)| name.eq_ignore_ascii_case(known.as_bytes());
        let rank = may_be.then(|| CHECKSUMS.iter().position(is))??;
        Some((rank, value))
    });
    let (rank, value) = checksums.min_by_key(|(rank, _)| *rank)?;
    let engine = base64::engine::general_purpose::STANDARD;
    // That of parts has their number at the end.
    Some((rank, engine.decode(value).ok()?))
}

/// The MD5s of each of these `contents`.
fn hashes(contents: &[&[u8]]) -> Vec<[u8; 16]> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        // Together, they take a fraction of the time.
        let mut hashes = vec![[0; 16]; contents.len()];
        md5_many::Md5Many::new().hash_many(contents, &mut hashes);
        hashes
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        use md5::Digest as _;
        let hash = |contents: &&[u8]| md5::Md5::digest(contents).into();
        contents.iter().map(hash).collect()
    }
}

/// The MD5 that an ETag seems to be.
fn hash(etag: &[u8]) -> Option<[u8; 16]> {
    let etag = etag.strip_prefix(b"\"").unwrap_or(etag);
    let etag = etag.strip_suffix(b"\"").unwrap_or(etag);
    let mut hash = [0; 16];
    let digit = |digit: u8| char::from(digit).to_digit(16);
    for (byte, digits) in hash.iter_mut().zip(etag.chunks(2)) {
        let &[high, low] = digits else { return None };
        *byte = (digit(high)? * 16 + digit(low)?) as u8;
    }
    (etag.len() == 32).then_some(hash)
}

fn checksum(rank: usize, contents: &[u8]) -> Bytes {
    let mut checksum = CHECKSUMS[rank].1.into_impl();
    checksum.update(contents);
    checksum.finalize()
}

/// Whether `contents` have the checksum that the service sent in `head`, if it sent one.
pub(in crate::s3) fn are_intact(head: &[u8], contents: &[u8]) -> bool {
    told(head).is_none_or(|(rank, sum)| checksum(rank, contents) == sum)
}

/// Checksums of something that is uploaded: those that services tell without being asked.
#[derive(Clone, Copy, Default)]
pub(in crate::s3) struct Sums {
    crc64nvme: Option<[u8; 8]>,
    crc32c: Option<[u8; 4]>,
    md5: Option<[u8; 16]>,
}
impl Sums {
    /// That of one of [`CHECKSUMS`].
    fn of(&self, rank: usize) -> Option<&[u8]> {
        match rank {
            CRC64NVME => self.crc64nvme.as_ref().map(|sum| &sum[..]),
            CRC32C => self.crc32c.as_ref().map(|sum| &sum[..]),
            _ => None,
        }
    }
}

/// Whether the answers to uploads are about what was sent.
///
/// Only their order tells which request an answer is for, as HTTP/1.1 has it. Nothing else would
/// show that a service does not keep to that. But most of them send a checksum of what they have
/// stored, or an ETag that is one. This also shows that nothing has happened to it on its way.
pub(in crate::s3) struct Receipts {
    /// Which checksums to have at hand, one bit for each. All of them at first, and then the one
    /// that the service sends.
    wanted: AtomicU8,
    /// So many answers had none.
    without: AtomicU32,
}
const CRC64NVME: usize = 0;
const CRC32C: usize = 1;
const MD5: usize = CHECKSUMS.len();
/// After so many answers without a checksum, none is expected any more.
const SOME: u32 = 64;

impl Receipts {
    /// ETags can be hashes of something else for some objects and not for others. Nothing is lost
    /// if one of those is stored again, unless that `must_be_new`.
    pub fn new(must_be_new: bool) -> Self {
        let checksums = 1 << CRC64NVME | 1 << CRC32C;
        Self {
            wanted: AtomicU8::new(match must_be_new {
                true => checksums,
                false => checksums | 1 << MD5,
            }),
            without: AtomicU32::new(0),
        }
    }

    /// The checksums of each of these `contents`.
    pub fn sums(&self, contents: &[&[u8]]) -> Vec<Sums> {
        let wanted = self.wanted.load(Relaxed);
        let wants = |which: usize| wanted & 1 << which != 0;
        let mut md5 = match wants(MD5) {
            true => hashes(contents),
            false => Vec::new(),
        }
        .into_iter();
        let sums = contents.iter().map(|contents| {
            let of = |which| wants(which).then(|| checksum(which, contents));
            Sums {
                crc64nvme: of(CRC64NVME).and_then(|sum| sum[..].try_into().ok()),
                crc32c: of(CRC32C).and_then(|sum| sum[..].try_into().ok()),
                md5: md5.next(),
            }
        });
        sums.collect()
    }

    /// Whether this can be the answer to an upload with these `sums`.
    pub fn fits(&self, head: &[u8], sums: &Sums) -> bool {
        let told = told(head);
        let told = told.as_ref().and_then(|(rank, theirs)| {
            let ours = sums.of(*rank)?;
            Some((*rank, ours == theirs))
        });
        if let Some((rank, fits)) = told {
            self.only(rank);
            if !fits {
                confirmed_other_contents(CHECKSUMS[rank].0);
            }
            return fits;
        }
        let etag = headers(head).find(|(name, _)| name.eq_ignore_ascii_case(b"etag"));
        let etag = etag.and_then(|(_, value)| hash(value));
        if let (Some(theirs), Some(ours)) = (etag, sums.md5) {
            if theirs == ours {
                self.only(MD5);
                return true;
            }
            if self.wanted.load(Relaxed) == 1 << MD5 {
                confirmed_other_contents("etag");
                return false;
            }
            // If the service encrypts, its ETags can be hashes of something else. Then all are.
        }
        let undecided = self.wanted.load(Relaxed).count_ones() > 1;
        if undecided && self.without.fetch_add(1, Relaxed) + 1 == SOME {
            self.wanted.store(0, Relaxed);
        }
        true
    }

    /// The service sends this one.
    fn only(&self, which: usize) {
        if self.wanted.load(Relaxed) != 1 << which {
            self.wanted.store(1 << which, Relaxed);
        }
    }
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
        // Google has two in one header, or one in each of two. It calls them by other names.
        let mut google = Crc32c.into_impl();
        google.update(text);
        let google = encode(&google.finalize());
        for sums in [
            format!("X-Goog-Hash: crc32c={google},md5=AAAA"),
            format!("x-goog-hash: md5=AAAA, crc32c={google}"),
            format!("x-goog-hash: md5=AAAA\r\nx-goog-hash: crc32c={google}"),
        ] {
            let head = format!("HTTP/1.1 200 OK\r\n{sums}\r\n\r\n");
            assert!(are_intact(head.as_bytes(), text), "{sums}");
            assert!(!are_intact(head.as_bytes(), b"SYQ"), "{sums}");
        }
        assert!(are_intact(
            b"HTTP/1.1 200 OK\r\nx-goog-hash: md5=AAAA\r\n\r\n",
            text
        ));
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

    fn answer(header: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\n{header}\r\nContent-Length: 0\r\n\r\n").into()
    }

    /// If a service sends one answer twice, the next ones would all seem to be for other files.
    #[test]
    fn an_answer_about_another_file_does_not_fit() {
        let engine = base64::engine::general_purpose::STANDARD;
        let base64 = |rank, text: &[u8]| engine.encode(checksum(rank, text));
        let hex = |text: &[u8]| {
            let digits = hashes(&[text])[0].map(|byte| format!("{byte:02x}"));
            digits.concat()
        };
        let files: Vec<Vec<u8>> = (0..70).map(|n| format!("file {n}").into()).collect();
        let files: Vec<&[u8]> = files.iter().map(|file| &file[..]).collect();
        type Says<'a> = &'a dyn Fn(&[u8]) -> String;
        let services: [(usize, Says); 5] = [
            (CRC64NVME, &|text| {
                // AWS, here with a key of the customer.
                let other = hex(&[text, b"encrypted"].concat());
                let sum = base64(CRC64NVME, text);
                format!("ETag: \"{other}\"\r\nx-amz-checksum-crc64nvme: {sum}")
            }),
            (CRC32C, &|text| {
                format!("x-amz-checksum-crc32c: {}", base64(CRC32C, text))
            }),
            (CRC32C, &|text| {
                format!("x-goog-hash: crc32c={}", base64(CRC32C, text))
            }),
            (MD5, &|text| format!("ETag: \"{}\"", hex(text))),
            (MD5, &|text| format!("etag: {}", hex(text).to_uppercase())),
        ];
        for (which, says) in services {
            let receipts = Receipts::new(false);
            let sums = receipts.sums(&files);
            assert_eq!(sums.len(), files.len());
            for (file, sums) in files.iter().zip(&sums) {
                assert!(receipts.fits(&answer(&says(file)), sums), "{which}");
            }
            for (file, sums) in files.iter().zip(&sums[1..]) {
                assert!(!receipts.fits(&answer(&says(file)), sums), "{which}");
            }
            // One that says nothing is all right, and changes nothing.
            for sums in &sums {
                assert!(receipts.fits(&answer("Server: some"), sums));
            }
            let sums = receipts.sums(&files[..1])[0];
            let have = [
                sums.crc64nvme.is_some(),
                sums.crc32c.is_some(),
                sums.md5.is_some(),
            ];
            assert_eq!(have, [CRC64NVME, CRC32C, MD5].map(|one| one == which));
            assert!(!receipts.fits(&answer(&says(files[1])), &sums), "{which}");
            // Without a checksum, one that is there may not seem to be missing.
            let receipts = Receipts::new(true);
            for (file, sums) in files.iter().zip(receipts.sums(&files)) {
                assert!(receipts.fits(&answer(&says(file)), &sums), "{which}");
            }
            let sums = receipts.sums(&files[..1])[0];
            assert!(sums.md5.is_none());
            let fits = receipts.fits(&answer(&says(files[1])), &sums);
            assert_eq!(fits, which == MD5);
        }
    }

    #[test]
    fn a_service_without_checksums_gets_by_without_them() {
        for header in [
            "ETag: \"0123456789abcdef0123456789abcdef\"",
            "ETag: \"a-1\"",
            "a: b",
        ] {
            let receipts = Receipts::new(false);
            for _ in 0..SOME {
                let sums = receipts.sums(&[b"file"])[0];
                assert!(sums.md5.is_some());
                assert!(receipts.fits(&answer(header), &sums), "{header}");
            }
            assert!(receipts.sums(&[b"file"])[0].md5.is_none(), "{header}");
        }
    }
}
