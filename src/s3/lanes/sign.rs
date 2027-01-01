//! Signature version 4 for many requests that differ in little.
//!
//! What they share, such as the day's key, is worked out once. Whether the result is right
//! is not left to this code alone: `template` has it sign a request that the SDK has signed
//! as well, and does without it if the two differ.
use aws_lc_rs::{digest, hmac};

/// Who signs, and what for.
#[derive(Clone, PartialEq)]
pub(super) struct Identity {
    pub id: String,
    pub secret: zeroize::Zeroizing<String>,
    pub region: String,
    pub service: String,
}

/// What the requests of one second have in common.
pub(in crate::s3) struct Stamp {
    /// Such as `20270101T120000Z`.
    pub(super) time: [u8; 16],
    /// Such as `20270101/eu-central-1/s3/aws4_request`.
    pub(super) scope: String,
    key: hmac::Key,
}

/// The key that an identity signs with for a day, which takes four rounds to derive.
#[derive(Default)]
pub(super) struct DayKey(std::sync::Mutex<Option<([u8; 8], hmac::Key)>>);

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Add `bytes` in hexadecimal to `out`.
pub(super) fn hex(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend(
        bytes
            .iter()
            .flat_map(|b| [HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]),
    );
}

/// The time `second` seconds after 1970 began, as requests state it.
pub(super) fn time(second: u64) -> [u8; 16] {
    let time = time::OffsetDateTime::from_unix_timestamp(second as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let mut text = *b"00000000T000000Z";
    let mut write = |at: usize, width: usize, mut n: u32| {
        for slot in text[at..at + width].iter_mut().rev() {
            *slot = b'0' + (n % 10) as u8;
            n /= 10;
        }
    };
    write(0, 4, time.year().unsigned_abs());
    write(4, 2, u8::from(time.month()).into());
    write(6, 2, time.day().into());
    write(9, 2, time.hour().into());
    write(11, 2, time.minute().into());
    write(13, 2, time.second().into());
    text
}

/// The second that `text` states, written as [`time`] does.
pub(super) fn second(text: &[u8]) -> Option<u64> {
    let text: &[u8; 16] = text.try_into().ok()?;
    let number = |range: std::ops::Range<usize>| {
        let digits = &text[range];
        let valid = digits.iter().all(u8::is_ascii_digit);
        valid.then(|| digits.iter().fold(0, |n, b| n * 10 + u32::from(b - b'0')))
    };
    let month = time::Month::try_from(number(4..6)? as u8).ok()?;
    let date = time::Date::from_calendar_date(number(0..4)? as i32, month, number(6..8)? as u8);
    let (hour, minute, second) = (number(9..11)?, number(11..13)?, number(13..15)?);
    let time = date
        .ok()?
        .with_hms(hour as u8, minute as u8, second as u8)
        .ok()?;
    u64::try_from(time.assume_utc().unix_timestamp()).ok()
}

impl Stamp {
    pub(super) fn new(identity: &Identity, keys: &DayKey, second: u64) -> Self {
        let time = time(second);
        let day: [u8; 8] = *time.first_chunk().unwrap();
        let mut known = keys.0.lock().unwrap();
        let key = match &*known {
            Some((of, key)) if *of == day => key.clone(),
            _ => {
                let round = |key: &[u8], text: &[u8]| {
                    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), text)
                };
                let secret = zeroize::Zeroizing::new(format!("AWS4{}", *identity.secret));
                let mut key = round(secret.as_bytes(), &day);
                for text in [&identity.region, &identity.service, "aws4_request"] {
                    key = round(key.as_ref(), text.as_bytes());
                }
                let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_ref());
                *known = Some((day, key.clone()));
                key
            }
        };
        let day = std::str::from_utf8(&day).expect("digits");
        Self {
            time,
            scope: format!(
                "{day}/{}/{}/aws4_request",
                identity.region, identity.service
            ),
            key,
        }
    }

    /// Add the signature of the request that `canonical` describes to `out`.
    pub(super) fn sign(&self, canonical: &[u8], out: &mut Vec<u8>) {
        // The hash is written to the end of `out` first, and the signature in its place.
        let start = out.len();
        hex(digest::digest(&digest::SHA256, canonical).as_ref(), out);
        let mut signing = hmac::Context::with_key(&self.key);
        signing.update(b"AWS4-HMAC-SHA256\n");
        signing.update(&self.time);
        signing.update(b"\n");
        signing.update(self.scope.as_bytes());
        signing.update(b"\n");
        signing.update(&out[start..]);
        out.truncate(start);
        hex(signing.sign().as_ref(), out);
    }
}

/// Add `key` to `out` as the path of a request names it: each byte but letters, digits and
/// `-._~/` in the form `%XX`. Nothing else is changed: keys are names, not paths.
pub(super) fn encode(key: &[u8], out: &mut Vec<u8>) {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    for &byte in key {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(byte);
        } else {
            let (high, low) = (UPPER[usize::from(byte >> 4)], UPPER[usize::from(byte & 15)]);
            out.extend_from_slice(&[b'%', high, low]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example for S3 in the AWS documentation ("GET Object").
    #[test]
    fn signs_the_documented_example() {
        let identity = Identity {
            id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned().into(),
            region: "us-east-1".into(),
            service: "s3".into(),
        };
        let second = second(b"20130524T000000Z").unwrap();
        let stamp = Stamp::new(&identity, &DayKey::default(), second);
        assert_eq!(&stamp.time, b"20130524T000000Z");
        assert_eq!(stamp.scope, "20130524/us-east-1/s3/aws4_request");
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let canonical = format!(
            "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nrange:bytes=0-9\n\
             x-amz-content-sha256:{empty}\nx-amz-date:20130524T000000Z\n\n\
             host;range;x-amz-content-sha256;x-amz-date\n{empty}"
        );
        let mut signature = Vec::new();
        stamp.sign(canonical.as_bytes(), &mut signature);
        assert_eq!(
            std::str::from_utf8(&signature).unwrap(),
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn states_times_as_requests_do() {
        for at in [
            0,
            951_782_399,
            951_782_400,
            1_735_689_599,
            1_798_784_149,
            4_102_444_800,
        ] {
            let text = time(at);
            assert_eq!(second(&text), Some(at), "{text:?}");
        }
        assert_eq!(&time(1_798_784_149), b"20270101T061549Z");
        assert_eq!(second(b"20271301T000000Z"), None);
        assert_eq!(second(b"2027-01-01"), None);
    }

    #[test]
    fn names_keys_byte_by_byte() {
        let mut out = Vec::new();
        encode("a/b c+d%2F\u{e9}/../~x.-_".as_bytes(), &mut out);
        assert_eq!(out, b"a/b%20c%2Bd%252F%C3%A9/../~x.-_");
    }

    /// Another day takes another key, and the same one is not derived twice.
    #[test]
    fn keeps_the_key_of_the_day() {
        let identity = |secret: &str| Identity {
            id: "id".into(),
            secret: secret.to_owned().into(),
            region: "r".into(),
            service: "s3".into(),
        };
        let sign = |identity: &Identity, keys: &DayKey, second| {
            let mut out = Vec::new();
            Stamp::new(identity, keys, second).sign(b"request", &mut out);
            out
        };
        let (one, keys) = (identity("one"), DayKey::default());
        let first = sign(&one, &keys, 1_798_761_600);
        assert_eq!(sign(&one, &keys, 1_798_761_600), first);
        for later in [1_798_761_600 + 86_400, 1_798_761_600 + 2 * 86_400] {
            assert_eq!(
                sign(&one, &keys, later),
                sign(&one, &DayKey::default(), later)
            );
        }
        assert_ne!(
            sign(&identity("two"), &DayKey::default(), 1_798_761_600),
            first
        );
    }
}
