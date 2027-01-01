//! The answers on an HTTP/1.1 connection, one after another.
//!
//! Nothing but their order tells which request an answer belongs to. So where one of them
//! ends has to be beyond doubt, or the next would be taken for that to another request.
//! Anything that leaves room for doubt is an error here, which ends the connection, also
//! where others would make a guess.

/// Where the contents after a head end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Body {
    /// So many bytes follow.
    Length(u64),
    /// In chunks that say themselves how long they are.
    Chunked,
}

/// What matters of a head to go on with the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Head {
    pub status: u16,
    /// Its own length.
    pub length: usize,
    pub body: Body,
    /// No other answer comes after this one.
    pub closes: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Malformed(pub &'static str);
impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the service sent an answer that syq cannot read: {}",
            self.0
        )
    }
}
impl std::error::Error for Malformed {}

/// No service sends this much about an object. S3 limits what users can add to 2 KiB.
const LONGEST_HEAD: usize = 64 << 10;

/// Where `byte` is in `text`. The system has a fast way for that.
pub(super) fn find(byte: u8, text: &[u8]) -> Option<usize> {
    // SAFETY: it reads no more than the length of `text`, and points into it if at all.
    let found = unsafe { libc::memchr(text.as_ptr().cast(), byte.into(), text.len()) };
    (!found.is_null()).then(|| found as usize - text.as_ptr() as usize)
}

/// The next line of `text`, without its end.
fn line(text: &[u8]) -> Result<Option<&[u8]>, Malformed> {
    let Some(end) = find(b'\n', text) else {
        return Ok(None);
    };
    let line = text[..end].strip_suffix(b"\r");
    Ok(Some(line.ok_or(Malformed("a line has no proper end"))?))
}

fn number(text: &[u8]) -> Option<u64> {
    let digits = !text.is_empty() && text.len() <= 18 && text.iter().all(u8::is_ascii_digit);
    digits.then(|| text.iter().fold(0, |n, b| n * 10 + u64::from(b - b'0')))
}

/// What the names of headers are made of.
const IN_NAMES: [bool; 256] = {
    let (mut allowed, mut b) = ([false; 256], 0);
    while b < 256 {
        allowed[b] = (b as u8).is_ascii_alphanumeric();
        b += 1;
    }
    let (others, mut i) = (b"!#$%&'*+-.^_`|~", 0);
    while i < others.len() {
        allowed[others[i] as usize] = true;
        i += 1;
    }
    allowed
};

/// The name and the value of a header.
pub(super) fn header(line: &[u8]) -> Result<(&[u8], &[u8]), Malformed> {
    let colon = find(b':', line).ok_or(Malformed("a header has no value"))?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if name.is_empty() || !name.iter().all(|&b| IN_NAMES[usize::from(b)]) {
        return Err(Malformed("a header has no proper name"));
    }
    if value.iter().any(|b| matches!(b, b'\r' | 0)) {
        return Err(Malformed("a header has an odd value"));
    }
    Ok((name, value.trim_ascii()))
}

/// The headers of a head that [`head`] has read, and found right.
pub(in crate::s3) fn headers(head: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let first = find(b'\n', head).map_or(head.len(), |end| end + 1);
    let mut rest = &head[first..];
    std::iter::from_fn(move || {
        let end = find(b'\n', rest)?;
        let (line, others) = (&rest[..end], &rest[end + 1..]);
        rest = others;
        // The last line is empty.
        let colon = find(b':', line)?;
        Some((&line[..colon], line[colon + 1..].trim_ascii()))
    })
}

/// When an answer with this head was made, by the clock of the service, in seconds after 1970
/// began. One that somebody has kept does not tell the time.
pub(in crate::s3) fn time(head: &[u8]) -> Option<i64> {
    let mut date = None;
    for (name, value) in headers(head) {
        match name.len() {
            4 if name.eq_ignore_ascii_case(b"date") => date = Some(value),
            3 if name.eq_ignore_ascii_case(b"age") => return None,
            _ => {}
        }
    }
    let date = std::str::from_utf8(date?).ok()?;
    let format = aws_smithy_types::date_time::Format::HttpDate;
    let date = aws_smithy_types::DateTime::from_str(date, format).ok()?;
    Some(date.secs())
}

/// The head at the start of `input`, if all of it is there.
pub(super) fn head(input: &[u8]) -> Result<Option<Head>, Malformed> {
    let missing = || match input.len() > LONGEST_HEAD {
        true => Err(Malformed("its head does not end")),
        false => Ok(None),
    };
    let Some(first) = line(input)? else {
        return missing();
    };
    let (minor, status) = match first {
        [b'H', b'T', b'T', b'P', b'/', b'1', b'.', minor @ (b'0' | b'1'), b' ', a, b, c, rest @ ..]
            if rest.first().is_none_or(|b| *b == b' ') =>
        {
            (*minor, number(&[*a, *b, *c]))
        }
        _ => return Err(Malformed("it does not begin as one")),
    };
    let status = status
        .filter(|status| (100..600).contains(status))
        .ok_or(Malformed("it has no proper status"))? as u16;
    let mut at = first.len() + 2;
    let (mut length, mut chunked, mut closes, mut stays) = (None, false, false, false);
    loop {
        let Some(text) = line(&input[at..])? else {
            return missing();
        };
        at += text.len() + 2;
        if text.is_empty() {
            break;
        }
        let (name, value) = header(text)?;
        let is = |other: &[u8]| name.eq_ignore_ascii_case(other);
        match name.len() {
            10 if is(b"connection") => {
                for token in value.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
                    closes |= token.eq_ignore_ascii_case(b"close");
                    stays |= token.eq_ignore_ascii_case(b"keep-alive");
                }
            }
            14 if is(b"content-length") => {
                let n = number(value).ok_or(Malformed("it has no proper length"))?;
                if length.replace(n).is_some() {
                    return Err(Malformed("it has two lengths"));
                }
            }
            17 if is(b"transfer-encoding") => {
                if chunked || !value.eq_ignore_ascii_case(b"chunked") {
                    return Err(Malformed("its contents come in an unknown form"));
                }
                chunked = true;
            }
            _ => {}
        }
    }
    let body = match (status, length, chunked) {
        // These never have any, whatever they say of what they would have had.
        (100..200 | 204 | 304, _, _) => Body::Length(0),
        (_, Some(_), true) => return Err(Malformed("its length is not clear")),
        (_, Some(length), false) => Body::Length(length),
        (_, None, true) => Body::Chunked,
        (_, None, false) => return Err(Malformed("it does not tell its length")),
    };
    Ok(Some(Head {
        status,
        length: at,
        body,
        closes: closes || minor == b'0' && !stays,
    }))
}

/// Add the contents that are in chunks at the start of `input` to `out`. Returns how long
/// they are there, if they are complete, and fails if they are longer than `most`.
pub(super) fn chunks(
    input: &[u8],
    most: usize,
    out: &mut Vec<u8>,
) -> Result<Option<usize>, Malformed> {
    let (before, mut at) = (out.len(), 0);
    loop {
        let Some(text) = line(&input[at..])? else {
            out.truncate(before);
            return match input.len() > 2 * most + LONGEST_HEAD {
                true => Err(Malformed("its contents do not end")),
                false => Ok(None),
            };
        };
        at += text.len() + 2;
        let size = text.split(|&b| b == b';').next().unwrap_or_default();
        let digits = (1..=8).contains(&size.len()) && size.iter().all(u8::is_ascii_hexdigit);
        let size = std::str::from_utf8(size).ok().filter(|_| digits);
        let size = size
            .and_then(|size| usize::from_str_radix(size, 16).ok())
            .ok_or(Malformed("a chunk has no proper length"))?;
        if size == 0 {
            break;
        }
        if out.len() - before + size > most {
            return Err(Malformed("its contents are too long"));
        }
        let Some(chunk) = input.get(at..at + size + 2) else {
            out.truncate(before);
            return Ok(None);
        };
        let chunk = chunk.strip_suffix(b"\r\n");
        out.extend_from_slice(chunk.ok_or(Malformed("a chunk has another length"))?);
        at += size + 2;
    }
    // Headers can follow, and then an empty line.
    let end = at;
    loop {
        let endless = Malformed("what follows its contents does not end");
        if at - end > LONGEST_HEAD {
            return Err(endless);
        }
        let Some(text) = line(&input[at..])? else {
            out.truncate(before);
            return match input.len() - end > LONGEST_HEAD {
                true => Err(endless),
                false => Ok(None),
            };
        };
        at += text.len() + 2;
        if text.is_empty() {
            return Ok(Some(at));
        }
        header(text)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Option<Head>, Malformed> {
        head(text.as_bytes())
    }
    fn expected(
        status: u16,
        body: Body,
        closes: bool,
        text: &str,
    ) -> Result<Option<Head>, Malformed> {
        Ok(Some(Head {
            status,
            length: text.find("\r\n\r\n").unwrap() + 4,
            body,
            closes,
        }))
    }

    #[test]
    fn reads_what_services_send() {
        for (text, status, body, closes) in [
            (
                "HTTP/1.1 200 OK\r\nETag: \"a\"\r\nContent-Length: 0\r\nServer: AmazonS3\r\n\r\nHTTP/1.1 200 OK",
                200,
                Body::Length(0),
                false,
            ),
            ("HTTP/1.1 200\r\ncontent-length:4096\r\nconnection: Close\r\n\r\n", 200, Body::Length(4096), true),
            (
                "HTTP/1.1 503 Slow Down\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive, close\r\n\r\n",
                503,
                Body::Chunked,
                true,
            ),
            ("HTTP/1.1 100 Continue\r\n\r\n", 100, Body::Length(0), false),
            ("HTTP/1.1 204 No Content\r\n\r\n", 204, Body::Length(0), false),
            ("HTTP/1.1 304 Not Modified\r\nContent-Length: 77\r\n\r\n", 304, Body::Length(0), false),
            ("HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n", 200, Body::Length(1), true),
            ("HTTP/1.0 200 OK\r\nContent-Length: 1\r\nConnection: Keep-Alive\r\n\r\n", 200, Body::Length(1), false),
            ("HTTP/1.1 200 OK\r\nx-empty:\r\nContent-Length: 1\r\n\r\n", 200, Body::Length(1), false),
        ] {
            assert_eq!(read(text), expected(status, body, closes, text), "{text}");
            let end = text.find("\r\n\r\n").unwrap() + 4;
            for end in 0..end {
                assert_eq!(read(&text[..end]), Ok(None), "{end} bytes of {text}");
            }
        }
        let text =
            b"HTTP/1.1 200 OK\r\nETag: \"a: b\"\r\nX-Amz-Meta-A:  spaces  \r\n\r\nno: header\r\n";
        let found: Vec<_> = headers(text).collect();
        let expected: [(&[u8], &[u8]); 2] = [(b"ETag", b"\"a: b\""), (b"X-Amz-Meta-A", b"spaces")];
        assert_eq!(found, expected);
    }

    #[test]
    fn refuses_whatever_leaves_room_for_doubt() {
        for text in [
            "HTTP/2 200\r\n\r\n",
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/1.1 2000 OK\r\n\r\n",
            "HTTP/1.1 600 OK\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1  200 OK\r\n\r\n",
            " HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n",
            "\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n",
            // No length, which would mean: up to the end of the connection.
            "HTTP/1.1 200 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1, 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0x1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length : 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\n: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nno value\r\n\r\n",
            "HTTP/1.1 200 OK\r\nx: 1\r\n Content-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\nContent-Length: 1\n\n",
            "HTTP/1.1 200 OK\r\nx: a\rb\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\r\n\r\n",
        ] {
            assert!(read(text).is_err(), "{text:?} gave {:?}", read(text));
        }
        let endless = format!("HTTP/1.1 200 OK\r\n{}", "x: y\r\n".repeat(20_000));
        assert!(read(&endless).is_err());
        let endless = "HTTP/1.1 200 ".to_owned() + &"x".repeat(100_000);
        assert!(read(&endless).is_err());
    }

    #[test]
    fn reads_chunks_to_their_end() {
        let text =
            b"5\r\nhello\r\n1;name=value\r\n \r\n00a\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\nHTTP";
        let end = text.len() - 4;
        let mut out = b"before".to_vec();
        for shorter in 0..end {
            assert_eq!(
                chunks(&text[..shorter], 100, &mut out),
                Ok(None),
                "{shorter}"
            );
            assert_eq!(out, b"before");
        }
        assert_eq!(chunks(text, 100, &mut out), Ok(Some(end)));
        assert_eq!(out, b"beforehello 0123456789");
        let endless = "0\r\n".to_owned() + &"x: y\r\n".repeat(20_000);
        for (text, most) in [
            (endless.as_str(), 100),
            ("x\r\n", 100),
            ("\r\n", 100),
            ("-1\r\n", 100),
            ("123456789\r\n", 100),
            ("1\r\nab\r\n0\r\n\r\n", 100),
            ("2\r\na\r\n0\r\n\r\n", 100),
            ("5\r\nhello\r\n0\r\n\r\n", 4),
            ("5\nhello\r\n0\r\n\r\n", 100),
        ] {
            assert!(
                chunks(text.as_bytes(), most, &mut Vec::new()).is_err(),
                "{text:?}"
            );
        }
    }
}
