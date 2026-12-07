//! Decode an S3 `aws-chunked` request body, as S3 does, for test services.

/// The decoded bytes and trailing headers, with lowercase names. Chunk and
/// trailer signatures are not checked.
pub fn decode(body: &[u8]) -> (Vec<u8>, Vec<(String, String)>) {
    let mut data = Vec::new();
    let mut rest = body;
    loop {
        let end = rest
            .windows(2)
            .position(|pair| pair == b"\r\n")
            .expect("chunk header");
        let header = std::str::from_utf8(&rest[..end]).unwrap();
        let size = header.split(';').next().unwrap();
        let size = usize::from_str_radix(size, 16).expect("chunk size");
        rest = &rest[end + 2..];
        if size == 0 {
            break;
        }
        data.extend_from_slice(&rest[..size]);
        assert_eq!(&rest[size..size + 2], b"\r\n", "chunk terminator");
        rest = &rest[size + 2..];
    }
    let trailers = String::from_utf8_lossy(rest)
        .lines()
        .filter_map(|line| line.trim().split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .filter(|(name, _)| name != "x-amz-trailer-signature")
        .collect();
    (data, trailers)
}
