//! Record layer for TCP data connections: AES-256-GCM, or plain records
//! when encryption is off. Records are `u32 len | body`; for the encrypted
//! variant the body is ciphertext + 16-byte tag and the nonce is
//! `direction(1) | conn_id(3) | counter(8)`.
//!
//! On encrypted TCP links, pad short records to the next multiple of 16
//! before sealing. The high bit of the length marks padding and is authenticated
//! as associated data. A padded record and an unpadded one can both contain
//! 1024 bytes before the tag. Records inside tunnels don't need padding.

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use std::io::{self, Read, Write};

pub const RECORD_MAX: usize = 256 * 1024;
pub const KEY_LEN: usize = 32;
/// The wire ID is four bytes, but only three bytes enter the nonce.
pub const CONNECTION_ID_MAX: u32 = 0x00ff_ffff;

const PADDED: u32 = 1 << 31;
const PAD_BELOW: usize = 1024;
const BLOCK: usize = 16;

fn record_aad(padded: bool) -> Aad<&'static [u8]> {
    let bytes: &[u8] = if padded { b"\x80" } else { b"" };
    Aad::from(bytes)
}

pub struct Cipher {
    aead: LessSafeKey,
    conn_id: u32,
    dir: u8,
    counter: u64,
}

impl Cipher {
    pub fn new(key: &[u8], conn_id: u32, dir: u8) -> Cipher {
        assert!(
            conn_id <= CONNECTION_ID_MAX,
            "TCP connection id exceeds nonce space"
        );
        Cipher {
            aead: LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("key length")),
            conn_id,
            dir,
            counter: 0,
        }
    }
    fn nonce(&mut self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0] = self.dir;
        n[1..4].copy_from_slice(&self.conn_id.to_be_bytes()[1..]);
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        n
    }
    pub fn seal_in_place(&mut self, buffer: &mut Vec<u8>) {
        self.seal(buffer, false);
    }

    fn seal(&mut self, buffer: &mut Vec<u8>, padded: bool) {
        let nonce = Nonce::assume_unique_for_key(self.nonce());
        self.aead
            .seal_in_place_append_tag(nonce, record_aad(padded), buffer)
            .expect("encrypt");
    }
    pub fn open_in_place(&mut self, buffer: &mut Vec<u8>) -> io::Result<()> {
        match self.open_buffer(buffer, false) {
            Ok(len) => {
                buffer.truncate(len);
                Ok(())
            }
            Err(error) => {
                buffer.clear();
                Err(error)
            }
        }
    }

    fn open_buffer(&mut self, buffer: &mut [u8], padded: bool) -> io::Result<usize> {
        let nonce = Nonce::assume_unique_for_key(self.nonce());
        match self.aead.open_in_place(nonce, record_aad(padded), buffer) {
            Ok(plain) if padded => {
                // read_length has checked the padded size. Never return an
                // empty record, which Read would report as end of stream.
                let count = plain[plain.len() - 1] as usize;
                if !(1..=BLOCK).contains(&count) || count >= plain.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad record padding",
                    ));
                }
                Ok(plain.len() - count)
            }
            Ok(plain) => Ok(plain.len()),
            Err(_) => {
                // The backend may modify the buffer before reporting failure.
                // Never leave unverified plaintext in a caller-owned buffer.
                buffer.fill(0);
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "authentication failed (wrong key or corrupted data)",
                ))
            }
        }
    }
}

pub struct RecordWriter<W: Write> {
    inner: W,
    cipher: Option<Cipher>,
    pad_short: bool,
    buf: Vec<u8>,
}

fn write_all_vectored<W: Write>(
    inner: &mut W,
    mut remaining: &mut [io::IoSlice<'_>],
) -> io::Result<()> {
    while !remaining.is_empty() {
        match inner.write_vectored(remaining) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => io::IoSlice::advance_slices(&mut remaining, n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl<W: Write> RecordWriter<W> {
    pub fn new(inner: W, cipher: Option<Cipher>) -> Self {
        let buf = if cipher.is_some() {
            Vec::with_capacity(RECORD_MAX + AES_256_GCM.tag_len())
        } else {
            // Unencrypted full-record writes go straight out via write_vectored,
            // so allocate lazily and only for small coalesced writes.
            Vec::new()
        };
        RecordWriter {
            inner,
            cipher,
            buf,
            pad_short: false,
        }
    }

    /// The record layer directly on a TCP socket. Leave plaintext unchanged.
    pub fn tcp(inner: W, cipher: Option<Cipher>) -> Self {
        Self {
            pad_short: true,
            ..Self::new(inner, cipher)
        }
    }

    fn emit(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let padded = self.pad_short && self.cipher.is_some() && self.buf.len() < PAD_BELOW;
        if let Some(cipher) = &mut self.cipher {
            if padded {
                // The final byte counts itself. Keep padding deterministic
                // because duplicate connections can send the same preamble.
                let count = BLOCK - self.buf.len() % BLOCK;
                self.buf.resize(self.buf.len() + count, 0);
                *self.buf.last_mut().unwrap() = count as u8;
            }
            cipher.seal(&mut self.buf, padded);
        }
        // Keep the header and body in one socket write without copying them.
        let header = (self.buf.len() as u32 | if padded { PADDED } else { 0 }).to_le_bytes();
        let mut slices = [io::IoSlice::new(&header), io::IoSlice::new(&self.buf)];
        let result = write_all_vectored(&mut self.inner, &mut slices);
        // A failed record write is fatal to this stream. Retain the allocation,
        // but never treat a failed record's ciphertext as fresh plaintext.
        self.buf.clear();
        result
    }
}

impl<W: Write> Write for RecordWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let room = RECORD_MAX - self.buf.len();
        if self.cipher.is_none() {
            if data.len() >= room {
                let header = (RECORD_MAX as u32).to_le_bytes();
                let result = if self.buf.is_empty() {
                    let mut slices = [
                        io::IoSlice::new(&header),
                        io::IoSlice::new(&data[..RECORD_MAX]),
                    ];
                    write_all_vectored(&mut self.inner, &mut slices)
                } else {
                    let mut slices = [
                        io::IoSlice::new(&header),
                        io::IoSlice::new(&self.buf),
                        io::IoSlice::new(&data[..room]),
                    ];
                    let result = write_all_vectored(&mut self.inner, &mut slices);
                    self.buf.clear();
                    result
                };
                result?;
                return Ok(room);
            }
            if !data.is_empty() {
                let needed = self.buf.len() + data.len();
                if self.buf.capacity() < needed {
                    let cap = needed.next_power_of_two().min(RECORD_MAX);
                    self.buf.reserve_exact(cap - self.buf.len());
                }
                self.buf.extend_from_slice(data);
            }
            return Ok(data.len());
        }
        let n = data.len().min(room);
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == RECORD_MAX {
            self.emit()?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.emit()?;
        self.inner.flush()
    }
}

pub struct RecordReader<R: Read> {
    inner: R,
    cipher: Option<Cipher>,
    buf: Vec<u8>,
    pos: usize,
}

impl<R: Read> RecordReader<R> {
    pub fn new(inner: R, cipher: Option<Cipher>) -> Self {
        RecordReader {
            inner,
            cipher,
            buf: Vec::new(),
            pos: 0,
        }
    }
    fn read_length(&mut self) -> io::Result<(usize, bool)> {
        let mut hdr = [0u8; 4];
        self.inner.read_exact(&mut hdr)?;
        let header = u32::from_le_bytes(hdr);
        let padded = header & PADDED != 0;
        let len = (header & !PADDED) as usize;
        let valid = if padded {
            let tag = AES_256_GCM.tag_len();
            self.cipher.is_some()
                && (BLOCK + tag..=PAD_BELOW + tag).contains(&len)
                && (len - tag).is_multiple_of(BLOCK)
        } else {
            (1..=RECORD_MAX + 64).contains(&len)
        };
        if !valid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad record length {len}"),
            ));
        }
        Ok((len, padded))
    }

    fn fill(&mut self, len: usize, padded: bool) -> io::Result<()> {
        self.buf.resize(len, 0);
        // Hide the buffer until both reading and authentication succeed, even
        // if a caller attempts another read after a partial or invalid record.
        self.pos = len;
        self.inner.read_exact(&mut self.buf)?;
        if let Some(cipher) = &mut self.cipher {
            let size = cipher.open_buffer(&mut self.buf, padded)?;
            self.buf.truncate(size);
        }
        self.pos = 0;
        Ok(())
    }
}

impl<R: Read> Read for RecordReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos >= self.buf.len() {
            let (len, padded) = self.read_length()?;
            if out.len() >= len {
                // Read and authenticate directly in the caller's initialized
                // storage. Save enough of the tail to restore what the tag
                // and padding occupy once we know the authenticated size.
                let mut tail = [0; 16 + BLOCK];
                let saved = if padded {
                    AES_256_GCM.tag_len() + BLOCK
                } else if self.cipher.is_some() {
                    AES_256_GCM.tag_len().min(len)
                } else {
                    0
                };
                let end = len - saved;
                tail[..saved].copy_from_slice(&out[end..len]);
                let result = self.inner.read_exact(&mut out[..len]).and_then(|()| {
                    if let Some(cipher) = &mut self.cipher {
                        cipher.open_buffer(&mut out[..len], padded)
                    } else {
                        Ok(len)
                    }
                });
                if result.is_err() {
                    out[..len].fill(0);
                }
                let keep = result.as_ref().copied().unwrap_or(end);
                out[keep..len].copy_from_slice(&tail[keep - end..saved]);
                return result;
            }
            self.fill(len, padded)?;
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    getrandom::fill(&mut v).expect("getrandom");
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, IoSlice};

    #[test]
    fn encrypted_tcp_pads_only_short_records_and_preserves_the_read_tail() {
        let cipher = || Some(Cipher::new(&[5; KEY_LEN], 11, 1));
        let lengths = [1, 15, 16, 17, 1008, 1023, 1024, 1025, RECORD_MAX, 7];
        let mut wire = Vec::new();
        {
            let mut writer = RecordWriter::tcp(&mut wire, cipher());
            for len in lengths {
                writer.write_all(&vec![0x42; len]).unwrap();
                writer.flush().unwrap();
            }
        }
        let mut records = wire.as_slice();
        for len in lengths {
            let header = u32::from_le_bytes(records[..4].try_into().unwrap());
            let expected = if len < 1024 { (len / 16 + 1) * 16 } else { len };
            assert_eq!(header & PADDED != 0, len < 1024);
            assert_eq!((header & !PADDED) as usize, expected + 16);
            records = &records[4 + expected + 16..];
        }
        assert!(records.is_empty());

        let mut direct = RecordReader::new(wire.as_slice(), cipher());
        let mut out = vec![0; RECORD_MAX + 32];
        for len in lengths {
            out.fill(0xa5);
            assert_eq!(direct.read(&mut out).unwrap(), len);
            assert!(out[..len].iter().all(|&b| b == 0x42));
            assert!(out[len..].iter().all(|&b| b == 0xa5));
        }
        assert_eq!(direct.buf.capacity(), 0);

        let mut buffered = RecordReader::new(wire.as_slice(), cipher());
        for len in lengths {
            for part in out[..len].chunks_mut(7) {
                buffered.read_exact(part).unwrap();
                assert!(part.iter().all(|&b| b == 0x42));
            }
        }
    }

    #[test]
    fn plaintext_tcp_and_tunnel_writers_do_not_pad() {
        let mut plain = Vec::new();
        let mut writer = RecordWriter::tcp(&mut plain, None);
        writer.write_all(b"abc").unwrap();
        writer.flush().unwrap();
        assert_eq!(plain, b"\x03\0\0\0abc");

        let mut tunnel = Vec::new();
        let mut writer = RecordWriter::new(&mut tunnel, Some(Cipher::new(&[8; KEY_LEN], 0, 1)));
        writer.write_all(b"abc").unwrap();
        writer.flush().unwrap();
        assert_eq!(u32::from_le_bytes(tunnel[..4].try_into().unwrap()), 3 + 16);
        assert_eq!(tunnel.len(), 4 + 3 + 16);
    }

    #[test]
    fn padding_flag_is_authenticated_even_at_the_cutoff() {
        for len in [1023, 1024] {
            let cipher = || Some(Cipher::new(&[9; KEY_LEN], len as u32, 1));
            let mut wire = Vec::new();
            let mut writer = RecordWriter::tcp(&mut wire, cipher());
            writer.write_all(&vec![1; len]).unwrap();
            writer.flush().unwrap();
            wire[3] ^= 0x80;
            for size in [1, 1040] {
                let mut reader = RecordReader::new(wire.as_slice(), cipher());
                let mut out = vec![0xa5; size];
                assert_eq!(
                    reader.read(&mut out).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert!(out.iter().all(|&b| b == 0 || b == 0xa5));
                assert_eq!(
                    reader.read(&mut out).unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            }
        }
    }

    #[test]
    fn invalid_padded_records_cannot_yield_empty_or_partial_data() {
        for size in [0, 16, 31, 33, 1056, RECORD_MAX as u32] {
            let header = (PADDED | size).to_le_bytes();
            let mut reader = RecordReader::new(&header[..], Some(Cipher::new(&[3; KEY_LEN], 0, 1)));
            assert_eq!(
                reader.read(&mut [0]).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(reader.buf.capacity(), 0);
        }
        let header = (PADDED | 32).to_le_bytes();
        let mut plain = RecordReader::new(&header[..], None);
        assert_eq!(
            plain.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        for count in [0, 16, 17, 255] {
            let cipher = || Cipher::new(&[4; KEY_LEN], u32::from(count), 1);
            let mut body = vec![0x42; 16];
            body[15] = count;
            cipher().seal(&mut body, true);
            let wire = [&header[..], &body].concat();
            for size in [7, 32] {
                let mut reader = RecordReader::new(wire.as_slice(), Some(cipher()));
                let mut out = vec![0xa5; size];
                assert_eq!(
                    reader.read(&mut out).unwrap_err().kind(),
                    io::ErrorKind::InvalidData
                );
                assert!(out.iter().all(|&b| b == 0xa5));
                assert_eq!(
                    reader.read(&mut out).unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            }
        }
    }

    #[test]
    fn cipher_preserves_legacy_bytes_at_record_boundaries() {
        use sha2::{Digest, Sha256};

        // SHA-256 of the concatenated ciphertexts and tags for these 81 cases,
        // captured with the previous aes-gcm 0.11.1 backend, independently of
        // Cipher. Keep this fixed so both wire bytes and nonce order are tested.
        let expected = [
            0xde, 0x91, 0xeb, 0xa8, 0xa5, 0x26, 0xae, 0x3d, 0xd2, 0x73, 0x9b, 0x53, 0xb8, 0x1a,
            0x46, 0x56, 0xd9, 0x86, 0x68, 0x9f, 0xd8, 0x17, 0xb0, 0x90, 0x52, 0x8a, 0xaf, 0xd0,
            0xa0, 0xc2, 0xff, 0x3f,
        ];
        let key = [7; KEY_LEN];
        let mut digest = Sha256::new();
        for direction in [0, 1, 2] {
            for id in [0, 0x123456, CONNECTION_ID_MAX] {
                let mut sender = Cipher::new(&key, id, direction);
                let mut receiver = Cipher::new(&key, id, direction);
                for (counter, len) in [0, 1, 15, 16, 17, 255, 256, RECORD_MAX - 1, RECORD_MAX]
                    .into_iter()
                    .enumerate()
                {
                    let plain: Vec<u8> = (0..len).map(|i| (i * 31 + counter) as u8).collect();
                    let mut encoded = plain.clone();
                    sender.seal_in_place(&mut encoded);
                    digest.update(&encoded);
                    receiver.open_in_place(&mut encoded).unwrap();
                    assert_eq!(encoded, plain);
                }
            }
        }
        assert_eq!(digest.finalize().as_slice(), expected);
    }

    #[test]
    fn cipher_rejects_wrong_key_nonce_tag_and_truncation() {
        let key = [7; KEY_LEN];
        let mut sender = Cipher::new(&key, 42, 1);
        let mut encoded = b"authenticated payload".to_vec();
        sender.seal_in_place(&mut encoded);
        for mut receiver in [
            Cipher::new(&[8; KEY_LEN], 42, 1),
            Cipher::new(&key, 43, 1),
            Cipher::new(&key, 42, 0),
        ] {
            let mut body = encoded.clone();
            assert_eq!(
                receiver.open_in_place(&mut body).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(body.is_empty());
        }
        let mut second = b"next record".to_vec();
        sender.seal_in_place(&mut second);
        assert!(Cipher::new(&key, 42, 1).open_in_place(&mut second).is_err());
        assert!(second.is_empty());
        let mut bad_tag = encoded.clone();
        *bad_tag.last_mut().unwrap() ^= 1;
        assert!(Cipher::new(&key, 42, 1)
            .open_in_place(&mut bad_tag)
            .is_err());
        assert!(bad_tag.is_empty());
        for len in [0, 1, 15, 16, encoded.len() - 1] {
            let mut body = encoded[..len].to_vec();
            assert_eq!(
                Cipher::new(&key, 42, 1)
                    .open_in_place(&mut body)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            assert!(body.is_empty());
        }
    }

    #[test]
    fn encrypted_records_preserve_v041_wire_bytes() {
        // Generated with the unchanged src/tcp_records.rs from tag v0.4.1:
        // key [7; 32], ID 0x123456, direction 1, first record.
        let fixture = [
            35, 0, 0, 0, 198, 164, 119, 78, 242, 66, 129, 200, 51, 63, 3, 50, 75, 180, 63, 56, 117,
            145, 62, 157, 157, 91, 122, 238, 3, 197, 253, 74, 74, 210, 26, 155, 127, 220, 156,
        ];
        let plain = b"released TCP record";
        let mut reader = RecordReader::new(
            Cursor::new(fixture),
            Some(Cipher::new(&[7; KEY_LEN], 0x123456, 1)),
        );
        let mut decoded = [0; 19];
        reader.read_exact(&mut decoded).unwrap();
        assert_eq!(&decoded, plain);
        let mut encoded = Vec::new();
        let mut writer =
            RecordWriter::new(&mut encoded, Some(Cipher::new(&[7; KEY_LEN], 0x123456, 1)));
        writer.write_all(plain).unwrap();
        writer.flush().unwrap();
        assert_eq!(encoded, fixture);
    }

    #[test]
    #[should_panic(expected = "TCP connection id exceeds nonce space")]
    fn cipher_rejects_connection_id_aliases() {
        Cipher::new(&[7; KEY_LEN], 0x0100_0001, 1);
    }

    #[test]
    fn records_round_trip_changing_lengths_and_partial_reads() {
        for encrypted in [false, true] {
            let cipher = || encrypted.then(|| Cipher::new(&[7; KEY_LEN], 42, 1));
            let mut encoded = Vec::new();
            let mut expected = Vec::new();
            {
                let mut writer = RecordWriter::new(&mut encoded, cipher());
                for (i, len) in [19, RECORD_MAX, 1, RECORD_MAX - 1, RECORD_MAX + 17]
                    .into_iter()
                    .enumerate()
                {
                    let plain = vec![i as u8; len];
                    writer.write_all(&plain).unwrap();
                    writer.flush().unwrap();
                    expected.extend_from_slice(&plain);
                }
            }
            let mut reader = RecordReader::new(Cursor::new(encoded), cipher());
            let mut decoded = vec![0; expected.len()];
            for part in decoded.chunks_mut(997) {
                reader.read_exact(part).unwrap();
            }
            assert_eq!(decoded, expected);
        }
    }

    #[test]
    fn failed_record_reads_do_not_expose_buffer_contents() {
        let cipher = || Cipher::new(&[7; KEY_LEN], 42, 1);
        let mut encoded = Vec::new();
        {
            let mut writer = RecordWriter::new(&mut encoded, Some(cipher()));
            writer.write_all(b"good").unwrap();
            writer.flush().unwrap();
            writer.write_all(&vec![0x5a; RECORD_MAX]).unwrap();
            writer.flush().unwrap();
        }
        for truncated in [false, true] {
            let mut broken = encoded.clone();
            let error_kind = if truncated {
                broken.truncate(broken.len() - 32);
                io::ErrorKind::UnexpectedEof
            } else {
                *broken.last_mut().unwrap() ^= 1;
                io::ErrorKind::InvalidData
            };
            let mut reader = RecordReader::new(Cursor::new(broken), Some(cipher()));
            let mut good = [0; 4];
            reader.read_exact(&mut good).unwrap();
            assert_eq!(&good, b"good");
            let mut output = [0xa5; 17];
            assert_eq!(reader.read(&mut output).unwrap_err().kind(), error_kind);
            assert_eq!(output, [0xa5; 17]);
            assert_eq!(
                reader.read(&mut output).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert_eq!(output, [0xa5; 17]);
        }
    }

    #[test]
    fn encrypted_records_round_trip_across_nonce_counters() {
        let key = [7; KEY_LEN];
        let plain = vec![0x5a; RECORD_MAX + 19];
        let mut encoded = Vec::new();
        {
            let cipher = Cipher::new(&key, 42, 1);
            let mut writer = RecordWriter::new(&mut encoded, Some(cipher));
            writer.write_all(&plain).unwrap();
            writer.flush().unwrap();
        }

        let cipher = Cipher::new(&key, 42, 1);
        let mut reader = RecordReader::new(Cursor::new(encoded), Some(cipher));
        let mut decoded = vec![0; plain.len()];
        reader.read_exact(&mut decoded).unwrap();
        assert_eq!(decoded, plain);
    }

    #[test]
    fn encrypted_records_reject_tampering() {
        let key = [9; KEY_LEN];
        let mut sender = Cipher::new(&key, 17, 0);
        let mut ciphertext = b"authenticated payload".to_vec();
        sender.seal_in_place(&mut ciphertext);
        ciphertext[0] ^= 1;

        let mut receiver = Cipher::new(&key, 17, 0);
        let error = receiver.open_in_place(&mut ciphertext).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(ciphertext.is_empty());
    }

    #[test]
    fn full_records_read_directly_without_allocating_or_touching_the_tail() {
        for encrypted in [false, true] {
            let cipher = || encrypted.then(|| Cipher::new(&[7; KEY_LEN], 42, 1));
            let mut encoded = Vec::new();
            {
                let mut writer = RecordWriter::new(&mut encoded, cipher());
                writer.write_all(&vec![0x5a; RECORD_MAX]).unwrap();
                writer.write_all(b"next").unwrap();
                writer.flush().unwrap();
            }
            let mut reader = RecordReader::new(Cursor::new(encoded), cipher());
            let mut out = vec![0xa5; RECORD_MAX + 64];
            assert_eq!(reader.read(&mut out).unwrap(), RECORD_MAX);
            assert_eq!(&out[..RECORD_MAX], vec![0x5a; RECORD_MAX]);
            assert!(out[RECORD_MAX..].iter().all(|&b| b == 0xa5));
            assert_eq!(reader.buf.capacity(), 0);
            assert_eq!(reader.read(&mut out).unwrap(), 4);
            assert_eq!(&out[..4], b"next");
            assert_eq!(reader.buf.capacity(), 0);
        }
    }

    #[test]
    fn direct_read_failures_erase_unverified_bytes_and_cannot_replay_them() {
        let cipher = || Cipher::new(&[7; KEY_LEN], 42, 1);
        let mut encoded = Vec::new();
        {
            let mut writer = RecordWriter::new(&mut encoded, Some(cipher()));
            writer.write_all(&vec![0x5a; RECORD_MAX]).unwrap();
            writer.flush().unwrap();
        }
        for truncate in [false, true] {
            let mut wire = encoded.clone();
            if truncate {
                wire.truncate(wire.len() - 32);
            } else {
                *wire.last_mut().unwrap() ^= 1;
            }
            let mut reader = RecordReader::new(Cursor::new(wire), Some(cipher()));
            let mut out = vec![0xa5; RECORD_MAX + 64];
            let error = reader.read(&mut out).unwrap_err();
            assert_eq!(
                error.kind(),
                if truncate {
                    io::ErrorKind::UnexpectedEof
                } else {
                    io::ErrorKind::InvalidData
                }
            );
            assert!(out[..RECORD_MAX].iter().all(|&b| b == 0));
            assert!(out[RECORD_MAX..].iter().all(|&b| b == 0xa5));
            out.fill(0xa5);
            assert_eq!(
                reader.read(&mut out).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            assert!(out.iter().all(|&b| b == 0xa5));
        }
    }

    #[test]
    fn direct_and_buffered_reads_mix_over_short_interrupted_transport_reads() {
        struct ShortRead<R> {
            inner: R,
            interrupted: bool,
        }
        impl<R: Read> Read for ShortRead<R> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                self.interrupted = !self.interrupted;
                if self.interrupted {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let len = output.len().min(997);
                self.inner.read(&mut output[..len])
            }
        }
        for encrypted in [false, true] {
            let cipher = || encrypted.then(|| Cipher::new(&[7; KEY_LEN], 42, 1));
            let expected: Vec<_> = (0..3 * RECORD_MAX + 17).map(|i| (i % 251) as u8).collect();
            let mut wire = Vec::new();
            let mut writer = RecordWriter::new(&mut wire, cipher());
            writer.write_all(&expected).unwrap();
            writer.flush().unwrap();
            let mut reader = RecordReader::new(
                ShortRead {
                    inner: wire.as_slice(),
                    interrupted: false,
                },
                cipher(),
            );
            assert_eq!(reader.read(&mut []).unwrap(), 0);
            let mut actual = vec![0; expected.len()];
            reader.read_exact(&mut actual[..17]).unwrap();
            reader.read_exact(&mut actual[17..]).unwrap();
            assert_eq!(actual, expected);
        }
    }

    struct ShortWriter {
        data: Vec<u8>,
        max: usize,
        interrupted: bool,
        zero: bool,
    }
    impl Write for ShortWriter {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let n = b.len().min(self.max);
            self.data.extend_from_slice(&b[..n]);
            Ok(n)
        }
        fn write_vectored(&mut self, b: &[IoSlice<'_>]) -> io::Result<usize> {
            if self.interrupted {
                self.interrupted = false;
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.zero {
                return Ok(0);
            }
            let mut room = self.max;
            for s in b {
                let n = room.min(s.len());
                self.data.extend_from_slice(&s[..n]);
                room -= n;
                if room == 0 {
                    break;
                }
            }
            Ok(self.max - room)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn records_handle_partial_vectored_writes_and_interrupts() {
        for encrypted in [false, true] {
            let bytes: Vec<u8> = (0..262177).map(|i| (i % 251) as u8).collect();
            let mut expected = vec![];
            let mut cipher = encrypted.then(|| Cipher::new(&[7; 32], 42, 1));
            for chunk in bytes.chunks(RECORD_MAX) {
                let mut body = chunk.to_vec();
                if let Some(cipher) = &mut cipher {
                    cipher.seal_in_place(&mut body);
                }
                expected.extend_from_slice(&(body.len() as u32).to_le_bytes());
                expected.extend_from_slice(&body);
            }
            for max in [1, 3, 4, 5, 127, 262144, usize::MAX] {
                let mut sink = ShortWriter {
                    data: vec![],
                    max,
                    interrupted: true,
                    zero: false,
                };
                {
                    let mut w = RecordWriter::new(
                        &mut sink,
                        if encrypted {
                            Some(Cipher::new(&[7; 32], 42, 1))
                        } else {
                            None
                        },
                    );
                    w.write_all(&bytes).unwrap();
                    w.flush().unwrap();
                }
                assert_eq!(sink.data, expected, "max={max} encrypted={encrypted}");
            }
        }
    }
    #[test]
    fn records_reject_zero_length_writes() {
        let mut sink = ShortWriter {
            data: vec![],
            max: 4,
            interrupted: false,
            zero: true,
        };
        let mut w = RecordWriter::new(&mut sink, None);
        w.write_all(b"hello").unwrap();
        assert_eq!(w.flush().unwrap_err().kind(), io::ErrorKind::WriteZero);
    }
    struct ScalarWriter(Vec<u8>);
    impl Write for ScalarWriter {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            let n = b.len().min(3);
            self.0.extend_from_slice(&b[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn records_support_scalar_writers() {
        let mut sink = ScalarWriter(vec![]);
        {
            let mut w = RecordWriter::new(&mut sink, None);
            w.write_all(b"hello").unwrap();
            w.flush().unwrap();
        }
        assert_eq!(sink.0, b"\x05\x00\x00\x00hello");
    }

    #[test]
    fn unencrypted_full_records_bypass_internal_buffer() {
        let plain: Vec<u8> = (0..3 * RECORD_MAX).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        let mut writer = RecordWriter::new(&mut wire, None);
        assert_eq!(writer.buf.capacity(), 0);
        writer.write_all(&plain).unwrap();
        assert_eq!(writer.buf.capacity(), 0);
        writer.flush().unwrap();
        assert_eq!(writer.buf.capacity(), 0);

        let mut expected = Vec::new();
        for chunk in plain.chunks(RECORD_MAX) {
            expected.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            expected.extend_from_slice(chunk);
        }
        assert_eq!(wire, expected);

        let mut reader = RecordReader::new(Cursor::new(wire), None);
        let mut decoded = vec![0u8; plain.len()];
        reader.read_exact(&mut decoded).unwrap();
        assert_eq!(decoded, plain);
    }

    #[test]
    fn unencrypted_prefixed_full_records_handle_short_writes_and_coalesce() {
        let prefix = vec![0x33u8; 100];
        let body: Vec<u8> = (0..2 * RECORD_MAX + 55).map(|i| (i % 239) as u8).collect();
        let mut combined = prefix.clone();
        combined.extend_from_slice(&body);
        let mut expected = Vec::new();
        for chunk in combined.chunks(RECORD_MAX) {
            expected.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            expected.extend_from_slice(chunk);
        }

        for max in [1, 3, 4, 5, 103, 104, 105, 127, RECORD_MAX, usize::MAX] {
            let mut sink = ShortWriter {
                data: Vec::new(),
                max,
                interrupted: true,
                zero: false,
            };
            {
                let mut writer = RecordWriter::new(&mut sink, None);
                assert_eq!(writer.write(&prefix).unwrap(), prefix.len());
                assert!(writer.inner.data.is_empty(), "small write must coalesce");
                writer.write_all(&body).unwrap();
                assert!(
                    writer.buf.capacity() < RECORD_MAX,
                    "full record should not copy into buf (cap={})",
                    writer.buf.capacity()
                );
                writer.flush().unwrap();
            }
            assert_eq!(sink.data, expected, "max={max}");
        }

        let mut scalar = ScalarWriter(Vec::new());
        {
            let mut writer = RecordWriter::new(&mut scalar, None);
            writer.write_all(&prefix).unwrap();
            writer.write_all(&body).unwrap();
            writer.flush().unwrap();
        }
        assert_eq!(scalar.0, expected);

        // Coalesced small writes stay bounded to RECORD_MAX capacity.
        let mut wire = Vec::new();
        let mut writer = RecordWriter::new(&mut wire, None);
        for _ in 0..3 {
            writer.write_all(&[0x11; 70_000]).unwrap();
        }
        assert!(writer.inner.is_empty());
        assert_eq!(writer.buf.len(), 210_000);
        assert!(writer.buf.capacity() <= RECORD_MAX);
        writer.flush().unwrap();
        assert_eq!(wire.len(), 4 + 210_000);
    }

    #[test]
    fn unencrypted_direct_write_errors_clear_prefix() {
        let mut sink = ShortWriter {
            data: Vec::new(),
            max: 4,
            interrupted: false,
            zero: true,
        };
        let mut writer = RecordWriter::new(&mut sink, None);
        assert_eq!(
            writer.write(&vec![0xaa; RECORD_MAX]).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!(writer.buf.capacity(), 0);

        writer.write_all(b"prefix").unwrap();
        assert_eq!(writer.buf.len(), 6);
        assert_eq!(
            writer.write(&vec![0xbb; RECORD_MAX]).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        assert!(writer.buf.is_empty());
    }
}
