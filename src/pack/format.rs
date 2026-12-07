//! Pack format, version 1. All integers are little-endian.
//!
//! ```text
//! pack     = prelude body
//! prelude  = "SYQPACK" version:u8=1 compression:u8 reserved:[u8; 3]=0
//! body     = entry* end, compressed as one zstd or LZ4 frame, or stored
//! entry    = 'E' header_len:u32 header content:[u8; size] digest:[u8; 32]
//! header   = kind:u8 mode:u32 mtime_sec:i64 mtime_nsec:u32 size:u64
//!            path_len:u16 target_len:u16 path target
//! end      = 'Z' entries:u64 content_bytes:u64 stream_digest:[u8; 32]
//! ```
//!
//! `compression` is 0 for none, 1 for zstd and 2 for LZ4. `kind` is 1 for a
//! regular file, 2 for a directory and 3 for a symbolic link; only a file
//! has content and only a link has a target. `mode` holds permission bits.
//! An entry's digest is the BLAKE3 hash of the entry's bytes from its tag
//! through its content, so a reader checks an entry's metadata and content
//! before it acts on them. The stream digest is the BLAKE3 hash of the
//! prelude, every entry digest in order, and the end record's fields before
//! it, so it covers every byte of the pack and the entries' order.
//!
//! A path is a relative name of at most `MAX_PATH` bytes: components
//! separated by single slashes, none empty, `.` or `..`, and no NUL. Entries
//! come in strictly increasing order of their paths compared component by
//! component, which is the order of a depth-first walk that visits each
//! directory's names in byte order. Each entry's parent directory is an
//! earlier directory entry, unless the entry is at the top. Together these
//! rules exclude duplicates, entries beneath files or links, and anything
//! that would place an entry outside the directory it is extracted into;
//! they also make a pack of the same tree byte-for-byte identical.
//!
//! Nothing follows the body's compressed frame. Digests detect damage, not
//! tampering: whoever writes a pack can write matching digests.

use anyhow::{anyhow, bail, Result};
use std::cmp::Ordering;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};

use crate::completion_details::display_bytes;

const MAGIC: &[u8; 7] = b"SYQPACK";
const VERSION: u8 = 1;
pub(super) const PRELUDE_LEN: usize = 12;
/// The longest entry path, in bytes: Linux's `PATH_MAX`. It also bounds an
/// extraction's directory depth, and so the directories it holds open.
pub(crate) const MAX_PATH: usize = 4096;
/// The longest symbolic link target, in bytes.
pub(crate) const MAX_TARGET: usize = 4096;
const FIXED_HEADER: usize = 1 + 4 + 8 + 4 + 8 + 2 + 2;
const MAX_HEADER: usize = FIXED_HEADER + MAX_PATH + MAX_TARGET;
const ENTRY_TAG: u8 = b'E';
const END_TAG: u8 = b'Z';
pub(crate) const DIGEST_LEN: usize = 32;
const ZSTD_LEVEL: i32 = 3;
/// Readers refuse zstd frames whose window exceeds 8 MiB, which bounds the
/// memory a pack can make a reader allocate. Writers at `ZSTD_LEVEL` use 2
/// MiB at most; non-ultra levels up to 19 stay within the limit.
const ZSTD_WINDOW_LOG_MAX: u32 = 23;
/// The buffer between the parser or writer and the compression layer.
pub(crate) const IO_BUFFER: usize = 256 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Compression {
    None,
    Zstd,
    Lz4,
}

impl Compression {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "none" => Some(Self::None),
            "zstd" => Some(Self::Zstd),
            "lz4" => Some(Self::Lz4),
            _ => None,
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Zstd => 1,
            Self::Lz4 => 2,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Zstd),
            2 => Some(Self::Lz4),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Directory,
    Symlink,
}

impl Kind {
    fn code(self) -> u8 {
        match self {
            Self::File => 1,
            Self::Directory => 2,
            Self::Symlink => 3,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::File),
            2 => Some(Self::Directory),
            3 => Some(Self::Symlink),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub kind: Kind,
    /// Permission bits, at most 0o7777.
    pub mode: u32,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    /// Content length; zero for directories and links.
    pub size: u64,
    pub path: Vec<u8>,
    /// A symbolic link's target; empty for other kinds.
    pub target: Vec<u8>,
}

impl Entry {
    /// Why this entry cannot be in a pack, if it cannot.
    pub(crate) fn problem(&self) -> Option<String> {
        if let Some(problem) = path_problem(&self.path) {
            return Some(problem);
        }
        if self.mode > 0o7777 {
            return Some(format!(
                "mode {:o} has more than permission bits",
                self.mode
            ));
        }
        if self.mtime_nsec >= 1_000_000_000 {
            return Some("modification time has more than a second of nanoseconds".into());
        }
        if self.kind != Kind::File && self.size != 0 {
            return Some("only a file can have content".into());
        }
        if self.kind == Kind::Symlink {
            if self.target.is_empty() {
                return Some("symbolic link has an empty target".into());
            }
            if self.target.len() > MAX_TARGET {
                return Some(format!(
                    "symbolic link target is longer than {MAX_TARGET} bytes"
                ));
            }
            if self.target.contains(&0) {
                return Some("symbolic link target contains a NUL byte".into());
            }
        } else if !self.target.is_empty() {
            return Some("only a symbolic link can have a target".into());
        }
        None
    }

    /// The entry's tag, header length and header.
    fn encode(&self, out: &mut Vec<u8>) {
        out.clear();
        out.push(ENTRY_TAG);
        let length = FIXED_HEADER + self.path.len() + self.target.len();
        out.extend_from_slice(&(length as u32).to_le_bytes());
        out.push(self.kind.code());
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.mtime_sec.to_le_bytes());
        out.extend_from_slice(&self.mtime_nsec.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&(self.path.len() as u16).to_le_bytes());
        out.extend_from_slice(&(self.target.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.path);
        out.extend_from_slice(&self.target);
    }

    fn decode(header: &[u8]) -> Result<Self, String> {
        let field = |at: usize, len: usize| &header[at..at + len];
        let kind = header[0];
        let kind = Kind::from_code(kind).ok_or_else(|| format!("unknown entry kind {kind}"))?;
        let path_len = usize::from(u16::from_le_bytes(field(25, 2).try_into().unwrap()));
        let target_len = usize::from(u16::from_le_bytes(field(27, 2).try_into().unwrap()));
        if FIXED_HEADER + path_len + target_len != header.len() {
            return Err("entry header length does not match its fields".into());
        }
        Ok(Self {
            kind,
            mode: u32::from_le_bytes(field(1, 4).try_into().unwrap()),
            mtime_sec: i64::from_le_bytes(field(5, 8).try_into().unwrap()),
            mtime_nsec: u32::from_le_bytes(field(13, 4).try_into().unwrap()),
            size: u64::from_le_bytes(field(17, 8).try_into().unwrap()),
            path: field(FIXED_HEADER, path_len).to_vec(),
            target: field(FIXED_HEADER + path_len, target_len).to_vec(),
        })
    }
}

/// Why `path` cannot name a pack entry, if it cannot.
pub(crate) fn path_problem(path: &[u8]) -> Option<String> {
    if path.is_empty() {
        return Some("empty path".into());
    }
    if path.len() > MAX_PATH {
        return Some(format!("path is longer than {MAX_PATH} bytes"));
    }
    if path.contains(&0) {
        return Some("path contains a NUL byte".into());
    }
    if path[0] == b'/' {
        return Some("path is absolute".into());
    }
    for component in path.split(|byte| *byte == b'/') {
        match component {
            b"" => return Some("path has an empty component".into()),
            b"." | b".." => {
                return Some(format!(
                    "path has a {:?} component",
                    String::from_utf8_lossy(component)
                ))
            }
            _ => {}
        }
    }
    None
}

/// Compare paths component by component: the order of a depth-first walk
/// that visits each directory's names in byte order.
pub(crate) fn compare_paths(left: &[u8], right: &[u8]) -> Ordering {
    left.split(|byte| *byte == b'/')
        .cmp(right.split(|byte| *byte == b'/'))
}

/// The last component of a valid entry path.
pub(crate) fn file_name(path: &[u8]) -> &[u8] {
    path.rsplit(|byte| *byte == b'/').next().unwrap_or(path)
}

/// Checks the order and nesting rules as entries arrive, holding only the
/// previous path and the lengths of its open ancestor directories.
#[derive(Default)]
pub(crate) struct Structure {
    previous: Vec<u8>,
    started: bool,
    /// Lengths of the prefixes of `previous` that name the directories that
    /// later entries may still go into, outermost first.
    open: Vec<usize>,
}

impl Structure {
    /// Admit the next entry. Returns how many open directories it closes:
    /// they can hold no later entry.
    pub(crate) fn admit(&mut self, path: &[u8], directory: bool) -> Result<usize, String> {
        if self.started {
            match compare_paths(&self.previous, path) {
                Ordering::Less => {}
                Ordering::Equal => return Err("the path appears twice".into()),
                Ordering::Greater => return Err("the entry is out of order".into()),
            }
        }
        let parent_depth = path.iter().filter(|byte| **byte == b'/').count();
        let closed = self.open.len().saturating_sub(parent_depth);
        self.open.truncate(self.open.len() - closed);
        let parent_present = self.open.len() == parent_depth
            && self.open.last().is_none_or(|&length| {
                path.len() > length
                    && path[..length] == self.previous[..length]
                    && path[length] == b'/'
            });
        if !parent_present {
            return Err("the entry's parent directory is not an earlier directory entry".into());
        }
        self.previous.clear();
        self.previous.extend_from_slice(path);
        self.started = true;
        if directory {
            self.open.push(path.len());
        }
        Ok(closed)
    }

    /// Close every open directory at the end of the pack.
    pub(crate) fn finish(&mut self) -> usize {
        std::mem::take(&mut self.open).len()
    }
}

fn prelude(compression: Compression) -> [u8; PRELUDE_LEN] {
    let mut prelude = [0; PRELUDE_LEN];
    prelude[..7].copy_from_slice(MAGIC);
    prelude[7] = VERSION;
    prelude[8] = compression.code();
    prelude
}

/// What a pack holds, from its end record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    pub entries: u64,
    pub content_bytes: u64,
}

fn end_fields(totals: Totals) -> [u8; 17] {
    let mut fields = [0; 17];
    fields[0] = END_TAG;
    fields[1..9].copy_from_slice(&totals.entries.to_le_bytes());
    fields[9..].copy_from_slice(&totals.content_bytes.to_le_bytes());
    fields
}

enum Encoder<W: Write> {
    Plain(W),
    Zstd(zstd::stream::write::Encoder<'static, W>),
    Lz4(lz4::Encoder<W>),
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(output) => output.write(buffer),
            Self::Zstd(encoder) => encoder.write(buffer),
            Self::Lz4(encoder) => encoder.write(buffer),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(output) => output.flush(),
            Self::Zstd(encoder) => encoder.flush(),
            Self::Lz4(encoder) => encoder.flush(),
        }
    }
}

impl<W: Write> Encoder<W> {
    fn finish(self) -> io::Result<W> {
        let mut output = match self {
            Self::Plain(output) => output,
            Self::Zstd(encoder) => encoder.finish()?,
            Self::Lz4(encoder) => {
                let (output, result) = encoder.finish();
                result?;
                output
            }
        };
        output.flush()?;
        Ok(output)
    }
}

/// Writes a pack to `W` as entries are added.
pub(crate) struct PackWriter<W: Write> {
    out: BufWriter<Encoder<W>>,
    stream: blake3::Hasher,
    header: Vec<u8>,
    structure: Structure,
    totals: Totals,
}

/// A file's content did not match the size recorded before it was read.
#[derive(Debug)]
pub(crate) struct Changed;

impl std::fmt::Display for Changed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the file changed size while it was being packed")
    }
}

impl std::error::Error for Changed {}

impl<W: Write> PackWriter<W> {
    pub(crate) fn new(mut output: W, compression: Compression) -> io::Result<Self> {
        let prelude = prelude(compression);
        output.write_all(&prelude)?;
        let encoder = match compression {
            Compression::None => Encoder::Plain(output),
            Compression::Zstd => {
                let mut encoder = zstd::stream::write::Encoder::new(output, ZSTD_LEVEL)?;
                // The digests cover the content; the frame need not.
                encoder.include_checksum(false)?;
                Encoder::Zstd(encoder)
            }
            Compression::Lz4 => Encoder::Lz4(
                lz4::EncoderBuilder::new()
                    .checksum(lz4::ContentChecksum::NoChecksum)
                    .block_checksum(lz4::liblz4::BlockChecksum::NoBlockChecksum)
                    .build(output)?,
            ),
        };
        let mut stream = blake3::Hasher::new();
        stream.update(&prelude);
        Ok(Self {
            out: BufWriter::with_capacity(IO_BUFFER, encoder),
            stream,
            header: Vec::with_capacity(FIXED_HEADER + 64),
            structure: Structure::default(),
            totals: Totals::default(),
        })
    }

    /// Add `entry`. A file's content is exactly `entry.size` bytes read
    /// from `content`, which must then be at its end; otherwise this fails
    /// with `Changed`, leaving the pack unfinished.
    pub(crate) fn add(
        &mut self,
        entry: &Entry,
        content: Option<&mut dyn Read>,
        buffer: &mut [u8],
    ) -> Result<()> {
        if let Some(problem) = entry.problem() {
            bail!("cannot pack {}: {problem}", display_bytes(&entry.path));
        }
        self.structure
            .admit(&entry.path, entry.kind == Kind::Directory)
            .map_err(|problem| anyhow!("cannot pack {}: {problem}", display_bytes(&entry.path)))?;
        entry.encode(&mut self.header);
        let mut digest = blake3::Hasher::new();
        digest.update(&self.header);
        self.out.write_all(&self.header)?;
        match (entry.kind, content) {
            (Kind::File, Some(content)) => {
                copy_exact(content, entry.size, buffer, |chunk| {
                    digest.update(chunk);
                    self.out.write_all(chunk)
                })?;
            }
            (Kind::File, None) if entry.size != 0 => bail!("file entry without its content"),
            _ => {}
        }
        let digest = digest.finalize();
        self.out.write_all(digest.as_bytes())?;
        self.stream.update(digest.as_bytes());
        self.totals.entries += 1;
        self.totals.content_bytes += entry.size;
        Ok(())
    }

    /// Write the end record and finish the compressed frame.
    pub(crate) fn finish(mut self) -> Result<(W, Totals)> {
        self.structure.finish();
        let fields = end_fields(self.totals);
        self.stream.update(&fields);
        self.out.write_all(&fields)?;
        self.out.write_all(self.stream.finalize().as_bytes())?;
        let encoder = self.out.into_inner().map_err(|error| error.into_error())?;
        Ok((encoder.finish()?, self.totals))
    }
}

/// Pass exactly `size` bytes of `input` to `each`, then require the end of
/// `input`. A read shorter than requested is taken as the end, as it is for
/// a regular file, which saves a read of every small file.
fn copy_exact(
    input: &mut dyn Read,
    size: u64,
    buffer: &mut [u8],
    mut each: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    let mut remaining = size;
    loop {
        let wanted = usize::try_from(remaining.saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        let count = match input.read(&mut buffer[..wanted]) {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if count as u64 > remaining || (count == 0 && remaining > 0) {
            return Err(Changed.into());
        }
        if count > 0 {
            each(&buffer[..count])?;
        }
        remaining -= count as u64;
        if remaining == 0 && count < wanted {
            return Ok(());
        }
    }
}

/// The pack's decompressed bytes, buffered for the parser.
enum Body {
    Plain(BufReader<Box<dyn Read>>),
    Zstd(BufReader<zstd::stream::read::Decoder<'static, BufReader<Box<dyn Read>>>>),
    Lz4(BufReader<Lz4Frame<BufReader<Box<dyn Read>>>>),
}

/// Decompresses one LZ4 frame, consuming exactly the frame's bytes from
/// `input`, so that whatever follows the frame stays in `input` to be
/// found. `lz4::Decoder` reads ahead into a buffer of its own, which can
/// hold, and then drop, bytes after the frame.
struct Lz4Frame<R: BufRead> {
    context: Lz4Context,
    input: R,
    complete: bool,
}

struct Lz4Context(lz4::liblz4::LZ4FDecompressionContext);

impl Drop for Lz4Context {
    fn drop(&mut self) {
        // SAFETY: the context was created in `Lz4Frame::new` and is freed
        // once.
        unsafe { lz4::liblz4::LZ4F_freeDecompressionContext(self.0) };
    }
}

impl<R: BufRead> Lz4Frame<R> {
    fn new(input: R) -> io::Result<Self> {
        let mut context = Lz4Context(lz4::liblz4::LZ4FDecompressionContext(std::ptr::null_mut()));
        // SAFETY: the call initializes the context, which `Lz4Context`
        // frees, as it frees a null one, whatever the call returns.
        let code = unsafe {
            lz4::liblz4::LZ4F_createDecompressionContext(&mut context.0, lz4::liblz4::LZ4F_VERSION)
        };
        lz4_result(code)?;
        Ok(Self {
            context,
            input,
            complete: false,
        })
    }

    /// The input after the frame, once the frame is complete.
    fn finish(self) -> Option<R> {
        self.complete.then_some(self.input)
    }
}

fn lz4_result(code: usize) -> io::Result<usize> {
    // SAFETY: both functions only inspect the code.
    unsafe {
        if lz4::liblz4::LZ4F_isError(code) != 0 {
            let name = std::ffi::CStr::from_ptr(lz4::liblz4::LZ4F_getErrorName(code));
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("LZ4 error: {}", name.to_string_lossy()),
            ));
        }
    }
    Ok(code)
}

impl<R: BufRead> Read for Lz4Frame<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.complete || output.is_empty() {
            return Ok(0);
        }
        loop {
            let input = self.input.fill_buf()?;
            let ended = input.is_empty();
            let mut read = input.len();
            let mut written = output.len();
            // SAFETY: the sizes describe the two buffers, and LZ4F reports
            // how much of each it used.
            let hint = lz4_result(unsafe {
                lz4::liblz4::LZ4F_decompress(
                    self.context.0,
                    output.as_mut_ptr(),
                    &mut written,
                    input.as_ptr(),
                    &mut read,
                    std::ptr::null(),
                )
            })?;
            self.input.consume(read);
            self.complete = hint == 0;
            if written > 0 || self.complete {
                return Ok(written);
            }
            if ended {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the LZ4 decoder stopped making progress",
                ));
            }
        }
    }
}

impl Read for Body {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(input) => input.read(buffer),
            Self::Zstd(input) => input.read(buffer),
            Self::Lz4(input) => input.read(buffer),
        }
    }
}

const TRAILING: &str = "the pack has data after its end";

impl Body {
    /// After the end record: require the end of the decompressed stream, a
    /// complete compressed frame, and nothing after it.
    fn finish(self) -> Result<()> {
        fn at_end(input: &mut impl BufRead) -> Result<()> {
            let empty = loop {
                match input.fill_buf() {
                    Ok(buffer) => break buffer.is_empty(),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(read_error(error)),
                }
            };
            if empty {
                Ok(())
            } else {
                bail!(TRAILING)
            }
        }
        match self {
            Self::Plain(mut input) => at_end(&mut input),
            Self::Zstd(mut input) => {
                at_end(&mut input)?;
                at_end(&mut input.into_inner().finish())
            }
            Self::Lz4(mut input) => {
                at_end(&mut input)?;
                let Some(mut raw) = input.into_inner().finish() else {
                    bail!(TRUNCATED);
                };
                at_end(&mut raw)
            }
        }
    }
}

const TRUNCATED: &str = "the pack is truncated";

fn read_error(error: io::Error) -> anyhow::Error {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        anyhow!(TRUNCATED)
    } else {
        anyhow::Error::new(error).context("cannot read the pack")
    }
}

/// What `PackReader::next` found.
pub(crate) enum Next {
    /// An entry, and how many open directories it closes. A file's content
    /// follows; read it with `read_content`, then call `finish_entry`.
    Entry { entry: Entry, closed: usize },
    /// The end of a complete, intact pack, and the directories still open.
    End { closed: usize, totals: Totals },
}

/// Reads a pack, checking its structure as it goes. Callers act on an entry
/// only after `finish_entry` has checked its digest.
pub(crate) struct PackReader {
    body: Option<Body>,
    stream: blake3::Hasher,
    /// The open entry's digest so far, path and size.
    entry: Option<(blake3::Hasher, Vec<u8>, u64)>,
    remaining: u64,
    header: Vec<u8>,
    structure: Structure,
    totals: Totals,
}

impl PackReader {
    pub(crate) fn new(input: Box<dyn Read>) -> Result<Self> {
        let mut input = BufReader::with_capacity(IO_BUFFER, input);
        let mut prelude = [0; PRELUDE_LEN];
        input.read_exact(&mut prelude).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                anyhow!("this is not a syq pack: it is too short")
            } else {
                read_error(error)
            }
        })?;
        if &prelude[..7] != MAGIC {
            bail!("this is not a syq pack");
        }
        if prelude[7] != VERSION {
            bail!(
                "this pack uses format version {}, which this syq cannot read",
                prelude[7]
            );
        }
        let compression = Compression::from_code(prelude[8])
            .ok_or_else(|| anyhow!("this pack uses unknown compression {}", prelude[8]))?;
        if prelude[9..] != [0; 3] {
            bail!("this pack sets reserved prelude bytes");
        }
        let body = match compression {
            Compression::None => Body::Plain(input),
            Compression::Zstd => {
                let mut decoder = zstd::stream::read::Decoder::with_buffer(input)?.single_frame();
                decoder.window_log_max(ZSTD_WINDOW_LOG_MAX)?;
                Body::Zstd(BufReader::with_capacity(IO_BUFFER, decoder))
            }
            Compression::Lz4 => {
                Body::Lz4(BufReader::with_capacity(IO_BUFFER, Lz4Frame::new(input)?))
            }
        };
        let mut stream = blake3::Hasher::new();
        stream.update(&prelude);
        Ok(Self {
            body: Some(body),
            stream,
            entry: None,
            remaining: 0,
            header: Vec::with_capacity(FIXED_HEADER + 64),
            structure: Structure::default(),
            totals: Totals::default(),
        })
    }

    fn body(&mut self) -> &mut Body {
        self.body.as_mut().expect("the pack was read to its end")
    }

    fn exact(&mut self, buffer: &mut [u8]) -> Result<()> {
        self.body().read_exact(buffer).map_err(read_error)
    }

    pub(crate) fn next(&mut self) -> Result<Next> {
        assert!(self.entry.is_none(), "the previous entry was not finished");
        let mut tag = [0];
        self.exact(&mut tag)?;
        match tag[0] {
            ENTRY_TAG => {}
            END_TAG => return self.end(),
            tag => bail!("the pack is damaged: unknown record type {tag}"),
        }
        let mut length = [0; 4];
        self.exact(&mut length)?;
        let header_len = u32::from_le_bytes(length) as usize;
        if !(FIXED_HEADER..=MAX_HEADER).contains(&header_len) {
            bail!("the pack is damaged: an entry header claims {header_len} bytes");
        }
        let mut header = std::mem::take(&mut self.header);
        header.resize(header_len, 0);
        self.exact(&mut header)?;
        let entry =
            Entry::decode(&header).map_err(|problem| anyhow!("the pack is damaged: {problem}"));
        let mut digest = blake3::Hasher::new();
        digest.update(&tag);
        digest.update(&length);
        digest.update(&header);
        self.header = header;
        let entry = entry?;
        let name = || display_bytes(&entry.path);
        if let Some(problem) = entry.problem() {
            bail!(
                "the pack has an unsafe or invalid entry {}: {problem}",
                name()
            );
        }
        let closed = self
            .structure
            .admit(&entry.path, entry.kind == Kind::Directory)
            .map_err(|problem| anyhow!("the pack has an invalid entry {}: {problem}", name()))?;
        self.remaining = entry.size;
        self.entry = Some((digest, entry.path.clone(), entry.size));
        Ok(Next::Entry { entry, closed })
    }

    /// Read the current file's content into `buffer`, returning 0 once it
    /// has all been read.
    pub(crate) fn read_content(&mut self, buffer: &mut [u8]) -> Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let wanted = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        let count = loop {
            match self.body().read(&mut buffer[..wanted]) {
                Ok(0) => bail!(TRUNCATED),
                Ok(count) => break count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(read_error(error)),
            }
        };
        let (digest, _, _) = self.entry.as_mut().expect("an entry is open");
        digest.update(&buffer[..count]);
        self.remaining -= count as u64;
        Ok(count)
    }

    /// Read the rest of the current entry's content, and check its digest.
    pub(crate) fn finish_entry(&mut self, buffer: &mut [u8]) -> Result<()> {
        while self.read_content(buffer)? > 0 {}
        let mut recorded = [0; DIGEST_LEN];
        self.exact(&mut recorded)?;
        let (digest, path, size) = self.entry.take().expect("an entry is open");
        let digest = digest.finalize();
        if digest.as_bytes() != &recorded {
            bail!(
                "the pack is damaged: entry {} does not match its digest",
                display_bytes(&path)
            );
        }
        self.stream.update(&recorded);
        self.totals.entries += 1;
        self.totals.content_bytes += size;
        Ok(())
    }

    fn end(&mut self) -> Result<Next> {
        let mut fields = [0; 16];
        self.exact(&mut fields)?;
        let mut recorded = [0; DIGEST_LEN];
        self.exact(&mut recorded)?;
        let totals = Totals {
            entries: u64::from_le_bytes(fields[..8].try_into().unwrap()),
            content_bytes: u64::from_le_bytes(fields[8..].try_into().unwrap()),
        };
        let mut end = [END_TAG; 17];
        end[1..].copy_from_slice(&fields);
        self.stream.update(&end);
        if self.stream.finalize().as_bytes() != &recorded {
            bail!("the pack is damaged: its stream digest does not match");
        }
        if totals != self.totals {
            bail!("the pack is damaged: its end record does not match its entries");
        }
        self.body.take().expect("the end is read once").finish()?;
        Ok(Next::End {
            closed: self.structure.finish(),
            totals,
        })
    }
}

/// Packs written byte by byte, without the writer's checks, so that tests
/// can give readers anything a hostile or damaged pack could hold.
#[cfg(test)]
pub(crate) mod craft {
    use super::*;

    /// An entry record, tag through digest, with a digest that matches.
    pub(crate) fn record(entry: &Entry, content: &[u8]) -> Vec<u8> {
        let mut record = Vec::new();
        entry.encode(&mut record);
        record.extend_from_slice(content);
        let digest = blake3::hash(&record);
        record.extend_from_slice(digest.as_bytes());
        record
    }

    /// A pack of `records`, ended with `totals` and a matching stream
    /// digest, followed in its body by `extra`.
    pub(crate) fn pack(
        compression: Compression,
        records: &[Vec<u8>],
        totals: Totals,
        extra: &[u8],
    ) -> Vec<u8> {
        let prelude = prelude(compression);
        let mut stream = blake3::Hasher::new();
        stream.update(&prelude);
        let mut body = Vec::new();
        for record in records {
            body.extend_from_slice(record);
            stream.update(&record[record.len() - DIGEST_LEN..]);
        }
        let fields = end_fields(totals);
        stream.update(&fields);
        body.extend_from_slice(&fields);
        body.extend_from_slice(stream.finalize().as_bytes());
        body.extend_from_slice(extra);
        let mut pack = prelude.to_vec();
        pack.extend(compress(compression, &body));
        pack
    }

    pub(crate) fn compress(compression: Compression, body: &[u8]) -> Vec<u8> {
        match compression {
            Compression::None => body.to_vec(),
            Compression::Zstd => zstd::stream::encode_all(body, ZSTD_LEVEL).unwrap(),
            Compression::Lz4 => {
                let mut encoder = lz4::EncoderBuilder::new().build(Vec::new()).unwrap();
                encoder.write_all(body).unwrap();
                let (output, result) = encoder.finish();
                result.unwrap();
                output
            }
        }
    }

    pub(crate) fn prelude_for(compression: Compression) -> [u8; PRELUDE_LEN] {
        prelude(compression)
    }
}
