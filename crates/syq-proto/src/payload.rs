//! An incoming write or block reply owns its encoded frame, exposing only its
//! file bytes. This keeps queued messages independent without copying the
//! payload out of the frame. Locally produced payloads own their original Vec
//! directly.
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::io;
use std::ops::{Deref, DerefMut, Range};
use std::sync::{Arc, Mutex, Weak};

// Keep ordinary bulk frames, without letting an exceptional frame determine
// idle memory. One returned allocation per reader; queued writes remain owned.
pub const MIN_RECYCLED_FRAME: usize = 64 << 10;
pub const MAX_RECYCLED_FRAME: usize = 8 << 20;
type ReturnedFrame = Mutex<Option<Vec<u8>>>;

#[derive(Default)]
pub struct FramePool {
    returned: Option<Arc<ReturnedFrame>>,
}

impl FramePool {
    pub fn buffer(&mut self, len: usize, recycle: bool) -> FrameBuffer {
        if !recycle || !(MIN_RECYCLED_FRAME..=MAX_RECYCLED_FRAME).contains(&len) {
            self.clear();
            return vec![0; len].into();
        }
        let returned = self.returned.get_or_insert_with(Default::default);
        let mut bytes = returned.lock().unwrap().take().unwrap_or_default();
        if bytes.len() < len {
            bytes.reserve_exact(len - bytes.len());
            bytes.resize(len, 0);
        }
        FrameBuffer {
            bytes,
            len,
            returned: Arc::downgrade(returned),
        }
    }

    pub fn clear(&mut self) {
        // Outstanding writes hold Weak references, so neither their storage nor
        // a return slot keeps the reader alive after a phase change or failure.
        self.returned = None;
    }

    #[doc(hidden)]
    pub fn returned_slot(&self) -> Option<&Arc<Mutex<Option<Vec<u8>>>>> {
        self.returned.as_ref()
    }
}

/// Initialized storage travels with the request until its consumer releases it.
/// Only the current frame is visible, even when a reused allocation is longer.
pub struct FrameBuffer {
    bytes: Vec<u8>,
    len: usize,
    returned: Weak<ReturnedFrame>,
}

impl From<Vec<u8>> for FrameBuffer {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            len: bytes.len(),
            bytes,
            returned: Weak::new(),
        }
    }
}
impl Deref for FrameBuffer {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
impl DerefMut for FrameBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }
}
impl Drop for FrameBuffer {
    fn drop(&mut self) {
        if let Some(returned) = self.returned.upgrade() {
            let mut slot = returned.lock().unwrap();
            if slot.is_none() && self.bytes.capacity() <= MAX_RECYCLED_FRAME {
                *slot = Some(std::mem::take(&mut self.bytes));
            }
        }
    }
}
impl FrameBuffer {
    /// Prevent this buffer from returning its allocation to its originating pool.
    pub fn detach_pool(&mut self) {
        self.returned = Weak::new();
    }

    /// Return the checked byte range of a borrowed subslice inside this frame.
    pub fn locate_slice(&self, data: &[u8]) -> io::Result<Range<usize>> {
        let start = (data.as_ptr() as usize)
            .checked_sub(self.as_ptr() as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "payload outside frame"))?;
        let end = start
            .checked_add(data.len())
            .filter(|end| *end <= self.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "payload outside frame"))?;
        Ok(start..end)
    }

    fn into_vec(mut self) -> Vec<u8> {
        self.returned = Weak::new();
        let mut bytes = std::mem::take(&mut self.bytes);
        bytes.truncate(self.len);
        bytes
    }
}

pub struct Payload {
    storage: FrameBuffer,
    range: Range<usize>,
}

impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&**self, f)
    }
}

impl From<Vec<u8>> for Payload {
    fn from(storage: Vec<u8>) -> Self {
        let range = 0..storage.len();
        Self {
            storage: storage.into(),
            range,
        }
    }
}
impl Clone for Payload {
    fn clone(&self) -> Self {
        self.to_vec().into()
    }
}
impl Deref for Payload {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.storage[self.range.clone()]
    }
}
impl DerefMut for Payload {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.storage[self.range.clone()]
    }
}
impl PartialEq for Payload {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}
impl Eq for Payload {}
impl PartialEq<[u8]> for Payload {
    fn eq(&self, other: &[u8]) -> bool {
        &**self == other
    }
}
impl PartialEq<&[u8]> for Payload {
    fn eq(&self, other: &&[u8]) -> bool {
        &**self == *other
    }
}
impl<const N: usize> PartialEq<[u8; N]> for Payload {
    fn eq(&self, other: &[u8; N]) -> bool {
        &**self == other.as_slice()
    }
}
impl<const N: usize> PartialEq<&[u8; N]> for Payload {
    fn eq(&self, other: &&[u8; N]) -> bool {
        &**self == other.as_slice()
    }
}
impl PartialEq<Vec<u8>> for Payload {
    fn eq(&self, other: &Vec<u8>) -> bool {
        &**self == other.as_slice()
    }
}
impl Payload {
    /// Wrap a checked subrange of an owned [`FrameBuffer`].
    pub fn from_frame(storage: FrameBuffer, range: Range<usize>) -> Self {
        assert!(range.start <= range.end && range.end <= storage.len());
        Self { storage, range }
    }

    /// Allocation kept live while this payload is in the reply queue.
    pub fn retained_bytes(&self) -> usize {
        self.storage.bytes.capacity()
    }

    /// Outgoing buffers have offset zero, so returning them to the producer
    /// preserves their allocation. A forwarded received frame is compacted.
    pub fn into_vec(mut self) -> Vec<u8> {
        if self.range.start != 0 {
            self.storage.copy_within(self.range.clone(), 0);
        }
        self.storage.len = self.range.len();
        self.storage.into_vec()
    }

    /// Return the backing `Vec` when this payload owns an unpooled offset-zero
    /// allocation (locally read file bytes). A frame-sliced payload is dropped
    /// instead so its allocation returns straight to its `FramePool` without
    /// compacting bytes via `copy_within`.
    pub fn into_recyclable_vec(self) -> Option<Vec<u8>> {
        if self.range.start != 0 || self.storage.returned.strong_count() > 0 {
            return None;
        }
        Some(self.into_vec())
    }

    /// Shorten the visible payload slice in place without reallocating or
    /// detaching a pooled frame buffer.
    pub fn truncate(&mut self, len: usize) {
        if len < self.range.len() {
            self.range.end = self.range.start + len;
        }
    }

    #[doc(hidden)]
    pub fn storage_ptr(&self) -> *const u8 {
        self.storage.as_ptr()
    }

    #[doc(hidden)]
    pub fn storage_len(&self) -> usize {
        self.storage.bytes.len()
    }

    #[doc(hidden)]
    pub fn range_start(&self) -> usize {
        self.range.start
    }
}
impl serde_bytes::Serialize for Payload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self)
    }
}
impl<'de> serde_bytes::Deserialize<'de> for Payload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <Vec<u8> as serde_bytes::Deserialize>::deserialize(deserializer).map(Self::from)
    }
}

/// One allocated data run inside a `Response::SparseBlock` or
/// `Request::WriteSparseRange`, relative to the enclosing range's `off`.
/// Extents must be strictly ascending, non-overlapping, non-empty, and stay
/// within the enclosing `len`; gaps between extents represent logical zeros.
#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct SparseExtent {
    pub off: u32,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recycling_limits_and_outgoing_extraction_do_not_retain_extra_storage() {
        let mut pool = FramePool::default();
        drop(pool.buffer(MAX_RECYCLED_FRAME, true));
        assert_eq!(
            pool.returned
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .len(),
            MAX_RECYCLED_FRAME
        );
        let returned = Arc::downgrade(pool.returned.as_ref().unwrap());
        drop(pool.buffer(MAX_RECYCLED_FRAME + 1, true));
        assert!(returned.upgrade().is_none());
        assert!(pool.returned.is_none());
        drop(pool.buffer(MIN_RECYCLED_FRAME, true));
        drop(pool.buffer(MIN_RECYCLED_FRAME - 1, true));
        assert!(pool.returned.is_none());
        let buffer = pool.buffer(MIN_RECYCLED_FRAME, true);
        let ptr = buffer.as_ptr();
        let bytes = buffer.into_vec();
        assert_eq!(bytes.as_ptr(), ptr);
        assert!(pool.returned.as_ref().unwrap().lock().unwrap().is_none());
    }
}
