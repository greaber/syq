//! Shared accounting for decoded collection storage, whose size is not bounded
//! by the encoded frame length alone. Reservations travel with queued messages.
//! Flat file-payload buffers (`Block.data`, `SmallPut.data`, etc.) are bounded
//! separately by frame and queue limits. Path fields using `budgeted_bytes`
//! charge one byte per decoded byte against `MEMORY_LIMIT` before the copy.
//! A server also charges what decompression adds to a frame (`Expansion`).
use serde::de::{self, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::Deserialize;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

const BUDGETED_BYTES_MARKER: &str = "\0syq_budgeted_bytes";

fn decode_byte_buf<'de, D: de::Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    serde_bytes::ByteBuf::deserialize(deserializer).map(serde_bytes::ByteBuf::into_vec)
}

/// Serde adapter for `PathBytes` that decodes as a single byte buffer (like
/// `serde_bytes`) while signaling `Limited` to charge `bytes.len()` 1x against
/// the shared collection memory budget. Outside `Limited` it behaves
/// identically to `serde_bytes` / plain `Vec<u8>` on Postcard.
pub(crate) mod budgeted_bytes {
    use super::{decode_byte_buf, BUDGETED_BYTES_MARKER};
    use serde::de::Visitor;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::serialize(bytes, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct MarkerVisitor;
        impl<'de> Visitor<'de> for MarkerVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte buffer")
            }
            fn visit_newtype_struct<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                decode_byte_buf(deserializer)
            }
        }
        deserializer.deserialize_newtype_struct(BUDGETED_BYTES_MARKER, MarkerVisitor)
    }
}

/// Serde adapter for `Option<PathBytes>` pairing buffer decoding with 1x
/// `wire_budget` charging.
pub(crate) mod budgeted_opt_bytes {
    use serde::de::Visitor;
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(serde_bytes::Bytes::new(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        struct OptVisitor;
        impl<'de> Visitor<'de> for OptVisitor {
            type Value = Option<Vec<u8>>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an optional byte buffer")
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                super::budgeted_bytes::deserialize(deserializer).map(Some)
            }
        }
        deserializer.deserialize_option(OptVisitor)
    }
}

/// Serde adapter for `Vec<PathBytes>` keeping outer `LimitedSeq` element
/// budgeting while each element decodes via `budgeted_bytes` (1x byte charge).
pub(crate) mod budgeted_vec_bytes {
    use super::SerializeSeq;
    use serde::de::{DeserializeSeed, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(values: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(values.len()))?;
        for bytes in values {
            seq.serialize_element(serde_bytes::Bytes::new(bytes))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        struct BudgetedBytesSeed;
        impl<'de> DeserializeSeed<'de> for BudgetedBytesSeed {
            type Value = Vec<u8>;
            fn deserialize<D: Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                super::budgeted_bytes::deserialize(deserializer)
            }
        }
        struct VecVisitor;
        impl<'de> Visitor<'de> for VecVisitor {
            type Value = Vec<Vec<u8>>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a sequence of byte buffers")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(bytes) = seq.next_element_seed(BudgetedBytesSeed)? {
                    out.push(bytes);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_seq(VecVisitor)
    }
}

pub(crate) const MEMORY_LIMIT: usize = 512 << 20;
/// A message's first reservation: at least a decoded `Request` or
/// `Response` (a few hundred bytes, in a queue slot allocated with its
/// channel). A queued acknowledgment, matched range or data block, whose
/// data is not counted, costs the allowance this rather than a whole
/// granule. A message counted for more, such as one with four or more
/// digests or a file's metadata, reserves granules, as before.
const MESSAGE_RESERVATION: usize = 1 << 10;
/// Reservations beyond a message's first grow in granules, so that a large
/// collection updates the shared count once per granule, not per element.
const RESERVATION_GRANULE: usize = 64 << 10;
const _: () = assert!(std::mem::size_of::<crate::proto::Request>() <= MESSAGE_RESERVATION);
const _: () = assert!(std::mem::size_of::<crate::proto::Response>() <= MESSAGE_RESERVATION);
/// Decompressed bytes beyond the bytes that arrived, across the frames a
/// server's connections hold. Without it, a peer could make each queued
/// frame hold up to `MAX_FRAME` for a few bytes sent.
pub(crate) const EXPANSION_LIMIT: usize = 1 << 30;
/// How often a reader waiting for room checks whether its connection closed.
const EXPANSION_WAIT_CHECK: Duration = Duration::from_millis(50);

#[derive(Debug)]
pub(crate) struct ExpansionBudget {
    used: Mutex<usize>,
    freed: Condvar,
    limit: usize,
}

impl ExpansionBudget {
    pub(crate) fn shared() -> Arc<Self> {
        static BUDGET: OnceLock<Arc<ExpansionBudget>> = OnceLock::new();
        BUDGET
            .get_or_init(|| Arc::new(Self::with_limit(EXPANSION_LIMIT)))
            .clone()
    }

    pub(crate) fn with_limit(limit: usize) -> Self {
        Self {
            used: Mutex::new(0),
            freed: Condvar::new(),
            limit,
        }
    }
}

/// Room in the shared expansion allowance for one frame's decompressed bytes,
/// held with the decoded message (`Hold::keep`) until it is dropped.
#[derive(Debug)]
pub(crate) struct Expansion {
    budget: Arc<ExpansionBudget>,
    bytes: usize,
}

impl Expansion {
    /// Wait until `bytes` fit, rather than fail: frames already held are
    /// being served and free their room as they finish. A reservation always
    /// fits when nothing else is held, so one frame larger than the limit
    /// cannot wait forever. Give up once `closed` says the connection is
    /// closing or its peer has hung up.
    pub(crate) fn reserve(
        budget: &Arc<ExpansionBudget>,
        bytes: usize,
        closed: &dyn Fn() -> bool,
    ) -> io::Result<Self> {
        let budget = budget.clone();
        let mut used = budget.used.lock().unwrap();
        while *used > 0 && used.saturating_add(bytes) > budget.limit {
            if closed() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "connection closed while waiting for decompression memory",
                ));
            }
            used = budget
                .freed
                .wait_timeout(used, EXPANSION_WAIT_CHECK)
                .unwrap()
                .0;
        }
        *used += bytes;
        drop(used);
        Ok(Self { budget, bytes })
    }

    /// Keep only `bytes` of the reservation, once a frame's decoded size is
    /// known to need less than was reserved for it.
    pub(crate) fn shrink_to(&mut self, bytes: usize) {
        if bytes < self.bytes {
            *self.budget.used.lock().unwrap() -= self.bytes - bytes;
            self.bytes = bytes;
            self.budget.freed.notify_all();
        }
    }
}

/// What a reader charges what decompression adds to: the allowance, and
/// whether its connection is closing or its peer has hung up.
pub(crate) struct ExpansionCharge {
    pub(crate) budget: Arc<ExpansionBudget>,
    pub(crate) closed: Box<dyn Fn() -> bool + Send>,
}

impl Drop for Expansion {
    fn drop(&mut self) {
        if self.bytes > 0 {
            *self.budget.used.lock().unwrap() -= self.bytes;
            self.budget.freed.notify_all();
        }
    }
}

#[derive(Debug)]
struct Budget {
    used: AtomicUsize,
    limit: usize,
}

#[derive(Debug)]
pub(crate) struct Hold {
    budget: Arc<Budget>,
    used: usize,
    reserved: usize,
    exhausted: bool,
    expansion: Option<Expansion>,
}

impl Hold {
    pub(crate) fn new() -> Self {
        static BUDGET: OnceLock<Arc<Budget>> = OnceLock::new();
        Self {
            budget: BUDGET
                .get_or_init(|| {
                    Arc::new(Budget {
                        used: AtomicUsize::new(0),
                        limit: MEMORY_LIMIT,
                    })
                })
                .clone(),
            used: 0,
            reserved: 0,
            exhausted: false,
            expansion: None,
        }
    }

    /// Keep a frame's decompression reservation until the message is dropped.
    pub(crate) fn keep(&mut self, expansion: Expansion) {
        self.expansion = Some(expansion);
    }

    /// Release the decompression reservation while keeping the message: for
    /// a request whose handling outlives what decompression produced.
    pub(crate) fn release_expansion(&mut self) {
        self.expansion = None;
    }

    #[cfg(test)]
    pub(crate) fn expansion_bytes(&self) -> Option<usize> {
        self.expansion.as_ref().map(|expansion| expansion.bytes)
    }

    pub(crate) fn grow(&mut self, bytes: usize) -> io::Result<()> {
        let result = self.try_grow(bytes);
        self.exhausted |= result.is_err();
        result
    }

    fn try_grow(&mut self, bytes: usize) -> io::Result<()> {
        let exhausted = || {
            io::Error::other(
                "decoded collection memory budget exhausted; reduce connections or pipeline depth",
            )
        };
        let used = self.used.checked_add(bytes).ok_or_else(exhausted)?;
        if used > self.reserved {
            let wanted = if used <= MESSAGE_RESERVATION {
                MESSAGE_RESERVATION
            } else {
                used.checked_add(RESERVATION_GRANULE - 1)
                    .ok_or_else(exhausted)?
                    / RESERVATION_GRANULE
                    * RESERVATION_GRANULE
            };
            let extra = wanted - self.reserved;
            self.budget
                .used
                .fetch_update(Relaxed, Relaxed, |current| {
                    current
                        .checked_add(extra)
                        .filter(|total| *total <= self.budget.limit)
                })
                .map_err(|_| exhausted())?;
            self.reserved = wanted;
        }
        self.used = used;
        Ok(())
    }

    fn charge<E: de::Error>(&mut self, bytes: usize) -> Result<(), E> {
        self.grow(bytes).map_err(E::custom)
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.reserved, Relaxed);
    }
}

#[derive(Debug)]
pub(crate) struct Budgeted<T> {
    pub(crate) value: T,
    pub(crate) hold: Hold,
}
impl<T> Budgeted<T> {
    #[cfg(test)]
    pub(crate) fn into_inner(self) -> T {
        self.value
    }
    pub(crate) fn into_parts(self) -> (T, Hold) {
        (self.value, self.hold)
    }
}

// Postcard's sequence length comes from the peer. Hide size hints to prevent
// eager Vec/HashMap allocation, then charge conservative capacity before each
// element. Eight times element size covers Vec growth (including its minimum
// capacity) and map buckets. Byte buffers opt in to a separate charge via
// `budgeted_bytes` so file payloads do not compete for this allowance.
// This is deliberately an upper bound, not an allocator/RSS measurement.
struct Limited<'a, D> {
    inner: D,
    hold: &'a mut Hold,
}
struct LimitedVisitor<'a, V> {
    inner: V,
    hold: &'a mut Hold,
}
struct LimitedSeed<'a, S> {
    inner: S,
    hold: &'a mut Hold,
}
struct LimitedSeq<'a, S> {
    inner: S,
    hold: &'a mut Hold,
}
/// Fixed-size tuple/array sequence adapter: its inline storage was already
/// counted by the enclosing struct or collection, so element slots are not
/// charged again while nested variable-length collections remain budgeted.
struct LimitedTupleVisitor<'a, V> {
    inner: V,
    hold: &'a mut Hold,
}
struct LimitedTupleSeq<'a, S> {
    inner: S,
    hold: &'a mut Hold,
}
struct LimitedMap<'a, M> {
    inner: M,
    hold: &'a mut Hold,
}
struct LimitedEnum<'a, E> {
    inner: E,
    hold: &'a mut Hold,
}
struct LimitedVariant<'a, V> {
    inner: V,
    hold: &'a mut Hold,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for LimitedSeed<'_, S> {
    type Value = S::Value;
    fn deserialize<D: de::Deserializer<'de>>(self, inner: D) -> Result<Self::Value, D::Error> {
        self.inner.deserialize(Limited {
            inner,
            hold: self.hold,
        })
    }
}
impl<'de, S: SeqAccess<'de>> SeqAccess<'de> for LimitedSeq<'_, S> {
    type Error = S::Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        self.hold
            .charge::<Self::Error>(std::mem::size_of::<T::Value>().max(1).saturating_mul(8))?;
        self.inner.next_element_seed(LimitedSeed {
            inner: seed,
            hold: self.hold,
        })
    }
    fn size_hint(&self) -> Option<usize> {
        None
    }
}
impl<'de, S: SeqAccess<'de>> SeqAccess<'de> for LimitedTupleSeq<'_, S> {
    type Error = S::Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        self.inner.next_element_seed(LimitedSeed {
            inner: seed,
            hold: self.hold,
        })
    }
    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}
impl<'de, V: Visitor<'de>> Visitor<'de> for LimitedTupleVisitor<'_, V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.expecting(f)
    }
    fn visit_seq<S: SeqAccess<'de>>(self, inner: S) -> Result<Self::Value, S::Error> {
        self.inner.visit_seq(LimitedTupleSeq {
            inner,
            hold: self.hold,
        })
    }
}
impl<'de, M: MapAccess<'de>> MapAccess<'de> for LimitedMap<'_, M> {
    type Error = M::Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        self.hold
            .charge::<Self::Error>(std::mem::size_of::<K::Value>().max(1).saturating_mul(8))?;
        self.inner.next_key_seed(LimitedSeed {
            inner: seed,
            hold: self.hold,
        })
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        self.hold
            .charge::<Self::Error>(std::mem::size_of::<V::Value>().max(1).saturating_mul(8))?;
        self.inner.next_value_seed(LimitedSeed {
            inner: seed,
            hold: self.hold,
        })
    }
    fn size_hint(&self) -> Option<usize> {
        None
    }
}
impl<'a, 'de, E: EnumAccess<'de>> EnumAccess<'de> for LimitedEnum<'a, E> {
    type Error = E::Error;
    type Variant = LimitedVariant<'a, E::Variant>;
    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let (value, inner) = self.inner.variant_seed(LimitedSeed {
            inner: seed,
            hold: self.hold,
        })?;
        Ok((
            value,
            LimitedVariant {
                inner,
                hold: self.hold,
            },
        ))
    }
}
impl<'de, V: VariantAccess<'de>> VariantAccess<'de> for LimitedVariant<'_, V> {
    type Error = V::Error;
    fn unit_variant(self) -> Result<(), Self::Error> {
        self.inner.unit_variant()
    }
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        self.inner.newtype_variant_seed(LimitedSeed {
            inner: seed,
            hold: self.hold,
        })
    }
    fn tuple_variant<T: Visitor<'de>>(
        self,
        len: usize,
        visitor: T,
    ) -> Result<T::Value, Self::Error> {
        self.inner.tuple_variant(
            len,
            LimitedVisitor {
                inner: visitor,
                hold: self.hold,
            },
        )
    }
    fn struct_variant<T: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: T,
    ) -> Result<T::Value, Self::Error> {
        self.inner.struct_variant(
            fields,
            LimitedVisitor {
                inner: visitor,
                hold: self.hold,
            },
        )
    }
}

macro_rules! scalar_visits {
    ($($method:ident: $ty:ty),* $(,)?) => {$(
        fn $method<E: de::Error>(self, value: $ty) -> Result<Self::Value, E> { self.inner.$method(value) }
    )*};
}
impl<'de, V: Visitor<'de>> Visitor<'de> for LimitedVisitor<'_, V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.inner.expecting(f)
    }
    scalar_visits! { visit_bool: bool, visit_i8: i8, visit_i16: i16, visit_i32: i32, visit_i64: i64,
    visit_i128: i128, visit_u8: u8, visit_u16: u16, visit_u32: u32, visit_u64: u64,
    visit_u128: u128, visit_f32: f32, visit_f64: f64, visit_char: char }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_unit()
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_none()
    }
    fn visit_some<D: de::Deserializer<'de>>(self, inner: D) -> Result<Self::Value, D::Error> {
        self.inner.visit_some(Limited {
            inner,
            hold: self.hold,
        })
    }
    fn visit_newtype_struct<D: de::Deserializer<'de>>(
        self,
        inner: D,
    ) -> Result<Self::Value, D::Error> {
        self.inner.visit_newtype_struct(Limited {
            inner,
            hold: self.hold,
        })
    }
    fn visit_seq<S: SeqAccess<'de>>(self, inner: S) -> Result<Self::Value, S::Error> {
        self.inner.visit_seq(LimitedSeq {
            inner,
            hold: self.hold,
        })
    }
    fn visit_map<M: MapAccess<'de>>(self, inner: M) -> Result<Self::Value, M::Error> {
        self.inner.visit_map(LimitedMap {
            inner,
            hold: self.hold,
        })
    }
    fn visit_enum<E: EnumAccess<'de>>(self, inner: E) -> Result<Self::Value, E::Error> {
        self.inner.visit_enum(LimitedEnum {
            inner,
            hold: self.hold,
        })
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.inner.visit_str(value)
    }
    fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
        self.inner.visit_borrowed_str(value)
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        self.inner.visit_string(value)
    }
    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
        self.inner.visit_bytes(value)
    }
    fn visit_borrowed_bytes<E: de::Error>(self, value: &'de [u8]) -> Result<Self::Value, E> {
        self.inner.visit_borrowed_bytes(value)
    }
    fn visit_byte_buf<E: de::Error>(self, value: Vec<u8>) -> Result<Self::Value, E> {
        self.inner.visit_byte_buf(value)
    }
}

// Postcard gives its byte buffer visitor a slice of the frame. Reserve its
// size before letting the adapter copy it into an owned ByteBuf.
struct BudgetedBytesVisitor<'a, V> {
    inner: V,
    hold: &'a mut Hold,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for BudgetedBytesVisitor<'_, V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.expecting(f)
    }
    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
        self.hold.charge::<E>(bytes.len())?;
        self.inner
            .visit_newtype_struct(de::value::BytesDeserializer::new(bytes))
    }
}

macro_rules! forward_deserializers {
    ($($method:ident),* $(,)?) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            self.inner.$method(LimitedVisitor { inner: visitor, hold: self.hold })
        }
    )*};
}
impl<'de, D: de::Deserializer<'de>> de::Deserializer<'de> for Limited<'_, D> {
    type Error = D::Error;
    forward_deserializers! { deserialize_any, deserialize_bool, deserialize_i8, deserialize_i16,
    deserialize_i32, deserialize_i64, deserialize_i128, deserialize_u8, deserialize_u16,
    deserialize_u32, deserialize_u64, deserialize_u128, deserialize_f32, deserialize_f64,
    deserialize_char, deserialize_str, deserialize_string, deserialize_bytes, deserialize_byte_buf,
    deserialize_option, deserialize_unit, deserialize_seq, deserialize_map, deserialize_identifier,
    deserialize_ignored_any }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_unit_struct(
            name,
            LimitedVisitor {
                inner: visitor,
                hold: self.hold,
            },
        )
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        if name == BUDGETED_BYTES_MARKER {
            return self.inner.deserialize_byte_buf(BudgetedBytesVisitor {
                inner: visitor,
                hold: self.hold,
            });
        }
        self.inner.deserialize_newtype_struct(
            name,
            LimitedVisitor {
                inner: visitor,
                hold: self.hold,
            },
        )
    }
    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple(
            len,
            LimitedTupleVisitor {
                inner: visitor,
                hold: self.hold,
            },
        )
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple_struct(
            name,
            len,
            LimitedTupleVisitor {
                inner: visitor,
                hold: self.hold,
            },
        )
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_struct(
            name,
            fields,
            LimitedVisitor {
                inner: visitor,
                hold: self.hold,
            },
        )
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_enum(
            name,
            variants,
            LimitedVisitor {
                inner: visitor,
                hold: self.hold,
            },
        )
    }
    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

pub(crate) fn decode<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> io::Result<Budgeted<T>> {
    decode_with_hold(bytes, Hold::new())
}

fn decode_with_hold<'de, T: Deserialize<'de>>(
    bytes: &'de [u8],
    mut hold: Hold,
) -> io::Result<Budgeted<T>> {
    hold.grow(std::mem::size_of::<T>())?;
    let mut decoder = postcard::Deserializer::from_bytes(bytes);
    let value = T::deserialize(Limited {
        inner: &mut decoder,
        hold: &mut hold,
    })
    .map_err(|error| {
        if hold.exhausted {
            io::Error::other(
                "decoded collection memory budget exhausted; reduce connections or pipeline depth",
            )
        } else {
            io::Error::new(io::ErrorKind::InvalidData, error)
        }
    })?;
    Ok(Budgeted { value, hold })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hold(budget: &Arc<Budget>) -> Hold {
        Hold {
            budget: budget.clone(),
            used: 0,
            reserved: 0,
            exhausted: false,
            expansion: None,
        }
    }
    fn budget() -> Arc<Budget> {
        Arc::new(Budget {
            used: AtomicUsize::new(0),
            limit: RESERVATION_GRANULE,
        })
    }

    #[test]
    fn queued_values_share_the_budget_and_release_it_on_drop() {
        let shared = budget();
        let bytes = postcard::to_stdvec(&vec!["payload".to_string(); 16]).unwrap();
        let value = decode_with_hold::<Vec<String>>(&bytes, hold(&shared)).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        tx.send(value).unwrap();
        assert!(decode_with_hold::<Vec<String>>(&bytes, hold(&shared)).is_err());
        assert_eq!(shared.used.load(Relaxed), RESERVATION_GRANULE);
        let (value, reservation) = rx.recv().unwrap().into_parts();
        assert_eq!(value.len(), 16);
        assert!(hold(&shared).grow(1).is_err());
        drop(value);
        drop(reservation);
        assert_eq!(shared.used.load(Relaxed), 0);
        assert!(decode_with_hold::<Vec<String>>(&bytes, hold(&shared)).is_ok());
    }

    #[test]
    fn tiny_payload_cannot_expand_an_unbounded_collection() {
        // Vec<()> has no element bytes in postcard. The hostile count must
        // still consume budget, without trusting Vec's allocation hint.
        let bytes = postcard::to_stdvec(&vec![(); 1_000_000]).unwrap();
        assert!(bytes.len() < 8);
        let shared = budget();
        let error = decode_with_hold::<Vec<()>>(&bytes, hold(&shared)).unwrap_err();
        assert!(error.to_string().contains("memory budget exhausted"));
        assert_eq!(shared.used.load(Relaxed), 0);
    }

    #[test]
    fn bounded_bulk_bytes_do_not_consume_collection_allowance() {
        let shared = budget();
        use crate::proto::Response;

        let decode_block = |data: Vec<u8>| {
            let block = Response::Block {
                off: 0,
                hash: [0; 32],
                data: data.into(),
            };
            let bytes = postcard::to_stdvec(&block).unwrap();
            decode_with_hold::<Response>(&bytes, hold(&shared)).unwrap()
        };
        let empty_charge = decode_block(Vec::new()).hold.used;
        let decoded = decode_block(vec![7; 8 << 20]);
        assert!(matches!(decoded.value, Response::Block { data, .. } if data.len() == 8 << 20));
        assert_eq!(decoded.hold.used, empty_charge);
        assert_eq!(shared.used.load(Relaxed), MESSAGE_RESERVATION);
    }

    #[test]
    fn small_put_charges_the_path_and_leaves_file_bytes_to_the_queue_limit() {
        use crate::proto::{Meta, ScannedDestination, SmallPut, TargetCondition};

        let shared = budget();
        let mut put = SmallPut {
            path: Vec::new(),
            copy_id: [0; 16],
            data: Vec::new(),
            hash: Default::default(),
            meta: Meta::default(),
            flags: 0,
            inplace: false,
            condition: TargetCondition::Any,
            replaces: false,
            scanned: ScannedDestination::Unknown,
        };
        let decode_put = |put: &SmallPut| {
            let bytes = postcard::to_stdvec(put).unwrap();
            decode_with_hold::<SmallPut>(&bytes, hold(&shared)).unwrap()
        };
        let empty_charge = decode_put(&put).hold.used;
        put.path = b"dir/file".to_vec();
        put.data = vec![7; 2 * RESERVATION_GRANULE];
        let decoded = decode_put(&put);
        assert_eq!(decoded.value.path, put.path);
        assert_eq!(decoded.value.data, put.data);
        assert_eq!(decoded.hold.used, empty_charge + put.path.len());
    }

    #[test]
    fn every_reply_queue_of_many_workers_fits_the_allowance() {
        // Each of 64 workers' two connections queues up to 256 replies, such
        // as a stream's pieces read from its source and their
        // acknowledgments, or a comparison's matched ranges: 32,768 queued
        // replies, each holding a few hundred bytes. Each reserves what it
        // holds, not a 64 KiB granule, which would have used up the
        // allowance at 8,192.
        use crate::proto::Response;
        let replies = [
            Response::Ok,
            Response::Block {
                off: 0,
                hash: Default::default(),
                data: vec![7; 16].into(),
            },
            Response::RangeMatched {
                off: 0,
                len: 1 << 16,
            },
        ]
        .map(|reply| postcard::to_stdvec(&reply).unwrap());
        let shared = Arc::new(Budget {
            used: AtomicUsize::new(0),
            limit: MEMORY_LIMIT,
        });
        let queued = 64 * 2 * crate::transfer_tuning::COMPARE_REQUESTS;
        let held: Vec<_> = (0..queued)
            .map(|n| decode_with_hold::<Response>(&replies[n % replies.len()], hold(&shared)))
            .collect::<io::Result<_>>()
            .unwrap();
        assert_eq!(shared.used.load(Relaxed), queued * MESSAGE_RESERVATION);
        drop(held);
        assert_eq!(shared.used.load(Relaxed), 0);
    }

    #[test]
    fn a_reply_counted_for_more_reserves_no_more_than_a_granule() {
        // A patch's result, a file's metadata or four digests are counted
        // for more than a first reservation; they reserve no more than one
        // granule, as before.
        use crate::proto::{Response, SmallPatched};
        let shared = Arc::new(Budget {
            used: AtomicUsize::new(0),
            limit: MEMORY_LIMIT,
        });
        let counted = [
            Response::PatchedBatch(vec![Ok(SmallPatched {
                kept: false,
                identity: None,
                replaced: None,
            })]),
            Response::Stats(vec![None]),
            Response::Hashes(vec![Default::default(); 4]),
        ];
        for reply in counted {
            let bytes = postcard::to_stdvec(&reply).unwrap();
            let held = decode_with_hold::<Response>(&bytes, hold(&shared)).unwrap();
            let reserved = shared.used.load(Relaxed);
            assert!(
                held.hold.used > MESSAGE_RESERVATION && reserved <= RESERVATION_GRANULE,
                "{reply:?}: {reserved}"
            );
            drop(held);
        }
    }

    #[test]
    fn fixed_arrays_are_not_double_charged_in_collection_budget() {
        use crate::proto::Response;
        let shared = budget();
        let digest = [7u8; 32];
        let bytes = postcard::to_stdvec(&digest).unwrap();
        let held = decode_with_hold::<[u8; 32]>(&bytes, hold(&shared)).unwrap();
        assert_eq!(held.value, digest);
        assert_eq!(held.hold.used, digest.len());

        // 4,096 digests charge 4,096 * 32 * 8 = 1 MiB (plus the Response header)
        // rather than 2 MiB from double-charging each inner u8 element.
        let tight = Arc::new(Budget {
            used: AtomicUsize::new(0),
            limit: (1 << 20) + RESERVATION_GRANULE,
        });
        let many = postcard::to_stdvec(&Response::Hashes(vec![[0u8; 32]; 4_096])).unwrap();
        let held = decode_with_hold::<Response>(&many, hold(&tight)).unwrap();
        assert!(matches!(held.value, Response::Hashes(ref h) if h.len() == 4_096));
        assert_eq!(
            held.hold.used,
            std::mem::size_of::<Response>() + (4_096 + 1) * 32 * 8
        );
        drop(held);
        assert_eq!(tight.used.load(Relaxed), 0);
    }

    #[test]
    fn variable_collection_inside_tuple_remains_budgeted() {
        #[derive(Debug, serde::Serialize, serde::Deserialize)]
        struct TupleWrapper(u32, Vec<u64>);

        let shared = budget();
        let tuple_bytes = postcard::to_stdvec(&(7u32, vec![1u64; 4_096])).unwrap();
        let err = decode_with_hold::<(u32, Vec<u64>)>(&tuple_bytes, hold(&shared)).unwrap_err();
        assert!(err.to_string().contains("memory budget exhausted"));
        assert_eq!(shared.used.load(Relaxed), 0);

        let struct_bytes = postcard::to_stdvec(&TupleWrapper(7, vec![1u64; 4_096])).unwrap();
        let err = decode_with_hold::<TupleWrapper>(&struct_bytes, hold(&shared)).unwrap_err();
        assert!(err.to_string().contains("memory budget exhausted"));
        assert_eq!(shared.used.load(Relaxed), 0);
    }

    #[test]
    fn path_adapters_preserve_legacy_postcard_bytes_and_charge_exact_lengths() {
        use crate::proto::PathBytes;
        use serde::Serialize;

        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Single(#[serde(with = "budgeted_bytes")] PathBytes);
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Optional(#[serde(with = "budgeted_opt_bytes")] Option<PathBytes>);
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct List(#[serde(with = "budgeted_vec_bytes")] Vec<PathBytes>);

        fn check<T>(value: T, legacy: &impl Serialize, charge: usize)
        where
            T: for<'de> Deserialize<'de> + Serialize + PartialEq + fmt::Debug,
        {
            let bytes = postcard::to_stdvec(legacy).unwrap();
            assert_eq!(postcard::to_stdvec(&value).unwrap(), bytes);
            assert_eq!(postcard::from_bytes::<T>(&bytes).unwrap(), value);

            let shared = budget();
            let decoded = decode_with_hold::<T>(&bytes, hold(&shared)).unwrap();
            assert_eq!(decoded.value, value);
            assert_eq!(decoded.hold.used, std::mem::size_of::<T>() + charge);
            drop(decoded);
            assert_eq!(shared.used.load(Relaxed), 0);
        }

        // Each nonempty case fits as a flat buffer, but would exceed the
        // budget if the per-element sequence adapter decoded its bytes.
        let path = vec![0xff; RESERVATION_GRANULE / 4];
        check(Single(path.clone()), &path, path.len());
        check(Optional(Some(path.clone())), &Some(&path), path.len());
        check(Optional(None), &None::<PathBytes>, 0);
        let paths = vec![path.clone(), Vec::new(), path];
        // LimitedSeq also charges the final probe for the end of the sequence.
        let list_slots = (paths.len() + 1) * 8 * std::mem::size_of::<PathBytes>();
        let path_bytes = paths.iter().map(Vec::len).sum::<usize>();
        check(List(paths.clone()), &paths, list_slots + path_bytes);
    }

    #[test]
    fn single_optional_and_list_paths_exhaust_the_budget() {
        use crate::proto::{Entry, Op, Request};

        fn check<T: for<'de> Deserialize<'de> + fmt::Debug>(bytes: &[u8]) {
            let shared = budget();
            let error = decode_with_hold::<T>(bytes, hold(&shared)).unwrap_err();
            assert!(error.to_string().contains("memory budget exhausted"));
            assert_eq!(shared.used.load(Relaxed), 0);
        }

        let long_path = vec![b'p'; RESERVATION_GRANULE];
        let op = Op::Remove {
            path: long_path.clone(),
        };
        check::<Op>(&postcard::to_stdvec(&op).unwrap());

        let entry = Entry {
            path: Vec::new(),
            kind: crate::proto::Kind::Symlink,
            size: 0,
            mtime: 0,
            mtime_nsec: 0,
            mode: 0o777,
            uid: 0,
            gid: 0,
            rdev: 0,
            dev: 0,
            ino: 0,
            nlink: 1,
            ctime: 0,
            ctime_nsec: 0,
            link: Some(long_path),
            atime: Default::default(),
            inode_metadata: None,
        };
        check::<Entry>(&postcard::to_stdvec(&entry).unwrap());

        let half = vec![b'p'; RESERVATION_GRANULE / 2];
        for paths in [vec![half.clone(), half], vec![Vec::new(); 10_000]] {
            let lookup = Request::PruneLookup { paths };
            check::<Request>(&postcard::to_stdvec(&lookup).unwrap());
        }
    }

    #[test]
    fn expansion_waits_for_room_and_gives_up_when_the_connection_closes() {
        let budget = Arc::new(ExpansionBudget::with_limit(100));
        let open = || false;
        let first = Expansion::reserve(&budget, 60, &open).unwrap();
        // More than the limit fits when nothing else is held.
        let alone = Arc::new(ExpansionBudget::with_limit(100));
        drop(Expansion::reserve(&alone, 150, &open).unwrap());
        assert_eq!(*alone.used.lock().unwrap(), 0);
        // A second frame waits until the first is released.
        let (tx, rx) = std::sync::mpsc::channel();
        let waiting = {
            let budget = budget.clone();
            std::thread::spawn(move || {
                let second = Expansion::reserve(&budget, 60, &|| false).unwrap();
                tx.send(()).unwrap();
                second
            })
        };
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        let mut hold = Hold::new();
        hold.keep(first);
        drop(hold);
        rx.recv_timeout(Duration::from_secs(10))
            .expect("released room was not handed on");
        let second = waiting.join().unwrap();
        assert_eq!(*budget.used.lock().unwrap(), 60);
        // A reader stops waiting once its connection has closed.
        let error = Expansion::reserve(&budget, 60, &|| true).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        // Shrinking a reservation hands the difference to a waiting reader.
        let mut second = second;
        let (tx, rx) = std::sync::mpsc::channel();
        let waiting = {
            let budget = budget.clone();
            std::thread::spawn(move || {
                let third = Expansion::reserve(&budget, 50, &|| false).unwrap();
                tx.send(()).unwrap();
                third
            })
        };
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        second.shrink_to(10);
        rx.recv_timeout(Duration::from_secs(10))
            .expect("shrunk room was not handed on");
        assert_eq!(*budget.used.lock().unwrap(), 60);
        drop(waiting.join().unwrap());
        drop(second);
        assert_eq!(*budget.used.lock().unwrap(), 0);
    }

    #[test]
    fn malformed_nested_values_release_their_reservations() {
        let mut bytes = postcard::to_stdvec(&vec![vec!["abc".to_string(); 4]; 8]).unwrap();
        bytes.pop();
        let shared = budget();
        assert!(decode_with_hold::<Vec<Vec<String>>>(&bytes, hold(&shared)).is_err());
        assert_eq!(shared.used.load(Relaxed), 0);
    }
}
