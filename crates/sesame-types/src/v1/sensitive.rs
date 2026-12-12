use serde::{Deserialize, Serialize};
use sesame_memory::v1::{ProtectedAlloc, ProtectedAllocError};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Sensitive byte buffer backed by page-aligned, guard-page-protected memory.
///
/// Used for secret values and key material in `Request` and `Reply`
/// variants. Backed by [`sesame_memory::v1::ProtectedAlloc`] which provides:
/// - Page-aligned mmap with guard pages (SIGSEGV on overflow)
/// - Pages that are never swapped
/// - Canary verification on drop
/// - Volatile zeroize before munmap
///
/// Its one constructor from bytes is fallible: the locked-memory limit
/// refuses an allocation it has no room for, and the holder fails its
/// operation on that. An empty value holds no memory, so the value of a
/// reply that carries none ([`SensitiveBytes::empty`]) is never refused.
///
/// `Serialize` writes a byte string. Deserialization uses a custom `Visitor` that copies directly
/// from the deserializer's input buffer into protected memory — no intermediate
/// heap `Vec<u8>` is created when the deserializer supports `visit_bytes`
/// (which postcard does for in-memory deserialization). If the deserializer
/// can only provide owned bytes (`visit_byte_buf`), the `Vec<u8>` is zeroized
/// immediately after copying into protected memory.
///
/// Not `Clone`: a secret has one holder. A second reader borrows it
/// (`as_bytes`) or is given it by move.
///
/// Debug output is redacted to prevent log exposure.
pub struct SensitiveBytes {
    /// The protected memory that holds the bytes; `None` for a value that
    /// holds none.
    inner: Option<ProtectedAlloc>,
    /// The length of the value, which is no more than `inner` holds.
    actual_len: usize,
}

impl SensitiveBytes {
    /// The value of no bytes. It holds no memory.
    #[must_use]
    pub const fn empty() -> Self {
        SensitiveBytes {
            inner: None,
            actual_len: 0,
        }
    }

    /// `data` copied directly into protected memory, with no intermediate
    /// heap allocation. Empty `data` is [`SensitiveBytes::empty`].
    ///
    /// # Errors
    ///
    /// The allocation's error: the locked-memory limit has no room for it
    /// ([`ProtectedAllocError::LockLimit`]), or the mapping cannot be made.
    pub fn try_from_slice(data: &[u8]) -> Result<Self, ProtectedAllocError> {
        if data.is_empty() {
            return Ok(Self::empty());
        }
        ProtectedAlloc::from_slice(data).map(|inner| SensitiveBytes {
            inner: Some(inner),
            actual_len: data.len(),
        })
    }

    /// Create a `SensitiveBytes` by taking ownership of a `ProtectedAlloc`,
    /// whose first `actual_len` bytes are the value.
    ///
    /// Zero-copy transfer from `SecureBytes` — no heap exposure. Use via:
    /// ```ignore
    /// let (alloc, len) = secure_bytes.into_protected_alloc();
    /// let sensitive = SensitiveBytes::from_protected(alloc, len);
    /// ```
    ///
    /// # Panics
    ///
    /// When `actual_len` is more than `alloc` holds.
    #[must_use]
    pub fn from_protected(alloc: ProtectedAlloc, actual_len: usize) -> Self {
        assert!(
            actual_len <= alloc.len(),
            "a value of {actual_len} bytes in an allocation of {}",
            alloc.len()
        );
        SensitiveBytes {
            inner: Some(alloc),
            actual_len,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner
            .as_ref()
            .map_or(&[], |inner| &inner.as_bytes()[..self.actual_len])
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.actual_len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.actual_len == 0
    }
}

/// Equal when the bytes are. The time taken depends on the lengths and not
/// on the position of the first differing byte.
impl PartialEq for SensitiveBytes {
    fn eq(&self, other: &Self) -> bool {
        let (ours, theirs) = (self.as_bytes(), other.as_bytes());
        // A length is not the secret. Every byte of equal lengths is read.
        ours.len() == theirs.len()
            && std::hint::black_box(
                ours.iter()
                    .zip(theirs)
                    .fold(0u8, |differing, (a, b)| differing | (a ^ b)),
            ) == 0
    }
}

impl Eq for SensitiveBytes {}

impl Serialize for SensitiveBytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // Serialize the actual bytes directly from protected memory.
        // postcard reads the slice without copying.
        serializer.serialize_bytes(self.as_bytes())
    }
}

/// Visitor for deserializing bytes directly into protected memory.
///
/// When the deserializer provides borrowed bytes (`visit_bytes`), the data
/// is copied directly from the input buffer into a `ProtectedAlloc` with no
/// heap allocation. This is the zero-copy path used by postcard for
/// in-memory deserialization.
///
/// When the deserializer provides owned bytes (`visit_byte_buf`), the
/// `Vec<u8>` is copied into protected memory and immediately zeroized.
/// This path handles deserializers that must allocate (e.g., streaming).
///
/// An allocation failure in any path is a decode error.
struct SensitiveBytesVisitor;

impl<'de> serde::de::Visitor<'de> for SensitiveBytesVisitor {
    type Value = SensitiveBytes;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a byte sequence")
    }

    /// Zero-copy path: deserializer provides a borrowed slice.
    /// postcard uses this for in-memory deserialization.
    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        SensitiveBytes::try_from_slice(v).map_err(E::custom)
    }

    /// Fallback path: deserializer provides an owned Vec.
    /// The Vec is zeroized whether or not the copy into protected memory
    /// succeeds.
    fn visit_byte_buf<E: serde::de::Error>(self, mut v: Vec<u8>) -> Result<Self::Value, E> {
        let sb = SensitiveBytes::try_from_slice(&v);
        v.zeroize();
        sb.map_err(E::custom)
    }

    /// Handle sequences (serde may encode bytes as a sequence of u8).
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        // Collected, copied into protected memory, and zeroized however
        // the sequence ends: an element that fails to decode leaves none
        // of the earlier ones behind.
        let mut buf = Zeroizing::new(Vec::<u8>::with_capacity(seq.size_hint().unwrap_or(0)));
        while let Some(byte) = seq.next_element()? {
            buf.push(byte);
        }
        SensitiveBytes::try_from_slice(&buf).map_err(<A::Error as serde::de::Error>::custom)
    }
}

impl<'de> Deserialize<'de> for SensitiveBytes {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_byte_buf(SensitiveBytesVisitor)
    }
}

impl fmt::Debug for SensitiveBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED; {} bytes]", self.actual_len)
    }
}
