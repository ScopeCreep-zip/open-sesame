use serde::{Deserialize, Serialize};
use sesame_memory::v1::ProtectedAlloc;
use std::fmt;
use zeroize::Zeroize;

/// Sensitive byte buffer backed by page-aligned, guard-page-protected memory.
///
/// Used for secret values and key material in `Request` and `Reply`
/// variants. Backed by [`sesame_memory::v1::ProtectedAlloc`] which provides:
/// - Page-aligned mmap with guard pages (SIGSEGV on overflow)
/// - mlock to prevent swap exposure
/// - Canary verification on drop
/// - Volatile zeroize before munmap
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
    inner: ProtectedAlloc,
    /// Actual user data length. 0 for empty (backed by 1-byte sentinel).
    actual_len: usize,
}

impl SensitiveBytes {
    /// Create a `SensitiveBytes` from a byte slice.
    ///
    /// Copies directly into protected memory. No intermediate heap allocation.
    ///
    /// # Panics
    ///
    /// Panics if mlock or mmap fails.
    #[must_use]
    pub fn from_slice(data: &[u8]) -> Self {
        Self::try_from_slice(data)
            .unwrap_or_else(|e| panic!("SensitiveBytes allocation failed: {e}"))
    }

    /// `data` copied into protected memory. The fallible form, for bytes
    /// whose length a peer chooses: an allocation failure refuses the
    /// message and does not end the process decoding it.
    ///
    /// # Errors
    ///
    /// The allocation's error, as text: mmap or mlock failed.
    pub fn try_from_slice(data: &[u8]) -> Result<Self, String> {
        ProtectedAlloc::from_slice_or_sentinel(data)
            .map(|inner| SensitiveBytes {
                inner,
                actual_len: data.len(),
            })
            .map_err(|error| error.to_string())
    }

    /// Create a `SensitiveBytes` by taking ownership of a `ProtectedAlloc`.
    ///
    /// Zero-copy transfer from `SecureBytes` — no heap exposure. Use via:
    /// ```ignore
    /// let (alloc, len) = secure_bytes.into_protected_alloc();
    /// let sensitive = SensitiveBytes::from_protected(alloc, len);
    /// ```
    #[must_use]
    pub fn from_protected(alloc: ProtectedAlloc, actual_len: usize) -> Self {
        SensitiveBytes {
            inner: alloc,
            actual_len,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.inner.as_bytes()[..self.actual_len]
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
        // Collect into a Vec, copy to protected memory, zeroize.
        let mut buf: Vec<u8> = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(byte) = seq.next_element()? {
            buf.push(byte);
        }
        let sb = SensitiveBytes::try_from_slice(&buf);
        buf.zeroize();
        sb.map_err(<A::Error as serde::de::Error>::custom)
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

impl From<&[u8]> for SensitiveBytes {
    fn from(data: &[u8]) -> Self {
        Self::from_slice(data)
    }
}
