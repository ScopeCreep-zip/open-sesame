//! Secure byte buffer backed by page-aligned, guard-page-protected memory.
//!
//! This is the primary vehicle for carrying cryptographic key material
//! (master keys, vault keys, derived keys, KEKs). The backing memory is
//! provided by [`sesame_memory::v1::ProtectedAlloc`] which guarantees:
//!
//! - Page-aligned `mmap(2)` allocation (not heap)
//! - Guard pages before and after the data region (`PROT_NONE` → `SIGSEGV` on overflow)
//! - Pages that are never swapped and in no core dump: `memfd_secret(2)`
//!   pages, or locked pages where the kernel has none
//! - Canary verification on drop (detects buffer corruption)
//! - Volatile zeroize of all pages before `munmap(2)`
//!
//! Every constructor returns the allocation's error: the locked-memory
//! limit refuses an allocation it has no room for, and a caller fails its
//! operation on that.

use sesame_memory::v1::{ProtectedAlloc, ProtectedAllocError};
use zeroize::Zeroize;

/// A secure byte buffer backed by page-aligned, guard-page-protected memory
/// that is never swapped.
///
/// Cannot be serialized (secrets must not cross serialization boundaries
/// without explicit conversion to [`sesame_types::v1::SensitiveBytes`]).
///
/// Debug output is redacted to prevent log exposure.
///
/// Empty `SecureBytes` is permitted (for denial/error paths where no key
/// material exists) and holds no protected memory.
///
/// Dropping it drops the `ProtectedAlloc`, whose `Drop` verifies the canary
/// (aborting on corruption), zeroes the data region, and unlocks and unmaps
/// it. `SecureBytes` has no `Drop` of its own, so ownership of the
/// allocation can move out (`into_protected_alloc`) without `unsafe`.
pub struct SecureBytes(Option<ProtectedAlloc>);

impl SecureBytes {
    /// Create a `SecureBytes` from a `Vec<u8>`.
    ///
    /// **Prefer [`try_from_slice`](Self::try_from_slice) whenever
    /// possible.** This method exists only for callers that receive an
    /// owned `Vec<u8>` from an external API (e.g., AES-GCM decrypt) where a
    /// `&[u8]` is not available. The `Vec` is copied into protected memory
    /// and zeroized, whether or not the copy succeeds, but the secret is on
    /// the unprotected heap until then.
    ///
    /// Empty data is permitted.
    ///
    /// # Errors
    ///
    /// The allocation's error ([`try_from_slice`](Self::try_from_slice)).
    pub fn try_new(mut data: Vec<u8>) -> Result<Self, ProtectedAllocError> {
        let bytes = Self::try_from_slice(&data);
        // The source Vec was on the unprotected heap.
        data.zeroize();
        bytes
    }

    /// Create a `SecureBytes` directly from a byte slice.
    ///
    /// The caller retains ownership of the source slice and is responsible
    /// for zeroizing it if it contains secret material.
    ///
    /// # Errors
    ///
    /// The allocation's error: [`ProtectedAllocError::LockLimit`] when the
    /// locked-memory limit has no room for it, and the others when the
    /// mapping cannot be made.
    pub fn try_from_slice(data: &[u8]) -> Result<Self, ProtectedAllocError> {
        if data.is_empty() {
            return Ok(Self(None));
        }
        ProtectedAlloc::from_slice(data).map(|alloc| Self(Some(alloc)))
    }

    /// A second, independent holder of the same bytes: its own allocation,
    /// guard pages and canary, zeroized on its own drop. There is no
    /// `Clone`: a copy is an allocation, which the locked-memory limit may
    /// refuse.
    ///
    /// # Errors
    ///
    /// The allocation's error ([`try_from_slice`](Self::try_from_slice)).
    pub fn try_clone(&self) -> Result<Self, ProtectedAllocError> {
        Self::try_from_slice(self.as_bytes())
    }

    /// View the secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], ProtectedAlloc::as_bytes)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// The allocation itself, moved to the caller and never copied; `None`
    /// for a value of no bytes. `SensitiveBytes` takes key material this way.
    #[must_use]
    pub fn into_protected_alloc(self) -> Option<ProtectedAlloc> {
        self.0
    }
}

impl std::fmt::Debug for SecureBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecureBytes([REDACTED; {} bytes])", self.len())
    }
}

impl AsRef<[u8]> for SecureBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `data` held, on a host whose limit has room for a test's secrets.
    fn held(data: &[u8]) -> SecureBytes {
        SecureBytes::try_new(data.to_vec()).expect("the limit has room")
    }

    #[test]
    fn debug_does_not_leak_contents() {
        let sb = held(b"super_secret_password");
        let debug = format!("{sb:?}");
        assert!(!debug.contains("super_secret"));
        assert!(debug.contains("REDACTED"));
        assert!(debug.contains("21 bytes"));
    }

    #[test]
    fn as_bytes_returns_original_data() {
        let data = vec![1, 2, 3, 4, 5];
        assert_eq!(held(&data).as_bytes(), &data);
    }

    #[test]
    fn a_clone_is_an_independent_holder() {
        let sb1 = held(&[1, 2, 3]);
        let sb2 = sb1.try_clone().unwrap();
        assert_eq!(sb1.as_bytes(), sb2.as_bytes());
        // Both can be dropped independently.
        drop(sb1);
        assert_eq!(sb2.as_bytes(), &[1, 2, 3]);
    }

    #[test]
    fn from_slice_works() {
        let data = [42u8; 32];
        let sb = SecureBytes::try_from_slice(&data).unwrap();
        assert_eq!(sb.as_bytes(), &data);
    }

    #[test]
    fn len_and_is_empty() {
        let sb = held(&[1, 2, 3]);
        assert_eq!(sb.len(), 3);
        assert!(!sb.is_empty());
    }

    #[test]
    fn empty_is_valid() {
        let sb = held(&[]);
        assert!(sb.is_empty());
        assert_eq!(sb.len(), 0);
        assert_eq!(sb.as_bytes(), b"");
    }

    #[test]
    fn empty_clone() {
        let sb2 = held(&[]).try_clone().unwrap();
        assert!(sb2.is_empty());
        assert_eq!(sb2.as_bytes(), b"");
    }

    #[test]
    fn empty_from_slice() {
        let sb = SecureBytes::try_from_slice(&[]).unwrap();
        assert!(sb.is_empty());
        assert_eq!(sb.len(), 0);
    }

    #[test]
    fn into_protected_alloc_transfers_data() {
        let key = held(&[0xAA, 0xBB, 0xCC]);
        let address = key.as_bytes().as_ptr();
        let alloc = key.into_protected_alloc().expect("three bytes are held");
        assert_eq!(alloc.as_bytes(), &[0xAA, 0xBB, 0xCC]);
        assert_eq!(alloc.as_bytes().as_ptr(), address);
    }

    #[test]
    fn no_bytes_hold_no_protected_memory() {
        assert!(held(&[]).into_protected_alloc().is_none());
    }

    #[test]
    fn empty_debug() {
        let debug = format!("{:?}", held(&[]));
        assert!(debug.contains("0 bytes"));
    }
}
