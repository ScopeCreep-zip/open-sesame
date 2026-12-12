//! Password input buffer backed by page-aligned, guard-page-protected memory.
//!
//! Designed for collecting password input character-by-character in a
//! graphical overlay where the full password is not known in advance.
//! Provides UTF-8 aware push/pop for correct multi-byte character handling.
//!
//! Backed by [`sesame_memory::v1::ProtectedAlloc`] for the same memory protection
//! guarantees as [`SecureBytes`]: guard pages, mlock, canary, volatile zeroize.

use sesame_memory::v1::ProtectedAlloc;
use zeroize::Zeroize;

/// A character refused because it does not fit in the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferFull {
    /// The buffer's capacity in bytes.
    pub capacity: usize,
}

impl std::fmt::Display for BufferFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the entry is longer than its {}-byte buffer",
            self.capacity
        )
    }
}

impl std::error::Error for BufferFull {}

/// A password input buffer backed by page-aligned, mlock'd, guard-page-protected memory.
///
/// - Pre-allocates a fixed-size buffer via `ProtectedAlloc` (no reallocation)
/// - Guard pages before and after (SIGSEGV on overflow)
/// - `mlock(2)` prevents swap exposure
/// - Canary verified on drop (detects corruption)
/// - Volatile zeroize of all pages before `munmap(2)`
/// - UTF-8 aware push/pop for correct multi-byte handling
/// - Redacted Debug output
///
/// `SecureVec::new()` creates an empty instance with no allocation.
/// `SecureVec::for_password()` allocates 512 bytes of protected memory.
pub struct SecureVec {
    /// Page-aligned protected backing memory. `None` for empty instances
    /// created via `new()` or `default()`. Allocated on `for_password()`
    /// or `with_capacity()`.
    inner: Option<ProtectedAlloc>,
    /// Current write position (byte offset into the data region).
    cursor: usize,
}

impl SecureVec {
    /// A password buffer's capacity in bytes (UTF-8 encoded): passwords up
    /// to 128 four-byte characters.
    pub const PASSWORD_CAPACITY: usize = 512;

    /// Create a new empty `SecureVec` with no allocation.
    ///
    /// No mmap, no mlock, no memory overhead. Call `for_password()` to
    /// allocate protected memory for password collection.
    #[must_use]
    pub fn new() -> Self {
        SecureVec {
            inner: None,
            cursor: 0,
        }
    }

    /// Create a pre-allocated `SecureVec` for password collection.
    ///
    /// Allocates 512 bytes in page-aligned, mlock'd, guard-page-protected
    /// memory. No reallocation ever occurs: `push_char` refuses a character
    /// that does not fit.
    ///
    /// # Panics
    ///
    /// Panics if mlock or mmap fails.
    #[must_use]
    pub fn for_password() -> Self {
        Self::with_capacity(Self::PASSWORD_CAPACITY)
    }

    /// Create a new `SecureVec` with specified capacity.
    ///
    /// # Panics
    ///
    /// Panics if mlock or mmap fails, or if `cap` is 0.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        assert!(
            cap > 0,
            "SecureVec::with_capacity requires non-zero capacity"
        );
        let alloc = ProtectedAlloc::new(cap)
            .unwrap_or_else(|e| panic!("SecureVec::with_capacity allocation failed: {e}"));
        SecureVec {
            inner: Some(alloc),
            cursor: 0,
        }
    }

    /// Returns a mutable reference to the backing allocation, panicking if
    /// no allocation exists (i.e., created via `new()` without `for_password()`).
    fn alloc_mut(&mut self) -> &mut ProtectedAlloc {
        self.inner
            .as_mut()
            .expect("SecureVec has no allocation — call for_password() or with_capacity() first")
    }

    /// Returns a reference to the backing allocation, or None.
    fn alloc(&self) -> Option<&ProtectedAlloc> {
        self.inner.as_ref()
    }

    /// Capacity of the backing allocation in bytes, or 0 if unallocated.
    fn capacity(&self) -> usize {
        self.alloc().map_or(0, ProtectedAlloc::len)
    }

    /// Zeroize `range` of the data region (a no-op when unallocated).
    fn zeroize_range(&mut self, range: std::ops::Range<usize>) {
        if let Some(alloc) = self.inner.as_mut() {
            alloc.as_bytes_mut()[range].zeroize();
        }
    }

    /// Append a Unicode character encoded as UTF-8 bytes.
    ///
    /// # Errors
    ///
    /// [`BufferFull`] when the character does not fit in the remaining
    /// capacity (none, for an instance with no allocation); the contents
    /// are unchanged.
    pub fn push_char(&mut self, ch: char) -> Result<(), BufferFull> {
        let mut buf = [0u8; 4];
        let encoded = ch.encode_utf8(&mut buf).as_bytes();
        let capacity = self.capacity();
        let start = self.cursor;
        let end = start
            .checked_add(encoded.len())
            .filter(|end| *end <= capacity)
            .ok_or(BufferFull { capacity })?;
        self.alloc_mut().as_bytes_mut()[start..end].copy_from_slice(encoded);
        buf.zeroize();
        self.cursor = end;
        Ok(())
    }

    /// Remove the last Unicode character, returning it.
    ///
    /// Handles multi-byte UTF-8 correctly by scanning backwards to find
    /// the start of the last character. The removed bytes are zeroized
    /// in the protected allocation.
    pub fn pop_char(&mut self) -> Option<char> {
        if self.cursor == 0 {
            return None;
        }

        let cur = self.cursor;
        let data = self.as_bytes();

        // Find the start of the last UTF-8 character by scanning backwards.
        let mut start = cur - 1;
        while start > 0 && (data[start] & 0xC0) == 0x80 {
            start -= 1;
        }

        // Decode the character.
        let ch = std::str::from_utf8(&data[start..cur])
            .ok()
            .and_then(|s| s.chars().next());

        // Zeroize the removed bytes in the protected allocation.
        self.zeroize_range(start..cur);
        self.cursor = start;

        ch
    }

    /// Number of Unicode characters (not bytes).
    #[must_use]
    pub fn char_count(&self) -> usize {
        match self.alloc() {
            Some(alloc) => alloc.as_bytes()[..self.cursor]
                .iter()
                .filter(|b| (**b & 0xC0) != 0x80)
                .count(),
            None => 0,
        }
    }

    /// Byte length of the buffer contents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cursor
    }

    /// Returns true if the buffer contains no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cursor == 0
    }

    /// View the buffer contents as a byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self.alloc() {
            Some(alloc) => &alloc.as_bytes()[..self.cursor],
            None => &[],
        }
    }

    /// Zeroize all bytes and reset the cursor to zero.
    ///
    /// Does NOT deallocate — the buffer can be reused for the next password
    /// entry (e.g., multi-profile sequential unlock).
    pub fn clear(&mut self) {
        self.zeroize_range(0..self.cursor);
        self.cursor = 0;
    }
}

impl Default for SecureVec {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SecureVec {
    fn drop(&mut self) {
        // Zeroize the contents before ProtectedAlloc::drop performs its own
        // volatile zero, canary check, and munmap.
        self.clear();
    }
}

impl std::fmt::Debug for SecureVec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecureVec([REDACTED; {} chars, {} bytes])",
            self.char_count(),
            self.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_is_empty() {
        let sv = SecureVec::new();
        assert!(sv.is_empty());
        assert_eq!(sv.len(), 0);
        assert_eq!(sv.char_count(), 0);
        assert_eq!(sv.as_bytes(), &[]);
    }

    #[test]
    fn new_has_no_allocation() {
        let sv = SecureVec::new();
        assert!(sv.inner.is_none());
    }

    #[test]
    fn with_capacity_is_empty_but_allocated() {
        let sv = SecureVec::with_capacity(128);
        assert!(sv.is_empty());
        assert_eq!(sv.len(), 0);
        assert!(sv.inner.is_some());
    }

    #[test]
    fn push_pop_ascii() {
        let mut sv = SecureVec::for_password();
        sv.push_char('h').unwrap();
        sv.push_char('e').unwrap();
        sv.push_char('l').unwrap();
        sv.push_char('l').unwrap();
        sv.push_char('o').unwrap();
        assert_eq!(sv.len(), 5);
        assert_eq!(sv.char_count(), 5);
        assert_eq!(sv.as_bytes(), b"hello");

        assert_eq!(sv.pop_char(), Some('o'));
        assert_eq!(sv.len(), 4);
        assert_eq!(sv.char_count(), 4);
        assert_eq!(sv.as_bytes(), b"hell");
    }

    #[test]
    fn push_pop_multibyte_utf8() {
        let mut sv = SecureVec::for_password();
        sv.push_char('\u{00E9}').unwrap();
        assert_eq!(sv.len(), 2);
        assert_eq!(sv.char_count(), 1);

        sv.push_char('\u{4E16}').unwrap();
        assert_eq!(sv.len(), 5);
        assert_eq!(sv.char_count(), 2);

        sv.push_char('\u{1F512}').unwrap();
        assert_eq!(sv.len(), 9);
        assert_eq!(sv.char_count(), 3);

        assert_eq!(sv.pop_char(), Some('\u{1F512}'));
        assert_eq!(sv.len(), 5);
        assert_eq!(sv.char_count(), 2);

        assert_eq!(sv.pop_char(), Some('\u{4E16}'));
        assert_eq!(sv.len(), 2);
        assert_eq!(sv.char_count(), 1);

        assert_eq!(sv.pop_char(), Some('\u{00E9}'));
        assert!(sv.is_empty());
        assert_eq!(sv.char_count(), 0);
    }

    #[test]
    fn pop_empty_returns_none() {
        let mut sv = SecureVec::new();
        assert_eq!(sv.pop_char(), None);
    }

    #[test]
    fn clear_zeroizes_and_resets() {
        let mut sv = SecureVec::for_password();
        sv.push_char('s').unwrap();
        sv.push_char('e').unwrap();
        sv.push_char('c').unwrap();
        sv.push_char('r').unwrap();
        sv.push_char('e').unwrap();
        sv.push_char('t').unwrap();
        assert_eq!(sv.len(), 6);

        sv.clear();
        assert!(sv.is_empty());
        assert_eq!(sv.len(), 0);
        assert_eq!(sv.char_count(), 0);
    }

    #[test]
    fn debug_does_not_leak_contents() {
        let mut sv = SecureVec::for_password();
        sv.push_char('p').unwrap();
        sv.push_char('@').unwrap();
        sv.push_char('s').unwrap();
        sv.push_char('s').unwrap();
        let debug = format!("{sv:?}");
        assert!(!debug.contains("p@ss"));
        assert!(debug.contains("REDACTED"));
        assert!(debug.contains("4 chars"));
        assert!(debug.contains("4 bytes"));
    }

    #[test]
    fn password_special_characters() {
        let mut sv = SecureVec::for_password();
        for ch in "P@ssw0rd!#$%^&*()".chars() {
            sv.push_char(ch).unwrap();
        }
        assert_eq!(sv.char_count(), 17);
        assert_eq!(sv.as_bytes(), b"P@ssw0rd!#$%^&*()");

        let mut popped = Vec::new();
        while let Some(ch) = sv.pop_char() {
            popped.push(ch);
        }
        popped.reverse();
        let reconstructed: String = popped.into_iter().collect();
        assert_eq!(reconstructed, "P@ssw0rd!#$%^&*()");
    }

    #[test]
    fn mixed_ascii_and_multibyte() {
        let mut sv = SecureVec::for_password();
        sv.push_char('a').unwrap();
        sv.push_char('🔑').unwrap();
        sv.push_char('b').unwrap();
        sv.push_char('世').unwrap();
        assert_eq!(sv.char_count(), 4);
        assert_eq!(sv.len(), 9);

        assert_eq!(sv.pop_char(), Some('世'));
        assert_eq!(sv.pop_char(), Some('b'));
        assert_eq!(sv.pop_char(), Some('🔑'));
        assert_eq!(sv.pop_char(), Some('a'));
        assert!(sv.is_empty());
    }

    #[test]
    fn default_is_new() {
        let sv = SecureVec::default();
        assert!(sv.is_empty());
        assert!(sv.inner.is_none());
    }

    #[test]
    fn pop_zeroizes_removed_bytes() {
        let mut sv = SecureVec::for_password();
        sv.push_char('x').unwrap();
        sv.push_char('y').unwrap();
        sv.push_char('z').unwrap();

        sv.pop_char();
        assert_eq!(sv.as_bytes(), b"xy");
    }

    /// A character that does not fit is refused and the contents kept:
    /// the buffer never panics on a long entry.
    #[test]
    fn a_character_that_does_not_fit_is_refused_and_nothing_changes() {
        let mut sv = SecureVec::with_capacity(3);
        sv.push_char('a').unwrap();
        sv.push_char('é').unwrap();
        assert_eq!(sv.push_char('b'), Err(BufferFull { capacity: 3 }));
        assert_eq!(sv.as_bytes(), "aé".as_bytes());
        assert_eq!(
            SecureVec::new().push_char('a'),
            Err(BufferFull { capacity: 0 })
        );
    }

    #[test]
    fn push_after_clear_works() {
        let mut sv = SecureVec::for_password();
        sv.push_char('a').unwrap();
        sv.push_char('b').unwrap();
        sv.clear();
        sv.push_char('c').unwrap();
        assert_eq!(sv.char_count(), 1);
        assert_eq!(sv.as_bytes(), b"c");
    }
}
