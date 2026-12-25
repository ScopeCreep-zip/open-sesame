use super::bounded_output::GuardedWriter;
use serde::{Deserialize, Serialize};
use sesame_memory::v1::ProtectedAlloc;
pub use sesame_memory::v1::ProtectedAllocError;
use std::fmt;
use std::io::Write;
use zeroize::{Zeroize, Zeroizing};

/// A single wipe-on-release UTF-8 allocation. Rendering borrows explicitly.
pub struct GuardedText(GuardedRecord);

impl GuardedText {
    /// Build a preview without growing a buffer containing private text.
    /// The marker counts against the character limit only on truncation.
    ///
    /// # Errors
    /// Returns the reservation failure before mapping any private character.
    pub fn preview(
        text: &str,
        limit: usize,
        marker: &str,
        map: impl FnMut(char) -> char,
    ) -> Result<Self, std::collections::TryReserveError> {
        let count = text.chars().take(limit).count();
        let suffix = if text.chars().nth(limit).is_some() {
            marker
        } else {
            ""
        };
        let keep = count - suffix.chars().take(count).count();
        let mut value = Zeroizing::new(String::new());
        value.try_reserve_exact(count.saturating_mul(char::MAX_LEN_UTF8))?;
        value.extend(text.chars().take(keep).map(map));
        value.extend(suffix.chars().take(count));
        Ok(Self(GuardedRecord::from(Zeroizing::new(
            std::mem::take(&mut *value).into_bytes(),
        ))))
    }
}

impl TryFrom<GuardedRecord> for GuardedText {
    type Error = std::str::Utf8Error;

    fn try_from(record: GuardedRecord) -> Result<Self, Self::Error> {
        // A truncated scalar must leave the entire prefix with its wipe guard.
        std::str::from_utf8(record.as_ref())?;
        Ok(Self(record))
    }
}

impl TryFrom<&str> for GuardedText {
    type Error = std::collections::TryReserveError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        GuardedRecord::try_from(text.as_bytes()).map(Self)
    }
}

impl AsRef<str> for GuardedText {
    fn as_ref(&self) -> &str {
        std::str::from_utf8(self.0.as_ref()).expect("guarded text contains immutable UTF-8")
    }
}

impl PartialEq for GuardedText {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for GuardedText {}

impl PartialEq<&str> for GuardedText {
    fn eq(&self, other: &&str) -> bool {
        equal_bytes(self.0.as_ref(), other.as_bytes())
    }
}

impl fmt::Debug for GuardedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuardedText([REDACTED])")
    }
}

impl super::exact::Payload for GuardedText {
    type Storage = crate::v1::GuardedRecord;
}

impl Serialize for GuardedText {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_ref())
    }
}

#[test]
fn guarded_utf8_transfers_storage_and_discards_rejected_input() {
    LAST_WIPE.with(|observed| observed.set(None));
    let record = GuardedRecord::try_from("é".as_bytes()).unwrap();
    let address = record.as_ref().as_ptr();
    let text = GuardedText::try_from(record).unwrap();
    assert_eq!(text.as_ref().as_ptr(), address);
    assert_eq!(LAST_WIPE.with(std::cell::Cell::take), None);
    drop(text);
    assert_eq!(LAST_WIPE.with(std::cell::Cell::take), Some((2, true)));
    let invalid = GuardedRecord::try_from(&b"private\xc3"[..]).unwrap();
    let error = GuardedText::try_from(invalid).unwrap_err();
    assert_eq!(LAST_WIPE.with(std::cell::Cell::take), Some((8, true)));
    assert_eq!(error.valid_up_to(), 7);
    assert!(!format!("{error} {error:?}").contains("private"));
}

#[cfg(feature = "test-seams")]
#[test]
fn cancelling_queued_text_releases_the_original_record_once() {
    use std::sync::mpsc::{TryRecvError, channel};

    let mut record = GuardedRecord::try_from(&b"private"[..]).unwrap();
    let released = record.observe_release();
    let (sender, receiver) = channel();
    sender.send(GuardedText::try_from(record).unwrap()).unwrap();
    drop(sender);
    assert_eq!(released.try_recv(), Err(TryRecvError::Empty));
    drop(receiver);
    assert_eq!(released.try_recv(), Ok((7, true)));
    assert_eq!(released.try_recv(), Err(TryRecvError::Disconnected));
}

#[test]
fn private_text_retains_one_allocation_and_the_utf8_carrier() {
    use super::exact;
    let borrowed: &str = exact::decode(b"\x07private").unwrap();
    let text = GuardedText::try_from(borrowed).unwrap();
    assert_eq!(format!("{text:?}"), "GuardedText([REDACTED])");
    assert_eq!(
        exact::encode_guarded(&text).unwrap(),
        GuardedRecord::try_from(&b"\x07private"[..]).unwrap()
    );
    assert!(exact::decode::<&str>(&[1, 255]).is_err());
    let preview = |limit, marker: &str| {
        GuardedText::preview("ééé", limit, marker, std::convert::identity).unwrap()
    };
    assert_eq!(preview(2, ""), "éé");
    assert_eq!(preview(2, "..."), "..");
    assert_eq!(preview(0, "..."), "");
    assert_eq!(preview(usize::MAX, "..."), "ééé");
    assert_eq!(
        GuardedText::preview("abc", 2, "…", |_| '🦀').unwrap(),
        "🦀…"
    );
}

/// A transport record whose heap allocation is wiped on release. Unlike
/// [`SensitiveBytes`], this storage is not locked. Ownership can cross a
/// worker queue, but consumers can only borrow the bytes.
///
/// ```compile_fail,E0599
/// fn copy(record: sesame_types::v1::GuardedRecord) {
///     let _ = record.to_vec();
/// }
/// ```
pub struct GuardedRecord(
    Zeroizing<Vec<u8>>,
    #[cfg(feature = "test-seams")] Option<std::sync::mpsc::Sender<(usize, bool)>>,
);

impl Drop for GuardedRecord {
    fn drop(&mut self) {
        // Keep the length and address intact through observation. The
        // backing guard also clears spare capacity on final release.
        self.0.as_mut_slice().zeroize();
        #[cfg(feature = "test-seams")]
        if let Some(observer) = self.1.take() {
            let _ = observer.send((self.0.len(), self.0.iter().all(|byte| *byte == 0)));
        }
        #[cfg(test)]
        LAST_WIPE
            .with(|observed| observed.set(Some((self.0.len(), self.0.iter().all(|b| *b == 0)))));
    }
}

impl GuardedRecord {
    /// Observe this record's initialized length and wipe result before deallocation.
    #[cfg(feature = "test-seams")]
    #[must_use]
    pub fn observe_release(&mut self) -> std::sync::mpsc::Receiver<(usize, bool)> {
        let (sender, receiver) = std::sync::mpsc::channel();
        self.1 = Some(sender);
        receiver
    }

    /// Reserve and guard the entire destination before exposing it to the
    /// producer. The producer must confirm that it filled the complete slice.
    ///
    /// # Errors
    /// Reservation failure skips the producer. A failed fill wipes the whole
    /// destination, including any prefix the producer already wrote.
    pub fn fill_exact<E: From<std::collections::TryReserveError>>(
        size: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(size)?;
        bytes.resize(size, 0);
        let mut record = Self::from(bytes);
        fill(&mut record.0)?;
        Ok(record)
    }
}

#[cfg(test)]
std::thread_local! {
    static LAST_WIPE: std::cell::Cell<Option<(usize, bool)>> = const { std::cell::Cell::new(None) };
}

#[test]
fn failed_fill_wipes_the_entire_destination_before_release() {
    use super::exact::EncodeError;
    LAST_WIPE.with(|observed| observed.set(None));
    let result = GuardedRecord::fill_exact(12, |bytes| {
        bytes[..7].copy_from_slice(b"private");
        Err(EncodeError::LengthChanged)
    });
    assert!(matches!(result, Err(EncodeError::LengthChanged)));
    assert_eq!(LAST_WIPE.with(std::cell::Cell::take), Some((12, true)));
    let result = GuardedRecord::fill_exact::<EncodeError>(usize::MAX, |_| panic!("unreserved"));
    assert!(matches!(result, Err(EncodeError::Allocation(_))));
    let empty = GuardedRecord::fill_exact::<EncodeError>(0, |bytes| {
        assert_eq!(bytes, b"");
        Ok(())
    })
    .unwrap();
    assert_eq!(empty.as_ref(), b"");
}

impl PartialEq for GuardedRecord {
    fn eq(&self, other: &Self) -> bool {
        equal_bytes(self.as_ref(), other.as_ref())
    }
}

impl Eq for GuardedRecord {}

impl From<Zeroizing<Vec<u8>>> for GuardedRecord {
    fn from(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(
            bytes,
            #[cfg(feature = "test-seams")]
            None,
        )
    }
}

impl TryFrom<&[u8]> for GuardedRecord {
    type Error = std::collections::TryReserveError;

    fn try_from(record: &[u8]) -> Result<Self, Self::Error> {
        Self::fill_exact(record.len(), |bytes| {
            bytes.copy_from_slice(record);
            Ok(())
        })
    }
}

impl AsRef<[u8]> for GuardedRecord {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for GuardedRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuardedRecord([REDACTED])")
    }
}

#[test]
fn transport_ownership_preserves_guarded_storage_and_redacts_contents() {
    let bytes = Zeroizing::new(b"private".to_vec());
    let address = bytes.as_ptr();
    let record = GuardedRecord::from(bytes);
    assert_eq!(record.as_ref().as_ptr(), address);
    let queued = GuardedRecord::try_from(record.as_ref()).unwrap();
    assert_eq!(queued, record);
    drop(record);
    assert_eq!(format!("{queued:?}"), "GuardedRecord([REDACTED])");
}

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
        ProtectedAlloc::from_slice(data).map(|alloc| Self::from_protected(alloc, data.len()))
    }

    /// Create a `SensitiveBytes` by taking ownership of a `ProtectedAlloc`,
    /// whose first `actual_len` bytes are the value.
    ///
    /// A nonempty value retains the original mapping. A zero-length value
    /// releases the sender's sentinel and holds no protected memory.
    ///
    /// ```
    /// use sesame_memory::v1::ProtectedAlloc;
    /// use sesame_types::v1::SensitiveBytes;
    ///
    /// let alloc = ProtectedAlloc::from_slice(b"abc").unwrap();
    /// let address = alloc.as_bytes().as_ptr();
    /// let sensitive = SensitiveBytes::from_protected(alloc, 2);
    /// assert_eq!(sensitive.as_bytes().as_ptr(), address);
    /// assert_eq!(sensitive.as_bytes(), b"ab");
    /// ```
    ///
    /// # Panics
    ///
    /// When `actual_len` is more than `alloc` holds.
    #[must_use]
    pub fn from_protected(alloc: ProtectedAlloc, actual_len: usize) -> Self {
        if actual_len == 0 {
            return Self::empty();
        }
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

#[test]
fn empty_protected_transfer_releases_the_senders_sentinel() {
    let sentinel = ProtectedAlloc::from_slice_or_sentinel(&[]).unwrap();
    let value = SensitiveBytes::from_protected(sentinel, 0);
    assert!(value.inner.is_none());
    assert_eq!(value.as_bytes(), b"");
}

/// Equal when the bytes are. The time taken depends on the lengths and not
/// on the position of the first differing byte.
impl PartialEq for SensitiveBytes {
    fn eq(&self, other: &Self) -> bool {
        equal_bytes(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for SensitiveBytes {}

// A length is not the secret. Every byte of equal lengths is read.
fn equal_bytes(ours: &[u8], theirs: &[u8]) -> bool {
    ours.len() == theirs.len()
        && std::hint::black_box(
            ours.iter()
                .zip(theirs)
                .fold(0u8, |differing, (a, b)| differing | (a ^ b)),
        ) == 0
}

impl super::exact::Payload for SensitiveBytes {
    type Storage = crate::v1::GuardedRecord;
}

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
        super::exact::acquire(|| SensitiveBytes::try_from_slice(v))
    }

    /// Fallback path: deserializer provides an owned Vec.
    /// The Vec is zeroized whether or not the copy into protected memory
    /// succeeds.
    fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        self.visit_bytes(&Zeroizing::new(v))
    }

    /// Handle sequences (serde may encode bytes as a sequence of u8).
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        // Collected, copied into protected memory, and zeroized however
        // the sequence ends: an element that fails to decode leaves none
        // of the earlier ones behind.
        // The enclosing record sets the length limit. A sequence hint is
        // neither a reservation nor evidence that any byte is available.
        let mut buf = GuardedWriter::new(usize::MAX);
        while let Some(byte) = seq.next_element::<u8>()? {
            buf.write_all(&[byte])
                .map_err(|_| super::exact::local_refusal::<A::Error>())?;
        }
        let record = buf
            .finish()
            .map_err(|_| super::exact::local_refusal::<A::Error>())?;
        self.visit_bytes(record.as_ref())
    }
}

#[test]
fn secret_sequence_allocates_only_for_received_bytes() {
    use serde::de::{DeserializeSeed, SeqAccess, Visitor, value};

    struct Sequence(std::ops::Range<u16>);
    impl<'de> SeqAccess<'de> for Sequence {
        type Error = value::Error;

        fn next_element_seed<T: DeserializeSeed<'de>>(
            &mut self,
            seed: T,
        ) -> Result<Option<T::Value>, Self::Error> {
            self.0
                .next()
                .map(|n| seed.deserialize(value::U16Deserializer::new(n % 256)))
                .transpose()
        }

        fn size_hint(&self) -> Option<usize> {
            Some(usize::MAX)
        }
    }
    let secret = SensitiveBytesVisitor.visit_seq(Sequence(0..769)).unwrap();
    assert_eq!(secret.len(), 769);
    assert!(
        secret
            .as_bytes()
            .iter()
            .copied()
            .eq((0..=255).cycle().take(769))
    );
    assert!(super::archive::decode::<SensitiveBytes>(b"[1,2,256]").is_err());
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
