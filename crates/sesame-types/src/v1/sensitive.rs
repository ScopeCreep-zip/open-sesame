use dcbor::bounded::decode::construction::in_place::{Protected, ProtectedStorage};
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, Rule, State, Step, ValueRule, Verbatim};
use sesame_memory::v1::ProtectedAlloc;
pub use sesame_memory::v1::ProtectedAllocError;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// A single wipe-on-release UTF-8 allocation. Rendering borrows explicitly.
///
/// Its wire form is a byte string of the UTF-8, so a text in any
/// normalization keeps its exact characters: a CBOR text would be composed.
/// Decoding validates the bytes where the frame holds them, then copies them
/// once into the allocation. Construction that fails or is cancelled erases
/// what it copied.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct GuardedText(Verbatim<Protected<Wiped, str>>);

/// Where the codec writes a secret. The types are public because a derived
/// binding names its field's storage in its own public associated types; the
/// module is private, so nothing outside this file names or holds one.
mod storage {
    use super::{GuardedRecord, ProtectedStorage, Zeroize};

    /// The record a guarded text's bytes are in, writable by the codec
    /// alone: a [`GuardedRecord`] offers no other holder a mutable borrow.
    pub struct Wiped(pub(super) GuardedRecord);

    impl AsRef<[u8]> for Wiped {
        fn as_ref(&self) -> &[u8] {
            self.0.as_ref()
        }
    }

    impl AsMut<[u8]> for Wiped {
        fn as_mut(&mut self) -> &mut [u8] {
            self.0.bytes_mut()
        }
    }

    impl ProtectedStorage for Wiped {
        fn reserve(bytes: usize) -> Option<Self> {
            GuardedRecord::zeroed(bytes).ok().map(Self)
        }
    }

    /// `N` bytes held in the value itself and erased when it is dropped. It
    /// holds exactly `N` or nothing.
    pub struct Inline<const N: usize>(pub(super) [u8; N]);

    impl<const N: usize> AsRef<[u8]> for Inline<N> {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl<const N: usize> AsMut<[u8]> for Inline<N> {
        fn as_mut(&mut self) -> &mut [u8] {
            &mut self.0
        }
    }

    impl<const N: usize> ProtectedStorage for Inline<N> {
        fn reserve(bytes: usize) -> Option<Self> {
            (bytes == N).then_some(Self([0; N]))
        }
    }

    impl<const N: usize> Drop for Inline<N> {
        fn drop(&mut self) {
            self.0.zeroize();
            #[cfg(test)]
            super::LAST_WIPE
                .with(|observed| observed.set(Some((N, self.0.iter().all(|b| *b == 0)))));
            #[cfg(any(test, feature = "test-seams"))]
            super::FIXED_RELEASES.with(|releases| {
                let (count, erased) = releases.get();
                releases.set((count + 1, erased && self.0.iter().all(|byte| *byte == 0)));
            });
        }
    }
}
use storage::{Inline, Wiped};

impl GuardedText {
    /// The text `record` holds, moved and never copied.
    ///
    /// # Panics
    /// When the record is not UTF-8, which every caller has established.
    fn holding(record: GuardedRecord) -> Self {
        let text = Protected::from_storage(Wiped(record)).expect("the record is UTF-8");
        Self(Verbatim::from_inner(text))
    }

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
        Ok(Self::holding(GuardedRecord::from(Zeroizing::new(
            std::mem::take(&mut *value).into_bytes(),
        ))))
    }
}

impl TryFrom<GuardedRecord> for GuardedText {
    type Error = std::str::Utf8Error;

    fn try_from(record: GuardedRecord) -> Result<Self, Self::Error> {
        // A truncated scalar must leave the entire prefix with its wipe guard.
        std::str::from_utf8(record.as_ref())?;
        Ok(Self::holding(record))
    }
}

impl TryFrom<&str> for GuardedText {
    type Error = std::collections::TryReserveError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        GuardedRecord::try_from(text.as_bytes()).map(Self::holding)
    }
}

impl AsRef<str> for GuardedText {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl PartialEq for GuardedText {
    fn eq(&self, other: &Self) -> bool {
        equal_bytes(self.as_ref().as_bytes(), other.as_ref().as_bytes())
    }
}

impl Eq for GuardedText {}

impl PartialEq<&str> for GuardedText {
    fn eq(&self, other: &&str) -> bool {
        equal_bytes(self.as_ref().as_bytes(), other.as_bytes())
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
fn a_guarded_text_has_one_wire_form_and_keeps_its_characters() {
    use dcbor::bounded::{Ceilings, governance::Governor};

    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut scope = governor.serialization(Ceilings::UNLIMITED);
    // The second is not NFC, so a CBOR text could not carry it.
    for (text, wire) in [
        ("private", &b"\x47private"[..]),
        ("e\u{301}", b"\x43e\xcc\x81"),
        ("", b"\x40"),
    ] {
        let guarded = GuardedText::try_from(text).unwrap();
        assert_eq!(scope.encode(&guarded).unwrap().as_ref(), wire);
        LAST_WIPE.with(|observed| observed.set(None));
        let decoded = scope.decode_borrowed::<GuardedText>(wire).unwrap();
        assert_eq!(decoded.value(), &text);
        assert_eq!(format!("{:?}", decoded.value()), "GuardedText([REDACTED])");
        drop(decoded);
        let wiped = (!text.is_empty()).then_some((text.len(), true));
        assert_eq!(LAST_WIPE.with(std::cell::Cell::take), wiped);
    }
    // A CBOR text, bytes that are not UTF-8, a truncated string and a suffix,
    // none of which reaches an allocation.
    for invalid in [
        &b"\x67private"[..],
        b"\x47privat\xff",
        b"\x47privat",
        b"\x47private\x00",
    ] {
        assert!(scope.decode::<GuardedText>(invalid).is_err());
        assert_eq!(LAST_WIPE.with(std::cell::Cell::take), None);
    }
}

#[test]
fn a_preview_counts_its_marker_only_when_it_truncates() {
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
        let mut record = Self::zeroed(size)?;
        fill(record.bytes_mut())?;
        Ok(record)
    }

    /// A record of `size` zeros, guarded before anything is written to it.
    pub(super) fn zeroed(size: usize) -> Result<Self, std::collections::TryReserveError> {
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(size)?;
        bytes.resize(size, 0);
        Ok(Self::from(bytes))
    }

    /// The destination of the codec's own writes, across the steps of one.
    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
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
        Err(EncodeError::Unavailable)
    });
    assert!(matches!(result, Err(EncodeError::Unavailable)));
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
/// Its wire form is a byte string. Decoding copies it once, from the frame
/// into these pages, and construction that fails or is cancelled erases what
/// it copied before the pages are released.
///
/// Not `Clone`: a secret has one holder. A second reader borrows it
/// (`as_bytes`) or is given it by move.
///
/// Debug output is redacted to prevent log exposure.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct SensitiveBytes(Protected<ProtectedAlloc>);

impl SensitiveBytes {
    /// The value of no bytes. It holds no memory.
    ///
    /// # Panics
    /// Never: no storage is asked for, so none is refused.
    #[must_use]
    pub fn empty() -> Self {
        Self(Protected::new([].as_slice()).expect("no bytes need no storage"))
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
        ProtectedAlloc::from_slice(data).map(Self::from)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.content()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

/// The value keeps the original mapping: no second copy of the secret, and no
/// second charge against the locked-memory limit.
///
/// ```
/// use sesame_memory::v1::ProtectedAlloc;
/// use sesame_types::v1::SensitiveBytes;
///
/// let alloc = ProtectedAlloc::from_slice(b"abc").unwrap();
/// let address = alloc.as_bytes().as_ptr();
/// let sensitive = SensitiveBytes::from(alloc);
/// assert_eq!(sensitive.as_bytes().as_ptr(), address);
/// assert_eq!(sensitive.as_bytes(), b"abc");
/// ```
impl From<ProtectedAlloc> for SensitiveBytes {
    fn from(alloc: ProtectedAlloc) -> Self {
        Self(Protected::from_storage(alloc).expect("any bytes are a byte string"))
    }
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

#[test]
fn a_secret_has_one_wire_form_and_no_other_kind_is_accepted() {
    use dcbor::bounded::{Ceilings, governance::Governor};

    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut scope = governor.serialization(Ceilings::UNLIMITED);
    let secret = SensitiveBytes::try_from_slice(b"private").unwrap();
    let encoded = scope.encode(&secret).unwrap();
    assert_eq!(encoded.as_ref(), b"\x47private");
    let decoded = scope
        .decode_borrowed::<SensitiveBytes>(encoded.as_ref())
        .unwrap();
    assert_eq!(decoded.value(), &secret);
    assert_ne!(
        decoded.value().as_bytes().as_ptr(),
        encoded.as_ref()[1..].as_ptr()
    );
    // Text, an array of integers, a truncated string and a suffix.
    for invalid in [
        &b"\x67private"[..],
        b"\x83\x01\x02\x03",
        b"\x47privat",
        b"\x47private\x00",
    ] {
        assert!(scope.decode::<SensitiveBytes>(invalid).is_err());
    }
}

impl fmt::Debug for SensitiveBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED; {} bytes]", self.len())
    }
}

/// Any bytes, exactly `N` of them: the rule of a [`FixedSecret`]. A length
/// is decided before storage is asked for, so a secret of another length is
/// invalid input and never a refusal of memory.
pub enum Exactly<const N: usize> {}

impl<const N: usize> ValueRule for Exactly<N> {
    const RULE: Rule = Rule::new(&[State::ending(&[Step::bytes(0, 0xFF, 0)])]).length(N, N);
}

#[cfg(any(test, feature = "test-seams"))]
std::thread_local! {
    /// Releases of fixed secrets on this thread since they were last taken,
    /// and whether each found its bytes erased.
    static FIXED_RELEASES: std::cell::Cell<(usize, bool)> = const { std::cell::Cell::new((0, true)) };
}

/// How many fixed secrets this thread released since the last call, and
/// whether every one of them was erased before its storage was given up.
#[cfg(any(test, feature = "test-seams"))]
#[must_use]
pub fn fixed_secret_releases() -> (usize, bool) {
    FIXED_RELEASES.with(|releases| releases.replace((0, true)))
}

/// A secret of exactly `N` bytes, `N` at least one: a token, a proof. It is
/// held inline, has one holder, is erased when released and never printed.
/// Its wire form is a byte string of `N` bytes; any other length is refused
/// as invalid before a byte is copied. Decoding copies it once, from the
/// frame into the value, and construction that fails or is cancelled erases
/// what it copied.
///
/// ```compile_fail,E0308
/// use sesame_types::v1::FixedSecret;
/// fn copy(secret: &FixedSecret<32>) -> FixedSecret<32> {
///     secret.clone()
/// }
/// ```
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct FixedSecret<const N: usize>(Verbatim<Protected<Inline<N>>, Exactly<N>>);

impl<const N: usize> FixedSecret<N> {
    /// `bytes`, moved into the value. The caller's own copy is the caller's
    /// to erase.
    #[must_use]
    pub fn new(bytes: [u8; N]) -> Self {
        Self::holding(Inline(bytes))
    }

    /// The secret `fill` writes, into the storage that will hold it: an
    /// entropy source, or a copy from a guarded place. No other copy is made.
    ///
    /// # Errors
    /// `fill`'s own, after what it wrote is erased.
    pub fn try_filled<E>(fill: impl FnOnce(&mut [u8; N]) -> Result<(), E>) -> Result<Self, E> {
        let mut storage = Inline([0; N]);
        fill(&mut storage.0)?;
        Ok(Self::holding(storage))
    }

    fn holding(storage: Inline<N>) -> Self {
        let held = Protected::from_storage(storage).expect("any bytes are a byte string");
        Self(Verbatim::new(held).expect("an array of N bytes is N bytes long"))
    }

    /// The secret's bytes.
    ///
    /// # Panics
    /// Never: the rule admits exactly `N` bytes, however the value was made.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; N] {
        self.0
            .as_bytes()
            .try_into()
            .expect("the rule admits exactly N bytes")
    }
}

/// Equal when the bytes are; every byte is read.
impl<const N: usize> PartialEq for FixedSecret<N> {
    fn eq(&self, other: &Self) -> bool {
        equal_bytes(self.as_bytes(), other.as_bytes())
    }
}

impl<const N: usize> Eq for FixedSecret<N> {}

impl<const N: usize> fmt::Debug for FixedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FixedSecret([REDACTED; {N} bytes])")
    }
}

impl<const N: usize> super::exact::Payload for FixedSecret<N> {
    type Storage = crate::v1::GuardedRecord;
}

#[test]
fn a_fixed_secret_is_its_length_alone_and_is_erased_on_release() {
    use dcbor::bounded::{Ceilings, governance::Governor};

    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut scope = governor.serialization(Ceilings::UNLIMITED);
    let secret = FixedSecret::new(*b"priv");
    assert_eq!(format!("{secret:?}"), "FixedSecret([REDACTED; 4 bytes])");
    let encoded = scope.encode(&secret).unwrap();
    assert_eq!(encoded.as_ref(), b"\x44priv");
    LAST_WIPE.with(|observed| observed.set(None));
    let decoded = scope
        .decode_borrowed::<FixedSecret<4>>(encoded.as_ref())
        .unwrap();
    assert_eq!(decoded.value(), &secret);
    assert_ne!(
        decoded.value().as_bytes().as_ptr(),
        encoded.as_ref()[1..].as_ptr()
    );
    drop(decoded);
    assert_eq!(LAST_WIPE.with(std::cell::Cell::take), Some((4, true)));
    // Three bytes, five, none, a text of four, an array of four, a cut
    // string and a suffix: no storage is asked for any of them.
    for invalid in [
        &b"\x43pri"[..],
        b"\x45priva",
        b"\x40",
        b"\x64priv",
        b"\x84\x01\x02\x03\x04",
        b"\x44pri",
        b"\x44priv\x00",
    ] {
        assert!(scope.decode::<FixedSecret<4>>(invalid).is_err());
        assert_eq!(LAST_WIPE.with(std::cell::Cell::take), None);
    }
    drop(secret);
    assert_eq!(LAST_WIPE.with(std::cell::Cell::take), Some((4, true)));
}
