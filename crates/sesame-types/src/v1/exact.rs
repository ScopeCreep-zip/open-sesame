//! Complete values. The enclosing protocol selects the type and frame.

mod bytes;
mod distinct;
pub mod driver;
pub(crate) mod duration;
pub mod fixed;
pub mod identifier;
pub mod opaque;
mod ordered;
pub mod sequence;

pub use bytes::{IdentifierBytes, InvalidLength, native_path};
pub use distinct::{Distinct, Members};
pub use ordered::Ordered;

use super::{BoundedOutput, GuardedRecord, OutputError, bounded_output::Sink};

mod private {
    pub trait Sealed {}
    impl Sealed for Vec<u8> {}
    impl Sealed for super::GuardedRecord {}
}

/// The only two storage policies for a complete, classified payload.
///
/// ```compile_fail,E0277
/// struct Unreviewed;
/// impl sesame_types::v1::exact::Storage for Unreviewed {}
/// ```
pub trait Storage: private::Sealed {}
impl Storage for Vec<u8> {}
impl Storage for GuardedRecord {}

/// A payload's defining crate selects its storage. A transport cannot
/// reclassify a foreign payload to get access to ordinary buffers.
/// Classification is independent of whether the domain value itself has
/// a codec binding or projects a separate durable representation.
pub trait Payload {
    type Storage: Storage;
}

/// Representation capability only. Every output path separately checks custody.
pub trait Encode: serde::Serialize {}
impl<T: serde::Serialize + ?Sized> Encode for T {}

/// Construction may borrow from the admitted input for its entire lifetime.
pub trait Decode<'input>: serde::Deserialize<'input> {}
impl<'input, T: serde::Deserialize<'input>> Decode<'input> for T {}

/// A retained representation must be constructible independently of the input.
pub trait DecodeOwned: for<'input> Decode<'input> {}
impl<T: for<'input> Decode<'input>> DecodeOwned for T {}

/// Reserve scratch one key at a time and refuse duplicates before reading their values.
pub(super) fn distinct_pairs<'de, D, K, V>(
    decoder: D,
) -> Result<impl ExactSizeIterator<Item = (K, V)>, D::Error>
where
    D: serde::Deserializer<'de>,
    K: Decode<'de> + Eq + std::hash::Hash,
    V: Decode<'de>,
{
    use std::collections::{HashMap, hash_map::Entry};
    struct Entries<K, V>(std::marker::PhantomData<(K, V)>);

    impl<'de, K, V> serde::de::Visitor<'de> for Entries<K, V>
    where
        K: Decode<'de> + Eq + std::hash::Hash,
        V: Decode<'de>,
    {
        type Value = std::collections::hash_map::IntoIter<K, V>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map with distinct keys")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut input: A,
        ) -> Result<Self::Value, A::Error> {
            let mut entries = HashMap::<K, V>::new();
            while let Some(key) = input.next_key()? {
                acquire::<_, _, A::Error>(|| entries.try_reserve(1))?;
                let slot = distinct::require_new::<_, A::Error>(match entries.entry(key) {
                    Entry::Vacant(slot) => Some(slot),
                    Entry::Occupied(_) => None,
                })?;
                slot.insert(input.next_value()?);
            }
            Ok(entries.into_iter())
        }
    }
    decoder.deserialize_map(Entries::<K, V>(std::marker::PhantomData))
}

/// Byte-exact public map key with fallible UTF-8 acquisition.
#[derive(PartialOrd, Ord, PartialEq, Eq, Hash)]
pub struct PublicText(String);

impl AsRef<str> for PublicText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<'de> serde::Deserialize<'de> for PublicText {
    fn deserialize<R: serde::Deserializer<'de>>(reader: R) -> Result<Self, R::Error> {
        opaque::deserialize(reader).map(Self)
    }
}

/// Scratch for a sorted text table. Neither the map nor its strings grow
/// from an untrusted count. The caller fixes the final iteration order.
pub(super) fn distinct_text<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<impl ExactSizeIterator<Item = (String, String)>, D::Error> {
    Ok(distinct_pairs::<_, PublicText, PublicText>(decoder)?.map(|(key, value)| (key.0, value.0)))
}

#[derive(Debug, thiserror::Error)]
pub enum EncodeError {
    #[error("invalid encoded value")]
    Codec(#[source] super::PrivateCause),
    #[error("encoded payload allocation failed")]
    Allocation(#[from] std::collections::TryReserveError),
    #[error("encoded length changed after measurement")]
    LengthChanged,
    #[error("encoded payload exceeds its frame limit")]
    TooLarge,
}

/// Measure a value before reserving its frame.
///
/// # Errors
/// Refuses the first write past the contract ceiling or a serializer failure.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::exact::{driver::Scope, encoded_len};
/// fn unclassified(scope: &Scope<'_, u32>) { let _ = encoded_len(scope, &42_u32); }
/// ```
pub fn encoded_len<T: Payload + Encode + driver::Contract>(
    scope: &driver::Scope<'_, T>,
    value: &T,
) -> Result<usize, EncodeError> {
    measure(value, scope.bytes())
}

fn measure<T: Payload + Encode>(value: &T, limit: usize) -> Result<usize, EncodeError> {
    Sink::measure(limit).emit(|output| emit(value, output))
}

fn emit(value: &(impl Payload + Encode), output: impl std::io::Write) -> Result<(), EncodeError> {
    postcard::to_io(value, output)
        .map(|_| ())
        .map_err(EncodeError::codec)
}

/// Write one value into caller-owned storage and return only its used prefix.
/// On error the caller must discard the entire destination.
///
/// # Errors
/// The value cannot be encoded or the destination is too short.
pub fn encode_into<'a, T: Payload<Storage = Vec<u8>> + Encode + driver::Contract>(
    scope: &driver::Scope<'_, T>,
    value: &T,
    destination: &'a mut [u8],
) -> Result<&'a [u8], EncodeError> {
    let limit = destination.len().min(scope.bytes());
    let used = Sink::slice(&mut destination[..limit]).emit(|output| emit(value, output))?;
    Ok(&destination[..used])
}

/// Serialize a public value once, reserving storage as bytes arrive.
/// Mixed message enums require a checked projection at the application boundary.
///
/// # Errors
/// Allocation or encoding failed.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::{SecretsRequest, exact};
/// fn wrong(scope: &exact::driver::Scope<'_, impl exact::driver::Carries<SecretsRequest>>) {
///     let _ = exact::encode_bounded(scope, &SecretsRequest::SecretsState);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use sesame_types::v1::{Reply, SensitiveBytes, exact};
/// fn wrong(scope: &exact::driver::Scope<'_, impl exact::driver::Carries<Reply>>) {
/// let reply = Reply::SecretGet {
///     key: String::new(), value: SensitiveBytes::empty(), denial: None,
/// };
/// let _ = exact::encode_bounded(scope, &reply);
/// }
/// ```
pub fn encode_bounded<T: Payload<Storage = Vec<u8>> + Encode>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
) -> Result<Vec<u8>, EncodeError> {
    encode_bounded_with_suffix(scope, value, &[])
}

impl From<OutputError> for EncodeError {
    fn from(error: OutputError) -> Self {
        match error {
            OutputError::TooLarge => Self::TooLarge,
            OutputError::Allocation(source) => Self::Allocation(source),
        }
    }
}

#[cfg(test)]
struct Vector<T>(std::marker::PhantomData<T>);

#[cfg(test)]
impl<T> driver::Contract for Vector<T> {
    const BYTES: usize = 1024 * 1024;
}

#[cfg(test)]
impl<T> driver::Carries<T> for Vector<T> {}

#[cfg(test)]
pub(super) fn encode<T: Payload<Storage = Vec<u8>> + Encode>(
    value: &T,
) -> Result<Vec<u8>, EncodeError> {
    encode_bounded(&driver::Governance::start().scope::<Vector<T>>(), value)
}

// Only an inspected request may append an original positional field.
pub(super) fn encode_bounded_with_suffix<T: Payload<Storage = Vec<u8>> + Encode>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
    suffix: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    BoundedOutput::collect_with_suffix(scope.bytes(), suffix, |output| emit(value, output))
}

#[cfg(test)]
pub(super) fn encode_guarded<T: Payload<Storage = GuardedRecord> + Encode>(
    value: &T,
) -> Result<GuardedRecord, EncodeError> {
    encode_guarded_bounded(&driver::Governance::start().scope::<Vector<T>>(), value)
}

/// Encode one complete guarded message within its transport ceiling.
///
/// # Errors
/// Measurement, frame admission, allocation or prefix encoding failed.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::exact::{self, driver::{Scope, Carries}};
/// fn wrong(scope: &Scope<'_, impl Carries<u32>>) {
///     let _ = exact::encode_guarded_bounded(scope, &42_u32);
/// }
/// ```
///
/// ```compile_fail,E0271
/// use sesame_types::v1::{AuditGenesis, exact};
/// fn wrong(value: &AuditGenesis) {
///     let owner = exact::driver::Governance::start();
///     let _ = exact::encode_guarded_bounded(&owner.scope::<AuditGenesis>(), value);
/// }
/// ```
///
/// ```compile_fail,E0603
/// use sesame_types::v1::exact::encode_guarded_with_suffix;
/// ```
///
/// ```compile_fail,E0603
/// use sesame_types::v1::exact::encode_bounded_with_suffix;
/// ```
pub fn encode_guarded_bounded<T: Payload<Storage = GuardedRecord> + Encode>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
) -> Result<GuardedRecord, EncodeError> {
    encode_guarded_with_suffix(scope, value, &[])
}

pub(super) fn encode_guarded_with_suffix<T: Payload<Storage = GuardedRecord> + Encode>(
    scope: &driver::Scope<'_, impl driver::Carries<T>>,
    value: &T,
    suffix: &[u8],
) -> Result<GuardedRecord, EncodeError> {
    let available = scope
        .bytes()
        .checked_sub(suffix.len())
        .ok_or(EncodeError::TooLarge)?;
    fill_parts(value, measure(value, available)?, &[], suffix)
}

/// Frame a guarded payload without publishing a writable payload slice.
/// The header is computed only after the body fits its contract.
///
/// # Errors
/// Refuses an invalid header, excessive length, allocation failure or changed body size.
pub fn encode_framed<
    T: Payload<Storage = GuardedRecord> + Encode + driver::Contract,
    const N: usize,
>(
    scope: &driver::Scope<'_, T>,
    value: &T,
    header: impl FnOnce(usize) -> Result<[u8; N], EncodeError>,
) -> Result<GuardedRecord, EncodeError> {
    let len = encoded_len(scope, value)?;
    fill_parts(value, len, &header(len)?, &[])
}

fn fill_parts<T: Payload<Storage = GuardedRecord> + Encode>(
    value: &T,
    len: usize,
    header: &[u8],
    suffix: &[u8],
) -> Result<GuardedRecord, EncodeError> {
    super::bounded_output::guarded(
        len,
        header,
        suffix,
        EncodeError::TooLarge,
        || EncodeError::LengthChanged,
        |output| emit(value, output),
    )
}

/// Format-independent refusal. Only the contract owner knows whether a
/// syntactically valid value selects an unsupported schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error("invalid encoded value")]
    Malformed,
    #[error("trailing bytes")]
    Trailing,
    #[error("unsupported schema")]
    Unsupported,
    #[error("nesting limit exceeded")]
    DepthLimit,
    #[error("local resources unavailable")]
    LocalResource,
}

impl EncodeError {
    fn codec(cause: postcard::Error) -> Self {
        Self::Codec(super::PrivateCause::new(cause))
    }

    #[must_use]
    pub const fn codec_class(&self) -> DecodeError {
        match self {
            Self::Allocation(_) | Self::TooLarge => DecodeError::LocalResource,
            Self::Codec(_) | Self::LengthChanged => DecodeError::Malformed,
        }
    }
}

// Serde's visitor error channel accepts only Display. Preserve the local
// refusal separately for the duration of one synchronous parser invocation.
// No input, allocator, policy or task state crosses this boundary.
std::thread_local! {
    static REFUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn local_refusal<E: serde::de::Error>() -> E {
    REFUSED.set(true);
    E::custom(DecodeError::LocalResource)
}

pub(super) fn parse<T, E: serde::de::Error>(
    read: impl FnOnce() -> Result<T, E>,
) -> Result<T, (E, DecodeError)> {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            REFUSED.set(self.0);
        }
    }

    let _restore = Restore(REFUSED.replace(false));
    let result = read();
    if REFUSED.get() {
        // A visitor can catch a child error. Never publish its substitute.
        let cause = result
            .err()
            .unwrap_or_else(|| E::custom(DecodeError::LocalResource));
        Err((cause, DecodeError::LocalResource))
    } else {
        result.map_err(|error| (error, DecodeError::Malformed))
    }
}

#[cfg(test)]
std::thread_local! {
    static REFUSE_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

pub(super) fn acquire<T, F, E: serde::de::Error>(
    allocate: impl FnOnce() -> Result<T, F>,
) -> Result<T, E> {
    #[cfg(test)]
    if let Some(remaining) = REFUSE_AFTER.take() {
        let Some(next) = remaining.checked_sub(1) else {
            return Err(local_refusal());
        };
        REFUSE_AFTER.set(Some(next));
    }
    allocate().map_err(|_| local_refusal())
}

fn copy_text<E: serde::de::Error>(text: &str) -> Result<String, E> {
    acquire(|| super::own_text(text))
}

// A declared sequence length alone never authorizes allocation.
fn strings<'de, D: serde::Deserializer<'de>, T: Decode<'de>>(
    reader: D,
    extract: fn(T) -> String,
) -> Result<Vec<String>, D::Error> {
    reader.deserialize_seq(sequence::Collect(extract))
}

/// Check the borrowed field before allocating. A decoder that already owns
/// the string transfers its storage after the same admission decision.
pub(super) struct Text<T, F, G> {
    pub description: &'static str,
    pub admit: fn(&str) -> Result<(), F>,
    pub construct: fn(String) -> Result<T, G>,
}

impl<T, F: std::fmt::Display, G: std::fmt::Display> serde::de::Visitor<'_> for Text<T, F, G> {
    type Value = T;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.description)
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<T, E> {
        (self.admit)(value).map_err(E::custom)?;
        (self.construct)(copy_text::<E>(value)?).map_err(E::custom)
    }

    fn visit_string<E: serde::de::Error>(self, value: String) -> Result<T, E> {
        (self.admit)(&value).map_err(E::custom)?;
        (self.construct)(value).map_err(E::custom)
    }
}

/// Only contracts with a byte-string representation opt into this visitor.
pub(super) struct Utf8<V>(pub V);

impl<'de, V: serde::de::Visitor<'de>> serde::de::Visitor<'de> for Utf8<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.expecting(f)
    }

    fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
        let text = std::str::from_utf8(bytes).map_err(|_| E::custom("invalid UTF-8"))?;
        self.0.visit_str(text)
    }
}

/// Publish a decoded value only after the format confirms end of input.
/// JSON accepts insignificant whitespace; binary frames require an empty suffix.
///
/// # Errors
/// Invalid input or any additional item discards the decoded value.
pub(super) fn complete<T, E>(
    decoded: Result<T, E>,
    exhausted: impl FnOnce() -> Result<(), E>,
) -> Result<T, E> {
    let value = decoded?;
    exhausted()?;
    Ok(value)
}

impl<T: driver::Contract> driver::Scope<'_, T> {
    /// Admit the complete input before construction. The callback can
    /// retain independent fields but cannot take the decoded owner.
    ///
    /// # Errors
    /// Oversized input is malformed. Parser and storage errors retain their class.
    pub fn inspect<'input, R>(
        &self,
        bytes: &'input [u8],
        consume: impl FnOnce(&T) -> R,
    ) -> Result<R, DecodeError>
    where
        T: Decode<'input>,
    {
        let value = decode(self.admit(bytes).ok_or(DecodeError::Malformed)?)?;
        Ok(consume(&value))
    }
}

/// Borrow fields directly from a complete payload.
///
/// # Errors
/// Refuses malformed or truncated input and any unconsumed bytes.
pub fn decode<'de, T: Decode<'de>>(bytes: &'de [u8]) -> Result<T, DecodeError> {
    let mut rest = bytes;
    let decoded = parse(|| postcard::take_from_bytes(bytes)).map(|(value, remaining)| {
        rest = remaining;
        value
    });
    complete(decoded.map_err(|(_, class)| class), || {
        rest.is_empty().then_some(()).ok_or(DecodeError::Trailing)
    })
}

#[cfg(any(test, feature = "test-seams"))]
pub mod test_seams;

#[cfg(test)]
mod tests {
    use super::*;

    impl Payload for &str {
        type Storage = Vec<u8>;
    }

    impl driver::Contract for crate::v1::GuardedText {
        const BYTES: usize = 2;
    }

    impl driver::Contract for &str {
        const BYTES: usize = 2;
    }

    struct Envelope;
    impl driver::Contract for Envelope {
        const BYTES: usize = 4;
    }
    impl driver::Carries<&str> for Envelope {}
    impl driver::Carries<crate::v1::GuardedText> for Envelope {}

    fn assert_short_destination(error: &EncodeError) {
        assert!(matches!(error, EncodeError::TooLarge));
        assert_eq!(error.codec_class(), DecodeError::LocalResource);
        assert_eq!(
            crate::v1::Diagnostic(error).to_string(),
            "encoded payload exceeds its frame limit"
        );
        assert!(!format!("{error:?}").contains("SerializeBufferFull"));
    }

    #[test]
    fn visitor_refusals_survive_both_parsers_and_end_with_the_call() {
        use crate::v1::{AuditFrame, SensitiveBytes, TrustProfileName, archive};

        fn check<T: DecodeOwned + std::fmt::Debug>(binary: &[u8], json: &[u8]) {
            REFUSE_AFTER.set(Some(0));
            assert_eq!(decode::<T>(binary).unwrap_err(), DecodeError::LocalResource);
            assert_eq!(decode::<T>(&[]).unwrap_err(), DecodeError::Malformed);
            decode::<T>(binary).unwrap();
            REFUSE_AFTER.set(Some(0));
            let error = archive::decode::<T>(json).unwrap_err();
            assert_eq!(error.codec_class(), DecodeError::LocalResource);
            assert_eq!(error.class(), archive::Class::Data);
            assert!(!format!("{error:?} {error}").contains("private"));
            assert_eq!(
                archive::decode::<T>(b"!").unwrap_err().codec_class(),
                DecodeError::Malformed
            );
            archive::decode::<T>(json).unwrap();
        }
        check::<Option<IdentifierBytes<1>>>(&[1, 1, 7], b"[7]");
        check::<SensitiveBytes>(&[1, 7], b"[7]");
        check::<AuditFrame>(b"\x08private\n", br#""private\n""#);
        check::<TrustProfileName>(b"\x07private", br#""private""#);
        check::<crate::v1::FactorMetadata>(b"\x01\x01k\x07private", br#"{"k":"private"}"#);
        check::<crate::v1::FactorMetadata>(b"\x00", b"{}");
        check::<crate::v1::CapabilitySet>(&[1, 0], br#"{"capabilities":["Admin"]}"#);
    }

    #[test]
    fn nested_and_unwinding_visitors_restore_the_enclosing_decision() {
        type Error = serde::de::value::Error;
        let refused = parse(|| {
            let _: Error = local_refusal();
            assert_eq!(decode::<u8>(&[]), Err(DecodeError::Malformed));
            assert_eq!(decode::<u8>(&[7]), Ok(7));
            Ok::<_, Error>(())
        });
        assert_eq!(refused.unwrap_err().1, DecodeError::LocalResource);
        let outer = parse(|| {
            assert!(
                std::panic::catch_unwind(|| {
                    parse::<(), Error>(|| {
                        let _: Error = local_refusal();
                        panic!("interrupted visitor")
                    })
                })
                .is_err()
            );
            Err::<(), Error>(serde::de::Error::custom("local resources unavailable"))
        });
        assert_eq!(outer.unwrap_err().1, DecodeError::Malformed);
        let exhausted =
            parse(|| acquire::<_, _, Error>(|| Vec::<u8>::new().try_reserve_exact(usize::MAX)));
        assert_eq!(exhausted.unwrap_err().1, DecodeError::LocalResource);
    }

    #[test]
    fn public_encoding_obeys_the_inclusive_limit() {
        let owner = driver::Governance::start();
        let scope = owner.scope::<Envelope>();
        assert_eq!(
            encode_bounded(&scope.within_transport(3), &"ab").unwrap(),
            b"\x02ab"
        );
        for limit in 0..3 {
            assert!(matches!(
                encode_bounded(&scope.within_transport(limit), &"ab"),
                Err(EncodeError::TooLarge)
            ));
        }
    }

    #[test]
    fn plain_output_serializes_once_and_preserves_large_fields() {
        struct Once(std::cell::Cell<usize>);
        impl Payload for Once {
            type Storage = Vec<u8>;
        }
        impl serde::Serialize for Once {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.set(self.0.get() + 1);
                serializer.serialize_bytes(&[42; 4096])
            }
        }
        let value = Once(std::cell::Cell::new(0));
        let bytes = encode(&value).unwrap();
        assert_eq!(value.0.get(), 1);
        assert_eq!(&bytes[..2], &[0x80, 0x20]);
        assert_eq!(&bytes[2..], &[42; 4096]);
    }

    #[test]
    fn changed_length_never_publishes_a_guarded_prefix() {
        struct Changing(std::cell::Cell<bool>);
        impl Payload for Changing {
            type Storage = GuardedRecord;
        }
        impl serde::Serialize for Changing {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let long = self.0.replace(!self.0.get());
                serializer.serialize_str(if long { "long" } else { "x" })
            }
        }
        for long_first in [true, false] {
            let error = encode_guarded(&Changing(std::cell::Cell::new(long_first))).unwrap_err();
            assert!(matches!(error, EncodeError::LengthChanged));
            assert_eq!(error.codec_class(), DecodeError::Malformed);
        }
    }

    #[test]
    fn encoding_publishes_only_the_complete_measured_value() {
        let mut bytes = [0xff; 3];
        let owner = driver::Governance::start();
        let text = owner.scope::<&str>();
        assert_eq!(text.inspect(b"\x01a", |s| s.len()), Ok(1));
        assert_eq!(
            text.inspect(b"\x02ab", |_| panic!("oversize value dispatched")),
            Err::<(), _>(DecodeError::Malformed)
        );
        assert_eq!(encoded_len(&text, &"a").unwrap(), 2);
        assert_short_destination(&encoded_len(&text, &"ab").unwrap_err());
        assert_short_destination(&encode_into(&text, &"ab", &mut bytes).unwrap_err());
        assert_eq!(bytes[2], 0xff);
        let plain = encode(&"a").unwrap();
        assert_eq!(plain, [1, b'a']);
        assert!(plain.capacity() > plain.len());
        assert_eq!(
            encode_bounded_with_suffix(&owner.scope::<Envelope>(), &"a", b"bc").unwrap(),
            b"\x01abc"
        );
        for limit in 0..4 {
            assert!(matches!(
                encode_bounded_with_suffix(
                    &owner.scope::<Envelope>().within_transport(limit),
                    &"a",
                    b"bc"
                ),
                Err(EncodeError::TooLarge)
            ));
        }
        let secret = crate::v1::GuardedText::try_from("a").unwrap();
        let scope = owner.scope();
        let excess = crate::v1::GuardedText::try_from("ab").unwrap();
        assert_short_destination(
            &encode_framed(&scope, &excess, |_| -> Result<[u8; 1], _> {
                panic!("oversized body reached framing")
            })
            .unwrap_err(),
        );
        let framed = encode_framed(&scope, &secret, |length| {
            assert_eq!(length, 2);
            Ok([9])
        })
        .unwrap();
        assert_eq!(framed.as_ref(), &[9, 1, b'a']);
        assert_eq!(encode_guarded(&secret).unwrap().as_ref(), &[1, b'a']);
        assert_eq!(
            encode_guarded_with_suffix(&owner.scope::<Envelope>(), &secret, b"bc")
                .unwrap()
                .as_ref(),
            b"\x01abc"
        );
        assert!(matches!(
            encode_guarded_with_suffix(
                &owner.scope::<Envelope>().within_transport(3),
                &secret,
                b"bc"
            ),
            Err(EncodeError::TooLarge)
        ));
        assert_eq!(encode_into(&text, &"a", &mut bytes).unwrap(), &[1, b'a']);
        assert_eq!(bytes, [1, b'a', 0xff]);
        assert!(matches!(
            fill_parts(&secret, 3, &[], &[]),
            Err(EncodeError::LengthChanged)
        ));
        assert_short_destination(&encode_into(&text, &"a", &mut bytes[..1]).unwrap_err());
        for (header, suffix) in [(b"x".as_slice(), &[][..]), (&[][..], b"x".as_slice())] {
            assert!(matches!(
                fill_parts(&secret, usize::MAX, header, suffix),
                Err(EncodeError::TooLarge)
            ));
        }
    }

    #[test]
    fn borrows_only_a_complete_string() {
        let bytes = [1, b'a', 0];
        let text: &str = decode(&bytes[..2]).unwrap();
        assert_eq!(text.as_ptr(), bytes[1..].as_ptr());
        assert_eq!(decode::<&str>(&bytes[..1]), Err(DecodeError::Malformed));
        assert_eq!(decode::<&str>(&bytes), Err(DecodeError::Trailing));
    }
}
