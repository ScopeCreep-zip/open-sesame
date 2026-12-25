//! Exact JSON input for bounded machine records. Every object checks decoded
//! names, including objects inside sequences, optional fields and enum payloads.

use super::{GuardedRecord, bounded_output::Sink, exact};
use serde::Deserializer;
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, EnumAccess, Error as _, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use std::collections::BTreeSet;
use std::marker::PhantomData;

/// Stable record failure classes, independent of the underlying parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Io,
    Syntax,
    Data,
    Eof,
}

/// Parser messages may contain private input. Expose only structured diagnostics.
#[derive(thiserror::Error)]
#[error("record processing failed")]
pub struct Error {
    class: Class,
    position: Option<(usize, usize)>,
    refusal: exact::DecodeError,
    #[source]
    cause: Cause,
}

// Storage refusal must not require allocating another error. Only the
// format-specific cause needs a disclosure boundary.
#[derive(Debug, thiserror::Error)]
enum Cause {
    #[error(transparent)]
    Frame(#[from] super::log_frame::Invalid),
    #[error(transparent)]
    Output(#[from] super::OutputError),
    #[error("invalid record")]
    Format(#[source] super::PrivateCause),
}

impl From<super::OutputError> for Error {
    fn from(error: super::OutputError) -> Self {
        Self {
            class: Class::Io,
            position: None,
            refusal: exact::DecodeError::LocalResource,
            cause: Cause::Output(error),
        }
    }
}

impl Error {
    fn input(bytes: &[u8], error: serde_json::Error) -> Self {
        // serde_json groups recursion refusal with syntax. Its recursion
        // check points at the unopened container. Never inspect the error
        // message: custom errors can include both input and fake positions.
        if error.is_syntax() && at_depth_limit(bytes, error.line(), error.column()) {
            Self::format(error, exact::DecodeError::DepthLimit)
        } else {
            Self::processing(error)
        }
    }

    fn processing(error: serde_json::Error) -> Self {
        let kind = if error.is_io() {
            exact::DecodeError::LocalResource
        } else {
            exact::DecodeError::Malformed
        };
        Self::format(error, kind)
    }

    fn format(error: serde_json::Error, refusal: exact::DecodeError) -> Self {
        let class = match error.classify() {
            serde_json::error::Category::Io => Class::Io,
            serde_json::error::Category::Syntax => Class::Syntax,
            serde_json::error::Category::Data => Class::Data,
            serde_json::error::Category::Eof => Class::Eof,
        };
        Self {
            class,
            position: (error.line() != 0).then(|| (error.line(), error.column())),
            refusal,
            cause: Cause::Format(super::PrivateCause::new(error)),
        }
    }

    /// Contract refusal, independent of the local parser position and category.
    #[must_use]
    pub const fn codec_class(&self) -> exact::DecodeError {
        self.refusal
    }

    #[must_use]
    pub const fn class(&self) -> Class {
        self.class
    }

    #[must_use]
    pub fn position(&self) -> Option<(Class, usize, usize)> {
        self.position.map(|(row, column)| (self.class, row, column))
    }
}

// Only examine the prefix up to a syntax error. Delimiters in quoted
// strings and bytes after a failed parse cannot contribute to its depth.
fn at_depth_limit(bytes: &[u8], line: usize, column: usize) -> bool {
    const RECURSION_LIMIT: usize = 128;
    let mut containers = [0_u8; RECURSION_LIMIT];
    let mut depth = 0_usize;
    let mut previous = None;
    let mut quoted = false;
    let mut escaped = false;
    let mut row = 1;
    let mut position = 0;
    for &byte in bytes {
        position += 1;
        if (row, position) == (line, column) {
            return !quoted
                && matches!(byte, b'[' | b'{')
                && depth == RECURSION_LIMIT - 1
                && matches!(
                    (containers[depth - 1], previous),
                    (b'[', Some(b'[' | b',')) | (b'{', Some(b':'))
                );
        }
        if byte == b'\n' {
            row += 1;
            position = 0;
        }
        if escaped {
            escaped = false;
        } else if byte == b'"' {
            quoted = !quoted;
            previous = Some(byte);
        } else if quoted {
            escaped = byte == b'\\';
        } else {
            match byte {
                b'[' | b'{' => {
                    if depth == RECURSION_LIMIT - 1 {
                        return false;
                    }
                    containers[depth] = byte;
                    depth += 1;
                }
                b']' | b'}' => depth = depth.saturating_sub(1),
                b' ' | b'\r' | b'\n' | b'\t' => continue,
                _ => {}
            }
            previous = Some(byte);
        }
    }
    false
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Error")
            .field("class", &self.class())
            .field("position", &self.position())
            .finish()
    }
}

/// Encode a public payload under its grant, reserving LF outside the grant.
///
/// # Errors
/// Refuses capacity overflow, failed serialization and invalid framing.
pub fn frame<T: Record<Storage = Vec<u8>> + exact::Encode>(
    scope: &exact::driver::Scope<'_, T::Limits>,
    value: &T,
) -> Result<super::log_frame::Frame, Error> {
    let limit = scope
        .file_bytes()
        .checked_add(1)
        .ok_or(super::OutputError::TooLarge)?;
    let mut writer = super::log_frame::Writer::new(limit);
    write(&mut writer, value)?;
    writer.finish().map_err(|error| Error {
        class: Class::Data,
        position: None,
        refusal: exact::DecodeError::Malformed,
        cause: Cause::Frame(error),
    })
}

/// Stream an ordinary record into the owner's bounded log frame.
///
/// # Errors
/// Any refusal invalidates the frame, including bytes written before this call.
pub fn write(
    output: &mut super::log_frame::Writer,
    value: &(impl exact::Payload<Storage = Vec<u8>> + exact::Encode),
) -> Result<(), Error> {
    output.append(|frame| compact(frame, value))
}

fn compact(
    output: impl std::io::Write,
    value: &(impl exact::Payload + exact::Encode),
) -> Result<(), Error> {
    serde_json::to_writer(output, value).map_err(Error::processing)
}

/// Emit a complete ordinary record into a fixed destination.
///
/// # Errors
/// A failed encoding invalidates the entire destination.
pub fn encode_into<'a>(
    value: &(impl exact::Payload<Storage = Vec<u8>> + exact::Encode),
    destination: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let used = Sink::slice(destination).emit(|output| compact(output, value))?;
    Ok(&destination[..used])
}

/// Commit a compact transcript without exposing its bytes or a partial hash.
///
/// # Errors
/// Refuses a failed serializer or a transcript exceeding its contract.
///
/// ```compile_fail,E0277
/// let owner = sesame_types::v1::exact::driver::Governance::start();
/// let _ = sesame_types::v1::archive::commitment(&owner.scope(), &42_u32);
/// ```
pub fn commitment<T: Record<Storage = Vec<u8>> + exact::Encode>(
    scope: &exact::driver::Scope<'_, T::Limits>,
    value: &T,
) -> Result<[u8; 32], Error> {
    let mut hash = blake3::Hasher::new();
    Sink::commitment(&mut hash, scope.bytes()).emit(|output| compact(output, value))?;
    Ok(*hash.finalize().as_bytes())
}

/// Encode a public record subject to the reader's inclusive ceiling.
///
/// # Errors
/// Rejects invalid values, allocation refusal and oversize output.
///
/// ```compile_fail,E0308
/// use sesame_types::v1::{archive, AuditCheckpoint, AuditGenesis, exact::driver::Scope};
/// fn substitute(scope: &Scope<'_, AuditGenesis>, value: &AuditCheckpoint) {
///     let _ = archive::encode_public(scope, value);
/// }
/// ```
pub fn encode_public<T: Record<Storage = Vec<u8>> + exact::Encode>(
    scope: &exact::driver::Scope<'_, T::Limits>,
    value: &T,
) -> Result<Vec<u8>, PublicError> {
    collect(scope.bytes(), |output| compact(output, value))
}

/// Encode the indented metadata representation within its file limit.
///
/// # Errors
/// Rejects invalid values, allocation refusal and oversize output.
///
/// ```compile_fail,E0308
/// use sesame_types::v1::{archive, exact::{Encode, driver::{Contract, Scope}}};
/// fn substitute<T, U: Contract>(scope: &Scope<'_, U>, value: &T)
/// where T: archive::Record<Limits = T, Storage = Vec<u8>> + Contract + Encode {
///     let _ = archive::encode_pretty::<T>(scope, value);
/// }
/// ```
pub fn encode_pretty<T: Record<Storage = Vec<u8>> + exact::Encode>(
    scope: &exact::driver::Scope<'_, T::Limits>,
    value: &T,
) -> Result<Vec<u8>, PublicError> {
    collect(scope.bytes(), |output| {
        serde_json::to_writer_pretty(output, value).map_err(Error::processing)
    })
}

fn collect(
    size: usize,
    encode: impl FnOnce(&mut super::BoundedOutput) -> Result<(), Error>,
) -> Result<Vec<u8>, PublicError> {
    super::BoundedOutput::collect(size, |output| {
        encode(output).map_err(|error| PublicError::Invalid(error.into()))
    })
}

#[derive(Debug, thiserror::Error)]
pub enum PublicError {
    #[error("invalid public record")]
    Invalid(#[source] super::PrivateCause),
    #[error(transparent)]
    Output(#[from] super::OutputError),
}

/// A standalone record owns its contract. Envelopes of a single exchange
/// can instead declare that exchange as their common admission authority.
pub trait Record: exact::Payload {
    type Limits: exact::driver::Contract;
}

impl<T: exact::Payload + exact::driver::Contract> Record for T {
    type Limits = Self;
}

/// Measure escaped bytes without retaining them, then fill one guarded frame.
/// The second pass must consume the entire reservation.
///
/// # Errors
/// Returns the writer's refusal kind or invalid data for a schema refusal.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::exact::driver::{Contract, Scope};
/// fn attempt(scope: &Scope<'_, impl Contract>) {
///     let _ = sesame_types::v1::archive::encode_guarded(scope, &42_u32);
/// }
/// ```
pub fn encode_guarded<T: Record<Storage = GuardedRecord> + exact::Encode>(
    scope: &exact::driver::Scope<'_, T::Limits>,
    value: &T,
) -> Result<GuardedRecord, GuardedError> {
    let size = Sink::measure(scope.bytes()).emit(|output| compact(output, value))?;
    super::bounded_output::guarded(
        size,
        &[],
        &[],
        GuardedError::TooLarge,
        || GuardedError::Invalid,
        |output| compact(output, value).map_err(Into::into),
    )
}

#[derive(Debug, thiserror::Error)]
pub enum GuardedError {
    #[error("record exceeds size limit")]
    TooLarge,
    #[error("record allocation refused")]
    Allocation(#[from] std::collections::TryReserveError),
    #[error("invalid record encoding")]
    Invalid,
}

impl From<Error> for GuardedError {
    fn from(error: Error) -> Self {
        match error.cause {
            Cause::Output(super::OutputError::TooLarge) => Self::TooLarge,
            Cause::Output(super::OutputError::Allocation(cause)) => Self::Allocation(cause),
            Cause::Format(_) | Cause::Frame(_) => Self::Invalid,
        }
    }
}

fn read<'de, S: DeserializeSeed<'de>>(bytes: &'de [u8], seed: S) -> Result<S::Value, Error> {
    #[expect(
        clippy::disallowed_methods,
        reason = "archive owns strict JSON input and exhaustion"
    )]
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let value = exact::parse(|| seed.deserialize(Strict(&mut input))).map_err(|(error, class)| {
        if class == exact::DecodeError::LocalResource {
            Error::format(error, class)
        } else {
            Error::input(bytes, error)
        }
    });
    exact::complete(value, || {
        input
            .end()
            .map_err(|error| Error::format(error, exact::DecodeError::Trailing))
    })
}

/// Admission precedes parsing, including for malformed oversized frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    #[error("record exceeds size limit")]
    TooLarge,
    #[error(transparent)]
    Codec(#[from] exact::DecodeError),
}

/// Decode a peer record without retaining any input in the failure.
///
/// # Errors
/// Separates oversize, invalid data, trailing input and local refusal.
pub fn decode_record<'de, T: Record + exact::Decode<'de>>(
    scope: &exact::driver::Scope<'_, T::Limits>,
    bytes: &'de [u8],
) -> Result<T, InputError> {
    read_record(scope, bytes, PhantomData::<T>)
        .map_err(|error| InputError::Codec(error.codec_class()))?
        .ok_or(InputError::TooLarge)
}

// Local readers retain the positioned cause. Peer readers expose only its
// class. None always means the complete input was refused before parsing.
fn read_record<'de, T: exact::driver::Contract, S: DeserializeSeed<'de>>(
    scope: &exact::driver::Scope<'_, T>,
    bytes: &'de [u8],
    seed: S,
) -> Result<Option<S::Value>, Error> {
    scope
        .admit(bytes)
        .map(|input| read(input, seed))
        .transpose()
}

/// Read a complete local record, retaining the private parser position.
///
/// # Errors
/// Refuses input outside the grant before inspecting its contents.
pub fn decode_local<'de, T: Record + exact::Decode<'de>>(
    scope: &exact::driver::Scope<'_, T::Limits>,
    bytes: &'de [u8],
) -> Result<T, Error> {
    read_record(scope, bytes, PhantomData::<T>)?.ok_or_else(|| super::OutputError::TooLarge.into())
}

/// Decode one complete item. The record owner bounds the input before calling.
///
/// # Errors
/// Rejects ambiguous objects, invalid data, or a trailing item.
pub fn decode<'de, T: exact::Decode<'de>>(bytes: &'de [u8]) -> Result<T, Error> {
    read(bytes, PhantomData::<T>)
}

/// The external document owner supplies the selection and the whole-input
/// ceiling together. Field lengths count decoded UTF-8 bytes.
pub trait StringFields<const N: usize>: exact::driver::Contract {
    fn fields(&self) -> [(&str, usize); N];
}

/// Select required strings with inclusive decoded UTF-8 byte limits. Unselected
/// values still pass through the recursive duplicate checks.
///
/// # Errors
/// Returns allocation failure separately from malformed or oversized input.
pub fn string_fields<T: StringFields<N>, const N: usize>(
    scope: &exact::driver::Scope<'_, T>,
    bytes: &[u8],
    selection: &T,
) -> Result<Result<[String; N], Error>, std::collections::TryReserveError> {
    select_strings(scope, bytes, selection, String::try_reserve_exact)
}

// RawValue borrows the scanned token. Price escapes before the decoder
// can grow its unescaping scratch or the destination can reserve space.
fn string_size(raw: &str, limit: usize) -> Option<usize> {
    let mut rest = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut size = 0_usize;
    while let Some((plain, escape)) = rest.split_once('\\') {
        size = size.checked_add(plain.len())?;
        if size >= limit {
            return None;
        }
        if let Some(hex) = escape.strip_prefix('u') {
            let (digits, tail) = hex.split_at_checked(4)?;
            let unit = u16::from_str_radix(digits, 16).ok()?;
            // Each half of a valid pair contributes two bytes. The decoder
            // rejects unpaired surrogates before publishing the string.
            let width = char::from_u32(u32::from(unit)).map_or(2, char::len_utf8);
            size = size.checked_add(width)?;
            rest = tail;
        } else {
            size = size.checked_add(1)?;
            rest = escape.get(1..)?;
        }
    }
    size.checked_add(rest.len())
        .filter(|&length| length <= limit)
}

type Reserve = fn(&mut String, usize) -> Result<(), std::collections::TryReserveError>;

fn select_strings<T: StringFields<N>, const N: usize>(
    scope: &exact::driver::Scope<'_, T>,
    bytes: &[u8],
    selection: &T,
    reserve: Reserve,
) -> Result<Result<[String; N], Error>, std::collections::TryReserveError> {
    struct Text<'a>(
        usize,
        Reserve,
        &'a mut Option<std::collections::TryReserveError>,
    );
    impl Visitor<'_> for Text<'_> {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a bounded string")
        }
        fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
            if value.len() != self.0 {
                return Err(E::custom("inconsistent string length"));
            }
            let mut output = String::new();
            (self.1)(&mut output, value.len()).map_err(|error| {
                *self.2 = Some(error);
                E::custom("field allocation refused")
            })?;
            output.push_str(value);
            Ok(output)
        }
    }
    struct Fields<'a, const N: usize>(
        [(&'a str, usize); N],
        Reserve,
        &'a mut Option<std::collections::TryReserveError>,
    );
    impl<'de, const N: usize> DeserializeSeed<'de> for Fields<'_, N> {
        type Value = [String; N];

        fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
            input.deserialize_map(self)
        }
    }
    impl<'de, const N: usize> Visitor<'de> for Fields<'_, N> {
        type Value = [String; N];

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object with the requested string fields")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut values = std::array::from_fn(|_| String::new());
            let mut remaining = N;
            while let Some(key) = map.next_key::<String>()? {
                if let Some(index) = self.0.iter().position(|&(name, _)| name == key) {
                    let raw: &'de serde_json::value::RawValue = map.next_value()?;
                    let size = string_size(raw.get(), self.0[index].1)
                        .ok_or_else(|| A::Error::custom("invalid or oversized string field"))?;
                    values[index] = raw
                        .deserialize_str(Text(size, self.1, self.2))
                        .map_err(A::Error::custom)?;
                    remaining -= 1;
                } else {
                    map.next_value::<de::IgnoredAny>()?;
                }
            }
            if remaining != 0 {
                return Err(A::Error::custom("missing required string field"));
            }
            Ok(values)
        }
    }
    let mut refused = None;
    let result = read_record(
        scope,
        bytes,
        Fields(selection.fields(), reserve, &mut refused),
    )
    .and_then(|value| value.ok_or_else(|| super::OutputError::TooLarge.into()));
    match refused {
        Some(error) => Err(error),
        None => Ok(result),
    }
}

/// Read a bounded local record, preserving a private, positioned cause.
///
/// # Errors
/// Returns only the record owner's fixed description in diagnostics.
pub fn stored<'de, T: exact::Decode<'de>>(
    bytes: &'de [u8],
    detail: &'static str,
) -> super::Result<T> {
    decode(bytes).map_err(|error| super::Error::InvalidRecord {
        detail,
        cause: error.into(),
    })
}

/// Select a version only after consuming an unambiguous, syntactically valid
/// object. The version may be its last field. Only the selected schema runs.
///
/// # Errors
/// Rejects missing or invalid versions, invalid documents and current-schema
/// errors. An incompatible version is returned as the inner error.
/// An oversized document is refused before inspecting the version.
///
/// ```compile_fail,E0308
/// use sesame_types::v1::{archive, exact::{DecodeOwned, driver::{Contract, Scope}}};
/// fn substitute<T, U: Contract>(scope: &Scope<'_, U>)
/// where T: archive::Record<Limits = T> + Contract + DecodeOwned {
///     let _ = archive::versioned::<T, 1>(scope, b"{}");
/// }
/// ```
pub fn versioned<T: Record + exact::DecodeOwned, const SUPPORTED: u32>(
    scope: &exact::driver::Scope<'_, T::Limits>,
    bytes: &[u8],
) -> Result<Result<T, u32>, Error> {
    struct Document<T, const VERSION: u32>(PhantomData<T>);
    impl<'de, T: DeserializeOwned, const VERSION: u32> DeserializeSeed<'de> for Document<T, VERSION> {
        type Value = Result<T, u32>;
        fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
            input.deserialize_map(self)
        }
    }
    impl<'de, T: DeserializeOwned, const VERSION: u32> Visitor<'de> for Document<T, VERSION> {
        type Value = Result<T, u32>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a versioned object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut supported = false;
            let mut body = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if key == "version" {
                    let found = map.next_value::<u32>()?;
                    if found != VERSION {
                        // Release fields seen before the version. Continue through
                        // Strict so even discarded subtrees must be unambiguous.
                        drop(body);
                        while map
                            .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                            .is_some()
                        {}
                        return Ok(Err(found));
                    }
                    supported = true;
                } else {
                    body.insert(key, map.next_value()?);
                }
            }
            if !supported {
                return Err(A::Error::missing_field("version"));
            }
            T::deserialize(serde_json::Value::Object(body))
                .map(Ok)
                .map_err(A::Error::custom)
        }
    }
    read_record(scope, bytes, Document::<T, SUPPORTED>(PhantomData))?
        .ok_or_else(|| super::OutputError::TooLarge.into())
}

struct Strict<T>(T);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Strict<S> {
    type Value = S::Value;
    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
        self.0.deserialize(Strict(input))
    }
}

struct Distinct<'de, A> {
    map: A,
    names: BTreeSet<std::borrow::Cow<'de, str>>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Distinct<'de, A> {
    type Error = A::Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        self.map.next_key_seed(Key(seed, &mut self.names))
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, A::Error> {
        self.map.next_value_seed(Strict(seed))
    }
}

// Keep the JSON key deserializer in charge of scalar syntax and borrowing.
// A string-only intermediate loses numeric keys and the input lifetime.
struct Key<'a, 'de, T>(T, &'a mut BTreeSet<std::borrow::Cow<'de, str>>);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Key<'_, 'de, S> {
    type Value = S::Value;
    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
        self.0.deserialize(Key(input, self.1))
    }
}

macro_rules! delegate {
    ($wrapper:ident, $visitor:ident => $wrap:expr; $($method:ident $(($($arg:ident: $ty:ty),+))?),+ $(,)?) => {
        $(fn $method<V: Visitor<'de>>(self, $($($arg: $ty,)+)? $visitor: V) -> Result<V::Value, D::Error> {
            let $wrapper = self;
            $wrapper.0.$method($($($arg,)+)? $wrap)
        })+
    };
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Key<'_, 'de, D> {
    type Error = D::Error;
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        self.0.deserialize_str(Key(visitor, self.1))
    }
    serde::forward_to_deserialize_any! {
        str string char unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
    }
    delegate! {
        key, visitor => Key(visitor, key.1);
        deserialize_bool, deserialize_i8, deserialize_i16, deserialize_i32, deserialize_i64,
        deserialize_i128, deserialize_u8, deserialize_u16, deserialize_u32, deserialize_u64,
        deserialize_u128, deserialize_f32, deserialize_f64, deserialize_bytes, deserialize_byte_buf,
        deserialize_enum(name: &'static str, variants: &'static [&'static str])
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        visitor.visit_some(self)
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        visitor.visit_newtype_struct(self)
    }
}

impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for Key<'_, 'de, A> {
    type Error = A::Error;
    type Variant = A::Variant;
    fn variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<(S::Value, A::Variant), A::Error> {
        self.0.variant_seed(Key(seed, self.1))
    }
}

impl<'de, T> Key<'_, 'de, T> {
    fn admit<E: de::Error>(self, name: std::borrow::Cow<'de, str>) -> Result<T, E> {
        if self.1.insert(name) {
            Ok(self.0)
        } else {
            Err(E::custom("duplicate record key"))
        }
    }
}

macro_rules! key_values {
    ($($method:ident: $ty:ty),+ $(,)?) => {
        $(fn $method<E: de::Error>(self, value: $ty) -> Result<Self::Value, E> {
            self.admit::<E>(value.to_string().into())?.$method(value)
        })+
    };
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Key<'_, 'de, V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.expecting(f)
    }
    key_values! {
        visit_bool: bool, visit_i64: i64, visit_u64: u64, visit_i128: i128, visit_u128: u128,
        visit_f32: f32, visit_f64: f64, visit_str: &str,
    }
    fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<V::Value, E> {
        self.admit::<E>(value.into())?.visit_borrowed_str(value)
    }
    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<V::Value, E> {
        let name = std::str::from_utf8(value).map_err(E::custom)?;
        self.admit::<E>(name.to_owned().into())?.visit_bytes(value)
    }
    fn visit_borrowed_bytes<E: de::Error>(self, value: &'de [u8]) -> Result<V::Value, E> {
        let name = std::str::from_utf8(value).map_err(E::custom)?;
        self.admit::<E>(name.into())?.visit_borrowed_bytes(value)
    }
    fn visit_enum<A: EnumAccess<'de>>(self, input: A) -> Result<V::Value, A::Error> {
        self.0.visit_enum(Key(input, self.1))
    }
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Strict<A> {
    type Error = A::Error;
    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, A::Error> {
        self.0.next_element_seed(Strict(seed))
    }
}

impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for Strict<A> {
    type Error = A::Error;
    type Variant = Strict<A::Variant>;
    fn variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<(S::Value, Self::Variant), A::Error> {
        self.0
            .variant_seed(seed)
            .map(|(key, value)| (key, Strict(value)))
    }
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Strict<A> {
    type Error = A::Error;
    fn unit_variant(self) -> Result<(), A::Error> {
        self.0.unit_variant()
    }
    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, A::Error> {
        self.0.newtype_variant_seed(Strict(seed))
    }
    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, A::Error> {
        self.0.tuple_variant(len, Strict(visitor))
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, A::Error> {
        self.0.struct_variant(fields, Strict(visitor))
    }
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Strict<D> {
    type Error = D::Error;
    delegate! {
        input, visitor => Strict(visitor);
        deserialize_any, deserialize_bool, deserialize_i8, deserialize_i16, deserialize_i32,
        deserialize_i64, deserialize_i128, deserialize_u8, deserialize_u16, deserialize_u32,
        deserialize_u64, deserialize_u128, deserialize_f32, deserialize_f64, deserialize_char,
        deserialize_str, deserialize_string, deserialize_bytes, deserialize_byte_buf,
        deserialize_option, deserialize_unit, deserialize_seq, deserialize_map, deserialize_identifier,
        deserialize_unit_struct(name: &'static str), deserialize_newtype_struct(name: &'static str),
        deserialize_tuple(len: usize), deserialize_tuple_struct(name: &'static str, len: usize),
        deserialize_struct(name: &'static str, fields: &'static [&'static str]),
        deserialize_enum(name: &'static str, variants: &'static [&'static str]),
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        self.deserialize_any(visitor)
    }
}

macro_rules! scalars {
    ($($method:ident: $ty:ty),+ $(,)?) => {
        $(fn $method<E: de::Error>(self, value: $ty) -> Result<Self::Value, E> {
            self.0.$method(value)
        })+
    };
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Strict<V> {
    type Value = V::Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.expecting(f)
    }
    scalars! {
        visit_bool: bool, visit_i64: i64, visit_u64: u64, visit_i128: i128, visit_u128: u128,
        visit_f64: f64, visit_str: &str, visit_borrowed_str: &'de str, visit_string: String,
        visit_bytes: &[u8], visit_borrowed_bytes: &'de [u8], visit_byte_buf: Vec<u8>,
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.0.visit_unit()
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.0.visit_none()
    }
    fn visit_some<D: Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
        self.0.visit_some(Strict(input))
    }
    fn visit_newtype_struct<D: Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
        self.0.visit_newtype_struct(Strict(input))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, input: A) -> Result<Self::Value, A::Error> {
        self.0.visit_seq(Strict(input))
    }
    fn visit_enum<A: EnumAccess<'de>>(self, input: A) -> Result<Self::Value, A::Error> {
        self.0.visit_enum(Strict(input))
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(Distinct {
            map,
            names: BTreeSet::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::collections::{BTreeMap, HashMap};
    type Table = BTreeMap<String, u32>;

    struct Selection<const N: usize>([(&'static str, usize); N]);

    impl<const N: usize> exact::driver::Contract for Selection<N> {
        const BYTES: usize = 32 * 1024;
    }

    impl<const N: usize> StringFields<N> for Selection<N> {
        fn fields(&self) -> [(&str, usize); N] {
            self.0
        }
    }

    #[test]
    fn selected_fields_require_unique_strings_and_check_skipped_objects() {
        let fields = Selection([("b", 2), ("a", 0)]);
        let owner = exact::driver::Governance::start();
        let input = br#"{"a":"","extra":[1,null],"b":"ok"}"#;
        let scope = owner.scope::<Selection<2>>().within_transport(input.len());
        let refused = string_fields(&scope.within_transport(input.len() - 1), input, &fields)
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.codec_class(), exact::DecodeError::LocalResource);
        assert_eq!(refused.position(), None);
        assert_eq!(
            string_fields(&scope, input, &fields).unwrap().unwrap(),
            ["ok", ""]
        );
        for input in [
            br#"{"a":""}"#.as_slice(),
            br#"{"a":"","b":["ok"]}"#,
            br#"{"a":"","b":"ok","\u0062":"ok"}"#,
            br#"{"a":"","b":"ok","extra":{"k":1,"k":2}}"#,
            br#"{"a":"","b":"ok"}{}"#,
        ] {
            assert!(
                string_fields(&owner.scope(), input, &fields)
                    .unwrap()
                    .is_err()
            );
        }
    }

    #[test]
    fn oversized_checkpoint_never_requests_destination_storage() {
        let owner = exact::driver::Governance::start();
        let scope = owner.scope::<Selection<1>>();
        let field = Selection([("checkpoint", 4096)]);
        for token in [
            "x".repeat(4097),
            r"\u0020".repeat(4097),
            r"\ud83d\ude00".repeat(1025),
        ] {
            let document = format!(r#"{{"checkpoint":"{token}"}}"#);
            assert!(
                select_strings(&scope, document.as_bytes(), &field, |_, _| panic!(
                    "reserved oversized field"
                ))
                .unwrap()
                .is_err()
            );
        }
        let exact = format!(r#"{{"checkpoint":"{}"}}"#, r"\ud83d\ude00".repeat(1024));
        let [value] = select_strings(&scope, exact.as_bytes(), &field, |text, size| {
            assert_eq!(size, 4096);
            text.try_reserve_exact(size)
        })
        .unwrap()
        .unwrap();
        assert_eq!(value, "😀".repeat(1024));
        assert!(
            select_strings(&scope, exact.as_bytes(), &field, |text, _| text
                .try_reserve_exact(usize::MAX))
            .is_err()
        );
        assert_eq!(
            string_fields(&scope, br#"{"a":"\"\\\u00e9"}"#, &Selection([("a", 4)]))
                .unwrap()
                .unwrap(),
            ["\"\\é"]
        );
        assert!(
            string_fields(&scope, br#"{"a":"\ud800"}"#, &Selection([("a", 4)]))
                .unwrap()
                .is_err()
        );
    }

    #[test]
    fn guarded_output_requires_the_complete_measured_length() {
        struct Changing(std::cell::Cell<bool>);
        impl exact::Payload for Changing {
            type Storage = GuardedRecord;
        }
        #[derive(serde::Serialize)]
        struct Secret<'a>(&'a str);
        impl exact::driver::Contract for Secret<'_> {
            const BYTES: usize = 10;
        }
        impl exact::Payload for Secret<'_> {
            type Storage = GuardedRecord;
        }
        impl serde::Serialize for Changing {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let long = self.0.replace(!self.0.get());
                serializer.serialize_str(if long { "private" } else { "x" })
            }
        }
        impl exact::driver::Contract for Changing {
            const BYTES: usize = 16;
        }
        let owner = exact::driver::Governance::start();
        let scope = owner.scope::<Changing>();
        let shorter = Changing(std::cell::Cell::new(true));
        assert!(matches!(
            encode_guarded(&scope, &shorter),
            Err(GuardedError::Invalid)
        ));
        let longer = Changing(std::cell::Cell::new(false));
        assert!(matches!(
            encode_guarded(&scope, &longer),
            Err(GuardedError::Invalid)
        ));
        let literal = br#""\u0000\"""#;
        let scope = owner.scope::<Secret<'_>>();
        assert_eq!(
            encode_guarded(&scope.within_transport(literal.len()), &Secret("\0\""))
                .unwrap()
                .as_ref(),
            literal
        );
        assert!(matches!(
            encode_guarded(&scope.within_transport(literal.len() - 1), &Secret("\0\"")),
            Err(GuardedError::TooLarge)
        ));
    }

    #[test]
    fn frame_custody_is_lost_on_unwind_or_suppressed_write_failure() {
        use super::super::log_frame::Writer;
        use std::io::Write;
        let mut frame = Writer::new(4);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            frame.append::<Error>(|output| {
                output.write_all(b"x").unwrap();
                panic!("interrupted serialization")
            })
        }));
        assert!(result.is_err());
        assert!(frame.flush().is_err());
        assert!(write(&mut frame, &"a").is_err());
        assert!(frame.finish().is_err());

        let mut frame = Writer::new(4);
        let result = frame.append::<Error>(|output| {
            assert!(output.write_all(b"abcd").is_err());
            Ok(())
        });
        assert_eq!(
            result.unwrap_err().codec_class(),
            exact::DecodeError::LocalResource
        );
        assert!(frame.finish().is_err());
    }

    #[test]
    fn failed_serialization_retires_the_frame_and_never_commits_a_prefix() {
        use serde::ser::SerializeSeq;
        use std::io::Write;
        struct Refused;
        impl exact::driver::Contract for Refused {
            const BYTES: usize = 32;
        }
        impl exact::Payload for Refused {
            type Storage = Vec<u8>;
        }
        impl serde::Serialize for Refused {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut sequence = serializer.serialize_seq(None)?;
                sequence.serialize_element(&42_u8)?;
                Err(serde::ser::Error::custom("private marker"))
            }
        }
        let mut frame = super::super::log_frame::Writer::new(32);
        frame.write_all(b"prefix").unwrap();
        assert_eq!(
            write(&mut frame, &Refused).unwrap_err().class(),
            Class::Data
        );
        assert_eq!(frame.payload_mut(), b"");
        assert!(frame.write_all(b"]").is_err());
        assert!(frame.finish().is_err());
        let owner = exact::driver::Governance::start();
        let error = commitment(&owner.scope(), &Refused).unwrap_err();
        assert_eq!(error.class(), Class::Data);
        assert!(!format!("{error} {error:?}").contains("private marker"));
    }

    #[test]
    fn commitment_covers_only_a_complete_compact_transcript() {
        #[derive(serde::Serialize)]
        struct Transcript<'a>(&'a str);
        impl exact::Payload for Transcript<'_> {
            type Storage = Vec<u8>;
        }
        impl exact::driver::Contract for Transcript<'_> {
            const BYTES: usize = 3;
        }
        let owner = exact::driver::Governance::start();
        let scope = owner.scope::<Transcript<'_>>();
        let value = Transcript("a");
        let literal = br#""a""#;
        assert_eq!(
            commitment(&scope, &value).unwrap(),
            *blake3::hash(literal).as_bytes()
        );
        assert_eq!(
            commitment(&scope.within_transport(2), &value)
                .unwrap_err()
                .class(),
            Class::Io
        );
        assert_eq!(
            commitment(&scope, &Transcript("aa")).unwrap_err().class(),
            Class::Io
        );
        assert_eq!(encode_pretty(&scope, &value).unwrap(), literal);
        assert_eq!(encode_public(&scope, &value).unwrap(), literal);
        assert!(matches!(
            encode_public(&scope.within_transport(2), &value),
            Err(PublicError::Output(super::super::OutputError::TooLarge))
        ));
        assert!(matches!(
            encode_public(&scope, &Transcript("aa")),
            Err(PublicError::Output(super::super::OutputError::TooLarge))
        ));
        assert!(matches!(
            encode_pretty(&scope.within_transport(2), &value),
            Err(PublicError::Output(super::super::OutputError::TooLarge))
        ));
        assert!(matches!(
            encode_pretty(&scope, &Transcript("aa")),
            Err(PublicError::Output(super::super::OutputError::TooLarge))
        ));
    }

    #[test]
    fn invalid_public_keys_refuse_publication() {
        #[derive(serde::Serialize)]
        struct Invalid(BTreeMap<(u8, u8), u8>);
        impl exact::Payload for Invalid {
            type Storage = Vec<u8>;
        }
        impl exact::driver::Contract for Invalid {
            const BYTES: usize = 64;
        }
        let owner = exact::driver::Governance::start();
        let invalid = Invalid(BTreeMap::from([((1, 2), 3)]));
        assert!(matches!(
            encode_public(&owner.scope(), &invalid),
            Err(PublicError::Invalid(_))
        ));
    }

    #[test]
    fn a_duplicate_is_refused_before_its_value_is_read() {
        let error = decode::<Table>(br#"{"a":1,"\u0061":!}"#).unwrap_err();
        assert_eq!(error.position(), Some((Class::Data, 1, 15)));
        assert!(!error.to_string().contains("u0061"));
        assert!(decode::<Table>(b"{}{}").is_err());
        assert_eq!(
            decode::<Table>(b"{\"version\":1} \n").unwrap()["version"],
            1
        );
    }

    #[test]
    fn nesting_refusal_is_distinct_from_syntax_and_trailing_input() {
        let nested = |count| format!("{}0{}", "[".repeat(count), "]".repeat(count));
        let valid = nested(127);
        assert!(decode::<de::IgnoredAny>(valid.as_bytes()).is_ok());
        let deep = format!("{{\"quoted\":\"\\\"[{{\\\\\",\"value\":\n{valid}}}");
        let error = decode::<de::IgnoredAny>(deep.as_bytes()).unwrap_err();
        assert_eq!(error.codec_class(), exact::DecodeError::DepthLimit);
        assert_eq!(error.position(), Some((Class::Syntax, 2, 127)));
        for suffix in ["0 [", "{[", "{\"k\":0,["] {
            let malformed = format!(
                "{}{suffix}",
                "[".repeat(127 - usize::from(suffix.starts_with('{')))
            );
            assert_eq!(
                decode::<de::IgnoredAny>(malformed.as_bytes())
                    .unwrap_err()
                    .codec_class(),
                exact::DecodeError::Malformed
            );
        }
        for (prefix, expected) in [
            ("!", exact::DecodeError::Malformed),
            ("0 ", exact::DecodeError::Trailing),
        ] {
            let input = format!("{prefix}{deep}");
            assert_eq!(
                decode::<de::IgnoredAny>(input.as_bytes())
                    .unwrap_err()
                    .codec_class(),
                expected
            );
        }
    }

    #[test]
    fn output_refusal_preserves_the_reservation_cause_without_parser_coordinates() {
        use std::error::Error as _;
        let failure = Vec::<u8>::new().try_reserve_exact(usize::MAX).unwrap_err();
        let error = Error::from(super::super::OutputError::Allocation(failure));
        assert_eq!(error.class(), Class::Io);
        assert_eq!(error.position(), None);
        assert_eq!(error.codec_class(), exact::DecodeError::LocalResource);
        assert!(
            error
                .source()
                .unwrap()
                .source()
                .unwrap()
                .is::<std::collections::TryReserveError>()
        );
        let invalid = decode::<u32>(br#""private marker""#).unwrap_err();
        let private = invalid.source().unwrap().source().unwrap();
        assert!(private.is::<super::super::PrivateCause>());
        assert!(private.source().is_none());
        assert!(
            private
                .downcast_ref::<super::super::PrivateCause>()
                .unwrap()
                .inspect::<serde_json::Error>()
                .is_some()
        );
        assert!(
            !super::super::Diagnostic(&invalid)
                .to_string()
                .contains("private marker")
        );
    }

    #[test]
    fn record_diagnostics_never_render_codec_messages() {
        let error = decode::<u32>(br#""private-marker""#).unwrap_err();
        assert_eq!(error.class(), Class::Data);
        assert_eq!(error.codec_class(), exact::DecodeError::Malformed);
        let trailing = decode::<u32>(b"42 0").unwrap_err();
        assert_eq!(trailing.class(), Class::Syntax);
        assert_eq!(trailing.codec_class(), exact::DecodeError::Trailing);
        assert_eq!(
            InputError::from(trailing.codec_class()),
            InputError::Codec(exact::DecodeError::Trailing)
        );
        assert!(!format!("{error} {error:?}").contains("private-marker"));
        assert_eq!(decode::<u32>(b"!").unwrap_err().class(), Class::Syntax);
        assert_eq!(decode::<u32>(b"").unwrap_err().class(), Class::Eof);
        let output = encode_into(&"a", &mut []).unwrap_err();
        assert_eq!(output.class(), Class::Io);
        assert_eq!(output.codec_class(), exact::DecodeError::LocalResource);
        assert_eq!(output.position(), None);
    }

    #[test]
    fn object_keys_keep_json_scalar_syntax_and_borrow_unescaped_text() {
        #[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
        enum Label {
            First,
        }
        #[derive(Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
        struct Index(u32);
        let input = br#"{"field":7}"#;
        let keys = decode::<BTreeMap<&str, u8>>(input).unwrap();
        assert_eq!(
            keys.first_key_value().unwrap().0.as_ptr(),
            input[2..].as_ptr()
        );
        assert_eq!(
            decode::<BTreeMap<&[u8], u8>>(input).unwrap()[b"field".as_slice()],
            7
        );
        assert_eq!(
            decode::<BTreeMap<Option<Index>, u8>>(br#"{"42":3}"#).unwrap()[&Some(Index(42))],
            3
        );
        assert_eq!(
            decode::<BTreeMap<bool, u8>>(br#"{"true":1}"#).unwrap()[&true],
            1
        );
        assert_eq!(
            decode::<BTreeMap<Label, u8>>(br#"{"First":2}"#).unwrap()[&Label::First],
            2
        );
        assert!(decode::<BTreeMap<Label, u8>>(br#"{"First":2,"\u0046irst":3}"#).is_err());
        assert!(decode::<BTreeMap<u32, u8>>(br#"{"01":1}"#).is_err());
        assert!(decode::<BTreeMap<u32, u8>>(br#"{"1":2,"1":3}"#).is_err());
        assert!(decode::<BTreeMap<&str, u8>>(br#"{"\u0061":1}"#).is_err());
    }

    #[test]
    fn every_dynamic_map_checks_decoded_names() {
        type Nested = HashMap<String, Vec<Option<Table>>>;
        assert!(decode::<Nested>(br#"{"k":[null,{"a":1,"\u0061":2}]}"#).is_err());
        assert!(decode::<Nested>(br#"{"k":[null,{"a":1},{"a":2}]}"#).is_ok());
        assert!(decode::<Result<Table, String>>(br#"{"Ok":{"a":1,"a":2}}"#).is_err());
        assert!(decode::<de::IgnoredAny>(br#"{"x":[{"a":1,"a":2}]}"#).is_err());
    }

    #[test]
    fn enum_payloads_cannot_bypass_duplicate_checks() {
        #[derive(Deserialize, PartialEq, Debug)]
        enum Wrapped {
            Pair(u8, Table),
            Named { table: Table },
        }
        for (input, expected) in [
            (
                r#"{"Pair":[1,{"a":2}]}"#,
                Wrapped::Pair(1, Table::from([("a".into(), 2)])),
            ),
            (
                r#"{"Named":{"table":{"a":2}}}"#,
                Wrapped::Named {
                    table: Table::from([("a".into(), 2)]),
                },
            ),
        ] {
            assert_eq!(decode::<Wrapped>(input.as_bytes()).unwrap(), expected);
            let duplicate = input.replace(r#""a":2"#, r#""a":2,"\u0061":3"#);
            assert!(decode::<Wrapped>(duplicate.as_bytes()).is_err());
        }
    }

    #[test]
    fn version_precedes_schema_but_never_hides_invalid_input() {
        #[derive(Debug, Deserialize, PartialEq)]
        struct Body(Table);
        impl exact::Payload for Body {
            type Storage = Vec<u8>;
        }
        impl exact::driver::Contract for Body {
            const BYTES: usize = 64;
        }
        let owner = exact::driver::Governance::start();
        let scope = owner.scope::<Body>();
        let literal = br#"{"version":1,"a":42}"#;
        let admitted =
            decode_local::<Body>(&scope.within_transport(literal.len()), literal).unwrap();
        assert_eq!(admitted.0["version"], 1);
        let refused = decode_local::<Body>(&scope.within_transport(0), b"!").unwrap_err();
        assert_eq!(refused.codec_class(), exact::DecodeError::LocalResource);
        assert_eq!(refused.position(), None);
        let invalid = decode_local::<Body>(&scope, b"!").unwrap_err();
        assert_eq!(invalid.position(), Some((Class::Syntax, 1, 1)));
        assert_eq!(
            versioned::<Body, 1>(&scope.within_transport(literal.len()), literal).unwrap(),
            Ok(Body(Table::from([("a".into(), 42)])))
        );
        for input in [literal.as_slice(), b"!"] {
            let error =
                versioned::<Body, 1>(&scope.within_transport(input.len() - 1), input).unwrap_err();
            assert_eq!(error.codec_class(), exact::DecodeError::LocalResource);
            assert_eq!(error.position(), None);
        }
        for bytes in [
            br#"{"version":2,"a":"wrong-type"}"#,
            br#"{"a":"wrong-type","version":2}"#,
        ] {
            assert_eq!(versioned::<Body, 1>(&scope, bytes).unwrap(), Err(2));
            assert!(versioned::<Body, 2>(&scope, bytes).is_err());
        }
        for bytes in [
            br#"{"a":1}"#.as_slice(),
            br#"{"version":2,"a":!}"#,
            br#"{"version":2}{}"#,
            br#"{"version":2,"a":{"x":1,"x":2}}"#,
            br#"{"a":{"x":1,"x":2},"version":2}"#,
            br#"{"a":1,"version":2,"\u0061":null}"#,
            br#"{"version":2,"vers\u0069on":1}"#,
            br#"{"version":2,"version":2}"#,
        ] {
            assert!(versioned::<Body, 1>(&scope, bytes).is_err());
        }
    }
}
