//! Exact input of the JSON documents other programs write: the service
//! manager's listings, the system journal's export, the packaged identity
//! manifest and the command line's own reports. No record of this product is
//! JSON; its contracts are encoded by [`exact`].
//!
//! Every object is checked for repeated names once they are decoded,
//! including objects inside sequences, optional fields and enum payloads.

use super::{OutputError, PrivateCause, exact};
use serde::Deserializer;
use serde::de::value::BorrowedStrDeserializer;
use serde::de::{
    self, Deserialize, DeserializeSeed, EnumAccess, Error as _, IntoDeserializer, MapAccess,
    SeqAccess, VariantAccess, Visitor,
};
use std::borrow::Cow;
use std::collections::{BTreeSet, TryReserveError};
use std::marker::PhantomData;

/// Stable document failure classes, independent of the underlying parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Io,
    Syntax,
    Data,
    Eof,
}

/// Parser messages may contain private input. Expose only structured diagnostics.
#[derive(thiserror::Error)]
#[error("document processing failed")]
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
    Input(#[from] OutputError),
    #[error("invalid document")]
    Format(#[source] PrivateCause),
}

/// The document was refused before any of it was read.
impl From<OutputError> for Error {
    fn from(error: OutputError) -> Self {
        Self {
            class: Class::Io,
            position: None,
            refusal: exact::DecodeError::LocalResource,
            cause: Cause::Input(error),
        }
    }
}

impl Error {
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
            cause: Cause::Format(PrivateCause::new(error)),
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

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Error")
            .field("class", &self.class())
            .field("position", &self.position())
            .finish()
    }
}

fn read<'de, S: DeserializeSeed<'de>>(bytes: &'de [u8], seed: S) -> Result<S::Value, Error> {
    #[expect(
        clippy::disallowed_methods,
        reason = "archive owns strict JSON input and exhaustion"
    )]
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let value = seed
        .deserialize(Strict(&mut input))
        .map_err(|error| Error::format(error, exact::DecodeError::Malformed))?;
    input
        .end()
        .map_err(|error| Error::format(error, exact::DecodeError::Trailing))?;
    Ok(value)
}

/// Decode one complete document. Its reader bounds the input before calling.
///
/// # Errors
/// Rejects ambiguous objects, invalid data, or a trailing item.
pub fn decode<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, Error> {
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
) -> Result<Result<[String; N], Error>, TryReserveError> {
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

type Reserve = fn(&mut String, usize) -> Result<(), TryReserveError>;

fn select_strings<T: StringFields<N>, const N: usize>(
    scope: &exact::driver::Scope<'_, T>,
    bytes: &[u8],
    selection: &T,
    reserve: Reserve,
) -> Result<Result<[String; N], Error>, TryReserveError> {
    struct Text<'a>(usize, Reserve, &'a mut Option<TryReserveError>);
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
        &'a mut Option<TryReserveError>,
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
    let Some(input) = scope.admit(bytes) else {
        return Ok(Err(OutputError::TooLarge.into()));
    };
    let mut refused = None;
    let result = read(input, Fields(selection.fields(), reserve, &mut refused));
    match refused {
        Some(error) => Err(error),
        None => Ok(result),
    }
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
    names: BTreeSet<Cow<'de, str>>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Distinct<'de, A> {
    type Error = A::Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        let Some(name) = self.map.next_key_seed(Name)? else {
            return Ok(None);
        };
        if self.names.contains(&name) {
            return Err(A::Error::custom("duplicate object key"));
        }
        let key = match &name {
            Cow::Borrowed(text) => seed.deserialize(BorrowedStrDeserializer::new(text)),
            Cow::Owned(text) => seed.deserialize(text.as_str().into_deserializer()),
        }?;
        self.names.insert(name);
        Ok(Some(key))
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, A::Error> {
        self.map.next_value_seed(Strict(seed))
    }
}

/// An object's name, decoded: borrowed from the input unless it is escaped
/// there. The documents read here name their fields with text alone.
struct Name;

impl<'de> DeserializeSeed<'de> for Name {
    type Value = Cow<'de, str>;
    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Self::Value, D::Error> {
        input.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Name {
    type Value = Cow<'de, str>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an object name")
    }
    fn visit_str<E: de::Error>(self, name: &str) -> Result<Self::Value, E> {
        Ok(Cow::Owned(name.to_owned()))
    }
    fn visit_borrowed_str<E: de::Error>(self, name: &'de str) -> Result<Self::Value, E> {
        Ok(Cow::Borrowed(name))
    }
}

macro_rules! delegate {
    ($($method:ident $(($($arg:ident: $ty:ty),+))?),+ $(,)?) => {
        $(fn $method<V: Visitor<'de>>(self, $($($arg: $ty,)+)? visitor: V) -> Result<V::Value, D::Error> {
            self.0.$method($($($arg,)+)? Strict(visitor))
        })+
    };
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
        assert_eq!(refused.class(), Class::Io);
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

    /// The parser's own bound on nesting holds through every wrapper here.
    #[test]
    fn a_document_nested_too_deep_is_refused() {
        let nested = |count| format!("{}0{}", "[".repeat(count), "]".repeat(count));
        assert!(decode::<de::IgnoredAny>(nested(127).as_bytes()).is_ok());
        let error = decode::<de::IgnoredAny>(nested(128).as_bytes()).unwrap_err();
        assert_eq!(error.codec_class(), exact::DecodeError::Malformed);
    }

    #[test]
    fn diagnostics_state_a_class_and_a_place_and_never_the_document() {
        use std::error::Error as _;
        let error = decode::<u32>(br#""private-marker""#).unwrap_err();
        assert_eq!(error.class(), Class::Data);
        assert_eq!(error.codec_class(), exact::DecodeError::Malformed);
        let private = error.source().unwrap().source().unwrap();
        assert!(private.source().is_none());
        assert!(
            private
                .downcast_ref::<PrivateCause>()
                .unwrap()
                .inspect::<serde_json::Error>()
                .is_some()
        );
        let public = super::super::Diagnostic(&error).to_string();
        assert!(!format!("{error} {error:?} {public}").contains("private-marker"));

        let trailing = decode::<u32>(b"42 0").unwrap_err();
        assert_eq!(trailing.class(), Class::Syntax);
        assert_eq!(trailing.codec_class(), exact::DecodeError::Trailing);
        assert_eq!(decode::<u32>(b"!").unwrap_err().class(), Class::Syntax);
        assert_eq!(decode::<u32>(b"").unwrap_err().class(), Class::Eof);
    }

    #[test]
    fn a_name_is_borrowed_unless_it_is_escaped() {
        #[derive(Debug, serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
        enum Label {
            First,
        }
        let input = br#"{"field":7}"#;
        let keys = decode::<BTreeMap<&str, u8>>(input).unwrap();
        assert_eq!(
            keys.first_key_value().unwrap().0.as_ptr(),
            input[2..].as_ptr()
        );
        assert_eq!(
            decode::<BTreeMap<Label, u8>>(br#"{"First":2}"#).unwrap()[&Label::First],
            2
        );
        assert!(decode::<BTreeMap<Label, u8>>(br#"{"First":2,"\u0046irst":3}"#).is_err());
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
        #[derive(serde::Deserialize, PartialEq, Debug)]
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
}
