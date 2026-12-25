//! Byte-preserving UTF-8 fields. Normalization would change paths, user
//! input and byte offsets. Secret text uses its own guarded destination.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::convert::Infallible;

/// # Errors
/// Propagates a refused UTF-8 spelling.
pub fn serialize<S: Serializer>(value: &str, writer: S) -> Result<S::Ok, S::Error> {
    if writer.is_human_readable() {
        writer.serialize_str(value)
    } else {
        writer.serialize_bytes(value.as_bytes())
    }
}

/// # Errors
/// Refuses malformed UTF-8 or unavailable storage.
pub fn deserialize<'de, D: Deserializer<'de>>(reader: D) -> Result<String, D::Error> {
    checked(reader, |_| Ok::<_, Infallible>(()))
}

pub(super) fn checked<'de, D: Deserializer<'de>, E: std::fmt::Display>(
    reader: D,
    admit: fn(&str) -> Result<(), E>,
) -> Result<String, D::Error> {
    let visitor = super::Text {
        description: "byte-preserving UTF-8",
        admit,
        construct: Ok::<String, Infallible>,
    };
    if reader.is_human_readable() {
        reader.deserialize_str(visitor)
    } else {
        reader.deserialize_bytes(super::Utf8(visitor))
    }
}

struct Borrowed<'a>(&'a str);

impl Serialize for Borrowed<'_> {
    fn serialize<S: Serializer>(&self, writer: S) -> Result<S::Ok, S::Error> {
        serialize(self.0, writer)
    }
}

struct Owned(String);

impl<'de> Deserialize<'de> for Owned {
    fn deserialize<D: Deserializer<'de>>(reader: D) -> Result<Self, D::Error> {
        deserialize(reader).map(Self)
    }
}

pub mod optional {
    use super::{Borrowed, Deserialize, Deserializer, Owned, Serialize, Serializer};

    /// # Errors
    /// Propagates refusal of the option or its spelling.
    pub fn serialize<S: Serializer>(value: &Option<String>, writer: S) -> Result<S::Ok, S::Error> {
        value.as_deref().map(Borrowed).serialize(writer)
    }

    /// # Errors
    /// Refuses malformed options, invalid UTF-8 and unavailable storage.
    pub fn deserialize<'de, D: Deserializer<'de>>(reader: D) -> Result<Option<String>, D::Error> {
        Ok(Option::<Owned>::deserialize(reader)?.map(|value| value.0))
    }
}

pub(crate) mod list {
    use super::{Borrowed, Deserializer, Owned, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        values: &[String],
        writer: S,
    ) -> Result<S::Ok, S::Error> {
        writer.collect_seq(values.iter().map(|text| Borrowed(text)))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        reader: D,
    ) -> Result<Vec<String>, D::Error> {
        super::super::strings(reader, |Owned(value)| value)
    }
}

#[cfg(test)]
mod tests {
    use crate::v1::{LaunchExecuteRequest, LaunchFailure, LaunchFault, exact};

    #[test]
    fn launch_fields_preserve_spelling_and_refuse_invalid_utf8() {
        let input = b"\0\x01a\0\0\x01\x03e\xcc\x81\x01\x01u\x01\x01t\x01\x01q";
        let request: LaunchExecuteRequest = exact::decode(input).unwrap();
        assert_eq!(request.launch_args, ["e\u{301}"]);
        assert_eq!(request.uris, ["u"]);
        assert_eq!(request.activation_token.as_deref(), Some("t"));
        assert_eq!(request.query.as_deref(), Some("q"));
        assert_eq!(
            format!("{request:?}"),
            "LaunchExecuteRequest { tags: 0, arguments: 1, uris: 1, .. }"
        );
        for index in [7, 12, 15, 18] {
            let mut invalid = *input;
            invalid[index] = 255;
            assert_eq!(
                exact::decode::<LaunchExecuteRequest>(&invalid),
                Err(exact::DecodeError::Malformed)
            );
        }
        let report = b"\x01\x0b\x04/e\xcc\x81";
        exact::REFUSE_AFTER.set(Some(0));
        assert_eq!(
            exact::decode::<LaunchFailure>(report),
            Err(exact::DecodeError::LocalResource)
        );
        let decoded: LaunchFailure = exact::decode(report).unwrap();
        assert_eq!(
            decoded,
            LaunchFailure::Failed(LaunchFault::Execution {
                path: "/e\u{301}".into()
            })
        );
        assert_eq!(
            exact::encode_bounded(
                &exact::driver::Governance::start()
                    .scope::<LaunchFailure>()
                    .within_transport(report.len()),
                &decoded
            )
            .unwrap(),
            report
        );
    }
}
