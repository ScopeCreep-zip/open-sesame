//! Lookup keys use checked UTF-8 bytes: canonically equivalent spellings
//! can identify different files, triggers and vault entries.

use super::opaque;
use serde::{Deserialize, Deserializer, Serializer};

macro_rules! ruled_field {
    ($visibility:vis $module:ident, $description:literal, |$name:ident: &str| $rule:block) => {
        ruled_field!(@field $visibility $module, text, $description, |$name| $rule);
    };
    ($module:ident, bytes, $description:literal, $max:expr $(, |$name:ident| $extra:expr)?) => {
        ruled_field!(@field pub $module, bytes, $description, |value| {
            super::bounded::<{ $max }>(value).map_err(|_| $description)?;
            $(
                let $name = value;
                if !($extra) {
                    return Err($description);
                }
            )?
            true
        });
    };
    (@field $visibility:vis $module:ident, $carrier:ident, $description:literal, |$name:ident| $rule:block) => {
        #[doc = $description]
        $visibility mod $module {
            use serde::{Deserializer, Serializer};

            /// # Errors
            /// Refuses values outside this field's identifier domain.
            pub fn admit($name: &str) -> Result<(), &'static str> {
                let valid = $rule;
                valid.then_some(()).ok_or($description)
            }

            /// # Errors
            /// Rejects invalid identifiers and writer failures.
            pub fn serialize<S: Serializer>(value: &str, writer: S) -> Result<S::Ok, S::Error> {
                admit(value).map_err(serde::ser::Error::custom)?;
                crate::v1::exact::identifier::ruled_field!(@write $carrier, writer, value)
            }

            /// # Errors
            /// Rejects invalid identifiers before reserving their storage.
            pub fn deserialize<'de, D: Deserializer<'de>>(reader: D) -> Result<String, D::Error> {
                crate::v1::exact::identifier::ruled_field!(@read $carrier, reader, admit, $description)
            }
        }
    };
    (@write text, $writer:ident, $value:ident) => { $writer.serialize_str($value) };
    (@write bytes, $writer:ident, $value:ident) => { super::opaque::serialize($value, $writer) };
    (@read bytes, $reader:ident, $admit:ident, $description:literal) => {
        super::opaque::checked($reader, $admit)
    };
    (@read text, $reader:ident, $admit:ident, $description:literal) => {
        $reader.deserialize_str(crate::v1::exact::Text {
            description: $description,
            admit: $admit,
            construct: Ok::<String, std::convert::Infallible>,
        })
    };
}
pub(crate) use ruled_field;

// A running or stopped process names a concrete service, never a template.
ruled_field!(pub service, "a concrete service unit", |unit: &str| {
    unit.len() <= sesame_product_identity::v1::MAX_UNIT_NAME_LENGTH
        && unit.strip_suffix(".service").is_some_and(|stem| {
            !stem.is_empty()
                && !stem.starts_with('@')
                && !stem.ends_with('@')
                && stem
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte))
        })
});

ruled_field!(pub product_domain, "a reverse DNS product domain", |domain: &str| {
    sesame_product_identity::v1::validate_domain(domain).is_ok()
});

ruled_field!(pub operation, "an operation identifier", |value: &str| {
    value.starts_with(|c: char| c.is_ascii_alphabetic())
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-:".contains(&b))
});

// Build labels are diagnostic. Only the numeric protocol version selects compatibility.
ruled_field!(pub build, "an ASCII build identifier", |version: &str| {
    version.starts_with(|c: char| c.is_ascii_alphanumeric())
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+-_".contains(&byte))
});

/// # Errors
/// Rejects empty lookup keys and control characters without normalizing the key.
pub fn admit(value: &str) -> Result<(), &'static str> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err("invalid identifier");
    }
    Ok(())
}

/// Check the encoded UTF-8 length before examining the identifier's scalars.
///
/// # Errors
/// Rejects overlong identifiers and anything refused by [`admit`].
pub fn bounded<const MAX: usize>(value: &str) -> Result<(), &'static str> {
    if value.len() > MAX {
        return Err("identifier too long");
    }
    admit(value)
}

ruled_field!(account, bytes, "a bounded account name", 255);
ruled_field!(volume, bytes, "a bounded volume name", 255);

/// Linux UAPI `include/uapi/linux/limits.h:12` (`NAME_MAX`, v7.2.15).
/// A persistent `/dev/disk/by-id` link and a staging entry each occupy one component.
pub const LINUX_NAME_MAX: usize = 255;

ruled_field!(
    device,
    bytes,
    "a persistent device link name",
    super::LINUX_NAME_MAX,
    |value| !value.trim().is_empty() && !matches!(value, "." | "..") && !value.contains('/')
);
ruled_field!(pub selection, "a device policy identifier", |value: &str| {
    (1..=128).contains(&value.len())
        && !matches!(value, "." | "..")
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
});

fn tag(value: &str) -> Result<(), &'static str> {
    let name = if let Some((profile, name)) = value.split_once(':') {
        crate::v1::TrustProfileName::validate(profile).map_err(|_| "invalid tag profile")?;
        name
    } else {
        value
    };
    admit(name)
}

/// # Errors
/// Refuses an invalid key or a writer failure.
pub fn serialize<S: Serializer>(value: &str, writer: S) -> Result<S::Ok, S::Error> {
    admit(value).map_err(serde::ser::Error::custom)?;
    opaque::serialize(value, writer)
}

/// # Errors
/// Refuses invalid keys, invalid UTF-8 and local storage exhaustion.
pub fn deserialize<'de, D: Deserializer<'de>>(reader: D) -> Result<String, D::Error> {
    opaque::checked(reader, admit)
}

macro_rules! identifiers {
    ($module:ident, $rule:ident) => {
        pub(crate) mod $module {
            use super::{Deserialize, Deserializer, Serializer, opaque};

            pub(super) struct Name(pub(super) String);

            impl<'de> Deserialize<'de> for Name {
                fn deserialize<D: Deserializer<'de>>(reader: D) -> Result<Self, D::Error> {
                    opaque::checked(reader, super::$rule).map(Self)
                }
            }

            pub(crate) fn serialize<S: Serializer>(
                values: &[String],
                writer: S,
            ) -> Result<S::Ok, S::Error> {
                for value in values {
                    super::$rule(value).map_err(serde::ser::Error::custom)?;
                }
                opaque::list::serialize(values, writer)
            }

            pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
                reader: D,
            ) -> Result<Vec<String>, D::Error> {
                super::super::strings(reader, |Name(value)| value)
            }
        }
    };
}

identifiers!(list, admit);
identifiers!(tags, tag);
identifiers!(keys, key);

fn key(value: &str) -> Result<(), &'static str> {
    crate::v1::validate_secret_key(value).map_err(|_| "invalid vault key")
}

macro_rules! answer_field {
    ($visibility:vis $module:ident, $rule:ident) => {
        /// An answer can omit its identifier when the request was unreadable.
        $visibility mod $module {
            use super::{Deserializer, Serializer, opaque};

            fn check(value: &str) -> Result<(), &'static str> {
                if value.is_empty() { Ok(()) } else { super::$rule(value) }
            }

            /// # Errors
            /// Refuses a malformed identifier or writer failure.
            pub fn serialize<S: Serializer>(value: &str, writer: S) -> Result<S::Ok, S::Error> {
                check(value).map_err(serde::ser::Error::custom)?;
                opaque::serialize(value, writer)
            }

            /// # Errors
            /// Refuses malformed identifiers and storage exhaustion.
            pub fn deserialize<'de, D: Deserializer<'de>>(reader: D) -> Result<String, D::Error> {
                opaque::checked(reader, check)
            }
        }
    };
}

answer_field!(pub(crate) answer_key, key);
answer_field!(pub correlation, admit);

macro_rules! optional_identifier {
    ($(#[$lint:meta])* $visibility:vis $module:ident, $list:ident, $rule:ident) => {
        /// Optional identifiers obey the same admission rule as present ones.
        $visibility mod $module {
            use super::{Deserialize, Deserializer, Serializer, opaque, $list::Name};

            $(#[$lint])*
            /// # Errors
            /// Rejects invalid identifiers and writer failures.
            pub fn serialize<S: Serializer>(
                value: &Option<String>,
                writer: S,
            ) -> Result<S::Ok, S::Error> {
                if let Some(name) = value {
                    super::$rule(name).map_err(serde::ser::Error::custom)?;
                }
                opaque::optional::serialize(value, writer)
            }

            /// # Errors
            /// Rejects malformed identifiers and storage exhaustion.
            pub fn deserialize<'de, D: Deserializer<'de>>(
                reader: D,
            ) -> Result<Option<String>, D::Error> {
                Ok(Option::<Name>::deserialize(reader)?.map(|name| name.0))
            }
        }
    };
}

optional_identifier!(pub optional, list, admit);
optional_identifier!(
    #[expect(clippy::ref_option, reason = "serde passes the private field by reference")]
    pub(crate) audit_key, keys, key
);

#[cfg(test)]
mod tests {
    use crate::v1::{
        LaunchDenial, LaunchExecuteRequest, LaunchFailure, LaunchTarget, archive, exact,
    };

    #[test]
    fn byte_limit_precedes_the_identifier_copy() {
        #[derive(Debug, serde::Deserialize, PartialEq)]
        struct Label(#[serde(with = "super::volume")] String);

        let over = [b"\x80\x02".as_slice(), &[b'x'; 256]].concat();
        exact::REFUSE_AFTER.set(Some(0));
        assert_eq!(
            exact::decode::<Label>(&over),
            Err(exact::DecodeError::Malformed)
        );
        assert_eq!(
            exact::decode::<Label>(b"\x03e\xcc\x81"),
            Err(exact::DecodeError::LocalResource)
        );
        assert_eq!(
            exact::decode::<Label>(b"\x03e\xcc\x81").unwrap(),
            Label("e\u{301}".into())
        );
    }

    #[test]
    fn targets_and_tags_reject_invalid_lookup_keys() {
        let input = b"\0\x01a\0\x02\x03dev\x09work:corp\0\0\0\0";
        let request = exact::decode::<LaunchExecuteRequest>(input).unwrap();
        assert_eq!(request.tags, ["dev", "work:corp"]);
        for invalid in [b"\0\0".as_slice(), b"\0\x01\n", b"\x01\x01a\x01\0"] {
            assert_eq!(
                exact::decode::<LaunchTarget>(invalid),
                Err(exact::DecodeError::Malformed)
            );
        }
        for tag in [
            b"\0".as_slice(),
            b"\x02:a",
            b"\x02a:",
            b"\x04-a:b",
            b"\x01\n",
        ] {
            let bytes = [b"\0\x01a\0\x01".as_slice(), tag, &[0; 4]].concat();
            assert_eq!(
                exact::decode::<LaunchExecuteRequest>(&bytes),
                Err(exact::DecodeError::Malformed)
            );
        }
        assert!(archive::decode::<LaunchTarget>(br#"{"Entry":{"id":"a\u0000b"}}"#).is_err());
        assert_eq!(
            archive::decode::<LaunchTarget>(br#"{"Entry":{"id":"My App"}}"#)
                .unwrap()
                .entry_id(),
            "My App"
        );
    }

    #[test]
    fn candidate_storage_refusal_discards_the_prefix_and_allows_retry() {
        let owner = exact::driver::Governance::start();
        let scope = owner.scope::<LaunchFailure>();
        let binary = b"\0\x06\x02\x03e\xcc\x81\x02\xc3\xa9";
        let json = br#"{"Denied":{"EntryAmbiguous":{"candidates":["e\u0301","\u00e9"]}}}"#;
        let expected = LaunchFailure::Denied(LaunchDenial::EntryAmbiguous {
            candidates: vec!["e\u{301}".into(), "é".into()],
        });
        // Each item requires its text copy followed by a vector reservation.
        for before in 0..4 {
            exact::REFUSE_AFTER.set(Some(before));
            assert_eq!(
                exact::decode::<LaunchFailure>(binary),
                Err(exact::DecodeError::LocalResource)
            );
            assert_eq!(exact::decode::<LaunchFailure>(binary).unwrap(), expected);
            exact::REFUSE_AFTER.set(Some(before));
            assert_eq!(
                archive::decode_record::<LaunchFailure>(&scope, json),
                Err(archive::InputError::Codec(
                    exact::DecodeError::LocalResource
                ))
            );
            assert_eq!(
                archive::decode_record::<LaunchFailure>(&scope, json).unwrap(),
                expected
            );
        }
        assert_eq!(
            exact::encode_bounded(&scope.within_transport(binary.len()), &expected).unwrap(),
            binary
        );
        assert_eq!(
            exact::decode::<LaunchFailure>(b"\0\x06\x01\x01\xff"),
            Err(exact::DecodeError::Malformed)
        );
    }

    #[test]
    fn a_bad_candidate_never_publishes_a_partial_list() {
        let failure = LaunchFailure::Denied(LaunchDenial::EntryAmbiguous {
            candidates: vec!["a".into(), "b\n".into()],
        });
        assert!(matches!(
            exact::encode_bounded(
                &exact::driver::Governance::start().scope::<LaunchFailure>(),
                &failure
            ),
            Err(exact::EncodeError::Codec(_))
        ));
        assert_eq!(
            exact::decode::<LaunchFailure>(b"\0\x06\x02\x01a\x02b\n"),
            Err(exact::DecodeError::Malformed)
        );
        assert_eq!(
            exact::decode::<LaunchFailure>(b"\0\x0b\0\x01\0"),
            Err(exact::DecodeError::Malformed)
        );
    }
}
