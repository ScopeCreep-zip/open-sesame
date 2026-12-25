//! Nonempty opaque identifiers. Native acceptance is a separate decision.

use serde::de::{self, SeqAccess, Visitor};
use std::fmt;

/// A public byte string with a contract-specific inclusive maximum.
/// Secret fields require their own guarded destination.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentifierBytes<const MAX: usize>(Vec<u8>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid identifier byte count")]
pub struct InvalidLength;

impl<const MAX: usize> IdentifierBytes<MAX> {
    fn check(length: usize) -> Result<(), InvalidLength> {
        (1..=MAX)
            .contains(&length)
            .then_some(())
            .ok_or(InvalidLength)
    }
}

impl<const MAX: usize> TryFrom<Vec<u8>> for IdentifierBytes<MAX> {
    type Error = InvalidLength;

    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        Self::check(bytes.len())?;
        Ok(Self(bytes))
    }
}

impl<const MAX: usize> TryFrom<&Self> for IdentifierBytes<MAX> {
    type Error = std::collections::TryReserveError;

    fn try_from(source: &Self) -> Result<Self, Self::Error> {
        let mut bytes = crate::v1::reserved(source.0.len())?;
        bytes.extend_from_slice(&source.0);
        Ok(Self(bytes))
    }
}

impl<const MAX: usize> AsRef<[u8]> for IdentifierBytes<MAX> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const MAX: usize> fmt::Debug for IdentifierBytes<MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentifierBytes")
            .field("length", &self.0.len())
            .finish()
    }
}

impl<const MAX: usize> serde::Serialize for IdentifierBytes<MAX> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

struct Identifier<const MAX: usize>;

impl<'de, const MAX: usize> Visitor<'de> for Identifier<MAX> {
    type Value = IdentifierBytes<MAX>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an identifier of 1 to {MAX} bytes")
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
        Self::Value::check(bytes.len()).map_err(E::custom)?;
        let mut owned = Vec::new();
        super::acquire::<_, _, E>(|| owned.try_reserve_exact(bytes.len()))?;
        owned.extend_from_slice(bytes);
        Ok(IdentifierBytes(owned))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
        // The sequence hint is untrusted. Reserve only for received elements.
        let mut bytes = Vec::new();
        while let Some(byte) = input.next_element::<u8>()? {
            if bytes.len() == MAX {
                return Err(de::Error::custom(InvalidLength));
            }
            if bytes.len() == bytes.capacity() {
                let additional = bytes.len().max(16).min(MAX - bytes.len());
                super::acquire::<_, _, A::Error>(|| bytes.try_reserve_exact(additional))?;
            }
            bytes.push(byte);
        }
        bytes.try_into().map_err(de::Error::custom)
    }
}

impl<'de, const MAX: usize> serde::Deserialize<'de> for IdentifierBytes<MAX> {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        if decoder.is_human_readable() {
            decoder.deserialize_seq(Identifier::<MAX>)
        } else {
            decoder.deserialize_bytes(Identifier::<MAX>)
        }
    }
}

/// Native paths use byte strings bounded by the enclosing record. Unix
/// preserves every byte. Other targets refuse spellings outside UTF-8.
pub mod native_path {
    use serde::Deserialize;
    #[cfg(unix)]
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    // The record bounds acquisition; both directions require a nonempty spelling.
    type Spelling = super::IdentifierBytes<{ usize::MAX }>;

    /// # Errors
    /// Refuses empty or unrepresentable paths and propagates write failures.
    pub fn serialize<S: serde::Serializer>(path: &Path, writer: S) -> Result<S::Ok, S::Error> {
        #[cfg(unix)]
        let bytes = path.as_os_str().as_bytes();
        #[cfg(not(unix))]
        let bytes = path
            .to_str()
            .ok_or_else(|| serde::ser::Error::custom("unrepresentable native path"))?
            .as_bytes();
        Spelling::check(bytes.len()).map_err(serde::ser::Error::custom)?;
        writer.serialize_bytes(bytes)
    }

    /// # Errors
    /// Refuses empty paths, non-byte input and failed storage acquisition.
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(reader: D) -> Result<PathBuf, D::Error> {
        let bytes = Spelling::deserialize(reader)?;
        #[cfg(unix)]
        let path = PathBuf::from(std::ffi::OsString::from_vec(bytes.0));
        #[cfg(not(unix))]
        let path = PathBuf::from(
            String::from_utf8(bytes.0)
                .map_err(|_| serde::de::Error::custom("unrepresentable native path"))?,
        );
        Ok(path)
    }

    /// Optional paths use the same byte carrier as required paths.
    pub mod optional {
        use super::{Deserialize, Path, PathBuf};
        use serde::Serialize;

        #[derive(Serialize)]
        struct Borrowed<'a>(#[serde(serialize_with = "super::serialize")] &'a Path);

        #[derive(Deserialize)]
        struct Owned(#[serde(deserialize_with = "super::deserialize")] PathBuf);

        /// # Errors
        /// Refuses empty paths and failed writes.
        pub fn serialize<S: serde::Serializer>(
            value: &Option<PathBuf>,
            writer: S,
        ) -> Result<S::Ok, S::Error> {
            value.as_deref().map(Borrowed).serialize(writer)
        }

        /// # Errors
        /// Refuses malformed options and invalid path spellings.
        pub fn deserialize<'de, D: serde::Deserializer<'de>>(
            reader: D,
        ) -> Result<Option<PathBuf>, D::Error> {
            Ok(Option::<Owned>::deserialize(reader)?.map(|path| path.0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{archive, exact};

    #[test]
    fn optional_native_paths_cannot_select_an_alternate_carrier() {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Home(#[serde(with = "super::native_path::optional")] Option<std::path::PathBuf>);
        impl exact::Payload for Home {
            type Storage = Vec<u8>;
        }
        for (binary, json) in [
            (b"\x00".as_slice(), b"null".as_slice()),
            (b"\x01\x04/e\xcc\x81", b"[47,101,204,129]"),
            #[cfg(unix)]
            (b"\x01\x02/\xff", b"[47,255]"),
        ] {
            let home = exact::decode::<Home>(binary).unwrap();
            assert_eq!(exact::encode(&home).unwrap(), binary);
            assert_eq!(serde_json::to_vec(&home).unwrap(), json);
            let read = archive::decode::<Home>(json).unwrap();
            assert_eq!(home.0, read.0);
            assert_eq!(exact::encode(&read).unwrap(), binary);
        }
        #[cfg(not(unix))]
        assert!(exact::decode::<Home>(b"\x01\x02/\xff").is_err());
        for bytes in [b"\x01\x00".as_slice(), b"\x02", b"\x01\x02/"] {
            assert!(exact::decode::<Home>(bytes).is_err());
        }
        for json in [b"[]".as_slice(), br#""/a""#, br#"{"Unix":[47,97]}"#] {
            assert!(archive::decode::<Home>(json).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn native_spelling_has_one_byte_representation_for_all_unix_paths() {
        use std::os::unix::ffi::OsStrExt;

        #[derive(serde::Serialize, serde::Deserialize)]
        struct Native(#[serde(with = "super::native_path")] std::path::PathBuf);

        impl exact::Payload for Native {
            type Storage = Vec<u8>;
        }

        for (bytes, json, binary) in [
            (
                b"/a".as_slice(),
                b"[47,97]".as_slice(),
                b"\x02/a".as_slice(),
            ),
            (b"/\xff", b"[47,255]", b"\x02/\xff"),
            (b"/e\xcc\x81", b"[47,101,204,129]", b"\x04/e\xcc\x81"),
        ] {
            let value = Native(std::ffi::OsStr::from_bytes(bytes).into());
            assert_eq!(serde_json::to_vec(&value).unwrap(), json);
            assert_eq!(exact::encode(&value).unwrap(), binary);
            for decoded in [
                archive::decode::<Native>(json).unwrap(),
                exact::decode::<Native>(binary).unwrap(),
            ] {
                assert_eq!(decoded.0.as_os_str().as_bytes(), bytes);
            }
        }
        let empty = Native(std::path::PathBuf::new());
        assert!(serde_json::to_vec(&empty).is_err());
        assert!(exact::encode(&empty).is_err());
        assert!(exact::decode::<Native>(b"\0").is_err());
        for input in [br#""/a""#.as_slice(), b"[]", br#"{"Unix":[47,97]}"#] {
            assert!(archive::decode::<Native>(input).is_err());
        }
    }

    #[test]
    fn identifier_bounds_apply_to_construction_and_both_encodings() {
        type Id = IdentifierBytes<17>;
        for count in [0_u8, 1, 16, 17, 18] {
            let bytes = vec![255; usize::from(count)];
            let json = serde_json::to_vec(&bytes).unwrap();
            let mut wire = vec![count];
            wire.extend_from_slice(&bytes);
            let expected = Id::try_from(bytes);
            assert_eq!(expected.is_ok(), matches!(count, 1..=17));
            assert_eq!(
                archive::decode::<Id>(&json).ok().as_ref(),
                expected.as_ref().ok()
            );
            assert_eq!(
                exact::decode::<Id>(&wire).ok().as_ref(),
                expected.as_ref().ok()
            );
            if let Ok(value) = expected {
                crate::v1::REFUSE_VECTOR.set(true);
                assert!(Id::try_from(&value).is_err());
                let retained = Id::try_from(&value).unwrap();
                assert_ne!(retained.as_ref().as_ptr(), value.as_ref().as_ptr());
                assert_eq!(exact::encode(&value).unwrap(), wire);
                assert_eq!(serde_json::to_vec(&value).unwrap(), json);
                assert!(!format!("{value:?}").contains("255"));
                drop(value);
                assert_eq!(retained.as_ref(), &wire[1..]);
            }
        }
        assert!(archive::decode::<Id>(br#""text""#).is_err());
        assert!(archive::decode::<Id>(b"[256]").is_err());
        assert!(exact::decode::<Id>(&[2, 1]).is_err());
    }
}
