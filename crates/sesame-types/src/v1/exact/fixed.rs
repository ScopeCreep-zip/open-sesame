//! Exact-width fields. The owner selects the representation and destination.

use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use std::fmt;

/// The binary contract distinguishes fixed tuples from length-prefixed proofs.
/// Both require exact arrays of integers in human-readable messages.
#[derive(Clone, Copy)]
pub enum Encoding {
    Tuple,
    ByteString,
}

/// Public fixed-width byte string. The binary length prefix is part of
/// the contract, unlike a positional tuple. Secrets use `decode_into`
/// directly with the owner's guarded destination.
#[derive(Clone, PartialEq, Eq)]
pub struct FixedBytes<const N: usize>([u8; N]);

impl<const N: usize> From<[u8; N]> for FixedBytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> AsRef<[u8; N]> for FixedBytes<N> {
    fn as_ref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for FixedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FixedBytes<{N}>")
    }
}

impl<const N: usize> serde::Serialize for FixedBytes<N> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de, const N: usize> serde::Deserialize<'de> for FixedBytes<N> {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let mut bytes = [0; N];
        decode_into(decoder, Encoding::ByteString, &mut bytes)?;
        Ok(Self(bytes))
    }
}

/// Decode directly into the owner's array. A refusal wipes the destination
/// before returning. Credential owners guard it through unwind and release.
///
/// # Errors
/// Refuses an incorrect type, length or element without exposing its value.
pub fn decode_into<'de, D: serde::Deserializer<'de>, const N: usize>(
    deserializer: D,
    encoding: Encoding,
    destination: &mut [u8; N],
) -> Result<(), D::Error> {
    let visitor = Fixed(destination);
    let result = match encoding {
        Encoding::ByteString if !deserializer.is_human_readable() => {
            deserializer.deserialize_bytes(visitor)
        }
        Encoding::ByteString | Encoding::Tuple => deserializer.deserialize_tuple(N, visitor),
    };
    result.map_err(|_| {
        zeroize::Zeroize::zeroize(destination.as_mut_slice());
        de::Error::custom("invalid fixed-width bytes")
    })
}

struct Fixed<'a, const N: usize>(&'a mut [u8; N]);

impl<'de, const N: usize> Visitor<'de> for Fixed<'_, N> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exactly {N} bytes")
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<(), E> {
        if bytes.len() != N {
            return Err(E::custom("invalid byte count"));
        }
        self.0.copy_from_slice(bytes);
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<(), A::Error> {
        for slot in self.0 {
            *slot = sequence
                .next_element::<u8>()?
                .ok_or_else(|| de::Error::custom("short array"))?;
        }
        if sequence.next_element::<IgnoredAny>()?.is_some() {
            return Err(de::Error::custom("long array"));
        }
        Ok(())
    }
}

/// Decode a public tuple field, including arrays longer than 32 bytes.
///
/// # Errors
/// Rejects missing, extra and non-byte elements.
pub fn tuple<'de, D: serde::Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    let mut bytes = [0; N];
    decode_into(deserializer, Encoding::Tuple, &mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::archive;

    #[derive(serde::Deserialize)]
    struct Pair(#[serde(deserialize_with = "tuple")] [u8; 2]);

    type Proof = FixedBytes<2>;

    #[test]
    fn refused_fields_leave_no_prefix_or_previous_contents() {
        use serde::de::value::{Error, SeqDeserializer};

        for encoding in [Encoding::Tuple, Encoding::ByteString] {
            for input in [vec![], vec![17], vec![17, 256], vec![17, 18, 19]] {
                let mut destination = [99; 2];
                let decoder = SeqDeserializer::<_, Error>::new(input.into_iter());
                assert!(decode_into(decoder, encoding, &mut destination).is_err());
                assert_eq!(destination, [0; 2]);
            }
        }
    }

    #[test]
    fn the_binary_carrier_decides_whether_length_is_present() {
        assert_eq!(
            crate::v1::exact::decode::<Proof>(&[2, 0, 255]).unwrap().0,
            [0, 255]
        );
        for input in [&[1, 0][..], &[3, 0, 1, 2], &[2, 0], &[2, 0, 1, 2]] {
            assert!(crate::v1::exact::decode::<Proof>(input).is_err());
        }
        assert_eq!(archive::decode::<Pair>(b"[0,255]").unwrap().0, [0, 255]);
        assert_eq!(archive::decode::<Proof>(b"[0,255]").unwrap().0, [0, 255]);
        for input in ["[1]", "[1,2,3]", "[1,256]", "[1,\"private\"]", "\"ab\""] {
            for result in [
                archive::decode::<Pair>(input.as_bytes()).map(|pair| pair.0),
                archive::decode::<Proof>(input.as_bytes()).map(|proof| proof.0),
            ] {
                let error = result.unwrap_err();
                assert_eq!(error.class(), archive::Class::Data);
                assert!(!format!("{error} {error:?}").contains("private"));
            }
        }
    }
}
