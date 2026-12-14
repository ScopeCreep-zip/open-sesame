//! Strict, redacted external-form representation shared by native and wire adapters.
use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

pub const AUTHORIZATION_EXTERNAL_FORM_LENGTH: usize = 32;

#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizationExternalFormBytes([u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH]);

impl AuthorizationExternalFormBytes {
    #[must_use]
    pub const fn new(bytes: [u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH] {
        &self.0
    }
}

impl fmt::Debug for AuthorizationExternalFormBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationExternalFormBytes([REDACTED])")
    }
}

impl Serialize for AuthorizationExternalFormBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

struct ProofVisitor;
const PROOF_EXPECTATION: &str = "exactly 32 authorization external form bytes";

impl<'de> Visitor<'de> for ProofVisitor {
    type Value = AuthorizationExternalFormBytes;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(PROOF_EXPECTATION)
    }

    fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
        <[u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH]>::try_from(bytes)
            .map(AuthorizationExternalFormBytes)
            .map_err(|_| E::invalid_length(bytes.len(), &PROOF_EXPECTATION))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut bytes = [0; AUTHORIZATION_EXTERNAL_FORM_LENGTH];
        for (index, slot) in bytes.iter_mut().enumerate() {
            let ProofByte(byte) = seq
                .next_element::<ProofByte>()?
                .ok_or_else(|| de::Error::invalid_length(index, &PROOF_EXPECTATION))?;
            *slot = byte;
        }
        if seq.next_element::<IgnoredAny>()?.is_some() {
            return Err(de::Error::invalid_length(
                AUTHORIZATION_EXTERNAL_FORM_LENGTH + 1,
                &PROOF_EXPECTATION,
            ));
        }
        Ok(AuthorizationExternalFormBytes(bytes))
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Err(E::custom("authorization proof must be bytes, not a string"))
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Err(E::custom("authorization proof must be a byte sequence"))
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Err(E::custom("authorization proof must be a byte sequence"))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(E::custom("authorization proof must be a byte sequence"))
    }
}

impl<'de> Deserialize<'de> for AuthorizationExternalFormBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(ProofVisitor)
        } else {
            deserializer.deserialize_bytes(ProofVisitor)
        }
    }
}

struct ProofByte(u8);
struct ProofByteVisitor;

impl Visitor<'_> for ProofByteVisitor {
    type Value = ProofByte;
    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an integer in 0..=255")
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        u8::try_from(value)
            .map(ProofByte)
            .map_err(|_| E::custom("authorization proof element is not a byte in 0..=255"))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        u8::try_from(value)
            .map(ProofByte)
            .map_err(|_| E::custom("authorization proof element is not a byte in 0..=255"))
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Err(E::custom(
            "authorization proof element is not a byte in 0..=255",
        ))
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Err(E::custom(
            "authorization proof element is not a byte in 0..=255",
        ))
    }
}

impl<'de> Deserialize<'de> for ProofByte {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_u8(ProofByteVisitor)
    }
}
