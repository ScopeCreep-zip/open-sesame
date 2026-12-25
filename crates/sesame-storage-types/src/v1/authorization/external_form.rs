//! Strict, redacted external-form representation shared by native and wire adapters.
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use sesame_types::v1::exact::fixed::{self, Encoding};

pub const AUTHORIZATION_EXTERNAL_FORM_LENGTH: usize = 32;

#[derive(PartialEq, Eq, zeroize::ZeroizeOnDrop)]
pub struct AuthorizationExternalFormBytes([u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH]);

#[cfg(test)]
const _: fn([u8; 32]) -> AuthorizationExternalFormBytes = AuthorizationExternalFormBytes;

impl sesame_types::v1::exact::Payload for AuthorizationExternalFormBytes {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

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

impl<'de> Deserialize<'de> for AuthorizationExternalFormBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut proof = Self([0; AUTHORIZATION_EXTERNAL_FORM_LENGTH]);
        fixed::decode_into(deserializer, Encoding::ByteString, &mut proof.0)?;
        Ok(proof)
    }
}
