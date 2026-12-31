//! The redacted external form of an authorization, shared by native and wire
//! adapters.
use std::fmt;

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use sesame_types::v1::FixedSecret;

pub const AUTHORIZATION_EXTERNAL_FORM_LENGTH: usize = 32;

/// An externalized authorization: a byte string of exactly 32 bytes, held
/// inline, erased when released and never printed.
#[derive(PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuthorizationExternalFormBytes(FixedSecret<AUTHORIZATION_EXTERNAL_FORM_LENGTH>);

#[cfg(test)]
const _: fn(FixedSecret<32>) -> AuthorizationExternalFormBytes = AuthorizationExternalFormBytes;

impl sesame_types::v1::exact::Payload for AuthorizationExternalFormBytes {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl AuthorizationExternalFormBytes {
    #[must_use]
    pub fn new(bytes: [u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH]) -> Self {
        Self(FixedSecret::new(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for AuthorizationExternalFormBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationExternalFormBytes([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::test_seams::{refuses, vector};

    #[test]
    fn a_proof_is_thirty_two_bytes_and_nothing_else() {
        let mut wire = vec![0x58, 0x20];
        wire.extend_from_slice(&[0xab; 32]);
        vector(&AuthorizationExternalFormBytes::new([0xab; 32]), &wire);
        let mut short = vec![0x58, 0x1f];
        short.extend_from_slice(&[0xab; 31]);
        let mut long = vec![0x58, 0x21];
        long.extend_from_slice(&[0xab; 33]);
        // A text of the length is no proof either.
        let mut text = vec![0x78, 0x20];
        text.extend_from_slice(&[b'a'; 32]);
        for refused in [short, long, text, vec![0x40]] {
            refuses::<AuthorizationExternalFormBytes>(&refused);
        }
        let shown = format!("{:?}", AuthorizationExternalFormBytes::new([0xab; 32]));
        assert_eq!(shown, "AuthorizationExternalFormBytes([REDACTED])");
    }
}
