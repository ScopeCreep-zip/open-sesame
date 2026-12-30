//! Opaque credentials, not helper-validated grants.
pub mod effects;
pub mod external_form;
pub mod principal;
pub use external_form::AuthorizationExternalFormBytes;

pub use external_form::AUTHORIZATION_EXTERNAL_FORM_LENGTH;

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use sesame_types::v1::AuthorizationInteraction;

/// What a request brings to authorize the operation it asks for: an
/// Authorization Services external form (macOS: the requester acquired the
/// right and externalized it), and whether the platform's authority may
/// interact with the user to decide (Linux: polkit's authentication
/// dialog). Each platform's authorizer reads the part that is its own and
/// refuses the other.
/// A closed record; the proof's key is absent where the requester holds none.
#[derive(Default, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuthorizationEvidence {
    /// The externalized authorization, when the requester holds one.
    #[cbor(n = 0)]
    pub proof: Option<AuthorizationExternalFormBytes>,
    /// Whether the platform's authority may ask the user.
    #[cbor(n = 1)]
    pub interaction: AuthorizationInteraction,
}

impl std::fmt::Debug for AuthorizationEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthorizationEvidence([REDACTED])")
    }
}

impl sesame_types::v1::exact::Payload for AuthorizationEvidence {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::test_seams::{refuses, vector};

    /// `{0: h'ab…', 1: 1}` and `{1: 0}`.
    #[test]
    fn evidence_states_its_interaction_and_a_proof_only_where_one_is_held() {
        let mut held = vec![0xa2, 0x00, 0x58, 0x20];
        held.extend_from_slice(&[0xab; 32]);
        held.extend_from_slice(&[0x01, 0x01]);
        vector(
            &AuthorizationEvidence {
                proof: Some(AuthorizationExternalFormBytes::new([0xab; 32])),
                interaction: AuthorizationInteraction::Allowed,
            },
            &held,
        );
        vector(&AuthorizationEvidence::default(), &[0xa1, 0x01, 0x00]);
        for refused in [
            // No interaction, a null proof, a third field, an unknown choice.
            &[0xa0][..],
            &[0xa2, 0x00, 0xf6, 0x01, 0x00],
            &[0xa2, 0x01, 0x00, 0x02, 0x00],
            &[0xa1, 0x01, 0x02],
        ] {
            refuses::<AuthorizationEvidence>(refused);
        }
        assert_eq!(
            format!("{:?}", AuthorizationEvidence::default()),
            "AuthorizationEvidence([REDACTED])"
        );
    }
}
