//! Durable principal data and ownership comparisons.
//!
//! These values describe identity. They do not authenticate a live connection.
//! A privileged transport supplies the live projection only after admission.

use std::fmt;

use dcbor::{
    CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, Rule, RuledText, State, Step,
    ValueRule,
};
use sesame_product_identity::v1::{
    IdentityError, TEAM_ID_LENGTH, validate_reverse_dns, validate_team_id,
};
use sesame_types::v1::exact::identifier::ReverseDns;

/// Validated signing identifier: a reverse DNS name, as a text under the
/// rule of one, so decoding refuses what construction refuses.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct SigningIdentifier(RuledText<ReverseDns>);

impl SigningIdentifier {
    /// # Errors
    /// Rejects identifiers that are not valid reverse-DNS names.
    ///
    /// # Panics
    /// Never: the rule admits what the product identity admits.
    pub fn new(value: impl Into<String>) -> Result<Self, IdentityError> {
        let value = value.into();
        validate_reverse_dns("signing identifier", &value, 2)?;
        Ok(Self(
            RuledText::new(value).expect("the rule is the product identity's"),
        ))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }
}

/// Ten uppercase ASCII letters or digits: a [`TeamIdentifier`]'s rule.
pub enum TeamRule {}

impl ValueRule for TeamRule {
    const RULE: Rule = Rule::new(&[State::ending(&[
        Step::chars('0', '9', 0),
        Step::chars('A', 'Z', 0),
    ])])
    .length(TEAM_ID_LENGTH, TEAM_ID_LENGTH);
}

/// Validated Apple Developer Team ID, as a text under its rule.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct TeamIdentifier(RuledText<TeamRule>);

impl TeamIdentifier {
    /// # Errors
    /// Rejects values other than ten uppercase letters or digits.
    ///
    /// # Panics
    /// Never: the rule admits what the product identity admits.
    pub fn new(value: impl Into<String>) -> Result<Self, IdentityError> {
        let value = value.into();
        validate_team_id(&value)?;
        Ok(Self(
            RuledText::new(value).expect("the rule is the product identity's"),
        ))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }
}

/// Validated signed-product identity, without a claim of live authentication.
/// A closed record.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct AppleCodeIdentity {
    #[cbor(n = 0)]
    team_identifier: TeamIdentifier,
    #[cbor(n = 1)]
    signing_identifier: SigningIdentifier,
}

impl AppleCodeIdentity {
    #[must_use]
    pub const fn new(
        team_identifier: TeamIdentifier,
        signing_identifier: SigningIdentifier,
    ) -> Self {
        Self {
            team_identifier,
            signing_identifier,
        }
    }
    #[must_use]
    pub const fn team_identifier(&self) -> &TeamIdentifier {
        &self.team_identifier
    }
    #[must_use]
    pub const fn signing_identifier(&self) -> &SigningIdentifier {
        &self.signing_identifier
    }
}

/// Effective user ID recorded by admission.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
pub struct UserId(u32);

impl UserId {
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        self.0
    }
}

/// Group ID recorded by admission.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
)]
pub struct GroupId(u32);

impl GroupId {
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        self.0
    }
}

/// Which component differs from a prepared-plan owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalMismatch {
    Platform,
    Code,
    EffectiveUid,
    EffectiveGid,
    SupplementaryGroups,
    PlanBinding,
}

impl fmt::Display for PrincipalMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Platform => "platform differs",
            Self::Code => "code identity differs",
            Self::EffectiveUid => "effective UID differs",
            Self::EffectiveGid => "effective GID differs",
            Self::SupplementaryGroups => "supplementary groups differ",
            Self::PlanBinding => "plan binding (audit session or process) differs",
        })
    }
}

/// Durable minimum identity; excludes process and audit-session bindings.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum RecoveryPrincipal {
    #[cbor(n = 0)]
    MacOs {
        #[cbor(n = 0)]
        code: AppleCodeIdentity,
        #[cbor(n = 1)]
        effective_uid: UserId,
    },
    #[cbor(n = 1)]
    Linux {
        #[cbor(n = 0)]
        effective_uid: UserId,
    },
}

/// Why a live principal does not own retained intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPrincipalMismatch {
    Platform,
    Code,
    EffectiveUid,
}

impl fmt::Display for RecoveryPrincipalMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Platform => "recovery requires the same platform",
            Self::Code => "recovery requires the same signed product identity",
            Self::EffectiveUid => "recovery requires the same effective UID",
        })
    }
}

/// A host-owned principal's durable projection. Implementing this trait does
/// not itself confer admission or mutation authority.
pub trait RecoveryIdentity {
    fn recovery_principal(&self) -> RecoveryPrincipal;
}

impl RecoveryPrincipal {
    /// Effective user recorded in this observation. It conveys no live authority.
    #[must_use]
    pub const fn effective_user(&self) -> UserId {
        match self {
            Self::MacOs { effective_uid, .. } | Self::Linux { effective_uid } => *effective_uid,
        }
    }

    /// Compare durable ownership against a current principal's projection.
    ///
    /// # Errors
    /// Returns the first mismatching platform, signed identity, or effective UID.
    pub fn admits<P: RecoveryIdentity + ?Sized>(
        &self,
        current: &P,
    ) -> Result<(), RecoveryPrincipalMismatch> {
        match (self, current.recovery_principal()) {
            (
                Self::MacOs {
                    code,
                    effective_uid,
                },
                Self::MacOs {
                    code: current_code,
                    effective_uid: current_uid,
                },
            ) => {
                if *code != current_code {
                    return Err(RecoveryPrincipalMismatch::Code);
                }
                if *effective_uid != current_uid {
                    return Err(RecoveryPrincipalMismatch::EffectiveUid);
                }
                Ok(())
            }
            (
                Self::Linux { effective_uid },
                Self::Linux {
                    effective_uid: current_uid,
                },
            ) => {
                if *effective_uid != current_uid {
                    return Err(RecoveryPrincipalMismatch::EffectiveUid);
                }
                Ok(())
            }
            (Self::MacOs { .. }, Self::Linux { .. }) | (Self::Linux { .. }, Self::MacOs { .. }) => {
                Err(RecoveryPrincipalMismatch::Platform)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::test_seams::{refuses, vector, wire_cases};

    /// `[0, {0: {0: "A123456789", 1: "org.example.helper"}, 1: 7}]`.
    const SIGNED: &[u8] =
        b"\x82\x00\xa2\x00\xa2\x00\x6aA123456789\x01\x72org.example.helper\x01\x07";

    fn signed() -> RecoveryPrincipal {
        RecoveryPrincipal::MacOs {
            code: AppleCodeIdentity::new(
                TeamIdentifier::new("A123456789").unwrap(),
                SigningIdentifier::new("org.example.helper").unwrap(),
            ),
            effective_uid: UserId::new(7),
        }
    }

    #[test]
    fn a_principal_is_its_platform_by_number_and_its_names_under_their_rules() {
        // `[1, {0: 1000}]`.
        wire_cases(&[
            (SIGNED, signed()),
            (
                &[0x82, 0x01, 0xa1, 0x00, 0x19, 0x03, 0xe8][..],
                RecoveryPrincipal::Linux {
                    effective_uid: UserId::new(1000),
                },
            ),
        ]);
        for refused in [
            // A team of nine characters, one in lowercase, a signing
            // identifier of one label, and a uid past 32 bits.
            &b"\x82\x00\xa2\x00\xa2\x00\x69A12345678\x01\x63a.b\x01\x07"[..],
            b"\x82\x00\xa2\x00\xa2\x00\x6aa123456789\x01\x63a.b\x01\x07",
            b"\x82\x00\xa2\x00\xa2\x00\x6aA123456789\x01\x63org\x01\x07",
            b"\x82\x01\xa1\x00\x1b\x00\x00\x00\x01\x00\x00\x00\x00",
            // A group beside the uid, and the platform's name for its number.
            b"\x82\x01\xa2\x00\x07\x01\x07",
            b"\x82\x65Linux\xa1\x00\x07",
        ] {
            refuses::<RecoveryPrincipal>(refused);
        }
        vector(&UserId::new(7), &[0x07]);
        vector(&GroupId::new(7), &[0x07]);
    }

    /// The rule admits a team identifier exactly where the product identity
    /// does.
    #[test]
    fn a_team_identifier_is_what_the_product_identity_admits() {
        for team in [
            "A123456789",
            "0000000000",
            "A12345678",
            "A1234567890",
            "a123456789",
            "A12345678-",
            "",
        ] {
            let admitted = validate_team_id(team).is_ok();
            assert_eq!(
                RuledText::<TeamRule>::new(team).is_ok(),
                admitted,
                "{team:?}"
            );
            assert_eq!(TeamIdentifier::new(team).is_ok(), admitted, "{team:?}");
        }
    }

    #[test]
    fn retained_signing_identity_has_independent_validated_names() {
        use dcbor::TryClone;

        let owner = signed();
        let copy = owner.try_clone().unwrap();
        let (RecoveryPrincipal::MacOs { code: source, .. }, RecoveryPrincipal::MacOs { code, .. }) =
            (&owner, &copy)
        else {
            panic!("expected signed identity");
        };
        assert_ne!(
            source.team_identifier().as_str().as_ptr(),
            code.team_identifier().as_str().as_ptr()
        );
        assert_ne!(
            source.signing_identifier().as_str().as_ptr(),
            code.signing_identifier().as_str().as_ptr()
        );
        drop(owner);
        vector(&copy, SIGNED);
    }
}
