//! Durable principal data and ownership comparisons.
//!
//! These values describe identity. They do not authenticate a live connection.
//! A privileged transport supplies the live projection only after admission.

use std::fmt;

use serde::{Deserialize, Serialize};
use sesame_product_identity::v1::{IdentityError, validate_reverse_dns, validate_team_id};

/// Validated signing identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct SigningIdentifier(String);

impl SigningIdentifier {
    /// # Errors
    /// Rejects identifiers that are not valid reverse-DNS names.
    pub fn new(value: impl Into<String>) -> Result<Self, IdentityError> {
        let value = value.into();
        validate_reverse_dns("signing identifier", &value, 2)?;
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SigningIdentifier {
    type Error = IdentityError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SigningIdentifier> for String {
    fn from(value: SigningIdentifier) -> Self {
        value.0
    }
}

/// Validated Apple Developer Team ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct TeamIdentifier(String);

impl TeamIdentifier {
    /// # Errors
    /// Rejects values other than ten uppercase letters or digits.
    pub fn new(value: impl Into<String>) -> Result<Self, IdentityError> {
        let value = value.into();
        validate_team_id(&value)?;
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for TeamIdentifier {
    type Error = IdentityError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<TeamIdentifier> for String {
    fn from(value: TeamIdentifier) -> Self {
        value.0
    }
}

/// Validated signed-product identity, without a claim of live authentication.
/// Wire keys: 0 `team_identifier`, 1 `signing_identifier`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppleCodeIdentity {
    team_identifier: TeamIdentifier,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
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
/// Wire variants: 0 `MacOs` (0 `code`, 1 `effective_uid`), 1 `Linux` (0 `effective_uid`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum RecoveryPrincipal {
    MacOs {
        code: AppleCodeIdentity,
        effective_uid: UserId,
    } = 0,
    Linux {
        effective_uid: UserId,
    } = 1,
}

impl TryFrom<&Self> for RecoveryPrincipal {
    type Error = std::collections::TryReserveError;

    fn try_from(owner: &Self) -> Result<Self, Self::Error> {
        use sesame_types::v1::own_text;
        Ok(match owner {
            Self::Linux { effective_uid } => Self::Linux {
                effective_uid: *effective_uid,
            },
            Self::MacOs {
                code,
                effective_uid,
            } => Self::MacOs {
                code: AppleCodeIdentity::new(
                    TeamIdentifier(own_text(code.team_identifier().as_str())?),
                    SigningIdentifier(own_text(code.signing_identifier().as_str())?),
                ),
                effective_uid: *effective_uid,
            },
        })
    }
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
    use super::RecoveryPrincipal;

    #[test]
    fn retained_signing_identity_has_independent_validated_names() {
        let bytes = br#"{"MacOs":{"code":{"team_identifier":"A123456789","signing_identifier":"org.example.helper"},"effective_uid":7}}"#;
        let owner: RecoveryPrincipal = sesame_types::v1::archive::decode(bytes).unwrap();
        let copy = RecoveryPrincipal::try_from(&owner).unwrap();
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
        assert_eq!(serde_json::to_vec(&copy).unwrap(), bytes);
    }
}
