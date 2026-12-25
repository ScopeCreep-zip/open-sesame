//! Message-scoped code identity.
//!
//! Policy is compiled once:
//!
//! ```text
//! validated Team ID + validated signing identifier
//! → requirement text (both values pass identity validation, so neither
//!   can contain quotes or requirement-language syntax)
//! → SecRequirement compiled once → ValidatedCodePolicy
//! ```
//!
//! Every received message (native steps in `raw::validate_message_code`):
//!
//! ```text
//! SecCodeCreateWithXPCMessage(original dictionary)
//! → SecCodeCheckValidityWithErrors(compiled requirement)
//! → SecCodeCopySigningInformation (only after validity)
//! → identifier == expected, Team ID == expected, not ad-hoc,
//!   certificate chain present, hardened runtime
//! ```
//!
//! The trust guarantee is the requirement evaluation (Apple anchor, Team
//! ID, identifier) plus code validity. The metadata comparisons are
//! independent consistency checks over the validated result; the
//! certificate-chain check is consistency, not trust-anchor validation.

#![forbid(unsafe_code)]

use security_framework::os::macos::code_signing::SecRequirement;
use sesame_product_identity::v1::{validate_reverse_dns, validate_team_id};

use super::diagnostic::sanitize;
use super::ffi::{kSecCodeSignatureAdhoc, kSecCodeSignatureRuntime};
use super::raw::{
    BorrowedObject, NativeIdentityFailure, ValidatedSigningInformation, validate_message_code,
};

/// Exact signer policy with its requirement compiled once.
pub struct ValidatedCodePolicy {
    team_identifier: String,
    signing_identifier: String,
    requirement: SecRequirement,
}

impl std::fmt::Debug for ValidatedCodePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedCodePolicy")
            .field("team_identifier", &self.team_identifier)
            .field("signing_identifier", &self.signing_identifier)
            .finish_non_exhaustive()
    }
}

/// Validated message signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageCodeIdentity {
    pub team_identifier: String,
    pub signing_identifier: String,
}

/// Why a policy could not be built or a message's code identity was
/// rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodeIdentityError {
    #[error("expected signer identity is invalid: {0}")]
    InvalidPolicy(String),
    #[error("requirement failed to compile: {0}")]
    Requirement(String),
    #[error("SecCodeCreateWithXPCMessage failed: OSStatus {0}")]
    Create(i32),
    #[error("code validity or requirement check failed: OSStatus {status}: {detail}")]
    Invalid { status: i32, detail: String },
    #[error("signing information unavailable: OSStatus {0}")]
    SigningInformation(i32),
    #[error("validated signing information lacks or mistypes {0}")]
    MissingField(&'static str),
    #[error("signing identifier does not match {expected}")]
    Identifier { actual: String, expected: String },
    #[error("Team ID does not match {expected}")]
    Team { actual: String, expected: String },
    #[error("code is ad-hoc signed")]
    AdHoc,
    #[error("validated code reports no certificate chain")]
    MissingCertificateChain,
    #[error("code lacks the hardened runtime")]
    NoHardenedRuntime,
}

impl ValidatedCodePolicy {
    /// Validate the identifiers and compile the exact requirement; both
    /// failures are startup failures.
    ///
    /// # Errors
    ///
    /// Invalid identifier or requirement compilation failure.
    pub fn new(team_identifier: &str, signing_identifier: &str) -> Result<Self, CodeIdentityError> {
        validate_team_id(team_identifier)
            .map_err(|error| CodeIdentityError::InvalidPolicy(error.to_string()))?;
        validate_reverse_dns("signing identifier", signing_identifier, 2)
            .map_err(|error| CodeIdentityError::InvalidPolicy(error.to_string()))?;
        let requirement: SecRequirement = requirement_text(team_identifier, signing_identifier)
            .parse()
            .map_err(|error: security_framework::base::Error| {
                CodeIdentityError::Requirement(sanitize(&error.to_string()))
            })?;
        Ok(Self {
            team_identifier: team_identifier.to_owned(),
            signing_identifier: signing_identifier.to_owned(),
            requirement,
        })
    }

    /// Validate the signer of the received `message`.
    pub(crate) fn validate(
        &self,
        message: BorrowedObject<'_>,
    ) -> Result<MessageCodeIdentity, CodeIdentityError> {
        let information =
            validate_message_code(message, &self.requirement).map_err(|failure| match failure {
                NativeIdentityFailure::Create(status) => CodeIdentityError::Create(status),
                NativeIdentityFailure::Invalid { status, detail } => {
                    CodeIdentityError::Invalid { status, detail }
                }
                NativeIdentityFailure::SigningInformation(status) => {
                    CodeIdentityError::SigningInformation(status)
                }
            })?;
        self.check(information)
    }

    fn check(
        &self,
        information: ValidatedSigningInformation,
    ) -> Result<MessageCodeIdentity, CodeIdentityError> {
        let ValidatedSigningInformation {
            identifier,
            team_identifier,
            flags,
            certificate_count,
        } = information;
        let identifier = identifier.ok_or(CodeIdentityError::MissingField("identifier"))?;
        let team = team_identifier.ok_or(CodeIdentityError::MissingField("team identifier"))?;
        let flags = flags.ok_or(CodeIdentityError::MissingField("flags"))?;
        if identifier != self.signing_identifier {
            return Err(CodeIdentityError::Identifier {
                actual: sanitize(&identifier),
                expected: self.signing_identifier.clone(),
            });
        }
        if team != self.team_identifier {
            return Err(CodeIdentityError::Team {
                actual: sanitize(&team),
                expected: self.team_identifier.clone(),
            });
        }
        if flags & kSecCodeSignatureAdhoc != 0 {
            return Err(CodeIdentityError::AdHoc);
        }
        if certificate_count == 0 {
            return Err(CodeIdentityError::MissingCertificateChain);
        }
        if flags & kSecCodeSignatureRuntime == 0 {
            return Err(CodeIdentityError::NoHardenedRuntime);
        }
        Ok(MessageCodeIdentity {
            team_identifier: team,
            signing_identifier: identifier,
        })
    }
}

/// The exact designated requirement. Both inputs are validated
/// identifiers, so the quoted interpolation cannot escape its literal.
fn requirement_text(team_identifier: &str, signing_identifier: &str) -> String {
    format!(
        "anchor apple generic and certificate leaf[subject.OU] = \"{team_identifier}\" and identifier \"{signing_identifier}\""
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "com.example.product.workspace-helper";
    const TEAM: &str = "ABCDE12345";

    fn policy() -> ValidatedCodePolicy {
        ValidatedCodePolicy::new(TEAM, ID).unwrap()
    }

    fn info(
        identifier: &str,
        team: &str,
        flags: u32,
        certificates: usize,
    ) -> ValidatedSigningInformation {
        ValidatedSigningInformation {
            identifier: Some(identifier.into()),
            team_identifier: Some(team.into()),
            flags: Some(flags),
            certificate_count: certificates,
        }
    }

    #[test]
    fn requirement_text_pins_team_and_identifier() {
        assert_eq!(
            requirement_text(TEAM, ID),
            "anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\" and identifier \"com.example.product.workspace-helper\""
        );
    }

    #[test]
    fn invalid_identifiers_never_reach_requirement_compilation() {
        assert!(matches!(
            ValidatedCodePolicy::new("abc", ID),
            Err(CodeIdentityError::InvalidPolicy(_))
        ));
        assert!(matches!(
            ValidatedCodePolicy::new(TEAM, "x\" or anchor apple"),
            Err(CodeIdentityError::InvalidPolicy(_))
        ));
    }

    #[test]
    fn each_consistency_failure_is_distinct() {
        let p = policy();
        let hardened = kSecCodeSignatureRuntime;
        assert!(p.check(info(ID, TEAM, hardened, 3)).is_ok());
        assert!(matches!(
            p.check(info("com.example.other", TEAM, hardened, 3)),
            Err(CodeIdentityError::Identifier { .. })
        ));
        assert!(matches!(
            p.check(info(ID, "ZZZZZ99999", hardened, 3)),
            Err(CodeIdentityError::Team { .. })
        ));
        assert_eq!(
            p.check(info(ID, TEAM, hardened | kSecCodeSignatureAdhoc, 3)),
            Err(CodeIdentityError::AdHoc)
        );
        assert_eq!(
            p.check(info(ID, TEAM, hardened, 0)),
            Err(CodeIdentityError::MissingCertificateChain)
        );
        assert_eq!(
            p.check(info(ID, TEAM, 0, 3)),
            Err(CodeIdentityError::NoHardenedRuntime)
        );
        let mut missing = info(ID, TEAM, hardened, 3);
        missing.team_identifier = None;
        assert_eq!(
            p.check(missing),
            Err(CodeIdentityError::MissingField("team identifier"))
        );
    }

    #[test]
    fn foreign_identifier_is_sanitized_in_the_error() {
        let error = policy()
            .check(info("evil\n\x1b[2Jid", TEAM, kSecCodeSignatureRuntime, 3))
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("signing identifier does not match {ID}")
        );
        let CodeIdentityError::Identifier { actual, .. } = error else {
            panic!("expected identifier mismatch");
        };
        assert!(!actual.chars().any(char::is_control));
    }
}
