//! Host-supplied live admission and authorization boundaries.
//!
//! The engine never constructs a live principal from identity fields. The
//! installed helper supplies its private transport-admitted implementation.
//!
//! The engine names no wire protocol: an authorization failure is
//! classified in the engine's own terms ([`AuthorizationRefusal`]), and the
//! host that speaks a protocol maps each class to that protocol's code.

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::authorization::principal::{PrincipalMismatch, RecoveryIdentity};
use sesame_storage_types::v1::plan::AuthorizationRequirement;

/// Immutable live principal owned by the host's admitted connection.
pub trait AuthenticatedClient: RecoveryIdentity + fmt::Debug + Send + Sync + Any {
    /// Retain precisely this admitted identity for prepared-plan ownership.
    fn retained(&self) -> Arc<dyn AuthenticatedClient>;

    /// # Errors
    /// Rejects every mismatch in the host's complete prepared-plan binding.
    fn matches_prepared_plan_owner(
        &self,
        current: &dyn AuthenticatedClient,
    ) -> Result<(), PrincipalMismatch>;

    /// Permit the host authorizer to reject foreign principal implementations.
    fn as_any(&self) -> &dyn Any;
}

#[macro_use]
mod refusals;

refusals! {
    /// The operation requires an authorization proof and none was given.
    Required => "required",
    /// A proof was given for an operation that requires none.
    Unexpected => "unexpected",
    /// The policy decided against the principal.
    Denied => "denied",
    /// The principal cancelled the authorization.
    Cancelled => "cancelled",
    /// The proof given is not a valid authorization.
    Invalid => "invalid",
    /// The authorization the proof names has expired.
    Expired => "expired",
    /// The policy reached no decision: its platform call failed or broke
    /// its contract. The operation is refused, never allowed by default.
    Failed => "failed",
}

/// Classified authorization failure with the original platform cause retained.
#[derive(thiserror::Error)]
#[error("authorization refusal: {}", .refusal.class())]
pub struct AuthorizationError {
    pub refusal: AuthorizationRefusal,
    #[source]
    pub source: Box<dyn std::error::Error + Send + Sync>,
}

impl fmt::Debug for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Exact requirement derived by the engine and the evidence the request
/// supplied for it.
pub struct OperationAuthorization<'a> {
    pub principal: &'a dyn AuthenticatedClient,
    pub requirement: AuthorizationRequirement,
    pub evidence: &'a AuthorizationEvidence,
}

impl fmt::Debug for OperationAuthorization<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationAuthorization")
            .field("requirement", &self.requirement)
            .finish_non_exhaustive()
    }
}

/// Host authorization policy, evaluated at each mutation boundary.
pub trait OperationAuthorizer: Send + Sync {
    /// # Errors
    /// Returns a classified failure retaining its original native cause.
    fn authorize(&self, request: OperationAuthorization<'_>) -> Result<(), AuthorizationError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn authorization_displays_only_the_stable_refusal_class() {
        let labels = [
            "required",
            "unexpected",
            "denied",
            "cancelled",
            "invalid",
            "expired",
            "failed",
        ];
        assert_eq!(
            AuthorizationRefusal::ALL.map(AuthorizationRefusal::class),
            labels
        );
        for (refusal, label) in AuthorizationRefusal::ALL.into_iter().zip(labels) {
            let failure = AuthorizationError {
                refusal,
                source: Box::new(std::io::Error::other("private-marker")),
            };
            assert_eq!(
                failure.to_string(),
                format!("authorization refusal: {label}")
            );
            assert_eq!(format!("{failure:?}"), failure.to_string());
            assert_eq!(failure.source().unwrap().to_string(), "private-marker");
        }
    }
}
