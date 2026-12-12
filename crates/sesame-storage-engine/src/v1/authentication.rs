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

/// Why the host's authorization policy did not authorize an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorizationRefusal {
    /// The operation requires an authorization proof and none was given.
    Required,
    /// A proof was given for an operation that requires none.
    Unexpected,
    /// The policy decided against the principal.
    Denied,
    /// The principal cancelled the authorization.
    Cancelled,
    /// The proof given is not a valid authorization.
    Invalid,
    /// The authorization the proof names has expired.
    Expired,
    /// The policy reached no decision: its platform call failed or broke
    /// its contract. The operation is refused, never allowed by default.
    Failed,
}

impl AuthorizationRefusal {
    /// Every class.
    pub const ALL: [Self; 7] = [
        Self::Required,
        Self::Unexpected,
        Self::Denied,
        Self::Cancelled,
        Self::Invalid,
        Self::Expired,
        Self::Failed,
    ];
}

/// Classified authorization failure with the original platform cause retained.
#[derive(Debug, thiserror::Error)]
#[error("{source}")]
pub struct AuthorizationError {
    pub refusal: AuthorizationRefusal,
    #[source]
    pub source: Box<dyn std::error::Error + Send + Sync>,
}

/// Exact requirement derived by the engine and the evidence the request
/// supplied for it.
#[derive(Debug, Clone, Copy)]
pub struct OperationAuthorization<'a> {
    pub principal: &'a dyn AuthenticatedClient,
    pub requirement: AuthorizationRequirement,
    pub evidence: &'a AuthorizationEvidence,
}

/// Host authorization policy, evaluated at each mutation boundary.
pub trait OperationAuthorizer: Send + Sync {
    /// # Errors
    /// Returns a classified failure retaining its original native cause.
    fn authorize(&self, request: OperationAuthorization<'_>) -> Result<(), AuthorizationError>;
}
