//! Authentication (who connected) and authorization (may this
//! principal perform this effect now) for the workspace helper.
//!
//! The coordinator depends only on [`OperationAuthorizer`]. Each
//! platform supplies its own non-permissive implementation:
//! - macOS: [`macos_validator::MacOsOperationAuthorizer`] requires an
//!   Authorization Services external form for any mutating class and
//!   delegates native validation to [`AuthorizationProofValidator`].
//! - Linux: [`linux::LinuxOperationAuthorizer`] rejects Apple proof
//!   material and asks polkit whether the connector's process (its pidfd
//!   and uid) may perform the right, interacting with the user only when
//!   the request allows it.

pub mod context;
pub mod engine;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod macos_validator;

use std::fmt;

use sesame_storage_types::v1::authorization::{
    AuthorizationEvidence, AuthorizationExternalFormBytes,
};
use sesame_storage_types::v1::plan::AuthorizationRequirement;
use sesame_types::v1::{AuthorizationRight, Daemon};
use uuid::Uuid;

use context::AuthenticatedClient;

// ============================================================================
// Errors
// ============================================================================

/// Raw Authorization Services status (`OSStatus`).
pub type AuthorizationStatus = i32;

/// Authorization Services call that produced a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationOperation {
    /// `AuthorizationCreateFromExternalForm`.
    Internalize,
    /// `AuthorizationCopyRights`.
    CopyRights,
    /// `AuthorizationFree(kAuthorizationFlagDestroyRights)`.
    DestroyRights,
}

/// Native call that returned success without honoring its contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeContractViolation {
    /// A successful call produced no handle.
    SuccessWithoutHandle,
}

/// Authorization outcomes. Plan, principal, evidence, and identity
/// binding failures are coordinator errors, not authorization errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationError {
    /// A mutating requirement arrived without platform evidence.
    Required,
    /// Evidence was supplied for a requirement that needs none.
    Unexpected,
    /// Evidence of a kind this platform does not accept.
    UnsupportedEvidence,
    /// The user or policy denied the right.
    Denied,
    /// The user cancelled the authorization dialog.
    Cancelled,
    /// The proof could not be internalized or referenced an invalid
    /// authorization session.
    InvalidProof,
    /// The noninteractive helper check found the preauthorization no
    /// longer satisfies the right.
    Expired,
    /// The platform's authority needs the user to decide, and the request
    /// did not allow interaction.
    InteractionRequired,
    /// The compiled right name is unusable (NUL byte).
    InvalidProductIdentity,
    /// polkit reached no decision: it is absent from the system bus, its
    /// call failed, or it refused the helper's question.
    PolicyUnavailable { detail: String },
    /// Authorization Services rejected the request shape.
    InvalidRequest {
        operation: AuthorizationOperation,
        status: AuthorizationStatus,
    },
    /// A native call succeeded without honoring its contract.
    NativeContractViolation {
        operation: AuthorizationOperation,
        violation: NativeContractViolation,
    },
    /// Unclassified Authorization Services failure.
    PlatformFailure {
        operation: AuthorizationOperation,
        status: AuthorizationStatus,
    },
    /// Destroying rights failed; `prior` preserves any earlier failure.
    CleanupFailed {
        status: AuthorizationStatus,
        prior: Option<Box<AuthorizationError>>,
    },
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Required => f.write_str("authorization evidence is required"),
            Self::Unexpected => f.write_str("authorization evidence was not expected"),
            Self::UnsupportedEvidence => {
                f.write_str("authorization evidence kind is not supported on this platform")
            }
            Self::Denied => f.write_str("authorization denied"),
            Self::Cancelled => f.write_str("authorization cancelled"),
            Self::InvalidProof => f.write_str("invalid authorization proof"),
            Self::Expired => f.write_str("authorization no longer satisfies the right"),
            Self::InteractionRequired => f.write_str(
                "authorization needs the user to authenticate; ask again allowing interaction",
            ),
            Self::InvalidProductIdentity => f.write_str("invalid compiled authorization right"),
            Self::PolicyUnavailable { detail } => {
                write!(f, "authorization policy unavailable: {detail}")
            }
            Self::InvalidRequest { operation, status } => {
                write!(
                    f,
                    "invalid authorization request in {operation:?} (OSStatus {status})"
                )
            }
            Self::NativeContractViolation {
                operation,
                violation,
            } => write!(
                f,
                "native contract violation in {operation:?}: {violation:?}"
            ),
            Self::PlatformFailure { operation, status } => {
                write!(
                    f,
                    "authorization failure in {operation:?} (OSStatus {status})"
                )
            }
            Self::CleanupFailed {
                status,
                prior: Some(prior),
            } => write!(
                f,
                "{prior}; destroying rights also failed (OSStatus {status})"
            ),
            Self::CleanupFailed {
                status,
                prior: None,
            } => {
                write!(f, "destroying rights failed (OSStatus {status})")
            }
        }
    }
}

impl std::error::Error for AuthorizationError {}

// ============================================================================
// Contracts
// ============================================================================

/// Validates an Authorization Services external form against a
/// helper-selected right. Knows nothing about plans or principals.
pub trait AuthorizationProofValidator: Send + Sync {
    /// # Errors
    ///
    /// Returns the Authorization Services outcome.
    fn validate(
        &self,
        proof: &AuthorizationExternalFormBytes,
        right: AuthorizationRight,
    ) -> Result<(), AuthorizationError>;
}

/// What the helper asks its authority about: the right and the subject the
/// administrator is shown with it. A workspace requirement names the
/// canonical workspace; an audit enrollment names its installation; a
/// service names its daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationAsk {
    /// A plan's requirement on the workspace storage.
    Workspace(AuthorizationRequirement),
    /// Enrolling `installation`'s audit history in custody.
    AuditEnrollment { installation: Uuid },
    /// Running `daemon` as a service of the system's service manager under
    /// the asker's uid.
    ServiceRun { daemon: Daemon },
}

impl AuthorizationAsk {
    /// The right asked, `None` for a plan that requires none.
    #[must_use]
    pub const fn right(self) -> Option<AuthorizationRight> {
        match self {
            Self::Workspace(requirement) => requirement.right(),
            Self::AuditEnrollment { .. } => Some(AuthorizationRight::AuditEnrollment),
            Self::ServiceRun { .. } => Some(AuthorizationRight::ServiceRun),
        }
    }

    /// The detail the right's message names its subject by: its key (the
    /// action file's `$(key)`) and value.
    #[must_use]
    pub fn detail(self) -> (&'static str, String) {
        match self {
            Self::Workspace(_) => (
                WORKSPACE_DETAIL,
                sesame_types::v1::CANONICAL_WORKSPACE_MOUNT.to_owned(),
            ),
            Self::AuditEnrollment { installation } => {
                (INSTALLATION_DETAIL, installation.to_string())
            }
            Self::ServiceRun { daemon } => (DAEMON_DETAIL, daemon.name().to_owned()),
        }
    }
}

/// The detail key the service right's message names the daemon by.
pub const DAEMON_DETAIL: &str = "daemon";

/// The detail key a workspace right's message names the workspace by.
pub const WORKSPACE_DETAIL: &str = "workspace";

/// The detail key the audit enrollment right's message names the
/// installation by.
pub const INSTALLATION_DETAIL: &str = "installation";

/// Authorization context assembled exclusively from helper-owned state,
/// the admitted principal and the request's evidence.
pub struct OperationAuthorization<'a> {
    pub principal: &'a AuthenticatedClient,
    pub asked: AuthorizationAsk,
    pub evidence: &'a AuthorizationEvidence,
}

impl fmt::Debug for OperationAuthorization<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperationAuthorization")
            .field("right", &self.asked.right())
            .finish_non_exhaustive()
    }
}

#[test]
fn policy_diagnostics_exclude_subject_principal_and_evidence() {
    let request = OperationAuthorization {
        principal: &AuthenticatedClient::unix_peer(1000, 1000, &[], 41),
        asked: AuthorizationAsk::AuditEnrollment {
            installation: Uuid::nil(),
        },
        evidence: &AuthorizationEvidence::default(),
    };
    assert_eq!(
        format!("{request:?}"),
        "OperationAuthorization { right: Some(AuditEnrollment), .. }"
    );
}

/// Platform authorization policy. No implementation accepts all.
pub trait OperationAuthorizer: Send + Sync {
    /// # Errors
    ///
    /// Returns why the principal may not perform the requirement now.
    fn authorize(&self, request: OperationAuthorization<'_>) -> Result<(), AuthorizationError>;
}

/// The helper's one authority, shared by the storage engine and audit
/// custody.
impl<A: OperationAuthorizer + ?Sized> OperationAuthorizer for std::sync::Arc<A> {
    fn authorize(&self, request: OperationAuthorization<'_>) -> Result<(), AuthorizationError> {
        (**self).authorize(request)
    }
}
