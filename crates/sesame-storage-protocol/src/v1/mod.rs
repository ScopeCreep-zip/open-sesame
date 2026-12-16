//! Versioned wire protocol between the Open Sesame CLI and the
//! privileged workspace storage helper.
//!
//! The protocol carries semantic intent only. It never carries:
//! - executable paths, command lines, shell fragments, or environment;
//! - arbitrary filesystem destinations, plist, or fstab content;
//! - authorization right names, prompts, or authorization classes;
//! - effects, native actions, or storage identities chosen by the client.
//!
//! The helper derives native operations, the required authorization
//! right, and storage identity from helper-owned state and fresh
//! evidence.
//!
//! The values a message carries (plans, states, outcomes, the operation
//! state machine, the authorization proof) are `sesame-storage-types`'s, and
//! the audit attestations custody's requests carry are `sesame-types`'s;
//! each is named at its owner's path. This crate exports the messages and
//! the call.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unwrap_in_result,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod service;
pub mod session;

use std::fmt;

use serde::{Deserialize, Serialize};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::error::WorkspaceStorageError;
use sesame_storage_types::v1::operation::OperationStatus;
use sesame_storage_types::v1::outcome::WorkspaceStorageOutcome;
use sesame_storage_types::v1::plan::{
    InterruptionRequirement, OperationId, PlanId, PlanToken, WorkspaceStoragePlan,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::state::WorkspaceStorageState;
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, CustodyAcknowledgement, HelperMeasured, HelperProtection,
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Current protocol version. A client and a helper of different versions
/// do not serve each other, as [`HelperHello::serves`] decides. A change
/// to a message's shape raises it.
pub const PROTOCOL_VERSION: u32 = 5;

/// Maximum serialized message size in bytes, enforced before decode.
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

// ============================================================================
// Negotiation
// ============================================================================

/// Client hello sent first on every connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    /// Protocol version the client speaks.
    pub protocol_version: u32,
    /// Client build identifier (diagnostic only).
    pub client_version: String,
}

/// Helper hello returned in response to [`ClientHello`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperHello {
    /// Protocol version the helper speaks.
    pub protocol_version: u32,
    /// Helper build identifier (diagnostic only).
    pub helper_version: String,
    /// Operations this helper accepts on this connection.
    pub capabilities: Vec<HelperCapability>,
    /// The helper protections that are not in effect on this host, as
    /// the helper reads them of itself, in the kind's own order: what
    /// `sesame status` reports and `[global.sandbox] require_helper` is
    /// held to. `serving` is never among them: a helper that answers
    /// serves.
    pub unenforced: Vec<HelperProtection>,
    /// What the helper measures of its listener and of its use of the
    /// system's service manager, at this hello: what `sesame status
    /// --doctor` reports of them. `None` from a helper that serves over
    /// neither.
    pub measured: Option<HelperMeasured>,
}

/// An operation the helper advertises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HelperCapability {
    Inspect,
    Plan,
    Apply,
    Verify,
    Status,
    Cancel,
    AuthorizeRecovery,
    Attach,
    AuditCustody,
    /// Issuing and listing leases.
    Lease,
    /// Running and reloading the asker's daemons as services of the
    /// system's service manager.
    Service,
}

impl HelperCapability {
    /// Every capability, in declaration order.
    pub const ALL: [Self; 11] = [
        Self::Inspect,
        Self::Plan,
        Self::Apply,
        Self::Verify,
        Self::Status,
        Self::Cancel,
        Self::AuthorizeRecovery,
        Self::Attach,
        Self::AuditCustody,
        Self::Lease,
        Self::Service,
    ];
}

// ============================================================================
// Requests
// ============================================================================

/// Request envelope from the CLI to the helper.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRequest {
    /// Correlation identifier echoed in the response.
    pub request_id: String,
    /// The requested operation.
    pub operation: HelperOperation,
}

/// Operations the CLI can request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HelperOperation {
    /// Negotiate protocol version and capabilities. Must be first.
    Negotiate(ClientHello),
    /// Inspect storage against a desired specification.
    Inspect(InspectRequest),
    /// Produce a reviewable reconciliation plan.
    Prepare(PrepareRequest),
    /// Apply a prepared plan.
    Apply(ApplyRequest),
    /// Report durable operation state.
    Status(StatusRequest),
    /// Freshly inspect an operation's postconditions.
    Verify(VerifyRequest),
    /// Cancel a prepared plan that has not been applied.
    Cancel(CancelRequest),
    /// Supply fresh authorization for an operation that recovery
    /// paused in `PendingAuthorization`. The helper derives the right,
    /// action, and storage identity from persisted intent.
    AuthorizeRecovery(AuthorizeRecoveryRequest),
    /// Attach the authenticated stage to a lease before local execution.
    Attach(session::AttachRequest),
    /// Ask the helper's custody of an installation's audit checkpoints,
    /// enrollment included: the owner is the connection's admitted
    /// identity, and enrolling is authorized under the audit enrollment
    /// right. Boxed: an enrollment carries a genesis and a checkpoint,
    /// several times the size of every other request (serde writes the box
    /// as its contents, so the wire is the same).
    AuditCustody(Box<AuditCustodyRequest>),
    /// Issue a lease; its reply carries the descriptor that holds it.
    IssueLease(session::IssueLeaseRequest),
    /// List the asker's leases, or every lease for the administrator.
    ListLeases(session::ListLeasesRequest),
    /// Run one of the asker's daemons as a service of the system's
    /// service manager; its reply carries the descriptor that holds it.
    RunService(service::RunServiceRequest),
    /// Have the asker's running service of a daemon reload.
    ReloadService(service::ReloadServiceRequest),
}

impl HelperOperation {
    /// The capability that gates this operation, or `None` for
    /// negotiation.
    #[must_use]
    pub const fn required_capability(&self) -> Option<HelperCapability> {
        match self {
            Self::Negotiate(_) => None,
            Self::Inspect(_) => Some(HelperCapability::Inspect),
            Self::Prepare(_) => Some(HelperCapability::Plan),
            Self::Apply(_) => Some(HelperCapability::Apply),
            Self::Status(_) => Some(HelperCapability::Status),
            Self::Verify(_) => Some(HelperCapability::Verify),
            Self::Cancel(_) => Some(HelperCapability::Cancel),
            Self::AuthorizeRecovery(_) => Some(HelperCapability::AuthorizeRecovery),
            Self::Attach(_) => Some(HelperCapability::Attach),
            Self::AuditCustody(_) => Some(HelperCapability::AuditCustody),
            Self::IssueLease(_) | Self::ListLeases(_) => Some(HelperCapability::Lease),
            Self::RunService(_) | Self::ReloadService(_) => Some(HelperCapability::Service),
        }
    }
}

/// One custody operation on the audit history of `installation_id`, which
/// the asker's admitted identity must own.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCustodyRequest {
    pub installation_id: Uuid,
    pub operation: CustodyOperation,
}

/// What custody is asked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CustodyOperation {
    /// Hold `genesis`'s history from `initial`, the writer's first
    /// checkpoint, under a custody authority the helper makes. Answered
    /// with what is then retained ([`CustodyResult::Retained`]); the same
    /// enrollment asked again is answered so, and another for an
    /// installation already held is refused.
    Enroll {
        genesis: AuditGenesis,
        initial: AuditCheckpoint,
        authorization: AuthorizationEvidence,
    },
    /// The retained genesis, custody authority and latest checkpoint.
    Retained,
    /// The original commitment at a historical position.
    Historical { sequence: u64 },
    /// Retain `next` over `expected`, the checkpoint retained now.
    Commit {
        expected: AuditCheckpoint,
        next: AuditCheckpoint,
    },
    /// The acknowledgement of `checkpoint`, already retained.
    Acknowledge { checkpoint: AuditCheckpoint },
}

/// What custody answers. A request custody refuses is answered with the
/// protocol's error (`HelperResult::Error`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CustodyResult {
    Retained {
        genesis: AuditGenesis,
        custody_authority: [u8; 32],
        checkpoint: AuditCheckpoint,
    },
    Acknowledged(CustodyAcknowledgement),
}

/// Inspect workspace storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectRequest {
    pub spec: WorkspaceStorageSpec,
}

/// Produce a reconciliation plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareRequest {
    pub spec: WorkspaceStorageSpec,
}

/// Apply a prepared plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyRequest {
    /// Prepared plan identifier.
    pub plan_id: PlanId,
    /// Single-use plan token returned by `Prepare`.
    pub token: PlanToken,
    /// Authorization evidence for the right the helper derives from the
    /// stored plan: on macOS an Authorization Services external form, on
    /// Linux whether polkit may ask the user. The platform authorizer
    /// decides whether evidence is required, forbidden, or of the wrong
    /// kind.
    pub authorization: AuthorizationEvidence,
}

/// Report operation state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusRequest {
    pub operation_id: OperationId,
}

/// Verify operation postconditions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    pub operation_id: OperationId,
}

/// Cancel a prepared plan owned by the same principal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    pub plan_id: PlanId,
    pub token: PlanToken,
}

/// Authorize a recovery-pending operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeRecoveryRequest {
    /// Operation in `PendingAuthorization`.
    pub operation_id: OperationId,
    /// Authorization evidence for the right the helper derives from the
    /// persisted action.
    pub authorization: AuthorizationEvidence,
}

// ============================================================================
// Responses
// ============================================================================

/// Response envelope from the helper to the CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperResponse {
    /// Correlation identifier of the originating request.
    pub request_id: String,
    /// Operation result.
    pub result: HelperResult,
}

/// Results the helper can return.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HelperResult {
    Negotiated(HelperHello),
    Inspected(InspectResponse),
    Prepared(PrepareResponse),
    Applied(ApplyResponse),
    Status(StatusResponse),
    Verified(VerifyResponse),
    Cancelled(CancelResponse),
    RecoveryAuthorized(RecoveryAuthorizedResponse),
    Attached(session::AttachResponse),
    AuditCustody(CustodyResult),
    LeaseIssued(session::IssueLeaseResponse),
    Leases(session::ListLeasesResponse),
    ServiceRunning(service::RunServiceResponse),
    ServiceReloaded(service::ReloadServiceResponse),
    Error(HelperError),
}

/// Inspection result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectResponse {
    pub state: WorkspaceStorageState,
}

/// Preparation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrepareResponse {
    pub plan: WorkspaceStoragePlan,
}

/// Apply result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyResponse {
    pub outcome: WorkspaceStorageOutcome,
}

/// Durable operation status: the single operation state machine
/// (`sesame_storage_types::v1::operation`), carried on the wire as it is.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusResponse {
    pub status: OperationStatus,
}

/// Verification result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResponse {
    pub state: WorkspaceStorageState,
    pub postconditions_met: bool,
    pub interruption: InterruptionRequirement,
}

/// Plan cancellation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelResponse {
    pub plan_id: PlanId,
}

/// Recovery authorization result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryAuthorizedResponse {
    pub operation_id: OperationId,
    pub outcome: WorkspaceStorageOutcome,
}

// ============================================================================
// Errors
// ============================================================================

/// Error returned by the helper. The message is bounded, sanitized
/// text; programmatic handling uses `code`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperError {
    pub code: HelperErrorCode,
    pub message: String,
}

/// Stable error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HelperErrorCode {
    ProtocolIncompatible,
    NotNegotiated,
    CapabilityUnavailable,
    AuthenticationFailed,
    AuthorizationRequired,
    AuthorizationDenied,
    AuthorizationCancelled,
    AuthorizationInvalid,
    AuthorizationExpired,
    /// The helper's authorization policy reached no decision (its platform
    /// call failed, or no policy it trusts is installed): refused.
    AuthorizationFailed,
    UnexpectedAuthorization,
    StalePlan,
    Conflict,
    /// A condition on the helper's host that no change to the request
    /// meets; the message names the step that meets it.
    PreconditionUnmet,
    MutationBusy,
    PendingAuthorization,
    RecoveryRequired,
    UnknownOperation,
    Unsupported,
    Internal,
    InvalidRequest,
    IoError,
}

impl HelperErrorCode {
    /// Every code, in declaration order.
    pub const ALL: [Self; 22] = [
        Self::ProtocolIncompatible,
        Self::NotNegotiated,
        Self::CapabilityUnavailable,
        Self::AuthenticationFailed,
        Self::AuthorizationRequired,
        Self::AuthorizationDenied,
        Self::AuthorizationCancelled,
        Self::AuthorizationInvalid,
        Self::AuthorizationExpired,
        Self::AuthorizationFailed,
        Self::UnexpectedAuthorization,
        Self::StalePlan,
        Self::Conflict,
        Self::PreconditionUnmet,
        Self::MutationBusy,
        Self::PendingAuthorization,
        Self::RecoveryRequired,
        Self::UnknownOperation,
        Self::Unsupported,
        Self::Internal,
        Self::InvalidRequest,
        Self::IoError,
    ];

    /// Stable machine-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtocolIncompatible => "PROTOCOL_INCOMPATIBLE",
            Self::NotNegotiated => "NOT_NEGOTIATED",
            Self::CapabilityUnavailable => "CAPABILITY_UNAVAILABLE",
            Self::AuthenticationFailed => "AUTHENTICATION_FAILED",
            Self::AuthorizationRequired => "AUTHORIZATION_REQUIRED",
            Self::AuthorizationDenied => "AUTHORIZATION_DENIED",
            Self::AuthorizationCancelled => "AUTHORIZATION_CANCELLED",
            Self::AuthorizationInvalid => "AUTHORIZATION_INVALID",
            Self::AuthorizationExpired => "AUTHORIZATION_EXPIRED",
            Self::AuthorizationFailed => "AUTHORIZATION_FAILED",
            Self::UnexpectedAuthorization => "UNEXPECTED_AUTHORIZATION",
            Self::StalePlan => "STALE_PLAN",
            Self::Conflict => "CONFLICT",
            Self::PreconditionUnmet => "PRECONDITION_UNMET",
            Self::MutationBusy => "MUTATION_BUSY",
            Self::PendingAuthorization => "PENDING_AUTHORIZATION",
            Self::RecoveryRequired => "RECOVERY_REQUIRED",
            Self::UnknownOperation => "UNKNOWN_OPERATION",
            Self::Unsupported => "UNSUPPORTED",
            Self::Internal => "INTERNAL",
            Self::InvalidRequest => "INVALID_REQUEST",
            Self::IoError => "IO_ERROR",
        }
    }
}

impl fmt::Display for HelperErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Maximum length of [`HelperError::message`] after sanitization.
pub const MAX_ERROR_MESSAGE_LENGTH: usize = 512;

impl HelperError {
    /// Build an error whose message is truncated to
    /// [`MAX_ERROR_MESSAGE_LENGTH`] and stripped of control characters.
    #[must_use]
    pub fn new(code: HelperErrorCode, message: &str) -> Self {
        let mut sanitized = String::with_capacity(message.len().min(MAX_ERROR_MESSAGE_LENGTH));
        for character in message.chars() {
            let character = if character.is_control() {
                ' '
            } else {
                character
            };
            if sanitized.len() + character.len_utf8() > MAX_ERROR_MESSAGE_LENGTH {
                break;
            }
            sanitized.push(character);
        }
        Self {
            code,
            message: sanitized,
        }
    }
}

impl From<HelperError> for WorkspaceStorageError {
    /// Exhaustive: every code has exactly one domain variant.
    fn from(error: HelperError) -> Self {
        let HelperError { code, message } = error;
        match code {
            HelperErrorCode::ProtocolIncompatible => Self::ProtocolIncompatible { detail: message },
            HelperErrorCode::NotNegotiated => Self::NotNegotiated,
            HelperErrorCode::CapabilityUnavailable => Self::CapabilityUnavailable,
            HelperErrorCode::AuthenticationFailed => Self::AuthenticationFailed,
            HelperErrorCode::AuthorizationRequired => Self::AuthorizationRequired,
            HelperErrorCode::AuthorizationDenied => Self::AuthorizationDenied,
            HelperErrorCode::AuthorizationCancelled => Self::AuthorizationCancelled,
            HelperErrorCode::AuthorizationInvalid => Self::AuthorizationInvalid,
            HelperErrorCode::AuthorizationExpired => Self::AuthorizationExpired,
            HelperErrorCode::AuthorizationFailed => Self::AuthorizationFailed { detail: message },
            HelperErrorCode::UnexpectedAuthorization => Self::UnexpectedAuthorization,
            HelperErrorCode::StalePlan => Self::StalePlan { detail: message },
            HelperErrorCode::Conflict => Self::Conflict { detail: message },
            HelperErrorCode::PreconditionUnmet => Self::PreconditionUnmet { detail: message },
            HelperErrorCode::MutationBusy => Self::MutationBusy,
            HelperErrorCode::PendingAuthorization => Self::PendingAuthorization { detail: message },
            HelperErrorCode::RecoveryRequired => Self::RecoveryRequired { detail: message },
            HelperErrorCode::UnknownOperation => Self::UnknownOperation,
            HelperErrorCode::Unsupported => Self::Unsupported { detail: message },
            HelperErrorCode::Internal => Self::Internal { detail: message },
            HelperErrorCode::InvalidRequest => Self::InvalidRequest { detail: message },
            HelperErrorCode::IoError => Self::HelperIo { detail: message },
        }
    }
}

// ============================================================================
// Typed request/response pairing
// ============================================================================

/// A result variant did not match the request that produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnexpectedResult {
    pub expected: &'static str,
    pub received: &'static str,
}

impl fmt::Display for UnexpectedResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "expected {} result, received {}",
            self.expected, self.received
        )
    }
}

impl std::error::Error for UnexpectedResult {}

impl HelperResult {
    /// Stable variant name for diagnostics.
    #[must_use]
    pub const fn variant_name(&self) -> &'static str {
        match self {
            Self::Negotiated(_) => "Negotiated",
            Self::Inspected(_) => "Inspected",
            Self::Prepared(_) => "Prepared",
            Self::Applied(_) => "Applied",
            Self::Status(_) => "Status",
            Self::Verified(_) => "Verified",
            Self::Cancelled(_) => "Cancelled",
            Self::RecoveryAuthorized(_) => "RecoveryAuthorized",
            Self::Attached(_) => "Attached",
            Self::AuditCustody(_) => "AuditCustody",
            Self::LeaseIssued(_) => "LeaseIssued",
            Self::Leases(_) => "Leases",
            Self::ServiceRunning(_) => "ServiceRunning",
            Self::ServiceReloaded(_) => "ServiceReloaded",
            Self::Error(_) => "Error",
        }
    }
}

/// A request whose successful result has exactly one response type.
///
/// `HelperResult::Error` is handled by the caller before
/// [`HelperCall::from_result`]; every other non-matching variant is an
/// [`UnexpectedResult`].
pub trait HelperCall: Sized {
    type Response;

    fn into_operation(self) -> HelperOperation;

    /// # Errors
    ///
    /// [`UnexpectedResult`] when `result` is not this request's variant.
    fn from_result(result: HelperResult) -> Result<Self::Response, UnexpectedResult>;
}

macro_rules! helper_call {
    ($request:ty, $operation:ident, $response:ty, $result:ident) => {
        helper_call!($request, $operation, $response, $result, |request| request);
    };
    ($request:ty, $operation:ident, $response:ty, $result:ident, boxed) => {
        helper_call!($request, $operation, $response, $result, Box::new);
    };
    ($request:ty, $operation:ident, $response:ty, $result:ident, $wrap:expr) => {
        impl HelperCall for $request {
            type Response = $response;

            fn into_operation(self) -> HelperOperation {
                HelperOperation::$operation(($wrap)(self))
            }

            fn from_result(result: HelperResult) -> Result<Self::Response, UnexpectedResult> {
                match result {
                    HelperResult::$result(response) => Ok(response),
                    other => Err(UnexpectedResult {
                        expected: stringify!($result),
                        received: other.variant_name(),
                    }),
                }
            }
        }
    };
}

helper_call!(ClientHello, Negotiate, HelperHello, Negotiated);
helper_call!(
    session::AttachRequest,
    Attach,
    session::AttachResponse,
    Attached
);
helper_call!(InspectRequest, Inspect, InspectResponse, Inspected);
helper_call!(PrepareRequest, Prepare, PrepareResponse, Prepared);
helper_call!(ApplyRequest, Apply, ApplyResponse, Applied);
helper_call!(StatusRequest, Status, StatusResponse, Status);
helper_call!(VerifyRequest, Verify, VerifyResponse, Verified);
helper_call!(CancelRequest, Cancel, CancelResponse, Cancelled);
helper_call!(
    AuthorizeRecoveryRequest,
    AuthorizeRecovery,
    RecoveryAuthorizedResponse,
    RecoveryAuthorized
);
helper_call!(
    AuditCustodyRequest,
    AuditCustody,
    CustodyResult,
    AuditCustody,
    boxed
);
helper_call!(
    session::IssueLeaseRequest,
    IssueLease,
    session::IssueLeaseResponse,
    LeaseIssued
);
helper_call!(
    session::ListLeasesRequest,
    ListLeases,
    session::ListLeasesResponse,
    Leases
);
helper_call!(
    service::RunServiceRequest,
    RunService,
    service::RunServiceResponse,
    ServiceRunning
);
helper_call!(
    service::ReloadServiceRequest,
    ReloadService,
    service::ReloadServiceResponse,
    ServiceReloaded
);

// ============================================================================
// The client's side of a call
// ============================================================================

/// Why a helper's hello does not serve a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Incompatible {
    /// The helper speaks another version of the protocol.
    Version { helper: u32 },
    /// The helper does not offer a capability the client uses.
    Missing(HelperCapability),
}

impl fmt::Display for Incompatible {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version { helper } => write!(
                f,
                "helper speaks protocol {helper}, client {PROTOCOL_VERSION}"
            ),
            Self::Missing(missing) => write!(f, "helper does not offer {missing:?}"),
        }
    }
}

impl std::error::Error for Incompatible {}

impl ClientHello {
    /// The hello of a client that speaks this build's protocol.
    #[must_use]
    pub fn current(client_version: &str) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            client_version: client_version.to_owned(),
        }
    }
}

impl HelperHello {
    /// The hello of a helper of this build's protocol, of version
    /// `helper_version`, that offers `capabilities`, with every helper
    /// protection in effect and nothing measured. The one statement of a
    /// hello's fields: a helper states what differs for it over this.
    #[must_use]
    pub fn offering(helper_version: &str, capabilities: Vec<HelperCapability>) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            helper_version: helper_version.to_owned(),
            capabilities,
            unenforced: Vec::new(),
            measured: None,
        }
    }

    /// Whether this helper serves a client of this build that uses the
    /// capabilities in `required`: every client's one decision on a hello.
    ///
    /// # Errors
    ///
    /// [`Incompatible`]: another version, or the first capability of
    /// `required` the helper does not offer.
    pub fn serves(&self, required: &[HelperCapability]) -> Result<(), Incompatible> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(Incompatible::Version {
                helper: self.protocol_version,
            });
        }
        match required
            .iter()
            .find(|capability| !self.capabilities.contains(capability))
        {
            Some(missing) => Err(Incompatible::Missing(*missing)),
            None => Ok(()),
        }
    }
}

/// Why a call has no response of its request's type.
#[derive(Debug)]
pub enum CallError<E> {
    /// The connection did not carry the exchange.
    Exchange(E),
    /// The request did not encode, or the reply is not exactly one
    /// response. Says which, and why.
    Framing(String),
    /// The request is over [`MAX_MESSAGE_SIZE`]. Nothing was sent.
    RequestTooLarge,
    /// The reply is over [`MAX_MESSAGE_SIZE`].
    ResponseTooLarge,
    /// The reply answers another request.
    Uncorrelated,
    /// The helper answered with an error.
    Helper(HelperError),
    /// The helper answered with another request's result.
    Unexpected(UnexpectedResult),
}

impl<E: fmt::Display> fmt::Display for CallError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exchange(error) => write!(f, "{error}"),
            Self::Framing(detail) => f.write_str(detail),
            Self::RequestTooLarge => f.write_str("request exceeds the protocol size limit"),
            Self::ResponseTooLarge => f.write_str("response exceeds the protocol size limit"),
            Self::Uncorrelated => f.write_str("response does not correlate with request"),
            // What the helper states first, then its code as a sentence of
            // its own for whoever looks the code up.
            Self::Helper(error) => write!(
                f,
                "{}. Helper code {}.",
                error.message.trim_end_matches('.'),
                error.code
            ),
            Self::Unexpected(unexpected) => write!(f, "{unexpected}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for CallError<E> {}

/// Make one call of the helper: the one statement of how a request and
/// its response are encoded, bounded, correlated and paired, for every
/// client of the helper.
///
/// `request` is sent under `request_id` as one JSON record through
/// `exchange`, which carries one record out and one back on a connection
/// its caller authenticated. `exchange` is called once, or not at all
/// when the request does not encode or is over the size limit.
///
/// A record may hold a plan token, an authorization proof or an attach
/// credential: both records are wiped when the call is over.
///
/// # Errors
///
/// [`CallError`].
pub fn call<R: HelperCall, E>(
    exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
    request_id: &str,
    request: R,
) -> Result<R::Response, CallError<E>> {
    let record = Zeroizing::new(
        serde_json::to_vec(&HelperRequest {
            request_id: request_id.to_owned(),
            operation: request.into_operation(),
        })
        .map_err(|error| CallError::Framing(format!("encoding request: {error}")))?,
    );
    if record.len() > MAX_MESSAGE_SIZE {
        return Err(CallError::RequestTooLarge);
    }
    let reply = Zeroizing::new(exchange(&record).map_err(CallError::Exchange)?);
    if reply.len() > MAX_MESSAGE_SIZE {
        return Err(CallError::ResponseTooLarge);
    }
    let mut deserializer = serde_json::Deserializer::from_slice(&reply);
    let response: HelperResponse = Deserialize::deserialize(&mut deserializer)
        .map_err(|error| CallError::Framing(format!("decoding response: {error}")))?;
    deserializer
        .end()
        .map_err(|_| CallError::Framing("trailing data after response".to_owned()))?;
    if response.request_id != request_id {
        return Err(CallError::Uncorrelated);
    }
    match response.result {
        HelperResult::Error(error) => Err(CallError::Helper(error)),
        result => R::from_result(result).map_err(CallError::Unexpected),
    }
}

/// Why a negotiation did not end with a helper that serves its client.
#[derive(Debug)]
pub enum NegotiationError<E> {
    /// The hello had no answer of its type.
    Call(CallError<E>),
    /// The helper answered, and does not serve this client.
    Incompatible(Incompatible),
}

impl<E: fmt::Display> fmt::Display for NegotiationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Call(error) => write!(f, "{error}"),
            Self::Incompatible(incompatible) => write!(f, "{incompatible}"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for NegotiationError<E> {}

/// Negotiate on a connection no request was sent on: this build's hello
/// ([`ClientHello::current`]) under `request_id`, through [`call`], and the
/// helper's hello held to this build's protocol and to `required`
/// ([`HelperHello::serves`]). The one negotiation of every client of the
/// helper; each states only what it requires.
///
/// # Errors
///
/// [`NegotiationError`]: the call's failure, or a helper of another
/// protocol or without a capability of `required`.
pub fn negotiate<E>(
    exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
    request_id: &str,
    client_version: &str,
    required: &[HelperCapability],
) -> Result<HelperHello, NegotiationError<E>> {
    let hello = call(exchange, request_id, ClientHello::current(client_version))
        .map_err(NegotiationError::Call)?;
    hello
        .serves(required)
        .map_err(NegotiationError::Incompatible)?;
    Ok(hello)
}

// ============================================================================
// Progress and audit
// ============================================================================

/// Progress event emitted during long operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub operation_id: OperationId,
    pub step: String,
    pub fraction: Option<f64>,
    pub message: String,
    pub interruption: InterruptionRequirement,
}

/// Audit record for one mutation. Never contains proof bytes,
/// plan tokens, or prompts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub timestamp: String,
    pub operation_id: OperationId,
    pub plan_id: PlanId,
    pub client_identity: String,
    pub effective_user: String,
    pub action: String,
    pub target: String,
    pub precondition: String,
    pub postcondition: String,
    pub success: bool,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serializer;
    use sesame_storage_types::v1::authorization::{
        AUTHORIZATION_EXTERNAL_FORM_LENGTH, AuthorizationExternalFormBytes,
    };
    use sesame_storage_types::v1::operation::OperationState;

    fn proof() -> AuthorizationExternalFormBytes {
        let mut bytes = [0_u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::try_from(index)
                .unwrap()
                .wrapping_mul(7)
                .wrapping_add(200);
        }
        AuthorizationExternalFormBytes::new(bytes)
    }

    #[test]
    fn proof_round_trips_as_byte_sequence() {
        let json = serde_json::to_string(&proof()).unwrap();
        assert!(json.starts_with('['));
        let parsed: AuthorizationExternalFormBytes = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, proof());
    }

    #[test]
    fn proof_rejects_short_and_long_sequences() {
        let short = format!("[{}]", vec!["1"; 31].join(","));
        let long = format!("[{}]", vec!["1"; 33].join(","));
        let short_error = serde_json::from_str::<AuthorizationExternalFormBytes>(&short)
            .unwrap_err()
            .to_string();
        assert!(short_error.contains("31"));
        assert!(serde_json::from_str::<AuthorizationExternalFormBytes>(&long).is_err());
        assert!(serde_json::from_str::<AuthorizationExternalFormBytes>("[]").is_err());
    }

    #[test]
    fn proof_rejects_strings_without_echoing_them() {
        let hex = format!("\"{}\"", "ab".repeat(32));
        let error = serde_json::from_str::<AuthorizationExternalFormBytes>(&hex)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("abab"));
        // A 32-character string must not be reinterpreted as 32 raw bytes.
        let raw = format!("\"{}\"", "q".repeat(32));
        let error = serde_json::from_str::<AuthorizationExternalFormBytes>(&raw)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("qqqq"));
        let base64 = "\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\"";
        assert!(serde_json::from_str::<AuthorizationExternalFormBytes>(base64).is_err());
    }

    #[test]
    fn proof_rejects_scalars_and_maps() {
        for input in ["7", "-7", "1.5", "true", "null", "{}"] {
            assert!(
                serde_json::from_str::<AuthorizationExternalFormBytes>(input).is_err(),
                "{input} must be rejected"
            );
        }
    }

    #[test]
    fn proof_round_trips_through_binary_format() {
        let encoded = postcard::to_allocvec(&proof()).unwrap();
        let decoded: AuthorizationExternalFormBytes = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, proof());
        let short = postcard::to_allocvec(&RawBytes(&[0_u8; 31])).unwrap();
        assert!(postcard::from_bytes::<AuthorizationExternalFormBytes>(&short).is_err());
        let long = postcard::to_allocvec(&RawBytes(&[0_u8; 33])).unwrap();
        assert!(postcard::from_bytes::<AuthorizationExternalFormBytes>(&long).is_err());
    }

    /// Encodes a slice with `serialize_bytes`, matching the proof encoding.
    struct RawBytes<'a>(&'a [u8]);

    impl Serialize for RawBytes<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.0)
        }
    }

    #[test]
    fn proof_rejects_out_of_range_elements_without_echoing_them() {
        let mut elements = vec!["1".to_string(); 32];
        elements[5] = "31337".into();
        let error = serde_json::from_str::<AuthorizationExternalFormBytes>(&format!(
            "[{}]",
            elements.join(",")
        ))
        .unwrap_err()
        .to_string();
        assert!(!error.contains("31337"));
        elements[5] = "-1".into();
        assert!(
            serde_json::from_str::<AuthorizationExternalFormBytes>(&format!(
                "[{}]",
                elements.join(",")
            ))
            .is_err()
        );
        elements[5] = "1.5".into();
        assert!(
            serde_json::from_str::<AuthorizationExternalFormBytes>(&format!(
                "[{}]",
                elements.join(",")
            ))
            .is_err()
        );
    }

    #[test]
    fn proof_debug_is_redacted() {
        let debug = format!("{:?}", proof());
        assert_eq!(debug, "AuthorizationExternalFormBytes([REDACTED])");
        // The token's bytes are 200 each. The plan's identifier is fixed: a
        // generated one is printed in full and holds the digits `200` at
        // some times.
        let request = format!(
            "{:?}",
            ApplyRequest {
                plan_id: PlanId::from_uuid(Uuid::nil()),
                token: PlanToken::from_entropy([0xC8; 32]),
                authorization: AuthorizationEvidence {
                    proof: Some(proof()),
                    ..AuthorizationEvidence::default()
                },
            }
        );
        assert!(!request.contains("200"));
        assert!(request.contains("PlanToken([REDACTED])"));
    }

    #[test]
    fn every_error_code_converts_to_a_distinct_domain_variant() {
        let variants: std::collections::HashSet<std::mem::Discriminant<WorkspaceStorageError>> =
            HelperErrorCode::ALL
                .iter()
                .map(|code| {
                    std::mem::discriminant(&WorkspaceStorageError::from(HelperError::new(
                        *code, "detail",
                    )))
                })
                .collect();
        assert_eq!(variants.len(), HelperErrorCode::ALL.len());
    }

    #[test]
    fn helper_call_rejects_every_mismatched_result() {
        let status = || {
            HelperResult::Status(StatusResponse {
                status: OperationStatus {
                    operation_id: OperationId::generate(),
                    state: OperationState::Completed,
                    pending_interruption: InterruptionRequirement::None,
                    authorization: sesame_storage_types::v1::plan::AuthorizationRequirement::None,
                },
            })
        };
        assert!(StatusRequest::from_result(status()).is_ok());
        for mismatch in [
            InspectRequest::from_result(status()).map(|_| ()),
            PrepareRequest::from_result(status()).map(|_| ()),
            ApplyRequest::from_result(status()).map(|_| ()),
            VerifyRequest::from_result(status()).map(|_| ()),
            CancelRequest::from_result(status()).map(|_| ()),
            AuthorizeRecoveryRequest::from_result(status()).map(|_| ()),
            ClientHello::from_result(status()).map(|_| ()),
            session::AttachRequest::from_result(status()).map(|_| ()),
            AuditCustodyRequest::from_result(status()).map(|_| ()),
            session::IssueLeaseRequest::from_result(status()).map(|_| ()),
            session::ListLeasesRequest::from_result(status()).map(|_| ()),
            service::RunServiceRequest::from_result(status()).map(|_| ()),
            service::ReloadServiceRequest::from_result(status()).map(|_| ()),
        ] {
            assert_eq!(
                mismatch.unwrap_err().received,
                "Status",
                "mismatched result must be rejected"
            );
        }
    }

    /// One instance of every result variant, in declaration order.
    fn every_result() -> Vec<HelperResult> {
        use sesame_storage_types::v1::plan::{
            AuthorizationRequirement, Digest, PlanFields, StorageEffect,
        };
        use sesame_storage_types::v1::state::{
            BootIntegrationState, EncryptionState, MountState, OwnershipState, StorageAvailability,
            StorageHealth, StorageIdentityState, WorkspaceStorageCapabilities,
        };
        let state = || WorkspaceStorageState {
            availability: StorageAvailability::Absent,
            identity: StorageIdentityState::None,
            mount: MountState::NotApplicable,
            encryption: EncryptionState::NotApplicable,
            ownership: OwnershipState::Unknown,
            boot: BootIntegrationState::NotApplicable,
            health: StorageHealth::Unknown,
            capabilities: WorkspaceStorageCapabilities {
                global_mount: false,
                boot_mount: false,
                dedicated_encryption: false,
                platform_encryption: false,
                privilege_escalation: false,
            },
            diagnostics: Vec::new(),
        };
        let outcome = || {
            WorkspaceStorageOutcome::new(
                OperationId::generate(),
                state(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        };
        vec![
            HelperResult::Negotiated(hello(PROTOCOL_VERSION, &[])),
            HelperResult::Inspected(InspectResponse { state: state() }),
            HelperResult::Prepared(PrepareResponse {
                plan: WorkspaceStoragePlan::issue(PlanFields {
                    plan_id: PlanId::generate(),
                    token: PlanToken::from_entropy([1; 32]),
                    spec_digest: Digest::from_bytes([1; 32]),
                    evidence_digest: Digest::from_bytes([2; 32]),
                    effects: vec![StorageEffect::CreateStorage],
                    risks: Vec::new(),
                    authorization: AuthorizationRequirement::Administrative,
                    permissions: sesame_storage_types::v1::permission::PermissionSet::new([
                        sesame_storage_types::v1::permission::StoragePermission::ConfigureMachineStorage,
                    ]),
                    interruption: InterruptionRequirement::None,
                    expires_at: std::time::SystemTime::UNIX_EPOCH,
                    warnings: Vec::new(),
                }),
            }),
            HelperResult::Applied(ApplyResponse { outcome: outcome() }),
            HelperResult::Status(StatusResponse {
                status: OperationStatus {
                    operation_id: OperationId::generate(),
                    state: OperationState::Completed,
                    pending_interruption: InterruptionRequirement::None,
                    authorization: AuthorizationRequirement::None,
                },
            }),
            HelperResult::Verified(VerifyResponse {
                state: state(),
                postconditions_met: true,
                interruption: InterruptionRequirement::None,
            }),
            HelperResult::Cancelled(CancelResponse {
                plan_id: PlanId::generate(),
            }),
            HelperResult::RecoveryAuthorized(RecoveryAuthorizedResponse {
                operation_id: OperationId::generate(),
                outcome: outcome(),
            }),
            attached(),
            custody_acknowledged(),
            lease_issued(),
            HelperResult::Leases(session::ListLeasesResponse { leases: Vec::new() }),
            HelperResult::ServiceRunning(service::RunServiceResponse { unit: "u".into() }),
            HelperResult::ServiceReloaded(service::ReloadServiceResponse { unit: "u".into() }),
            HelperResult::Error(HelperError::new(HelperErrorCode::Internal, "x")),
        ]
    }

    /// The session status of a pending lease, as the session results
    /// carry it.
    fn pending_session() -> serde_json::Value {
        serde_json::json!({
            "session_id": "0190a5d8-0000-7000-8000-000000000002",
            "lease_id": "0190a5d8-0000-7000-8000-000000000001",
            "boot_id": "0190a5d8-0000-7000-8000-000000000003",
            "state": "Pending",
            "launch": "NotAttempted",
            "exit": null
        })
    }

    fn lease() -> serde_json::Value {
        serde_json::json!({
            "lease_id": "0190a5d8-0000-7000-8000-000000000001",
            "generation": 0
        })
    }

    fn attached() -> HelperResult {
        HelperResult::Attached(
            serde_json::from_value(serde_json::json!({
                "lease": lease(),
                "status": pending_session()
            }))
            .expect("valid attachment response pairing fixture"),
        )
    }

    fn custody_acknowledged() -> HelperResult {
        HelperResult::AuditCustody(CustodyResult::Acknowledged(
            serde_json::from_value(serde_json::json!({
                "checkpoint": {
                    "origin": { "hash": "blake3", "bytes": vec![1_u8; 32] },
                    "sequence": 0,
                    "head": { "hash": "blake3", "bytes": vec![1_u8; 32] },
                    "signature": vec![2_u8; 64]
                },
                "signature": vec![3_u8; 64]
            }))
            .expect("valid custody acknowledgement pairing fixture"),
        ))
    }

    fn lease_issued() -> HelperResult {
        HelperResult::LeaseIssued(
            serde_json::from_value(serde_json::json!({
                "lease": lease(),
                "token": vec![7_u8; 32],
                "status": pending_session()
            }))
            .expect("valid issued lease pairing fixture"),
        )
    }

    /// Pairing outcome of every request type against every result.
    fn pairing_row(result: &HelperResult) -> [bool; 14] {
        [
            ClientHello::from_result(result.clone()).is_ok(),
            InspectRequest::from_result(result.clone()).is_ok(),
            PrepareRequest::from_result(result.clone()).is_ok(),
            ApplyRequest::from_result(result.clone()).is_ok(),
            StatusRequest::from_result(result.clone()).is_ok(),
            VerifyRequest::from_result(result.clone()).is_ok(),
            CancelRequest::from_result(result.clone()).is_ok(),
            AuthorizeRecoveryRequest::from_result(result.clone()).is_ok(),
            session::AttachRequest::from_result(result.clone()).is_ok(),
            AuditCustodyRequest::from_result(result.clone()).is_ok(),
            session::IssueLeaseRequest::from_result(result.clone()).is_ok(),
            session::ListLeasesRequest::from_result(result.clone()).is_ok(),
            service::RunServiceRequest::from_result(result.clone()).is_ok(),
            service::ReloadServiceRequest::from_result(result.clone()).is_ok(),
        ]
    }

    #[test]
    fn pairing_matrix_is_the_identity() {
        let results = every_result();
        assert_eq!(
            results.len(),
            15,
            "a new result variant needs a pairing row"
        );
        for (index, result) in results.iter().enumerate() {
            let row = pairing_row(result);
            for (request, accepted) in row.iter().enumerate() {
                assert_eq!(
                    *accepted,
                    index == request,
                    "request {request} vs result {}",
                    result.variant_name()
                );
            }
        }
    }

    #[test]
    fn every_result_variant_name_is_distinct() {
        let names: std::collections::HashSet<_> = every_result()
            .iter()
            .map(HelperResult::variant_name)
            .collect();
        assert_eq!(names.len(), every_result().len());
    }

    #[test]
    fn helper_call_maps_each_request_to_its_operation() {
        let operation = StatusRequest {
            operation_id: OperationId::generate(),
        }
        .into_operation();
        assert!(matches!(operation, HelperOperation::Status(_)));
        assert_eq!(
            operation.required_capability(),
            Some(HelperCapability::Status)
        );
    }

    #[test]
    fn every_error_code_has_unique_stable_name() {
        let names: std::collections::HashSet<_> = HelperErrorCode::ALL
            .iter()
            .map(|code| code.as_str())
            .collect();
        assert_eq!(names.len(), HelperErrorCode::ALL.len());
    }

    #[test]
    fn error_messages_are_bounded_and_sanitized() {
        let error = HelperError::new(HelperErrorCode::Internal, &"x\n".repeat(1000));
        assert!(error.message.len() <= MAX_ERROR_MESSAGE_LENGTH);
        assert!(!error.message.contains('\n'));
    }

    fn hello(protocol_version: u32, capabilities: &[HelperCapability]) -> HelperHello {
        HelperHello {
            protocol_version,
            ..HelperHello::offering("t", capabilities.to_vec())
        }
    }

    /// A hello states the protections that are not in effect by their
    /// configuration names, and one that states none is no hello: a
    /// helper of another shape does not pass for one that lacks nothing.
    #[test]
    fn a_hello_states_what_is_not_in_effect_and_one_that_does_not_is_refused() {
        let mut stated = hello(PROTOCOL_VERSION, &[]);
        stated.unenforced = vec![
            HelperProtection::ListenerOptions,
            HelperProtection::DescriptorRefusal,
        ];
        let wire = serde_json::to_value(&stated).unwrap();
        assert_eq!(
            wire["unenforced"],
            serde_json::json!(["listener-options", "descriptor-refusal"])
        );
        assert_eq!(
            serde_json::from_value::<HelperHello>(wire.clone()).unwrap(),
            stated
        );
        let mut silent = wire;
        silent.as_object_mut().unwrap().remove("unenforced");
        assert!(serde_json::from_value::<HelperHello>(silent).is_err());
    }

    #[test]
    fn a_hello_serves_a_client_of_its_version_whose_capabilities_it_offers() {
        let all = hello(PROTOCOL_VERSION, &HelperCapability::ALL);
        assert_eq!(all.serves(&HelperCapability::ALL), Ok(()));
        assert_eq!(
            hello(PROTOCOL_VERSION, &[]).serves(&[]),
            Ok(()),
            "a client that uses none needs none"
        );
        assert_eq!(
            hello(PROTOCOL_VERSION, &[HelperCapability::Inspect])
                .serves(&[HelperCapability::Inspect, HelperCapability::Apply]),
            Err(Incompatible::Missing(HelperCapability::Apply))
        );
        assert_eq!(
            hello(PROTOCOL_VERSION + 1, &HelperCapability::ALL).serves(&[]),
            Err(Incompatible::Version {
                helper: PROTOCOL_VERSION + 1
            })
        );
    }

    fn answering(
        result: HelperResult,
        request_id: Option<&'static str>,
    ) -> impl FnOnce(&[u8]) -> Result<Vec<u8>, &'static str> {
        move |record| {
            let asked: HelperRequest = serde_json::from_slice(record).expect("a request");
            let request_id = request_id.map_or(asked.request_id, str::to_owned);
            Ok(serde_json::to_vec(&HelperResponse { request_id, result }).expect("encoded"))
        }
    }

    #[test]
    fn a_call_returns_the_response_of_its_request_and_nothing_else() {
        let negotiated = || HelperResult::Negotiated(hello(PROTOCOL_VERSION, &[]));
        let ask = || ClientHello::current("t");

        let response = call(answering(negotiated(), None), "one", ask()).expect("answered");
        assert_eq!(response.protocol_version, PROTOCOL_VERSION);

        assert!(matches!(
            call(answering(negotiated(), Some("another")), "one", ask()),
            Err(CallError::Uncorrelated)
        ));
        assert!(matches!(
            call(|_| Err("gone"), "one", ask()),
            Err(CallError::Exchange("gone"))
        ));
        let refused = HelperResult::Error(HelperError::new(HelperErrorCode::NotNegotiated, "x"));
        assert!(matches!(
            call(answering(refused, None), "one", ask()),
            Err(CallError::Helper(HelperError {
                code: HelperErrorCode::NotNegotiated,
                ..
            }))
        ));
        let cancelled = HelperResult::Cancelled(CancelResponse {
            plan_id: PlanId::generate(),
        });
        assert!(matches!(
            call(answering(cancelled, None), "one", ask()),
            Err(CallError::Unexpected(UnexpectedResult {
                received: "Cancelled",
                ..
            }))
        ));
    }

    /// A negotiation returns the hello of a helper of this protocol that
    /// offers what the client requires, and names which of the two it is
    /// when it does not: the call's failure, or the helper's hello.
    #[test]
    fn a_negotiation_ends_with_a_helper_that_serves_the_client_or_says_why_not() {
        let offering = |capabilities: &[HelperCapability]| {
            answering(
                HelperResult::Negotiated(hello(PROTOCOL_VERSION, capabilities)),
                None,
            )
        };
        let served = negotiate(
            offering(&[HelperCapability::Service]),
            "one",
            "t",
            &[HelperCapability::Service],
        )
        .expect("served");
        assert_eq!(served.capabilities, [HelperCapability::Service]);
        assert!(matches!(
            negotiate(
                offering(&[HelperCapability::Inspect]),
                "one",
                "t",
                &[HelperCapability::Service]
            ),
            Err(NegotiationError::Incompatible(Incompatible::Missing(
                HelperCapability::Service
            )))
        ));
        let another = answering(
            HelperResult::Negotiated(hello(PROTOCOL_VERSION + 1, &HelperCapability::ALL)),
            None,
        );
        assert!(matches!(
            negotiate(another, "one", "t", &[]),
            Err(NegotiationError::Incompatible(Incompatible::Version { .. }))
        ));
        assert!(matches!(
            negotiate(|_| Err("gone"), "one", "t", &[]),
            Err(NegotiationError::Call(CallError::Exchange("gone")))
        ));
        // The hello sent is this build's, under the version given.
        let sent = negotiate(
            |record| {
                let asked: HelperRequest = serde_json::from_slice(record).expect("a request");
                let HelperOperation::Negotiate(sent) = asked.operation else {
                    panic!("a negotiation sent another operation");
                };
                assert_eq!(sent, ClientHello::current("build"));
                Err::<Vec<u8>, _>("read")
            },
            "one",
            "build",
            &[],
        );
        assert!(matches!(
            sent,
            Err(NegotiationError::Call(CallError::Exchange("read")))
        ));
    }

    #[test]
    fn a_reply_that_is_not_exactly_one_response_within_the_size_limit_is_refused() {
        let ask = || ClientHello::current("t");
        let oversized = call(
            |_| Ok::<_, &str>(vec![b' '; MAX_MESSAGE_SIZE + 1]),
            "one",
            ask(),
        );
        assert!(matches!(oversized, Err(CallError::ResponseTooLarge)));
        let garbage = call(|_| Ok::<_, &str>(b"not json".to_vec()), "one", ask());
        assert!(
            matches!(garbage, Err(CallError::Framing(detail)) if detail.starts_with("decoding response"))
        );
        let trailing = call(
            |record| {
                let asked: HelperRequest = serde_json::from_slice(record).expect("a request");
                let mut reply = serde_json::to_vec(&HelperResponse {
                    request_id: asked.request_id,
                    result: HelperResult::Negotiated(hello(PROTOCOL_VERSION, &[])),
                })
                .expect("encoded");
                reply.extend_from_slice(b"{}");
                Ok::<_, &str>(reply)
            },
            "one",
            ask(),
        );
        assert!(
            matches!(trailing, Err(CallError::Framing(detail)) if detail == "trailing data after response")
        );
        // A request over the limit is not sent at all.
        let unsent = call(
            |_| -> Result<Vec<u8>, &str> { panic!("an oversized request was sent") },
            "one",
            ClientHello::current(&"v".repeat(MAX_MESSAGE_SIZE)),
        );
        assert!(matches!(unsent, Err(CallError::RequestTooLarge)));
    }

    #[test]
    fn every_non_negotiate_operation_is_capability_gated() {
        let negotiate = HelperOperation::Negotiate(ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: "test".into(),
        });
        assert_eq!(negotiate.required_capability(), None);
        let recover = HelperOperation::AuthorizeRecovery(AuthorizeRecoveryRequest {
            operation_id: OperationId::generate(),
            authorization: AuthorizationEvidence::default(),
        });
        assert_eq!(
            recover.required_capability(),
            Some(HelperCapability::AuthorizeRecovery)
        );
    }
}
