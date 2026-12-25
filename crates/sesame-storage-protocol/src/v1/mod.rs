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

// Credential-bearing envelopes must remain opaque even when a new field
// has a revealing Debug implementation.
macro_rules! secret_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}

secret_debug!(
    HelperRequest,
    HelperResponse,
    HelperOperation,
    HelperResult,
    AuditCustodyRequest,
    CustodyOperation,
    CancelRequest,
    AuthorizeRecoveryRequest,
    PrepareResponse,
);

mod record;
pub mod service;
pub mod session;

pub use record::RecordError;

use std::fmt;

use serde::{Deserialize, Serialize};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::authorization::principal::RecoveryPrincipal;
use sesame_storage_types::v1::digest::ContentDigest;
use sesame_storage_types::v1::error::WorkspaceStorageError;
use sesame_storage_types::v1::operation::{ActionId, OperationStatus, Step};
use sesame_storage_types::v1::outcome::WorkspaceStorageOutcome;
use sesame_storage_types::v1::plan::{
    InterruptionRequirement, OperationId, PlanId, PlanToken, WorkspaceStoragePlan,
};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::state::WorkspaceStorageState;
use sesame_types::v1::exact::driver::{Contract, Governance, Scope};
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, CustodyAcknowledgement, GuardedRecord, HelperMeasured,
    HelperProtection,
};
use uuid::Uuid;

/// Current protocol version. A client and a helper of different versions
/// do not serve each other, as checked by [`negotiate`] and [`HelperRpc::negotiate_async`]. A change
/// to a message's shape raises it.
pub const PROTOCOL_VERSION: u32 = 6;

/// The direction is part of the scope even though both records use the
/// same protocol maximum.
pub struct Message<T>(std::marker::PhantomData<fn() -> T>);

impl<T: private::Direction> Contract for Message<T> {
    const BYTES: usize = 1024 * 1024;
}

/// Size requested from message-oriented transports before admission.
pub const MAX_MESSAGE_SIZE: usize = Message::<HelperRequest>::BYTES;

/// Both halves of a client exchange borrow the same process owner.
pub struct HelperRpc<'a> {
    request: Scope<'a, Message<HelperRequest>>,
    response: Scope<'a, Message<HelperResponse>>,
}

impl<'a> HelperRpc<'a> {
    #[must_use]
    pub const fn new(owner: &'a Governance) -> Self {
        Self {
            request: owner.scope(),
            response: owner.scope(),
        }
    }

    /// The socket's send grant constrains only the outgoing record.
    #[must_use]
    pub fn with_send_capacity(mut self, capacity: usize) -> Self {
        self.request = self.request.within_transport(capacity);
        self
    }
}

// ============================================================================
// Negotiation
// ============================================================================

/// Client hello sent first on every connection.
/// Wire keys: 0 `protocol_version`, 1 `client_version`.
///
/// ```compile_fail,E0624
/// let _ = sesame_storage_protocol::v1::ClientHello::current("build");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientHello {
    /// Protocol version the client speaks.
    pub protocol_version: u32,
    /// Client build identifier (diagnostic only).
    #[serde(with = "sesame_types::v1::exact::identifier::build")]
    pub client_version: String,
}

/// Helper hello returned in response to [`ClientHello`].
/// Wire keys: 0 `protocol_version`, 1 `helper_version`, 2 `capabilities`,
/// 3 unenforced (required), 4 measured (optional).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperHello {
    /// Protocol version the helper speaks.
    pub protocol_version: u32,
    /// Helper build identifier (diagnostic only).
    #[serde(with = "sesame_types::v1::exact::identifier::build")]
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

#[macro_use]
mod capabilities;

capabilities! {
    /// An operation family the helper advertises. Wire codes follow declaration order.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    enum {
        Inspect = 0,
        Plan = 1,
        Apply = 2,
        Verify = 3,
        Status = 4,
        Cancel = 5,
        AuthorizeRecovery = 6,
        Attach = 7,
        AuditCustody = 8,
        /// Issuing and listing leases.
        Lease = 9,
        /// Running and reloading the asker's daemons as system services.
        Service = 10,
    }
}

// ============================================================================
// Requests
// ============================================================================

/// Request envelope from the CLI to the helper.
/// Wire keys: 0 `request_id`, 1 `operation`.
///
/// ```compile_fail,E0308
/// use sesame_storage_protocol::v1::{HelperRequest, Message, session::StageRequest};
/// use sesame_types::v1::{archive, exact::driver::Scope};
/// fn substitute(scope: &Scope<'_, Message<HelperRequest>>, handoff: &StageRequest) {
///     let _ = archive::encode_guarded::<StageRequest>(scope, handoff);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use sesame_storage_protocol::v1::{HelperRequest, HelperResponse, Message};
/// use sesame_types::v1::{archive, exact::driver::Scope};
/// fn substitute(scope: &Scope<'_, Message<HelperRequest>>, answer: &HelperResponse) {
///     let _ = archive::encode_guarded::<HelperResponse>(scope, answer);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use sesame_storage_protocol::v1::{HelperRequest, HelperResponse, Message};
/// use sesame_types::v1::{archive, exact::driver::Scope};
/// fn substitute(scope: &Scope<'_, Message<HelperResponse>>, input: &[u8]) {
///     let _ = archive::decode_record::<HelperRequest>(scope, input);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use sesame_storage_protocol::v1::{HelperRequest, session::StageRequest};
/// use sesame_types::v1::{archive, exact::driver::Scope};
/// fn substitute(scope: &Scope<'_, StageRequest>, request: &HelperRequest) {
///     let _ = archive::encode_guarded::<HelperRequest>(scope, request);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use sesame_storage_protocol::v1::{HelperRequest, session::StageRequest};
/// use sesame_types::v1::{archive, exact::driver::Scope};
/// fn substitute(scope: &Scope<'_, StageRequest>, input: &[u8]) {
///     let _ = archive::decode_record::<HelperRequest>(scope, input);
/// }
/// ```
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::HelperRequest;
/// use sesame_types::v1::exact::{self, driver::{Carries, Scope}};
/// fn leak(scope: &Scope<'_, impl Carries<HelperRequest>>, value: &HelperRequest) {
///     let _ = exact::encode_bounded(scope, value);
/// }
/// ```
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::HelperRequest;
/// fn leak(value: &HelperRequest) {
///     let owner = sesame_types::v1::exact::driver::Governance::start();
///     let _ = sesame_types::v1::archive::encode_public(&owner.scope(), value);
/// }
/// ```
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::HelperRequest;
/// fn leak(value: &HelperRequest) {
///     let owner = sesame_types::v1::exact::driver::Governance::start();
///     let _ = sesame_types::v1::archive::encode_pretty(&owner.scope(), value);
/// }
/// ```
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::HelperRequest;
/// fn leak(value: &HelperRequest) { let _ = sesame_types::v1::archive::encode_into(value, &mut [0; 4096]); }
/// ```
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::HelperRequest;
/// use sesame_types::v1::{archive, log_frame};
/// fn leak(value: &HelperRequest) { let _ = archive::write(&mut log_frame::Writer::new(4096), value); }
/// ```
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::HelperRequest;
/// fn leak(value: &HelperRequest) {
///     let owner = sesame_types::v1::exact::driver::Governance::start();
///     let _ = sesame_types::v1::archive::commitment(&owner.scope(), value);
/// }
/// ```
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::service::ServiceEnd;
/// let owner = sesame_types::v1::exact::driver::Governance::start();
/// let _ = sesame_types::v1::archive::encode_guarded(&owner.scope::<ServiceEnd>(), &ServiceEnd::Success);
/// ```
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRequest {
    /// Nonempty UTF-8 identifier echoed byte for byte in the response.
    #[serde(with = "sesame_types::v1::exact::identifier")]
    pub request_id: String,
    /// The requested operation.
    pub operation: HelperOperation,
}

/// One custody operation on the audit history of `installation_id`, which
/// the asker's admitted identity must own.
/// Wire keys: 0 `installation_id`, 1 `operation`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCustodyRequest {
    pub installation_id: Uuid,
    pub operation: CustodyOperation,
}

/// What custody is asked.
/// Wire variants: 0 Enroll (0 genesis, 1 initial, 2 authorization), 1 Retained,
/// 2 Historical (0 sequence), 3 Commit (0 expected, 1 next), 4 Acknowledge (0 checkpoint).
#[derive(Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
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
    } = 0,
    /// The retained genesis, custody authority and latest checkpoint.
    Retained = 1,
    /// The original commitment at a historical position.
    Historical { sequence: u64 } = 2,
    /// Retain `next` over `expected`, the checkpoint retained now.
    Commit {
        expected: AuditCheckpoint,
        next: AuditCheckpoint,
    } = 3,
    /// The acknowledgement of `checkpoint`, already retained.
    Acknowledge { checkpoint: AuditCheckpoint } = 4,
}

/// What custody answers. A request custody refuses is answered with the
/// protocol's error (`HelperResult::Error`).
/// Wire variants: 0 Retained (0 genesis, 1 `custody_authority`, 2 checkpoint),
/// 1 Acknowledged.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum CustodyResult {
    Retained {
        genesis: AuditGenesis,
        #[serde(deserialize_with = "sesame_types::v1::exact::fixed::tuple")]
        custody_authority: [u8; 32],
        checkpoint: AuditCheckpoint,
    } = 0,
    Acknowledged(CustodyAcknowledgement) = 1,
}

/// Inspect workspace storage.
/// Wire key 0: spec.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectRequest {
    pub spec: WorkspaceStorageSpec,
}

/// Produce a reconciliation plan.
/// Wire key 0: spec.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareRequest {
    pub spec: WorkspaceStorageSpec,
}

/// Apply a prepared plan.
/// Wire keys: 0 `plan_id`, 1 `token`, 2 `authorization`.
#[derive(Serialize, Deserialize)]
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

impl fmt::Debug for ApplyRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApplyRequest")
            .field("plan_id", &self.plan_id)
            .finish_non_exhaustive()
    }
}

/// Report operation state.
/// Wire key 0: `operation_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusRequest {
    pub operation_id: OperationId,
}

/// Verify operation postconditions.
/// Wire key 0: `operation_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    pub operation_id: OperationId,
}

/// Cancel a prepared plan owned by the same principal.
/// Wire keys: 0 `plan_id`, 1 `token`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    pub plan_id: PlanId,
    pub token: PlanToken,
}

/// Authorize a recovery-pending operation.
/// Wire keys: 0 `operation_id`, 1 `authorization`.
#[derive(Serialize, Deserialize)]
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
/// Wire keys: 0 `request_id`, 1 `result`.
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::HelperResponse;
/// use sesame_types::v1::exact::{self, driver::{Carries, Scope}};
/// fn leak(scope: &Scope<'_, impl Carries<HelperResponse>>, value: &HelperResponse) {
///     let _ = exact::encode_bounded(scope, value);
/// }
/// ```
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperResponse {
    /// Original UTF-8 identifier, empty only for an unreadable request.
    #[serde(with = "sesame_types::v1::exact::identifier::correlation")]
    pub request_id: String,
    /// Operation result.
    pub result: HelperResult,
}

/// Inspection result.
/// Wire key 0: state.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectResponse {
    pub state: WorkspaceStorageState,
}

/// Preparation result.
/// Wire key 0: plan.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareResponse {
    pub plan: WorkspaceStoragePlan,
}

/// Apply result.
/// Wire key 0: outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyResponse {
    pub outcome: WorkspaceStorageOutcome,
}

/// Durable operation status: the single operation state machine
/// (`sesame_storage_types::v1::operation`), carried on the wire as it is.
/// Wire key 0: status.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusResponse {
    pub status: OperationStatus,
}

/// Verification result.
/// Wire keys: 0 `state`, 1 `postconditions_met`, 2 `interruption`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyResponse {
    pub state: WorkspaceStorageState,
    pub postconditions_met: bool,
    pub interruption: InterruptionRequirement,
}

/// Plan cancellation result.
/// Wire key 0: `plan_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelResponse {
    pub plan_id: PlanId,
}

/// Recovery authorization result.
/// Wire keys: 0 `operation_id`, 1 `outcome`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryAuthorizedResponse {
    pub operation_id: OperationId,
    pub outcome: WorkspaceStorageOutcome,
}

// ============================================================================
// Errors
// ============================================================================

/// Wire key 0: code. Only the receiving application supplies presentation text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperError {
    pub code: HelperErrorCode,
}

/// Stable error codes.
/// Wire variants: 0 `ProtocolIncompatible`, 1 `NotNegotiated`, 2 `CapabilityUnavailable`,
/// 3 `AuthenticationFailed`, 4 `AuthorizationRequired`, 5 `AuthorizationDenied`,
/// 6 `AuthorizationCancelled`, 7 `AuthorizationInvalid`, 8 `AuthorizationExpired`,
/// 9 `AuthorizationFailed`, 10 `UnexpectedAuthorization`, 11 `StalePlan`, 12 `Conflict`,
/// 13 `PreconditionUnmet`, 14 `MutationBusy`, 15 `PendingAuthorization`,
/// 16 `RecoveryRequired`, 17 `UnknownOperation`, 18 `Unsupported`, 19 `Internal`,
/// 20 `InvalidRequest`, 21 `IoError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum HelperErrorCode {
    ProtocolIncompatible = 0,
    NotNegotiated = 1,
    CapabilityUnavailable = 2,
    AuthenticationFailed = 3,
    AuthorizationRequired = 4,
    AuthorizationDenied = 5,
    AuthorizationCancelled = 6,
    AuthorizationInvalid = 7,
    AuthorizationExpired = 8,
    /// The helper's authorization policy reached no decision (its platform
    /// call failed, or no policy it trusts is installed): refused.
    AuthorizationFailed = 9,
    UnexpectedAuthorization = 10,
    StalePlan = 11,
    Conflict = 12,
    /// A condition on the helper's host that no change to the request
    /// meets. The operation determines which precondition applies.
    PreconditionUnmet = 13,
    MutationBusy = 14,
    PendingAuthorization = 15,
    RecoveryRequired = 16,
    UnknownOperation = 17,
    Unsupported = 18,
    Internal = 19,
    InvalidRequest = 20,
    IoError = 21,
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

impl From<HelperError> for WorkspaceStorageError {
    /// Exhaustive: every code has exactly one domain variant.
    fn from(error: HelperError) -> Self {
        match error.code {
            HelperErrorCode::ProtocolIncompatible => Self::HelperProtocolIncompatible,
            HelperErrorCode::NotNegotiated => Self::NotNegotiated,
            HelperErrorCode::CapabilityUnavailable => Self::CapabilityUnavailable,
            HelperErrorCode::AuthenticationFailed => Self::AuthenticationFailed,
            HelperErrorCode::AuthorizationRequired => Self::AuthorizationRequired,
            HelperErrorCode::AuthorizationDenied => Self::AuthorizationDenied,
            HelperErrorCode::AuthorizationCancelled => Self::AuthorizationCancelled,
            HelperErrorCode::AuthorizationInvalid => Self::AuthorizationInvalid,
            HelperErrorCode::AuthorizationExpired => Self::AuthorizationExpired,
            HelperErrorCode::AuthorizationFailed => Self::HelperAuthorizationFailed,
            HelperErrorCode::UnexpectedAuthorization => Self::UnexpectedAuthorization,
            HelperErrorCode::StalePlan => Self::StalePlan,
            HelperErrorCode::Conflict => Self::Conflict,
            HelperErrorCode::PreconditionUnmet => Self::PreconditionUnmet,
            HelperErrorCode::MutationBusy => Self::MutationBusy,
            HelperErrorCode::PendingAuthorization => Self::PendingAuthorization,
            HelperErrorCode::RecoveryRequired => Self::RecoveryRequired,
            HelperErrorCode::UnknownOperation => Self::UnknownOperation,
            HelperErrorCode::Unsupported => Self::Unsupported,
            HelperErrorCode::Internal => Self::Internal,
            HelperErrorCode::InvalidRequest => Self::InvalidRequest,
            HelperErrorCode::IoError => Self::HelperIo,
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

mod private {
    pub trait Sealed {}
    pub trait Direction {}
}

/// A request whose successful result has exactly one response type.
///
/// `HelperResult::Error` is handled by the caller before
/// [`HelperCall::from_result`]; every other non-matching variant is an
/// [`UnexpectedResult`].
pub trait HelperCall: private::Sealed + Sized {
    type Response;
    /// Number of descriptors accompanying a successful response.
    const DESCRIPTORS: usize;

    fn into_operation(self) -> HelperOperation;

    /// # Errors
    ///
    /// [`UnexpectedResult`] when `result` is not this request's variant.
    fn from_result(result: HelperResult) -> Result<Self::Response, UnexpectedResult>;
}

#[macro_use]
mod helper_calls;

macro_rules! paired_calls {
    (@call $operation:ident, $result:ident, $response:ty, $count:literal; Box<$request:ty>) => {
        paired_calls!(@impl $operation, $result, $response, $count, $request, Box::new);
    };
    (@call $operation:ident, $result:ident, $response:ty, $count:literal; $request:ty) => {
        paired_calls!(@impl $operation, $result, $response, $count, $request, std::convert::identity);
    };
    ($(
        $(#[$doc:meta])*
        $code:literal: $operation:ident($($payload:tt)+) [$($cap:ident)?]
            => $result:ident($response:ty), $count:literal;
    )+) => {
        const HELPER_ERROR_CODE: u8 = {
            let mut codes: &[u8] = &[$($code),+];
            let mut position = 0;
            while let [code, rest @ ..] = codes {
                assert!(*code == position);
                position += 1;
                codes = rest;
            }
            position
        };

        /// Operations the CLI can request.
        /// Wire variants:
        $(#[doc = concat!(stringify!($code), " `", stringify!($operation), "`.")])+
        #[derive(Serialize, Deserialize)]
        #[repr(u8)]
        pub enum HelperOperation {
            $($(#[$doc])* $operation($($payload)+) = $code,)+
        }

        impl HelperOperation {
            /// Negotiation alone has no capability requirement.
            #[must_use]
            pub const fn required_capability(&self) -> Option<HelperCapability> {
                match self {
                    $(Self::$operation(_) => helper_calls!(@gate $operation [$($cap)?]),)+
                }
            }
        }

        /// Results the helper can return.
        /// Wire variants:
        $(#[doc = concat!(stringify!($code), " `", stringify!($result), "`.")])+
        /// `Error` follows the final success code without a gap.
        #[derive(Serialize, Deserialize)]
        #[repr(u8)]
        pub enum HelperResult {
            $($result($response) = $code,)+
            Error(HelperError) = HELPER_ERROR_CODE,
        }

        impl HelperResult {
            /// Stable variant name for diagnostics.
            #[must_use]
            pub const fn variant_name(&self) -> &'static str {
                match self {
                    $(Self::$result(_) => stringify!($result),)+
                    Self::Error(_) => "Error",
                }
            }

            /// Errors never transfer authority.
            #[must_use]
            pub const fn descriptors(&self) -> usize {
                match self {
                    $(Self::$result(_) => $count,)+
                    Self::Error(_) => 0,
                }
            }
        }

        $(paired_calls!(@call $operation, $result, $response, $count; $($payload)+);)+
    };
    (@impl $operation:ident, $result:ident, $response:ty, $count:literal, $request:ty, $wrap:path) => {
        impl private::Sealed for $request {}
        impl HelperCall for $request {
            type Response = $response;
            const DESCRIPTORS: usize = $count;

            fn into_operation(self) -> HelperOperation {
                HelperOperation::$operation($wrap(self))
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

helper_calls! {
    /// The first exchange fixes the protocol version and capability set.
    0: Negotiate(ClientHello) [] => Negotiated(HelperHello), 0;
    1: Inspect(InspectRequest) [Inspect] => Inspected(InspectResponse), 0;
    2: Prepare(PrepareRequest) [Plan] => Prepared(PrepareResponse), 0;
    3: Apply(ApplyRequest) [Apply] => Applied(ApplyResponse), 0;
    4: Status(StatusRequest) [Status] => Status(StatusResponse), 0;
    5: Verify(VerifyRequest) [Verify] => Verified(VerifyResponse), 0;
    6: Cancel(CancelRequest) [Cancel] => Cancelled(CancelResponse), 0;
    /// The helper derives the right, action and storage identity from persisted intent.
    7: AuthorizeRecovery(AuthorizeRecoveryRequest) [AuthorizeRecovery]
        => RecoveryAuthorized(RecoveryAuthorizedResponse), 0;
    8: Attach(session::AttachRequest) [Attach] => Attached(session::AttachResponse), 0;
    /// Enrollment carries both genesis and checkpoint. Box it to keep other requests small.
    9: AuditCustody(Box<AuditCustodyRequest>) [AuditCustody] => AuditCustody(CustodyResult), 0;
    10: IssueLease(session::IssueLeaseRequest) [Lease] => LeaseIssued(session::IssueLeaseResponse), 1;
    11: ListLeases(session::ListLeasesRequest) [Lease] => Leases(session::ListLeasesResponse), 0;
    12: RunService(service::RunServiceRequest) [Service] => ServiceRunning(service::RunServiceResponse), 1;
    13: ReloadService(service::ReloadServiceRequest) [Service]
        => ServiceReloaded(service::ReloadServiceResponse), 0;
}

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

impl Incompatible {
    #[must_use]
    pub const fn class(&self) -> &'static str {
        match self {
            Self::Version { .. } => "protocol-version",
            Self::Missing(_) => "missing-capability",
        }
    }
}

impl ClientHello {
    /// The hello of a client that speaks this build's protocol.
    #[must_use]
    pub(crate) fn current(client_version: &str) -> Self {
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
    fn serves(&self, required: &[HelperCapability]) -> Result<(), Incompatible> {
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
#[derive(Debug, thiserror::Error)]
pub enum CallError<E> {
    /// The connection did not carry the exchange.
    #[error("helper exchange failed")]
    Exchange(#[source] E),
    /// The request did not encode, or the reply is not exactly one
    /// response. Says which, and why.
    #[error("{0}")]
    Framing(&'static str),
    /// The request is over [`MAX_MESSAGE_SIZE`]. Nothing was sent.
    #[error("request exceeds the protocol size limit")]
    RequestTooLarge,
    /// The reply is over [`MAX_MESSAGE_SIZE`].
    #[error("response exceeds the protocol size limit")]
    ResponseTooLarge,
    /// The reply answers another request.
    #[error("response does not correlate with request")]
    Uncorrelated,
    /// The helper answered with an error.
    #[error("helper refused request: {}", .0.code)]
    Helper(HelperError),
    /// The helper answered with another request's result.
    #[error("helper returned an unexpected result")]
    Unexpected(#[source] UnexpectedResult),
}

/// Only a stop before exchange proves that no request was submitted.
#[derive(Debug, thiserror::Error)]
pub enum AsyncCallError<E> {
    #[error("helper request encoding stopped")]
    BeforeSend(#[source] sesame_types::v1::exact::driver::Stopped),
    #[error("helper reply decoding stopped after submission")]
    AfterSend(#[source] sesame_types::v1::exact::driver::Stopped),
    #[error("helper call failed")]
    Call(#[from] CallError<E>),
}

impl<E> AsyncCallError<E> {
    /// Static diagnostic, independent of the transport's display policy.
    #[must_use]
    pub const fn class(&self) -> &'static str {
        use sesame_types::v1::exact::driver::Stopped;
        match self {
            Self::BeforeSend(Stopped::Deadline) => "request-deadline",
            Self::AfterSend(Stopped::Deadline) => "reply-deadline",
            Self::BeforeSend(Stopped::Refused) => "request-refused",
            Self::AfterSend(Stopped::Refused) => "reply-refused",
            Self::Call(CallError::Exchange(_)) => "exchange",
            Self::Call(CallError::Helper(error)) => error.code.as_str(),
            Self::Call(CallError::Framing(_)) => "framing",
            Self::Call(CallError::RequestTooLarge) => "request-too-large",
            Self::Call(CallError::ResponseTooLarge) => "reply-too-large",
            Self::Call(CallError::Uncorrelated) => "uncorrelated",
            Self::Call(CallError::Unexpected(_)) => "unexpected-result",
        }
    }
}

fn without_hold<R: HelperCall, E>() -> Result<(), CallError<E>> {
    if R::DESCRIPTORS == 0 {
        Ok(())
    } else {
        Err(CallError::Framing("request requires a hold transport"))
    }
}

/// A connected helper transport owns its send grant and native error mapping.
pub trait BlockingExchange: Send + 'static {
    type Error: std::error::Error + Send + Sync + 'static;

    fn send_capacity(&self) -> usize {
        MAX_MESSAGE_SIZE
    }

    fn rpc<'a>(&self, owner: &'a Governance) -> HelperRpc<'a> {
        HelperRpc::new(owner).with_send_capacity(self.send_capacity())
    }

    /// # Errors
    /// A failed exchange retires the connection.
    fn exchange(&mut self, request: &[u8]) -> Result<GuardedRecord, Self::Error>;
}

/// Opening a channel cannot submit an application request.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError<E> {
    #[error("helper connection stopped before submission")]
    Stopped(#[source] sesame_types::v1::exact::driver::Stopped),
    #[error("helper connection worker failed")]
    Worker(#[source] E),
    #[error("helper connection failed")]
    Open(#[source] E),
}

/// The binary supplies one absolute clock and a blocking executor. The
/// synchronous session stage has no runtime dependency.
pub trait BlockingIo<E: Send + 'static>: Copy + Send + 'static {
    fn deadline(self) -> impl Future<Output = ()>;
    fn expired(self) -> bool;
    fn retired(self) -> E;
    fn schedule<R: Send + 'static>(
        self,
        job: impl FnOnce() -> R + Send + 'static,
    ) -> impl Future<Output = Result<R, E>>;

    /// Check both sides of the queue and discard a late connection.
    /// # Errors
    /// Preserves expiry, executor failure and native connection refusal.
    fn connect<C: Send + 'static>(
        self,
        open: impl FnOnce() -> Result<C, E> + Send + 'static,
    ) -> impl Future<Output = Result<C, ConnectError<E>>> {
        async move {
            let check = move || {
                if self.expired() {
                    Err(ConnectError::Stopped(
                        sesame_types::v1::exact::driver::Stopped::Deadline,
                    ))
                } else {
                    Ok(())
                }
            };
            check()?;
            let channel = self
                .schedule(move || {
                    check()?;
                    open().map_err(ConnectError::Open)
                })
                .await
                .map_err(ConnectError::Worker)??;
            check()?;
            Ok(channel)
        }
    }
}

impl HelperRpc<'_> {
    /// # Errors
    /// Reports negotiation refusal or the call's exact submission state.
    pub async fn negotiate_blocking<T: BlockingExchange>(
        &self,
        io: impl BlockingIo<T::Error>,
        channel: &mut Option<T>,
        request_id: &str,
        client_version: &str,
        required: &[HelperCapability],
    ) -> Result<HelperHello, AsyncNegotiationError<T::Error>> {
        self.negotiate_async(
            || io.deadline(),
            async |record| Self::exchange_blocking(io, channel, record).await,
            request_id,
            client_version,
            required,
        )
        .await
    }

    /// # Errors
    /// Preserves pre-submission stops separately from a lost reply.
    pub async fn call_blocking<T: BlockingExchange, R: HelperCall>(
        &self,
        io: impl BlockingIo<T::Error>,
        channel: &mut Option<T>,
        request_id: &str,
        request: R,
    ) -> Result<R::Response, AsyncCallError<T::Error>> {
        let result = self
            .call_async(
                || io.deadline(),
                async |record| Self::exchange_blocking(io, channel, record).await,
                request_id,
                request,
            )
            .await;
        // Only a correlated reply or definite non-submission permits reuse.
        if !matches!(
            &result,
            Ok(_)
                | Err(AsyncCallError::BeforeSend(_)
                    | AsyncCallError::Call(CallError::Helper(_) | CallError::RequestTooLarge))
        ) {
            *channel = None;
        }
        result
    }

    /// Transfer the channel and guarded request together. Cancellation
    /// retires the channel even if the worker completes after its caller.
    ///
    /// # Errors
    /// Expiry before the native exchange proves non-submission. A worker
    /// failure or transport error leaves the channel retired.
    pub async fn exchange_blocking<T: BlockingExchange, B>(
        io: impl BlockingIo<T::Error>,
        channel: &mut Option<T>,
        record: B,
    ) -> Result<GuardedRecord, AsyncCallError<T::Error>>
    where
        B: std::borrow::Borrow<GuardedRecord> + Send + 'static,
    {
        if io.expired() {
            return Err(AsyncCallError::BeforeSend(
                sesame_types::v1::exact::driver::Stopped::Deadline,
            ));
        }
        // A reconnect may have a smaller native grant than the channel
        // under which the original guarded record was encoded.
        if channel
            .as_ref()
            .is_some_and(|socket| record.borrow().as_ref().len() > socket.send_capacity())
        {
            return Err(CallError::RequestTooLarge.into());
        }
        let mut transport = channel
            .take()
            .ok_or_else(|| CallError::Exchange(io.retired()))?;
        let work = move || {
            if io.expired() {
                return Ok((transport, None));
            }
            let reply = transport
                .exchange(record.borrow().as_ref())
                .map_err(CallError::Exchange)?;
            Ok::<_, CallError<T::Error>>((transport, Some(reply)))
        };
        let (transport, reply) = io.schedule(work).await.map_err(CallError::Exchange)??;
        *channel = Some(transport);
        reply.ok_or(AsyncCallError::BeforeSend(
            sesame_types::v1::exact::driver::Stopped::Deadline,
        ))
    }

    /// Negotiate before submitting an operation on a fresh connection.
    ///
    /// # Errors
    /// Preserves the call's submission state or the incompatible offer.
    pub async fn negotiate_async<E, D: Future<Output = ()>>(
        &self,
        deadline: impl FnMut() -> D,
        exchange: impl AsyncFnOnce(GuardedRecord) -> Result<GuardedRecord, AsyncCallError<E>>,
        request_id: &str,
        client_version: &str,
        required: &[HelperCapability],
    ) -> Result<HelperHello, AsyncNegotiationError<E>> {
        let answer = self
            .call_async(
                deadline,
                exchange,
                request_id,
                ClientHello::current(client_version),
            )
            .await;
        negotiated(answer, required)
    }

    /// Transfer a guarded request to one asynchronous exchange. Both codec
    /// turns use the same absolute deadline supplied by the caller.
    ///
    /// # Errors
    /// Refuses hold-bearing calls before submission. A lost or unreadable
    /// response never authorizes another exchange.
    pub async fn call_async<R: HelperCall, E, D: Future<Output = ()>>(
        &self,
        mut deadline: impl FnMut() -> D,
        exchange: impl AsyncFnOnce(GuardedRecord) -> Result<GuardedRecord, AsyncCallError<E>>,
        request_id: &str,
        request: R,
    ) -> Result<R::Response, AsyncCallError<E>> {
        without_hold::<R, E>()?;
        let record = self
            .request
            .run(deadline(), |turn| {
                encode_request::<R, E>(turn, request_id, request)
            })
            .await
            .map_err(AsyncCallError::BeforeSend)??;
        let reply = exchange(record).await?;
        let (response, _) = self
            .response
            .run(deadline(), |turn| {
                decode_reply::<R, E, ()>(turn, request_id, reply, None)
            })
            .await
            .map_err(AsyncCallError::AfterSend)??;
        Ok(response)
    }
}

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
    scope: &HelperRpc<'_>,
    exchange: impl FnOnce(&[u8]) -> Result<GuardedRecord, E>,
    request_id: &str,
    request: R,
) -> Result<R::Response, CallError<E>> {
    without_hold::<R, E>()?;
    exchange_call(
        scope,
        |bytes| exchange(bytes).map(|record| (record, None::<()>)),
        request_id,
        request,
    )
    .map(|(response, _)| response)
}

/// Exchange a request whose success transfers one transport-owned hold.
/// The hold remains local until the reply matches in full.
///
/// # Errors
/// Refuses a call with the wrong transport before sending. A missing hold
/// or one attached to an error invalidates the reply, including its code.
pub fn call_holding<R: HelperCall, E, H>(
    scope: &HelperRpc<'_>,
    exchange: impl FnOnce(&[u8]) -> Result<(GuardedRecord, Option<H>), E>,
    request_id: &str,
    request: R,
) -> Result<(R::Response, H), CallError<E>> {
    if R::DESCRIPTORS != 1 {
        return Err(CallError::Framing("request does not take a hold"));
    }
    let (response, hold) = exchange_call(scope, exchange, request_id, request)?;
    hold.map(|hold| (response, hold))
        .ok_or(CallError::Framing("missing reply hold"))
}

fn exchange_call<R: HelperCall, E, H>(
    scope: &HelperRpc<'_>,
    exchange: impl FnOnce(&[u8]) -> Result<(GuardedRecord, Option<H>), E>,
    request_id: &str,
    request: R,
) -> Result<(R::Response, Option<H>), CallError<E>> {
    let record = encode_request(&scope.request, request_id, request)?;
    let (reply, hold) = exchange(record.as_ref()).map_err(CallError::Exchange)?;
    drop(record);
    decode_reply::<R, E, H>(&scope.response, request_id, reply, hold)
}

fn encode_request<R: HelperCall, E>(
    scope: &Scope<'_, Message<HelperRequest>>,
    request_id: &str,
    request: R,
) -> Result<GuardedRecord, CallError<E>> {
    HelperRequest::correlated(request_id, request.into_operation())
        .and_then(|request| request.encode(scope))
        .map_err(RecordError::request)
}

fn decode_reply<R: HelperCall, E, H>(
    scope: &Scope<'_, Message<HelperResponse>>,
    request_id: &str,
    reply: GuardedRecord,
    hold: Option<H>,
) -> Result<(R::Response, Option<H>), CallError<E>> {
    let response = HelperResponse::decode(scope, reply.as_ref()).map_err(RecordError::response)?;
    drop(reply);
    if response.request_id != request_id {
        return Err(CallError::Uncorrelated);
    }
    match response.result {
        HelperResult::Error(_) if hold.is_some() => {
            Err(CallError::Framing("refusal carried a hold"))
        }
        HelperResult::Error(error) => Err(CallError::Helper(error)),
        result => R::from_result(result)
            .map(|response| (response, hold))
            .map_err(CallError::Unexpected),
    }
}

/// Why a negotiation did not end with a helper that serves its client.
#[derive(Debug, thiserror::Error)]
pub enum NegotiationFailure<C> {
    /// The hello had no answer of its type.
    #[error("helper negotiation failed")]
    Call(#[source] C),
    /// The helper answered, and does not serve this client.
    #[error("helper protocol is incompatible")]
    Incompatible(#[source] Incompatible),
}

pub type NegotiationError<E> = NegotiationFailure<CallError<E>>;
pub type AsyncNegotiationError<E> = NegotiationFailure<AsyncCallError<E>>;

fn negotiated<C>(
    answer: Result<HelperHello, C>,
    required: &[HelperCapability],
) -> Result<HelperHello, NegotiationFailure<C>> {
    let hello = answer.map_err(NegotiationFailure::Call)?;
    hello
        .serves(required)
        .map_err(NegotiationFailure::Incompatible)?;
    Ok(hello)
}

/// Negotiate on a connection no request was sent on: this build's hello
/// under `request_id`, through [`call`], and the
/// helper's hello held to this build's protocol and to `required`
/// using the same acceptance check as [`HelperRpc::negotiate_async`].
///
/// # Errors
///
/// [`NegotiationError`]: the call's failure, or a helper of another
/// protocol or without a capability of `required`.
pub fn negotiate<E>(
    scope: &HelperRpc<'_>,
    exchange: impl FnOnce(&[u8]) -> Result<GuardedRecord, E>,
    request_id: &str,
    client_version: &str,
    required: &[HelperCapability],
) -> Result<HelperHello, NegotiationError<E>> {
    let answer = call(
        scope,
        exchange,
        request_id,
        ClientHello::current(client_version),
    );
    negotiated(answer, required)
}

// ============================================================================
// Progress and audit
// ============================================================================

use sesame_types::v1::PerMille;

/// Progress event emitted during long operations. Absent progress is unknown.
/// Wire keys: 0 `operation_id`, 1 `step`, 2 `per_mille`, 3 `interruption`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgressEvent {
    pub operation_id: OperationId,
    pub step: Step,
    pub per_mille: Option<PerMille>,
    pub interruption: InterruptionRequirement,
}

/// Condition observation bound to the evidence evaluated by the backend.
/// Wire variants: 0 Unobserved, 1 Satisfied (0 evidence), 2 Unmet (0 evidence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum ConditionObservation {
    Unobserved = 0,
    Satisfied { evidence: ContentDigest } = 1,
    Unmet { evidence: ContentDigest } = 2,
}

/// Wire variants: 0 Succeeded, 1 Failed (0 error).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum MutationResult {
    Succeeded = 0,
    Failed { error: HelperErrorCode } = 1,
}

/// Audit record for one mutation. Never contains proof bytes,
/// plan tokens, or prompts. The recorded principal owns the effective UID.
/// Wire keys: 0 `timestamp`, 1 `operation_id`, 2 `plan_id`, 3 `client_identity`,
/// 4 action, 5 target, 6 precondition, 7 postcondition, 8 result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub timestamp: std::time::SystemTime,
    pub operation_id: OperationId,
    pub plan_id: PlanId,
    pub client_identity: RecoveryPrincipal,
    pub action: sesame_storage_types::v1::plan::StorageEffect,
    pub target: ActionId,
    pub precondition: ConditionObservation,
    pub postcondition: ConditionObservation,
    pub result: MutationResult,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serializer;
    use sesame_types::v1::archive;

    fn fixture_bytes<T: sesame_types::v1::exact::Encode>(value: &T) -> GuardedRecord {
        #[derive(Serialize)]
        struct Fixture<'a, T>(&'a T);
        impl<T> sesame_types::v1::exact::Payload for Fixture<'_, T> {
            type Storage = GuardedRecord;
        }
        impl<T> Contract for Fixture<'_, T> {
            const BYTES: usize = 4096;
        }
        archive::encode_guarded(&Governance::start().scope(), &Fixture(value)).unwrap()
    }

    fn fixture<T: sesame_types::v1::exact::DecodeOwned>(
        value: &serde_json::Value,
    ) -> Result<T, archive::Error> {
        archive::decode(fixture_bytes(value).as_ref())
    }
    use sesame_storage_types::v1::authorization::{
        AUTHORIZATION_EXTERNAL_FORM_LENGTH, AuthorizationExternalFormBytes,
    };
    use sesame_storage_types::v1::operation::OperationState;

    #[test]
    fn progress_has_exact_integer_endpoints_and_closed_steps() {
        let mut event = serde_json::json!({
            "operation_id": Uuid::nil(),
            "step": "ApplyAction",
            "per_mille": null,
            "interruption": InterruptionRequirement::None
        });
        let unknown = fixture::<ProgressEvent>(&event).unwrap();
        assert_eq!(unknown.per_mille, None);
        assert_eq!(unknown.step.name(), "action execution");
        for invalid in [
            serde_json::json!(-1),
            serde_json::json!(0.5),
            serde_json::json!(1001),
        ] {
            event["per_mille"] = invalid;
            assert!(fixture::<ProgressEvent>(&event).is_err());
        }
        event["per_mille"] = 1000.into();
        let full = fixture::<ProgressEvent>(&event).unwrap();
        assert_eq!(full.per_mille.map(u16::from), Some(1000));
        assert_eq!(serde_json::to_value(full).unwrap(), event);
        event["message"] = "private-marker".into();
        assert!(fixture::<ProgressEvent>(&event).is_err());
        for (step, name) in [
            (Step::Inspect, "inspection"),
            (Step::DerivePlan, "plan derivation"),
            (Step::PlanActions, "action materialization"),
            (Step::InspectCondition, "condition inspection"),
            (Step::ApplyAction, "action execution"),
            (Step::VerifyFinal, "verification"),
        ] {
            assert_eq!(step.name(), name);
        }
    }

    #[test]
    fn mutation_observations_bind_one_user_and_one_outcome() {
        use sesame_storage_types::v1::authorization::principal::UserId;
        let record = AuditRecord {
            timestamp: std::time::UNIX_EPOCH + std::time::Duration::new(42, 123),
            operation_id: OperationId::from_uuid(Uuid::nil()),
            plan_id: PlanId::from_uuid(Uuid::nil()),
            client_identity: RecoveryPrincipal::Linux {
                effective_uid: UserId::new(1000),
            },
            action: sesame_storage_types::v1::plan::StorageEffect::Mount,
            target: ActionId::new("mount").unwrap(),
            precondition: ConditionObservation::Satisfied {
                evidence: ContentDigest::from_bytes([1; 32]),
            },
            postcondition: ConditionObservation::Unmet {
                evidence: ContentDigest::from_bytes([2; 32]),
            },
            result: MutationResult::Failed {
                error: HelperErrorCode::RecoveryRequired,
            },
        };
        let value = serde_json::to_value(&record).unwrap();
        let decoded = fixture::<AuditRecord>(&value).unwrap();
        assert_eq!(decoded.client_identity.effective_user(), UserId::new(1000));
        assert_eq!(decoded, record);
        for key in [
            "effective_user",
            "success",
            "error",
            "target",
            "timestamp",
            "result",
        ] {
            let mut invalid = value.clone();
            invalid[key] = "private marker!".into();
            let error = fixture::<AuditRecord>(&invalid).unwrap_err();
            assert!(!format!("{error:?} {error}").contains("private marker!"));
        }
    }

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
        let json = fixture_bytes(&proof());
        assert!(json.as_ref().starts_with(b"["));
        let parsed: AuthorizationExternalFormBytes = archive::decode(json.as_ref()).unwrap();
        assert_eq!(parsed, proof());
    }

    #[test]
    fn proof_rejects_short_and_long_sequences() {
        let short = format!("[{}]", vec!["1"; 31].join(","));
        let long = format!("[{}]", vec!["1"; 33].join(","));
        for input in [short.as_bytes(), long.as_bytes(), b"[]"] {
            let error = archive::decode::<AuthorizationExternalFormBytes>(input).unwrap_err();
            assert_eq!(error.class(), archive::Class::Data);
        }
    }

    #[test]
    fn proof_rejects_strings_without_echoing_them() {
        let hex = format!("\"{}\"", "ab".repeat(32));
        let error = archive::decode::<AuthorizationExternalFormBytes>(hex.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(!error.contains("abab"));
        // A 32-character string must not be reinterpreted as 32 raw bytes.
        let raw = format!("\"{}\"", "q".repeat(32));
        let error = archive::decode::<AuthorizationExternalFormBytes>(raw.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(!error.contains("qqqq"));
        let base64 = "\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\"";
        assert!(archive::decode::<AuthorizationExternalFormBytes>(base64.as_bytes()).is_err());
    }

    #[test]
    fn proof_rejects_scalars_and_maps() {
        for input in ["7", "-7", "1.5", "true", "null", "{}"] {
            assert!(
                archive::decode::<AuthorizationExternalFormBytes>(input.as_bytes()).is_err(),
                "{input} must be rejected"
            );
        }
    }

    #[test]
    fn proof_round_trips_through_binary_format() {
        use sesame_types::v1::exact;
        struct ProofVector;
        impl exact::driver::Contract for ProofVector {
            const BYTES: usize = 1 + 33;
        }
        impl exact::driver::Carries<AuthorizationExternalFormBytes> for ProofVector {}
        impl exact::driver::Carries<RawBytes<'_>> for ProofVector {}
        let owner = exact::driver::Governance::start();
        let scope = owner.scope::<ProofVector>();
        let encoded = exact::encode_guarded_bounded(&scope, &proof()).unwrap();
        let decoded: AuthorizationExternalFormBytes = exact::decode(encoded.as_ref()).unwrap();
        assert_eq!(decoded, proof());
        for width in [31, 33] {
            let malformed =
                exact::encode_guarded_bounded(&scope, &RawBytes(&[0_u8; 33][..width])).unwrap();
            assert!(exact::decode::<AuthorizationExternalFormBytes>(malformed.as_ref()).is_err());
        }
    }

    /// Encodes a slice with `serialize_bytes`, matching the proof encoding.
    struct RawBytes<'a>(&'a [u8]);

    impl sesame_types::v1::exact::Payload for RawBytes<'_> {
        type Storage = sesame_types::v1::GuardedRecord;
    }

    impl Serialize for RawBytes<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.serialize_bytes(self.0)
        }
    }

    #[test]
    fn proof_rejects_out_of_range_elements_without_echoing_them() {
        let mut elements = vec!["1".to_string(); 32];
        for invalid in ["31337", "-1", "1.5"] {
            elements[5] = invalid.into();
            let input = format!("[{}]", elements.join(","));
            let error =
                archive::decode::<AuthorizationExternalFormBytes>(input.as_bytes()).unwrap_err();
            assert!(!error.to_string().contains(invalid));
        }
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
        let id = PlanId::from_uuid(Uuid::nil());
        assert_eq!(request, format!("ApplyRequest {{ plan_id: {id:?}, .. }}"));
    }

    #[test]
    fn every_error_code_converts_to_a_distinct_domain_variant() {
        let variants: std::collections::HashSet<std::mem::Discriminant<WorkspaceStorageError>> =
            HelperErrorCode::ALL
                .iter()
                .map(|&code| {
                    std::mem::discriminant(&WorkspaceStorageError::from(HelperError { code }))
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
            HelperResult::ServiceRunning(service::RunServiceResponse { unit: "u.service".into() }),
            HelperResult::ServiceReloaded(service::ReloadServiceResponse { unit: "u.service".into() }),
            HelperResult::Error(HelperError { code: HelperErrorCode::Internal }),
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
            fixture(&serde_json::json!({
                "lease": lease(),
                "status": pending_session()
            }))
            .expect("valid attachment response pairing fixture"),
        )
    }

    #[test]
    fn negotiation_preserves_the_transport_cause() {
        use std::error::Error;
        let error =
            NegotiationError::Call(CallError::Exchange(std::io::Error::from_raw_os_error(5)));
        let call = error.source().unwrap();
        assert_eq!(error.to_string(), "helper negotiation failed");
        assert_eq!(call.to_string(), "helper exchange failed");
        assert!(call.is::<CallError<std::io::Error>>());
        let cause = call
            .source()
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap();
        assert_eq!(cause.raw_os_error(), Some(5));
    }

    #[test]
    fn retained_authority_requires_exactly_32_bytes() {
        let mut result = serde_json::json!({
            "Retained": {
                "genesis": {
                    "schema_version": 2,
                    "hash": "Blake3",
                    "log_id": "0190a5d8-0000-7000-8000-000000000001",
                    "installation_id": "0190a5d8-0000-7000-8000-000000000002",
                    "authority": vec![1_u8; 32],
                    "signature": vec![2_u8; 64]
                },
                "custody_authority": vec![255_u8; 32],
                "checkpoint": {
                    "origin": { "hash": "Blake3", "bytes": vec![1_u8; 32] },
                    "sequence": 0,
                    "head": { "hash": "Blake3", "bytes": vec![1_u8; 32] },
                    "signature": vec![2_u8; 64]
                }
            }
        });
        let CustodyResult::Retained {
            custody_authority, ..
        } = fixture(&result).unwrap()
        else {
            panic!("expected retained custody");
        };
        assert_eq!(custody_authority, [255; 32]);
        for invalid in [
            serde_json::json!(vec![0_u8; 31]),
            serde_json::json!(vec![0_u8; 33]),
            serde_json::json!(["private"]),
        ] {
            result["Retained"]["custody_authority"] = invalid;
            let error = fixture::<CustodyResult>(&result).unwrap_err();
            assert_eq!(error.class(), archive::Class::Data);
            assert!(!format!("{error} {error:?}").contains("private"));
        }
    }

    fn custody_acknowledged() -> HelperResult {
        HelperResult::AuditCustody(CustodyResult::Acknowledged(
            fixture(&serde_json::json!({
                "checkpoint": {
                    "origin": { "hash": "Blake3", "bytes": vec![1_u8; 32] },
                    "sequence": 0,
                    "head": { "hash": "Blake3", "bytes": vec![1_u8; 32] },
                    "signature": vec![2_u8; 64]
                },
                "signature": vec![3_u8; 64]
            }))
            .expect("valid custody acknowledgement pairing fixture"),
        ))
    }

    fn lease_issued() -> HelperResult {
        HelperResult::LeaseIssued(
            fixture(&serde_json::json!({
                "lease": lease(),
                "token": vec![7_u8; 32],
                "status": pending_session()
            }))
            .expect("valid issued lease pairing fixture"),
        )
    }

    /// Pairing outcome of every request type against every result.
    fn pairing_row(index: usize) -> [bool; 14] {
        let result = || every_result().swap_remove(index);
        [
            ClientHello::from_result(result()).is_ok(),
            InspectRequest::from_result(result()).is_ok(),
            PrepareRequest::from_result(result()).is_ok(),
            ApplyRequest::from_result(result()).is_ok(),
            StatusRequest::from_result(result()).is_ok(),
            VerifyRequest::from_result(result()).is_ok(),
            CancelRequest::from_result(result()).is_ok(),
            AuthorizeRecoveryRequest::from_result(result()).is_ok(),
            session::AttachRequest::from_result(result()).is_ok(),
            AuditCustodyRequest::from_result(result()).is_ok(),
            session::IssueLeaseRequest::from_result(result()).is_ok(),
            session::ListLeasesRequest::from_result(result()).is_ok(),
            service::RunServiceRequest::from_result(result()).is_ok(),
            service::ReloadServiceRequest::from_result(result()).is_ok(),
        ]
    }

    #[test]
    fn shared_capabilities_do_not_share_descriptor_requirements() {
        use service::{ReloadServiceRequest, RunServiceRequest};
        use session::{IssueLeaseRequest, ListLeasesRequest};
        let issue = IssueLeaseRequest {
            idempotency_key: sesame_storage_types::v1::ids::IdempotencyKey::new(Uuid::from_u128(1))
                .unwrap(),
        };
        let run = RunServiceRequest {
            daemon: sesame_types::v1::Daemon::Secrets,
            authorization: AuthorizationEvidence::default(),
        };
        let reload = ReloadServiceRequest { daemon: run.daemon };
        for operation in [
            issue.into_operation(),
            ListLeasesRequest {}.into_operation(),
        ] {
            assert_eq!(
                operation.required_capability(),
                Some(HelperCapability::Lease)
            );
        }
        for operation in [run.into_operation(), reload.into_operation()] {
            assert_eq!(
                operation.required_capability(),
                Some(HelperCapability::Service)
            );
        }
        assert_eq!(IssueLeaseRequest::DESCRIPTORS, 1);
        assert_eq!(ListLeasesRequest::DESCRIPTORS, 0);
        assert_eq!(RunServiceRequest::DESCRIPTORS, 1);
        assert_eq!(ReloadServiceRequest::DESCRIPTORS, 0);
    }

    #[test]
    fn unknown_fields_in_hello_custody_and_results_are_refused() {
        let mut hello = serde_json::to_value(ClientHello::current("test")).unwrap();
        hello["extra"] = serde_json::json!(true);
        assert!(fixture::<ClientHello>(&hello).is_err());
        assert!(
            archive::decode::<CustodyOperation>(br#"{"Historical":{"sequence":1,"extra":true}}"#)
                .is_err()
        );
        for result in every_result() {
            let mut wire = serde_json::to_value(&result).unwrap();
            wire[result.variant_name()]["extra"] = serde_json::json!(true);
            assert!(
                fixture::<HelperResult>(&wire).is_err(),
                "{}",
                result.variant_name()
            );
        }
    }

    #[test]
    fn only_lease_issuance_and_service_start_transfer_a_descriptor() {
        for result in every_result() {
            let expected = usize::from(matches!(
                result,
                HelperResult::LeaseIssued(_) | HelperResult::ServiceRunning(_)
            ));
            assert_eq!(result.descriptors(), expected, "{}", result.variant_name());
        }
    }

    #[test]
    fn malformed_reply_diagnostics_exclude_the_rejected_variant() {
        let result = call(
            &HelperRpc::new(&Governance::start()),
            |_| {
                GuardedRecord::try_from(
                    &br#"{"request_id":"r","result":{"private-marker":{}}}"#[..],
                )
            },
            "r",
            ClientHello::current("test"),
        );
        assert!(matches!(
            result,
            Err(CallError::Framing("decoding response failed"))
        ));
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
            let row = pairing_row(index);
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
    fn refusal_has_no_peer_controlled_diagnostic_channel() {
        let refused = br#"{"request_id":"r","result":{"Error":{"code":"Internal","message":"private-marker"}}}"#;
        let error = call(
            &HelperRpc::new(&Governance::start()),
            |_| GuardedRecord::try_from(&refused[..]),
            "r",
            ClientHello::current("t"),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            CallError::Framing("decoding response failed")
        ));
        assert!(!format!("{error:?} {error}").contains("private-marker"));
        for code in HelperErrorCode::ALL {
            let refusal = HelperError { code };
            let error = CallError::<std::io::Error>::Helper(refusal);
            assert_eq!(error.to_string(), format!("helper refused request: {code}"));
            let domain = WorkspaceStorageError::from(refusal);
            assert!(std::error::Error::source(&domain).is_none());
        }
    }

    fn hello(protocol_version: u32, capabilities: &[HelperCapability]) -> HelperHello {
        HelperHello {
            protocol_version,
            ..HelperHello::offering("t", capabilities.to_vec())
        }
    }

    /// A missing list cannot stand for an empty list. Configuration names
    /// are outside the protocol even when the protection itself is known.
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
            serde_json::json!(["ListenerOptions", "DescriptorRefusal"])
        );
        assert_eq!(fixture::<HelperHello>(&wire).unwrap(), stated);
        for (index, spelling) in [(0, "listener-options"), (1, "descriptor-refusal")] {
            let mut foreign = wire.clone();
            foreign["unenforced"][index] = spelling.into();
            assert!(fixture::<HelperHello>(&foreign).is_err());
        }
        let mut silent = wire;
        silent.as_object_mut().unwrap().remove("unenforced");
        assert!(fixture::<HelperHello>(&silent).is_err());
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
    ) -> impl FnOnce(&[u8]) -> Result<GuardedRecord, &'static str> {
        move |record| {
            let owner = Governance::start();
            let asked = HelperRequest::decode(&owner.scope(), record).expect("a request");
            let request_id = request_id.map_or(asked.request_id, str::to_owned);
            Ok(HelperResponse { request_id, result }
                .encode(&owner.scope())
                .expect("encoded"))
        }
    }

    #[test]
    fn descriptor_transport_is_selected_before_exchange() {
        let issue = session::IssueLeaseRequest {
            idempotency_key: sesame_storage_types::v1::ids::IdempotencyKey::new(Uuid::from_u128(1))
                .unwrap(),
        };
        assert!(matches!(
            call(
                &HelperRpc::new(&Governance::start()),
                |_| -> Result<GuardedRecord, ()> { panic!("sent without a hold channel") },
                "r",
                issue
            ),
            Err(CallError::Framing(_))
        ));
        assert!(matches!(
            call_holding(
                &HelperRpc::new(&Governance::start()),
                |_| -> Result<(GuardedRecord, Option<()>), ()> { panic!("sent on a hold channel") },
                "r",
                session::ListLeasesRequest {},
            ),
            Err(CallError::Framing(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn only_a_correlated_matching_success_can_retain_a_hold() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;

        let run = || service::RunServiceRequest {
            daemon: sesame_types::v1::Daemon::Secrets,
            authorization: AuthorizationEvidence::default(),
        };
        let running = || {
            HelperResult::ServiceRunning(service::RunServiceResponse {
                unit: "u.service".into(),
            })
        };
        let refused = || {
            HelperResult::Error(HelperError {
                code: HelperErrorCode::PreconditionUnmet,
            })
        };
        for (result, id) in [
            (running(), "another"),
            (lease_issued(), "r"),
            (refused(), "r"),
            (running(), "r"),
        ] {
            let (mut peer, socket) = UnixStream::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            let success = id == "r" && matches!(result, HelperResult::ServiceRunning(_));
            let reply = call_holding(
                &HelperRpc::new(&Governance::start()),
                |bytes| answering(result, Some(id))(bytes).map(|record| (record, Some(socket))),
                "r",
                run(),
            );
            let mut probe = [0];
            if success {
                let (response, hold) = reply.unwrap();
                assert_eq!(response.unit, "u.service");
                assert_eq!(
                    peer.read(&mut probe).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                drop(hold);
            } else {
                assert!(matches!(
                    reply,
                    Err(CallError::Uncorrelated | CallError::Unexpected(_) | CallError::Framing(_))
                ));
            }
            assert_eq!(peer.read(&mut probe).unwrap(), 0);
        }
        for result in [running(), refused()] {
            let missing = matches!(result, HelperResult::ServiceRunning(_));
            let reply = call_holding(
                &HelperRpc::new(&Governance::start()),
                |bytes| answering(result, None)(bytes).map(|record| (record, None::<UnixStream>)),
                "r",
                run(),
            );
            if missing {
                assert!(matches!(reply, Err(CallError::Framing(_))));
            } else {
                assert!(matches!(reply, Err(CallError::Helper(_))));
            }
        }
    }

    #[test]
    fn a_call_returns_the_response_of_its_request_and_nothing_else() {
        let negotiated = || HelperResult::Negotiated(hello(PROTOCOL_VERSION, &[]));
        let ask = || ClientHello::current("t");

        let owner = Governance::start();
        let scope = HelperRpc::new(&owner);
        let response = call(&scope, answering(negotiated(), None), "one", ask()).expect("answered");
        assert_eq!(response.protocol_version, PROTOCOL_VERSION);

        assert!(matches!(
            call(
                &scope,
                answering(negotiated(), Some("another")),
                "one",
                ask()
            ),
            Err(CallError::Uncorrelated)
        ));
        assert!(matches!(
            call(&scope, |_| Err("gone"), "one", ask()),
            Err(CallError::Exchange("gone"))
        ));
        let refused = HelperResult::Error(HelperError {
            code: HelperErrorCode::NotNegotiated,
        });
        assert!(matches!(
            call(&scope, answering(refused, None), "one", ask()),
            Err(CallError::Helper(HelperError {
                code: HelperErrorCode::NotNegotiated,
            }))
        ));
        let cancelled = HelperResult::Cancelled(CancelResponse {
            plan_id: PlanId::generate(),
        });
        assert!(matches!(
            call(&scope, answering(cancelled, None), "one", ask()),
            Err(CallError::Unexpected(UnexpectedResult {
                received: "Cancelled",
                ..
            }))
        ));
    }

    #[test]
    fn expiry_before_dispatch_or_in_the_queue_keeps_the_unsent_channel() {
        use sesame_types::v1::exact::driver::Stopped;
        use std::task::{Context, Poll, Waker};

        struct Unsent;
        impl BlockingExchange for Unsent {
            type Error = std::io::Error;
            fn exchange(&mut self, _: &[u8]) -> Result<GuardedRecord, Self::Error> {
                panic!("submitted an expired request")
            }
        }
        #[derive(Clone, Copy)]
        struct Clock(Option<std::thread::ThreadId>);
        impl BlockingIo<std::io::Error> for Clock {
            fn deadline(self) -> impl Future<Output = ()> {
                std::future::pending()
            }
            fn expired(self) -> bool {
                self.0 != Some(std::thread::current().id())
            }
            fn retired(self) -> std::io::Error {
                panic!("retired before submission")
            }
            fn schedule<R: Send + 'static>(
                self,
                job: impl FnOnce() -> R + Send + 'static,
            ) -> impl Future<Output = std::io::Result<R>> {
                assert!(self.0.is_some());
                std::future::ready(Ok(std::thread::spawn(job).join().unwrap()))
            }
        }
        for queued in [false, true] {
            let mut channel = Some(Unsent);
            let mut cx = Context::from_waker(Waker::noop());
            let clock = Clock(queued.then(|| std::thread::current().id()));
            let mut opening = std::pin::pin!(
                clock.connect(|| -> std::io::Result<Unsent> { panic!("opened after expiry") })
            );
            assert!(matches!(
                opening.as_mut().poll(&mut cx),
                Poll::Ready(Err(ConnectError::Stopped(Stopped::Deadline)))
            ));
            {
                let mut call = std::pin::pin!(HelperRpc::exchange_blocking(
                    clock,
                    &mut channel,
                    GuardedRecord::try_from(b"request".as_slice()).unwrap(),
                ));
                assert!(matches!(
                    call.as_mut().poll(&mut cx),
                    Poll::Ready(Err(AsyncCallError::BeforeSend(Stopped::Deadline)))
                ));
            }
            assert!(channel.is_some());
        }
    }

    #[test]
    fn deadline_distinguishes_unsent_from_unread_without_replaying() {
        use sesame_types::v1::exact::driver::Stopped;
        use std::cell::Cell;
        use std::task::{Context, Poll, Waker};

        let owner = Governance::start();
        let rpc = HelperRpc::new(&owner);
        for expire_at in [0, 1, 2, 3] {
            let calls = Cell::new(0);
            let turns = Cell::new(0);
            let mut task = std::pin::pin!(rpc.negotiate_async(
                || {
                    let expired = turns.get() == expire_at;
                    turns.set(turns.get() + 1);
                    std::future::poll_fn(move |_| {
                        if expired {
                            Poll::Ready(())
                        } else {
                            Poll::Pending
                        }
                    })
                },
                async |record: GuardedRecord| {
                    calls.set(calls.get() + 1);
                    assert_eq!(owner.active(), 0);
                    let request = HelperRequest::decode(&rpc.request, record.as_ref()).unwrap();
                    assert_eq!(request.request_id, "one");
                    assert!(
                        matches!(&request.operation, HelperOperation::Negotiate(sent)
                        if sent == &ClientHello::current("build"))
                    );
                    Ok::<_, AsyncCallError<()>>(fixture_bytes(&HelperResponse {
                        request_id: "one".into(),
                        result: HelperResult::Negotiated(hello(PROTOCOL_VERSION, &[])),
                    }))
                },
                "one",
                "build",
                if expire_at == 3 {
                    &[HelperCapability::Service]
                } else {
                    &[]
                },
            ));
            let mut cx = Context::from_waker(Waker::noop());
            let Poll::Ready(result) = task.as_mut().poll(&mut cx) else {
                panic!("in-memory exchange suspended");
            };
            match expire_at {
                0 => assert!(matches!(
                    result,
                    Err(NegotiationFailure::Call(AsyncCallError::BeforeSend(
                        Stopped::Deadline
                    )))
                )),
                1 => assert!(matches!(
                    result,
                    Err(NegotiationFailure::Call(AsyncCallError::AfterSend(
                        Stopped::Deadline
                    )))
                )),
                3 => assert!(matches!(
                    result,
                    Err(NegotiationFailure::Incompatible(Incompatible::Missing(
                        HelperCapability::Service
                    )))
                )),
                _ => assert_eq!(result.unwrap().protocol_version, PROTOCOL_VERSION),
            }
            assert_eq!(calls.get(), usize::from(expire_at != 0));
            assert_eq!(owner.active(), 0);
        }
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
        let owner = Governance::start();
        let scope = HelperRpc::new(&owner);
        let served = negotiate(
            &scope,
            offering(&[HelperCapability::Service]),
            "one",
            "t",
            &[HelperCapability::Service],
        )
        .expect("served");
        assert_eq!(served.capabilities, [HelperCapability::Service]);
        assert!(matches!(
            negotiate(
                &scope,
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
            negotiate(&scope, another, "one", "t", &[]),
            Err(NegotiationError::Incompatible(Incompatible::Version { .. }))
        ));
        assert!(matches!(
            negotiate(&scope, |_| Err("gone"), "one", "t", &[]),
            Err(NegotiationError::Call(CallError::Exchange("gone")))
        ));
        // The hello sent is this build's, under the version given.
        let sent = negotiate(
            &scope,
            |record| {
                let asked = HelperRequest::decode(&scope.request, record).expect("a request");
                let HelperOperation::Negotiate(sent) = asked.operation else {
                    panic!("a negotiation sent another operation");
                };
                assert_eq!(sent, ClientHello::current("build"));
                Err("read")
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
    fn build_identifiers_are_ascii_tokens_in_both_hellos() {
        for invalid in [
            br#"{"protocol_version":6,"client_version":""}"#.as_slice(),
            br#"{"protocol_version":6,"client_version":"1\n2"}"#,
            br#"{"protocol_version":6,"client_version":"\u00e9"}"#,
        ] {
            assert!(archive::decode::<ClientHello>(invalid).is_err());
        }
        for invalid in [
            br#"{"protocol_version":6,"helper_version":"","capabilities":[],"unenforced":[]}"#.as_slice(),
            br#"{"protocol_version":6,"helper_version":"1/2","capabilities":[],"unenforced":[]}"#,
            br#"{"protocol_version":6,"helper_version":"\u00e9","capabilities":[],"unenforced":[]}"#,
        ] {
            assert!(archive::decode::<HelperHello>(invalid).is_err());
        }
        for version in ["", "a b", "a\n", "é", "1/2", "+"] {
            assert!(serde_json::to_vec(&ClientHello::current(version)).is_err());
            assert!(serde_json::to_vec(&HelperHello::offering(version, vec![])).is_err());
        }
        let version = "1.29.3-rc.1+build";
        assert_eq!(
            serde_json::to_vec(&ClientHello::current(version)).unwrap(),
            br#"{"protocol_version":6,"client_version":"1.29.3-rc.1+build"}"#
        );
        assert_eq!(
            serde_json::to_vec(&HelperHello::offering(version, vec![])).unwrap(),
            br#"{"protocol_version":6,"helper_version":"1.29.3-rc.1+build","capabilities":[],"unenforced":[],"measured":null}"#
        );
    }

    #[test]
    fn outgoing_capacity_does_not_limit_a_larger_reply() {
        let owner = Governance::start();
        let request = br#"{"request_id":"r","operation":{"Negotiate":{"protocol_version":6,"client_version":"t"}}}"#;
        let reply = br#"{"request_id":"r","result":{"Negotiated":{"protocol_version":6,"helper_version":"t","capabilities":[],"unenforced":[],"measured":null}}}"#;
        assert!(reply.len() > request.len());
        let rpc = HelperRpc::new(&owner).with_send_capacity(request.len());
        let result = negotiate(
            &rpc,
            |bytes| {
                assert_eq!(bytes, request);
                GuardedRecord::try_from(reply.as_slice())
            },
            "r",
            "t",
            &[],
        );
        assert_eq!(result.unwrap(), HelperHello::offering("t", vec![]));
        let smaller = rpc
            .with_send_capacity(request.len() - 1)
            .with_send_capacity(usize::MAX);
        assert!(matches!(
            negotiate(
                &smaller,
                |_| -> Result<GuardedRecord, ()> { panic!("sent") },
                "r",
                "t",
                &[]
            ),
            Err(NegotiationError::Call(CallError::RequestTooLarge))
        ));
    }

    #[test]
    fn a_reply_that_is_not_exactly_one_response_within_the_size_limit_is_refused() {
        let ask = || ClientHello::current("t");
        let owner = Governance::start();
        let scope = HelperRpc::new(&owner);
        let oversized = call(
            &scope,
            |_| GuardedRecord::try_from(vec![b' '; MAX_MESSAGE_SIZE + 1].as_slice()),
            "one",
            ask(),
        );
        assert!(matches!(oversized, Err(CallError::ResponseTooLarge)));
        let garbage = call(
            &scope,
            |_| GuardedRecord::try_from(&b"not json"[..]),
            "one",
            ask(),
        );
        assert!(
            matches!(garbage, Err(CallError::Framing(detail)) if detail.starts_with("decoding response"))
        );
        let trailing = call(
            &scope,
            |record| {
                let asked = HelperRequest::decode(&scope.request, record).expect("a request");
                let reply = HelperResponse {
                    request_id: asked.request_id,
                    result: HelperResult::Negotiated(hello(PROTOCOL_VERSION, &[])),
                }
                .encode(&scope.response)
                .expect("encoded");
                let bytes = reply.as_ref();
                GuardedRecord::fill_exact::<std::collections::TryReserveError>(
                    bytes.len() + 2,
                    |out| {
                        out[..bytes.len()].copy_from_slice(bytes);
                        out[bytes.len()..].copy_from_slice(b"{}");
                        Ok(())
                    },
                )
            },
            "one",
            ask(),
        );
        assert!(matches!(
            trailing,
            Err(CallError::Framing("trailing data after response"))
        ));
        // A request over the limit is not sent at all.
        let unsent = call(
            &scope,
            |_| -> Result<GuardedRecord, &str> { panic!("an oversized request was sent") },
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
