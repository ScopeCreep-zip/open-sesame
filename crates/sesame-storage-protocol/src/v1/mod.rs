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

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, FixedBytes};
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
use sesame_types::v1::exact::Held;
use sesame_types::v1::exact::driver::{Contract, Governance, Scope};
use sesame_types::v1::exact::duration::WallTime;
use sesame_types::v1::exact::identifier::{Build, Identifier};
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, AuditHash, CustodyAcknowledgement, GuardedRecord,
    HelperCapabilities, HelperCapability, HelperMeasured, HelperProtections, InstallationUuid,
};

/// Current protocol version. A client and a helper of different versions
/// do not serve each other, as checked by [`negotiate`] and [`HelperRpc::negotiate_async`]. A change
/// to a message's shape raises it.
pub const PROTOCOL_VERSION: u32 = 7;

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

/// Client hello sent first on every connection. A closed record.
///
/// ```compile_fail,E0624
/// let _ = sesame_storage_protocol::v1::ClientHello::current("build");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ClientHello {
    /// Protocol version the client speaks.
    #[cbor(n = 0)]
    pub protocol_version: u32,
    /// Client build identifier (diagnostic only).
    #[cbor(n = 1)]
    pub client_version: Build,
}

/// Helper hello returned in response to [`ClientHello`]. A closed record:
/// every key but `measured` is always stated.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct HelperHello {
    /// Protocol version the helper speaks.
    #[cbor(n = 0)]
    pub protocol_version: u32,
    /// Helper build identifier (diagnostic only).
    #[cbor(n = 1)]
    pub helper_version: Build,
    /// The set of operation families this helper accepts on this
    /// connection.
    #[cbor(n = 2)]
    pub capabilities: HelperCapabilities,
    /// The set of helper protections that are not in effect on this host,
    /// as the helper reads them of itself: what `sesame status` reports
    /// and `[global.sandbox] require_helper` is held to. `serving` is
    /// never among them: a helper that answers serves.
    #[cbor(n = 3)]
    pub unenforced: HelperProtections,
    /// What the helper measures of its listener and of its use of the
    /// system's service manager, at this hello: what `sesame status
    /// --doctor` reports of them. Absent from a helper that serves over
    /// neither.
    #[cbor(n = 4)]
    pub measured: Option<HelperMeasured>,
}

// ============================================================================
// Requests
// ============================================================================

/// Request envelope from the CLI to the helper. A closed record.
///
/// A scope carries one direction's envelope and no other record:
///
/// ```compile_fail,E0277
/// use sesame_storage_protocol::v1::{HelperRequest, Message, session::StageRequest};
/// use sesame_types::v1::exact::{self, driver::Scope};
/// fn substitute(scope: &Scope<'_, Message<HelperRequest>>, handoff: &StageRequest) {
///     let _ = exact::encode_guarded_bounded(scope, handoff);
/// }
/// ```
///
/// ```compile_fail,E0277
/// use sesame_storage_protocol::v1::{HelperRequest, HelperResponse, Message};
/// use sesame_types::v1::exact::{self, driver::Scope};
/// fn substitute(scope: &Scope<'_, Message<HelperRequest>>, answer: &HelperResponse) {
///     let _ = exact::encode_guarded_bounded(scope, answer);
/// }
/// ```
///
/// An envelope may hold a credential, so only guarded output carries it, and
/// a public record takes no guarded output:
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
/// use sesame_storage_protocol::v1::service::ServiceEnd;
/// use sesame_types::v1::exact::{self, driver::Scope};
/// fn guard(scope: &Scope<'_, ServiceEnd>) {
///     let _ = exact::encode_guarded_bounded(scope, &ServiceEnd::Success);
/// }
/// ```
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct HelperRequest {
    /// Nonempty identifier, without control characters, echoed byte for
    /// byte in the response.
    #[cbor(n = 0)]
    pub request_id: Identifier,
    /// The requested operation.
    #[cbor(n = 1)]
    pub operation: HelperOperation,
}

/// One custody operation on the audit history of `installation_id`, which
/// the asker's admitted identity must own. A closed record.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditCustodyRequest {
    #[cbor(n = 0)]
    pub installation_id: InstallationUuid,
    #[cbor(n = 1)]
    pub operation: CustodyOperation,
}

/// What custody is asked.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum CustodyOperation {
    /// Hold `genesis`'s history from `initial`, the writer's first
    /// checkpoint, under a custody authority the helper makes. Answered
    /// with what is then retained ([`CustodyResult::Retained`]); the same
    /// enrollment asked again is answered so, and another for an
    /// installation already held is refused.
    #[cbor(n = 0)]
    Enroll {
        #[cbor(n = 0)]
        genesis: AuditGenesis,
        #[cbor(n = 1)]
        initial: AuditCheckpoint,
        #[cbor(n = 2)]
        authorization: AuthorizationEvidence,
    },
    /// The retained genesis, custody authority and latest checkpoint.
    #[cbor(n = 1)]
    Retained,
    /// The original commitment at a historical position.
    #[cbor(n = 2)]
    Historical {
        #[cbor(n = 0)]
        sequence: u64,
    },
    /// Retain `next` over `expected`, the checkpoint retained now.
    #[cbor(n = 3)]
    Commit {
        #[cbor(n = 0)]
        expected: AuditCheckpoint,
        #[cbor(n = 1)]
        next: AuditCheckpoint,
    },
    /// The acknowledgement of `checkpoint`, already retained.
    #[cbor(n = 4)]
    Acknowledge {
        #[cbor(n = 0)]
        checkpoint: AuditCheckpoint,
    },
    /// The digest under `hash` of the checkpoint journal custody holds of
    /// the installation's history in an earlier schema, asked before a new
    /// genesis is signed: an enrollment whose genesis does not name that
    /// journal is refused.
    #[cbor(n = 5)]
    Sealed {
        #[cbor(n = 0)]
        hash: AuditHash,
    },
}

/// What custody answers. A request custody refuses is answered with the
/// protocol's error (`HelperResult::Error`).
#[derive(Debug, Clone, Copy, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum CustodyResult {
    #[cbor(n = 0)]
    Retained {
        #[cbor(n = 0)]
        genesis: AuditGenesis,
        /// The public key custody acknowledges under.
        #[cbor(n = 1)]
        custody_authority: FixedBytes<32>,
        #[cbor(n = 2)]
        checkpoint: AuditCheckpoint,
    },
    #[cbor(n = 1)]
    Acknowledged(CustodyAcknowledgement),
    /// The digest of the earlier schema's journal, absent where custody
    /// holds none.
    #[cbor(n = 2)]
    Sealed {
        #[cbor(n = 0)]
        journal: Option<FixedBytes<32>>,
    },
}

impl CustodyResult {
    /// What an answer is, for the error of a request it does not answer.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Retained { .. } => "its retained checkpoint",
            Self::Acknowledged(_) => "an acknowledgement",
            Self::Sealed { .. } => "an earlier history's digest",
        }
    }
}

/// Inspect workspace storage.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct InspectRequest {
    #[cbor(n = 0)]
    pub spec: WorkspaceStorageSpec,
}

/// Produce a reconciliation plan.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct PrepareRequest {
    #[cbor(n = 0)]
    pub spec: WorkspaceStorageSpec,
}

/// Apply a prepared plan. A closed record.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ApplyRequest {
    /// Prepared plan identifier.
    #[cbor(n = 0)]
    pub plan_id: PlanId,
    /// Single-use plan token returned by `Prepare`.
    #[cbor(n = 1)]
    pub token: PlanToken,
    /// Authorization evidence for the right the helper derives from the
    /// stored plan: on macOS an Authorization Services external form, on
    /// Linux whether polkit may ask the user. The platform authorizer
    /// decides whether evidence is required, forbidden, or of the wrong
    /// kind.
    #[cbor(n = 2)]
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
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct StatusRequest {
    #[cbor(n = 0)]
    pub operation_id: OperationId,
}

/// Verify operation postconditions.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct VerifyRequest {
    #[cbor(n = 0)]
    pub operation_id: OperationId,
}

/// Cancel a prepared plan owned by the same principal.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct CancelRequest {
    #[cbor(n = 0)]
    pub plan_id: PlanId,
    #[cbor(n = 1)]
    pub token: PlanToken,
}

/// Authorize a recovery-pending operation. A closed record: the action, its
/// right and the storage it acts on are the helper's to derive, never the
/// request's to state.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuthorizeRecoveryRequest {
    /// Operation in `PendingAuthorization`.
    #[cbor(n = 0)]
    pub operation_id: OperationId,
    /// Authorization evidence for the right the helper derives from the
    /// persisted action.
    #[cbor(n = 1)]
    pub authorization: AuthorizationEvidence,
}

// ============================================================================
// Responses
// ============================================================================

/// Response envelope from the helper to the CLI. A closed record.
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::HelperResponse;
/// use sesame_types::v1::exact::{self, driver::{Carries, Scope}};
/// fn leak(scope: &Scope<'_, impl Carries<HelperResponse>>, value: &HelperResponse) {
///     let _ = exact::encode_bounded(scope, value);
/// }
/// ```
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct HelperResponse {
    /// The request's identifier, byte for byte. Its key is absent only in
    /// the refusal of a request that could not be read, which had none to
    /// echo.
    #[cbor(n = 0)]
    pub request_id: Option<Identifier>,
    /// Operation result.
    #[cbor(n = 1)]
    pub result: HelperResult,
}

/// Inspection result.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct InspectResponse {
    #[cbor(n = 0)]
    pub state: WorkspaceStorageState,
}

/// Preparation result.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct PrepareResponse {
    #[cbor(n = 0)]
    pub plan: WorkspaceStoragePlan,
}

/// Apply result.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ApplyResponse {
    #[cbor(n = 0)]
    pub outcome: WorkspaceStorageOutcome,
}

/// Durable operation status: the single operation state machine
/// (`sesame_storage_types::v1::operation`), carried on the wire as it is.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct StatusResponse {
    #[cbor(n = 0)]
    pub status: OperationStatus,
}

/// Verification result. A closed record.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct VerifyResponse {
    #[cbor(n = 0)]
    pub state: WorkspaceStorageState,
    #[cbor(n = 1)]
    pub postconditions_met: bool,
    #[cbor(n = 2)]
    pub interruption: InterruptionRequirement,
}

/// Plan cancellation result.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct CancelResponse {
    #[cbor(n = 0)]
    pub plan_id: PlanId,
}

/// Recovery authorization result.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct RecoveryAuthorizedResponse {
    #[cbor(n = 0)]
    pub operation_id: OperationId,
    #[cbor(n = 1)]
    pub outcome: WorkspaceStorageOutcome,
}

// ============================================================================
// Errors
// ============================================================================

/// A refusal is its code alone: only the receiving application supplies
/// presentation text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct HelperError {
    #[cbor(n = 0)]
    pub code: HelperErrorCode,
}

/// Stable error codes, each its number on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum HelperErrorCode {
    #[cbor(n = 0)]
    ProtocolIncompatible,
    #[cbor(n = 1)]
    NotNegotiated,
    #[cbor(n = 2)]
    CapabilityUnavailable,
    #[cbor(n = 3)]
    AuthenticationFailed,
    #[cbor(n = 4)]
    AuthorizationRequired,
    #[cbor(n = 5)]
    AuthorizationDenied,
    #[cbor(n = 6)]
    AuthorizationCancelled,
    #[cbor(n = 7)]
    AuthorizationInvalid,
    #[cbor(n = 8)]
    AuthorizationExpired,
    /// The helper's authorization policy reached no decision (its platform
    /// call failed, or no policy it trusts is installed): refused.
    #[cbor(n = 9)]
    AuthorizationFailed,
    #[cbor(n = 10)]
    UnexpectedAuthorization,
    #[cbor(n = 11)]
    StalePlan,
    #[cbor(n = 12)]
    Conflict,
    /// A condition on the helper's host that no change to the request
    /// meets. The operation determines which precondition applies.
    #[cbor(n = 13)]
    PreconditionUnmet,
    #[cbor(n = 14)]
    MutationBusy,
    #[cbor(n = 15)]
    PendingAuthorization,
    #[cbor(n = 16)]
    RecoveryRequired,
    #[cbor(n = 17)]
    UnknownOperation,
    #[cbor(n = 18)]
    Unsupported,
    #[cbor(n = 19)]
    Internal,
    #[cbor(n = 20)]
    InvalidRequest,
    #[cbor(n = 21)]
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
/// A result of another variant is the helper's refusal
/// (`HelperResult::Error`) or an [`UnexpectedResult`].
pub trait HelperCall: private::Sealed + Sized {
    type Response: 'static;
    /// Number of descriptors accompanying a successful response.
    const DESCRIPTORS: usize;
    /// The name of the result variant that answers this request.
    const RESULT: &'static str;

    fn into_operation(self) -> HelperOperation;

    /// The response `result` holds for this request, lent: a decoded reply
    /// stays with its owner, and a caller reads the response through it.
    /// `None` where `result` is not this request's variant.
    fn response(result: &HelperResult) -> Option<&Self::Response>;
}

/// The response to a request `R`, lent by the reply that carried it: the
/// whole reply stays with its owner and is erased when the holder is
/// released, a plan token or an attach credential in it included.
pub type Reply<R> = Held<HelperResponse, <R as HelperCall>::Response>;

#[macro_use]
mod helper_calls;

macro_rules! paired_calls {
    (
        refusal $error:literal;
        $(
            $(#[$doc:meta])*
            $code:literal: $operation:ident($request:ty) [$($cap:ident)?]
                => $result:ident($response:ty), $count:literal;
        )+
    ) => {
        // The operations' numbers are dense from 0, and a refusal's follows
        // the last without a gap.
        const _: () = {
            let mut codes: &[u8] = &[$($code),+];
            let mut position = 0;
            while let [code, rest @ ..] = codes {
                assert!(*code == position);
                position += 1;
                codes = rest;
            }
            assert!(position == $error);
        };

        /// Operations the CLI can request: on the wire `[number, request]`.
        $(#[doc = concat!(stringify!($code), " `", stringify!($operation), "`.")])+
        #[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
        #[repr(u8)]
        #[expect(
            clippy::large_enum_variant,
            reason = "one operation is held per connection; a box would add an allocation that cannot be refused"
        )]
        pub enum HelperOperation {
            $($(#[$doc])* #[cbor(n = $code)] $operation($request),)+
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

        /// Results the helper can return: on the wire `[number, response]`.
        $(#[doc = concat!(stringify!($code), " `", stringify!($result), "`.")])+
        /// `Error` follows the final success code without a gap.
        #[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
        #[repr(u8)]
        pub enum HelperResult {
            $(#[cbor(n = $code)] $result($response),)+
            #[cbor(n = $error)]
            Error(HelperError),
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

        $(
            impl private::Sealed for $request {}
            impl HelperCall for $request {
                type Response = $response;
                const DESCRIPTORS: usize = $count;
                const RESULT: &'static str = stringify!($result);

                fn into_operation(self) -> HelperOperation {
                    HelperOperation::$operation(self)
                }

                fn response(result: &HelperResult) -> Option<&Self::Response> {
                    match result {
                        HelperResult::$result(response) => Some(response),
                        _ => None,
                    }
                }
            }
        )+
    };
}

helper_calls! {
    // A refusal's number: the one after the last operation's.
    refusal 14;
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
    9: AuditCustody(AuditCustodyRequest) [AuditCustody] => AuditCustody(CustodyResult), 0;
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
    ///
    /// # Errors
    /// `client_version` is no build identifier.
    pub(crate) fn current(client_version: &str) -> Result<Self, RecordError> {
        Ok(Self {
            protocol_version: PROTOCOL_VERSION,
            client_version: Build::new(client_version).map_err(|_| RecordError::INVALID)?,
        })
    }
}

impl HelperHello {
    /// The hello of a helper of this build's protocol, of version
    /// `helper_version`, that offers `capabilities`, with every helper
    /// protection in effect and nothing measured. The one statement of a
    /// hello's fields: a helper states what differs for it over this.
    ///
    /// # Errors
    /// `helper_version` is no build identifier.
    pub fn offering(
        helper_version: &str,
        capabilities: HelperCapabilities,
    ) -> Result<Self, RecordError> {
        Ok(Self {
            protocol_version: PROTOCOL_VERSION,
            helper_version: Build::new(helper_version).map_err(|_| RecordError::INVALID)?,
            capabilities,
            unenforced: HelperProtections::EMPTY,
            measured: None,
        })
    }

    /// Whether this helper serves a client of this build that uses the
    /// capabilities in `required`: every client's one decision on a hello.
    ///
    /// # Errors
    ///
    /// [`Incompatible`]: another version, or the first capability of
    /// `required`, in the order of their numbers, that the helper does not
    /// offer.
    fn serves(&self, required: HelperCapabilities) -> Result<(), Incompatible> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(Incompatible::Version {
                helper: self.protocol_version,
            });
        }
        match required
            .members()
            .find(|capability| !self.capabilities.contains(*capability))
        {
            Some(missing) => Err(Incompatible::Missing(missing)),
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
        required: HelperCapabilities,
    ) -> Result<Reply<ClientHello>, AsyncNegotiationError<T::Error>> {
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
    ) -> Result<Reply<R>, AsyncCallError<T::Error>> {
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
        required: HelperCapabilities,
    ) -> Result<Reply<ClientHello>, AsyncNegotiationError<E>> {
        let hello = ClientHello::current(client_version)
            .map_err(|error| NegotiationFailure::Call(AsyncCallError::Call(error.request())))?;
        let answer = self.call_async(deadline, exchange, request_id, hello).await;
        negotiated(answer, required)
    }

    /// Transfer a guarded request to one asynchronous exchange. Both codec
    /// calls are stepped and use the same absolute deadline supplied by the
    /// caller.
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
    ) -> Result<Reply<R>, AsyncCallError<E>> {
        without_hold::<R, E>()?;
        let record = HelperRequest::correlated(request_id, request.into_operation())
            .map_err(RecordError::request)?
            .encode_async(&self.request, deadline())
            .await
            .map_err(AsyncCallError::BeforeSend)?
            .map_err(RecordError::request)?;
        let reply = exchange(record).await?;
        let response = HelperResponse::decode_async(&self.response, reply.as_ref(), deadline())
            .await
            .map_err(AsyncCallError::AfterSend)?
            .map_err(RecordError::response)?;
        drop(reply);
        let (response, _) = accept::<R, E, ()>(response, request_id, None)?;
        Ok(response)
    }
}

/// Make one call of the helper: the one statement of how a request and
/// its response are encoded, bounded, correlated and paired, for every
/// client of the helper.
///
/// `request` is sent under `request_id` as one record through `exchange`,
/// which carries one record out and one back on a connection its caller
/// authenticated. `exchange` is called once, or not at all when the
/// request does not encode or is over the size limit.
///
/// A record may hold a plan token, an authorization proof or an attach
/// credential: both records are wiped when the call is over, and the
/// reply's own copy when the returned [`Reply`] is released.
///
/// # Errors
///
/// [`CallError`].
pub fn call<R: HelperCall, E>(
    scope: &HelperRpc<'_>,
    exchange: impl FnOnce(&[u8]) -> Result<GuardedRecord, E>,
    request_id: &str,
    request: R,
) -> Result<Reply<R>, CallError<E>> {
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
) -> Result<(Reply<R>, H), CallError<E>> {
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
) -> Result<(Reply<R>, Option<H>), CallError<E>> {
    let record = HelperRequest::correlated(request_id, request.into_operation())
        .and_then(|request| request.encode(&scope.request))
        .map_err(RecordError::request)?;
    let (reply, hold) = exchange(record.as_ref()).map_err(CallError::Exchange)?;
    drop(record);
    let response =
        HelperResponse::decode(&scope.response, reply.as_ref()).map_err(RecordError::response)?;
    drop(reply);
    accept::<R, E, H>(response, request_id, hold)
}

/// Lend the response a held reply carries for `R`, once it answers the
/// request sent under `request_id`.
fn accept<R: HelperCall, E, H>(
    response: Held<HelperResponse>,
    request_id: &str,
    hold: Option<H>,
) -> Result<(Reply<R>, Option<H>), CallError<E>> {
    if !response.answers(request_id) {
        return Err(CallError::Uncorrelated);
    }
    let other = match response.narrow(|reply| R::response(&reply.result)) {
        Ok(response) => return Ok((response, hold)),
        Err(other) => other,
    };
    Err(match &other.result {
        HelperResult::Error(_) if hold.is_some() => CallError::Framing("refusal carried a hold"),
        HelperResult::Error(error) => CallError::Helper(*error),
        result => CallError::Unexpected(UnexpectedResult {
            expected: R::RESULT,
            received: result.variant_name(),
        }),
    })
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
    answer: Result<Reply<ClientHello>, C>,
    required: HelperCapabilities,
) -> Result<Reply<ClientHello>, NegotiationFailure<C>> {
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
    required: HelperCapabilities,
) -> Result<Reply<ClientHello>, NegotiationError<E>> {
    let hello = ClientHello::current(client_version)
        .map_err(|error| NegotiationFailure::Call(error.request()))?;
    let answer = call(scope, exchange, request_id, hello);
    negotiated(answer, required)
}

// ============================================================================
// Progress and audit
// ============================================================================

use sesame_types::v1::PerMille;

/// Progress event emitted during long operations. A closed record; the
/// progress's key is absent where it is unknown.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ProgressEvent {
    #[cbor(n = 0)]
    pub operation_id: OperationId,
    #[cbor(n = 1)]
    pub step: Step,
    #[cbor(n = 2)]
    pub per_mille: Option<PerMille>,
    #[cbor(n = 3)]
    pub interruption: InterruptionRequirement,
}

/// Condition observation bound to the evidence evaluated by the backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ConditionObservation {
    #[cbor(n = 0)]
    Unobserved,
    #[cbor(n = 1)]
    Satisfied {
        #[cbor(n = 0)]
        evidence: ContentDigest,
    },
    #[cbor(n = 2)]
    Unmet {
        #[cbor(n = 0)]
        evidence: ContentDigest,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum MutationResult {
    #[cbor(n = 0)]
    Succeeded,
    #[cbor(n = 1)]
    Failed {
        #[cbor(n = 0)]
        error: HelperErrorCode,
    },
}

/// Audit record for one mutation. Never contains proof bytes,
/// plan tokens, or prompts. The recorded principal owns the effective UID.
/// A closed record.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditRecord {
    #[cbor(n = 0)]
    pub timestamp: WallTime,
    #[cbor(n = 1)]
    pub operation_id: OperationId,
    #[cbor(n = 2)]
    pub plan_id: PlanId,
    #[cbor(n = 3)]
    pub client_identity: RecoveryPrincipal,
    #[cbor(n = 4)]
    pub action: sesame_storage_types::v1::plan::StorageEffect,
    #[cbor(n = 5)]
    pub target: ActionId,
    #[cbor(n = 6)]
    pub precondition: ConditionObservation,
    #[cbor(n = 7)]
    pub postcondition: ConditionObservation,
    #[cbor(n = 8)]
    pub result: MutationResult,
}

#[cfg(test)]
mod tests {
    use super::record::tests::envelope;
    use super::*;
    use sesame_storage_types::v1::authorization::AuthorizationExternalFormBytes;
    use sesame_storage_types::v1::ids::{BootId, Generation, IdempotencyKey, LeaseId, SessionId};
    use sesame_storage_types::v1::operation::OperationState;
    use sesame_storage_types::v1::session::{
        LaunchOutcome, LeaseReference, LeaseState, SessionStatus,
    };
    use sesame_types::v1::exact::identifier::ServiceUnit;
    use sesame_types::v1::exact::test_seams::{BYTES, TEXT, complete, refuses, string, vector};
    use uuid::Uuid;

    /// The identifier whose last byte is `last` and whose others are zero,
    /// as it is encoded.
    fn id(last: u8) -> Vec<u8> {
        string(BYTES, Uuid::from_u128(u128::from(last)).as_bytes())
    }

    fn build(text: &str) -> Build {
        Build::new(text).unwrap()
    }

    /// The envelope of the request `r`, or of its reply.
    fn reply(body: &[u8]) -> Vec<u8> {
        envelope(Some(b"r"), body)
    }

    /// `{0: h'operation', 1: 4, 2: progress, 3: 0}`: the action step, its
    /// progress stated or its key absent.
    fn progress(per_mille: Option<&[u8]>) -> Vec<u8> {
        let mut wire = vec![if per_mille.is_some() { 0xa4 } else { 0xa3 }, 0x00];
        wire.extend(id(0));
        wire.extend([0x01, 0x04]);
        if let Some(stated) = per_mille {
            wire.push(0x02);
            wire.extend(stated);
        }
        wire.extend([0x03, 0x00]);
        wire
    }

    #[test]
    fn progress_has_exact_integer_endpoints_and_closed_steps() {
        let unknown = ProgressEvent {
            operation_id: OperationId::from_uuid(Uuid::nil()),
            step: Step::ApplyAction,
            per_mille: None,
            interruption: InterruptionRequirement::None,
        };
        assert_eq!(unknown.step.name(), "action execution");
        vector(&unknown, &progress(None));
        complete(&progress(Some(&[0x00])), |none: &ProgressEvent| {
            assert_eq!(none.per_mille.map(u16::from), Some(0));
        });
        complete(
            &progress(Some(&[0x19, 0x03, 0xe8])),
            |full: &ProgressEvent| assert_eq!(full.per_mille.map(u16::from), Some(1000)),
        );
        // -1, 0.5, 1001, and a null where the key is absent.
        for invalid in [
            &[0x20][..],
            &[0xf9, 0x38, 0x00],
            &[0x19, 0x03, 0xe9],
            &[0xf6],
        ] {
            refuses::<ProgressEvent>(&progress(Some(invalid)));
        }
        // A message beside them, and a step past the last.
        let mut narrated = progress(None);
        narrated[0] = 0xa4;
        narrated.extend_from_slice(b"\x04\x4eprivate-marker");
        refuses::<ProgressEvent>(&narrated);
        let mut stepped = progress(None);
        let step = stepped.len() - 3;
        stepped[step] = 0x06;
        refuses::<ProgressEvent>(&stepped);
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
        let at = std::time::UNIX_EPOCH + std::time::Duration::new(42, 123);
        let record = AuditRecord {
            timestamp: WallTime::try_from(at).unwrap(),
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
        // {0: {0: 42, 1: 123}, 1: operation, 2: plan, 3: [1, {0: 1000}],
        //  4: 4, 5: "mount", 6: [1, {0: h'01'..}], 7: [2, {0: h'02'..}],
        //  8: [1, {0: 16}]}
        let wire = [
            &[0xa9, 0x00, 0xa2, 0x00, 0x18, 0x2a, 0x01, 0x18, 0x7b, 0x01][..],
            &id(0),
            &[0x02],
            &id(0),
            &[
                0x03, 0x82, 0x01, 0xa1, 0x00, 0x19, 0x03, 0xe8, 0x04, 0x04, 0x05,
            ],
            &string(TEXT, b"mount"),
            &[0x06, 0x82, 0x01, 0xa1, 0x00],
            &string(BYTES, &[1; 32]),
            &[0x07, 0x82, 0x02, 0xa1, 0x00],
            &string(BYTES, &[2; 32]),
            &[0x08, 0x82, 0x01, 0xa1, 0x00, 0x10],
        ]
        .concat();
        vector(&record, &wire);
        complete(&wire, |decoded: &AuditRecord| {
            assert_eq!(decoded.client_identity.effective_user(), UserId::new(1000));
        });
        // A tenth field, a narrative where the result is, and no result.
        let mut narrated = wire.clone();
        narrated[0] = 0xaa;
        narrated.extend_from_slice(b"\x09\x4fprivate marker!");
        refuses::<AuditRecord>(&narrated);
        // The result is the last six bytes: its key, then `[1, {0: 16}]`.
        let result = wire.len() - 6;
        refuses::<AuditRecord>(&[&wire[..=result], &b"\x6fprivate marker!"[..]].concat());
        let mut cut = wire[..result].to_vec();
        cut[0] = 0xa8;
        refuses::<AuditRecord>(&cut);
    }

    /// A request's `Debug` names its plan and nothing it carries: the proof
    /// and the token, whose own redaction is pinned beside their types.
    #[test]
    fn a_request_carrying_credentials_prints_none_of_them() {
        // The token's and the proof's bytes are 200 each. The plan's
        // identifier is fixed: a generated one is printed in full and holds
        // the digits `200` at some times.
        let request = format!(
            "{:?}",
            ApplyRequest {
                plan_id: PlanId::from_uuid(Uuid::nil()),
                token: PlanToken::from_entropy([0xC8; 32]),
                authorization: AuthorizationEvidence {
                    proof: Some(AuthorizationExternalFormBytes::new([0xC8; 32])),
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

    /// Custody's answer carries a public key of exactly 32 bytes: the
    /// field's type is its width, on the wire and in memory.
    const _: fn(CustodyResult) = |result| {
        if let CustodyResult::Retained {
            custody_authority, ..
        } = result
        {
            let _: FixedBytes<32> = custody_authority;
        }
    };

    /// One instance of every result variant, in the order of their numbers.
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
        let unit = || ServiceUnit::new("u.service").unwrap();
        vec![
            HelperResult::Negotiated(hello(PROTOCOL_VERSION, HelperCapabilities::EMPTY)),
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
                    expires_at: WallTime::EPOCH,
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
            HelperResult::Attached(session::AttachResponse {
                lease: lease(),
                status: pending_session(),
            }),
            HelperResult::AuditCustody(CustodyResult::Sealed { journal: None }),
            lease_issued(),
            HelperResult::Leases(session::ListLeasesResponse { leases: Vec::new() }),
            HelperResult::ServiceRunning(service::RunServiceResponse { unit: unit() }),
            HelperResult::ServiceReloaded(service::ReloadServiceResponse { unit: unit() }),
            HelperResult::Error(HelperError {
                code: HelperErrorCode::Internal,
            }),
        ]
    }

    /// The session status of a pending lease, as the session results
    /// carry it.
    fn pending_session() -> SessionStatus {
        SessionStatus {
            session_id: SessionId::new(Uuid::from_u128(2)).unwrap(),
            lease_id: lease().lease_id,
            boot_id: BootId::new(Uuid::from_u128(3)).unwrap(),
            state: LeaseState::Pending,
            launch: LaunchOutcome::NotAttempted,
            exit: None,
        }
    }

    fn lease() -> LeaseReference {
        LeaseReference {
            lease_id: LeaseId::new(Uuid::from_u128(1)).unwrap(),
            generation: Generation::INITIAL,
        }
    }

    fn lease_issued() -> HelperResult {
        HelperResult::LeaseIssued(session::IssueLeaseResponse {
            lease: lease(),
            token: session::AttachToken::from_entropy([7; 32]),
            status: pending_session(),
        })
    }

    /// The pairing row of one result: which request types it answers, in
    /// the order of their numbers.
    fn pairing_row(result: &HelperResult) -> [bool; 14] {
        [
            ClientHello::response(result).is_some(),
            InspectRequest::response(result).is_some(),
            PrepareRequest::response(result).is_some(),
            ApplyRequest::response(result).is_some(),
            StatusRequest::response(result).is_some(),
            VerifyRequest::response(result).is_some(),
            CancelRequest::response(result).is_some(),
            AuthorizeRecoveryRequest::response(result).is_some(),
            session::AttachRequest::response(result).is_some(),
            AuditCustodyRequest::response(result).is_some(),
            session::IssueLeaseRequest::response(result).is_some(),
            session::ListLeasesRequest::response(result).is_some(),
            service::RunServiceRequest::response(result).is_some(),
            service::ReloadServiceRequest::response(result).is_some(),
        ]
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
    fn shared_capabilities_do_not_share_descriptor_requirements() {
        use service::{ReloadServiceRequest, RunServiceRequest};
        use session::{IssueLeaseRequest, ListLeasesRequest};
        let issue = IssueLeaseRequest {
            idempotency_key: IdempotencyKey::new(Uuid::from_u128(1)).unwrap(),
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

    /// `{0: 7, 1: "t"}`: this build's hello under the version `t`.
    const HELLO: &[u8] = &[0xa2, 0x00, 0x07, 0x01, 0x61, b't'];

    #[test]
    fn unknown_fields_in_hello_custody_and_results_are_refused() {
        vector(&ClientHello::current("t").unwrap(), HELLO);
        // A third key in the hello.
        refuses::<ClientHello>(&[0xa3, 0x00, 0x07, 0x01, 0x61, b't', 0x02, 0xf5]);
        // `[2, {0: 1}]`: the commitment at position 1, then a second key.
        complete(
            &[0x82, 0x02, 0xa1, 0x00, 0x01],
            |asked: &CustodyOperation| {
                assert!(matches!(
                    asked,
                    CustodyOperation::Historical { sequence: 1 }
                ));
            },
        );
        refuses::<CustodyOperation>(&[0x82, 0x02, 0xa2, 0x00, 0x01, 0x01, 0xf5]);
        // `[5, {0: 1}]`: an earlier history under SHA-256; then under no
        // algorithm this build has.
        complete(
            &[0x82, 0x05, 0xa1, 0x00, 0x01],
            |asked: &CustodyOperation| {
                assert!(matches!(
                    asked,
                    CustodyOperation::Sealed {
                        hash: AuditHash::Sha256
                    }
                ));
            },
        );
        refuses::<CustodyOperation>(&[0x82, 0x05, 0xa1, 0x00, 0x02]);
        // `[2, {}]` and `[2, {0: h'66'..}]`: none held, and one.
        complete(&[0x82, 0x02, 0xa0], |answer: &CustodyResult| {
            assert!(matches!(answer, CustodyResult::Sealed { journal: None }));
        });
        let held = [&[0x82, 0x02, 0xa1, 0x00, 0x58, 0x20][..], &[0x66; 32]].concat();
        complete(&held, |answer: &CustodyResult| {
            let CustodyResult::Sealed { journal } = answer else {
                panic!("an earlier history's digest is answered");
            };
            assert_eq!(*journal, Some(FixedBytes::new([0x66; 32])));
        });
        // `[11, {0: []}]`: no leases; then a second key, a second payload,
        // a result past the refusal, and a result by name.
        complete(&[0x82, 0x0b, 0xa1, 0x00, 0x80], |result: &HelperResult| {
            assert_eq!(result.variant_name(), "Leases");
        });
        for refused in [
            &[0x82, 0x0b, 0xa2, 0x00, 0x80, 0x01, 0xf5][..],
            &[0x83, 0x0b, 0xa1, 0x00, 0x80, 0x00],
            &[0x82, 0x0f, 0xa1, 0x00, 0x13],
            b"\x82\x66Leases\xa1\x00\x80",
        ] {
            refuses::<HelperResult>(refused);
        }
    }

    /// Every result answers the request of its own number and no other,
    /// under a name of its own, and only lease issuance and service start
    /// transfer a descriptor.
    #[test]
    fn pairing_matrix_is_the_identity() {
        let mut names = std::collections::HashSet::new();
        for (index, result) in every_result().iter().enumerate() {
            let name = result.variant_name();
            assert!(names.insert(name), "{name}");
            for (request, accepted) in pairing_row(result).iter().enumerate() {
                assert_eq!(*accepted, index == request, "request {request} vs {name}");
            }
            let expected = usize::from(matches!(
                result,
                HelperResult::LeaseIssued(_) | HelperResult::ServiceRunning(_)
            ));
            assert_eq!(result.descriptors(), expected, "{name}");
        }
        assert_eq!(names.len(), 15, "a new result variant needs a pairing row");
    }

    #[test]
    fn malformed_reply_diagnostics_exclude_the_rejected_variant() {
        // A result named by a text rather than numbered.
        let result = call(
            &HelperRpc::new(&Governance::start()),
            |_| GuardedRecord::try_from(&reply(b"\x82\x6eprivate-marker\xa0")[..]),
            "r",
            ClientHello::current("test").unwrap(),
        );
        let error = result.unwrap_err();
        assert!(matches!(
            error,
            CallError::Framing("decoding response failed")
        ));
        assert!(!format!("{error:?} {error}").contains("private-marker"));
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
        // `[14, {0: 19, 1: "private-marker"}]`: a refusal with a message.
        let refused = reply(b"\x82\x0e\xa2\x00\x13\x01\x6eprivate-marker");
        let error = call(
            &HelperRpc::new(&Governance::start()),
            |_| GuardedRecord::try_from(&refused[..]),
            "r",
            ClientHello::current("t").unwrap(),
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

    const NONE: HelperCapabilities = HelperCapabilities::EMPTY;

    fn hello(protocol_version: u32, capabilities: HelperCapabilities) -> HelperHello {
        HelperHello {
            protocol_version,
            ..HelperHello::offering("t", capabilities).unwrap()
        }
    }

    /// A hello states two sets, what it offers and what is not in effect:
    /// each member once, in its kind's order however it was stated. The
    /// sets' own encoding (one integer, a bit per member, any other bit
    /// refused) is pinned beside each kind in `sesame_types`.
    #[test]
    fn a_hello_states_the_set_of_what_is_not_in_effect() {
        use sesame_types::v1::HelperProtection::{DescriptorRefusal, ListenerOptions, Serving};
        let offered = hello(PROTOCOL_VERSION, NONE);
        assert!(offered.unenforced.is_empty());
        // `{0: 7, 1: "t", 2: 0, 3: 0}`: nothing offered, nothing off.
        let nothing = [HELLO, &[0x02, 0x00, 0x03, 0x00]].concat();
        let mut wire = nothing.clone();
        wire[0] = 0xa4;
        vector(&offered, &wire);
        let mut stated = hello(
            PROTOCOL_VERSION,
            HelperCapabilities::of(&[HelperCapability::Service]),
        );
        stated.unenforced =
            HelperProtections::of(&[DescriptorRefusal, ListenerOptions, DescriptorRefusal]);
        assert_ne!(stated, offered);
        assert_eq!(
            stated.unenforced.members().collect::<Vec<_>>(),
            [ListenerOptions, DescriptorRefusal]
        );
        assert!(!stated.unenforced.contains(Serving));
        // `{.., 2: 1024, 3: 6}`: the service capability, two protections off.
        vector(
            &stated,
            &[
                0xa4, 0x00, 0x07, 0x01, 0x61, b't', 0x02, 0x19, 0x04, 0x00, 0x03, 0x06,
            ],
        );
        // The capabilities as a list of their numbers, and a null measure.
        refuses::<HelperHello>(&[0xa4, 0x00, 0x07, 0x01, 0x61, b't', 0x02, 0x80, 0x03, 0x00]);
        let mut null = nothing;
        null[0] = 0xa5;
        null.extend([0x04, 0xf6]);
        refuses::<HelperHello>(&null);
    }

    #[test]
    fn a_hello_serves_a_client_of_its_version_whose_capabilities_it_offers() {
        use HelperCapability::{Apply, Inspect};
        let all = hello(PROTOCOL_VERSION, HelperCapabilities::ALL);
        assert_eq!(all.serves(HelperCapabilities::ALL), Ok(()));
        assert_eq!(
            hello(PROTOCOL_VERSION, NONE).serves(NONE),
            Ok(()),
            "a client that uses none needs none"
        );
        assert_eq!(
            hello(PROTOCOL_VERSION, Inspect.into())
                .serves(HelperCapabilities::of(&[Apply, Inspect])),
            Err(Incompatible::Missing(Apply))
        );
        assert_eq!(
            hello(PROTOCOL_VERSION + 1, HelperCapabilities::ALL).serves(NONE),
            Err(Incompatible::Version {
                helper: PROTOCOL_VERSION + 1
            })
        );
    }

    /// A helper that answers the request it reads with `result`, under the
    /// request's own identifier or under `request_id`.
    fn answering(
        result: HelperResult,
        request_id: Option<&'static str>,
    ) -> impl FnOnce(&[u8]) -> Result<GuardedRecord, &'static str> {
        move |record| {
            let owner = Governance::start();
            let asked = HelperRequest::decode(&owner.scope(), record).expect("a request");
            let request_id = match request_id {
                Some(other) => Identifier::new(other).unwrap(),
                None => asked.request_id.clone(),
            };
            Ok(HelperResponse {
                request_id: Some(request_id),
                result,
            }
            .encode(&owner.scope())
            .expect("encoded"))
        }
    }

    #[test]
    fn descriptor_transport_is_selected_before_exchange() {
        let issue = session::IssueLeaseRequest {
            idempotency_key: IdempotencyKey::new(Uuid::from_u128(1)).unwrap(),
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
                unit: ServiceUnit::new("u.service").unwrap(),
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
                assert_eq!(response.unit.as_ref(), "u.service");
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
        let negotiated = || HelperResult::Negotiated(hello(PROTOCOL_VERSION, NONE));
        let ask = || ClientHello::current("t").unwrap();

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
        use sesame_types::v1::exact::test_seams::finished;
        use std::cell::Cell;
        use std::task::Poll;

        let owner = Governance::start();
        let rpc = HelperRpc::new(&owner);
        for expire_at in [0, 1, 2, 3] {
            let calls = Cell::new(0);
            let turns = Cell::new(0);
            let result = finished(rpc.negotiate_async(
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
                    assert_eq!(request.request_id.as_str(), "one");
                    assert!(
                        matches!(&request.operation, HelperOperation::Negotiate(sent)
                        if sent == &ClientHello::current("build").unwrap())
                    );
                    let answer = HelperResponse {
                        request_id: Some(request.request_id.clone()),
                        result: HelperResult::Negotiated(hello(PROTOCOL_VERSION, NONE)),
                    };
                    Ok::<_, AsyncCallError<()>>(answer.encode(&rpc.response).unwrap())
                },
                "one",
                "build",
                if expire_at == 3 {
                    HelperCapability::Service.into()
                } else {
                    NONE
                },
            ));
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
        let service: HelperCapabilities = HelperCapability::Service.into();
        let offering = |capabilities: HelperCapabilities| {
            answering(
                HelperResult::Negotiated(hello(PROTOCOL_VERSION, capabilities)),
                None,
            )
        };
        let owner = Governance::start();
        let scope = HelperRpc::new(&owner);
        let served = negotiate(&scope, offering(service), "one", "t", service).expect("served");
        assert_eq!(served.capabilities, service);
        assert!(matches!(
            negotiate(
                &scope,
                offering(HelperCapability::Inspect.into()),
                "one",
                "t",
                service
            ),
            Err(NegotiationError::Incompatible(Incompatible::Missing(
                HelperCapability::Service
            )))
        ));
        let another = answering(
            HelperResult::Negotiated(hello(PROTOCOL_VERSION + 1, HelperCapabilities::ALL)),
            None,
        );
        assert!(matches!(
            negotiate(&scope, another, "one", "t", NONE),
            Err(NegotiationError::Incompatible(Incompatible::Version { .. }))
        ));
        assert!(matches!(
            negotiate(&scope, |_| Err("gone"), "one", "t", NONE),
            Err(NegotiationError::Call(CallError::Exchange("gone")))
        ));
        // A version that is no build identifier is refused before anything
        // is sent.
        assert!(matches!(
            negotiate(
                &scope,
                |_| -> Result<GuardedRecord, &str> { panic!("sent") },
                "one",
                "1/2",
                NONE
            ),
            Err(NegotiationError::Call(CallError::Framing(
                "encoding request failed"
            )))
        ));
        // The hello sent is this build's, under the version given.
        let sent = negotiate(
            &scope,
            |record| {
                let asked = HelperRequest::decode(&scope.request, record).expect("a request");
                let HelperOperation::Negotiate(sent) = &asked.operation else {
                    panic!("a negotiation sent another operation");
                };
                assert_eq!(*sent, ClientHello::current("build").unwrap());
                Err("read")
            },
            "one",
            "build",
            NONE,
        );
        assert!(matches!(
            sent,
            Err(NegotiationError::Call(CallError::Exchange("read")))
        ));
    }

    /// A hello's version is a build identifier, a text under the rule
    /// pinned beside it (`sesame_types::v1::exact::identifier`): neither
    /// hello is made or read with another.
    #[test]
    fn build_identifiers_are_ascii_tokens_in_both_hellos() {
        let client =
            |version: &[u8]| [&[0xa2, 0x00, 0x07, 0x01][..], &string(TEXT, version)].concat();
        let helper = |version: &[u8]| {
            [
                &[0xa4, 0x00, 0x07, 0x01][..],
                &string(TEXT, version),
                &[0x02, 0x00, 0x03, 0x00],
            ]
            .concat()
        };
        for invalid in ["", "a b", "a\n", "é", "1/2", "+"] {
            assert!(ClientHello::current(invalid).is_err(), "{invalid:?}");
            assert!(HelperHello::offering(invalid, NONE).is_err(), "{invalid:?}");
            refuses::<ClientHello>(&client(invalid.as_bytes()));
            refuses::<HelperHello>(&helper(invalid.as_bytes()));
        }
        let version = "1.29.3-rc.1+build";
        vector(
            &ClientHello::current(version).unwrap(),
            &client(version.as_bytes()),
        );
        vector(
            &HelperHello::offering(version, NONE).unwrap(),
            &helper(version.as_bytes()),
        );
        // A version is a text, never bytes.
        refuses::<ClientHello>(&[&[0xa2, 0x00, 0x07, 0x01][..], &string(BYTES, b"t")].concat());
    }

    #[test]
    fn outgoing_capacity_does_not_limit_a_larger_reply() {
        let owner = Governance::start();
        // `{0: h'72', 1: [0, hello]}` each way: the helper's hello states
        // two sets more than the client's.
        let request = reply(&[&[0x82, 0x00][..], HELLO].concat());
        let answer = reply(&[
            0x82, 0x00, 0xa4, 0x00, 0x07, 0x01, 0x61, b't', 0x02, 0x00, 0x03, 0x00,
        ]);
        assert!(answer.len() > request.len());
        let rpc = HelperRpc::new(&owner).with_send_capacity(request.len());
        let result = negotiate(
            &rpc,
            |bytes| {
                assert_eq!(bytes, request);
                GuardedRecord::try_from(answer.as_slice())
            },
            "r",
            "t",
            NONE,
        );
        assert_eq!(*result.unwrap(), HelperHello::offering("t", NONE).unwrap());
        let smaller = rpc
            .with_send_capacity(request.len() - 1)
            .with_send_capacity(usize::MAX);
        assert!(matches!(
            negotiate(
                &smaller,
                |_| -> Result<GuardedRecord, ()> { panic!("sent") },
                "r",
                "t",
                NONE
            ),
            Err(NegotiationError::Call(CallError::RequestTooLarge))
        ));
    }

    #[test]
    fn a_reply_that_is_not_exactly_one_response_within_the_size_limit_is_refused() {
        let ask = || ClientHello::current("t").unwrap();
        let owner = Governance::start();
        let scope = HelperRpc::new(&owner);
        let oversized = call(
            &scope,
            |_| GuardedRecord::try_from(vec![0; MAX_MESSAGE_SIZE + 1].as_slice()),
            "one",
            ask(),
        );
        assert!(matches!(oversized, Err(CallError::ResponseTooLarge)));
        // A text cut short of its stated length.
        let garbage = call(
            &scope,
            |_| GuardedRecord::try_from(&b"not a record"[..]),
            "one",
            ask(),
        );
        assert!(matches!(
            garbage,
            Err(CallError::Framing("decoding response failed"))
        ));
        let trailing = call(
            &scope,
            |record| {
                let asked = HelperRequest::decode(&scope.request, record).expect("a request");
                let reply = HelperResponse {
                    request_id: Some(asked.request_id.clone()),
                    result: HelperResult::Negotiated(hello(PROTOCOL_VERSION, NONE)),
                }
                .encode(&scope.response)
                .expect("encoded");
                // The response, then an empty map.
                let bytes = reply.as_ref();
                GuardedRecord::fill_exact::<std::collections::TryReserveError>(
                    bytes.len() + 1,
                    |out| {
                        out[..bytes.len()].copy_from_slice(bytes);
                        out[bytes.len()] = 0xa0;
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
            &"v".repeat(MAX_MESSAGE_SIZE),
            ask(),
        );
        assert!(matches!(unsent, Err(CallError::RequestTooLarge)));
    }

    #[test]
    fn every_non_negotiate_operation_is_capability_gated() {
        let negotiate = HelperOperation::Negotiate(ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_version: build("test"),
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
