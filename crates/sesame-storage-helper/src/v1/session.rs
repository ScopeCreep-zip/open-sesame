//! Typed per-connection session and dispatch.
//!
//! A [`Session`] is created by a transport only after it has admitted
//! the peer and captured its immutable [`AuthenticatedClient`]. It
//! accepts only [`AuthenticatedFrame`]s, which only transports can
//! construct. For every request frame [`Session::handle`]:
//!
//! 1. rejects frames over `MAX_MESSAGE_SIZE` before decoding;
//! 2. decodes exactly one [`HelperRequest`] and rejects trailing data;
//! 3. permits only `Negotiate` until negotiation succeeds, and only
//!    once;
//! 4. checks the advertised capability;
//! 5. dispatches the whole typed request with the session's principal;
//! 6. encodes a bounded response.
//!
//! It returns exactly one response frame per request frame. Closing a
//! session never touches prepared plans; they remain principal-bound
//! and expire.
//!
//! Every outcome becomes exactly one `HelperErrorCode` here, by the
//! exhaustive mappings at the end of this module: the one place a
//! protocol message becomes an engine call and an engine outcome a wire
//! answer.

use std::sync::Arc;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::audit_custody::{AuditCustodian, CustodyServiceError};
#[cfg(target_os = "linux")]
use super::leases::keeper::Keeper;
#[cfg(target_os = "linux")]
use super::leases::{LeaseCustodyError, Watch, Watched};
#[cfg(target_os = "linux")]
use super::services::ServiceError;
use sesame_storage_protocol::v1::service::{
    ReloadServiceRequest, ReloadServiceResponse, RunServiceRequest, RunServiceResponse,
};
use sesame_storage_protocol::v1::session::{AttachRequest, AttachResponse};
#[cfg(target_os = "linux")]
use sesame_storage_protocol::v1::session::{IssueLeaseResponse, ListLeasesResponse};
use sesame_storage_protocol::v1::{
    ApplyRequest, ApplyResponse, AuthorizeRecoveryRequest, CancelRequest, CancelResponse,
    ClientHello, HelperCapability, HelperError, HelperErrorCode, HelperHello, HelperOperation,
    HelperRequest, HelperResponse, HelperResult, InspectRequest, InspectResponse, MAX_MESSAGE_SIZE,
    PROTOCOL_VERSION, PrepareRequest, PrepareResponse, RecoveryAuthorizedResponse, StatusRequest,
    StatusResponse, VerifyRequest, VerifyResponse,
};
use sesame_types::v1::{HelperMeasured, HelperProtection};
use std::os::fd::OwnedFd;

use super::authentication::context::AuthenticatedClient;
use super::transport::frame::AuthenticatedFrame;
use sesame_storage_backend::v1::StorageBackend;
use sesame_storage_engine::v1::authentication::AuthorizationRefusal;
use sesame_storage_engine::v1::coordinator::{Coordinator, CoordinatorError};
use sesame_storage_engine::v1::plan_store::PlanStoreError;
use sesame_storage_engine::v1::traits::JournalAppendError;

/// Operations implemented by the installed reconciliation service.
const RECONCILIATION_CAPABILITIES: [HelperCapability; 7] = [
    HelperCapability::Inspect,
    HelperCapability::Plan,
    HelperCapability::Apply,
    HelperCapability::Verify,
    HelperCapability::Status,
    HelperCapability::Cancel,
    HelperCapability::AuthorizeRecovery,
];

// ============================================================================
// Service boundary
// ============================================================================

/// Transport-installed attachment authority retaining this connection's native
/// peer evidence. Successful replies require durable verified membership.
pub trait AttachmentService: Send + Sync {
    /// # Errors
    /// Rejects authorization, credential, native membership, or custody failure.
    fn attach(
        &self,
        client: &AuthenticatedClient,
        request: AttachRequest,
    ) -> Result<AttachResponse, HelperError>;
}

/// Transport-installed runner of the asker's daemons as services of the
/// system's service manager, retaining this connection's native peer
/// evidence. A run's reply carries the hold: the descriptor whose other end
/// the runner keeps for the service's life.
pub trait ServiceRunner: Send + Sync {
    /// # Errors
    /// Rejects authorization, an account or installation the runner does
    /// not serve, or a service that did not start.
    fn run(
        &self,
        client: &AuthenticatedClient,
        request: RunServiceRequest,
    ) -> Result<(RunServiceResponse, OwnedFd), HelperError>;

    /// # Errors
    /// Rejects authorization, or a service that does not run or did not
    /// reload.
    fn reload(
        &self,
        client: &AuthenticatedClient,
        request: ReloadServiceRequest,
    ) -> Result<ReloadServiceResponse, HelperError>;
}

/// Typed operations a session dispatches. Every call receives the
/// session's immutable principal.
pub trait WorkspaceHelperService: Send + Sync {
    /// # Errors
    ///
    /// Coordinator failure.
    fn inspect(
        &self,
        client: &AuthenticatedClient,
        request: InspectRequest,
    ) -> Result<InspectResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn prepare(
        &self,
        client: &AuthenticatedClient,
        request: PrepareRequest,
    ) -> Result<PrepareResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn apply(
        &self,
        client: &AuthenticatedClient,
        request: ApplyRequest,
    ) -> Result<ApplyResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn status(
        &self,
        client: &AuthenticatedClient,
        request: StatusRequest,
    ) -> Result<StatusResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn verify(
        &self,
        client: &AuthenticatedClient,
        request: VerifyRequest,
    ) -> Result<VerifyResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn cancel(
        &self,
        client: &AuthenticatedClient,
        request: CancelRequest,
    ) -> Result<CancelResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn authorize_recovery(
        &self,
        client: &AuthenticatedClient,
        request: AuthorizeRecoveryRequest,
    ) -> Result<RecoveryAuthorizedResponse, CoordinatorError>;
}

/// Each request destructured into the engine's values: the engine names
/// no protocol message.
impl<B: StorageBackend> WorkspaceHelperService for Coordinator<B> {
    fn inspect(
        &self,
        _client: &AuthenticatedClient,
        request: InspectRequest,
    ) -> Result<InspectResponse, CoordinatorError> {
        Coordinator::inspect(self, &request.spec).map(|state| InspectResponse { state })
    }

    fn prepare(
        &self,
        client: &AuthenticatedClient,
        request: PrepareRequest,
    ) -> Result<PrepareResponse, CoordinatorError> {
        Coordinator::prepare(self, client, &request.spec).map(|plan| PrepareResponse { plan })
    }

    fn apply(
        &self,
        client: &AuthenticatedClient,
        request: ApplyRequest,
    ) -> Result<ApplyResponse, CoordinatorError> {
        let ApplyRequest {
            plan_id,
            token,
            authorization,
        } = request;
        Coordinator::apply(self, client, &plan_id, &token, &authorization)
            .map(|outcome| ApplyResponse { outcome })
    }

    fn status(
        &self,
        client: &AuthenticatedClient,
        request: StatusRequest,
    ) -> Result<StatusResponse, CoordinatorError> {
        Coordinator::status(self, client, request.operation_id)
            .map(|status| StatusResponse { status })
    }

    fn verify(
        &self,
        client: &AuthenticatedClient,
        request: VerifyRequest,
    ) -> Result<VerifyResponse, CoordinatorError> {
        let (state, postconditions_met) = Coordinator::verify(self, client, request.operation_id)?;
        let interruption =
            Coordinator::status(self, client, request.operation_id)?.pending_interruption;
        Ok(VerifyResponse {
            state,
            postconditions_met,
            interruption,
        })
    }

    fn cancel(
        &self,
        client: &AuthenticatedClient,
        request: CancelRequest,
    ) -> Result<CancelResponse, CoordinatorError> {
        let CancelRequest { plan_id, token } = request;
        Coordinator::cancel(self, client, &plan_id, &token).map(|()| CancelResponse { plan_id })
    }

    fn authorize_recovery(
        &self,
        client: &AuthenticatedClient,
        request: AuthorizeRecoveryRequest,
    ) -> Result<RecoveryAuthorizedResponse, CoordinatorError> {
        let AuthorizeRecoveryRequest {
            operation_id,
            authorization,
        } = request;
        Coordinator::authorize_recovery(self, client, operation_id, &authorization).map(|outcome| {
            RecoveryAuthorizedResponse {
                operation_id,
                outcome,
            }
        })
    }
}

// ============================================================================
// Session
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Negotiation {
    Pending,
    Negotiated,
}

/// One admitted connection.
pub struct Session {
    service: Arc<dyn WorkspaceHelperService>,
    client: AuthenticatedClient,
    negotiation: Negotiation,
    helper_version: &'static str,
    attachment: Option<Arc<dyn AttachmentService>>,
    services: Option<Arc<dyn ServiceRunner>>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    audit_custody: Option<Arc<AuditCustodian>>,
    #[cfg(target_os = "linux")]
    leases: Option<Arc<Keeper>>,
    /// The largest reply record the connection carries: the protocol's
    /// largest record, or less where the transport admits less.
    reply_capacity: usize,
    /// The helper protections the transport reads as not in effect on
    /// this host, stated in the hello.
    unenforced: Vec<HelperProtection>,
    /// What the transport measures of itself, read at the hello.
    measures: Option<Measures>,
}

/// What a transport measures of its listener and of its use of the
/// system's service manager, read when a hello states it.
pub type Measures = Arc<dyn Fn() -> HelperMeasured + Send + Sync>;

/// One reply record, and the hold it carries when it issues a lease.
pub struct Reply {
    pub record: Vec<u8>,
    pub hold: Option<OwnedFd>,
}

impl Session {
    /// Create a session for an already-admitted peer.
    #[must_use]
    pub fn new(service: Arc<dyn WorkspaceHelperService>, client: AuthenticatedClient) -> Self {
        Self {
            service,
            client,
            negotiation: Negotiation::Pending,
            helper_version: env!("CARGO_PKG_VERSION"),
            attachment: None,
            services: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            audit_custody: None,
            #[cfg(target_os = "linux")]
            leases: None,
            reply_capacity: MAX_MESSAGE_SIZE,
            unenforced: Vec::new(),
            measures: None,
        }
    }

    /// State what `measures` reads, the transport's own measurements, in
    /// this session's hello.
    #[must_use]
    pub fn with_measures(mut self, measures: Measures) -> Self {
        self.measures = Some(measures);
        self
    }

    /// State `unenforced`, the helper protections the transport reads as
    /// not in effect on this host, in this session's hello.
    #[must_use]
    pub fn with_unenforced(mut self, unenforced: Vec<HelperProtection>) -> Self {
        self.unenforced = unenforced;
        self
    }

    /// Bound each reply record to `bytes`, what the connection's transport
    /// carries in one record, and never more than the protocol's largest
    /// record. A reply over the bound is answered as a bounded error.
    #[must_use]
    pub fn with_reply_capacity(mut self, bytes: usize) -> Self {
        self.reply_capacity = bytes.min(MAX_MESSAGE_SIZE);
        self
    }

    /// Install the lease keeper: the session then offers `Lease`.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_leases(mut self, keeper: Arc<Keeper>) -> Self {
        self.leases = Some(keeper);
        self
    }

    /// Install the transport-owned attachment authority for this native peer.
    #[must_use]
    pub fn with_attachment(mut self, authority: Arc<dyn AttachmentService>) -> Self {
        self.attachment = Some(authority);
        self
    }

    /// Install the transport-owned runner of this native peer's daemons:
    /// the session then offers `Service`.
    #[must_use]
    pub fn with_services(mut self, runner: Arc<dyn ServiceRunner>) -> Self {
        self.services = Some(runner);
        self
    }

    /// Install independently owned checkpoint custody on this admitted
    /// session: the session then offers `AuditCustody`.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[must_use]
    pub fn with_audit_custody(mut self, custody: Arc<AuditCustodian>) -> Self {
        self.audit_custody = Some(custody);
        self
    }

    fn capabilities(&self) -> Vec<HelperCapability> {
        let mut capabilities = RECONCILIATION_CAPABILITIES.to_vec();
        if self.attachment.is_some() {
            capabilities.push(HelperCapability::Attach);
        }
        if self.services.is_some() {
            capabilities.push(HelperCapability::Service);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if self.audit_custody.is_some() {
            capabilities.push(HelperCapability::AuditCustody);
        }
        #[cfg(target_os = "linux")]
        if self.leases.is_some() {
            capabilities.push(HelperCapability::Lease);
        }
        capabilities
    }

    /// The immutable principal of this connection.
    #[must_use]
    pub const fn client(&self) -> &AuthenticatedClient {
        &self.client
    }

    #[must_use]
    pub fn is_negotiated(&self) -> bool {
        self.negotiation == Negotiation::Negotiated
    }

    /// Handle one authenticated request frame and return exactly one
    /// response frame, with the hold it carries when it issues a lease. A
    /// reply that cannot be encoded within its bound carries no hold: the
    /// hold is closed with it, and its lease ends when the keeper reads so.
    #[must_use]
    pub fn handle(&mut self, frame: &AuthenticatedFrame) -> Reply {
        let (response, hold) = self.respond(frame.as_bytes());
        match encode_bounded(&response, self.reply_capacity) {
            Encoded::Whole(record) => Reply { record, hold },
            Encoded::Replaced(record) => Reply { record, hold: None },
        }
    }

    fn respond(&mut self, frame: &[u8]) -> (HelperResponse, Option<OwnedFd>) {
        if frame.len() > MAX_MESSAGE_SIZE {
            return (
                error_response(
                    String::new(),
                    HelperErrorCode::InvalidRequest,
                    "request exceeds size limit",
                ),
                None,
            );
        }
        let request = match decode_exactly_one(frame) {
            Ok(request) => request,
            Err(detail) => {
                return (
                    error_response(String::new(), HelperErrorCode::InvalidRequest, &detail),
                    None,
                );
            }
        };
        let HelperRequest {
            request_id,
            operation,
        } = request;

        let (result, hold) = match (self.negotiation, operation) {
            (Negotiation::Pending, HelperOperation::Negotiate(hello)) => {
                (self.negotiate(&hello), None)
            }
            (Negotiation::Negotiated, HelperOperation::Negotiate(_)) => (
                HelperResult::Error(HelperError::new(
                    HelperErrorCode::InvalidRequest,
                    "session already negotiated",
                )),
                None,
            ),
            (Negotiation::Pending, _) => (
                HelperResult::Error(HelperError::new(
                    HelperErrorCode::NotNegotiated,
                    "protocol negotiation required before operations",
                )),
                None,
            ),
            (Negotiation::Negotiated, operation) => self.dispatch(operation),
        };
        (HelperResponse { request_id, result }, hold)
    }

    fn negotiate(&mut self, hello: &ClientHello) -> HelperResult {
        if hello.protocol_version != PROTOCOL_VERSION {
            return HelperResult::Error(HelperError::new(
                HelperErrorCode::ProtocolIncompatible,
                &format!(
                    "client protocol {} incompatible with helper protocol {PROTOCOL_VERSION}",
                    hello.protocol_version
                ),
            ));
        }
        self.negotiation = Negotiation::Negotiated;
        HelperResult::Negotiated(HelperHello {
            unenforced: self.unenforced.clone(),
            measured: self.measures.as_ref().map(|measures| measures()),
            ..HelperHello::offering(self.helper_version, self.capabilities())
        })
    }

    fn dispatch(&self, operation: HelperOperation) -> (HelperResult, Option<OwnedFd>) {
        if let Some(capability) = operation.required_capability()
            && !self.capabilities().contains(&capability)
        {
            return (
                HelperResult::Error(HelperError::new(
                    HelperErrorCode::CapabilityUnavailable,
                    "capability not offered",
                )),
                None,
            );
        }
        let client = &self.client;
        let service = self.service.as_ref();
        let coordinated = match operation {
            HelperOperation::Negotiate(_) => {
                return (
                    HelperResult::Error(HelperError::new(
                        HelperErrorCode::InvalidRequest,
                        "session already negotiated",
                    )),
                    None,
                );
            }
            HelperOperation::IssueLease(request) => return self.issue_lease(&request),
            HelperOperation::ListLeases(_) => return (self.list_leases(), None),
            HelperOperation::Attach(request) => {
                let result = match &self.attachment {
                    Some(authority) => authority
                        .attach(client, request)
                        .map_or_else(HelperResult::Error, HelperResult::Attached),
                    None => HelperResult::Error(HelperError::new(
                        HelperErrorCode::CapabilityUnavailable,
                        "attachment capability is unavailable",
                    )),
                };
                return (result, None);
            }
            HelperOperation::AuditCustody(request) => return (self.audit_custody(*request), None),
            HelperOperation::RunService(request) => {
                let run = self
                    .services
                    .as_deref()
                    .map(|runner| runner.run(client, request));
                return match run {
                    Some(Ok((running, hold))) => {
                        (HelperResult::ServiceRunning(running), Some(hold))
                    }
                    Some(Err(error)) => (HelperResult::Error(error), None),
                    None => (services_unavailable(), None),
                };
            }
            HelperOperation::ReloadService(request) => {
                let result = self
                    .services
                    .as_deref()
                    .map_or_else(services_unavailable, |runner| {
                        runner
                            .reload(client, request)
                            .map_or_else(HelperResult::Error, HelperResult::ServiceReloaded)
                    });
                return (result, None);
            }
            HelperOperation::Inspect(request) => service
                .inspect(client, request)
                .map(HelperResult::Inspected),
            HelperOperation::Prepare(request) => {
                service.prepare(client, request).map(HelperResult::Prepared)
            }
            HelperOperation::Apply(request) => {
                service.apply(client, request).map(HelperResult::Applied)
            }
            HelperOperation::Status(request) => {
                service.status(client, request).map(HelperResult::Status)
            }
            HelperOperation::Verify(request) => {
                service.verify(client, request).map(HelperResult::Verified)
            }
            HelperOperation::Cancel(request) => {
                service.cancel(client, request).map(HelperResult::Cancelled)
            }
            HelperOperation::AuthorizeRecovery(request) => service
                .authorize_recovery(client, request)
                .map(HelperResult::RecoveryAuthorized),
        };
        let result = coordinated.unwrap_or_else(|error| {
            tracing::warn!(identity = %client.audit(), %error, "request failed");
            HelperResult::Error(helper_error(&error))
        });
        (result, None)
    }

    /// Issue a lease to this session's principal; the reply carries its
    /// hold, and the keeper watches the hold's read end from now on.
    #[cfg(target_os = "linux")]
    fn issue_lease(
        &self,
        request: &sesame_storage_protocol::v1::session::IssueLeaseRequest,
    ) -> (HelperResult, Option<OwnedFd>) {
        let Some(keeper) = &self.leases else {
            return (lease_unavailable(), None);
        };
        let issued = match keeper
            .custody()
            .issue(&self.client, request.idempotency_key)
        {
            Ok(issued) => issued,
            Err(error) => {
                tracing::warn!(identity = %self.client.audit(), %error, "lease not issued");
                return (HelperResult::Error(lease_error(&error)), None);
            }
        };
        let lease = issued.lease;
        if let Err(error) = keeper.keep(Watch {
            lease,
            watched: Watched::Hold(issued.watch),
        }) {
            // No keeper watches the hold: the lease is not handed out, and
            // its hold closes here, so a restarted keeper releases it.
            tracing::error!(lease = %lease.lease_id, %error, "lease issued with no keeper; not handed out");
            return (
                HelperResult::Error(HelperError::new(
                    HelperErrorCode::Internal,
                    "the helper's lease keeper has stopped",
                )),
                None,
            );
        }
        (
            HelperResult::LeaseIssued(IssueLeaseResponse {
                lease,
                token: issued.token,
                status: issued.status,
            }),
            Some(issued.hold),
        )
    }

    #[cfg(not(target_os = "linux"))]
    fn issue_lease(
        &self,
        _: &sesame_storage_protocol::v1::session::IssueLeaseRequest,
    ) -> (HelperResult, Option<OwnedFd>) {
        (lease_unavailable(), None)
    }

    #[cfg(target_os = "linux")]
    fn list_leases(&self) -> HelperResult {
        let Some(keeper) = &self.leases else {
            return lease_unavailable();
        };
        match keeper.custody().list(&self.client) {
            Ok(leases) => HelperResult::Leases(ListLeasesResponse { leases }),
            Err(error) => {
                tracing::warn!(identity = %self.client.audit(), %error, "leases not listed");
                HelperResult::Error(lease_error(&error))
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn list_leases(&self) -> HelperResult {
        lease_unavailable()
    }

    /// Custody of the asker's audit history, by the uid its admission
    /// retained.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn audit_custody(
        &self,
        request: sesame_storage_protocol::v1::AuditCustodyRequest,
    ) -> HelperResult {
        let Some(custody) = &self.audit_custody else {
            return HelperResult::Error(HelperError::new(
                HelperErrorCode::CapabilityUnavailable,
                "audit custody is unavailable",
            ));
        };
        match custody.execute(&self.client, request) {
            Ok(result) => HelperResult::AuditCustody(result),
            Err(error) => {
                let answered = custody_error(&error);
                // `PRECONDITION_UNMET` is custody's answer that it holds no
                // such history (`custody_error`), which an enrollment asks
                // for before it enrolls one. Every other code is a request
                // refused or failed, which an operator reads.
                if answered.code == HelperErrorCode::PreconditionUnmet {
                    tracing::info!(identity = %self.client.audit(), %error, "audit custody holds no such history");
                } else {
                    tracing::warn!(identity = %self.client.audit(), %error, "audit custody request refused");
                }
                HelperResult::Error(answered)
            }
        }
    }
}

fn decode_exactly_one(frame: &[u8]) -> Result<HelperRequest, String> {
    let mut deserializer = serde_json::Deserializer::from_slice(frame);
    let request = serde::Deserialize::deserialize(&mut deserializer)
        .map_err(|error| format!("malformed request: {error}"))?;
    deserializer
        .end()
        .map_err(|_| "trailing data after request".to_owned())?;
    Ok(request)
}

fn lease_unavailable() -> HelperResult {
    HelperResult::Error(HelperError::new(
        HelperErrorCode::CapabilityUnavailable,
        "leases are unavailable",
    ))
}

fn services_unavailable() -> HelperResult {
    HelperResult::Error(HelperError::new(
        HelperErrorCode::CapabilityUnavailable,
        "services are unavailable",
    ))
}

fn error_response(request_id: String, code: HelperErrorCode, message: &str) -> HelperResponse {
    HelperResponse {
        request_id,
        result: HelperResult::Error(HelperError::new(code, message)),
    }
}

/// A response encoded whole, or replaced by a bounded error.
enum Encoded {
    Whole(Vec<u8>),
    Replaced(Vec<u8>),
}

/// Encode within `bound` bytes, the connection's reply capacity; an
/// oversized or unencodable response is replaced by a bounded error with
/// the same request id.
fn encode_bounded(response: &HelperResponse, bound: usize) -> Encoded {
    match serde_json::to_vec(response) {
        Ok(bytes) if bytes.len() <= bound => Encoded::Whole(bytes),
        Ok(_) | Err(_) => {
            let fallback = error_response(
                response.request_id.chars().take(128).collect(),
                HelperErrorCode::Internal,
                "response exceeds the connection's reply capacity",
            );
            // The fallback is a fixed-shape error; if even it cannot be
            // encoded, an empty frame fails the client's decode (closed).
            Encoded::Replaced(serde_json::to_vec(&fallback).unwrap_or_default())
        }
    }
}

#[cfg(test)]
mod reply_capacity_tests {
    use super::*;

    /// A response within the connection's capacity is sent whole; one over
    /// it is replaced by an error that fits and keeps the request's id.
    #[test]
    fn a_response_over_the_reply_capacity_is_replaced_by_an_error_that_fits() {
        let response = error_response(
            "r".repeat(100),
            HelperErrorCode::InvalidRequest,
            &"m".repeat(600),
        );
        let whole = serde_json::to_vec(&response).unwrap();
        assert!(
            matches!(encode_bounded(&response, whole.len()), Encoded::Whole(record) if record == whole)
        );
        let bound = whole.len() - 1;
        let Encoded::Replaced(record) = encode_bounded(&response, bound) else {
            panic!("a response over the capacity was sent whole");
        };
        assert!(record.len() <= bound, "{} > {bound}", record.len());
        let said = String::from_utf8(record).unwrap();
        assert!(said.contains("reply capacity"), "{said}");
        assert!(said.contains(&"r".repeat(100)), "{said}");
    }
}

// ============================================================================
// Error mapping (exhaustive; native detail stays in the privileged log)
// ============================================================================

/// The wire code of an authorization refusal: one per class.
#[must_use]
pub const fn refusal_code(refusal: AuthorizationRefusal) -> HelperErrorCode {
    match refusal {
        AuthorizationRefusal::Required => HelperErrorCode::AuthorizationRequired,
        AuthorizationRefusal::Unexpected => HelperErrorCode::UnexpectedAuthorization,
        AuthorizationRefusal::Denied => HelperErrorCode::AuthorizationDenied,
        AuthorizationRefusal::Cancelled => HelperErrorCode::AuthorizationCancelled,
        AuthorizationRefusal::Invalid => HelperErrorCode::AuthorizationInvalid,
        AuthorizationRefusal::Expired => HelperErrorCode::AuthorizationExpired,
        AuthorizationRefusal::Failed => HelperErrorCode::AuthorizationFailed,
    }
}

/// Map a coordinator error to a stable wire code and bounded message.
#[must_use]
pub fn helper_error(error: &CoordinatorError) -> HelperError {
    use HelperErrorCode as Code;
    let (code, message): (Code, String) = match error {
        CoordinatorError::Backend { phase, .. } => {
            (Code::IoError, format!("storage {phase:?} failed"))
        }
        CoordinatorError::Conflict { detail } => (Code::Conflict, detail.clone()),
        CoordinatorError::PlanStore(plan) => match plan {
            PlanStoreError::Entropy(_)
            | PlanStoreError::TokenCollision
            | PlanStoreError::PlanIdCollision
            | PlanStoreError::Poisoned => (Code::Internal, plan.to_string()),
            PlanStoreError::UnknownPlan
            | PlanStoreError::InvalidToken
            | PlanStoreError::PrincipalMismatch(_)
            | PlanStoreError::AlreadyConsumed
            | PlanStoreError::Cancelled
            | PlanStoreError::Expired
            | PlanStoreError::InvalidTransition { .. } => (Code::StalePlan, plan.to_string()),
            PlanStoreError::AlreadyReserved => (Code::MutationBusy, plan.to_string()),
        },
        CoordinatorError::Authorization(authorization) => (
            refusal_code(authorization.refusal),
            "authorization did not establish the required authority".to_owned(),
        ),
        CoordinatorError::AuthorizationClassificationDrift { .. }
        | CoordinatorError::ExpiredAfterAuthorization
        | CoordinatorError::EvidenceDrift
        | CoordinatorError::EffectDrift
        | CoordinatorError::EffectSemanticDrift
        | CoordinatorError::StorageIdentityChanged => (Code::StalePlan, error.to_string()),
        CoordinatorError::MutationBusy => (Code::MutationBusy, error.to_string()),
        CoordinatorError::MutationLockPoisoned => (Code::RecoveryRequired, error.to_string()),
        CoordinatorError::Digest { .. } => (Code::Internal, "canonical digest failed".to_owned()),
        CoordinatorError::Journal(journal) => match journal {
            JournalAppendError::Rejected { .. } => {
                (Code::Internal, "journal rejected event".to_owned())
            }
            JournalAppendError::NotWritten { .. } => {
                (Code::IoError, "journal write failed".to_owned())
            }
            JournalAppendError::DurabilityIndeterminate { .. } | JournalAppendError::Poisoned => (
                Code::RecoveryRequired,
                "journal durability indeterminate".to_owned(),
            ),
        },
        CoordinatorError::RecoveryRequired { operation_id, .. } => (
            Code::RecoveryRequired,
            format!("operation {operation_id} requires recovery"),
        ),
        CoordinatorError::PendingAuthorization { .. } => {
            (Code::PendingAuthorization, error.to_string())
        }
        CoordinatorError::NotPendingAuthorization { .. } => {
            (Code::InvalidRequest, error.to_string())
        }
        CoordinatorError::UnknownOperation => (Code::UnknownOperation, error.to_string()),
        CoordinatorError::PrincipalMismatch(_) => (Code::AuthenticationFailed, error.to_string()),
    };
    HelperError::new(code, &message)
}

/// Map a custody refusal or failure to its wire code. The message names
/// the class; native detail stays in the privileged log.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[must_use]
pub fn custody_error(error: &CustodyServiceError) -> HelperError {
    use HelperErrorCode as Code;
    let code = match error {
        CustodyServiceError::Files(_) => Code::IoError,
        CustodyServiceError::Evidence(_)
        | CustodyServiceError::Enrollment(_)
        | CustodyServiceError::OwnerCapacity => Code::Conflict,
        CustodyServiceError::Encoding(_)
        | CustodyServiceError::Authority(_)
        | CustodyServiceError::Entropy => Code::Internal,
        CustodyServiceError::WrongInstallation => Code::InvalidRequest,
        CustodyServiceError::NotEnrolled { .. } => Code::PreconditionUnmet,
        CustodyServiceError::ForeignPrincipal => Code::AuthorizationDenied,
        CustodyServiceError::Authorization(authorization) => refusal_code(authorization.refusal),
        CustodyServiceError::Capacity => Code::MutationBusy,
        CustodyServiceError::Poisoned => Code::RecoveryRequired,
    };
    let message = match error {
        CustodyServiceError::Files(_) => "audit custody's files failed".to_owned(),
        CustodyServiceError::Evidence(_) => {
            "the checkpoint is not the retained one's successor, or its attestation does not verify"
                .to_owned()
        }
        CustodyServiceError::Authorization(_) => {
            "authorization did not establish the audit enrollment right".to_owned()
        }
        other => other.to_string(),
    };
    HelperError::new(code, &message)
}

/// Map a lease custody refusal or failure to its wire code: each class
/// names what the client does next. The message names the class; native
/// detail stays in the privileged log.
#[cfg(target_os = "linux")]
#[must_use]
pub fn lease_error(error: &LeaseCustodyError) -> HelperError {
    use HelperErrorCode as Code;
    let code = match error {
        LeaseCustodyError::Files(_)
        | LeaseCustodyError::Hold(_)
        | LeaseCustodyError::Membership(_) => Code::IoError,
        LeaseCustodyError::Encoding(_)
        | LeaseCustodyError::Bound { .. }
        | LeaseCustodyError::Entropy(_)
        | LeaseCustodyError::Clock
        | LeaseCustodyError::LockPoisoned
        | LeaseCustodyError::UnattestedHolder => Code::Internal,
        LeaseCustodyError::Indeterminate | LeaseCustodyError::MembershipRetention { .. } => {
            Code::RecoveryRequired
        }
        LeaseCustodyError::UnknownLease | LeaseCustodyError::ReferenceMismatch => {
            Code::InvalidRequest
        }
        LeaseCustodyError::LeaseExists
        | LeaseCustodyError::BootMismatch(_)
        | LeaseCustodyError::EarlierBoot
        | LeaseCustodyError::NotPending
        | LeaseCustodyError::TransitionConflict => Code::Conflict,
        LeaseCustodyError::ForeignPrincipal(_) => Code::AuthorizationDenied,
        LeaseCustodyError::CredentialRefused => Code::AuthorizationInvalid,
        LeaseCustodyError::Expired => Code::AuthorizationExpired,
        LeaseCustodyError::Authorization(authorization) => refusal_code(authorization.refusal),
    };
    let message = match error {
        LeaseCustodyError::Files(_) => "lease custody's files failed".to_owned(),
        LeaseCustodyError::Membership(_) | LeaseCustodyError::MembershipRetention { .. } => {
            "native membership was not established".to_owned()
        }
        LeaseCustodyError::Authorization(_) => {
            "authorization did not establish the required authority".to_owned()
        }
        other => other.to_string(),
    };
    HelperError::new(code, &message)
}

/// Map a service refusal or failure to its wire code: each class names
/// what the asker does next. `CAPABILITY_UNAVAILABLE` and
/// `PRECONDITION_UNMET` are the helper not serving this account or this
/// daemon, which runs under the user's service manager then; every other
/// code is a service the helper serves and did not run. The message names
/// the class; native detail stays in the privileged log.
#[cfg(target_os = "linux")]
#[must_use]
pub fn service_error(error: &ServiceError) -> HelperError {
    use HelperErrorCode as Code;
    let code = match error {
        ServiceError::Authorization(authorization) => refusal_code(authorization.refusal),
        ServiceError::Peer(_) => Code::AuthenticationFailed,
        ServiceError::Root
        | ServiceError::NoAccount { .. }
        | ServiceError::NotInstalled { .. }
        | ServiceError::NotRunning { .. } => Code::PreconditionUnmet,
        ServiceError::Account(_) | ServiceError::Executable(_) | ServiceError::Location { .. } => {
            Code::Internal
        }
        ServiceError::Unit { .. } | ServiceError::Hold(_) => Code::IoError,
    };
    let message = match error {
        ServiceError::Authorization(_) => {
            "authorization did not establish the service right".to_owned()
        }
        // The unit and the command that shows the cause: the manager's own
        // account of it is in the unit's journal and in the helper's.
        ServiceError::Unit { unit, .. } => format!(
            "The system service manager did not complete the job of {unit}. Run `journalctl \
             -u {unit} -u {}` for the cause.",
            sesame_types::v1::LINUX_HELPER_SERVICE_UNIT
        ),
        ServiceError::Account(_) => "the account database was not read".to_owned(),
        other => other.to_string(),
    };
    HelperError::new(code, &message)
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
