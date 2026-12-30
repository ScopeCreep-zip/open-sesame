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
//! 5. borrows the operation with the session's principal for the duration
//!    of dispatch; only the correlation identifier enters the response;
//! 6. encodes a bounded response.
//!
//! A connection unable to carry a correlated refusal closes before dispatch. Closing a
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
use super::leases::{LeaseCustodyError, Watch};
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
    ClientHello, HelperError, HelperErrorCode, HelperHello, HelperOperation, HelperRequest,
    HelperResponse, HelperResult, InspectRequest, InspectResponse, MAX_MESSAGE_SIZE, Message,
    PROTOCOL_VERSION, PrepareRequest, PrepareResponse, RecoveryAuthorizedResponse, StatusRequest,
    StatusResponse, VerifyRequest, VerifyResponse,
};
use sesame_types::v1::exact::driver::{Governance, Scope};
use sesame_types::v1::{
    GuardedRecord, HelperCapabilities, HelperCapability, HelperMeasured, HelperProtections,
};
use std::os::fd::OwnedFd;

use super::authentication::context::AuthenticatedClient;
use super::transport::frame::AuthenticatedFrame;
use sesame_storage_backend::v1::StorageBackend;
use sesame_storage_engine::v1::authentication::AuthorizationRefusal;
use sesame_storage_engine::v1::coordinator::{Coordinator, CoordinatorError};
use sesame_storage_engine::v1::plan_store::PlanStoreError;
use sesame_storage_engine::v1::traits::JournalAppendError;

/// Operations implemented by the installed reconciliation service.
fn reconciliation() -> HelperCapabilities {
    HelperCapabilities::of(&[
        HelperCapability::Inspect,
        HelperCapability::Plan,
        HelperCapability::Apply,
        HelperCapability::Verify,
        HelperCapability::Status,
        HelperCapability::Cancel,
        HelperCapability::AuthorizeRecovery,
    ])
}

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
        request: &AttachRequest,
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
        request: &RunServiceRequest,
    ) -> Result<(RunServiceResponse, OwnedFd), HelperError>;

    /// # Errors
    /// Rejects authorization, or a service that does not run or did not
    /// reload.
    fn reload(
        &self,
        client: &AuthenticatedClient,
        request: &ReloadServiceRequest,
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
        request: &InspectRequest,
    ) -> Result<InspectResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn prepare(
        &self,
        client: &AuthenticatedClient,
        request: &PrepareRequest,
    ) -> Result<PrepareResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn apply(
        &self,
        client: &AuthenticatedClient,
        request: &ApplyRequest,
    ) -> Result<ApplyResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn status(
        &self,
        client: &AuthenticatedClient,
        request: &StatusRequest,
    ) -> Result<StatusResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn verify(
        &self,
        client: &AuthenticatedClient,
        request: &VerifyRequest,
    ) -> Result<VerifyResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn cancel(
        &self,
        client: &AuthenticatedClient,
        request: &CancelRequest,
    ) -> Result<CancelResponse, CoordinatorError>;
    /// # Errors
    ///
    /// Coordinator failure.
    fn authorize_recovery(
        &self,
        client: &AuthenticatedClient,
        request: &AuthorizeRecoveryRequest,
    ) -> Result<RecoveryAuthorizedResponse, CoordinatorError>;
}

/// Each request destructured into the engine's values: the engine names
/// no protocol message.
impl<B: StorageBackend> WorkspaceHelperService for Coordinator<B> {
    fn inspect(
        &self,
        _client: &AuthenticatedClient,
        request: &InspectRequest,
    ) -> Result<InspectResponse, CoordinatorError> {
        Coordinator::inspect(self, &request.spec).map(|state| InspectResponse { state })
    }

    fn prepare(
        &self,
        client: &AuthenticatedClient,
        request: &PrepareRequest,
    ) -> Result<PrepareResponse, CoordinatorError> {
        Coordinator::prepare(self, client, &request.spec).map(|plan| PrepareResponse { plan })
    }

    fn apply(
        &self,
        client: &AuthenticatedClient,
        request: &ApplyRequest,
    ) -> Result<ApplyResponse, CoordinatorError> {
        let ApplyRequest {
            plan_id,
            token,
            authorization,
        } = request;
        Coordinator::apply(self, client, plan_id, token, authorization)
            .map(|outcome| ApplyResponse { outcome })
    }

    fn status(
        &self,
        client: &AuthenticatedClient,
        request: &StatusRequest,
    ) -> Result<StatusResponse, CoordinatorError> {
        Coordinator::status(self, client, request.operation_id)
            .map(|status| StatusResponse { status })
    }

    fn verify(
        &self,
        client: &AuthenticatedClient,
        request: &VerifyRequest,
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
        request: &CancelRequest,
    ) -> Result<CancelResponse, CoordinatorError> {
        let CancelRequest { plan_id, token } = request;
        Coordinator::cancel(self, client, plan_id, token)
            .map(|()| CancelResponse { plan_id: *plan_id })
    }

    fn authorize_recovery(
        &self,
        client: &AuthenticatedClient,
        request: &AuthorizeRecoveryRequest,
    ) -> Result<RecoveryAuthorizedResponse, CoordinatorError> {
        let AuthorizeRecoveryRequest {
            operation_id,
            authorization,
        } = request;
        Coordinator::authorize_recovery(self, client, *operation_id, authorization).map(|outcome| {
            RecoveryAuthorizedResponse {
                operation_id: *operation_id,
                outcome,
            }
        })
    }
}

// ============================================================================
// Session
// ============================================================================

enum Negotiation {
    Pending,
    Negotiated(HelperCapabilities),
}

/// One admitted connection.
pub struct Session {
    owner: Arc<Governance>,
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
    unenforced: HelperProtections,
    /// What the transport measures of itself, read at the hello.
    measures: Option<Measures>,
}

/// What a transport measures of its listener and of its use of the
/// system's service manager, read when a hello states it.
pub type Measures = Arc<dyn Fn() -> HelperMeasured + Send + Sync>;

/// One reply record, and the hold it carries when it issues a lease.
pub struct Reply {
    pub record: GuardedRecord,
    pub hold: Option<OwnedFd>,
}

#[derive(Debug, thiserror::Error)]
#[error("connection cannot carry a correlated refusal")]
pub struct ReplyUnavailable;

/// A refusal is ready before the operation can run. The exclusive borrow
/// keeps the principal, negotiation state and reply capacity fixed.
struct Reserved<'a> {
    session: &'a mut Session,
    operation: &'a HelperOperation,
    response: HelperResponse,
    refusal: GuardedRecord,
}

impl Reserved<'_> {
    fn dispatch(self) -> Reply {
        let Self {
            session,
            operation,
            mut response,
            refusal,
        } = self;
        let (result, hold) = session.respond(operation);
        response.result = result;
        if response.result.descriptors() == usize::from(hold.is_some())
            && let Ok(record) = response.encode(&session.reply_scope())
        {
            if let HelperResult::Negotiated(hello) = &response.result {
                session.negotiation = Negotiation::Negotiated(hello.capabilities);
            }
            return Reply { record, hold };
        }
        Reply {
            record: refusal,
            hold: None,
        }
    }
}

impl Session {
    /// Create a session for an already-admitted peer.
    #[must_use]
    pub fn new(
        owner: Arc<Governance>,
        service: Arc<dyn WorkspaceHelperService>,
        client: AuthenticatedClient,
    ) -> Self {
        Self {
            owner,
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
            unenforced: HelperProtections::EMPTY,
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
    pub fn with_unenforced(mut self, unenforced: HelperProtections) -> Self {
        self.unenforced = unenforced;
        self
    }

    /// Bound each reply record to `bytes`, what the connection's transport
    /// carries in one record, and never more than the protocol's largest
    /// record. A reply over the bound is answered as a bounded error.
    #[must_use]
    pub fn with_reply_capacity(mut self, bytes: usize) -> Self {
        self.reply_capacity = bytes.min(self.reply_capacity);
        self
    }

    fn reply_scope(&self) -> Scope<'_, Message<HelperResponse>> {
        self.owner.scope().within_transport(self.reply_capacity)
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

    fn capabilities(&self) -> HelperCapabilities {
        let mut capabilities = reconciliation();
        let mut offer = |capability: HelperCapability| {
            capabilities = capabilities.union(capability.into());
        };
        if self.attachment.is_some() {
            offer(HelperCapability::Attach);
        }
        if self.services.is_some() {
            offer(HelperCapability::Service);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if self.audit_custody.is_some() {
            offer(HelperCapability::AuditCustody);
        }
        #[cfg(target_os = "linux")]
        if self.leases.is_some() {
            offer(HelperCapability::Lease);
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
        matches!(self.negotiation, Negotiation::Negotiated(_))
    }

    /// Handle one authenticated request frame and return exactly one
    /// response frame, with the hold it carries when it issues a lease. A
    /// reply that cannot be encoded within its bound carries no hold: the
    /// hold is closed with it, and its lease ends when the keeper reads so.
    ///
    /// # Errors
    /// Close without dispatch if the connection cannot carry a refusal.
    pub fn handle(&mut self, frame: &AuthenticatedFrame<'_>) -> Result<Reply, ReplyUnavailable> {
        let request = match HelperRequest::decode(&self.owner.scope(), frame.as_bytes()) {
            Ok(request) => request,
            Err(error) => {
                tracing::warn!(class = error.class(), "helper request decoding failed");
                let code = error.request_refusal().ok_or(ReplyUnavailable)?;
                // An unreadable request has no identifier to echo.
                let refusal = HelperResponse::refusal(None, code);
                return Ok(Reply {
                    record: refusal
                        .encode(&self.reply_scope())
                        .map_err(|_| ReplyUnavailable)?,
                    hold: None,
                });
            }
        };
        Ok(self.reserve(&request)?.dispatch())
    }

    fn reserve<'a>(
        &'a mut self,
        request: &'a HelperRequest,
    ) -> Result<Reserved<'a>, ReplyUnavailable> {
        // Keep the actual refusal through dispatch. Escapes contribute to its
        // size, and a failed success encoding must not require another allocation.
        let response = HelperResponse::try_from(request).map_err(|_| ReplyUnavailable)?;
        let refusal = response
            .encode(&self.reply_scope())
            .map_err(|_| ReplyUnavailable)?;
        Ok(Reserved {
            session: self,
            operation: &request.operation,
            response,
            refusal,
        })
    }

    fn respond(&self, operation: &HelperOperation) -> (HelperResult, Option<OwnedFd>) {
        match (&self.negotiation, operation) {
            (Negotiation::Pending, HelperOperation::Negotiate(hello)) => {
                (self.negotiate(hello), None)
            }
            (Negotiation::Pending, _) => (refused(HelperErrorCode::NotNegotiated), None),
            (Negotiation::Negotiated(offered), operation) => self.dispatch(operation, *offered),
        }
    }

    fn negotiate(&self, hello: &ClientHello) -> HelperResult {
        if hello.protocol_version != PROTOCOL_VERSION {
            return refused(HelperErrorCode::ProtocolIncompatible);
        }
        // This build's version is a package version, which the rule admits.
        let Ok(offering) = HelperHello::offering(self.helper_version, self.capabilities()) else {
            return refused(HelperErrorCode::Internal);
        };
        HelperResult::Negotiated(HelperHello {
            unenforced: self.unenforced,
            measured: self.measures.as_ref().map(|measures| measures()),
            ..offering
        })
    }

    fn dispatch(
        &self,
        operation: &HelperOperation,
        offered: HelperCapabilities,
    ) -> (HelperResult, Option<OwnedFd>) {
        if let Some(capability) = operation.required_capability()
            && !offered.contains(capability)
        {
            return (unavailable(), None);
        }
        let client = &self.client;
        let service = self.service.as_ref();
        let coordinated = match operation {
            HelperOperation::Negotiate(_) => {
                return (refused(HelperErrorCode::InvalidRequest), None);
            }
            HelperOperation::IssueLease(request) => return self.issue_lease(request),
            HelperOperation::ListLeases(_) => return (self.list_leases(), None),
            HelperOperation::Attach(request) => {
                let result = match &self.attachment {
                    Some(authority) => authority
                        .attach(client, request)
                        .map_or_else(HelperResult::Error, HelperResult::Attached),
                    None => unavailable(),
                };
                return (result, None);
            }
            HelperOperation::AuditCustody(request) => return (self.audit_custody(request), None),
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
                    None => (unavailable(), None),
                };
            }
            HelperOperation::ReloadService(request) => {
                let result = self.services.as_deref().map_or_else(unavailable, |runner| {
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
            let answer = helper_error(&error);
            if !matches!(error, CoordinatorError::RecoveryRequired { .. }) {
                tracing::warn!(
                    identity = %client.audit(),
                    code = %answer.code,
                    errno = sesame_types::v1::PrivateCause::errno(&error),
                    "request failed"
                );
            }
            HelperResult::Error(answer)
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
            return (unavailable(), None);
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
        if let Err(error) = keeper.keep(Watch::hold(lease, issued.watch)) {
            // No writer was handed out. Close the only writer before
            // recording the last close, even when registration failed.
            tracing::error!(lease = %lease.lease_id, %error, "lease issued with no keeper; not handed out");
            drop(issued.hold);
            if let Err(failure) = keeper.custody().hold_ended(lease) {
                tracing::error!(lease = %lease.lease_id, %failure, "unissued hold cleanup failed");
                return (HelperResult::Error(lease_error(&failure)), None);
            }
            return (HelperResult::Error(lease_error(&error)), None);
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
        (unavailable(), None)
    }

    #[cfg(target_os = "linux")]
    fn list_leases(&self) -> HelperResult {
        let Some(keeper) = &self.leases else {
            return unavailable();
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
        unavailable()
    }

    /// Custody of the asker's audit history, by the uid its admission
    /// retained.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn audit_custody(
        &self,
        request: &sesame_storage_protocol::v1::AuditCustodyRequest,
    ) -> HelperResult {
        let Some(custody) = &self.audit_custody else {
            return unavailable();
        };
        match custody.execute(&self.client, request) {
            Ok(result) => HelperResult::AuditCustody(result),
            Err(error) => HelperResult::Error(handle_custody_failure(&self.client, &error)),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn handle_custody_failure(
    client: &AuthenticatedClient,
    error: &CustodyServiceError,
) -> HelperError {
    let answer = custody_error(error);
    // A stored record that does not decode states its class and no more.
    if let Some(class) = sesame_types::v1::PrivateCause::decode_class(error) {
        tracing::error!(identity = %client.audit(), %class, "audit custody record decoding failed");
    } else if answer.code == HelperErrorCode::PreconditionUnmet {
        tracing::info!(identity = %client.audit(), "audit custody holds no such history");
    } else {
        tracing::warn!(identity = %client.audit(), code = ?answer.code, "audit custody request refused");
    }
    answer
}

fn refused(code: HelperErrorCode) -> HelperResult {
    HelperResult::Error(HelperError { code })
}

fn unavailable() -> HelperResult {
    refused(HelperErrorCode::CapabilityUnavailable)
}

#[cfg(test)]
mod reply_capacity_tests {
    use super::*;

    use sesame_types::v1::exact::identifier::Identifier;

    fn refusal(id: &str, code: HelperErrorCode) -> HelperResponse {
        HelperResponse::refusal(Some(Identifier::new(id).unwrap()), code)
    }

    #[test]
    fn published_bytes_retain_the_wipe_guard() {
        let response = refusal("r", HelperErrorCode::Internal);
        let record = response.encode(&Governance::start().scope()).unwrap();
        let _: GuardedRecord = record;
    }

    #[test]
    fn exact_fit_is_whole_and_one_byte_short_publishes_nothing() {
        let response = refusal(&"r".repeat(100), HelperErrorCode::InvalidRequest);
        // `{0: h'72' x 100, 1: [14, {0: 20}]}`.
        let whole = [
            &[0xa2, 0x00, 0x58, 0x64][..],
            &[b'r'; 100],
            &[0x01, 0x82, 0x0e, 0xa1, 0x00, 0x14],
        ]
        .concat();
        let owner = Governance::start();
        let scope = owner.scope::<Message<HelperResponse>>();
        assert_eq!(
            response
                .encode(&scope.within_transport(whole.len()))
                .unwrap()
                .as_ref(),
            whole
        );
        assert!(
            response
                .encode(&scope.within_transport(whole.len() - 1))
                .is_err()
        );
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

/// Map a coordinator error to a stable wire code without formatting native detail.
#[must_use]
pub fn helper_error(error: &CoordinatorError) -> HelperError {
    use HelperErrorCode as Code;
    let code = match error {
        CoordinatorError::Backend { .. } => Code::IoError,
        CoordinatorError::Conflict { .. } => Code::Conflict,
        CoordinatorError::PlanStore(plan) => match plan {
            PlanStoreError::Storage(_)
            | PlanStoreError::Entropy(_)
            | PlanStoreError::Clock
            | PlanStoreError::TokenCollision
            | PlanStoreError::PlanIdCollision
            | PlanStoreError::Poisoned => Code::Internal,
            PlanStoreError::UnknownPlan
            | PlanStoreError::InvalidToken
            | PlanStoreError::PrincipalMismatch(_)
            | PlanStoreError::AlreadyConsumed
            | PlanStoreError::Cancelled
            | PlanStoreError::Expired
            | PlanStoreError::InvalidTransition { .. } => Code::StalePlan,
            PlanStoreError::AlreadyReserved => Code::MutationBusy,
        },
        CoordinatorError::Authorization(authorization) => refusal_code(authorization.refusal),
        CoordinatorError::AuthorizationClassificationDrift { .. }
        | CoordinatorError::ExpiredAfterAuthorization
        | CoordinatorError::EvidenceDrift
        | CoordinatorError::EffectDrift
        | CoordinatorError::EffectSemanticDrift
        | CoordinatorError::StorageIdentityChanged => Code::StalePlan,
        CoordinatorError::MutationBusy => Code::MutationBusy,
        CoordinatorError::MutationLockPoisoned
        | CoordinatorError::OutcomeStorage(_)
        | CoordinatorError::RecoveryRequired { .. } => Code::RecoveryRequired,
        CoordinatorError::Digest => Code::Internal,
        CoordinatorError::Journal(journal) => match journal {
            JournalAppendError::Rejected { .. } => Code::Internal,
            JournalAppendError::NotWritten { .. } => Code::IoError,
            JournalAppendError::DurabilityIndeterminate { .. } | JournalAppendError::Poisoned => {
                Code::RecoveryRequired
            }
        },
        CoordinatorError::PendingAuthorization { .. } => Code::PendingAuthorization,
        CoordinatorError::NotPendingAuthorization { .. } => Code::InvalidRequest,
        CoordinatorError::UnknownOperation => Code::UnknownOperation,
        CoordinatorError::PrincipalMismatch(_) => Code::AuthenticationFailed,
    };
    HelperError { code }
}

/// Only an unenrolled installation permits the client to begin enrollment.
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
        | CustodyServiceError::RuntimeContext
        | CustodyServiceError::Storage(_)
        | CustodyServiceError::Authority(_)
        | CustodyServiceError::Entropy => Code::Internal,
        CustodyServiceError::WrongInstallation => Code::InvalidRequest,
        CustodyServiceError::NotEnrolled { .. } => Code::PreconditionUnmet,
        CustodyServiceError::ForeignPrincipal => Code::AuthorizationDenied,
        CustodyServiceError::Authorization(authorization) => refusal_code(authorization.refusal),
        CustodyServiceError::Capacity => Code::MutationBusy,
        CustodyServiceError::Poisoned => Code::RecoveryRequired,
    };
    HelperError { code }
}

/// Map a lease custody refusal or failure to its wire code: each class
/// names what the client does next.
#[cfg(target_os = "linux")]
#[must_use]
pub fn lease_error(error: &LeaseCustodyError) -> HelperError {
    use HelperErrorCode as Code;
    let code = match error {
        LeaseCustodyError::Files(_)
        | LeaseCustodyError::Hold(_)
        | LeaseCustodyError::Membership(_) => Code::IoError,
        LeaseCustodyError::Encoding(_)
        | LeaseCustodyError::Storage(_)
        | LeaseCustodyError::Output(_)
        | LeaseCustodyError::Entropy(_)
        | LeaseCustodyError::Clock
        | LeaseCustodyError::LockPoisoned
        | LeaseCustodyError::UnattestedHolder => Code::Internal,
        LeaseCustodyError::Invalid(_)
        | LeaseCustodyError::Indeterminate
        | LeaseCustodyError::UnexpectedScope
        | LeaseCustodyError::KeeperStopped
        | LeaseCustodyError::MembershipRetention { .. } => Code::RecoveryRequired,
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
    HelperError { code }
}

/// Map a service refusal or failure to its wire code: each class names
/// what the asker does next. `CAPABILITY_UNAVAILABLE` and
/// `PRECONDITION_UNMET` are the helper not serving this account or this
/// daemon, which runs under the user's service manager then; every other
/// code is a service the helper serves and did not run.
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
    HelperError { code }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
