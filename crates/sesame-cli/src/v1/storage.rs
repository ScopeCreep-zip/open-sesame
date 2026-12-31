//! The command line's client of the privileged storage helper.
//!
//! One typed client for every platform. A platform supplies:
//!
//! - a [`Connector`] and its [`BlockingExchange`]: one authenticated,
//!   record-preserving request/reply exchange with the helper (Linux
//!   `SOCK_SEQPACKET`, macOS public libxpc);
//! - a [`ProofSource`]: what a request brings to authorize the operation
//!   the helper derived from its plan, and what it brings when asked
//!   again after the platform's authority answered that it needs the user
//!   (Linux: polkit, through a text authentication agent; macOS:
//!   Authorization Services, which asks before the request is sent).
//!
//! The protocol states how a call is encoded, bounded, correlated and
//! paired (`sesame_storage_protocol::v1::HelperRpc::call_async`). The helper owns which
//! principal a prepared plan is bound to (its plan store); the client
//! owns the capabilities it requires and the legality of each state the
//! helper reports. It never selects an authorization right and never
//! mutates storage itself.
//!
//! An apply or a recovery authorization is asked first with what needs no
//! interaction. Only when the helper answers that the platform's
//! authority needs the user (`AuthorizationRequired`) is it asked once
//! more, with what lets the authority ask: polkit's `pkexec` makes the
//! same two steps (`src/programs/pkexec.c`, `try_again`), so no agent runs
//! when the authority decides without the user. A refused authorization
//! releases the helper's reservation and the plan stays usable
//! (`sesame_storage_engine::v1::coordinator`, its reservation table).

use std::collections::HashMap;

use dcbor::{TryClone, TryReserveError};
use sesame_storage_protocol::v1::{
    self as protocol, ApplyRequest, AuditCustodyRequest, AuthorizeRecoveryRequest,
    BlockingExchange, CallError, CancelRequest, CustodyOperation, CustodyResult, HelperCall,
    HelperHello, InspectRequest, PrepareRequest, Reply, StatusRequest, VerifyRequest,
};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::error::{TransportErrorKind, WorkspaceStorageError};
use sesame_storage_types::v1::operation::{OperationState, legal_transition};
use sesame_storage_types::v1::plan::{AuthorizedPlan, OperationId};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, AuthorizationRight, GuardedRecord, HelperCapabilities,
    HelperCapability,
};

/// Opens a new authenticated transport.
pub(crate) trait Connector: Send + Sync + 'static {
    type Transport: BlockingExchange<Error = WorkspaceStorageError>;

    fn timeout(&self) -> std::time::Duration {
        sesame_types::v1::HELPER_EXCHANGE_TIMEOUT
    }

    /// # Errors
    ///
    /// The helper endpoint is unavailable or fails admission.
    fn connect(&self) -> Result<Self::Transport, WorkspaceStorageError>;
}

/// What a request brings to authorize its operation, held through the one
/// helper call it is for.
pub(crate) trait HeldProof {
    /// The evidence the request carries.
    fn evidence(&self) -> AuthorizationEvidence;

    /// Let go of what was acquired.
    ///
    /// # Errors
    ///
    /// The platform's cleanup failed.
    fn release(self) -> Result<(), WorkspaceStorageError>;
}

/// Obtains the evidence for the right an operation is asked under: the
/// right the helper derived (a plan's `AuthorizationRequirement::right`),
/// or the one an operation of the client's states (audit enrollment);
/// `None` when the operation requires none.
pub(crate) trait ProofSource: Send + Sync + 'static {
    type Proof: HeldProof;

    /// The evidence of a first ask.
    ///
    /// # Errors
    ///
    /// The platform refused, or the user cancelled.
    fn acquire(
        &self,
        right: Option<AuthorizationRight>,
    ) -> Result<Self::Proof, WorkspaceStorageError>;

    /// The evidence of a second ask, after the helper answered that the
    /// platform's authority needs the user; `None` when nothing more can
    /// be brought.
    ///
    /// # Errors
    ///
    /// What lets the authority ask could not be set up.
    fn escalate(
        &self,
        right: Option<AuthorizationRight>,
    ) -> Result<Option<Self::Proof>, WorkspaceStorageError>;
}

/// The capabilities that gate the operations this client sends: one for
/// each of its operations.
fn required() -> HelperCapabilities {
    HelperCapabilities::of(&[
        HelperCapability::Inspect,
        HelperCapability::Plan,
        HelperCapability::Apply,
        HelperCapability::Verify,
        HelperCapability::Status,
        HelperCapability::Cancel,
        HelperCapability::AuthorizeRecovery,
        HelperCapability::AuditCustody,
    ])
}

// Only the inner result can contain a correlated refusal of this operation.
type OperationReply<T> =
    Result<Result<T, protocol::AsyncCallError<WorkspaceStorageError>>, WorkspaceStorageError>;

/// The client over any authenticated helper transport.
pub(crate) struct StorageClient<'a, C: Connector, P: ProofSource> {
    owner: &'a Governance,
    connector: std::sync::Arc<C>,
    proofs: std::sync::Arc<P>,
    /// The negotiated connection, with the hello the helper answered it.
    connection: Option<(C::Transport, HelperHello)>,
    /// The last state observed of each operation, for transition legality.
    observed: HashMap<OperationId, OperationState>,
}

impl<'a, C: Connector, P: ProofSource> StorageClient<'a, C, P> {
    pub(crate) fn new(owner: &'a Governance, connector: C, proofs: P) -> Self {
        Self {
            owner,
            connector: std::sync::Arc::new(connector),
            proofs: std::sync::Arc::new(proofs),
            connection: None,
            observed: HashMap::new(),
        }
    }

    /// Take the negotiated channel. Only a completed exchange or a definite
    /// helper refusal can return it to the client.
    async fn negotiated(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<(C::Transport, HelperHello), WorkspaceStorageError> {
        if let Some(channel) = self.connection.take() {
            return Ok(channel);
        }
        let connector = std::sync::Arc::clone(&self.connector);
        let transport = protocol::BlockingIo::connect(
            sesame_storage_tokio::v1::TokioIo::new(deadline, ClientErrors),
            move || connector.connect(),
        )
        .await
        .map_err(|error| match error {
            protocol::ConnectError::Stopped(stop) => {
                async_failure(protocol::AsyncCallError::BeforeSend(stop))
            }
            protocol::ConnectError::Worker(error) | protocol::ConnectError::Open(error) => error,
        })?;
        negotiate(self.owner, transport, deadline).await
    }

    /// The hello the helper answered this client's negotiation with: its
    /// version, what it offers, and the conditions it states of its own
    /// deployment.
    ///
    /// # Errors
    ///
    /// The helper is not reached, or does not serve this client.
    pub(crate) async fn hello(mut self) -> Result<HelperHello, WorkspaceStorageError> {
        let deadline = tokio::time::Instant::now() + self.connector.timeout();
        self.negotiated(deadline).await.map(|(_, hello)| hello)
    }

    /// One typed call on the current connection. A transport failure lets
    /// go of the connection; the next call connects anew.
    async fn call<R: HelperCall>(&mut self, request: R) -> Result<Reply<R>, WorkspaceStorageError> {
        let deadline = tokio::time::Instant::now() + self.connector.timeout();
        self.call_until(deadline, request)
            .await?
            .map_err(async_failure)
    }

    async fn call_until<R: HelperCall>(
        &mut self,
        deadline: tokio::time::Instant,
        request: R,
    ) -> OperationReply<Reply<R>> {
        let (transport, hello) = self.negotiated(deadline).await?;
        let mut channel = Some(transport);
        let result = call_helper(self.owner, &mut channel, deadline, request).await;
        self.connection = channel.map(|transport| (transport, hello));
        Ok(result)
    }

    /// Authorization Services requires destruction on the acquiring thread.
    /// Only the guarded external form crosses to the request. Dropping the
    /// release sender on cancellation also wakes the owner.
    async fn call_under<R: HelperCall>(
        &mut self,
        deadline: Option<tokio::time::Instant>,
        obtain: impl FnOnce(&P) -> Result<Option<P::Proof>, WorkspaceStorageError> + Send + 'static,
        request: impl FnOnce(AuthorizationEvidence) -> Result<R, WorkspaceStorageError>,
    ) -> OperationReply<Reply<R>> {
        let proofs = std::sync::Arc::clone(&self.proofs);
        let (send, evidence) = tokio::sync::oneshot::channel();
        let (release, held) = tokio::sync::oneshot::channel::<()>();
        // A parked proof must leave the blocking pool available for the exchange,
        // including on runtimes configured with a single blocking worker.
        let (finished, worker) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("storage-authorization".into())
            .spawn(move || {
                let result = (move || {
                    if send.is_closed() {
                        return Ok(());
                    }
                    let proof =
                        obtain(&proofs)?.ok_or(WorkspaceStorageError::AuthorizationRequired)?;
                    if send.send(proof.evidence()).is_ok() {
                        let _ = held.blocking_recv();
                    }
                    proof.release()
                })();
                let _ = finished.send(result);
            })
            .map_err(|error| transport_error(TransportErrorKind::Unavailable, error))?;
        let Ok(evidence) = evidence.await else {
            return Err(worker
                .await
                .map_err(|error| transport_error(TransportErrorKind::Interrupted, error))?
                .err()
                .unwrap_or_else(retired));
        };
        let deadline =
            deadline.unwrap_or_else(|| tokio::time::Instant::now() + self.connector.timeout());
        let result = match request(evidence) {
            Ok(request) => self.call_until(deadline, request).await,
            Err(error) => Err(error),
        };
        drop(release);
        if let Err(error) = worker
            .await
            .map_err(|error| transport_error(TransportErrorKind::Interrupted, error))
            .and_then(std::convert::identity)
        {
            tracing::error!(error = %sesame_types::v1::Diagnostic(&error), "the authorization proof was not let go of");
        }
        result
    }

    /// One call asked first under [`ProofSource::acquire`], and once more
    /// under [`ProofSource::escalate`] when the helper answers
    /// `AuthorizationRequired`.
    async fn authorized<R: HelperCall>(
        &mut self,
        deadline: tokio::time::Instant,
        right: Option<AuthorizationRight>,
        request: impl Fn(AuthorizationEvidence) -> Result<R, WorkspaceStorageError>,
    ) -> Result<Reply<R>, WorkspaceStorageError> {
        match self
            .call_under(
                Some(deadline),
                move |source| source.acquire(right).map(Some),
                &request,
            )
            .await?
        {
            Err(protocol::AsyncCallError::Call(CallError::Helper(protocol::HelperError {
                code: protocol::HelperErrorCode::AuthorizationRequired,
            }))) => {
                self.call_under(None, move |source| source.escalate(right), request)
                    .await?
            }
            other => other,
        }
        .map_err(async_failure)
    }

    /// The storage `spec` names, as the helper inspects it: its reply,
    /// which lends the state.
    ///
    /// # Errors
    ///
    /// The helper's refusal or the transport's failure.
    pub(crate) async fn inspect(
        &mut self,
        spec: &WorkspaceStorageSpec,
    ) -> Result<Reply<InspectRequest>, WorkspaceStorageError> {
        self.call(InspectRequest {
            spec: spec.try_clone()?,
        })
        .await
    }

    /// The helper's plan to bring storage to `spec`: its reply, which lends
    /// the plan and holds its token until released.
    ///
    /// # Errors
    ///
    /// The helper's refusal or the transport's failure.
    pub(crate) async fn plan(
        &mut self,
        spec: &WorkspaceStorageSpec,
    ) -> Result<Reply<PrepareRequest>, WorkspaceStorageError> {
        self.call(PrepareRequest {
            spec: spec.try_clone()?,
        })
        .await
    }

    /// Apply an approved plan, its authorization asked as the module
    /// states: the helper's reply, which lends the outcome.
    ///
    /// # Errors
    ///
    /// The platform's authorization refusal; the helper's refusal (a plan
    /// bound to another principal among them) or the transport's failure.
    pub(crate) async fn apply(
        &mut self,
        plan: AuthorizedPlan,
    ) -> Result<Reply<ApplyRequest>, WorkspaceStorageError> {
        let (plan_id, token, requirement) = plan.into_parts();
        self.authorized(
            tokio::time::Instant::now() + self.connector.timeout(),
            requirement.right(),
            // Asked at most twice: each request carries its own copy.
            |authorization| {
                Ok(ApplyRequest {
                    plan_id,
                    token: token.copied(),
                    authorization,
                })
            },
        )
        .await
    }

    /// Cancel an approved plan.
    ///
    /// # Errors
    ///
    /// The helper's refusal, the transport's failure, and an
    /// acknowledgement of another plan.
    pub(crate) async fn cancel(
        &mut self,
        plan: AuthorizedPlan,
    ) -> Result<(), WorkspaceStorageError> {
        let (plan_id, token, _) = plan.into_parts();
        let response = self.call(CancelRequest { plan_id, token }).await?;
        if response.plan_id == plan_id {
            Ok(())
        } else {
            Err(transport_error(
                TransportErrorKind::Mismatch,
                "cancel acknowledged another plan",
            ))
        }
    }

    /// The status of `operation`, held to the state machine: the helper's
    /// reply, which lends it.
    ///
    /// # Errors
    ///
    /// The helper's refusal, the transport's failure, a status of another
    /// operation, or a transition the state machine forbids.
    pub(crate) async fn status(
        &mut self,
        operation: OperationId,
    ) -> Result<Reply<StatusRequest>, WorkspaceStorageError> {
        self.status_until(
            operation,
            tokio::time::Instant::now() + self.connector.timeout(),
        )
        .await
    }

    async fn status_until(
        &mut self,
        operation: OperationId,
        deadline: tokio::time::Instant,
    ) -> Result<Reply<StatusRequest>, WorkspaceStorageError> {
        let reply = self
            .call_until(
                deadline,
                StatusRequest {
                    operation_id: operation,
                },
            )
            .await?
            .map_err(async_failure)?;
        let status = &reply.status;
        if status.operation_id != operation {
            return Err(transport_error(
                TransportErrorKind::Mismatch,
                "status for another operation",
            ));
        }
        observe_state(
            &mut self.observed,
            operation,
            &status.state,
            HashMap::try_reserve,
        )?;
        Ok(reply)
    }

    /// Authorize the recovery of an operation awaiting it: the class the
    /// helper derived from the paused action, read from its status, never
    /// chosen here, asked as the module states.
    ///
    /// # Errors
    ///
    /// As [`Self::status`], an operation that awaits no authorization, the
    /// platform's authorization refusal, and an acknowledgement of
    /// another operation.
    pub(crate) async fn authorize_recovery(
        &mut self,
        operation: OperationId,
    ) -> Result<Reply<AuthorizeRecoveryRequest>, WorkspaceStorageError> {
        let deadline = tokio::time::Instant::now() + self.connector.timeout();
        let right = {
            let reply = self.status_until(operation, deadline).await?;
            let status = &reply.status;
            if !matches!(status.state, OperationState::PendingAuthorization { .. }) {
                return Err(WorkspaceStorageError::NotPendingAuthorization {
                    operation_id: operation,
                });
            }
            status.authorization.right()
        };
        let response = self
            .authorized(deadline, right, |authorization| {
                Ok(AuthorizeRecoveryRequest {
                    operation_id: operation,
                    authorization,
                })
            })
            .await?;
        if response.operation_id != operation {
            return Err(transport_error(
                TransportErrorKind::Mismatch,
                "recovery acknowledged another operation",
            ));
        }
        Ok(response)
    }

    /// The storage `operation` left, freshly inspected, with whether its
    /// postconditions hold and the interruption still owed: the helper's
    /// verification as it answered it.
    ///
    /// # Errors
    ///
    /// The helper's refusal or the transport's failure.
    pub(crate) async fn verify(
        &mut self,
        operation: OperationId,
    ) -> Result<Reply<VerifyRequest>, WorkspaceStorageError> {
        self.call(VerifyRequest {
            operation_id: operation,
        })
        .await
    }

    /// Enroll `genesis`'s audit history in the helper's custody, with
    /// `initial` as the first checkpoint the custodian holds, under the
    /// audit enrollment right asked as the module states. The owner is the
    /// one the helper admitted this connection as; nothing here names it.
    /// The trust is read back through the custody's own retained history
    /// (`sesame_profile::v1::audit::remote::RemoteCustody`), which verifies
    /// it.
    ///
    /// # Errors
    ///
    /// The platform's authorization refusal; the helper's refusal (an
    /// enrollment of another genesis held for the installation among them)
    /// or the transport's failure; an answer of another genesis.
    pub(crate) async fn enroll_audit(
        &mut self,
        deadline: tokio::time::Instant,
        genesis: &AuditGenesis,
        initial: &AuditCheckpoint,
    ) -> Result<(), WorkspaceStorageError> {
        let answer = self
            .authorized(
                deadline,
                Some(AuthorizationRight::AuditEnrollment),
                |authorization| {
                    Ok(AuditCustodyRequest {
                        installation_id: genesis.installation_id,
                        operation: CustodyOperation::Enroll {
                            genesis: *genesis,
                            initial: *initial,
                            authorization,
                        },
                    })
                },
            )
            .await?;
        match *answer {
            CustodyResult::Retained { genesis: held, .. } if held == *genesis => Ok(()),
            CustodyResult::Retained { .. } => Err(transport_error(
                TransportErrorKind::Mismatch,
                "an audit enrollment answered with another genesis than the one enrolled",
            )),
            CustodyResult::Acknowledged(_) | CustodyResult::Sealed { .. } => Err(transport_error(
                TransportErrorKind::Mismatch,
                "an audit enrollment answered with something other than what is retained",
            )),
        }
    }
}

/// Publish a new observation only after both the state and its slot are held.
fn observe_state(
    observed: &mut HashMap<OperationId, OperationState>,
    operation: OperationId,
    next: &OperationState,
    reserve: impl FnOnce(
        &mut HashMap<OperationId, OperationState>,
        usize,
    ) -> Result<(), TryReserveError>,
) -> Result<(), WorkspaceStorageError> {
    let previous = observed.get(&operation);
    if let Some(state) = previous {
        if state == next {
            return Ok(());
        }
        if !legal_transition(Some(state), next) {
            return Err(WorkspaceStorageError::IllegalStateTransition {
                operation_id: operation,
                from: Some(state.try_clone()?),
                to: next.try_clone()?,
            });
        }
    }
    let additional = usize::from(previous.is_none());
    let retained = next.try_clone()?;
    reserve(observed, additional)?;
    observed.insert(operation, retained);
    Ok(())
}

/// A transport failure of `kind`.
fn transport_error(
    kind: TransportErrorKind,
    cause: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> WorkspaceStorageError {
    WorkspaceStorageError::Transport {
        kind,
        cause: cause.into(),
    }
}

fn worker_failure(error: tokio::task::JoinError) -> WorkspaceStorageError {
    transport_error(TransportErrorKind::Interrupted, error)
}

fn retired() -> WorkspaceStorageError {
    transport_error(TransportErrorKind::Interrupted, "helper channel retired")
}

async fn negotiate<T: BlockingExchange<Error = WorkspaceStorageError>>(
    owner: &Governance,
    transport: T,
    deadline: tokio::time::Instant,
) -> Result<(T, HelperHello), WorkspaceStorageError> {
    let rpc = transport.rpc(owner);
    let mut channel = Some(transport);
    let hello = rpc
        .negotiate_blocking(
            sesame_storage_tokio::v1::TokioIo::new(deadline, ClientErrors),
            &mut channel,
            &uuid::Uuid::now_v7().to_string(),
            env!("CARGO_PKG_VERSION"),
            required(),
        )
        .await
        .map_err(|error| match error {
            protocol::NegotiationFailure::Call(error) => async_failure(error),
            protocol::NegotiationFailure::Incompatible(error) => {
                WorkspaceStorageError::ProtocolIncompatible(Box::new(error))
            }
        })?;
    // A hello is public and outlives its reply with the connection it was
    // answered on.
    Ok((channel.ok_or_else(retired)?, HelperHello::clone(&hello)))
}

#[derive(Clone, Copy)]
struct ClientErrors;

impl sesame_storage_tokio::v1::ExchangeErrors<WorkspaceStorageError> for ClientErrors {
    fn retired(self) -> WorkspaceStorageError {
        retired()
    }
    fn worker(self, error: tokio::task::JoinError) -> WorkspaceStorageError {
        worker_failure(error)
    }
}

async fn call_helper<T: BlockingExchange<Error = WorkspaceStorageError>, R: HelperCall>(
    owner: &Governance,
    channel: &mut Option<T>,
    deadline: tokio::time::Instant,
    request: R,
) -> Result<Reply<R>, protocol::AsyncCallError<WorkspaceStorageError>> {
    let scope = channel
        .as_ref()
        .ok_or_else(|| CallError::Exchange(retired()))?
        .rpc(owner);
    let request_id = uuid::Uuid::now_v7().to_string();
    scope
        .call_blocking(
            sesame_storage_tokio::v1::TokioIo::new(deadline, ClientErrors),
            channel,
            &request_id,
            request,
        )
        .await
}

fn async_failure(error: protocol::AsyncCallError<WorkspaceStorageError>) -> WorkspaceStorageError {
    use protocol::AsyncCallError;
    use sesame_types::v1::exact::driver::Stopped;
    match error {
        AsyncCallError::Call(call) => call_failure(call),
        AsyncCallError::BeforeSend(stop) | AsyncCallError::AfterSend(stop) => {
            let kind = match stop {
                Stopped::Deadline => TransportErrorKind::Timeout,
                Stopped::Refused => TransportErrorKind::Unavailable,
            };
            transport_error(kind, error)
        }
    }
}

/// A call's failure as the storage client's.
fn call_failure(error: CallError<WorkspaceStorageError>) -> WorkspaceStorageError {
    match error {
        CallError::Exchange(transport) => transport,
        CallError::Helper(refusal) => WorkspaceStorageError::from(refusal),
        CallError::Uncorrelated | CallError::Unexpected(_) => {
            transport_error(TransportErrorKind::Mismatch, error)
        }
        CallError::Framing(_) | CallError::RequestTooLarge | CallError::ResponseTooLarge => {
            transport_error(TransportErrorKind::Framing, error)
        }
    }
}

// ============================================================================
// Linux: the helper's socket, and polkit through a text authentication agent
// ============================================================================

#[cfg(target_os = "linux")]
pub(crate) use linux::{installed, observer};

#[cfg(target_os = "linux")]
mod linux {
    use std::path::PathBuf;

    use sesame_layout::v1::Layout;
    use sesame_platform_linux::v1::polkit_agent::{self, Agent};
    use sesame_platform_linux::v1::seqpacket::{self, ClientError, Connection};
    use sesame_storage_protocol::v1::MAX_MESSAGE_SIZE;
    use sesame_storage_types::v1::authorization::AuthorizationEvidence;
    use sesame_storage_types::v1::error::{TransportErrorKind, WorkspaceStorageError};
    use sesame_types::v1::{
        AUDIT_CUSTODY_EXCHANGE_TIMEOUT, AuthorizationInteraction, AuthorizationRight,
        HELPER_EXCHANGE_TIMEOUT,
    };

    use super::{
        BlockingExchange, Connector, HeldProof, ProofSource, StorageClient, transport_error,
    };

    /// The client of the installed helper.
    pub(crate) type InstalledClient<'a> = StorageClient<'a, SeqpacketConnector, PolkitProofs>;

    /// The client of the installed helper, reached at the socket `layout`
    /// places, whose listener must be root's; `interaction` states whether
    /// the user may be asked when polkit needs the user.
    pub(crate) fn installed<'a>(
        owner: &'a super::Governance,
        layout: &Layout,
        interaction: AuthorizationInteraction,
    ) -> InstalledClient<'a> {
        StorageClient::new(
            owner,
            SeqpacketConnector::of(layout, HELPER_EXCHANGE_TIMEOUT),
            PolkitProofs { interaction },
        )
    }

    /// The client `sesame status` reads the helper's hello with, at the
    /// socket `layout` places. It asks for nothing the platform
    /// authorizes, so no exchange waits on the user: each is bounded as
    /// custody's non-interactive ones are.
    pub(crate) fn observer<'a>(
        owner: &'a super::Governance,
        layout: &Layout,
    ) -> InstalledClient<'a> {
        StorageClient::new(
            owner,
            SeqpacketConnector::of(layout, AUDIT_CUSTODY_EXCHANGE_TIMEOUT),
            PolkitProofs {
                interaction: AuthorizationInteraction::Refused,
            },
        )
    }

    /// Connector for the systemd-activated helper socket.
    pub(crate) struct SeqpacketConnector {
        /// The helper's socket as the layout places it: the one the audit
        /// log's custody and each daemon's sandbox name. `None` where the
        /// layout places none, which every connection reports.
        path: Option<PathBuf>,
        /// The bound of one send or one receive.
        exchange: std::time::Duration,
    }

    impl SeqpacketConnector {
        fn of(layout: &Layout, exchange: std::time::Duration) -> Self {
            Self {
                path: layout.storage_helper_socket().map(PathBuf::from),
                exchange,
            }
        }
    }

    /// A connected, peer-verified helper socket.
    pub(crate) struct SeqpacketTransport(Connection);

    impl Connector for SeqpacketConnector {
        type Transport = SeqpacketTransport;

        fn timeout(&self) -> std::time::Duration {
            self.exchange
        }

        fn connect(&self) -> Result<Self::Transport, WorkspaceStorageError> {
            let Some(path) = &self.path else {
                return Err(transport_error(
                    TransportErrorKind::Unavailable,
                    "the layout places no storage helper socket",
                ));
            };
            seqpacket::connect_to_root(path, self.exchange, MAX_MESSAGE_SIZE)
                .map(SeqpacketTransport)
                .map_err(storage_error)
        }
    }

    impl BlockingExchange for SeqpacketTransport {
        type Error = WorkspaceStorageError;

        fn send_capacity(&self) -> usize {
            self.0.capacity()
        }

        fn exchange(
            &mut self,
            request: &[u8],
        ) -> Result<super::GuardedRecord, WorkspaceStorageError> {
            self.0.exchange(request).map_err(storage_error)
        }
    }

    /// The connection's failure as the storage client's: its kind decides
    /// whether the client connects anew, reports the helper absent, or
    /// reports the exchange malformed.
    fn storage_error(error: ClientError) -> WorkspaceStorageError {
        let kind = match error {
            ClientError::Unavailable { .. }
            | ClientError::ForeignListener { .. }
            | ClientError::Unbounded { .. } => TransportErrorKind::Unavailable,
            ClientError::OverCapacity { .. }
            | ClientError::Framing { .. }
            | ClientError::Descriptors { .. }
            | ClientError::NotAnAdmission => TransportErrorKind::Framing,
            ClientError::Timeout { .. } | ClientError::NotAdmitted { .. } => {
                TransportErrorKind::Timeout
            }
            ClientError::Interrupted { .. }
            | ClientError::RetiredDeliveryUnknown
            | ClientError::Closed
            | ClientError::ClosedBeforeSend => TransportErrorKind::Interrupted,
        };
        transport_error(kind, error)
    }

    fn authorization_failure(error: polkit_agent::AgentError) -> WorkspaceStorageError {
        WorkspaceStorageError::AuthorizationFailed(Box::new(error))
    }

    /// polkit's evidence: no external form. A first ask refuses
    /// interaction; the second, when the caller allows it, runs a text
    /// agent and allows interaction while the agent is registered.
    pub(crate) struct PolkitProofs {
        interaction: AuthorizationInteraction,
    }

    /// The agent held through one helper call, or none.
    pub(crate) struct HeldAgent(Option<Agent>);

    impl HeldProof for HeldAgent {
        fn evidence(&self) -> AuthorizationEvidence {
            AuthorizationEvidence {
                proof: None,
                interaction: if self.0.is_some() {
                    AuthorizationInteraction::Allowed
                } else {
                    AuthorizationInteraction::Refused
                },
            }
        }

        fn release(self) -> Result<(), WorkspaceStorageError> {
            self.0
                .map_or(Ok(()), |agent| agent.close().map_err(authorization_failure))
        }
    }

    impl ProofSource for PolkitProofs {
        type Proof = HeldAgent;

        fn acquire(
            &self,
            _right: Option<AuthorizationRight>,
        ) -> Result<Self::Proof, WorkspaceStorageError> {
            Ok(HeldAgent(None))
        }

        fn escalate(
            &self,
            right: Option<AuthorizationRight>,
        ) -> Result<Option<Self::Proof>, WorkspaceStorageError> {
            if right.is_none() || self.interaction == AuthorizationInteraction::Refused {
                return Ok(None);
            }
            polkit_agent::open()
                .map(|agent| agent.map(|agent| HeldAgent(Some(agent))))
                .map_err(authorization_failure)
        }
    }

    #[cfg(test)]
    mod tests {
        use std::io;

        use super::*;

        /// The socket's behaviour is tested where it is stated
        /// (`sesame_platform_linux::v1::seqpacket`). What is the client's is
        /// which kind each of its failures is.
        #[test]
        fn each_failure_of_the_connection_is_the_kind_the_client_acts_on() {
            let gone = || io::Error::from(io::ErrorKind::ConnectionReset);
            for (failure, kind) in [
                (
                    ClientError::Unavailable {
                        what: "connecting",
                        cause: gone(),
                    },
                    TransportErrorKind::Unavailable,
                ),
                (
                    ClientError::ForeignListener {
                        actual: 1000,
                        required: 0,
                    },
                    TransportErrorKind::Unavailable,
                ),
                (
                    ClientError::Unbounded { which: "admission" },
                    TransportErrorKind::Unavailable,
                ),
                (
                    ClientError::NotAdmitted {
                        waited: std::time::Duration::from_secs(30),
                    },
                    TransportErrorKind::Timeout,
                ),
                (ClientError::NotAnAdmission, TransportErrorKind::Framing),
                (
                    ClientError::OverCapacity {
                        len: 2,
                        capacity: 1,
                    },
                    TransportErrorKind::Framing,
                ),
                (
                    ClientError::Framing {
                        what: "receiving reply",
                    },
                    TransportErrorKind::Framing,
                ),
                (
                    ClientError::Descriptors {
                        actual: 1,
                        expected: 0,
                    },
                    TransportErrorKind::Framing,
                ),
                (
                    ClientError::Timeout {
                        what: "receiving reply",
                    },
                    TransportErrorKind::Timeout,
                ),
                (
                    ClientError::Interrupted {
                        what: "sending request",
                        cause: gone(),
                    },
                    TransportErrorKind::Interrupted,
                ),
                (ClientError::Closed, TransportErrorKind::Interrupted),
                (
                    ClientError::RetiredDeliveryUnknown,
                    TransportErrorKind::Interrupted,
                ),
                (
                    ClientError::ClosedBeforeSend,
                    TransportErrorKind::Interrupted,
                ),
            ] {
                let said = failure.to_string();
                let native = matches!(
                    failure,
                    ClientError::Unavailable { .. } | ClientError::Interrupted { .. }
                );
                match storage_error(failure) {
                    WorkspaceStorageError::Transport { kind: told, cause } => {
                        assert_eq!(told, kind, "{said}");
                        assert!(cause.is::<ClientError>());
                        if native {
                            let source =
                                cause.source().unwrap().downcast_ref::<io::Error>().unwrap();
                            assert_eq!(source.kind(), io::ErrorKind::ConnectionReset);
                            assert!(!said.contains(&source.to_string()));
                        }
                    }
                    other => panic!("{said} is not a transport failure: {other:?}"),
                }
            }
        }

        /// A first ask never runs an agent nor allows interaction; a second
        /// is offered only for a right and when the caller allows it.
        #[test]
        fn an_agent_is_run_only_on_a_second_ask_the_caller_allows() {
            let allowed = PolkitProofs {
                interaction: AuthorizationInteraction::Allowed,
            };
            for right in AuthorizationRight::ALL {
                let first = allowed.acquire(Some(right)).unwrap();
                assert_eq!(first.evidence(), AuthorizationEvidence::default());
                first.release().unwrap();
            }
            assert!(allowed.escalate(None).unwrap().is_none());
            let refused = PolkitProofs {
                interaction: AuthorizationInteraction::Refused,
            };
            for right in AuthorizationRight::ALL {
                assert!(refused.escalate(Some(right)).unwrap().is_none());
            }
        }
    }
}

// ============================================================================
// macOS: the helper's Mach service, and Authorization Services
// ============================================================================

#[cfg(target_os = "macos")]
pub(crate) use macos::{installed, observer};

#[cfg(target_os = "macos")]
mod macos {
    use sesame_layout::v1::Layout;
    use sesame_platform_macos::v1::authorization::{
        AcquiredAuthorization, ClientAuthorizationError, preauthorize,
    };
    use sesame_platform_macos::v1::xpc::{LibXpcClient, WorkerFailureKind, XpcTransportError};
    use sesame_storage_protocol::v1::MAX_MESSAGE_SIZE;
    use sesame_storage_types::v1::authorization::AuthorizationEvidence;
    use sesame_storage_types::v1::error::{TransportErrorKind, WorkspaceStorageError};
    use sesame_types::v1::{AuthorizationInteraction, AuthorizationRight};

    use super::{
        BlockingExchange, Connector, HeldProof, ProofSource, StorageClient, transport_error,
    };

    /// The client of the installed helper.
    pub(crate) type InstalledClient<'a> =
        StorageClient<'a, LibXpcConnector, AuthorizationServicesProofs>;

    /// The client of the installed helper. The platform names its Mach
    /// service, so the layout places nothing of it. Authorization Services
    /// asks the user in this process before the request is sent; with
    /// `interaction` refused, a right is not asked for and the request is
    /// `AuthorizationUnavailable` before anything reaches the helper.
    pub(crate) fn installed<'a>(
        owner: &'a super::Governance,
        _layout: &Layout,
        interaction: AuthorizationInteraction,
    ) -> InstalledClient<'a> {
        StorageClient::new(
            owner,
            LibXpcConnector,
            AuthorizationServicesProofs { interaction },
        )
    }

    /// The client `sesame status` reads the helper's hello with: it asks
    /// for no right, so Authorization Services is never asked.
    pub(crate) fn observer<'a>(
        owner: &'a super::Governance,
        layout: &Layout,
    ) -> InstalledClient<'a> {
        installed(owner, layout, AuthorizationInteraction::Refused)
    }

    /// Connector for the installed helper's Mach service.
    pub(crate) struct LibXpcConnector;

    /// One activated, peer-constrained connection.
    pub(crate) struct LibXpcTransport(LibXpcClient);

    impl Connector for LibXpcConnector {
        type Transport = LibXpcTransport;

        fn connect(&self) -> Result<Self::Transport, WorkspaceStorageError> {
            LibXpcClient::installed(MAX_MESSAGE_SIZE)
                .map(LibXpcTransport)
                .map_err(transport_failure)
        }
    }

    impl BlockingExchange for LibXpcTransport {
        type Error = WorkspaceStorageError;

        fn exchange(
            &mut self,
            request: &[u8],
        ) -> Result<super::GuardedRecord, WorkspaceStorageError> {
            self.0.exchange(request).map_err(transport_failure)
        }
    }

    /// Exhaustive: no transport failure is reported as a filesystem error
    /// or as success.
    fn transport_failure(error: XpcTransportError) -> WorkspaceStorageError {
        let kind = match error.kind() {
            WorkerFailureKind::Timeout => TransportErrorKind::Timeout,
            WorkerFailureKind::Interrupted => TransportErrorKind::Interrupted,
            WorkerFailureKind::Authentication => TransportErrorKind::Authentication,
            WorkerFailureKind::Framing => TransportErrorKind::Framing,
            WorkerFailureKind::Unavailable => TransportErrorKind::Unavailable,
        };
        transport_error(kind, error)
    }

    /// Apple's factored flow: the right the helper derived is preauthorized
    /// here with interaction, externalized, kept alive through the helper
    /// call, then destroyed. The helper never interacts, so there is no
    /// second ask.
    pub(crate) struct AuthorizationServicesProofs {
        interaction: AuthorizationInteraction,
    }

    /// The preauthorized right, or none. Dropping the inner authorization
    /// destroys its rights on every path; `release` reports the status on
    /// the normal one.
    pub(crate) enum HeldAuthorization {
        None,
        Acquired(AcquiredAuthorization),
    }

    impl HeldProof for HeldAuthorization {
        fn evidence(&self) -> AuthorizationEvidence {
            AuthorizationEvidence {
                proof: match self {
                    Self::None => None,
                    Self::Acquired(authorization) => Some(
                        sesame_storage_types::v1::authorization::AuthorizationExternalFormBytes::new(
                            *authorization.proof().as_bytes(),
                        ),
                    ),
                },
                interaction: AuthorizationInteraction::Refused,
            }
        }

        fn release(self) -> Result<(), WorkspaceStorageError> {
            match self {
                Self::None => Ok(()),
                Self::Acquired(authorization) => {
                    authorization.destroy().map_err(authorization_failure)
                }
            }
        }
    }

    impl ProofSource for AuthorizationServicesProofs {
        type Proof = HeldAuthorization;

        fn acquire(
            &self,
            right: Option<AuthorizationRight>,
        ) -> Result<Self::Proof, WorkspaceStorageError> {
            let Some(right) = right else {
                return Ok(HeldAuthorization::None);
            };
            if self.interaction == AuthorizationInteraction::Refused {
                return Err(WorkspaceStorageError::AuthorizationUnavailable);
            }
            preauthorize(right)
                .map(HeldAuthorization::Acquired)
                .map_err(authorization_failure)
        }

        fn escalate(
            &self,
            _right: Option<AuthorizationRight>,
        ) -> Result<Option<Self::Proof>, WorkspaceStorageError> {
            Ok(None)
        }
    }

    fn authorization_failure(error: ClientAuthorizationError) -> WorkspaceStorageError {
        match error {
            ClientAuthorizationError::Denied => WorkspaceStorageError::AuthorizationDenied,
            ClientAuthorizationError::Cancelled => WorkspaceStorageError::AuthorizationCancelled,
            ClientAuthorizationError::InteractionNotAllowed => {
                WorkspaceStorageError::AuthorizationUnavailable
            }
            other => WorkspaceStorageError::AuthorizationFailed(Box::new(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::{HelperRequest, HelperResponse, HelperResult, Incompatible, UnexpectedResult};
    use std::error::Error;

    #[test]
    fn refused_observation_preserves_the_previous_transition_and_can_retry() {
        let operation = OperationId::generate();
        let mut observed = HashMap::new();
        let mut record = |next: &OperationState, reserve: usize| {
            observe_state(&mut observed, operation, next, |states, _| {
                states.try_reserve(reserve)
            })
        };
        record(&OperationState::Established, 1).unwrap();
        let failure = record(&OperationState::Completed, usize::MAX).unwrap_err();
        assert!(
            failure
                .source()
                .unwrap()
                .is::<std::collections::TryReserveError>()
        );
        let pending = OperationState::PendingAuthorization {
            action_id: sesame_storage_types::v1::operation::ActionId::new("mount").unwrap(),
        };
        record(&pending, 1).unwrap();
        assert!(matches!(
            record(&OperationState::Completed, 1),
            Err(WorkspaceStorageError::IllegalStateTransition { .. })
        ));
        assert_eq!(observed[&operation], pending);
    }

    struct Answer(Option<HelperResult>);

    fn offering(capabilities: HelperCapabilities) -> HelperHello {
        HelperHello::offering("test", capabilities).unwrap()
    }

    /// A hello that offers nothing.
    fn negotiated() -> HelperResult {
        HelperResult::Negotiated(offering(HelperCapabilities::EMPTY))
    }

    #[tokio::test]
    async fn only_the_correlated_helper_refusal_can_request_interaction() {
        struct Local;
        impl Connector for Local {
            type Transport = Answer;
            fn connect(&self) -> Result<Answer, WorkspaceStorageError> {
                Err(WorkspaceStorageError::AuthorizationRequired)
            }
        }
        impl HeldProof for Local {
            fn evidence(&self) -> AuthorizationEvidence {
                AuthorizationEvidence::default()
            }
            fn release(self) -> Result<(), WorkspaceStorageError> {
                Ok(())
            }
        }
        impl ProofSource for Local {
            type Proof = Self;
            fn acquire(
                &self,
                _: Option<AuthorizationRight>,
            ) -> Result<Self, WorkspaceStorageError> {
                Ok(Self)
            }
            fn escalate(
                &self,
                _: Option<AuthorizationRight>,
            ) -> Result<Option<Self>, WorkspaceStorageError> {
                panic!("local refusal prompted for authorization")
            }
        }
        let owner = Governance::start();
        let mut client = StorageClient::new(&owner, Local, Local);
        let request = || StatusRequest {
            operation_id: OperationId::generate(),
        };
        let deadline = tokio::time::Instant::now() + sesame_types::v1::HELPER_EXCHANGE_TIMEOUT;
        let result = client.authorized(deadline, None, |_| Ok(request())).await;
        assert!(matches!(
            result,
            Err(WorkspaceStorageError::AuthorizationRequired)
        ));
        client.connection = Some((Answer(Some(negotiated())), offering(required())));
        assert!(matches!(
            client
                .call_until(tokio::time::Instant::now(), request())
                .await,
            Ok(Err(protocol::AsyncCallError::BeforeSend(_)))
        ));
        assert!(client.connection.is_some());
        assert!(matches!(
            client.call(request()).await,
            Err(WorkspaceStorageError::Transport {
                kind: TransportErrorKind::Mismatch,
                ..
            })
        ));
        assert!(client.connection.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn interaction_runs_off_thread_and_the_second_call_gets_its_own_budget() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread::{self, ThreadId};

        struct Proofs {
            caller: ThreadId,
            released: std::sync::Arc<AtomicUsize>,
            prompt: tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<()>>,
        }
        struct Proof(ThreadId, std::sync::Arc<AtomicUsize>);
        impl HeldProof for Proof {
            fn evidence(&self) -> AuthorizationEvidence {
                assert_eq!(self.0, thread::current().id());
                AuthorizationEvidence::default()
            }
            fn release(self) -> Result<(), WorkspaceStorageError> {
                assert_eq!(self.0, thread::current().id());
                self.1.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        impl ProofSource for Proofs {
            type Proof = Proof;
            fn acquire(
                &self,
                _: Option<AuthorizationRight>,
            ) -> Result<Proof, WorkspaceStorageError> {
                assert_ne!(thread::current().id(), self.caller);
                Ok(Proof(thread::current().id(), self.released.clone()))
            }
            fn escalate(
                &self,
                right: Option<AuthorizationRight>,
            ) -> Result<Option<Proof>, WorkspaceStorageError> {
                assert_eq!(self.released.load(Ordering::SeqCst), 1);
                let (resume, wait) = tokio::sync::oneshot::channel();
                self.prompt.blocking_send(resume).unwrap();
                wait.blocking_recv().unwrap();
                self.acquire(right).map(Some)
            }
        }
        impl Connector for Proofs {
            type Transport = Answer;
            fn connect(&self) -> Result<Answer, WorkspaceStorageError> {
                panic!("unexpected reconnect")
            }
        }
        let released = std::sync::Arc::new(AtomicUsize::new(0));
        let (prompt, mut prompts) = tokio::sync::mpsc::channel(1);
        let source = || Proofs {
            caller: thread::current().id(),
            released: released.clone(),
            prompt: prompt.clone(),
        };
        let owner = Governance::start();
        let mut client = StorageClient::new(&owner, source(), source());
        client.connection = Some((
            Answer(Some(HelperResult::Error(protocol::HelperError {
                code: protocol::HelperErrorCode::AuthorizationRequired,
            }))),
            offering(required()),
        ));
        let call = client.authorized(
            tokio::time::Instant::now() + sesame_types::v1::HELPER_EXCHANGE_TIMEOUT,
            Some(AuthorizationRight::AuditEnrollment),
            |_| {
                Ok(StatusRequest {
                    operation_id: OperationId::generate(),
                })
            },
        );
        tokio::pin!(call);
        let resume = tokio::select! {
            result = &mut call => panic!("no interaction: {result:?}"),
            resume = prompts.recv() => resume.unwrap(),
        };
        tokio::time::advance(sesame_types::v1::HELPER_EXCHANGE_TIMEOUT).await;
        resume.send(()).unwrap();
        let result = call.await;
        assert!(matches!(
            result,
            Err(WorkspaceStorageError::AuthorizationDenied)
        ));
        assert_eq!(released.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cancelled_exchange_retires_the_connection_until_the_worker_exits() {
        use tokio::sync::oneshot;

        struct Blocked {
            entered: Option<oneshot::Sender<()>>,
            release: Option<oneshot::Receiver<()>>,
            retired: Option<oneshot::Sender<()>>,
        }

        impl Drop for Blocked {
            fn drop(&mut self) {
                let _ = self.retired.take().unwrap().send(());
            }
        }

        impl BlockingExchange for Blocked {
            type Error = WorkspaceStorageError;

            fn exchange(&mut self, _: &[u8]) -> Result<GuardedRecord, WorkspaceStorageError> {
                self.entered
                    .take()
                    .expect("replayed request")
                    .send(())
                    .unwrap();
                let _ = self
                    .release
                    .take()
                    .expect("replayed request")
                    .blocking_recv();
                Err(retired())
            }
        }

        let (entered, started) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        let (closed, mut dropped) = oneshot::channel();
        let mut channel = Some(Blocked {
            entered: Some(entered),
            release: Some(release),
            retired: Some(closed),
        });
        let owner = Governance::start();
        {
            let request = StatusRequest {
                operation_id: OperationId::generate(),
            };
            let call = call_helper(
                &owner,
                &mut channel,
                tokio::time::Instant::now() + sesame_types::v1::HELPER_EXCHANGE_TIMEOUT,
                request,
            );
            tokio::select! {
                signal = started => signal.unwrap(),
                _ = call => panic!("exchange completed before release"),
            }
        }
        assert!(channel.is_none());
        assert_eq!(owner.active(), 0);
        assert_eq!(dropped.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        resume.send(()).unwrap();
        dropped.await.unwrap();
    }

    impl BlockingExchange for Answer {
        type Error = WorkspaceStorageError;

        fn exchange(&mut self, request: &[u8]) -> Result<GuardedRecord, WorkspaceStorageError> {
            let owner = Governance::start();
            let request = HelperRequest::decode(&owner.scope(), request).unwrap();
            let result = self.0.take().expect("a negotiation must never replay");
            if matches!(
                &result,
                HelperResult::Error(protocol::HelperError {
                    code: protocol::HelperErrorCode::AuthorizationRequired,
                })
            ) {
                self.0 = Some(HelperResult::Error(protocol::HelperError {
                    code: protocol::HelperErrorCode::AuthorizationDenied,
                }));
            }
            Ok(HelperResponse {
                request_id: Some(request.request_id.clone()),
                result,
            }
            .encode(&owner.scope())
            .unwrap())
        }
    }

    #[tokio::test]
    async fn negotiation_retains_the_protocol_cause_and_result_names() {
        let answer = Answer(Some(negotiated()));
        let owner = Governance::start();
        let deadline = tokio::time::Instant::now() + sesame_types::v1::HELPER_EXCHANGE_TIMEOUT;
        let Err(failure) = negotiate(&owner, answer, deadline).await else {
            panic!("missing capability accepted");
        };
        assert_eq!(
            failure.source().unwrap().downcast_ref::<Incompatible>(),
            Some(&Incompatible::Missing(HelperCapability::Inspect))
        );
        let answer = Answer(Some(HelperResult::Cancelled(protocol::CancelResponse {
            plan_id: sesame_storage_types::v1::plan::PlanId::generate(),
        })));
        let Err(failure) = negotiate(&owner, answer, deadline).await else {
            panic!("wrong result accepted");
        };
        assert_eq!(
            failure
                .source()
                .unwrap()
                .source()
                .unwrap()
                .downcast_ref::<UnexpectedResult>(),
            Some(&UnexpectedResult {
                expected: "Negotiated",
                received: "Cancelled"
            })
        );
        assert_eq!(
            sesame_types::v1::Diagnostic(&failure).to_string(),
            "helper transport Mismatch: helper returned an unexpected result: expected Negotiated result, received Cancelled"
        );
    }
}
