//! The command line's client of the privileged storage helper.
//!
//! One typed client for every platform. A platform supplies:
//!
//! - a [`Connector`] and its [`HelperTransport`]: one authenticated,
//!   record-preserving request/reply exchange with the helper (Linux
//!   `SOCK_SEQPACKET`, macOS public libxpc);
//! - a [`ProofSource`]: what a request brings to authorize the operation
//!   the helper derived from its plan, and what it brings when asked
//!   again after the platform's authority answered that it needs the user
//!   (Linux: polkit, through a text authentication agent; macOS:
//!   Authorization Services, which asks before the request is sent).
//!
//! The protocol states how a call is encoded, bounded, correlated and
//! paired (`sesame_storage_protocol::v1::call`). The helper owns which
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

use sesame_storage_protocol::v1::{
    self as protocol, ApplyRequest, AuditCustodyRequest, AuthorizeRecoveryRequest, CallError,
    CancelRequest, CustodyOperation, CustodyResult, HelperCall, HelperCapability, HelperHello,
    InspectRequest, NegotiationError, PrepareRequest, StatusRequest, VerifyRequest,
};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::error::{TransportErrorKind, WorkspaceStorageError};
use sesame_storage_types::v1::operation::{OperationState, OperationStatus, legal_transition};
use sesame_storage_types::v1::outcome::WorkspaceStorageOutcome;
use sesame_storage_types::v1::plan::{AuthorizedPlan, OperationId, WorkspaceStoragePlan};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;
use sesame_storage_types::v1::state::WorkspaceStorageState;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuthorizationRight};

/// One record-preserving request/reply channel to an authenticated helper.
pub(crate) trait HelperTransport {
    /// Exchange exactly one complete request record for one complete reply.
    ///
    /// # Errors
    ///
    /// Endpoint authentication, framing, or native transport failures.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, WorkspaceStorageError>;
}

/// Opens a new authenticated transport.
pub(crate) trait Connector {
    type Transport: HelperTransport;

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
pub(crate) trait ProofSource {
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
const REQUIRED: [HelperCapability; 8] = [
    HelperCapability::Inspect,
    HelperCapability::Plan,
    HelperCapability::Apply,
    HelperCapability::Verify,
    HelperCapability::Status,
    HelperCapability::Cancel,
    HelperCapability::AuthorizeRecovery,
    HelperCapability::AuditCustody,
];

/// The client over any authenticated helper transport.
pub(crate) struct StorageClient<C: Connector, P: ProofSource> {
    connector: C,
    proofs: P,
    /// The negotiated connection, with the hello the helper answered it.
    connection: Option<(C::Transport, HelperHello)>,
    /// The last state observed of each operation, for transition legality.
    observed: HashMap<OperationId, OperationState>,
}

impl<C: Connector, P: ProofSource> StorageClient<C, P> {
    pub(crate) fn new(connector: C, proofs: P) -> Self {
        Self {
            connector,
            proofs,
            connection: None,
            observed: HashMap::new(),
        }
    }

    /// The current negotiated connection and its hello, established if
    /// there is none.
    fn negotiated(&mut self) -> Result<&mut (C::Transport, HelperHello), WorkspaceStorageError> {
        if self.connection.is_none() {
            let mut transport = self.connector.connect()?;
            let hello = negotiate(&mut transport)?;
            self.connection = Some((transport, hello));
        }
        self.connection
            .as_mut()
            .ok_or_else(|| transport_error(TransportErrorKind::Unavailable, "no helper connection"))
    }

    /// The current negotiated connection, established if there is none.
    fn connection(&mut self) -> Result<&mut C::Transport, WorkspaceStorageError> {
        self.negotiated().map(|(transport, _)| transport)
    }

    /// The hello the helper answered this client's negotiation with: its
    /// version, what it offers, and the conditions it states of its own
    /// deployment.
    ///
    /// # Errors
    ///
    /// The helper is not reached, or does not serve this client.
    pub(crate) fn hello(&mut self) -> Result<&HelperHello, WorkspaceStorageError> {
        self.negotiated().map(|(_, hello)| &*hello)
    }

    /// One typed call on the current connection. A transport failure lets
    /// go of the connection; the next call connects anew.
    fn call<R: HelperCall>(&mut self, request: R) -> Result<R::Response, WorkspaceStorageError> {
        let result = call_helper(self.connection()?, request);
        if matches!(result, Err(WorkspaceStorageError::Transport { .. })) {
            self.connection = None;
        }
        result
    }

    /// One call under `proof`, which is let go of after the reply. A
    /// failure to let go of it is logged and never put in the place of the
    /// call's outcome: storage the helper changed stays reported as
    /// changed.
    fn call_under<R: HelperCall>(
        &mut self,
        proof: P::Proof,
        request: impl FnOnce(AuthorizationEvidence) -> R,
    ) -> Result<R::Response, WorkspaceStorageError> {
        let result = self.call(request(proof.evidence()));
        if let Err(error) = proof.release() {
            tracing::error!(%error, "the authorization proof was not let go of");
        }
        result
    }

    /// One call asked first under [`ProofSource::acquire`], and once more
    /// under [`ProofSource::escalate`] when the helper answers
    /// `AuthorizationRequired`.
    fn authorized<R: HelperCall>(
        &mut self,
        right: Option<AuthorizationRight>,
        request: impl Fn(AuthorizationEvidence) -> R,
    ) -> Result<R::Response, WorkspaceStorageError> {
        let first = self.proofs.acquire(right)?;
        match self.call_under(first, &request) {
            Err(WorkspaceStorageError::AuthorizationRequired) => {
                match self.proofs.escalate(right)? {
                    Some(escalated) => self.call_under(escalated, &request),
                    None => Err(WorkspaceStorageError::AuthorizationRequired),
                }
            }
            other => other,
        }
    }

    /// Hold `next` to the operation state machine against the last state
    /// observed of `operation`.
    fn observe(
        &mut self,
        operation: OperationId,
        next: &OperationState,
    ) -> Result<(), WorkspaceStorageError> {
        let previous = self.observed.get(&operation);
        let legal = previous
            .is_none_or(|previous| previous == next || legal_transition(Some(previous), next));
        if !legal {
            return Err(WorkspaceStorageError::IllegalStateTransition {
                operation_id: operation,
                from: previous.cloned(),
                to: next.clone(),
            });
        }
        self.observed.insert(operation, next.clone());
        Ok(())
    }

    /// The storage `spec` names, as the helper inspects it.
    ///
    /// # Errors
    ///
    /// The helper's refusal or the transport's failure.
    pub(crate) fn inspect(
        &mut self,
        spec: &WorkspaceStorageSpec,
    ) -> Result<WorkspaceStorageState, WorkspaceStorageError> {
        Ok(self.call(InspectRequest { spec: spec.clone() })?.state)
    }

    /// The helper's plan to bring storage to `spec`.
    ///
    /// # Errors
    ///
    /// The helper's refusal or the transport's failure.
    pub(crate) fn plan(
        &mut self,
        spec: &WorkspaceStorageSpec,
    ) -> Result<WorkspaceStoragePlan, WorkspaceStorageError> {
        Ok(self.call(PrepareRequest { spec: spec.clone() })?.plan)
    }

    /// Apply an approved plan, its authorization asked as the module
    /// states.
    ///
    /// # Errors
    ///
    /// The platform's authorization refusal; the helper's refusal (a plan
    /// bound to another principal among them) or the transport's failure.
    pub(crate) fn apply(
        &mut self,
        plan: AuthorizedPlan,
    ) -> Result<WorkspaceStorageOutcome, WorkspaceStorageError> {
        let (plan_id, token, requirement) = plan.into_parts();
        let response = self.authorized(requirement.right(), |authorization| ApplyRequest {
            plan_id,
            token: token.clone(),
            authorization,
        })?;
        Ok(response.outcome)
    }

    /// Cancel an approved plan.
    ///
    /// # Errors
    ///
    /// The helper's refusal, the transport's failure, and an
    /// acknowledgement of another plan.
    pub(crate) fn cancel(&mut self, plan: AuthorizedPlan) -> Result<(), WorkspaceStorageError> {
        let (plan_id, token, _) = plan.into_parts();
        let response = self.call(CancelRequest { plan_id, token })?;
        if response.plan_id == plan_id {
            Ok(())
        } else {
            Err(transport_error(
                TransportErrorKind::Mismatch,
                "cancel acknowledged another plan",
            ))
        }
    }

    /// The status of `operation`, held to the state machine.
    ///
    /// # Errors
    ///
    /// The helper's refusal, the transport's failure, a status of another
    /// operation, or a transition the state machine forbids.
    pub(crate) fn status(
        &mut self,
        operation: OperationId,
    ) -> Result<OperationStatus, WorkspaceStorageError> {
        let status = self
            .call(StatusRequest {
                operation_id: operation,
            })?
            .status;
        if status.operation_id != operation {
            return Err(transport_error(
                TransportErrorKind::Mismatch,
                "status for another operation",
            ));
        }
        self.observe(operation, &status.state)?;
        Ok(status)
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
    pub(crate) fn authorize_recovery(
        &mut self,
        operation: OperationId,
    ) -> Result<WorkspaceStorageOutcome, WorkspaceStorageError> {
        let status = self.status(operation)?;
        if !matches!(status.state, OperationState::PendingAuthorization { .. }) {
            return Err(WorkspaceStorageError::InvalidRequest {
                detail: format!("operation {operation} is not awaiting authorization"),
            });
        }
        let response = self.authorized(status.authorization.right(), |authorization| {
            AuthorizeRecoveryRequest {
                operation_id: operation,
                authorization,
            }
        })?;
        if response.operation_id != operation {
            return Err(transport_error(
                TransportErrorKind::Mismatch,
                "recovery acknowledged another operation",
            ));
        }
        Ok(response.outcome)
    }

    /// The storage `operation` left, freshly inspected, with whether its
    /// postconditions hold and the interruption still owed: the helper's
    /// verification as it answered it.
    ///
    /// # Errors
    ///
    /// The helper's refusal or the transport's failure.
    pub(crate) fn verify(
        &mut self,
        operation: OperationId,
    ) -> Result<protocol::VerifyResponse, WorkspaceStorageError> {
        self.call(VerifyRequest {
            operation_id: operation,
        })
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
    pub(crate) fn enroll_audit(
        &mut self,
        genesis: &AuditGenesis,
        initial: &AuditCheckpoint,
    ) -> Result<(), WorkspaceStorageError> {
        let answer =
            self.authorized(Some(AuthorizationRight::AuditEnrollment), |authorization| {
                AuditCustodyRequest {
                    installation_id: genesis.installation_id,
                    operation: CustodyOperation::Enroll {
                        genesis: genesis.clone(),
                        initial: initial.clone(),
                        authorization,
                    },
                }
            })?;
        match answer {
            CustodyResult::Retained { genesis: held, .. } if held == *genesis => Ok(()),
            CustodyResult::Retained { .. } => Err(transport_error(
                TransportErrorKind::Mismatch,
                "an audit enrollment answered with another genesis than the one enrolled",
            )),
            CustodyResult::Acknowledged(_) => Err(transport_error(
                TransportErrorKind::Mismatch,
                "an audit enrollment answered with an acknowledgement",
            )),
        }
    }
}

/// A transport failure of `kind`.
pub(crate) fn transport_error(kind: TransportErrorKind, detail: &str) -> WorkspaceStorageError {
    WorkspaceStorageError::Transport {
        kind,
        detail: detail.to_owned(),
    }
}

/// Negotiate this build's protocol through `protocol::negotiate`, require
/// [`REQUIRED`], and return the helper's hello.
fn negotiate<T: HelperTransport>(transport: &mut T) -> Result<HelperHello, WorkspaceStorageError> {
    let request_id = uuid::Uuid::now_v7().to_string();
    protocol::negotiate(
        |record| transport.exchange(record),
        &request_id,
        env!("CARGO_PKG_VERSION"),
        &REQUIRED,
    )
    .map_err(|error| match error {
        NegotiationError::Call(call) => call_failure(call),
        NegotiationError::Incompatible(incompatible) => {
            WorkspaceStorageError::ProtocolIncompatible {
                detail: incompatible.to_string(),
            }
        }
    })
}

/// One call of the helper on `transport` (`protocol::call`), its failures
/// stated as the storage client's.
fn call_helper<T: HelperTransport, R: HelperCall>(
    transport: &mut T,
    request: R,
) -> Result<R::Response, WorkspaceStorageError> {
    let request_id = uuid::Uuid::now_v7().to_string();
    protocol::call(|record| transport.exchange(record), &request_id, request).map_err(call_failure)
}

/// A call's failure as the storage client's.
fn call_failure(error: CallError<WorkspaceStorageError>) -> WorkspaceStorageError {
    match error {
        CallError::Exchange(transport) => transport,
        CallError::Helper(refusal) => WorkspaceStorageError::from(refusal),
        CallError::Uncorrelated | CallError::Unexpected(_) => {
            transport_error(TransportErrorKind::Mismatch, &error.to_string())
        }
        CallError::Framing(_) | CallError::RequestTooLarge | CallError::ResponseTooLarge => {
            transport_error(TransportErrorKind::Framing, &error.to_string())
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
        Connector, HeldProof, HelperTransport, ProofSource, StorageClient, transport_error,
    };

    /// The client of the installed helper.
    pub(crate) type InstalledClient = StorageClient<SeqpacketConnector, PolkitProofs>;

    /// The client of the installed helper, reached at the socket `layout`
    /// places, whose listener must be root's; `interaction` states whether
    /// the user may be asked when polkit needs the user.
    pub(crate) fn installed(
        layout: &Layout,
        interaction: AuthorizationInteraction,
    ) -> InstalledClient {
        StorageClient::new(
            SeqpacketConnector::of(layout, HELPER_EXCHANGE_TIMEOUT),
            PolkitProofs { interaction },
        )
    }

    /// The client `sesame status` reads the helper's hello with, at the
    /// socket `layout` places. It asks for nothing the platform
    /// authorizes, so no exchange waits on the user: each is bounded as
    /// custody's non-interactive ones are.
    pub(crate) fn observer(layout: &Layout) -> InstalledClient {
        StorageClient::new(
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

        fn connect(&self) -> Result<Self::Transport, WorkspaceStorageError> {
            let Some(path) = &self.path else {
                return Err(transport_error(
                    TransportErrorKind::Unavailable,
                    "the layout places no storage helper socket",
                ));
            };
            seqpacket::connect_to_root(path, self.exchange, MAX_MESSAGE_SIZE)
                .map(SeqpacketTransport)
                .map_err(|error| storage_error(&error))
        }
    }

    impl HelperTransport for SeqpacketTransport {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, WorkspaceStorageError> {
            self.0
                .exchange(request)
                .map_err(|error| storage_error(&error))
        }
    }

    /// The connection's failure as the storage client's: its kind decides
    /// whether the client connects anew, reports the helper absent, or
    /// reports the exchange malformed.
    fn storage_error(error: &ClientError) -> WorkspaceStorageError {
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
            | ClientError::Closed
            | ClientError::ClosedBeforeSend => TransportErrorKind::Interrupted,
        };
        transport_error(kind, &format!("helper connection: {error}"))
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
            self.0.map_or(Ok(()), |agent| {
                agent
                    .close()
                    .map_err(|error| WorkspaceStorageError::AuthorizationFailed {
                        detail: format!("the authentication agent did not end as asked: {error}"),
                    })
            })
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
                .map_err(|error| WorkspaceStorageError::AuthorizationFailed {
                    detail: format!("no authentication agent: {error}"),
                })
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
                    ClientError::ClosedBeforeSend,
                    TransportErrorKind::Interrupted,
                ),
            ] {
                let said = failure.to_string();
                match storage_error(&failure) {
                    WorkspaceStorageError::Transport { kind: told, .. } => {
                        assert_eq!(told, kind, "{said}");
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
        Connector, HeldProof, HelperTransport, ProofSource, StorageClient, transport_error,
    };

    /// The client of the installed helper.
    pub(crate) type InstalledClient = StorageClient<LibXpcConnector, AuthorizationServicesProofs>;

    /// The client of the installed helper. The platform names its Mach
    /// service, so the layout places nothing of it. Authorization Services
    /// asks the user in this process before the request is sent; with
    /// `interaction` refused, a right is not asked for and the request is
    /// `AuthorizationUnavailable` before anything reaches the helper.
    pub(crate) fn installed(
        _layout: &Layout,
        interaction: AuthorizationInteraction,
    ) -> InstalledClient {
        StorageClient::new(LibXpcConnector, AuthorizationServicesProofs { interaction })
    }

    /// The client `sesame status` reads the helper's hello with: it asks
    /// for no right, so Authorization Services is never asked.
    pub(crate) fn observer(layout: &Layout) -> InstalledClient {
        installed(layout, AuthorizationInteraction::Refused)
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
                .map_err(|error| transport_failure(&error))
        }
    }

    impl HelperTransport for LibXpcTransport {
        fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, WorkspaceStorageError> {
            self.0
                .exchange(request)
                .map_err(|error| transport_failure(&error))
        }
    }

    /// Exhaustive: no transport failure is reported as a filesystem error
    /// or as success.
    fn transport_failure(error: &XpcTransportError) -> WorkspaceStorageError {
        let kind = match error.kind() {
            WorkerFailureKind::Timeout => TransportErrorKind::Timeout,
            WorkerFailureKind::Interrupted => TransportErrorKind::Interrupted,
            WorkerFailureKind::Authentication => TransportErrorKind::Authentication,
            WorkerFailureKind::Framing => TransportErrorKind::Framing,
            WorkerFailureKind::Unavailable => TransportErrorKind::Unavailable,
        };
        transport_error(kind, &error.to_string())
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
                    Self::Acquired(authorization) => Some(authorization.proof().clone()),
                },
                interaction: AuthorizationInteraction::Refused,
            }
        }

        fn release(self) -> Result<(), WorkspaceStorageError> {
            match self {
                Self::None => Ok(()),
                Self::Acquired(authorization) => authorization
                    .destroy()
                    .map_err(|error| authorization_failure(&error)),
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
                .map_err(|error| authorization_failure(&error))
        }

        fn escalate(
            &self,
            _right: Option<AuthorizationRight>,
        ) -> Result<Option<Self::Proof>, WorkspaceStorageError> {
            Ok(None)
        }
    }

    fn authorization_failure(error: &ClientAuthorizationError) -> WorkspaceStorageError {
        match error {
            ClientAuthorizationError::Denied => WorkspaceStorageError::AuthorizationDenied,
            ClientAuthorizationError::Cancelled => WorkspaceStorageError::AuthorizationCancelled,
            ClientAuthorizationError::InteractionNotAllowed => {
                WorkspaceStorageError::AuthorizationUnavailable
            }
            other => WorkspaceStorageError::AuthorizationFailed {
                detail: other.to_string(),
            },
        }
    }
}
