//! Dispatch-queue executor for the XPC client transport.
//!
//! All native state lives on one serial dispatch queue. Callbacks and
//! submitted commands execute there; nothing crosses threads except the
//! [`QueueSubmitter`] handle and the boxed commands it enqueues.
//!
//! Ownership (see `raw::dispatch_executor`):
//!
//! ```text
//! queue context ── sole strong Rc<RefCell<QueueState>> ── dropped by the
//!                  queue finalizer after the last queue reference and all
//!                  submitted work are gone
//! QueueState     ── owns the queue's creation reference and the typestate
//!                  connection; event and reply handlers capture Weak only
//! QueueSubmitter ── the one Send + Sync handle; owns a balanced
//!                  dispatch_retain and can only enqueue commands
//! ```
//!
//! Invalidation drops the connection and the creation reference from
//! state. When the submitter drops (or is leaked after a grace timeout),
//! the queue's last reference goes, the finalizer runs, and the anchor is
//! reclaimed. A leaked submitter leaks the queue and state rather than
//! freeing memory a late callback might still reach.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::rc::Weak;
use std::sync::mpsc::SyncSender;
use std::time::Duration;

use sesame_types::v1::{APPLE_TEAM_ID, GuardedRecord, HELPER_MACH_SERVICE, HELPER_SIGNING_ID};

use super::code_identity::ValidatedCodePolicy;
use super::connection::{Active, Cancelling, Connection};
use super::message;
use super::peer_requirement::PeerRequirement;
use super::raw::{
    BorrowedObject, DispatchSubmitError, DispatchSubmitter, OwnedHandler, RawConnection,
    RawDispatchQueue, XpcErrorEvent, dispatch_executor,
};

// ============================================================================
// Timeouts
// ============================================================================

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const COMMAND_GRACE_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const SHUTDOWN_GRACE_TIMEOUT: Duration = Duration::from_secs(5);

// ============================================================================
// Commands
// ============================================================================

type ExchangeResult = Result<GuardedRecord, WorkerError>;

pub(crate) enum WorkerCommand {
    Connect {
        completion: SyncSender<Result<(), WorkerError>>,
    },
    Exchange {
        generation: u64,
        request: GuardedRecord,
        completion: SyncSender<ExchangeResult>,
    },
    Timeout {
        generation: u64,
        acknowledgment: SyncSender<()>,
    },
    Shutdown {
        acknowledgment: SyncSender<ShutdownOutcome>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShutdownOutcome {
    Clean,
    AlreadyInvalidated,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum WorkerError {
    #[error("helper service unavailable")]
    Unavailable,
    #[error("connection interrupted by helper restart")]
    Interrupted,
    #[error("connection invalidated: {0}")]
    Invalid(String),
    #[error("peer code signing requirement not met")]
    PeerRequirementFailed,
    #[error("XPC termination imminent")]
    TerminationImminent,
    #[error("unknown XPC error")]
    UnknownError,
    #[error("transport internal invariant violated")]
    InternalInvariant,
    #[error("exchange timed out")]
    Timeout,
    #[error("connection setup failed: {0}")]
    Setup(String),
    #[error("transport is unusable after a prior failure")]
    Unusable,
    #[error("an exchange is already in flight")]
    Busy,
    #[error("record envelope error: {0}")]
    Envelope(String),
    #[error("reply code identity rejected: {0}")]
    Identity(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerFailureKind {
    Timeout,
    Interrupted,
    Authentication,
    Framing,
    Unavailable,
}

impl From<message::RecordShapeError> for WorkerError {
    fn from(error: message::RecordShapeError) -> Self {
        use message::RecordShapeError;
        match error {
            RecordShapeError::Allocation => Self::Unavailable,
            RecordShapeError::NotDictionary(_)
            | RecordShapeError::EntryCount(_)
            | RecordShapeError::MissingRecord
            | RecordShapeError::Size { .. } => Self::Envelope(error.to_string()),
        }
    }
}

impl WorkerError {
    #[must_use]
    pub const fn kind(&self) -> WorkerFailureKind {
        match self {
            Self::Timeout => WorkerFailureKind::Timeout,
            Self::Interrupted | Self::InternalInvariant | Self::Unusable | Self::Busy => {
                WorkerFailureKind::Interrupted
            }
            Self::PeerRequirementFailed | Self::Identity(_) => WorkerFailureKind::Authentication,
            Self::Envelope(_) => WorkerFailureKind::Framing,
            Self::Unavailable
            | Self::Invalid(_)
            | Self::TerminationImminent
            | Self::UnknownError
            | Self::Setup(_) => WorkerFailureKind::Unavailable,
        }
    }
}

pub(crate) type SubmitError = DispatchSubmitError;
pub(crate) type QueueSubmitter = DispatchSubmitter<QueueState, WorkerCommand>;

// ============================================================================
// Queue state (queue-confined, never Send)
// ============================================================================

/// The connection through its legal lifecycle.
enum Link {
    /// `Connect` has not run, or it failed before a connection existed.
    None,
    Active(Connection<Active>),
    /// `xpc_connection_cancel` issued; `XPC_ERROR_CONNECTION_INVALID`
    /// not yet observed.
    Cancelling(Connection<Cancelling>),
    /// Final event observed; native references released.
    Invalidated,
}

/// A request whose reply has not yet been delivered.
struct InFlight {
    generation: u64,
    completion: SyncSender<ExchangeResult>,
}

pub(crate) struct QueueState {
    /// For handlers, which must not keep the state alive.
    this: Weak<RefCell<QueueState>>,
    /// The queue's creation reference, released at invalidation.
    queue: Option<RawDispatchQueue>,
    link: Link,
    policy: Option<ValidatedCodePolicy>,
    inflight: Option<InFlight>,
    /// Set by any failure that makes the connection unfit for further
    /// exchanges; the client reconnects on a new generation.
    unusable: bool,
    shutting_down: bool,
    pending_shutdown: Option<SyncSender<ShutdownOutcome>>,
    /// The largest record of the protocol the caller speaks: the bound of
    /// every request sent and every reply accepted.
    largest_record: usize,
}

impl QueueState {
    fn new(
        this: Weak<RefCell<QueueState>>,
        queue: RawDispatchQueue,
        largest_record: usize,
    ) -> Self {
        Self {
            this,
            queue: Some(queue),
            link: Link::None,
            policy: None,
            inflight: None,
            unusable: false,
            shutting_down: false,
            pending_shutdown: None,
            largest_record,
        }
    }

    /// Deliver `result` to the in-flight request iff it is `generation`.
    fn complete_once(&mut self, generation: u64, result: ExchangeResult) {
        if self
            .inflight
            .as_ref()
            .is_some_and(|inflight| inflight.generation == generation)
        {
            if let Some(inflight) = self.inflight.take() {
                // The client may already have given up on this generation.
                let _ = inflight.completion.send(result);
            }
        }
    }

    /// Fail whatever is in flight.
    fn complete_active_as(&mut self, error: WorkerError) {
        if let Some(inflight) = self.inflight.take() {
            let _ = inflight.completion.send(Err(error));
        }
    }

    /// Cancel the connection; libxpc will deliver `INVALID` last.
    fn begin_cancel(&mut self) {
        self.unusable = true;
        if let Link::Active(_) = self.link {
            let Link::Active(active) = std::mem::replace(&mut self.link, Link::Invalidated) else {
                return;
            };
            self.link = Link::Cancelling(active.begin_cancel());
        }
    }

    /// `XPC_ERROR_CONNECTION_INVALID`: the final event. Release every
    /// native reference this state owns.
    fn handle_invalidation(&mut self) {
        let reason = match std::mem::replace(&mut self.link, Link::Invalidated) {
            Link::Cancelling(cancelling) => cancelling.finish_invalidation().1,
            Link::Active(active) => active.begin_cancel().finish_invalidation().1,
            Link::None | Link::Invalidated => None,
        };
        self.unusable = true;
        self.complete_active_as(WorkerError::Invalid(
            reason.unwrap_or_else(|| "connection invalidated".to_owned()),
        ));
        self.policy = None;
        self.queue = None;
        if let Some(sender) = self.pending_shutdown.take() {
            let _ = sender.send(ShutdownOutcome::Clean);
        }
    }
}

// ============================================================================
// Executor construction
// ============================================================================

/// Create the serial queue with its state anchor and return the
/// submitter. The caller submits [`WorkerCommand::Connect`] to build
/// native connection state on the queue. `largest_record` bounds every
/// record the connection sends and accepts.
///
/// # Errors
///
/// libdispatch could not create the queue.
pub(crate) fn create_executor(
    label: &CStr,
    largest_record: usize,
) -> Result<QueueSubmitter, WorkerError> {
    dispatch_executor(
        label,
        move |this, queue| QueueState::new(this, queue, largest_record),
        execute_command,
        reject_command,
    )
    .ok_or_else(|| WorkerError::Setup("dispatch_queue_create failed".to_owned()))
}

/// Executed on the queue when its context is already gone (teardown).
pub(crate) fn reject_command(command: WorkerCommand) {
    match command {
        WorkerCommand::Connect { completion } => {
            let _ = completion.send(Err(WorkerError::Unavailable));
        }
        WorkerCommand::Exchange { completion, .. } => {
            let _ = completion.send(Err(WorkerError::Unavailable));
        }
        WorkerCommand::Timeout { acknowledgment, .. } => {
            let _ = acknowledgment.send(());
        }
        WorkerCommand::Shutdown { acknowledgment } => {
            let _ = acknowledgment.send(ShutdownOutcome::AlreadyInvalidated);
        }
    }
}

pub(crate) fn execute_command(state: &RefCell<QueueState>, command: WorkerCommand) {
    match command {
        WorkerCommand::Connect { completion } => execute_connect(state, completion),
        WorkerCommand::Exchange {
            generation,
            request,
            completion,
        } => execute_exchange(state, generation, request, completion),
        WorkerCommand::Timeout {
            generation,
            acknowledgment,
        } => execute_timeout(state, generation, acknowledgment),
        WorkerCommand::Shutdown { acknowledgment } => execute_shutdown(state, acknowledgment),
    }
}

/// Every command and callback runs on the serial queue, so the state is
/// never borrowed concurrently; a failed borrow is a re-entrancy bug and
/// the process must not continue with native state in an unknown shape.
fn borrow_mut(state: &RefCell<QueueState>) -> std::cell::RefMut<'_, QueueState> {
    match state.try_borrow_mut() {
        Ok(guard) => guard,
        Err(_) => std::process::abort(),
    }
}

// ============================================================================
// Connect
// ============================================================================

fn execute_connect(
    state_cell: &RefCell<QueueState>,
    completion: SyncSender<Result<(), WorkerError>>,
) {
    let mut state = borrow_mut(state_cell);
    match state.link {
        Link::Active(_) => {
            let _ = completion.send(Ok(()));
            return;
        }
        Link::Cancelling(_) | Link::Invalidated => {
            let _ = completion.send(Err(WorkerError::Unusable));
            return;
        }
        Link::None => {}
    }
    let _ = completion.send(connect(&mut state));
}

fn connect(state: &mut QueueState) -> Result<(), WorkerError> {
    let policy = ValidatedCodePolicy::new(APPLE_TEAM_ID, HELPER_SIGNING_ID)
        .map_err(|error| WorkerError::Setup(error.to_string()))?;
    let requirement = PeerRequirement::team_identity(HELPER_SIGNING_ID)
        .map_err(|error| WorkerError::Setup(error.to_string()))?;
    let service = CString::new(HELPER_MACH_SERVICE)
        .map_err(|_| WorkerError::Setup("generated Mach service contains NUL".to_owned()))?;
    let queue = state
        .queue
        .as_ref()
        .ok_or_else(|| WorkerError::Setup("executor queue already released".to_owned()))?;
    let raw = RawConnection::privileged_client(&service, queue).ok_or_else(|| {
        WorkerError::Setup("xpc_connection_create_mach_service failed".to_owned())
    })?;

    let weak = state.this.clone();
    let handler = OwnedHandler::new(move |event| {
        let Some(state) = weak.upgrade() else { return };
        let Some(event) = event else { return };
        handle_client_event(&state, event);
    });

    // Typestate: requirement exactly once, then handler, then activate.
    let active = Connection::new(raw)
        .require_peer(requirement)
        .set_handler(queue, handler)
        .activate();

    state.policy = Some(policy);
    state.link = Link::Active(active);
    Ok(())
}

// ============================================================================
// Exchange
// ============================================================================

fn execute_exchange(
    state_cell: &RefCell<QueueState>,
    generation: u64,
    request: GuardedRecord,
    completion: SyncSender<ExchangeResult>,
) {
    let mut state = borrow_mut(state_cell);
    if state.unusable || state.shutting_down {
        let _ = completion.send(Err(WorkerError::Unusable));
        return;
    }
    if state.inflight.is_some() {
        let _ = completion.send(Err(WorkerError::Busy));
        return;
    }
    let message = match message::encode_request(request, state.largest_record) {
        Ok(message) => message,
        Err(error) => {
            let _ = completion.send(Err(error.into()));
            return;
        }
    };
    let (Link::Active(connection), Some(queue)) = (&state.link, &state.queue) else {
        let _ = completion.send(Err(WorkerError::Unavailable));
        return;
    };

    let weak = state.this.clone();
    let reply_handler = OwnedHandler::new(move |reply| {
        let Some(state) = weak.upgrade() else { return };
        handle_reply(&state, generation, reply);
    });
    // Replies are dispatched asynchronously onto this same serial queue,
    // so none can run before this command returns and the borrow ends.
    connection.send_with_reply(&message, queue, &reply_handler);
    state.inflight = Some(InFlight {
        generation,
        completion,
    });
}

fn handle_reply(
    state_cell: &RefCell<QueueState>,
    generation: u64,
    reply: Option<BorrowedObject<'_>>,
) {
    let mut state = borrow_mut(state_cell);
    let Some(reply) = reply else {
        state.complete_once(generation, Err(WorkerError::Unavailable));
        state.begin_cancel();
        return;
    };

    // libxpc substitutes an error object for the reply on interruption,
    // invalidation, or a peer-requirement failure (`connection.h` 82-94,
    // 498-534). Classify before any authentication.
    if let Some(error_event) = reply.error_event() {
        let error = match error_event {
            XpcErrorEvent::Interrupted => WorkerError::Interrupted,
            XpcErrorEvent::Invalid => WorkerError::Invalid(reply.description().unwrap_or_default()),
            XpcErrorEvent::TerminationImminent => WorkerError::TerminationImminent,
            XpcErrorEvent::PeerRequirementFailed => WorkerError::PeerRequirementFailed,
            XpcErrorEvent::Unrecognized => WorkerError::UnknownError,
        };
        state.complete_once(generation, Err(error));
        // `INVALID` is also delivered to the event handler, which
        // finishes invalidation; every other error leaves the connection
        // in a state this client does not continue on.
        if error_event != XpcErrorEvent::Invalid {
            state.begin_cancel();
        }
        return;
    }

    // Reciprocal authentication of the reply: exact peer requirement on
    // the received message, then message-scoped Security.framework
    // identity, then strict record shape. Nothing is decoded before all
    // three succeed.
    let largest_record = state.largest_record;
    let authenticated = match (&state.link, &state.policy) {
        (Link::Active(connection), Some(policy)) => connection
            .requirement()
            .match_received(reply)
            .map_err(|error| WorkerError::Identity(error.to_string()))
            .and_then(|()| {
                policy
                    .validate(reply)
                    .map(drop)
                    .map_err(|error| WorkerError::Identity(error.to_string()))
            })
            .and_then(|()| {
                message::record(reply, largest_record)
                    .map_err(WorkerError::from)
                    .and_then(|bytes| {
                        GuardedRecord::try_from(bytes).map_err(|_| WorkerError::Unavailable)
                    })
            }),
        _ => Err(WorkerError::Unusable),
    };

    match authenticated {
        Ok(record) => state.complete_once(generation, Ok(record)),
        Err(error) => {
            let fatal = matches!(error, WorkerError::Identity(_) | WorkerError::Unusable);
            state.complete_once(generation, Err(error));
            if fatal {
                state.begin_cancel();
            }
        }
    }
}

// ============================================================================
// Timeout
// ============================================================================

fn execute_timeout(
    state_cell: &RefCell<QueueState>,
    generation: u64,
    acknowledgment: SyncSender<()>,
) {
    let mut state = borrow_mut(state_cell);
    state.complete_once(generation, Err(WorkerError::Timeout));
    // A reply that never arrived leaves the connection's reply ordering
    // unknown; the client reconnects on a new generation.
    state.begin_cancel();
    drop(state);
    let _ = acknowledgment.send(());
}

// ============================================================================
// Shutdown
// ============================================================================

fn execute_shutdown(state_cell: &RefCell<QueueState>, acknowledgment: SyncSender<ShutdownOutcome>) {
    let mut state = borrow_mut(state_cell);
    state.shutting_down = true;
    state.complete_active_as(WorkerError::Interrupted);
    match state.link {
        Link::None | Link::Invalidated => {
            state.queue = None;
            drop(state);
            let _ = acknowledgment.send(ShutdownOutcome::AlreadyInvalidated);
        }
        Link::Cancelling(_) => {
            // Invalidation is already on its way; acknowledge then.
            state.pending_shutdown = Some(acknowledgment);
        }
        Link::Active(_) => {
            state.pending_shutdown = Some(acknowledgment);
            state.begin_cancel();
        }
    }
}

// ============================================================================
// Client event handler
// ============================================================================

fn handle_client_event(state_cell: &RefCell<QueueState>, event: BorrowedObject<'_>) {
    // A client connection receives only error events (`connection.h`
    // 291-330); a message here has no legal meaning and is ignored.
    let Some(error_event) = event.error_event() else {
        return;
    };
    let mut state = borrow_mut(state_cell);
    match error_event {
        XpcErrorEvent::Invalid => state.handle_invalidation(),
        XpcErrorEvent::Interrupted => {
            state.complete_active_as(WorkerError::Interrupted);
            state.begin_cancel();
        }
        XpcErrorEvent::TerminationImminent => {
            state.complete_active_as(WorkerError::TerminationImminent);
            state.begin_cancel();
        }
        XpcErrorEvent::PeerRequirementFailed => {
            state.complete_active_as(WorkerError::PeerRequirementFailed);
            state.begin_cancel();
        }
        XpcErrorEvent::Unrecognized => {
            state.complete_active_as(WorkerError::UnknownError);
            state.begin_cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detached_state() -> QueueState {
        QueueState {
            this: Weak::new(),
            queue: None,
            link: Link::None,
            policy: None,
            inflight: None,
            unusable: false,
            shutting_down: false,
            pending_shutdown: None,
            largest_record: 64,
        }
    }

    fn inflight(generation: u64) -> (InFlight, std::sync::mpsc::Receiver<ExchangeResult>) {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        (
            InFlight {
                generation,
                completion: sender,
            },
            receiver,
        )
    }

    #[test]
    fn complete_once_ignores_wrong_generation() {
        let mut state = detached_state();
        let (flight, receiver) = inflight(42);
        state.inflight = Some(flight);
        state.complete_once(99, Ok(GuardedRecord::try_from(&b"late"[..]).unwrap()));
        assert!(state.inflight.is_some());
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn complete_once_delivers_matching_generation_exactly_once() {
        let mut state = detached_state();
        let (flight, receiver) = inflight(7);
        state.inflight = Some(flight);
        let reply = GuardedRecord::try_from(&b"first"[..]).unwrap();
        let address = reply.as_ref().as_ptr();
        state.complete_once(7, Ok(reply));
        state.complete_once(7, Ok(GuardedRecord::try_from(&b"second"[..]).unwrap()));
        assert!(state.inflight.is_none());
        let received = receiver.try_recv().unwrap().unwrap();
        assert_eq!(received.as_ref().as_ptr(), address);
        assert_eq!(received.as_ref(), b"first", "wrong generation");
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn timeout_retires_the_exchange_before_acknowledgement() {
        let state = RefCell::new(detached_state());
        let (flight, receiver) = inflight(7);
        state.borrow_mut().inflight = Some(flight);
        let (ack, acknowledged) = std::sync::mpsc::sync_channel(1);
        execute_timeout(&state, 7, ack);
        assert_eq!(acknowledged.try_recv(), Ok(()));
        assert!(matches!(receiver.try_recv(), Ok(Err(WorkerError::Timeout))));
        assert!(state.borrow().unusable);
        state
            .borrow_mut()
            .complete_once(7, Ok(GuardedRecord::try_from(&b"late"[..]).unwrap()));
        assert!(matches!(
            receiver.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Disconnected)
        ));
        let (send, result) = std::sync::mpsc::sync_channel(1);
        execute_exchange(
            &state,
            8,
            GuardedRecord::try_from(&b"new"[..]).unwrap(),
            send,
        );
        assert!(matches!(result.try_recv(), Ok(Err(WorkerError::Unusable))));
    }

    #[test]
    fn receiver_loss_consumes_the_pending_delivery() {
        let mut state = detached_state();
        let (flight, receiver) = inflight(9);
        state.inflight = Some(flight);
        drop(receiver);
        state.complete_once(9, Ok(GuardedRecord::try_from(&b"reply"[..]).unwrap()));
        assert!(state.inflight.is_none());
    }

    #[test]
    fn shutdown_fails_the_active_request() {
        let mut state = detached_state();
        let (flight, receiver) = inflight(1);
        state.inflight = Some(flight);
        state.complete_active_as(WorkerError::Interrupted);
        assert!(state.inflight.is_none());
        assert!(matches!(
            receiver.try_recv().unwrap(),
            Err(WorkerError::Interrupted)
        ));
    }

    #[test]
    fn invalidation_without_connection_acknowledges_shutdown_and_poisons() {
        let mut state = detached_state();
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        state.pending_shutdown = Some(sender);
        state.handle_invalidation();
        assert!(matches!(state.link, Link::Invalidated));
        assert!(state.unusable);
        assert_eq!(receiver.try_recv().unwrap(), ShutdownOutcome::Clean);
    }

    #[test]
    fn rejected_commands_report_unavailable_or_acknowledge() {
        let (connect, connect_rx) = std::sync::mpsc::sync_channel(1);
        reject_command(WorkerCommand::Connect {
            completion: connect,
        });
        assert!(matches!(
            connect_rx.try_recv().unwrap(),
            Err(WorkerError::Unavailable)
        ));

        let (exchange, exchange_rx) = std::sync::mpsc::sync_channel(1);
        reject_command(WorkerCommand::Exchange {
            generation: 1,
            request: GuardedRecord::try_from(&b"request"[..]).unwrap(),
            completion: exchange,
        });
        assert!(matches!(
            exchange_rx.try_recv().unwrap(),
            Err(WorkerError::Unavailable)
        ));

        let (timeout, timeout_rx) = std::sync::mpsc::sync_channel(1);
        reject_command(WorkerCommand::Timeout {
            generation: 1,
            acknowledgment: timeout,
        });
        assert!(timeout_rx.try_recv().is_ok());

        let (shutdown, shutdown_rx) = std::sync::mpsc::sync_channel(1);
        reject_command(WorkerCommand::Shutdown {
            acknowledgment: shutdown,
        });
        assert_eq!(
            shutdown_rx.try_recv().unwrap(),
            ShutdownOutcome::AlreadyInvalidated
        );
    }

    #[test]
    fn shutdown_after_incomplete_setup_releases_the_queue() {
        let queue = RawDispatchQueue::serial(c"open-sesame.test.setup").unwrap();
        let state = RefCell::new(QueueState::new(Weak::new(), queue, 64));
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        execute_shutdown(&state, sender);
        assert_eq!(receiver.try_recv(), Ok(ShutdownOutcome::AlreadyInvalidated));
        assert!(state.borrow().queue.is_none());
    }

    #[test]
    fn every_failure_kind_is_classified() {
        use message::RecordShapeError;
        assert_eq!(
            WorkerError::from(RecordShapeError::Allocation).kind(),
            WorkerFailureKind::Unavailable
        );
        for error in [
            RecordShapeError::NotDictionary(message::XpcKindName::Data),
            RecordShapeError::EntryCount(2),
            RecordShapeError::MissingRecord,
            RecordShapeError::Size { len: 2, largest: 1 },
        ] {
            assert_eq!(WorkerError::from(error).kind(), WorkerFailureKind::Framing);
        }
        assert_eq!(WorkerError::Busy.kind(), WorkerFailureKind::Interrupted);
        assert_eq!(
            WorkerError::Identity(String::new()).kind(),
            WorkerFailureKind::Authentication
        );
        assert_eq!(
            WorkerError::Envelope(String::new()).kind(),
            WorkerFailureKind::Framing
        );
        assert_eq!(
            WorkerError::Setup(String::new()).kind(),
            WorkerFailureKind::Unavailable
        );
        assert_eq!(WorkerError::Timeout.kind(), WorkerFailureKind::Timeout);
    }
}
