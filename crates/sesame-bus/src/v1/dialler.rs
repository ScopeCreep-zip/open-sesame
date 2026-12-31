//! An end that dials the hub: every daemon but the hub, and the user's
//! CLI.
//!
//! A dialler has one session, with the hub. Through it, it asks requests
//! (the hub answers them or has the daemon that serves them answer), is
//! asked the requests it serves, tells the hub the events it publishes,
//! and reads the events it subscribed to.

use std::collections::VecDeque;
use std::future::Future as _;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use rekindle_transport_ipc::v4::crypto::noise::KEY_LEN;

use rekindle_transport_ipc::v4::client::{
    Event as Published, Inbound, IpcClient, RequestReplyError, SubscribeError, Subscription,
};
use rekindle_transport_ipc::v4::config::SessionConfig;
use rekindle_transport_ipc::v4::io::read_task::SessionOutcome;
use rekindle_transport_ipc::v4::router::{Answer, NotAnswered};
use rekindle_transport_ipc::v4::session::admission::peer_id_of;
use rekindle_transport_ipc::v4::session::handshake::HandshakeConfig;
use rekindle_transport_ipc::v4::topics::Topic;
use rekindle_transport_ipc::v4::wire::capability::CapabilityBits;
use rekindle_transport_ipc::v4::wire::clearance::Clearance;
use rekindle_transport_ipc::v4::wire::failure::FailureCode;
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::{
    ConfigRevision, Daemon, DaemonAnnouncement, DaemonId, DaemonRequest, Event, LaunchChoice,
    LaunchExecuteRequest, LaunchForget, LaunchQuery, LaunchUsage, LauncherOperation,
    LauncherRequest, PrivateCause, Reply, Request, SecurityLevel, Serves, TrustProfileName,
};
use tokio::sync::watch;

use super::carried::{Asker, Carried, Refusal, daemon_id};
use super::keys::{self, Endpoint, KeyError};
use super::level::{NotALevel, clearance, level};
use super::serve::{ReceiveError, addressed_to};
use super::wire::{self, WireError};
use sesame_types::v1::Principal;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::{Decode, Held};

/// How often joining is tried and how far apart: a daemon started beside
/// the hub may find it not yet listening, or its key rotated since it was
/// last read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempts {
    pub most: NonZeroU32,
    pub apart: Duration,
}

impl Attempts {
    /// One attempt.
    pub const ONCE: Self = Self {
        most: NonZeroU32::MIN,
        apart: Duration::ZERO,
    };

    /// A daemon's, started beside the hub by the same supervisor: five
    /// attempts half a second apart, which covers a hub still binding its
    /// socket and writing this daemon's key.
    pub const BESIDE_THE_HUB: Self = Self {
        most: match NonZeroU32::new(5) {
            Some(most) => most,
            None => panic!("five is not zero"),
        },
        apart: Duration::from_millis(500),
    };

    /// A command's, joining a hub already running: three attempts 100 ms
    /// apart, so a key read while the hub rotates it is read again.
    pub const ACROSS_A_ROTATION: Self = Self {
        most: match NonZeroU32::new(3) {
            Some(most) => most,
            None => panic!("three is not zero"),
        },
        apart: Duration::from_millis(100),
    };
}

/// Why a dialler did not join.
///
/// A failed handshake may carry peer-supplied text. Keep it local.
#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    /// The hub's key or this end's could not be read: the hub is not
    /// running, has written no key for this end, or this end has given
    /// up the directory its key is in.
    #[error("bus key not read: {0}")]
    Key(KeyError),
    /// The hub did not admit the key this end read, or was not reached.
    #[error("no session with the hub")]
    Session(#[source] PrivateCause),
    /// The key in this end's directory is not the one the hub announced
    /// it rotated to.
    #[error("the key held is not the one the hub announced")]
    NotTheKeyAnnounced,
}

impl From<KeyError> for JoinError {
    fn from(error: KeyError) -> Self {
        Self::Key(error)
    }
}

// A transport outcome can contain a peer's message or a native error string.
// Only the classification is suitable for status, logs and CLI diagnostics.
pub(super) const fn session_class(outcome: &SessionOutcome) -> &'static str {
    match outcome {
        SessionOutcome::Closed {
            peer_initiated: true,
        } => "peer closed",
        SessionOutcome::Closed {
            peer_initiated: false,
        } => "locally closed",
        SessionOutcome::HeartbeatTimeout { .. } => "heartbeat timeout",
        SessionOutcome::EnvelopeMacFailed { .. } => "envelope authentication failed",
        SessionOutcome::HeaderMacFailed { .. } => "header authentication failed",
        SessionOutcome::AeadVerificationFailed { .. } => "payload authentication failed",
        SessionOutcome::AuditChainDivergence { .. } => "audit chain divergence",
        SessionOutcome::SubstrateReadFailed { .. } => "read failed",
        SessionOutcome::SubstrateWriteFailed { .. } => "write failed",
        SessionOutcome::SendStalled { .. } => "send stalled",
        SessionOutcome::WorkerPanicked { .. } => "worker panicked",
        SessionOutcome::ConnectionLost => "connection lost",
        SessionOutcome::RotationTimeout => "rotation timeout",
        SessionOutcome::ChannelError { .. } => "channel error",
        SessionOutcome::HandlerFatal { .. } => "fatal handler error",
        SessionOutcome::DrainTimeout { .. } => "drain timeout",
        SessionOutcome::NonceExhausted => "nonce exhausted",
        SessionOutcome::WireVersionUnsupported { .. } => "unsupported wire version",
        SessionOutcome::LaneUnknown { .. } => "unknown lane",
        SessionOutcome::ReservedBitSet { .. } => "reserved bit set",
        SessionOutcome::SequenceNonMonotonic { .. } => "nonmonotonic sequence",
        SessionOutcome::FrameTooLarge { .. } => "oversized frame",
        SessionOutcome::FrameMalformed { .. } => "malformed frame",
        SessionOutcome::ReplayDetected { .. } => "replay detected",
    }
}

/// Why a request was not answered with a reply.
#[derive(thiserror::Error)]
pub enum AskError {
    /// The request or its reply is no message.
    #[error(transparent)]
    Wire(#[from] WireError),
    /// An end of open-sesame's refused it, and why.
    #[error("refused: {refusal}")]
    Refused { refusal: Refusal, detail: String },
    /// A session refused it: above the asker's level, larger than a
    /// message, beyond what the end asked had room for.
    #[error("not carried ({:#010x})", u32::from(*code))]
    NotCarried {
        code: FailureCode,
        #[source]
        cause: PrivateCause,
    },
    /// No answer came within the time given. Whether the request was acted
    /// on is not known.
    #[error("unanswered within the time given")]
    Unanswered,
    /// The end that serves it let go of it with no answer: it stopped, or
    /// gave the request up. Whether the request was acted on is not known.
    #[error("the end that serves the request let go of it unanswered")]
    LetGo,
    /// The session with the hub ended before an answer came.
    #[error("the session with the hub ended: {}", .0.as_ref().map_or("unknown outcome", session_class))]
    SessionEnded(Option<SessionOutcome>),
    /// Nothing was sent.
    #[error("request not sent")]
    NotSent(#[source] PrivateCause),
}

impl std::fmt::Debug for AskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

#[test]
fn session_diagnostics_omit_native_and_peer_messages() {
    use rekindle_transport_ipc::v4::client::ClientError;
    use sesame_types::v1::Diagnostic;
    use std::error::Error as _;

    let cause = || {
        PrivateCause::new(ClientError::Connect(std::io::Error::other(
            "private-marker",
        )))
    };
    let join = JoinError::Session(cause());
    let tell = TellError::NotSent(cause());
    let failures: [&(dyn std::error::Error + 'static); 2] = [&join, &tell];
    for error in failures {
        assert_eq!(Diagnostic(error).to_string(), error.to_string());
        assert!(!format!("{error:?} {error}").contains("private-marker"));
        assert!(
            error
                .source()
                .unwrap()
                .downcast_ref::<PrivateCause>()
                .unwrap()
                .inspect::<ClientError>()
                .is_some()
        );
    }
    for (outcome, class) in [
        (None, "unknown outcome"),
        (
            Some(SessionOutcome::SubstrateReadFailed {
                detail: "private-marker".into(),
            }),
            "read failed",
        ),
        (
            Some(SessionOutcome::ChannelError {
                code: FailureCode::ConnectionLost,
                cause: None,
                message: "private-marker".into(),
            }),
            "channel error",
        ),
    ] {
        let error = AskError::SessionEnded(outcome);
        assert_eq!(
            error.to_string(),
            format!("the session with the hub ended: {class}")
        );
        assert!(!format!("{error:?}").contains("private-marker"));
    }
    let rejected = |reason_code| RequestReplyError::Rejected {
        reason_code,
        detail: "private-marker".into(),
    };
    let refused = AskError::from(rejected(Refusal::Failed.code()));
    assert!(!format!("{refused:?} {refused}").contains("private-marker"));
    for (error, expected) in [
        (
            AskError::from(rejected(FailureCode::BackpressureExhausted)),
            "not carried (0x00050001)",
        ),
        (
            AskError::from(RequestReplyError::AboveClearance {
                level: Clearance::Secret,
                session: Clearance::Internal,
            }),
            "request not sent",
        ),
        (
            AskError::NotSent(PrivateCause::new(rejected(FailureCode::ConnectionLost))),
            "request not sent",
        ),
    ] {
        assert_eq!(error.to_string(), expected);
        assert_eq!(format!("{error:?}"), expected);
        assert_eq!(Diagnostic(&error).to_string(), expected);
        let private = error.source().unwrap();
        assert!(private.is::<PrivateCause>());
        assert!(private.source().is_none());
        assert!(
            private
                .downcast_ref::<PrivateCause>()
                .unwrap()
                .inspect::<RequestReplyError>()
                .is_some()
        );
    }
}

impl From<RequestReplyError> for AskError {
    fn from(error: RequestReplyError) -> Self {
        match error {
            RequestReplyError::Timeout => Self::Unanswered,
            RequestReplyError::Rejected {
                reason_code,
                detail,
            } => match Refusal::of(reason_code) {
                Some(refusal) => Self::Refused { refusal, detail },
                None if reason_code == FailureCode::ReplyTimeout => Self::Unanswered,
                None if reason_code == FailureCode::RequestUnanswered => Self::LetGo,
                None => Self::NotCarried {
                    code: reason_code,
                    cause: PrivateCause::new(RequestReplyError::Rejected {
                        reason_code,
                        detail,
                    }),
                },
            },
            RequestReplyError::SessionEnded(outcome) => Self::SessionEnded(outcome),
            unsent @ (RequestReplyError::NotQueued(_)
            | RequestReplyError::AboveClearance { .. }) => Self::NotSent(PrivateCause::new(unsent)),
        }
    }
}

/// Why an event was not told to the hub.
#[derive(Debug, thiserror::Error)]
pub enum TellError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("event not sent")]
    NotSent(#[source] PrivateCause),
}

/// A request this end was asked, with the one way to answer it. The
/// request is one this end serves (`R`): no other end's reaches it. It is
/// lent from the message `W` it arrived in, whose owner is held until the
/// request is answered, its secret in the pages it was decoded into.
///
/// ```compile_fail,E0616
/// use sesame_bus::v1::dialler::Asked;
/// fn extract<R>(asked: Asked<R>) { drop(asked.request); }
/// ```
///
/// ```compile_fail,E0616
/// use sesame_bus::v1::dialler::Asked;
/// fn separate<R>(asked: Asked<R>) { drop(asked.owed); }
/// ```
#[non_exhaustive]
pub struct Asked<R, W: Decode = Carried> {
    /// Who asked, as the hub states it.
    asker: Asker,
    request: Held<W, R>,
    /// The level the asker sent it at, which its answer is sent at.
    level: SecurityLevel,
    /// The single response authority, including the original deadline.
    owed: Owed,
}

/// Who asked and at what level. The request is not shown: a search or a key
/// is its asker's own.
impl<R, W: Decode> std::fmt::Debug for Asked<R, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Asked")
            .field("asker", &self.asker)
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

/// A request as the daemon that serves it is handed it (`Dialler::asked`,
/// `Hub::asked`): one of its own, or one every daemon serves of itself.
/// No other daemon's reaches it.
pub enum Served<R, W: Decode = Carried> {
    /// One of the daemon's own requests.
    Own(Asked<R, W>),
    /// A request every daemon serves of itself (`Request::Daemon`), asked
    /// of this daemon.
    OfItself(Asked<DaemonRequest, W>),
}

/// Whose request it is, who asked it and at what level: never its fields.
impl<R, W: Decode> std::fmt::Debug for Served<R, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Own(asked) => f.debug_tuple("Own").field(asked).finish(),
            Self::OfItself(asked) => f.debug_tuple("OfItself").field(asked).finish(),
        }
    }
}

/// The part of a held message that is `R`'s to serve.
pub(crate) enum Selected<R, W: Decode> {
    Own(Held<W, R>),
    OfItself(Held<W, DaemonRequest>),
}

impl<R: Serves, W: Decode> Selected<R, W> {
    /// Lend the request `held` carries, which `request` finds in it, to `R`'s
    /// daemon.
    ///
    /// # Errors
    /// [`ReceiveError::NotServed`] when it is another daemon's.
    pub(crate) fn of(held: Held<W>, request: fn(&W) -> &Request) -> Result<Self, ReceiveError> {
        let held = match held.narrow(|message| R::of(request(message))) {
            Ok(own) => return Ok(Self::Own(own)),
            Err(held) => held,
        };
        held.narrow(|message| match request(message) {
            Request::Daemon { daemon, request } if *daemon == R::SERVER => Some(request),
            _ => None,
        })
        .map(Self::OfItself)
        .map_err(|held| ReceiveError::NotServed {
            name: request(&held).name(),
        })
    }

    /// The question it is, asked by `asker` at `level` and owed `answer`
    /// under the deadline established at receipt.
    pub(crate) fn asked(
        self,
        owner: &Arc<Governance>,
        asker: Asker,
        level: SecurityLevel,
        answer: Answer,
        deadline: tokio::time::Instant,
    ) -> Served<R, W> {
        let owed = Owed {
            owner: Arc::clone(owner),
            answer,
            deadline,
        };
        match self {
            Self::Own(request) => Served::Own(Asked {
                asker,
                request,
                level,
                owed,
            }),
            Self::OfItself(request) => Served::OfItself(Asked {
                asker,
                request,
                level,
                owed,
            }),
        }
    }
}

impl<R: Serves, W: Decode> Served<R, W> {
    /// The request's name (`Request::name`).
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Own(asked) => asked.request().name(),
            Self::OfItself(asked) => asked.request().name(),
        }
    }

    /// The request is not taken, for `reason`: what a router returns for
    /// it. Its asker is told by the session.
    pub(crate) fn untaken(
        self,
        reason: FailureCode,
    ) -> rekindle_transport_ipc::v4::router::Refused {
        match self {
            Self::Own(asked) => asked.owed.answer.refuse(reason),
            Self::OfItself(asked) => asked.owed.answer.refuse(reason),
        }
    }
}

/// Declare what each launcher request is lent to its handler as. One line
/// names the operation, the part and where the part is, so none can be read
/// from another's variant.
macro_rules! launcher_questions {
    ($($question:ident($part:ty) = $operation:ident $fields:tt => $found:ident,)+) => {
        /// A launcher request as its one handler takes it, each with the
        /// original session, deadline and single answer.
        #[derive(Debug)]
        pub enum LauncherQuestion {
            $($question(Asked<$part>),)+
        }

        impl Asked<LauncherRequest> {
            #[must_use]
            pub fn launcher(self) -> LauncherQuestion {
                match self.request().kind() {
                    $(LauncherOperation::$operation => LauncherQuestion::$question(
                        self.narrowed(|request| match request {
                            LauncherRequest::$operation $fields => Some($found),
                            _ => None,
                        }),
                    ),)+
                }
            }
        }
    };
}
launcher_questions! {
    Launch(LaunchExecuteRequest) = LaunchExecute(launch) => launch,
    Unlock(TrustProfileName) = KeyringUnlock { profile } => profile,
    Query(LaunchQuery) = LaunchQuery(query) => query,
    Choice(LaunchChoice) = LaunchChoice(choice) => choice,
    Usage(LaunchUsage) = LaunchUsage(usage) => usage,
    Forget(LaunchForget) = LaunchForget(forget) => forget,
    Defaults(Vec<Identifier>) = LaunchDefaultApps { launch_names } => launch_names,
}

impl Asked<LauncherRequest> {
    /// Lend the part `choose` finds in the variant whose kind was just read.
    fn narrowed<P>(self, choose: impl FnOnce(&LauncherRequest) -> Option<&P>) -> Asked<P> {
        Asked {
            asker: self.asker,
            request: self
                .request
                .narrow(choose)
                .expect("a request's kind is its variant's"),
            level: self.level,
            owed: self.owed,
        }
    }
}

impl<R, W: Decode> Asked<R, W> {
    #[must_use]
    pub fn request(&self) -> &R {
        &self.request
    }

    #[must_use]
    pub const fn asker(&self) -> &Asker {
        &self.asker
    }

    #[must_use]
    pub const fn level(&self) -> SecurityLevel {
        self.level
    }

    #[must_use]
    pub const fn deadline(&self) -> tokio::time::Instant {
        self.owed.deadline
    }

    /// Release the admitted request immediately, before polling the send.
    ///
    /// # Errors
    ///
    /// The reply could not be encoded or the session could not take it.
    pub fn reply(
        self,
        reply: &Reply,
    ) -> impl std::future::Future<Output = Result<(), AnswerError>> + use<'_, R, W> {
        drop(self.request);
        self.owed.reply(reply)
    }

    /// Refuse once, releasing the request before waiting for room.
    ///
    /// # Errors
    ///
    /// The session could not take the refusal.
    pub async fn refuse(self, refusal: Refusal, detail: &str) -> Result<(), AnswerError> {
        drop(self.request);
        self.owed.refuse(refusal, detail).await
    }
}

/// The answer a request is owed: given once, by a reply or a refusal. Let
/// go of without either, the session answers for it and the asker is told
/// its request went unanswered.
#[derive(Debug)]
struct Owed {
    owner: Arc<Governance>,
    answer: Answer,
    deadline: tokio::time::Instant,
}

impl Owed {
    /// Answer with `reply`.
    ///
    /// # Errors
    ///
    /// `Wire` for a reply that does not encode; `NotAnswered` when the
    /// session did not take the answer (it ended, or the reply is larger
    /// than a message). The asker is told the request went unanswered.
    async fn reply(self, reply: &Reply) -> Result<(), AnswerError> {
        let payload = wire::encode(&self.owner, self.deadline, reply).await?;
        Ok(self
            .answer
            .reply_when_room(wire::REPLIED, payload.as_ref())
            .await?)
    }

    /// Refuse the request, for `refusal`, with `detail` for whoever reads
    /// the asker's error.
    ///
    /// # Errors
    ///
    /// `NotAnswered` when the session did not take the refusal.
    async fn refuse(self, refusal: Refusal, detail: &str) -> Result<(), AnswerError> {
        Ok(self.answer.reject_when_room(refusal.code(), detail).await?)
    }
}

/// Why an answer was not given.
#[derive(Debug, thiserror::Error)]
pub enum AnswerError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    NotAnswered(#[from] NotAnswered),
}

/// Timeout for the hub to acknowledge the `KeyRotationPending` subscription.
const ROTATIONS_WITHIN: Duration = Duration::from_secs(5);

/// A session with the hub and the key it was dialled under.
struct Session {
    owner: Arc<Governance>,
    client: IpcClient,
    /// Public half of the session key. Compared with the key a
    /// `KeyRotationPending` event announces.
    public: [u8; KEY_LEN],
    /// Daemon id derived from the session key (`carried::daemon_id`).
    id: DaemonId,
}

impl Session {
    async fn publish(&self, event: &Event, at: SecurityLevel) -> Result<(), TellError> {
        let deadline = tokio::time::Instant::now() + wire::Frame::<Event>::TIMEOUT;
        let payload = wire::encode(&self.owner, deadline, event).await?;
        self.client
            .send_notify(payload.as_ref(), clearance(at))
            .await
            .map_err(|cause| TellError::NotSent(PrivateCause::new(cause)))
    }

    // The identity and the sending client must come from the same session,
    // including when another runtime thread installs a rotated key.
    async fn announce(&self, event: impl FnOnce(DaemonId) -> Event) -> Result<(), TellError> {
        self.publish(&event(self.id), SecurityLevel::Internal).await
    }
}

/// A request taken from its session and not yet read. It is the dialler's
/// until it is read whole: a wait for it that is dropped while it is read
/// leaves it here for the next.
struct Arrived {
    /// What its reading is held to: that of the session it arrived on.
    owner: Arc<Governance>,
    payload: bytes::Bytes,
    clearance: Clearance,
    /// Its answer, given on the session it arrived on.
    answer: Answer,
    /// When its asker stops waiting, from its arrival.
    deadline: tokio::time::Instant,
}

/// What a dialler and its rotation task share.
struct Inner {
    /// Where this end's key is read from, at join and at each rotation.
    layout: Layout,
    principal: Principal,
    /// The hub's socket (`Layout::bus_socket`).
    socket: PathBuf,
    /// The hub's endpoint, read once at join: a re-dial is to the hub this
    /// end joined, under the key and the Noise protocol it published then.
    hub: Endpoint,
    /// What this end announced of itself (`Dialler::announce_started`),
    /// announced again on each session taken under a rotated key, whose
    /// daemon id is another.
    announcement: Mutex<Option<DaemonAnnouncement>>,
    /// The session that asks, publications and new subscriptions use.
    session: RwLock<Arc<Session>>,
    /// The session held before the last key rotation, until the hub closes
    /// it. Requests the hub carried to it before the swap still arrive on
    /// it and are answered on it.
    retired: RwLock<Option<Arc<Session>>>,
    /// The request [`Dialler::asked`] is reading.
    arrived: tokio::sync::Mutex<Option<Arrived>>,
    /// Counts session replacements. `asked` and [`Events`] watch it to move
    /// to the new session without waiting for the old one to end.
    swaps: watch::Sender<u64>,
    /// Counts the dialler's handles, each of which holds a receiver:
    /// `closed` completes when the last is dropped.
    handles: watch::Sender<()>,
}

/// The task that follows key rotations, shared by every handle of one
/// dialler. Aborted when the last handle is dropped, so it does not keep
/// the sessions alive after the dialler is gone.
struct Rotations(Mutex<Option<tokio::task::JoinHandle<()>>>);

impl Rotations {
    /// Stops the task and waits until it has let go of the sessions. A
    /// task already stopped is waited for no further.
    async fn stop(&self) {
        let task = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(mut task) = task {
            task.abort();
            // Cancelled is the expected result of the abort.
            let _cancelled = (&mut task).await;
        }
    }
}

impl Drop for Rotations {
    fn drop(&mut self) {
        if let Some(task) = self
            .0
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

/// A connection to the hub that survives key rotation.
///
/// A task owned by the dialler subscribes to `KeyRotationPending`. On an
/// announcement naming this principal it reads the new key from the
/// principal's own key directory, dials a second session under it and
/// makes that the current one. The rotation does not depend on the
/// application calling [`Self::asked`] or any other method in time.
///
/// Across the swap:
/// - The hub carries new requests to the new session and closes the old
///   one only when every request it had carried there is answered or
///   timed out. [`Self::asked`] reads both sessions until then, and each
///   request is answered on the session it arrived on.
/// - [`Events`] subscribes on the new session before it leaves the old
///   one. No event is lost; one published while both subscriptions are
///   registered is read twice.
/// - [`Self::daemon_id`] changes, because the id derives from the key.
///
/// A dialler is a handle: a clone is the same session, for a task that asks
/// or tells on it beside the one that is asked. [`Self::leave`] ends the
/// session once every other handle is dropped.
#[derive(Clone)]
pub struct Dialler {
    // Declared in the order they are dropped: a handle has let go of the
    // session and of the rotation task before it is counted as dropped.
    inner: Arc<Inner>,
    rotations: Arc<Rotations>,
    /// Held by every handle. [`Inner::handles`] reports when none is left.
    held: watch::Receiver<()>,
}

impl Dialler {
    /// Join the bus `layout` places, as `principal`: to the hub its
    /// published endpoint names, under the key the hub wrote for this
    /// principal, which admits it under its name at the level the hub
    /// registered it at. Tried as `attempts` says; each attempt reads the
    /// endpoint and the key anew.
    ///
    /// # Errors
    ///
    /// The last attempt's [`JoinError`].
    pub async fn join(
        owner: &Arc<Governance>,
        layout: &Layout,
        principal: Principal,
        attempts: Attempts,
    ) -> Result<Self, JoinError> {
        let mut left = attempts.most.get();
        loop {
            match Self::join_once(owner, layout, principal).await {
                Ok(joined) => return Ok(joined),
                Err(error) if left > 1 => {
                    left -= 1;
                    tracing::debug!(%error, left, "bus not joined; trying again");
                    tokio::time::sleep(attempts.apart).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn join_once(
        owner: &Arc<Governance>,
        layout: &Layout,
        principal: Principal,
    ) -> Result<Self, JoinError> {
        let socket = layout.bus_socket().map_err(KeyError::from)?;
        let published = layout.clone();
        let hub = keys::off_thread(move || keys::read_endpoint(&published)).await?;
        let session = Self::dial(owner, layout, principal, &socket, &hub).await?;
        let inner = Arc::new(Inner {
            layout: layout.clone(),
            principal,
            socket,
            hub,
            announcement: Mutex::new(None),
            session: RwLock::new(Arc::new(session)),
            retired: RwLock::new(None),
            arrived: tokio::sync::Mutex::new(None),
            swaps: watch::Sender::new(0),
            handles: watch::Sender::new(()),
        });
        let held = inner.handles.subscribe();
        let following = tokio::spawn(follow_rotations(Arc::clone(&inner)));
        let rotations = Arc::new(Rotations(Mutex::new(Some(following))));
        Ok(Self {
            inner,
            rotations,
            held,
        })
    }

    /// Dials the hub `hub` names at `socket` as `principal`, under the key
    /// `layout` places for it now and the Noise protocol the hub published.
    async fn dial(
        owner: &Arc<Governance>,
        layout: &Layout,
        principal: Principal,
        socket: &std::path::Path,
        hub: &Endpoint,
    ) -> Result<Session, JoinError> {
        let held = layout.clone();
        let own = keys::off_thread(move || keys::read(&held, principal.name())).await?;
        // Taken from the keypair that is dialled with, not from a second
        // read of the file, which the hub may have replaced in between.
        let public: [u8; KEY_LEN] = own
            .public
            .as_slice()
            .try_into()
            .map_err(|_| JoinError::NotTheKeyAnnounced)?;
        // The highest level open-sesame states: the hub's admission lowers
        // it to what this end's key is registered at.
        let proposal = HandshakeConfig::new(
            CapabilityBits::MANDATORY_V1,
            clearance(SecurityLevel::SecretsOnly),
        )
        .with_noise(hub.suite());
        let id = daemon_id(&peer_id_of(&own.public));
        let client = IpcClient::connect(
            socket,
            &hub.public_key,
            &own,
            SessionConfig::default(),
            proposal,
        )
        .await
        .map_err(|cause| JoinError::Session(PrivateCause::new(cause)))?;
        Ok(Session {
            owner: Arc::clone(owner),
            client,
            public,
            id,
        })
    }
}

impl Inner {
    /// Returns the current session.
    fn current(&self) -> Arc<Session> {
        Arc::clone(&self.session.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Returns the session held before the last rotation, while the hub
    /// has not closed it.
    fn retired(&self) -> Option<Arc<Session>> {
        self.retired
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Lets go of `ended` if it is still the retired session.
    fn forget_retired(&self, ended: &Arc<Session>) {
        let mut retired = self.retired.write().unwrap_or_else(PoisonError::into_inner);
        if retired
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(held, ended))
        {
            *retired = None;
        }
    }

    /// Dials under the `announced` key and makes that session current; the
    /// session before is kept as retired. Returns `false` without dialling
    /// when the current session already uses that key.
    ///
    /// Retries per `attempts` while the key on disk differs from
    /// `announced`: the hub writes the key file before it publishes, but a
    /// later rotation may be replacing it.
    ///
    /// # Errors
    ///
    /// The last attempt's [`JoinError`]. The current session is kept.
    async fn dial_again(
        &self,
        announced: [u8; KEY_LEN],
        attempts: Attempts,
    ) -> Result<bool, JoinError> {
        if self.current().public == announced {
            return Ok(false);
        }
        let mut left = attempts.most.get();
        let session = loop {
            let (layout, name) = (self.layout.clone(), self.principal.name());
            let dialled = match keys::off_thread(move || keys::read_public(&layout, name)).await {
                Ok(held) if held == announced => {
                    Dialler::dial(
                        &self.current().owner,
                        &self.layout,
                        self.principal,
                        &self.socket,
                        &self.hub,
                    )
                    .await
                }
                Ok(_) => Err(JoinError::NotTheKeyAnnounced),
                Err(error) => Err(JoinError::Key(error)),
            };
            match dialled {
                // The key can change between `read_public` and `dial`. The
                // session is then under a newer key, and the event for that
                // key finds it current.
                Ok(session) => break session,
                Err(error) if left > 1 => {
                    left -= 1;
                    tracing::debug!(%error, left, "not dialled again under the rotated key; trying again");
                    tokio::time::sleep(attempts.apart).await;
                }
                Err(error) => return Err(error),
            }
        };
        let id = session.id;
        let session = Arc::new(session);
        // The retired slot is set before the current one, so a reader that
        // sees the new session current also finds the old one retired.
        let before = self.current();
        *self.retired.write().unwrap_or_else(PoisonError::into_inner) = Some(before);
        *self.session.write().unwrap_or_else(PoisonError::into_inner) = session;
        self.swaps
            .send_modify(|swaps| *swaps = swaps.wrapping_add(1));
        tracing::info!(
            audit = "key-management",
            event_type = "session-replaced",
            principal = self.principal.name(),
            daemon_id = %id,
            "in session with the hub under the rotated key"
        );
        Ok(true)
    }

    /// Publishes `Event::DaemonStarted` with `announcement` under the
    /// daemon id of the session this end has now, at `Internal`.
    async fn announce(&self, announcement: DaemonAnnouncement) -> Result<(), TellError> {
        self.current()
            .announce(|daemon_id| Event::DaemonStarted {
                daemon_id,
                announcement,
            })
            .await
    }

    /// Announces this end again on the session it took under a rotated
    /// key, when it had announced itself: its daemon id is its key's, so
    /// what it stated under the id before no longer names it. An end that
    /// announced nothing (the user's CLI) announces nothing.
    async fn announce_again(&self) {
        let announced = self
            .announcement
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(announcement) = announced else {
            return;
        };
        if let Err(error) = self.announce(announcement).await {
            tracing::error!(
                audit = "key-management",
                principal = self.principal.name(),
                %error,
                "not announced under the rotated key: the hub holds no announcement for this end's new id"
            );
        }
    }

    /// Subscribes to `KeyRotationPending` on `session`. Logs an error and
    /// returns `None` when the hub does not register the subscription.
    async fn rotations_on(&self, session: &Session) -> Option<Subscription> {
        match session
            .client
            .subscribe(&[Topic::named(ROTATION_PENDING)], &[], ROTATIONS_WITHIN)
            .await
        {
            Ok(subscription) => Some(subscription),
            Err(error) => {
                tracing::error!(
                    audit = "key-management",
                    principal = self.principal.name(),
                    %error,
                    "not subscribed to the rotations of keys: this end will not hear its key rotated"
                );
                None
            }
        }
    }
}

/// Follows the hub's rotations of this principal's key for as long as the
/// dialler has a session: the body of [`Rotations`]' task.
///
/// The subscription is made on the new session before the one on the old
/// session is dropped, so an announcement published during a swap is heard
/// on one of them.
async fn follow_rotations(inner: Arc<Inner>) {
    let mut session = inner.current();
    let mut rotations = inner.rotations_on(&session).await;
    loop {
        let Some(subscription) = rotations.as_mut() else {
            // Not subscribed. `Hub::finalize_rotation` closes a session
            // left under the old key, and the daemon's supervisor restarts
            // it under the new one.
            session.client.closed().await;
            return;
        };
        let announced = match subscription.recv().await {
            Some(published) => read(&session.owner, &published).await,
            // The subscription ended with its session.
            None => return,
        };
        let rotated = announced.map(|read| match *read.event {
            Event::KeyRotationPending {
                principal,
                new_pubkey,
                ..
            } if principal == inner.principal => Some(new_pubkey.into_array()),
            // Another end's key.
            _ => None,
        });
        match rotated {
            Ok(Some(new_pubkey)) => {
                match inner.dial_again(new_pubkey, Attempts::BESIDE_THE_HUB).await {
                    Ok(true) => {
                        let now = inner.current();
                        let on_new = inner.rotations_on(&now).await;
                        session = now;
                        rotations = on_new;
                        inner.announce_again().await;
                    }
                    Ok(false) => {}
                    Err(error) => tracing::error!(
                        audit = "key-management",
                        event_type = "session-not-replaced",
                        principal = inner.principal.name(),
                        %error,
                        "not in session under the rotated key: the hub closes this session when the rotation ends"
                    ),
                }
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "an announcement of a rotated key is no event"),
        }
    }
}

/// Decodes a published event.
async fn read(owner: &Governance, published: &Published) -> Result<Read, WireError> {
    let deadline = tokio::time::Instant::now() + wire::Frame::<Event>::TIMEOUT;
    let event = wire::hold(owner, deadline, &published.payload).await?;
    Ok(Read {
        event,
        missed: published.missed,
    })
}

/// Returns the next event already queued on `subscription`, without
/// waiting for one.
fn queued(subscription: &mut Subscription) -> Option<Published> {
    let mut next = std::pin::pin!(subscription.recv());
    match next.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(published) => published,
        Poll::Pending => None,
    }
}

/// The next delivery on `session`; never, with no session.
async fn inbound_of(session: Option<&Session>) -> Option<Inbound> {
    match session {
        Some(session) => session.client.recv().await,
        None => std::future::pending().await,
    }
}

impl Dialler {
    /// This end's daemon id: the one the hub and every daemon it asks
    /// know it by, made from the key it is in session under. It changes
    /// when the key is rotated: what states it asks for it then, and
    /// keeps no copy.
    #[must_use]
    pub fn daemon_id(&self) -> DaemonId {
        self.inner.current().id
    }

    /// The level the session was admitted at: the highest this end asks,
    /// tells or is told anything at.
    ///
    /// # Errors
    ///
    /// [`NotALevel`] when the hub admitted the session at a clearance that
    /// is none of open-sesame's levels: the hub is not open-sesame's.
    pub fn level(&self) -> Result<SecurityLevel, NotALevel> {
        level(self.inner.current().client.agreed_clearance())
    }

    /// Ask `request` at `at` and wait up to `within` for its answer, the
    /// wait for room to send it included. The answer is held: a secret in it
    /// is in the protected pages it was decoded into, and nowhere else.
    ///
    /// # Errors
    ///
    /// [`AskError`]: refused with a reason, unanswered, the session ended,
    /// or not sent.
    pub async fn ask(
        &self,
        request: &Request,
        at: SecurityLevel,
        within: Duration,
    ) -> Result<Held<Reply>, AskError> {
        let deadline = tokio::time::Instant::now() + within;
        let session = self.inner.current();
        let payload = wire::encode(&session.owner, deadline, request).await?;
        let answered = session
            .client
            .request_reply(
                payload.as_ref(),
                clearance(at),
                deadline.saturating_duration_since(tokio::time::Instant::now()),
            )
            .await?;
        drop(payload);
        Ok(wire::hold(&session.owner, deadline, &answered.payload).await?)
    }

    /// Tell the hub `event` at `at`: it carries the event to whoever
    /// subscribed to its topic, if this end is one that may publish it.
    /// The hub has it in order with everything else this end sends.
    ///
    /// # Errors
    ///
    /// [`TellError`]: nothing was sent.
    pub async fn publish(&self, event: &Event, at: SecurityLevel) -> Result<(), TellError> {
        self.inner.current().publish(event, at).await
    }

    /// Publishes `Event::DaemonStarted` for this daemon at `Internal`, and
    /// keeps `announcement`: the dialler publishes it again on each
    /// session it takes under a rotated key, so the announcement at
    /// startup and the one after a rotation are the same value.
    ///
    /// The three `announce_*` methods fill in [`Self::daemon_id`] at the
    /// moment of sending. The id derives from the session key and changes
    /// on key rotation, and the hub refuses a lifecycle event whose id is
    /// not the sender's current one.
    ///
    /// # Errors
    ///
    /// As [`Self::publish`]. The announcement is kept either way.
    pub async fn announce_started(
        &self,
        announcement: DaemonAnnouncement,
    ) -> Result<(), TellError> {
        *self
            .inner
            .announcement
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(announcement.clone());
        self.inner.announce(announcement).await
    }

    /// Publishes `Event::ConfigReloaded` for this daemon at `Internal`.
    ///
    /// # Errors
    ///
    /// As [`Self::publish`].
    pub async fn announce_reloaded(&self, revision: ConfigRevision) -> Result<(), TellError> {
        self.inner
            .current()
            .announce(|daemon_id| Event::ConfigReloaded {
                daemon_id,
                revision,
            })
            .await
    }

    /// Publishes `Event::DaemonStopped` for this daemon at `Internal`.
    ///
    /// # Errors
    ///
    /// As [`Self::publish`].
    pub async fn announce_stopped(&self) -> Result<(), TellError> {
        self.inner
            .current()
            .announce(|daemon_id| Event::DaemonStopped {
                daemon_id,
                reason: sesame_types::v1::DaemonStop::Shutdown,
            })
            .await
    }

    /// Subscribe to the events named `names` (`Event::name`), waiting up
    /// to `within` for the hub to register the subscription. The
    /// subscription follows this end to the session it takes when its key
    /// is rotated.
    ///
    /// # Errors
    ///
    /// As `IpcClient::subscribe`.
    pub async fn events(
        &self,
        names: &[&str],
        within: Duration,
    ) -> Result<Events<'_>, SubscribeError> {
        let topics: Vec<Topic> = names.iter().map(|name| Topic::named(name)).collect();
        // Before the session is read: a swap after this is seen as a change.
        let swapped = self.inner.swaps.subscribe();
        let on = self.inner.current();
        let subscription = on.client.subscribe(&topics, &[], within).await?;
        Ok(Events {
            dialler: self,
            topics,
            within,
            on,
            subscription,
            swapped,
            before: None,
            held: VecDeque::new(),
        })
    }

    /// The next request this end is asked, as the end that serves `R`;
    /// `None` when the session has ended with none taken in its place. A
    /// payload that is no request (`Malformed`), and a request another end
    /// serves (`NotServed`: the hub carries here only what this end
    /// serves), is refused to its asker here and the next awaited.
    ///
    /// After a key rotation the session held before is read as well, until
    /// the hub closes it: a request the hub carried there before the swap
    /// is returned from here and answered on that session.
    ///
    /// Cancel-safe: a request being read when the wait is dropped is read
    /// by the next, and a refusal is sent by a task of its own.
    pub async fn asked<R: Serves>(&self) -> Option<Served<R>> {
        let mut arrived = self.inner.arrived.lock().await;
        loop {
            if arrived.is_none() {
                *arrived = Some(self.arrival(R::SERVER).await?);
            }
            let read = match &*arrived {
                Some(request) => {
                    receive::<R>(
                        &request.owner,
                        request.deadline,
                        &request.payload,
                        request.clearance,
                    )
                    .await
                }
                None => continue,
            };
            // Read whole: from its taking to its return nothing is awaited.
            let Some(Arrived {
                owner,
                answer,
                deadline,
                ..
            }) = arrived.take()
            else {
                continue;
            };
            match read {
                Ok((asker, selected, at)) => {
                    return Some(selected.asked(&owner, asker, at, answer, deadline));
                }
                Err(failure) => {
                    failure.report(R::SERVER);
                    tokio::spawn(async move {
                        if let Err(error) = answer
                            .reject_when_room(failure.refusal().code(), failure.detail())
                            .await
                        {
                            tracing::debug!(%error, "a request's refusal not sent");
                        }
                    });
                }
            }
        }
    }

    /// The next request that arrives for `server`, this end, unread; `None`
    /// as [`Self::asked`]. Cancel-safe: nothing is awaited once a delivery
    /// is taken.
    async fn arrival(&self, server: Daemon) -> Option<Arrived> {
        loop {
            // Before the sessions are read: a swap after this wakes the
            // wait below.
            let mut swapped = self.inner.swaps.subscribe();
            let session = self.inner.current();
            let retired = self.inner.retired();
            let heard = tokio::select! {
                biased;
                inbound = inbound_of(retired.as_deref()) => Heard::OnRetired(inbound),
                inbound = session.client.recv() => Heard::OnCurrent(inbound),
                // The sender is in `self.inner`, so it is not dropped.
                _ = swapped.changed() => Heard::Swapped,
            };
            let inbound = match heard {
                Heard::OnCurrent(Some(inbound)) | Heard::OnRetired(Some(inbound)) => inbound,
                Heard::Swapped => continue,
                Heard::OnRetired(None) => {
                    // The hub closed it: nothing more arrives on it.
                    if let Some(ended) = &retired {
                        self.inner.forget_retired(ended);
                    }
                    continue;
                }
                Heard::OnCurrent(None) => {
                    // The session this end was reading ended. It is the
                    // dialler's end only if it is still the session it has.
                    if Arc::ptr_eq(&session, &self.inner.current()) {
                        return None;
                    }
                    continue;
                }
            };
            match inbound {
                Inbound::Request(delivered) => {
                    return Some(Arrived {
                        owner: Arc::clone(&session.owner),
                        deadline: tokio::time::Instant::now() + delivered.reply_within,
                        payload: delivered.payload,
                        clearance: delivered.sender_clearance,
                        answer: delivered.answer,
                    });
                }
                // The hub refused what this end told it: an event that is
                // not this end's to publish, or one the hub had no room
                // for. The publisher has no other word of it, so it is
                // said where an operator reads.
                Inbound::Reject {
                    rejected_message_id,
                    reason_code,
                    detail: _,
                } => {
                    let refusal = Refusal::of(reason_code);
                    tracing::error!(
                        audit = "security",
                        %rejected_message_id,
                        ?reason_code,
                        ?refusal,
                        served = server.name(),
                        "the hub refused an event this end told it: its subscribers and the hub's record do not have it"
                    );
                }
                // What the hub of open-sesame's sends no dialler: named,
                // so that a kind the transport adds is decided here.
                Inbound::Notify { message_id, .. } => {
                    tracing::warn!(%message_id, "the hub sent a notification, which no dialler of open-sesame's is sent");
                }
                Inbound::ContentRevoked { .. }
                | Inbound::TransferHeld { .. }
                | Inbound::ArenaWrite { .. }
                | Inbound::DmaBuf { .. } => {
                    tracing::warn!(
                        "the hub sent a transfer's or an arena's frame, which no dialler of open-sesame's is sent"
                    );
                }
            }
        }
    }

    /// Completes when the session this end has ended with nothing taken
    /// in its place, with how.
    pub async fn closed(&self) -> SessionOutcome {
        loop {
            let session = self.inner.current();
            let outcome = session.client.closed().await;
            if Arc::ptr_eq(&session, &self.inner.current()) {
                return outcome;
            }
        }
    }

    /// Leave: once every other handle of this dialler is dropped, what this
    /// end has sent is written and the session ends. A call in flight on
    /// another handle therefore finishes first. A session retired by a key
    /// rotation is dropped; the hub is closing it.
    ///
    /// It has no deadline of its own, and does not complete while another
    /// handle is kept: a caller ends or lets go of the tasks it gave
    /// handles to before it leaves.
    pub async fn leave(self) {
        let Self {
            inner,
            rotations,
            held,
        } = self;
        // This handle's own hold; the wait is for the others.
        drop(held);
        inner.handles.closed().await;
        // No handle is left to dial again for, and the task lets go of
        // the sessions.
        rotations.stop().await;
        // Every other holder is gone: each handle let go of the session
        // before it was counted as dropped, and the rotation task has
        // ended. A holder left would be this module's defect, and the
        // session would then end unwritten when that holder lets go.
        let Some(inner) = Arc::into_inner(inner) else {
            tracing::error!(
                "the dialler is still held after its last handle and its rotation task: the session ends unwritten"
            );
            return;
        };
        let Inner {
            session,
            retired,
            arrived,
            ..
        } = inner;
        // A request still unread goes unanswered, which its asker is told
        // before the session ends.
        drop((retired, arrived));
        if let Some(session) =
            Arc::into_inner(session.into_inner().unwrap_or_else(PoisonError::into_inner))
        {
            session.client.shutdown().await;
        } else {
            tracing::error!(
                "the session is still held after its dialler's last handle: it ends unwritten"
            );
        }
    }
}

/// Read the request `payload` carries. Its route is read in the frame first,
/// so a request another daemon serves acquires no storage for its secret
/// here; then it is constructed once and held.
async fn receive<R: Serves>(
    owner: &Governance,
    deadline: tokio::time::Instant,
    payload: &[u8],
    clearance: Clearance,
) -> Result<(Asker, Selected<R, Carried>, SecurityLevel), ReceiveError> {
    let at = level(clearance).map_err(|_| ReceiveError::InvalidClearance)?;
    let route = {
        let inspected = wire::inspect_async::<Carried>(owner, deadline, payload).await?;
        inspected.view().request.route()
    };
    addressed_to::<R>(route)?;
    let held = wire::hold::<Carried>(owner, deadline, payload).await?;
    let asker = held.asker;
    let selected = Selected::of(held, |carried| &carried.request)?;
    Ok((asker, selected, at))
}

/// The name of the event the hub announces a rotated key by
/// (`Event::name`).
const ROTATION_PENDING: &str = "KeyRotationPending";

/// What an end waiting for its next request heard first.
enum Heard {
    OnCurrent(Option<Inbound>),
    OnRetired(Option<Inbound>),
    /// The session was replaced: both are read anew.
    Swapped,
}

impl std::fmt::Debug for Dialler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let session = self.inner.current();
        f.debug_struct("Dialler")
            .field("principal", &self.inner.principal)
            .field("id", &session.id)
            .field("client", &session.client)
            .finish_non_exhaustive()
    }
}

/// The events of one subscription.
pub struct Events<'dialler> {
    dialler: &'dialler Dialler,
    topics: Vec<Topic>,
    within: Duration,
    /// The session the subscription is on.
    on: Arc<Session>,
    subscription: Subscription,
    /// Changes when the dialler's session is replaced.
    swapped: watch::Receiver<u64>,
    /// The subscription on the session before, until it is ended and what
    /// it holds is in `held`.
    before: Option<Subscription>,
    /// Events taken from a subscription and not yet returned. Each is here
    /// until it is read whole.
    held: VecDeque<Published>,
}

/// What [`Events::next`] heard first.
enum Next {
    Published(Option<Published>),
    Swapped,
}

/// An event read from a subscription.
pub struct Read {
    pub event: Held<Event>,
    /// How many events on its topic were published since the last this
    /// subscription yielded and were not yielded: this end was not
    /// reading.
    pub missed: u32,
}

impl std::fmt::Debug for Read {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Read")
            .field("event", &self.event.name())
            .field("missed", &self.missed)
            .finish()
    }
}

impl Events<'_> {
    /// The next event; `None` when the session has ended with none taken
    /// in its place, or the hub did not register the subscription again
    /// on the session that was.
    ///
    /// Cancel-safe: what a dropped wait had begun, the reading of an event
    /// or the move to another session, the next one completes.
    ///
    /// # Errors
    ///
    /// `WireError` for a payload that is no event; the subscription goes
    /// on.
    pub async fn next(&mut self) -> Option<Result<Read, WireError>> {
        loop {
            if let Some(published) = self.held.front() {
                let read = read(&self.on.owner, published).await;
                self.held.pop_front();
                return Some(read);
            }
            if self.before.is_some() {
                self.collect_before().await;
                continue;
            }
            // Decided by the session it is on, not by having seen the
            // swap: a wait dropped after the swap woke it has seen it.
            if !self.follow().await {
                return None;
            }
            let next = tokio::select! {
                biased;
                published = self.subscription.recv() => Next::Published(published),
                // The sender is in the dialler, which this borrows.
                _ = self.swapped.changed() => Next::Swapped,
            };
            match next {
                Next::Published(Some(published)) => self.held.push_back(published),
                // The session the subscription was on ended: the end of
                // this one too, unless another was taken in its place.
                Next::Published(None) if Arc::ptr_eq(&self.dialler.inner.current(), &self.on) => {
                    return None;
                }
                Next::Published(None) | Next::Swapped => {}
            }
        }
    }

    /// Moves the subscription to the dialler's current session, if that is
    /// not the one it is on. Returns `false` when the hub does not register
    /// it there.
    ///
    /// The subscription is registered on the new session first; the old one
    /// is kept in `before` until [`Self::collect_before`] ends it. An event
    /// published between those two steps is in both and is returned twice;
    /// none is lost.
    async fn follow(&mut self) -> bool {
        let now = self.dialler.inner.current();
        if Arc::ptr_eq(&now, &self.on) {
            return true;
        }
        let subscription = match now.client.subscribe(&self.topics, &[], self.within).await {
            Ok(subscription) => subscription,
            Err(error) => {
                tracing::error!(%error, "a subscription not made again on the session taken under the rotated key");
                return false;
            }
        };
        self.before = Some(std::mem::replace(&mut self.subscription, subscription));
        self.on = now;
        true
    }

    /// Ends the subscription on the session before and keeps what it still
    /// holds for `next`. A wait dropped meanwhile leaves it to be ended
    /// again, which the hub answers as it did the first time.
    async fn collect_before(&mut self) {
        if let Some(before) = &mut self.before {
            if let Err(error) = before.leave(&self.topics, self.within).await {
                // The old session ended first, or the hub did not answer in
                // time. What is queued is still taken below.
                tracing::debug!(%error, "the subscription on the session before not ended by its answer");
            }
            while let Some(published) = queued(before) {
                self.held.push_back(published);
            }
        }
        self.before = None;
    }
}
