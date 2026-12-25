//! The hub: the one listener of open-sesame's bus, held by the profile
//! daemon.
//!
//! Every other end has a session with the hub and with nobody else. The
//! hub does four things with them:
//!
//! - a request an end asks is held to who may ask it (`serve::askers`)
//!   and refused from any other end; then it is answered by the hub's own
//!   application when the hub serves it ([`Hub::asked`]), and otherwise
//!   carried to the one daemon that serves it (`Request::server`), with
//!   the asker stated as the hub admitted it; that daemon's answer, its
//!   refusal, or its absence is the asker's answer;
//! - an event an end tells the hub is held to who may publish it
//!   (`serve::publisher`), given to the hub's own application
//!   ([`Hub::told`]), and published to every other session that subscribed
//!   to its topic and is admitted at its level;
//! - the hub asks a daemon of its own accord ([`Hub::ask`]) and publishes
//!   its own events ([`Hub::publish`]);
//! - it admits ends by the registry of keys it issued: each daemon and
//!   the user under its own (`sesame_types::v1::Principal`), and no other key.
//!
//! Nothing here waits in a router's callback: a request carried on is
//! carried by a task of its own, bounded by the time its asker stated.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rekindle_transport_ipc::v4::client::RequestReplyError;
use rekindle_transport_ipc::v4::config::ServerConfig;
use rekindle_transport_ipc::v4::crypto::noise::{NoiseSuite, StaticKeypair};
use rekindle_transport_ipc::v4::io::read_task::SessionOutcome;
use rekindle_transport_ipc::v4::router::{
    ConnectionInfo, ConnectionPhase, Delivery, FrameRouter, Refused,
};
use rekindle_transport_ipc::v4::server::{ConnectionHandle, IpcServer, ServerError};
use rekindle_transport_ipc::v4::session::admission::{PeerAdmission, Quota, Registry, peer_id_of};
use rekindle_transport_ipc::v4::session::handshake::HandshakeConfig;
use rekindle_transport_ipc::v4::stream::flow_control::HeldBuf;
use rekindle_transport_ipc::v4::stream::resume::Held;
use rekindle_transport_ipc::v4::streaming::dmabuf::DmaBufRef;
use rekindle_transport_ipc::v4::streaming::{SharedMemRef, SlotData};
use rekindle_transport_ipc::v4::topics::{Fanout, PublishError, Topic, Topics};
use rekindle_transport_ipc::v4::wire::capability::CapabilityBits;
use rekindle_transport_ipc::v4::wire::clearance::Clearance;
use rekindle_transport_ipc::v4::wire::failure::FailureCode;
use rekindle_transport_ipc::v4::wire::outbound::OutboundFrame;
use sesame_layout::v1::Layout;
use sesame_types::v1::{
    AuditConnections, Connections, Daemon, DaemonId, DaemonRequest, Event, HubRequest,
    MessageStorage, NoiseCipher, NoiseHash, Reply, Request, RequestFrame, SecurityLevel, Serves,
    SessionMeasured, exact,
};
#[cfg(test)]
use sesame_types::v1::{BorrowedRequest, SensitiveBytes};
use tokio::sync::{mpsc, watch};

use super::carried::{Asker, Carried, Refusal, daemon_id};
use super::dialler::{AskError, Asked};
use super::keys::{self, Endpoint, KeyError};
use super::level::{clearance, level};
use super::serve::{AskedOfADaemon, Served, askers, publisher};
use super::wire::{self, WireError};
use sesame_types::v1::Principal;
use sesame_types::v1::exact::driver::{Governance, Scope};

/// An event an end told the hub, which the hub has carried on.
pub struct Told {
    /// The daemon that published it, as its session was admitted.
    pub publisher: Daemon,
    pub event: Event,
    pub level: SecurityLevel,
}

impl std::fmt::Debug for Told {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Told")
            .field("publisher", &self.publisher)
            .field("event", &self.event.name())
            .field("level", &self.level)
            .finish()
    }
}

#[test]
fn delivery_diagnostics_identify_the_event_without_rendering_its_fields() {
    let told = Told {
        publisher: Daemon::Input,
        event: Event::MacroTriggered {
            macro_id: "private-id".into(),
            expansion_preview: sesame_types::v1::GuardedText::try_from("private-preview").unwrap(),
        },
        level: SecurityLevel::Internal,
    };
    assert_eq!(
        format!("{told:?}"),
        r#"Told { publisher: Input, event: "MacroTriggered", level: Internal }"#
    );
    let read = super::dialler::Read {
        event: told.event,
        missed: 3,
    };
    assert_eq!(
        format!("{read:?}"),
        r#"Read { event: "MacroTriggered", missed: 3 }"#
    );
}

/// How much the hub's own application may leave unread before the ends
/// that ask and tell it are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inboxes {
    /// Requests the hub serves, asked and not yet taken.
    pub asked: usize,
    /// Events told and not yet taken.
    pub told: usize,
    /// Refusals made and not yet taken.
    pub refused: usize,
    /// How many refusals one session may cause in its life (a request it
    /// may not ask, an event it may not publish, a payload that is no
    /// message) before the hub closes it: each costs the hub a decision
    /// and a record, and an end that keeps to the protocol causes none.
    pub most_refusals: u32,
}

impl Default for Inboxes {
    fn default() -> Self {
        Self {
            asked: 64,
            told: 256,
            refused: 256,
            most_refusals: 1024,
        }
    }
}

/// What an end sent that the hub refused because that end is not one that
/// may send it: the hub's decision, for its application to record where
/// decisions are recorded. Who was refused is what the session's admission
/// established, never anything the refused message states.
#[derive(Debug)]
pub struct RefusedSend {
    /// The name the end was admitted under.
    pub principal: Option<String>,
    /// Its daemon id: its key's.
    pub sender: DaemonId,
    pub what: RefusedWhat,
}

/// What was refused, and of whom it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusedWhat {
    /// A request (`Request::name`) of the daemon that serves it.
    Request { name: &'static str, server: Daemon },
    /// An event (`Event::name`) that is another end's to publish, or that
    /// names a daemon its sender is not.
    Event { name: &'static str },
    /// The session itself: it caused `refusals`, one more than a session
    /// may (`Inboxes::most_refusals`), and the hub closed it.
    Session { refusals: u32 },
}

/// What the hub's routers share.
struct Sessions {
    owner: Arc<Governance>,
    /// The session of each daemon admitted under its name: the one a
    /// request it serves is carried to.
    daemons: Mutex<HashMap<Daemon, ConnectionHandle>>,
    /// Each daemon's admissions since the hub started
    /// ([`Hub::sessions`]).
    admissions: Mutex<HashMap<Daemon, Admissions>>,
    /// Every live session that has a principal, including the user's.
    /// `daemons` holds only the newest session per daemon; a daemon whose
    /// key is in rotation also holds the session under its key before.
    named: Mutex<Vec<Named>>,
    asked: mpsc::Sender<Asked<Served<HubRequest>>>,
    told: mpsc::Sender<Told>,
    refused: mpsc::Sender<RefusedSend>,
    /// The most refusals a session may cause (`Inboxes::most_refusals`).
    most_refusals: u32,
    /// Every live session, for events: set once the listener is bound.
    topics: OnceLock<Topics>,
    /// Counts the daemons' sessions taken into `daemons`.
    /// [`Hub::in_session`] watches it, so a wait for a daemon ends at its
    /// admission and at nothing else.
    joins: watch::Sender<u64>,
}

/// The sessions of one daemon the hub has admitted.
struct Admissions {
    count: u64,
    /// When the latest was admitted.
    latest: Instant,
}

/// A live session that has a principal.
struct Named {
    handle: ConnectionHandle,
    /// Requests carried to this session and not yet settled
    /// ([`Carrying`]).
    carried: usize,
    /// Set when a newer session of the same daemon joined. No new request
    /// is carried here; the session is closed once `carried` is zero.
    retiring: bool,
    /// Set once the closing GOODBYE is queued, so it is queued once.
    closing: bool,
}

impl Named {
    /// Queues the closing GOODBYE with `reason`, unless already queued.
    fn close(&mut self, reason: FailureCode) {
        if std::mem::replace(&mut self.closing, true) {
            return;
        }
        // A drain of none stated: the peer's own.
        if let Err(error) = self
            .handle
            .outbound_tx
            .send(OutboundFrame::goodbye(reason, Duration::ZERO))
        {
            tracing::debug!(conn_id = self.handle.conn_id, %error, "the closing GOODBYE not queued: the session is ending already");
        }
    }
}

/// One request carried to a session and not yet settled. A retiring
/// session is closed when its last one is dropped: a GOODBYE moves the
/// session to `Draining`, which refuses replies, so it is sent only after
/// every reply owed on the session has arrived or timed out.
struct Carrying {
    sessions: Arc<Sessions>,
    conn_id: u64,
}

impl Drop for Carrying {
    fn drop(&mut self) {
        let mut named = self
            .sessions
            .named
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(held) = named
            .iter_mut()
            .find(|held| held.handle.conn_id == self.conn_id)
        else {
            return;
        };
        held.carried = held.carried.saturating_sub(1);
        if held.retiring && held.carried == 0 {
            held.close(FailureCode::NoError);
        }
    }
}

impl Sessions {
    /// Returns the session requests for `served_by` are carried to, with
    /// one request counted against it until the guard is dropped.
    ///
    /// The session is chosen and counted under the lock `joined` retires
    /// sessions under, so a session is never retired and closed between
    /// being chosen and being counted.
    fn carry_to(self: &Arc<Self>, served_by: Daemon) -> Option<(ConnectionHandle, Carrying)> {
        let mut named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        let to = self
            .daemons
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&served_by)
            .cloned()?;
        if let Some(held) = named
            .iter_mut()
            .find(|held| held.handle.conn_id == to.conn_id)
        {
            held.carried += 1;
        }
        let carrying = Carrying {
            sessions: Arc::clone(self),
            conn_id: to.conn_id,
        };
        Some((to, carrying))
    }

    /// Hand the hub's application a refusal to record. One it has no room
    /// for is logged as an error: the decision stands, its record is lost.
    fn refused(&self, info: &ConnectionInfo, what: RefusedWhat) {
        let record = RefusedSend {
            principal: info.principal.as_deref().map(str::to_owned),
            sender: daemon_id(&info.peer_id),
            what,
        };
        if let Err(error) = self.refused.try_send(record) {
            tracing::error!(conn_id = info.conn_id, ?what, %error, "a refusal not recorded: the hub's application has not taken those before it");
        }
    }

    /// Records a session admitted under a principal. A daemon's new
    /// session takes its name: requests it serves are carried there from
    /// now on, and each session the daemon had is retired.
    ///
    /// A retired session under the same key is a restarted daemon's dead
    /// predecessor and is closed at once. One under another key is the
    /// live session of a daemon that dialled again for a key rotation: it
    /// is closed when the requests already carried to it have settled, so
    /// none is lost to the swap.
    fn joined(&self, handle: &ConnectionHandle) {
        let Some(principal) = handle.principal.as_deref() else {
            return;
        };
        let mut named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(daemon) = named_daemon(Some(principal)) {
            for held in named
                .iter_mut()
                .filter(|held| held.handle.principal.as_deref() == Some(principal))
            {
                held.retiring = true;
                if held.handle.peer_id == handle.peer_id || held.carried == 0 {
                    held.close(FailureCode::NoError);
                }
            }
            self.daemons
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(daemon, handle.clone());
            let now = Instant::now();
            let mut admissions = self
                .admissions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let admitted = admissions.entry(daemon).or_insert(Admissions {
                count: 0,
                latest: now,
            });
            admitted.count += 1;
            admitted.latest = now;
            drop(admissions);
            // After the insert: a waiter woken by this finds the daemon.
            self.joins
                .send_modify(|joins| *joins = joins.wrapping_add(1));
        }
        named.push(Named {
            handle: handle.clone(),
            carried: 0,
            retiring: false,
            closing: false,
        });
    }

    /// Sends GOODBYE with `Refusal::Unauthorized` to every session of
    /// principal `name` whose key is not `current`, whatever is still
    /// carried to it. Returns the number of sessions closed.
    fn close_under_another_key(&self, name: &str, current: &[u8; 32]) -> usize {
        let current = peer_id_of(current);
        let mut named = self.named.lock().unwrap_or_else(PoisonError::into_inner);
        let mut closed = 0;
        for held in named.iter_mut().filter(|held| {
            held.handle.principal.as_deref() == Some(name) && held.handle.peer_id != current
        }) {
            tracing::warn!(
                audit = "key-management",
                conn_id = held.handle.conn_id,
                principal = name,
                "a session closed: it is under a key its principal no longer holds"
            );
            held.close(Refusal::Unauthorized.code());
            closed += 1;
        }
        closed
    }

    fn left(&self, info: &ConnectionInfo) {
        self.named
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|held| held.handle.conn_id != info.conn_id);
        let Some(daemon) = named_daemon(info.principal.as_deref()) else {
            return;
        };
        let mut daemons = self.daemons.lock().unwrap_or_else(PoisonError::into_inner);
        // Only its own entry: a successor may hold the name by now.
        if daemons
            .get(&daemon)
            .is_some_and(|held| held.conn_id == info.conn_id)
        {
            daemons.remove(&daemon);
        }
    }
}

/// The daemon a session admitted as `principal` is, if it is one. The hub
/// issues itself no key, so no session is the profile daemon's.
fn named_daemon(principal: Option<&str>) -> Option<Daemon> {
    principal
        .and_then(Daemon::named)
        .filter(|named| *named != Daemon::Profile)
}

#[derive(Clone)]
struct Forwarding {
    owner: Arc<Governance>,
    #[cfg(test)]
    frame_limit: usize,
    reserve: Arc<ReserveIdentity>,
}

type ReserveIdentity =
    dyn Fn(&str) -> Result<String, std::collections::TryReserveError> + Send + Sync;

/// One session's router.
pub struct HubRouter {
    forwarding: Forwarding,
    sessions: Arc<Sessions>,
    /// The session, for the hub to close it.
    handle: ConnectionHandle,
    /// The refusals the session's peer has caused.
    refusals: AtomicU32,
}

impl HubRouter {
    /// The hub refused what this session's peer sent because the peer may
    /// not send it: handed to the hub's application to record, and counted
    /// against the session ([`Self::caused`]).
    fn refused(&self, info: &ConnectionInfo, what: RefusedWhat) {
        self.sessions.refused(info, what);
        self.caused(info);
    }

    /// Count a refusal the session's peer caused. The one that takes it
    /// past what a session may cause closes the session (GOODBYE,
    /// `RateLimited`), once, and that too is recorded: a session's cost
    /// to the hub in decisions and records is bounded by its own conduct,
    /// and the end closed is told why.
    fn caused(&self, info: &ConnectionInfo) {
        let caused = self
            .refusals
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if caused != self.sessions.most_refusals.saturating_add(1) {
            return;
        }
        tracing::error!(
            audit = "security",
            conn_id = info.conn_id,
            principal = ?info.principal,
            refusals = caused,
            "a session closed: its peer caused more refusals than a session may"
        );
        self.sessions
            .refused(info, RefusedWhat::Session { refusals: caused });
        // A drain of none stated: the peer's own.
        if let Err(error) = self.handle.outbound_tx.send(OutboundFrame::goodbye(
            FailureCode::RateLimited,
            Duration::ZERO,
        )) {
            tracing::debug!(conn_id = info.conn_id, %error, "the closing GOODBYE not queued: the session is ending already");
        }
    }

    /// Carry the admitted frame to the daemon that serves it, on `to`, and give
    /// its answer to `answer`, within the time the asker stated.
    async fn carry(
        to: ConnectionHandle,
        carrying: Carrying,
        payload: wire::Payload,
        at: Clearance,
        within: Duration,
        answer: rekindle_transport_ipc::v4::router::Answer,
    ) {
        // Held until the daemon's answer is in hand or given up on, not
        // until the asker has taken it.
        let served = to.request_reply(payload.as_ref(), at, within).await;
        drop((payload, carrying));
        let answered = match served {
            Ok(reply) => answer.reply_when_room(wire::REPLIED, &reply.payload).await,
            Err(RequestReplyError::Rejected {
                reason_code,
                detail,
            }) => answer.reject_when_room(reason_code, &detail).await,
            Err(RequestReplyError::Timeout) => {
                answer
                    .reject_when_room(
                        FailureCode::ReplyTimeout,
                        "the daemon that serves the request did not answer in time",
                    )
                    .await
            }
            Err(RequestReplyError::SessionEnded(_)) => {
                answer
                    .reject_when_room(
                        Refusal::ServerAbsent.code(),
                        "the daemon that serves the request went away",
                    )
                    .await
            }
            // The request is above what its server's session is admitted
            // at: the asker may not have it carried there.
            Err(RequestReplyError::AboveClearance { .. }) => {
                answer
                    .reject_when_room(
                        Refusal::Unauthorized.code(),
                        "request above server clearance",
                    )
                    .await
            }
            // Not queued for its server (beyond a message, or the server's
            // session has no room or is closing): the hub's failure to
            // carry it, and no judgment of the asker.
            Err(RequestReplyError::NotQueued(_)) => {
                answer
                    .reject_when_room(Refusal::Failed.code(), "request could not be queued")
                    .await
            }
        };
        given(answered);
    }
}

/// Log an answer the session did not take: the asker is told by the
/// session that its request went unanswered.
fn given(answered: Result<(), rekindle_transport_ipc::v4::router::NotAnswered>) {
    if let Err(error) = answered {
        tracing::debug!(%error, "an answer not given");
    }
}

/// Only a malformed frame or a forbidden operation spends a peer refusal.
/// Keep the admission decision and the borrowed fields in the same call.
enum AdmissionError {
    Malformed,
    Denied(RefusedWhat),
    Storage(exact::EncodeError),
    Unavailable(WireError),
}

impl From<WireError> for AdmissionError {
    fn from(error: WireError) -> Self {
        match error.attribute_decode() {
            wire::DecodeFailure::Unavailable(cause) => Self::Unavailable(cause),
            wire::DecodeFailure::Invalid => Self::Malformed,
        }
    }
}

impl AdmissionError {
    fn refuse(self, penalize: impl FnOnce(Option<RefusedWhat>)) -> Refusal {
        match self {
            Self::Malformed => {
                penalize(None);
                Refusal::Malformed
            }
            Self::Denied(what) => {
                penalize(Some(what));
                Refusal::Unauthorized
            }
            Self::Storage(error) => {
                tracing::error!(%error, "carried request unavailable");
                Refusal::Failed
            }
            Self::Unavailable(error) => {
                tracing::error!(class = %error.codec_class(), "bus payload unavailable");
                Refusal::Failed
            }
        }
    }
}

struct Admitted<'frame> {
    asker: Asker,
    frame: RequestFrame<'frame>,
    at: SecurityLevel,
}

impl exact::Payload for Carried<()> {
    type Storage = Vec<u8>;
}

impl Admitted<'_> {
    // Postcard writes struct fields positionally. The unit field occupies
    // zero bytes, so this is exactly the prefix of the receiving Carried.
    fn forward(
        self,
        scope: &Scope<'_, wire::Frame<Carried>>,
    ) -> Result<wire::Payload, exact::EncodeError> {
        let prefix = Carried {
            asker: self.asker,
            request: (),
        };
        match self.frame.storage() {
            MessageStorage::Public(body) => body.prepend(scope, &prefix).map(wire::Payload::Plain),
            MessageStorage::Guarded(body) => {
                body.prepend(scope, &prefix).map(wire::Payload::Guarded)
            }
        }
    }
}

fn admit<'frame>(
    scope: &Scope<'_, wire::Frame<Request>>,
    payload: &'frame [u8],
    clearance: Clearance,
    principal: Option<&str>,
    peer: [u8; 32],
    reserve: impl FnOnce(&str) -> Result<String, std::collections::TryReserveError>,
) -> Result<Admitted<'frame>, AdmissionError> {
    let at = level(clearance).map_err(|_| AdmissionError::Malformed)?;
    let frame = wire::request(scope, payload)?;
    let request = frame.request();
    let Some(name) = principal.filter(|name| askers(request).admits(name)) else {
        return Err(AdmissionError::Denied(RefusedWhat::Request {
            name: request.name(),
            server: request.server(),
        }));
    };
    Ok(Admitted {
        asker: Asker::registered(name, peer, reserve)
            .map_err(|error| AdmissionError::Storage(error.into()))?,
        frame,
        at,
    })
}

impl FrameRouter for HubRouter {
    fn on_request(
        &self,
        info: &ConnectionInfo,
        delivered: rekindle_transport_ipc::v4::router::Request,
    ) -> Delivery {
        let deadline = tokio::time::Instant::now() + delivered.reply_within;
        let admitted = match admit(
            &self.sessions.owner.scope(),
            &delivered.payload,
            delivered.sender_clearance,
            info.principal.as_deref(),
            info.peer_id,
            self.forwarding.reserve.as_ref(),
        ) {
            Ok(read) => read,
            Err(error) => {
                let refusal = error.refuse(|what| {
                    if let Some(what) = what {
                        tracing::warn!(conn_id = info.conn_id, principal = ?info.principal, ?what, "a request refused: not one this end asks");
                        self.refused(info, what);
                    } else {
                        tracing::debug!(conn_id = info.conn_id, "a request refused unread");
                        self.caused(info);
                    }
                });
                return Err(delivered.answer.refuse(refusal.code()));
            }
        };
        let server = admitted.frame.request().server();
        if server == HubRequest::SERVER {
            let own = match Served::<HubRequest>::receive(
                admitted.frame.request(),
                sesame_types::v1::SensitiveBytes::try_from_slice,
            ) {
                Ok(local) => local,
                Err(failure) => {
                    failure.report(server);
                    return Err(delivered.answer.refuse(failure.refusal().code()));
                }
            };
            return match self.sessions.asked.try_send(Asked::new(
                &self.sessions.owner,
                admitted.asker,
                own,
                admitted.at,
                delivered.answer,
                deadline,
            )) {
                Ok(()) => Ok(()),
                Err(mpsc::error::TrySendError::Full(untaken)) => {
                    Err(untaken.untaken(FailureCode::BackpressureExhausted))
                }
                Err(mpsc::error::TrySendError::Closed(untaken)) => {
                    Err(untaken.untaken(Refusal::ServerAbsent.code()))
                }
            };
        }
        let Some((to, carrying)) = self.sessions.carry_to(server) else {
            return Err(delivered.answer.refuse(Refusal::ServerAbsent.code()));
        };
        let scope = self.sessions.owner.scope::<wire::Frame<Carried>>();
        #[cfg(test)]
        let scope = scope.within_transport(self.forwarding.frame_limit);
        let payload = match admitted.forward(&scope) {
            Ok(payload) => payload,
            Err(error) => {
                tracing::error!(%error, "a request not carried");
                return Err(delivered.answer.refuse(Refusal::Failed.code()));
            }
        };
        tokio::spawn(Self::carry(
            to,
            carrying,
            payload,
            delivered.sender_clearance,
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            delivered.answer,
        ));
        Ok(())
    }

    /// An end tells the hub an event: held to who may publish it, taken by
    /// the hub's application, then published to the other sessions.
    fn on_notify(
        &self,
        info: &ConnectionInfo,
        _message_id: uuid::Uuid,
        sender_clearance: Clearance,
        payload: Bytes,
    ) -> Delivery {
        let unread = |error: AdmissionError| {
            let refusal = error.refuse(|_| {
                tracing::debug!(conn_id = info.conn_id, "an event refused unread");
                self.caused(info);
            });
            Refused(refusal.code())
        };
        let at = level(sender_clearance).map_err(|_| unread(AdmissionError::Malformed))?;
        let event = wire::publication(&self.sessions.owner.scope(), &payload)
            .map_err(|error| unread(error.into()))?;
        let principal = info.principal.as_deref();
        // One decision: the event is this end's to publish, and what a
        // daemon says of itself it says under its own id, which is its
        // key's.
        let sender = daemon_id(&info.peer_id);
        let Some(told_by) =
            named_daemon(principal).filter(|told_by| publisher(&event).admits(*told_by, sender))
        else {
            tracing::warn!(
                conn_id = info.conn_id,
                ?principal,
                event = event.name(),
                "an event refused: not this end's to publish"
            );
            self.refused(info, RefusedWhat::Event { name: event.name() });
            return Err(Refused(Refusal::Unauthorized.code()));
        };
        let event = Event::try_from(&event).map_err(|error| {
            tracing::error!(%error, "event storage unavailable");
            Refused(Refusal::Failed.code())
        })?;
        let topic = Topic::named(event.name());
        self.sessions
            .told
            .try_send(Told {
                publisher: told_by,
                event,
                level: at,
            })
            .map_err(|error| {
                Refused(match error {
                    mpsc::error::TrySendError::Full(_) => FailureCode::BackpressureExhausted,
                    mpsc::error::TrySendError::Closed(_) => Refusal::ServerAbsent.code(),
                })
            })?;
        if let Some(topics) = self.sessions.topics.get()
            && let Err(error) = topics.relay(info.conn_id, &topic, sender_clearance, &payload)
        {
            tracing::warn!(conn_id = info.conn_id, %error, topic = topic.name(), "an event not carried on");
        }
        Ok(())
    }

    /// No end of open-sesame's publishes to the hub by subscription: an
    /// event comes as a notification (`on_notify`). One that does is taken
    /// and goes nowhere.
    fn on_publish(
        &self,
        info: &ConnectionInfo,
        _topic_hash: &[u8; 32],
        _event_seq: u32,
        _sender_clearance: Clearance,
        _payload: Bytes,
    ) -> Delivery {
        tracing::debug!(
            conn_id = info.conn_id,
            "an event published to the hub, which subscribes to none"
        );
        Ok(())
    }

    fn on_subscribed(
        &self,
        _info: &ConnectionInfo,
        _subscription_id: uuid::Uuid,
        _topics: &mut dyn Iterator<Item = [u8; 32]>,
    ) {
    }

    fn on_subscription_refused(
        &self,
        _info: &ConnectionInfo,
        _subscription_id: uuid::Uuid,
        _reason: FailureCode,
    ) {
    }

    fn on_unsubscribed(&self, _info: &ConnectionInfo, _subscription_id: uuid::Uuid) {}

    // An answer to a call of the hub's is its caller's (`Hub::ask`, a
    // carried request's task): the session settles the call itself.
    fn on_reply(
        &self,
        _info: &ConnectionInfo,
        _message_id: uuid::Uuid,
        _correlation_id: uuid::Uuid,
        _status_phase: u32,
        _payload: Bytes,
    ) {
    }

    fn on_reject(
        &self,
        _info: &ConnectionInfo,
        _rejected_message_id: uuid::Uuid,
        _reason_code: FailureCode,
        _detail: &str,
    ) {
    }

    // No end of open-sesame's sends a transfer of its own: what a peer
    // opens is not taken.
    fn on_bulk_complete(
        &self,
        _info: &ConnectionInfo,
        _stream_id: u8,
        _transfer_id: uuid::Uuid,
        _total_bytes: u64,
        _total_chunks: u32,
    ) {
    }

    fn on_bulk_failed(
        &self,
        _info: &ConnectionInfo,
        _stream_id: u8,
        _transfer_id: uuid::Uuid,
        _reason: &str,
    ) {
    }

    fn on_bulk_suspended(
        &self,
        _info: &ConnectionInfo,
        _stream_id: u8,
        _transfer_id: uuid::Uuid,
        _held: Held,
    ) {
    }

    fn on_bulk_resume(
        &self,
        _info: &ConnectionInfo,
        _stream_id: u8,
        _transfer_id: uuid::Uuid,
        _held: Held,
    ) -> Delivery {
        Err(Refused(FailureCode::TransferIdUnknown))
    }

    fn on_bulk_held(
        &self,
        _info: &ConnectionInfo,
        _stream_id: u8,
        _transfer_id: uuid::Uuid,
        _held: Held,
    ) {
    }

    fn on_bulk_acknowledged(
        &self,
        _info: &ConnectionInfo,
        _stream_id: u8,
        _transfer_id: uuid::Uuid,
        _total_bytes: u64,
        _total_chunks: u32,
    ) {
    }

    fn on_bulk_refused(
        &self,
        _info: &ConnectionInfo,
        _stream_id: u8,
        _transfer_id: Option<uuid::Uuid>,
        _reason_code: FailureCode,
        _chunk_index: u32,
        _detail: &str,
    ) {
    }

    fn on_bulk_reference(
        &self,
        _info: &ConnectionInfo,
        _stream_id: u8,
        _transfer_id: uuid::Uuid,
        _content_hash: &[u8; 32],
        _total_bytes: u64,
    ) -> Delivery {
        Err(Refused(FailureCode::DedupCacheMiss))
    }

    fn on_content_revoked(&self, _info: &ConnectionInfo, _content_hash: &[u8; 32]) {}

    fn on_bulk_chunk(
        &self,
        info: &ConnectionInfo,
        stream_id: u8,
        _transfer_id: uuid::Uuid,
        _chunk_index: u32,
        _data: HeldBuf,
    ) {
        tracing::debug!(
            conn_id = info.conn_id,
            stream_id,
            "a transfer's chunk let go of: the hub takes none"
        );
    }

    fn on_ack(&self, _info: &ConnectionInfo, _message_ids: &mut dyn Iterator<Item = uuid::Uuid>) {}

    fn on_connection_state_change(
        &self,
        info: &ConnectionInfo,
        old_phase: ConnectionPhase,
        new_phase: ConnectionPhase,
    ) {
        tracing::debug!(conn_id = info.conn_id, principal = ?info.principal, %old_phase, %new_phase, "session phase");
    }

    fn on_session_ended(&self, info: &ConnectionInfo, outcome: &SessionOutcome) {
        tracing::info!(conn_id = info.conn_id, principal = ?info.principal, outcome = super::dialler::session_class(outcome), "session ended");
        self.sessions.left(info);
    }

    fn on_arena_write(&self, _info: &ConnectionInfo, _shmref: &SharedMemRef, _data: SlotData<'_>) {}

    fn on_dmabuf_ref(
        &self,
        _info: &ConnectionInfo,
        _dmabuf: &DmaBufRef,
        _buffer: std::os::unix::io::OwnedFd,
        _fence: Option<std::os::unix::io::OwnedFd>,
    ) {
    }
}

/// Builds each session's router.
type Factory = Box<dyn Fn(ConnectionHandle) -> HubRouter + Send + Sync>;

/// Why the hub asked a daemon and has no reply.
#[derive(Debug, thiserror::Error)]
pub enum HubAskError {
    /// The daemon that serves it has no session.
    #[error("{} is not connected", .0.name())]
    Absent(Daemon),
    #[error(transparent)]
    Asked(#[from] AskError),
}

/// Why the hub did not open.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// A key of the bus's was not made or written, the endpoint was not
    /// published, or the layout places no socket.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The socket was not bound.
    #[error("the hub's socket not bound")]
    Bind(#[source] ServerError),
}

/// Why a principal's key was not put in rotation.
#[derive(Debug, thiserror::Error)]
pub enum RotationError {
    /// The principal has no registered key to rotate from.
    #[error("{} holds no registered key", .0.name())]
    Unregistered(Principal),
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The registry did not take the new key as pending.
    #[error("the registry did not take a pending key for {}", .0.name())]
    NotPending(Principal),
}

/// A principal's key issued in place of one revoked ([`Hub::reissue`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reissued {
    /// The new public key.
    pub key: [u8; 32],
    /// The generation its registration is under.
    pub generation: u64,
}

/// The hub.
pub struct Hub {
    server: IpcServer<Factory, HubRouter>,
    sessions: Arc<Sessions>,
    registry: Arc<Registry>,
    /// Where the keys the hub issues are written.
    layout: Layout,
    /// The hub's own id, as it states itself to a daemon it asks.
    peer: [u8; 32],
    asked: tokio::sync::Mutex<mpsc::Receiver<Asked<Served<HubRequest>>>>,
    told: tokio::sync::Mutex<mpsc::Receiver<Told>>,
    refused: tokio::sync::Mutex<mpsc::Receiver<RefusedSend>>,
}

impl Hub {
    /// Open the bus where `layout` places it: make the hub's key, which is
    /// held in memory and written nowhere, and one for each of `admitted`
    /// (`Principal::ADMITTED` for the profile daemon), write those,
    /// register each at its level (`Principal::clearance`), bind
    /// (`Self::bind`) and publish the endpoint. A key the hub did not
    /// issue is admitted nowhere: an end dials as a principal or not at
    /// all.
    ///
    /// Every key is new: the keys of a hub that ran before under this
    /// layout are replaced, and a daemon still in session under one dials
    /// again with the key written here.
    ///
    /// Every dialler is handshaken under the Noise protocol of `cipher`
    /// and `hash` (`[crypto] noise_cipher`, `noise_hash`), which the
    /// endpoint names: a dialler under another completes no handshake.
    ///
    /// The endpoint is published once the socket is bound, so an endpoint
    /// this hub wrote names a key a listener answers under.
    ///
    /// # Errors
    ///
    /// [`OpenError`].
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub async fn open(
        owner: &Arc<Governance>,
        layout: &Layout,
        admitted: &[Principal],
        cipher: NoiseCipher,
        hash: NoiseHash,
        inboxes: Inboxes,
    ) -> Result<Self, OpenError> {
        Self::open_with(
            layout,
            admitted,
            cipher,
            hash,
            inboxes,
            Forwarding {
                owner: Arc::clone(owner),
                #[cfg(test)]
                frame_limit: owner.scope::<wire::Frame<Carried>>().bytes(),
                reserve: Arc::new(sesame_types::v1::own_text),
            },
        )
        .await
    }

    async fn open_with(
        layout: &Layout,
        admitted: &[Principal],
        cipher: NoiseCipher,
        hash: NoiseHash,
        inboxes: Inboxes,
        forwarding: Forwarding,
    ) -> Result<Self, OpenError> {
        let endpoint = |public_key| Endpoint {
            cipher,
            hash,
            public_key,
        };
        let socket = layout.bus_socket().map_err(KeyError::from)?;
        let (own, public_key, registry) = keys::off_thread({
            let (layout, admitted) = (layout.clone(), admitted.to_vec());
            move || {
                keys::prepare(&layout)?;
                let (own, public_key) = keys::generate()?;
                let registry = Registry::new(None);
                for principal in admitted {
                    let issued = keys::issue(&layout, principal.name())?;
                    registry.register(
                        principal.name(),
                        issued,
                        clearance(principal.clearance()),
                        0,
                    );
                }
                Ok((own, public_key, registry))
            }
        })
        .await?;
        let endpoint = endpoint(public_key);
        let hub = Self::bind(
            layout,
            &socket,
            own,
            endpoint.suite(),
            Arc::new(registry),
            inboxes,
            forwarding,
        )
        .map_err(OpenError::Bind)?;
        let published = layout.clone();
        keys::off_thread(move || keys::publish_endpoint(&published, &endpoint)).await?;
        Ok(hub)
    }

    /// Bind the hub's socket at `socket`, under `keypair`,
    /// admitting by `registry`: a registered key under its name at its
    /// level, and whatever `registry` says of any other key. A daemon is
    /// carried requests on one session at a time (one that dials again
    /// takes its name, and the session it had is closed once nothing is
    /// owed on it); the user holds as many as the user runs commands at
    /// once. Nothing is accepted until [`Self::run`].
    ///
    /// # Errors
    ///
    /// As `IpcServer::bind`.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    fn bind(
        layout: &Layout,
        socket: &std::path::Path,
        keypair: StaticKeypair,
        noise: NoiseSuite,
        registry: Arc<Registry>,
        inboxes: Inboxes,
        forwarding: Forwarding,
    ) -> Result<Self, ServerError> {
        let (asked_tx, asked) = mpsc::channel(inboxes.asked);
        let (told_tx, told) = mpsc::channel(inboxes.told);
        let (refused_tx, refused) = mpsc::channel(inboxes.refused);
        let sessions = Arc::new(Sessions {
            owner: Arc::clone(&forwarding.owner),
            daemons: Mutex::new(HashMap::new()),
            admissions: Mutex::new(HashMap::new()),
            named: Mutex::new(Vec::new()),
            asked: asked_tx,
            told: told_tx,
            refused: refused_tx,
            most_refusals: inboxes.most_refusals,
            topics: OnceLock::new(),
            joins: watch::Sender::new(0),
        });
        let peer = peer_id_of(&keypair.public);

        let admission: Arc<dyn PeerAdmission> = Arc::new(
            // Two per daemon: the session under its key and, during a key
            // rotation, the one under its key before. `Sessions::joined`
            // retires every session but the newest.
            Quota::superseding(Arc::clone(&registry) as Arc<dyn PeerAdmission>, 2)
                .holding(Principal::User.name(), u32::MAX),
        );
        let mut config = ServerConfig::new().with_admission(admission);
        // The highest level open-sesame states; a session is admitted at
        // no more than its key is registered at.
        config.handshake = HandshakeConfig::new(
            CapabilityBits::MANDATORY_V1,
            clearance(SecurityLevel::SecretsOnly),
        )
        .with_noise(noise);

        let for_sessions = Arc::clone(&sessions);
        let factory: Factory = Box::new(move |handle| {
            for_sessions.joined(&handle);
            HubRouter {
                forwarding: forwarding.clone(),
                sessions: Arc::clone(&for_sessions),
                handle,
                refusals: AtomicU32::new(0),
            }
        });
        let server = IpcServer::bind(socket, keypair, factory, config)?;
        // Before any session exists: nothing is accepted until `run`.
        if sessions.topics.set(server.topics()).is_err() {
            unreachable!("the hub's sessions are given their topics once, here");
        }
        Ok(Self {
            server,
            sessions,
            registry,
            layout: layout.clone(),
            peer,
            asked: tokio::sync::Mutex::new(asked),
            told: tokio::sync::Mutex::new(told),
            refused: tokio::sync::Mutex::new(refused),
        })
    }

    /// The hub's own daemon id: its key's, as every end's is.
    #[must_use]
    pub fn daemon_id(&self) -> DaemonId {
        daemon_id(&self.peer)
    }

    /// The generation `principal`'s registration is under; `None` when it
    /// holds no registered key.
    #[must_use]
    pub fn generation(&self, principal: impl Into<Principal>) -> Option<u64> {
        self.registry
            .find(principal.into().name())
            .map(|registration| registration.generation)
    }

    /// Make and write a new key for the principal `name`, off the
    /// runtime's threads.
    async fn issue(&self, name: &'static str) -> Result<[u8; 32], KeyError> {
        let layout = self.layout.clone();
        keys::off_thread(move || keys::issue(&layout, name)).await
    }

    /// Revoke every key `principal` holds and issue it a new one at its
    /// level (`Principal::clearance`), under the next generation: for one
    /// whose key is no longer trusted. The session it has goes on; it is
    /// admitted again only under the key written here.
    ///
    /// The new key is written before the old is revoked: if it cannot be
    /// written, the principal's registration is as it was.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the new key was not made or written.
    pub async fn reissue(&self, principal: impl Into<Principal>) -> Result<Reissued, KeyError> {
        let principal = principal.into();
        let name = principal.name();
        let issued = self.issue(name).await?;
        let generation = self
            .registry
            .revoke(name)
            .map_or(0, |revoked| revoked.generation.saturating_add(1));
        self.registry
            .register(name, issued, clearance(principal.clearance()), generation);
        Ok(Reissued {
            key: issued,
            generation,
        })
    }

    /// Begin rotating `principal`'s key: issue it a new one, admitted
    /// beside the one it has until [`Self::finalize_rotation`]. Returns
    /// the new public key.
    ///
    /// # Errors
    ///
    /// [`RotationError`]. A principal that holds no registered key is
    /// refused before anything is written.
    pub async fn begin_rotation(
        &self,
        principal: impl Into<Principal>,
    ) -> Result<[u8; 32], RotationError> {
        let principal = principal.into();
        if self.registry.find(principal.name()).is_none() {
            return Err(RotationError::Unregistered(principal));
        }
        let issued = self.issue(principal.name()).await?;
        if self.registry.register_pending(principal.name(), issued) {
            Ok(issued)
        } else {
            Err(RotationError::NotPending(principal))
        }
    }

    /// Completes the rotation of `principal`'s key. The registry stops
    /// admitting the old key and increments the generation, and every
    /// session still under the old key is closed. Sessions already under
    /// the new key are unaffected. Returns false when no rotation is in
    /// progress for `principal`.
    pub fn finalize_rotation(&self, principal: impl Into<Principal>) -> bool {
        let name = principal.into().name();
        if !self.registry.finalize_rotation(name) {
            return false;
        }
        if let Some(registration) = self.registry.find(name) {
            self.sessions
                .close_under_another_key(name, &registration.current_key);
        }
        true
    }

    /// Serve until [`Self::stop`]; then end every session and return.
    ///
    /// # Errors
    ///
    /// As `IpcServer::run`.
    pub async fn run(&self) -> Result<(), ServerError> {
        self.server.run().await
    }

    /// End [`Self::run`].
    pub fn stop(&self) {
        self.server.cancel_token().cancel();
    }

    /// The next refusal the hub made of an end that sent what it may not;
    /// `None` once the hub is dropped.
    pub async fn refused(&self) -> Option<RefusedSend> {
        self.refused.lock().await.recv().await
    }

    /// The daemons that hold a session now, in `Daemon::ALL` order: a
    /// daemon is in session from its admission until its session ends,
    /// however it ended.
    #[must_use]
    pub fn connected(&self) -> Vec<Daemon> {
        let daemons = self
            .sessions
            .daemons
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Daemon::ALL
            .into_iter()
            .filter(|daemon| daemons.contains_key(daemon))
            .collect()
    }

    /// The connections the hub's daemon measures, as its status reports
    /// them: the session of each daemon [`connected`](Self::connected),
    /// with how long ago it was admitted and how many sessions of that
    /// daemon the hub has admitted since the hub started; how many
    /// sessions the user holds, one per running command; and `audit`, the
    /// audit log's connections, which the hub does not hold.
    #[must_use]
    pub fn connections(&self, audit: Option<AuditConnections>) -> Connections {
        let connected = self.connected();
        let admissions = self
            .sessions
            .admissions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let sessions = connected
            .into_iter()
            .filter_map(|daemon| {
                admissions.get(&daemon).map(|admitted| SessionMeasured {
                    daemon,
                    age_ms: u64::try_from(admitted.latest.elapsed().as_millis())
                        .unwrap_or(u64::MAX),
                    admissions: admitted.count,
                })
            })
            .collect();
        drop(admissions);
        let users = self
            .sessions
            .named
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|held| held.handle.principal.as_deref() == Some(Principal::User.name()))
            .count();
        Connections {
            sessions,
            user_sessions: u64::try_from(users).unwrap_or(u64::MAX),
            audit,
        }
    }

    /// Completes once `daemon` holds a session: at once when it does now,
    /// else at its admission. It has no deadline of its own: a caller that
    /// will not wait for ever bounds it. Cancel-safe.
    ///
    /// The profile daemon is the hub and holds no session: asked of it,
    /// this never completes.
    pub async fn in_session(&self, daemon: Daemon) {
        // Before the look: an admission after it wakes the wait below.
        let mut joins = self.sessions.joins.subscribe();
        loop {
            if self
                .sessions
                .daemons
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&daemon)
            {
                return;
            }
            // The sender is in `self.sessions`, which this borrows: it is
            // not dropped while this waits.
            if joins.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// The next request the hub itself serves: one of its own, or one
    /// every daemon serves of itself asked of the profile daemon; `None`
    /// once the hub is dropped.
    pub async fn asked(&self) -> Option<Asked<Served<HubRequest>>> {
        self.asked.lock().await.recv().await
    }

    /// The next event an end told the hub; `None` once the hub is dropped.
    pub async fn told(&self) -> Option<Told> {
        self.told.lock().await.recv().await
    }

    /// Ask the daemon that serves `request`, as the hub, at `at`, and
    /// wait up to `within` for its answer.
    ///
    /// # Errors
    ///
    /// [`HubAskError`].
    pub async fn ask<R: AskedOfADaemon>(
        &self,
        request: R,
        at: SecurityLevel,
        within: Duration,
    ) -> Result<Reply, HubAskError> {
        self.ask_request(request.into(), at, within).await
    }

    /// Ask `daemon` a request every daemon serves of itself, as the hub,
    /// at `at`, and wait up to `within` for its answer.
    ///
    /// # Errors
    ///
    /// [`HubAskError`]. The profile daemon is the hub and holds no
    /// session: asked of it, the request is `Absent`.
    pub async fn ask_of_itself(
        &self,
        daemon: Daemon,
        request: DaemonRequest,
        at: SecurityLevel,
        within: Duration,
    ) -> Result<Reply, HubAskError> {
        self.ask_request(Request::Daemon { daemon, request }, at, within)
            .await
    }

    /// Ask the daemon that serves `request` (`Request::server`).
    async fn ask_request(
        &self,
        request: Request,
        at: SecurityLevel,
        within: Duration,
    ) -> Result<Reply, HubAskError> {
        let server = request.server();
        let (to, _carrying) = self
            .sessions
            .carry_to(server)
            .ok_or(HubAskError::Absent(server))?;
        let carried = Carried {
            asker: Asker::hub(self.peer),
            request,
        };
        let deadline = tokio::time::Instant::now() + within;
        let payload = wire::outgoing(&self.sessions.owner, deadline, "carried request", &carried)
            .await
            .map_err(AskError::from)?;
        // The carried request held secrets, perhaps: let go of before its
        // answer is waited on.
        drop(carried);
        let answered = to
            .request_reply(
                payload.as_ref(),
                clearance(at),
                deadline.saturating_duration_since(tokio::time::Instant::now()),
            )
            .await
            .map_err(AskError::from)?;
        drop(payload);
        Ok(wire::incoming(
            &self.sessions.owner,
            deadline,
            &answered.payload,
            wire::reply,
        )
        .await
        .map_err(AskError::from)?)
    }

    /// Publish the hub's own `event` at `at` to every session that
    /// subscribed to its topic and is admitted at that level.
    ///
    /// # Errors
    ///
    /// `Wire` for an encoding or message length refusal; `Publish` for a
    /// transport refusal.
    pub async fn publish(
        &self,
        event: &Event,
        at: SecurityLevel,
    ) -> Result<Fanout, HubPublishError> {
        let deadline = tokio::time::Instant::now() + wire::Frame::<Event>::TIMEOUT;
        let payload = wire::outgoing(&self.sessions.owner, deadline, "event", event).await?;
        Ok(self.server.topics().publish(
            &Topic::named(event.name()),
            clearance(at),
            payload.as_ref(),
        )?)
    }
}

/// Why the hub's own event was not published.
#[derive(Debug, thiserror::Error)]
pub enum HubPublishError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Publish(#[from] PublishError),
}

#[test]
fn decoder_resource_refusal_never_spends_a_session_penalty() {
    use exact::DecodeError;

    for (cause, refusal, expected) in [
        (DecodeError::LocalResource, Refusal::Failed, 0),
        (DecodeError::Malformed, Refusal::Malformed, 1),
        (DecodeError::Trailing, Refusal::Malformed, 1),
        (DecodeError::Unsupported, Refusal::Malformed, 1),
        (DecodeError::DepthLimit, Refusal::Malformed, 1),
    ] {
        let error = WireError::Decode {
            what: "request",
            len: 7,
            cause,
        };
        let mut penalties = 0;
        let actual = AdmissionError::from(error).refuse(|_| penalties += 1);
        assert_eq!((actual, penalties), (refusal, expected));
    }
}

#[test]
fn request_admission_charges_only_peer_failures_and_borrows_until_authorized() {
    use sesame_types::v1::{AuthFactorId, SecretsBody, SecretsRequest, TrustProfileName};
    use std::cell::Cell;

    let profile = TrustProfileName::try_from("work").unwrap();
    let secret = || SensitiveBytes::try_from_slice(b"private").unwrap();
    for request in [
        SecretsRequest::SecretSet {
            profile: profile.clone(),
            key: "api".into(),
            value: secret(),
        },
        SecretsRequest::FactorSubmit {
            profile: profile.clone(),
            factor_id: AuthFactorId::Password,
            key_material: secret(),
            audit_metadata: sesame_types::v1::FactorMetadata::default(),
        },
    ] {
        let request = Request::from(request);
        let owner = Governance::start();
        let encoded = wire::encode(&owner.scope(), "request", &request).unwrap();
        let bytes = encoded.as_ref();
        let penalties = Cell::new(0);
        let peer = [42; 32];
        let refused = |frame: &[u8], principal: Principal| {
            let Err(error) = admit(
                &owner.scope(),
                frame,
                Clearance::Internal,
                Some(principal.name()),
                peer,
                |_| panic!("reservation before authorization"),
            ) else {
                panic!("unexpected dispatch");
            };
            error.refuse(|_| penalties.set(penalties.get() + 1))
        };
        assert_eq!(
            refused(&bytes[..bytes.len() - 1], Principal::User),
            Refusal::Malformed
        );
        assert_eq!(
            refused(bytes, Daemon::Clipboard.into()),
            Refusal::Unauthorized
        );
        assert_eq!(penalties.get(), 2);
        let authorized = || {
            admit(
                &owner.scope(),
                bytes,
                Clearance::Internal,
                Some(Principal::User.name()),
                peer,
                sesame_types::v1::own_text,
            )
            .unwrap_or_else(|_| panic!("the next valid request must be admitted"))
        };
        let admitted = authorized();
        assert_eq!(admitted.at, SecurityLevel::Internal);
        assert_eq!(admitted.frame.request().name(), request.name());
        assert_eq!(admitted.frame.request().server(), Daemon::Secrets);
        match admitted.frame.request() {
            BorrowedRequest::Secrets(
                SecretsBody::SecretSet { value, .. }
                | SecretsBody::FactorSubmit {
                    key_material: value,
                    ..
                },
            ) => assert!(bytes.as_ptr_range().contains(&value.as_ptr())),
            _ => panic!("different operation admitted"),
        }
        let expected = Carried {
            asker: Asker {
                name: "user".into(),
                peer,
            },
            request,
        };
        let wire::Payload::Guarded(original) =
            wire::encode(&owner.scope(), "carried request", &expected).unwrap()
        else {
            panic!("unprotected carried request");
        };
        let limit = original.as_ref().len();
        let scope = owner.scope::<wire::Frame<Carried>>();
        let error = admitted
            .forward(&scope.within_transport(limit - 1))
            .unwrap_err();
        assert!(matches!(error, exact::EncodeError::TooLarge));
        let refusal = AdmissionError::Storage(error).refuse(|_| penalties.set(penalties.get() + 1));
        assert_eq!((refusal, penalties.get()), (Refusal::Failed, 2));
        let wire::Payload::Guarded(actual) = authorized()
            .forward(&scope.within_transport(limit))
            .unwrap()
        else {
            panic!("unprotected forwarded frame");
        };
        assert_eq!(actual, original);
    }
}

#[test]
fn template_admission_borrows_utf8_and_checks_the_complete_body() {
    use sesame_types::v1::SnippetsBody;
    let bytes = b"\x06\x02\x01p\x01t\x02\xc3\xa9";
    let admitted = admit(
        &Governance::start().scope(),
        bytes,
        Clearance::Internal,
        Some("user"),
        [7; 32],
        sesame_types::v1::own_text,
    )
    .unwrap_or_else(|_| panic!("valid template"));
    let BorrowedRequest::Snippets(SnippetsBody::SnippetAdd { template, .. }) =
        admitted.frame.request()
    else {
        panic!("wrong request");
    };
    assert_eq!(template.as_ptr(), bytes[7..].as_ptr());
    let wire::Payload::Guarded(frame) = admitted
        .forward(
            &Governance::start()
                .scope::<wire::Frame<Carried>>()
                .within_transport(46),
        )
        .unwrap()
    else {
        panic!("template must travel guarded");
    };
    assert!(frame.as_ref().ends_with(bytes));
    for invalid in [
        &bytes[..8],
        b"\x06\x02\x01p\x01t\x01\xff",
        b"\x06\x02\x01p\x01t\x00\x00",
    ] {
        assert!(matches!(
            admit(
                &Governance::start().scope(),
                invalid,
                Clearance::Internal,
                Some("user"),
                [7; 32],
                |_| panic!("reserved before validation")
            ),
            Err(AdmissionError::Malformed)
        ));
    }
}

#[test]
fn a_forwarded_request_keeps_the_original_field_order() {
    // FactorSubmit, password, empty material, profile "p", metadata z before a.
    // Re-encoding the admitted table would sort it.
    let bytes = b"\x00\x04\x00\x00\x01p\x02\x01z\x01x\x01a\x01y";
    let admitted = admit(
        &Governance::start().scope(),
        bytes,
        Clearance::Internal,
        Some("user"),
        [7; 32],
        sesame_types::v1::own_text,
    )
    .unwrap_or_else(|_| panic!("valid factor"));
    let owner = Governance::start();
    let scope = owner.scope::<wire::Frame<Carried>>();
    let payload = admitted.forward(&scope.within_transport(128)).unwrap();
    assert!(payload.as_ref().ends_with(bytes));
    let carried = wire::carried(&scope, payload.as_ref()).unwrap();
    assert_eq!(carried.asker.name, "user");
    assert_eq!(carried.asker.peer, [7; 32]);
    assert_eq!(carried.request.name(), "FactorSubmit");
    let served = Served::<sesame_types::v1::SecretsRequest>::receive(
        &carried.request,
        sesame_types::v1::SensitiveBytes::try_from_slice,
    )
    .unwrap();
    drop(carried);
    drop(payload);
    let Served::Own(sesame_types::v1::SecretsRequest::FactorSubmit {
        audit_metadata,
        key_material,
        ..
    }) = served
    else {
        panic!("expected factor submission")
    };
    assert!(key_material.is_empty());
    assert_eq!(audit_metadata.get("a"), Some("y"));
    assert_eq!(audit_metadata.get("z"), Some("x"));
    let duplicate = b"\x00\x04\x00\x00\x01p\x02\x01z\x01x\x01z\x01y";
    assert!(matches!(
        admit(
            &owner.scope(),
            duplicate,
            Clearance::Internal,
            Some("user"),
            [7; 32],
            |_| { panic!("reserved identity for ambiguous metadata") }
        ),
        Err(AdmissionError::Malformed)
    ));

    let public = b"\x05\x01";
    let admit_public = || {
        admit(
            &owner.scope(),
            public,
            Clearance::Internal,
            Some("user"),
            [7; 32],
            sesame_types::v1::own_text,
        )
        .unwrap_or_else(|_| panic!("valid input status"))
    };
    for limit in [0, 1, 2, 38] {
        assert!(matches!(
            admit_public().forward(&scope.within_transport(limit)),
            Err(exact::EncodeError::TooLarge)
        ));
    }
    let wire::Payload::Plain(frame) = admit_public().forward(&scope.within_transport(39)).unwrap()
    else {
        panic!("public request acquired guarded storage");
    };
    assert_eq!(&frame[37..], public);
}

#[cfg(test)]
async fn refusal_hub(layout: &Layout, counted: Arc<AtomicU32>) -> Arc<Hub> {
    Arc::new(
        Hub::open_with(
            layout,
            &[Principal::User, Principal::Daemon(Daemon::Secrets)],
            NoiseCipher::default(),
            NoiseHash::default(),
            Inboxes {
                most_refusals: 0,
                ..Inboxes::default()
            },
            Forwarding {
                owner: Arc::new(Governance::start()),
                frame_limit: 64,
                reserve: Arc::new(move |name| {
                    if counted.fetch_add(1, Ordering::Relaxed) == 0 {
                        return Err(String::new().try_reserve_exact(usize::MAX).unwrap_err());
                    }
                    sesame_types::v1::own_text(name)
                }),
            },
        )
        .await
        .unwrap(),
    )
}

#[tokio::test]
async fn local_refusals_preserve_the_session_and_dispatch_only_the_next_request() {
    use super::dialler::{Attempts, Dialler};
    use sesame_types::v1::{SecretsRequest, TrustProfileName};

    const WITHIN: Duration = Duration::from_secs(10);
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    let daemon = Principal::Daemon(Daemon::Secrets);
    let reservations = Arc::new(AtomicU32::new(0));
    let hub = refusal_hub(&layout, Arc::clone(&reservations)).await;
    let running = Arc::clone(&hub);
    let task = tokio::spawn(async move { running.run().await.unwrap() });
    let server = Dialler::join(&hub.sessions.owner, &layout, daemon, Attempts::ONCE)
        .await
        .unwrap();
    let cli = Dialler::join(
        &hub.sessions.owner,
        &layout,
        Principal::User,
        Attempts::ONCE,
    )
    .await
    .unwrap();
    tokio::time::timeout(WITHIN, hub.in_session(Daemon::Secrets))
        .await
        .unwrap();
    let write = |key: &str| {
        Request::from(SecretsRequest::SecretSet {
            profile: TrustProfileName::try_from("work").unwrap(),
            key: key.into(),
            value: SensitiveBytes::try_from_slice(b"private").unwrap(),
        })
    };
    let attempts = AtomicU32::new(0);
    let receive = server.asked_with::<SecretsRequest>(|field| {
        if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
            return Err(sesame_types::v1::ProtectedAllocError::Unsupported);
        }
        SensitiveBytes::try_from_slice(field)
    });
    let exercise = async {
        tokio::pin!(receive);
        for (key, reserved, expected) in [
            ("allocation", 1, 0),
            ("frame longer than the forwarding limit", 2, 0),
            ("lock", 3, 1),
        ] {
            let request = write(key);
            tokio::select! {
                _ = &mut receive => panic!("dispatch or session loss on local refusal"),
                result = cli.ask(&request, SecurityLevel::Internal, WITHIN) => {
                    let Err(AskError::Refused { refusal, detail }) = result else {
                        panic!("expected correlated local refusal");
                    };
                    assert_eq!(refusal, Refusal::Failed);
                    assert!(!detail.contains("private"));
                    if expected == 1 {
                        assert_eq!(detail, "protected storage unavailable");
                    }
                }
            }
            assert_eq!(attempts.load(Ordering::Relaxed), expected);
            assert_eq!(reservations.load(Ordering::Relaxed), reserved);
            assert!(matches!(
                hub.refused.lock().await.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
        let request = write("valid");
        let serve = async {
            let asked = receive.await.unwrap();
            assert_eq!(asked.asker().daemon_id(), cli.daemon_id());
            assert!(
                matches!(asked.request(), Served::Own(SecretsRequest::SecretSet { key, .. }) if key == "valid")
            );
            asked
                .reply(&Reply::SecretSet {
                    success: true,
                    denial: None,
                })
                .await
                .unwrap();
        };
        let (reply, ()) = tokio::join!(cli.ask(&request, SecurityLevel::Internal, WITHIN), serve);
        assert!(matches!(
            reply,
            Ok(Reply::SecretSet {
                success: true,
                denial: None
            })
        ));
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
    };
    tokio::time::timeout(WITHIN, exercise).await.unwrap();
    cli.leave().await;
    server.leave().await;
    hub.stop();
    task.await.unwrap();
}
