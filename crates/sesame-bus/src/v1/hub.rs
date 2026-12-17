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
//!   the user under its own (`serve::Principal`), and no other key.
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
    AuditConnections, Connections, Daemon, DaemonId, DaemonRequest, Event, HubRequest, NoiseCipher,
    NoiseHash, Reply, Request, SecurityLevel, SessionMeasured,
};
use tokio::sync::{mpsc, watch};

use super::carried::{Asker, Carried, Refusal, daemon_id};
use super::dialler::{AskError, Asked};
use super::keys::{self, Endpoint, KeyError};
use super::level::{clearance, level};
use super::serve::{AskedOfADaemon, Principal, Served, askers, publisher};
use super::wire::{self, WireError};

/// An event an end told the hub, which the hub has carried on.
#[derive(Debug)]
pub struct Told {
    /// The daemon that published it, as its session was admitted.
    pub publisher: Daemon,
    pub event: Event,
    pub level: SecurityLevel,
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
        .and_then(Daemon::from_name)
        .filter(|named| *named != Daemon::Profile)
}

/// One session's router.
pub struct HubRouter {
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

    /// Carry `request` to the daemon that serves it, on `to`, and give
    /// its answer to `answer`, within the time the asker stated.
    async fn carry(
        to: ConnectionHandle,
        carrying: Carrying,
        carried: Carried,
        at: Clearance,
        within: Duration,
        answer: rekindle_transport_ipc::v4::router::Answer,
    ) {
        // Held until the daemon's answer is in hand or given up on, not
        // until the asker has taken it.
        let _carrying = carrying;
        let served = match wire::encode("carried request", &carried) {
            Ok(payload) => to.request_reply(&payload, at, within).await,
            Err(error) => {
                tracing::error!(%error, "a request not carried");
                given(
                    answer
                        .reject_when_room(
                            Refusal::Failed.code(),
                            "the hub could not carry the request",
                        )
                        .await,
                );
                return;
            }
        };
        // The carried request held secrets, perhaps: let go of before the
        // answer is waited on for room.
        drop(carried);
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
            Err(above @ RequestReplyError::AboveClearance { .. }) => {
                answer
                    .reject_when_room(Refusal::Unauthorized.code(), &above.to_string())
                    .await
            }
            // Not queued for its server (beyond a message, or the server's
            // session has no room or is closing): the hub's failure to
            // carry it, and no judgment of the asker.
            Err(unsent @ RequestReplyError::NotQueued(_)) => {
                answer
                    .reject_when_room(Refusal::Failed.code(), &unsent.to_string())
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

impl FrameRouter for HubRouter {
    fn on_request(
        &self,
        info: &ConnectionInfo,
        delivered: rekindle_transport_ipc::v4::router::Request,
    ) -> Delivery {
        let read = wire::decode::<Request>("request", &delivered.payload)
            .map_err(|error| error.to_string())
            .and_then(|request| {
                level(delivered.sender_clearance)
                    .map(|at| (request, at))
                    .map_err(|error| error.to_string())
            });
        let (request, at) = match read {
            Ok(read) => read,
            Err(detail) => {
                tracing::debug!(conn_id = info.conn_id, detail, "a request refused unread");
                self.caused(info);
                return Err(delivered.answer.refuse(Refusal::Malformed.code()));
            }
        };
        // Held to who may ask it before it is served or carried anywhere.
        // An end admitted under no name asks nothing.
        let Some(name) = info
            .principal
            .as_deref()
            .filter(|name| askers(&request).admits(name))
        else {
            tracing::warn!(conn_id = info.conn_id, principal = ?info.principal, request = request.name(), "a request refused: not one this end asks");
            self.refused(
                info,
                RefusedWhat::Request {
                    name: request.name(),
                    server: request.server(),
                },
            );
            return Err(delivered.answer.refuse(Refusal::Unauthorized.code()));
        };
        let asker = Asker {
            name: name.to_owned(),
            peer: info.peer_id,
        };
        // The hub's own, and what every daemon serves of itself asked of
        // the hub, are its application's; any other is its server's.
        let request = match Served::<HubRequest>::of(request) {
            Ok(own) => {
                return match self.sessions.asked.try_send(Asked::new(
                    asker,
                    own,
                    at,
                    delivered.answer,
                    delivered.reply_within,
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
            Err(a_daemons) => a_daemons,
        };
        let Some((to, carrying)) = self.sessions.carry_to(request.server()) else {
            return Err(delivered.answer.refuse(Refusal::ServerAbsent.code()));
        };
        tokio::spawn(Self::carry(
            to,
            carrying,
            Carried { asker, request },
            delivered.sender_clearance,
            delivered.reply_within,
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
        let read = wire::decode::<Event>("event", &payload)
            .map_err(|error| error.to_string())
            .and_then(|event| {
                level(sender_clearance)
                    .map(|at| (event, at))
                    .map_err(|error| error.to_string())
            });
        let (event, at) = match read {
            Ok(read) => read,
            Err(detail) => {
                tracing::debug!(conn_id = info.conn_id, detail, "an event refused unread");
                self.caused(info);
                return Err(Refused(Refusal::Malformed.code()));
            }
        };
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
        tracing::info!(conn_id = info.conn_id, principal = ?info.principal, ?outcome, "session ended");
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
    #[error("the hub's socket not bound: {0:?}")]
    Bind(ServerError),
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
        layout: &Layout,
        admitted: &[Principal],
        cipher: NoiseCipher,
        hash: NoiseHash,
        inboxes: Inboxes,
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
    ) -> Result<Self, ServerError> {
        let (asked_tx, asked) = mpsc::channel(inboxes.asked);
        let (told_tx, told) = mpsc::channel(inboxes.told);
        let (refused_tx, refused) = mpsc::channel(inboxes.refused);
        let sessions = Arc::new(Sessions {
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
            audit: audit.map(Box::new),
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
        let payload = wire::encode("carried request", &carried).map_err(AskError::from)?;
        // The carried request held secrets, perhaps: let go of before its
        // answer is waited on.
        drop(carried);
        let answered = to
            .request_reply(&payload, clearance(at), within)
            .await
            .map_err(AskError::from)?;
        Ok(wire::decode("reply", &answered.payload).map_err(AskError::from)?)
    }

    /// Publish the hub's own `event` at `at` to every session that
    /// subscribed to its topic and is admitted at that level.
    ///
    /// # Errors
    ///
    /// `Wire` for an event that does not encode; `TooLarge` for one no
    /// session carries.
    pub fn publish(&self, event: &Event, at: SecurityLevel) -> Result<Fanout, HubPublishError> {
        let payload = wire::encode("event", event)?;
        Ok(self
            .server
            .topics()
            .publish(&Topic::named(event.name()), clearance(at), &payload)?)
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
