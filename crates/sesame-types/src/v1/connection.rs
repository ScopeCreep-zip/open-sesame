//! What each end measures of the connections it keeps, as `sesame status
//! --doctor` reports them in its `connection` category.
//!
//! The end that keeps a connection counts it as it uses it
//! ([`ConnectionMeter`]). The count crosses to the reporter as a value:
//! in the hub's status ([`Connections`]) for the bus sessions and the
//! audit connections, and in the storage helper's hello
//! ([`HelperMeasured`]) for the helper's listener and its service manager.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

use super::exact::Positive;
use super::{CustodyHolder, Daemon};

/// One end's count of a connection it keeps across exchanges: how often it
/// was opened, how often its peer had closed it, and how its exchanges
/// went. The end that keeps the connection records; any thread reads.
#[derive(Debug)]
pub struct ConnectionMeter {
    since: Instant,
    held: AtomicBool,
    opened: AtomicU64,
    closed_by_peer: AtomicU64,
    completed: AtomicU64,
    failed: AtomicU64,
    /// Milliseconds from `since` to the last completed exchange.
    last_completed: AtomicU64,
    last_took: AtomicU64,
    slowest: AtomicU64,
}

fn milliseconds(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl Default for ConnectionMeter {
    fn default() -> Self {
        Self {
            since: Instant::now(),
            held: AtomicBool::new(false),
            opened: AtomicU64::new(0),
            closed_by_peer: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            last_completed: AtomicU64::new(0),
            last_took: AtomicU64::new(0),
            slowest: AtomicU64::new(0),
        }
    }
}

impl ConnectionMeter {
    /// A connection was opened and is held.
    pub fn opened(&self) {
        self.opened.fetch_add(1, Ordering::Relaxed);
        self.held.store(true, Ordering::Relaxed);
    }

    /// The peer had closed the held connection before a request was sent
    /// on it. Nothing of the request was delivered, and none is held.
    pub fn closed_by_peer(&self) {
        self.closed_by_peer.fetch_add(1, Ordering::Relaxed);
        self.held.store(false, Ordering::Relaxed);
    }

    /// An exchange completed in `took`.
    pub fn completed(&self, took: Duration) {
        let took = milliseconds(took);
        self.last_completed
            .store(milliseconds(self.since.elapsed()), Ordering::Relaxed);
        self.last_took.store(took, Ordering::Relaxed);
        self.slowest.fetch_max(took, Ordering::Relaxed);
        self.completed.fetch_add(1, Ordering::Relaxed);
    }

    /// An exchange did not complete. A connection that carries exchanges
    /// both ways is let go of by its holder.
    pub fn failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }

    /// The held connection was let go of.
    pub fn released(&self) {
        self.held.store(false, Ordering::Relaxed);
    }

    /// The count now.
    #[must_use]
    pub fn measured(&self) -> ConnectionMeasured {
        let exchanges =
            Positive::new(self.completed.load(Ordering::Relaxed)).map(|completed| Exchanges {
                completed,
                last_age_ms: milliseconds(self.since.elapsed())
                    .saturating_sub(self.last_completed.load(Ordering::Relaxed)),
                last_took_ms: self.last_took.load(Ordering::Relaxed),
                slowest_ms: self.slowest.load(Ordering::Relaxed),
            });
        ConnectionMeasured {
            held: self.held.load(Ordering::Relaxed),
            opened: self.opened.load(Ordering::Relaxed),
            closed_by_peer: self.closed_by_peer.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            exchanges,
        }
    }
}

/// The exchanges a connection's end has completed: stated only once one
/// has, so their number is never zero and the last one's times always exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct Exchanges {
    /// How many completed.
    #[cbor(n = 0)]
    pub completed: Positive,
    /// How long ago the last one completed.
    #[cbor(n = 1)]
    pub last_age_ms: u64,
    /// How long the last one took.
    #[cbor(n = 2)]
    pub last_took_ms: u64,
    /// How long the slowest one took.
    #[cbor(n = 3)]
    pub slowest_ms: u64,
}

/// A [`ConnectionMeter`]'s count at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ConnectionMeasured {
    /// Whether its end holds a connection now. A peer may have closed it
    /// since the last exchange: its end learns that at its next send.
    #[cbor(n = 0)]
    pub held: bool,
    /// Connections opened since its end started.
    #[cbor(n = 1)]
    pub opened: u64,
    /// How often a request found the held connection closed by its peer.
    #[cbor(n = 2)]
    pub closed_by_peer: u64,
    /// Exchanges that did not complete.
    #[cbor(n = 3)]
    pub failed: u64,
    /// Those that did; `None` when none has.
    #[cbor(n = 4)]
    pub exchanges: Option<Exchanges>,
}

impl ConnectionMeasured {
    /// How many exchanges completed.
    #[must_use]
    pub fn completed(&self) -> u64 {
        self.exchanges
            .map_or(0, |exchanges| exchanges.completed.get())
    }

    /// The count as a report's `key=value` fields: `opened=2 reopened=1
    /// exchanges=14 failed=0 last-exchange-age=42s last-exchange=3ms
    /// slowest-exchange=9ms`. The three of the last exchange are present
    /// once one has completed.
    #[must_use]
    pub fn fields(&self) -> String {
        let counts = format!(
            "opened={} reopened={} exchanges={} failed={}",
            self.opened,
            self.closed_by_peer,
            self.completed(),
            self.failed
        );
        match self.exchanges {
            Some(exchanges) => format!(
                "{counts} last-exchange-age={}s last-exchange={}ms slowest-exchange={}ms",
                exchanges.last_age_ms / 1000,
                exchanges.last_took_ms,
                exchanges.slowest_ms
            ),
            None => counts,
        }
    }
}

/// The meters of an audit log's custody, as the custody that owns the
/// connections hands them to the daemon that reports them.
#[derive(Debug, Clone)]
pub struct AuditMeters {
    /// Who holds the checkpoints.
    pub holder: CustodyHolder,
    /// The connection to the storage helper, where it holds them.
    pub custody: Option<Arc<ConnectionMeter>>,
    /// The connection to the system journal, where it witnesses them.
    pub witness: Option<Arc<ConnectionMeter>>,
}

impl AuditMeters {
    /// The counts now.
    #[must_use]
    pub fn measured(&self) -> AuditConnections {
        let measured =
            |meter: &Option<Arc<ConnectionMeter>>| meter.as_deref().map(ConnectionMeter::measured);
        AuditConnections {
            holder: self.holder,
            custody: measured(&self.custody),
            witness: measured(&self.witness),
        }
    }
}

/// The audit log's connections, as the profile daemon measures them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditConnections {
    /// Who holds the checkpoints.
    #[cbor(n = 0)]
    pub holder: CustodyHolder,
    /// The connection to the storage helper; `None` where the account
    /// holds the checkpoints, which takes no connection.
    #[cbor(n = 1)]
    pub custody: Option<ConnectionMeasured>,
    /// The connection to the system journal; `None` where the host has no
    /// journal that witnesses.
    #[cbor(n = 2)]
    pub witness: Option<ConnectionMeasured>,
}

/// One daemon's session with the hub, as the hub measures it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct SessionMeasured {
    #[cbor(n = 0)]
    pub daemon: Daemon,
    /// How long ago the session was admitted.
    #[cbor(n = 1)]
    pub age_ms: u64,
    /// How many sessions of this daemon the hub has admitted since the hub
    /// started: one, and one more for each restart of the daemon, each
    /// rotation of its key and each session it lost and dialled again.
    #[cbor(n = 2)]
    pub admissions: u64,
}

/// The connections the profile daemon measures: reported in the hub's
/// status.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct Connections {
    /// The session of each daemon in session now, in `Daemon::ALL` order.
    #[cbor(n = 0)]
    pub sessions: Vec<SessionMeasured>,
    /// The user's sessions now: one per running command, the asker's own
    /// among them.
    #[cbor(n = 1)]
    pub user_sessions: u64,
    /// The audit log's connections; `None` before the installation is
    /// initialized, when no audit log is open.
    #[cbor(n = 2)]
    pub audit: Option<AuditConnections>,
}

/// The storage helper's listener, as the helper measures it for the
/// account that asks. Every count is of that account's own connections:
/// the helper serves every account of the host, and states to none what
/// another's connections are or came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ListenerMeasured {
    /// The account's connections served now, the asker's own among them.
    #[cbor(n = 0)]
    pub connections: u64,
    /// The most the helper serves at once, over every account.
    #[cbor(n = 1)]
    pub limit: u64,
    /// How long a connection that asks nothing is kept, in seconds.
    #[cbor(n = 2)]
    pub idle_bound_secs: u64,
    /// The account's connections admitted since the helper started.
    #[cbor(n = 3)]
    pub admitted: u64,
    /// Of those, the ones the helper closed at the idle bound.
    #[cbor(n = 4)]
    pub idle_closed: u64,
    /// Of those, the ones that ended on a failure after their admission.
    #[cbor(n = 5)]
    pub failed: u64,
}

/// The storage helper's use of the system's service manager for the
/// account that asks, as the helper measures it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ServiceManagerMeasured {
    /// The manager's major version, as it stated it when the helper
    /// connected; 0 when it stated none.
    #[cbor(n = 0)]
    pub version: u32,
    /// The account's daemon services started since the helper started.
    #[cbor(n = 1)]
    pub started: u64,
    /// The account's daemons whose last start or reload was refused and
    /// has not been served since.
    #[cbor(n = 2)]
    pub refused: u64,
}

/// What a helper that serves over a socket measures of the asking account:
/// stated in its hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct HelperMeasured {
    #[cbor(n = 0)]
    pub listener: ListenerMeasured,
    #[cbor(n = 1)]
    pub service_manager: ServiceManagerMeasured,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector};

    #[test]
    fn omitted_audit_and_an_account_with_no_connections_are_distinct() {
        let mut report = Connections {
            sessions: Vec::new(),
            user_sessions: 2,
            audit: None,
        };
        // {0: [], 1: 2}
        vector(&report, &[0xa2, 0x00, 0x80, 0x01, 0x02]);
        report.audit = Some(AuditConnections {
            holder: CustodyHolder::Account,
            custody: None,
            witness: None,
        });
        // {0: [], 1: 2, 2: {0: 1}}
        vector(
            &report,
            &[0xa3, 0x00, 0x80, 0x01, 0x02, 0x02, 0xa1, 0x00, 0x01],
        );
        // An unknown key inside the audit record.
        refuses::<Connections>(&[
            0xa3, 0x00, 0x80, 0x01, 0x02, 0x02, 0xa2, 0x00, 0x01, 0x03, 0xf5,
        ]);
    }

    /// Completed exchanges are one record, present once one has completed:
    /// a count of none cannot be written, and no time stands without a count.
    #[test]
    fn completed_exchanges_are_stated_whole_or_not_at_all() {
        let mut measured = ConnectionMeasured {
            held: false,
            opened: 2,
            closed_by_peer: 1,
            failed: 1,
            exchanges: None,
        };
        // {0: false, 1: 2, 2: 1, 3: 1}
        vector(
            &measured,
            &[0xa4, 0x00, 0xf4, 0x01, 0x02, 0x02, 0x01, 0x03, 0x01],
        );
        measured.exchanges = Some(Exchanges {
            completed: Positive::new_static::<2>(),
            last_age_ms: 0,
            last_took_ms: 3,
            slowest_ms: 9,
        });
        // {0: false, 1: 2, 2: 1, 3: 1, 4: {0: 2, 1: 0, 2: 3, 3: 9}}
        vector(
            &measured,
            &[
                0xa5, 0x00, 0xf4, 0x01, 0x02, 0x02, 0x01, 0x03, 0x01, 0x04, 0xa4, 0x00, 0x02, 0x01,
                0x00, 0x02, 0x03, 0x03, 0x09,
            ],
        );
        // No exchange completed, yet times stated.
        refuses::<ConnectionMeasured>(&[
            0xa5, 0x00, 0xf4, 0x01, 0x02, 0x02, 0x01, 0x03, 0x01, 0x04, 0xa4, 0x00, 0x00, 0x01,
            0x00, 0x02, 0x03, 0x03, 0x09,
        ]);
        // A count with no times.
        refuses::<ConnectionMeasured>(&[
            0xa5, 0x00, 0xf4, 0x01, 0x02, 0x02, 0x01, 0x03, 0x01, 0x04, 0xa1, 0x00, 0x02,
        ]);
    }

    #[test]
    fn helper_measurements_are_closed_at_each_level() {
        let measured = HelperMeasured {
            listener: ListenerMeasured {
                connections: 1,
                limit: 2,
                idle_bound_secs: 3,
                admitted: 4,
                idle_closed: 5,
                failed: 6,
            },
            service_manager: ServiceManagerMeasured {
                version: 7,
                started: 8,
                refused: 9,
            },
        };
        let listener = [
            0x00, 0x01, 0x01, 0x02, 0x02, 0x03, 0x03, 0x04, 0x04, 0x05, 0x05, 0x06,
        ];
        let manager = [0x00, 0x07, 0x01, 0x08, 0x02, 0x09];
        // {0: {0: 1, .. 5: 6}, 1: {0: 7, 1: 8, 2: 9}}
        vector(
            &measured,
            &[&[0xa2, 0x00, 0xa6][..], &listener, &[0x01, 0xa3], &manager].concat(),
        );
        // One key more at the top, in the listener, in the manager.
        for wire in [
            [
                &[0xa3, 0x00, 0xa6][..],
                &listener,
                &[0x01, 0xa3],
                &manager,
                &[0x02, 0xf5],
            ]
            .concat(),
            [
                &[0xa2, 0x00, 0xa7][..],
                &listener,
                &[0x06, 0xf5, 0x01, 0xa3],
                &manager,
            ]
            .concat(),
            [
                &[0xa2, 0x00, 0xa6][..],
                &listener,
                &[0x01, 0xa4],
                &manager,
                &[0x03, 0xf5],
            ]
            .concat(),
        ] {
            refuses::<HelperMeasured>(&wire);
        }
    }

    /// A meter that has recorded nothing states no exchange. Each event
    /// moves its own count, and a connection its peer closed is not held
    /// until one is opened again.
    #[test]
    fn a_meter_counts_each_event_and_states_the_last_exchange_once_there_is_one() {
        let meter = ConnectionMeter::default();
        let none = meter.measured();
        assert_eq!(
            none,
            ConnectionMeasured {
                held: false,
                opened: 0,
                closed_by_peer: 0,
                failed: 0,
                exchanges: None,
            }
        );
        assert_eq!(none.fields(), "opened=0 reopened=0 exchanges=0 failed=0");

        meter.opened();
        meter.completed(Duration::from_millis(9));
        meter.completed(Duration::from_millis(3));
        meter.closed_by_peer();
        assert!(!meter.measured().held);
        meter.opened();
        meter.failed();
        meter.released();
        let measured = meter.measured();
        let exchanges = measured.exchanges.expect("two exchanges completed");
        assert!(exchanges.last_age_ms < 60_000);
        let at = |last_age_ms| ConnectionMeasured {
            exchanges: Some(Exchanges {
                last_age_ms,
                ..exchanges
            }),
            ..measured
        };
        assert_eq!(
            at(0),
            ConnectionMeasured {
                held: false,
                opened: 2,
                closed_by_peer: 1,
                failed: 1,
                exchanges: Some(Exchanges {
                    completed: Positive::new_static::<2>(),
                    last_age_ms: 0,
                    last_took_ms: 3,
                    slowest_ms: 9,
                }),
            }
        );
        assert_eq!(measured.completed(), 2);
        assert_eq!(
            at(42_500).fields(),
            "opened=2 reopened=1 exchanges=2 failed=1 last-exchange-age=42s last-exchange=3ms \
             slowest-exchange=9ms"
        );
    }
}
