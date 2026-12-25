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

use serde::{Deserialize, Serialize};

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
    /// Milliseconds from `since` to the last completed exchange, plus one:
    /// zero is none.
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
        self.completed.fetch_add(1, Ordering::Relaxed);
        self.last_completed.store(
            milliseconds(self.since.elapsed()).saturating_add(1),
            Ordering::Relaxed,
        );
        self.last_took.store(took, Ordering::Relaxed);
        self.slowest.fetch_max(took, Ordering::Relaxed);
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
        let completed = self.completed.load(Ordering::Relaxed);
        let last = self.last_completed.load(Ordering::Relaxed);
        let some = |value: u64| (completed > 0).then_some(value);
        ConnectionMeasured {
            held: self.held.load(Ordering::Relaxed),
            opened: self.opened.load(Ordering::Relaxed),
            closed_by_peer: self.closed_by_peer.load(Ordering::Relaxed),
            completed,
            failed: self.failed.load(Ordering::Relaxed),
            last_completed_age_ms: some(
                milliseconds(self.since.elapsed()).saturating_sub(last.saturating_sub(1)),
            ),
            last_took_ms: some(self.last_took.load(Ordering::Relaxed)),
            slowest_ms: some(self.slowest.load(Ordering::Relaxed)),
        }
    }
}

/// A [`ConnectionMeter`]'s count at one moment.
/// Wire keys: 0 `held`, 1 `opened`, 2 `closed_by_peer`, 3 `completed`, 4 `failed`,
/// 5 `last_completed_age_ms`, 6 `last_took_ms`, 7 `slowest_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionMeasured {
    /// Whether its end holds a connection now. A peer may have closed it
    /// since the last exchange: its end learns that at its next send.
    pub held: bool,
    /// Connections opened since its end started.
    pub opened: u64,
    /// How often a request found the held connection closed by its peer.
    pub closed_by_peer: u64,
    /// Exchanges that completed.
    pub completed: u64,
    /// Exchanges that did not.
    pub failed: u64,
    /// How long ago the last exchange completed; `None` when none has.
    pub last_completed_age_ms: Option<u64>,
    /// How long the last completed exchange took.
    pub last_took_ms: Option<u64>,
    /// How long the slowest completed exchange took.
    pub slowest_ms: Option<u64>,
}

impl ConnectionMeasured {
    /// The count as a report's `key=value` fields: `opened=2 reopened=1
    /// exchanges=14 failed=0 last-exchange-age=42s last-exchange=3ms
    /// slowest-exchange=9ms`. The three of the last exchange are present
    /// once one has completed.
    #[must_use]
    pub fn fields(&self) -> String {
        let counts = format!(
            "opened={} reopened={} exchanges={} failed={}",
            self.opened, self.closed_by_peer, self.completed, self.failed
        );
        match (
            self.last_completed_age_ms,
            self.last_took_ms,
            self.slowest_ms,
        ) {
            (Some(age), Some(took), Some(slowest)) => format!(
                "{counts} last-exchange-age={}s last-exchange={took}ms \
                 slowest-exchange={slowest}ms",
                age / 1000
            ),
            _ => counts,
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
/// Wire keys: 0 `holder`, 1 `custody`, 2 `witness`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConnections {
    /// Who holds the checkpoints.
    pub holder: CustodyHolder,
    /// The connection to the storage helper; `None` where the account
    /// holds the checkpoints, which takes no connection.
    pub custody: Option<ConnectionMeasured>,
    /// The connection to the system journal; `None` where the host has no
    /// journal that witnesses.
    pub witness: Option<ConnectionMeasured>,
}

/// One daemon's session with the hub, as the hub measures it.
/// Wire keys: 0 `daemon`, 1 `age_ms`, 2 `admissions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMeasured {
    pub daemon: Daemon,
    /// How long ago the session was admitted.
    pub age_ms: u64,
    /// How many sessions of this daemon the hub has admitted since the hub
    /// started: one, and one more for each restart of the daemon, each
    /// rotation of its key and each session it lost and dialled again.
    pub admissions: u64,
}

/// The connections the profile daemon measures: reported in the hub's
/// status.
/// Wire keys: 0 `sessions`, 1 `user_sessions`, 2 `audit`.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connections {
    /// The session of each daemon in session now, in `Daemon::ALL` order.
    pub sessions: Vec<SessionMeasured>,
    /// The user's sessions now: one per running command, the asker's own
    /// among them.
    pub user_sessions: u64,
    /// The audit log's connections; `None` before the installation is
    /// initialized, when no audit log is open. The counters are inline so
    /// acquiring them cannot fail after the session list is reserved.
    pub audit: Option<AuditConnections>,
}

/// The storage helper's listener, as the helper measures it for the
/// account that asks. Every count is of that account's own connections:
/// the helper serves every account of the host, and states to none what
/// another's connections are or came to.
/// Wire keys: 0 `connections`, 1 `limit`, 2 `idle_bound_secs`, 3 `admitted`,
/// 4 `idle_closed`, 5 `failed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerMeasured {
    /// The account's connections served now, the asker's own among them.
    pub connections: u64,
    /// The most the helper serves at once, over every account.
    pub limit: u64,
    /// How long a connection that asks nothing is kept, in seconds.
    pub idle_bound_secs: u64,
    /// The account's connections admitted since the helper started.
    pub admitted: u64,
    /// Of those, the ones the helper closed at the idle bound.
    pub idle_closed: u64,
    /// Of those, the ones that ended on a failure after their admission.
    pub failed: u64,
}

/// The storage helper's use of the system's service manager for the
/// account that asks, as the helper measures it.
/// Wire keys: 0 `version`, 1 `started`, 2 `refused`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceManagerMeasured {
    /// The manager's major version, as it stated it when the helper
    /// connected; 0 when it stated none.
    pub version: u32,
    /// The account's daemon services started since the helper started.
    pub started: u64,
    /// The account's daemons whose last start or reload was refused and
    /// has not been served since.
    pub refused: u64,
}

/// What a helper that serves over a socket measures of the asking account:
/// stated in its hello.
/// Wire keys: 0 `listener`, 1 `service_manager`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperMeasured {
    pub listener: ListenerMeasured,
    pub service_manager: ServiceManagerMeasured,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{archive, exact};

    #[test]
    fn omitted_audit_and_an_account_with_no_connections_are_distinct() {
        let mut report = Connections {
            sessions: Vec::new(),
            user_sessions: 2,
            audit: None,
        };
        assert_eq!(exact::decode::<Connections>(&[0, 2, 0]).unwrap(), report);
        report.audit = Some(AuditConnections {
            holder: CustodyHolder::Account,
            custody: None,
            witness: None,
        });
        let bytes = [0, 2, 1, 1, 0, 0];
        assert_eq!(exact::decode::<Connections>(&bytes).unwrap(), report);
        assert_eq!(exact::encode(&report).unwrap(), bytes);
        for end in 0..bytes.len() {
            assert!(exact::decode::<Connections>(&bytes[..end]).is_err());
        }
        let mut json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            archive::decode::<Connections>(json.to_string().as_bytes()).unwrap(),
            report
        );
        json["audit"]["extra"] = true.into();
        assert!(archive::decode::<Connections>(json.to_string().as_bytes()).is_err());
    }

    #[test]
    fn helper_measurements_are_closed_at_each_level() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9];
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
        assert_eq!(exact::decode::<HelperMeasured>(&bytes).unwrap(), measured);
        let json = serde_json::to_value(measured).unwrap();
        assert_eq!(
            archive::decode::<HelperMeasured>(json.to_string().as_bytes()).unwrap(),
            measured
        );
        for path in ["", "/listener", "/service_manager"] {
            let mut changed = json.clone();
            changed.pointer_mut(path).unwrap()["extra"] = true.into();
            assert!(archive::decode::<HelperMeasured>(changed.to_string().as_bytes()).is_err());
        }
    }

    /// A meter that has recorded nothing states no last exchange. Each
    /// event moves its own count, and a connection its peer closed is not
    /// held until one is opened again.
    #[test]
    fn a_meter_counts_each_event_and_states_the_last_exchange_once_there_is_one() {
        let meter = ConnectionMeter::default();
        let none = meter.measured();
        assert_eq!(
            (none.held, none.opened, none.completed, none.slowest_ms),
            (false, 0, 0, None)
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
        assert_eq!(
            ConnectionMeasured {
                last_completed_age_ms: Some(0),
                ..measured
            },
            ConnectionMeasured {
                held: false,
                opened: 2,
                closed_by_peer: 1,
                completed: 2,
                failed: 1,
                last_completed_age_ms: Some(0),
                last_took_ms: Some(3),
                slowest_ms: Some(9),
            }
        );
        assert!(
            measured
                .last_completed_age_ms
                .is_some_and(|age| age < 60_000)
        );
        assert_eq!(
            ConnectionMeasured {
                last_completed_age_ms: Some(42_500),
                ..measured
            }
            .fields(),
            "opened=2 reopened=1 exchanges=2 failed=1 last-exchange-age=42s last-exchange=3ms \
             slowest-exchange=9ms"
        );
    }
}
