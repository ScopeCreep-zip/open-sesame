//! Connection checks: what each end measures of the connections it keeps.
//!
//! - `connection.bus`: every expected daemon's session with the hub, as
//!   the hub counts them.
//! - `connection.custody`: the profile daemon's connection to the storage
//!   helper, over which each audit checkpoint is committed.
//! - `connection.witness`: its connection to the system journal, to which
//!   each acknowledged checkpoint is sent.
//! - `connection.helper`: the storage helper's listener.
//! - `connection.service_manager`: the helper's use of the system's
//!   service manager.
//! - `connection.ssh_agent`: the SSH agent this session reaches.
//!
//! The first three are read from the hub's status and the next two from
//! the helper's hello: each end reports its own count. The session's
//! credential store and its compositor are `platform.credential_store`
//! and `platform.session_type`.

use sesame_layout::v1::Layout;
use sesame_types::v1::{
    AUDIT_CUSTODY_EXCHANGE_TIMEOUT, AuditConnections, Connections, Daemon, HelperMeasured,
    HubStatus, ListenerMeasured, ServiceManagerMeasured,
};

use super::probe;
use super::{Check, Status};
use crate::v1::helpers::journals;

const CATEGORY: &str = "connection";
const BUS: &str = "connection.bus";
const CUSTODY: &str = "connection.custody";
const WITNESS: &str = "connection.witness";
const HELPER: &str = "connection.helper";
const SERVICE_MANAGER: &str = "connection.service_manager";
const SSH_AGENT: &str = "connection.ssh_agent";

/// `connection.bus`: the sessions `measured` against the daemons
/// `expected` to hold one. The profile daemon is the hub and holds none.
///
/// A daemon admitted more than once is named with its count: each restart
/// of the daemon, each rotation of its key and each session it lost and
/// dialled again admits it once more. `daemon.<name>.restarts` states its
/// restarts.
///
/// `journals` states where the failures of the daemons it is given are.
fn bus_verdict(
    expected: &[Daemon],
    measured: &Connections,
    journals: impl FnOnce(&[Daemon]) -> String,
) -> Check {
    const EXPECTED: &str = "Expected: every expected daemon in session with the hub. Fail: an \
                            expected daemon with no session.";
    let expected: Vec<Daemon> = expected
        .iter()
        .copied()
        .filter(|daemon| *daemon != Daemon::Profile)
        .collect();
    let session = |daemon: Daemon| {
        measured
            .sessions
            .iter()
            .find(|session| session.daemon == daemon)
    };
    let names = |daemons: Vec<String>| daemons.join(",");
    let missing: Vec<Daemon> = expected
        .iter()
        .copied()
        .filter(|daemon| session(*daemon).is_none())
        .collect();
    let absent: Vec<String> = missing
        .iter()
        .map(|daemon| daemon.short_name().to_owned())
        .collect();
    let readmitted: Vec<String> = expected
        .iter()
        .filter_map(|daemon| session(*daemon))
        .filter(|session| session.admissions > 1)
        .map(|session| format!("{}:{}", session.daemon.short_name(), session.admissions))
        .collect();
    let youngest = expected
        .iter()
        .filter_map(|daemon| session(*daemon))
        .min_by_key(|session| session.age_ms);
    let value = [
        Some(format!(
            "sessions={}/{}",
            expected.len() - absent.len(),
            expected.len()
        )),
        (!absent.is_empty()).then(|| format!("absent={}", names(absent.clone()))),
        (!readmitted.is_empty()).then(|| format!("admissions={}", names(readmitted))),
        youngest.map(|youngest| {
            format!(
                "youngest={}:{}s",
                youngest.daemon.short_name(),
                youngest.age_ms / 1000
            )
        }),
        Some(format!("user-sessions={}", measured.user_sessions)),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" ");
    if absent.is_empty() {
        return Check::new(BUS, CATEGORY, Status::Pass, value, EXPECTED);
    }
    Check::new(
        BUS,
        CATEGORY,
        Status::Fail,
        value,
        format!(
            "{EXPECTED} Cause: {} holds no session with the hub. Impact: a request such a daemon \
             serves is refused. {}",
            names(absent),
            journals(&missing)
        ),
    )
}

/// `connection.custody`: the audit log's connection to the storage helper,
/// as the profile daemon measured it. `idle_bound_secs` is the helper's
/// idle bound where the helper stated it.
///
/// `state` is what the daemon's end knows: `held` or `none`. The helper
/// closes a connection that asks nothing for at least its idle bound, and
/// the daemon learns of it at its next audit record, which it commits over
/// a new connection. Whether the helper has closed a held connection is
/// the helper's to state (`connection.helper`, `idle-closed`): a
/// connection idle for the bound or longer is described as one the helper
/// closes, and is not reported closed.
///
/// `journals` states where the profile daemon's failures are.
fn custody_verdict(
    audit: Option<&AuditConnections>,
    idle_bound_secs: Option<u64>,
    journals: &str,
) -> Check {
    const EXPECTED: &str = "Expected: every exchange with the storage helper answered within \
                            half the exchange bound. Warn: slowest-exchange at or over half the \
                            bound. Fail: failed over 0.";
    let Some(audit) = audit else {
        return Check::new(
            CUSTODY,
            CATEGORY,
            Status::Info,
            "state=not-initialized",
            "Cause: no audit log is open. Remediation: `sesame init`.",
        );
    };
    let Some(measured) = audit.custody else {
        return Check::new(
            CUSTODY,
            CATEGORY,
            Status::Info,
            format!("holder={} state=none", audit.holder),
            "Rationale: the account holds the audit checkpoints in its own files, which takes no \
             connection. See: audit.custody.",
        );
    };
    let bound = AUDIT_CUSTODY_EXCHANGE_TIMEOUT;
    let idle_for_the_bound = idle_bound_secs
        .zip(measured.exchanges)
        .is_some_and(|(bound, exchanges)| exchanges.last_age_ms / 1000 >= bound);
    let state = if measured.held { "held" } else { "none" };
    let value = format!(
        "holder={} state={state} {} exchange-bound={}s{}",
        audit.holder,
        measured.fields(),
        bound.as_secs(),
        idle_bound_secs.map_or_else(String::new, |idle| format!(" idle-bound={idle}s"))
    );
    if measured.failed > 0 {
        return Check::new(
            CUSTODY,
            CATEGORY,
            Status::Fail,
            value,
            format!(
                "{EXPECTED} Cause: {} exchanges with the storage helper had no answer since the \
                 profile daemon started. Impact: an audit record that is not committed ends the \
                 profile daemon and every session of the bus. {journals}",
                measured.failed
            ),
        );
    }
    let slow = measured
        .exchanges
        .is_some_and(|exchanges| u128::from(exchanges.slowest_ms) * 2 >= bound.as_millis());
    if slow {
        return Check::new(
            CUSTODY,
            CATEGORY,
            Status::Warn,
            value,
            format!(
                "{EXPECTED} Cause: the storage helper answered an exchange in half the bound or \
                 more. Impact: an exchange over the bound is a failed commit. {journals}"
            ),
        );
    }
    let description = if measured.held && !idle_for_the_bound {
        EXPECTED.to_owned()
    } else {
        format!(
            "{EXPECTED} Rationale: the storage helper closes a connection that asks nothing for \
             its idle bound or longer, and the next audit record is committed over a new \
             connection."
        )
    };
    Check::new(CUSTODY, CATEGORY, Status::Pass, value, description)
}

/// `connection.witness`: the audit log's connection to the system journal,
/// as the profile daemon measured it. `None` where no audit log is open,
/// which `connection.custody` states. `journals` states where the profile
/// daemon's failures are.
fn witness_verdict(audit: Option<&AuditConnections>, journals: &str) -> Option<Check> {
    const EXPECTED: &str = "Expected: every acknowledged checkpoint sent to the system journal. \
                            Warn: failed over 0.";
    let audit = audit?;
    let Some(measured) = audit.witness else {
        return Some(Check::new(
            WITNESS,
            CATEGORY,
            Status::Info,
            "state=none",
            "Rationale: this host has no journal that witnesses the audit checkpoints. See: \
             audit.custody.",
        ));
    };
    let value = format!("state=connected {}", measured.fields());
    Some(if measured.failed == 0 {
        Check::new(WITNESS, CATEGORY, Status::Pass, value, EXPECTED)
    } else {
        Check::new(
            WITNESS,
            CATEGORY,
            Status::Warn,
            value,
            format!(
                "{EXPECTED} Cause: {} checkpoints were not sent to the system journal since the \
                 profile daemon started. Impact: the journal's witness trails the audit log by \
                 those checkpoints. {journals} `sesame audit verify` states how far the witness \
                 trails.",
                measured.failed
            ),
        )
    })
}

/// `connection.helper`: this account's connections to the storage helper,
/// as the helper measured them at its hello to this command. The helper
/// states an account its own connections alone, so the limit, which every
/// account shares, is judged by this account's part of it.
fn listener_verdict(measured: &ListenerMeasured) -> Check {
    const EXPECTED: &str = "Expected: this account's connections under three quarters of the \
                            limit every account shares. Warn: at or over three quarters of it.";
    let value = format!(
        "connections={}/{} admitted={} idle-closed={} failed={} idle-bound={}s",
        measured.connections,
        measured.limit,
        measured.admitted,
        measured.idle_closed,
        measured.failed,
        measured.idle_bound_secs
    );
    if measured.connections.saturating_mul(4) < measured.limit.saturating_mul(3) {
        return Check::new(HELPER, CATEGORY, Status::Pass, value, EXPECTED);
    }
    Check::new(
        HELPER,
        CATEGORY,
        Status::Warn,
        value,
        format!(
            "{EXPECTED} Cause: this account holds {} of the {} connections the storage helper \
             serves at once. Impact: a connection over the limit is closed before it is \
             admitted, and a daemon whose audit commit or start it carried fails. Remediation: \
             the storage helper's journal names each admitted peer.",
            measured.connections, measured.limit
        ),
    )
}

/// `connection.service_manager`: the storage helper's use of the system's
/// service manager for this account, as the helper measured it at its
/// hello.
fn service_manager_verdict(measured: &ServiceManagerMeasured) -> Check {
    const EXPECTED: &str = "Expected: refused=0. Warn: a daemon of this account whose last \
                            start or reload the storage helper refused.";
    let value = format!(
        "version={} started={} refused={}",
        measured.version, measured.started, measured.refused
    );
    if measured.refused == 0 {
        return Check::new(SERVICE_MANAGER, CATEGORY, Status::Pass, value, EXPECTED);
    }
    Check::new(
        SERVICE_MANAGER,
        CATEGORY,
        Status::Warn,
        value,
        format!(
            "{EXPECTED} Cause: the last start or reload of {} daemons of this account stands \
             refused. Impact: such a daemon does not run as a service of the system's service \
             manager. Remediation: the storage helper's journal states each refusal once, with \
             the unit it names.",
            measured.refused
        ),
    )
}

/// `connection.helper` and `connection.service_manager` of a helper that
/// states `measured`, or the one `connection.helper` that says why none is
/// stated.
fn helper_checks(state: &str, measured: Option<&HelperMeasured>) -> Vec<Check> {
    match measured {
        Some(measured) => vec![
            listener_verdict(&measured.listener),
            service_manager_verdict(&measured.service_manager),
        ],
        None => vec![Check::new(
            HELPER,
            CATEGORY,
            Status::Info,
            format!("state={state}"),
            "Rationale: only a storage helper that serves over its socket measures a listener. \
             See: platform.storage_helper.",
        )],
    }
}

/// `connection.ssh_agent`: the agent this session reaches, asked for its
/// keys as an unlock by the SSH agent factor asks it.
async fn ssh_agent_check(layout: &Layout) -> Check {
    match sesame_auth::v1::eligible_agent_keys(layout).await {
        Ok(keys) => Check::new(
            SSH_AGENT,
            CATEGORY,
            Status::Info,
            format!("state=reached keys={}", keys.len()),
            "Measures: the SSH agent this session reaches and the keys of it the SSH agent \
             factor signs with.",
        ),
        Err(error) => Check::new(
            SSH_AGENT,
            CATEGORY,
            Status::Info,
            "state=not-reached",
            format!(
                "Cause: {error}. Impact: a vault that requires its SSH agent factor is not \
                 unlocked from this session. Remediation: Start an SSH agent and add the \
                 enrolled key."
            ),
        ),
    }
}

/// The helper's state as `platform.storage_helper` names it, and what a
/// serving helper measures.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn helper_measured(
    helper: &super::platform::StorageHelper,
) -> (&'static str, Option<&HelperMeasured>) {
    use super::platform::StorageHelper;
    match helper {
        StorageHelper::Serving(hello) => ("serving", hello.measured.as_ref()),
        StorageHelper::NotInstalled => ("not-installed", None),
        StorageHelper::Unserved(_) => ("unsupported", None),
        StorageHelper::NotStarted => ("not-started", None),
        StorageHelper::NotServing(_) => ("failed", None),
    }
}

/// A platform with no storage helper measures none.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn helper_measured((): &super::platform::StorageHelper) -> (&'static str, Option<&HelperMeasured>) {
    ("unsupported", None)
}

/// The connection checks, from the hub's status `hub` and the storage
/// helper as this host shows it.
pub(super) async fn checks(
    hub: Result<&HubStatus, &anyhow::Error>,
    layout: &Layout,
    units: &probe::Units<'_>,
    helper: &super::platform::StorageHelper,
) -> Vec<Check> {
    let (state, measured) = helper_measured(helper);

    let mut checks = match hub {
        Err(error) => vec![
            Check::probe_failed(BUS, CATEGORY, error),
            Check::probe_failed(CUSTODY, CATEGORY, error),
        ],
        Ok(hub) => {
            let connections = &hub.connections;
            let bus = match units.expected().await {
                Ok(expected) => {
                    bus_verdict(expected, connections, |absent| journals(layout, absent))
                }
                Err(error) => Check::probe_failed(BUS, CATEGORY, error),
            };
            let profile = journals(layout, &[Daemon::Profile]);
            let audit = connections.audit.as_ref();
            let idle_bound = measured.map(|measured| measured.listener.idle_bound_secs);
            std::iter::once(bus)
                .chain(std::iter::once(custody_verdict(
                    audit, idle_bound, &profile,
                )))
                .chain(witness_verdict(audit, &profile))
                .collect()
        }
    };
    checks.extend(helper_checks(state, measured));
    checks.push(ssh_agent_check(layout).await);
    checks
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::exact::Positive;
    use sesame_types::v1::{ConnectionMeasured, CustodyHolder, Exchanges, SessionMeasured};

    use super::*;

    /// Where the failures are, as the verdicts are given it.
    const JOURNALS: &str = "Remediation: the journals.";

    fn custody_verdict(audit: Option<&AuditConnections>, idle: Option<u64>) -> Check {
        super::custody_verdict(audit, idle, JOURNALS)
    }

    fn witness_verdict(audit: Option<&AuditConnections>) -> Option<Check> {
        super::witness_verdict(audit, JOURNALS)
    }

    fn session(daemon: Daemon, age_ms: u64, admissions: u64) -> SessionMeasured {
        SessionMeasured {
            daemon,
            age_ms,
            admissions,
        }
    }

    fn exchanged(last_age_ms: u64, slowest_ms: u64) -> ConnectionMeasured {
        ConnectionMeasured {
            held: true,
            opened: 1,
            closed_by_peer: 0,
            failed: 0,
            exchanges: Some(Exchanges {
                completed: Positive::new_static::<4>(),
                last_age_ms,
                last_took_ms: 2,
                slowest_ms,
            }),
        }
    }

    fn helper_holds(custody: ConnectionMeasured) -> AuditConnections {
        AuditConnections {
            holder: CustodyHolder::Helper,
            custody: Some(custody),
            witness: None,
        }
    }

    /// The hub holds no session of its own. A daemon expected and absent
    /// fails the check by name, and one admitted again is counted.
    #[test]
    fn an_expected_daemon_with_no_session_fails_by_name() {
        let expected = [Daemon::Profile, Daemon::Secrets, Daemon::Launcher];
        let all = Connections {
            sessions: vec![
                session(Daemon::Secrets, 61_000, 1),
                session(Daemon::Launcher, 9_500, 3),
            ],
            user_sessions: 1,
            audit: None,
        };
        let held = bus_verdict(&expected, &all, |_| panic!("no daemon is absent"));
        assert_eq!(held.status, Status::Pass, "{held:?}");
        assert_eq!(
            held.value,
            "sessions=2/2 admissions=launcher:3 youngest=launcher:9s user-sessions=1"
        );
        let lost = Connections {
            sessions: vec![session(Daemon::Launcher, 9_500, 1)],
            ..all
        };
        let absent = bus_verdict(&expected, &lost, |daemons| {
            assert_eq!(daemons, [Daemon::Secrets]);
            JOURNALS.to_owned()
        });
        assert!(absent.description.ends_with(JOURNALS), "{absent:?}");
        assert_eq!(absent.status, Status::Fail, "{absent:?}");
        assert_eq!(
            absent.value,
            "sessions=1/2 absent=secrets youngest=launcher:9s user-sessions=1"
        );
        assert!(
            absent
                .description
                .contains("Cause: secrets holds no session with the hub."),
            "{absent:?}"
        );
    }

    /// A custody connection idle for the helper's bound is one the helper
    /// closes, stated before the daemon's next audit record finds it so:
    /// it passes, with why. It is reported `held`, which is what the
    /// daemon's end knows: the close is the helper's to state.
    #[test]
    fn a_custody_connection_idle_for_the_helpers_bound_is_held_and_described_as_one_it_closes() {
        let fresh = custody_verdict(Some(&helper_holds(exchanged(42_000, 9))), Some(300));
        assert_eq!(fresh.status, Status::Pass, "{fresh:?}");
        assert_eq!(
            fresh.value,
            "holder=helper state=held opened=1 reopened=0 exchanges=4 failed=0 \
             last-exchange-age=42s last-exchange=2ms slowest-exchange=9ms exchange-bound=10s \
             idle-bound=300s"
        );
        assert!(!fresh.description.contains("Rationale:"), "{fresh:?}");

        let idle = custody_verdict(Some(&helper_holds(exchanged(321_000, 9))), Some(300));
        assert_eq!(idle.status, Status::Pass, "{idle:?}");
        assert!(idle.value.contains("state=held "), "{idle:?}");
        assert!(
            idle.description
                .contains("the next audit record is committed over a new connection"),
            "{idle:?}"
        );
        // A helper that states no bound: nothing is said of a close.
        let unstated = custody_verdict(Some(&helper_holds(exchanged(321_000, 9))), None);
        assert!(unstated.value.contains("state=held"), "{unstated:?}");
        assert!(!unstated.value.contains("idle-bound"), "{unstated:?}");
        assert!(!unstated.description.contains("Rationale:"), "{unstated:?}");
    }

    /// An exchange with no answer fails, a slow one warns, an account's own
    /// custody takes no connection, and no audit log is no verdict.
    #[test]
    fn custody_is_judged_by_its_failures_and_its_slowest_exchange() {
        let failed = ConnectionMeasured {
            held: false,
            failed: 1,
            ..exchanged(1_000, 9)
        };
        let check = custody_verdict(Some(&helper_holds(failed)), Some(300));
        assert_eq!(check.status, Status::Fail, "{check:?}");
        assert!(check.value.contains("state=none"), "{check:?}");
        assert!(check.value.contains("failed=1"), "{check:?}");

        let slow = custody_verdict(Some(&helper_holds(exchanged(1_000, 5_000))), Some(300));
        assert_eq!(slow.status, Status::Warn, "{slow:?}");
        let quick = custody_verdict(Some(&helper_holds(exchanged(1_000, 4_999))), Some(300));
        assert_eq!(quick.status, Status::Pass, "{quick:?}");

        let account = AuditConnections {
            holder: CustodyHolder::Account,
            custody: None,
            witness: None,
        };
        let own = custody_verdict(Some(&account), None);
        assert_eq!(
            (own.status, own.value.as_str()),
            (Status::Info, "holder=account state=none")
        );
        let none = custody_verdict(None, None);
        assert_eq!(
            (none.status, none.value.as_str()),
            (Status::Info, "state=not-initialized")
        );
        assert!(witness_verdict(None).is_none());
    }

    /// A checkpoint not sent to the journal warns, and a host with no
    /// witnessing journal is no verdict.
    #[test]
    fn the_witness_warns_on_a_checkpoint_it_was_not_sent() {
        let with = |witness| AuditConnections {
            holder: CustodyHolder::Account,
            custody: None,
            witness,
        };
        let none = witness_verdict(Some(&with(None))).unwrap();
        assert_eq!(
            (none.status, none.value.as_str()),
            (Status::Info, "state=none")
        );
        let sent = witness_verdict(Some(&with(Some(exchanged(1_000, 1))))).unwrap();
        assert_eq!(sent.status, Status::Pass, "{sent:?}");
        let unsent = ConnectionMeasured {
            failed: 2,
            ..exchanged(1_000, 1)
        };
        let trailing = witness_verdict(Some(&with(Some(unsent)))).unwrap();
        assert_eq!(trailing.status, Status::Warn, "{trailing:?}");
        assert!(
            trailing
                .description
                .contains("Cause: 2 checkpoints were not sent"),
            "{trailing:?}"
        );
    }

    /// The listener warns where this account holds three quarters of the
    /// limit.
    #[test]
    fn the_listener_is_judged_by_this_accounts_part_of_the_limit() {
        let listener = |connections| ListenerMeasured {
            connections,
            limit: 32,
            idle_bound_secs: 300,
            admitted: 40,
            idle_closed: 3,
            failed: 1,
        };
        let quiet = listener_verdict(&listener(2));
        assert_eq!(quiet.status, Status::Pass, "{quiet:?}");
        assert_eq!(
            quiet.value,
            "connections=2/32 admitted=40 idle-closed=3 failed=1 idle-bound=300s"
        );
        assert_eq!(listener_verdict(&listener(23)).status, Status::Pass);
        let near = listener_verdict(&listener(24));
        assert_eq!(near.status, Status::Warn, "{near:?}");
        assert!(
            near.description
                .contains("this account holds 24 of the 32 connections"),
            "{near:?}"
        );
    }

    /// The service manager warns on a standing refusal. A helper that
    /// measures nothing is one check that says so.
    #[test]
    fn the_service_manager_is_judged_by_this_accounts_standing_refusals() {
        let listener = |connections| ListenerMeasured {
            connections,
            limit: 32,
            idle_bound_secs: 300,
            admitted: 40,
            idle_closed: 3,
            failed: 1,
        };

        let manager = |refused| ServiceManagerMeasured {
            version: 257,
            started: 7,
            refused,
        };
        let serving = service_manager_verdict(&manager(0));
        assert_eq!(
            (serving.status, serving.value.as_str()),
            (Status::Pass, "version=257 started=7 refused=0")
        );
        assert_eq!(service_manager_verdict(&manager(1)).status, Status::Warn);

        let measured = HelperMeasured {
            listener: listener(2),
            service_manager: manager(0),
        };
        let both = helper_checks("serving", Some(&measured));
        assert_eq!(
            both.iter()
                .map(|check| check.id.as_str())
                .collect::<Vec<_>>(),
            [HELPER, SERVICE_MANAGER]
        );
        let unmeasured = helper_checks("not-installed", None);
        assert_eq!(unmeasured.len(), 1);
        assert_eq!(
            (unmeasured[0].status, unmeasured[0].value.as_str()),
            (Status::Info, "state=not-installed")
        );
    }
}
