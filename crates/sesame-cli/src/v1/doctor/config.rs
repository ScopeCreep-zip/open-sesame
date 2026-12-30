//! Configuration convergence: each daemon, asked what it serves of itself
//! (`Request::Daemon { daemon, request: DaemonRequest::ConfigStatus }`,
//! which the hub carries to that daemon alone), against the revision of
//! the sources on disk.

use sesame_bus::v1::carried::Refusal;
use sesame_bus::v1::dialler::AskError;
use sesame_layout::v1::Layout;
use sesame_types::v1::{
    ConfigConsumerStatus, ConfigRevision, DaemonRequest, Reply, Request, SecurityLevel,
};

use super::{Check, Status};
use crate::v1::ipc::Bus;

const CATEGORY: &str = "config";

/// What every convergence check states is expected, and what warns and
/// fails.
const EXPECTED: &str = "Expected: the daemon applied the sources on disk and watches them \
                        natively. Warn: timer reconciliation in place of the native watch. \
                        Fail: sources not accepted, not applied, or stale.";

/// The verdict on the daemon of `unit` reporting `status` while the
/// sources on disk are `expected`, as `ConfigConsumerStatus::converged`
/// judges it: the status, the value and the description.
fn convergence(
    status: &ConfigConsumerStatus,
    expected: ConfigRevision,
    unit: &str,
) -> (Status, String, String) {
    match status.converged() {
        Err(reason) => (
            Status::Fail,
            "state=not-converged".to_owned(),
            format!("{EXPECTED} Cause: {reason}."),
        ),
        Ok(revision) if revision != expected => (
            Status::Fail,
            "state=stale".to_owned(),
            format!(
                "{EXPECTED} Cause: the applied sources differ from the sources on disk. \
                 Remediation: `systemctl --user restart {unit}`."
            ),
        ),
        Ok(_) => match status.observation.watch.degradation() {
            None => (
                Status::Pass,
                "state=converged watch=native".to_owned(),
                EXPECTED.to_owned(),
            ),
            Some(reason) => (
                Status::Warn,
                "state=converged watch=timer".to_owned(),
                format!(
                    "{EXPECTED} Cause: {reason}. Impact: a change applies at the next timer \
                     reconciliation."
                ),
            ),
        },
    }
}

/// Whether `error` is `Refusal::ServerAbsent`: the hub's refusal of a
/// request whose daemon holds no session.
fn server_absent(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<AskError>(),
        Some(AskError::Refused {
            refusal: Refusal::ServerAbsent,
            ..
        })
    )
}

/// One check per daemon, and a failed `config.sources` check when the
/// sources cannot be read or change while the daemons are asked.
pub(super) async fn checks(
    bus: &mut Bus,
    layout: &Layout,
    applicable: super::probe::Expected<'_>,
) -> Vec<Check> {
    let daemons = match applicable {
        Ok(daemons) => daemons,
        Err(error) => {
            return vec![Check::probe_failed("config.applicability", CATEGORY, error)];
        }
    };
    let sources_failed = |error: sesame_types::v1::Error| {
        vec![Check::probe_failed(
            "config.sources",
            CATEGORY,
            &error.into(),
        )]
    };
    let expected = match sesame_config::v1::source_revision(layout) {
        Ok(revision) => revision,
        Err(error) => return sources_failed(error),
    };
    let client = match bus.joined().await {
        Ok(client) => client,
        Err(error) => return vec![Check::probe_failed("config.bus", CATEGORY, &error)],
    };
    let mut checks = Vec::new();
    for &daemon in daemons {
        let id = format!("config.{}.convergence", daemon.short_name());
        let response = crate::v1::ipc::rpc(
            client,
            Request::Daemon {
                daemon,
                request: DaemonRequest::ConfigStatus,
            },
            SecurityLevel::Internal,
        )
        .await;
        checks.push(match response {
            Ok(reply) => match &*reply {
                Reply::ConfigStatus {
                    daemon: responder,
                    status,
                } if *responder == daemon => {
                    let (status, value, description) =
                        convergence(status, expected, &daemon.unit());
                    Check::new(id, CATEGORY, status, value, description)
                }
                other => Check::probe_failed(id, CATEGORY, &crate::v1::helpers::unexpected(other)),
            },
            Err(error) if server_absent(&error) => Check::new(
                id,
                CATEGORY,
                Status::Fail,
                "state=not-connected",
                format!(
                    "{EXPECTED} Cause: {daemon} holds no hub session. Remediation: `systemctl \
                     --user status {}`.",
                    daemon.unit()
                ),
            ),
            Err(error) => Check::probe_failed(id, CATEGORY, &error),
        });
    }
    match sesame_config::v1::source_revision(layout) {
        Ok(revision) if revision == expected => {}
        Ok(_) => checks.push(Check::new(
            "config.sources",
            CATEGORY,
            Status::Fail,
            "state=changed",
            "Expected: sources unchanged for the length of the probe. Cause: the sources \
             changed during the probe. Remediation: `sesame status --doctor config`.",
        )),
        Err(error) => checks.extend(sources_failed(error)),
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::{
        ApplicationFailure, ConfigApplication, ConfigStatus, ReconcileStatus, RestartField,
        WatchStatus,
    };

    fn current() -> ConfigConsumerStatus {
        let revision = ConfigRevision::new([1; 32]);
        ConfigConsumerStatus {
            accepted: Some(revision),
            applied: Some(revision),
            observation: ConfigStatus {
                reconciliation: ReconcileStatus::Accepted,
                watch: WatchStatus::Native,
            },
            application: ConfigApplication::Applied { revision },
        }
    }

    const UNIT: &str = "open-sesame-secrets.service";

    /// Each state is one field, and every description states what is
    /// expected before the cause of a state that does not pass.
    #[test]
    fn native_convergence_passes_and_timer_fallback_warns() {
        let mut status = current();
        let revision = status.accepted.unwrap();
        assert_eq!(
            convergence(&status, revision, UNIT),
            (
                Status::Pass,
                "state=converged watch=native".to_owned(),
                EXPECTED.to_owned()
            )
        );
        status.observation.watch = WatchStatus::Registration;
        let (warned, value, description) = convergence(&status, revision, UNIT);
        assert_eq!(
            (warned, value.as_str()),
            (Status::Warn, "state=converged watch=timer")
        );
        assert_eq!(
            description,
            format!(
                "{EXPECTED} Cause: directory watch registration failed. Impact: a change applies at the next timer \
                 reconciliation."
            )
        );
        let (stale, value, description) = convergence(&status, ConfigRevision::new([2; 32]), UNIT);
        assert_eq!((stale, value.as_str()), (Status::Fail, "state=stale"));
        assert!(
            description.ends_with(&format!("Remediation: `systemctl --user restart {UNIT}`.")),
            "{description}"
        );
    }

    /// The hub's refusal of a request whose daemon holds no session is a
    /// daemon not connected; any other refusal or error is not.
    #[test]
    fn an_absent_server_is_told_apart_from_a_failed_probe() {
        let refused = |refusal| {
            anyhow::Error::from(AskError::Refused {
                refusal,
                detail: String::new(),
            })
        };
        assert!(server_absent(&refused(Refusal::ServerAbsent)));
        assert!(!server_absent(&refused(Refusal::Unauthorized)));
        assert!(!server_absent(&anyhow::Error::from(AskError::Unanswered)));
        assert!(!server_absent(&anyhow::anyhow!("not a refusal")));
    }

    #[test]
    fn observation_and_application_failures_never_report_convergence() {
        let revision = ConfigRevision::new([1; 32]);
        for observation in [
            ReconcileStatus::Pending,
            ReconcileStatus::Rejected,
            ReconcileStatus::Unreadable,
        ] {
            let mut status = current();
            status.observation.reconciliation = observation;
            let (failed, value, _) = convergence(&status, revision, UNIT);
            assert_eq!(
                (failed, value.as_str()),
                (Status::Fail, "state=not-converged")
            );
        }
        for application in [
            ConfigApplication::Pending,
            ConfigApplication::Applying {
                revision,
                attempt: sesame_types::v1::ConfigAttempt::new(),
            },
            ConfigApplication::Rejected {
                revision,
                reason: ApplicationFailure::ResourceLost,
            },
            ConfigApplication::RestartRequired {
                revision,
                fields: vec![RestartField::Crypto],
            },
        ] {
            let mut status = current();
            status.application = application;
            assert_eq!(convergence(&status, revision, UNIT).0, Status::Fail);
        }
    }
}
