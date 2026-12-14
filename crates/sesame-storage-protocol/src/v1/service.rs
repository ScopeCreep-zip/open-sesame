//! Messages by which a daemon has the system's service manager run it.
//!
//! A request names a daemon and nothing else: no executable, argument,
//! environment variable, directory or unit setting. The helper derives the
//! unit from the daemon's name, the asker's kernel credentials and the
//! account database.
//!
//! The reply to [`RunServiceRequest`] carries one descriptor, the hold.
//! The service runs for as long as the asker keeps the hold open, and the
//! helper stops it when the last process holding it closes it. When the
//! service ends first, the helper writes one [`ServiceEnd`] record to the
//! hold and closes its end. A hold that closes without a record is a
//! helper that ended: the asker knows nothing of the service's result.

use serde::{Deserialize, Serialize};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_types::v1::Daemon;

/// The largest [`ServiceEnd`] record written to a hold.
pub const MAX_SERVICE_END_SIZE: usize = 1024;

/// Run `daemon` as a service of the system's service manager under the
/// asker's uid and gid. A service of that daemon and uid that already
/// runs is stopped first, so one asker's service runs at a time.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunServiceRequest {
    pub daemon: Daemon,
    /// Whether the helper's authority may interact with the user.
    pub authorization: AuthorizationEvidence,
}

/// The service's start job is done: its process reported ready. The
/// record carrying this reply also carries the hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunServiceResponse {
    /// The unit's name in the system's service manager, for the journal
    /// and for diagnostics. It grants nothing.
    pub unit: String,
}

/// Have the asker's running service of `daemon` reload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReloadServiceRequest {
    pub daemon: Daemon,
}

/// The reload job is done.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReloadServiceResponse {
    pub unit: String,
}

/// How a service ended, as its unit's manager states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceEnd {
    /// The unit is inactive with the result `success`.
    Success,
    /// The main process exited with `status`, which is not zero.
    Exited { status: u8 },
    /// Any other result: the manager's name for it (`signal`, `watchdog`,
    /// `timeout`, `oom-kill`, ...).
    Failed { result: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request holds the daemon and the interaction and refuses every
    /// other field, an executable or an environment among them.
    #[test]
    fn a_run_request_names_a_daemon_and_takes_no_other_field() {
        let request = RunServiceRequest {
            daemon: Daemon::Secrets,
            authorization: AuthorizationEvidence::default(),
        };
        let wire = serde_json::to_value(&request).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({
                "daemon": "Secrets",
                "authorization": { "proof": null, "interaction": "Refused" }
            })
        );
        for extra in ["executable", "environment", "arguments", "unit", "home"] {
            let mut with = wire.clone();
            with[extra] = serde_json::json!("/bin/sh");
            assert!(
                serde_json::from_value::<RunServiceRequest>(with).is_err(),
                "{extra}"
            );
        }
        assert!(
            serde_json::from_value::<RunServiceRequest>(serde_json::json!({
                "daemon": "sesame-daemon-other",
                "authorization": { "proof": null, "interaction": "Refused" }
            }))
            .is_err()
        );
    }

    /// Every end is within the hold's record bound, the longest result
    /// name the manager has included.
    #[test]
    fn every_service_end_fits_the_holds_record() {
        for end in [
            ServiceEnd::Success,
            ServiceEnd::Exited { status: u8::MAX },
            ServiceEnd::Failed {
                result: "r".repeat(256),
            },
        ] {
            let record = serde_json::to_vec(&end).unwrap();
            assert!(record.len() <= MAX_SERVICE_END_SIZE, "{}", record.len());
            assert_eq!(serde_json::from_slice::<ServiceEnd>(&record).unwrap(), end);
        }
    }
}
