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
use sesame_types::v1::exact::driver::Contract;

impl Contract for ServiceEnd {
    const BYTES: usize = 1024;
}

secret_debug!(RunServiceRequest);

/// Run `daemon` as a service of the system's service manager under the
/// asker's uid and gid. A service of that daemon and uid that already
/// runs is stopped first, so one asker's service runs at a time.
/// Wire keys: 0 daemon, 1 authorization.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunServiceRequest {
    pub daemon: Daemon,
    /// Whether the helper's authority may interact with the user.
    pub authorization: AuthorizationEvidence,
}

/// The service's start job is done: its process reported ready. The
/// record carrying this reply also carries the hold.
/// Wire keys: 0 unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunServiceResponse {
    /// The unit's name in the system's service manager, for the journal
    /// and for diagnostics. It grants nothing.
    #[serde(with = "sesame_types::v1::exact::identifier::service")]
    pub unit: String,
}

/// Have the asker's running service of `daemon` reload.
/// Wire keys: 0 daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReloadServiceRequest {
    pub daemon: Daemon,
}

/// The reload job is done.
/// Wire keys: 0 unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReloadServiceResponse {
    #[serde(with = "sesame_types::v1::exact::identifier::service")]
    pub unit: String,
}

/// How a service ended, as its unit's manager states it.
/// Wire variants: 0 Success, 1 Exited (0 status), 2 Failed (0 result).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum ServiceEnd {
    /// The unit is inactive with the result `success`.
    Success = 0,
    /// The main process exited with `status`, which is not zero.
    Exited { status: u8 } = 1,
    /// Any other result: the manager's name for it (`signal`, `watchdog`,
    /// `timeout`, `oom-kill`, ...).
    Failed {
        /// Preserve the manager's exact UTF-8 spelling, including unknown results.
        #[serde(with = "sesame_types::v1::exact::opaque")]
        result: String,
    } = 2,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::driver::Governance;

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
                sesame_types::v1::archive::decode::<RunServiceRequest>(with.to_string().as_bytes())
                    .is_err(),
                "{extra}"
            );
        }
        assert!(
            sesame_types::v1::archive::decode::<RunServiceRequest>(
                br#"{
                "daemon": "sesame-daemon-other",
                "authorization": { "proof": null, "interaction": "Refused" }
            }"#
            )
            .is_err()
        );
    }

    #[test]
    fn running_and_reloaded_require_concrete_service_units() {
        use sesame_types::v1::archive;
        let literal = br#"{"unit":"a@1.service"}"#;
        for bytes in [
            br#"{"unit":"a@.service"}"#.as_slice(),
            br#"{"unit":"a.scope"}"#,
            br#"{"unit":"a\u000ab.service"}"#,
            br#"{"unit":"a/b.service"}"#,
        ] {
            assert!(archive::decode::<RunServiceResponse>(bytes).is_err());
            assert!(archive::decode::<ReloadServiceResponse>(bytes).is_err());
        }
        assert_eq!(
            archive::decode::<RunServiceResponse>(literal).unwrap().unit,
            "a@1.service"
        );
        assert_eq!(
            archive::decode::<ReloadServiceResponse>(literal)
                .unwrap()
                .unit,
            "a@1.service"
        );
        for length in [247, 248] {
            let unit = format!("{}.service", "a".repeat(length));
            let wire = format!(r#"{{"unit":"{unit}"}}"#);
            let run = RunServiceResponse { unit: unit.clone() };
            let reload = ReloadServiceResponse { unit };
            if length == 247 {
                assert_eq!(serde_json::to_string(&run).unwrap(), wire);
                assert_eq!(serde_json::to_string(&reload).unwrap(), wire);
            } else {
                assert!(serde_json::to_string(&run).is_err());
                assert!(serde_json::to_string(&reload).is_err());
                assert!(archive::decode::<RunServiceResponse>(wire.as_bytes()).is_err());
                assert!(archive::decode::<ReloadServiceResponse>(wire.as_bytes()).is_err());
            }
        }
    }

    /// Every end is within the hold's record bound, the longest result
    /// name the manager has included.
    #[test]
    fn every_service_end_fits_the_holds_record() {
        assert_eq!(ServiceEnd::BYTES, 1024);
        let owner = Governance::start();
        let scope = owner.scope::<ServiceEnd>();
        for end in [
            ServiceEnd::Success,
            ServiceEnd::Exited { status: u8::MAX },
            ServiceEnd::Failed {
                result: "r".repeat(256),
            },
        ] {
            let record = end.encode(&scope).unwrap();
            assert!(record.len() <= scope.bytes(), "{}", record.len());
            assert_eq!(ServiceEnd::decode(&scope, &record).unwrap(), end);
        }
    }

    #[test]
    fn service_records_are_closed_and_bounded_after_escaping() {
        use crate::v1::RecordError;
        let owner = Governance::start();
        let scope = owner.scope::<ServiceEnd>();
        let room = scope.bytes() - br#"{"Failed":{"result":""}}"#.len();
        let failure = |extra| ServiceEnd::Failed {
            result: format!("\0{}", "x".repeat(room - 6 + extra)),
        };
        let exact = failure(0).encode(&scope).unwrap();
        assert_eq!(exact.len(), scope.bytes());
        assert_eq!(ServiceEnd::decode(&scope, &exact).unwrap(), failure(0));
        assert_eq!(
            failure(1).encode(&scope).unwrap_err().class(),
            "record exceeds size limit"
        );
        assert_eq!(
            ServiceEnd::Exited { status: 0 }.encode(&scope).unwrap_err(),
            RecordError::INVALID
        );
        for invalid in [
            r#"{"Exited":{"status":0}}"#,
            r#"{"Exited":{"status":2,"extra":1}}"#,
            r#""Success" "Success""#,
        ] {
            assert!(ServiceEnd::decode(&scope, invalid.as_bytes()).is_err());
        }
    }
}
