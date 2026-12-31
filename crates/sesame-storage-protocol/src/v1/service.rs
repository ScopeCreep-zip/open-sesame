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

use dcbor::deranged::RangedU8;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_types::v1::Daemon;
use sesame_types::v1::exact::driver::Contract;
use sesame_types::v1::exact::identifier::{ServiceUnit, Text};

impl Contract for ServiceEnd {
    const BYTES: usize = 1024;
}

secret_debug!(RunServiceRequest);

/// Run `daemon` as a service of the system's service manager under the
/// asker's uid and gid. A service of that daemon and uid that already
/// runs is stopped first, so one asker's service runs at a time.
/// A closed record.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct RunServiceRequest {
    #[cbor(n = 0)]
    pub daemon: Daemon,
    /// Whether the helper's authority may interact with the user.
    #[cbor(n = 1)]
    pub authorization: AuthorizationEvidence,
}

/// The service's start job is done: its process reported ready. The
/// record carrying this reply also carries the hold.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct RunServiceResponse {
    /// The unit's name in the system's service manager, for the journal
    /// and for diagnostics: a concrete service, never a template. It
    /// grants nothing.
    #[cbor(n = 0)]
    pub unit: ServiceUnit,
}

/// Have the asker's running service of `daemon` reload.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ReloadServiceRequest {
    #[cbor(n = 0)]
    pub daemon: Daemon,
}

/// The reload job is done.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ReloadServiceResponse {
    #[cbor(n = 0)]
    pub unit: ServiceUnit,
}

/// The status of a main process that did not exit with zero: one that did
/// is [`ServiceEnd::Success`], so no end states a failure of status zero.
pub type FailureStatus = RangedU8<1, { u8::MAX }>;

/// How a service ended, as its unit's manager states it.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ServiceEnd {
    /// The unit is inactive with the result `success`.
    #[cbor(n = 0)]
    Success,
    /// The main process exited with `status`.
    #[cbor(n = 1)]
    Exited {
        #[cbor(n = 0)]
        status: FailureStatus,
    },
    /// Any other result: the manager's name for it (`signal`, `watchdog`,
    /// `timeout`, `oom-kill`, ...).
    #[cbor(n = 2)]
    Failed {
        /// The manager's exact spelling, unknown results included.
        #[cbor(n = 0)]
        result: Text,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::driver::Governance;
    use sesame_types::v1::exact::test_seams::{
        BYTES, TEXT, complete, finished, refuses, string, vector, wire_cases,
    };
    use sesame_types::v1::exact::{Held, driver::Scope};
    use std::future::pending;

    fn encode(
        end: &ServiceEnd,
        scope: &Scope<'_, ServiceEnd>,
    ) -> Result<Vec<u8>, crate::v1::RecordError> {
        finished(end.encode_async(scope, pending())).unwrap()
    }

    fn decode(
        scope: &Scope<'_, ServiceEnd>,
        record: &[u8],
    ) -> Result<Held<ServiceEnd>, crate::v1::RecordError> {
        finished(ServiceEnd::decode_async(scope, record, pending())).unwrap()
    }

    /// A request holds the daemon and the interaction and refuses every
    /// other field, an executable or an environment among them.
    #[test]
    fn a_run_request_names_a_daemon_and_takes_no_other_field() {
        // `{0: 1, 1: {1: 0}}`: the secrets daemon, no interaction.
        complete(
            &[0xa2, 0x00, 0x01, 0x01, 0xa1, 0x01, 0x00],
            |request: &RunServiceRequest| {
                assert_eq!(request.daemon, Daemon::Secrets);
                assert_eq!(request.authorization, AuthorizationEvidence::default());
            },
        );
        for refused in [
            // An executable beside the daemon, a daemon past the last, a
            // daemon by name, and no authorization.
            &b"\xa3\x00\x01\x01\xa1\x01\x00\x02\x47/bin/sh"[..],
            &[0xa2, 0x00, 0x07, 0x01, 0xa1, 0x01, 0x00],
            b"\xa2\x00\x73sesame-daemon-other\x01\xa1\x01\x00",
            &[0xa1, 0x00, 0x01],
        ] {
            refuses::<RunServiceRequest>(refused);
        }
        // `{0: 6}`: a reload names its daemon alone.
        complete(&[0xa1, 0x00, 0x06], |request: &ReloadServiceRequest| {
            assert_eq!(request.daemon, Daemon::Snippets);
        });
        refuses::<ReloadServiceRequest>(&[0xa2, 0x00, 0x06, 0x01, 0xa1, 0x01, 0x00]);
    }

    #[test]
    fn running_and_reloaded_require_concrete_service_units() {
        // `{0: "a@1.service"}`.
        let stated = |unit: &str| [&[0xa1, 0x00][..], &string(TEXT, unit.as_bytes())].concat();
        let unit = |name: &str| ServiceUnit::new(name).unwrap();
        vector(
            &RunServiceResponse {
                unit: unit("a@1.service"),
            },
            &stated("a@1.service"),
        );
        vector(
            &ReloadServiceResponse {
                unit: unit("a@1.service"),
            },
            &stated("a@1.service"),
        );
        let longest = format!("{}.service", "a".repeat(247));
        vector(
            &RunServiceResponse {
                unit: unit(&longest),
            },
            &stated(&longest),
        );
        let over = format!("{}.service", "a".repeat(248));
        for refused in [
            "a@.service",
            "a.scope",
            "a\nb.service",
            "a/b.service",
            &over,
        ] {
            assert!(ServiceUnit::new(refused).is_err(), "{refused:?}");
            refuses::<RunServiceResponse>(&stated(refused));
            refuses::<ReloadServiceResponse>(&stated(refused));
        }
        // A unit's name is a text, never bytes.
        refuses::<RunServiceResponse>(
            &[&[0xa1, 0x00][..], &string(BYTES, b"a@1.service")].concat(),
        );
    }

    fn failed(result: &str) -> ServiceEnd {
        ServiceEnd::Failed {
            result: Text::from(result),
        }
    }

    #[test]
    fn a_service_end_is_its_number_and_a_failure_is_never_of_status_zero() {
        // `[1, {0: 255}]` and `[2, {0: h'7369676e616c'}]`.
        wire_cases(&[
            (&[0x00][..], ServiceEnd::Success),
            (
                &[0x82, 0x01, 0xa1, 0x00, 0x18, 0xff],
                ServiceEnd::Exited {
                    status: FailureStatus::MAX,
                },
            ),
            (b"\x82\x02\xa1\x00\x46signal", failed("signal")),
        ]);
        assert_eq!(FailureStatus::new(0), None);
        for refused in [
            // A failure of status zero, one past a byte, a second field, a
            // result that is a text, and two ends.
            &[0x82, 0x01, 0xa1, 0x00, 0x00][..],
            &[0x82, 0x01, 0xa1, 0x00, 0x19, 0x01, 0x00],
            &[0x82, 0x01, 0xa2, 0x00, 0x02, 0x01, 0x01],
            b"\x82\x02\xa1\x00\x66signal",
            &[0x00, 0x00],
        ] {
            refuses::<ServiceEnd>(refused);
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
            ServiceEnd::Exited {
                status: FailureStatus::MAX,
            },
            failed(&"r".repeat(256)),
        ] {
            let record = encode(&end, &scope).unwrap();
            assert!(record.len() <= scope.bytes(), "{}", record.len());
            assert_eq!(*decode(&scope, &record).unwrap(), end);
        }
    }

    #[test]
    fn service_records_are_closed_and_bounded() {
        let owner = Governance::start();
        let scope = owner.scope::<ServiceEnd>();
        // `[2, {0: bytes}]` around a string whose head is three bytes.
        let room = scope.bytes() - 4 - 3;
        let failure = |extra| failed(&format!("\0{}", "x".repeat(room - 1 + extra)));
        let exact = encode(&failure(0), &scope).unwrap();
        assert_eq!(exact.len(), scope.bytes());
        assert_eq!(*decode(&scope, &exact).unwrap(), failure(0));
        assert_eq!(
            encode(&failure(1), &scope).unwrap_err().class(),
            "record exceeds size limit"
        );
        let over = [&exact[..], &[0]].concat();
        for (record, class) in [
            (&over[..], "record exceeds size limit"),
            (&[0x00, 0x00], "trailing data after record"),
            (&[0x82, 0x01, 0xa1, 0x00, 0x00], "malformed record"),
        ] {
            assert_eq!(decode(&scope, record).unwrap_err().class(), class);
        }
    }
}
