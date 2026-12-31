//! What each text field of a message refuses. Every vector is a complete
//! accepted message whose one-byte texts are `!`: replacing one of them alone
//! leaves its length sound, so the refusal is the field's own rule.

use super::{Event, Reply, Request};
use crate::v1::exact::Decode;
use crate::v1::exact::test_seams::{complete, refuses};
use crate::v1::{
    ConfigApplication, Daemon, DaemonRequest, FactorOutcome, ReconcileStatus, SecretRead,
    WatchStatus,
};
use dcbor::Verbatim;

/// A control character, which no identifier holds; a byte no UTF-8 text
/// holds; and the separator no secret's key holds.
const CONTROL: u8 = b'\n';
const NOT_UTF8: u8 = 0xff;
const SEPARATOR: u8 = b'/';

fn check<T: Decode>(frame: &[u8], rejected: u8) {
    complete(frame, |_: &T| ());
    let marked: Vec<usize> = (0..frame.len()).filter(|at| frame[*at] == b'!').collect();
    assert_ne!(marked.len(), 0, "{frame:02x?} marks no field");
    for at in marked {
        let mut invalid = frame.to_vec();
        invalid[at] = rejected;
        refuses::<T>(&invalid);
    }
}

#[test]
fn explicit_configuration_requests_and_replies_bind_the_same_daemon() {
    for (number, target) in [
        (0, Daemon::Profile),
        (1, Daemon::Secrets),
        (2, Daemon::Wm),
        (3, Daemon::Launcher),
        (4, Daemon::Clipboard),
        (5, Daemon::Input),
        (6, Daemon::Snippets),
    ] {
        // [7, {0: number, 1: 0}]
        complete(&[0x82, 7, 0xa2, 0, number, 1, 0], |request: &Request| {
            assert_eq!(request.server(), target);
            assert!(matches!(
                request,
                Request::Daemon { daemon, request: DaemonRequest::ConfigStatus } if *daemon == target
            ));
        });
        // [35, {0: number, 1: {2: {0: 3, 1: 2}, 3: 0}}]
        complete(
            &[
                0x82, 0x18, 35, 0xa2, 0, number, 1, 0xa2, 2, 0xa2, 0, 3, 1, 2, 3, 0,
            ],
            |reply: &Reply| {
                let Reply::ConfigStatus { daemon, status } = reply else {
                    panic!("expected configuration status")
                };
                assert_eq!(*daemon, target);
                assert_eq!(
                    status.observation.reconciliation,
                    ReconcileStatus::Unreadable
                );
                assert_eq!(status.observation.watch, WatchStatus::Unavailable);
                assert_eq!(status.application, ConfigApplication::Pending);
                assert!(status.converged().is_err());
            },
        );
    }
    for invalid in [
        // No request, a daemon no member names, a request none serves, a
        // family past the last, a third field.
        &[0x82, 7, 0xa1, 0, 0][..],
        &[0x82, 7, 0xa2, 0, 7, 1, 0],
        &[0x82, 7, 0xa2, 0, 0, 1, 1],
        &[0x82, 8, 0xa2, 0, 0, 1, 0],
        &[0x82, 7, 0xa3, 0, 0, 1, 0, 2, 0],
    ] {
        refuses::<Request>(invalid);
    }
}

#[test]
fn request_keys_queries_and_triggers() {
    for frame in [
        &b"\x82\x02\x82\x01\xa1\x00\x41!"[..],
        b"\x82\x03\x82\x00\xa3\x00\x40\x01\x00\x03\x81\x41!",
        b"\x82\x03\x82\x01\xa2\x00\x41!\x01\x40",
        b"\x82\x03\x82\x06\xa1\x00\x81\x41!",
        b"\x82\x06\x82\x01\xa2\x00\x61p\x01\x41!",
        b"\x82\x06\x82\x02\xa3\x00\x61p\x01\x41!\x02\x40",
        // A factor's audit key.
        b"\x82\x00\x82\x04\xa4\x00\x00\x01\x40\x02\x61p\x03\xa1\x41!\x40",
    ] {
        check::<Request>(frame, CONTROL);
    }
    for frame in [
        &b"\x82\x00\x82\x00\xa2\x00\x61p\x01\x41!"[..],
        b"\x82\x00\x82\x01\xa3\x00\x61p\x01\x41!\x02\x40",
        b"\x82\x00\x82\x02\xa2\x00\x61p\x01\x41!",
        b"\x82\x03\x82\x00\xa3\x00\x41!\x01\x00\x03\x80",
        b"\x82\x03\x82\x01\xa2\x00\x41a\x01\x41!",
        b"\x82\x03\x82\x02\xa1\x01\x41!",
        b"\x82\x06\x82\x02\xa3\x00\x61p\x01\x41t\x02\x41!",
    ] {
        check::<Request>(frame, NOT_UTF8);
    }
    // ACL and lock decisions precede the vault's key-form decision.
    complete(b"\x82\x00\x82\x00\xa2\x00\x61p\x01\x42..", |_: &Request| ());
}

/// Audit keys are the table's own: stated twice, or out of the codec's order,
/// they are refused before any backend reads them.
#[test]
fn a_factors_audit_keys_are_distinct_and_ordered() {
    let submitted = |entries: &[u8]| {
        [
            &b"\x82\x00\x82\x04\xa4\x00\x00\x01\x40\x02\x61p\x03\xa2"[..],
            entries,
        ]
        .concat()
    };
    complete(&submitted(b"\x41a\x41y\x41z\x41x"), |request: &Request| {
        let Request::Secrets(super::SecretsRequest::FactorSubmit { audit_metadata, .. }) = request
        else {
            panic!("expected a factor")
        };
        assert_eq!(audit_metadata.get("a").map(Verbatim::as_str), Some("y"));
        assert_eq!(audit_metadata.get("z").map(Verbatim::as_str), Some("x"));
        assert!(audit_metadata.get("missing").is_none());
    });
    refuses::<Request>(&submitted(b"\x41z\x41x\x41a\x41y"));
    refuses::<Request>(&submitted(b"\x41z\x41x\x41z\x41y"));
}

#[test]
fn reply_keys_devices_and_previews() {
    // A secret found under its key, and a listing.
    check::<Reply>(b"\x82\x00\x82\x00\xa2\x00\x41!\x01\x40", SEPARATOR);
    check::<Reply>(b"\x82\x03\x82\x00\x81\x41!", SEPARATOR);
    check::<Reply>(b"\x82\x18\x1c\xa1\x00\xa2\x00\x41!\x01\x41!", NOT_UTF8);
    check::<Reply>(
        b"\x82\x18\x1d\xa1\x00\x81\xa3\x00\x41!\x01\xf5\x02\x00",
        CONTROL,
    );
    check::<Reply>(b"\x82\x18\x1e\xa3\x00\x41!\x01\x80\x02\xf5", CONTROL);
    check::<Reply>(b"\x82\x18\x1e\xa3\x00\x41a\x01\x81\x41!\x02\xf5", NOT_UTF8);
    check::<Reply>(b"\x82\x18\x1f\xa1\x00\x81\xa2\x00\x41!\x01\x40", CONTROL);
    check::<Reply>(b"\x82\x18\x1f\xa1\x00\x81\xa2\x00\x41t\x01\x41!", NOT_UTF8);
    check::<Reply>(b"\x82\x18\x20\xa1\x00\x41!", NOT_UTF8);
}

/// One answer is one outcome: a secret under no key, a value beside a denial
/// and a refusal beside progress cannot be written.
#[test]
fn an_answer_is_its_outcome_alone() {
    complete(
        b"\x82\x00\x82\x00\xa2\x00\x41k\x01\x47private",
        |reply: &Reply| {
            let Reply::SecretGet(SecretRead::Found { key, value }) = reply else {
                panic!("expected a secret")
            };
            assert_eq!(key.as_str(), "k");
            assert_eq!(value.as_bytes(), b"private");
            assert_eq!(format!("{reply:?}"), "SecretGet { .. }");
        },
    );
    for invalid in [
        &b"\x82\x00\x82\x00\xa1\x01\x47private"[..],
        b"\x82\x00\x82\x00\xa2\x00\x40\x01\x47private",
        b"\x82\x00\x82\x01\xa2\x00\x41k\x01\x47private",
        b"\x82\x00\x83\x00\xa2\x00\x41k\x01\x40\x00",
        b"\x82\x00\x82\x01\x67private",
    ] {
        refuses::<Reply>(invalid);
    }
    complete(
        b"\x82\x0b\xa2\x00\x61p\x01\x82\x01\xa2\x00\x81\x01\x01\x02",
        |reply: &Reply| {
            let Reply::Factor {
                outcome:
                    FactorOutcome::MoreRequired {
                        factors,
                        additional: 2,
                    },
                ..
            } = reply
            else {
                panic!("expected progress")
            };
            assert_eq!(factors, &[crate::v1::AuthFactorId::SshAgent]);
        },
    );
    // An unlocked vault with factors still named, and progress without them.
    refuses::<Reply>(b"\x82\x0b\xa2\x00\x61p\x01\x82\x00\x80");
    refuses::<Reply>(b"\x82\x0b\xa2\x00\x61p\x01\x01");
}

#[test]
fn event_identifiers_and_opaque_content() {
    let id = &b"\x500123456789abcdef"[..];
    for frame in [
        b"\x82\x0d\xa1\x00\x81\x41!".to_vec(),
        b"\x82\x11\xa3\x00\x40\x01\x41!\x02\x41!".to_vec(),
        b"\x82\x12\xa2\x00\x41!\x01\x41!".to_vec(),
        b"\x82\x12\xa3\x00\x41a\x01\x41b\x02\x41!".to_vec(),
        b"\x82\x13\xa2\x00\x41!\x01\x40".to_vec(),
        b"\x82\x14\xa2\x00\x41!\x01\x00".to_vec(),
        b"\x82\x15\xa1\x00\x41!".to_vec(),
        b"\x82\x18\x21\xa2\x00\x41!\x01\x81\x41!".to_vec(),
        [&b"\x82\x03\xa2\x00"[..], id, b"\x01\x41!"].concat(),
        [&b"\x82\x06\xa2\x00"[..], id, b"\x01\x41!"].concat(),
        [&b"\x82\x16\xa2\x00"[..], id, b"\x01\x41!"].concat(),
        [&b"\x82\x18\x1a\xa3\x00\x41!\x01\x41!\x02"[..], id].concat(),
    ] {
        check::<Event>(&frame, CONTROL);
    }
    let audit = [
        &b"\x82\x18\x19\xa6\x00\x00\x01\x61p\x02\x41!\x03"[..],
        id,
        b"\x04\x01\x05\x00",
    ]
    .concat();
    check::<Event>(&audit, SEPARATOR);
    let clipboard = [&b"\x82\x0e\xa4\x00"[..], id, b"\x01\x00\x02\x41!\x03", id].concat();
    check::<Event>(&clipboard, NOT_UTF8);
    check::<Event>(b"\x82\x11\xa3\x00\x41!\x01\x41a\x02\x41b", NOT_UTF8);
    check::<Event>(b"\x82\x13\xa2\x00\x41m\x01\x41!", NOT_UTF8);
    check::<Event>(b"\x82\x18\x1b\xa3\x00\x41!\x01\x00\x02\x00", NOT_UTF8);
}

/// A rotated key is one admitted principal's, and exactly a key long.
#[test]
fn a_rotation_names_a_principal_and_a_whole_key() {
    let pending = |principal: &[u8], key: &[u8]| {
        [
            &b"\x82\x18\x1e\xa3\x00"[..],
            principal,
            b"\x01",
            key,
            b"\x02\x07",
        ]
        .concat()
    };
    let key = |length: u8| [&[0x58, length][..], &vec![9; length.into()]].concat();
    complete(&pending(&[1], &key(32)), |event: &Event| {
        let Event::KeyRotationPending {
            principal,
            new_pubkey,
            grace_period_s: 7,
        } = event
        else {
            panic!("expected a pending rotation")
        };
        assert_eq!(*principal, crate::v1::Principal::User);
        assert_eq!(new_pubkey.as_array(), &[9; 32]);
    });
    for (principal, key) in [
        (&[1][..], key(31)),
        (&[1], key(33)),
        (&[0x82, 0, 7], key(32)),
        (b"\x64user", key(32)),
    ] {
        refuses::<Event>(&pending(principal, &key));
    }
}

/// The reasons an event or a reply carries stay closed inside it: an unknown
/// number, a text in a number's place, a cut frame and a suffix are refused.
#[test]
fn reasons_stay_closed_inside_their_messages() {
    let id = &b"\x500123456789abcdef"[..];
    let failed =
        |number: u8, reason: &[u8]| [&[0x82, number, 0xa2, 0][..], id, &[1], reason].concat();
    for number in [10, 11] {
        for reason in [&[0][..], &[0x82, 1, 0], &[2], &[0x82, 3, 3]] {
            complete(&failed(number, reason), |_: &Event| ());
        }
        for reason in [&[4][..], &[1], &[0x82, 1, 4], b"\x67private"] {
            refuses::<Event>(&failed(number, reason));
        }
    }
    let reason =
        |number: u8, code: &[u8]| [&[0x82, 0x18, number, 0xa2, 0][..], id, &[1], code].concat();
    for (number, last) in [(29, 0), (35, 1), (39, 2), (44, 2)] {
        complete(&reason(number, &[last]), |_: &Event| ());
        refuses::<Event>(&reason(number, &[last + 1]));
        refuses::<Event>(&reason(number, b"\x67private"));
    }
    let audited = |action: &[u8], outcome: &[u8]| {
        [
            &b"\x82\x18\x19\xa5\x00"[..],
            action,
            b"\x01\x61p\x03",
            id,
            b"\x04\x01\x05",
            outcome,
        ]
        .concat()
    };
    complete(&audited(&[6], &[17]), |_: &Event| ());
    for (action, outcome) in [
        (&[7][..], &[0][..]),
        (&[0], &[18]),
        (b"\x63get", &[0]),
        (&[0], b"\x67success"),
    ] {
        refuses::<Event>(&audited(action, outcome));
    }
    // [34, {0: [1, {0: 66}]}]: the user and the window manager.
    complete(
        b"\x82\x18\x22\xa1\x00\x82\x01\xa1\x00\x18\x42",
        |_: &Reply| (),
    );
    refuses::<Reply>(b"\x82\x18\x22\xa1\x00\x82\x01\xa1\x00\x00");
    refuses::<Reply>(b"\x82\x18\x22\xa1\x00\x67private");
}
