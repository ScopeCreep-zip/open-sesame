//! Each vector is a complete accepted message. Replace only the marked
//! field so a malformed suffix or a missing field cannot satisfy a refusal.

use super::{BorrowedEvent, BorrowedReply, RequestFrame};
use crate::v1::exact::DecodeError;

fn check(inspect: impl Fn(&[u8]) -> Result<(), DecodeError>, frame: &[u8], rejected: u8) {
    assert_eq!(inspect(frame), Ok(()), "{frame:?}");
    let mut invalid = frame.to_vec();
    let mut fields = 0;
    for (index, byte) in frame.iter().enumerate().skip(1) {
        if *byte == b'!' {
            fields += 1;
            invalid[index] = rejected;
            assert_eq!(
                inspect(&invalid),
                Err(DecodeError::Malformed),
                "{invalid:?}"
            );
            invalid[index] = *byte;
        }
    }
    assert_ne!(fields, 0);
}

#[test]
fn explicit_configuration_requests_and_replies_bind_the_same_daemon() {
    use crate::v1::{
        ConfigApplication, Daemon, DaemonRequest, ReconcileStatus, RequestBody, WatchStatus,
    };

    for (code, target) in [
        (0, Daemon::Profile),
        (1, Daemon::Secrets),
        (2, Daemon::Wm),
        (3, Daemon::Launcher),
        (4, Daemon::Clipboard),
        (5, Daemon::Input),
        (6, Daemon::Snippets),
    ] {
        let request = [7, code, 0];
        let frame = RequestFrame::inspect(&request).unwrap();
        assert_eq!(frame.request().server(), target);
        assert!(matches!(
            frame.request(),
            RequestBody::Daemon { daemon, request: DaemonRequest::ConfigStatus } if *daemon == target
        ));
        let response = [35, code, 0, 0, 3, 2, 0];
        let BorrowedReply::ConfigStatus { daemon, status } =
            BorrowedReply::inspect(&response).unwrap()
        else {
            panic!("expected configuration status")
        };
        assert_eq!(daemon, target);
        assert_eq!(
            status.observation.reconciliation,
            ReconcileStatus::Unreadable
        );
        assert_eq!(status.observation.watch, WatchStatus::Unavailable);
        assert_eq!(status.application, ConfigApplication::Pending);
        assert!(status.converged().is_err());
        for end in 0..response.len() {
            assert!(BorrowedReply::inspect(&response[..end]).is_err());
        }
    }
    for invalid in [
        b"\x07\x00".as_slice(),
        &[7, 7, 0],
        &[7, 0, 1],
        &[8, 0, 0],
        &[7, 0, 0, 0],
    ] {
        assert!(RequestFrame::inspect(invalid).is_err());
    }
    for invalid in [
        [35, 7, 0, 0, 0, 0, 0],
        [35, 0, 0, 0, 4, 0, 0],
        [35, 0, 0, 0, 0, 5, 0],
        [35, 0, 0, 0, 0, 0, 5],
    ] {
        assert_eq!(
            BorrowedReply::inspect(&invalid).unwrap_err(),
            DecodeError::Malformed
        );
    }
}

#[test]
fn request_keys_queries_and_triggers() {
    let inspect = |bytes: &[u8]| RequestFrame::inspect(bytes).map(drop);
    for frame in [
        b"\x02\x01\x01!".as_slice(),
        b"\x03\0\0\0\0\x01\x01!",
        b"\x03\x01\x01!\0\0",
        b"\x03\x06\x01\x01!",
        b"\x06\x01\x01p\x01!",
        b"\x06\x02\x01p\x01!\0",
    ] {
        check(inspect, frame, b'\n');
    }
    for frame in [
        b"\0\0\x01p\x01!".as_slice(),
        b"\0\x01\x01p\x01!\0",
        b"\0\x02\x01p\x01!",
        b"\x03\0\x01!\0\0\0",
        b"\x03\x01\x01a\x01!\0",
        b"\x03\x02\0\x01\x01!",
    ] {
        check(inspect, frame, 255);
    }
    // ACL and lock decisions precede the vault's key-form decision.
    assert_eq!(inspect(b"\0\0\x01p\x02.."), Ok(()));
}

#[test]
fn reply_keys_devices_and_previews() {
    let inspect = |bytes: &[u8]| BorrowedReply::inspect(bytes).map(drop);
    check(inspect, b"\0\x01!\0\0", b'/');
    check(inspect, b"\x03\x01\x01!\0", b'/');
    check(inspect, b"\x1c\0\x01\x01!", 255);
    check(inspect, b"\x1d\x01\x01!\0\0", b'\n');
    check(inspect, b"\x1e\x01!\0\0", b'\n');
    check(inspect, b"\x1e\x01a\x01\x01!\0", 255);
    check(inspect, b"\x1f\x01\x01!\0", b'\n');
    assert_eq!(inspect(b"\0\0\0\x01\0"), Ok(()));
}

#[test]
fn event_identifiers_and_opaque_content() {
    let inspect = |bytes: &[u8]| BorrowedEvent::inspect(bytes).map(drop);
    let id = b"\x10\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".as_slice();
    for frame in [
        b"\x0d\x01\x01!".as_slice(),
        b"\x11\0\x01!\x01!",
        b"\x12\x01!\x01!\0",
        b"\x13\x01!\0",
        b"\x14\x01!\0",
        b"\x15\x01!",
        b"\x1f\x01!",
        b"\x21\x01!\x01\x01!",
    ] {
        check(inspect, frame, b'\n');
    }
    for frame in [
        [b"\x03".as_slice(), id, b"\x01!"].concat(),
        [b"\x06".as_slice(), id, b"\x01!"].concat(),
        [b"\x16".as_slice(), id, b"\x01!"].concat(),
        [b"\x19\0\x01p\0".as_slice(), id, b"\x01\x01!\0"].concat(),
        [b"\x1a\x01!\x01!".as_slice(), id].concat(),
        [b"\x1e\x01!".as_slice(), &[0; 33]].concat(),
        [b"\x25".as_slice(), id, b"\x01!\0\0\0"].concat(),
    ] {
        check(inspect, &frame, b'\n');
    }
    let audit = [b"\x19\0\x01p\x01\x01!".as_slice(), id, b"\0\0"].concat();
    check(inspect, &audit, b'/');
    let clipboard = [b"\x0e".as_slice(), id, b"\0\x01!", id].concat();
    check(inspect, &clipboard, 255);
    check(inspect, b"\x11\x01!\x01a\x01b", 255);
    check(inspect, b"\x1b\x01!\0\0", 255);
}
