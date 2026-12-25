//! Public event reasons. A publisher cannot attach a native diagnostic.

use super::TransitionFailure;
use crate::v1::TransitionUncertainty;
use serde::{Deserialize, Serialize};

/// Wire variants: 0 `Rejected`, 1 `Uncertain` (0 `reason`), 2 `Storage`, 3 `Refused` (0 `failure`).
#[derive(Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ProfileFailure {
    Rejected = 0,
    Uncertain(TransitionUncertainty) = 1,
    Storage = 2,
    Refused(TransitionFailure) = 3,
}

impl std::fmt::Display for ProfileFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected => f.write_str("the secrets daemon rejected the transition"),
            Self::Uncertain(reason) => std::fmt::Display::fmt(reason, f),
            Self::Storage => f.write_str("transition storage unavailable"),
            Self::Refused(failure) => std::fmt::Display::fmt(failure, f),
        }
    }
}

/// Wire variant: 0 `Shutdown`. Session loss alone cannot announce a shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DaemonStop {
    Shutdown = 0,
}

/// Wire variants: 0 `Shutdown`, 1 `ConnectionLost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AgentDisconnect {
    Shutdown = 0,
    ConnectionLost = 1,
}

/// Wire variants: 0 `InsufficientAttestation`, 1 `Policy`, 2 `Declined`.
/// A timeout is a distinct event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AuthorizationDenial {
    InsufficientAttestation = 0,
    Policy = 1,
    Declined = 2,
}

/// Wire variant: 0 `DaemonRestarted`. Only a daemon holds a reissued service key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum KeyRevocation {
    DaemonRestarted = 0,
}

/// Wire variants: 0 `Expired`, 1 `Explicit`, 2 `HeartbeatLost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DelegationRevocation {
    Expired = 0,
    Explicit = 1,
    HeartbeatLost = 2,
}

/// Wire variants: 0 `PeerDisconnected`, 1 `LocallyClosed`, 2 `TrustRevoked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FederationTermination {
    PeerDisconnected = 0,
    LocallyClosed = 1,
    TrustRevoked = 2,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{AgentId, BorrowedEvent, DaemonId, Event, MessageStorage, ProfileId, exact};
    use uuid::Uuid;

    fn check(event: &Event, tag: u8, identities: usize, code: &[u8], unknown: u8) {
        let mut frame = vec![tag];
        for _ in 0..identities {
            frame.push(16);
            frame.extend_from_slice(&[1; 16]);
        }
        let prefix = frame.len();
        frame.extend_from_slice(code);
        let MessageStorage::Public(body) = event.storage() else {
            panic!("public reason requires no private storage")
        };
        assert_eq!(exact::encode(&body).unwrap(), frame);
        let admitted = BorrowedEvent::inspect(&frame).unwrap();
        let retained = Event::try_from(&admitted).unwrap();
        drop(admitted);
        let MessageStorage::Public(copy) = retained.storage() else {
            panic!("storage changed on acquisition")
        };
        assert_eq!(exact::encode(&copy).unwrap(), frame);
        for end in 0..frame.len() {
            assert!(BorrowedEvent::inspect(&frame[..end]).is_err());
        }
        frame.push(0);
        assert!(BorrowedEvent::inspect(&frame).is_err());
        for invalid in [&[unknown][..], b"\x07private", b"\x03\x04"] {
            frame.truncate(prefix);
            frame.extend_from_slice(invalid);
            assert!(BorrowedEvent::inspect(&frame).is_err());
        }
    }

    #[test]
    fn profile_announcements_keep_execution_distinct_from_refusal() {
        let target = ProfileId::from_uuid(Uuid::from_bytes([1; 16]));
        for tag in [10, 11] {
            for (reason, code) in [
                (ProfileFailure::Rejected, &b"\x00"[..]),
                (
                    ProfileFailure::Uncertain(TransitionUncertainty::Unanswered),
                    b"\x01\x00",
                ),
                (
                    ProfileFailure::Uncertain(TransitionUncertainty::NoTimeToConfirm),
                    b"\x01\x01",
                ),
                (
                    ProfileFailure::Uncertain(TransitionUncertainty::Unknown),
                    b"\x01\x02",
                ),
                (
                    ProfileFailure::Uncertain(TransitionUncertainty::Interrupted),
                    b"\x01\x03",
                ),
                (ProfileFailure::Storage, b"\x02"),
                (
                    ProfileFailure::Refused(TransitionFailure::Conflict),
                    b"\x03\x00",
                ),
                (
                    ProfileFailure::Refused(TransitionFailure::Unauthorized),
                    b"\x03\x01",
                ),
                (
                    ProfileFailure::Refused(TransitionFailure::InvalidIntent),
                    b"\x03\x02",
                ),
                (
                    ProfileFailure::Refused(TransitionFailure::PersistenceUnavailable),
                    b"\x03\x03",
                ),
            ] {
                let event = if tag == 10 {
                    Event::ProfileActivationFailed { target, reason }
                } else {
                    Event::ProfileDeactivationFailed { target, reason }
                };
                check(&event, tag, 1, code, 4);
            }
        }
    }

    #[test]
    fn lifecycle_reasons_are_closed_in_their_own_event() {
        let id = Uuid::from_bytes([1; 16]);
        let agent_id = AgentId::from_uuid(id);
        check(
            &Event::DaemonStopped {
                daemon_id: DaemonId::from_uuid(id),
                reason: DaemonStop::Shutdown,
            },
            29,
            1,
            &[0],
            1,
        );
        for (reason, code) in [
            (AgentDisconnect::Shutdown, 0),
            (AgentDisconnect::ConnectionLost, 1),
        ] {
            check(
                &Event::AgentDisconnected { agent_id, reason },
                35,
                1,
                &[code],
                2,
            );
        }
        for (reason, code) in [
            (AuthorizationDenial::InsufficientAttestation, 0),
            (AuthorizationDenial::Policy, 1),
            (AuthorizationDenial::Declined, 2),
        ] {
            check(
                &Event::AuthorizationDenied {
                    request_id: id,
                    reason,
                },
                39,
                1,
                &[code],
                3,
            );
        }
        for (reason, code) in [
            (DelegationRevocation::Expired, 0),
            (DelegationRevocation::Explicit, 1),
            (DelegationRevocation::HeartbeatLost, 2),
        ] {
            check(
                &Event::DelegationRevoked {
                    delegation_id: id,
                    revoker: agent_id,
                    reason,
                },
                41,
                2,
                &[code],
                3,
            );
        }
        for (reason, code) in [
            (FederationTermination::PeerDisconnected, 0),
            (FederationTermination::LocallyClosed, 1),
            (FederationTermination::TrustRevoked, 2),
        ] {
            check(
                &Event::FederationSessionTerminated {
                    session_id: id,
                    reason,
                },
                44,
                1,
                &[code],
                3,
            );
        }
    }
}
