//! Public event reasons. A publisher cannot attach a native diagnostic.

use super::TransitionFailure;
use crate::v1::TransitionUncertainty;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

#[derive(Debug, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ProfileFailure {
    #[cbor(n = 0)]
    Rejected,
    #[cbor(n = 1)]
    Uncertain(TransitionUncertainty),
    #[cbor(n = 2)]
    Storage,
    #[cbor(n = 3)]
    Refused(TransitionFailure),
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

/// Session loss alone cannot announce a shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum DaemonStop {
    #[cbor(n = 0)]
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum AgentDisconnect {
    #[cbor(n = 0)]
    Shutdown,
    #[cbor(n = 1)]
    ConnectionLost,
}

/// A timeout is a distinct event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum AuthorizationDenial {
    #[cbor(n = 0)]
    InsufficientAttestation,
    #[cbor(n = 1)]
    Policy,
    #[cbor(n = 2)]
    Declined,
}

/// Only a daemon holds a reissued service key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum KeyRevocation {
    #[cbor(n = 0)]
    DaemonRestarted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum DelegationRevocation {
    #[cbor(n = 0)]
    Expired,
    #[cbor(n = 1)]
    Explicit,
    #[cbor(n = 2)]
    HeartbeatLost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum FederationTermination {
    #[cbor(n = 0)]
    PeerDisconnected,
    #[cbor(n = 1)]
    LocallyClosed,
    #[cbor(n = 2)]
    TrustRevoked,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector, wire_cases};

    #[test]
    fn a_profile_failure_keeps_execution_distinct_from_refusal() {
        use ProfileFailure as F;
        wire_cases(&[
            (&[0x00][..], F::Rejected),
            (
                &[0x82, 0x01, 0x00],
                F::Uncertain(TransitionUncertainty::Unanswered),
            ),
            (&[0x02], F::Storage),
            (&[0x82, 0x03, 0x00], F::Refused(TransitionFailure::Conflict)),
        ]);
        // Each reason a variant carries, by its own number.
        for (code, reason) in [
            (1, TransitionUncertainty::NoTimeToConfirm),
            (2, TransitionUncertainty::Unknown),
            (3, TransitionUncertainty::Interrupted),
        ] {
            vector(&F::Uncertain(reason), &[0x82, 0x01, code]);
        }
        for (code, failure) in [
            (1, TransitionFailure::Unauthorized),
            (2, TransitionFailure::InvalidIntent),
            (3, TransitionFailure::PersistenceUnavailable),
        ] {
            vector(&F::Refused(failure), &[0x82, 0x03, code]);
        }
        // A reason no variant carries, a reason on a variant without one, a
        // variant without its reason, and a text in a reason's place.
        refuses::<F>(&[0x82, 0x01, 0x04]);
        refuses::<F>(&[0x82, 0x03, 0x04]);
        refuses::<F>(&[0x82, 0x00, 0x00]);
        refuses::<F>(&[0x01]);
        refuses::<F>(b"\x82\x01\x67private");
    }

    #[test]
    fn lifecycle_reasons_are_closed() {
        wire_cases(&[(&[0x00][..], DaemonStop::Shutdown)]);
        wire_cases(&[
            (&[0x00][..], AgentDisconnect::Shutdown),
            (&[0x01], AgentDisconnect::ConnectionLost),
        ]);
        wire_cases(&[
            (&[0x00][..], AuthorizationDenial::InsufficientAttestation),
            (&[0x01], AuthorizationDenial::Policy),
            (&[0x02], AuthorizationDenial::Declined),
        ]);
        wire_cases(&[(&[0x00][..], KeyRevocation::DaemonRestarted)]);
        wire_cases(&[
            (&[0x00][..], DelegationRevocation::Expired),
            (&[0x01], DelegationRevocation::Explicit),
            (&[0x02], DelegationRevocation::HeartbeatLost),
        ]);
        wire_cases(&[
            (&[0x00][..], FederationTermination::PeerDisconnected),
            (&[0x01], FederationTermination::LocallyClosed),
            (&[0x02], FederationTermination::TrustRevoked),
        ]);
        refuses::<DaemonStop>(b"\x67private");
    }
}
