//! A request as the hub carries it to the end that serves it, and the
//! reasons an end of open-sesame's refuses one.
//!
//! An end that asks is in session with the hub, not with the daemon that
//! serves its request. The serving daemon's session is with the hub too,
//! so what it knows of the asker is what the hub states: the principal the
//! hub admitted the asker as, and the asker's key. The hub is the one end
//! entitled to state them, because it is the one that admitted the asker;
//! a daemon believes them because they arrive on its session with the hub
//! and from nowhere else. Nothing an asker writes in its own request names
//! it.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, FixedBytes};
use rekindle_transport_ipc::v4::wire::failure::FailureCode;
use sesame_types::v1::exact::Classified;
use sesame_types::v1::{Daemon, DaemonId, Principal, Request};

/// Who asked, as the hub admitted it: the hub admits no end but a principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct Asker {
    #[cbor(n = 0)]
    principal: Principal,
    /// Its id: the hash of the static key its session authenticated.
    #[cbor(n = 1)]
    peer: FixedBytes<32>,
}

/// The daemon id of the end whose key id is `peer`.
///
/// An end's `DaemonId` is not a number it picks and states: it is made
/// from the key its session authenticated, so the id an end writes into a
/// message (the requester of a transition, the daemon an event is about)
/// is one the hub can hold it to, and two sessions under one key are one
/// daemon.
#[must_use]
pub fn daemon_id(peer: &[u8; 32]) -> DaemonId {
    let mut half = [0u8; 16];
    half.copy_from_slice(&peer[..16]);
    DaemonId::from_uuid(uuid::Builder::from_custom_bytes(half).into_uuid())
}

impl Asker {
    pub(super) const fn new(principal: Principal, peer: [u8; 32]) -> Self {
        Self {
            principal,
            peer: FixedBytes::new(peer),
        }
    }

    /// The hub, asking of its own accord.
    #[must_use]
    pub const fn hub(peer: [u8; 32]) -> Self {
        Self::new(Principal::Daemon(Daemon::Profile), peer)
    }

    #[must_use]
    pub const fn principal(&self) -> Principal {
        self.principal
    }

    /// The asker's daemon id ([`daemon_id`]).
    #[must_use]
    pub fn daemon_id(&self) -> DaemonId {
        daemon_id(self.peer.as_array())
    }
}

/// A request on its way from the hub to the daemon that serves it. The hub
/// carries a request it was asked as the bytes it inspected
/// (`Carried<&Inspected<Request>, &Asker>`), which encode as this type does.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct Carried<R = Request, A = Asker> {
    #[cbor(n = 0)]
    pub asker: A,
    #[cbor(n = 1)]
    pub request: R,
}

/// Only the fixed public session identity precedes the request.
impl<R: Classified, A> Classified for Carried<R, A> {
    fn is_sensitive(&self) -> bool {
        self.request.is_sensitive()
    }
}

impl<R, A: std::fmt::Debug> std::fmt::Debug for Carried<R, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Carried")
            .field("asker", &self.asker)
            .finish_non_exhaustive()
    }
}

/// Why an end of open-sesame's refuses a request it was given: the
/// application's own reasons, which a session carries to the asker as its
/// failure code and gives no meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The payload is not a request.
    Malformed,
    /// The request is not one this end serves.
    NotServed,
    /// The daemon that serves the request has no session with the hub.
    ServerAbsent,
    /// The asker is not one this request is answered for.
    Unauthorized,
    /// The end that serves the request could not answer it.
    Failed,
}

impl Refusal {
    const ALL: [Self; 5] = [
        Self::Malformed,
        Self::NotServed,
        Self::ServerAbsent,
        Self::Unauthorized,
        Self::Failed,
    ];

    /// The number the refusal is carried as.
    const fn number(self) -> u16 {
        match self {
            Self::Malformed => 1,
            Self::NotServed => 2,
            Self::ServerAbsent => 3,
            Self::Unauthorized => 4,
            Self::Failed => 5,
        }
    }

    /// The failure code a session carries the refusal as.
    #[must_use]
    pub const fn code(self) -> FailureCode {
        FailureCode::Application(self.number())
    }

    /// The refusal `code` carries, when it is one of open-sesame's.
    #[must_use]
    pub fn of(code: FailureCode) -> Option<Self> {
        let FailureCode::Application(number) = code else {
            return None;
        };
        Self::ALL
            .into_iter()
            .find(|refusal| refusal.number() == number)
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the request could not be read",
            Self::NotServed => "the request is not served by the end it reached",
            Self::ServerAbsent => "the daemon that serves the request is not connected",
            Self::Unauthorized => "the request is not answered for this caller",
            Self::Failed => "the request could not be answered",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_daemon_id_is_its_keys_and_another_keys_is_another() {
        let (one, other) = ([0x11; 32], [0x22; 32]);
        assert_eq!(daemon_id(&one), daemon_id(&one));
        assert_ne!(daemon_id(&one), daemon_id(&other));
        assert_eq!(
            Asker::new(Principal::User, one).daemon_id(),
            daemon_id(&one)
        );
        assert_eq!(
            Asker::hub(one).principal(),
            Principal::Daemon(Daemon::Profile)
        );
    }

    #[test]
    fn a_refusal_is_the_code_that_names_it_back() {
        for refusal in Refusal::ALL {
            assert_eq!(Refusal::of(refusal.code()), Some(refusal));
        }
    }

    #[test]
    fn a_code_of_the_transports_own_or_of_no_refusal_names_none() {
        assert_eq!(Refusal::of(FailureCode::Application(0)), None);
        assert_eq!(Refusal::of(FailureCode::Application(u16::MAX)), None);
        assert_eq!(Refusal::of(FailureCode::RequestUnanswered), None);
    }
}
