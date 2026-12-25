//! A request as the hub carries it to the end that serves it, and the
//! reasons an end of open-sesame's refuses one.
//!
//! An end that asks is in session with the hub, not with the daemon that
//! serves its request. The serving daemon's session is with the hub too,
//! so what it knows of the asker is what the hub states: the name the hub
//! admitted the asker under, and the asker's key. The hub is the one end
//! entitled to state them, because it is the one that admitted the asker;
//! a daemon believes them because they arrive on its session with the hub
//! and from nowhere else. Nothing an asker writes in its own request names
//! it.

use rekindle_transport_ipc::v4::wire::failure::FailureCode;
use serde::{Deserialize, Serialize};
use sesame_types::v1::{Daemon, DaemonId, Request};

/// Who asked, as the hub admitted it.
/// Wire keys: 0 name (registered principal identifier), 1 peer (32 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asker<N = String> {
    /// The name its key is registered under (`sesame_types::v1::Principal::name`):
    /// the hub admits no end under none.
    pub name: N,
    /// Its id: the hash of the static key its session authenticated.
    #[serde(deserialize_with = "sesame_types::v1::exact::fixed::tuple")]
    pub peer: [u8; 32],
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
    pub(super) fn registered(
        name: &str,
        peer: [u8; 32],
        reserve: impl FnOnce(&str) -> Result<String, std::collections::TryReserveError>,
    ) -> Result<Self, std::collections::TryReserveError> {
        Ok(Self {
            name: reserve(name)?,
            peer,
        })
    }

    /// The asker's daemon id ([`daemon_id`]).
    #[must_use]
    pub fn daemon_id(&self) -> DaemonId {
        daemon_id(&self.peer)
    }

    /// The hub, asking of its own accord.
    #[must_use]
    pub fn hub(peer: [u8; 32]) -> Self {
        Self {
            name: Daemon::Profile.name().to_owned(),
            peer,
        }
    }
}

/// A request on its way from the hub to the daemon that serves it.
/// Wire keys: 0 asker, 1 request (original admitted payload).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carried<R = Request, A = Asker> {
    pub asker: A,
    pub request: R,
}

// Only the fixed public session identity may precede a classified body.
impl<R: sesame_types::v1::exact::Payload> sesame_types::v1::exact::Payload for Carried<R, &Asker> {
    type Storage = R::Storage;
}

impl<R> TryFrom<&Carried<R, Asker<&str>>> for Asker {
    type Error = std::collections::TryReserveError;

    fn try_from(envelope: &Carried<R, Asker<&str>>) -> Result<Self, Self::Error> {
        Self::registered(
            envelope.asker.name,
            envelope.asker.peer,
            sesame_types::v1::own_text,
        )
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
    fn admitted_identity_outlives_the_borrowed_envelope() {
        let name = String::from(Daemon::Profile.name());
        let envelope = Carried {
            asker: Asker {
                name: name.as_str(),
                peer: [7; 32],
            },
            request: (),
        };
        let identity = Asker::try_from(&envelope).unwrap();
        assert_ne!(identity.name.as_ptr(), envelope.asker.name.as_ptr());
        drop(name);
        assert_eq!(identity, Asker::hub([7; 32]));
    }

    #[test]
    fn a_daemon_id_is_its_keys_and_another_keys_is_another() {
        let (one, other) = ([0x11; 32], [0x22; 32]);
        assert_eq!(daemon_id(&one), daemon_id(&one));
        assert_ne!(daemon_id(&one), daemon_id(&other));
        assert_eq!(
            Asker {
                name: "user".to_owned(),
                peer: one
            }
            .daemon_id(),
            daemon_id(&one)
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
