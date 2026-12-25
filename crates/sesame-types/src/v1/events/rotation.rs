//! The hub reports which principals kept their old keys. No native cause
//! or peer-provided display string enters the reply.

use super::Daemon;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Nonempty set of principals. Bits 0–5 follow `Daemon::ALL` excluding
/// the hub (Secrets, Wm, Launcher, Clipboard, Input, Snippets); bit 6 is
/// the user. Additional bits require a new contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Unrotated(u8);

impl Unrotated {
    const USER: u8 = 1 << (Daemon::ALL.len() - 1);

    fn daemons() -> impl Iterator<Item = (Daemon, u8)> {
        Daemon::ALL
            .into_iter()
            .filter(|daemon| *daemon != Daemon::Profile)
            .enumerate()
            .map(|(index, daemon)| (daemon, 1 << index))
    }

    #[must_use]
    pub const fn user() -> Self {
        Self(Self::USER)
    }

    /// The hub has no client key to rotate.
    #[must_use]
    pub fn daemon(target: Daemon) -> Option<Self> {
        Self::daemons().find_map(|(daemon, bit)| (daemon == target).then_some(Self(bit)))
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl TryFrom<u8> for Unrotated {
    type Error = &'static str;

    fn try_from(bits: u8) -> Result<Self, Self::Error> {
        if bits == 0 || bits & !(Self::USER | (Self::USER - 1)) != 0 {
            return Err("invalid rotation principals");
        }
        Ok(Self(bits))
    }
}

impl From<Unrotated> for u8 {
    fn from(value: Unrotated) -> Self {
        value.0
    }
}

impl fmt::Display for Unrotated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        for (name, bit) in Self::daemons()
            .map(|(daemon, bit)| (daemon.name(), bit))
            .chain([("user", Self::USER)])
        {
            if self.0 & bit != 0 {
                f.write_str(separator)?;
                f.write_str(name)?;
                separator = ", ";
            }
        }
        Ok(())
    }
}

/// Wire variants: 0 `InProgress`, 1 `NotIssued` (0 `principals`), 2 `Storage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(deny_unknown_fields)]
#[repr(u8)]
pub enum RotationFailure {
    #[error("a key rotation is between its phases; the next begins after its grace period")]
    InProgress = 0,
    #[error("the keys of {principals} are not rotated; each keeps the key it has")]
    NotIssued { principals: Unrotated } = 1,
    #[error("key rotation storage unavailable")]
    Storage = 2,
}

#[test]
fn rotation_reports_only_nonempty_known_principals() {
    use super::super::{BorrowedReply, MessageStorage, Reply, exact};

    assert_eq!(Unrotated::daemon(Daemon::Profile), None);
    let principals = Unrotated::user().union(Unrotated::daemon(Daemon::Wm).unwrap());
    assert_eq!(principals.to_string(), "sesame-daemon-wm, user");
    for (error, bytes) in [
        (None, b"\x22\0".as_slice()),
        (Some(RotationFailure::InProgress), b"\x22\x01\0"),
        (
            Some(RotationFailure::NotIssued { principals }),
            b"\x22\x01\x01\x42",
        ),
        (Some(RotationFailure::Storage), b"\x22\x01\x02"),
    ] {
        let reply = Reply::KeyRotation { error };
        let MessageStorage::Public(body) = reply.storage() else {
            panic!("rotation status is public")
        };
        assert_eq!(exact::encode(&body).unwrap(), bytes);
        let BorrowedReply::KeyRotation { error: actual } = BorrowedReply::inspect(bytes).unwrap()
        else {
            panic!("wrong response")
        };
        assert_eq!(actual, error);
    }
    for bytes in [
        b"\x22\x01\x01\0".as_slice(),
        b"\x22\x01\x01\x80",
        b"\x22\x01\x03",
        b"\x22\x01\x07private",
    ] {
        assert_eq!(
            BorrowedReply::inspect(bytes).unwrap_err(),
            exact::DecodeError::Malformed
        );
    }
}
