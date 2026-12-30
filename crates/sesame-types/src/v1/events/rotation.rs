//! The hub reports which principals kept their old keys. No native cause
//! or peer-provided display string enters the reply.

use super::Daemon;
use dcbor::deranged::RangedU8;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use std::fmt;

/// Every principal's bit: the six daemons with a client key, and the user.
const EVERY: u8 = 0x7f;

/// Nonempty set of principals, the integer of their bits. Bits 0–5 follow
/// `Daemon::ALL` excluding the hub (Secrets, Wm, Launcher, Clipboard, Input,
/// Snippets); bit 6 is the user. Additional bits require a new contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct Unrotated(RangedU8<1, EVERY>);

impl Unrotated {
    const USER: u8 = {
        let user = 1 << (Daemon::ALL.len() - 1);
        assert!(user | (user - 1) == EVERY, "one bit per principal");
        user
    };

    fn daemons() -> impl Iterator<Item = (Daemon, u8)> {
        Daemon::ALL
            .into_iter()
            .filter(|daemon| *daemon != Daemon::Profile)
            .enumerate()
            .map(|(index, daemon)| (daemon, 1 << index))
    }

    /// The principals of `bits`, each one of [`EVERY`]'s and at least one.
    fn of(bits: u8) -> Self {
        Self(RangedU8::new(bits).expect("a principal's bit is one of the declared seven"))
    }

    #[must_use]
    pub fn user() -> Self {
        Self::of(Self::USER)
    }

    /// The hub has no client key to rotate.
    #[must_use]
    pub fn daemon(target: Daemon) -> Option<Self> {
        Self::daemons().find_map(|(daemon, bit)| (daemon == target).then(|| Self::of(bit)))
    }

    #[must_use]
    pub fn union(self, other: Self) -> Self {
        Self::of(self.0.get() | other.0.get())
    }
}

impl fmt::Display for Unrotated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        for (name, bit) in Self::daemons()
            .map(|(daemon, bit)| (daemon.name(), bit))
            .chain([("user", Self::USER)])
        {
            if self.0.get() & bit != 0 {
                f.write_str(separator)?;
                f.write_str(name)?;
                separator = ", ";
            }
        }
        Ok(())
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, thiserror::Error,
)]
#[repr(u8)]
pub enum RotationFailure {
    #[error("a key rotation is between its phases; the next begins after its grace period")]
    #[cbor(n = 0)]
    InProgress,
    #[error("the keys of {principals} are not rotated; each keeps the key it has")]
    #[cbor(n = 1)]
    NotIssued {
        #[cbor(n = 0)]
        principals: Unrotated,
    },
    #[error("key rotation storage unavailable")]
    #[cbor(n = 2)]
    Storage,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector, wire_cases};

    #[test]
    fn rotation_reports_only_nonempty_known_principals() {
        assert_eq!(Unrotated::daemon(Daemon::Profile), None);
        let principals = Unrotated::user().union(Unrotated::daemon(Daemon::Wm).unwrap());
        assert_eq!(principals.to_string(), "sesame-daemon-wm, user");
        // The user's bit and the window manager's: 0x40 | 0x02.
        vector(&principals, &[0x18, 0x42]);
        vector(&Unrotated::daemon(Daemon::Secrets).unwrap(), &[0x01]);
        wire_cases(&[
            (&[0x00][..], RotationFailure::InProgress),
            (
                &[0x82, 0x01, 0xa1, 0x00, 0x18, 0x42],
                RotationFailure::NotIssued { principals },
            ),
            (&[0x02], RotationFailure::Storage),
        ]);
        // No principal, a bit no principal has, and a text in their place.
        refuses::<Unrotated>(&[0x00]);
        refuses::<Unrotated>(&[0x18, 0x80]);
        refuses::<RotationFailure>(&[0x82, 0x01, 0xa1, 0x00, 0x00]);
        refuses::<RotationFailure>(b"\x82\x01\xa1\x00\x67private");
        refuses::<RotationFailure>(&[0x82, 0x01, 0xa0]);
    }
}
