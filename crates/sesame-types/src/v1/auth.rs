use serde::{Deserialize, Serialize};
use std::fmt;

/// Wire variants: 0 `Missing`, 1 `Invalid`, 2 `Unreadable`, 3 `Changed`, 4 `Unconfirmed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EnrollmentFailure {
    Missing = 0,
    Invalid = 1,
    Unreadable = 2,
    Changed = 3,
    Unconfirmed = 4,
}

impl EnrollmentFailure {
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Missing => "vault metadata does not exist",
            Self::Invalid => "corrupt vault metadata or unsupported version",
            Self::Unreadable => "vault enrollment is not read",
            Self::Changed => "vault enrollment changed; submit the factors again",
            Self::Unconfirmed => {
                "vault enrollment could not be confirmed; submit the factors again"
            }
        }
    }
}

impl fmt::Display for EnrollmentFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.description())
    }
}

/// Wire variants: 0 `StoreUnreachable`, 1 `Enrollment` (0 `failure`), 2 `FactorRefused`,
/// 3 `TimedOut`, 4 `StorageUnavailable`, 5 `AtCapacity`, 6 `Unconfirmed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum KeyringFailure {
    #[error("platform credential store unreachable")]
    StoreUnreachable = 0,
    #[error("{0}")]
    Enrollment(EnrollmentFailure) = 1,
    #[error("platform keyring factor refused")]
    FactorRefused = 2,
    #[error("platform keyring request timed out before submission")]
    TimedOut = 3,
    #[error("factor submission storage unavailable")]
    StorageUnavailable = 4,
    #[error("launcher at capacity")]
    AtCapacity = 5,
    #[error("factor submission unconfirmed")]
    Unconfirmed = 6,
}

impl KeyringFailure {
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Self::StoreUnreachable => "store-unreachable",
            Self::Enrollment(_) => "enrollment",
            Self::FactorRefused => "factor-refused",
            Self::TimedOut => "timed-out",
            Self::StorageUnavailable => "storage-unavailable",
            Self::AtCapacity => "at-capacity",
            Self::Unconfirmed => "submission-unconfirmed",
        }
    }
}

/// Wire variants: 0 `Enrollment` (0 `failure`), 1 `PolicyUnavailable`, 2 `RegulationUnavailable`,
/// 3 `Regulated` (0 `seconds`), 4 `NotEnrolled` (0 `factor`), 5 `MemoryUnavailable`,
/// 6 `VerificationUnavailable`, 7 `KeyRejected`, 8 `CombinedKeyRejected`, 9 `Expired`, 10 `Lost`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum FactorFailure {
    #[error("{0}")]
    Enrollment(EnrollmentFailure) = 0,
    #[error("no authorization policy is applied, so no vault is unlocked")]
    PolicyUnavailable = 1,
    #[error("unlock attempts are not regulated, so no factor is taken")]
    RegulationUnavailable = 2,
    #[error("unlock attempts are refused for {seconds} more seconds after repeated failures")]
    Regulated { seconds: std::num::NonZeroU64 } = 3,
    #[error("factor {factor} is not enrolled")]
    NotEnrolled { factor: AuthFactorId } = 4,
    #[error("protected memory unavailable; no attempt counted")]
    MemoryUnavailable = 5,
    #[error("vault verification unavailable; no attempt counted")]
    VerificationUnavailable = 6,
    #[error("the factor's key does not open the vault")]
    KeyRejected = 7,
    #[error("the submitted factors do not open the vault")]
    CombinedKeyRejected = 8,
    #[error("partial unlock expired; submit the factors again")]
    Expired = 9,
    #[error("the partial unlock is no longer held")]
    Lost = 10,
}

// ============================================================================
// Multi-Factor Auth Policy Types
// ============================================================================

/// Identifies an authentication factor type.
///
/// Each variant corresponds to a pluggable `VaultAuthBackend` implementation.
/// Future backends (FIDO2, `YubiKey`, TPM, biometrics) are defined here
/// to allow forward-compatible policy configuration before their backends
/// are implemented.
/// Wire variants: 0 `Password`, 1 `SshAgent`, 2 `PlatformKeyring`, 3 `Fido2`,
/// 4 `Tpm`, 5 `Fingerprint`, 6 `Yubikey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum AuthFactorId {
    /// Password-based authentication (Argon2id KDF).
    Password = 0,
    /// SSH agent key-based authentication (deterministic signature → KEK).
    SshAgent = 1,
    /// The operating system's credential store holds a random KEK
    /// (`CredentialStore`): the Secret Service on Linux.
    PlatformKeyring = 2,
    /// FIDO2/WebAuthn hardware token.
    Fido2 = 3,
    /// TPM 2.0 or vTPM sealed key.
    Tpm = 4,
    /// Fingerprint biometric sensor.
    Fingerprint = 5,
    /// `YubiKey` OTP or challenge-response.
    Yubikey = 6,
}

configuration_names!(AuthFactorId {
    Password => "password",
    SshAgent => "ssh-agent",
    PlatformKeyring => "platform-keyring",
    Fido2 => "fido2",
    Tpm => "tpm",
    Fingerprint => "fingerprint",
    Yubikey => "yubikey",
});

impl fmt::Display for AuthFactorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How multiple authentication factors combine to produce the master key.
///
/// Determines both the key wrapping scheme at init time and the unlock
/// policy evaluation at unlock time.
/// Wire variants: 0 `Any`, 1 `All`, 2 `Policy` (0 `policy`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum AuthCombineMode {
    /// Master key is random; independently wrapped under each factor's KEK.
    /// ANY single enrolled factor can unlock alone.
    #[default]
    Any = 0,
    /// Master key is derived from chaining ALL enrolled factors.
    /// Every enrolled factor must be provided at unlock time.
    All = 1,
    /// Policy expression: some factors are always required, plus N additional
    /// from remaining enrolled factors. Key wrapping uses independent wraps
    /// (same as `Any`); policy enforcement is at the daemon level.
    Policy(AuthPolicy) = 2,
}

/// Policy expression for multi-factor unlock requirements.
///
/// Evaluated by sesame-daemon-secrets' partial unlock state machine at unlock time.
/// For `Policy` mode, the master key is independently wrapped under each
/// enrolled factor (same as `Any`), but sesame-daemon-secrets requires that ALL
/// `required` factors succeed plus `additional_required` from the remaining
/// enrolled factors before releasing the master key.
/// Wire keys: 0 `required`, 1 `additional_required`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthPolicy {
    /// Factors that must ALWAYS succeed for every unlock attempt.
    pub required: Vec<AuthFactorId>,
    /// How many ADDITIONAL enrolled factors (beyond `required`) must also succeed.
    pub additional_required: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{BorrowedReply, MessageStorage, Reply, TrustProfileName, exact};

    fn check(reply: &Reply, bytes: &[u8]) {
        let MessageStorage::Public(body) = reply.storage() else {
            panic!("expected a public refusal")
        };
        assert_eq!(exact::encode(&body).unwrap(), bytes);
        let wire = BorrowedReply::inspect(bytes).unwrap();
        let retained = wire
            .protect::<std::collections::TryReserveError>(
                |_| panic!("unexpected secret"),
                |_| panic!("unexpected preview"),
            )
            .unwrap();
        drop(wire);
        let MessageStorage::Public(body) = retained.storage() else {
            panic!("retention changed storage")
        };
        assert_eq!(exact::encode(&body).unwrap(), bytes);
        for end in 0..bytes.len() {
            assert!(BorrowedReply::inspect(&bytes[..end]).is_err());
        }
    }

    #[test]
    fn enrollment_has_one_code_in_queries_and_submissions() {
        for (number, error, description) in [
            (
                0,
                EnrollmentFailure::Missing,
                "vault metadata does not exist",
            ),
            (
                1,
                EnrollmentFailure::Invalid,
                "corrupt vault metadata or unsupported version",
            ),
            (
                2,
                EnrollmentFailure::Unreadable,
                "vault enrollment is not read",
            ),
            (
                3,
                EnrollmentFailure::Changed,
                "vault enrollment changed; submit the factors again",
            ),
            (
                4,
                EnrollmentFailure::Unconfirmed,
                "vault enrollment could not be confirmed; submit the factors again",
            ),
        ] {
            assert_eq!(error.description(), description);
            check(
                &Reply::VaultAuthFailed {
                    profile: TrustProfileName::try_from("p").unwrap(),
                    error,
                },
                &[13, 1, b'p', number],
            );
            check_factor(FactorFailure::Enrollment(error), &[0, number]);
            check_keyring(KeyringFailure::Enrollment(error), &[1, number]);
        }
        for refused in [
            b"\x0d\x01p\x05".as_slice(),
            b"\x0d\x01p\x07private",
            b"\x0d\x01p\x00private",
            b"\x0b\x00\x00\x00\x00\x01p\x01\x00\x05",
            b"\x0b\x00\x00\x00\x00\x01p\x01\x03\x00",
            b"\x0b\x00\x00\x00\x00\x01p\x01\x04\x07",
            b"\x0b\x00\x00\x00\x00\x01p\x01\x0b",
            b"\x0b\x00\x00\x00\x00\x01p\x01\x07private",
        ] {
            assert!(BorrowedReply::inspect(refused).is_err());
        }
    }

    fn check_keyring(reason: KeyringFailure, code: &[u8]) {
        let reply = Reply::KeyringUnlockFailed {
            profile: TrustProfileName::try_from("p").unwrap(),
            reason,
        };
        check(&reply, &[&[24, 1, b'p'][..], code].concat());
    }

    #[test]
    fn keyring_failures_reject_free_text_and_unknown_codes() {
        use KeyringFailure as K;
        for (code, reason) in [
            (0, K::StoreUnreachable),
            (2, K::FactorRefused),
            (3, K::TimedOut),
            (4, K::StorageUnavailable),
            (5, K::AtCapacity),
            (6, K::Unconfirmed),
        ] {
            check_keyring(reason, &[code]);
        }
        for input in [
            b"\x18\x01p\x07".as_slice(),
            b"\x18\x01p\x01\x05",
            b"\x18\x01p\x07private",
            b"\x18\x01p\x02io",
        ] {
            assert!(BorrowedReply::inspect(input).is_err());
        }
    }

    fn check_factor(error: FactorFailure, code: &[u8]) {
        let reply = Reply::Factor {
            accepted: false,
            unlock_complete: false,
            remaining_factors: vec![],
            remaining_additional: 0,
            profile: TrustProfileName::try_from("p").unwrap(),
            error: Some(error),
        };
        check(&reply, &[&[11, 0, 0, 0, 0, 1, b'p', 1][..], code].concat());
    }

    #[test]
    fn factor_refusals_preserve_the_duration_and_factor_without_free_text() {
        use FactorFailure as F;
        for (failure, bytes) in [
            (F::PolicyUnavailable, &[1][..]),
            (F::RegulationUnavailable, &[2]),
            (
                F::Regulated {
                    seconds: 128_u64.try_into().unwrap(),
                },
                &[3, 128, 1],
            ),
            (
                F::NotEnrolled {
                    factor: AuthFactorId::SshAgent,
                },
                &[4, 1],
            ),
            (F::MemoryUnavailable, &[5]),
            (F::VerificationUnavailable, &[6]),
            (F::KeyRejected, &[7]),
            (F::CombinedKeyRejected, &[8]),
            (F::Expired, &[9]),
            (F::Lost, &[10]),
        ] {
            check_factor(failure, bytes);
        }
    }
}
