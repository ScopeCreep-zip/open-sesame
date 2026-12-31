use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};
use std::fmt;

use super::exact::Positive;

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum EnrollmentFailure {
    #[cbor(n = 0)]
    Missing,
    #[cbor(n = 1)]
    Invalid,
    #[cbor(n = 2)]
    Unreadable,
    #[cbor(n = 3)]
    Changed,
    #[cbor(n = 4)]
    Unconfirmed,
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

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, CBORBoundedEncodable, CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum KeyringFailure {
    #[error("platform credential store unreachable")]
    #[cbor(n = 0)]
    StoreUnreachable,
    #[error("{0}")]
    #[cbor(n = 1)]
    Enrollment(EnrollmentFailure),
    #[error("platform keyring factor refused")]
    #[cbor(n = 2)]
    FactorRefused,
    #[error("platform keyring request timed out before submission")]
    #[cbor(n = 3)]
    TimedOut,
    #[error("factor submission storage unavailable")]
    #[cbor(n = 4)]
    StorageUnavailable,
    #[error("launcher at capacity")]
    #[cbor(n = 5)]
    AtCapacity,
    #[error("factor submission unconfirmed")]
    #[cbor(n = 6)]
    Unconfirmed,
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

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, CBORBoundedEncodable, CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum FactorFailure {
    #[error("{0}")]
    #[cbor(n = 0)]
    Enrollment(EnrollmentFailure),
    #[error("no authorization policy is applied, so no vault is unlocked")]
    #[cbor(n = 1)]
    PolicyUnavailable,
    #[error("unlock attempts are not regulated, so no factor is taken")]
    #[cbor(n = 2)]
    RegulationUnavailable,
    #[error("unlock attempts are refused for {seconds} more seconds after repeated failures")]
    #[cbor(n = 3)]
    Regulated {
        #[cbor(n = 0)]
        seconds: Positive,
    },
    #[error("factor {factor} is not enrolled")]
    #[cbor(n = 4)]
    NotEnrolled {
        #[cbor(n = 0)]
        factor: AuthFactorId,
    },
    #[error("protected memory unavailable; no attempt counted")]
    #[cbor(n = 5)]
    MemoryUnavailable,
    #[error("vault verification unavailable; no attempt counted")]
    #[cbor(n = 6)]
    VerificationUnavailable,
    #[error("the factor's key does not open the vault")]
    #[cbor(n = 7)]
    KeyRejected,
    #[error("the submitted factors do not open the vault")]
    #[cbor(n = 8)]
    CombinedKeyRejected,
    #[error("partial unlock expired; submit the factors again")]
    #[cbor(n = 9)]
    Expired,
    #[error("the partial unlock is no longer held")]
    #[cbor(n = 10)]
    Lost,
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
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum AuthFactorId {
    /// Password-based authentication (Argon2id KDF).
    #[cbor(n = 0)]
    Password,
    /// SSH agent key-based authentication (deterministic signature → KEK).
    #[cbor(n = 1)]
    SshAgent,
    /// The operating system's credential store holds a random KEK
    /// (`CredentialStore`): the Secret Service on Linux.
    #[cbor(n = 2)]
    PlatformKeyring,
    /// FIDO2/WebAuthn hardware token.
    #[cbor(n = 3)]
    Fido2,
    /// TPM 2.0 or vTPM sealed key.
    #[cbor(n = 4)]
    Tpm,
    /// Fingerprint biometric sensor.
    #[cbor(n = 5)]
    Fingerprint,
    /// `YubiKey` OTP or challenge-response.
    #[cbor(n = 6)]
    Yubikey,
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
#[derive(
    Debug, Clone, Default, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum AuthCombineMode {
    /// Master key is random; independently wrapped under each factor's KEK.
    /// ANY single enrolled factor can unlock alone.
    #[default]
    #[cbor(n = 0)]
    Any,
    /// Master key is derived from chaining ALL enrolled factors.
    /// Every enrolled factor must be provided at unlock time.
    #[cbor(n = 1)]
    All,
    /// Policy expression: some factors are always required, plus N additional
    /// from remaining enrolled factors. Key wrapping uses independent wraps
    /// (same as `Any`); policy enforcement is at the daemon level.
    #[cbor(n = 2)]
    Policy(AuthPolicy),
}

/// Policy expression for multi-factor unlock requirements.
///
/// Evaluated by sesame-daemon-secrets' partial unlock state machine at unlock time.
/// For `Policy` mode, the master key is independently wrapped under each
/// enrolled factor (same as `Any`), but sesame-daemon-secrets requires that ALL
/// `required` factors succeed plus `additional_required` from the remaining
/// enrolled factors before releasing the master key.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct AuthPolicy {
    /// Factors that must ALWAYS succeed for every unlock attempt.
    #[cbor(n = 0)]
    pub required: Vec<AuthFactorId>,
    /// How many ADDITIONAL enrolled factors (beyond `required`) must also succeed.
    #[cbor(n = 1)]
    pub additional_required: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector, wire_cases};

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
            assert_eq!(error.to_string(), description);
            vector(&error, &[number]);
            vector(&FactorFailure::Enrollment(error), &[0x82, 0, number]);
            vector(&KeyringFailure::Enrollment(error), &[0x82, 1, number]);
        }
        refuses::<EnrollmentFailure>(&[5]);
        refuses::<EnrollmentFailure>(b"\x67private");
        refuses::<FactorFailure>(&[0x82, 0, 5]);
        refuses::<KeyringFailure>(&[0x82, 1, 5]);
    }

    #[test]
    fn keyring_failures_reject_free_text_and_unknown_codes() {
        use KeyringFailure as K;
        wire_cases(&[
            (&[0], K::StoreUnreachable),
            (&[0x82, 1, 0], K::Enrollment(EnrollmentFailure::Missing)),
            (&[2], K::FactorRefused),
            (&[3], K::TimedOut),
            (&[4], K::StorageUnavailable),
            (&[5], K::AtCapacity),
            (&[6], K::Unconfirmed),
        ]);
        for wire in [b"\x67private".as_slice(), b"\x82\x02\x62io", b"\x01"] {
            refuses::<K>(wire);
        }
    }

    #[test]
    fn factor_refusals_preserve_the_duration_and_factor_without_free_text() {
        use FactorFailure as F;
        wire_cases(&[
            (&[0x82, 0, 0], F::Enrollment(EnrollmentFailure::Missing)),
            (&[1], F::PolicyUnavailable),
            (&[2], F::RegulationUnavailable),
            (
                &[0x82, 3, 0xa1, 0, 0x18, 128],
                F::Regulated {
                    seconds: Positive::new_static::<128>(),
                },
            ),
            (
                &[0x82, 4, 0xa1, 0, 1],
                F::NotEnrolled {
                    factor: AuthFactorId::SshAgent,
                },
            ),
            (&[5], F::MemoryUnavailable),
            (&[6], F::VerificationUnavailable),
            (&[7], F::KeyRejected),
            (&[8], F::CombinedKeyRejected),
            (&[9], F::Expired),
            (&[10], F::Lost),
        ]);
        // No refusal lasts no time, and no factor has number 7.
        refuses::<F>(&[0x82, 3, 0xa1, 0, 0]);
        refuses::<F>(&[0x82, 4, 0xa1, 0, 7]);
        assert_eq!(
            F::Regulated {
                seconds: Positive::new_static::<2>()
            }
            .to_string(),
            "unlock attempts are refused for 2 more seconds after repeated failures"
        );
    }

    #[test]
    fn a_policy_states_its_factors_by_number() {
        wire_cases(&[
            (&[0], AuthCombineMode::Any),
            (&[1], AuthCombineMode::All),
            (
                &[0x82, 2, 0xa2, 0, 0x82, 0, 6, 1, 1],
                AuthCombineMode::Policy(AuthPolicy {
                    required: vec![AuthFactorId::Password, AuthFactorId::Yubikey],
                    additional_required: 1,
                }),
            ),
        ]);
        refuses::<AuthCombineMode>(&[0x82, 2, 0xa1, 0, 0x80]);
    }
}
