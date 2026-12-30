//! Closed secret audit classes. Labels are for local diagnostics.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum SecretAction {
    #[cbor(n = 0)]
    Get,
    #[cbor(n = 1)]
    Set,
    #[cbor(n = 2)]
    Delete,
    #[cbor(n = 3)]
    List,
    #[cbor(n = 4)]
    Lock,
    #[cbor(n = 5)]
    FactorSubmit,
    #[cbor(n = 6)]
    FactorUnlock,
}

impl SecretAction {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Set => "set",
            Self::Delete => "delete",
            Self::List => "list",
            Self::Lock => "lock",
            Self::FactorSubmit => "factor-submit",
            Self::FactorUnlock => "factor-unlock",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum SecretOutcome {
    #[cbor(n = 0)]
    Success,
    #[cbor(n = 1)]
    Locked,
    #[cbor(n = 2)]
    ProfileNotActive,
    #[cbor(n = 3)]
    AccessDenied,
    #[cbor(n = 4)]
    RateLimited,
    #[cbor(n = 5)]
    NotFound,
    #[cbor(n = 6)]
    InvalidKey,
    #[cbor(n = 7)]
    Failed,
    #[cbor(n = 8)]
    Empty,
    #[cbor(n = 9)]
    PolicyUnavailable,
    #[cbor(n = 10)]
    RegulationUnavailable,
    #[cbor(n = 11)]
    FactorNotTaken,
    #[cbor(n = 12)]
    KeyRejected,
    #[cbor(n = 13)]
    CombinedKeyRejected,
    #[cbor(n = 14)]
    AlreadyUnlocked,
    #[cbor(n = 15)]
    Regulated,
    #[cbor(n = 16)]
    EnrollmentChanged,
    #[cbor(n = 17)]
    AcceptedPartial,
}

impl SecretOutcome {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Locked => "denied-locked",
            Self::ProfileNotActive => "denied-profile-not-active",
            Self::AccessDenied => "denied-acl",
            Self::RateLimited => "rate-limited",
            Self::NotFound => "not-found",
            Self::InvalidKey => "denied-invalid-key",
            Self::Failed => "failed",
            Self::Empty => "empty",
            Self::PolicyUnavailable => "denied-policy-unavailable",
            Self::RegulationUnavailable => "regulation-unavailable",
            Self::FactorNotTaken => "factor-not-taken",
            Self::KeyRejected => "factor-verification-failed",
            Self::CombinedKeyRejected => "combined-key-rejected",
            Self::AlreadyUnlocked => "rejected-already-unlocked",
            Self::Regulated => "refused-regulated",
            Self::EnrollmentChanged => "enrollment-changed",
            Self::AcceptedPartial => "accepted-partial",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{SecretAction as Action, SecretOutcome as Outcome};
    use crate::v1::exact::test_seams::{refuses, wire_cases};

    #[test]
    fn each_secret_audit_class_has_its_number_and_its_label() {
        let actions = [
            ([0], Action::Get, "get"),
            ([1], Action::Set, "set"),
            ([2], Action::Delete, "delete"),
            ([3], Action::List, "list"),
            ([4], Action::Lock, "lock"),
            ([5], Action::FactorSubmit, "factor-submit"),
            ([6], Action::FactorUnlock, "factor-unlock"),
        ];
        let outcomes = [
            ([0], Outcome::Success, "success"),
            ([1], Outcome::Locked, "denied-locked"),
            ([2], Outcome::ProfileNotActive, "denied-profile-not-active"),
            ([3], Outcome::AccessDenied, "denied-acl"),
            ([4], Outcome::RateLimited, "rate-limited"),
            ([5], Outcome::NotFound, "not-found"),
            ([6], Outcome::InvalidKey, "denied-invalid-key"),
            ([7], Outcome::Failed, "failed"),
            ([8], Outcome::Empty, "empty"),
            ([9], Outcome::PolicyUnavailable, "denied-policy-unavailable"),
            (
                [10],
                Outcome::RegulationUnavailable,
                "regulation-unavailable",
            ),
            ([11], Outcome::FactorNotTaken, "factor-not-taken"),
            ([12], Outcome::KeyRejected, "factor-verification-failed"),
            ([13], Outcome::CombinedKeyRejected, "combined-key-rejected"),
            ([14], Outcome::AlreadyUnlocked, "rejected-already-unlocked"),
            ([15], Outcome::Regulated, "refused-regulated"),
            ([16], Outcome::EnrollmentChanged, "enrollment-changed"),
            ([17], Outcome::AcceptedPartial, "accepted-partial"),
        ];
        for (_, action, label) in actions {
            assert_eq!(action.label(), label);
        }
        for (_, outcome, label) in outcomes {
            assert_eq!(outcome.label(), label);
        }
        let actions: Vec<(&[u8], Action)> = actions
            .iter()
            .map(|(number, action, _)| (&number[..], *action))
            .collect();
        wire_cases(&actions);
        let outcomes: Vec<(&[u8], Outcome)> = outcomes
            .iter()
            .map(|(number, outcome, _)| (&number[..], *outcome))
            .collect();
        wire_cases(&outcomes);
        // A label in place of a number.
        refuses::<Action>(b"\x63get");
        refuses::<Outcome>(b"\x67success");
    }
}
