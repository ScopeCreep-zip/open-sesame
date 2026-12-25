//! Closed secret audit classes. Labels are for local diagnostics.

use serde::{Deserialize, Serialize};

/// Wire variants: 0 `Get`, 1 `Set`, 2 `Delete`, 3 `List`, 4 `Lock`,
/// 5 `FactorSubmit`, 6 `FactorUnlock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SecretAction {
    Get = 0,
    Set = 1,
    Delete = 2,
    List = 3,
    Lock = 4,
    FactorSubmit = 5,
    FactorUnlock = 6,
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

/// Wire variants: 0 `Success`, 1 `Locked`, 2 `ProfileNotActive`, 3 `AccessDenied`,
/// 4 `RateLimited`, 5 `NotFound`, 6 `InvalidKey`, 7 `Failed`, 8 `Empty`,
/// 9 `PolicyUnavailable`, 10 `RegulationUnavailable`, 11 `FactorNotTaken`,
/// 12 `KeyRejected`, 13 `CombinedKeyRejected`, 14 `AlreadyUnlocked`, 15 `Regulated`,
/// 16 `EnrollmentChanged`, 17 `AcceptedPartial`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SecretOutcome {
    Success = 0,
    Locked = 1,
    ProfileNotActive = 2,
    AccessDenied = 3,
    RateLimited = 4,
    NotFound = 5,
    InvalidKey = 6,
    Failed = 7,
    Empty = 8,
    PolicyUnavailable = 9,
    RegulationUnavailable = 10,
    FactorNotTaken = 11,
    KeyRejected = 12,
    CombinedKeyRejected = 13,
    AlreadyUnlocked = 14,
    Regulated = 15,
    EnrollmentChanged = 16,
    AcceptedPartial = 17,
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
    use crate::v1::{BorrowedEvent, DaemonId, Event, MessageStorage, TrustProfileName, exact};

    #[test]
    fn secret_audit_discriminants_match_the_positional_wire() {
        let actions = [
            (Action::Get, 0, "get"),
            (Action::Set, 1, "set"),
            (Action::Delete, 2, "delete"),
            (Action::List, 3, "list"),
            (Action::Lock, 4, "lock"),
            (Action::FactorSubmit, 5, "factor-submit"),
            (Action::FactorUnlock, 6, "factor-unlock"),
        ];
        let outcomes = [
            (Outcome::Success, 0, "success"),
            (Outcome::Locked, 1, "denied-locked"),
            (Outcome::ProfileNotActive, 2, "denied-profile-not-active"),
            (Outcome::AccessDenied, 3, "denied-acl"),
            (Outcome::RateLimited, 4, "rate-limited"),
            (Outcome::NotFound, 5, "not-found"),
            (Outcome::InvalidKey, 6, "denied-invalid-key"),
            (Outcome::Failed, 7, "failed"),
            (Outcome::Empty, 8, "empty"),
            (Outcome::PolicyUnavailable, 9, "denied-policy-unavailable"),
            (Outcome::RegulationUnavailable, 10, "regulation-unavailable"),
            (Outcome::FactorNotTaken, 11, "factor-not-taken"),
            (Outcome::KeyRejected, 12, "factor-verification-failed"),
            (Outcome::CombinedKeyRejected, 13, "combined-key-rejected"),
            (Outcome::AlreadyUnlocked, 14, "rejected-already-unlocked"),
            (Outcome::Regulated, 15, "refused-regulated"),
            (Outcome::EnrollmentChanged, 16, "enrollment-changed"),
            (Outcome::AcceptedPartial, 17, "accepted-partial"),
        ];
        for (action, operation, label) in actions {
            assert_eq!(action as u8, operation);
            assert_eq!(action.label(), label);
            for (outcome, code, expected) in outcomes {
                assert_eq!(outcome as u8, code);
                assert_eq!(outcome.label(), expected);
                let event = Event::SecretOperationAudit {
                    action,
                    profile: TrustProfileName::try_from("p").unwrap(),
                    key: None,
                    requester: DaemonId::from_uuid(uuid::Uuid::nil()),
                    requester_name: None,
                    outcome,
                };
                let mut bytes = vec![25, operation, 1, b'p', 0, 16];
                bytes.extend_from_slice(&[0; 17]);
                bytes.push(code);
                let MessageStorage::Public(body) = event.storage() else {
                    panic!("audit metadata must be public")
                };
                assert_eq!(exact::encode(&body).unwrap(), bytes);
                let wire = BorrowedEvent::inspect(&bytes).unwrap();
                assert!(matches!(
                    Event::try_from(&wire).unwrap(),
                    Event::SecretOperationAudit { action: a, outcome: o, .. }
                        if (a, o) == (action, outcome)
                ));
            }
        }
    }

    #[test]
    fn unknown_truncated_and_text_audit_fields_are_refused() {
        let mut frame = vec![25, 0, 1, b'p', 0, 16];
        frame.extend_from_slice(&[0; 18]);
        assert!(BorrowedEvent::inspect(&frame).is_ok());
        for end in 0..frame.len() {
            assert!(BorrowedEvent::inspect(&frame[..end]).is_err());
        }
        for (index, unknown) in [(1, 7), (23, 18)] {
            let mut invalid = frame.clone();
            invalid[index] = unknown;
            assert!(BorrowedEvent::inspect(&invalid).is_err());
            invalid.splice(index..=index, *b"\x07private");
            assert!(BorrowedEvent::inspect(&invalid).is_err());
        }
        frame.push(0);
        assert!(BorrowedEvent::inspect(&frame).is_err());
    }
}
