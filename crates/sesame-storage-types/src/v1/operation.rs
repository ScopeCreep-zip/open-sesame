//! Shared durable operation states and transition vocabulary.
//!
//! One definition of operation state and its legal transitions, used
//! by the helper journal (enforced on append and fold), the wire
//! protocol (carried directly), and the client (validates every
//! observed transition, per Sparkle `SPUInstallerMessageTypeIsLegal`).

use std::fmt;

use serde::{Deserialize, Serialize};

/// A storage operation step, independent of the backend and its native arguments.
/// Wire variants: 0 `Inspect`, 1 `DerivePlan`, 2 `PlanActions`, 3 `InspectCondition`,
/// 4 `ApplyAction`, 5 `VerifyFinal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Step {
    Inspect = 0,
    DerivePlan = 1,
    PlanActions = 2,
    InspectCondition = 3,
    ApplyAction = 4,
    VerifyFinal = 5,
}

impl Step {
    /// Public label shared by progress, backend conformance and coordinator errors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Inspect => "inspection",
            Self::DerivePlan => "plan derivation",
            Self::PlanActions => "action materialization",
            Self::InspectCondition => "condition inspection",
            Self::ApplyAction => "action execution",
            Self::VerifyFinal => "verification",
        }
    }
}

/// Longest accepted action identifier.
pub const MAX_ACTION_ID_LENGTH: usize = 128;

/// Stable identifier of one action within an operation's intent.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ActionId(String);

impl TryFrom<&Self> for ActionId {
    type Error = std::collections::TryReserveError;

    fn try_from(id: &Self) -> Result<Self, Self::Error> {
        sesame_types::v1::own_text(id.as_str()).map(Self)
    }
}

/// Why an action identifier was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ActionIdError {
    #[error("action identifier is empty")]
    Empty,
    #[error("action identifier exceeds {MAX_ACTION_ID_LENGTH} bytes")]
    TooLong,
    #[error("action identifier contains a character outside [A-Za-z0-9._-]")]
    Character,
}

impl ActionId {
    /// # Errors
    ///
    /// Rejects empty, overlong, or non-`[A-Za-z0-9._-]` identifiers.
    pub fn new(value: impl Into<String>) -> Result<Self, ActionIdError> {
        let value = value.into();
        if value.is_empty() {
            return Err(ActionIdError::Empty);
        }
        if value.len() > MAX_ACTION_ID_LENGTH {
            return Err(ActionIdError::TooLong);
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(ActionIdError::Character);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ActionId {
    type Error = ActionIdError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ActionId> for String {
    fn from(value: ActionId) -> Self {
        value.0
    }
}

impl fmt::Display for ActionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Wire variants: 0 plan consumption, 1 verification, 2 unmet postconditions,
/// 3 manual intervention, 4 application, 5 fresh authorization,
/// 6 indeterminate, 7 inspection, 8 changed precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum OperationFailure {
    PlanConsumption = 0,
    Verification = 1,
    PostconditionsUnmet = 2,
    ManualIntervention = 3,
    Application = 4,
    FreshAuthorization = 5,
    Indeterminate = 6,
    Inspection = 7,
    PreconditionChanged = 8,
}

/// Durable state of one operation.
/// Wire variants: 0 `Established`, 1 `PendingAuthorization` (0 `action_id`),
/// 2 `Recovering` (0 `action_id`), 3 `RecoveryRequired` (0 `reason`),
/// 4 `Completed`, 5 `Failed` (0 `reason`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum OperationState {
    /// Complete intent is durable; actions may be executing.
    Established = 0,
    /// Recovery paused before `action_id` until an authenticated
    /// client supplies fresh authorization.
    PendingAuthorization { action_id: ActionId } = 1,
    /// Fresh authorization was validated; `action_id` is executing.
    Recovering { action_id: ActionId } = 2,
    /// Execution stopped in a state that needs recovery.
    RecoveryRequired { reason: OperationFailure } = 3,
    /// Every postcondition and final verification holds.
    Completed = 4,
    /// The operation failed with verified postconditions.
    Failed { reason: OperationFailure } = 5,
}

impl TryFrom<&Self> for OperationState {
    type Error = std::collections::TryReserveError;

    fn try_from(state: &Self) -> Result<Self, Self::Error> {
        Ok(match state {
            Self::Established => Self::Established,
            Self::Completed => Self::Completed,
            Self::PendingAuthorization { action_id } => Self::PendingAuthorization {
                action_id: ActionId::try_from(action_id)?,
            },
            Self::Recovering { action_id } => Self::Recovering {
                action_id: ActionId::try_from(action_id)?,
            },
            Self::RecoveryRequired { reason } => Self::RecoveryRequired { reason: *reason },
            Self::Failed { reason } => Self::Failed { reason: *reason },
        })
    }
}

impl OperationState {
    /// Stable state name without action identifiers or retained failure details.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Established => "established",
            Self::PendingAuthorization { .. } => "pending-authorization",
            Self::Recovering { .. } => "recovering",
            Self::RecoveryRequired { .. } => "recovery-required",
            Self::Completed => "completed",
            Self::Failed { .. } => "failed",
        }
    }

    /// Whether the operation still needs recovery or authorization.
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        match self {
            Self::Established
            | Self::PendingAuthorization { .. }
            | Self::Recovering { .. }
            | Self::RecoveryRequired { .. } => true,
            Self::Completed | Self::Failed { .. } => false,
        }
    }

    /// Whether no further transition is legal.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        !self.is_incomplete()
    }
}

/// Durable status of one operation as reported by the helper.
/// Wire keys: 0 `operation_id`, 1 `state`, 2 `pending_interruption`, 3 `authorization`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationStatus {
    pub operation_id: super::plan::OperationId,
    pub state: OperationState,
    /// Interruption owed by deferred actions already recorded.
    pub pending_interruption: super::plan::InterruptionRequirement,
    /// Authorization class the paused action needs, derived by the
    /// helper from its persisted effect. `None` unless `state` is
    /// `PendingAuthorization`. The client obtains evidence for exactly
    /// this class; it never selects one.
    pub authorization: super::plan::AuthorizationRequirement,
}

/// Whether an operation may move from `from` to `to`.
///
/// `None` as `from` denotes an operation with no durable record; the
/// only legal first state is `Established`. Transitions between
/// authorization-bound states require the same action identifier.
/// Reasons carried by `RecoveryRequired` and `Failed` do not affect
/// legality.
#[must_use]
pub fn legal_transition(from: Option<&OperationState>, to: &OperationState) -> bool {
    use OperationState as S;
    match (from, to) {
        (None, S::Established)
        | (
            Some(S::Established),
            S::PendingAuthorization { .. }
            | S::RecoveryRequired { .. }
            | S::Completed
            | S::Failed { .. },
        )
        | (
            Some(S::RecoveryRequired { .. }),
            S::PendingAuthorization { .. } | S::Completed | S::Failed { .. },
        )
        | (
            Some(S::Recovering { .. }),
            S::RecoveryRequired { .. } | S::Completed | S::Failed { .. },
        ) => true,

        (Some(S::PendingAuthorization { action_id: from }), S::Recovering { action_id: to })
        | (Some(S::Recovering { action_id: from }), S::PendingAuthorization { action_id: to }) => {
            from == to
        }

        (None | Some(S::Completed | S::Failed { .. }), _)
        | (Some(S::Established), S::Established | S::Recovering { .. })
        | (
            Some(S::RecoveryRequired { .. }),
            S::Established | S::Recovering { .. } | S::RecoveryRequired { .. },
        )
        | (
            Some(S::PendingAuthorization { .. }),
            S::Established
            | S::PendingAuthorization { .. }
            | S::RecoveryRequired { .. }
            | S::Completed
            | S::Failed { .. },
        )
        | (Some(S::Recovering { .. }), S::Established | S::Recovering { .. }) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(id: &str) -> ActionId {
        ActionId::new(id).unwrap()
    }

    fn every_state() -> Vec<OperationState> {
        vec![
            OperationState::Established,
            OperationState::PendingAuthorization { action_id: a("x") },
            OperationState::Recovering { action_id: a("x") },
            OperationState::RecoveryRequired {
                reason: OperationFailure::Indeterminate,
            },
            OperationState::Completed,
            OperationState::Failed {
                reason: OperationFailure::Application,
            },
        ]
    }

    /// Exact legal set over the six state kinds with a shared action id.
    const LEGAL: [(usize, usize); 12] = [
        (0, 1),
        (0, 3),
        (0, 4),
        (0, 5),
        (3, 1),
        (3, 4),
        (3, 5),
        (1, 2),
        (2, 1),
        (2, 3),
        (2, 4),
        (2, 5),
    ];

    #[test]
    fn retained_states_own_every_identifier_and_reason() {
        fn text(state: &OperationState) -> Option<&str> {
            match state {
                OperationState::Established
                | OperationState::Completed
                | OperationState::RecoveryRequired { .. }
                | OperationState::Failed { .. } => None,
                OperationState::PendingAuthorization { action_id }
                | OperationState::Recovering { action_id } => Some(action_id.as_str()),
            }
        }
        for state in every_state() {
            let retained = OperationState::try_from(&state).unwrap();
            assert_eq!(retained, state);
            if let Some(original) = text(&state) {
                assert_ne!(text(&retained).unwrap().as_ptr(), original.as_ptr());
            }
        }
    }

    #[test]
    fn both_failure_states_refuse_narratives_and_unknown_classes() {
        use sesame_types::v1::{archive, exact};
        for (code, class) in [
            (0, OperationFailure::PlanConsumption),
            (1, OperationFailure::Verification),
            (2, OperationFailure::PostconditionsUnmet),
            (3, OperationFailure::ManualIntervention),
            (4, OperationFailure::Application),
            (5, OperationFailure::FreshAuthorization),
            (6, OperationFailure::Indeterminate),
            (7, OperationFailure::Inspection),
            (8, OperationFailure::PreconditionChanged),
        ] {
            assert_eq!(class as u8, code);
            assert_eq!(
                exact::decode::<OperationState>(&[3, code]).unwrap(),
                OperationState::RecoveryRequired { reason: class }
            );
            assert_eq!(
                exact::decode::<OperationState>(&[5, code]).unwrap(),
                OperationState::Failed { reason: class }
            );
        }
        for tag in [3, 5] {
            for invalid in [&[tag][..], &[tag, 9], &[tag, 1, 1], &[tag, 1, b'x']] {
                assert!(exact::decode::<OperationState>(invalid).is_err());
            }
        }
        for invalid in [
            br#"{"Failed":{"reason":"private"}}"#.as_slice(),
            br#"{"RecoveryRequired":{"reason":"private"}}"#,
            br#"{"RecoveryRequired":{"reason":null}}"#,
            br#"{"RecoveryRequired":{}}"#,
            br#"{"Failed":{"reason":null}}"#,
            br#"{"Failed":{}}"#,
        ] {
            assert!(archive::decode::<OperationState>(invalid).is_err());
        }
    }

    #[test]
    fn transition_table_is_exact() {
        let states = every_state();
        assert_eq!(
            states.iter().map(OperationState::name).collect::<Vec<_>>(),
            [
                "established",
                "pending-authorization",
                "recovering",
                "recovery-required",
                "completed",
                "failed"
            ]
        );
        for (from_index, from) in states.iter().enumerate() {
            for (to_index, to) in states.iter().enumerate() {
                assert_eq!(
                    legal_transition(Some(from), to),
                    LEGAL.contains(&(from_index, to_index)),
                    "{from:?} -> {to:?}"
                );
            }
        }
    }

    #[test]
    fn only_established_may_begin() {
        for state in every_state() {
            assert_eq!(
                legal_transition(None, &state),
                state == OperationState::Established,
                "{state:?}"
            );
        }
    }

    #[test]
    fn authorization_transitions_require_same_action() {
        let pending = OperationState::PendingAuthorization {
            action_id: a("one"),
        };
        let recovering_other = OperationState::Recovering {
            action_id: a("two"),
        };
        assert!(!legal_transition(Some(&pending), &recovering_other));
        let recovering = OperationState::Recovering {
            action_id: a("one"),
        };
        let pending_other = OperationState::PendingAuthorization {
            action_id: a("two"),
        };
        assert!(!legal_transition(Some(&recovering), &pending_other));
    }

    #[test]
    fn reasons_do_not_affect_legality() {
        assert!(legal_transition(
            Some(&OperationState::RecoveryRequired {
                reason: OperationFailure::Inspection
            }),
            &OperationState::Failed {
                reason: OperationFailure::Verification
            }
        ));
    }

    #[test]
    fn terminal_states_are_final() {
        for terminal in [
            OperationState::Completed,
            OperationState::Failed {
                reason: OperationFailure::Application,
            },
        ] {
            assert!(terminal.is_terminal());
            for next in every_state() {
                assert!(!legal_transition(Some(&terminal), &next));
            }
        }
    }

    #[test]
    fn action_ids_are_validated() {
        assert_eq!(ActionId::new(""), Err(ActionIdError::Empty));
        assert_eq!(ActionId::new("a b"), Err(ActionIdError::Character));
        assert_eq!(
            ActionId::new("a".repeat(MAX_ACTION_ID_LENGTH + 1)),
            Err(ActionIdError::TooLong)
        );
        assert!(sesame_types::v1::archive::decode::<ActionId>(br#""../x""#).is_err());
        assert_eq!(
            sesame_types::v1::archive::decode::<ActionId>(br#""create-volume.0""#).unwrap(),
            a("create-volume.0")
        );
    }
}
