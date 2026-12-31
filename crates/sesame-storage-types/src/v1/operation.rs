//! Shared durable operation states and transition vocabulary.
//!
//! One definition of operation state and its legal transitions, used
//! by the helper journal (enforced on append and fold), the wire
//! protocol (carried directly), and the client (validates every
//! observed transition, per Sparkle `SPUInstallerMessageTypeIsLegal`).

use std::fmt;

use dcbor::{
    CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, Rule, RuledText, State,
    Step as Symbols, ValueRule,
};

/// A storage operation step, independent of the backend and its native arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum Step {
    #[cbor(n = 0)]
    Inspect,
    #[cbor(n = 1)]
    DerivePlan,
    #[cbor(n = 2)]
    PlanActions,
    #[cbor(n = 3)]
    InspectCondition,
    #[cbor(n = 4)]
    ApplyAction,
    #[cbor(n = 5)]
    VerifyFinal,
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
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
pub struct ActionId(RuledText<ActionIdRule>);

/// 1 to [`MAX_ACTION_ID_LENGTH`] of `[A-Za-z0-9._-]`.
pub enum ActionIdRule {}

impl ValueRule for ActionIdRule {
    const RULE: Rule = Rule::new(&[State::ending(&[
        Symbols::chars('-', '.', 0),
        Symbols::chars('0', '9', 0),
        Symbols::chars('A', 'Z', 0),
        Symbols::chars('_', '_', 0),
        Symbols::chars('a', 'z', 0),
    ])])
    .length(1, MAX_ACTION_ID_LENGTH);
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
        RuledText::new(value)
            .map(Self)
            .map_err(|error| match error {
                dcbor::Error::RuleLength { length: 0, .. } => ActionIdError::Empty,
                dcbor::Error::RuleLength { .. } => ActionIdError::TooLong,
                _ => ActionIdError::Character,
            })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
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
        value.0.into_string()
    }
}

impl fmt::Display for ActionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why an operation stopped, without a narrative.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum OperationFailure {
    #[cbor(n = 0)]
    PlanConsumption,
    #[cbor(n = 1)]
    Verification,
    #[cbor(n = 2)]
    PostconditionsUnmet,
    #[cbor(n = 3)]
    ManualIntervention,
    #[cbor(n = 4)]
    Application,
    #[cbor(n = 5)]
    FreshAuthorization,
    #[cbor(n = 6)]
    Indeterminate,
    #[cbor(n = 7)]
    Inspection,
    #[cbor(n = 8)]
    PreconditionChanged,
}

/// Durable state of one operation.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum OperationState {
    /// Complete intent is durable; actions may be executing.
    #[cbor(n = 0)]
    Established,
    /// Recovery paused before `action_id` until an authenticated
    /// client supplies fresh authorization.
    #[cbor(n = 1)]
    PendingAuthorization {
        #[cbor(n = 0)]
        action_id: ActionId,
    },
    /// Fresh authorization was validated; `action_id` is executing.
    #[cbor(n = 2)]
    Recovering {
        #[cbor(n = 0)]
        action_id: ActionId,
    },
    /// Execution stopped in a state that needs recovery.
    #[cbor(n = 3)]
    RecoveryRequired {
        #[cbor(n = 0)]
        reason: OperationFailure,
    },
    /// Every postcondition and final verification holds.
    #[cbor(n = 4)]
    Completed,
    /// The operation failed with verified postconditions.
    #[cbor(n = 5)]
    Failed {
        #[cbor(n = 0)]
        reason: OperationFailure,
    },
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
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct OperationStatus {
    #[cbor(n = 0)]
    pub operation_id: super::plan::OperationId,
    #[cbor(n = 1)]
    pub state: OperationState,
    /// Interruption owed by deferred actions already recorded.
    #[cbor(n = 2)]
    pub pending_interruption: super::plan::InterruptionRequirement,
    /// Authorization class the paused action needs, derived by the
    /// helper from its persisted effect. `None` unless `state` is
    /// `PendingAuthorization`. The client obtains evidence for exactly
    /// this class; it never selects one.
    #[cbor(n = 3)]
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
    use dcbor::bounded::{Ceilings, governance::Governor};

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
        use dcbor::TryClone;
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
            let retained = state.try_clone().unwrap();
            assert_eq!(retained, state);
            if let Some(original) = text(&state) {
                assert_ne!(text(&retained).unwrap().as_ptr(), original.as_ptr());
            }
        }
    }

    #[test]
    fn both_failure_states_refuse_narratives_and_unknown_classes() {
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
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
            for (variant, state) in [
                (3, OperationState::RecoveryRequired { reason: class }),
                (5, OperationState::Failed { reason: class }),
            ] {
                let wire = [0x82, variant, 0xa1, 0x00, code];
                assert_eq!(scope.encode(&state).unwrap().as_ref(), wire);
                assert_eq!(
                    scope.decode::<OperationState>(&wire).unwrap().value(),
                    &state
                );
            }
        }
        for variant in [3, 5] {
            // No reason, an unknown one, none at all, a null, a text, a
            // second field and a suffix.
            for invalid in [
                &[variant][..],
                &[0x82, variant, 0xa1, 0x00, 9],
                &[0x82, variant, 0xa0],
                &[0x82, variant, 0xa1, 0x00, 0xf6],
                &[0x82, variant, 0xa1, 0x00, 0x61, b'x'],
                &[0x82, variant, 0xa2, 0x00, 1, 0x01, 1],
                &[0x82, variant, 0xa1, 0x00, 1, 0],
            ] {
                assert!(scope.decode::<OperationState>(invalid).is_err());
            }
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
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let wire = b"\x6fcreate-volume.0";
        let id = a("create-volume.0");
        assert_eq!(scope.encode(&id).unwrap().as_ref(), wire);
        assert_eq!(scope.decode::<ActionId>(wire).unwrap().value(), &id);
        for invalid in [&b"\x64../x"[..], b"\x60", b"\x63a b", b"\x41a"] {
            assert!(scope.decode::<ActionId>(invalid).is_err());
        }
    }
}
