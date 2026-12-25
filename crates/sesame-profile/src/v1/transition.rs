//! Durable profile-transition identity and recovery projection.

use serde::{Deserialize, Serialize};
use sesame_types::v1::exact::Ordered;
use sesame_types::v1::{
    Error, Result, TransitionExecution, TransitionIntent, TransitionOutcome, TransitionUncertainty,
};
use uuid::Uuid;

use super::AuditAction;

/// Orchestration records never substitute for executor evidence.
/// Wire variants: 0 `Intent` (0 `intent`), 1 `Unresolved` (0 `operation_id`,
/// 1 `reason`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum TransitionRecord {
    Intent(TransitionIntent) = 0,
    Unresolved {
        operation_id: Uuid,
        reason: TransitionUncertainty,
    } = 1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionPhase {
    Prepared,
    Unresolved,
    Completed(TransitionOutcome),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTransition {
    pub intent: TransitionIntent,
    pub phase: TransitionPhase,
}

/// Replay the transition records from an authenticated history. This validates
/// the state machine; authentication remains the audit verifier's responsibility.
#[derive(Default)]
pub struct TransitionReplay {
    operations: Ordered<Uuid, PendingTransition>,
    executions: Ordered<Uuid, TransitionExecution>,
}

impl TransitionReplay {
    /// Feed only authenticated, custody-committed entries into this projection.
    /// # Errors
    /// Rejects invalid intent or execution, conflicting immutable evidence,
    /// missing intent, or compensation without matching terminal evidence.
    pub fn apply_action(&mut self, action: &AuditAction) -> Result<()> {
        match action {
            AuditAction::ProfileTransition { record } => self.apply(record),
            AuditAction::ProfileTransitionExecuted { execution } => self.execute(execution),
            _ => Ok(()),
        }
    }

    #[must_use]
    pub fn execution(&self, id: Uuid) -> Option<&TransitionExecution> {
        self.executions.get(&id)
    }

    fn execute(&mut self, execution: &TransitionExecution) -> Result<()> {
        execution.validate()?;
        let id = execution.intent.operation_id;
        let operation = self
            .operations
            .get_mut(&id)
            .ok_or_else(|| Error::Other("execution has no durable intent".into()))?;
        if operation.intent != execution.intent {
            return Err(Error::Other("execution changes the durable intent".into()));
        }
        if let Some(previous) = self.executions.get(&id) {
            return if previous == execution {
                Ok(())
            } else {
                Err(Error::Other(
                    "operation has conflicting execution evidence".into(),
                ))
            };
        }
        // A failed acquisition must leave the operation pending. Publish the
        // outcome only after the complete execution has a reserved slot.
        let retained = TransitionExecution::try_from(execution)
            .map_err(Error::audit_storage("execution storage unavailable"))?;
        index(&mut self.executions, id, retained)
            .map_err(Error::audit_storage("execution index unavailable"))?;
        operation.phase = TransitionPhase::Completed(execution.outcome);
        Ok(())
    }

    /// Apply an orchestration record without inferring executor success.
    /// # Errors
    /// Rejects invalid or conflicting intent, unsupported compensation, and
    /// unresolved records without an admitted intent.
    pub fn apply(&mut self, record: &TransitionRecord) -> Result<()> {
        let id = match record {
            TransitionRecord::Unresolved { operation_id, .. } => operation_id,
            TransitionRecord::Intent(intent) => return self.prepare(intent),
        };
        let operation = self
            .operations
            .get_mut(id)
            .ok_or_else(|| Error::Other("transition record has no durable intent".into()))?;
        if matches!(operation.phase, TransitionPhase::Completed(_)) {
            // A later retry can lose contact with the executor. That transport
            // uncertainty cannot erase execution evidence already committed.
            return Ok(());
        }
        operation.phase = TransitionPhase::Unresolved;
        Ok(())
    }

    pub fn pending(&self) -> impl Iterator<Item = &PendingTransition> {
        self.operations
            .iter()
            .map(|(_, operation)| operation)
            .filter(|operation| !matches!(operation.phase, TransitionPhase::Completed(_)))
    }

    #[must_use]
    pub fn get(&self, id: Uuid) -> Option<&PendingTransition> {
        self.operations.get(&id)
    }

    fn prepare(&mut self, intent: &TransitionIntent) -> Result<()> {
        intent.validate()?;
        if let Some(previous) = self.operations.get(&intent.operation_id) {
            return if previous.intent == *intent {
                Ok(())
            } else {
                Err(Error::Other(
                    "operation identity changes immutable intent".into(),
                ))
            };
        }
        if let Some(parent) = intent.compensates {
            let previous = self
                .executions
                .get(&parent)
                .ok_or_else(|| Error::Other("compensation has no terminal execution".into()))?;
            intent.validate_compensation(previous)?;
        }
        let retained = TransitionIntent::try_from(intent)
            .map_err(Error::audit_storage("intent storage unavailable"))?;
        index(
            &mut self.operations,
            intent.operation_id,
            PendingTransition {
                intent: retained,
                phase: TransitionPhase::Prepared,
            },
        )
        .map_err(Error::audit_storage("intent index unavailable"))
    }
}

fn index<T>(
    table: &mut Ordered<Uuid, T>,
    id: Uuid,
    value: T,
) -> std::result::Result<(), std::collections::TryReserveError> {
    #[cfg(test)]
    if tests::REFUSE_INDEX.take() {
        table.try_reserve(usize::MAX)?;
    }
    table.set(id, value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::{DaemonId, ProfileAvailability, ProfileId, TrustProfileName};

    thread_local! {
        pub(super) static REFUSE_INDEX: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[test]
    fn failed_index_growth_never_publishes_an_intent_or_completion() {
        let mut replay = TransitionReplay::default();
        let id = Uuid::new_v4();
        let intent = TransitionIntent {
            operation_id: id,
            target: ProfileId::new(),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::new(),
            desired: ProfileAvailability::Active,
            compensates: None,
        };
        let record = TransitionRecord::Intent(intent.clone());
        REFUSE_INDEX.set(true);
        let failure = replay.apply(&record).unwrap_err();
        assert!(failure.is_memory_refusal());
        assert_eq!(failure.to_string(), "intent index unavailable");
        assert!(replay.get(id).is_none());
        assert_eq!(replay.operations.capacity(), 0);
        replay.apply(&record).unwrap();
        drop(record);
        let execution = TransitionExecution {
            intent,
            executor: DaemonId::new(),
            actual: ProfileAvailability::Active,
            outcome: TransitionOutcome::Applied,
        };
        for phase in [TransitionPhase::Prepared, TransitionPhase::Unresolved] {
            if phase == TransitionPhase::Unresolved {
                replay
                    .apply(&TransitionRecord::Unresolved {
                        operation_id: id,
                        reason: TransitionUncertainty::Unanswered,
                    })
                    .unwrap();
            }
            REFUSE_INDEX.set(true);
            let failure = replay.execute(&execution).unwrap_err();
            assert!(failure.is_memory_refusal());
            assert_eq!(failure.to_string(), "execution index unavailable");
            assert_eq!(replay.pending().count(), 1);
            assert_eq!(replay.get(id).unwrap().phase, phase);
            assert_eq!(replay.get(id).unwrap().intent, execution.intent);
            assert!(replay.execution(id).is_none());
            assert_eq!(replay.executions.capacity(), 0);
        }
        replay.execute(&execution).unwrap();
        assert_eq!(replay.execution(id), Some(&execution));
        assert_eq!(replay.pending().count(), 0);
    }
}
