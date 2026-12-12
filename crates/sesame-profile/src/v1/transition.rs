//! Durable profile-transition identity and recovery projection.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sesame_types::v1::{Error, Result, TransitionExecution, TransitionIntent, TransitionOutcome};
use uuid::Uuid;

use super::AuditAction;

/// Orchestration records never substitute for executor evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum TransitionRecord {
    Intent(TransitionIntent),
    Unresolved { operation_id: Uuid, reason: String },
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
    operations: BTreeMap<Uuid, PendingTransition>,
    executions: BTreeMap<Uuid, TransitionExecution>,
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
        operation.phase = TransitionPhase::Completed(execution.outcome);
        self.executions.insert(id, execution.clone());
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
            .values()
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
        self.operations.insert(
            intent.operation_id,
            PendingTransition {
                intent: intent.clone(),
                phase: TransitionPhase::Prepared,
            },
        );
        Ok(())
    }
}
