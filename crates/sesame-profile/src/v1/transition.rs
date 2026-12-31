//! Durable profile-transition identity and recovery projection.

use dcbor::bounded::decode::construction::in_place::CanonicalMap;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, TryClone};
use sesame_types::v1::{
    Error, Result, TransitionExecution, TransitionId, TransitionIntent, TransitionOutcome,
    TransitionUncertainty,
};

use super::AuditAction;

/// Orchestration records never substitute for executor evidence.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum TransitionRecord {
    #[cbor(n = 0)]
    Intent(TransitionIntent),
    #[cbor(n = 1)]
    Unresolved {
        #[cbor(n = 0)]
        operation_id: TransitionId,
        #[cbor(n = 1)]
        reason: TransitionUncertainty,
    },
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
    operations: CanonicalMap<TransitionId, PendingTransition>,
    executions: CanonicalMap<TransitionId, TransitionExecution>,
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
    pub fn execution(&self, id: TransitionId) -> Option<&TransitionExecution> {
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
        let retained = execution
            .try_clone()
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
    pub fn get(&self, id: TransitionId) -> Option<&PendingTransition> {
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
        let retained = intent
            .try_clone()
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

/// Enter `value` under `id`, which the caller found absent. A refused
/// reservation leaves the table as it was.
fn index<T>(
    table: &mut CanonicalMap<TransitionId, T>,
    id: TransitionId,
    value: T,
) -> std::result::Result<(), std::collections::TryReserveError> {
    #[cfg(test)]
    if tests::REFUSE_INDEX.take() {
        table.try_reserve(usize::MAX)?;
    }
    table.insert(id, value).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::test_seams::{refuses, wire_cases};
    use sesame_types::v1::{DaemonId, ProfileAvailability, ProfileId, TrustProfileName};

    thread_local! {
        pub(super) static REFUSE_INDEX: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The identifier whose last byte is `n`, and its encoding.
    fn id(n: u8) -> (uuid::Uuid, [u8; 17]) {
        let mut wire = [0; 17];
        wire[0] = 0x50;
        wire[16] = n;
        (uuid::Uuid::from_u128(n.into()), wire)
    }

    #[test]
    fn a_record_is_an_intent_or_an_unresolved_operation_by_number() {
        let (operation, operation_wire) = id(7);
        let (target, target_wire) = id(8);
        let (requester, requester_wire) = id(9);
        let intent = TransitionIntent {
            operation_id: TransitionId::new(operation).unwrap(),
            target: ProfileId::from_uuid(target),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::from_uuid(requester),
            desired: ProfileAvailability::Active,
            compensates: None,
        };
        // [0, {0: op, 1: target, 2: "work", 3: requester, 4: 0}]
        let stated = [
            &[0x82, 0x00, 0xa5, 0x00][..],
            &operation_wire,
            &[0x01],
            &target_wire,
            b"\x02\x64work\x03",
            &requester_wire,
            &[0x04, 0x00],
        ]
        .concat();
        // [1, {0: op, 1: 0}]
        let unresolved = [
            &[0x82, 0x01, 0xa2, 0x00][..],
            &operation_wire,
            &[0x01, 0x00],
        ]
        .concat();
        wire_cases(&[
            (&stated[..], TransitionRecord::Intent(intent)),
            (
                &unresolved[..],
                TransitionRecord::Unresolved {
                    operation_id: TransitionId::new(operation).unwrap(),
                    reason: TransitionUncertainty::Unanswered,
                },
            ),
        ]);
        // A nil operation, and a reason that is a text.
        let nil = [&[0x82, 0x01, 0xa2, 0x00][..], &id(0).1, &[0x01, 0x00]].concat();
        refuses::<TransitionRecord>(&nil);
        let text = [
            &[0x82, 0x01, 0xa2, 0x00][..],
            &operation_wire,
            b"\x01\x67private",
        ]
        .concat();
        refuses::<TransitionRecord>(&text);
    }

    #[test]
    fn failed_index_growth_never_publishes_an_intent_or_completion() {
        let mut replay = TransitionReplay::default();
        let id = TransitionId::generate();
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
