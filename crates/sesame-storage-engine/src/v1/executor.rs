//! Persisted-action executor shared by apply and recovery.
//!
//! Accepts only persisted intent and the backend. Never derives a
//! plan. For one action:
//!
//! ```text
//! inspect postcondition
//! → already satisfied: record AlreadySatisfied (first record) or
//!   Completed (after an earlier attempt)
//! → inspect precondition; changed → conflict (Indeterminate if an
//!   earlier attempt may have acted)
//! → a dangling Started (crash mid-action) is closed as Indeterminate
//! → append/sync Started before mutation
//! → apply exact persisted native action
//! → the command reports success: poll the postcondition under the
//!   persisted convergence policy
//! → the command fails: while the postcondition is unmet and the
//!   precondition still holds, apply again after a wait that starts at
//!   the poll interval and doubles, until the persisted deadline
//! → append Completed, Failed (precondition unchanged), or
//!   Indeterminate (anything else)
//! ```
//!
//! Every backend call is given the identity the operation holds
//! (`established`): the latest one a completed action observed in the
//! journal, and before any does, the intent's.

use sesame_storage_types::v1::operation::ActionId;
use sesame_storage_types::v1::outcome::{CompletedAction, DeferralReason, DeferredAction};
use sesame_storage_types::v1::plan::{OperationId, StorageEffect};
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;

use super::journal::{ActionState, JournalEvent};
use super::traits::{Clock, JournalAppendError, JournalStore};
use sesame_storage_backend::v1::{
    ActionOutcome, BackendError, ConditionResult, NativeAction, StorageBackend,
};
use sesame_storage_types::v1::identity::StorageIdentity;

/// Terminal result of executing one action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionResult {
    /// The postcondition held before the helper acted.
    AlreadySatisfied {
        effect: StorageEffect,
        observed_identity: Option<StorageIdentity>,
    },
    /// The helper's action converged.
    Completed {
        effect: StorageEffect,
        observed_identity: Option<StorageIdentity>,
        deferred: Option<DeferralReason>,
        detail: String,
    },
}

/// Why an action did not complete.
#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    /// The precondition no longer holds and nothing was executed in
    /// this attempt.
    #[error("precondition changed for action {action_id}: {detail}")]
    PreconditionChanged { action_id: ActionId, detail: String },
    /// Verified failure: the postcondition is unmet and the
    /// precondition still holds. Recorded as `Failed`.
    #[error("action {action_id} failed: {error}")]
    Failed { action_id: ActionId, error: String },
    /// The outcome could not be established. Recorded as
    /// `Indeterminate`; never retried automatically unless policy
    /// allows and the precondition still holds.
    #[error("action {action_id} indeterminate: {error}")]
    Indeterminate { action_id: ActionId, error: String },
    /// A verify-only action's postcondition is unmet.
    #[error("action {action_id} needs manual intervention: {detail}")]
    ManualIntervention { action_id: ActionId, detail: String },
    /// Inspection failed before any mutation in this attempt.
    #[error("inspection failed before action {action_id}: {source}")]
    Inspection {
        action_id: ActionId,
        #[source]
        source: BackendError,
    },
    /// The journal refused or could not durably record a transition.
    #[error("journal: {0}")]
    Journal(#[from] JournalAppendError),
}

/// Executes persisted actions against a backend.
pub struct Executor<'a, B: StorageBackend> {
    pub backend: &'a B,
    pub journal: &'a dyn JournalStore<B::Action, B::Condition>,
    pub clock: &'a dyn Clock,
}

impl<B: StorageBackend> Executor<'_, B> {
    /// Execute one persisted action whose current journal state is
    /// `prior`. The action must be the operation's next incomplete
    /// action (enforced by the journal).
    ///
    /// # Errors
    ///
    /// See [`ExecutionError`].
    pub fn execute(
        &self,
        operation_id: OperationId,
        spec: &WorkspaceStorageSpec,
        action: &NativeAction<B::Action, B::Condition>,
        prior: Option<&ActionState>,
        established: Option<&StorageIdentity>,
    ) -> Result<ActionResult, ExecutionError> {
        let action_id = &action.action_id;
        let inspect = |condition: &B::Condition| {
            self.backend
                .inspect_condition(spec, condition, established)
                .map_err(|source| ExecutionError::Inspection {
                    action_id: action_id.clone(),
                    source,
                })
        };

        let post = inspect(&action.postcondition)?;
        if post.satisfied {
            return self.record_satisfied(operation_id, action, prior, post);
        }

        let pre = inspect(&action.precondition)?;
        if !pre.satisfied {
            return match prior {
                Some(ActionState::Started) => {
                    let error = format!("interrupted; precondition changed: {}", pre.detail);
                    self.record(
                        operation_id,
                        action_id,
                        ActionState::Indeterminate {
                            error: error.clone(),
                        },
                        &pre.detail,
                    )?;
                    Err(ExecutionError::Indeterminate {
                        action_id: action_id.clone(),
                        error,
                    })
                }
                None | Some(_) => Err(ExecutionError::PreconditionChanged {
                    action_id: action_id.clone(),
                    detail: pre.detail,
                }),
            };
        }

        if matches!(prior, Some(ActionState::Started)) {
            self.record(
                operation_id,
                action_id,
                ActionState::Indeterminate {
                    error: "interrupted before completion was recorded".into(),
                },
                "closing interrupted attempt",
            )?;
        }
        self.record(operation_id, action_id, ActionState::Started, "starting")?;

        let (execution, converged) = match self.attempt(spec, action, established) {
            Ok(attempted) => attempted,
            Err(source) => {
                let error = format!("condition inspection failed: {source}");
                self.record(
                    operation_id,
                    action_id,
                    ActionState::Indeterminate {
                        error: error.clone(),
                    },
                    "inspection failed",
                )?;
                return Err(ExecutionError::Indeterminate {
                    action_id: action_id.clone(),
                    error,
                });
            }
        };

        self.finish_attempt(
            operation_id,
            spec,
            action,
            established,
            execution,
            converged,
        )
    }

    /// Apply the action and bring its postcondition to hold within the
    /// persisted deadline.
    ///
    /// A command that reports success is applied once and its
    /// postcondition polled. A command that fails is applied again while
    /// the postcondition is unmet and the precondition still holds: the
    /// precondition is what makes the action safe to execute, and it is
    /// inspected fresh before every application. The wait before another
    /// application starts at the poll interval and doubles; a policy with
    /// no deadline applies once.
    ///
    /// Returns the last command result and the last postcondition.
    fn attempt(
        &self,
        spec: &WorkspaceStorageSpec,
        action: &NativeAction<B::Action, B::Condition>,
        established: Option<&StorageIdentity>,
    ) -> Result<(Result<ActionOutcome, BackendError>, ConditionResult), BackendError> {
        let start = self.clock.monotonic_now();
        // A deadline beyond the representable range is clamped to a
        // single inspection (fail-closed: no unbounded wait).
        let deadline = start
            .checked_add(action.convergence.deadline())
            .unwrap_or(start);
        let mut wait = action.convergence.poll_interval();
        loop {
            let execution = self.backend.apply_action(&action.action, established);
            if execution.is_ok() {
                let converged = self.converge(spec, action, established, deadline)?;
                return Ok((execution, converged));
            }
            let post = self
                .backend
                .inspect_condition(spec, &action.postcondition, established)?;
            let now = self.clock.monotonic_now();
            if post.satisfied || now >= deadline {
                return Ok((execution, post));
            }
            let pre = self
                .backend
                .inspect_condition(spec, &action.precondition, established)?;
            if !pre.satisfied {
                // The command failed and the state it started from is
                // gone: its effect may still arrive. The postcondition
                // is polled; nothing is applied again.
                let converged = self.converge(spec, action, established, deadline)?;
                return Ok((execution, converged));
            }
            self.clock
                .sleep(wait.min(deadline.saturating_duration_since(now)));
            wait = wait.saturating_mul(2);
        }
    }

    fn finish_attempt(
        &self,
        operation_id: OperationId,
        spec: &WorkspaceStorageSpec,
        action: &NativeAction<B::Action, B::Condition>,
        established: Option<&StorageIdentity>,
        execution: Result<ActionOutcome, BackendError>,
        converged: ConditionResult,
    ) -> Result<ActionResult, ExecutionError> {
        let action_id = &action.action_id;
        if converged.satisfied {
            let (deferred, detail) = match execution {
                Ok(ActionOutcome::Executed { detail }) => (None, detail),
                Ok(ActionOutcome::Deferred { reason, detail }) => (Some(reason), detail),
                // The postcondition is authoritative over the command
                // status; the discrepancy is retained as detail.
                Err(error) => (None, format!("converged despite command error: {error}")),
            };
            self.record(
                operation_id,
                action_id,
                ActionState::Completed {
                    observed_identity: converged.observed_identity.clone(),
                    deferred,
                },
                &detail,
            )?;
            return Ok(ActionResult::Completed {
                effect: action.effect,
                observed_identity: converged.observed_identity,
                deferred,
                detail,
            });
        }

        let error = match &execution {
            Ok(_) => format!(
                "command succeeded without convergence: {}",
                converged.detail
            ),
            Err(error) => format!("{error}; {}", converged.detail),
        };
        let unchanged =
            match self
                .backend
                .inspect_condition(spec, &action.precondition, established)
            {
                Ok(result) => result.satisfied,
                Err(_) => false,
            };
        if unchanged {
            self.record(
                operation_id,
                action_id,
                ActionState::Failed {
                    error: error.clone(),
                },
                &converged.detail,
            )?;
            Err(ExecutionError::Failed {
                action_id: action_id.clone(),
                error,
            })
        } else {
            self.record(
                operation_id,
                action_id,
                ActionState::Indeterminate {
                    error: error.clone(),
                },
                &converged.detail,
            )?;
            Err(ExecutionError::Indeterminate {
                action_id: action_id.clone(),
                error,
            })
        }
    }

    /// `VerifyOnly` recovery: inspect the postcondition, record it if it
    /// holds, and never execute.
    ///
    /// # Errors
    ///
    /// [`ExecutionError::ManualIntervention`] when the postcondition is
    /// unmet; inspection and journal failures.
    pub fn verify_only(
        &self,
        operation_id: OperationId,
        spec: &WorkspaceStorageSpec,
        action: &NativeAction<B::Action, B::Condition>,
        prior: Option<&ActionState>,
        established: Option<&StorageIdentity>,
    ) -> Result<ActionResult, ExecutionError> {
        let post = self
            .backend
            .inspect_condition(spec, &action.postcondition, established)
            .map_err(|source| ExecutionError::Inspection {
                action_id: action.action_id.clone(),
                source,
            })?;
        if !post.satisfied {
            return Err(ExecutionError::ManualIntervention {
                action_id: action.action_id.clone(),
                detail: post.detail,
            });
        }
        self.record_satisfied(operation_id, action, prior, post)
    }

    fn record_satisfied(
        &self,
        operation_id: OperationId,
        action: &NativeAction<B::Action, B::Condition>,
        prior: Option<&ActionState>,
        post: ConditionResult,
    ) -> Result<ActionResult, ExecutionError> {
        let state = match prior {
            None => ActionState::AlreadySatisfied {
                observed_identity: post.observed_identity.clone(),
            },
            Some(_) => ActionState::Completed {
                observed_identity: post.observed_identity.clone(),
                deferred: None,
            },
        };
        let already = prior.is_none();
        self.record(operation_id, &action.action_id, state, &post.detail)?;
        Ok(if already {
            ActionResult::AlreadySatisfied {
                effect: action.effect,
                observed_identity: post.observed_identity,
            }
        } else {
            ActionResult::Completed {
                effect: action.effect,
                observed_identity: post.observed_identity,
                deferred: None,
                detail: post.detail,
            }
        })
    }

    /// Poll the postcondition until it holds or `deadline` passes. At
    /// least one inspection always runs.
    fn converge(
        &self,
        spec: &WorkspaceStorageSpec,
        action: &NativeAction<B::Action, B::Condition>,
        established: Option<&StorageIdentity>,
        deadline: std::time::Instant,
    ) -> Result<ConditionResult, BackendError> {
        loop {
            let result =
                self.backend
                    .inspect_condition(spec, &action.postcondition, established)?;
            let now = self.clock.monotonic_now();
            if result.satisfied || now >= deadline {
                return Ok(result);
            }
            self.clock.sleep(
                action
                    .convergence
                    .poll_interval()
                    .min(deadline.saturating_duration_since(now)),
            );
        }
    }

    fn record(
        &self,
        operation_id: OperationId,
        action_id: &ActionId,
        state: ActionState,
        detail: &str,
    ) -> Result<(), JournalAppendError> {
        self.journal
            .append(JournalEvent::Action {
                operation_id,
                action_id: action_id.clone(),
                state,
                detail: Some(detail.to_owned()),
            })
            .map(|_| ())
    }
}

impl ActionResult {
    /// Add this result to an outcome's completed / already-satisfied /
    /// deferred lists.
    pub fn collect(
        self,
        completed: &mut Vec<CompletedAction>,
        already_satisfied: &mut Vec<StorageEffect>,
        deferred: &mut Vec<DeferredAction>,
    ) {
        match self {
            Self::AlreadySatisfied { effect, .. } => already_satisfied.push(effect),
            Self::Completed {
                effect,
                deferred: Some(reason),
                detail,
                ..
            } => deferred.push(DeferredAction {
                effect,
                reason,
                detail,
            }),
            Self::Completed {
                effect,
                deferred: None,
                detail,
                ..
            } => completed.push(CompletedAction { effect, detail }),
        }
    }

    /// Stable identity observed while executing, if any.
    #[must_use]
    pub const fn observed_identity(&self) -> Option<&StorageIdentity> {
        match self {
            Self::AlreadySatisfied {
                observed_identity, ..
            }
            | Self::Completed {
                observed_identity, ..
            } => observed_identity.as_ref(),
        }
    }
}
