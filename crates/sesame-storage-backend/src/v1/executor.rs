//! Native action execution shared by the journal driver and backend conformance.

use std::time::{Duration, Instant};

use sesame_storage_types::v1::identity::StorageIdentity;
use sesame_storage_types::v1::policy::WorkspaceStorageSpec;

use super::{ActionOutcome, BackendError, ConditionResult, NativeAction, StorageBackend};

/// Evidence before and after the mutation boundary must remain distinguishable.
pub enum Execution {
    InspectionFailed(BackendError),
    AlreadySatisfied(ConditionResult),
    PreconditionChanged,
    ObservationLost(BackendError),
    Attempted {
        command: Result<ActionOutcome, BackendError>,
        post: ConditionResult,
        waited: Duration,
    },
}

/// One action bound to the evidence and identity used for every inspection.
pub struct Executor<'a, B: StorageBackend> {
    pub backend: &'a B,
    pub spec: &'a WorkspaceStorageSpec,
    pub action: &'a NativeAction<B::Action, B::Condition>,
    pub established: Option<&'a StorageIdentity>,
}

impl<B: StorageBackend> Executor<'_, B> {
    fn inspect(&self, condition: &B::Condition) -> Result<ConditionResult, BackendError> {
        self.backend
            .inspect_condition(self.spec, condition, self.established)
    }

    /// Execute only after the caller admits the attempt. A successful command
    /// is never repeated; a failed one requires fresh evidence after every wait.
    ///
    /// # Errors
    /// Propagates admission refusal before any native mutation.
    pub fn execute<E>(
        &self,
        start: impl FnOnce() -> Result<(), E>,
        now: impl Fn() -> Instant,
        sleep: impl Fn(Duration),
    ) -> Result<Execution, E> {
        match self.inspect(self.action.postcondition.as_ref()) {
            Err(error) => return Ok(Execution::InspectionFailed(error)),
            Ok(post) if post.satisfied => return Ok(Execution::AlreadySatisfied(post)),
            Ok(_) => {}
        }
        match self.inspect(self.action.precondition.as_ref()) {
            Err(error) => return Ok(Execution::InspectionFailed(error)),
            Ok(pre) if !pre.satisfied => return Ok(Execution::PreconditionChanged),
            Ok(_) => {}
        }
        start()?;
        Ok(self
            .attempt(now, sleep)
            .unwrap_or_else(Execution::ObservationLost))
    }

    fn attempt(
        &self,
        now: impl Fn() -> Instant,
        sleep: impl Fn(Duration),
    ) -> Result<Execution, BackendError> {
        let policy = &self.action.convergence;
        let start = now();
        let deadline = start.checked_add(policy.deadline()).unwrap_or(start);
        let attempted = |command, post| Execution::Attempted {
            command,
            post,
            waited: now().saturating_duration_since(start),
        };
        let mut wait = policy.poll_interval();
        let postcondition = || self.inspect(self.action.postcondition.as_ref());
        let converge = || loop {
            let post = postcondition()?;
            let current = now();
            if post.satisfied || current >= deadline {
                return Ok::<_, BackendError>(post);
            }
            sleep(
                policy
                    .poll_interval()
                    .min(deadline.saturating_duration_since(current)),
            );
        };
        loop {
            let command = self
                .backend
                .apply_action(self.action.action.as_ref(), self.established);
            if command.is_ok() {
                return Ok(attempted(command, converge()?));
            }
            // One final retry may begin exactly at the deadline, but never
            // from an observation made before sleeping or on a zero budget.
            for after_wait in [false, true] {
                let expired = |time| {
                    if after_wait {
                        time > deadline
                    } else {
                        time >= deadline
                    }
                };
                let post = postcondition()?;
                if post.satisfied || expired(now()) {
                    return Ok(attempted(command, post));
                }
                if !self.inspect(self.action.precondition.as_ref())?.satisfied {
                    return Ok(attempted(command, converge()?));
                }
                let current = now();
                if expired(current) {
                    return Ok(attempted(command, post));
                }
                if !after_wait {
                    sleep(wait.min(deadline.saturating_duration_since(current)));
                    wait = wait.saturating_mul(2);
                }
            }
        }
    }
}
