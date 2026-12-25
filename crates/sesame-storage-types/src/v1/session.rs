//! Shared session status. Membership, launch outcome, and client reports differ.

use serde::{Deserialize, Serialize};

use super::identity::WorkloadScope;
use super::ids::{BootId, Generation, IdempotencyKey, LeaseId, SessionId};
use super::recovery::OperatorAttestation;

/// The primary lease and its separately retained scope evidence share one
/// file contract. Each record must fit independently.
pub enum LeaseRecord {}

impl sesame_types::v1::exact::driver::Contract for LeaseRecord {
    const BYTES: usize = 16 * 1024;
}

/// Wire variants: 0 retries exhausted, 1 retry deadline overflow, 2 keeper stopped,
/// 3 scope unavailable, 4 unsupported scope, 5 membership unrecorded,
/// 6 attachment consumed without evidence of membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SuspensionReason {
    RetriesExhausted = 0,
    DeadlineOverflow = 1,
    KeeperStopped = 2,
    ScopeUnavailable = 3,
    UnsupportedScope = 4,
    MembershipUnrecorded = 5,
    MembershipUnknown = 6,
}

/// Wire variants: 0 `Pending`, 1 `Attaching`, 2 `FifoSuspended` (0 `reason`),
/// 3 `Attached` (0 `scope`), 4 `Suspended` (0 `scope`, 1 `reason`), 5 `Expired`,
/// 6 `Released`, 7 `MembershipEnded`, 8 `InvalidatedByBoot`, 9 `OwnershipAbandoned`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LeaseState {
    Pending = 0,
    /// The token is durably consumed; native membership is unresolved.
    Attaching = 1,
    /// Observation failed before the token was consumed.
    FifoSuspended {
        reason: SuspensionReason,
    } = 2,
    Attached {
        scope: WorkloadScope,
    } = 3,
    Suspended {
        scope: Option<WorkloadScope>,
        reason: SuspensionReason,
    } = 4,
    Expired = 5,
    Released = 6,
    MembershipEnded = 7,
    InvalidatedByBoot = 8,
    OwnershipAbandoned(OperatorAttestation) = 9,
}

impl LeaseState {
    /// The FIFO and attach deadline still govern ownership. Loss of the
    /// watch suspends admission without consuming the credential.
    #[must_use]
    pub const fn unconsumed(&self) -> bool {
        matches!(self, Self::Pending | Self::FifoSuspended { .. })
    }

    /// The native membership a keeper can observe for this issuance.
    #[must_use]
    pub const fn scope(&self) -> Option<&WorkloadScope> {
        match self {
            Self::Attached { scope } => Some(scope),
            Self::Suspended { scope, .. } => scope.as_ref(),
            Self::Pending
            | Self::Attaching
            | Self::FifoSuspended { .. }
            | Self::Expired
            | Self::Released
            | Self::MembershipEnded
            | Self::InvalidatedByBoot
            | Self::OwnershipAbandoned(_) => None,
        }
    }

    /// Unresolved ownership retains availability. Callers must serialize this
    /// predicate with admission and deactivation, not treat a snapshot as a lock.
    #[must_use]
    pub const fn retains_mount(&self) -> bool {
        matches!(
            self,
            Self::Pending
                | Self::Attaching
                | Self::FifoSuspended { .. }
                | Self::Attached { .. }
                | Self::Suspended { .. }
        )
    }

    /// Structural transition check only. Native evidence, durable publication,
    /// and authorization for abandonment remain the coordinator's obligations.
    /// A terminal lease can never be reused as a fresh attachment.
    #[must_use]
    pub fn may_transition_to(&self, next: &Self) -> bool {
        if matches!(next, Self::Released | Self::Expired) {
            return self.unconsumed();
        }
        match self {
            Self::Pending => matches!(
                next,
                Self::Attaching | Self::FifoSuspended { .. } | Self::InvalidatedByBoot
            ),
            Self::FifoSuspended { .. } => {
                matches!(next, Self::InvalidatedByBoot | Self::OwnershipAbandoned(_))
            }
            Self::Attaching => matches!(
                next,
                Self::Attached { .. }
                    | Self::Suspended { scope: None, .. }
                    | Self::InvalidatedByBoot
            ),
            Self::Attached { scope: original } => match next {
                Self::Suspended { scope, .. } => scope.as_ref() == Some(original),
                Self::MembershipEnded | Self::InvalidatedByBoot | Self::OwnershipAbandoned(_) => {
                    true
                }
                Self::Pending
                | Self::Attaching
                | Self::FifoSuspended { .. }
                | Self::Attached { .. }
                | Self::Expired
                | Self::Released => false,
            },
            Self::Suspended {
                scope: original, ..
            } => match next {
                Self::Attached { scope } => original.as_ref() == Some(scope),
                Self::MembershipEnded => original.is_some(),
                Self::InvalidatedByBoot | Self::OwnershipAbandoned(_) => true,
                Self::Pending
                | Self::Attaching
                | Self::FifoSuspended { .. }
                | Self::Suspended { .. }
                | Self::Expired
                | Self::Released => false,
            },
            Self::Expired
            | Self::Released
            | Self::MembershipEnded
            | Self::InvalidatedByBoot
            | Self::OwnershipAbandoned(_) => false,
        }
    }
}

/// Wire variants: 0 `NotAttempted`, 1 `Attempted`, 2 `FailedBeforeExec` (0 `errno`), 3 `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LaunchOutcome {
    NotAttempted = 0,
    Attempted = 1,
    FailedBeforeExec { errno: i32 } = 2,
    Unknown = 3,
}

/// Wire variants: 0 `Exited` (0 `code`), 1 `Signalled` (0 `signal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum ExitStatus {
    Exited { code: i32 } = 0,
    Signalled { signal: i32 } = 1,
}

/// Wire variants: 0 `ObservedBySupervisor`, 1 `ReportedByClient`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ResultProvenance {
    ObservedBySupervisor = 0,
    ReportedByClient = 1,
}

/// Wire keys: 0 `session_id`, 1 `lease_id`, 2 `boot_id`, 3 `state`, 4 `launch`, 5 `exit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SessionStatusRepresentation")]
pub struct SessionStatus {
    pub session_id: SessionId,
    pub lease_id: LeaseId,
    pub boot_id: BootId,
    pub state: LeaseState,
    pub launch: LaunchOutcome,
    pub exit: Option<ReportedExit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("workload scope belongs to a different boot than the session")]
pub struct SessionBootMismatch;

impl SessionStatus {
    /// Check that a retained workload scope belongs to this session's boot.
    ///
    /// # Errors
    /// Returns `SessionBootMismatch` for an attached or suspended scope from
    /// another boot.
    pub fn validate(&self) -> Result<(), SessionBootMismatch> {
        if self
            .state
            .scope()
            .is_some_and(|scope| scope.boot() != self.boot_id)
        {
            return Err(SessionBootMismatch);
        }
        Ok(())
    }
}

impl TryFrom<&Self> for SessionStatus {
    type Error = std::collections::TryReserveError;

    fn try_from(source: &Self) -> Result<Self, Self::Error> {
        let state = match &source.state {
            LeaseState::Pending => LeaseState::Pending,
            LeaseState::Attaching => LeaseState::Attaching,
            LeaseState::FifoSuspended { reason } => LeaseState::FifoSuspended { reason: *reason },
            LeaseState::Attached { scope } => LeaseState::Attached {
                scope: WorkloadScope::try_from(scope)?,
            },
            LeaseState::Suspended { scope, reason } => LeaseState::Suspended {
                scope: scope.as_ref().map(WorkloadScope::try_from).transpose()?,
                reason: *reason,
            },
            LeaseState::Expired => LeaseState::Expired,
            LeaseState::Released => LeaseState::Released,
            LeaseState::MembershipEnded => LeaseState::MembershipEnded,
            LeaseState::InvalidatedByBoot => LeaseState::InvalidatedByBoot,
            LeaseState::OwnershipAbandoned(operator) => {
                LeaseState::OwnershipAbandoned(OperatorAttestation {
                    authenticated_operator: (&operator.authenticated_operator).try_into()?,
                    reason: operator.reason,
                })
            }
        };
        Ok(Self { state, ..*source })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionStatusRepresentation {
    session_id: SessionId,
    lease_id: LeaseId,
    boot_id: BootId,
    state: LeaseState,
    launch: LaunchOutcome,
    exit: Option<ReportedExit>,
}

impl TryFrom<SessionStatusRepresentation> for SessionStatus {
    type Error = SessionBootMismatch;

    fn try_from(value: SessionStatusRepresentation) -> Result<Self, Self::Error> {
        let status = Self {
            session_id: value.session_id,
            lease_id: value.lease_id,
            boot_id: value.boot_id,
            state: value.state,
            launch: value.launch,
            exit: value.exit,
        };
        status.validate()?;
        Ok(status)
    }
}

/// Admission identifies intent without transmitting commands or environments.
/// The native launcher and authenticated coordinator own workload attachment.
/// Wire keys: 0 `idempotency_key`, 1 `target`, 2 `enrollment_digest`, 3 `generation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAdmission {
    pub idempotency_key: IdempotencyKey,
    pub target: super::scope::AccountTarget,
    pub enrollment_digest: super::digest::ContentDigest,
    pub generation: Generation,
}

/// A lease reference includes the issuance generation. Reusing a lease UUID
/// cannot accidentally refer to a newer issuance after durable-state recovery.
/// Wire keys: 0 `lease_id`, 1 `generation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseReference {
    pub lease_id: LeaseId,
    pub generation: Generation,
}

/// Wire keys: 0 `status`, 1 `provenance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedExit {
    pub status: ExitStatus,
    pub provenance: ResultProvenance,
}
