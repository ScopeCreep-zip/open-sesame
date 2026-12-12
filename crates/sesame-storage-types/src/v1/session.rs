//! Shared session status. Membership, launch outcome, and client reports differ.

use serde::{Deserialize, Serialize};

use super::identity::WorkloadScope;
use super::ids::{BootId, Generation, IdempotencyKey, LeaseId, SessionId};
use super::recovery::OperatorAttestation;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LeaseState {
    Pending,
    Attached {
        scope: WorkloadScope,
    },
    Suspended {
        scope: Option<WorkloadScope>,
        reason: String,
    },
    Expired,
    Released,
    MembershipEnded,
    InvalidatedByBoot,
    OwnershipAbandoned(OperatorAttestation),
}

impl LeaseState {
    /// Unresolved ownership retains availability. Callers must serialize this
    /// predicate with admission and deactivation, not treat a snapshot as a lock.
    #[must_use]
    pub const fn retains_mount(&self) -> bool {
        matches!(
            self,
            Self::Pending | Self::Attached { .. } | Self::Suspended { .. }
        )
    }

    /// Structural transition check only. Native evidence, durable publication,
    /// and authorization for abandonment remain the coordinator's obligations.
    /// A terminal lease can never be reused as a fresh attachment.
    #[must_use]
    pub fn may_transition_to(&self, next: &Self) -> bool {
        match (self, next) {
            (
                Self::Pending,
                Self::Attached { .. }
                | Self::Suspended { .. }
                | Self::Expired
                | Self::Released
                | Self::InvalidatedByBoot,
            )
            | (
                Self::Attached { .. },
                Self::Suspended { .. }
                | Self::MembershipEnded
                | Self::InvalidatedByBoot
                | Self::OwnershipAbandoned(_),
            )
            | (
                Self::Suspended { .. },
                Self::MembershipEnded | Self::InvalidatedByBoot | Self::OwnershipAbandoned(_),
            ) => true,
            (
                Self::Suspended {
                    scope: Some(original),
                    ..
                },
                Self::Attached { scope },
            ) => original == scope,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LaunchOutcome {
    NotAttempted,
    Attempted,
    FailedBeforeExec { errno: i32 },
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitStatus {
    Exited { code: i32 },
    Signalled { signal: i32 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResultProvenance {
    ObservedBySupervisor,
    ReportedByClient,
}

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
        let scope = match &self.state {
            LeaseState::Attached { scope } => Some(scope),
            LeaseState::Suspended { scope, .. } => scope.as_ref(),
            _ => None,
        };
        if let Some(scope) = scope {
            let boot = match scope {
                WorkloadScope::LinuxCgroup { boot_id, .. } => boot_id,
                WorkloadScope::DarwinTracked { root } => &root.boot_id,
            };
            if *boot != self.boot_id {
                return Err(SessionBootMismatch);
            }
        }
        Ok(())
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseReference {
    pub lease_id: LeaseId,
    pub generation: Generation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedExit {
    pub status: ExitStatus,
    pub provenance: ResultProvenance,
}
