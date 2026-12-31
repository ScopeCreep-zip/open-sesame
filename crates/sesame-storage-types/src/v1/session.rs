//! Shared session status. Membership, launch outcome, and client reports differ.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};

use super::identity::WorkloadScope;
use super::ids::{BootId, Generation, IdempotencyKey, LeaseId, SessionId};
use super::recovery::OperatorAttestation;

/// The primary lease and its separately retained scope evidence share one
/// file contract. Each record must fit independently.
pub enum LeaseRecord {}

impl sesame_types::v1::exact::driver::Contract for LeaseRecord {
    const BYTES: usize = 16 * 1024;
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum SuspensionReason {
    #[cbor(n = 0)]
    RetriesExhausted,
    /// The retry deadline overflowed.
    #[cbor(n = 1)]
    DeadlineOverflow,
    #[cbor(n = 2)]
    KeeperStopped,
    #[cbor(n = 3)]
    ScopeUnavailable,
    #[cbor(n = 4)]
    UnsupportedScope,
    #[cbor(n = 5)]
    MembershipUnrecorded,
    /// The attachment was consumed without evidence of membership.
    #[cbor(n = 6)]
    MembershipUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
#[repr(u8)]
pub enum LeaseState {
    #[cbor(n = 0)]
    Pending,
    /// The token is durably consumed; native membership is unresolved.
    #[cbor(n = 1)]
    Attaching,
    /// Observation failed before the token was consumed.
    #[cbor(n = 2)]
    FifoSuspended {
        #[cbor(n = 0)]
        reason: SuspensionReason,
    },
    #[cbor(n = 3)]
    Attached {
        #[cbor(n = 0)]
        scope: WorkloadScope,
    },
    /// The scope's key is absent where no membership was established.
    #[cbor(n = 4)]
    Suspended {
        #[cbor(n = 0)]
        scope: Option<WorkloadScope>,
        #[cbor(n = 1)]
        reason: SuspensionReason,
    },
    #[cbor(n = 5)]
    Expired,
    #[cbor(n = 6)]
    Released,
    #[cbor(n = 7)]
    MembershipEnded,
    #[cbor(n = 8)]
    InvalidatedByBoot,
    #[cbor(n = 9)]
    OwnershipAbandoned(OperatorAttestation),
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

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum LaunchOutcome {
    #[cbor(n = 0)]
    NotAttempted,
    #[cbor(n = 1)]
    Attempted,
    #[cbor(n = 2)]
    FailedBeforeExec {
        #[cbor(n = 0)]
        errno: i32,
    },
    #[cbor(n = 3)]
    Unknown,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum ExitStatus {
    #[cbor(n = 0)]
    Exited {
        #[cbor(n = 0)]
        code: i32,
    },
    #[cbor(n = 1)]
    Signalled {
        #[cbor(n = 0)]
        signal: i32,
    },
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
#[repr(u8)]
pub enum ResultProvenance {
    #[cbor(n = 0)]
    ObservedBySupervisor,
    #[cbor(n = 1)]
    ReportedByClient,
}

/// A closed record; the exit's key is absent until one is reported.
///
/// A retained scope belongs to the session's boot, which relates two fields
/// and no field's own type states: whoever decodes a status holds it to
/// [`Self::validate`] before reading it.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone)]
pub struct SessionStatus {
    #[cbor(n = 0)]
    pub session_id: SessionId,
    #[cbor(n = 1)]
    pub lease_id: LeaseId,
    #[cbor(n = 2)]
    pub boot_id: BootId,
    #[cbor(n = 3)]
    pub state: LeaseState,
    #[cbor(n = 4)]
    pub launch: LaunchOutcome,
    #[cbor(n = 5)]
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

/// Admission identifies intent without transmitting commands or environments.
/// The native launcher and authenticated coordinator own workload attachment.
/// A closed record.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct SessionAdmission {
    #[cbor(n = 0)]
    pub idempotency_key: IdempotencyKey,
    #[cbor(n = 1)]
    pub target: super::scope::AccountTarget,
    #[cbor(n = 2)]
    pub enrollment_digest: super::digest::ContentDigest,
    #[cbor(n = 3)]
    pub generation: Generation,
}

/// A lease reference includes the issuance generation. Reusing a lease UUID
/// cannot accidentally refer to a newer issuance after durable-state recovery.
/// A closed record.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct LeaseReference {
    #[cbor(n = 0)]
    pub lease_id: LeaseId,
    #[cbor(n = 1)]
    pub generation: Generation,
}

/// How a workload ended and who says so: a closed record.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORTryClone,
)]
pub struct ReportedExit {
    #[cbor(n = 0)]
    pub status: ExitStatus,
    #[cbor(n = 1)]
    pub provenance: ResultProvenance,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::test_seams::{complete, refuses, vector, wire_cases};

    /// The identifier `…000n`, encoded.
    fn id(last: u8) -> Vec<u8> {
        let mut wire = vec![0x50];
        wire.extend_from_slice(&[0; 15]);
        wire.push(last);
        wire
    }

    #[test]
    fn reasons_outcomes_and_exits_are_their_numbers() {
        use SuspensionReason::{
            DeadlineOverflow, KeeperStopped, MembershipUnknown, MembershipUnrecorded,
            RetriesExhausted, ScopeUnavailable, UnsupportedScope,
        };
        wire_cases(&[
            (&[0x00][..], RetriesExhausted),
            (&[0x01], DeadlineOverflow),
            (&[0x02], KeeperStopped),
            (&[0x03], ScopeUnavailable),
            (&[0x04], UnsupportedScope),
            (&[0x05], MembershipUnrecorded),
            (&[0x06], MembershipUnknown),
        ]);
        // `[2, {0: -13}]`: an errno is signed.
        wire_cases(&[
            (&[0x00][..], LaunchOutcome::NotAttempted),
            (&[0x01], LaunchOutcome::Attempted),
            (
                &[0x82, 0x02, 0xa1, 0x00, 0x2c],
                LaunchOutcome::FailedBeforeExec { errno: -13 },
            ),
            (&[0x03], LaunchOutcome::Unknown),
        ]);
        wire_cases(&[
            (
                &[0x82, 0x00, 0xa1, 0x00, 0x07][..],
                ExitStatus::Exited { code: 7 },
            ),
            (
                &[0x82, 0x01, 0xa1, 0x00, 0x09],
                ExitStatus::Signalled { signal: 9 },
            ),
        ]);
        wire_cases(&[
            (&[0x00][..], ResultProvenance::ObservedBySupervisor),
            (&[0x01], ResultProvenance::ReportedByClient),
        ]);
        // `{0: [1, {0: 9}], 1: 0}`.
        vector(
            &ReportedExit {
                status: ExitStatus::Signalled { signal: 9 },
                provenance: ResultProvenance::ObservedBySupervisor,
            },
            &[0xa2, 0x00, 0x82, 0x01, 0xa1, 0x00, 0x09, 0x01, 0x00],
        );
        for refused in [
            // A code past 32 bits, a narrative beside the errno, and a bare
            // failure.
            &[0x82, 0x00, 0xa1, 0x00, 0x1a, 0x80, 0x00, 0x00, 0x00][..],
            b"\x82\x02\xa2\x00\x2c\x01\x66detail",
            &[0x02],
        ] {
            refuses::<ExitStatus>(refused);
            refuses::<LaunchOutcome>(refused);
        }
    }

    #[test]
    fn a_lease_reference_names_its_issuance() {
        // `{0: h'…01', 1: 3}`.
        let wire = [&[0xa2, 0x00][..], &id(1), &[0x01, 0x03]].concat();
        complete(&wire, |reference: &LeaseReference| {
            assert_eq!(*reference.lease_id.as_uuid(), uuid::Uuid::from_u128(1));
            assert_eq!(reference.generation.value(), 3);
        });
        // The nil lease, no generation, and a third field.
        refuses::<LeaseReference>(&[&[0xa2, 0x00][..], &id(0), &[0x01, 0x03]].concat());
        refuses::<LeaseReference>(&[&[0xa1, 0x00][..], &id(1)].concat());
        refuses::<LeaseReference>(&[&[0xa3, 0x00][..], &id(1), &[0x01, 0x03, 0x02, 0x00]].concat());
    }

    /// `{0: session, 1: lease, 2: boot, 3: state, 4: 0}`: a status that never
    /// launched, in `state`.
    fn status(state: &[u8]) -> Vec<u8> {
        [
            &[0xa5, 0x00][..],
            &id(1),
            &[0x01],
            &id(2),
            &[0x02],
            &id(3),
            &[0x03],
            state,
            &[0x04, 0x00],
        ]
        .concat()
    }

    #[test]
    fn a_status_states_every_part_but_an_exit_not_yet_reported() {
        complete(&status(&[0x00]), |status: &SessionStatus| {
            assert_eq!(status.state, LeaseState::Pending);
            assert_eq!(status.launch, LaunchOutcome::NotAttempted);
            assert_eq!(status.exit, None);
            assert_eq!(status.validate(), Ok(()));
        });
        // `[2, {0: 0}]` and `[4, {1: 6}]`: suspended before and after the
        // token was consumed, the latter with no scope.
        complete(
            &status(&[0x82, 0x02, 0xa1, 0x00, 0x00]),
            |status: &SessionStatus| {
                assert_eq!(
                    status.state,
                    LeaseState::FifoSuspended {
                        reason: SuspensionReason::RetriesExhausted
                    }
                );
            },
        );
        complete(
            &status(&[0x82, 0x04, 0xa1, 0x01, 0x06]),
            |status: &SessionStatus| {
                assert_eq!(
                    status.state,
                    LeaseState::Suspended {
                        scope: None,
                        reason: SuspensionReason::MembershipUnknown
                    }
                );
            },
        );
        for refused in [
            // A state past the last, an attachment without its scope, a
            // suspension with a null scope, and a reason as text.
            &[0x0a][..],
            &[0x82, 0x03, 0xa0],
            &[0x82, 0x04, 0xa2, 0x00, 0xf6, 0x01, 0x06],
            b"\x82\x02\xa1\x00\x67timeout",
        ] {
            refuses::<SessionStatus>(&status(refused));
        }
    }
}
