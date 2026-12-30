//! The lease's states and the storage diagnostics on the wire, and what a
//! lease may become. The tables of a type that has no fields beside it are
//! with that type.

use sesame_storage_types::v1::authorization::principal::{RecoveryPrincipal, UserId};
use sesame_storage_types::v1::recovery::{Abandonment, OperatorAttestation};
use sesame_storage_types::v1::session::{LeaseState, SuspensionReason};
use sesame_types::v1::exact::test_seams::{refuses, vector, wire_cases};

/// The sixteen bytes every identifier of these fixtures holds.
const ID: &[u8; 16] = b"0123456789abcdef";

#[test]
fn non_directory_codes_are_closed() {
    use sesame_storage_types::v1::diagnostic::NonDirectory;

    wire_cases(&[
        (&[0x00][..], NonDirectory::RegularFile),
        (&[0x01], NonDirectory::Symlink),
        (&[0x02], NonDirectory::Fifo),
        (&[0x03], NonDirectory::Socket),
        (&[0x04], NonDirectory::CharacterDevice),
        (&[0x05], NonDirectory::BlockDevice),
        (&[0x06], NonDirectory::Unknown),
    ]);
}

#[test]
fn storage_diagnostic_codes_preserve_the_observed_fields() {
    use sesame_storage_types::v1::diagnostic::{NonDirectory, StorageDiagnostic as Fact};
    use sesame_storage_types::v1::identity::ResourceUuid;
    use sesame_storage_types::v1::specification::PermissionMode;
    use sesame_storage_types::v1::state::DirectoryOwner;

    let volume = ResourceUuid::new(uuid::Uuid::from_bytes(*ID)).unwrap();
    wire_cases(&[
        // `[0, {0: 3}]`, `[1, {0: 5, 1: 6}]` and
        // `[2, {0: {0: 1, 1: 2}, 1: {0: 3, 1: 4}}]`.
        (
            &[0x82, 0x00, 0xa1, 0x00, 0x03][..],
            Fact::NotDirectory {
                kind: NonDirectory::Socket,
            },
        ),
        (
            &[0x82, 0x01, 0xa2, 0x00, 0x05, 0x01, 0x06],
            Fact::Mode {
                expected: PermissionMode::new(5).unwrap(),
                actual: PermissionMode::new(6).unwrap(),
            },
        ),
        (
            &[
                0x82, 0x02, 0xa2, 0x00, 0xa2, 0x00, 0x01, 0x01, 0x02, 0x01, 0xa2, 0x00, 0x03, 0x01,
                0x04,
            ],
            Fact::ForeignOwner {
                expected: DirectoryOwner::new(1, 2),
                actual: DirectoryOwner::new(3, 4),
            },
        ),
        (&[0x03], Fact::EnrolledVolumeMissing),
        (&[0x04], Fact::EnrolledVolumeMoved),
        (&[0x05], Fact::DuplicateLabel),
        (&[0x06], Fact::UnenrolledLabel),
        (&[0x07], Fact::MalformedIdentity),
        (&[0x08], Fact::EnrollmentNotApfs),
        // `[9, {0: volume}]` and `[10, {0: volume}]`.
        (
            b"\x82\x09\xa1\x00\x500123456789abcdef",
            Fact::UnenrolledVolume { volume },
        ),
        (
            b"\x82\x0a\xa1\x00\x500123456789abcdef",
            Fact::ForeignVolume { volume },
        ),
        (&[0x0b], Fact::UnidentifiedMount),
        (&[0x0c], Fact::StalePlist),
        (&[0x0d], Fact::SyntheticConflict),
        (&[0x0e], Fact::FstabConflict),
        (&[0x0f], Fact::LockedVolume),
    ]);
}

fn abandoned(uid: u32, reason: Abandonment) -> LeaseState {
    LeaseState::OwnershipAbandoned(OperatorAttestation {
        authenticated_operator: RecoveryPrincipal::Linux {
            effective_uid: UserId::new(uid),
        },
        reason,
    })
}

#[test]
fn lease_state_codes_preserve_membership_and_attestation() {
    use sesame_storage_types::v1::identity::{ProcessInstance, WorkloadScope};
    use sesame_storage_types::v1::ids::BootId;

    let scope = WorkloadScope::DarwinTracked {
        root: ProcessInstance {
            boot_id: BootId::new(uuid::Uuid::from_bytes(*ID)).unwrap(),
            pid: 7,
            start_time: 8,
        },
    };
    wire_cases(&[
        (&[0x00][..], LeaseState::Pending),
        (&[0x01], LeaseState::Attaching),
        // `[2, {0: 2}]`.
        (
            &[0x82, 0x02, 0xa1, 0x00, 0x02],
            LeaseState::FifoSuspended {
                reason: SuspensionReason::KeeperStopped,
            },
        ),
        // `[3, {0: [1, {0: {0: boot, 1: 7, 2: 8}}]}]`.
        (
            b"\x82\x03\xa1\x00\x82\x01\xa1\x00\xa3\x00\x500123456789abcdef\x01\x07\x02\x08",
            LeaseState::Attached { scope },
        ),
        // `[4, {1: 6}]`: suspended with no scope.
        (
            &[0x82, 0x04, 0xa1, 0x01, 0x06],
            LeaseState::Suspended {
                scope: None,
                reason: SuspensionReason::MembershipUnknown,
            },
        ),
        (&[0x05], LeaseState::Expired),
        (&[0x06], LeaseState::Released),
        (&[0x07], LeaseState::MembershipEnded),
        (&[0x08], LeaseState::InvalidatedByBoot),
        // `[9, {0: [1, {0: 7}], 1: 1}]`.
        (
            &[
                0x82, 0x09, 0xa2, 0x00, 0x82, 0x01, 0xa1, 0x00, 0x07, 0x01, 0x01,
            ],
            abandoned(7, Abandonment::ManagementTransferred),
        ),
    ]);
}

#[test]
fn uncertainty_retains_availability_and_cannot_be_released_as_completion() {
    let suspended = LeaseState::Suspended {
        scope: None,
        reason: SuspensionReason::MembershipUnknown,
    };
    assert!(suspended.retains_mount());
    assert!(!suspended.may_transition_to(&LeaseState::Released));
    assert!(!suspended.may_transition_to(&LeaseState::MembershipEnded));
    let abandoned = abandoned(0, Abandonment::OwnershipUnresolved);
    assert!(suspended.may_transition_to(&abandoned));
    assert!(!abandoned.retains_mount());
    assert_ne!(abandoned, LeaseState::MembershipEnded);
    assert!(!abandoned.may_transition_to(&LeaseState::Pending));
}

#[test]
fn an_attestation_identifies_the_operator_and_cannot_supply_a_narrative() {
    // `{0: [1, {0: 7}], 1: 0}`.
    let operator = OperatorAttestation {
        authenticated_operator: RecoveryPrincipal::Linux {
            effective_uid: UserId::new(7),
        },
        reason: Abandonment::OwnershipUnresolved,
    };
    assert_eq!(
        operator.authenticated_operator.effective_user(),
        UserId::new(7)
    );
    vector(
        &operator,
        &[0xa2, 0x00, 0x82, 0x01, 0xa1, 0x00, 0x07, 0x01, 0x00],
    );
    for refused in [
        // A platform past the last, a reason past the last, no reason, an
        // operator by name, a narrative for a reason, and a claim beside the
        // uid.
        &[0xa2, 0x00, 0x82, 0x02, 0xa1, 0x00, 0x07, 0x01, 0x00][..],
        &[0xa2, 0x00, 0x82, 0x01, 0xa1, 0x00, 0x07, 0x01, 0x02],
        &[0xa1, 0x00, 0x82, 0x01, 0xa1, 0x00, 0x07],
        b"\xa2\x00\x64root\x01\x00",
        b"\xa2\x00\x82\x01\xa1\x00\x07\x01\x67private",
        &[
            0xa2, 0x00, 0x82, 0x01, 0xa2, 0x00, 0x07, 0x01, 0xf5, 0x01, 0x00,
        ],
    ] {
        refuses::<OperatorAttestation>(refused);
    }
}

#[test]
fn only_unconsumed_leases_can_end_by_fifo_or_timeout() {
    let fifo = LeaseState::FifoSuspended {
        reason: SuspensionReason::KeeperStopped,
    };
    let unresolved = LeaseState::Suspended {
        scope: None,
        reason: SuspensionReason::MembershipUnknown,
    };
    assert!(LeaseState::Pending.may_transition_to(&fifo));
    assert!(LeaseState::Pending.may_transition_to(&LeaseState::Attaching));
    assert!(LeaseState::Attaching.may_transition_to(&unresolved));
    assert!(!LeaseState::Attaching.may_transition_to(&fifo));
    assert!(!fifo.may_transition_to(&LeaseState::Attaching));
    assert!(fifo.retains_mount());
    for state in [LeaseState::Pending, fifo] {
        assert!(state.unconsumed());
        assert!(state.may_transition_to(&LeaseState::Released));
        assert!(state.may_transition_to(&LeaseState::Expired));
    }
    for state in [
        LeaseState::Attaching,
        unresolved,
        LeaseState::Released,
        LeaseState::Expired,
    ] {
        assert!(!state.unconsumed());
        assert!(!state.may_transition_to(&LeaseState::Released));
        assert!(!state.may_transition_to(&LeaseState::Expired));
    }
}

#[test]
fn suspension_reasons_refuse_text_injection_and_unknown_numbers() {
    // Each reason, in a suspension that established no scope: `[4, {1: n}]`.
    for (code, reason) in [
        (0, SuspensionReason::RetriesExhausted),
        (1, SuspensionReason::DeadlineOverflow),
        (2, SuspensionReason::KeeperStopped),
        (3, SuspensionReason::ScopeUnavailable),
        (4, SuspensionReason::UnsupportedScope),
        (5, SuspensionReason::MembershipUnrecorded),
        (6, SuspensionReason::MembershipUnknown),
    ] {
        let state = LeaseState::Suspended {
            scope: None,
            reason,
        };
        assert!(state.retains_mount());
        vector(&state, &[0x82, 0x04, 0xa1, 0x01, code]);
    }
    for refused in [
        // A suspension stated bare, a reason past the last in either
        // suspension, none at all, a null scope, a narrative for the reason
        // and one beside it.
        &[0x02][..],
        &[0x82, 0x02, 0xa1, 0x00, 0x07],
        &[0x82, 0x04, 0xa1, 0x01, 0x07],
        &[0x82, 0x04, 0xa0],
        &[0x82, 0x04, 0xa2, 0x00, 0xf6, 0x01, 0x06],
        b"\x82\x02\xa1\x00\x67private",
        b"\x82\x04\xa2\x01\x02\x02\x67private",
    ] {
        refuses::<LeaseState>(refused);
    }
}
