use sesame_storage_types::v1::authorization::principal::{RecoveryPrincipal, UserId};
use sesame_storage_types::v1::recovery::{Abandonment, OperatorAttestation};
use sesame_storage_types::v1::session::{LaunchOutcome, LeaseState, SuspensionReason};
use sesame_types::v1::archive;
use sesame_types::v1::exact::test_seams::{unit_cases, wire_cases};

#[test]
fn storage_outcome_kind_codes_are_closed() {
    use sesame_storage_types::v1::StorageOutcomeKind as Kind;

    unit_cases(
        &[
            (&[0], Kind::Converged),
            (&[1], Kind::Changed),
            (&[2], Kind::Deferred),
            (&[3], Kind::Busy),
            (&[4], Kind::Denied),
            (&[5], Kind::Stale),
            (&[6], Kind::Failed),
            (&[7], Kind::Indeterminate),
        ],
        |kind| kind as u8,
    );
}

#[test]
fn non_directory_codes_are_closed() {
    use sesame_storage_types::v1::diagnostic::NonDirectory;

    unit_cases(
        &[
            (&[0], NonDirectory::RegularFile),
            (&[1], NonDirectory::Symlink),
            (&[2], NonDirectory::Fifo),
            (&[3], NonDirectory::Socket),
            (&[4], NonDirectory::CharacterDevice),
            (&[5], NonDirectory::BlockDevice),
            (&[6], NonDirectory::Unknown),
        ],
        |kind| kind as u8,
    );
}

#[test]
fn storage_diagnostic_codes_preserve_the_observed_fields() {
    use sesame_storage_types::v1::diagnostic::{NonDirectory, StorageDiagnostic as Fact};
    use sesame_storage_types::v1::identity::ResourceUuid;
    use sesame_storage_types::v1::specification::PermissionMode;
    use sesame_storage_types::v1::state::DirectoryOwner;

    let volume = ResourceUuid::new(uuid::Uuid::from_bytes(*b"0123456789abcdef")).unwrap();
    wire_cases(&[
        (
            &[0, 3],
            Fact::NotDirectory {
                kind: NonDirectory::Socket,
            },
        ),
        (
            &[1, 5, 6],
            Fact::Mode {
                expected: PermissionMode::new(5).unwrap(),
                actual: PermissionMode::new(6).unwrap(),
            },
        ),
        (
            &[2, 1, 2, 3, 4],
            Fact::ForeignOwner {
                expected: DirectoryOwner::new(1, 2),
                actual: DirectoryOwner::new(3, 4),
            },
        ),
        (&[3], Fact::EnrolledVolumeMissing),
        (&[4], Fact::EnrolledVolumeMoved),
        (&[5], Fact::DuplicateLabel),
        (&[6], Fact::UnenrolledLabel),
        (&[7], Fact::MalformedIdentity),
        (&[8], Fact::EnrollmentNotApfs),
        (
            b"\x09\x100123456789abcdef",
            Fact::UnenrolledVolume { volume },
        ),
        (b"\x0a\x100123456789abcdef", Fact::ForeignVolume { volume }),
        (&[11], Fact::UnidentifiedMount),
        (&[12], Fact::StalePlist),
        (&[13], Fact::SyntheticConflict),
        (&[14], Fact::FstabConflict),
        (&[15], Fact::LockedVolume),
    ]);
}

#[test]
fn lease_state_codes_preserve_membership_and_attestation() {
    use sesame_storage_types::v1::identity::{ProcessInstance, WorkloadScope};
    use sesame_storage_types::v1::ids::BootId;

    let scope = WorkloadScope::DarwinTracked {
        root: ProcessInstance {
            boot_id: BootId::new(uuid::Uuid::from_bytes(*b"0123456789abcdef")).unwrap(),
            pid: 7,
            start_time: 8,
        },
    };
    wire_cases(&[
        (&[0], LeaseState::Pending),
        (&[1], LeaseState::Attaching),
        (
            &[2, 2],
            LeaseState::FifoSuspended {
                reason: SuspensionReason::KeeperStopped,
            },
        ),
        (
            b"\x03\x01\x100123456789abcdef\x07\x08",
            LeaseState::Attached { scope },
        ),
        (
            &[4, 0, 6],
            LeaseState::Suspended {
                scope: None,
                reason: SuspensionReason::MembershipUnknown,
            },
        ),
        (&[5], LeaseState::Expired),
        (&[6], LeaseState::Released),
        (&[7], LeaseState::MembershipEnded),
        (&[8], LeaseState::InvalidatedByBoot),
        (
            &[9, 1, 7, 1],
            LeaseState::OwnershipAbandoned(OperatorAttestation {
                authenticated_operator: RecoveryPrincipal::Linux {
                    effective_uid: UserId::new(7),
                },
                reason: Abandonment::ManagementTransferred,
            }),
        ),
    ]);
}

#[test]
fn exit_status_codes_distinguish_exit_from_signal() {
    use sesame_storage_types::v1::session::ExitStatus;

    wire_cases(&[
        (&[0, 14], ExitStatus::Exited { code: 7 }),
        (&[1, 18], ExitStatus::Signalled { signal: 9 }),
    ]);
}

#[test]
fn result_provenance_codes_distinguish_observation_from_report() {
    use sesame_storage_types::v1::session::ResultProvenance;

    unit_cases(
        &[
            (&[0], ResultProvenance::ObservedBySupervisor),
            (&[1], ResultProvenance::ReportedByClient),
        ],
        |provenance| provenance as u8,
    );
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
    let abandoned = LeaseState::OwnershipAbandoned(OperatorAttestation {
        authenticated_operator: RecoveryPrincipal::Linux {
            effective_uid: UserId::new(0),
        },
        reason: Abandonment::OwnershipUnresolved,
    });
    assert!(suspended.may_transition_to(&abandoned));
    assert!(!abandoned.retains_mount());
    assert_ne!(abandoned, LeaseState::MembershipEnded);
    assert!(!abandoned.may_transition_to(&LeaseState::Pending));
}

#[test]
fn recovery_policy_codes_preserve_the_retry_boundary() {
    use sesame_storage_types::v1::recovery::RecoveryPolicy;

    unit_cases(
        &[
            (&[0], RecoveryPolicy::VerifyOnly),
            (&[1], RecoveryPolicy::RetryIfPreconditionsUnchanged),
            (&[2], RecoveryPolicy::RequiresFreshAuthorization),
            (&[3], RecoveryPolicy::ManualInterventionOnIndeterminate),
        ],
        |policy| policy as u8,
    );
    assert!(archive::decode::<RecoveryPolicy>(br#""RetryAlways""#).is_err());
}

#[test]
fn abandonment_codes_preserve_the_attested_reason() {
    use sesame_types::v1::exact;

    let cases: &[(&[u8], Abandonment)] = &[
        (&[0], Abandonment::OwnershipUnresolved),
        (&[1], Abandonment::ManagementTransferred),
    ];
    unit_cases(cases, |reason| reason as u8);
    for &(bytes, reason) in cases {
        let attestation = exact::decode::<OperatorAttestation>(&[1, 7, bytes[0]]).unwrap();
        assert_eq!(attestation.reason, reason);
    }
    assert!(archive::decode::<Abandonment>(br#""Completed""#).is_err());
}

#[test]
fn an_attestation_identifies_the_operator_and_cannot_supply_a_narrative() {
    use sesame_types::v1::exact;
    let record = br#"{"authenticated_operator":{"Linux":{"effective_uid":7}},"reason":"OwnershipUnresolved"}"#;
    let operator = archive::decode::<OperatorAttestation>(record).unwrap();
    assert_eq!(
        operator.authenticated_operator.effective_user(),
        UserId::new(7)
    );
    assert_eq!(operator.reason, Abandonment::OwnershipUnresolved);
    assert_eq!(serde_json::to_vec(&operator).unwrap(), record);
    assert_eq!(
        exact::decode::<OperatorAttestation>(&[1, 7, 0]).unwrap(),
        operator
    );
    for bytes in [&[2, 7, 0][..], &[1, 7, 2], &[1, 7], &[1, 7, 0, 0]] {
        assert!(exact::decode::<OperatorAttestation>(bytes).is_err());
    }
    for bytes in [
        br#"{"authenticated_operator":"root","reason":"OwnershipUnresolved"}"#.as_slice(),
        br#"{"authenticated_operator":{"Linux":{"effective_uid":7}},"reason":"private"}"#,
        br#"{"authenticated_operator":{"Linux":{"effective_uid":7,"admin":true}},"reason":"OwnershipUnresolved"}"#,
    ] {
        assert!(archive::decode::<OperatorAttestation>(bytes).is_err());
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
fn restart_uncertainty_survives_serialization() {
    let state = LeaseState::Suspended {
        scope: None,
        reason: SuspensionReason::MembershipUnknown,
    };
    let decoded: LeaseState = archive::decode(&serde_json::to_vec(&state).unwrap()).unwrap();
    assert!(decoded.retains_mount());
    assert_eq!(decoded, state);
}

#[test]
fn suspension_reasons_refuse_text_injection_and_unknown_numbers() {
    use sesame_types::v1::exact;
    let cases: &[(&[u8], SuspensionReason)] = &[
        (&[0], SuspensionReason::RetriesExhausted),
        (&[1], SuspensionReason::DeadlineOverflow),
        (&[2], SuspensionReason::KeeperStopped),
        (&[3], SuspensionReason::ScopeUnavailable),
        (&[4], SuspensionReason::UnsupportedScope),
        (&[5], SuspensionReason::MembershipUnrecorded),
        (&[6], SuspensionReason::MembershipUnknown),
    ];
    unit_cases(cases, |reason| reason as u8);
    for &(bytes, reason) in cases {
        assert_eq!(
            exact::decode::<LeaseState>(&[4, 0, bytes[0]]).unwrap(),
            LeaseState::Suspended {
                scope: None,
                reason
            }
        );
    }
    assert_eq!(
        exact::decode::<LeaseState>(&[2, 0]).unwrap(),
        LeaseState::FifoSuspended {
            reason: SuspensionReason::RetriesExhausted
        }
    );
    for bytes in [
        &[2][..],
        &[2, 7],
        &[4, 0],
        &[4, 0, 7],
        &[4, 2, 0],
        &[2, 1, 0],
    ] {
        assert!(exact::decode::<LeaseState>(bytes).is_err());
    }
    for bytes in [
        br#"{"FifoSuspended":{"reason":"private"}}"#.as_slice(),
        br#"{"Suspended":{"scope":null,"reason":"private"}}"#,
        br#"{"Suspended":{"scope":null,"reason":"KeeperStopped","detail":"private"}}"#,
    ] {
        assert!(archive::decode::<LeaseState>(bytes).is_err());
    }
}

#[test]
fn launch_outcome_codes_preserve_intent_and_native_failure() {
    wire_cases(&[
        (&[0], LaunchOutcome::NotAttempted),
        (&[1], LaunchOutcome::Attempted),
        (&[2, 4], LaunchOutcome::FailedBeforeExec { errno: 2 }),
        (&[3], LaunchOutcome::Unknown),
    ]);
}

#[test]
fn persisted_convergence_cannot_disable_polling_with_a_positive_deadline() {
    use sesame_storage_types::v1::recovery::ConvergencePolicy;
    let malformed = serde_json::json!({
        "deadline": {"secs": 5, "nanos": 0},
        "poll_interval": {"secs": 0, "nanos": 0}
    });
    assert!(archive::decode::<ConvergencePolicy>(malformed.to_string().as_bytes()).is_err());
    let malformed = serde_json::json!({
        "deadline": {"secs": 1, "nanos": 0},
        "poll_interval": {"secs": 2, "nanos": 0}
    });
    assert!(archive::decode::<ConvergencePolicy>(malformed.to_string().as_bytes()).is_err());
}
