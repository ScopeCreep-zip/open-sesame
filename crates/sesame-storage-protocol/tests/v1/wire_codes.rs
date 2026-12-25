use sesame_storage_protocol::v1::{
    ConditionObservation, HelperCapability, HelperErrorCode, MutationResult, service::ServiceEnd,
};
use sesame_storage_types::v1::ContentDigest;
use sesame_types::v1::exact::test_seams::{inspect_cases, unit_cases, wire_cases};

const ID: &[u8] = b"\x100123456789abcdef";
const OTHER: &[u8] = b"\x10fedcba9876543210";
const TOKEN: &[u8] = &[7; 32];
const CHECKPOINT: &[u8] = &[0; 131];

fn genesis() -> Vec<u8> {
    // Schema, hash, log, installation, authority and signature.
    [&[2, 0], ID, OTHER, &[5; 32], &[6; 64]].concat()
}

#[test]
fn custody_operation_codes() {
    use sesame_storage_protocol::v1::CustodyOperation as C;
    let origin = genesis();
    let mut next = [0; 131];
    next[33] = 7;
    inspect_cases(
        &[
            (&[&[0][..], &origin, CHECKPOINT, &[0, 0]].concat(), 0),
            (&[1], 1),
            (&[2, 9], 2),
            (&[&[3], CHECKPOINT, &next].concat(), 3),
            (&[&[4], CHECKPOINT].concat(), 4),
        ],
        |operation: C, &code| match operation {
            C::Enroll {
                genesis,
                initial,
                authorization,
            } => {
                assert_eq!(code, 0);
                assert_eq!(genesis.authority, [5; 32]);
                assert_eq!(initial.sequence, 0);
                assert!(authorization.proof.is_none());
            }
            C::Retained => assert_eq!(code, 1),
            C::Historical { sequence } => assert_eq!((code, sequence), (2, 9)),
            C::Commit { expected, next } => {
                assert_eq!((code, expected.sequence, next.sequence), (3, 0, 7));
            }
            C::Acknowledge { checkpoint } => assert_eq!((code, checkpoint.sequence), (4, 0)),
        },
    );
}

#[test]
fn custody_result_codes() {
    use sesame_storage_protocol::v1::CustodyResult as C;
    let origin = genesis();
    inspect_cases(
        &[
            (&[&[0][..], &origin, &[4; 32], CHECKPOINT].concat(), 0),
            (&[&[1], CHECKPOINT, &[3; 64]].concat(), 1),
        ],
        |result: C, &code| match result {
            C::Retained {
                genesis,
                custody_authority,
                checkpoint,
            } => {
                assert_eq!(code, 0);
                assert_eq!(genesis.authority, [5; 32]);
                assert_eq!(custody_authority, [4; 32]);
                assert_eq!(checkpoint.sequence, 0);
            }
            C::Acknowledged(ack) => assert_eq!((code, ack.checkpoint.sequence), (1, 0)),
        },
    );
}

#[test]
fn helper_operation_codes() {
    use sesame_storage_protocol::v1::HelperOperation as O;
    let spec: &[u8] = b"\x02/w\x01a\x01\x00\x00\x01v\x00\xed\x03\x00\x00";
    inspect_cases(
        &[
            (b"\x00\x06\x01v", 0),
            (&[&[1], spec].concat(), 1),
            (&[&[2], spec].concat(), 2),
            (&[&[3], ID, TOKEN, &[0, 0]].concat(), 3),
            (&[&[4], ID].concat(), 4),
            (&[&[5], ID].concat(), 5),
            (&[&[6], ID, TOKEN].concat(), 6),
            (&[&[7], ID, &[0, 1]].concat(), 7),
            (&[&[8], ID, &[1], TOKEN].concat(), 8),
            (&[&[9], ID, &[1]].concat(), 9),
            (&[&[10], ID].concat(), 10),
            (&[11], 11),
            (&[12, 1, 0, 0], 12),
            (&[13, 1], 13),
        ],
        |operation: O, &code| {
            let observed = match operation {
                O::Negotiate(_) => 0,
                O::Inspect(_) => 1,
                O::Prepare(_) => 2,
                O::Apply(_) => 3,
                O::Status(_) => 4,
                O::Verify(_) => 5,
                O::Cancel(_) => 6,
                O::AuthorizeRecovery(_) => 7,
                O::Attach(_) => 8,
                O::AuditCustody(_) => 9,
                O::IssueLease(_) => 10,
                O::ListLeases(_) => 11,
                O::RunService(_) => 12,
                O::ReloadService(_) => 13,
            };
            assert_eq!(observed, code);
        },
    );
}

#[test]
fn helper_result_codes() {
    use sesame_storage_protocol::v1::HelperResult;
    let state: &[u8] = &[2, 3, 4, 3, 2, 5, 1, 1, 0, 1, 0, 1, 0];
    let status = [OTHER, ID, OTHER, &[0, 0, 0]].concat();
    let outcome = [ID, state, &[0; 4]].concat();
    inspect_cases(
        &[
            (b"\x00\x06\x01v\x00\x00\x00", "Negotiated"),
            (&[&[1], state].concat(), "Inspected"),
            (&[&[2], ID, TOKEN, &[0; 64], &[0; 8]].concat(), "Prepared"),
            (&[&[3][..], &outcome].concat(), "Applied"),
            (&[&[4], ID, &[4, 0, 0]].concat(), "Status"),
            (&[&[5], state, &[1, 0]].concat(), "Verified"),
            (&[&[6], ID].concat(), "Cancelled"),
            (&[&[7], ID, &outcome].concat(), "RecoveryAuthorized"),
            (&[&[8], ID, &[1], &status].concat(), "Attached"),
            (&[&[9, 1], CHECKPOINT, &[3; 64]].concat(), "AuditCustody"),
            (&[&[10], ID, &[1], TOKEN, &status].concat(), "LeaseIssued"),
            (&[11, 0], "Leases"),
            (b"\x0c\x09a.service", "ServiceRunning"),
            (b"\x0d\x09a.service", "ServiceReloaded"),
            (&[14, 21], "Error"),
        ],
        |result: HelperResult, &name| assert_eq!(result.variant_name(), name),
    );
}

#[test]
fn helper_capability_codes() {
    use HelperCapability as C;
    unit_cases(
        &[
            (&[0], C::Inspect),
            (&[1], C::Plan),
            (&[2], C::Apply),
            (&[3], C::Verify),
            (&[4], C::Status),
            (&[5], C::Cancel),
            (&[6], C::AuthorizeRecovery),
            (&[7], C::Attach),
            (&[8], C::AuditCustody),
            (&[9], C::Lease),
            (&[10], C::Service),
        ],
        |value| value as u8,
    );
}

#[test]
fn helper_error_codes() {
    use HelperErrorCode as E;
    unit_cases(
        &[
            (&[0], E::ProtocolIncompatible),
            (&[1], E::NotNegotiated),
            (&[2], E::CapabilityUnavailable),
            (&[3], E::AuthenticationFailed),
            (&[4], E::AuthorizationRequired),
            (&[5], E::AuthorizationDenied),
            (&[6], E::AuthorizationCancelled),
            (&[7], E::AuthorizationInvalid),
            (&[8], E::AuthorizationExpired),
            (&[9], E::AuthorizationFailed),
            (&[10], E::UnexpectedAuthorization),
            (&[11], E::StalePlan),
            (&[12], E::Conflict),
            (&[13], E::PreconditionUnmet),
            (&[14], E::MutationBusy),
            (&[15], E::PendingAuthorization),
            (&[16], E::RecoveryRequired),
            (&[17], E::UnknownOperation),
            (&[18], E::Unsupported),
            (&[19], E::Internal),
            (&[20], E::InvalidRequest),
            (&[21], E::IoError),
        ],
        |value| value as u8,
    );
}

#[test]
fn service_end_codes() {
    wire_cases(&[
        (&[0], ServiceEnd::Success),
        (&[1, 7], ServiceEnd::Exited { status: 7 }),
        (
            b"\x02\x03e\xcc\x81",
            ServiceEnd::Failed {
                result: "e\u{301}".into(),
            },
        ),
    ]);
    assert!(sesame_types::v1::exact::decode::<ServiceEnd>(b"\x02\x01\xff").is_err());
}

#[test]
fn condition_observation_codes() {
    let evidence = ContentDigest::from_bytes(*b"0123456789abcdef0123456789abcdef");
    wire_cases(&[
        (&[0], ConditionObservation::Unobserved),
        (
            b"\x010123456789abcdef0123456789abcdef",
            ConditionObservation::Satisfied { evidence },
        ),
        (
            b"\x020123456789abcdef0123456789abcdef",
            ConditionObservation::Unmet { evidence },
        ),
    ]);
}

#[test]
fn mutation_result_codes() {
    wire_cases(&[
        (&[0], MutationResult::Succeeded),
        (
            &[1, 21],
            MutationResult::Failed {
                error: HelperErrorCode::IoError,
            },
        ),
    ]);
}
