//! The number of every operation, result, custody request and refusal, in
//! bytes written by hand. A payload's own form is pinned beside its type;
//! here each is the shortest that its variant admits.

use sesame_storage_protocol::v1::{
    ConditionObservation, CustodyOperation, CustodyResult, HelperErrorCode, HelperOperation,
    HelperResult, MutationResult,
};
use sesame_storage_types::v1::ContentDigest;
use sesame_types::v1::AuditHash;
use sesame_types::v1::exact::test_seams::{BYTES, complete, inspect_cases, string, wire_cases};

#[expect(dead_code, reason = "each test of the protocol states a part of them")]
#[path = "literals.rs"]
mod literals;
use literals::{
    EVIDENCE, NEGOTIATE, SPEC, STATE, acknowledged, apply, authorize_recovery, checkpoint, genesis,
    id, lease, numbered, outcome, plan, refusal, secret, session,
};

#[test]
fn custody_operation_codes() {
    use CustodyOperation as C;
    let enroll = numbered(
        0,
        &[
            &[0xa3, 0x00],
            &genesis(),
            &[0x01],
            &checkpoint(0),
            &[0x02],
            EVIDENCE,
        ],
    );
    let commit = numbered(3, &[&[0xa2, 0x00], &checkpoint(0), &[0x01], &checkpoint(7)]);
    let acknowledge = numbered(4, &[&[0xa1, 0x00], &checkpoint(0)]);
    inspect_cases(
        &[
            (&enroll[..], 0),
            (&[0x01], 1),
            (&[0x82, 0x02, 0xa1, 0x00, 0x09], 2),
            (&commit, 3),
            (&acknowledge, 4),
            // An earlier history, under SHA-256.
            (&[0x82, 0x05, 0xa1, 0x00, 0x01], 5),
        ],
        |operation: &C, &code| match operation {
            C::Enroll {
                genesis,
                initial,
                authorization,
            } => {
                assert_eq!(code, 0);
                assert_eq!(genesis.authority.as_array(), &[5; 32]);
                assert_eq!(initial.sequence, 0);
                assert!(authorization.proof.is_none());
            }
            C::Retained => assert_eq!(code, 1),
            C::Historical { sequence } => assert_eq!((code, *sequence), (2, 9)),
            C::Commit { expected, next } => {
                assert_eq!((code, expected.sequence, next.sequence), (3, 0, 7));
            }
            C::Acknowledge { checkpoint } => assert_eq!((code, checkpoint.sequence), (4, 0)),
            C::Sealed { hash } => assert_eq!((code, *hash), (5, AuditHash::Sha256)),
        },
    );
}

#[test]
fn custody_result_codes() {
    use CustodyResult as C;
    let retained = numbered(
        0,
        &[
            &[0xa3, 0x00],
            &genesis(),
            &[0x01],
            &string(BYTES, &[4; 32]),
            &[0x02],
            &checkpoint(0),
        ],
    );
    let sealed = numbered(2, &[&[0xa1, 0x00], &string(BYTES, &[6; 32])]);
    inspect_cases(
        &[(&retained[..], 0), (&acknowledged(), 1), (&sealed, 2)],
        |result: &C, &code| match result {
            C::Retained {
                genesis,
                custody_authority,
                checkpoint,
            } => {
                assert_eq!(code, 0);
                assert_eq!(genesis.authority.as_array(), &[5; 32]);
                assert_eq!(custody_authority.as_array(), &[4; 32]);
                assert_eq!(checkpoint.sequence, 0);
            }
            C::Acknowledged(ack) => assert_eq!((code, ack.checkpoint.sequence), (1, 0)),
            C::Sealed { journal } => {
                let journal = journal.expect("a journal is held");
                assert_eq!((code, journal.as_array()), (2, &[6; 32]));
            }
        },
    );
}

#[test]
fn helper_operation_codes() {
    use HelperOperation as O;
    let named = |number| numbered(number, &[&[0xa1, 0x00], &id()]);
    let cases = [
        NEGOTIATE.to_vec(),
        numbered(1, &[&[0xa1, 0x00], SPEC]),
        numbered(2, &[&[0xa1, 0x00], SPEC]),
        apply(EVIDENCE),
        named(4),
        named(5),
        numbered(6, &[&[0xa2, 0x00], &id(), &[0x01], &secret(7)]),
        authorize_recovery(),
        numbered(8, &[&[0xa2, 0x00], &lease(), &[0x01], &secret(7)]),
        // Custody of an installation is asked what it retains.
        numbered(9, &[&[0xa2, 0x00], &id(), &[0x01, 0x01]]),
        named(10),
        numbered(11, &[&[0xa0]]),
        // The secrets daemon.
        numbered(12, &[&[0xa2, 0x00, 0x01, 0x01], EVIDENCE]),
        numbered(13, &[&[0xa1, 0x00, 0x01]]),
    ];
    let table: Vec<(&[u8], usize)> = cases
        .iter()
        .enumerate()
        .map(|(code, wire)| (&wire[..], code))
        .collect();
    inspect_cases(&table, |operation: &O, &code| {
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
    });
}

/// Every result under its number, in the table's order, and the refusal
/// after the last.
#[test]
fn helper_result_codes() {
    let unit = b"\xa1\x00\x69a.service";
    let cases = [
        // A hello that offers nothing, with every protection in effect.
        (
            numbered(
                0,
                &[&[0xa4, 0x00, 0x07, 0x01, 0x61, b'v', 0x02, 0x00, 0x03, 0x00]],
            ),
            "Negotiated",
        ),
        (numbered(1, &[&[0xa1, 0x00], STATE]), "Inspected"),
        (numbered(2, &[&[0xa1, 0x00], &plan()]), "Prepared"),
        (numbered(3, &[&[0xa1, 0x00], &outcome()]), "Applied"),
        // `{0: {0: operation, 1: 0, 2: 0, 3: 0}}`: established.
        (
            numbered(
                4,
                &[
                    &[0xa1, 0x00, 0xa4, 0x00],
                    &id(),
                    &[0x01, 0x00, 0x02, 0x00, 0x03, 0x00],
                ],
            ),
            "Status",
        ),
        // `{0: state, 1: true, 2: 0}`: met, with no interruption.
        (
            numbered(5, &[&[0xa3, 0x00], STATE, &[0x01, 0xf5, 0x02, 0x00]]),
            "Verified",
        ),
        (numbered(6, &[&[0xa1, 0x00], &id()]), "Cancelled"),
        (
            numbered(7, &[&[0xa2, 0x00], &id(), &[0x01], &outcome()]),
            "RecoveryAuthorized",
        ),
        (
            numbered(8, &[&[0xa2, 0x00], &lease(), &[0x01], &session()]),
            "Attached",
        ),
        (numbered(9, &[&acknowledged()]), "AuditCustody"),
        (
            numbered(
                10,
                &[
                    &[0xa3, 0x00],
                    &lease(),
                    &[0x01],
                    &secret(7),
                    &[0x02],
                    &session(),
                ],
            ),
            "LeaseIssued",
        ),
        (numbered(11, &[&[0xa1, 0x00, 0x80]]), "Leases"),
        (numbered(12, &[unit]), "ServiceRunning"),
        (numbered(13, &[unit]), "ServiceReloaded"),
        // An I/O error.
        (refusal(21), "Error"),
    ];
    // One literal per row of the table, and the refusal: none is left out,
    // and each literal's own number is its place.
    assert_eq!(cases.len(), 15);
    for (number, (wire, name)) in (0..).zip(&cases) {
        assert_eq!(wire[..2], [0x82, number], "{name}");
        complete(wire, |result: &HelperResult| {
            assert_eq!(result.variant_name(), *name);
        });
    }
}

#[test]
fn helper_error_codes() {
    use HelperErrorCode as E;
    wire_cases(&[
        (&[0][..], E::ProtocolIncompatible),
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
    ]);
    assert_eq!(E::ALL.len(), 22);
}

#[test]
fn condition_observation_codes() {
    let evidence = ContentDigest::from_bytes(*b"0123456789abcdef0123456789abcdef");
    // `[n, {0: h'..'}]`.
    let stated = |number| {
        numbered(
            number,
            &[
                &[0xa1, 0x00],
                &string(BYTES, b"0123456789abcdef0123456789abcdef"),
            ],
        )
    };
    wire_cases(&[
        (&[0][..], ConditionObservation::Unobserved),
        (&stated(1), ConditionObservation::Satisfied { evidence }),
        (&stated(2), ConditionObservation::Unmet { evidence }),
    ]);
}

#[test]
fn mutation_result_codes() {
    wire_cases(&[
        (&[0][..], MutationResult::Succeeded),
        // `[1, {0: 21}]`.
        (
            &[0x82, 0x01, 0xa1, 0x00, 0x15],
            MutationResult::Failed {
                error: HelperErrorCode::IoError,
            },
        ),
    ]);
}
