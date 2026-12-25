use sesame_profile::v1::{AuditAction, IsolatedResource, Refused, transition::TransitionRecord};
use sesame_types::v1::exact::test_seams::{inspect_cases, unit_cases};
use sesame_types::v1::{ProfileAvailability, TransitionUncertainty};
use uuid::Uuid;

const ID: &[u8] = b"\x100123456789abcdef";
const OTHER: &[u8] = b"\x10fedcba9876543210";
const INTENT: &[u8] = b"\x100123456789abcdef\x10fedcba9876543210\x01p\x10abcdefghijklmnop\x00\x00";

#[test]
fn isolated_resource_codes() {
    use IsolatedResource as R;
    unit_cases(
        &[
            (&[0], R::Clipboard),
            (&[1], R::Secrets),
            (&[2], R::Frecency),
            (&[3], R::Extensions),
            (&[4], R::WindowList),
        ],
        |value| value as u8,
    );
}

#[test]
fn refusal_codes() {
    inspect_cases(
        &[(b"\x00\x04Read", 0), (&[1, 7], 1)],
        |value: Refused, &code| match value {
            Refused::Operation { name } => assert_eq!((code, name.as_ref()), (0, "Read")),
            Refused::SessionClosed { refusals } => assert_eq!((code, refusals), (1, 7)),
        },
    );
}

#[test]
fn transition_record_codes() {
    let intent = [&[0], INTENT].concat();
    let unresolved = [&[1], ID, &[3]].concat();
    inspect_cases(
        &[(&intent, 0), (&unresolved, 1)],
        |value: TransitionRecord, &code| {
            let id = Uuid::from_bytes(*b"0123456789abcdef");
            match value {
                TransitionRecord::Intent(intent) => {
                    assert_eq!(code, 0);
                    assert_eq!(intent.operation_id, id);
                    assert_eq!(intent.profile.as_ref(), "p");
                    assert_eq!(intent.desired, ProfileAvailability::Active);
                    assert_eq!(intent.compensates, None);
                }
                TransitionRecord::Unresolved {
                    operation_id,
                    reason,
                } => {
                    assert_eq!(code, 1);
                    assert_eq!(operation_id, id);
                    assert_eq!(reason, TransitionUncertainty::Interrupted);
                }
            }
        },
    );
}

#[test]
fn audit_security_fields_refuse_report_spellings() {
    use sesame_types::v1::archive;

    let connected = r#"{"AgentConnected":{"agent_id":"00000000-0000-0000-0000-000000000001","agent_type":"Human"}}"#;
    let granted = concat!(
        r#"{"AuthorizationGranted":{"request_id":"00000000-0000-0000-0000-000000000002","#,
        r#""delegator":"00000000-0000-0000-0000-000000000001","#,
        r#""scope":{"capabilities":[{"Delegate":{"max_depth":1,"scope":{"capabilities":["Admin"]}}}]}}}"#
    );
    for (record, internal, report) in [
        (connected, "Human", "human"),
        (granted, "Delegate", "delegate"),
        (granted, "Admin", "admin"),
    ] {
        let action = archive::decode::<AuditAction>(record.as_bytes()).unwrap();
        assert_eq!(serde_json::to_string(&action).unwrap(), record);
        let invalid = record.replace(internal, report);
        assert!(archive::decode::<AuditAction>(invalid.as_bytes()).is_err());
    }
}

#[test]
fn audit_action_codes() {
    use AuditAction as A;
    let installation = [ID, &[0], OTHER, &[0]].concat();
    inspect_cases(
        &[
            (&[&[0], INTENT, OTHER, &[0, 0]].concat(), 0),
            (&[&[1, 0], INTENT].concat(), 1),
            (&[&[2], ID, &[7]].concat(), 2),
            (&[&[3], ID, &[8]].concat(), 3),
            (&[&[4], ID, &[1]].concat(), 4),
            (&[&[5], ID, &[2]].concat(), 5),
            (&[&[6], ID, OTHER].concat(), 6),
            (b"\x07\x01p\x02", 7),
            (&[&[8], ID, b"\x01k"].concat(), 8),
            (&[9, 0, 1, 7], 9),
            (&[10, 0, 1, 8], 10),
            (&[11, 1, 0, 9], 11),
            (&[&[12, 0, 1, b'p', 0][..], ID, &[0, 0]].concat(), 12),
            (&[&[13], ID, &[0, 1, 7, 0]].concat(), 13),
            (&[&[14], ID, &[0]].concat(), 14),
            (&[&[15], ID, &[1]].concat(), 15),
            (&[&[16][..], &installation, &[0, 0]].concat(), 16),
            (&[&[17], ID, b"\x04Read"].concat(), 17),
            (&[&[18], ID, OTHER, &[0]].concat(), 18),
            (&[&[19], ID, &[1]].concat(), 19),
            (&[&[20], ID].concat(), 20),
            (&[&[21], ID, OTHER, &[0]].concat(), 21),
            (&[&[22], ID, OTHER].concat(), 22),
            (&[&[23], ID, &installation].concat(), 23),
            (&[&[24], ID, &[1]].concat(), 24),
            (&[25, 0xe8, 7], 25),
        ],
        |action: A, &code| {
            let observed = match action {
                A::ProfileTransitionExecuted { .. } => 0,
                A::ProfileTransition { .. } => 1,
                A::ProfileActivated { .. } => 2,
                A::ProfileDeactivated { .. } => 3,
                A::ProfileActivationFailed { .. } => 4,
                A::ProfileDeactivationFailed { .. } => 5,
                A::DefaultProfileChanged { .. } => 6,
                A::IsolationViolationAttempt { .. } => 7,
                A::SecretAccessed { .. } => 8,
                A::KeyRotationStarted { .. } => 9,
                A::KeyRotationCompleted { .. } => 10,
                A::KeyRevoked { .. } => 11,
                A::SecretOperationAudited { .. } => 12,
                A::BusSendRefused { .. } => 13,
                A::AgentConnected { .. } => 14,
                A::AgentDisconnected { .. } => 15,
                A::InstallationCreated { .. } => 16,
                A::AuthorizationRequired { .. } => 17,
                A::AuthorizationGranted { .. } => 18,
                A::AuthorizationDenied { .. } => 19,
                A::AuthorizationTimeout { .. } => 20,
                A::DelegationRevoked { .. } => 21,
                A::HeartbeatRenewed { .. } => 22,
                A::FederationSessionEstablished { .. } => 23,
                A::FederationSessionTerminated { .. } => 24,
                A::PostureEvaluated { .. } => 25,
            };
            assert_eq!(observed, code);
        },
    );
}
