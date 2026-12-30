//! Every audit action by its number, against bytes written by hand. The
//! tables of `IsolatedResource`, `Refused` and `TransitionRecord` are beside
//! those types.

use sesame_profile::v1::{
    AuditAction as A, IsolatedResource, Refused, transition::TransitionRecord,
};
use sesame_types::v1::exact::identifier::{Identifier, Operation};
use sesame_types::v1::exact::test_seams::{refuses, wire_cases};
use sesame_types::v1::{
    AgentDisconnect, AgentId, AgentType, AuthorizationDenial, AuthorizationRequestId,
    CapabilitySet, Daemon, DaemonId, DelegationId, DelegationRevocation, FederationSessionId,
    FederationTermination, InstallationId, InstallationUuid, KeyRevocation, Namespace, PerMille,
    Principal, ProfileAvailability, ProfileId, SecretAction, SecretOutcome, TransitionExecution,
    TransitionFailure, TransitionId, TransitionIntent, TransitionOutcome, TrustProfileName,
};
use uuid::Uuid;

/// The identifier whose last byte is `n`, and its encoding: a byte string of
/// sixteen bytes.
fn id(n: u8) -> (Uuid, Vec<u8>) {
    let mut wire = vec![0x50];
    wire.extend_from_slice(&[0; 15]);
    wire.push(n);
    (Uuid::from_u128(n.into()), wire)
}

/// Operation 7 on profile 8, asked by daemon 9:
/// `{0: op, 1: target, 2: "work", 3: requester, 4: 0}`.
fn intent() -> (TransitionIntent, Vec<u8>) {
    let value = TransitionIntent {
        operation_id: TransitionId::new(id(7).0).unwrap(),
        target: ProfileId::from_uuid(id(8).0),
        profile: TrustProfileName::try_from("work").unwrap(),
        requested_by: DaemonId::from_uuid(id(9).0),
        desired: ProfileAvailability::Active,
        compensates: None,
    };
    let wire = [
        &[0xa5, 0x00][..],
        &id(7).1,
        &[0x01],
        &id(8).1,
        b"\x02\x64work\x03",
        &id(9).1,
        &[0x04, 0x00],
    ]
    .concat();
    (value, wire)
}

/// Installation 1 in namespace 2, with no organization and no binding:
/// `{0: id, 2: namespace}`.
fn installation() -> (InstallationId, Vec<u8>) {
    let value = InstallationId {
        id: InstallationUuid::from_uuid(id(1).0),
        org_ns: None,
        namespace: Namespace::from_uuid(id(2).0),
        machine_binding: None,
    };
    let wire = [&[0xa2, 0x00][..], &id(1).1, &[0x02], &id(2).1].concat();
    (value, wire)
}

/// `[number, {fields}]`: a variant with fields, `fields` its map whole.
fn action(number: u8, fields: &[&[u8]]) -> Vec<u8> {
    let head: &[u8] = if number < 24 {
        &[0x82, number]
    } else {
        &[0x82, 0x18, number]
    };
    [head, &fields.concat()].concat()
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one literal per audit action, in number order beside its value"
)]
fn every_audit_action_is_its_number_and_its_closed_fields() {
    let (one, two, three) = (id(1), id(2), id(3));
    let (intent, intent_wire) = intent();
    let (installed, installed_wire) = installation();
    let profile = || TrustProfileName::try_from("work").unwrap();
    let work = b"\x64work";
    let read = b"\x64Read";

    // {0: intent, 1: executor, 2: 0, 3: 0}
    let executed = [
        &[0xa4, 0x00][..],
        &intent_wire,
        &[0x01],
        &id(4).1,
        &[0x02, 0x00, 0x03, 0x00],
    ]
    .concat();
    // [0, intent]
    let record = [&[0x82, 0x00][..], &intent_wire].concat();

    let wires = [
        action(0, &[&[0xa1, 0x00], &executed]),
        action(1, &[&[0xa1, 0x00], &record]),
        action(2, &[&[0xa2, 0x00], &one.1, &[0x01, 0x07]]),
        action(3, &[&[0xa2, 0x00], &one.1, &[0x01, 0x08]]),
        action(4, &[&[0xa2, 0x00], &one.1, &[0x01, 0x01]]),
        action(5, &[&[0xa2, 0x00], &one.1, &[0x01, 0x02]]),
        action(6, &[&[0xa2, 0x00], &one.1, &[0x01], &two.1]),
        action(7, &[&[0xa2, 0x00], work, &[0x01, 0x02]]),
        action(8, &[&[0xa2, 0x00], &one.1, b"\x01\x41k"]),
        // The secrets daemon's key, then the user's.
        action(9, &[&[0xa2, 0x00, 0x82, 0x00, 0x01, 0x01, 0x07]]),
        action(10, &[&[0xa2, 0x00, 0x01, 0x01, 0x08]]),
        action(11, &[&[0xa3, 0x00, 0x01, 0x01, 0x00, 0x02, 0x09]]),
        // No key: it is not stated. The user asked.
        action(
            12,
            &[
                &[0xa5, 0x00, 0x03, 0x01],
                work,
                &[0x03],
                &three.1,
                &[0x04, 0x01, 0x05, 0x02],
            ],
        ),
        // {0: sender, 2: [0, {0: "Read"}], 3: 1}
        action(
            13,
            &[
                &[0xa3, 0x00],
                &three.1,
                &[0x02, 0x82, 0x00, 0xa1, 0x00],
                read,
                &[0x03, 0x01],
            ],
        ),
        action(14, &[&[0xa2, 0x00], &one.1, &[0x01, 0x00]]),
        action(15, &[&[0xa2, 0x00], &one.1, &[0x01, 0x01]]),
        action(16, &[&[0xa2, 0x00], &installed_wire, &[0x02, 0xf4]]),
        action(17, &[&[0xa2, 0x00], &one.1, &[0x01], read]),
        action(18, &[&[0xa3, 0x00], &one.1, &[0x01], &two.1, &[0x02, 0xa0]]),
        action(19, &[&[0xa2, 0x00], &one.1, &[0x01, 0x01]]),
        action(20, &[&[0xa1, 0x00], &one.1]),
        action(21, &[&[0xa3, 0x00], &one.1, &[0x01], &two.1, &[0x02, 0x00]]),
        action(22, &[&[0xa2, 0x00], &one.1, &[0x01], &two.1]),
        action(23, &[&[0xa2, 0x00], &one.1, &[0x01], &installed_wire]),
        action(24, &[&[0xa2, 0x00], &one.1, &[0x01, 0x01]]),
        action(25, &[&[0xa1, 0x00, 0x19, 0x03, 0xe8]]),
    ];

    let target = ProfileId::from_uuid(one.0);
    let agent = AgentId::from_uuid(one.0);
    let other = AgentId::from_uuid(two.0);
    let request = AuthorizationRequestId::from_uuid(one.0);
    let delegation = DelegationId::from_uuid(one.0);
    let session = FederationSessionId::from_uuid(one.0);
    let values = [
        A::ProfileTransitionExecuted {
            execution: TransitionExecution {
                intent: intent.clone(),
                executor: DaemonId::from_uuid(id(4).0),
                actual: ProfileAvailability::Active,
                outcome: TransitionOutcome::Applied,
            },
        },
        A::ProfileTransition {
            record: TransitionRecord::Intent(intent),
        },
        A::ProfileActivated {
            target,
            duration_ms: 7,
        },
        A::ProfileDeactivated {
            target,
            duration_ms: 8,
        },
        A::ProfileActivationFailed {
            target,
            reason: TransitionFailure::Unauthorized,
        },
        A::ProfileDeactivationFailed {
            target,
            reason: TransitionFailure::InvalidIntent,
        },
        A::DefaultProfileChanged {
            previous: target,
            current: ProfileId::from_uuid(two.0),
        },
        A::IsolationViolationAttempt {
            from_profile: profile(),
            resource: IsolatedResource::Frecency,
        },
        A::SecretAccessed {
            profile_id: target,
            secret_ref: Identifier::new("k").unwrap(),
        },
        A::KeyRotationStarted {
            principal: Principal::Daemon(Daemon::Secrets),
            generation: 7,
        },
        A::KeyRotationCompleted {
            principal: Principal::User,
            generation: 8,
        },
        A::KeyRevoked {
            daemon: Daemon::Secrets,
            reason: KeyRevocation::DaemonRestarted,
            generation: 9,
        },
        A::SecretOperationAudited {
            action: SecretAction::List,
            profile: profile(),
            key: None,
            requester: DaemonId::from_uuid(three.0),
            requester_principal: Principal::User,
            outcome: SecretOutcome::ProfileNotActive,
        },
        A::BusSendRefused {
            sender: DaemonId::from_uuid(three.0),
            sender_principal: None,
            refused: Refused::Operation {
                name: Operation::new("Read").unwrap(),
            },
            asked_of: Some(Daemon::Secrets),
        },
        A::AgentConnected {
            agent_id: agent,
            agent_type: AgentType::Human,
        },
        A::AgentDisconnected {
            agent_id: agent,
            reason: AgentDisconnect::ConnectionLost,
        },
        A::InstallationCreated {
            id: installed.clone(),
            org: None,
            machine_binding_present: false,
        },
        A::AuthorizationRequired {
            request_id: request,
            operation: Operation::new("Read").unwrap(),
        },
        A::AuthorizationGranted {
            request_id: request,
            delegator: other,
            scope: CapabilitySet::empty(),
        },
        A::AuthorizationDenied {
            request_id: request,
            reason: AuthorizationDenial::Policy,
        },
        A::AuthorizationTimeout {
            request_id: request,
        },
        A::DelegationRevoked {
            delegation_id: delegation,
            revoker: other,
            reason: DelegationRevocation::Expired,
        },
        A::HeartbeatRenewed {
            delegation_id: delegation,
            renewal_source: other,
        },
        A::FederationSessionEstablished {
            session_id: session,
            remote_installation: installed,
        },
        A::FederationSessionTerminated {
            session_id: session,
            reason: FederationTermination::LocallyClosed,
        },
        A::PostureEvaluated {
            composite: PerMille::try_from(1000).unwrap(),
        },
    ];

    let cases: Vec<(&[u8], A)> = wires.iter().map(Vec::as_slice).zip(values).collect();
    wire_cases(&cases);

    for refused in [
        // A report's spelling where a number is: an agent type, a
        // capability, a denial and an operation that begins with a digit.
        action(14, &[&[0xa2, 0x00], &one.1, b"\x01\x65human"]),
        action(
            18,
            &[
                &[0xa3, 0x00],
                &one.1,
                &[0x01],
                &two.1,
                b"\x02\xa1\x65admin\xf6",
            ],
        ),
        action(19, &[&[0xa2, 0x00], &one.1, b"\x01\x66policy"]),
        action(17, &[&[0xa2, 0x00], &one.1, b"\x01\x621x"]),
        // A field no action has, a field missing, and a bare action that
        // has fields.
        action(20, &[&[0xa2, 0x00], &one.1, &[0x01, 0x00]]),
        action(2, &[&[0xa1, 0x00], &one.1]),
        vec![0x14],
        // A secret operation that does not say who asked.
        action(
            12,
            &[
                &[0xa4, 0x00, 0x03, 0x01],
                work,
                &[0x03],
                &three.1,
                &[0x05, 0x02],
            ],
        ),
        // A posture past the whole, and a nil operation in a transition.
        action(25, &[&[0xa1, 0x00, 0x19, 0x03, 0xe9]]),
        action(
            1,
            &[
                &[0xa1, 0x00, 0x82, 0x01, 0xa2, 0x00],
                &id(0).1,
                &[0x01, 0x00],
            ],
        ),
    ] {
        refuses::<A>(&refused);
    }
}
