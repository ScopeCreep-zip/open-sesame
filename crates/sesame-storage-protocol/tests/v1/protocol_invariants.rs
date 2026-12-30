//! Wire-protocol invariants. Platform and transport independent.
//!
//! A credential's own width, erasure and redaction are pinned beside its
//! type (`sesame_types::v1::sensitive`, and each credential's module).

use sesame_storage_protocol::v1::session::{AttachToken, StageRequest};
use sesame_storage_protocol::v1::{
    ApplyRequest, CancelRequest, CancelResponse, HelperCall, HelperError, HelperErrorCode,
    HelperOperation, HelperRequest, HelperResponse, HelperResult, InspectRequest, MAX_MESSAGE_SIZE,
    PROTOCOL_VERSION,
};
use sesame_storage_types::v1::authorization::{
    AUTHORIZATION_EXTERNAL_FORM_LENGTH, AuthorizationEvidence, AuthorizationExternalFormBytes,
};
use sesame_storage_types::v1::operation::{ActionId, OperationState, OperationStatus};
use sesame_storage_types::v1::plan::{
    AuthorizationRequirement, InterruptionRequirement, OperationId, PLAN_TOKEN_LIFETIME_SECS,
    PlanId, PlanToken,
};
use sesame_types::v1::AuthorizationInteraction;
use sesame_types::v1::exact::DecodeError;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::exact::test_seams::{complete, refuses};

#[expect(dead_code, reason = "each test of the protocol states a part of them")]
#[path = "literals.rs"]
mod literals;
use literals::{EVIDENCE, NEGOTIATE, apply, envelope, id, lease, numbered, refusal, secret};

/// The identifier [`id`] encodes.
fn uuid() -> uuid::Uuid {
    uuid::Uuid::from_bytes(*b"0123456789abcdef")
}

#[test]
fn a_request_carrying_credentials_is_opaque_and_keeps_their_bytes() {
    let evidence = || AuthorizationEvidence {
        proof: Some(AuthorizationExternalFormBytes::new([0xa5; 32])),
        interaction: AuthorizationInteraction::Allowed,
    };
    let request = HelperRequest {
        request_id: Identifier::new("r").unwrap(),
        operation: HelperOperation::Apply(ApplyRequest {
            plan_id: PlanId::from_uuid(uuid()),
            token: PlanToken::from_entropy([0x42; 32]),
            authorization: evidence(),
        }),
    };
    assert_eq!(format!("{request:?}"), "HelperRequest([REDACTED])");
    assert_eq!(
        format!("{:?}", request.operation),
        "HelperOperation([REDACTED])"
    );
    // `{0: proof, 1: 1}`: the same request as its helper reads it.
    let proven = [&[0xa2, 0x00][..], &secret(0xa5), &[0x01, 0x01]].concat();
    complete(&envelope(&apply(&proven)), |parsed: &HelperRequest| {
        let HelperOperation::Apply(apply) = &parsed.operation else {
            panic!("expected Apply")
        };
        assert_eq!(apply.plan_id, PlanId::from_uuid(uuid()));
        assert_eq!(apply.token, PlanToken::from_entropy([0x42; 32]));
        assert_eq!(apply.authorization, evidence());
    });
}

#[test]
fn malformed_or_client_authored_authority_is_rejected() {
    let applying = |token: &[u8], evidence: &[u8], more: &[u8]| {
        let fields = if more.is_empty() { 0xa3 } else { 0xa4 };
        envelope(&numbered(
            3,
            &[
                &[fields, 0x00],
                &id(),
                &[0x01],
                token,
                &[0x02],
                evidence,
                more,
            ],
        ))
    };
    let token = secret(1);
    complete(&applying(&token, EVIDENCE, &[]), |_: &HelperRequest| {});
    for forged in [
        // A token of one byte, a proof that is a text, an interaction past
        // the last, and a right named inside the evidence.
        applying(&[0x41, 0x01], EVIDENCE, &[]),
        applying(&token, b"\xa2\x00\x66secret\x01\x00", &[]),
        applying(&token, &[0xa1, 0x01, 0x02], &[]),
        applying(&token, b"\xa2\x01\x00\x02\x69arbitrary", &[]),
        // A right, an effect and a native action beside the evidence.
        applying(&token, EVIDENCE, b"\x03\x69arbitrary"),
        applying(&token, EVIDENCE, &[0x03, 0x81, 0x0d]),
        applying(&token, EVIDENCE, b"\x03\x62rm"),
    ] {
        refuses::<HelperRequest>(&forged);
        assert!(HelperRequest::decode(&Governance::start().scope(), &forged).is_err());
    }
}

#[test]
fn partial_entropy_never_publishes_a_token() {
    let partial = |bytes: &mut [u8; 32]| {
        assert_eq!(*bytes, [0; 32]);
        bytes[..17].fill(173);
        Err("entropy unavailable")
    };
    assert_eq!(
        PlanToken::try_generate(partial).unwrap_err(),
        "entropy unavailable"
    );
    assert_eq!(
        AttachToken::try_generate(partial).unwrap_err(),
        "entropy unavailable"
    );
}

/// `{0: version, 1: {0: lease, 1: token}}`: a stage's handoff.
fn handoff(version: u8) -> Vec<u8> {
    [
        &[0xa2, 0x00, version, 0x01, 0xa2, 0x00][..],
        &lease(),
        &[0x01],
        &secret(7),
    ]
    .concat()
}

#[test]
fn stage_handoff_has_its_own_bound_and_direction() {
    let owner = Governance::start();
    let scope = owner.scope::<StageRequest>();
    assert_eq!(scope.bytes(), 16_384);
    assert_eq!(PROTOCOL_VERSION, 7);
    let bytes = handoff(7);
    assert!(HelperRequest::decode(&owner.scope(), &bytes).is_err());
    let mut stage = StageRequest {
        protocol_version: PROTOCOL_VERSION,
        attach: StageRequest::decode(&scope, &bytes).unwrap(),
    };
    assert_eq!(stage.attach.token.as_bytes(), &[7; 32]);
    assert_eq!(format!("{stage:?}"), "StageRequest([REDACTED])");
    assert_eq!(stage.encode(&scope).unwrap().as_ref(), bytes.as_slice());
    // Another version is neither written nor read.
    stage.protocol_version -= 1;
    assert_eq!(
        stage.encode(&scope).unwrap_err().codec_class(),
        DecodeError::Unsupported
    );
    assert_eq!(
        StageRequest::decode(&scope, &handoff(6))
            .unwrap_err()
            .codec_class(),
        DecodeError::Unsupported
    );
    let hello = envelope(NEGOTIATE);
    HelperRequest::decode(&owner.scope(), &hello).unwrap();
    assert!(StageRequest::decode(&scope, &hello).is_err());
    assert_eq!(
        StageRequest::decode(&scope, &[&bytes[..], &[0xa0]].concat())
            .unwrap_err()
            .class(),
        "trailing data after record"
    );
    assert_eq!(
        StageRequest::decode(&scope, &vec![0; scope.bytes() + 1])
            .unwrap_err()
            .class(),
        "record exceeds size limit"
    );
}

#[test]
fn every_error_code_is_its_number_and_maps_distinctly() {
    let owner = Governance::start();
    let mut domain = Vec::new();
    for (number, code) in HelperErrorCode::ALL.into_iter().enumerate() {
        let wire = envelope(&refusal(u8::try_from(number).unwrap()));
        complete(&wire, |response: &HelperResponse| {
            let HelperResult::Error(error) = &response.result else {
                panic!("expected error")
            };
            assert_eq!(error.code, code);
            assert_eq!(response.encode(&owner.scope()).unwrap().as_ref(), wire);
        });
        let mapped: sesame_storage_types::v1::error::WorkspaceStorageError =
            HelperError { code }.into();
        domain.push(std::mem::discriminant(&mapped));
    }
    for (index, variant) in domain.iter().enumerate() {
        assert!(!domain[..index].contains(variant), "{index}");
    }
}

#[test]
fn helper_refusals_admit_only_the_code() {
    complete(&[0xa1, 0x00, 0x13], |error: &HelperError| {
        assert_eq!(error.code, HelperErrorCode::Internal);
    });
    for refused in [
        // A message beside the code, a code by name, a message alone, and
        // two codes.
        &b"\xa2\x00\x13\x01\x6eprivate-marker"[..],
        b"\xa1\x00\x6eprivate-marker",
        b"\xa1\x01\x6eprivate-marker",
        &[0xa2, 0x00, 0x13, 0x00, 0x0c],
    ] {
        refuses::<HelperError>(refused);
    }
    let refusal_of = HelperResponse::refusal(
        Some(Identifier::new("r").unwrap()),
        HelperErrorCode::Internal,
    );
    let expected = envelope(&refusal(19));
    assert_eq!(format!("{refusal_of:?}"), "HelperResponse([REDACTED])");
    assert_eq!(
        format!("{:?}", refusal_of.result),
        "HelperResult([REDACTED])"
    );
    let owner = Governance::start();
    let scope = owner.scope();
    assert_eq!(
        refusal_of
            .encode(&scope.within_transport(expected.len()))
            .unwrap()
            .as_ref(),
        expected
    );
    assert!(
        refusal_of
            .encode(&scope.within_transport(expected.len() - 1))
            .is_err()
    );
}

#[test]
fn typed_pairing_accepts_only_its_success_variant() {
    let cancelled = HelperResult::Cancelled(CancelResponse {
        plan_id: PlanId::from_uuid(uuid()),
    });
    assert_eq!(CancelRequest::RESULT, cancelled.variant_name());
    assert!(CancelRequest::response(&cancelled).is_some());
    assert!(InspectRequest::response(&cancelled).is_none());
    assert_ne!(InspectRequest::RESULT, cancelled.variant_name());
}

#[test]
fn status_carries_state_interruption_and_helper_derived_authorization() {
    let status = OperationStatus {
        operation_id: OperationId::from_uuid(uuid()),
        state: OperationState::PendingAuthorization {
            action_id: ActionId::new("action-02").unwrap(),
        },
        pending_interruption: InterruptionRequirement::Reboot,
        authorization: AuthorizationRequirement::Destructive,
    };
    // `[4, {0: {0: operation, 1: [1, {0: "action-02"}], 2: 3, 3: 2}}]`.
    let wire = envelope(&numbered(
        4,
        &[
            &[0xa1, 0x00, 0xa4, 0x00],
            &id(),
            b"\x01\x82\x01\xa1\x00\x69action-02\x02\x03\x03\x02",
        ],
    ));
    complete(&wire, |parsed: &HelperResponse| {
        let HelperResult::Status(response) = &parsed.result else {
            panic!("expected status")
        };
        assert_eq!(response.status, status);
    });
}

#[test]
fn directions_unknown_fields_and_unknown_variants_fail_closed() {
    let owner = Governance::start();
    let scope = owner.scope();
    // `[4, {0: operation}]` asks a status; `[6, {0: plan}]` answers a
    // cancellation. Neither reads as the other direction's envelope.
    let asking = envelope(&numbered(4, &[&[0xa1, 0x00], &id()]));
    let answering = envelope(&numbered(6, &[&[0xa1, 0x00], &id()]));
    HelperRequest::decode(&scope, &asking).unwrap();
    refuses::<HelperResponse>(&asking);
    complete(&answering, |_: &HelperResponse| {});
    assert!(HelperRequest::decode(&scope, &answering).is_err());
    for refused in [
        // An operation past the last, an operation by name, and a second
        // field in a status request.
        envelope(&[0x82, 0x0e, 0xa0]),
        envelope(b"\x82\x66Future\xa0"),
        envelope(&numbered(4, &[&[0xa2, 0x00], &id(), &[0x01, 0x01]])),
    ] {
        assert!(HelperRequest::decode(&scope, &refused).is_err());
    }
}

#[test]
fn protocol_bounds_are_fixed() {
    assert_eq!(MAX_MESSAGE_SIZE, 1024 * 1024);
    assert_eq!(PLAN_TOKEN_LIFETIME_SECS, 300);
    assert_eq!(AUTHORIZATION_EXTERNAL_FORM_LENGTH, 32);
}
