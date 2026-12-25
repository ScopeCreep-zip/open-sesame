//! Wire-protocol invariants. Platform and transport independent.

use sesame_storage_protocol::v1::session::AttachToken;
use sesame_storage_protocol::v1::{
    ApplyRequest, CancelRequest, CancelResponse, HelperCall, HelperError, HelperErrorCode,
    HelperOperation, HelperRequest, HelperResponse, HelperResult, InspectRequest, MAX_MESSAGE_SIZE,
    StatusRequest, StatusResponse,
};
use sesame_storage_types::v1::authorization::{
    AUTHORIZATION_EXTERNAL_FORM_LENGTH, AuthorizationEvidence, AuthorizationExternalFormBytes,
};
use sesame_storage_types::v1::operation::{ActionId, OperationState, OperationStatus};
use sesame_storage_types::v1::plan::{
    AuthorizationRequirement, InterruptionRequirement, OperationId, PLAN_TOKEN_LIFETIME_SECS,
    PlanId, PlanToken,
};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::{DecodeOwned, Encode, Payload};
use sesame_types::v1::{AuthorizationInteraction, GuardedRecord, archive};

fn plan_id() -> PlanId {
    PlanId::from_uuid(uuid::Uuid::from_u128(
        0x0190_a5d8_0000_7000_8000_0000_0000_0001,
    ))
}

fn operation_id() -> OperationId {
    OperationId::from_uuid(uuid::Uuid::from_u128(
        0x0190_a5d8_0000_7000_8000_0000_0000_0002,
    ))
}

fn token(seed: u8) -> PlanToken {
    PlanToken::from_entropy([seed; 32])
}

fn proof(seed: u8) -> AuthorizationExternalFormBytes {
    AuthorizationExternalFormBytes::new([seed; AUTHORIZATION_EXTERNAL_FORM_LENGTH])
}

fn round_trip<T: archive::Record<Storage = GuardedRecord> + Encode + DecodeOwned>(value: &T) -> T {
    let owner = Governance::start();
    let scope = owner.scope::<T::Limits>();
    let bytes = archive::encode_guarded(&scope, value).unwrap();
    archive::decode_record(&scope, bytes.as_ref()).unwrap()
}

#[test]
fn apply_preserves_fixed_authority_bytes_exactly() {
    let evidence = || AuthorizationEvidence {
        proof: Some(proof(0xa5)),
        interaction: AuthorizationInteraction::Allowed,
    };
    let request = HelperRequest {
        request_id: "request".into(),
        operation: HelperOperation::Apply(ApplyRequest {
            plan_id: plan_id(),
            token: token(0x42),
            authorization: evidence(),
        }),
    };
    assert_eq!(format!("{request:?}"), "HelperRequest([REDACTED])");
    assert_eq!(
        format!("{:?}", request.operation),
        "HelperOperation([REDACTED])"
    );
    let parsed = round_trip(&request);
    let HelperOperation::Apply(apply) = parsed.operation else {
        panic!("expected Apply")
    };
    assert_eq!(apply.plan_id, plan_id());
    assert_eq!(apply.token, token(0x42));
    assert_eq!(apply.authorization, evidence());
}

#[test]
fn malformed_or_client_authored_authority_is_rejected() {
    let plan = plan_id();
    let full_token = serde_json::to_string(&token(1)).unwrap();
    let none = r#"{"proof":null,"interaction":"Refused"}"#;
    for input in [
        format!(
            r#"{{"request_id":"r","operation":{{"Apply":{{"plan_id":"{plan}","token":[1],"authorization":{none}}}}}}}"#
        ),
        format!(
            r#"{{"request_id":"r","operation":{{"Apply":{{"plan_id":"{plan}","token":{full_token},"authorization":{{"proof":"secret","interaction":"Refused"}}}}}}}}"#
        ),
        format!(
            r#"{{"request_id":"r","operation":{{"Apply":{{"plan_id":"{plan}","token":{full_token},"authorization":{{"proof":null,"interaction":"Always"}}}}}}}}"#
        ),
        format!(
            r#"{{"request_id":"r","operation":{{"Apply":{{"plan_id":"{plan}","token":{full_token},"authorization":{{"proof":null,"interaction":"Refused","right":"arbitrary"}}}}}}}}"#
        ),
        format!(
            r#"{{"request_id":"r","operation":{{"Apply":{{"plan_id":"{plan}","token":{full_token},"authorization":{none},"right":"arbitrary"}}}}}}"#
        ),
        format!(
            r#"{{"request_id":"r","operation":{{"Apply":{{"plan_id":"{plan}","token":{full_token},"authorization":{none},"effects":["DestroyStorage"]}}}}}}"#
        ),
        format!(
            r#"{{"request_id":"r","operation":{{"Apply":{{"plan_id":"{plan}","token":{full_token},"authorization":{none},"native_action":"rm"}}}}}}"#
        ),
    ] {
        assert!(HelperRequest::decode(&Governance::start().scope(), input.as_bytes()).is_err());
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

#[test]
fn stage_handoff_has_its_own_bound_and_direction() {
    use sesame_storage_protocol::v1::session::StageRequest;
    let owner = Governance::start();
    let scope = owner.scope::<StageRequest>();
    assert_eq!(scope.bytes(), 16_384);
    let mut bytes = format!(
        r#"{{"protocol_version":6,"attach":{{"lease":{{"lease_id":"0190a5d8-0000-7000-8000-000000000001","generation":0}},"token":[{}]}}}}"#,
        ["7"; 32].join(",")
    ).into_bytes();
    assert!(HelperRequest::decode(&owner.scope(), &bytes).is_err());
    let mut stage = StageRequest {
        protocol_version: sesame_storage_protocol::v1::PROTOCOL_VERSION,
        attach: StageRequest::decode(&scope, &bytes).unwrap(),
    };
    assert_eq!(format!("{stage:?}"), "StageRequest([REDACTED])");
    assert_eq!(stage.encode(&scope).unwrap().as_ref(), bytes.as_slice());
    stage.protocol_version -= 1;
    assert_eq!(
        stage.encode(&scope).unwrap_err().codec_class(),
        sesame_types::v1::exact::DecodeError::Unsupported
    );
    let old = archive::encode_guarded(&scope, &stage).unwrap();
    assert_eq!(
        StageRequest::decode(&scope, old.as_ref())
            .unwrap_err()
            .codec_class(),
        sesame_types::v1::exact::DecodeError::Unsupported
    );
    let hello = br#"{"request_id":"r","operation":{"Negotiate":{"protocol_version":6,"client_version":"1.29.3"}}}"#;
    HelperRequest::decode(&owner.scope(), hello).unwrap();
    assert!(StageRequest::decode(&scope, hello).is_err());
    assert_eq!(
        StageRequest::decode(&scope, &[&bytes[..], b"{}"].concat())
            .unwrap_err()
            .class(),
        "trailing data after record"
    );
    bytes.resize(scope.bytes(), b' ');
    assert_eq!(
        StageRequest::decode(&scope, &bytes)
            .unwrap()
            .token
            .as_bytes(),
        &[7; 32]
    );
    bytes.push(b' ');
    assert_eq!(
        StageRequest::decode(&scope, &bytes).unwrap_err().class(),
        "record exceeds size limit"
    );
}

#[test]
fn credentials_share_exact_width_and_redacted_failures() {
    fn check<T: DecodeOwned + std::fmt::Debug + zeroize::ZeroizeOnDrop>() {
        let valid = format!("[{}]", ["173"; 32].join(","));
        let credential = archive::decode::<T>(valid.as_bytes()).unwrap();
        assert!(!format!("{credential:?}").contains("173"));
        for count in 0..=33 {
            if count != 32 {
                let input = format!("[{}]", vec!["173"; count].join(","));
                assert!(archive::decode::<T>(input.as_bytes()).is_err());
            }
        }
        for bad in [
            "31337",
            "-31337",
            "31337.25",
            "\"private-material\"",
            "null",
            "true",
            "{}",
        ] {
            for input in [bad.to_owned(), format!("[{},{bad}]", ["173"; 31].join(","))] {
                let error = archive::decode::<T>(input.as_bytes()).unwrap_err();
                assert_eq!(error.class(), archive::Class::Data);
                let diagnostic = format!("{error} {error:?}");
                assert!(!diagnostic.contains("31337"));
                assert!(!diagnostic.contains("private-material"));
            }
        }
    }
    check::<PlanToken>();
    check::<AttachToken>();
    check::<AuthorizationExternalFormBytes>();
}

#[test]
fn credential_binary_shapes_and_following_fields_are_exact() {
    #[derive(serde::Serialize)]
    struct Fields {
        plan: PlanToken,
        attach: AttachToken,
        authorization: AuthorizationExternalFormBytes,
        end: u8,
    }
    impl Payload for Fields {
        type Storage = GuardedRecord;
    }
    impl sesame_types::v1::exact::driver::Contract for Fields {
        const BYTES: usize = 98;
    }
    let fields = Fields {
        plan: token(1),
        attach: AttachToken::from_entropy([2; 32]),
        authorization: proof(3),
        end: 4,
    };
    let owner = sesame_types::v1::exact::driver::Governance::start();
    let scope = owner.scope::<Fields>();
    let wire = sesame_types::v1::exact::encode_guarded_bounded(&scope, &fields).unwrap();
    let mut expected = zeroize::Zeroizing::new(Vec::with_capacity(scope.bytes()));
    expected.extend_from_slice(&[1; 32]);
    expected.extend_from_slice(&[2; 32]);
    expected.push(32);
    expected.extend_from_slice(&[3; 32]);
    expected.push(4);
    let expected = sesame_types::v1::GuardedRecord::from(expected);
    assert_eq!(wire, expected);
    let (plan, attach, authorization, end): (
        PlanToken,
        AttachToken,
        AuthorizationExternalFormBytes,
        u8,
    ) = sesame_types::v1::exact::decode(expected.as_ref()).unwrap();
    assert_eq!(plan, fields.plan);
    assert_eq!(attach.as_bytes(), fields.attach.as_bytes());
    assert_eq!(authorization, fields.authorization);
    assert_eq!(end, 4);
}

#[test]
fn proof_debug_and_errors_never_disclose_bytes() {
    let secret = proof(173);
    assert_eq!(
        format!("{secret:?}"),
        "AuthorizationExternalFormBytes([REDACTED])"
    );
    let too_long = format!(
        "[{}]",
        std::iter::repeat_n("173", 33).collect::<Vec<_>>().join(",")
    );
    let error = archive::decode::<AuthorizationExternalFormBytes>(too_long.as_bytes())
        .unwrap_err()
        .to_string();
    assert!(!error.contains("173"));
}

#[test]
fn every_error_code_round_trips_and_maps_distinctly() {
    for code in HelperErrorCode::ALL {
        let wire = round_trip(&HelperResponse {
            request_id: "r".into(),
            result: HelperResult::Error(HelperError { code }),
        });
        let HelperResult::Error(error) = wire.result else {
            panic!("expected error")
        };
        assert_eq!(error.code, code);
        let _: sesame_storage_types::v1::error::WorkspaceStorageError = error.into();
    }
}

#[test]
fn helper_refusals_admit_only_the_code() {
    assert_eq!(sesame_storage_protocol::v1::PROTOCOL_VERSION, 6);
    for input in [
        br#"{"code":"Internal","message":"private-marker"}"#.as_slice(),
        br#"{"code":"private-marker"}"#,
        br#"{"message":"private-marker"}"#,
        br#"{"code":"Internal","code":"Conflict"}"#,
    ] {
        let error = archive::decode::<HelperError>(input).unwrap_err();
        assert!(!format!("{error:?} {error}").contains("private-marker"));
    }
    let refusal = HelperResponse {
        request_id: "r".into(),
        result: HelperResult::Error(HelperError {
            code: HelperErrorCode::Internal,
        }),
    };
    let expected = br#"{"request_id":"r","result":{"Error":{"code":"Internal"}}}"#;
    assert_eq!(format!("{refusal:?}"), "HelperResponse([REDACTED])");
    assert_eq!(format!("{:?}", refusal.result), "HelperResult([REDACTED])");
    let owner = Governance::start();
    let scope = owner.scope();
    assert_eq!(
        refusal
            .encode(&scope.within_transport(expected.len()))
            .unwrap()
            .as_ref(),
        expected
    );
    assert!(
        refusal
            .encode(&scope.within_transport(expected.len() - 1))
            .is_err()
    );
}

#[test]
fn typed_pairing_accepts_only_its_success_variant() {
    assert!(
        CancelRequest::from_result(HelperResult::Cancelled(CancelResponse {
            plan_id: plan_id()
        }))
        .is_ok()
    );
    assert_eq!(
        InspectRequest::from_result(HelperResult::Cancelled(CancelResponse {
            plan_id: plan_id()
        }))
        .unwrap_err()
        .received,
        "Cancelled"
    );
}

#[test]
fn status_carries_state_interruption_and_helper_derived_authorization() {
    let status = OperationStatus {
        operation_id: operation_id(),
        state: OperationState::PendingAuthorization {
            action_id: ActionId::new("action-02").unwrap(),
        },
        pending_interruption: InterruptionRequirement::Reboot,
        authorization: AuthorizationRequirement::Destructive,
    };
    let parsed = round_trip(&HelperResponse {
        request_id: "r".into(),
        result: HelperResult::Status(StatusResponse {
            status: status.clone(),
        }),
    });
    let HelperResult::Status(response) = parsed.result else {
        panic!("expected status")
    };
    assert_eq!(response.status, status);
}

#[test]
fn directions_unknown_fields_and_unknown_variants_fail_closed() {
    let request = HelperRequest {
        request_id: "r".into(),
        operation: HelperOperation::Status(StatusRequest {
            operation_id: operation_id(),
        }),
    };
    let response = HelperResponse {
        request_id: "r".into(),
        result: HelperResult::Cancelled(CancelResponse { plan_id: plan_id() }),
    };
    let owner = Governance::start();
    let scope = owner.scope();
    let incoming = owner.scope();
    let request = archive::encode_guarded(&scope, &request).unwrap();
    assert!(archive::decode_record::<HelperResponse>(&incoming, request.as_ref()).is_err());
    assert!(matches!(
        archive::decode_record::<HelperResponse>(&incoming.within_transport(0), b"!"),
        Err(archive::InputError::TooLarge)
    ));
    assert!(HelperRequest::decode(&scope, response.encode(&incoming).unwrap().as_ref()).is_err());
    assert!(
        HelperRequest::decode(&scope, br#"{"request_id":"r","operation":{"Future":{}}}"#).is_err()
    );
    let operation = operation_id();
    assert!(HelperRequest::decode(&scope, format!(
        r#"{{"request_id":"r","operation":{{"Status":{{"operation_id":"{operation}","extra":1}}}}}}"#
    ).as_bytes()).is_err());
}

#[test]
fn protocol_bounds_are_fixed() {
    assert_eq!(MAX_MESSAGE_SIZE, 1024 * 1024);
    assert_eq!(PLAN_TOKEN_LIFETIME_SECS, 300);
    assert_eq!(AUTHORIZATION_EXTERNAL_FORM_LENGTH, 32);
}
