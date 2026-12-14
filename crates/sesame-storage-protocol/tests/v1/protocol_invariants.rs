//! Wire-protocol invariants. Platform and transport independent.

use sesame_storage_protocol::v1::{
    ApplyRequest, CancelRequest, CancelResponse, HelperCall, HelperError, HelperErrorCode,
    HelperOperation, HelperRequest, HelperResponse, HelperResult, InspectRequest,
    MAX_ERROR_MESSAGE_LENGTH, MAX_MESSAGE_SIZE, StatusRequest, StatusResponse,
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

fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned>(value: &T) -> T {
    serde_json::from_slice(&serde_json::to_vec(value).unwrap()).unwrap()
}

#[test]
fn apply_preserves_fixed_authority_bytes_exactly() {
    let evidence = AuthorizationEvidence {
        proof: Some(proof(0xa5)),
        interaction: AuthorizationInteraction::Allowed,
    };
    let request = HelperRequest {
        request_id: "request".into(),
        operation: HelperOperation::Apply(ApplyRequest {
            plan_id: plan_id(),
            token: token(0x42),
            authorization: evidence.clone(),
        }),
    };
    let parsed = round_trip(&request);
    let HelperOperation::Apply(apply) = parsed.operation else {
        panic!("expected Apply")
    };
    assert_eq!(apply.plan_id, plan_id());
    assert_eq!(apply.token, token(0x42));
    assert_eq!(apply.authorization, evidence);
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
        assert!(
            serde_json::from_str::<HelperRequest>(&input).is_err(),
            "accepted {input}"
        );
    }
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
    let error = serde_json::from_str::<AuthorizationExternalFormBytes>(&too_long)
        .unwrap_err()
        .to_string();
    assert!(!error.contains("173"));
}

#[test]
fn every_error_code_round_trips_and_maps_distinctly() {
    for code in HelperErrorCode::ALL {
        let wire = round_trip(&HelperResponse {
            request_id: "r".into(),
            result: HelperResult::Error(HelperError::new(code, "detail")),
        });
        let HelperResult::Error(error) = wire.result else {
            panic!("expected error")
        };
        assert_eq!(error.code, code);
        let _: sesame_storage_types::v1::error::WorkspaceStorageError = error.into();
    }
}

#[test]
fn helper_error_messages_are_bounded_and_sanitized() {
    let error = HelperError::new(
        HelperErrorCode::Internal,
        &format!("a\n{}", "x".repeat(1024)),
    );
    assert!(error.message.len() <= MAX_ERROR_MESSAGE_LENGTH);
    assert!(!error.message.chars().any(char::is_control));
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
    assert!(
        serde_json::from_slice::<HelperResponse>(&serde_json::to_vec(&request).unwrap()).is_err()
    );
    assert!(
        serde_json::from_slice::<HelperRequest>(&serde_json::to_vec(&response).unwrap()).is_err()
    );
    assert!(
        serde_json::from_str::<HelperRequest>(r#"{"request_id":"r","operation":{"Future":{}}}"#)
            .is_err()
    );
    let operation = operation_id();
    assert!(serde_json::from_str::<HelperRequest>(&format!(
        r#"{{"request_id":"r","operation":{{"Status":{{"operation_id":"{operation}","extra":1}}}}}}"#
    )).is_err());
}

#[test]
fn fixtures_are_exact_current_wire_contracts() {
    for fixture in [
        include_str!("fixtures/apply-request.json"),
        include_str!("fixtures/authorize-recovery-request.json"),
        include_str!("fixtures/negotiate-request.json"),
    ] {
        let parsed: HelperRequest = serde_json::from_str(fixture).unwrap();
        assert_eq!(
            serde_json::to_value(parsed).unwrap(),
            serde_json::from_str::<serde_json::Value>(fixture).unwrap()
        );
    }
    for fixture in [
        include_str!("fixtures/status-response.json"),
        include_str!("fixtures/error-response.json"),
    ] {
        let parsed: HelperResponse = serde_json::from_str(fixture).unwrap();
        assert_eq!(
            serde_json::to_value(parsed).unwrap(),
            serde_json::from_str::<serde_json::Value>(fixture).unwrap()
        );
    }
}

#[test]
fn protocol_bounds_are_fixed() {
    assert_eq!(MAX_MESSAGE_SIZE, 1024 * 1024);
    assert_eq!(PLAN_TOKEN_LIFETIME_SECS, 300);
    assert_eq!(AUTHORIZATION_EXTERNAL_FORM_LENGTH, 32);
}
