//! Independent JSON examples pin field names, enum spellings and scalar representations.

use sesame_storage_protocol::v1::{HelperRequest, HelperResponse};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::{DecodeOwned, Encode};
use sesame_types::v1::{GuardedRecord, archive};

fn check<T: archive::Record<Storage = GuardedRecord> + Encode + DecodeOwned>(fixture: &[u8]) {
    let value: T = archive::decode(fixture).unwrap();
    let encoded =
        archive::encode_guarded(&Governance::start().scope::<T::Limits>(), &value).unwrap();
    let expected: serde_json::Value = archive::decode(fixture).unwrap();
    assert_eq!(
        archive::decode::<serde_json::Value>(encoded.as_ref()).unwrap(),
        expected
    );
}

#[test]
fn request_and_response_documents_have_distinct_external_forms() {
    for fixture in [
        include_bytes!("fixtures/apply-request.json").as_slice(),
        include_bytes!("fixtures/authorize-recovery-request.json"),
        include_bytes!("fixtures/negotiate-request.json"),
    ] {
        check::<HelperRequest>(fixture);
        assert!(archive::decode::<HelperResponse>(fixture).is_err());
    }
    for fixture in [
        include_bytes!("fixtures/status-response.json").as_slice(),
        include_bytes!("fixtures/error-response.json"),
    ] {
        check::<HelperResponse>(fixture);
        assert!(archive::decode::<HelperRequest>(fixture).is_err());
    }
}

#[test]
fn recovery_authorization_refuses_client_supplied_action_and_decision() {
    let fixture = include_bytes!("fixtures/authorize-recovery-request.json");
    let request: serde_json::Value = archive::decode(fixture).unwrap();
    let encode = |value: &serde_json::Value| serde_json::to_vec(value).unwrap();
    assert!(archive::decode::<HelperRequest>(&encode(&request)).is_ok());
    for (field, value) in [
        ("action_id", serde_json::json!("create-volume")),
        ("decision", serde_json::json!("RetryAfterValidation")),
        ("policy", serde_json::json!("VerifyOnly")),
        ("permissions", serde_json::json!([])),
        ("intent_digest", serde_json::to_value([0_u8; 32]).unwrap()),
        (
            "idempotency_key",
            serde_json::json!("0190a5d8-0000-7000-8000-000000000003"),
        ),
    ] {
        let mut forged = request.clone();
        forged["operation"]["AuthorizeRecovery"][field] = value;
        assert!(
            archive::decode::<HelperRequest>(&encode(&forged)).is_err(),
            "accepted client-supplied {field}"
        );
    }
}
