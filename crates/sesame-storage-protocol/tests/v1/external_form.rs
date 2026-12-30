//! Documents written by hand pin each direction's envelope: its keys, the
//! number of its operation or result, and that neither reads as the other.

use sesame_storage_protocol::v1::{HelperOperation, HelperRequest, HelperResponse, HelperResult};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::test_seams::{complete, refuses};

#[expect(dead_code, reason = "each test of the protocol states a part of them")]
#[path = "literals.rs"]
mod literals;
use literals::{
    EVIDENCE, NEGOTIATE, apply, authorize_recovery, envelope, id, numbered, refusal, secret,
};

/// `[4, {0: {0: operation, 1: 0, 2: 0, 3: 0}}]`: an established operation.
fn status() -> Vec<u8> {
    numbered(
        4,
        &[
            &[0xa1, 0x00, 0xa4, 0x00],
            &id(),
            &[0x01, 0x00, 0x02, 0x00, 0x03, 0x00],
        ],
    )
}

#[test]
fn request_and_response_documents_have_distinct_external_forms() {
    let owner = Governance::start();
    // An apply that carries a proof beside the interaction: `{0: proof, 1: 1}`.
    let proven = [&[0xa2, 0x00][..], &secret(0xa5), &[0x01, 0x01]].concat();
    for operation in [apply(&proven), authorize_recovery(), NEGOTIATE.to_vec()] {
        let document = envelope(&operation);
        complete(&document, |request: &HelperRequest| {
            assert_eq!(request.request_id.as_str(), "r");
        });
        refuses::<HelperResponse>(&document);
        assert!(HelperRequest::decode(&owner.scope(), &document).is_ok());
    }
    for result in [status(), refusal(19)] {
        let document = envelope(&result);
        complete(&document, |response: &HelperResponse| {
            assert!(response.answers("r"));
        });
        // What a response is read as, it is written as.
        let held = HelperRequest::decode(&owner.scope(), &document);
        assert!(held.is_err());
        complete(&document, |response: &HelperResponse| {
            assert_eq!(response.encode(&owner.scope()).unwrap().as_ref(), document);
        });
    }
    complete(&envelope(&apply(&proven)), |request: &HelperRequest| {
        let HelperOperation::Apply(apply) = &request.operation else {
            panic!("expected an apply");
        };
        assert_eq!(apply.token.as_bytes(), &[0x42; 32]);
        let proof = apply.authorization.proof.as_ref().expect("a proof");
        assert_eq!(proof.as_bytes(), &[0xa5; 32]);
    });
    complete(&envelope(&refusal(19)), |response: &HelperResponse| {
        assert_eq!(response.result.variant_name(), "Error");
        assert!(matches!(response.result, HelperResult::Error(_)));
    });
}

/// A recovery names its operation and carries evidence. The action, the
/// decision, the policy and the storage it acts on are the helper's: a
/// request that states any of them, under any key, is refused.
#[test]
fn recovery_authorization_refuses_client_supplied_action_and_decision() {
    complete(
        &envelope(&authorize_recovery()),
        |request: &HelperRequest| {
            assert!(matches!(
                request.operation,
                HelperOperation::AuthorizeRecovery(_)
            ));
        },
    );
    for supplied in [
        // An action's name, a decision's number, an empty set of
        // permissions, a digest and an idempotency key.
        &b"\x6dcreate-volume"[..],
        &[0x01],
        &[0x80],
        &secret(0),
        &id(),
    ] {
        for key in 2..=6 {
            let forged = numbered(
                7,
                &[&[0xa3, 0x00], &id(), &[0x01], EVIDENCE, &[key], supplied],
            );
            refuses::<HelperRequest>(&envelope(&forged));
        }
    }
}
