use std::collections::VecDeque;
use std::sync::Mutex;

use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::plan::AuthorizationRequirement;

use super::TestPrincipal;
use crate::v1::authentication::{
    AuthorizationError, AuthorizationRefusal, OperationAuthorization, OperationAuthorizer,
};

/// One observed authorization decision request.
#[derive(PartialEq, Eq)]
pub(crate) struct ObservedAuthorization {
    pub principal: TestPrincipal,
    pub requirement: AuthorizationRequirement,
    pub evidence: AuthorizationEvidence,
}

impl std::fmt::Debug for ObservedAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        OperationAuthorization {
            principal: &self.principal,
            requirement: self.requirement,
            evidence: &self.evidence,
        }
        .fmt(f)
    }
}

/// Queued authorizer. An unqueued decision is a failure, never a grant.
pub(crate) struct FakeAuthorizer {
    outcomes: Mutex<VecDeque<Result<(), AuthorizationError>>>,
    observed: Mutex<Vec<ObservedAuthorization>>,
}

impl FakeAuthorizer {
    pub(crate) fn new() -> Self {
        Self {
            outcomes: Mutex::new(VecDeque::new()),
            observed: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn grant(&self) {
        self.outcomes.lock().unwrap().push_back(Ok(()));
    }

    pub(crate) fn refuse(&self, error: AuthorizationError) {
        self.outcomes.lock().unwrap().push_back(Err(error));
    }

    pub(crate) fn observed(&self) -> std::sync::MutexGuard<'_, Vec<ObservedAuthorization>> {
        self.observed.lock().unwrap()
    }
}

impl OperationAuthorizer for FakeAuthorizer {
    fn authorize(&self, request: OperationAuthorization<'_>) -> Result<(), AuthorizationError> {
        self.observed.lock().unwrap().push(ObservedAuthorization {
            principal: request
                .principal
                .as_any()
                .downcast_ref::<TestPrincipal>()
                .unwrap()
                .clone(),
            requirement: request.requirement,
            evidence: AuthorizationEvidence {
                interaction: request.evidence.interaction,
                proof: request.evidence.proof.as_ref().map(|proof| {
                    sesame_storage_types::v1::authorization::AuthorizationExternalFormBytes::new(
                        *proof.as_bytes(),
                    )
                }),
            },
        });
        self.outcomes
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(AuthorizationError {
                refusal: AuthorizationRefusal::Denied,
                source: Box::new(std::io::Error::other(
                    "fake authorizer has no queued outcome",
                )),
            }))
    }
}

#[test]
fn live_and_recorded_diagnostics_exclude_identity_and_proof() {
    let principal = TestPrincipal::test_default();
    let evidence = AuthorizationEvidence {
        proof: Some(
            sesame_storage_types::v1::authorization::AuthorizationExternalFormBytes::new([93; 32]),
        ),
        ..AuthorizationEvidence::default()
    };
    let request = OperationAuthorization {
        principal: &principal,
        requirement: AuthorizationRequirement::Administrative,
        evidence: &evidence,
    };
    let policy = FakeAuthorizer::new();
    policy.grant();
    let expected = "OperationAuthorization { requirement: Administrative, .. }";
    assert_eq!(format!("{request:?}"), expected);
    policy.authorize(request).unwrap();
    assert_eq!(format!("{:?}", policy.observed()[0]), expected);
}
