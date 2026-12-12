use std::collections::VecDeque;
use std::sync::Mutex;

use sesame_storage_types::v1::authorization::AuthorizationEvidence;
use sesame_storage_types::v1::plan::AuthorizationRequirement;

use super::TestPrincipal;
use crate::v1::authentication::{
    AuthorizationError, AuthorizationRefusal, OperationAuthorization, OperationAuthorizer,
};

/// One observed authorization decision request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObservedAuthorization {
    pub principal: TestPrincipal,
    pub requirement: AuthorizationRequirement,
    pub evidence: AuthorizationEvidence,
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

    pub(crate) fn observed(&self) -> Vec<ObservedAuthorization> {
        self.observed.lock().unwrap().clone()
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
            evidence: request.evidence.clone(),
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
