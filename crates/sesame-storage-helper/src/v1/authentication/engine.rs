//! Compose private helper admission and native policy with the storage engine.
//!
//! Each native outcome is classified once, here, into the engine's
//! refusal classes; the wire code of a class is the session's to state
//! (`session::refusal_code`).

use sesame_storage_engine::v1::authentication::{
    AuthorizationError as EngineError, AuthorizationRefusal,
    OperationAuthorization as EngineRequest, OperationAuthorizer as EnginePolicy,
};

use super::context::AuthenticatedClient;
use super::{AuthorizationAsk, AuthorizationError, OperationAuthorization, OperationAuthorizer};

/// Adapter whose native policy only receives the helper's admitted principals.
pub struct EngineAuthorizer<A>(pub A);

impl<A: OperationAuthorizer> EnginePolicy for EngineAuthorizer<A> {
    fn authorize(&self, request: EngineRequest<'_>) -> Result<(), EngineError> {
        let principal = request
            .principal
            .as_any()
            .downcast_ref::<AuthenticatedClient>()
            .ok_or_else(|| classified(AuthorizationError::UnsupportedEvidence))?;
        self.0
            .authorize(OperationAuthorization {
                principal,
                asked: AuthorizationAsk::Workspace(request.requirement),
                evidence: request.evidence,
            })
            .map_err(classified)
    }
}

/// The refusal class of a native outcome. Exhaustive: a policy that
/// reached no decision (its platform call failed or broke its contract, or
/// its authority is absent) is `Failed`, never a denial. A decision that
/// needs the user, asked without interaction, is `Required`: the requester
/// asks again with what is missing, as for a missing proof.
const fn refusal_of(error: &AuthorizationError) -> AuthorizationRefusal {
    match error {
        AuthorizationError::Required | AuthorizationError::InteractionRequired => {
            AuthorizationRefusal::Required
        }
        AuthorizationError::Unexpected => AuthorizationRefusal::Unexpected,
        AuthorizationError::UnsupportedEvidence | AuthorizationError::InvalidProof => {
            AuthorizationRefusal::Invalid
        }
        AuthorizationError::Denied => AuthorizationRefusal::Denied,
        AuthorizationError::Cancelled => AuthorizationRefusal::Cancelled,
        AuthorizationError::Expired => AuthorizationRefusal::Expired,
        AuthorizationError::PolicyUnavailable { .. }
        | AuthorizationError::InvalidProductIdentity
        | AuthorizationError::InvalidRequest { .. }
        | AuthorizationError::NativeContractViolation { .. }
        | AuthorizationError::PlatformFailure { .. }
        | AuthorizationError::CleanupFailed { .. } => AuthorizationRefusal::Failed,
    }
}

/// A native outcome with its refusal class: the form every refusal of the
/// helper's authority takes, the engine's operations' and custody's alike.
pub(crate) fn classified(source: AuthorizationError) -> EngineError {
    EngineError {
        refusal: refusal_of(&source),
        source: Box::new(source),
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sesame_storage_engine::v1::authentication::AuthenticatedClient as EngineClient;
    use sesame_storage_types::v1::authorization::AuthorizationEvidence;
    use sesame_storage_types::v1::authorization::principal::{
        PrincipalMismatch, RecoveryIdentity, RecoveryPrincipal, UserId,
    };
    use sesame_storage_types::v1::plan::AuthorizationRequirement;

    use super::*;

    #[derive(Debug, Clone)]
    struct ForeignPrincipal;

    impl RecoveryIdentity for ForeignPrincipal {
        fn recovery_principal(&self) -> RecoveryPrincipal {
            RecoveryPrincipal::Linux {
                effective_uid: UserId::new(1000),
            }
        }
    }

    impl EngineClient for ForeignPrincipal {
        fn retained(&self) -> Arc<dyn EngineClient> {
            Arc::new(self.clone())
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn matches_prepared_plan_owner(
            &self,
            _: &dyn EngineClient,
        ) -> Result<(), PrincipalMismatch> {
            Ok(())
        }
    }

    struct RefusingPolicy {
        calls: AtomicUsize,
        refusal: fn() -> AuthorizationError,
    }

    impl OperationAuthorizer for RefusingPolicy {
        fn authorize(&self, _: OperationAuthorization<'_>) -> Result<(), AuthorizationError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err((self.refusal)())
        }
    }

    fn refusing(refusal: fn() -> AuthorizationError) -> EngineAuthorizer<RefusingPolicy> {
        EngineAuthorizer(RefusingPolicy {
            calls: AtomicUsize::new(0),
            refusal,
        })
    }

    #[test]
    fn matching_durable_identity_cannot_forge_helper_admission() {
        let policy = refusing(|| AuthorizationError::Cancelled);
        let error = policy
            .authorize(EngineRequest {
                principal: &ForeignPrincipal,
                requirement: AuthorizationRequirement::Destructive,
                evidence: &AuthorizationEvidence::default(),
            })
            .unwrap_err();
        assert_eq!(policy.0.calls.load(Ordering::SeqCst), 0);
        assert_eq!(error.refusal, AuthorizationRefusal::Invalid);
        assert!(matches!(
            error.source.downcast_ref::<AuthorizationError>(),
            Some(AuthorizationError::UnsupportedEvidence)
        ));
    }

    #[test]
    fn admitted_principal_reaches_policy_and_retains_native_failure() {
        let principal = AuthenticatedClient::unix_peer(1000, 1000, &[27], 41);
        let retained = EngineClient::retained(&principal);
        let policy = refusing(|| AuthorizationError::Cancelled);
        let error = policy
            .authorize(EngineRequest {
                principal: retained.as_ref(),
                requirement: AuthorizationRequirement::Destructive,
                evidence: &AuthorizationEvidence::default(),
            })
            .unwrap_err();
        assert_eq!(policy.0.calls.load(Ordering::SeqCst), 1);
        assert_eq!(error.refusal, AuthorizationRefusal::Cancelled);
        assert!(matches!(
            error.source.downcast_ref::<AuthorizationError>(),
            Some(AuthorizationError::Cancelled)
        ));
    }

    /// A policy that reached no decision refuses as `Failed`, never as a
    /// denial: an absent authority is the operator's to fix, not the
    /// principal's verdict.
    #[test]
    fn a_policy_that_reached_no_decision_is_failed_and_not_denied() {
        let principal = AuthenticatedClient::unix_peer(1000, 1000, &[], 41);
        for refusal in [
            (|| AuthorizationError::PolicyUnavailable {
                detail: "no polkit authority is on the system bus".to_owned(),
            }) as fn() -> AuthorizationError,
            || AuthorizationError::InvalidProductIdentity,
        ] {
            let error = refusing(refusal)
                .authorize(EngineRequest {
                    principal: &principal,
                    requirement: AuthorizationRequirement::Administrative,
                    evidence: &AuthorizationEvidence::default(),
                })
                .unwrap_err();
            assert_eq!(error.refusal, AuthorizationRefusal::Failed);
        }
    }

    /// A decision that needs the user, asked without interaction, tells
    /// the requester to ask again: `Required`, as for a missing proof.
    #[test]
    fn an_authority_that_needs_the_user_refuses_as_required() {
        let principal = AuthenticatedClient::unix_peer(1000, 1000, &[], 41);
        let error = refusing(|| AuthorizationError::InteractionRequired)
            .authorize(EngineRequest {
                principal: &principal,
                requirement: AuthorizationRequirement::Administrative,
                evidence: &AuthorizationEvidence::default(),
            })
            .unwrap_err();
        assert_eq!(error.refusal, AuthorizationRefusal::Required);
    }
}
