//! Authorization Services proof validation, independent of FFI.
//!
//! Native sequence, per Apple's factored-application flow:
//!
//! ```text
//! copy 32 proof bytes into AuthorizationExternalForm
//! → AuthorizationCreateFromExternalForm exactly once
//! → own the non-null handle immediately
//! → AuthorizationCopyRights(same handle, helper-selected right, EXTEND_RIGHTS)
//! → AuthorizationFree(same handle, DESTROY_RIGHTS) exactly once
//! ```
//!
//! The helper never passes `INTERACTION_ALLOWED`, `PREAUTHORIZE`, or
//! `PARTIAL_RIGHTS`; the user-facing client owns interaction.
//!
//! This module has no FFI, so the recording-fake tests run on every
//! target. `macos.rs` supplies the production seam.

#![cfg_attr(
    not(any(target_os = "macos", test)),
    expect(
        dead_code,
        reason = "the native seam that calls the validator is macOS's; elsewhere only its tests run it"
    )
)]

use std::ffi::{CStr, CString};
use std::fmt::Debug;

use sesame_platform_macos::v1::authorization_abi as abi;
use sesame_storage_types::v1::authorization::{
    AUTHORIZATION_EXTERNAL_FORM_LENGTH, AuthorizationExternalFormBytes,
};
use sesame_types::v1::{AuthorizationInteraction, AuthorizationRight};

use super::context::PlatformPrincipal;
use super::{
    AuthorizationError, AuthorizationOperation, AuthorizationProofValidator,
    NativeContractViolation, OperationAuthorization, OperationAuthorizer,
};

const _: () = assert!(abi::EXTERNAL_FORM_LENGTH == AUTHORIZATION_EXTERNAL_FORM_LENGTH);

/// The three Authorization Services calls the helper makes.
pub(crate) trait AuthorizationServices: Send + Sync {
    type Handle: Copy + Eq + Debug;

    /// `AuthorizationCreateFromExternalForm`.
    fn internalize(
        &self,
        external_form: &[u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH],
    ) -> (abi::OsStatus, Option<Self::Handle>);

    /// `AuthorizationCopyRights` for exactly one right on `handle`.
    fn copy_rights(
        &self,
        handle: Self::Handle,
        right: &CStr,
        flags: abi::AuthorizationFlags,
    ) -> abi::OsStatus;

    /// `AuthorizationFree`.
    fn free(&self, handle: Self::Handle, flags: abi::AuthorizationFlags) -> abi::OsStatus;
}

/// Owns one internalized handle; frees it with `DESTROY_RIGHTS`
/// exactly once, explicitly or on drop.
struct InternalizedAuthorization<'a, A: AuthorizationServices> {
    api: &'a A,
    handle: Option<A::Handle>,
}

impl<A: AuthorizationServices> InternalizedAuthorization<'_, A> {
    fn destroy(mut self) -> Result<(), abi::OsStatus> {
        match self.handle.take() {
            Some(handle) => match self.api.free(handle, abi::FREE_FLAGS) {
                abi::SUCCESS => Ok(()),
                status => Err(status),
            },
            None => Ok(()),
        }
    }
}

impl<A: AuthorizationServices> Drop for InternalizedAuthorization<'_, A> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let status = self.api.free(handle, abi::FREE_FLAGS);
            if status != abi::SUCCESS {
                tracing::error!(
                    status,
                    "AuthorizationFree(DESTROY_RIGHTS) failed during drop"
                );
            }
        }
    }
}

/// Proof validator generic over the native seam.
pub(crate) struct ExternalFormValidator<A: AuthorizationServices> {
    api: A,
}

impl<A: AuthorizationServices> ExternalFormValidator<A> {
    pub(crate) const fn new(api: A) -> Self {
        Self { api }
    }

    #[cfg(test)]
    pub(crate) fn api(&self) -> &A {
        &self.api
    }
}

impl<A: AuthorizationServices> AuthorizationProofValidator for ExternalFormValidator<A> {
    fn validate(
        &self,
        proof: &AuthorizationExternalFormBytes,
        right: AuthorizationRight,
    ) -> Result<(), AuthorizationError> {
        let right_name =
            CString::new(right.name()).map_err(|_| AuthorizationError::InvalidProductIdentity)?;

        let (status, handle) = self.api.internalize(proof.as_bytes());
        if status != abi::SUCCESS {
            // A failed internalization yields no handle to free.
            return Err(classify_internalize(status));
        }
        let Some(handle) = handle else {
            return Err(AuthorizationError::NativeContractViolation {
                operation: AuthorizationOperation::Internalize,
                violation: NativeContractViolation::SuccessWithoutHandle,
            });
        };
        let owned = InternalizedAuthorization {
            api: &self.api,
            handle: Some(handle),
        };

        // `handle` is `Copy`; `owned` retains sole responsibility for
        // freeing it and is consumed only below.
        let validation = classify_copy_rights(self.api.copy_rights(
            handle,
            &right_name,
            abi::HELPER_COPY_FLAGS,
        ));

        match (validation, owned.destroy()) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(primary), Ok(())) => Err(primary),
            (Ok(()), Err(status)) => Err(AuthorizationError::CleanupFailed {
                status,
                prior: None,
            }),
            (Err(primary), Err(status)) => Err(AuthorizationError::CleanupFailed {
                status,
                prior: Some(Box::new(primary)),
            }),
        }
    }
}

/// macOS authorization policy. Implements the four-way right × proof
/// table and delegates native validation. Generic over the validator so
/// the table is tested on every target.
pub struct MacOsOperationAuthorizer<V: AuthorizationProofValidator> {
    validator: V,
}

impl<V: AuthorizationProofValidator> MacOsOperationAuthorizer<V> {
    pub const fn new(validator: V) -> Self {
        Self { validator }
    }
}

impl<V: AuthorizationProofValidator> OperationAuthorizer for MacOsOperationAuthorizer<V> {
    fn authorize(&self, request: OperationAuthorization<'_>) -> Result<(), AuthorizationError> {
        match request.principal.platform() {
            PlatformPrincipal::MacOs(_) => {}
            PlatformPrincipal::Linux(_) => return Err(AuthorizationError::UnsupportedEvidence),
        }
        // The user interacts when the client acquires the right; the helper
        // never does, and a request that allows it is not silently ignored.
        if request.evidence.interaction == AuthorizationInteraction::Allowed {
            return Err(AuthorizationError::UnsupportedEvidence);
        }
        match (request.asked.right(), request.evidence.proof.as_ref()) {
            (None, None) => Ok(()),
            (None, Some(_)) => Err(AuthorizationError::Unexpected),
            (Some(_), None) => Err(AuthorizationError::Required),
            (Some(right), Some(proof)) => self.validator.validate(proof, right),
        }
    }
}

fn classify_internalize(status: abi::OsStatus) -> AuthorizationError {
    match status {
        abi::INVALID_REF | abi::INTERNALIZE_NOT_ALLOWED => AuthorizationError::InvalidProof,
        abi::INVALID_SET | abi::INVALID_TAG | abi::INVALID_POINTER | abi::INVALID_FLAGS => {
            AuthorizationError::InvalidRequest {
                operation: AuthorizationOperation::Internalize,
                status,
            }
        }
        _ => AuthorizationError::PlatformFailure {
            operation: AuthorizationOperation::Internalize,
            status,
        },
    }
}

fn classify_copy_rights(status: abi::OsStatus) -> Result<(), AuthorizationError> {
    match status {
        abi::SUCCESS => Ok(()),
        abi::DENIED => Err(AuthorizationError::Denied),
        abi::CANCELED => Err(AuthorizationError::Cancelled),
        abi::INTERACTION_NOT_ALLOWED => Err(AuthorizationError::Expired),
        abi::INVALID_REF => Err(AuthorizationError::InvalidProof),
        abi::INVALID_SET | abi::INVALID_TAG | abi::INVALID_POINTER | abi::INVALID_FLAGS => {
            Err(AuthorizationError::InvalidRequest {
                operation: AuthorizationOperation::CopyRights,
                status,
            })
        }
        _ => Err(AuthorizationError::PlatformFailure {
            operation: AuthorizationOperation::CopyRights,
            status,
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use crate::v1::authentication::AuthorizationAsk;
    use crate::v1::authentication::context::AuthenticatedClient;
    use sesame_storage_types::v1::authorization::AuthorizationEvidence;
    use sesame_storage_types::v1::plan::AuthorizationRequirement;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        Internalize([u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH]),
        CopyRights {
            handle: u32,
            right: String,
            flags: abi::AuthorizationFlags,
        },
        Free {
            handle: u32,
            flags: abi::AuthorizationFlags,
        },
    }

    /// Records every native call; outcomes are configured up front.
    struct Recorder {
        internalize: (abi::OsStatus, Option<u32>),
        copy_rights: abi::OsStatus,
        free: abi::OsStatus,
        calls: Mutex<Vec<Call>>,
    }

    impl Recorder {
        fn new(
            internalize: (abi::OsStatus, Option<u32>),
            copy_rights: abi::OsStatus,
            free: abi::OsStatus,
        ) -> Self {
            Self {
                internalize,
                copy_rights,
                free,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl AuthorizationServices for Recorder {
        type Handle = u32;

        fn internalize(
            &self,
            external_form: &[u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH],
        ) -> (abi::OsStatus, Option<u32>) {
            self.calls
                .lock()
                .unwrap()
                .push(Call::Internalize(*external_form));
            self.internalize
        }

        fn copy_rights(&self, handle: u32, right: &CStr, flags: abi::AuthorizationFlags) -> i32 {
            self.calls.lock().unwrap().push(Call::CopyRights {
                handle,
                right: right.to_str().unwrap().to_owned(),
                flags,
            });
            self.copy_rights
        }

        fn free(&self, handle: u32, flags: abi::AuthorizationFlags) -> i32 {
            self.calls
                .lock()
                .unwrap()
                .push(Call::Free { handle, flags });
            self.free
        }
    }

    const HANDLE: u32 = 0xA11C;

    fn proof() -> AuthorizationExternalFormBytes {
        AuthorizationExternalFormBytes::new([0x5A; AUTHORIZATION_EXTERNAL_FORM_LENGTH])
    }

    fn validate(
        recorder: Recorder,
        right: AuthorizationRight,
    ) -> (Result<(), AuthorizationError>, Vec<Call>) {
        let validator = ExternalFormValidator::new(recorder);
        let result = validator.validate(&proof(), right);
        let calls = validator.api().calls();
        (result, calls)
    }

    #[test]
    fn success_uses_one_handle_exact_right_and_exact_flags() {
        let (result, calls) = validate(
            Recorder::new((abi::SUCCESS, Some(HANDLE)), abi::SUCCESS, abi::SUCCESS),
            AuthorizationRight::Administrative,
        );
        assert_eq!(result, Ok(()));
        assert_eq!(
            calls,
            vec![
                Call::Internalize([0x5A; AUTHORIZATION_EXTERNAL_FORM_LENGTH]),
                Call::CopyRights {
                    handle: HANDLE,
                    right: AuthorizationRight::Administrative.name().to_owned(),
                    flags: abi::FLAG_EXTEND_RIGHTS,
                },
                Call::Free {
                    handle: HANDLE,
                    flags: abi::FLAG_DESTROY_RIGHTS,
                },
            ]
        );
    }

    #[test]
    fn destructive_right_is_requested_verbatim() {
        let (_, calls) = validate(
            Recorder::new((abi::SUCCESS, Some(HANDLE)), abi::SUCCESS, abi::SUCCESS),
            AuthorizationRight::Destructive,
        );
        assert!(calls.contains(&Call::CopyRights {
            handle: HANDLE,
            right: AuthorizationRight::Destructive.name().to_owned(),
            flags: abi::FLAG_EXTEND_RIGHTS,
        }));
    }

    #[test]
    fn helper_never_requests_interaction_preauthorization_or_partial_rights() {
        let (_, calls) = validate(
            Recorder::new((abi::SUCCESS, Some(HANDLE)), abi::DENIED, abi::SUCCESS),
            AuthorizationRight::Administrative,
        );
        for call in calls {
            if let Call::CopyRights { flags, .. } = call {
                assert_eq!(flags & abi::FLAG_INTERACTION_ALLOWED, 0);
                assert_eq!(flags & abi::FLAG_PREAUTHORIZE, 0);
                assert_eq!(flags & abi::FLAG_PARTIAL_RIGHTS, 0);
            }
        }
    }

    #[test]
    fn every_copy_failure_still_destroys_exactly_once() {
        for status in [
            abi::DENIED,
            abi::CANCELED,
            abi::INTERACTION_NOT_ALLOWED,
            abi::INVALID_REF,
            abi::INVALID_SET,
            abi::INTERNAL,
            -1,
        ] {
            let (result, calls) = validate(
                Recorder::new((abi::SUCCESS, Some(HANDLE)), status, abi::SUCCESS),
                AuthorizationRight::Administrative,
            );
            assert!(result.is_err(), "status {status}");
            let frees: Vec<_> = calls
                .iter()
                .filter(|call| matches!(call, Call::Free { .. }))
                .collect();
            assert_eq!(
                frees,
                vec![&Call::Free {
                    handle: HANDLE,
                    flags: abi::FLAG_DESTROY_RIGHTS
                }],
                "status {status}"
            );
        }
    }

    #[test]
    fn copy_rights_statuses_are_classified() {
        for (status, expected) in [
            (abi::DENIED, AuthorizationError::Denied),
            (abi::CANCELED, AuthorizationError::Cancelled),
            (abi::INTERACTION_NOT_ALLOWED, AuthorizationError::Expired),
            (abi::INVALID_REF, AuthorizationError::InvalidProof),
            (
                abi::INVALID_SET,
                AuthorizationError::InvalidRequest {
                    operation: AuthorizationOperation::CopyRights,
                    status: abi::INVALID_SET,
                },
            ),
            (
                abi::INVALID_FLAGS,
                AuthorizationError::InvalidRequest {
                    operation: AuthorizationOperation::CopyRights,
                    status: abi::INVALID_FLAGS,
                },
            ),
            (
                abi::INTERNAL,
                AuthorizationError::PlatformFailure {
                    operation: AuthorizationOperation::CopyRights,
                    status: abi::INTERNAL,
                },
            ),
        ] {
            let (result, _) = validate(
                Recorder::new((abi::SUCCESS, Some(HANDLE)), status, abi::SUCCESS),
                AuthorizationRight::Administrative,
            );
            assert_eq!(result, Err(expected), "status {status}");
        }
    }

    #[test]
    fn internalize_failure_never_copies_or_frees() {
        for (status, expected) in [
            (abi::INVALID_REF, AuthorizationError::InvalidProof),
            (
                abi::INTERNALIZE_NOT_ALLOWED,
                AuthorizationError::InvalidProof,
            ),
            (
                abi::INVALID_POINTER,
                AuthorizationError::InvalidRequest {
                    operation: AuthorizationOperation::Internalize,
                    status: abi::INVALID_POINTER,
                },
            ),
            (
                -12345,
                AuthorizationError::PlatformFailure {
                    operation: AuthorizationOperation::Internalize,
                    status: -12345,
                },
            ),
        ] {
            let (result, calls) = validate(
                Recorder::new((status, None), abi::SUCCESS, abi::SUCCESS),
                AuthorizationRight::Administrative,
            );
            assert_eq!(result, Err(expected));
            assert_eq!(calls.len(), 1, "only internalize may run");
        }
    }

    #[test]
    fn success_without_handle_is_contract_violation_not_status_zero() {
        let (result, calls) = validate(
            Recorder::new((abi::SUCCESS, None), abi::SUCCESS, abi::SUCCESS),
            AuthorizationRight::Administrative,
        );
        assert_eq!(
            result,
            Err(AuthorizationError::NativeContractViolation {
                operation: AuthorizationOperation::Internalize,
                violation: NativeContractViolation::SuccessWithoutHandle,
            })
        );
        assert_eq!(calls.len(), 1);
    }

    #[test]
    fn cleanup_failure_after_success_is_reported() {
        let (result, _) = validate(
            Recorder::new((abi::SUCCESS, Some(HANDLE)), abi::SUCCESS, abi::INVALID_REF),
            AuthorizationRight::Administrative,
        );
        assert_eq!(
            result,
            Err(AuthorizationError::CleanupFailed {
                status: abi::INVALID_REF,
                prior: None,
            })
        );
    }

    #[test]
    fn dual_failure_preserves_both() {
        let (result, _) = validate(
            Recorder::new((abi::SUCCESS, Some(HANDLE)), abi::DENIED, abi::INTERNAL),
            AuthorizationRight::Administrative,
        );
        assert_eq!(
            result,
            Err(AuthorizationError::CleanupFailed {
                status: abi::INTERNAL,
                prior: Some(Box::new(AuthorizationError::Denied)),
            })
        );
    }

    /// Validator that records the right it was asked for and returns a
    /// queued outcome.
    struct QueuedValidator {
        outcome: Result<(), AuthorizationError>,
        seen: Mutex<Vec<AuthorizationRight>>,
    }

    impl QueuedValidator {
        fn new(outcome: Result<(), AuthorizationError>) -> Self {
            Self {
                outcome,
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl AuthorizationProofValidator for QueuedValidator {
        fn validate(
            &self,
            _proof: &AuthorizationExternalFormBytes,
            right: AuthorizationRight,
        ) -> Result<(), AuthorizationError> {
            self.seen.lock().unwrap().push(right);
            self.outcome.clone()
        }
    }

    fn evidence(proof: Option<&AuthorizationExternalFormBytes>) -> AuthorizationEvidence {
        AuthorizationEvidence {
            proof: proof.cloned(),
            interaction: AuthorizationInteraction::Refused,
        }
    }

    fn authorize(
        validator: QueuedValidator,
        requirement: AuthorizationRequirement,
        proof: Option<&AuthorizationExternalFormBytes>,
    ) -> (Result<(), AuthorizationError>, Vec<AuthorizationRight>) {
        ask(validator, AuthorizationAsk::Workspace(requirement), proof)
    }

    fn ask(
        validator: QueuedValidator,
        asked: AuthorizationAsk,
        proof: Option<&AuthorizationExternalFormBytes>,
    ) -> (Result<(), AuthorizationError>, Vec<AuthorizationRight>) {
        let principal = AuthenticatedClient::test_default();
        let authorizer = MacOsOperationAuthorizer::new(validator);
        let result = authorizer.authorize(OperationAuthorization {
            principal: &principal,
            asked,
            evidence: &evidence(proof),
        });
        let seen = authorizer.validator.seen.lock().unwrap().clone();
        (result, seen)
    }

    #[test]
    fn authorizer_none_without_proof_succeeds_without_validation() {
        let (result, seen) = authorize(
            QueuedValidator::new(Err(AuthorizationError::Denied)),
            AuthorizationRequirement::None,
            None,
        );
        assert_eq!(result, Ok(()));
        assert!(seen.is_empty());
    }

    #[test]
    fn authorizer_rejects_linux_principal_before_validation() {
        let principal = AuthenticatedClient::unix_peer(1000, 1000, &[], 5);
        let authorizer = MacOsOperationAuthorizer::new(QueuedValidator::new(Ok(())));
        let proof = proof();
        for (requirement, proof) in [
            (AuthorizationRequirement::None, None),
            (AuthorizationRequirement::Administrative, Some(&proof)),
        ] {
            assert_eq!(
                authorizer.authorize(OperationAuthorization {
                    principal: &principal,
                    asked: AuthorizationAsk::Workspace(requirement),
                    evidence: &evidence(proof),
                }),
                Err(AuthorizationError::UnsupportedEvidence)
            );
        }
        assert!(authorizer.validator.seen.lock().unwrap().is_empty());
    }

    /// The helper never interacts with the user on macOS, so a request
    /// that allows interaction is refused, not silently ignored.
    #[test]
    fn authorizer_rejects_a_request_that_allows_interaction() {
        let principal = AuthenticatedClient::test_default();
        let authorizer = MacOsOperationAuthorizer::new(QueuedValidator::new(Ok(())));
        let proof = proof();
        assert_eq!(
            authorizer.authorize(OperationAuthorization {
                principal: &principal,
                asked: AuthorizationAsk::Workspace(AuthorizationRequirement::Administrative),
                evidence: &AuthorizationEvidence {
                    proof: Some(proof),
                    interaction: AuthorizationInteraction::Allowed,
                },
            }),
            Err(AuthorizationError::UnsupportedEvidence)
        );
        assert!(authorizer.validator.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn authorizer_rejects_unexpected_proof() {
        let proof = proof();
        let (result, seen) = authorize(
            QueuedValidator::new(Ok(())),
            AuthorizationRequirement::None,
            Some(&proof),
        );
        assert_eq!(result, Err(AuthorizationError::Unexpected));
        assert!(seen.is_empty());
    }

    #[test]
    fn authorizer_requires_proof_for_every_mutating_class() {
        for requirement in [
            AuthorizationRequirement::Administrative,
            AuthorizationRequirement::Destructive,
        ] {
            let (result, seen) = authorize(QueuedValidator::new(Ok(())), requirement, None);
            assert_eq!(result, Err(AuthorizationError::Required), "{requirement:?}");
            assert!(seen.is_empty());
        }
    }

    #[test]
    fn authorizer_validates_helper_derived_right() {
        let proof = proof();
        for (requirement, right) in [
            (
                AuthorizationRequirement::Administrative,
                AuthorizationRight::Administrative,
            ),
            (
                AuthorizationRequirement::Destructive,
                AuthorizationRight::Destructive,
            ),
        ] {
            let (result, seen) = authorize(QueuedValidator::new(Ok(())), requirement, Some(&proof));
            assert_eq!(result, Ok(()));
            assert_eq!(seen, vec![right]);
        }
    }

    /// An audit enrollment is validated against its own right, and needs
    /// the client's proof as every right does.
    #[test]
    fn an_audit_enrollment_is_validated_against_its_own_right() {
        let asked = AuthorizationAsk::AuditEnrollment {
            installation: uuid::Uuid::from_u128(7),
        };
        let (result, seen) = ask(QueuedValidator::new(Ok(())), asked, None);
        assert_eq!(result, Err(AuthorizationError::Required));
        assert!(seen.is_empty());
        let proof = proof();
        let (result, seen) = ask(QueuedValidator::new(Ok(())), asked, Some(&proof));
        assert_eq!(result, Ok(()));
        assert_eq!(seen, vec![AuthorizationRight::AuditEnrollment]);
    }

    #[test]
    fn authorizer_preserves_validator_outcome() {
        let proof = proof();
        for outcome in [
            AuthorizationError::Denied,
            AuthorizationError::Cancelled,
            AuthorizationError::InvalidProof,
            AuthorizationError::Expired,
        ] {
            let (result, _) = authorize(
                QueuedValidator::new(Err(outcome.clone())),
                AuthorizationRequirement::Destructive,
                Some(&proof),
            );
            assert_eq!(result, Err(outcome));
        }
    }

    #[test]
    fn errors_never_contain_proof_bytes() {
        let (result, _) = validate(
            Recorder::new((abi::INVALID_REF, None), abi::SUCCESS, abi::SUCCESS),
            AuthorizationRight::Administrative,
        );
        let error = result.unwrap_err();
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains("90, 90"));
        assert!(!rendered.to_ascii_lowercase().contains("5a5a"));
    }
}
