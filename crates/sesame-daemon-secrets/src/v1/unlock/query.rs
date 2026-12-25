//! What a vault requires for unlock, and how far a partial unlock is.

use super::{enrollment, policy};
use crate::v1::vault::VaultState;
use sesame_types::v1::{AuthFactorId, Reply, TrustProfileName};
use tokio::time::Instant;

/// The answer to `VaultAuthQuery` for `profile`: its enrolled factors and
/// policy, and the factors a partial unlock holds; or why its enrollment
/// is not read, with no policy.
///
/// A partial unlock is reported only while the enrollment it was admitted
/// under still stands and its deadline has not passed; otherwise it is
/// discarded here, with the key pieces it held.
pub(crate) async fn vault_auth_requirements(
    state: &mut VaultState,
    profile: &TrustProfileName,
) -> Result<Reply, std::collections::TryReserveError> {
    let reply_profile = TrustProfileName::try_from(profile)?;
    let metadata = match enrollment::admit(state, profile).await {
        Ok(admission) => admission.metadata,
        Err(error) => {
            return Ok(Reply::VaultAuthFailed {
                profile: reply_profile,
                error: error.report(),
            });
        }
    };
    let now = Instant::now();
    if state
        .partial_unlocks
        .get(profile)
        .is_some_and(|partial| partial.is_expired(now))
    {
        state.partial_unlocks.remove(profile);
    }
    let mut enrolled_factors: Vec<AuthFactorId> = Vec::new();
    enrolled_factors.try_reserve_exact(metadata.enrolled_factors.len())?;
    enrolled_factors.extend(
        metadata
            .enrolled_factors
            .iter()
            .map(|factor| factor.factor_id),
    );
    let mut received_factors = Vec::new();
    if let Some(partial) = state.partial_unlocks.get_mut(profile) {
        received_factors.try_reserve_exact(partial.received_factors.len())?;
        policy::reconcile(partial, |factor| enrolled_factors.contains(factor));
        received_factors.extend(partial.received_factors.keys().copied());
        received_factors.sort_unstable();
    }
    Ok(Reply::VaultAuth {
        profile: reply_profile,
        enrolled_factors,
        auth_policy: metadata.auth_policy,
        partial_in_progress: state.partial_unlocks.contains_key(profile),
        received_factors,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::v1::test_support::empty_vault_state;
    use crate::v1::unlock::test_support::{admitted, publish, two_factor};
    use crate::v1::vault::{PARTIAL_UNLOCK_TIMEOUT, PartialUnlock};
    use sesame_auth::v1::VaultMetadata;
    use sesame_crypto::v1::SecureBytes;
    use sesame_types::v1::{AuthCombineMode, EnrollmentFailure};
    use std::collections::HashMap;

    /// A state whose profile `work`, enrolled as `enrollment`, has a
    /// partial unlock holding the SSH agent's factor.
    fn partially_unlocked(
        root: &std::path::Path,
        enrollment: &VaultMetadata,
    ) -> (VaultState, TrustProfileName) {
        let mut state = empty_vault_state(root);
        let (profile, custody) = admitted(&state.layout, "work", enrollment);
        state.partial_unlocks.insert(
            profile.clone(),
            PartialUnlock {
                custody,
                received_factors: HashMap::from([(
                    AuthFactorId::SshAgent,
                    SecureBytes::try_from_slice(&[7; 32]).unwrap(),
                )]),
                deadline: Instant::now() + PARTIAL_UNLOCK_TIMEOUT,
            },
        );
        (state, profile)
    }

    #[tokio::test]
    async fn a_partial_unlock_is_reported_with_the_factors_it_holds() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let (mut state, profile) =
            partially_unlocked(root.path(), &two_factor(AuthCombineMode::All));
        assert!(matches!(
            vault_auth_requirements(&mut state, &profile).await.unwrap(),
            Reply::VaultAuth { profile: retained, partial_in_progress: true, received_factors, enrolled_factors, .. }
                if retained == profile && retained.as_ptr() != profile.as_ptr()
                    && received_factors == [AuthFactorId::SshAgent]
                    && enrolled_factors == [AuthFactorId::Password, AuthFactorId::SshAgent]
        ));
    }

    #[tokio::test]
    async fn factors_held_under_one_enrollment_are_not_reported_under_another() {
        let changes: [fn(&mut VaultMetadata); 4] = [
            |metadata| metadata.auth_policy = AuthCombineMode::Any,
            |metadata| metadata.enrolled_factors[1].label = "SHA256:replacement".into(),
            |metadata| metadata.enrolled_factors[1].enrolled_at += 1,
            |metadata| metadata.created_at += 1,
        ];
        for change in changes {
            let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
            let enrolled = two_factor(AuthCombineMode::All);
            let (mut state, profile) = partially_unlocked(root.path(), &enrolled);
            let mut replacement = enrolled;
            change(&mut replacement);
            publish(&state.layout, &profile, &replacement);
            assert!(matches!(
                vault_auth_requirements(&mut state, &profile).await.unwrap(),
                Reply::VaultAuth { partial_in_progress: false, received_factors, .. }
                    if received_factors.is_empty()
            ));
            assert!(state.partial_unlocks.is_empty());
            assert!(state.master_keys.is_empty());
        }
    }

    #[test]
    fn an_enrollment_that_is_not_read_is_a_failure_with_no_policy_and_no_factor_held() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let (mut state, profile) =
            partially_unlocked(root.path(), &two_factor(AuthCombineMode::Any));
        let path = VaultMetadata::path(&state.layout, &profile).unwrap();
        std::fs::write(
            &path,
            br#"{
"auth_policy":"private-policy","enrolled_factors":[{"factor_id":"Password","label":"work","enrolled_at":1}],
"created_at":1,"policy_changed_at":1,"kdf":"Argon2id","hkdf":"Blake3","version":3
}"#,
        )
        .unwrap();
        let (reply, log) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
            runtime
                .block_on(vault_auth_requirements(&mut state, &profile))
                .unwrap()
        });
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains("vault metadata decoding failed"));
        assert!(log.contains("class=Data"));
        assert!(log.contains("line=4 column=1"));
        assert!(!log.contains("private"));
        assert!(matches!(
            reply,
            Reply::VaultAuthFailed { profile: failed, error: EnrollmentFailure::Invalid }
                if failed == profile
        ));
        assert!(state.partial_unlocks.is_empty());
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            runtime
                .block_on(vault_auth_requirements(&mut state, &profile))
                .unwrap(),
            Reply::VaultAuthFailed {
                error: EnrollmentFailure::Missing,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn the_same_enrollment_in_a_replaced_directory_keeps_no_progress() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let enrolled = two_factor(AuthCombineMode::All);
        let (mut state, profile) = partially_unlocked(root.path(), &enrolled);
        let vaults = state.layout.vaults_dir().unwrap();
        std::fs::rename(&vaults, vaults.with_file_name("retained")).unwrap();
        publish(&state.layout, &profile, &enrolled);
        assert!(matches!(
            vault_auth_requirements(&mut state, &profile).await.unwrap(),
            Reply::VaultAuthFailed {
                error: EnrollmentFailure::Unconfirmed,
                ..
            }
        ));
        assert!(state.partial_unlocks.is_empty());
    }

    #[tokio::test]
    async fn an_expired_partial_unlock_is_discarded_and_not_reported() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let (mut state, profile) =
            partially_unlocked(root.path(), &two_factor(AuthCombineMode::All));
        state.partial_unlocks.get_mut(&profile).unwrap().deadline = Instant::now();
        assert!(matches!(
            vault_auth_requirements(&mut state, &profile).await.unwrap(),
            Reply::VaultAuth { partial_in_progress: false, received_factors, .. }
                if received_factors.is_empty()
        ));
        assert!(state.partial_unlocks.is_empty());
    }
}
