//! What a vault requires for unlock, and how far a partial unlock is.

use super::{enrollment, policy};
use crate::v1::vault::VaultState;
use sesame_auth::v1::VaultMetadata;
use sesame_types::v1::{AuthFactorId, Reply, TrustProfileName};
use tokio::time::Instant;

/// The answer to `VaultAuthQuery` for `profile`: its enrolled factors and
/// policy, and the factors a partial unlock holds; or why its enrollment
/// is not read, with no policy.
///
/// A partial unlock is reported only while the enrollment it was admitted
/// under still stands and its deadline has not passed; otherwise it is
/// discarded here, with the key pieces it held.
pub(crate) fn vault_auth_requirements(state: &mut VaultState, profile: &TrustProfileName) -> Reply {
    let failed = |error: String| Reply::VaultAuthFailed {
        profile: profile.clone(),
        error,
    };
    let metadata = match VaultMetadata::load(&state.layout, profile) {
        Ok(metadata) => metadata,
        Err(error) => {
            tracing::warn!(%profile, %error, "vault auth query failed");
            state.partial_unlocks.remove(profile);
            return failed(format!(
                "the enrollment of profile '{profile}' is not read: {error}"
            ));
        }
    };
    if let Err(error) = enrollment::discard_stale(state, profile, &metadata) {
        return failed(error.to_string());
    }
    let now = Instant::now();
    if state
        .partial_unlocks
        .get(profile)
        .is_some_and(|partial| partial.is_expired(now))
    {
        state.partial_unlocks.remove(profile);
    }
    let enrolled_factors: Vec<AuthFactorId> = metadata
        .enrolled_factors
        .iter()
        .map(|factor| factor.factor_id)
        .collect();
    let mut received_factors = Vec::new();
    if let Some(partial) = state.partial_unlocks.get_mut(profile) {
        policy::reconcile(
            partial,
            &metadata.auth_policy,
            enrolled_factors.iter().copied(),
        );
        received_factors = partial.received_factors.keys().copied().collect();
        received_factors.sort_unstable();
    }
    Reply::VaultAuth {
        profile: profile.clone(),
        enrolled_factors,
        auth_policy: metadata.auth_policy,
        partial_in_progress: state.partial_unlocks.contains_key(profile),
        received_factors,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::v1::test_support::empty_vault_state;
    use crate::v1::unlock::test_support::{admitted, two_factor};
    use crate::v1::vault::{PARTIAL_UNLOCK_TIMEOUT, PartialUnlock};
    use sesame_crypto::v1::SecureBytes;
    use sesame_types::v1::AuthCombineMode;
    use std::collections::{HashMap, HashSet};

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
                remaining_required: HashSet::from([AuthFactorId::Password]),
                remaining_additional: 0,
                deadline: Instant::now() + PARTIAL_UNLOCK_TIMEOUT,
            },
        );
        (state, profile)
    }

    #[test]
    fn a_partial_unlock_is_reported_with_the_factors_it_holds() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let (mut state, profile) =
            partially_unlocked(root.path(), &two_factor(AuthCombineMode::All));
        assert!(matches!(
            vault_auth_requirements(&mut state, &profile),
            Reply::VaultAuth { partial_in_progress: true, received_factors, enrolled_factors, .. }
                if received_factors == [AuthFactorId::SshAgent]
                    && enrolled_factors == [AuthFactorId::Password, AuthFactorId::SshAgent]
        ));
    }

    #[test]
    fn factors_held_under_one_enrollment_are_not_reported_under_another() {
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
            replacement.save(&state.layout, &profile).unwrap();
            assert!(matches!(
                vault_auth_requirements(&mut state, &profile),
                Reply::VaultAuth { partial_in_progress: false, received_factors, .. }
                    if received_factors.is_empty()
            ));
            assert!(state.partial_unlocks.is_empty());
            assert!(state.master_keys.is_empty());
        }
    }

    #[test]
    fn an_enrollment_that_is_not_read_is_a_failure_with_no_policy_and_no_factor_held() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let (mut state, profile) =
            partially_unlocked(root.path(), &two_factor(AuthCombineMode::Any));
        let path = VaultMetadata::path(&state.layout, &profile).unwrap();
        std::fs::write(&path, b"damaged metadata").unwrap();
        assert!(matches!(
            vault_auth_requirements(&mut state, &profile),
            Reply::VaultAuthFailed { profile: failed, error }
                if failed == profile && error.contains("corrupt vault metadata")
        ));
        assert!(state.partial_unlocks.is_empty());
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            vault_auth_requirements(&mut state, &profile),
            Reply::VaultAuthFailed { error, .. } if error.contains("does not exist")
        ));
    }

    #[test]
    fn the_same_enrollment_in_a_replaced_directory_keeps_no_progress() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let enrolled = two_factor(AuthCombineMode::All);
        let (mut state, profile) = partially_unlocked(root.path(), &enrolled);
        let vaults = state.layout.vaults_dir().unwrap();
        std::fs::rename(&vaults, vaults.with_file_name("retained")).unwrap();
        enrolled.save(&state.layout, &profile).unwrap();
        assert!(matches!(
            vault_auth_requirements(&mut state, &profile),
            Reply::VaultAuthFailed { error, .. } if error.contains("was replaced")
        ));
        assert!(state.partial_unlocks.is_empty());
    }

    #[test]
    fn an_expired_partial_unlock_is_discarded_and_not_reported() {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let (mut state, profile) =
            partially_unlocked(root.path(), &two_factor(AuthCombineMode::All));
        state.partial_unlocks.get_mut(&profile).unwrap().deadline = Instant::now();
        assert!(matches!(
            vault_auth_requirements(&mut state, &profile),
            Reply::VaultAuth { partial_in_progress: false, received_factors, .. }
                if received_factors.is_empty()
        ));
        assert!(state.partial_unlocks.is_empty());
    }
}
