//! Applying a transition to the vault state, under the applied policy.

use sesame_config::v1::Config;
use sesame_types::v1::{Error, ProfileAvailability, TransitionIntent, TransitionOutcome};

use crate::v1::vault::VaultState;

/// Why an admitted transition came to no outcome.
#[derive(Debug)]
pub(super) enum Interruption {
    /// No authorization policy is applied: the configuration this daemon
    /// was given is rejected, which its operator corrects. Nothing of the
    /// transition is granted.
    NoPolicy(anyhow::Error),
    /// Preparing or closing the vault failed.
    Vault(Error),
}

impl std::fmt::Display for Interruption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPolicy(error) => write!(
                f,
                "no authorization policy is applied, so no profile is activated: {error}"
            ),
            Self::Vault(error) => error.fmt(f),
        }
    }
}

impl From<Error> for Interruption {
    fn from(error: Error) -> Self {
        Self::Vault(error)
    }
}

/// The applied authorization policy, from `policy`.
fn applied(policy: &impl Fn() -> anyhow::Result<Config>) -> Result<Config, Interruption> {
    policy().map_err(Interruption::NoPolicy)
}

/// Apply `intent` to `state`. `policy` is the applied authorization
/// policy as it is when called (`ConfigApplicationState::policy`).
///
/// A deactivation needs no policy and no configured profile: revocation
/// stays possible when the profile is gone from the configuration or the
/// configuration is rejected. An activation is `Rejected` when the
/// profile is not configured or its vault is not unlocked. Otherwise its
/// vault is prepared, which grants nothing, and the policy is read again
/// after that native work: the grant is made only if the profile is
/// still configured, with no await between that reading and the grant.
///
/// # Errors
///
/// [`Interruption::NoPolicy`] for an activation with no applied policy,
/// and [`Interruption::Vault`] for the failures of preparing or closing
/// the vault. These are not policy decisions: the transition is
/// interrupted, not rejected.
pub(super) async fn mutate(
    state: &mut VaultState,
    policy: &impl Fn() -> anyhow::Result<Config>,
    intent: &TransitionIntent,
) -> Result<TransitionOutcome, Interruption> {
    if intent.desired == ProfileAvailability::Inactive {
        state.deactivate_profile(&intent.profile).await?;
        return Ok(TransitionOutcome::Applied);
    }
    let configured = |config: &Config| config.profiles.contains_key(intent.profile.as_ref());
    if !configured(&applied(policy)?) || !state.master_keys.contains_key(&intent.profile) {
        return Ok(TransitionOutcome::Rejected);
    }
    state.prepare_vault(&intent.profile).await?;
    if !configured(&applied(policy)?) {
        state.active_profiles.remove(&intent.profile);
        return Ok(TransitionOutcome::Rejected);
    }
    state.activate_profile(&intent.profile);
    Ok(TransitionOutcome::Applied)
}

#[cfg(test)]
mod tests {
    use std::future::{Future, poll_fn};
    use std::sync::{Mutex, mpsc};
    use std::task::Poll;
    use std::time::Duration;

    use sesame_config::v1::Config;
    use sesame_types::v1::{ProfileAvailability, TransitionOutcome};

    use super::{Interruption, mutate};
    use crate::v1::lifecycle::test_support;

    /// A policy source a test changes: `None` is no applied policy.
    fn source(policy: &Mutex<Option<Config>>) -> impl Fn() -> anyhow::Result<Config> + '_ {
        || {
            policy
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| anyhow::anyhow!("the configuration is rejected"))
        }
    }

    #[tokio::test]
    async fn a_profile_removed_or_a_policy_lost_during_preparation_grants_nothing() {
        for lose_policy in [false, true] {
            let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
            let intent = test_support::intent();
            let mut state = test_support::state(directory.path(), &intent);
            let current = Mutex::new(Some(test_support::config(&intent)));
            // Native work a dropped request left running: the activation
            // waits for it before it prepares the vault.
            let (release, barrier) = mpsc::channel();
            let mut abandoned = Box::pin(state.preparation.run(move || {
                barrier.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(())
            }));
            poll_fn(|cx| {
                assert!(abandoned.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(abandoned);
            let policy = source(&current);
            let mut activation = Box::pin(mutate(&mut state, &policy, &intent));
            poll_fn(|cx| {
                assert!(activation.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            if lose_policy {
                *current.lock().unwrap() = None;
            } else {
                current
                    .lock()
                    .unwrap()
                    .as_mut()
                    .unwrap()
                    .profiles
                    .remove(intent.profile.as_ref());
            }
            release.send(()).unwrap();
            let outcome = tokio::time::timeout(Duration::from_secs(5), activation)
                .await
                .unwrap();
            if lose_policy {
                assert!(matches!(outcome, Err(Interruption::NoPolicy(_))));
            } else {
                assert_eq!(outcome.unwrap(), TransitionOutcome::Rejected);
            }
            assert!(!state.active_profiles.contains(&intent.profile));
            assert!(
                state.vaults.contains_key(&intent.profile),
                "a prepared vault is not an authorization"
            );
            assert!(state.vault_for(&intent.profile).await.is_err());
            state.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_profile_gone_from_the_configuration_is_still_deactivated() {
        let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let mut intent = test_support::intent();
        let mut state = test_support::state(directory.path(), &intent);
        state.prepare_vault(&intent.profile).await.unwrap();
        state.activate_profile(&intent.profile);
        intent.desired = ProfileAvailability::Inactive;
        for policy in [Some(Config::default()), None] {
            let current = Mutex::new(policy);
            assert_eq!(
                mutate(&mut state, &source(&current), &intent)
                    .await
                    .unwrap(),
                TransitionOutcome::Applied
            );
            assert!(!state.active_profiles.contains(&intent.profile));
            assert!(state.vaults.is_empty());
        }
        state.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn without_an_applied_policy_no_vault_is_prepared_and_nothing_is_granted() {
        let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let intent = test_support::intent();
        let mut state = test_support::state(directory.path(), &intent);
        let current = Mutex::new(None);
        let error = mutate(&mut state, &source(&current), &intent)
            .await
            .unwrap_err();
        assert!(matches!(error, Interruption::NoPolicy(_)), "{error}");
        assert!(
            error
                .to_string()
                .contains("no authorization policy is applied"),
            "{error}"
        );
        assert!(!state.active_profiles.contains(&intent.profile));
        assert!(state.vaults.is_empty());
        state.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_profile_that_is_not_configured_or_not_unlocked_is_rejected() {
        let directory = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let intent = test_support::intent();
        let mut state = test_support::state(directory.path(), &intent);
        let unconfigured = Mutex::new(Some(Config::default()));
        assert_eq!(
            mutate(&mut state, &source(&unconfigured), &intent)
                .await
                .unwrap(),
            TransitionOutcome::Rejected
        );
        state.master_keys.clear();
        let configured = Mutex::new(Some(test_support::config(&intent)));
        assert_eq!(
            mutate(&mut state, &source(&configured), &intent)
                .await
                .unwrap(),
            TransitionOutcome::Rejected
        );
        assert!(state.active_profiles.is_empty());
        state.shutdown().await.unwrap();
    }
}
