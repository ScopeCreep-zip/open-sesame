//! Inline vault unlock: the factors a vault still requires, provided one
//! by one, and profile activation after unlock.
//!
//! The secrets daemon reports the factors a vault still requires
//! (`VaultAuthQuery`) and applies the vault's auth policy to each factor
//! submitted (`FactorSubmit`). For each required factor the overlay looks
//! up its backend (`sesame_auth::v1::AuthDispatcher::backend`) and acts on
//! what the backend requires: a factor without interaction is submitted at
//! once, the password is asked for in the overlay.
//!
//! The platform keyring factor has no backend here: the credential store
//! is on the session D-Bus bus, which this daemon's sandbox does not grant.
//! The launcher reads and submits it (`KeyringUnlock`).
//!
//! An unlock runs beside the event loop (`Runtime::unlock_pending`): keys,
//! requests and reloads are served while its factors are submitted, and a
//! dismissal lets go of it.

use crate::v1::commands::Runtime;
use crate::v1::controller::{Event, UnlockStatus};
use sesame_auth::v1::{AuthInteraction, FactorProgress, VaultAuthBackend as _};
use sesame_bus::v1::dialler::Dialler;
use sesame_bus::v1::transition;
use sesame_crypto::v1::SecureVec;
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{
    AuthFactorId, FACTOR_REPLY_TIMEOUT, KEYRING_UNLOCK_REPLY_TIMEOUT, KeyringFailure,
    LauncherRequest, ProfileAvailability, REPLY_TIMEOUT, Reply, SecretsRequest, SecurityLevel,
    TrustProfileName,
};

/// The progress shown while the factors without interaction are submitted.
fn authenticating(profile: &TrustProfileName) -> String {
    format!("Authenticating \u{201C}{profile}\u{201D}\u{2026}")
}

/// The progress shown while the password factor is verified.
fn verifying(profile: &TrustProfileName) -> String {
    format!("Verifying \u{201C}{profile}\u{201D}\u{2026}")
}

/// What follows the password factor's `progress`: the status to report, or
/// `None` when the vault's policy requires further factors, which are
/// resolved next.
fn after_password(progress: &FactorProgress) -> Option<UnlockStatus> {
    match progress {
        FactorProgress::Unlocked | FactorProgress::AlreadyUnlocked => Some(UnlockStatus::Unlocked),
        FactorProgress::MoreRequired => None,
        FactorProgress::Rejected { reason } => Some(UnlockStatus::NeedsPassword {
            error: Some(match reason {
                Some(reason) => format!("Rejected: {reason}"),
                None => "Rejected by the secrets daemon".into(),
            }),
        }),
    }
}

/// The status of a vault whose remaining factors require `interaction`
/// from the overlay after every factor without interaction was submitted.
fn interactive_status(
    profile: &TrustProfileName,
    factor: AuthFactorId,
    interaction: AuthInteraction,
) -> UnlockStatus {
    match interaction {
        AuthInteraction::PasswordEntry => UnlockStatus::NeedsPassword { error: None },
        AuthInteraction::HardwareTouch => UnlockStatus::Failed {
            message: format!(
                "Vault \u{201C}{profile}\u{201D} requires the {factor} factor (a hardware \
                 touch), which the overlay does not support"
            ),
        },
        AuthInteraction::None => UnlockStatus::Failed {
            message: format!("Vault \u{201C}{profile}\u{201D}: the {factor} factor is unavailable"),
        },
    }
}

impl Runtime {
    /// Submit every factor `profile`'s vault still requires that needs no
    /// interaction, showing progress; where the unlock stands reaches the
    /// controller as `Event::UnlockStatus` through `unlock_pending`.
    pub(crate) fn resolve_unlock(&mut self, profile: TrustProfileName) {
        tracing::info!(audit = "unlock-flow", event_type = "unlock-resolve", %profile, "resolving vault unlock factors");
        self.show_unlock_progress(authenticating(&profile));
        let owner = std::sync::Arc::clone(&self.owner);
        let (client, layout) = (self.client.clone(), self.layout.clone());
        self.unlock_pending.set(async move {
            let status = resolve(&owner, &client, &layout, &profile).await;
            Event::UnlockStatus { profile, status }
        });
    }

    /// Unwrap `profile`'s master key with the password buffer and submit
    /// it; a vault whose policy requires more factors is resolved further.
    /// Where the unlock stands reaches the controller through
    /// `unlock_pending`.
    pub(crate) fn submit_password_unlock(&mut self, profile: TrustProfileName) {
        tracing::info!(audit = "unlock-flow", event_type = "password-unlock-submit", %profile, "submitting password unlock for vault");
        // Feedback before the password KDF runs.
        self.show_unlock_progress(verifying(&profile));
        // The buffer moves into the backend, which zeroizes it on drop. The
        // runtime keeps an unallocated one: the next entry allocates its
        // own (`Runtime::password_char`).
        let password = std::mem::take(&mut self.password_buffer);
        let owner = std::sync::Arc::clone(&self.owner);
        let (client, layout) = (self.client.clone(), self.layout.clone());
        self.unlock_pending.set(async move {
            let status = match password_factor(&owner, &client, &layout, password, &profile).await {
                Ok(None) => resolve(&owner, &client, &layout, &profile).await,
                Ok(Some(status)) | Err(status) => status,
            };
            Event::UnlockStatus { profile, status }
        });
    }

    /// Activate each of `profiles` after their vaults unlocked, as a task:
    /// the hub's answer for each is logged.
    pub(crate) fn activate_profiles(&self, profiles: Vec<TrustProfileName>) {
        let client = self.client.clone();
        tokio::spawn(async move {
            for profile in profiles {
                tracing::info!(audit = "unlock-flow", event_type = "profile-activate", %profile, "activating profile after vault unlock");
                activate(&client, profile).await;
            }
        });
    }
}

/// Bring `profile` to active through the hub (`sesame_bus::v1::transition`).
async fn activate(client: &Dialler, profile: TrustProfileName) {
    let intent = match transition::intent(client, profile.clone(), ProfileAvailability::Active)
        .await
    {
        Ok(intent) => intent,
        Err(error) => {
            tracing::error!(audit = "unlock-flow", event_type = "profile-activate-failed", %profile, %error, "profile activation not asked");
            return;
        }
    };
    let result = transition::execute(client, &intent).await;
    match result {
        Ok(execution) => {
            tracing::info!(audit = "unlock-flow", event_type = "profile-activated", %profile, operation = %intent.operation_id, executor = %execution.executor, "profile activated");
        }
        Err(error) => {
            if error.is_unconfirmed() {
                tracing::warn!(audit = "unlock-flow", event_type = "profile-activate-unconfirmed", %profile, operation = %intent.operation_id, %error, "profile activation not confirmed");
            } else {
                tracing::error!(audit = "unlock-flow", event_type = "profile-activate-failed", %profile, operation = %intent.operation_id, %error, "profile activation request failed");
            }
        }
    }
}

/// The keying `profile`'s factors derive under.
async fn keying(
    owner: &Governance,
    layout: &Layout,
    profile: &TrustProfileName,
) -> Result<sesame_auth::v1::VaultKeying, UnlockStatus> {
    owner.scope::<sesame_auth::v1::VaultMetadata>()
        .run(tokio::time::sleep(FACTOR_REPLY_TIMEOUT), |scope| {
            sesame_auth::v1::VaultMetadata::load_keying(scope, layout, profile)
        })
        .await
        .map_err(sesame_auth::v1::AuthError::from)
        .and_then(std::convert::identity)
        .map(|(_, keying)| keying)
        .map_err(|e| {
            tracing::error!(%profile, audit = "unlock-flow", error = %e, "vault keying unavailable");
            UnlockStatus::Failed {
                message: format!("Vault \u{201C}{profile}\u{201D} is unreadable: {e}"),
            }
        })
}

/// The factors `profile`'s vault still requires, from the secrets daemon.
async fn remaining_factors(
    client: &Dialler,
    profile: &TrustProfileName,
) -> Result<Vec<AuthFactorId>, UnlockStatus> {
    let failed = |message: String| {
        tracing::error!(%profile, audit = "unlock-flow", %message, "vault requirements unavailable");
        UnlockStatus::Failed { message }
    };
    let request = SecretsRequest::VaultAuthQuery {
        profile: profile.clone(),
    }
    .into();
    let reply = client
        .ask(&request, SecurityLevel::Internal, REPLY_TIMEOUT)
        .await
        .map_err(|e| {
            failed(format!(
                "Vault \u{201C}{profile}\u{201D}: query failed: {e}"
            ))
        })?;
    sesame_auth::v1::remaining_factors(reply)
        .map_err(|e| failed(format!("Vault \u{201C}{profile}\u{201D}: {e}")))
}

/// Submit every factor `profile`'s vault still requires that needs no
/// interaction: unlocked when one completes the unlock; otherwise the
/// interaction the first remaining interactive factor requires. A factor
/// without interaction that is unavailable or fails is logged and the next
/// one is tried.
async fn resolve(
    owner: &Governance,
    client: &Dialler,
    layout: &Layout,
    profile: &TrustProfileName,
) -> UnlockStatus {
    let keying = match keying(owner, layout, profile).await {
        Ok(keying) => keying,
        Err(status) => return status,
    };
    let remaining = match remaining_factors(client, profile).await {
        Ok(remaining) => remaining,
        Err(status) => return status,
    };
    let auth = sesame_auth::v1::AuthDispatcher::new(None);
    let mut interactive = None;
    let mut unavailable = None;
    for factor in remaining {
        if factor == AuthFactorId::PlatformKeyring {
            match keyring_factor(client, profile).await {
                Ok(Some(progress)) if progress.is_unlocked() => return UnlockStatus::Unlocked,
                Ok(Some(FactorProgress::MoreRequired)) => {}
                Ok(Some(progress)) => {
                    tracing::warn!(%profile, %factor, audit = "unlock-flow", ?progress, "factor rejected by the secrets daemon");
                    unavailable.get_or_insert(factor);
                }
                Ok(None) => {
                    unavailable.get_or_insert(factor);
                }
                Err(reason) => {
                    return UnlockStatus::Failed {
                        message: reason.to_string(),
                    };
                }
            }
            continue;
        }
        let Some(backend) = auth.backend(factor) else {
            return UnlockStatus::Failed {
                message: format!(
                    "Vault \u{201C}{profile}\u{201D} requires the {factor} factor, which \
                     the overlay cannot provide"
                ),
            };
        };
        let interaction = backend.requires_interaction();
        if interaction != AuthInteraction::None {
            interactive.get_or_insert((factor, interaction));
            continue;
        }
        match backend.can_unlock(profile, layout).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::info!(%profile, %factor, audit = "unlock-flow", "factor unavailable (not enrolled, or its agent cannot answer)");
                unavailable.get_or_insert(factor);
                continue;
            }
            Err(e) => {
                tracing::error!(%profile, %factor, audit = "unlock-flow", error = %e, "factor enrollment unreadable");
                return UnlockStatus::Failed {
                    message: format!(
                        "Vault \u{201C}{profile}\u{201D}: {factor} enrollment unreadable: {e}"
                    ),
                };
            }
        }
        let outcome = match backend.unlock(profile, layout, &keying).await {
            Ok(outcome) => outcome,
            Err(e) => {
                tracing::warn!(%profile, %factor, audit = "unlock-flow", error = %e, "factor unlock failed");
                unavailable.get_or_insert(factor);
                continue;
            }
        };
        match submit_factor(client, outcome, profile).await {
            Ok(progress) if progress.is_unlocked() => return UnlockStatus::Unlocked,
            Ok(FactorProgress::MoreRequired) => {}
            Ok(progress) => {
                tracing::warn!(%profile, %factor, audit = "unlock-flow", ?progress, "factor rejected by the secrets daemon");
                unavailable.get_or_insert(factor);
            }
            Err(status) => return status,
        }
    }
    match (interactive, unavailable) {
        (Some((factor, interaction)), _) => interactive_status(profile, factor, interaction),
        (None, Some(factor)) => interactive_status(profile, factor, AuthInteraction::None),
        (None, None) => UnlockStatus::Failed {
            message: format!("Vault \u{201C}{profile}\u{201D} requires no factor yet is locked"),
        },
    }
}

/// Have the launcher read and submit `profile`'s platform keyring factor:
/// the secrets daemon's answer, or `None` when the factor could not be
/// submitted (no credential store, the keyring locked or its prompt
/// dismissed, no KEK). An uncertain submission stops the unlock before
/// another factor can be submitted. The keyring's own prompt waits for the user;
/// [`KEYRING_UNLOCK_REPLY_TIMEOUT`] bounds a prompt left open.
async fn keyring_factor(
    client: &Dialler,
    profile: &TrustProfileName,
) -> Result<Option<FactorProgress>, KeyringFailure> {
    let request = LauncherRequest::KeyringUnlock {
        profile: TrustProfileName::try_from(profile)
            .map_err(|_| KeyringFailure::StorageUnavailable)?,
    }
    .into();
    let reply = match client
        .ask(
            &request,
            SecurityLevel::Internal,
            KEYRING_UNLOCK_REPLY_TIMEOUT,
        )
        .await
    {
        Ok(reply) => reply,
        Err(e) => {
            tracing::warn!(
                audit = "unlock-flow",
                errno = sesame_types::v1::PrivateCause::errno(&e),
                "keyring unlock not confirmed"
            );
            return Err(KeyringFailure::Unconfirmed);
        }
    };
    keyring_answer(profile, reply)
}

fn keyring_answer(
    profile: &TrustProfileName,
    reply: Reply,
) -> Result<Option<FactorProgress>, KeyringFailure> {
    match &reply {
        Reply::KeyringUnlockFailed {
            profile: target,
            reason,
        } if target == profile => {
            tracing::info!(
                audit = "unlock-flow",
                class = reason.class(),
                "platform keyring factor unavailable"
            );
            return match reason {
                KeyringFailure::Unconfirmed => Err(*reason),
                KeyringFailure::StoreUnreachable
                | KeyringFailure::Enrollment(_)
                | KeyringFailure::FactorRefused
                | KeyringFailure::TimedOut
                | KeyringFailure::StorageUnavailable
                | KeyringFailure::AtCapacity => Ok(None),
            };
        }
        Reply::Factor {
            profile: target, ..
        }
        | Reply::UnlockRejected {
            profile: Some(target),
            ..
        } if target == profile => {}
        _ => return Err(KeyringFailure::Unconfirmed),
    }
    match FactorProgress::from_response(reply) {
        Ok(progress) => {
            tracing::info!(%profile, audit = "unlock-flow", ?progress, "platform keyring factor submitted by the launcher");
            Ok(Some(progress))
        }
        Err(e) => {
            tracing::error!(%profile, audit = "unlock-flow", error = %e, "unexpected answer to the keyring unlock request");
            Err(KeyringFailure::Unconfirmed)
        }
    }
}

/// Submit `outcome` as a factor of `profile`'s vault.
async fn submit_factor(
    client: &Dialler,
    outcome: sesame_auth::v1::UnlockOutcome,
    profile: &TrustProfileName,
) -> Result<FactorProgress, UnlockStatus> {
    let factor = outcome.factor_id;
    let failed = |message: String| {
        tracing::error!(%profile, %factor, audit = "unlock-flow", %message, "factor submission failed");
        UnlockStatus::Failed { message }
    };
    let request = outcome
        .into_factor_submit(profile)
        .map_err(|_| failed("factor submission storage unavailable".into()))?
        .into();
    let reply = client
        .ask(&request, SecurityLevel::Internal, FACTOR_REPLY_TIMEOUT)
        .await
        .map_err(|e| {
            failed(format!(
                "Vault \u{201C}{profile}\u{201D}: submission failed: {e}"
            ))
        })?;
    let progress = FactorProgress::from_response(reply)
        .map_err(|e| failed(format!("Vault \u{201C}{profile}\u{201D}: {e}")))?;
    tracing::info!(%profile, %factor, audit = "unlock-flow", ?progress, "factor submitted");
    Ok(progress)
}

/// Unwrap and submit the password factor: the status it settles, or `None`
/// when the vault requires further factors.
async fn password_factor(
    owner: &Governance,
    client: &Dialler,
    layout: &Layout,
    password: SecureVec,
    profile: &TrustProfileName,
) -> Result<Option<UnlockStatus>, UnlockStatus> {
    if password.is_empty() {
        return Ok(Some(UnlockStatus::NeedsPassword {
            error: Some("Enter the password".into()),
        }));
    }
    let keying = keying(owner, layout, profile).await?;
    let backend = sesame_auth::v1::PasswordBackend::new().with_password(password);
    let outcome = match backend.unlock(profile, layout, &keying).await {
        Ok(outcome) => outcome,
        Err(sesame_auth::v1::AuthError::UnwrapFailed) => {
            tracing::info!(%profile, audit = "unlock-flow", "wrong password");
            return Ok(Some(UnlockStatus::NeedsPassword {
                error: Some("Wrong password".into()),
            }));
        }
        Err(e) => {
            tracing::error!(%profile, audit = "unlock-flow", error = %e, "password unlock failed");
            return Err(UnlockStatus::Failed {
                message: format!("Vault \u{201C}{profile}\u{201D}: password unlock failed: {e}"),
            });
        }
    };
    Ok(after_password(
        &submit_factor(client, outcome, profile).await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn work() -> TrustProfileName {
        TrustProfileName::try_from("work").unwrap()
    }

    #[test]
    fn unresolved_keyring_submission_stops_automatic_factor_selection() {
        let failed = |profile, reason| Reply::KeyringUnlockFailed { profile, reason };
        assert_eq!(
            keyring_answer(&work(), failed(work(), KeyringFailure::FactorRefused)),
            Ok(None)
        );
        for reply in [
            failed(work(), KeyringFailure::Unconfirmed),
            failed(
                TrustProfileName::try_from("other").unwrap(),
                KeyringFailure::FactorRefused,
            ),
            Reply::SetDefaultProfile { success: true },
        ] {
            assert_eq!(
                keyring_answer(&work(), reply),
                Err(KeyringFailure::Unconfirmed)
            );
        }
        assert_eq!(
            keyring_answer(
                &work(),
                Reply::UnlockRejected {
                    profile: Some(work()),
                    reason: sesame_types::v1::UnlockRejectedReason::AlreadyUnlocked,
                }
            ),
            Ok(Some(FactorProgress::AlreadyUnlocked))
        );
    }

    #[test]
    fn an_accepted_password_of_a_multi_factor_vault_continues_to_the_next_factor() {
        assert_eq!(after_password(&FactorProgress::MoreRequired), None);
        assert_eq!(
            after_password(&FactorProgress::Unlocked),
            Some(UnlockStatus::Unlocked)
        );
        assert_eq!(
            after_password(&FactorProgress::AlreadyUnlocked),
            Some(UnlockStatus::Unlocked)
        );
    }

    #[test]
    fn a_rejected_password_factor_shows_the_reason() {
        assert_eq!(
            after_password(&FactorProgress::Rejected {
                reason: Some(sesame_types::v1::FactorFailure::Expired)
            }),
            Some(UnlockStatus::NeedsPassword {
                error: Some("Rejected: partial unlock expired; submit the factors again".into())
            })
        );
    }

    #[test]
    fn each_interaction_maps_to_what_the_overlay_does() {
        assert_eq!(
            interactive_status(
                &work(),
                AuthFactorId::Password,
                AuthInteraction::PasswordEntry
            ),
            UnlockStatus::NeedsPassword { error: None }
        );
        assert!(matches!(
            interactive_status(&work(), AuthFactorId::Fido2, AuthInteraction::HardwareTouch),
            UnlockStatus::Failed { message } if message.contains("fido2")
        ));
        assert!(matches!(
            interactive_status(&work(), AuthFactorId::SshAgent, AuthInteraction::None),
            UnlockStatus::Failed { message } if message.contains("unavailable")
        ));
    }
}
