//! Secret operations (get, set, delete, list) behind the security gates,
//! and the account of the vaults the hub asks for.

use crate::v1::acl::{Request, check_access, check_secret_requester};
use crate::v1::dispatch::{Context, Requester, audit};
use crate::v1::vault::VaultState;

use sesame_crypto::v1::SecureBytes;
use sesame_secrets::v1::SecretsStore;
use sesame_types::v1::{
    Error, Reply, Result, SecretAction, SecretDenialReason, SecretOutcome, SensitiveBytes,
    TrustProfileName, VaultInventory,
};

/// The security gates, in order:
///
/// 0. an applied authorization policy;
/// 1. any vault unlocked;
/// 2. the profile active;
/// 3. the requester's identity;
/// 4. its rate;
/// 5. the profile's access policy;
/// 6. the key's form (key requests).
///
/// The denial of the first gate that fails, audited; `None` when every
/// gate passes.
async fn gate(
    requester: &Requester<'_>,
    ctx: &mut Context<'_>,
    action: SecretAction,
    profile: &TrustProfileName,
    request: Request<'_>,
) -> Option<SecretDenialReason> {
    // Only admitted names are audit metadata. Delay the validation decision
    // until after authorization so an earlier refusal keeps its precedence.
    let validated = match request {
        Request::Key(key) => sesame_types::v1::validate_secret_key(key).map(|()| Some(key)),
        Request::List => Ok(None),
    };
    let key = validated.as_ref().ok().copied().flatten();
    // The policy every later gate reads is one acquisition: what was
    // accepted and applied, or nothing.
    let policy = match ctx.config.policy() {
        Ok(policy) => policy,
        Err(error) => {
            let class = report(action, &error);
            audit(
                ctx,
                requester,
                action,
                profile,
                key,
                SecretOutcome::PolicyUnavailable,
            )
            .await;
            return Some(SecretDenialReason::PolicyUnavailable(class));
        }
    };
    let (outcome, reason) = if ctx.vault_state.master_keys.is_empty() {
        (SecretOutcome::Locked, SecretDenialReason::Locked)
    } else if !ctx.vault_state.active_profiles.contains(profile) {
        (
            SecretOutcome::ProfileNotActive,
            SecretDenialReason::ProfileNotActive,
        )
    } else {
        check_secret_requester(requester.id, requester.name);
        if !ctx.rate_limiter.check(requester.name) {
            tracing::warn!(audit = "rate-limit", requester = %requester.name, %profile, ?request, "secret request rate limit exceeded");
            (SecretOutcome::RateLimited, SecretDenialReason::RateLimited)
        } else if !check_access(&policy, profile, requester.name, request) {
            (
                SecretOutcome::AccessDenied,
                SecretDenialReason::AccessDenied,
            )
        } else if let Err(error) = validated {
            (
                SecretOutcome::InvalidKey,
                SecretDenialReason::VaultError(report(action, &error)),
            )
        } else {
            return None;
        }
    };
    audit(ctx, requester, action, profile, key, outcome).await;
    Some(reason)
}

/// The audit event carries request metadata separately. Neither channel
/// renders the cause, which can contain rejected input or database text.
fn report(action: SecretAction, error: &Error) -> sesame_types::v1::ErrorClass {
    let class = error.category();
    let errno = sesame_types::v1::PrivateCause::errno(error);
    tracing::error!(
        action = action.label(),
        class = class.label(),
        errno,
        "secret operation failed"
    );
    class
}

fn failure(action: SecretAction, error: &Error) -> (SecretOutcome, SecretDenialReason) {
    let class = report(action, error);
    if error.is_not_found() {
        (SecretOutcome::NotFound, SecretDenialReason::NotFound)
    } else {
        (SecretOutcome::Failed, SecretDenialReason::VaultError(class))
    }
}

/// Audit the `result` of secret operation `action` and return its value,
/// or its [`failure`] denial.
async fn settle<T>(
    ctx: &Context<'_>,
    requester: &Requester<'_>,
    action: SecretAction,
    profile: &TrustProfileName,
    key: Option<&str>,
    result: Result<T>,
) -> std::result::Result<T, SecretDenialReason> {
    let (outcome, settled) = match result {
        Ok(value) => (SecretOutcome::Success, Ok(value)),
        Err(error) => {
            let (outcome, reason) = failure(action, &error);
            (outcome, Err(reason))
        }
    };
    audit(ctx, requester, action, profile, key, outcome).await;
    settled
}

/// A stored secret as it crosses the bus: sealed under the profile's IPC
/// key (ADR-SEC-006).
#[cfg(feature = "ipc-field-encryption")]
fn bus_value(
    state: &VaultState,
    profile: &TrustProfileName,
    secret: &SecureBytes,
) -> Result<SensitiveBytes> {
    let sealed = zeroize::Zeroizing::new(state.encrypt_for_ipc(profile, secret.as_bytes())?);
    Ok(SensitiveBytes::try_from_slice(&sealed)?)
}

/// A stored secret as it crosses the bus: as stored (the session's
/// encryption is the boundary).
#[cfg(not(feature = "ipc-field-encryption"))]
fn bus_value(
    _state: &VaultState,
    _profile: &TrustProfileName,
    secret: &SecureBytes,
) -> Result<SensitiveBytes> {
    Ok(SensitiveBytes::try_from_slice(secret.as_bytes())?)
}

/// A secret value from the bus as it is stored: opened from the profile's
/// IPC key seal (ADR-SEC-006).
#[cfg(feature = "ipc-field-encryption")]
pub(crate) fn stored_value(
    state: &VaultState,
    profile: &TrustProfileName,
    value: &SensitiveBytes,
) -> Result<SecureBytes> {
    state.decrypt_from_ipc(profile, value.as_bytes())
}

/// A secret value from the bus as it is stored: as sent.
#[cfg(not(feature = "ipc-field-encryption"))]
pub(crate) fn stored_value(
    _state: &VaultState,
    _profile: &TrustProfileName,
    value: &SensitiveBytes,
) -> Result<SecureBytes> {
    Ok(SecureBytes::try_from_slice(value.as_bytes())?)
}

/// Handle `SecretGet`.
pub(crate) async fn handle_secret_get(
    requester: &Requester<'_>,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
    key: &str,
) -> std::result::Result<Reply, std::collections::TryReserveError> {
    let denied = |reason| Reply::SecretGet {
        key: String::new(),
        value: SensitiveBytes::empty(),
        denial: Some(reason),
    };
    let action = SecretAction::Get;
    if let Some(reason) = gate(requester, ctx, action, profile, Request::Key(key)).await {
        return Ok(denied(reason));
    }
    // Only an authorized, validated key can enter the successful reply.
    // Acquire it before opening the vault or resolving a secret.
    let reply_key = sesame_types::v1::own_text(key)?;
    let result = async {
        let secret = ctx
            .vault_state
            .vault_for(profile)
            .await?
            .resolve(key)
            .await?;
        bus_value(ctx.vault_state, profile, &secret)
    }
    .await;
    Ok(
        match settle(ctx, requester, action, profile, Some(key), result).await {
            Ok(value) => Reply::SecretGet {
                key: reply_key,
                value,
                denial: None,
            },
            Err(reason) => denied(reason),
        },
    )
}

/// Handle `SecretSet`.
pub(crate) async fn handle_secret_set(
    requester: &Requester<'_>,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
    key: &str,
    value: &SensitiveBytes,
) -> Reply {
    let action = SecretAction::Set;
    if let Some(reason) = gate(requester, ctx, action, profile, Request::Key(key)).await {
        return Reply::SecretSet {
            success: false,
            denial: Some(reason),
        };
    }
    let result = async {
        let stored = stored_value(ctx.vault_state, profile, value)?;
        ctx.vault_state
            .vault_for(profile)
            .await?
            .set(key, stored.as_bytes())
            .await
    }
    .await;
    let denial = settle(ctx, requester, action, profile, Some(key), result)
        .await
        .err();
    Reply::SecretSet {
        success: denial.is_none(),
        denial,
    }
}

/// Handle `SecretDelete`.
pub(crate) async fn handle_secret_delete(
    requester: &Requester<'_>,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
    key: &str,
) -> Reply {
    let action = SecretAction::Delete;
    if let Some(reason) = gate(requester, ctx, action, profile, Request::Key(key)).await {
        return Reply::SecretDelete {
            success: false,
            denial: Some(reason),
        };
    }
    let result = async { ctx.vault_state.vault_for(profile).await?.delete(key).await }.await;
    let denial = settle(ctx, requester, action, profile, Some(key), result)
        .await
        .err();
    Reply::SecretDelete {
        success: denial.is_none(),
        denial,
    }
}

/// Handle `SecretList`.
pub(crate) async fn handle_secret_list(
    requester: &Requester<'_>,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
) -> Reply {
    let action = SecretAction::List;
    if let Some(reason) = gate(requester, ctx, action, profile, Request::List).await {
        return Reply::SecretList {
            keys: vec![],
            denial: Some(reason),
        };
    }
    let result = async {
        ctx.vault_state
            .vault_for(profile)
            .await?
            .store()
            .list_keys()
            .await
    }
    .await;
    match settle(ctx, requester, action, profile, None, result).await {
        Ok(keys) => Reply::SecretList { keys, denial: None },
        Err(reason) => Reply::SecretList {
            keys: vec![],
            denial: Some(reason),
        },
    }
}

/// The answer to `SecretsState`: the active profiles and each vault's
/// lock state from the vault directory
/// and this daemon's state, or why that inventory is not read.
pub(crate) fn secrets_state(
    state: &VaultState,
) -> std::result::Result<Reply, std::collections::TryReserveError> {
    Ok(Reply::SecretsState {
        active_profiles: state.active_profiles()?,
        lock_state: match state.inventory() {
            Ok(states) => VaultInventory::Known(states),
            Err(error) => VaultInventory::Unavailable(error.report()?),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_failure_keeps_the_rejected_name_local() {
        let root = tempfile::tempdir().unwrap();
        let state = crate::v1::test_support::empty_vault_state(root.path());
        let directory = state.layout.vaults_dir().unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        let marker = "private-marker".repeat(6);
        std::fs::write(directory.join(format!("{marker}.db")), []).unwrap();
        let failure = state.inventory().unwrap_err();
        let cause = std::error::Error::source(&failure)
            .unwrap()
            .downcast_ref::<sesame_types::v1::PrivateCause>()
            .unwrap()
            .inspect::<Error>()
            .unwrap();
        assert_eq!(cause.class(), "validation");
        assert!(!format!("{cause} {cause:?}").contains(&marker));
        let (reply, log) = sesame_logging::v1::capture_log(tracing::Level::ERROR, || {
            secrets_state(&state).unwrap()
        });
        assert_eq!(log.matches("vault inventory failed").count(), 1);
        assert!(log.contains("invalid-vault-name"));
        assert!(!log.contains(&marker));
        let Reply::SecretsState { lock_state, .. } = reply else {
            panic!("wrong reply")
        };
        assert_eq!(
            lock_state,
            VaultInventory::Unavailable(sesame_types::v1::InventoryFailure::InvalidName)
        );
    }

    #[test]
    fn inventory_refuses_non_files_and_reports_directory_io_once() {
        for (non_file, class) in [(true, "invalid-vault-file"), (false, "vault-inventory-io")] {
            let root = tempfile::tempdir().unwrap();
            let state = crate::v1::test_support::empty_vault_state(root.path());
            let directory = state.layout.vaults_dir().unwrap();
            if non_file {
                std::fs::create_dir_all(directory.join("private-marker.db")).unwrap();
            } else {
                std::fs::create_dir_all(directory.parent().unwrap()).unwrap();
                std::fs::write(&directory, []).unwrap();
            }
            let (reply, log) = sesame_logging::v1::capture_log(tracing::Level::TRACE, || {
                secrets_state(&state).unwrap()
            });
            let Reply::SecretsState { lock_state, .. } = reply else {
                panic!("wrong reply")
            };
            let VaultInventory::Unavailable(failure) = lock_state else {
                panic!("an unread inventory was published")
            };
            assert_eq!(failure.class(), class);
            assert_eq!(log.matches("vault inventory failed").count(), 1);
            assert_eq!(log.matches(class).count(), 1);
            assert_eq!(log.contains("errno="), !non_file);
            assert!(!log.contains("private-marker"));
        }
    }

    #[test]
    fn only_an_absent_key_is_not_found() {
        assert_eq!(
            failure(SecretAction::Get, &Error::NotFound("secret key: k".into())),
            (SecretOutcome::NotFound, SecretDenialReason::NotFound)
        );
        for (error, class) in [
            (Error::Secrets("private-marker".into()), "secrets"),
            (Error::Validation("private-marker".into()), "validation"),
            (Error::Io(std::io::Error::from_raw_os_error(13)), "io"),
            (
                Error::PolicyUnavailable(sesame_types::v1::PrivateCause::new(
                    std::io::Error::from_raw_os_error(13),
                )),
                "policy-unavailable",
            ),
        ] {
            let ((outcome, reason), log) =
                sesame_logging::v1::capture_log(tracing::Level::ERROR, || {
                    failure(SecretAction::Get, &error)
                });
            assert_eq!(outcome, SecretOutcome::Failed);
            assert_eq!(reason, SecretDenialReason::VaultError(error.category()));
            assert_eq!(error.category().label(), class);
            assert_eq!(log.matches("secret operation failed").count(), 1);
            assert!(log.contains(class));
            assert_eq!(
                log.contains("errno=13"),
                matches!(class, "io" | "policy-unavailable")
            );
            assert!(!log.contains("private-marker"));
        }
    }
}
