//! Secret operations (get, set, delete, list) behind the security gates,
//! and the account of the vaults the hub asks for.

use crate::v1::acl::{Request, check_access, check_secret_requester};
use crate::v1::dispatch::{Context, Requester, audit};
use crate::v1::vault::VaultState;

use sesame_crypto::v1::SecureBytes;
use sesame_secrets::v1::SecretsStore;
use sesame_types::v1::exact::identifier::SecretKey;
use sesame_types::v1::{
    Error, Reply, Result, SecretAction, SecretChange, SecretDenialReason, SecretKeys,
    SecretOutcome, SecretRead, SensitiveBytes, TrustProfileName, VaultInventory, own_text,
    validate_secret_key,
};
use std::collections::TryReserveError;

/// The security gates, in order:
///
/// 0. an applied authorization policy;
/// 1. any vault unlocked;
/// 2. the profile active;
/// 3. the requester's identity;
/// 4. its rate;
/// 5. the profile's access policy;
/// 6. the key's form (key requests), as `form` states it: the checked key,
///    or its refusal.
///
/// The denial of the first gate that fails, audited; `None` when every
/// gate passes. Only a checked key is audit metadata, and its refusal is
/// decided last, so an earlier denial keeps its precedence.
async fn gate(
    requester: &Requester,
    ctx: &mut Context<'_>,
    action: SecretAction,
    profile: &TrustProfileName,
    request: Request<'_>,
    form: std::result::Result<Option<&SecretKey>, &Error>,
) -> Option<SecretDenialReason> {
    let key = form.ok().flatten();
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
        let principal = requester.principal;
        check_secret_requester(requester.id, principal);
        if !ctx.rate_limiter.check(principal) {
            tracing::warn!(audit = "rate-limit", requester = principal.name(), %profile, ?request, "secret request rate limit exceeded");
            (SecretOutcome::RateLimited, SecretDenialReason::RateLimited)
        } else if !check_access(&policy, profile, principal, request) {
            (
                SecretOutcome::AccessDenied,
                SecretDenialReason::AccessDenied,
            )
        } else if let Err(error) = form {
            (
                SecretOutcome::InvalidKey,
                SecretDenialReason::VaultError(report(action, error)),
            )
        } else {
            return None;
        }
    };
    audit(ctx, requester, action, profile, key, outcome).await;
    Some(reason)
}

/// The proposed `key` once every gate has passed it, in storage of its own:
/// what the operation, its audit event and its reply name. The copy is made
/// before any vault is opened, so its refusal has no effect to undo.
async fn admit(
    requester: &Requester,
    ctx: &mut Context<'_>,
    action: SecretAction,
    profile: &TrustProfileName,
    key: &str,
) -> std::result::Result<std::result::Result<SecretKey, SecretDenialReason>, TryReserveError> {
    let checked = match validate_secret_key(key) {
        Ok(()) => {
            let copy = own_text(key)?;
            SecretKey::new(copy).map_err(|_| Error::Validation("secret key refused".into()))
        }
        Err(refused) => Err(refused),
    };
    let form = checked.as_ref().map(Some);
    if let Some(reason) = gate(requester, ctx, action, profile, Request::Key(key), form).await {
        return Ok(Err(reason));
    }
    // The last gate has already refused a key without its form.
    Ok(checked.map_err(|error| SecretDenialReason::VaultError(error.category())))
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
    requester: &Requester,
    action: SecretAction,
    profile: &TrustProfileName,
    key: Option<&SecretKey>,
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
    requester: &Requester,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
    key: &str,
) -> std::result::Result<Reply, TryReserveError> {
    let action = SecretAction::Get;
    let key = match admit(requester, ctx, action, profile, key).await? {
        Ok(key) => key,
        Err(reason) => return Ok(Reply::SecretGet(SecretRead::Denied(reason))),
    };
    let result = async {
        let secret = ctx
            .vault_state
            .vault_for(profile)
            .await?
            .resolve(key.as_str())
            .await?;
        bus_value(ctx.vault_state, profile, &secret)
    }
    .await;
    let settled = settle(ctx, requester, action, profile, Some(&key), result).await;
    Ok(Reply::SecretGet(match settled {
        Ok(value) => SecretRead::Found { key, value },
        Err(reason) => SecretRead::Denied(reason),
    }))
}

/// Handle `SecretSet`.
pub(crate) async fn handle_secret_set(
    requester: &Requester,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
    key: &str,
    value: &SensitiveBytes,
) -> std::result::Result<Reply, TryReserveError> {
    let action = SecretAction::Set;
    let key = match admit(requester, ctx, action, profile, key).await? {
        Ok(key) => key,
        Err(reason) => return Ok(Reply::SecretSet(SecretChange::Denied(reason))),
    };
    let result = async {
        let stored = stored_value(ctx.vault_state, profile, value)?;
        ctx.vault_state
            .vault_for(profile)
            .await?
            .set(key.as_str(), stored.as_bytes())
            .await
    }
    .await;
    let settled = settle(ctx, requester, action, profile, Some(&key), result).await;
    Ok(Reply::SecretSet(settled.into()))
}

/// Handle `SecretDelete`.
pub(crate) async fn handle_secret_delete(
    requester: &Requester,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
    key: &str,
) -> std::result::Result<Reply, TryReserveError> {
    let action = SecretAction::Delete;
    let key = match admit(requester, ctx, action, profile, key).await? {
        Ok(key) => key,
        Err(reason) => return Ok(Reply::SecretDelete(SecretChange::Denied(reason))),
    };
    let result = async {
        ctx.vault_state
            .vault_for(profile)
            .await?
            .delete(key.as_str())
            .await
    }
    .await;
    let settled = settle(ctx, requester, action, profile, Some(&key), result).await;
    Ok(Reply::SecretDelete(settled.into()))
}

/// The stored key names as a reply states them. A name the key rule does not
/// admit was not stored through this daemon, and is an error of the vault's.
fn listed(stored: Vec<String>) -> Result<Vec<SecretKey>> {
    let mut keys = Vec::new();
    keys.try_reserve_exact(stored.len())
        .map_err(Error::GuardedAllocation)?;
    for key in stored {
        keys.push(
            SecretKey::new(key)
                .map_err(|_| Error::Secrets("the vault holds a name that is no key".into()))?,
        );
    }
    Ok(keys)
}

/// Handle `SecretList`.
pub(crate) async fn handle_secret_list(
    requester: &Requester,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
) -> Reply {
    let action = SecretAction::List;
    if let Some(reason) = gate(requester, ctx, action, profile, Request::List, Ok(None)).await {
        return Reply::SecretList(SecretKeys::Denied(reason));
    }
    let result = async {
        let vault = ctx.vault_state.vault_for(profile).await?;
        listed(vault.store().list_keys().await?)
    }
    .await;
    Reply::SecretList(
        match settle(ctx, requester, action, profile, None, result).await {
            Ok(keys) => SecretKeys::Listed(keys),
            Err(reason) => SecretKeys::Denied(reason),
        },
    )
}

/// The answer to `SecretsState`: the active profiles and each vault's
/// lock state from the vault directory
/// and this daemon's state, or why that inventory is not read.
pub(crate) fn secrets_state(state: &VaultState) -> std::result::Result<Reply, TryReserveError> {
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

    /// The names are moved into the reply, and one the rule refuses makes the
    /// listing an error that does not repeat it.
    #[test]
    fn a_listing_states_checked_names_alone() {
        let name = String::from("api-key");
        let address = name.as_ptr();
        let keys = listed(vec![name, "b".into()]).unwrap();
        assert_eq!(keys[0].as_str().as_ptr(), address);
        assert_eq!(keys[1].as_str(), "b");
        let refused = listed(vec!["../private-marker".into()]).unwrap_err();
        assert_eq!(refused.class(), "secrets");
        assert!(!format!("{refused} {refused:?}").contains("private-marker"));
    }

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
