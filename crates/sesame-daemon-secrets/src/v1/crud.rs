//! Secret operations (get, set, delete, list) behind the security gates,
//! and the account of the vaults the hub asks for.

use crate::v1::acl::{Request, check_access, check_secret_requester};
use crate::v1::dispatch::{Context, Requester, audit};
use crate::v1::vault::VaultState;

use sesame_crypto::v1::SecureBytes;
use sesame_secrets::v1::SecretsStore;
use sesame_types::v1::{
    Error, Reply, Result, SecretDenialReason, SensitiveBytes, TrustProfileName,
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
    requester: &Requester,
    ctx: &mut Context<'_>,
    action: &str,
    profile: &TrustProfileName,
    request: Request<'_>,
) -> Option<SecretDenialReason> {
    let key = match request {
        Request::Key(key) => Some(key),
        Request::List => None,
    };
    // The policy every later gate reads is one acquisition: what was
    // accepted and applied, or nothing.
    let policy = match ctx.config.policy() {
        Ok(policy) => policy,
        Err(error) => {
            audit(
                ctx,
                requester,
                action,
                profile,
                key,
                "denied-policy-unavailable",
            )
            .await;
            return Some(SecretDenialReason::PolicyUnavailable(error.to_string()));
        }
    };
    let (outcome, reason) = if ctx.vault_state.master_keys.is_empty() {
        ("denied-locked", SecretDenialReason::Locked)
    } else if !ctx.vault_state.active_profiles.contains(profile) {
        (
            "denied-profile-not-active",
            SecretDenialReason::ProfileNotActive,
        )
    } else {
        check_secret_requester(requester.id, &requester.name);
        if !ctx.rate_limiter.check(&requester.name) {
            tracing::warn!(audit = "rate-limit", requester = %requester.name, %profile, ?request, "secret request rate limit exceeded");
            ("rate-limited", SecretDenialReason::RateLimited)
        } else if !check_access(&policy, profile, &requester.name, request) {
            ("denied-acl", SecretDenialReason::AccessDenied)
        } else if let Some(Err(error)) = key.map(sesame_types::v1::validate_secret_key) {
            (
                "denied-invalid-key",
                SecretDenialReason::VaultError(error.to_string()),
            )
        } else {
            return None;
        }
    };
    audit(ctx, requester, action, profile, key, outcome).await;
    Some(reason)
}

/// The audit outcome and denial of a failed secret operation: an absent
/// key is `NotFound`, every other failure a `VaultError` carrying it.
fn failure(error: Error) -> (&'static str, SecretDenialReason) {
    match error {
        Error::NotFound(_) => ("not-found", SecretDenialReason::NotFound),
        other => ("failed", SecretDenialReason::VaultError(other.to_string())),
    }
}

/// Audit the `result` of secret operation `action` and return its value,
/// or its [`failure`] denial.
async fn settle<T>(
    ctx: &Context<'_>,
    requester: &Requester,
    action: &str,
    profile: &TrustProfileName,
    key: Option<&str>,
    result: Result<T>,
) -> std::result::Result<T, SecretDenialReason> {
    let (outcome, settled) = match result {
        Ok(value) => ("success", Ok(value)),
        Err(error) => {
            tracing::error!(%profile, action, key, %error, "secret operation failed");
            let (outcome, reason) = failure(error);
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
    Ok(SensitiveBytes::from_slice(&sealed))
}

/// A stored secret as it crosses the bus: as stored (the session's
/// encryption is the boundary).
#[cfg(not(feature = "ipc-field-encryption"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "one signature with the ipc-field-encryption variant"
)]
fn bus_value(
    _state: &VaultState,
    _profile: &TrustProfileName,
    secret: &SecureBytes,
) -> Result<SensitiveBytes> {
    Ok(SensitiveBytes::from_slice(secret.as_bytes()))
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
#[expect(
    clippy::unnecessary_wraps,
    reason = "one signature with the ipc-field-encryption variant"
)]
pub(crate) fn stored_value(
    _state: &VaultState,
    _profile: &TrustProfileName,
    value: &SensitiveBytes,
) -> Result<SecureBytes> {
    Ok(SecureBytes::from_slice(value.as_bytes()))
}

/// Handle `SecretGet`.
pub(crate) async fn handle_secret_get(
    requester: &Requester,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
    key: &str,
) -> Reply {
    let denied = |reason| Reply::SecretGet {
        key: key.to_owned(),
        value: SensitiveBytes::from_slice(&[]),
        denial: Some(reason),
    };
    if let Some(reason) = gate(requester, ctx, "get", profile, Request::Key(key)).await {
        return denied(reason);
    }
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
    match settle(ctx, requester, "get", profile, Some(key), result).await {
        Ok(value) => Reply::SecretGet {
            key: key.to_owned(),
            value,
            denial: None,
        },
        Err(reason) => denied(reason),
    }
}

/// Handle `SecretSet`.
pub(crate) async fn handle_secret_set(
    requester: &Requester,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
    key: &str,
    value: &SensitiveBytes,
) -> Reply {
    if let Some(reason) = gate(requester, ctx, "set", profile, Request::Key(key)).await {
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
    let denial = settle(ctx, requester, "set", profile, Some(key), result)
        .await
        .err();
    Reply::SecretSet {
        success: denial.is_none(),
        denial,
    }
}

/// Handle `SecretDelete`.
pub(crate) async fn handle_secret_delete(
    requester: &Requester,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
    key: &str,
) -> Reply {
    if let Some(reason) = gate(requester, ctx, "delete", profile, Request::Key(key)).await {
        return Reply::SecretDelete {
            success: false,
            denial: Some(reason),
        };
    }
    let result = async { ctx.vault_state.vault_for(profile).await?.delete(key).await }.await;
    let denial = settle(ctx, requester, "delete", profile, Some(key), result)
        .await
        .err();
    Reply::SecretDelete {
        success: denial.is_none(),
        denial,
    }
}

/// Handle `SecretList`.
pub(crate) async fn handle_secret_list(
    requester: &Requester,
    ctx: &mut Context<'_>,
    profile: &TrustProfileName,
) -> Reply {
    if let Some(reason) = gate(requester, ctx, "list", profile, Request::List).await {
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
    match settle(ctx, requester, "list", profile, None, result).await {
        Ok(keys) => Reply::SecretList { keys, denial: None },
        Err(reason) => Reply::SecretList {
            keys: vec![],
            denial: Some(reason),
        },
    }
}

/// The answer to `SecretsState`: whether every vault is locked, the
/// active profiles, and each vault's lock state from the vault directory
/// and this daemon's state, or why that inventory is not read.
pub(crate) fn secrets_state(state: &VaultState) -> Reply {
    Reply::SecretsState {
        locked: state.master_keys.is_empty(),
        active_profiles: state.active_profiles(),
        lock_state: state.inventory().map_err(|error| error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_absent_key_is_not_found() {
        assert_eq!(
            failure(Error::NotFound("secret key: k".into())),
            ("not-found", SecretDenialReason::NotFound)
        );
        let (outcome, reason) = failure(Error::Secrets("database disk image is malformed".into()));
        assert_eq!(outcome, "failed");
        assert!(
            matches!(&reason, SecretDenialReason::VaultError(m) if m.contains("malformed")),
            "{reason:?}"
        );
    }
}
