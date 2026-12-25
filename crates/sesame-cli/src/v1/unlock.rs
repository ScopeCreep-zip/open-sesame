//! `sesame unlock` and `sesame lock`: a vault's factors submitted to the
//! secrets daemon, and its key material locked away.

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_auth::v1::{AuthInteraction, FactorProgress, VaultAuthBackend, VaultKeying};
use sesame_bus::v1::dialler::Dialler;
use sesame_layout::v1::Layout;
use sesame_types::v1::{AuthFactorId, Reply, SecretsRequest, SecurityLevel, TrustProfileName};

use super::cli::ProfileSpecs;
use super::helpers::unexpected;
use super::ipc::{Bus, rpc};
use super::prompt;

/// Submit one factor's key material: whether the vault is now unlocked
/// ([`FactorProgress::is_unlocked`]) or needs more factors.
///
/// # Errors
///
/// The request errors, a factor the secrets daemon refused, and any answer
/// that is not a factor reply.
pub(crate) async fn submit_factor(
    client: &Dialler,
    outcome: sesame_auth::v1::UnlockOutcome,
    profile: &TrustProfileName,
) -> anyhow::Result<FactorProgress> {
    let factor_id = outcome.factor_id;
    let request = outcome.into_factor_submit(profile)?;
    let progress =
        FactorProgress::from_response(rpc(client, request, SecurityLevel::SecretsOnly).await?)?;
    match &progress {
        FactorProgress::Unlocked => println!(
            "{}",
            format!("Vault '{profile}' unlocked via {factor_id}.").green()
        ),
        FactorProgress::AlreadyUnlocked => println!(
            "{}",
            format!("Vault '{profile}' already unlocked.").yellow()
        ),
        FactorProgress::MoreRequired => {
            tracing::debug!(%profile, %factor_id, "factor accepted, more required");
        }
        FactorProgress::Rejected {
            reason: Some(reason),
        } => {
            anyhow::bail!("factor {factor_id} rejected for vault '{profile}': {reason}")
        }
        FactorProgress::Rejected { reason: None } => {
            anyhow::bail!("factor {factor_id} rejected: the secrets daemon gave no reason")
        }
    }
    Ok(progress)
}

/// Submit the non-interactive factor `backend` provides when it can unlock
/// now. `None` when it cannot, or it failed: the failure is printed and
/// the other factors are tried.
async fn non_interactive_factor(
    client: &Dialler,
    layout: &Layout,
    profile: &TrustProfileName,
    keying: &VaultKeying,
    backend: &dyn VaultAuthBackend,
) -> anyhow::Result<Option<FactorProgress>> {
    if !backend.can_unlock(profile, layout).await? {
        return Ok(None);
    }
    let name = backend.name();
    match backend.unlock(profile, layout, keying).await {
        Ok(outcome) => match submit_factor(client, outcome, profile).await {
            Ok(progress) => Ok(Some(progress)),
            Err(e) => {
                eprintln!("{} {name} factor rejected: {e:#}", "WARN:".yellow().bold());
                Ok(None)
            }
        },
        Err(e) => {
            eprintln!("{} {name} unlock failed: {e}", "WARN:".yellow().bold());
            Ok(None)
        }
    }
}

/// Prompt for the vault password and submit it as a factor.
async fn password_factor(
    client: &Dialler,
    layout: &Layout,
    profile: &TrustProfileName,
    keying: &VaultKeying,
) -> anyhow::Result<FactorProgress> {
    let password = prompt::password(&format!("Password for vault '{profile}'"))?;
    let backend = sesame_auth::v1::PasswordBackend::new().with_password(password);
    let outcome = backend.unlock(profile, layout, keying).await.map_err(|e| {
        anyhow::anyhow!(
            "password unlock failed for vault '{profile}': {e}\n\
             Check your password or re-initialize the vault."
        )
    })?;
    submit_factor(client, outcome, profile).await
}

/// The factors `profile`'s vault still requires, from the secrets daemon.
async fn remaining_factors(
    client: &Dialler,
    profile: &TrustProfileName,
) -> anyhow::Result<Vec<AuthFactorId>> {
    let request = SecretsRequest::VaultAuthQuery {
        profile: TrustProfileName::try_from(profile)?,
    };
    let reply = rpc(client, request, SecurityLevel::SecretsOnly).await?;
    sesame_auth::v1::remaining_factors(reply).with_context(|| format!("vault '{profile}'"))
}

/// Unlock one vault: every factor it still requires, the non-interactive
/// ones first, then the password; after a password the vault's remaining
/// factors are read again.
pub(crate) async fn unlock_profile(
    owner: &sesame_types::v1::exact::driver::Governance,
    client: &Dialler,
    layout: &Layout,
    profile: &TrustProfileName,
) -> anyhow::Result<()> {
    let (_, keying) = super::enrollment::load_keying(owner, layout, profile).await?;
    let auth = sesame_auth::v1::AuthDispatcher::new(sesame_daemon::v1::credential_store().await);
    let mut password_submitted = false;
    loop {
        let mut needs_password = false;
        for factor in remaining_factors(client, profile).await? {
            let backend = auth.backend(factor).ok_or_else(|| {
                anyhow::anyhow!(
                    "vault '{profile}' requires factor '{factor}', which this CLI cannot provide"
                )
            })?;
            match backend.requires_interaction() {
                AuthInteraction::None => {
                    let progress =
                        non_interactive_factor(client, layout, profile, &keying, backend).await?;
                    if progress.is_some_and(|p| p.is_unlocked()) {
                        return Ok(());
                    }
                }
                AuthInteraction::PasswordEntry => needs_password = true,
                AuthInteraction::HardwareTouch => anyhow::bail!(
                    "vault '{profile}' requires the {factor} factor (a hardware touch), \
                     which this CLI does not support"
                ),
            }
        }
        if !needs_password || password_submitted {
            anyhow::bail!(
                "failed to unlock vault '{profile}': every available factor was submitted.\n\
                 Ensure your SSH key is loaded (ssh-add -l), your login keyring is unlocked, \
                 or check your vault auth policy."
            );
        }
        password_submitted = true;
        if password_factor(client, layout, profile, &keying)
            .await?
            .is_unlocked()
        {
            return Ok(());
        }
    }
}

pub(crate) async fn cmd_unlock(bus: &mut Bus, specs: &ProfileSpecs) -> anyhow::Result<()> {
    let layout = bus.layout().clone();
    let owner = std::sync::Arc::clone(bus.owner());
    let client = bus.joined().await?;
    for spec in specs {
        unlock_profile(&owner, client, &layout, &spec.vault).await?;
    }
    Ok(())
}

pub(crate) async fn cmd_lock(
    bus: &mut Bus,
    profile: Option<TrustProfileName>,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    match rpc(
        client,
        SecretsRequest::Lock { profile },
        SecurityLevel::SecretsOnly,
    )
    .await?
    {
        Reply::Lock {
            success: true,
            profiles_locked,
        } => {
            if profiles_locked.is_empty() {
                println!("{}", "All vaults locked. Key material zeroized.".green());
            } else {
                for p in &profiles_locked {
                    println!(
                        "{}",
                        format!("Vault '{p}' locked. Key material zeroized.").green()
                    );
                }
            }
            Ok(())
        }
        Reply::Lock { success: false, .. } => anyhow::bail!("lock failed"),
        other => Err(unexpected(&other)),
    }
}
