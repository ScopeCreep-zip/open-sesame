//! `sesame secret`: set, get, delete and list a profile's secrets.

use std::io::Write;

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_types::v1::{
    Reply, SecretChange, SecretKeys, SecretRead, SecretsRequest, SecurityLevel, SensitiveBytes,
    TrustProfileName, validate_secret_key,
};

use super::helpers::{format_denial_reason, unexpected, validate_profile_in_config};
use super::ipc::{Bus, rpc};
use super::prompt;

pub(crate) async fn cmd_secret_set(
    bus: &mut Bus,
    profile: &TrustProfileName,
    key: &str,
) -> anyhow::Result<()> {
    validate_secret_key(key)?;
    validate_profile_in_config(bus.layout(), profile)?;
    let client = bus.joined().await?;
    let value = prompt::secret_value(&format!("Value for '{key}'"))?;
    let request = SecretsRequest::SecretSet {
        profile: profile.clone(),
        key: key.into(),
        value: SensitiveBytes::try_from_slice(value.as_bytes())
            .context("the value is not taken into protected memory")?,
    };
    drop(value);

    let reply = rpc(client, request, SecurityLevel::SecretsOnly).await?;
    match &*reply {
        Reply::SecretSet(SecretChange::Done) => {
            println!("Secret '{key}' stored in profile '{profile}'.");
            Ok(())
        }
        Reply::SecretSet(SecretChange::Denied(reason)) => {
            anyhow::bail!("{}", format_denial_reason(reason, key, profile))
        }
        other => Err(unexpected(other)),
    }
}

pub(crate) async fn cmd_secret_get(
    bus: &mut Bus,
    profile: &TrustProfileName,
    key: &str,
) -> anyhow::Result<()> {
    validate_secret_key(key)?;
    validate_profile_in_config(bus.layout(), profile)?;
    let request = SecretsRequest::SecretGet {
        profile: profile.clone(),
        key: key.into(),
    };
    let client = bus.joined().await?;
    let reply = rpc(client, request, SecurityLevel::SecretsOnly).await?;
    match &*reply {
        Reply::SecretGet(SecretRead::Denied(reason)) => {
            anyhow::bail!("{}", format_denial_reason(reason, key, profile))
        }
        // The value is written byte-exact; a trailing newline follows it
        // on a terminal only, so piped output is the secret itself.
        Reply::SecretGet(SecretRead::Found { key: found, value }) => {
            anyhow::ensure!(
                found.as_str() == key,
                "the reply to SecretGet names another key"
            );
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(value.as_bytes())
                .context("failed to write the secret to stdout")?;
            if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
                writeln!(stdout).context("failed to write to stdout")?;
            }
            stdout.flush().context("failed to write to stdout")
        }
        other => Err(unexpected(other)),
    }
}

pub(crate) async fn cmd_secret_delete(
    bus: &mut Bus,
    profile: &TrustProfileName,
    key: &str,
    skip_confirm: bool,
) -> anyhow::Result<()> {
    validate_secret_key(key)?;
    validate_profile_in_config(bus.layout(), profile)?;
    if !skip_confirm
        && !prompt::confirm(&format!("Delete secret '{key}' from profile '{profile}'?"))?
    {
        println!("Cancelled.");
        return Ok(());
    }
    let request = SecretsRequest::SecretDelete {
        profile: profile.clone(),
        key: key.into(),
    };
    let client = bus.joined().await?;
    let reply = rpc(client, request, SecurityLevel::SecretsOnly).await?;
    match &*reply {
        Reply::SecretDelete(SecretChange::Done) => {
            println!("Secret '{key}' deleted from profile '{profile}'.");
            Ok(())
        }
        Reply::SecretDelete(SecretChange::Denied(reason)) => {
            anyhow::bail!("{}", format_denial_reason(reason, key, profile))
        }
        other => Err(unexpected(other)),
    }
}

pub(crate) async fn cmd_secret_list(
    bus: &mut Bus,
    profile: &TrustProfileName,
) -> anyhow::Result<()> {
    validate_profile_in_config(bus.layout(), profile)?;
    let request = SecretsRequest::SecretList {
        profile: profile.clone(),
    };
    let client = bus.joined().await?;
    let reply = rpc(client, request, SecurityLevel::SecretsOnly).await?;
    match &*reply {
        Reply::SecretList(SecretKeys::Denied(reason)) => {
            anyhow::bail!("{}", format_denial_reason(reason, "", profile))
        }
        Reply::SecretList(SecretKeys::Listed(keys)) if keys.is_empty() => {
            println!("{}", "No secrets in this profile.".dimmed());
            Ok(())
        }
        Reply::SecretList(SecretKeys::Listed(keys)) => {
            println!("Secrets in profile '{}':", profile.as_ref().bold());
            for k in keys {
                println!("  - {k}");
            }
            Ok(())
        }
        other => Err(unexpected(other)),
    }
}
