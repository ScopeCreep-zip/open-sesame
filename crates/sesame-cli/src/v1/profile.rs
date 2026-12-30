//! `sesame profile`: list, activate, deactivate, set the default, show.

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_bus::v1::transition;
use sesame_layout::v1::Layout;
use sesame_types::v1::{HubRequest, ProfileAvailability, Reply, SecurityLevel, TrustProfileName};

use super::helpers::{table, unexpected};
use super::ipc::{Bus, rpc};

pub(crate) async fn cmd_profile_list(bus: &mut Bus) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    match &*rpc(client, HubRequest::ProfileList, SecurityLevel::Internal).await? {
        Reply::ProfileList { profiles } if profiles.is_empty() => {
            println!("{}", "No profiles configured.".dimmed());
        }
        Reply::ProfileList { profiles } => {
            let mut table = table(&["Name", "Active", "Default"]);
            for p in profiles {
                let active = match p.is_active {
                    Some(true) => "yes".green().to_string(),
                    Some(false) => "no".dimmed().to_string(),
                    None => "unknown".yellow().to_string(),
                };
                let default = if p.is_default {
                    "yes".green().to_string()
                } else {
                    String::new()
                };
                table.add_row(vec![p.name.to_string(), active, default]);
            }
            println!("{table}");
        }
        other => return Err(unexpected(other)),
    }
    Ok(())
}

/// Bring `profile` to `desired` through the hub: the intent stated from
/// the hub's own list and this session's key, executed, looked up when
/// its answer is not read, and the answer held to the intent
/// (`sesame_bus::v1::transition`).
async fn transition_to(
    bus: &mut Bus,
    profile: TrustProfileName,
    desired: ProfileAvailability,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let failed = || {
        let verb = match desired {
            ProfileAvailability::Active => "activate",
            ProfileAvailability::Inactive => "deactivate",
        };
        format!("failed to {verb} profile '{profile}'")
    };
    let intent = transition::intent(client, profile.clone(), desired)
        .await
        .with_context(failed)?;
    if let Err(error) = transition::execute(client, &intent).await {
        let context = if error.is_unconfirmed() {
            format!("could not confirm the requested state of profile '{profile}'")
        } else {
            failed()
        };
        return Err(error).context(context);
    }
    Ok(())
}

pub(crate) async fn cmd_profile_activate(
    bus: &mut Bus,
    profile: TrustProfileName,
) -> anyhow::Result<()> {
    transition_to(bus, profile.clone(), ProfileAvailability::Active).await?;
    println!("Profile '{}' activated.", profile.green());
    Ok(())
}

pub(crate) async fn cmd_profile_deactivate(
    bus: &mut Bus,
    profile: TrustProfileName,
) -> anyhow::Result<()> {
    transition_to(bus, profile.clone(), ProfileAvailability::Inactive).await?;
    println!("Profile '{}' deactivated.", profile.green());
    Ok(())
}

pub(crate) async fn cmd_profile_default(
    bus: &mut Bus,
    profile_name: TrustProfileName,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let name = profile_name.clone();
    match &*rpc(
        client,
        HubRequest::SetDefaultProfile { profile_name },
        SecurityLevel::Internal,
    )
    .await?
    {
        Reply::SetDefaultProfile { success: true } => {
            println!("Default profile set to '{}'.", name.green());
            Ok(())
        }
        Reply::SetDefaultProfile { success: false } => {
            anyhow::bail!("failed to set default profile to '{name}'")
        }
        other => Err(unexpected(other)),
    }
}

pub(crate) fn cmd_profile_show(layout: &Layout, name: &TrustProfileName) -> anyhow::Result<()> {
    let config = sesame_config::v1::load_config(layout)?;
    let profile = config
        .profiles
        .get(name.as_ref())
        .ok_or_else(|| anyhow::anyhow!("profile '{name}' not found in config"))?;
    let toml_str = toml::to_string_pretty(profile).context("failed to serialize profile config")?;

    println!("Profile: {}", name.bold());
    if *name == config.global.default_profile {
        println!("(default profile)");
    }
    println!();
    println!("{toml_str}");
    Ok(())
}
