//! `sesame input`: the input daemon's layers and status.

use crate::v1::style::Paint as _;
use sesame_types::v1::{InputRequest, Reply, SecurityLevel};

use super::helpers::{table, unexpected};
use super::ipc::{Bus, rpc};

pub(crate) async fn cmd_input_layers(bus: &mut Bus) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    match &*rpc(
        client,
        InputRequest::InputLayersList,
        SecurityLevel::Internal,
    )
    .await?
    {
        Reply::InputLayersList { layers } if layers.is_empty() => {
            println!("{}", "No input layers configured.".dimmed());
        }
        Reply::InputLayersList { layers } => {
            let mut table = table(&["Layer", "Active", "Remaps"]);
            for l in layers {
                let active = if l.is_active {
                    "yes".green().to_string()
                } else {
                    "no".dimmed().to_string()
                };
                table.add_row([
                    l.name.as_str(),
                    active.as_str(),
                    l.remap_count.to_string().as_str(),
                ]);
            }
            println!("{table}");
        }
        other => return Err(unexpected(other)),
    }
    Ok(())
}

pub(crate) async fn cmd_input_status(bus: &mut Bus) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let reply = rpc(client, InputRequest::InputStatus, SecurityLevel::Internal).await?;
    let Reply::InputStatus {
        active_layer,
        grabbed_devices,
        remapping_active,
    } = &*reply
    else {
        return Err(unexpected(&reply));
    };
    let status = if *remapping_active {
        "active".green().to_string()
    } else {
        "inactive".yellow().to_string()
    };
    println!("Remapping: {status}");
    println!("Active layer: {}", active_layer.as_str().bold());
    if grabbed_devices.is_empty() {
        println!("Grabbed devices: {}", "none".dimmed());
    } else {
        println!("Grabbed devices:");
        for d in grabbed_devices {
            println!("  - {d}");
        }
    }
    Ok(())
}
