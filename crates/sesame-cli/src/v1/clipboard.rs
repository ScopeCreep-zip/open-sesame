//! `sesame clipboard`: the clipboard daemon's history, one entry, and
//! clearing a profile's history.

use crate::v1::style::Paint as _;
use sesame_types::v1::{
    ClipboardEntryId, ClipboardRequest, Reply, SecurityLevel, TrustProfileName,
};

use super::helpers::{table, unexpected};
use super::ipc::{Bus, rpc};

pub(crate) async fn cmd_clipboard_history(
    bus: &mut Bus,
    profile: TrustProfileName,
    limit: u32,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    match rpc(
        client,
        ClipboardRequest::ClipboardHistory { profile, limit },
        SecurityLevel::Internal,
    )
    .await?
    {
        Reply::ClipboardHistory { entries } if entries.is_empty() => {
            println!("{}", "No clipboard history.".dimmed());
        }
        Reply::ClipboardHistory { entries } => {
            let mut table = table(&["ID", "Type", "Sensitivity", "Preview"]);
            for e in &entries {
                table.add_row([
                    e.entry_id.to_string().as_str(),
                    e.content_type.as_str(),
                    format!("{:?}", e.sensitivity).as_str(),
                    e.preview.as_ref(),
                ]);
            }
            println!("{table}");
        }
        other => return Err(unexpected(&other)),
    }
    Ok(())
}

pub(crate) async fn cmd_clipboard_clear(
    bus: &mut Bus,
    profile: TrustProfileName,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    match rpc(
        client,
        ClipboardRequest::ClipboardClear { profile },
        SecurityLevel::Internal,
    )
    .await?
    {
        Reply::ClipboardClear { success: true } => {
            println!("{}", "Clipboard history cleared.".green());
            Ok(())
        }
        Reply::ClipboardClear { success: false } => {
            anyhow::bail!("failed to clear clipboard history")
        }
        other => Err(unexpected(&other)),
    }
}

pub(crate) async fn cmd_clipboard_get(
    bus: &mut Bus,
    entry_id: ClipboardEntryId,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    match rpc(
        client,
        ClipboardRequest::ClipboardGet { entry_id },
        SecurityLevel::Internal,
    )
    .await?
    {
        Reply::ClipboardGet {
            content: Some(content),
            content_type,
        } => {
            if let Some(ct) = content_type {
                eprintln!("Content-Type: {ct}");
            }
            println!("{}", content.as_ref());
            Ok(())
        }
        Reply::ClipboardGet { content: None, .. } => {
            anyhow::bail!("clipboard entry {entry_id} not found or expired")
        }
        other => Err(unexpected(&other)),
    }
}
