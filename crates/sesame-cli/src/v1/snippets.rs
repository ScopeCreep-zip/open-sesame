//! `sesame snippet`: list, expand and add the snippets daemon's snippets.

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::{Reply, SecurityLevel, SnippetsRequest, TrustProfileName};

use super::helpers::{table, unexpected};
use super::ipc::{Bus, rpc};

/// `trigger` as the snippets daemon keys it, refused here before it is asked.
fn named(trigger: &str) -> anyhow::Result<Identifier> {
    Identifier::new(trigger).context("the snippet trigger is not an identifier")
}

pub(crate) async fn cmd_snippet_list(
    bus: &mut Bus,
    profile: TrustProfileName,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    match &*rpc(
        client,
        SnippetsRequest::SnippetList { profile },
        SecurityLevel::Internal,
    )
    .await?
    {
        Reply::SnippetList { snippets } if snippets.is_empty() => {
            println!("{}", "No snippets configured.".dimmed());
        }
        Reply::SnippetList { snippets } => {
            let mut table = table(&["Trigger", "Template Preview"]);
            for s in snippets {
                table.add_row([s.trigger.as_str(), s.template_preview.as_ref()]);
            }
            println!("{table}");
        }
        other => return Err(unexpected(other)),
    }
    Ok(())
}

pub(crate) async fn cmd_snippet_expand(
    bus: &mut Bus,
    profile: TrustProfileName,
    trigger: &str,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let request = SnippetsRequest::SnippetExpand {
        profile,
        trigger: named(trigger)?,
    };
    match &*rpc(client, request, SecurityLevel::Internal).await? {
        Reply::SnippetExpand {
            expanded: Some(text),
        } => {
            println!("{}", text.as_ref());
            Ok(())
        }
        Reply::SnippetExpand { expanded: None } => {
            anyhow::bail!("snippet trigger '{trigger}' not found")
        }
        other => Err(unexpected(other)),
    }
}

pub(crate) async fn cmd_snippet_add(
    bus: &mut Bus,
    profile: TrustProfileName,
    trigger: &str,
    template: &str,
) -> anyhow::Result<()> {
    let client = bus.joined().await?;
    let request = SnippetsRequest::SnippetAdd {
        profile,
        trigger: named(trigger)?,
        template: template.try_into()?,
    };
    match &*rpc(client, request, SecurityLevel::Internal).await? {
        Reply::SnippetAdd { success: true } => {
            println!("Snippet '{}' added.", trigger.green());
            Ok(())
        }
        Reply::SnippetAdd { success: false } => anyhow::bail!("failed to add snippet"),
        other => Err(unexpected(other)),
    }
}
