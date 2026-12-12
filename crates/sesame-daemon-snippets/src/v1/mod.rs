//! The snippet daemon.
//!
//! Holds text snippets in memory, keyed by trust profile and trigger, and
//! serves `SnippetsRequest` on the bus: list, expand, and add. Expansion
//! returns the stored template verbatim. Snippets come only from
//! `SnippetAdd` and last for the daemon's lifetime (the configuration
//! defines none).
//!
//! Landlock: bus client, configuration (read), systemd notification socket.
//! No network access beyond the session with the hub.

use anyhow::Context;
use clap::Parser;
use sesame_daemon::v1::{DaemonIdentity, EventLoop, LogFormat, Shutdown, Wake};
use sesame_types::v1::{Reply, SnippetInfo, SnippetsRequest};
use std::collections::BTreeMap;
use std::convert::Infallible;

/// In-memory snippet store: `(profile name, trigger)` to template,
/// ordered so listings are deterministic.
type SnippetMap = BTreeMap<(String, String), String>;

const IDENTITY: DaemonIdentity = DaemonIdentity {
    daemon: sesame_types::v1::Daemon::Snippets,
    version: env!("CARGO_PKG_VERSION"),
    capabilities: &["snippets", "expansion"],
};

#[derive(Parser, Debug)]
#[command(name = IDENTITY.daemon.name(), about = "Snippet daemon")]
struct Cli {
    #[arg(long, value_enum, default_value = "json", env = "PDS_LOG_FORMAT")]
    log_format: LogFormat,
}

/// Longest preview, in characters, including the `...` marker.
const PREVIEW_CHARS: usize = 80;

/// The template itself when it fits in `PREVIEW_CHARS` characters,
/// otherwise its first `PREVIEW_CHARS - 3` characters followed by `...`.
/// Counts characters, not bytes, so a multibyte template never splits a
/// code point.
fn template_preview(template: &str) -> String {
    if template.chars().count() <= PREVIEW_CHARS {
        return template.to_string();
    }
    let mut preview: String = template.chars().take(PREVIEW_CHARS - 3).collect();
    preview.push_str("...");
    preview
}

/// Snippets defined for `profile`, as `SnippetInfo` previews, ordered by
/// trigger.
fn list_snippets(snippets: &SnippetMap, profile: &str) -> Vec<SnippetInfo> {
    snippets
        .iter()
        .filter(|((p, _), _)| p == profile)
        .map(|((_, trigger), template)| SnippetInfo {
            trigger: trigger.clone(),
            template_preview: template_preview(template),
        })
        .collect()
}

/// The reply to `request`: every request this daemon serves, and the hub
/// hands it no other.
fn serve(snippets: &mut SnippetMap, request: SnippetsRequest) -> Reply {
    match request {
        SnippetsRequest::SnippetList { profile } => {
            let listed = list_snippets(snippets, profile.as_ref());
            tracing::debug!(%profile, count = listed.len(), "SnippetList");
            Reply::SnippetList { snippets: listed }
        }
        SnippetsRequest::SnippetExpand { profile, trigger } => {
            let expanded = snippets
                .get(&(profile.to_string(), trigger.clone()))
                .cloned();
            tracing::debug!(%profile, %trigger, found = expanded.is_some(), "SnippetExpand");
            Reply::SnippetExpand { expanded }
        }
        SnippetsRequest::SnippetAdd {
            profile,
            trigger,
            template,
        } => {
            tracing::info!(%profile, %trigger, "snippet added");
            snippets.insert((profile.to_string(), trigger), template);
            Reply::SnippetAdd { success: true }
        }
    }
}

/// Run the daemon to its end.
///
/// # Errors
///
/// When it cannot start (logging, the layout, the configuration, the
/// sandbox, the runtime, the bus), or when the session with the hub ends.
/// systemd restarts it.
pub(crate) fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    sesame_daemon::v1::init_logging(cli.log_format)?;

    tracing::info!(daemon = %IDENTITY.daemon, "starting");

    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::security::harden_process();

    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::security::apply_resource_limits(
        &sesame_platform_linux::v1::security::ResourceLimits {
            nofile: 4096,
            memlock_bytes: 0,
        },
    );

    let (layout, config) = sesame_daemon::v1::startup()?;

    sesame_types::v1::init_secure_memory();

    // The sandbox is applied on the only thread; the configuration
    // watcher starts inside it.
    let confinement = sesame_daemon::v1::confine(
        &layout,
        &config,
        IDENTITY.daemon,
        sesame_daemon::v1::Build::Headless,
    )?;

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?
        .block_on(run(layout, config, confinement))
}

/// The daemon, from its session with the hub to its end, inside the
/// sandbox.
async fn run(
    layout: sesame_layout::v1::Layout,
    config: sesame_config::v1::Config,
    confinement: sesame_types::v1::Confinement,
) -> anyhow::Result<()> {
    let mut events = EventLoop::new(
        IDENTITY.daemon,
        Shutdown::register()?,
        sesame_daemon::v1::watch_config(&layout, config)?,
    );
    let client = sesame_daemon::v1::connect_bus(&layout, &IDENTITY).await?;
    let mut snippets = SnippetMap::new();
    events.candidate()?.applied(&client).await;

    sesame_daemon::v1::announce_started(&client, &IDENTITY, confinement).await;
    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::systemd::notify_ready();
    tracing::info!(daemon = %IDENTITY.daemon, "ready, entering event loop");

    let ended = loop {
        let wake = match events
            .next::<SnippetsRequest, _>(&client, std::future::pending::<Infallible>())
            .await
        {
            Ok(wake) => wake,
            Err(error) => break Err(error),
        };
        match wake {
            Wake::Asked {
                asker: _,
                request,
                level: _,
                owed,
            } => {
                let reply = serve(&mut snippets, request);
                sesame_daemon::v1::answer(owed, &reply).await;
            }
            Wake::ConfigReloaded(reload) => {
                // Snippet contents belong to the store, not configuration.
                reload.applied(&client).await;
            }
            Wake::Own(never) => match never {},
            Wake::Shutdown(_) => break Ok(()),
        }
    };

    events.leaving(client, &ended).await;
    tracing::info!(daemon = %IDENTITY.daemon, "stopped");
    ended
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn added_snippets_expand_and_list() {
        let profile = sesame_types::v1::TrustProfileName::try_from("work").unwrap();
        let mut snippets = SnippetMap::new();
        let add = SnippetsRequest::SnippetAdd {
            profile: profile.clone(),
            trigger: "sig".into(),
            template: "Regards".into(),
        };
        assert!(matches!(
            serve(&mut snippets, add),
            Reply::SnippetAdd { success: true }
        ));
        let expand = SnippetsRequest::SnippetExpand {
            profile: profile.clone(),
            trigger: "sig".into(),
        };
        assert!(matches!(
            serve(&mut snippets, expand),
            Reply::SnippetExpand { expanded: Some(t) } if t == "Regards"
        ));
        let absent = SnippetsRequest::SnippetExpand {
            profile: profile.clone(),
            trigger: "absent".into(),
        };
        assert!(matches!(
            serve(&mut snippets, absent),
            Reply::SnippetExpand { expanded: None }
        ));
        assert!(matches!(
            serve(&mut snippets, SnippetsRequest::SnippetList { profile }),
            Reply::SnippetList { snippets } if snippets.len() == 1
        ));
    }

    #[test]
    fn list_snippets_orders_by_trigger() {
        let mut snippets = SnippetMap::new();
        for trigger in ["zeta", "alpha", "mid"] {
            snippets.insert(("work".into(), trigger.into()), trigger.into());
        }
        let triggers: Vec<String> = list_snippets(&snippets, "work")
            .into_iter()
            .map(|s| s.trigger)
            .collect();
        assert_eq!(triggers, ["alpha", "mid", "zeta"]);
    }

    #[test]
    fn list_snippets_scopes_by_profile() {
        let mut snippets = SnippetMap::new();
        snippets.insert(("work".into(), "addr".into()), "123 Main St".into());
        snippets.insert(("personal".into(), "addr".into()), "456 Oak Ave".into());

        let work = list_snippets(&snippets, "work");
        assert_eq!(work.len(), 1);
        assert_eq!(work[0].trigger, "addr");
        assert_eq!(work[0].template_preview, "123 Main St");
        assert!(list_snippets(&snippets, "absent").is_empty());
    }

    #[test]
    fn template_preview_keeps_short_templates() {
        let exact = "a".repeat(PREVIEW_CHARS);
        assert_eq!(template_preview(&exact), exact);
    }

    #[test]
    fn template_preview_truncates_long_templates() {
        let preview = template_preview(&"a".repeat(100));
        assert_eq!(preview.chars().count(), PREVIEW_CHARS);
        assert!(preview.ends_with("..."));
    }

    #[test]
    fn template_preview_counts_characters_not_bytes() {
        // 'é' is 2 bytes: byte 77 falls inside a code point, and a
        // template of 50 such characters (100 bytes) fits in 80 chars.
        let short = "é".repeat(50);
        assert_eq!(template_preview(&short), short);

        let long = "é".repeat(100);
        let preview = template_preview(&long);
        assert_eq!(preview.chars().count(), PREVIEW_CHARS);
        assert_eq!(preview, format!("{}...", "é".repeat(PREVIEW_CHARS - 3)));
    }
}
