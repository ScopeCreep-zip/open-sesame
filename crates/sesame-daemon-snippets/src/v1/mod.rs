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
use dcbor::TryClone;
use sesame_daemon::v1::{DaemonIdentity, EventLoop, Shutdown, Wake};
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::{GuardedText, Reply, SnippetInfo, SnippetsRequest, TrustProfileName};
use std::collections::TryReserveError;
use std::convert::Infallible;

/// One snippet: a template under its profile and trigger.
struct Snippet {
    profile: TrustProfileName,
    trigger: Identifier,
    template: GuardedText,
}

/// In-memory snippet store, in the alphabetical order of profile and then
/// trigger: a listing's own order.
#[derive(Default)]
struct SnippetMap(Vec<Snippet>);

impl SnippetMap {
    fn position(&self, profile: &TrustProfileName, trigger: &Identifier) -> Result<usize, usize> {
        self.0.binary_search_by(|held| {
            (held.profile.as_ref(), held.trigger.as_str())
                .cmp(&(profile.as_ref(), trigger.as_str()))
        })
    }

    /// Keep a copy of the snippet, whose request ends with its answer. A
    /// refused copy leaves the store as it was.
    fn insert(
        &mut self,
        profile: &TrustProfileName,
        trigger: &Identifier,
        template: &GuardedText,
    ) -> Result<(), TryReserveError> {
        let template = GuardedText::try_from(template.as_ref())?;
        match self.position(profile, trigger) {
            Ok(index) => self.0[index].template = template,
            Err(index) => {
                self.0.try_reserve(1)?;
                let snippet = Snippet {
                    profile: profile.try_clone()?,
                    trigger: trigger.try_clone()?,
                    template,
                };
                self.0.insert(index, snippet);
            }
        }
        Ok(())
    }
}

use sesame_types::v1::BusCapability;

const IDENTITY: DaemonIdentity = DaemonIdentity {
    daemon: sesame_types::v1::Daemon::Snippets,
    version: env!("CARGO_PKG_VERSION"),
    capabilities: &[BusCapability::Snippets, BusCapability::Expansion],
};

#[derive(Parser, Debug)]
#[command(name = IDENTITY.daemon.name(), about = "Snippet daemon")]
struct Cli {
    #[command(flatten)]
    logging: sesame_logging::v1::DaemonArguments,
}

/// Longest preview, in characters, including the `...` marker.
const PREVIEW_CHARS: usize = 80;

/// The template itself when it fits in `PREVIEW_CHARS` characters,
/// otherwise its first `PREVIEW_CHARS - 3` characters followed by `...`.
/// Counts characters, not bytes, so a multibyte template never splits a
/// code point.
fn template_preview(template: &str) -> Result<GuardedText, TryReserveError> {
    GuardedText::preview(template, PREVIEW_CHARS, "...", std::convert::identity)
}

/// Snippets defined for `profile`, as `SnippetInfo` previews, ordered by
/// trigger.
fn list_snippets(
    snippets: &SnippetMap,
    profile: &TrustProfileName,
) -> Result<Vec<SnippetInfo>, TryReserveError> {
    let mut listed = Vec::new();
    for snippet in snippets.0.iter().filter(|held| held.profile == *profile) {
        listed.try_reserve(1)?;
        listed.push(SnippetInfo {
            trigger: snippet.trigger.try_clone()?,
            template_preview: template_preview(snippet.template.as_ref())?,
        });
    }
    Ok(listed)
}

/// The reply to `request`: every request this daemon serves, and the hub
/// hands it no other.
fn serve(snippets: &mut SnippetMap, request: &SnippetsRequest) -> Result<Reply, TryReserveError> {
    Ok(match request {
        SnippetsRequest::SnippetList { profile } => {
            let listed = list_snippets(snippets, profile)?;
            tracing::debug!(%profile, count = listed.len(), "SnippetList");
            Reply::SnippetList { snippets: listed }
        }
        SnippetsRequest::SnippetExpand { profile, trigger } => {
            let expanded = snippets
                .position(profile, trigger)
                .ok()
                .map(|index| GuardedText::try_from(snippets.0[index].template.as_ref()))
                .transpose()?;
            tracing::debug!(%profile, %trigger, found = expanded.is_some(), "SnippetExpand");
            Reply::SnippetExpand { expanded }
        }
        SnippetsRequest::SnippetAdd {
            profile,
            trigger,
            template,
        } => {
            snippets.insert(profile, trigger, template)?;
            tracing::info!(%profile, %trigger, "snippet added");
            Reply::SnippetAdd { success: true }
        }
    })
}

/// Run the daemon to its end.
///
/// # Errors
///
/// When it cannot start (logging, the layout, the configuration, the
/// sandbox, the runtime, the bus), or when the session with the hub ends.
/// systemd restarts it.
pub(crate) fn main(owner: sesame_types::v1::exact::driver::Governance) -> anyhow::Result<()> {
    let cli = Cli::parse();

    cli.logging.install()?;
    let owner = std::sync::Arc::new(owner);
    let (layout, config) = sesame_daemon::v1::startup(IDENTITY.daemon, &owner)?;
    sesame_daemon::v1::prepare_resources(&config, 4096)?;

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
        .block_on(run(&owner, layout, config, confinement))
}

/// The daemon, from its session with the hub to its end, inside the
/// sandbox.
async fn run(
    owner: &std::sync::Arc<sesame_types::v1::exact::driver::Governance>,
    layout: sesame_layout::v1::Layout,
    config: sesame_config::v1::Config,
    confinement: sesame_types::v1::Confinement,
) -> anyhow::Result<()> {
    let mut events = EventLoop::new(
        IDENTITY.daemon,
        Shutdown::register()?,
        sesame_daemon::v1::watch_config(&layout, config)?,
    );
    let client = sesame_daemon::v1::connect_bus(owner, &layout, &IDENTITY).await?;
    let mut snippets = SnippetMap::default();
    events.candidate()?.applied(&client).await;

    sesame_daemon::v1::announce_started(&client, &IDENTITY, confinement).await;
    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::notify::notify_ready();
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
            Wake::Asked(owed) => match serve(&mut snippets, owed.request()) {
                Ok(reply) => sesame_daemon::v1::answer(owed, &reply).await,
                Err(error) => {
                    tracing::error!(%error, "snippet reply allocation refused");
                    sesame_daemon::v1::refuse(
                        owed,
                        sesame_daemon::v1::Refusal::Failed,
                        "snippet storage unavailable",
                    )
                    .await;
                }
            },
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

    fn named(name: &str) -> TrustProfileName {
        TrustProfileName::try_from(name).unwrap()
    }

    fn trigger(text: &str) -> Identifier {
        Identifier::new(text).unwrap()
    }

    fn insert(snippets: &mut SnippetMap, profile: &str, key: &str, template: &str) {
        let template = GuardedText::try_from(template).unwrap();
        snippets
            .insert(&named(profile), &trigger(key), &template)
            .unwrap();
    }

    #[test]
    fn added_snippets_expand_and_list() {
        let profile = named("work");
        let mut snippets = SnippetMap::default();
        let add = SnippetsRequest::SnippetAdd {
            profile: profile.clone(),
            trigger: trigger("sig"),
            template: "Regards".try_into().unwrap(),
        };
        assert!(matches!(
            serve(&mut snippets, &add).unwrap(),
            Reply::SnippetAdd { success: true }
        ));
        // The store's copy is its own: the request is released once answered.
        drop(add);
        let expand = SnippetsRequest::SnippetExpand {
            profile: profile.clone(),
            trigger: trigger("sig"),
        };
        assert!(matches!(
            serve(&mut snippets, &expand).unwrap(),
            Reply::SnippetExpand { expanded: Some(t) } if t == "Regards"
        ));
        let absent = SnippetsRequest::SnippetExpand {
            profile: profile.clone(),
            trigger: trigger("absent"),
        };
        assert!(matches!(
            serve(&mut snippets, &absent).unwrap(),
            Reply::SnippetExpand { expanded: None }
        ));
        assert!(matches!(
            serve(&mut snippets, &SnippetsRequest::SnippetList { profile }).unwrap(),
            Reply::SnippetList { snippets } if snippets.len() == 1
        ));
    }

    #[test]
    fn list_snippets_orders_by_trigger() {
        let mut snippets = SnippetMap::default();
        for key in ["zeta", "alpha", "mid"] {
            insert(&mut snippets, "work", key, key);
        }
        let listed = list_snippets(&snippets, &named("work")).unwrap();
        let triggers: Vec<&str> = listed.iter().map(|s| s.trigger.as_str()).collect();
        // Alphabetical, where the codec's own order puts `mid` first.
        assert_eq!(triggers, ["alpha", "mid", "zeta"]);
    }

    #[test]
    fn list_snippets_scopes_by_profile() {
        let mut snippets = SnippetMap::default();
        insert(&mut snippets, "work", "addr", "previous");
        insert(&mut snippets, "personal", "addr", "456 Oak Ave");
        insert(&mut snippets, "work", "addr", "123 Main St");

        let work = list_snippets(&snippets, &named("work")).unwrap();
        assert_eq!(work.len(), 1);
        assert_eq!(work[0].trigger.as_str(), "addr");
        assert_eq!(work[0].template_preview, "123 Main St");
        let absent = list_snippets(&snippets, &named("absent")).unwrap();
        assert!(absent.is_empty());
    }

    #[test]
    fn template_preview_keeps_short_templates() {
        let exact = "a".repeat(PREVIEW_CHARS);
        assert_eq!(template_preview(&exact).unwrap(), exact.as_str());
    }

    #[test]
    fn template_preview_truncates_long_templates() {
        let preview = template_preview(&"a".repeat(100)).unwrap();
        assert_eq!(preview.as_ref().chars().count(), PREVIEW_CHARS);
        assert!(preview.as_ref().ends_with("..."));
    }

    #[test]
    fn template_preview_counts_characters_not_bytes() {
        // 'é' is 2 bytes: byte 77 falls inside a code point, and a
        // template of 50 such characters (100 bytes) fits in 80 chars.
        let short = "é".repeat(50);
        assert_eq!(template_preview(&short).unwrap(), short.as_str());

        let long = "é".repeat(100);
        let preview = template_preview(&long).unwrap();
        assert_eq!(preview.as_ref().chars().count(), PREVIEW_CHARS);
        assert_eq!(
            preview,
            format!("{}...", "é".repeat(PREVIEW_CHARS - 3)).as_str()
        );
    }
}
