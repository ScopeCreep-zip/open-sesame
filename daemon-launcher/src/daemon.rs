//! The daemon: holds the desktop's applications (`catalog`, rescanned
//! when what it is read from changes), ranks them for queries
//! (`core_fuzzy::SearchEngine`: tiered matching of each entry's name,
//! program, keywords and generic name, ranked with the per-profile
//! frecency and query choices), and launches them (`launch`)
//! over the IPC bus: `LaunchQuery`, `LaunchExecute`, `LaunchChoice`,
//! `LaunchDefaultApps`. A window's app id stands for the one application
//! it resolves to (`Catalog::resolve`): its windows rank, and a window
//! chosen from a search records, by that application's usage.
//!
//! A launch, and a keyring unlock, runs as a task of its own, at most
//! `MAX_TASKS` at a time: it makes progress while the event loop handles
//! another request, rescans or reloads, and a request waiting on an
//! application, the service manager or daemon-secrets holds back no other
//! request, watchdog ping or shutdown.
//!
//! It applies no Landlock or seccomp filter to itself: its work is on the
//! session D-Bus bus, where the user's service manager starts any command
//! it is asked to, so a filter on this process would confine nothing. Its
//! security boundary is IPC bus authentication (Noise IK), under its
//! unit's mount-namespace hardening. The applications it starts are
//! transient services of that manager, never its children (`spawn`):
//! nothing of its own unit reaches them.
//!
//! Holding the session bus, it is also the broker of daemon-wm's platform
//! keyring factor (`KeyringUnlockRequest`): the credential store is on that
//! bus, which daemon-wm's sandbox does not grant because the bus also
//! reaches the user's service manager.
//!
//! For the same reason it holds the `GlobalShortcuts` portal session that
//! binds the overlay shortcuts where the desktop's portal implements it
//! (`platform_linux::global_shortcuts`): each activation is published as
//! the overlay request daemon-wm serves.

use crate::{catalog, default_apps, launch, spawn, watch};
use anyhow::Context;
use clap::Parser;
use core_daemon::{DaemonIdentity, EventLoop, LogFormat, Shutdown, Wake};
use core_fuzzy::{FrecencyDb, SearchEngine};
use core_ipc::{BusClient, Message, RequestHandle};
use core_layout::Layout;
use core_types::{
    EventKind, KeyCombo, LaunchExecuteRequest, LaunchOutcome, OverlayRequest, SecurityLevel,
    TrustProfileName,
};
use futures_util::StreamExt;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

/// How long daemon-secrets may take to verify a submitted factor (vault
/// open with the derived key).
const FACTOR_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the platform credential store may take to hand over a
/// profile's keyring factor (connecting to it, reading the key-encrypting
/// key, unwrapping the master key).
const KEYRING_DEADLINE: Duration = Duration::from_secs(10);

/// The most launches and keyring unlocks in progress at once; a request
/// past it is refused.
const MAX_TASKS: usize = 16;

/// How long requests in progress may take to finish once the daemon is
/// told to stop; past it they are abandoned.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(3);

/// How long stopping the application units of abandoned, unconfirmed
/// starts may take. With [`SHUTDOWN_DRAIN`] it is within the unit's
/// `TimeoutStopSec=10`.
const SHUTDOWN_STOP: Duration = Duration::from_secs(5);

/// The most file descriptors the daemon opens: its unit's `LimitNOFILE`,
/// applied by the daemon itself where no unit does.
const NOFILE: u64 = 4096;

/// How many consecutive rescans a directory fault the catalog in use does
/// not have holds a rescan back, before the fault is taken as the
/// directory's state and the rescan adopted.
const FAULT_RESCANS: u32 = 3;

/// Whether `payload` is daemon-secrets' answer to a `FactorSubmit`, which
/// a `KeyringUnlockRequest` relays as it is.
fn is_factor_answer(payload: &EventKind) -> bool {
    matches!(
        payload,
        EventKind::FactorResponse { .. } | EventKind::UnlockRejected { .. }
    )
}

/// Why a request of daemon-wm's only (`what`) from `sender` (the
/// bus-verified name) is refused; `None` for daemon-wm. The bus clears
/// every client to send any request, an unregistered one (the CLI) at the
/// highest clearance, so a request that acts for the user without them
/// is answered for daemon-wm alone: a keyring unlock opens a vault, a
/// window choice raises an application's ranking.
fn wm_only_refusal(what: &str, sender: Option<&str>) -> Option<String> {
    (sender != Some(core_types::Daemon::Wm.name())).then(|| {
        format!(
            "{what} are brokered for {} only, not for {}",
            core_types::Daemon::Wm,
            sender.unwrap_or("an unverified sender")
        )
    })
}

/// Why a `KeyringUnlockRequest` from `sender` is refused
/// ([`wm_only_refusal`]).
fn keyring_unlock_refusal(sender: Option<&str>) -> Option<String> {
    wm_only_refusal("keyring unlocks", sender)
}

/// `profile`, else the default profile.
fn profile_or_default(profile: Option<&TrustProfileName>) -> core_types::Result<TrustProfileName> {
    match profile {
        Some(profile) => Ok(profile.clone()),
        None => TrustProfileName::try_from(core_types::DEFAULT_PROFILE_NAME),
    }
}

/// How many words a query has: what logs record of it, never its text.
fn query_words(query: &str) -> usize {
    query.split_whitespace().count()
}

const IDENTITY: DaemonIdentity = DaemonIdentity {
    daemon: core_types::Daemon::Launcher,
    version: env!("CARGO_PKG_VERSION"),
    capabilities: &["launcher", "fuzzy-search"],
};

#[derive(Parser)]
#[command(name = IDENTITY.daemon.name(), about = "Application launcher daemon")]
struct Cli {
    /// Profile whose frecency ranks results until a query names another.
    #[arg(long, default_value = core_types::DEFAULT_PROFILE_NAME, value_parser = parse_profile)]
    profile: TrustProfileName,

    /// Log format.
    #[arg(long, value_enum, default_value = "json", env = "PDS_LOG_FORMAT")]
    log_format: LogFormat,

    #[command(subcommand)]
    mode: Option<Mode>,
}

#[derive(clap::Subcommand)]
enum Mode {
    /// Become the program a launch names (the process an application
    /// starts as).
    #[command(name = spawn::HELPER_COMMAND, hide = true)]
    Exec {
        /// The launch's report socket (abstract namespace).
        report: String,
    },
}

fn parse_profile(name: &str) -> Result<TrustProfileName, String> {
    TrustProfileName::try_from(name).map_err(|e| e.to_string())
}

/// `profile`'s frecency database, its directory created first.
fn open_frecency(layout: &Layout, profile: &TrustProfileName) -> anyhow::Result<FrecencyDb> {
    let path = layout.frecency_db(profile)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("failed to create {}", dir.display()))?;
    }
    FrecencyDb::open(&path)
        .with_context(|| format!("failed to open frecency database {}", path.display()))
}

/// The overlay shortcuts bound through the `GlobalShortcuts` portal.
struct PortalBinding {
    /// The session bus connection the portal session lives on: dropping
    /// it ends the session.
    _connection: zbus::Connection,
    _shortcuts: platform_linux::global_shortcuts::PortalShortcuts,
    activations: Pin<Box<dyn futures_util::Stream<Item = OverlayRequest>>>,
    /// The launcher key the session was bound with.
    launcher: KeyCombo,
}

/// Bind the overlay shortcuts with `launcher` through this session's
/// `GlobalShortcuts` portal; `None` (logged) without a session bus or a
/// portal implementing it. Binding and activation-stream failures are errors.
async fn bind_portal(launcher: &KeyCombo) -> anyhow::Result<Option<PortalBinding>> {
    use platform_linux::global_shortcuts::{PortalShortcuts, available};
    let connection = match zbus::Connection::session().await {
        Ok(connection) => connection,
        Err(e) => {
            tracing::info!(error = %e, "no session bus: overlay shortcuts are not bound through a portal");
            return Ok(None);
        }
    };
    if !available(&connection).await {
        tracing::info!(
            "the desktop portal does not implement GlobalShortcuts: the overlay shortcuts are the desktop's own bindings"
        );
        return Ok(None);
    }
    let shortcuts = match PortalShortcuts::bind(&connection, launcher).await {
        Ok(shortcuts) => shortcuts,
        Err(e) => {
            tracing::warn!(error = %e, "overlay shortcuts not bound through the portal");
            return Err(e.into());
        }
    };
    match shortcuts.activations().await {
        Ok(activations) => Ok(Some(PortalBinding {
            _connection: connection,
            _shortcuts: shortcuts,
            activations: Box::pin(activations),
            launcher: launcher.clone(),
        })),
        Err(e) => {
            tracing::warn!(error = %e, "portal shortcut activations unavailable");
            Err(e.into())
        }
    }
}

/// The next shortcut activation, or `None` when an established binding is lost.
/// Without a binding, reconciliation owns recovery.
async fn next_activation(portal: &mut Option<PortalBinding>) -> Option<OverlayRequest> {
    match portal {
        Some(binding) => binding.activations.next().await,
        None => std::future::pending().await,
    }
}

/// What a finished task answers its request with.
enum Answer {
    /// A launch.
    Launch(launch::Completed),
    /// Any other response.
    Response(EventKind),
}

/// A finished task: the request it answers and its answer.
struct Finished {
    request: Message<EventKind>,
    answer: Answer,
}

/// The daemon's own event sources.
enum Own {
    /// A shortcut activation; `None` when the portal binding is lost.
    Shortcut(Option<OverlayRequest>),
    /// What the catalog is read from changed.
    Applications,
    /// A task finished.
    Finished(Box<Finished>),
}

/// What request handling draws on.
struct Daemon {
    engine: SearchEngine,
    launcher: Arc<launch::Launcher>,
    /// The desktop's applications; a launch keeps the catalog it began in.
    catalog: Arc<catalog::Catalog>,
    client: BusClient,
    watch: watch::CatalogWatch,
    /// The launches and keyring unlocks in progress.
    tasks: JoinSet<Finished>,
    /// The directory faults that held the last rescan back, and how many
    /// consecutive rescans they have.
    held_back: (BTreeSet<PathBuf>, u32),
    portal: Option<PortalBinding>,
    /// Once adopted, portal shortcuts remain required across resource loss.
    portal_required: bool,
}

/// The catalog of `scan`, scanned on the blocking pool.
async fn scan(scan: catalog::Scan) -> anyhow::Result<catalog::Catalog> {
    tokio::task::spawn_blocking(move || catalog::Catalog::scan(&scan))
        .await
        .context("desktop entry scan task failed")
}

/// The next finished task; never when none is in progress. A task that
/// panicked answers nothing: its requester's wait ends at its timeout.
async fn next_finished(tasks: &mut JoinSet<Finished>) -> Box<Finished> {
    loop {
        match tasks.join_next().await {
            Some(Ok(finished)) => return Box::new(finished),
            Some(Err(e)) => tracing::error!(error = %e, "a request's task failed"),
            None => return std::future::pending().await,
        }
    }
}

/// The answer to `sender`'s `KeyringUnlockRequest` for `profile`:
/// daemon-secrets' answer to the platform keyring factor, read and
/// submitted here, or `KeyringUnlockFailed` naming why the factor could
/// not be submitted (a sender other than daemon-wm among the reasons,
/// [`keyring_unlock_refusal`]).
async fn keyring_unlock(
    layout: &Layout,
    requests: &RequestHandle,
    sender: Option<&str>,
    profile: &TrustProfileName,
) -> EventKind {
    let failed = |reason: String| {
        tracing::warn!(%profile, audit = "unlock-flow", %reason, "keyring unlock not submitted");
        EventKind::KeyringUnlockFailed {
            profile: profile.clone(),
            reason,
        }
    };
    if let Some(refusal) = keyring_unlock_refusal(sender) {
        return failed(refusal);
    }
    let factor = async {
        let store = core_daemon::credential_store()
            .await
            .ok_or("no platform credential store is reachable")?;
        let (_, keying) = core_auth::VaultMetadata::load_keying(layout, profile)
            .map_err(|e| format!("vault is unreadable: {e}"))?;
        core_auth::VaultAuthBackend::unlock(
            &core_auth::PlatformKeyringBackend::new(store),
            profile,
            layout,
            &keying,
        )
        .await
        .map_err(|e| e.to_string())
    };
    let outcome = match tokio::time::timeout(KEYRING_DEADLINE, factor).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(reason)) => return failed(reason),
        Err(_) => {
            return failed(format!(
                "the platform credential store did not answer within {KEYRING_DEADLINE:?}"
            ));
        }
    };
    match requests
        .request(
            outcome.into_factor_submit(profile),
            SecurityLevel::Internal,
            FACTOR_TIMEOUT,
        )
        .await
    {
        Ok(reply) if is_factor_answer(&reply.payload) => {
            tracing::info!(%profile, audit = "unlock-flow", answer = ?reply.payload, "keyring factor submitted");
            reply.payload
        }
        Ok(reply) => failed(format!(
            "daemon-secrets answered the factor with {:?}",
            reply.payload
        )),
        Err(e) => failed(format!("factor submission failed: {e}")),
    }
}

impl Daemon {
    /// The `LaunchQueryResponse`: the best matches of `query`, ranked by
    /// `profile`'s frecency when one is named (a failed switch keeps the
    /// current profile), each described by the catalog; and the standing
    /// for `query` of the application each of `window_app_ids` resolves
    /// to ([`Self::resolved_entry`]), so its windows rank by the usage its
    /// launch ranks by.
    fn query(
        &mut self,
        query: &str,
        max_results: u32,
        profile: Option<&TrustProfileName>,
        window_app_ids: &[String],
    ) -> EventKind {
        if let Some(p) = profile
            && p != self.engine.profile()
            && let Err(e) = open_frecency(&self.launcher.layout, p)
                .and_then(|db| Ok(self.engine.switch_profile(p.clone(), db)?))
        {
            tracing::warn!(profile = %p, error = %format!("{e:#}"), "frecency profile switch failed");
        }
        let matches = self.engine.query(query, max_results);
        let results: Vec<_> = matches
            .hits
            .iter()
            .filter_map(|hit| self.catalog.result(hit))
            .collect();
        let standings: Vec<core_types::AppStanding> = window_app_ids
            .iter()
            .filter_map(|app_id| {
                let entry = self.resolved_entry(app_id)?;
                let standing = self.engine.standing(query, &entry);
                Some(core_types::AppStanding {
                    app_id: app_id.clone(),
                    chosen: standing.chosen,
                    frecency: standing.frecency,
                })
            })
            .collect();
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        // The query is the user's text: counts only.
        tracing::info!(
            result_count = results.len(),
            matched = matches.matched,
            standings = standings.len(),
            "LaunchQuery complete"
        );
        EventKind::LaunchQueryResponse {
            results,
            matched: count(matches.matched),
            total: count(matches.total),
            standings,
        }
    }

    /// The entry id of the one application window app id `app_id` resolves
    /// to in the catalog (`Catalog::resolve`, the resolution of a launch
    /// name); `None` when it resolves to none or to several: such a window
    /// is ranked and recorded as no application's.
    fn resolved_entry(&self, app_id: &str) -> Option<String> {
        self.catalog
            .resolve(app_id)
            .ok()
            .map(|entry| entry.id().to_owned())
    }

    /// The `LaunchChoiceResponse`: the application of window app id
    /// `app_id`, chosen from a search for `query`, recorded as a use and a
    /// choice under `profile` (the default profile when `None`), as a
    /// launch from the search is ([`Self::record_use`]); refused for any
    /// `sender` but daemon-wm ([`wm_only_refusal`]).
    fn choice(
        &mut self,
        sender: Option<&str>,
        app_id: &str,
        query: &str,
        profile: Option<&TrustProfileName>,
    ) -> EventKind {
        if let Some(refusal) = wm_only_refusal("window choices", sender) {
            tracing::warn!(%app_id, %refusal, "window choice refused");
            return EventKind::LaunchChoiceResponse { recorded: false };
        }
        let words = query_words(query);
        let recorded = match (self.resolved_entry(app_id), profile_or_default(profile)) {
            (Some(entry_id), Ok(profile)) => {
                let recorded = self.record_use(&launch::Used {
                    entry_id: entry_id.clone(),
                    profile: profile.clone(),
                    query: Some(query.to_owned()),
                });
                tracing::info!(%app_id, %entry_id, %profile, query_words = words, recorded, "window choice");
                recorded
            }
            (None, _) => {
                tracing::info!(%app_id, query_words = words, recorded = false, "window choice: its app id resolves to no one application");
                false
            }
            (_, Err(e)) => {
                tracing::warn!(error = %e, "window choice not recorded: the default profile name is invalid");
                false
            }
        };
        EventKind::LaunchChoiceResponse { recorded }
    }

    /// The `LaunchUsageResponse`: `profile`'s recorded usage (the engine's
    /// when it is the profile it ranks by, else read from that profile's
    /// database), each application's standing for `query`.
    fn usage(&self, profile: Option<&TrustProfileName>, query: Option<&str>) -> EventKind {
        let profile = match profile_or_default(profile) {
            Ok(profile) => profile,
            Err(e) => {
                return EventKind::LaunchUsageResponse {
                    profile: self.engine.profile().clone(),
                    usage: Err(format!("the default profile name is invalid: {e}")),
                };
            }
        };
        let usage = if &profile == self.engine.profile() {
            Ok(self.engine.usage(query))
        } else {
            open_frecency(&self.launcher.layout, &profile)
                .and_then(|db| Ok(core_fuzzy::usage_in(&db, query)?))
                .map_err(|e| format!("{e:#}"))
        };
        let usage = usage.map(|usage| {
            usage
                .into_iter()
                .map(|usage| core_types::UsageEntry {
                    entry_id: usage.entry_id,
                    chosen: usage.standing.chosen,
                    frecency: usage.standing.frecency,
                })
                .collect::<Vec<_>>()
        });
        tracing::info!(
            %profile,
            query_words = query.map(query_words),
            entries = usage.as_ref().map_or(0, Vec::len),
            ok = usage.is_ok(),
            "usage read"
        );
        EventKind::LaunchUsageResponse { profile, usage }
    }

    /// The `LaunchForgetResponse`: `target` forgotten in `profile`'s usage
    /// (through the engine when it is the profile it ranks by, so ranking
    /// follows at once). An application is named as a launch names it
    /// (`Catalog::resolve`); a name resolving to none, or to several,
    /// forgets nothing. Forgetting only reduces what ranks, so any client
    /// may ask.
    fn forget(
        &mut self,
        profile: Option<&TrustProfileName>,
        target: &core_types::ForgetTarget,
    ) -> EventKind {
        let profile = match profile_or_default(profile) {
            Ok(profile) => profile,
            Err(e) => {
                return EventKind::LaunchForgetResponse {
                    profile: self.engine.profile().clone(),
                    forgotten: Err(format!("the default profile name is invalid: {e}")),
                };
            }
        };
        let forgotten = self.forget_in(&profile, target);
        match &forgotten {
            Ok(count) => tracing::info!(%profile, forgotten = count, "usage forgotten"),
            Err(reason) => tracing::warn!(%profile, %reason, "usage not forgotten"),
        }
        EventKind::LaunchForgetResponse { profile, forgotten }
    }

    /// [`Self::forget`] in `profile`: how many records were deleted, or why
    /// none was.
    fn forget_in(
        &mut self,
        profile: &TrustProfileName,
        target: &core_types::ForgetTarget,
    ) -> Result<u32, String> {
        let entry_id = match target {
            core_types::ForgetTarget::All => None,
            core_types::ForgetTarget::App { name, .. } => Some(
                self.catalog
                    .resolve(name)
                    .map(|entry| entry.id().to_owned())
                    .map_err(|denial| format!("{name}: {denial}"))?,
            ),
        };
        let forget = match (target, entry_id.as_deref()) {
            (
                core_types::ForgetTarget::App {
                    query: Some(query), ..
                },
                Some(entry_id),
            ) => core_fuzzy::Forget::Choice { entry_id, query },
            (_, Some(entry_id)) => core_fuzzy::Forget::Entry(entry_id),
            (_, None) => core_fuzzy::Forget::All,
        };
        let deleted = if profile == self.engine.profile() {
            self.engine.forget(forget).map_err(|e| e.to_string())?
        } else {
            open_frecency(&self.launcher.layout, profile)
                .and_then(|db| Ok(db.forget(forget)?))
                .map_err(|e| format!("{e:#}"))?
        };
        Ok(u32::try_from(deleted).unwrap_or(u32::MAX))
    }

    /// Why no further task begins now, if none does.
    fn at_capacity(&self) -> Option<String> {
        (self.tasks.len() >= MAX_TASKS).then(|| {
            tracing::warn!(in_progress = self.tasks.len(), "request refused");
            format!("{MAX_TASKS} requests are in progress")
        })
    }

    /// Begin the launch `msg` requests, as a task answered when it
    /// finishes ([`Self::finished`]); past [`MAX_TASKS`] in progress it is
    /// refused now.
    async fn begin_launch(&mut self, msg: Message<EventKind>, request: LaunchExecuteRequest) {
        if let Some(reason) = self.at_capacity() {
            let outcome = LaunchOutcome::NotLaunched(core_types::LaunchFailure::Failed(reason));
            let response = EventKind::LaunchExecuteResponse { outcome };
            core_daemon::reply(&self.client, &msg, response).await;
            return;
        }
        let launching = launch::launch(
            Arc::clone(&self.launcher),
            Arc::clone(&self.catalog),
            self.client.request_handle(),
            request,
        );
        self.tasks.spawn_local(async move {
            Finished {
                answer: Answer::Launch(launching.await),
                request: msg,
            }
        });
    }

    /// Begin the keyring unlock `msg` requests for `profile`, as a task;
    /// past [`MAX_TASKS`] in progress it is refused now.
    async fn begin_keyring_unlock(&mut self, msg: Message<EventKind>, profile: TrustProfileName) {
        if let Some(reason) = self.at_capacity() {
            let response = EventKind::KeyringUnlockFailed { profile, reason };
            core_daemon::reply(&self.client, &msg, response).await;
            return;
        }
        let launcher = Arc::clone(&self.launcher);
        let requests = self.client.request_handle();
        self.tasks.spawn_local(async move {
            let sender = msg.verified_sender_name.as_deref();
            let response = keyring_unlock(&launcher.layout, &requests, sender, &profile).await;
            Finished {
                answer: Answer::Response(response),
                request: msg,
            }
        });
    }

    /// Record `used` for frecency, and as a choice for the query it was
    /// launched from, under the profile its launch ran under: in the
    /// engine when that is the profile it ranks by, else in that profile's
    /// own database. Whether it was recorded.
    fn record_use(&mut self, used: &launch::Used) -> bool {
        let launch::Used {
            entry_id,
            profile,
            query,
        } = used;
        let query = query.as_deref();
        let recorded = if profile == self.engine.profile() {
            self.engine
                .record_launch(entry_id, query)
                .map_err(Into::into)
        } else {
            open_frecency(&self.launcher.layout, profile)
                .and_then(|db| Ok(db.record_launch(entry_id, query)?))
        };
        if let Err(e) = &recorded {
            tracing::warn!(%entry_id, %profile, error = %format!("{e:#}"), "frecency record failed");
        }
        recorded.is_ok()
    }

    /// Answer a finished task's request. A launch that started or
    /// activated anything is recorded for frecency under its profile.
    async fn finished(&mut self, finished: Finished) {
        let response = match finished.answer {
            Answer::Launch(done) => {
                if let Some(used) = &done.used {
                    self.record_use(used);
                }
                EventKind::LaunchExecuteResponse {
                    outcome: done.outcome,
                }
            }
            Answer::Response(response) => response,
        };
        core_daemon::reply(&self.client, &finished.request, response).await;
    }

    /// The `LaunchDefaultAppsResponse`: the application every role resolves
    /// to on this desktop, from its `mimeapps.list` files as they are now
    /// (`Layout::mimeapps_lists`) and the catalog, and the application each
    /// of `launch_names` resolves to in the catalog.
    fn default_apps(&self, launch_names: &[String]) -> EventKind {
        let resolved = core_types::ResolvedApps {
            roles: default_apps::role_apps(&self.launcher.layout, &self.catalog),
            launches: default_apps::resolve_launches(launch_names, &self.catalog),
        };
        tracing::info!(?resolved, "default applications resolved");
        EventKind::LaunchDefaultAppsResponse { resolved }
    }

    /// Answer `msg` when it is a launcher request, correlated to it; a
    /// launch and a keyring unlock are begun and answered when they
    /// finish.
    async fn handle(&mut self, msg: Message<EventKind>) {
        let response = match &msg.payload {
            EventKind::LaunchQuery {
                query,
                max_results,
                profile,
                window_app_ids,
            } => self.query(query, *max_results, profile.as_ref(), window_app_ids),
            EventKind::LaunchChoice {
                app_id,
                query,
                profile,
            } => self.choice(
                msg.verified_sender_name.as_deref(),
                app_id,
                query,
                profile.as_ref(),
            ),
            EventKind::LaunchUsage { profile, query } => {
                self.usage(profile.as_ref(), query.as_deref())
            }
            EventKind::LaunchForget { profile, target } => self.forget(profile.as_ref(), target),
            EventKind::LaunchExecute { request } => {
                let request = request.clone();
                return self.begin_launch(msg, request).await;
            }
            EventKind::KeyringUnlockRequest { profile } => {
                let profile = profile.clone();
                return self.begin_keyring_unlock(msg, profile).await;
            }
            EventKind::LaunchDefaultApps { launch_names } => self.default_apps(launch_names),
            _ => return,
        };
        core_daemon::reply(&self.client, &msg, response).await;
    }

    /// Watch the catalog's sources again (a directory created since is
    /// then watched itself), then rescan and search the new catalog. The
    /// watch is renewed first: a change during the scan wakes the next
    /// rescan.
    ///
    /// A scan with a directory fault the catalog in use does not have
    /// (`Catalog::new_faults`) does not replace it: the directory may be
    /// unreadable for a moment, and replacing would drop its applications
    /// and expose what it masks. The same faults on [`FAULT_RESCANS`]
    /// consecutive rescans are the directory's state: that scan is
    /// adopted, so the rest of the catalog follows the disk again.
    async fn rescan(&mut self) {
        let sources = catalog::Scan::of(&self.launcher.layout);
        self.watch = watch::CatalogWatch::new(&sources.watched());
        self.watch.also(&self.catalog.try_exec_dirs());
        let scanned = match scan(sources).await {
            Ok(scanned) => scanned,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "catalog rescan failed: the previous catalog stays");
                return;
            }
        };
        let new_faults: BTreeSet<PathBuf> = scanned
            .new_faults(&self.catalog)
            .into_iter()
            .cloned()
            .collect();
        if new_faults.is_empty() {
            self.held_back = (BTreeSet::new(), 0);
        } else {
            let rescans = if self.held_back.0 == new_faults {
                self.held_back.1 + 1
            } else {
                1
            };
            if rescans < FAULT_RESCANS {
                tracing::warn!(
                    ?new_faults,
                    rescans,
                    "catalog rescan could not read directories the catalog in use holds: the previous catalog stays"
                );
                self.held_back = (new_faults, rescans);
                return;
            }
            tracing::warn!(
                ?new_faults,
                rescans,
                "directories stay unreadable: the catalog is replaced without their applications"
            );
            self.held_back = (BTreeSet::new(), 0);
        }
        self.watch.also(&scanned.try_exec_dirs());
        self.engine.reindex(scanned.search_entries());
        self.catalog = Arc::new(scanned);
        tracing::info!("catalog rescanned");
    }

    /// Serve requests until a shutdown signal, then let the requests in
    /// progress finish within [`SHUTDOWN_DRAIN`], abandon the rest, and
    /// stop the application units whose start no launch confirmed.
    ///
    /// # Errors
    ///
    /// The [`EventLoop::next`] errors (a lost bus among them).
    async fn serve(&mut self, events: &mut EventLoop) -> anyhow::Result<()> {
        loop {
            let (portal, watch, tasks) = (&mut self.portal, &mut self.watch, &mut self.tasks);
            let own = async {
                tokio::select! {
                    request = next_activation(portal) => Own::Shortcut(request),
                    () = watch.changed() => Own::Applications,
                    finished = next_finished(tasks) => Own::Finished(finished),
                }
            };
            match events.next(&mut self.client, own).await? {
                Wake::Message(msg) => self.handle(msg).await,
                Wake::ConfigReloaded(reload) => {
                    if let Err(error) = self
                        .rebind_if_changed(&reload.snapshot.config.global.launcher_key)
                        .await
                    {
                        reload.reject(error.to_string());
                        continue;
                    }
                    reload.applied(&self.client).await;
                }
                Wake::Own(Own::Shortcut(Some(request))) => {
                    tracing::info!(request = request.id(), "overlay shortcut activated");
                    self.client
                        .publish_or_log("overlay request", request.event(), SecurityLevel::Internal)
                        .await;
                }
                Wake::Own(Own::Shortcut(None)) => {
                    self.portal = None;
                    events
                        .application()
                        .resource_lost("shortcut portal activation stream ended".into());
                }
                Wake::Own(Own::Applications) => self.rescan().await,
                Wake::Own(Own::Finished(finished)) => self.finished(*finished).await,
                Wake::Shutdown(_) => break,
            }
        }
        let in_progress = self.tasks.len();
        let drained = tokio::time::timeout(SHUTDOWN_DRAIN, async {
            while let Some(finished) = self.tasks.join_next().await {
                match finished {
                    Ok(finished) => self.finished(finished).await,
                    Err(e) => tracing::error!(error = %e, "a request's task failed"),
                }
            }
        })
        .await;
        if drained.is_err() {
            tracing::warn!(
                in_progress,
                abandoned = self.tasks.len(),
                "stopping with requests unfinished: their launches are abandoned"
            );
            self.tasks.shutdown().await;
        }
        let stopped = tokio::time::timeout(SHUTDOWN_STOP, self.launcher.stop_unconfirmed()).await;
        if stopped.is_err() {
            tracing::error!(
                deadline = ?SHUTDOWN_STOP,
                "application units of unconfirmed starts were not all stopped: they may run"
            );
        }
        Ok(())
    }

    /// Bind the portal shortcuts again when the reloaded `launcher` key
    /// differs from the bound one or the binding was lost. Prepare the
    /// replacement before releasing an existing session.
    async fn rebind_if_changed(&mut self, launcher: &KeyCombo) -> anyhow::Result<()> {
        if self
            .portal
            .as_ref()
            .is_none_or(|binding| binding.launcher != *launcher)
        {
            tracing::info!(%launcher, "launcher key changed: rebinding the portal shortcuts");
            let replacement = bind_portal(launcher).await?;
            anyhow::ensure!(
                !self.portal_required || replacement.is_some(),
                "shortcut portal disappeared during reconfiguration"
            );
            self.portal_required |= replacement.is_some();
            self.portal = replacement;
        }
        Ok(())
    }
}

/// Run `daemon-launcher`: the helper for `exec`, else the daemon.
///
/// # Errors
///
/// Why the daemon could not start, or stopped.
pub fn main() -> anyhow::Result<std::process::ExitCode> {
    let cli = Cli::parse();
    if let Some(Mode::Exec { report }) = &cli.mode {
        return Ok(std::process::ExitCode::from(spawn::run_helper(report)));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build the runtime")?;
    // The requests' tasks run on this thread, beside the event loop.
    tokio::task::LocalSet::new().block_on(&runtime, run(cli))?;
    Ok(std::process::ExitCode::SUCCESS)
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    core_daemon::init_logging(cli.log_format)?;
    tracing::info!("daemon-launcher starting");

    platform_linux::security::harden_process();
    platform_linux::security::apply_resource_limits(&platform_linux::security::ResourceLimits {
        nofile: NOFILE,
        memlock_bytes: 0,
    });

    let shutdown = Shutdown::register()?;
    let (layout, config) = core_daemon::startup()?;
    // daemon-launcher declares no in-process sandbox: its unit's hardening.
    let confinement = core_daemon::confine(
        &layout,
        &config,
        IDENTITY.daemon,
        core_daemon::Build::Headless,
    )?;
    let mut events = EventLoop::new(
        IDENTITY.daemon,
        shutdown,
        core_daemon::watch_config(&layout, config)?,
    );
    let initial = events.candidate()?;
    let launcher_key = initial.snapshot.config.global.launcher_key.clone();

    let sources = catalog::Scan::of(&layout);
    let mut watch = watch::CatalogWatch::new(&sources.watched());
    let catalog = scan(sources).await?;
    watch.also(&catalog.try_exec_dirs());
    if !catalog.faults().is_empty() {
        tracing::warn!(
            faults = ?catalog.faults(),
            "applications directories unreadable: their applications are missing"
        );
    }
    let entries = catalog.search_entries();
    let entry_count = entries.len();
    let frecency = open_frecency(&layout, &cli.profile)?;
    let engine = SearchEngine::new(entries, cli.profile, frecency)
        .context("failed to read frecency scores")?;
    tracing::info!(entry_count, "desktop entries indexed");
    let client = core_daemon::connect_bus(&layout, &IDENTITY, confinement).await?;

    let session = match zbus::Connection::session().await {
        Ok(session) => Some(session),
        Err(e) => {
            tracing::warn!(error = %e, "no session bus: no D-Bus activation, and no service manager to start applications");
            None
        }
    };
    let system = match layout.system_bus_socket() {
        Ok(socket) => platform_linux::dbus::connect_system_bus(&socket)
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let system = match system {
        Ok(system) => Some(system),
        Err(error) => {
            tracing::info!(%error, "no system bus: applications run on the default GPU");
            None
        }
    };
    let bus_socket = layout
        .bus_socket()?
        .into_os_string()
        .into_string()
        .map_err(|path| anyhow::anyhow!("the bus socket path {} is not UTF-8", path.display()))?;
    let helper = spawn::helper_path().map_err(|reason| anyhow::anyhow!(reason))?;
    let launcher = Arc::new(launch::Launcher::new(
        layout,
        events.application().clone(),
        bus_socket,
        session,
        system,
        helper,
    ));

    // Secure memory before any ProtectedAlloc use (fetched secrets).
    core_types::init_secure_memory();
    let portal = bind_portal(&launcher_key).await?;
    let mut daemon = Daemon {
        engine,
        launcher,
        catalog: Arc::new(catalog),
        client,
        watch,
        tasks: JoinSet::new(),
        held_back: (BTreeSet::new(), 0),
        portal_required: portal.is_some(),
        portal,
    };
    initial.applied(&daemon.client).await;
    core_daemon::announce_started(&daemon.client).await;
    platform_linux::systemd::notify_ready();
    tracing::info!("daemon-launcher ready, entering event loop");
    daemon.serve(&mut events).await?;

    core_daemon::announce_stopped(&daemon.client).await;
    tracing::info!("daemon-launcher shutting down");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_unlocks_are_brokered_for_daemon_wm_only() {
        assert_eq!(wm_only_refusal("window choices", Some("daemon-wm")), None);
        let cli = wm_only_refusal("window choices", None).expect("refused");
        assert!(
            cli.starts_with("window choices are brokered for daemon-wm only"),
            "{cli}"
        );
        assert_eq!(query_words("  fire fox "), 2);
        assert_eq!(keyring_unlock_refusal(Some("daemon-wm")), None);
        let other = keyring_unlock_refusal(Some("daemon-clipboard")).expect("refused");
        assert!(other.contains("daemon-clipboard"), "{other}");
        let unverified = keyring_unlock_refusal(None).expect("refused");
        assert!(unverified.contains("unverified"), "{unverified}");
    }

    #[test]
    fn only_daemon_secrets_factor_answers_are_relayed() {
        let profile = TrustProfileName::try_from("work").unwrap();
        assert!(is_factor_answer(&EventKind::FactorResponse {
            accepted: true,
            unlock_complete: true,
            remaining_factors: vec![],
            remaining_additional: 0,
            profile: profile.clone(),
            error: None,
        }));
        assert!(is_factor_answer(&EventKind::UnlockRejected {
            reason: core_types::UnlockRejectedReason::AlreadyUnlocked,
            profile: Some(profile.clone()),
        }));
        assert!(!is_factor_answer(&EventKind::AccessDenied {
            reason: "denied".into()
        }));
        assert!(!is_factor_answer(&EventKind::KeyringUnlockFailed {
            profile,
            reason: "locked".into()
        }));
    }

    /// The unit gives the daemon the time its shutdown takes: a larger
    /// drain or stop budget here without a larger `TimeoutStopSec` there
    /// has systemd kill the daemon before unconfirmed units are stopped.
    #[test]
    fn the_units_stop_timeout_covers_the_shutdown() {
        let unit = include_str!("../../contrib/systemd/open-sesame-launcher.service");
        let timeout: u64 = unit
            .lines()
            .find_map(|line| line.strip_prefix("TimeoutStopSec="))
            .expect("the unit sets TimeoutStopSec")
            .parse()
            .expect("TimeoutStopSec is in whole seconds");
        let shutdown = SHUTDOWN_DRAIN + SHUTDOWN_STOP;
        assert!(
            Duration::from_secs(timeout) > shutdown,
            "TimeoutStopSec={timeout} does not cover the {shutdown:?} shutdown"
        );
    }

    /// The unit and the daemon set the same descriptor limit.
    #[test]
    fn the_units_descriptor_limit_is_the_daemons() {
        let unit = include_str!("../../contrib/systemd/open-sesame-launcher.service");
        let limit = unit
            .lines()
            .find_map(|line| line.strip_prefix("LimitNOFILE="));
        assert_eq!(limit, Some(NOFILE.to_string().as_str()));
    }

    /// A requester's wait covers the launcher's deadline and the stop of
    /// what it could not confirm.
    #[test]
    fn a_requesters_wait_covers_the_launch_and_its_stop() {
        use core_types::{LAUNCH_DEADLINE, LAUNCH_REPLY_TIMEOUT, LAUNCH_STOP_DEADLINE};
        assert!(LAUNCH_REPLY_TIMEOUT > LAUNCH_DEADLINE + LAUNCH_STOP_DEADLINE);
    }

    #[test]
    fn the_helper_subcommand_takes_the_report_socket() {
        let cli =
            Cli::try_parse_from(["daemon-launcher", spawn::HELPER_COMMAND, "sesame-launch-1a"])
                .unwrap();
        assert!(matches!(&cli.mode, Some(Mode::Exec { report }) if report == "sesame-launch-1a"));
        assert!(Cli::try_parse_from(["daemon-launcher", spawn::HELPER_COMMAND]).is_err());
        assert!(
            Cli::try_parse_from(["daemon-launcher"])
                .unwrap()
                .mode
                .is_none()
        );
    }
}
