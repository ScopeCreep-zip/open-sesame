//! The daemon: holds the desktop's applications (`catalog`, rescanned
//! when what it is read from changes), ranks them for queries
//! (`sesame_fuzzy::v1::SearchEngine`: tiered matching of each entry's name,
//! program, keywords and generic name, ranked with the per-profile
//! frecency and query choices), and launches them (`launch`), as the
//! server of `LauncherRequest` on the bus. A window's app id stands for the
//! one application it resolves to (`Catalog::resolve`): its windows rank,
//! and a window chosen from a search records, by that application's usage.
//!
//! Which end may ask each request is the bus's statement
//! (`sesame_bus::v1::serve::askers`), held by the hub before a request
//! reaches this daemon: a window choice, a keyring unlock and the default
//! applications are asked by the window manager alone. A request that acts
//! for the user without them (a keyring unlock opens a vault, a window
//! choice raises an application's ranking) is therefore never served for
//! another end, and nothing here decides it a second time.
//!
//! A launch, and a keyring unlock, runs as a task of its own, at most
//! `MAX_TASKS` at a time: it makes progress while the event loop handles
//! another request, rescans or reloads, and a request waiting on an
//! application, the service manager or the secrets daemon holds back no
//! other request, watchdog ping or shutdown.
//!
//! It applies no Landlock or seccomp filter to itself: its work is on the
//! session D-Bus bus, where the user's service manager starts any command
//! it is asked to, so a filter on this process would confine nothing. Its
//! security boundary is the bus's admission of its key, under its unit's
//! mount-namespace hardening. The applications it starts are transient
//! services of that manager, never its children (`spawn`): nothing of its
//! own unit reaches them.
//!
//! Holding the session bus, it is also the broker of the window manager's
//! platform keyring factor (`LauncherRequest::KeyringUnlock`): the
//! credential store is on that bus, which the window manager's sandbox does
//! not grant because the bus also reaches the user's service manager.
//!
//! For the same reason it holds the `GlobalShortcuts` portal session that
//! binds the overlay shortcuts where the desktop's portal implements it
//! (`sesame_platform_linux_bus::v1::global_shortcuts`): each activation is asked
//! of the window manager as the overlay request it serves
//! (`WindowManagerRequest::WmActivateOverlay`).

use crate::v1::catalog::ReplyError;
use crate::v1::{catalog, default_apps, launch, spawn, watch};
use anyhow::Context;
use clap::Parser;
use dcbor::TryClone;
use sesame_bus::v1::dialler::{Asked, Dialler, LauncherQuestion};
use sesame_daemon::v1::{DaemonIdentity, EventLoop, Shutdown, Wake};
use sesame_fuzzy::v1::{FrecencyDb, SearchEngine};
use sesame_layout::v1::Layout;
use sesame_platform_linux_bus::v1::dbus::Session;
use sesame_platform_linux_bus::v1::global_shortcuts::Activations;
use sesame_types::v1::exact::Held;
use sesame_types::v1::exact::identifier::{Identifier, Text};
use sesame_types::v1::{
    FACTOR_REPLY_TIMEOUT, ForgetResult, KeyCombo, KeyringFailure, LaunchChoice,
    LaunchExecuteRequest, LaunchForget, LaunchOutcome, LaunchQuery, LaunchUsage, LauncherRequest,
    OverlayRequest, PrivateCause, REPLY_TIMEOUT, Reply, SecurityLevel, TrustProfileName,
    UsageResult, WindowManagerRequest, own_text,
};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

/// The most launches, keyring unlocks and overlay activations in progress
/// at once; a request past it is answered as refused, and an activation
/// past it is dropped.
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

/// Whether `reply` is the secrets daemon's answer to a `FactorSubmit`,
/// which a `KeyringUnlock` relays as it is.
fn is_factor_answer(reply: &Reply, expected: &TrustProfileName) -> bool {
    matches!(reply,
        Reply::Factor { profile, .. } | Reply::UnlockRejected { profile: Some(profile), .. }
        if profile == expected
    )
}

fn result_count(count: usize) -> Result<u32, ReplyError> {
    u32::try_from(count).map_err(ReplyError::ResultCount)
}

fn standing_values(
    standing: sesame_fuzzy::v1::Standing,
) -> Result<(sesame_types::v1::FiniteRank, sesame_types::v1::PerMille), ReplyError> {
    Ok((
        standing.chosen.try_into().map_err(ReplyError::Rank)?,
        sesame_types::v1::PerMille::from_fraction(standing.frecency)
            .map_err(ReplyError::Frecency)?,
    ))
}

fn app_standing(
    app_id: &Identifier,
    standing: sesame_fuzzy::v1::Standing,
) -> Result<sesame_types::v1::AppStanding, ReplyError> {
    let (chosen, frecency) = standing_values(standing)?;
    Ok(sesame_types::v1::AppStanding {
        app_id: app_id.try_clone()?,
        chosen,
        frecency,
    })
}

fn usage_entry(
    usage: sesame_fuzzy::v1::AppUsage,
) -> Result<sesame_types::v1::UsageEntry, ReplyError> {
    let (chosen, frecency) = standing_values(usage.standing)?;
    Ok(sesame_types::v1::UsageEntry {
        entry_id: Identifier::new(usage.entry_id).map_err(|_| ReplyError::Identifier)?,
        chosen,
        frecency,
    })
}

async fn answer_prepared<R>(asked: Asked<R>, result: Result<Reply, ReplyError>) {
    match result {
        Ok(reply) => sesame_daemon::v1::answer(asked, &reply).await,
        Err(error) => {
            tracing::warn!(
                class = error.class(),
                errno = PrivateCause::errno(&error),
                "launcher reply unavailable"
            );
            sesame_daemon::v1::refuse(
                asked,
                sesame_daemon::v1::Refusal::Failed,
                "launcher reply unavailable",
            )
            .await;
        }
    }
}

/// `profile`, else the default profile.
pub(super) fn profile_or_default(
    profile: Option<&TrustProfileName>,
) -> sesame_types::v1::Result<TrustProfileName> {
    TrustProfileName::try_from(
        profile.map_or(sesame_types::v1::DEFAULT_PROFILE_NAME, AsRef::as_ref),
    )
}

/// How many words a query has: what logs record of it, never its text.
fn query_words(query: &str) -> usize {
    query.split_whitespace().count()
}

fn usage_profile(
    selected: sesame_types::v1::Result<TrustProfileName>,
) -> Result<Option<TrustProfileName>, ReplyError> {
    match selected {
        Ok(profile) => Ok(Some(profile)),
        Err(error) if error.is_memory_refusal() => {
            Err(ReplyError::Profile(PrivateCause::new(error)))
        }
        Err(error) => {
            tracing::warn!(class = error.class(), "invalid default usage profile");
            Ok(None)
        }
    }
}

use sesame_types::v1::BusCapability;

const IDENTITY: DaemonIdentity = DaemonIdentity {
    daemon: sesame_types::v1::Daemon::Launcher,
    version: env!("CARGO_PKG_VERSION"),
    capabilities: &[BusCapability::Launcher, BusCapability::FuzzySearch],
};

#[derive(Parser)]
#[command(name = IDENTITY.daemon.name(), about = "Application launcher daemon")]
struct Cli {
    /// Profile whose frecency ranks results until a query names another.
    #[arg(long, default_value = sesame_types::v1::DEFAULT_PROFILE_NAME, value_parser = parse_profile)]
    profile: TrustProfileName,

    #[command(flatten)]
    logging: sesame_logging::v1::DaemonArguments,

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

fn usage_storage(error: anyhow::Error) -> ReplyError {
    ReplyError::UsageStorage(PrivateCause::new(error))
}

fn usage_error(operation: &'static str, error: anyhow::Error) {
    let failure = usage_storage(error);
    tracing::warn!(
        class = failure.class(),
        operation,
        errno = PrivateCause::errno(&failure),
        "launcher usage operation failed"
    );
}

// SearchEngine refreshes its rankings after committing the deletion. A
// failure from that call cannot establish that no records were deleted.
fn deletion(result: anyhow::Result<usize>) -> ForgetResult {
    match result {
        Ok(count) => {
            u64::try_from(count).map_or(ForgetResult::Unconfirmed, ForgetResult::Forgotten)
        }
        Err(error) => {
            usage_error("forget", error);
            ForgetResult::Unconfirmed
        }
    }
}

/// The overlay shortcuts bound through the `GlobalShortcuts` portal.
struct PortalBinding {
    /// The session bus connection the portal session lives on: dropping
    /// it ends the session.
    _connection: Session,
    _shortcuts: sesame_platform_linux_bus::v1::global_shortcuts::PortalShortcuts,
    activations: Activations,
    /// The launcher key the session was bound with.
    launcher: KeyCombo,
}

/// Bind the overlay shortcuts with `launcher` through this session's
/// `GlobalShortcuts` portal; `None` (logged) without a session bus or a
/// portal implementing it. Binding and activation-stream failures are errors.
async fn bind_portal(launcher: &KeyCombo) -> anyhow::Result<Option<PortalBinding>> {
    use sesame_platform_linux_bus::v1::global_shortcuts::{PortalShortcuts, available};
    let connection = match Session::connect().await {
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
            activations,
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
        Some(binding) => binding.activations.receive().await,
        None => std::future::pending().await,
    }
}

/// The answer to a `KeyringUnlock`.
#[expect(
    clippy::large_enum_variant,
    reason = "held boxed beside the request it answers, in `Finished::Unlock`"
)]
enum KeyringAnswer {
    /// The secrets daemon's own, relayed as it was received.
    Relayed(Held<Reply>),
    /// Why it was given none.
    Failed(Reply),
}

impl std::ops::Deref for KeyringAnswer {
    type Target = Reply;

    fn deref(&self) -> &Reply {
        match self {
            Self::Relayed(reply) => reply,
            Self::Failed(reply) => reply,
        }
    }
}

/// A finished task.
enum Finished {
    Launch(Box<(Asked<LaunchExecuteRequest>, launch::Completed)>),
    Unlock(Box<(Asked<TrustProfileName>, KeyringAnswer)>),
    /// An overlay activation, asked of the window manager and settled:
    /// nobody is owed an answer.
    Activation,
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
    owner: Arc<sesame_types::v1::exact::driver::Governance>,
    engine: SearchEngine,
    launcher: Arc<launch::Launcher>,
    /// The desktop's applications; a launch keeps the catalog it began in.
    catalog: Arc<catalog::Catalog>,
    /// The session with the hub: the loop is asked on it, and each task
    /// asks the secrets daemon and the window manager on a handle of it.
    client: Dialler,
    watch: watch::CatalogWatch,
    /// The launches, keyring unlocks and overlay activations in progress.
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
/// panicked lets go of the answer it owed: the session tells its asker the
/// request went unanswered.
async fn next_finished(tasks: &mut JoinSet<Finished>) -> Box<Finished> {
    loop {
        match tasks.join_next().await {
            Some(Ok(finished)) => return Box::new(finished),
            Some(Err(e)) => tracing::error!(error = %e, "a request's task failed"),
            None => return std::future::pending().await,
        }
    }
}

/// Why the enrollment was not read. A read that stopped, at its deadline or
/// for want of storage, says nothing about the enrollment.
fn keyring_enrollment(error: &sesame_auth::v1::AuthError) -> (KeyringFailure, Option<i32>) {
    let reason = if matches!(error, sesame_auth::v1::AuthError::MetadataStopped(_)) {
        error.keyring_failure()
    } else {
        KeyringFailure::Enrollment(error.enrollment_failure())
    };
    (reason, PrivateCause::errno(error))
}

fn keyring_failure(profile: TrustProfileName, reason: KeyringFailure, errno: Option<i32>) -> Reply {
    tracing::warn!(
        audit = "unlock-flow",
        class = reason.class(),
        errno,
        "keyring unlock failed"
    );
    Reply::KeyringUnlockFailed { profile, reason }
}

/// The answer to a `KeyringUnlock` for `profile`: the secrets daemon's
/// answer to the platform keyring factor, read here and submitted on
/// `client`'s session, or a closed failure. A lost answer does not prove
/// that the secrets daemon never received the factor.
///
/// Reading the factor may raise the keyring's own unlock prompt, which ends
/// when the user completes or dismisses it or the credential store goes
/// away. `deadline`, the one the asker stated, bounds the read and the
/// submission together: past it the asker is no longer waiting.
async fn keyring_unlock(
    owner: &sesame_types::v1::exact::driver::Governance,
    layout: &Layout,
    client: &Dialler,
    profile: &TrustProfileName,
    failure_profile: TrustProfileName,
    deadline: tokio::time::Instant,
) -> KeyringAnswer {
    let failed =
        |reason, errno| KeyringAnswer::Failed(keyring_failure(failure_profile, reason, errno));
    let factor = async {
        let store = sesame_daemon::v1::credential_store()
            .await
            .ok_or((KeyringFailure::StoreUnreachable, None))?;
        let expiry = tokio::time::sleep_until(deadline);
        let (_, keying) =
            sesame_auth::v1::VaultMetadata::load_keying(&owner.scope(), layout, profile, expiry)
                .await
                .map_err(|error| keyring_enrollment(&error))?;
        sesame_auth::v1::VaultAuthBackend::unlock(
            &sesame_auth::v1::PlatformKeyringBackend::new(store),
            profile,
            layout,
            &keying,
        )
        .await
        .map_err(|error| (error.keyring_failure(), PrivateCause::errno(&error)))
    };
    let outcome = match tokio::time::timeout_at(deadline, factor).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err((reason, errno))) => return failed(reason, errno),
        Err(_) => return failed(KeyringFailure::TimedOut, None),
    };
    let submission = match outcome.into_factor_submit(profile) {
        Ok(request) => request.into(),
        Err(error) => {
            return failed(
                KeyringFailure::StorageUnavailable,
                PrivateCause::errno(&error),
            );
        }
    };
    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
    if left.is_zero() {
        return failed(KeyringFailure::TimedOut, None);
    }
    match client
        .ask(
            &submission,
            SecurityLevel::Internal,
            left.min(FACTOR_REPLY_TIMEOUT),
        )
        .await
    {
        Ok(reply) if is_factor_answer(&reply, profile) => {
            tracing::info!(
                audit = "unlock-flow",
                answer = reply.name(),
                "keyring factor submitted"
            );
            KeyringAnswer::Relayed(reply)
        }
        Ok(_) => failed(KeyringFailure::Unconfirmed, None),
        Err(error) => failed(KeyringFailure::Unconfirmed, PrivateCause::errno(&error)),
    }
}

/// Ask the window manager, on `client`'s session, to show the overlay as
/// `activation` states. The ask ends when the window manager answers, when
/// the hub refuses it or reports the window manager absent, or when the
/// session ends; [`REPLY_TIMEOUT`] bounds a window manager that holds the
/// request without answering. An activation not taken is logged with which
/// of those it was: the shortcut then shows nothing.
async fn activate_overlay(client: &Dialler, activation: OverlayRequest) {
    let request = WindowManagerRequest::WmActivateOverlay { activation }.into();
    match client
        .ask(&request, SecurityLevel::Internal, REPLY_TIMEOUT)
        .await
    {
        Ok(reply) if matches!(*reply, Reply::WmActivateOverlay) => {}
        Ok(reply) => tracing::warn!(
            activation = activation.id(),
            reply = reply.name(),
            "the window manager answered an overlay activation with another reply"
        ),
        Err(error) => tracing::warn!(
            activation = activation.id(),
            %error,
            "overlay activation not taken by the window manager"
        ),
    }
}

fn select_query_profile(
    engine: &mut SearchEngine,
    requested: Option<&TrustProfileName>,
    open: impl FnOnce(&TrustProfileName) -> anyhow::Result<FrecencyDb>,
) -> Result<(), ReplyError> {
    if let Some(profile) = requested.filter(|p| *p != engine.profile()) {
        let retained = profile.try_clone()?;
        let db = open(profile).map_err(usage_storage)?;
        engine
            .switch_profile(retained, db)
            .map_err(|error| usage_storage(error.into()))?;
    }
    Ok(())
}

impl Daemon {
    /// The `LaunchQuery` reply: the best matches of `query`, ranked by
    /// `profile`'s frecency when one is named (a failed switch refuses the
    /// query), each described by the catalog; and the standing
    /// for `query` of the application each of `window_app_ids` resolves
    /// to (`Catalog::resolve`), so its windows rank by the usage its
    /// launch ranks by.
    fn query(
        &mut self,
        query: &str,
        max_results: u32,
        profile: Option<&TrustProfileName>,
        window_app_ids: &[Identifier],
    ) -> Result<Reply, ReplyError> {
        select_query_profile(&mut self.engine, profile, |p| {
            open_frecency(&self.launcher.layout, p)
        })?;
        let ranking = self.engine.query(query, max_results);
        let mut results = Vec::new();
        let matched = result_count(ranking.matched)?;
        let total = result_count(ranking.total)?;
        results.try_reserve_exact(ranking.hits.len())?;
        for hit in &ranking.hits {
            if let Some(result) = self.catalog.result(hit)? {
                results.push(result);
            }
        }
        let mut standings = Vec::new();
        for app_id in window_app_ids {
            let Some(entry) = self.catalog.unique(app_id.as_str()) else {
                continue;
            };
            let standing = self.engine.standing(query, entry.id());
            standings.try_reserve(1)?;
            standings.push(app_standing(app_id, standing)?);
        }
        // The query is the user's text: counts only.
        tracing::info!(
            result_count = results.len(),
            matched,
            standings = standings.len(),
            "LaunchQuery complete"
        );
        Ok(Reply::LaunchQuery {
            results,
            matched,
            total,
            standings,
        })
    }

    /// The entry id of the one application window app id `app_id` resolves
    /// to in the catalog (`Catalog::resolve`, the resolution of a launch
    /// name); `None` when it resolves to none or to several: such a window
    /// is ranked and recorded as no application's.
    fn resolved_entry(&self, app_id: &str) -> Result<Option<String>, ReplyError> {
        self.catalog
            .unique(app_id)
            .map(|entry| own_text(entry.id()))
            .transpose()
            .map_err(ReplyError::Allocation)
    }

    /// The `LaunchChoice` reply: the application of window app id
    /// `app_id`, chosen from a search for `query`, recorded as a use and a
    /// choice under `profile` (the default profile when `None`), as a
    /// launch from the search is ([`Self::record_use`]).
    fn choice(
        &mut self,
        app_id: &str,
        query: &str,
        profile: Option<&TrustProfileName>,
    ) -> Result<Reply, ReplyError> {
        let words = query_words(query);
        let recorded = match self.resolved_entry(app_id)? {
            Some(entry_id) => usage_profile(profile_or_default(profile))?
                .is_some_and(|profile| self.record_use(&entry_id, &profile, Some(query))),
            None => false,
        };
        tracing::info!(query_words = words, recorded, "window choice");
        Ok(Reply::LaunchChoice { recorded })
    }

    /// The `LaunchUsage` reply: `profile`'s recorded usage (the engine's
    /// when it is the profile it ranks by, else read from that profile's
    /// database), each application's standing for `query`.
    fn usage(
        &self,
        profile: Option<&TrustProfileName>,
        query: Option<&str>,
    ) -> Result<Reply, ReplyError> {
        let Some(profile) = usage_profile(profile_or_default(profile))? else {
            return Ok(Reply::LaunchUsage {
                profile: self.engine.profile().try_clone()?,
                usage: UsageResult::InvalidProfile,
            });
        };
        let usage = if &profile == self.engine.profile() {
            Ok(self.engine.usage(query))
        } else {
            open_frecency(&self.launcher.layout, &profile)
                .and_then(|db| Ok(sesame_fuzzy::v1::usage_in(&db, query)?))
        };
        tracing::info!(
            %profile,
            query_words = query.map(query_words),
            entries = usage.as_ref().map_or(0, Vec::len),
            ok = usage.is_ok(),
            "usage read"
        );
        let usage = match usage {
            Ok(rows) => {
                let mut entries = Vec::new();
                entries.try_reserve_exact(rows.len())?;
                for usage in rows {
                    entries.push(usage_entry(usage)?);
                }
                UsageResult::Entries(entries)
            }
            Err(error) => {
                usage_error("read", error);
                UsageResult::Unavailable
            }
        };
        Ok(Reply::LaunchUsage { profile, usage })
    }

    /// The `LaunchForget` reply: `target` forgotten in `profile`'s usage
    /// (through the engine when it is the profile it ranks by, so ranking
    /// follows at once). An application is named as a launch names it
    /// (`Catalog::resolve`); a name resolving to none, or to several,
    /// forgets nothing.
    fn forget(
        &mut self,
        profile: Option<&TrustProfileName>,
        target: &sesame_types::v1::ForgetTarget,
    ) -> Result<Reply, ReplyError> {
        let Some(profile) = usage_profile(profile_or_default(profile))? else {
            return Ok(Reply::LaunchForget {
                profile: self.engine.profile().try_clone()?,
                forgotten: ForgetResult::InvalidProfile,
            });
        };
        let forgotten = self.forget_in(&profile, target);
        if let ForgetResult::Forgotten(count) = forgotten {
            tracing::info!(%profile, forgotten = count, "usage forgotten");
        }
        Ok(Reply::LaunchForget { profile, forgotten })
    }

    /// Resolve before touching the database. Never retry an uncertain delete.
    fn forget_in(
        &mut self,
        profile: &TrustProfileName,
        target: &sesame_types::v1::ForgetTarget,
    ) -> ForgetResult {
        use sesame_fuzzy::v1::Forget;
        use sesame_types::v1::ForgetTarget;
        let forget = match target {
            ForgetTarget::All => Forget::All,
            ForgetTarget::App { name, query } => {
                let Some(entry) = self.catalog.unique(name.as_str()) else {
                    return ForgetResult::Unresolved;
                };
                let entry_id = entry.id();
                match query {
                    Some(query) => Forget::Choice {
                        entry_id,
                        query: query.as_str(),
                    },
                    None => Forget::Entry(entry_id),
                }
            }
        };
        if profile == self.engine.profile() {
            return deletion(self.engine.forget(forget).map_err(Into::into));
        }
        match open_frecency(&self.launcher.layout, profile) {
            Ok(db) => deletion(db.forget(forget).map_err(Into::into)),
            Err(error) => {
                usage_error("open", error);
                ForgetResult::Unavailable
            }
        }
    }

    fn at_capacity(&self) -> bool {
        self.tasks.len() >= MAX_TASKS
    }

    /// Begin the launch `request` states, as a task whose request is
    /// answered when it finishes ([`Self::finished`]); past [`MAX_TASKS`]
    /// in progress it is answered now, as not launched.
    async fn begin_launch(&mut self, owed: Asked<LaunchExecuteRequest>) {
        if self.at_capacity() {
            tracing::warn!(in_progress = self.tasks.len(), "launch refused");
            let outcome = LaunchOutcome::NotLaunched(sesame_types::v1::LaunchFailure::Failed(
                sesame_types::v1::LaunchFault::AtCapacity,
            ));
            sesame_daemon::v1::answer(owed, &Reply::LaunchExecute { outcome }).await;
            return;
        }
        let launcher = Arc::clone(&self.launcher);
        let catalog = Arc::clone(&self.catalog);
        let client = self.client.clone();
        self.tasks.spawn_local(async move {
            let outcome = launch::launch(launcher, catalog, client, owed.request()).await;
            Finished::Launch(Box::new((owed, outcome)))
        });
    }

    /// Begin the keyring unlock of `profile`, as a task whose request is
    /// answered when it finishes; past [`MAX_TASKS`] in progress it is
    /// answered now, as failed.
    async fn begin_keyring_unlock(&mut self, owed: Asked<TrustProfileName>) {
        // Reserve the correlated failure before contacting the credential store.
        let failure_profile = match owed.request().try_clone() {
            Ok(profile) => profile,
            Err(error) => {
                tracing::error!(
                    class = KeyringFailure::StorageUnavailable.class(),
                    errno = PrivateCause::errno(&error),
                    "keyring response reservation refused"
                );
                sesame_daemon::v1::refuse(
                    owed,
                    sesame_daemon::v1::Refusal::Failed,
                    "keyring response unavailable",
                )
                .await;
                return;
            }
        };
        if self.at_capacity() {
            let reply = keyring_failure(failure_profile, KeyringFailure::AtCapacity, None);
            sesame_daemon::v1::answer(owed, &reply).await;
            return;
        }
        let launcher = Arc::clone(&self.launcher);
        let client = self.client.clone();
        let deadline = owed.deadline();
        let owner = Arc::clone(&self.owner);
        self.tasks.spawn_local(async move {
            let reply = keyring_unlock(
                &owner,
                &launcher.layout,
                &client,
                owed.request(),
                failure_profile,
                deadline,
            )
            .await;
            Finished::Unlock(Box::new((owed, reply)))
        });
    }

    /// Ask the window manager for the overlay `activation` a portal
    /// shortcut made, as a task: the wait for its answer holds back no
    /// request. Past [`MAX_TASKS`] in progress the activation is dropped
    /// and logged.
    fn begin_activation(&mut self, activation: OverlayRequest) {
        if self.at_capacity() {
            tracing::warn!(
                activation = activation.id(),
                in_progress = self.tasks.len(),
                "overlay activation dropped"
            );
            return;
        }
        tracing::info!(activation = activation.id(), "overlay shortcut activated");
        let client = self.client.clone();
        self.tasks.spawn_local(async move {
            activate_overlay(&client, activation).await;
            Finished::Activation
        });
    }

    /// Record `used` for frecency, and as a choice for the query it was
    /// launched from, under the profile its launch ran under: in the
    /// engine when that is the profile it ranks by, else in that profile's
    /// own database. Whether it was recorded.
    fn record_use(
        &mut self,
        entry_id: &str,
        profile: &TrustProfileName,
        query: Option<&str>,
    ) -> bool {
        let recorded = if profile == self.engine.profile() {
            self.engine
                .record_launch(entry_id, query)
                .map_err(Into::into)
        } else {
            open_frecency(&self.launcher.layout, profile)
                .and_then(|db| Ok(db.record_launch(entry_id, query)?))
        };
        if let Err(error) = recorded {
            usage_error("record", error);
            return false;
        }
        true
    }

    /// Answer a finished task's request, when it is a request's. A launch
    /// that started or activated anything is recorded for frecency under
    /// its profile.
    async fn finished(&mut self, finished: Finished) {
        match finished {
            Finished::Activation => {}
            Finished::Launch(completed) => {
                let (owed, done) = *completed;
                if let Some(used) = &done.used {
                    self.record_use(
                        &used.entry_id,
                        &used.profile,
                        owed.request().query.as_ref().map(Text::as_str),
                    );
                }
                let reply = Reply::LaunchExecute {
                    outcome: done.outcome,
                };
                sesame_daemon::v1::answer(owed, &reply).await;
            }
            Finished::Unlock(completed) => {
                let (owed, reply) = *completed;
                sesame_daemon::v1::answer(owed, &reply).await;
            }
        }
    }

    /// The `LaunchDefaultApps` reply: the application every role resolves
    /// to on this desktop, from its `mimeapps.list` files as they are now
    /// (`Layout::mimeapps_lists`) and the catalog, and the application each
    /// of `launch_names` resolves to in the catalog.
    fn default_apps(&self, launch_names: &[Identifier]) -> Result<Reply, ReplyError> {
        let resolved = sesame_types::v1::ResolvedApps {
            roles: default_apps::role_apps(&self.launcher.layout, &self.catalog)?,
            launches: default_apps::resolve_launches(launch_names, &self.catalog)?,
        };
        tracing::info!(
            count = resolved.launches.len(),
            "default applications resolved"
        );
        Ok(Reply::LaunchDefaultApps { resolved })
    }

    /// Serve `request`, which `asker` asked and `owed` answers; a launch
    /// and a keyring unlock are begun and answered when they finish.
    async fn handle(&mut self, owed: Asked<LauncherRequest>) {
        tracing::debug!(
            request = owed.request().name(),
            asker = owed.asker().principal().name(),
            "asked"
        );
        match owed.launcher() {
            LauncherQuestion::Query(asked) => {
                let LaunchQuery {
                    query,
                    max_results,
                    profile,
                    window_app_ids,
                } = asked.request();
                let reply = self.query(
                    query.as_str(),
                    *max_results,
                    profile.as_ref(),
                    window_app_ids,
                );
                answer_prepared(asked, reply).await;
            }
            LauncherQuestion::Choice(asked) => {
                let LaunchChoice {
                    app_id,
                    query,
                    profile,
                } = asked.request();
                let reply = self.choice(app_id.as_str(), query.as_str(), profile.as_ref());
                answer_prepared(asked, reply).await;
            }
            LauncherQuestion::Usage(asked) => {
                let LaunchUsage { profile, query } = asked.request();
                let reply = self.usage(profile.as_ref(), query.as_ref().map(Text::as_str));
                answer_prepared(asked, reply).await;
            }
            LauncherQuestion::Forget(asked) => {
                let LaunchForget { profile, target } = asked.request();
                let reply = self.forget(profile.as_ref(), target);
                answer_prepared(asked, reply).await;
            }
            LauncherQuestion::Launch(asked) => self.begin_launch(asked).await,
            LauncherQuestion::Unlock(asked) => self.begin_keyring_unlock(asked).await,
            LauncherQuestion::Defaults(asked) => {
                let reply = self.default_apps(asked.request());
                answer_prepared(asked, reply).await;
            }
        }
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
    /// stop the application units whose start no launch confirmed. When it
    /// returns no task holds the session.
    ///
    /// # Errors
    ///
    /// The [`EventLoop::next`] errors (a session with the hub that ended
    /// among them).
    async fn serve(&mut self, events: &mut EventLoop) -> anyhow::Result<()> {
        let ended = loop {
            let (portal, watch, tasks) = (&mut self.portal, &mut self.watch, &mut self.tasks);
            let own = async {
                tokio::select! {
                    request = next_activation(portal) => Own::Shortcut(request),
                    () = watch.changed() => Own::Applications,
                    finished = next_finished(tasks) => Own::Finished(finished),
                }
            };
            let wake = match events.next::<LauncherRequest, _>(&self.client, own).await {
                Ok(wake) => wake,
                // The tasks in progress are ended below on this exit too.
                Err(error) => break Err(error),
            };
            match wake {
                Wake::Asked(asked) => self.handle(asked).await,
                Wake::ConfigReloaded(reload) => {
                    if let Err(error) = self
                        .rebind_if_changed(&reload.snapshot.config.global.launcher_key)
                        .await
                    {
                        reload.reject(
                            sesame_types::v1::ApplicationFailure::Preparation,
                            Some(sesame_types::v1::PrivateCause::new(error)),
                        );
                        continue;
                    }
                    reload.applied(&self.client).await;
                }
                Wake::Own(Own::Shortcut(Some(activation))) => self.begin_activation(activation),
                Wake::Own(Own::Shortcut(None)) => {
                    self.portal = None;
                    events
                        .application()
                        .resource_lost(sesame_types::v1::ApplicationFailure::ShortcutsEnded, None);
                }
                Wake::Own(Own::Applications) => self.rescan().await,
                Wake::Own(Own::Finished(finished)) => self.finished(*finished).await,
                Wake::Shutdown(_) => break Ok(()),
            }
        };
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
        ended
    }

    /// Bind the portal shortcuts again when the reloaded `launcher` key
    /// differs from the bound one, or no binding is held. None is held
    /// when none was made or the one made was lost, and a portal that has
    /// appeared since is then bound. The replacement is prepared before an
    /// existing session is released.
    async fn rebind_if_changed(&mut self, launcher: &KeyCombo) -> anyhow::Result<()> {
        let why = match &self.portal {
            Some(binding) if binding.launcher == *launcher => return Ok(()),
            Some(_) => "the launcher key changed",
            None => "no portal binding is held",
        };
        tracing::info!(%launcher, why, "binding the portal shortcuts");
        let replacement = bind_portal(launcher).await?;
        anyhow::ensure!(
            !self.portal_required || replacement.is_some(),
            "shortcut portal disappeared during reconfiguration"
        );
        self.portal_required |= replacement.is_some();
        self.portal = replacement;
        Ok(())
    }
}

/// Run the launcher's executable: the helper for `exec`, else the daemon.
///
/// # Errors
///
/// Why the daemon could not start, or stopped.
pub fn main(
    owner: sesame_types::v1::exact::driver::Governance,
) -> anyhow::Result<std::process::ExitCode> {
    let cli = Cli::parse();
    if let Some(Mode::Exec { report }) = &cli.mode {
        return Ok(std::process::ExitCode::from(spawn::run_helper(
            &owner, report,
        )));
    }
    cli.logging.install()?;
    // Outside the runtime: where the storage helper runs the launcher,
    // this process stands for that service and does not return.
    let owner = Arc::new(owner);
    let (layout, config) = sesame_daemon::v1::startup(IDENTITY.daemon, &owner)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build the runtime")?;
    // The requests' tasks run on this thread, beside the event loop.
    tokio::task::LocalSet::new().block_on(&runtime, run(cli, layout, config, owner))?;
    Ok(std::process::ExitCode::SUCCESS)
}

async fn run(
    cli: Cli,
    layout: sesame_layout::v1::Layout,
    config: sesame_config::v1::Config,
    owner: Arc<sesame_types::v1::exact::driver::Governance>,
) -> anyhow::Result<()> {
    let shutdown = Shutdown::register()?;
    sesame_daemon::v1::prepare_resources(&config, NOFILE)?;
    // The launcher declares no in-process sandbox: its unit's hardening.
    let confinement = sesame_daemon::v1::confine(
        &layout,
        &config,
        IDENTITY.daemon,
        sesame_daemon::v1::Build::Headless,
    )?;
    let mut events = EventLoop::new(
        IDENTITY.daemon,
        shutdown,
        sesame_daemon::v1::watch_config(&layout, config)?,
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
    let client = sesame_daemon::v1::connect_bus(&owner, &layout, &IDENTITY).await?;

    let session = match Session::connect().await {
        Ok(session) => Some(session),
        Err(e) => {
            tracing::warn!(error = %e, "no session bus: no D-Bus activation, and no service manager to start applications");
            None
        }
    };
    let system = match layout.system_bus_socket() {
        Ok(socket) => sesame_platform_linux_bus::v1::switcheroo::Provider::connect(&socket)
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
    let helper = spawn::helper_path()?;
    let launcher = Arc::new(launch::Launcher::new(
        Arc::clone(&owner),
        layout,
        events.application().clone(),
        bus_socket,
        session,
        system,
        helper,
    ));

    let portal = bind_portal(&launcher_key).await?;
    let mut daemon = Daemon {
        owner,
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
    sesame_daemon::v1::announce_started(&daemon.client, &IDENTITY, confinement).await;
    sesame_platform_linux::v1::notify::notify_ready();
    tracing::info!(daemon = %IDENTITY.daemon, "ready, entering event loop");
    let served = daemon.serve(&mut events).await;

    let Daemon { client, tasks, .. } = daemon;
    // Empty by now (`serve`), and gone before the session is left: no task
    // is kept that could hold a handle of it.
    drop(tasks);
    events.leaving(client, &served).await;
    tracing::info!(daemon = %IDENTITY.daemon, "stopped");
    served
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_query_profile_never_substitutes_the_current_usage() {
        let dir = tempfile::tempdir().unwrap();
        let work = TrustProfileName::try_from("work").unwrap();
        let home = TrustProfileName::try_from("home").unwrap();
        let db = FrecencyDb::open(&dir.path().join("work.db")).unwrap();
        db.record_launch("files", Some("fi")).unwrap();
        let mut engine = SearchEngine::new(Vec::new(), work.clone(), db).unwrap();
        for profile in [None, Some(&work)] {
            select_query_profile(&mut engine, profile, |_| panic!("unexpected reopen")).unwrap();
        }
        let error = select_query_profile(&mut engine, Some(&home), |profile| {
            assert_eq!(profile, &home);
            anyhow::bail!("private-marker")
        })
        .unwrap_err();
        assert!(matches!(error, ReplyError::UsageStorage(_)));
        assert_eq!(error.class(), "launcher-usage-storage");
        assert!(!format!("{error} {error:?}").contains("private-marker"));
        assert_eq!(engine.profile(), &work);
        assert_eq!(engine.usage(None).len(), 1);
        select_query_profile(&mut engine, Some(&home), |_| {
            Ok(FrecencyDb::open(&dir.path().join("home.db"))?)
        })
        .unwrap();
        assert_eq!(engine.profile(), &home);
        assert_eq!(engine.usage(None), []);
    }

    #[test]
    fn standing_values_reject_negative_zero_and_preserve_positive_zero() {
        use sesame_fuzzy::v1::Standing;

        for chosen in [-0.0, -1.0] {
            let invalid = Standing {
                chosen,
                ..Standing::default()
            };
            let error = standing_values(invalid).unwrap_err();
            assert!(matches!(error, ReplyError::Rank(_)));
            assert_eq!(error.class(), "launcher-invalid-rank");
        }
        let (chosen, frecency) = standing_values(Standing::default()).unwrap();
        assert_eq!(f64::from(chosen).to_bits(), 0);
        assert_eq!(u16::from(frecency), 0);
    }

    #[test]
    fn standings_and_usage_refuse_invalid_frecency_before_rounding() {
        use sesame_fuzzy::v1::{AppUsage, Standing};

        for frecency in [1.0001, f64::NAN, -0.0001] {
            let standing = Standing {
                frecency,
                ..Standing::default()
            };
            let usage = AppUsage {
                entry_id: "files".into(),
                standing,
            };
            for error in [
                app_standing(&Identifier::new("files").unwrap(), standing).unwrap_err(),
                usage_entry(usage).unwrap_err(),
            ] {
                assert!(matches!(error, ReplyError::Frecency(_)));
                assert_eq!(error.class(), "launcher-invalid-frecency");
            }
        }
    }

    #[test]
    fn invalid_usage_profiles_skip_recording_but_storage_failure_refuses() {
        let (selected, log) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
            usage_profile(TrustProfileName::try_from("Bad Name"))
        });
        assert_eq!(selected.unwrap(), None);
        assert_eq!(log.matches("invalid default usage profile").count(), 1);
        assert!(!log.contains("Bad Name"));
        let failure = String::new().try_reserve(usize::MAX).unwrap_err();
        let error =
            usage_profile(Err(sesame_types::v1::Error::GuardedAllocation(failure))).unwrap_err();
        assert_eq!(error.class(), "launcher-profile-allocation");
        assert_eq!(
            usage_profile(profile_or_default(None)).unwrap().as_deref(),
            Some(sesame_types::v1::DEFAULT_PROFILE_NAME)
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn result_counts_never_saturate() {
        let maximum = usize::try_from(u32::MAX).unwrap();
        assert_eq!(result_count(maximum).unwrap(), u32::MAX);
        let error = result_count(maximum + 1).unwrap_err();
        assert_eq!(error.class(), "launcher-result-count-overflow");
        assert!(matches!(error, ReplyError::ResultCount(_)));
    }

    #[test]
    fn deletion_failure_cannot_claim_rollback_or_disclose_native_detail() {
        let error =
            anyhow::Error::new(std::io::Error::from_raw_os_error(13)).context("private-marker");
        let (result, log) =
            sesame_logging::v1::capture_log(tracing::Level::WARN, || deletion(Err(error)));
        assert_eq!(result, ForgetResult::Unconfirmed);
        assert_eq!(log.matches("launcher-usage-storage").count(), 1);
        assert!(log.contains("errno=13"));
        assert!(!log.contains("private-marker"));
        assert_eq!(deletion(Ok(0)), ForgetResult::Forgotten(0));
    }

    #[test]
    fn a_query_is_logged_by_its_word_count() {
        assert_eq!(query_words("  fire fox "), 2);
        assert_eq!(query_words(""), 0);
    }

    #[test]
    fn keyring_enrollment_reports_only_the_class_and_local_errno() {
        use sesame_auth::v1::AuthError;
        use sesame_types::v1::EnrollmentFailure;
        for (error, expected, errno) in [
            (
                AuthError::InvalidVaultFile("/private-marker/metadata".into()),
                EnrollmentFailure::Invalid,
                None,
            ),
            (
                AuthError::Io(std::io::Error::from_raw_os_error(13)),
                EnrollmentFailure::Unreadable,
                Some(13),
            ),
        ] {
            let (reply, log) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
                let (reason, code) = keyring_enrollment(&error);
                assert_eq!(code, errno);
                keyring_failure(TrustProfileName::try_from("work").unwrap(), reason, code)
            });
            assert!(matches!(reply, Reply::KeyringUnlockFailed {
                reason: KeyringFailure::Enrollment(actual), ..
            } if actual == expected));
            assert_eq!(log.matches("enrollment").count(), 1);
            assert_eq!(log.contains("errno=13"), errno.is_some());
            assert!(!log.contains("private-marker"));
        }
        // The read's own timer can end it before the unlock's does.
        assert_eq!(
            keyring_enrollment(&sesame_types::v1::exact::driver::Stopped::Deadline.into()),
            (KeyringFailure::TimedOut, None)
        );
    }

    #[test]
    fn only_the_secrets_daemons_factor_answers_are_relayed() {
        let profile = TrustProfileName::try_from("work").unwrap();
        let other = TrustProfileName::try_from("other").unwrap();
        let factor = Reply::Factor {
            profile: profile.clone(),
            outcome: sesame_types::v1::FactorOutcome::Unlocked,
        };
        assert!(is_factor_answer(&factor, &profile));
        assert!(!is_factor_answer(&factor, &other));
        let rejected = Reply::UnlockRejected {
            reason: sesame_types::v1::UnlockRejectedReason::AlreadyUnlocked,
            profile: Some(profile.clone()),
        };
        assert!(is_factor_answer(&rejected, &profile));
        assert!(!is_factor_answer(&rejected, &other));
        assert!(!is_factor_answer(
            &Reply::UnlockRejected {
                reason: sesame_types::v1::UnlockRejectedReason::AlreadyUnlocked,
                profile: None,
            },
            &profile
        ));
        assert!(!is_factor_answer(
            &Reply::Lock {
                success: true,
                profiles_locked: vec![profile.clone()],
            },
            &profile
        ));
        assert!(!is_factor_answer(
            &Reply::KeyringUnlockFailed {
                profile: profile.clone(),
                reason: KeyringFailure::FactorRefused
            },
            &profile
        ));
    }

    /// The unit gives the daemon the time its shutdown takes: a larger
    /// drain or stop budget here without a larger `TimeoutStopSec` there
    /// has systemd kill the daemon before unconfirmed units are stopped.
    #[test]
    fn the_units_stop_timeout_covers_the_shutdown() {
        let unit = include_str!("../../../../contrib/systemd/open-sesame-launcher.service");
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
        let unit = include_str!("../../../../contrib/systemd/open-sesame-launcher.service");
        let limit = unit
            .lines()
            .find_map(|line| line.strip_prefix("LimitNOFILE="));
        assert_eq!(limit, Some(NOFILE.to_string().as_str()));
    }

    #[test]
    fn the_helper_subcommand_takes_the_report_socket() {
        let name = IDENTITY.daemon.name();
        let cli = Cli::try_parse_from([name, spawn::HELPER_COMMAND, "sesame-launch-1a"]).unwrap();
        assert!(matches!(&cli.mode, Some(Mode::Exec { report }) if report == "sesame-launch-1a"));
        assert!(Cli::try_parse_from([name, spawn::HELPER_COMMAND]).is_err());
        assert!(Cli::try_parse_from([name]).unwrap().mode.is_none());
    }
}
