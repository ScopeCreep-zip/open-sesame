//! The profile daemon from its command line to its shutdown: the sandbox,
//! the hub, the wait for the installation, and the event loop.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::Parser;
use sesame_bus::v1::carried::Refusal;
use sesame_bus::v1::dialler::Served;
use sesame_bus::v1::hub::{Hub, Inboxes};
use sesame_config::v1::Config;
use sesame_daemon::v1::{ConfigWatch, Reload, Shutdown, Watchdog};
use sesame_layout::v1::Layout;
use sesame_profile::v1::ContextSignal;
use sesame_types::v1::Principal;
use sesame_types::v1::{
    AgentId, AuditMeters, Confinement, Daemon, DaemonEnforcement, DaemonRequest, Event, HubRequest,
    HubStatus, Reply, Request, TrustProfileName, VaultsObserved,
};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

use super::dispatch::{
    DaemonTracker, Enforcements, Orchestrator, RECONCILE_INTERVAL, Vaults, given,
};
use super::{audit, children, context};

/// Key rotation interval.
const KEY_ROTATION_INTERVAL: Duration = Duration::from_hours(1);

/// Grace period (seconds) for an end to dial again under its new key
/// after a rotation is announced.
pub(crate) const KEY_ROTATION_GRACE: u32 = 30;

/// What an asker is told before `sesame init` has run.
const NOT_INSTALLED: &str = "installation is not initialized: run `sesame init`";

/// Start the context signal sources (Linux desktop builds: Wi-Fi network
/// changes on the system bus `layout` names, and the focused app from the
/// compositor backend's activation reports) feeding `tx`, as tasks of
/// `children`. Headless builds have none, and the context engine keeps
/// its configured default.
fn spawn_context_monitors(
    layout: &Layout,
    tx: mpsc::Sender<ContextSignal>,
    children: &mut JoinSet<()>,
) {
    #[cfg(all(target_os = "linux", feature = "desktop"))]
    {
        use sesame_platform_linux_bus::v1::{compositor, dbus};

        match layout.system_bus_socket() {
            Ok(system_bus) => {
                let ssid_tx = tx.clone();
                let (raw_tx, mut raw_rx) = mpsc::channel::<String>(16);
                children.spawn(dbus::ssid_monitor(system_bus, raw_tx));
                children.spawn(async move {
                    while let Some(ssid) = raw_rx.recv().await {
                        if ssid_tx
                            .send(ContextSignal::SsidChanged(ssid))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
                tracing::info!("SSID monitor spawned");
            }
            Err(e) => tracing::warn!(error = %e, "SSID monitor unavailable"),
        }

        let socket = match layout.wayland_socket() {
            Ok(socket) => socket,
            Err(e) => {
                tracing::info!(reason = %e, "no Wayland session: no focus context");
                return;
            }
        };
        let (activations, mut activated) = mpsc::unbounded_channel();
        let backend = match compositor::detect_compositor(&socket, &activations) {
            Ok(backend) => {
                tracing::info!(
                    backend = backend.name(),
                    "focus context from the compositor backend"
                );
                backend
            }
            Err(e) if e.is_defect() => {
                tracing::error!(error = %e, "the compositor is unreachable: no focus context");
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, "no compositor backend: no focus context");
                return;
            }
        };
        children.spawn(async move {
            // The backend dispatches its connection for as long as the
            // reports are read.
            let _backend = backend;
            let mut focused: Option<sesame_types::v1::AppId> = None;
            while let Some(window) = activated.recv().await {
                // The focused app is the context: another window of it is
                // no change.
                if focused.as_ref() == Some(&window.app_id) {
                    continue;
                }
                focused = Some(window.app_id.clone());
                if tx
                    .send(ContextSignal::AppFocused(window.app_id))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
    }
    #[cfg(not(all(target_os = "linux", feature = "desktop")))]
    {
        let _ = (layout, children);
        drop(tx);
    }
}

/// PDS profile orchestrator daemon.
#[derive(Parser, Debug)]
#[command(
    name = Daemon::Profile.name(),
    about = "PDS profile orchestrator and bus hub"
)]
struct Cli {
    #[command(flatten)]
    logging: sesame_logging::v1::DaemonArguments,
}

/// The daemon's entry: logging, hardening, the configuration, the sandbox
/// on the process's only thread, then the runtime.
///
/// # Errors
///
/// When startup fails or the daemon stops for a failure of its own.
pub(crate) fn main(owner: sesame_types::v1::exact::driver::Governance) -> anyhow::Result<()> {
    let cli = Cli::parse();

    cli.logging.install()?;

    // An invalid configuration fails startup here, before the bus is
    // bound. The configuration used at runtime is read again once
    // installation.toml exists: `sesame init` writes config.toml with it.
    let owner = Arc::new(owner);
    let (layout, startup_config) = sesame_daemon::v1::startup(Daemon::Profile, &owner)?;
    sesame_daemon::v1::prepare_resources(&startup_config, 4096)?;

    // The sandbox is applied on the only thread; the runtime's threads
    // start inside it.
    let build = if cfg!(feature = "desktop") {
        sesame_daemon::v1::Build::Desktop
    } else {
        sesame_daemon::v1::Build::Headless
    };
    let confinement = sesame_daemon::v1::confine(&layout, &startup_config, Daemon::Profile, build)?;

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?
        .block_on(run(&owner, layout, startup_config, confinement))
}

/// The hub opened under the configured Noise suite: a key issued to every
/// principal the hub admits, the socket bound, the endpoint published.
async fn open_bus(
    owner: &Arc<sesame_types::v1::exact::driver::Governance>,
    layout: &Layout,
    config: &Config,
) -> anyhow::Result<Hub> {
    let crypto = config.crypto().context("invalid [crypto] configuration")?;
    let hub = Hub::open(
        owner,
        layout,
        &Principal::ADMITTED,
        crypto.noise_cipher,
        crypto.noise_hash,
        Inboxes::default(),
    )
    .await
    .context("failed to open the bus")?;
    tracing::info!(socket = %layout.bus_socket()?.display(), "bus open");
    Ok(hub)
}

/// The hub's listener, serving on a task of its own from before the
/// installation exists until shutdown, so its sessions outlast every
/// other event of the daemon.
struct BusService {
    task: JoinHandle<anyhow::Result<()>>,
    /// Set once the task's end has been read.
    ended: bool,
}

impl BusService {
    fn spawn(hub: Arc<Hub>) -> Self {
        let task = tokio::spawn(async move {
            hub.run()
                .await
                .map_err(|error| anyhow::anyhow!("the hub stopped serving: {error:?}"))
        });
        Self { task, ended: false }
    }

    /// Wait for the listener to end, and why it is an error that it did:
    /// nothing stopped it.
    async fn ended(&mut self) -> anyhow::Error {
        let result = (&mut self.task).await;
        self.ended = true;
        match result {
            Ok(Ok(())) => anyhow::anyhow!("the hub stopped serving with no shutdown asked"),
            Ok(Err(error)) => error,
            Err(error) => anyhow::Error::new(error).context("the hub's task failed"),
        }
    }

    /// Join the listener after `Hub::stop`, keeping `outcome`: a failure of
    /// the join is added to an error and replaces a success.
    async fn joined(mut self, outcome: anyhow::Result<()>) -> anyhow::Result<()> {
        if self.ended {
            return outcome;
        }
        let stopped = match (&mut self.task).await {
            Ok(result) => result,
            Err(error) => Err(anyhow::Error::new(error).context("the hub's task failed")),
        };
        match (outcome, stopped) {
            (Err(error), Err(stopped)) => {
                Err(error.context(format!("the hub's shutdown also failed: {stopped:#}")))
            }
            (Err(error), Ok(())) => Err(error),
            (Ok(()), stopped) => stopped,
        }
    }
}

/// What [`await_installation`] hands to full mode: the configuration with
/// the installation identity, and the request that found it, which full
/// mode answers first.
struct Installed {
    reload: Reload,
    pending: Option<Served<HubRequest, Request>>,
}

/// The installation identity, waiting for `sesame init` to write it while
/// the hub serves; `None` on a shutdown signal first.
///
/// The service manager is told the daemon is ready only when there is a
/// wait: with the installation present at start, nothing is told here and
/// readiness follows the audit log's opening, so a daemon that cannot open
/// it fails its start instead of ending after the units ordered after it
/// were started.
///
/// While waiting, a status request is answered with the vaults not known
/// (none exists yet) and the daemons' enforcements, so `sesame status` does not wait
/// out its time, and a configuration status request with the
/// configuration's status; each daemon's announced enforcement is
/// recorded in `enforcements`. Any other request reads the configuration
/// now (`ConfigWatch::reconcile`) instead of waiting for the watcher:
/// `sesame init` writes `installation.toml` and its next request can
/// arrive first. With the installation found, full mode answers that
/// request; without it, the request is refused at once with why. A
/// refusal the hub made is logged: no audit log exists yet. A reload the
/// service manager asks (`sighup`) reads the configuration the same way
/// and is answered: with the installation found, by full mode's readiness.
async fn await_installation(
    config_watch: &mut ConfigWatch,
    hub: &Hub,
    bus: &mut BusService,
    shutdown: &mut Shutdown,
    sighup: &mut tokio::signal::unix::Signal,
    default_profile: &TrustProfileName,
    enforcements: &mut Enforcements,
) -> anyhow::Result<Option<Installed>> {
    let initial = config_watch.candidate()?;
    if initial.snapshot.installation.is_some() {
        return Ok(Some(Installed {
            reload: initial,
            pending: None,
        }));
    }
    tracing::info!("waiting for sesame init: installation.toml not found");
    // Ready without an installation: the hub serves and `sesame init` has
    // its requests answered. A daemon that starts with an installation is
    // ready once its audit log is opened, and not before.
    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::notify::notify_ready();

    let own = hub.daemon_id();
    let _ = initial.applied_event(own);
    let mut watchdog = Watchdog::expected();
    loop {
        tokio::select! {
            candidate = config_watch.reload() => {
                let reload = match candidate {
                    Ok(reload) => reload,
                    Err(error) => {
                        tracing::warn!(%error, "configuration candidate unavailable");
                        continue;
                    }
                };
                if reload.snapshot.installation.is_some() {
                    tracing::info!("installation.toml found, transitioning to full mode");
                    #[cfg(target_os = "linux")]
                    sesame_platform_linux::v1::notify::notify_reloading();
                    return Ok(Some(Installed { reload, pending: None }));
                }
                let _ = reload.applied_event(own);
            }
            () = watchdog.kept() => {}
            error = bus.ended() => return Err(error),
            Some(asked) = hub.asked() => {
                if let Some(installed) =
                    answer_before_installation(asked, config_watch, hub, default_profile, enforcements).await?
                {
                    return Ok(Some(installed));
                }
            }
            Some(told) = hub.told() => {
                if let Event::DaemonStarted { announcement, .. } = &*told.event {
                    enforcements.record(told.publisher, announcement);
                }
                tracing::debug!(event = told.event.name(), publisher = %told.publisher, "event told before installation");
            }
            Some(refused) = hub.refused() => {
                tracing::warn!(
                    audit = "access-denied",
                    sender = %refused.sender,
                    sender_principal = ?refused.principal,
                    what = ?refused.what,
                    "the bus refused what an end may not send (before installation: no audit log holds it)"
                );
            }
            Some(()) = sighup.recv() => {
                // Type=notify-reload: RELOADING=1, the work, READY=1. With
                // the installation found, full mode reports ready once its
                // audit log is opened.
                tracing::info!("SIGHUP received before installation, reading the configuration");
                #[cfg(target_os = "linux")]
                sesame_platform_linux::v1::notify::notify_reloading();
                match configuration_now(config_watch).await {
                    Ok(reload) if reload.snapshot.installation.is_some() => {
                        tracing::info!("installation.toml found on a reload, transitioning to full mode");
                        return Ok(Some(Installed { reload, pending: None }));
                    }
                    Ok(reload) => {
                        let _ = reload.applied_event(own);
                    }
                    Err(error) => tracing::warn!(%error, "explicit reload rejected; retaining the applied configuration"),
                }
                #[cfg(target_os = "linux")]
                sesame_platform_linux::v1::notify::notify_ready();
            }
            signal = shutdown.wait() => {
                tracing::info!(signal = ?signal?, "shutting down while waiting for installation.toml");
                return Ok(None);
            }
        }
    }
}

/// Answer one request asked before `sesame init`, as
/// [`await_installation`] states: a status, a configuration status, or,
/// for any other, the installation when the configuration on disk now
/// has it (the request is then full mode's) and a refusal when it does
/// not.
async fn answer_before_installation(
    question: Served<HubRequest, Request>,
    config_watch: &mut ConfigWatch,
    hub: &Hub,
    default_profile: &TrustProfileName,
    enforcements: &Enforcements,
) -> anyhow::Result<Option<Installed>> {
    let name = question.name();
    let received = |asker: Principal| {
        tracing::info!(
            request = name,
            asker = asker.name(),
            "request received before installation"
        );
    };
    let asked = match question {
        Served::Own(asked) => asked,
        Served::OfItself(asked) => {
            received(asked.asker().principal());
            let DaemonRequest::ConfigStatus = asked.request();
            let status = Reply::ConfigStatus {
                daemon: Daemon::Profile,
                status: config_watch.application().status()?,
            };
            given(asked.reply(&status).await, name);
            return Ok(None);
        }
    };
    received(asked.asker().principal());
    match asked.request() {
        HubRequest::Status => {
            let status = Reply::Status(HubStatus {
                default_profile: default_profile.clone(),
                daemon_uptimes_ms: vec![],
                vaults: VaultsObserved::Unknown {
                    reason: sesame_types::v1::AccountFailure::Uninitialized,
                },
                enforcement: enforcements.report(&hub.connected()),
                connections: hub.connections(None),
            });
            given(asked.reply(&status).await, name);
        }
        HubRequest::ProfileTransition { .. }
        | HubRequest::ProfileTransitionLookup { .. }
        | HubRequest::ProfileReceiptLookup { .. }
        | HubRequest::ProfileList
        | HubRequest::SetDefaultProfile { .. }
        | HubRequest::KeyRotation => match configuration_now(config_watch).await {
            Ok(reload) if reload.snapshot.installation.is_some() => {
                tracing::info!(
                    request = name,
                    "installation.toml found on a request, transitioning to full mode"
                );
                #[cfg(target_os = "linux")]
                sesame_platform_linux::v1::notify::notify_reloading();
                return Ok(Some(Installed {
                    reload,
                    pending: Some(Served::Own(asked)),
                }));
            }
            Ok(reload) => {
                let _ = reload.applied_event(hub.daemon_id());
                tracing::info!(request = name, "request refused before installation");
                given(asked.refuse(Refusal::Failed, NOT_INSTALLED).await, name);
            }
            Err(error) => {
                let detail = format!("the configuration is not accepted: {error:#}");
                tracing::info!(
                    request = name,
                    detail,
                    "request refused before installation"
                );
                given(asked.refuse(Refusal::Failed, &detail).await, name);
            }
        },
    }
    Ok(None)
}

/// The configuration as it is on disk now: reconciled first, so a file
/// `sesame init` has just written is seen before the watcher reports it.
///
/// # Errors
///
/// The reconciliation fails or the configuration is not accepted.
async fn configuration_now(config_watch: &mut ConfigWatch) -> anyhow::Result<Reload> {
    config_watch.reconcile().await?;
    config_watch.candidate()
}

/// What wakes the full-mode event loop besides the hub and its timers.
struct Sources {
    shutdown: Shutdown,
    /// `systemctl reload` (`Type=notify-reload`).
    sighup: tokio::signal::unix::Signal,
    config_watch: ConfigWatch,
    context_rx: mpsc::Receiver<ContextSignal>,
    /// Key rotation phase 2, signalled after the grace period.
    rotation_done_rx: mpsc::Receiver<()>,
}

impl Orchestrator {
    /// Serve the hub's application and every source until a shutdown
    /// signal: notify the watchdog, ask the secrets daemon for its account
    /// of its vaults every [`RECONCILE_INTERVAL`], and rotate keys every
    /// [`KEY_ROTATION_INTERVAL`].
    ///
    /// # Errors
    ///
    /// When an audit record is not committed, a task the daemon owns
    /// fails, the hub stops serving, or the shutdown signal handler fails.
    async fn run(&mut self, mut sources: Sources, bus: &mut BusService) -> anyhow::Result<()> {
        let hub = Arc::clone(&self.hub);
        let mut watchdog = Watchdog::expected();
        let mut reconcile = tokio::time::interval(RECONCILE_INTERVAL);
        let mut rotation_timer = tokio::time::interval_at(
            tokio::time::Instant::now() + KEY_ROTATION_INTERVAL,
            KEY_ROTATION_INTERVAL,
        );
        loop {
            tokio::select! {
                () = watchdog.kept() => {}
                _ = reconcile.tick() => self.reconcile_secrets_state().await,
                _ = rotation_timer.tick() => {
                    // Phase 1 returns at once; phase 2 is scheduled after
                    // the grace period so the event loop stays responsive.
                    if let Err(error) = self.begin_key_rotation(&super::audit::daemon_io()).await? {
                        tracing::error!(%error, "key rotation phase 1 did not complete");
                    }
                }
                Some(()) = sources.rotation_done_rx.recv() => self.finish_key_rotation().await?,
                Some(joined) = self.children.join_next(), if !self.children.is_empty() => {
                    if let Err(error) = joined
                        && !error.is_cancelled()
                    {
                        return Err(anyhow::Error::new(error).context("a task of the profile daemon failed"));
                    }
                }
                error = bus.ended() => return Err(error),
                Some(asked) = hub.asked() => self.serve(asked).await?,
                Some(told) = hub.told() => self.told(told).await?,
                Some(refused) = hub.refused() => self.refused(refused).await?,
                Some(signal) = sources.context_rx.recv() => self.context_changed(&signal).await?,
                candidate = sources.config_watch.reload() => {
                    match candidate {
                        Ok(reload) => self.reload(reload).await?,
                        Err(error) => tracing::warn!(%error, "configuration candidate unavailable"),
                    }
                }
                Some(()) = sources.sighup.recv() => {
                    // Type=notify-reload: RELOADING=1, the work, READY=1.
                    tracing::info!("SIGHUP received, reloading the configuration");
                    #[cfg(target_os = "linux")]
                    sesame_platform_linux::v1::notify::notify_reloading();
                    match configuration_now(&mut sources.config_watch).await {
                        Ok(reload) => self.reload(reload).await?,
                        Err(error) => tracing::warn!(%error, "explicit reload rejected; retaining the applied configuration"),
                    }
                    #[cfg(target_os = "linux")]
                    sesame_platform_linux::v1::notify::notify_ready();
                }
                signal = sources.shutdown.wait() => {
                    tracing::info!(signal = ?signal?, "shutting down");
                    return Ok(());
                }
            }
        }
    }
}

/// The daemon inside the sandbox: the hub opened and served until
/// shutdown, then stopped and joined.
async fn run(
    owner: &Arc<sesame_types::v1::exact::driver::Governance>,
    layout: Layout,
    startup_config: Config,
    own_confinement: Confinement,
) -> anyhow::Result<()> {
    let shutdown = Shutdown::register()?;
    let hub = Arc::new(open_bus(owner, &layout, &startup_config).await?);
    let mut bus = BusService::spawn(Arc::clone(&hub));
    // The loop's whole state is this future's: on the heap, not in the
    // future of every caller up to the runtime's entry.
    let outcome = Box::pin(orchestrate(
        owner,
        &layout,
        startup_config,
        own_confinement,
        &hub,
        &mut bus,
        shutdown,
    ))
    .await;
    // Admission stops before the listener is joined.
    hub.stop();
    bus.joined(outcome).await
}

/// The installation's audit log, recording under this user's agent (its
/// id derived from the installation's namespace and the uid), its history
/// hashed under the configured algorithm.
async fn open_audit(
    owner: &Arc<sesame_types::v1::exact::driver::Governance>,
    layout: &Layout,
    installation: &sesame_config::v1::InstallationConfig,
    config: &Config,
) -> anyhow::Result<(audit::ProductionAudit, AuditMeters)> {
    let uid = sesame_platform_unix::v1::process::effective_uid();
    let agent = AgentId::from_uuid(uuid::Uuid::new_v5(
        &installation.namespace,
        format!("agent:human:uid{uid}").as_bytes(),
    ));
    let audit_hash = config
        .crypto()
        .context("invalid [crypto] configuration")?
        .audit_hash;
    let (audit, meters) = audit::open(
        owner,
        layout,
        agent,
        sesame_types::v1::InstallationUuid::from_uuid(installation.id),
        audit_hash,
        &config.global.audit.custody,
    )
    .await
    .context("the audit log is not opened")?;
    tracing::info!(
        path = %layout.audit_file(sesame_layout::v1::AuditFile::Log)?.display(),
        sequence = audit.sequence(),
        "authenticated audit log opened"
    );
    Ok((audit, meters))
}

/// From the hub opened to shutdown: the wait for the installation, the
/// audit log, the event loop, and the join of every task the daemon owns.
async fn orchestrate(
    owner: &Arc<sesame_types::v1::exact::driver::Governance>,
    layout: &Layout,
    startup_config: Config,
    own_confinement: Confinement,
    hub: &Arc<Hub>,
    bus: &mut BusService,
    mut shutdown: Shutdown,
) -> anyhow::Result<()> {
    let started = Instant::now();
    let default_profile = startup_config.global.default_profile.clone();
    let mut config_watch = sesame_daemon::v1::watch_config(layout, startup_config)?;
    let mut enforcements = Enforcements::new(DaemonEnforcement {
        confinement: own_confinement,
        process: sesame_daemon::v1::process_enforcement().clone(),
    });

    // Registered before the first READY=1: systemd checks for a SIGHUP
    // handler then under Type=notify-reload.
    let mut sighup =
        sesame_daemon::v1::reload_signal().context("failed to register the SIGHUP handler")?;

    let Some(Installed {
        reload: initial,
        pending,
    }) = await_installation(
        &mut config_watch,
        hub,
        bus,
        &mut shutdown,
        &mut sighup,
        &default_profile,
        &mut enforcements,
    )
    .await?
    else {
        return Ok(());
    };
    let installation = initial
        .snapshot
        .installation
        .clone()
        .context("installation discovery returned a snapshot without an identity")?;
    let install_ns = installation.namespace;
    let config = initial.snapshot.config.clone();
    tracing::info!(default_profile = %config.global.default_profile, "config loaded");
    let (audit, audit_meters) = open_audit(owner, layout, &installation, &config).await?;

    let (ctx_tx, context_rx) = mpsc::channel::<ContextSignal>(64);
    // Rotation phase 2 runs on the event loop, signalled after the grace
    // period.
    let (rotation_done_tx, rotation_done_rx) = mpsc::channel::<()>(1);
    let context_engine = context::context_engine(&config, &install_ns);
    tracing::info!(profile = %context_engine.default_profile(), "context engine initialized with default profile");
    let mut orchestrator = Orchestrator {
        application: config_watch.application().clone(),
        hub: Arc::clone(hub),
        started,
        audit,
        audit_meters,
        vaults: Vaults::unknown(sesame_types::v1::AccountFailure::Awaiting),
        default_profile_name: config.global.default_profile.clone(),
        config_profile_names: context::profile_names(&config),
        install_ns,
        context_engine,
        daemon_tracker: DaemonTracker::default(),
        enforcements,
        rotation_done_tx,
        pending_rotation: None,
        children: JoinSet::new(),
    };
    spawn_context_monitors(layout, ctx_tx, &mut orchestrator.children);

    let served = async {
        orchestrator.reload(initial).await?;
        // Ready with the audit log opened and the configuration applied:
        // the first READY=1 of a daemon started with its installation,
        // and for one that waited for `sesame init`, the end of the
        // pre-install to full mode reload cycle (Type=notify-reload),
        // which the package's post-install step observes as the unit's
        // state.
        #[cfg(target_os = "linux")]
        sesame_platform_linux::v1::notify::notify_ready();
        tracing::info!("{} ready", Daemon::Profile);
        // The request that found the installation is answered first.
        if let Some(asked) = pending {
            orchestrator.serve(asked).await?;
        }
        orchestrator
            .run(
                Sources {
                    shutdown,
                    sighup,
                    config_watch,
                    context_rx,
                    rotation_done_rx,
                },
                bus,
            )
            .await
    }
    .await;

    // Admission stops before the daemon's own tasks are joined, so the
    // connections they hold and the rotation's sender are let go of.
    hub.stop();
    let outcome = children::finish(&mut orchestrator.children, served).await;
    sesame_types::v1::report_secure_memory();
    tracing::info!(
        audit_sequence = orchestrator.audit.sequence(),
        "{} shut down",
        Daemon::Profile
    );
    outcome
}

#[cfg(test)]
mod tests {
    use sesame_bus::v1::dialler::{AskError, Attempts, Dialler};
    use sesame_types::v1::{NoiseCipher, NoiseHash, SecurityLevel};

    use super::*;

    #[test]
    fn the_hub_issues_a_key_to_every_daemon_but_itself_and_to_the_user() {
        let daemons: Vec<Daemon> = Principal::ADMITTED
            .into_iter()
            .filter_map(|principal| match principal {
                Principal::Daemon(daemon) => Some(daemon),
                Principal::User => None,
            })
            .collect();
        let others: Vec<Daemon> = Daemon::ALL
            .into_iter()
            .filter(|daemon| *daemon != Daemon::Profile)
            .collect();
        assert_eq!(daemons.len(), others.len());
        assert!(others.iter().all(|daemon| daemons.contains(daemon)));
        assert!(Principal::ADMITTED.contains(&Principal::User));
    }

    /// A profile daemon waiting for `sesame init` under an isolated
    /// layout: its hub open and serving, its configuration watched.
    struct PreInit {
        _root: tempfile::TempDir,
        layout: Layout,
        hub: Arc<Hub>,
        bus: BusService,
        config_watch: ConfigWatch,
        shutdown: Shutdown,
        sighup: tokio::signal::unix::Signal,
        default_profile: TrustProfileName,
        enforcements: Enforcements,
    }

    impl PreInit {
        async fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let layout = Layout::under(root.path());
            layout.bootstrap().unwrap();
            let config_watch = sesame_daemon::v1::watch_config(&layout, Config::default()).unwrap();
            let hub = Arc::new(
                Hub::open(
                    &Arc::new(sesame_types::v1::exact::driver::Governance::start()),
                    &layout,
                    &Principal::ADMITTED,
                    NoiseCipher::default(),
                    NoiseHash::default(),
                    Inboxes::default(),
                )
                .await
                .unwrap(),
            );
            let bus = BusService::spawn(Arc::clone(&hub));
            Self {
                _root: root,
                layout,
                hub,
                bus,
                config_watch,
                shutdown: Shutdown::register().unwrap(),
                sighup: sesame_daemon::v1::reload_signal().unwrap(),
                default_profile: TrustProfileName::try_from("default").unwrap(),
                enforcements: Enforcements::new(DaemonEnforcement {
                    confinement: Confinement::Unsupported,
                    process: sesame_types::v1::ProcessEnforcement {
                        transport_io: sesame_types::v1::TransportIo::Ring,
                        user_namespace: sesame_types::v1::UserNamespace::Unsupported,
                        custody_home: None,
                        unit_unenforced: sesame_types::v1::UnitProtections::EMPTY,
                        process_unenforced: sesame_types::v1::ProcessProtections::EMPTY,
                        helper_unenforced: sesame_types::v1::HelperProtections::EMPTY,
                    },
                }),
            }
        }

        /// The user's end (the command line's), in session with the hub.
        async fn user(layout: &Layout) -> Dialler {
            Dialler::join(
                &Arc::new(sesame_types::v1::exact::driver::Governance::start()),
                layout,
                Principal::User,
                Attempts::ONCE,
            )
            .await
            .unwrap()
        }
    }

    /// A request before `sesame init` is answered at once, refused naming
    /// `sesame init`, and not left to its asker's time.
    #[tokio::test]
    async fn a_request_before_installation_is_refused_at_once() {
        let mut pre = PreInit::new().await;
        let layout = pre.layout.clone();
        let request = async {
            let user = PreInit::user(&layout).await;
            user.ask(
                &Request::Hub(HubRequest::ProfileList),
                SecurityLevel::Internal,
                Duration::from_secs(5),
            )
            .await
        };
        tokio::select! {
            installed = await_installation(
                &mut pre.config_watch,
                &pre.hub,
                &mut pre.bus,
                &mut pre.shutdown,
                &mut pre.sighup,
                &pre.default_profile,
                &mut pre.enforcements,
            ) => panic!(
                "no installation exists, yet waiting ended: {:?}",
                installed.map(|installed| installed.is_some())
            ),
            answer = request => match answer {
                Err(AskError::Refused { refusal: Refusal::Failed, detail }) => {
                    assert!(detail.contains("sesame init"), "{detail}");
                }
                other => panic!(
                    "expected a refusal naming sesame init, got {:?}",
                    other.map(|reply| reply.name())
                ),
            },
        }
        pre.hub.stop();
    }

    /// `sesame init` writes `installation.toml` and sends its next request
    /// at once. Whichever sees the file first, the request or the watcher,
    /// waiting ends with the installation and the request is left for full
    /// mode (handed over, or still in the hub's inbox): never refused,
    /// never dropped.
    #[tokio::test]
    async fn a_request_after_installation_is_left_for_full_mode() {
        let mut pre = PreInit::new().await;
        let layout = pre.layout.clone();
        let installation =
            sesame_config::v1::InstallationConfig::new(uuid::Uuid::from_u128(7), None, None);
        let request = async {
            let user = PreInit::user(&layout).await;
            sesame_config::v1::write_installation(&layout, &installation).unwrap();
            // No full mode runs in this test: the request is unanswered at
            // its time unless something refuses it.
            let answer = user
                .ask(
                    &Request::Hub(HubRequest::ProfileList),
                    SecurityLevel::Internal,
                    Duration::from_millis(500),
                )
                .await;
            (user, answer)
        };
        let (installed, (_user, answer)) = tokio::join!(
            await_installation(
                &mut pre.config_watch,
                &pre.hub,
                &mut pre.bus,
                &mut pre.shutdown,
                &mut pre.sighup,
                &pre.default_profile,
                &mut pre.enforcements,
            ),
            request
        );
        let installed = installed.unwrap().expect("the installation is found");
        assert!(installed.reload.snapshot.installation.is_some());
        assert!(
            matches!(answer, Err(AskError::Unanswered)),
            "the request is left for full mode, not answered here: {:?}",
            answer.map(|reply| reply.name())
        );
        let left = match installed.pending {
            Some(asked) => asked,
            None => tokio::time::timeout(Duration::from_secs(5), pre.hub.asked())
                .await
                .expect("still in the hub's inbox")
                .expect("the hub is open"),
        };
        let Served::Own(left) = left else {
            panic!("the request is the hub's own");
        };
        assert!(matches!(left.request(), HubRequest::ProfileList));
        pre.hub.stop();
    }
}
