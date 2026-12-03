//! daemon-profile: The bus server and profile orchestrator.
//!
//! Central daemon responsibilities:
//! 1. Hosts the IPC bus server (all inter-daemon communication routes through here)
//! 2. Runs the context engine for default profile selection
//! 3. Applies profile activation and deactivation through confirmed RPCs to
//!    daemon-secrets, reconciling with its state when one is unconfirmed
//! 4. Manages the hash-chained audit log
//! 5. Rotates the per-daemon Noise IK keypairs
//! 6. Handles systemd readiness and watchdog
//!
//! Multiple profiles may be active concurrently. The context engine determines
//! the default profile for new unscoped launches — changing the default does
//! NOT deactivate other active profiles.
//!
//! Sandbox: the capabilities it declares (`core_daemon::sandbox::declared`:
//! the bus server, the configuration read-write, owner-only directories and
//! atomic files; in the desktop build the system bus and, in a Wayland
//! session, Wayland), applied by `core_daemon::confine`. Every granted
//! directory exists first: `core_daemon::startup` creates them, and
//! Landlock opens each ruleset path. No network access beyond local IPC.

mod activation;
mod context;
mod dispatch;
mod key_rotation;
mod sandbox;

use anyhow::Context;
use clap::Parser;
use core_daemon::{LogFormat, Shutdown};
use core_ipc::{BusServer, ClearanceRegistry, Message};
use core_profile::ContextSignal;
use core_types::{Daemon, DaemonId, EventKind, SecurityLevel, TrustProfileName};
use dispatch::{AuditLog, Hub};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::sync::mpsc;

/// Client identities derive from the canonical daemon registry.
fn client_daemons() -> impl Iterator<Item = Daemon> {
    Daemon::ALL
        .into_iter()
        .filter(|daemon| *daemon != Daemon::Profile)
}

/// Key rotation interval.
const KEY_ROTATION_INTERVAL: Duration = Duration::from_hours(1);

/// Grace period (seconds) for daemons to reconnect with new keys after rotation.
const KEY_ROTATION_GRACE: u32 = 30;

/// Watchdog notification interval: half of the units' `WatchdogSec=30`.
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(15);

/// Tracks which `DaemonId` is associated with each daemon name.
/// Detects crash-restarts when a new `DaemonStarted` arrives for an already-registered name.
pub(crate) struct DaemonTracker {
    /// Each daemon name's last known `DaemonId`.
    known: HashMap<String, DaemonId>,
}

impl DaemonTracker {
    fn new() -> Self {
        Self {
            known: HashMap::new(),
        }
    }

    /// Register or detect restart. Returns `Some(old_id)` if this is a restart.
    pub(crate) fn track(&mut self, name: &str, new_id: DaemonId) -> Option<DaemonId> {
        self.known
            .insert(name.to_owned(), new_id)
            .filter(|&old_id| old_id != new_id)
    }
}

/// Start the context signal sources (Linux desktop builds: Wi-Fi network
/// changes on the system bus `layout` names, and the focused app from the
/// compositor backend's activation reports) feeding `tx`. Headless builds
/// have none, and the context engine keeps its configured default.
fn spawn_context_monitors(layout: &core_layout::Layout, tx: mpsc::Sender<ContextSignal>) {
    #[cfg(all(target_os = "linux", feature = "desktop"))]
    {
        match layout.system_bus_socket() {
            Ok(system_bus) => {
                let ssid_tx = tx.clone();
                tokio::spawn(async move {
                    let (raw_tx, mut raw_rx) = mpsc::channel::<String>(16);
                    tokio::spawn(platform_linux::dbus::ssid_monitor(system_bus, raw_tx));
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
        let backend = match platform_linux::compositor::detect_compositor(&socket, &activations) {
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
        tokio::spawn(async move {
            // The backend dispatches its connection for as long as the
            // reports are read.
            let _backend = backend;
            let mut focused: Option<core_types::AppId> = None;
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
        let _ = layout;
        drop(tx);
    }
}

/// PDS profile orchestrator daemon.
#[derive(Parser, Debug)]
#[command(
    name = Daemon::Profile.name(),
    about = "PDS profile orchestrator and IPC bus server"
)]
struct Cli {
    #[arg(long, value_enum, default_value = "json", env = "PDS_LOG_FORMAT")]
    log_format: LogFormat,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    core_daemon::init_logging(cli.log_format)?;

    tracing::info!("daemon-profile starting");

    // -- Process hardening --
    #[cfg(target_os = "linux")]
    platform_linux::security::harden_process();

    #[cfg(target_os = "linux")]
    platform_linux::security::apply_resource_limits(&platform_linux::security::ResourceLimits {
        nofile: 4096,
        memlock_bytes: 0,
    });

    // An invalid config fails startup here, before the bus is bound. The
    // config used at runtime is reloaded once installation.toml exists,
    // since `sesame init` writes config.toml alongside it.
    let (layout, startup_config) = core_daemon::startup()?;

    // Probe memfd_secret and initialize secure memory BEFORE sandbox.
    core_types::init_secure_memory();

    // The sandbox is applied on the only thread; the runtime's threads
    // start inside it.
    let build = if cfg!(feature = "desktop") {
        core_daemon::Build::Desktop
    } else {
        core_daemon::Build::Headless
    };
    let confinement = core_daemon::confine(&layout, &startup_config, Daemon::Profile, build)?;

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?
        .block_on(run(layout, startup_config, confinement))
}

/// A fresh keypair for every known daemon, each public key registered
/// under its clearance at generation 0.
async fn issue_keys(layout: &core_layout::Layout) -> anyhow::Result<ClearanceRegistry> {
    core_ipc::noise::create_keys_dir(layout)
        .await
        .context("failed to create keys directory")?;
    let mut registry = ClearanceRegistry::new();
    for daemon in client_daemons() {
        let security_level = daemon.clearance();
        let pubkey = core_ipc::noise::issue_daemon_keypair(layout, daemon.name())
            .await
            .with_context(|| format!("failed to issue keypair for {daemon}"))?;
        registry.register(daemon.name().into(), pubkey, security_level, 0);
        tracing::info!(%daemon, clearance = ?security_level, "generated and registered keypair");
    }
    Ok(registry)
}

/// The bus server bound under the configured Noise suite, its endpoint
/// published afterwards: clients that see the endpoint find a bound socket.
/// The server's private key stays in memory.
async fn bind_bus(
    layout: &core_layout::Layout,
    config: &core_config::Config,
    registry: ClearanceRegistry,
) -> anyhow::Result<BusServer> {
    let crypto = config.crypto().context("invalid [crypto] configuration")?;
    let bus = BusServer::bind(
        &layout.bus_socket()?,
        core_ipc::noise::generate_keypair()
            .context("failed to generate bus Noise IK keypair")?
            .into_inner(),
        registry,
        core_ipc::noise::NoiseSuite::new(crypto.noise_cipher, crypto.noise_hash),
    )
    .context("failed to bind IPC bus server")?;
    core_ipc::noise::publish_bus_endpoint(layout, &bus.endpoint())
        .await
        .context("failed to publish the bus endpoint")?;
    Ok(bus)
}

/// What [`await_installation`] hands to full mode: the configuration with
/// the installation identity, and the request that found it (a frame of
/// the host channel), which full mode answers first.
struct Installed {
    reload: core_daemon::Reload,
    pending: Option<Vec<u8>>,
}

/// The installation identity, waiting for `sesame init` to write it while
/// serving the bus as the host `host`, whose messages arrive on `host_rx`;
/// `None` on a shutdown signal first. The host stays registered into full
/// mode, so a message sent across the transition waits on `host_rx`.
///
/// While waiting, `StatusRequest` is answered as locked with no active
/// profiles and the daemons' confinement, so `sesame status` does not time
/// out, and `ConfigStatusRequest` with the configuration's status; each
/// verified daemon's announced confinement is recorded in `confinement`.
/// Any other request reads the configuration now (`ConfigWatch::reconcile`)
/// instead of waiting for the watcher: `sesame init` writes
/// `installation.toml` and its next request can arrive first. With the
/// installation found, full mode answers that request; without it, the
/// request is refused at once (`AccessDenied`), never left to its timeout.
async fn await_installation(
    config_watch: &mut core_daemon::ConfigWatch,
    bus: &BusServer,
    host: DaemonId,
    host_rx: &mut mpsc::Receiver<Vec<u8>>,
    shutdown: &mut Shutdown,
    default_profile: &TrustProfileName,
    confinement: &mut dispatch::Confinements,
) -> anyhow::Result<Option<Installed>> {
    let initial = config_watch.candidate()?;
    if initial.snapshot.installation.is_some() {
        return Ok(Some(Installed {
            reload: initial,
            pending: None,
        }));
    }
    tracing::info!("waiting for sesame init — installation.toml not found");

    let pre_init = core_ipc::MessageContext::new(host);
    let _ = initial.applied_event(host);
    let mut watchdog = tokio::time::interval(WATCHDOG_INTERVAL);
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
                    platform_linux::systemd::notify_reloading();
                    return Ok(Some(Installed { reload, pending: None }));
                }
                let _ = reload.applied_event(host);
            }
            _ = watchdog.tick() => {
                #[cfg(target_os = "linux")]
                platform_linux::systemd::notify_watchdog();
            }
            never = bus.run() => match never {},
            Some(frame) = host_rx.recv() => {
                let Some(msg) = dispatch::decode_host_frame(&frame, host) else {
                    continue;
                };
                tracing::info!(
                    msg_id = %msg.msg_id,
                    sender = ?msg.verified_sender_name,
                    payload = ?msg.payload,
                    "host message received before installation"
                );
                confinement.record(&msg);
                match &msg.payload {
                    EventKind::StatusRequest => {
                        let status = EventKind::StatusResponse {
                            active_profiles: vec![],
                            default_profile: default_profile.clone(),
                            daemon_uptimes_ms: vec![],
                            locked: true,
                            lock_state: Err("installation is not initialized; vault inventory unavailable".into()),
                            confinement: confinement.report(&bus.connected_daemons().await),
                        };
                        let reply = Message::new(&pre_init, status, SecurityLevel::Internal, bus.epoch())
                            .with_correlation(msg.msg_id);
                        dispatch::send_reply(bus, &msg.msg_id, reply).await;
                    }
                    EventKind::ConfigStatusRequest { daemon: Daemon::Profile } => {
                        let response = EventKind::ConfigStatusResponse {
                            daemon: Daemon::Profile,
                            status: config_watch.application().status()?,
                        };
                        let reply = Message::new(&pre_init, response, SecurityLevel::Internal, bus.epoch())
                            .with_correlation(msg.msg_id);
                        dispatch::send_reply(bus, &msg.msg_id, reply).await;
                    }
                    _ if msg.expects_response => match configuration_now(config_watch).await {
                        Ok(reload) if reload.snapshot.installation.is_some() => {
                            tracing::info!(
                                msg_id = %msg.msg_id,
                                "installation.toml found on a request, transitioning to full mode"
                            );
                            #[cfg(target_os = "linux")]
                            platform_linux::systemd::notify_reloading();
                            return Ok(Some(Installed { reload, pending: Some(frame) }));
                        }
                        Ok(reload) => {
                            let _ = reload.applied_event(host);
                            refuse(bus, &pre_init, &msg, "installation is not initialized: run `sesame init`".to_owned()).await;
                        }
                        Err(error) => {
                            refuse(bus, &pre_init, &msg, format!("the configuration is not accepted: {error:#}")).await;
                        }
                    },
                    _ => {}
                }
            }
            signal = shutdown.wait() => {
                tracing::info!(signal = ?signal?, "shutting down while waiting for installation.toml");
                return Ok(None);
            }
        }
    }
}

/// The configuration as it is on disk now: reconciled first, so a file
/// `sesame init` has just written is seen before the watcher reports it.
///
/// # Errors
///
/// The reconciliation fails or the configuration is not accepted.
async fn configuration_now(
    config_watch: &mut core_daemon::ConfigWatch,
) -> anyhow::Result<core_daemon::Reload> {
    config_watch.reconcile().await?;
    config_watch.candidate()
}

/// Answer request `msg` with `AccessDenied` naming `reason`.
async fn refuse(
    bus: &BusServer,
    ctx: &core_ipc::MessageContext,
    msg: &Message<EventKind>,
    reason: String,
) {
    tracing::info!(msg_id = %msg.msg_id, %reason, "host request refused before installation");
    let reply = Message::new(
        ctx,
        EventKind::AccessDenied { reason },
        SecurityLevel::Internal,
        bus.epoch(),
    )
    .with_correlation(msg.msg_id);
    dispatch::send_reply(bus, &msg.msg_id, reply).await;
}

/// The audit log, its chain verified, recording under `agent`.
///
/// A failed verification is logged at error and the daemon keeps running:
/// the log stays tamper-evident (`sesame audit verify` reports the break),
/// and refusing to start would also stop recording new events.
fn open_audit(
    layout: &core_layout::Layout,
    config: &core_config::Config,
    agent: core_types::AgentId,
) -> anyhow::Result<AuditLog> {
    let audit_hash = config
        .crypto()
        .context("invalid [crypto] configuration")?
        .audit_hash;
    let path = layout.audit_log()?;
    let audit = core_profile::open_audit_log(&path, audit_hash, Some(agent))
        .context("failed to open audit log")?;
    tracing::info!(path = %path.display(), sequence = audit.sequence(), "audit logger initialized");
    match core_profile::verify_audit_log(&path, audit_hash) {
        Ok(Some(count)) => tracing::info!(entries = count, "audit chain verified"),
        Ok(None) => {}
        Err(e) => tracing::error!(error = %e, "audit chain verification FAILED"),
    }
    Ok(audit)
}

/// What wakes the full-mode event loop besides the bus and its timers.
struct Sources {
    shutdown: Shutdown,
    /// `systemctl reload` (`Type=notify-reload`).
    sighup: tokio::signal::unix::Signal,
    config_watch: core_daemon::ConfigWatch,
    /// Messages clients send to the bus host.
    host_rx: mpsc::Receiver<Vec<u8>>,
    context_rx: mpsc::Receiver<ContextSignal>,
    /// Key rotation phase 2, signalled after the grace period.
    rotation_done_rx: mpsc::Receiver<()>,
}

impl Hub {
    /// Serve the bus and every source until a shutdown signal, notifying
    /// the watchdog, reconciling with daemon-secrets every other watchdog
    /// tick, and rotating keys every [`KEY_ROTATION_INTERVAL`].
    ///
    /// # Errors
    ///
    /// When the shutdown signal handler fails.
    async fn serve(&mut self, mut sources: Sources) -> anyhow::Result<()> {
        let mut watchdog = tokio::time::interval(WATCHDOG_INTERVAL);
        let mut reconcile_due = false;
        let mut rotation_timer = tokio::time::interval_at(
            tokio::time::Instant::now() + KEY_ROTATION_INTERVAL,
            KEY_ROTATION_INTERVAL,
        );
        loop {
            tokio::select! {
                _ = watchdog.tick() => {
                    #[cfg(target_os = "linux")]
                    platform_linux::systemd::notify_watchdog();
                    if reconcile_due
                        && let Err(error) = self.reconcile_secrets_state().await
                    {
                        tracing::warn!(%error, "vault inventory unavailable");
                    }
                    reconcile_due = !reconcile_due;
                }
                _ = rotation_timer.tick() => {
                    // Phase 1 returns immediately; phase 2 is scheduled after
                    // the grace period so the event loop stays responsive.
                    if let Err(e) = self.begin_key_rotation().await {
                        tracing::error!(error = %e, "key rotation phase 1 failed");
                    }
                }
                Some(()) = sources.rotation_done_rx.recv() => self.finish_key_rotation().await,
                never = self.bus.run() => match never {},
                Some(frame) = sources.host_rx.recv() => self.host_frame(&frame).await,
                Some(signal) = sources.context_rx.recv() => self.context_changed(&signal).await,
                candidate = sources.config_watch.reload() => {
                    match candidate {
                        Ok(reload) => self.reload(reload).await,
                        Err(error) => tracing::warn!(%error, "configuration candidate unavailable"),
                    }
                }
                Some(()) = sources.sighup.recv() => {
                    // Type=notify-reload protocol: RELOADING=1 -> work -> READY=1.
                    tracing::info!("SIGHUP received, triggering config reload");
                    #[cfg(target_os = "linux")]
                    platform_linux::systemd::notify_reloading();
                    match sources.config_watch.reconcile().await {
                        Ok(()) => match sources.config_watch.candidate() {
                            Ok(reload) => self.reload(reload).await,
                            Err(error) => tracing::warn!(%error, "configuration candidate unavailable"),
                        },
                        Err(error) => tracing::warn!(%error, "explicit reload rejected; retaining applied configuration"),
                    }
                    #[cfg(target_os = "linux")]
                    platform_linux::systemd::notify_ready();
                }
                signal = sources.shutdown.wait() => {
                    tracing::info!(signal = ?signal?, "shutting down");
                    return Ok(());
                }
            }
        }
    }
}

/// The daemon, from bus bind to shutdown, inside the sandbox.
async fn run(
    layout: core_layout::Layout,
    startup_config: core_config::Config,
    own_confinement: core_types::Confinement,
) -> anyhow::Result<()> {
    let mut shutdown = Shutdown::register()?;
    let registry = issue_keys(&layout).await?;
    let bus = bind_bus(&layout, &startup_config, registry).await?;
    let default_profile = startup_config.global.default_profile.clone();
    let mut config_watch = core_daemon::watch_config(&layout, startup_config)?;
    let mut confinement = dispatch::Confinements::new(own_confinement);

    // Registered before the first READY=1: systemd checks for a SIGHUP
    // handler then under Type=notify-reload.
    let sighup = sandbox::register_sighup().context("failed to register SIGHUP handler")?;

    // Alive before waiting on installation.toml, which may not exist yet on
    // fresh multi-user VMs.
    #[cfg(target_os = "linux")]
    platform_linux::systemd::notify_ready();

    // daemon-profile is an in-process bus subscriber: it receives the
    // messages clients send to the bus host (StatusRequest, ProfileActivate,
    // ProfileList, ...). Internal: the host handles no secrets. One
    // registration serves pre-init and full mode, so no message falls
    // between them.
    let host = DaemonId::new();
    let (host_tx, mut host_rx) = mpsc::channel::<Vec<u8>>(256);
    bus.register(host, SecurityLevel::Internal, host_tx).await;

    let Some(Installed {
        reload: initial,
        pending,
    }) = await_installation(
        &mut config_watch,
        &bus,
        host,
        &mut host_rx,
        &mut shutdown,
        &default_profile,
        &mut confinement,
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

    let uid = rustix::process::getuid().as_raw();
    let agent = core_types::AgentId::from_uuid(uuid::Uuid::new_v5(
        &install_ns,
        format!("agent:human:uid{uid}").as_bytes(),
    ));
    let audit = open_audit(&layout, &config, agent)?;

    let ctx = core_ipc::MessageContext {
        sender: host,
        installation: Some(installation.identity()?),
        agent_id: Some(agent),
        trust_snapshot: None,
    };

    let (ctx_tx, ctx_rx) = mpsc::channel::<ContextSignal>(64);
    spawn_context_monitors(&layout, ctx_tx);

    let (confirm_tx, confirm_rx) = mpsc::channel::<Vec<u8>>(16);
    // Rotation phase 2 runs on the event loop, signalled after the grace period.
    let (rotation_done_tx, rotation_done_rx) = mpsc::channel::<()>(1);
    let context_engine = context::context_engine(&config, &install_ns);
    tracing::info!(profile = %context_engine.default_profile(), "context engine initialized with default profile");
    let mut hub = Hub {
        application: config_watch.application().clone(),
        layout: layout.clone(),
        bus,
        ctx,
        audit,
        active_profiles: HashSet::new(),
        locked: true,
        default_profile_name: config.global.default_profile.clone(),
        config_profile_names: context::profile_names(&config),
        install_ns,
        context_engine,
        daemon_tracker: DaemonTracker::new(),
        confinement,
        confirm_tx,
        confirm_rx,
        rotation_done_tx,
        pending_rotation: None,
    };
    hub.reload(initial).await;
    // The second READY=1 ends the pre-install -> full mode reload cycle
    // (Type=notify-reload), making SubState observable by post-install.sh.
    #[cfg(target_os = "linux")]
    platform_linux::systemd::notify_ready();
    tracing::info!("daemon-profile ready");
    // The request that found the installation is answered first.
    if let Some(frame) = pending {
        hub.host_frame(&frame).await;
    }

    hub.serve(Sources {
        shutdown,
        sighup,
        config_watch,
        host_rx,
        context_rx: ctx_rx,
        rotation_done_rx,
    })
    .await?;

    tracing::info!(
        active_profiles = hub.active_profiles.len(),
        audit_sequence = hub.audit.sequence(),
        "daemon-profile shut down"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_reports_a_restart_with_the_previous_id() {
        let mut tracker = DaemonTracker::new();
        let first = DaemonId::new();
        let second = DaemonId::new();
        assert_eq!(tracker.track("daemon-wm", first), None);
        assert_eq!(
            tracker.track("daemon-wm", first),
            None,
            "same id is not a restart"
        );
        assert_eq!(tracker.track("daemon-wm", second), Some(first));
        assert_eq!(
            tracker.track("daemon-input", first),
            None,
            "names are tracked apart"
        );
    }

    /// Only a verified daemon's announcement is recorded, and the report is
    /// daemon-profile's own confinement, then each connected daemon's in
    /// `Daemon::ALL` order; a daemon no longer connected is absent.
    #[test]
    fn the_confinement_report_is_verified_and_connected() {
        let announce = |name: Option<&str>, confinement: core_types::Confinement| {
            let mut msg = Message::new(
                &core_ipc::MessageContext::new(DaemonId::new()),
                EventKind::DaemonStarted {
                    daemon_id: DaemonId::new(),
                    announcement: core_types::DaemonAnnouncement {
                        version: "0".into(),
                        capabilities: vec![],
                        confinement,
                    },
                },
                SecurityLevel::Internal,
                std::time::Instant::now(),
            );
            msg.verified_sender_name = name.map(str::to_owned);
            msg
        };
        let own = core_types::Confinement::Unsupported;
        let mut confinement = dispatch::Confinements::new(own.clone());
        confinement.record(&announce(
            Some(Daemon::Launcher.name()),
            core_types::Confinement::UnitOnly,
        ));
        confinement.record(&announce(
            Some(Daemon::Wm.name()),
            core_types::Confinement::Unsupported,
        ));
        confinement.record(&announce(None, core_types::Confinement::UnitOnly));
        confinement.record(&announce(
            Some(Daemon::Profile.name()),
            core_types::Confinement::UnitOnly,
        ));
        assert_eq!(
            confinement.report(&[Daemon::Launcher, Daemon::Wm, Daemon::Snippets]),
            [
                (Daemon::Profile, own.clone()),
                (Daemon::Wm, core_types::Confinement::Unsupported),
                (Daemon::Launcher, core_types::Confinement::UnitOnly),
            ],
            "a connected daemon that announced nothing (snippets) is absent"
        );
        assert_eq!(
            confinement.report(&[Daemon::Wm]),
            [
                (Daemon::Profile, own),
                (Daemon::Wm, core_types::Confinement::Unsupported)
            ],
            "a disconnected daemon (launcher) is absent"
        );
    }

    /// A daemon-profile waiting for `sesame init` under an isolated layout:
    /// its bus bound, its host registered, its configuration watched.
    struct PreInit {
        _root: tempfile::TempDir,
        layout: core_layout::Layout,
        bus: BusServer,
        config_watch: core_daemon::ConfigWatch,
        host: DaemonId,
        host_rx: mpsc::Receiver<Vec<u8>>,
        shutdown: Shutdown,
        default_profile: TrustProfileName,
        confinement: dispatch::Confinements,
    }

    impl PreInit {
        async fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let layout = core_layout::Layout::under(root.path());
            layout.bootstrap().unwrap();
            let config_watch =
                core_daemon::watch_config(&layout, core_config::Config::default()).unwrap();
            let bus = BusServer::bind(
                &layout.bus_socket().unwrap(),
                core_ipc::noise::generate_keypair().unwrap().into_inner(),
                ClearanceRegistry::new(),
                core_ipc::noise::NoiseSuite::default(),
            )
            .unwrap();
            let host = DaemonId::new();
            let (host_tx, host_rx) = mpsc::channel(256);
            bus.register(host, SecurityLevel::Internal, host_tx).await;
            Self {
                _root: root,
                layout,
                bus,
                config_watch,
                host,
                host_rx,
                shutdown: Shutdown::register().unwrap(),
                default_profile: TrustProfileName::try_from("default").unwrap(),
                confinement: dispatch::Confinements::new(core_types::Confinement::Unsupported),
            }
        }

        /// An ephemeral client (the CLI's kind) of the bus; the bus accepts
        /// it only while `await_installation` serves it.
        async fn client(socket: &std::path::Path, bus: &BusServer) -> core_ipc::BusClient {
            core_ipc::BusClient::connect_encrypted(
                DaemonId::new(),
                socket,
                &bus.endpoint(),
                &core_ipc::noise::generate_keypair().unwrap().into_inner(),
            )
            .await
            .unwrap()
        }
    }

    /// A request before `sesame init` is answered at once, refused naming
    /// `sesame init`, instead of being dropped to its requester's timeout.
    #[tokio::test]
    async fn a_request_before_installation_is_refused_at_once() {
        let mut pre = PreInit::new().await;
        let socket = pre.layout.bus_socket().unwrap();
        let request = async {
            let client = PreInit::client(&socket, &pre.bus).await;
            client
                .request(
                    EventKind::ProfileList,
                    SecurityLevel::Internal,
                    Duration::from_secs(5),
                )
                .await
        };
        tokio::select! {
            installed = await_installation(
                &mut pre.config_watch,
                &pre.bus,
                pre.host,
                &mut pre.host_rx,
                &mut pre.shutdown,
                &pre.default_profile,
                &mut pre.confinement,
            ) => panic!(
                "no installation exists, yet waiting ended: {:?}",
                installed.map(|installed| installed.is_some())
            ),
            response = request => match response.expect("answered, not left to time out").payload {
                EventKind::AccessDenied { reason } => {
                    assert!(reason.contains("sesame init"), "{reason}");
                }
                other => panic!("expected AccessDenied, got {other:?}"),
            },
        }
    }

    /// `sesame init` writes `installation.toml` and sends its next request
    /// at once. Whichever sees the file first, the request or the watcher,
    /// waiting ends with the installation and the request is left for full
    /// mode (handed over, or queued on the host channel): never refused,
    /// never dropped.
    #[tokio::test]
    async fn a_request_after_installation_is_left_for_full_mode() {
        let mut pre = PreInit::new().await;
        let socket = pre.layout.bus_socket().unwrap();
        let installation =
            core_config::InstallationConfig::new(uuid::Uuid::from_u128(7), None, None);
        let request = async {
            let client = PreInit::client(&socket, &pre.bus).await;
            core_config::write_installation(&pre.layout, &installation).unwrap();
            // No full mode runs in this test: the request waits until its
            // timeout unless something refuses it.
            let response = client
                .request(
                    EventKind::ProfileList,
                    SecurityLevel::Internal,
                    Duration::from_millis(500),
                )
                .await;
            (client, response)
        };
        let (installed, (_client, response)) = tokio::join!(
            await_installation(
                &mut pre.config_watch,
                &pre.bus,
                pre.host,
                &mut pre.host_rx,
                &mut pre.shutdown,
                &pre.default_profile,
                &mut pre.confinement,
            ),
            request
        );
        let installed = installed.unwrap().expect("the installation is found");
        assert!(installed.reload.snapshot.installation.is_some());
        assert!(
            matches!(response, Err(core_types::Error::Timeout { .. })),
            "the request is left for full mode, not answered here: {response:?}"
        );
        let left = match installed.pending {
            Some(frame) => frame,
            None => pre.host_rx.try_recv().expect("queued on the host channel"),
        };
        let msg = dispatch::decode_host_frame(&left, pre.host).expect("the request");
        assert!(matches!(msg.payload, EventKind::ProfileList));
    }

    #[test]
    fn every_client_daemon_has_a_clearance() {
        let mut known: Vec<Daemon> = client_daemons().collect();
        known.sort();
        let clients: Vec<Daemon> = Daemon::ALL
            .into_iter()
            .filter(|d| *d != Daemon::Profile)
            .collect();
        assert_eq!(known, clients);
    }
}
