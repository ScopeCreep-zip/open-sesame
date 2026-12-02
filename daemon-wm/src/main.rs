//! daemon-wm: Wayland overlay window switcher daemon.
//!
//! Tracks open windows through the compositor backend, maintains MRU
//! ordering, and serves `WmListWindows`/`WmActivateWindow` RPC requests over
//! the encrypted IPC bus. Overlay lifecycle is driven by
//! [`OverlayController`] — a single owner of all state, timing, and
//! decisions.
//!
//! Sandbox: the capabilities it declares (`core_daemon::sandbox::declared`),
//! applied by `core_daemon::confine` and announced on the bus. No DRI or
//! GPU path: the overlay renders to `wl_shm` (CPU shared memory). No D-Bus
//! bus: the platform keyring factor of an inline unlock is read by
//! daemon-launcher (`KeyringUnlockRequest`). No network access beyond local
//! IPC.

use anyhow::Context;
use clap::Parser;
use core_config::Config;
use core_crypto::SecureVec;
use core_daemon::{Build, DaemonIdentity, EventLoop, LogFormat, Shutdown, Wake};
use daemon_wm::commands::{Pending, Runtime};
use daemon_wm::controller::{Event, OverlayController};
use daemon_wm::hints::KeyRegistry;
use daemon_wm::ipc_keys::KeyDeduplicator;
use daemon_wm::mru::MruStore;
use daemon_wm::serve::{Local, Respawns, wm_config_of};
use daemon_wm::surface::wayland::{self, OverlayCmd};
use daemon_wm::winlist::{self, Opened, Refresh, Windows};
use std::sync::Arc;

const IDENTITY: DaemonIdentity = DaemonIdentity {
    daemon: core_types::Daemon::Wm,
    version: env!("CARGO_PKG_VERSION"),
    capabilities: &["wm", "window-switcher"],
};

/// Window manager daemon.
#[derive(Parser, Debug)]
#[command(name = IDENTITY.daemon.name(), about = "Window manager overlay daemon")]
struct Cli {
    #[arg(long, value_enum, default_value = "json", env = "PDS_LOG_FORMAT")]
    log_format: LogFormat,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    core_daemon::init_logging(cli.log_format)?;

    tracing::info!("daemon-wm starting");

    // -- Process hardening --
    #[cfg(target_os = "linux")]
    platform_linux::security::harden_process();

    #[cfg(target_os = "linux")]
    platform_linux::security::apply_resource_limits(&platform_linux::security::ResourceLimits {
        nofile: 4096,
        memlock_bytes: 0,
    });

    let (layout, config) = core_daemon::startup()?;
    let mru_store = MruStore::from_layout(&layout)?;

    // Probe memfd_secret and initialize secure memory BEFORE sandbox.
    core_types::init_secure_memory();

    // The sandbox is applied on the only thread; the configuration
    // watcher, Wayland, and overlay threads start inside it.
    let confinement = core_daemon::confine(&layout, &config, IDENTITY.daemon, Build::Desktop)?;

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?
        .block_on(run(layout, config, mru_store, confinement))
}

/// Track the compositor's windows in `windows`, the order their apps opened
/// in `opened`, and their recency in `mru` through the compositor backend
/// at `layout`'s Wayland socket: the list by polling, recency from the
/// activations the backend reports (the window focused at connection
/// first). Without a backend no window is listed or activatable; the
/// launcher still works. A compositor the sandbox or unit does not admit is
/// logged as an error, one without the backends' protocols as a warning.
///
/// # Errors
///
/// When the Wayland socket cannot be placed, or the window list poll thread
/// cannot be spawned.
#[cfg(target_os = "linux")]
async fn track_windows(
    layout: &core_layout::Layout,
    windows: &Windows,
    opened: &Opened,
    mru: &MruStore,
) -> anyhow::Result<(daemon_wm::commands::Backend, Option<Refresh>)> {
    let (activations, reported) = tokio::sync::mpsc::unbounded_channel();
    let socket = layout.wayland_socket()?;
    let backend = match platform_linux::compositor::detect_compositor(&socket, &activations) {
        Ok(backend) => backend,
        Err(e) if e.is_defect() => {
            tracing::error!(error = %e, "the compositor is unreachable: no windows are listed");
            return Ok((None, None));
        }
        Err(e) => {
            tracing::warn!(error = %e, "no compositor backend available: no windows are listed");
            return Ok((None, None));
        }
    };
    tracing::info!(backend = backend.name(), "compositor backend detected");
    winlist::record_activations(reported, mru.clone());
    let backend: Arc<dyn platform_linux::compositor::CompositorBackend> = Arc::from(backend);
    match backend.list_windows() {
        Ok(list) => winlist::publish(list, windows, opened).await,
        Err(e) => tracing::warn!(error = %e, "initial window enumeration failed"),
    }
    let poll_backend = Arc::clone(&backend);
    let refresh = winlist::poll_compositor(move || poll_backend.list_windows(), windows, opened)
        .context("failed to spawn window list poll thread")?;
    Ok((Some(backend), Some(refresh)))
}

/// The daemon, from bus connection to shutdown, inside the sandbox.
async fn run(
    layout: core_layout::Layout,
    config: Config,
    mru_store: MruStore,
    confinement: core_types::Confinement,
) -> anyhow::Result<()> {
    let wm_config = wm_config_of(&config);
    tracing::info!(
        profile = %config.global.default_profile,
        hint_keys = %wm_config.hint_keys,
        overlay_delay_ms = wm_config.overlay_delay_ms,
        "wm config loaded"
    );
    let mut events = EventLoop::new(
        IDENTITY.daemon,
        Shutdown::register()?,
        core_daemon::watch_config(&layout, config)?,
    );
    let client = core_daemon::connect_bus(&layout, &IDENTITY, confinement).await?;
    core_daemon::announce_started(&client).await;

    let windows = Windows::default();
    let opened = Opened::default();
    #[cfg(target_os = "linux")]
    let (backend, refresh) = track_windows(&layout, &windows, &opened, &mru_store).await?;
    #[cfg(not(target_os = "linux"))]
    let refresh = None;

    let (overlay_cmd_tx, overlay_event_rx) =
        wayland::spawn_overlay(&wm_config).context("failed to spawn the overlay thread")?;
    let mut rt = Runtime {
        layout,
        mru: mru_store.clone(),
        overlay_cmd_tx,
        overlay_event_rx,
        #[cfg(target_os = "linux")]
        backend,
        client,
        config_state: events.application().clone(),
        controller: OverlayController::new(mru_store),
        windows,
        opened,
        keys: KeyRegistry::default(),
        refresh,
        wm_config,
        resolved: core_types::ResolvedApps::default(),
        dedup: KeyDeduplicator::new(),
        ipc_keyboard_confirmed: false,
        // Pre-allocated and mlock'd so password bytes are neither swapped
        // nor in core dumps; the render thread receives only dot counts.
        password_buffer: SecureVec::for_password(),
        launch_pending: Pending::default(),
        search_pending: Pending::default(),
    };
    rt.reconfigure(events.candidate()?).await?;

    #[cfg(target_os = "linux")]
    platform_linux::systemd::notify_ready();
    tracing::info!("daemon-wm ready, entering event loop");
    serve(events, rt).await
}

/// Route events until shutdown, then release the overlay and announce departure.
async fn serve(mut events: EventLoop, mut rt: Runtime) -> anyhow::Result<()> {
    let mut respawns = Respawns::default();
    loop {
        let overlay = respawns.next(
            &mut rt.overlay_event_rx,
            rt.controller.next_deadline(),
            rt.refresh.as_mut(),
        );
        let local = async {
            tokio::select! {
                event = overlay => event,
                event = rt.launch_pending.next() => Local::Reply(event),
                event = rt.search_pending.next() => Local::Reply(event),
            }
        };
        match events.next(&mut rt.client, local).await? {
            Wake::Own(Local::Overlay(Some(event))) => rt.overlay_event(event).await?,
            Wake::Own(Local::Overlay(None)) => rt.overlay_died(&mut respawns).await?,
            Wake::Own(Local::Respawn) => {
                rt.respawn_overlay(&mut respawns)?;
                match events.candidate() {
                    Ok(reload) => rt.reconfigure(reload).await?,
                    Err(error) => tracing::warn!(
                        %error,
                        "overlay restored with previous settings; current configuration unavailable"
                    ),
                }
            }
            // Stops the daemon; systemd restarts it (Restart=on-failure).
            Wake::Own(Local::CompositorLost) => {
                if rt.overlay_cmd_tx.send(OverlayCmd::Quit).is_err() {
                    tracing::debug!("overlay thread already exited before Quit");
                }
                core_daemon::announce_stopped(&rt.client).await;
                anyhow::bail!("the compositor connection is dead");
            }
            Wake::Own(Local::Deadline) => rt.handle(Event::DwellTimeout).await?,
            Wake::Own(Local::Reply(event)) => rt.handle(event).await?,
            Wake::Message(msg) => rt.message(&msg).await?,
            Wake::ConfigReloaded(reload) => {
                if respawns.pending() {
                    reload.reject("overlay recovery is pending".into());
                } else {
                    rt.reconfigure(reload).await?;
                }
            }
            Wake::Shutdown(_) => break,
        }
    }

    // A send error means the overlay thread already exited.
    if rt.overlay_cmd_tx.send(OverlayCmd::Quit).is_err() {
        tracing::debug!("overlay thread already exited before Quit");
    }
    core_daemon::announce_stopped(&rt.client).await;
    tracing::info!("daemon-wm shut down");
    Ok(())
}
