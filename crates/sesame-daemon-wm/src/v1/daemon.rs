//! The window manager daemon: process setup, the session with the hub, and
//! the event loop.
//!
//! Tracks open windows through the compositor backend, maintains MRU
//! ordering, and serves `WindowManagerRequest` on the bus. Overlay
//! lifecycle is driven by [`OverlayController`] — a single owner of all
//! state, timing, and decisions.
//!
//! Sandbox: the capabilities it declares (`sesame_daemon::v1::sandbox`),
//! applied by `sesame_daemon::v1::confine` and announced on the bus. No DRI
//! or GPU path: the overlay renders to `wl_shm` (CPU shared memory). No
//! D-Bus bus: the platform keyring factor of an inline unlock is read by
//! the launcher (`KeyringUnlock`). No network access beyond the session
//! with the hub.

use super::commands::{Pending, Runtime};
use super::controller::{Event, OverlayController};
use super::hints::KeyRegistry;
use super::mru::MruStore;
use super::serve::{Local, Respawns, wm_config_of};
use super::surface::wayland::{self, OverlayCmd};
#[cfg(target_os = "linux")]
use super::winlist::{self, Refresh};
use super::winlist::{Opened, Windows};
use anyhow::Context;
use clap::Parser;
use sesame_bus::v1::dialler::Dialler;
use sesame_config::v1::Config;
use sesame_crypto::v1::SecureVec;
use sesame_daemon::v1::{Build, DaemonIdentity, EventLoop, LogFormat, Shutdown, Wake};
use sesame_types::v1::WindowManagerRequest;
#[cfg(target_os = "linux")]
use std::sync::Arc;

const IDENTITY: DaemonIdentity = DaemonIdentity {
    daemon: sesame_types::v1::Daemon::Wm,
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

/// Run the daemon to its end.
///
/// # Errors
///
/// When it cannot start (logging, the layout, the configuration, the MRU
/// store, the sandbox, the runtime, the bus, the overlay thread), when the
/// session with the hub or the compositor connection ends, or when the
/// overlay keeps dying. systemd restarts it.
pub fn main() -> anyhow::Result<()> {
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
    let mru_store = MruStore::from_layout(&layout)?;

    // Probe memfd_secret and initialize secure memory before the sandbox.
    sesame_types::v1::init_secure_memory();

    // The sandbox is applied on the only thread; the configuration
    // watcher, Wayland, and overlay threads start inside it.
    let confinement =
        sesame_daemon::v1::confine(&layout, &config, IDENTITY.daemon, Build::Desktop)?;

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
    layout: &sesame_layout::v1::Layout,
    windows: &Windows,
    opened: &Opened,
    mru: &MruStore,
) -> anyhow::Result<(super::commands::Backend, Option<Refresh>)> {
    let (activations, reported) = tokio::sync::mpsc::unbounded_channel();
    let socket = layout.wayland_socket()?;
    let backend = match sesame_platform_linux::v1::compositor::detect_compositor(
        &socket,
        &activations,
    ) {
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
    let backend: Arc<dyn sesame_platform_linux::v1::compositor::CompositorBackend> =
        Arc::from(backend);
    match backend.list_windows() {
        Ok(list) => winlist::publish(list, windows, opened).await,
        Err(e) => tracing::warn!(error = %e, "initial window enumeration failed"),
    }
    let poll_backend = Arc::clone(&backend);
    let refresh = winlist::poll_compositor(move || poll_backend.list_windows(), windows, opened)
        .context("failed to spawn window list poll thread")?;
    Ok((Some(backend), Some(refresh)))
}

/// The daemon, from its session with the hub to its end, inside the
/// sandbox.
async fn run(
    layout: sesame_layout::v1::Layout,
    config: Config,
    mru_store: MruStore,
    confinement: sesame_types::v1::Confinement,
) -> anyhow::Result<()> {
    let wm_config = wm_config_of(&config);
    tracing::info!(
        profile = %config.global.default_profile,
        hint_keys = %wm_config.hint_keys,
        dwell_ms = wm_config.dwell_ms,
        "wm config loaded"
    );
    let mut events = EventLoop::new(
        IDENTITY.daemon,
        Shutdown::register()?,
        sesame_daemon::v1::watch_config(&layout, config)?,
    );
    let client = sesame_daemon::v1::connect_bus(&layout, &IDENTITY).await?;
    sesame_daemon::v1::announce_started(&client, &IDENTITY, confinement).await;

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
        client: client.clone(),
        config_state: events.application().clone(),
        controller: OverlayController::new(mru_store),
        windows,
        opened,
        keys: KeyRegistry::default(),
        refresh,
        wm_config,
        resolved: sesame_types::v1::ResolvedApps::default(),
        // Pre-allocated and mlock'd so password bytes are neither swapped
        // nor in core dumps; the render thread receives only dot counts.
        password_buffer: SecureVec::for_password(),
        launch_pending: Pending::default(),
        search_pending: Pending::default(),
        unlock_pending: Pending::default(),
        defaults_pending: Pending::default(),
    };
    let ended = match events.candidate() {
        Ok(reload) => match rt.reconfigure(reload).await {
            Ok(()) => {
                #[cfg(target_os = "linux")]
                sesame_platform_linux::v1::systemd::notify_ready();
                tracing::info!(daemon = %IDENTITY.daemon, "ready, entering event loop");
                serve(&mut events, rt, &client).await
            }
            Err(error) => {
                quit_overlay(&rt);
                drop(rt);
                Err(error)
            }
        },
        Err(error) => {
            quit_overlay(&rt);
            drop(rt);
            Err(error)
        }
    };

    // Every other handle of the session (the runtime's, its awaited asks')
    // is gone: `serve` consumed the runtime.
    events.leaving(client, &ended).await;
    tracing::info!(daemon = %IDENTITY.daemon, "stopped");
    ended
}

/// Tell the overlay thread to stop; a send error means it already exited.
fn quit_overlay(rt: &Runtime) {
    if rt.overlay_cmd_tx.send(OverlayCmd::Quit).is_err() {
        tracing::debug!("overlay thread already exited before Quit");
    }
}

/// Route events until shutdown or an end the daemon does not survive, then
/// stop the overlay thread. The runtime and the session handles it holds
/// are dropped here.
async fn serve(events: &mut EventLoop, mut rt: Runtime, client: &Dialler) -> anyhow::Result<()> {
    let mut respawns = Respawns::default();
    let ended = loop {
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
                event = rt.unlock_pending.next() => Local::Reply(event),
                resolved = rt.defaults_pending.next() => Local::Defaults(resolved),
            }
        };
        let wake = match events.next::<WindowManagerRequest, _>(client, local).await {
            Ok(wake) => wake,
            Err(error) => break Err(error),
        };
        match wake {
            Wake::Asked { request, owed, .. } => rt.serve(request, owed).await,
            Wake::Own(Local::Overlay(Some(event))) => rt.overlay_event(event).await,
            Wake::Own(Local::Overlay(None)) => {
                if let Err(error) = rt.overlay_died(&mut respawns) {
                    break Err(error);
                }
            }
            Wake::Own(Local::Respawn) => {
                if let Err(error) = rt.respawn_overlay(&mut respawns) {
                    break Err(error);
                }
                match events.candidate() {
                    Ok(reload) => {
                        if let Err(error) = rt.reconfigure(reload).await {
                            break Err(error);
                        }
                    }
                    Err(error) => tracing::warn!(
                        %error,
                        "overlay restored with previous settings; current configuration unavailable"
                    ),
                }
            }
            // Stops the daemon; systemd restarts it (Restart=on-failure).
            Wake::Own(Local::CompositorLost) => {
                break Err(anyhow::anyhow!("the compositor connection is dead"));
            }
            Wake::Own(Local::Deadline) => rt.handle(Event::DwellTimeout).await,
            Wake::Own(Local::Reply(event)) => rt.handle(event).await,
            Wake::Own(Local::Defaults(resolved)) => rt.adopt_defaults(resolved),
            Wake::ConfigReloaded(reload) => {
                if respawns.pending() {
                    reload.reject("overlay recovery is pending".into());
                } else if let Err(error) = rt.reconfigure(*reload).await {
                    break Err(error);
                }
            }
            Wake::Shutdown(_) => break Ok(()),
        }
    };
    quit_overlay(&rt);
    ended
}
