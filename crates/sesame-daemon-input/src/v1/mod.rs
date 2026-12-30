//! The input daemon: the owner of system-wide input programmability
//! (layers, hotkeys, macros, remapping).
//!
//! It opens no input device while no configuration claims one, and no
//! configuration claims one: no layer, hotkey, macro or remap is served
//! yet, so the daemon reads no keystroke. The overlay's keys are its own
//! keyboard focus's (`sesame_daemon_wm`), not this daemon's.
//!
//! Sandbox (`sesame_daemon::v1::sandbox`): the bus client, the
//! configuration (read), the systemd notification. No device node, no
//! network access beyond the session with the hub.

use anyhow::Context;
use clap::Parser;
use sesame_daemon::v1::{DaemonIdentity, EventLoop, Shutdown, Wake};
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::{InputLayerInfo, InputRequest, Reply};
use std::convert::Infallible;

const IDENTITY: DaemonIdentity = DaemonIdentity {
    daemon: sesame_types::v1::Daemon::Input,
    version: env!("CARGO_PKG_VERSION"),
    capabilities: &[sesame_types::v1::BusCapability::Input],
};

#[derive(Parser, Debug)]
#[command(name = IDENTITY.daemon.name(), about = "Input programmability daemon")]
struct Cli {
    #[command(flatten)]
    logging: sesame_logging::v1::DaemonArguments,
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
        sesame_daemon::v1::Build::Desktop,
    )?;

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?
        .block_on(run(&owner, layout, config, confinement))
}

/// The reply to `request`: every request this daemon serves, and the hub
/// hands it no other.
fn serve(request: &InputRequest) -> Reply {
    match request {
        InputRequest::InputLayersList => layers_list_reply(),
        InputRequest::InputStatus => status_reply(),
    }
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
    events.candidate()?.applied(&client).await;

    sesame_daemon::v1::announce_started(&client, &IDENTITY, confinement).await;
    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::notify::notify_ready();
    tracing::info!(daemon = %IDENTITY.daemon, "ready, entering event loop");

    let ended = loop {
        // The daemon has no source of its own: it wakes for the hub, the
        // configuration and shutdown alone.
        let wake = match events
            .next::<InputRequest, _>(&client, std::future::pending::<Infallible>())
            .await
        {
            Ok(wake) => wake,
            Err(error) => break Err(error),
        };
        match wake {
            Wake::Own(never) => match never {},
            Wake::Asked(asked) => {
                let reply = serve(asked.request());
                sesame_daemon::v1::answer(asked, &reply).await;
            }
            Wake::ConfigReloaded(reload) => {
                // No input setting is configured yet: nothing to apply.
                reload.applied(&client).await;
            }
            Wake::Shutdown(_) => break Ok(()),
        }
    };

    events.leaving(client, &ended).await;
    tracing::info!(daemon = %IDENTITY.daemon, "stopped");
    ended
}

/// The one layer while none is configured.
fn default_layer() -> Identifier {
    Identifier::new("default").expect("the default layer's name is an identifier")
}

/// The reply to `InputLayersList`: no layer is configured, so the one
/// layer is the active, empty `default`.
fn layers_list_reply() -> Reply {
    Reply::InputLayersList {
        layers: vec![InputLayerInfo {
            name: default_layer(),
            is_active: true,
            remap_count: 0,
        }],
    }
}

/// The reply to `InputStatus`: the `default` layer, no device taken,
/// remapping inactive.
fn status_reply() -> Reply {
    Reply::InputStatus {
        active_layer: default_layer(),
        grabbed_devices: vec![],
        remapping_active: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layers_list_reports_active_default_layer() {
        let Reply::InputLayersList { layers } = serve(&InputRequest::InputLayersList) else {
            panic!("InputLayersList is answered with another reply");
        };
        assert_eq!(layers.len(), 1);
        assert_eq!(layers[0].name.as_str(), "default");
        assert!(layers[0].is_active);
        assert_eq!(layers[0].remap_count, 0);
    }

    #[test]
    fn status_reports_default_layer_without_remapping() {
        let Reply::InputStatus {
            active_layer,
            grabbed_devices,
            remapping_active,
        } = serve(&InputRequest::InputStatus)
        else {
            panic!("InputStatus is answered with another reply");
        };
        assert_eq!(active_layer.as_str(), "default");
        assert_eq!(grabbed_devices, []);
        assert!(!remapping_active);
    }
}
