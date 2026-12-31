//! The daemon's events and how the runtime answers them: the requests it
//! serves, overlay key events, controller deadlines, configuration
//! reloads, and overlay thread respawns.

use crate::v1::commands::Runtime;
use crate::v1::controller::Event;
use crate::v1::mru;
use crate::v1::render::OverlayTheme;
use crate::v1::surface::wayland::{self, OverlayCmd, OverlayEvent};
use crate::v1::winlist::Refresh;
use anyhow::Context;
use dcbor::TryClone;
use sesame_bus::v1::dialler::{Asked, Dialler};
use sesame_config::v1::{Config, WmConfig};
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::{
    ApplicationFailure, LauncherRequest, OverlayRequest, PrivateCause, REPLY_TIMEOUT, Reply,
    ResolvedApps, SecurityLevel, WindowManagerRequest,
};
use std::time::{Duration, Instant};

/// Most overlay thread respawns within [`RESPAWN_WINDOW`] before the
/// daemon stops for a systemd restart.
const MAX_RESPAWNS: usize = 5;
/// The window over which overlay respawns are counted.
const RESPAWN_WINDOW: Duration = Duration::from_mins(2);
/// The delay before a dead overlay thread is respawned.
const RESPAWN_DELAY: Duration = Duration::from_secs(2);
/// Longest wait for a fresh window list when the overlay activates.
const FRESH_WINDOWS_WAIT: Duration = Duration::from_millis(200);
/// Longest wait for the overlay thread to acknowledge a configuration's
/// renderer settings.
const RECONFIGURE_TIMEOUT: Duration = Duration::from_secs(5);

/// The window-manager settings of the configured default profile; its
/// compiled defaults when the configuration has no table for it.
#[must_use]
pub fn wm_config_of(config: &Config) -> WmConfig {
    config
        .default_profile_config()
        .map(|profile| profile.wm.clone())
        .unwrap_or_default()
}

/// What the daemon's own sources produced.
#[derive(Debug)]
pub enum Local {
    /// An awaited result (a launch's outcome, a search's matches, an
    /// unlock's status), as a controller event.
    Reply(Event),
    /// The launcher's resolution of the default applications; `None` when
    /// it gave none.
    Defaults(Option<ResolvedApps>),
    /// The overlay thread sent an event; `None` when it has died.
    Overlay(Option<OverlayEvent>),
    /// The controller's dwell or activation deadline passed.
    Deadline,
    /// A dead overlay thread is due to be respawned.
    Respawn,
    /// The compositor connection is dead.
    CompositorLost,
}

/// Overlay thread respawn accounting: recent respawns and the one pending.
#[derive(Debug, Default)]
pub struct Respawns {
    recent: Vec<Instant>,
    due: Option<tokio::time::Instant>,
}

impl Respawns {
    /// Whether resource recovery must finish before configuration application.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.due.is_some()
    }

    /// Schedule a respawn of the overlay thread that just died.
    ///
    /// # Errors
    ///
    /// When `MAX_RESPAWNS` respawns already happened within
    /// `RESPAWN_WINDOW`: the overlay keeps dying, and the daemon stops
    /// for a systemd restart.
    pub fn schedule(&mut self) -> anyhow::Result<()> {
        let now = Instant::now();
        self.recent
            .retain(|at| now.duration_since(*at) < RESPAWN_WINDOW);
        anyhow::ensure!(
            self.recent.len() < MAX_RESPAWNS,
            "overlay thread died {} times within {RESPAWN_WINDOW:?}",
            self.recent.len()
        );
        self.recent.push(now);
        self.due = Some(tokio::time::Instant::now() + RESPAWN_DELAY);
        Ok(())
    }

    /// The respawn is happening: no longer pending.
    fn done(&mut self) {
        self.due = None;
    }

    /// The daemon's next own wake-up: a lost compositor connection first;
    /// then the pending respawn while the overlay thread is dead, otherwise
    /// its next event; then the controller `deadline`.
    pub async fn next(
        &self,
        overlay: &mut tokio::sync::mpsc::Receiver<OverlayEvent>,
        deadline: Option<Instant>,
        refresh: Option<&mut Refresh>,
    ) -> Local {
        let deadline = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
                None => std::future::pending().await,
            }
        };
        let lost = async {
            match refresh {
                Some(refresh) => refresh.lost().await,
                None => std::future::pending().await,
            }
        };
        if let Some(due) = self.due {
            tokio::select! {
                biased;
                () = lost => Local::CompositorLost,
                () = tokio::time::sleep_until(due) => Local::Respawn,
                () = deadline => Local::Deadline,
            }
        } else {
            tokio::select! {
                biased;
                () = lost => Local::CompositorLost,
                event = overlay.recv() => Local::Overlay(event),
                () = deadline => Local::Deadline,
            }
        }
    }
}

/// The application each desktop role and each of `launch_names` resolves
/// to, as the launcher answers `LaunchDefaultApps` on `client`'s session;
/// `None` (logged) when it gives no answer, which leaves the previous
/// resolution standing.
async fn resolved_apps(client: Dialler, launch_names: Vec<Identifier>) -> Option<ResolvedApps> {
    let request = LauncherRequest::LaunchDefaultApps { launch_names }.into();
    match client
        .ask(&request, SecurityLevel::Internal, REPLY_TIMEOUT)
        .await
    {
        Ok(reply) => match &*reply {
            Reply::LaunchDefaultApps { resolved } => resolved
                .try_clone()
                .inspect_err(|error| {
                    tracing::warn!(%error, "no storage for the default applications; the previous resolution stands");
                })
                .ok(),
            other => {
                tracing::warn!(
                    reply = other.name(),
                    "the launcher answered LaunchDefaultApps with another reply"
                );
                None
            }
        },
        Err(error) => {
            tracing::warn!(%error, "default applications unavailable; the previous resolution stands");
            None
        }
    }
}

/// The controller event of an overlay activation.
const fn activation_event(activation: OverlayRequest) -> Event {
    match activation {
        OverlayRequest::Forward => Event::Activate,
        OverlayRequest::Backward => Event::ActivateBackward,
        OverlayRequest::Launcher => Event::ActivateLauncher,
        OverlayRequest::LauncherBackward => Event::ActivateLauncherBackward,
    }
}

/// The controller event for an overlay event, or `None` when the overlay
/// event carries none.
fn overlay_key_event(event: &OverlayEvent) -> Option<Event> {
    Some(match *event {
        OverlayEvent::KeyChar(ch) => Event::Char(ch),
        OverlayEvent::Hint(ch) => Event::Hint(ch),
        OverlayEvent::Backspace => Event::Backspace,
        OverlayEvent::SelectionDown => Event::SelectionDown,
        OverlayEvent::SelectionUp => Event::SelectionUp,
        OverlayEvent::Confirm => Event::Confirm,
        OverlayEvent::ConfirmNewInstance => Event::ConfirmNewInstance,
        OverlayEvent::Forget => Event::Forget,
        OverlayEvent::Escape => Event::Escape,
        OverlayEvent::ModifierReleased => Event::ModifierReleased,
        OverlayEvent::Dismiss => Event::Dismiss,
        OverlayEvent::SurfaceUnmapped => return None,
    })
}

impl Runtime {
    /// Handle an event of the overlay thread.
    pub async fn overlay_event(&mut self, event: OverlayEvent) {
        // Trace level: the event may carry a keystroke.
        tracing::trace!(?event, "overlay event received");
        if let Some(event) = overlay_key_event(&event) {
            self.handle(event).await;
        }
    }

    /// The overlay thread died: discard the activation and its sensitive
    /// state, and schedule a respawn.
    ///
    /// # Errors
    ///
    /// The [`Respawns::schedule`] error.
    pub fn overlay_died(&mut self, respawns: &mut Respawns) -> anyhow::Result<()> {
        tracing::error!("overlay thread has died (event channel closed), scheduling respawn");
        self.config_state
            .resource_lost(ApplicationFailure::RendererUnavailable, None);
        respawns.schedule()?;
        self.controller.force_idle();
        self.launch_pending.discard();
        self.search_pending.discard();
        self.unlock_pending.discard();
        self.password_buffer.clear();
        Ok(())
    }

    /// Start a new overlay thread in place of the dead one.
    ///
    /// # Errors
    ///
    /// When the thread cannot be spawned.
    pub fn respawn_overlay(&mut self, respawns: &mut Respawns) -> anyhow::Result<()> {
        respawns.done();
        let (cmd_tx, event_rx) = wayland::spawn_overlay(&self.wm_config)
            .context("failed to respawn the overlay thread")?;
        self.overlay_cmd_tx = cmd_tx;
        self.overlay_event_rx = event_rx;
        tracing::info!(respawns = respawns.recent.len(), "overlay thread respawned");
        Ok(())
    }

    /// The overlay command installing `config`'s renderer settings, the
    /// acknowledgement sent on `reply` when there is one.
    fn reconfiguration(
        config: &WmConfig,
        reply: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    ) -> OverlayCmd {
        OverlayCmd::Reconfigure {
            theme: Box::new(OverlayTheme::from_config(config)),
            columns: crate::v1::render::Columns::of(config),
            reply,
        }
    }

    /// Apply a reloaded configuration's window-manager settings: the
    /// controller adopts them once the overlay acknowledges its renderer
    /// settings, and only then is the reload acknowledged applied.
    ///
    /// # Errors
    ///
    /// When the overlay is gone or does not acknowledge within
    /// `RECONFIGURE_TIMEOUT`: the controller and renderer may disagree,
    /// so the daemon stops for a restart.
    pub async fn reconfigure(&mut self, reload: sesame_daemon::v1::Reload) -> anyhow::Result<()> {
        let candidate = wm_config_of(&reload.snapshot.config);
        let (reply, acknowledged) = tokio::sync::oneshot::channel();
        if self
            .overlay_cmd_tx
            .send(Self::reconfiguration(&candidate, Some(reply)))
            .is_err()
        {
            reload.reject(ApplicationFailure::RendererUnavailable, None);
            anyhow::bail!("overlay unavailable during configuration application");
        }
        if let Some(confirmed) =
            Self::acknowledge_renderer(reload, acknowledged, RECONFIGURE_TIMEOUT).await?
        {
            self.wm_config = candidate;
            confirmed.applied(&self.client).await;
        }
        Ok(())
    }

    /// Only a positive acknowledgement returns the authority to commit.
    /// A refusal leaves both sides on the old settings; an indeterminate
    /// outcome requires a restart before serving further requests.
    async fn acknowledge_renderer(
        reload: sesame_daemon::v1::Reload,
        acknowledged: tokio::sync::oneshot::Receiver<Result<(), String>>,
        timeout: Duration,
    ) -> anyhow::Result<Option<sesame_daemon::v1::Reload>> {
        match tokio::time::timeout(timeout, acknowledged).await {
            Ok(Ok(Ok(()))) => Ok(Some(reload)),
            Ok(Ok(Err(reason))) => {
                reload.reject(
                    ApplicationFailure::Preparation,
                    Some(PrivateCause::new(reason)),
                );
                Ok(None)
            }
            Ok(Err(error)) => {
                reload.reject(
                    ApplicationFailure::RendererUnavailable,
                    Some(PrivateCause::new(error)),
                );
                anyhow::bail!("overlay configuration acknowledgement channel closed")
            }
            Err(error) => {
                reload.reject(
                    ApplicationFailure::RendererUnconfirmed,
                    Some(PrivateCause::new(error)),
                );
                // An unconfirmed renderer may still apply the queued command;
                // restarting prevents serving a mixed controller/renderer state.
                anyhow::bail!("overlay configuration acknowledgement timed out")
            }
        }
    }

    /// Send the overlay the renderer settings of the applied configuration
    /// and the desktop theme as it is now.
    fn refresh_theme(&self) {
        self.overlay(Self::reconfiguration(&self.wm_config, None));
    }

    /// Serve the admitted request. An overlay activation is answered
    /// as taken before the overlay is driven, so its asker is not held for
    /// the activation.
    pub async fn serve(&mut self, owed: Asked<WindowManagerRequest>) {
        let reply = match owed.request() {
            WindowManagerRequest::WmListWindows => {
                let mut windows = self.windows.lock().await.clone();
                mru::reorder(&mut windows, |w| w.id.to_string(), &self.mru.load());
                Reply::WmListWindows { windows }
            }
            WindowManagerRequest::WmActivateWindow { window_id } => Reply::WmActivateWindow {
                success: self.activate_by_id(window_id.as_str()).await,
            },
            WindowManagerRequest::WmHints => {
                let config = self.controller_config().await;
                let windows = self.windows.lock().await.clone();
                let hints = crate::v1::controller::hint_listing(&windows, &config, &self.mru);
                tracing::info!(rows = hints.len(), "hints listed");
                Reply::WmHints { hints }
            }
            WindowManagerRequest::WmActivateOverlay { activation } => {
                tracing::info!(activation = activation.id(), "overlay activation requested");
                let event = activation_event(*activation);
                sesame_daemon::v1::answer(owed, &Reply::WmActivateOverlay).await;
                self.activate(event).await;
                return;
            }
        };
        sesame_daemon::v1::answer(owed, &reply).await;
    }

    /// Activate the overlay with `event`. Every activation waits briefly
    /// for a fresh window list, so windows closed since the last poll are
    /// not offered. A fresh activation (from idle) also re-reads the theme,
    /// so dark/light, accent, and frosted-glass changes apply without a
    /// restart, and asks the launcher for the application each desktop role
    /// and each binding's launch name resolves to, applied when it answers.
    async fn activate(&mut self, event: Event) {
        if self.controller.is_idle() {
            self.refresh_theme();
            let launch_names = self.wm_config.launch_names();
            self.defaults_pending
                .set(resolved_apps(self.client.clone(), launch_names));
        }
        if let Some(refresh) = &self.refresh {
            refresh.fresh(FRESH_WINDOWS_WAIT).await;
        }
        self.handle(event).await;
    }

    /// Adopt the launcher's resolution of the default applications when it
    /// gave one; the previous resolution stands otherwise.
    pub fn adopt_defaults(&mut self, resolved: Option<ResolvedApps>) {
        if let Some(resolved) = resolved {
            self.resolved = resolved;
        }
    }

    /// Focus the window `window_id` names (its id or app id): whether the
    /// compositor accepted it.
    async fn activate_by_id(&self, window_id: &str) -> bool {
        let found = self
            .windows
            .lock()
            .await
            .iter()
            .find(|w| w.id.to_string() == window_id || w.app_id.as_str() == window_id)
            .cloned();
        let Some(window) = found else {
            tracing::warn!(window_id, "window not found for activation");
            return false;
        };
        self.activate_window(&window).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn renderer_acknowledgement_controls_commit_restart_and_private_causes() {
        use sesame_types::v1::{ConfigApplication, ConfigError, DaemonId, Error};
        use tokio::sync::oneshot;

        let root = tempfile::tempdir().unwrap();
        let layout = sesame_layout::v1::Layout::under(root.path());
        layout.bootstrap().unwrap();
        let mut watch = sesame_daemon::v1::watch_config(&layout, Config::default()).unwrap();
        let initial = watch.candidate().unwrap();
        let revision = initial.snapshot.revision;
        assert!(initial.applied_event(DaemonId::new()).is_some());

        for expected in [
            ApplicationFailure::Preparation,
            ApplicationFailure::RendererUnavailable,
            ApplicationFailure::RendererUnconfirmed,
        ] {
            let reload = watch.candidate().unwrap();
            let (reply, acknowledged) = oneshot::channel();
            let late = match expected {
                ApplicationFailure::Preparation => {
                    reply.send(Err("private-marker".to_owned())).unwrap();
                    None
                }
                ApplicationFailure::RendererUnavailable => {
                    drop(reply);
                    None
                }
                ApplicationFailure::RendererUnconfirmed => Some(reply),
                _ => unreachable!(),
            };
            let result = Runtime::acknowledge_renderer(reload, acknowledged, Duration::ZERO).await;
            if expected == ApplicationFailure::Preparation {
                assert!(result.unwrap().is_none());
            } else {
                assert!(result.is_err());
            }
            if let Some(reply) = late {
                assert!(reply.send(Ok(())).is_err());
            }
            let status = watch.application().status().unwrap();
            assert_eq!(status.applied, Some(revision));
            assert_eq!(
                status.application,
                ConfigApplication::Rejected {
                    revision,
                    reason: expected,
                }
            );
            assert!(!format!("{status:?}").contains("private-marker"));
            let Error::PolicyUnavailable(local) = watch.application().policy().unwrap_err() else {
                panic!("renderer failure must block policy");
            };
            let Some(Error::Config(ConfigError::Application {
                reason,
                cause: Some(native),
            })) = local.inspect::<Error>()
            else {
                panic!("missing renderer failure");
            };
            assert_eq!(*reason, expected);
            assert!(!format!("{native:?}").contains("private-marker"));
            match expected {
                ApplicationFailure::RendererUnavailable => {
                    assert!(native.inspect::<oneshot::error::RecvError>().is_some());
                }
                ApplicationFailure::RendererUnconfirmed => {
                    assert!(native.inspect::<tokio::time::error::Elapsed>().is_some());
                }
                ApplicationFailure::Preparation => {}
                _ => unreachable!(),
            }
        }

        let reload = watch.candidate().unwrap();
        let attempt = reload.attempt();
        let (reply, acknowledged) = oneshot::channel();
        reply.send(Ok(())).unwrap();
        let confirmed = Runtime::acknowledge_renderer(reload, acknowledged, RECONFIGURE_TIMEOUT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(confirmed.attempt(), attempt);
        assert!(watch.application().policy().is_err());
        assert!(confirmed.applied_event(DaemonId::new()).is_some());
        assert!(watch.application().policy().is_ok());
    }

    #[test]
    fn wm_config_comes_from_the_default_profile() {
        let config: Config = toml::from_str(
            "[global]\ndefault_profile = \"work\"\n\
             [profiles.alpha.wm]\nhint_keys = \"zx\"\n\
             [profiles.work.wm]\nhint_keys = \"qw\"\n",
        )
        .unwrap();
        assert_eq!(wm_config_of(&config).hint_keys, "qw");
        let without: Config = toml::from_str("[profiles.alpha.wm]\nhint_keys = \"zx\"\n").unwrap();
        assert_eq!(
            wm_config_of(&without).hint_keys,
            WmConfig::default().hint_keys
        );
    }

    /// Every overlay key event is one controller event; the surface's
    /// unmapping is none.
    #[test]
    fn each_overlay_key_event_is_one_controller_event() {
        assert!(matches!(
            overlay_key_event(&OverlayEvent::Confirm),
            Some(Event::Confirm)
        ));
        assert!(matches!(
            overlay_key_event(&OverlayEvent::KeyChar('д')),
            Some(Event::Char('д'))
        ));
        assert!(matches!(
            overlay_key_event(&OverlayEvent::Hint('f')),
            Some(Event::Hint('f'))
        ));
        assert!(matches!(
            overlay_key_event(&OverlayEvent::ModifierReleased),
            Some(Event::ModifierReleased)
        ));
        assert!(overlay_key_event(&OverlayEvent::SurfaceUnmapped).is_none());
    }

    #[test]
    fn activations_map_to_their_controller_events() {
        for activation in OverlayRequest::ALL {
            let event = activation_event(activation);
            match activation {
                OverlayRequest::Forward => assert!(matches!(event, Event::Activate)),
                OverlayRequest::Backward => assert!(matches!(event, Event::ActivateBackward)),
                OverlayRequest::Launcher => assert!(matches!(event, Event::ActivateLauncher)),
                OverlayRequest::LauncherBackward => {
                    assert!(matches!(event, Event::ActivateLauncherBackward));
                }
            }
        }
    }

    #[tokio::test]
    async fn respawns_are_limited_within_the_window() {
        let mut respawns = Respawns::default();
        for _ in 0..MAX_RESPAWNS {
            respawns.schedule().unwrap();
        }
        assert!(respawns.schedule().is_err());
    }

    #[tokio::test]
    async fn a_pending_respawn_ignores_the_dead_channel_and_the_deadline_still_fires() {
        let mut respawns = Respawns::default();
        respawns.schedule().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        drop(tx);
        // The closed channel would answer at once; while a respawn is
        // pending, the deadline (already past) answers instead.
        let past = Instant::now();
        assert!(matches!(
            respawns.next(&mut rx, Some(past), None).await,
            Local::Deadline
        ));
        respawns.done();
        assert!(matches!(
            respawns.next(&mut rx, None, None).await,
            Local::Overlay(None)
        ));
    }

    #[tokio::test]
    async fn a_lost_compositor_wakes_the_daemon_first() {
        let windows = crate::v1::winlist::Windows::default();
        let mut refresh = crate::v1::winlist::poll_compositor(
            || Err(sesame_types::v1::Error::Platform("compositor gone".into())),
            &windows,
            &crate::v1::winlist::Opened::default(),
        )
        .unwrap();
        let (_tx, mut rx) = tokio::sync::mpsc::channel(1);
        let woke = tokio::time::timeout(
            Duration::from_mins(1),
            Respawns::default().next(&mut rx, None, Some(&mut refresh)),
        )
        .await
        .expect("the daemon wakes");
        assert!(matches!(woke, Local::CompositorLost));
    }
}
