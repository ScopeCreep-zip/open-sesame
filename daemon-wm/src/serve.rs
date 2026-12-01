//! The daemon's events and how the runtime answers them: bus requests,
//! overlay key events, controller deadlines, configuration reloads, and
//! overlay thread respawns.

use crate::commands::Runtime;
use crate::controller::Event;
use crate::ipc_keys::{KeyDeduplicator, KeySource, key_identity, map_ipc_key_to_event};
use crate::mru;
use crate::render::OverlayTheme;
use crate::surface::wayland::{self, OverlayCmd, OverlayEvent};
use crate::winlist::Refresh;
use anyhow::Context;
use core_config::{Config, WmConfig};
use core_ipc::Message;
use core_types::{EventKind, ResolvedApps, keysym};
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
    /// An awaited reply of daemon-launcher (a launch's outcome, a search's
    /// matches), as a controller event.
    Reply(Event),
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
/// to, as daemon-launcher answers `LaunchDefaultApps` within
/// [`FRESH_WINDOWS_WAIT`]; `None` (logged) without an answer in time, when
/// the previous resolution stands.
async fn resolved_apps(
    client: &core_ipc::BusClient,
    launch_names: Vec<String>,
) -> Option<ResolvedApps> {
    match client
        .request(
            EventKind::LaunchDefaultApps { launch_names },
            core_types::SecurityLevel::Internal,
            FRESH_WINDOWS_WAIT,
        )
        .await
    {
        Ok(reply) => match reply.payload {
            EventKind::LaunchDefaultAppsResponse { resolved } => Some(resolved),
            other => {
                tracing::warn!(answer = ?other, "unexpected answer to LaunchDefaultApps");
                None
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "default applications unavailable; the previous resolution stands");
            None
        }
    }
}

/// The controller event and log label (the request's id) for an overlay
/// activation request.
fn overlay_activation(payload: &EventKind) -> Option<(Event, &'static str)> {
    let request = core_types::OverlayRequest::from_event(payload)?;
    let event = match request {
        core_types::OverlayRequest::Forward => Event::Activate,
        core_types::OverlayRequest::Backward => Event::ActivateBackward,
        core_types::OverlayRequest::Launcher => Event::ActivateLauncher,
        core_types::OverlayRequest::LauncherBackward => Event::ActivateLauncherBackward,
    };
    Some((event, request.id()))
}

/// Whether `event` of `source` is a keystroke `dedup` has not already seen
/// from the other source (`key_identity`); an event no keystroke makes
/// always is.
fn first_copy(event: Event, source: KeySource, dedup: &mut KeyDeduplicator) -> Option<Event> {
    match key_identity(&event) {
        Some((keyval, pressed)) => dedup.accept(source, keyval, pressed).then_some(event),
        None => Some(event),
    }
}

/// The controller event for an overlay keyboard event, or `None` when the
/// overlay event carries none or `dedup` has already seen the key from IPC.
fn overlay_key_event(event: &OverlayEvent, dedup: &mut KeyDeduplicator) -> Option<Event> {
    let event = match *event {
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
    };
    first_copy(event, KeySource::Overlay, dedup)
}

/// The controller event of an IPC key event, when it is one the overlay
/// handles and `dedup` has not already seen from the overlay. Of releases,
/// only the one that ends the cycle counts: the last cycle modifier
/// released, by the event's `modifiers` (`keysym::ends_cycle`).
fn ipc_key_event(
    dedup: &mut KeyDeduplicator,
    keyval: u32,
    pressed: bool,
    modifiers: u32,
    unicode: Option<char>,
) -> Option<Event> {
    let event = if pressed {
        map_ipc_key_to_event(keyval, modifiers, unicode)?
    } else if keysym::ends_cycle(keyval, pressed, modifiers) {
        Event::ModifierReleased
    } else {
        return None;
    };
    first_copy(event, KeySource::Ipc, dedup)
}

impl Runtime {
    /// Handle an event of the overlay thread.
    ///
    /// # Errors
    ///
    /// The [`Runtime::handle`] errors.
    pub async fn overlay_event(&mut self, event: OverlayEvent) -> anyhow::Result<()> {
        // Trace level: the event may carry a keystroke.
        tracing::trace!(?event, "overlay event received");
        match overlay_key_event(&event, &mut self.dedup) {
            Some(event) => self.handle(event).await,
            None => Ok(()),
        }
    }

    /// The overlay thread died: discard the activation and its sensitive
    /// state, release the keyboard, and schedule a respawn.
    ///
    /// # Errors
    ///
    /// The [`Respawns::schedule`] error, and a keyboard grab that cannot be
    /// released.
    pub async fn overlay_died(&mut self, respawns: &mut Respawns) -> anyhow::Result<()> {
        tracing::error!("overlay thread has died (event channel closed), scheduling respawn");
        self.config_state
            .resource_lost("overlay thread exited".into());
        respawns.schedule()?;
        self.controller.force_idle();
        self.launch_pending.discard();
        self.search_pending.discard();
        self.password_buffer.clear();
        self.ipc_keyboard_confirmed = false;
        self.dedup = KeyDeduplicator::new();
        self.release_grab().await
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
            columns: crate::render::Columns::of(config),
            reply,
        }
    }

    /// Apply a reloaded configuration's window-manager settings: the
    /// controller adopts them once the overlay acknowledges its renderer
    /// settings, and only then is the reload acknowledged applied.
    ///
    /// # Errors
    ///
    /// When the overlay is gone or does not acknowledge in time: the
    /// controller and renderer may disagree, so the daemon stops for a
    /// restart.
    pub async fn reconfigure(&mut self, reload: core_daemon::Reload) -> anyhow::Result<()> {
        let candidate = wm_config_of(&reload.snapshot.config);
        let (reply, acknowledged) = tokio::sync::oneshot::channel();
        if self
            .overlay_cmd_tx
            .send(Self::reconfiguration(&candidate, Some(reply)))
            .is_err()
        {
            reload.reject("overlay command channel closed".into());
            anyhow::bail!("overlay unavailable during configuration application");
        }
        let result = tokio::time::timeout(Duration::from_secs(5), acknowledged).await;
        match result {
            Ok(Ok(Ok(()))) => {
                self.wm_config = candidate;
                reload.applied(&self.client).await;
                Ok(())
            }
            Ok(Ok(Err(reason))) => {
                reload.reject(reason);
                Ok(())
            }
            other => {
                let reason = format!("overlay configuration acknowledgement failed: {other:?}");
                reload.reject(reason.clone());
                // An unconfirmed renderer may still apply the queued command;
                // restarting prevents serving a mixed controller/renderer state.
                anyhow::bail!(reason)
            }
        }
    }

    /// Send the overlay the renderer settings of the applied configuration
    /// and the desktop theme as it is now.
    fn refresh_theme(&self) {
        self.overlay(Self::reconfiguration(&self.wm_config, None));
    }

    /// Handle a bus message from another daemon: overlay activations, key
    /// events forwarded by daemon-input, and the window requests, which are
    /// answered.
    ///
    /// # Errors
    ///
    /// The [`Runtime::handle`] errors.
    pub async fn message(&mut self, msg: &Message<EventKind>) -> anyhow::Result<()> {
        if let Some((event, label)) = overlay_activation(&msg.payload) {
            tracing::info!("{label} requested via IPC");
            return self.activate(event).await;
        }
        let response = match &msg.payload {
            EventKind::WmListWindows => {
                let mut windows = self.windows.lock().await.clone();
                mru::reorder(&mut windows, |w| w.id.to_string(), &self.mru.load());
                Some(EventKind::WmListWindowsResponse { windows })
            }
            EventKind::WmActivateWindow { window_id } => {
                Some(EventKind::WmActivateWindowResponse {
                    success: self.activate_by_id(window_id).await,
                })
            }
            EventKind::WmHints => {
                let config = self.controller_config().await;
                let windows = self.windows.lock().await.clone();
                let hints = crate::controller::hint_listing(&windows, &config, &self.mru);
                tracing::info!(rows = hints.len(), "hints listed");
                Some(EventKind::WmHintsResponse { hints })
            }
            EventKind::InputKeyEvent {
                keyval,
                pressed,
                modifiers,
                unicode,
                ..
            } => {
                self.ipc_key(*keyval, *pressed, *modifiers, *unicode)
                    .await?;
                None
            }
            _ => None,
        };
        if let Some(response) = response {
            core_daemon::reply(&self.client, msg, response).await;
        }
        Ok(())
    }

    /// Activate the overlay with `event`. Every activation waits briefly
    /// for a fresh window list, so windows closed since the last poll are
    /// not offered. A fresh activation (from idle) also re-reads the theme,
    /// so dark/light, accent, and frosted-glass changes apply without a
    /// restart, and asks daemon-launcher, within the same wait, for the
    /// application each desktop role and each binding's launch name
    /// resolves to, so a changed default application, or an application
    /// installed since, applies at once.
    async fn activate(&mut self, event: Event) -> anyhow::Result<()> {
        let fresh_windows = async {
            if let Some(refresh) = &self.refresh {
                refresh.fresh(FRESH_WINDOWS_WAIT).await;
            }
        };
        if self.controller.is_idle() {
            self.refresh_theme();
            let launch_names = self.wm_config.launch_names();
            let (resolved, ()) =
                tokio::join!(resolved_apps(&self.client, launch_names), fresh_windows);
            if let Some(resolved) = resolved {
                self.resolved = resolved;
            }
        } else {
            fresh_windows.await;
        }
        self.handle(event).await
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

    /// Handle a key event daemon-input forwarded while the overlay is
    /// active. The first one in an activation tells the overlay thread
    /// that keyboard input works over IPC, ending its stale-activation
    /// timeout and Exclusive-mode requests.
    async fn ipc_key(
        &mut self,
        keyval: u32,
        pressed: bool,
        modifiers: u32,
        unicode: Option<char>,
    ) -> anyhow::Result<()> {
        if self.controller.is_idle() {
            return Ok(());
        }
        if !self.ipc_keyboard_confirmed {
            self.ipc_keyboard_confirmed = true;
            self.overlay(OverlayCmd::ConfirmKeyboardInput);
        }
        match ipc_key_event(&mut self.dedup, keyval, pressed, modifiers, unicode) {
            Some(event) => self.handle(event).await,
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn overlay_and_ipc_copies_of_a_key_count_once() {
        let mut dedup = KeyDeduplicator::new();
        assert!(matches!(
            overlay_key_event(&OverlayEvent::Confirm, &mut dedup),
            Some(Event::Confirm)
        ));
        assert!(ipc_key_event(&mut dedup, keysym::RETURN, true, 0, None).is_none());
        assert!(matches!(
            ipc_key_event(&mut dedup, keysym::ALT_R, false, keysym::ALT_MASK, None),
            Some(Event::ModifierReleased)
        ));
        assert!(overlay_key_event(&OverlayEvent::SurfaceUnmapped, &mut dedup).is_none());
        assert!(
            ipc_key_event(&mut dedup, 0x61, false, 0, Some('a')).is_none(),
            "only cycle modifier releases"
        );
    }

    /// A character beyond Latin-1 is one keystroke from both sources: the
    /// overlay's code point and IPC's keysym (Cyrillic `д` is keysym
    /// 0x6c4) are matched by the character.
    #[test]
    fn a_non_latin_character_from_both_sources_counts_once() {
        let mut dedup = KeyDeduplicator::new();
        assert!(matches!(
            overlay_key_event(&OverlayEvent::KeyChar('д'), &mut dedup),
            Some(Event::Char('д'))
        ));
        assert!(ipc_key_event(&mut dedup, 0x6c4, true, 0, Some('д')).is_none());
        assert!(matches!(
            ipc_key_event(&mut dedup, 0x6c4, true, 0, Some('д')),
            Some(Event::Char('д'))
        ));
    }

    /// An app key and a new instance typed once are one keystroke from both
    /// sources.
    #[test]
    fn app_keys_and_new_instances_from_both_sources_count_once() {
        let mut dedup = KeyDeduplicator::new();
        assert!(matches!(
            overlay_key_event(&OverlayEvent::Hint('f'), &mut dedup),
            Some(Event::Hint('f'))
        ));
        assert!(ipc_key_event(&mut dedup, 0x66, true, keysym::CONTROL_MASK, None).is_none());
        assert!(matches!(
            ipc_key_event(&mut dedup, keysym::RETURN, true, keysym::CONTROL_MASK, None),
            Some(Event::ConfirmNewInstance)
        ));
        assert!(overlay_key_event(&OverlayEvent::ConfirmNewInstance, &mut dedup).is_none());
        assert!(matches!(
            overlay_key_event(&OverlayEvent::Dismiss, &mut dedup),
            Some(Event::Dismiss)
        ));
    }

    /// The overlay and IPC report one cycle end, even through different
    /// modifier keys: the first report commits, the second is a duplicate.
    #[test]
    fn one_cycle_end_from_both_sources_counts_once() {
        let mut dedup = KeyDeduplicator::new();
        assert!(matches!(
            overlay_key_event(&OverlayEvent::ModifierReleased, &mut dedup),
            Some(Event::ModifierReleased)
        ));
        assert!(
            ipc_key_event(&mut dedup, keysym::SUPER_L, false, keysym::SUPER_MASK, None).is_none()
        );
    }

    /// Releasing one cycle modifier while another is held does not end the
    /// cycle; releasing the last one does.
    #[test]
    fn only_the_last_cycle_modifier_released_ends_the_cycle() {
        let mut dedup = KeyDeduplicator::new();
        let held = keysym::ALT_MASK | keysym::SUPER_MASK;
        assert!(ipc_key_event(&mut dedup, keysym::ALT_L, false, held, None).is_none());
        assert!(matches!(
            ipc_key_event(&mut dedup, keysym::SUPER_L, false, keysym::SUPER_MASK, None),
            Some(Event::ModifierReleased)
        ));
        assert!(
            ipc_key_event(&mut dedup, keysym::SHIFT_L, false, keysym::SHIFT_MASK, None).is_none(),
            "Shift holds no cycle"
        );
    }

    #[test]
    fn activations_map_to_their_controller_events() {
        assert!(matches!(
            overlay_activation(&EventKind::WmActivateOverlayLauncherBackward),
            Some((Event::ActivateLauncherBackward, _))
        ));
        assert!(overlay_activation(&EventKind::WmListWindows).is_none());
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
        let windows = crate::winlist::Windows::default();
        let mut refresh = crate::winlist::poll_compositor(
            || Err(core_types::Error::Platform("compositor gone".into())),
            &windows,
            &crate::winlist::Opened::default(),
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
