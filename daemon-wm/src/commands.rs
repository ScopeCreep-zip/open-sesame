//! Command executor — dumb switch, no decisions.
//!
//! [`Runtime`] owns the daemon's side-effect endpoints: the overlay thread,
//! the bus client, the compositor backend, the MRU store, and the password
//! buffer. [`Runtime::execute`] translates controller [`Command`]s into
//! effects on them; results the controller must see are fed back through
//! [`Runtime::handle`].

use crate::controller::{Command, Event, LaunchRequest, OverlayController};
use crate::hints::KeyRegistry;
use crate::ipc_keys::KeyDeduplicator;
use crate::mru::MruStore;
use crate::surface::wayland::{OverlayCmd, OverlayEvent};
use crate::winlist::{Opened, Refresh, Windows};
use anyhow::Context;
use core_config::WmConfig;
use core_crypto::SecureVec;
use core_ipc::BusClient;
use core_layout::Layout;
use core_types::{
    EventKind, LaunchExecuteRequest, LaunchFailure, LaunchOutcome, LaunchTarget, SecurityLevel,
    Window,
};
use std::sync::Arc;

/// Longest wait for the overlay to unmap before a window is activated.
const UNMAP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How long the compositor may take to issue a launch's activation token;
/// past it the launch goes ahead without one.
const TOKEN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// The compositor backend, when one was detected.
#[cfg(target_os = "linux")]
pub type Backend = Option<Arc<dyn platform_linux::compositor::CompositorBackend>>;

/// How long daemon-launcher may take to answer a search's launch query;
/// past it the search shows no launch for the query.
const SEARCH_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// A reply of daemon-launcher that is awaited (a launch's outcome, a
/// search's matches), if one is: the event loop polls it beside its other
/// sources, so keys, bus messages and reloads are served while
/// daemon-launcher answers.
#[derive(Default)]
pub struct Pending {
    result: Option<std::pin::Pin<Box<dyn Future<Output = Event> + Send>>>,
}

impl Pending {
    /// The awaited reply as a controller event, once; never when no reply
    /// is awaited.
    pub async fn next(&mut self) -> Event {
        let event = match self.result.as_mut() {
            Some(result) => result.await,
            None => std::future::pending().await,
        };
        self.result = None;
        event
    }

    /// Stop awaiting the reply. A launch stays with daemon-launcher, which
    /// carries it out.
    pub fn discard(&mut self) {
        self.result = None;
    }
}

/// The daemon's side-effect endpoints and the controller they serve.
pub struct Runtime {
    /// Vault salts and enrollments for inline unlock.
    pub layout: Layout,
    /// The MRU stack the window list is ordered by; the compositor's
    /// activation reports write it (`winlist::record_activations`).
    pub mru: MruStore,
    /// Commands to the overlay render thread.
    pub overlay_cmd_tx: std::sync::mpsc::Sender<OverlayCmd>,
    /// Keyboard and surface events from the overlay render thread.
    pub overlay_event_rx: tokio::sync::mpsc::Receiver<OverlayEvent>,
    #[cfg(target_os = "linux")]
    pub backend: Backend,
    pub client: BusClient,
    /// The live configuration (default profile for launches).
    pub config_state: core_daemon::ConfigApplicationState,
    pub controller: OverlayController,
    /// The compositor's window list.
    pub windows: Windows,
    /// The open apps in the order each was first seen open.
    pub opened: Opened,
    /// The dynamic hint keys of the open apps no static binding covers.
    pub keys: KeyRegistry,
    /// On-demand refresh of `windows`; `None` without a compositor
    /// backend.
    pub refresh: Option<Refresh>,
    /// The default profile's window-manager settings.
    pub wm_config: WmConfig,
    /// The application each desktop role, and each binding's launch name,
    /// resolves to, as daemon-launcher last reported it
    /// (`LaunchDefaultApps`); the controller sees `wm_config` with its
    /// bindings completed from it and the dynamic keys of `keys` added.
    pub resolved: core_types::ResolvedApps,
    /// Key events already handled from the overlay or IPC.
    pub dedup: KeyDeduplicator,
    /// Whether keyboard input arrived over IPC this activation cycle.
    pub ipc_keyboard_confirmed: bool,
    /// The inline-unlock password, mlock'd; never leaves this thread.
    pub password_buffer: SecureVec,
    /// The launch whose outcome is awaited.
    pub launch_pending: Pending,
    /// The search's launch query whose matches are awaited: one at a time,
    /// a new query replacing the one before.
    pub search_pending: Pending,
}

impl Runtime {
    /// Feed `event` to the controller and execute the commands it returns.
    ///
    /// # Errors
    ///
    /// The [`execute`](Self::execute) errors.
    pub async fn handle(&mut self, event: Event) -> anyhow::Result<()> {
        let config = self.controller_config().await;
        let commands = {
            let windows = self.windows.lock().await;
            self.controller.handle(event, &windows, &config)
        };
        if self.controller.is_idle() {
            self.launch_pending.discard();
            self.search_pending.discard();
        }
        self.execute(commands).await
    }

    /// The configuration the controller sees: the default profile's
    /// window-manager settings, its bindings completed from what
    /// daemon-launcher resolved, and the dynamic keys of the open apps. The
    /// one source of the picker's keys, and of `WmHints`.
    pub async fn controller_config(&mut self) -> WmConfig {
        let mut config = self.wm_config.with_resolved(&self.resolved);
        let opened = self.opened.lock().await.apps().to_vec();
        config.key_bindings = self
            .keys
            .bindings(&opened, &config.key_bindings, &config.hint_keys);
        config
    }

    /// Send `cmd` to the overlay thread; a thread that has exited is
    /// logged (the main loop respawns it when its event channel closes).
    pub fn overlay(&self, cmd: OverlayCmd) {
        if self.overlay_cmd_tx.send(cmd).is_err() {
            tracing::error!("overlay thread has exited unexpectedly");
        }
    }

    /// Ask daemon-input to forward keyboard events to this daemon.
    ///
    /// # Errors
    ///
    /// The bus outbound channel is closed.
    pub async fn request_grab(&self) -> anyhow::Result<()> {
        self.client
            .publish(
                EventKind::InputGrabRequest {
                    requester: self.client.daemon_id(),
                },
                SecurityLevel::Internal,
            )
            .await
            .context("InputGrabRequest publish failed")
    }

    /// Ask daemon-input to stop forwarding keyboard events.
    ///
    /// # Errors
    ///
    /// The bus outbound channel is closed: the keyboard stays grabbed, so
    /// the caller exits for a systemd restart.
    pub async fn release_grab(&self) -> anyhow::Result<()> {
        self.client
            .publish(
                EventKind::InputGrabRelease {
                    requester: self.client.daemon_id(),
                },
                SecurityLevel::Internal,
            )
            .await
            .context("InputGrabRelease publish failed: keyboard grab not released")
    }

    /// Focus `window` through the compositor. Returns whether the request
    /// was delivered; without a compositor backend no window can be
    /// activated. The compositor reports the activation it makes, which
    /// records the window as most recently used.
    ///
    /// The request takes the backend's registry lock and flushes its
    /// connection, so it runs on the blocking pool, not the event loop's
    /// thread.
    pub async fn activate_window(&self, window: &Window) -> bool {
        #[cfg(target_os = "linux")]
        let Some(backend) = &self.backend else {
            tracing::warn!(target = %window.id, "no compositor backend: window not activated");
            return false;
        };
        #[cfg(target_os = "linux")]
        {
            let backend = Arc::clone(backend);
            let id = window.id;
            let result = tokio::task::spawn_blocking(move || backend.activate_window(&id))
                .await
                .unwrap_or_else(|e| {
                    Err(core_types::Error::Platform(format!(
                        "activation task failed: {e}"
                    )))
                });
            if let Err(e) = result {
                tracing::warn!(error = %e, target = %window.id, "compositor activate_window failed");
                return false;
            }
        }
        tracing::info!(target = %window.id, app_id = %window.app_id, "window activated");
        true
    }

    /// The profile name the unlock overlay shows.
    fn unlock_label(&self) -> String {
        self.controller
            .current_unlock_profile()
            .map_or_else(|| "vault".into(), ToString::to_string)
    }

    /// Show the password prompt with the current buffer length.
    fn show_password_prompt(&self, error: Option<String>) {
        self.overlay(OverlayCmd::ShowUnlockPrompt {
            profile: self.unlock_label(),
            password_len: self.password_buffer.char_count(),
            error,
        });
    }

    /// Execute controller commands in order.
    ///
    /// # Errors
    ///
    /// A control message (keyboard grab request or release, controller
    /// event) that cannot be published: the bus outbound channel is closed,
    /// and a dropped grab release would leave the keyboard grabbed. The
    /// caller exits for a systemd restart, as on bus disconnect.
    pub async fn execute(&mut self, commands: Vec<Command>) -> anyhow::Result<()> {
        for cmd in commands {
            self.run(cmd).await?;
        }
        Ok(())
    }

    /// Execute one controller command.
    async fn run(&mut self, cmd: Command) -> anyhow::Result<()> {
        match cmd {
            Command::ShowBorder {
                zero_window_launcher,
            } => self.show_border(zero_window_launcher).await?,
            Command::ShowPicker(view) => self.overlay(OverlayCmd::ShowPicker(view)),
            Command::SearchLaunches {
                serial,
                query,
                max_results,
                window_app_ids,
            } => self.search_launches(serial, query, max_results, window_app_ids),
            Command::RecordChoice { app_id, query } => self.record_choice(app_id, query),
            Command::ForgetChoice { name, query } => self.forget_choice(name, query).await,
            Command::HideAndSync => self.hide_and_sync().await?,
            Command::Hide => {
                self.release_grab().await?;
                self.overlay(OverlayCmd::Hide);
            }
            Command::ActivateWindow { window } => {
                self.activate_window(&window).await;
            }
            Command::LaunchApp(request) => self.launch_app(request).await?,
            Command::ResetGrace => self.overlay(OverlayCmd::ResetGrace),
            Command::ShowLaunching(view) => self.overlay(OverlayCmd::ShowLaunching(view)),
            Command::ShowLaunchError { message } => {
                self.overlay(OverlayCmd::ShowLaunchError { message });
            }
            Command::Publish(event, level) => {
                self.client
                    .publish(event, level)
                    .await
                    .context("controller event publish failed")?;
            }
            Command::ResolveUnlock { profile } => self.resolve_unlock(profile).await?,
            Command::ShowPasswordPrompt { profile } => {
                self.show_new_password_prompt(&profile).await?;
            }
            Command::PasswordChar(ch) => {
                self.password_buffer.push_char(ch);
                self.show_password_prompt(None);
            }
            Command::PasswordBackspace => {
                self.password_buffer.pop_char();
                self.show_password_prompt(None);
            }
            Command::SubmitPasswordUnlock { profile } => {
                self.submit_password_unlock(profile).await?;
            }
            Command::ClearPasswordBuffer => {
                self.password_buffer.clear();
                tracing::info!(
                    audit = "unlock-flow",
                    event_type = "password-buffer-cleared",
                    "password buffer cleared and zeroized"
                );
            }
            Command::ActivateProfiles { profiles } => self.activate_profiles(&profiles).await,
            Command::ShowUnlockError { message } => {
                tracing::warn!(audit = "unlock-flow", event_type = "unlock-error", %message, "unlock error displayed to user");
                self.show_password_prompt(Some(message));
            }
        }
        Ok(())
    }

    /// Show the armed overlay and take the keyboard from daemon-input. A
    /// launcher with no windows confirms IPC keyboard input at once: the
    /// compositor grants no focus without a toplevel.
    async fn show_border(&mut self, zero_window_launcher: bool) -> anyhow::Result<()> {
        self.ipc_keyboard_confirmed = zero_window_launcher;
        self.overlay(OverlayCmd::ShowBorder);
        if zero_window_launcher {
            self.overlay(OverlayCmd::ConfirmKeyboardInput);
        }
        self.request_grab().await
    }

    /// Release the keyboard, then hide the overlay and wait (bounded by
    /// [`UNMAP_TIMEOUT`]) until its surface is unmapped, so the window
    /// activated next receives focus from an overlay already gone.
    async fn hide_and_sync(&mut self) -> anyhow::Result<()> {
        // Release the grab BEFORE hiding: daemon-input stops forwarding.
        self.release_grab().await?;
        if self.overlay_cmd_tx.send(OverlayCmd::HideAndSync).is_err() {
            tracing::error!("overlay thread has exited unexpectedly");
            return Ok(());
        }
        // A dead overlay thread closes the channel, ending the wait.
        let unmapped = tokio::time::timeout(UNMAP_TIMEOUT, async {
            while let Some(event) = self.overlay_event_rx.recv().await {
                if matches!(event, OverlayEvent::SurfaceUnmapped) {
                    return;
                }
            }
        });
        if unmapped.await.is_err() {
            tracing::error!("timed out waiting for SurfaceUnmapped from overlay thread");
            // Queued for when a stuck overlay thread resumes.
            self.overlay(OverlayCmd::Hide);
        }
        Ok(())
    }

    /// Begin launching `request`; its outcome reaches the controller
    /// through [`Pending::next`]. The activation token is requested
    /// first, while the overlay still holds the keyboard
    /// (`surface::wayland::activation`); key forwarding stops next; the
    /// "Launching…" toast stays visible while the outcome is awaited.
    async fn launch_app(&mut self, request: LaunchRequest) -> anyhow::Result<()> {
        tracing::info!(command = %request.command, tags = ?request.tags, launch_args = ?request.launch_args, "launch-or-focus: launching app");
        let token = self.activation_token().await;
        self.release_grab().await?;
        let client = self.client.request_handle();
        let profile = self
            .config_state
            .snapshot()
            .map(|snapshot| snapshot.config.global.default_profile.clone())
            .map_err(|error| format!("configuration state unavailable: {error}"));
        self.launch_pending.result = Some(Box::pin(async move {
            let outcome = Self::launch(&client, &request, profile, token).await;
            Event::LaunchResult { request, outcome }
        }));
        Ok(())
    }

    /// The configured default profile: the profile launches run, and
    /// searches rank and record, under. `None` while the configuration
    /// state is unavailable.
    fn default_profile(&self) -> Option<core_types::TrustProfileName> {
        self.config_state
            .snapshot()
            .ok()
            .map(|snapshot| snapshot.config.global.default_profile.clone())
    }

    /// Ask daemon-launcher for up to `max_results` launches matching
    /// `query`, ranked by the configured default profile's usage, and the
    /// standing of the application of each of `window_app_ids`; the answer
    /// reaches the controller as `Event::LaunchMatches` with `serial`
    /// through [`Pending::next`], replacing any query still awaited. No
    /// answer within [`SEARCH_REPLY_TIMEOUT`] is `None`.
    fn search_launches(
        &mut self,
        serial: u64,
        query: String,
        max_results: u32,
        window_app_ids: Vec<String>,
    ) {
        let client = self.client.request_handle();
        let profile = self.default_profile();
        self.search_pending.result = Some(Box::pin(async move {
            let reply = client
                .request(
                    EventKind::LaunchQuery {
                        query,
                        max_results,
                        profile,
                        window_app_ids,
                    },
                    SecurityLevel::Internal,
                    SEARCH_REPLY_TIMEOUT,
                )
                .await;
            let matches = match reply {
                Ok(msg) => match msg.payload {
                    EventKind::LaunchQueryResponse {
                        results,
                        matched,
                        total,
                        standings,
                    } => Some(crate::search::LaunchMatches {
                        results,
                        matched: usize::try_from(matched).unwrap_or(usize::MAX),
                        total: usize::try_from(total).unwrap_or(usize::MAX),
                        standings,
                    }),
                    other => {
                        tracing::warn!(answer = ?other, "unexpected answer to LaunchQuery");
                        None
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "search launches unavailable");
                    None
                }
            };
            Event::LaunchMatches { serial, matches }
        }));
    }

    /// Tell daemon-launcher that the window of `app_id` was chosen from a
    /// search for `query` (`LaunchChoice`), under the configured default
    /// profile. The record is advisory: it runs as a task of its own, a
    /// failure or no answer within [`SEARCH_REPLY_TIMEOUT`] is logged, and
    /// nothing waits for it.
    fn record_choice(&self, app_id: String, query: String) {
        let client = self.client.request_handle();
        let profile = self.default_profile();
        tokio::spawn(async move {
            let reply = client
                .request(
                    EventKind::LaunchChoice {
                        app_id: app_id.clone(),
                        query,
                        profile,
                    },
                    SecurityLevel::Internal,
                    SEARCH_REPLY_TIMEOUT,
                )
                .await;
            match reply.map(|msg| msg.payload) {
                Ok(EventKind::LaunchChoiceResponse { recorded }) => {
                    tracing::info!(%app_id, recorded, "window choice sent");
                }
                Ok(other) => tracing::warn!(answer = ?other, "unexpected answer to LaunchChoice"),
                Err(e) => tracing::warn!(%app_id, error = %e, "window choice not recorded"),
            }
        });
    }

    /// Ask daemon-launcher to forget the choices of the application `name`
    /// for `query` (`LaunchForget`) under the configured default profile,
    /// waiting for the answer, at most [`SEARCH_REPLY_TIMEOUT`], so the
    /// query asked next is ranked without them. The outcome is logged,
    /// counts only.
    async fn forget_choice(&self, name: String, query: String) {
        let reply = self
            .client
            .request(
                EventKind::LaunchForget {
                    profile: self.default_profile(),
                    target: core_types::ForgetTarget::App {
                        name,
                        query: Some(query),
                    },
                },
                SecurityLevel::Internal,
                SEARCH_REPLY_TIMEOUT,
            )
            .await;
        match reply.map(|msg| msg.payload) {
            Ok(EventKind::LaunchForgetResponse {
                forgotten: Ok(count),
                ..
            }) => tracing::info!(count, "choice forgotten"),
            Ok(EventKind::LaunchForgetResponse {
                forgotten: Err(reason),
                ..
            }) => tracing::warn!(%reason, "choice not forgotten"),
            Ok(other) => tracing::warn!(answer = ?other, "unexpected answer to LaunchForget"),
            Err(e) => tracing::warn!(error = %e, "choice not forgotten"),
        }
    }

    /// An activation token for the application being launched, from the
    /// overlay thread; `None` (logged) without one within [`TOKEN_TIMEOUT`].
    async fn activation_token(&self) -> Option<String> {
        let (reply, token) = tokio::sync::oneshot::channel();
        self.overlay(OverlayCmd::ActivationToken { reply });
        match tokio::time::timeout(TOKEN_TIMEOUT, token).await {
            Ok(Ok(token)) => {
                tracing::debug!(issued = token.is_some(), "activation token");
                token
            }
            // The overlay thread exited with the request unanswered.
            Ok(Err(_)) => None,
            Err(_) => {
                tracing::warn!(timeout = ?TOKEN_TIMEOUT, "no activation token issued in time: launching without one");
                None
            }
        }
    }

    /// Show an empty password prompt for `profile`, taking the keyboard
    /// back (the launch released it).
    async fn show_new_password_prompt(
        &mut self,
        profile: &core_types::TrustProfileName,
    ) -> anyhow::Result<()> {
        tracing::info!(audit = "unlock-flow", event_type = "password-prompt-shown", %profile, "showing password prompt for vault unlock");
        self.ipc_keyboard_confirmed = false;
        self.request_grab().await?;
        self.overlay(OverlayCmd::ShowUnlockPrompt {
            profile: profile.to_string(),
            password_len: 0,
            error: None,
        });
        Ok(())
    }

    /// Show unlock progress `message` (it names the profile).
    pub(crate) fn show_unlock_progress(&self, message: String) {
        self.overlay(OverlayCmd::ShowUnlockProgress { message });
    }

    /// Ask daemon-launcher to launch `request` under the configured default
    /// profile, its first window presented with `activation_token`. The
    /// wait is `core_types::LAUNCH_REPLY_TIMEOUT`, past the launcher's own
    /// deadline for deciding a launch. Without a `profile` nothing is sent:
    /// `Failed`. Any exchange that ends without the launcher's outcome is
    /// `Unconfirmed`: the request may have been delivered, and the
    /// launcher may have started the application.
    async fn launch(
        client: &core_ipc::RequestHandle,
        request: &LaunchRequest,
        profile: Result<core_types::TrustProfileName, String>,
        activation_token: Option<String>,
    ) -> LaunchOutcome {
        let unconfirmed =
            |reason: String| LaunchOutcome::NotLaunched(LaunchFailure::Unconfirmed(reason));
        let profile = match profile {
            Ok(profile) => profile,
            Err(reason) => return LaunchOutcome::NotLaunched(LaunchFailure::Failed(reason)),
        };
        let reply = client
            .request(
                EventKind::LaunchExecute {
                    request: LaunchExecuteRequest {
                        target: LaunchTarget::Entry {
                            id: request.command.clone(),
                        },
                        profile: Some(profile),
                        tags: request.tags.clone(),
                        launch_args: request.launch_args.clone(),
                        uris: Vec::new(),
                        activation_token,
                        // The query of a search's launch; `None` for a key's.
                        query: request.query.clone(),
                    },
                },
                SecurityLevel::Internal,
                core_types::LAUNCH_REPLY_TIMEOUT,
            )
            .await;
        match reply {
            Ok(msg) => match msg.payload {
                EventKind::LaunchExecuteResponse { outcome } => outcome,
                other => unconfirmed(format!(
                    "unexpected response from daemon-launcher: {other:?}"
                )),
            },
            Err(e @ core_types::Error::Timeout { .. }) => {
                unconfirmed(format!("daemon-launcher did not answer: {e}"))
            }
            Err(e) => unconfirmed(format!("launch exchange failed; delivery is unknown: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_launch_waiter_does_not_prevent_other_events_and_can_be_discarded() {
        let (reply, received) = tokio::sync::oneshot::channel::<Event>();
        let mut pending = Pending {
            result: Some(Box::pin(
                async move { received.await.expect("reply sender") },
            )),
        };
        tokio::select! {
            _ = pending.next() => panic!("the launch has not answered"),
            () = std::future::ready(()) => {}
        }
        pending.discard();
        assert!(
            reply.send(Event::Dismiss).is_err(),
            "stale reply has no receiver"
        );
        pending.result = Some(Box::pin(std::future::ready(Event::Dismiss)));
        assert!(matches!(pending.next().await, Event::Dismiss));
        assert!(
            pending.result.is_none(),
            "a completion is delivered only once"
        );
    }
}
