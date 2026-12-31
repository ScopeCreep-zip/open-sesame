//! Command executor — dumb switch, no decisions.
//!
//! [`Runtime`] owns the daemon's side-effect endpoints: the overlay thread,
//! the bus session, the compositor backend, the MRU store, and the
//! password buffer. [`Runtime::execute`] translates controller [`Command`]s
//! into effects on them; results the controller must see are fed back
//! through [`Runtime::handle`].

use crate::v1::controller::{Command, Event, LaunchRequest, Overlay, OverlayController};
use crate::v1::hints::KeyRegistry;
use crate::v1::mru::MruStore;
use crate::v1::search::{LaunchMatches, QueryError};
use crate::v1::surface::wayland::{OverlayCmd, OverlayEvent};
use crate::v1::winlist::{Opened, Refresh, Windows};
use dcbor::{TryClone, TryReserveError};
use sesame_bus::v1::carried::Refusal;
use sesame_bus::v1::dialler::{AskError, Dialler};
use sesame_config::v1::WmConfig;
use sesame_crypto::v1::SecureVec;
use sesame_layout::v1::Layout;
use sesame_types::v1::exact::identifier::{Identifier, Text};
use sesame_types::v1::{
    ForgetResult, ForgetTarget, LAUNCH_REPLY_TIMEOUT, LaunchChoice, LaunchExecuteRequest,
    LaunchFailure, LaunchFault, LaunchForget, LaunchOutcome, LaunchQuery, LaunchTarget,
    LaunchUnconfirmed, LauncherRequest, REPLY_TIMEOUT, Reply, SecurityLevel, TrustProfileName,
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
pub type Backend = Option<Arc<dyn sesame_platform_linux_bus::v1::compositor::CompositorBackend>>;

/// A result that is awaited beside the event loop (a launch's outcome, a
/// search's matches, an unlock's status, the default applications), if
/// one is: the event loop polls it beside its other sources, so keys,
/// requests and reloads are served while it is awaited.
pub struct Pending<T = Event> {
    result: Option<std::pin::Pin<Box<dyn Future<Output = T> + Send>>>,
}

impl<T> Default for Pending<T> {
    fn default() -> Self {
        Self { result: None }
    }
}

impl<T> Pending<T> {
    /// The awaited result, once; never when nothing is awaited.
    pub async fn next(&mut self) -> T {
        let value = match self.result.as_mut() {
            Some(result) => result.await,
            None => std::future::pending().await,
        };
        self.result = None;
        value
    }

    /// Await `result` in place of whatever was awaited.
    pub fn set(&mut self, result: impl Future<Output = T> + Send + 'static) {
        self.result = Some(Box::pin(result));
    }

    /// Stop awaiting the result. A launch stays with the launcher, which
    /// carries it out; an unlock's asks are let go of.
    pub fn discard(&mut self) {
        self.result = None;
    }
}

/// The daemon's side-effect endpoints and the controller they serve.
pub struct Runtime {
    pub owner: Arc<sesame_types::v1::exact::driver::Governance>,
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
    /// A handle of the daemon's session with the hub.
    pub client: Dialler,
    /// The live configuration (default profile for launches).
    pub config_state: sesame_daemon::v1::ConfigApplicationState,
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
    /// resolves to, as the launcher last reported it (`LaunchDefaultApps`);
    /// the controller sees `wm_config` with its bindings completed from it
    /// and the dynamic keys of `keys` added.
    pub resolved: sesame_types::v1::ResolvedApps,
    /// The inline-unlock password, in protected memory while one is
    /// entered and unallocated otherwise (`Runtime::password_char`); it
    /// never leaves this thread.
    pub password_buffer: SecureVec,
    /// The launch whose outcome is awaited.
    pub launch_pending: Pending,
    /// The search's launch query whose matches are awaited: one at a time,
    /// a new query replacing the one before.
    pub search_pending: Pending,
    /// The unlock whose status is awaited: the factors submitted, the
    /// keyring's prompt included, while keys and requests are served.
    pub unlock_pending: Pending,
    /// The launcher's resolution of the default applications, asked at a
    /// fresh activation and applied when it arrives (`None`: not
    /// answered; the previous resolution stands).
    pub defaults_pending: Pending<Option<sesame_types::v1::ResolvedApps>>,
}

impl Runtime {
    /// Feed `event` to the controller and execute the commands it returns.
    pub async fn handle(&mut self, event: Event) {
        let config = self.controller_config().await;
        let commands = {
            let windows = self.windows.lock().await;
            self.controller.handle(event, &windows, &config)
        };
        if self.controller.is_idle() {
            self.launch_pending.discard();
            self.search_pending.discard();
            self.unlock_pending.discard();
        }
        self.execute(commands).await;
    }

    /// The configuration the controller sees: the default profile's
    /// window-manager settings, its bindings completed from what the
    /// launcher resolved, and the dynamic keys of the open apps. The one
    /// source of the picker's keys, and of `WmHints`.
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
                    Err(sesame_types::v1::Error::Platform(format!(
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

    /// Take `ch` into the password buffer and show the prompt. The buffer
    /// is allocated at the first character of an entry and moves out with
    /// the password it holds (`submit_password_unlock`), so the daemon
    /// holds protected memory for a password only while one is entered.
    ///
    /// Protected memory that has no room for the buffer, and a character
    /// past the buffer's end, are each refused: the prompt says so and
    /// keeps what was typed.
    fn password_char(&mut self, ch: char) {
        if self.password_buffer.capacity() == 0 {
            match SecureVec::try_for_password() {
                Ok(buffer) => self.password_buffer = buffer,
                Err(error) => {
                    tracing::error!(audit = "unlock-flow", event_type = "password-buffer-refused", %error, "no protected memory for the password");
                    self.show_password_prompt(Some(format!(
                        "No protected memory for the password: {error}"
                    )));
                    return;
                }
            }
        }
        let refused = self.password_buffer.push_char(ch).err();
        self.show_password_prompt(refused.map(|full| full.to_string()));
    }

    /// Execute controller commands in order. A command's failure is logged
    /// where it occurs and reaches the controller as an event where the
    /// controller acts on it (a launch's outcome, an unlock's status).
    pub async fn execute(&mut self, commands: Vec<Command>) {
        for cmd in commands {
            self.run(cmd).await;
        }
    }

    /// Execute one controller command.
    async fn run(&mut self, cmd: Command) {
        match cmd {
            Command::ShowBorder => self.overlay(OverlayCmd::ShowBorder),
            Command::ShowPicker(view) => self.overlay(OverlayCmd::ShowPicker(view)),
            Command::SearchLaunches {
                serial,
                query,
                max_results,
                window_app_ids,
            } => self.search_launches(serial, query, max_results, window_app_ids),
            Command::RecordChoice { app_id, query } => self.record_choice(app_id, query),
            Command::ForgetChoice { name, query } => self.forget_choice(name, query).await,
            Command::HideAndSync => self.hide_and_sync().await,
            Command::Hide => self.overlay(OverlayCmd::Hide),
            Command::ActivateWindow { window } => {
                self.activate_window(&window).await;
            }
            Command::LaunchApp(request) => self.launch_app(request).await,
            Command::ShowLaunching(view) => self.overlay(OverlayCmd::ShowLaunching(view)),
            Command::ShowLaunchError { message } => {
                self.overlay(OverlayCmd::ShowLaunchError { message });
            }
            Command::Announce(overlay) => {
                let event = match overlay {
                    Overlay::Shown => sesame_types::v1::Event::WmOverlayShown,
                    Overlay::Dismissed => sesame_types::v1::Event::WmOverlayDismissed,
                };
                sesame_daemon::v1::tell(&self.client, &event, SecurityLevel::Internal).await;
            }
            Command::ResolveUnlock { profile } => self.resolve_unlock(profile),
            Command::ShowPasswordPrompt { profile } => self.show_new_password_prompt(&profile),
            Command::PasswordChar(ch) => self.password_char(ch),
            Command::PasswordBackspace => {
                self.password_buffer.pop_char();
                self.show_password_prompt(None);
            }
            Command::SubmitPasswordUnlock { profile } => self.submit_password_unlock(profile),
            Command::ClearPasswordBuffer => {
                // Dropped, which zeroizes it and lets go of its memory.
                self.password_buffer = SecureVec::new();
                tracing::info!(
                    audit = "unlock-flow",
                    event_type = "password-buffer-cleared",
                    "password buffer zeroized and released"
                );
            }
            Command::ActivateProfiles { profiles } => self.activate_profiles(profiles),
            Command::ShowUnlockError { message } => {
                tracing::warn!(audit = "unlock-flow", event_type = "unlock-error", %message, "unlock error displayed to user");
                self.show_password_prompt(Some(message));
            }
        }
    }

    /// Hide the overlay and wait (bounded by [`UNMAP_TIMEOUT`]) until its
    /// surface is unmapped, so the window activated next receives focus
    /// from an overlay already gone.
    async fn hide_and_sync(&mut self) {
        if self.overlay_cmd_tx.send(OverlayCmd::HideAndSync).is_err() {
            tracing::error!("overlay thread has exited unexpectedly");
            return;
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
            tracing::error!(timeout = ?UNMAP_TIMEOUT, "the overlay thread did not report its surface unmapped");
            // Queued for when a stuck overlay thread resumes.
            self.overlay(OverlayCmd::Hide);
        }
    }

    /// Begin launching `request`; its outcome reaches the controller
    /// through [`Pending::next`]. The activation token is requested while
    /// the overlay still holds the keyboard (`surface::wayland::activation`);
    /// the "Launching…" card stays shown while the outcome is awaited.
    async fn launch_app(&mut self, request: LaunchRequest) {
        tracing::info!(
            tags = request.tags.len(),
            arguments = request.launch_args.len(),
            "launch-or-focus: launching app"
        );
        let token = self.activation_token().await;
        let client = self.client.clone();
        let profile = self.default_profile();
        self.launch_pending.set(async move {
            let outcome = launch(&client, &request, profile, token).await;
            Event::LaunchResult { request, outcome }
        });
    }

    /// The configured default profile: the profile launches run, and
    /// searches rank and record, under. Failure must not select a different profile.
    fn default_profile(&self) -> Result<TrustProfileName, LaunchFault> {
        let snapshot = self
            .config_state
            .snapshot()
            .map_err(|_| LaunchFault::Configuration)?;
        snapshot
            .config
            .global
            .default_profile
            .try_clone()
            .map_err(|_| LaunchFault::Storage)
    }

    /// Ask the launcher for up to `max_results` launches matching `query`,
    /// ranked by the configured default profile's usage, and the standing
    /// of the application of each of `window_app_ids`; the answer reaches
    /// the controller as `Event::LaunchMatches` with `serial` through
    /// [`Pending::next`], replacing any query still awaited. A query the
    /// launcher does not answer, refuses, or cannot be asked is `None`.
    fn search_launches(
        &mut self,
        serial: u64,
        query: String,
        max_results: u32,
        window_app_ids: Vec<Identifier>,
    ) {
        let client = self.client.clone();
        let profile = self.default_profile();
        self.search_pending.set(async move {
            let Ok(profile) = profile else {
                return Event::LaunchMatches {
                    serial,
                    matches: None,
                };
            };
            let request = LauncherRequest::LaunchQuery(LaunchQuery {
                query: query.into(),
                max_results,
                profile: Some(profile),
                window_app_ids,
            })
            .into();
            let matches = match client
                .ask(&request, SecurityLevel::Internal, REPLY_TIMEOUT)
                .await
            {
                Ok(reply) => match LaunchMatches::try_from(&*reply) {
                    Ok(matches) => Some(matches),
                    Err(QueryError::WrongReply) => {
                        tracing::warn!("invalid launcher answer to LaunchQuery");
                        None
                    }
                    Err(QueryError::Storage(error)) => {
                        tracing::warn!(%error, "local storage unavailable for launch matches");
                        None
                    }
                },
                Err(error) => {
                    tracing::warn!(%error, "search launches unavailable");
                    None
                }
            };
            Event::LaunchMatches { serial, matches }
        });
    }

    /// Tell the launcher that the window of `app_id` was chosen from a
    /// search for `query` (`LaunchChoice`), under the configured default
    /// profile. The record is advisory: it runs as a task of its own, and
    /// a failure is logged.
    fn record_choice(&self, app_id: Identifier, query: String) {
        let client = self.client.clone();
        let Ok(profile) = self.default_profile() else {
            tracing::warn!("window choice profile unavailable");
            return;
        };
        tokio::spawn(async move {
            let request = LauncherRequest::LaunchChoice(LaunchChoice {
                app_id,
                query: query.into(),
                profile: Some(profile),
            })
            .into();
            match client
                .ask(&request, SecurityLevel::Internal, REPLY_TIMEOUT)
                .await
            {
                Ok(reply) => match &*reply {
                    Reply::LaunchChoice { recorded } => {
                        tracing::info!(recorded, "window choice sent");
                    }
                    other => tracing::warn!(
                        reply = other.name(),
                        "the launcher answered LaunchChoice with another reply"
                    ),
                },
                Err(error) => tracing::warn!(%error, "window choice not recorded"),
            }
        });
    }

    /// Ask the launcher to forget the choices of the application `name`
    /// for `query` (`LaunchForget`) under the configured default profile,
    /// waiting for the answer, so the query asked next is ranked without
    /// them. The outcome is logged, counts only.
    async fn forget_choice(&self, name: Identifier, query: String) {
        let Ok(profile) = self.default_profile() else {
            tracing::warn!("choice deletion profile unavailable");
            return;
        };
        let request = LauncherRequest::LaunchForget(LaunchForget {
            profile: Some(profile),
            target: ForgetTarget::App {
                name,
                query: Some(query.into()),
            },
        })
        .into();
        match self
            .client
            .ask(&request, SecurityLevel::Internal, REPLY_TIMEOUT)
            .await
        {
            Ok(reply) => match &*reply {
                Reply::LaunchForget { forgotten, .. } => match forgotten {
                    ForgetResult::Forgotten(count) => tracing::info!(count, "choice forgotten"),
                    ForgetResult::Unconfirmed => tracing::warn!("choice deletion unconfirmed"),
                    ForgetResult::InvalidProfile
                    | ForgetResult::Unresolved
                    | ForgetResult::Unavailable => {
                        tracing::warn!(reason = ?forgotten, "choice not forgotten");
                    }
                },
                other => tracing::warn!(
                    reply = other.name(),
                    "the launcher answered LaunchForget with another reply"
                ),
            },
            Err(error) => tracing::warn!(%error, "choice deletion unconfirmed"),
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

    /// Show an empty password prompt for `profile`.
    fn show_new_password_prompt(&self, profile: &TrustProfileName) {
        tracing::info!(audit = "unlock-flow", event_type = "password-prompt-shown", %profile, "showing password prompt for vault unlock");
        self.overlay(OverlayCmd::ShowUnlockPrompt {
            profile: profile.to_string(),
            password_len: 0,
            error: None,
        });
    }

    /// Show unlock progress `message` (it names the profile).
    pub(crate) fn show_unlock_progress(&self, message: String) {
        self.overlay(OverlayCmd::ShowUnlockProgress { message });
    }
}

/// What the launcher is asked for `request`, which stays the controller's to
/// match the outcome with.
fn execution(
    request: &LaunchRequest,
    profile: TrustProfileName,
    activation_token: Option<String>,
) -> Result<LaunchExecuteRequest, TryReserveError> {
    Ok(LaunchExecuteRequest {
        target: LaunchTarget::Entry {
            id: request.command.try_clone()?,
        },
        profile: Some(profile),
        tags: request.tags.try_clone()?,
        launch_args: request.launch_args.try_clone()?,
        uris: Vec::new(),
        activation_token: activation_token.map(Text::from),
        // The query of a search's launch; `None` for a key's.
        query: request.query.try_clone()?.map(Text::from),
    })
}

/// Ask the launcher, on `client`'s session, to launch `request` under
/// `profile`, its first window presented with `activation_token`, within
/// [`LAUNCH_REPLY_TIMEOUT`]. Without a `profile`, or the storage of the
/// request, nothing is sent: `Failed`. An outcome read and not kept for want
/// of storage is unconfirmed, as an answer that cannot be read is.
async fn launch(
    client: &Dialler,
    request: &LaunchRequest,
    profile: Result<TrustProfileName, LaunchFault>,
    activation_token: Option<String>,
) -> LaunchOutcome {
    let profile = match profile {
        Ok(profile) => profile,
        Err(reason) => return LaunchOutcome::NotLaunched(LaunchFailure::Failed(reason)),
    };
    let Ok(execution) = execution(request, profile, activation_token) else {
        return LaunchOutcome::NotLaunched(LaunchFailure::Failed(LaunchFault::Storage));
    };
    let ask = LauncherRequest::LaunchExecute(execution).into();
    let unread = LaunchOutcome::NotLaunched(LaunchFailure::Unconfirmed(
        LaunchUnconfirmed::UnexpectedReply,
    ));
    match client
        .ask(&ask, SecurityLevel::Internal, LAUNCH_REPLY_TIMEOUT)
        .await
    {
        Ok(reply) => match &*reply {
            Reply::LaunchExecute { outcome } => outcome.try_clone().unwrap_or(unread),
            _ => unread,
        },
        Err(error) => LaunchOutcome::NotLaunched(launch_failure(&error)),
    }
}

/// What an ask of a launch that read no answer says of the launch: `Failed`
/// when the request was not carried out (not sent, refused, not carried by
/// a session); `Unconfirmed` when it may have been delivered and the
/// launcher may have started the application.
fn launch_failure(error: &AskError) -> LaunchFailure {
    match error {
        AskError::Wire(error) if !error.is_encoding() => {
            LaunchFailure::Unconfirmed(LaunchUnconfirmed::UnexpectedReply)
        }
        AskError::NotSent(_) | AskError::Wire(_) => LaunchFailure::Failed(LaunchFault::NotSent),
        AskError::Refused {
            refusal:
                Refusal::Malformed | Refusal::NotServed | Refusal::Unauthorized | Refusal::Failed,
            ..
        }
        | AskError::NotCarried { .. } => LaunchFailure::Failed(LaunchFault::Refused),
        AskError::Refused {
            refusal: Refusal::ServerAbsent,
            ..
        }
        | AskError::Unanswered
        | AskError::LetGo
        | AskError::SessionEnded(_) => LaunchFailure::Unconfirmed(LaunchUnconfirmed::Unanswered),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_launch_waiter_does_not_prevent_other_events_and_can_be_discarded() {
        let (reply, received) = tokio::sync::oneshot::channel::<Event>();
        let mut pending = Pending::default();
        pending.set(async move { received.await.expect("reply sender") });
        tokio::select! {
            _ = pending.next() => panic!("the launch has not answered"),
            () = std::future::ready(()) => {}
        }
        pending.discard();
        assert!(
            reply.send(Event::Dismiss).is_err(),
            "stale reply has no receiver"
        );
        pending.set(std::future::ready(Event::Dismiss));
        assert!(matches!(pending.next().await, Event::Dismiss));
        assert!(
            pending.result.is_none(),
            "a completion is delivered only once"
        );
    }

    /// A launch that was not carried out failed; one that may have reached
    /// the launcher is unconfirmed.
    #[test]
    fn a_launch_without_an_answer_is_failed_only_where_it_was_not_carried_out() {
        use sesame_bus::v1::wire::WireError;
        use sesame_types::v1::exact;
        let request = WireError::Encode {
            what: "request",
            cause: exact::EncodeError::TooLarge,
        };
        assert_eq!(
            launch_failure(&request.into()),
            LaunchFailure::Failed(LaunchFault::NotSent)
        );
        for cause in [
            exact::DecodeError::Malformed,
            exact::DecodeError::LocalResource,
        ] {
            let reply = WireError::Decode {
                what: "reply",
                len: 1,
                cause,
            };
            assert_eq!(
                launch_failure(&reply.into()),
                LaunchFailure::Unconfirmed(LaunchUnconfirmed::UnexpectedReply)
            );
        }
        let refused = |refusal| AskError::Refused {
            refusal,
            detail: "private-marker".into(),
        };
        for error in [
            refused(Refusal::Unauthorized),
            refused(Refusal::Failed),
            refused(Refusal::NotServed),
            refused(Refusal::Malformed),
        ] {
            assert_eq!(
                launch_failure(&error),
                LaunchFailure::Failed(LaunchFault::Refused)
            );
        }
        for error in [
            refused(Refusal::ServerAbsent),
            AskError::Unanswered,
            AskError::LetGo,
            AskError::SessionEnded(None),
        ] {
            assert_eq!(
                launch_failure(&error),
                LaunchFailure::Unconfirmed(LaunchUnconfirmed::Unanswered)
            );
        }
    }
}
