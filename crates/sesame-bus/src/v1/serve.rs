//! Which ends the hub admits, which requests each may ask, and which
//! events each may publish.
//!
//! A session is between the hub and one other end. A request an end asks
//! goes to the hub, which answers what is its own to answer and asks the
//! daemon that serves the rest. Which daemon that is, is the request's own
//! statement (`RequestRoute::server`), and each daemon is the types crate's
//! `Daemon`. What is stated here is the bus's policy over them: who is
//! admitted, who may ask, who may publish. It is decided on what a message
//! is (`RequestRoute`, `EventKind`), which the hub reads in the frame, so no
//! field of a message it only carries is constructed.
//!
//! An event reaches its subscribers through the hub too, which carries on
//! only what its publisher is the one to say.

use sesame_types::v1::{
    ClipboardOperation, ClipboardRequest, Daemon, DaemonId, DaemonOperation, EventKind, EventView,
    HubOperation, InputOperation, InputRequest, LauncherOperation, LauncherRequest, Principal,
    Request, RequestRoute, SecretsOperation, SecretsRequest, Serves, SnippetsOperation,
    SnippetsRequest, WindowManagerOperation, WindowManagerRequest,
};

use super::carried::Refusal;
use super::wire::{DecodeFailure, WireError};

/// A request rejected before delivery to a handler. A failure of this end's
/// own is told apart from what its peer sent.
#[derive(Debug, thiserror::Error)]
pub enum ReceiveError {
    InvalidClearance,
    InvalidEnvelope,
    /// This end had no storage or no time to read the request, protected
    /// pages for its secret among them.
    Unavailable(#[source] WireError),
    NotServed {
        name: &'static str,
    },
}

impl From<WireError> for ReceiveError {
    fn from(error: WireError) -> Self {
        match error.attribute_decode() {
            DecodeFailure::Invalid => Self::InvalidEnvelope,
            DecodeFailure::Unavailable(cause) => Self::Unavailable(cause),
        }
    }
}

impl std::fmt::Display for ReceiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.detail())
    }
}

impl ReceiveError {
    pub(super) const fn refusal(&self) -> Refusal {
        match self {
            Self::InvalidClearance | Self::InvalidEnvelope => Refusal::Malformed,
            Self::NotServed { .. } => Refusal::NotServed,
            Self::Unavailable(_) => Refusal::Failed,
        }
    }

    pub(super) const fn detail(&self) -> &'static str {
        match self {
            Self::InvalidClearance => "invalid clearance",
            Self::InvalidEnvelope => "invalid carried request",
            Self::Unavailable(_) => "request storage unavailable",
            Self::NotServed { name } => name,
        }
    }

    pub(super) fn report(&self, destination: Daemon) {
        let served = destination.name();
        match self {
            Self::Unavailable(cause) => {
                tracing::error!(error = %self, class = %cause.codec_class(), served, "a request not received");
            }
            Self::InvalidClearance | Self::InvalidEnvelope | Self::NotServed { .. } => {
                tracing::warn!(refusal = %self.refusal(), detail = self.detail(), served, "a request refused unserved");
            }
        }
    }
}

/// Hold a request to the daemon that serves `R`, before any field of it is
/// constructed: a request that reached another daemon acquires nothing there.
///
/// # Errors
/// [`ReceiveError::NotServed`] when another daemon serves it.
pub(super) fn addressed_to<R: Serves>(route: RequestRoute) -> Result<(), ReceiveError> {
    if route.server() == R::SERVER {
        Ok(())
    } else {
        Err(ReceiveError::NotServed { name: route.name() })
    }
}

/// A request a daemon other than the hub serves, which the hub can
/// therefore ask of it (`Hub::ask`). The hub's own requests are not: it
/// has nobody to ask them of.
pub trait AskedOfADaemon: Serves + Into<Request> {}

impl AskedOfADaemon for SecretsRequest {}
impl AskedOfADaemon for WindowManagerRequest {}
impl AskedOfADaemon for LauncherRequest {}
impl AskedOfADaemon for ClipboardRequest {}
impl AskedOfADaemon for InputRequest {}
impl AskedOfADaemon for SnippetsRequest {}

/// Who may ask a request through a session.
///
/// The hub's own asks of a daemon (`Hub::ask`, `Hub::ask_of_itself`) come
/// through no session and are not held to this: a request only the hub
/// asks admits nobody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Askers {
    /// The user ([`Principal::User`]).
    pub user: bool,
    /// The daemons that ask it of their own accord.
    pub daemons: &'static [Daemon],
}

impl Askers {
    /// The user's CLI and no daemon.
    const USER: Self = Self::user_and(&[]);
    /// The hub alone, which asks through no session.
    const HUB: Self = Self::only(&[]);

    const fn user_and(daemons: &'static [Daemon]) -> Self {
        Self {
            user: true,
            daemons,
        }
    }

    const fn only(daemons: &'static [Daemon]) -> Self {
        Self {
            user: false,
            daemons,
        }
    }

    /// Whether the end admitted as `principal` is one this allows.
    #[must_use]
    pub fn admits(self, principal: Principal) -> bool {
        match principal {
            Principal::User => self.user,
            Principal::Daemon(daemon) => self.daemons.contains(&daemon),
        }
    }
}

/// Who may ask the request of `route`. The hub refuses it from any other end
/// before it is served or carried anywhere, so a daemon's session is good for
/// what that daemon is for and nothing else: the clipboard daemon's does not
/// read a secret, whatever the secrets daemon's own policy would say.
///
/// A daemon is named for a request because it asks it:
///
/// - the launcher reads the secrets a launch injects, submits the
///   platform keyring factor it unwraps for the window manager, and has
///   the window manager show the overlay a portal shortcut activates;
/// - the window manager queries a vault's factors and submits the ones its
///   overlay collects, has the launcher submit the keyring's, activates the
///   profile it unlocked (the profile's identity read from the hub's
///   profile list), searches, records and forgets
///   choices, resolves default applications and launches what its overlay
///   selects;
/// - the clipboard daemon reads the hub's status for the active profiles.
#[must_use]
pub const fn askers(route: RequestRoute) -> Askers {
    match route {
        RequestRoute::Secrets(operation) => match operation {
            SecretsOperation::SecretGet => Askers::user_and(&[Daemon::Launcher]),
            SecretsOperation::FactorSubmit => Askers::user_and(&[Daemon::Wm, Daemon::Launcher]),
            SecretsOperation::VaultAuthQuery => Askers::user_and(&[Daemon::Wm]),
            SecretsOperation::SecretsState
            | SecretsOperation::TransitionExecute
            | SecretsOperation::TransitionExecutionLookup => Askers::HUB,
            SecretsOperation::SecretSet
            | SecretsOperation::SecretDelete
            | SecretsOperation::SecretList
            | SecretsOperation::Lock => Askers::USER,
        },
        RequestRoute::Hub(operation) => match operation {
            HubOperation::ProfileTransition
            | HubOperation::ProfileTransitionLookup
            | HubOperation::ProfileList => Askers::user_and(&[Daemon::Wm]),
            HubOperation::Status => Askers::user_and(&[Daemon::Clipboard]),
            HubOperation::ProfileReceiptLookup
            | HubOperation::SetDefaultProfile
            | HubOperation::KeyRotation => Askers::USER,
        },
        RequestRoute::WindowManager(operation) => match operation {
            WindowManagerOperation::WmListWindows
            | WindowManagerOperation::WmActivateWindow
            | WindowManagerOperation::WmHints => Askers::USER,
            WindowManagerOperation::WmActivateOverlay => Askers::user_and(&[Daemon::Launcher]),
        },
        RequestRoute::Launcher(operation) => match operation {
            LauncherOperation::LaunchQuery
            | LauncherOperation::LaunchForget
            | LauncherOperation::LaunchExecute => Askers::user_and(&[Daemon::Wm]),
            LauncherOperation::LaunchChoice
            | LauncherOperation::KeyringUnlock
            | LauncherOperation::LaunchDefaultApps => Askers::only(&[Daemon::Wm]),
            LauncherOperation::LaunchUsage => Askers::USER,
        },
        RequestRoute::Clipboard(operation) => match operation {
            ClipboardOperation::ClipboardHistory
            | ClipboardOperation::ClipboardClear
            | ClipboardOperation::ClipboardGet => Askers::USER,
        },
        RequestRoute::Input(operation) => match operation {
            InputOperation::InputLayersList | InputOperation::InputStatus => Askers::USER,
        },
        RequestRoute::Snippets(operation) => match operation {
            SnippetsOperation::SnippetList
            | SnippetsOperation::SnippetExpand
            | SnippetsOperation::SnippetAdd => Askers::USER,
        },
        RequestRoute::Daemon { request, .. } => match request {
            DaemonOperation::ConfigStatus => Askers::USER,
        },
    }
}

/// Who may publish an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publisher {
    /// One daemon and no other end.
    Only(Daemon),
    /// Any daemon, of itself: the daemon whose id the event states
    /// ([`subject`]). A subscriber that reads the id knows it is the
    /// publisher's own.
    Itself,
}

impl Publisher {
    /// Whether `daemon`, whose session's key gives it the id `sender`, may
    /// publish an event about `subject`. The user publishes nothing.
    #[must_use]
    pub fn admits(self, daemon: Daemon, sender: DaemonId, subject: Option<DaemonId>) -> bool {
        match self {
            Self::Only(only) => daemon == only,
            Self::Itself => subject == Some(sender),
        }
    }
}

/// The daemon an event is about, for one a daemon says of itself.
#[must_use]
pub fn subject(event: &EventView<'_, '_>) -> Option<DaemonId> {
    match event {
        EventView::DaemonStarted { daemon_id, .. }
        | EventView::DaemonStopped { daemon_id, .. }
        | EventView::ConfigReloaded { daemon_id, .. } => {
            Some(DaemonId::from_uuid(uuid::Uuid::from_bytes(**daemon_id)))
        }
        _ => None,
    }
}

/// Who may publish the event of `kind`. What the hub carries on from a
/// session is held to this: an event from any other end is refused, so a
/// subscriber that reads one knows whose statement it is.
#[must_use]
pub const fn publisher(kind: EventKind) -> Publisher {
    match kind {
        EventKind::WindowFocused
        | EventKind::WindowMoved
        | EventKind::WorkspaceSwitched
        | EventKind::LayoutChanged
        | EventKind::WmOverlayShown
        | EventKind::WmOverlayDismissed => Publisher::Only(Daemon::Wm),
        EventKind::ClipboardChanged
        | EventKind::ClipboardEntryExpired
        | EventKind::ClipboardScopeSealed => Publisher::Only(Daemon::Clipboard),
        EventKind::HotkeyFired | EventKind::LayerChanged | EventKind::MacroTriggered => {
            Publisher::Only(Daemon::Input)
        }
        EventKind::SecretResolved
        | EventKind::SecretExpired
        | EventKind::SsoSessionExpired
        | EventKind::VaultUnlocked
        | EventKind::VaultsLocked
        | EventKind::SecretOperationAudit => Publisher::Only(Daemon::Secrets),
        EventKind::AppLaunched | EventKind::QuerySubmitted => Publisher::Only(Daemon::Launcher),
        EventKind::DaemonStarted | EventKind::DaemonStopped | EventKind::ConfigReloaded => {
            Publisher::Itself
        }
        // The hub's own to say: profile state, key rotation, policy,
        // agents, namespaces, authorization, federation, posture.
        EventKind::ProfileActivationBegun
        | EventKind::ProfileActivated
        | EventKind::ProfileDeactivationBegun
        | EventKind::ProfileDeactivated
        | EventKind::ProfileActivationFailed
        | EventKind::ProfileDeactivationFailed
        | EventKind::DefaultProfileChanged
        | EventKind::ContextChanged
        | EventKind::KeyRotationPending
        | EventKind::KeyRotationComplete
        | EventKind::PolicyApplied
        | EventKind::AgentConnected
        | EventKind::AgentDisconnected
        | EventKind::InstallationCreated
        | EventKind::AuthorizationRequired
        | EventKind::AuthorizationGrant
        | EventKind::AuthorizationDenied
        | EventKind::AuthorizationTimeout
        | EventKind::DelegationRevoked
        | EventKind::HeartbeatRenewed
        | EventKind::FederationSessionEstablished
        | EventKind::FederationSessionTerminated
        | EventKind::PostureEvaluated => Publisher::Only(Daemon::Profile),
    }
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::exact::DecodeError;
    use sesame_types::v1::exact::driver::Governance;
    use sesame_types::v1::{Event, HubRequest};

    use super::*;
    use crate::v1::wire;

    /// One route of each family, and the daemon that serves it.
    const ROUTES: [(RequestRoute, Daemon); 7] = [
        (
            RequestRoute::Secrets(SecretsOperation::SecretsState),
            Daemon::Secrets,
        ),
        (RequestRoute::Hub(HubOperation::Status), Daemon::Profile),
        (
            RequestRoute::WindowManager(WindowManagerOperation::WmListWindows),
            Daemon::Wm,
        ),
        (
            RequestRoute::Launcher(LauncherOperation::LaunchUsage),
            Daemon::Launcher,
        ),
        (
            RequestRoute::Clipboard(ClipboardOperation::ClipboardClear),
            Daemon::Clipboard,
        ),
        (
            RequestRoute::Input(InputOperation::InputStatus),
            Daemon::Input,
        ),
        (
            RequestRoute::Snippets(SnippetsOperation::SnippetList),
            Daemon::Snippets,
        ),
    ];

    const fn status_of(daemon: Daemon) -> RequestRoute {
        RequestRoute::Daemon {
            daemon,
            request: DaemonOperation::ConfigStatus,
        }
    }

    #[test]
    fn a_principal_is_found_by_the_name_it_states_and_the_user_is_no_daemon() {
        for principal in Principal::ADMITTED {
            assert_eq!(Principal::named(principal.name()), Some(principal));
        }
        assert_eq!(Principal::named("somebody"), None);
        assert_eq!(
            Daemon::named(Principal::User.name()),
            None,
            "the user's name is no daemon's"
        );
    }

    #[test]
    fn the_hub_issues_a_key_to_every_daemon_but_itself_and_to_the_user() {
        for daemon in Daemon::ALL {
            assert_eq!(
                Principal::ADMITTED.contains(&Principal::Daemon(daemon)),
                daemon != Daemon::Profile,
                "{daemon}"
            );
        }
        assert!(Principal::ADMITTED.contains(&Principal::User));
    }

    #[test]
    fn a_principal_is_registered_at_its_daemons_level_and_the_user_at_the_highest() {
        for daemon in Daemon::ALL {
            assert_eq!(Principal::Daemon(daemon).clearance(), daemon.clearance());
        }
        assert_eq!(
            Principal::User.clearance(),
            sesame_types::v1::SecurityLevel::SecretsOnly
        );
    }

    #[test]
    fn every_request_has_exactly_one_receiver() {
        fn check<R: Serves>(receiver: Daemon) {
            assert_eq!(R::SERVER, receiver);
            let explicit = Daemon::ALL.map(|daemon| (status_of(daemon), daemon));
            for (route, target) in ROUTES.into_iter().chain(explicit) {
                assert_eq!(route.server(), target, "{route:?}");
                match addressed_to::<R>(route) {
                    Ok(()) => assert_eq!(receiver, target, "{route:?}"),
                    Err(error) => {
                        assert_ne!(receiver, target, "{route:?}");
                        assert_eq!(error.refusal(), Refusal::NotServed);
                        assert_eq!(error.detail(), route.name());
                    }
                }
            }
        }
        check::<SecretsRequest>(Daemon::Secrets);
        check::<HubRequest>(Daemon::Profile);
        check::<WindowManagerRequest>(Daemon::Wm);
        check::<LauncherRequest>(Daemon::Launcher);
        check::<ClipboardRequest>(Daemon::Clipboard);
        check::<InputRequest>(Daemon::Input);
        check::<SnippetsRequest>(Daemon::Snippets);
    }

    #[test]
    fn a_refused_request_is_reported_once_as_its_cause_and_without_its_fields() {
        let decode = |cause| {
            ReceiveError::from(WireError::Decode {
                what: "carried request",
                len: 31,
                cause,
            })
        };
        for (error, refusal, detail, line) in [
            (
                decode(DecodeError::LocalResource),
                Refusal::Failed,
                "request storage unavailable",
                "a request not received",
            ),
            (
                decode(DecodeError::Malformed),
                Refusal::Malformed,
                "invalid carried request",
                "a request refused unserved",
            ),
            (
                decode(DecodeError::Trailing),
                Refusal::Malformed,
                "invalid carried request",
                "a request refused unserved",
            ),
            (
                decode(DecodeError::DepthLimit),
                Refusal::Malformed,
                "invalid carried request",
                "a request refused unserved",
            ),
            (
                ReceiveError::InvalidClearance,
                Refusal::Malformed,
                "invalid clearance",
                "a request refused unserved",
            ),
            (
                ReceiveError::NotServed {
                    name: "ConfigStatus",
                },
                Refusal::NotServed,
                "ConfigStatus",
                "a request refused unserved",
            ),
        ] {
            assert_eq!((error.refusal(), error.detail()), (refusal, detail));
            let ((), log) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
                error.report(Daemon::Snippets);
            });
            assert_eq!(log.lines().count(), 1);
            assert!(log.contains(line) && log.contains(Daemon::Snippets.name()));
        }
    }

    #[test]
    fn a_request_is_asked_by_the_user_and_by_the_daemons_that_ask_it_and_by_no_other() {
        use Daemon::{Clipboard, Launcher, Wm};
        let user: &[Daemon] = &[];
        for (route, by_user, daemons) in [
            // The launcher injects a secret into what it launches; it does
            // not list them.
            (
                RequestRoute::Secrets(SecretsOperation::SecretGet),
                true,
                &[Launcher][..],
            ),
            (
                RequestRoute::Secrets(SecretsOperation::SecretList),
                true,
                user,
            ),
            // What only the hub asks, no session asks.
            (
                RequestRoute::Secrets(SecretsOperation::SecretsState),
                false,
                &[],
            ),
            (RequestRoute::Input(InputOperation::InputStatus), true, user),
            // A daemon does not rotate the bus's keys.
            (RequestRoute::Hub(HubOperation::KeyRotation), true, user),
            (RequestRoute::Hub(HubOperation::Status), true, &[Clipboard]),
            (RequestRoute::Hub(HubOperation::ProfileList), true, &[Wm]),
            // What acts for the user without them is asked by the window
            // manager alone.
            (
                RequestRoute::Launcher(LauncherOperation::KeyringUnlock),
                false,
                &[Wm],
            ),
            (
                RequestRoute::Launcher(LauncherOperation::LaunchChoice),
                false,
                &[Wm],
            ),
            (
                RequestRoute::Launcher(LauncherOperation::LaunchDefaultApps),
                false,
                &[Wm],
            ),
            // The launcher holds the portal shortcuts.
            (
                RequestRoute::WindowManager(WindowManagerOperation::WmActivateOverlay),
                true,
                &[Launcher],
            ),
            (status_of(Daemon::Secrets), true, user),
        ] {
            let askers = askers(route);
            assert_eq!(askers.admits(Principal::User), by_user, "{route:?}");
            for daemon in Daemon::ALL {
                assert_eq!(
                    askers.admits(daemon.into()),
                    daemons.contains(&daemon),
                    "{route:?} by {daemon}"
                );
            }
        }
    }

    #[test]
    fn an_event_is_its_publishers_to_say() {
        let own = DaemonId::new();
        for (kind, only) in [
            (EventKind::LayerChanged, Daemon::Input),
            (EventKind::VaultUnlocked, Daemon::Secrets),
            (EventKind::KeyRotationComplete, Daemon::Profile),
            // The hub holds no session: a subscriber that reads the
            // announcement has it from the hub, whichever daemon's session
            // might try to tell it.
            (EventKind::DefaultProfileChanged, Daemon::Profile),
        ] {
            let publisher = publisher(kind);
            assert_eq!(publisher, Publisher::Only(only));
            for daemon in Daemon::ALL {
                assert_eq!(
                    publisher.admits(daemon, own, Some(own)),
                    daemon == only,
                    "{kind:?} by {daemon}"
                );
            }
        }
    }

    /// Read in the frame: `DaemonStopped { daemon_id, reason: Shutdown }`.
    #[test]
    fn an_event_a_daemon_says_of_itself_is_published_under_the_id_it_states_and_no_other() {
        let frame = b"\x82\x18\x1d\xa2\x00\x500123456789abcdef\x01\x00";
        let owner = Governance::start();
        let event = wire::inspect::<Event>(&owner.scope(), frame).unwrap();
        let own = DaemonId::from_uuid(uuid::Uuid::from_bytes(*b"0123456789abcdef"));
        assert_eq!(subject(&event.view()), Some(own));
        let publisher = publisher(event.view().kind());
        assert_eq!(publisher, Publisher::Itself);
        assert!(publisher.admits(Daemon::Snippets, own, subject(&event.view())));
        assert!(!publisher.admits(Daemon::Snippets, DaemonId::new(), subject(&event.view())));
        // An event that states no daemon is nobody's to say of itself.
        let shown = wire::inspect::<Event>(&owner.scope(), b"\x04").unwrap();
        assert_eq!(subject(&shown.view()), None);
        assert!(!Publisher::Itself.admits(Daemon::Wm, own, None));
    }
}
