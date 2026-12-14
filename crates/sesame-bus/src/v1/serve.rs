//! Which ends the hub admits, which requests each may ask, and which
//! events each may publish.
//!
//! A session is between the hub and one other end. A request an end asks
//! goes to the hub, which answers what is its own to answer and asks the
//! daemon that serves the rest. Which daemon that is, is the request's own
//! statement (`Request::server`), and each daemon is the types crate's
//! `Daemon`. What is stated here is the bus's policy over them: who is
//! admitted, who may ask, who may publish.
//!
//! An event reaches its subscribers through the hub too, which carries on
//! only what its publisher is the one to say.

use sesame_types::v1::{
    ClipboardRequest, Daemon, DaemonId, DaemonRequest, Event, HubRequest, InputRequest,
    LauncherRequest, Request, SecretsRequest, SecurityLevel, SnippetsRequest, WindowManagerRequest,
};

/// An end the hub admits: each under a key the hub issued to it, and
/// under no other. A key no end was issued is admitted nowhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Principal {
    /// A daemon, under `Daemon::name`.
    Daemon(Daemon),
    /// The user's own tools: the CLI. Its key is in the user's key
    /// directory (`Layout::principal_keys_dir`). A confined daemon is
    /// granted only its own key directory, so it cannot read this key or
    /// dial as the user.
    User,
}

impl Principal {
    /// Every end the hub issues a key to: every daemon but the hub itself
    /// (the profile daemon), and the user.
    pub const ADMITTED: [Self; 7] = [
        Self::Daemon(Daemon::Secrets),
        Self::Daemon(Daemon::Wm),
        Self::Daemon(Daemon::Launcher),
        Self::Daemon(Daemon::Clipboard),
        Self::Daemon(Daemon::Input),
        Self::Daemon(Daemon::Snippets),
        Self::User,
    ];

    /// The name the principal's key is registered and its session admitted
    /// under: `ConnectionInfo::principal` of its session.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Daemon(daemon) => daemon.name(),
            Self::User => "user",
        }
    }

    /// The principal admitted under `name`, if it is one.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        if name == Self::User.name() {
            Some(Self::User)
        } else {
            Daemon::from_name(name).map(Self::Daemon)
        }
    }

    /// The level the principal's key is registered at: a daemon's own
    /// (`Daemon::clearance`), and the highest for the user, whose CLI
    /// reads secrets.
    #[must_use]
    pub const fn clearance(self) -> SecurityLevel {
        match self {
            Self::Daemon(daemon) => daemon.clearance(),
            Self::User => SecurityLevel::SecretsOnly,
        }
    }
}

impl From<Daemon> for Principal {
    fn from(daemon: Daemon) -> Self {
        Self::Daemon(daemon)
    }
}

/// The requests one daemon serves that no other does: a [`Request`] as
/// that daemon has it.
pub trait Serves: Sized {
    /// The daemon.
    const SERVER: Daemon;

    /// `request` as this daemon's, or `request` back when it is another's
    /// or one every daemon serves of itself.
    ///
    /// # Errors
    ///
    /// The request, when it is not this type's.
    #[expect(
        clippy::result_large_err,
        reason = "Err returns the request by move, and is the hub's path for every request it carries to a daemon; boxing would allocate once per carried request"
    )]
    fn of(request: Request) -> Result<Self, Request>;

    /// The request's name (`Request::name`).
    fn name(&self) -> &'static str;
}

macro_rules! serves {
    ($($variant:ident($request:ty) => $daemon:ident),* $(,)?) => {$(
        impl Serves for $request {
            const SERVER: Daemon = Daemon::$daemon;

            fn of(request: Request) -> Result<Self, Request> {
                match request {
                    Request::$variant(own) => Ok(own),
                    another => Err(another),
                }
            }

            fn name(&self) -> &'static str {
                <$request>::name(self)
            }
        }
    )*};
}

serves! {
    Secrets(SecretsRequest) => Secrets,
    Hub(HubRequest) => Profile,
    WindowManager(WindowManagerRequest) => Wm,
    Launcher(LauncherRequest) => Launcher,
    Clipboard(ClipboardRequest) => Clipboard,
    Input(InputRequest) => Input,
    Snippets(SnippetsRequest) => Snippets,
}

/// A request as the daemon that serves it is handed it (`Dialler::asked`,
/// `Hub::asked`): one of its own, or one every daemon serves of itself.
/// No other daemon's reaches it.
#[derive(Debug)]
pub enum Served<R> {
    /// One of the daemon's own requests.
    Own(R),
    /// A request every daemon serves of itself (`Request::Daemon`), asked
    /// of this daemon.
    OfItself(DaemonRequest),
}

impl<R: Serves> Served<R> {
    /// `request` as the daemon that serves `R` has it, or `request` back
    /// when another daemon serves it.
    ///
    /// # Errors
    ///
    /// The request, when another daemon serves it.
    #[expect(
        clippy::result_large_err,
        reason = "Err returns the request by move, as Serves::of does"
    )]
    pub fn of(request: Request) -> Result<Self, Request> {
        match R::of(request) {
            Ok(own) => Ok(Self::Own(own)),
            Err(Request::Daemon { daemon, request }) if daemon == R::SERVER => {
                Ok(Self::OfItself(request))
            }
            Err(anothers) => Err(anothers),
        }
    }

    /// The request's name (`Request::name`).
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Own(own) => own.name(),
            Self::OfItself(request) => request.name(),
        }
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
    const USER: Self = Self {
        user: true,
        daemons: &[],
    };
    /// The hub alone, which asks through no session.
    const HUB: Self = Self {
        user: false,
        daemons: &[],
    };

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

    /// Whether the end admitted as `principal` is one this allows. A name
    /// that is no principal's is allowed nothing.
    #[must_use]
    pub fn admits(self, principal: &str) -> bool {
        match Principal::named(principal) {
            Some(Principal::User) => self.user,
            Some(Principal::Daemon(daemon)) => self.daemons.contains(&daemon),
            None => false,
        }
    }
}

/// Who may ask `request`. The hub refuses it from any other end before it
/// is served or carried anywhere, so a daemon's session is good for what
/// that daemon is for and nothing else: the clipboard daemon's does not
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
pub const fn askers(request: &Request) -> Askers {
    match request {
        Request::Secrets(request) => match request {
            SecretsRequest::SecretGet { .. } => Askers::user_and(&[Daemon::Launcher]),
            SecretsRequest::FactorSubmit { .. } => {
                Askers::user_and(&[Daemon::Wm, Daemon::Launcher])
            }
            SecretsRequest::VaultAuthQuery { .. } => Askers::user_and(&[Daemon::Wm]),
            SecretsRequest::SecretsState
            | SecretsRequest::TransitionExecute { .. }
            | SecretsRequest::TransitionExecutionLookup { .. } => Askers::HUB,
            SecretsRequest::SecretSet { .. }
            | SecretsRequest::SecretDelete { .. }
            | SecretsRequest::SecretList { .. }
            | SecretsRequest::Lock { .. } => Askers::USER,
        },
        Request::Hub(request) => match request {
            HubRequest::ProfileTransition { .. }
            | HubRequest::ProfileTransitionLookup { .. }
            | HubRequest::ProfileList => Askers::user_and(&[Daemon::Wm]),
            HubRequest::Status => Askers::user_and(&[Daemon::Clipboard]),
            HubRequest::ProfileReceiptLookup { .. }
            | HubRequest::SetDefaultProfile { .. }
            | HubRequest::KeyRotation => Askers::USER,
        },
        Request::WindowManager(request) => match request {
            WindowManagerRequest::WmListWindows
            | WindowManagerRequest::WmActivateWindow { .. }
            | WindowManagerRequest::WmHints => Askers::USER,
            WindowManagerRequest::WmActivateOverlay { .. } => Askers::user_and(&[Daemon::Launcher]),
        },
        Request::Launcher(request) => match request {
            LauncherRequest::LaunchQuery { .. }
            | LauncherRequest::LaunchForget { .. }
            | LauncherRequest::LaunchExecute { .. } => Askers::user_and(&[Daemon::Wm]),
            LauncherRequest::LaunchChoice { .. }
            | LauncherRequest::KeyringUnlock { .. }
            | LauncherRequest::LaunchDefaultApps { .. } => Askers::only(&[Daemon::Wm]),
            LauncherRequest::LaunchUsage { .. } => Askers::USER,
        },
        Request::Clipboard(request) => match request {
            ClipboardRequest::ClipboardHistory { .. }
            | ClipboardRequest::ClipboardClear { .. }
            | ClipboardRequest::ClipboardGet { .. } => Askers::USER,
        },
        Request::Input(request) => match request {
            InputRequest::InputLayersList | InputRequest::InputStatus => Askers::USER,
        },
        Request::Snippets(request) => match request {
            SnippetsRequest::SnippetList { .. }
            | SnippetsRequest::SnippetExpand { .. }
            | SnippetsRequest::SnippetAdd { .. } => Askers::USER,
        },
        Request::Daemon { request, .. } => match request {
            DaemonRequest::ConfigStatus => Askers::USER,
        },
    }
}

/// Who may publish an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publisher {
    /// One daemon and no other end.
    Only(Daemon),
    /// Any daemon, of itself: the daemon whose id the event states. A
    /// subscriber that reads the id knows it is the publisher's own.
    Itself(DaemonId),
}

impl Publisher {
    /// Whether `daemon`, whose session's key gives it the id `sender`, is
    /// one this allows. The user publishes nothing.
    #[must_use]
    pub fn admits(self, daemon: Daemon, sender: DaemonId) -> bool {
        match self {
            Self::Only(only) => daemon == only,
            Self::Itself(stated) => stated == sender,
        }
    }
}

/// Who may publish `event`. What the hub carries on from a session is held
/// to this: an event from any other end is refused, so a subscriber that
/// reads one knows whose statement it is.
#[must_use]
pub const fn publisher(event: &Event) -> Publisher {
    match event {
        Event::WindowFocused { .. }
        | Event::WindowMoved { .. }
        | Event::WorkspaceSwitched { .. }
        | Event::LayoutChanged { .. }
        | Event::WmOverlayShown
        | Event::WmOverlayDismissed => Publisher::Only(Daemon::Wm),
        Event::ClipboardChanged { .. }
        | Event::ClipboardEntryExpired { .. }
        | Event::ClipboardScopeSealed { .. } => Publisher::Only(Daemon::Clipboard),
        Event::HotkeyFired { .. } | Event::LayerChanged { .. } | Event::MacroTriggered { .. } => {
            Publisher::Only(Daemon::Input)
        }
        Event::SecretResolved { .. }
        | Event::SecretExpired { .. }
        | Event::SsoSessionExpired { .. }
        | Event::VaultUnlocked { .. }
        | Event::VaultsLocked { .. }
        | Event::SecretOperationAudit { .. } => Publisher::Only(Daemon::Secrets),
        Event::AppLaunched { .. } | Event::QuerySubmitted { .. } => {
            Publisher::Only(Daemon::Launcher)
        }
        Event::DaemonStarted { daemon_id, .. }
        | Event::DaemonStopped { daemon_id, .. }
        | Event::ConfigReloaded { daemon_id, .. } => Publisher::Itself(*daemon_id),
        // The hub's own to say: profile state, key rotation, policy,
        // agents, namespaces, authorization, federation, posture.
        Event::ProfileActivationBegun { .. }
        | Event::ProfileActivated { .. }
        | Event::ProfileDeactivationBegun { .. }
        | Event::ProfileDeactivated { .. }
        | Event::ProfileActivationFailed { .. }
        | Event::ProfileDeactivationFailed { .. }
        | Event::DefaultProfileChanged { .. }
        | Event::ContextChanged { .. }
        | Event::KeyRotationPending { .. }
        | Event::KeyRotationComplete { .. }
        | Event::PolicyApplied { .. }
        | Event::AgentConnected { .. }
        | Event::AgentDisconnected { .. }
        | Event::InstallationCreated { .. }
        | Event::AuthorizationRequired { .. }
        | Event::AuthorizationGrant { .. }
        | Event::AuthorizationDenied { .. }
        | Event::AuthorizationTimeout { .. }
        | Event::DelegationRevoked { .. }
        | Event::HeartbeatRenewed { .. }
        | Event::FederationSessionEstablished { .. }
        | Event::FederationSessionTerminated { .. }
        | Event::PostureEvaluated { .. } => Publisher::Only(Daemon::Profile),
    }
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::TrustProfileName;

    use super::*;

    fn work() -> TrustProfileName {
        TrustProfileName::try_from("work").expect("a profile name")
    }

    #[test]
    fn a_principal_is_found_by_the_name_it_states_and_the_user_is_no_daemon() {
        for principal in Principal::ADMITTED {
            assert_eq!(Principal::named(principal.name()), Some(principal));
        }
        assert_eq!(Principal::named("somebody"), None);
        assert_eq!(
            Daemon::from_name(Principal::User.name()),
            None,
            "the user's name is no daemon's"
        );
        assert_eq!(
            Principal::from(Daemon::Input),
            Principal::Daemon(Daemon::Input)
        );
    }

    #[test]
    fn the_hub_issues_a_key_to_every_daemon_but_itself_and_to_the_user() {
        assert!(!Principal::ADMITTED.contains(&Principal::Daemon(Daemon::Profile)));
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
        assert_eq!(Principal::User.clearance(), SecurityLevel::SecretsOnly);
    }

    #[test]
    fn a_daemon_has_a_request_as_its_own_and_another_daemons_not_at_all() {
        assert_eq!(<InputRequest as Serves>::SERVER, Daemon::Input);
        assert!(matches!(
            InputRequest::of(InputRequest::InputStatus.into()),
            Ok(InputRequest::InputStatus)
        ));
        let anothers = InputRequest::of(HubRequest::Status.into())
            .expect_err("the hub's request is not the input daemon's");
        assert_eq!(
            anothers.server(),
            Daemon::Profile,
            "and is handed back as it was"
        );
        // Each daemon's own request names that daemon as its server.
        assert_eq!(
            Request::from(SecretsRequest::SecretsState).server(),
            <SecretsRequest as Serves>::SERVER
        );
        assert_eq!(
            Request::from(HubRequest::Status).server(),
            <HubRequest as Serves>::SERVER
        );
        assert_eq!(
            Request::from(WindowManagerRequest::WmListWindows).server(),
            <WindowManagerRequest as Serves>::SERVER
        );
        assert_eq!(
            Request::from(LauncherRequest::LaunchUsage {
                profile: None,
                query: None
            })
            .server(),
            <LauncherRequest as Serves>::SERVER
        );
        assert_eq!(
            Request::from(ClipboardRequest::ClipboardClear { profile: work() }).server(),
            <ClipboardRequest as Serves>::SERVER
        );
        assert_eq!(
            Request::from(InputRequest::InputStatus).server(),
            <InputRequest as Serves>::SERVER
        );
        assert_eq!(
            Request::from(SnippetsRequest::SnippetList { profile: work() }).server(),
            <SnippetsRequest as Serves>::SERVER
        );
    }

    #[test]
    fn a_request_every_daemon_serves_is_handed_to_the_daemon_it_names_and_to_no_other() {
        let of = |daemon| Request::Daemon {
            daemon,
            request: DaemonRequest::ConfigStatus,
        };
        let own = Served::<InputRequest>::of(of(Daemon::Input)).expect("asked of the input daemon");
        assert!(matches!(own, Served::OfItself(DaemonRequest::ConfigStatus)));
        assert_eq!(own.name(), "ConfigStatus");

        let anothers = Served::<InputRequest>::of(of(Daemon::Secrets))
            .expect_err("asked of the secrets daemon");
        assert_eq!(anothers.server(), Daemon::Secrets);

        let hubs = Served::<HubRequest>::of(of(Daemon::Profile)).expect("asked of the hub");
        assert!(matches!(
            hubs,
            Served::OfItself(DaemonRequest::ConfigStatus)
        ));
        let own = Served::<HubRequest>::of(HubRequest::Status.into()).expect("the hub's own");
        assert!(matches!(own, Served::Own(HubRequest::Status)));
        assert_eq!(own.name(), "Status");
    }

    #[test]
    fn a_request_is_asked_by_the_user_and_by_the_daemons_that_ask_it_and_by_no_other() {
        let secret = askers(
            &SecretsRequest::SecretGet {
                profile: work(),
                key: "api".into(),
            }
            .into(),
        );
        assert!(secret.admits("user"), "the user's CLI reads a secret");
        assert!(
            secret.admits(Daemon::Launcher.name()),
            "the launcher injects one into what it launches"
        );
        for other in [
            Daemon::Clipboard.name(),
            Daemon::Input.name(),
            Daemon::Snippets.name(),
            Daemon::Wm.name(),
            Daemon::Secrets.name(),
            Daemon::Profile.name(),
            "somebody",
            "",
        ] {
            assert!(!secret.admits(other), "{other:?} has no secret to read");
        }
        assert!(
            !askers(&SecretsRequest::SecretList { profile: work() }.into())
                .admits(Daemon::Launcher.name()),
            "nor does the launcher list them"
        );

        // What only the hub asks, no session asks.
        let only = askers(&SecretsRequest::SecretsState.into());
        for nobody in [
            "user",
            Daemon::Secrets.name(),
            Daemon::Profile.name(),
            Daemon::Wm.name(),
        ] {
            assert!(!only.admits(nobody), "{nobody}");
        }

        // The input daemon's layers and status are the user's to read; no
        // daemon asks them.
        let input = askers(&InputRequest::InputStatus.into());
        assert!(input.admits("user"));
        assert!(!input.admits(Daemon::Wm.name()) && !input.admits(Daemon::Clipboard.name()));

        let rotate = askers(&HubRequest::KeyRotation.into());
        assert!(
            rotate.admits("user") && !rotate.admits(Daemon::Wm.name()),
            "a daemon does not rotate the bus's keys"
        );
        assert!(askers(&HubRequest::Status.into()).admits(Daemon::Clipboard.name()));
        // The window manager reads the profile list for the identity of a
        // profile it activates; no other daemon reads it.
        let listed = askers(&HubRequest::ProfileList.into());
        assert!(listed.admits("user") && listed.admits(Daemon::Wm.name()));
        assert!(!listed.admits(Daemon::Clipboard.name()));

        // The keyring factor is the window manager's to have submitted,
        // and the launcher's to submit.
        let keyring = askers(&LauncherRequest::KeyringUnlock { profile: work() }.into());
        assert!(keyring.admits(Daemon::Wm.name()) && !keyring.admits("user"));

        // What acts for the user without them is asked by the window
        // manager alone: a window choice raises an application's ranking.
        let choice = askers(
            &LauncherRequest::LaunchChoice {
                app_id: "firefox".into(),
                query: "fire".into(),
                profile: None,
            }
            .into(),
        );
        let defaults = askers(
            &LauncherRequest::LaunchDefaultApps {
                launch_names: vec![],
            }
            .into(),
        );
        for wm_only in [choice, defaults] {
            assert!(wm_only.admits(Daemon::Wm.name()));
            for other in ["user", Daemon::Clipboard.name(), Daemon::Launcher.name()] {
                assert!(!wm_only.admits(other), "{other}");
            }
        }

        // An overlay is asked for by the user and by the launcher, which
        // holds the portal shortcuts, and by no other daemon.
        let overlay = askers(
            &WindowManagerRequest::WmActivateOverlay {
                activation: sesame_types::v1::OverlayRequest::Launcher,
            }
            .into(),
        );
        assert!(overlay.admits("user") && overlay.admits(Daemon::Launcher.name()));
        assert!(!overlay.admits(Daemon::Input.name()) && !overlay.admits(Daemon::Wm.name()));

        let config = askers(&Request::Daemon {
            daemon: Daemon::Secrets,
            request: DaemonRequest::ConfigStatus,
        });
        assert!(config.admits("user") && !config.admits(Daemon::Wm.name()));
    }

    #[test]
    fn an_event_is_its_publishers_to_say() {
        let own = DaemonId::new();
        let layer = publisher(&Event::LayerChanged {
            from: "default".into(),
            to: "nav".into(),
            trigger_app: None,
        });
        assert!(layer.admits(Daemon::Input, own));
        assert!(
            !layer.admits(Daemon::Wm, own),
            "another daemon does not speak for the input layers"
        );

        let rotated = publisher(&Event::KeyRotationComplete {
            daemon_name: Daemon::Wm.name().into(),
        });
        assert_eq!(rotated, Publisher::Only(Daemon::Profile));
        assert!(!rotated.admits(Daemon::Secrets, own));

        let unlocked = publisher(&Event::VaultUnlocked { profile: work() });
        assert_eq!(unlocked, Publisher::Only(Daemon::Secrets));

        // The default profile is the hub's to announce, and the hub holds
        // no session: a subscriber that reads the announcement has it from
        // the hub, whichever daemon's session might try to tell it.
        let default = sesame_types::v1::ProfileId::from_uuid(uuid::Uuid::from_u128(1));
        let changed = publisher(&Event::DefaultProfileChanged {
            previous: default,
            current: default,
        });
        assert_eq!(changed, Publisher::Only(Daemon::Profile));
        for session in Principal::ADMITTED {
            if let Principal::Daemon(daemon) = session {
                assert!(!changed.admits(daemon, own), "{daemon}");
            }
        }
    }

    #[test]
    fn an_event_a_daemon_says_of_itself_is_published_under_the_id_it_states_and_no_other() {
        let (own, anothers) = (DaemonId::new(), DaemonId::new());
        let stated = publisher(&Event::DaemonStopped {
            daemon_id: own,
            reason: "shutdown".into(),
        });
        assert_eq!(stated, Publisher::Itself(own));
        assert!(
            stated.admits(Daemon::Snippets, own),
            "any daemon, of itself"
        );
        assert!(
            !stated.admits(Daemon::Snippets, anothers),
            "and no daemon of another"
        );
    }
}
