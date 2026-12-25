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

use super::carried::Refusal;
use super::wire::{DecodeFailure, WireError};
use sesame_types::v1::{
    BorrowedRequest, ClipboardRequest, Daemon, DaemonId, DaemonRequest, HubRequest, InputRequest,
    LauncherRequest, ProtectedAllocError, Request, RequestBody, SecretsRequest, SensitiveBytes,
    Serves, SnippetsRequest, WindowManagerRequest,
};

use sesame_types::v1::Principal;

/// A request as the daemon that serves it is handed it (`Dialler::asked`,
/// `Hub::asked`): one of its own, or one every daemon serves of itself.
/// No other daemon's reaches it.
#[derive(Debug)]
pub enum Served<R, D = DaemonRequest> {
    /// One of the daemon's own requests.
    Own(R),
    /// A request every daemon serves of itself (`Request::Daemon`), asked
    /// of this daemon.
    OfItself(D),
}

/// A request rejected before delivery to a handler. The transport maps
/// local acquisition failures separately from invalid peer input.
#[derive(Debug, thiserror::Error)]
pub enum ReceiveError {
    InvalidClearance,
    InvalidEnvelope,
    DecoderUnavailable(#[source] WireError),
    NotServed { name: &'static str },
    StorageUnavailable(#[from] ProtectedAllocError),
    TextUnavailable(#[from] std::collections::TryReserveError),
}

impl From<WireError> for ReceiveError {
    fn from(error: WireError) -> Self {
        match error.attribute_decode() {
            DecodeFailure::Invalid => Self::InvalidEnvelope,
            DecodeFailure::Unavailable(cause) => Self::DecoderUnavailable(cause),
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
            Self::DecoderUnavailable(_)
            | Self::StorageUnavailable(_)
            | Self::TextUnavailable(_) => Refusal::Failed,
        }
    }

    pub(super) const fn detail(&self) -> &'static str {
        match self {
            Self::InvalidClearance => "invalid clearance",
            Self::InvalidEnvelope => "invalid carried request",
            Self::DecoderUnavailable(_) => "request decoder unavailable",
            Self::NotServed { name } => name,
            Self::StorageUnavailable(_) => "protected storage unavailable",
            Self::TextUnavailable(_) => "guarded text storage unavailable",
        }
    }

    pub(super) fn report(&self, destination: Daemon) {
        let served = destination.name();
        match self {
            Self::DecoderUnavailable(_)
            | Self::StorageUnavailable(_)
            | Self::TextUnavailable(_) => {
                tracing::error!(error = %self, served, "request storage unavailable");
            }
            Self::InvalidClearance | Self::InvalidEnvelope | Self::NotServed { .. } => {
                tracing::warn!(refusal = %self.refusal(), detail = self.detail(), served, "a request refused unserved");
            }
        }
    }
}

/// The selection borrows the exact body to which admission applies.
struct Selected<'a, R: Serves>(&'a R::Body<&'a [u8], &'a str>);

impl<'a, R: Serves> TryFrom<&'a BorrowedRequest<'a>> for Served<Selected<'a, R>> {
    type Error = ReceiveError;

    fn try_from(request: &'a BorrowedRequest<'a>) -> Result<Self, Self::Error> {
        match served_by::<R, _, _>(request) {
            Ok(Served::Own(body)) => Ok(Self::Own(Selected(body))),
            Ok(Served::OfItself(request)) => Ok(Self::OfItself(DaemonRequest::try_from(request)?)),
            Err(other) => Err(ReceiveError::NotServed { name: other.name() }),
        }
    }
}

impl<R: Serves> Served<R> {
    /// Only the destination acquires private fields. Local storage failures
    /// never enter the peer refusal counter.
    pub(super) fn receive(
        request: &BorrowedRequest<'_>,
        protect: impl FnOnce(&[u8]) -> Result<SensitiveBytes, ProtectedAllocError>,
    ) -> Result<Self, ReceiveError> {
        match Served::<Selected<'_, R>>::try_from(request)? {
            Served::OfItself(explicit) => Ok(Self::OfItself(explicit)),
            Served::Own(Selected(body)) => {
                R::acquire(body, |bytes| protect(bytes).map_err(ReceiveError::from)).map(Self::Own)
            }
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

/// The body lent to one receiver, including explicit daemon requests.
pub type Selection<'a, R, B, T> = Served<&'a <R as Serves>::Body<B, T>, &'a DaemonRequest>;

/// Select the receiving family without changing either storage type.
///
/// # Errors
/// Lends the original request when another daemon serves it.
pub fn served_by<R: Serves, B, T>(
    request: &RequestBody<B, T>,
) -> Result<Selection<'_, R, B, T>, &RequestBody<B, T>> {
    match R::of(request) {
        Some(own) => Ok(Served::Own(own)),
        None => match request {
            RequestBody::Daemon { daemon, request } if *daemon == R::SERVER => {
                Ok(Served::OfItself(request))
            }
            other => Err(other),
        },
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
pub const fn askers<B, T>(request: &sesame_types::v1::RequestBody<B, T>) -> Askers {
    use sesame_types::v1::{
        RequestBody as Request, SecretsBody as SecretsRequest, SnippetsBody as SnippetsRequest,
    };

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
pub const fn publisher<T>(event: &sesame_types::v1::EventBody<T>) -> Publisher {
    use sesame_types::v1::EventBody as Event;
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
    use sesame_types::v1::{Event, TrustProfileName};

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
            Daemon::named(Principal::User.name()),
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
        assert_eq!(
            Principal::User.clearance(),
            sesame_types::v1::SecurityLevel::SecretsOnly
        );
    }

    #[test]
    fn a_daemon_has_a_request_as_its_own_and_another_daemons_not_at_all() {
        assert_eq!(<InputRequest as Serves>::SERVER, Daemon::Input);
        assert!(matches!(
            InputRequest::of(&Request::from(InputRequest::InputStatus)),
            Some(InputRequest::InputStatus)
        ));
        let request = Request::from(HubRequest::Status);
        assert!(InputRequest::of(&request).is_none());
        let Request::Hub(body) = &request else {
            unreachable!()
        };
        assert!(std::ptr::eq(HubRequest::of(&request).unwrap(), body));
    }

    #[test]
    fn only_the_selected_receiver_acquires_private_fields() {
        use sesame_types::v1::SecretsBody;

        let bytes = b"private";
        let key = String::from("api");
        let address = key.as_ptr();
        let request = BorrowedRequest::Secrets(SecretsBody::SecretSet {
            profile: work(),
            key,
            value: bytes.as_slice(),
        });
        let wrong =
            Served::<HubRequest>::receive(&request, |_| panic!("wrong destination")).unwrap_err();
        assert_eq!(wrong.refusal(), Refusal::NotServed);
        assert_eq!(wrong.detail(), "SecretSet");
        let failure = Served::<SecretsRequest>::receive(&request, |value| {
            assert_eq!(value.as_ptr(), bytes.as_ptr());
            Err(ProtectedAllocError::Unsupported)
        })
        .unwrap_err();
        assert!(matches!(
            failure,
            ReceiveError::StorageUnavailable(ProtectedAllocError::Unsupported)
        ));
        assert_eq!(failure.refusal(), Refusal::Failed);
        assert_eq!(failure.detail(), "protected storage unavailable");
        let ((), log) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
            failure.report(Daemon::Secrets);
        });
        assert_eq!(log.lines().count(), 1);
        assert!(log.contains("request storage unavailable"));
        assert!(log.contains(Daemon::Secrets.name()));
        assert!(log.contains("protected storage unavailable"));
        assert!(!log.contains("private"));
        let served =
            Served::<SecretsRequest>::receive(&request, SensitiveBytes::try_from_slice).unwrap();
        let Served::Own(SecretsRequest::SecretSet { value, key, .. }) = served else {
            panic!("different operation");
        };
        assert_ne!(key.as_ptr(), address);
        drop(request);
        assert_eq!(key, "api");
        assert_eq!(value, SensitiveBytes::try_from_slice(bytes).unwrap());
    }

    #[test]
    fn local_delivery_outlives_the_inspected_profile_allocation() {
        let frame = sesame_types::v1::RequestFrame::inspect(b"\x01\x04\x04work").unwrap();
        let BorrowedRequest::Hub(HubRequest::SetDefaultProfile { profile_name }) = frame.request()
        else {
            panic!("expected a profile selection")
        };
        let address = profile_name.as_ptr();
        let served = Served::<HubRequest>::receive(frame.request(), |_| panic!("public")).unwrap();
        let Served::Own(HubRequest::SetDefaultProfile { profile_name }) = served else {
            panic!("different operation")
        };
        assert_ne!(profile_name.as_ptr(), address);
        drop(frame);
        assert_eq!(profile_name, work());
    }

    #[test]
    fn explicit_targets_and_templates_never_request_binary_storage() {
        use sesame_types::v1::{GuardedText, SnippetsBody};

        let explicit = |daemon| BorrowedRequest::Daemon {
            daemon,
            request: DaemonRequest::ConfigStatus,
        };
        let no_bytes = |_: &[u8]| panic!("no binary field");
        let wrong =
            Served::<SnippetsRequest>::receive(&explicit(Daemon::Profile), no_bytes).unwrap_err();
        assert_eq!(wrong.refusal(), Refusal::NotServed);
        assert_eq!(wrong.detail(), "ConfigStatus");
        assert!(matches!(
            Served::<HubRequest>::receive(&explicit(Daemon::Profile), no_bytes),
            Ok(Served::OfItself(DaemonRequest::ConfigStatus))
        ));
        let request = BorrowedRequest::Snippets(SnippetsBody::SnippetAdd {
            profile: work(),
            trigger: "sig".into(),
            template: "private template",
        });
        let served = Served::<SnippetsRequest>::receive(&request, no_bytes).unwrap();
        assert!(!format!("{served:?}").contains("private template"));
        let Served::Own(SnippetsRequest::SnippetAdd { template, .. }) = served else {
            panic!("different operation");
        };
        assert_eq!(template, GuardedText::try_from("private template").unwrap());
    }

    #[test]
    fn carried_decode_refusals_distinguish_local_exhaustion_from_invalid_input() {
        use sesame_types::v1::exact::DecodeError;
        use std::error::Error;

        for (cause, expected) in [
            (DecodeError::LocalResource, Refusal::Failed),
            (DecodeError::Malformed, Refusal::Malformed),
            (DecodeError::Trailing, Refusal::Malformed),
            (DecodeError::Unsupported, Refusal::Malformed),
            (DecodeError::DepthLimit, Refusal::Malformed),
        ] {
            let failure = ReceiveError::from(WireError::Decode {
                what: "carried request",
                len: 31,
                cause,
            });
            assert_eq!(failure.refusal(), expected);
            let ((), log) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
                failure.report(Daemon::Secrets);
            });
            assert_eq!(log.lines().count(), 1);
            if cause == DecodeError::LocalResource {
                assert_eq!(failure.detail(), "request decoder unavailable");
                assert!(failure.source().unwrap().is::<WireError>());
                assert!(log.contains("request storage unavailable"));
                assert!(!log.contains("malformed"));
            } else {
                assert_eq!(failure.detail(), "invalid carried request");
                assert!(log.contains("a request refused unserved"));
            }
        }
    }

    #[test]
    fn reception_failures_own_their_code_and_detail() {
        for (error, code, detail) in [
            (
                ReceiveError::InvalidClearance,
                Refusal::Malformed,
                "invalid clearance",
            ),
            (
                ReceiveError::InvalidEnvelope,
                Refusal::Malformed,
                "invalid carried request",
            ),
            (
                ReceiveError::NotServed {
                    name: "ConfigStatus",
                },
                Refusal::NotServed,
                "ConfigStatus",
            ),
            (
                ReceiveError::from(String::new().try_reserve_exact(usize::MAX).unwrap_err()),
                Refusal::Failed,
                "guarded text storage unavailable",
            ),
        ] {
            assert_eq!(error.refusal(), code);
            assert_eq!(error.detail(), detail);
            let ((), log) = sesame_logging::v1::capture_log(tracing::Level::WARN, || {
                error.report(Daemon::Snippets);
            });
            assert_eq!(log.lines().count(), 1);
            assert!(log.contains(Daemon::Snippets.name()));
        }
    }

    #[test]
    fn every_request_has_exactly_one_receiver() {
        fn check<R: Serves>(receiver: Daemon) {
            assert_eq!(R::SERVER, receiver);
            for (target, request) in [
                (Daemon::Secrets, SecretsRequest::SecretsState.into()),
                (Daemon::Profile, HubRequest::Status.into()),
                (Daemon::Wm, WindowManagerRequest::WmListWindows.into()),
                (
                    Daemon::Launcher,
                    LauncherRequest::LaunchUsage {
                        profile: None,
                        query: None,
                    }
                    .into(),
                ),
                (
                    Daemon::Clipboard,
                    ClipboardRequest::ClipboardClear { profile: work() }.into(),
                ),
                (Daemon::Input, InputRequest::InputStatus.into()),
                (
                    Daemon::Snippets,
                    SnippetsRequest::SnippetList { profile: work() }.into(),
                ),
            ]
            .into_iter()
            .chain(Daemon::ALL.into_iter().map(|daemon| {
                (
                    daemon,
                    Request::Daemon {
                        daemon,
                        request: DaemonRequest::ConfigStatus,
                    },
                )
            })) {
                let name = request.name();
                assert_eq!(request.server(), target, "{name}");
                let explicit = matches!(request, Request::Daemon { .. });
                match served_by::<R, _, _>(&request) {
                    Ok(served) => {
                        assert_eq!(receiver, target, "{name}");
                        assert_eq!(matches!(served, Served::OfItself(_)), explicit, "{name}");
                    }
                    Err(returned) => {
                        assert!(std::ptr::eq(returned, &raw const request));
                        assert_ne!(receiver, target, "{name}");
                        assert_eq!(returned.server(), target);
                        assert_eq!(returned.name(), name);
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
    fn a_request_every_daemon_serves_is_handed_to_the_daemon_it_names_and_to_no_other() {
        let of = |daemon| Request::Daemon {
            daemon,
            request: DaemonRequest::ConfigStatus,
        };
        let input = of(Daemon::Input);
        let own = served_by::<InputRequest, _, _>(&input).expect("asked of the input daemon");
        let Served::OfItself(selected) = own else {
            panic!("expected explicit request")
        };
        let Request::Daemon { request, .. } = &input else {
            panic!("expected explicit target")
        };
        assert!(std::ptr::eq(selected, request));

        let secrets = of(Daemon::Secrets);
        let anothers =
            served_by::<InputRequest, _, _>(&secrets).expect_err("asked of the secrets daemon");
        assert_eq!(anothers.server(), Daemon::Secrets);

        let profile = of(Daemon::Profile);
        let hubs = served_by::<HubRequest, _, _>(&profile).expect("asked of the hub");
        assert!(matches!(
            hubs,
            Served::OfItself(DaemonRequest::ConfigStatus)
        ));
        let status = Request::from(HubRequest::Status);
        let own = served_by::<HubRequest, _, _>(&status).expect("the hub's own");
        assert!(matches!(own, Served::Own(HubRequest::Status)));
        assert_eq!(status.name(), "Status");
    }

    #[test]
    fn a_request_is_asked_by_the_user_and_by_the_daemons_that_ask_it_and_by_no_other() {
        let askers =
            super::askers::<sesame_types::v1::SensitiveBytes, sesame_types::v1::GuardedText>;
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
            reason: sesame_types::v1::DaemonStop::Shutdown,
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
