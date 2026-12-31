//! The messages of the bus.
//!
//! Three kinds of message, each its own type, each carried by its own call
//! of the transport:
//!
//! - a [`Request`] is asked of the one end that serves it and is answered
//!   once, by a [`Reply`] or by a refusal with a reason;
//! - an [`Event`] is published on its topic to every subscriber, and is
//!   not answered.
//!
//! The type states which a message is and which daemon serves it. No
//! envelope field and no table beside the types does.
//!
//! Each message is one type. Its codec binding and its view over a frame
//! ([`RequestView`], [`EventView`]) are generated from that type, so an end
//! that only routes a message reads it where it lies, and the end that serves
//! it constructs it, a secret going straight into the storage its field
//! declares. What is decided for a message is decided on its kind
//! ([`RequestRoute`], [`ReplyKind`], [`EventKind`]), which both forms give.

use dcbor::bounded::decode::construction::in_place::CanonicalMap;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, FixedBytes};

use super::auth::{
    AuthCombineMode, AuthFactorId, EnrollmentFailure, FactorFailure, KeyringFailure,
};
use super::config::{ConfigConsumerStatus, ConfigRevision};
use super::connection::Connections;
use super::constants::Timestamp;
use super::daemon::{Daemon, DaemonAnnouncement, Principal};
use super::default_apps::ResolvedApps;
use super::denial::{LaunchOutcome, SecretDenialReason, UnlockRejectedReason};
use super::exact::Classified;
use super::exact::identifier::{Identifier, Operation, SecretKey, Text};
use super::ids::{
    AgentId, AppId, AuthorizationRequestId, ClipboardEntryId, CompositorWorkspaceId, DaemonId,
    DelegationId, FederationSessionId, MonitorId, ProfileId, TransitionId, WindowId,
};
use super::lifecycle::{TransitionFailure, TransitionIntent, TransitionResult};
use super::oci::OciReference;
use super::overlay::OverlayRequest;
use super::profile::TrustProfileName;
use super::rpc::{
    AppStanding, ClipboardEntry, ForgetResult, ForgetTarget, HintEntry, InputLayerInfo,
    LaunchExecuteRequest, LaunchResult, ProfileSummary, SnippetInfo, UsageResult, VaultInventory,
    VaultsObserved,
};
use super::sandbox::DaemonEnforcement;
use super::security::{
    AgentType, AttestationType, CapabilitySet, InstallationId, OrganizationNamespace,
    SensitivityClass,
};
use super::sensitive::{GuardedText, SensitiveBytes};
use super::window::Window;

mod audit;
#[cfg(test)]
mod carriers;
mod reasons;
mod rotation;
pub use audit::{SecretAction, SecretOutcome};
pub use reasons::{
    AgentDisconnect, AuthorizationDenial, DaemonStop, DelegationRevocation, FederationTermination,
    KeyRevocation, ProfileFailure,
};
pub use rotation::{RotationFailure, Unrotated};

#[macro_use]
mod named_and_redacted;
#[macro_use]
mod served_by;

mod sealed {
    pub trait Family {}
}

/// A request family with one fixed destination. Only families in [`Request`]
/// can accept delivery.
///
/// ```compile_fail,E0277
/// use sesame_types::v1::{Daemon, Request, Serves};
/// struct Impostor;
/// impl Serves for Impostor {
///     const SERVER: Daemon = Daemon::Secrets;
///     fn of(_: &Request) -> Option<&Self> { None }
///     fn name(&self) -> &'static str { "Impostor" }
/// }
/// ```
pub trait Serves: sealed::Family + Sized + 'static {
    /// The only daemon serving this family.
    const SERVER: Daemon;

    /// This family's request, lent from the envelope that holds it.
    fn of(request: &Request) -> Option<&Self>;

    /// The operation name without its fields.
    fn name(&self) -> &'static str;
}

served_by! {
    /// A request asked of one daemon and answered once. It has one holder: a
    /// secret in a [`SecretsRequest`] is lent, never copied.
    ///
    /// ```compile_fail,E0599
    /// use sesame_types::v1::{Request, SecretsRequest};
    /// let request = Request::from(SecretsRequest::SecretsState);
    /// let duplicate = request.clone();
    /// ```
    Secrets(SecretsRequest as SecretsOperation) = 0 => Secrets,
    Hub(HubRequest as HubOperation) = 1 => Profile,
    WindowManager(WindowManagerRequest as WindowManagerOperation) = 2 => Wm,
    Launcher(LauncherRequest as LauncherOperation) = 3 => Launcher,
    Clipboard(ClipboardRequest as ClipboardOperation) = 4 => Clipboard,
    Input(InputRequest as InputOperation) = 5 => Input,
    Snippets(SnippetsRequest as SnippetsOperation) = 6 => Snippets;
    Daemon = 7;
}

impl Request {
    /// The operation name without its fields.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.route().name()
    }

    /// The daemon that serves this request.
    #[must_use]
    pub const fn server(&self) -> Daemon {
        self.route().server()
    }
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.route(), f)
    }
}

impl Classified for Request {
    fn is_sensitive(&self) -> bool {
        self.route().is_sensitive()
    }
}

/// A request still in the frame it was inspected in is classified as the
/// request it is.
impl Classified for dcbor::bounded::governance::Inspected<'_, Request> {
    fn is_sensitive(&self) -> bool {
        self.view().route().is_sensitive()
    }
}

impl Classified for Reply {
    fn is_sensitive(&self) -> bool {
        self.kind().is_sensitive()
    }
}

impl Classified for Event {
    fn is_sensitive(&self) -> bool {
        self.kind().is_sensitive()
    }
}

/// What a factor's backend states of a submission for the audit record, by
/// the backend's own keys.
pub type FactorMetadata = CanonicalMap<Identifier, Text>;

/// The requests the secrets daemon serves. Every request that names a
/// vault is scoped by trust profile name.
///
/// A proposed key is user input. The daemon checks its form after
/// authorization, so an invalid key cannot change denial precedence.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum SecretsRequest {
    #[cbor(n = 0)]
    SecretGet {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        key: Text,
    },
    #[cbor(n = 1)]
    SecretSet {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        key: Text,
        /// Secret value bytes, in the clear inside the session's own
        /// encryption.
        #[cbor(n = 2)]
        value: SensitiveBytes,
    },
    #[cbor(n = 2)]
    SecretDelete {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        key: Text,
    },
    #[cbor(n = 3)]
    SecretList {
        #[cbor(n = 0)]
        profile: TrustProfileName,
    },

    // -- Unlock and lock --
    /// Submit a single authentication factor for vault unlock: the one
    /// unlock request. Supports partial multi-factor unlock; answered by
    /// [`Reply::Factor`], or [`Reply::UnlockRejected`] when the vault is
    /// already unlocked.
    #[cbor(n = 4)]
    FactorSubmit {
        /// Which factor is being submitted.
        #[cbor(n = 0)]
        factor_id: AuthFactorId,
        /// The factor's contribution: pre-derived master key (for any/policy
        /// mode) or factor piece (for all mode).
        #[cbor(n = 1)]
        key_material: SensitiveBytes,
        /// Target profile.
        #[cbor(n = 2)]
        profile: TrustProfileName,
        #[cbor(n = 3)]
        audit_metadata: FactorMetadata,
    },
    /// Query what factors a vault requires for unlock.
    #[cbor(n = 5)]
    VaultAuthQuery {
        #[cbor(n = 0)]
        profile: TrustProfileName,
    },
    #[cbor(n = 6)]
    Lock {
        /// Target profile. None = lock all vaults.
        #[cbor(n = 0)]
        profile: Option<TrustProfileName>,
    },

    // -- State reconciliation --
    /// The hub asks for the secrets daemon's authoritative state.
    #[cbor(n = 7)]
    SecretsState,
    /// The hub has the secrets daemon execute a transition the hub
    /// admitted. Answered with [`Reply::ProfileTransition`]. Served for no
    /// asker but the hub.
    #[cbor(n = 8)]
    TransitionExecute {
        #[cbor(n = 0)]
        intent: TransitionIntent,
    },
    /// The hub asks what the secrets daemon retains of a transition's
    /// execution. Executes nothing.
    #[cbor(n = 9)]
    TransitionExecutionLookup {
        #[cbor(n = 0)]
        intent: TransitionIntent,
    },
}

named_and_redacted! {
    SecretsRequest viewed SecretsRequestView<'_, '_> as SecretsOperation
    sensitive { SecretSet, FactorSubmit }
    transparent {
        SecretGet, SecretDelete, SecretList, VaultAuthQuery, Lock, SecretsState,
        TransitionExecute, TransitionExecutionLookup,
    }
}

/// The requests the hub serves itself: the profile daemon.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum HubRequest {
    // -- Profile activation --
    /// Activate or deactivate a profile, as the intent's `desired` states.
    #[cbor(n = 0)]
    ProfileTransition {
        #[cbor(n = 0)]
        intent: TransitionIntent,
    },
    #[cbor(n = 1)]
    ProfileTransitionLookup {
        #[cbor(n = 0)]
        intent: TransitionIntent,
    },
    /// Retrieve historical audit evidence for the exact immutable operation.
    #[cbor(n = 2)]
    ProfileReceiptLookup {
        #[cbor(n = 0)]
        intent: TransitionIntent,
    },
    #[cbor(n = 3)]
    ProfileList,
    #[cbor(n = 4)]
    SetDefaultProfile {
        #[cbor(n = 0)]
        profile_name: TrustProfileName,
    },

    // -- Status --
    #[cbor(n = 5)]
    Status,

    // -- Keys --
    /// Rotate every registered principal's key now.
    #[cbor(n = 6)]
    KeyRotation,
}

named_and_redacted! {
    HubRequest viewed HubRequestView<'_, '_> as HubOperation
    sensitive {}
    transparent {
        ProfileTransition, ProfileTransitionLookup, ProfileReceiptLookup, ProfileList,
        SetDefaultProfile, Status, KeyRotation,
    }
}

/// The requests the window manager daemon serves.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum WindowManagerRequest {
    #[cbor(n = 0)]
    WmListWindows,
    #[cbor(n = 1)]
    WmActivateWindow {
        #[cbor(n = 0)]
        window_id: Identifier,
    },
    /// The rows the picker's `?` shows: every open window, then every
    /// application a statically assigned key launches.
    #[cbor(n = 2)]
    WmHints,
    /// Show the overlay as `activation` states: the window switcher or the
    /// launcher, forward or backward.
    #[cbor(n = 3)]
    WmActivateOverlay {
        #[cbor(n = 0)]
        activation: OverlayRequest,
    },
}

named_and_redacted! {
    WindowManagerRequest viewed WindowManagerRequestView<'_, '_> as WindowManagerOperation
    sensitive {}
    transparent { WmListWindows, WmActivateWindow, WmHints, WmActivateOverlay }
}

/// A search of the launcher's catalog.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct LaunchQuery {
    #[cbor(n = 0)]
    pub query: Text,
    #[cbor(n = 1)]
    pub max_results: u32,
    /// Trust profile context for scoped frecency and launch environment.
    #[cbor(n = 2)]
    pub profile: Option<TrustProfileName>,
    /// The app ids of the requester's windows the query is matched
    /// against: each answered with the usage standing of the one
    /// application it resolves to.
    #[cbor(n = 3)]
    pub window_app_ids: Vec<Identifier>,
}

/// The application of window app id `app_id` was chosen from a search
/// for `query`: recorded as a use and as a choice for the query under
/// `profile` (the default profile when `None`), as a launch from the
/// search is. Recorded for the window manager only.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct LaunchChoice {
    #[cbor(n = 0)]
    pub app_id: Identifier,
    #[cbor(n = 1)]
    pub query: Text,
    #[cbor(n = 2)]
    pub profile: Option<TrustProfileName>,
}

/// The recorded usage of `profile` (the default profile when `None`),
/// each application's standing for `query` when one is given.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct LaunchUsage {
    #[cbor(n = 0)]
    pub profile: Option<TrustProfileName>,
    #[cbor(n = 1)]
    pub query: Option<Text>,
}

/// Forget `target` in the usage of `profile` (the default profile when
/// `None`).
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct LaunchForget {
    #[cbor(n = 0)]
    pub profile: Option<TrustProfileName>,
    #[cbor(n = 1)]
    pub target: ForgetTarget,
}

/// The requests the launcher daemon serves. Each is answered by a task of its
/// own, so each holds one value a task can be lent whole.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum LauncherRequest {
    #[cbor(n = 0)]
    LaunchQuery(LaunchQuery),
    #[cbor(n = 1)]
    LaunchChoice(LaunchChoice),
    #[cbor(n = 2)]
    LaunchUsage(LaunchUsage),
    #[cbor(n = 3)]
    LaunchForget(LaunchForget),
    #[cbor(n = 4)]
    LaunchExecute(LaunchExecuteRequest),
    /// Submit `profile`'s platform keyring factor. Asked by the window
    /// manager, whose sandbox grants no D-Bus bus: the launcher reads the
    /// KEK from the platform credential store, unwraps the master key, and
    /// submits it to the secrets daemon, so neither enters the window
    /// manager. The answer is the secrets daemon's own ([`Reply::Factor`],
    /// [`Reply::UnlockRejected`]), relayed, or
    /// [`Reply::KeyringUnlockFailed`].
    #[cbor(n = 5)]
    KeyringUnlock {
        #[cbor(n = 0)]
        profile: TrustProfileName,
    },
    /// Which application each `AppRole` resolves to on this desktop, from
    /// the desktop's own default-application records as they are now, and
    /// which application each of `launch_names` (the requester's launch
    /// names) resolves to in the launcher's catalog.
    #[cbor(n = 6)]
    LaunchDefaultApps {
        #[cbor(n = 0)]
        launch_names: Vec<Identifier>,
    },
}

named_and_redacted! {
    LauncherRequest viewed LauncherRequestView<'_, '_> as LauncherOperation
    sensitive {}
    transparent {
        LaunchQuery, LaunchChoice, LaunchUsage, LaunchForget, LaunchExecute, KeyringUnlock,
        LaunchDefaultApps,
    }
}

/// The requests the clipboard daemon serves.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ClipboardRequest {
    #[cbor(n = 0)]
    ClipboardHistory {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        limit: u32,
    },
    #[cbor(n = 1)]
    ClipboardClear {
        #[cbor(n = 0)]
        profile: TrustProfileName,
    },
    #[cbor(n = 2)]
    ClipboardGet {
        #[cbor(n = 0)]
        entry_id: ClipboardEntryId,
    },
}

named_and_redacted! {
    ClipboardRequest viewed ClipboardRequestView<'_, '_> as ClipboardOperation
    sensitive {}
    transparent { ClipboardHistory, ClipboardClear, ClipboardGet }
}

/// The requests the input daemon serves.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum InputRequest {
    #[cbor(n = 0)]
    InputLayersList,
    #[cbor(n = 1)]
    InputStatus,
}

named_and_redacted! {
    InputRequest as InputOperation
    sensitive {}
    transparent { InputLayersList, InputStatus }
}

/// The requests the snippets daemon serves.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum SnippetsRequest {
    #[cbor(n = 0)]
    SnippetList {
        #[cbor(n = 0)]
        profile: TrustProfileName,
    },
    #[cbor(n = 1)]
    SnippetExpand {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        trigger: Identifier,
    },
    #[cbor(n = 2)]
    SnippetAdd {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        trigger: Identifier,
        #[cbor(n = 2)]
        template: GuardedText,
    },
}

named_and_redacted! {
    SnippetsRequest viewed SnippetsRequestView<'_, '_> as SnippetsOperation
    sensitive { SnippetAdd }
    transparent { SnippetList, SnippetExpand }
}

/// The requests every daemon serves of itself ([`Request::Daemon`]).
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum DaemonRequest {
    /// The daemon's configuration observation and application state.
    /// Answered with [`Reply::ConfigStatus`] naming the same daemon.
    #[cbor(n = 0)]
    ConfigStatus,
}

named_and_redacted! {
    DaemonRequest as DaemonOperation
    sensitive {}
    transparent { ConfigStatus }
}

/// Historical proof or the reason it could not be supplied.
#[expect(
    clippy::large_enum_variant,
    reason = "the inline signed proof needs no second allocation on receipt"
)]
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum ReceiptResult {
    #[cbor(n = 0)]
    Found(super::AuditReceipt),
    #[cbor(n = 1)]
    Refused(TransitionFailure),
}

impl From<Result<super::AuditReceipt, TransitionFailure>> for ReceiptResult {
    fn from(result: Result<super::AuditReceipt, TransitionFailure>) -> Self {
        match result {
            Ok(receipt) => Self::Found(receipt),
            Err(failure) => Self::Refused(failure),
        }
    }
}

impl TransitionIntent {
    /// Borrow the correlated evidence. The profile verifier must still check
    /// both authorities and the exact intent and executor inside the record.
    ///
    /// # Errors
    /// Refuses unrelated replies and propagates a correlated lookup failure.
    pub fn receipt_in<'a>(
        &self,
        reply: &'a Reply,
    ) -> Result<&'a super::AuditReceipt, TransitionFailure> {
        let Reply::ProfileReceipt {
            operation_id,
            result,
        } = reply
        else {
            return Err(TransitionFailure::Conflict);
        };
        if *operation_id != self.operation_id {
            return Err(TransitionFailure::Conflict);
        }
        match result {
            ReceiptResult::Found(receipt) => Ok(receipt),
            ReceiptResult::Refused(failure) => Err(*failure),
        }
    }
}

/// How long a daemon has run, by its session's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct DaemonUptime {
    #[cbor(n = 0)]
    pub daemon_id: DaemonId,
    #[cbor(n = 1)]
    pub uptime_ms: u64,
}

/// What a daemon announced it runs under, by its service identity.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct EnforcementReport {
    #[cbor(n = 0)]
    pub daemon: Daemon,
    #[cbor(n = 1)]
    pub enforcement: DaemonEnforcement,
}

/// What the hub knows of itself, of the daemons in session with it and of
/// their vaults. One value, so its reader holds it whole.
#[derive(Debug, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct HubStatus {
    #[cbor(n = 0)]
    pub default_profile: TrustProfileName,
    #[cbor(n = 1)]
    pub daemon_uptimes_ms: Vec<DaemonUptime>,
    /// What the hub knows of the secrets daemon's vaults: its last account
    /// with its age, or that none is known.
    #[cbor(n = 2)]
    pub vaults: VaultsObserved,
    /// The enforcement of the profile daemon and of every daemon in session
    /// with the hub now, as each announced it ([`Event::DaemonStarted`]), in
    /// `Daemon::ALL` order. A daemon absent from it is not in session.
    #[cbor(n = 3)]
    pub enforcement: Vec<EnforcementReport>,
    /// The connections the profile daemon measures: each daemon's session
    /// with the hub, and the audit log's connections.
    #[cbor(n = 4)]
    pub connections: Connections,
}

/// The answer to a secret read: the secret under its own key, which the asker
/// holds to the key it asked for, or the denial.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum SecretRead {
    #[cbor(n = 0)]
    Found {
        #[cbor(n = 0)]
        key: SecretKey,
        #[cbor(n = 1)]
        value: SensitiveBytes,
    },
    #[cbor(n = 1)]
    Denied(SecretDenialReason),
}

/// The answer to a secret write or deletion.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum SecretChange {
    #[cbor(n = 0)]
    Done,
    #[cbor(n = 1)]
    Denied(SecretDenialReason),
}

impl From<Result<(), SecretDenialReason>> for SecretChange {
    fn from(result: Result<(), SecretDenialReason>) -> Self {
        match result {
            Ok(()) => Self::Done,
            Err(reason) => Self::Denied(reason),
        }
    }
}

/// The answer to a listing of a vault's keys.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum SecretKeys {
    #[cbor(n = 0)]
    Listed(Vec<SecretKey>),
    #[cbor(n = 1)]
    Denied(SecretDenialReason),
}

/// What a submitted factor did.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum FactorOutcome {
    /// Accepted, and every factor the policy asks for is held: the vault is
    /// unlocked.
    #[cbor(n = 0)]
    Unlocked,
    /// Accepted, and more is needed: each factor named, and that many more of
    /// any other enrolled one.
    #[cbor(n = 1)]
    MoreRequired {
        #[cbor(n = 0)]
        factors: Vec<AuthFactorId>,
        #[cbor(n = 1)]
        additional: u32,
    },
    #[cbor(n = 2)]
    Rejected(FactorFailure),
}

/// A clipboard entry's content and the type it was offered as.
#[derive(PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ClipboardContent {
    #[cbor(n = 0)]
    pub content: GuardedText,
    #[cbor(n = 1)]
    pub content_type: Text,
}

/// The answer to a [`Request`]. A request refused outright (not this
/// asker's to ask, not served, not answered in time) has no reply: the
/// session tells its asker the refusal and its reason.
///
/// It has one holder: [`Reply::SecretGet`] holds a secret.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum Reply {
    // -- Secrets --
    #[cbor(n = 0)]
    SecretGet(SecretRead),
    #[cbor(n = 1)]
    SecretSet(SecretChange),
    #[cbor(n = 2)]
    SecretDelete(SecretChange),
    #[cbor(n = 3)]
    SecretList(SecretKeys),

    // -- Profile activation --
    #[cbor(n = 4)]
    ProfileTransition {
        #[cbor(n = 0)]
        operation_id: TransitionId,
        #[cbor(n = 1)]
        result: TransitionResult,
    },
    /// Historical evidence; never conveys live authorization.
    #[cbor(n = 5)]
    ProfileReceipt {
        #[cbor(n = 0)]
        operation_id: TransitionId,
        #[cbor(n = 1)]
        result: ReceiptResult,
    },
    #[cbor(n = 6)]
    ProfileList {
        #[cbor(n = 0)]
        profiles: Vec<ProfileSummary>,
    },
    #[cbor(n = 7)]
    SetDefaultProfile {
        #[cbor(n = 0)]
        success: bool,
    },

    // -- Status --
    #[cbor(n = 8)]
    Status(HubStatus),

    // -- Unlock and lock --
    /// The unlock's preconditions were not met: distinct from an unlock
    /// that was tried and failed, so a wrong factor is never confused with
    /// an already unlocked vault.
    #[cbor(n = 9)]
    UnlockRejected {
        #[cbor(n = 0)]
        reason: UnlockRejectedReason,
        #[cbor(n = 1)]
        profile: Option<TrustProfileName>,
    },
    #[cbor(n = 10)]
    Lock {
        /// False when native work joined on the way failed. Every profile
        /// named is locked all the same.
        #[cbor(n = 0)]
        success: bool,
        /// Which profiles were locked.
        #[cbor(n = 1)]
        profiles_locked: Vec<TrustProfileName>,
    },
    #[cbor(n = 11)]
    Factor {
        /// Target profile.
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        outcome: FactorOutcome,
    },
    #[cbor(n = 12)]
    VaultAuth {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        /// Which factors are enrolled.
        #[cbor(n = 1)]
        enrolled_factors: Vec<AuthFactorId>,
        /// The vault's auth policy.
        #[cbor(n = 2)]
        auth_policy: AuthCombineMode,
        /// The factors a partial unlock in progress holds; absent when none
        /// is in progress.
        #[cbor(n = 3)]
        partial: Option<Vec<AuthFactorId>>,
    },
    /// The vault's authentication requirements could not be read. Carries
    /// no policy.
    #[cbor(n = 13)]
    VaultAuthFailed {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        error: EnrollmentFailure,
    },

    // -- State reconciliation --
    #[cbor(n = 14)]
    SecretsState {
        #[cbor(n = 0)]
        active_profiles: Vec<TrustProfileName>,
        /// Per-profile lock state; an error when the inventory could not
        /// be read.
        #[cbor(n = 1)]
        lock_state: VaultInventory,
    },

    // -- Window manager --
    #[cbor(n = 15)]
    WmListWindows {
        #[cbor(n = 0)]
        windows: Vec<Window>,
    },
    #[cbor(n = 16)]
    WmActivateWindow {
        #[cbor(n = 0)]
        success: bool,
    },
    #[cbor(n = 17)]
    WmHints {
        #[cbor(n = 0)]
        hints: Vec<HintEntry>,
    },
    /// The window manager took the overlay activation.
    #[cbor(n = 18)]
    WmActivateOverlay,

    // -- Launcher --
    #[cbor(n = 19)]
    LaunchQuery {
        /// The best matches, best first, up to the query's `max_results`.
        #[cbor(n = 0)]
        results: Vec<LaunchResult>,
        /// Every listed entry the query matched, `max_results` aside.
        #[cbor(n = 1)]
        matched: u32,
        /// Every listed entry searched.
        #[cbor(n = 2)]
        total: u32,
        /// The standing of each asked window app id that resolves to one
        /// application; an id resolving to none, or to several, has none.
        #[cbor(n = 3)]
        standings: Vec<AppStanding>,
    },
    /// Whether the choice was recorded: `false` when its app id resolves
    /// to no application or to several, or the record failed.
    #[cbor(n = 20)]
    LaunchChoice {
        #[cbor(n = 0)]
        recorded: bool,
    },
    /// The profile's usage, the applications chosen for the query first,
    /// then by frecency; or why it could not be read.
    #[cbor(n = 21)]
    LaunchUsage {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        usage: UsageResult,
    },
    /// The deletion count, a refusal before deletion, or an uncertain outcome.
    #[cbor(n = 22)]
    LaunchForget {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        forgotten: ForgetResult,
    },
    #[cbor(n = 23)]
    LaunchExecute {
        #[cbor(n = 0)]
        outcome: LaunchOutcome,
    },
    /// A submission with an unconfirmed answer may already have taken effect.
    #[cbor(n = 24)]
    KeyringUnlockFailed {
        #[cbor(n = 0)]
        profile: TrustProfileName,
        #[cbor(n = 1)]
        reason: KeyringFailure,
    },
    #[cbor(n = 25)]
    LaunchDefaultApps {
        #[cbor(n = 0)]
        resolved: ResolvedApps,
    },

    // -- Clipboard --
    #[cbor(n = 26)]
    ClipboardHistory {
        #[cbor(n = 0)]
        entries: Vec<ClipboardEntry>,
    },
    #[cbor(n = 27)]
    ClipboardClear {
        #[cbor(n = 0)]
        success: bool,
    },
    /// Absent for an entry that is unknown or expired.
    #[cbor(n = 28)]
    ClipboardGet {
        #[cbor(n = 0)]
        entry: Option<ClipboardContent>,
    },

    // -- Input --
    #[cbor(n = 29)]
    InputLayersList {
        #[cbor(n = 0)]
        layers: Vec<InputLayerInfo>,
    },
    #[cbor(n = 30)]
    InputStatus {
        #[cbor(n = 0)]
        active_layer: Identifier,
        #[cbor(n = 1)]
        grabbed_devices: Vec<Text>,
        #[cbor(n = 2)]
        remapping_active: bool,
    },

    // -- Snippets --
    #[cbor(n = 31)]
    SnippetList {
        #[cbor(n = 0)]
        snippets: Vec<SnippetInfo>,
    },
    #[cbor(n = 32)]
    SnippetExpand {
        #[cbor(n = 0)]
        expanded: Option<GuardedText>,
    },
    #[cbor(n = 33)]
    SnippetAdd {
        #[cbor(n = 0)]
        success: bool,
    },

    // -- Keys --
    /// The rotation began, unless a failure is stated.
    #[cbor(n = 34)]
    KeyRotation {
        #[cbor(n = 0)]
        error: Option<RotationFailure>,
    },

    // -- Every daemon --
    /// `daemon` is the daemon that answers, which is the daemon asked.
    #[cbor(n = 35)]
    ConfigStatus {
        #[cbor(n = 0)]
        daemon: Daemon,
        #[cbor(n = 1)]
        status: ConfigConsumerStatus,
    },
}

named_and_redacted! {
    Reply as ReplyKind
    sensitive { SecretGet, ClipboardHistory, ClipboardGet, SnippetList, SnippetExpand }
    transparent {
        SecretSet, SecretDelete, SecretList, ProfileTransition, ProfileReceipt, ProfileList,
        SetDefaultProfile, Status, UnlockRejected, Lock, Factor, VaultAuth, VaultAuthFailed,
        SecretsState, WmListWindows, WmActivateWindow, WmHints, WmActivateOverlay, LaunchQuery,
        LaunchChoice, LaunchUsage, LaunchForget, LaunchExecute, KeyringUnlockFailed,
        LaunchDefaultApps, ClipboardClear, InputLayersList, InputStatus, SnippetAdd, KeyRotation,
        ConfigStatus,
    }
}

/// An announcement, published on its topic ([`Event::name`]) to every
/// subscriber. Not answered.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum Event {
    // -- Window manager --
    #[cbor(n = 0)]
    WindowFocused {
        #[cbor(n = 0)]
        window_id: WindowId,
        #[cbor(n = 1)]
        app_id: AppId,
        #[cbor(n = 2)]
        workspace_id: CompositorWorkspaceId,
    },
    #[cbor(n = 1)]
    WindowMoved {
        #[cbor(n = 0)]
        window_id: WindowId,
        #[cbor(n = 1)]
        from_workspace: CompositorWorkspaceId,
        #[cbor(n = 2)]
        to_workspace: CompositorWorkspaceId,
    },
    #[cbor(n = 2)]
    WorkspaceSwitched {
        #[cbor(n = 0)]
        from: CompositorWorkspaceId,
        #[cbor(n = 1)]
        to: CompositorWorkspaceId,
        #[cbor(n = 2)]
        monitor_id: MonitorId,
    },
    #[cbor(n = 3)]
    LayoutChanged {
        #[cbor(n = 0)]
        workspace_id: CompositorWorkspaceId,
        #[cbor(n = 1)]
        layout_name: Identifier,
    },
    #[cbor(n = 4)]
    WmOverlayShown,
    #[cbor(n = 5)]
    WmOverlayDismissed,

    // -- Profile --
    #[cbor(n = 6)]
    ProfileActivationBegun {
        #[cbor(n = 0)]
        target: ProfileId,
        #[cbor(n = 1)]
        trigger: Identifier,
    },
    #[cbor(n = 7)]
    ProfileActivated {
        #[cbor(n = 0)]
        target: ProfileId,
        #[cbor(n = 1)]
        duration_ms: u32,
    },
    #[cbor(n = 8)]
    ProfileDeactivationBegun {
        #[cbor(n = 0)]
        target: ProfileId,
    },
    #[cbor(n = 9)]
    ProfileDeactivated {
        #[cbor(n = 0)]
        target: ProfileId,
        #[cbor(n = 1)]
        duration_ms: u32,
    },
    #[cbor(n = 10)]
    ProfileActivationFailed {
        #[cbor(n = 0)]
        target: ProfileId,
        #[cbor(n = 1)]
        reason: ProfileFailure,
    },
    /// A profile deactivation did not complete: the secrets daemon
    /// rejected it, or did not confirm it and the hub reconciles with its
    /// state.
    #[cbor(n = 11)]
    ProfileDeactivationFailed {
        #[cbor(n = 0)]
        target: ProfileId,
        #[cbor(n = 1)]
        reason: ProfileFailure,
    },
    #[cbor(n = 12)]
    DefaultProfileChanged {
        #[cbor(n = 0)]
        previous: ProfileId,
        #[cbor(n = 1)]
        current: ProfileId,
    },
    #[cbor(n = 13)]
    ContextChanged {
        #[cbor(n = 0)]
        changed_signals: Vec<Identifier>,
    },

    // -- Clipboard --
    #[cbor(n = 14)]
    ClipboardChanged {
        #[cbor(n = 0)]
        entry_id: ClipboardEntryId,
        #[cbor(n = 1)]
        sensitivity: SensitivityClass,
        #[cbor(n = 2)]
        content_type: Text,
        #[cbor(n = 3)]
        profile_id: ProfileId,
    },
    #[cbor(n = 15)]
    ClipboardEntryExpired {
        #[cbor(n = 0)]
        entry_id: ClipboardEntryId,
    },
    #[cbor(n = 16)]
    ClipboardScopeSealed {
        #[cbor(n = 0)]
        profile_id: ProfileId,
    },

    // -- Input --
    #[cbor(n = 17)]
    HotkeyFired {
        #[cbor(n = 0)]
        sequence: Text,
        #[cbor(n = 1)]
        layer: Identifier,
        #[cbor(n = 2)]
        action: Identifier,
    },
    #[cbor(n = 18)]
    LayerChanged {
        #[cbor(n = 0)]
        from: Identifier,
        #[cbor(n = 1)]
        to: Identifier,
        #[cbor(n = 2)]
        trigger_app: Option<AppId>,
    },
    #[cbor(n = 19)]
    MacroTriggered {
        #[cbor(n = 0)]
        macro_id: Identifier,
        #[cbor(n = 1)]
        expansion_preview: GuardedText,
    },

    // -- Secrets --
    #[cbor(n = 20)]
    SecretResolved {
        #[cbor(n = 0)]
        secret_ref: Identifier,
        #[cbor(n = 1)]
        ttl_remaining_s: u32,
    },
    #[cbor(n = 21)]
    SecretExpired {
        #[cbor(n = 0)]
        secret_ref: Identifier,
    },
    #[cbor(n = 22)]
    SsoSessionExpired {
        #[cbor(n = 0)]
        profile_id: ProfileId,
        #[cbor(n = 1)]
        provider: Identifier,
    },
    /// `profile`'s vault was unlocked.
    #[cbor(n = 23)]
    VaultUnlocked {
        #[cbor(n = 0)]
        profile: TrustProfileName,
    },
    /// The vaults of `profiles` were locked; empty means every vault.
    #[cbor(n = 24)]
    VaultsLocked {
        #[cbor(n = 0)]
        profiles: Vec<TrustProfileName>,
    },
    /// A secret operation was attempted or completed. Published by the
    /// secrets daemon after each secret request, for the hub's audit log.
    /// Never includes the secret value: metadata only.
    #[cbor(n = 25)]
    SecretOperationAudit {
        #[cbor(n = 0)]
        action: SecretAction,
        /// Trust profile the operation targeted.
        #[cbor(n = 1)]
        profile: TrustProfileName,
        /// Secret key name (None for list operations).
        #[cbor(n = 2)]
        key: Option<SecretKey>,
        /// `DaemonId` of the requester.
        #[cbor(n = 3)]
        requester: DaemonId,
        /// The requester as the hub admitted it.
        #[cbor(n = 4)]
        requester_principal: Principal,
        #[cbor(n = 5)]
        outcome: SecretOutcome,
    },

    // -- Launcher --
    #[cbor(n = 26)]
    AppLaunched {
        #[cbor(n = 0)]
        app_id: AppId,
        #[cbor(n = 1)]
        launch_action: Identifier,
        #[cbor(n = 2)]
        profile_id: ProfileId,
    },
    #[cbor(n = 27)]
    QuerySubmitted {
        #[cbor(n = 0)]
        query: Text,
        #[cbor(n = 1)]
        result_count: u32,
        #[cbor(n = 2)]
        latency_ms: u32,
    },

    // -- System --
    #[cbor(n = 28)]
    DaemonStarted {
        #[cbor(n = 0)]
        daemon_id: DaemonId,
        #[cbor(n = 1)]
        announcement: DaemonAnnouncement,
    },
    #[cbor(n = 29)]
    DaemonStopped {
        #[cbor(n = 0)]
        daemon_id: DaemonId,
        #[cbor(n = 1)]
        reason: DaemonStop,
    },
    /// The hub announces a new public key for a principal, which reads its
    /// new keypair and dials again within the grace period.
    #[cbor(n = 30)]
    KeyRotationPending {
        /// The principal whose key is being rotated.
        #[cbor(n = 0)]
        principal: Principal,
        /// The new X25519 public key.
        #[cbor(n = 1)]
        new_pubkey: FixedBytes<32>,
        /// Grace period in seconds before the old key is revoked.
        #[cbor(n = 2)]
        grace_period_s: u32,
    },
    /// The registry holds the principal's new key alone.
    #[cbor(n = 31)]
    KeyRotationComplete {
        #[cbor(n = 0)]
        principal: Principal,
    },
    #[cbor(n = 32)]
    ConfigReloaded {
        #[cbor(n = 0)]
        daemon_id: DaemonId,
        #[cbor(n = 1)]
        revision: ConfigRevision,
    },
    #[cbor(n = 33)]
    PolicyApplied {
        #[cbor(n = 0)]
        source: Identifier,
        #[cbor(n = 1)]
        locked_keys: Vec<Identifier>,
    },

    // -- Agent lifecycle --
    #[cbor(n = 34)]
    AgentConnected {
        #[cbor(n = 0)]
        agent_id: AgentId,
        #[cbor(n = 1)]
        agent_type: AgentType,
        #[cbor(n = 2)]
        attestations: Vec<AttestationType>,
    },
    #[cbor(n = 35)]
    AgentDisconnected {
        #[cbor(n = 0)]
        agent_id: AgentId,
        #[cbor(n = 1)]
        reason: AgentDisconnect,
    },

    // -- Namespace lifecycle --
    #[cbor(n = 36)]
    InstallationCreated {
        #[cbor(n = 0)]
        id: InstallationId,
        #[cbor(n = 1)]
        org: Option<OrganizationNamespace>,
        #[cbor(n = 2)]
        machine_binding_present: bool,
    },

    // -- Authorization broker (defined, not exercised) --
    #[cbor(n = 37)]
    AuthorizationRequired {
        #[cbor(n = 0)]
        request_id: AuthorizationRequestId,
        #[cbor(n = 1)]
        operation: Operation,
        #[cbor(n = 2)]
        missing_attestations: Vec<AttestationType>,
        #[cbor(n = 3)]
        expires_at: Timestamp,
    },
    #[cbor(n = 38)]
    AuthorizationGrant {
        #[cbor(n = 0)]
        request_id: AuthorizationRequestId,
        #[cbor(n = 1)]
        delegator: AgentId,
        #[cbor(n = 2)]
        scope: CapabilitySet,
        #[cbor(n = 3)]
        ttl_seconds: u32,
        #[cbor(n = 4)]
        point_of_use_filter: Option<OciReference>,
    },
    #[cbor(n = 39)]
    AuthorizationDenied {
        #[cbor(n = 0)]
        request_id: AuthorizationRequestId,
        #[cbor(n = 1)]
        reason: AuthorizationDenial,
    },
    #[cbor(n = 40)]
    AuthorizationTimeout {
        #[cbor(n = 0)]
        request_id: AuthorizationRequestId,
    },
    #[cbor(n = 41)]
    DelegationRevoked {
        #[cbor(n = 0)]
        delegation_id: DelegationId,
        #[cbor(n = 1)]
        revoker: AgentId,
        #[cbor(n = 2)]
        reason: DelegationRevocation,
    },
    #[cbor(n = 42)]
    HeartbeatRenewed {
        #[cbor(n = 0)]
        delegation_id: DelegationId,
        #[cbor(n = 1)]
        renewal_source: AgentId,
        #[cbor(n = 2)]
        next_deadline: Timestamp,
    },

    // -- Federation (defined, not exercised) --
    #[cbor(n = 43)]
    FederationSessionEstablished {
        #[cbor(n = 0)]
        session_id: FederationSessionId,
        #[cbor(n = 1)]
        remote_installation: InstallationId,
    },
    #[cbor(n = 44)]
    FederationSessionTerminated {
        #[cbor(n = 0)]
        session_id: FederationSessionId,
        #[cbor(n = 1)]
        reason: FederationTermination,
    },

    // -- Device posture --
    #[cbor(n = 45)]
    PostureEvaluated {
        #[cbor(n = 0)]
        secure_boot: Option<bool>,
        #[cbor(n = 1)]
        disk_encrypted: Option<bool>,
        #[cbor(n = 2)]
        screen_locked: Option<bool>,
        #[cbor(n = 3)]
        composite: super::PerMille,
    },
}

named_and_redacted! {
    Event viewed EventView<'_, '_> as EventKind
    sensitive { MacroTriggered }
    transparent {
        WindowFocused, WindowMoved, WorkspaceSwitched, LayoutChanged, WmOverlayShown,
        WmOverlayDismissed, ProfileActivationBegun, ProfileActivated, ProfileDeactivationBegun,
        ProfileDeactivated, ProfileActivationFailed, ProfileDeactivationFailed,
        DefaultProfileChanged, ContextChanged, ClipboardChanged, ClipboardEntryExpired,
        ClipboardScopeSealed, HotkeyFired, LayerChanged, SecretResolved, SecretExpired,
        SsoSessionExpired, VaultUnlocked, VaultsLocked, SecretOperationAudit, AppLaunched,
        QuerySubmitted, DaemonStarted, DaemonStopped, KeyRotationPending, KeyRotationComplete,
        ConfigReloaded, PolicyApplied, AgentConnected, AgentDisconnected, InstallationCreated,
        AuthorizationRequired, AuthorizationGrant, AuthorizationDenied, AuthorizationTimeout,
        DelegationRevoked, HeartbeatRenewed, FederationSessionEstablished,
        FederationSessionTerminated, PostureEvaluated,
    }
}
