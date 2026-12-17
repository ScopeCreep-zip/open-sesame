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
//! Every enum is externally tagged (serde's default): postcard encodes the
//! variant index and then every field positionally, so each field is
//! always present and a message is decoded only by binaries built from the
//! same source.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use uuid::Uuid;

use super::auth::{AuthCombineMode, AuthFactorId};
use super::config::{ConfigConsumerStatus, ConfigRevision};
use super::connection::Connections;
use super::constants::Timestamp;
use super::daemon::{Daemon, DaemonAnnouncement};
use super::default_apps::ResolvedApps;
use super::denial::{LaunchOutcome, SecretDenialReason, UnlockRejectedReason};
use super::ids::{
    AgentId, AppId, ClipboardEntryId, CompositorWorkspaceId, DaemonId, MonitorId, ProfileId,
    WindowId,
};
use super::lifecycle::{TransitionFailure, TransitionIntent, TransitionStatus};
use super::oci::OciReference;
use super::overlay::OverlayRequest;
use super::profile::TrustProfileName;
use super::rpc::{
    AppStanding, ClipboardEntry, ForgetTarget, HintEntry, InputLayerInfo, LaunchExecuteRequest,
    LaunchResult, ProfileSummary, SnippetInfo, UsageEntry, VaultsObserved,
};
use super::sandbox::DaemonEnforcement;
use super::security::{
    AgentType, AttestationType, CapabilitySet, InstallationId, OrganizationNamespace,
    SensitivityClass,
};
use super::sensitive::SensitiveBytes;
use super::window::Window;

/// A request, asked of the daemon that serves it, which answers once.
///
/// The variant names the server and holds that server's own request. A
/// router matches the servers; a server matches every request of its own
/// and is handed no other's. Neither match has a wildcard arm.
///
/// Not `Clone`: a request may hold a secret ([`SecretsRequest`]), and a
/// secret has one holder.
#[derive(Serialize, Deserialize)]
pub enum Request {
    Secrets(SecretsRequest),
    Hub(HubRequest),
    WindowManager(WindowManagerRequest),
    Launcher(LauncherRequest),
    Clipboard(ClipboardRequest),
    Input(InputRequest),
    Snippets(SnippetsRequest),
    /// A request every daemon serves of itself, asked of `daemon`.
    Daemon {
        daemon: Daemon,
        request: DaemonRequest,
    },
}

impl Request {
    /// The daemon that serves the request: the one statement of request
    /// ownership.
    #[must_use]
    pub const fn server(&self) -> Daemon {
        match self {
            Self::Secrets(_) => Daemon::Secrets,
            Self::Hub(_) => Daemon::Profile,
            Self::WindowManager(_) => Daemon::Wm,
            Self::Launcher(_) => Daemon::Launcher,
            Self::Clipboard(_) => Daemon::Clipboard,
            Self::Input(_) => Daemon::Input,
            Self::Snippets(_) => Daemon::Snippets,
            Self::Daemon { daemon, .. } => *daemon,
        }
    }

    /// The request's name, read without formatting or inspecting a field.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Secrets(request) => request.name(),
            Self::Hub(request) => request.name(),
            Self::WindowManager(request) => request.name(),
            Self::Launcher(request) => request.name(),
            Self::Clipboard(request) => request.name(),
            Self::Input(request) => request.name(),
            Self::Snippets(request) => request.name(),
            Self::Daemon { request, .. } => request.name(),
        }
    }
}

/// Prints as the request it holds: no secret is printed.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secrets(request) => request.fmt(f),
            Self::Hub(request) => request.fmt(f),
            Self::WindowManager(request) => request.fmt(f),
            Self::Launcher(request) => request.fmt(f),
            Self::Clipboard(request) => request.fmt(f),
            Self::Input(request) => request.fmt(f),
            Self::Snippets(request) => request.fmt(f),
            Self::Daemon { daemon, request } => f
                .debug_struct("Daemon")
                .field("daemon", daemon)
                .field("request", request)
                .finish(),
        }
    }
}

macro_rules! served_by {
    ($($server:ident($request:ident)),* $(,)?) => {$(
        impl From<$request> for Request {
            fn from(request: $request) -> Self {
                Self::$server(request)
            }
        }
    )*};
}

served_by! {
    Secrets(SecretsRequest),
    Hub(HubRequest),
    WindowManager(WindowManagerRequest),
    Launcher(LauncherRequest),
    Clipboard(ClipboardRequest),
    Input(InputRequest),
    Snippets(SnippetsRequest),
}

/// The requests the secrets daemon serves. Every request that names a
/// vault is scoped by trust profile name.
///
/// Not `Clone`: two of its requests hold a secret ([`SensitiveBytes`]),
/// which is moved to its one reader.
#[derive(Serialize, Deserialize)]
pub enum SecretsRequest {
    SecretGet {
        profile: TrustProfileName,
        key: String,
    },
    SecretSet {
        profile: TrustProfileName,
        key: String,
        /// Secret value bytes, in the clear inside the session's own
        /// encryption.
        value: SensitiveBytes,
    },
    SecretDelete {
        profile: TrustProfileName,
        key: String,
    },
    SecretList {
        profile: TrustProfileName,
    },

    // -- Unlock and lock --
    /// Submit a single authentication factor for vault unlock: the one
    /// unlock request. Supports partial multi-factor unlock; answered by
    /// [`Reply::Factor`], or [`Reply::UnlockRejected`] when the vault is
    /// already unlocked.
    FactorSubmit {
        /// Which factor is being submitted.
        factor_id: AuthFactorId,
        /// The factor's contribution: pre-derived master key (for any/policy
        /// mode) or factor piece (for all mode).
        key_material: SensitiveBytes,
        /// Target profile.
        profile: TrustProfileName,
        /// Audit metadata from the backend (e.g., SSH fingerprint).
        audit_metadata: BTreeMap<String, String>,
    },
    /// Query what factors a vault requires for unlock.
    VaultAuthQuery {
        profile: TrustProfileName,
    },
    Lock {
        /// Target profile. None = lock all vaults.
        profile: Option<TrustProfileName>,
    },

    // -- State reconciliation --
    /// The hub asks for the secrets daemon's authoritative state.
    SecretsState,
    /// The hub has the secrets daemon execute a transition the hub
    /// admitted. Answered with [`Reply::ProfileTransition`]. Served for no
    /// asker but the hub.
    TransitionExecute {
        intent: TransitionIntent,
    },
    /// The hub asks what the secrets daemon retains of a transition's
    /// execution. Executes nothing.
    TransitionExecutionLookup {
        intent: TransitionIntent,
    },
}

/// The requests the hub serves itself: the profile daemon.
#[derive(Clone, Serialize, Deserialize)]
pub enum HubRequest {
    // -- Profile activation --
    /// Activate or deactivate a profile, as the intent's `desired` states.
    ProfileTransition {
        intent: TransitionIntent,
    },
    ProfileTransitionLookup {
        intent: TransitionIntent,
    },
    /// Retrieve historical audit evidence for the exact immutable operation.
    ProfileReceiptLookup {
        intent: TransitionIntent,
    },
    ProfileList,
    SetDefaultProfile {
        profile_name: TrustProfileName,
    },

    // -- Status --
    Status,

    // -- Keys --
    /// Rotate every registered principal's key now.
    KeyRotation,
}

/// The requests the window manager daemon serves.
#[derive(Clone, Serialize, Deserialize)]
pub enum WindowManagerRequest {
    WmListWindows,
    WmActivateWindow {
        window_id: String,
    },
    /// The rows the picker's `?` shows: every open window, then every
    /// application a statically assigned key launches.
    WmHints,
    /// Show the overlay as `activation` states: the window switcher or the
    /// launcher, forward or backward.
    WmActivateOverlay {
        activation: OverlayRequest,
    },
}

/// The requests the launcher daemon serves.
#[derive(Clone, Serialize, Deserialize)]
pub enum LauncherRequest {
    LaunchQuery {
        query: String,
        max_results: u32,
        /// Trust profile context for scoped frecency and launch environment.
        profile: Option<TrustProfileName>,
        /// The app ids of the requester's windows the query is matched
        /// against: each answered with the usage standing of the one
        /// application it resolves to.
        window_app_ids: Vec<String>,
    },
    /// The application of window app id `app_id` was chosen from a search
    /// for `query`: recorded as a use and as a choice for the query under
    /// `profile` (the default profile when `None`), as a launch from the
    /// search is. Recorded for the window manager only.
    LaunchChoice {
        app_id: String,
        query: String,
        profile: Option<TrustProfileName>,
    },
    /// The recorded usage of `profile` (the default profile when `None`),
    /// each application's standing for `query` when one is given.
    LaunchUsage {
        profile: Option<TrustProfileName>,
        query: Option<String>,
    },
    /// Forget `target` in the usage of `profile` (the default profile when
    /// `None`).
    LaunchForget {
        profile: Option<TrustProfileName>,
        target: ForgetTarget,
    },
    LaunchExecute {
        request: LaunchExecuteRequest,
    },
    /// Submit `profile`'s platform keyring factor. Asked by the window
    /// manager, whose sandbox grants no D-Bus bus: the launcher reads the
    /// KEK from the platform credential store, unwraps the master key, and
    /// submits it to the secrets daemon, so neither enters the window
    /// manager. The answer is the secrets daemon's own ([`Reply::Factor`],
    /// [`Reply::UnlockRejected`]), relayed, or
    /// [`Reply::KeyringUnlockFailed`].
    KeyringUnlock {
        profile: TrustProfileName,
    },
    /// Which application each `AppRole` resolves to on this desktop, from
    /// the desktop's own default-application records as they are now, and
    /// which application each of `launch_names` (the requester's launch
    /// names) resolves to in the launcher's catalog.
    LaunchDefaultApps {
        launch_names: Vec<String>,
    },
}

/// The requests the clipboard daemon serves.
#[derive(Clone, Serialize, Deserialize)]
pub enum ClipboardRequest {
    ClipboardHistory {
        profile: TrustProfileName,
        limit: u32,
    },
    ClipboardClear {
        profile: TrustProfileName,
    },
    ClipboardGet {
        entry_id: ClipboardEntryId,
    },
}

/// The requests the input daemon serves.
#[derive(Clone, Serialize, Deserialize)]
pub enum InputRequest {
    InputLayersList,
    InputStatus,
}

/// The requests the snippets daemon serves.
#[derive(Clone, Serialize, Deserialize)]
pub enum SnippetsRequest {
    SnippetList {
        profile: TrustProfileName,
    },
    SnippetExpand {
        profile: TrustProfileName,
        trigger: String,
    },
    SnippetAdd {
        profile: TrustProfileName,
        trigger: String,
        template: String,
    },
}

/// The requests every daemon serves of itself ([`Request::Daemon`]).
#[derive(Clone, Serialize, Deserialize)]
pub enum DaemonRequest {
    /// The daemon's configuration observation and application state.
    /// Answered with [`Reply::ConfigStatus`] naming the same daemon.
    ConfigStatus,
}

/// The answer to a [`Request`]. A request refused outright (not this
/// asker's to ask, not served, not answered in time) has no reply: the
/// session tells its asker the refusal and its reason.
///
/// Not `Clone`: [`Reply::SecretGet`] holds a secret.
#[derive(Serialize, Deserialize)]
pub enum Reply {
    // -- Secrets --
    SecretGet {
        key: String,
        value: SensitiveBytes,
        /// `None` = success, `Some` = denied.
        denial: Option<SecretDenialReason>,
    },
    SecretSet {
        success: bool,
        denial: Option<SecretDenialReason>,
    },
    SecretDelete {
        success: bool,
        denial: Option<SecretDenialReason>,
    },
    SecretList {
        keys: Vec<String>,
        denial: Option<SecretDenialReason>,
    },

    // -- Profile activation --
    ProfileTransition {
        operation_id: Uuid,
        result: Result<TransitionStatus, TransitionFailure>,
    },
    /// JSON-encoded public audit receipt; never conveys live authorization.
    ProfileReceipt {
        operation_id: Uuid,
        result: Result<Vec<u8>, TransitionFailure>,
    },
    ProfileList {
        profiles: Vec<ProfileSummary>,
    },
    SetDefaultProfile {
        success: bool,
    },

    // -- Status --
    Status {
        default_profile: TrustProfileName,
        daemon_uptimes_ms: Vec<(DaemonId, u64)>,
        /// What the hub knows of the secrets daemon's vaults: its last
        /// account with its age, or that none is known.
        vaults: VaultsObserved,
        /// The enforcement of the profile daemon and of every daemon in
        /// session with the hub now, as each announced it
        /// ([`Event::DaemonStarted`]), in `Daemon::ALL` order. A daemon
        /// absent from it is not in session.
        enforcement: Vec<(Daemon, DaemonEnforcement)>,
        /// The connections the profile daemon measures: each daemon's
        /// session with the hub, and the audit log's connections.
        connections: Connections,
    },

    // -- Unlock and lock --
    /// The unlock's preconditions were not met: distinct from an unlock
    /// that was tried and failed, so a wrong factor is never confused with
    /// an already unlocked vault.
    UnlockRejected {
        reason: UnlockRejectedReason,
        profile: Option<TrustProfileName>,
    },
    Lock {
        success: bool,
        /// Which profiles were locked.
        profiles_locked: Vec<TrustProfileName>,
    },
    Factor {
        /// Whether this factor was accepted.
        accepted: bool,
        /// If accepted and all factors satisfied: the vault is unlocked.
        unlock_complete: bool,
        /// Which factors are still needed (empty if `unlock_complete`).
        remaining_factors: Vec<AuthFactorId>,
        /// How many additional factors are still needed.
        remaining_additional: u32,
        /// Target profile.
        profile: TrustProfileName,
        /// Error message if not accepted.
        error: Option<String>,
    },
    VaultAuth {
        profile: TrustProfileName,
        /// Which factors are enrolled.
        enrolled_factors: Vec<AuthFactorId>,
        /// The vault's auth policy.
        auth_policy: AuthCombineMode,
        /// Whether a partial unlock is in progress.
        partial_in_progress: bool,
        /// If partial in progress, which factors have been received.
        received_factors: Vec<AuthFactorId>,
    },
    /// The vault's authentication requirements could not be read. Carries
    /// no policy.
    VaultAuthFailed {
        profile: TrustProfileName,
        error: String,
    },

    // -- State reconciliation --
    SecretsState {
        /// True if ALL vaults are locked.
        locked: bool,
        active_profiles: Vec<TrustProfileName>,
        /// Per-profile lock state; an error when the inventory could not
        /// be read.
        lock_state: Result<BTreeMap<TrustProfileName, bool>, String>,
    },

    // -- Window manager --
    WmListWindows {
        windows: Vec<Window>,
    },
    WmActivateWindow {
        success: bool,
    },
    WmHints {
        hints: Vec<HintEntry>,
    },
    /// The window manager took the overlay activation.
    WmActivateOverlay,

    // -- Launcher --
    LaunchQuery {
        /// The best matches, best first, up to the query's `max_results`.
        results: Vec<LaunchResult>,
        /// Every listed entry the query matched, `max_results` aside.
        matched: u32,
        /// Every listed entry searched.
        total: u32,
        /// The standing of each asked window app id that resolves to one
        /// application; an id resolving to none, or to several, has none.
        standings: Vec<AppStanding>,
    },
    /// Whether the choice was recorded: `false` when its app id resolves
    /// to no application or to several, or the record failed.
    LaunchChoice {
        recorded: bool,
    },
    /// The profile's usage, the applications chosen for the query first,
    /// then by frecency; or why it could not be read.
    LaunchUsage {
        profile: TrustProfileName,
        usage: Result<Vec<UsageEntry>, String>,
    },
    /// How many records were forgotten; or why nothing was.
    LaunchForget {
        profile: TrustProfileName,
        forgotten: Result<u32, String>,
    },
    LaunchExecute {
        outcome: LaunchOutcome,
    },
    /// The launcher could not read or submit `profile`'s platform keyring
    /// factor; the secrets daemon was not asked.
    KeyringUnlockFailed {
        profile: TrustProfileName,
        reason: String,
    },
    LaunchDefaultApps {
        resolved: ResolvedApps,
    },

    // -- Clipboard --
    ClipboardHistory {
        entries: Vec<ClipboardEntry>,
    },
    ClipboardClear {
        success: bool,
    },
    ClipboardGet {
        content: Option<String>,
        content_type: Option<String>,
    },

    // -- Input --
    InputLayersList {
        layers: Vec<InputLayerInfo>,
    },
    InputStatus {
        active_layer: String,
        grabbed_devices: Vec<String>,
        remapping_active: bool,
    },

    // -- Snippets --
    SnippetList {
        snippets: Vec<SnippetInfo>,
    },
    SnippetExpand {
        expanded: Option<String>,
    },
    SnippetAdd {
        success: bool,
    },

    // -- Keys --
    KeyRotation {
        success: bool,
        error: Option<String>,
    },

    // -- Every daemon --
    /// `daemon` is the daemon that answers, which is the daemon asked.
    ConfigStatus {
        daemon: Daemon,
        status: ConfigConsumerStatus,
    },
}

/// An announcement, published on its topic ([`Event::name`]) to every
/// subscriber. Not answered.
#[derive(Clone, Serialize, Deserialize)]
pub enum Event {
    // -- Window manager --
    WindowFocused {
        window_id: WindowId,
        app_id: AppId,
        workspace_id: CompositorWorkspaceId,
    },
    WindowMoved {
        window_id: WindowId,
        from_workspace: CompositorWorkspaceId,
        to_workspace: CompositorWorkspaceId,
    },
    WorkspaceSwitched {
        from: CompositorWorkspaceId,
        to: CompositorWorkspaceId,
        monitor_id: MonitorId,
    },
    LayoutChanged {
        workspace_id: CompositorWorkspaceId,
        layout_name: String,
    },
    WmOverlayShown,
    WmOverlayDismissed,

    // -- Profile --
    ProfileActivationBegun {
        target: ProfileId,
        trigger: String,
    },
    ProfileActivated {
        target: ProfileId,
        duration_ms: u32,
    },
    ProfileDeactivationBegun {
        target: ProfileId,
    },
    ProfileDeactivated {
        target: ProfileId,
        duration_ms: u32,
    },
    ProfileActivationFailed {
        target: ProfileId,
        reason: String,
    },
    /// A profile deactivation did not complete: the secrets daemon
    /// rejected it, or did not confirm it and the hub reconciles with its
    /// state.
    ProfileDeactivationFailed {
        target: ProfileId,
        reason: String,
    },
    DefaultProfileChanged {
        previous: ProfileId,
        current: ProfileId,
    },
    ContextChanged {
        changed_signals: Vec<String>,
    },

    // -- Clipboard --
    ClipboardChanged {
        entry_id: ClipboardEntryId,
        sensitivity: SensitivityClass,
        content_type: String,
        profile_id: ProfileId,
    },
    ClipboardEntryExpired {
        entry_id: ClipboardEntryId,
    },
    ClipboardScopeSealed {
        profile_id: ProfileId,
    },

    // -- Input --
    HotkeyFired {
        sequence: String,
        layer: String,
        action: String,
    },
    LayerChanged {
        from: String,
        to: String,
        trigger_app: Option<AppId>,
    },
    MacroTriggered {
        macro_id: String,
        expansion_preview: String,
    },

    // -- Secrets --
    SecretResolved {
        secret_ref: String,
        ttl_remaining_s: u32,
    },
    SecretExpired {
        secret_ref: String,
    },
    SsoSessionExpired {
        profile_id: ProfileId,
        provider: String,
    },
    /// `profile`'s vault was unlocked.
    VaultUnlocked {
        profile: TrustProfileName,
    },
    /// The vaults of `profiles` were locked; empty means every vault.
    VaultsLocked {
        profiles: Vec<TrustProfileName>,
    },
    /// A secret operation was attempted or completed. Published by the
    /// secrets daemon after each secret request, for the hub's audit log.
    /// Never includes the secret value: metadata only.
    SecretOperationAudit {
        /// The type of operation: "get", "set", "delete", "list".
        action: String,
        /// Trust profile the operation targeted.
        profile: TrustProfileName,
        /// Secret key name (None for list operations).
        key: Option<String>,
        /// `DaemonId` of the requester.
        requester: DaemonId,
        /// The requester's name as the hub stated it (if known).
        requester_name: Option<String>,
        /// Outcome: "success", "denied-locked",
        /// "denied-profile-not-active", "denied-acl", "rate-limited",
        /// "not-found", "denied-invalid-key", "failed", "empty".
        outcome: String,
    },

    // -- Launcher --
    AppLaunched {
        app_id: AppId,
        launch_action: String,
        profile_id: ProfileId,
    },
    QuerySubmitted {
        query: String,
        result_count: u32,
        latency_ms: u32,
    },

    // -- System --
    DaemonStarted {
        daemon_id: DaemonId,
        announcement: DaemonAnnouncement,
    },
    DaemonStopped {
        daemon_id: DaemonId,
        reason: String,
    },
    /// The hub announces a new public key for a principal, which reads its
    /// new keypair and dials again within the grace period.
    KeyRotationPending {
        /// The principal whose key is being rotated.
        daemon_name: String,
        /// New X25519 public key (exactly 32 bytes).
        new_pubkey: [u8; 32],
        /// Grace period in seconds before the old key is revoked.
        grace_period_s: u32,
    },
    /// The registry holds the principal's new key alone.
    KeyRotationComplete {
        daemon_name: String,
    },
    ConfigReloaded {
        daemon_id: DaemonId,
        revision: ConfigRevision,
    },
    PolicyApplied {
        source: String,
        locked_keys: Vec<String>,
    },

    // -- Agent lifecycle --
    AgentConnected {
        agent_id: AgentId,
        agent_type: AgentType,
        attestations: Vec<AttestationType>,
    },
    AgentDisconnected {
        agent_id: AgentId,
        reason: String,
    },

    // -- Namespace lifecycle --
    InstallationCreated {
        id: InstallationId,
        org: Option<OrganizationNamespace>,
        machine_binding_present: bool,
    },

    // -- Authorization broker (defined, not exercised) --
    AuthorizationRequired {
        request_id: Uuid,
        operation: String,
        missing_attestations: Vec<AttestationType>,
        expires_at: Timestamp,
    },
    AuthorizationGrant {
        request_id: Uuid,
        delegator: AgentId,
        scope: CapabilitySet,
        ttl_seconds: u32,
        point_of_use_filter: Option<OciReference>,
    },
    AuthorizationDenied {
        request_id: Uuid,
        reason: String,
    },
    AuthorizationTimeout {
        request_id: Uuid,
    },
    DelegationRevoked {
        delegation_id: Uuid,
        revoker: AgentId,
        reason: String,
    },
    HeartbeatRenewed {
        delegation_id: Uuid,
        renewal_source: AgentId,
        next_deadline: Timestamp,
    },

    // -- Federation (defined, not exercised) --
    FederationSessionEstablished {
        session_id: Uuid,
        remote_installation: InstallationId,
    },
    FederationSessionTerminated {
        session_id: Uuid,
        reason: String,
    },

    // -- Device posture --
    PostureEvaluated {
        secure_boot: Option<bool>,
        disk_encrypted: Option<bool>,
        screen_locked: Option<bool>,
        composite_score: f64,
    },
}

/// Implement `name()` and a redacting `fmt::Debug` for a message type.
///
/// **Sensitive variants** (those holding secret values or key material)
/// are listed first, each secret field marked `=> REDACTED`, which prints
/// its length in place of its bytes. **Every other variant** is listed
/// second and prints as `debug_struct` does. Neither `match` has a
/// wildcard arm, so a variant absent from both lists is a compile error.
macro_rules! named_and_redacted {
    (
        $message:ident
        sensitive {
            $( $sens_variant:ident { $($sens_field:ident $( => $redact:tt)?),* } ),* $(,)?
        }
        transparent {
            $( $name:ident $({ $($field:ident),* })? ),* $(,)?
        }
    ) => {
        impl $message {
            /// The variant's name, read without formatting or inspecting
            /// a field.
            #[must_use]
            pub const fn name(&self) -> &'static str {
                match self {
                    $(Self::$sens_variant { .. } => stringify!($sens_variant),)*
                    $(Self::$name $({ $($field: _),* })? => stringify!($name),)*
                }
            }
        }

        impl fmt::Debug for $message {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(
                        Self::$sens_variant { $($sens_field),* } => {
                            let mut s = f.debug_struct(stringify!($sens_variant));
                            $(
                                named_and_redacted!(@field s, $sens_field $( => $redact)?);
                            )*
                            s.finish()
                        }
                    )*
                    $(
                        Self::$name $({ $($field),* })? => {
                            let mut s = f.debug_struct(stringify!($name));
                            $( $(s.field(stringify!($field), $field);)* )?
                            s.finish()
                        }
                    )*
                }
            }
        }
    };
    (@field $s:expr, $field:ident => REDACTED) => {
        $s.field(stringify!($field), &format_args!("[REDACTED; {} bytes]", $field.len()));
    };
    (@field $s:expr, $field:ident) => {
        $s.field(stringify!($field), $field);
    };
}

named_and_redacted! {
    SecretsRequest
    sensitive {
        SecretSet { profile, key, value => REDACTED },
        FactorSubmit { factor_id, key_material => REDACTED, profile, audit_metadata },
    }
    transparent {
        SecretGet { profile, key },
        SecretDelete { profile, key },
        SecretList { profile },
        VaultAuthQuery { profile },
        Lock { profile },
        SecretsState,
        TransitionExecute { intent },
        TransitionExecutionLookup { intent },
    }
}

named_and_redacted! {
    HubRequest
    sensitive {}
    transparent {
        ProfileTransition { intent },
        ProfileTransitionLookup { intent },
        ProfileReceiptLookup { intent },
        ProfileList,
        SetDefaultProfile { profile_name },
        Status,
        KeyRotation,
    }
}

named_and_redacted! {
    WindowManagerRequest
    sensitive {}
    transparent {
        WmListWindows,
        WmActivateWindow { window_id },
        WmHints,
        WmActivateOverlay { activation },
    }
}

named_and_redacted! {
    LauncherRequest
    sensitive {}
    transparent {
        LaunchQuery { query, max_results, profile, window_app_ids },
        LaunchChoice { app_id, query, profile },
        LaunchUsage { profile, query },
        LaunchForget { profile, target },
        LaunchExecute { request },
        KeyringUnlock { profile },
        LaunchDefaultApps { launch_names },
    }
}

named_and_redacted! {
    ClipboardRequest
    sensitive {}
    transparent {
        ClipboardHistory { profile, limit },
        ClipboardClear { profile },
        ClipboardGet { entry_id },
    }
}

named_and_redacted! {
    InputRequest
    sensitive {}
    transparent {
        InputLayersList,
        InputStatus,
    }
}

named_and_redacted! {
    SnippetsRequest
    sensitive {}
    transparent {
        SnippetList { profile },
        SnippetExpand { profile, trigger },
        SnippetAdd { profile, trigger, template },
    }
}

named_and_redacted! {
    DaemonRequest
    sensitive {}
    transparent {
        ConfigStatus,
    }
}

named_and_redacted! {
    Reply
    sensitive {
        SecretGet { key, value => REDACTED, denial },
    }
    transparent {
        SecretSet { success, denial },
        SecretDelete { success, denial },
        SecretList { keys, denial },
        ProfileTransition { operation_id, result },
        ProfileReceipt { operation_id, result },
        ProfileList { profiles },
        SetDefaultProfile { success },
        Status { default_profile, daemon_uptimes_ms, vaults, enforcement, connections },
        UnlockRejected { reason, profile },
        Lock { success, profiles_locked },
        Factor { accepted, unlock_complete, remaining_factors, remaining_additional, profile, error },
        VaultAuth { profile, enrolled_factors, auth_policy, partial_in_progress, received_factors },
        VaultAuthFailed { profile, error },
        SecretsState { locked, active_profiles, lock_state },
        WmListWindows { windows },
        WmActivateWindow { success },
        WmHints { hints },
        WmActivateOverlay,
        LaunchQuery { results, matched, total, standings },
        LaunchChoice { recorded },
        LaunchUsage { profile, usage },
        LaunchForget { profile, forgotten },
        LaunchExecute { outcome },
        KeyringUnlockFailed { profile, reason },
        LaunchDefaultApps { resolved },
        ClipboardHistory { entries },
        ClipboardClear { success },
        ClipboardGet { content, content_type },
        InputLayersList { layers },
        InputStatus { active_layer, grabbed_devices, remapping_active },
        SnippetList { snippets },
        SnippetExpand { expanded },
        SnippetAdd { success },
        KeyRotation { success, error },
        ConfigStatus { daemon, status },
    }
}

named_and_redacted! {
    Event
    sensitive {}
    transparent {
        WindowFocused { window_id, app_id, workspace_id },
        WindowMoved { window_id, from_workspace, to_workspace },
        WorkspaceSwitched { from, to, monitor_id },
        LayoutChanged { workspace_id, layout_name },
        WmOverlayShown,
        WmOverlayDismissed,
        ProfileActivationBegun { target, trigger },
        ProfileActivated { target, duration_ms },
        ProfileDeactivationBegun { target },
        ProfileDeactivated { target, duration_ms },
        ProfileActivationFailed { target, reason },
        ProfileDeactivationFailed { target, reason },
        DefaultProfileChanged { previous, current },
        ContextChanged { changed_signals },
        ClipboardChanged { entry_id, sensitivity, content_type, profile_id },
        ClipboardEntryExpired { entry_id },
        ClipboardScopeSealed { profile_id },
        HotkeyFired { sequence, layer, action },
        LayerChanged { from, to, trigger_app },
        MacroTriggered { macro_id, expansion_preview },
        SecretResolved { secret_ref, ttl_remaining_s },
        SecretExpired { secret_ref },
        SsoSessionExpired { profile_id, provider },
        VaultUnlocked { profile },
        VaultsLocked { profiles },
        SecretOperationAudit { action, profile, key, requester, requester_name, outcome },
        AppLaunched { app_id, launch_action, profile_id },
        QuerySubmitted { query, result_count, latency_ms },
        DaemonStarted { daemon_id, announcement },
        DaemonStopped { daemon_id, reason },
        KeyRotationPending { daemon_name, new_pubkey, grace_period_s },
        KeyRotationComplete { daemon_name },
        ConfigReloaded { daemon_id, revision },
        PolicyApplied { source, locked_keys },
        AgentConnected { agent_id, agent_type, attestations },
        AgentDisconnected { agent_id, reason },
        InstallationCreated { id, org, machine_binding_present },
        AuthorizationRequired { request_id, operation, missing_attestations, expires_at },
        AuthorizationGrant { request_id, delegator, scope, ttl_seconds, point_of_use_filter },
        AuthorizationDenied { request_id, reason },
        AuthorizationTimeout { request_id },
        DelegationRevoked { delegation_id, revoker, reason },
        HeartbeatRenewed { delegation_id, renewal_source, next_deadline },
        FederationSessionEstablished { session_id, remote_installation },
        FederationSessionTerminated { session_id, reason },
        PostureEvaluated { secure_boot, disk_encrypted, screen_locked, composite_score },
    }
}
