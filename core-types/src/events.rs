use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use uuid::Uuid;

use crate::auth::{AuthCombineMode, AuthFactorId};
use crate::constants::Timestamp;
use crate::default_apps::ResolvedApps;
use crate::denial::{LaunchOutcome, SecretDenialReason, UnlockRejectedReason};
use crate::ids::{
    AgentId, AppId, ClipboardEntryId, CompositorWorkspaceId, DaemonId, MonitorId, ProfileId,
    WindowId,
};
use crate::oci::OciReference;
use crate::profile::TrustProfileName;
use crate::rpc::{
    AppStanding, ClipboardEntry, ForgetTarget, HintEntry, InputLayerInfo, LaunchExecuteRequest,
    LaunchResult, ProfileSummary, SnippetInfo, UsageEntry,
};
use crate::security::{
    AgentType, AttestationType, CapabilitySet, InstallationId, OrganizationNamespace,
    SensitivityClass,
};
use crate::sensitive::SensitiveBytes;
use crate::window::Window;

/// Every bus payload. Externally tagged (serde's default): postcard encodes
/// the variant index and then every field positionally, so each field is
/// always present and the enum is decoded only by binaries built from the
/// same source (`core_ipc::WIRE_VERSION`).
#[derive(Clone, Serialize, Deserialize)]
pub enum EventKind {
    // -- Window Manager Events --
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

    // -- Profile Events --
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
    DefaultProfileChanged {
        previous: ProfileId,
        current: ProfileId,
    },
    ContextChanged {
        changed_signals: Vec<String>,
    },

    // -- Clipboard Events --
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

    // -- Input Events --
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

    /// Request daemon-input to start forwarding keyboard events for the overlay.
    /// Published by daemon-wm when the overlay activates; daemon-input starts
    /// the grab and answers with a correlated `InputGrabResponse`.
    InputGrabRequest {
        /// Requesting daemon's ID — used to scope the grab.
        requester: DaemonId,
    },

    /// Acknowledge that keyboard grab/forwarding is active.
    /// Sent as a correlated response to `InputGrabRequest`.
    InputGrabResponse {
        success: bool,
        /// If false, reason for failure (e.g., no keyboard devices accessible).
        error: Option<String>,
    },

    /// Release keyboard forwarding. Published by daemon-wm when the overlay
    /// deactivates. Idempotent — safe to send even if no grab is active.
    InputGrabRelease {
        /// Must match the requester from the corresponding `InputGrabRequest`.
        requester: DaemonId,
    },

    /// A keyboard event forwarded from daemon-input while a grab is active.
    /// Carries pre-processed keysym and unicode data so daemon-wm does not
    /// need its own xkbcommon instance.
    InputKeyEvent {
        /// XKB keysym value (e.g., 0xFF1B for Escape, 0xFF0D for Return).
        keyval: u32,
        /// Evdev keycode (hardware scan code, NOT XKB keycode).
        keycode: u32,
        /// true = key press, false = key release.
        pressed: bool,
        /// Modifier mask before the event is applied, in GDK bit positions
        /// ([`crate::keysym::SHIFT_MASK`], [`crate::keysym::CONTROL_MASK`],
        /// [`crate::keysym::ALT_MASK`], [`crate::keysym::SUPER_MASK`]): the
        /// release of a modifier still carries its own bit.
        modifiers: u32,
        /// Unicode character for the key, if applicable. None for modifier
        /// keys, function keys, etc. Only populated on key press, not release.
        unicode: Option<char>,
    },

    // -- Secrets Events (authorized daemons only) --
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

    // -- Launcher Events --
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

    // -- System Events --
    DaemonStarted {
        daemon_id: DaemonId,
        announcement: crate::DaemonAnnouncement,
    },
    DaemonStopped {
        daemon_id: DaemonId,
        reason: String,
    },
    /// Request immediate key rotation. Sent by the CLI to daemon-profile.
    /// daemon-profile triggers phase 1 upon receipt.
    KeyRotationRequest,
    /// Response to `KeyRotationRequest`.
    KeyRotationRequestResponse {
        success: bool,
        error: Option<String>,
    },
    /// Key rotation: daemon-profile announces a new pubkey for a daemon.
    /// Daemons must re-read their keypair and reconnect within the grace period.
    KeyRotationPending {
        /// The daemon whose key is being rotated.
        daemon_name: String,
        /// New X25519 public key (exactly 32 bytes).
        new_pubkey: [u8; 32],
        /// Grace period in seconds before old key is revoked.
        grace_period_s: u32,
    },
    /// Key rotation completed: the registry has been updated.
    KeyRotationComplete {
        daemon_name: String,
    },
    ConfigReloaded {
        daemon_id: DaemonId,
        revision: crate::ConfigRevision,
    },
    ConfigStatusRequest {
        daemon: crate::Daemon,
    },
    ConfigStatusResponse {
        daemon: crate::Daemon,
        status: crate::ConfigConsumerStatus,
    },
    PolicyApplied {
        source: String,
        locked_keys: Vec<String>,
    },

    /// Audit event: a secret operation was attempted or completed.
    /// Emitted by daemon-secrets after each secret RPC for persistent audit logging.
    /// SECURITY: NEVER includes the secret value. Only metadata.
    SecretOperationAudit {
        /// The type of operation: "get", "set", "delete", "list"
        action: String,
        /// Trust profile the operation targeted
        profile: TrustProfileName,
        /// Secret key name (None for list operations)
        key: Option<String>,
        /// `DaemonId` of the requester
        requester: DaemonId,
        /// Server-verified name of the requester (if known)
        requester_name: Option<String>,
        /// Outcome: "success", "denied-locked", "denied-profile-not-active",
        /// "denied-acl", "rate-limited", "not-found", "denied-invalid-key", "failed", "empty"
        outcome: String,
    },

    // -- RPC: Secrets (all scoped by trust profile name) --
    SecretGet {
        profile: TrustProfileName,
        key: String,
    },
    SecretGetResponse {
        key: String,
        /// Secret value bytes. Plaintext over Noise-encrypted IPC transport
        /// (default). With `ipc-field-encryption` feature on daemon-secrets,
        /// this is additionally AES-256-GCM encrypted per-field.
        value: SensitiveBytes,
        /// Typed denial reason. `None` = success, `Some` = denied.
        denial: Option<SecretDenialReason>,
    },
    SecretSet {
        profile: TrustProfileName,
        key: String,
        /// Secret value bytes. Plaintext over Noise-encrypted IPC transport
        /// (default). With `ipc-field-encryption` feature on daemon-secrets,
        /// this is additionally AES-256-GCM encrypted per-field.
        value: SensitiveBytes,
    },
    SecretSetResponse {
        success: bool,
        /// Typed denial reason. `None` = success, `Some` = denied.
        denial: Option<SecretDenialReason>,
    },
    SecretDelete {
        profile: TrustProfileName,
        key: String,
    },
    SecretDeleteResponse {
        success: bool,
        /// Typed denial reason. `None` = success, `Some` = denied.
        denial: Option<SecretDenialReason>,
    },
    SecretList {
        profile: TrustProfileName,
    },
    SecretListResponse {
        keys: Vec<String>,
        /// Typed denial reason. `None` = success, `Some` = denied.
        denial: Option<SecretDenialReason>,
    },

    // -- RPC: Profile Activation --
    ProfileActivate {
        target: ProfileId,
        profile_name: TrustProfileName,
    },
    ProfileActivateResponse {
        success: bool,
    },
    ProfileDeactivate {
        target: ProfileId,
        profile_name: TrustProfileName,
    },
    ProfileDeactivateResponse {
        success: bool,
    },
    ProfileList,
    ProfileListResponse {
        profiles: Vec<ProfileSummary>,
    },
    SetDefaultProfile {
        profile_name: TrustProfileName,
    },
    SetDefaultProfileResponse {
        success: bool,
    },

    // -- RPC: Status --
    StatusRequest,
    StatusResponse {
        active_profiles: Vec<TrustProfileName>,
        default_profile: TrustProfileName,
        daemon_uptimes_ms: Vec<(DaemonId, u64)>,
        /// True if ALL vaults are locked. Convenience for callers that don't need per-profile granularity.
        locked: bool,
        /// Per-profile lock state from daemon-secrets. Key = profile name,
        /// value = true if locked. Errors preserve inventory acquisition or
        /// responder failure rather than representing an empty inventory.
        lock_state: Result<BTreeMap<TrustProfileName, bool>, String>,
        /// The confinement of daemon-profile and of every daemon connected
        /// to the bus now, as each announced it (`DaemonStarted`), in
        /// `Daemon::ALL` order. A daemon absent from it is not connected.
        confinement: Vec<(crate::Daemon, crate::Confinement)>,
    },

    // -- RPC: Unlock/Lock --
    /// Typed rejection of a `FactorSubmit` whose vault is already unlocked.
    UnlockRejected {
        reason: UnlockRejectedReason,
        profile: Option<TrustProfileName>,
    },
    /// Announcement by daemon-secrets: `profile`'s vault was unlocked.
    VaultUnlocked {
        profile: TrustProfileName,
    },
    /// Announcement by daemon-secrets: the vaults of `profiles` were
    /// locked; empty means every vault.
    VaultsLocked {
        profiles: Vec<TrustProfileName>,
    },

    LockRequest {
        /// Target profile. None = lock all vaults.
        profile: Option<TrustProfileName>,
    },
    LockResponse {
        success: bool,
        /// Which profiles were locked.
        profiles_locked: Vec<TrustProfileName>,
    },

    // -- RPC: State Reconciliation --
    /// daemon-profile queries daemon-secrets for authoritative state.
    SecretsStateRequest,
    /// daemon-secrets returns authoritative lock + active profiles.
    SecretsStateResponse {
        /// True if ALL vaults are locked. Convenience for callers that don't need per-profile granularity.
        locked: bool,
        active_profiles: Vec<TrustProfileName>,
        /// Per-profile lock state.
        lock_state: Result<BTreeMap<TrustProfileName, bool>, String>,
    },

    // -- RPC: Window Manager --
    WmListWindows,
    WmListWindowsResponse {
        windows: Vec<Window>,
    },
    WmActivateWindow {
        window_id: String,
    },
    WmActivateWindowResponse {
        success: bool,
    },
    /// The rows the picker's `?` shows: every open window, then every
    /// application a statically assigned key launches.
    WmHints,
    WmHintsResponse {
        hints: Vec<HintEntry>,
    },
    /// Trigger the window switcher overlay (forward direction).
    WmActivateOverlay,
    /// Trigger the window switcher overlay (backward direction).
    WmActivateOverlayBackward,
    /// Trigger the overlay in launcher mode (skip border-only, start in `FullOverlay`).
    WmActivateOverlayLauncher,
    /// Trigger the overlay in launcher mode with backward initial selection.
    WmActivateOverlayLauncherBackward,
    WmOverlayShown,
    WmOverlayDismissed,

    // -- RPC: Launcher --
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
    LaunchQueryResponse {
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
    /// The application of window app id `app_id` was chosen from a search
    /// for `query`: recorded as a use and as a choice for the query under
    /// `profile` (the default profile when `None`), as a launch from the
    /// search is.
    LaunchChoice {
        app_id: String,
        query: String,
        profile: Option<TrustProfileName>,
    },
    /// Whether the `LaunchChoice` was recorded: `false` when its sender is
    /// not daemon-wm, its app id resolves to no application or to several,
    /// or the record failed.
    LaunchChoiceResponse {
        recorded: bool,
    },
    /// The recorded usage of `profile` (the default profile when `None`),
    /// each application's standing for `query` when one is given.
    LaunchUsage {
        profile: Option<TrustProfileName>,
        query: Option<String>,
    },
    /// The profile's usage, the applications chosen for the query first,
    /// then by frecency; or why it could not be read.
    LaunchUsageResponse {
        profile: TrustProfileName,
        usage: Result<Vec<UsageEntry>, String>,
    },
    /// Forget `target` in the usage of `profile` (the default profile when
    /// `None`).
    LaunchForget {
        profile: Option<TrustProfileName>,
        target: ForgetTarget,
    },
    /// How many records were forgotten; or why nothing was.
    LaunchForgetResponse {
        profile: TrustProfileName,
        forgotten: Result<u32, String>,
    },
    LaunchExecute {
        request: LaunchExecuteRequest,
    },
    LaunchExecuteResponse {
        outcome: LaunchOutcome,
    },

    // -- RPC: Clipboard --
    ClipboardHistory {
        profile: TrustProfileName,
        limit: u32,
    },
    ClipboardHistoryResponse {
        entries: Vec<ClipboardEntry>,
    },
    ClipboardClear {
        profile: TrustProfileName,
    },
    ClipboardClearResponse {
        success: bool,
    },
    ClipboardGet {
        entry_id: ClipboardEntryId,
    },
    ClipboardGetResponse {
        content: Option<String>,
        content_type: Option<String>,
    },

    // -- RPC: Input --
    InputLayersList,
    InputLayersListResponse {
        layers: Vec<InputLayerInfo>,
    },
    InputStatus,
    InputStatusResponse {
        active_layer: String,
        grabbed_devices: Vec<String>,
        remapping_active: bool,
    },

    // -- RPC: Snippets --
    SnippetList {
        profile: TrustProfileName,
    },
    SnippetListResponse {
        snippets: Vec<SnippetInfo>,
    },
    SnippetExpand {
        profile: TrustProfileName,
        trigger: String,
    },
    SnippetExpandResponse {
        expanded: Option<String>,
    },
    SnippetAdd {
        profile: TrustProfileName,
        trigger: String,
        template: String,
    },
    SnippetAddResponse {
        success: bool,
    },

    // -- Agent Lifecycle --
    AgentConnected {
        agent_id: AgentId,
        agent_type: AgentType,
        attestations: Vec<AttestationType>,
    },
    AgentDisconnected {
        agent_id: AgentId,
        reason: String,
    },

    // -- Namespace Lifecycle --
    InstallationCreated {
        id: InstallationId,
        org: Option<OrganizationNamespace>,
        machine_binding_present: bool,
    },

    // -- Authorization Broker (v2: defined, not exercised) --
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

    // -- Federation (v2: defined, not exercised) --
    FederationSessionEstablished {
        session_id: Uuid,
        remote_installation: InstallationId,
    },
    FederationSessionTerminated {
        session_id: Uuid,
        reason: String,
    },

    // -- Device Posture --
    PostureEvaluated {
        secure_boot: Option<bool>,
        disk_encrypted: Option<bool>,
        screen_locked: Option<bool>,
        composite_score: f64,
    },

    // -- Bus-level errors (generated by the IPC server, not daemons) --
    /// The bus rejected the message. Sent back to the sender as a correlated
    /// response so the client gets an actionable error instead of a silent timeout.
    AccessDenied {
        reason: String,
    },

    // -- RPC: Multi-Factor Auth --
    /// Submit a single authentication factor for vault unlock.
    /// Supports partial multi-factor unlock. daemon-secrets returns
    /// `FactorResponse` indicating whether more factors are needed.
    FactorSubmit {
        /// Which factor is being submitted.
        factor_id: AuthFactorId,
        /// The factor's contribution: pre-derived master key (for any/policy mode)
        /// or factor piece (for all mode).
        key_material: SensitiveBytes,
        /// Target profile.
        profile: TrustProfileName,
        /// Audit metadata from the backend (e.g., SSH fingerprint).
        audit_metadata: BTreeMap<String, String>,
    },

    /// Response to `FactorSubmit`.
    FactorResponse {
        /// Whether this factor was accepted.
        accepted: bool,
        /// If accepted and all factors satisfied: true. Vault is now unlocked.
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

    /// Query what factors a vault requires for unlock.
    VaultAuthQuery {
        profile: TrustProfileName,
    },

    /// Response to `VaultAuthQuery`.
    VaultAuthQueryResponse {
        profile: TrustProfileName,
        /// Which factors are enrolled.
        enrolled_factors: Vec<AuthFactorId>,
        /// The vault's auth policy.
        auth_policy: AuthCombineMode,
        /// Whether a partial unlock is in progress.
        partial_in_progress: bool,
        /// If partial in progress, which factors have been received.
        received_factors: Vec<AuthFactorId>,
        /// Why the vault's requirements could not be read; the other
        /// fields are then empty and carry no policy.
        error: Option<String>,
    },

    /// A profile deactivation did not complete: daemon-secrets rejected it,
    /// or did not confirm it and daemon-profile reconciles with its state.
    ProfileDeactivationFailed {
        target: ProfileId,
        reason: String,
    },

    /// Ask daemon-launcher to submit `profile`'s platform keyring factor.
    /// Sent by daemon-wm, whose sandbox grants no D-Bus bus: daemon-launcher
    /// reads the KEK from the platform credential store, unwraps the master
    /// key, and submits it to daemon-secrets, so neither enters daemon-wm.
    /// The answer is daemon-secrets' own (`FactorResponse`,
    /// `UnlockRejected`), relayed, or `KeyringUnlockFailed`.
    KeyringUnlockRequest {
        profile: TrustProfileName,
    },

    /// daemon-launcher could not read or submit `profile`'s platform keyring
    /// factor; daemon-secrets was not asked.
    KeyringUnlockFailed {
        profile: TrustProfileName,
        reason: String,
    },

    /// Ask daemon-launcher which application each `AppRole` resolves to on
    /// this desktop, from the desktop's own default-application records as
    /// they are now, and which application each of `launch_names` (the
    /// requester's launch names) resolves to in its catalog.
    LaunchDefaultApps {
        launch_names: Vec<String>,
    },

    /// Response to `LaunchDefaultApps`.
    LaunchDefaultAppsResponse {
        resolved: ResolvedApps,
    },
}

/// Implement `fmt::Debug` for `EventKind` with automatic redaction of sensitive variants.
///
/// **Sensitive variants** (containing passwords, secret values) are listed in the first section
/// with explicit `[REDACTED; N bytes]` substitution. **All other variants** are listed in the
/// second section and get standard `debug_struct` output generated by the macro.
///
/// Adding a new non-sensitive variant: add one line to the second section.
/// Adding a new sensitive variant: add to the first section with explicit redaction.
/// The compiler enforces exhaustiveness — forgetting a variant is a compile error.
macro_rules! impl_event_debug {
    (
        sensitive {
            $( $sens_variant:ident { $($sens_field:ident $( => $redact:tt)?),* } ),* $(,)?
        }
        transparent {
            $( $name:ident $({ $($field:ident),* })? ),* $(,)?
        }
    ) => {
        impl fmt::Debug for EventKind {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(
                        Self::$sens_variant { $($sens_field),* } => {
                            let mut s = f.debug_struct(stringify!($sens_variant));
                            $(
                                impl_event_debug!(@field s, $sens_field $( => $redact)?);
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
    // Field helper: redacted
    (@field $s:expr, $field:ident => REDACTED) => {
        $s.field(stringify!($field), &format_args!("[REDACTED; {} bytes]", $field.len()));
    };
    // Field helper: transparent (print as-is)
    (@field $s:expr, $field:ident) => {
        $s.field(stringify!($field), $field);
    };
}

impl_event_debug! {
    sensitive {
        SecretGetResponse { key, value => REDACTED, denial },
        SecretSet { profile, key, value => REDACTED },
        FactorSubmit { factor_id, key_material => REDACTED, profile, audit_metadata },
    }
    transparent {
        WindowFocused { window_id, app_id, workspace_id },
        WindowMoved { window_id, from_workspace, to_workspace },
        WorkspaceSwitched { from, to, monitor_id },
        LayoutChanged { workspace_id, layout_name },
        ProfileActivationBegun { target, trigger },
        ProfileActivated { target, duration_ms },
        ProfileDeactivationBegun { target },
        ProfileDeactivated { target, duration_ms },
        ProfileActivationFailed { target, reason },
        DefaultProfileChanged { previous, current },
        ContextChanged { changed_signals },
        ClipboardChanged { entry_id, sensitivity, content_type, profile_id },
        ClipboardEntryExpired { entry_id },
        ClipboardScopeSealed { profile_id },
        HotkeyFired { sequence, layer, action },
        LayerChanged { from, to, trigger_app },
        MacroTriggered { macro_id, expansion_preview },
        InputGrabRequest { requester },
        InputGrabResponse { success, error },
        InputGrabRelease { requester },
        InputKeyEvent { keyval, keycode, pressed, modifiers, unicode },
        SecretResolved { secret_ref, ttl_remaining_s },
        SecretExpired { secret_ref },
        SsoSessionExpired { profile_id, provider },
        AppLaunched { app_id, launch_action, profile_id },
        QuerySubmitted { query, result_count, latency_ms },
        DaemonStarted { daemon_id, announcement },
        DaemonStopped { daemon_id, reason },
        KeyRotationRequest,
        KeyRotationRequestResponse { success, error },
        KeyRotationPending { daemon_name, new_pubkey, grace_period_s },
        KeyRotationComplete { daemon_name },
        ConfigReloaded { daemon_id, revision },
        ConfigStatusRequest { daemon },
        ConfigStatusResponse { daemon, status },
        PolicyApplied { source, locked_keys },
        SecretGet { profile, key },
        SecretSetResponse { success, denial },
        SecretDelete { profile, key },
        SecretDeleteResponse { success, denial },
        SecretList { profile },
        SecretListResponse { keys, denial },
        SecretOperationAudit { action, profile, key, requester, requester_name, outcome },
        ProfileActivate { target, profile_name },
        ProfileActivateResponse { success },
        ProfileDeactivate { target, profile_name },
        ProfileDeactivateResponse { success },
        ProfileList,
        ProfileListResponse { profiles },
        SetDefaultProfile { profile_name },
        SetDefaultProfileResponse { success },
        StatusRequest,
        StatusResponse { active_profiles, default_profile, daemon_uptimes_ms, locked, lock_state, confinement },
        UnlockRejected { reason, profile },
        VaultUnlocked { profile },
        VaultsLocked { profiles },
        LockRequest { profile },
        LockResponse { success, profiles_locked },
        SecretsStateRequest,
        SecretsStateResponse { locked, active_profiles, lock_state },
        WmListWindows,
        WmListWindowsResponse { windows },
        WmActivateWindow { window_id },
        WmActivateWindowResponse { success },
        WmHints,
        WmHintsResponse { hints },
        WmActivateOverlay,
        WmActivateOverlayBackward,
        WmActivateOverlayLauncher,
        WmActivateOverlayLauncherBackward,
        WmOverlayShown,
        WmOverlayDismissed,
        LaunchQuery { query, max_results, profile, window_app_ids },
        LaunchQueryResponse { results, matched, total, standings },
        LaunchChoice { app_id, query, profile },
        LaunchChoiceResponse { recorded },
        LaunchUsage { profile, query },
        LaunchUsageResponse { profile, usage },
        LaunchForget { profile, target },
        LaunchForgetResponse { profile, forgotten },
        LaunchExecute { request },
        LaunchExecuteResponse { outcome },
        ClipboardHistory { profile, limit },
        ClipboardHistoryResponse { entries },
        ClipboardClear { profile },
        ClipboardClearResponse { success },
        ClipboardGet { entry_id },
        ClipboardGetResponse { content, content_type },
        InputLayersList,
        InputLayersListResponse { layers },
        InputStatus,
        InputStatusResponse { active_layer, grabbed_devices, remapping_active },
        SnippetList { profile },
        SnippetListResponse { snippets },
        SnippetExpand { profile, trigger },
        SnippetExpandResponse { expanded },
        SnippetAdd { profile, trigger, template },
        SnippetAddResponse { success },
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
        FactorResponse { accepted, unlock_complete, remaining_factors, remaining_additional, profile, error },
        VaultAuthQuery { profile },
        VaultAuthQueryResponse { profile, enrolled_factors, auth_policy, partial_in_progress, received_factors, error },
        AccessDenied { reason },
        ProfileDeactivationFailed { target, reason },
        KeyringUnlockRequest { profile },
        KeyringUnlockFailed { profile, reason },
        LaunchDefaultApps { launch_names },
        LaunchDefaultAppsResponse { resolved },
    }
}
