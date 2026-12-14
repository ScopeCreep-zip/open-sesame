//! Profile state, context signals, isolated resources, and the audit
//! record: `ProfileState`, `ContextSignal`, `IsolatedResource`, `AuditEntry`,
//! `AuditAction`.

use super::transition::TransitionRecord;
use serde::{Deserialize, Serialize};
use sesame_types::v1::{
    AgentId, AgentType, AppId, DaemonId, InstallationId, ProfileId, TransitionExecution,
    TrustProfileName,
};
use uuid::Uuid;

// ============================================================================
// Profile State Machine
// ============================================================================

/// The lifecycle state of an individual profile.
///
/// Multiple profiles may be active concurrently. Each profile has its own
/// independent state — there is no global "active profile" singleton.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileState {
    /// Profile is inactive (vault closed, no secrets served).
    Inactive,
    /// Profile is active (vault open, serving secrets).
    Active(ProfileId),
    /// Profile activation or deactivation is in progress.
    Transitioning(ProfileId),
}

// ============================================================================
// Context Signals
// ============================================================================

/// Signals that can trigger profile activation rule evaluation.
#[derive(Debug, Clone)]
pub enum ContextSignal {
    SsidChanged(String),
    AppFocused(AppId),
    UsbDeviceAttached(String),
    UsbDeviceDetached(String),
    HardwareKeyPresent(String),
    TimeWindowEntered(String),
    GeolocationChanged(f64, f64),
}

// ============================================================================
// Isolation Contracts
// ============================================================================

/// Resources that can be isolated between profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IsolatedResource {
    Clipboard,
    Secrets,
    Frecency,
    Extensions,
    WindowList,
}

// ============================================================================
// Audit Log Entry
// ============================================================================

/// A hash-chained audit log entry for profile operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// Monotonically increasing sequence number.
    pub sequence: u64,
    /// Wall clock timestamp (ms since epoch).
    pub timestamp_ms: u64,
    /// The profile operation that occurred.
    pub action: AuditAction,
    /// The digest of the history before this entry, in lowercase hex, under
    /// the history's hash algorithm: the origin digest for the first entry,
    /// the previous entry's link digest after it.
    pub prev_hash: String,
    /// Optional agent identity that triggered this action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<AgentId>,
}

/// Auditable profile actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub enum AuditAction {
    ProfileTransitionExecuted {
        execution: TransitionExecution,
    },
    ProfileTransition {
        record: TransitionRecord,
    },
    ProfileActivated {
        target: ProfileId,
        duration_ms: u32,
    },
    ProfileDeactivated {
        target: ProfileId,
        duration_ms: u32,
    },
    ProfileActivationFailed {
        target: ProfileId,
        reason: String,
    },
    ProfileDeactivationFailed {
        target: ProfileId,
        reason: String,
    },
    DefaultProfileChanged {
        previous: ProfileId,
        current: ProfileId,
    },
    IsolationViolationAttempt {
        from_profile: TrustProfileName,
        resource: IsolatedResource,
    },
    SecretAccessed {
        profile_id: ProfileId,
        secret_ref: String,
    },
    KeyRotationStarted {
        daemon_name: String,
        generation: u64,
    },
    KeyRotationCompleted {
        daemon_name: String,
        generation: u64,
    },
    KeyRevoked {
        daemon_name: String,
        reason: String,
        generation: u64,
    },
    /// A secret operation was performed (or denied). Logged for forensic audit trail.
    SecretOperationAudited {
        action: String,
        profile: TrustProfileName,
        key: Option<String>,
        requester: DaemonId,
        requester_name: Option<String>,
        outcome: String,
    },
    /// The bus refused what an end sent because that end may not send it:
    /// who sent it (as its session's admission established), what it was,
    /// and of whom it was asked (`None` for an event, asked of nobody).
    BusSendRefused {
        sender: DaemonId,
        sender_name: Option<String>,
        operation: String,
        asked_of: Option<String>,
    },
    AgentConnected {
        agent_id: AgentId,
        agent_type: AgentType,
    },
    AgentDisconnected {
        agent_id: AgentId,
        reason: String,
    },
    InstallationCreated {
        id: InstallationId,
        org: Option<String>,
        machine_binding_present: bool,
    },
    AuthorizationRequired {
        request_id: Uuid,
        operation: String,
    },
    AuthorizationGranted {
        request_id: Uuid,
        delegator: AgentId,
        scope: String,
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
    },
    FederationSessionEstablished {
        session_id: Uuid,
        remote_installation: InstallationId,
    },
    FederationSessionTerminated {
        session_id: Uuid,
        reason: String,
    },
    PostureEvaluated {
        composite_score: f64,
    },
}
