//! Profile state, context signals, isolated resources, and the audit
//! record: `ProfileState`, `ContextSignal`, `IsolatedResource`, `AuditEntry`,
//! `AuditAction`.

use super::transition::TransitionRecord;
use serde::{Deserialize, Serialize};
use sesame_types::v1::{
    AgentDisconnect, AgentId, AgentType, AppId, AuthorizationDenial, CapabilitySet, Daemon,
    DaemonId, DelegationRevocation, FederationTermination, InstallationId, KeyRevocation,
    Principal, ProfileId, SecretAction, SecretOutcome, TransitionExecution, TransitionFailure,
    TrustProfileName, own_text,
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
/// Wire variants: 0 `Clipboard`, 1 `Secrets`, 2 `Frecency`, 3 `Extensions`, 4 `WindowList`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum IsolatedResource {
    Clipboard = 0,
    Secrets = 1,
    Frecency = 2,
    Extensions = 3,
    WindowList = 4,
}

// ============================================================================
// Audit Log Entry
// ============================================================================

/// The link bytes stored in a record. The authenticated origin supplies
/// their algorithm; a record cannot select one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditPredecessor([u8; 32]);

impl From<[u8; 32]> for AuditPredecessor {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<AuditPredecessor> for [u8; 32] {
    fn from(value: AuditPredecessor) -> Self {
        value.0
    }
}

impl TryFrom<&str> for AuditPredecessor {
    type Error = &'static str;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        let mut bytes = [0; 32];
        if text.len() != 64
            || text.bytes().any(|b| b.is_ascii_uppercase())
            || hex::decode_to_slice(text, &mut bytes).is_err()
        {
            return Err("invalid audit predecessor");
        }
        Ok(Self(bytes))
    }
}

impl std::fmt::Display for AuditPredecessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl Serialize for AuditPredecessor {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AuditPredecessor {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = std::borrow::Cow::<str>::deserialize(deserializer)?;
        Self::try_from(text.as_ref()).map_err(serde::de::Error::custom)
    }
}

/// A hash-chained audit log entry for profile operations.
#[derive(Debug)]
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
    pub prev_hash: AuditPredecessor,
    /// Optional agent identity that triggered this action.
    pub agent_id: Option<AgentId>,
}

use sesame_types::v1::AuditSchema;

/// Wire keys: 0 `sequence`, 1 `timestamp_ms`, 2 `action`, 3 `prev_hash`,
/// 4 `agent_id`, 5 `schema_version`. The version leads the JSON frame.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Wire<A = AuditAction> {
    schema_version: AuditSchema,
    sequence: u64,
    timestamp_ms: u64,
    action: A,
    prev_hash: AuditPredecessor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_id: Option<AgentId>,
}

impl sesame_types::v1::exact::Payload for Wire {
    type Storage = Vec<u8>;
}

impl sesame_types::v1::archive::Record for Wire {
    type Limits = sesame_types::v1::AuditFrame;
}

impl sesame_types::v1::archive::Record for AuditEntry {
    type Limits = sesame_types::v1::AuditFrame;
}

impl Serialize for AuditEntry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self {
            sequence,
            timestamp_ms,
            action,
            prev_hash,
            agent_id,
        } = self;
        Wire {
            schema_version: AuditSchema,
            sequence: *sequence,
            timestamp_ms: *timestamp_ms,
            action,
            prev_hash: *prev_hash,
            agent_id: *agent_id,
        }
        .serialize(serializer)
    }
}

impl TryFrom<&Wire> for AuditEntry {
    type Error = std::collections::TryReserveError;

    fn try_from(wire: &Wire) -> Result<Self, Self::Error> {
        let Wire {
            schema_version: AuditSchema,
            sequence,
            timestamp_ms,
            action,
            prev_hash,
            agent_id,
        } = wire;
        Ok(Self {
            sequence: *sequence,
            timestamp_ms: *timestamp_ms,
            action: action.retain()?,
            prev_hash: *prev_hash,
            agent_id: *agent_id,
        })
    }
}

impl sesame_types::v1::exact::Payload for AuditEntry {
    type Storage = Vec<u8>;
}

/// Wire variants: 0 `Operation` (0 `name`), 1 `SessionClosed` (0 `refusals`).
#[derive(Debug, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum Refused {
    Operation { name: OperationName } = 0,
    SessionClosed { refusals: u32 } = 1,
}

/// A request, event or authorization operation identifier.
#[derive(Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OperationName(#[serde(with = "sesame_types::v1::exact::identifier::operation")] String);

impl AsRef<str> for OperationName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for OperationName {
    type Error = sesame_types::v1::Error;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        sesame_types::v1::exact::identifier::operation::admit(value)
            .map_err(|_| Self::Error::Validation("invalid audit operation".into()))?;
        own_text(value)
            .map(Self)
            .map_err(Self::Error::audit_storage("operation storage unavailable"))
    }
}

/// The same domain spelling as the installation's organization namespace.
#[derive(Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OrganizationDomain(
    #[serde(with = "sesame_types::v1::exact::identifier::product_domain")] String,
);

impl AsRef<str> for OrganizationDomain {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for OrganizationDomain {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        sesame_types::v1::exact::identifier::product_domain::admit(&value)?;
        Ok(Self(value))
    }
}

/// Auditable profile actions.
/// Wire variants (field keys start at zero in declaration order):
/// 0 `ProfileTransitionExecuted`, 1 `ProfileTransition`, 2 `ProfileActivated`,
/// 3 `ProfileDeactivated`, 4 `ProfileActivationFailed`, 5 `ProfileDeactivationFailed`,
/// 6 `DefaultProfileChanged`, 7 `IsolationViolationAttempt`, 8 `SecretAccessed`,
/// 9 `KeyRotationStarted`, 10 `KeyRotationCompleted`, 11 `KeyRevoked`,
/// 12 `SecretOperationAudited`, 13 `BusSendRefused`, 14 `AgentConnected`,
/// 15 `AgentDisconnected`, 16 `InstallationCreated`, 17 `AuthorizationRequired`,
/// 18 `AuthorizationGranted`, 19 `AuthorizationDenied`, 20 `AuthorizationTimeout`,
/// 21 `DelegationRevoked`, 22 `HeartbeatRenewed`, 23 `FederationSessionEstablished`,
/// 24 `FederationSessionTerminated`, 25 `PostureEvaluated`.
#[derive(Debug, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum AuditAction {
    ProfileTransitionExecuted {
        execution: TransitionExecution,
    } = 0,
    ProfileTransition {
        record: TransitionRecord,
    } = 1,
    ProfileActivated {
        target: ProfileId,
        duration_ms: u32,
    } = 2,
    ProfileDeactivated {
        target: ProfileId,
        duration_ms: u32,
    } = 3,
    ProfileActivationFailed {
        target: ProfileId,
        reason: TransitionFailure,
    } = 4,
    ProfileDeactivationFailed {
        target: ProfileId,
        reason: TransitionFailure,
    } = 5,
    DefaultProfileChanged {
        previous: ProfileId,
        current: ProfileId,
    } = 6,
    IsolationViolationAttempt {
        from_profile: TrustProfileName,
        resource: IsolatedResource,
    } = 7,
    SecretAccessed {
        profile_id: ProfileId,
        #[serde(with = "sesame_types::v1::exact::identifier")]
        secret_ref: String,
    } = 8,
    KeyRotationStarted {
        principal: Principal,
        generation: u64,
    } = 9,
    KeyRotationCompleted {
        principal: Principal,
        generation: u64,
    } = 10,
    KeyRevoked {
        daemon: Daemon,
        reason: KeyRevocation,
        generation: u64,
    } = 11,
    /// A secret operation was performed (or denied). Logged for forensic audit trail.
    SecretOperationAudited {
        action: SecretAction,
        profile: TrustProfileName,
        #[serde(with = "sesame_types::v1::exact::identifier::optional")]
        key: Option<String>,
        requester: DaemonId,
        requester_principal: Option<Principal>,
        outcome: SecretOutcome,
    } = 12,
    /// The bus refused what an end sent because that end may not send it:
    /// who sent it (as its session's admission established), what it was,
    /// and of whom it was asked (`None` for an event, asked of nobody).
    BusSendRefused {
        sender: DaemonId,
        sender_principal: Option<Principal>,
        refused: Refused,
        asked_of: Option<Daemon>,
    } = 13,
    AgentConnected {
        agent_id: AgentId,
        agent_type: AgentType,
    } = 14,
    AgentDisconnected {
        agent_id: AgentId,
        reason: AgentDisconnect,
    } = 15,
    InstallationCreated {
        id: InstallationId,
        org: Option<OrganizationDomain>,
        machine_binding_present: bool,
    } = 16,
    AuthorizationRequired {
        request_id: Uuid,
        operation: OperationName,
    } = 17,
    AuthorizationGranted {
        request_id: Uuid,
        delegator: AgentId,
        scope: CapabilitySet,
    } = 18,
    AuthorizationDenied {
        request_id: Uuid,
        reason: AuthorizationDenial,
    } = 19,
    AuthorizationTimeout {
        request_id: Uuid,
    } = 20,
    DelegationRevoked {
        delegation_id: Uuid,
        revoker: AgentId,
        reason: DelegationRevocation,
    } = 21,
    HeartbeatRenewed {
        delegation_id: Uuid,
        renewal_source: AgentId,
    } = 22,
    FederationSessionEstablished {
        session_id: Uuid,
        remote_installation: InstallationId,
    } = 23,
    FederationSessionTerminated {
        session_id: Uuid,
        reason: FederationTermination,
    } = 24,
    PostureEvaluated {
        composite: sesame_types::v1::PerMille,
    } = 25,
}

impl AuditAction {
    fn retain(&self) -> Result<Self, std::collections::TryReserveError> {
        use sesame_types::v1::TransitionIntent;
        // Every arm names all fields. Only Copy fields can be carried directly.
        macro_rules! actions {
            ($($variant:ident { $($field:ident: $value:expr),+ $(,)? }),+ $(,)?) => {
                match self {
                    $(Self::$variant { $($field),+ } => Self::$variant {
                        $($field: $value),+
                    }),+
                }
            };
        }
        Ok(actions! {
            ProfileTransitionExecuted { execution: TransitionExecution::try_from(execution)? },
            ProfileTransition { record: match record {
                TransitionRecord::Intent(intent) => TransitionRecord::Intent(TransitionIntent::try_from(intent)?),
                TransitionRecord::Unresolved { operation_id, reason } => TransitionRecord::Unresolved {
                    operation_id: *operation_id, reason: *reason,
                },
            } },
            ProfileActivated { target: *target, duration_ms: *duration_ms },
            ProfileDeactivated { target: *target, duration_ms: *duration_ms },
            ProfileActivationFailed { target: *target, reason: reason.clone() },
            ProfileDeactivationFailed { target: *target, reason: reason.clone() },
            DefaultProfileChanged { previous: *previous, current: *current },
            IsolationViolationAttempt {
                from_profile: TrustProfileName::try_from(from_profile)?, resource: *resource,
            },
            SecretAccessed { profile_id: *profile_id, secret_ref: own_text(secret_ref)? },
            KeyRotationStarted { principal: *principal, generation: *generation },
            KeyRotationCompleted { principal: *principal, generation: *generation },
            KeyRevoked { daemon: *daemon, reason: *reason, generation: *generation },
            SecretOperationAudited {
                action: *action,
                profile: TrustProfileName::try_from(profile)?,
                key: key.as_deref().map(own_text).transpose()?,
                requester: *requester,
                requester_principal: *requester_principal,
                outcome: *outcome,
            },
            BusSendRefused {
                sender: *sender,
                sender_principal: *sender_principal,
                refused: match refused {
                    Refused::Operation { name } => Refused::Operation {
                        name: OperationName(own_text(&name.0)?),
                    },
                    Refused::SessionClosed { refusals } => Refused::SessionClosed { refusals: *refusals },
                },
                asked_of: *asked_of,
            },
            AgentConnected { agent_id: *agent_id, agent_type: AgentType::try_from(agent_type)? },
            AgentDisconnected { agent_id: *agent_id, reason: *reason },
            InstallationCreated {
                id: InstallationId::try_from(id)?,
                org: org.as_ref().map(|domain| own_text(&domain.0).map(OrganizationDomain)).transpose()?,
                machine_binding_present: *machine_binding_present,
            },
            AuthorizationRequired { request_id: *request_id, operation: OperationName(own_text(&operation.0)?) },
            AuthorizationGranted { request_id: *request_id, delegator: *delegator, scope: CapabilitySet::try_from(scope)? },
            AuthorizationDenied { request_id: *request_id, reason: *reason },
            AuthorizationTimeout { request_id: *request_id },
            DelegationRevoked { delegation_id: *delegation_id, revoker: *revoker, reason: *reason },
            HeartbeatRenewed { delegation_id: *delegation_id, renewal_source: *renewal_source },
            FederationSessionEstablished {
                session_id: *session_id, remote_installation: InstallationId::try_from(remote_installation)?,
            },
            FederationSessionTerminated { session_id: *session_id, reason: *reason },
            PostureEvaluated { composite: *composite },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::archive;

    #[test]
    fn session_closure_retains_the_count_and_the_user_without_an_operation() {
        let bytes = br#"{"BusSendRefused":{"sender":"00000000-0000-4000-8000-000000000001","sender_principal":"User","refused":{"SessionClosed":{"refusals":37}},"asked_of":null}}"#;
        let action = archive::decode::<AuditAction>(bytes).unwrap();
        let retained = action.retain().unwrap();
        drop(action);
        assert!(matches!(
            &retained,
            AuditAction::BusSendRefused {
                sender_principal: Some(Principal::User),
                refused: Refused::SessionClosed { refusals: 37 },
                asked_of: None,
                ..
            }
        ));
        assert_eq!(serde_json::to_vec(&retained).unwrap(), bytes);
        assert!(matches!(
            OperationName::try_from(""),
            Err(sesame_types::v1::Error::Validation(_))
        ));
        for invalid in [
            r#"{"SessionClosed":{}}"#,
            r#"{"SessionClosed":{"refusals":-1}}"#,
            r#"{"Operation":"SecretGet"}"#,
            r#"{"Operation":{}}"#,
            r#"{"Operation":{"name":""}}"#,
            r#"{"Operation":{"name":"SecretGet","refusals":1}}"#,
            r#""SessionRefusalLimit""#,
        ] {
            assert!(archive::decode::<Refused>(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn closed_secret_classes_and_spelling_survive_wire_release() {
        let bytes = concat!(
            r#"{"schema_version":2,"sequence":1,"timestamp_ms":2,"action":{"SecretOperationAudited":{"action":"Get","#,
            r#""profile":"work","key":""#,
            "e\u{301}",
            r#"","requester":"00000000-0000-4000-8000-000000000001","#,
            r#""requester_principal":{"Daemon":"Launcher"},"outcome":"Success"}},"#,
            r#""prev_hash":"abababababababababababababababababababababababababababababababab"}"#
        );
        let wire: Wire = archive::decode(bytes.as_bytes()).unwrap();
        for invalid in [
            bytes.replace("\"schema_version\":2,", ""),
            bytes.replace("\"schema_version\":2", "\"schema_version\":1"),
            bytes.replace("\"schema_version\":2", "\"schema_version\":3"),
            bytes.replace("\"Get\"", "\"get\""),
            bytes.replace("\"Success\"", "\"allowed\""),
            bytes.replace("\"Launcher\"", "\"user\""),
            bytes.replace("\"key\":\"e\u{301}\"", "\"key\":\"\""),
        ] {
            assert_ne!(invalid, bytes);
            assert!(archive::decode::<Wire>(invalid.as_bytes()).is_err());
        }
        let entry = AuditEntry::try_from(&wire).unwrap();
        let addresses = |action: &AuditAction| {
            let AuditAction::SecretOperationAudited {
                action: SecretAction::Get,
                profile,
                key: Some(key),
                requester_principal: Some(Principal::Daemon(Daemon::Launcher)),
                outcome: SecretOutcome::Success,
                ..
            } = action
            else {
                panic!("missing secret audit fields")
            };
            assert_eq!(key.as_bytes(), b"e\xcc\x81");
            [profile.as_ptr(), key.as_ptr()]
        };
        for (source, retained) in addresses(&wire.action)
            .into_iter()
            .zip(addresses(&entry.action))
        {
            assert_ne!(source, retained);
        }
        drop(wire);
        assert_eq!(serde_json::to_string(&entry).unwrap(), bytes);
    }
}
