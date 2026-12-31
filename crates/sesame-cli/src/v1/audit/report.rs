//! JSON presentation of admitted audit entries. The borrowed projection
//! keeps the CLI's spellings independent of the durable record encoder.

use serde::{Serialize, Serializer};
use sesame_profile::v1::transition::TransitionRecord;
use sesame_profile::v1::{AuditAction, AuditEntry, IsolatedResource, Refused};
use sesame_types::v1 as domain;
use uuid::Uuid;

#[derive(Serialize)]
pub(super) struct Entry<'a> {
    schema_version: u32,
    sequence: u64,
    timestamp_ms: u64,
    action: Action<'a>,
    prev_hash: Hash<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<Uuid>,
}

/// A digest as `sesame audit` spells it: 64 lowercase hexadecimal digits.
pub(super) struct Hash<'a>(pub(super) &'a [u8; 32]);

impl std::fmt::Display for Hash<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl Serialize for Hash<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'a> From<&'a AuditEntry> for Entry<'a> {
    fn from(entry: &'a AuditEntry) -> Self {
        // An entry's schema is the one it was read under: its field holds no
        // other, and is its own.
        let AuditEntry {
            sequence,
            timestamp_ms,
            action,
            prev_hash,
            agent_id,
            ..
        } = entry;
        Self {
            schema_version: domain::AuditSchema::CURRENT.into(),
            sequence: *sequence,
            timestamp_ms: *timestamp_ms,
            action: action.into(),
            prev_hash: Hash(prev_hash.as_array()),
            agent_id: agent_id.map(Uuid::from),
        }
    }
}

#[derive(Serialize)]
struct Intent<'a> {
    operation_id: Uuid,
    target: Uuid,
    profile: &'a str,
    requested_by: Uuid,
    desired: &'static str,
    compensates: Option<Uuid>,
}

fn availability(value: domain::ProfileAvailability) -> &'static str {
    match value {
        domain::ProfileAvailability::Active => "Active",
        domain::ProfileAvailability::Inactive => "Inactive",
    }
}

impl<'a> From<&'a domain::TransitionIntent> for Intent<'a> {
    fn from(intent: &'a domain::TransitionIntent) -> Self {
        let domain::TransitionIntent {
            operation_id,
            target,
            profile,
            requested_by,
            desired,
            compensates,
        } = intent;
        Self {
            operation_id: (*operation_id).into(),
            target: (*target).into(),
            profile,
            requested_by: (*requested_by).into(),
            desired: availability(*desired),
            compensates: compensates.map(Uuid::from),
        }
    }
}

#[derive(Serialize)]
struct Execution<'a> {
    intent: Intent<'a>,
    executor: Uuid,
    actual: &'static str,
    outcome: &'static str,
}

impl<'a> From<&'a domain::TransitionExecution> for Execution<'a> {
    fn from(execution: &'a domain::TransitionExecution) -> Self {
        let domain::TransitionExecution {
            intent,
            executor,
            actual,
            outcome,
        } = execution;
        Self {
            intent: intent.into(),
            executor: (*executor).into(),
            actual: availability(*actual),
            outcome: match outcome {
                domain::TransitionOutcome::Applied => "Applied",
                domain::TransitionOutcome::Rejected => "Rejected",
            },
        }
    }
}

#[derive(Serialize)]
enum Transition<'a> {
    Intent(Intent<'a>),
    Unresolved {
        operation_id: Uuid,
        reason: &'static str,
    },
}

impl<'a> From<&'a TransitionRecord> for Transition<'a> {
    fn from(record: &'a TransitionRecord) -> Self {
        use domain::TransitionUncertainty;
        match record {
            TransitionRecord::Intent(intent) => Self::Intent(intent.into()),
            TransitionRecord::Unresolved {
                operation_id,
                reason,
            } => Self::Unresolved {
                operation_id: (*operation_id).into(),
                reason: match reason {
                    TransitionUncertainty::Unanswered => "Unanswered",
                    TransitionUncertainty::NoTimeToConfirm => "NoTimeToConfirm",
                    TransitionUncertainty::Unknown => "Unknown",
                    TransitionUncertainty::Interrupted => "Interrupted",
                },
            },
        }
    }
}

#[derive(Serialize)]
enum Refusal<'a> {
    Operation { name: &'a str },
    SessionClosed { refusals: u32 },
}

impl<'a> From<&'a Refused> for Refusal<'a> {
    fn from(refused: &'a Refused) -> Self {
        match refused {
            Refused::Operation { name } => Self::Operation {
                name: name.as_str(),
            },
            Refused::SessionClosed { refusals } => Self::SessionClosed {
                refusals: *refusals,
            },
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum Agent<'a> {
    Human,
    #[serde(rename = "a-i")]
    Ai {
        model_family: &'a str,
    },
    Service {
        unit: &'a str,
    },
    Extension {
        manifest_hash: &'a [u8; 32],
    },
}

impl<'a> From<&'a domain::AgentType> for Agent<'a> {
    fn from(agent: &'a domain::AgentType) -> Self {
        use domain::AgentType;
        match agent {
            AgentType::Human => Self::Human,
            AgentType::AI { model_family } => Self::Ai {
                model_family: model_family.as_str(),
            },
            AgentType::Service { unit } => Self::Service {
                unit: unit.as_str(),
            },
            AgentType::Extension { manifest_hash } => Self::Extension {
                manifest_hash: manifest_hash.as_array(),
            },
        }
    }
}

#[derive(Serialize)]
struct Installation<'a> {
    id: Uuid,
    org_ns: Option<Organization<'a>>,
    namespace: Uuid,
    machine_binding: Option<Binding<'a>>,
}

#[derive(Serialize)]
struct Organization<'a> {
    domain: &'a str,
    namespace: Uuid,
}

#[derive(Serialize)]
struct Binding<'a> {
    binding_hash: &'a [u8; 32],
    binding_type: &'static str,
}

impl<'a> From<&'a domain::InstallationId> for Installation<'a> {
    fn from(installation: &'a domain::InstallationId) -> Self {
        let domain::InstallationId {
            id,
            org_ns,
            namespace,
            machine_binding,
        } = installation;
        Self {
            id: (*id).into(),
            org_ns: org_ns.as_ref().map(|org| Organization {
                domain: org.domain.as_str(),
                namespace: org.namespace.into(),
            }),
            namespace: (*namespace).into(),
            machine_binding: machine_binding.as_ref().map(|binding| Binding {
                binding_hash: binding.binding_hash.as_array(),
                binding_type: match binding.binding_type {
                    domain::MachineBindingType::MachineId => "MachineId",
                    domain::MachineBindingType::TpmBound => "TpmBound",
                },
            }),
        }
    }
}

#[derive(Serialize)]
struct Scope<'a> {
    capabilities: Members<'a>,
}

/// The members in the set's own order, that of their encodings: the bare
/// capabilities by number, then those with fields.
struct Members<'a>(&'a domain::CapabilitySet);

impl Serialize for Members<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.members().map(Permission::from))
    }
}

impl<'a> From<&'a domain::CapabilitySet> for Scope<'a> {
    fn from(scope: &'a domain::CapabilitySet) -> Self {
        Self {
            capabilities: Members(scope),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum Permission<'a> {
    Admin,
    SecretRead { key_pattern: Option<&'a str> },
    SecretWrite { key_pattern: Option<&'a str> },
    SecretDelete { key_pattern: Option<&'a str> },
    SecretList,
    ProfileActivate,
    ProfileDeactivate,
    ProfileList,
    ProfileSetDefault,
    StatusRead,
    AuditRead,
    ConfigReload,
    Unlock,
    Lock,
    Delegate { max_depth: u8, scope: Scope<'a> },
    ExtensionInstall,
    ExtensionManage,
}

impl<'a> From<&'a domain::Capability> for Permission<'a> {
    fn from(member: &'a domain::Capability) -> Self {
        use domain::{Capability, exact::identifier::Identifier};
        let pattern = |pattern: &'a Option<Identifier>| pattern.as_ref().map(Identifier::as_str);
        match member {
            Capability::Admin => Self::Admin,
            Capability::SecretRead { key_pattern } => Self::SecretRead {
                key_pattern: pattern(key_pattern),
            },
            Capability::SecretWrite { key_pattern } => Self::SecretWrite {
                key_pattern: pattern(key_pattern),
            },
            Capability::SecretDelete { key_pattern } => Self::SecretDelete {
                key_pattern: pattern(key_pattern),
            },
            Capability::SecretList => Self::SecretList,
            Capability::ProfileActivate => Self::ProfileActivate,
            Capability::ProfileDeactivate => Self::ProfileDeactivate,
            Capability::ProfileList => Self::ProfileList,
            Capability::ProfileSetDefault => Self::ProfileSetDefault,
            Capability::StatusRead => Self::StatusRead,
            Capability::AuditRead => Self::AuditRead,
            Capability::ConfigReload => Self::ConfigReload,
            Capability::Unlock => Self::Unlock,
            Capability::Lock => Self::Lock,
            Capability::Delegate { max_depth, scope } => Self::Delegate {
                max_depth: *max_depth,
                scope: scope.get().into(),
            },
            Capability::ExtensionInstall => Self::ExtensionInstall,
            Capability::ExtensionManage => Self::ExtensionManage,
        }
    }
}

fn daemon(value: domain::Daemon) -> &'static str {
    use domain::Daemon;
    match value {
        Daemon::Profile => "Profile",
        Daemon::Secrets => "Secrets",
        Daemon::Wm => "Wm",
        Daemon::Launcher => "Launcher",
        Daemon::Clipboard => "Clipboard",
        Daemon::Input => "Input",
        Daemon::Snippets => "Snippets",
    }
}

#[derive(Serialize)]
enum Principal {
    Daemon(&'static str),
    User,
}

impl From<domain::Principal> for Principal {
    fn from(value: domain::Principal) -> Self {
        match value {
            domain::Principal::Daemon(id) => Self::Daemon(daemon(id)),
            domain::Principal::User => Self::User,
        }
    }
}

fn failure(reason: domain::TransitionFailure) -> &'static str {
    use domain::TransitionFailure;
    match reason {
        TransitionFailure::Conflict => "Conflict",
        TransitionFailure::Unauthorized => "Unauthorized",
        TransitionFailure::InvalidIntent => "InvalidIntent",
        TransitionFailure::PersistenceUnavailable => "PersistenceUnavailable",
    }
}

fn secret_action(value: domain::SecretAction) -> &'static str {
    use domain::SecretAction;
    match value {
        SecretAction::Get => "Get",
        SecretAction::Set => "Set",
        SecretAction::Delete => "Delete",
        SecretAction::List => "List",
        SecretAction::Lock => "Lock",
        SecretAction::FactorSubmit => "FactorSubmit",
        SecretAction::FactorUnlock => "FactorUnlock",
    }
}

fn secret_outcome(value: domain::SecretOutcome) -> &'static str {
    use domain::SecretOutcome;
    match value {
        SecretOutcome::Success => "Success",
        SecretOutcome::Locked => "Locked",
        SecretOutcome::ProfileNotActive => "ProfileNotActive",
        SecretOutcome::AccessDenied => "AccessDenied",
        SecretOutcome::RateLimited => "RateLimited",
        SecretOutcome::NotFound => "NotFound",
        SecretOutcome::InvalidKey => "InvalidKey",
        SecretOutcome::Failed => "Failed",
        SecretOutcome::Empty => "Empty",
        SecretOutcome::PolicyUnavailable => "PolicyUnavailable",
        SecretOutcome::RegulationUnavailable => "RegulationUnavailable",
        SecretOutcome::FactorNotTaken => "FactorNotTaken",
        SecretOutcome::KeyRejected => "KeyRejected",
        SecretOutcome::CombinedKeyRejected => "CombinedKeyRejected",
        SecretOutcome::AlreadyUnlocked => "AlreadyUnlocked",
        SecretOutcome::Regulated => "Regulated",
        SecretOutcome::EnrollmentChanged => "EnrollmentChanged",
        SecretOutcome::AcceptedPartial => "AcceptedPartial",
    }
}

#[derive(Serialize)]
enum Action<'a> {
    ProfileTransitionExecuted {
        execution: Execution<'a>,
    },
    ProfileTransition {
        record: Transition<'a>,
    },
    ProfileActivated {
        target: Uuid,
        duration_ms: u32,
    },
    ProfileDeactivated {
        target: Uuid,
        duration_ms: u32,
    },
    ProfileActivationFailed {
        target: Uuid,
        reason: &'static str,
    },
    ProfileDeactivationFailed {
        target: Uuid,
        reason: &'static str,
    },
    DefaultProfileChanged {
        previous: Uuid,
        current: Uuid,
    },
    IsolationViolationAttempt {
        from_profile: &'a str,
        resource: &'static str,
    },
    SecretAccessed {
        profile_id: Uuid,
        secret_ref: &'a str,
    },
    KeyRotationStarted {
        principal: Principal,
        generation: u64,
    },
    KeyRotationCompleted {
        principal: Principal,
        generation: u64,
    },
    KeyRevoked {
        daemon: &'static str,
        reason: &'static str,
        generation: u64,
    },
    SecretOperationAudited {
        action: &'static str,
        profile: &'a str,
        key: Option<&'a str>,
        requester: Uuid,
        requester_principal: Principal,
        outcome: &'static str,
    },
    BusSendRefused {
        sender: Uuid,
        sender_principal: Option<Principal>,
        refused: Refusal<'a>,
        asked_of: Option<&'static str>,
    },
    AgentConnected {
        agent_id: Uuid,
        agent_type: Agent<'a>,
    },
    AgentDisconnected {
        agent_id: Uuid,
        reason: &'static str,
    },
    InstallationCreated {
        id: Installation<'a>,
        org: Option<&'a str>,
        machine_binding_present: bool,
    },
    AuthorizationRequired {
        request_id: Uuid,
        operation: &'a str,
    },
    AuthorizationGranted {
        request_id: Uuid,
        delegator: Uuid,
        scope: Scope<'a>,
    },
    AuthorizationDenied {
        request_id: Uuid,
        reason: &'static str,
    },
    AuthorizationTimeout {
        request_id: Uuid,
    },
    DelegationRevoked {
        delegation_id: Uuid,
        revoker: Uuid,
        reason: &'static str,
    },
    HeartbeatRenewed {
        delegation_id: Uuid,
        renewal_source: Uuid,
    },
    FederationSessionEstablished {
        session_id: Uuid,
        remote_installation: Installation<'a>,
    },
    FederationSessionTerminated {
        session_id: Uuid,
        reason: &'static str,
    },
    PostureEvaluated {
        composite: u16,
    },
}

impl<'a> From<&'a AuditAction> for Action<'a> {
    #[expect(
        clippy::too_many_lines,
        reason = "one exhaustive match checks every audit action and its fields against the CLI schema"
    )]
    fn from(action: &'a AuditAction) -> Self {
        use domain::{
            AgentDisconnect, AuthorizationDenial, DelegationRevocation, FederationTermination,
            exact::identifier::{ProductDomain, SecretKey},
        };
        match action {
            AuditAction::ProfileTransitionExecuted { execution } => {
                Self::ProfileTransitionExecuted {
                    execution: execution.into(),
                }
            }
            AuditAction::ProfileTransition { record } => Self::ProfileTransition {
                record: record.into(),
            },
            AuditAction::ProfileActivated {
                target,
                duration_ms,
            } => Self::ProfileActivated {
                target: (*target).into(),
                duration_ms: *duration_ms,
            },
            AuditAction::ProfileDeactivated {
                target,
                duration_ms,
            } => Self::ProfileDeactivated {
                target: (*target).into(),
                duration_ms: *duration_ms,
            },
            AuditAction::ProfileActivationFailed { target, reason } => {
                Self::ProfileActivationFailed {
                    target: (*target).into(),
                    reason: failure(*reason),
                }
            }
            AuditAction::ProfileDeactivationFailed { target, reason } => {
                Self::ProfileDeactivationFailed {
                    target: (*target).into(),
                    reason: failure(*reason),
                }
            }
            AuditAction::DefaultProfileChanged { previous, current } => {
                Self::DefaultProfileChanged {
                    previous: (*previous).into(),
                    current: (*current).into(),
                }
            }
            AuditAction::IsolationViolationAttempt {
                from_profile,
                resource,
            } => Self::IsolationViolationAttempt {
                from_profile,
                resource: match resource {
                    IsolatedResource::Clipboard => "clipboard",
                    IsolatedResource::Secrets => "secrets",
                    IsolatedResource::Frecency => "frecency",
                    IsolatedResource::Extensions => "extensions",
                    IsolatedResource::WindowList => "windowlist",
                },
            },
            AuditAction::SecretAccessed {
                profile_id,
                secret_ref,
            } => Self::SecretAccessed {
                profile_id: (*profile_id).into(),
                secret_ref: secret_ref.as_str(),
            },
            AuditAction::KeyRotationStarted {
                principal,
                generation,
            } => Self::KeyRotationStarted {
                principal: (*principal).into(),
                generation: *generation,
            },
            AuditAction::KeyRotationCompleted {
                principal,
                generation,
            } => Self::KeyRotationCompleted {
                principal: (*principal).into(),
                generation: *generation,
            },
            AuditAction::KeyRevoked {
                daemon: id,
                reason: domain::KeyRevocation::DaemonRestarted,
                generation,
            } => Self::KeyRevoked {
                daemon: daemon(*id),
                reason: "DaemonRestarted",
                generation: *generation,
            },
            AuditAction::SecretOperationAudited {
                action,
                profile,
                key,
                requester,
                requester_principal,
                outcome,
            } => Self::SecretOperationAudited {
                action: secret_action(*action),
                profile,
                key: key.as_ref().map(SecretKey::as_str),
                requester: (*requester).into(),
                requester_principal: (*requester_principal).into(),
                outcome: secret_outcome(*outcome),
            },
            AuditAction::BusSendRefused {
                sender,
                sender_principal,
                refused,
                asked_of,
            } => Self::BusSendRefused {
                sender: (*sender).into(),
                sender_principal: sender_principal.map(Principal::from),
                refused: refused.into(),
                asked_of: asked_of.map(daemon),
            },
            AuditAction::AgentConnected {
                agent_id,
                agent_type,
            } => Self::AgentConnected {
                agent_id: (*agent_id).into(),
                agent_type: agent_type.into(),
            },
            AuditAction::AgentDisconnected { agent_id, reason } => Self::AgentDisconnected {
                agent_id: (*agent_id).into(),
                reason: match reason {
                    AgentDisconnect::Shutdown => "Shutdown",
                    AgentDisconnect::ConnectionLost => "ConnectionLost",
                },
            },
            AuditAction::InstallationCreated {
                id,
                org,
                machine_binding_present,
            } => Self::InstallationCreated {
                id: id.into(),
                org: org.as_ref().map(ProductDomain::as_str),
                machine_binding_present: *machine_binding_present,
            },
            AuditAction::AuthorizationRequired {
                request_id,
                operation,
            } => Self::AuthorizationRequired {
                request_id: (*request_id).into(),
                operation: operation.as_str(),
            },
            AuditAction::AuthorizationGranted {
                request_id,
                delegator,
                scope,
            } => Self::AuthorizationGranted {
                request_id: (*request_id).into(),
                delegator: (*delegator).into(),
                scope: scope.into(),
            },
            AuditAction::AuthorizationDenied { request_id, reason } => Self::AuthorizationDenied {
                request_id: (*request_id).into(),
                reason: match reason {
                    AuthorizationDenial::InsufficientAttestation => "InsufficientAttestation",
                    AuthorizationDenial::Policy => "Policy",
                    AuthorizationDenial::Declined => "Declined",
                },
            },
            AuditAction::AuthorizationTimeout { request_id } => Self::AuthorizationTimeout {
                request_id: (*request_id).into(),
            },
            AuditAction::DelegationRevoked {
                delegation_id,
                revoker,
                reason,
            } => Self::DelegationRevoked {
                delegation_id: (*delegation_id).into(),
                revoker: (*revoker).into(),
                reason: match reason {
                    DelegationRevocation::Expired => "Expired",
                    DelegationRevocation::Explicit => "Explicit",
                    DelegationRevocation::HeartbeatLost => "HeartbeatLost",
                },
            },
            AuditAction::HeartbeatRenewed {
                delegation_id,
                renewal_source,
            } => Self::HeartbeatRenewed {
                delegation_id: (*delegation_id).into(),
                renewal_source: (*renewal_source).into(),
            },
            AuditAction::FederationSessionEstablished {
                session_id,
                remote_installation,
            } => Self::FederationSessionEstablished {
                session_id: (*session_id).into(),
                remote_installation: remote_installation.into(),
            },
            AuditAction::FederationSessionTerminated { session_id, reason } => {
                Self::FederationSessionTerminated {
                    session_id: (*session_id).into(),
                    reason: match reason {
                        FederationTermination::PeerDisconnected => "PeerDisconnected",
                        FederationTermination::LocallyClosed => "LocallyClosed",
                        FederationTermination::TrustRevoked => "TrustRevoked",
                    },
                }
            }
            AuditAction::PostureEvaluated { composite } => Self::PostureEvaluated {
                composite: (*composite).into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_preserves_the_decomposed_key_and_omits_an_absent_agent() {
        let entry = AuditEntry::new(
            9,
            11,
            AuditAction::SecretOperationAudited {
                action: domain::SecretAction::Get,
                profile: domain::TrustProfileName::try_from("work").unwrap(),
                key: Some(domain::exact::identifier::SecretKey::new("e\u{301}").unwrap()),
                requester: domain::DaemonId::from_uuid(Uuid::from_u128(1)),
                requester_principal: domain::Principal::Daemon(domain::Daemon::Launcher),
                outcome: domain::SecretOutcome::Success,
            },
            [0xab; 32],
            None,
        );
        let expected = concat!(
            r#"{"schema_version":3,"sequence":9,"timestamp_ms":11,"action":{"SecretOperationAudited":{"action":"Get","profile":"work","key":""#,
            "e\u{301}",
            r#"","requester":"00000000-0000-0000-0000-000000000001","requester_principal":{"Daemon":"Launcher"},"outcome":"Success"}},"#,
            r#""prev_hash":"abababababababababababababababababababababababababababababababab"}"#
        );
        assert_eq!(
            serde_json::to_string(&Entry::from(&entry)).unwrap(),
            expected
        );
    }

    #[test]
    fn nested_delegations_and_transition_evidence_keep_their_cli_shapes() {
        use domain::{Capability, CapabilitySet, ProfileAvailability, TransitionOutcome};
        let scope = CapabilitySet::try_from([Capability::delegate(
            1,
            CapabilitySet::try_from([Capability::Admin]).unwrap(),
        )
        .unwrap()])
        .unwrap();
        assert_eq!(
            serde_json::to_string(&Scope::from(&scope)).unwrap(),
            r#"{"capabilities":[{"delegate":{"max_depth":1,"scope":{"capabilities":["admin"]}}}]}"#
        );
        let action = AuditAction::ProfileTransitionExecuted {
            execution: domain::TransitionExecution {
                intent: domain::TransitionIntent {
                    operation_id: domain::TransitionId::new(Uuid::from_u128(1)).unwrap(),
                    target: domain::ProfileId::from_uuid(Uuid::from_u128(2)),
                    profile: domain::TrustProfileName::try_from("work").unwrap(),
                    requested_by: domain::DaemonId::from_uuid(Uuid::from_u128(3)),
                    desired: ProfileAvailability::Active,
                    compensates: None,
                },
                executor: domain::DaemonId::from_uuid(Uuid::from_u128(4)),
                actual: ProfileAvailability::Active,
                outcome: TransitionOutcome::Applied,
            },
        };
        assert_eq!(
            serde_json::to_string(&Action::from(&action)).unwrap(),
            concat!(
                r#"{"ProfileTransitionExecuted":{"execution":{"intent":{"operation_id":"00000000-0000-0000-0000-000000000001","#,
                r#""target":"00000000-0000-0000-0000-000000000002","profile":"work","requested_by":"00000000-0000-0000-0000-000000000003","#,
                r#""desired":"Active","compensates":null},"executor":"00000000-0000-0000-0000-000000000004","actual":"Active","outcome":"Applied"}}}"#
            )
        );
    }
}
