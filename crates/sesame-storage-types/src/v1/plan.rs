//! Workspace storage reconciliation plans.
//!
//! A plan describes what changes are needed to bring observed
//! storage state into compliance with the desired specification.
//! Plans are produced by the helper, reviewed by the user, approved,
//! and applied.
//!
//! Client approval keeps the plan identifier, token, and advertised
//! requirement together. It does not grant privileged execution authority:
//! the helper must validate its retained plan and authorize every apply.

use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use super::diagnostic::StorageDiagnostic;
pub use super::digest::Digest;
use super::permission::PermissionSet;

/// Token-free explanation of a derived plan. Previewing does not create an
/// executable plan record, and this type has no approval/apply conversion.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceStoragePreview {
    pub request_digest: super::digest::ContentDigest,
    pub evidence_digest: super::digest::ContentDigest,
    pub effects: Vec<super::effect::ScopedEffect>,
    pub permissions: super::permission::PermissionSet,
    pub interruption: InterruptionRequirement,
    pub diagnostics: Vec<StorageDiagnostic>,
}

/// Length of a plan token in bytes (256 bits of OS entropy).
pub const PLAN_TOKEN_LENGTH: usize = 32;

/// How long a plan token remains valid, in seconds: the lifetime of the
/// prepared plan it authorizes, which the engine that issues it enforces
/// and the wire protocol holds fixed.
pub const PLAN_TOKEN_LIFETIME_SECS: u64 = 300;

/// A reconciliation plan for workspace storage.
///
/// Carries semantic effects for review; never native operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceStoragePlan {
    plan_id: PlanId,
    token: PlanToken,
    spec_digest: Digest,
    evidence_digest: Digest,
    effects: Vec<StorageEffect>,
    risks: Vec<PlanRisk>,
    authorization: AuthorizationRequirement,
    permissions: PermissionSet,
    interruption: InterruptionRequirement,
    expires_at: SystemTime,
    warnings: Vec<StorageDiagnostic>,
}

/// Fields of a plan issued by the helper.
#[derive(Debug, Clone)]
pub struct PlanFields {
    pub plan_id: PlanId,
    pub token: PlanToken,
    pub spec_digest: Digest,
    pub evidence_digest: Digest,
    pub effects: Vec<StorageEffect>,
    pub risks: Vec<PlanRisk>,
    pub authorization: AuthorizationRequirement,
    pub permissions: PermissionSet,
    pub interruption: InterruptionRequirement,
    pub expires_at: SystemTime,
    pub warnings: Vec<StorageDiagnostic>,
}

impl WorkspaceStoragePlan {
    /// Issue a plan. Called by the helper after it has derived the
    /// effects and authorization requirement from fresh evidence.
    #[must_use]
    pub fn issue(fields: PlanFields) -> Self {
        let PlanFields {
            plan_id,
            token,
            spec_digest,
            evidence_digest,
            effects,
            risks,
            authorization,
            permissions,
            interruption,
            expires_at,
            warnings,
        } = fields;
        Self {
            plan_id,
            token,
            spec_digest,
            evidence_digest,
            effects,
            risks,
            authorization,
            permissions,
            interruption,
            expires_at,
            warnings,
        }
    }

    /// Approve this plan for application, consuming it.
    #[must_use]
    pub fn approve(self) -> AuthorizedPlan {
        AuthorizedPlan {
            plan_id: self.plan_id,
            token: self.token,
            authorization: self.authorization,
            permissions: self.permissions,
        }
    }

    #[must_use]
    pub const fn plan_id(&self) -> &PlanId {
        &self.plan_id
    }

    #[must_use]
    pub const fn spec_digest(&self) -> &Digest {
        &self.spec_digest
    }

    #[must_use]
    pub const fn evidence_digest(&self) -> &Digest {
        &self.evidence_digest
    }

    #[must_use]
    pub fn effects(&self) -> &[StorageEffect] {
        &self.effects
    }

    #[must_use]
    pub fn risks(&self) -> &[PlanRisk] {
        &self.risks
    }

    #[must_use]
    pub const fn authorization(&self) -> AuthorizationRequirement {
        self.authorization
    }

    /// Complete independent requirements advertised by the helper, not grants.
    #[must_use]
    pub const fn permissions(&self) -> &PermissionSet {
        &self.permissions
    }

    #[must_use]
    pub const fn interruption(&self) -> InterruptionRequirement {
        self.interruption
    }

    #[must_use]
    pub const fn expires_at(&self) -> SystemTime {
        self.expires_at
    }

    #[must_use]
    pub fn warnings(&self) -> &[StorageDiagnostic] {
        &self.warnings
    }
}

/// Helper-generated plan identifier (`UUIDv7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlanId(uuid::Uuid);

impl PlanId {
    /// A new time-ordered identifier.
    #[must_use]
    pub fn generate() -> Self {
        Self(uuid::Uuid::now_v7())
    }

    #[must_use]
    pub const fn from_uuid(uuid: uuid::Uuid) -> Self {
        Self(uuid)
    }

    #[must_use]
    pub const fn as_uuid(&self) -> &uuid::Uuid {
        &self.0
    }
}

impl std::fmt::Display for PlanId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Semantic effect of a storage operation.
///
/// These are audit/UI descriptions, not executable instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StorageEffect {
    /// Create new workspace storage (volume, partition, container).
    CreateStorage,
    /// Configure the mount point (macOS `synthetic.conf`, Linux mount
    /// unit, Windows mount manager).
    ConfigureMountPoint,
    /// Configure boot-time availability (`LaunchDaemon`, systemd
    /// unit, Windows Service).
    ConfigureBootAvailability,
    /// Install or update the mount helper/boot service.
    InstallMountHelper,
    /// Mount the workspace storage at the expected path.
    Mount,
    /// Unmount from an incorrect location before remounting.
    UnmountIncorrect,
    /// Repair ownership on the workspace root.
    RepairOwnership,
    /// Repair permissions on the workspace root.
    RepairPermissions,
    /// Enable encryption on the workspace storage.
    EnableEncryption,
    /// Verify encryption state without changing it.
    VerifyEncryption,
    /// Configure fstab or equivalent persistent mount entry.
    ConfigurePersistentMount,
    /// Remove obsolete configuration from a prior installation.
    RemoveObsoleteConfiguration,
    /// Preserve existing storage (no destructive changes).
    PreserveStorage,
    /// Destroy storage and all contained data.
    DestroyStorage,
}

impl std::fmt::Display for StorageEffect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CreateStorage => "Create workspace storage",
            Self::ConfigureMountPoint => "Configure mount point",
            Self::ConfigureBootAvailability => "Configure boot availability",
            Self::InstallMountHelper => "Install mount helper",
            Self::Mount => "Mount workspace",
            Self::UnmountIncorrect => "Unmount from incorrect location",
            Self::RepairOwnership => "Repair ownership",
            Self::RepairPermissions => "Repair permissions",
            Self::EnableEncryption => "Enable encryption",
            Self::VerifyEncryption => "Verify encryption",
            Self::ConfigurePersistentMount => "Configure persistent mount",
            Self::RemoveObsoleteConfiguration => "Remove obsolete configuration",
            Self::PreserveStorage => "Preserve existing storage",
            Self::DestroyStorage => "Destroy storage and all data",
        })
    }
}

/// A risk associated with a plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanRisk {
    /// What might go wrong.
    pub description: String,
    /// How severe the risk is.
    pub severity: PlanRiskSeverity,
    /// What mitigation is available.
    pub mitigation: Option<String>,
}

/// Severity of a plan risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlanRiskSeverity {
    Low,
    Medium,
    High,
}

/// Authorization class a plan requires, derived by the helper from
/// its effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorizationRequirement {
    /// No authorization (inspection-only effects).
    None,
    /// Administrative authorization (create, configure, repair).
    Administrative,
    /// Distinct destructive authorization (destroy).
    Destructive,
}

impl AuthorizationRequirement {
    /// The platform right the requirement is asked as: none for a plan
    /// that requires none. The one statement of the mapping, read by the
    /// helper's authorizer and by the client that acquires the right.
    #[must_use]
    pub const fn right(self) -> Option<sesame_types::v1::AuthorizationRight> {
        match self {
            Self::None => None,
            Self::Administrative => Some(sesame_types::v1::AuthorizationRight::Administrative),
            Self::Destructive => Some(sesame_types::v1::AuthorizationRight::Destructive),
        }
    }
}

/// System interruption needed for changes to take effect.
///
/// Ordered by strength (declaration order): the strongest of several
/// requirements is their `max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum InterruptionRequirement {
    None,
    /// The user must approve a background item before it activates.
    Approval,
    Logout,
    Reboot,
}

impl std::fmt::Display for InterruptionRequirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Approval => "approval required in System Settings",
            Self::Logout => "logout required",
            Self::Reboot => "reboot required",
        })
    }
}

/// A client-approved plan ready to request application.
///
/// Constructed only by [`WorkspaceStoragePlan::approve`].
/// This is not helper-validated authority. The helper independently validates
/// the retained plan, token, principal, expiry, evidence, and authorization.
#[derive(Debug, Clone)]
pub struct AuthorizedPlan {
    plan_id: PlanId,
    token: PlanToken,
    authorization: AuthorizationRequirement,
    permissions: PermissionSet,
}

impl AuthorizedPlan {
    #[must_use]
    pub const fn permissions(&self) -> &PermissionSet {
        &self.permissions
    }

    #[must_use]
    pub const fn plan_id(&self) -> &PlanId {
        &self.plan_id
    }

    #[must_use]
    pub const fn authorization(&self) -> AuthorizationRequirement {
        self.authorization
    }

    /// Split into the values an apply or cancel request carries.
    #[must_use]
    pub fn into_parts(self) -> (PlanId, PlanToken, AuthorizationRequirement) {
        (self.plan_id, self.token, self.authorization)
    }
}

/// Opaque single-use plan token: 256 bits generated by the helper.
///
/// Fixed length; `Debug` is redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PlanToken([u8; PLAN_TOKEN_LENGTH]);

impl PlanToken {
    /// Wrap helper-generated entropy.
    #[must_use]
    pub const fn from_entropy(bytes: [u8; PLAN_TOKEN_LENGTH]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PLAN_TOKEN_LENGTH] {
        &self.0
    }
}

impl std::fmt::Debug for PlanToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlanToken([REDACTED])")
    }
}

/// Helper-generated operation identifier (`UUIDv7`). Ordering is
/// creation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OperationId(uuid::Uuid);

impl OperationId {
    #[must_use]
    pub fn generate() -> Self {
        Self(uuid::Uuid::now_v7())
    }

    #[must_use]
    pub const fn from_uuid(uuid: uuid::Uuid) -> Self {
        Self(uuid)
    }

    #[must_use]
    pub const fn as_uuid(&self) -> &uuid::Uuid {
        &self.0
    }
}

impl std::fmt::Display for OperationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_map_to_distinct_rights() {
        use sesame_types::v1::AuthorizationRight;
        assert_eq!(AuthorizationRequirement::None.right(), None);
        assert_eq!(
            AuthorizationRequirement::Administrative.right(),
            Some(AuthorizationRight::Administrative)
        );
        assert_eq!(
            AuthorizationRequirement::Destructive.right(),
            Some(AuthorizationRight::Destructive)
        );
    }

    #[test]
    fn destroy_storage_never_maps_to_administrative_right() {
        use crate::v1::authorization::effects::requirement_for_effects;
        assert_eq!(
            requirement_for_effects(&[StorageEffect::DestroyStorage]).right(),
            Some(sesame_types::v1::AuthorizationRight::Destructive)
        );
    }

    fn plan(authorization: AuthorizationRequirement) -> WorkspaceStoragePlan {
        WorkspaceStoragePlan::issue(PlanFields {
            plan_id: PlanId::generate(),
            token: PlanToken::from_entropy([7; PLAN_TOKEN_LENGTH]),
            spec_digest: Digest::from_bytes([1; 32]),
            evidence_digest: Digest::from_bytes([2; 32]),
            effects: vec![StorageEffect::CreateStorage],
            risks: Vec::new(),
            authorization,
            permissions: PermissionSet::new([
                crate::v1::permission::StoragePermission::ConfigureMachineStorage,
            ]),
            interruption: InterruptionRequirement::None,
            expires_at: SystemTime::UNIX_EPOCH,
            warnings: Vec::new(),
        })
    }

    #[test]
    fn approve_carries_id_token_and_requirement_together() {
        let issued = plan(AuthorizationRequirement::Destructive);
        let plan_id = *issued.plan_id();
        let (id, token, requirement) = issued.approve().into_parts();
        assert_eq!(id, plan_id);
        assert_eq!(token, PlanToken::from_entropy([7; PLAN_TOKEN_LENGTH]));
        assert_eq!(requirement, AuthorizationRequirement::Destructive);
    }

    #[test]
    fn token_debug_is_redacted() {
        assert_eq!(
            format!("{:?}", PlanToken::from_entropy([9; PLAN_TOKEN_LENGTH])),
            "PlanToken([REDACTED])"
        );
    }

    #[test]
    fn token_rejects_wrong_length() {
        assert!(serde_json::from_str::<PlanToken>("[]").is_err());
        let short = format!("[{}]", vec!["1"; PLAN_TOKEN_LENGTH - 1].join(","));
        assert!(serde_json::from_str::<PlanToken>(&short).is_err());
        let exact = format!("[{}]", vec!["1"; PLAN_TOKEN_LENGTH].join(","));
        assert!(serde_json::from_str::<PlanToken>(&exact).is_ok());
    }

    #[test]
    fn plan_rejects_unknown_fields() {
        let mut value = serde_json::to_value(plan(AuthorizationRequirement::None)).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("native_plan".into(), serde_json::json!([]));
        assert!(serde_json::from_value::<WorkspaceStoragePlan>(value).is_err());
    }

    #[test]
    fn identifiers_are_uuids() {
        assert!(serde_json::from_str::<PlanId>("\"plan-001\"").is_err());
        assert!(serde_json::from_str::<OperationId>("\"op\"").is_err());
        let id = OperationId::generate();
        let round: OperationId =
            serde_json::from_str(&serde_json::to_string(&id).unwrap()).unwrap();
        assert_eq!(round, id);
    }

    #[test]
    fn digest_display_hex() {
        assert_eq!(Digest::from_bytes([0xAB; 32]).to_string(), "ab".repeat(32));
    }

    #[test]
    fn interruption_order_is_strength() {
        assert!(InterruptionRequirement::None < InterruptionRequirement::Approval);
        assert!(InterruptionRequirement::Approval < InterruptionRequirement::Logout);
        assert!(InterruptionRequirement::Logout < InterruptionRequirement::Reboot);
    }

    #[test]
    fn interruption_display_distinguishes_approval() {
        assert_ne!(
            InterruptionRequirement::Approval.to_string(),
            InterruptionRequirement::Reboot.to_string()
        );
    }
}
