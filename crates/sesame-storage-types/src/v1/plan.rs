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
use sesame_types::v1::exact::fixed::{self, Encoding};

/// Token-free explanation of a derived plan. Previewing does not create an
/// executable plan record, and this type has no approval/apply conversion.
/// Wire keys: 0 `request_digest`, 1 `evidence_digest`, 2 `effects`, 3 `permissions`,
/// 4 `interruption`, 5 `diagnostics`.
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
/// Wire keys: 0 `plan_id`, 1 `token`, 2 `spec_digest`, 3 `evidence_digest`,
/// 4 `effects`, 5 `risks`, 6 `authorization`, 7 `permissions`, 8 `interruption`,
/// 9 `expires_at`, 10 `warnings`.
#[derive(Serialize, Deserialize)]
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

impl std::fmt::Debug for WorkspaceStoragePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkspaceStoragePlan([REDACTED])")
    }
}

/// Fields of a plan issued by the helper.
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

impl std::fmt::Debug for PlanFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlanFields([REDACTED])")
    }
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

sesame_types::v1_uuid_identifier!(
    /// Helper-generated plan identifier (`UUIDv7`).
    PlanId, allow, ordered_v7, bare
);

/// Semantic effect of a storage operation.
///
/// These are audit/UI descriptions, not executable instructions.
/// Wire variants: 0 `CreateStorage`, 1 `ConfigureMountPoint`, 2 `ConfigureBootAvailability`,
/// 3 `InstallMountHelper`, 4 `Mount`, 5 `UnmountIncorrect`, 6 `RepairOwnership`,
/// 7 `RepairPermissions`, 8 `EnableEncryption`, 9 `VerifyEncryption`,
/// 10 `ConfigurePersistentMount`, 11 `RemoveObsoleteConfiguration`, 12 `PreserveStorage`,
/// 13 `DestroyStorage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum StorageEffect {
    /// Create new workspace storage (volume, partition, container).
    CreateStorage = 0,
    /// Configure the mount point (macOS `synthetic.conf`, Linux mount
    /// unit, Windows mount manager).
    ConfigureMountPoint = 1,
    /// Configure boot-time availability (`LaunchDaemon`, systemd
    /// unit, Windows Service).
    ConfigureBootAvailability = 2,
    /// Install or update the mount helper/boot service.
    InstallMountHelper = 3,
    /// Mount the workspace storage at the expected path.
    Mount = 4,
    /// Unmount from an incorrect location before remounting.
    UnmountIncorrect = 5,
    /// Repair ownership on the workspace root.
    RepairOwnership = 6,
    /// Repair permissions on the workspace root.
    RepairPermissions = 7,
    /// Enable encryption on the workspace storage.
    EnableEncryption = 8,
    /// Verify encryption state without changing it.
    VerifyEncryption = 9,
    /// Configure fstab or equivalent persistent mount entry.
    ConfigurePersistentMount = 10,
    /// Remove obsolete configuration from a prior installation.
    RemoveObsoleteConfiguration = 11,
    /// Preserve existing storage (no destructive changes).
    PreserveStorage = 12,
    /// Destroy storage and all contained data.
    DestroyStorage = 13,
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

/// Wire variants: 0 `CreateStartupVolume`, 1 `DeleteVolume` (0 non-nil `volume`).
/// The client supplies its requested display label; only the observed UUID
/// identifies the enrolled volume being removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum PlanRisk {
    CreateStartupVolume = 0,
    DeleteVolume {
        volume: super::identity::ResourceUuid,
    } = 1,
}

impl PlanRisk {
    /// A sender cannot downgrade the severity of a deletion.
    #[must_use]
    pub const fn severity(self) -> PlanRiskSeverity {
        match self {
            Self::CreateStartupVolume => PlanRiskSeverity::Low,
            Self::DeleteVolume { .. } => PlanRiskSeverity::High,
        }
    }
}

/// Severity of a plan risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanRiskSeverity {
    Low,
    Medium,
    High,
}

/// Authorization class a plan requires, derived by the helper from
/// its effects.
/// Wire variants: 0 `None`, 1 `Administrative`, 2 `Destructive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AuthorizationRequirement {
    /// No authorization (inspection-only effects).
    None = 0,
    /// Administrative authorization (create, configure, repair).
    Administrative = 1,
    /// Distinct destructive authorization (destroy).
    Destructive = 2,
}

impl std::fmt::Display for AuthorizationRequirement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Administrative => "administrative",
            Self::Destructive => "destructive",
        })
    }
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
/// Discriminants increase with strength so `max` selects the strongest requirement.
/// Wire variants: 0 `None`, 1 `Approval`, 2 `Logout`, 3 `Reboot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum InterruptionRequirement {
    None = 0,
    /// The user must approve a background item before it activates.
    Approval = 1,
    Logout = 2,
    Reboot = 3,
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
pub struct AuthorizedPlan {
    plan_id: PlanId,
    token: PlanToken,
    authorization: AuthorizationRequirement,
    permissions: PermissionSet,
}

impl std::fmt::Debug for AuthorizedPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthorizedPlan([REDACTED])")
    }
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
///
/// ```compile_fail,E0271
/// use sesame_storage_types::v1::plan::PlanToken;
/// use sesame_types::v1::exact::{Payload, driver::{Contract, Governance}};
/// #[derive(serde::Serialize)]
/// struct Record<'a>(&'a PlanToken);
/// impl Payload for Record<'_> { type Storage = <PlanToken as Payload>::Storage; }
/// impl Contract for Record<'_> { const BYTES: usize = 1024; }
/// fn leak(token: &PlanToken) {
///     let owner = Governance::start();
///     let _ = sesame_types::v1::archive::encode_public(&owner.scope(), &Record(token));
/// }
/// ```
///
/// ```compile_fail,E0599
/// use sesame_storage_types::v1::plan::PlanToken;
/// let token = PlanToken::from_entropy([7; 32]);
/// let duplicate = token.clone();
/// ```
#[derive(PartialEq, Eq, Serialize, zeroize::ZeroizeOnDrop)]
#[serde(transparent)]
pub struct PlanToken([u8; PLAN_TOKEN_LENGTH]);

impl sesame_types::v1::exact::Payload for PlanToken {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl<'de> Deserialize<'de> for PlanToken {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_generate(|bytes| fixed::decode_into(deserializer, Encoding::Tuple, bytes))
    }
}

impl TryFrom<&[u8]> for PlanToken {
    type Error = std::array::TryFromSliceError;

    fn try_from(source: &[u8]) -> Result<Self, Self::Error> {
        let source: &[u8; PLAN_TOKEN_LENGTH] = source.try_into()?;
        Self::try_generate(|destination| {
            destination.copy_from_slice(source);
            Ok(())
        })
    }
}

impl PlanToken {
    /// Fill the guarded token directly. Partial output is wiped on failure.
    ///
    /// # Errors
    /// Propagates the entropy source's failure.
    pub fn try_generate<E>(
        fill: impl FnOnce(&mut [u8; PLAN_TOKEN_LENGTH]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut token = Self([0; PLAN_TOKEN_LENGTH]);
        fill(&mut token.0)?;
        Ok(token)
    }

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

sesame_types::v1_uuid_identifier!(
    /// Helper-generated operation identifier (`UUIDv7`).
    OperationId, allow, ordered_v7, bare
);

#[cfg(test)]
mod tests {
    use super::*;

    const _: fn([u8; 32]) -> PlanToken = PlanToken;
    const _: fn(uuid::Uuid) -> PlanId = PlanId;
    const _: fn(uuid::Uuid) -> OperationId = OperationId;

    #[test]
    fn requirements_map_to_distinct_rights() {
        use sesame_types::v1::AuthorizationRight;
        assert_eq!(AuthorizationRequirement::None.to_string(), "none");
        assert_eq!(
            AuthorizationRequirement::Administrative.to_string(),
            "administrative"
        );
        assert_eq!(
            AuthorizationRequirement::Destructive.to_string(),
            "destructive"
        );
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

    fn fields(authorization: AuthorizationRequirement) -> PlanFields {
        PlanFields {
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
        }
    }

    #[test]
    fn risks_bind_severity_to_the_effect_and_refuse_display_text() {
        use sesame_types::v1::{archive, exact};

        let create = exact::decode::<PlanRisk>(&[0]).unwrap();
        assert_eq!(create, PlanRisk::CreateStartupVolume);
        assert_eq!(create.severity(), PlanRiskSeverity::Low);
        let delete = br#"{"DeleteVolume":{"volume":"00000000-0000-0000-0000-000000000001"}}"#;
        let risk = archive::decode::<PlanRisk>(delete).unwrap();
        assert_eq!(risk.severity(), PlanRiskSeverity::High);
        assert_eq!(serde_json::to_vec(&risk).unwrap(), delete);
        for invalid in [
            br#"{"DeleteVolume":{"volume":"00000000-0000-0000-0000-000000000000"}}"#.as_slice(),
            br#"{"DeleteVolume":{"volume":"00000000-0000-0000-0000-000000000001","severity":"Low"}}"#,
            br#"{"description":"safe","severity":"Low","mitigation":null}"#,
            br#"{"DeleteVolume":{}}"#,
        ] {
            assert!(archive::decode::<PlanRisk>(invalid).is_err());
        }
        assert!(exact::decode::<PlanRisk>(&[2]).is_err());
    }

    #[test]
    fn plan_diagnostics_remain_redacted_through_issue_and_approval() {
        let mut fields = fields(AuthorizationRequirement::Administrative);
        fields.risks.push(PlanRisk::DeleteVolume {
            volume: super::super::identity::ResourceUuid::new(uuid::Uuid::from_u128(1)).unwrap(),
        });
        assert_eq!(format!("{fields:?}"), "PlanFields([REDACTED])");
        let issued = WorkspaceStoragePlan::issue(fields);
        assert_eq!(format!("{issued:?}"), "WorkspaceStoragePlan([REDACTED])");
        let approved = issued.approve();
        assert_eq!(format!("{approved:?}"), "AuthorizedPlan([REDACTED])");
    }

    #[test]
    fn approve_carries_id_token_and_requirement_together() {
        let issued = WorkspaceStoragePlan::issue(fields(AuthorizationRequirement::Destructive));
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
        for length in [31, 32, 33] {
            let input = &[7; 33][..length];
            let token = PlanToken::try_from(input);
            assert_eq!(token.is_ok(), length == 32);
            if let Ok(token) = token {
                assert_eq!(token, PlanToken::from_entropy([7; 32]));
                assert_ne!(token.as_bytes().as_ptr(), input.as_ptr());
            }
        }
        assert!(sesame_types::v1::archive::decode::<PlanToken>(b"[]").is_err());
        let short = format!("[{}]", vec!["1"; PLAN_TOKEN_LENGTH - 1].join(","));
        assert!(sesame_types::v1::archive::decode::<PlanToken>(short.as_bytes()).is_err());
        let exact = format!("[{}]", vec!["1"; PLAN_TOKEN_LENGTH].join(","));
        assert!(sesame_types::v1::archive::decode::<PlanToken>(exact.as_bytes()).is_ok());
    }

    #[test]
    fn plan_rejects_unknown_fields() {
        let plan = WorkspaceStoragePlan::issue(fields(AuthorizationRequirement::None));
        let mut value = serde_json::to_value(plan).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("native_plan".into(), serde_json::json!([]));
        assert!(
            sesame_types::v1::archive::decode::<WorkspaceStoragePlan>(value.to_string().as_bytes())
                .is_err()
        );
    }

    #[test]
    fn identifiers_are_uuids() {
        assert!(sesame_types::v1::archive::decode::<PlanId>(br#""plan-001""#).is_err());
        assert!(sesame_types::v1::archive::decode::<OperationId>(br#""op""#).is_err());
        let id = OperationId::generate();
        let round: OperationId =
            sesame_types::v1::archive::decode(&serde_json::to_vec(&id).unwrap()).unwrap();
        assert_eq!(round, id);
    }

    #[test]
    fn digest_display_hex() {
        assert_eq!(Digest::from_bytes([0xAB; 32]).to_string(), "ab".repeat(32));
    }

    #[test]
    fn interruption_display_distinguishes_approval() {
        assert_ne!(
            InterruptionRequirement::Approval.to_string(),
            InterruptionRequirement::Reboot.to_string()
        );
    }
}
