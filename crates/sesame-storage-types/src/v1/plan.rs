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

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};

use super::diagnostic::StorageDiagnostic;
pub use super::digest::Digest;
use super::permission::PermissionSet;
use sesame_types::v1::FixedSecret;
use sesame_types::v1::exact::duration::WallTime;

/// Token-free explanation of a derived plan. Previewing does not create an
/// executable plan record, and this type has no approval/apply conversion.
/// A closed record.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct WorkspaceStoragePreview {
    #[cbor(n = 0)]
    pub request_digest: super::digest::ContentDigest,
    #[cbor(n = 1)]
    pub evidence_digest: super::digest::ContentDigest,
    #[cbor(n = 2)]
    pub effects: Vec<super::effect::ScopedEffect>,
    #[cbor(n = 3)]
    pub permissions: super::permission::PermissionSet,
    #[cbor(n = 4)]
    pub interruption: InterruptionRequirement,
    #[cbor(n = 5)]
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
/// A closed record.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct WorkspaceStoragePlan {
    #[cbor(n = 0)]
    plan_id: PlanId,
    #[cbor(n = 1)]
    token: PlanToken,
    #[cbor(n = 2)]
    spec_digest: Digest,
    #[cbor(n = 3)]
    evidence_digest: Digest,
    #[cbor(n = 4)]
    effects: Vec<StorageEffect>,
    #[cbor(n = 5)]
    risks: Vec<PlanRisk>,
    #[cbor(n = 6)]
    authorization: AuthorizationRequirement,
    #[cbor(n = 7)]
    permissions: PermissionSet,
    #[cbor(n = 8)]
    interruption: InterruptionRequirement,
    #[cbor(n = 9)]
    expires_at: WallTime,
    #[cbor(n = 10)]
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
    pub expires_at: WallTime,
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

    /// Approve this plan for application. The plan is read, whoever holds
    /// it: a reply that lends it stays whole, and the approval holds a copy
    /// of the token in guarded storage of its own.
    #[must_use]
    pub fn approve(&self) -> AuthorizedPlan {
        AuthorizedPlan {
            plan_id: self.plan_id,
            token: self.token.copied(),
            authorization: self.authorization,
            permissions: self.permissions.clone(),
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

    /// When the plan's token stops authorizing it, by the helper's clock.
    #[must_use]
    pub const fn expires_at(&self) -> WallTime {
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
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum StorageEffect {
    /// Create new workspace storage (volume, partition, container).
    #[cbor(n = 0)]
    CreateStorage,
    /// Configure the mount point (macOS `synthetic.conf`, Linux mount
    /// unit, Windows mount manager).
    #[cbor(n = 1)]
    ConfigureMountPoint,
    /// Configure boot-time availability (`LaunchDaemon`, systemd
    /// unit, Windows Service).
    #[cbor(n = 2)]
    ConfigureBootAvailability,
    /// Install or update the mount helper/boot service.
    #[cbor(n = 3)]
    InstallMountHelper,
    /// Mount the workspace storage at the expected path.
    #[cbor(n = 4)]
    Mount,
    /// Unmount from an incorrect location before remounting.
    #[cbor(n = 5)]
    UnmountIncorrect,
    /// Repair ownership on the workspace root.
    #[cbor(n = 6)]
    RepairOwnership,
    /// Repair permissions on the workspace root.
    #[cbor(n = 7)]
    RepairPermissions,
    /// Enable encryption on the workspace storage.
    #[cbor(n = 8)]
    EnableEncryption,
    /// Verify encryption state without changing it.
    #[cbor(n = 9)]
    VerifyEncryption,
    /// Configure fstab or equivalent persistent mount entry.
    #[cbor(n = 10)]
    ConfigurePersistentMount,
    /// Remove obsolete configuration from a prior installation.
    #[cbor(n = 11)]
    RemoveObsoleteConfiguration,
    /// Preserve existing storage (no destructive changes).
    #[cbor(n = 12)]
    PreserveStorage,
    /// Destroy storage and all contained data.
    #[cbor(n = 13)]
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

/// The client supplies its requested display label; only the observed UUID,
/// never nil, identifies the enrolled volume being removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum PlanRisk {
    #[cbor(n = 0)]
    CreateStartupVolume,
    #[cbor(n = 1)]
    DeleteVolume {
        #[cbor(n = 0)]
        volume: super::identity::ResourceUuid,
    },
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum AuthorizationRequirement {
    /// No authorization (inspection-only effects).
    #[cbor(n = 0)]
    None,
    /// Administrative authorization (create, configure, repair).
    #[cbor(n = 1)]
    Administrative,
    /// Distinct destructive authorization (destroy).
    #[cbor(n = 2)]
    Destructive,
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
/// Declared in order of strength, which the numbers follow, so `max` selects
/// the strongest requirement.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, CBORBoundedEncodable, CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum InterruptionRequirement {
    #[cbor(n = 0)]
    None,
    /// The user must approve a background item before it activates.
    #[cbor(n = 1)]
    Approval,
    #[cbor(n = 2)]
    Logout,
    #[cbor(n = 3)]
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
/// A byte string of exactly 32 bytes, held inline, erased when released;
/// `Debug` is redacted. Only guarded output carries it:
///
/// ```compile_fail,E0271
/// use sesame_storage_types::v1::plan::PlanToken;
/// use sesame_types::v1::exact::{self, driver::{Carries, Contract, Scope}};
/// struct Limit;
/// impl Contract for Limit { const BYTES: usize = 1024; }
/// impl Carries<PlanToken> for Limit {}
/// fn leak(scope: &Scope<'_, Limit>, token: &PlanToken) {
///     let _ = exact::encode_bounded(scope, token);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use sesame_storage_types::v1::plan::PlanToken;
/// let token = PlanToken::from_entropy([7; 32]);
/// let duplicate = token.clone();
/// ```
#[derive(PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct PlanToken(FixedSecret<PLAN_TOKEN_LENGTH>);

impl sesame_types::v1::exact::Payload for PlanToken {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl PlanToken {
    /// The same token in guarded storage of its own, filled in place: what
    /// a request carries of an approved plan's. Never `Clone`: a copy is
    /// asked for by name.
    #[must_use]
    pub fn copied(&self) -> Self {
        let filled = Self::try_generate(|destination| {
            destination.copy_from_slice(self.as_bytes());
            Ok::<_, std::convert::Infallible>(())
        });
        match filled {
            Ok(token) => token,
            Err(never) => match never {},
        }
    }

    /// Fill the guarded token directly. Partial output is wiped on failure.
    ///
    /// # Errors
    /// Propagates the entropy source's failure.
    pub fn try_generate<E>(
        fill: impl FnOnce(&mut [u8; PLAN_TOKEN_LENGTH]) -> Result<(), E>,
    ) -> Result<Self, E> {
        FixedSecret::try_filled(fill).map(Self)
    }

    /// Wrap helper-generated entropy.
    #[must_use]
    pub fn from_entropy(bytes: [u8; PLAN_TOKEN_LENGTH]) -> Self {
        Self(FixedSecret::new(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PLAN_TOKEN_LENGTH] {
        self.0.as_bytes()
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

    use sesame_types::v1::exact::test_seams::{complete, refuses, vector, wire_cases};

    const _: fn(FixedSecret<32>) -> PlanToken = PlanToken;
    const _: fn(dcbor::FixedBytes<16>) -> PlanId = PlanId;
    const _: fn(dcbor::FixedBytes<16>) -> OperationId = OperationId;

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
            expires_at: WallTime::EPOCH,
            warnings: Vec::new(),
        }
    }

    /// `[1, {0: h'00…01'}]`: the deletion of volume `…0001`.
    const DELETE: &[u8] = b"\x82\x01\xa1\x00\x50\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01";

    #[test]
    fn risks_bind_severity_to_the_effect_and_refuse_display_text() {
        let volume = super::super::identity::ResourceUuid::new(uuid::Uuid::from_u128(1)).unwrap();
        let delete = PlanRisk::DeleteVolume { volume };
        wire_cases(&[
            (&[0x00][..], PlanRisk::CreateStartupVolume),
            (DELETE, delete),
        ]);
        assert_eq!(
            PlanRisk::CreateStartupVolume.severity(),
            PlanRiskSeverity::Low
        );
        assert_eq!(delete.severity(), PlanRiskSeverity::High);
        for refused in [
            // The nil volume, a severity beside the volume, no volume, and a
            // description in the risk's place.
            &b"\x82\x01\xa1\x00\x50\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"[..],
            b"\x82\x01\xa2\x00\x50\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\x01\x00",
            b"\x82\x01\xa0",
            b"\x64safe",
        ] {
            refuses::<PlanRisk>(refused);
        }
    }

    #[test]
    fn effects_and_requirements_are_their_numbers() {
        use StorageEffect::{
            ConfigureBootAvailability, ConfigureMountPoint, ConfigurePersistentMount,
            CreateStorage, DestroyStorage, EnableEncryption, InstallMountHelper, Mount,
            PreserveStorage, RemoveObsoleteConfiguration, RepairOwnership, RepairPermissions,
            UnmountIncorrect, VerifyEncryption,
        };
        wire_cases(&[
            (&[0x00][..], CreateStorage),
            (&[0x01], ConfigureMountPoint),
            (&[0x02], ConfigureBootAvailability),
            (&[0x03], InstallMountHelper),
            (&[0x04], Mount),
            (&[0x05], UnmountIncorrect),
            (&[0x06], RepairOwnership),
            (&[0x07], RepairPermissions),
            (&[0x08], EnableEncryption),
            (&[0x09], VerifyEncryption),
            (&[0x0a], ConfigurePersistentMount),
            (&[0x0b], RemoveObsoleteConfiguration),
            (&[0x0c], PreserveStorage),
            (&[0x0d], DestroyStorage),
        ]);
        wire_cases(&[
            (&[0x00][..], AuthorizationRequirement::None),
            (&[0x01], AuthorizationRequirement::Administrative),
            (&[0x02], AuthorizationRequirement::Destructive),
        ]);
        wire_cases(&[
            (&[0x00][..], InterruptionRequirement::None),
            (&[0x01], InterruptionRequirement::Approval),
            (&[0x02], InterruptionRequirement::Logout),
            (&[0x03], InterruptionRequirement::Reboot),
        ]);
        refuses::<StorageEffect>(b"\x65Mount");
        assert!(InterruptionRequirement::Approval < InterruptionRequirement::Logout);
        assert!(InterruptionRequirement::Logout < InterruptionRequirement::Reboot);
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
        // The plan is read, not spent, and the approval's token is a copy
        // in storage of its own.
        assert_eq!(issued.token, token);
        assert_ne!(issued.token.as_bytes().as_ptr(), token.as_bytes().as_ptr());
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
        // On the wire a token is a byte string of 32 bytes: not 31, not 33,
        // and not the array of 32 integers.
        let string = |length: u8| [&[0x58, length][..], &[7; 33][..usize::from(length)]].concat();
        vector(&PlanToken::from_entropy([7; 32]), &string(32));
        refuses::<PlanToken>(&string(31));
        refuses::<PlanToken>(&string(33));
        refuses::<PlanToken>(&[&[0x98, 0x20][..], &[7; 32]].concat());
        refuses::<PlanToken>(&[0x80]);
    }

    /// The plan [`fields`] issues, under plan `…0001`: `fields` further
    /// entries of the map, then `rest`.
    fn plan_wire(count: u8, rest: &[u8]) -> Vec<u8> {
        [
            &[0xa0 | count, 0x00, 0x50][..],
            &[0; 15],
            &[0x01, 0x01, 0x58, 0x20],
            &[7; 32],
            &[0x02, 0x58, 0x20],
            &[1; 32],
            &[0x03, 0x58, 0x20],
            &[2; 32],
            // One effect, no risk, the requirement, the permission's bit, no
            // interruption, the epoch and no warning.
            &[
                0x04, 0x81, 0x00, 0x05, 0x80, 0x06, 0x01, 0x07, 0x04, 0x08, 0x00,
            ],
            &[0x09, 0xa2, 0x00, 0x00, 0x01, 0x00, 0x0a, 0x80],
            rest,
        ]
        .concat()
    }

    #[test]
    fn a_plan_is_its_closed_record() {
        complete(&plan_wire(11, &[]), |plan: &WorkspaceStoragePlan| {
            assert_eq!(plan.plan_id(), &PlanId::from_uuid(uuid::Uuid::from_u128(1)));
            assert_eq!(plan.token, PlanToken::from_entropy([7; 32]));
            assert_eq!(plan.spec_digest(), &Digest::from_bytes([1; 32]));
            assert_eq!(plan.evidence_digest(), &Digest::from_bytes([2; 32]));
            assert_eq!(plan.effects(), [StorageEffect::CreateStorage]);
            assert_eq!(plan.risks(), []);
            assert_eq!(
                plan.authorization(),
                AuthorizationRequirement::Administrative
            );
            assert_eq!(
                plan.permissions(),
                &fields(plan.authorization()).permissions
            );
            assert_eq!(plan.interruption(), InterruptionRequirement::None);
            assert_eq!(plan.expires_at(), WallTime::EPOCH);
            assert_eq!(plan.warnings(), []);
        });
        // A native plan beside the fields, and a plan without its warnings.
        refuses::<WorkspaceStoragePlan>(&plan_wire(12, &[0x0b, 0x80]));
        let whole = plan_wire(11, &[]);
        let mut cut = whole[..whole.len() - 2].to_vec();
        cut[0] = 0xaa;
        refuses::<WorkspaceStoragePlan>(&cut);
    }

    #[test]
    fn identifiers_are_uuids() {
        let id = b"\x50\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01";
        vector(&PlanId::from_uuid(uuid::Uuid::from_u128(1)), id);
        vector(&OperationId::from_uuid(uuid::Uuid::from_u128(1)), id);
        refuses::<PlanId>(b"\x68plan-001");
        refuses::<OperationId>(b"\x62op");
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
