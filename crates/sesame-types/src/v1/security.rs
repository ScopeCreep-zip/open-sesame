use serde::{Deserialize, Serialize};
use std::collections::TryReserveError;
use std::fmt;
use std::time::Duration;
use uuid::Uuid;

use super::constants::PROFILE_NAMESPACE;
use super::exact::fixed::FixedBytes;
use super::ids::AgentId;
use super::oci::OciReference;

// ============================================================================
// SensitivityClass
// ============================================================================

/// Wire variants: 0 `Public`, 1 `Confidential`, 2 `Secret`, 3 `TopSecret`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[derive(Default)]
pub enum SensitivityClass {
    #[default]
    Public = 0,
    Confidential = 1,
    Secret = 2,
    TopSecret = 3,
}

// ============================================================================
// SecurityLevel
// ============================================================================

/// Classifies the sensitivity of message content for bus routing.
///
/// NOT an agent trust tier. Agent trust is evaluated via `TrustVector`.
/// This enum determines which bus subscribers are permitted to receive a
/// message based on their registered clearance level.
/// Wire variants: 0 `Open`, 1 `Internal`, 2 `ProfileScoped`, 3 `SecretsOnly`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[derive(Default)]
pub enum SecurityLevel {
    /// Events visible to all subscribers including extensions.
    Open = 0,
    /// Events visible to authenticated daemons only.
    #[default]
    Internal = 1,
    /// Events visible only to daemons holding the current profile's security context.
    ProfileScoped = 2,
    /// Events visible only to the secrets daemon.
    SecretsOnly = 3,
}

// ============================================================================
// SecretRef
// ============================================================================

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum SecretRef {
    /// Profile-scoped keyring: `{ secret = "work/github-token" }`
    Keyring { secret: String },
    /// 1Password CLI: `{ op = "op://Private/OpenAI/api-key" }`
    OnePassword { op: String },
    /// Environment variable (CI only): `{ env = "DB_PASSWORD" }`
    Env { env: String },
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keyring { secret } => write!(f, "SecretRef(keyring:{secret})"),
            Self::OnePassword { op } => write!(f, "SecretRef(op:{op})"),
            Self::Env { env } => write!(f, "SecretRef(env:{env})"),
        }
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

// ============================================================================
// Capability Lattice
// ============================================================================

/// A set of capabilities forming a lattice with union/intersection operations.
///
/// Capabilities are the unit of authorization. An agent's `session_scope`
/// determines what operations it may perform. Delegation narrows scope via
/// intersection — a delegatee can never exceed its delegator's capabilities.
///
/// Wire key 0: `capabilities`, a strictly increasing sequence in `Capability` order.
/// Vector storage supplies the indirection for nested delegation scopes.
///
/// ```compile_fail,E0599
/// let _ = sesame_types::v1::CapabilitySet::empty().clone();
/// ```
///
/// ```compile_fail,E0277
/// use sesame_types::v1::{Capability, CapabilitySet};
/// let _: CapabilitySet = [Capability::Admin].into_iter().collect();
/// ```
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySet {
    #[serde(deserialize_with = "super::exact::sequence::increasing")]
    capabilities: Vec<Capability>,
}

impl<const N: usize> TryFrom<[Capability; N]> for CapabilitySet {
    type Error = TryReserveError;

    fn try_from(input: [Capability; N]) -> Result<Self, Self::Error> {
        let mut capabilities = super::reserved(N)?;
        capabilities.extend(input);
        capabilities.sort_unstable();
        capabilities.dedup();
        Ok(Self { capabilities })
    }
}

#[test]
fn security_archive_variants_use_internal_names() {
    use super::archive;

    assert_eq!(
        serde_json::to_string(&Capability::Admin).unwrap(),
        r#""Admin""#
    );
    assert_eq!(
        serde_json::to_string(&AgentType::Human).unwrap(),
        r#""Human""#
    );
    assert_eq!(
        serde_json::to_string(&LocalAgentId::UnixUid(7)).unwrap(),
        r#"{"UnixUid":7}"#
    );
    assert!(archive::decode::<Capability>(br#""admin""#).is_err());
    assert!(archive::decode::<AgentType>(br#""human""#).is_err());
    assert!(archive::decode::<LocalAgentId>(br#"{"unix-uid":7}"#).is_err());
}

#[test]
fn grant_and_trust_durations_refuse_a_carried_second() {
    use super::exact::decode;

    let second = &[1, 0][..];
    let carried = &[0, 0x80, 0x94, 0xeb, 0xdc, 0x03][..];
    let grant = |ttl: &[u8], heartbeat: &[u8]| {
        [
            b"\x100123456789abcdef\x00".as_slice(),
            ttl,
            heartbeat,
            &[0; 16],
            &[0, 64],
            &[0; 64],
        ]
        .concat()
    };
    let valid = decode::<DelegationGrant>(&grant(second, second)).unwrap();
    assert_eq!(valid.initial_ttl, Duration::from_secs(1));
    assert_eq!(valid.heartbeat_interval, Duration::from_secs(1));
    assert!(decode::<DelegationGrant>(&grant(carried, second)).is_err());
    assert!(decode::<DelegationGrant>(&grant(second, carried)).is_err());
    let trust = |age: &[u8]| [&[0], age, &[0, 0, 0, 0]].concat();
    assert_eq!(
        decode::<TrustVector>(&trust(second))
            .unwrap()
            .authz_freshness,
        Duration::from_secs(1)
    );
    assert!(decode::<TrustVector>(&trust(carried)).is_err());
}

#[test]
fn capability_admission_rejects_repeated_members_at_any_depth() {
    use super::{archive, exact};

    assert_eq!(
        exact::decode::<CapabilitySet>(&[1, 0])
            .unwrap()
            .capabilities,
        [Capability::Admin]
    );
    assert!(exact::decode::<CapabilitySet>(&[2, 0, 0]).is_err());
    let valid =
        br#"{"capabilities":[{"Delegate":{"max_depth":1,"scope":{"capabilities":["Admin"]}}}]}"#;
    assert_eq!(
        exact::decode::<CapabilitySet>(&[1, 14, 1, 1, 0]).unwrap(),
        archive::decode::<CapabilitySet>(valid).unwrap()
    );
    assert!(exact::decode::<CapabilitySet>(&[1, 14, 1, 2, 0, 0]).is_err());
    let nested = br#"{"capabilities":[{"Delegate":{"max_depth":1,"scope":{"capabilities":["Admin","Admin"]}}}]}"#;
    assert!(archive::decode::<CapabilitySet>(nested).is_err());
    for (bytes, json) in [
        (&[2, 4, 0][..], &br#"{"capabilities":["SecretList","Admin"]}"#[..]),
        (&[1, 14, 1, 2, 4, 0], br#"{"capabilities":[{"Delegate":{"max_depth":1,"scope":{"capabilities":["SecretList","Admin"]}}}]}"#),
        (&[2, 1, 1, 1, b'b', 1, 1, 1, b'a'], br#"{"capabilities":[{"SecretRead":{"key_pattern":"b"}},{"SecretRead":{"key_pattern":"a"}}]}"#),
    ] {
        assert_eq!(exact::decode::<CapabilitySet>(bytes), Err(exact::DecodeError::Malformed));
        assert_eq!(archive::decode::<CapabilitySet>(json).unwrap_err().codec_class(), exact::DecodeError::Malformed);
    }
    assert_eq!(
        exact::decode::<CapabilitySet>(&[2, 0, 4]).unwrap(),
        archive::decode::<CapabilitySet>(br#"{"capabilities":["Admin","SecretList"]}"#).unwrap()
    );
    assert!(archive::decode::<CapabilitySet>(br#"{"capabilities":[],"extra":1}"#).is_err());
}

#[test]
fn refused_set_storage_preserves_both_operands() {
    use super::REFUSE_VECTOR;
    use Capability::{Admin, Lock, SecretList};

    REFUSE_VECTOR.set(true);
    assert!(CapabilitySet::all().is_err());
    let left = CapabilitySet::try_from([Lock, Admin, Lock]).unwrap();
    let right = CapabilitySet::try_from([SecretList, Lock]).unwrap();
    for operation in [CapabilitySet::union, CapabilitySet::intersection] {
        REFUSE_VECTOR.set(true);
        assert!(operation(&left, &right).is_err());
        assert_eq!(left.members(), &[Admin, Lock]);
        assert_eq!(right.members(), &[SecretList, Lock]);
    }
    assert_eq!(
        left.union(&right).unwrap().members(),
        &[Admin, SecretList, Lock]
    );
    assert_eq!(left.intersection(&right).unwrap().members(), &[Lock]);
}

impl TryFrom<&CapabilitySet> for CapabilitySet {
    type Error = TryReserveError;

    fn try_from(source: &CapabilitySet) -> Result<Self, Self::Error> {
        Self::retain(source.members().iter())
    }
}

impl CapabilitySet {
    /// Members in the same order used by set operations and emission.
    #[must_use]
    pub fn members(&self) -> &[Capability] {
        &self.capabilities
    }

    /// The empty capability set — no permissions.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            capabilities: Vec::new(),
        }
    }

    /// A capability set containing all non-parameterized capabilities.
    ///
    /// # Errors
    /// Returns the reservation failure for the complete set.
    pub fn all() -> Result<Self, TryReserveError> {
        Self::try_from([
            Capability::Admin,
            Capability::SecretRead { key_pattern: None },
            Capability::SecretWrite { key_pattern: None },
            Capability::SecretDelete { key_pattern: None },
            Capability::SecretList,
            Capability::ProfileActivate,
            Capability::ProfileDeactivate,
            Capability::ProfileList,
            Capability::ProfileSetDefault,
            Capability::StatusRead,
            Capability::AuditRead,
            Capability::ConfigReload,
            Capability::Unlock,
            Capability::Lock,
            Capability::ExtensionInstall,
            Capability::ExtensionManage,
        ])
    }

    /// Set union: all capabilities from both sets.
    ///
    /// # Errors
    /// Returns a reservation failure for the result or any nested member.
    pub fn union(&self, other: &Self) -> Result<Self, TryReserveError> {
        Self::retain(self.merge(other).map(|(item, _)| item))
    }

    /// Set intersection: only capabilities present in both sets.
    ///
    /// # Errors
    /// Returns a reservation failure for the result or any nested member.
    pub fn intersection(&self, other: &Self) -> Result<Self, TryReserveError> {
        Self::retain(
            self.merge(other)
                .filter_map(|(item, both)| both.then_some(item)),
        )
    }

    // Both passes borrow immutable slices. Only cursors are duplicated;
    // the exact count excludes discarded and overlapping members.
    fn retain<'a>(
        members: impl Iterator<Item = &'a Capability> + Clone,
    ) -> Result<Self, TryReserveError> {
        let mut capabilities = super::reserved(members.clone().count())?;
        for member in members {
            capabilities.push(Capability::try_from(member)?);
        }
        Ok(Self { capabilities })
    }

    fn merge<'a>(
        &'a self,
        other: &'a Self,
    ) -> impl Iterator<Item = (&'a Capability, bool)> + Clone {
        use std::cmp::Ordering;
        let mut left = self.members();
        let mut right = other.members();
        std::iter::from_fn(move || match (left.split_first(), right.split_first()) {
            (Some((a, rest)), Some((b, tail))) => match a.cmp(b) {
                Ordering::Equal => {
                    left = rest;
                    right = tail;
                    Some((a, true))
                }
                Ordering::Less => {
                    left = rest;
                    Some((a, false))
                }
                Ordering::Greater => {
                    right = tail;
                    Some((b, false))
                }
            },
            (Some((a, rest)), None) => {
                left = rest;
                Some((a, false))
            }
            (None, Some((b, rest))) => {
                right = rest;
                Some((b, false))
            }
            (None, None) => None,
        })
    }

    /// True if every capability in `self` is also in `other`.
    #[must_use]
    pub fn is_subset(&self, other: &Self) -> bool {
        self.capabilities
            .iter()
            .all(|item| other.capabilities.binary_search(item).is_ok())
    }

    /// True if every capability in `other` is also in `self`.
    #[must_use]
    pub fn is_superset(&self, other: &Self) -> bool {
        other.is_subset(self)
    }

    /// True if the set has no capabilities.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }
}

/// Individual capability for authorization decisions.
///
/// Capabilities are descriptive permissions, not roles. An agent may hold
/// any combination. `Ord` is derived for set membership; the ordering
/// is arbitrary and not meaningful for authorization.
/// Wire variants: 0 `Admin`, 1 `SecretRead`, 2 `SecretWrite`, 3 `SecretDelete`
/// (each secret operation has key 0 `key_pattern`), 4 `SecretList`, 5 `ProfileActivate`,
/// 6 `ProfileDeactivate`, 7 `ProfileList`, 8 `ProfileSetDefault`, 9 `StatusRead`,
/// 10 `AuditRead`, 11 `ConfigReload`, 12 `Unlock`, 13 `Lock`, 14 `Delegate` (0 `max_depth`,
/// 1 `scope`), 15 `ExtensionInstall`, 16 `ExtensionManage`.
///
/// ```compile_fail,E0599
/// let _ = sesame_types::v1::Capability::Admin.clone();
/// ```
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum Capability {
    /// Full administrative access.
    Admin = 0,
    /// Read secrets, optionally restricted by key pattern.
    SecretRead {
        #[serde(with = "super::exact::identifier::optional")]
        key_pattern: Option<String>,
    } = 1,
    /// Write secrets, optionally restricted by key pattern.
    SecretWrite {
        #[serde(with = "super::exact::identifier::optional")]
        key_pattern: Option<String>,
    } = 2,
    /// Delete secrets, optionally restricted by key pattern.
    SecretDelete {
        #[serde(with = "super::exact::identifier::optional")]
        key_pattern: Option<String>,
    } = 3,
    /// List secret keys (not values).
    SecretList = 4,
    /// Activate trust profiles.
    ProfileActivate = 5,
    /// Deactivate trust profiles.
    ProfileDeactivate = 6,
    /// List trust profiles.
    ProfileList = 7,
    /// Change the default trust profile.
    ProfileSetDefault = 8,
    /// Read system status.
    StatusRead = 9,
    /// Read audit log.
    AuditRead = 10,
    /// Trigger configuration reload.
    ConfigReload = 11,
    /// Unlock the secrets vault.
    Unlock = 12,
    /// Lock the secrets vault.
    Lock = 13,
    /// Delegate capabilities to another agent with scope and time constraints.
    Delegate { max_depth: u8, scope: CapabilitySet } = 14,
    /// Install extensions.
    ExtensionInstall = 15,
    /// Manage (enable/disable/remove) extensions.
    ExtensionManage = 16,
}

impl TryFrom<&Capability> for Capability {
    type Error = TryReserveError;

    fn try_from(member: &Capability) -> Result<Self, Self::Error> {
        Ok(match member {
            Self::Admin => Self::Admin,
            Self::SecretRead { key_pattern } => Self::SecretRead {
                key_pattern: key_pattern.as_deref().map(super::own_text).transpose()?,
            },
            Self::SecretWrite { key_pattern } => Self::SecretWrite {
                key_pattern: key_pattern.as_deref().map(super::own_text).transpose()?,
            },
            Self::SecretDelete { key_pattern } => Self::SecretDelete {
                key_pattern: key_pattern.as_deref().map(super::own_text).transpose()?,
            },
            Self::SecretList => Self::SecretList,
            Self::ProfileActivate => Self::ProfileActivate,
            Self::ProfileDeactivate => Self::ProfileDeactivate,
            Self::ProfileList => Self::ProfileList,
            Self::ProfileSetDefault => Self::ProfileSetDefault,
            Self::StatusRead => Self::StatusRead,
            Self::AuditRead => Self::AuditRead,
            Self::ConfigReload => Self::ConfigReload,
            Self::Unlock => Self::Unlock,
            Self::Lock => Self::Lock,
            Self::Delegate { max_depth, scope } => Self::Delegate {
                max_depth: *max_depth,
                scope: CapabilitySet::try_from(scope)?,
            },
            Self::ExtensionInstall => Self::ExtensionInstall,
            Self::ExtensionManage => Self::ExtensionManage,
        })
    }
}

/// A delegation grant from one agent to another.
///
/// Delegation narrows scope: the delegatee's effective capabilities are
/// `delegator_scope.intersection(grant.scope)`. Grants are time-bounded
/// and require heartbeat renewal.
///
/// Wire keys: 0 `delegator`, 1 `scope`, 2 `initial_ttl`, 3 `heartbeat_interval`,
/// 4 `nonce`, 5 `point_of_use_filter`, 6 `signature`.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrant {
    /// Agent that issued this delegation.
    pub delegator: AgentId,
    /// Maximum capabilities the delegatee may exercise.
    pub scope: CapabilitySet,
    /// Time-to-live from grant creation.
    #[serde(with = "super::exact::duration")]
    pub initial_ttl: Duration,
    /// Required heartbeat interval to maintain the delegation.
    #[serde(with = "super::exact::duration")]
    pub heartbeat_interval: Duration,
    /// Anti-replay nonce.
    #[serde(deserialize_with = "crate::v1::exact::fixed::tuple")]
    pub nonce: [u8; 16],
    /// Optional OCI reference restricting where this delegation can be used.
    pub point_of_use_filter: Option<OciReference>,
    /// Ed25519 signature over the grant fields by the delegator (64 bytes).
    pub signature: FixedBytes<64>,
}

/// A link in a delegation chain, recording the grant and its depth.
/// Wire keys: 0 `grant`, 1 `depth`.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationLink {
    pub grant: DelegationGrant,
    /// Depth in the delegation chain (0 = direct from human operator).
    pub depth: u8,
}

// ============================================================================
// Attestation
// ============================================================================

// The credential length occupies exactly the low sixteen bits of a host length.
const CREDENTIAL_ID_BYTES: usize = usize::MAX >> (usize::BITS - u16::BITS);

#[test]
fn credential_length_covers_exactly_two_bytes() {
    assert_eq!(CREDENTIAL_ID_BYTES, usize::from(u16::MAX));
}

/// How an agent's identity claim was verified.
///
/// Each variant captures the evidence used for a specific attestation method.
/// Multiple attestations may be composed to strengthen trust (e.g., `UCred` +
/// `MasterPassword` = higher `TrustLevel` than either alone).
/// Wire variants: 0 `UCred` (0 `pid`, 1 `uid`, 2 `gid`), 1 `NoiseIK` (0 `public_key`,
/// 1 `registry_generation`), 2 `MasterPassword` (0 `verified_at`), 3 `SecurityKey`
/// (0 `credential_id`, 1 `verified_at`), 4 `ProcessAttestation` (0 `pid`, 1 `exe_hash`,
/// 2 `uid`), 5 `Delegation` (0 `delegator`, 1 `scope`, 2 `chain_depth`), 6 `DeviceAttestation`
/// (0 `binding`, 1 `verified_at`), 7 `RemoteAttestation` (0 `remote_installation`,
/// 1 `remote_device_attestation`), 8 `HeartbeatRenewal` (0 `original_attestation_type`,
/// 1 `renewal_attestation`, 2 `renewed_at`).
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum Attestation {
    /// Unix domain socket credentials (pid, uid, gid).
    UCred { pid: u32, uid: u32, gid: u32 } = 0,
    /// Noise IK static key verified against the clearance registry.
    NoiseIK {
        #[serde(deserialize_with = "crate::v1::exact::fixed::tuple")]
        public_key: [u8; 32],
        registry_generation: u64,
    } = 1,
    /// Master password verified against the KDF-derived key.
    MasterPassword { verified_at: u64 } = 2,
    /// Hardware security key (FIDO2/WebAuthn).
    SecurityKey {
        /// Opaque credential identifier, with a two-byte length domain.
        credential_id: super::exact::IdentifierBytes<CREDENTIAL_ID_BYTES>,
        verified_at: u64,
    } = 3,
    /// Process attestation via `/proc` inspection or equivalent.
    ProcessAttestation {
        pid: u32,
        #[serde(deserialize_with = "crate::v1::exact::fixed::tuple")]
        exe_hash: [u8; 32],
        uid: u32,
    } = 4,
    /// Delegated authority from another agent.
    Delegation {
        delegator: AgentId,
        scope: CapabilitySet,
        chain_depth: u8,
    } = 5,
    /// Device-level attestation (TPM, Secure Boot, etc.).
    DeviceAttestation {
        binding: MachineBinding,
        verified_at: u64,
    } = 6,
    /// Remote attestation from a federated peer (v2: defined, not exercised).
    RemoteAttestation {
        remote_installation: InstallationId,
        remote_device_attestation: Box<Attestation>,
    } = 7,
    /// Heartbeat renewal extending a time-bounded attestation.
    HeartbeatRenewal {
        original_attestation_type: AttestationType,
        renewal_attestation: Box<Attestation>,
        renewed_at: u64,
    } = 8,
}

/// Lightweight summary of an attestation method (variant name only, no payloads).
///
/// Used in wire protocol and audit log where the full attestation evidence
/// is not needed.
/// Wire variants: 0 `UCred`, 1 `NoiseIK`, 2 `MasterPassword`, 3 `SecurityKey`,
/// 4 `ProcessAttestation`, 5 `Delegation`, 6 `DeviceAttestation`, 7 `RemoteAttestation`,
/// 8 `HeartbeatRenewal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum AttestationType {
    UCred = 0,
    NoiseIK = 1,
    MasterPassword = 2,
    SecurityKey = 3,
    ProcessAttestation = 4,
    Delegation = 5,
    DeviceAttestation = 6,
    RemoteAttestation = 7,
    HeartbeatRenewal = 8,
}

/// Which attestation methods are available to a given agent type.
/// Wire variants: 0 `MasterPassword`, 1 `SecurityKey`, 2 `ProcessAttestation`,
/// 3 `Delegation`, 4 `DeviceAttestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AttestationMethod {
    /// Password-based (human agents).
    MasterPassword = 0,
    /// Hardware security key (human agents with FIDO2).
    SecurityKey = 1,
    /// Process identity verification (service/extension agents).
    ProcessAttestation = 2,
    /// Delegation chain from another agent (AI/service agents).
    Delegation = 3,
    /// Machine-level binding (all agent types on bound installations).
    DeviceAttestation = 4,
}

// ============================================================================
// Agent Identity (merged from identity.rs to avoid circular deps)
// ============================================================================

/// What kind of entity an agent is.
///
/// `AgentType` is descriptive metadata, NOT a trust tier. An AI agent with
/// proper attestations and delegation can have higher effective trust than
/// a human agent without a security key. Trust is evaluated via `TrustVector`.
/// Wire variants: 0 `Human`, 1 `AI` (0 `model_family`), 2 `Service` (0 `unit`),
/// 3 `Extension` (0 `manifest_hash`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum AgentType {
    /// Human operator (interactive, keyboard/mouse).
    Human = 0,
    /// AI agent (LLM-based, API-driven).
    AI {
        #[serde(with = "super::exact::identifier")]
        model_family: String,
    } = 1,
    /// System service (systemd unit, daemon).
    Service {
        #[serde(with = "super::exact::identifier::service")]
        unit: String,
    } = 2,
    /// WASM extension (sandboxed, content-addressed).
    Extension {
        #[serde(deserialize_with = "crate::v1::exact::fixed::tuple")]
        manifest_hash: [u8; 32],
    } = 3,
}

/// Maximum byte length of the process name carried as one executable component.
pub const PROCESS_NAME_BYTES: usize = super::exact::identifier::LINUX_NAME_MAX;

/// Process-level identity of an agent on the local machine.
/// Wire variants: 0 `UnixUid`, 1 `ProcessIdentity` (0 `uid`, 1 `process_name`),
/// 2 `SystemdUnit`, 3 `WasmHash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum LocalAgentId {
    /// Identified by Unix UID only.
    UnixUid(u32) = 0,
    /// Identified by UID + process name.
    ProcessIdentity {
        uid: u32,
        process_name: super::exact::IdentifierBytes<PROCESS_NAME_BYTES>,
    } = 1,
    /// Identified by systemd unit name.
    SystemdUnit(#[serde(with = "super::exact::identifier::service")] String) = 2,
    /// Identified by WASM module content hash.
    WasmHash(#[serde(deserialize_with = "crate::v1::exact::fixed::tuple")] [u8; 32]) = 3,
}

/// Metadata describing an agent's type and available attestation methods.
/// Wire keys: 0 `agent_type`, 1 `available_attestation_methods`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMetadata {
    pub agent_type: AgentType,
    pub available_attestation_methods: Vec<AttestationMethod>,
}

/// Complete identity of an agent operating through the system.
///
/// Combines the agent's unique ID, type classification, local process identity,
/// installation binding, accumulated attestations, authorized capabilities,
/// and delegation chain.
/// Wire keys: 0 `id`, 1 `agent_type`, 2 `local_id`, 3 `installation`, 4 `attestations`,
/// 5 `session_scope`, 6 `delegation_chain`.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIdentity {
    pub id: AgentId,
    pub agent_type: AgentType,
    pub local_id: LocalAgentId,
    pub installation: InstallationId,
    /// Attestations accumulated during this session.
    pub attestations: Vec<Attestation>,
    /// Effective capability scope for this session.
    pub session_scope: CapabilitySet,
    /// Chain of delegations leading to this agent's authority.
    pub delegation_chain: Vec<DelegationLink>,
}

// ============================================================================
// Installation Identity
// ============================================================================

/// Unique identity for this Open Sesame installation.
///
/// Installation-scoped: two installations of Open Sesame on different machines
/// produce different `InstallationId`s, and therefore different `ProfileId`s
/// for the same profile name. This prevents cross-installation ID collisions
/// in federation scenarios.
/// Wire keys: 0 `id`, 1 `org_ns`, 2 `namespace`, 3 `machine_binding`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationId {
    /// Unique installation identifier (UUID v4, generated once at `sesame init`).
    pub id: Uuid,
    /// Optional organizational namespace for enterprise deployments.
    pub org_ns: Option<OrganizationNamespace>,
    /// Derived namespace for deterministic ID generation (e.g., profile IDs):
    /// [`InstallationId::derive_namespace`].
    pub namespace: Uuid,
    /// Optional machine binding for hardware attestation.
    pub machine_binding: Option<MachineBinding>,
}

impl InstallationId {
    /// The namespace of installation `id`: UUID v5 of `install:<id>` in the
    /// organization's namespace, or in [`PROFILE_NAMESPACE`] without one.
    ///
    /// Persisted in the installation file at `sesame init`; every
    /// `ProfileId` is derived from it, so a change re-keys every profile of
    /// every existing installation.
    #[must_use]
    pub fn derive_namespace(id: &Uuid, org: Option<&OrganizationNamespace>) -> Uuid {
        let parent = org.map_or(PROFILE_NAMESPACE, |org| org.namespace);
        Uuid::new_v5(&parent, format!("install:{id}").as_bytes())
    }
}

/// Organizational namespace for enterprise-managed installations.
/// Wire keys: 0 `domain`, 1 `namespace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationNamespace {
    /// Organization domain (e.g., "example.invalid").
    #[serde(with = "super::exact::identifier::product_domain")]
    pub domain: String,
    /// Deterministic namespace derived from the domain:
    /// [`OrganizationNamespace::for_domain`].
    pub namespace: Uuid,
}

impl OrganizationNamespace {
    /// The namespace of organization `domain`: UUID v5 of `org:<domain>` in
    /// [`PROFILE_NAMESPACE`]. Persisted with the installation identity, so
    /// the derivation is fixed.
    #[must_use]
    pub fn for_domain(domain: &str) -> Self {
        Self {
            domain: domain.to_owned(),
            namespace: Uuid::new_v5(&PROFILE_NAMESPACE, format!("org:{domain}").as_bytes()),
        }
    }
}

/// Cryptographic binding to a specific machine.
/// Wire keys: 0 `binding_hash`, 1 `binding_type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineBinding {
    /// Hash of machine identity material (e.g., `/etc/machine-id` + installation ID).
    #[serde(deserialize_with = "crate::v1::exact::fixed::tuple")]
    pub binding_hash: [u8; 32],
    /// Type of machine binding used.
    pub binding_type: MachineBindingType,
}

/// How the machine identity was obtained.
/// Wire variants: 0 `MachineId`, 1 `TpmBound`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MachineBindingType {
    /// Derived from `/etc/machine-id` (Linux) or equivalent.
    MachineId = 0,
    /// Bound to a TPM-sealed key.
    TpmBound = 1,
}

// ============================================================================
// Trust Evaluation
// ============================================================================

/// Discrete trust levels for individual assessment dimensions.
///
/// Ordering: `None < Low < Medium < High < Hardware`.
/// Wire variants: 0 `None`, 1 `Low`, 2 `Medium`, 3 `High`, 4 `Hardware`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TrustLevel {
    None = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Hardware = 4,
}

/// Network exposure classification.
///
/// Ordering for trust: `Local` (most trusted) > `Encrypted` > `Onion` > `PublicInternet`.
/// Ordering for exposure (the enum's `Ord`): `Local < Encrypted < Onion < PublicInternet`.
/// Wire variants: 0 `Local`, 1 `Encrypted`, 2 `Onion`, 3 `PublicInternet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum NetworkTrust {
    /// Unix domain socket, same machine.
    Local = 0,
    /// Encrypted tunnel (Noise, TLS, `WireGuard`).
    Encrypted = 1,
    /// Onion-routed (Tor, Veilid).
    Onion = 2,
    /// Unencrypted or minimally-authenticated public internet.
    PublicInternet = 3,
}

/// Multi-dimensional trust assessment of an agent at a point in time.
///
/// Used by authorization decisions to determine whether an operation should
/// be permitted. Each dimension is independently assessed and may change
/// over the lifetime of a session (e.g., `authz_freshness` degrades).
/// Wire keys: 0 `authn_strength`, 1 `authz_freshness`, 2 `delegation_depth`,
/// 3 `device_posture`, 4 `network_exposure`, 5 `agent_type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustVector {
    /// Strength of authentication evidence.
    pub authn_strength: TrustLevel,
    /// Time since last authorization refresh.
    #[serde(with = "super::exact::duration")]
    pub authz_freshness: Duration,
    /// Depth in the delegation chain (0 = direct human).
    pub delegation_depth: u8,
    /// Composite device security posture (0 = unknown, 1000 = fully attested).
    pub device_posture: super::PerMille,
    /// Network exposure of the connection.
    pub network_exposure: NetworkTrust,
    /// Type of the agent being assessed.
    pub agent_type: AgentType,
}
