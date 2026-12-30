use dcbor::bounded::decode::construction::in_place::{CanonicalSet, MemberOf, StableBox};
use dcbor::{
    CBORBoundedDecodable, CBORBoundedEncodable, CBORCanonicalKey, CBORTryClone, FixedBytes,
    TryClone,
};
use std::collections::TryReserveError;
use std::fmt;
use uuid::Uuid;

use super::constants::PROFILE_NAMESPACE;
use super::exact::IdentifierBytes;
use super::exact::duration::Span;
use super::exact::identifier::{Identifier, ProductDomain, ServiceUnit};
use super::ids::{AgentId, InstallationUuid, Namespace};
use super::oci::OciReference;

// ============================================================================
// SensitivityClass
// ============================================================================

#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum SensitivityClass {
    #[default]
    #[cbor(n = 0)]
    Public,
    #[cbor(n = 1)]
    Confidential,
    #[cbor(n = 2)]
    Secret,
    #[cbor(n = 3)]
    TopSecret,
}

// ============================================================================
// SecurityLevel
// ============================================================================

/// Classifies the sensitivity of message content for bus routing.
///
/// NOT an agent trust tier. Agent trust is evaluated via `TrustVector`.
/// This enum determines which bus subscribers are permitted to receive a
/// message based on their registered clearance level.
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum SecurityLevel {
    /// Events visible to all subscribers including extensions.
    #[cbor(n = 0)]
    Open,
    /// Events visible to authenticated daemons only.
    #[default]
    #[cbor(n = 1)]
    Internal,
    /// Events visible only to daemons holding the current profile's security context.
    #[cbor(n = 2)]
    ProfileScoped,
    /// Events visible only to the secrets daemon.
    #[cbor(n = 3)]
    SecretsOnly,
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

/// The most delegation scopes one inside another: a capability to delegate a
/// capability to delegate, and so on. A record nested deeper is refused.
pub const DELEGATION_LEVELS: usize = 4;

/// Storage for a capability set, or for a nested scope, was refused. The set
/// it was to extend or copy is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("capability storage refused")]
pub struct ScopeRefused;

impl From<TryReserveError> for ScopeRefused {
    fn from(_: TryReserveError) -> Self {
        Self
    }
}

/// A set of capabilities forming a lattice with union/intersection operations.
///
/// Capabilities are the unit of authorization. An agent's `session_scope`
/// determines what operations it may perform. Delegation narrows scope via
/// intersection — a delegatee can never exceed its delegator's capabilities.
///
/// On the wire, the map of each capability to nothing: every decoder refuses
/// a repeated or misordered member. In memory, the members in that order.
///
/// ```compile_fail,E0599
/// let _ = sesame_types::v1::CapabilitySet::empty().clone();
/// ```
///
/// ```compile_fail,E0277
/// use sesame_types::v1::{Capability, CapabilitySet};
/// let _: CapabilitySet = [Capability::Admin].into_iter().collect();
/// ```
#[derive(
    Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORCanonicalKey, CBORTryClone,
)]
pub struct CapabilitySet(CanonicalSet<Capability>);

impl<const N: usize> TryFrom<[Capability; N]> for CapabilitySet {
    type Error = ScopeRefused;

    fn try_from(input: [Capability; N]) -> Result<Self, Self::Error> {
        let mut set = Self::empty();
        set.0.try_reserve(N)?;
        for capability in input {
            set.0.add(capability)?;
        }
        Ok(set)
    }
}

impl CapabilitySet {
    /// Members in the order used by set operations and emission: that of
    /// their encodings.
    pub fn members(&self) -> impl ExactSizeIterator<Item = &Capability> + Clone {
        self.0.members()
    }

    /// The empty capability set — no permissions.
    #[must_use]
    pub fn empty() -> Self {
        Self(CanonicalSet::default())
    }

    /// A capability set containing all non-parameterized capabilities.
    ///
    /// # Errors
    /// Returns the reservation failure for the complete set.
    pub fn all() -> Result<Self, ScopeRefused> {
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
    pub fn union(&self, other: &Self) -> Result<Self, ScopeRefused> {
        Self::retain(self.0.merged(&other.0).map(|(member, _)| member))
    }

    /// Set intersection: only capabilities present in both sets.
    ///
    /// # Errors
    /// Returns a reservation failure for the result or any nested member.
    pub fn intersection(&self, other: &Self) -> Result<Self, ScopeRefused> {
        Self::retain(
            self.0
                .merged(&other.0)
                .filter_map(|(member, held)| (held == MemberOf::Both).then_some(member)),
        )
    }

    // Both passes borrow the sets. Only cursors are duplicated; the exact
    // count excludes discarded and overlapping members.
    fn retain<'a>(
        members: impl Iterator<Item = &'a Capability> + Clone,
    ) -> Result<Self, ScopeRefused> {
        let mut set = Self::empty();
        set.0.try_reserve(members.clone().count())?;
        for member in members {
            set.0.add(member.try_clone()?)?;
        }
        Ok(set)
    }

    /// True if every capability in `self` is also in `other`.
    #[must_use]
    pub fn is_subset(&self, other: &Self) -> bool {
        self.0.is_subset(&other.0)
    }

    /// True if every capability in `other` is also in `self`.
    #[must_use]
    pub fn is_superset(&self, other: &Self) -> bool {
        other.is_subset(self)
    }

    /// True if the set has no capabilities.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Individual capability for authorization decisions.
///
/// Capabilities are descriptive permissions, not roles. An agent may hold
/// any combination. A set holds them in the order of their encodings, which
/// carries no meaning for authorization.
///
/// ```compile_fail,E0599
/// let _ = sesame_types::v1::Capability::Admin.clone();
/// ```
#[derive(
    Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable, CBORCanonicalKey, CBORTryClone,
)]
#[repr(u8)]
pub enum Capability {
    /// Full administrative access.
    #[cbor(n = 0)]
    Admin,
    /// Read secrets, optionally restricted by key pattern.
    #[cbor(n = 1)]
    SecretRead {
        #[cbor(n = 0)]
        key_pattern: Option<Identifier>,
    },
    /// Write secrets, optionally restricted by key pattern.
    #[cbor(n = 2)]
    SecretWrite {
        #[cbor(n = 0)]
        key_pattern: Option<Identifier>,
    },
    /// Delete secrets, optionally restricted by key pattern.
    #[cbor(n = 3)]
    SecretDelete {
        #[cbor(n = 0)]
        key_pattern: Option<Identifier>,
    },
    /// List secret keys (not values).
    #[cbor(n = 4)]
    SecretList,
    /// Activate trust profiles.
    #[cbor(n = 5)]
    ProfileActivate,
    /// Deactivate trust profiles.
    #[cbor(n = 6)]
    ProfileDeactivate,
    /// List trust profiles.
    #[cbor(n = 7)]
    ProfileList,
    /// Change the default trust profile.
    #[cbor(n = 8)]
    ProfileSetDefault,
    /// Read system status.
    #[cbor(n = 9)]
    StatusRead,
    /// Read audit log.
    #[cbor(n = 10)]
    AuditRead,
    /// Trigger configuration reload.
    #[cbor(n = 11)]
    ConfigReload,
    /// Unlock the secrets vault.
    #[cbor(n = 12)]
    Unlock,
    /// Lock the secrets vault.
    #[cbor(n = 13)]
    Lock,
    /// Delegate capabilities to another agent with scope and time constraints.
    #[cbor(n = 14)]
    Delegate {
        #[cbor(n = 0)]
        max_depth: u8,
        #[cbor(n = 1, omit_bounds)]
        scope: StableBox<CapabilitySet, DELEGATION_LEVELS>,
    },
    /// Install extensions.
    #[cbor(n = 15)]
    ExtensionInstall,
    /// Manage (enable/disable/remove) extensions.
    #[cbor(n = 16)]
    ExtensionManage,
}

impl Capability {
    /// The capability to delegate `scope`, at most `max_depth` links deep.
    ///
    /// # Errors
    /// The scope's storage was refused.
    pub fn delegate(max_depth: u8, scope: CapabilitySet) -> Result<Self, ScopeRefused> {
        let scope = StableBox::try_new(scope).map_err(|_| ScopeRefused)?;
        Ok(Self::Delegate { max_depth, scope })
    }
}

/// A delegation grant from one agent to another.
///
/// Delegation narrows scope: the delegatee's effective capabilities are
/// `delegator_scope.intersection(grant.scope)`. Grants are time-bounded
/// and require heartbeat renewal.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct DelegationGrant {
    /// Agent that issued this delegation.
    #[cbor(n = 0)]
    pub delegator: AgentId,
    /// Maximum capabilities the delegatee may exercise.
    #[cbor(n = 1)]
    pub scope: CapabilitySet,
    /// Time-to-live from grant creation.
    #[cbor(n = 2)]
    pub initial_ttl: Span,
    /// Required heartbeat interval to maintain the delegation.
    #[cbor(n = 3)]
    pub heartbeat_interval: Span,
    /// Anti-replay nonce.
    #[cbor(n = 4)]
    pub nonce: FixedBytes<16>,
    /// Optional OCI reference restricting where this delegation can be used.
    #[cbor(n = 5)]
    pub point_of_use_filter: Option<OciReference>,
    /// Ed25519 signature over the grant fields by the delegator.
    #[cbor(n = 6)]
    pub signature: FixedBytes<64>,
}

/// A link in a delegation chain, recording the grant and its depth.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct DelegationLink {
    #[cbor(n = 0)]
    pub grant: DelegationGrant,
    /// Depth in the delegation chain (0 = direct from human operator).
    #[cbor(n = 1)]
    pub depth: u8,
}

// ============================================================================
// Attestation
// ============================================================================

// The credential length occupies exactly the low sixteen bits of a host length.
const CREDENTIAL_ID_BYTES: usize = usize::MAX >> (usize::BITS - u16::BITS);

/// The most attestations one inside another: a renewal of a remote
/// attestation of a device attestation is three. A record nested deeper is
/// refused.
pub const ATTESTATION_LEVELS: usize = 4;

/// An attestation another attestation rests on.
pub type Attested = StableBox<Attestation, ATTESTATION_LEVELS>;

/// How an agent's identity claim was verified.
///
/// Each variant captures the evidence used for a specific attestation method.
/// Multiple attestations may be composed to strengthen trust (e.g., `UCred` +
/// `MasterPassword` = higher `TrustLevel` than either alone).
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum Attestation {
    /// Unix domain socket credentials (pid, uid, gid).
    #[cbor(n = 0)]
    UCred {
        #[cbor(n = 0)]
        pid: u32,
        #[cbor(n = 1)]
        uid: u32,
        #[cbor(n = 2)]
        gid: u32,
    },
    /// Noise IK static key verified against the clearance registry.
    #[cbor(n = 1)]
    NoiseIK {
        #[cbor(n = 0)]
        public_key: FixedBytes<32>,
        #[cbor(n = 1)]
        registry_generation: u64,
    },
    /// Master password verified against the KDF-derived key.
    #[cbor(n = 2)]
    MasterPassword {
        #[cbor(n = 0)]
        verified_at: u64,
    },
    /// Hardware security key (FIDO2/WebAuthn).
    #[cbor(n = 3)]
    SecurityKey {
        /// Opaque credential identifier, with a two-byte length domain.
        #[cbor(n = 0)]
        credential_id: IdentifierBytes<CREDENTIAL_ID_BYTES>,
        #[cbor(n = 1)]
        verified_at: u64,
    },
    /// Process attestation via `/proc` inspection or equivalent.
    #[cbor(n = 4)]
    ProcessAttestation {
        #[cbor(n = 0)]
        pid: u32,
        #[cbor(n = 1)]
        exe_hash: FixedBytes<32>,
        #[cbor(n = 2)]
        uid: u32,
    },
    /// Delegated authority from another agent.
    #[cbor(n = 5)]
    Delegation {
        #[cbor(n = 0)]
        delegator: AgentId,
        #[cbor(n = 1)]
        scope: CapabilitySet,
        #[cbor(n = 2)]
        chain_depth: u8,
    },
    /// Device-level attestation (TPM, Secure Boot, etc.).
    #[cbor(n = 6)]
    DeviceAttestation {
        #[cbor(n = 0)]
        binding: MachineBinding,
        #[cbor(n = 1)]
        verified_at: u64,
    },
    /// Remote attestation from a federated peer (v2: defined, not exercised).
    #[cbor(n = 7)]
    RemoteAttestation {
        #[cbor(n = 0)]
        remote_installation: InstallationId,
        #[cbor(n = 1, omit_bounds)]
        remote_device_attestation: Attested,
    },
    /// Heartbeat renewal extending a time-bounded attestation.
    #[cbor(n = 8)]
    HeartbeatRenewal {
        #[cbor(n = 0)]
        original_attestation_type: AttestationType,
        #[cbor(n = 1, omit_bounds)]
        renewal_attestation: Attested,
        #[cbor(n = 2)]
        renewed_at: u64,
    },
}

/// Lightweight summary of an attestation method (variant name only, no payloads).
///
/// Used in wire protocol and audit log where the full attestation evidence
/// is not needed.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum AttestationType {
    #[cbor(n = 0)]
    UCred,
    #[cbor(n = 1)]
    NoiseIK,
    #[cbor(n = 2)]
    MasterPassword,
    #[cbor(n = 3)]
    SecurityKey,
    #[cbor(n = 4)]
    ProcessAttestation,
    #[cbor(n = 5)]
    Delegation,
    #[cbor(n = 6)]
    DeviceAttestation,
    #[cbor(n = 7)]
    RemoteAttestation,
    #[cbor(n = 8)]
    HeartbeatRenewal,
}

/// Which attestation methods are available to a given agent type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum AttestationMethod {
    /// Password-based (human agents).
    #[cbor(n = 0)]
    MasterPassword,
    /// Hardware security key (human agents with FIDO2).
    #[cbor(n = 1)]
    SecurityKey,
    /// Process identity verification (service/extension agents).
    #[cbor(n = 2)]
    ProcessAttestation,
    /// Delegation chain from another agent (AI/service agents).
    #[cbor(n = 3)]
    Delegation,
    /// Machine-level binding (all agent types on bound installations).
    #[cbor(n = 4)]
    DeviceAttestation,
}

// ============================================================================
// Agent Identity (merged from identity.rs to avoid circular deps)
// ============================================================================

/// What kind of entity an agent is.
///
/// `AgentType` is descriptive metadata, NOT a trust tier. An AI agent with
/// proper attestations and delegation can have higher effective trust than
/// a human agent without a security key. Trust is evaluated via `TrustVector`.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum AgentType {
    /// Human operator (interactive, keyboard/mouse).
    #[cbor(n = 0)]
    Human,
    /// AI agent (LLM-based, API-driven).
    #[cbor(n = 1)]
    AI {
        #[cbor(n = 0)]
        model_family: Identifier,
    },
    /// System service (systemd unit, daemon).
    #[cbor(n = 2)]
    Service {
        #[cbor(n = 0)]
        unit: ServiceUnit,
    },
    /// WASM extension (sandboxed, content-addressed).
    #[cbor(n = 3)]
    Extension {
        #[cbor(n = 0)]
        manifest_hash: FixedBytes<32>,
    },
}

/// Maximum byte length of the process name carried as one executable component.
pub const PROCESS_NAME_BYTES: usize = super::exact::identifier::LINUX_NAME_MAX;

/// Process-level identity of an agent on the local machine.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum LocalAgentId {
    /// Identified by Unix UID only.
    #[cbor(n = 0)]
    UnixUid(u32),
    /// Identified by UID + process name.
    #[cbor(n = 1)]
    ProcessIdentity {
        #[cbor(n = 0)]
        uid: u32,
        #[cbor(n = 1)]
        process_name: IdentifierBytes<PROCESS_NAME_BYTES>,
    },
    /// Identified by systemd unit name.
    #[cbor(n = 2)]
    SystemdUnit(ServiceUnit),
    /// Identified by WASM module content hash.
    #[cbor(n = 3)]
    WasmHash(FixedBytes<32>),
}

/// Metadata describing an agent's type and available attestation methods.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AgentMetadata {
    #[cbor(n = 0)]
    pub agent_type: AgentType,
    #[cbor(n = 1)]
    pub available_attestation_methods: Vec<AttestationMethod>,
}

/// Complete identity of an agent operating through the system.
///
/// Combines the agent's unique ID, type classification, local process identity,
/// installation binding, accumulated attestations, authorized capabilities,
/// and delegation chain.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AgentIdentity {
    #[cbor(n = 0)]
    pub id: AgentId,
    #[cbor(n = 1)]
    pub agent_type: AgentType,
    #[cbor(n = 2)]
    pub local_id: LocalAgentId,
    #[cbor(n = 3)]
    pub installation: InstallationId,
    /// Attestations accumulated during this session.
    #[cbor(n = 4)]
    pub attestations: Vec<Attestation>,
    /// Effective capability scope for this session.
    #[cbor(n = 5)]
    pub session_scope: CapabilitySet,
    /// Chain of delegations leading to this agent's authority.
    #[cbor(n = 6)]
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
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct InstallationId {
    /// Unique installation identifier (UUID v4, generated once at `sesame init`).
    #[cbor(n = 0)]
    pub id: InstallationUuid,
    /// Optional organizational namespace for enterprise deployments.
    #[cbor(n = 1)]
    pub org_ns: Option<OrganizationNamespace>,
    /// Derived namespace for deterministic ID generation (e.g., profile IDs):
    /// [`InstallationId::derive_namespace`].
    #[cbor(n = 2)]
    pub namespace: Namespace,
    /// Optional machine binding for hardware attestation.
    #[cbor(n = 3)]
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
    pub fn derive_namespace(
        id: InstallationUuid,
        org: Option<&OrganizationNamespace>,
    ) -> Namespace {
        let parent = org.map_or(PROFILE_NAMESPACE, |org| *org.namespace.as_uuid());
        Namespace::from_uuid(Uuid::new_v5(&parent, format!("install:{id}").as_bytes()))
    }
}

/// Organizational namespace for enterprise-managed installations.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct OrganizationNamespace {
    /// Organization domain (e.g., "example.invalid").
    #[cbor(n = 0)]
    pub domain: ProductDomain,
    /// Deterministic namespace derived from the domain:
    /// [`OrganizationNamespace::for_domain`].
    #[cbor(n = 1)]
    pub namespace: Namespace,
}

impl OrganizationNamespace {
    /// The namespace of organization `domain`: UUID v5 of `org:<domain>` in
    /// [`PROFILE_NAMESPACE`]. Persisted with the installation identity, so
    /// the derivation is fixed.
    #[must_use]
    pub fn for_domain(domain: ProductDomain) -> Self {
        let namespace = Uuid::new_v5(&PROFILE_NAMESPACE, format!("org:{domain}").as_bytes());
        Self {
            domain,
            namespace: Namespace::from_uuid(namespace),
        }
    }
}

/// Cryptographic binding to a specific machine.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct MachineBinding {
    /// Hash of machine identity material (e.g., `/etc/machine-id` + installation ID).
    #[cbor(n = 0)]
    pub binding_hash: FixedBytes<32>,
    /// Type of machine binding used.
    #[cbor(n = 1)]
    pub binding_type: MachineBindingType,
}

/// How the machine identity was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum MachineBindingType {
    /// Derived from `/etc/machine-id` (Linux) or equivalent.
    #[cbor(n = 0)]
    MachineId,
    /// Bound to a TPM-sealed key.
    #[cbor(n = 1)]
    TpmBound,
}

// ============================================================================
// Trust Evaluation
// ============================================================================

/// Discrete trust levels for individual assessment dimensions.
///
/// Ordering: `None < Low < Medium < High < Hardware`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum TrustLevel {
    #[cbor(n = 0)]
    None,
    #[cbor(n = 1)]
    Low,
    #[cbor(n = 2)]
    Medium,
    #[cbor(n = 3)]
    High,
    #[cbor(n = 4)]
    Hardware,
}

/// Network exposure classification.
///
/// Ordering for trust: `Local` (most trusted) > `Encrypted` > `Onion` > `PublicInternet`.
/// Ordering for exposure (the enum's `Ord`): `Local < Encrypted < Onion < PublicInternet`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum NetworkTrust {
    /// Unix domain socket, same machine.
    #[cbor(n = 0)]
    Local,
    /// Encrypted tunnel (Noise, TLS, `WireGuard`).
    #[cbor(n = 1)]
    Encrypted,
    /// Onion-routed (Tor, Veilid).
    #[cbor(n = 2)]
    Onion,
    /// Unencrypted or minimally-authenticated public internet.
    #[cbor(n = 3)]
    PublicInternet,
}

/// Multi-dimensional trust assessment of an agent at a point in time.
///
/// Used by authorization decisions to determine whether an operation should
/// be permitted. Each dimension is independently assessed and may change
/// over the lifetime of a session (e.g., `authz_freshness` degrades).
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct TrustVector {
    /// Strength of authentication evidence.
    #[cbor(n = 0)]
    pub authn_strength: TrustLevel,
    /// Time since last authorization refresh.
    #[cbor(n = 1)]
    pub authz_freshness: Span,
    /// Depth in the delegation chain (0 = direct human).
    #[cbor(n = 2)]
    pub delegation_depth: u8,
    /// Composite device security posture (0 = unknown, 1000 = fully attested).
    #[cbor(n = 3)]
    pub device_posture: super::PerMille,
    /// Network exposure of the connection.
    #[cbor(n = 4)]
    pub network_exposure: NetworkTrust,
    /// Type of the agent being assessed.
    #[cbor(n = 5)]
    pub agent_type: AgentType,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{complete, refuses, vector, wire_cases};
    use std::time::Duration;

    fn set<const N: usize>(members: [Capability; N]) -> CapabilitySet {
        CapabilitySet::try_from(members).unwrap()
    }

    fn pattern(text: &str) -> Identifier {
        Identifier::new(text).unwrap()
    }

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    /// Thirty-two bytes that are no hash of anything.
    const HASH: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn an_attestation_is_its_number_and_its_fields() {
        use Attestation as A;

        let hash = [&[0x58, 0x20][..], HASH].concat();
        let id: [u8; 16] = *b"0123456789abcdef";
        let namespace: [u8; 16] = *b"fedcba9876543210";
        wire_cases(&[
            (
                &[0x82, 0x00, 0xa3, 0x00, 0x07, 0x01, 0x08, 0x02, 0x09][..],
                A::UCred {
                    pid: 7,
                    uid: 8,
                    gid: 9,
                },
            ),
            (
                &cat(&[&[0x82, 0x01, 0xa2, 0x00], &hash, &[0x01, 0x07]]),
                A::NoiseIK {
                    public_key: FixedBytes::new(*HASH),
                    registry_generation: 7,
                },
            ),
            (
                &[0x82, 0x02, 0xa1, 0x00, 0x07],
                A::MasterPassword { verified_at: 7 },
            ),
            (
                &[0x82, 0x03, 0xa2, 0x00, 0x42, 0xaa, 0xbb, 0x01, 0x09],
                A::SecurityKey {
                    credential_id: IdentifierBytes::try_from(vec![0xaa, 0xbb]).unwrap(),
                    verified_at: 9,
                },
            ),
            (
                &cat(&[&[0x82, 0x04, 0xa3, 0x00, 0x07, 0x01], &hash, &[0x02, 0x08]]),
                A::ProcessAttestation {
                    pid: 7,
                    exe_hash: FixedBytes::new(*HASH),
                    uid: 8,
                },
            ),
            (
                &cat(&[
                    &[0x82, 0x05, 0xa3, 0x00, 0x50],
                    &id,
                    &[0x01, 0xa0, 0x02, 0x03],
                ]),
                A::Delegation {
                    delegator: AgentId::from_uuid(Uuid::from_bytes(id)),
                    scope: CapabilitySet::empty(),
                    chain_depth: 3,
                },
            ),
            (
                &cat(&[
                    &[0x82, 0x06, 0xa2, 0x00, 0xa2, 0x00],
                    &hash,
                    &[0x01, 0x01, 0x01, 0x07],
                ]),
                A::DeviceAttestation {
                    binding: MachineBinding {
                        binding_hash: FixedBytes::new(*HASH),
                        binding_type: MachineBindingType::TpmBound,
                    },
                    verified_at: 7,
                },
            ),
            // An installation without an organization or a binding omits both.
            (
                &cat(&[
                    &[0x82, 0x07, 0xa2, 0x00, 0xa2, 0x00, 0x50],
                    &id,
                    &[0x02, 0x50],
                    &namespace,
                    &[0x01, 0x82, 0x02, 0xa1, 0x00, 0x09],
                ]),
                A::RemoteAttestation {
                    remote_installation: InstallationId {
                        id: InstallationUuid::from_uuid(Uuid::from_bytes(id)),
                        org_ns: None,
                        namespace: Namespace::from_uuid(Uuid::from_bytes(namespace)),
                        machine_binding: None,
                    },
                    remote_device_attestation: StableBox::try_new(A::MasterPassword {
                        verified_at: 9,
                    })
                    .ok()
                    .unwrap(),
                },
            ),
            (
                &[
                    0x82, 0x08, 0xa3, 0x00, 0x02, 0x01, 0x82, 0x02, 0xa1, 0x00, 0x07, 0x02, 0x09,
                ],
                A::HeartbeatRenewal {
                    original_attestation_type: AttestationType::MasterPassword,
                    renewal_attestation: StableBox::try_new(A::MasterPassword { verified_at: 7 })
                        .ok()
                        .unwrap(),
                    renewed_at: 9,
                },
            ),
        ]);
    }

    #[test]
    fn an_attestation_refuses_a_short_key_and_a_renewal_of_nothing() {
        let short = [
            &[0x82, 0x01, 0xa2, 0x00, 0x58, 0x1f][..],
            &HASH[..31],
            &[0x01, 0x07],
        ]
        .concat();
        refuses::<Attestation>(&short);
        refuses::<Attestation>(&[0x82, 0x08, 0xa3, 0x00, 0x02, 0x01, 0xf6, 0x02, 0x09]);
    }

    #[test]
    fn credential_length_covers_exactly_two_bytes() {
        assert_eq!(CREDENTIAL_ID_BYTES, usize::from(u16::MAX));
    }

    #[test]
    fn a_capability_is_its_number_or_its_number_and_its_fields() {
        use Capability as C;
        wire_cases(&[
            (&[0x00][..], C::Admin),
            (&[0x82, 0x01, 0xa0], C::SecretRead { key_pattern: None }),
            (
                &[0x82, 0x02, 0xa1, 0x00, 0x41, b'*'],
                C::SecretWrite {
                    key_pattern: Some(pattern("*")),
                },
            ),
            (
                &[0x82, 0x03, 0xa1, 0x00, 0x41, b'b'],
                C::SecretDelete {
                    key_pattern: Some(pattern("b")),
                },
            ),
            (&[0x04], C::SecretList),
            (&[0x05], C::ProfileActivate),
            (&[0x06], C::ProfileDeactivate),
            (&[0x07], C::ProfileList),
            (&[0x08], C::ProfileSetDefault),
            (&[0x09], C::StatusRead),
            (&[0x0a], C::AuditRead),
            (&[0x0b], C::ConfigReload),
            (&[0x0c], C::Unlock),
            (&[0x0d], C::Lock),
            (
                &[0x82, 0x0e, 0xa2, 0x00, 0x01, 0x01, 0xa1, 0x00, 0xf6],
                C::delegate(1, set([C::Admin])).unwrap(),
            ),
            (&[0x0f], C::ExtensionInstall),
            (&[0x10], C::ExtensionManage),
        ]);
        // An empty pattern and one holding a control character.
        for code in 1..=3 {
            refuses::<C>(&[0x82, code, 0xa1, 0x00, 0x40]);
            refuses::<C>(&[0x82, code, 0xa1, 0x00, 0x41, b'\n']);
        }
        // A number no capability has, a pattern as text, an unknown field, a
        // delegation without its scope and a unit capability in an array.
        refuses::<Capability>(&[0x11]);
        refuses::<Capability>(&[0x82, 0x01, 0xa1, 0x00, 0x61, b'b']);
        refuses::<Capability>(&[0x82, 0x01, 0xa1, 0x01, 0x00]);
        refuses::<Capability>(&[0x82, 0x0e, 0xa1, 0x00, 0x01]);
        refuses::<Capability>(&[0x81, 0x00]);
    }

    #[test]
    fn a_set_admits_each_member_once_in_encoded_order_at_any_depth() {
        vector(&CapabilitySet::empty(), &[0xa0]);
        vector(&set([Capability::Admin]), &[0xa1, 0x00, 0xf6]);
        // Built in any order, repeats dropped: numbers first, ascending, then
        // the capabilities with fields.
        vector(
            &set([
                Capability::SecretRead {
                    key_pattern: Some(pattern("a")),
                },
                Capability::Lock,
                Capability::SecretRead { key_pattern: None },
                Capability::Admin,
                Capability::Lock,
            ]),
            &[
                0xa4, 0x00, 0xf6, 0x0d, 0xf6, 0x82, 0x01, 0xa0, 0xf6, 0x82, 0x01, 0xa1, 0x00, 0x41,
                b'a', 0xf6,
            ],
        );
        let nested = set([Capability::delegate(1, set([Capability::Admin])).unwrap()]);
        vector(
            &nested,
            &[
                0xa1, 0x82, 0x0e, 0xa2, 0x00, 0x01, 0x01, 0xa1, 0x00, 0xf6, 0xf6,
            ],
        );
        // A repeated member and a misordered one, at the root and inside a
        // delegation; a member with a value; and an array of members.
        refuses::<CapabilitySet>(&[0xa2, 0x00, 0xf6, 0x00, 0xf6]);
        refuses::<CapabilitySet>(&[0xa2, 0x04, 0xf6, 0x00, 0xf6]);
        refuses::<CapabilitySet>(&[
            0xa1, 0x82, 0x0e, 0xa2, 0x00, 0x01, 0x01, 0xa2, 0x00, 0xf6, 0x00, 0xf6, 0xf6,
        ]);
        refuses::<CapabilitySet>(&[
            0xa1, 0x82, 0x0e, 0xa2, 0x00, 0x01, 0x01, 0xa2, 0x04, 0xf6, 0x00, 0xf6, 0xf6,
        ]);
        refuses::<CapabilitySet>(&[0xa1, 0x00, 0x01]);
        refuses::<CapabilitySet>(&[0x81, 0x00]);
    }

    #[test]
    fn a_scope_nests_no_deeper_than_its_bound() {
        let mut scope = set([Capability::Admin]);
        let mut wire = vec![0xa1, 0x00, 0xf6];
        let wrapped = |inner: &[u8]| {
            let mut wire = vec![0xa1, 0x82, 0x0e, 0xa2, 0x00, 0x01, 0x01];
            wire.extend_from_slice(inner);
            wire.push(0xf6);
            wire
        };
        for _ in 0..DELEGATION_LEVELS {
            scope = set([Capability::delegate(1, scope).unwrap()]);
            wire = wrapped(&wire);
        }
        vector(&scope, &wire);
        refuses::<CapabilitySet>(&wrapped(&wire));
    }

    #[test]
    fn set_operations_copy_their_members_and_keep_both_operands() {
        use Capability::{Admin, Lock, SecretList};

        let left = set([Lock, Admin, Lock]);
        let right = set([SecretList, Lock]);
        let members = |set: &CapabilitySet| -> Vec<Capability> {
            set.members()
                .map(|member| member.try_clone().unwrap())
                .collect()
        };
        assert_eq!(members(&left), [Admin, Lock]);
        assert_eq!(members(&right), [SecretList, Lock]);
        assert_eq!(
            members(&left.union(&right).unwrap()),
            [Admin, SecretList, Lock]
        );
        assert_eq!(members(&left.intersection(&right).unwrap()), [Lock]);
        assert!(left.intersection(&right).unwrap().is_subset(&left));
        assert!(left.union(&right).unwrap().is_superset(&right));
        assert!(!left.is_subset(&right));
        assert!(CapabilitySet::empty().is_subset(&left));
        assert_eq!(CapabilitySet::all().unwrap().members().len(), 16);
        let nested = set([Capability::delegate(2, set([Admin])).unwrap()]);
        assert_eq!(nested.try_clone().unwrap(), nested);
    }

    #[test]
    fn an_agent_is_described_by_closed_records() {
        // A model family keeps its decomposed spelling: it is a byte string.
        let hash = [&[0x58, 0x20][..], HASH].concat();
        wire_cases(&[
            (&[0x00][..], AgentType::Human),
            (
                &[0x82, 0x01, 0xa1, 0x00, 0x43, b'e', 0xcc, 0x81],
                AgentType::AI {
                    model_family: Identifier::new("e\u{301}").unwrap(),
                },
            ),
            (
                b"\x82\x02\xa1\x00\x69a.service",
                AgentType::Service {
                    unit: ServiceUnit::new("a.service").unwrap(),
                },
            ),
            (
                &[&[0x82, 0x03, 0xa1, 0x00][..], &hash].concat(),
                AgentType::Extension {
                    manifest_hash: FixedBytes::new(*HASH),
                },
            ),
        ]);
        wire_cases(&[
            (&[0x82, 0x00, 0x07][..], LocalAgentId::UnixUid(7)),
            (
                &[0x82, 0x01, 0xa2, 0x00, 0x07, 0x01, 0x42, 0xff, 0xab],
                LocalAgentId::ProcessIdentity {
                    uid: 7,
                    process_name: IdentifierBytes::try_from(vec![0xff, 0xab]).unwrap(),
                },
            ),
            (
                b"\x82\x02\x69a.service",
                LocalAgentId::SystemdUnit(ServiceUnit::new("a.service").unwrap()),
            ),
            (
                &[&[0x82, 0x03][..], &hash].concat(),
                LocalAgentId::WasmHash(FixedBytes::new(*HASH)),
            ),
        ]);
        // {0: "example.invalid", 1: h'30..66'}
        let org = [
            b"\xa2\x00\x6fexample.invalid\x01\x50".as_slice(),
            &HASH[..16],
        ]
        .concat();
        complete::<OrganizationNamespace>(&org, |org| {
            assert_eq!(org.domain.as_str(), "example.invalid");
            assert_eq!(org.namespace.as_uuid().as_bytes(), &HASH[..16]);
        });
        // A domain of one label, an empty model family and process name.
        refuses::<OrganizationNamespace>(
            &[b"\xa2\x00\x63a/b\x01\x50".as_slice(), &HASH[..16]].concat(),
        );
        refuses::<AgentType>(&[0x82, 0x01, 0xa1, 0x00, 0x40]);
        refuses::<LocalAgentId>(&[0x82, 0x01, 0xa2, 0x00, 0x07, 0x01, 0x40]);
        // A template unit, a unit as bytes and an unknown agent kind.
        refuses::<AgentType>(&[
            0x82, 0x02, 0xa1, 0x00, 0x6a, b'a', b'@', b'.', b's', b'e', b'r', b'v', b'i', b'c',
            b'e',
        ]);
        refuses::<LocalAgentId>(&[0x82, 0x02, 0x41, b'a']);
        refuses::<AgentType>(&[0x04]);
    }

    #[test]
    fn a_trust_vector_carries_its_freshness_as_one_split() {
        // {0: 3, 1: {0: 1, 1: 0}, 2: 0, 3: 1000, 4: 0, 5: 0}
        let wire = [
            0xa6, 0x00, 0x03, 0x01, 0xa2, 0x00, 0x01, 0x01, 0x00, 0x02, 0x00, 0x03, 0x19, 0x03,
            0xe8, 0x04, 0x00, 0x05, 0x00,
        ];
        complete::<TrustVector>(&wire, |trust| {
            assert_eq!(trust.authn_strength, TrustLevel::High);
            assert_eq!(trust.authz_freshness.get(), Duration::from_secs(1));
            assert_eq!(trust.network_exposure, NetworkTrust::Local);
            assert_eq!(trust.agent_type, AgentType::Human);
        });
        // A second carried in the nanoseconds, and a posture past 1000.
        let mut carried = wire;
        carried[5..9].copy_from_slice(&[0x00, 0x00, 0x01, 0x1a]);
        refuses::<TrustVector>(&[&carried[..9], &[0x3b, 0x9a, 0xca, 0x00], &wire[9..]].concat());
        let mut posture = wire;
        posture[14] = 0xe9;
        refuses::<TrustVector>(&posture);
    }

    #[test]
    fn an_attestation_rests_on_another_no_deeper_than_its_bound() {
        // [6, {0: {0: h'07' x 32, 1: 1}, 1: 9}]
        let mut wire = vec![0x82, 0x06, 0xa2, 0x00, 0xa2, 0x00, 0x58, 0x20];
        wire.extend_from_slice(&[7; 32]);
        wire.extend_from_slice(&[0x01, 0x01, 0x01, 0x09]);
        let mut attestation = Attestation::DeviceAttestation {
            binding: MachineBinding {
                binding_hash: FixedBytes::new([7; 32]),
                binding_type: MachineBindingType::TpmBound,
            },
            verified_at: 9,
        };
        // [8, {0: 6, 1: <the attestation renewed>, 2: 10}]
        let renewed = |inner: &[u8]| {
            let mut wire = vec![0x82, 0x08, 0xa3, 0x00, 0x06, 0x01];
            wire.extend_from_slice(inner);
            wire.extend_from_slice(&[0x02, 0x0a]);
            wire
        };
        vector(&attestation, &wire);
        for _ in 0..ATTESTATION_LEVELS {
            attestation = Attestation::HeartbeatRenewal {
                original_attestation_type: AttestationType::DeviceAttestation,
                renewal_attestation: StableBox::try_new(attestation).ok().unwrap(),
                renewed_at: 10,
            };
            wire = renewed(&wire);
        }
        vector(&attestation, &wire);
        refuses::<Attestation>(&renewed(&wire));
    }

    /// The identifier whose last byte is `last`, as it is encoded.
    fn id(last: u8) -> Vec<u8> {
        let mut wire = vec![0x50; 1];
        wire.extend_from_slice(&[0; 15]);
        wire.push(last);
        wire
    }

    fn installation(last: u8) -> InstallationUuid {
        InstallationUuid::from_uuid(Uuid::from_u128(last.into()))
    }

    fn namespace(last: u8) -> Namespace {
        Namespace::from_uuid(Uuid::from_u128(last.into()))
    }

    #[test]
    fn an_installation_carries_its_organization_and_binding_or_omits_them() {
        // {0: id, 2: namespace}
        vector(
            &InstallationId {
                id: installation(1),
                org_ns: None,
                namespace: namespace(2),
                machine_binding: None,
            },
            &[&[0xa2, 0x00][..], &id(1), &[0x02], &id(2)].concat(),
        );
        // {0: id, 1: {0: domain, 1: namespace}, 2: namespace, 3: {0: hash, 1: 0}}
        let whole = [
            &[0xa4, 0x00][..],
            &id(42),
            b"\x01\xa2\x00\x6fexample.invalid\x01",
            &id(99),
            &[0x02],
            &id(123),
            &[0x03, 0xa2, 0x00, 0x58, 0x20],
            &[0xab; 32],
            &[0x01, 0x00],
        ]
        .concat();
        vector(
            &InstallationId {
                id: installation(42),
                org_ns: Some(OrganizationNamespace {
                    domain: ProductDomain::new("example.invalid").unwrap(),
                    namespace: namespace(99),
                }),
                namespace: namespace(123),
                machine_binding: Some(MachineBinding {
                    binding_hash: FixedBytes::new([0xab; 32]),
                    binding_type: MachineBindingType::MachineId,
                }),
            },
            &whole,
        );
        // Without its namespace, and with a field no installation has.
        refuses::<InstallationId>(&[&[0xa1, 0x00][..], &id(1)].concat());
        refuses::<InstallationId>(
            &[&[0xa3, 0x00][..], &id(1), &[0x02], &id(2), &[0x04, 0x00]].concat(),
        );
    }

    // Reference values computed with Python's uuid.uuid5, independently of
    // the uuid crate. Persisted installation files hold these derivations.
    #[test]
    fn the_namespace_derivations_are_pinned() {
        let pinned = |text| Uuid::parse_str(text).unwrap();
        let org = OrganizationNamespace::for_domain(ProductDomain::new("example.invalid").unwrap());
        assert_eq!(org.domain.as_str(), "example.invalid");
        assert_eq!(
            *org.namespace.as_uuid(),
            pinned("fcd83bf9-93b6-5abd-9df1-5368ff40358a")
        );
        assert_eq!(
            *InstallationId::derive_namespace(installation(42), None).as_uuid(),
            pinned("c6c2be52-03c3-5ca9-a79b-92db5d5d5715")
        );
        assert_eq!(
            *InstallationId::derive_namespace(installation(42), Some(&org)).as_uuid(),
            pinned("9c78f7f8-136e-5d7b-ad0c-1853a1ea94cd")
        );
    }

    #[test]
    fn a_grant_carries_whole_durations_and_a_signature_of_64_bytes() {
        // {0: delegator, 1: {}, 2: {0: 3600, 1: 0}, 3: {0: 60, 1: 0},
        //  4: nonce, 6: signature}: no point-of-use filter.
        let unsigned = [
            &[0xa6, 0x00][..],
            &id(1),
            &[0x01, 0xa0],
            &[0x02, 0xa2, 0x00, 0x19, 0x0e, 0x10, 0x01, 0x00],
            &[0x03, 0xa2, 0x00, 0x18, 0x3c, 0x01, 0x00],
            &[0x04, 0x50],
            &[0xaa; 16],
            &[0x06, 0x58],
        ]
        .concat();
        let signed = |width: u8| {
            let mut wire = unsigned.clone();
            wire.push(width);
            wire.extend(vec![0xbb; usize::from(width)]);
            wire
        };
        vector(
            &DelegationGrant {
                delegator: AgentId::from_uuid(Uuid::from_u128(1)),
                scope: CapabilitySet::empty(),
                initial_ttl: Duration::from_hours(1).into(),
                heartbeat_interval: Duration::from_mins(1).into(),
                nonce: FixedBytes::new([0xaa; 16]),
                point_of_use_filter: None,
                signature: FixedBytes::new([0xbb; 64]),
            },
            &signed(64),
        );
        refuses::<DelegationGrant>(&signed(63));
        refuses::<DelegationGrant>(&signed(65));
    }

    #[test]
    fn an_agent_identity_is_one_closed_record() {
        // {0: id, 1: 0, 2: [0, 1000], 3: {0: id, 2: namespace},
        //  4: [[0, {0: 100, 1: 1000, 2: 1000}]], 5: {0: null}, 6: []}
        let wire = [
            &[0xa7, 0x00][..],
            &id(10),
            &[0x01, 0x00, 0x02, 0x82, 0x00, 0x19, 0x03, 0xe8],
            &[0x03, 0xa2, 0x00],
            &id(1),
            &[0x02],
            &id(2),
            &[0x04, 0x81, 0x82, 0x00, 0xa3, 0x00, 0x18, 0x64],
            &[0x01, 0x19, 0x03, 0xe8, 0x02, 0x19, 0x03, 0xe8],
            &[0x05, 0xa1, 0x00, 0xf6, 0x06, 0x80],
        ]
        .concat();
        vector(
            &AgentIdentity {
                id: AgentId::from_uuid(Uuid::from_u128(10)),
                agent_type: AgentType::Human,
                local_id: LocalAgentId::UnixUid(1000),
                installation: InstallationId {
                    id: installation(1),
                    org_ns: None,
                    namespace: namespace(2),
                    machine_binding: None,
                },
                attestations: vec![Attestation::UCred {
                    pid: 100,
                    uid: 1000,
                    gid: 1000,
                }],
                session_scope: set([Capability::Admin]),
                delegation_chain: vec![],
            },
            &wire,
        );
    }

    #[test]
    fn capability_sets_form_a_lattice() -> Result<(), ScopeRefused> {
        use Capability::{Admin, Lock, ProfileActivate, SecretRead, SecretWrite, StatusRead};

        let a = set([
            SecretRead { key_pattern: None },
            SecretWrite { key_pattern: None },
            ProfileActivate,
        ]);
        let b = set([SecretWrite { key_pattern: None }, Admin, StatusRead]);
        let c = set([SecretRead { key_pattern: None }, Admin, Lock]);
        let empty = CapabilitySet::empty();
        let all = CapabilitySet::all()?;

        // Both operations commute and associate.
        assert_eq!(a.intersection(&b)?, b.intersection(&a)?);
        assert_eq!(a.union(&b)?, b.union(&a)?);
        assert_eq!(
            a.intersection(&b)?.intersection(&c)?,
            a.intersection(&b.intersection(&c)?)?
        );
        assert_eq!(a.union(&b)?.union(&c)?, a.union(&b.union(&c)?)?);
        // A union holds both operands and an intersection is held by both.
        let joined = a.union(&b)?;
        assert!(joined.is_superset(&a) && joined.is_superset(&b));
        let met = a.intersection(&b)?;
        assert!(a.is_superset(&met) && b.is_superset(&met));
        // The empty set and the whole set are the bounds and the identities.
        for held in [&a, &b, &c] {
            assert!(held.is_superset(&empty) && all.is_superset(held));
            assert_eq!(&held.union(&empty)?, held);
            assert_eq!(held.intersection(&empty)?, empty);
        }
        assert_eq!(all.intersection(&all)?, all);
        // Each operation is idempotent, and a set absorbs its own part.
        assert_eq!(a.union(&a)?, a);
        assert_eq!(a.intersection(&a)?, a);
        assert_eq!(a.union(&a.intersection(&b)?)?, a);
        Ok(())
    }
}
