//! Profile state, context signals, isolated resources, and the audit
//! record: `ProfileState`, `ContextSignal`, `IsolatedResource`, `AuditEntry`,
//! `AuditAction`.
//!
//! An audit entry is one closed record, the same value where it is written,
//! replayed and verified: a decoded entry is lent by its owner, so nothing
//! copies it field by field.

use super::transition::TransitionRecord;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, FixedBytes};
use sesame_types::v1::exact::identifier::{Identifier, Operation, ProductDomain, SecretKey};
use sesame_types::v1::{
    AgentDisconnect, AgentId, AgentType, AppId, AuditSchema, AuthorizationDenial,
    AuthorizationRequestId, CapabilitySet, Daemon, DaemonId, DelegationId, DelegationRevocation,
    FederationSessionId, FederationTermination, InstallationId, KeyRevocation, PerMille, Principal,
    ProfileId, SecretAction, SecretOutcome, TransitionExecution, TransitionFailure,
    TrustProfileName,
};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum IsolatedResource {
    #[cbor(n = 0)]
    Clipboard,
    #[cbor(n = 1)]
    Secrets,
    #[cbor(n = 2)]
    Frecency,
    #[cbor(n = 3)]
    Extensions,
    #[cbor(n = 4)]
    WindowList,
}

// ============================================================================
// Audit Log Entry
// ============================================================================

/// A hash-chained audit log entry for profile operations.
///
/// Every entry states the schema it is written under, and one of another
/// schema is refused where it is read: [`AuditSchema`] holds the current
/// one alone, so no entry of another can be built either.
#[derive(Debug, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditEntry {
    /// Monotonically increasing sequence number.
    #[cbor(n = 0)]
    pub sequence: u64,
    /// Wall clock timestamp (ms since epoch).
    #[cbor(n = 1)]
    pub timestamp_ms: u64,
    /// The profile operation that occurred.
    #[cbor(n = 2)]
    pub action: AuditAction,
    /// The digest of the history before this entry: the origin digest for
    /// the first entry, the previous entry's link digest after it. The
    /// authenticated origin supplies its algorithm; a record cannot select
    /// one.
    #[cbor(n = 3)]
    pub prev_hash: FixedBytes<32>,
    /// Optional agent identity that triggered this action.
    #[cbor(n = 4)]
    pub agent_id: Option<AgentId>,
    #[cbor(n = 5)]
    schema_version: AuditSchema,
}

impl AuditEntry {
    /// The entry at `sequence`, after the history whose digest is
    /// `prev_hash`, under the current schema.
    #[must_use]
    pub fn new(
        sequence: u64,
        timestamp_ms: u64,
        action: AuditAction,
        prev_hash: [u8; 32],
        agent_id: Option<AgentId>,
    ) -> Self {
        Self {
            sequence,
            timestamp_ms,
            action,
            prev_hash: FixedBytes::new(prev_hash),
            agent_id,
            schema_version: AuditSchema::CURRENT,
        }
    }
}

impl sesame_types::v1::exact::Payload for AuditEntry {
    type Storage = Vec<u8>;
}

/// An entry is what one record of the history holds, within that record's
/// limit.
impl sesame_types::v1::exact::driver::Carries<AuditEntry> for sesame_types::v1::AuditFrame {}

/// What the bus refused of an end: one operation, or the session itself
/// for the refusals it caused.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum Refused {
    #[cbor(n = 0)]
    Operation {
        #[cbor(n = 0)]
        name: Operation,
    },
    #[cbor(n = 1)]
    SessionClosed {
        #[cbor(n = 0)]
        refusals: u32,
    },
}

/// Auditable profile actions.
#[derive(Debug, PartialEq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum AuditAction {
    #[cbor(n = 0)]
    ProfileTransitionExecuted {
        #[cbor(n = 0)]
        execution: TransitionExecution,
    },
    #[cbor(n = 1)]
    ProfileTransition {
        #[cbor(n = 0)]
        record: TransitionRecord,
    },
    #[cbor(n = 2)]
    ProfileActivated {
        #[cbor(n = 0)]
        target: ProfileId,
        #[cbor(n = 1)]
        duration_ms: u32,
    },
    #[cbor(n = 3)]
    ProfileDeactivated {
        #[cbor(n = 0)]
        target: ProfileId,
        #[cbor(n = 1)]
        duration_ms: u32,
    },
    #[cbor(n = 4)]
    ProfileActivationFailed {
        #[cbor(n = 0)]
        target: ProfileId,
        #[cbor(n = 1)]
        reason: TransitionFailure,
    },
    #[cbor(n = 5)]
    ProfileDeactivationFailed {
        #[cbor(n = 0)]
        target: ProfileId,
        #[cbor(n = 1)]
        reason: TransitionFailure,
    },
    #[cbor(n = 6)]
    DefaultProfileChanged {
        #[cbor(n = 0)]
        previous: ProfileId,
        #[cbor(n = 1)]
        current: ProfileId,
    },
    #[cbor(n = 7)]
    IsolationViolationAttempt {
        #[cbor(n = 0)]
        from_profile: TrustProfileName,
        #[cbor(n = 1)]
        resource: IsolatedResource,
    },
    #[cbor(n = 8)]
    SecretAccessed {
        #[cbor(n = 0)]
        profile_id: ProfileId,
        #[cbor(n = 1)]
        secret_ref: Identifier,
    },
    #[cbor(n = 9)]
    KeyRotationStarted {
        #[cbor(n = 0)]
        principal: Principal,
        #[cbor(n = 1)]
        generation: u64,
    },
    #[cbor(n = 10)]
    KeyRotationCompleted {
        #[cbor(n = 0)]
        principal: Principal,
        #[cbor(n = 1)]
        generation: u64,
    },
    #[cbor(n = 11)]
    KeyRevoked {
        #[cbor(n = 0)]
        daemon: Daemon,
        #[cbor(n = 1)]
        reason: KeyRevocation,
        #[cbor(n = 2)]
        generation: u64,
    },
    /// A secret operation was performed (or denied). Logged for forensic audit trail.
    #[cbor(n = 12)]
    SecretOperationAudited {
        #[cbor(n = 0)]
        action: SecretAction,
        #[cbor(n = 1)]
        profile: TrustProfileName,
        /// The key in the spelling it was asked under, by the vault's own
        /// rule; none for an operation on no one key.
        #[cbor(n = 2)]
        key: Option<SecretKey>,
        #[cbor(n = 3)]
        requester: DaemonId,
        /// The requester as the hub admitted it.
        #[cbor(n = 4)]
        requester_principal: Principal,
        #[cbor(n = 5)]
        outcome: SecretOutcome,
    },
    /// The bus refused what an end sent because that end may not send it:
    /// who sent it (as its session's admission established), what it was,
    /// and of whom it was asked (`None` for an event, asked of nobody).
    #[cbor(n = 13)]
    BusSendRefused {
        #[cbor(n = 0)]
        sender: DaemonId,
        #[cbor(n = 1)]
        sender_principal: Option<Principal>,
        #[cbor(n = 2)]
        refused: Refused,
        #[cbor(n = 3)]
        asked_of: Option<Daemon>,
    },
    #[cbor(n = 14)]
    AgentConnected {
        #[cbor(n = 0)]
        agent_id: AgentId,
        #[cbor(n = 1)]
        agent_type: AgentType,
    },
    #[cbor(n = 15)]
    AgentDisconnected {
        #[cbor(n = 0)]
        agent_id: AgentId,
        #[cbor(n = 1)]
        reason: AgentDisconnect,
    },
    #[cbor(n = 16)]
    InstallationCreated {
        #[cbor(n = 0)]
        id: InstallationId,
        /// The same domain as the installation's organization namespace.
        #[cbor(n = 1)]
        org: Option<ProductDomain>,
        #[cbor(n = 2)]
        machine_binding_present: bool,
    },
    #[cbor(n = 17)]
    AuthorizationRequired {
        #[cbor(n = 0)]
        request_id: AuthorizationRequestId,
        #[cbor(n = 1)]
        operation: Operation,
    },
    #[cbor(n = 18)]
    AuthorizationGranted {
        #[cbor(n = 0)]
        request_id: AuthorizationRequestId,
        #[cbor(n = 1)]
        delegator: AgentId,
        #[cbor(n = 2)]
        scope: CapabilitySet,
    },
    #[cbor(n = 19)]
    AuthorizationDenied {
        #[cbor(n = 0)]
        request_id: AuthorizationRequestId,
        #[cbor(n = 1)]
        reason: AuthorizationDenial,
    },
    #[cbor(n = 20)]
    AuthorizationTimeout {
        #[cbor(n = 0)]
        request_id: AuthorizationRequestId,
    },
    #[cbor(n = 21)]
    DelegationRevoked {
        #[cbor(n = 0)]
        delegation_id: DelegationId,
        #[cbor(n = 1)]
        revoker: AgentId,
        #[cbor(n = 2)]
        reason: DelegationRevocation,
    },
    #[cbor(n = 22)]
    HeartbeatRenewed {
        #[cbor(n = 0)]
        delegation_id: DelegationId,
        #[cbor(n = 1)]
        renewal_source: AgentId,
    },
    #[cbor(n = 23)]
    FederationSessionEstablished {
        #[cbor(n = 0)]
        session_id: FederationSessionId,
        #[cbor(n = 1)]
        remote_installation: InstallationId,
    },
    #[cbor(n = 24)]
    FederationSessionTerminated {
        #[cbor(n = 0)]
        session_id: FederationSessionId,
        #[cbor(n = 1)]
        reason: FederationTermination,
    },
    #[cbor(n = 25)]
    PostureEvaluated {
        #[cbor(n = 0)]
        composite: PerMille,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::test_seams::{complete, refuses, vector, wire_cases};

    #[test]
    fn an_isolated_resource_is_its_number() {
        use IsolatedResource::{Clipboard, Extensions, Frecency, Secrets, WindowList};
        wire_cases(&[
            (&[0x00][..], Clipboard),
            (&[0x01], Secrets),
            (&[0x02], Frecency),
            (&[0x03], Extensions),
            (&[0x04], WindowList),
        ]);
        // A report's name in a number's place.
        refuses::<IsolatedResource>(b"\x69clipboard");
    }

    #[test]
    fn a_refusal_is_of_an_operation_or_of_the_session_by_number() {
        // [0, {0: "SecretGet"}] and [1, {0: 37}]
        wire_cases(&[
            (
                &b"\x82\x00\xa1\x00\x69SecretGet"[..],
                Refused::Operation {
                    name: Operation::new("SecretGet").unwrap(),
                },
            ),
            (
                &[0x82, 0x01, 0xa1, 0x00, 0x18, 0x25],
                Refused::SessionClosed { refusals: 37 },
            ),
        ]);
        vector(
            &Refused::SessionClosed { refusals: u32::MAX },
            &[0x82, 0x01, 0xa1, 0x00, 0x1a, 0xff, 0xff, 0xff, 0xff],
        );
        assert!(Operation::new("").is_err());
        for refused in [
            // An empty name, and a name that begins with a digit.
            &b"\x82\x00\xa1\x00\x60"[..],
            b"\x82\x00\xa1\x00\x621x",
            // A count beside the name, and a name beside the count.
            b"\x82\x00\xa2\x00\x69SecretGet\x01\x01",
            b"\x82\x01\xa2\x00\x18\x25\x01\x00",
            // A count that is a text, negative, or over 32 bits.
            b"\x82\x01\xa1\x00\x61x",
            b"\x82\x01\xa1\x00\x20",
            b"\x82\x01\xa1\x00\x1b\x00\x00\x00\x01\x00\x00\x00\x00",
            // Neither variant bare, nor a label in a number's place.
            b"\x00",
            b"\x01",
            b"\x73SessionRefusalLimit",
        ] {
            refuses::<Refused>(refused);
        }
    }

    /// The requester `00000000-0000-4000-8000-000000000001`, encoded.
    const REQUESTER: &[u8] =
        b"\x50\x00\x00\x00\x00\x00\x00\x40\x00\x80\x00\x00\x00\x00\x00\x00\x01";

    /// The secret action `get`, the key `e` with a combining accent, and a
    /// predecessor of thirty-two bytes, each as its field states it.
    const GET: &[u8] = &[0x00];
    const KEY: &[u8] = b"\x43e\xcc\x81";

    /// A byte string of `length` bytes of `0xab`, at most 255.
    fn predecessor(length: u8) -> Vec<u8> {
        let mut wire = vec![0x58, length];
        wire.resize(2 + usize::from(length), 0xab);
        wire
    }

    /// `{0: 1, 1: 2, 2: [12, {0: action, 1: "work", 2: key, 3: requester,
    /// 4: [0, 3], 5: 0}], 3: predecessor, <rest>}`: a secret operation of
    /// the launcher's. `count` is the map's head and `rest` what follows
    /// the predecessor.
    fn encoded(count: u8, action: &[u8], key: &[u8], predecessor: &[u8], rest: &[u8]) -> Vec<u8> {
        [
            &[count, 0x00, 0x01, 0x01, 0x02, 0x02][..],
            &[0x82, 0x0c, 0xa6, 0x00],
            action,
            b"\x01\x64work\x02",
            key,
            &[0x03],
            REQUESTER,
            &[0x04, 0x82, 0x00, 0x03, 0x05, 0x00, 0x03],
            predecessor,
            rest,
        ]
        .concat()
    }

    /// A secret read: [`encoded`] with its own action, key and predecessor.
    fn secret_read(count: u8, rest: &[u8]) -> Vec<u8> {
        encoded(count, GET, KEY, &predecessor(32), rest)
    }

    fn secret_entry(agent_id: Option<AgentId>) -> AuditEntry {
        AuditEntry::new(
            1,
            2,
            AuditAction::SecretOperationAudited {
                action: SecretAction::Get,
                profile: TrustProfileName::try_from("work").unwrap(),
                key: Some(SecretKey::new("e\u{301}").unwrap()),
                requester: DaemonId::from_uuid(uuid::Uuid::from_u128(
                    0x0000_0000_0000_4000_8000_0000_0000_0001,
                )),
                requester_principal: Principal::Daemon(Daemon::Launcher),
                outcome: SecretOutcome::Success,
            },
            [0xab; 32],
            agent_id,
        )
    }

    /// An entry is one closed record under the current schema. Its key
    /// keeps the spelling it was asked under, and an agent is stated only
    /// where there is one.
    #[test]
    fn an_entry_is_its_closed_record_under_the_current_schema() {
        // Key 5 states schema 3.
        let schema = &[0x05, 0x03][..];
        let current = secret_read(0xa5, schema);
        vector(&secret_entry(None), &current);
        complete(&current, |entry: &AuditEntry| {
            let AuditAction::SecretOperationAudited { key: Some(key), .. } = &entry.action else {
                panic!("missing secret audit fields")
            };
            assert_eq!(key.as_str().as_bytes(), b"e\xcc\x81");
            assert_eq!(entry.prev_hash.as_array(), &[0xab; 32]);
        });
        // The agent `…0002`, at key 4.
        let agent = AgentId::from_uuid(uuid::Uuid::from_u128(2));
        let mut stated = vec![0x04, 0x50];
        stated.extend_from_slice(&[0; 15]);
        stated.push(0x02);
        stated.extend_from_slice(schema);
        vector(&secret_entry(Some(agent)), &secret_read(0xa6, &stated));
        for refused in [
            // No schema, the schema before and the schema after.
            secret_read(0xa4, &[]),
            secret_read(0xa5, &[0x05, 0x02]),
            secret_read(0xa5, &[0x05, 0x04]),
            // A seventh field, and an agent that is null.
            secret_read(0xa6, &[0x05, 0x03, 0x06, 0x00]),
            secret_read(0xa6, &[0x04, 0xf6, 0x05, 0x03]),
        ] {
            refuses::<AuditEntry>(&refused);
        }
        let whole = predecessor(32);
        for refused in [
            // A predecessor of 31 bytes and one of 33.
            encoded(0xa5, GET, KEY, &predecessor(31), schema),
            encoded(0xa5, GET, KEY, &predecessor(33), schema),
            // An empty key, and a key that is a text.
            encoded(0xa5, GET, &[0x40], &whole, schema),
            encoded(0xa5, GET, b"\x63e\xcc\x81", &whole, schema),
            // A label in the action's place, and an action past the last.
            encoded(0xa5, b"\x63get", KEY, &whole, schema),
            encoded(0xa5, &[0x07], KEY, &whole, schema),
        ] {
            refuses::<AuditEntry>(&refused);
        }
    }
}
