use sesame_profile::v1::{AuditAction, AuditEntry, IsolatedResource, ProfileState};
use sesame_types::v1::{AgentId, ProfileId, TrustProfileName};
use uuid::Uuid;

#[test]
fn profile_state_active() {
    let id = ProfileId::from_uuid(Uuid::from_u128(1));
    assert!(matches!(ProfileState::Active(id), ProfileState::Active(_)));
}

/// An entry is built by its constructor alone, which states the current
/// schema, and is read by its public fields. Its encoding is pinned beside
/// the type.
#[test]
fn an_entry_is_built_under_the_current_schema_and_read_by_its_fields() {
    let agent = AgentId::from_uuid(Uuid::from_u128(9));
    let target = ProfileId::from_uuid(Uuid::from_u128(1));
    let entry = AuditEntry::new(
        1,
        1_000_000,
        AuditAction::ProfileActivated {
            target,
            duration_ms: 42,
        },
        [0xab; 32],
        Some(agent),
    );
    assert_eq!((entry.sequence, entry.timestamp_ms), (1, 1_000_000));
    assert_eq!(entry.prev_hash.as_array(), &[0xab; 32]);
    assert_eq!(entry.agent_id, Some(agent));
    assert_eq!(
        entry.action,
        AuditAction::ProfileActivated {
            target,
            duration_ms: 42
        }
    );
    // Two entries that differ in one field differ.
    let other = AuditEntry::new(
        1,
        1_000_000,
        AuditAction::IsolationViolationAttempt {
            from_profile: TrustProfileName::try_from("work").unwrap(),
            resource: IsolatedResource::Clipboard,
        },
        [0xab; 32],
        Some(agent),
    );
    assert_ne!(entry, other);
}
