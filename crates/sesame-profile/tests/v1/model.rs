use sesame_profile::v1::{AuditAction, AuditEntry, IsolatedResource, ProfileState};
use sesame_types::v1::ProfileId;
use uuid::Uuid;

#[test]
fn profile_state_active() {
    let id = ProfileId::from_uuid(Uuid::from_u128(1));
    assert!(matches!(ProfileState::Active(id), ProfileState::Active(_)));
}

#[test]
fn audit_entry_serializes() {
    let entry = AuditEntry {
        sequence: 1,
        timestamp_ms: 1_000_000,
        action: AuditAction::ProfileActivated {
            target: ProfileId::from_uuid(Uuid::from_u128(1)),
            duration_ms: 42,
        },
        prev_hash: String::new(),
        agent_id: None,
    };
    let json = serde_json::to_string(&entry).unwrap();
    let decoded: AuditEntry = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.sequence, 1);
}

#[test]
fn isolated_resource_roundtrips() {
    for resource in [
        IsolatedResource::Clipboard,
        IsolatedResource::Secrets,
        IsolatedResource::Frecency,
        IsolatedResource::Extensions,
        IsolatedResource::WindowList,
    ] {
        let json = serde_json::to_string(&resource).unwrap();
        let decoded: IsolatedResource = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, resource);
    }
}
