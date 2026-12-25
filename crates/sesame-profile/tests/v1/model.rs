use sesame_profile::v1::{AuditAction, AuditEntry, IsolatedResource, ProfileState};
use sesame_types::v1::{AuditFrame, ProfileId, archive};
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
        prev_hash: [0xab; 32].into(),
        agent_id: None,
    };
    let json = serde_json::to_string(&entry).unwrap();
    let owner = sesame_types::v1::exact::driver::Governance::start();
    let scope = owner.scope::<AuditFrame>();
    let frame = AuditFrame::try_from(format!("{json}\n")).unwrap();
    assert!(AuditEntry::decode(&scope.within_transport(json.len() - 1), &frame).is_err());
    let decode = |line: &str| {
        AuditEntry::decode(&scope, &AuditFrame::try_from(format!("{line}\n")).unwrap())
    };
    let decoded = decode(&json).unwrap();
    assert_eq!(decoded.sequence, 1);
    assert_eq!(decoded.prev_hash, entry.prev_hash);
    let valid = "ab".repeat(32);
    assert!(json.contains(&valid));
    for invalid in [
        "AB".repeat(32),
        "ag".repeat(32),
        "a".repeat(63),
        "a".repeat(65),
    ] {
        assert!(decode(&json.replace(&valid, &invalid)).is_err());
    }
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
        let decoded: IsolatedResource = archive::decode(json.as_bytes()).unwrap();
        assert_eq!(decoded, resource);
    }
}
