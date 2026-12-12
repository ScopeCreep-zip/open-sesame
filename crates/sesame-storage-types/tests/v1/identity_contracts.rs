use sesame_storage_types::v1::identity::{
    BackingIdentity, FilesystemHandle, ResourceUuid, StorageIdentity,
};
use sesame_storage_types::v1::ids::Generation;

#[test]
fn nil_identity_is_rejected_at_constructor_and_decode_boundaries() {
    assert!(ResourceUuid::new(uuid::Uuid::nil()).is_err());
    let value = serde_json::json!({"Apfs": {
        "container_uuid": "00000000-0000-0000-0000-000000000000",
        "volume_uuid": "0190a5d8-0000-7000-8000-000000000001"
    }});
    assert!(serde_json::from_value::<StorageIdentity>(value).is_err());
}

#[test]
fn generation_exhaustion_does_not_reissue_old_authority() {
    let last: Generation = serde_json::from_str(&u64::MAX.to_string()).unwrap();
    assert!(last.successor().is_err());
    assert_eq!(Generation::INITIAL.successor().unwrap().value(), 1);
}

#[test]
fn persisted_native_identity_rejects_missing_backing_evidence() {
    let handle = serde_json::json!({
        "filesystem_uuid": "0190a5d8-0000-7000-8000-000000000001",
        "handle_type": 1,
        "bytes": []
    });
    assert!(serde_json::from_value::<FilesystemHandle>(handle).is_err());
    for (persistent_id, size_bytes) in [("", 4096), ("device\nother", 4096), ("device", 0)] {
        let backing = serde_json::json!({"Device": {
            "persistent_id": persistent_id,
            "size_bytes": size_bytes
        }});
        assert!(serde_json::from_value::<BackingIdentity>(backing.clone()).is_err());
        let storage = serde_json::json!({"LinuxDedicated": {
            "backing": backing,
            "luks_uuid": null,
            "filesystem_uuid": "0190a5d8-0000-7000-8000-000000000001"
        }});
        assert!(serde_json::from_value::<StorageIdentity>(storage).is_err());
    }
}
