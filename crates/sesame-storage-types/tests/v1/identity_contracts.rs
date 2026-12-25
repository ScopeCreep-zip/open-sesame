use sesame_storage_types::v1::identity::{
    BackingIdentity, DeviceIdentifier, FilesystemHandle, ResourceUuid, StorageIdentity,
    WorkloadScope,
};
use sesame_storage_types::v1::ids::Generation;
use sesame_types::v1::archive;

#[test]
fn correlation_and_plan_identifiers_keep_their_distinct_nil_and_issuance_policies() {
    use sesame_storage_types::v1::ids::{
        BootId, IdempotencyKey, LeaseId, NilIdentifier, OperationId, PlanId, SessionId,
    };

    let nil = br#""00000000-0000-0000-0000-000000000000""#;
    macro_rules! check {
        ($id:ident) => {
            assert_eq!($id::new(uuid::Uuid::nil()), Err(NilIdentifier));
            assert!(archive::decode::<$id>(nil).is_err());
            let issued = $id::from_random_bytes([0; 16]);
            assert_eq!(issued.to_string(), "00000000-0000-4000-8000-000000000000");
            assert_eq!($id::try_from(uuid::Uuid::from(issued)), Ok(issued));
        };
    }
    check!(IdempotencyKey);
    check!(LeaseId);
    check!(BootId);
    check!(SessionId);
    assert_eq!(
        archive::decode::<OperationId>(nil).unwrap(),
        OperationId::from_uuid(uuid::Uuid::nil())
    );
    assert_eq!(
        archive::decode::<PlanId>(nil).unwrap(),
        PlanId::from_uuid(uuid::Uuid::nil())
    );
    for id in [
        uuid::Uuid::from(OperationId::generate()),
        uuid::Uuid::from(PlanId::generate()),
    ] {
        assert_eq!(id.as_bytes()[6] >> 4, 7);
    }
}

#[test]
fn nil_identity_is_rejected_at_constructor_and_decode_boundaries() {
    assert!(ResourceUuid::new(uuid::Uuid::nil()).is_err());
    let value = serde_json::json!({"Apfs": {
        "container_uuid": "00000000-0000-0000-0000-000000000000",
        "volume_uuid": "0190a5d8-0000-7000-8000-000000000001"
    }});
    assert!(archive::decode::<StorageIdentity>(value.to_string().as_bytes()).is_err());
}

#[test]
fn public_lease_diagnostics_identify_the_issuance() {
    use sesame_storage_types::v1::{ids::LeaseId, session::LeaseReference};
    let reference = LeaseReference {
        lease_id: LeaseId::from_random_bytes([7; 16]),
        generation: Generation::INITIAL,
    };
    let diagnostic = format!("{reference:?}");
    assert!(diagnostic.contains(&reference.lease_id.to_string()));
    assert!(diagnostic.contains("generation: Generation(0)"));
}

#[test]
fn generation_exhaustion_does_not_reissue_old_authority() {
    let last: Generation = archive::decode(b"18446744073709551615").unwrap();
    assert!(last.successor().is_err());
    assert_eq!(Generation::INITIAL.successor().unwrap().value(), 1);
}

#[test]
fn native_handle_and_retained_scope_have_distinct_admission_limits() {
    let id = "0190a5d8-0000-7000-8000-000000000001";
    for count in [0, 1, 128, 129, 16_384, 16_385] {
        let bytes = vec![255_u8; count];
        let filesystem = serde_json::json!({
            "filesystem_uuid": id, "handle_type": 1, "bytes": bytes
        });
        let scope = serde_json::json!({"LinuxCgroup": {
            "boot_id": id, "handle_type": 1, "handle": bytes
        }});
        let native = archive::decode::<FilesystemHandle>(filesystem.to_string().as_bytes());
        let retained = archive::decode::<WorkloadScope>(scope.to_string().as_bytes());
        assert_eq!(native.is_ok(), (1..=128).contains(&count));
        assert_eq!(retained.is_ok(), (1..=16_384).contains(&count));
        if let Ok(value) = native {
            assert_eq!(value.bytes.as_ref(), bytes);
            assert_eq!(serde_json::to_value(value).unwrap(), filesystem);
        }
        if let Ok(value) = retained {
            assert_eq!(serde_json::to_value(value).unwrap(), scope);
        }
    }
}

#[test]
fn device_identity_checks_both_directions_and_preserves_spelling() {
    use sesame_types::v1::exact;

    let literal = br#"{"Device":{"persistent_id":" e\u0301 ","size_bytes":1}}"#;
    let expected = BackingIdentity::Device {
        persistent_id: DeviceIdentifier::new(" e\u{301} ").unwrap(),
        size_bytes: std::num::NonZeroU64::MIN,
    };
    assert_eq!(
        serde_json::to_string(&expected).unwrap(),
        "{\"Device\":{\"persistent_id\":\" e\u{301} \",\"size_bytes\":1}}"
    );
    assert_eq!(
        archive::decode::<BackingIdentity>(literal).unwrap(),
        expected
    );
    assert_eq!(
        exact::decode::<BackingIdentity>(b"\x01\x05 e\xcc\x81 \x01").unwrap(),
        expected
    );
    for invalid in ["", "  ", "x\n", "\u{2003}", ".", "..", "disk/name"] {
        assert!(DeviceIdentifier::new(invalid).is_err());
    }
    for (value, length, admitted) in [
        (format!("{}x", "é".repeat(127)), [0xff, 1], true),
        ("é".repeat(128), [0x80, 2], false),
    ] {
        assert_eq!(DeviceIdentifier::new(&value).is_ok(), admitted);
        let binary = [&[1][..], &length, value.as_bytes(), &[1]].concat();
        assert_eq!(exact::decode::<BackingIdentity>(&binary).is_ok(), admitted);
        let document = format!(r#"{{"Device":{{"persistent_id":"{value}","size_bytes":1}}}}"#);
        assert_eq!(
            archive::decode::<BackingIdentity>(document.as_bytes()).is_ok(),
            admitted
        );
    }
    for invalid in [
        b"\x01\x01 \x01".as_slice(),
        b"\x01\x01\xff\x01",
        b"\x01\x01x\x00",
        b"\x01\x01\0\x01",
        b"\x01\x01/\x01",
        b"\x01\x02..\x01",
    ] {
        assert_eq!(
            exact::decode::<BackingIdentity>(invalid),
            Err(exact::DecodeError::Malformed)
        );
    }
    for invalid in [
        br#"{"Device":{"persistent_id":"\u2003","size_bytes":1}}"#.as_slice(),
        br#"{"Device":{"persistent_id":"a/b","size_bytes":1}}"#,
        br#"{"Device":{"persistent_id":".","size_bytes":1}}"#,
        br#"{"Device":{"persistent_id":"id","size_bytes":1,"extra":1}}"#,
    ] {
        assert!(archive::decode::<BackingIdentity>(invalid).is_err());
    }
}

#[test]
fn persisted_native_identity_rejects_missing_backing_evidence() {
    let handle = serde_json::json!({
        "filesystem_uuid": "0190a5d8-0000-7000-8000-000000000001",
        "handle_type": 1,
        "bytes": []
    });
    assert!(archive::decode::<FilesystemHandle>(handle.to_string().as_bytes()).is_err());
    for (persistent_id, size_bytes) in [("", 4096), ("device\nother", 4096), ("device", 0)] {
        let backing = serde_json::json!({"Device": {
            "persistent_id": persistent_id,
            "size_bytes": size_bytes
        }});
        assert!(archive::decode::<BackingIdentity>(backing.to_string().as_bytes()).is_err());
        let storage = serde_json::json!({"LinuxDedicated": {
            "backing": backing,
            "luks_uuid": null,
            "filesystem_uuid": "0190a5d8-0000-7000-8000-000000000001"
        }});
        assert!(archive::decode::<StorageIdentity>(storage.to_string().as_bytes()).is_err());
    }
}
