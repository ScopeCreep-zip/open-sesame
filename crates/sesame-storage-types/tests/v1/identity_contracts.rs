use dcbor::bounded::{Ceilings, governance::Governor};
use sesame_storage_types::v1::identity::{
    BackingIdentity, DeviceIdentifier, FilesystemHandle, ResourceUuid, StorageIdentity,
    WorkloadScope,
};
use sesame_storage_types::v1::ids::{BootId, Generation};
use sesame_types::v1::exact::Positive;
use sesame_types::v1::exact::test_seams::{BYTES, TEXT, complete, refuses, string, vector};

/// The identifier `0190a5d8-0000-7000-8000-000000000001`.
const ID: uuid::Uuid = uuid::Uuid::from_u128(0x0190_a5d8_0000_7000_8000_0000_0000_0001);

/// An identifier as it is encoded: a byte string of its sixteen bytes.
fn id(uuid: uuid::Uuid) -> Vec<u8> {
    string(BYTES, uuid.as_bytes())
}

/// Whether `wire` decodes as a `T`, for a record too long to cut at every
/// byte.
fn admits<T: dcbor::bounded::governance::Decodable>(wire: &[u8]) -> bool {
    Governor::new(Ceilings::UNLIMITED)
        .serialization(Ceilings::UNLIMITED)
        .decode::<T>(wire)
        .is_ok()
}

#[test]
fn correlation_and_plan_identifiers_keep_their_distinct_nil_and_issuance_policies() {
    use sesame_storage_types::v1::ids::{
        IdempotencyKey, LeaseId, NilIdentifier, OperationId, PlanId, SessionId,
    };

    let nil = id(uuid::Uuid::nil());
    macro_rules! check {
        ($id:ident) => {
            assert_eq!($id::new(uuid::Uuid::nil()), Err(NilIdentifier));
            refuses::<$id>(&nil);
            let issued = $id::from_random_bytes([0; 16]);
            assert_eq!(issued.to_string(), "00000000-0000-4000-8000-000000000000");
            assert_eq!($id::try_from(uuid::Uuid::from(issued)), Ok(issued));
            vector(&issued, &id(issued.into()));
        };
    }
    check!(IdempotencyKey);
    check!(LeaseId);
    check!(BootId);
    check!(SessionId);
    vector(&OperationId::from_uuid(uuid::Uuid::nil()), &nil);
    vector(&PlanId::from_uuid(uuid::Uuid::nil()), &nil);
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
    // `[0, {0: container, 1: volume}]`.
    let apfs = |container: uuid::Uuid, volume: uuid::Uuid| {
        [
            &[0x82, 0x00, 0xa2, 0x00][..],
            &id(container),
            &[0x01],
            &id(volume),
        ]
        .concat()
    };
    vector(&StorageIdentity::apfs(ID, ID).unwrap(), &apfs(ID, ID));
    refuses::<StorageIdentity>(&apfs(uuid::Uuid::nil(), ID));
    refuses::<StorageIdentity>(&apfs(ID, uuid::Uuid::nil()));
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
    complete(
        &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        |last: &Generation| assert!(last.successor().is_err()),
    );
    vector(&Generation::INITIAL, &[0x00]);
    assert_eq!(Generation::INITIAL.successor().unwrap().value(), 1);
    // A generation is a number, never a text of one.
    refuses::<Generation>(&string(TEXT, b"1"));
}

#[test]
fn native_handle_and_retained_scope_have_distinct_admission_limits() {
    for count in [0, 1, 128, 129, 16_384, 16_385] {
        let bytes = vec![255_u8; count];
        // `{0: filesystem, 1: 1, 2: bytes}` and `[0, {0: boot, 1: 1, 2: bytes}]`.
        let fields = [
            &[0xa3, 0x00][..],
            &id(ID),
            &[0x01, 0x01, 0x02],
            &string(BYTES, &bytes),
        ]
        .concat();
        let scope = [&[0x82, 0x00][..], &fields].concat();
        assert_eq!(
            admits::<FilesystemHandle>(&fields),
            (1..=128).contains(&count),
            "{count}"
        );
        assert_eq!(
            admits::<WorkloadScope>(&scope),
            (1..=16_384).contains(&count),
            "{count}"
        );
        if (1..=128).contains(&count) {
            let handle = FilesystemHandle {
                filesystem_uuid: ResourceUuid::new(ID).unwrap(),
                handle_type: 1,
                bytes: bytes.clone().try_into().unwrap(),
            };
            vector(&handle, &fields);
            let retained = WorkloadScope::LinuxCgroup {
                boot_id: BootId::new(ID).unwrap(),
                handle_type: 1,
                handle: bytes.try_into().unwrap(),
            };
            vector(&retained, &scope);
        }
    }
}

/// `[1, {0: name, 1: size}]`: a device by its persistent name.
fn device(name: &[u8], size: u8) -> Vec<u8> {
    [
        &[0x82, 0x01, 0xa2, 0x00][..],
        &string(BYTES, name),
        &[0x01, size],
    ]
    .concat()
}

#[test]
fn device_identity_checks_both_directions_and_preserves_spelling() {
    let expected = BackingIdentity::Device {
        persistent_id: DeviceIdentifier::new(" e\u{301} ").unwrap(),
        size_bytes: Positive::MIN,
    };
    vector(&expected, &device(b" e\xcc\x81 ", 1));
    for invalid in ["", "  ", "x\n", "\u{2003}", ".", "..", "disk/name"] {
        assert!(DeviceIdentifier::new(invalid).is_err(), "{invalid:?}");
        refuses::<BackingIdentity>(&device(invalid.as_bytes(), 1));
    }
    for (value, admitted) in [
        (format!("{}x", "é".repeat(127)), true),
        ("é".repeat(128), false),
    ] {
        assert_eq!(DeviceIdentifier::new(&value).is_ok(), admitted);
        assert_eq!(
            admits::<BackingIdentity>(&device(value.as_bytes(), 1)),
            admitted
        );
    }
    for refused in [
        // Bytes that are no text, a device of no size, a NUL, and a name
        // that is a text and not bytes.
        device(b"\xff", 1),
        device(b"x", 0),
        device(b"\0", 1),
        [
            &[0x82, 0x01, 0xa2, 0x00][..],
            &string(TEXT, b"id"),
            &[0x01, 0x01],
        ]
        .concat(),
        // A third field.
        [
            &[0x82, 0x01, 0xa3, 0x00][..],
            &string(BYTES, b"id"),
            &[0x01, 0x01, 0x02, 0x01],
        ]
        .concat(),
    ] {
        refuses::<BackingIdentity>(&refused);
    }
}

#[test]
fn persisted_native_identity_rejects_missing_backing_evidence() {
    // A handle of no bytes.
    refuses::<FilesystemHandle>(&[&[0xa3, 0x00][..], &id(ID), &[0x01, 0x01, 0x02, 0x40]].concat());
    // `[1, {0: backing, 2: filesystem}]`: dedicated storage with no LUKS
    // layer, over each backing a device cannot be.
    for (name, size) in [
        (b"".as_slice(), 1),
        (b"device\nother".as_slice(), 1),
        (b"device".as_slice(), 0),
    ] {
        let backing = device(name, size);
        refuses::<BackingIdentity>(&backing);
        let storage = [&[0x82, 0x01, 0xa2, 0x00][..], &backing, &[0x02], &id(ID)].concat();
        refuses::<StorageIdentity>(&storage);
    }
    let backing = device(b"device", 1);
    let storage = [&[0x82, 0x01, 0xa2, 0x00][..], &backing, &[0x02], &id(ID)].concat();
    vector(
        &StorageIdentity::LinuxDedicated {
            backing: BackingIdentity::Device {
                persistent_id: DeviceIdentifier::new("device").unwrap(),
                size_bytes: Positive::MIN,
            },
            luks_uuid: None,
            filesystem_uuid: ResourceUuid::new(ID).unwrap(),
        },
        &storage,
    );
    // A LUKS layer stated as null is no layer's absence.
    refuses::<StorageIdentity>(
        &[
            &[0x82, 0x01, 0xa3, 0x00][..],
            &backing,
            &[0x01, 0xf6, 0x02],
            &id(ID),
        ]
        .concat(),
    );
}
