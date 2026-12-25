use sesame_storage_types::v1::{PermissionSet, StoragePermission};

#[test]
fn each_wire_number_selects_only_its_declared_permission() {
    use sesame_types::v1::exact;

    for (number, permission) in [
        (0, StoragePermission::ProvisionSelf),
        (1, StoragePermission::ProvisionOther),
        (2, StoragePermission::ConfigureMachineStorage),
        (3, StoragePermission::DestroyStorage),
    ] {
        let set = exact::decode::<PermissionSet>(&[1, number]).unwrap();
        assert_eq!(set.iter().collect::<Vec<_>>(), [permission]);
        assert!(exact::decode::<PermissionSet>(&[2, number, number]).is_err());
    }
}

#[test]
fn wire_duplicates_are_refused_while_local_union_is_idempotent() {
    use sesame_types::v1::{archive, exact};

    let single = PermissionSet::new([StoragePermission::DestroyStorage]);
    assert_eq!(single.union(&single), single);
    assert_eq!(exact::decode::<PermissionSet>(&[1, 3]).unwrap(), single);
    assert!(exact::decode::<PermissionSet>(&[3, 3, 0, 3]).is_err());
    assert!(
        archive::decode::<PermissionSet>(br#"["DestroyStorage","ProvisionSelf","DestroyStorage"]"#)
            .is_err()
    );
}

#[test]
fn inline_membership_preserves_wire_order_and_refuses_unknown_members() {
    use StoragePermission::{
        ConfigureMachineStorage, DestroyStorage, ProvisionOther, ProvisionSelf,
    };
    use sesame_types::v1::{archive, exact};

    assert_eq!(std::mem::size_of::<PermissionSet>(), 1);
    let full = exact::decode::<PermissionSet>(&[4, 3, 1, 2, 0]).unwrap();
    assert_eq!(
        full.iter().collect::<Vec<_>>(),
        [
            ProvisionSelf,
            ProvisionOther,
            ConfigureMachineStorage,
            DestroyStorage
        ]
    );
    assert_eq!(
        serde_json::to_vec(&full).unwrap(),
        br#"["ProvisionSelf","ProvisionOther","ConfigureMachineStorage","DestroyStorage"]"#
    );
    assert!(exact::decode::<PermissionSet>(&[1, 4]).is_err());
    assert!(exact::decode::<PermissionSet>(&[5, 0, 1, 2, 3, 0]).is_err());
    assert!(archive::decode::<PermissionSet>(br#"["Other"]"#).is_err());
    assert!(archive::decode::<PermissionSet>(b"15").is_err());
    let empty = exact::decode::<PermissionSet>(&[0]).unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.union(&full), full);
    assert!(full.contains_all(&empty));
}

#[test]
fn destroy_grant_does_not_authorize_configuration_or_other_account_provisioning() {
    let required = PermissionSet::new([
        StoragePermission::ProvisionOther,
        StoragePermission::ConfigureMachineStorage,
        StoragePermission::DestroyStorage,
    ]);
    let decoded: PermissionSet =
        sesame_types::v1::archive::decode(&serde_json::to_vec(&required).unwrap()).unwrap();
    assert_eq!(decoded, required);
    assert!(!PermissionSet::new([StoragePermission::DestroyStorage]).contains_all(&decoded));
    assert!(!decoded.contains(StoragePermission::ProvisionSelf));
}
