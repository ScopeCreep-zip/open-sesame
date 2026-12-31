use StoragePermission::{ConfigureMachineStorage, DestroyStorage, ProvisionOther, ProvisionSelf};
use dcbor::bounded::{Ceilings, governance::Governor};
use sesame_storage_types::v1::{PermissionSet, StoragePermission};

#[test]
fn each_wire_bit_selects_only_its_declared_permission() {
    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut scope = governor.serialization(Ceilings::UNLIMITED);
    for (bits, members) in [
        (0, &[][..]),
        (1, &[ProvisionSelf]),
        (2, &[ProvisionOther]),
        (4, &[ConfigureMachineStorage]),
        (8, &[DestroyStorage]),
        (
            15,
            &[
                ProvisionSelf,
                ProvisionOther,
                ConfigureMachineStorage,
                DestroyStorage,
            ],
        ),
    ] {
        let decoded = scope.decode::<PermissionSet>(&[bits]).unwrap();
        assert_eq!(decoded.value().iter().collect::<Vec<_>>(), members);
        assert_eq!(decoded.value().is_empty(), bits == 0);
        // The order and repetition of the members given leave one encoding.
        let built = PermissionSet::new(members.iter().rev().chain(members).copied());
        assert_eq!(scope.encode(&built).unwrap().as_ref(), [bits]);
    }
    assert_eq!(std::mem::size_of::<PermissionSet>(), 1);
}

#[test]
fn a_set_naming_no_permission_is_refused() {
    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut scope = governor.serialization(Ceilings::UNLIMITED);
    // One bit past the last permission, every bit of a byte, a negative
    // integer, a list of members and a text.
    for invalid in [
        &b"\x10"[..],
        b"\x18\xff",
        b"\x20",
        b"\x81\x03",
        b"\x65Other",
    ] {
        assert!(scope.decode::<PermissionSet>(invalid).is_err());
    }
}

#[test]
fn destroy_grant_does_not_authorize_configuration_or_other_account_provisioning() {
    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut scope = governor.serialization(Ceilings::UNLIMITED);
    let required = PermissionSet::new([ProvisionOther, ConfigureMachineStorage, DestroyStorage]);
    let decoded = scope.decode::<PermissionSet>(b"\x0e").unwrap();
    assert_eq!(decoded.value(), &required);
    let granted = PermissionSet::new([DestroyStorage]);
    assert!(!granted.contains_all(&required));
    assert!(!required.contains(ProvisionSelf));
    assert_eq!(granted.union(&granted), granted);
    assert_eq!(granted.union(&required), required);
    assert!(required.contains_all(&PermissionSet::default()));
}
