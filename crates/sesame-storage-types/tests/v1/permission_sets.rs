use sesame_storage_types::v1::{PermissionSet, StoragePermission};

#[test]
fn destroy_grant_does_not_authorize_configuration_or_other_account_provisioning() {
    let required = PermissionSet::new([
        StoragePermission::ProvisionOther,
        StoragePermission::ConfigureMachineStorage,
        StoragePermission::DestroyStorage,
    ]);
    let decoded: PermissionSet =
        serde_json::from_str(&serde_json::to_string(&required).unwrap()).unwrap();
    assert_eq!(decoded, required);
    assert!(!PermissionSet::new([StoragePermission::DestroyStorage]).contains_all(&decoded));
    assert!(!decoded.contains(StoragePermission::ProvisionSelf));
}
