//! Intent and scoped permission requirements, independent of policy grants.

pub use super::permission::{PermissionSet, StoragePermission};
use serde::{Deserialize, Serialize};

pub use super::resource::ResourceRef;
pub use super::scope::EffectScope;

/// The requested lifecycle result. Destruction is not media sanitization.
/// Wire variants: 0 `Present`, 1 `DetachedPreserveData`, 2 `Destroyed`, 3 `Replaced`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum RequestedOutcome {
    /// Ensure the requested storage and integration exist.
    Present = 0,
    /// Remove management while retaining data, identity, and unlock recovery.
    DetachedPreserveData = 1,
    /// Remove the identified storage and its data.
    Destroyed = 2,
    /// Destroy the identified storage and provision its replacement.
    Replaced = 3,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destructive_permission_does_not_satisfy_other_requirements() {
        let granted = PermissionSet::new([StoragePermission::DestroyStorage]);
        let required = PermissionSet::new([
            StoragePermission::DestroyStorage,
            StoragePermission::ConfigureMachineStorage,
        ]);
        assert!(!granted.contains_all(&required));
        assert!(required.contains_all(&granted));
    }

    #[test]
    fn unresolved_resource_carries_a_validated_producer_not_a_dummy_identity() {
        let reference: ResourceRef<String> =
            sesame_types::v1::archive::decode(br#"{"CreatedBy":{"action_id":"create-volume"}}"#)
                .unwrap();
        assert!(matches!(reference, ResourceRef::CreatedBy { .. }));
        let invalid = sesame_types::v1::archive::decode::<ResourceRef<String>>(
            br#"{"CreatedBy":{"action_id":"../foreign"}}"#,
        );
        assert!(invalid.is_err());
    }
}
