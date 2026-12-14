//! Intent and scoped permission requirements, independent of policy grants.

pub use super::permission::{PermissionSet, StoragePermission};
use serde::{Deserialize, Serialize};

pub use super::resource::ResourceRef;
pub use super::scope::EffectScope;

/// The requested lifecycle result. Destruction is not media sanitization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestedOutcome {
    /// Ensure the requested storage and integration exist.
    Present,
    /// Remove management while retaining data, identity, and unlock recovery.
    DetachedPreserveData,
    /// Remove the identified storage and its data.
    Destroyed,
    /// Destroy the identified storage and provision its replacement.
    Replaced,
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
            serde_json::from_str(r#"{"CreatedBy":{"action_id":"create-volume"}}"#).unwrap();
        assert!(matches!(reference, ResourceRef::CreatedBy { .. }));
        let invalid = serde_json::from_str::<ResourceRef<String>>(
            r#"{"CreatedBy":{"action_id":"../foreign"}}"#,
        );
        assert!(invalid.is_err());
    }
}
