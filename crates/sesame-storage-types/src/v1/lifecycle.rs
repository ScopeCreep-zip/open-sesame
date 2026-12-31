//! Intent and scoped permission requirements, independent of policy grants.

pub use super::permission::{PermissionSet, StoragePermission};
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

pub use super::resource::ResourceRef;
pub use super::scope::EffectScope;

/// The requested lifecycle result. Destruction is not media sanitization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
#[repr(u8)]
pub enum RequestedOutcome {
    /// Ensure the requested storage and integration exist.
    #[cbor(n = 0)]
    Present,
    /// Remove management while retaining data, identity, and unlock recovery.
    #[cbor(n = 1)]
    DetachedPreserveData,
    /// Remove the identified storage and its data.
    #[cbor(n = 2)]
    Destroyed,
    /// Destroy the identified storage and provision its replacement.
    #[cbor(n = 3)]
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
        use sesame_types::v1::exact::test_seams::{complete, refuses};
        // `[0, {0: "create-volume"}]`, then a producer that is no action's
        // name, an identity under the producer's number, and neither.
        complete(
            b"\x82\x00\xa1\x00\x6dcreate-volume",
            |reference: &ResourceRef<String>| {
                assert!(matches!(reference, ResourceRef::CreatedBy { .. }));
            },
        );
        for refused in [
            &b"\x82\x00\xa1\x00\x6a../foreign"[..],
            b"\x82\x00\xa1\x00\x60",
            b"\x82\x00\xa0",
            b"\x00",
        ] {
            refuses::<ResourceRef<String>>(refused);
        }
    }

    #[test]
    fn a_requested_outcome_is_its_number() {
        sesame_types::v1::exact::test_seams::wire_cases(&[
            (&[0x00][..], RequestedOutcome::Present),
            (&[0x01], RequestedOutcome::DetachedPreserveData),
            (&[0x02], RequestedOutcome::Destroyed),
            (&[0x03], RequestedOutcome::Replaced),
        ]);
    }
}
