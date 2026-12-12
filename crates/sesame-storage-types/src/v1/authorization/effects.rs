//! Portable classification of machine-storage effects.
//!
//! Classification describes required authority; it never establishes that a
//! requester possesses it. Admission and live policy evaluation belong to the
//! privileged helper.

use crate::v1::permission::{PermissionSet, StoragePermission};
use crate::v1::plan::{AuthorizationRequirement, StorageEffect};

/// Permissions required by machine-storage actions. Account-subtree actions
/// must instead classify their established scope.
#[must_use]
pub fn machine_permissions_for_effects(effects: &[StorageEffect]) -> PermissionSet {
    PermissionSet::new(effects.iter().filter_map(|effect| match effect {
        StorageEffect::DestroyStorage => Some(StoragePermission::DestroyStorage),
        StorageEffect::CreateStorage
        | StorageEffect::ConfigureMountPoint
        | StorageEffect::ConfigureBootAvailability
        | StorageEffect::InstallMountHelper
        | StorageEffect::Mount
        | StorageEffect::UnmountIncorrect
        | StorageEffect::RepairOwnership
        | StorageEffect::RepairPermissions
        | StorageEffect::EnableEncryption
        | StorageEffect::ConfigurePersistentMount
        | StorageEffect::RemoveObsoleteConfiguration => {
            Some(StoragePermission::ConfigureMachineStorage)
        }
        StorageEffect::VerifyEncryption | StorageEffect::PreserveStorage => None,
    }))
}

/// Classify one effect exhaustively.
#[must_use]
pub const fn requirement_for_effect(effect: StorageEffect) -> AuthorizationRequirement {
    match effect {
        StorageEffect::DestroyStorage => AuthorizationRequirement::Destructive,
        StorageEffect::CreateStorage
        | StorageEffect::ConfigureMountPoint
        | StorageEffect::ConfigureBootAvailability
        | StorageEffect::InstallMountHelper
        | StorageEffect::Mount
        | StorageEffect::UnmountIncorrect
        | StorageEffect::RepairOwnership
        | StorageEffect::RepairPermissions
        | StorageEffect::EnableEncryption
        | StorageEffect::ConfigurePersistentMount
        | StorageEffect::RemoveObsoleteConfiguration => AuthorizationRequirement::Administrative,
        StorageEffect::VerifyEncryption | StorageEffect::PreserveStorage => {
            AuthorizationRequirement::None
        }
    }
}

const fn rank(requirement: AuthorizationRequirement) -> u8 {
    match requirement {
        AuthorizationRequirement::None => 0,
        AuthorizationRequirement::Administrative => 1,
        AuthorizationRequirement::Destructive => 2,
    }
}

/// Strongest requirement among the effects; `None` for an empty plan.
#[must_use]
pub fn requirement_for_effects(effects: &[StorageEffect]) -> AuthorizationRequirement {
    effects
        .iter()
        .copied()
        .map(requirement_for_effect)
        .max_by_key(|requirement| rank(*requirement))
        .unwrap_or(AuthorizationRequirement::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every effect with its required class. `table_index` is an
    /// exhaustive match, so a new variant cannot be left out of the table.
    const CLASSIFICATION: [(StorageEffect, AuthorizationRequirement); 14] = [
        (
            StorageEffect::CreateStorage,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::ConfigureMountPoint,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::ConfigureBootAvailability,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::InstallMountHelper,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::Mount,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::UnmountIncorrect,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::RepairOwnership,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::RepairPermissions,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::EnableEncryption,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::VerifyEncryption,
            AuthorizationRequirement::None,
        ),
        (
            StorageEffect::ConfigurePersistentMount,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::RemoveObsoleteConfiguration,
            AuthorizationRequirement::Administrative,
        ),
        (
            StorageEffect::PreserveStorage,
            AuthorizationRequirement::None,
        ),
        (
            StorageEffect::DestroyStorage,
            AuthorizationRequirement::Destructive,
        ),
    ];

    const fn table_index(effect: StorageEffect) -> usize {
        match effect {
            StorageEffect::CreateStorage => 0,
            StorageEffect::ConfigureMountPoint => 1,
            StorageEffect::ConfigureBootAvailability => 2,
            StorageEffect::InstallMountHelper => 3,
            StorageEffect::Mount => 4,
            StorageEffect::UnmountIncorrect => 5,
            StorageEffect::RepairOwnership => 6,
            StorageEffect::RepairPermissions => 7,
            StorageEffect::EnableEncryption => 8,
            StorageEffect::VerifyEncryption => 9,
            StorageEffect::ConfigurePersistentMount => 10,
            StorageEffect::RemoveObsoleteConfiguration => 11,
            StorageEffect::PreserveStorage => 12,
            StorageEffect::DestroyStorage => 13,
        }
    }

    #[test]
    fn classification_table_covers_every_effect_once() {
        for (index, (effect, _)) in CLASSIFICATION.iter().enumerate() {
            assert_eq!(table_index(*effect), index, "{effect:?} out of order");
        }
    }

    #[test]
    fn every_effect_has_its_specified_class() {
        for (effect, expected) in CLASSIFICATION {
            assert_eq!(requirement_for_effect(effect), expected, "{effect:?}");
            assert_eq!(requirement_for_effects(&[effect]), expected, "{effect:?}");
        }
    }

    #[test]
    fn no_effects_require_nothing() {
        assert_eq!(requirement_for_effects(&[]), AuthorizationRequirement::None);
    }

    #[test]
    fn destructive_dominates_regardless_of_position() {
        for effects in [
            vec![StorageEffect::DestroyStorage, StorageEffect::CreateStorage],
            vec![StorageEffect::CreateStorage, StorageEffect::DestroyStorage],
            vec![
                StorageEffect::PreserveStorage,
                StorageEffect::Mount,
                StorageEffect::DestroyStorage,
            ],
        ] {
            assert_eq!(
                requirement_for_effects(&effects),
                AuthorizationRequirement::Destructive
            );
        }
    }

    #[test]
    fn administrative_dominates_none() {
        assert_eq!(
            requirement_for_effects(&[
                StorageEffect::VerifyEncryption,
                StorageEffect::Mount,
                StorageEffect::PreserveStorage,
            ]),
            AuthorizationRequirement::Administrative
        );
    }
}
