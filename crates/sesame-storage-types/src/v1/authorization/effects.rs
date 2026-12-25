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
    // Reuse the authorization classification for each effect before taking
    // the union of permissions. Plan rank only selects the strongest class.
    PermissionSet::new(
        effects
            .iter()
            .filter_map(|&effect| match requirement_for_effect(effect) {
                AuthorizationRequirement::None => None,
                AuthorizationRequirement::Administrative => {
                    Some(StoragePermission::ConfigureMachineStorage)
                }
                AuthorizationRequirement::Destructive => Some(StoragePermission::DestroyStorage),
            }),
    )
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
#[macro_use]
mod classifications;

#[cfg(test)]
mod tests {
    use super::*;

    classifications! {
        CreateStorage => Administrative,
        ConfigureMountPoint => Administrative,
        ConfigureBootAvailability => Administrative,
        InstallMountHelper => Administrative,
        Mount => Administrative,
        UnmountIncorrect => Administrative,
        RepairOwnership => Administrative,
        RepairPermissions => Administrative,
        EnableEncryption => Administrative,
        VerifyEncryption => None,
        ConfigurePersistentMount => Administrative,
        RemoveObsoleteConfiguration => Administrative,
        PreserveStorage => None,
        DestroyStorage => Destructive,
    }

    #[test]
    fn every_effect_has_its_specified_class() {
        for &effect in EFFECTS {
            let expected = expected_class(effect);
            assert_eq!(requirement_for_effect(effect), expected, "{effect:?}");
            assert_eq!(requirement_for_effects(&[effect]), expected, "{effect:?}");
            let permissions = match expected {
                AuthorizationRequirement::None => PermissionSet::default(),
                AuthorizationRequirement::Administrative => {
                    PermissionSet::new([StoragePermission::ConfigureMachineStorage])
                }
                AuthorizationRequirement::Destructive => {
                    PermissionSet::new([StoragePermission::DestroyStorage])
                }
            };
            assert_eq!(
                machine_permissions_for_effects(&[effect]),
                permissions,
                "{effect:?}"
            );
        }
    }

    #[test]
    fn no_effects_require_nothing() {
        assert_eq!(requirement_for_effects(&[]), AuthorizationRequirement::None);
        assert_eq!(
            machine_permissions_for_effects(&[]),
            PermissionSet::default()
        );
    }

    #[test]
    fn machine_permissions_preserve_each_independent_requirement() {
        use StorageEffect::{DestroyStorage, Mount, PreserveStorage, VerifyEncryption};
        use StoragePermission::ConfigureMachineStorage;
        let destroy = StoragePermission::DestroyStorage;
        assert_eq!(
            machine_permissions_for_effects(&[VerifyEncryption, PreserveStorage]),
            PermissionSet::default()
        );
        for effects in [
            [Mount, DestroyStorage, Mount],
            [DestroyStorage, Mount, DestroyStorage],
        ] {
            assert_eq!(
                machine_permissions_for_effects(&effects),
                PermissionSet::new([ConfigureMachineStorage, destroy])
            );
        }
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
