//! Permission requirements are independent sets, never policy grants.
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Declaration order conveys no privilege ordering or implication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StoragePermission {
    ProvisionSelf,
    ProvisionOther,
    ConfigureMachineStorage,
    DestroyStorage,
}

/// Required permissions, not an authorization grant. Destructive permission
/// does not imply configuration or either provisioning permission.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PermissionSet(BTreeSet<StoragePermission>);

impl PermissionSet {
    #[must_use]
    pub fn new(permissions: impl IntoIterator<Item = StoragePermission>) -> Self {
        Self(permissions.into_iter().collect())
    }

    #[must_use]
    pub fn contains(&self, permission: StoragePermission) -> bool {
        self.0.contains(&permission)
    }

    #[must_use]
    pub fn contains_all(&self, required: &Self) -> bool {
        required.0.is_subset(&self.0)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        Self(self.0.union(&other.0).copied().collect())
    }

    pub fn iter(&self) -> impl Iterator<Item = StoragePermission> + '_ {
        self.0.iter().copied()
    }
}
