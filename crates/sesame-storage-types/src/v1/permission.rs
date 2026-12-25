//! Permission requirements are independent sets, never policy grants.
use serde::{Deserialize, Serialize};
use sesame_types::v1::exact::{Distinct, Members};

macro_rules! permissions {
    ($($permission:ident = $number:literal),+ $(,)?) => {
        /// Declaration order conveys no privilege ordering or implication.
        /// Wire variants:
        $(#[doc = concat!(stringify!($number), " `", stringify!($permission), "`.")])+
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum StoragePermission {
            $($permission = $number),+
        }

        // Serde uses the declaration index for positional formats.
        const _: () = {
            let numbers: &[usize] = &[$($number),+];
            let mut index = 0;
            while index < numbers.len() {
                assert!(numbers[index] == index && index < 8);
                index += 1;
            }
        };

        impl StoragePermission {
            const ALL: &[Self] = &[$(Self::$permission),+];

            const fn bit(self) -> u8 {
                match self {
                    $(Self::$permission => 1_u8 << $number),+
                }
            }
        }
    };
}

permissions! {
    ProvisionSelf = 0,
    ProvisionOther = 1,
    ConfigureMachineStorage = 2,
    DestroyStorage = 3,
}

/// Required permissions, not an authorization grant. Destructive permission
/// does not imply configuration or either provisioning permission.
/// The wire sequence admits distinct members in any order. Only the local
/// representation uses a mask; a raw integer cannot grant permissions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Distinct<PermissionSet>", into = "Distinct<PermissionSet>")]
pub struct PermissionSet(u8);

impl From<PermissionSet> for Distinct<PermissionSet> {
    fn from(set: PermissionSet) -> Self {
        Self(set)
    }
}

impl From<Distinct<Self>> for PermissionSet {
    fn from(set: Distinct<Self>) -> Self {
        set.0
    }
}

impl Members for PermissionSet {
    type Item = StoragePermission;

    fn members(&self) -> impl Iterator<Item = Self::Item> + '_ {
        self.iter()
    }

    fn insert(&mut self, permission: StoragePermission) -> bool {
        let previous = self.0;
        self.0 |= permission.bit();
        self.0 != previous
    }
}

impl PermissionSet {
    #[must_use]
    pub fn new(permissions: impl IntoIterator<Item = StoragePermission>) -> Self {
        let mut set = Self::default();
        for permission in permissions {
            set.insert(permission);
        }
        set
    }

    #[must_use]
    pub fn contains(&self, permission: StoragePermission) -> bool {
        self.0 & permission.bit() != 0
    }

    #[must_use]
    pub fn contains_all(&self, required: &Self) -> bool {
        self.0 & required.0 == required.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn iter(&self) -> impl Iterator<Item = StoragePermission> + '_ {
        StoragePermission::ALL
            .iter()
            .copied()
            .filter(|&permission| self.contains(permission))
    }
}
