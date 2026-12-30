//! Permission requirements are independent sets, never policy grants.
use dcbor::deranged::RangedU8;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

macro_rules! permissions {
    ($($permission:ident = $number:literal),+ $(,)?) => {
        /// Declaration order conveys no privilege ordering or implication.
        /// Bits of a [`PermissionSet`]:
        $(#[doc = concat!(stringify!($number), " `", stringify!($permission), "`.")])+
        #[repr(u8)]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum StoragePermission {
            $($permission = $number),+
        }

        impl StoragePermission {
            const ALL: &[Self] = &[$(Self::$permission),+];

            const fn bit(self) -> u8 {
                match self {
                    $(Self::$permission => 1_u8 << $number),+
                }
            }
        }

        /// Every permission's bit.
        const EVERY: u8 = {
            let numbers: &[usize] = &[$($number),+];
            let mut index = 0;
            while index < numbers.len() {
                assert!(numbers[index] == index && index < 8, "bits are dense");
                index += 1;
            }
            $(StoragePermission::$permission.bit())|+
        };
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
/// Its wire form is the integer of its members' bits, so a set has one
/// encoding, and a bit no permission names is refused.
#[derive(Debug, Clone, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct PermissionSet(RangedU8<0, EVERY>);

impl Default for PermissionSet {
    fn default() -> Self {
        Self(RangedU8::MIN)
    }
}

impl PermissionSet {
    #[must_use]
    pub fn new(permissions: impl IntoIterator<Item = StoragePermission>) -> Self {
        Self::of(
            permissions
                .into_iter()
                .fold(0, |bits, permission| bits | permission.bit()),
        )
    }

    /// The set of `bits`, each a permission's.
    fn of(bits: u8) -> Self {
        Self(RangedU8::new(bits).expect("every bit is a permission's"))
    }

    #[must_use]
    pub fn contains(&self, permission: StoragePermission) -> bool {
        self.0.get() & permission.bit() != 0
    }

    #[must_use]
    pub fn contains_all(&self, required: &Self) -> bool {
        self.0.get() & required.0.get() == required.0.get()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.get() == 0
    }

    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        Self::of(self.0.get() | other.0.get())
    }

    pub fn iter(&self) -> impl Iterator<Item = StoragePermission> + '_ {
        StoragePermission::ALL
            .iter()
            .copied()
            .filter(|&permission| self.contains(permission))
    }
}
