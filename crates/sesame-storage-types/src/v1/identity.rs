//! Resource observations with their validation context, never mutation grants.

use serde::{Deserialize, Serialize};
use sesame_types::v1::exact::IdentifierBytes;
use sesame_types::v1::exact::identifier::device;
use std::num::NonZeroU64;

use super::ids::BootId;

sesame_types::v1_uuid_identifier!(
    /// A native resource observation. No generator can establish continuity.
    ResourceUuid, reject(NilResourceUuid), observed, opaque
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("resource identity cannot be the nil UUID")]
pub struct NilResourceUuid;

/// Native filesystem handle, meaningful only on the recorded filesystem and
/// with the platform's supported handle-reopen contract. Not a pathname.
/// Wire keys: 0 `filesystem_uuid`, 1 `handle_type`, 2 opaque `bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemHandle {
    pub filesystem_uuid: ResourceUuid,
    pub handle_type: i32,
    pub bytes: IdentifierBytes<128>,
}

impl TryFrom<&Self> for FilesystemHandle {
    type Error = std::collections::TryReserveError;

    fn try_from(handle: &Self) -> Result<Self, Self::Error> {
        Ok(Self {
            bytes: IdentifierBytes::try_from(&handle.bytes)?,
            ..*handle
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid persistent device identifier")]
pub struct InvalidDeviceIdentifier;

/// Native lookup bytes. Spaces and Unicode spelling participate in identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeviceIdentifier(#[serde(with = "device")] String);

impl DeviceIdentifier {
    /// # Errors
    /// Refuses blank names, controls, path traversal and names exceeding Linux `NAME_MAX`.
    pub fn new<'a>(
        value: impl Into<std::borrow::Cow<'a, str>>,
    ) -> Result<Self, InvalidDeviceIdentifier> {
        let value = value.into();
        device::admit(&value).map_err(|_| InvalidDeviceIdentifier)?;
        Ok(Self(value.into_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&Self> for DeviceIdentifier {
    type Error = std::collections::TryReserveError;

    fn try_from(id: &Self) -> Result<Self, Self::Error> {
        sesame_types::v1::own_text(id.as_str()).map(Self)
    }
}

/// Evidence identifying backing. Matching these fields still requires native
/// validation of instance continuity and mapping stability at mutation time.
/// Wire variants: 0 `Image` (0 `handle`, 1 `size_bytes`),
/// 1 `Device` (0 `persistent_id`, 1 `size_bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum BackingIdentity {
    Image {
        handle: FilesystemHandle,
        size_bytes: NonZeroU64,
    } = 0,
    Device {
        persistent_id: DeviceIdentifier,
        size_bytes: NonZeroU64,
    } = 1,
}

impl TryFrom<&Self> for BackingIdentity {
    type Error = std::collections::TryReserveError;

    fn try_from(backing: &Self) -> Result<Self, Self::Error> {
        Ok(match backing {
            Self::Image { handle, size_bytes } => Self::Image {
                handle: FilesystemHandle::try_from(handle)?,
                size_bytes: *size_bytes,
            },
            Self::Device {
                persistent_id,
                size_bytes,
            } => Self::Device {
                persistent_id: DeviceIdentifier::try_from(persistent_id)?,
                size_bytes: *size_bytes,
            },
        })
    }
}

/// Wire variants: 0 `Apfs` (0 `container_uuid`, 1 `volume_uuid`),
/// 1 `LinuxDedicated` (0 `backing`, 1 `luks_uuid`, 2 `filesystem_uuid`),
/// 2 `Directory` (0 `handle`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum StorageIdentity {
    Apfs {
        container_uuid: ResourceUuid,
        volume_uuid: ResourceUuid,
    } = 0,
    LinuxDedicated {
        backing: BackingIdentity,
        luks_uuid: Option<ResourceUuid>,
        filesystem_uuid: ResourceUuid,
    } = 1,
    Directory {
        handle: FilesystemHandle,
    } = 2,
}

impl sesame_types::v1::exact::Payload for StorageIdentity {
    type Storage = Vec<u8>;
}

impl TryFrom<&Self> for StorageIdentity {
    type Error = std::collections::TryReserveError;

    fn try_from(identity: &Self) -> Result<Self, Self::Error> {
        Ok(match identity {
            Self::Apfs {
                container_uuid,
                volume_uuid,
            } => Self::Apfs {
                container_uuid: *container_uuid,
                volume_uuid: *volume_uuid,
            },
            Self::LinuxDedicated {
                backing,
                luks_uuid,
                filesystem_uuid,
            } => Self::LinuxDedicated {
                backing: BackingIdentity::try_from(backing)?,
                luks_uuid: *luks_uuid,
                filesystem_uuid: *filesystem_uuid,
            },
            Self::Directory { handle } => Self::Directory {
                handle: FilesystemHandle::try_from(handle)?,
            },
        })
    }
}

impl StorageIdentity {
    /// Validate an observed APFS container and volume UUID pair.
    ///
    /// # Errors
    /// Rejects placeholder UUIDs in either component.
    pub fn apfs(
        container_uuid: uuid::Uuid,
        volume_uuid: uuid::Uuid,
    ) -> Result<Self, NilResourceUuid> {
        Ok(Self::Apfs {
            container_uuid: ResourceUuid::new(container_uuid)?,
            volume_uuid: ResourceUuid::new(volume_uuid)?,
        })
    }
}

/// Process instance evidence. A numeric PID alone is not process identity.
/// Wire keys: 0 `boot_id`, 1 `pid`, 2 `start_time`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessInstance {
    pub boot_id: BootId,
    pub pid: u32,
    pub start_time: u64,
}

/// Platform-specific workload observation. Darwin tracking does not acquire
/// Linux cgroup membership guarantees merely by sharing this representation.
/// Wire variants: 0 `LinuxCgroup` (0 `boot_id`, 1 `handle_type`, 2 opaque `handle`),
/// 1 `DarwinTracked` (0 `root`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(deny_unknown_fields)]
pub enum WorkloadScope {
    LinuxCgroup {
        boot_id: BootId,
        handle_type: i32,
        /// Retain evidence up to the lease frame ceiling. The kernel's
        /// narrower reopen bound decides whether observation can resume.
        handle: IdentifierBytes<
            { <super::session::LeaseRecord as sesame_types::v1::exact::driver::Contract>::BYTES },
        >,
    } = 0,
    DarwinTracked {
        root: ProcessInstance,
    } = 1,
}

impl TryFrom<&Self> for WorkloadScope {
    type Error = std::collections::TryReserveError;

    fn try_from(scope: &Self) -> Result<Self, Self::Error> {
        Ok(match scope {
            Self::LinuxCgroup {
                boot_id,
                handle_type,
                handle,
            } => Self::LinuxCgroup {
                boot_id: *boot_id,
                handle_type: *handle_type,
                handle: IdentifierBytes::try_from(handle)?,
            },
            Self::DarwinTracked { root } => Self::DarwinTracked { root: *root },
        })
    }
}

impl WorkloadScope {
    #[must_use]
    pub const fn boot(&self) -> BootId {
        match self {
            Self::LinuxCgroup { boot_id, .. } => *boot_id,
            Self::DarwinTracked { root } => root.boot_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_identity_has_independent_native_storage() {
        fn allocation(identity: &StorageIdentity) -> Option<*const u8> {
            match identity {
                StorageIdentity::Apfs { .. } => None,
                StorageIdentity::Directory { handle }
                | StorageIdentity::LinuxDedicated {
                    backing: BackingIdentity::Image { handle, .. },
                    ..
                } => Some(handle.bytes.as_ref().as_ptr()),
                StorageIdentity::LinuxDedicated {
                    backing: BackingIdentity::Device { persistent_id, .. },
                    ..
                } => Some(persistent_id.as_str().as_ptr()),
            }
        }
        let id = ResourceUuid::new(uuid::Uuid::from_u128(1)).unwrap();
        let handle = || FilesystemHandle {
            filesystem_uuid: id,
            handle_type: 2,
            bytes: vec![1, 2, 3].try_into().unwrap(),
        };
        let linux = |backing| StorageIdentity::LinuxDedicated {
            backing,
            luks_uuid: Some(id),
            filesystem_uuid: id,
        };
        for source in [
            StorageIdentity::Apfs {
                container_uuid: id,
                volume_uuid: id,
            },
            StorageIdentity::Directory { handle: handle() },
            linux(BackingIdentity::Image {
                handle: handle(),
                size_bytes: NonZeroU64::MIN,
            }),
            linux(BackingIdentity::Device {
                persistent_id: DeviceIdentifier::new("device").unwrap(),
                size_bytes: NonZeroU64::new(2).unwrap(),
            }),
        ] {
            let retained = StorageIdentity::try_from(&source).unwrap();
            assert_eq!(source, retained);
            if let Some(address) = allocation(&source) {
                assert_ne!(allocation(&retained).unwrap(), address);
            }
        }
    }
}
