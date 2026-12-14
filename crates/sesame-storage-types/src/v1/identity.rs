//! Resource observations with their validation context, never mutation grants.

use serde::{Deserialize, Serialize};

use super::ids::BootId;

/// Non-placeholder native resource UUID. This validates representation, not
/// continuity of the backing object or authority to mutate it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "uuid::Uuid", into = "uuid::Uuid")]
pub struct ResourceUuid(uuid::Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("resource identity cannot be the nil UUID")]
pub struct NilResourceUuid;

impl ResourceUuid {
    /// Construct a non-placeholder resource identifier.
    ///
    /// # Errors
    /// Returns `NilResourceUuid` if `value` is nil.
    pub fn new(value: uuid::Uuid) -> Result<Self, NilResourceUuid> {
        Self::try_from(value)
    }

    #[must_use]
    pub const fn as_uuid(&self) -> &uuid::Uuid {
        &self.0
    }
}

impl TryFrom<uuid::Uuid> for ResourceUuid {
    type Error = NilResourceUuid;

    fn try_from(value: uuid::Uuid) -> Result<Self, Self::Error> {
        if value.is_nil() {
            Err(NilResourceUuid)
        } else {
            Ok(Self(value))
        }
    }
}

impl From<ResourceUuid> for uuid::Uuid {
    fn from(value: ResourceUuid) -> Self {
        value.0
    }
}

/// Native filesystem handle, meaningful only on the recorded filesystem and
/// with the platform's supported handle-reopen contract. Not a pathname.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "FilesystemHandleRepresentation")]
pub struct FilesystemHandle {
    pub filesystem_uuid: ResourceUuid,
    pub handle_type: i32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdentityRepresentationError {
    #[error("native filesystem handle is empty")]
    EmptyHandle,
    #[error("backing size must be non-zero")]
    EmptyBacking,
    #[error("persistent device identifier is empty or contains control characters")]
    InvalidDeviceIdentifier,
}

impl FilesystemHandle {
    /// Check that native handle bytes are present.
    ///
    /// # Errors
    /// Returns `EmptyHandle` when the handle has no bytes.
    pub fn validate(&self) -> Result<(), IdentityRepresentationError> {
        if self.bytes.is_empty() {
            return Err(IdentityRepresentationError::EmptyHandle);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FilesystemHandleRepresentation {
    filesystem_uuid: ResourceUuid,
    handle_type: i32,
    bytes: Vec<u8>,
}

impl TryFrom<FilesystemHandleRepresentation> for FilesystemHandle {
    type Error = IdentityRepresentationError;

    fn try_from(value: FilesystemHandleRepresentation) -> Result<Self, Self::Error> {
        let handle = Self {
            filesystem_uuid: value.filesystem_uuid,
            handle_type: value.handle_type,
            bytes: value.bytes,
        };
        handle.validate()?;
        Ok(handle)
    }
}

/// Evidence identifying backing. Matching these fields still requires native
/// validation of instance continuity and mapping stability at mutation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "BackingIdentityRepresentation")]
pub enum BackingIdentity {
    Image {
        handle: FilesystemHandle,
        size_bytes: u64,
    },
    Device {
        persistent_id: String,
        size_bytes: u64,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
enum BackingIdentityRepresentation {
    Image {
        handle: FilesystemHandle,
        size_bytes: u64,
    },
    Device {
        persistent_id: String,
        size_bytes: u64,
    },
}

impl TryFrom<BackingIdentityRepresentation> for BackingIdentity {
    type Error = IdentityRepresentationError;

    fn try_from(value: BackingIdentityRepresentation) -> Result<Self, Self::Error> {
        let identity = match value {
            BackingIdentityRepresentation::Image { handle, size_bytes } => {
                Self::Image { handle, size_bytes }
            }
            BackingIdentityRepresentation::Device {
                persistent_id,
                size_bytes,
            } => Self::Device {
                persistent_id,
                size_bytes,
            },
        };
        identity.validate()?;
        Ok(identity)
    }
}

impl BackingIdentity {
    /// Check the representation of backing identity and size.
    ///
    /// # Errors
    /// Rejects an empty image handle, a blank/control-containing device
    /// identifier, or zero backing size.
    pub fn validate(&self) -> Result<(), IdentityRepresentationError> {
        let size = match self {
            Self::Image { handle, size_bytes } => {
                handle.validate()?;
                *size_bytes
            }
            Self::Device {
                persistent_id,
                size_bytes,
            } => {
                if persistent_id.trim().is_empty() || persistent_id.chars().any(char::is_control) {
                    return Err(IdentityRepresentationError::InvalidDeviceIdentifier);
                }
                *size_bytes
            }
        };
        if size == 0 {
            return Err(IdentityRepresentationError::EmptyBacking);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageIdentity {
    Apfs {
        container_uuid: ResourceUuid,
        volume_uuid: ResourceUuid,
    },
    LinuxDedicated {
        backing: BackingIdentity,
        luks_uuid: Option<ResourceUuid>,
        filesystem_uuid: ResourceUuid,
    },
    Directory {
        handle: FilesystemHandle,
    },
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

/// Identity of an observed mount instance, not a filesystem across reboots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountInstance {
    pub boot_id: BootId,
    pub unique_id: u64,
}

/// Process instance evidence. A numeric PID alone is not process identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessInstance {
    pub boot_id: BootId,
    pub pid: u32,
    pub start_time: u64,
}

/// Platform-specific workload observation. Darwin tracking does not acquire
/// Linux cgroup membership guarantees merely by sharing this representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkloadScope {
    LinuxCgroup {
        boot_id: BootId,
        handle_type: i32,
        handle: Vec<u8>,
    },
    DarwinTracked {
        root: ProcessInstance,
    },
}
