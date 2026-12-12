//! Action-produced and already-observed resource references.
use serde::{Deserialize, Serialize};

use super::identity::{FilesystemHandle, ResourceUuid, StorageIdentity};
use super::ids::{ActionId, OperationId};

/// A dependency on a persisted producer or an observed existing resource.
/// Resolving a producer is a durable publication obligation of the helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ResourceRef<I = StorageIdentity> {
    CreatedBy { action_id: ActionId },
    Bound { identity: I },
}

/// Parent evidence can identify an APFS container before any child volume
/// exists. It must not require a fabricated child UUID to describe creation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum CreationParent {
    ApfsContainer {
        container_uuid: ResourceUuid,
    },
    FilesystemDirectory {
        handle: FilesystemHandle,
    },
    Backing {
        identity: super::identity::BackingIdentity,
    },
}

/// Helper-chosen discovery marker persisted before creation. A marker is only
/// a search discriminator: matching it never establishes ownership or permits
/// adopting or deleting a candidate without native identity validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CreationMarker([u8; 32]);

impl CreationMarker {
    #[must_use]
    pub const fn from_entropy(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Binds discovery to the persisted action and its independently validated
/// parent. The backend chooses a supported native encoding for the marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreationDiscriminator {
    pub operation_id: OperationId,
    pub action_id: ActionId,
    pub parent: CreationParent,
    pub marker: CreationMarker,
}

/// Discovery before identity publication preserves ambiguity explicitly.
/// `UniqueCandidate` is an observation, not a validated mutation binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum CreationDiscovery {
    Absent,
    UniqueCandidate { identity: StorageIdentity },
    Ambiguous { candidates: Vec<StorageIdentity> },
    Inaccessible { detail: String },
    Unknown { detail: String },
}

impl CreationDiscovery {
    /// Classify a complete listing by distinct native identity. Repeated rows
    /// for the same object do not imply multiple independently owned objects.
    /// Incomplete or inaccessible listings must use `Unknown` or `Inaccessible`.
    #[must_use]
    pub fn from_candidates(candidates: impl IntoIterator<Item = StorageIdentity>) -> Self {
        let mut distinct = Vec::new();
        for candidate in candidates {
            if !distinct.contains(&candidate) {
                distinct.push(candidate);
            }
        }
        match distinct.len() {
            0 => Self::Absent,
            1 => Self::UniqueCandidate {
                identity: distinct.remove(0),
            },
            _ => Self::Ambiguous {
                candidates: distinct,
            },
        }
    }
}
