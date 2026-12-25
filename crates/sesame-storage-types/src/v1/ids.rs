//! Opaque correlation identifiers. Possession of an identifier is not authority.

use serde::{Deserialize, Serialize};

pub use super::operation::ActionId;
pub use super::plan::{OperationId, PlanId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("identifier must not be the nil UUID")]
pub struct NilIdentifier;

use sesame_types::v1_uuid_identifier;

v1_uuid_identifier!(IdempotencyKey, reject(NilIdentifier), random_v4, bare);
v1_uuid_identifier!(SessionId, reject(NilIdentifier), random_v4, bare);
v1_uuid_identifier!(LeaseId, reject(NilIdentifier), random_v4, bare);
v1_uuid_identifier!(BootId, reject(NilIdentifier), random_v4, bare);

/// A lease is named by the key it was issued under: one issuance per key
/// (the caller's name for what it creates, CSI `CreateVolume`).
impl From<IdempotencyKey> for LeaseId {
    fn from(key: IdempotencyKey) -> Self {
        Self(key.0)
    }
}

/// Monotonic generation within one explicitly identified owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Generation(u64);

#[cfg(test)]
const _: fn(u64) -> Generation = Generation;
#[cfg(test)]
const _: fn(uuid::Uuid) -> LeaseId = LeaseId;
#[cfg(test)]
const _: fn(uuid::Uuid) -> IdempotencyKey = IdempotencyKey;

impl Generation {
    pub const INITIAL: Self = Self(0);

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }

    /// Exhaustion must stop issuance, never wrap back to an older generation.
    ///
    /// # Errors
    /// Returns `GenerationExhausted` at `u64::MAX`.
    pub fn successor(self) -> Result<Self, GenerationExhausted> {
        self.0.checked_add(1).map(Self).ok_or(GenerationExhausted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("generation exhausted")]
pub struct GenerationExhausted;
