//! Opaque correlation identifiers. Possession of an identifier is not authority.

use serde::{Deserialize, Serialize};

pub use super::operation::ActionId;
pub use super::plan::{OperationId, PlanId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("identifier must not be the nil UUID")]
pub struct NilIdentifier;

macro_rules! identifier {
    ($name:ident) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(try_from = "uuid::Uuid", into = "uuid::Uuid")]
        pub struct $name(uuid::Uuid);

        impl $name {
            /// Construct a non-nil identifier.
            ///
            /// # Errors
            /// Returns `NilIdentifier` if `value` is nil.
            pub fn new(value: uuid::Uuid) -> Result<Self, NilIdentifier> {
                Self::try_from(value)
            }

            #[must_use]
            pub const fn as_uuid(&self) -> &uuid::Uuid {
                &self.0
            }

            /// A random identifier from 16 bytes of entropy, which the
            /// caller draws from its entropy source. The version and
            /// variant bits are set (UUID version 4), so it is never nil.
            #[must_use]
            pub const fn from_random_bytes(bytes: [u8; 16]) -> Self {
                Self(uuid::Builder::from_random_bytes(bytes).into_uuid())
            }
        }

        impl TryFrom<uuid::Uuid> for $name {
            type Error = NilIdentifier;

            fn try_from(value: uuid::Uuid) -> Result<Self, Self::Error> {
                if value.is_nil() {
                    Err(NilIdentifier)
                } else {
                    Ok(Self(value))
                }
            }
        }

        impl From<$name> for uuid::Uuid {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(formatter)
            }
        }
    };
}

identifier!(IdempotencyKey);
identifier!(SessionId);
identifier!(LeaseId);
identifier!(ActivationAttemptId);
identifier!(BootId);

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
