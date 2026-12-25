//! Fixed-width content bindings. Digests are not authentication credentials.

use serde::{Deserialize, Serialize};

/// A 256-bit content digest. The owner defines canonical encoding and hashing;
/// the representation enforces the width but does not claim collision-free
/// identity, freshness, custody, or rollback resistance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Digest(
    #[serde(deserialize_with = "sesame_types::v1::exact::fixed::tuple")] pub [u8; 32],
);

pub use Digest as ContentDigest;

impl Digest {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}
