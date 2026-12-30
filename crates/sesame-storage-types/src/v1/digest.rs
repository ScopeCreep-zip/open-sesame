//! Fixed-width content bindings. Digests are not authentication credentials.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone, FixedBytes};

/// A 256-bit content digest. The owner defines canonical encoding and hashing;
/// the representation enforces the width but does not claim collision-free
/// identity, freshness, custody, or rollback resistance.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
pub struct Digest(FixedBytes<32>);

pub use Digest as ContentDigest;

impl Digest {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(FixedBytes::new(bytes))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_array()
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.as_bytes() {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}
