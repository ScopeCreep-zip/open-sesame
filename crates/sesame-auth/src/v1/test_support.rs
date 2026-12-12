//! Fixtures shared by the crate's tests.

use crate::v1::vault_meta::{VaultAlgorithms, VaultKeying};
use sesame_layout::v1::Layout;
use sesame_types::v1::{HkdfAlgorithm, KdfAlgorithm, TrustProfileName};

/// The profile named `name`.
pub(crate) fn profile(name: &str) -> TrustProfileName {
    TrustProfileName::try_from(name).unwrap()
}

/// The profile most tests operate on.
pub(crate) fn test_profile() -> TrustProfileName {
    profile("test-profile")
}

/// A layout under a fresh root custody accepts, which lives as long as the
/// returned guard.
pub(crate) fn layout() -> (sesame_platform_unix::v1::test_seams::CustodyRoot, Layout) {
    let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
    let layout = Layout::under(root.path());
    (root, layout)
}

/// Metadata of a vault whose only factor is the password, under the
/// policy `Any` and `crypto`'s algorithms.
pub(crate) fn password_vault(crypto: &sesame_types::v1::CryptoConfig) -> crate::v1::VaultMetadata {
    crate::v1::VaultMetadata::new(
        vec![(
            sesame_types::v1::AuthFactorId::Password,
            "master password".into(),
        )],
        sesame_types::v1::AuthCombineMode::Any,
        crypto,
    )
    .unwrap()
}

/// A keying of salt bytes `salt` under `kdf` and `hkdf`.
pub(crate) fn keying(salt: u8, kdf: KdfAlgorithm, hkdf: HkdfAlgorithm) -> VaultKeying {
    VaultKeying {
        salt: [salt; crate::v1::salt::SALT_LEN],
        algorithms: VaultAlgorithms { kdf, hkdf },
    }
}
