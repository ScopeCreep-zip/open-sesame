//! Cryptographic algorithm configuration types.
//!
//! String-based TOML representation with `to_typed()` conversion to
//! validated `sesame_types::v1::CryptoConfig` enum variants.

use serde::{Deserialize, Serialize};
use sesame_types::v1::{
    AuditHash, CryptoConfig, CryptoProfile, Error, HkdfAlgorithm, KdfAlgorithm, NoiseCipher,
    NoiseHash,
};

/// TOML-level cryptographic algorithm configuration.
///
/// String-based for human-readable config files. Use `to_typed()` to convert
/// to the validated `sesame_types::v1::CryptoConfig` with enum variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CryptoConfigToml {
    /// Key derivation function: "argon2id" or "pbkdf2-sha256".
    pub kdf: String,
    /// HKDF algorithm: "blake3" or "hkdf-sha256".
    pub hkdf: String,
    /// Noise cipher: "chacha-poly" or "aes-gcm".
    pub noise_cipher: String,
    /// Noise hash: "blake2s" or "sha256".
    pub noise_hash: String,
    /// Audit hash: "blake3" or "sha256".
    pub audit_hash: String,
    /// Minimum crypto profile accepted from peers: "leading-edge", "governance-compatible", "custom".
    pub minimum_peer_profile: String,
}

impl Default for CryptoConfigToml {
    fn default() -> Self {
        Self {
            kdf: KdfAlgorithm::default().name().into(),
            hkdf: HkdfAlgorithm::default().name().into(),
            noise_cipher: NoiseCipher::default().name().into(),
            noise_hash: NoiseHash::default().name().into(),
            audit_hash: AuditHash::default().name().into(),
            minimum_peer_profile: CryptoProfile::default().name().into(),
        }
    }
}

impl CryptoConfigToml {
    /// Convert to the validated typed representation.
    ///
    /// # Errors
    ///
    /// Returns an error if any algorithm name is unrecognized.
    pub fn to_typed(&self) -> sesame_types::v1::Result<CryptoConfig> {
        let unknown = |field: &str| Error::Config(format!("unknown crypto.{field}").into());
        Ok(CryptoConfig {
            kdf: KdfAlgorithm::named(&self.kdf).ok_or_else(|| unknown("kdf"))?,
            hkdf: HkdfAlgorithm::named(&self.hkdf).ok_or_else(|| unknown("hkdf"))?,
            noise_cipher: NoiseCipher::named(&self.noise_cipher)
                .ok_or_else(|| unknown("noise_cipher"))?,
            noise_hash: NoiseHash::named(&self.noise_hash).ok_or_else(|| unknown("noise_hash"))?,
            audit_hash: AuditHash::named(&self.audit_hash).ok_or_else(|| unknown("audit_hash"))?,
            minimum_peer_profile: CryptoProfile::named(&self.minimum_peer_profile)
                .ok_or_else(|| unknown("minimum_peer_profile"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_refuses_internal_variant_names_and_unknown_fields() {
        for (field, internal) in [
            ("kdf", "Argon2id"),
            ("hkdf", "Blake3"),
            ("noise_cipher", "ChaChaPoly"),
            ("noise_hash", "Blake2s"),
            ("audit_hash", "Sha256"),
            ("minimum_peer_profile", "LeadingEdge"),
        ] {
            let input = format!("{field} = '{internal}'");
            let parsed: CryptoConfigToml = toml::from_str(&input).unwrap();
            let error = parsed.to_typed().unwrap_err().to_string();
            assert!(error.contains(field));
            assert!(!error.contains(internal));
        }
        assert!(toml::from_str::<CryptoConfigToml>("unknown = true").is_err());
    }
}
