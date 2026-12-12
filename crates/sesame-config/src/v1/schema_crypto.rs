//! Cryptographic algorithm configuration types.
//!
//! String-based TOML representation with `to_typed()` conversion to
//! validated `sesame_types::v1::CryptoConfig` enum variants.

use serde::{Deserialize, Serialize};

/// TOML-level cryptographic algorithm configuration.
///
/// String-based for human-readable config files. Use `to_typed()` to convert
/// to the validated `sesame_types::v1::CryptoConfig` with enum variants.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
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
            kdf: "argon2id".into(),
            hkdf: "blake3".into(),
            noise_cipher: "chacha-poly".into(),
            noise_hash: "blake2s".into(),
            audit_hash: "blake3".into(),
            minimum_peer_profile: "leading-edge".into(),
        }
    }
}

impl CryptoConfigToml {
    /// Convert to the validated typed representation.
    ///
    /// # Errors
    ///
    /// Returns an error if any algorithm name is unrecognized.
    pub fn to_typed(&self) -> sesame_types::v1::Result<sesame_types::v1::CryptoConfig> {
        let kdf = match self.kdf.as_str() {
            "argon2id" => sesame_types::v1::KdfAlgorithm::Argon2id,
            "pbkdf2-sha256" => sesame_types::v1::KdfAlgorithm::Pbkdf2Sha256,
            other => {
                return Err(sesame_types::v1::Error::Config(format!(
                    "unknown kdf: {other}"
                )));
            }
        };
        let hkdf = match self.hkdf.as_str() {
            "blake3" => sesame_types::v1::HkdfAlgorithm::Blake3,
            "hkdf-sha256" => sesame_types::v1::HkdfAlgorithm::HkdfSha256,
            other => {
                return Err(sesame_types::v1::Error::Config(format!(
                    "unknown hkdf: {other}"
                )));
            }
        };
        let noise_cipher = match self.noise_cipher.as_str() {
            "chacha-poly" => sesame_types::v1::NoiseCipher::ChaChaPoly,
            "aes-gcm" => sesame_types::v1::NoiseCipher::AesGcm,
            other => {
                return Err(sesame_types::v1::Error::Config(format!(
                    "unknown noise_cipher: {other}"
                )));
            }
        };
        let noise_hash = match self.noise_hash.as_str() {
            "blake2s" => sesame_types::v1::NoiseHash::Blake2s,
            "sha256" => sesame_types::v1::NoiseHash::Sha256,
            other => {
                return Err(sesame_types::v1::Error::Config(format!(
                    "unknown noise_hash: {other}"
                )));
            }
        };
        let audit_hash = match self.audit_hash.as_str() {
            "blake3" => sesame_types::v1::AuditHash::Blake3,
            "sha256" => sesame_types::v1::AuditHash::Sha256,
            other => {
                return Err(sesame_types::v1::Error::Config(format!(
                    "unknown audit_hash: {other}"
                )));
            }
        };
        let minimum_peer_profile = match self.minimum_peer_profile.as_str() {
            "leading-edge" => sesame_types::v1::CryptoProfile::LeadingEdge,
            "governance-compatible" => sesame_types::v1::CryptoProfile::GovernanceCompatible,
            "custom" => sesame_types::v1::CryptoProfile::Custom,
            other => {
                return Err(sesame_types::v1::Error::Config(format!(
                    "unknown crypto profile: {other}"
                )));
            }
        };
        Ok(sesame_types::v1::CryptoConfig {
            kdf,
            hkdf,
            noise_cipher,
            noise_hash,
            audit_hash,
            minimum_peer_profile,
        })
    }
}
