use serde::{Deserialize, Serialize};

/// Key derivation function algorithm for master password -> master key.
/// Wire variants: 0 `Argon2id`, 1 `Pbkdf2Sha256`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum KdfAlgorithm {
    /// Argon2id with memory-hard parameters. Leading-edge default.
    #[default]
    Argon2id = 0,
    /// PBKDF2-SHA256 with 600K iterations. NIST/FedRAMP-compatible.
    Pbkdf2Sha256 = 1,
}

/// HKDF algorithm for master key -> vault key derivation.
/// Wire variants: 0 `Blake3`, 1 `HkdfSha256`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum HkdfAlgorithm {
    /// BLAKE3 keyed derivation. Leading-edge default.
    #[default]
    Blake3 = 0,
    /// HKDF-SHA256. NIST/FedRAMP-compatible.
    HkdfSha256 = 1,
}

/// Noise protocol cipher suite selection.
/// Wire variants: 0 `ChaChaPoly`, 1 `AesGcm`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum NoiseCipher {
    /// ChaCha20-Poly1305. Leading-edge default.
    #[default]
    ChaChaPoly = 0,
    /// AES-256-GCM. NIST/FedRAMP-compatible.
    AesGcm = 1,
}

/// Noise protocol hash function selection.
/// Wire variants: 0 `Blake2s`, 1 `Sha256`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum NoiseHash {
    /// BLAKE2s. Leading-edge default.
    #[default]
    Blake2s = 0,
    /// SHA-256. NIST/FedRAMP-compatible.
    Sha256 = 1,
}

/// Hash algorithm for audit log chain integrity.
/// Wire variants: 0 `Blake3`, 1 `Sha256`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum AuditHash {
    /// BLAKE3. Leading-edge default.
    #[default]
    Blake3 = 0,
    /// SHA-256. NIST/FedRAMP-compatible.
    Sha256 = 1,
}

/// Pre-defined cryptographic algorithm profiles.
/// Wire variants: 0 `LeadingEdge`, 1 `GovernanceCompatible`, 2 `Custom`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CryptoProfile {
    /// Modern algorithms: Argon2id, BLAKE3, ChaCha20-Poly1305, BLAKE2s.
    #[default]
    LeadingEdge = 0,
    /// NIST/FedRAMP-compatible: PBKDF2-SHA256, HKDF-SHA256, AES-GCM, SHA-256.
    GovernanceCompatible = 1,
    /// Individual algorithm selection via `CryptoConfig` fields.
    Custom = 2,
}

configuration_names!(KdfAlgorithm { Argon2id => "argon2id", Pbkdf2Sha256 => "pbkdf2-sha256" });
configuration_names!(HkdfAlgorithm { Blake3 => "blake3", HkdfSha256 => "hkdf-sha256" });
configuration_names!(NoiseCipher { ChaChaPoly => "chacha-poly", AesGcm => "aes-gcm" });
configuration_names!(NoiseHash { Blake2s => "blake2s", Sha256 => "sha256" });
configuration_names!(AuditHash { Blake3 => "blake3", Sha256 => "sha256" });
configuration_names!(CryptoProfile {
    LeadingEdge => "leading-edge",
    GovernanceCompatible => "governance-compatible",
    Custom => "custom",
});

/// Complete cryptographic algorithm configuration.
///
/// Determines which algorithms are used for key derivation, HKDF, Noise
/// transport, and audit hashing. `CryptoProfile::LeadingEdge` is the default.
/// Wire keys: 0 `kdf`, 1 `hkdf`, 2 `noise_cipher`, 3 `noise_hash`,
/// 4 `audit_hash`, 5 `minimum_peer_profile`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoConfig {
    pub kdf: KdfAlgorithm,
    pub hkdf: HkdfAlgorithm,
    pub noise_cipher: NoiseCipher,
    pub noise_hash: NoiseHash,
    pub audit_hash: AuditHash,
    /// Minimum crypto profile accepted from federation peers.
    pub minimum_peer_profile: CryptoProfile,
}
