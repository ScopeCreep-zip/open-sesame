use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};

/// Key derivation function algorithm for master password -> master key.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum KdfAlgorithm {
    /// Argon2id with memory-hard parameters. Leading-edge default.
    #[default]
    #[cbor(n = 0)]
    Argon2id,
    /// PBKDF2-SHA256 with 600K iterations. NIST/FedRAMP-compatible.
    #[cbor(n = 1)]
    Pbkdf2Sha256,
}

/// HKDF algorithm for master key -> vault key derivation.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
#[repr(u8)]
pub enum HkdfAlgorithm {
    /// BLAKE3 keyed derivation. Leading-edge default.
    #[default]
    #[cbor(n = 0)]
    Blake3,
    /// HKDF-SHA256. NIST/FedRAMP-compatible.
    #[cbor(n = 1)]
    HkdfSha256,
}

/// Noise protocol cipher suite selection.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum NoiseCipher {
    /// ChaCha20-Poly1305. Leading-edge default.
    #[default]
    #[cbor(n = 0)]
    ChaChaPoly,
    /// AES-256-GCM. NIST/FedRAMP-compatible.
    #[cbor(n = 1)]
    AesGcm,
}

/// Noise protocol hash function selection.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum NoiseHash {
    /// BLAKE2s. Leading-edge default.
    #[default]
    #[cbor(n = 0)]
    Blake2s,
    /// SHA-256. NIST/FedRAMP-compatible.
    #[cbor(n = 1)]
    Sha256,
}

/// Hash algorithm for audit log chain integrity.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum AuditHash {
    /// BLAKE3. Leading-edge default.
    #[default]
    #[cbor(n = 0)]
    Blake3,
    /// SHA-256. NIST/FedRAMP-compatible.
    #[cbor(n = 1)]
    Sha256,
}

/// Pre-defined cryptographic algorithm profiles.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, CBORBoundedEncodable, CBORBoundedDecodable,
)]
#[repr(u8)]
pub enum CryptoProfile {
    /// Modern algorithms: Argon2id, BLAKE3, ChaCha20-Poly1305, BLAKE2s.
    #[default]
    #[cbor(n = 0)]
    LeadingEdge,
    /// NIST/FedRAMP-compatible: PBKDF2-SHA256, HKDF-SHA256, AES-GCM, SHA-256.
    #[cbor(n = 1)]
    GovernanceCompatible,
    /// Individual algorithm selection via `CryptoConfig` fields.
    #[cbor(n = 2)]
    Custom,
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
#[derive(Debug, Clone, Default, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct CryptoConfig {
    #[cbor(n = 0)]
    pub kdf: KdfAlgorithm,
    #[cbor(n = 1)]
    pub hkdf: HkdfAlgorithm,
    #[cbor(n = 2)]
    pub noise_cipher: NoiseCipher,
    #[cbor(n = 3)]
    pub noise_hash: NoiseHash,
    #[cbor(n = 4)]
    pub audit_hash: AuditHash,
    /// Minimum crypto profile accepted from federation peers.
    #[cbor(n = 5)]
    pub minimum_peer_profile: CryptoProfile,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector};

    #[test]
    fn a_configuration_states_every_algorithm_by_number() {
        // The default, then every second choice.
        vector(
            &CryptoConfig::default(),
            &[
                0xa6, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00,
            ],
        );
        vector(
            &CryptoConfig {
                kdf: KdfAlgorithm::Pbkdf2Sha256,
                hkdf: HkdfAlgorithm::HkdfSha256,
                noise_cipher: NoiseCipher::AesGcm,
                noise_hash: NoiseHash::Sha256,
                audit_hash: AuditHash::Sha256,
                minimum_peer_profile: CryptoProfile::Custom,
            },
            &[
                0xa6, 0x00, 0x01, 0x01, 0x01, 0x02, 0x01, 0x03, 0x01, 0x04, 0x01, 0x05, 0x02,
            ],
        );
        // An algorithm missing, one no choice names, a configuration name in a
        // number's place, and a seventh field.
        refuses::<CryptoConfig>(&[
            0xa5, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00,
        ]);
        refuses::<CryptoConfig>(&[
            0xa6, 0x00, 0x02, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00,
        ]);
        refuses::<CryptoConfig>(b"\xa6\x00\x68argon2id\x01\x00\x02\x00\x03\x00\x04\x00\x05\x00");
        refuses::<CryptoConfig>(&[
            0xa7, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04, 0x00, 0x05, 0x00, 0x06,
            0x00,
        ]);
    }
}
