//! The audit's signing authorities: the writer's, which attests the
//! history's origin and checkpoints, and the custodian's, which attests
//! what it retained. Each holds its Ed25519 private key; the records they
//! attest are `sesame_types::v1::{AuditGenesis, AuditCheckpoint,
//! CustodyAcknowledgement}`.

use ed25519_dalek::{Signer, SigningKey};
use sesame_types::v1::AuditSigner;
use zeroize::Zeroizing;

/// Dedicated audit signing authority. Backend and private material are opaque.
pub struct AuditAuthority(SigningKey);

/// Signing authority retained exclusively by the independent custody service.
pub struct CustodyAuthority(SigningKey);

impl AuditAuthority {
    /// Restore from custody-provided seed material, erased on return.
    #[must_use]
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        let authority = Self(SigningKey::from_bytes(&seed));
        drop(seed);
        authority
    }
}

impl CustodyAuthority {
    /// Restore from the custodian's seed material, erased on return.
    #[must_use]
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        let authority = Self(SigningKey::from_bytes(&seed));
        drop(seed);
        authority
    }
}

impl AuditSigner for AuditAuthority {
    /// Public authority identifier to provision independently of the audit log.
    fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

impl AuditSigner for CustodyAuthority {
    fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}
