//! Fixed-width, domain-separated audit origin, checkpoint and custody
//! attestations: the records the audit writer, its independent custodian
//! and every verifier exchange.
//!
//! Trust comes from the externally supplied authority and origin identity,
//! never from the key or identity embedded in an untrusted record. A record
//! is made by an [`AuditSigner`], whose private material its holder keeps;
//! anyone verifies it against an authority it was given.
//!
//! A history is hashed under one algorithm, the one its genesis states
//! (`[crypto] audit_hash`: BLAKE3 or SHA-256). Every digest of the history
//! carries that algorithm, and two digests under different algorithms are
//! never equal. Signatures are Ed25519 under either.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{AuditHash, Error, Result};

const GENESIS_DOMAIN: &[u8] = b"sesame.audit.genesis.v1\0";
const CHECKPOINT_DOMAIN: &[u8] = b"sesame.audit.checkpoint.v1\0";
const CUSTODY_DOMAIN: &[u8] = b"sesame.audit.custody-acknowledgement.v1\0";

mod signature;

/// An Ed25519 authority that attests records: the audit writer's, or the
/// custodian's. Its holder keeps the private material; a record carries
/// the signature alone.
pub trait AuditSigner {
    /// The authority's public key.
    fn public_key(&self) -> [u8; 32];

    /// The signature of `message`.
    fn sign(&self, message: &[u8]) -> [u8; 64];
}

/// Independent attestation that custody durably retained this exact checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyAcknowledgement {
    pub checkpoint: AuditCheckpoint,
    #[serde(with = "signature")]
    signature: [u8; 64],
}

impl CustodyAcknowledgement {
    /// The custodian's attestation, by `custodian`, that it retained
    /// `checkpoint`.
    #[must_use]
    pub fn retained(checkpoint: AuditCheckpoint, custodian: &impl AuditSigner) -> Self {
        let signature = custodian.sign(&Self::digest(&checkpoint).bytes);
        Self {
            checkpoint,
            signature,
        }
    }

    /// # Errors
    /// Rejects a different checkpoint, invalid authority, or invalid signature.
    pub fn verify(&self, trusted_authority: &[u8; 32], expected: &AuditCheckpoint) -> Result<()> {
        if &self.checkpoint != expected {
            return Err(Error::Other(
                "custody acknowledgement checkpoint mismatch".into(),
            ));
        }
        verify_signature(
            trusted_authority,
            &Self::digest(expected).bytes,
            &self.signature,
        )
    }

    fn digest(checkpoint: &AuditCheckpoint) -> AuditDigest {
        let mut digester = Digester::new(checkpoint.origin.hash);
        digester.update(CUSTODY_DOMAIN);
        digester.update(&checkpoint.digest().bytes);
        digester.update(&checkpoint.signature);
        digester.finish()
    }
}

/// A 32-byte digest of a history and the algorithm it was computed under.
/// Digests under different algorithms are unequal whatever their bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditDigest {
    hash: AuditHash,
    bytes: [u8; 32],
}

impl AuditDigest {
    /// The digest `bytes` computed under `hash`, as a history persists it.
    #[must_use]
    pub const fn from_bytes(hash: AuditHash, bytes: [u8; 32]) -> Self {
        Self { hash, bytes }
    }

    /// The algorithm the digest was computed under.
    #[must_use]
    pub const fn hash(&self) -> AuditHash {
        self.hash
    }

    /// Digest bytes for persistence and external checkpoint comparison.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// One digest computation under a history's algorithm: the only place the
/// algorithm selects a hash function.
pub enum Digester {
    Blake3(Box<blake3::Hasher>),
    Sha256(Sha256),
}

impl Digester {
    /// A computation under `hash`.
    #[must_use]
    pub fn new(hash: AuditHash) -> Self {
        match hash {
            AuditHash::Blake3 => Self::Blake3(Box::new(blake3::Hasher::new())),
            AuditHash::Sha256 => Self::Sha256(Sha256::new()),
        }
    }

    /// Add `bytes` to the computation.
    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Blake3(hasher) => {
                hasher.update(bytes);
            }
            Self::Sha256(hasher) => hasher.update(bytes),
        }
    }

    /// The digest, under the computation's algorithm.
    #[must_use]
    pub fn finish(self) -> AuditDigest {
        match self {
            Self::Blake3(hasher) => AuditDigest {
                hash: AuditHash::Blake3,
                bytes: *hasher.finalize().as_bytes(),
            },
            Self::Sha256(hasher) => AuditDigest {
                hash: AuditHash::Sha256,
                bytes: hasher.finalize().into(),
            },
        }
    }
}

/// A unique audit history bound to one installation, one signing authority
/// and one hash algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditGenesis {
    pub hash: AuditHash,
    pub log_id: Uuid,
    pub installation_id: Uuid,
    pub authority: [u8; 32],
    #[serde(with = "signature")]
    signature: [u8; 64],
}

impl AuditGenesis {
    /// Create an Ed25519-attested audit origin, signed by `key`, whose
    /// history is hashed under `hash`; nil identities are invalid.
    /// # Errors
    /// Rejects nil log or installation identities.
    pub fn create(
        hash: AuditHash,
        log_id: Uuid,
        installation_id: Uuid,
        key: &impl AuditSigner,
    ) -> Result<Self> {
        validate_ids(log_id, installation_id)?;
        let mut origin = Self {
            hash,
            log_id,
            installation_id,
            authority: key.public_key(),
            signature: [0; 64],
        };
        origin.signature = key.sign(&origin.digest().bytes);
        Ok(origin)
    }

    /// Verify against independently provisioned trust, including the expected log identity.
    /// # Errors
    /// Rejects invalid identities, mismatched trust, or invalid signatures.
    pub fn verify(
        &self,
        log_id: Uuid,
        installation_id: Uuid,
        authority: &[u8; 32],
    ) -> Result<AuditDigest> {
        validate_ids(self.log_id, self.installation_id)?;
        if self.log_id != log_id
            || self.installation_id != installation_id
            || &self.authority != authority
        {
            return Err(Error::Other(
                "audit origin does not match trusted identity".into(),
            ));
        }
        let digest = self.digest();
        verify_signature(authority, &digest.bytes, &self.signature)?;
        Ok(digest)
    }

    /// The origin digest: the domain and the fixed positional fields, under
    /// the history's algorithm. The signature covers this digest; a genesis
    /// restated under another algorithm has another digest and fails
    /// verification.
    #[must_use]
    pub fn digest(&self) -> AuditDigest {
        let mut digester = Digester::new(self.hash);
        digester.update(GENESIS_DOMAIN);
        digester.update(self.log_id.as_bytes());
        digester.update(self.installation_id.as_bytes());
        digester.update(&self.authority);
        digester.finish()
    }
}

/// Signed committed head. Freshness requires an independently retained latest checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCheckpoint {
    pub origin: AuditDigest,
    pub sequence: u64,
    pub head: AuditDigest,
    #[serde(with = "signature")]
    signature: [u8; 64],
}

impl AuditCheckpoint {
    /// Attest a committed head with the origin's dedicated authority `key`.
    /// # Errors
    /// Rejects invalid origin authority or an inconsistent empty checkpoint.
    pub fn create(
        origin: &AuditGenesis,
        sequence: u64,
        head: AuditDigest,
        key: &impl AuditSigner,
    ) -> Result<Self> {
        origin.verify(origin.log_id, origin.installation_id, &key.public_key())?;
        if head.hash != origin.hash {
            return Err(Error::Other(
                "audit checkpoint head is not under its history's hash algorithm".into(),
            ));
        }
        if sequence == 0 && head != origin.digest() {
            return Err(Error::Other(
                "empty audit checkpoint must reference genesis".into(),
            ));
        }
        let mut checkpoint = Self {
            origin: origin.digest(),
            sequence,
            head,
            signature: [0; 64],
        };
        checkpoint.signature = key.sign(&checkpoint.digest().bytes);
        Ok(checkpoint)
    }

    /// Verify the attestation and require the exact independently retained committed head.
    /// # Errors
    /// Rejects rollback, history mismatch, invalid authority, or invalid signatures.
    pub fn verify(
        &self,
        trusted_origin: AuditDigest,
        authority: &[u8; 32],
        committed_sequence: u64,
        committed_head: AuditDigest,
    ) -> Result<()> {
        if self.origin != trusted_origin
            || self.sequence != committed_sequence
            || self.head != committed_head
        {
            return Err(Error::Other(
                "audit checkpoint rollback or history mismatch".into(),
            ));
        }
        if self.head.hash != self.origin.hash {
            return Err(Error::Other(
                "audit checkpoint head is not under its history's hash algorithm".into(),
            ));
        }
        if self.sequence == 0 && self.head != self.origin {
            return Err(Error::Other(
                "empty audit checkpoint must reference genesis".into(),
            ));
        }
        verify_signature(authority, &self.digest().bytes, &self.signature)
    }

    fn digest(&self) -> AuditDigest {
        let mut digester = Digester::new(self.origin.hash);
        digester.update(CHECKPOINT_DOMAIN);
        digester.update(&self.origin.bytes);
        digester.update(&self.sequence.to_be_bytes());
        digester.update(&self.head.bytes);
        digester.finish()
    }
}

fn validate_ids(log: Uuid, installation: Uuid) -> Result<()> {
    if log.is_nil() || installation.is_nil() {
        return Err(Error::Other(
            "audit origin identities must not be nil".into(),
        ));
    }
    Ok(())
}

fn verify_signature(key: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<()> {
    let public = VerifyingKey::from_bytes(key)
        .map_err(|e| Error::Other(format!("invalid audit authority: {e}")))?;
    let signature = Signature::from_slice(signature)
        .map_err(|e| Error::Other(format!("invalid audit signature: {e}")))?;
    public
        .verify_strict(message, &signature)
        .map_err(|e| Error::Other(format!("audit attestation rejected: {e}")))
}
