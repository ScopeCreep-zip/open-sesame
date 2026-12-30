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
//!
//! What a signature covers is a transcript of its own: a domain label and
//! fixed-width fields. A record's encoding is never signed, so no signature
//! depends on it.

use dcbor::deranged::RangedU32;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, FixedBytes};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use super::exact::IdentifierBytes;
use super::exact::driver::Contract;
use super::log_frame::{Failure, Frame, Invalid};
use super::{AuditHash, AuditLogId, Error, InstallationUuid, Result};

const GENESIS_DOMAIN: &[u8] = b"sesame.audit.genesis.v1\0";
const CHECKPOINT_DOMAIN: &[u8] = b"sesame.audit.checkpoint.v1\0";
const CUSTODY_DOMAIN: &[u8] = b"sesame.audit.custody-acknowledgement.v1\0";

/// The one schema of a signed origin and of each audit record: deterministic
/// CBOR records in binary frames, linked under `sesame.audit.entry.v2`. An
/// origin signs its schema, so a history of another schema has another
/// origin and no record of it is read.
const SCHEMA: u32 = 3;

/// The only schema admitted for both signed origins and individual audit
/// records: an integer with one value, so any other is refused where it is
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditSchema(RangedU32<SCHEMA, SCHEMA>);

impl AuditSchema {
    pub const CURRENT: Self = match RangedU32::new(SCHEMA) {
        Some(version) => Self(version),
        None => panic!("the schema is its range's one value"),
    };
}

impl Default for AuditSchema {
    fn default() -> Self {
        Self::CURRENT
    }
}

impl From<AuditSchema> for u32 {
    fn from(schema: AuditSchema) -> Self {
        schema.0.get()
    }
}

/// One audit record's original bytes: the payload its history stores, links
/// and commits to, without the stored record's header or padding. They are
/// opaque to the bus, a byte string: only the profile history interprets
/// them and checks their commitment, over these bytes and never over a
/// re-encoding of what they decode to.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditFrame(IdentifierBytes<{ <AuditFrame as Contract>::BYTES }>);

/// The most bytes of one audit record's payload.
impl Contract for AuditFrame {
    const BYTES: usize = 64 * 1024;
}

impl AuditFrame {
    /// The limit of a stored record's payload, in the file's own domain.
    pub const LIMIT: u64 = super::exact::driver::Scope::<Self>::FILE_BYTES;

    /// The record's bytes: what its link covers.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// The record as its history stores it.
    /// # Errors
    /// A refused reservation.
    pub fn stored(&self) -> std::result::Result<Frame, Failure> {
        Frame::holding(self.payload(), Self::LIMIT)
    }
}

/// The payload of a stored record, copied once into storage of its own.
impl TryFrom<&Frame> for AuditFrame {
    type Error = Failure;

    fn try_from(frame: &Frame) -> std::result::Result<Self, Failure> {
        let payload = frame.payload();
        let mut bytes = super::reserved(payload.len())?;
        bytes.extend_from_slice(payload);
        IdentifierBytes::try_from(bytes)
            .map(Self)
            .map_err(|_| Invalid.into())
    }
}

/// Historical evidence only. Independent trust and verification are required.
#[derive(Debug, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditReceipt {
    #[cbor(n = 0)]
    pub record: AuditFrame,
    #[cbor(n = 1)]
    pub acknowledgement: CustodyAcknowledgement,
}

/// Evidence anyone may hold: a record of the history and its custodian's
/// signature, neither of them secret.
impl super::exact::Payload for AuditReceipt {
    type Storage = Vec<u8>;
}

// Custody requests carry signed records. Changes to their private fields
// require review alongside the public helper request schema.
#[cfg(test)]
mod custody_schema {
    use super::*;

    const _: fn(AuditDigest) = |AuditDigest { hash, bytes }| {
        let _: (AuditHash, FixedBytes<32>) = (hash, bytes);
    };
    const _: fn(AuditGenesis) = |genesis| {
        let AuditGenesis {
            schema_version,
            hash,
            log_id,
            installation_id,
            authority,
            signature,
            sealed,
        } = genesis;
        let _: (
            AuditSchema,
            AuditHash,
            AuditLogId,
            InstallationUuid,
            FixedBytes<32>,
            FixedBytes<64>,
            Option<FixedBytes<32>>,
        ) = (
            schema_version,
            hash,
            log_id,
            installation_id,
            authority,
            signature,
            sealed,
        );
    };
    const _: fn(AuditCheckpoint) = |checkpoint| {
        let AuditCheckpoint {
            origin,
            sequence,
            head,
            signature,
        } = checkpoint;
        let _: (AuditDigest, u64, AuditDigest, FixedBytes<64>) =
            (origin, sequence, head, signature);
    };
}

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct CustodyAcknowledgement {
    #[cbor(n = 0)]
    pub checkpoint: AuditCheckpoint,
    #[cbor(n = 1)]
    signature: FixedBytes<64>,
}

impl CustodyAcknowledgement {
    /// The custodian's attestation, by `custodian`, that it retained
    /// `checkpoint`.
    #[must_use]
    pub fn retained(checkpoint: AuditCheckpoint, custodian: &impl AuditSigner) -> Self {
        let signature = custodian.sign(Self::digest(&checkpoint).as_bytes());
        Self {
            checkpoint,
            signature: signature.into(),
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
            Self::digest(expected).as_bytes(),
            &self.signature,
        )
    }

    fn digest(checkpoint: &AuditCheckpoint) -> AuditDigest {
        let mut digester = Digester::new(checkpoint.origin.hash);
        digester.update(CUSTODY_DOMAIN);
        digester.update(checkpoint.digest().as_bytes());
        digester.update(checkpoint.signature.as_array());
        digester.finish()
    }
}

/// A 32-byte digest of a history and the algorithm it was computed under.
/// Digests under different algorithms are unequal whatever their bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditDigest {
    #[cbor(n = 0)]
    hash: AuditHash,
    #[cbor(n = 1)]
    bytes: FixedBytes<32>,
}

impl AuditDigest {
    /// The digest `bytes` computed under `hash`, as a history persists it.
    #[must_use]
    pub const fn from_bytes(hash: AuditHash, bytes: [u8; 32]) -> Self {
        Self {
            hash,
            bytes: FixedBytes::new(bytes),
        }
    }

    /// The algorithm the digest was computed under.
    #[must_use]
    pub const fn hash(&self) -> AuditHash {
        self.hash
    }

    /// Digest bytes for persistence and external checkpoint comparison.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.bytes.as_array()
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
            Self::Blake3(hasher) => {
                AuditDigest::from_bytes(AuditHash::Blake3, *hasher.finalize().as_bytes())
            }
            Self::Sha256(hasher) => {
                AuditDigest::from_bytes(AuditHash::Sha256, hasher.finalize().into())
            }
        }
    }
}

/// A unique audit history bound to one installation, one signing authority
/// and one hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditGenesis {
    #[cbor(n = 0)]
    schema_version: AuditSchema,
    #[cbor(n = 1)]
    pub hash: AuditHash,
    #[cbor(n = 2)]
    pub log_id: AuditLogId,
    #[cbor(n = 3)]
    pub installation_id: InstallationUuid,
    #[cbor(n = 4)]
    pub authority: FixedBytes<32>,
    #[cbor(n = 5)]
    signature: FixedBytes<64>,
    /// The digest, under `hash`, of the exact bytes of the checkpoint
    /// journal of the installation's earlier history, kept in a schema this
    /// one does not read. That journal's last checkpoint commits to every
    /// record of the earlier history. Absent where there was none.
    #[cbor(n = 6)]
    pub sealed: Option<FixedBytes<32>>,
}

impl super::exact::Payload for AuditGenesis {
    type Storage = Vec<u8>;
}

impl Contract for AuditGenesis {
    const BYTES: usize = 4096;
}

impl AuditGenesis {
    /// Create an Ed25519-attested audit origin, signed by `key`, whose
    /// history is hashed under `hash`: the installation's first.
    /// # Errors
    /// Rejects the nil installation identity.
    pub fn create(
        hash: AuditHash,
        log_id: AuditLogId,
        installation_id: InstallationUuid,
        key: &impl AuditSigner,
    ) -> Result<Self> {
        Self::succeeding(hash, log_id, installation_id, None, key)
    }

    /// [`Self::create`], after the earlier history whose checkpoint journal
    /// `sealed` digests under `hash`, or after none.
    /// # Errors
    /// Rejects the nil installation identity.
    pub fn succeeding(
        hash: AuditHash,
        log_id: AuditLogId,
        installation_id: InstallationUuid,
        sealed: Option<[u8; 32]>,
        key: &impl AuditSigner,
    ) -> Result<Self> {
        installed(installation_id)?;
        let mut origin = Self {
            schema_version: AuditSchema::CURRENT,
            hash,
            log_id,
            installation_id,
            authority: key.public_key().into(),
            signature: [0; 64].into(),
            sealed: sealed.map(FixedBytes::new),
        };
        origin.signature = key.sign(origin.digest().as_bytes()).into();
        Ok(origin)
    }

    /// Verify against independently provisioned trust, including the expected log identity.
    /// # Errors
    /// Rejects invalid identities, mismatched trust, or invalid signatures.
    pub fn verify(
        &self,
        log_id: AuditLogId,
        installation_id: InstallationUuid,
        authority: &[u8; 32],
    ) -> Result<AuditDigest> {
        installed(self.installation_id)?;
        if self.log_id != log_id
            || self.installation_id != installation_id
            || self.authority.as_array() != authority
        {
            return Err(Error::Other(
                "audit origin does not match trusted identity".into(),
            ));
        }
        let digest = self.digest();
        verify_signature(authority, digest.as_bytes(), &self.signature)?;
        Ok(digest)
    }

    /// The origin digest: the domain and the fixed positional fields, under
    /// the history's algorithm, then the sealed journal's 32 bytes where
    /// there is one. Every field before it has one width, so a transcript's
    /// length says whether it holds one, and neither form is the other's.
    /// The signature covers this digest; a genesis restated under another
    /// algorithm, or with its earlier history left out or replaced, has
    /// another digest and fails verification.
    #[must_use]
    pub fn digest(&self) -> AuditDigest {
        let mut digester = Digester::new(self.hash);
        digester.update(GENESIS_DOMAIN);
        digester.update(&u32::from(self.schema_version).to_be_bytes());
        digester.update(self.log_id.as_uuid().as_bytes());
        digester.update(self.installation_id.as_uuid().as_bytes());
        digester.update(self.authority.as_array());
        if let Some(sealed) = &self.sealed {
            digester.update(sealed.as_array());
        }
        digester.finish()
    }
}

/// Signed committed head. Freshness requires an independently retained latest checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AuditCheckpoint {
    #[cbor(n = 0)]
    pub origin: AuditDigest,
    #[cbor(n = 1)]
    pub sequence: u64,
    #[cbor(n = 2)]
    pub head: AuditDigest,
    #[cbor(n = 3)]
    signature: FixedBytes<64>,
}

impl super::exact::Payload for AuditCheckpoint {
    type Storage = Vec<u8>;
}

impl Contract for AuditCheckpoint {
    const BYTES: usize = 4096;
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
            signature: [0; 64].into(),
        };
        checkpoint.signature = key.sign(checkpoint.digest().as_bytes()).into();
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
        verify_signature(authority, self.digest().as_bytes(), &self.signature)
    }

    fn digest(&self) -> AuditDigest {
        let mut digester = Digester::new(self.origin.hash);
        digester.update(CHECKPOINT_DOMAIN);
        digester.update(self.origin.as_bytes());
        digester.update(&self.sequence.to_be_bytes());
        digester.update(self.head.as_bytes());
        digester.finish()
    }
}

/// An origin names the installation it was made for: the nil identity is
/// none, whatever file it was read from.
fn installed(installation: InstallationUuid) -> Result<()> {
    if installation.as_uuid().is_nil() {
        return Err(Error::Other(
            "audit origin identities must not be nil".into(),
        ));
    }
    Ok(())
}

fn verify_signature(key: &[u8; 32], message: &[u8], signature: &FixedBytes<64>) -> Result<()> {
    let public =
        VerifyingKey::from_bytes(key).map_err(Error::audit_custody("invalid audit authority"))?;
    public
        .verify_strict(message, &Signature::from_bytes(signature.as_array()))
        .map_err(Error::audit_custody("audit attestation rejected"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector};
    use uuid::Uuid;

    /// A signer whose signatures no key verifies: a record's wire form does
    /// not depend on what its signature attests.
    struct Unverified;

    impl AuditSigner for Unverified {
        fn public_key(&self) -> [u8; 32] {
            [0x11; 32]
        }

        fn sign(&self, _: &[u8]) -> [u8; 64] {
            [0x22; 64]
        }
    }

    fn uuid(last: u8) -> Vec<u8> {
        let mut wire = vec![0x50];
        wire.extend_from_slice(&[0; 15]);
        wire.push(last);
        wire
    }

    #[test]
    fn the_schema_is_one_number() {
        vector(&AuditSchema::CURRENT, &[0x03]);
        assert_eq!(u32::from(AuditSchema::default()), 3);
        refuses::<AuditSchema>(&[0x02]);
        refuses::<AuditSchema>(&[0x04]);
        refuses::<AuditSchema>(b"\x61\x33");
    }

    /// A record crosses the bus as the byte string of its payload, and is
    /// stored as the frame of the same bytes.
    #[test]
    fn a_receipt_carries_its_records_original_bytes() {
        let stored = Frame::holding(b"a\n\xff", AuditFrame::LIMIT).unwrap();
        let record = AuditFrame::try_from(&stored).unwrap();
        assert_eq!(record.payload(), b"a\n\xff");
        assert_ne!(record.payload().as_ptr(), stored.payload().as_ptr());
        assert_eq!(record.stored().unwrap().stored(), stored.stored());
        vector(&record, b"\x43a\n\xff");
        let digest = |fill| AuditDigest::from_bytes(AuditHash::Blake3, [fill; 32]);
        let acknowledgement = CustodyAcknowledgement {
            checkpoint: AuditCheckpoint {
                origin: digest(0x33),
                sequence: 1,
                head: digest(0x44),
                signature: [0x22; 64].into(),
            },
            signature: [0x55; 64].into(),
        };
        let receipt = AuditReceipt {
            record,
            acknowledgement,
        };
        // {0: h'610aff', 1: {0: checkpoint, 1: signature}}
        let wire = [
            &b"\xa2\x00\x43a\n\xff\x01\xa2\x00"[..],
            &[0xa4, 0x00, 0xa2, 0x00, 0x00, 0x01, 0x58, 0x20],
            &[0x33; 32],
            &[0x01, 0x01, 0x02, 0xa2, 0x00, 0x00, 0x01, 0x58, 0x20],
            &[0x44; 32],
            &[0x03, 0x58, 0x40],
            &[0x22; 64],
            &[0x01, 0x58, 0x40],
            &[0x55; 64],
        ]
        .concat();
        vector(&receipt, &wire);
        // No record, a record as a text, and one byte past the limit.
        refuses::<AuditFrame>(&[0x40]);
        refuses::<AuditFrame>(b"\x63abc");
        let over = [
            &[0x5a, 0x00, 0x01, 0x00, 0x01][..],
            &vec![0; AuditFrame::BYTES + 1],
        ]
        .concat();
        refuses::<AuditFrame>(&over);
        let most = Frame::holding(&vec![0; AuditFrame::BYTES], AuditFrame::LIMIT).unwrap();
        assert_eq!(
            AuditFrame::try_from(&most).unwrap().payload().len(),
            AuditFrame::BYTES
        );
        assert!(Frame::holding(&vec![0; AuditFrame::BYTES + 1], AuditFrame::LIMIT).is_err());
    }

    #[test]
    fn a_genesis_is_one_closed_record_of_fixed_widths() {
        let genesis = AuditGenesis::create(
            AuditHash::Sha256,
            AuditLogId::new(Uuid::from_u128(7)).unwrap(),
            InstallationUuid::from_uuid(Uuid::from_u128(9)),
            &Unverified,
        )
        .unwrap();
        // {0: 3, 1: 1, 2: log, 3: installation, 4: authority, 5: signature}
        let wire = [
            &[0xa6, 0x00, 0x03, 0x01, 0x01, 0x02][..],
            &uuid(7),
            &[0x03],
            &uuid(9),
            &[0x04, 0x58, 0x20],
            &[0x11; 32],
            &[0x05, 0x58, 0x40],
            &[0x22; 64],
        ]
        .concat();
        vector(&genesis, &wire);
        // After an earlier history, a seventh field: 6: its journal's digest.
        let succeeding = AuditGenesis::succeeding(
            AuditHash::Sha256,
            genesis.log_id,
            genesis.installation_id,
            Some([0x66; 32]),
            &Unverified,
        )
        .unwrap();
        let mut after = [&wire[..], &[0x06, 0x58, 0x20], &[0x66; 32]].concat();
        after[0] = 0xa7;
        vector(&succeeding, &after);
        // A digest of 31 bytes, and an absent one stated as null.
        let mut short = [&wire[..], &[0x06, 0x58, 0x1f], &[0x66; 31]].concat();
        short[0] = 0xa7;
        refuses::<AuditGenesis>(&short);
        let mut null = [&wire[..], &[0x06, 0xf6]].concat();
        null[0] = 0xa7;
        refuses::<AuditGenesis>(&null);
        // Another schema, and the nil log.
        let mut other = wire.clone();
        other[2] = 0x02;
        refuses::<AuditGenesis>(&other);
        let mut nil = wire.clone();
        nil[22] = 0x00;
        refuses::<AuditGenesis>(&nil);
        // The nil installation is no origin, made or read.
        assert!(
            AuditGenesis::create(
                AuditHash::Sha256,
                genesis.log_id,
                InstallationUuid::from_uuid(Uuid::nil()),
                &Unverified,
            )
            .is_err()
        );
    }

    #[test]
    fn a_checkpoint_and_its_acknowledgement_keep_their_fixed_widths() {
        let digest = |fill| AuditDigest::from_bytes(AuditHash::Blake3, [fill; 32]);
        let checkpoint = AuditCheckpoint {
            origin: digest(0x33),
            sequence: 5,
            head: digest(0x44),
            signature: [0x22; 64].into(),
        };
        // {0: {0: 0, 1: h'33'..}, 1: 5, 2: {0: 0, 1: h'44'..}, 3: signature}
        let wire = [
            &[0xa4, 0x00, 0xa2, 0x00, 0x00, 0x01, 0x58, 0x20][..],
            &[0x33; 32],
            &[0x01, 0x05, 0x02, 0xa2, 0x00, 0x00, 0x01, 0x58, 0x20],
            &[0x44; 32],
            &[0x03, 0x58, 0x40],
            &[0x22; 64],
        ]
        .concat();
        vector(&checkpoint, &wire);
        let acknowledged = CustodyAcknowledgement::retained(checkpoint, &Unverified);
        vector(
            &acknowledged,
            &[&[0xa2, 0x00][..], &wire, &[0x01, 0x58, 0x40], &[0x22; 64]].concat(),
        );
        // A digest of 31 bytes and a signature of 63.
        let short = [&[0xa2, 0x00, 0x00, 0x01, 0x58, 0x1f][..], &[0x33; 31]].concat();
        refuses::<AuditDigest>(&short);
        let mut cut = wire[..wire.len() - 66].to_vec();
        cut.extend_from_slice(&[0x58, 0x3f]);
        cut.extend_from_slice(&[0x22; 63]);
        refuses::<AuditCheckpoint>(&cut);
    }
}
