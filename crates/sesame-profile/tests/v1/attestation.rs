use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::{DecodeError, encode_bounded};
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use sesame_types::v1::{AuditHash, AuditLogId, InstallationUuid};
use uuid::Uuid;
use zeroize::Zeroizing;

fn authority(byte: u8) -> AuditAuthority {
    AuditAuthority::from_seed(Zeroizing::new([byte; 32]))
}

fn log(n: u128) -> AuditLogId {
    AuditLogId::new(Uuid::from_u128(n)).unwrap()
}

fn installation(n: u128) -> InstallationUuid {
    InstallationUuid::from_uuid(Uuid::from_u128(n))
}

/// The genesis of log 1 of installation 2 under `key`.
fn genesis(key: &AuditAuthority) -> AuditGenesis {
    AuditGenesis::create(AuditHash::Blake3, log(1), installation(2), key).unwrap()
}

/// A genesis record's bytes.
fn record(genesis: &AuditGenesis) -> Vec<u8> {
    encode_bounded(&Governance::start().scope::<AuditGenesis>(), genesis).unwrap()
}

/// A first history's record: `{0: schema, 1: hash, 2: log, 3: installation,
/// 4: authority, 5: signature}`, 143 bytes, the signature the last 64.
fn wire(genesis: &AuditGenesis) -> Vec<u8> {
    let bytes = record(genesis);
    assert_eq!(bytes.len(), 143);
    assert_eq!(bytes[..3], [0xa6, 0x00, 0x03]);
    assert_eq!(bytes[76..79], [0x05, 0x58, 0x40]);
    bytes
}

fn read(bytes: &[u8]) -> Result<AuditGenesis, DecodeError> {
    Governance::start()
        .scope::<AuditGenesis>()
        .decode(bytes, |genesis: &AuditGenesis| *genesis)
}

#[test]
fn origin_is_deterministic_and_bound_to_independently_supplied_identity() {
    let key = authority(7);
    let genesis = genesis(&key);
    let repeated = AuditGenesis::create(AuditHash::Blake3, log(1), installation(2), &key).unwrap();
    assert_eq!(genesis, repeated);
    assert_eq!(
        genesis
            .verify(log(1), installation(2), &key.public_key())
            .unwrap(),
        genesis.digest()
    );
    assert!(
        genesis
            .verify(log(3), installation(2), &key.public_key())
            .is_err()
    );
    assert!(
        genesis
            .verify(log(1), installation(3), &key.public_key())
            .is_err()
    );
    assert!(
        genesis
            .verify(log(1), installation(2), &authority(8).public_key())
            .is_err()
    );
}

#[test]
fn genesis_requires_the_current_schema_before_verification() {
    let bytes = wire(&genesis(&authority(7)));
    assert_eq!(read(&bytes).unwrap(), genesis(&authority(7)));
    // No schema: five fields, from the hash on.
    let without = [&[0xa5][..], &bytes[3..]].concat();
    assert_eq!(read(&without), Err(DecodeError::Malformed));
    // Schemas 0, 1, 2 and 4, and the greatest a word holds.
    for schema in [
        &[0x00][..],
        &[0x01],
        &[0x02],
        &[0x04],
        &[0x1a, 0xff, 0xff, 0xff, 0xff],
    ] {
        let restated = [&bytes[..2], schema, &bytes[3..]].concat();
        assert_eq!(read(&restated), Err(DecodeError::Malformed));
    }
}

#[test]
fn origin_rejects_nil_identities_and_modified_signature() {
    let key = authority(7);
    // A nil history cannot be named, and a nil installation is no origin.
    assert!(AuditLogId::new(Uuid::nil()).is_err());
    assert!(
        AuditGenesis::create(
            AuditHash::Blake3,
            log(1),
            InstallationUuid::from_uuid(Uuid::nil()),
            &key
        )
        .is_err()
    );
    let genesis = genesis(&key);
    let mut bytes = wire(&genesis);
    bytes[79] ^= 1;
    let corrupted = read(&bytes).unwrap();
    assert_ne!(corrupted, genesis);
    assert!(
        corrupted
            .verify(genesis.log_id, genesis.installation_id, &key.public_key())
            .is_err()
    );
}

#[test]
fn checkpoint_requires_exact_trusted_position_and_origin() {
    let key = authority(7);
    let genesis = genesis(&key);
    let origin = genesis.digest();
    let checkpoint = AuditCheckpoint::create(&genesis, 0, origin, &key).unwrap();
    checkpoint
        .verify(origin, &key.public_key(), 0, origin)
        .unwrap();
    assert!(
        checkpoint
            .verify(origin, &key.public_key(), 1, origin)
            .is_err()
    );
    assert!(
        checkpoint
            .verify(origin, &authority(8).public_key(), 0, origin)
            .is_err()
    );
    let another =
        AuditGenesis::create(AuditHash::Blake3, log(3), genesis.installation_id, &key).unwrap();
    assert!(
        checkpoint
            .verify(another.digest(), &key.public_key(), 0, origin)
            .is_err()
    );
    assert!(AuditCheckpoint::create(&genesis, 0, another.digest(), &key).is_err());
    assert!(AuditCheckpoint::create(&genesis, 0, origin, &authority(8)).is_err());
}

#[test]
fn modified_checkpoint_and_cross_domain_signature_are_rejected() {
    let key = authority(7);
    let genesis = genesis(&key);
    let origin = genesis.digest();
    let checkpoint = AuditCheckpoint::create(&genesis, 0, origin, &key).unwrap();
    let mut modified = checkpoint;
    modified.sequence = 1;
    assert!(
        modified
            .verify(origin, &key.public_key(), 1, origin)
            .is_err()
    );
    // The genesis's own signature in the checkpoint's place: both records
    // end with their 64 signature bytes, signed under separate domains.
    let owner = Governance::start();
    let scope = owner.scope::<AuditCheckpoint>();
    let mut bytes = encode_bounded(&scope, &checkpoint).unwrap();
    let signed = bytes.len() - 64;
    assert_eq!(bytes[signed - 3..signed], [0x03, 0x58, 0x40]);
    bytes[signed..].copy_from_slice(&wire(&genesis)[79..]);
    let forged = scope
        .decode(&bytes, |forged: &AuditCheckpoint| *forged)
        .unwrap();
    assert_ne!(forged, checkpoint);
    assert!(forged.verify(origin, &key.public_key(), 0, origin).is_err());
}

/// What is signed is the transcript, never the record's encoding: a genesis
/// read back from its bytes has the digest it was signed under.
#[test]
fn the_record_encoding_does_not_define_the_signed_transcript() {
    let key = authority(7);
    let genesis = genesis(&key);
    let restored = read(&wire(&genesis)).unwrap();
    assert_eq!(restored.digest(), genesis.digest());
    restored
        .verify(genesis.log_id, genesis.installation_id, &key.public_key())
        .unwrap();
}

#[test]
fn genesis_encoding_matches_independent_blake3_vector() {
    // RFC 8032 test 1 fixes the seed/public-key pair. Pin the complete signed
    // transcript independently of the production field order and schema constant.
    let mut seed = Zeroizing::new([0; 32]);
    hex::decode_to_slice(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        &mut seed[..],
    )
    .unwrap();
    let key = AuditAuthority::from_seed(seed);
    assert_eq!(
        hex::encode(key.public_key()),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let genesis = genesis(&key);
    let transcript = hex::decode(concat!(
        "736573616d652e61756469742e67656e657369732e763100",
        "00000003",
        "00000000000000000000000000000001",
        "00000000000000000000000000000002",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    ))
    .unwrap();
    let digest = |parts: &[&[u8]]| {
        let mut digester = sesame_types::v1::Digester::new(AuditHash::Blake3);
        for part in parts {
            digester.update(part);
        }
        digester.finish()
    };
    assert_eq!(genesis.digest(), digest(&[&transcript]));
    // After an earlier history: its journal's 32 bytes last.
    let succeeding = succeeding([0x66; 32], &key);
    assert_eq!(succeeding.digest(), digest(&[&transcript, &[0x66; 32]]));
}

fn succeeding(sealed: [u8; 32], key: &AuditAuthority) -> AuditGenesis {
    AuditGenesis::succeeding(
        AuditHash::Blake3,
        log(1),
        installation(2),
        Some(sealed),
        key,
    )
    .unwrap()
}

/// What came before is signed: an origin whose earlier history is left out,
/// added or replaced does not verify under the signature it had.
#[test]
fn an_earlier_history_cannot_be_dropped_added_or_replaced() {
    let key = authority(7);
    let first = wire(&genesis(&key));
    // A first history's six fields, then `6: h'66..'`.
    let after = record(&succeeding([0x66; 32], &key));
    let sealed = |byte: u8| [&[0x06, 0x58, 0x20][..], &[byte; 32]].concat();
    assert_eq!(after[0], 0xa7);
    assert_eq!(after[143..], sealed(0x66));
    let verified = |bytes: &[u8]| {
        read(bytes)
            .unwrap()
            .verify(log(1), installation(2), &key.public_key())
            .is_ok()
    };
    assert!(verified(&first) && verified(&after));
    for (altered, bytes) in [
        ("dropped", [&[0xa6][..], &after[1..143]].concat()),
        ("replaced", [&after[..143], &sealed(0x67)].concat()),
        ("added", [&[0xa7][..], &first[1..], &sealed(0x66)].concat()),
    ] {
        assert!(!verified(&bytes), "{altered}");
    }
}

#[test]
fn signature_projection_rejects_short_and_oversized_encodings() {
    let key = authority(7);
    let genesis = genesis(&key);
    let bytes = wire(&genesis);
    // Up to key 5, then a byte string of 0, 63, 65 and 4096 bytes.
    for (head, length) in [
        (&[0x40][..], 0),
        (&[0x58, 0x3f], 63),
        (&[0x58, 0x41], 65),
        (&[0x59, 0x10, 0x00], 4096),
    ] {
        let resigned = [&bytes[..77], head, &vec![0; length]].concat();
        assert!(read(&resigned).is_err(), "{length}");
    }
    // The same field as an array of 64 numbers is no signature either: a
    // genesis holds nothing nested, so the array is refused by its depth.
    let listed = [&bytes[..77], &[0x98, 0x40][..], &[0; 64]].concat();
    assert_eq!(read(&listed), Err(DecodeError::DepthLimit));
}
