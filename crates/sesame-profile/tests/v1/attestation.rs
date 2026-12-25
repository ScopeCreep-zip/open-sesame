use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use sesame_types::v1::{AuditHash, archive};
use uuid::Uuid;
use zeroize::Zeroizing;

fn authority(byte: u8) -> AuditAuthority {
    AuditAuthority::from_seed(Zeroizing::new([byte; 32]))
}

#[test]
fn origin_is_deterministic_and_bound_to_independently_supplied_identity() {
    let key = authority(7);
    let log = Uuid::from_u128(1);
    let installation = Uuid::from_u128(2);
    let genesis = AuditGenesis::create(AuditHash::Blake3, log, installation, &key).unwrap();
    let repeated = AuditGenesis::create(AuditHash::Blake3, log, installation, &key).unwrap();
    assert_eq!(genesis, repeated);
    assert_eq!(
        genesis
            .verify(log, installation, &key.public_key())
            .unwrap(),
        genesis.digest()
    );
    assert!(
        genesis
            .verify(Uuid::from_u128(3), installation, &key.public_key())
            .is_err()
    );
    assert!(
        genesis
            .verify(log, Uuid::from_u128(3), &key.public_key())
            .is_err()
    );
    assert!(
        genesis
            .verify(log, installation, &authority(8).public_key())
            .is_err()
    );
}

#[test]
fn genesis_requires_the_current_schema_before_verification() {
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority(7),
    )
    .unwrap();
    let mut value = serde_json::to_value(&genesis).unwrap();
    assert_eq!(
        value.as_object_mut().unwrap().remove("schema_version"),
        Some(serde_json::json!(2))
    );
    assert!(archive::decode::<AuditGenesis>(value.to_string().as_bytes()).is_err());
    for version in [0, 1, 3, u32::MAX] {
        value["schema_version"] = serde_json::json!(version);
        assert!(archive::decode::<AuditGenesis>(value.to_string().as_bytes()).is_err());
    }
}

#[test]
fn origin_rejects_nil_identities_and_modified_signature() {
    let key = authority(7);
    assert!(
        AuditGenesis::create(AuditHash::Blake3, Uuid::nil(), Uuid::from_u128(2), &key).is_err()
    );
    assert!(
        AuditGenesis::create(AuditHash::Blake3, Uuid::from_u128(1), Uuid::nil(), &key).is_err()
    );
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let mut projection = serde_json::to_value(&genesis).unwrap();
    let byte = projection["signature"][0].as_u64().unwrap();
    projection["signature"][0] = serde_json::json!(byte ^ 1);
    let corrupted: AuditGenesis = archive::decode(projection.to_string().as_bytes()).unwrap();
    assert!(
        corrupted
            .verify(genesis.log_id, genesis.installation_id, &key.public_key())
            .is_err()
    );
}

#[test]
fn checkpoint_requires_exact_trusted_position_and_origin() {
    let key = authority(7);
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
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
    let another = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(3),
        genesis.installation_id,
        &key,
    )
    .unwrap();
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
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let origin = genesis.digest();
    let checkpoint = AuditCheckpoint::create(&genesis, 0, origin, &key).unwrap();
    let mut modified = checkpoint.clone();
    modified.sequence = 1;
    assert!(
        modified
            .verify(origin, &key.public_key(), 1, origin)
            .is_err()
    );
    let mut projection = serde_json::to_value(&checkpoint).unwrap();
    projection["signature"] = serde_json::to_value(&genesis).unwrap()["signature"].clone();
    let forged: AuditCheckpoint = archive::decode(projection.to_string().as_bytes()).unwrap();
    assert!(forged.verify(origin, &key.public_key(), 0, origin).is_err());
}

#[test]
fn json_projection_does_not_define_the_signed_encoding() {
    let key = authority(7);
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let projection = serde_json::to_string_pretty(&genesis).unwrap();
    let restored: AuditGenesis = archive::decode(projection.as_bytes()).unwrap();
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
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let transcript = hex::decode(concat!(
        "736573616d652e61756469742e67656e657369732e763100",
        "00000002",
        "00000000000000000000000000000001",
        "00000000000000000000000000000002",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    ))
    .unwrap();
    let mut expected = sesame_types::v1::Digester::new(AuditHash::Blake3);
    expected.update(&transcript);
    assert_eq!(genesis.digest(), expected.finish());
}

#[test]
fn signature_projection_rejects_short_and_oversized_encodings() {
    let key = authority(7);
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    for length in [0, 63, 65, 4096] {
        let mut projection = serde_json::to_value(&genesis).unwrap();
        projection["signature"] = serde_json::json!(vec![0u8; length]);
        assert!(archive::decode::<AuditGenesis>(projection.to_string().as_bytes()).is_err());
    }
}
