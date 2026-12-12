use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::writer::CheckpointCustody;
use sesame_types::v1::AuditHash;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use uuid::Uuid;
use zeroize::Zeroizing;

#[test]
fn historical_position_returns_original_signature_without_advancing_custody() {
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custodian = CustodyAuthority::from_seed(Zeroizing::new([8; 32]));
    let public = custodian.public_key();
    let genesis =
        AuditGenesis::create(AuditHash::Blake3, Uuid::new_v4(), Uuid::new_v4(), &signer).unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &signer).unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut custody = FileCheckpointCustody::enroll(
        file.reopen().unwrap(),
        initial.clone(),
        signer.public_key(),
        custodian,
    )
    .unwrap();
    let next = AuditCheckpoint::create(&genesis, 1, genesis.digest(), &signer).unwrap();
    custody.commit(&initial, &next).unwrap();
    let before = std::fs::read(file.path()).unwrap();
    let proof = custody.acknowledge_sequence(0).unwrap();
    assert_eq!(proof.checkpoint, initial);
    proof.verify(&public, &initial).unwrap();
    assert!(custody.acknowledge_sequence(2).is_err());
    assert_eq!(custody.retained().unwrap(), next);
    assert_eq!(std::fs::read(file.path()).unwrap(), before);
}
