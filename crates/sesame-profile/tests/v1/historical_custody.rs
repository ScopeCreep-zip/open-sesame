use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::writer::CheckpointCustody;
use sesame_types::v1::AuditHash;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use uuid::Uuid;
use zeroize::Zeroizing;

#[tokio::test]
async fn historical_position_returns_original_signature_without_advancing_custody() {
    let owner = std::sync::Arc::new(sesame_types::v1::exact::driver::Governance::start());
    let io = sesame_profile::v1::audit::provisioned::RuntimeIo::within(
        sesame_types::v1::AUDIT_READ_TIMEOUT,
    );
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custodian = CustodyAuthority::from_seed(Zeroizing::new([8; 32]));
    let public = custodian.public_key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        sesame_types::v1::AuditLogId::new(Uuid::new_v4()).unwrap(),
        sesame_types::v1::InstallationUuid::from_uuid(Uuid::new_v4()),
        &signer,
    )
    .unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &signer).unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut custody = FileCheckpointCustody::enroll(
        &owner,
        &io,
        file.reopen().unwrap(),
        initial,
        signer.public_key(),
        custodian,
    )
    .await
    .unwrap();
    let next = AuditCheckpoint::create(&genesis, 1, genesis.digest(), &signer).unwrap();
    custody.commit(&io, &initial, &next).await.unwrap();
    let before = std::fs::read(file.path()).unwrap();
    let expired =
        sesame_profile::v1::audit::provisioned::RuntimeIo::within(std::time::Duration::ZERO);
    assert!(custody.acknowledge_sequence(&expired, 0).await.is_err());
    assert_eq!(custody.retained(&io).await.unwrap(), next);
    let proof = custody.acknowledge_sequence(&io, 0).await.unwrap();
    assert_eq!(proof.checkpoint, initial);
    proof.verify(&public, &initial).unwrap();
    assert!(custody.acknowledge_sequence(&io, 2).await.is_err());
    assert_eq!(custody.retained(&io).await.unwrap(), next);
    assert_eq!(std::fs::read(file.path()).unwrap(), before);
}
