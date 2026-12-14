use std::fs::OpenOptions;
use std::io::Write;

use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::AuthenticatedAuditHead;
use sesame_profile::v1::audit::writer::{
    AuditResumeState, AuthenticatedAuditWriter, CheckpointCustody,
};
use sesame_types::v1::AuditHash;
use sesame_types::v1::ProfileId;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use uuid::Uuid;
use zeroize::Zeroizing;

fn key() -> AuditAuthority {
    AuditAuthority::from_seed(Zeroizing::new([7; 32]))
}

fn custody_key() -> CustodyAuthority {
    CustodyAuthority::from_seed(Zeroizing::new([8; 32]))
}

fn open(path: &std::path::Path) -> std::fs::File {
    OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .unwrap()
}

#[test]
fn writer_and_real_checkpoint_journal_resume_authenticated_history() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("checkpoints.jsonl");
    let authority = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &authority).unwrap();
    let custody = FileCheckpointCustody::enroll(
        open(&path),
        initial.clone(),
        authority.public_key(),
        custody_key(),
    )
    .unwrap();
    let head = AuthenticatedAuditHead::verify(
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &authority.public_key(),
        &initial,
        "",
    )
    .unwrap();
    let records_path = directory.path().join("records.jsonl");
    let mut writer = AuthenticatedAuditWriter::resume(
        open(&records_path),
        custody,
        genesis.clone(),
        authority,
        custody_key().public_key(),
        AuditResumeState {
            head,
            checkpoint: initial,
        },
        None,
    )
    .unwrap();
    writer
        .append(AuditAction::ProfileActivated {
            target: ProfileId::from_uuid(Uuid::from_u128(3)),
            duration_ms: 1,
        })
        .unwrap();
    assert_eq!(writer.sequence(), 1);
    let checkpoint = writer.checkpoint().clone();
    drop(writer);
    let custody =
        FileCheckpointCustody::open(open(&path), origin, key().public_key(), custody_key())
            .unwrap();
    assert_eq!(custody.current(), &checkpoint);
    let records = std::fs::read_to_string(&records_path).unwrap();
    let recovered = AuthenticatedAuditHead::verify(
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &key().public_key(),
        custody.current(),
        &records,
    )
    .unwrap();
    assert_eq!(recovered.sequence(), 1);
    assert!(
        AuthenticatedAuditHead::verify(
            &genesis,
            genesis.log_id,
            genesis.installation_id,
            &key().public_key(),
            custody.current(),
            ""
        )
        .is_err()
    );
}

#[test]
fn custody_rejects_concurrent_open_stale_commit_and_partial_tail() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("checkpoints.jsonl");
    let authority = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &authority).unwrap();
    let mut custody = FileCheckpointCustody::enroll(
        open(&path),
        initial.clone(),
        authority.public_key(),
        custody_key(),
    )
    .unwrap();
    assert!(
        FileCheckpointCustody::open(open(&path), origin, authority.public_key(), custody_key())
            .is_err()
    );
    let next = AuditCheckpoint::create(&genesis, 1, origin, &authority).unwrap();
    custody.commit(&initial, &next).unwrap();
    let committed_length = std::fs::metadata(&path).unwrap().len();
    custody.commit(&initial, &next).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), committed_length);
    let conflicting = AuditCheckpoint::create(
        &genesis,
        1,
        sesame_profile::v1::audit::history::link_digest(origin, origin, 1, b"conflicting").unwrap(),
        &authority,
    )
    .unwrap();
    assert!(custody.commit(&initial, &conflicting).is_err());
    drop(custody);
    let mut file = open(&path);
    file.write_all(b"{partial").unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(
        FileCheckpointCustody::open(open(&path), origin, authority.public_key(), custody_key())
            .is_err()
    );
}

#[test]
fn empty_journal_cannot_be_mistaken_for_enrolled_custody() {
    let file = tempfile::tempfile().unwrap();
    let authority = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority,
    )
    .unwrap();
    assert!(
        FileCheckpointCustody::open(
            file,
            genesis.digest(),
            authority.public_key(),
            custody_key()
        )
        .is_err()
    );
}

#[test]
fn acknowledgement_retry_after_reopen_requires_the_actual_retained_predecessor() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("checkpoints.jsonl");
    let authority = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &authority).unwrap();
    let first_digest =
        sesame_profile::v1::audit::history::link_digest(origin, origin, 1, b"first").unwrap();
    let first = AuditCheckpoint::create(&genesis, 1, first_digest, &authority).unwrap();
    let second_digest =
        sesame_profile::v1::audit::history::link_digest(origin, first_digest, 2, b"second")
            .unwrap();
    let second = AuditCheckpoint::create(&genesis, 2, second_digest, &authority).unwrap();
    let mut custody = FileCheckpointCustody::enroll(
        open(&path),
        initial.clone(),
        authority.public_key(),
        custody_key(),
    )
    .unwrap();
    custody.commit(&initial, &first).unwrap();
    custody.commit(&first, &second).unwrap();
    drop(custody);
    let length = std::fs::metadata(&path).unwrap().len();
    let mut custody =
        FileCheckpointCustody::open(open(&path), origin, authority.public_key(), custody_key())
            .unwrap();
    let forged_predecessor = AuditCheckpoint::create(&genesis, 1, origin, &authority).unwrap();
    assert!(custody.commit(&forged_predecessor, &second).is_err());
    custody.commit(&first, &second).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), length);
    assert_eq!(custody.current(), &second);
}
