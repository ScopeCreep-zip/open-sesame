use std::fs::{File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::recovery::{RecoveryArchive, UncommittedTail, recover_file};
use sesame_profile::v1::audit::writer::{AuditInstallation, AuthenticatedAuditWriter};
use sesame_types::v1::AuditHash;
use sesame_types::v1::ProfileId;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use uuid::Uuid;
use zeroize::Zeroizing;

fn create(path: &std::path::Path) -> File {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).unwrap()
}

#[test]
fn uncommitted_bytes_are_durably_preserved_before_recovered_file_is_returned() {
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &key).unwrap();
    let mut records = create(&records_path);
    let original = b"{partial\xff\x00";
    records.write_all(original).unwrap();
    records.sync_all().unwrap();
    let (records, head) = recover_file(
        records,
        RecoveryArchive {
            file: create(&archive_path),
            directory: &File::open(directory.path()).unwrap(),
            tail: UncommittedTail::Remove,
        },
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &key.public_key(),
        &initial,
    )
    .unwrap();
    assert_eq!(head.sequence(), 0);
    assert_eq!(records.metadata().unwrap().len(), 0);
    assert_eq!(std::fs::read(&archive_path).unwrap(), original);
    assert_eq!(std::fs::read(&records_path).unwrap(), b"");
}

/// Recovery that may remove nothing refuses a log that runs past the
/// retained checkpoint, naming how far, and leaves the log and the archive
/// as they were; a log that ends at the checkpoint is recovered under it.
#[test]
fn a_tail_is_refused_and_left_as_it_is_where_recovery_removes_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &key).unwrap();
    let recover = |records: File, archive: File| {
        recover_file(
            records,
            RecoveryArchive {
                file: archive,
                directory: &File::open(directory.path()).unwrap(),
                tail: UncommittedTail::Refuse,
            },
            &genesis,
            genesis.log_id,
            genesis.installation_id,
            &key.public_key(),
            &initial,
        )
    };

    let mut records = create(&records_path);
    let original = b"{\"a record custody did not acknowledge\"}\n";
    records.write_all(original).unwrap();
    records.sync_all().unwrap();
    let Err(refused) = recover(records, create(&archive_path)) else {
        panic!("recovered a log past its retained checkpoint");
    };
    let said = refused.to_string();
    assert!(
        said.contains(&format!("{} bytes past", original.len())),
        "{said}"
    );
    assert!(said.contains("sequence 0"), "{said}");
    assert_eq!(std::fs::read(&records_path).unwrap(), original);
    assert_eq!(std::fs::metadata(&archive_path).unwrap().len(), 0);

    std::fs::remove_file(&records_path).unwrap();
    std::fs::remove_file(&archive_path).unwrap();
    let (_, head) = recover(create(&records_path), create(&archive_path)).unwrap();
    assert_eq!(head.sequence(), 0);
}

#[test]
fn missing_committed_history_is_never_repaired_into_an_empty_history() {
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let checkpoint = AuditCheckpoint::create(&genesis, 1, genesis.digest(), &key).unwrap();
    let mut records = create(&records_path);
    records.write_all(b"{partial").unwrap();
    records.sync_all().unwrap();
    assert!(
        recover_file(
            records,
            RecoveryArchive {
                file: create(&archive_path),
                directory: &File::open(directory.path()).unwrap(),
                tail: UncommittedTail::Remove,
            },
            &genesis,
            genesis.log_id,
            genesis.installation_id,
            &key.public_key(),
            &checkpoint
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&records_path).unwrap(), b"{partial");
    assert_eq!(std::fs::metadata(&archive_path).unwrap().len(), 0);
}

#[test]
fn recovered_writer_preserves_torn_tail_then_commits_without_reopening_records() {
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let custody_path = directory.path().join("custody");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custodian = CustodyAuthority::from_seed(Zeroizing::new([8; 32]));
    let custody_authority = custodian.public_key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &key).unwrap();
    let custody =
        FileCheckpointCustody::enroll(create(&custody_path), initial, key.public_key(), custodian)
            .unwrap();
    let mut records = create(&records_path);
    records.write_all(b"{partial").unwrap();
    records.sync_all().unwrap();
    let archive_directory = File::open(directory.path()).unwrap();
    let mut writer = AuthenticatedAuditWriter::recover(
        records,
        RecoveryArchive {
            file: create(&archive_path),
            directory: &archive_directory,
            tail: UncommittedTail::Remove,
        },
        custody,
        genesis.clone(),
        key,
        AuditInstallation {
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            custody_authority,
            hash: AuditHash::Blake3,
        },
        None,
    )
    .unwrap();
    assert_eq!(std::fs::read(&archive_path).unwrap(), b"{partial");
    assert_eq!(writer.sequence(), 0);
    assert_eq!(std::fs::read(&records_path).unwrap(), b"");
    writer
        .append(AuditAction::ProfileActivated {
            target: ProfileId::from_uuid(Uuid::from_u128(3)),
            duration_ms: 1,
        })
        .unwrap();
    let committed = writer.checkpoint().clone();
    assert_eq!(writer.sequence(), 1);
    drop(writer);
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custody = FileCheckpointCustody::open(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&custody_path)
            .unwrap(),
        genesis.digest(),
        key.public_key(),
        CustodyAuthority::from_seed(Zeroizing::new([8; 32])),
    )
    .unwrap();
    assert_eq!(custody.current(), &committed);
    assert_eq!(
        std::fs::read_to_string(records_path)
            .unwrap()
            .lines()
            .count(),
        1
    );
}

#[test]
fn foreign_installation_is_rejected_before_recovery_modifies_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custodian = CustodyAuthority::from_seed(Zeroizing::new([8; 32]));
    let custody_authority = custodian.public_key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &key).unwrap();
    let custody = FileCheckpointCustody::enroll(
        create(&directory.path().join("custody")),
        initial,
        key.public_key(),
        custodian,
    )
    .unwrap();
    let mut records = create(&records_path);
    records.write_all(b"{partial").unwrap();
    records.sync_all().unwrap();
    let archive_directory = File::open(directory.path()).unwrap();
    assert!(
        AuthenticatedAuditWriter::recover(
            records,
            RecoveryArchive {
                file: create(&archive_path),
                directory: &archive_directory,
                tail: UncommittedTail::Remove,
            },
            custody,
            genesis.clone(),
            key,
            AuditInstallation {
                log_id: genesis.log_id,
                installation_id: Uuid::from_u128(99),
                custody_authority,
                hash: AuditHash::Blake3,
            },
            None,
        )
        .is_err()
    );
    assert_eq!(std::fs::read(records_path).unwrap(), b"{partial");
    assert_eq!(std::fs::metadata(archive_path).unwrap().len(), 0);
}
