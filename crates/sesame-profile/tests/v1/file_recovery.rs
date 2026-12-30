use std::fs::{File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::HistoryIdentity;
use sesame_profile::v1::audit::provisioned::RuntimeIo;
use sesame_profile::v1::audit::recovery::{RecoveryArchive, UncommittedTail, recover_file};
use sesame_profile::v1::audit::writer::{
    AuditInstallation, AuthenticatedAuditWriter, SigningHistory,
};
use sesame_types::v1::AuditHash;
use sesame_types::v1::ProfileId;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::log_frame::{Frame, Replay, Step};
use sesame_types::v1::{AuditCheckpoint, AuditFrame, AuditGenesis, AuditSigner};
use sesame_types::v1::{AuditLogId, InstallationUuid};
use uuid::Uuid;
use zeroize::Zeroizing;

fn genesis(key: &AuditAuthority) -> AuditGenesis {
    AuditGenesis::create(
        AuditHash::Blake3,
        AuditLogId::new(Uuid::from_u128(1)).unwrap(),
        InstallationUuid::from_uuid(Uuid::from_u128(2)),
        key,
    )
    .unwrap()
}

/// A record cut short while it was written: a header that states 200 bytes
/// and nine of them, two of which are no text.
const TORN: &[u8] = b"\xc8\0\0\0\0\0\0\0partial\xff\x00";

fn create(path: &std::path::Path) -> File {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).unwrap()
}

#[tokio::test]
async fn uncommitted_bytes_are_durably_preserved_before_recovered_file_is_returned() {
    let owner = Governance::start();
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = genesis(&key);
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &key).unwrap();
    let mut records = create(&records_path);
    let original = TORN;
    records.write_all(original).unwrap();
    records.sync_all().unwrap();
    let (records, head) = recover_file(
        &owner,
        &io,
        records,
        RecoveryArchive {
            file: create(&archive_path),
            directory: File::open(directory.path()).unwrap(),
            tail: UncommittedTail::Remove,
        },
        HistoryIdentity {
            genesis: &genesis,
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            authority: &key.public_key(),
        },
        &initial,
    )
    .await
    .unwrap();
    assert_eq!(head.sequence(), 0);
    assert_eq!(records.metadata().unwrap().len(), 0);
    assert_eq!(std::fs::read(&archive_path).unwrap(), original);
    assert_eq!(std::fs::read(&records_path).unwrap(), b"");
}

#[tokio::test]
async fn a_foreign_frame_after_an_admitted_tail_prevents_even_the_archive_write() {
    let owner = Governance::start();
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = genesis(&key);
    let checkpoint = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &key).unwrap();
    let identity = HistoryIdentity {
        genesis: &genesis,
        log_id: genesis.log_id,
        installation_id: genesis.installation_id,
        authority: &key.public_key(),
    };
    // An entry with no agent: five fields, the last its schema, `05 03`.
    let current = sesame_types::v1::exact::encode_frame(
        &owner.scope::<AuditFrame>(),
        &sesame_profile::v1::AuditEntry::new(
            1,
            2,
            AuditAction::PostureEvaluated {
                composite: sesame_types::v1::PerMille::try_from(500).unwrap(),
            },
            [0xab; 32],
            None,
        ),
    )
    .unwrap();
    let payload = current.payload();
    let (fields, schema) = payload.split_at(payload.len() - 2);
    assert_eq!((fields[0], schema), (0xa5, &[0x05, 0x03][..]));
    let restated = |schema: &[u8]| {
        let mut payload = [fields, schema].concat();
        if schema.is_empty() {
            payload[0] = 0xa4;
        }
        Frame::holding(&payload, AuditFrame::LIMIT).unwrap()
    };
    // No schema, the one before, the one after, none stated, and this one.
    for schema in [
        &[][..],
        &[0x05, 0x02],
        &[0x05, 0x04],
        &[0x05, 0xf6],
        &[0x05, 0x03],
    ] {
        let directory = tempfile::tempdir().unwrap();
        let records_path = directory.path().join("records");
        let archive_path = directory.path().join("archive");
        let frame = restated(schema);
        let is_current = frame.stored() == current.stored();
        let original = [current.stored(), frame.stored(), TORN].concat();
        let mut records = create(&records_path);
        records.write_all(&original).unwrap();
        drop(records);
        drop(create(&archive_path));
        for _ in 0..2 {
            let open = |path: &std::path::Path| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .unwrap()
            };
            let recovered = recover_file(
                &owner,
                &RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT),
                open(&records_path),
                RecoveryArchive {
                    file: open(&archive_path),
                    directory: File::open(directory.path()).unwrap(),
                    tail: UncommittedTail::Remove,
                },
                identity,
                &checkpoint,
            )
            .await;
            if is_current {
                assert_eq!(recovered.unwrap().1.sequence(), 0);
                assert_eq!(std::fs::read(&archive_path).unwrap(), original);
                assert_eq!(std::fs::metadata(&records_path).unwrap().len(), 0);
                break;
            }
            assert!(matches!(
                recovered,
                Err(sesame_types::v1::Error::InvalidRecord { .. })
            ));
            assert_eq!(std::fs::read(&records_path).unwrap(), original);
            assert_eq!(std::fs::metadata(&archive_path).unwrap().len(), 0);
        }
    }
}

/// Recovery that may remove nothing refuses a log that runs past the
/// retained checkpoint, naming how far, and leaves the log and the archive
/// as they were; a log that ends at the checkpoint is recovered under it.
#[tokio::test]
async fn a_tail_is_refused_and_left_as_it_is_where_recovery_removes_nothing() {
    let owner = Governance::start();
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = genesis(&key);
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &key).unwrap();
    let recover = async |records: File, archive: File| {
        recover_file(
            &owner,
            &io,
            records,
            RecoveryArchive {
                file: archive,
                directory: File::open(directory.path()).unwrap(),
                tail: UncommittedTail::Refuse,
            },
            HistoryIdentity {
                genesis: &genesis,
                log_id: genesis.log_id,
                installation_id: genesis.installation_id,
                authority: &key.public_key(),
            },
            &initial,
        )
        .await
    };

    let mut records = create(&records_path);
    // A whole record custody did not acknowledge.
    let unacknowledged = Frame::holding(b"not acknowledged", AuditFrame::LIMIT).unwrap();
    let original = unacknowledged.stored();
    records.write_all(original).unwrap();
    records.sync_all().unwrap();
    let Err(refused) = recover(records, create(&archive_path)).await else {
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
    let (_, head) = recover(create(&records_path), create(&archive_path))
        .await
        .unwrap();
    assert_eq!(head.sequence(), 0);
}

#[tokio::test]
async fn missing_committed_history_is_never_repaired_into_an_empty_history() {
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = genesis(&key);
    let checkpoint = AuditCheckpoint::create(&genesis, 1, genesis.digest(), &key).unwrap();
    let mut records = create(&records_path);
    records.write_all(TORN).unwrap();
    records.sync_all().unwrap();
    assert!(
        recover_file(
            &Governance::start(),
            &RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT),
            records,
            RecoveryArchive {
                file: create(&archive_path),
                directory: File::open(directory.path()).unwrap(),
                tail: UncommittedTail::Remove,
            },
            HistoryIdentity {
                genesis: &genesis,
                log_id: genesis.log_id,
                installation_id: genesis.installation_id,
                authority: &key.public_key()
            },
            &checkpoint
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(&records_path).unwrap(), TORN);
    assert_eq!(std::fs::metadata(&archive_path).unwrap().len(), 0);
}

#[tokio::test]
async fn recovered_writer_preserves_torn_tail_then_commits_without_reopening_records() {
    let owner = std::sync::Arc::new(Governance::start());
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let custody_path = directory.path().join("custody");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custodian = CustodyAuthority::from_seed(Zeroizing::new([8; 32]));
    let custody_authority = custodian.public_key();
    let genesis = genesis(&key);
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &key).unwrap();
    let custody = FileCheckpointCustody::enroll(
        &owner,
        &io,
        create(&custody_path),
        initial,
        key.public_key(),
        custodian,
    )
    .await
    .unwrap();
    let mut records = create(&records_path);
    records.write_all(TORN).unwrap();
    records.sync_all().unwrap();
    let archive_directory = File::open(directory.path()).unwrap();
    let mut writer = AuthenticatedAuditWriter::recover(
        &owner,
        &io,
        records,
        RecoveryArchive {
            file: create(&archive_path),
            directory: archive_directory,
            tail: UncommittedTail::Remove,
        },
        custody,
        SigningHistory {
            genesis,
            authority: key,
            agent: None,
        },
        AuditInstallation {
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            custody_authority,
            hash: AuditHash::Blake3,
        },
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&archive_path).unwrap(), TORN);
    assert_eq!(writer.sequence(), 0);
    assert_eq!(std::fs::read(&records_path).unwrap(), b"");
    writer
        .append(
            &io,
            AuditAction::ProfileActivated {
                target: ProfileId::from_uuid(Uuid::from_u128(3)),
                duration_ms: 1,
            },
        )
        .await
        .unwrap();
    let committed = *writer.checkpoint();
    assert_eq!(writer.sequence(), 1);
    drop(writer);
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custody = FileCheckpointCustody::open(
        &owner,
        &io,
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&custody_path)
            .unwrap(),
        genesis.digest(),
        key.public_key(),
        CustodyAuthority::from_seed(Zeroizing::new([8; 32])),
    )
    .await
    .unwrap();
    assert_eq!(custody.current(), &committed);
    // One whole record, and nothing after it.
    let contents = std::fs::read(records_path).unwrap();
    let mut log = Replay::new(&contents[..], u64::MAX);
    assert!(matches!(log.read(AuditFrame::LIMIT), Ok(Step::Complete(_))));
    assert!(matches!(log.read(AuditFrame::LIMIT), Ok(Step::End)));
}

struct ForbiddenCustody;

impl sesame_profile::v1::audit::writer::CheckpointCustody<RuntimeIo> for ForbiddenCustody {
    fn retained(
        &mut self,
        _: &RuntimeIo,
    ) -> impl Future<Output = sesame_types::v1::Result<AuditCheckpoint>> {
        std::future::poll_fn(|_| panic!("requested a checkpoint for a foreign installation"))
    }

    fn commit(
        &mut self,
        _: &RuntimeIo,
        _: &AuditCheckpoint,
        _: &AuditCheckpoint,
    ) -> impl Future<Output = sesame_types::v1::Result<sesame_types::v1::CustodyAcknowledgement>>
    {
        std::future::poll_fn(|_| panic!("committed a checkpoint for a foreign installation"))
    }
}

#[tokio::test]
async fn foreign_installation_is_rejected_before_custody_or_repair() {
    let owner = std::sync::Arc::new(Governance::start());
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let archive_path = directory.path().join("archive");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custodian = CustodyAuthority::from_seed(Zeroizing::new([8; 32]));
    let custody_authority = custodian.public_key();
    let genesis = genesis(&key);
    let mut records = create(&records_path);
    records.write_all(TORN).unwrap();
    records.sync_all().unwrap();
    let archive_directory = File::open(directory.path()).unwrap();
    assert!(
        AuthenticatedAuditWriter::recover(
            &owner,
            &io,
            records,
            RecoveryArchive {
                file: create(&archive_path),
                directory: archive_directory,
                tail: UncommittedTail::Remove,
            },
            ForbiddenCustody,
            SigningHistory {
                genesis,
                authority: key,
                agent: None,
            },
            AuditInstallation {
                log_id: genesis.log_id,
                installation_id: InstallationUuid::from_uuid(Uuid::from_u128(99)),
                custody_authority,
                hash: AuditHash::Blake3,
            },
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(records_path).unwrap(), TORN);
    assert_eq!(std::fs::metadata(archive_path).unwrap().len(), 0);
}
