use std::fs::{File, OpenOptions};
use std::io::{self, Write};

use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::AuthenticatedAuditHead;
use sesame_profile::v1::audit::writer::{
    AuditRecordSink, AuditResumeState, AuthenticatedAuditWriter, CheckpointCustody,
};
use sesame_types::v1::AuditHash;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner, CustodyAcknowledgement};
use sesame_types::v1::{Error, ProfileId, Result};
use uuid::Uuid;
use zeroize::Zeroizing;

struct LostAcknowledgement {
    inner: FileCheckpointCustody,
    lose_next: bool,
}

impl CheckpointCustody for LostAcknowledgement {
    fn retained(&mut self) -> Result<AuditCheckpoint> {
        self.inner.retained()
    }

    fn commit(
        &mut self,
        expected: &AuditCheckpoint,
        next: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement> {
        let acknowledgement = self.inner.commit(expected, next)?;
        if std::mem::take(&mut self.lose_next) {
            return Err(Error::Other(
                "injected acknowledgement loss after durable commit".into(),
            ));
        }
        Ok(acknowledgement)
    }
}

fn custody_key() -> CustodyAuthority {
    CustodyAuthority::from_seed(Zeroizing::new([8; 32]))
}

fn open(path: &std::path::Path) -> File {
    OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .unwrap()
}

fn action() -> AuditAction {
    AuditAction::ProfileActivated {
        target: ProfileId::from_uuid(Uuid::from_u128(3)),
        duration_ms: 1,
    }
}

#[test]
fn lost_acknowledgement_reconciles_without_duplicate_record_and_survives_reopen() {
    let directory = tempfile::tempdir().unwrap();
    let records = directory.path().join("records");
    let checkpoints = directory.path().join("checkpoints");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let public = key.public_key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &key).unwrap();
    let custody = LostAcknowledgement {
        inner: FileCheckpointCustody::enroll(
            open(&checkpoints),
            initial.clone(),
            public,
            custody_key(),
        )
        .unwrap(),
        lose_next: true,
    };
    let head = AuthenticatedAuditHead::verify(
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &public,
        &initial,
        "",
    )
    .unwrap();
    let mut writer = AuthenticatedAuditWriter::resume(
        open(&records),
        custody,
        genesis.clone(),
        key,
        custody_key().public_key(),
        AuditResumeState {
            head,
            checkpoint: initial,
        },
        None,
    )
    .unwrap();
    assert!(writer.append(action()).is_err());
    assert_eq!(writer.sequence(), 0);
    let persisted = std::fs::read(&records).unwrap();
    assert!(
        writer
            .append_and_reconcile(AuditAction::ProfileActivated {
                target: ProfileId::from_uuid(Uuid::from_u128(99)),
                duration_ms: 1,
            })
            .is_err()
    );
    assert_eq!(std::fs::read(&records).unwrap(), persisted);
    assert!(writer.append(action()).is_err());
    let receipt = writer.reconcile_checkpoint().unwrap().unwrap();
    assert_eq!(
        receipt
            .verify(
                &genesis,
                genesis.log_id,
                genesis.installation_id,
                &public,
                &custody_key().public_key()
            )
            .unwrap()
            .sequence,
        1
    );
    assert!(writer.reconcile_checkpoint().unwrap().is_none());
    assert_eq!(writer.sequence(), 1);
    assert_eq!(std::fs::read(&records).unwrap(), persisted);
    let receipt = writer.append_and_reconcile(action()).unwrap();
    assert_eq!(receipt.checkpoint().sequence, 2);
    let final_checkpoint = writer.checkpoint().clone();
    drop(writer);
    let custody =
        FileCheckpointCustody::open(open(&checkpoints), origin, public, custody_key()).unwrap();
    assert_eq!(custody.current(), &final_checkpoint);
    let contents = std::fs::read_to_string(&records).unwrap();
    let verified = AuthenticatedAuditHead::verify(
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &public,
        custody.current(),
        &contents,
    )
    .unwrap();
    assert_eq!(verified.sequence(), 2);
}

struct InterruptedSink(File);

impl AuditRecordSink for InterruptedSink {
    fn persist_record(&mut self, record: &[u8]) -> io::Result<()> {
        self.0.write_all(&record[..record.len() / 2])?;
        self.0.sync_all()?;
        Err(io::Error::other(
            "injected failure after durable partial write",
        ))
    }
}

#[test]
fn partial_record_cannot_advance_custody_or_be_retried_as_a_checkpoint() {
    let directory = tempfile::tempdir().unwrap();
    let records = directory.path().join("records");
    let checkpoints = directory.path().join("checkpoints");
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let public = key.public_key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &key).unwrap();
    let custody =
        FileCheckpointCustody::enroll(open(&checkpoints), initial.clone(), public, custody_key())
            .unwrap();
    let head = AuthenticatedAuditHead::verify(
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &public,
        &initial,
        "",
    )
    .unwrap();
    let mut writer = AuthenticatedAuditWriter::resume(
        InterruptedSink(open(&records)),
        custody,
        genesis.clone(),
        key,
        custody_key().public_key(),
        AuditResumeState {
            head,
            checkpoint: initial.clone(),
        },
        None,
    )
    .unwrap();
    assert!(writer.append_and_reconcile(action()).is_err());
    let partial = std::fs::read(&records).unwrap();
    assert!(!partial.is_empty());
    assert!(writer.reconcile_checkpoint().is_err());
    assert!(writer.append(action()).is_err());
    assert_eq!(std::fs::read(&records).unwrap(), partial);
    assert_eq!(writer.sequence(), 0);
    drop(writer);
    let custody =
        FileCheckpointCustody::open(open(&checkpoints), origin, public, custody_key()).unwrap();
    assert_eq!(custody.current(), &initial);
    let mut reader = std::io::BufReader::new(open(&records));
    let recovery = AuthenticatedAuditHead::recover(
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &public,
        custody.current(),
        &mut reader,
    )
    .unwrap();
    assert_eq!(recovery.committed_bytes, 0);
    assert!(recovery.has_uncommitted_tail);
}
