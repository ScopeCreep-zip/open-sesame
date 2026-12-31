use sesame_profile::v1::audit::provisioned::{AuditIo, RuntimeIo};
use sesame_types::v1::exact::driver::Governance;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::sync::{Arc, OnceLock};

use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, HistoryIdentity};
use sesame_profile::v1::audit::writer::{
    AuditRecordSink, AuditResumeState, AuthenticatedAuditWriter, CheckpointCustody, SigningHistory,
};
use sesame_types::v1::AuditHash;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner, CustodyAcknowledgement};
use sesame_types::v1::{Error, ProfileId, Result};
use uuid::Uuid;
use zeroize::Zeroizing;

struct LostAcknowledgement {
    inner: FileCheckpointCustody,
    loss: Option<Loss>,
}

enum Loss {
    Error,
    Suspend(tokio::sync::oneshot::Sender<()>),
}

impl<I: AuditIo> CheckpointCustody<I> for LostAcknowledgement {
    async fn retained(&mut self, io: &I) -> Result<AuditCheckpoint> {
        self.inner.retained(io).await
    }

    async fn commit(
        &mut self,
        io: &I,
        expected: &AuditCheckpoint,
        next: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement> {
        let acknowledgement = self.inner.commit(io, expected, next).await?;
        match self.loss.take() {
            Some(Loss::Error) => Err(Error::Other(
                "injected acknowledgement loss after durable commit".into(),
            )),
            Some(Loss::Suspend(signal)) => {
                signal.send(()).unwrap();
                std::future::pending().await
            }
            None => Ok(acknowledgement),
        }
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

/// A sink that keeps the first record it was given, as it was given.
struct ObservedSink {
    file: File,
    first: Arc<OnceLock<Vec<u8>>>,
}

impl AuditRecordSink for ObservedSink {
    fn persist_record(&mut self, record: &sesame_types::v1::log_frame::Frame) -> io::Result<()> {
        self.first.get_or_init(|| record.stored().to_vec());
        self.file.persist_record(record)
    }
}

struct History {
    key: AuditAuthority,
    genesis: AuditGenesis,
    custody: FileCheckpointCustody,
    replay: AuditResumeState,
}

async fn enroll(owner: &Arc<Governance>, checkpoints: &std::path::Path) -> History {
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let public = key.public_key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        sesame_types::v1::AuditLogId::new(Uuid::from_u128(1)).unwrap(),
        sesame_types::v1::InstallationUuid::from_uuid(Uuid::from_u128(2)),
        &key,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &key).unwrap();
    let custody = FileCheckpointCustody::enroll(
        owner,
        &io,
        open(checkpoints),
        initial,
        public,
        custody_key(),
    )
    .await
    .unwrap();
    let head = AuthenticatedAuditHead::verify(
        owner,
        &io,
        HistoryIdentity {
            genesis: &genesis,
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            authority: &public,
        },
        &initial,
        &[],
    )
    .await
    .unwrap();
    History {
        key,
        genesis,
        custody,
        replay: AuditResumeState {
            head,
            checkpoint: initial,
        },
    }
}

#[tokio::test]
async fn cancelled_acknowledgement_keeps_the_durable_frame_for_reconciliation() {
    let directory = tempfile::tempdir().unwrap();
    let owner = Arc::new(Governance::start());
    let checkpoints = directory.path().join("checkpoints");
    let records = directory.path().join("records");
    let History {
        key,
        genesis,
        custody,
        replay,
    } = enroll(&owner, &checkpoints).await;
    let (signal, durable) = tokio::sync::oneshot::channel();
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT);
    let mut writer = AuthenticatedAuditWriter::resume(
        &owner,
        &io,
        open(&records),
        LostAcknowledgement {
            inner: custody,
            loss: Some(Loss::Suspend(signal)),
        },
        SigningHistory {
            genesis,
            authority: key,
            agent: None,
        },
        custody_key().public_key(),
        replay,
    )
    .await
    .unwrap();
    tokio::select! {
        result = writer.append(&io, action()) => panic!("unexpected acknowledgement: {result:?}"),
        ready = durable => ready.unwrap(),
    }
    let persisted = std::fs::read(&records).unwrap();
    let committed = std::fs::read(&checkpoints).unwrap();
    assert_eq!(writer.sequence(), 0);
    assert!(writer.append(&io, action()).await.is_err());
    let receipt = writer.reconcile_checkpoint(&io).await.unwrap().unwrap();
    // The receipt's record is the one persisted, byte for byte as stored.
    assert_eq!(receipt.proof().record.stored().unwrap().stored(), persisted);
    assert_eq!(writer.sequence(), 1);
    assert_eq!(std::fs::read(records).unwrap(), persisted);
    assert_eq!(std::fs::read(checkpoints).unwrap(), committed);
}

#[tokio::test]
async fn lost_acknowledgement_reconciles_without_duplicate_record_and_survives_reopen() {
    let owner = Arc::new(Governance::start());
    let directory = tempfile::tempdir().unwrap();
    let records = directory.path().join("records");
    let checkpoints = directory.path().join("checkpoints");
    let History {
        key,
        genesis,
        custody,
        replay,
    } = enroll(&owner, &checkpoints).await;
    let public = key.public_key();
    let origin = genesis.digest();
    let first = Arc::new(OnceLock::new());
    let identity = HistoryIdentity {
        genesis: &genesis,
        log_id: genesis.log_id,
        installation_id: genesis.installation_id,
        authority: &public,
    };
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT);
    let mut writer = AuthenticatedAuditWriter::resume(
        &owner,
        &io,
        ObservedSink {
            file: open(&records),
            first: Arc::clone(&first),
        },
        LostAcknowledgement {
            inner: custody,
            loss: Some(Loss::Error),
        },
        SigningHistory {
            genesis,
            authority: key,
            agent: None,
        },
        custody_key().public_key(),
        replay,
    )
    .await
    .unwrap();
    assert!(writer.append(&io, action()).await.is_err());
    assert_eq!(writer.sequence(), 0);
    let persisted = std::fs::read(&records).unwrap();
    assert!(
        writer
            .append_and_reconcile(
                &io,
                AuditAction::ProfileActivated {
                    target: ProfileId::from_uuid(Uuid::from_u128(99)),
                    duration_ms: 1,
                }
            )
            .await
            .is_err()
    );
    assert_eq!(std::fs::read(&records).unwrap(), persisted);
    assert!(writer.append(&io, action()).await.is_err());
    let receipt = writer.reconcile_checkpoint(&io).await.unwrap().unwrap();
    // What the sink was given, what the log holds and what the receipt
    // carries are one record: nothing was encoded a second time.
    let frame = receipt.proof().record.stored().unwrap();
    assert_eq!(frame.stored(), first.get().unwrap().as_slice());
    assert_eq!(frame.stored(), persisted.as_slice());
    assert_eq!(
        receipt
            .verify(identity, &custody_key().public_key())
            .unwrap()
            .sequence,
        1
    );
    assert!(writer.reconcile_checkpoint(&io).await.unwrap().is_none());
    assert_eq!(writer.sequence(), 1);
    assert_eq!(std::fs::read(&records).unwrap(), persisted);
    let receipt = writer.append_and_reconcile(&io, action()).await.unwrap();
    assert_eq!(receipt.checkpoint().sequence, 2);
    let final_checkpoint = *writer.checkpoint();
    drop(writer);
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let custody = FileCheckpointCustody::open(
        &owner,
        &io,
        open(&checkpoints),
        origin,
        public,
        custody_key(),
    )
    .await
    .unwrap();
    assert_eq!(custody.current(), &final_checkpoint);
    let contents = std::fs::read(&records).unwrap();
    let verified =
        AuthenticatedAuditHead::verify(&owner, &io, identity, custody.current(), &contents)
            .await
            .unwrap();
    assert_eq!(verified.sequence(), 2);
}

struct InterruptedSink(File);

impl AuditRecordSink for InterruptedSink {
    fn persist_record(&mut self, record: &sesame_types::v1::log_frame::Frame) -> io::Result<()> {
        // Half of a whole stored record: its header and part of its payload.
        let record = record.stored();
        assert_eq!(record.len() % 8, 0);
        self.0.write_all(&record[..record.len() / 2])?;
        self.0.sync_all()?;
        Err(io::Error::other(
            "injected failure after durable partial write",
        ))
    }
}

#[tokio::test]
async fn partial_record_cannot_advance_custody_or_be_retried_as_a_checkpoint() {
    let owner = Arc::new(Governance::start());
    let directory = tempfile::tempdir().unwrap();
    let records = directory.path().join("records");
    let checkpoints = directory.path().join("checkpoints");
    let History {
        key,
        genesis,
        custody,
        replay,
    } = enroll(&owner, &checkpoints).await;
    let public = key.public_key();
    let origin = genesis.digest();
    let initial = replay.checkpoint;
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT);
    let mut writer = AuthenticatedAuditWriter::resume(
        &owner,
        &io,
        InterruptedSink(open(&records)),
        custody,
        SigningHistory {
            genesis,
            authority: key,
            agent: None,
        },
        custody_key().public_key(),
        replay,
    )
    .await
    .unwrap();
    assert!(writer.append_and_reconcile(&io, action()).await.is_err());
    let partial = std::fs::read(&records).unwrap();
    assert_ne!(partial.len(), 0);
    // Its header states more than the file holds: a record cut short.
    let mut torn = sesame_types::v1::log_frame::Replay::new(&partial[..], u64::MAX);
    assert!(
        matches!(
            torn.read(sesame_types::v1::AuditFrame::LIMIT),
            Ok(sesame_types::v1::log_frame::Step::Incomplete(_))
        ),
        "partial append completed a frame"
    );
    assert!(writer.reconcile_checkpoint(&io).await.is_err());
    assert!(writer.append(&io, action()).await.is_err());
    assert_eq!(std::fs::read(&records).unwrap(), partial);
    assert_eq!(writer.sequence(), 0);
    drop(writer);
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let custody = FileCheckpointCustody::open(
        &owner,
        &io,
        open(&checkpoints),
        origin,
        public,
        custody_key(),
    )
    .await
    .unwrap();
    assert_eq!(custody.current(), &initial);
    let reader = std::io::BufReader::new(open(&records));
    let recovery = AuthenticatedAuditHead::recover(
        &owner,
        &io,
        HistoryIdentity {
            genesis: &genesis,
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            authority: &public,
        },
        custody.current(),
        reader,
    )
    .await
    .unwrap();
    assert_eq!(recovery.committed_bytes, 0);
    assert!(recovery.has_uncommitted_tail);
}
