use std::fs::{File, OpenOptions};

use sesame_profile::v1::AuditAction;
use sesame_profile::v1::AuditEntry;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, HistoryIdentity};
use sesame_profile::v1::audit::provisioned::{AuditIo, RuntimeIo};
use sesame_profile::v1::audit::receipt::{ExecutionExpectation, Receipt};
use sesame_profile::v1::audit::writer::{
    AuditResumeState, AuthenticatedAuditWriter, SigningHistory,
};
use sesame_types::v1::exact::driver::{Contract, Governance};
use sesame_types::v1::exact::test_seams::refuses;
use sesame_types::v1::log_frame::{Frame, Replay, Step};
use sesame_types::v1::{
    AuditCheckpoint, AuditFrame, AuditGenesis, AuditHash, AuditLogId, AuditReceipt, AuditSigner,
    InstallationUuid, exact,
};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, ProfileId, TransitionExecution, TransitionId, TransitionIntent,
    TransitionOutcome, TrustProfileName,
};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

type Writer = AuthenticatedAuditWriter<File, FileCheckpointCustody>;

struct Fixture {
    owner: Arc<Governance>,
    directory: tempfile::TempDir,
    writer: Writer,
    genesis: AuditGenesis,
    log_key: [u8; 32],
    custody_key: [u8; 32],
    execution: TransitionExecution,
    receipt: Receipt,
}

fn open(path: &std::path::Path) -> File {
    OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .unwrap()
}

fn custody_signer() -> CustodyAuthority {
    CustodyAuthority::from_seed(Zeroizing::new([8; 32]))
}

async fn fixture() -> Fixture {
    fixture_with_log(open).await
}

async fn fixture_with_log(open_log: fn(&std::path::Path) -> File) -> Fixture {
    let owner = Arc::new(Governance::start());
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let directory = tempfile::tempdir().unwrap();
    let authority = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let log_key = authority.public_key();
    let custody_key = custody_signer().public_key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        AuditLogId::new(Uuid::from_u128(1)).unwrap(),
        InstallationUuid::from_uuid(Uuid::from_u128(2)),
        &authority,
    )
    .unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority).unwrap();
    let custody = FileCheckpointCustody::enroll(
        &owner,
        &io,
        open(&directory.path().join("checkpoints")),
        initial,
        log_key,
        custody_signer(),
    )
    .await
    .unwrap();
    let head = AuthenticatedAuditHead::verify(
        &owner,
        &io,
        HistoryIdentity {
            genesis: &genesis,
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            authority: &log_key,
        },
        &initial,
        &[],
    )
    .await
    .unwrap();
    let mut writer = Writer::resume(
        &owner,
        &io,
        open_log(&directory.path().join("records")),
        custody,
        SigningHistory {
            genesis,
            authority,
            agent: None,
        },
        custody_key,
        AuditResumeState {
            head,
            checkpoint: initial,
        },
    )
    .await
    .unwrap();
    let intent = TransitionIntent {
        operation_id: TransitionId::new(Uuid::from_u128(3)).unwrap(),
        target: ProfileId::from_uuid(Uuid::from_u128(4)),
        profile: TrustProfileName::try_from("work").unwrap(),
        requested_by: DaemonId::new(),
        desired: ProfileAvailability::Active,
        compensates: None,
    };
    let execution = TransitionExecution {
        intent,
        executor: DaemonId::new(),
        actual: ProfileAvailability::Active,
        outcome: TransitionOutcome::Applied,
    };
    let receipt = writer
        .append(
            &io,
            AuditAction::ProfileTransitionExecuted {
                execution: execution.clone(),
            },
        )
        .await
        .unwrap();
    Fixture {
        owner,
        directory,
        writer,
        genesis,
        log_key,
        custody_key,
        execution,
        receipt,
    }
}

fn budget() -> RuntimeIo {
    RuntimeIo::within(sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT)
}

#[derive(Clone)]
struct Suspended;

impl AuditIo for Suspended {
    fn deadline(&self) -> impl Future<Output = ()> {
        std::future::pending()
    }

    fn blocking<T: Send + 'static>(
        &self,
        _: impl FnOnce() -> sesame_types::v1::Result<T> + Send + 'static,
    ) -> impl Future<Output = sesame_types::v1::Result<T>> {
        std::future::pending()
    }
}

impl Fixture {
    fn identity(&self) -> HistoryIdentity<'_> {
        HistoryIdentity {
            genesis: &self.genesis,
            log_id: self.genesis.log_id,
            installation_id: self.genesis.installation_id,
            authority: &self.log_key,
        }
    }

    fn verify<'a, R: std::borrow::Borrow<AuditReceipt>>(
        &self,
        receipt: &'a Receipt<R>,
        intent: &TransitionIntent,
        executor: DaemonId,
    ) -> sesame_types::v1::Result<&'a TransitionExecution> {
        receipt.verify_execution(
            self.identity(),
            &self.custody_key,
            ExecutionExpectation { intent, executor },
        )
    }
}

/// The stored records of the log at `path`, each whole.
fn records(path: &std::path::Path) -> Vec<Frame> {
    let contents = std::fs::read(path).unwrap();
    let mut log = Replay::new(&contents[..], u64::MAX);
    let mut frames = Vec::new();
    while let Step::Complete(frame) = log.read(AuditFrame::LIMIT).unwrap() {
        frames.push(frame);
    }
    assert_eq!(usize::try_from(log.position()).unwrap(), contents.len());
    frames
}

/// A receipt alone, under a ceiling of its own: its record and what its
/// acknowledgement adds.
struct ReceiptVector;

impl Contract for ReceiptVector {
    const BYTES: usize = 128 * 1024;
}

impl exact::driver::Carries<AuditReceipt> for ReceiptVector {}

fn wire(owner: &Governance, receipt: &AuditReceipt) -> Vec<u8> {
    exact::encode_bounded(&owner.scope::<ReceiptVector>(), receipt).unwrap()
}

/// `{0: record, 1: acknowledgement}` with `record` in the first's place.
fn restated(wire: &[u8], payload: &[u8], record: &[u8]) -> Vec<u8> {
    // The record of this fixture is a byte string with a one-byte length.
    let head = [0xa2, 0x00, 0x58, u8::try_from(payload.len()).unwrap()];
    assert_eq!(wire[..4], head);
    assert_eq!(&wire[4..4 + payload.len()], payload);
    [&wire[..2], record, &wire[4 + payload.len()..]].concat()
}

#[tokio::test]
async fn lookup_and_receipt_bind_the_original_complete_record() {
    let mut fixture = fixture().await;
    let path = fixture.directory.path().join("records");
    let stored = records(&path);
    let [original] = &stored[..] else {
        panic!("one record was committed");
    };
    let payload = original.payload();
    let intent = &fixture.execution.intent;
    let proof = fixture.receipt.proof();
    // The receipt carries the record's own bytes, as a byte string.
    assert_eq!(proof.record.payload(), payload);
    let bytes = wire(&fixture.owner, proof);
    // An entry in the bytes' place is no receipt: there is no second form.
    refuses::<AuditReceipt>(&restated(&bytes, payload, payload));
    let retrieved = fixture
        .writer
        .execution_receipt(&budget(), intent)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retrieved.proof(), proof);
    // No record, and a record one byte past the history's limit.
    refuses::<AuditReceipt>(&restated(&bytes, payload, &[0x40]));
    let over = u32::try_from(AuditFrame::BYTES + 1).unwrap().to_be_bytes();
    let over = [&[0x5a][..], &over, &vec![0; AuditFrame::BYTES + 1]].concat();
    refuses::<AuditReceipt>(&restated(&bytes, payload, &over));
    // Another record under the same acknowledgement: read, and refused by
    // its commitment.
    let entry = AuditEntry::held(&fixture.owner.scope(), payload).unwrap();
    let changed = exact::encode_frame(
        &fixture.owner.scope::<AuditFrame>(),
        &AuditEntry::new(
            entry.sequence,
            entry.timestamp_ms + 1,
            AuditAction::ProfileTransitionExecuted {
                execution: fixture.execution.clone(),
            },
            *entry.prev_hash.as_array(),
            entry.agent_id,
        ),
    )
    .unwrap();
    let received = AuditReceipt {
        record: AuditFrame::try_from(&changed).unwrap(),
        acknowledgement: proof.acknowledgement,
    };
    assert!(
        fixture
            .verify(
                &Receipt::admit(&fixture.owner.scope(), &received).unwrap(),
                intent,
                fixture.execution.executor
            )
            .is_err()
    );
    std::fs::write(path, changed.stored()).unwrap();
    assert!(
        fixture
            .writer
            .execution_receipt(&budget(), intent)
            .await
            .is_err()
    );
    assert!(
        fixture
            .writer
            .reconcile_checkpoint(&budget())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_failed_positioned_read_leaves_the_next_append_verifiable() {
    let mut fixture = fixture_with_log(|path| {
        OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(path)
            .unwrap()
    })
    .await;
    let path = fixture.directory.path().join("records");
    let original = std::fs::read(&path).unwrap();
    let intent = &fixture.execution.intent;
    let lookup = fixture.writer.execution_receipt(&budget(), intent).await;
    assert!(
        matches!(lookup, Err(sesame_types::v1::Error::Io(error)) if error.raw_os_error().is_some())
    );
    assert_eq!(fixture.writer.checkpoint(), fixture.receipt.checkpoint());
    assert_eq!(std::fs::read(&path).unwrap(), original);
    fixture
        .writer
        .append(
            &budget(),
            AuditAction::ProfileActivated {
                target: intent.target,
                duration_ms: 1,
            },
        )
        .await
        .unwrap();
    let contents = std::fs::read(&path).unwrap();
    assert!(contents.starts_with(&original));
    let head = AuthenticatedAuditHead::verify(
        &fixture.owner,
        &budget(),
        fixture.identity(),
        fixture.writer.checkpoint(),
        &contents,
    )
    .await
    .unwrap();
    assert_eq!(head.sequence(), 2);
}

#[tokio::test]
async fn cancelled_or_conflicting_lookup_does_not_disable_recording() {
    let mut fixture = fixture().await;
    let intent = &fixture.execution.intent;
    let mut other = intent.clone();
    other.target = ProfileId::new();
    assert!(
        fixture
            .writer
            .execution_receipt(&budget(), &other)
            .await
            .is_err()
    );
    let expired = RuntimeIo::until(tokio::time::Instant::now());
    assert!(
        fixture
            .writer
            .execution_receipt(&expired, intent)
            .await
            .is_err()
    );
    {
        let mut lookup = std::pin::pin!(fixture.writer.execution_receipt(&Suspended, intent));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(lookup.as_mut().poll(&mut cx).is_pending());
    }
    fixture
        .writer
        .append(
            &budget(),
            AuditAction::ProfileActivated {
                target: intent.target,
                duration_ms: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(fixture.writer.sequence(), 2);
    let receipt = fixture
        .writer
        .execution_receipt(&budget(), intent)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.checkpoint(), fixture.receipt.checkpoint());
}

#[tokio::test]
async fn lookup_cannot_leave_a_writer_ready_to_append_after_an_uncommitted_suffix() {
    use std::io::Write;
    // A header cut short, a whole record that holds no entry, and a header
    // no writer makes.
    let junk = Frame::holding(b"junk", AuditFrame::LIMIT).unwrap();
    for suffix in [b"\x03\0\0".as_slice(), junk.stored(), &[0; 8]] {
        let mut fixture = fixture().await;
        let path = fixture.directory.path().join("records");
        open(&path).write_all(suffix).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(
            fixture
                .writer
                .execution_receipt(&budget(), &fixture.execution.intent)
                .await
                .is_err()
        );
        assert!(
            fixture
                .writer
                .reconcile_checkpoint(&budget())
                .await
                .is_err()
        );
        assert!(
            fixture
                .writer
                .append(
                    &budget(),
                    AuditAction::ProfileTransitionExecuted {
                        execution: fixture.execution.clone(),
                    }
                )
                .await
                .is_err()
        );
        assert_eq!(fixture.writer.sequence(), 1);
        assert_eq!(std::fs::read(path).unwrap(), before);
    }
}

#[tokio::test]
async fn lookup_keeps_the_first_equal_execution_and_refuses_conflicts() {
    let mut fixture = fixture().await;
    let mut execution = fixture.execution.clone();
    fixture
        .writer
        .append(
            &budget(),
            AuditAction::ProfileTransitionExecuted {
                execution: execution.clone(),
            },
        )
        .await
        .unwrap();
    let intent = &fixture.execution.intent;
    let first = fixture
        .writer
        .execution_receipt(&budget(), intent)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.checkpoint(), fixture.receipt.checkpoint());
    execution.executor = DaemonId::new();
    fixture
        .writer
        .append(
            &budget(),
            AuditAction::ProfileTransitionExecuted { execution },
        )
        .await
        .unwrap();
    assert!(
        fixture
            .writer
            .execution_receipt(&budget(), intent)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn receipt_binds_exact_operation_and_survives_later_commits_and_reopen() {
    let mut fixture = fixture().await;
    fixture
        .writer
        .append(
            &budget(),
            AuditAction::ProfileActivated {
                target: fixture.execution.intent.target,
                duration_ms: 1,
            },
        )
        .await
        .unwrap();
    let receipt = fixture
        .writer
        .execution_receipt(&budget(), &fixture.execution.intent)
        .await
        .unwrap()
        .unwrap();
    // The receipt hands over its record's storage; nothing is copied again.
    let original = receipt.proof().record.payload().as_ptr();
    let receipt = AuditReceipt::from(receipt);
    assert_eq!(receipt.record.payload().as_ptr(), original);
    let payload = fixture.receipt.proof().record.payload();
    assert_eq!(receipt.record.payload(), payload);
    // {0: h'record', 1: acknowledgement}: the record's bytes once, whole.
    let bytes = wire(&fixture.owner, &receipt);
    let head = [0xa2, 0x00, 0x58, u8::try_from(payload.len()).unwrap()];
    assert_eq!(bytes[..4], head);
    assert_eq!(&bytes[4..4 + payload.len()], payload);
    assert_eq!(bytes[4 + payload.len()], 0x01);
    for end in 0..bytes.len() {
        refuses::<AuditReceipt>(&bytes[..end]);
    }
    refuses::<AuditReceipt>(&[&bytes[..], &[0x00]].concat());
    let received = Receipt::admit(&fixture.owner.scope(), &receipt).unwrap();
    assert!(std::ptr::eq(received.proof(), &raw const receipt));
    assert_eq!(
        fixture
            .verify(
                &received,
                &fixture.execution.intent,
                fixture.execution.executor
            )
            .unwrap(),
        &fixture.execution
    );
    drop(fixture.writer);
    let custody = FileCheckpointCustody::open(
        &fixture.owner,
        &RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT),
        open(&fixture.directory.path().join("checkpoints")),
        fixture.genesis.digest(),
        fixture.log_key,
        custody_signer(),
    )
    .await
    .unwrap();
    assert_eq!(custody.current().sequence, 2);
    assert_eq!(records(&fixture.directory.path().join("records")).len(), 2);
}

#[tokio::test]
async fn operation_identity_requester_target_and_executor_cannot_be_substituted() {
    let fixture = fixture().await;
    let original = &fixture.execution.intent;
    let mut operation = original.clone();
    operation.operation_id = TransitionId::new(Uuid::from_u128(5)).unwrap();
    let mut requester = original.clone();
    requester.requested_by = DaemonId::new();
    let mut target = original.clone();
    target.target = ProfileId::new();
    let mut desired = original.clone();
    desired.desired = ProfileAvailability::Inactive;
    for changed in [operation, requester, target, desired] {
        assert!(
            fixture
                .verify(&fixture.receipt, &changed, fixture.execution.executor)
                .is_err()
        );
    }
    assert!(
        fixture
            .verify(&fixture.receipt, original, DaemonId::new())
            .is_err()
    );
}

#[tokio::test]
async fn log_writer_key_cannot_replace_custody_proof_and_record_modification_fails() {
    let fixture = fixture().await;
    assert!(
        fixture
            .receipt
            .verify(fixture.identity(), &fixture.log_key)
            .is_err()
    );
    let wrong = CustodyAuthority::from_seed(Zeroizing::new([9; 32])).public_key();
    assert!(fixture.receipt.verify(fixture.identity(), &wrong).is_err());
    let proof = fixture.receipt.proof();
    let entry = AuditEntry::held(&fixture.owner.scope(), proof.record.payload()).unwrap();
    let restamped = exact::encode_frame(
        &fixture.owner.scope::<AuditFrame>(),
        &AuditEntry::new(
            entry.sequence,
            0,
            AuditAction::ProfileTransitionExecuted {
                execution: fixture.execution.clone(),
            },
            *entry.prev_hash.as_array(),
            entry.agent_id,
        ),
    )
    .unwrap();
    let modified = AuditReceipt {
        record: AuditFrame::try_from(&restamped).unwrap(),
        acknowledgement: proof.acknowledgement,
    };
    assert!(
        fixture
            .verify(
                &Receipt::admit(&fixture.owner.scope(), &modified).unwrap(),
                &fixture.execution.intent,
                fixture.execution.executor
            )
            .is_err()
    );
    // The last byte of the receipt is the last of the custodian's signature.
    let mut bytes = wire(&fixture.owner, proof);
    *bytes.last_mut().unwrap() ^= 1;
    let modified = fixture
        .owner
        .scope::<ReceiptVector>()
        .hold::<AuditReceipt>(&bytes)
        .unwrap();
    assert_ne!(&*modified, proof);
    assert!(
        fixture
            .verify(
                &Receipt::admit(&fixture.owner.scope(), &modified).unwrap(),
                &fixture.execution.intent,
                fixture.execution.executor
            )
            .is_err()
    );
}

#[tokio::test]
async fn historical_receipt_reconstruction_uses_retained_commit_without_appending() {
    let mut fixture = fixture().await;
    fixture
        .writer
        .append(
            &budget(),
            AuditAction::ProfileActivated {
                target: fixture.execution.intent.target,
                duration_ms: 1,
            },
        )
        .await
        .unwrap();
    let checkpoint = *fixture.receipt.checkpoint();
    drop(fixture.writer);
    let path = fixture.directory.path().join("checkpoints");
    let before = std::fs::read(&path).unwrap();
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let mut custody = FileCheckpointCustody::open(
        &fixture.owner,
        &io,
        open(&path),
        fixture.genesis.digest(),
        fixture.log_key,
        custody_signer(),
    )
    .await
    .unwrap();
    let acknowledgement = custody.acknowledge(&io, &checkpoint).await.unwrap();
    let stored = records(&fixture.directory.path().join("records"));
    let entry = AuditFrame::try_from(&stored[0]).unwrap();
    let recovered = Receipt::recover(
        &fixture.owner.scope(),
        entry,
        acknowledgement,
        HistoryIdentity {
            genesis: &fixture.genesis,
            log_id: fixture.genesis.log_id,
            installation_id: fixture.genesis.installation_id,
            authority: &fixture.log_key,
        },
        &fixture.custody_key,
    )
    .unwrap();
    assert_eq!(recovered.proof(), fixture.receipt.proof());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(custody.current().sequence, 2);
    let authority = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let competing = AuditCheckpoint::create(
        &fixture.genesis,
        checkpoint.sequence,
        fixture.genesis.digest(),
        &authority,
    )
    .unwrap();
    assert!(custody.acknowledge(&io, &competing).await.is_err());
    assert!(custody.acknowledge(&io, &checkpoint).await.is_ok());
}

#[test]
fn receipt_frame_enforces_the_history_limit_before_domain_admission() {
    let owner = Governance::start();
    let scope = owner.scope::<AuditFrame>();
    // A record of exactly the limit is a record's bytes, and is then judged
    // as an entry: 65536 zeros are none.
    let exact_fit = vec![0; AuditFrame::BYTES];
    let stored = Frame::holding(&exact_fit, AuditFrame::LIMIT).unwrap();
    let frame = AuditFrame::try_from(&stored).unwrap();
    assert_eq!(frame.payload(), exact_fit);
    assert!(AuditEntry::held(&scope, frame.payload()).is_err());
    // One byte more is no record, stored or carried.
    assert!(Frame::holding(&vec![0; AuditFrame::BYTES + 1], AuditFrame::LIMIT).is_err());
    let over = u32::try_from(AuditFrame::BYTES + 1).unwrap().to_be_bytes();
    refuses::<AuditFrame>(&[&[0x5a][..], &over, &vec![0; AuditFrame::BYTES + 1]].concat());
    // No bytes, a text, an array of bytes and a length past its bytes.
    for invalid in [&[0x40][..], b"\x61x", &[0x81, 0x00], &[0x42, 0x00]] {
        refuses::<AuditFrame>(invalid);
    }
}
