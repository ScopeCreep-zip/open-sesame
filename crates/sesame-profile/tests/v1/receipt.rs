use std::fs::{File, OpenOptions};

use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, HistoryIdentity};
use sesame_profile::v1::audit::provisioned::{AuditIo, RuntimeIo};
use sesame_profile::v1::audit::receipt::{ExecutionExpectation, Receipt};
use sesame_profile::v1::audit::writer::{
    AuditResumeState, AuthenticatedAuditWriter, SigningHistory,
};
use sesame_types::v1::exact::driver::{Contract, Governance};
use sesame_types::v1::{
    AuditCheckpoint, AuditFrame, AuditGenesis, AuditReceipt, AuditSigner, BorrowedReply,
    MessageStorage, ReceiptResult, Reply, exact,
};
use sesame_types::v1::{AuditHash, archive};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, ProfileId, TransitionExecution, TransitionIntent,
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
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority,
    )
    .unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority).unwrap();
    let custody = FileCheckpointCustody::enroll(
        &owner,
        &io,
        open(&directory.path().join("checkpoints")),
        initial.clone(),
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
        "",
    )
    .await
    .unwrap();
    let mut writer = Writer::resume(
        &owner,
        &io,
        open_log(&directory.path().join("records")),
        custody,
        SigningHistory {
            genesis: genesis.clone(),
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
        operation_id: Uuid::from_u128(3),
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

#[tokio::test]
async fn lookup_and_receipt_bind_the_original_complete_record() {
    let mut fixture = fixture().await;
    let path = fixture.directory.path().join("records");
    let original = std::fs::read_to_string(&path).unwrap();
    let intent = &fixture.execution.intent;
    let mut wire = serde_json::to_value(fixture.receipt.proof()).unwrap();
    assert_eq!(wire["record"], original);
    let mut legacy = wire.clone();
    legacy.as_object_mut().unwrap().remove("record");
    legacy["entry"] = archive::decode(original.as_bytes()).unwrap();
    assert!(archive::decode::<AuditReceipt>(legacy.to_string().as_bytes()).is_err());
    let retrieved = fixture
        .writer
        .execution_receipt(&budget(), intent)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(serde_json::to_value(retrieved.proof()).unwrap(), wire);
    for malformed in [
        original.trim_end().to_owned(),
        format!("{original}\n"),
        "x".repeat(AuditFrame::BYTES + 1) + "\n",
    ] {
        wire["record"] = serde_json::json!(malformed);
        assert!(archive::decode::<AuditReceipt>(wire.to_string().as_bytes()).is_err());
    }
    let changed = format!(" {original}");
    wire["record"] = serde_json::json!(changed);
    let received = archive::decode::<AuditReceipt>(wire.to_string().as_bytes()).unwrap();
    assert!(
        fixture
            .verify(
                &Receipt::admit(&fixture.owner.scope(), &received).unwrap(),
                intent,
                fixture.execution.executor
            )
            .is_err()
    );
    std::fs::write(path, changed).unwrap();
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
    let records = std::fs::read_to_string(&path).unwrap();
    assert!(records.as_bytes().starts_with(&original));
    let head = AuthenticatedAuditHead::verify(
        &fixture.owner,
        &budget(),
        fixture.identity(),
        fixture.writer.checkpoint(),
        &records,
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
    for suffix in [b"{partial".as_slice(), b"{}\n", b"\n"] {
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

struct ReceiptVector;

impl exact::driver::Contract for ReceiptVector {
    const BYTES: usize = 128 * 1024;
}

impl exact::driver::Carries<sesame_types::v1::PublicMessage<'_, Reply>> for ReceiptVector {}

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
    let operation_id = fixture.execution.intent.operation_id;
    let receipt = fixture
        .writer
        .execution_receipt(&budget(), &fixture.execution.intent)
        .await
        .unwrap()
        .unwrap();
    let original = receipt.proof().record.frame().stored().as_ptr();
    let receipt = AuditReceipt::from(receipt);
    assert_eq!(receipt.record.frame().stored().as_ptr(), original);
    let reply = Reply::ProfileReceipt {
        operation_id,
        result: ReceiptResult::Found { receipt },
    };
    let proof = fixture.execution.intent.receipt_in(&reply).unwrap();
    assert_eq!(proof.record.frame().stored().as_ptr(), original);
    let MessageStorage::Public(message) = reply.storage() else {
        panic!("a receipt contains public evidence")
    };
    let wire = exact::encode_bounded(&fixture.owner.scope::<ReceiptVector>(), &message).unwrap();
    let bytes = wire.as_slice();
    let stored = fixture.receipt.proof().record.frame().stored();
    assert_eq!(bytes[0], 5);
    assert_eq!(bytes[1], 16);
    assert_eq!(&bytes[2..18], operation_id.as_bytes());
    assert_eq!(bytes[18], 0);
    assert_eq!(
        bytes
            .windows(stored.len())
            .filter(|part| *part == stored)
            .count(),
        1
    );
    let field = b"\"acknowledgement\"";
    assert!(!bytes.windows(field.len()).any(|part| part == field));
    for end in 0..bytes.len() {
        assert!(exact::decode::<BorrowedReply<'_>>(&bytes[..end]).is_err());
    }
    let BorrowedReply::ProfileReceipt {
        operation_id: received_id,
        result: ReceiptResult::Found { receipt },
    } = exact::decode(bytes).unwrap()
    else {
        panic!("missing typed receipt")
    };
    assert_eq!(received_id, operation_id);
    assert_eq!(receipt.record.frame().stored(), stored);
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
    assert_eq!(
        std::fs::read_to_string(fixture.directory.path().join("records"))
            .unwrap()
            .lines()
            .count(),
        2
    );
}

#[tokio::test]
async fn operation_identity_requester_target_and_executor_cannot_be_substituted() {
    let fixture = fixture().await;
    let original = &fixture.execution.intent;
    let mut operation = original.clone();
    operation.operation_id = Uuid::from_u128(5);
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
    let mut modified = serde_json::to_value(fixture.receipt.proof()).unwrap();
    let mut entry = sesame_profile::v1::AuditEntry::decode(
        &fixture.owner.scope(),
        &fixture.receipt.proof().record,
    )
    .unwrap();
    entry.timestamp_ms = 0;
    modified["record"] = serde_json::json!(serde_json::to_string(&entry).unwrap() + "\n");
    let modified: AuditReceipt = archive::decode(modified.to_string().as_bytes()).unwrap();
    assert!(
        fixture
            .verify(
                &Receipt::admit(&fixture.owner.scope(), &modified).unwrap(),
                &fixture.execution.intent,
                fixture.execution.executor
            )
            .is_err()
    );
    let mut modified = serde_json::to_value(fixture.receipt.proof()).unwrap();
    let byte = modified["acknowledgement"]["signature"][0]
        .as_u64()
        .unwrap();
    modified["acknowledgement"]["signature"][0] = serde_json::json!(byte ^ 1);
    let modified: AuditReceipt = archive::decode(modified.to_string().as_bytes()).unwrap();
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
    let checkpoint = fixture.receipt.checkpoint().clone();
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
    let records = std::fs::read_to_string(fixture.directory.path().join("records")).unwrap();
    let entry = records.split_inclusive('\n').next().unwrap().to_owned();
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
    assert_eq!(
        serde_json::to_vec(recovered.proof()).unwrap(),
        serde_json::to_vec(fixture.receipt.proof()).unwrap()
    );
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
    let mut exact_fit = vec![b' '; AuditFrame::BYTES];
    exact_fit.push(b'\n');
    let mut wire = vec![0x81, 0x80, 0x04];
    wire.extend_from_slice(&exact_fit);
    let frame = exact::decode::<AuditFrame>(&wire).unwrap();
    assert_eq!(frame.frame().stored(), exact_fit);
    assert!(sesame_profile::v1::AuditEntry::decode(&Governance::start().scope(), &frame).is_err());
    wire[0] = 0x82;
    wire.insert(3, b' ');
    assert!(exact::decode::<AuditFrame>(&wire).is_err());
    for invalid in [b"\x01\n".as_slice(), b"\x02x ", b"\x02\xff\n", b"\x03x\n\n"] {
        assert!(exact::decode::<AuditFrame>(invalid).is_err());
    }
}
