use std::fs::{File, OpenOptions};

use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::AuthenticatedAuditHead;
use sesame_profile::v1::audit::receipt::{AuditReceipt, ExecutionExpectation};
use sesame_profile::v1::audit::writer::{AuditResumeState, AuthenticatedAuditWriter};
use sesame_types::v1::AuditHash;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, ProfileId, TransitionExecution, TransitionIntent,
    TransitionOutcome, TrustProfileName,
};
use uuid::Uuid;
use zeroize::Zeroizing;

type Writer = AuthenticatedAuditWriter<File, FileCheckpointCustody>;

struct Fixture {
    directory: tempfile::TempDir,
    writer: Writer,
    genesis: AuditGenesis,
    log_key: [u8; 32],
    custody_key: [u8; 32],
    execution: TransitionExecution,
    receipt: AuditReceipt,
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

fn fixture() -> Fixture {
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
        open(&directory.path().join("checkpoints")),
        initial.clone(),
        log_key,
        custody_signer(),
    )
    .unwrap();
    let head = AuthenticatedAuditHead::verify(
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &log_key,
        &initial,
        "",
    )
    .unwrap();
    let mut writer = Writer::resume(
        open(&directory.path().join("records")),
        custody,
        genesis.clone(),
        authority,
        custody_key,
        AuditResumeState {
            head,
            checkpoint: initial,
        },
        None,
    )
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
        .append(AuditAction::ProfileTransitionExecuted {
            execution: execution.clone(),
        })
        .unwrap();
    Fixture {
        directory,
        writer,
        genesis,
        log_key,
        custody_key,
        execution,
        receipt,
    }
}

impl Fixture {
    fn verify<'a>(
        &self,
        receipt: &'a AuditReceipt,
        intent: &TransitionIntent,
        executor: DaemonId,
    ) -> sesame_types::v1::Result<&'a TransitionExecution> {
        receipt.verify_execution(
            &self.genesis,
            self.genesis.log_id,
            self.genesis.installation_id,
            &self.log_key,
            &self.custody_key,
            ExecutionExpectation { intent, executor },
        )
    }
}

#[test]
fn receipt_binds_exact_operation_and_survives_later_commits_and_reopen() {
    let mut fixture = fixture();
    fixture
        .writer
        .append(AuditAction::ProfileActivated {
            target: fixture.execution.intent.target,
            duration_ms: 1,
        })
        .unwrap();
    let wire = serde_json::to_vec(&fixture.receipt).unwrap();
    let received: AuditReceipt = serde_json::from_slice(&wire).unwrap();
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
        open(&fixture.directory.path().join("checkpoints")),
        fixture.genesis.digest(),
        fixture.log_key,
        custody_signer(),
    )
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

#[test]
fn operation_identity_requester_target_and_executor_cannot_be_substituted() {
    let fixture = fixture();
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

#[test]
fn log_writer_key_cannot_replace_custody_proof_and_record_modification_fails() {
    let fixture = fixture();
    assert!(
        fixture
            .receipt
            .verify(
                &fixture.genesis,
                fixture.genesis.log_id,
                fixture.genesis.installation_id,
                &fixture.log_key,
                &fixture.log_key
            )
            .is_err()
    );
    let wrong = CustodyAuthority::from_seed(Zeroizing::new([9; 32])).public_key();
    assert!(
        fixture
            .receipt
            .verify(
                &fixture.genesis,
                fixture.genesis.log_id,
                fixture.genesis.installation_id,
                &fixture.log_key,
                &wrong
            )
            .is_err()
    );
    let mut modified = serde_json::to_value(&fixture.receipt).unwrap();
    modified["entry"]["timestamp_ms"] = serde_json::json!(0);
    let modified: AuditReceipt = serde_json::from_value(modified).unwrap();
    assert!(
        fixture
            .verify(
                &modified,
                &fixture.execution.intent,
                fixture.execution.executor
            )
            .is_err()
    );
    let mut modified = serde_json::to_value(&fixture.receipt).unwrap();
    let byte = modified["acknowledgement"]["signature"][0]
        .as_u64()
        .unwrap();
    modified["acknowledgement"]["signature"][0] = serde_json::json!(byte ^ 1);
    let modified: AuditReceipt = serde_json::from_value(modified).unwrap();
    assert!(
        fixture
            .verify(
                &modified,
                &fixture.execution.intent,
                fixture.execution.executor
            )
            .is_err()
    );
}

#[test]
fn historical_receipt_reconstruction_uses_retained_commit_without_appending() {
    let mut fixture = fixture();
    fixture
        .writer
        .append(AuditAction::ProfileActivated {
            target: fixture.execution.intent.target,
            duration_ms: 1,
        })
        .unwrap();
    let checkpoint = fixture.receipt.checkpoint().clone();
    drop(fixture.writer);
    let path = fixture.directory.path().join("checkpoints");
    let before = std::fs::read(&path).unwrap();
    let mut custody = FileCheckpointCustody::open(
        open(&path),
        fixture.genesis.digest(),
        fixture.log_key,
        custody_signer(),
    )
    .unwrap();
    let acknowledgement = custody.acknowledge(&checkpoint).unwrap();
    let records = std::fs::read_to_string(fixture.directory.path().join("records")).unwrap();
    let entry = serde_json::from_str(records.lines().next().unwrap()).unwrap();
    let recovered = AuditReceipt::recover(
        entry,
        acknowledgement,
        &fixture.genesis,
        fixture.genesis.log_id,
        fixture.genesis.installation_id,
        &fixture.log_key,
        &fixture.custody_key,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_vec(&recovered).unwrap(),
        serde_json::to_vec(&fixture.receipt).unwrap()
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
    assert!(custody.acknowledge(&competing).is_err());
    assert!(custody.acknowledge(&checkpoint).is_ok());
}
