//! A history committed through the writer, under each hash algorithm:
//! what it verifies as, what it refuses, and what its records carry.

use std::fs::{File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, HistoryIdentity};
use sesame_profile::v1::audit::provisioned::RuntimeIo;

fn budget() -> RuntimeIo {
    RuntimeIo::within(sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT)
}
use sesame_profile::v1::audit::recovery::{RecoveryArchive, UncommittedTail, recover_file};
use sesame_profile::v1::audit::writer::{
    AuditInstallation, AuditResumeState, AuthenticatedAuditWriter, SigningHistory,
};
use sesame_profile::v1::{AuditAction, AuditEntry, IsolatedResource, Refused};
use sesame_types::v1::Principal;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::exact::identifier::{Identifier, Operation, ProductDomain, SecretKey};
use sesame_types::v1::exact::{Held, encode_frame};
use sesame_types::v1::log_frame::{Frame, Replay, Step};
use sesame_types::v1::{
    AgentDisconnect, AuthorizationDenial, Capability, CapabilitySet, Daemon, DelegationRevocation,
    FederationTermination, KeyRevocation, SecretAction, SecretOutcome, TransitionFailure,
};
use sesame_types::v1::{
    AgentId, AgentType, AuditHash, AuditLogId, AuthorizationRequestId, DaemonId, DelegationId,
    FederationSessionId, InstallationId, InstallationUuid, Namespace, ProfileId, TrustProfileName,
};
use sesame_types::v1::{AuditCheckpoint, AuditFrame, AuditGenesis, AuditSigner};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

const ALGORITHMS: [AuditHash; 2] = [AuditHash::Blake3, AuditHash::Sha256];

type Writer = AuthenticatedAuditWriter<File, FileCheckpointCustody>;

/// The stored records of `contents`, each whole.
fn frames(contents: &[u8]) -> Vec<Frame> {
    let mut log = Replay::new(contents, u64::MAX);
    let mut frames = Vec::new();
    while let Step::Complete(frame) = log.read(AuditFrame::LIMIT).unwrap() {
        frames.push(frame);
    }
    assert_eq!(usize::try_from(log.position()).unwrap(), contents.len());
    frames
}

/// `frames` as one log's bytes.
fn log_of(frames: &[&Frame]) -> Vec<u8> {
    frames
        .iter()
        .flat_map(|frame| frame.stored())
        .copied()
        .collect()
}

fn entry_of(owner: &Governance, frame: &Frame) -> Held<AuditEntry> {
    AuditEntry::held(&owner.scope(), frame.payload()).unwrap()
}

/// `entry` as its history stores it.
fn stored(owner: &Governance, entry: &AuditEntry) -> Frame {
    encode_frame(&owner.scope::<AuditFrame>(), entry).unwrap()
}

fn authority() -> AuditAuthority {
    AuditAuthority::from_seed(Zeroizing::new([7; 32]))
}

fn custodian() -> CustodyAuthority {
    CustodyAuthority::from_seed(Zeroizing::new([8; 32]))
}

fn genesis(hash: AuditHash) -> AuditGenesis {
    AuditGenesis::create(
        hash,
        AuditLogId::new(Uuid::from_u128(1)).unwrap(),
        InstallationUuid::from_uuid(Uuid::from_u128(2)),
        &authority(),
    )
    .unwrap()
}

/// A new file readable and writable by its owner alone.
fn create(path: &std::path::Path) -> File {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path).unwrap()
}

fn pid(n: u128) -> ProfileId {
    ProfileId::from_uuid(Uuid::from_u128(n))
}

fn action(n: u128) -> AuditAction {
    AuditAction::ProfileActivated {
        target: pid(n),
        duration_ms: 42,
    }
}

/// An enrolled, empty history under `hash` and its writer.
struct History {
    owner: Arc<Governance>,
    directory: tempfile::TempDir,
    genesis: AuditGenesis,
    writer: Writer,
}

impl History {
    async fn new(hash: AuditHash, agent: Option<AgentId>) -> Self {
        let owner = Arc::new(Governance::start());
        let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        let directory = tempfile::tempdir().unwrap();
        let genesis = genesis(hash);
        let log_key = authority().public_key();
        let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority()).unwrap();
        let custody = FileCheckpointCustody::enroll(
            &owner,
            &io,
            create(&directory.path().join("checkpoints")),
            initial,
            log_key,
            custodian(),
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
        let writer = Writer::resume(
            &owner,
            &io,
            create(&directory.path().join("records")),
            custody,
            SigningHistory {
                genesis,
                authority: authority(),
                agent,
            },
            custodian().public_key(),
            AuditResumeState {
                head,
                checkpoint: initial,
            },
        )
        .await
        .unwrap();
        Self {
            owner,
            directory,
            genesis,
            writer,
        }
    }

    fn records(&self) -> Vec<u8> {
        std::fs::read(self.directory.path().join("records")).unwrap()
    }

    /// `contents` replayed against this history's origin and the checkpoint
    /// its writer last committed.
    async fn verify(&self, contents: &[u8]) -> sesame_types::v1::Result<AuthenticatedAuditHead> {
        AuthenticatedAuditHead::verify(
            &self.owner,
            &budget(),
            HistoryIdentity {
                genesis: &self.genesis,
                log_id: self.genesis.log_id,
                installation_id: self.genesis.installation_id,
                authority: &authority().public_key(),
            },
            self.writer.checkpoint(),
            contents,
        )
        .await
    }
}

#[tokio::test]
async fn a_history_under_either_algorithm_commits_and_verifies() {
    for hash in ALGORITHMS {
        let mut history = History::new(hash, None).await;
        assert_eq!(history.verify(&[]).await.unwrap().sequence(), 0);
        for n in 1..=5 {
            history.writer.append(&budget(), action(n)).await.unwrap();
        }
        let verified = history.verify(&history.records()).await.unwrap();
        assert_eq!(verified.sequence(), 5);
        assert_eq!(verified.digest(), history.writer.digest());
        assert_eq!(verified.digest().hash(), hash);
        assert_eq!(history.writer.checkpoint().origin.hash(), hash);
    }
}

#[test]
fn the_two_algorithms_give_one_origin_two_unequal_digests() {
    let blake3 = genesis(AuditHash::Blake3);
    let sha256 = genesis(AuditHash::Sha256);
    assert_ne!(blake3.digest(), sha256.digest());
    assert_ne!(blake3.digest().as_bytes(), sha256.digest().as_bytes());
}

#[test]
fn a_genesis_restated_under_the_other_algorithm_does_not_verify() {
    let owner = Governance::start();
    let scope = owner.scope::<AuditGenesis>();
    // {0: 3, 1: hash, …}: BLAKE3 is 0 and SHA-256 is 1.
    for (hash, stated, restated) in [
        (AuditHash::Blake3, 0x00, 0x01),
        (AuditHash::Sha256, 0x01, 0x00),
    ] {
        let genesis = genesis(hash);
        let mut bytes = sesame_types::v1::exact::encode_bounded(&scope, &genesis).unwrap();
        assert_eq!(bytes[..5], [0xa6, 0x00, 0x03, 0x01, stated]);
        bytes[4] = restated;
        let forged = scope
            .decode(&bytes, |forged: &AuditGenesis| *forged)
            .unwrap();
        assert_ne!(forged.hash, hash);
        assert!(
            forged
                .verify(
                    genesis.log_id,
                    genesis.installation_id,
                    &authority().public_key()
                )
                .is_err()
        );
    }
}

#[test]
fn a_checkpoint_takes_no_head_or_origin_of_another_algorithm() {
    let blake3 = genesis(AuditHash::Blake3);
    let sha256 = genesis(AuditHash::Sha256);
    assert!(AuditCheckpoint::create(&blake3, 1, sha256.digest(), &authority()).is_err());
    let checkpoint = AuditCheckpoint::create(&blake3, 0, blake3.digest(), &authority()).unwrap();
    assert!(
        checkpoint
            .verify(
                sha256.digest(),
                &authority().public_key(),
                0,
                sha256.digest()
            )
            .is_err()
    );
}

#[tokio::test]
async fn a_history_is_not_replayed_against_a_checkpoint_of_the_other_algorithm() {
    let mut blake3 = History::new(AuditHash::Blake3, None).await;
    let mut sha256 = History::new(AuditHash::Sha256, None).await;
    blake3.writer.append(&budget(), action(1)).await.unwrap();
    sha256.writer.append(&budget(), action(1)).await.unwrap();
    assert!(blake3.verify(&sha256.records()).await.is_err());
    assert!(sha256.verify(&blake3.records()).await.is_err());
}

#[tokio::test]
async fn modified_deleted_reordered_appended_and_malformed_records_are_rejected() {
    for hash in ALGORITHMS {
        let mut history = History::new(hash, None).await;
        for n in 1..=5 {
            history.writer.append(&budget(), action(n)).await.unwrap();
        }
        let original = history.records();
        history.verify(&original).await.unwrap();

        let records = frames(&original);
        let kept: Vec<&Frame> = records.iter().collect();
        assert_eq!(kept.len(), 5);

        // The first record with another action, everything else as written.
        let first = entry_of(&history.owner, kept[0]);
        let changed = stored(
            &history.owner,
            &AuditEntry::new(
                first.sequence,
                first.timestamp_ms,
                action(999),
                *first.prev_hash.as_array(),
                first.agent_id,
            ),
        );
        let mut modified = kept.clone();
        modified[0] = &changed;
        assert!(
            history.verify(&log_of(&modified)).await.is_err(),
            "modified"
        );

        let mut deleted = kept.clone();
        deleted.remove(2);
        assert!(history.verify(&log_of(&deleted)).await.is_err(), "deleted");

        let mut reordered = kept.clone();
        reordered.swap(1, 2);
        assert!(
            history.verify(&log_of(&reordered)).await.is_err(),
            "reordered"
        );

        assert!(
            history.verify(&log_of(&kept[..4])).await.is_err(),
            "truncated"
        );

        let mut appended = kept.clone();
        appended.push(kept[4]);
        assert!(
            history.verify(&log_of(&appended)).await.is_err(),
            "appended"
        );

        // A whole record that holds no entry, and bytes that are no record.
        let junk = Frame::holding(b"junk", AuditFrame::LIMIT).unwrap();
        for tail in [junk.stored(), &b"\xff\xff\xff"[..]] {
            let malformed = [&original[..], tail].concat();
            assert!(history.verify(&malformed).await.is_err(), "malformed");
        }
    }
}

#[tokio::test]
async fn a_record_restated_at_another_sequence_is_rejected() {
    let mut history = History::new(AuditHash::Blake3, None).await;
    history.writer.append(&budget(), action(1)).await.unwrap();
    let records = frames(&history.records());
    let entry = entry_of(&history.owner, &records[0]);
    let restated = stored(
        &history.owner,
        &AuditEntry::new(
            7,
            entry.timestamp_ms,
            action(1),
            *entry.prev_hash.as_array(),
            entry.agent_id,
        ),
    );
    assert!(history.verify(restated.stored()).await.is_err());
}

/// A history that does not replay says where it breaks: the position of
/// the record, and whether it is the sequence it states or the predecessor
/// it names that differs. Neither digest is printed.
#[tokio::test]
async fn a_broken_link_names_its_position_and_what_differs() {
    let mut history = History::new(AuditHash::Blake3, None).await;
    for n in 1..=3 {
        history.writer.append(&budget(), action(n)).await.unwrap();
    }
    let original = history.records();
    let said = async |contents: &[u8]| match history.verify(contents).await {
        Ok(verified) => panic!("verified {} records", verified.sequence()),
        Err(error) => error.to_string(),
    };
    let records = frames(&original);

    let second = entry_of(&history.owner, &records[1]);
    let historys = hex::encode(second.prev_hash.as_array());
    let renamed = stored(
        &history.owner,
        &AuditEntry::new(2, second.timestamp_ms, action(2), [0; 32], second.agent_id),
    );
    let relinked = said(&log_of(&[&records[0], &renamed, &records[2]])).await;
    for part in ["position 2", "predecessor"] {
        assert!(relinked.contains(part), "{relinked} lacks {part}");
    }
    for digest in [historys, "00".repeat(32)] {
        assert!(!relinked.contains(&digest), "{relinked} prints a digest");
    }

    let first = entry_of(&history.owner, &records[0]);
    let restated = stored(
        &history.owner,
        &AuditEntry::new(
            7,
            first.timestamp_ms,
            action(1),
            *first.prev_hash.as_array(),
            first.agent_id,
        ),
    );
    let restated = said(restated.stored()).await;
    for part in ["position 1", "sequence 7"] {
        assert!(restated.contains(part), "{restated} lacks {part}");
    }
}

#[tokio::test]
async fn a_history_is_recovered_only_under_the_configured_algorithm() {
    // A header cut short: a torn write, and nothing committed.
    const TORN: &[u8] = b"\x03\0\0";
    let owner = Arc::new(Governance::start());
    for (hash, configured) in [
        (AuditHash::Blake3, AuditHash::Sha256),
        (AuditHash::Sha256, AuditHash::Blake3),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let records_path = directory.path().join("records");
        let archive_path = directory.path().join("archive");
        let genesis = genesis(hash);
        let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority()).unwrap();
        let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        let custody = FileCheckpointCustody::enroll(
            &owner,
            &io,
            create(&directory.path().join("checkpoints")),
            initial,
            authority().public_key(),
            custodian(),
        )
        .await
        .unwrap();
        let mut records = create(&records_path);
        records.write_all(TORN).unwrap();
        records.sync_all().unwrap();
        let archive_directory = File::open(directory.path()).unwrap();
        let refused = Writer::recover(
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
                authority: authority(),
                agent: None,
            },
            AuditInstallation {
                log_id: genesis.log_id,
                installation_id: genesis.installation_id,
                custody_authority: custodian().public_key(),
                hash: configured,
            },
        )
        .await;
        assert!(refused.is_err());
        assert_eq!(std::fs::read(&records_path).unwrap(), TORN);
        assert_eq!(std::fs::metadata(&archive_path).unwrap().len(), 0);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_log_file_others_can_read_is_not_recovered() {
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let genesis = genesis(AuditHash::Blake3);
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority()).unwrap();
    let records = create(&records_path);
    records
        .set_permissions(std::fs::Permissions::from_mode(0o644))
        .unwrap();
    let recovered = recover_file(
        &Governance::start(),
        &budget(),
        records,
        RecoveryArchive {
            file: create(&directory.path().join("archive")),
            directory: File::open(directory.path()).unwrap(),
            tail: UncommittedTail::Remove,
        },
        HistoryIdentity {
            genesis: &genesis,
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            authority: &authority().public_key(),
        },
        &initial,
    )
    .await;
    assert!(recovered.is_err());
}

/// Every profile, secret, key and bus action, one of each.
fn profile_and_key_actions() -> Vec<AuditAction> {
    let work = || TrustProfileName::try_from("work").unwrap();
    vec![
        AuditAction::ProfileActivated {
            target: pid(1),
            duration_ms: 42,
        },
        AuditAction::ProfileDeactivated {
            target: pid(1),
            duration_ms: 5,
        },
        AuditAction::ProfileActivationFailed {
            target: pid(1),
            reason: TransitionFailure::Unauthorized,
        },
        AuditAction::ProfileDeactivationFailed {
            target: pid(1),
            reason: TransitionFailure::PersistenceUnavailable,
        },
        AuditAction::DefaultProfileChanged {
            previous: pid(1),
            current: pid(2),
        },
        AuditAction::IsolationViolationAttempt {
            from_profile: work(),
            resource: IsolatedResource::Clipboard,
        },
        AuditAction::SecretAccessed {
            profile_id: pid(1),
            secret_ref: Identifier::new("key").unwrap(),
        },
        AuditAction::KeyRotationStarted {
            principal: Principal::Daemon(Daemon::Secrets),
            generation: 2,
        },
        AuditAction::KeyRotationCompleted {
            principal: Principal::User,
            generation: 2,
        },
        AuditAction::KeyRevoked {
            daemon: Daemon::Wm,
            reason: KeyRevocation::DaemonRestarted,
            generation: 3,
        },
        AuditAction::SecretOperationAudited {
            action: SecretAction::Get,
            profile: work(),
            key: Some(SecretKey::new("api-key").unwrap()),
            requester: DaemonId::from_uuid(Uuid::from_u128(40)),
            requester_principal: Principal::User,
            outcome: SecretOutcome::Success,
        },
        AuditAction::BusSendRefused {
            sender: DaemonId::from_uuid(Uuid::from_u128(41)),
            sender_principal: Some(Principal::Daemon(Daemon::Clipboard)),
            refused: Refused::Operation {
                name: Operation::new("SecretGet").unwrap(),
            },
            asked_of: Some(Daemon::Secrets),
        },
    ]
}

/// Every agent, installation, authorization and federation action of
/// `agent`, one of each.
fn agent_and_federation_actions(agent: AgentId) -> Vec<AuditAction> {
    let installation = || InstallationId {
        id: InstallationUuid::from_uuid(Uuid::from_u128(200)),
        org_ns: None,
        namespace: Namespace::from_uuid(Uuid::from_u128(300)),
        machine_binding: None,
    };
    let request_id = AuthorizationRequestId::from_uuid(Uuid::from_u128(500));
    let delegation_id = DelegationId::from_uuid(Uuid::from_u128(600));
    let session_id = FederationSessionId::from_uuid(Uuid::from_u128(700));
    vec![
        AuditAction::AgentConnected {
            agent_id: agent,
            agent_type: AgentType::Human,
        },
        AuditAction::AgentDisconnected {
            agent_id: agent,
            reason: AgentDisconnect::Shutdown,
        },
        AuditAction::InstallationCreated {
            id: installation(),
            org: Some(ProductDomain::new("example.invalid").unwrap()),
            machine_binding_present: true,
        },
        AuditAction::AuthorizationRequired {
            request_id,
            operation: Operation::new("SecretGet").unwrap(),
        },
        AuditAction::AuthorizationGranted {
            request_id,
            delegator: agent,
            scope: CapabilitySet::try_from([Capability::SecretRead { key_pattern: None }]).unwrap(),
        },
        AuditAction::AuthorizationDenied {
            request_id,
            reason: AuthorizationDenial::InsufficientAttestation,
        },
        AuditAction::AuthorizationTimeout { request_id },
        AuditAction::DelegationRevoked {
            delegation_id,
            revoker: agent,
            reason: DelegationRevocation::Expired,
        },
        AuditAction::HeartbeatRenewed {
            delegation_id,
            renewal_source: agent,
        },
        AuditAction::FederationSessionEstablished {
            session_id,
            remote_installation: installation(),
        },
        AuditAction::FederationSessionTerminated {
            session_id,
            reason: FederationTermination::PeerDisconnected,
        },
        AuditAction::PostureEvaluated {
            composite: sesame_types::v1::PerMille::try_from(850).unwrap(),
        },
    ]
}

#[tokio::test]
async fn every_action_is_committed_with_its_agent_and_read_back_as_written() {
    let agent = AgentId::from_uuid(Uuid::from_u128(100));
    // An action is moved into its record, so the same list is built twice.
    let actions = || -> Vec<AuditAction> {
        profile_and_key_actions()
            .into_iter()
            .chain(agent_and_federation_actions(agent))
            .collect()
    };
    let written = actions();
    let mut history = History::new(AuditHash::Blake3, Some(agent)).await;
    for action in actions() {
        history.writer.append(&budget(), action).await.unwrap();
    }
    let contents = history.records();
    let expected = u64::try_from(written.len()).unwrap();
    assert_eq!(
        history.verify(&contents).await.unwrap().sequence(),
        expected
    );
    let read = frames(&contents);
    assert_eq!(read.len(), written.len());
    for ((frame, action), sequence) in read.iter().zip(&written).zip(1..) {
        let entry = entry_of(&history.owner, frame);
        assert_eq!(entry.sequence, sequence);
        assert_eq!(entry.agent_id, Some(agent));
        assert_eq!(&entry.action, action);
    }
}
