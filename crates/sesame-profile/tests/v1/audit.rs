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
use sesame_types::v1::{
    AgentDisconnect, AuthorizationDenial, Capability, CapabilitySet, Daemon, DelegationRevocation,
    FederationTermination, KeyRevocation, SecretAction, SecretOutcome, TransitionFailure,
};
use sesame_types::v1::{
    AgentId, AgentType, AuditHash, DaemonId, InstallationId, ProfileId, TrustProfileName, archive,
};
use sesame_types::v1::{AuditCheckpoint, AuditFrame, AuditGenesis, AuditSigner};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

const ALGORITHMS: [AuditHash; 2] = [AuditHash::Blake3, AuditHash::Sha256];

type Writer = AuthenticatedAuditWriter<File, FileCheckpointCustody>;

fn entry_from_line(line: &str) -> AuditEntry {
    AuditEntry::decode(
        &Governance::start().scope(),
        &AuditFrame::try_from(format!("{line}\n")).unwrap(),
    )
    .unwrap()
}

fn authority() -> AuditAuthority {
    AuditAuthority::from_seed(Zeroizing::new([7; 32]))
}

fn custodian() -> CustodyAuthority {
    CustodyAuthority::from_seed(Zeroizing::new([8; 32]))
}

fn genesis(hash: AuditHash) -> AuditGenesis {
    AuditGenesis::create(hash, Uuid::from_u128(1), Uuid::from_u128(2), &authority()).unwrap()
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
            initial.clone(),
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
            "",
        )
        .await
        .unwrap();
        let writer = Writer::resume(
            &owner,
            &io,
            create(&directory.path().join("records")),
            custody,
            SigningHistory {
                genesis: genesis.clone(),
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

    fn records(&self) -> String {
        std::fs::read_to_string(self.directory.path().join("records")).unwrap()
    }

    /// `contents` replayed against this history's origin and the checkpoint
    /// its writer last committed.
    async fn verify(&self, contents: &str) -> sesame_types::v1::Result<AuthenticatedAuditHead> {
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
        assert_eq!(history.verify("").await.unwrap().sequence(), 0);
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
    for (hash, stated, restated) in [
        (AuditHash::Blake3, "Blake3", "Sha256"),
        (AuditHash::Sha256, "Sha256", "Blake3"),
    ] {
        let genesis = genesis(hash);
        let mut projection = serde_json::to_value(&genesis).unwrap();
        assert_eq!(projection["hash"], serde_json::json!(stated));
        projection["hash"] = serde_json::json!(restated);
        let forged: AuditGenesis = archive::decode(projection.to_string().as_bytes()).unwrap();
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

        let mut lines: Vec<String> = original.lines().map(str::to_owned).collect();
        let mut first = entry_from_line(&lines[0]);
        first.action = action(999);
        lines[0] = serde_json::to_string(&first).unwrap();
        assert!(
            history.verify(&(lines.join("\n") + "\n")).await.is_err(),
            "modified"
        );

        let mut lines: Vec<&str> = original.lines().collect();
        lines.remove(2);
        assert!(
            history.verify(&(lines.join("\n") + "\n")).await.is_err(),
            "deleted"
        );

        let mut lines: Vec<&str> = original.lines().collect();
        lines.swap(1, 2);
        assert!(
            history.verify(&(lines.join("\n") + "\n")).await.is_err(),
            "reordered"
        );

        let mut lines: Vec<&str> = original.lines().collect();
        lines.pop();
        assert!(
            history.verify(&(lines.join("\n") + "\n")).await.is_err(),
            "truncated"
        );

        let last = original.lines().last().unwrap();
        assert!(
            history
                .verify(&format!("{original}{last}\n"))
                .await
                .is_err(),
            "appended"
        );
        assert!(
            history
                .verify(&format!("{original}{{broken json\n"))
                .await
                .is_err(),
            "malformed"
        );
    }
}

#[tokio::test]
async fn a_record_restated_at_another_sequence_is_rejected() {
    let mut history = History::new(AuditHash::Blake3, None).await;
    history.writer.append(&budget(), action(1)).await.unwrap();
    let mut entry = AuditEntry::decode(
        &history.owner.scope(),
        &AuditFrame::try_from(history.records()).unwrap(),
    )
    .unwrap();
    entry.sequence = 7;
    assert!(
        history
            .verify(&(serde_json::to_string(&entry).unwrap() + "\n"))
            .await
            .is_err()
    );
}

/// A history that does not replay says where it breaks: the position of
/// the record, and either the sequence it states or the predecessor it
/// names beside the history's own.
#[tokio::test]
async fn a_broken_link_names_its_position_and_what_differs() {
    let mut history = History::new(AuditHash::Blake3, None).await;
    for n in 1..=3 {
        history.writer.append(&budget(), action(n)).await.unwrap();
    }
    let original = history.records();
    let said = async |contents: &str| match history.verify(contents).await {
        Ok(verified) => panic!("verified {} records", verified.sequence()),
        Err(error) => error.to_string(),
    };

    let mut lines: Vec<String> = original.lines().map(str::to_owned).collect();
    let mut second = entry_from_line(&lines[1]);
    let historys = second.prev_hash.to_string();
    let named = "00".repeat(32);
    second.prev_hash = named.as_str().try_into().unwrap();
    lines[1] = serde_json::to_string(&second).unwrap();
    let relinked = said(&(lines.join("\n") + "\n")).await;
    for part in ["position 2", named.as_str(), historys.as_str()] {
        assert!(relinked.contains(part), "{relinked} lacks {part}");
    }

    let mut first = entry_from_line(original.lines().next().unwrap());
    first.sequence = 7;
    let restated = said(&(serde_json::to_string(&first).unwrap() + "\n")).await;
    for part in ["position 1", "sequence 7"] {
        assert!(restated.contains(part), "{restated} lacks {part}");
    }
}

#[tokio::test]
async fn unreadable_scores_never_reach_the_sink_or_custody() {
    let mut history = History::new(AuditHash::Sha256, None).await;
    for value in ["1001", "65535", "-1", "0.5", "null"] {
        let bytes = format!(r#"{{"PostureEvaluated":{{"composite":{value}}}}}"#);
        assert!(sesame_types::v1::archive::decode::<AuditAction>(bytes.as_bytes()).is_err());
        assert_eq!(history.writer.sequence(), 0);
        assert_eq!(history.records(), "");
    }
    history.writer.append(&budget(), action(1)).await.unwrap();
    history.verify(&history.records()).await.unwrap();
}

#[tokio::test]
async fn a_history_is_recovered_only_under_the_configured_algorithm() {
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
        records.write_all(b"{partial").unwrap();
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
                genesis: genesis.clone(),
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
        assert_eq!(std::fs::read(&records_path).unwrap(), b"{partial");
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
            secret_ref: "key".into(),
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
            key: Some("api-key".into()),
            requester: DaemonId::new(),
            requester_principal: Some(Principal::User),
            outcome: SecretOutcome::Success,
        },
        AuditAction::BusSendRefused {
            sender: DaemonId::new(),
            sender_principal: Some(Principal::Daemon(Daemon::Clipboard)),
            refused: Refused::Operation {
                name: "SecretGet".try_into().unwrap(),
            },
            asked_of: Some(Daemon::Secrets),
        },
    ]
}

/// Every agent, installation, authorization and federation action of
/// `agent`, one of each.
fn agent_and_federation_actions(agent: AgentId) -> Vec<AuditAction> {
    let installation = InstallationId {
        id: Uuid::from_u128(200),
        org_ns: None,
        namespace: Uuid::from_u128(300),
        machine_binding: None,
    };
    let request_id = Uuid::from_u128(500);
    let delegation_id = Uuid::from_u128(600);
    let session_id = Uuid::from_u128(700);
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
            id: installation.clone(),
            org: Some(String::from("example.invalid").try_into().unwrap()),
            machine_binding_present: true,
        },
        AuditAction::AuthorizationRequired {
            request_id,
            operation: "secret.read".try_into().unwrap(),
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
            remote_installation: installation,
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
    let actions: Vec<AuditAction> = profile_and_key_actions()
        .into_iter()
        .chain(agent_and_federation_actions(agent))
        .collect();
    let written: Vec<String> = actions
        .iter()
        .map(|action| serde_json::to_string(action).unwrap())
        .collect();
    let mut history = History::new(AuditHash::Blake3, Some(agent)).await;
    for action in actions {
        history.writer.append(&budget(), action).await.unwrap();
    }
    let contents = history.records();
    let expected = u64::try_from(written.len()).unwrap();
    assert_eq!(
        history.verify(&contents).await.unwrap().sequence(),
        expected
    );
    let read: Vec<AuditEntry> = contents.lines().map(entry_from_line).collect();
    assert_eq!(read.len(), written.len());
    for (entry, action) in read.iter().zip(&written) {
        assert_eq!(entry.agent_id, Some(agent));
        assert_eq!(&serde_json::to_string(&entry.action).unwrap(), action);
    }
}
