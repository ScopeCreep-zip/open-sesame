//! A history committed through the writer, under each hash algorithm:
//! what it verifies as, what it refuses, and what its records carry.

use std::fs::{File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::AuthenticatedAuditHead;
use sesame_profile::v1::audit::recovery::{RecoveryArchive, UncommittedTail, recover_file};
use sesame_profile::v1::audit::writer::{
    AuditInstallation, AuditResumeState, AuthenticatedAuditWriter,
};
use sesame_profile::v1::{AuditAction, AuditEntry, IsolatedResource};
use sesame_types::v1::{
    AgentId, AgentType, AuditHash, DaemonId, InstallationId, ProfileId, TrustProfileName,
};
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use uuid::Uuid;
use zeroize::Zeroizing;

const ALGORITHMS: [AuditHash; 2] = [AuditHash::Blake3, AuditHash::Sha256];

type Writer = AuthenticatedAuditWriter<File, FileCheckpointCustody>;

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
    directory: tempfile::TempDir,
    genesis: AuditGenesis,
    writer: Writer,
}

impl History {
    fn new(hash: AuditHash, agent: Option<AgentId>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let genesis = genesis(hash);
        let log_key = authority().public_key();
        let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority()).unwrap();
        let custody = FileCheckpointCustody::enroll(
            create(&directory.path().join("checkpoints")),
            initial.clone(),
            log_key,
            custodian(),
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
        let writer = Writer::resume(
            create(&directory.path().join("records")),
            custody,
            genesis.clone(),
            authority(),
            custodian().public_key(),
            AuditResumeState {
                head,
                checkpoint: initial,
            },
            agent,
        )
        .unwrap();
        Self {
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
    fn verify(&self, contents: &str) -> sesame_types::v1::Result<AuthenticatedAuditHead> {
        AuthenticatedAuditHead::verify(
            &self.genesis,
            self.genesis.log_id,
            self.genesis.installation_id,
            &authority().public_key(),
            self.writer.checkpoint(),
            contents,
        )
    }
}

#[test]
fn a_history_under_either_algorithm_commits_and_verifies() {
    for hash in ALGORITHMS {
        let mut history = History::new(hash, None);
        assert_eq!(history.verify("").unwrap().sequence(), 0);
        for n in 1..=5 {
            history.writer.append(action(n)).unwrap();
        }
        let verified = history.verify(&history.records()).unwrap();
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
    for (stated, restated) in [("blake3", "sha256"), ("sha256", "blake3")] {
        let hash = serde_json::from_value(serde_json::json!(stated)).unwrap();
        let genesis = genesis(hash);
        let mut projection = serde_json::to_value(&genesis).unwrap();
        assert_eq!(projection["hash"], serde_json::json!(stated));
        projection["hash"] = serde_json::json!(restated);
        let forged: AuditGenesis = serde_json::from_value(projection).unwrap();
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

#[test]
fn a_history_is_not_replayed_against_a_checkpoint_of_the_other_algorithm() {
    let mut blake3 = History::new(AuditHash::Blake3, None);
    let mut sha256 = History::new(AuditHash::Sha256, None);
    blake3.writer.append(action(1)).unwrap();
    sha256.writer.append(action(1)).unwrap();
    assert!(blake3.verify(&sha256.records()).is_err());
    assert!(sha256.verify(&blake3.records()).is_err());
}

#[test]
fn modified_deleted_reordered_appended_and_malformed_records_are_rejected() {
    for hash in ALGORITHMS {
        let mut history = History::new(hash, None);
        for n in 1..=5 {
            history.writer.append(action(n)).unwrap();
        }
        let original = history.records();
        history.verify(&original).unwrap();

        let mut lines: Vec<String> = original.lines().map(str::to_owned).collect();
        let mut first: AuditEntry = serde_json::from_str(&lines[0]).unwrap();
        first.action = action(999);
        lines[0] = serde_json::to_string(&first).unwrap();
        assert!(history.verify(&lines.join("\n")).is_err(), "modified");

        let mut lines: Vec<&str> = original.lines().collect();
        lines.remove(2);
        assert!(history.verify(&lines.join("\n")).is_err(), "deleted");

        let mut lines: Vec<&str> = original.lines().collect();
        lines.swap(1, 2);
        assert!(history.verify(&lines.join("\n")).is_err(), "reordered");

        let mut lines: Vec<&str> = original.lines().collect();
        lines.pop();
        assert!(history.verify(&lines.join("\n")).is_err(), "truncated");

        let last = original.lines().last().unwrap();
        assert!(
            history.verify(&format!("{original}{last}\n")).is_err(),
            "appended"
        );
        assert!(
            history
                .verify(&format!("{original}{{broken json\n"))
                .is_err(),
            "malformed"
        );
    }
}

#[test]
fn a_record_restated_at_another_sequence_is_rejected() {
    let mut history = History::new(AuditHash::Blake3, None);
    history.writer.append(action(1)).unwrap();
    let mut entry: AuditEntry = serde_json::from_str(history.records().trim()).unwrap();
    entry.sequence = 7;
    assert!(
        history
            .verify(&serde_json::to_string(&entry).unwrap())
            .is_err()
    );
}

/// A history that does not replay says where it breaks: the position of
/// the record, and either the sequence it states or the predecessor it
/// names beside the history's own.
#[test]
fn a_broken_link_names_its_position_and_what_differs() {
    let mut history = History::new(AuditHash::Blake3, None);
    for n in 1..=3 {
        history.writer.append(action(n)).unwrap();
    }
    let original = history.records();
    let said = |contents: &str| match history.verify(contents) {
        Ok(verified) => panic!("verified {} records", verified.sequence()),
        Err(error) => error.to_string(),
    };

    let mut lines: Vec<String> = original.lines().map(str::to_owned).collect();
    let mut second: AuditEntry = serde_json::from_str(&lines[1]).unwrap();
    let historys = second.prev_hash.clone();
    let named = "00".repeat(32);
    second.prev_hash.clone_from(&named);
    lines[1] = serde_json::to_string(&second).unwrap();
    let relinked = said(&lines.join("\n"));
    for part in ["position 2", named.as_str(), historys.as_str()] {
        assert!(relinked.contains(part), "{relinked} lacks {part}");
    }

    let mut first: AuditEntry = serde_json::from_str(original.lines().next().unwrap()).unwrap();
    first.sequence = 7;
    let restated = said(&serde_json::to_string(&first).unwrap());
    for part in ["position 1", "sequence 7"] {
        assert!(restated.contains(part), "{restated} lacks {part}");
    }
}

#[test]
fn a_history_is_recovered_only_under_the_configured_algorithm() {
    for (hash, configured) in [
        (AuditHash::Blake3, AuditHash::Sha256),
        (AuditHash::Sha256, AuditHash::Blake3),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let records_path = directory.path().join("records");
        let archive_path = directory.path().join("archive");
        let genesis = genesis(hash);
        let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority()).unwrap();
        let custody = FileCheckpointCustody::enroll(
            create(&directory.path().join("checkpoints")),
            initial,
            authority().public_key(),
            custodian(),
        )
        .unwrap();
        let mut records = create(&records_path);
        records.write_all(b"{partial").unwrap();
        records.sync_all().unwrap();
        let archive_directory = File::open(directory.path()).unwrap();
        let refused = Writer::recover(
            records,
            RecoveryArchive {
                file: create(&archive_path),
                directory: &archive_directory,
                tail: UncommittedTail::Remove,
            },
            custody,
            genesis.clone(),
            authority(),
            AuditInstallation {
                log_id: genesis.log_id,
                installation_id: genesis.installation_id,
                custody_authority: custodian().public_key(),
                hash: configured,
            },
            None,
        );
        assert!(refused.is_err());
        assert_eq!(std::fs::read(&records_path).unwrap(), b"{partial");
        assert_eq!(std::fs::metadata(&archive_path).unwrap().len(), 0);
    }
}

#[cfg(unix)]
#[test]
fn a_log_file_others_can_read_is_not_recovered() {
    let directory = tempfile::tempdir().unwrap();
    let records_path = directory.path().join("records");
    let genesis = genesis(AuditHash::Blake3);
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority()).unwrap();
    let records = create(&records_path);
    records
        .set_permissions(std::fs::Permissions::from_mode(0o644))
        .unwrap();
    let recovered = recover_file(
        records,
        RecoveryArchive {
            file: create(&directory.path().join("archive")),
            directory: &File::open(directory.path()).unwrap(),
            tail: UncommittedTail::Remove,
        },
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &authority().public_key(),
        &initial,
    );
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
            reason: "vault locked".into(),
        },
        AuditAction::ProfileDeactivationFailed {
            target: pid(1),
            reason: "vault busy".into(),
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
            daemon_name: "sesame-daemon-secrets".into(),
            generation: 2,
        },
        AuditAction::KeyRotationCompleted {
            daemon_name: "sesame-daemon-secrets".into(),
            generation: 2,
        },
        AuditAction::KeyRevoked {
            daemon_name: "sesame-daemon-wm".into(),
            reason: "restart".into(),
            generation: 3,
        },
        AuditAction::SecretOperationAudited {
            action: "get".into(),
            profile: work(),
            key: Some("api-key".into()),
            requester: DaemonId::new(),
            requester_name: Some("user".into()),
            outcome: "allowed".into(),
        },
        AuditAction::BusSendRefused {
            sender: DaemonId::new(),
            sender_name: Some("sesame-daemon-clipboard".into()),
            operation: "SecretGet".into(),
            asked_of: Some("sesame-daemon-secrets".into()),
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
            reason: "shutdown".into(),
        },
        AuditAction::InstallationCreated {
            id: installation.clone(),
            org: Some("acme".into()),
            machine_binding_present: true,
        },
        AuditAction::AuthorizationRequired {
            request_id,
            operation: "secret.read".into(),
        },
        AuditAction::AuthorizationGranted {
            request_id,
            delegator: agent,
            scope: "SecretRead".into(),
        },
        AuditAction::AuthorizationDenied {
            request_id,
            reason: "insufficient attestation".into(),
        },
        AuditAction::AuthorizationTimeout { request_id },
        AuditAction::DelegationRevoked {
            delegation_id,
            revoker: agent,
            reason: "expired".into(),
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
            reason: "peer disconnected".into(),
        },
        AuditAction::PostureEvaluated {
            composite_score: 0.85,
        },
    ]
}

#[test]
fn every_action_is_committed_with_its_agent_and_read_back_as_written() {
    let agent = AgentId::from_uuid(Uuid::from_u128(100));
    let actions: Vec<AuditAction> = profile_and_key_actions()
        .into_iter()
        .chain(agent_and_federation_actions(agent))
        .collect();
    let written: Vec<String> = actions
        .iter()
        .map(|action| serde_json::to_string(action).unwrap())
        .collect();
    let mut history = History::new(AuditHash::Blake3, Some(agent));
    for action in actions {
        history.writer.append(action).unwrap();
    }
    let contents = history.records();
    let expected = u64::try_from(written.len()).unwrap();
    assert_eq!(history.verify(&contents).unwrap().sequence(), expected);
    let read: Vec<AuditEntry> = contents
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(read.len(), written.len());
    for (entry, action) in read.iter().zip(&written) {
        assert_eq!(entry.agent_id, Some(agent));
        assert_eq!(&serde_json::to_string(&entry.action).unwrap(), action);
    }
}
