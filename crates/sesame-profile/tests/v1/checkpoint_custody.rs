use std::fs::OpenOptions;
use std::io::Write;

use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, HistoryIdentity};
use sesame_profile::v1::audit::provisioned::RuntimeIo;
use sesame_profile::v1::audit::writer::{
    AuditResumeState, AuthenticatedAuditWriter, CheckpointCustody, SigningHistory,
};
use sesame_types::v1::AuditHash;
use sesame_types::v1::ProfileId;
use sesame_types::v1::exact::driver::{Contract, Governance};
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

fn key() -> AuditAuthority {
    AuditAuthority::from_seed(Zeroizing::new([7; 32]))
}

fn custody_key() -> CustodyAuthority {
    CustodyAuthority::from_seed(Zeroizing::new([8; 32]))
}

fn open(path: &std::path::Path) -> std::fs::File {
    OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)
        .unwrap()
}

fn execution() -> (Arc<Governance>, RuntimeIo) {
    (
        Arc::new(Governance::start()),
        RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT),
    )
}

#[tokio::test]
#[cfg(unix)]
async fn concurrent_verifier_ignores_only_a_short_unterminated_suffix() {
    use sesame_platform_unix::v1::test_seams::CustodyRoot;
    use sesame_profile::v1::audit::custody::{CheckpointHistory, CustodyFiles};

    let root = CustodyRoot::new();
    let (owner, io) = execution();
    let directory = Arc::new(root.held());
    let files = CustodyFiles {
        seed: "seed",
        journal: "journal",
    };
    let signer = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &signer,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &signer).unwrap();
    let custody = FileCheckpointCustody::enroll_in(
        &owner,
        &io,
        &directory,
        files,
        initial.clone(),
        signer.public_key(),
    )
    .await
    .unwrap();
    let path = root.path().join(files.journal);
    let prefix = std::fs::read(&path).unwrap();
    let read = |bound| {
        CheckpointHistory::read_in(
            &owner,
            &io,
            &directory,
            files,
            bound,
            origin,
            signer.public_key(),
        )
    };
    let length = u64::try_from(prefix.len()).unwrap();
    assert!(read(length - 1).await.is_err());
    assert_eq!(read(length).await.unwrap().authority(), custody.authority());
    for (suffix, valid) in [
        (vec![b'x'; AuditCheckpoint::BYTES], true),
        (vec![b'x'; AuditCheckpoint::BYTES + 1], false),
        (b"{}\n".to_vec(), false),
        (vec![b'\n'], false),
    ] {
        let mut bytes = prefix.clone();
        bytes.extend_from_slice(&suffix);
        std::fs::write(&path, &bytes).unwrap();
        let history = read(u64::try_from(bytes.len()).unwrap()).await;
        if valid {
            assert_eq!(history.unwrap().head().unwrap(), &initial);
        } else {
            assert!(history.is_err());
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    drop(custody);
}

#[tokio::test]
async fn checkpoint_frame_limit_includes_the_terminator() {
    let (owner, io) = execution();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("checkpoints");
    let signer = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &signer,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &signer).unwrap();
    let mut bytes = serde_json::to_vec(&initial).unwrap();
    bytes.resize(AuditCheckpoint::BYTES, b' ');
    bytes.push(b'\n');
    let reopen = || {
        FileCheckpointCustody::open(
            &owner,
            &io,
            open(&path),
            origin,
            signer.public_key(),
            custody_key(),
        )
    };
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(reopen().await.unwrap().current(), &initial);
    bytes.insert(0, b' ');
    std::fs::write(&path, &bytes).unwrap();
    assert!(reopen().await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    std::fs::write(&path, b"{\"untrusted\":1}\n").unwrap();
    let Err(error) = reopen().await else {
        panic!("accepted invalid checkpoint")
    };
    assert_eq!(error.to_string(), "invalid checkpoint record");
    assert!(!format!("{error:?}").contains("untrusted"));
    let cause = std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<sesame_types::v1::PrivateCause>()
        .unwrap();
    let (class, line, column) = cause.position().unwrap();
    assert_eq!(class, sesame_types::v1::archive::Class::Data);
    assert_eq!(line, 1);
    assert!(column > 0);
}

#[tokio::test]
async fn writer_and_real_checkpoint_journal_resume_authenticated_history() {
    let (owner, io) = execution();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("checkpoints.jsonl");
    let authority = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &authority).unwrap();
    let custody = FileCheckpointCustody::enroll(
        &owner,
        &io,
        open(&path),
        initial.clone(),
        authority.public_key(),
        custody_key(),
    )
    .await
    .unwrap();
    let public = authority.public_key();
    let identity = HistoryIdentity {
        genesis: &genesis,
        log_id: genesis.log_id,
        installation_id: genesis.installation_id,
        authority: &public,
    };
    let head = AuthenticatedAuditHead::verify(&owner, &io, identity, &initial, "")
        .await
        .unwrap();
    let records_path = directory.path().join("records.jsonl");
    let mut writer = AuthenticatedAuditWriter::resume(
        &owner,
        &io,
        open(&records_path),
        custody,
        SigningHistory {
            genesis: genesis.clone(),
            authority,
            agent: None,
        },
        custody_key().public_key(),
        AuditResumeState {
            head,
            checkpoint: initial,
        },
    )
    .await
    .unwrap();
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
    assert_eq!(writer.sequence(), 1);
    let checkpoint = writer.checkpoint().clone();
    drop(writer);
    let custody = FileCheckpointCustody::open(
        &owner,
        &io,
        open(&path),
        origin,
        key().public_key(),
        custody_key(),
    )
    .await
    .unwrap();
    assert_eq!(custody.current(), &checkpoint);
    let records = std::fs::read_to_string(&records_path).unwrap();
    let recovered =
        AuthenticatedAuditHead::verify(&owner, &io, identity, custody.current(), &records)
            .await
            .unwrap();
    assert_eq!(recovered.sequence(), 1);
    assert!(
        AuthenticatedAuditHead::verify(&owner, &io, identity, custody.current(), "")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn custody_rejects_concurrent_open_stale_commit_and_partial_tail() {
    let (owner, io) = execution();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("checkpoints.jsonl");
    let authority = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &authority).unwrap();
    let mut custody = FileCheckpointCustody::enroll(
        &owner,
        &io,
        open(&path),
        initial.clone(),
        authority.public_key(),
        custody_key(),
    )
    .await
    .unwrap();
    assert!(
        FileCheckpointCustody::open(
            &owner,
            &io,
            open(&path),
            origin,
            authority.public_key(),
            custody_key()
        )
        .await
        .is_err()
    );
    let next = AuditCheckpoint::create(&genesis, 1, origin, &authority).unwrap();
    custody.commit(&io, &initial, &next).await.unwrap();
    let committed_length = std::fs::metadata(&path).unwrap().len();
    custody.commit(&io, &initial, &next).await.unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), committed_length);
    let conflicting = AuditCheckpoint::create(
        &genesis,
        1,
        sesame_profile::v1::audit::history::link_digest(origin, origin, 1, b"conflicting").unwrap(),
        &authority,
    )
    .unwrap();
    assert!(custody.commit(&io, &initial, &conflicting).await.is_err());
    drop(custody);
    let mut file = open(&path);
    file.write_all(b"{partial").unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert!(
        FileCheckpointCustody::open(
            &owner,
            &io,
            open(&path),
            origin,
            authority.public_key(),
            custody_key()
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn empty_journal_cannot_be_mistaken_for_enrolled_custody() {
    let (owner, io) = execution();
    let file = tempfile::tempfile().unwrap();
    let authority = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority,
    )
    .unwrap();
    assert!(
        FileCheckpointCustody::open(
            &owner,
            &io,
            file,
            genesis.digest(),
            authority.public_key(),
            custody_key()
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn acknowledgement_retry_after_reopen_requires_the_actual_retained_predecessor() {
    let (owner, io) = execution();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("checkpoints.jsonl");
    let authority = key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &authority,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &authority).unwrap();
    let first_digest =
        sesame_profile::v1::audit::history::link_digest(origin, origin, 1, b"first").unwrap();
    let first = AuditCheckpoint::create(&genesis, 1, first_digest, &authority).unwrap();
    let second_digest =
        sesame_profile::v1::audit::history::link_digest(origin, first_digest, 2, b"second")
            .unwrap();
    let second = AuditCheckpoint::create(&genesis, 2, second_digest, &authority).unwrap();
    let mut custody = FileCheckpointCustody::enroll(
        &owner,
        &io,
        open(&path),
        initial.clone(),
        authority.public_key(),
        custody_key(),
    )
    .await
    .unwrap();
    custody.commit(&io, &initial, &first).await.unwrap();
    custody.commit(&io, &first, &second).await.unwrap();
    drop(custody);
    let length = std::fs::metadata(&path).unwrap().len();
    let mut custody = FileCheckpointCustody::open(
        &owner,
        &io,
        open(&path),
        origin,
        authority.public_key(),
        custody_key(),
    )
    .await
    .unwrap();
    let forged_predecessor = AuditCheckpoint::create(&genesis, 1, origin, &authority).unwrap();
    assert!(
        custody
            .commit(&io, &forged_predecessor, &second)
            .await
            .is_err()
    );
    custody.commit(&io, &first, &second).await.unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().len(), length);
    assert_eq!(custody.current(), &second);
}
