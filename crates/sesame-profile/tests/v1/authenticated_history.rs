use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, HistoryIdentity, link_digest};
use sesame_profile::v1::audit::provisioned::RuntimeIo;
use sesame_profile::v1::{AuditAction, AuditEntry};
use sesame_types::v1::ProfileId;
use sesame_types::v1::exact::driver::{Contract, Governance};
use sesame_types::v1::{AUDIT_READ_TIMEOUT, AuditFrame};
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use sesame_types::v1::{AuditDigest, AuditHash};
use uuid::Uuid;
use zeroize::Zeroizing;

fn identity<'a>(genesis: &'a AuditGenesis, authority: &'a [u8; 32]) -> HistoryIdentity<'a> {
    HistoryIdentity {
        genesis,
        log_id: Uuid::from_u128(1),
        installation_id: Uuid::from_u128(2),
        authority,
    }
}

fn entry(previous: &[u8; 32], sequence: u64) -> AuditEntry {
    AuditEntry {
        sequence,
        timestamp_ms: 100,
        action: AuditAction::ProfileActivated {
            target: ProfileId::from_uuid(Uuid::from_u128(3)),
            duration_ms: 1,
        },
        prev_hash: (*previous).into(),
        agent_id: None,
    }
}

#[test]
fn audit_v1_link_matches_the_independent_binary_transcript() {
    let origin = AuditDigest::from_bytes(AuditHash::Blake3, *b"abcdefghijklmnopqrstuvwxyz012345");
    let previous = AuditDigest::from_bytes(AuditHash::Blake3, *b"0123456789abcdef0123456789abcdef");
    let head = link_digest(origin, previous, 0x0102_0304_0506_0708, b"a\n\xff").unwrap();
    assert_eq!(head.hash(), AuditHash::Blake3);
    assert_eq!(
        hex::encode(head.as_bytes()),
        "62b5994f025c58053e71e7fa496f74bc0c917c5588af5c4ea6196c8f5adf7932"
    );
}

#[tokio::test]
async fn the_audit_limit_excludes_only_the_final_lf() {
    let owner = Governance::start();
    let io = RuntimeIo::within(AUDIT_READ_TIMEOUT);
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let origin = genesis.digest();
    let limit = AuditFrame::BYTES;
    for size in [limit - 1, limit, limit + 1] {
        let mut bytes = serde_json::to_vec(&entry(origin.as_bytes(), 1)).unwrap();
        bytes.resize(size, b' ');
        let head = link_digest(origin, origin, 1, &bytes).unwrap();
        let checkpoint = AuditCheckpoint::create(&genesis, 1, head, &key).unwrap();
        bytes.push(b'\n');
        let replay = AuthenticatedAuditHead::recover(
            &owner,
            &io,
            identity(&genesis, &key.public_key()),
            &checkpoint,
            std::io::BufReader::with_capacity(17, std::io::Cursor::new(bytes)),
        )
        .await;
        if size <= limit {
            assert_eq!(
                replay.unwrap().committed_bytes,
                u64::try_from(size + 1).unwrap()
            );
        } else {
            assert!(replay.is_err());
        }
    }
}

#[tokio::test]
async fn authenticated_checkpoint_detects_terminal_modification_and_truncation() {
    let owner = Governance::start();
    let io = RuntimeIo::within(AUDIT_READ_TIMEOUT);
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let origin = genesis.digest();
    let first = entry(origin.as_bytes(), 1);
    let encoded = serde_json::to_vec(&first).unwrap();
    let head = link_digest(origin, origin, 1, &encoded).unwrap();
    let checkpoint = AuditCheckpoint::create(&genesis, 1, head, &key).unwrap();
    let contents = String::from_utf8(encoded).unwrap();
    let verify = async |contents: &str| {
        AuthenticatedAuditHead::verify(
            &owner,
            &io,
            identity(&genesis, &key.public_key()),
            &checkpoint,
            contents,
        )
        .await
    };
    assert!(verify(&contents).await.is_err());
    let verified = verify(&format!("{contents}\n")).await.unwrap();
    assert_eq!(verified.sequence(), 1);
    assert_eq!(verified.digest(), head);
    assert!(verify("").await.is_err());
    let mut changed = first;
    changed.timestamp_ms += 1;
    assert!(
        verify(&format!("{}\n", serde_json::to_string(&changed).unwrap()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn alternate_history_with_recomputed_links_does_not_match_retained_checkpoint() {
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let origin = genesis.digest();
    let first = entry(origin.as_bytes(), 1);
    let first_bytes = serde_json::to_vec(&first).unwrap();
    let first_head = link_digest(origin, origin, 1, &first_bytes).unwrap();
    let second = entry(first_head.as_bytes(), 2);
    let second_bytes = serde_json::to_vec(&second).unwrap();
    let head = link_digest(origin, first_head, 2, &second_bytes).unwrap();
    let checkpoint = AuditCheckpoint::create(&genesis, 2, head, &key).unwrap();
    let mut rewritten = first;
    rewritten.timestamp_ms = 999;
    let rewritten_bytes = serde_json::to_vec(&rewritten).unwrap();
    let rewritten_head = link_digest(origin, origin, 1, &rewritten_bytes).unwrap();
    let replacement = entry(rewritten_head.as_bytes(), 2);
    let contents = format!(
        "{}\n{}\n",
        serde_json::to_string(&rewritten).unwrap(),
        serde_json::to_string(&replacement).unwrap()
    );
    assert!(
        AuthenticatedAuditHead::verify(
            &Governance::start(),
            &RuntimeIo::within(AUDIT_READ_TIMEOUT),
            identity(&genesis, &key.public_key()),
            &checkpoint,
            &contents
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn replay_authenticates_the_stored_bytes_including_json_whitespace() {
    let owner = Governance::start();
    let io = RuntimeIo::within(AUDIT_READ_TIMEOUT);
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let origin = genesis.digest();
    let record = entry(origin.as_bytes(), 1);
    let canonical = serde_json::to_vec(&record).unwrap();
    let head = link_digest(origin, origin, 1, &canonical).unwrap();
    let checkpoint = AuditCheckpoint::create(&genesis, 1, head, &key).unwrap();
    let spaced = format!(" {} \n", String::from_utf8(canonical).unwrap());
    assert!(
        AuthenticatedAuditHead::verify(
            &owner,
            &io,
            identity(&genesis, &key.public_key()),
            &checkpoint,
            &spaced
        )
        .await
        .is_err()
    );
    assert!(
        AuthenticatedAuditHead::recover(
            &owner,
            &io,
            identity(&genesis, &key.public_key()),
            &checkpoint,
            std::io::Cursor::new(spaced.as_bytes().to_vec())
        )
        .await
        .is_err()
    );
    let bytes = spaced.strip_suffix('\n').unwrap().as_bytes();
    let actual = link_digest(origin, origin, 1, bytes).unwrap();
    let matching = AuditCheckpoint::create(&genesis, 1, actual, &key).unwrap();
    assert_eq!(
        AuthenticatedAuditHead::verify(
            &owner,
            &io,
            identity(&genesis, &key.public_key()),
            &matching,
            &spaced
        )
        .await
        .unwrap()
        .digest(),
        actual
    );
}

#[tokio::test]
async fn recovery_authenticates_only_retained_prefix_and_preserves_arbitrary_tail() {
    let owner = Governance::start();
    let io = RuntimeIo::within(AUDIT_READ_TIMEOUT);
    let key = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        Uuid::from_u128(1),
        Uuid::from_u128(2),
        &key,
    )
    .unwrap();
    let origin = genesis.digest();
    let encoded = serde_json::to_vec(&entry(origin.as_bytes(), 1)).unwrap();
    let digest = link_digest(origin, origin, 1, &encoded).unwrap();
    let checkpoint = AuditCheckpoint::create(&genesis, 1, digest, &key).unwrap();
    let mut prefix = encoded;
    prefix.push(b'\n');
    for tail in [b"".as_slice(), b"{partial", b"\xff\x00", b"{invalid}\n"] {
        let mut bytes = prefix.clone();
        bytes.extend_from_slice(tail);
        let original = bytes.clone();
        let shared = std::sync::Arc::<[u8]>::from(bytes);
        let reader = std::io::Cursor::new(std::sync::Arc::clone(&shared));
        let recovery = AuthenticatedAuditHead::recover(
            &owner,
            &io,
            identity(&genesis, &key.public_key()),
            &checkpoint,
            reader,
        )
        .await
        .unwrap();
        assert_eq!(recovery.head.sequence(), 1);
        assert_eq!(recovery.head.digest(), digest);
        assert_eq!(
            recovery.committed_bytes,
            u64::try_from(prefix.len()).unwrap()
        );
        assert_eq!(recovery.has_uncommitted_tail, !tail.is_empty());
        assert_eq!(&*shared, original);
    }
    for length in [0, prefix.len() / 2, prefix.len() - 1] {
        let reader = std::io::Cursor::new(prefix[..length].to_vec());
        assert!(
            AuthenticatedAuditHead::recover(
                &owner,
                &io,
                identity(&genesis, &key.public_key()),
                &checkpoint,
                reader
            )
            .await
            .is_err()
        );
    }
}
