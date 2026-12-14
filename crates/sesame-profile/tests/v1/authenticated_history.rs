use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, link_digest};
use sesame_profile::v1::{AuditAction, AuditEntry};
use sesame_types::v1::AuditHash;
use sesame_types::v1::ProfileId;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use uuid::Uuid;
use zeroize::Zeroizing;

fn entry(previous: &[u8; 32], sequence: u64) -> AuditEntry {
    AuditEntry {
        sequence,
        timestamp_ms: 100,
        action: AuditAction::ProfileActivated {
            target: ProfileId::from_uuid(Uuid::from_u128(3)),
            duration_ms: 1,
        },
        prev_hash: hex::encode(previous),
        agent_id: None,
    }
}

#[test]
fn authenticated_checkpoint_detects_terminal_modification_and_truncation() {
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
    let verify = |contents: &str| {
        AuthenticatedAuditHead::verify(
            &genesis,
            genesis.log_id,
            genesis.installation_id,
            &key.public_key(),
            &checkpoint,
            contents,
        )
    };
    let verified = verify(&contents).unwrap();
    assert_eq!(verified.sequence(), 1);
    assert_eq!(verified.digest(), head);
    assert!(verify("").is_err());
    let mut changed = first;
    changed.timestamp_ms += 1;
    assert!(verify(&serde_json::to_string(&changed).unwrap()).is_err());
}

#[test]
fn alternate_history_with_recomputed_links_does_not_match_retained_checkpoint() {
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
            &genesis,
            genesis.log_id,
            genesis.installation_id,
            &key.public_key(),
            &checkpoint,
            &contents
        )
        .is_err()
    );
}

#[test]
fn json_whitespace_does_not_change_record_identity() {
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
            &genesis,
            genesis.log_id,
            genesis.installation_id,
            &key.public_key(),
            &checkpoint,
            &spaced
        )
        .is_ok()
    );
}

#[test]
fn recovery_authenticates_only_retained_prefix_and_preserves_arbitrary_tail() {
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
        let mut reader = std::io::Cursor::new(bytes);
        let recovery = AuthenticatedAuditHead::recover(
            &genesis,
            genesis.log_id,
            genesis.installation_id,
            &key.public_key(),
            &checkpoint,
            &mut reader,
        )
        .unwrap();
        assert_eq!(recovery.head.sequence(), 1);
        assert_eq!(recovery.head.digest(), digest);
        assert_eq!(
            recovery.committed_bytes,
            u64::try_from(prefix.len()).unwrap()
        );
        assert_eq!(recovery.has_uncommitted_tail, !tail.is_empty());
        assert_eq!(reader.into_inner(), original);
    }
    for length in [0, prefix.len() / 2, prefix.len() - 1] {
        let mut reader = std::io::Cursor::new(&prefix[..length]);
        assert!(
            AuthenticatedAuditHead::recover(
                &genesis,
                genesis.log_id,
                genesis.installation_id,
                &key.public_key(),
                &checkpoint,
                &mut reader
            )
            .is_err()
        );
    }
}
