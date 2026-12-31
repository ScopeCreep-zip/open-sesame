use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, HistoryIdentity, link_digest};
use sesame_profile::v1::audit::provisioned::RuntimeIo;
use sesame_profile::v1::{AuditAction, AuditEntry};
use sesame_types::v1::exact::driver::{Contract, Governance};
use sesame_types::v1::exact::{DecodeError, encode_frame};
use sesame_types::v1::log_frame::Frame;
use sesame_types::v1::{AUDIT_READ_TIMEOUT, AuditFrame, Error};
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner};
use sesame_types::v1::{AuditDigest, AuditHash, AuditLogId, InstallationUuid, ProfileId};
use uuid::Uuid;
use zeroize::Zeroizing;

fn log() -> AuditLogId {
    AuditLogId::new(Uuid::from_u128(1)).unwrap()
}

fn installation() -> InstallationUuid {
    InstallationUuid::from_uuid(Uuid::from_u128(2))
}

fn key() -> AuditAuthority {
    AuditAuthority::from_seed(Zeroizing::new([7; 32]))
}

fn genesis(key: &AuditAuthority) -> AuditGenesis {
    AuditGenesis::create(AuditHash::Blake3, log(), installation(), key).unwrap()
}

fn identity<'a>(genesis: &'a AuditGenesis, authority: &'a [u8; 32]) -> HistoryIdentity<'a> {
    HistoryIdentity {
        genesis,
        log_id: log(),
        installation_id: installation(),
        authority,
    }
}

fn entry(previous: &[u8; 32], sequence: u64, timestamp_ms: u64) -> AuditEntry {
    AuditEntry::new(
        sequence,
        timestamp_ms,
        AuditAction::ProfileActivated {
            target: ProfileId::from_uuid(Uuid::from_u128(3)),
            duration_ms: 1,
        },
        *previous,
        None,
    )
}

/// The entry as its history stores it.
fn stored(owner: &Governance, entry: &AuditEntry) -> Frame {
    encode_frame(&owner.scope::<AuditFrame>(), entry).unwrap()
}

/// The class a refused record's bytes were refused with.
fn refused_record(error: &Error) -> DecodeError {
    let Error::InvalidRecord { cause, .. } = error else {
        panic!("not a record's refusal: {error}");
    };
    *cause.inspect::<DecodeError>().unwrap()
}

/// The transcript is the domain, the origin, the predecessor, the sequence
/// and the length as big-endian words, then the payload: 105 bytes here,
/// hashed by `b3sum` independently of this crate.
#[test]
fn audit_v2_link_matches_the_independent_binary_transcript() {
    let origin = AuditDigest::from_bytes(AuditHash::Blake3, *b"abcdefghijklmnopqrstuvwxyz012345");
    let previous = AuditDigest::from_bytes(AuditHash::Blake3, *b"0123456789abcdef0123456789abcdef");
    let head = link_digest(origin, previous, 0x0102_0304_0506_0708, b"a\n\xff").unwrap();
    assert_eq!(head.hash(), AuditHash::Blake3);
    assert_eq!(
        hex::encode(head.as_bytes()),
        "a4a1023c9e83e67e54a323b3417188755842e0006dd4c03d32034e70ef17f271"
    );
}

/// The limit is the payload's: a record of exactly that many bytes is read
/// as a record and judged by what it holds, and one byte more is no record
/// of this history, whatever it holds.
#[tokio::test]
async fn the_audit_limit_is_the_payloads() {
    let owner = Governance::start();
    let io = RuntimeIo::within(AUDIT_READ_TIMEOUT);
    let key = key();
    let genesis = genesis(&key);
    let origin = genesis.digest();
    let recover = async |frame: &Frame| {
        let head = link_digest(origin, origin, 1, frame.payload()).unwrap();
        let checkpoint = AuditCheckpoint::create(&genesis, 1, head, &key).unwrap();
        AuthenticatedAuditHead::recover(
            &owner,
            &io,
            identity(&genesis, &key.public_key()),
            &checkpoint,
            std::io::BufReader::with_capacity(17, std::io::Cursor::new(frame.stored().to_vec())),
        )
        .await
    };
    let record = stored(&owner, &entry(origin.as_bytes(), 1, 100));
    assert_eq!(
        recover(&record).await.unwrap().committed_bytes,
        u64::try_from(record.stored().len()).unwrap()
    );
    let limit = AuditFrame::BYTES;
    let most = Frame::holding(&vec![0; limit], u64::MAX).unwrap();
    assert!(matches!(
        recover(&most).await,
        Err(Error::InvalidRecord { .. })
    ));
    let over = Frame::holding(&vec![0; limit + 1], u64::MAX).unwrap();
    assert!(matches!(
        recover(&over).await,
        Err(Error::InvalidHistory(_))
    ));
}

#[tokio::test]
async fn authenticated_checkpoint_detects_terminal_modification_and_truncation() {
    let owner = Governance::start();
    let io = RuntimeIo::within(AUDIT_READ_TIMEOUT);
    let key = key();
    let genesis = genesis(&key);
    let origin = genesis.digest();
    let record = stored(&owner, &entry(origin.as_bytes(), 1, 100));
    let head = link_digest(origin, origin, 1, record.payload()).unwrap();
    let checkpoint = AuditCheckpoint::create(&genesis, 1, head, &key).unwrap();
    let verify = async |contents: &[u8]| {
        AuthenticatedAuditHead::verify(
            &owner,
            &io,
            identity(&genesis, &key.public_key()),
            &checkpoint,
            contents,
        )
        .await
    };
    let contents = record.stored();
    // A record cut one byte short is not a record.
    assert!(verify(&contents[..contents.len() - 1]).await.is_err());
    let verified = verify(contents).await.unwrap();
    assert_eq!(verified.sequence(), 1);
    assert_eq!(verified.digest(), head);
    assert!(verify(&[]).await.is_err());
    // A record after the committed one is no part of the history verified.
    assert!(verify(&[contents, contents].concat()).await.is_err());
    let changed = stored(&owner, &entry(origin.as_bytes(), 1, 101));
    assert!(verify(changed.stored()).await.is_err());
}

#[tokio::test]
async fn alternate_history_with_recomputed_links_does_not_match_retained_checkpoint() {
    let owner = Governance::start();
    let key = key();
    let genesis = genesis(&key);
    let origin = genesis.digest();
    let first = stored(&owner, &entry(origin.as_bytes(), 1, 100));
    let first_head = link_digest(origin, origin, 1, first.payload()).unwrap();
    let second = stored(&owner, &entry(first_head.as_bytes(), 2, 100));
    let head = link_digest(origin, first_head, 2, second.payload()).unwrap();
    let checkpoint = AuditCheckpoint::create(&genesis, 2, head, &key).unwrap();
    let verify = async |contents: &[u8]| {
        AuthenticatedAuditHead::verify(
            &owner,
            &RuntimeIo::within(AUDIT_READ_TIMEOUT),
            identity(&genesis, &key.public_key()),
            &checkpoint,
            contents,
        )
        .await
    };
    let committed = [first.stored(), second.stored()].concat();
    assert_eq!(verify(&committed).await.unwrap().digest(), head);
    // Every link of the rewritten history is consistent with the one before.
    let rewritten = stored(&owner, &entry(origin.as_bytes(), 1, 999));
    let rewritten_head = link_digest(origin, origin, 1, rewritten.payload()).unwrap();
    let replacement = stored(&owner, &entry(rewritten_head.as_bytes(), 2, 100));
    let contents = [rewritten.stored(), replacement.stored()].concat();
    assert!(matches!(
        verify(&contents).await,
        Err(Error::InvalidHistory(_))
    ));
}

/// A value has one encoding. Another spelling of a committed record's value
/// is refused as a record even under a checkpoint signed over its own bytes,
/// so neither the reader nor the commitment admits two records of one value.
#[tokio::test]
async fn a_second_spelling_of_a_record_is_no_record_under_any_checkpoint() {
    let owner = Governance::start();
    let io = RuntimeIo::within(AUDIT_READ_TIMEOUT);
    let key = key();
    let genesis = genesis(&key);
    let origin = genesis.digest();
    let record = stored(&owner, &entry(origin.as_bytes(), 1, 100));
    let canonical = record.payload();
    // {0: 1, …}: the sequence in one byte, restated in two.
    assert_eq!(canonical[..3], [0xa5, 0x00, 0x01]);
    let restated = [&[0xa5, 0x00, 0x18, 0x01][..], &canonical[3..]].concat();
    let restated = Frame::holding(&restated, AuditFrame::LIMIT).unwrap();
    let actual = link_digest(origin, origin, 1, restated.payload()).unwrap();
    let matching = AuditCheckpoint::create(&genesis, 1, actual, &key).unwrap();
    let Err(refused) = AuthenticatedAuditHead::verify(
        &owner,
        &io,
        identity(&genesis, &key.public_key()),
        &matching,
        restated.stored(),
    )
    .await
    else {
        panic!("read a second spelling of a record");
    };
    assert_eq!(refused_record(&refused), DecodeError::Malformed);
    // A byte after the value, inside the record, is refused as well.
    let suffixed = Frame::holding(&[canonical, &[0x00]].concat(), AuditFrame::LIMIT).unwrap();
    let actual = link_digest(origin, origin, 1, suffixed.payload()).unwrap();
    let matching = AuditCheckpoint::create(&genesis, 1, actual, &key).unwrap();
    let Err(refused) = AuthenticatedAuditHead::recover(
        &owner,
        &io,
        identity(&genesis, &key.public_key()),
        &matching,
        std::io::Cursor::new(suffixed.stored().to_vec()),
    )
    .await
    else {
        panic!("read a record with a suffix");
    };
    assert_eq!(refused_record(&refused), DecodeError::Trailing);
}

#[tokio::test]
async fn recovery_authenticates_only_retained_prefix_and_preserves_arbitrary_tail() {
    let owner = Governance::start();
    let io = RuntimeIo::within(AUDIT_READ_TIMEOUT);
    let key = key();
    let genesis = genesis(&key);
    let origin = genesis.digest();
    let record = stored(&owner, &entry(origin.as_bytes(), 1, 100));
    let digest = link_digest(origin, origin, 1, record.payload()).unwrap();
    let checkpoint = AuditCheckpoint::create(&genesis, 1, digest, &key).unwrap();
    let prefix = record.stored().to_vec();
    // Nothing, a header cut short, a header no writer makes, and a whole
    // record that holds no entry.
    let junk = Frame::holding(b"junk", AuditFrame::LIMIT).unwrap();
    for tail in [
        b"".as_slice(),
        b"\x03\0\0",
        b"\xff\x00\xff\x00\xff\x00\xff\x00",
        junk.stored(),
    ] {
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
