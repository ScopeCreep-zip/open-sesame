use std::io;

use sesame_bus::v1::hub::{Hub, Inboxes};
use sesame_layout::v1::Layout;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::AuthenticatedAuditHead;
use sesame_profile::v1::audit::writer::{
    AuditRecordSink, AuditResumeState, AuthenticatedAuditWriter,
};
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, AuditHash, AuditSigner, DaemonId, NoiseCipher, NoiseHash,
    ProfileAvailability, ProfileId, TransitionFailure, TransitionIntent, TrustProfileName,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::execute;

/// A sink no record is durable in.
struct FailedSink;

impl AuditRecordSink for FailedSink {
    fn persist_record(&mut self, _bytes: &[u8]) -> io::Result<()> {
        Err(io::Error::other("the record is not durable"))
    }
}

/// An intent that is not recorded is not executed: the answer comes before
/// the waits for an absent secrets daemon would end, the audit head does
/// not advance, and a second attempt on the failed writer ends the same
/// way.
#[tokio::test]
async fn an_intent_that_is_not_recorded_is_not_asked_of_the_secrets_daemon() {
    // A hub nobody dials: an execution that was asked for would wait out
    // the secrets daemon's absence.
    let root = tempfile::tempdir().unwrap();
    let layout = Layout::under(root.path());
    layout.bootstrap().unwrap();
    let hub = Hub::open(
        &layout,
        &[],
        NoiseCipher::default(),
        NoiseHash::default(),
        Inboxes::default(),
    )
    .await
    .unwrap();
    let intent = TransitionIntent {
        operation_id: Uuid::new_v4(),
        target: ProfileId::new(),
        profile: TrustProfileName::try_from("work").unwrap(),
        requested_by: DaemonId::new(),
        desired: ProfileAvailability::Active,
        compensates: None,
    };
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custodian = CustodyAuthority::from_seed(Zeroizing::new([8; 32]));
    let custody_authority = custodian.public_key();
    let genesis =
        AuditGenesis::create(AuditHash::Blake3, Uuid::new_v4(), Uuid::new_v4(), &signer).unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &signer).unwrap();
    let custody = FileCheckpointCustody::enroll(
        tempfile::tempfile().unwrap(),
        initial.clone(),
        signer.public_key(),
        custodian,
    )
    .unwrap();
    let head = AuthenticatedAuditHead::verify(
        &genesis,
        genesis.log_id,
        genesis.installation_id,
        &signer.public_key(),
        &initial,
        "",
    )
    .unwrap();
    let mut audit = AuthenticatedAuditWriter::resume(
        FailedSink,
        custody,
        genesis,
        signer,
        custody_authority,
        AuditResumeState {
            head,
            checkpoint: initial,
        },
        None,
    )
    .unwrap();
    for _ in 0..2 {
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            execute(intent.clone(), &hub, &mut audit),
        )
        .await
        .expect("answered before the secrets daemon's absence is waited out");
        assert_eq!(result, Err(TransitionFailure::PersistenceUnavailable));
        assert_eq!(audit.sequence(), 0);
        assert_eq!(audit.digest(), origin);
    }
}
