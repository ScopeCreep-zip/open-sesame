use std::io;

use sesame_bus::v1::hub::{Hub, Inboxes};
use sesame_layout::v1::Layout;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, HistoryIdentity};
use sesame_profile::v1::audit::writer::{
    AuditRecordSink, AuditResumeState, AuthenticatedAuditWriter, SigningHistory,
};
use sesame_types::v1::{
    AuditCheckpoint, AuditGenesis, AuditHash, AuditLogId, AuditSigner, DaemonId, InstallationUuid,
    NoiseCipher, NoiseHash, ProfileAvailability, ProfileId, TransitionFailure, TransitionId,
    TransitionIntent, TrustProfileName,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::execute;

/// A sink no record is durable in.
struct FailedSink;

impl AuditRecordSink for FailedSink {
    fn persist_record(&mut self, record: &sesame_types::v1::log_frame::Frame) -> io::Result<()> {
        // A whole stored record: its header, its payload and its padding.
        assert_eq!(record.stored().len() % 8, 0);
        assert!(record.stored().len() > record.payload().len());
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
    let owner = std::sync::Arc::new(sesame_types::v1::exact::driver::Governance::start());
    let io = sesame_profile::v1::audit::provisioned::RuntimeIo::within(
        sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT,
    );
    let hub = Hub::open(
        &owner,
        &layout,
        &[],
        NoiseCipher::default(),
        NoiseHash::default(),
        Inboxes::default(),
    )
    .await
    .unwrap();
    let intent = TransitionIntent {
        operation_id: TransitionId::generate(),
        target: ProfileId::new(),
        profile: TrustProfileName::try_from("work").unwrap(),
        requested_by: DaemonId::new(),
        desired: ProfileAvailability::Active,
        compensates: None,
    };
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custodian = CustodyAuthority::from_seed(Zeroizing::new([8; 32]));
    let custody_authority = custodian.public_key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        AuditLogId::new(Uuid::new_v4()).unwrap(),
        InstallationUuid::from_uuid(Uuid::new_v4()),
        &signer,
    )
    .unwrap();
    let origin = genesis.digest();
    let initial = AuditCheckpoint::create(&genesis, 0, origin, &signer).unwrap();
    let custody = FileCheckpointCustody::enroll(
        &owner,
        &io,
        tempfile::tempfile().unwrap(),
        initial,
        signer.public_key(),
        custodian,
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
            authority: &signer.public_key(),
        },
        &initial,
        &[],
    )
    .await
    .unwrap();
    let mut audit = AuthenticatedAuditWriter::resume(
        &owner,
        &io,
        FailedSink,
        custody,
        SigningHistory {
            genesis,
            authority: signer,
            agent: None,
        },
        custody_authority,
        AuditResumeState {
            head,
            checkpoint: initial,
        },
    )
    .await
    .unwrap();
    for _ in 0..2 {
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            execute(&io, &intent, &hub, &mut audit),
        )
        .await
        .expect("answered before the secrets daemon's absence is waited out");
        assert!(matches!(
            result,
            Err(super::Outcome::Refused(
                TransitionFailure::PersistenceUnavailable
            ))
        ));
        assert_eq!(audit.sequence(), 0);
        assert_eq!(audit.digest(), origin);
    }
}
