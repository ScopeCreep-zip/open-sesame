use sesame_profile::v1::AuditAction;
use sesame_profile::v1::audit::attestation::{AuditAuthority, CustodyAuthority};
use sesame_profile::v1::audit::custody::FileCheckpointCustody;
use sesame_profile::v1::audit::history::{AuthenticatedAuditHead, HistoryIdentity};
use sesame_profile::v1::audit::provisioned::{AuditIo, RuntimeIo};
use sesame_profile::v1::audit::writer::{
    AuditResumeState, AuthenticatedAuditWriter, CheckpointCustody, SigningHistory,
};
use sesame_types::v1::AuditHash;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditSigner, CustodyAcknowledgement};
use sesame_types::v1::{Error, ProfileId, Result};
use uuid::Uuid;
use zeroize::Zeroizing;

struct LostReply {
    custody: FileCheckpointCustody,
    lost: bool,
}
impl<I: AuditIo> CheckpointCustody<I> for LostReply {
    async fn retained(&mut self, io: &I) -> Result<AuditCheckpoint> {
        self.custody.retained(io).await
    }
    async fn commit(
        &mut self,
        io: &I,
        expected: &AuditCheckpoint,
        next: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement> {
        let reply = self.custody.commit(io, expected, next).await?;
        if !std::mem::replace(&mut self.lost, true) {
            return Err(Error::Other("reply lost after durable commit".into()));
        }
        Ok(reply)
    }
}

#[tokio::test]
async fn bounded_retry_delivers_original_receipt_with_one_durable_record() {
    let owner = std::sync::Arc::new(Governance::start());
    let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
    let signer = AuditAuthority::from_seed(Zeroizing::new([7; 32]));
    let custodian = CustodyAuthority::from_seed(Zeroizing::new([8; 32]));
    let public = signer.public_key();
    let custody_public = custodian.public_key();
    let genesis = AuditGenesis::create(
        AuditHash::Blake3,
        sesame_types::v1::AuditLogId::new(Uuid::new_v4()).unwrap(),
        sesame_types::v1::InstallationUuid::from_uuid(Uuid::new_v4()),
        &signer,
    )
    .unwrap();
    let initial = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &signer).unwrap();
    let identity = HistoryIdentity {
        genesis: &genesis,
        log_id: genesis.log_id,
        installation_id: genesis.installation_id,
        authority: &public,
    };
    let head = AuthenticatedAuditHead::verify(&owner, &io, identity, &initial, &[])
        .await
        .unwrap();
    let custody = FileCheckpointCustody::enroll(
        &owner,
        &io,
        tempfile::tempfile().unwrap(),
        initial,
        public,
        custodian,
    )
    .await
    .unwrap();
    let records = tempfile::NamedTempFile::new().unwrap();
    let file = records.reopen().unwrap();
    let target = ProfileId::new();
    let mut writer = AuthenticatedAuditWriter::resume(
        &owner,
        &io,
        file,
        LostReply {
            custody,
            lost: false,
        },
        SigningHistory {
            genesis,
            authority: signer,
            agent: None,
        },
        custody_public,
        AuditResumeState {
            head,
            checkpoint: initial,
        },
    )
    .await
    .unwrap();
    let receipt = writer
        .append_and_reconcile(
            &io,
            AuditAction::ProfileActivated {
                target,
                duration_ms: 17,
            },
        )
        .await
        .unwrap();
    let entry = receipt.verify(identity, &custody_public).unwrap();
    assert!(
        matches!(entry.action, AuditAction::ProfileActivated { target: retained, duration_ms: 17 } if retained == target)
    );
    // The log holds one record, the one the receipt carries.
    let bytes = std::fs::read(records.path()).unwrap();
    assert_eq!(receipt.proof().record.stored().unwrap().stored(), bytes);
    assert_eq!(writer.sequence(), 1);
    assert!(writer.reconcile_checkpoint(&io).await.unwrap().is_none());
}
