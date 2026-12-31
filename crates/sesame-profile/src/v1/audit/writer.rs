//! Authenticated append ordering and recovery-required failure handling.

use std::fs::File;
use std::io::{self, BufReader, Write};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use super::attestation::AuditAuthority;
use super::history::{
    AuthenticatedAuditHead, HistoricalReader, HistoryIdentity, Receipted, Record, invalid_history,
};
use super::provisioned::{AuditIo, Steps};
use super::receipt::Receipt;
use super::recovery::{RecoveryArchive, recover_file};
use crate::v1::{AuditAction, AuditEntry};
use sesame_types::v1::exact::{self, driver::Governance};
use sesame_types::v1::log_frame::Frame;
use sesame_types::v1::{
    AgentId, AuditCheckpoint, AuditDigest, AuditFrame, AuditGenesis, AuditHash, AuditLogId,
    AuditSigner, CustodyAcknowledgement, Error, InstallationUuid, Result, TransitionIntent,
};

/// Independently retained checkpoint authority. A successful commit means the
/// checkpoint is durable; compare-and-swap must reject a stale expected head.
pub trait CheckpointCustody<I: AuditIo> {
    /// Read the durably retained head from independent custody.
    /// # Errors
    /// Returns custody read or authentication failures.
    fn retained(&mut self, io: &I) -> impl Future<Output = Result<AuditCheckpoint>>;
    /// Durably commit an exact successor, or acknowledge its retained retry.
    /// # Errors
    /// Rejects stale or conflicting checkpoints and persistence failures.
    fn commit(
        &mut self,
        io: &I,
        expected: &AuditCheckpoint,
        next: &AuditCheckpoint,
    ) -> impl Future<Output = Result<CustodyAcknowledgement>>;
}

/// Historical proofs from the independently retained checkpoint journal.
pub trait HistoricalCheckpointCustody<I: AuditIo>: CheckpointCustody<I> {
    /// Retrieve an original signed commitment without advancing custody.
    /// # Errors
    /// Rejects missing positions and invalid or unavailable custody evidence.
    fn historical(
        &mut self,
        io: &I,
        sequence: u64,
    ) -> impl Future<Output = Result<CustodyAcknowledgement>>;
}

/// Persistence boundary for complete audit records. Implementations must make
/// every stored byte of the record durable before returning success.
/// `Write::flush` alone is insufficient: it only drains userspace buffers.
pub trait AuditRecordSink: Send + 'static {
    /// Persist the supplied record's stored bytes verbatim: its header, its
    /// payload and its padding.
    /// # Errors
    /// Returns any failure to write and durably synchronize the complete record.
    fn persist_record(&mut self, record: &Frame) -> io::Result<()>;
}

/// Replay evidence and the independently retained commitment it must match.
pub struct AuditResumeState {
    pub head: AuthenticatedAuditHead,
    pub checkpoint: AuditCheckpoint,
}

/// Only a writer needs the signing key. Verification borrows its public identity.
pub struct SigningHistory {
    pub genesis: AuditGenesis,
    pub authority: AuditAuthority,
    /// Attribution for new records, independent of the retained checkpoint.
    pub agent: Option<AgentId>,
}

/// Installation-provisioned trust, supplied independently of the log contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditInstallation {
    pub log_id: AuditLogId,
    pub installation_id: InstallationUuid,
    pub custody_authority: [u8; 32],
    /// The configured `[crypto] audit_hash`: the algorithm the history is
    /// hashed under.
    pub hash: AuditHash,
}

impl AuditRecordSink for std::fs::File {
    fn persist_record(&mut self, record: &Frame) -> io::Result<()> {
        self.write_all(record.stored())?;
        self.sync_all()
    }
}

/// Writer whose committed position advances only after record durability and
/// independently retained checkpoint acknowledgement, in that order.
pub struct AuthenticatedAuditWriter<W: AuditRecordSink, C> {
    owner: Arc<Governance>,
    writer: Arc<Mutex<W>>,
    custody: C,
    genesis: AuditGenesis,
    authority: AuditAuthority,
    custody_authority: [u8; 32],
    head: AuthenticatedAuditHead,
    checkpoint: AuditCheckpoint,
    agent: Option<AgentId>,
    state: Persistence,
}

#[expect(
    clippy::large_enum_variant,
    reason = "one inline slot per writer keeps custody recovery independent of heap allocation"
)]
enum Persistence {
    Ready,
    RecoveryRequired,
    AwaitingCustody(Pending),
}

struct Pending {
    /// The persisted record with the copy of its bytes its receipt carries,
    /// made before the sink was touched.
    record: Receipted,
    checkpoint: AuditCheckpoint,
}

impl<C> AuthenticatedAuditWriter<File, C> {
    /// Recover the retained file and compose the writer against independently
    /// provisioned installation trust. No signing or new checkpoint commit occurs
    /// during startup. The recovered descriptor and its exclusive lock become
    /// the writer's descriptor and lock.
    ///
    /// # Errors
    /// Rejects foreign origins, a history hashed under another algorithm than
    /// the configured one, shared authorities, changed custody commitments,
    /// missing committed history, a log past the retained checkpoint where
    /// `archive.tail` refuses one, and archive or file durability failures.
    pub async fn recover<S: Steps>(
        owner: &Arc<Governance>,
        io: &S,
        records: File,
        archive: RecoveryArchive,
        mut custody: C,
        history: SigningHistory,
        installation: AuditInstallation,
    ) -> Result<Self>
    where
        C: CheckpointCustody<S::Io>,
    {
        let AuditInstallation {
            log_id,
            installation_id,
            custody_authority,
            hash,
        } = installation;
        let genesis = &history.genesis;
        let public_key = history.authority.public_key();
        if custody_authority == public_key {
            return Err(Error::Other(
                "audit and custody authorities must be independent".into(),
            ));
        }
        if genesis.hash != hash {
            return Err(Error::Other(format!(
                "audit history is hashed under {:?}; the configured audit_hash is {hash:?}",
                genesis.hash
            )));
        }
        // Validate provisioned identity before recovery can modify either file.
        let identity = HistoryIdentity {
            genesis,
            log_id,
            installation_id,
            authority: &public_key,
        };
        identity.origin()?;
        let checkpoint = custody.retained(&io.step()).await?;
        let (records, head) =
            recover_file(owner, io, records, archive, identity, &checkpoint).await?;
        Self::resume(
            owner,
            &io.step(),
            records,
            custody,
            history,
            custody_authority,
            AuditResumeState { head, checkpoint },
        )
        .await
    }
}

impl<C> AuthenticatedAuditWriter<File, C> {
    /// Reconstruct an execution receipt from the retained descriptor and original
    /// independent commitment. This never signs, appends, or infers live authority.
    /// # Errors
    /// Rejects corrupt committed history, conflicting operation evidence, failed
    /// custody lookup, or an interrupted read.
    pub async fn execution_receipt<I: AuditIo>(
        &mut self,
        io: &I,
        intent: &TransitionIntent,
    ) -> Result<Option<Receipt>>
    where
        C: HistoricalCheckpointCustody<I>,
    {
        intent.validate()?;
        if !matches!(self.state, Persistence::Ready) {
            return Err(Error::Other(
                "audit receipt lookup requires recovery".into(),
            ));
        }
        let writer = Arc::clone(&self.writer);
        let file = io
            .blocking(move || {
                let file = writer
                    .lock()
                    .map_err(|_| Error::Other("audit sink poisoned".into()))?;
                HistoricalReader::new(&file)
            })
            .await?;
        let Some(entry) = self.find_execution(io, file, intent).await? else {
            return Ok(None);
        };
        let sequence = entry.entry().sequence;
        let entry = entry.receipted()?;
        let acknowledgement = self.custody.historical(io, sequence).await?;
        let receipt = Receipt::committed(entry, acknowledgement);
        receipt.verify(
            HistoryIdentity {
                genesis: &self.genesis,
                log_id: self.genesis.log_id,
                installation_id: self.genesis.installation_id,
                authority: &self.authority.public_key(),
            },
            &self.custody_authority,
        )?;
        Ok(Some(receipt))
    }

    async fn find_execution<I: AuditIo>(
        &mut self,
        io: &I,
        file: HistoricalReader,
        intent: &TransitionIntent,
    ) -> Result<Option<Record>> {
        let mut found: Option<Record> = None;
        let mut conflict = None;
        let replay = AuthenticatedAuditHead::replay(
            &self.owner, io,
            self.head.origin(),
            &self.checkpoint,
            BufReader::new(file),
            |record| {
                if let AuditAction::ProfileTransitionExecuted { execution } = &record.entry().action
                    && execution.intent.operation_id == intent.operation_id
                {
                    if let Err(error) = execution.validate() {
                        conflict = Some(error);
                    } else if &execution.intent != intent {
                        conflict = Some(Error::Other("historical operation intent conflict".into()));
                    } else if let Some(prior) = &found {
                        if !matches!(&prior.entry().action, AuditAction::ProfileTransitionExecuted { execution: earlier } if earlier == execution)
                        {
                            conflict = Some(Error::Other("conflicting historical executions".into()));
                        }
                    } else {
                        found = Some(record);
                    }
                }
                Ok(())
            },
        ).await.inspect_err(|error| {
            if invalid_history(error) {
                self.state = Persistence::RecoveryRequired;
            }
        })?;
        if replay.has_uncommitted_tail {
            self.state = Persistence::RecoveryRequired;
            return Err(Error::InvalidHistory(
                "audit log changed outside the writer".into(),
            ));
        }
        conflict.map_or(Ok(found), Err)
    }
}

impl<W: AuditRecordSink, C> AuthenticatedAuditWriter<W, C> {
    /// Append once and make one bounded attempt to recover a lost custody reply.
    /// An already-failed writer cannot substitute an earlier pending receipt for
    /// this action. Sink failures are never retried by this method.
    /// # Errors
    /// Retains both the original commit and reconciliation causes when recovery
    /// fails. The exact pending record remains owned by the poisoned writer.
    pub async fn append_and_reconcile<I: AuditIo>(
        &mut self,
        io: &I,
        action: AuditAction,
    ) -> Result<Receipt>
    where
        C: CheckpointCustody<I>,
    {
        let ready = matches!(self.state, Persistence::Ready);
        match self.append(io, action).await {
            Ok(receipt) => Ok(receipt),
            Err(commit) => {
                if !ready || !matches!(self.state, Persistence::AwaitingCustody(_)) {
                    return Err(commit);
                }
                match self.reconcile_checkpoint(io).await {
                    Ok(Some(receipt)) => Ok(receipt),
                    Ok(None) => Err(commit),
                    Err(reconciliation) => {
                        Err(Error::Io(io::Error::other(AuditCommitRecoveryFailure {
                            commit,
                            reconciliation,
                        })))
                    }
                }
            }
        }
    }

    /// Consume verified replay state and its independently retained checkpoint.
    /// The sink acknowledges complete-record durability explicitly.
    /// # Errors
    /// Rejects non-independent authorities, origin or checkpoint mismatch,
    /// and failures to read the current custody commitment.
    pub async fn resume<I: AuditIo>(
        owner: &Arc<Governance>,
        io: &I,
        writer: W,
        mut custody: C,
        history: SigningHistory,
        custody_authority: [u8; 32],
        replay: AuditResumeState,
    ) -> Result<Self>
    where
        C: CheckpointCustody<I>,
    {
        let SigningHistory {
            genesis,
            authority,
            agent,
        } = history;
        let AuditResumeState { head, checkpoint } = replay;
        if custody_authority == authority.public_key() {
            return Err(Error::Other(
                "audit and custody authorities must be independent".into(),
            ));
        }
        let origin = HistoryIdentity {
            genesis: &genesis,
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            authority: &authority.public_key(),
        }
        .origin()?;
        if origin != head.origin() {
            return Err(Error::Other("audit writer origin mismatch".into()));
        }
        checkpoint.verify(
            origin,
            &authority.public_key(),
            head.sequence(),
            head.digest(),
        )?;
        if custody.retained(io).await? != checkpoint {
            return Err(Error::Other(
                "audit resume checkpoint is no longer current".into(),
            ));
        }
        Ok(Self {
            owner: Arc::clone(owner),
            writer: Arc::new(Mutex::new(writer)),
            custody,
            genesis,
            authority,
            custody_authority,
            head,
            checkpoint,
            agent,
            state: Persistence::Ready,
        })
    }

    /// Persist a record and acknowledge its checkpoint before publishing the head.
    /// # Errors
    /// Returns encoding, signing, persistence, or custody failures; uncertain
    /// persistence disables further append until recovery or reconciliation.
    pub async fn append<I: AuditIo>(&mut self, io: &I, action: AuditAction) -> Result<Receipt>
    where
        C: CheckpointCustody<I>,
    {
        if !matches!(self.state, Persistence::Ready) {
            return Err(Error::Other(
                "authenticated audit writer requires recovery".into(),
            ));
        }
        let sequence = self
            .head
            .sequence()
            .checked_add(1)
            .ok_or_else(|| Error::Other("audit sequence exhausted".into()))?;
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(Error::audit_custody("audit clock precedes the epoch"))?;
        let timestamp_ms = u64::try_from(elapsed.as_millis())
            .map_err(Error::audit_custody("audit timestamp overflow"))?;
        let entry = AuditEntry::new(
            sequence,
            timestamp_ms,
            action,
            *self.head.digest().as_bytes(),
            self.agent,
        );
        let scope = self.owner.scope::<AuditFrame>();
        let frame = exact::encode_frame_async(&scope, &entry, io.deadline())
            .await
            .map_err(Error::audit_custody("audit record encoding stopped"))?
            .map_err(Error::audit_custody("audit record encoding refused"))?;
        // The record is admitted through the reader before it is signed or
        // persisted: what is written is what replay constructs.
        let record = Record::admit(&self.owner, io, frame).await?;
        let digest = record.link(self.head.origin(), self.head.digest())?;
        let checkpoint = AuditCheckpoint::create(&self.genesis, sequence, digest, &self.authority)?;
        let pending = Pending {
            record: record.receipted()?,
            checkpoint,
        };
        // Any error after touching the sink leaves an uncertain persisted tail.
        // The old committed head remains authoritative and further writes stop.
        self.state = Persistence::RecoveryRequired;
        let writer = Arc::clone(&self.writer);
        let pending = io
            .blocking(move || {
                writer
                    .lock()
                    .map_err(|_| Error::Other("audit sink poisoned".into()))?
                    .persist_record(pending.record.record().frame())
                    .map_err(Error::Io)?;
                Ok(pending)
            })
            .await?;
        self.state = Persistence::AwaitingCustody(pending);
        self.commit_pending(io).await
    }

    /// Resolve a lost custody acknowledgement without writing the record again.
    /// A sink failure has no known durable record and requires file recovery.
    /// # Errors
    /// Rejects unresolved sink durability, competing checkpoints, and custody
    /// read, commit, or acknowledgement authentication failures.
    pub async fn reconcile_checkpoint<I: AuditIo>(&mut self, io: &I) -> Result<Option<Receipt>>
    where
        C: CheckpointCustody<I>,
    {
        let pending = match &self.state {
            Persistence::Ready => {
                return Ok(None);
            }
            Persistence::RecoveryRequired => {
                return Err(Error::Other(
                    "audit sink durability is unresolved; reopen for recovery".into(),
                ));
            }
            Persistence::AwaitingCustody(pending) => pending,
        };
        let retained = self.custody.retained(io).await?;
        retained.verify(
            self.head.origin(),
            &self.authority.public_key(),
            retained.sequence,
            retained.head,
        )?;
        if retained != self.checkpoint && retained != pending.checkpoint {
            return Err(Error::Other(
                "audit custody contains a competing checkpoint".into(),
            ));
        }
        self.commit_pending(io).await.map(Some)
    }

    async fn commit_pending<I: AuditIo>(&mut self, io: &I) -> Result<Receipt>
    where
        C: CheckpointCustody<I>,
    {
        // Keep the durable frame in the writer across every suspension,
        // including loss of the task waiting for the acknowledgement.
        let Persistence::AwaitingCustody(pending) = &self.state else {
            return Err(Error::Other(
                "no durable audit record awaits custody".into(),
            ));
        };
        let acknowledgement = self
            .custody
            .commit(io, &self.checkpoint, &pending.checkpoint)
            .await?;
        acknowledgement.verify(&self.custody_authority, &pending.checkpoint)?;
        let Persistence::AwaitingCustody(pending) =
            std::mem::replace(&mut self.state, Persistence::RecoveryRequired)
        else {
            return Err(Error::Other("audit custody lost its pending record".into()));
        };
        self.checkpoint = pending.checkpoint;
        self.head
            .committed(self.checkpoint.sequence, self.checkpoint.head);
        self.state = Persistence::Ready;
        Ok(Receipt::committed(pending.record, acknowledgement))
    }

    /// Last checkpoint acknowledged by custody.
    #[must_use]
    pub fn checkpoint(&self) -> &AuditCheckpoint {
        &self.checkpoint
    }

    /// Last acknowledged sequence.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.head.sequence()
    }

    /// Last acknowledged head, never an uncertain tail.
    #[must_use]
    pub fn digest(&self) -> AuditDigest {
        self.head.digest()
    }
}

/// Both failures at an uncertain independent-custody boundary.
#[derive(Debug, thiserror::Error)]
#[error("audit commit and reconciliation failed")]
pub struct AuditCommitRecoveryFailure {
    #[source]
    pub commit: Error,
    pub reconciliation: Error,
}
