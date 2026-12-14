//! Authenticated append ordering and recovery-required failure handling.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use super::attestation::AuditAuthority;
use super::history::{AuthenticatedAuditHead, MAX_RECORD_BYTES, byte_count, link_digest};
use super::receipt::AuditReceipt;
use super::recovery::{RecoveryArchive, recover_file};
use crate::v1::{AuditAction, AuditEntry};
use sesame_types::v1::{
    AgentId, AuditCheckpoint, AuditDigest, AuditGenesis, AuditHash, AuditSigner,
    CustodyAcknowledgement, Error, Result, TransitionIntent,
};
use uuid::Uuid;

/// Independently retained checkpoint authority. A successful commit means the
/// checkpoint is durable; compare-and-swap must reject a stale expected head.
pub trait CheckpointCustody {
    /// Read the durably retained head from independent custody.
    /// # Errors
    /// Returns custody read or authentication failures.
    fn retained(&mut self) -> Result<AuditCheckpoint>;
    /// Durably commit an exact successor, or acknowledge its retained retry.
    /// # Errors
    /// Rejects stale or conflicting checkpoints and persistence failures.
    fn commit(
        &mut self,
        expected: &AuditCheckpoint,
        next: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement>;
}

/// Historical proofs from the independently retained checkpoint journal.
pub trait HistoricalCheckpointCustody: CheckpointCustody {
    /// Retrieve an original signed commitment without advancing custody.
    /// # Errors
    /// Rejects missing positions and invalid or unavailable custody evidence.
    fn historical(&mut self, sequence: u64) -> Result<CustodyAcknowledgement>;
}

/// Persistence boundary for complete audit records. Implementations must make
/// both bytes and the terminating newline durable before returning success.
/// `Write::flush` alone is insufficient: it only drains userspace buffers.
pub trait AuditRecordSink {
    /// # Errors
    /// Returns any failure to write and durably synchronize the complete record.
    fn persist_record(&mut self, record: &[u8]) -> io::Result<()>;
}

/// Replay evidence and the independently retained commitment it must match.
pub struct AuditResumeState {
    pub head: AuthenticatedAuditHead,
    pub checkpoint: AuditCheckpoint,
}

/// Installation-provisioned trust, supplied independently of the log contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditInstallation {
    pub log_id: Uuid,
    pub installation_id: Uuid,
    pub custody_authority: [u8; 32],
    /// The configured `[crypto] audit_hash`: the algorithm the history is
    /// hashed under.
    pub hash: AuditHash,
}

impl AuditRecordSink for std::fs::File {
    fn persist_record(&mut self, record: &[u8]) -> io::Result<()> {
        self.write_all(record)?;
        self.write_all(b"\n")?;
        self.sync_all()
    }
}

/// Writer whose committed position advances only after record durability and
/// independently retained checkpoint acknowledgement, in that order.
pub struct AuthenticatedAuditWriter<W: AuditRecordSink, C: CheckpointCustody> {
    writer: W,
    custody: C,
    genesis: AuditGenesis,
    authority: AuditAuthority,
    custody_authority: [u8; 32],
    head: AuthenticatedAuditHead,
    checkpoint: AuditCheckpoint,
    agent: Option<AgentId>,
    failed: bool,
    pending: Option<(AuditEntry, AuditCheckpoint)>,
    buffer: Vec<u8>,
}

impl<C: CheckpointCustody> AuthenticatedAuditWriter<File, C> {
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
    pub fn recover(
        records: File,
        archive: RecoveryArchive<'_>,
        mut custody: C,
        genesis: AuditGenesis,
        authority: AuditAuthority,
        installation: AuditInstallation,
        agent: Option<AgentId>,
    ) -> Result<Self> {
        let AuditInstallation {
            log_id,
            installation_id,
            custody_authority,
            hash,
        } = installation;
        let public_key = authority.public_key();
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
        genesis.verify(log_id, installation_id, &public_key)?;
        let checkpoint = custody.retained()?;
        let (records, head) = recover_file(
            records,
            archive,
            &genesis,
            log_id,
            installation_id,
            &public_key,
            &checkpoint,
        )?;
        Self::resume(
            records,
            custody,
            genesis,
            authority,
            custody_authority,
            AuditResumeState { head, checkpoint },
            agent,
        )
    }
}

impl<C: HistoricalCheckpointCustody> AuthenticatedAuditWriter<File, C> {
    /// Reconstruct an execution receipt from the retained descriptor and original
    /// independent commitment. This never signs, appends, or infers live authority.
    /// # Errors
    /// Rejects corrupt committed history, conflicting operation evidence, failed
    /// custody lookup, or descriptor-position restoration failures.
    pub fn execution_receipt(&mut self, intent: &TransitionIntent) -> Result<Option<AuditReceipt>> {
        intent.validate()?;
        if self.failed {
            return Err(Error::Other(
                "audit receipt lookup requires recovery".into(),
            ));
        }
        self.writer.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
        let result = self.find_execution(intent);
        let restore = self.writer.seek(SeekFrom::End(0)).map_err(Error::Io);
        match (result, restore) {
            (Ok(entry), Ok(_)) => {
                let Some(entry) = entry else {
                    return Ok(None);
                };
                let acknowledgement = self.custody.historical(entry.sequence)?;
                AuditReceipt::recover(
                    entry,
                    acknowledgement,
                    &self.genesis,
                    self.genesis.log_id,
                    self.genesis.installation_id,
                    &self.authority.public_key(),
                    &self.custody_authority,
                )
                .map(Some)
            }
            (Err(error), Ok(_)) | (Ok(_), Err(error)) => {
                self.failed = true;
                Err(error)
            }
            (Err(commit), Err(reconciliation)) => {
                self.failed = true;
                Err(Error::Io(io::Error::other(AuditCommitRecoveryFailure {
                    commit,
                    reconciliation,
                })))
            }
        }
    }

    fn find_execution(&mut self, intent: &TransitionIntent) -> Result<Option<AuditEntry>> {
        let mut reader = BufReader::new(&mut self.writer);
        let mut line = Vec::new();
        let mut previous = self.genesis.digest();
        let mut found = None;
        let most_read = byte_count(MAX_RECORD_BYTES + 2)?;
        for sequence in 1..=self.checkpoint.sequence {
            line.clear();
            Read::by_ref(&mut reader)
                .take(most_read)
                .read_until(b'\n', &mut line)
                .map_err(Error::Io)?;
            if line.last() != Some(&b'\n') || line.len() > MAX_RECORD_BYTES + 1 {
                return Err(Error::Other(
                    "committed audit record is incomplete or oversized".into(),
                ));
            }
            line.pop();
            let entry: AuditEntry = serde_json::from_slice(&line)
                .map_err(|error| Error::Other(format!("historical audit record: {error}")))?;
            if entry.sequence != sequence || entry.prev_hash != hex::encode(previous.as_bytes()) {
                return Err(Error::Other("historical audit linkage mismatch".into()));
            }
            previous = link_digest(self.genesis.digest(), previous, sequence, &line)?;
            if let AuditAction::ProfileTransitionExecuted { execution } = &entry.action
                && execution.intent.operation_id == intent.operation_id
            {
                execution.validate()?;
                if &execution.intent != intent {
                    return Err(Error::Other("historical operation intent conflict".into()));
                }
                if let Some(prior) = &found {
                    let prior: &AuditEntry = prior;
                    if serde_json::to_vec(&prior.action).map_err(|e| Error::Other(e.to_string()))?
                        != serde_json::to_vec(&entry.action)
                            .map_err(|e| Error::Other(e.to_string()))?
                    {
                        return Err(Error::Other("conflicting historical executions".into()));
                    }
                } else {
                    found = Some(entry);
                }
            }
        }
        if previous != self.checkpoint.head {
            return Err(Error::Other(
                "historical audit differs from retained commitment".into(),
            ));
        }
        Ok(found)
    }
}

impl<W: AuditRecordSink, C: CheckpointCustody> AuthenticatedAuditWriter<W, C> {
    /// Append once and make one bounded attempt to recover a lost custody reply.
    /// An already-failed writer cannot substitute an earlier pending receipt for
    /// this action. Sink failures are never retried by this method.
    /// # Errors
    /// Retains both the original commit and reconciliation causes when recovery
    /// fails. The exact pending record remains owned by the poisoned writer.
    pub fn append_and_reconcile(&mut self, action: AuditAction) -> Result<AuditReceipt> {
        if self.failed {
            return self.append(action);
        }
        match self.append(action) {
            Ok(receipt) => Ok(receipt),
            Err(commit) => {
                if self.pending.is_none() {
                    return Err(commit);
                }
                match self.reconcile_checkpoint() {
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
    pub fn resume(
        writer: W,
        mut custody: C,
        genesis: AuditGenesis,
        authority: AuditAuthority,
        custody_authority: [u8; 32],
        replay: AuditResumeState,
        agent: Option<AgentId>,
    ) -> Result<Self> {
        let AuditResumeState { head, checkpoint } = replay;
        if custody_authority == authority.public_key() {
            return Err(Error::Other(
                "audit and custody authorities must be independent".into(),
            ));
        }
        let origin = genesis.verify(
            genesis.log_id,
            genesis.installation_id,
            &authority.public_key(),
        )?;
        if origin != head.origin() {
            return Err(Error::Other("audit writer origin mismatch".into()));
        }
        checkpoint.verify(
            origin,
            &authority.public_key(),
            head.sequence(),
            head.digest(),
        )?;
        if custody.retained()? != checkpoint {
            return Err(Error::Other(
                "audit resume checkpoint is no longer current".into(),
            ));
        }
        Ok(Self {
            writer,
            custody,
            genesis,
            authority,
            custody_authority,
            head,
            checkpoint,
            agent,
            failed: false,
            pending: None,
            buffer: Vec::with_capacity(1024),
        })
    }

    /// Persist a record and acknowledge its checkpoint before publishing the head.
    /// # Errors
    /// Returns encoding, signing, persistence, or custody failures; uncertain
    /// persistence disables further append until recovery or reconciliation.
    pub fn append(&mut self, action: AuditAction) -> Result<AuditReceipt> {
        if self.failed {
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
            .map_err(|e| Error::Other(format!("audit clock: {e}")))?;
        let timestamp_ms = u64::try_from(elapsed.as_millis())
            .map_err(|e| Error::Other(format!("audit timestamp: {e}")))?;
        let entry = AuditEntry {
            sequence,
            timestamp_ms,
            action,
            prev_hash: hex::encode(self.head.digest().as_bytes()),
            agent_id: self.agent,
        };
        self.buffer.clear();
        serde_json::to_writer(LimitedBuffer(&mut self.buffer), &entry)
            .map_err(|e| Error::Other(format!("audit record encoding: {e}")))?;
        let digest = link_digest(
            self.head.origin(),
            self.head.digest(),
            sequence,
            &self.buffer,
        )?;
        let checkpoint = AuditCheckpoint::create(&self.genesis, sequence, digest, &self.authority)?;
        // Any error after touching the sink leaves an uncertain persisted tail.
        // The old committed head remains authoritative and further writes stop.
        self.failed = true;
        self.writer
            .persist_record(&self.buffer)
            .map_err(Error::Io)?;
        self.pending = Some((entry, checkpoint.clone()));
        let acknowledgement = self.custody.commit(&self.checkpoint, &checkpoint)?;
        acknowledgement.verify(&self.custody_authority, &checkpoint)?;
        self.head.committed(sequence, digest);
        self.checkpoint = checkpoint;
        self.failed = false;
        self.take_receipt(acknowledgement)
    }

    /// Resolve a lost custody acknowledgement without writing the record again.
    /// A sink failure has no known durable record and requires file recovery.
    /// # Errors
    /// Rejects unresolved sink durability, competing checkpoints, and custody
    /// read, commit, or acknowledgement authentication failures.
    pub fn reconcile_checkpoint(&mut self) -> Result<Option<AuditReceipt>> {
        let Some(next) = self
            .pending
            .as_ref()
            .map(|(_, checkpoint)| checkpoint.clone())
        else {
            return if self.failed {
                Err(Error::Other(
                    "audit sink durability is unresolved; reopen for recovery".into(),
                ))
            } else {
                Ok(None)
            };
        };
        let retained = self.custody.retained()?;
        retained.verify(
            self.head.origin(),
            &self.authority.public_key(),
            retained.sequence,
            retained.head,
        )?;
        if retained != self.checkpoint && retained != next {
            return Err(Error::Other(
                "audit custody contains a competing checkpoint".into(),
            ));
        }
        let acknowledgement = self.custody.commit(&self.checkpoint, &next)?;
        acknowledgement.verify(&self.custody_authority, &next)?;
        self.head.committed(next.sequence, next.head);
        self.checkpoint = next;
        self.failed = false;
        self.take_receipt(acknowledgement).map(Some)
    }

    fn take_receipt(&mut self, acknowledgement: CustodyAcknowledgement) -> Result<AuditReceipt> {
        self.pending
            .take()
            .map(|(entry, _)| AuditReceipt::committed(entry, acknowledgement))
            .ok_or_else(|| Error::Other("committed audit record has no receipt state".into()))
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

struct LimitedBuffer<'a>(&'a mut Vec<u8>);

/// Both failures at an uncertain independent-custody boundary.
#[derive(Debug, thiserror::Error)]
#[error("audit commit failed: {commit}; reconciliation failed: {reconciliation}")]
pub struct AuditCommitRecoveryFailure {
    #[source]
    pub commit: Error,
    pub reconciliation: Error,
}

impl Write for LimitedBuffer<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RECORD_BYTES.saturating_sub(self.0.len()) {
            return Err(io::Error::other("audit record exceeds encoding limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
