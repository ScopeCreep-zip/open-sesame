//! Operation receipts derived from the existing record/checkpoint transaction.

use serde::{Deserialize, Serialize};
use sesame_types::v1::{
    AuditCheckpoint, AuditDigest, AuditGenesis, CustodyAcknowledgement, DaemonId, Error, Result,
    TransitionExecution, TransitionIntent,
};
use uuid::Uuid;

use super::history::{MAX_RECORD_BYTES, link_digest};
use crate::v1::{AuditAction, AuditEntry};

/// The existing log checkpoint and the custodian's response attest the same
/// commit. Receipt issuance requires no additional persistence transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditReceipt {
    entry: AuditEntry,
    acknowledgement: CustodyAcknowledgement,
}

/// Exact retained operation and executor expected by a historical receipt consumer.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionExpectation<'a> {
    pub intent: &'a TransitionIntent,
    pub executor: DaemonId,
}

impl AuditReceipt {
    /// Reconstruct a lost response from the original record and custody proof.
    /// External trust is required here just as it is for a received wire receipt.
    /// # Errors
    /// Rejects invalid record bindings, signatures, or independently provisioned trust.
    pub fn recover(
        entry: AuditEntry,
        acknowledgement: CustodyAcknowledgement,
        genesis: &AuditGenesis,
        expected_log: Uuid,
        expected_installation: Uuid,
        authority: &[u8; 32],
        custody_authority: &[u8; 32],
    ) -> Result<Self> {
        let receipt = Self {
            entry,
            acknowledgement,
        };
        receipt.verify(
            genesis,
            expected_log,
            expected_installation,
            authority,
            custody_authority,
        )?;
        Ok(receipt)
    }

    pub(super) fn committed(entry: AuditEntry, acknowledgement: CustodyAcknowledgement) -> Self {
        Self {
            entry,
            acknowledgement,
        }
    }

    #[must_use]
    pub fn checkpoint(&self) -> &AuditCheckpoint {
        &self.acknowledgement.checkpoint
    }

    /// Authenticate this historical record against externally provisioned trust.
    /// This proves the signed record, not that this checkpoint is the latest head.
    /// # Errors
    /// Rejects non-independent authorities, invalid signatures, malformed records,
    /// or a checkpoint that does not commit this exact record.
    pub fn verify(
        &self,
        genesis: &AuditGenesis,
        expected_log: Uuid,
        expected_installation: Uuid,
        authority: &[u8; 32],
        custody_authority: &[u8; 32],
    ) -> Result<&AuditEntry> {
        let origin = genesis.verify(expected_log, expected_installation, authority)?;
        if authority == custody_authority {
            return Err(Error::Other(
                "receipt custody authority is not independent".into(),
            ));
        }
        self.acknowledgement
            .verify(custody_authority, self.checkpoint())?;
        if self.entry.sequence == 0 || self.entry.prev_hash.len() != 64 {
            return Err(Error::Other(
                "audit receipt has an invalid record position".into(),
            ));
        }
        let mut previous = [0u8; 32];
        hex::decode_to_slice(&self.entry.prev_hash, &mut previous)
            .map_err(|e| Error::Other(format!("audit receipt predecessor: {e}")))?;
        if hex::encode(previous) != self.entry.prev_hash {
            return Err(Error::Other(
                "audit receipt predecessor is not canonical".into(),
            ));
        }
        let previous = AuditDigest::from_bytes(origin.hash(), previous);
        if self.entry.sequence == 1 && previous != origin {
            return Err(Error::Other(
                "audit receipt has an invalid genesis predecessor".into(),
            ));
        }
        let bytes = serde_json::to_vec(&self.entry)
            .map_err(|e| Error::Other(format!("audit receipt encoding: {e}")))?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Error::Other("audit receipt exceeds record bound".into()));
        }
        let head = link_digest(origin, previous, self.entry.sequence, &bytes)?;
        self.checkpoint()
            .verify(origin, authority, self.entry.sequence, head)?;
        Ok(&self.entry)
    }

    /// Require an authenticated receipt for this exact operation and executor.
    /// # Errors
    /// Rejects receipt authentication failures, invalid execution evidence, or
    /// an operation/executor mismatch.
    pub fn verify_execution(
        &self,
        genesis: &AuditGenesis,
        expected_log: Uuid,
        expected_installation: Uuid,
        authority: &[u8; 32],
        custody_authority: &[u8; 32],
        expected: ExecutionExpectation<'_>,
    ) -> Result<&TransitionExecution> {
        let entry = self.verify(
            genesis,
            expected_log,
            expected_installation,
            authority,
            custody_authority,
        )?;
        let AuditAction::ProfileTransitionExecuted { execution } = &entry.action else {
            return Err(Error::Other(
                "audit receipt is not a transition execution".into(),
            ));
        };
        execution.validate()?;
        if &execution.intent != expected.intent || execution.executor != expected.executor {
            return Err(Error::Other(
                "transition receipt does not match operation authority".into(),
            ));
        }
        Ok(execution)
    }
}
