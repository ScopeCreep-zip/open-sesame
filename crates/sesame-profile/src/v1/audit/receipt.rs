//! Operation receipts derived from the existing record/checkpoint transaction.

use sesame_types::v1::exact::Held;
use sesame_types::v1::exact::driver::Scope;
use sesame_types::v1::{
    AuditCheckpoint, AuditDigest, AuditFrame, AuditReceipt, CustodyAcknowledgement, DaemonId,
    Error, Result, TransitionExecution, TransitionIntent,
};
use std::borrow::Borrow;

use super::history::{HistoryIdentity, Receipted};
use crate::v1::{AuditAction, AuditEntry};

/// The existing log checkpoint and the custodian's response attest the same
/// commit. Receipt issuance requires no additional persistence transaction.
/// A writer owns the evidence. A receiver borrows it for verification.
#[derive(Debug)]
pub struct Receipt<R = AuditReceipt> {
    proof: R,
    /// Constructed from the proof's own record bytes, never supplied beside
    /// them.
    entry: Held<AuditEntry>,
}

/// Exact retained operation and executor expected by a historical receipt consumer.
#[derive(Debug, Clone, Copy)]
pub struct ExecutionExpectation<'a> {
    pub intent: &'a TransitionIntent,
    pub executor: DaemonId,
}

impl<'a> Receipt<&'a AuditReceipt> {
    /// Borrow a received proof and independently admit its original record.
    /// # Errors
    /// Rejects a malformed or oversized record and failed retention.
    pub fn admit(scope: &Scope<'_, AuditFrame>, proof: &'a AuditReceipt) -> Result<Self> {
        Ok(Self {
            proof,
            entry: AuditEntry::held(scope, proof.record.payload())?,
        })
    }
}

impl From<Receipt> for AuditReceipt {
    fn from(receipt: Receipt) -> Self {
        receipt.proof
    }
}

impl Receipt {
    /// Reconstruct a lost response from a record's original bytes and its
    /// custody proof. External trust is required here just as it is for a
    /// received wire receipt.
    /// # Errors
    /// Rejects invalid record bindings, signatures, or independently provisioned trust.
    pub fn recover(
        scope: &Scope<'_, AuditFrame>,
        record: AuditFrame,
        acknowledgement: CustodyAcknowledgement,
        identity: HistoryIdentity<'_>,
        custody_authority: &[u8; 32],
    ) -> Result<Self> {
        let receipt = Self {
            entry: AuditEntry::held(scope, record.payload())?,
            proof: AuditReceipt {
                record,
                acknowledgement,
            },
        };
        receipt.verify(identity, custody_authority)?;
        Ok(receipt)
    }

    /// The receipt of a committed record. The record's bytes were copied
    /// for it before the record was persisted ([`Record::receipted`]), so
    /// nothing can be refused once custody has acknowledged it.
    pub(super) fn committed(record: Receipted, acknowledgement: CustodyAcknowledgement) -> Self {
        let (record, entry) = record.into_parts();
        Self {
            proof: AuditReceipt {
                record,
                acknowledgement,
            },
            entry,
        }
    }
}

impl<R: Borrow<AuditReceipt>> Receipt<R> {
    #[must_use]
    pub fn proof(&self) -> &AuditReceipt {
        self.proof.borrow()
    }

    #[must_use]
    pub fn checkpoint(&self) -> &AuditCheckpoint {
        &self.proof().acknowledgement.checkpoint
    }

    /// Authenticate this historical record against externally provisioned trust.
    /// This proves the signed record, not that this checkpoint is the latest head.
    /// # Errors
    /// Rejects non-independent authorities, invalid signatures, malformed records,
    /// or a checkpoint that does not commit this exact record.
    pub fn verify(
        &self,
        identity: HistoryIdentity<'_>,
        custody_authority: &[u8; 32],
    ) -> Result<&AuditEntry> {
        let origin = identity.origin()?;
        let authority = identity.authority;
        if authority == custody_authority {
            return Err(Error::Other(
                "receipt custody authority is not independent".into(),
            ));
        }
        self.proof()
            .acknowledgement
            .verify(custody_authority, self.checkpoint())?;
        let entry = &self.entry;
        if entry.sequence == 0 {
            return Err(Error::Other(
                "audit receipt has an invalid record position".into(),
            ));
        }
        let previous = AuditDigest::from_bytes(origin.hash(), *entry.prev_hash.as_array());
        if entry.sequence == 1 && previous != origin {
            return Err(Error::Other(
                "audit receipt has an invalid genesis predecessor".into(),
            ));
        }
        let head = super::history::link_digest(
            origin,
            previous,
            entry.sequence,
            self.proof().record.payload(),
        )?;
        self.checkpoint()
            .verify(origin, authority, entry.sequence, head)?;
        Ok(entry)
    }

    /// Require an authenticated receipt for this exact operation and executor.
    /// # Errors
    /// Rejects receipt authentication failures, invalid execution evidence, or
    /// an operation/executor mismatch.
    pub fn verify_execution(
        &self,
        identity: HistoryIdentity<'_>,
        custody_authority: &[u8; 32],
        expected: ExecutionExpectation<'_>,
    ) -> Result<&TransitionExecution> {
        let entry = self.verify(identity, custody_authority)?;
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
