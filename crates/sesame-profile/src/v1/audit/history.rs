//! Genesis-anchored replay with an independently retained signed checkpoint.

use std::io::{BufRead, Read};

use crate::v1::AuditEntry;
use sesame_types::v1::{AuditCheckpoint, AuditDigest, AuditGenesis, Digester, Error, Result};
use uuid::Uuid;

const ENTRY_DOMAIN: &[u8] = b"sesame.audit.entry.v1\0";
pub(super) const MAX_RECORD_BYTES: usize = 64 * 1024;

/// Authenticated replay result. Construction requires pinned origin trust and
/// the latest independently retained checkpoint, not a checkpoint from the log.
pub struct AuthenticatedAuditHead {
    origin: AuditDigest,
    head: AuditDigest,
    sequence: u64,
}

/// Verified commit boundary plus evidence of bytes beyond that boundary.
/// Tail bytes remain untrusted and are never promoted by successful parsing.
pub struct AuditRecovery {
    pub head: AuthenticatedAuditHead,
    pub committed_bytes: u64,
    pub has_uncommitted_tail: bool,
}

impl AuthenticatedAuditHead {
    /// Replay only the independently committed prefix with bounded record memory.
    /// The caller retains the same locked file for preservation and repair.
    /// # Errors
    /// Rejects invalid origin/checkpoint signatures, missing or malformed committed
    /// records, broken chain links, exhausted positions, or reader failures.
    pub fn recover<R: BufRead>(
        genesis: &AuditGenesis,
        log_id: Uuid,
        installation_id: Uuid,
        authority: &[u8; 32],
        checkpoint: &AuditCheckpoint,
        reader: &mut R,
    ) -> Result<AuditRecovery> {
        let origin = genesis.verify(log_id, installation_id, authority)?;
        checkpoint.verify(origin, authority, checkpoint.sequence, checkpoint.head)?;
        let mut state = Self {
            origin,
            head: origin,
            sequence: 0,
        };
        let mut committed_bytes = 0u64;
        let mut buffer = Vec::with_capacity(1024);
        let most_read = byte_count(MAX_RECORD_BYTES + 2)?;
        while state.sequence < checkpoint.sequence {
            buffer.clear();
            let count = Read::by_ref(reader)
                .take(most_read)
                .read_until(b'\n', &mut buffer)
                .map_err(Error::Io)?;
            if count == 0 || count > MAX_RECORD_BYTES + 1 || buffer.last() != Some(&b'\n') {
                return Err(Error::Other(
                    "committed audit record is missing, incomplete, or oversized".into(),
                ));
            }
            let entry: AuditEntry = serde_json::from_slice(&buffer[..count - 1])
                .map_err(|e| Error::Other(format!("committed audit record decoding: {e}")))?;
            state.advance(&entry)?;
            committed_bytes = committed_bytes
                .checked_add(byte_count(count)?)
                .ok_or_else(|| Error::Other("audit byte position exhausted".into()))?;
        }
        checkpoint.verify(origin, authority, state.sequence, state.head)?;
        let has_uncommitted_tail = !reader.fill_buf().map_err(Error::Io)?.is_empty();
        Ok(AuditRecovery {
            head: state,
            committed_bytes,
            has_uncommitted_tail,
        })
    }

    /// Verify the entire supplied history against independently supplied trust.
    /// # Errors
    /// Rejects invalid origin trust, malformed or oversized records, broken chain
    /// links, or a history that differs from the independently retained checkpoint.
    pub fn verify(
        genesis: &AuditGenesis,
        log_id: Uuid,
        installation_id: Uuid,
        authority: &[u8; 32],
        checkpoint: &AuditCheckpoint,
        contents: &str,
    ) -> Result<Self> {
        let origin = genesis.verify(log_id, installation_id, authority)?;
        let mut state = Self {
            origin,
            head: origin,
            sequence: 0,
        };
        for line in contents.lines() {
            if line.is_empty() || line.len() > MAX_RECORD_BYTES {
                return Err(Error::Other("audit record has invalid size".into()));
            }
            let entry: AuditEntry = serde_json::from_str(line)
                .map_err(|e| Error::Other(format!("audit record decoding: {e}")))?;
            state.advance(&entry)?;
        }
        checkpoint.verify(origin, authority, state.sequence, state.head)?;
        Ok(state)
    }

    /// Current authenticated committed position.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Current authenticated committed digest.
    #[must_use]
    pub fn digest(&self) -> AuditDigest {
        self.head
    }

    pub(super) fn origin(&self) -> AuditDigest {
        self.origin
    }

    pub(super) fn committed(&mut self, sequence: u64, head: AuditDigest) {
        self.sequence = sequence;
        self.head = head;
    }

    fn advance(&mut self, entry: &AuditEntry) -> Result<()> {
        let next = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::Other("audit sequence exhausted".into()))?;
        if entry.sequence != next {
            return Err(Error::Other(format!(
                "the audit record at position {next} states sequence {}",
                entry.sequence
            )));
        }
        let predecessor = hex::encode(self.head.as_bytes());
        if entry.prev_hash != predecessor {
            return Err(Error::Other(format!(
                "the audit record at position {next} names the predecessor {}; the history \
                 before it is {predecessor}",
                entry.prev_hash
            )));
        }
        let canonical = serde_json::to_vec(entry)
            .map_err(|e| Error::Other(format!("audit record encoding: {e}")))?;
        if canonical.len() > MAX_RECORD_BYTES {
            return Err(Error::Other("audit record exceeds encoding limit".into()));
        }
        self.head = link_digest(self.origin, self.head, next, &canonical)?;
        self.sequence = next;
        Ok(())
    }
}

/// `length` bytes as a `u64`.
///
/// # Errors
///
/// A length beyond `u64`, which no target this crate builds for has.
pub(super) fn byte_count(length: usize) -> Result<u64> {
    u64::try_from(length)
        .map_err(|_| Error::Other(format!("an audit length of {length} bytes exceeds u64")))
}

/// Compute the versioned entry link over canonical record bytes, under the
/// origin's hash algorithm.
/// The caller's payload schema must use its pinned field order and encoding;
/// replay always reconstructs that encoding instead of hashing JSON whitespace.
///
/// # Errors
///
/// A record whose length exceeds `u64`.
pub fn link_digest(
    origin: AuditDigest,
    previous: AuditDigest,
    sequence: u64,
    canonical: &[u8],
) -> Result<AuditDigest> {
    let mut digester = Digester::new(origin.hash());
    digester.update(ENTRY_DOMAIN);
    digester.update(origin.as_bytes());
    digester.update(previous.as_bytes());
    digester.update(&sequence.to_be_bytes());
    digester.update(&byte_count(canonical.len())?.to_be_bytes());
    digester.update(canonical);
    Ok(digester.finish())
}
