//! Durable, exclusive checkpoint journal for the checkpoint-custody authority.
//!
//! The composing service must obtain this file from administrator-controlled
//! custody. Passing its writable handle to an untrusted log writer defeats the
//! separation; the daemon should receive checkpoint acknowledgements instead.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};

use super::attestation::CustodyAuthority;
use super::history::byte_count;
use super::writer::{CheckpointCustody, HistoricalCheckpointCustody};
use sesame_types::v1::{
    AuditCheckpoint, AuditDigest, AuditSigner, CustodyAcknowledgement, Error, Result,
};

const MAX_CHECKPOINT_BYTES: u64 = 4096;

/// Checkpoints are append-only, signature-verified, and exclusively locked.
pub struct FileCheckpointCustody {
    file: File,
    current: AuditCheckpoint,
    previous: Option<AuditCheckpoint>,
    authority: [u8; 32],
    signer: CustodyAuthority,
    origin: AuditDigest,
    failed: bool,
}

impl FileCheckpointCustody {
    /// Open an enrolled journal. Empty or incomplete journals require explicit
    /// administrator recovery; they never silently enroll a new origin.
    /// # Errors
    /// Returns exclusive-lock, journal authentication, replay, or durability failures.
    pub fn open(
        mut file: File,
        origin: AuditDigest,
        authority: [u8; 32],
        signer: CustodyAuthority,
    ) -> Result<Self> {
        validate_separation(&authority, &signer)?;
        file.try_lock()
            .map_err(|e| Error::Other(format!("checkpoint custody lock: {e}")))?;
        file.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
        let (current, previous, _) = replay(&mut file, origin, &authority, None)?;
        // A previous process can die after writing a complete checkpoint but
        // before syncing it. Replay establishes validity, not durability; make
        // that recovered position durable before issuing any acknowledgement.
        file.sync_all().map_err(Error::Io)?;
        file.seek(SeekFrom::End(0)).map_err(Error::Io)?;
        Ok(Self {
            file,
            current,
            previous,
            authority,
            signer,
            origin,
            failed: false,
        })
    }

    /// Enroll an empty administrator-provisioned file with the signed genesis
    /// checkpoint. The caller must sync its directory before publishing custody.
    /// # Errors
    /// Rejects shared authorities, nonempty journals, invalid genesis checkpoints,
    /// or lock/write/synchronization failures.
    pub fn enroll(
        mut file: File,
        initial: AuditCheckpoint,
        authority: [u8; 32],
        signer: CustodyAuthority,
    ) -> Result<Self> {
        validate_separation(&authority, &signer)?;
        file.try_lock()
            .map_err(|e| Error::Other(format!("checkpoint custody lock: {e}")))?;
        if file.metadata().map_err(Error::Io)?.len() != 0 || initial.sequence != 0 {
            return Err(Error::Other(
                "checkpoint enrollment requires an empty journal and genesis".into(),
            ));
        }
        initial.verify(initial.origin, &authority, 0, initial.origin)?;
        file.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
        append(&mut file, &initial)?;
        Ok(Self {
            file,
            origin: initial.origin,
            current: initial,
            previous: None,
            authority,
            signer,
            failed: false,
        })
    }

    /// Latest checkpoint retained by the independent authority.
    #[must_use]
    pub fn current(&self) -> &AuditCheckpoint {
        &self.current
    }

    /// Reissue the deterministic acknowledgement only for an exact checkpoint
    /// found in durable custody. Historical queries never advance the journal.
    /// # Errors
    /// Rejects poisoned custody, invalid or absent checkpoints, external journal
    /// changes, or journal read/seek failures.
    pub fn acknowledge(&mut self, checkpoint: &AuditCheckpoint) -> Result<CustodyAcknowledgement> {
        if self.failed {
            return Err(Error::Other("checkpoint custody requires recovery".into()));
        }
        checkpoint.verify(
            self.origin,
            &self.authority,
            checkpoint.sequence,
            checkpoint.head,
        )?;
        let acknowledgement = self.acknowledge_sequence(checkpoint.sequence)?;
        if &acknowledgement.checkpoint != checkpoint {
            return Err(Error::Other(
                "checkpoint was not retained by custody".into(),
            ));
        }
        Ok(acknowledgement)
    }

    /// Recover the original signed checkpoint and its custody proof by position.
    /// Replays the retained descriptor once and never creates a log signature or
    /// advances the checkpoint journal.
    /// # Errors
    /// Rejects absent positions, poisoned custody, changed journals, or invalid
    /// retained signatures, including corruption after the requested position.
    pub fn acknowledge_sequence(&mut self, sequence: u64) -> Result<CustodyAcknowledgement> {
        if self.failed {
            return Err(Error::Other("checkpoint custody requires recovery".into()));
        }
        self.failed = true;
        self.file.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
        let result = replay(&mut self.file, self.origin, &self.authority, Some(sequence));
        self.file.seek(SeekFrom::End(0)).map_err(Error::Io)?;
        let (current, previous, found) = result?;
        if current != self.current || previous != self.previous {
            return Err(Error::Other(
                "checkpoint journal changed outside custody".into(),
            ));
        }
        self.failed = false;
        let checkpoint =
            found.ok_or_else(|| Error::Other("checkpoint was not retained by custody".into()))?;
        Ok(CustodyAcknowledgement::retained(checkpoint, &self.signer))
    }
}

impl HistoricalCheckpointCustody for FileCheckpointCustody {
    fn historical(&mut self, sequence: u64) -> Result<CustodyAcknowledgement> {
        self.acknowledge_sequence(sequence)
    }
}

impl CheckpointCustody for FileCheckpointCustody {
    fn retained(&mut self) -> Result<AuditCheckpoint> {
        if self.failed {
            return Err(Error::Other(
                "checkpoint custody durability is unresolved".into(),
            ));
        }
        Ok(self.current.clone())
    }

    fn commit(
        &mut self,
        expected: &AuditCheckpoint,
        next: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement> {
        if self.failed {
            return Err(Error::Other("checkpoint custody requires recovery".into()));
        }
        // An acknowledgement can be lost after the append is durable. Retrying
        // the exact signed checkpoint acknowledges that commit without appending
        // twice; a competing head at the same position still fails the CAS.
        if next == &self.current && self.previous.as_ref() == Some(expected) {
            return Ok(CustodyAcknowledgement::retained(
                self.current.clone(),
                &self.signer,
            ));
        }
        if expected != &self.current || expected.sequence.checked_add(1) != Some(next.sequence) {
            return Err(Error::Other(
                "checkpoint custody rejected stale or skipped position".into(),
            ));
        }
        next.verify(self.origin, &self.authority, next.sequence, next.head)?;
        self.failed = true;
        append(&mut self.file, next)?;
        self.previous = Some(std::mem::replace(&mut self.current, next.clone()));
        self.failed = false;
        Ok(CustodyAcknowledgement::retained(
            self.current.clone(),
            &self.signer,
        ))
    }
}

fn validate_separation(log_authority: &[u8; 32], signer: &CustodyAuthority) -> Result<()> {
    if log_authority == &signer.public_key() {
        return Err(Error::Other(
            "log writer and checkpoint custodian must have distinct authorities".into(),
        ));
    }
    Ok(())
}

fn append(file: &mut File, checkpoint: &AuditCheckpoint) -> Result<()> {
    let bytes = serde_json::to_vec(checkpoint)
        .map_err(|e| Error::Other(format!("checkpoint encoding: {e}")))?;
    if byte_count(bytes.len())? >= MAX_CHECKPOINT_BYTES {
        return Err(Error::Other(
            "checkpoint encoding exceeds journal bound".into(),
        ));
    }
    file.write_all(&bytes).map_err(Error::Io)?;
    file.write_all(b"\n").map_err(Error::Io)?;
    file.sync_all().map_err(Error::Io)
}

fn replay(
    file: &mut File,
    origin: AuditDigest,
    authority: &[u8; 32],
    requested: Option<u64>,
) -> Result<(
    AuditCheckpoint,
    Option<AuditCheckpoint>,
    Option<AuditCheckpoint>,
)> {
    let mut reader = BufReader::new(file);
    let mut line = Vec::with_capacity(1024);
    let mut current: Option<AuditCheckpoint> = None;
    let mut previous = None;
    let mut found = None;
    loop {
        line.clear();
        let read = Read::by_ref(&mut reader)
            .take(MAX_CHECKPOINT_BYTES)
            .read_until(b'\n', &mut line)
            .map_err(Error::Io)?;
        if read == 0 {
            break;
        }
        if line.last() != Some(&b'\n') || byte_count(read)? >= MAX_CHECKPOINT_BYTES {
            return Err(Error::Other(
                "checkpoint journal has an incomplete or oversized record".into(),
            ));
        }
        let next: AuditCheckpoint = serde_json::from_slice(&line)
            .map_err(|e| Error::Other(format!("checkpoint decoding: {e}")))?;
        let expected = match &current {
            None => 0,
            Some(previous) => previous
                .sequence
                .checked_add(1)
                .ok_or_else(|| Error::Other("checkpoint sequence exhausted".into()))?,
        };
        if next.sequence != expected {
            return Err(Error::Other("checkpoint journal sequence mismatch".into()));
        }
        next.verify(origin, authority, expected, next.head)?;
        if requested == Some(next.sequence) {
            found = Some(next.clone());
        }
        previous = current.replace(next);
    }
    current
        .map(|current| (current, previous, found))
        .ok_or_else(|| Error::Other("checkpoint journal is not enrolled".into()))
}
