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

/// The names of a custody's two files in the directory that keeps it: the
/// custodian's signing seed and its checkpoint journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyFiles {
    pub seed: &'static str,
    pub journal: &'static str,
}

/// Why a custody kept in a directory was not enrolled or opened, one
/// class each.
#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
pub enum DirectoryCustodyError {
    /// A file failed the directory's custody or its I/O.
    #[error("{0}")]
    Files(#[from] sesame_platform_unix::v1::custody::CustodyError),
    /// The custodian's seed is not in the directory.
    #[error("the custody seed is absent")]
    SeedAbsent,
    /// The custodian's seed is not a seed.
    #[error("the custody seed is not 32 bytes")]
    SeedLength,
    /// The operating system's entropy is unavailable.
    #[error("entropy for the custody seed is unavailable")]
    Entropy,
    /// The journal does not enroll, replay, or verify.
    #[error("{0}")]
    Custody(#[from] Error),
}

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

    /// The custodian's public key.
    #[must_use]
    pub fn authority(&self) -> [u8; 32] {
        self.signer.public_key()
    }

    /// Enroll a custody in `directory`: a seed made from the operating
    /// system's entropy and created as `files.seed`, refusing an existing
    /// one, and `initial` enrolled in `files.journal`, both durable in the
    /// directory before returning. `authority` is the log writer's.
    ///
    /// # Errors
    ///
    /// [`DirectoryCustodyError`]: a file exists or fails the directory's
    /// custody, entropy is unavailable, or the [`Self::enroll`] errors.
    #[cfg(unix)]
    pub fn enroll_in(
        directory: &sesame_platform_unix::v1::custody::TrustedDirectory,
        files: CustodyFiles,
        initial: AuditCheckpoint,
        authority: [u8; 32],
    ) -> std::result::Result<Self, DirectoryCustodyError> {
        let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| DirectoryCustodyError::Entropy)?;
        directory.create_file(files.seed, seed.as_ref())?;
        let custody = Self::enroll(
            directory.open_append(files.journal)?.into_file(),
            initial,
            authority,
            CustodyAuthority::from_seed(seed),
        )?;
        directory.sync()?;
        Ok(custody)
    }

    /// Open the custody enrolled in `directory`: its seed read from
    /// `files.seed` and its journal replayed from `files.journal`, held to
    /// `origin` and the log writer's `authority`.
    ///
    /// # Errors
    ///
    /// [`DirectoryCustodyError`]: the seed is absent or not a seed, a file
    /// fails the directory's custody, or the [`Self::open`] errors.
    #[cfg(unix)]
    pub fn open_in(
        directory: &sesame_platform_unix::v1::custody::TrustedDirectory,
        files: CustodyFiles,
        origin: AuditDigest,
        authority: [u8; 32],
    ) -> std::result::Result<Self, DirectoryCustodyError> {
        Ok(Self::open(
            directory.open_append(files.journal)?.into_file(),
            origin,
            authority,
            Self::signer_in(directory, files)?,
        )?)
    }

    /// The custody of `initial`'s history in `directory`, enrolled there
    /// when `files.seed` is absent and continued when it is present: an
    /// enrollment that stopped after its seed was made and before its
    /// journal held `initial` enrolls `initial` under that seed, and an
    /// enrolled journal is opened and held to `initial`'s origin. The
    /// seed is made once.
    ///
    /// # Errors
    ///
    /// The [`Self::enroll_in`] and [`Self::open_in`] errors.
    #[cfg(unix)]
    pub fn enroll_or_continue_in(
        directory: &sesame_platform_unix::v1::custody::TrustedDirectory,
        files: CustodyFiles,
        initial: AuditCheckpoint,
        authority: [u8; 32],
    ) -> std::result::Result<Self, DirectoryCustodyError> {
        if !directory.exists(files.seed)? {
            return Self::enroll_in(directory, files, initial, authority);
        }
        let journal = directory.open_append(files.journal)?;
        if journal.is_empty()? {
            let custody = Self::enroll(
                journal.into_file(),
                initial,
                authority,
                Self::signer_in(directory, files)?,
            )?;
            directory.sync()?;
            return Ok(custody);
        }
        drop(journal);
        Self::open_in(directory, files, initial.origin, authority)
    }

    /// The custodian's signing authority, from `files.seed` in `directory`.
    #[cfg(unix)]
    fn signer_in(
        directory: &sesame_platform_unix::v1::custody::TrustedDirectory,
        files: CustodyFiles,
    ) -> std::result::Result<CustodyAuthority, DirectoryCustodyError> {
        let bytes = zeroize::Zeroizing::new(
            directory
                .read_file(files.seed, 32)?
                .ok_or(DirectoryCustodyError::SeedAbsent)?,
        );
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| DirectoryCustodyError::SeedLength)?;
        Ok(CustodyAuthority::from_seed(zeroize::Zeroizing::new(seed)))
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

/// What a journal's last record without its newline is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unterminated {
    /// An error: the custodian reads its own journal, which it alone
    /// writes, a record at a time.
    Refused,
    /// The record the custodian is writing now: a verifier reads the
    /// journal while the custodian holds it, and the history ends at the
    /// record before.
    BeingWritten,
}

/// A custody's checkpoints as a verifier reads them: every checkpoint of
/// the journal, verified, and the custodian's public key. Nothing is
/// locked and nothing is written, so it is read while the custodian
/// commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointHistory {
    checkpoints: Vec<AuditCheckpoint>,
    authority: [u8; 32],
}

impl CheckpointHistory {
    /// Read the custody enrolled in `directory`, its journal `journal_bound`
    /// bytes at most, held to `origin` and the log writer's `authority`.
    ///
    /// # Errors
    ///
    /// [`DirectoryCustodyError`]: the seed or the journal is absent or
    /// fails the directory's custody, the journal is not enrolled, or a
    /// record does not verify or is out of sequence.
    #[cfg(unix)]
    pub fn read_in(
        directory: &sesame_platform_unix::v1::custody::TrustedDirectory,
        files: CustodyFiles,
        journal_bound: u64,
        origin: AuditDigest,
        authority: [u8; 32],
    ) -> std::result::Result<Self, DirectoryCustodyError> {
        let signer = FileCheckpointCustody::signer_in(directory, files)?;
        validate_separation(&authority, &signer)?;
        let journal = directory
            .read_file(files.journal, journal_bound)?
            .ok_or_else(|| Error::Other("checkpoint journal is not enrolled".into()))?;
        let mut checkpoints = Vec::new();
        scan(
            &mut journal.as_slice(),
            origin,
            &authority,
            Unterminated::BeingWritten,
            |checkpoint| checkpoints.push(checkpoint.clone()),
        )?;
        Ok(Self {
            checkpoints,
            authority: signer.public_key(),
        })
    }

    /// The custodian's public key.
    #[must_use]
    pub const fn authority(&self) -> [u8; 32] {
        self.authority
    }

    /// The latest checkpoint.
    ///
    /// # Errors
    ///
    /// Never for a history [`Self::read_in`] returned, which holds the
    /// enrolled checkpoint at least.
    pub fn head(&self) -> Result<&AuditCheckpoint> {
        self.checkpoints
            .last()
            .ok_or_else(|| Error::Other("checkpoint journal is not enrolled".into()))
    }

    /// The checkpoint at `sequence`.
    ///
    /// # Errors
    ///
    /// The history holds none there.
    pub fn at(&self, sequence: u64) -> Result<&AuditCheckpoint> {
        usize::try_from(sequence)
            .ok()
            .and_then(|index| self.checkpoints.get(index))
            .ok_or_else(|| Error::Other("checkpoint was not retained by custody".into()))
    }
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
    let mut found = None;
    let (current, previous) = scan(file, origin, authority, Unterminated::Refused, |next| {
        if requested == Some(next.sequence) {
            found = Some(next.clone());
        }
    })?;
    Ok((current, previous, found))
}

/// Read a journal from its start: each record a checkpoint signed by
/// `authority` for `origin`, in sequence from 0, handed to `each` once
/// verified. The last checkpoint and the one before it are returned.
fn scan(
    journal: &mut impl Read,
    origin: AuditDigest,
    authority: &[u8; 32],
    unterminated: Unterminated,
    mut each: impl FnMut(&AuditCheckpoint),
) -> Result<(AuditCheckpoint, Option<AuditCheckpoint>)> {
    let mut reader = BufReader::new(journal);
    let mut line = Vec::with_capacity(1024);
    let mut current: Option<AuditCheckpoint> = None;
    let mut previous = None;
    loop {
        line.clear();
        let read = Read::by_ref(&mut reader)
            .take(MAX_CHECKPOINT_BYTES)
            .read_until(b'\n', &mut line)
            .map_err(Error::Io)?;
        if read == 0 {
            break;
        }
        let terminated = line.last() == Some(&b'\n');
        if !terminated
            && unterminated == Unterminated::BeingWritten
            && byte_count(read)? < MAX_CHECKPOINT_BYTES
        {
            break;
        }
        if !terminated || byte_count(read)? >= MAX_CHECKPOINT_BYTES {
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
        each(&next);
        previous = current.replace(next);
    }
    current
        .map(|current| (current, previous))
        .ok_or_else(|| Error::Other("checkpoint journal is not enrolled".into()))
}
