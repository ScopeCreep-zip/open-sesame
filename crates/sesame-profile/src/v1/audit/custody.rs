//! Durable, exclusive checkpoint journal for the checkpoint-custody authority.
//!
//! The composing service must obtain this file from administrator-controlled
//! custody. Passing its writable handle to an untrusted log writer defeats the
//! separation; the daemon should receive checkpoint acknowledgements instead.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};

use super::attestation::CustodyAuthority;
use super::history::{HistoricalReader, invalid_history, read_frame};
#[cfg(test)]
use super::provisioned::RuntimeIo;
use super::provisioned::{AuditIo, Steps};
use super::writer::{CheckpointCustody, HistoricalCheckpointCustody};
use sesame_types::v1::exact::{
    self,
    driver::{Governance, Scope},
};
use sesame_types::v1::log_frame::{Replay, Step};
use sesame_types::v1::{
    AuditCheckpoint, AuditDigest, AuditSigner, CustodyAcknowledgement, Error, PrivateCause, Result,
};
#[cfg(unix)]
use sesame_types::v1::{AuditHash, Digester};
use std::sync::Arc;

// The most bytes of one stored checkpoint's payload: the checkpoint's own
// grant. The system journal carries the same value bare.
const CHECKPOINT_FRAME_BYTES: u64 = Scope::<AuditCheckpoint>::FILE_BYTES;

/// A journal supplies its next position independently. A witness may arrive
/// out of order; its signed position is compared with custody during `hold`.
pub(super) struct CheckpointWire<'a> {
    pub(super) checkpoint: &'a AuditCheckpoint,
    pub(super) origin: AuditDigest,
    pub(super) authority: &'a [u8; 32],
    pub(super) sequence: u64,
}

impl TryFrom<&CheckpointWire<'_>> for AuditCheckpoint {
    type Error = Error;

    fn try_from(wire: &CheckpointWire<'_>) -> Result<Self> {
        let checkpoint = wire.checkpoint;
        if checkpoint.sequence != wire.sequence {
            return Err(Error::InvalidHistory(format!(
                "checkpoint journal sequence mismatch: expected {}, found {}",
                wire.sequence, checkpoint.sequence
            )));
        }
        checkpoint
            .verify(wire.origin, wire.authority, wire.sequence, checkpoint.head)
            .map_err(|error| {
                Error::InvalidHistory(format!(
                    "checkpoint {} does not authenticate: {}",
                    wire.sequence,
                    sesame_types::v1::Diagnostic(&error)
                ))
            })?;
        // A checkpoint is inline fields alone: both digests, the sequence
        // and the complete signature.
        Ok(*checkpoint)
    }
}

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
    #[error("checkpoint file custody failed")]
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
    #[error("checkpoint journal failed")]
    Custody(#[from] Error),
}

/// Checkpoints are append-only, signature-verified, and exclusively locked.
pub struct FileCheckpointCustody {
    file: Arc<File>,
    owner: Arc<Governance>,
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
    pub async fn open(
        owner: &Arc<Governance>,
        io: &impl Steps,
        mut file: File,
        origin: AuditDigest,
        authority: [u8; 32],
        signer: CustodyAuthority,
    ) -> Result<Self> {
        validate_separation(&authority, &signer)?;
        let file = io
            .step()
            .blocking(move || {
                file.try_lock()
                    .map_err(Error::audit_custody("checkpoint custody lock failed"))?;
                file.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
                Ok(Arc::new(file))
            })
            .await?;
        let (current, previous, _) = replay(owner, io, &file, origin, &authority, None).await?;
        // A previous process can die after writing a complete checkpoint but
        // before syncing it. Replay establishes validity, not durability; make
        // that recovered position durable before issuing any acknowledgement.
        let file = io
            .step()
            .blocking(move || {
                file.sync_all().map_err(Error::Io)?;
                (&*file).seek(SeekFrom::End(0)).map_err(Error::Io)?;
                Ok(file)
            })
            .await?;
        Ok(Self {
            file,
            owner: Arc::clone(owner),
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
    pub async fn enroll(
        owner: &Arc<Governance>,
        io: &impl AuditIo,
        mut file: File,
        initial: AuditCheckpoint,
        authority: [u8; 32],
        signer: CustodyAuthority,
    ) -> Result<Self> {
        validate_separation(&authority, &signer)?;
        if initial.sequence != 0 {
            return Err(Error::Other(
                "checkpoint enrollment requires an empty journal and genesis".into(),
            ));
        }
        initial.verify(initial.origin, &authority, 0, initial.origin)?;
        let frame = encode(owner, io, &initial).await?;
        let file = io
            .blocking(move || {
                file.try_lock()
                    .map_err(Error::audit_custody("checkpoint custody lock failed"))?;
                if file.metadata().map_err(Error::Io)?.len() != 0 {
                    return Err(Error::Other(
                        "checkpoint enrollment requires an empty journal".into(),
                    ));
                }
                file.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
                append(&file, &frame)?;
                Ok(Arc::new(file))
            })
            .await?;
        Ok(Self {
            file,
            owner: Arc::clone(owner),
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
    pub async fn enroll_in(
        owner: &Arc<Governance>,
        io: &impl AuditIo,
        directory: &Arc<sesame_platform_unix::v1::custody::TrustedDirectory>,
        files: CustodyFiles,
        initial: AuditCheckpoint,
        authority: [u8; 32],
    ) -> std::result::Result<Self, DirectoryCustodyError> {
        let held = Arc::clone(directory);
        let (journal, signer) = io
            .blocking(move || {
                let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
                if getrandom::fill(seed.as_mut()).is_err() {
                    return Ok(Err(DirectoryCustodyError::Entropy));
                }
                Ok(held
                    .create_file(files.seed, seed.as_ref())
                    .and_then(|()| held.open_append(files.journal))
                    .map(|journal| (journal.into_file(), CustodyAuthority::from_seed(seed)))
                    .map_err(DirectoryCustodyError::from))
            })
            .await??;
        let custody = Self::enroll(owner, io, journal, initial, authority, signer).await?;
        sync_directory(io, directory).await?;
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
    pub async fn open_in(
        owner: &Arc<Governance>,
        io: &impl Steps,
        directory: &Arc<sesame_platform_unix::v1::custody::TrustedDirectory>,
        files: CustodyFiles,
        origin: AuditDigest,
        authority: [u8; 32],
    ) -> std::result::Result<Self, DirectoryCustodyError> {
        let directory = Arc::clone(directory);
        let (journal, signer) = io
            .step()
            .blocking(move || Ok(Self::existing(&directory, files)))
            .await??;
        Ok(Self::open(owner, io, journal, origin, authority, signer).await?)
    }

    #[cfg(unix)]
    fn existing(
        directory: &sesame_platform_unix::v1::custody::TrustedDirectory,
        files: CustodyFiles,
    ) -> std::result::Result<(File, CustodyAuthority), DirectoryCustodyError> {
        let signer = Self::signer_in(directory, files)?;
        Ok((directory.open_append(files.journal)?.into_file(), signer))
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
    pub async fn enroll_or_continue_in(
        owner: &Arc<Governance>,
        io: &impl Steps,
        directory: &Arc<sesame_platform_unix::v1::custody::TrustedDirectory>,
        files: CustodyFiles,
        initial: AuditCheckpoint,
        authority: [u8; 32],
    ) -> std::result::Result<Self, DirectoryCustodyError> {
        let held = Arc::clone(directory);
        let existing = io
            .step()
            .blocking(move || Ok(Self::existing(&held, files)))
            .await?;
        let (journal, signer) = match existing {
            Err(DirectoryCustodyError::SeedAbsent) => {
                return Self::enroll_in(owner, &io.step(), directory, files, initial, authority)
                    .await;
            }
            other => other?,
        };
        let (journal, empty) = io
            .step()
            .blocking(move || {
                let empty = journal.metadata().map_err(Error::Io)?.len() == 0;
                Ok((journal, empty))
            })
            .await?;
        let custody = if empty {
            Self::enroll(owner, &io.step(), journal, initial, authority, signer).await?
        } else {
            Self::open(owner, io, journal, initial.origin, authority, signer).await?
        };
        sync_directory(&io.step(), directory).await?;
        Ok(custody)
    }

    /// The custodian's signing authority, from `files.seed` in `directory`.
    #[cfg(unix)]
    fn signer_in(
        directory: &sesame_platform_unix::v1::custody::TrustedDirectory,
        files: CustodyFiles,
    ) -> std::result::Result<CustodyAuthority, DirectoryCustodyError> {
        read_seed(directory, files.seed)?
            .map(CustodyAuthority::from_seed)
            .ok_or(DirectoryCustodyError::SeedAbsent)
    }

    /// Reissue the deterministic acknowledgement only for an exact checkpoint
    /// found in durable custody. Historical queries never advance the journal.
    /// # Errors
    /// Rejects poisoned custody, invalid or absent checkpoints, external journal
    /// changes, or journal read/seek failures.
    pub async fn acknowledge(
        &mut self,
        io: &impl Steps,
        checkpoint: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement> {
        if self.failed {
            return Err(Error::Other("checkpoint custody requires recovery".into()));
        }
        checkpoint.verify(
            self.origin,
            &self.authority,
            checkpoint.sequence,
            checkpoint.head,
        )?;
        let acknowledgement = self.acknowledge_sequence(io, checkpoint.sequence).await?;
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
    pub async fn acknowledge_sequence(
        &mut self,
        io: &impl Steps,
        sequence: u64,
    ) -> Result<CustodyAcknowledgement> {
        if self.failed {
            return Err(Error::Other("checkpoint custody requires recovery".into()));
        }
        let (current, previous, found) = replay(
            &self.owner,
            io,
            &self.file,
            self.origin,
            &self.authority,
            Some(sequence),
        )
        .await
        .inspect_err(|error| self.failed = invalid_history(error))?;
        if current != self.current || previous != self.previous {
            self.failed = true;
            return Err(Error::InvalidHistory(
                "checkpoint journal changed outside custody".into(),
            ));
        }
        let checkpoint =
            found.ok_or_else(|| Error::Other("checkpoint was not retained by custody".into()))?;
        Ok(CustodyAcknowledgement::retained(checkpoint, &self.signer))
    }
}

impl<I: AuditIo> HistoricalCheckpointCustody<I> for FileCheckpointCustody {
    async fn historical(&mut self, io: &I, sequence: u64) -> Result<CustodyAcknowledgement> {
        self.acknowledge_sequence(io, sequence).await
    }
}

impl<I: AuditIo> CheckpointCustody<I> for FileCheckpointCustody {
    fn retained(&mut self, _io: &I) -> impl Future<Output = Result<AuditCheckpoint>> {
        std::future::ready(if self.failed {
            Err(Error::Other(
                "checkpoint custody durability is unresolved".into(),
            ))
        } else {
            Ok(self.current)
        })
    }

    async fn commit(
        &mut self,
        io: &I,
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
            return Ok(CustodyAcknowledgement::retained(self.current, &self.signer));
        }
        if expected != &self.current || expected.sequence.checked_add(1) != Some(next.sequence) {
            return Err(Error::Other(
                "checkpoint custody rejected stale or skipped position".into(),
            ));
        }
        next.verify(self.origin, &self.authority, next.sequence, next.head)?;
        let frame = encode(&self.owner, io, next).await?;
        self.failed = true;
        let file = Arc::clone(&self.file);
        io.blocking(move || append(&file, &frame)).await?;
        self.previous = Some(std::mem::replace(&mut self.current, *next));
        self.failed = false;
        Ok(CustodyAcknowledgement::retained(self.current, &self.signer))
    }
}

#[cfg(unix)]
pub(super) fn read_seed(
    directory: &sesame_platform_unix::v1::custody::TrustedDirectory,
    name: &str,
) -> std::result::Result<Option<zeroize::Zeroizing<[u8; 32]>>, DirectoryCustodyError> {
    let Some(mut reader) = directory.open_reader(name, 32)? else {
        return Ok(None);
    };
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    if let Err(error) = reader.read_exact(seed.as_mut()) {
        return Err(if error.kind() == std::io::ErrorKind::UnexpectedEof {
            DirectoryCustodyError::SeedLength
        } else {
            Error::Io(error).into()
        });
    }
    let mut extra = zeroize::Zeroizing::new([0; 1]);
    match reader.read_exact(extra.as_mut()) {
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(Some(seed)),
        Err(error) => Err(Error::Io(error).into()),
        Ok(()) => Err(DirectoryCustodyError::SeedLength),
    }
}

/// The digest under `hash` of the exact bytes of an earlier schema's
/// checkpoint journal, `name` in `directory`, or `None` where there is none.
/// The journal is read as bytes and never decoded: its last checkpoint,
/// under the earlier schema's signature, commits to that whole history, and
/// anyone can compute the same digest from the file.
///
/// # Errors
///
/// The file fails the directory's custody or its I/O, or the earlier
/// release still holds it: a journal being written has no last checkpoint.
#[cfg(unix)]
pub async fn sealed_journal(
    io: &impl AuditIo,
    directory: &Arc<sesame_platform_unix::v1::custody::TrustedDirectory>,
    name: &'static str,
    hash: AuditHash,
) -> std::result::Result<Option<[u8; 32]>, DirectoryCustodyError> {
    let directory = Arc::clone(directory);
    io.blocking(move || Ok(digest_sealed(&directory, name, hash)))
        .await?
}

#[cfg(unix)]
fn digest_sealed(
    directory: &sesame_platform_unix::v1::custody::TrustedDirectory,
    name: &str,
    hash: AuditHash,
) -> std::result::Result<Option<[u8; 32]>, DirectoryCustodyError> {
    let Some(mut journal) = directory.open_readonly(name, u64::MAX)? else {
        return Ok(None);
    };
    journal.try_lock_shared().map_err(Error::audit_custody(
        "the earlier audit history is still being recorded; stop the earlier release's services",
    ))?;
    let mut digester = Digester::new(hash);
    let mut window = [0; 8192];
    loop {
        match journal.read(&mut window) {
            Ok(0) => return Ok(Some(*digester.finish().as_bytes())),
            Ok(read) => digester.update(&window[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::Io(error).into()),
        }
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

#[cfg(unix)]
async fn sync_directory(
    io: &impl AuditIo,
    directory: &Arc<sesame_platform_unix::v1::custody::TrustedDirectory>,
) -> std::result::Result<(), DirectoryCustodyError> {
    let directory = Arc::clone(directory);
    io.blocking(move || Ok(directory.sync())).await??;
    Ok(())
}

async fn encode(
    owner: &Governance,
    io: &impl AuditIo,
    checkpoint: &AuditCheckpoint,
) -> Result<sesame_types::v1::log_frame::Frame> {
    exact::encode_frame_async(&owner.scope::<AuditCheckpoint>(), checkpoint, io.deadline())
        .await
        .map_err(Error::audit_custody("checkpoint encoding stopped"))?
        .map_err(Error::audit_custody("checkpoint encoding refused"))
}

fn append(mut file: &File, frame: &sesame_types::v1::log_frame::Frame) -> Result<()> {
    file.write_all(frame.stored()).map_err(Error::Io)?;
    file.sync_all().map_err(Error::Io)
}

/// What a journal's last record is when its stored bytes stop short.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unterminated {
    /// An error: the custodian reads its own journal, which it alone
    /// writes, a record at a time.
    Refused,
    /// The record the custodian is writing now: a verifier reads the
    /// journal while the custodian holds it, and the history ends at the
    /// record before.
    BeingWritten { journal_bound: u64 },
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
    pub async fn read_in(
        owner: &Governance,
        io: &impl Steps,
        directory: &Arc<sesame_platform_unix::v1::custody::TrustedDirectory>,
        files: CustodyFiles,
        journal_bound: u64,
        origin: AuditDigest,
        authority: [u8; 32],
    ) -> std::result::Result<Self, DirectoryCustodyError> {
        let held = Arc::clone(directory);
        let signer = io
            .step()
            .blocking(move || Ok(FileCheckpointCustody::signer_in(&held, files)))
            .await??;
        validate_separation(&authority, &signer)?;
        let directory = Arc::clone(directory);
        let journal = io
            .step()
            .blocking(move || Ok(directory.open_reader(files.journal, journal_bound)))
            .await??
            .ok_or_else(|| Error::Other("checkpoint journal is not enrolled".into()))?;
        let mut checkpoints = Vec::new();
        scan(
            owner,
            io,
            journal,
            origin,
            &authority,
            Unterminated::BeingWritten { journal_bound },
            |checkpoint| {
                checkpoints.try_reserve(1).map_err(Error::audit_storage(
                    "checkpoint history storage unavailable",
                ))?;
                checkpoints.push(*checkpoint);
                Ok(())
            },
        )
        .await?;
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

async fn replay(
    owner: &Governance,
    io: &impl Steps,
    file: &Arc<File>,
    origin: AuditDigest,
    authority: &[u8; 32],
    requested: Option<u64>,
) -> Result<(
    AuditCheckpoint,
    Option<AuditCheckpoint>,
    Option<AuditCheckpoint>,
)> {
    let mut found = None;
    let held = Arc::clone(file);
    let reader = io
        .step()
        .blocking(move || HistoricalReader::new(&held))
        .await?;
    let (current, previous) = scan(
        owner,
        io,
        reader,
        origin,
        authority,
        Unterminated::Refused,
        |next| {
            if requested == Some(next.sequence) {
                found = Some(*next);
            }
            Ok(())
        },
    )
    .await?;
    Ok((current, previous, found))
}

/// Read a journal from its start: each record a checkpoint signed by
/// `authority` for `origin`, in sequence from 0, handed to `each` once
/// verified. The last checkpoint and the one before it are returned.
async fn scan(
    owner: &Governance,
    io: &impl Steps,
    journal: impl Read + Send + 'static,
    origin: AuditDigest,
    authority: &[u8; 32],
    unterminated: Unterminated,
    mut each: impl FnMut(&AuditCheckpoint) -> Result<()>,
) -> Result<(AuditCheckpoint, Option<AuditCheckpoint>)> {
    let bound = match unterminated {
        Unterminated::Refused => u64::MAX,
        Unterminated::BeingWritten { journal_bound } => journal_bound,
    };
    let mut log = Replay::new(BufReader::new(journal), bound);
    let mut current: Option<AuditCheckpoint> = None;
    let mut previous = None;
    loop {
        let budget = io.step();
        let (reader, step) = read_frame(&budget, log, CHECKPOINT_FRAME_BYTES).await?;
        log = reader;
        let frame = match step {
            Step::End => break,
            Step::Incomplete(_) => match unterminated {
                Unterminated::BeingWritten { .. } => break,
                Unterminated::Refused => {
                    return Err(Error::InvalidHistory("incomplete checkpoint record".into()));
                }
            },
            Step::Complete(frame) => frame,
        };
        let expected = match &current {
            None => 0,
            Some(previous) => previous
                .sequence
                .checked_add(1)
                .ok_or_else(|| Error::InvalidHistory("checkpoint sequence exhausted".into()))?,
        };
        let stored = owner
            .scope::<AuditCheckpoint>()
            .hold_async::<AuditCheckpoint>(frame.payload(), budget.deadline())
            .await
            .map_err(Error::audit_custody("checkpoint decoding stopped"))?
            .map_err(|class| Error::InvalidRecord {
                detail: "invalid checkpoint record",
                cause: PrivateCause::new(class),
            })?;
        // The stored checkpoint is lent to its own verification; what is
        // kept is the verified copy.
        let next = AuditCheckpoint::try_from(&CheckpointWire {
            checkpoint: &stored,
            origin,
            authority,
            sequence: expected,
        })?;
        each(&next)?;
        previous = current.replace(next);
    }
    current
        .map(|current| (current, previous))
        .ok_or_else(|| Error::InvalidHistory("checkpoint journal is not enrolled".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::audit::attestation::AuditAuthority;
    use sesame_types::v1::exact::encode_frame;
    use sesame_types::v1::log_frame::Frame;
    use sesame_types::v1::{AuditGenesis, AuditLogId, InstallationUuid};
    use uuid::Uuid;

    /// The digest is the file's own, by either algorithm, longer than one
    /// read; a journal its writer still holds is refused, and an absent one
    /// is none.
    #[tokio::test]
    async fn a_sealed_journal_is_digested_as_its_bytes_and_never_while_written() {
        const NAME: &str = "checkpoints.jsonl";
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let directory = Arc::new(root.held());
        let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        let sealed = async |hash| sealed_journal(&io, &directory, NAME, hash).await;
        assert_eq!(sealed(AuditHash::Blake3).await.unwrap(), None);
        let bytes = vec![b'\n'; 8192 * 2 + 1];
        directory.create_file(NAME, &bytes).unwrap();
        for hash in [AuditHash::Blake3, AuditHash::Sha256] {
            let mut expected = Digester::new(hash);
            expected.update(&bytes);
            assert_eq!(
                sealed(hash).await.unwrap(),
                Some(*expected.finish().as_bytes())
            );
        }
        let writer = directory.open_append(NAME).unwrap().into_file();
        writer.try_lock().unwrap();
        assert!(matches!(
            sealed(AuditHash::Blake3).await,
            Err(DirectoryCustodyError::Custody(_))
        ));
        drop(writer);
        assert!(sealed(AuditHash::Blake3).await.unwrap().is_some());
        assert_eq!(directory.read_file(NAME, u64::MAX).unwrap().unwrap(), bytes);
    }

    fn log() -> AuditLogId {
        AuditLogId::new(Uuid::new_v4()).unwrap()
    }

    fn installation() -> InstallationUuid {
        InstallationUuid::from_uuid(Uuid::new_v4())
    }

    #[test]
    fn checkpoint_evidence_names_the_position_and_public_verification_failure() {
        let signer = AuditAuthority::from_seed(zeroize::Zeroizing::new([7; 32]));
        let genesis =
            AuditGenesis::create(AuditHash::Blake3, log(), installation(), &signer).unwrap();
        let origin = genesis.digest();
        let mut checkpoint = AuditCheckpoint::create(&genesis, 17, origin, &signer).unwrap();
        let authority = signer.public_key();
        let refusal = |checkpoint: &AuditCheckpoint, sequence| {
            let error = AuditCheckpoint::try_from(&CheckpointWire {
                checkpoint,
                origin,
                authority: &authority,
                sequence,
            })
            .unwrap_err();
            assert!(invalid_history(&error));
            let Error::InvalidHistory(detail) = error else {
                panic!("missing checkpoint evidence")
            };
            detail
        };
        assert_eq!(
            refusal(&checkpoint, 16),
            "checkpoint journal sequence mismatch: expected 16, found 17"
        );
        let mut changed = *origin.as_bytes();
        changed[0] ^= 1;
        checkpoint.head = AuditDigest::from_bytes(origin.hash(), changed);
        assert_eq!(
            refusal(&checkpoint, 17),
            "checkpoint 17 does not authenticate: audit attestation rejected"
        );
        checkpoint.origin = checkpoint.head;
        assert_eq!(
            refusal(&checkpoint, 17),
            "checkpoint 17 does not authenticate: audit checkpoint rollback or history mismatch"
        );
    }

    #[tokio::test]
    async fn a_stored_checkpoint_is_one_record_within_the_checkpoints_own_grant() {
        let owner = Governance::start();
        let scope = owner.scope::<AuditCheckpoint>();
        let signer = AuditAuthority::from_seed(zeroize::Zeroizing::new([7; 32]));
        let genesis =
            AuditGenesis::create(AuditHash::Blake3, log(), installation(), &signer).unwrap();
        let origin = genesis.digest();
        let initial = AuditCheckpoint::create(&genesis, 0, origin, &signer).unwrap();
        let bytes = sesame_types::v1::exact::encode_bounded(&scope, &initial).unwrap();
        let exact = scope.within_transport(bytes.len());
        let frame = encode_frame(&exact, &initial).unwrap();
        assert_eq!(frame.payload(), bytes);
        assert_eq!(frame.stored().len() % 8, 0);
        assert!(encode_frame(&exact.within_transport(bytes.len() - 1), &initial).is_err());
        let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        let read = async |input: &[u8]| {
            scan(
                &owner,
                &io,
                std::io::Cursor::new(input.to_vec()),
                origin,
                &signer.public_key(),
                Unterminated::Refused,
                |_| Ok(()),
            )
            .await
        };
        let stored = frame.stored();
        assert_eq!(read(stored).await.unwrap(), (initial, None));
        // The custodian's own journal never ends inside a record.
        assert!(read(&stored[..stored.len() - 1]).await.is_err());
        // A record one byte over the grant is none of this journal's,
        // whatever it holds, and is refused at its header.
        let over = Frame::holding(&vec![0; scope.bytes() + 1], u64::MAX).unwrap();
        assert!(scope.admit(over.payload()).is_none());
        let refused = read(over.stored()).await.unwrap_err();
        assert!(invalid_history(&refused));
    }

    #[tokio::test]
    async fn history_refusal_stops_before_the_next_observation_and_allows_fresh_replay() {
        let owner = Governance::start();
        let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        let signer = AuditAuthority::from_seed(zeroize::Zeroizing::new([7; 32]));
        let genesis =
            AuditGenesis::create(AuditHash::Blake3, log(), installation(), &signer).unwrap();
        let origin = genesis.digest();
        let authority = signer.public_key();
        let mut bytes = Vec::new();
        for sequence in 0..3 {
            let checkpoint = AuditCheckpoint::create(&genesis, sequence, origin, &signer).unwrap();
            let frame = encode_frame(&owner.scope::<AuditCheckpoint>(), &checkpoint).unwrap();
            bytes.extend_from_slice(frame.stored());
        }
        let mut seen = Vec::new();
        let refused = scan(
            &owner,
            &io,
            std::io::Cursor::new(bytes.clone()),
            origin,
            &authority,
            Unterminated::Refused,
            |item| {
                seen.push(item.sequence);
                if item.sequence == 1 {
                    seen.try_reserve(usize::MAX)
                        .map_err(Error::audit_storage("history full"))?;
                }
                Ok(())
            },
        )
        .await;
        assert!(refused.unwrap_err().is_memory_refusal());
        assert_eq!(seen, [0, 1]);
        let (head, prior) = scan(
            &owner,
            &io,
            std::io::Cursor::new(bytes),
            origin,
            &authority,
            Unterminated::Refused,
            |_| Ok(()),
        )
        .await
        .unwrap();
        head.verify(origin, &authority, 2, origin).unwrap();
        prior
            .unwrap()
            .verify(origin, &authority, 1, origin)
            .unwrap();
        assert!(
            AuditCheckpoint::try_from(&CheckpointWire {
                checkpoint: &head,
                origin,
                authority: &authority,
                sequence: 1,
            })
            .is_err()
        );
    }
}
