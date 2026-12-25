//! Exclusive audit-file recovery against independently retained commitment.

use std::fs::File;
use std::io::{self, BufReader, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use super::history::{AuthenticatedAuditHead, HistoryIdentity, inspect};
use super::provisioned::{AuditIo, Steps};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{AuditCheckpoint, Error, Result};

/// What recovery may do to a log that runs past its retained checkpoint:
/// the custody-provisioned destination and directory the whole original is
/// durably preserved in, and whether the bytes are then removed.
pub struct RecoveryArchive {
    pub file: File,
    pub directory: File,
    pub tail: UncommittedTail,
}

/// What recovery does with a log's bytes past the retained checkpoint.
///
/// Those bytes are uncommitted only by the checkpoint's word. Removing
/// them is sound where the checkpoint is held apart from the log, so that
/// whoever can write the log cannot move the checkpoint back. Where the
/// checkpoint is kept beside the log, a checkpoint moved back makes
/// committed records read as a tail, and removing them completes the
/// rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UncommittedTail {
    /// Preserve the whole original in the archive, then remove the bytes.
    Remove,
    /// Change nothing and refuse the log.
    Refuse,
}

/// Recover a file while preserving the entire original before removing any
/// uncommitted bytes, or refusing a log that holds any, as `archive.tail`
/// says.
/// Custody must provision a new archive and its directory;
/// client requests must never select these files. Neither a tail's syntax nor
/// its locally consistent linkage establishes commitment.
/// # Errors
/// Rejects conflicting locks, invalid file custody, unauthenticated or missing
/// committed history, a tail under [`UncommittedTail::Refuse`], and any
/// failure to durably preserve or truncate the log.
pub async fn recover_file(
    owner: &Governance,
    io: &impl Steps,
    mut records: File,
    archive: RecoveryArchive,
    identity: HistoryIdentity<'_>,
    retained: &AuditCheckpoint,
) -> Result<(File, AuthenticatedAuditHead)> {
    let RecoveryArchive {
        file: archive,
        directory: archive_directory,
        tail,
    } = archive;
    let (mut records, mut archive, reader) = io
        .step()
        .blocking(move || {
            records
                .try_lock()
                .map_err(Error::audit_custody("audit recovery lock failed"))?;
            archive
                .try_lock()
                .map_err(Error::audit_custody("audit archive lock failed"))?;
            validate_files(&records, &archive)?;
            records.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
            let reader = BufReader::new(records.try_clone().map_err(Error::Io)?);
            Ok((records, archive, reader))
        })
        .await?;
    let recovery = AuthenticatedAuditHead::recover(owner, io, identity, retained, reader).await?;
    // A torn final write has no frame. Every complete frame must belong to
    // this schema before the first archive write, even beyond the checkpoint.
    if recovery.has_uncommitted_tail && tail == UncommittedTail::Remove {
        let offset = recovery.committed_bytes;
        let (locked, suffix) = io
            .step()
            .blocking(move || {
                records.seek(SeekFrom::Start(offset))?;
                let suffix = BufReader::new(records.try_clone()?);
                Ok((records, suffix))
            })
            .await?;
        records = locked;
        inspect(owner, io, suffix, |_| Ok(())).await?;
    }
    let sequence = retained.sequence;
    io.step().blocking(move || {
        if recovery.has_uncommitted_tail {
            if tail == UncommittedTail::Refuse {
                let length = records.metadata().map_err(Error::Io)?.len();
                return Err(Error::Other(format!(
                    "the audit log holds {} bytes past the checkpoint custody retains at sequence \
                 {}; nothing is removed",
                    length.saturating_sub(recovery.committed_bytes),
                    sequence
                )));
            }
            preserve(&mut records, &mut archive, &archive_directory)?;
            records
                .set_len(recovery.committed_bytes)
                .map_err(Error::Io)?;
            records.sync_all().map_err(Error::Io)?;
        }
        records.seek(SeekFrom::End(0)).map_err(Error::Io)?;
        Ok((records, recovery.head))
    })
    .await
}

fn preserve(records: &mut File, archive: &mut File, directory: &File) -> Result<()> {
    records.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
    archive.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
    let original_length = records.metadata().map_err(Error::Io)?.len();
    let copied = io::copy(records, archive).map_err(Error::Io)?;
    if copied != original_length {
        return Err(Error::InvalidHistory(
            "audit length changed during exclusive recovery".into(),
        ));
    }
    archive.sync_all().map_err(Error::Io)?;
    directory.sync_all().map_err(Error::Io)
}

fn validate_files(records: &File, archive: &File) -> Result<()> {
    let source = records.metadata().map_err(Error::Io)?;
    let destination = archive.metadata().map_err(Error::Io)?;
    if !source.is_file() || !destination.is_file() || destination.len() != 0 {
        return Err(Error::Other(
            "audit recovery requires a regular log and empty regular archive".into(),
        ));
    }
    #[cfg(unix)]
    {
        if source.dev() == destination.dev() && source.ino() == destination.ino() {
            return Err(Error::Other("audit archive aliases its source".into()));
        }
        if source.nlink() != 1
            || destination.nlink() != 1
            || source.mode() & 0o7777 != 0o600
            || destination.mode() & 0o7777 != 0o600
            || source.uid() != destination.uid()
        {
            return Err(Error::Other("audit recovery file custody mismatch".into()));
        }
    }
    Ok(())
}
