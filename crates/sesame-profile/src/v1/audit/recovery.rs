//! Exclusive audit-file recovery against independently retained commitment.

use std::fs::File;
use std::io::{self, BufReader, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use super::history::AuthenticatedAuditHead;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis, Error, Result};
use uuid::Uuid;

/// What recovery may do to a log that runs past its retained checkpoint:
/// the custody-provisioned destination and directory the whole original is
/// durably preserved in, and whether the bytes are then removed.
pub struct RecoveryArchive<'a> {
    pub file: File,
    pub directory: &'a File,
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
pub fn recover_file(
    mut records: File,
    archive: RecoveryArchive<'_>,
    genesis: &AuditGenesis,
    expected_log: Uuid,
    expected_installation: Uuid,
    authority: &[u8; 32],
    retained: &AuditCheckpoint,
) -> Result<(File, AuthenticatedAuditHead)> {
    let RecoveryArchive {
        file: mut archive,
        directory: archive_directory,
        tail,
    } = archive;
    records
        .try_lock()
        .map_err(|e| Error::Other(format!("audit recovery lock: {e}")))?;
    archive
        .try_lock()
        .map_err(|e| Error::Other(format!("audit archive lock: {e}")))?;
    validate_files(&records, &archive)?;
    records.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
    let recovery = AuthenticatedAuditHead::recover(
        genesis,
        expected_log,
        expected_installation,
        authority,
        retained,
        &mut BufReader::new(&mut records),
    )?;
    if recovery.has_uncommitted_tail {
        if tail == UncommittedTail::Refuse {
            let length = records.metadata().map_err(Error::Io)?.len();
            return Err(Error::Other(format!(
                "the audit log holds {} bytes past the checkpoint custody retains at sequence \
                 {}; nothing is removed",
                length.saturating_sub(recovery.committed_bytes),
                retained.sequence
            )));
        }
        preserve(&mut records, &mut archive, archive_directory)?;
        records
            .set_len(recovery.committed_bytes)
            .map_err(Error::Io)?;
        records.sync_all().map_err(Error::Io)?;
    }
    records.seek(SeekFrom::End(0)).map_err(Error::Io)?;
    Ok((records, recovery.head))
}

fn preserve(records: &mut File, archive: &mut File, directory: &File) -> Result<()> {
    records.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
    archive.seek(SeekFrom::Start(0)).map_err(Error::Io)?;
    let original_length = records.metadata().map_err(Error::Io)?.len();
    let copied = io::copy(records, archive).map_err(Error::Io)?;
    if copied != original_length {
        return Err(Error::Other(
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
