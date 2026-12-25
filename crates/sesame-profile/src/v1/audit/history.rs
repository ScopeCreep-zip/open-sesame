//! Genesis-anchored replay with an independently retained signed checkpoint.

use super::provisioned::{AuditIo, Steps};
use sesame_types::v1::exact::driver::{Governance, Scope};
use sesame_types::v1::log_frame::{Failure, Frame, Link, Replay, Step};
use std::io::{self, BufRead, Read};

/// Cloned descriptors share a seek position. Historical queries must never
/// move the append cursor, even if a blocking read outlives its caller.
pub(super) struct HistoricalReader {
    file: std::fs::File,
    position: u64,
}

impl HistoricalReader {
    pub(super) fn new(file: &std::fs::File) -> Result<Self> {
        Ok(Self {
            file: file.try_clone()?,
            position: 0,
        })
    }
}

impl Read for HistoricalReader {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        let count = std::os::unix::fs::FileExt::read_at(&self.file, bytes, self.position)?;
        #[cfg(windows)]
        let count = std::os::windows::fs::FileExt::seek_read(&self.file, bytes, self.position)?;
        self.position = sesame_types::v1::log_frame::end_position(self.position, count, u64::MAX)
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(count)
    }
}

/// Only evidence from the journal itself invalidates a writer. Worker,
/// storage and deadline failures establish nothing about the durable bytes.
pub(super) fn invalid_history(error: &Error) -> bool {
    match error {
        Error::InvalidHistory(_) => true,
        Error::InvalidRecord { cause, .. } => cause
            .inspect::<sesame_types::v1::archive::Error>()
            .is_some_and(|error| {
                error.codec_class() != sesame_types::v1::exact::DecodeError::LocalResource
            }),
        _ => false,
    }
}

use crate::v1::AuditEntry;
use sesame_types::v1::{
    AuditCheckpoint, AuditDigest, AuditFrame, AuditGenesis, Digester, Error, Result,
};
use uuid::Uuid;

pub(super) fn frame_error(error: Failure) -> Error {
    match error {
        Failure::Input(error) => Error::Io(error),
        Failure::Invalid(_) => Error::InvalidHistory("invalid log frame".into()),
    }
}

/// The only representation of a receipt's record. The typed view always
/// comes from the retained frame, including on the writer's path.
#[derive(Debug)]
pub(super) struct Record {
    frame: AuditFrame,
    entry: AuditEntry,
}

impl AuditEntry {
    /// Admit the original payload under the history's grant, excluding LF.
    /// # Errors
    /// Rejects excess bytes, malformed entries and failed independent retention.
    pub fn decode(scope: &Scope<'_, AuditFrame>, frame: &AuditFrame) -> Result<Self> {
        let wire: crate::v1::model::Wire =
            sesame_types::v1::archive::decode_local(scope, frame.frame().payload()).map_err(
                |error| Error::InvalidRecord {
                    detail: "invalid audit record",
                    cause: error.into(),
                },
            )?;
        Self::try_from(&wire).map_err(Error::audit_storage("audit entry storage unavailable"))
    }
}

impl Record {
    fn admit_within(scope: &Scope<'_, AuditFrame>, frame: Frame) -> Result<Self> {
        let frame = AuditFrame::try_from(frame)
            .map_err(Error::audit_custody("invalid audit record framing"))?;
        let entry = AuditEntry::decode(scope, &frame)?;
        Ok(Self { frame, entry })
    }
}

impl Record {
    pub(super) fn entry(&self) -> &AuditEntry {
        &self.entry
    }

    pub(super) fn frame(&self) -> &Frame {
        self.frame.frame()
    }

    pub(super) fn into_parts(self) -> (AuditFrame, AuditEntry) {
        (self.frame, self.entry)
    }

    pub(super) fn link(&self, origin: AuditDigest, previous: AuditDigest) -> Result<AuditDigest> {
        link_digest(
            origin,
            previous,
            self.entry.sequence,
            self.frame().payload(),
        )
    }
}

/// Inspect complete entries for display, without claiming a commitment.
/// Returns the byte offset immediately after the last complete entry. A
/// follower must resume there so an unfinished suffix is read again.
///
/// # Errors
/// Invalid complete records, oversized prefixes, input or presentation failure.
pub async fn inspect(
    owner: &Governance,
    io: &impl Steps,
    reader: impl BufRead + Send + 'static,
    mut observe: impl FnMut(&AuditEntry) -> Result<()>,
) -> Result<u64> {
    let mut log = Replay::new(reader, u64::MAX);
    loop {
        let budget = io.step();
        let (reader, step) = read_frame(&budget, log, AuditFrame::LIMIT).await?;
        log = reader;
        let Step::Complete(frame) = step else {
            return Ok(log.position());
        };
        observe(Record::admit(owner, &budget, frame).await?.entry())?;
    }
}

pub(super) async fn read_frame<R: BufRead + Send + 'static>(
    io: &impl AuditIo,
    mut log: Replay<R>,
    limit: u64,
) -> Result<(Replay<R>, Step)> {
    io.blocking(move || {
        let step = log.read(limit).map_err(frame_error)?;
        Ok((log, step))
    })
    .await
}

impl Record {
    pub(super) async fn admit(owner: &Governance, io: &impl AuditIo, frame: Frame) -> Result<Self> {
        owner
            .scope::<AuditFrame>()
            .run(io.deadline(), |turn| Self::admit_within(turn, frame))
            .await
            .map_err(Error::audit_custody("audit record admission stopped"))?
    }
}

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

/// The signed origin and the independent expectations used to authenticate it.
#[derive(Clone, Copy)]
pub struct HistoryIdentity<'a> {
    pub genesis: &'a AuditGenesis,
    pub log_id: Uuid,
    pub installation_id: Uuid,
    pub authority: &'a [u8; 32],
}

impl HistoryIdentity<'_> {
    pub(super) fn origin(self) -> Result<AuditDigest> {
        self.genesis
            .verify(self.log_id, self.installation_id, self.authority)
    }
}

#[test]
fn only_history_evidence_disables_recording() {
    assert!(!invalid_history(&Error::Other("invalid log frame".into())));
    assert!(!invalid_history(&Error::Io(
        io::ErrorKind::Interrupted.into()
    )));
    assert!(invalid_history(&frame_error(Failure::Invalid(
        sesame_types::v1::log_frame::Invalid
    ))));
}

impl AuthenticatedAuditHead {
    /// Replay only the independently committed prefix with bounded record memory.
    /// The caller retains the same locked file for preservation and repair.
    /// # Errors
    /// Rejects invalid origin/checkpoint signatures, missing or malformed committed
    /// records, broken chain links, exhausted positions, or reader failures.
    pub async fn recover<R: BufRead + Send + 'static>(
        owner: &Governance,
        io: &impl Steps,
        identity: HistoryIdentity<'_>,
        checkpoint: &AuditCheckpoint,
        reader: R,
    ) -> Result<AuditRecovery> {
        let origin = identity.origin()?;
        checkpoint.verify(
            origin,
            identity.authority,
            checkpoint.sequence,
            checkpoint.head,
        )?;
        Self::replay(owner, io, origin, checkpoint, reader, |_| Ok(())).await
    }

    /// The caller supplies an authenticated checkpoint. Observations are
    /// speculative until the final link matches that commitment.
    pub(super) async fn replay(
        owner: &Governance,
        io: &impl Steps,
        origin: AuditDigest,
        checkpoint: &AuditCheckpoint,
        reader: impl BufRead + Send + 'static,
        mut observe: impl FnMut(Record) -> Result<()>,
    ) -> Result<AuditRecovery> {
        let mut state = Self {
            origin,
            head: origin,
            sequence: 0,
        };
        let mut log = Replay::new(reader, u64::MAX);
        while state.sequence < checkpoint.sequence {
            let budget = io.step();
            let (reader, step) = read_frame(&budget, log, AuditFrame::LIMIT).await?;
            log = reader;
            let frame = match step {
                Step::Complete(frame) => frame,
                Step::End => {
                    return Err(Error::InvalidHistory(
                        "missing committed audit record".into(),
                    ));
                }
                Step::Incomplete(_) => {
                    return Err(Error::InvalidHistory(
                        "incomplete committed audit record".into(),
                    ));
                }
            };
            let record = Record::admit(owner, &budget, frame).await?;
            state.advance(&record)?;
            observe(record)?;
        }
        let committed_bytes = log.position();
        if state.head != checkpoint.head {
            return Err(Error::InvalidHistory(
                "audit history differs from retained commitment".into(),
            ));
        }
        let has_uncommitted_tail = io
            .step()
            .blocking(move || log.has_suffix().map_err(Error::Io))
            .await?;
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
    pub async fn verify(
        owner: &Governance,
        io: &impl Steps,
        identity: HistoryIdentity<'_>,
        checkpoint: &AuditCheckpoint,
        contents: &str,
    ) -> Result<Self> {
        let recovery = Self::recover(
            owner,
            io,
            identity,
            checkpoint,
            std::io::Cursor::new(
                sesame_types::v1::own_text(contents)
                    .map_err(Error::audit_storage("audit input storage unavailable"))?
                    .into_bytes(),
            ),
        )
        .await?;
        if recovery.has_uncommitted_tail {
            return Err(Error::InvalidHistory(
                "audit history extends past retained checkpoint".into(),
            ));
        }
        Ok(recovery.head)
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

    fn advance(&mut self, record: &Record) -> Result<()> {
        let entry = record.entry();
        let next = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::InvalidHistory("audit sequence exhausted".into()))?;
        if entry.sequence != next {
            return Err(Error::InvalidHistory(format!(
                "the audit record at position {next} states sequence {}",
                entry.sequence
            )));
        }
        let predecessor = crate::v1::AuditPredecessor::from(*self.head.as_bytes());
        if entry.prev_hash != predecessor {
            return Err(Error::InvalidHistory(format!(
                "the audit record at position {next} names the predecessor {}; the history \
                 before it is {predecessor}",
                entry.prev_hash
            )));
        }
        self.head = record.link(self.origin, self.head)?;
        self.sequence = next;
        Ok(())
    }
}

/// Compute the versioned entry link over the exact stored payload, excluding
/// the single required newline, under the origin's hash algorithm.
///
/// # Errors
///
/// A record whose length exceeds `u64`.
pub fn link_digest(
    origin: AuditDigest,
    previous: AuditDigest,
    sequence: u64,
    payload: &[u8],
) -> Result<AuditDigest> {
    let mut digester = Digester::new(origin.hash());
    Link::AuditV1 {
        origin: origin.as_bytes(),
    }
    .feed(previous.as_bytes(), sequence, payload, |part| {
        digester.update(part);
    })
    .map_err(|_| Error::Other("audit payload length exceeds u64".into()))?;
    Ok(digester.finish())
}
