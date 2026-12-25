//! Bounded LF framing for chained logs. Only the log owner can authenticate
//! a payload, choose a committed prefix or authorize repair.

use std::io::{self, BufRead, Write};

/// The audit origin belongs only to the authenticated history. A storage
/// journal starts at a zero predecessor and has no independent checkpoint.
pub enum Link<'a> {
    AuditV1 { origin: &'a [u8; 32] },
    StorageV2,
}

impl Link<'_> {
    /// Feed a versioned link without assembling a second copy of the body.
    /// The caller supplies the original covered bytes and owns commit policy.
    ///
    /// # Errors
    /// A length outside the transcript's integer domain refuses the entire
    /// link before invoking the sink.
    pub fn feed(
        self,
        previous: &[u8; 32],
        sequence: u64,
        body: &[u8],
        mut update: impl FnMut(&[u8]),
    ) -> Result<(), std::num::TryFromIntError> {
        let length = u64::try_from(body.len())?;
        match self {
            Self::AuditV1 { origin } => {
                update(b"sesame.audit.entry.v1\0");
                update(origin);
            }
            Self::StorageV2 => update(b"sesame.storage.journal.v2\0"),
        }
        update(previous);
        update(&sequence.to_be_bytes());
        update(&length.to_be_bytes());
        update(body);
        Ok(())
    }
}

/// Advance a stored byte offset under an inclusive file limit.
#[must_use]
pub fn end_position(start: u64, count: usize, limit: u64) -> Option<u64> {
    start
        .checked_add(u64::try_from(count).ok()?)
        .filter(|end| *end <= limit)
}

/// A complete, nonempty record. The limit includes the delimiter.
///
/// ```compile_fail,E0599
/// use sesame_types::v1::log_frame::Frame;
/// let frame = Frame::parse(b"x\n".to_vec(), 2).unwrap();
/// let _ = frame.clone();
/// ```
pub struct Frame(Vec<u8>);

impl TryFrom<&Frame> for Frame {
    type Error = std::collections::TryReserveError;

    fn try_from(frame: &Frame) -> Result<Self, Self::Error> {
        let bytes = frame.stored();
        let mut retained = super::reserved(bytes.len())?;
        retained.extend_from_slice(bytes);
        Ok(Self(retained))
    }
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame")
            .field("length", &self.0.len())
            .finish()
    }
}

impl Frame {
    /// Admit exactly one stored record, including its LF.
    /// # Errors
    /// Refuses missing or embedded delimiters, empty payloads and excess bytes.
    pub fn parse(bytes: Vec<u8>, limit: u64) -> Result<Self, Invalid> {
        let Some((b'\n', payload)) = bytes.split_last() else {
            return Err(Invalid);
        };
        if payload.is_empty()
            || payload.contains(&b'\n')
            || end_position(0, bytes.len(), limit).is_none()
        {
            return Err(Invalid);
        }
        Ok(Self(bytes))
    }

    /// Exact bytes to persist or preserve.
    #[must_use]
    pub fn stored(&self) -> &[u8] {
        &self.0
    }

    /// Covered bytes, excluding only the delimiter.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.0[..self.0.len() - 1]
    }
}

/// An impossible frame, including a prefix with no room left for LF.
#[derive(Debug, thiserror::Error)]
#[error("invalid log frame")]
pub struct Invalid;

/// A bounded encoder destination. One byte is always reserved for LF.
pub struct Writer {
    output: Option<super::BoundedOutput>,
    limit: u64,
}

impl Writer {
    #[must_use]
    pub fn new(limit: u64) -> Self {
        Self {
            output: usize::try_from(limit)
                .ok()
                .and_then(|size| super::BoundedOutput::with_suffix(size, 1).ok()),
            limit,
        }
    }

    // Taking custody first retires the entire prefix on error or unwind.
    pub(super) fn append<E: From<super::OutputError>>(
        &mut self,
        encode: impl FnOnce(&mut super::BoundedOutput) -> Result<(), E>,
    ) -> Result<(), E> {
        let output = self.output.take().ok_or(super::OutputError::TooLarge)?;
        self.output = Some(output.produce(encode)?);
        Ok(())
    }

    /// Allow a digest placeholder to be filled before closing the frame.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        self.output
            .as_mut()
            .map_or(&mut [], super::BoundedOutput::written_mut)
    }

    /// Close and check the same representation replay accepts.
    /// # Errors
    /// Refuses an empty, multiline or partially written payload.
    pub fn finish(self) -> Result<Frame, Invalid> {
        let bytes = self
            .output
            .ok_or(Invalid)?
            .finish(b"\n")
            .map_err(|_| Invalid)?;
        Frame::parse(bytes, self.limit)
    }
}

impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.output
            .as_mut()
            .ok_or(io::ErrorKind::WriteZero)?
            .write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output
            .as_mut()
            .ok_or(io::ErrorKind::WriteZero)?
            .flush()
    }
}

/// A short suffix is evidence for the owner, never a complete record.
#[derive(Debug)]
pub enum Step {
    End,
    Incomplete(Vec<u8>),
    Complete(Frame),
}

/// Keep local I/O and allocation failures separate from malformed input.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error(transparent)]
    Input(#[from] io::Error),
    #[error(transparent)]
    Invalid(#[from] Invalid),
}

/// One frame under construction. Synchronous and asynchronous readers lend
/// their buffered input and consume only the prefix accepted by `feed`.
pub struct PendingFrame {
    stopped: bool,
    bytes: Vec<u8>,
    limit: u64,
    end: u64,
    bound: u64,
}

impl PendingFrame {
    #[must_use]
    pub const fn new(limit: u64, position: u64, bound: u64) -> Self {
        Self {
            stopped: false,
            bytes: Vec::new(),
            limit,
            end: position,
            bound,
        }
    }

    /// Advance the slice by the consumed prefix. An empty slice signals EOF.
    /// `None` requests another buffer. Discard the reader on error.
    ///
    /// # Errors
    /// Refuses malformed frames, excessive lengths and reservation failures.
    pub fn feed(&mut self, input: &mut &[u8]) -> Result<Option<Step>, Failure> {
        if self.stopped {
            return Err(Invalid.into());
        }
        self.stopped = true;
        if input.is_empty() {
            return Ok(Some(if self.bytes.is_empty() {
                Step::End
            } else {
                Step::Incomplete(std::mem::take(&mut self.bytes))
            }));
        }
        let limit = usize::try_from(self.limit).unwrap_or(usize::MAX);
        let room = limit.checked_sub(self.bytes.len()).ok_or(Invalid)?;
        let chunk = &input[..input.len().min(room)];
        let count = chunk
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(chunk.len(), |i| i + 1);
        self.end = end_position(self.end, count, self.bound).ok_or(Invalid)?;
        self.bytes.try_reserve(count).map_err(io::Error::other)?;
        self.bytes.extend_from_slice(&chunk[..count]);
        *input = &(*input)[count..];
        if self.bytes.last() == Some(&b'\n') {
            let frame = Frame::parse(std::mem::take(&mut self.bytes), self.limit)?;
            return Ok(Some(Step::Complete(frame)));
        }
        if self.bytes.len() == limit {
            return Err(Invalid.into());
        }
        self.stopped = false;
        Ok(None)
    }
}

/// A forward-only cursor over complete records. Stop on an error or suffix.
pub struct Replay<R> {
    input: R,
    position: u64,
    bound: u64,
    stopped: bool,
}

impl<R: BufRead> Replay<R> {
    pub const fn new(input: R, bound: u64) -> Self {
        Self {
            input,
            position: 0,
            bound,
            stopped: false,
        }
    }

    /// End of the last complete frame, excluding an incomplete suffix.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// Probe for an uncommitted suffix without parsing its bytes.
    /// # Errors
    /// Returns any failure to read the next buffered byte.
    pub fn has_suffix(mut self) -> io::Result<bool> {
        Ok(!self.input.fill_buf()?.is_empty())
    }

    /// Read no further than one bounded frame. The caller may change the
    /// limit after authenticating a header.
    /// # Errors
    /// Reports invalid framing, exhausted positions and input failures.
    pub fn read(&mut self, limit: u64) -> Result<Step, Failure> {
        // A consumed prefix cannot be skipped by calling read again after
        // an input error, malformed record or incomplete suffix.
        if self.stopped {
            return Err(Invalid.into());
        }
        self.stopped = true;
        let mut frame = PendingFrame::new(limit, self.position, self.bound);
        loop {
            let mut available = match self.input.fill_buf() {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            let length = available.len();
            let result = frame.feed(&mut available);
            let consumed = length - available.len();
            self.input.consume(consumed);
            if let Some(step) = result? {
                if matches!(step, Step::Complete(_)) {
                    self.position = frame.end;
                    self.stopped = false;
                }
                return Ok(step);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_reads_stop_exactly_at_each_delimiter() {
        let mut frame = PendingFrame::new(4, 7, 11);
        let mut start = b"ab".as_slice();
        assert!(frame.feed(&mut start).unwrap().is_none());
        assert_eq!(start, b"");
        let mut rest = b"c\nnext\n".as_slice();
        let Some(Step::Complete(record)) = frame.feed(&mut rest).unwrap() else {
            panic!("missing complete frame");
        };
        assert_eq!(record.stored(), b"abc\n");
        assert_eq!(rest, b"next\n");
        assert_eq!(frame.end, 11);
        assert!(frame.feed(&mut rest).is_err());
        assert_eq!(rest, b"next\n");
        let mut refused = PendingFrame::new(3, 0, 10);
        assert!(refused.feed(&mut rest).is_err());
        assert!(refused.feed(&mut rest).is_err());
        assert_eq!(rest, b"t\n");
    }

    #[test]
    fn links_bind_the_purpose_and_exact_binary_body() {
        let origin = b"abcdefghijklmnopqrstuvwxyz012345";
        let previous = b"0123456789abcdef0123456789abcdef";
        for (purpose, expected) in [
            (
                Link::AuditV1 { origin },
                &b"sesame.audit.entry.v1\0abcdefghijklmnopqrstuvwxyz012345\
                   0123456789abcdef0123456789abcdef\
                   \x01\x02\x03\x04\x05\x06\x07\x08\0\0\0\0\0\0\0\x03a\n\xff"[..],
            ),
            (
                Link::StorageV2,
                &b"sesame.storage.journal.v2\0\
                   0123456789abcdef0123456789abcdef\
                   \x01\x02\x03\x04\x05\x06\x07\x08\0\0\0\0\0\0\0\x03a\n\xff"[..],
            ),
        ] {
            let mut bytes = Vec::new();
            purpose
                .feed(previous, 0x0102_0304_0506_0708, b"a\n\xff", |part| {
                    bytes.extend_from_slice(part);
                })
                .unwrap();
            assert_eq!(bytes, expected);
        }
    }

    #[test]
    fn refused_retention_preserves_the_exact_source_frame() {
        let source = Frame::parse(b" x \n".to_vec(), 4).unwrap();
        crate::v1::REFUSE_VECTOR.set(true);
        assert!(Frame::try_from(&source).is_err());
        assert_eq!(source.stored(), b" x \n");
        let retained = Frame::try_from(&source).unwrap();
        assert_ne!(source.stored().as_ptr(), retained.stored().as_ptr());
        drop(source);
        assert_eq!(retained.payload(), b" x ");
        assert_eq!(retained.stored(), b" x \n");
    }

    #[test]
    fn split_frames_keep_offsets_and_original_bytes() {
        for capacity in 1..=8 {
            let mut log = Replay::new(io::BufReader::with_capacity(capacity, &b"x \ny\nzz"[..]), 7);
            for (expected, end) in [("x ", 3), ("y", 5)] {
                let Step::Complete(frame) = log.read(3).unwrap() else {
                    panic!("missing frame")
                };
                assert_eq!(frame.payload(), expected.as_bytes());
                assert_eq!(frame.stored(), format!("{expected}\n").as_bytes());
                assert_eq!(log.position(), end);
            }
            assert!(matches!(log.read(3), Ok(Step::Incomplete(bytes)) if bytes == b"zz"));
            assert_eq!(log.position(), 5);
        }
        assert!(matches!(Replay::new(&b""[..], 0).read(3), Ok(Step::End)));
    }

    #[test]
    fn interrupted_reads_resume_but_a_failed_prefix_is_terminal() {
        struct Input(usize);
        impl io::Read for Input {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(io::ErrorKind::Interrupted.into()),
                    2 => {
                        bytes[..3].copy_from_slice(b"x\ny");
                        Ok(3)
                    }
                    3 => Err(io::Error::other("input failure")),
                    _ => panic!("read past failure"),
                }
            }
        }
        let mut log = Replay::new(io::BufReader::new(Input(0)), 10);
        assert!(matches!(log.read(3), Ok(Step::Complete(_))));
        assert!(matches!(log.read(3), Err(Failure::Input(_))));
        assert_eq!(log.position(), 2);
        assert!(matches!(log.read(3), Err(Failure::Invalid(_))));
        let mut log = Replay::new(&b"\nx\n"[..], 3);
        assert!(log.read(2).is_err());
        assert!(log.read(2).is_err());
        assert_eq!(log.position(), 0);
    }

    #[test]
    fn invalid_frames_never_advance_the_prefix() {
        for (input, limit, bound) in [("\n", 3, 3), ("abc", 3, 3), ("ab\n", 3, 2), ("x", 0, 3)] {
            let mut log = Replay::new(input.as_bytes(), bound);
            assert!(matches!(log.read(limit), Err(Failure::Invalid(_))));
            assert_eq!(log.position(), 0);
        }
        assert_eq!(end_position(u64::MAX, 1, u64::MAX), None);
        for input in ["a\nb\n", "a", "\n", "abc\n"] {
            assert!(Frame::parse(input.as_bytes().to_vec(), 3).is_err());
        }
        let mut writer = Writer::new(3);
        writer.write_all(b"ab").unwrap();
        assert_eq!(writer.finish().unwrap().stored(), b"ab\n");
        let mut writer = Writer::new(3);
        writer.write_all(b"a").unwrap();
        assert!(writer.write_all(b"bc").is_err());
        assert!(writer.write_all(b"b").is_err());
        assert!(writer.finish().is_err());
        let mut writer = Writer::new(4);
        writer.write_all(b"a\nb").unwrap();
        assert!(writer.finish().is_err());
        assert!(Writer::new(3).finish().is_err());
    }
}
