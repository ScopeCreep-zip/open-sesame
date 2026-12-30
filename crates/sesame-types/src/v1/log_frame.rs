//! Bounded binary framing for chained logs. Only the log owner can
//! authenticate a payload, choose a committed prefix or authorize repair.
//!
//! A stored record is a header of eight bytes, its payload, and zeros to the
//! next multiple of eight. The header is one little-endian word: its low 56
//! bits are the payload's length, never zero, and its top byte the count of
//! zeros after the payload, which the length alone determines. A payload may
//! hold any byte, so no delimiter is searched for, and a length is checked
//! against its consumer's limit and the bytes its file can still hold before
//! anything is reserved for it.

use dcbor::TryClone;
use std::collections::TryReserveError;
use std::io::{self, BufRead};
use std::marker::PhantomData;

/// The audit origin belongs only to the authenticated history. A storage
/// journal starts at a zero predecessor and has no independent checkpoint.
pub enum Link<'a> {
    AuditV2 { origin: &'a [u8; 32] },
    StorageV3,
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
            Self::AuditV2 { origin } => {
                update(b"sesame.audit.entry.v2\0");
                update(origin);
            }
            Self::StorageV3 => update(b"sesame.storage.journal.v3\0"),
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

/// The bytes of a stored record's header.
pub const HEADER: usize = 8;

/// The header's low 56 bits: a payload's length.
const LENGTH: u64 = (1 << 56) - 1;

/// The zeros that follow a payload of `length` bytes.
const fn padding(length: u64) -> u64 {
    length.wrapping_neg() % 8
}

/// A header's payload length and its record's stored length, for a payload
/// of at most `limit` bytes.
fn layout(header: [u8; HEADER], limit: u64) -> Result<(usize, usize), Invalid> {
    let word = u64::from_le_bytes(header);
    let (length, zeros) = (word & LENGTH, word >> 56);
    if length == 0 || length > limit || zeros != padding(length) {
        return Err(Invalid);
    }
    let payload = usize::try_from(length).map_err(|_| Invalid)?;
    let zeros = usize::try_from(zeros).map_err(|_| Invalid)?;
    let stored = HEADER
        .checked_add(payload)
        .and_then(|bytes| bytes.checked_add(zeros))
        .ok_or(Invalid)?;
    Ok((payload, stored))
}

/// A complete, nonempty record as it is stored.
///
/// ```compile_fail,E0599
/// use sesame_types::v1::log_frame::Frame;
/// let frame = Frame::holding(b"x", 1).unwrap();
/// let _ = frame.clone();
/// ```
pub struct Frame {
    bytes: Vec<u8>,
    payload: usize,
}

impl TryClone for Frame {
    fn try_clone(&self) -> Result<Self, TryReserveError> {
        Ok(Self {
            bytes: self.bytes.try_clone()?,
            payload: self.payload,
        })
    }
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame")
            .field("length", &self.payload)
            .finish_non_exhaustive()
    }
}

impl Frame {
    /// Admit exactly one stored record: its header, its payload of at most
    /// `limit` bytes and its zeros.
    /// # Errors
    /// Refuses an empty or oversized payload, a header that disagrees with
    /// its own length, padding that is not zero and any byte more or fewer.
    pub fn parse(bytes: Vec<u8>, limit: u64) -> Result<Self, Invalid> {
        let header = bytes.first_chunk::<HEADER>().ok_or(Invalid)?;
        let (payload, stored) = layout(*header, limit)?;
        let zeros = bytes.get(HEADER + payload..).ok_or(Invalid)?;
        if bytes.len() != stored || zeros.iter().any(|byte| *byte != 0) {
            return Err(Invalid);
        }
        Ok(Self { bytes, payload })
    }

    /// The record of a payload of `payload` bytes, which `write` fills in
    /// place: the whole record is reserved once, before anything is written.
    /// # Errors
    /// Refuses an empty payload and one over `limit` as [`Invalid`], a
    /// refused reservation, and whatever `write` refuses; nothing of a
    /// refused record remains.
    pub fn fill<E: From<Invalid> + From<TryReserveError>>(
        payload: usize,
        limit: u64,
        write: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut frame = Self::zeroed::<E>(payload, limit)?;
        write(frame.payload_mut())?;
        Ok(frame)
    }

    /// A record whose payload is zeros, for the encoder that writes over
    /// them before it publishes the record.
    /// # Errors
    /// As [`Self::fill`], before anything is written.
    pub(super) fn zeroed<E: From<Invalid> + From<TryReserveError>>(
        payload: usize,
        limit: u64,
    ) -> Result<Self, E> {
        let length = u64::try_from(payload).map_err(|_| Invalid)?;
        let header = (length | padding(length) << 56).to_le_bytes();
        let (payload, stored) = layout(header, limit)?;
        let mut bytes = super::reserved(stored)?;
        bytes.extend_from_slice(&header);
        bytes.resize(stored, 0);
        Ok(Self { bytes, payload })
    }

    pub(super) fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[HEADER..HEADER + self.payload]
    }

    /// The record of `payload`, copied once.
    /// # Errors
    /// As [`Self::fill`].
    pub fn holding(payload: &[u8], limit: u64) -> Result<Self, Failure> {
        Self::fill(payload.len(), limit, |body| {
            body.copy_from_slice(payload);
            Ok::<_, Failure>(())
        })
    }

    /// Exact bytes to persist or preserve.
    #[must_use]
    pub fn stored(&self) -> &[u8] {
        &self.bytes
    }

    /// Covered bytes: the payload alone.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.bytes[HEADER..HEADER + self.payload]
    }
}

/// An impossible record: a header no writer produces, or more than its
/// consumer or its file admits.
#[derive(Debug, thiserror::Error)]
#[error("invalid log frame")]
pub struct Invalid;

/// A short suffix is evidence for the owner, never a complete record.
#[derive(Debug)]
pub enum Step<T = Frame> {
    End,
    Incomplete(Vec<u8>),
    Complete(T),
}

/// Keep local I/O and allocation failures separate from malformed input.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    #[error(transparent)]
    Input(#[from] io::Error),
    #[error(transparent)]
    Invalid(#[from] Invalid),
}

impl From<TryReserveError> for Failure {
    fn from(error: TryReserveError) -> Self {
        Self::Input(io::Error::other(error))
    }
}

/// One record under construction. Synchronous and asynchronous readers lend
/// their buffered input and consume only the prefix `feed` accepts.
pub trait Pending: Sized {
    /// What a complete record is admitted as.
    type Record;

    /// A record of at most `limit` bytes that starts at `position` of a
    /// source holding at most `bound` bytes.
    fn new(limit: u64, position: u64, bound: u64) -> Self;

    /// Advance the slice by the consumed prefix. An empty slice signals EOF.
    /// `None` requests another buffer. Discard the reader on error.
    ///
    /// # Errors
    /// Refuses malformed records, excessive lengths and reservation failures.
    fn feed(&mut self, input: &mut &[u8]) -> Result<Option<Step<Self::Record>>, Failure>;

    /// Where the record ends in its source, once it is complete.
    fn end(&self) -> u64;
}

/// One binary record under construction.
pub struct PendingFrame {
    stopped: bool,
    bytes: Vec<u8>,
    /// The record's stored length, once its header is read.
    stored: Option<usize>,
    limit: u64,
    end: u64,
    bound: u64,
}

impl PendingFrame {
    /// Move as much of `input` as the record still lacks up to `target`
    /// bytes. Whether it now holds that many.
    fn take(&mut self, input: &mut &[u8], target: usize) -> bool {
        let count = input.len().min(target - self.bytes.len());
        let (taken, rest) = input.split_at(count);
        self.bytes.extend_from_slice(taken);
        *input = rest;
        self.bytes.len() == target
    }
}

impl Pending for PendingFrame {
    type Record = Frame;

    fn new(limit: u64, position: u64, bound: u64) -> Self {
        Self {
            stopped: false,
            bytes: Vec::new(),
            stored: None,
            limit,
            end: position,
            bound,
        }
    }

    fn feed(&mut self, input: &mut &[u8]) -> Result<Option<Step>, Failure> {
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
        let stored = if let Some(stored) = self.stored {
            stored
        } else {
            self.bytes.try_reserve_exact(HEADER - self.bytes.len())?;
            if !self.take(input, HEADER) {
                self.stopped = false;
                return Ok(None);
            }
            let header = self.bytes.first_chunk::<HEADER>().ok_or(Invalid)?;
            // The length is held to its consumer's limit before the payload
            // is reserved. A record its source cannot hold whole was cut
            // short while it was written: its header is the evidence, and
            // nothing is reserved or read for the rest.
            let (_, stored) = layout(*header, self.limit)?;
            let Some(end) = end_position(self.end, stored, self.bound) else {
                return Ok(Some(Step::Incomplete(std::mem::take(&mut self.bytes))));
            };
            self.end = end;
            self.bytes.try_reserve_exact(stored - HEADER)?;
            self.stored = Some(stored);
            stored
        };
        if !self.take(input, stored) {
            self.stopped = false;
            return Ok(None);
        }
        let frame = Frame::parse(std::mem::take(&mut self.bytes), self.limit)?;
        Ok(Some(Step::Complete(frame)))
    }

    fn end(&self) -> u64 {
        self.end
    }
}

/// A forward-only cursor over complete records of one framing. Stop on an
/// error or suffix.
pub struct Cursor<R, P> {
    input: R,
    position: u64,
    bound: u64,
    stopped: bool,
    framing: PhantomData<fn() -> P>,
}

/// The cursor over binary records.
pub type Replay<R> = Cursor<R, PendingFrame>;

impl<R: BufRead, P: Pending> Cursor<R, P> {
    pub const fn new(input: R, bound: u64) -> Self {
        Self {
            input,
            position: 0,
            bound,
            stopped: false,
            framing: PhantomData,
        }
    }

    /// End of the last complete record, excluding an incomplete suffix.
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

    /// Read no further than one bounded record. The caller may change the
    /// limit after authenticating a header.
    /// # Errors
    /// Reports invalid framing, exhausted positions and input failures.
    pub fn read(&mut self, limit: u64) -> Result<Step<P::Record>, Failure> {
        // A consumed prefix cannot be skipped by calling read again after
        // an input error, malformed record or incomplete suffix.
        if self.stopped {
            return Err(Invalid.into());
        }
        self.stopped = true;
        let mut record = P::new(limit, self.position, self.bound);
        loop {
            let mut available = match self.input.fill_buf() {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            let length = available.len();
            let result = record.feed(&mut available);
            let consumed = length - available.len();
            self.input.consume(consumed);
            if let Some(step) = result? {
                if matches!(step, Step::Complete(_)) {
                    self.position = record.end();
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

    /// `abc`: length 3 and five zeros in the header, then the payload and
    /// those zeros.
    const ABC: &[u8] = b"\x03\0\0\0\0\0\0\x05abc\0\0\0\0\0";
    /// Eight bytes that include a line feed: no zeros follow.
    const EIGHT: &[u8] = b"\x08\0\0\0\0\0\0\0a\nb\xff\0cde";

    #[test]
    fn a_record_is_its_header_its_payload_and_zeros_to_eight() {
        for (payload, stored) in [(&b"abc"[..], ABC), (b"a\nb\xff\0cde", EIGHT)] {
            let limit = u64::try_from(payload.len()).unwrap();
            let frame = Frame::holding(payload, limit).unwrap();
            assert_eq!(frame.stored(), stored);
            assert_eq!(frame.payload(), payload);
            let read = Frame::parse(stored.to_vec(), limit).unwrap();
            assert_eq!(read.payload(), payload);
            assert_eq!(
                format!("{read:?}"),
                format!("Frame {{ length: {limit}, .. }}")
            );
            // One byte over its consumer's limit.
            assert!(Frame::parse(stored.to_vec(), limit - 1).is_err());
            assert!(matches!(
                Frame::holding(payload, limit - 1),
                Err(Failure::Invalid(_))
            ));
            for end in 0..stored.len() {
                assert!(Frame::parse(stored[..end].to_vec(), limit).is_err());
            }
            assert!(Frame::parse([stored, &[0]].concat(), limit).is_err());
        }
        assert!(matches!(Frame::holding(b"", 8), Err(Failure::Invalid(_))));
        for invalid in [
            // No payload, with and without padding stated.
            &b"\0\0\0\0\0\0\0\0"[..],
            b"\0\0\0\0\0\0\0\x08\0\0\0\0\0\0\0\0",
            // A padding count the length does not give, and padding that
            // is not zero.
            b"\x03\0\0\0\0\0\0\x04abc\0\0\0\0",
            b"\x03\0\0\0\0\0\0\x05abc\0\0\0\0\x01",
        ] {
            assert!(Frame::parse(invalid.to_vec(), 8).is_err(), "{invalid:02x?}");
        }
    }

    #[test]
    fn a_refused_payload_leaves_no_record() {
        let refused = Frame::fill(3, 3, |body| {
            body.copy_from_slice(b"abc");
            Err(Failure::Invalid(Invalid))
        });
        assert!(matches!(refused, Err(Failure::Invalid(_))));
        crate::v1::REFUSE_VECTOR.set(true);
        assert!(matches!(
            Frame::fill(3, 3, |_| -> Result<(), Failure> { panic!("unreserved") }),
            Err(Failure::Input(_))
        ));
    }

    #[test]
    fn links_bind_the_purpose_and_exact_binary_body() {
        let origin = b"abcdefghijklmnopqrstuvwxyz012345";
        let previous = b"0123456789abcdef0123456789abcdef";
        for (purpose, expected) in [
            (
                Link::AuditV2 { origin },
                &b"sesame.audit.entry.v2\0abcdefghijklmnopqrstuvwxyz012345\
                   0123456789abcdef0123456789abcdef\
                   \x01\x02\x03\x04\x05\x06\x07\x08\0\0\0\0\0\0\0\x03a\n\xff"[..],
            ),
            (
                Link::StorageV3,
                &b"sesame.storage.journal.v3\0\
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
    fn a_frames_copy_is_the_exact_record_and_outlives_its_source() {
        let source = Frame::parse(ABC.to_vec(), 3).unwrap();
        let retained = source.try_clone().unwrap();
        assert_ne!(source.stored().as_ptr(), retained.stored().as_ptr());
        drop(source);
        assert_eq!(retained.payload(), b"abc");
        assert_eq!(retained.stored(), ABC);
    }

    #[test]
    fn split_records_keep_offsets_and_original_bytes() {
        // Two records, then a header and one byte of a third.
        let log = [ABC, EIGHT, &b"\x03\0\0\0\0\0\0\x05a"[..]].concat();
        for capacity in 1..=log.len() {
            let mut replay = Replay::new(io::BufReader::with_capacity(capacity, &log[..]), 64);
            for (stored, end) in [(ABC, 16), (EIGHT, 32)] {
                let Step::Complete(frame) = replay.read(8).unwrap() else {
                    panic!("missing record")
                };
                assert_eq!(frame.stored(), stored);
                assert_eq!(replay.position(), end);
            }
            assert!(matches!(
                replay.read(8),
                Ok(Step::Incomplete(bytes)) if bytes == log[32..]
            ));
            assert_eq!(replay.position(), 32);
            assert!(matches!(replay.read(8), Err(Failure::Invalid(_))));
        }
        assert!(matches!(Replay::new(&b""[..], 0).read(3), Ok(Step::End)));
        // A header cut short is a suffix too.
        assert!(matches!(
            Replay::new(&ABC[..5], 16).read(3),
            Ok(Step::Incomplete(bytes)) if bytes == ABC[..5]
        ));
    }

    #[test]
    fn a_length_is_refused_before_its_payload_is_read_or_reserved() {
        struct Header(bool);
        impl io::Read for Header {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                assert!(
                    !std::mem::replace(&mut self.0, true),
                    "read past the header"
                );
                // 2^56 - 8 bytes, with no padding.
                bytes[..8].copy_from_slice(b"\xf8\xff\xff\xff\xff\xff\xff\0");
                Ok(8)
            }
        }
        // Admitted by a consumer with no limit, its reservation is refused
        // and the source is not read again.
        let mut replay = Replay::new(io::BufReader::with_capacity(8, Header(false)), u64::MAX);
        assert!(replay.read(u64::MAX).is_err());
        // Over its consumer's limit: no record of this log.
        let mut replay = Replay::new(ABC, 16);
        assert!(matches!(replay.read(2), Err(Failure::Invalid(_))));
        assert_eq!(replay.position(), 0);
        assert!(replay.read(3).is_err());
        // Past what its file holds: cut short, its header the evidence.
        let mut replay = Replay::new(ABC, 15);
        assert!(matches!(
            replay.read(3),
            Ok(Step::Incomplete(bytes)) if bytes == ABC[..HEADER]
        ));
        assert_eq!(replay.position(), 0);
        assert!(replay.read(3).is_err());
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
                        bytes[..17].copy_from_slice(&[ABC, &[3]].concat());
                        Ok(17)
                    }
                    3 => Err(io::Error::other("input failure")),
                    _ => panic!("read past failure"),
                }
            }
        }
        let mut log = Replay::new(io::BufReader::new(Input(0)), 64);
        assert!(matches!(log.read(3), Ok(Step::Complete(_))));
        assert!(matches!(log.read(3), Err(Failure::Input(_))));
        assert_eq!(log.position(), 16);
        assert!(matches!(log.read(3), Err(Failure::Invalid(_))));
        assert_eq!(end_position(u64::MAX, 1, u64::MAX), None);
    }
}
