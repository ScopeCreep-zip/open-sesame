//! Byte admission for codec destinations and bounded public streams.

use std::io::{self, Read, Write};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    #[error("output exceeds its byte limit")]
    TooLarge,
    #[error("output allocation failed")]
    Allocation(#[from] std::collections::TryReserveError),
}

pub(super) struct Sink<D> {
    destination: D,
    used: usize,
    limit: usize,
    suffix: usize,
    refusal: Option<OutputError>,
}

impl<D> Sink<D> {
    fn bounded(destination: D, limit: usize) -> Self {
        Self {
            destination,
            used: 0,
            limit,
            suffix: 0,
            refusal: None,
        }
    }

    fn complete<E>(
        self,
        result: Result<(), E>,
        refused: impl FnOnce(OutputError) -> E,
    ) -> Result<Self, E> {
        if let Some(error) = self.refusal {
            return Err(refused(error));
        }
        result?;
        Ok(self)
    }

    fn append(
        &mut self,
        chunk: &[u8],
        store: impl FnOnce(&mut D, std::ops::Range<usize>, usize, usize) -> Result<(), OutputError>,
    ) -> io::Result<usize> {
        self.flush_result()?;
        let end = self
            .used
            .checked_add(chunk.len())
            .filter(|&n| n <= self.limit);
        let result = end.ok_or(OutputError::TooLarge).and_then(|end| {
            store(
                &mut self.destination,
                self.used..end,
                self.limit - self.used,
                self.suffix,
            )?;
            self.used = end;
            Ok(chunk.len())
        });
        result.map_err(|error| {
            let kind = error.kind();
            self.refusal = Some(error);
            kind.into()
        })
    }

    fn flush_result(&self) -> io::Result<()> {
        self.refusal
            .as_ref()
            .map_or(Ok(()), |error| Err(error.kind().into()))
    }
}

impl OutputError {
    fn kind(&self) -> io::ErrorKind {
        match self {
            Self::TooLarge => io::ErrorKind::WriteZero,
            Self::Allocation(_) => io::ErrorKind::OutOfMemory,
        }
    }
}

pub(super) enum Destination<'a> {
    Measure,
    Slice(&'a mut [u8]),
    Commit(&'a mut blake3::Hasher),
}

impl<'a> Sink<Destination<'a>> {
    pub(super) fn measure(limit: usize) -> Self {
        Self::bounded(Destination::Measure, limit)
    }

    pub(super) fn slice(bytes: &'a mut [u8]) -> Self {
        let limit = bytes.len();
        Self::bounded(Destination::Slice(bytes), limit)
    }

    pub(super) fn commitment(hash: &'a mut blake3::Hasher, limit: usize) -> Self {
        Self::bounded(Destination::Commit(hash), limit)
    }

    pub(super) fn emit<E: From<OutputError>>(
        mut self,
        produce: impl FnOnce(&mut Self) -> Result<(), E>,
    ) -> Result<usize, E> {
        let result = produce(&mut self);
        Ok(self.complete(result, Into::into)?.used)
    }
}

/// The first pass admitted the size. Exhausting this exact reservation
/// during emission means the producer changed its length.
pub(super) fn guarded<E: From<std::collections::TryReserveError>>(
    size: usize,
    header: &[u8],
    suffix: &[u8],
    overflow: E,
    changed: fn() -> E,
    write: impl FnOnce(&mut Sink<Destination<'_>>) -> Result<(), E>,
) -> Result<super::GuardedRecord, E> {
    let total = size
        .checked_add(header.len())
        .and_then(|length| length.checked_add(suffix.len()))
        .ok_or(overflow)?;
    super::GuardedRecord::fill_exact(total, |bytes| {
        let (start, rest) = bytes.split_at_mut(header.len());
        let (body, tail) = rest.split_at_mut(size);
        start.copy_from_slice(header);
        let mut sink = Sink::slice(body);
        let result = write(&mut sink);
        let written = sink.complete(result, |error| match error {
            OutputError::TooLarge => changed(),
            OutputError::Allocation(cause) => cause.into(),
        })?;
        if written.used != size {
            return Err(changed());
        }
        tail.copy_from_slice(suffix);
        Ok(())
    })
}

impl Write for Sink<Destination<'_>> {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        self.append(chunk, |destination, range, _, _| {
            match destination {
                Destination::Measure => {}
                Destination::Slice(bytes) => bytes[range].copy_from_slice(chunk),
                Destination::Commit(hash) => {
                    hash.update(chunk);
                }
            }
            Ok(())
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_result()
    }
}

// Admission has already proved that both the chunk and the reserved
// suffix fit. Only the growth policy and custody of the old buffer vary.
fn growth(bytes: &[u8], chunk: usize, remaining: usize, suffix: usize, minimum: usize) -> usize {
    chunk.max(bytes.len()).max(minimum).min(remaining) + suffix
}

/// A bounded acquisition buffer. A replacement owns the prefix before the
/// old allocation is wiped. A refusal immediately wipes the current prefix.
pub struct GuardedWriter(Sink<Zeroizing<Vec<u8>>>);

impl GuardedWriter {
    #[must_use]
    pub fn new(bound: usize) -> Self {
        Self(Sink::bounded(Zeroizing::new(Vec::new()), bound))
    }

    /// Publish the original allocation under immutable custody.
    ///
    /// # Errors
    /// A suppressed write failure permanently refuses publication.
    pub fn finish(self) -> io::Result<super::GuardedRecord> {
        self.0
            .complete(Ok(()), std::convert::identity)
            .map(|output| output.destination.into())
            .map_err(|error| error.kind().into())
    }

    fn append(
        &mut self,
        chunk: &[u8],
        reserve: impl FnOnce(&mut Vec<u8>, usize) -> Result<(), std::collections::TryReserveError>,
    ) -> io::Result<usize> {
        let result = self.0.append(chunk, |bytes, range, remaining, suffix| {
            if range.end > bytes.capacity() {
                let capacity = range.start + growth(bytes, chunk.len(), remaining, suffix, 256);
                let mut next = Zeroizing::new(Vec::new());
                reserve(&mut next, capacity)?;
                next.extend_from_slice(bytes);
                *bytes = next;
            }
            bytes.extend_from_slice(chunk);
            Ok(())
        });
        if result.is_err() && !self.0.destination.is_empty() {
            self.0.destination.zeroize();
        }
        result
    }
}

impl Write for GuardedWriter {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        self.append(chunk, Vec::try_reserve_exact)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush_result()
    }
}

/// A producer cannot publish a prefix by swallowing an I/O error.
pub struct BoundedOutput(Sink<Vec<u8>>);

impl BoundedOutput {
    /// Collect public transport chunks across readiness waits.
    #[must_use]
    pub fn stream<T: super::exact::driver::Contract>(
        scope: &super::exact::driver::Scope<'_, T>,
    ) -> Self {
        Self(Sink::bounded(Vec::new(), scope.bytes()))
    }

    /// Publish the complete stream after EOF.
    ///
    /// # Errors
    /// Returns the original capacity or allocation refusal even if the
    /// transport discarded the writer's I/O error.
    pub fn into_bytes(self) -> Result<Vec<u8>, OutputError> {
        self.finish(&[])
    }

    pub(super) fn with_suffix(limit: usize, suffix: usize) -> Result<Self, OutputError> {
        let body = limit.checked_sub(suffix).ok_or(OutputError::TooLarge)?;
        Ok(Self(Sink {
            suffix,
            ..Sink::bounded(Vec::new(), body)
        }))
    }

    pub(super) fn produce<E: From<OutputError>>(
        mut self,
        produce: impl FnOnce(&mut Self) -> Result<(), E>,
    ) -> Result<Self, E> {
        let result = produce(&mut self);
        self.0.complete(result, Into::into).map(Self)
    }

    pub(super) fn written_mut(&mut self) -> &mut [u8] {
        &mut self.0.destination
    }

    pub(super) fn finish(self, suffix: &[u8]) -> Result<Vec<u8>, OutputError> {
        let output = self.0.complete(Ok(()), std::convert::identity)?;
        if suffix.len() != output.suffix {
            return Err(OutputError::TooLarge);
        }
        // The producer may have written nothing.
        let mut bytes = output.destination;
        bytes.try_reserve_exact(suffix.len())?;
        bytes.extend_from_slice(suffix);
        Ok(bytes)
    }

    /// Grow on receipt, probing one byte past the inclusive limit.
    ///
    /// # Errors
    /// The input failed, exceeded the limit or could not fit in memory.
    pub fn read<E: From<OutputError> + From<io::Error>>(
        mut input: impl Read,
        limit: u64,
    ) -> Result<Vec<u8>, E> {
        Self::collect(usize::try_from(limit).unwrap_or(usize::MAX), |output| {
            io::copy(&mut input.by_ref().take(limit), output)?;
            if io::copy(&mut input.take(1), &mut io::sink())? != 0 {
                return Err(OutputError::TooLarge.into());
            }
            Ok(())
        })
    }

    /// Grow only as the producer supplies bytes, up to `limit` inclusive.
    ///
    /// # Errors
    /// Returns the first storage refusal in preference to a producer's
    /// replacement error, or the producer's own failure.
    pub(super) fn collect<E: From<OutputError>>(
        limit: usize,
        produce: impl FnOnce(&mut Self) -> Result<(), E>,
    ) -> Result<Vec<u8>, E> {
        Self::collect_with_suffix(limit, &[], produce)
    }

    pub(super) fn collect_with_suffix<E: From<OutputError>>(
        limit: usize,
        suffix: &[u8],
        produce: impl FnOnce(&mut Self) -> Result<(), E>,
    ) -> Result<Vec<u8>, E> {
        Self::with_suffix(limit, suffix.len())?
            .produce(produce)?
            .finish(suffix)
            .map_err(Into::into)
    }

    fn append(
        &mut self,
        chunk: &[u8],
        reserve: impl FnOnce(&mut Vec<u8>, usize) -> Result<(), std::collections::TryReserveError>,
    ) -> io::Result<usize> {
        self.0.append(chunk, |bytes, _, remaining, suffix| {
            // Both sums fit: remaining already excludes the suffix.
            if chunk.len() + suffix > bytes.capacity() - bytes.len() {
                let additional = growth(bytes, chunk.len(), remaining, suffix, 8);
                reserve(bytes, additional)?;
            }
            bytes.extend_from_slice(chunk);
            Ok(())
        })
    }
}

impl Write for BoundedOutput {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        self.append(chunk, Vec::try_reserve_exact)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush_result()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_stream_preserves_the_first_refusal_across_chunks() {
        use super::super::exact::driver::{Contract, Governance};
        struct Listing;
        impl Contract for Listing {
            const BYTES: usize = 3;
        }
        let owner = Governance::start();
        let scope = owner.scope::<Listing>();
        let mut stream = BoundedOutput::stream(&scope);
        stream.write_all(b"ab").unwrap();
        stream.write_all(b"c").unwrap();
        assert_eq!(stream.into_bytes().unwrap(), b"abc");
        let mut stream = BoundedOutput::stream(&scope);
        stream.write_all(b"ab").unwrap();
        assert!(stream.write_all(b"cd").is_err());
        assert!(stream.write_all(b"x").is_err());
        assert!(matches!(stream.into_bytes(), Err(OutputError::TooLarge)));
    }

    #[test]
    fn growth_preserves_the_prefix_and_refusal_prevents_publication() {
        let mut writer = GuardedWriter::new(1024);
        writer.write_all(&[1; 256]).unwrap();
        let original = writer.0.destination.as_ptr();
        writer.write_all(&[2; 768]).unwrap();
        assert_ne!(original, writer.0.destination.as_ptr());
        assert_eq!(
            writer.0.destination.split_at(256),
            (&[1; 256][..], &[2; 768][..])
        );
        let refusal = io::ErrorKind::WriteZero;
        assert_eq!(writer.write(&[3]).unwrap_err().kind(), refusal);
        assert!(writer.0.destination.is_empty());
        assert_eq!(writer.write(&[4]).unwrap_err().kind(), refusal);
        assert_eq!(writer.flush().unwrap_err().kind(), refusal);
        assert_eq!(writer.finish().unwrap_err().kind(), refusal);
    }

    #[test]
    fn guarded_growth_refusal_wipes_before_returning_and_cannot_be_retried() {
        let mut writer = GuardedWriter::new(257);
        writer.write_all(&[1; 256]).unwrap();
        let error = writer
            .append(b"x", |bytes, capacity| {
                assert_eq!(capacity, 257);
                bytes.try_reserve_exact(usize::MAX)
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        assert!(writer.0.destination.is_empty());
        assert!(matches!(writer.0.refusal, Some(OutputError::Allocation(_))));
        assert_eq!(writer.write(&[]).unwrap_err().kind(), error.kind());
        assert_eq!(writer.finish().unwrap_err().kind(), error.kind());

        let mut writer = GuardedWriter::new(1);
        writer.write_all(b"x").unwrap();
        let address = writer.0.destination.as_ptr();
        assert_eq!(writer.finish().unwrap().as_ref().as_ptr(), address);
    }

    #[test]
    fn measured_body_cannot_consume_the_suffix_or_hide_a_refusal() {
        use super::super::exact::{DecodeError, EncodeError};

        for suppressed in [false, true] {
            let result = guarded(
                2,
                b"H",
                b"tail",
                EncodeError::TooLarge,
                || EncodeError::LengthChanged,
                |body| {
                    body.write_all(b"a").unwrap();
                    assert!(body.write_all(b"bc").is_err());
                    assert!(body.write_all(b"d").is_err());
                    if suppressed {
                        Ok(())
                    } else {
                        Err(EncodeError::TooLarge)
                    }
                },
            );
            let error = result.unwrap_err();
            assert!(matches!(error, EncodeError::LengthChanged));
            assert_eq!(error.codec_class(), DecodeError::Malformed);
        }
    }

    #[test]
    fn suppressed_refusals_are_terminal_for_every_borrowed_destination() {
        let mut bytes = [0xff; 2];
        let mut hash = blake3::Hasher::new();
        for sink in [
            Sink::measure(2),
            Sink::slice(&mut bytes),
            Sink::commitment(&mut hash, 2),
        ] {
            let result = sink.emit::<OutputError>(|output| {
                output.write_all(b"a").unwrap();
                assert!(output.write_all(b"bc").is_err());
                assert!(output.write_all(b"d").is_err());
                assert!(output.flush().is_err());
                Ok(())
            });
            assert!(matches!(result, Err(OutputError::TooLarge)));
        }
        assert_eq!(bytes, [b'a', 0xff]);
        assert_eq!(hash.finalize(), blake3::hash(b"a"));
        let mut sink = Sink::measure(usize::MAX);
        sink.used = usize::MAX;
        assert!(sink.write_all(b"x").is_err());
        assert_eq!(sink.used, usize::MAX);
    }

    #[test]
    fn portable_read_checks_one_byte_beyond_the_limit() {
        type Failure = Box<dyn std::error::Error>;
        let read = BoundedOutput::read::<Failure>;
        assert_eq!(read(&b"{}"[..], 2).unwrap(), b"{}");
        let mut input = &b"{}trailing"[..];
        let error = BoundedOutput::read::<Failure>(&mut input, 2).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<OutputError>(),
            Some(OutputError::TooLarge)
        ));
        assert_eq!(input, b"railing");
        assert_eq!(read(&b""[..], u64::MAX).unwrap().capacity(), 0);
        let small = read(&b"{}"[..], u64::MAX).unwrap();
        assert_eq!(small, b"{}");
        assert!(small.capacity() < 1024);
        assert!(read(&b"x"[..], 0).is_err());
        let error = BoundedOutput::read::<Failure>(std::io::empty().chain(Broken), 1).unwrap_err();
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    #[test]
    fn allocation_refusal_survives_a_producer_replacing_the_error() {
        let result = BoundedOutput::collect::<OutputError>(10, |output| {
            output.write_all(b"12345678").unwrap();
            let error = output
                .append(b"9", |bytes, additional| {
                    assert_eq!(additional, 2);
                    bytes.try_reserve_exact(usize::MAX)
                })
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
            assert!(output.write_all(b"x").is_err());
            assert_eq!(output.written_mut(), b"12345678");
            Err(OutputError::TooLarge)
        });
        assert!(matches!(result, Err(OutputError::Allocation(_))));
    }

    #[test]
    fn suffix_is_reserved_with_the_prefix_and_cannot_change_width() {
        let mut frame = BoundedOutput::with_suffix(4, 1).unwrap();
        frame.write_all(b"abc").unwrap();
        let address = frame.written_mut().as_ptr();
        let bytes = frame.finish(b"\n").unwrap();
        assert_eq!(bytes.as_ptr(), address);
        assert_eq!(bytes, b"abc\n");
        assert!(
            BoundedOutput::with_suffix(4, 1)
                .unwrap()
                .finish(b"xx")
                .is_err()
        );
        assert_eq!(
            BoundedOutput::collect_with_suffix::<OutputError>(1, b"x", |_| Ok(())).unwrap(),
            b"x"
        );
    }

    #[test]
    fn a_refused_chunk_never_grows_or_reopens_the_output() {
        let result = BoundedOutput::collect::<OutputError>(3, |output| {
            output.write_all(b"a").unwrap();
            assert_eq!(output.0.destination.capacity(), 3);
            assert!(output.write_all(b"bcd").is_err());
            assert!(output.write_all(b"b").is_err());
            assert_eq!(output.written_mut(), b"a");
            Ok(())
        });
        assert!(matches!(result, Err(OutputError::TooLarge)));
    }
}
