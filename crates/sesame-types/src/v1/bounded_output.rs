//! Byte admission for streams whose length is not known until they end.

use std::collections::TryReserveError;
use std::io::{self, Read, Write};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    #[error("output exceeds its byte limit")]
    TooLarge,
    #[error("output allocation failed")]
    Allocation(#[from] TryReserveError),
}

impl OutputError {
    fn kind(&self) -> io::ErrorKind {
        match self {
            Self::TooLarge => io::ErrorKind::WriteZero,
            Self::Allocation(_) => io::ErrorKind::OutOfMemory,
        }
    }
}

/// A destination of at most `limit` bytes. Its first refusal is final: no
/// later chunk is stored, however small, and nothing stored is published.
struct Sink<D> {
    destination: D,
    used: usize,
    limit: usize,
    refusal: Option<OutputError>,
}

impl<D> Sink<D> {
    fn bounded(destination: D, limit: usize) -> Self {
        Self {
            destination,
            used: 0,
            limit,
            refusal: None,
        }
    }

    fn complete(self) -> Result<D, OutputError> {
        match self.refusal {
            Some(error) => Err(error),
            None => Ok(self.destination),
        }
    }

    /// `store` is given the bytes the limit still admits, the chunk's among
    /// them.
    fn append(
        &mut self,
        chunk: &[u8],
        store: impl FnOnce(&mut D, usize) -> Result<(), OutputError>,
    ) -> io::Result<usize> {
        self.flush_result()?;
        let remaining = self.limit - self.used;
        let result = if chunk.len() <= remaining {
            store(&mut self.destination, remaining)
        } else {
            Err(OutputError::TooLarge)
        };
        match result {
            Ok(()) => {
                self.used += chunk.len();
                Ok(chunk.len())
            }
            Err(error) => {
                let kind = error.kind();
                self.refusal = Some(error);
                Err(kind.into())
            }
        }
    }

    fn flush_result(&self) -> io::Result<()> {
        self.refusal
            .as_ref()
            .map_or(Ok(()), |error| Err(error.kind().into()))
    }
}

// Admission has already proved that the chunk fits. Only the least growth and
// the custody of the old buffer vary.
fn growth(bytes: &[u8], chunk: usize, remaining: usize, minimum: usize) -> usize {
    chunk.max(bytes.len()).max(minimum).min(remaining)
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
            .complete()
            .map(Into::into)
            .map_err(|error| error.kind().into())
    }

    fn append(
        &mut self,
        chunk: &[u8],
        reserve: impl FnOnce(&mut Vec<u8>, usize) -> Result<(), TryReserveError>,
    ) -> io::Result<usize> {
        let result = self.0.append(chunk, |bytes, remaining| {
            if chunk.len() > bytes.capacity() - bytes.len() {
                let capacity = bytes.len() + growth(bytes, chunk.len(), remaining, 256);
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
        self.0.complete()
    }

    /// Grow on receipt, probing one byte past the inclusive limit.
    ///
    /// # Errors
    /// The input failed, exceeded the limit or could not fit in memory. A
    /// refused reservation is reported before the I/O error it caused.
    pub fn read<E: From<OutputError> + From<io::Error>>(
        mut input: impl Read,
        limit: u64,
    ) -> Result<Vec<u8>, E> {
        let bound = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut output = Self(Sink::bounded(Vec::new(), bound));
        let copied = io::copy(&mut input.by_ref().take(limit), &mut output);
        let bytes = output.into_bytes()?;
        copied?;
        if io::copy(&mut input.take(1), &mut io::sink())? != 0 {
            return Err(OutputError::TooLarge.into());
        }
        Ok(bytes)
    }

    fn append(
        &mut self,
        chunk: &[u8],
        reserve: impl FnOnce(&mut Vec<u8>, usize) -> Result<(), TryReserveError>,
    ) -> io::Result<usize> {
        self.0.append(chunk, |bytes, remaining| {
            if chunk.len() > bytes.capacity() - bytes.len() {
                let additional = growth(bytes, chunk.len(), remaining, 8);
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
    use super::super::exact::driver::{Contract, Governance};
    use super::*;

    struct Listing<const N: usize>;
    impl<const N: usize> Contract for Listing<N> {
        const BYTES: usize = N;
    }

    fn output<const N: usize>() -> BoundedOutput {
        BoundedOutput::stream(&Governance::start().scope::<Listing<N>>())
    }

    #[test]
    fn a_stream_preserves_the_first_refusal_across_chunks() {
        let mut stream = output::<3>();
        stream.write_all(b"ab").unwrap();
        stream.write_all(b"c").unwrap();
        assert_eq!(stream.into_bytes().unwrap(), b"abc");
        let mut stream = output::<3>();
        stream.write_all(b"ab").unwrap();
        assert!(stream.write_all(b"cd").is_err());
        assert!(stream.write_all(b"x").is_err());
        assert!(stream.flush().is_err());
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
    fn an_allocation_refusal_is_the_one_reported() {
        let mut stream = output::<10>();
        stream.write_all(b"12345678").unwrap();
        let error = stream
            .append(b"9", |bytes, additional| {
                assert_eq!(additional, 2);
                bytes.try_reserve_exact(usize::MAX)
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        assert!(stream.write_all(b"x").is_err());
        assert_eq!(stream.0.destination, b"12345678");
        assert!(matches!(
            stream.into_bytes(),
            Err(OutputError::Allocation(_))
        ));
    }

    #[test]
    fn a_refused_chunk_never_grows_or_reopens_the_output() {
        let mut stream = output::<3>();
        stream.write_all(b"a").unwrap();
        assert_eq!(stream.0.destination.capacity(), 3);
        assert!(stream.write_all(b"bcd").is_err());
        assert!(stream.write_all(b"b").is_err());
        assert_eq!(stream.0.destination, b"a");
        assert_eq!(stream.0.destination.capacity(), 3);
        assert!(matches!(stream.into_bytes(), Err(OutputError::TooLarge)));
    }
}
