//! Bounded LF-delimited lines of an external producer: the system journal's
//! JSON export. No record of this product is framed this way; its logs use
//! [`log_frame`](super::log_frame), whose cursor reads these lines too.

use super::log_frame::{Cursor, Failure, Invalid, Pending, Step, end_position};

/// A complete, nonempty line. The limit includes the delimiter.
pub struct Line(Vec<u8>);

impl std::fmt::Debug for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Line")
            .field("length", &self.0.len())
            .finish()
    }
}

impl Line {
    /// Admit exactly one line, including its LF.
    /// # Errors
    /// Refuses missing or embedded delimiters, empty lines and excess bytes.
    pub fn parse(bytes: Vec<u8>, limit: u64) -> Result<Self, Invalid> {
        let Some((b'\n', text)) = bytes.split_last() else {
            return Err(Invalid);
        };
        if text.is_empty() || text.contains(&b'\n') || end_position(0, bytes.len(), limit).is_none()
        {
            return Err(Invalid);
        }
        Ok(Self(bytes))
    }

    /// The line without its delimiter.
    #[must_use]
    pub fn text(&self) -> &[u8] {
        &self.0[..self.0.len() - 1]
    }
}

/// One line under construction.
pub struct PendingLine {
    stopped: bool,
    bytes: Vec<u8>,
    limit: u64,
    end: u64,
    bound: u64,
}

impl Pending for PendingLine {
    type Record = Line;

    fn new(limit: u64, position: u64, bound: u64) -> Self {
        Self {
            stopped: false,
            bytes: Vec::new(),
            limit,
            end: position,
            bound,
        }
    }

    fn feed(&mut self, input: &mut &[u8]) -> Result<Option<Step<Line>>, Failure> {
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
        self.bytes.try_reserve(count)?;
        self.bytes.extend_from_slice(&chunk[..count]);
        *input = &(*input)[count..];
        if self.bytes.last() == Some(&b'\n') {
            let line = Line::parse(std::mem::take(&mut self.bytes), self.limit)?;
            return Ok(Some(Step::Complete(line)));
        }
        if self.bytes.len() == limit {
            return Err(Invalid.into());
        }
        self.stopped = false;
        Ok(None)
    }

    fn end(&self) -> u64 {
        self.end
    }
}

/// The cursor over lines.
pub type Lines<R> = Cursor<R, PendingLine>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn partial_reads_stop_exactly_at_each_delimiter() {
        let mut line = PendingLine::new(4, 7, 11);
        let mut start = b"ab".as_slice();
        assert!(line.feed(&mut start).unwrap().is_none());
        assert_eq!(start, b"");
        let mut rest = b"c\nnext\n".as_slice();
        let Some(Step::Complete(record)) = line.feed(&mut rest).unwrap() else {
            panic!("missing complete line");
        };
        assert_eq!(record.text(), b"abc");
        assert_eq!(rest, b"next\n");
        assert_eq!(line.end(), 11);
        assert!(line.feed(&mut rest).is_err());
        assert_eq!(rest, b"next\n");
        let mut refused = PendingLine::new(3, 0, 10);
        assert!(refused.feed(&mut rest).is_err());
        assert!(refused.feed(&mut rest).is_err());
        assert_eq!(rest, b"t\n");
    }

    #[test]
    fn split_lines_keep_offsets_and_original_bytes() {
        for capacity in 1..=8 {
            let mut log = Lines::new(io::BufReader::with_capacity(capacity, &b"x \ny\nzz"[..]), 7);
            for (expected, end) in [("x ", 3), ("y", 5)] {
                let Step::Complete(line) = log.read(3).unwrap() else {
                    panic!("missing line")
                };
                assert_eq!(line.text(), expected.as_bytes());
                assert_eq!(log.position(), end);
            }
            assert!(matches!(log.read(3), Ok(Step::Incomplete(bytes)) if bytes == b"zz"));
            assert_eq!(log.position(), 5);
        }
        assert!(matches!(Lines::new(&b""[..], 0).read(3), Ok(Step::End)));
    }

    #[test]
    fn invalid_lines_never_advance_the_prefix() {
        for (input, limit, bound) in [("\n", 3, 3), ("abc", 3, 3), ("ab\n", 3, 2), ("x", 0, 3)] {
            let mut log = Lines::new(input.as_bytes(), bound);
            assert!(matches!(log.read(limit), Err(Failure::Invalid(_))));
            assert_eq!(log.position(), 0);
        }
        for input in ["a\nb\n", "a", "\n", "abc\n"] {
            assert!(Line::parse(input.as_bytes().to_vec(), 3).is_err());
        }
        let mut log = Lines::new(&b"\nx\n"[..], 3);
        assert!(log.read(2).is_err());
        assert!(log.read(2).is_err());
        assert_eq!(log.position(), 0);
    }
}
