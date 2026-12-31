//! A duration in a signed or stored record: whole seconds and the nanoseconds
//! past them, with exactly one split for each length of time.

use dcbor::deranged::RangedU32;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable, CBORTryClone};
use std::time::{Duration, SystemTime};

/// The nanoseconds past a whole second: always less than one second, so a
/// second is never carried in them.
type Nanos = RangedU32<0, 999_999_999>;

/// A length of time as a record carries it. Wire keys: 0 `secs`, 1 `nanos`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
pub struct Span {
    #[cbor(n = 0)]
    secs: u64,
    #[cbor(n = 1)]
    nanos: Nanos,
}

impl Span {
    /// No time.
    pub const ZERO: Self = Self {
        secs: 0,
        nanos: match Nanos::new(0) {
            Some(nanos) => nanos,
            None => panic!("zero is less than a second"),
        },
    };

    /// The length of time, as the standard library holds it.
    #[must_use]
    pub fn get(self) -> Duration {
        Duration::new(self.secs, self.nanos.get())
    }
}

impl From<Duration> for Span {
    fn from(duration: Duration) -> Self {
        Self {
            secs: duration.as_secs(),
            nanos: Nanos::new(duration.subsec_nanos())
                .expect("a duration's nanoseconds are less than a second"),
        }
    }
}

impl From<Span> for Duration {
    fn from(span: Span) -> Self {
        span.get()
    }
}

/// A wall-clock time at or after the Unix epoch, as a record carries it: the
/// time since the epoch, to the nanosecond, on the wire as that [`Span`].
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    CBORBoundedEncodable,
    CBORBoundedDecodable,
    CBORTryClone,
)]
pub struct WallTime(Span);

/// A time before the Unix epoch, which no record carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a recorded time is not before the Unix epoch")]
pub struct BeforeEpoch;

impl WallTime {
    /// The Unix epoch itself.
    pub const EPOCH: Self = Self(Span::ZERO);

    /// The time as the system's clock holds it; `None` for one past what
    /// that clock can represent, which a peer can state and no clock reads.
    #[must_use]
    pub fn get(self) -> Option<SystemTime> {
        SystemTime::UNIX_EPOCH.checked_add(self.0.get())
    }

    /// The time since the Unix epoch.
    #[must_use]
    pub fn since_epoch(self) -> Duration {
        self.0.get()
    }
}

impl TryFrom<SystemTime> for WallTime {
    type Error = BeforeEpoch;

    fn try_from(time: SystemTime) -> Result<Self, Self::Error> {
        time.duration_since(SystemTime::UNIX_EPOCH)
            .map(|since| Self(since.into()))
            .map_err(|_| BeforeEpoch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::exact::test_seams::{refuses, vector};

    #[test]
    fn a_duration_has_one_split_and_never_carries_a_second() {
        vector(&Span::from(Duration::ZERO), &[0xa2, 0x00, 0x00, 0x01, 0x00]);
        vector(
            &Span::from(Duration::from_secs(1)),
            &[0xa2, 0x00, 0x01, 0x01, 0x00],
        );
        vector(
            &Span::from(Duration::MAX),
            &[
                0xa2, 0x00, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x1a, 0x3b,
                0x9a, 0xc9, 0xff,
            ],
        );
        assert_eq!(Span::from(Duration::MAX).get(), Duration::MAX);
        // One second carried in the nanoseconds, a missing part, an unknown
        // key and the positional pair.
        refuses::<Span>(&[0xa2, 0x00, 0x00, 0x01, 0x1a, 0x3b, 0x9a, 0xca, 0x00]);
        refuses::<Span>(&[0xa1, 0x00, 0x01]);
        refuses::<Span>(&[0xa3, 0x00, 0x01, 0x01, 0x00, 0x02, 0x00]);
        refuses::<Span>(&[0x82, 0x01, 0x00]);
    }

    #[test]
    fn a_recorded_time_is_the_span_since_the_epoch_and_never_before_it() {
        let epoch = SystemTime::UNIX_EPOCH;
        vector(&WallTime::EPOCH, &[0xa2, 0x00, 0x00, 0x01, 0x00]);
        assert_eq!(WallTime::try_from(epoch), Ok(WallTime::EPOCH));
        // One second and one nanosecond after it.
        let later = epoch + Duration::new(1, 1);
        let time = WallTime::try_from(later).unwrap();
        vector(&time, &[0xa2, 0x00, 0x01, 0x01, 0x01]);
        assert_eq!(time.get(), Some(later));
        assert_eq!(time.since_epoch(), Duration::new(1, 1));
        assert!(WallTime::EPOCH < time);
        assert_eq!(
            WallTime::try_from(epoch - Duration::from_nanos(1)),
            Err(BeforeEpoch)
        );
        // A time no clock holds is stated, and read as none.
        let mut scope =
            dcbor::bounded::governance::Governor::new(dcbor::bounded::Ceilings::UNLIMITED)
                .serialization(dcbor::bounded::Ceilings::UNLIMITED);
        let far = [
            0xa2, 0x00, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00,
        ];
        assert_eq!(scope.decode::<WallTime>(&far).unwrap().value().get(), None);
    }
}
