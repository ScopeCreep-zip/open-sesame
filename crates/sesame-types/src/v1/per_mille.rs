use serde::{Deserialize, Serialize};

/// A unit interval represented as an integer number of thousandths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct PerMille(u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("measurement is outside the unit interval")]
pub struct InvalidPerMille;

impl PerMille {
    const SCALE: u16 = 1000;

    /// Round a fraction to the nearest thousandth, rounding ties upward.
    ///
    /// # Errors
    /// Refuses nonfinite values and fractions outside `0..=1` before rounding.
    pub fn from_fraction(fraction: f64) -> Result<Self, InvalidPerMille> {
        if !(0.0..=1.0).contains(&fraction) {
            return Err(InvalidPerMille);
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "the rounded value is an integer in 0..=SCALE"
        )]
        let units = (fraction * f64::from(Self::SCALE)).round() as u16;
        Ok(Self(units))
    }
}

impl From<PerMille> for f64 {
    fn from(value: PerMille) -> Self {
        Self::from(value.0) / Self::from(PerMille::SCALE)
    }
}

impl TryFrom<u16> for PerMille {
    type Error = InvalidPerMille;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        (value <= Self::SCALE)
            .then_some(Self(value))
            .ok_or(InvalidPerMille)
    }
}

impl From<PerMille> for u16 {
    fn from(value: PerMille) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{BorrowedEvent, archive, exact};

    #[test]
    fn fractions_are_checked_before_rounding_to_thousandths() {
        for (fraction, expected) in [(0.0, 0), (0.0005, 1), (0.1234, 123), (1.0, 1000)] {
            let value = PerMille::from_fraction(fraction).unwrap();
            assert_eq!(u16::from(value), expected);
            assert!((f64::from(value) - fraction).abs() <= 0.0005);
        }
        for invalid in [-0.0001, 1.0001, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(PerMille::from_fraction(invalid), Err(InvalidPerMille));
        }
    }

    #[test]
    fn construction_and_both_readers_share_the_closed_interval() {
        for (value, binary) in [
            (0, &b"\x00"[..]),
            (1, b"\x01"),
            (999, b"\xe7\x07"),
            (1000, b"\xe8\x07"),
            (1001, b"\xe9\x07"),
            (u16::MAX, b"\xff\xff\x03"),
        ] {
            let measurement = PerMille::try_from(value);
            assert_eq!(
                measurement.map(u16::from).ok(),
                (value <= 1000).then_some(value)
            );
            assert_eq!(
                archive::decode::<PerMille>(value.to_string().as_bytes()).ok(),
                measurement.ok()
            );
            assert_eq!(exact::decode::<PerMille>(binary).ok(), measurement.ok());
            let event = [&b"\x2d\x01\x01\x00\x01\x00"[..], binary].concat();
            assert_eq!(
                exact::decode::<BorrowedEvent<'_>>(&event).is_ok(),
                measurement.is_ok()
            );
        }
    }
}
