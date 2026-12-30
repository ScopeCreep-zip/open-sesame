use dcbor::deranged::RangedU16;
use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};

/// A unit interval represented as an integer number of thousandths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct PerMille(RangedU16<0, 1000>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("measurement is outside the unit interval")]
pub struct InvalidPerMille;

impl PerMille {
    const SCALE: u16 = RangedU16::<0, 1000>::MAX.get();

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
        Self::try_from(units)
    }
}

impl From<PerMille> for f64 {
    fn from(value: PerMille) -> Self {
        Self::from(u16::from(value)) / Self::from(PerMille::SCALE)
    }
}

impl TryFrom<u16> for PerMille {
    type Error = InvalidPerMille;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        RangedU16::new(value).map(Self).ok_or(InvalidPerMille)
    }
}

impl From<PerMille> for u16 {
    fn from(value: PerMille) -> Self {
        value.0.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcbor::bounded::{Ceilings, governance::Governor};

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
    fn construction_decoding_and_inspection_share_the_closed_interval() {
        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        for (value, wire) in [
            (0, &b"\x00"[..]),
            (1, b"\x01"),
            (999, b"\x19\x03\xe7"),
            (1000, b"\x19\x03\xe8"),
            (1001, b"\x19\x03\xe9"),
            (u16::MAX, b"\x19\xff\xff"),
        ] {
            let measurement = PerMille::try_from(value);
            assert_eq!(
                measurement.map(u16::from).ok(),
                (value <= 1000).then_some(value)
            );
            assert_eq!(scope.inspect::<PerMille>(wire).is_ok(), measurement.is_ok());
            let decoded = scope.decode::<PerMille>(wire);
            assert_eq!(
                decoded.as_ref().ok().map(|decoded| *decoded.value()),
                measurement.ok()
            );
            if let Ok(measurement) = measurement {
                assert_eq!(scope.encode(&measurement).unwrap().as_ref(), wire);
            }
        }
        // Not the shortest form, a negative, a float and a text.
        for invalid in [&b"\x18\x01"[..], b"\x20", b"\xf9\x38\x00", b"\x611"] {
            assert!(scope.decode::<PerMille>(invalid).is_err());
        }
    }
}
