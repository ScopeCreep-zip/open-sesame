//! Durations in signed fields must have a unique seconds/nanoseconds split.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::time::Duration;

/// Wire keys: 0 `secs`, 1 `nanos` (strictly less than one second).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Parts {
    secs: u64,
    nanos: u32,
}

pub(crate) fn serialize<S: Serializer>(value: &Duration, out: S) -> Result<S::Ok, S::Error> {
    Parts {
        secs: value.as_secs(),
        nanos: value.subsec_nanos(),
    }
    .serialize(out)
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<Duration, D::Error> {
    let Parts { secs, nanos } = Parts::deserialize(input)?;
    if nanos >= 1_000_000_000 {
        return Err(serde::de::Error::custom(
            "duration nanoseconds exceed one second's remainder",
        ));
    }
    Ok(Duration::new(secs, nanos))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{archive, exact};

    #[derive(Serialize, Deserialize)]
    struct Measurement(#[serde(with = "super")] Duration);

    #[test]
    fn the_last_nanosecond_is_admitted_without_normalizing_overflow() {
        let literal = br#"{"secs":18446744073709551615,"nanos":999999999}"#;
        assert_eq!(
            archive::decode::<Measurement>(literal).unwrap().0,
            Duration::MAX
        );
        assert_eq!(
            serde_json::to_vec(&Measurement(Duration::MAX)).unwrap(),
            literal.as_slice()
        );
        assert_eq!(
            exact::decode::<Measurement>(&[0, 255, 147, 235, 220, 3])
                .unwrap()
                .0,
            Duration::new(0, 999_999_999)
        );
        for invalid in [
            br#"{"secs":0,"nanos":1000000000}"#.as_slice(),
            br#"{"secs":18446744073709551615,"nanos":1000000000}"#,
            br#"{"secs":1,"nanos":0,"extra":0}"#,
            br#"{"secs":1,"nanos":0,"nanos":0}"#,
        ] {
            assert!(archive::decode::<Measurement>(invalid).is_err());
        }
    }
}
