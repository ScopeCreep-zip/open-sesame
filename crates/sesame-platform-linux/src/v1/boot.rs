//! The kernel's identity of the running boot: a random UUID made at boot,
//! read from `/proc/sys/kernel/random/boot_id` (`drivers/char/random.c`,
//! `proc_do_uuid`). Equal across reads within a boot, different after a
//! reboot; what ends every hold of an earlier boot.

use std::io::Read;

/// Where the kernel publishes the boot's identity.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// The canonical text form: 36 characters, then a newline.
const BOOT_ID_TEXT: usize = 36;

/// Bytes read at most: the text, its newline, and one more, so a longer
/// file is seen and refused.
const READ_BOUND: u64 = 38;

#[derive(Debug, thiserror::Error)]
pub enum BootIdError {
    #[error("reading {BOOT_ID_PATH}: {0}")]
    Read(#[source] std::io::Error),
    #[error("{BOOT_ID_PATH} is not one canonical UUID followed by a newline")]
    Malformed,
}

/// The running boot's identity, its 16 bytes.
///
/// # Errors
/// The file cannot be read, or does not hold one canonical UUID.
pub fn boot_id() -> Result<[u8; 16], BootIdError> {
    let mut text = Vec::with_capacity(BOOT_ID_TEXT + 1);
    std::fs::File::open(BOOT_ID_PATH)
        .and_then(|file| file.take(READ_BOUND).read_to_end(&mut text))
        .map_err(BootIdError::Read)?;
    parse(&text)
}

/// The 16 bytes of `8-4-4-4-12` lowercase or uppercase hexadecimal
/// followed by one newline; anything else is malformed.
fn parse(text: &[u8]) -> Result<[u8; 16], BootIdError> {
    let Some((&b'\n', canonical)) = text.split_last() else {
        return Err(BootIdError::Malformed);
    };
    if canonical.len() != BOOT_ID_TEXT {
        return Err(BootIdError::Malformed);
    }
    let mut digits = Vec::with_capacity(32);
    for (index, byte) in canonical.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return Err(BootIdError::Malformed);
            }
            continue;
        }
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return Err(BootIdError::Malformed),
        };
        digits.push(digit);
    }
    let mut bytes = [0_u8; 16];
    for (byte, pair) in bytes.iter_mut().zip(digits.chunks_exact(2)) {
        let [high, low] = pair else {
            return Err(BootIdError::Malformed);
        };
        *byte = (high << 4) | low;
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_running_boot_has_one_identity() {
        let first = boot_id().unwrap();
        assert_eq!(first, boot_id().unwrap());
        assert_ne!(first, [0; 16]);
    }

    #[test]
    fn a_canonical_uuid_and_its_newline_are_its_bytes() {
        let bytes = parse(b"0190a5d8-0000-7000-8000-00000000000F\n").unwrap();
        assert_eq!(bytes[..4], [0x01, 0x90, 0xa5, 0xd8]);
        assert_eq!(bytes[15], 0x0f);
    }

    #[test]
    fn anything_but_one_canonical_uuid_and_a_newline_is_malformed() {
        for text in [
            &b"0190a5d8-0000-7000-8000-000000000001"[..],
            b"0190a5d8-0000-7000-8000-000000000001\n\n",
            b"0190a5d8000007000800000000000000001\n",
            b"0190a5d8-0000-7000-8000-00000000000g\n",
            b"",
        ] {
            assert!(
                matches!(parse(text), Err(BootIdError::Malformed)),
                "{text:?}"
            );
        }
    }
}
