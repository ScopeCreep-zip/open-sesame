//! The system journal's native protocol, sending: one entry of named
//! fields as one datagram to journald's socket
//! (systemd-journald.service(8), `sd_journal_sendv(3)`).
//!
//! journald files the entry with the fields it sets itself from the
//! sender's kernel credentials (`_UID`, `_PID`, `_SYSTEMD_USER_UNIT`), which
//! a sender cannot set: it drops a field whose name begins with an
//! underscore (`journald-native.c`, `journal_field_valid` without protected
//! names). It does not answer: an entry it drops, by its rate limit or
//! because it is not running, is not reported to the sender.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::path::Path;

/// The longest field name journald takes.
const FIELD_NAME_MAX: usize = 64;

/// Whether `name` is a field name a client may send: upper-case letters,
/// digits and underscores, beginning with a letter, 64 bytes at most.
#[must_use]
pub fn is_field_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_uppercase())
        && name.len() <= FIELD_NAME_MAX
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// `fields` as one entry of the native protocol: `NAME=value` and a
/// newline for a value without one, and for a value that holds one the
/// name, a newline, the value's length as 64 little-endian bits, the value
/// and a newline.
///
/// # Errors
///
/// `InvalidInput` naming the first field name a client may not send.
pub fn encode(fields: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    let mut entry = Vec::new();
    for (name, value) in fields {
        if !is_field_name(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("'{name}' is not a journal field name a client sends"),
            ));
        }
        entry.extend_from_slice(name.as_bytes());
        if value.contains(&b'\n') {
            let length = u64::try_from(value.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "a field value exceeds 64 bits")
            })?;
            entry.push(b'\n');
            entry.extend_from_slice(&length.to_le_bytes());
        } else {
            entry.push(b'=');
        }
        entry.extend_from_slice(value);
        entry.push(b'\n');
    }
    Ok(entry)
}

/// A datagram socket connected to a journal's native socket. It is
/// connected once and each entry is one `write`: a process that confines
/// itself connects before or under a grant of the socket's path and needs
/// no call beyond `write` afterwards. The journal's socket is its service
/// manager's, so the connection outlives a restart of the journal.
#[derive(Debug)]
pub struct Sender {
    socket: OwnedFd,
}

impl Sender {
    /// Connect to the journal at `socket`.
    ///
    /// # Errors
    ///
    /// No journal listens there, or the socket may not be connected to.
    pub fn connect(socket: &Path) -> io::Result<Self> {
        let datagram = UnixDatagram::unbound()?;
        datagram.connect(socket)?;
        Ok(Self {
            socket: datagram.into(),
        })
    }

    /// Send `fields` as one entry.
    ///
    /// # Errors
    ///
    /// The [`encode`] error, or the socket's: the journal is gone, or the
    /// entry is larger than a datagram.
    pub fn send(&self, fields: &[(&str, &[u8])]) -> io::Result<()> {
        let entry = encode(fields)?;
        let sent = rustix::io::write(&self.socket, &entry)?;
        if sent == entry.len() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!(
                    "the journal took {sent} of the entry's {} bytes",
                    entry.len()
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_sends_upper_case_names_that_begin_with_a_letter() {
        for name in ["MESSAGE", "SESAME_AUDIT_LOG", "A1"] {
            assert!(is_field_name(name), "{name}");
        }
        let long = "A".repeat(65);
        for name in ["", "_UID", "1A", "message", "A-B", "A=B", long.as_str()] {
            assert!(!is_field_name(name), "{name}");
        }
    }

    #[test]
    fn a_value_with_a_newline_is_sent_with_its_length() {
        let entry = encode(&[("MESSAGE", b"one"), ("DETAIL", b"a\nb")]).unwrap();
        let mut expected = b"MESSAGE=one\nDETAIL\n".to_vec();
        expected.extend_from_slice(&3_u64.to_le_bytes());
        expected.extend_from_slice(b"a\nb\n");
        assert_eq!(entry, expected);
        assert_eq!(
            encode(&[("_UID", b"0")]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn an_entry_reaches_the_socket_as_one_datagram() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("socket");
        assert!(Sender::connect(&path).is_err());
        let journal = UnixDatagram::bind(&path).unwrap();
        let sender = Sender::connect(&path).unwrap();
        sender.send(&[("MESSAGE", b"witnessed")]).unwrap();
        let mut received = [0_u8; 64];
        let length = journal.recv(&mut received).unwrap();
        assert_eq!(&received[..length], b"MESSAGE=witnessed\n");
        drop(journal);
        assert!(sender.send(&[("MESSAGE", b"lost")]).is_err());
    }
}
