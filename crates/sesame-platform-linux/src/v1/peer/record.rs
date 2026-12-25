//! One authenticated `SOCK_SEQPACKET` record per protocol message.
//!
//! Seqpacket send delegates to the datagram path and queues one complete
//! skb per send; seqpacket receive consumes exactly one skb and reports
//! `MSG_TRUNC` when the buffer is shorter than the record
//! (`net/unix/af_unix.c` `unix_seqpacket_sendmsg`,
//! `unix_seqpacket_recvmsg`, `__unix_dgram_recvmsg`). Its ancillary data
//! describes that record's sender. The listener's `SO_PASSPIDFD` makes
//! the kernel attach the sender's pidfd to every record
//! (`unix_maybe_add_creds`, `scm_pidfd_recv`).
//!
//! Order per record, enforced by construction:
//!
//! ```text
//! recvmsg(MSG_CMSG_CLOEXEC)            sys::recv_record → ReceivedRecord
//! → adopt every enumerable descriptor  ReceivedControl::adopt
//! → reject MSG_CTRUNC / MSG_TRUNC      (adopted descriptors close on drop)
//! → orderly EOF, or exactly one SCM_PIDFD of CMSG_LEN(sizeof(int))
//! → the descriptor lives on pidfs (fstatfs == PID_FS_MAGIC)
//! → its pidfs inode equals the connector's
//! → close the pidfd
//! → AuthenticatedRecord borrowing exactly the received bytes
//! ```

use std::io;
use std::os::fd::{AsFd, BorrowedFd};

use super::PeerError;
use super::control::ControlError;
use super::credentials::{PeerIdentity, pidfs_inode};
use super::sys::{self, ReceivedRecord};

/// One complete record proven to have been written by the admitted
/// connector. Borrowed from the receive buffer; only [`receive`] can
/// construct one, so holding it proves the bytes passed every check.
#[derive(PartialEq, Eq)]
pub struct AuthenticatedRecord<'buffer> {
    bytes: &'buffer [u8],
}

impl std::fmt::Debug for AuthenticatedRecord<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[REDACTED; {} bytes]", self.bytes.len())
    }
}

impl<'buffer> AuthenticatedRecord<'buffer> {
    /// The record's bytes, exactly as sent.
    #[must_use]
    pub const fn as_bytes(&self) -> &'buffer [u8] {
        self.bytes
    }
}

/// Outcome of receiving one record.
#[derive(Debug, PartialEq, Eq)]
pub enum Received<'buffer> {
    /// A complete record written by the connector.
    Record(AuthenticatedRecord<'buffer>),
    /// Orderly peer shutdown.
    Closed,
    /// No record arrived within the socket's receive timeout
    /// (`SO_RCVTIMEO`, socket(7): a receive that transfers nothing by then
    /// fails with `EAGAIN`). The connector sent nothing for that long. A
    /// socket with no receive timeout never yields this.
    Idle,
}

/// Why a record was rejected. The connection must be closed without
/// dispatching anything from it.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("record exceeds the {0}-byte receive buffer")]
    Truncated(usize),
    #[error("ancillary data was truncated")]
    ControlTruncated,
    #[error("empty record")]
    Empty,
    #[error(transparent)]
    Control(#[from] ControlError),
    #[error("record sender is not the connecting process")]
    ProcessMismatch,
    #[error("SCM_PIDFD descriptor is not on pidfs")]
    NotPidfs,
    #[error(transparent)]
    Peer(#[from] PeerError),
    #[error("send wrote {actual} of {expected} bytes")]
    ShortSend { actual: usize, expected: usize },
    #[error("record send failed")]
    Send(#[source] io::Error),
}

/// Receive one record into `buffer` and prove it was written by the
/// process retained by the verified admission.
///
/// `buffer` must be sized to the protocol maximum; a larger record is
/// rejected as truncated.
///
/// A receive timeout that passes with no record is [`Received::Idle`], an
/// outcome and no rejection: nothing was received to reject.
///
/// # Errors
///
/// Any other receive failure, truncation, ancillary deviation, or
/// continuity mismatch. Every received descriptor visible in the returned
/// control data is closed on every path.
pub fn receive<'buffer>(
    socket: BorrowedFd<'_>,
    buffer: &'buffer mut [u8],
    connector: &PeerIdentity,
) -> Result<Received<'buffer>, RecordError> {
    let received = match sys::recv_record(socket, buffer) {
        Ok(received) => received,
        Err(PeerError::Io { source, .. }) if source.kind() == io::ErrorKind::WouldBlock => {
            return Ok(Received::Idle);
        }
        Err(error) => return Err(error.into()),
    };
    match authenticate(received, buffer.len(), connector.pidfs_inode())? {
        Decision::Closed => Ok(Received::Closed),
        Decision::Record(len) => {
            let bytes: &'buffer [u8] = buffer;
            bytes
                .get(..len)
                .map(|bytes| Received::Record(AuthenticatedRecord { bytes }))
                .ok_or(RecordError::Truncated(len))
        }
    }
}

/// Verdict on one received record, before its bytes are exposed.
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Record(usize),
    Closed,
}

/// Decide on one received record. Separate from the syscall so every
/// branch is forced with injected kernel results.
fn authenticate(
    received: ReceivedRecord,
    capacity: usize,
    connector_pidfs_inode: u64,
) -> Result<Decision, RecordError> {
    let ReceivedRecord {
        data_len,
        flags,
        control,
    } = received;
    // Adopt before any decision: an early return drops `messages` and
    // closes every descriptor the kernel installed.
    let messages = control.adopt();

    if flags & libc::MSG_CTRUNC != 0 {
        return Err(RecordError::ControlTruncated);
    }
    if flags & libc::MSG_TRUNC != 0 {
        return Err(RecordError::Truncated(capacity));
    }
    if data_len == 0 {
        // Orderly EOF carries no ancillary data. A zero-length record
        // with a pidfd is a protocol violation, rejected after the
        // pidfd is checked and closed.
        match messages.into_single_pidfd() {
            Err(ControlError::MessageCount { actual: 0 }) => return Ok(Decision::Closed),
            Err(error) => return Err(RecordError::Control(error)),
            Ok(pidfd) => {
                drop(pidfd);
                return Err(RecordError::Empty);
            }
        }
    }

    let pidfd = messages.into_single_pidfd()?;
    let inode = match pidfs_inode(pidfd.as_fd()) {
        Ok(inode) => inode,
        Err(PeerError::NotPidfs { .. }) => return Err(RecordError::NotPidfs),
        Err(error) => return Err(RecordError::Peer(error)),
    };
    drop(pidfd);
    if inode != connector_pidfs_inode {
        return Err(RecordError::ProcessMismatch);
    }
    Ok(Decision::Record(data_len))
}

/// Send `record` as one seqpacket record, requiring the whole record to
/// be accepted.
///
/// # Errors
///
/// Send failure or a short send.
pub fn send(socket: BorrowedFd<'_>, record: &[u8]) -> Result<(), RecordError> {
    let sent = sys::send_once(socket, record).map_err(RecordError::Send)?;
    whole(sent, record.len())
}

/// Send `record` as one seqpacket record carrying `descriptor` in one
/// `SCM_RIGHTS` message, requiring the whole record to be accepted. The
/// kernel installs a duplicate of `descriptor` in the receiver, so the
/// receiver holds the open file and this process keeps its own.
///
/// # Errors
///
/// Send failure (a receiver whose `SO_PASSRIGHTS` is 0 is `EPERM`) or a
/// short send.
pub fn send_with_descriptor(
    socket: BorrowedFd<'_>,
    record: &[u8],
    descriptor: BorrowedFd<'_>,
) -> Result<(), RecordError> {
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = rustix::net::SendAncillaryBuffer::new(&mut space);
    let descriptors = [descriptor];
    if !ancillary.push(rustix::net::SendAncillaryMessage::ScmRights(&descriptors)) {
        return Err(RecordError::Send(io::Error::other(
            "the descriptor does not fit its control buffer",
        )));
    }
    let sent = loop {
        match rustix::net::sendmsg(
            socket,
            &[io::IoSlice::new(record)],
            &mut ancillary,
            rustix::net::SendFlags::NOSIGNAL,
        ) {
            Ok(sent) => break sent,
            Err(rustix::io::Errno::INTR) => {}
            Err(errno) => return Err(RecordError::Send(errno.into())),
        }
    };
    whole(sent, record.len())
}

const fn whole(sent: usize, expected: usize) -> Result<(), RecordError> {
    if sent == expected {
        Ok(())
    } else {
        Err(RecordError::ShortSend {
            actual: sent,
            expected,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{IntoRawFd, OwnedFd};

    use super::*;
    use crate::v1::peer::abi;
    use crate::v1::peer::control::tests::{is_open, leaked_fd, message, watched};
    use crate::v1::peer::credentials;
    use crate::v1::peer::sys::ReceivedControl;
    use crate::v1::test_support::read_after_last_close;

    fn seqpacket_pair() -> (OwnedFd, OwnedFd) {
        let (server, client) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        crate::v1::peer::listener::hold_options(server.as_fd()).unwrap();
        (server, client)
    }

    fn injected(data_len: usize, flags: libc::c_int, control: &[u8]) -> ReceivedRecord {
        ReceivedRecord {
            data_len,
            flags,
            control: ReceivedControl::for_test(control),
        }
    }

    /// The admitted-connector key for this process, as the accept path
    /// computes it. The peer end must stay open only while capturing.
    fn this_process_key() -> u64 {
        let (server, peer_guard) = seqpacket_pair();
        let key = credentials::capture(server.as_fd()).unwrap().pidfs_inode();
        drop(peer_guard);
        key
    }

    /// A pidfd for `pid`, ownership handed over as a raw descriptor,
    /// watched so a test can say whether it was closed.
    fn raw_pidfd(pid: rustix::process::Pid) -> libc::c_int {
        watched(
            rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
                .unwrap()
                .into_raw_fd(),
        )
    }

    /// A pidfd for this process and the matching connector key.
    fn own_pidfd() -> (libc::c_int, u64) {
        let key = this_process_key();
        (raw_pidfd(rustix::process::getpid()), key)
    }

    // ------------------------------------------------------------------
    // Live kernel
    // ------------------------------------------------------------------

    #[test]
    fn record_from_connector_is_accepted() {
        let (server, client) = seqpacket_pair();
        let connector = credentials::capture(server.as_fd()).unwrap();
        send(client.as_fd(), b"{\"request\":1}").unwrap();
        let mut buffer = [0_u8; 64];
        let Received::Record(record) = receive(server.as_fd(), &mut buffer, &connector).unwrap()
        else {
            panic!("expected a record");
        };
        assert_eq!(record.as_bytes(), b"{\"request\":1}");
        assert_eq!(format!("{record:?}"), "[REDACTED; 13 bytes]");
    }

    fn record_bytes(received: Received<'_>) -> Vec<u8> {
        match received {
            Received::Record(record) => record.as_bytes().to_vec(),
            Received::Closed | Received::Idle => panic!("expected a record"),
        }
    }

    /// A connector that sends nothing within the socket's receive timeout
    /// is idle, which is an outcome and no rejected record. A record sent
    /// afterwards is received.
    #[test]
    fn a_connector_that_sends_nothing_within_the_timeout_is_idle() {
        let (server, client) = seqpacket_pair();
        let connector = credentials::capture(server.as_fd()).unwrap();
        rustix::net::sockopt::set_socket_timeout(
            &server,
            rustix::net::sockopt::Timeout::Recv,
            Some(std::time::Duration::from_millis(50)),
        )
        .unwrap();
        let mut buffer = [0_u8; 64];
        assert_eq!(
            receive(server.as_fd(), &mut buffer, &connector).unwrap(),
            Received::Idle
        );
        send(client.as_fd(), b"late").unwrap();
        assert_eq!(
            record_bytes(receive(server.as_fd(), &mut buffer, &connector).unwrap()),
            b"late"
        );
    }

    #[test]
    fn two_records_are_never_merged() {
        let (server, client) = seqpacket_pair();
        let connector = credentials::capture(server.as_fd()).unwrap();
        send(client.as_fd(), b"first").unwrap();
        send(client.as_fd(), b"second").unwrap();
        let mut buffer = [0_u8; 64];
        assert_eq!(
            record_bytes(receive(server.as_fd(), &mut buffer, &connector).unwrap()),
            b"first"
        );
        assert_eq!(
            record_bytes(receive(server.as_fd(), &mut buffer, &connector).unwrap()),
            b"second"
        );
    }

    #[test]
    fn oversized_record_is_truncated_and_rejected() {
        let (server, client) = seqpacket_pair();
        let connector = credentials::capture(server.as_fd()).unwrap();
        send(client.as_fd(), &[7; 65]).unwrap();
        let mut buffer = [0_u8; 64];
        assert!(matches!(
            receive(server.as_fd(), &mut buffer, &connector),
            Err(RecordError::Truncated(64))
        ));
    }

    #[test]
    fn different_process_key_is_rejected() {
        let (server, client) = seqpacket_pair();
        let key = credentials::capture(server.as_fd()).unwrap().pidfs_inode();
        send(client.as_fd(), b"x").unwrap();
        let mut buffer = [0_u8; 64];
        assert!(matches!(
            authenticate(
                sys::recv_record(server.as_fd(), &mut buffer).unwrap(),
                buffer.len(),
                key + 1
            ),
            Err(RecordError::ProcessMismatch)
        ));
    }

    #[test]
    fn missing_passpidfd_rejects_record() {
        let (server, client) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let connector = credentials::capture(server.as_fd()).unwrap();
        send(client.as_fd(), b"x").unwrap();
        let mut buffer = [0_u8; 64];
        assert!(matches!(
            receive(server.as_fd(), &mut buffer, &connector),
            Err(RecordError::Control(ControlError::MessageCount {
                actual: 0
            }))
        ));
    }

    #[test]
    fn peer_close_is_reported() {
        let (server, client) = seqpacket_pair();
        let connector = credentials::capture(server.as_fd()).unwrap();
        drop(client);
        let mut buffer = [0_u8; 64];
        assert_eq!(
            receive(server.as_fd(), &mut buffer, &connector).unwrap(),
            Received::Closed
        );
    }

    #[test]
    fn a_descriptor_sent_with_a_record_reaches_the_receiver_as_the_same_open_file() {
        let (server, client) = seqpacket_pair();
        let (read, write) = rustix::pipe::pipe_with(
            rustix::pipe::PipeFlags::NONBLOCK | rustix::pipe::PipeFlags::CLOEXEC,
        )
        .unwrap();
        send_with_descriptor(server.as_fd(), b"held", write.as_fd()).unwrap();
        drop(write);
        let mut bytes = [0_u8; 16];
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = rustix::net::RecvAncillaryBuffer::new(&mut space);
        let received = rustix::net::recvmsg(
            &client,
            &mut [std::io::IoSliceMut::new(&mut bytes)],
            &mut control,
            rustix::net::RecvFlags::CMSG_CLOEXEC,
        )
        .unwrap();
        assert_eq!(&bytes[..received.bytes], b"held");
        let mut held: Vec<OwnedFd> = control
            .drain()
            .flat_map(|message| match message {
                rustix::net::RecvAncillaryMessage::ScmRights(fds) => fds.collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect();
        assert_eq!(held.len(), 1);
        // The pipe's read end sees EOF only when the received write end,
        // the last one open, is closed.
        assert_eq!(
            rustix::io::read(&read, &mut [0_u8; 1]),
            Err(rustix::io::Errno::AGAIN)
        );
        held.clear();
        assert_eq!(read_after_last_close(&read), Ok(0));
    }

    #[test]
    fn rights_sent_to_passrights_disabled_receiver_fail_at_sender() {
        // The receiving end stays open: the refusal is the option's, not a
        // closed peer's.
        let (_server, client) = seqpacket_pair();
        let (carried, _other) = rustix::pipe::pipe().unwrap();
        let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = rustix::net::SendAncillaryBuffer::new(&mut space);
        let fds = [carried.as_fd()];
        assert!(ancillary.push(rustix::net::SendAncillaryMessage::ScmRights(&fds)));
        let result = rustix::net::sendmsg(
            &client,
            &[std::io::IoSlice::new(b"x")],
            &mut ancillary,
            rustix::net::SendFlags::empty(),
        );
        assert_eq!(result, Err(rustix::io::Errno::PERM));
    }

    /// A kernel without `SO_PASSRIGHTS` refuses no descriptor at its
    /// sender. The record that carries one is refused at the receiver and
    /// every descriptor of it closed, whether its control data fits the
    /// receive buffer or is cut: the pipe whose last write end was sent
    /// reads its end.
    #[test]
    fn a_descriptor_no_option_refuses_is_closed_at_the_receiver_and_its_record_refused() {
        for count in [1_usize, 8] {
            let (server, client) = rustix::net::socketpair(
                rustix::net::AddressFamily::UNIX,
                rustix::net::SocketType::SEQPACKET,
                rustix::net::SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            // The receiver of such a kernel: the pidfd asked for, rights
            // left at the default.
            sys::setsockopt_int(server.as_fd(), abi::SO_PASSPIDFD, 1, "SO_PASSPIDFD").unwrap();
            let connector = credentials::capture(server.as_fd()).unwrap();
            let (read, write) = rustix::pipe::pipe_with(
                rustix::pipe::PipeFlags::NONBLOCK | rustix::pipe::PipeFlags::CLOEXEC,
            )
            .unwrap();
            let carried = vec![write.as_fd(); count];
            let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
            let mut ancillary = rustix::net::SendAncillaryBuffer::new(&mut space);
            assert!(ancillary.push(rustix::net::SendAncillaryMessage::ScmRights(&carried)));
            rustix::net::sendmsg(
                &client,
                &[std::io::IoSlice::new(b"x")],
                &mut ancillary,
                rustix::net::SendFlags::empty(),
            )
            .unwrap();
            drop(carried);
            drop(write);
            let mut buffer = [0_u8; 64];
            assert!(
                matches!(
                    receive(server.as_fd(), &mut buffer, &connector),
                    Err(RecordError::Control(_) | RecordError::ControlTruncated)
                ),
                "{count} descriptors"
            );
            assert_eq!(read_after_last_close(&read), Ok(0), "{count} descriptors");
        }
    }

    // ------------------------------------------------------------------
    // Injected kernel results
    // ------------------------------------------------------------------

    #[test]
    fn control_truncation_closes_visible_descriptors() {
        let raw = leaked_fd();
        let control = message(abi::SOL_SOCKET, abi::SCM_RIGHTS, &raw.to_ne_bytes());
        assert!(matches!(
            authenticate(injected(3, libc::MSG_CTRUNC, &control), 64, 1),
            Err(RecordError::ControlTruncated)
        ));
        assert!(!is_open(raw));
    }

    #[test]
    fn data_truncation_closes_the_pidfd() {
        let raw = leaked_fd();
        let control = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &raw.to_ne_bytes());
        assert!(matches!(
            authenticate(injected(64, libc::MSG_TRUNC, &control), 64, 1),
            Err(RecordError::Truncated(64))
        ));
        assert!(!is_open(raw));
    }

    #[test]
    fn injected_rights_are_rejected_and_closed() {
        let a = leaked_fd();
        let b = leaked_fd();
        let mut payload = a.to_ne_bytes().to_vec();
        payload.extend_from_slice(&b.to_ne_bytes());
        let control = message(abi::SOL_SOCKET, abi::SCM_RIGHTS, &payload);
        assert!(matches!(
            authenticate(injected(3, 0, &control), 64, 1),
            Err(RecordError::Control(ControlError::Rights))
        ));
        assert!(!is_open(a));
        assert!(!is_open(b));
    }

    #[test]
    fn matching_pidfd_is_accepted_and_closed() {
        let (raw, key) = own_pidfd();
        let control = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &raw.to_ne_bytes());
        assert_eq!(
            authenticate(injected(5, 0, &control), 64, key).unwrap(),
            Decision::Record(5)
        );
        assert!(!is_open(raw));
    }

    #[test]
    fn mismatched_pidfd_is_rejected_and_closed() {
        let (raw, key) = own_pidfd();
        let control = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &raw.to_ne_bytes());
        assert!(matches!(
            authenticate(injected(5, 0, &control), 64, key + 1),
            Err(RecordError::ProcessMismatch)
        ));
        assert!(!is_open(raw));
    }

    #[test]
    fn empty_record_with_pidfd_is_rejected_and_closed() {
        let (raw, key) = own_pidfd();
        let control = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &raw.to_ne_bytes());
        assert!(matches!(
            authenticate(injected(0, 0, &control), 64, key),
            Err(RecordError::Empty)
        ));
        assert!(!is_open(raw));
    }

    #[test]
    fn orderly_eof_without_control_is_closed() {
        assert_eq!(
            authenticate(injected(0, 0, &[]), 64, 1).unwrap(),
            Decision::Closed
        );
    }

    #[test]
    fn non_pidfs_descriptor_in_pidfd_message_is_rejected_by_type() {
        // The key is set to the pipe's own inode number, so only the
        // filesystem-type check can reject it.
        let raw = leaked_fd();
        #[expect(
            unsafe_code,
            reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
        )]
        // SAFETY: `raw` is open and owned by this test until the control
        // bytes below transfer it; borrowing it for `fstat` is sound.
        let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(raw) };
        let pipe_inode = rustix::fs::fstat(borrowed).unwrap().st_ino;
        let control = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &raw.to_ne_bytes());
        assert!(matches!(
            authenticate(injected(1, 0, &control), 64, pipe_inode),
            Err(RecordError::NotPidfs)
        ));
        assert!(!is_open(raw));
    }

    /// Child-process body for
    /// `transferred_connected_socket_used_by_another_process_is_rejected`:
    /// writes one record on stdin, which the parent made the connected
    /// socket. Runs only when that test spawns it.
    #[test]
    #[ignore = "child body; spawned by transferred_connected_socket_used_by_another_process_is_rejected"]
    fn child_writes_one_record_on_inherited_socket() {
        send(std::io::stdin().as_fd(), b"from-another-process").unwrap();
    }

    #[test]
    fn transferred_connected_socket_used_by_another_process_is_rejected() {
        let (server, client) = seqpacket_pair();
        // The accept-time key names this process, the connector.
        let connector = credentials::capture(server.as_fd()).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "v1::peer::record::tests::child_writes_one_record_on_inherited_socket",
                "--ignored",
                "--quiet",
            ])
            .stdin(std::process::Stdio::from(client))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "child writer failed: {status}");
        // The kernel attached the child's pidfd to the child's record.
        let mut buffer = [0_u8; 64];
        assert!(matches!(
            receive(server.as_fd(), &mut buffer, &connector),
            Err(RecordError::ProcessMismatch)
        ));
    }

    #[test]
    fn real_pidfd_for_another_process_is_a_process_mismatch() {
        let key = this_process_key();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // The child is unreaped until `wait`, so its pid cannot be reused
        // before the pidfd pins it.
        let raw = raw_pidfd(rustix::process::Pid::from_child(&child));
        let control = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &raw.to_ne_bytes());
        let result = authenticate(injected(1, 0, &control), 64, key);
        child.wait().unwrap();
        assert!(matches!(result, Err(RecordError::ProcessMismatch)));
        assert!(!is_open(raw));
    }
}
