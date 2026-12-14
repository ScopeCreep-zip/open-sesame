//! The connecting end of a root service's `AF_UNIX` `SOCK_SEQPACKET`
//! socket: one record per request and one per reply.
//!
//! Every client of the privileged helper connects through here: the CLI's
//! storage client, the profile daemon's audit custody and the session
//! stage's attachment.
//!
//! Reciprocal authentication: the listener's credentials are recorded at
//! `listen()` and copied to the connecting socket at `connect()`
//! (`net/unix/af_unix.c` `unix_listen`, `copy_peercred`), so
//! `SO_PEERCRED` on the client socket names the process that created the
//! listener (systemd, for the installed service). A listener of another
//! user means the path was answered by something other than the
//! installed service; nothing is sent to it.
//!
//! The kernel reports that uid as the reading process's user namespace
//! maps it (`sk_getsockopt` `SO_PEERCRED`, `cred_to_ucred`,
//! `from_kuid_munged`): a process in a namespace that maps its own user
//! alone, as a build sandbox or a rootless container runs one, reads a
//! listener of root's as the overflow uid and never as 0. A client of a
//! root service connects with [`connect_to_root`], which holds the
//! listener to root as this process reads it.

use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

/// Bytes a record costs beyond its payload in the sender's budget:
/// `unix_dgram_sendmsg` rejects `len > sk_sndbuf - 32` with `EMSGSIZE`
/// (`net/unix/af_unix.c`).
pub const RECORD_OVERHEAD: usize = 32;

/// Why a connection was not made or an exchange not completed. Each says
/// its cause in its own text and names no `source`: printed by itself or
/// down a chain of causes, the cause is read once.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The endpoint could not be reached or prepared.
    #[error("{what}: {cause}")]
    Unavailable {
        what: &'static str,
        cause: io::Error,
    },
    /// The listener is not the required user's. Nothing was sent.
    #[error("endpoint belongs to uid {actual}, not {required}")]
    ForeignListener { actual: u32, required: u32 },
    /// The request is larger than this socket's send buffer admits. An
    /// unprivileged `SO_SNDBUF` is clamped to `net.core.wmem_max`.
    #[error(
        "request of {len} bytes exceeds this socket's send capacity of {capacity} bytes (bounded by net.core.wmem_max)"
    )]
    OverCapacity { len: usize, capacity: usize },
    /// The kernel refused the record as too large, or sent part of it.
    #[error("{what}: the record was not carried whole")]
    Framing { what: &'static str },
    /// No record was sent or received within the connection's time.
    #[error("{what} timed out")]
    Timeout { what: &'static str },
    /// The exchange was cut short.
    #[error("{what}: {cause}")]
    Interrupted {
        what: &'static str,
        cause: io::Error,
    },
    /// The service closed the connection instead of replying.
    #[error("the service closed the connection")]
    Closed,
    /// The reply carried `actual` descriptors where the exchange takes
    /// `expected`. Every received descriptor is closed.
    #[error("the reply carried {actual} descriptors, expected {expected}")]
    Descriptors { actual: usize, expected: usize },
}

/// Descriptors a reply's control buffer has room for: one more than any
/// exchange takes, so a reply carrying more is seen and refused instead of
/// cut by the kernel (`MSG_CTRUNC`).
const REPLY_DESCRIPTOR_ROOM: usize = 2;

/// A connected socket whose listener was verified.
#[derive(Debug)]
pub struct Connection {
    socket: OwnedFd,
    /// Largest request the send buffer admits.
    capacity: usize,
    /// Largest record of the protocol spoken: a reply's bound.
    largest_record: usize,
}

/// Connect to the listener at `path`, which must be `required_peer_uid`'s.
/// Each send and receive is bounded by `timeout`; the send buffer is sized
/// for `largest_record`, as far as the host grants.
///
/// # Errors
///
/// [`ClientError::Unavailable`] or [`ClientError::ForeignListener`].
pub fn connect(
    path: &Path,
    required_peer_uid: u32,
    timeout: Duration,
    largest_record: usize,
) -> Result<Connection, ClientError> {
    let unavailable = |what: &'static str| {
        move |errno: rustix::io::Errno| ClientError::Unavailable {
            what,
            cause: errno.into(),
        }
    };
    let address = rustix::net::SocketAddrUnix::new(path).map_err(unavailable("socket path"))?;
    let socket = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .map_err(unavailable("creating socket"))?;
    rustix::net::connect(&socket, &address).map_err(unavailable("connecting"))?;

    let peer =
        rustix::net::sockopt::socket_peercred(&socket).map_err(unavailable("peer credentials"))?;
    if peer.uid.as_raw() != required_peer_uid {
        return Err(ClientError::ForeignListener {
            actual: peer.uid.as_raw(),
            required: required_peer_uid,
        });
    }

    for id in [
        rustix::net::sockopt::Timeout::Send,
        rustix::net::sockopt::Timeout::Recv,
    ] {
        rustix::net::sockopt::set_socket_timeout(&socket, id, Some(timeout))
            .map_err(unavailable("setting socket timeout"))?;
    }

    // The kernel doubles the requested value and clamps it to
    // `net.core.wmem_max`; read back what was actually granted.
    rustix::net::sockopt::set_socket_send_buffer_size(&socket, largest_record)
        .map_err(unavailable("sizing send buffer"))?;
    let granted = rustix::net::sockopt::socket_send_buffer_size(&socket)
        .map_err(unavailable("reading send buffer"))?;
    Ok(Connection {
        socket,
        capacity: granted.saturating_sub(RECORD_OVERHEAD).min(largest_record),
        largest_record,
    })
}

/// [`connect`] to a root service's listener at `path`: the listener must
/// be root's, as this process reads root
/// (`sesame_platform_unix::v1::custody::root_as_seen`). The one way every
/// client of the installed helper connects.
///
/// # Errors
///
/// As [`connect`].
pub fn connect_to_root(
    path: &Path,
    timeout: Duration,
    largest_record: usize,
) -> Result<Connection, ClientError> {
    connect(
        path,
        sesame_platform_unix::v1::custody::root_as_seen(),
        timeout,
        largest_record,
    )
}

/// A seqpacket socket bound and listening at `helper.sock` in `directory`,
/// with its path: the listener a test stands in for a root service with,
/// as its own user. Shared by this module's tests and by the tests of the
/// clients that connect through it.
///
/// # Panics
///
/// When the socket cannot be made, bound or listened on.
#[cfg(any(test, feature = "test-seams"))]
#[must_use]
pub fn listening(directory: &Path) -> (OwnedFd, std::path::PathBuf) {
    let path = directory.join("helper.sock");
    let socket = rustix::net::socket_with(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::SEQPACKET,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .expect("a seqpacket socket");
    let address = rustix::net::SocketAddrUnix::new(&path).expect("a socket address");
    rustix::net::bind(&socket, &address).expect("the socket bound");
    rustix::net::listen(&socket, 4).expect("the socket listening");
    (socket, path)
}

fn io_failure(what: &'static str, errno: rustix::io::Errno) -> ClientError {
    if errno == rustix::io::Errno::AGAIN {
        ClientError::Timeout { what }
    } else if errno == rustix::io::Errno::MSGSIZE {
        ClientError::Framing { what }
    } else {
        ClientError::Interrupted {
            what,
            cause: errno.into(),
        }
    }
}

impl Connection {
    /// Largest request this connection carries.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Send `request` as one record and receive one record in reply, which
    /// carries no descriptor.
    ///
    /// # Errors
    ///
    /// A request over [`Self::capacity`] (nothing is sent), a record not
    /// carried whole, a timeout, an interruption, the service closing the
    /// connection, or a reply carrying a descriptor.
    pub fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.send(request)?;
        let (reply, descriptors) = self.receive()?;
        if !descriptors.is_empty() {
            return Err(ClientError::Descriptors {
                actual: descriptors.len(),
                expected: 0,
            });
        }
        Ok(reply)
    }

    /// Send `request` as one record and receive one record in reply, which
    /// carries at most one descriptor: the reply says whether it must.
    ///
    /// # Errors
    ///
    /// As [`Self::exchange`], and a reply carrying more than one
    /// descriptor.
    pub fn exchange_holding(
        &mut self,
        request: &[u8],
    ) -> Result<(Vec<u8>, Option<OwnedFd>), ClientError> {
        self.send(request)?;
        let (reply, mut descriptors) = self.receive()?;
        if descriptors.len() > 1 {
            return Err(ClientError::Descriptors {
                actual: descriptors.len(),
                expected: 1,
            });
        }
        Ok((reply, descriptors.pop()))
    }

    fn send(&self, request: &[u8]) -> Result<(), ClientError> {
        if request.len() > self.capacity {
            return Err(ClientError::OverCapacity {
                len: request.len(),
                capacity: self.capacity,
            });
        }
        let sent = loop {
            match rustix::net::send(&self.socket, request, rustix::net::SendFlags::NOSIGNAL) {
                Ok(sent) => break sent,
                Err(rustix::io::Errno::INTR) => {}
                Err(errno) => return Err(io_failure("sending request", errno)),
            }
        };
        if sent != request.len() {
            return Err(ClientError::Framing {
                what: "sending request",
            });
        }
        Ok(())
    }

    /// One reply record and every descriptor it carries, each close-on-exec.
    ///
    /// `MSG_TRUNC` makes the kernel report the full record length even when
    /// it exceeds the buffer, so an oversized reply is refused rather than
    /// cut (`recvmsg(2)`; rustix `RecvMsg::bytes`). A control buffer the
    /// kernel cut (`MSG_CTRUNC`) is refused: a descriptor it held is not
    /// accounted for. Descriptors received with a refused reply are closed
    /// when the error is returned.
    fn receive(&self) -> Result<(Vec<u8>, Vec<OwnedFd>), ClientError> {
        let mut reply = vec![0_u8; self.largest_record];
        let mut space = [std::mem::MaybeUninit::uninit();
            rustix::cmsg_space!(ScmRights(REPLY_DESCRIPTOR_ROOM))];
        let mut control = rustix::net::RecvAncillaryBuffer::new(&mut space);
        let received = loop {
            let mut buffers = [std::io::IoSliceMut::new(&mut reply)];
            match rustix::net::recvmsg(
                &self.socket,
                &mut buffers,
                &mut control,
                rustix::net::RecvFlags::TRUNC | rustix::net::RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(received) => break received,
                Err(rustix::io::Errno::INTR) => {}
                Err(errno) => return Err(io_failure("receiving reply", errno)),
            }
        };
        let mut descriptors = Vec::new();
        for message in control.drain() {
            if let rustix::net::RecvAncillaryMessage::ScmRights(received) = message {
                descriptors.extend(received);
            }
        }
        if received.flags.contains(rustix::net::ReturnFlags::CTRUNC) {
            return Err(ClientError::Framing {
                what: "receiving reply's descriptors",
            });
        }
        if received.bytes > reply.len() {
            return Err(ClientError::Framing {
                what: "receiving reply",
            });
        }
        if received.bytes == 0 {
            return Err(ClientError::Closed);
        }
        reply.truncate(received.bytes);
        Ok((reply, descriptors))
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;
    use crate::v1::test_support::read_after_last_close;

    const LARGEST: usize = 64 * 1024;
    const TIMEOUT: Duration = Duration::from_secs(10);

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    #[test]
    fn a_listener_of_another_user_is_refused_before_anything_is_sent() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let refused = connect(&path, me().wrapping_add(1), TIMEOUT, LARGEST);
        assert!(
            matches!(refused, Err(ClientError::ForeignListener { .. })),
            "{refused:?}"
        );
        let accepted =
            rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
        let mut probe = [0_u8; 1];
        rustix::net::sockopt::set_socket_timeout(
            &accepted,
            rustix::net::sockopt::Timeout::Recv,
            Some(Duration::from_millis(50)),
        )
        .unwrap();
        // Nothing was sent: the peer sees EOF or a timeout, never data.
        match rustix::net::recv(&accepted, &mut probe, rustix::net::RecvFlags::empty()) {
            Ok((_, 0)) | Err(rustix::io::Errno::AGAIN) => {}
            other => panic!("unexpected data from refused client: {other:?}"),
        }
    }

    #[test]
    fn an_exchange_carries_one_record_each_way() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let server = std::thread::spawn(move || {
            let accepted =
                rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
            let mut buffer = [0_u8; 64];
            let (_, len) =
                rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
            assert_eq!(&buffer[..len], b"request");
            rustix::net::send(accepted.as_fd(), b"reply", rustix::net::SendFlags::empty()).unwrap();
        });
        let mut connection = connect(&path, me(), TIMEOUT, LARGEST).unwrap();
        assert_eq!(connection.exchange(b"request").unwrap(), b"reply");
        server.join().unwrap();
    }

    #[test]
    fn capacity_is_what_the_granted_send_buffer_admits_and_no_more_than_the_largest_record() {
        let directory = tempfile::tempdir().unwrap();
        let (_listener, path) = listening(directory.path());
        let connection = connect(&path, me(), TIMEOUT, LARGEST).unwrap();
        let granted = rustix::net::sockopt::socket_send_buffer_size(&connection.socket).unwrap();
        assert_eq!(
            connection.capacity(),
            granted.saturating_sub(RECORD_OVERHEAD).min(LARGEST)
        );
    }

    #[test]
    fn a_request_over_capacity_is_refused_before_it_is_sent() {
        let directory = tempfile::tempdir().unwrap();
        let (_listener, path) = listening(directory.path());
        let mut connection = connect(&path, me(), TIMEOUT, LARGEST).unwrap();
        connection.capacity = 8;
        assert!(matches!(
            connection.exchange(b"123456789"),
            Err(ClientError::OverCapacity {
                len: 9,
                capacity: 8
            })
        ));
    }

    #[test]
    fn a_request_of_the_whole_capacity_reaches_the_service() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let server = std::thread::spawn(move || {
            let accepted =
                rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
            let mut buffer = vec![0_u8; LARGEST];
            let (_, len) =
                rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::TRUNC).unwrap();
            rustix::net::send(accepted.as_fd(), b"ok", rustix::net::SendFlags::empty()).unwrap();
            len
        });
        let mut connection = connect(&path, me(), TIMEOUT, LARGEST).unwrap();
        let request = vec![b'x'; connection.capacity()];
        assert_eq!(connection.exchange(&request).unwrap(), b"ok");
        assert_eq!(server.join().unwrap(), connection.capacity());
    }

    #[test]
    fn a_reply_over_the_largest_record_is_refused_and_not_cut() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let server = std::thread::spawn(move || {
            let accepted =
                rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
            let mut buffer = [0_u8; 64];
            rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
            rustix::net::send(
                accepted.as_fd(),
                &[b'y'; 65],
                rustix::net::SendFlags::empty(),
            )
            .unwrap();
        });
        let mut connection = connect(&path, me(), TIMEOUT, 64).unwrap();
        assert!(matches!(
            connection.exchange(b"request"),
            Err(ClientError::Framing { .. })
        ));
        server.join().unwrap();
    }

    /// A server that answers one request with `reply` and, when given, a
    /// descriptor for each of `descriptors`.
    fn answering_with(
        listener: OwnedFd,
        reply: &'static [u8],
        descriptors: Vec<OwnedFd>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let accepted =
                rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
            let mut buffer = [0_u8; 64];
            rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
            let borrowed: Vec<_> = descriptors.iter().map(AsFd::as_fd).collect();
            let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(3))];
            let mut ancillary = rustix::net::SendAncillaryBuffer::new(&mut space);
            if !borrowed.is_empty() {
                assert!(ancillary.push(rustix::net::SendAncillaryMessage::ScmRights(&borrowed)));
            }
            rustix::net::sendmsg(
                &accepted,
                &[std::io::IoSlice::new(reply)],
                &mut ancillary,
                rustix::net::SendFlags::empty(),
            )
            .unwrap();
        })
    }

    fn pipe() -> (OwnedFd, OwnedFd) {
        rustix::pipe::pipe_with(
            rustix::pipe::PipeFlags::NONBLOCK | rustix::pipe::PipeFlags::CLOEXEC,
        )
        .unwrap()
    }

    #[test]
    fn a_held_descriptor_arrives_with_its_reply_and_keeps_the_file_open() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let (read, write) = pipe();
        let server = answering_with(listener, b"issued", vec![write]);
        let mut connection = connect(&path, me(), TIMEOUT, LARGEST).unwrap();
        let (reply, held) = connection.exchange_holding(b"issue").unwrap();
        server.join().unwrap();
        assert_eq!(reply, b"issued");
        let held = held.expect("the reply carries its descriptor");
        assert_eq!(
            rustix::io::read(&read, &mut [0_u8; 1]),
            Err(rustix::io::Errno::AGAIN)
        );
        drop(held);
        assert_eq!(
            read_after_last_close(&read),
            Ok(0),
            "the last holder's close is EOF"
        );
    }

    #[test]
    fn a_descriptor_where_none_is_taken_is_refused_and_closed() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let (read, write) = pipe();
        let server = answering_with(listener, b"reply", vec![write]);
        let mut connection = connect(&path, me(), TIMEOUT, LARGEST).unwrap();
        assert!(matches!(
            connection.exchange(b"request"),
            Err(ClientError::Descriptors {
                actual: 1,
                expected: 0
            })
        ));
        server.join().unwrap();
        assert_eq!(
            read_after_last_close(&read),
            Ok(0),
            "the refused descriptor was closed"
        );
    }

    #[test]
    fn more_descriptors_than_an_exchange_holds_are_refused_and_closed() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let (first_read, first_write) = pipe();
        let (second_read, second_write) = pipe();
        let server = answering_with(listener, b"reply", vec![first_write, second_write]);
        let mut connection = connect(&path, me(), TIMEOUT, LARGEST).unwrap();
        assert!(matches!(
            connection.exchange_holding(b"request"),
            Err(ClientError::Descriptors {
                actual: 2,
                expected: 1
            })
        ));
        server.join().unwrap();
        assert_eq!(read_after_last_close(&first_read), Ok(0));
        assert_eq!(read_after_last_close(&second_read), Ok(0));
    }

    #[test]
    fn a_service_that_closes_is_closed_and_not_an_empty_reply() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let server = std::thread::spawn(move || {
            let accepted =
                rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
            let mut buffer = [0_u8; 64];
            rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
            drop(accepted);
        });
        let mut connection = connect(&path, me(), TIMEOUT, LARGEST).unwrap();
        assert!(matches!(
            connection.exchange(b"request"),
            Err(ClientError::Closed)
        ));
        server.join().unwrap();
    }
}
