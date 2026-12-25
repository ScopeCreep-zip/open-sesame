//! The connecting end of a root service's `AF_UNIX` `SOCK_SEQPACKET`
//! socket: one record per request and one per reply.
//!
//! Every client of the privileged helper connects through here: the CLI's
//! storage client, the profile daemon's audit custody, the session
//! stage's attachment, and each daemon's request to be run as a service.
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
//!
//! Admission: the service speaks first. It accepts the connection, holds
//! it to its record-passing options, captures the connector's identity,
//! and sends [`ADMITTED`]. [`connect`] returns a [`Connection`] only after
//! it reads that record, so no request is ever sent to a socket its
//! service has not held. The kernel decides what a record carries from the
//! receiver's options when the record is sent, in `unix_maybe_add_creds`
//! of `net/unix/af_unix.c`, and a socket-activated listener is bound, and
//! connected to, before its service runs. The wait for admission has its
//! own bound, [`Bounds::admission`]: a listener that is bound and admits
//! nothing is [`ClientError::NotAdmitted`], told apart from an exchange
//! that timed out.

use sesame_types::v1::GuardedRecord;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

/// Reserve a guarded receive buffer before admitting a peer or sending a request.
///
/// # Errors
/// The complete record capacity cannot be reserved locally.
pub fn receive_buffer(
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, std::collections::TryReserveError> {
    let mut buffer = Zeroizing::new(Vec::new());
    buffer.try_reserve_exact(limit)?;
    buffer.resize(limit, 0);
    Ok(buffer)
}

/// Bytes a record costs beyond its payload in the sender's budget:
/// `unix_dgram_sendmsg` rejects `len > sk_sndbuf - 32` with `EMSGSIZE`
/// (`net/unix/af_unix.c`).
const RECORD_OVERHEAD: usize = 32;

/// Send budget read back from a Linux seqpacket socket.
#[derive(Debug)]
pub struct SendBuffer {
    granted: usize,
    largest_record: usize,
}

/// The socket option operation that failed and its local cause.
#[derive(Debug, thiserror::Error)]
#[error("{what}")]
pub struct SendBufferError {
    what: &'static str,
    #[source]
    cause: io::Error,
}

impl SendBuffer {
    /// Request room for the protocol maximum. Linux clamps and doubles
    /// `SO_SNDBUF`, so the readback determines the actual send budget.
    ///
    /// # Errors
    /// Setting or querying the socket option failed.
    pub fn configure(socket: &OwnedFd, largest_record: usize) -> Result<Self, SendBufferError> {
        let failure = |what| {
            move |errno: rustix::io::Errno| SendBufferError {
                what,
                cause: errno.into(),
            }
        };
        rustix::net::sockopt::set_socket_send_buffer_size(socket, largest_record)
            .map_err(failure("sizing send buffer"))?;
        let granted = rustix::net::sockopt::socket_send_buffer_size(socket)
            .map_err(failure("reading send buffer"))?;
        Ok(Self {
            granted,
            largest_record,
        })
    }

    /// Kernel buffer size including record overhead, for diagnostics.
    #[must_use]
    pub const fn granted(&self) -> usize {
        self.granted
    }

    /// Largest complete payload permitted by both socket and protocol.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.granted
            .saturating_sub(RECORD_OVERHEAD)
            .min(self.largest_record)
    }
}

/// The record a service sends first on every connection it admits, and
/// the only one it sends unasked.
pub const ADMITTED: &[u8] = b"admitted";

/// How long a connection waits. Neither is zero: the kernel reads a zero
/// socket timeout as none, and [`connect`] refuses one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// For the service's admission, from `connect()`: the start of a
    /// socket-activated service included.
    pub admission: Duration,
    /// For each send and each receive of an exchange.
    pub exchange: Duration,
}

/// Why a connection was not made or an exchange not completed. Native errors
/// remain available through the source chain for local diagnosis.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The listener is bound and its service admitted no connection within
    /// the bound: the service is not running, or does not start. Nothing
    /// was sent.
    #[error("admission timed out after {}ms", .waited.as_millis())]
    NotAdmitted { waited: Duration },
    /// A bound of zero, which the kernel reads as no bound. Nothing was
    /// connected.
    #[error("{which} timeout is zero")]
    Unbounded { which: &'static str },
    /// The service's first record is not its admission: it is not a
    /// service of this transport. Nothing was sent.
    #[error("protocol error: first record is not an admission")]
    NotAnAdmission,
    /// The endpoint could not be reached or prepared.
    #[error("{what}")]
    Unavailable {
        what: &'static str,
        #[source]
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
    #[error("{what}")]
    Interrupted {
        what: &'static str,
        #[source]
        cause: io::Error,
    },
    /// The service closed the connection instead of replying.
    #[error("the service closed the connection")]
    Closed,
    /// Local refusal to reuse a failed exchange. Only the original failure
    /// can establish whether the previous request was delivered.
    #[error("connection retired after a failed exchange; previous delivery cannot be inferred")]
    RetiredDeliveryUnknown,
    /// The service had closed the connection before the request was sent.
    /// The kernel refuses that send with `EPIPE` before it queues the
    /// record (`net/unix/af_unix.c` `unix_dgram_sendmsg`, which a
    /// seqpacket send calls): nothing was delivered, so the same request
    /// sent on a new connection is asked once. A service closes a
    /// connection that sends nothing for its idle bound.
    #[error("sending request: the service had closed the connection")]
    ClosedBeforeSend,
    /// The reply carried `actual` descriptors where the exchange takes
    /// `expected`. Every received descriptor is closed.
    #[error("the reply carried {actual} descriptors, expected {expected}")]
    Descriptors { actual: usize, expected: usize },
}

/// The step an exchange's receive is, in a failure of it.
const REPLY: &str = "receiving reply";

/// Descriptors a reply's control buffer has room for: one more than any
/// exchange takes, so a reply carrying more is seen and refused instead of
/// cut by the kernel (`MSG_CTRUNC`).
const REPLY_DESCRIPTOR_ROOM: usize = 2;

/// A connected socket whose listener was verified and whose service
/// admitted it.
#[derive(Debug)]
pub struct Connection {
    // A failed exchange can leave a late reply in flight. Only a complete
    // exchange returns the socket to the next caller.
    socket: Option<OwnedFd>,
    /// Largest request the send buffer admits.
    capacity: usize,
    /// Largest record of the protocol spoken: a reply's bound.
    largest_record: usize,
}

/// Connect to the listener at `path`, which must be `required_peer_uid`'s,
/// and wait for its service's admission. The send buffer is sized for
/// `largest_record`, as far as the host grants.
///
/// # Errors
///
/// [`ClientError::Unbounded`], [`ClientError::Unavailable`] or
/// [`ClientError::ForeignListener`] before the wait;
/// [`ClientError::NotAdmitted`], [`ClientError::NotAnAdmission`] or
/// [`ClientError::Closed`] for a service that does not admit.
pub fn connect(
    path: &Path,
    required_peer_uid: u32,
    bounds: Bounds,
    largest_record: usize,
) -> Result<Connection, ClientError> {
    for (which, bound) in [
        ("admission", bounds.admission),
        ("exchange", bounds.exchange),
    ] {
        if bound.is_zero() {
            return Err(ClientError::Unbounded { which });
        }
    }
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

    let bound = |id, timeout| {
        rustix::net::sockopt::set_socket_timeout(&socket, id, Some(timeout))
            .map_err(unavailable("setting socket timeout"))
    };
    bound(rustix::net::sockopt::Timeout::Send, bounds.exchange)?;
    bound(rustix::net::sockopt::Timeout::Recv, bounds.admission)?;

    let send = SendBuffer::configure(&socket, largest_record)
        .map_err(|SendBufferError { what, cause }| ClientError::Unavailable { what, cause })?;
    Connection::admitted(&socket, bounds.admission)?;
    rustix::net::sockopt::set_socket_timeout(
        &socket,
        rustix::net::sockopt::Timeout::Recv,
        Some(bounds.exchange),
    )
    .map_err(unavailable("setting socket timeout"))?;
    Ok(Connection {
        socket: Some(socket),
        capacity: send.capacity(),
        largest_record,
    })
}

/// [`connect`] to the storage helper's listener at `path`: the listener
/// must be root's, as `sesame_platform_unix::v1::custody::root_as_seen`
/// reads root for this process, and the helper admits within
/// `sesame_types::v1::HELPER_ADMISSION_TIMEOUT`. Each send
/// and receive after it is bounded by `exchange`. The one way every client
/// of the installed helper connects.
///
/// # Errors
///
/// As [`connect`].
pub fn connect_to_root(
    path: &Path,
    exchange: Duration,
    largest_record: usize,
) -> Result<Connection, ClientError> {
    connect(
        path,
        sesame_platform_unix::v1::custody::root_as_seen(),
        Bounds {
            admission: sesame_types::v1::HELPER_ADMISSION_TIMEOUT,
            exchange,
        },
        largest_record,
    )
}

/// Accept one connection from `listener` and admit it, as a service of
/// this transport does once it holds the connection: the stand-in for one
/// in this module's tests and in the tests of the clients that connect
/// through it.
///
/// # Panics
///
/// When no connection is accepted or the admission is not sent.
#[cfg(any(test, feature = "test-seams"))]
#[must_use]
pub fn admitting(listener: &OwnedFd) -> OwnedFd {
    let accepted = rustix::net::accept_with(listener, rustix::net::SocketFlags::CLOEXEC)
        .expect("a connection accepted");
    rustix::net::send(&accepted, ADMITTED, rustix::net::SendFlags::NOSIGNAL)
        .expect("the admission sent");
    accepted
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

    /// Read the service's admission, the first record of the connection,
    /// within the receive bound `waited`, which its caller set.
    fn admitted(socket: &OwnedFd, waited: Duration) -> Result<(), ClientError> {
        let mut record = Zeroizing::new([0_u8; ADMITTED.len()]);
        let (length, descriptor) = Self::receive(socket, "receiving admission", &mut record[..], 0)
            .map_err(|error| match error {
                ClientError::Timeout { .. } => ClientError::NotAdmitted { waited },
                ClientError::Framing { .. } | ClientError::Descriptors { .. } => {
                    ClientError::NotAnAdmission
                }
                ClientError::NotAdmitted { .. }
                | ClientError::Unbounded { .. }
                | ClientError::NotAnAdmission
                | ClientError::Unavailable { .. }
                | ClientError::ForeignListener { .. }
                | ClientError::OverCapacity { .. }
                | ClientError::Interrupted { .. }
                | ClientError::Closed
                | ClientError::RetiredDeliveryUnknown
                | ClientError::ClosedBeforeSend => error,
            })?;
        if descriptor.is_none() && record.get(..length) == Some(ADMITTED) {
            Ok(())
        } else {
            Err(ClientError::NotAnAdmission)
        }
    }

    /// Send `request` as one record and receive one record in reply, which
    /// carries no descriptor.
    ///
    /// # Errors
    ///
    /// A request over [`Self::capacity`] (nothing is sent), a record not
    /// carried whole, a timeout, an interruption, the service closing the
    /// connection, or a reply carrying a descriptor.
    pub fn exchange(&mut self, request: &[u8]) -> Result<GuardedRecord, ClientError> {
        self.transact(request, 0).map(|(reply, _)| reply)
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
    ) -> Result<(GuardedRecord, Option<OwnedFd>), ClientError> {
        self.transact(request, 1)
    }

    fn transact(
        &mut self,
        request: &[u8],
        descriptor_limit: usize,
    ) -> Result<(GuardedRecord, Option<OwnedFd>), ClientError> {
        if self.socket.is_none() {
            return Err(ClientError::RetiredDeliveryUnknown);
        }
        if request.len() > self.capacity {
            return Err(ClientError::OverCapacity {
                len: request.len(),
                capacity: self.capacity,
            });
        }
        let mut reply =
            receive_buffer(self.largest_record).map_err(|_| ClientError::Unavailable {
                what: "reserving reply before send",
                cause: io::ErrorKind::OutOfMemory.into(),
            })?;
        let socket = self
            .socket
            .take()
            .ok_or(ClientError::RetiredDeliveryUnknown)?;
        let sent = loop {
            match rustix::net::send(&socket, request, rustix::net::SendFlags::NOSIGNAL) {
                Ok(sent) => break sent,
                Err(rustix::io::Errno::INTR) => {}
                Err(rustix::io::Errno::PIPE) => return Err(ClientError::ClosedBeforeSend),
                Err(errno) => return Err(io_failure("sending request", errno)),
            }
        };
        if sent != request.len() {
            return Err(ClientError::Framing {
                what: "sending request",
            });
        }
        let (length, hold) = Self::receive(&socket, REPLY, &mut reply, descriptor_limit)?;
        self.socket = Some(socket);
        reply.truncate(length);
        Ok((reply.into(), hold))
    }

    /// One record of the service's and every descriptor it carries, each
    /// close-on-exec. `what` names the step in a failure: [`REPLY`], or
    /// the admission.
    ///
    /// `MSG_TRUNC` makes the kernel report the full record length even when
    /// it exceeds the buffer, so an oversized record is refused rather than
    /// cut (`recvmsg(2)`; rustix `RecvMsg::bytes`). A control buffer the
    /// kernel cut (`MSG_CTRUNC`) is refused: a descriptor it held is not
    /// accounted for. Descriptors received with a refused record are closed
    /// when the error is returned.
    fn receive(
        socket: &OwnedFd,
        what: &'static str,
        reply: &mut [u8],
        expected: usize,
    ) -> Result<(usize, Option<OwnedFd>), ClientError> {
        let mut space = [std::mem::MaybeUninit::uninit();
            rustix::cmsg_space!(ScmRights(REPLY_DESCRIPTOR_ROOM))];
        let mut control = rustix::net::RecvAncillaryBuffer::new(&mut space);
        let received = loop {
            let mut buffers = [std::io::IoSliceMut::new(reply)];
            match rustix::net::recvmsg(
                socket,
                &mut buffers,
                &mut control,
                rustix::net::RecvFlags::TRUNC | rustix::net::RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(received) => break received,
                Err(rustix::io::Errno::INTR) => {}
                Err(errno) => return Err(io_failure(what, errno)),
            }
        };
        let mut hold = None;
        let mut actual = 0;
        let mut unexpected = false;
        for message in control.drain() {
            if let rustix::net::RecvAncillaryMessage::ScmRights(received) = message {
                for descriptor in received {
                    actual += 1;
                    hold = Some(descriptor);
                }
            } else {
                unexpected = true;
            }
        }
        // A cut control buffer and a cut record are each the record not
        // carried whole.
        if unexpected
            || received.flags.contains(rustix::net::ReturnFlags::CTRUNC)
            || received.bytes > reply.len()
        {
            return Err(ClientError::Framing { what });
        }
        if received.bytes == 0 {
            return Err(ClientError::Closed);
        }
        if actual > expected {
            return Err(ClientError::Descriptors { actual, expected });
        }
        Ok((received.bytes, hold))
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;
    use crate::v1::test_support::read_after_last_close;

    const LARGEST: usize = 64 * 1024;
    const BOUNDS: Bounds = Bounds {
        admission: Duration::from_secs(10),
        exchange: Duration::from_secs(10),
    };

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// A service that admits one connection and keeps it open until it is
    /// joined.
    fn admitting_service(listener: OwnedFd) -> std::thread::JoinHandle<OwnedFd> {
        std::thread::spawn(move || admitting(&listener))
    }

    /// A listener that is bound and whose service does not run admits
    /// nothing: the connection is refused within the admission's own
    /// bound, apart from an exchange's, and nothing was sent on it. The
    /// wait is measured: it lasts the admission bound and ends well before
    /// the exchange bound, so a socket held to the wrong one fails here.
    #[test]
    fn a_bound_listener_that_admits_nothing_is_not_connected_to() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let waited = Duration::from_millis(100);
        let started = std::time::Instant::now();
        let refused = connect(
            &path,
            me(),
            Bounds {
                admission: waited,
                exchange: BOUNDS.exchange,
            },
            LARGEST,
        );
        let elapsed = started.elapsed();
        assert!(
            matches!(refused, Err(ClientError::NotAdmitted { waited: bound }) if bound == waited),
            "{refused:?}"
        );
        assert!(
            elapsed >= waited && elapsed < BOUNDS.exchange / 2,
            "waited {elapsed:?}, admission bound {waited:?}, exchange bound {:?}",
            BOUNDS.exchange
        );
        assert_eq!(
            refused.unwrap_err().to_string(),
            "admission timed out after 100ms"
        );
        // A zero bound is the kernel's no bound: refused before anything
        // is connected.
        for (admission, exchange, which) in [(0, 1, "admission"), (1, 0, "exchange")] {
            let unbounded = connect(
                &path,
                me(),
                Bounds {
                    admission: Duration::from_secs(admission),
                    exchange: Duration::from_secs(exchange),
                },
                LARGEST,
            );
            assert!(
                matches!(unbounded, Err(ClientError::Unbounded { which: named }) if named == which),
                "{unbounded:?}"
            );
        }
        let accepted =
            rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
        assert_eq!(
            rustix::net::recv(&accepted, &mut [0_u8; 1], rustix::net::RecvFlags::empty())
                .map(|(_, len)| len),
            Ok(0),
            "the refused connection carried nothing"
        );
    }

    /// A service whose first record is not the admission, and one that
    /// closes without admitting, are each told as what they are, and
    /// neither is sent a request.
    #[test]
    fn a_service_that_does_not_admit_is_told_by_what_it_did() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let server = std::thread::spawn(move || {
            let accepted =
                rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
            rustix::net::send(&accepted, b"reply", rustix::net::SendFlags::empty()).unwrap();
            let closed =
                rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
            drop(closed);
            let mut probe = [0_u8; 1];
            rustix::net::recv(&accepted, &mut probe, rustix::net::RecvFlags::empty())
                .map(|(_, len)| len)
        });
        let other = connect(&path, me(), BOUNDS, LARGEST);
        assert!(
            matches!(other, Err(ClientError::NotAnAdmission)),
            "{other:?}"
        );
        let closed = connect(&path, me(), BOUNDS, LARGEST);
        assert!(matches!(closed, Err(ClientError::Closed)), "{closed:?}");
        assert_eq!(server.join().unwrap(), Ok(0), "no request was sent");
    }

    #[test]
    fn a_listener_of_another_user_is_refused_before_anything_is_sent() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let refused = connect(&path, me().wrapping_add(1), BOUNDS, LARGEST);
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
            let accepted = admitting(&listener);
            let mut buffer = [0_u8; 64];
            let (_, len) =
                rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
            assert_eq!(&buffer[..len], b"request");
            rustix::net::send(accepted.as_fd(), b"reply", rustix::net::SendFlags::empty()).unwrap();
        });
        let mut connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
        let reply = connection.exchange(b"request").unwrap();
        assert_eq!(format!("{reply:?}"), "GuardedRecord([REDACTED])");
        assert_eq!(reply.as_ref(), b"reply");
        server.join().unwrap();
    }

    #[test]
    fn capacity_is_what_the_granted_send_buffer_admits_and_no_more_than_the_largest_record() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let _service = admitting_service(listener);
        let connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
        let granted =
            rustix::net::sockopt::socket_send_buffer_size(connection.socket.as_ref().unwrap())
                .unwrap();
        assert_eq!(
            connection.capacity(),
            granted.saturating_sub(32).min(LARGEST)
        );
    }

    #[test]
    fn send_capacity_accounts_for_overhead_before_applying_the_record_limit() {
        for (granted, expected) in [(0, 0), (31, 0), (32, 0), (33, 1), (96, 64), (97, 64)] {
            let send = SendBuffer {
                granted,
                largest_record: 64,
            };
            assert_eq!(send.granted(), granted);
            assert_eq!(send.capacity(), expected);
        }
    }

    #[test]
    fn send_buffer_configuration_keeps_the_native_failure() {
        let (pipe, _writer) = pipe();
        let failure = SendBuffer::configure(&pipe, LARGEST).unwrap_err();
        assert_eq!(failure.what, "sizing send buffer");
        assert_eq!(failure.cause.raw_os_error(), Some(libc::ENOTSOCK));
    }

    #[test]
    fn reply_allocation_refusal_precedes_request_delivery() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let server = admitting_service(listener);
        let mut connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
        let accepted = server.join().unwrap();
        connection.largest_record = usize::MAX;
        assert!(matches!(
            connection.exchange(b"request"),
            Err(ClientError::Unavailable { cause, .. }) if cause.kind() == io::ErrorKind::OutOfMemory
        ));
        drop(connection);
        assert_eq!(
            rustix::net::recv(&accepted, &mut [0_u8; 1], rustix::net::RecvFlags::empty())
                .map(|(_, len)| len),
            Ok(0)
        );
    }

    #[test]
    fn a_request_over_capacity_is_refused_before_it_is_sent() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let _service = admitting_service(listener);
        let mut connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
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
            let accepted = admitting(&listener);
            let mut buffer = vec![0_u8; LARGEST];
            let (_, len) =
                rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::TRUNC).unwrap();
            rustix::net::send(accepted.as_fd(), b"ok", rustix::net::SendFlags::empty()).unwrap();
            len
        });
        let mut connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
        let request = vec![b'x'; connection.capacity()];
        assert_eq!(connection.exchange(&request).unwrap().as_ref(), b"ok");
        assert_eq!(server.join().unwrap(), connection.capacity());
    }

    #[test]
    fn a_reply_over_the_largest_record_is_refused_and_not_cut() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let server = std::thread::spawn(move || {
            let accepted = admitting(&listener);
            let mut buffer = [0_u8; 64];
            rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
            rustix::net::send(
                accepted.as_fd(),
                &[b'y'; 65],
                rustix::net::SendFlags::empty(),
            )
            .unwrap();
        });
        let mut connection = connect(&path, me(), BOUNDS, 64).unwrap();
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
            let accepted = admitting(&listener);
            let mut buffer = [0_u8; 64];
            rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
            let borrowed: Vec<_> = descriptors.iter().map(AsFd::as_fd).collect();
            let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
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
        let mut connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
        let (reply, held) = connection.exchange_holding(b"issue").unwrap();
        server.join().unwrap();
        assert_eq!(reply.as_ref(), b"issued");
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
        let mut connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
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
        let mut connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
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
    fn truncated_control_closes_installed_and_excess_descriptors() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let (readers, writers): (Vec<_>, Vec<_>) = (0..8).map(|_| pipe()).unzip();
        let server = answering_with(listener, b"reply", writers);
        let mut connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
        assert!(matches!(
            connection.exchange_holding(b"request"),
            Err(ClientError::Framing { what: REPLY })
        ));
        server.join().unwrap();
        for reader in readers {
            assert_eq!(read_after_last_close(&reader), Ok(0));
        }
    }

    #[test]
    fn uncertain_delivery_retires_the_socket_without_resending() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let server = admitting_service(listener);
        let mut connection = connect(
            &path,
            me(),
            Bounds {
                exchange: Duration::from_millis(50),
                ..BOUNDS
            },
            LARGEST,
        )
        .unwrap();
        let accepted = server.join().unwrap();
        assert!(matches!(
            connection.exchange(b"effect"),
            Err(ClientError::Timeout { what: REPLY })
        ));
        connection.largest_record = usize::MAX;
        assert!(matches!(
            connection.exchange(b"effect"),
            Err(ClientError::RetiredDeliveryUnknown)
        ));
        assert!(matches!(
            connection.exchange_holding(b"effect"),
            Err(ClientError::RetiredDeliveryUnknown)
        ));
        let mut record = [0_u8; 16];
        let receive = |bytes: &mut [u8]| {
            rustix::net::recv(&accepted, bytes, rustix::net::RecvFlags::DONTWAIT)
                .map(|(_, len)| len)
        };
        assert_eq!(receive(&mut record), Ok(6));
        assert_eq!(&record[..6], b"effect");
        assert_eq!(receive(&mut record), Ok(0));
    }

    #[test]
    fn a_service_that_closes_is_closed_and_not_an_empty_reply() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let server = std::thread::spawn(move || {
            let accepted = admitting(&listener);
            let mut buffer = [0_u8; 64];
            rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
            drop(accepted);
        });
        let mut connection = connect(&path, me(), BOUNDS, LARGEST).unwrap();
        assert!(matches!(
            connection.exchange(b"request"),
            Err(ClientError::Closed)
        ));
        server.join().unwrap();
    }

    /// A service that closes a connection it admitted, as one does at its
    /// idle bound, is told apart at the next request: the send is refused
    /// before anything is queued. The same request on a new connection
    /// reaches the service once.
    #[test]
    fn a_request_to_a_service_that_had_closed_is_not_delivered_and_is_asked_once_anew() {
        let directory = tempfile::tempdir().unwrap();
        let (listener, path) = listening(directory.path());
        let (closed, when_closed) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            drop(admitting(&listener));
            closed.send(()).unwrap();
            let accepted = admitting(&listener);
            let mut buffer = [0_u8; 64];
            let (_, len) =
                rustix::net::recv(&accepted, &mut buffer, rustix::net::RecvFlags::empty()).unwrap();
            rustix::net::send(accepted.as_fd(), b"reply", rustix::net::SendFlags::empty()).unwrap();
            buffer[..len].to_vec()
        });
        let mut idle = connect(&path, me(), BOUNDS, LARGEST).unwrap();
        when_closed.recv().unwrap();
        let refused = idle.exchange(b"request");
        assert!(
            matches!(refused, Err(ClientError::ClosedBeforeSend)),
            "{refused:?}"
        );
        assert_eq!(
            refused.unwrap_err().to_string(),
            "sending request: the service had closed the connection"
        );
        let mut anew = connect(&path, me(), BOUNDS, LARGEST).unwrap();
        assert_eq!(anew.exchange(b"request").unwrap().as_ref(), b"reply");
        assert_eq!(server.join().unwrap(), b"request");
    }
}
