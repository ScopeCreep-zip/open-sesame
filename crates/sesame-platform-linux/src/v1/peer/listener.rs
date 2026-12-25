//! systemd-activated `SOCK_SEQPACKET` listener: adoption and validation.
//!
//! Activation protocol (`sd_listen_fds(3)`, `sd-daemon.c`): descriptors
//! start at fd 3, `LISTEN_PID` names the receiving process,
//! `LISTEN_FDS` counts them, `LISTEN_FDNAMES` names them. The service
//! must set close-on-exec and validate each descriptor itself.
//!
//! The expected name and path are parameters: product identity belongs
//! to the caller, not to this platform crate.
//!
//! The service sets the record-passing options itself, with
//! [`hold_options`]. systemd 258 introduced the unit settings that set
//! them, `PassPIDFD=` and `AcceptFileDescriptors=`. An older service
//! manager ignores both keys. Every version ignores a failure to set an
//! option: `socket_apply_socket_options` in systemd's `src/core/socket.c`
//! logs it and goes on. The listener the service is handed can therefore
//! have the kernel's defaults.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use libc::c_int;

use super::PeerError;
use super::abi;
use super::sys;

/// First activation descriptor (`SD_LISTEN_FDS_START`).
const LISTEN_FDS_START: c_int = 3;

/// Required socket node mode (`SocketMode=0666`).
pub const SOCKET_MODE: u32 = 0o666;

const ACTIVATION_VARIABLES: [&str; 4] = [
    "LISTEN_PID",
    "LISTEN_PIDFDID",
    "LISTEN_FDS",
    "LISTEN_FDNAMES",
];

/// Why the activated listener is unusable. Every variant is fatal at
/// startup; there is no fallback transport.
#[derive(thiserror::Error)]
pub enum ListenerError {
    #[error("socket activation variable {0} is missing or not UTF-8")]
    MissingVariable(&'static str),
    #[error("LISTEN_PID is not this process ({expected})")]
    WrongProcess { actual: String, expected: u32 },
    #[error("LISTEN_PIDFDID is not this process's pidfs identity ({expected})")]
    WrongProcessIdentity { actual: String, expected: u64 },
    #[error("LISTEN_FDS must specify exactly one descriptor")]
    DescriptorCount(String),
    #[error("activation descriptor name does not match {}", .expected.escape_debug())]
    WrongName { actual: String, expected: String },
    #[error("activation descriptor 3 is not open")]
    NotOpen(#[source] io::Error),
    #[error("listener is not AF_UNIX")]
    NotUnix,
    #[error("listener is not SOCK_SEQPACKET")]
    NotSeqpacket,
    #[error("listener is not listening")]
    NotListening,
    #[error("listener is not close-on-exec")]
    NotCloexec,
    #[error("listener is bound to an abstract or unnamed address")]
    NotFilesystem,
    #[error("listener is bound outside the expected socket path {}", .expected.as_os_str().as_bytes().escape_ascii())]
    WrongPath { actual: PathBuf, expected: PathBuf },
    #[error("socket path {}: {reason}", .path.as_os_str().as_bytes().escape_ascii())]
    UnsafeCustody { path: PathBuf, reason: &'static str },
    #[error("socket path {}: cannot be inspected", .path.as_os_str().as_bytes().escape_ascii())]
    Inspection {
        path: PathBuf,
        #[source]
        cause: sesame_types::v1::PrivateCause,
    },
    #[error("socket option {option} is {actual}, required {required}")]
    WrongOption {
        option: &'static str,
        actual: c_int,
        required: c_int,
    },
    #[error("socket option {option} is unsupported by this kernel")]
    UnsupportedOption {
        option: &'static str,
        #[source]
        source: PeerError,
    },
    #[error(transparent)]
    Peer(#[from] PeerError),
}

impl std::fmt::Debug for ListenerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Adopt the single socket-activation descriptor and consume the
/// activation environment.
///
/// # Safety
///
/// Must be called at most once, while the process is single-threaded
/// (it removes environment variables), and before any other code takes
/// ownership of descriptor 3.
///
/// # Errors
///
/// Missing or inconsistent activation state.
#[expect(
    unsafe_code,
    reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
)]
#[expect(
    clippy::disallowed_methods,
    reason = "LISTEN_PID, LISTEN_PIDFDID, LISTEN_FDS and LISTEN_FDNAMES are sd_listen_fds(3)'s; this function is their one reader"
)]
pub unsafe fn take_activated_listener(expected_name: &str) -> Result<OwnedFd, ListenerError> {
    let [listen_pid, listen_pidfdid, listen_fds, listen_fdnames] =
        ACTIVATION_VARIABLES.map(|name| std::env::var(name).ok());
    for name in ACTIVATION_VARIABLES {
        // SAFETY: the caller guarantees single-threaded execution.
        unsafe { std::env::remove_var(name) };
    }
    let own = OwnProcess {
        pid: std::process::id(),
        pidfs_inode: own_pidfs_inode()?,
    };
    check_activation(
        &Activation {
            listen_pid,
            listen_pidfdid,
            listen_fds,
            listen_fdnames,
        },
        own,
        expected_name,
    )?;

    // SAFETY: F_GETFD only queries descriptor flags.
    if unsafe { libc::fcntl(LISTEN_FDS_START, libc::F_GETFD) } == -1 {
        return Err(ListenerError::NotOpen(io::Error::last_os_error()));
    }
    // SAFETY: the activation protocol hands descriptor 3 to this
    // process; the environment naming it was consumed above, and the
    // caller guarantees no other owner.
    let listener = unsafe { OwnedFd::from_raw_fd(LISTEN_FDS_START) };
    rustix::io::fcntl_setfd(&listener, rustix::io::FdFlags::CLOEXEC).map_err(|errno| {
        ListenerError::Peer(PeerError::Io {
            operation: "fcntl(listener, F_SETFD, FD_CLOEXEC)",
            source: errno.into(),
        })
    })?;
    Ok(listener)
}

/// Activation environment as read, before interpretation.
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::struct_field_names,
    reason = "each field is the sd_listen_fds(3) variable of its name (LISTEN_PID, LISTEN_FDS, ...)"
)]
struct Activation {
    listen_pid: Option<String>,
    listen_pidfdid: Option<String>,
    listen_fds: Option<String>,
    listen_fdnames: Option<String>,
}

/// This process's identity for comparison with the activation
/// environment.
#[derive(Debug, Clone, Copy)]
struct OwnProcess {
    pid: u32,
    pidfs_inode: u64,
}

/// pidfs inode of this process, from `pidfd_open(getpid())`.
fn own_pidfs_inode() -> Result<u64, ListenerError> {
    let pidfd = rustix::process::pidfd_open(
        rustix::process::getpid(),
        rustix::process::PidfdFlags::empty(),
    )
    .map_err(io_error("pidfd_open(self)"))?;
    Ok(super::credentials::pidfs_inode(std::os::fd::AsFd::as_fd(
        &pidfd,
    ))?)
}

/// Interpret the activation environment (`sd-daemon.c`
/// `sd_listen_fds`): `LISTEN_PID` must name this process; when the
/// manager supplies `LISTEN_PIDFDID` it must equal this process's pidfs
/// inode, closing the PID-reuse window; exactly one descriptor, carrying
/// the expected name. The name is correlation only, not authority.
fn check_activation(
    activation: &Activation,
    own: OwnProcess,
    expected_name: &str,
) -> Result<(), ListenerError> {
    let listen_pid = activation
        .listen_pid
        .clone()
        .ok_or(ListenerError::MissingVariable("LISTEN_PID"))?;
    if listen_pid.parse::<u32>().ok() != Some(own.pid) {
        return Err(ListenerError::WrongProcess {
            actual: listen_pid,
            expected: own.pid,
        });
    }
    if let Some(pidfdid) = &activation.listen_pidfdid
        && pidfdid.parse::<u64>().ok() != Some(own.pidfs_inode)
    {
        return Err(ListenerError::WrongProcessIdentity {
            actual: pidfdid.clone(),
            expected: own.pidfs_inode,
        });
    }
    let listen_fds = activation
        .listen_fds
        .clone()
        .ok_or(ListenerError::MissingVariable("LISTEN_FDS"))?;
    if listen_fds.parse::<u32>().ok() != Some(1) {
        return Err(ListenerError::DescriptorCount(listen_fds));
    }
    let listen_fdnames = activation
        .listen_fdnames
        .clone()
        .ok_or(ListenerError::MissingVariable("LISTEN_FDNAMES"))?;
    if listen_fdnames != expected_name {
        return Err(ListenerError::WrongName {
            actual: listen_fdnames,
            expected: expected_name.to_owned(),
        });
    }
    Ok(())
}

/// Validate the listener before the first `accept`, hold it to the
/// record-passing options with [`hold_options`], and return how it was
/// held: the options its service manager left at the kernel's defaults,
/// and the ones this kernel lacks.
///
/// # Errors
///
/// Any deviation in socket kind, state, address or filesystem custody, or
/// a required option the kernel lacks or does not take.
pub fn validate(
    listener: BorrowedFd<'_>,
    expected_path: &Path,
) -> Result<HeldOptions, ListenerError> {
    if rustix::net::sockopt::socket_domain(listener).map_err(io_error("getsockopt(SO_DOMAIN)"))?
        != rustix::net::AddressFamily::UNIX
    {
        return Err(ListenerError::NotUnix);
    }
    if rustix::net::sockopt::socket_type(listener).map_err(io_error("getsockopt(SO_TYPE)"))?
        != rustix::net::SocketType::SEQPACKET
    {
        return Err(ListenerError::NotSeqpacket);
    }
    if !rustix::net::sockopt::socket_acceptconn(listener)
        .map_err(io_error("getsockopt(SO_ACCEPTCONN)"))?
    {
        return Err(ListenerError::NotListening);
    }
    let flags = rustix::io::fcntl_getfd(listener).map_err(io_error("fcntl(F_GETFD)"))?;
    if !flags.contains(rustix::io::FdFlags::CLOEXEC) {
        return Err(ListenerError::NotCloexec);
    }

    let bound = bound_path(listener)?;
    if bound != expected_path {
        return Err(ListenerError::WrongPath {
            actual: bound,
            expected: expected_path.to_owned(),
        });
    }
    validate_custody(expected_path)?;

    hold_options(listener)
}

/// One record-passing option of the service's sockets.
struct SocketOption {
    option: c_int,
    name: &'static str,
    value: c_int,
    /// Whether the service does not run without it. An option that is
    /// not required is held where the kernel has it and reported where it
    /// does not.
    required: bool,
}

/// What every socket of the service holds: each record carries its
/// sender's pidfd, and no descriptor, credential or security label is
/// passed.
///
/// `SO_PASSRIGHTS`, which Linux 6.16 introduced, refuses a descriptor at
/// its sender. On an older kernel a descriptor reaches the receiver, which
/// adopts and closes every record's control data and then refuses the
/// record. The service runs on such a kernel and reports the option in
/// [`HeldOptions::unsupported`].
const OPTIONS: [SocketOption; 4] = [
    SocketOption {
        option: abi::SO_PASSPIDFD,
        name: "SO_PASSPIDFD",
        value: 1,
        required: true,
    },
    SocketOption {
        option: abi::SO_PASSRIGHTS,
        name: SO_PASSRIGHTS,
        value: 0,
        required: false,
    },
    SocketOption {
        option: abi::SO_PASSCRED,
        name: "SO_PASSCRED",
        value: 0,
        required: true,
    },
    SocketOption {
        option: abi::SO_PASSSEC,
        name: "SO_PASSSEC",
        value: 0,
        required: true,
    },
];

/// The name of the option that refuses a descriptor at its sender.
pub const SO_PASSRIGHTS: &str = "SO_PASSRIGHTS";

/// How a socket was held to the record-passing options.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HeldOptions {
    /// The options set here: the ones the socket did not have.
    pub set: Vec<&'static str>,
    /// The options this kernel has no such thing as, none of them
    /// required.
    pub unsupported: Vec<&'static str>,
}

/// Hold `socket`, the listener or a connection accepted from it, to the
/// record-passing options, and return how it was held: `SO_PASSPIDFD`
/// set, and `SO_PASSRIGHTS`, `SO_PASSCRED` and `SO_PASSSEC` clear.
///
/// An option that reads otherwise is set and read back. A listener has
/// the kernel's defaults where its service manager predates the unit
/// settings that state the options. A connection has what its listener
/// had when the peer called `connect()`, as `unix_stream_connect` of
/// `net/unix/af_unix.c` copies them, so one queued before the listener
/// was held has the defaults too. The kernel attaches the sender's
/// credentials to every record sent to a connection nothing has accepted
/// yet, so a record sent before the accept is received with the pidfd
/// once the connection is held. A record sent between the accept and the
/// hold carries none and is refused: its connection closes, and its peer
/// connects again to a listener that is held.
///
/// # Errors
///
/// The kernel has no such required option, refuses to set an option, or
/// reads back another value.
pub fn hold_options(socket: BorrowedFd<'_>) -> Result<HeldOptions, ListenerError> {
    let mut held = HeldOptions::default();
    for SocketOption {
        option,
        name,
        value,
        required,
    } in OPTIONS
    {
        match require_option(socket, option, name, value) {
            Ok(()) => {}
            Err(ListenerError::WrongOption { .. }) => {
                sys::setsockopt_int(socket, option, value, name)?;
                require_option(socket, option, name, value)?;
                held.set.push(name);
            }
            Err(ListenerError::UnsupportedOption { .. }) if !required => {
                held.unsupported.push(name);
            }
            Err(unsupported) => return Err(unsupported),
        }
    }
    Ok(held)
}

fn io_error(operation: &'static str) -> impl FnOnce(rustix::io::Errno) -> ListenerError {
    move |errno| {
        ListenerError::Peer(PeerError::Io {
            operation,
            source: errno.into(),
        })
    }
}

fn require_option(
    listener: BorrowedFd<'_>,
    option: c_int,
    name: &'static str,
    required: c_int,
) -> Result<(), ListenerError> {
    let actual = sys::getsockopt_int(listener, option, name).map_err(|source| {
        ListenerError::UnsupportedOption {
            option: name,
            source,
        }
    })?;
    // Boolean options read back as 0 or 1.
    if (actual != 0) != (required != 0) {
        return Err(ListenerError::WrongOption {
            option: name,
            actual,
            required,
        });
    }
    Ok(())
}

/// Filesystem path the listener is bound to.
fn bound_path(listener: BorrowedFd<'_>) -> Result<PathBuf, ListenerError> {
    let mut address = libc::sockaddr_un {
        sun_family: 0,
        sun_path: [0; 108],
    };
    let mut len = sys::socklen(size_of::<libc::sockaddr_un>(), "getsockname")?;
    #[expect(
        unsafe_code,
        reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
    )]
    // SAFETY: `address` is an exclusively borrowed `sockaddr_un` of
    // `len` bytes; the kernel writes at most `len` bytes.
    let rc = unsafe {
        libc::getsockname(
            listener.as_raw_fd(),
            (&raw mut address).cast::<libc::sockaddr>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(PeerError::last_os("getsockname").into());
    }
    let len = sys::from_socklen(len, "getsockname")?;
    let path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
    if c_int::from(address.sun_family) != libc::AF_UNIX || len <= path_offset {
        return Err(ListenerError::NotFilesystem);
    }
    let path_len = (len - path_offset).min(address.sun_path.len());
    let raw: Vec<u8> = address
        .sun_path
        .iter()
        .take(path_len)
        .map(|c| u8::from_ne_bytes(c.to_ne_bytes()))
        .take_while(|b| *b != 0)
        .collect();
    if raw.is_empty() {
        return Err(ListenerError::NotFilesystem);
    }
    Ok(PathBuf::from(OsStr::from_bytes(&raw)))
}

/// Socket node: root-owned socket, mode exactly 0666, not a symlink.
/// Every ancestor: a root-owned directory, not a symlink, not group- or
/// world-writable.
///
/// The socket is reachable by every local user so the unprivileged CLI
/// can connect. Reachability grants nothing: authentication is the
/// kernel's connect-time credentials, authorization the installed
/// default-deny policy. What must not be possible is replacing or
/// unlinking the node, which root-owned non-writable ancestors prevent.
fn validate_custody(path: &Path) -> Result<(), ListenerError> {
    let unsafe_path = |path: &Path, reason| ListenerError::UnsafeCustody {
        path: path.to_owned(),
        reason,
    };
    if !path.is_absolute() {
        return Err(unsafe_path(path, "not absolute"));
    }
    let inspect = |path: &Path| {
        fs::symlink_metadata(path).map_err(|error| ListenerError::Inspection {
            path: path.to_owned(),
            cause: sesame_types::v1::PrivateCause::new(error),
        })
    };
    let node = inspect(path)?;
    if !node.file_type().is_socket() {
        return Err(unsafe_path(path, "is not a socket"));
    }
    if node.uid() != 0 {
        return Err(unsafe_path(path, "is not owned by root"));
    }
    if node.mode() & 0o7777 != SOCKET_MODE {
        return Err(unsafe_path(path, "mode is not 0666"));
    }
    let mut ancestor = path.parent();
    while let Some(directory) = ancestor {
        let metadata = inspect(directory)?;
        if !metadata.file_type().is_dir() {
            return Err(unsafe_path(directory, "is not a directory"));
        }
        if metadata.uid() != 0 {
            return Err(unsafe_path(directory, "is not owned by root"));
        }
        if metadata.mode() & 0o022 != 0 {
            return Err(unsafe_path(directory, "is group- or world-writable"));
        }
        ancestor = directory.parent();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;

    #[test]
    fn stream_socket_is_rejected() {
        let socket = rustix::net::socket_with(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        assert!(matches!(
            validate(socket.as_fd(), Path::new("/run/x.sock")),
            Err(ListenerError::NotSeqpacket)
        ));
    }

    #[test]
    fn unbound_non_listening_seqpacket_is_rejected() {
        let socket = rustix::net::socket_with(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        assert!(matches!(
            validate(socket.as_fd(), Path::new("/run/x.sock")),
            Err(ListenerError::NotListening)
        ));
    }

    #[test]
    fn listener_bound_elsewhere_is_rejected_before_custody() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("helper.sock");
        let socket = listening_seqpacket(directory.path());
        assert!(matches!(
            validate(socket.as_fd(), Path::new("/run/other.sock")),
            Err(ListenerError::WrongPath { .. })
        ));
        assert_eq!(bound_path(socket.as_fd()).unwrap(), path);
    }

    #[test]
    fn custody_diagnostics_escape_native_bytes_and_retain_inspection_errno() {
        let path = Path::new(OsStr::from_bytes(b"relative\n\x1b\xff\\socket"));
        let unsafe_path = validate_custody(path).unwrap_err();
        let escaped = r"socket path relative\n\x1b\xff\\socket: not absolute";
        assert_eq!(unsafe_path.to_string(), escaped);
        assert_eq!(format!("{unsafe_path:?}"), escaped);
        let directory = tempfile::tempdir().unwrap();
        let absent = directory.path().join(path);
        let failure = validate_custody(&absent).unwrap_err();
        assert_eq!(
            sesame_types::v1::PrivateCause::errno(&failure),
            Some(libc::ENOENT)
        );
        assert!(
            failure
                .to_string()
                .ends_with(r"relative\n\x1b\xff\\socket: cannot be inspected")
        );
        let wrong = ListenerError::WrongPath {
            actual: "private-marker".into(),
            expected: absent,
        };
        for rendered in [wrong.to_string(), format!("{wrong:?}")] {
            assert!(!rendered.contains("private-marker"));
            assert!(!rendered.chars().any(char::is_control));
        }
    }

    #[test]
    fn relative_path_custody_is_rejected() {
        assert!(matches!(
            validate_custody(Path::new("relative.sock")),
            Err(ListenerError::UnsafeCustody {
                reason: "not absolute",
                ..
            })
        ));
    }

    fn listening_seqpacket(directory: &Path) -> OwnedFd {
        let socket = rustix::net::socket_with(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let address = rustix::net::SocketAddrUnix::new(directory.join("helper.sock")).unwrap();
        rustix::net::bind(&socket, &address).unwrap();
        rustix::net::listen(&socket, 1).unwrap();
        socket
    }

    #[test]
    fn default_listener_options_fail_readback() {
        let directory = tempfile::tempdir().unwrap();
        let socket = listening_seqpacket(directory.path());
        // Kernel defaults: SO_PASSPIDFD off, SO_PASSRIGHTS on.
        assert!(matches!(
            require_option(socket.as_fd(), abi::SO_PASSPIDFD, "SO_PASSPIDFD", 1),
            Err(ListenerError::WrongOption {
                option: "SO_PASSPIDFD",
                actual: 0,
                required: 1
            })
        ));
        assert!(matches!(
            require_option(socket.as_fd(), abi::SO_PASSRIGHTS, "SO_PASSRIGHTS", 0),
            Err(ListenerError::WrongOption {
                option: "SO_PASSRIGHTS",
                required: 0,
                ..
            })
        ));
    }

    /// A listener the service manager left at the kernel's defaults is
    /// held to the options, naming the ones set; a listener that has them
    /// is left as it is; an option set against them is set back.
    #[test]
    fn a_listener_is_held_to_the_options_whoever_set_them() {
        let directory = tempfile::tempdir().unwrap();
        let socket = listening_seqpacket(directory.path());
        let held = hold_options(socket.as_fd()).unwrap();
        assert_eq!(held.set, ["SO_PASSPIDFD", SO_PASSRIGHTS]);
        assert_eq!(held.unsupported, Vec::<&str>::new());
        for SocketOption {
            option,
            name,
            value,
            ..
        } in OPTIONS
        {
            require_option(socket.as_fd(), option, name, value).unwrap();
        }
        assert_eq!(
            hold_options(socket.as_fd()).unwrap(),
            HeldOptions::default()
        );
        // Only the option that refuses a descriptor at its sender is one
        // the service runs without.
        let optional: Vec<&str> = OPTIONS
            .iter()
            .filter(|option| !option.required)
            .map(|option| option.name)
            .collect();
        assert_eq!(optional, [SO_PASSRIGHTS]);
        sys::setsockopt_int(socket.as_fd(), abi::SO_PASSCRED, 1, "SO_PASSCRED").unwrap();
        assert!(matches!(
            require_option(socket.as_fd(), abi::SO_PASSCRED, "SO_PASSCRED", 0),
            Err(ListenerError::WrongOption {
                option: "SO_PASSCRED",
                ..
            })
        ));
        assert_eq!(hold_options(socket.as_fd()).unwrap().set, ["SO_PASSCRED"]);
    }

    /// The connection that activates the service is queued, and its first
    /// record sent, before the service holds its listener: it has the
    /// kernel's defaults whatever the listener is held to afterwards. Held
    /// itself before its first receive, that record carries its sender's
    /// pidfd; not held, it carries none.
    #[test]
    fn a_connection_queued_before_the_listener_was_held_is_held_itself() {
        let received_pidfd = |hold_connection: bool| {
            let directory = tempfile::tempdir().unwrap();
            let listener = listening_seqpacket(directory.path());
            let client = rustix::net::socket_with(
                rustix::net::AddressFamily::UNIX,
                rustix::net::SocketType::SEQPACKET,
                rustix::net::SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            let address =
                rustix::net::SocketAddrUnix::new(directory.path().join("helper.sock")).unwrap();
            rustix::net::connect(&client, &address).unwrap();
            assert_eq!(sys::send_once(client.as_fd(), b"hello").unwrap(), 5);
            hold_options(listener.as_fd()).unwrap();
            let connection =
                rustix::net::accept_with(&listener, rustix::net::SocketFlags::CLOEXEC).unwrap();
            if hold_connection {
                assert_eq!(
                    hold_options(connection.as_fd()).unwrap().set,
                    ["SO_PASSPIDFD", SO_PASSRIGHTS]
                );
            }
            let mut buffer = [0_u8; 16];
            let record = sys::recv_record(connection.as_fd(), &mut buffer).unwrap();
            assert_eq!(&buffer[..record.data_len], b"hello");
            record.control.adopt().into_single_pidfd()
        };
        let pidfd = received_pidfd(true).expect("the queued record carries its sender's pidfd");
        assert_eq!(
            super::super::credentials::pidfs_inode(pidfd.as_fd()).unwrap(),
            own_pidfs_inode().unwrap()
        );
        assert!(received_pidfd(false).is_err());
    }

    const OWN: OwnProcess = OwnProcess {
        pid: 4242,
        pidfs_inode: 777,
    };

    fn activation(pid: &str, pidfdid: Option<&str>, fds: &str, names: &str) -> Activation {
        Activation {
            listen_pid: Some(pid.into()),
            listen_pidfdid: pidfdid.map(Into::into),
            listen_fds: Some(fds.into()),
            listen_fdnames: Some(names.into()),
        }
    }

    #[test]
    fn activation_for_this_process_is_accepted() {
        check_activation(
            &activation("4242", Some("777"), "1", "workspace-helper"),
            OWN,
            "workspace-helper",
        )
        .unwrap();
        check_activation(
            &activation("4242", None, "1", "workspace-helper"),
            OWN,
            "workspace-helper",
        )
        .unwrap();
    }

    #[test]
    fn activation_mismatches_are_rejected() {
        let name = "workspace-helper";
        for supplied in [
            activation("private-marker", None, "1", name),
            activation("4242", Some("private-marker"), "1", name),
            activation("4242", None, "private-marker", name),
            activation("4242", None, "1", "private-marker"),
        ] {
            let failure = check_activation(&supplied, OWN, name).unwrap_err();
            assert!(!format!("{failure} {failure:?}").contains("private-marker"));
        }
        let error = check_activation(&activation("4242", None, "1", "private-marker"), OWN, name)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "activation descriptor name does not match workspace-helper"
        );
        assert!(matches!(
            check_activation(&activation("4243", None, "1", name), OWN, name),
            Err(ListenerError::WrongProcess { .. })
        ));
        assert!(matches!(
            check_activation(&activation("4242", Some("778"), "1", name), OWN, name),
            Err(ListenerError::WrongProcessIdentity { expected: 777, .. })
        ));
        assert!(matches!(
            check_activation(&activation("4242", None, "2", name), OWN, name),
            Err(ListenerError::DescriptorCount(_))
        ));
        assert!(matches!(
            check_activation(&activation("4242", None, "1", "other"), OWN, name),
            Err(ListenerError::WrongName { .. })
        ));
        assert!(matches!(
            check_activation(&Activation::default(), OWN, name),
            Err(ListenerError::MissingVariable("LISTEN_PID"))
        ));
    }

    #[test]
    fn own_pidfs_inode_matches_peer_capture() {
        let (server, peer_guard) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let captured = super::super::credentials::capture(server.as_fd()).unwrap();
        drop(peer_guard);
        assert_eq!(own_pidfs_inode().unwrap(), captured.pidfs_inode());
    }
}
