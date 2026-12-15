//! The only `unsafe` syscall boundary of peer authentication.
//!
//! Each wrapper passes pointers to locally owned, correctly sized
//! storage and reports the kernel-written length so callers validate it.

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd};

use libc::{c_int, c_void, socklen_t};

use super::PeerError;
use super::abi;
use super::control::{self, ControlMessages};

/// Convert a buffer size to `socklen_t`.
pub(super) fn socklen(bytes: usize, operation: &'static str) -> Result<socklen_t, PeerError> {
    socklen_t::try_from(bytes).map_err(|_| PeerError::OutOfRange { field: operation })
}

/// Convert a kernel-written `socklen_t` back to `usize`.
pub(super) fn from_socklen(len: socklen_t, operation: &'static str) -> Result<usize, PeerError> {
    usize::try_from(len).map_err(|_| PeerError::OutOfRange { field: operation })
}

/// Checked conversion for libc-dependent message-header length types.
fn message_length<T, U>(length: T) -> Result<U, PeerError>
where
    U: TryFrom<T>,
{
    U::try_from(length).map_err(|_| PeerError::OutOfRange {
        field: "msg_controllen",
    })
}

/// `getsockopt(SOL_SOCKET, option)` into `buffer`, returning the length
/// the kernel wrote, or the raw OS error so callers can react to
/// `ERANGE`.
pub(super) fn getsockopt_bytes(
    socket: BorrowedFd<'_>,
    option: c_int,
    buffer: &mut [u8],
    operation: &'static str,
) -> Result<Result<usize, (io::Error, socklen_t)>, PeerError> {
    let mut len = socklen(buffer.len(), operation)?;
    #[expect(
        unsafe_code,
        reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
    )]
    // SAFETY: `buffer` is a live, exclusively borrowed allocation of
    // `len` bytes; the kernel writes at most `len` bytes and updates
    // `len`. `socket` is a valid borrowed descriptor.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            abi::SOL_SOCKET,
            option,
            buffer.as_mut_ptr().cast::<c_void>(),
            &raw mut len,
        )
    };
    if rc == 0 {
        Ok(Ok(from_socklen(len, operation)?))
    } else {
        Ok(Err((io::Error::last_os_error(), len)))
    }
}

/// `getsockopt(SOL_SOCKET, option)` for an `int`-valued option,
/// requiring the kernel to write exactly `sizeof(int)` bytes.
pub(super) fn getsockopt_int(
    socket: BorrowedFd<'_>,
    option: c_int,
    operation: &'static str,
) -> Result<c_int, PeerError> {
    let mut bytes = [0_u8; size_of::<c_int>()];
    match getsockopt_bytes(socket, option, &mut bytes, operation)? {
        Ok(written) if written == size_of::<c_int>() => Ok(c_int::from_ne_bytes(bytes)),
        Ok(written) => Err(PeerError::Length {
            operation,
            actual: written,
            expected: size_of::<c_int>(),
        }),
        Err((source, _)) => Err(PeerError::Io { operation, source }),
    }
}

/// `setsockopt(SOL_SOCKET, option, value)` for an `int`-valued option.
pub(super) fn setsockopt_int(
    socket: BorrowedFd<'_>,
    option: c_int,
    value: c_int,
    operation: &'static str,
) -> Result<(), PeerError> {
    let len = socklen(size_of::<c_int>(), operation)?;
    #[expect(
        unsafe_code,
        reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
    )]
    // SAFETY: `value` is a live local `int` of `len` bytes, which the
    // kernel reads; `socket` is a valid borrowed descriptor.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            abi::SOL_SOCKET,
            option,
            (&raw const value).cast::<c_void>(),
            len,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(PeerError::last_os(operation))
    }
}

// ============================================================================
// recvmsg
// ============================================================================

/// Control buffer: one `CMSG_SPACE(sizeof(int))` plus room for one
/// unexpected additional header, `cmsghdr`-aligned, so an unexpected
/// second message is visible instead of silently truncating.
pub(super) const CONTROL_BYTES: usize = 40;

/// `CMSG_SPACE(sizeof(int))`.
pub(super) const PIDFD_SPACE: usize = 24;

const _: () = assert!(CONTROL_BYTES >= PIDFD_SPACE + abi::CMSG_HEADER_LEN);
const _: () = assert!(CONTROL_BYTES.is_multiple_of(abi::CMSG_ALIGN));

#[repr(C, align(8))]
struct ControlBuffer([u8; CONTROL_BYTES]);

const _: () =
    assert!(std::mem::align_of::<ControlBuffer>() >= std::mem::align_of::<libc::cmsghdr>());

/// Ancillary bytes the kernel wrote for exactly one `recvmsg` call.
///
/// Fields are private and the only production constructor is
/// [`recv_record`], so holding a value proves kernel provenance: every
/// descriptor integer inside was installed in this process by that call
/// and has no other owner. [`ReceivedControl::adopt`] consumes it, so the
/// bytes are parsed exactly once.
pub(super) struct ReceivedControl {
    buffer: ControlBuffer,
    len: usize,
}

impl ReceivedControl {
    /// Take ownership of every enumerable descriptor.
    pub(super) fn adopt(self) -> ControlMessages {
        // `len <= CONTROL_BYTES` is established by `recv_record`; the empty
        // fallback is unreachable and fail-closed (zero messages rejects).
        let bytes = self.buffer.0.get(..self.len).unwrap_or(&[]);
        #[expect(
            unsafe_code,
            reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
        )]
        // SAFETY: `ReceivedControl` is constructed only by `recv_record`
        // from the kernel-written prefix of this buffer for one call
        // (`len <= CONTROL_BYTES` checked there), and `self` is consumed
        // here, so the bytes are parsed once.
        unsafe {
            control::adopt(bytes)
        }
    }

    /// Stand in for a kernel receive in tests. The caller transfers
    /// ownership of every descriptor encoded in `bytes`.
    #[cfg(test)]
    pub(super) fn for_test(bytes: &[u8]) -> Self {
        let mut buffer = ControlBuffer([0; CONTROL_BYTES]);
        buffer.0[..bytes.len()].copy_from_slice(bytes);
        Self {
            buffer,
            len: bytes.len(),
        }
    }
}

/// One `recvmsg` result.
pub(super) struct ReceivedRecord {
    /// Data bytes written into the caller's buffer.
    pub(super) data_len: usize,
    /// Returned `msg_flags`.
    pub(super) flags: c_int,
    /// Returned ancillary bytes, not yet adopted.
    pub(super) control: ReceivedControl,
}

/// `recvmsg(MSG_CMSG_CLOEXEC)` of one record into `buffer`, retrying
/// `EINTR`.
pub(super) fn recv_record(
    socket: BorrowedFd<'_>,
    buffer: &mut [u8],
) -> Result<ReceivedRecord, PeerError> {
    let mut control = ControlBuffer([0; CONTROL_BYTES]);
    loop {
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast::<c_void>(),
            iov_len: buffer.len(),
        };
        #[expect(
            unsafe_code,
            reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
        )]
        // SAFETY: `msghdr` is plain data; all-zero is a valid value
        // (null name, no iovecs, no control, zero flags).
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        header.msg_iov = &raw mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.0.as_mut_ptr().cast::<c_void>();
        header.msg_controllen = message_length(CONTROL_BYTES)?;

        #[expect(
            unsafe_code,
            reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
        )]
        // SAFETY: `header` points to one iovec over the exclusively
        // borrowed `buffer` and to the exclusively owned, aligned
        // `control` buffer of `CONTROL_BYTES`; both outlive the call.
        let received =
            unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut header, libc::MSG_CMSG_CLOEXEC) };
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(PeerError::Io {
                operation: "recvmsg",
                source: error,
            });
        }
        let data_len =
            usize::try_from(received).map_err(|_| PeerError::OutOfRange { field: "recvmsg" })?;
        let len: usize = message_length(header.msg_controllen)?;
        if len > CONTROL_BYTES {
            // The kernel never writes past the supplied length; a larger
            // value cannot be parsed safely.
            return Err(PeerError::OutOfRange {
                field: "msg_controllen",
            });
        }
        return Ok(ReceivedRecord {
            data_len,
            flags: header.msg_flags,
            control: ReceivedControl {
                buffer: control,
                len,
            },
        });
    }
}

// ============================================================================
// send
// ============================================================================

/// One `send(MSG_NOSIGNAL)`, retrying `EINTR`; returns bytes accepted.
pub(super) fn send_once(socket: BorrowedFd<'_>, record: &[u8]) -> Result<usize, io::Error> {
    loop {
        #[expect(
            unsafe_code,
            reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
        )]
        // SAFETY: `record` is a live borrowed slice of `record.len()`
        // bytes; `socket` is a valid borrowed descriptor.
        let sent = unsafe {
            libc::send(
                socket.as_raw_fd(),
                record.as_ptr().cast::<c_void>(),
                record.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        return usize::try_from(sent).map_err(|_| io::Error::from(io::ErrorKind::InvalidData));
    }
}

/// `ioctl(pidfd, PIDFD_GET_INFO, info)`.
pub(super) fn pidfd_get_info(
    pidfd: BorrowedFd<'_>,
    info: &mut abi::PidfdInfo,
) -> Result<(), PeerError> {
    #[expect(
        unsafe_code,
        reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
    )]
    // SAFETY: `info` is an exclusively borrowed `#[repr(C)]`
    // `struct pidfd_info` of exactly `PIDFD_INFO_SIZE` bytes, the size
    // encoded in the request number; the kernel copies at most that
    // many bytes. `pidfd` is a valid borrowed descriptor.
    let rc = unsafe {
        libc::ioctl(
            pidfd.as_raw_fd(),
            abi::pidfd_get_info_request(),
            std::ptr::from_mut::<abi::PidfdInfo>(info),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(PeerError::last_os("ioctl(PIDFD_GET_INFO)"))
    }
}
