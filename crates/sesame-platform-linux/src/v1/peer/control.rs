//! Bounds-checked ancillary-data parsing for received records.
//!
//! The kernel's `CMSG_NXTHDR` validates only that the next *header* fits;
//! the caller must check that each `cmsg_len` lies inside the returned
//! control length before reading data (`include/linux/socket.h`,
//! `__cmsg_nxthdr`). This parser performs every check itself with
//! checked arithmetic, and adopts every descriptor it can enumerate into
//! an [`OwnedFd`] before any accept/reject decision, so every rejection
//! path closes them.
//!
//! Consumption is exact: each message occupies `CMSG_ALIGN(cmsg_len)`
//! bytes whose alignment padding is zero, and the parser must end exactly
//! at the returned control length. The kernel's `put_cmsg` advances by
//! `CMSG_SPACE` clamped to the remaining buffer (`net/core/scm.c`), so the
//! only legitimate short form is a final message whose padding was cut
//! by the end of the buffer; that is accepted. Any additional trailing
//! byte, zero or not, is malformed.
//!
//! Descriptors hidden by ancillary truncation (`MSG_CTRUNC`) are not in
//! the returned bytes and cannot be enumerated here; the listener's
//! `SO_PASSRIGHTS = 0` prevents rights transfer at the sender.
//!
//! This module is private to [`super`]. Its only entry point,
//! [`adopt`], is reached from `sys::ReceivedControl`, whose values only
//! the `recvmsg` syscall wrapper constructs.

use std::mem::{offset_of, size_of};
use std::os::fd::{FromRawFd, OwnedFd};

use libc::c_int;

use super::abi::{self, CMSG_ALIGN, CMSG_HEADER_LEN, SCM_PIDFD_LEN};

const LEN_OFFSET: usize = offset_of!(libc::cmsghdr, cmsg_len);
const LEVEL_OFFSET: usize = offset_of!(libc::cmsghdr, cmsg_level);
const TYPE_OFFSET: usize = offset_of!(libc::cmsghdr, cmsg_type);

const _: () = assert!(LEN_OFFSET == 0);
const _: () = assert!(LEVEL_OFFSET == size_of::<usize>());
const _: () = assert!(TYPE_OFFSET == LEVEL_OFFSET + size_of::<c_int>());
const _: () = assert!(CMSG_ALIGN.is_power_of_two());
const _: () = assert!(CMSG_HEADER_LEN == size_of::<libc::cmsghdr>());

/// One parsed control message. Private: callers receive only validated
/// outputs.
#[derive(Debug)]
enum ControlMessage {
    /// `(SOL_SOCKET, SCM_PIDFD)`.
    Pidfd { cmsg_len: usize, fds: Vec<OwnedFd> },
    /// `(SOL_SOCKET, SCM_RIGHTS)`; descriptors are held only to be closed.
    Rights {
        #[expect(
            dead_code,
            reason = "never read: the descriptors are owned here so that dropping the message closes them"
        )]
        fds: Vec<OwnedFd>,
    },
    /// Any other level/type; its payload is not interpreted.
    Other { level: c_int, kind: c_int },
}

/// All control messages of one `recvmsg` result, with every enumerable
/// descriptor owned. Dropping closes them.
#[derive(Debug)]
pub(super) struct ControlMessages {
    messages: Vec<ControlMessage>,
    malformed: bool,
}

/// Why a record's ancillary data is not exactly one connector pidfd.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ControlError {
    #[error("control data is malformed")]
    Malformed,
    #[error("record carries {actual} control messages, expected exactly one")]
    MessageCount { actual: usize },
    #[error("record carries descriptors (SCM_RIGHTS)")]
    Rights,
    #[error("record carries unexpected control message level {level} type {kind}")]
    Unexpected { level: c_int, kind: c_int },
    #[error("SCM_PIDFD message length {actual} is not CMSG_LEN(sizeof(int)) = {expected}")]
    PidfdLength { actual: usize, expected: usize },
    #[error("SCM_PIDFD carries {actual} descriptors, expected exactly one")]
    PidfdDescriptorCount { actual: usize },
}

/// Parse control data returned by `recvmsg`, adopting every descriptor
/// carried in `SCM_PIDFD` and `SCM_RIGHTS` messages.
///
/// # Safety
///
/// `control` must be exactly the first `msg_controllen` bytes the kernel
/// wrote into this process's control buffer for one `recvmsg` call, not
/// previously parsed. Every `int` in an `SCM_PIDFD` or `SCM_RIGHTS`
/// payload is then a descriptor the kernel installed in this process
/// with no other owner. `sys::ReceivedControl::adopt` is the only
/// production caller and upholds this by construction.
#[expect(
    unsafe_code,
    reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
)]
pub(super) unsafe fn adopt(control: &[u8]) -> ControlMessages {
    let mut messages = Vec::new();
    let mut malformed = false;
    let mut offset = 0_usize;

    while offset < control.len() {
        let Some(step) = parse_one(control, offset, &mut messages) else {
            malformed = true;
            break;
        };
        match step {
            Step::Continue(next) => offset = next,
            Step::Malformed => {
                malformed = true;
                break;
            }
        }
    }

    ControlMessages {
        messages,
        malformed,
    }
}

enum Step {
    Continue(usize),
    Malformed,
}

/// Parse the message at `offset`, pushing it (with adopted descriptors)
/// before returning. `None` signals arithmetic that cannot be
/// represented, which is malformed.
#[expect(
    unsafe_code,
    reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
)]
fn parse_one(control: &[u8], offset: usize, messages: &mut Vec<ControlMessage>) -> Option<Step> {
    let header_end = offset.checked_add(CMSG_HEADER_LEN)?;
    if header_end > control.len() {
        // A partial header is malformed whether or not its bytes are zero.
        return Some(Step::Malformed);
    }
    let cmsg_len = read_usize(control, offset.checked_add(LEN_OFFSET)?)?;
    let level = read_int(control, offset.checked_add(LEVEL_OFFSET)?)?;
    let kind = read_int(control, offset.checked_add(TYPE_OFFSET)?)?;
    if cmsg_len < CMSG_HEADER_LEN {
        return Some(Step::Malformed);
    }
    let message_end = offset.checked_add(cmsg_len)?;
    if message_end > control.len() {
        return Some(Step::Malformed);
    }
    let aligned_end = offset.checked_add(align_up(cmsg_len)?)?;
    let payload = control.get(header_end..message_end)?;

    let mut step_malformed = false;
    let carries_fds =
        level == abi::SOL_SOCKET && (kind == abi::SCM_PIDFD || kind == abi::SCM_RIGHTS);
    if carries_fds {
        if payload.len() % size_of::<c_int>() != 0 {
            step_malformed = true;
        }
        let mut fds = Vec::with_capacity(payload.len() / size_of::<c_int>());
        for chunk in payload.chunks_exact(size_of::<c_int>()) {
            let raw = c_int::from_ne_bytes(<[u8; size_of::<c_int>()]>::try_from(chunk).ok()?);
            if raw < 0 {
                step_malformed = true;
                continue;
            }
            // SAFETY: guaranteed by `adopt`'s contract: the kernel
            // installed `raw` in this process for this message and
            // nothing else owns it.
            fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
        }
        if kind == abi::SCM_PIDFD {
            messages.push(ControlMessage::Pidfd { cmsg_len, fds });
        } else {
            messages.push(ControlMessage::Rights { fds });
        }
    } else {
        messages.push(ControlMessage::Other { level, kind });
    }
    if step_malformed {
        return Some(Step::Malformed);
    }

    if aligned_end <= control.len() {
        // Alignment padding must be zero.
        let padding = control.get(message_end..aligned_end)?;
        if padding.iter().any(|byte| *byte != 0) {
            return Some(Step::Malformed);
        }
        Some(Step::Continue(aligned_end))
    } else if message_end == control.len() {
        // Final message whose padding the buffer end cut (`put_cmsg`
        // clamps to the remaining buffer).
        Some(Step::Continue(message_end))
    } else {
        Some(Step::Malformed)
    }
}

impl ControlMessages {
    /// Require exactly one well-formed `SCM_PIDFD` message carrying one
    /// descriptor and nothing else. Every other descriptor is closed.
    ///
    /// # Errors
    ///
    /// Any deviation from exactly one `SCM_PIDFD`.
    pub(super) fn into_single_pidfd(self) -> Result<OwnedFd, ControlError> {
        if self.malformed {
            return Err(ControlError::Malformed);
        }
        let actual = self.messages.len();
        let mut messages = self.messages.into_iter();
        let (Some(message), None) = (messages.next(), messages.next()) else {
            return Err(ControlError::MessageCount { actual });
        };
        match message {
            ControlMessage::Pidfd { cmsg_len, fds } => {
                if cmsg_len != SCM_PIDFD_LEN {
                    return Err(ControlError::PidfdLength {
                        actual: cmsg_len,
                        expected: SCM_PIDFD_LEN,
                    });
                }
                let actual = fds.len();
                let mut fds = fds.into_iter();
                match (fds.next(), fds.next()) {
                    (Some(pidfd), None) => Ok(pidfd),
                    _ => Err(ControlError::PidfdDescriptorCount { actual }),
                }
            }
            ControlMessage::Rights { .. } => Err(ControlError::Rights),
            ControlMessage::Other { level, kind } => Err(ControlError::Unexpected { level, kind }),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.messages.len()
    }
}

const fn align_up(len: usize) -> Option<usize> {
    match len.checked_add(CMSG_ALIGN - 1) {
        Some(sum) => Some(sum & !(CMSG_ALIGN - 1)),
        None => None,
    }
}

fn read_usize(bytes: &[u8], offset: usize) -> Option<usize> {
    let end = offset.checked_add(size_of::<usize>())?;
    bytes
        .get(offset..end)?
        .try_into()
        .ok()
        .map(usize::from_ne_bytes)
}

fn read_int(bytes: &[u8], offset: usize) -> Option<c_int> {
    let end = offset.checked_add(size_of::<c_int>())?;
    bytes
        .get(offset..end)?
        .try_into()
        .ok()
        .map(c_int::from_ne_bytes)
}

#[cfg(test)]
pub(super) mod tests {
    use std::os::fd::{AsRawFd, IntoRawFd};

    use super::*;

    /// One message padded to `CMSG_ALIGN`, as `put_cmsg` writes it.
    pub(in crate::v1::peer) fn message(level: c_int, kind: c_int, payload: &[u8]) -> Vec<u8> {
        let mut bytes = unpadded(level, kind, payload);
        while !bytes.len().is_multiple_of(CMSG_ALIGN) {
            bytes.push(0);
        }
        bytes
    }

    fn unpadded(level: c_int, kind: c_int, payload: &[u8]) -> Vec<u8> {
        let cmsg_len = CMSG_HEADER_LEN + payload.len();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&cmsg_len.to_ne_bytes());
        bytes.extend_from_slice(&level.to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    thread_local! {
        /// This test's epoll set, and the descriptor numbers it was given.
        ///
        /// Whether a number is open says nothing about the file a test
        /// leaked under it: tests run side by side in one process, and a
        /// number closed here is handed to the next file opened anywhere.
        /// An epoll set names the open file itself, and the kernel drops
        /// a file from every set when its last descriptor closes, so
        /// "still in the set" is "that file is still open", whatever its
        /// number is used for by then.
        static WATCH: (OwnedFd, std::cell::RefCell<std::collections::HashSet<c_int>>) = {
            #[expect(unsafe_code, reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound")]
            // SAFETY: `epoll_create1` takes no pointer.
            let raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            assert!(raw >= 0, "epoll_create1 failed");
            #[expect(unsafe_code, reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound")]
            // SAFETY: `raw` is a descriptor the call above just returned
            // to this thread; nothing else owns it.
            let set = unsafe { OwnedFd::from_raw_fd(raw) };
            (set, std::cell::RefCell::default())
        };
    }

    /// Apply `operation` for `raw` to this test's epoll set; whether the
    /// kernel took it.
    fn watch_ctl(operation: c_int, raw: c_int) -> bool {
        WATCH.with(|(set, _)| {
            let mut event = libc::epoll_event { events: 0, u64: 0 };
            #[expect(unsafe_code, reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound")]
            // SAFETY: `event` is a valid `epoll_event` for the call's
            // duration; the call reads it and edits only the epoll set.
            let rc = unsafe { libc::epoll_ctl(set.as_raw_fd(), operation, raw, &raw mut event) };
            rc == 0
        })
    }

    /// Watch the file open as `raw`, so [`is_open`] can say later whether
    /// that file is still open. Returns `raw`.
    pub(in crate::v1::peer) fn watched(raw: c_int) -> c_int {
        assert!(
            watch_ctl(libc::EPOLL_CTL_ADD, raw),
            "descriptor {raw} cannot be watched"
        );
        WATCH.with(|(_, numbers)| numbers.borrow_mut().insert(raw));
        raw
    }

    /// A fresh descriptor whose ownership is transferred into the bytes.
    pub(in crate::v1::peer) fn leaked_fd() -> c_int {
        let (read, write) = rustix::pipe::pipe().unwrap();
        drop(write);
        watched(read.into_raw_fd())
    }

    /// Whether the file this test leaked as `raw` is still open.
    ///
    /// # Panics
    ///
    /// For a number this test never passed to [`watched`]: nothing is
    /// known of it, and "not open" would be said of any number.
    pub(in crate::v1::peer) fn is_open(raw: c_int) -> bool {
        assert!(
            WATCH.with(|(_, numbers)| numbers.borrow().contains(&raw)),
            "descriptor {raw} was never watched"
        );
        // The set holds the file only while it is open: modifying its
        // entry succeeds then, and fails once the file is closed, whether
        // its number is free (EBADF) or names another file (ENOENT).
        watch_ctl(libc::EPOLL_CTL_MOD, raw)
    }

    #[expect(
        unsafe_code,
        reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
    )]
    fn parse(bytes: &[u8]) -> ControlMessages {
        // SAFETY: tests transfer ownership of each embedded descriptor.
        unsafe { adopt(bytes) }
    }

    fn pidfd_payload(raw: c_int) -> [u8; 4] {
        raw.to_ne_bytes()
    }

    #[test]
    fn single_padded_pidfd_is_returned() {
        let raw = leaked_fd();
        let bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &pidfd_payload(raw));
        assert_eq!(bytes.len(), 24);
        let pidfd = parse(&bytes).into_single_pidfd().unwrap();
        assert_eq!(pidfd.as_raw_fd(), raw);
        drop(pidfd);
        assert!(!is_open(raw));
    }

    #[test]
    fn final_message_with_padding_cut_by_buffer_end_is_accepted() {
        let raw = leaked_fd();
        let bytes = unpadded(abi::SOL_SOCKET, abi::SCM_PIDFD, &pidfd_payload(raw));
        assert_eq!(bytes.len(), 20);
        assert_eq!(parse(&bytes).into_single_pidfd().unwrap().as_raw_fd(), raw);
    }

    #[test]
    fn empty_control_is_zero_messages() {
        assert_eq!(
            parse(&[]).into_single_pidfd().unwrap_err(),
            ControlError::MessageCount { actual: 0 }
        );
    }

    #[test]
    fn zero_tail_after_padded_message_is_malformed_and_closes() {
        let raw = leaked_fd();
        let mut bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &pidfd_payload(raw));
        bytes.extend_from_slice(&[0; 8]);
        assert_eq!(
            parse(&bytes).into_single_pidfd().unwrap_err(),
            ControlError::Malformed
        );
        assert!(!is_open(raw));
    }

    #[test]
    fn partial_header_is_malformed_whether_zero_or_not() {
        for tail in [[0_u8; 3], [1, 2, 3]] {
            let raw = leaked_fd();
            let mut bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &pidfd_payload(raw));
            bytes.extend_from_slice(&tail);
            assert_eq!(
                parse(&bytes).into_single_pidfd().unwrap_err(),
                ControlError::Malformed
            );
            assert!(!is_open(raw));
        }
    }

    #[test]
    fn nonzero_alignment_padding_is_malformed_and_closes() {
        let raw = leaked_fd();
        let mut bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &pidfd_payload(raw));
        if let Some(last) = bytes.last_mut() {
            *last = 0xAA;
        }
        assert_eq!(
            parse(&bytes).into_single_pidfd().unwrap_err(),
            ControlError::Malformed
        );
        assert!(!is_open(raw));
    }

    #[test]
    fn two_messages_reject_and_close_every_descriptor() {
        let first = leaked_fd();
        let second = leaked_fd();
        let mut bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &pidfd_payload(first));
        bytes.extend(message(
            abi::SOL_SOCKET,
            abi::SCM_RIGHTS,
            &pidfd_payload(second),
        ));
        assert_eq!(
            parse(&bytes).into_single_pidfd().unwrap_err(),
            ControlError::MessageCount { actual: 2 }
        );
        assert!(!is_open(first));
        assert!(!is_open(second));
    }

    #[test]
    fn two_pidfd_messages_reject_and_close_both() {
        let first = leaked_fd();
        let second = leaked_fd();
        let mut bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &pidfd_payload(first));
        bytes.extend(message(
            abi::SOL_SOCKET,
            abi::SCM_PIDFD,
            &pidfd_payload(second),
        ));
        assert_eq!(
            parse(&bytes).into_single_pidfd().unwrap_err(),
            ControlError::MessageCount { actual: 2 }
        );
        assert!(!is_open(first));
        assert!(!is_open(second));
    }

    #[test]
    fn rights_reject_and_close_one_or_many() {
        for count in [1_usize, 3] {
            let raws: Vec<c_int> = (0..count).map(|_| leaked_fd()).collect();
            let payload: Vec<u8> = raws.iter().flat_map(|raw| raw.to_ne_bytes()).collect();
            let bytes = message(abi::SOL_SOCKET, abi::SCM_RIGHTS, &payload);
            assert_eq!(
                parse(&bytes).into_single_pidfd().unwrap_err(),
                ControlError::Rights
            );
            assert!(raws.iter().all(|raw| !is_open(*raw)));
        }
    }

    #[test]
    fn every_other_cmsg_type_rejects() {
        for (level, kind, payload_len) in [
            (abi::SOL_SOCKET, libc::SCM_CREDENTIALS, 12_usize),
            (abi::SOL_SOCKET, abi::SCM_SECURITY, 8),
            (abi::SOL_SOCKET, libc::SO_TIMESTAMP, 16),
            (libc::SOL_IP, abi::SCM_PIDFD, 4),
        ] {
            let bytes = message(level, kind, &vec![0; payload_len]);
            assert_eq!(
                parse(&bytes).into_single_pidfd().unwrap_err(),
                ControlError::Unexpected { level, kind },
                "level {level} type {kind}"
            );
        }
    }

    #[test]
    fn pidfd_with_two_descriptors_reports_descriptor_count_and_closes_both() {
        let a = leaked_fd();
        let b = leaked_fd();
        let mut payload = pidfd_payload(a).to_vec();
        payload.extend_from_slice(&pidfd_payload(b));
        let bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &payload);
        assert_eq!(
            parse(&bytes).into_single_pidfd().unwrap_err(),
            ControlError::PidfdLength {
                actual: CMSG_HEADER_LEN + 8,
                expected: SCM_PIDFD_LEN
            }
        );
        assert!(!is_open(a));
        assert!(!is_open(b));
    }

    #[test]
    fn pidfd_length_must_be_exact() {
        for payload_len in [3_usize, 5] {
            let bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &vec![0; payload_len]);
            assert_eq!(
                parse(&bytes).into_single_pidfd().unwrap_err(),
                ControlError::Malformed
            );
        }
    }

    #[test]
    fn cmsg_len_below_header_is_malformed_and_not_read() {
        let mut bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &[0; 4]);
        bytes.splice(0..size_of::<usize>(), 4_usize.to_ne_bytes());
        let parsed = parse(&bytes);
        assert_eq!(parsed.len(), 0);
        assert_eq!(
            parsed.into_single_pidfd().unwrap_err(),
            ControlError::Malformed
        );
    }

    #[test]
    fn cmsg_len_past_buffer_is_malformed_and_not_read() {
        let mut bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &[0; 4]);
        bytes.splice(0..size_of::<usize>(), 4096_usize.to_ne_bytes());
        let parsed = parse(&bytes);
        assert_eq!(parsed.len(), 0);
        assert_eq!(
            parsed.into_single_pidfd().unwrap_err(),
            ControlError::Malformed
        );
    }

    #[test]
    fn huge_cmsg_len_does_not_overflow() {
        for len in [usize::MAX, usize::MAX - CMSG_ALIGN + 2] {
            let mut bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &[0; 4]);
            bytes.splice(0..size_of::<usize>(), len.to_ne_bytes());
            assert_eq!(
                parse(&bytes).into_single_pidfd().unwrap_err(),
                ControlError::Malformed
            );
        }
    }

    #[test]
    fn negative_descriptor_is_malformed_and_not_adopted() {
        let bytes = message(abi::SOL_SOCKET, abi::SCM_PIDFD, &(-1_i32).to_ne_bytes());
        assert_eq!(
            parse(&bytes).into_single_pidfd().unwrap_err(),
            ControlError::Malformed
        );
    }

    #[test]
    fn scm_pidfd_len_is_cmsg_len_of_int() {
        assert_eq!(SCM_PIDFD_LEN, 20);
        assert_eq!(align_up(SCM_PIDFD_LEN), Some(24));
    }
}
