//! Kernel UAPI items used by peer authentication.
//!
//! Socket-option numbers come from the `linux-raw-sys` version rustix
//! already locks (generated from Linux v6.17 UAPI headers). Items that
//! neither `libc` nor `linux-raw-sys` export are declared here from the
//! kernel headers, each with its source location, and their layouts are
//! asserted at compile time.

use std::mem::{align_of, size_of};

use libc::c_int;

const fn c_int_from(value: u32) -> c_int {
    assert!(value <= i32::MAX.unsigned_abs());
    #[expect(
        clippy::cast_possible_wrap,
        reason = "asserted above to fit; TryFrom is not callable in a const fn"
    )]
    let converted = value as c_int;
    converted
}

pub const SOL_SOCKET: c_int = libc::SOL_SOCKET;
pub const SO_PEERCRED: c_int = libc::SO_PEERCRED;
pub const SO_PASSCRED: c_int = libc::SO_PASSCRED;
pub const SO_PASSSEC: c_int = libc::SO_PASSSEC;
pub const SO_PEERGROUPS: c_int = c_int_from(linux_raw_sys::net::SO_PEERGROUPS);
pub const SO_PASSPIDFD: c_int = c_int_from(linux_raw_sys::net::SO_PASSPIDFD);
pub const SO_PEERPIDFD: c_int = c_int_from(linux_raw_sys::net::SO_PEERPIDFD);
pub const SO_PASSRIGHTS: c_int = c_int_from(linux_raw_sys::net::SO_PASSRIGHTS);

pub const SCM_RIGHTS: c_int = libc::SCM_RIGHTS;
/// Never accepted; named so parser tests exercise a real kernel type.
pub const SCM_SECURITY: c_int = c_int_from(linux_raw_sys::net::SCM_SECURITY);

/// `include/linux/socket.h`: `#define SCM_PIDFD 0x04 /* ro: pidfd (int) */`.
pub const SCM_PIDFD: c_int = 0x04;

/// `include/uapi/linux/magic.h`: `PID_FS_MAGIC 0x50494446 /* "PIDF" */`,
/// the `statfs.f_type` of pidfs (`fs/pidfs.c` `init_pseudo`).
pub const PID_FS_MAGIC: u32 = linux_raw_sys::general::PID_FS_MAGIC;

const _: () = assert!(PID_FS_MAGIC == 0x5049_4446);

/// `include/uapi/linux/pidfd.h`: always returned.
pub const PIDFD_INFO_PID: u64 = 1 << 0;
/// `include/uapi/linux/pidfd.h`: always returned.
pub const PIDFD_INFO_CREDS: u64 = 1 << 1;
/// `include/uapi/linux/pidfd.h`: returned only when cgroup identity is available.
pub const PIDFD_INFO_CGROUPID: u64 = 1 << 2;

/// `struct pidfd_info` (`include/uapi/linux/pidfd.h`,
/// `PIDFD_INFO_SIZE_VER3`). The kernel copies the overlap of its and
/// the caller's size, so the full current layout is used.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PidfdInfo {
    pub mask: u64,
    pub cgroupid: u64,
    pub pid: u32,
    pub tgid: u32,
    pub ppid: u32,
    pub ruid: u32,
    pub rgid: u32,
    pub euid: u32,
    pub egid: u32,
    pub suid: u32,
    pub sgid: u32,
    pub fsuid: u32,
    pub fsgid: u32,
    pub exit_code: i32,
    pub coredump_mask: u32,
    pub coredump_signal: u32,
    pub coredump_code: u32,
    pub coredump_pad: u32,
    pub supported_mask: u64,
}

/// `PIDFD_INFO_SIZE_VER3`.
pub const PIDFD_INFO_SIZE: usize = 88;

const _: () = assert!(size_of::<PidfdInfo>() == PIDFD_INFO_SIZE);
const _: () = assert!(align_of::<PidfdInfo>() == 8);

/// asm-generic `_IOC` encoding: `dir << 30 | size << 16 | type << 8 | nr`
/// with `_IOC_READ | _IOC_WRITE == 3` (valid for `x86_64` and `aarch64`).
const fn ioc_readwrite(kind: u32, number: u32, size: usize) -> u32 {
    assert!(size < (1 << 14));
    #[expect(
        clippy::cast_possible_truncation,
        reason = "asserted above to fit 14 bits; TryFrom is not callable in a const fn"
    )]
    let size = size as u32;
    (3 << 30) | (size << 16) | (kind << 8) | number
}

/// `PIDFD_GET_INFO = _IOWR(PIDFS_IOCTL_MAGIC 0xFF, 11, struct pidfd_info)`.
pub const PIDFD_GET_INFO: u32 = ioc_readwrite(0xFF, 11, PIDFD_INFO_SIZE);

const _: () = assert!(PIDFD_GET_INFO == 0xC058_FF0B);

/// [`PIDFD_GET_INFO`] as this C library's `ioctl` request type: `unsigned
/// long` everywhere but musl (glibc, uClibc), which widens it.
#[cfg(not(target_env = "musl"))]
#[must_use]
pub fn pidfd_get_info_request() -> libc::Ioctl {
    libc::Ioctl::from(PIDFD_GET_INFO)
}

/// [`PIDFD_GET_INFO`] as this C library's `ioctl` request type: musl's is
/// `int`, which holds the same 32 bits.
#[cfg(target_env = "musl")]
#[must_use]
pub fn pidfd_get_info_request() -> libc::Ioctl {
    libc::Ioctl::from_ne_bytes(PIDFD_GET_INFO.to_ne_bytes())
}

/// `sizeof(struct cmsghdr)`; `CMSG_ALIGN` rounds to `sizeof(long)`.
pub const CMSG_HEADER_LEN: usize = size_of::<libc::cmsghdr>();
pub const CMSG_ALIGN: usize = size_of::<libc::c_long>();

const _: () = assert!(CMSG_HEADER_LEN == 16);
const _: () = assert!(CMSG_ALIGN == 8);

/// `CMSG_LEN(sizeof(int))`: exact length of an `SCM_PIDFD` message.
pub const SCM_PIDFD_LEN: usize = CMSG_HEADER_LEN + size_of::<c_int>();
