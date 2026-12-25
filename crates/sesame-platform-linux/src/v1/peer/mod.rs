//! Kernel-attested identity for `AF_UNIX` `SOCK_SEQPACKET` peers.
//!
//! The helper's Linux transport authenticates a connection once, at
//! accept, from credentials the kernel captured at `connect()`, and
//! then requires every record's `SCM_PIDFD` to name the same pidfs
//! process. For an unprivileged peer this detects use of a transferred
//! connected socket by another process. It is not physical-writer
//! attribution against host root or a sender holding `CAP_SYS_ADMIN`
//! over the pid namespace, which may name another process's pid in
//! explicit `SCM_CREDENTIALS` (`net/core/scm.c` `scm_check_creds`).
//! No executable identity is attested.
//!
//! - [`credentials`]: `SO_PEERCRED`, `SO_PEERGROUPS`, `SO_PEERPIDFD`,
//!   cross-checked through `PIDFD_GET_INFO`, retained in an immutable
//!   [`credentials::PeerIdentity`] that owns the verified connector pidfd.
//!   Its pidfs inode provides boot-local continuity; the retained handle
//!   supports native lifecycle operations without reopening a numeric PID.
//! - [`record`]: the safe façade. One `recvmsg` per record with
//!   `MSG_CMSG_CLOEXEC`; every record must carry exactly one `SCM_PIDFD`
//!   naming the connector.
//! - `control` (private): bounds-checked ancillary parsing that takes
//!   ownership of every enumerable descriptor before any decision. It
//!   is reachable only through `sys::ReceivedControl`, which only the
//!   `recvmsg` wrapper constructs, so no caller can make it adopt
//!   descriptors from arbitrary bytes.
//! - [`listener`]: validation of a systemd-activated listening socket
//!   and its credential-passing options.
//!
//! Supported only on 64-bit `x86_64` and `aarch64`: pidfs inode equality is
//! a process identity only where inode numbers are 64-bit, and the
//! `PIDFD_GET_INFO` request encoding is the asm-generic one.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unwrap_in_result,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod abi;
mod control;
pub mod credentials;
pub mod listener;
pub mod record;
mod sys;

use std::io;

pub use control::ControlError;

/// A failed kernel query or check.
#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    #[error("{operation} failed")]
    Io {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("{operation} returned {actual} bytes, expected {expected}")]
    Length {
        operation: &'static str,
        actual: usize,
        expected: usize,
    },
    #[error("peer {field} is unmapped in the helper's namespace")]
    Unmapped { field: &'static str },
    #[error("peer supplementary groups changed between queries")]
    GroupsUnstable,
    #[error("pidfd information omits {missing}")]
    PidfdInfoIncomplete { missing: &'static str },
    #[error("pidfd information disagrees with SO_PEERCRED on {field}")]
    PidfdMismatch { field: &'static str },
    #[error("kernel value {field} is out of range")]
    OutOfRange { field: &'static str },
    #[error("descriptor is not on pidfs (statfs f_type {f_type:#x})")]
    NotPidfs { f_type: i128 },
}

impl PeerError {
    /// Diagnostic category independent of kernel values and operation text.
    #[must_use]
    pub const fn class(&self) -> &'static str {
        match self {
            Self::Io { .. } => "peer I/O",
            Self::Length { .. } => "peer response length",
            Self::Unmapped { .. } => "unmapped credentials",
            Self::GroupsUnstable => "unstable groups",
            Self::PidfdInfoIncomplete { .. } => "incomplete pidfd information",
            Self::PidfdMismatch { .. } => "pidfd mismatch",
            Self::OutOfRange { .. } => "kernel value out of range",
            Self::NotPidfs { .. } => "invalid pidfs descriptor",
        }
    }

    pub(crate) fn last_os(operation: &'static str) -> Self {
        Self::Io {
            operation,
            source: io::Error::last_os_error(),
        }
    }
}
