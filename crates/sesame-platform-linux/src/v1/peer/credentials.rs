//! Accept-time peer identity.
//!
//! The kernel snapshots the connecting process's thread-group `struct
//! pid` and complete credentials at `connect()` and installs them on the
//! accepted socket; they are never refreshed for an established stream
//! or seqpacket connection (`net/unix/af_unix.c` `prepare_peercred`,
//! `init_peercred`). Everything here reads that snapshot.

use std::mem::size_of;
use std::os::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::Arc;

use libc::c_int;
use sesame_types::v1::{Condition, PeerAttestation};

use super::PeerError;
use super::abi::{self, PIDFD_INFO_CGROUPID, PIDFD_INFO_CREDS, PIDFD_INFO_PID, PidfdInfo};
use super::sys;

/// Initial `SO_PEERGROUPS` capacity: the kernel's `NGROUPS_MAX`.
const NGROUPS_MAX: usize = 65_536;

/// `(uid_t)-1` / `(gid_t)-1`: no credential recorded.
const NO_ID: u32 = u32::MAX;

/// Immutable kernel-attested identity of one accepted connection.
///
/// No executable identity is attested; Linux peers are authenticated by
/// kernel credentials and authorized by installed policy.
#[derive(Debug, Clone)]
pub struct PeerIdentity {
    pid: u32,
    effective_uid: u32,
    effective_gid: u32,
    supplementary_groups: Vec<u32>,
    pidfs_inode: u64,
    process: Arc<OwnedFd>,
}

impl PartialEq for PeerIdentity {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            pid,
            effective_uid,
            effective_gid,
            supplementary_groups,
            pidfs_inode,
            process: _,
        } = self;
        *pid == other.pid
            && *effective_uid == other.effective_uid
            && *effective_gid == other.effective_gid
            && *supplementary_groups == other.supplementary_groups
            && *pidfs_inode == other.pidfs_inode
    }
}

impl Eq for PeerIdentity {}

impl PeerIdentity {
    /// Borrow the verified connector handle. Clones of this admission retain
    /// the same kernel process object; no PID-number reopen is necessary.
    #[must_use]
    pub fn process_handle(&self) -> BorrowedFd<'_> {
        self.process.as_fd()
    }

    /// The verified connector handle, shared: what an admitted principal
    /// keeps for decisions made on the process later (polkit's subject).
    #[must_use]
    pub fn process(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.process)
    }

    /// Recheck live TGID, effective UID, and effective GID immediately before a
    /// native membership action. Supplementary groups remain connect-time
    /// evidence. A reaped process or changed effective credentials fail closed.
    ///
    /// # Errors
    /// A reaped peer, credentials that changed since `connect()`, or
    /// `PIDFD_GET_INFO` evidence that is missing.
    pub fn verify_live(&self) -> Result<(), PeerError> {
        verify_pidfd(
            self.process_handle(),
            self.pid,
            self.effective_uid,
            self.effective_gid,
        )
    }

    /// Observe the admitted process's current cgroup through its retained pidfd.
    /// This is a point-in-time observation, not a migration grant or evidence
    /// that every descendant has exited. Missing kernel evidence fails closed.
    ///
    /// # Errors
    /// Rejects exited peers, changed effective credentials, missing mask bits,
    /// and invalid cgroup identities.
    pub fn cgroup_identity(&self) -> Result<u64, PeerError> {
        let mut info = PidfdInfo {
            mask: PIDFD_INFO_PID | PIDFD_INFO_CREDS | PIDFD_INFO_CGROUPID,
            ..PidfdInfo::default()
        };
        sys::pidfd_get_info(self.process_handle(), &mut info)?;
        check_pidfd_info(&info, self.pid, self.effective_uid, self.effective_gid)?;
        checked_cgroup_identity(&info)
    }

    /// Connector thread-group ID at `connect()`. Diagnostic only.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Effective UID at `connect()` (`SO_PEERCRED` reports `euid`).
    #[must_use]
    pub const fn effective_uid(&self) -> u32 {
        self.effective_uid
    }

    /// Effective GID at `connect()`.
    #[must_use]
    pub const fn effective_gid(&self) -> u32 {
        self.effective_gid
    }

    /// Supplementary groups at `connect()`, in kernel order.
    #[must_use]
    pub fn supplementary_groups(&self) -> &[u32] {
        &self.supplementary_groups
    }

    /// pidfs inode of the connector: unique per `struct pid` within the
    /// current boot on 64-bit kernels (`fs/pidfs.c`). Taken from a
    /// descriptor proven to be a pidfd by `PIDFD_GET_INFO` and to live on
    /// pidfs by `fstatfs`.
    #[must_use]
    pub const fn pidfs_inode(&self) -> u64 {
        self.pidfs_inode
    }
}

/// Capture and cross-check the peer identity of an accepted socket.
///
/// Must run before any byte is read from `socket`.
///
/// # Errors
///
/// Any unavailable, malformed, or inconsistent evidence.
#[expect(
    clippy::similar_names,
    reason = "the effective UID and GID, named as the kernel's credentials name them"
)]
pub fn capture(socket: BorrowedFd<'_>) -> Result<PeerIdentity, PeerError> {
    let (pid, effective_uid, effective_gid) = peer_credentials(socket)?;
    let supplementary_groups = peer_groups(socket)?;
    let pidfd = peer_pidfd(socket)?;
    verify_pidfd(pidfd.as_fd(), pid, effective_uid, effective_gid)?;
    let pidfs_inode = pidfs_inode(pidfd.as_fd())?;
    Ok(PeerIdentity {
        pid,
        effective_uid,
        effective_gid,
        supplementary_groups,
        pidfs_inode,
        process: Arc::new(pidfd),
    })
}

/// The members of [`PeerAttestation`] the running kernel lacks, in their
/// own order. Each is asked of the kernel with the call [`capture`] and
/// the listener make of it, on a socket pair and a pidfd of this process,
/// as `sandbox::kernel_gaps` asks the sandbox's. It takes no privilege,
/// needs no helper and changes nothing. A member that cannot be asked is
/// absent.
#[must_use]
pub fn absent() -> Vec<PeerAttestation> {
    PeerAttestation::ALL
        .iter()
        .copied()
        .filter(|member| !present(*member))
        .collect()
}

/// Whether the running kernel has `member`.
fn present(member: PeerAttestation) -> bool {
    let pair = || {
        rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .ok()
    };
    let own = || {
        rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .ok()
    };
    let has = |option, operation| {
        pair().is_some_and(|(socket, _peer)| {
            sys::getsockopt_int(socket.as_fd(), option, operation).is_ok()
        })
    };
    match member {
        PeerAttestation::PeerPidfd => {
            pair().is_some_and(|(socket, _peer)| peer_pidfd(socket.as_fd()).is_ok())
                && has(abi::SO_PASSPIDFD, "getsockopt(SO_PASSPIDFD)")
        }
        PeerAttestation::Pidfs => own().is_some_and(|pidfd| require_pidfs(pidfd.as_fd()).is_ok()),
        PeerAttestation::PidfdInformation => own().is_some_and(|pidfd| {
            let asked = PIDFD_INFO_PID | PIDFD_INFO_CREDS;
            let mut info = PidfdInfo {
                mask: asked,
                ..PidfdInfo::default()
            };
            sys::pidfd_get_info(pidfd.as_fd(), &mut info).is_ok() && info.mask & asked == asked
        }),
        PeerAttestation::DescriptorRefusal => has(abi::SO_PASSRIGHTS, "getsockopt(SO_PASSRIGHTS)"),
    }
}

/// `SO_PEERCRED`: `(tgid, euid, egid)` mapped into the helper's user
/// namespace (`net/core/sock.c` `cred_to_ucred`).
fn peer_credentials(socket: BorrowedFd<'_>) -> Result<(u32, u32, u32), PeerError> {
    const OPERATION: &str = "getsockopt(SO_PEERCRED)";
    let mut bytes = [0_u8; size_of::<libc::ucred>()];
    let written = match sys::getsockopt_bytes(socket, abi::SO_PEERCRED, &mut bytes, OPERATION)? {
        Ok(written) => written,
        Err((source, _)) => {
            return Err(PeerError::Io {
                operation: OPERATION,
                source,
            });
        }
    };
    if written != size_of::<libc::ucred>() {
        return Err(PeerError::Length {
            operation: OPERATION,
            actual: written,
            expected: size_of::<libc::ucred>(),
        });
    }
    let pid = read_u32(&bytes, 0).ok_or(PeerError::OutOfRange { field: "ucred.pid" })?;
    let uid = read_u32(&bytes, 4).ok_or(PeerError::OutOfRange { field: "ucred.uid" })?;
    let gid = read_u32(&bytes, 8).ok_or(PeerError::OutOfRange { field: "ucred.gid" })?;
    if pid == 0 {
        return Err(PeerError::OutOfRange { field: "ucred.pid" });
    }
    if uid == NO_ID {
        return Err(PeerError::Unmapped { field: "uid" });
    }
    if gid == NO_ID {
        return Err(PeerError::Unmapped { field: "gid" });
    }
    Ok((pid, uid, gid))
}

/// `SO_PEERGROUPS` with exactly one `ERANGE` resize
/// (`net/core/sock.c`: short buffer reports the required length).
fn peer_groups(socket: BorrowedFd<'_>) -> Result<Vec<u32>, PeerError> {
    const OPERATION: &str = "getsockopt(SO_PEERGROUPS)";
    let mut capacity = NGROUPS_MAX * size_of::<u32>();
    for attempt in 0..2 {
        let mut bytes = vec![0_u8; capacity];
        match sys::getsockopt_bytes(socket, abi::SO_PEERGROUPS, &mut bytes, OPERATION)? {
            Ok(written) => {
                if written % size_of::<u32>() != 0 || written > bytes.len() {
                    return Err(PeerError::Length {
                        operation: OPERATION,
                        actual: written,
                        expected: capacity,
                    });
                }
                let groups: Vec<u32> = bytes
                    .get(..written)
                    .ok_or(PeerError::OutOfRange {
                        field: "SO_PEERGROUPS length",
                    })?
                    .chunks_exact(size_of::<u32>())
                    .filter_map(|chunk| chunk.try_into().ok().map(u32::from_ne_bytes))
                    .collect();
                if groups.contains(&NO_ID) {
                    return Err(PeerError::Unmapped {
                        field: "supplementary group",
                    });
                }
                return Ok(groups);
            }
            Err((source, reported)) if source.raw_os_error() == Some(libc::ERANGE) => {
                if attempt > 0 {
                    return Err(PeerError::GroupsUnstable);
                }
                let required = sys::from_socklen(reported, OPERATION)?;
                if required % size_of::<u32>() != 0 || required <= capacity {
                    return Err(PeerError::Length {
                        operation: OPERATION,
                        actual: required,
                        expected: capacity,
                    });
                }
                capacity = required;
            }
            Err((source, _)) => {
                return Err(PeerError::Io {
                    operation: OPERATION,
                    source,
                });
            }
        }
    }
    Err(PeerError::GroupsUnstable)
}

/// `SO_PEERPIDFD`: a pidfd for the connector, owned and close-on-exec.
fn peer_pidfd(socket: BorrowedFd<'_>) -> Result<OwnedFd, PeerError> {
    const OPERATION: &str = "getsockopt(SO_PEERPIDFD)";
    let raw: c_int = sys::getsockopt_int(socket, abi::SO_PEERPIDFD, OPERATION)?;
    if raw < 0 {
        return Err(PeerError::OutOfRange {
            field: "SO_PEERPIDFD",
        });
    }
    #[expect(
        unsafe_code,
        reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
    )]
    // SAFETY: on success `SO_PEERPIDFD` installs a new descriptor in
    // this process's table and returns its number
    // (`net/core/sock.c`: `fd_install` after successful copy-out); no
    // other owner exists.
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw) };
    rustix::io::fcntl_setfd(&pidfd, rustix::io::FdFlags::CLOEXEC).map_err(|errno| {
        PeerError::Io {
            operation: "fcntl(pidfd, F_SETFD, FD_CLOEXEC)",
            source: errno.into(),
        }
    })?;
    Ok(pidfd)
}

/// `PIDFD_GET_INFO` cross-check against `SO_PEERCRED`.
///
/// `PIDFD_GET_INFO` returns the task's *current* credentials; a
/// difference from the connect-time snapshot means the connector changed
/// credentials after `connect()` and is rejected.
#[expect(
    clippy::similar_names,
    reason = "euid and egid, named as struct pidfd_info's fields are"
)]
fn verify_pidfd(pidfd: BorrowedFd<'_>, tgid: u32, euid: u32, egid: u32) -> Result<(), PeerError> {
    let mut info = PidfdInfo {
        mask: PIDFD_INFO_PID | PIDFD_INFO_CREDS,
        ..PidfdInfo::default()
    };
    sys::pidfd_get_info(pidfd, &mut info)?;
    check_pidfd_info(&info, tgid, euid, egid)
}

#[expect(
    clippy::similar_names,
    reason = "euid and egid, named as struct pidfd_info's fields are"
)]
fn check_pidfd_info(info: &PidfdInfo, tgid: u32, euid: u32, egid: u32) -> Result<(), PeerError> {
    if info.mask & PIDFD_INFO_PID == 0 {
        return Err(PeerError::PidfdInfoIncomplete {
            missing: "PIDFD_INFO_PID",
        });
    }
    if info.mask & PIDFD_INFO_CREDS == 0 {
        return Err(PeerError::PidfdInfoIncomplete {
            missing: "PIDFD_INFO_CREDS",
        });
    }
    if info.tgid != tgid {
        return Err(PeerError::PidfdMismatch { field: "tgid" });
    }
    if info.euid != euid {
        return Err(PeerError::PidfdMismatch { field: "euid" });
    }
    if info.egid != egid {
        return Err(PeerError::PidfdMismatch { field: "egid" });
    }
    Ok(())
}

fn checked_cgroup_identity(info: &PidfdInfo) -> Result<u64, PeerError> {
    if info.mask & PIDFD_INFO_CGROUPID == 0 {
        return Err(PeerError::PidfdInfoIncomplete {
            missing: "PIDFD_INFO_CGROUPID",
        });
    }
    if info.cgroupid == 0 {
        return Err(PeerError::OutOfRange {
            field: "cgroup identity",
        });
    }
    Ok(info.cgroupid)
}

/// Require that `fd` lives on pidfs (`statfs.f_type == PID_FS_MAGIC`).
///
/// pidfs inode equality identifies a process only between two pidfds
/// (`fs/pidfs.c`: "On 64 bit comparing two pidfds is as simple as
/// comparing inode numbers"); an inode number from another filesystem
/// carries no process meaning. `fstatfs` needs no live task, unlike
/// `PIDFD_GET_INFO`, which fails with `ESRCH` once a sender is reaped.
pub(super) fn require_pidfs(fd: BorrowedFd<'_>) -> Result<(), PeerError> {
    let statfs = rustix::fs::fstatfs(fd).map_err(|errno| PeerError::Io {
        operation: "fstatfs(pidfd)",
        source: errno.into(),
    })?;
    let f_type = i128::from(statfs.f_type);
    if f_type == i128::from(abi::PID_FS_MAGIC) {
        Ok(())
    } else {
        Err(PeerError::NotPidfs { f_type })
    }
}

/// pidfs inode of a descriptor proven to live on pidfs; pidfs never
/// assigns 0.
pub(super) fn pidfs_inode(pidfd: BorrowedFd<'_>) -> Result<u64, PeerError> {
    require_pidfs(pidfd)?;
    let stat = rustix::fs::fstat(pidfd).map_err(|errno| PeerError::Io {
        operation: "fstat(pidfd)",
        source: errno.into(),
    })?;
    let inode = stat.st_ino;
    if inode == 0 {
        return Err(PeerError::OutOfRange {
            field: "pidfs inode",
        });
    }
    Ok(inode)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(size_of::<u32>())?;
    bytes
        .get(offset..end)?
        .try_into()
        .ok()
        .map(u32::from_ne_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[expect(
        clippy::similar_names,
        reason = "euid and egid, named as struct pidfd_info's fields are"
    )]
    fn info(mask: u64, tgid: u32, euid: u32, egid: u32) -> PidfdInfo {
        PidfdInfo {
            mask,
            tgid,
            euid,
            egid,
            ..PidfdInfo::default()
        }
    }

    /// What the probe reports absent is what the code that uses each
    /// member fails on: admission succeeds exactly where no required
    /// member is absent, and a socket is held without the option that
    /// refuses a descriptor exactly where that member is.
    #[test]
    fn the_kernels_absent_members_are_the_ones_admission_and_the_listener_lack() {
        let lacking = absent();
        let mut ordered = lacking.clone();
        ordered.sort();
        assert_eq!(lacking, ordered, "in the kind's own order");
        let (socket, _peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        assert_eq!(
            capture(socket.as_fd()).is_ok(),
            !lacking.iter().any(|member| member.required()),
            "{lacking:?}"
        );
        let held = crate::v1::peer::listener::hold_options(socket.as_fd());
        assert_eq!(
            held.is_ok_and(|held| held
                .unsupported
                .contains(&crate::v1::peer::listener::SO_PASSRIGHTS)),
            lacking.contains(&PeerAttestation::DescriptorRefusal),
            "{lacking:?}"
        );
    }

    #[test]
    fn pidfd_info_matching_connect_snapshot_is_accepted() {
        let full = PIDFD_INFO_PID | PIDFD_INFO_CREDS;
        assert!(check_pidfd_info(&info(full, 10, 1000, 100), 10, 1000, 100).is_ok());
    }

    #[test]
    fn cgroup_identity_requires_returned_evidence_even_when_field_is_nonzero() {
        let mut candidate = info(PIDFD_INFO_PID | PIDFD_INFO_CREDS, 10, 1000, 100);
        candidate.cgroupid = 41;
        assert!(matches!(
            checked_cgroup_identity(&candidate),
            Err(PeerError::PidfdInfoIncomplete {
                missing: "PIDFD_INFO_CGROUPID"
            })
        ));
        candidate.mask |= PIDFD_INFO_CGROUPID;
        assert_eq!(checked_cgroup_identity(&candidate).unwrap(), 41);
        candidate.cgroupid = 0;
        assert!(matches!(
            checked_cgroup_identity(&candidate),
            Err(PeerError::OutOfRange {
                field: "cgroup identity"
            })
        ));
    }

    #[test]
    fn retained_peer_cgroup_matches_direct_kernel_observation_after_socket_close() {
        let (server, client) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let peer = capture(server.as_fd()).unwrap();
        drop(server);
        drop(client);
        let process = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let mut direct = PidfdInfo {
            mask: PIDFD_INFO_CGROUPID,
            ..PidfdInfo::default()
        };
        sys::pidfd_get_info(process.as_fd(), &mut direct).unwrap();
        assert_eq!(
            peer.cgroup_identity().unwrap(),
            checked_cgroup_identity(&direct).unwrap()
        );
    }

    #[test]
    fn pidfd_info_missing_mask_bits_is_rejected() {
        assert!(matches!(
            check_pidfd_info(&info(PIDFD_INFO_CREDS, 10, 1000, 100), 10, 1000, 100),
            Err(PeerError::PidfdInfoIncomplete {
                missing: "PIDFD_INFO_PID"
            })
        ));
        assert!(matches!(
            check_pidfd_info(&info(PIDFD_INFO_PID, 10, 1000, 100), 10, 1000, 100),
            Err(PeerError::PidfdInfoIncomplete {
                missing: "PIDFD_INFO_CREDS"
            })
        ));
    }

    #[test]
    fn pidfd_info_disagreeing_with_snapshot_is_rejected() {
        let full = PIDFD_INFO_PID | PIDFD_INFO_CREDS;
        for (candidate, field) in [
            (info(full, 11, 1000, 100), "tgid"),
            (info(full, 10, 0, 100), "euid"),
            (info(full, 10, 1000, 0), "egid"),
        ] {
            assert!(matches!(
                check_pidfd_info(&candidate, 10, 1000, 100),
                Err(PeerError::PidfdMismatch { field: f }) if f == field
            ));
        }
    }

    #[test]
    fn capture_on_real_seqpacket_pair_reports_this_process() {
        let (left, right) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let identity = capture(left.as_fd()).unwrap();
        assert_eq!(identity.pid(), std::process::id());
        assert_eq!(
            identity.effective_uid(),
            rustix::process::geteuid().as_raw()
        );
        assert_eq!(
            identity.effective_gid(),
            rustix::process::getegid().as_raw()
        );
        assert_ne!(identity.pidfs_inode(), 0);
        let other_side = capture(right.as_fd()).unwrap();
        assert_eq!(other_side.pidfs_inode(), identity.pidfs_inode());
    }

    #[test]
    fn pidfd_is_on_pidfs_and_matches_captured_identity() {
        let (server, peer_guard) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let identity = capture(server.as_fd()).unwrap();
        drop(peer_guard);
        let pidfd = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        require_pidfs(pidfd.as_fd()).unwrap();
        assert_eq!(pidfs_inode(pidfd.as_fd()).unwrap(), identity.pidfs_inode());
    }

    #[test]
    fn cloned_admission_retains_verified_handle_after_socket_closure() {
        let (server, client) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::SEQPACKET,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .expect("seqpacket pair");
        let original = capture(server.as_fd()).expect("kernel admission");
        let retained = original.clone();
        assert_eq!(original, retained);
        drop(original);
        drop(server);
        drop(client);
        retained
            .verify_live()
            .expect("retained process remains live");
        assert_eq!(
            pidfs_inode(retained.process_handle()).expect("retained pidfs handle"),
            retained.pidfs_inode()
        );
        assert!(
            rustix::io::fcntl_getfd(retained.process_handle())
                .expect("retained descriptor flags")
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
    }

    #[test]
    fn non_pidfs_descriptor_is_rejected_by_type_not_inode() {
        let (read, write) = rustix::pipe::pipe().unwrap();
        drop(write);
        assert!(matches!(
            pidfs_inode(read.as_fd()),
            Err(PeerError::NotPidfs { f_type }) if f_type != i128::from(abi::PID_FS_MAGIC)
        ));
    }
}
