//! Descriptor-owned cgroup v2 observations. These APIs neither migrate a
//! numeric PID nor infer whole-workload termination from a process exit.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};

use super::peer::PeerError;
use super::peer::credentials::PeerIdentity;

mod handle;

pub use handle::ScopeHandle;

const MAX_EVENTS_BYTES: usize = 4096;

/// The file-handle type of a kernfs node, whose handle is its 64-bit id:
/// a cgroup's id is what `PIDFD_GET_INFO` reports of a process
/// (`include/linux/exportfs.h:134`; systemd `cg_cgroupid_open`,
/// `src/basic/cgroup-util.c:62-84`).
pub const FILEID_KERNFS: i32 = 0xfe;

/// Where the cgroup v2 filesystem is mounted.
const CGROUP_MOUNT: &str = "/sys/fs/cgroup";

/// A descriptor on the cgroup filesystem, which scopes are opened by
/// handle under ([`CgroupScope::of_cgroup`], [`CgroupScope::recover`]).
///
/// # Errors
/// The mount cannot be opened.
pub fn open_cgroupfs() -> Result<OwnedFd, MembershipError> {
    Ok(rustix::fs::openat(
        rustix::fs::CWD,
        CGROUP_MOUNT,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?)
}

#[derive(Debug, thiserror::Error)]
pub enum MembershipError {
    #[error("cgroup observation failed")]
    Io(#[from] io::Error),
    #[error("admitted process observation failed")]
    Peer(#[from] PeerError),
    #[error("cgroup custody or evidence: {0}")]
    Invalid(&'static str),
    #[error("admitted process is in cgroup {observed}, expected {expected}")]
    DifferentScope { expected: u64, observed: u64 },
}

impl MembershipError {
    /// Diagnostic category without evidence or validation text.
    #[must_use]
    pub const fn class(&self) -> &'static str {
        match self {
            Self::Io(_) => "cgroup I/O",
            Self::Peer(peer) => peer.class(),
            Self::Invalid(_) => "invalid cgroup evidence",
            Self::DifferentScope { .. } => "scope mismatch",
        }
    }
}

/// Retains the exact opened kernel scope. Construction rejects ordinary files,
/// non-cgroup filesystems, and scopes writable by non-administrator principals.
#[derive(Debug, Clone)]
pub struct CgroupScope {
    directory: Arc<OwnedFd>,
    identity: u64,
}

/// A kernel observation of the admitted process in a retained scope. Private
/// fields prevent callers from manufacturing this evidence from wire values.
/// This does not prove execution, continued authorization, or migration safety.
#[derive(Debug)]
pub struct VerifiedMembership {
    scope: CgroupScope,
    peer: PeerIdentity,
}

impl CgroupScope {
    /// Adopt an administrator-selected descriptor, without reopening a path.
    ///
    /// # Errors
    /// Rejects wrong filesystems, non-directories, foreign owners, and writable
    /// scope custody. The caller must separately establish subtree delegation.
    pub fn adopt(directory: OwnedFd) -> Result<Self, MembershipError> {
        let filesystem = rustix::fs::fstatfs(&directory).map_err(io::Error::from)?;
        if i128::from(filesystem.f_type) != i128::from(linux_raw_sys::general::CGROUP2_SUPER_MAGIC)
        {
            return Err(MembershipError::Invalid("scope is not on cgroup v2"));
        }
        let stat = rustix::fs::fstat(&directory).map_err(io::Error::from)?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(MembershipError::Invalid("scope is not a directory"));
        }
        if stat.st_uid != 0 || stat.st_gid != 0 || stat.st_mode & 0o022 != 0 {
            return Err(MembershipError::Invalid(
                "scope is outside administrator custody",
            ));
        }
        if stat.st_ino == 0 {
            return Err(MembershipError::Invalid("scope identity is zero"));
        }
        let scope = Self {
            identity: stat.st_ino,
            directory: Arc::new(directory),
        };
        // Also reject delegation roots without the per-scope events interface,
        // removed scopes, and malformed evidence before accepting ownership.
        scope.populated()?;
        Ok(scope)
    }

    #[must_use]
    pub const fn identity(&self) -> u64 {
        self.identity
    }

    /// The kernel's handle for this scope's directory. Retained, it names
    /// the same directory to a later process, which a path or an inode
    /// number alone does not: a path can be re-created and a number reused.
    ///
    /// # Errors
    /// The kernel's refusal to export a handle for the directory.
    pub fn handle(&self) -> Result<ScopeHandle, MembershipError> {
        handle::export(self.directory.as_fd())
    }

    /// Reopen the scope a retained handle names. `mount` is a descriptor on
    /// the cgroup filesystem the handle was exported from. The process
    /// needs `CAP_DAC_READ_SEARCH`, which `open_by_handle_at` requires.
    ///
    /// # Errors
    /// Rejects a handle of invalid length, one the kernel no longer
    /// resolves (the scope was removed), a directory that fails `adopt`'s
    /// checks, and a directory whose own handle is not the retained one.
    pub fn recover(mount: BorrowedFd<'_>, retained: &ScopeHandle) -> Result<Self, MembershipError> {
        let scope = Self::adopt(handle::reopen(mount, retained)?)?;
        if scope.handle()? != *retained {
            return Err(MembershipError::Invalid(
                "reopened scope is not the retained one",
            ));
        }
        Ok(scope)
    }

    /// Open the scope whose cgroup id is `id`, as the kernel names it to
    /// a process's pidfd, without a path. `mount` is a descriptor on the
    /// cgroup filesystem; the process needs `CAP_DAC_READ_SEARCH`.
    ///
    /// # Errors
    /// As [`Self::recover`], and a directory whose inode is not `id`.
    pub fn of_cgroup(mount: BorrowedFd<'_>, id: u64) -> Result<Self, MembershipError> {
        let scope = Self::recover(
            mount,
            &ScopeHandle {
                kind: FILEID_KERNFS,
                bytes: id.to_ne_bytes().to_vec(),
            },
        )?;
        if scope.identity != id {
            return Err(MembershipError::DifferentScope {
                expected: id,
                observed: scope.identity,
            });
        }
        Ok(scope)
    }

    /// The scope's `cgroup.events`, opened once to be polled: the kernel
    /// reports `POLLPRI` on it after each change until it is read again
    /// (`fs/kernfs/file.c:855-865`).
    ///
    /// # Errors
    /// The open fails.
    pub fn events(&self) -> Result<ScopeEvents, MembershipError> {
        Ok(ScopeEvents {
            file: open_events(self.directory.as_fd())?,
        })
    }

    /// Verify membership using the peer's retained pidfd and current credentials.
    ///
    /// # Errors
    /// Rejects missing kernel evidence, credential drift, dead peers, and scope
    /// substitution. No numeric PID is used to reopen or migrate the process.
    pub fn verify(&self, peer: &PeerIdentity) -> Result<VerifiedMembership, MembershipError> {
        let observed = peer.cgroup_identity()?;
        if observed != self.identity {
            return Err(MembershipError::DifferentScope {
                expected: self.identity,
                observed,
            });
        }
        if !self.populated()? {
            return Err(MembershipError::Invalid(
                "scope became unpopulated during verification",
            ));
        }
        Ok(VerifiedMembership {
            scope: self.clone(),
            peer: peer.clone(),
        })
    }

    /// Observe whether this scope or any descendants contain live processes.
    /// An error is never converted into an empty-scope observation. The caller
    /// must serialize this observation with admission before releasing storage.
    ///
    /// # Errors
    /// Preserves native open/read failures and rejects incomplete or malformed
    /// events. The bounded read cannot allocate from a kernel-reported size.
    pub fn populated(&self) -> Result<bool, MembershipError> {
        read_populated(&open_events(self.directory.as_fd())?)
    }
}

/// A scope's `cgroup.events`, held open to be polled for `POLLPRI` and read
/// again from its start after each wake-up.
#[derive(Debug)]
pub struct ScopeEvents {
    file: OwnedFd,
}

impl AsFd for ScopeEvents {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl ScopeEvents {
    /// Whether the scope or a descendant holds a live process, read now on
    /// this descriptor from its start (`kernfs_seq_show` records the event
    /// read, clearing the pending `POLLPRI`, `fs/kernfs/file.c:217-224`).
    /// A scope already removed reads `ENODEV` (`:259-262`), and removal is
    /// refused while it has a live task or an online child
    /// (`kernel/cgroup/cgroup.c:6172-6184`): removed is empty. Any other
    /// error is never an empty scope.
    ///
    /// # Errors
    /// As [`CgroupScope::populated`].
    pub fn populated(&self) -> Result<bool, MembershipError> {
        match read_populated(&self.file) {
            Err(MembershipError::Io(error)) if error.raw_os_error() == Some(libc::ENODEV) => {
                Ok(false)
            }
            observed => observed,
        }
    }
}

fn open_events(directory: BorrowedFd<'_>) -> Result<OwnedFd, MembershipError> {
    Ok(rustix::fs::openat(
        directory,
        "cgroup.events",
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(io::Error::from)?)
}

/// Read `cgroup.events` from its start, bounded, and parse it. A read of
/// one byte past the bound is refused: the size is never the kernel's
/// word for it.
fn read_populated(events: &OwnedFd) -> Result<bool, MembershipError> {
    let mut bytes = vec![0_u8; MAX_EVENTS_BYTES + 1];
    let mut length = 0;
    loop {
        let offset = u64::try_from(length)
            .map_err(|_| MembershipError::Invalid("cgroup events offset is out of range"))?;
        let Some(rest) = bytes.get_mut(length..) else {
            return Err(MembershipError::Invalid("cgroup events exceed bound"));
        };
        if rest.is_empty() {
            return Err(MembershipError::Invalid("cgroup events exceed bound"));
        }
        match rustix::io::pread(events, rest, offset) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(rustix::io::Errno::INTR) => {}
            Err(errno) => return Err(io::Error::from(errno).into()),
        }
    }
    let read = bytes
        .get(..length)
        .ok_or(MembershipError::Invalid("cgroup events exceed bound"))?;
    parse_populated(read)
}

impl VerifiedMembership {
    #[must_use]
    pub const fn scope(&self) -> &CgroupScope {
        &self.scope
    }

    #[must_use]
    pub const fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    /// Refresh the native observation before committing membership evidence.
    ///
    /// # Errors
    /// Returns the same native/custody failures as initial verification.
    pub fn revalidate(&self) -> Result<Self, MembershipError> {
        self.scope.verify(&self.peer)
    }
}

fn parse_populated(bytes: &[u8]) -> Result<bool, MembershipError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| MembershipError::Invalid("cgroup events are not UTF-8"))?;
    let mut populated = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let key = fields
            .next()
            .ok_or(MembershipError::Invalid("empty cgroup event"))?;
        let value = fields
            .next()
            .ok_or(MembershipError::Invalid("missing cgroup event value"))?;
        if fields.next().is_some() {
            return Err(MembershipError::Invalid("trailing cgroup event fields"));
        }
        if key == "populated" {
            let value = match value {
                "0" => false,
                "1" => true,
                _ => return Err(MembershipError::Invalid("invalid populated value")),
            };
            if populated.replace(value).is_some() {
                return Err(MembershipError::Invalid("duplicate populated event"));
            }
        }
    }
    populated.ok_or(MembershipError::Invalid("missing populated event"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_directory_with_fabricated_events_cannot_supply_native_evidence() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("cgroup.events"),
            "populated 1\nfrozen 0\n",
        )
        .unwrap();
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            directory.path(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert!(matches!(
            CgroupScope::adopt(fd),
            Err(MembershipError::Invalid("scope is not on cgroup v2"))
        ));
    }

    #[test]
    fn a_directory_exports_one_handle_and_a_handle_of_invalid_length_is_refused_unasked() {
        let directory = tempfile::tempdir().unwrap();
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            directory.path(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let exported = handle::export(fd.as_fd()).unwrap();
        assert_ne!(exported.bytes.len(), 0);
        assert!(
            exported == handle::export(fd.as_fd()).unwrap(),
            "scope handle changed"
        );

        // Refused before the kernel is asked: the error is this module's,
        // not the `EPERM` an unprivileged `open_by_handle_at` returns.
        for bytes in [Vec::new(), vec![0; 129]] {
            let malformed = ScopeHandle {
                kind: exported.kind,
                bytes,
            };
            assert!(matches!(
                handle::reopen(fd.as_fd(), &malformed),
                Err(MembershipError::Invalid(
                    "invalid retained scope handle length"
                ))
            ));
        }
    }

    #[test]
    fn incomplete_or_conflicting_events_do_not_establish_empty_ownership() {
        for bytes in [
            b"".as_slice(),
            b"frozen 0\n",
            b"populated\n",
            b"populated 0\npopulated 1\n",
            b"populated 2\n",
            b"populated 0 extra\n",
            &[0xff],
        ] {
            assert!(parse_populated(bytes).is_err());
        }
        assert!(!parse_populated(b"populated 0\nfrozen 0\n").unwrap());
        assert!(parse_populated(b"populated 1\nfrozen 0\n").unwrap());
    }
}
