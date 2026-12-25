//! Descriptor-relative, no-follow custody of privileged state files.
//!
//! Every access starts from `/` and descends one component at a time
//! with `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`, verifying each
//! opened descriptor. A directory passed through is opened as a path
//! handle (`O_PATH`) or for search only (`O_SEARCH` on macOS), so custody needs to
//! read only the directory it keeps: a process confined to its own
//! directories can open its custody after it has confined itself. After
//! [`TrustedDirectory::open`] returns, every operation is relative to the
//! retained directory descriptor, so renaming or replacing any pathname
//! component cannot redirect it.
//!
//! Files are opened with `O_NOFOLLOW | O_CLOEXEC` and verified on the
//! opened descriptor (type, owner, exact mode, single link) — never by
//! a pathname check followed by a separate open.
//!
//! Replacement writes a uniquely named `O_EXCL` temporary file in the
//! same directory, writes fully, synchronizes it, `renameat`s it over
//! the target, and synchronizes the directory.
//!
//! Reconciliation of an existing file (read, decide, replace) holds an
//! exclusive advisory lock on the *directory* descriptor for its whole
//! duration ([`TrustedDirectory::reconcile_file`]), so two helper
//! processes cannot interleave a read and a replace: one lock is held
//! across the read and the write.
//!
//! Directories are created with [`TrustedDirectory::create_directory`]:
//! `mkdirat` under the retained descriptor, then opened `O_NOFOLLOW` and
//! verified on the opened descriptor.
//!
//! On Apple platforms file synchronization uses `F_FULLFSYNC`, because
//! `fsync` there does not guarantee the data reached stable storage.
//! Directory synchronization is `fsync` on every platform.
//!
//! On macOS, `/etc`, `/tmp`, and `/var` are symbolic links into
//! `/private`. This module never follows them, so callers root system
//! configuration custody at the resolved directory
//! (`sesame_product_identity::v1::MACOS_SYSTEM_CONFIGURATION_DIR`),
//! never at `/etc`.
//!
//! A user's own policy ([`CustodyPolicy::user_private`]) judges the
//! owners of the directories from the user's home directory down, the home
//! directory as the account database records it (`getpwuid_r`), as
//! OpenSSH's `safe_path` does (`misc.c`). Above the home directory the
//! directories are the system's, opened without following a link and
//! refused when writable by others without the sticky bit, their owner not
//! judged. A process in a user namespace that does not map root (a build
//! sandbox's, a rootless container's, the one a per-user service manager
//! makes for a unit with a mount or network namespace setting) sees those
//! directories owned by the kernel's overflow uid. A root policy judges
//! every directory from `/`, as OpenSSH's `safely_chroot` does
//! (`session.c`).
#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{
    AtFlags, CWD, FileType, FlockOperation, Mode, OFlags, fchmod, flock, fstat, mkdirat, openat,
    statat, unlinkat,
};
// No Apple target has `mkfifoat` (rustix `fs/at.rs:505-512`): holds are
// Linux's.
#[cfg(target_os = "linux")]
use rustix::fs::mkfifoat;
use rustix::io::Errno;

use super::publication::{self, Existing, PublishError};

/// `S_ISVTX`.
const STICKY_BIT: u32 = 0o1000;
/// Group- or other-writable permission bits.
const GROUP_OTHER_WRITE: u32 = 0o022;

/// How a directory on the way to the one kept is opened: a handle to
/// verify it by (`fstat`) and to open the next component under, and
/// nothing more. Where the platform has `O_PATH` the handle is one: it
/// needs no read permission on the directory, and it is not an open that
/// a process confined to its own directories (Landlock) has to be
/// granted, so custody asks for access to the directory it keeps and to
/// none above it.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TRAVERSED: OFlags = OFlags::PATH;
// Darwin checks directory search permission for O_SEARCH. rustix exposes
// no named flag for it; retain the SDK bits alongside DIRECTORY and NOFOLLOW.
#[cfg(target_os = "macos")]
const TRAVERSED: OFlags = OFlags::from_bits_retain(libc::O_SEARCH.cast_unsigned());
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
const TRAVERSED: OFlags = OFlags::RDONLY;

/// How the directory kept is opened: it is locked, synchronized, and
/// has files opened under it.
const KEPT: OFlags = OFlags::RDONLY;

/// The system calls custody makes on Linux, stated as data.
///
/// Custody never confines the process it runs in. A process that
/// confines itself (a seccomp filter) and uses custody afterwards adds
/// these names to its own list: without `renameat` or `renameat2` a file
/// cannot be replaced or created, without `flock` nothing can be
/// mutated, and a filter that kills on violation ends the process at the
/// first of them.
///
/// They are what this module's tests were counted making under `strace`
/// on `x86_64`, less the calls the tests make for themselves. `statx` is
/// what `fstat` and `newfstatat` are on an architecture without them.
#[cfg(target_os = "linux")]
pub const SYSCALLS: &[&str] = &[
    // Directories and files opened, verified, read, written, made durable.
    "openat",
    "close",
    "fstat",
    "newfstatat",
    "statx",
    "read",
    "write",
    "lseek",
    "ftruncate",
    "fsync",
    // The policy's mode set on what is created; the directory and writer locks.
    "fchmod",
    "flock",
    // Directories made, files moved into place with and without replacing, temporaries removed.
    "mkdirat",
    "renameat",
    "renameat2",
    "unlinkat",
];

/// The system calls custody makes beyond [`SYSCALLS`] for a keeper of
/// holds and listings: a hold's FIFO is made by `mknodat` (`mkfifoat`,
/// [`TrustedDirectory::create_hold`]); a listing reads the directory with
/// `fcntl(F_GETFL)` and `getdents64` ([`TrustedDirectory::file_names`]).
/// A process that neither keeps holds nor lists adds none of these.
#[cfg(target_os = "linux")]
pub const KEEPER_SYSCALLS: &[&str] = &["mknodat", "fcntl", "getdents64"];

// ============================================================================
// Policy
// ============================================================================

/// Ownership and permission requirements for a custody directory and
/// the files inside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyPolicy {
    /// Required owner of the directory and every file.
    pub owner_uid: u32,
    /// Exact permission bits of the directory.
    pub directory_mode: u32,
    /// Exact permission bits of every file.
    pub file_mode: u32,
    /// The owner's home directory, above which a directory's owner is not
    /// judged; `None` judges every directory from `/`.
    pub home: Option<&'static Path>,
}

impl CustodyPolicy {
    /// Root-owned `0700` directory with `0600` files: helper state.
    pub const ROOT_PRIVATE: Self = Self {
        owner_uid: 0,
        directory_mode: 0o700,
        file_mode: 0o600,
        home: None,
    };

    /// Root-owned `0755` directory with `0644` files: installed,
    /// world-readable, root-writable configuration.
    pub const ROOT_CONFIGURATION: Self = Self {
        owner_uid: 0,
        directory_mode: 0o755,
        file_mode: 0o644,
        home: None,
    };

    /// A `0700` directory with `0600` files owned by this process's
    /// effective user, who owns what it creates
    /// ([`super::process::effective_uid`]), bounded at that user's home
    /// directory ([`user_home`]): a user's own state.
    #[must_use]
    pub fn user_private() -> Self {
        Self {
            owner_uid: super::process::effective_uid(),
            directory_mode: 0o700,
            file_mode: 0o600,
            home: user_home(),
        }
    }

    /// A `0755` directory with `0644` files owned by this process's
    /// effective user, bounded at that user's home directory as
    /// [`Self::user_private`] is: configuration this user publishes for
    /// other accounts to read.
    #[must_use]
    pub fn user_configuration() -> Self {
        let own = Self::user_private();
        Self {
            owner_uid: own.owner_uid,
            home: own.home,
            ..Self::ROOT_CONFIGURATION
        }
    }

    /// Root's `0755` directory with `0644` files as this process reads
    /// their owner ([`root_as_seen`]): system configuration a process that
    /// is not root reads and cannot write.
    #[must_use]
    pub fn system_configuration() -> Self {
        Self {
            owner_uid: root_as_seen(),
            ..Self::ROOT_CONFIGURATION
        }
    }
}

/// The uid a file of root's reads as to this process, looked up by the
/// first call and kept for the process's life. A process that confines
/// itself calls this first.
///
/// A user namespace that maps root reports root's files under the uid it
/// maps root to. One that does not (a build sandbox's or a rootless
/// container's, which map the user alone) reports them under the kernel's
/// overflow uid, as it reports every owner it does not map
/// (`from_kuid_munged`, `kernel/user_namespace.c`): there a file of root's
/// and a file of
/// another unmapped user's read alike, and what the owner check proves is
/// that the owner is not this user. Where the map or the overflow uid is
/// not read, the answer is 0, which no unmapped owner reads as.
#[must_use]
pub fn root_as_seen() -> u32 {
    static ROOT: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *ROOT.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            let seen = std::fs::read_to_string("/proc/self/uid_map")
                .ok()
                .and_then(|map| match mapped_root(&map) {
                    Some(RootMapping::Mapped(uid)) => Some(uid),
                    Some(RootMapping::Unmapped) => {
                        std::fs::read_to_string("/proc/sys/kernel/overflowuid")
                            .ok()
                            .and_then(|uid| uid.trim().parse().ok())
                    }
                    None => None,
                });
            seen.unwrap_or_else(|| {
                tracing::warn!(
                    "the uid map or the overflow uid is not read: root's files are held to uid 0"
                );
                0
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    })
}

/// Whether a uid map maps root, and to which uid inside.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
enum RootMapping {
    Mapped(u32),
    Unmapped,
}

/// How `uid_map` (each line `inside outside count`) maps the initial
/// namespace's uid 0. `None` for a line that is not three numbers.
#[cfg(any(target_os = "linux", test))]
fn mapped_root(uid_map: &str) -> Option<RootMapping> {
    let mut mapping = RootMapping::Unmapped;
    for line in uid_map.lines() {
        let mut fields = line.split_whitespace().map(str::parse::<u32>);
        let (Some(Ok(inside)), Some(Ok(outside)), Some(Ok(count)), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return None;
        };
        if outside == 0 && count > 0 {
            mapping = RootMapping::Mapped(inside);
        }
    }
    Some(mapping)
}

/// This process's effective user's home directory as the account database
/// records it (`getpwuid_r`), looked up by the first call and kept for the
/// process's life. A process that confines itself calls this first: a
/// name-service lookup after Landlock and seccomp apply may be refused.
/// `None` when the database has no entry for the user, the entry names no
/// home directory or one that is not absolute and normalized, or the
/// lookup fails, each logged: custody then judges every directory from `/`.
#[must_use]
pub fn user_home() -> Option<&'static Path> {
    static HOME: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let uid = super::process::effective_uid();
        match super::account::home_for_uid(uid) {
            Ok(Some(home)) if normalized_components(&home).is_ok() => Some(home),
            Ok(Some(home)) => {
                tracing::warn!(
                    uid,
                    home = %home.display(),
                    "custody home bound unusable: not absolute and normalized"
                );
                None
            }
            Ok(None) => {
                tracing::warn!(uid, "custody home bound absent: no account home directory");
                None
            }
            Err(error) => {
                tracing::warn!(uid, %error, "custody home bound unresolved: account lookup failed");
                None
            }
        }
    })
    .as_deref()
}

// ============================================================================
// Errors
// ============================================================================

/// Custody failure. Every variant names the offending object; none
/// contains file contents.
#[derive(Debug, thiserror::Error)]
pub enum CustodyError {
    /// The directory path is not absolute or contains `.`/`..`.
    #[error("custody path must be absolute and normalized: {path}")]
    InvalidPath { path: PathBuf },
    /// A file name is empty, too long, `.`/`..`, or contains `/` or NUL.
    #[error("invalid custody file name")]
    InvalidName,
    /// A component or file is a symbolic link.
    #[error("symbolic link rejected: {path}")]
    SymbolicLink { path: PathBuf },
    /// A path component is not a directory.
    #[error("not a directory: {path}")]
    NotDirectory { path: PathBuf },
    /// A file is not a regular file.
    #[error("not a regular file: {path}")]
    NotRegularFile { path: PathBuf },
    /// A hold is not a FIFO.
    #[error("not a FIFO: {path}")]
    NotFifo { path: PathBuf },
    /// A second open no longer identifies the held inode.
    #[error("entry replaced while held: {path}")]
    Replaced { path: PathBuf },
    /// An ancestor or the target has an untrusted owner.
    #[error("untrusted owner uid {uid}: {path}")]
    UntrustedOwner { path: PathBuf, uid: u32 },
    /// An ancestor is writable by untrusted users, or the target mode
    /// differs from the policy.
    #[error("unsafe mode {mode:o}: {path}")]
    UnsafeMode { path: PathBuf, mode: u32 },
    /// A file has more than one hard link.
    #[error("file has {links} hard links: {path}")]
    MultipleLinks { path: PathBuf, links: u64 },
    /// A file exceeds the caller's size limit.
    #[error("file exceeds {limit} bytes: {path}")]
    TooLarge { path: PathBuf, limit: u64 },
    /// A no-clobber create found an existing entry.
    #[error("already exists: {path}")]
    AlreadyExists { path: PathBuf },
    /// Another process holds the exclusive lock.
    #[error("locked by another process: {path}")]
    Locked { path: PathBuf },
    /// No unused temporary name was found.
    #[error("could not allocate a unique temporary file in {path}")]
    TemporaryNameExhausted { path: PathBuf },
    /// The new contents are at `path`, but the directory could not be
    /// synchronized: after a crash `path` may hold either version.
    #[error("published {path}; the directory could not be synchronized")]
    PublishedNotDurable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// An operating-system call failed.
    #[error("{operation} failed for {path}")]
    Io {
        operation: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl CustodyError {
    fn io(operation: &'static str, path: &Path, source: impl Into<io::Error>) -> Self {
        Self::Io {
            operation,
            path: path.to_path_buf(),
            source: source.into(),
        }
    }
}

// ============================================================================
// Trusted directory
// ============================================================================

/// An opened, verified directory. All file operations are relative to
/// its descriptor.
#[derive(Debug)]
pub struct TrustedDirectory {
    fd: OwnedFd,
    path: PathBuf,
    policy: CustodyPolicy,
}

/// The evidence owner observes every copied byte and accepts the complete
/// stream before the temporary file can be published.
pub enum Evidence<'a> {
    Chunk(&'a [u8]),
    End,
}

impl AsFd for TrustedDirectory {
    fn as_fd(&self) -> rustix::fd::BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl TrustedDirectory {
    /// Open `path` component by component without following links.
    ///
    /// Every ancestor must be owned by root or the policy owner and must
    /// not be group/other-writable, except root-owned sticky
    /// directories (such as `/tmp`). An ancestor above the policy's home
    /// directory has its owner unjudged and may be sticky with any owner.
    /// The final directory must be owned by the policy owner with exactly
    /// the policy directory mode.
    ///
    /// # Errors
    ///
    /// Returns the first violated requirement or failed call.
    pub fn open(path: &Path, policy: CustodyPolicy) -> Result<Self, CustodyError> {
        let components = normalized_components(path)?;
        let last = components.len();
        let root = Path::new("/");
        let mut current =
            open_directory(CWD, root, root, if last == 0 { KEPT } else { TRAVERSED })?;
        let mut current_path = root.to_path_buf();
        verify_ancestor(&current, &current_path, policy)?;

        for (index, component) in components.into_iter().enumerate() {
            current_path.push(component);
            if index + 1 == last {
                let next = open_directory(&current, Path::new(component), &current_path, KEPT)?;
                verify_target_directory(&next, &current_path, policy)?;
                current = next;
            } else {
                let next =
                    open_directory(&current, Path::new(component), &current_path, TRAVERSED)?;
                verify_ancestor(&next, &current_path, policy)?;
                current = next;
            }
        }

        if last == 0 {
            verify_target_directory(&current, &current_path, policy)?;
        }

        Ok(Self {
            fd: current,
            path: current_path,
            policy,
        })
    }

    /// Open `path` as the *parent* under which a fully verified child
    /// directory will be created or opened with `policy`.
    ///
    /// Every component including the last is checked by the ancestor
    /// rule only (a directory owned by root or the policy owner, not
    /// group/other-writable unless root-sticky); the last component's
    /// exact mode is not required to match `policy.directory_mode`. This
    /// exists for system directories whose mode the product does not
    /// control (for example `/Library/Application Support`). The
    /// returned directory must be used only through
    /// [`TrustedDirectory::create_directory`] and
    /// [`TrustedDirectory::open_directory`], each of which verifies the
    /// child on its own opened descriptor; file operations on the parent
    /// itself are refused by the file policy check because
    /// `policy.file_mode` is not what such directories hold.
    ///
    /// # Errors
    ///
    /// The first violated ancestor requirement or failed call.
    pub fn open_parent(path: &Path, policy: CustodyPolicy) -> Result<Self, CustodyError> {
        let components = normalized_components(path)?;
        let last = components.len();
        let root = Path::new("/");
        let mut current =
            open_directory(CWD, root, root, if last == 0 { KEPT } else { TRAVERSED })?;
        let mut current_path = root.to_path_buf();
        verify_ancestor(&current, &current_path, policy)?;
        for (index, component) in components.into_iter().enumerate() {
            current_path.push(component);
            // The parent itself is kept: children are made and locked
            // under it.
            let access = if index + 1 == last { KEPT } else { TRAVERSED };
            let next = open_directory(&current, Path::new(component), &current_path, access)?;
            verify_ancestor(&next, &current_path, policy)?;
            current = next;
        }
        Ok(Self {
            fd: current,
            path: current_path,
            policy,
        })
    }

    /// The path this directory was opened from (diagnostic only).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The policy this directory enforces.
    #[must_use]
    pub const fn policy(&self) -> CustodyPolicy {
        self.policy
    }

    /// Read a non-secret record in full, or `None` if it does not exist.
    /// For private bytes use [`Self::open_reader`] and a guarded destination.
    ///
    /// # Errors
    ///
    /// Rejects links, non-regular files, wrong owner or mode, multiple
    /// hard links, and files larger than `max_len`.
    pub fn read_file(&self, name: &str, max_len: u64) -> Result<Option<Vec<u8>>, CustodyError> {
        let Some(mut file) = self.open_reader(name, max_len)? else {
            return Ok(None);
        };
        let path = self.path.join(name);
        let mut contents = Vec::new();
        file.read_to_end(&mut contents)
            .map_err(|source| CustodyError::io("read", &path, source))?;
        check_length(&contents, max_len, &path)?;
        Ok(Some(contents))
    }

    /// Open a verified file for streaming. The reader exposes one extra
    /// byte so a bounded consumer can detect growth after the size check.
    ///
    /// # Errors
    ///
    /// As [`Self::read_file`]. A missing entry returns `None`.
    pub fn open_reader(
        &self,
        name: &str,
        max_len: u64,
    ) -> Result<Option<impl Read + use<>>, CustodyError> {
        Ok(self
            .open_readonly(name, max_len)?
            .map(|file| file.take(max_len.saturating_add(1))))
    }

    /// Open a seekable, read-only file under custody without creating it.
    /// The size check applies at open. Readers must bound subsequent growth.
    ///
    /// # Errors
    /// As [`Self::read_file`]. A missing entry returns `None`.
    pub fn open_readonly(&self, name: &str, max_len: u64) -> Result<Option<File>, CustodyError> {
        validate_name(name)?;
        let path = self.path.join(name);
        let fd = match openat(
            &self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(errno) => return Err(self.classify_open_failure(name, &path, errno)),
        };
        let stat = verify_file(&fd, &path, self.policy)?;
        let size = u64::try_from(stat.size).map_err(|_| {
            CustodyError::io(
                "fstat",
                &path,
                io::Error::new(io::ErrorKind::InvalidData, "negative file size"),
            )
        })?;
        if size > max_len {
            return Err(CustodyError::TooLarge {
                path,
                limit: max_len,
            });
        }
        Ok(Some(File::from(fd)))
    }

    /// Atomically replace `name` with `contents`.
    ///
    /// Writes a unique `O_EXCL` temporary file in this directory,
    /// sets the policy owner-preserving mode, synchronizes it,
    /// `renameat`s it over `name`, and synchronizes the directory. An
    /// existing target must itself satisfy the file policy; a link or
    /// foreign file at `name` is never replaced.
    ///
    /// # Errors
    ///
    /// Returns the failed step. On failure before the rename the
    /// temporary file is removed and the original is untouched.
    pub fn replace_file(&self, name: &str, contents: &[u8]) -> Result<(), CustodyError> {
        let _lock = self.lock_exclusive()?;
        self.replace_file_locked(name, contents)
    }

    /// [`replace_file`](Self::replace_file) for a caller that already
    /// holds this directory's lock.
    fn replace_file_locked(&self, name: &str, contents: &[u8]) -> Result<(), CustodyError> {
        drop(self.open_readonly(name, u64::MAX)?);
        let path = self.path.join(name);

        self.publish(
            name,
            &path,
            |file| file.write_all(contents),
            Existing::Replace,
        )
    }

    /// Publish `contents` as `name` through [`publication`], with the
    /// temporary file verified against the file policy before anything
    /// is written to it.
    fn publish(
        &self,
        name: &str,
        path: &Path,
        write: impl FnOnce(&mut File) -> io::Result<()>,
        existing: Existing,
    ) -> Result<(), CustodyError> {
        publication::publish_using(
            self.fd.as_fd(),
            OsStr::new(name),
            write,
            self.policy.file_mode,
            existing,
            |temporary| verify_file(temporary, path, self.policy).map(|_| ()),
            |dir| rustix::fs::fsync(dir).map_err(io::Error::from),
        )
        .map_err(|error| match error {
            PublishError::InvalidName => CustodyError::InvalidName,
            PublishError::AlreadyExists => CustodyError::AlreadyExists {
                path: path.to_path_buf(),
            },
            PublishError::TemporaryNameExhausted => CustodyError::TemporaryNameExhausted {
                path: self.path.clone(),
            },
            PublishError::Rejected(violation) => violation,
            PublishError::NotPublished { operation, source } => {
                CustodyError::io(operation, path, source)
            }
            PublishError::PublishedNotDurable(source) => CustodyError::PublishedNotDurable {
                path: path.to_path_buf(),
                source,
            },
        })
    }

    /// Atomically create `name` with `contents`; never replaces an
    /// existing entry of any type.
    ///
    /// Writes a unique `O_EXCL` temporary file, synchronizes it, and
    /// moves it into place with `renameat` + `RENAME_NOREPLACE`
    /// (`RENAME_EXCL` on Apple), then synchronizes the directory.
    ///
    /// # Errors
    ///
    /// [`CustodyError::AlreadyExists`] if `name` exists; otherwise the
    /// failed step. The temporary file is removed on every failure.
    pub fn create_file(&self, name: &str, contents: &[u8]) -> Result<(), CustodyError> {
        self.create_with(name, |file| file.write_all(contents))
    }

    /// Publish a stream without exposing the temporary descriptor to the caller.
    /// The writer must return success only after verifying its complete input.
    ///
    /// # Errors
    ///
    /// As [`Self::create_file`]. A failed writer publishes nothing.
    pub fn create_with(
        &self,
        name: &str,
        write: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> Result<(), CustodyError> {
        let _lock = self.lock_exclusive()?;
        validate_name(name)?;
        let path = self.path.join(name);
        self.publish(name, &path, |file| write(file), Existing::Refuse)
    }

    /// For non-secret records only: both buffers use ordinary heap storage.
    /// Read `name` (or `None` if absent), let `decide` compute its
    /// replacement, and replace it — all under one exclusive advisory
    /// lock on this directory's descriptor. Every mutating operation on
    /// a `TrustedDirectory` (`replace_file`, `create_file`,
    /// `remove_file`, `create_directory`) takes the same lock, so no
    /// other custody holder of this directory can write between the
    /// read and the rename.
    ///
    /// `decide` returns `Ok(None)` to leave the file untouched; the
    /// returned `bool` reports whether a replacement was written.
    ///
    /// # Errors
    ///
    /// Custody violations on the existing file, `decide`'s error, or the
    /// failed replacement step. Nothing is written when `decide` fails.
    pub fn reconcile_file<E>(
        &self,
        name: &str,
        max_len: u64,
        decide: impl FnOnce(Option<&[u8]>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<bool, ReconcileError<E>> {
        validate_name(name).map_err(ReconcileError::Custody)?;
        let _lock = self.lock_exclusive().map_err(ReconcileError::Custody)?;
        let current = self
            .read_file(name, max_len)
            .map_err(ReconcileError::Custody)?;
        match decide(current.as_deref()).map_err(ReconcileError::Decide)? {
            None => Ok(false),
            Some(replacement) => {
                if current.as_deref() == Some(replacement.as_slice()) {
                    return Ok(false);
                }
                self.replace_file_locked(name, &replacement)
                    .map_err(ReconcileError::Custody)?;
                Ok(true)
            }
        }
    }

    /// Block until an exclusive advisory lock on this directory is held.
    ///
    /// # Errors
    ///
    /// Returns the failed `flock`.
    pub fn lock_exclusive(&self) -> Result<DirectoryLock<'_>, CustodyError> {
        flock(&self.fd, FlockOperation::LockExclusive)
            .map_err(|errno| CustodyError::io("flock", &self.path, errno))?;
        Ok(DirectoryLock { directory: self })
    }

    /// Create the subdirectory `name` with `policy.directory_mode`, or
    /// verify it if it already exists, and open it as a trusted
    /// directory under `policy`.
    ///
    /// The directory is created with `mkdirat` under this descriptor,
    /// then opened `O_NOFOLLOW` and verified on the opened descriptor;
    /// the mode is set with `fchmod` so the umask cannot narrow it.
    /// Ownership is not changed: the caller's effective identity must
    /// already be the policy owner.
    ///
    /// # Errors
    ///
    /// A link or non-directory at `name`, an existing directory that
    /// violates `policy`, or the failed call.
    pub fn create_directory(
        &self,
        name: &str,
        policy: CustodyPolicy,
    ) -> Result<TrustedDirectory, CustodyError> {
        let _lock = self.lock_exclusive()?;
        validate_name(name)?;
        let path = self.path.join(name);
        let mode = publication::permissions(policy.directory_mode)
            .map_err(|error| CustodyError::io("mkdirat", &path, error))?;
        let created = match mkdirat(&self.fd, name, mode) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(errno) => return Err(CustodyError::io("mkdirat", &path, errno)),
        };
        let fd = open_directory(&self.fd, Path::new(name), &path, KEPT)?;
        if created {
            fchmod(&fd, mode).map_err(|errno| CustodyError::io("fchmod", &path, errno))?;
            self.sync()?;
        }
        verify_target_directory(&fd, &path, policy)?;
        Ok(TrustedDirectory { fd, path, policy })
    }

    /// Open the existing subdirectory `name` as a trusted directory under
    /// `policy`, without following a link at `name`.
    ///
    /// # Errors
    ///
    /// A link, a non-directory, or a policy violation.
    pub fn open_directory(
        &self,
        name: &str,
        policy: CustodyPolicy,
    ) -> Result<TrustedDirectory, CustodyError> {
        validate_name(name)?;
        let path = self.path.join(name);
        let fd = open_directory(&self.fd, Path::new(name), &path, KEPT)?;
        verify_target_directory(&fd, &path, policy)?;
        Ok(TrustedDirectory { fd, path, policy })
    }

    /// Verify the regular file `name` on its opened descriptor, without
    /// reading it: not a link, the policy owner, the exact file mode, one
    /// link. What a caller trusts by path later (a program another
    /// process executes) is then as trusted as the directory chain this
    /// directory was opened through.
    ///
    /// # Errors
    ///
    /// The file is absent, or fails the policy.
    pub fn verify_file(&self, name: &str) -> Result<(), CustodyError> {
        self.open_readonly(name, u64::MAX)?
            .map(drop)
            .ok_or_else(|| CustodyError::io("openat", &self.path.join(name), Errno::NOENT))
    }

    /// The names in this directory that start with `prefix` and end with
    /// `suffix`, with something between, sorted, read relative to the kept
    /// descriptor ([`KEEPER_SYSCALLS`] on Linux). A name that
    /// is not UTF-8 is not one custody made (every custody name is a
    /// `&str`) and is not listed. Listing verifies nothing: each name is
    /// verified when it is opened.
    ///
    /// # Errors
    ///
    /// The failed directory read.
    pub fn file_names(&self, prefix: &str, suffix: &str) -> Result<Vec<String>, CustodyError> {
        let entries = rustix::fs::Dir::read_from(&self.fd)
            .map_err(|errno| CustodyError::io("opendir", &self.path, errno))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|errno| CustodyError::io("readdir", &self.path, errno))?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if publication::is_file_name(OsStr::new(name))
                && name.len() > prefix.len() + suffix.len()
                && name.starts_with(prefix)
                && name.ends_with(suffix)
            {
                names.push(name.to_owned());
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    /// Whether `name` exists as any kind of entry, without following a
    /// link at `name`.
    ///
    /// # Errors
    ///
    /// Any `fstatat` failure other than `ENOENT`.
    pub fn exists(&self, name: &str) -> Result<bool, CustodyError> {
        validate_name(name)?;
        match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(errno) => Err(CustodyError::io("fstatat", &self.path.join(name), errno)),
        }
    }

    /// Remove the regular file `name` if it exists and satisfies the
    /// file policy. A link, a foreign file, or a directory is never
    /// removed.
    ///
    /// # Errors
    ///
    /// Custody violations on the existing entry, or the failed unlink.
    pub fn remove_file(&self, name: &str) -> Result<bool, CustodyError> {
        let _lock = self.lock_exclusive()?;
        if self.open_readonly(name, u64::MAX)?.is_none() {
            return Ok(false);
        }
        let path = self.path.join(name);
        unlinkat(&self.fd, name, AtFlags::empty())
            .map_err(|errno| CustodyError::io("unlinkat", &path, errno))?;
        self.sync()?;
        Ok(true)
    }

    /// Preserve the held source from offset zero without reopening its name.
    /// The caller retains its writer lock and checks the stream against replay.
    ///
    /// # Errors
    ///
    /// Refuses oversized or changed sources, failed verification and existing
    /// evidence. The caller must not repair on any publication error.
    pub fn preserve_copy(
        &self,
        source: &mut CustodyFile,
        evidence_name: &str,
        max_len: u64,
        verify: impl FnMut(Evidence<'_>) -> io::Result<()>,
    ) -> Result<(), CustodyError> {
        verify_file(&source.file, source.path(), self.policy)?;
        let length = source.len()?;
        if length > max_len {
            return Err(CustodyError::TooLarge {
                path: source.path().to_owned(),
                limit: max_len,
            });
        }
        let reader = source.reader()?;
        self.create_with(evidence_name, |output| {
            Self::stream_evidence(reader, length, output, verify)
        })
    }

    fn stream_evidence(
        mut reader: impl Read,
        mut remaining: u64,
        output: &mut dyn Write,
        mut verify: impl FnMut(Evidence<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut buffer = [0; 8192];
        loop {
            let count = match reader.read(&mut buffer) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if count == 0 {
                break;
            }
            remaining = remaining
                .checked_sub(u64::try_from(count).map_err(io::Error::other)?)
                .ok_or_else(|| io::Error::other("evidence source grew"))?;
            let chunk = buffer
                .get(..count)
                .ok_or_else(|| io::Error::other("invalid evidence read length"))?;
            verify(Evidence::Chunk(chunk))?;
            output.write_all(chunk)?;
        }
        if remaining != 0 {
            return Err(io::Error::other("evidence source shrank"));
        }
        verify(Evidence::End)
    }

    /// Open `name` for appending, creating it with the policy file mode
    /// if absent. A newly created file is made durable in the directory
    /// before returning.
    ///
    /// # Errors
    ///
    /// Rejects links and files violating the policy.
    pub fn open_append(&self, name: &str) -> Result<CustodyFile, CustodyError> {
        validate_name(name)?;
        let path = self.path.join(name);
        let mode = publication::permissions(self.policy.file_mode)
            .map_err(|error| CustodyError::io("openat", &path, error))?;
        let flags = OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let (fd, created) =
            match openat(&self.fd, name, flags | OFlags::CREATE | OFlags::EXCL, mode) {
                Ok(fd) => (fd, true),
                Err(Errno::EXIST) => match openat(&self.fd, name, flags, Mode::empty()) {
                    Ok(fd) => (fd, false),
                    Err(errno) => return Err(self.classify_open_failure(name, &path, errno)),
                },
                Err(errno) => return Err(self.classify_open_failure(name, &path, errno)),
            };
        if created {
            // The creation mode is filtered by the umask.
            fchmod(&fd, mode).map_err(|errno| CustodyError::io("fchmod", &path, errno))?;
        }
        verify_file(&fd, &path, self.policy)?;
        let file = CustodyFile {
            file: File::from(fd),
            path,
        };
        if created {
            file.sync()?;
            self.sync()?;
        }
        Ok(file)
    }

    /// Make the hold `name`: a FIFO with the policy's owner and file mode,
    /// returning its read end, which the keeper keeps, and one write end,
    /// which the holder takes. The kernel counts the write ends: once every
    /// one is closed, whatever ended the processes holding them, the read
    /// end reads end of file. The read end is opened first, so opening the
    /// write end does not wait, and both are non-blocking.
    ///
    /// # Errors
    ///
    /// [`CustodyError::AlreadyExists`] when `name` exists; a FIFO that
    /// fails the policy or was replaced between the two opens
    /// ([`CustodyError::Replaced`]); the failed call.
    #[cfg(target_os = "linux")]
    pub fn create_hold(&self, name: &str) -> Result<(OwnedFd, OwnedFd), CustodyError> {
        let _lock = self.lock_exclusive()?;
        validate_name(name)?;
        let path = self.path.join(name);
        let mode = publication::permissions(self.policy.file_mode)
            .map_err(|error| CustodyError::io("mkfifoat", &path, error))?;
        match mkfifoat(&self.fd, name, mode) {
            Ok(()) => {}
            Err(Errno::EXIST) => return Err(CustodyError::AlreadyExists { path }),
            Err(errno) => return Err(CustodyError::io("mkfifoat", &path, errno)),
        }
        let reader = self.open_hold_end(name, &path, OFlags::RDONLY)?;
        // The creation mode is filtered by the umask.
        fchmod(&reader, mode).map_err(|errno| CustodyError::io("fchmod", &path, errno))?;
        verify_entry(&reader, &path, self.policy, FileType::Fifo)?;
        let writer = self.open_hold_end(name, &path, OFlags::WRONLY)?;
        same_file(&reader, &writer, &path)?;
        self.sync()?;
        Ok((reader, writer))
    }

    /// The read end of the existing hold `name`, or `None` when there is
    /// none: what a keeper reopens after its own restart. The FIFO's write
    /// ends, held elsewhere, are unaffected by the keeper's restart.
    ///
    /// # Errors
    ///
    /// A FIFO that fails the policy, or the failed call.
    #[cfg(target_os = "linux")]
    pub fn reopen_hold(&self, name: &str) -> Result<Option<OwnedFd>, CustodyError> {
        validate_name(name)?;
        let path = self.path.join(name);
        let reader = match self.open_hold_end(name, &path, OFlags::RDONLY) {
            Ok(reader) => reader,
            Err(CustodyError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        verify_entry(&reader, &path, self.policy, FileType::Fifo)?;
        Ok(Some(reader))
    }

    /// Remove the hold `name` when it exists and satisfies the policy. A
    /// link, a foreign entry, or any other kind of file is never removed.
    /// Descriptors already open on the FIFO stay valid.
    ///
    /// # Errors
    ///
    /// Policy violations on the existing entry, or the failed unlink.
    #[cfg(target_os = "linux")]
    pub fn remove_hold(&self, name: &str) -> Result<bool, CustodyError> {
        let _lock = self.lock_exclusive()?;
        let Some(reader) = self.reopen_hold(name)? else {
            return Ok(false);
        };
        drop(reader);
        let path = self.path.join(name);
        unlinkat(&self.fd, name, AtFlags::empty())
            .map_err(|errno| CustodyError::io("unlinkat", &path, errno))?;
        self.sync()?;
        Ok(true)
    }

    #[cfg(target_os = "linux")]
    fn open_hold_end(
        &self,
        name: &str,
        path: &Path,
        access: OFlags,
    ) -> Result<OwnedFd, CustodyError> {
        openat(
            &self.fd,
            name,
            access | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| self.classify_open_failure(name, path, errno))
    }

    /// Synchronize the directory entry table.
    ///
    /// # Errors
    ///
    /// Returns the failed synchronization.
    pub fn sync(&self) -> Result<(), CustodyError> {
        rustix::fs::fsync(&self.fd).map_err(|errno| CustodyError::io("fsync", &self.path, errno))
    }

    fn classify_open_failure(&self, name: &str, path: &Path, errno: Errno) -> CustodyError {
        match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                CustodyError::SymbolicLink {
                    path: path.to_path_buf(),
                }
            }
            _ => CustodyError::io("openat", path, errno),
        }
    }
}

/// One observation of a nonblocking lease FIFO.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    Open,
    Closed,
    /// The holder violated the no-data contract. Recheck on a timer:
    /// neither the bytes nor readiness establish whether a writer remains.
    Data,
}

/// Make one read. An empty FIFO yields EOF without writers and `EAGAIN`
/// with one (`fs/pipe.c:370-378`). Even a single byte requires backoff:
/// a writer can keep the descriptor readable with arbitrarily small writes.
///
/// # Errors
///
/// The read failed otherwise.
#[cfg(target_os = "linux")]
pub fn held(watch: impl AsFd) -> io::Result<Hold> {
    match rustix::io::read(watch.as_fd(), &mut [0_u8; 4096]) {
        Ok(0) => Ok(Hold::Closed),
        Ok(_) => Ok(Hold::Data),
        Err(Errno::AGAIN) => Ok(Hold::Open),
        Err(errno) => Err(errno.into()),
    }
}

/// Why a reconciliation did not complete.
#[derive(Debug, thiserror::Error)]
pub enum ReconcileError<E> {
    /// Custody violation or failed call.
    #[error(transparent)]
    Custody(CustodyError),
    /// The caller's decision function failed; nothing was written.
    #[error("reconciliation decision failed")]
    Decide(#[source] E),
}

/// Exclusive `flock` on a directory descriptor, held until drop.
#[derive(Debug)]
pub struct DirectoryLock<'a> {
    directory: &'a TrustedDirectory,
}

impl Drop for DirectoryLock<'_> {
    fn drop(&mut self) {
        if let Err(errno) = flock(&self.directory.fd, FlockOperation::Unlock) {
            tracing::error!(
                path = %self.directory.path.display(),
                error = %io::Error::from(errno),
                "failed to release custody directory lock"
            );
        }
    }
}

// ============================================================================
// Append-mode file
// ============================================================================

/// A verified file opened with `O_APPEND`.
#[derive(Debug)]
pub struct CustodyFile {
    file: File,
    path: PathBuf,
}

/// Exclusive `flock` held until drop.
#[derive(Debug)]
pub struct CustodyLock<'a> {
    file: &'a CustodyFile,
}

impl Drop for CustodyLock<'_> {
    fn drop(&mut self) {
        if let Err(errno) = flock(&self.file.file, FlockOperation::Unlock) {
            tracing::error!(
                path = %self.file.path.display(),
                error = %io::Error::from(errno),
                "failed to release custody lock"
            );
        }
    }
}

impl CustodyFile {
    /// Transfer the verified descriptor to a durable owner without reopening its
    /// path. Existing descriptor locks and append flags remain attached.
    #[must_use]
    pub fn into_file(self) -> File {
        self.file
    }

    /// Block until an exclusive advisory lock is held.
    ///
    /// # Errors
    ///
    /// Returns the failed `flock`.
    pub fn lock_exclusive(&self) -> Result<CustodyLock<'_>, CustodyError> {
        flock(&self.file, FlockOperation::LockExclusive)
            .map_err(|errno| CustodyError::io("flock", &self.path, errno))?;
        Ok(CustodyLock { file: self })
    }

    /// Take a non-blocking exclusive `flock` that lasts until this
    /// descriptor is closed (single long-lived writer).
    ///
    /// # Errors
    ///
    /// [`CustodyError::Locked`] if another open file description holds
    /// the lock; otherwise the failed `flock`.
    pub fn try_lock_exclusive_until_close(&self) -> Result<(), CustodyError> {
        match flock(&self.file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(()),
            Err(Errno::WOULDBLOCK) => Err(CustodyError::Locked {
                path: self.path.clone(),
            }),
            Err(errno) => Err(CustodyError::io("flock", &self.path, errno)),
        }
    }

    /// Borrow a reader at offset zero without reopening the path.
    ///
    /// # Errors
    ///
    /// Returns a failed seek.
    pub fn reader(&mut self) -> Result<impl Read + '_, CustodyError> {
        self.file
            .rewind()
            .map_err(|source| CustodyError::io("seek", &self.path, source))?;
        Ok(&self.file)
    }

    /// Read the whole file from the start.
    ///
    /// # Errors
    ///
    /// Returns the failed seek or read, or `TooLarge`.
    pub fn read_all(&mut self, max_len: u64) -> Result<Vec<u8>, CustodyError> {
        let mut contents = Vec::new();
        let read = self
            .reader()?
            .take(max_len.saturating_add(1))
            .read_to_end(&mut contents);
        read.map_err(|source| CustodyError::io("read", &self.path, source))?;
        check_length(&contents, max_len, &self.path)?;
        Ok(contents)
    }

    /// Current length from the opened descriptor.
    ///
    /// # Errors
    ///
    /// Returns the failed `fstat`.
    pub fn len(&self) -> Result<u64, CustodyError> {
        self.file
            .metadata()
            .map(|metadata| metadata.len())
            .map_err(|source| CustodyError::io("fstat", &self.path, source))
    }

    /// Whether the opened descriptor currently has zero length.
    ///
    /// # Errors
    ///
    /// Returns the failed `fstat`, just as [`Self::len`] does.
    pub fn is_empty(&self) -> Result<bool, CustodyError> {
        self.len().map(|length| length == 0)
    }

    /// Append `bytes` at end of file.
    ///
    /// # Errors
    ///
    /// Returns the failed write. Partial writes are possible; callers
    /// needing atomicity truncate back with [`CustodyFile::truncate`].
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), CustodyError> {
        self.file
            .write_all(bytes)
            .map_err(|source| CustodyError::io("write", &self.path, source))
    }

    /// Truncate to `len` bytes.
    ///
    /// # Errors
    ///
    /// Returns the failed `ftruncate`.
    pub fn truncate(&mut self, len: u64) -> Result<(), CustodyError> {
        self.file
            .set_len(len)
            .map_err(|source| CustodyError::io("ftruncate", &self.path, source))
    }

    /// Make written data durable.
    ///
    /// # Errors
    ///
    /// Returns the failed synchronization.
    pub fn sync(&self) -> Result<(), CustodyError> {
        sync_file(&self.file, &self.path)
    }

    /// Path this file was opened from (diagnostic only).
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

// ============================================================================
// Helpers
// ============================================================================

/// Ownership and type evidence read from an opened descriptor.
struct DescriptorStat {
    kind: FileType,
    uid: u32,
    mode: u32,
    links: u64,
    size: i64,
}

/// A `stat` field in the width custody compares it in. The fields' types
/// differ by platform (`mode_t` is `u32` on Linux and `u16` on Darwin;
/// `nlink_t` is `u64`, `u32` or `u16`), so the conversion is lossless on
/// each and the identity on some.
fn widened<T: Into<U>, U>(field: T) -> U {
    field.into()
}

fn descriptor_stat(fd: impl AsFd, path: &Path) -> Result<DescriptorStat, CustodyError> {
    let stat = fstat(fd).map_err(|errno| CustodyError::io("fstat", path, errno))?;
    Ok(DescriptorStat {
        kind: FileType::from_raw_mode(stat.st_mode),
        uid: stat.st_uid,
        mode: widened::<_, u32>(stat.st_mode) & publication::PERMISSION_BITS,
        links: widened(stat.st_nlink),
        size: widened(stat.st_size),
    })
}

/// Reject contents longer than `max_len`. A length not representable
/// as `u64` is also too large.
fn check_length(contents: &[u8], max_len: u64, path: &Path) -> Result<(), CustodyError> {
    match u64::try_from(contents.len()) {
        Ok(len) if len <= max_len => Ok(()),
        Ok(_) | Err(_) => Err(CustodyError::TooLarge {
            path: path.to_path_buf(),
            limit: max_len,
        }),
    }
}

fn normalized_components(path: &Path) -> Result<Vec<&OsStr>, CustodyError> {
    if !path.is_absolute() {
        return Err(CustodyError::InvalidPath {
            path: path.to_path_buf(),
        });
    }
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => components.push(name),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(CustodyError::InvalidPath {
                    path: path.to_path_buf(),
                });
            }
        }
    }
    Ok(components)
}

fn validate_name(name: &str) -> Result<(), CustodyError> {
    if publication::is_file_name(OsStr::new(name)) {
        Ok(())
    } else {
        Err(CustodyError::InvalidName)
    }
}

/// Open the directory `component` under `parent` without following a
/// link, as `access` says: [`TRAVERSED`] or [`KEPT`].
fn open_directory(
    parent: impl AsFd,
    component: &Path,
    full_path: &Path,
    access: OFlags,
) -> Result<OwnedFd, CustodyError> {
    let parent = parent.as_fd();
    match openat(
        parent,
        component.as_os_str().as_bytes(),
        access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(errno) => match statat(
            parent,
            component.as_os_str().as_bytes(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) => match FileType::from_raw_mode(stat.st_mode) {
                FileType::Symlink => Err(CustodyError::SymbolicLink {
                    path: full_path.to_path_buf(),
                }),
                FileType::Directory => Err(CustodyError::io("openat", full_path, errno)),
                _ => Err(CustodyError::NotDirectory {
                    path: full_path.to_path_buf(),
                }),
            },
            Err(_) => Err(CustodyError::io("openat", full_path, errno)),
        },
    }
}

fn verify_ancestor(fd: &OwnedFd, path: &Path, policy: CustodyPolicy) -> Result<(), CustodyError> {
    let stat = descriptor_stat(fd, path)?;
    if stat.kind != FileType::Directory {
        return Err(CustodyError::NotDirectory {
            path: path.to_path_buf(),
        });
    }
    let above_home = policy
        .home
        .is_some_and(|home| home != path && home.starts_with(path));
    if !above_home && stat.uid != 0 && stat.uid != policy.owner_uid {
        return Err(CustodyError::UntrustedOwner {
            path: path.to_path_buf(),
            uid: stat.uid,
        });
    }
    let shared_writable = stat.mode & GROUP_OTHER_WRITE != 0;
    let sticky = stat.mode & STICKY_BIT != 0;
    if shared_writable && !(sticky && (above_home || stat.uid == 0)) {
        return Err(CustodyError::UnsafeMode {
            path: path.to_path_buf(),
            mode: stat.mode,
        });
    }
    Ok(())
}

fn verify_target_directory(
    fd: &OwnedFd,
    path: &Path,
    policy: CustodyPolicy,
) -> Result<(), CustodyError> {
    let stat = descriptor_stat(fd, path)?;
    if stat.kind != FileType::Directory {
        return Err(CustodyError::NotDirectory {
            path: path.to_path_buf(),
        });
    }
    if stat.uid != policy.owner_uid {
        return Err(CustodyError::UntrustedOwner {
            path: path.to_path_buf(),
            uid: stat.uid,
        });
    }
    if stat.mode != policy.directory_mode {
        return Err(CustodyError::UnsafeMode {
            path: path.to_path_buf(),
            mode: stat.mode,
        });
    }
    Ok(())
}

fn verify_file(
    fd: impl AsFd,
    path: &Path,
    policy: CustodyPolicy,
) -> Result<DescriptorStat, CustodyError> {
    verify_entry(fd, path, policy, FileType::RegularFile)
}

/// Verify an opened entry against the file policy: the `kind` asked for
/// (a regular file, or a hold's FIFO), the policy owner, the exact file
/// mode, and one link.
fn verify_entry(
    fd: impl AsFd,
    path: &Path,
    policy: CustodyPolicy,
    kind: FileType,
) -> Result<DescriptorStat, CustodyError> {
    let stat = descriptor_stat(fd, path)?;
    if stat.kind == FileType::Symlink {
        return Err(CustodyError::SymbolicLink {
            path: path.to_path_buf(),
        });
    }
    if stat.kind != kind {
        let path = path.to_path_buf();
        return Err(if kind == FileType::Fifo {
            CustodyError::NotFifo { path }
        } else {
            CustodyError::NotRegularFile { path }
        });
    }
    if stat.uid != policy.owner_uid {
        return Err(CustodyError::UntrustedOwner {
            path: path.to_path_buf(),
            uid: stat.uid,
        });
    }
    if stat.mode != policy.file_mode {
        return Err(CustodyError::UnsafeMode {
            path: path.to_path_buf(),
            mode: stat.mode,
        });
    }
    if stat.links != 1 {
        return Err(CustodyError::MultipleLinks {
            path: path.to_path_buf(),
            links: stat.links,
        });
    }
    Ok(stat)
}

/// Refuse two descriptors of different files: device and inode compared
/// on the descriptors themselves.
#[cfg(target_os = "linux")]
fn same_file(first: impl AsFd, second: impl AsFd, path: &Path) -> Result<(), CustodyError> {
    let first = fstat(first).map_err(|errno| CustodyError::io("fstat", path, errno))?;
    let second = fstat(second).map_err(|errno| CustodyError::io("fstat", path, errno))?;
    if first.st_dev == second.st_dev && first.st_ino == second.st_ino {
        Ok(())
    } else {
        Err(CustodyError::Replaced {
            path: path.to_path_buf(),
        })
    }
}

/// Make `file`'s data durable ([`publication::sync_file`]).
fn sync_file(file: &File, path: &Path) -> Result<(), CustodyError> {
    publication::sync_file(file).map_err(|source| CustodyError::io("fsync", path, source))
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;
    use crate::v1::process::effective_uid;
    use crate::v1::test_seams::CustodyRoot;

    /// Root is mapped where a line maps the outside uid 0, under the uid
    /// inside it; a map of the user alone does not map root; a line that
    /// is not three numbers is no answer.
    #[test]
    fn a_uid_map_maps_root_only_where_a_line_maps_the_outside_uid_zero() {
        assert_eq!(
            mapped_root("         0          0 4294967295\n"),
            Some(RootMapping::Mapped(0))
        );
        assert_eq!(
            mapped_root("      1000       1000          1\n"),
            Some(RootMapping::Unmapped)
        );
        assert_eq!(
            mapped_root("         0       1000          1\n     65534          0          1\n"),
            Some(RootMapping::Mapped(65534))
        );
        assert_eq!(mapped_root(""), Some(RootMapping::Unmapped));
        assert_eq!(mapped_root("0 0\n"), None);
        assert_eq!(mapped_root("a 0 1\n"), None);
    }

    /// The system configuration's policy is root's, world-readable, under
    /// the uid root's files read as here.
    #[test]
    fn the_system_configuration_policy_is_roots_as_this_process_reads_it() {
        let policy = CustodyPolicy::system_configuration();
        assert_eq!(policy.owner_uid, root_as_seen());
        assert_eq!((policy.directory_mode, policy.file_mode), (0o755, 0o644));
        assert_eq!(policy.home, None);
    }

    /// The configuration this user publishes is held to this user and the
    /// home bound of the user's own state, with the modes of root's
    /// configuration.
    #[test]
    fn the_users_configuration_policy_is_the_users_own_bounded_at_its_home() {
        let policy = CustodyPolicy::user_configuration();
        let own = CustodyPolicy::user_private();
        assert_eq!((policy.owner_uid, policy.home), (own.owner_uid, own.home));
        assert_eq!((policy.directory_mode, policy.file_mode), (0o755, 0o644));
    }

    #[test]
    fn replace_then_read_round_trips() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        dir.replace_file("state.toml", b"first").unwrap();
        dir.replace_file("state.toml", b"second").unwrap();
        assert_eq!(
            dir.read_file("state.toml", 1024).unwrap().as_deref(),
            Some(&b"second"[..])
        );
        let metadata = std::fs::symlink_metadata(path.join("state.toml")).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.nlink(), 1);
    }

    #[test]
    fn replace_leaves_no_temporary_files() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        dir.replace_file("state.toml", b"value").unwrap();
        let names: Vec<_> = std::fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("state.toml")]);
    }

    #[test]
    fn seekable_reader_pins_the_checked_file_and_cannot_write() {
        let root = CustodyRoot::new();
        let directory = root.held();
        assert!(directory.open_readonly("log", 4).unwrap().is_none());
        assert!(
            matches!(directory.verify_file("log"), Err(CustodyError::Io { source, .. })
            if source.kind() == io::ErrorKind::NotFound)
        );
        directory.create_file("log", b"data").unwrap();
        directory.verify_file("log").unwrap();
        let mut reader = directory.open_readonly("log", 4).unwrap().unwrap();
        directory.replace_file("log", b"other").unwrap();
        assert!(reader.write_all(b"x").is_err());
        reader.seek(io::SeekFrom::Start(2)).unwrap();
        let mut suffix = [0; 2];
        reader.read_exact(&mut suffix).unwrap();
        assert_eq!(&suffix, b"ta");
        assert!(matches!(
            directory.open_readonly("log", 4),
            Err(CustodyError::TooLarge { .. })
        ));
    }

    #[test]
    fn absent_file_reads_as_none() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        assert!(dir.read_file("missing", 16).unwrap().is_none());
    }

    #[test]
    fn symlinked_file_is_rejected_for_read_and_replace() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        std::fs::write(path.join("target"), b"secret").unwrap();
        std::os::unix::fs::symlink(path.join("target"), path.join("state.toml")).unwrap();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        assert!(matches!(
            dir.read_file("state.toml", 64),
            Err(CustodyError::SymbolicLink { .. })
        ));
        assert!(matches!(
            dir.replace_file("state.toml", b"x"),
            Err(CustodyError::SymbolicLink { .. })
        ));
        assert!(matches!(
            dir.open_append("state.toml"),
            Err(CustodyError::SymbolicLink { .. })
        ));
        assert_eq!(std::fs::read(path.join("target")).unwrap(), b"secret");
    }

    #[test]
    fn symlinked_directory_component_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let real = path.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&real, path.join("link")).unwrap();
        assert!(matches!(
            TrustedDirectory::open(&path.join("link"), CustodyPolicy::user_private()),
            Err(CustodyError::SymbolicLink { .. })
        ));
    }

    #[test]
    fn wrong_directory_mode_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            TrustedDirectory::open(&path, CustodyPolicy::user_private()),
            Err(CustodyError::UnsafeMode { mode: 0o755, .. })
        ));
    }

    #[test]
    fn group_writable_ancestor_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let parent = path.join("parent");
        let child = parent.join("child");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            TrustedDirectory::open(&child, CustodyPolicy::user_private()),
            Err(CustodyError::UnsafeMode { .. })
        ));
    }

    /// Custody verifies and passes through an ancestor; it reads nothing
    /// of it. A process confined to its own directories (Landlock) is
    /// refused a read of `/` and of every directory above the one it
    /// keeps, exactly as this ancestor refuses one.
    #[test]
    fn an_ancestor_that_may_be_searched_but_not_read_is_passed_through() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let ancestor = path.join("searchable");
        let kept = ancestor.join("kept");
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o100)).unwrap();
        assert!(
            std::fs::read_dir(&ancestor).is_err(),
            "the ancestor cannot be read"
        );

        let opened = TrustedDirectory::open(&kept, CustodyPolicy::user_private());
        let parent = TrustedDirectory::open_parent(&kept, CustodyPolicy::user_private());
        // Restored before any assertion, or the directory cannot be removed.
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o700)).unwrap();

        let dir = opened.expect("opened through an unreadable ancestor");
        dir.replace_file("state.toml", b"kept").unwrap();
        assert_eq!(
            dir.read_file("state.toml", 16).unwrap().as_deref(),
            Some(&b"kept"[..])
        );
        parent
            .expect("opened as a parent through an unreadable ancestor")
            .create_directory("child", CustodyPolicy::user_private())
            .unwrap();
    }

    #[test]
    fn wrong_owner_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let foreign = CustodyPolicy {
            owner_uid: effective_uid().wrapping_add(1),
            ..CustodyPolicy::user_private()
        };
        assert!(matches!(
            TrustedDirectory::open(&path, foreign),
            Err(CustodyError::UntrustedOwner { .. })
        ));
    }

    #[test]
    fn wrong_file_mode_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        std::fs::write(path.join("state.toml"), b"x").unwrap();
        std::fs::set_permissions(
            path.join("state.toml"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        assert!(matches!(
            dir.read_file("state.toml", 64),
            Err(CustodyError::UnsafeMode { mode: 0o644, .. })
        ));
    }

    #[test]
    fn hard_linked_file_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        std::fs::write(path.join("state.toml"), b"x").unwrap();
        std::fs::set_permissions(
            path.join("state.toml"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::fs::hard_link(path.join("state.toml"), path.join("alias")).unwrap();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        assert!(matches!(
            dir.read_file("state.toml", 64),
            Err(CustodyError::MultipleLinks { links: 2, .. })
        ));
    }

    #[test]
    fn special_file_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let _listener = std::os::unix::net::UnixListener::bind(path.join("state.toml")).unwrap();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        assert!(matches!(
            dir.read_file("state.toml", 64),
            Err(CustodyError::Io { .. } | CustodyError::NotRegularFile { .. })
        ));
    }

    #[test]
    fn oversized_file_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        dir.replace_file("state.toml", &[b'x'; 65]).unwrap();
        assert!(matches!(
            dir.read_file("state.toml", 64),
            Err(CustodyError::TooLarge { limit: 64, .. })
        ));
    }

    #[test]
    fn parent_replacement_cannot_redirect_opened_directory() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let original = path.join("state");
        std::fs::create_dir(&original).unwrap();
        std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = TrustedDirectory::open(&original, CustodyPolicy::user_private()).unwrap();

        let moved = path.join("moved");
        std::fs::rename(&original, &moved).unwrap();
        std::fs::create_dir(&original).unwrap();

        dir.replace_file("state.toml", b"pinned").unwrap();
        assert_eq!(std::fs::read(moved.join("state.toml")).unwrap(), b"pinned");
        assert!(!original.join("state.toml").exists());
    }

    #[test]
    fn invalid_names_and_paths_are_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        for name in ["", ".", "..", "a/b", "a\0b"] {
            assert!(matches!(
                dir.read_file(name, 1),
                Err(CustodyError::InvalidName)
            ));
        }
        assert!(matches!(
            TrustedDirectory::open(Path::new("relative"), CustodyPolicy::user_private()),
            Err(CustodyError::InvalidPath { .. })
        ));
        assert!(matches!(
            TrustedDirectory::open(&path.join("..").join("x"), CustodyPolicy::user_private()),
            Err(CustodyError::InvalidPath { .. })
        ));
    }

    #[test]
    fn append_creates_with_exact_mode_and_appends() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let mut file = dir.open_append("journal.jsonl").unwrap();
        {
            let _lock = file.lock_exclusive().unwrap();
        }
        file.append(b"one\n").unwrap();
        file.sync().unwrap();
        drop(file);
        let mut file = dir.open_append("journal.jsonl").unwrap();
        file.append(b"two\n").unwrap();
        assert_eq!(file.read_all(1024).unwrap(), b"one\ntwo\n");
        assert_eq!(file.len().unwrap(), 8);
        file.truncate(4).unwrap();
        assert_eq!(file.read_all(1024).unwrap(), b"one\n");
        let metadata = std::fs::symlink_metadata(path.join("journal.jsonl")).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o600);
    }

    /// A temporary file the policy refuses (here: another owner is
    /// required) is removed, and nothing is published.
    #[test]
    fn a_temporary_the_policy_refuses_publishes_nothing() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let foreign = TrustedDirectory {
            fd: dir.fd.try_clone().unwrap(),
            path: path.clone(),
            policy: CustodyPolicy {
                owner_uid: effective_uid().wrapping_add(1),
                ..CustodyPolicy::user_private()
            },
        };
        assert!(matches!(
            foreign.replace_file("state.toml", b"x"),
            Err(CustodyError::UntrustedOwner { .. })
        ));
        assert!(std::fs::read_dir(&path).unwrap().next().is_none());
    }

    #[test]
    fn invalid_permissions_refuse_creation_before_mutation() {
        let root = CustodyRoot::new();
        let mut dir = root.held();
        dir.policy.file_mode = 0o100_600;
        let policy = CustodyPolicy {
            directory_mode: 0x1_01c0,
            ..CustodyPolicy::user_private()
        };
        assert!(dir.create_directory("child", policy).is_err());
        assert!(dir.open_append("log").is_err());
        #[cfg(target_os = "linux")]
        assert!(dir.create_hold("hold").is_err());
        assert!(std::fs::read_dir(root.path()).unwrap().next().is_none());
    }

    #[test]
    fn create_file_never_clobbers() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        dir.create_file("enrollment.toml", b"first").unwrap();
        assert!(matches!(
            dir.create_file("enrollment.toml", b"second"),
            Err(CustodyError::AlreadyExists { .. })
        ));
        assert_eq!(
            std::fs::read(path.join("enrollment.toml")).unwrap(),
            b"first"
        );
        let names: Vec<_> = std::fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("enrollment.toml")]);
    }

    #[test]
    fn create_file_does_not_replace_symlink() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        std::fs::write(path.join("victim"), b"victim").unwrap();
        std::os::unix::fs::symlink(path.join("victim"), path.join("enrollment.toml")).unwrap();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        assert!(matches!(
            dir.create_file("enrollment.toml", b"x"),
            Err(CustodyError::AlreadyExists { .. })
        ));
        assert!(
            std::fs::symlink_metadata(path.join("enrollment.toml"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn evidence_stream_uses_the_held_file_and_never_publishes_a_failed_prefix() {
        let root = CustodyRoot::new();
        let dir = root.held();
        let mut file = dir.open_append("source").unwrap();
        file.append(b"original").unwrap();
        dir.replace_file("source", b"replacement").unwrap();
        let mut source = file.reader().unwrap();
        let result = dir.create_with("copy", |out| {
            io::copy(&mut source, out)?;
            Err(io::Error::other("incomplete"))
        });
        assert!(matches!(result, Err(CustodyError::Io { .. })));
        assert_eq!(dir.file_names("", "").unwrap(), ["source"]);
        drop(source);
        let mut source = file.reader().unwrap();
        dir.create_with("copy", |out| io::copy(&mut source, out).map(|_| ()))
            .unwrap();
        assert_eq!(
            std::fs::read(root.path().join("copy")).unwrap(),
            b"original"
        );
    }

    #[test]
    fn preserve_copy_keeps_source_and_writes_evidence() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        dir.create_file("journal", b"abc").unwrap();
        let mut source = dir.open_append("journal").unwrap();
        source.try_lock_exclusive_until_close().unwrap();
        assert!(matches!(
            dir.preserve_copy(&mut source, "journal.broken.3", 2, |_| Ok(())),
            Err(CustodyError::TooLarge { .. })
        ));
        assert!(!dir.exists("journal.broken.3").unwrap());
        dir.preserve_copy(&mut source, "journal.broken.3", 3, |_| Ok(()))
            .unwrap();
        assert_eq!(std::fs::read(path.join("journal")).unwrap(), b"abc");
        assert_eq!(
            std::fs::read(path.join("journal.broken.3")).unwrap(),
            b"abc"
        );
        assert!(matches!(
            dir.preserve_copy(&mut source, "journal.broken.3", 64, |_| Ok(())),
            Err(CustodyError::AlreadyExists { .. })
        ));
    }

    #[test]
    fn preservation_requires_verification_of_the_entire_held_file() {
        let root = CustodyRoot::new();
        let dir = root.held();
        let bytes = vec![9; 20_000];
        let mut source = dir.open_append("journal").unwrap();
        source.try_lock_exclusive_until_close().unwrap();
        source.append(&bytes).unwrap();
        let mut seen = 0;
        let mut ended = false;
        let result = dir.preserve_copy(&mut source, "evidence", 20_000, |event| {
            assert!(!ended);
            match event {
                Evidence::Chunk(chunk) => {
                    assert_eq!(chunk, &bytes[seen..seen + chunk.len()]);
                    seen += chunk.len();
                }
                Evidence::End => {
                    assert_eq!(seen, bytes.len());
                    ended = true;
                    return Err(io::Error::other("verification failed"));
                }
            }
            Ok(())
        });
        assert!(ended);
        assert!(matches!(result, Err(CustodyError::Io { .. })));
        assert_eq!(dir.file_names("", "").unwrap(), ["journal"]);
        assert_eq!(source.read_all(20_000).unwrap(), bytes);
    }

    #[test]
    fn evidence_follows_the_locked_inode_and_refuses_length_changes() {
        let root = CustodyRoot::new();
        let directory = root.held();
        let mut source = directory.open_append("source").unwrap();
        source.try_lock_exclusive_until_close().unwrap();
        let original = vec![7; 20_000];
        source.append(&original).unwrap();
        let moved = root.path().join("moved");
        std::fs::rename(root.path().join("source"), &moved).unwrap();
        directory.create_file("source", b"replacement").unwrap();
        directory
            .preserve_copy(&mut source, "copy", 20_000, |_| Ok(()))
            .unwrap();
        assert_eq!(std::fs::read(root.path().join("copy")).unwrap(), original);
        for length in [20_001, 0] {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&moved)
                .unwrap();
            let result =
                directory.preserve_copy(&mut source, "changed", 30_000, |event| match event {
                    Evidence::Chunk(_) => file.set_len(length),
                    Evidence::End => panic!("changed input reached verification"),
                });
            assert!(matches!(result, Err(CustodyError::Io { .. })));
            assert!(!directory.exists("changed").unwrap());
        }
    }

    #[test]
    fn second_lifetime_lock_is_rejected() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let first = dir.open_append("journal").unwrap();
        first.try_lock_exclusive_until_close().unwrap();
        let second = dir.open_append("journal").unwrap();
        assert!(matches!(
            second.try_lock_exclusive_until_close(),
            Err(CustodyError::Locked { .. })
        ));
        drop(first);
        second.try_lock_exclusive_until_close().unwrap();
    }

    #[test]
    fn reconcile_reads_decides_and_replaces_under_one_lock() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let created = dir
            .reconcile_file::<std::convert::Infallible>("fstab", 1024, |current| {
                assert!(current.is_none());
                Ok(Some(b"UUID=1 /workspace apfs rw\n".to_vec()))
            })
            .unwrap();
        assert!(created);
        let unchanged = dir
            .reconcile_file::<std::convert::Infallible>("fstab", 1024, |current| {
                Ok(Some(current.unwrap().to_vec()))
            })
            .unwrap();
        assert!(!unchanged, "identical replacement writes nothing");
        let untouched = dir
            .reconcile_file::<std::convert::Infallible>("fstab", 1024, |_| Ok(None))
            .unwrap();
        assert!(!untouched);
        assert_eq!(
            std::fs::read(path.join("fstab")).unwrap(),
            b"UUID=1 /workspace apfs rw\n"
        );
    }

    #[test]
    fn reconcile_decision_failure_writes_nothing() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        dir.replace_file("fstab", b"original").unwrap();
        let result = dir.reconcile_file("fstab", 1024, |_| Err("no"));
        assert!(matches!(result, Err(ReconcileError::Decide("no"))));
        assert_eq!(std::fs::read(path.join("fstab")).unwrap(), b"original");
    }

    #[test]
    fn reconcile_excludes_a_second_holder_until_done() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let other = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let held = dir.lock_exclusive().unwrap();
        assert!(matches!(
            flock(&other.fd, FlockOperation::NonBlockingLockExclusive),
            Err(Errno::WOULDBLOCK)
        ));
        drop(held);
        flock(&other.fd, FlockOperation::NonBlockingLockExclusive).unwrap();
    }

    #[test]
    fn create_directory_creates_with_exact_mode_and_verifies_existing() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let child = dir
            .create_directory("state", CustodyPolicy::user_private())
            .unwrap();
        assert_eq!(child.path(), path.join("state"));
        let mode = std::fs::metadata(path.join("state"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o700);
        child.replace_file("x", b"1").unwrap();
        let again = dir
            .create_directory("state", CustodyPolicy::user_private())
            .unwrap();
        assert_eq!(again.read_file("x", 8).unwrap().as_deref(), Some(&b"1"[..]));
        std::fs::set_permissions(path.join("state"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(matches!(
            dir.create_directory("state", CustodyPolicy::user_private()),
            Err(CustodyError::UnsafeMode { mode: 0o755, .. })
        ));
    }

    #[test]
    fn open_parent_tolerates_final_mode_but_not_shared_writability() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let parent = path.join("Application Support");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            TrustedDirectory::open(&parent, CustodyPolicy::user_private()),
            Err(CustodyError::UnsafeMode { mode: 0o755, .. })
        ));
        let opened = TrustedDirectory::open_parent(&parent, CustodyPolicy::user_private()).unwrap();
        let child = opened
            .create_directory("product", CustodyPolicy::user_private())
            .unwrap();
        assert_eq!(
            std::fs::metadata(child.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(
            TrustedDirectory::open_parent(&parent, CustodyPolicy::user_private()),
            Err(CustodyError::UnsafeMode { mode: 0o775, .. })
        ));
    }

    #[test]
    fn every_mutation_takes_the_directory_lock() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let observer = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let held = observer.lock_exclusive().unwrap();
        // With the lock held elsewhere, a mutation blocks; prove it by
        // running it on another thread and observing that it completes
        // only after release.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (finished_tx, finished_rx) = std::sync::mpsc::channel();
        let worker_policy = CustodyPolicy::user_private();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            dir.replace_file("f", b"x").unwrap();
            dir.create_file("g", b"y").unwrap();
            assert!(dir.remove_file("g").unwrap());
            dir.create_directory("d", worker_policy).unwrap();
            finished_tx.send(()).unwrap();
        });
        started_rx.recv().unwrap();
        assert!(
            finished_rx
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "mutation ran without the lock"
        );
        drop(held);
        finished_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        worker.join().unwrap();
        assert_eq!(std::fs::read(path.join("f")).unwrap(), b"x");
    }

    #[test]
    fn create_directory_refuses_link_and_file_at_name() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        let real = path.join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, path.join("link")).unwrap();
        assert!(matches!(
            dir.create_directory("link", CustodyPolicy::user_private()),
            Err(CustodyError::SymbolicLink { .. })
        ));
        std::fs::write(path.join("file"), b"").unwrap();
        assert!(matches!(
            dir.create_directory("file", CustodyPolicy::user_private()),
            Err(CustodyError::NotDirectory { .. })
        ));
        assert!(matches!(
            dir.open_directory("link", CustodyPolicy::user_private()),
            Err(CustodyError::SymbolicLink { .. })
        ));
    }

    #[test]
    fn exists_never_follows_links() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        assert!(!dir.exists("nothing").unwrap());
        std::os::unix::fs::symlink(path.join("nothing"), path.join("dangling")).unwrap();
        assert!(
            dir.exists("dangling").unwrap(),
            "a dangling link is an entry"
        );
    }

    #[test]
    fn remove_file_removes_only_policy_files() {
        let root = CustodyRoot::new();
        let path = root.path().to_path_buf();
        let dir = TrustedDirectory::open(&path, CustodyPolicy::user_private()).unwrap();
        assert!(!dir.remove_file("absent").unwrap());
        dir.replace_file("plist", b"x").unwrap();
        assert!(dir.remove_file("plist").unwrap());
        assert!(!path.join("plist").exists());
        std::fs::write(path.join("victim"), b"victim").unwrap();
        std::os::unix::fs::symlink(path.join("victim"), path.join("plist")).unwrap();
        assert!(matches!(
            dir.remove_file("plist"),
            Err(CustodyError::SymbolicLink { .. })
        ));
        assert_eq!(std::fs::read(path.join("victim")).unwrap(), b"victim");
        std::fs::create_dir(path.join("subdir")).unwrap();
        assert!(matches!(
            dir.remove_file("subdir"),
            Err(CustodyError::NotRegularFile { .. } | CustodyError::Io { .. })
        ));
    }

    #[test]
    fn listing_names_the_files_of_a_prefix_and_suffix_in_order() {
        let root = CustodyRoot::new();
        let directory = root.held();
        for name in [
            "lease.b.json",
            "lease.a.json",
            "leases.lock",
            "other.json",
            "lease..json",
        ] {
            directory.create_file(name, b"{}").unwrap();
        }
        // `lease..json` has nothing between the prefix and the suffix.
        assert_eq!(
            directory.file_names("lease.", ".json").unwrap(),
            ["lease.a.json", "lease.b.json"]
        );
        assert_eq!(
            directory.file_names("absent.", ".json").unwrap(),
            Vec::<String>::new()
        );
    }

    /// `owner`'s policy bounded at `home`.
    fn bounded_at(home: &Path, owner_uid: u32) -> CustodyPolicy {
        CustodyPolicy {
            owner_uid,
            home: Some(Box::leak(home.to_path_buf().into_boxed_path())),
            ..CustodyPolicy::user_private()
        }
    }

    /// A directory above the home bound is not judged by its owner: here
    /// the test's own directory, another owner to a policy of uid + 1.
    /// The same directory at or below the bound is refused.
    #[test]
    fn an_ancestor_above_the_home_bound_is_not_judged_by_its_owner() {
        let root = CustodyRoot::new();
        let home = root.subdirectory("home");
        let foreign = effective_uid().wrapping_add(1);
        TrustedDirectory::open_parent(root.path(), bounded_at(&home, foreign))
            .expect("above the bound, the owner is not judged");
        assert!(matches!(
            TrustedDirectory::open_parent(
                root.path(),
                CustodyPolicy {
                    owner_uid: foreign,
                    home: None,
                    ..CustodyPolicy::user_private()
                }
            ),
            Err(CustodyError::UntrustedOwner { .. })
        ));
        assert!(matches!(
            TrustedDirectory::open_parent(&home, bounded_at(&home, foreign)),
            Err(CustodyError::UntrustedOwner { .. })
        ));
    }

    /// Above the home bound a directory writable by others is accepted
    /// only with the sticky bit, whoever owns it; at the bound and below
    /// it, only when root owns it. The second policy is bounded at the
    /// directory itself, so the directory is judged and none above it is
    /// judged by its owner, whatever uid `/` reads as here.
    #[test]
    fn a_shared_writable_ancestor_above_the_home_bound_is_accepted_only_sticky() {
        let root = CustodyRoot::new();
        let home = root.subdirectory("home");
        let own = effective_uid();
        let mode = |mode| {
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o1777);
        let sticky_bounded = TrustedDirectory::open_parent(root.path(), bounded_at(&home, own));
        let sticky_at_the_bound =
            TrustedDirectory::open_parent(root.path(), bounded_at(root.path(), own));
        mode(0o777);
        let shared_bounded = TrustedDirectory::open_parent(root.path(), bounded_at(&home, own));
        mode(0o700);
        sticky_bounded.expect("sticky above the bound");
        assert!(matches!(
            sticky_at_the_bound,
            Err(CustodyError::UnsafeMode { mode: 0o1777, .. })
        ));
        assert!(matches!(
            shared_bounded,
            Err(CustodyError::UnsafeMode { mode: 0o777, .. })
        ));
    }

    /// The user's own policy is bounded at the account database's home
    /// directory, absolute and normalized, where the account has one.
    #[test]
    fn the_users_own_policy_is_bounded_at_the_account_home_directory() {
        let recorded = crate::v1::account::home_for_uid(effective_uid()).unwrap();
        let bound = CustodyPolicy::user_private().home;
        match recorded {
            Some(home) if normalized_components(&home).is_ok() => {
                assert_eq!(bound, Some(home.as_path()));
            }
            Some(_) | None => assert_eq!(bound, None),
        }
        assert_eq!(CustodyPolicy::ROOT_PRIVATE.home, None);
        assert_eq!(CustodyPolicy::ROOT_CONFIGURATION.home, None);
    }

    #[cfg(target_os = "linux")]
    mod holds {
        use super::*;

        fn custody() -> (CustodyRoot, TrustedDirectory) {
            let root = CustodyRoot::new();
            let directory = root.held();
            (root, directory)
        }

        #[test]
        fn continuous_input_cannot_monopolize_a_hold_observation() {
            let (_temporary, directory) = custody();
            let (reader, writer) = directory.create_hold("lease.ref").unwrap();
            let (stop, stopped) = std::sync::mpsc::channel();
            let (ready, started) = std::sync::mpsc::channel();
            let producer = std::thread::spawn(move || {
                rustix::io::write(&writer, &[1; 4096]).unwrap();
                ready.send(()).unwrap();
                while matches!(
                    stopped.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                ) {
                    match rustix::io::write(&writer, &[1; 4096]) {
                        Ok(_) | Err(Errno::AGAIN | Errno::INTR) => {}
                        Err(error) => panic!("{error}"),
                    }
                }
            });
            started.recv().unwrap();
            let (send, result) = std::sync::mpsc::channel();
            let consumer = std::thread::spawn(move || {
                send.send(held(&reader)).unwrap();
                reader
            });
            let observed = result.recv_timeout(std::time::Duration::from_secs(2));
            stop.send(()).unwrap();
            producer.join().unwrap();
            let reader = consumer.join().unwrap();
            assert_eq!(observed.unwrap().unwrap(), Hold::Data);
            assert!((0..32).any(|_| held(&reader).unwrap() == Hold::Closed));
        }

        #[test]
        fn a_replaced_fifo_cannot_supply_the_other_end_of_a_hold() {
            let (temporary, directory) = custody();
            let (reader, writer) = directory.create_hold("lease.ref").unwrap();
            let path = temporary.path().join("lease.ref");
            same_file(&reader, &writer, &path).unwrap();
            assert!(directory.remove_hold("lease.ref").unwrap());
            let (_replacement_reader, replacement_writer) =
                directory.create_hold("lease.ref").unwrap();
            assert!(matches!(
                same_file(&reader, &replacement_writer, &path),
                Err(CustodyError::Replaced { .. })
            ));
        }

        #[test]
        fn a_hold_ends_when_its_last_writer_closes() {
            let (_temporary, directory) = custody();
            let (reader, writer) = directory.create_hold("lease.ref").unwrap();
            let second = rustix::io::dup(&writer).unwrap();
            assert_eq!(held(&reader).unwrap(), Hold::Open);
            drop(writer);
            assert_eq!(held(&reader).unwrap(), Hold::Open);
            drop(second);
            assert_eq!(held(&reader).unwrap(), Hold::Closed);
        }

        /// Bytes a holder writes into its hold neither end it nor keep it.
        #[test]
        fn bytes_a_holder_writes_neither_end_nor_keep_its_hold() {
            let (_temporary, directory) = custody();
            let (reader, writer) = directory.create_hold("lease.ref").unwrap();
            rustix::io::write(&writer, b"noise").unwrap();
            assert_eq!(held(&reader).unwrap(), Hold::Data);
            assert_eq!(held(&reader).unwrap(), Hold::Open);
            rustix::io::write(&writer, b"noise").unwrap();
            drop(writer);
            assert_eq!(held(&reader).unwrap(), Hold::Data);
            assert_eq!(held(&reader).unwrap(), Hold::Closed);
        }

        #[test]
        fn a_hold_is_the_policys_fifo_and_is_made_once() {
            let (temporary, directory) = custody();
            let (_reader, _writer) = directory.create_hold("lease.ref").unwrap();
            let metadata = std::fs::symlink_metadata(temporary.path().join("lease.ref")).unwrap();
            assert!(std::os::unix::fs::FileTypeExt::is_fifo(
                &metadata.file_type()
            ));
            assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
            assert!(matches!(
                directory.create_hold("lease.ref"),
                Err(CustodyError::AlreadyExists { .. })
            ));
        }

        #[test]
        fn a_keeper_reopens_a_hold_its_holder_still_holds() {
            let (_temporary, directory) = custody();
            let (reader, writer) = directory.create_hold("lease.ref").unwrap();
            drop(reader);
            let reopened = directory.reopen_hold("lease.ref").unwrap().unwrap();
            assert_eq!(held(&reopened).unwrap(), Hold::Open);
            drop(writer);
            assert_eq!(held(&reopened).unwrap(), Hold::Closed);
            assert!(directory.reopen_hold("absent.ref").unwrap().is_none());
        }

        #[test]
        fn a_regular_file_or_a_link_is_not_a_hold_and_is_not_removed() {
            let (temporary, directory) = custody();
            let path = temporary.path();
            std::fs::write(path.join("file.ref"), b"").unwrap();
            std::fs::set_permissions(
                path.join("file.ref"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            assert!(matches!(
                directory.reopen_hold("file.ref"),
                Err(CustodyError::NotFifo { .. })
            ));
            assert!(directory.remove_hold("file.ref").is_err());
            assert!(path.join("file.ref").exists());
            std::os::unix::fs::symlink(path.join("file.ref"), path.join("link.ref")).unwrap();
            assert!(matches!(
                directory.reopen_hold("link.ref"),
                Err(CustodyError::SymbolicLink { .. })
            ));
        }

        #[test]
        fn removing_a_hold_leaves_open_ends_working() {
            let (_temporary, directory) = custody();
            let (reader, writer) = directory.create_hold("lease.ref").unwrap();
            assert!(directory.remove_hold("lease.ref").unwrap());
            assert!(directory.reopen_hold("lease.ref").unwrap().is_none());
            drop(writer);
            assert_eq!(held(&reader).unwrap(), Hold::Closed);
            assert!(!directory.remove_hold("lease.ref").unwrap());
        }
    }
}
