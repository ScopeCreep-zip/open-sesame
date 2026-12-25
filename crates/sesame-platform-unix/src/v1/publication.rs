//! Atomic publication of one file into an opened directory: the one
//! implementation of write-temporary, synchronize, rename, synchronize.
//!
//! Every step is relative to the directory's descriptor, so renaming or
//! replacing a component of the directory's path after it was opened
//! cannot redirect the write. The temporary file is created exclusively
//! (`O_CREAT | O_EXCL | O_NOFOLLOW`) under a name no existing entry has, so
//! neither another writer's temporary nor a link planted at a temporary
//! name is written through.
//!
//! The result states how far the publication got: nothing replaced
//! ([`PublishError::NotPublished`] and the variants before it), or the new
//! contents in place with the rename not yet durable
//! ([`PublishError::PublishedNotDurable`]). A failure before the rename
//! removes the temporary file.
//!
//! [`custody`](super::custody) publishes through this module after
//! verifying the directory and the temporary against its policy;
//! `sesame-layout` publishes user files through it by path.
#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{AtFlags, Mode, OFlags, fchmod, openat, renameat, unlinkat};
use rustix::io::Errno;

/// Longest single path component accepted.
pub const MAX_NAME_LENGTH: usize = 255;
/// Attempts to find an unused temporary name before failing.
const TEMP_NAME_ATTEMPTS: u32 = 16;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// What a publication does when an entry already has the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Existing {
    /// Replace it (`renameat`).
    Replace,
    /// Leave it and fail with [`PublishError::AlreadyExists`]
    /// (`renameat2(RENAME_NOREPLACE)`, `renamex_np(RENAME_EXCL)`). An
    /// entry of any type, a dangling link included, counts.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    Refuse,
}

/// Why a publication did not complete. `E` is the error of the caller's
/// check of the temporary file.
#[derive(Debug, thiserror::Error)]
pub enum PublishError<E> {
    /// The name is empty, too long, `.`/`..`, or contains `/` or NUL.
    #[error("invalid file name")]
    InvalidName,
    /// [`Existing::Refuse`] found an entry at the name. Nothing was
    /// replaced.
    #[error("an entry already has the name")]
    AlreadyExists,
    /// No unused temporary name was found. Nothing was replaced.
    #[error("no unused temporary name in the directory")]
    TemporaryNameExhausted,
    /// The caller's check refused the temporary file. Nothing was
    /// replaced.
    #[error("the temporary file was refused")]
    Rejected(#[source] E),
    /// A step before the rename, or the rename, failed. Nothing was
    /// replaced.
    #[error("{operation} failed")]
    NotPublished {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    /// The new contents are at the name, but the directory could not be
    /// synchronized: after a crash the name may hold either version.
    #[error("published; the directory could not be synchronized")]
    PublishedNotDurable(#[source] io::Error),
}

/// Whether `name` is one path component custody and publication accept:
/// not empty, at most [`MAX_NAME_LENGTH`] bytes, not `.` or `..`, without
/// `/` or NUL.
#[must_use]
pub fn is_file_name(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    !(bytes.is_empty()
        || bytes.len() > MAX_NAME_LENGTH
        || bytes == b"."
        || bytes == b".."
        || bytes.contains(&b'/')
        || bytes.contains(&0))
}

pub(super) const PERMISSION_BITS: u32 = 0o7777;

/// Convert permission and special bits to the platform's `mode_t`.
///
/// # Errors
///
/// Reject file types and excess bits before creation. Rustix reserves
/// every bit for external flags, so `Mode::from_bits` accepts them too.
pub fn permissions(bits: u32) -> io::Result<Mode> {
    if bits & !PERMISSION_BITS != 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    rustix::fs::RawMode::try_from(bits)
        .map(Mode::from_bits_retain)
        .map_err(|_| io::ErrorKind::InvalidInput.into())
}

/// Publish `contents` as `name` in `directory` with permission bits
/// `mode`, and synchronize the directory.
///
/// `check` is given the temporary file after its mode is set and before
/// anything is written to it; its error is
/// [`PublishError::Rejected`].
///
/// # Errors
///
/// The [`PublishError`] naming how far the publication got.
pub fn publish<E>(
    directory: BorrowedFd<'_>,
    name: &OsStr,
    contents: &[u8],
    mode: u32,
    existing: Existing,
    check: impl FnOnce(BorrowedFd<'_>) -> Result<(), E>,
) -> Result<(), PublishError<E>> {
    publish_with(directory, name, contents, mode, existing, check, |dir| {
        rustix::fs::fsync(dir).map_err(io::Error::from)
    })
}

/// [`publish`], synchronizing the directory with `sync_directory`: the
/// seam a test injects a failed directory synchronization through.
///
/// # Errors
///
/// As [`publish`].
pub fn publish_with<E>(
    directory: BorrowedFd<'_>,
    name: &OsStr,
    contents: &[u8],
    mode: u32,
    existing: Existing,
    check: impl FnOnce(BorrowedFd<'_>) -> Result<(), E>,
    sync_directory: impl FnOnce(BorrowedFd<'_>) -> io::Result<()>,
) -> Result<(), PublishError<E>> {
    publish_using(
        directory,
        name,
        |file| file.write_all(contents),
        mode,
        existing,
        check,
        sync_directory,
    )
}

/// Stream into the checked temporary under the same publication protocol.
pub(super) fn publish_using<E>(
    directory: BorrowedFd<'_>,
    name: &OsStr,
    write: impl FnOnce(&mut File) -> io::Result<()>,
    mode: u32,
    existing: Existing,
    check: impl FnOnce(BorrowedFd<'_>) -> Result<(), E>,
    sync_directory: impl FnOnce(BorrowedFd<'_>) -> io::Result<()>,
) -> Result<(), PublishError<E>> {
    if !is_file_name(name) {
        return Err(PublishError::InvalidName);
    }
    let mode = permissions(mode).map_err(|error| not_published("mode", error))?;
    let (temporary, descriptor) = create_temporary(directory, name, mode, || {
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    })?;
    let placed = (|| {
        // The creation mode is filtered by the umask.
        fchmod(&descriptor, mode).map_err(|errno| not_published("fchmod", errno))?;
        check(descriptor.as_fd()).map_err(PublishError::Rejected)?;
        let mut file = File::from(descriptor);
        write(&mut file).map_err(|source| not_published("write", source))?;
        sync_file(&file).map_err(|source| not_published("fsync", source))?;
        place(directory, &temporary, name, existing)
    })();
    if let Err(error) = placed {
        if let Err(cleanup) = unlinkat(directory, temporary.as_slice(), AtFlags::empty()) {
            tracing::error!(
                temporary = %String::from_utf8_lossy(&temporary),
                error = %io::Error::from(cleanup),
                "failed to remove a publication's temporary file"
            );
        }
        return Err(error);
    }
    sync_directory(directory).map_err(PublishError::PublishedNotDurable)
}

fn not_published<E>(operation: &'static str, source: impl Into<io::Error>) -> PublishError<E> {
    PublishError::NotPublished {
        operation,
        source: source.into(),
    }
}

/// Move the temporary file to `name` as `existing` states.
fn place<E>(
    directory: BorrowedFd<'_>,
    temporary: &[u8],
    name: &OsStr,
    existing: Existing,
) -> Result<(), PublishError<E>> {
    match existing {
        Existing::Replace => renameat(directory, temporary, directory, name.as_bytes())
            .map_err(|errno| not_published("renameat", errno)),
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        ))]
        Existing::Refuse => match rustix::fs::renameat_with(
            directory,
            temporary,
            directory,
            name.as_bytes(),
            rustix::fs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => Ok(()),
            Err(Errno::EXIST) => Err(PublishError::AlreadyExists),
            Err(errno) => Err(not_published("renameat(NOREPLACE)", errno)),
        },
    }
}

/// The temporary name of sequence `sequence` for `name`:
/// `.{name}.{pid}.{sequence}.tmp`.
fn temporary_name(name: &OsStr, pid: u32, sequence: u64) -> Vec<u8> {
    let mut candidate = Vec::with_capacity(name.len() + 32);
    candidate.push(b'.');
    candidate.extend_from_slice(name.as_bytes());
    candidate.extend_from_slice(format!(".{pid}.{sequence}.tmp").as_bytes());
    candidate
}

/// Create a temporary file for `name` exclusively, skipping every
/// candidate name an entry already has (a link planted by a writer of the
/// directory among them).
fn create_temporary<E>(
    directory: BorrowedFd<'_>,
    name: &OsStr,
    mode: Mode,
    mut next_sequence: impl FnMut() -> u64,
) -> Result<(Vec<u8>, OwnedFd), PublishError<E>> {
    let pid = std::process::id();
    for _ in 0..TEMP_NAME_ATTEMPTS {
        let candidate = temporary_name(name, pid, next_sequence());
        if candidate.len() > MAX_NAME_LENGTH {
            return Err(PublishError::InvalidName);
        }
        match openat(
            directory,
            candidate.as_slice(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        ) {
            Ok(descriptor) => return Ok((candidate, descriptor)),
            Err(Errno::EXIST) => {}
            Err(errno) => return Err(not_published("openat(O_EXCL)", errno)),
        }
    }
    Err(PublishError::TemporaryNameExhausted)
}

/// Make `file`'s data durable. On Apple platforms `fsync` does not reach
/// stable storage; `F_FULLFSYNC` does.
///
/// # Errors
///
/// The synchronization's failure: the data may not be on stable storage.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub fn sync_file(file: &File) -> io::Result<()> {
    rustix::fs::fcntl_fullfsync(file).map_err(io::Error::from)
}

/// Make `file`'s data durable.
///
/// # Errors
///
/// The synchronization's failure: the data may not be on stable storage.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub fn sync_file(file: &File) -> io::Result<()> {
    rustix::fs::fsync(file).map_err(io::Error::from)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use rustix::fs::CWD;

    use super::*;

    fn opened(path: &Path) -> OwnedFd {
        openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the check `publish` takes, which a refusing check answers with an error"
    )]
    fn accept(_: BorrowedFd<'_>) -> Result<(), Infallible> {
        Ok(())
    }

    fn names(path: &Path) -> Vec<std::ffi::OsString> {
        let mut names: Vec<_> = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn permissions_preserve_only_permission_bits() {
        assert_eq!(permissions(0o600).unwrap().as_raw_mode(), 0o600);
        assert_eq!(permissions(0o7777).unwrap().as_raw_mode(), 0o7777);
        assert_eq!(
            permissions(0o10600).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn invalid_permissions_leave_the_destination_untouched() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(temp.path());
        let path = temp.path().join("state");
        std::fs::write(&path, b"original").unwrap();
        for bits in [0o100_600, 0x1_0180, u32::MAX] {
            let result = publish(
                dir.as_fd(),
                OsStr::new("state"),
                b"replacement",
                bits,
                Existing::Replace,
                accept,
            );
            assert!(
                matches!(result, Err(PublishError::NotPublished { source, .. })
                if source.kind() == io::ErrorKind::InvalidInput)
            );
            assert_eq!(std::fs::read(&path).unwrap(), b"original");
            assert_eq!(names(temp.path()), [OsStr::new("state")]);
        }
    }

    #[test]
    fn a_publication_replaces_with_the_exact_mode_and_leaves_no_temporary() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(temp.path());
        for contents in [&b"first"[..], b"second"] {
            publish(
                dir.as_fd(),
                OsStr::new("state"),
                contents,
                0o600,
                Existing::Replace,
                accept,
            )
            .unwrap();
        }
        let path = temp.path().join("state");
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.nlink(), 1);
        assert_eq!(names(temp.path()), ["state"]);
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    #[test]
    fn a_refusing_publication_leaves_an_existing_entry_of_any_type() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(temp.path());
        let publish_refusing = |name: &str| {
            publish(
                dir.as_fd(),
                OsStr::new(name),
                b"new",
                0o600,
                Existing::Refuse,
                accept,
            )
        };
        publish_refusing("file").unwrap();
        assert!(matches!(
            publish_refusing("file"),
            Err(PublishError::AlreadyExists)
        ));
        std::os::unix::fs::symlink(temp.path().join("nothing"), temp.path().join("dangling"))
            .unwrap();
        assert!(matches!(
            publish_refusing("dangling"),
            Err(PublishError::AlreadyExists)
        ));
        assert_eq!(std::fs::read(temp.path().join("file")).unwrap(), b"new");
        assert_eq!(names(temp.path()), ["dangling", "file"]);
    }

    #[test]
    fn a_rejected_temporary_is_removed_and_nothing_is_replaced() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("state"), b"kept").unwrap();
        let dir = opened(temp.path());
        let result = publish(
            dir.as_fd(),
            OsStr::new("state"),
            b"new",
            0o600,
            Existing::Replace,
            |_| Err("refused"),
        );
        assert!(matches!(result, Err(PublishError::Rejected("refused"))));
        assert_eq!(std::fs::read(temp.path().join("state")).unwrap(), b"kept");
        assert_eq!(names(temp.path()), ["state"]);
    }

    #[test]
    fn a_failed_directory_sync_is_a_publication_whose_durability_is_unconfirmed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(temp.path());
        let result = publish_with(
            dir.as_fd(),
            OsStr::new("state"),
            b"new",
            0o600,
            Existing::Replace,
            accept,
            |_| Err(io::Error::other("injected")),
        );
        assert!(matches!(result, Err(PublishError::PublishedNotDurable(_))));
        assert_eq!(std::fs::read(temp.path().join("state")).unwrap(), b"new");
    }

    #[test]
    fn planted_temporary_names_are_skipped_not_followed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(temp.path());
        let victim = temp.path().join("victim");
        std::fs::write(&victim, b"victim").unwrap();
        let pid = std::process::id();
        let name = OsStr::new("state.toml");
        for sequence in 0..2 {
            let planted = temporary_name(name, pid, sequence);
            std::os::unix::fs::symlink(&victim, temp.path().join(OsStr::from_bytes(&planted)))
                .unwrap();
        }
        let mut sequence = 0;
        let (temporary, descriptor) =
            create_temporary::<Infallible>(dir.as_fd(), name, permissions(0o600).unwrap(), || {
                sequence += 1;
                sequence - 1
            })
            .unwrap();
        assert_eq!(temporary, temporary_name(name, pid, 2));
        File::from(descriptor).write_all(b"written").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        assert_eq!(
            std::fs::read(temp.path().join(OsStr::from_bytes(&temporary))).unwrap(),
            b"written"
        );
    }

    #[test]
    fn exhausted_temporary_names_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(temp.path());
        let name = OsStr::new("state.toml");
        let taken = temporary_name(name, std::process::id(), 7);
        std::fs::write(temp.path().join(OsStr::from_bytes(&taken)), b"").unwrap();
        assert!(matches!(
            create_temporary::<Infallible>(dir.as_fd(), name, permissions(0o600).unwrap(), || 7),
            Err(PublishError::TemporaryNameExhausted)
        ));
    }

    #[test]
    fn names_that_are_not_one_component_are_refused() {
        let temp = tempfile::tempdir().unwrap();
        let dir = opened(temp.path());
        for name in ["", ".", "..", "a/b", "a\0b"] {
            assert!(!is_file_name(OsStr::new(name)), "{name:?}");
            assert!(matches!(
                publish(
                    dir.as_fd(),
                    OsStr::new(name),
                    b"x",
                    0o600,
                    Existing::Replace,
                    accept
                ),
                Err(PublishError::InvalidName)
            ));
        }
        assert_eq!(names(temp.path()), Vec::<std::ffi::OsString>::new());
    }
}
