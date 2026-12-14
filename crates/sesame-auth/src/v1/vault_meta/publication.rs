//! Reading and writing the vault metadata file.
//!
//! On Unix both go through custody
//! (`sesame_platform_unix::v1::custody`): the vault directory is opened
//! component by component without following a link and must be its
//! owner's alone, and the file is read and replaced relative to that
//! descriptor. A symbolic link in the directory's or the file's place, a
//! file with a second hard link, and a directory or file of another owner
//! or mode are each refused, and nothing is changed. The file's location
//! is `Layout`'s; this module derives none.

use crate::v1::AuthError;
use std::path::Path;

/// The largest metadata file read or written.
pub(super) const MAX_METADATA_BYTES: u64 = 1024 * 1024;

/// The directory holding `path` and the file's name in it.
fn split(path: &Path) -> Result<(&Path, &str), AuthError> {
    match (
        path.parent(),
        path.file_name().and_then(|name| name.to_str()),
    ) {
        (Some(directory), Some(name)) => Ok((directory, name)),
        _ => Err(AuthError::InvalidVaultFile(format!(
            "vault metadata path {} names no file in a directory",
            path.display()
        ))),
    }
}

/// Refuse metadata larger than [`MAX_METADATA_BYTES`].
fn check_size(path: &Path, len: usize) -> Result<(), AuthError> {
    if u64::try_from(len).is_ok_and(|len| len <= MAX_METADATA_BYTES) {
        Ok(())
    } else {
        Err(AuthError::InvalidVaultFile(format!(
            "vault metadata {} exceeds {MAX_METADATA_BYTES} bytes",
            path.display()
        )))
    }
}

/// The metadata file is absent.
fn absent(path: &Path) -> AuthError {
    AuthError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("vault metadata {} does not exist", path.display()),
    ))
}

#[cfg(unix)]
mod custody {
    use super::{AuthError, MAX_METADATA_BYTES, Path, absent, split};
    use sesame_layout::v1::file::WriteError;
    use sesame_platform_unix::v1::custody::{CustodyError, CustodyPolicy, TrustedDirectory};

    /// A custody failure as an authentication error. A write that was
    /// published and whose directory could not be synchronized keeps that
    /// state ([`WriteError::PublishedNotDurable`]); an operating-system
    /// failure keeps its kind. The custody error, which names the object
    /// it refused, is the source in every case.
    fn failed(error: CustodyError) -> AuthError {
        match &error {
            CustodyError::PublishedNotDurable { source, .. } => AuthError::Write(
                WriteError::PublishedNotDurable(std::io::Error::new(source.kind(), error)),
            ),
            CustodyError::Io { source, .. } => {
                AuthError::Io(std::io::Error::new(source.kind(), error))
            }
            _ => AuthError::Io(std::io::Error::other(error)),
        }
    }

    /// The vault directory `directory` held in custody, this user's alone
    /// ([`CustodyPolicy::user_private`]): the one opening of it, for this
    /// module's reads and writes and for a caller that holds it across
    /// several (`VaultMetadata::directory`).
    pub(in super::super) fn open(directory: &Path) -> Result<TrustedDirectory, AuthError> {
        TrustedDirectory::open(directory, CustodyPolicy::user_private()).map_err(failed)
    }

    pub(in super::super) fn read_in(
        directory: &TrustedDirectory,
        name: &str,
    ) -> Result<Vec<u8>, AuthError> {
        directory
            .read_file(name, MAX_METADATA_BYTES)
            .map_err(failed)?
            .ok_or_else(|| absent(&directory.path().join(name)))
    }

    pub(in super::super) fn read(path: &Path) -> Result<Vec<u8>, AuthError> {
        let (directory, name) = split(path)?;
        read_in(&open(directory)?, name)
    }

    pub(in super::super) fn write(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
        let (directory, name) = split(path)?;
        // The layout creates the directory (and restricts one this user
        // alone could have written in); custody then verifies what it
        // opened and never repairs it.
        sesame_layout::v1::file::create_private_dir(directory)
            .map_err(|e| AuthError::Write(WriteError::NotPublished(e)))?;
        open(directory)?.replace_file(name, bytes).map_err(failed)
    }
}

#[cfg(unix)]
pub(super) use custody::{open, read_in};

/// The bytes of the metadata file at `path`.
///
/// # Errors
///
/// `AuthError::Io` of kind `NotFound` when the directory or the file does
/// not exist, and the custody refusals described in the module
/// documentation.
#[cfg(unix)]
pub(super) fn read(path: &Path) -> Result<Vec<u8>, AuthError> {
    custody::read(path)
}

/// Replace the metadata file at `path` with `bytes`, atomically.
///
/// # Errors
///
/// `AuthError::InvalidVaultFile` for metadata over the size bound,
/// `AuthError::Write` with the publication state of a failed write, and
/// the custody refusals described in the module documentation.
#[cfg(unix)]
pub(super) fn write(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
    check_size(path, bytes.len())?;
    custody::write(path, bytes)
}

/// The bytes of the metadata file at `path`.
///
/// # Errors
///
/// `AuthError::Io` naming the file when it cannot be read, and
/// `AuthError::InvalidVaultFile` for one over the size bound.
#[cfg(not(unix))]
pub(super) fn read(path: &Path) -> Result<Vec<u8>, AuthError> {
    let bytes = std::fs::read(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            absent(path)
        } else {
            AuthError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read vault metadata {}: {e}", path.display()),
            ))
        }
    })?;
    check_size(path, bytes.len())?;
    Ok(bytes)
}

/// Replace the metadata file at `path` with `bytes`, atomically and
/// owner-only.
///
/// # Errors
///
/// `AuthError::InvalidVaultFile` for metadata over the size bound, and the
/// `sesame_layout::v1::file::write` errors.
#[cfg(not(unix))]
pub(super) fn write(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
    check_size(path, bytes.len())?;
    sesame_layout::v1::file::write(path, bytes, sesame_layout::v1::file::Mode::OwnerOnly)?;
    Ok(())
}
