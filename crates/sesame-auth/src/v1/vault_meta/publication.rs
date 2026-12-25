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

type MetadataScope<'a> = sesame_types::v1::exact::driver::Scope<'a, super::VaultMetadata>;

/// The directory holding `path` and the file's name in it.
#[cfg(unix)]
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

/// The metadata file is absent.
fn absent(path: &Path) -> AuthError {
    AuthError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("vault metadata {} does not exist", path.display()),
    ))
}

#[cfg(unix)]
mod custody {
    use super::{AuthError, MetadataScope, Path, absent, split};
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
        scope: &MetadataScope<'_>,
        directory: &TrustedDirectory,
        name: &str,
    ) -> Result<Vec<u8>, AuthError> {
        let limit = scope.file_bytes();
        let reader = directory
            .open_reader(name, limit)
            .map_err(failed)?
            .ok_or_else(|| absent(&directory.path().join(name)))?;
        sesame_types::v1::BoundedOutput::read(reader, limit)
    }

    pub(in super::super) fn read(
        scope: &MetadataScope<'_>,
        path: &Path,
    ) -> Result<Vec<u8>, AuthError> {
        let (directory, name) = split(path)?;
        read_in(scope, &open(directory)?, name)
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
pub(super) use custody::{open, read, read_in, write};

/// The bytes of the metadata file at `path`.
///
/// # Errors
///
/// `AuthError::Io` naming the file when it cannot be read, and
/// `AuthError::MetadataBuffer` for one over the size bound.
#[cfg(not(unix))]
pub(super) fn read(scope: &MetadataScope<'_>, path: &Path) -> Result<Vec<u8>, AuthError> {
    let file = std::fs::File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            absent(path)
        } else {
            AuthError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to open vault metadata {}: {e}", path.display()),
            ))
        }
    })?;
    sesame_types::v1::BoundedOutput::read(file, scope.file_bytes())
}

/// Replace the metadata file at `path` with `bytes`, atomically and
/// owner-only.
///
/// # Errors
///
/// The `sesame_layout::v1::file::write` errors.
#[cfg(not(unix))]
pub(super) fn write(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
    sesame_layout::v1::file::write(path, bytes, sesame_layout::v1::file::Mode::OwnerOnly)?;
    Ok(())
}
