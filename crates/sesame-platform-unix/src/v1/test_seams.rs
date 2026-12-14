//! A directory custody accepts, for the tests of custody and of every crate
//! that keeps its files through it (feature `test-seams`).
//!
//! Custody opens a directory from `/` one component at a time and accepts
//! it only when every ancestor is owned by root or by the policy's owner,
//! writable by no one else, and no component is a symbolic link
//! (`custody::TrustedDirectory::open`). A temporary directory meets that
//! only once it is made so: `tempfile` creates it under the umask, and the
//! temporary directory may be reached through a link (`/tmp` on macOS). A
//! host on which no path meets it (a build sandbox whose `/` belongs to an
//! unmapped uid) cannot run these tests, and is told so by the panic that
//! names the refusal, never by a test that passes having done nothing.

#![forbid(unsafe_code)]
// The crate root denies panicking constructs outside its own tests; this
// module is test support another crate's tests link, and a fixture whose
// precondition fails ends the test that asked for it, as an assertion does.
#![cfg_attr(
    not(test),
    expect(
        clippy::expect_used,
        clippy::panic,
        reason = "a test fixture ends the test whose precondition it cannot meet"
    )
)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::custody::{CustodyPolicy, TrustedDirectory};

/// A temporary `0700` directory of this process's effective user that
/// custody accepts under [`CustodyPolicy::user_private`], removed when
/// dropped.
pub struct CustodyRoot {
    _directory: tempfile::TempDir,
    path: PathBuf,
}

impl CustodyRoot {
    /// A fresh directory, held by custody once to prove that it accepts it.
    ///
    /// # Panics
    ///
    /// When the temporary directory cannot be made, resolved or restricted,
    /// or custody refuses it: the refusal is named, with the condition
    /// every ancestor has to meet.
    #[must_use]
    pub fn new() -> Self {
        let directory = tempfile::tempdir().expect("a temporary directory is created");
        let path = directory
            .path()
            .canonicalize()
            .expect("the temporary directory resolves to a path without links");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("the temporary directory is restricted to its owner");
        if let Err(refused) = TrustedDirectory::open(&path, CustodyPolicy::user_private()) {
            panic!(
                "custody refuses the test's directory {}: {refused}; custody-backed tests run \
                 where every directory from / down to it is owned by root or by uid {} and \
                 writable by no one else",
                path.display(),
                super::process::effective_uid()
            );
        }
        Self {
            _directory: directory,
            path,
        }
    }

    /// The directory's path, free of links.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The directory held in custody under [`CustodyPolicy::user_private`].
    ///
    /// # Panics
    ///
    /// When custody refuses it, which [`CustodyRoot::new`] has ruled out
    /// unless the directory was changed since.
    #[must_use]
    pub fn held(&self) -> TrustedDirectory {
        TrustedDirectory::open(&self.path, CustodyPolicy::user_private())
            .expect("custody holds the directory it accepted when it was made")
    }

    /// The `0700` subdirectory `name`, created, for custody of its own.
    ///
    /// # Panics
    ///
    /// When it cannot be created or restricted.
    #[must_use]
    pub fn subdirectory(&self, name: &str) -> PathBuf {
        let path = self.path.join(name);
        std::fs::create_dir(&path).expect("the subdirectory is created");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("the subdirectory is restricted to its owner");
        path
    }

    /// `contents` as the file `path` beneath this directory, published as
    /// an owner publishes configuration others read: the file `0644` and
    /// every directory between this one and it `0755`, whatever the umask.
    ///
    /// # Panics
    ///
    /// When `path` is not beneath this directory, or a directory or the
    /// file cannot be made or given its mode.
    pub fn publish_configuration(&self, path: &Path, contents: &[u8]) {
        let within = path
            .strip_prefix(&self.path)
            .expect("the configuration file is beneath the test's directory");
        let directory = path
            .parent()
            .expect("the configuration file has a directory");
        std::fs::create_dir_all(directory).expect("the configuration directory is created");
        let mut made = self.path.clone();
        for component in within.parent().into_iter().flat_map(Path::components) {
            made.push(component);
            std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o755))
                .expect("the configuration directory is readable by others");
        }
        std::fs::write(path, contents).expect("the configuration file is written");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
            .expect("the configuration file is readable by others");
    }
}

impl Default for CustodyRoot {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn the_root_is_this_users_alone_and_custody_holds_files_in_it() {
        let root = CustodyRoot::new();
        let metadata = std::fs::metadata(root.path()).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        assert_eq!(metadata.uid(), super::super::process::effective_uid());
        root.held().replace_file("state", b"kept").unwrap();
        assert_eq!(
            root.held().read_file("state", 16).unwrap().as_deref(),
            Some(&b"kept"[..])
        );
        let nested = root.subdirectory("nested");
        TrustedDirectory::open(&nested, CustodyPolicy::user_private()).unwrap();
    }
}
