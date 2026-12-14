//! The workspace root as this user's process can make and inspect it.
//!
//! Nothing here acts with privilege. A root this user can create is
//! created; a root that exists is used when this user can write in it. A
//! root that takes privilege to create or to hand over is refused with
//! an error that says so: privileged workspace storage is the storage
//! helper's, at the canonical workspace mount, and is reached by the
//! command line's storage client.

use std::path::Path;
#[cfg(unix)]
use std::path::{Component, PathBuf};

use super::WorkspaceError;

/// Rename `from` to `to`, failing with `AlreadyExists` instead of
/// replacing an existing `to`.
///
/// `std::fs::rename` replaces an existing empty directory on POSIX, so a
/// check-then-rename can silently drop a directory created in between.
/// `renameat2(RENAME_NOREPLACE)` (Linux, Android) and
/// `renameatx_np(RENAME_EXCL)` (Apple) make the check part of the rename.
///
/// # Errors
///
/// Returns the OS error; `AlreadyExists` when `to` exists, `Unsupported`
/// on platforms without an atomic no-replace rename. There is no
/// fallback to a replacing rename.
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(std::io::Error::from)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!(
                "no atomic no-replace rename on this platform: {} -> {}",
                from.display(),
                to.display()
            ),
        ))
    }
}

/// System directories that are never a workspace root.
///
/// A process that runs as root can create and write anywhere, so the
/// refusal is by name and holds whoever runs the command.
#[cfg(unix)]
const SYSTEM_DIRS: &[&str] = &[
    "/",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/var",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/run",
    "/tmp",
    "/lib",
    "/lib64",
    "/opt",
    "/srv",
    "/root",
    "/lost+found",
];

/// Refuse a system directory as the workspace root.
///
/// The root is compared as the directory it names once created
/// ([`resolve_created`]), so a symlink to a system directory, a spelling
/// such as `/etc/.`, and a `..` through a missing component
/// (`/absent/../etc`) are refused too.
#[cfg(unix)]
fn validate_root_not_system(root: &Path) -> Result<(), WorkspaceError> {
    let resolved = resolve_created(root).map_err(|e| WorkspaceError::io_at(root, e))?;
    if SYSTEM_DIRS.iter().any(|dir| resolved == Path::new(dir)) {
        return Err(WorkspaceError::PathValidation(format!(
            "{} is the system directory {}, which is never a workspace root; choose a \
             directory of its own",
            root.display(),
            resolved.display()
        )));
    }
    Ok(())
}

/// The canonical path `root` resolves to once its missing components are
/// created: the deepest existing ancestor in canonical form, with the
/// missing components applied to it. A missing component is created as a
/// plain directory, so a `..` after it returns to the directory it was
/// created in.
///
/// # Errors
///
/// Canonicalizing the existing ancestor fails other than with `NotFound`
/// (a component that is not a directory, a permission error).
#[cfg(unix)]
fn resolve_created(root: &Path) -> std::io::Result<PathBuf> {
    let mut existing = root;
    let mut missing = Vec::new();
    loop {
        // A relative root's last ancestor is "", the working directory.
        let probe = if existing.as_os_str().is_empty() {
            Path::new(".")
        } else {
            existing
        };
        match std::fs::canonicalize(probe) {
            Ok(mut resolved) => {
                for component in missing.iter().rev() {
                    match component {
                        Component::ParentDir => {
                            resolved.pop();
                        }
                        Component::CurDir => {}
                        other => resolved.push(other),
                    }
                }
                return Ok(resolved);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let (Some(parent), Some(last)) =
                    (existing.parent(), existing.components().next_back())
                else {
                    return Err(e);
                };
                missing.push(last);
                existing = parent;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Ensure the workspace root exists and this user can write in it.
///
/// A missing root is created, with its missing parents, as this user.
/// Nothing is created or changed with privilege.
///
/// # Errors
///
/// - `WorkspaceError::PathValidation` for a system directory.
/// - `WorkspaceError::RootNeedsPrivilege` when this user may not create
///   the root.
/// - `WorkspaceError::RootNotWritable` when the root exists and this
///   user may not write in it.
/// - `WorkspaceError::Io` when the root exists and is not a directory,
///   and for any other failure.
#[cfg(unix)]
pub fn ensure_root(root: &Path) -> Result<(), WorkspaceError> {
    validate_root_not_system(root)?;

    if root.is_dir() {
        return ensure_writable(root);
    }
    if root.exists() {
        return Err(WorkspaceError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a directory", root.display()),
        )));
    }
    match std::fs::create_dir_all(root) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(WorkspaceError::RootNeedsPrivilege {
                root: root.to_path_buf(),
                source,
            })
        }
        Err(e) => Err(WorkspaceError::io_at(root, e)),
    }
}

/// Whether `root` is a mount point: its device differs from its
/// parent's. A path with no parent is the filesystem root.
///
/// # Errors
///
/// `WorkspaceError::Io` when the root or its parent cannot be read; an
/// unreadable parent is never read as a mount boundary.
#[cfg(unix)]
pub fn root_is_mount(root: &Path) -> Result<bool, WorkspaceError> {
    use std::os::unix::fs::MetadataExt;

    let root_meta = std::fs::metadata(root).map_err(|e| WorkspaceError::io_at(root, e))?;
    let Some(parent) = root.parent() else {
        return Ok(true);
    };
    let parent_meta = std::fs::metadata(parent).map_err(|e| WorkspaceError::io_at(parent, e))?;
    Ok(root_meta.dev() != parent_meta.dev())
}

/// Create the user directory inside the workspace root.
///
/// # Errors
///
/// `WorkspaceError::Io` if the directory cannot be created.
pub fn ensure_user_dir(root: &Path, user: &str) -> Result<(), WorkspaceError> {
    let user_dir = root.join(user);
    std::fs::create_dir_all(&user_dir).map_err(|e| WorkspaceError::io_at(&user_dir, e))
}

/// Hold that this user can write in the existing root, by writing and
/// removing one empty file.
#[cfg(unix)]
fn ensure_writable(root: &Path) -> Result<(), WorkspaceError> {
    let test_path = root.join(".sesame-write-test");
    match std::fs::write(&test_path, b"") {
        Ok(()) => {
            std::fs::remove_file(&test_path).map_err(|e| WorkspaceError::io_at(&test_path, e))
        }
        Err(source) if source.kind() == std::io::ErrorKind::PermissionDenied => {
            Err(WorkspaceError::RootNotWritable {
                root: root.to_path_buf(),
                source,
            })
        }
        Err(e) => Err(WorkspaceError::io_at(&test_path, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rename_noreplace_moves_to_absent_target() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        rename_noreplace(&dir.path().join("a"), &dir.path().join("b")).unwrap();
        assert!(dir.path().join("b").is_dir());
    }

    #[test]
    fn rename_noreplace_refuses_existing_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        std::fs::create_dir(dir.path().join("b")).unwrap();
        let err = rename_noreplace(&dir.path().join("a"), &dir.path().join("b")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(dir.path().join("a").is_dir());
    }

    #[test]
    fn ensure_user_dir_creates_nested() {
        let dir = tempfile::tempdir().unwrap();
        ensure_user_dir(dir.path(), "testuser").unwrap();
        assert!(dir.path().join("testuser").is_dir());
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Whether this process is denied where an ordinary user is. Root is
    /// not, so the refusals below have no subject under root.
    fn is_denied_by_modes() -> bool {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        std::fs::create_dir(dir.path().join("probe")).is_err()
    }

    #[test]
    fn mount_detection_for_root_fs() {
        assert!(root_is_mount(Path::new("/")).unwrap());
    }

    #[test]
    fn a_directory_beside_its_parent_is_not_a_mount() {
        let dir = tempfile::tempdir().unwrap();
        let inside = dir.path().join("inside");
        std::fs::create_dir(&inside).unwrap();
        assert!(!root_is_mount(&inside).unwrap());
    }

    #[test]
    fn a_root_that_cannot_be_read_is_an_error_and_never_a_mount() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            root_is_mount(&dir.path().join("absent")),
            Err(WorkspaceError::Io(_))
        ));
    }

    #[test]
    fn ensure_root_creates_dir() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("deeper/workspace");
        ensure_root(&root).unwrap();
        assert!(root.is_dir());
    }

    #[test]
    fn ensure_root_existing_dir_ok() {
        let dir = tempfile::tempdir().unwrap();
        ensure_root(dir.path()).unwrap();
    }

    #[test]
    fn ensure_root_file_not_dir_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-a-dir");
        std::fs::write(&path, b"file").unwrap();
        assert!(matches!(ensure_root(&path), Err(WorkspaceError::Io(_))));
    }

    #[test]
    fn ensure_root_leaves_no_write_probe() {
        let dir = tempfile::tempdir().unwrap();
        ensure_root(dir.path()).unwrap();
        assert!(!dir.path().join(".sesame-write-test").exists());
    }

    #[test]
    fn a_root_this_user_may_not_create_is_refused_and_nothing_is_run_to_create_it() {
        if !is_denied_by_modes() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("read-only");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).unwrap();
        let root = parent.join("workspace");
        let error = ensure_root(&root).unwrap_err();
        assert!(
            matches!(&error, WorkspaceError::RootNeedsPrivilege { root: refused, .. } if *refused == root),
            "{error}"
        );
        assert_eq!(error.kind(), "root-needs-privilege");
        assert!(error.to_string().contains("storage helper"), "{error}");
        assert!(!root.exists());
    }

    #[test]
    fn an_existing_root_this_user_may_not_write_in_is_refused_and_left_as_it_is() {
        use std::os::unix::fs::MetadataExt;

        if !is_denied_by_modes() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
        let before = std::fs::metadata(&root).unwrap();
        let error = ensure_root(&root).unwrap_err();
        assert!(
            matches!(error, WorkspaceError::RootNotWritable { .. }),
            "{error}"
        );
        assert_eq!(error.kind(), "root-not-writable");
        let after = std::fs::metadata(&root).unwrap();
        assert_eq!((after.uid(), after.mode()), (before.uid(), before.mode()));
    }

    #[test]
    fn rejects_system_dirs() {
        assert!(validate_root_not_system(Path::new("/")).is_err());
        assert!(validate_root_not_system(Path::new("/etc")).is_err());
        assert!(validate_root_not_system(Path::new("/usr")).is_err());
        assert!(validate_root_not_system(Path::new("/workspace-absent-for-test")).is_ok());
    }

    #[test]
    fn rejects_alternate_spellings_of_system_dirs() {
        assert!(validate_root_not_system(Path::new("/etc/")).is_err());
        assert!(validate_root_not_system(Path::new("/etc/.")).is_err());
        assert!(validate_root_not_system(Path::new("/usr/../etc")).is_err());
    }

    #[test]
    fn rejects_system_dirs_reached_through_missing_components() {
        let absent = "/workspace-absent-for-test";
        assert!(!Path::new(absent).exists());
        for root in [
            format!("{absent}/../etc"),
            format!("{absent}/deeper/../../usr"),
            format!("{absent}/../../.."),
        ] {
            assert!(
                validate_root_not_system(Path::new(&root)).is_err(),
                "{root} reaches a system directory"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let inside = dir.path().join("absent/../workspace");
        assert!(validate_root_not_system(&inside).is_ok());
    }

    #[test]
    fn rejects_symlink_to_system_dir() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("root");
        std::os::unix::fs::symlink("/etc", &link).unwrap();
        assert!(validate_root_not_system(&link).is_err());
    }
}
