//! The durable record of profile transitions, in its own directory
//! (`Layout::operations_dir`).
//!
//! On Unix the directory is held in custody: this user's alone, opened
//! without following a link, and locked to one writer for the daemon's
//! life. The database file, and a rollback journal a stopped daemon left,
//! are verified under the same policy before `SQLite` opens either, so a
//! planted link is never handed to it. On Linux the database is opened
//! through the held directory's descriptor, so a directory renamed into
//! its path afterwards redirects nothing.

use sesame_layout::v1::Layout;
use sesame_secrets::v1::lifecycle::{Admission, LifecycleError, LifecycleStore};
use sesame_types::v1::{
    DaemonId, TransitionExecution, TransitionIntent, TransitionStatus, TrustProfileName,
};

#[cfg(all(test, target_os = "linux"))]
mod tests;
#[cfg(target_os = "linux")]
mod vfs;

/// The record's database, in the operations directory.
const DATABASE: &str = "lifecycle.db";
/// The rollback journal `SQLite` keeps beside it during a write.
#[cfg(unix)]
const JOURNAL: &str = "lifecycle.db-journal";
/// The file whose lock admits one writer.
#[cfg(unix)]
const LOCK: &str = "lifecycle.lock";

/// The record with what keeps it: fields drop in order, so `SQLite`
/// closes before the directory and the writer's lock are released.
pub(crate) struct OperationCustody {
    store: LifecycleStore,
    #[cfg(unix)]
    _custody: unix::Held,
}

impl OperationCustody {
    /// The failure the writer retains, if a write failed: it admits
    /// nothing further until the record is opened again.
    pub(crate) fn check_health(&self) -> Result<(), LifecycleError> {
        self.store.check_health()
    }

    pub(crate) fn lookup(
        &self,
        intent: &TransitionIntent,
    ) -> Result<TransitionStatus, LifecycleError> {
        self.store.lookup(intent)
    }

    pub(crate) fn pending(
        &self,
        profile: &TrustProfileName,
    ) -> Result<Option<(TransitionIntent, DaemonId)>, LifecycleError> {
        self.store.pending(profile)
    }

    pub(crate) fn admit(
        &mut self,
        intent: &TransitionIntent,
        executor: DaemonId,
    ) -> Result<Admission, LifecycleError> {
        self.store.admit(intent, executor)
    }

    pub(crate) fn complete(
        &mut self,
        execution: &TransitionExecution,
    ) -> Result<(), LifecycleError> {
        self.store.complete(execution)
    }
}

/// Open the record under `layout`, creating its directory and database
/// when absent.
///
/// # Errors
///
/// The layout errors; custody's refusals of the directory, the database
/// or a journal (a link, another owner or mode, a second hard link);
/// another writer holding the lock; the database's own failures.
pub(crate) fn open(layout: &Layout) -> anyhow::Result<OperationCustody> {
    let directory = layout.operations_dir()?;
    #[cfg(unix)]
    {
        unix::open(&directory)
    }
    #[cfg(not(unix))]
    {
        use anyhow::Context;
        sesame_layout::v1::file::create_private_dir(&directory).with_context(|| {
            format!(
                "the operations directory {} is not created",
                directory.display()
            )
        })?;
        let connection = rusqlite::Connection::open(directory.join(DATABASE))
            .context("the lifecycle database is not opened")?;
        Ok(OperationCustody {
            store: LifecycleStore::new(connection)?,
        })
    }
}

/// One file of the operations directory, beside the record: read whole,
/// or replaced whole. On Unix through custody of the directory, under
/// the record's own policy; the directory exists once the record is
/// open ([`open`]).
pub(crate) struct Beside {
    #[cfg(unix)]
    directory: sesame_platform_unix::v1::custody::TrustedDirectory,
    #[cfg(not(unix))]
    directory: std::path::PathBuf,
    name: &'static str,
}

impl Beside {
    /// The file `name` of the operations directory under `layout`.
    ///
    /// # Errors
    ///
    /// The layout errors, and on Unix custody's refusals of the directory.
    pub(crate) fn at(layout: &Layout, name: &'static str) -> anyhow::Result<Self> {
        let directory = layout.operations_dir()?;
        #[cfg(unix)]
        let directory = sesame_platform_unix::v1::custody::TrustedDirectory::open(
            &directory,
            sesame_platform_unix::v1::custody::CustodyPolicy::user_private(),
        )?;
        Ok(Self { directory, name })
    }

    /// The file's bytes, at most `most`; `None` when it does not exist.
    ///
    /// # Errors
    ///
    /// On Unix custody's refusals of the file (a link, another owner or
    /// mode, a second hard link, a larger file); the failed read.
    pub(crate) fn read(&self, most: u64) -> anyhow::Result<Option<Vec<u8>>> {
        #[cfg(unix)]
        {
            Ok(self.directory.read_file(self.name, most)?)
        }
        #[cfg(not(unix))]
        {
            let _ = most;
            match std::fs::read(self.directory.join(self.name)) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.into()),
            }
        }
    }

    /// Replace the file with `bytes`: published whole or not at all.
    ///
    /// # Errors
    ///
    /// The publication's failure.
    pub(crate) fn replace(&self, bytes: &[u8]) -> anyhow::Result<()> {
        #[cfg(unix)]
        {
            Ok(self.directory.replace_file(self.name, bytes)?)
        }
        #[cfg(not(unix))]
        {
            Ok(sesame_layout::v1::file::write(
                &self.directory.join(self.name),
                bytes,
                sesame_layout::v1::file::Mode::OwnerOnly,
            )?)
        }
    }
}

#[cfg(unix)]
mod unix {
    use super::{DATABASE, JOURNAL, LOCK, OperationCustody};
    use anyhow::Context;
    use rusqlite::{Connection, OpenFlags};
    use sesame_platform_unix::v1::custody::{CustodyFile, CustodyPolicy, TrustedDirectory};
    use sesame_secrets::v1::lifecycle::LifecycleStore;
    use std::path::Path;

    /// The directory, the writer's lock and the verified database file,
    /// each held open for the record's life.
    pub(super) struct Held {
        _directory: TrustedDirectory,
        _lock: CustodyFile,
        _database: CustodyFile,
    }

    /// The database's connection in `directory`. On Linux it is opened
    /// through the directory's descriptor, under a VFS that keeps that
    /// path as given.
    fn connect(directory: &TrustedDirectory) -> anyhow::Result<Connection> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::{AsFd, AsRawFd};
            let anchored = Path::new("/proc/self/fd")
                .join(directory.as_fd().as_raw_fd().to_string())
                .join(DATABASE);
            Connection::open_with_flags_and_vfs(anchored, flags, super::vfs::register()?)
                .context("the lifecycle database is not opened through its directory's descriptor")
        }
        #[cfg(not(target_os = "linux"))]
        {
            Connection::open_with_flags(directory.path().join(DATABASE), flags)
                .context("the lifecycle database is not opened")
        }
    }

    /// Open the record in `directory`, whose files are this user's alone
    /// ([`CustodyPolicy::user_private`]).
    pub(super) fn open(directory: &Path) -> anyhow::Result<OperationCustody> {
        let policy = CustodyPolicy::user_private();
        let (parent, name) = directory
            .parent()
            .zip(directory.file_name().and_then(|name| name.to_str()))
            .with_context(|| {
                format!(
                    "the operations directory {} names no directory in a parent",
                    directory.display()
                )
            })?;
        let directory =
            TrustedDirectory::open_parent(parent, policy)?.create_directory(name, policy)?;
        let lock = directory.open_append(LOCK)?;
        lock.try_lock_exclusive_until_close()
            .context("another process holds the record of profile transitions")?;
        let database = directory.open_append(DATABASE)?;
        // `SQLite` recovers a journal a stopped writer left; it is held to
        // the database's policy first.
        if directory.exists(JOURNAL)? {
            directory.open_append(JOURNAL)?;
        }
        let store = LifecycleStore::new(connect(&directory)?)?;
        database.sync()?;
        directory.sync()?;
        Ok(OperationCustody {
            store,
            _custody: Held {
                _directory: directory,
                _lock: lock,
                _database: database,
            },
        })
    }
}
