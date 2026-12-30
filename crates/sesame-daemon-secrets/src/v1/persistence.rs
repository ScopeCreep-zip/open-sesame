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

use dcbor::TryClone;
use sesame_layout::v1::Layout;
use sesame_secrets::v1::lifecycle::{Admission, LifecycleError, LifecycleStore};
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{
    DaemonId, TransitionExecution, TransitionIntent, TransitionStatus, TrustProfileName,
};
use std::sync::Arc;
use tokio::time::{Instant, sleep_until};

#[cfg(all(test, target_os = "linux"))]
mod tests;
#[cfg(target_os = "linux")]
mod vfs;

/// The record's database, in the operations directory. The store holds it
/// to its schema; a database of schema 1 has another name and is not opened.
const DATABASE: &str = "transitions.db";
/// The rollback journal `SQLite` keeps beside it during a write.
#[cfg(unix)]
const JOURNAL: &str = "transitions.db-journal";
/// The file whose lock admits one writer.
const LOCK: &str = "lifecycle.lock";

struct Writer {
    #[cfg(unix)]
    directory: sesame_platform_unix::v1::custody::TrustedDirectory,
    #[cfg(unix)]
    _lock: sesame_platform_unix::v1::custody::CustodyFile,
    #[cfg(not(unix))]
    directory: std::path::PathBuf,
    #[cfg(not(unix))]
    _lock: std::fs::File,
}

/// The record with what keeps it: fields drop in order, so `SQLite`
/// closes before the directory and the writer's lock are released.
struct Database {
    store: LifecycleStore,
    #[cfg(unix)]
    _file: sesame_platform_unix::v1::custody::CustodyFile,
    _writer: Arc<Writer>,
}

type Job = Box<dyn FnOnce(&mut LifecycleStore, &tokio::runtime::Runtime) + Send>;
type Stop<'a> = std::pin::Pin<&'a mut (dyn Future<Output = ()> + 'a)>;

enum State {
    Startup(Database),
    Serving {
        jobs: tokio::sync::mpsc::Sender<Job>,
        worker: std::thread::JoinHandle<Result<(), LifecycleError>>,
        health: sesame_secrets::v1::lifecycle::WriterHealth,
    },
    Failed(LifecycleError),
}

pub(crate) struct OperationCustody(State);

fn worker_failure(error: impl std::error::Error + Send + Sync + 'static) -> LifecycleError {
    LifecycleError::Worker(sesame_types::v1::PrivateCause::new(error))
}

impl OperationCustody {
    /// The failure the writer retains, if a write failed: it admits
    /// nothing further until the record is opened again.
    pub(crate) fn check_health(&self) -> Result<(), LifecycleError> {
        match &self.0 {
            State::Startup(database) => database.store.check_health(),
            State::Serving { jobs, health, .. } => {
                health.check()?;
                if jobs.is_closed() {
                    return Err(LifecycleError::Closed);
                }
                Ok(())
            }
            State::Failed(error) => Err(error.clone()),
        }
    }

    // Startup opens the database before single-threaded confinement. Only
    // the confined daemon may start the thread that owns it while serving.
    fn start(&mut self) -> Result<(), LifecycleError> {
        self.check_health()?;
        if matches!(self.0, State::Startup(_)) {
            let (jobs, mut queue) = tokio::sync::mpsc::channel::<Job>(1);
            let State::Startup(mut database) =
                std::mem::replace(&mut self.0, State::Failed(LifecycleError::Closed))
            else {
                return Err(LifecycleError::Closed);
            };
            let health = database.store.health();
            let worker = std::thread::Builder::new()
                .name("lifecycle".into())
                .spawn(move || {
                    // Capture the entire owner, including the anchored descriptor.
                    let database = &mut database;
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                        .map_err(worker_failure)?;
                    while let Some(job) = queue.blocking_recv() {
                        job(&mut database.store, &runtime);
                    }
                    database.store.check_health()
                })
                .map_err(|error| {
                    let error = worker_failure(error);
                    self.0 = State::Failed(error.clone());
                    error
                })?;
            self.0 = State::Serving {
                jobs,
                worker,
                health,
            };
        }
        Ok(())
    }

    async fn run<T: Send + 'static>(
        &mut self,
        deadline: Instant,
        work: impl AsyncFnOnce(&mut LifecycleStore, Stop<'_>) -> Result<T, LifecycleError>
        + Send
        + 'static,
    ) -> Result<T, LifecycleError> {
        self.start()?;
        let State::Serving { jobs, .. } = &self.0 else {
            return Err(LifecycleError::Closed);
        };
        let (mut send, receive) = tokio::sync::oneshot::channel::<Result<T, LifecycleError>>();
        let job: Job = Box::new(move |store, runtime| {
            if send.is_closed() {
                return;
            }
            let result = runtime.block_on(async {
                let mut timer = std::pin::pin!(sleep_until(deadline));
                let stop = std::future::poll_fn(|cx| {
                    if send.poll_closed(cx).is_ready() || Instant::now() >= deadline {
                        std::task::Poll::Ready(())
                    } else {
                        timer.as_mut().poll(cx)
                    }
                });
                work(store, std::pin::pin!(stop)).await
            });
            let _ = send.send(result);
        });
        jobs.send(job).await.map_err(|_| LifecycleError::Closed)?;
        receive.await.map_err(|_| LifecycleError::Closed)?
    }

    pub(crate) async fn shutdown(self) -> Result<(), LifecycleError> {
        tokio::task::spawn_blocking(move || match self.0 {
            State::Startup(database) => database.store.check_health(),
            State::Serving { jobs, worker, .. } => {
                drop(jobs);
                worker.join().map_err(|_| LifecycleError::Closed)?
            }
            State::Failed(error) => Err(error),
        })
        .await
        .map_err(worker_failure)?
    }

    pub(crate) async fn lookup(
        &mut self,
        intent: &TransitionIntent,
        deadline: Instant,
    ) -> Result<TransitionStatus, LifecycleError> {
        let intent = intent.try_clone()?;
        self.run(deadline, async move |store, stop| {
            store.lookup(&intent, stop).await
        })
        .await
    }

    pub(crate) async fn pending(
        &mut self,
        profile: &TrustProfileName,
        deadline: Instant,
    ) -> Result<Option<(TransitionIntent, DaemonId)>, LifecycleError> {
        let profile = profile.try_clone()?;
        self.run(deadline, async move |store, stop| {
            store.pending(&profile, stop).await
        })
        .await
    }

    pub(crate) async fn admit(
        &mut self,
        intent: &TransitionIntent,
        executor: DaemonId,
        deadline: Instant,
    ) -> Result<Admission, LifecycleError> {
        let intent = intent.try_clone()?;
        self.run(deadline, async move |store, stop| {
            store.admit(&intent, executor, stop).await
        })
        .await
    }

    pub(crate) async fn complete(
        &mut self,
        execution: &TransitionExecution,
        deadline: Instant,
    ) -> Result<(), LifecycleError> {
        let execution = execution.try_clone()?;
        self.run(deadline, async move |store, stop| {
            store.complete(&execution, stop).await
        })
        .await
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
pub(crate) fn open(
    owner: &Arc<Governance>,
    layout: &Layout,
) -> anyhow::Result<(OperationCustody, RegulationFile)> {
    let directory = layout.operations_dir()?;
    #[cfg(unix)]
    {
        unix::open(owner, &directory)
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
        let lock = lock_writer(&directory)?;
        let connection = rusqlite::Connection::open(directory.join(DATABASE))
            .context("the lifecycle database is not opened")?;
        let writer = Arc::new(Writer {
            directory,
            _lock: lock,
        });
        Ok((
            OperationCustody(State::Startup(Database {
                store: LifecycleStore::new(owner, connection)?,
                _writer: Arc::clone(&writer),
            })),
            RegulationFile(writer),
        ))
    }
}

/// Issued once with the lifecycle store. Either owner keeps the writer lock.
pub(crate) struct RegulationFile(Arc<Writer>);

impl RegulationFile {
    /// One binary record. The earlier table, a text, has another name and
    /// is not read.
    pub(crate) const NAME: &str = "unlock-regulation.record";

    /// The file's bytes, at most `most`; `None` when it does not exist.
    ///
    /// # Errors
    ///
    /// On Unix custody's refusals of the file (a link, another owner or
    /// mode, a second hard link, a larger file); the failed read.
    pub(crate) fn read(&self, most: u64) -> anyhow::Result<Option<Vec<u8>>> {
        #[cfg(unix)]
        let file = self.0.directory.open_reader(Self::NAME, most)?;
        #[cfg(not(unix))]
        let file = match std::fs::File::open(self.0.directory.join(Self::NAME)) {
            Ok(file) => Some(file),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        file.map(|reader| sesame_types::v1::BoundedOutput::read(reader, most))
            .transpose()
    }

    /// Replace the file with `bytes`: published whole or not at all.
    ///
    /// # Errors
    ///
    /// The publication's failure.
    pub(crate) fn replace(&self, bytes: &[u8]) -> anyhow::Result<()> {
        #[cfg(unix)]
        {
            Ok(self.0.directory.replace_file(Self::NAME, bytes)?)
        }
        #[cfg(not(unix))]
        {
            Ok(sesame_layout::v1::file::write(
                &self.0.directory.join(Self::NAME),
                bytes,
                sesame_layout::v1::file::Mode::OwnerOnly,
            )?)
        }
    }
}

#[cfg(any(not(unix), all(test, target_os = "linux")))]
fn lock_writer(directory: &std::path::Path) -> anyhow::Result<std::fs::File> {
    use anyhow::Context;
    // Windows requires read or write access in addition to append for locking.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(directory.join(LOCK))?;
    lock.try_lock()
        .context("another process holds the record of profile transitions")?;
    Ok(lock)
}

#[cfg(unix)]
mod unix {
    use super::{Arc, DATABASE, JOURNAL, LOCK, OperationCustody, RegulationFile, Writer};
    use anyhow::Context;
    use rusqlite::{Connection, OpenFlags};
    use sesame_platform_unix::v1::custody::{CustodyPolicy, TrustedDirectory};
    use sesame_secrets::v1::lifecycle::LifecycleStore;
    use std::path::Path;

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
    pub(super) fn open(
        owner: &Arc<super::Governance>,
        directory: &Path,
    ) -> anyhow::Result<(OperationCustody, RegulationFile)> {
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
        let store = LifecycleStore::new(owner, connect(&directory)?)?;
        database.sync()?;
        directory.sync()?;
        let writer = Arc::new(Writer {
            directory,
            _lock: lock,
        });
        Ok((
            OperationCustody(super::State::Startup(super::Database {
                store,
                _file: database,
                _writer: Arc::clone(&writer),
            })),
            RegulationFile(writer),
        ))
    }
}
