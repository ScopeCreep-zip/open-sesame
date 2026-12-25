use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rusqlite::Connection;
use sesame_platform_unix::v1::test_seams::CustodyRoot;
use sesame_secrets::v1::lifecycle::LifecycleError;
use sesame_types::v1::{
    DaemonId, ProfileAvailability, ProfileId, TransitionExecution, TransitionIntent,
    TransitionOutcome, TransitionStatus, TrustProfileName,
};
use uuid::Uuid;

use super::OperationCustody;

mod hot_journal;

fn owner() -> Arc<super::Governance> {
    Arc::new(super::Governance::start())
}

use crate::v1::test_support::transition_deadline as deadline;

// The process-wide fork exclusion guard must stay on this test thread.
fn run<T>(work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(work)
}

/// The record in `operations/` beneath `config`.
fn open(config: &Path) -> anyhow::Result<OperationCustody> {
    super::unix::open(&owner(), &config.join("operations")).map(|(store, _)| store)
}

#[test]
fn regulation_keeps_the_original_directory_and_lock_after_sqlite_closes() {
    let _no_spawn = no_spawn();
    let (_root, path) = directory();
    let original = path.join("operations");
    let moved = path.join("retained");
    let (store, table) = super::unix::open(&owner(), &original).unwrap();
    drop(store);
    assert!(open(&path).is_err());
    fs::rename(&original, &moved).unwrap();
    fs::create_dir(&original).unwrap();
    table.replace(b"{}").unwrap();
    assert_eq!(table.read(2).unwrap().unwrap(), b"{}");
    assert!(table.read(1).is_err());
    assert!(!original.join(super::RegulationFile::NAME).exists());
    assert_eq!(
        fs::read(moved.join(super::RegulationFile::NAME)).unwrap(),
        b"{}"
    );
    drop(table);
    super::unix::open(&owner(), &moved).unwrap();
}

#[test]
fn portable_writer_excludes_a_second_handle_until_close() {
    let _no_spawn = no_spawn();
    let (_root, path) = directory();
    let lock = super::lock_writer(&path).unwrap();
    assert!(super::lock_writer(&path).is_err());
    drop(lock);
    super::lock_writer(&path).unwrap();
}

/// Keeps a child's spawn apart from every test that holds custody.
///
/// Custody's lock is held until its descriptor closes. A child forked by
/// another test in this process holds a copy of every descriptor until it
/// execs, that one among them, so a test that lets custody go and opens it
/// again inside that moment finds it "locked by another process". A test
/// holds this shared for as long as it holds or reopens custody; the one
/// test that spawns holds it alone across the spawn, which returns once
/// the child has exec'd.
static SPAWN: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// Held by a test for as long as it holds or reopens custody.
fn no_spawn() -> std::sync::RwLockReadGuard<'static, ()> {
    SPAWN
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Held by the test that spawns a child, across the spawn alone.
fn spawning() -> std::sync::RwLockWriteGuard<'static, ()> {
    SPAWN
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A configuration directory custody accepts, and its path.
fn directory() -> (CustodyRoot, PathBuf) {
    let root = CustodyRoot::new();
    let path = root.path().to_path_buf();
    (root, path)
}

fn intent() -> TransitionIntent {
    TransitionIntent {
        operation_id: Uuid::new_v4(),
        target: ProfileId::new(),
        profile: TrustProfileName::try_from("work").unwrap(),
        requested_by: DaemonId::new(),
        desired: ProfileAvailability::Active,
        compensates: None,
    }
}

#[test]
fn cancelled_worker_keeps_custody_and_cannot_admit_a_late_write() {
    let _no_spawn = no_spawn();
    let (_root, path) = directory();
    let mut custody = open(&path).unwrap();
    let request = intent();
    let retained = request.clone();
    run(async {
        let (started, running) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let caller = std::thread::current().id();
        {
            let work = custody.run(deadline(), async move |store, stop| {
                started.send(std::thread::current().id()).unwrap();
                wait.await.unwrap();
                store.admit(&retained, DaemonId::new(), stop).await
            });
            tokio::select! {
                id = running => assert_ne!(id.unwrap(), caller),
                _ = work => panic!("worker returned before release"),
            }
        }
        assert!(open(&path).is_err());
        // The first job still owns the worker. Poll once to fill its only
        // queue slot, then abandon the receiver before releasing the worker.
        let (entered, mut started) = tokio::sync::oneshot::channel();
        {
            let mut queued = std::pin::pin!(custody.run(deadline(), async move |_, _| {
                let _ = entered.send(());
                Ok(())
            }));
            std::future::poll_fn(|cx| {
                assert!(queued.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        }
        let super::State::Serving { jobs, .. } = &custody.0 else {
            panic!("worker stopped with an active job");
        };
        assert_eq!(jobs.capacity(), 0);
        assert_eq!(
            started.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        );
        release.send(()).unwrap();
        assert_eq!(
            custody.lookup(&request, deadline()).await.unwrap(),
            TransitionStatus::Unknown
        );
        assert!(started.await.is_err());
        custody.shutdown().await.unwrap();
    });
    open(&path).unwrap();
}

#[test]
fn worker_timer_advances_after_the_callers_runtime_is_gone() {
    let _no_spawn = no_spawn();
    let (_root, path) = directory();
    let mut custody = open(&path).unwrap();
    let (release, wait) = tokio::sync::oneshot::channel();
    let (finished, result) = std::sync::mpsc::channel();
    run(async {
        let (entered, started) = tokio::sync::oneshot::channel();
        let job = custody.run(deadline(), async move |_, stop| {
            entered.send(()).unwrap();
            wait.await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            stop.await;
            finished.send(()).unwrap();
            Ok(())
        });
        tokio::select! {
            signal = started => signal.unwrap(),
            _ = job => panic!("worker returned before release"),
        }
    });
    release.send(()).unwrap();
    result
        .recv_timeout(sesame_types::v1::TRANSITION_REPLY_TIMEOUT)
        .unwrap();
    run(custody.shutdown()).unwrap();
    open(&path).unwrap();
}

#[test]
fn caller_loss_after_row_confirmation_rolls_back_without_poisoning() {
    let _no_spawn = no_spawn();
    let (_root, path) = directory();
    let mut custody = open(&path).unwrap();
    let request = intent();
    let retained = TransitionIntent::try_from(&request).unwrap();
    run(async {
        let (confirmed, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        {
            let work = custody.run(deadline(), async move |store, mut stop| {
                let mut confirmed = Some(confirmed);
                let mut polls = 0;
                let paused = std::future::poll_fn(|cx| {
                    polls += 1;
                    // Admission and publication of the encode turn, then
                    // admission and publication of the transactional turn.
                    if polls == 4 {
                        confirmed.take().unwrap().send(()).unwrap();
                        wait.recv_timeout(sesame_types::v1::TRANSITION_REPLY_TIMEOUT)
                            .unwrap();
                    }
                    stop.as_mut().poll(cx)
                });
                store.admit(&retained, DaemonId::new(), paused).await
            });
            tokio::select! {
                result = ready => result.unwrap(),
                _ = work => panic!("write finished before cancellation"),
            }
        }
        release.send(()).unwrap();
        assert_eq!(
            custody.lookup(&request, deadline()).await.unwrap(),
            TransitionStatus::Unknown
        );
        custody.check_health().unwrap();
        custody.shutdown().await.unwrap();
        let mut reopened = open(&path).unwrap();
        assert_eq!(
            reopened.lookup(&request, deadline()).await.unwrap(),
            TransitionStatus::Unknown
        );
        reopened.shutdown().await.unwrap();
    });
}

#[test]
fn production_custody_excludes_second_writer_and_reopens_exact_execution() {
    let _no_spawn = no_spawn();
    let (_root, path) = directory();
    let mut custody = open(&path).unwrap();
    assert!(open(&path).is_err());
    let execution = TransitionExecution {
        intent: intent(),
        executor: DaemonId::new(),
        actual: ProfileAvailability::Active,
        outcome: TransitionOutcome::Applied,
    };
    run(custody.admit(&execution.intent, execution.executor, deadline())).unwrap();
    run(custody.complete(&execution, deadline())).unwrap();
    run(custody.shutdown()).unwrap();
    let mut reopened = open(&path).unwrap();
    assert_eq!(
        run(reopened.lookup(&execution.intent, deadline())).unwrap(),
        TransitionStatus::Executed(execution)
    );
    run(reopened.shutdown()).unwrap();
}

#[test]
fn production_writer_failure_closes_admission_until_custody_reopens() {
    let _no_spawn = no_spawn();
    for mutation in ["INSERT", "UPDATE"] {
        let (_root, path) = directory();
        drop(open(&path).unwrap());
        let connection = Connection::open(path.join("operations/lifecycle.db")).unwrap();
        connection
            .execute_batch(&format!(
                "CREATE TRIGGER reject_mutation BEFORE {mutation} ON lifecycle_operations
             BEGIN SELECT RAISE(ABORT, 'injected production writer failure'); END;"
            ))
            .unwrap();
        drop(connection);
        let mut custody = open(&path).unwrap();
        custody.check_health().unwrap();
        let request = intent();
        let executor = DaemonId::new();
        let error = if mutation == "UPDATE" {
            run(custody.admit(&request, executor, deadline())).unwrap();
            run(custody.complete(
                &TransitionExecution {
                    intent: request.clone(),
                    executor,
                    actual: ProfileAvailability::Active,
                    outcome: TransitionOutcome::Applied,
                },
                deadline(),
            ))
            .unwrap_err()
        } else {
            match run(custody.admit(&request, executor, deadline())) {
                Err(error) => error,
                Ok(_) => panic!("production admission hid native statement failure"),
            }
        };
        let LifecycleError::Database(original) = error else {
            panic!("production fault lost its database source");
        };
        let LifecycleError::Database(retained) = custody.check_health().unwrap_err() else {
            panic!("writer health lost its original database source");
        };
        assert!(Arc::ptr_eq(&original, &retained));
        let mut other = intent();
        other.profile = TrustProfileName::try_from("other").unwrap();
        match run(custody.admit(&other, executor, deadline())) {
            Err(LifecycleError::Database(retained)) => assert!(Arc::ptr_eq(&original, &retained)),
            _ => panic!("another profile bypassed failure custody"),
        }
        assert!(matches!(
            run(custody.shutdown()),
            Err(LifecycleError::Database(source)) if Arc::ptr_eq(&source, &original)
        ));
        let mut recovered = open(&path).unwrap();
        recovered.check_health().unwrap();
        let expected = if mutation == "UPDATE" {
            TransitionStatus::Interrupted {
                intent: request.clone(),
                executor,
            }
        } else {
            TransitionStatus::Unknown
        };
        assert_eq!(
            run(recovered.lookup(&request, deadline())).unwrap(),
            expected
        );
        assert_eq!(
            run(recovered.lookup(&other, deadline())).unwrap(),
            TransitionStatus::Unknown
        );
        run(recovered.shutdown()).unwrap();
    }
}

#[test]
fn renamed_parent_cannot_redirect_sqlite_journal_or_execution() {
    let _no_spawn = no_spawn();
    let (_root, path) = directory();
    let mut custody = open(&path).unwrap();
    let moved = path.join("retained");
    fs::rename(path.join("operations"), &moved).unwrap();
    fs::create_dir(path.join("operations")).unwrap();
    fs::set_permissions(path.join("operations"), fs::Permissions::from_mode(0o700)).unwrap();
    let intent = intent();
    let executor = DaemonId::new();
    run(custody.admit(&intent, executor, deadline())).unwrap();
    assert!(!path.join("operations/lifecycle.db").exists());
    assert!(moved.join("lifecycle.db").exists());
    run(custody.shutdown()).unwrap();
    fs::remove_dir(path.join("operations")).unwrap();
    fs::rename(&moved, path.join("operations")).unwrap();
    let mut reopened = open(&path).unwrap();
    assert_eq!(
        run(reopened.lookup(&intent, deadline())).unwrap(),
        TransitionStatus::Interrupted { intent, executor }
    );
    run(reopened.shutdown()).unwrap();
}

#[test]
fn database_and_hot_journal_aliases_are_rejected_before_sqlite_open() {
    let _no_spawn = no_spawn();
    for name in ["lifecycle.db", "lifecycle.db-journal"] {
        for hard_link in [false, true] {
            let (_root, path) = directory();
            drop(open(&path).unwrap());
            let victim = path.join("victim");
            fs::write(&victim, b"retained evidence").unwrap();
            fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
            let planted = path.join("operations").join(name);
            if planted.exists() {
                fs::remove_file(&planted).unwrap();
            }
            if hard_link {
                fs::hard_link(&victim, &planted).unwrap();
            } else {
                symlink(&victim, &planted).unwrap();
            }
            assert!(open(&path).is_err());
            assert_eq!(fs::read(&victim).unwrap(), b"retained evidence");
        }
    }
}

#[test]
fn descriptor_vfs_refuses_general_paths_and_traversal() {
    let (_root, path) = directory();
    let name = super::vfs::register().unwrap();
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
    for candidate in [
        path.join("ordinary.db"),
        PathBuf::from("/proc/self/fd/1/../lifecycle.db"),
        PathBuf::from("/proc/self/fd/not-a-descriptor/lifecycle.db"),
    ] {
        assert!(rusqlite::Connection::open_with_flags_and_vfs(candidate, flags, name).is_err());
    }
    assert!(!path.join("ordinary.db").exists());
}
