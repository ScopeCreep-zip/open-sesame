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

/// The record in `operations/` beneath `config`.
fn open(config: &Path) -> anyhow::Result<OperationCustody> {
    super::unix::open(&config.join("operations"))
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
    custody
        .admit(&execution.intent, execution.executor)
        .unwrap();
    custody.complete(&execution).unwrap();
    drop(custody);
    let reopened = open(&path).unwrap();
    assert_eq!(
        reopened.lookup(&execution.intent).unwrap(),
        TransitionStatus::Executed(execution)
    );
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
            custody.admit(&request, executor).unwrap();
            custody
                .complete(&TransitionExecution {
                    intent: request.clone(),
                    executor,
                    actual: ProfileAvailability::Active,
                    outcome: TransitionOutcome::Applied,
                })
                .unwrap_err()
        } else {
            match custody.admit(&request, executor) {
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
        match custody.admit(&other, executor) {
            Err(LifecycleError::Database(retained)) => assert!(Arc::ptr_eq(&original, &retained)),
            _ => panic!("another profile bypassed failure custody"),
        }
        drop(custody);
        let recovered = open(&path).unwrap();
        recovered.check_health().unwrap();
        let expected = if mutation == "UPDATE" {
            TransitionStatus::Interrupted {
                intent: request.clone(),
                executor,
            }
        } else {
            TransitionStatus::Unknown
        };
        assert_eq!(recovered.lookup(&request).unwrap(), expected);
        assert_eq!(recovered.lookup(&other).unwrap(), TransitionStatus::Unknown);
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
    custody.admit(&intent, executor).unwrap();
    assert!(!path.join("operations/lifecycle.db").exists());
    assert!(moved.join("lifecycle.db").exists());
    drop(custody);
    fs::remove_dir(path.join("operations")).unwrap();
    fs::rename(&moved, path.join("operations")).unwrap();
    let reopened = open(&path).unwrap();
    assert_eq!(
        reopened.lookup(&intent).unwrap(),
        TransitionStatus::Interrupted { intent, executor }
    );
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
