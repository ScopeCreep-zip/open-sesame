use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use sesame_types::v1::{DaemonId, TransitionStatus};

use super::{directory, intent, no_spawn, open, spawning};

/// Set for the child this test runs itself as: the configuration
/// directory whose record it leaves a journal in.
const CHILD_PATH: &str = "SESAME_TEST_HOT_JOURNAL_PATH";

#[test]
fn process_exit_recovers_hot_journal_without_losing_admission() {
    #[expect(
        clippy::disallowed_methods,
        reason = "this test's own variable, set by its parent for the child it spawns; no location of the product is read from it"
    )]
    let child = std::env::var_os(CHILD_PATH);
    if let Some(path) = child {
        leave_hot_journal(&PathBuf::from(path));
    }
    let (_root, path) = directory();
    let intent = intent();
    let executor = DaemonId::new();
    {
        let _no_spawn = no_spawn();
        let mut custody = open(&path).unwrap();
        super::run(custody.admit(&intent, executor, super::deadline())).unwrap();
        super::run(custody.shutdown()).unwrap();
    }
    let mut child = {
        // No test holds custody while the child is between fork and exec.
        let _spawning = spawning();
        Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("v1::persistence::tests::hot_journal::process_exit_recovers_hot_journal_without_losing_admission")
            .env(CHILD_PATH, &path)
            .spawn().unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "journal fault injector failed: {status}");
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("journal fault injector exceeded deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let journal = path.join("operations/transitions.db-journal");
    let bytes = fs::read(&journal).unwrap();
    assert_eq!(
        &bytes[..8],
        &[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]
    );
    let _no_spawn = no_spawn();
    let mut reopened = open(&path).unwrap();
    assert_eq!(
        super::run(reopened.lookup(&intent, super::deadline())).unwrap(),
        TransitionStatus::Interrupted { intent, executor }
    );
    super::run(reopened.shutdown()).unwrap();
    assert!(
        !journal.exists(),
        "successful recovery must remove the rollback journal"
    );
}

fn leave_hot_journal(path: &Path) -> ! {
    let connection = rusqlite::Connection::open(path.join("operations/transitions.db")).unwrap();
    // A tiny cache forces dirty pages to spill before COMMIT. SQLite must sync
    // the rollback journal first; process exit bypasses Rust/SQLite rollback.
    connection
        .execute_batch(
            "PRAGMA journal_mode=DELETE;
         PRAGMA synchronous=EXTRA;
         PRAGMA cache_size=1;
         BEGIN EXCLUSIVE;
         UPDATE lifecycle_operations SET intent=zeroblob(3000);
         CREATE TABLE uncommitted_probe(value BLOB);
         WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<128)
         INSERT INTO uncommitted_probe SELECT zeroblob(4096) FROM n;",
        )
        .unwrap();
    std::process::exit(0)
}
