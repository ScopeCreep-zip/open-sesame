//! Frecency and query choices with `SQLite` persistence.
//!
//! Exponential decay: an entry's frecency is the sum, over its launches, of
//! `0.5^(age / HALF_LIFE)`, so frequently and recently launched entries
//! rank highest. A launch chosen from a search also records the query it
//! was chosen for (by its key: its folded words, one space apart), decayed
//! alike: what was chosen for a query ranks first the next time the query,
//! or a shorter query it begins, is typed (`crate::v1::SearchEngine`), as
//! fff's query tracker and Firefox's adaptive history do. A record older than [`RETENTION`]
//! contributes under 0.1% and is deleted when the database opens.
//!
//! Frecency data is plaintext `SQLite` (ADR-LNC-002: usage patterns are not
//! secrets — which apps you launch frequently is not sensitive enough to
//! warrant `SQLCipher` overhead). Each profile has its own database file
//! (`sesame_layout::v1::Layout::frecency_db`).

use crate::v1::index::Query;
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The age at which a record counts half: 30 days.
const HALF_LIFE: Duration = Duration::from_hours(30 * 24);

/// The age after which a record is deleted: ten half-lives.
const RETENTION: Duration = Duration::from_hours(10 * 30 * 24);

/// The schema version ([`SCHEMA`]), as `PRAGMA user_version` records it.
const SCHEMA_VERSION: i64 = 1;

/// The schema: one row per launch, and one per launch chosen from a query,
/// timestamped in milliseconds since the Unix epoch. Launches in the same
/// millisecond are rows of their own.
const SCHEMA: &str = "CREATE TABLE launches (
    entry_id  TEXT NOT NULL,
    timestamp INTEGER NOT NULL
);
CREATE INDEX launches_by_timestamp ON launches (timestamp);
CREATE TABLE choices (
    query     TEXT NOT NULL,
    entry_id  TEXT NOT NULL,
    timestamp INTEGER NOT NULL
);
CREATE INDEX choices_by_timestamp ON choices (timestamp);";

const LAUNCHES: &str = "SELECT entry_id, timestamp FROM launches";
const CHOICES: &str = "SELECT query, entry_id, timestamp FROM choices";

#[derive(Debug)]
struct UnsupportedSchema(i64);

impl std::fmt::Display for UnsupportedSchema {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unsupported frecency schema {}", self.0)
    }
}

impl std::error::Error for UnsupportedSchema {}

/// Decayed counts by entry id.
pub type Scores = HashMap<String, f64>;

/// What [`FrecencyDb::forget`] deletes, as zed's command palette, rofi's
/// history and KDE's activity statistics let a user forget usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forget<'a> {
    /// Every launch and choice.
    All,
    /// Every launch and choice of the entry.
    Entry(&'a str),
    /// The entry's choices for `query` (by its key), as Firefox forgets a
    /// result's input history for the search it was dismissed from.
    Choice { entry_id: &'a str, query: &'a str },
}

/// `SQLite`-backed frecency index of one profile.
pub struct FrecencyDb {
    conn: Connection,
}

/// A frecency failure: the operation and the `SQLite` error.
fn failed(operation: &str, e: impl std::fmt::Display) -> sesame_types::v1::Error {
    sesame_types::v1::Error::Platform(format!("frecency {operation} failed: {e}"))
}

impl FrecencyDb {
    /// Initialize an empty file or open the current frecency schema at `path`.
    /// Schema admission precedes retention pruning and WAL configuration.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::InvalidRecord` for an unsupported schema.
    /// `sesame_types::v1::Error::Platform` for database or clock failures.
    pub fn open(path: &Path) -> sesame_types::v1::Result<Self> {
        let conn = Connection::open(path).map_err(|e| failed("open", e))?;
        let db = Self::init(conn)?;
        db.conn
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| failed("WAL mode", e))?;
        Ok(db)
    }

    #[cfg(test)]
    pub(crate) fn open_in_memory() -> sesame_types::v1::Result<Self> {
        Self::init(Connection::open_in_memory().map_err(|e| failed("open", e))?)
    }

    fn init(conn: Connection) -> sesame_types::v1::Result<Self> {
        let schema = |e| failed("schema admission", e);
        let tx = conn.unchecked_transaction().map_err(schema)?;
        let version: i64 = tx
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(schema)?;
        // A new file has no pages. A populated version-zero database is
        // unversioned evidence even if it has no recognizable tables.
        let empty = || -> rusqlite::Result<bool> {
            let pages: i64 = tx.pragma_query_value(None, "page_count", |row| row.get(0))?;
            Ok(pages == 0)
        };
        if version == 0 && empty().map_err(schema)? {
            tx.execute_batch(SCHEMA).map_err(schema)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(schema)?;
        } else if version != SCHEMA_VERSION {
            return Err(sesame_types::v1::Error::InvalidRecord {
                detail: "unsupported frecency schema",
                cause: sesame_types::v1::PrivateCause::new(UnsupportedSchema(version)),
            });
        }
        for query in [LAUNCHES, CHOICES] {
            tx.prepare(query).map_err(schema)?;
        }
        let cutoff = millis(SystemTime::now() - RETENTION)?;
        for table in ["launches", "choices"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE timestamp < ?1"),
                params![cutoff],
            )
            .map_err(|e| failed("prune", e))?;
        }
        tx.commit().map_err(|e| failed("commit", e))?;
        Ok(Self { conn })
    }

    /// Record a launch of `entry_id` now and, when it was launched from a
    /// search for `query` (as typed), a choice of it for the query's key:
    /// its folded words, one space apart. A query of no words is no
    /// choice.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when an insert fails or the system
    /// clock is unreadable; nothing is recorded then.
    pub fn record_launch(
        &self,
        entry_id: &str,
        query: Option<&str>,
    ) -> sesame_types::v1::Result<()> {
        let key = query
            .map(Query::parse)
            .filter(|query| !query.is_empty())
            .map(|query| query.key());
        let now = millis(SystemTime::now())?;
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| failed("record", e))?;
        tx.execute(
            "INSERT INTO launches (entry_id, timestamp) VALUES (?1, ?2)",
            params![entry_id, now],
        )
        .map_err(|e| failed("record", e))?;
        if let Some(key) = key {
            tx.execute(
                "INSERT INTO choices (query, entry_id, timestamp) VALUES (?1, ?2, ?3)",
                params![key, entry_id, now],
            )
            .map_err(|e| failed("record", e))?;
        }
        tx.commit().map_err(|e| failed("record", e))
    }

    /// Delete what `forget` names, returning how many records were deleted.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when a delete fails; nothing is
    /// deleted then.
    pub fn forget(&self, forget: Forget<'_>) -> sesame_types::v1::Result<usize> {
        let fail = |e| failed("forget", e);
        let tx = self.conn.unchecked_transaction().map_err(fail)?;
        let deleted = match forget {
            Forget::All => {
                tx.execute("DELETE FROM launches", []).map_err(fail)?
                    + tx.execute("DELETE FROM choices", []).map_err(fail)?
            }
            Forget::Entry(entry_id) => {
                tx.execute(
                    "DELETE FROM launches WHERE entry_id = ?1",
                    params![entry_id],
                )
                .map_err(fail)?
                    + tx.execute("DELETE FROM choices WHERE entry_id = ?1", params![entry_id])
                        .map_err(fail)?
            }
            Forget::Choice { entry_id, query } => tx
                .execute(
                    "DELETE FROM choices WHERE entry_id = ?1 AND query = ?2",
                    params![entry_id, Query::parse(query).key()],
                )
                .map_err(fail)?,
        };
        tx.commit().map_err(fail)?;
        Ok(deleted)
    }

    /// The frecency of every launched entry.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when the query or a row read fails,
    /// or the system clock is unreadable.
    pub fn scores(&self) -> sesame_types::v1::Result<Scores> {
        let now = millis(SystemTime::now())?;
        let mut scores = Scores::new();
        self.each_row(LAUNCHES, |row| {
            let (entry_id, timestamp): (String, i64) = (row.get(0)?, row.get(1)?);
            *scores.entry(entry_id).or_default() += decay(now, timestamp);
            Ok(())
        })?;
        Ok(scores)
    }

    /// The decayed choices of every recorded query: for each query, how
    /// often each entry was launched from it.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when the query or a row read fails,
    /// or the system clock is unreadable.
    pub fn choices(&self) -> sesame_types::v1::Result<HashMap<String, Scores>> {
        let now = millis(SystemTime::now())?;
        let mut choices: HashMap<String, Scores> = HashMap::new();
        self.each_row(CHOICES, |row| {
            let (query, entry_id, timestamp): (String, String, i64) =
                (row.get(0)?, row.get(1)?, row.get(2)?);
            *choices
                .entry(query)
                .or_default()
                .entry(entry_id)
                .or_default() += decay(now, timestamp);
            Ok(())
        })?;
        Ok(choices)
    }

    /// Run `sql` and pass each row to `each`.
    fn each_row(
        &self,
        sql: &str,
        mut each: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<()>,
    ) -> sesame_types::v1::Result<()> {
        let mut stmt = self.conn.prepare(sql).map_err(|e| failed("query", e))?;
        let mut rows = stmt.query([]).map_err(|e| failed("query", e))?;
        while let Some(row) = rows.next().map_err(|e| failed("row read", e))? {
            each(row).map_err(|e| failed("row read", e))?;
        }
        Ok(())
    }
}

/// The weight of a record at `timestamp` seen at `now` (both milliseconds
/// since the epoch). A record timestamped after `now` (the clock stepped
/// back) has age zero.
fn decay(now: i64, timestamp: i64) -> f64 {
    let age = Duration::from_millis(now.abs_diff(timestamp.min(now)));
    0.5_f64.powf(age.as_secs_f64() / HALF_LIFE.as_secs_f64())
}

/// `time` in milliseconds since the Unix epoch.
fn millis(time: SystemTime) -> sesame_types::v1::Result<i64> {
    let since = time
        .duration_since(UNIX_EPOCH)
        .map_err(|e| failed("clock read", e))?;
    i64::try_from(since.as_millis()).map_err(|e| failed("clock read", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insert(db: &FrecencyDb, table: &str, entry_id: &str, timestamp: i64) {
        let sql = match table {
            "launches" => "INSERT INTO launches (entry_id, timestamp) VALUES (?1, ?2)",
            _ => "INSERT INTO choices (query, entry_id, timestamp) VALUES ('q', ?1, ?2)",
        };
        db.conn.execute(sql, params![entry_id, timestamp]).unwrap();
    }

    /// Launches in the same millisecond are launches of their own.
    #[test]
    fn recent_launches_each_count_about_one() {
        let db = FrecencyDb::open_in_memory().unwrap();
        db.record_launch("firefox.desktop", None).unwrap();
        db.record_launch("firefox.desktop", None).unwrap();

        let scores = db.scores().unwrap();
        assert_eq!(scores.len(), 1);
        let score = scores["firefox.desktop"];
        assert!(score > 1.9 && score <= 2.0, "{scores:?}");
        assert!(db.choices().unwrap().is_empty(), "no query, no choice");
    }

    #[test]
    fn a_launch_from_a_query_is_a_choice_for_it() {
        let db = FrecencyDb::open_in_memory().unwrap();
        db.record_launch("firefox", Some("fi")).unwrap();
        db.record_launch("files", Some(" FI ")).unwrap();
        db.record_launch("files", Some("fil")).unwrap();
        db.record_launch("files", Some("   ")).unwrap();
        let choices = db.choices().unwrap();
        assert_eq!(choices.len(), 2, "a query of no words is no choice");
        assert_eq!(choices["fi"].len(), 2, "recorded by the query's key");
        assert!(choices["fil"]["files"] > 0.99);
        assert_eq!(db.scores().unwrap().len(), 2, "every choice is a launch");
    }

    #[test]
    fn a_record_one_half_life_old_counts_half() {
        let now = millis(SystemTime::now()).unwrap();
        let half_life = i64::try_from(HALF_LIFE.as_millis()).unwrap();
        assert!((decay(now, now - half_life) - 0.5).abs() < 1e-9);
        assert!((decay(now, now) - 1.0).abs() < f64::EPSILON);
        assert!((decay(now, now + 1_000) - 1.0).abs() < f64::EPSILON);
        assert_eq!(decay(i64::MAX, i64::MIN).to_bits(), 0);
        assert_eq!(decay(i64::MIN, i64::MAX).to_bits(), 1.0_f64.to_bits());
    }

    #[test]
    fn opening_deletes_records_past_retention() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.frecency.db");
        let db = FrecencyDb::open(&path).unwrap();
        let retention = i64::try_from(RETENTION.as_millis()).unwrap();
        let now = millis(SystemTime::now()).unwrap();
        for table in ["launches", "choices"] {
            insert(&db, table, "old.desktop", now - retention - 1_000);
            insert(&db, table, "kept.desktop", now - retention + 60_000);
        }
        drop(db);

        let db = FrecencyDb::open(&path).unwrap();
        let names: Vec<String> = db.scores().unwrap().into_keys().collect();
        assert_eq!(names, ["kept.desktop"]);
        let chosen: Vec<String> = db.choices().unwrap()["q"].keys().cloned().collect();
        assert_eq!(chosen, ["kept.desktop"]);
    }

    #[test]
    fn unsupported_schemas_are_refused_before_wal_setup_or_pruning() {
        for version in [0, 2, -1, i32::MAX] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("usage.db");
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE launches (entry_id TEXT NOT NULL, timestamp INTEGER NOT NULL,
                 PRIMARY KEY (entry_id, timestamp));
                 INSERT INTO launches VALUES ('expired', 0);",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", version).unwrap();
            drop(conn);
            let original = std::fs::read(&path).unwrap();
            for _ in 0..2 {
                let Err(sesame_types::v1::Error::InvalidRecord { detail, cause }) =
                    FrecencyDb::open(&path)
                else {
                    panic!("expected schema refusal for version {version}");
                };
                assert_eq!(detail, "unsupported frecency schema");
                assert_eq!(
                    cause.inspect::<UnsupportedSchema>().unwrap().0,
                    i64::from(version)
                );
                assert_eq!(std::fs::read(&path).unwrap(), original);
                assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
            }
        }
    }

    #[test]
    fn current_schema_reopens_with_each_launch_in_the_same_millisecond() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("usage.db");
        let db = FrecencyDb::open(&path).unwrap();
        let now = millis(SystemTime::now()).unwrap();
        for _ in 0..2 {
            insert(&db, "launches", "twice", now);
        }
        drop(db);
        let db = FrecencyDb::open(&path).unwrap();
        let version: i64 = db
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, 1);
        assert!(db.scores().unwrap()["twice"] > 1.99);
    }

    #[test]
    fn a_failed_choice_prune_rolls_back_launch_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("usage.db");
        let db = FrecencyDb::open(&path).unwrap();
        for table in ["launches", "choices"] {
            insert(&db, table, "expired", 0);
        }
        db.conn
            .execute_batch(
                "CREATE TRIGGER refuse BEFORE DELETE ON choices
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )
            .unwrap();
        drop(db);
        assert!(FrecencyDb::open(&path).is_err());
        let conn = Connection::open(&path).unwrap();
        for table in ["launches", "choices"] {
            let entry: String = conn
                .query_row(&format!("SELECT entry_id FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(entry, "expired");
        }
    }

    #[test]
    fn incomplete_current_schema_is_never_repaired_or_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("usage.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE launches (entry_id TEXT NOT NULL, timestamp INTEGER NOT NULL);
             INSERT INTO launches VALUES ('expired', 0);
             PRAGMA user_version = 1;",
        )
        .unwrap();
        drop(conn);
        let original = std::fs::read(&path).unwrap();
        for _ in 0..2 {
            assert!(FrecencyDb::open(&path).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }
    }

    /// Forgetting deletes an entry's choice for one query, every record of
    /// an entry, or everything, and counts what it deleted.
    #[test]
    fn forgetting_deletes_what_it_names() {
        let db = FrecencyDb::open_in_memory().unwrap();
        db.record_launch("files", Some("fi")).unwrap();
        db.record_launch("files", Some("fil")).unwrap();
        db.record_launch("firefox", Some("fi")).unwrap();
        let choice = Forget::Choice {
            entry_id: "files",
            query: " FI ",
        };
        assert_eq!(db.forget(choice).unwrap(), 1, "by the query's key");
        let choices = db.choices().unwrap();
        assert!(!choices["fi"].contains_key("files"));
        assert!(choices["fil"].contains_key("files"), "another query kept");
        assert_eq!(db.scores().unwrap().len(), 2, "launches kept");
        assert_eq!(db.forget(Forget::Entry("files")).unwrap(), 3);
        assert!(!db.scores().unwrap().contains_key("files"));
        assert_eq!(db.forget(Forget::All).unwrap(), 2);
        assert!(db.scores().unwrap().is_empty());
        assert!(db.choices().unwrap().is_empty());
    }

    #[test]
    fn empty_database_has_no_scores() {
        let db = FrecencyDb::open_in_memory().unwrap();
        assert!(db.scores().unwrap().is_empty());
        assert!(db.choices().unwrap().is_empty());
    }
}
