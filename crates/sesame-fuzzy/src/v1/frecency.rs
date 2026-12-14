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
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS launches (
    entry_id  TEXT NOT NULL,
    timestamp INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS launches_by_timestamp ON launches (timestamp);
CREATE TABLE IF NOT EXISTS choices (
    query     TEXT NOT NULL,
    entry_id  TEXT NOT NULL,
    timestamp INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS choices_by_timestamp ON choices (timestamp);";

/// Version 0 keyed `launches` by `(entry_id, timestamp)`, so a second
/// launch in one millisecond was refused: its launches move to the version
/// 1 table.
const FROM_VERSION_0: &str = "ALTER TABLE launches RENAME TO launches_v0;
CREATE TABLE launches (
    entry_id  TEXT NOT NULL,
    timestamp INTEGER NOT NULL
);
INSERT INTO launches (entry_id, timestamp) SELECT entry_id, timestamp FROM launches_v0;
DROP TABLE launches_v0;";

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
    /// Open or create the frecency database at `path` (WAL mode), creating
    /// the schema and deleting records older than `RETENTION`.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Platform` when the database cannot be opened,
    /// migrated, or pruned, or the system clock is unreadable.
    pub fn open(path: &Path) -> sesame_types::v1::Result<Self> {
        let conn = Connection::open(path).map_err(|e| failed("open", e))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| failed("WAL mode", e))?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub(crate) fn open_in_memory() -> sesame_types::v1::Result<Self> {
        Self::init(Connection::open_in_memory().map_err(|e| failed("open", e))?)
    }

    fn init(conn: Connection) -> sesame_types::v1::Result<Self> {
        let migrate = |e| failed("schema migration", e);
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(migrate)?;
        let tx = conn.unchecked_transaction().map_err(migrate)?;
        let has_launches: bool = tx
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'launches')",
                [],
                |row| row.get(0),
            )
            .map_err(migrate)?;
        if version == 0 && has_launches {
            tx.execute_batch(FROM_VERSION_0).map_err(migrate)?;
        }
        tx.execute_batch(SCHEMA).map_err(migrate)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)
            .map_err(migrate)?;
        tx.commit().map_err(migrate)?;
        let db = Self { conn };
        let cutoff = millis(SystemTime::now() - RETENTION)?;
        for table in ["launches", "choices"] {
            db.conn
                .execute(
                    &format!("DELETE FROM {table} WHERE timestamp < ?1"),
                    params![cutoff],
                )
                .map_err(|e| failed("prune", e))?;
        }
        Ok(db)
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
        self.each_row("SELECT entry_id, timestamp FROM launches", |row| {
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
        self.each_row("SELECT query, entry_id, timestamp FROM choices", |row| {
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
    let age = Duration::from_millis(u64::try_from(now - timestamp).unwrap_or(0));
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

    /// A version 0 database keeps its launches, and takes a second launch
    /// in one millisecond from then on.
    #[test]
    fn version_0_launches_move_to_the_current_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v0.db");
        let now = millis(SystemTime::now()).unwrap();
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE launches (entry_id TEXT NOT NULL, timestamp INTEGER NOT NULL,
                 PRIMARY KEY (entry_id, timestamp));",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO launches (entry_id, timestamp) VALUES ('kept', ?1)",
                params![now],
            )
            .unwrap();
        }
        let db = FrecencyDb::open(&path).unwrap();
        assert!(db.scores().unwrap()["kept"] > 0.99);
        db.record_launch("twice", None).unwrap();
        db.record_launch("twice", None).unwrap();
        assert!(db.scores().unwrap()["twice"] > 1.99);
        let version: i64 = db
            .conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        drop(db);
        assert!(
            FrecencyDb::open(&path).unwrap().scores().unwrap()["kept"] > 0.99,
            "reopening at the current version migrates nothing again"
        );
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
