//! Durable execution records, independent of unlocked vault-key lifetime.
//!
//! Admission and completion each commit once. Native authorization lives outside
//! `SQLite`: an admission without completion is interrupted, never replayed as an
//! authorization grant. The caller owns filesystem custody and the connection.

use dcbor::TryClone;
use rusqlite::{Connection, Row, TransactionBehavior, params, types::ValueRef};
use sesame_types::v1::exact::driver::{Carries, Contract, Governance, Scope};
use sesame_types::v1::{
    DaemonId, ProfileAvailability, TransitionExecution, TransitionId, TransitionIntent,
    TransitionOutcome, TransitionStatus, TrustProfileName,
};
use sesame_types::v1::{LifecycleRecord, exact};
use std::sync::Arc;

mod error;
mod transaction;
pub use error::LifecycleError;
use transaction::finish;

type Grant<'a> = Scope<'a, LifecycleRecord>;

/// The schema of the table and of the records in its columns, as
/// `PRAGMA user_version` states it. Schema 1 stated none (its version is
/// zero) and held its records as text.
const SCHEMA_VERSION: i64 = 2;

pub enum Admission {
    Fresh,
    Retained(TransitionStatus),
}

/// An exclusive connection owns native admission. A failed write poisons the
/// instance so uncertainty cannot be bypassed by another request in this process.
pub struct LifecycleStore {
    owner: Arc<Governance>,
    connection: Connection,
    health: WriterHealth,
}

/// Read-only access to the writer's first durable failure across thread boundaries.
#[derive(Clone, Default)]
pub struct WriterHealth(Arc<std::sync::OnceLock<LifecycleError>>);

impl WriterHealth {
    /// # Errors
    /// Returns the retained cause until the writer is reopened.
    pub fn check(&self) -> Result<(), LifecycleError> {
        self.0.get().cloned().map_or(Ok(()), Err)
    }
}

impl LifecycleStore {
    /// Take exclusive custody of `connection`, create the schema in an empty
    /// database, and validate every retained record.
    ///
    /// # Errors
    ///
    /// A database failure, a database of another schema (left as it is), an
    /// integrity failure, or a retained record that is malformed, over its
    /// bound, or inconsistent with its index.
    pub fn new(
        owner: &Arc<Governance>,
        mut connection: Connection,
    ) -> Result<Self, LifecycleError> {
        connection.execute_batch(
            "PRAGMA synchronous=EXTRA;
             PRAGMA journal_mode=DELETE;
             PRAGMA locking_mode=EXCLUSIVE;
             PRAGMA foreign_keys=ON;",
        )?;
        let schema = connection.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let admitted = admit_schema(&schema);
        finish(schema, admitted)?;
        let integrity: String = connection.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if integrity != "ok" {
            return Err(LifecycleError::Corrupt(
                "operation database integrity failure",
            ));
        }
        validate_retained(&owner.scope(), &connection)?;
        Ok(Self {
            owner: Arc::clone(owner),
            connection,
            health: WriterHealth::default(),
        })
    }

    /// The retained status of `intent`'s operation.
    ///
    /// # Errors
    ///
    /// The store's retained failure, an invalid intent, a retained record
    /// that conflicts with `intent`, or a database failure.
    pub async fn lookup(
        &self,
        intent: &TransitionIntent,
        deadline: impl Future<Output = ()>,
    ) -> Result<TransitionStatus, LifecycleError> {
        self.check_health()?;
        validate_intent(intent)?;
        let scope = self.owner.scope::<LifecycleRecord>();
        scope
            .run(deadline, |turn| lookup(turn, &self.connection, intent))
            .await?
    }

    /// The admission of `profile` that has no completion, with the executor
    /// it was admitted to. There is at most one: it refuses every other
    /// admission of the profile until it is completed.
    ///
    /// # Errors
    ///
    /// The store's retained failure, a retained record that is malformed
    /// or over its bound, or a database failure.
    pub async fn pending(
        &self,
        profile: &TrustProfileName,
        deadline: impl Future<Output = ()>,
    ) -> Result<Option<(TransitionIntent, DaemonId)>, LifecycleError> {
        self.check_health()?;
        let scope = self.owner.scope::<LifecycleRecord>();
        match scope
            .run(deadline, |turn| {
                find(turn, &self.connection, Index::Pending(profile))
            })
            .await??
        {
            None => Ok(None),
            Some(Retained {
                intent,
                executor,
                completion: None,
            }) if intent.profile == *profile => Ok(Some((intent, executor))),
            Some(_) => Err(LifecycleError::Corrupt(
                "pending operation index changes its record",
            )),
        }
    }

    /// Admit `intent` for `executor`, once: a fresh admission is committed,
    /// a retained one is returned as it is.
    ///
    /// # Errors
    ///
    /// The store's retained failure, an invalid intent or a nil executor,
    /// another pending operation of the profile or a compensation that does
    /// not match its parent ([`LifecycleError::Conflict`]), or a database
    /// failure, which poisons the store.
    pub async fn admit(
        &mut self,
        intent: &TransitionIntent,
        executor: DaemonId,
        deadline: impl Future<Output = ()>,
    ) -> Result<Admission, LifecycleError> {
        self.check_health()?;
        validate_intent(intent)?;
        if executor.as_uuid().is_nil() {
            return Err(LifecycleError::Invalid);
        }
        self.persist(intent, executor, deadline).await
    }
}

/// Create the schema in an empty database, or hold a populated one to it:
/// nothing is written to a database that states another.
fn admit_schema(database: &Connection) -> Result<(), LifecycleError> {
    let version: i64 = database.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version == SCHEMA_VERSION {
        return Ok(());
    }
    let objects: i64 =
        database.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
    if version != 0 || objects != 0 {
        return Err(LifecycleError::Schema(version));
    }
    database.execute_batch(&format!(
        "CREATE TABLE lifecycle_operations (
           operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation)=16),
           profile TEXT NOT NULL,
           intent BLOB NOT NULL CHECK(length(intent)<={limit}),
           executor BLOB NOT NULL CHECK(length(executor)=16),
           execution BLOB CHECK(length(execution)<={limit})
         ) STRICT;
         CREATE UNIQUE INDEX lifecycle_pending_profile
            ON lifecycle_operations(profile) WHERE execution IS NULL;",
        limit = LifecycleRecord::BYTES,
    ))?;
    database.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(())
}

trait Mutation: exact::Payload<Storage = Vec<u8>> + exact::EncodeAsync {
    type Context;
    type Output;

    fn apply(
        &self,
        context: Self::Context,
        turn: &Grant<'_>,
        tx: &Connection,
        encoded: &[u8],
    ) -> Result<Self::Output, LifecycleError>;
}

impl Mutation for TransitionIntent {
    type Context = DaemonId;
    type Output = Admission;

    fn apply(
        &self,
        executor: DaemonId,
        turn: &Grant<'_>,
        tx: &Connection,
        encoded: &[u8],
    ) -> Result<Admission, LifecycleError> {
        let intent = self;
        let retained = lookup(turn, tx, intent)?;
        if retained != TransitionStatus::Unknown {
            return Ok(Admission::Retained(retained));
        }
        if find(turn, tx, Index::Pending(&intent.profile))?.is_some() {
            return Err(LifecycleError::Conflict);
        }
        validate_compensation(turn, tx, intent)?;
        let changed = tx.execute(
                "INSERT INTO lifecycle_operations(operation,profile,intent,executor) VALUES(?1,?2,?3,?4)",
                params![key(&intent.operation_id), intent.profile.as_ref(),
                    encoded, executor.as_uuid().as_bytes().as_slice()],
            )?;
        confirm(turn, tx, changed, intent, executor, None)?;
        Ok(Admission::Fresh)
    }
}

impl LifecycleStore {
    /// Record `execution` as the completion of its admitted operation,
    /// once; the same completion recorded again is accepted.
    ///
    /// # Errors
    ///
    /// The store's retained failure, an invalid execution, an operation not
    /// admitted to this executor or completed otherwise
    /// ([`LifecycleError::Conflict`]), or a database failure, which poisons
    /// the store.
    pub async fn complete(
        &mut self,
        execution: &TransitionExecution,
        deadline: impl Future<Output = ()>,
    ) -> Result<(), LifecycleError> {
        self.check_health()?;
        execution.validate().map_err(|_| LifecycleError::Invalid)?;
        self.persist(execution, (), deadline).await
    }
}

impl Mutation for TransitionExecution {
    type Context = ();
    type Output = ();

    fn apply(
        &self,
        (): (),
        turn: &Grant<'_>,
        tx: &Connection,
        encoded: &[u8],
    ) -> Result<(), LifecycleError> {
        let execution = self;
        match lookup(turn, tx, &execution.intent)? {
            TransitionStatus::Executed(previous) if previous == *execution => {
                return Ok(());
            }
            TransitionStatus::Interrupted { executor, .. } if executor == execution.executor => {}
            TransitionStatus::Unknown
            | TransitionStatus::Interrupted { .. }
            | TransitionStatus::Executed(_) => return Err(LifecycleError::Conflict),
        }
        let changed = tx.execute(
            "UPDATE lifecycle_operations SET execution=?1 WHERE operation=?2 AND execution IS NULL",
            params![encoded, key(&execution.intent.operation_id)],
        )?;
        confirm(
            turn,
            tx,
            changed,
            &execution.intent,
            execution.executor,
            Some(execution),
        )
    }
}

impl LifecycleStore {
    async fn persist<M: Mutation>(
        &mut self,
        record: &M,
        context: M::Context,
        deadline: impl Future<Output = ()>,
    ) -> Result<M::Output, LifecycleError>
    where
        LifecycleRecord: Carries<M>,
    {
        let scope = self.owner.scope::<LifecycleRecord>();
        let mut deadline = std::pin::pin!(deadline);
        let encoded = exact::encode_bounded_async(&scope, record, deadline.as_mut()).await??;
        // A stop at publication must roll back even a confirmed row. COMMIT
        // starts only after the driver has released the successful turn.
        let result = match self
            .connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)
        {
            Ok(tx) => {
                let change = scope
                    .run(deadline, |turn| record.apply(context, turn, &tx, &encoded))
                    .await
                    .unwrap_or_else(|stop| Err(stop.into()));
                finish(tx, change)
            }
            Err(error) => Err(error.into()),
        };
        // `finish` returns the original stop only after definite rollback.
        // A failed rollback carries both causes and still closes admission.
        if let Err(error) = &result
            && !matches!(error, LifecycleError::Stopped(_))
            && error.failure() == sesame_types::v1::TransitionFailure::PersistenceUnavailable
        {
            let _ = self.health.0.set(error.clone());
        }
        result
    }

    /// Check whether this writer can continue accepting operations.
    ///
    /// # Errors
    /// Returns the original retained failure; recovery requires reopening.
    pub fn check_health(&self) -> Result<(), LifecycleError> {
        self.health.check()
    }

    /// Observe writer health without borrowing its connection.
    #[must_use]
    pub fn health(&self) -> WriterHealth {
        self.health.clone()
    }
}

fn validate_intent(intent: &TransitionIntent) -> Result<(), LifecycleError> {
    intent.validate().map_err(|_| LifecycleError::Invalid)
}

const SELECT: &str = "SELECT operation,profile,intent,executor,execution FROM lifecycle_operations";

fn validate_retained(scope: &Grant<'_>, connection: &Connection) -> Result<(), LifecycleError> {
    let mut statement = connection.prepare(SELECT)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        validate_compensation(scope, connection, &Retained::read(scope, row)?.intent)?;
    }
    Ok(())
}

/// An operation's key: its sixteen bytes.
fn key(operation: &TransitionId) -> &[u8] {
    operation.as_uuid().as_bytes()
}

/// Lend the record a column holds to `consume`.
fn lent<T: exact::Decode, R>(
    scope: &Grant<'_>,
    bytes: &[u8],
    consume: impl FnOnce(&T) -> Result<R, LifecycleError>,
) -> Result<R, LifecycleError>
where
    LifecycleRecord: Carries<T>,
{
    if scope.admit(bytes).is_none() {
        return Err(LifecycleError::Corrupt("record exceeds its byte limit"));
    }
    scope.decode(bytes, consume)?
}

/// One row as it is lent: both records until the indexes and the entire
/// completion agree. Only a single profile allocation survives admission.
struct Lent<'a> {
    operation: &'a [u8],
    profile: &'a [u8],
    intent: &'a TransitionIntent,
    executor: DaemonId,
    execution: Option<&'a TransitionExecution>,
}

struct Retained {
    intent: TransitionIntent,
    executor: DaemonId,
    completion: Option<(ProfileAvailability, TransitionOutcome)>,
}

impl Retained {
    fn status(self) -> TransitionStatus {
        let Self {
            intent,
            executor,
            completion,
        } = self;
        match completion {
            None => TransitionStatus::Interrupted { intent, executor },
            Some((actual, outcome)) => TransitionStatus::Executed(TransitionExecution {
                intent,
                executor,
                actual,
                outcome,
            }),
        }
    }
}

impl Retained {
    fn read(scope: &Grant<'_>, row: &Row<'_>) -> Result<Self, LifecycleError> {
        let (
            ValueRef::Blob(operation),
            ValueRef::Text(profile),
            ValueRef::Blob(stored),
            ValueRef::Blob(executor),
        ) = (
            row.get_ref(0)?,
            row.get_ref(1)?,
            row.get_ref(2)?,
            row.get_ref(3)?,
        )
        else {
            return Err(LifecycleError::Corrupt("invalid admission column type"));
        };
        let executor = uuid::Uuid::from_slice(executor)
            .map(DaemonId::from_uuid)
            .map_err(|_| LifecycleError::Corrupt("invalid executor width"))?;
        let execution = match row.get_ref(4)? {
            ValueRef::Null => None,
            ValueRef::Blob(bytes) => Some(bytes),
            ValueRef::Integer(_) | ValueRef::Real(_) | ValueRef::Text(_) => {
                return Err(LifecycleError::Corrupt("invalid execution column type"));
            }
        };
        lent(scope, stored, |intent: &TransitionIntent| {
            let admission = Lent {
                operation,
                profile,
                intent,
                executor,
                execution: None,
            };
            match execution {
                None => Self::try_from(&admission),
                Some(bytes) => lent(scope, bytes, |execution: &TransitionExecution| {
                    Self::try_from(&Lent {
                        execution: Some(execution),
                        ..admission
                    })
                }),
            }
        })
    }
}

impl TryFrom<&Lent<'_>> for Retained {
    type Error = LifecycleError;

    fn try_from(row: &Lent<'_>) -> Result<Self, Self::Error> {
        Self::retain(row, TryClone::try_clone)
    }
}

impl Retained {
    fn retain(
        row: &Lent<'_>,
        acquire: impl FnOnce(
            &TransitionIntent,
        ) -> Result<TransitionIntent, std::collections::TryReserveError>,
    ) -> Result<Self, LifecycleError> {
        let intent = row.intent;
        intent
            .validate()
            .map_err(|_| LifecycleError::Corrupt("invalid intent"))?;
        if row.operation != key(&intent.operation_id)
            || row.profile != intent.profile.as_ref().as_bytes()
        {
            return Err(LifecycleError::Corrupt(
                "retained operation index changes intent",
            ));
        }
        if row.executor.as_uuid().is_nil() {
            return Err(LifecycleError::Corrupt("stored executor is nil"));
        }
        if let Some(execution) = row.execution {
            execution
                .validate()
                .map_err(|_| LifecycleError::Corrupt("invalid execution"))?;
            if execution.intent != *intent || execution.executor != row.executor {
                return Err(LifecycleError::Corrupt(
                    "stored execution changes admission",
                ));
            }
        }
        Ok(Self {
            intent: acquire(intent)?,
            executor: row.executor,
            completion: row.execution.map(|e| (e.actual, e.outcome)),
        })
    }
}

#[derive(Clone, Copy)]
enum Index<'a> {
    Operation(&'a TransitionId),
    Pending(&'a TrustProfileName),
}

fn find(
    scope: &Grant<'_>,
    connection: &Connection,
    index: Index<'_>,
) -> Result<Option<Retained>, LifecycleError> {
    let operation;
    let name;
    let (predicate, sought): (&str, &dyn rusqlite::ToSql) = match index {
        Index::Operation(id) => {
            operation = key(id);
            ("operation=?1", &operation)
        }
        Index::Pending(profile) => {
            name = profile.as_ref();
            ("profile=?1 AND execution IS NULL", &name)
        }
    };
    let mut statement = connection.prepare(&format!("{SELECT} WHERE {predicate}"))?;
    let mut rows = statement.query([sought])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let retained = Retained::read(scope, row)?;
    if rows.next()?.is_some() {
        return Err(LifecycleError::Corrupt("ambiguous lifecycle index"));
    }
    Ok(Some(retained))
}

fn lookup(
    scope: &Grant<'_>,
    connection: &Connection,
    intent: &TransitionIntent,
) -> Result<TransitionStatus, LifecycleError> {
    let Some(retained) = find(scope, connection, Index::Operation(&intent.operation_id))? else {
        return Ok(TransitionStatus::Unknown);
    };
    if retained.intent != *intent {
        return Err(LifecycleError::Conflict);
    }
    Ok(retained.status())
}

// A trigger can ignore or replace a write even when the statement succeeds.
// Verify the resulting admission before releasing the transaction to its caller.
fn confirm(
    scope: &Grant<'_>,
    connection: &Connection,
    changed: usize,
    intent: &TransitionIntent,
    executor: DaemonId,
    execution: Option<&TransitionExecution>,
) -> Result<(), LifecycleError> {
    if changed == 1
        && let Some(row) = find(scope, connection, Index::Operation(&intent.operation_id))?
        && row.intent == *intent
        && row.executor == executor
        && row.completion == execution.map(|e| (e.actual, e.outcome))
    {
        return Ok(());
    }
    Err(LifecycleError::WriteMismatch)
}

fn validate_compensation(
    scope: &Grant<'_>,
    connection: &Connection,
    intent: &TransitionIntent,
) -> Result<(), LifecycleError> {
    let Some(parent) = &intent.compensates else {
        return Ok(());
    };
    let Some(TransitionStatus::Executed(original)) =
        find(scope, connection, Index::Operation(parent))?.map(Retained::status)
    else {
        return Err(LifecycleError::Conflict);
    };
    intent
        .validate_compensation(&original)
        .map_err(|_| LifecycleError::Conflict)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_completion_survives_wire_release_after_refusal() {
        let id = TransitionId::generate();
        let intent = TransitionIntent {
            operation_id: id,
            target: sesame_types::v1::ProfileId::new(),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::new(),
            desired: ProfileAvailability::Active,
            compensates: None,
        };
        let executor = DaemonId::new();
        let execution = TransitionExecution {
            intent: intent.clone(),
            executor,
            actual: ProfileAvailability::Active,
            outcome: TransitionOutcome::Applied,
        };
        let mut row = Lent {
            operation: key(&id),
            profile: b"other",
            execution: Some(&execution),
            intent: &intent,
            executor,
        };
        assert!(matches!(
            Retained::retain(&row, |_| panic!("invalid index acquired")),
            Err(LifecycleError::Corrupt(_))
        ));
        row.profile = b"work";
        let refused = Retained::retain(&row, |_| {
            Err(String::new().try_reserve(usize::MAX).unwrap_err())
        });
        assert!(matches!(refused, Err(LifecycleError::Storage(_))));
        let retained = Retained::try_from(&row).unwrap();
        assert_ne!(retained.intent.profile.as_ptr(), intent.profile.as_ptr());
        drop((intent, execution));
        let TransitionStatus::Executed(execution) = retained.status() else {
            panic!("lost completion");
        };
        assert_eq!(execution.intent.profile.as_ref(), "work");
        assert_eq!(execution.intent.operation_id, id);
        assert_eq!(execution.executor, executor);
        assert_eq!(execution.outcome, TransitionOutcome::Applied);
    }

    /// A column holds exactly one record within its bound: one past the
    /// bound is refused as such before it is read, a second value after the
    /// first by its class, and neither is lent.
    #[test]
    fn a_column_is_one_record_within_its_bound() {
        use exact::DecodeError;
        let owner = Governance::start();
        let scope = owner.scope::<LifecycleRecord>();
        let intent = TransitionIntent {
            operation_id: TransitionId::generate(),
            target: sesame_types::v1::ProfileId::new(),
            profile: TrustProfileName::try_from("work").unwrap(),
            requested_by: DaemonId::new(),
            desired: ProfileAvailability::Active,
            compensates: None,
        };
        let record = exact::encode_bounded(&scope, &intent).unwrap();
        lent(&scope, &record, |stored: &TransitionIntent| {
            assert_eq!(*stored, intent);
            Ok(())
        })
        .unwrap();

        let refused = |bytes: &[u8]| {
            lent(&scope, bytes, |_: &TransitionIntent| -> Result<(), _> {
                panic!("lent a refused record")
            })
            .unwrap_err()
        };
        assert!(matches!(
            refused(&vec![0; scope.bytes() + 1]),
            LifecycleError::Corrupt("record exceeds its byte limit")
        ));
        for (bytes, class) in [
            ([&record[..], &[0x00]].concat(), DecodeError::Trailing),
            (record[..record.len() - 1].to_vec(), DecodeError::Malformed),
        ] {
            let error = refused(&bytes);
            assert!(matches!(error, LifecycleError::Encoding(_)));
            assert_eq!(
                sesame_types::v1::PrivateCause::decode_class(&error),
                Some(class)
            );
        }
        let short = scope.within_transport(record.len() - 1);
        assert!(matches!(
            exact::encode_bounded(&short, &intent).map_err(LifecycleError::from),
            Err(LifecycleError::Encoding(_))
        ));
    }

    /// A database that states another schema, or holds tables and states
    /// none (schema 1), is refused as that schema and left byte for byte.
    #[test]
    fn another_schema_is_refused_and_left_as_it_is() {
        let owner = Arc::new(Governance::start());
        for (statement, version) in [
            (
                "CREATE TABLE lifecycle_operations(operation BLOB, intent BLOB);",
                0,
            ),
            ("PRAGMA user_version=1;", 1),
            ("PRAGMA user_version=3;", 3),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("transitions.db");
            Connection::open(&path)
                .unwrap()
                .execute_batch(statement)
                .unwrap();
            let before = std::fs::read(&path).unwrap();
            assert_ne!(before, b"");
            assert!(matches!(
                LifecycleStore::new(&owner, Connection::open(&path).unwrap()),
                Err(LifecycleError::Schema(found)) if found == version
            ));
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }
}
