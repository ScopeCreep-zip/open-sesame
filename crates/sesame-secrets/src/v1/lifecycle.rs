//! Durable execution records, independent of unlocked vault-key lifetime.
//!
//! Admission and completion each commit once. Native authorization lives outside
//! `SQLite`: an admission without completion is interrupted, never replayed as an
//! authorization grant. The caller owns filesystem custody and the connection.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sesame_types::v1::{
    DaemonId, TransitionExecution, TransitionIntent, TransitionStatus, TrustProfileName,
};

mod error;
mod transaction;
pub use error::LifecycleError;
use transaction::{Change, finish};

const MAX_RECORD_BYTES: usize = 4096;

pub enum Admission {
    Fresh,
    Retained(TransitionStatus),
}

/// An exclusive connection owns native admission. A failed write poisons the
/// instance so uncertainty cannot be bypassed by another request in this process.
pub struct LifecycleStore {
    connection: Connection,
    failure: Option<LifecycleError>,
}

impl LifecycleStore {
    /// Take exclusive custody of `connection`, create the schema if it is
    /// absent, and validate every retained record.
    ///
    /// # Errors
    ///
    /// A database failure, an integrity failure, or a retained record that
    /// is malformed, over its bound, or inconsistent with its index.
    pub fn new(mut connection: Connection) -> Result<Self, LifecycleError> {
        connection.execute_batch(
            "PRAGMA synchronous=EXTRA;
             PRAGMA journal_mode=DELETE;
             PRAGMA locking_mode=EXCLUSIVE;
              PRAGMA foreign_keys=ON;",
        )?;
        let schema = connection.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let initialization = schema
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS lifecycle_operations (
               operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation)=16),
               profile TEXT NOT NULL,
               intent BLOB NOT NULL CHECK(length(intent)<=4096),
               executor BLOB NOT NULL CHECK(length(executor)=16),
               execution BLOB CHECK(length(execution)<=4096)
             ) STRICT;
             CREATE UNIQUE INDEX IF NOT EXISTS lifecycle_pending_profile
                ON lifecycle_operations(profile) WHERE execution IS NULL;",
            )
            .map(|()| Change::Write(()))
            .map_err(LifecycleError::from);
        finish(schema, initialization)?;
        let integrity: String = connection.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if integrity != "ok" {
            return Err(LifecycleError::Invalid(
                "operation database integrity failure".into(),
            ));
        }
        validate_retained(&connection)?;
        Ok(Self {
            connection,
            failure: None,
        })
    }

    /// The retained status of `intent`'s operation.
    ///
    /// # Errors
    ///
    /// The store's retained failure, an invalid intent, a retained record
    /// that conflicts with `intent`, or a database failure.
    pub fn lookup(&self, intent: &TransitionIntent) -> Result<TransitionStatus, LifecycleError> {
        self.check_health()?;
        validate_intent(intent)?;
        lookup(&self.connection, intent)
    }

    /// The admission of `profile` that has no completion, with the executor
    /// it was admitted to. There is at most one: it refuses every other
    /// admission of the profile until it is completed.
    ///
    /// # Errors
    ///
    /// The store's retained failure, a retained record that is malformed
    /// or over its bound, or a database failure.
    pub fn pending(
        &self,
        profile: &TrustProfileName,
    ) -> Result<Option<(TransitionIntent, DaemonId)>, LifecycleError> {
        self.check_health()?;
        let stored: Option<Vec<u8>> = self
            .connection
            .query_row(
                "SELECT intent FROM lifecycle_operations WHERE profile=?1 AND execution IS NULL",
                [profile.as_ref()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(stored) = stored else {
            return Ok(None);
        };
        if stored.len() > MAX_RECORD_BYTES {
            return Err(LifecycleError::Invalid(
                "stored lifecycle record exceeds bound".into(),
            ));
        }
        let intent: TransitionIntent = serde_json::from_slice(&stored)?;
        match lookup(&self.connection, &intent)? {
            TransitionStatus::Interrupted { intent, executor } => Ok(Some((intent, executor))),
            _ => Err(LifecycleError::Invalid(
                "pending operation index changes its record".into(),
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
    pub fn admit(
        &mut self,
        intent: &TransitionIntent,
        executor: DaemonId,
    ) -> Result<Admission, LifecycleError> {
        self.check_health()?;
        validate_intent(intent)?;
        if executor.as_uuid().is_nil() {
            return Err(LifecycleError::Invalid("executor identity is nil".into()));
        }
        let encoded = encode(intent)?;
        let result = self.persist_admission(intent, executor, &encoded);
        if let Err(error) = &result
            && error.requires_recovery()
        {
            self.failure = Some(error.clone());
        }
        result
    }

    fn persist_admission(
        &mut self,
        intent: &TransitionIntent,
        executor: DaemonId,
        encoded: &[u8],
    ) -> Result<Admission, LifecycleError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let result = (|| {
            let retained = lookup(&tx, intent)?;
            if retained != TransitionStatus::Unknown {
                return Ok(Change::Read(Admission::Retained(retained)));
            }
            let blocked: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM lifecycle_operations WHERE profile=?1 AND execution IS NULL)",
                [intent.profile.as_ref()], |row| row.get(0),
            )?;
            if blocked {
                return Err(LifecycleError::Conflict);
            }
            if let Some(parent) = intent.compensates {
                validate_compensation(&tx, intent, parent.as_bytes())?;
            }
            tx.execute(
                "INSERT INTO lifecycle_operations(operation,profile,intent,executor) VALUES(?1,?2,?3,?4)",
                params![intent.operation_id.as_bytes().as_slice(), intent.profile.as_ref(),
                    encoded, executor.as_uuid().as_bytes().as_slice()],
            )?;
            Ok(Change::Write(Admission::Fresh))
        })();
        finish(tx, result)
    }

    /// Record `execution` as the completion of its admitted operation,
    /// once; the same completion recorded again is accepted.
    ///
    /// # Errors
    ///
    /// The store's retained failure, an invalid execution, an operation not
    /// admitted to this executor or completed otherwise
    /// ([`LifecycleError::Conflict`]), or a database failure, which poisons
    /// the store.
    pub fn complete(&mut self, execution: &TransitionExecution) -> Result<(), LifecycleError> {
        self.check_health()?;
        execution
            .validate()
            .map_err(|e| LifecycleError::Invalid(e.to_string()))?;
        let encoded = encode(execution)?;
        let result = self.persist_completion(execution, &encoded);
        if let Err(error) = &result
            && error.requires_recovery()
        {
            self.failure = Some(error.clone());
        }
        result
    }

    fn persist_completion(
        &mut self,
        execution: &TransitionExecution,
        encoded: &[u8],
    ) -> Result<(), LifecycleError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let result = (|| {
            match lookup(&tx, &execution.intent)? {
                TransitionStatus::Executed(previous) if previous == *execution => {
                    return Ok(Change::Read(()));
                }
                TransitionStatus::Interrupted { executor, .. }
                    if executor == execution.executor => {}
                _ => return Err(LifecycleError::Conflict),
            }
            let changed = tx.execute(
                "UPDATE lifecycle_operations SET execution=?1 WHERE operation=?2 AND execution IS NULL",
                params![encoded, execution.intent.operation_id.as_bytes().as_slice()],
            )?;
            if changed != 1 {
                return Err(LifecycleError::Conflict);
            }
            Ok(Change::Write(()))
        })();
        finish(tx, result)
    }

    /// Check whether this writer can continue accepting operations.
    ///
    /// # Errors
    /// Returns the original retained failure; recovery requires reopening.
    pub fn check_health(&self) -> Result<(), LifecycleError> {
        self.failure.clone().map_or(Ok(()), Err)
    }
}

fn validate_intent(intent: &TransitionIntent) -> Result<(), LifecycleError> {
    intent
        .validate()
        .map_err(|e| LifecycleError::Invalid(e.to_string()))
}

fn validate_retained(connection: &Connection) -> Result<(), LifecycleError> {
    let mut statement =
        connection.prepare("SELECT operation,profile,intent FROM lifecycle_operations")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let operation: Vec<u8> = row.get(0)?;
        let profile: String = row.get(1)?;
        let encoded: Vec<u8> = row.get(2)?;
        if encoded.len() > MAX_RECORD_BYTES {
            return Err(LifecycleError::Invalid(
                "retained intent exceeds bound".into(),
            ));
        }
        let intent: TransitionIntent = serde_json::from_slice(&encoded)?;
        validate_intent(&intent)?;
        if operation != intent.operation_id.as_bytes().as_slice()
            || profile != intent.profile.as_ref()
        {
            return Err(LifecycleError::Invalid(
                "retained operation index changes intent".into(),
            ));
        }
        // Structural SQLite integrity does not validate the semantic evidence.
        // Reuse exact lookup so startup and live requests enforce one contract.
        if matches!(lookup(connection, &intent)?, TransitionStatus::Unknown) {
            return Err(LifecycleError::Invalid(
                "retained operation disappeared".into(),
            ));
        }
        if let Some(parent) = intent.compensates {
            validate_compensation(connection, &intent, parent.as_bytes())?;
        }
    }
    Ok(())
}

fn encode(value: &impl serde::Serialize) -> Result<Vec<u8>, LifecycleError> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(LifecycleError::Invalid(
            "lifecycle record exceeds bound".into(),
        ));
    }
    Ok(bytes)
}

struct RetainedOperation {
    intent: Vec<u8>,
    executor: Vec<u8>,
    execution: Option<Vec<u8>>,
}

fn lookup(
    connection: &Connection,
    intent: &TransitionIntent,
) -> Result<TransitionStatus, LifecycleError> {
    let row: Option<RetainedOperation> = connection
        .query_row(
            "SELECT intent,executor,execution FROM lifecycle_operations WHERE operation=?1",
            [intent.operation_id.as_bytes().as_slice()],
            |row| {
                Ok(RetainedOperation {
                    intent: row.get(0)?,
                    executor: row.get(1)?,
                    execution: row.get(2)?,
                })
            },
        )
        .optional()?;
    let Some(RetainedOperation {
        intent: stored,
        executor,
        execution,
    }) = row
    else {
        return Ok(TransitionStatus::Unknown);
    };
    if stored.len() > MAX_RECORD_BYTES
        || execution
            .as_ref()
            .is_some_and(|e| e.len() > MAX_RECORD_BYTES)
    {
        return Err(LifecycleError::Invalid(
            "stored lifecycle record exceeds bound".into(),
        ));
    }
    let retained: TransitionIntent = serde_json::from_slice(&stored)?;
    validate_intent(&retained)?;
    if retained != *intent {
        return Err(LifecycleError::Conflict);
    }
    let executor = uuid::Uuid::from_slice(&executor)
        .map(DaemonId::from_uuid)
        .map_err(|e| LifecycleError::Invalid(e.to_string()))?;
    if executor.as_uuid().is_nil() {
        return Err(LifecycleError::Invalid("stored executor is nil".into()));
    }
    match execution {
        None => Ok(TransitionStatus::Interrupted {
            intent: retained,
            executor,
        }),
        Some(bytes) => {
            let execution: TransitionExecution = serde_json::from_slice(&bytes)?;
            execution
                .validate()
                .map_err(|e| LifecycleError::Invalid(e.to_string()))?;
            if execution.intent != retained || execution.executor != executor {
                return Err(LifecycleError::Invalid(
                    "stored execution changes admission".into(),
                ));
            }
            Ok(TransitionStatus::Executed(execution))
        }
    }
}

fn validate_compensation(
    connection: &Connection,
    intent: &TransitionIntent,
    parent: &[u8],
) -> Result<(), LifecycleError> {
    let encoded: Option<Vec<u8>> = connection
        .query_row(
            "SELECT execution FROM lifecycle_operations WHERE operation=?1 AND execution IS NOT NULL",
            [parent],
            |row| row.get(0),
        )
        .optional()?;
    let encoded = encoded.ok_or(LifecycleError::Conflict)?;
    if encoded.len() > MAX_RECORD_BYTES {
        return Err(LifecycleError::Conflict);
    }
    let original: TransitionExecution = serde_json::from_slice(&encoded)?;
    if original.intent.operation_id.as_bytes().as_slice() != parent {
        return Err(LifecycleError::Invalid(
            "compensation parent changes operation identity".into(),
        ));
    }
    match lookup(connection, &original.intent)? {
        TransitionStatus::Executed(retained) if retained == original => intent
            .validate_compensation(&original)
            .map_err(|_| LifecycleError::Conflict),
        _ => Err(LifecycleError::Conflict),
    }
}
