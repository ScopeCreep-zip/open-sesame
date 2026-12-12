//! `SQLCipher`-backed encrypted secret storage.
//!
//! Double encryption with cryptographic key separation:
//! - `SQLCipher` page-level AES-256-CBC using the vault key (PRAGMA key)
//! - Per-entry AES-256-GCM using an entry key derived from the vault key
//!   under the vault's `hkdf` (`KeyContext::SqlCipherEntry`), separated from
//!   the page encryption key by its derivation context
//! - A fresh random 12-byte nonce per encryption, prepended to the
//!   ciphertext (`sesame_crypto::v1::EncryptionKey::seal_wire`)
//!
//! This provides defense-in-depth: even if `SQLCipher`'s page encryption
//! is somehow bypassed, individual values remain encrypted with a distinct
//! derived key and unique random nonces. Both keys derive from the one vault
//! key: compromise of the vault key breaks both layers.
//!
//! Every statement runs on the blocking pool, one at a time per vault
//! ([`worker`]). A statement whose caller stopped waiting still runs to its
//! end and is joined before the next one, before shutdown, and before the
//! store is dropped.

use failure::native_error;
use rusqlite::{Connection, OpenFlags};
use sesame_crypto::v1::{EncryptionKey, KeyContext, SecureBytes};
use sesame_types::v1::{Error, HkdfAlgorithm, Result};
use std::fmt::{Debug, Formatter, Result as FormatResult};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Mutex as AsyncMutex;
use worker::Worker;
use zeroize::Zeroizing;

mod configuration;
mod crud;
mod failure;
#[cfg(test)]
mod ownership_tests;
#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod tests;
mod worker;

/// Initialize `SQLite` and `SQLCipher` once, before the first connection.
///
/// `sqlite3_initialize` marks `SQLite` initialized and leaves its init mutex
/// before it runs `SQLITE_EXTRA_INIT` (`sqlcipher_extra_init`) outside
/// that mutex (`sqlite3Initialize`, `SQLite`'s `main.c`). A thread opening its
/// first connection in that window takes the initialized fast path, and
/// its `PRAGMA key` reaches `sqlcipherCodecAttach` while `sqlcipher_init`
/// is 0: the key is refused (`SQLITE_ERROR`) before `SQLCipher` has set up
/// its logging, so nothing is logged. rusqlite opens connections without
/// serializing initialization. Every opener waits here until the first
/// call has finished `SQLCipher`'s initialization, as `SQLCipher`'s own
/// threading test (`test/sqlcipher-threads.test`) initializes before its
/// threads start.
///
/// The first call opens and closes an in-memory connection: opening runs
/// `sqlite3_initialize`, `sqlcipher_extra_init` included, on that thread
/// before it returns, while every other opener blocks on the `OnceLock`.
/// The stores of this module are the process's only `SQLCipher` connections.
fn initialize() -> Result<()> {
    static INITIALIZED: OnceLock<std::result::Result<(), String>> = OnceLock::new();
    INITIALIZED
        .get_or_init(|| {
            Connection::open_in_memory()
                .map(drop)
                .map_err(|e| e.to_string())
        })
        .clone()
        .map_err(|e| Error::Secrets(format!("SQLite/SQLCipher initialization failed: {e}")))
}

/// Encrypted secret storage backed by `SQLCipher`.
///
/// Dropping the store waits for a statement still running, then closes the
/// connection; `SQLCipher`'s codec teardown (`sqlcipher_codec_ctx_free`) then
/// overwrites its copies of the page key, HMAC key, and passphrase, held in
/// its mlock'd private heap.
pub struct SqlCipherStore {
    /// Declared first: it drops, and so joins a running statement, before
    /// the connection and the entry key.
    worker: AsyncMutex<Worker>,
    /// The connection, used only by the worker's statements.
    conn: Arc<Mutex<Connection>>,
    /// Per-entry AES-256-GCM key (zeroized on drop), derived from the vault
    /// key under a context of its own.
    entry_key: Arc<EncryptionKey>,
    /// DB file path (for diagnostics).
    db_path: PathBuf,
}

impl SqlCipherStore {
    /// Open (or create) an encrypted `SQLCipher` database, creating its
    /// schema when absent.
    ///
    /// The `vault_key` is the profile's 32-byte vault key, used as the
    /// `SQLCipher` page encryption key (via `PRAGMA key`). The per-entry
    /// AES-256-GCM key is derived from it under the vault's `hkdf` with
    /// domain separation.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault key is not 32 bytes, `SQLite` cannot be
    /// initialized, the database cannot be opened (a symbolic link at
    /// `db_path` is not followed), the key is rejected, the cipher
    /// configuration is not in effect, or schema migration fails.
    pub fn open(db_path: &Path, vault_key: &SecureBytes, hkdf: HkdfAlgorithm) -> Result<Self> {
        Self::open_mode(db_path, vault_key, hkdf, true)
    }

    /// Open an existing vault: no database is created and no schema is
    /// written. The store is writable once opened.
    ///
    /// # Errors
    ///
    /// The [`open`](Self::open) errors, and an error for a missing
    /// database or one without the vault schema.
    pub fn open_existing(
        db_path: &Path,
        vault_key: &SecureBytes,
        hkdf: HkdfAlgorithm,
    ) -> Result<Self> {
        Self::open_mode(db_path, vault_key, hkdf, false)
    }

    fn open_mode(
        db_path: &Path,
        vault_key: &SecureBytes,
        hkdf: HkdfAlgorithm,
        create: bool,
    ) -> Result<Self> {
        if vault_key.len() != 32 {
            return Err(Error::Crypto(format!(
                "vault key must be 32 bytes, got {}",
                vault_key.len()
            )));
        }

        initialize()?;
        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        if create {
            flags |= OpenFlags::SQLITE_OPEN_CREATE;
        }
        let conn = Connection::open_with_flags(db_path, flags)
            .map_err(|source| native_error("failed to open database", source))?;

        configure_key(&conn, vault_key)?;
        configuration::secure(&conn)?;

        if create {
            conn.execute_batch("PRAGMA journal_mode = WAL;")
                .map_err(|source| native_error("vault journal configuration failed", source))?;
            // Schema migration (idempotent).
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS secrets (
                    key TEXT PRIMARY KEY,
                    value BLOB NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );",
            )
            .map_err(|source| native_error("schema migration failed", source))?;
        }

        // Preparing a statement over the vault's columns reads the schema:
        // it fails under a wrong key and on a database without the table.
        conn.prepare("SELECT key, value, created_at, updated_at FROM secrets LIMIT 0")
            .map_err(|source| native_error("database key/schema verification failed", source))?;

        // The per-entry key: same vault_key input, different context.
        let entry_key = sesame_crypto::v1::derive_encryption_key(
            hkdf,
            &KeyContext::SqlCipherEntry,
            vault_key.as_bytes(),
        );

        tracing::info!(path = %db_path.display(), "SQLCipher store opened");

        Ok(Self {
            worker: AsyncMutex::new(Worker::default()),
            conn: Arc::new(Mutex::new(conn)),
            entry_key: Arc::new(entry_key),
            db_path: db_path.to_owned(),
        })
    }

    /// Close the store to further statements and join the one running.
    ///
    /// # Errors
    ///
    /// The failure the store retains (a statement that failed with no caller
    /// left to receive it, or a failure that closed the vault), and a
    /// statement that panicked.
    pub async fn shutdown(&self) -> Result<()> {
        self.worker.lock().await.shutdown().await
    }

    /// Run `work` on the blocking pool as this vault's next statement. A
    /// caller waits its turn; one statement runs at a time.
    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(Native) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let mut worker = self.worker.lock().await;
        let native = Native {
            conn: Arc::clone(&self.conn),
            entry_key: Arc::clone(&self.entry_key),
        };
        worker.run(move || work(native)).await
    }
}

/// What a statement on the blocking pool holds of its store.
struct Native {
    conn: Arc<Mutex<Connection>>,
    entry_key: Arc<EncryptionKey>,
}

impl Debug for SqlCipherStore {
    fn fmt(&self, f: &mut Formatter<'_>) -> FormatResult {
        // The connection and keys are not shown.
        f.debug_struct("SqlCipherStore")
            .field("db_path", &self.db_path)
            .finish_non_exhaustive()
    }
}

/// Key `conn` with `vault_key` in raw hex mode and set the cipher
/// parameters, which precede any access to the schema.
fn configure_key(conn: &Connection, vault_key: &SecureBytes) -> Result<()> {
    // The statement is built in one zeroizing buffer: formatting the key
    // through `hex` or `format!` leaves key-bearing allocations that are
    // freed without being wiped.
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut pragma = Zeroizing::new(String::with_capacity(96));
    pragma.push_str("PRAGMA key = \"x'");
    for byte in vault_key.as_bytes() {
        pragma.push(char::from(HEX[usize::from(byte >> 4)]));
        pragma.push(char::from(HEX[usize::from(byte & 15)]));
    }
    pragma.push_str("'\";");
    conn.execute_batch(&pragma)
        .map_err(|source| native_error("PRAGMA key failed", source))?;
    drop(pragma);
    conn.execute_batch(
        "PRAGMA cipher_page_size = 4096;
         PRAGMA cipher_hmac_algorithm = HMAC_SHA256;
         PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA256;
         PRAGMA kdf_iter = 256000;",
    )
    .map_err(|source| native_error("SQLCipher PRAGMA configuration failed", source))
}
