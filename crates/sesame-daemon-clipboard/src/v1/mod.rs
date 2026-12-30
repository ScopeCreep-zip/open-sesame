//! The clipboard history daemon.
//!
//! Captures each text selection of the Wayland clipboard
//! (`sesame_platform_linux_bus::v1::clipboard`, the data-control protocols)
//! into the history of the default profile as the hub states it
//! (`HubRequest::Status` at startup, then each `DefaultProfileChanged` it
//! publishes, subscribed to before the status is asked so that no change
//! between the two is missed), and serves `ClipboardRequest` on the bus:
//! listings, single-entry content, and clearing. Entries are filed under
//! the installation-scoped profile identity (`ProfileId::of_profile`), so
//! nothing is recorded before `sesame init` writes the installation
//! identity.
//!
//! Both statements are the hub's and no other end's: the hub serves the
//! status itself, and carries `DefaultProfileChanged` from no end
//! (`sesame_bus::v1::serve::publisher`).
//!
//! A selection its source marks secret (the password manager hint) is
//! held in memory only, for the profile's `clipboard.sensitive_ttl_s`, and
//! then expires (`ClipboardEntryExpired`); it is never written to disk.
//! Every other selection is written to the `SQLite` history, skipped when
//! it repeats the newest entry, and pruned to `clipboard.max_history`.
//!
//! Sandbox (`sesame_daemon::v1::sandbox`): the bus client, the
//! configuration (read), the systemd notification, Wayland and the
//! selection pipe, the cache directory, and `SQLite` (the history
//! database). No network access beyond the session with the hub.

use anyhow::Context;
use clap::Parser;
use dcbor::TryClone;
use rusqlite::Connection;
use sesame_bus::v1::dialler::{Dialler, Events};
use sesame_config::v1::{ClipboardConfig, Config};
use sesame_daemon::v1::{DaemonIdentity, EventLoop, Refusal, Shutdown, Wake};
use sesame_types::v1::exact::identifier::Text;
use sesame_types::v1::{
    ClipboardContent, ClipboardEntry, ClipboardEntryId, ClipboardRequest, Daemon, Event,
    GuardedText, HubRequest, ProfileId, ProtectedAllocError, REPLY_TIMEOUT, Reply, SecurityLevel,
    SensitiveBytes, SensitivityClass, TrustProfileName, own_text,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sesame_types::v1::BusCapability;

const IDENTITY: DaemonIdentity = DaemonIdentity {
    daemon: Daemon::Clipboard,
    version: env!("CARGO_PKG_VERSION"),
    capabilities: &[BusCapability::Clipboard, BusCapability::History],
};

/// How many characters of an entry its preview shows.
const PREVIEW_CHARS: usize = 80;
/// The preview of an entry held as a secret: none of its content.
const SECRET_PREVIEW: &str = "[secret]";
/// The name of the event the hub announces a changed default profile by
/// (`Event::name`): the topic subscribed to.
const DEFAULT_PROFILE_CHANGED: &str = "DefaultProfileChanged";

#[derive(Parser, Debug)]
#[command(name = IDENTITY.daemon.name(), about = "Clipboard history daemon")]
struct Cli {
    #[command(flatten)]
    logging: sesame_logging::v1::DaemonArguments,
}

/// Open the history database at `db_path` (in the cache directory
/// `sesame_daemon::v1::startup` creates) and create its schema.
fn init_db(db_path: &std::path::Path) -> anyhow::Result<Connection> {
    let conn = Connection::open(db_path)
        .with_context(|| format!("failed to open clipboard database {}", db_path.display()))?;
    init_schema(&conn)?;
    Ok(conn)
}

/// The history schema. `profile_id` is the installation-scoped
/// `ProfileId` of the entry's profile.
fn init_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS clipboard_entries (
            entry_id TEXT PRIMARY KEY,
            profile_id TEXT NOT NULL,
            content TEXT NOT NULL,
            content_type TEXT NOT NULL DEFAULT 'text/plain',
            sensitivity TEXT NOT NULL DEFAULT 'public',
            preview TEXT NOT NULL,
            timestamp_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_clipboard_profile
            ON clipboard_entries(profile_id, timestamp_ms DESC);",
    )
    .context("failed to initialize clipboard schema")
}

/// Every sensitivity class and its stored label.
const SENSITIVITY_LABELS: [(SensitivityClass, &str); 4] = [
    (SensitivityClass::Public, "public"),
    (SensitivityClass::Confidential, "confidential"),
    (SensitivityClass::Secret, "secret"),
    (SensitivityClass::TopSecret, "topsecret"),
];

/// Parse a stored sensitivity label. An unknown label is `None`: it must
/// not be downgraded to `Public`.
fn parse_sensitivity(label: &str) -> Option<SensitivityClass> {
    SENSITIVITY_LABELS
        .iter()
        .find(|(_, stored)| *stored == label)
        .map(|(class, _)| *class)
}

/// The stored label of `class`.
fn sensitivity_label(class: SensitivityClass) -> Option<&'static str> {
    SENSITIVITY_LABELS
        .iter()
        .find(|(known, _)| *known == class)
        .map(|(_, label)| *label)
}

/// Decode a column holding a UUID string. A malformed value is a
/// conversion error, not a freshly minted id.
fn uuid_column(row: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<uuid::Uuid> {
    let text: String = row.get(idx)?;
    uuid::Uuid::parse_str(&text).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Text, Box::new(e))
    })
}

/// Decode one row of `SELECT entry_id, profile_id, content_type,
/// sensitivity, preview, timestamp_ms`.
fn entry_from_row(row: &rusqlite::Row<'_>) -> Result<ClipboardEntry, RecordError> {
    let label: String = row.get(3)?;
    let sensitivity = parse_sensitivity(&label).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            "unknown sensitivity label".into(),
        )
    })?;
    let timestamp: i64 = row.get(5)?;
    let timestamp_ms = u64::try_from(timestamp)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(5, timestamp))?;
    Ok(ClipboardEntry {
        entry_id: ClipboardEntryId::from_uuid(uuid_column(row, 0)?),
        profile_id: ProfileId::from_uuid(uuid_column(row, 1)?),
        content_type: owned(text_column(row, 2)?)?,
        sensitivity,
        preview: guarded_column(row, 4)?,
        timestamp_ms,
    })
}

/// The preview of `text`: its first [`PREVIEW_CHARS`] characters, with
/// line breaks and other control characters shown as spaces.
fn preview(text: &str) -> Result<GuardedText, RecordError> {
    GuardedText::preview(text, PREVIEW_CHARS, "", |c| {
        if c.is_control() { ' ' } else { c }
    })
    .map_err(RecordError::Capacity)
}

fn text_column<'row>(row: &'row rusqlite::Row<'_>, index: usize) -> rusqlite::Result<&'row str> {
    row.get_ref(index)?.as_str().map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

fn guarded_column(row: &rusqlite::Row<'_>, index: usize) -> Result<GuardedText, RecordError> {
    guarded(text_column(row, index)?)
}

/// `text` in guarded storage of its own.
fn guarded(text: &str) -> Result<GuardedText, RecordError> {
    GuardedText::try_from(text).map_err(RecordError::Capacity)
}

/// Public `text` in storage of its own.
fn owned(text: &str) -> Result<Text, RecordError> {
    own_text(text)
        .map(Text::from)
        .map_err(RecordError::Capacity)
}

/// Milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// An entry held in memory as a secret until `expires`.
struct Held {
    entry_id: ClipboardEntryId,
    profile_id: ProfileId,
    content_type: Text,
    timestamp_ms: u64,
    content: SensitiveBytes,
    expires: Instant,
}

impl Held {
    /// The entry as a listing shows it: what it is, and none of its content.
    fn entry(&self) -> Result<ClipboardEntry, RecordError> {
        Ok(ClipboardEntry {
            entry_id: self.entry_id,
            content_type: self
                .content_type
                .try_clone()
                .map_err(RecordError::Capacity)?,
            sensitivity: SensitivityClass::Secret,
            profile_id: self.profile_id,
            preview: guarded(SECRET_PREVIEW)?,
            timestamp_ms: self.timestamp_ms,
        })
    }
}

/// Why a selection was not recorded.
enum RecordError {
    /// The history database's error.
    Database(rusqlite::Error),
    /// The secret was not taken into protected memory: the allocation's
    /// error, the locked-memory limit's refusal among them.
    Memory(ProtectedAllocError),
    HeldText(std::str::Utf8Error),
    Deadline,
    Capacity(std::collections::TryReserveError),
}

impl std::fmt::Debug for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for RecordError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            Self::Memory(error) => Some(error),
            Self::HeldText(error) => Some(error),
            Self::Capacity(error) => Some(error),
            Self::Deadline => None,
        }
    }
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Database(_) => f.write_str("clipboard database unavailable"),
            Self::Memory(_) => f.write_str("protected clipboard storage unavailable"),
            Self::HeldText(_) => f.write_str("invalid protected clipboard text"),
            Self::Capacity(_) => f.write_str("clipboard history allocation refused"),
            Self::Deadline => f.write_str("clipboard expiry out of range"),
        }
    }
}

impl From<rusqlite::Error> for RecordError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error)
    }
}

/// One selection to record.
struct Selection<'a> {
    content_type: &'a str,
    text: &'a str,
    /// Whether the source marked it a secret.
    secret_hint: bool,
}

/// The clipboard history: the database of persisted entries and the
/// secrets held in memory.
struct History {
    db: Connection,
    held: Vec<Held>,
}

impl History {
    fn new(db: Connection) -> Self {
        Self {
            db,
            held: Vec::new(),
        }
    }

    /// Record `selection` in `profile`'s history under its `config`, at
    /// `timestamp_ms` (`captured_at` for expiry): the new entry, or `None` when
    /// nothing is kept (it repeats the newest entry, `max_history` is 0,
    /// or a secret's `sensitive_ttl_s` is 0).
    ///
    /// # Errors
    ///
    /// [`RecordError`]: the database's error, or a secret protected memory
    /// has no room for, which is then held nowhere.
    fn record(
        &mut self,
        profile: ProfileId,
        config: &ClipboardConfig,
        selection: &Selection<'_>,
        timestamp_ms: u64,
        captured_at: Instant,
        now: Instant,
    ) -> Result<Option<ClipboardEntry>, RecordError> {
        if config.detect_sensitive && selection.secret_hint {
            let expires = captured_at
                .checked_add(Duration::from_secs(config.sensitive_ttl_s))
                .ok_or(RecordError::Deadline)?;
            if expires <= now {
                return Ok(None);
            }
            self.held.try_reserve(1).map_err(RecordError::Capacity)?;
            let held = Held {
                entry_id: ClipboardEntryId::new(),
                profile_id: profile,
                content_type: owned(selection.content_type)?,
                timestamp_ms,
                content: SensitiveBytes::try_from_slice(selection.text.as_bytes())
                    .map_err(RecordError::Memory)?,
                expires,
            };
            let entry = held.entry()?;
            self.held.push(held);
            return Ok(Some(entry));
        }
        if config.max_history == 0 || self.repeats_newest(profile, selection)? {
            return Ok(None);
        }
        let entry = ClipboardEntry {
            entry_id: ClipboardEntryId::new(),
            content_type: owned(selection.content_type)?,
            sensitivity: SensitivityClass::Public,
            profile_id: profile,
            preview: preview(selection.text)?,
            timestamp_ms,
        };
        let label = sensitivity_label(entry.sensitivity).ok_or_else(|| {
            rusqlite::Error::ToSqlConversionFailure(
                format!("no stored label for {:?}", entry.sensitivity).into(),
            )
        })?;
        let timestamp = i64::try_from(timestamp_ms)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))?;
        let keep = i64::try_from(config.max_history).unwrap_or(i64::MAX);
        let profile_text = profile.as_uuid().to_string();
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO clipboard_entries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                entry.entry_id.as_uuid().to_string(),
                profile_text,
                selection.text,
                selection.content_type,
                label,
                entry.preview.as_ref(),
                timestamp
            ],
        )?;
        tx.execute(
            "DELETE FROM clipboard_entries WHERE profile_id = ?1 AND entry_id NOT IN (
                SELECT entry_id FROM clipboard_entries WHERE profile_id = ?1
                ORDER BY timestamp_ms DESC, entry_id DESC LIMIT ?2)",
            rusqlite::params![profile_text, keep],
        )?;
        tx.commit()?;
        Ok(Some(entry))
    }

    /// Whether `selection` is `profile`'s newest persisted entry.
    fn repeats_newest(
        &self,
        profile: ProfileId,
        selection: &Selection<'_>,
    ) -> rusqlite::Result<bool> {
        match self.db.query_row(
            "SELECT content, content_type FROM clipboard_entries WHERE profile_id = ?1
             ORDER BY timestamp_ms DESC, entry_id DESC LIMIT 1",
            rusqlite::params![profile.as_uuid().to_string()],
            |row| {
                Ok(text_column(row, 0)? == selection.text
                    && text_column(row, 1)? == selection.content_type)
            },
        ) {
            Ok(repeated) => Ok(repeated),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
            Err(e) => Err(e),
        }
    }

    // A bus request can win the select against an already due expiry.
    // Keep the expired entry for the timer's single notification, never for a reader.
    fn live(&self, now: Instant) -> impl Iterator<Item = &Held> {
        self.held.iter().filter(move |held| held.expires > now)
    }

    /// `profile`'s `limit` newest entries, held and persisted, newest first.
    fn history(&self, profile: ProfileId, limit: u32) -> Result<Vec<ClipboardEntry>, RecordError> {
        self.history_at(profile, limit, Instant::now())
    }

    fn history_at(
        &self,
        profile: ProfileId,
        limit: u32,
        now: Instant,
    ) -> Result<Vec<ClipboardEntry>, RecordError> {
        let mut entries: Vec<ClipboardEntry> = self
            .db
            .prepare(
                "SELECT entry_id, profile_id, content_type, sensitivity, preview, timestamp_ms
                 FROM clipboard_entries WHERE profile_id = ?1
                 ORDER BY timestamp_ms DESC, entry_id DESC LIMIT ?2",
            )?
            .query_and_then(
                rusqlite::params![profile.as_uuid().to_string(), limit],
                entry_from_row,
            )?
            .collect::<Result<_, RecordError>>()?;
        for held in self.live(now).filter(|held| held.profile_id == profile) {
            entries.try_reserve(1).map_err(RecordError::Capacity)?;
            entries.push(held.entry()?);
        }
        entries.sort_by(|a, b| {
            b.timestamp_ms
                .cmp(&a.timestamp_ms)
                .then_with(|| b.entry_id.cmp(&a.entry_id))
        });
        entries.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(entries)
    }

    /// The content and content type of `entry_id`, `None` when absent or
    /// expired.
    fn content(
        &self,
        entry_id: &ClipboardEntryId,
    ) -> Result<Option<ClipboardContent>, RecordError> {
        self.content_at(entry_id, Instant::now())
    }

    fn content_at(
        &self,
        entry_id: &ClipboardEntryId,
        now: Instant,
    ) -> Result<Option<ClipboardContent>, RecordError> {
        if let Some(held) = self.live(now).find(|held| held.entry_id == *entry_id) {
            let text =
                std::str::from_utf8(held.content.as_bytes()).map_err(RecordError::HeldText)?;
            return Ok(Some(ClipboardContent {
                content: guarded(text)?,
                content_type: held
                    .content_type
                    .try_clone()
                    .map_err(RecordError::Capacity)?,
            }));
        }
        let mut statement = self
            .db
            .prepare("SELECT content, content_type FROM clipboard_entries WHERE entry_id = ?1")?;
        let mut rows = statement.query(rusqlite::params![entry_id.as_uuid().to_string()])?;
        rows.next()?
            .map(|row| {
                Ok(ClipboardContent {
                    content: guarded_column(row, 0)?,
                    content_type: owned(text_column(row, 1)?)?,
                })
            })
            .transpose()
    }

    /// Delete `profile`'s entries, held and persisted: how many.
    fn clear(&mut self, profile: ProfileId) -> rusqlite::Result<usize> {
        let deleted = self.db.execute(
            "DELETE FROM clipboard_entries WHERE profile_id = ?1",
            rusqlite::params![profile.as_uuid().to_string()],
        )?;
        let before = self.held.len();
        self.held.retain(|held| held.profile_id != profile);
        Ok(deleted + before - self.held.len())
    }

    /// When the next held secret expires.
    fn next_expiry(&self) -> Option<Instant> {
        self.held.iter().map(|held| held.expires).min()
    }

    /// Drop the held secrets expired at `now`: their ids.
    fn expire(&mut self, now: Instant) -> Vec<ClipboardEntryId> {
        let (expired, kept): (Vec<Held>, Vec<Held>) = std::mem::take(&mut self.held)
            .into_iter()
            .partition(|held| held.expires <= now);
        self.held = kept;
        expired.into_iter().map(|held| held.entry_id).collect()
    }
}

/// Where entries are filed: the installation namespace profile identities
/// derive from, and the default profile new selections go to.
struct Scope {
    namespace: Option<uuid::Uuid>,
    default: TrustProfileName,
    /// Latest authenticated default, retained across configuration notifications.
    reported_default: Option<ProfileId>,
}

impl Scope {
    /// The identity of profile `name`, `None` before `sesame init`.
    fn id(&self, name: &TrustProfileName) -> Option<ProfileId> {
        self.namespace
            .map(|namespace| ProfileId::of_profile(&namespace, name.as_ref()))
    }

    /// The profile of `config` (a configured profile or the configured
    /// default) whose identity is `id`.
    fn name_of(&self, config: &Config, id: ProfileId) -> Option<TrustProfileName> {
        config
            .profiles
            .keys()
            .filter_map(|name| TrustProfileName::try_from(name.as_str()).ok())
            .chain(std::iter::once(config.global.default_profile.clone()))
            .find(|name| self.id(name) == Some(id))
    }

    /// Follow the hub's `DefaultProfileChanged` to `current`.
    fn follow_default(&mut self, config: &Config, current: ProfileId) {
        self.reported_default = Some(current);
        let Some(name) = self.name_of(config, current) else {
            tracing::warn!(
                profile = %current,
                "default profile changed to one that is not configured here"
            );
            return;
        };
        tracing::info!(profile = %name, "new selections go to the new default profile");
        self.default = name;
    }

    /// Resolve an announcement that arrived before its configuration.
    fn adopt_config(&mut self, config: &Config) {
        self.default = config.global.default_profile.clone();
        if let Some(current) = self.reported_default
            && let Some(name) = self.name_of(config, current)
        {
            self.default = name;
        }
    }
}

/// The namespace of the installation identity applied with `snapshot`'s
/// configuration, `None` before `sesame init` writes it.
fn installation_namespace(snapshot: &sesame_config::v1::ConfigSnapshot) -> Option<uuid::Uuid> {
    let namespace = snapshot
        .installation
        .as_ref()
        .map(|installation| installation.namespace);
    if namespace.is_none() {
        tracing::info!("no installation identity yet (sesame init): selections are not recorded");
    }
    namespace
}

/// The reply to `request`: every request this daemon serves, and the hub
/// hands it no other. Before `sesame init` no profile has an identity:
/// its history is empty and nothing of it is cleared.
///
/// # Errors
///
/// Database errors remain local. A failed query cannot establish an empty history.
fn serve(
    history: &mut History,
    scope: &Scope,
    request: &ClipboardRequest,
) -> Result<Reply, RecordError> {
    Ok(match request {
        ClipboardRequest::ClipboardHistory { profile, limit } => {
            let entries = match scope.id(profile) {
                Some(id) => history.history(id, *limit)?,
                None => vec![],
            };
            tracing::debug!(%profile, count = entries.len(), "ClipboardHistory");
            Reply::ClipboardHistory { entries }
        }
        ClipboardRequest::ClipboardClear { profile } => {
            let success = if let Some(id) = scope.id(profile) {
                let deleted = history.clear(id)?;
                tracing::info!(%profile, deleted, "ClipboardClear");
                true
            } else {
                tracing::warn!(%profile, "ClipboardClear before sesame init");
                false
            };
            Reply::ClipboardClear { success }
        }
        ClipboardRequest::ClipboardGet { entry_id } => Reply::ClipboardGet {
            entry: history.content(entry_id)?,
        },
    })
}

/// Run the daemon to its end.
///
/// # Errors
///
/// When it cannot start (logging, the layout, the configuration, the
/// history database, the sandbox, the runtime, the bus, the subscription to
/// the default profile's changes), or when the session with the hub or
/// that subscription ends. systemd restarts it.
pub(crate) fn main(owner: sesame_types::v1::exact::driver::Governance) -> anyhow::Result<()> {
    let cli = Cli::parse();
    cli.logging.install()?;
    let owner = std::sync::Arc::new(owner);
    let (layout, config) = sesame_daemon::v1::startup(IDENTITY.daemon, &owner)?;
    sesame_daemon::v1::prepare_resources(&config, 4096)?;
    let db = init_db(&layout.clipboard_db()?)?;

    // The sandbox is applied on the only thread; the configuration
    // watcher and the capture thread start inside it.
    let confinement = sesame_daemon::v1::confine(
        &layout,
        &config,
        IDENTITY.daemon,
        sesame_daemon::v1::Build::Desktop,
    )?;

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start the async runtime")?
        .block_on(run(&owner, &layout, config, History::new(db), confinement))
}

/// The selections captured from the compositor, `None` when capture is
/// unavailable.
#[cfg(target_os = "linux")]
type Captures =
    Option<tokio::sync::mpsc::Receiver<sesame_platform_linux_bus::v1::clipboard::Capture>>;
#[cfg(not(target_os = "linux"))]
type Captures = ();

/// Start capturing the clipboard of the Wayland session, if there is one
/// and its compositor offers data-control. A compositor the daemon cannot
/// reach through its own sandbox or unit, or a capture that fails to start,
/// is an error (a defect); a session without a compositor or data-control
/// is a warning (capture is off by the session's limits).
#[cfg(target_os = "linux")]
fn start_capture(layout: &sesame_layout::v1::Layout) -> Captures {
    let socket = match layout.wayland_socket() {
        Ok(socket) => socket,
        Err(e) => {
            tracing::info!(reason = %e, "no Wayland session: clipboard capture is off");
            return None;
        }
    };
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    match sesame_platform_linux_bus::v1::clipboard::spawn_capture(&socket, tx) {
        Ok(()) => {
            tracing::info!("clipboard capture started");
            Some(rx)
        }
        Err(e) if e.is_defect() => {
            tracing::error!(error = %e, "clipboard capture failed; history is served");
            None
        }
        Err(e) => {
            tracing::warn!(error = %e, "clipboard capture is off; history is served");
            None
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn start_capture(_layout: &sesame_layout::v1::Layout) -> Captures {}

/// What the daemon's own sources produce.
enum Source {
    #[cfg(target_os = "linux")]
    Captured(sesame_platform_linux_bus::v1::clipboard::Capture),
    /// A held secret's time is up.
    Expired,
    /// The hub announced that the default profile is now this one; `None`
    /// when the subscription to its announcements ended.
    DefaultProfile(Option<ProfileId>),
}

/// The default profile the hub announces next on `defaults`, the
/// subscription to `DefaultProfileChanged`; `None` when the subscription
/// ended. Announcements this end did not read in time are counted by the
/// subscription and need no recovery: the one read states the default now.
async fn next_default(defaults: &mut Events<'_>) -> Option<ProfileId> {
    loop {
        match defaults.next().await? {
            Ok(read) => match &*read.event {
                &Event::DefaultProfileChanged { current, .. } => {
                    if read.missed > 0 {
                        tracing::debug!(
                            missed = read.missed,
                            "earlier default profile announcements not read"
                        );
                    }
                    return Some(current);
                }
                other => tracing::warn!(
                    event = other.name(),
                    "an event of another topic arrived on the default profile subscription"
                ),
            },
            Err(error) => {
                tracing::warn!(%error, "an announcement of the default profile is no event");
            }
        }
    }
}

/// The next selection, expiry or default profile. A closed capture channel
/// (the capture thread ended, logging why) produces nothing more.
async fn next_source(
    captures: &mut Captures,
    expiry: Option<Instant>,
    defaults: &mut Events<'_>,
) -> Source {
    let expired = async {
        match expiry {
            Some(at) => tokio::time::sleep_until(at.into()).await,
            None => std::future::pending().await,
        }
    };
    #[cfg(target_os = "linux")]
    {
        let selection = async {
            match captures {
                Some(rx) => match rx.recv().await {
                    Some(capture) => capture,
                    None => std::future::pending().await,
                },
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            capture = selection => Source::Captured(capture),
            () = expired => Source::Expired,
            current = next_default(defaults) => Source::DefaultProfile(current),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let () = captures;
        tokio::select! {
            () = expired => Source::Expired,
            current = next_default(defaults) => Source::DefaultProfile(current),
        }
    }
}

/// The daemon, from bus connection to shutdown, inside the sandbox.
async fn run(
    owner: &std::sync::Arc<sesame_types::v1::exact::driver::Governance>,
    layout: &sesame_layout::v1::Layout,
    config: Config,
    mut history: History,
    confinement: sesame_types::v1::Confinement,
) -> anyhow::Result<()> {
    let mut events = EventLoop::new(
        IDENTITY.daemon,
        Shutdown::register()?,
        sesame_daemon::v1::watch_config(layout, config)?,
    );
    let initial = events.candidate()?;
    let mut scope = Scope {
        namespace: installation_namespace(&initial.snapshot),
        default: initial.snapshot.config.global.default_profile.clone(),
        reported_default: None,
    };
    let mut config_now = initial.snapshot.config.clone();
    let mut captures = start_capture(layout);
    let client = sesame_daemon::v1::connect_bus(owner, layout, &IDENTITY).await?;
    // Subscribed before the status is asked: a default changed between
    // the two is announced to this subscription.
    let mut defaults = client
        .events(&[DEFAULT_PROFILE_CHANGED], REPLY_TIMEOUT)
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "the hub did not register the subscription to {DEFAULT_PROFILE_CHANGED} within {REPLY_TIMEOUT:?}: {error}"
            )
        })?;
    if let Some(default) = reported_default(&client).await {
        scope.reported_default = scope.id(&default);
        scope.default = default;
    }
    initial.applied(&client).await;

    sesame_daemon::v1::announce_started(&client, &IDENTITY, confinement).await;
    #[cfg(target_os = "linux")]
    sesame_platform_linux::v1::notify::notify_ready();
    tracing::info!(daemon = %IDENTITY.daemon, profile = %scope.default, "ready, entering event loop");

    let ended = loop {
        let own = next_source(&mut captures, history.next_expiry(), &mut defaults);
        let wake = match events.next::<ClipboardRequest, _>(&client, own).await {
            Ok(wake) => wake,
            Err(error) => break Err(error),
        };
        match wake {
            Wake::Asked(owed) => {
                let request = owed.request();
                let name = request.name();
                match serve(&mut history, &scope, request) {
                    Ok(reply) => sesame_daemon::v1::answer(owed, &reply).await,
                    Err(error) => {
                        tracing::error!(request = name, %error, "clipboard history did not serve a request");
                        sesame_daemon::v1::refuse(
                            owed,
                            Refusal::Failed,
                            "clipboard history unavailable",
                        )
                        .await;
                    }
                }
            }
            Wake::ConfigReloaded(reloaded) => {
                scope.namespace = installation_namespace(&reloaded.snapshot);
                scope.adopt_config(&reloaded.snapshot.config);
                config_now = reloaded.snapshot.config.clone();
                reloaded.applied(&client).await;
            }
            #[cfg(target_os = "linux")]
            Wake::Own(Source::Captured(capture)) => {
                record(&client, &mut history, &scope, &config_now, capture).await;
            }
            Wake::Own(Source::Expired) => {
                for entry_id in history.expire(Instant::now()) {
                    tracing::debug!(?entry_id, "held secret expired");
                    let expired = Event::ClipboardEntryExpired { entry_id };
                    sesame_daemon::v1::tell(&client, &expired, SecurityLevel::Internal).await;
                }
            }
            Wake::Own(Source::DefaultProfile(Some(current))) => {
                scope.follow_default(&config_now, current);
            }
            // Without it a changed default is not followed, and selections
            // would be filed under a profile that is no longer the default.
            Wake::Own(Source::DefaultProfile(None)) => {
                break Err(anyhow::anyhow!(
                    "the subscription to {DEFAULT_PROFILE_CHANGED} ended: the default profile is no longer followed"
                ));
            }
            Wake::Shutdown(_) => break Ok(()),
        }
    };

    // The subscription borrows the session it is on.
    drop(defaults);
    events.leaving(client, &ended).await;
    tracing::info!(daemon = %IDENTITY.daemon, "stopped");
    ended
}

/// Record `capture` in the default profile's history and announce the
/// entry (`ClipboardChanged`).
#[cfg(target_os = "linux")]
async fn record(
    client: &Dialler,
    history: &mut History,
    scope: &Scope,
    config: &Config,
    capture: sesame_platform_linux_bus::v1::clipboard::Capture,
) {
    if scope
        .reported_default
        .is_some_and(|id| scope.name_of(config, id).is_none())
    {
        tracing::debug!("selection not recorded while the reported default profile is unresolved");
        return;
    }
    let Some(profile) = scope.id(&scope.default) else {
        tracing::debug!("selection not recorded before sesame init");
        return;
    };
    let clipboard = config
        .profiles
        .get(scope.default.as_ref())
        .map(|p| p.clipboard.clone())
        .unwrap_or_default();
    let selection = Selection {
        content_type: &capture.content_type,
        text: capture.text.as_ref(),
        secret_hint: capture.password_manager_hint,
    };
    let recorded = history.record(
        profile,
        &clipboard,
        &selection,
        now_ms(),
        capture.captured_at,
        Instant::now(),
    );
    drop(capture);
    match recorded {
        Ok(Some(entry)) => {
            tracing::debug!(
                entry_id = ?entry.entry_id,
                sensitivity = ?entry.sensitivity,
                "selection recorded"
            );
            let changed = Event::ClipboardChanged {
                entry_id: entry.entry_id,
                sensitivity: entry.sensitivity,
                content_type: entry.content_type,
                profile_id: profile,
            };
            sesame_daemon::v1::tell(client, &changed, SecurityLevel::Internal).await;
        }
        Ok(None) => {}
        Err(e) => tracing::error!(error = %e, "selection could not be recorded"),
    }
}

/// The default profile the hub states in its status, `None` (the
/// configured default stands) when it gives none. The hub serves the
/// request itself, so the answer is the hub's.
async fn reported_default(client: &Dialler) -> Option<TrustProfileName> {
    let status = client
        .ask(
            &HubRequest::Status.into(),
            SecurityLevel::Internal,
            REPLY_TIMEOUT,
        )
        .await
        .inspect_err(|error| {
            tracing::warn!(%error, "default profile not reported; the configured default stands");
        })
        .ok()?;
    let Reply::Status(stated) = &*status else {
        tracing::warn!(
            reply = status.name(),
            "the hub answered a status request with another reply; the configured default stands"
        );
        return None;
    };
    stated
        .default_profile
        .try_clone()
        .inspect_err(|error| {
            tracing::warn!(%error, "default profile not retained; the configured default stands");
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SELECT_ENTRY: &str = "SELECT entry_id, profile_id, content_type, sensitivity, preview, timestamp_ms \
         FROM clipboard_entries WHERE entry_id = ?1";

    fn ns() -> uuid::Uuid {
        uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, b"installation")
    }

    fn schema() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn
    }

    fn insert(conn: &Connection, entry_id: &str, profile_id: &str, sensitivity: &str, ts: i64) {
        conn.execute(
            "INSERT INTO clipboard_entries VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                entry_id,
                profile_id,
                "data",
                "text/plain",
                sensitivity,
                "d***",
                ts
            ],
        )
        .unwrap();
    }

    fn decode(conn: &Connection, entry_id: &str) -> Result<ClipboardEntry, RecordError> {
        let mut statement = conn.prepare(SELECT_ENTRY)?;
        let mut rows = statement.query(rusqlite::params![entry_id])?;
        entry_from_row(rows.next()?.unwrap())
    }

    fn profile(name: &str) -> TrustProfileName {
        TrustProfileName::try_from(name).unwrap()
    }

    fn scope(default: &str) -> Scope {
        Scope {
            namespace: Some(ns()),
            default: profile(default),
            reported_default: None,
        }
    }

    fn text(text: &str, secret_hint: bool) -> Selection<'_> {
        Selection {
            content_type: "text/plain;charset=utf-8",
            text,
            secret_hint,
        }
    }

    fn config(max_history: usize, sensitive_ttl_s: u64) -> ClipboardConfig {
        ClipboardConfig {
            max_history,
            sensitive_ttl_s,
            detect_sensitive: true,
        }
    }

    #[test]
    fn init_db_creates_an_idempotent_schema() {
        let dir = tempfile::tempdir().unwrap();
        let conn = init_db(&dir.path().join("clipboard.db")).unwrap();
        init_schema(&conn).unwrap();
        insert(&conn, "e1", "p1", "public", 1000);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM clipboard_entries", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn every_class_has_one_label() {
        for (class, label) in SENSITIVITY_LABELS {
            assert_eq!(parse_sensitivity(label), Some(class));
            assert_eq!(sensitivity_label(class), Some(label));
        }
    }

    #[test]
    fn unknown_sensitivity_is_not_public() {
        assert_eq!(parse_sensitivity("unknown"), None);
        assert_eq!(parse_sensitivity("Secret"), None);

        let conn = schema();
        let id = uuid::Uuid::now_v7().to_string();
        insert(&conn, &id, &uuid::Uuid::now_v7().to_string(), "unknown", 1);
        assert!(matches!(
            decode(&conn, &id),
            Err(RecordError::Database(
                rusqlite::Error::FromSqlConversionFailure(3, _, _)
            ))
        ));
    }

    #[test]
    fn malformed_ids_are_errors_not_fresh_ids() {
        let conn = schema();
        let profile = uuid::Uuid::now_v7().to_string();
        insert(&conn, "not-a-uuid", &profile, "public", 1);
        assert!(matches!(
            decode(&conn, "not-a-uuid"),
            Err(RecordError::Database(
                rusqlite::Error::FromSqlConversionFailure(0, _, _)
            ))
        ));

        let id = uuid::Uuid::now_v7().to_string();
        insert(&conn, &id, "p1", "public", 1);
        assert!(matches!(
            decode(&conn, &id),
            Err(RecordError::Database(
                rusqlite::Error::FromSqlConversionFailure(1, _, _)
            ))
        ));
    }

    #[test]
    fn negative_timestamp_is_out_of_range() {
        let conn = schema();
        let id = uuid::Uuid::now_v7().to_string();
        insert(&conn, &id, &uuid::Uuid::now_v7().to_string(), "public", -1);
        assert!(matches!(
            decode(&conn, &id),
            Err(RecordError::Database(
                rusqlite::Error::IntegralValueOutOfRange(5, -1)
            ))
        ));
    }

    #[test]
    fn previews_are_one_line_and_bounded() {
        assert_eq!(preview("a\nb\tc").unwrap(), "a b c");
        assert_eq!(
            preview(&"x".repeat(200)).unwrap().as_ref().chars().count(),
            PREVIEW_CHARS
        );
    }

    #[test]
    fn a_recorded_selection_is_listed_and_served_by_profile_name() {
        let scope = scope("work");
        let work = scope.id(&profile("work")).unwrap();
        let mut history = History::new(schema());
        let entry = history
            .record(
                work,
                &config(10, 30),
                &text("copied", false),
                5,
                Instant::now(),
                Instant::now(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(entry.sensitivity, SensitivityClass::Public);
        assert_eq!(entry.profile_id, work);

        let request = ClipboardRequest::ClipboardHistory {
            profile: profile("work"),
            limit: 10,
        };
        assert!(matches!(
            serve(&mut history, &scope, &request),
            Ok(Reply::ClipboardHistory { entries })
                if entries.len() == 1 && entries[0].entry_id == entry.entry_id
                    && entries[0].preview == "copied"
        ));
        let other = ClipboardRequest::ClipboardHistory {
            profile: profile("home"),
            limit: 10,
        };
        assert!(matches!(
            serve(&mut history, &scope, &other),
            Ok(Reply::ClipboardHistory { entries }) if entries.is_empty()
        ));
        let get = ClipboardRequest::ClipboardGet {
            entry_id: entry.entry_id,
        };
        let Reply::ClipboardGet { entry: Some(got) } = serve(&mut history, &scope, &get).unwrap()
        else {
            panic!("wrong reply");
        };
        assert_eq!(got.content, "copied");
        assert_eq!(got.content_type.as_str(), "text/plain;charset=utf-8");
        let absent = ClipboardRequest::ClipboardGet {
            entry_id: ClipboardEntryId::new(),
        };
        assert!(matches!(
            serve(&mut history, &scope, &absent),
            Ok(Reply::ClipboardGet { entry: None })
        ));
    }

    /// A query the database fails is the request's error, which its asker
    /// is refused with: never an empty history, which states that nothing
    /// was copied.
    #[test]
    fn a_query_the_database_fails_is_an_error_and_not_an_empty_reply() {
        let scope = scope("work");
        let mut history = History::new(schema());
        history
            .db
            .execute_batch("DROP TABLE clipboard_entries")
            .unwrap();
        for request in [
            ClipboardRequest::ClipboardHistory {
                profile: profile("work"),
                limit: 10,
            },
            ClipboardRequest::ClipboardClear {
                profile: profile("work"),
            },
            ClipboardRequest::ClipboardGet {
                entry_id: ClipboardEntryId::new(),
            },
        ] {
            let name = request.name();
            assert!(serve(&mut history, &scope, &request).is_err(), "{name}");
        }
    }

    #[test]
    fn the_subscribed_topic_is_the_events_own_name() {
        let changed = Event::DefaultProfileChanged {
            previous: ProfileId::of_profile(&ns(), "work"),
            current: ProfileId::of_profile(&ns(), "home"),
        };
        assert_eq!(changed.name(), DEFAULT_PROFILE_CHANGED);
    }

    #[test]
    fn a_repeated_selection_is_one_entry_and_history_is_pruned() {
        let work = ProfileId::of_profile(&ns(), "work");
        let mut history = History::new(schema());
        let now = Instant::now();
        let cfg = config(2, 30);
        assert!(
            history
                .record(work, &cfg, &text("a", false), 1, now, now)
                .unwrap()
                .is_some()
        );
        assert!(
            history
                .record(work, &cfg, &text("a", false), 2, now, now)
                .unwrap()
                .is_none()
        );
        assert!(
            history
                .record(work, &cfg, &text("b", false), 3, now, now)
                .unwrap()
                .is_some()
        );
        assert!(
            history
                .record(work, &cfg, &text("c", false), 4, now, now)
                .unwrap()
                .is_some()
        );
        let previews: Vec<GuardedText> = history
            .history(work, 10)
            .unwrap()
            .into_iter()
            .map(|e| e.preview)
            .collect();
        assert_eq!(previews, ["c", "b"]);
        assert!(
            history
                .record(work, &config(0, 30), &text("d", false), 5, now, now)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn expiry_denies_reads_even_before_the_timer_runs() {
        let work = ProfileId::of_profile(&ns(), "work");
        let mut history = History::new(schema());
        let now = Instant::now();
        let selection = text("private", true);
        let deadline = now + Duration::from_secs(1);
        let before = deadline.checked_sub(Duration::from_nanos(1)).unwrap();
        assert!(
            history
                .record(work, &config(10, 1), &selection, 0, now, deadline)
                .unwrap()
                .is_none()
        );
        assert!(history.history(work, 1).unwrap().is_empty());
        assert!(matches!(
            history.record(work, &config(10, u64::MAX), &selection, 1, now, now),
            Err(RecordError::Deadline)
        ));
        assert_eq!(history.next_expiry(), None);
        let id = history
            .record(work, &config(10, 1), &selection, 2, now, before)
            .unwrap()
            .unwrap()
            .entry_id;
        assert_eq!(history.history_at(work, 1, before).unwrap().len(), 1);
        assert!(history.content_at(&id, before).unwrap().is_some());
        assert!(history.content_at(&id, deadline).unwrap().is_none());
        assert!(history.history_at(work, 1, deadline).unwrap().is_empty());
        assert_eq!(history.expire(deadline), [id]);
        assert_eq!(history.expire(deadline), Vec::<ClipboardEntryId>::new());
    }

    #[test]
    fn invalid_held_text_is_not_a_database_failure() {
        use std::error::Error;
        let work = ProfileId::of_profile(&ns(), "work");
        let mut history = History::new(schema());
        let now = Instant::now();
        let entry = history
            .record(work, &config(1, 1), &text("private", true), 0, now, now)
            .unwrap()
            .unwrap();
        history.held[0].content = SensitiveBytes::try_from_slice(b"private\xff").unwrap();
        let error = history.content_at(&entry.entry_id, now).err().unwrap();
        assert!(matches!(error, RecordError::HeldText(_)));
        assert!(error.source().unwrap().is::<std::str::Utf8Error>());
        assert_eq!(error.to_string(), "invalid protected clipboard text");
    }

    #[test]
    fn recording_errors_keep_the_cause_out_of_diagnostics() {
        use std::error::Error;
        let error = RecordError::from(rusqlite::Error::ToSqlConversionFailure("private".into()));
        assert!(error.source().unwrap().is::<rusqlite::Error>());
        assert!(!format!("{error} {error:?}").contains("private"));
        let error = RecordError::Memory(ProtectedAllocError::Unsupported);
        assert!(error.source().unwrap().is::<ProtectedAllocError>());
        let refused = Vec::<Held>::new().try_reserve(usize::MAX).unwrap_err();
        let error = RecordError::Capacity(refused);
        assert!(
            error
                .source()
                .unwrap()
                .is::<std::collections::TryReserveError>()
        );
        assert!(RecordError::Deadline.source().is_none());
    }

    #[test]
    fn a_secret_is_held_in_memory_until_it_expires() {
        let work = ProfileId::of_profile(&ns(), "work");
        let mut history = History::new(schema());
        let now = Instant::now();
        let entry = history
            .record(work, &config(10, 30), &text("hunter2", true), 7, now, now)
            .unwrap()
            .unwrap();
        assert_eq!(entry.sensitivity, SensitivityClass::Secret);
        assert_eq!(entry.preview, SECRET_PREVIEW);
        let persisted: i64 = history
            .db
            .query_row("SELECT COUNT(*) FROM clipboard_entries", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(persisted, 0, "a secret is never written to the database");
        let got = history.content(&entry.entry_id).unwrap().unwrap();
        assert_eq!(got.content, "hunter2");
        assert_eq!(got.content_type.as_str(), "text/plain;charset=utf-8");
        // The listing states the entry as its recording announced it.
        let listed = history.history(work, 10).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].entry_id, entry.entry_id);
        assert_eq!(listed[0].preview, SECRET_PREVIEW);
        assert_eq!(listed[0].timestamp_ms, 7);

        assert_eq!(history.next_expiry(), Some(now + Duration::from_secs(30)));
        assert_eq!(history.expire(now), Vec::<ClipboardEntryId>::new());
        assert_eq!(
            history.expire(now + Duration::from_secs(30)),
            [entry.entry_id]
        );
        assert!(history.content(&entry.entry_id).unwrap().is_none());
        assert_eq!(history.next_expiry(), None);

        // A TTL of 0 keeps no secret; without detection the hint is ignored.
        assert!(
            history
                .record(work, &config(10, 0), &text("x", true), 8, now, now)
                .unwrap()
                .is_none()
        );
        let undetected = ClipboardConfig {
            detect_sensitive: false,
            ..config(10, 30)
        };
        let public = history
            .record(work, &undetected, &text("y", true), 9, now, now)
            .unwrap()
            .unwrap();
        assert_eq!(public.sensitivity, SensitivityClass::Public);
        assert_eq!(public.preview, "y");
    }

    #[test]
    fn clearing_a_profile_removes_held_and_persisted_entries() {
        let scope = scope("work");
        let work = scope.id(&profile("work")).unwrap();
        let home = scope.id(&profile("home")).unwrap();
        let mut history = History::new(schema());
        let now = Instant::now();
        history
            .record(work, &config(10, 30), &text("a", false), 1, now, now)
            .unwrap();
        history
            .record(work, &config(10, 30), &text("s", true), 2, now, now)
            .unwrap();
        history
            .record(home, &config(10, 30), &text("h", false), 3, now, now)
            .unwrap();
        assert!(matches!(
            serve(
                &mut history,
                &scope,
                &ClipboardRequest::ClipboardClear {
                    profile: profile("work")
                }
            ),
            Ok(Reply::ClipboardClear { success: true })
        ));
        assert!(history.history(work, 10).unwrap().is_empty());
        assert_eq!(history.history(home, 10).unwrap().len(), 1);
    }

    #[test]
    fn before_init_nothing_is_filed_or_cleared() {
        let scope = Scope {
            namespace: None,
            default: profile("work"),
            reported_default: None,
        };
        let mut history = History::new(schema());
        assert_eq!(scope.id(&profile("work")), None);
        assert!(matches!(
            serve(
                &mut history,
                &scope,
                &ClipboardRequest::ClipboardClear {
                    profile: profile("work")
                }
            ),
            Ok(Reply::ClipboardClear { success: false })
        ));
        assert!(matches!(
            serve(
                &mut history,
                &scope,
                &ClipboardRequest::ClipboardHistory {
                    profile: profile("work"),
                    limit: 10
                }
            ),
            Ok(Reply::ClipboardHistory { entries }) if entries.is_empty()
        ));
    }

    #[test]
    fn the_default_profile_is_resolved_from_its_identity() {
        let config: Config = toml::from_str(
            "[global]\ndefault_profile = \"home\"\n[profiles.work]\n[profiles.home]\n",
        )
        .unwrap();
        let scope = scope("home");
        let work = ProfileId::of_profile(&ns(), "work");
        assert_eq!(scope.name_of(&config, work), Some(profile("work")));
        let unknown = ProfileId::of_profile(&ns(), "elsewhere");
        assert_eq!(scope.name_of(&config, unknown), None);
    }

    #[test]
    fn default_announcements_wait_for_their_configuration() {
        let mut scope = scope("work");
        let old: Config = toml::from_str("[profiles.work]\n").unwrap();
        let new: Config = toml::from_str("[profiles.work]\n[profiles.home]\n").unwrap();
        let current = ProfileId::of_profile(&ns(), "home");
        scope.follow_default(&old, current);
        assert_eq!(scope.reported_default, Some(current));
        assert_eq!(
            scope.default,
            profile("work"),
            "a default this configuration does not hold is not adopted by name"
        );
        scope.adopt_config(&old);
        assert_eq!(scope.reported_default, Some(current));
        scope.adopt_config(&new);
        assert_eq!(scope.default, profile("home"));
        scope.adopt_config(&new);
        assert_eq!(
            scope.default,
            profile("home"),
            "reload must retain the reported default"
        );
        scope.adopt_config(&old);
        assert_eq!(scope.name_of(&old, current), None);
        assert_eq!(scope.reported_default, Some(current));
        scope.adopt_config(&new);
        assert_eq!(scope.default, profile("home"));
    }
}
