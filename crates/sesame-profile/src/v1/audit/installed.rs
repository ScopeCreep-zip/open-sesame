//! An installation's checkpoint custody as it was provisioned: held by the
//! storage helper or kept by the account, whichever its recorded trust
//! names, and witnessed by the system journal where the host has one.
//!
//! Exactly one custodian acknowledges a checkpoint, and it is the recorded
//! one: a helper that is not reached is an error, never a reason to keep
//! the checkpoints in the account. The witness is beside it, not in its
//! place: each acknowledged checkpoint is also sent to the system journal,
//! which root keeps in a journal the account reads and cannot write. The
//! journal does not answer, so a commit never waits on it and a verifier
//! reports how far it trails the log.

use std::fs::File;
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::Arc;

use dcbor::bounded::decode::construction::in_place::CanonicalMap;
use sesame_layout::v1::{AuditFile, Layout};
use sesame_platform_unix::v1::custody::{CustodyFile, TrustedDirectory};
use sesame_types::v1::exact::driver::{Contract, Governance, JsonEnvelope, Scope};
use sesame_types::v1::exact::{self, DecodeError};
use sesame_types::v1::lines::Line;
use sesame_types::v1::log_frame::{Failure, Step};
use sesame_types::v1::{
    AgentId, AuditCheckpoint, AuditCustody, AuditGenesis, AuditMeters, ConnectionMeter,
    CustodyAcknowledgement, CustodyHolder, Error, PrivateCause, Result,
};
use uuid::Uuid;

use super::attestation::AuditAuthority;
use super::custody::{CheckpointWire, FileCheckpointCustody};
use super::provisioned::{self, ACCOUNT_CUSTODY, AuditEnrollment, InstallationTrust};
use super::provisioned::{AuditIo, ExchangeClock, Steps};
use super::recovery::{RecoveryArchive, UncommittedTail};
use super::remote::RemoteCustody;
use super::writer::{
    AuditInstallation, AuthenticatedAuditWriter, CheckpointCustody, HistoricalCheckpointCustody,
};

/// The journal message identifier of a witnessed checkpoint: every such
/// entry carries it and no other entry does.
pub const WITNESS_MESSAGE_ID: &str = "6f1c2c0a8d7e4b5fa3b1e9d2c4a6f8b0";
/// The journal field naming the witnessed log.
pub const WITNESS_LOG: &str = "SESAME_AUDIT_LOG";
/// The journal field naming the witnessed log's installation.
pub const WITNESS_INSTALLATION: &str = "SESAME_AUDIT_INSTALLATION";
/// The journal field holding the witnessed checkpoint's sequence.
pub const WITNESS_SEQUENCE: &str = "SESAME_AUDIT_SEQUENCE";
/// The journal field holding the witnessed checkpoint: the bytes the
/// custodian's journal holds, in lowercase hexadecimal. The journal prints
/// a field that is not printable text as an array of numbers
/// (`logs-show.c`, `sd_json_variant_new_array_bytes` where
/// `utf8_is_printable` fails), and a verifier reads strings.
pub const WITNESS_CHECKPOINT: &str = "SESAME_AUDIT_CHECKPOINT";

/// The system journal as a witness of checkpoints: a connection to its
/// socket, made once.
#[derive(Debug)]
pub struct JournalWitness {
    socket: PathBuf,
    #[cfg(target_os = "linux")]
    sender: Arc<sesame_platform_linux::v1::journal::Sender>,
}

impl JournalWitness {
    /// Whether `layout`'s host has a journal that witnesses: its socket
    /// exists and it keeps persistent storage. A journal that does not
    /// outlive a boot is no witness.
    ///
    /// # Errors
    ///
    /// The presence of the socket or the storage cannot be determined.
    pub fn available(layout: &Layout) -> Result<bool> {
        let (Some(socket), Some(storage)) = (layout.journal_socket(), layout.journal_storage_dir())
        else {
            return Ok(false);
        };
        let present = |path: &std::path::Path| {
            path.try_exists().map_err(Error::audit_custody(
                "the system journal's availability is unknown",
            ))
        };
        Ok(cfg!(target_os = "linux") && present(socket)? && present(storage)?)
    }

    /// The witness of `layout`'s host, connected, or `None` where the
    /// host has none ([`Self::available`]).
    ///
    /// # Errors
    ///
    /// The [`Self::available`] errors, or a journal that is there and is
    /// not connected to: that is an error, never an absent witness.
    pub fn of(layout: &Layout) -> Result<Option<Self>> {
        if !Self::available(layout)? {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        {
            let Some(socket) = layout.journal_socket() else {
                return Ok(None);
            };
            let sender = sesame_platform_linux::v1::journal::Sender::connect(socket)
                .map_err(Error::audit_custody("cannot connect to the system journal"))?;
            Ok(Some(Self {
                socket: socket.to_path_buf(),
                sender: Arc::new(sender),
            }))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
    }

    /// The socket the witness is sent to.
    #[must_use]
    pub fn socket(&self) -> &std::path::Path {
        &self.socket
    }

    /// Send `checkpoint` of `genesis`'s history to the journal.
    ///
    /// # Errors
    ///
    /// The checkpoint does not encode, or the journal's socket refuses the
    /// entry. The journal accepting it is not the journal keeping it.
    pub async fn witness(
        &self,
        owner: &Governance,
        io: &impl AuditIo,
        genesis: &AuditGenesis,
        checkpoint: &AuditCheckpoint,
    ) -> Result<()> {
        let scope = owner.scope::<AuditCheckpoint>();
        let record = exact::encode_bounded_async(&scope, checkpoint, io.deadline())
            .await
            .map_err(Error::audit_custody("checkpoint witness encoding stopped"))?
            .map_err(Error::audit_custody("cannot encode a witnessed checkpoint"))?;
        let encoded = witness_text(&record)?;
        let log = genesis.log_id;
        let installation = genesis.installation_id;
        let sequence = checkpoint.sequence;
        #[cfg(target_os = "linux")]
        let sender = Arc::clone(&self.sender);
        io.blocking(move || {
            let message = format!("audit checkpoint {sequence} of log {log}");
            let log = log.to_string();
            let installation = installation.to_string();
            let sequence = sequence.to_string();
            let fields: &[(&str, &[u8])] = &[
                ("MESSAGE", message.as_bytes()),
                ("MESSAGE_ID", WITNESS_MESSAGE_ID.as_bytes()),
                ("PRIORITY", b"6"),
                ("SYSLOG_IDENTIFIER", b"sesame-audit"),
                (WITNESS_LOG, log.as_bytes()),
                (WITNESS_INSTALLATION, installation.as_bytes()),
                (WITNESS_SEQUENCE, sequence.as_bytes()),
                (WITNESS_CHECKPOINT, encoded.as_bytes()),
            ];
            #[cfg(target_os = "linux")]
            {
                sender.send(fields).map_err(Error::audit_custody(
                    "the system journal did not take the entry",
                ))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = fields;
                Err(Error::Other(
                    "this platform has no system journal to witness".into(),
                ))
            }
        })
        .await
    }
}

/// The custody the account keeps in `directory`, opened under its
/// custodian's lock and held to `trust` and the writer's
/// `audit_authority`, with the published genesis it was held to. One
/// holder at a time: the log's writer while it runs.
async fn account_custody(
    owner: &Arc<Governance>,
    steps: &impl Steps,
    directory: &Arc<TrustedDirectory>,
    trust: &InstallationTrust,
    audit_authority: [u8; 32],
) -> Result<(FileCheckpointCustody, AuditGenesis)> {
    let files = provisioned::Provisioning {
        owner,
        directory,
        io: steps.step(),
    };
    let genesis = files.load_genesis().await?.ok_or_else(|| {
        Error::Other("the audit genesis is not published: run `sesame init`".into())
    })?;
    let origin = genesis.verify(trust.log_id, trust.installation_id, &audit_authority)?;
    let custody = FileCheckpointCustody::open_in(
        owner,
        steps,
        directory,
        ACCOUNT_CUSTODY,
        origin,
        audit_authority,
    )
    .await
    .map_err(|error| match error {
        super::custody::DirectoryCustodyError::Custody(failure @ Error::AuditCustody { .. }) => {
            failure
        }
        other => Error::audit_custody("cannot open the account's audit checkpoints")(other),
    })?;
    Ok((custody, genesis))
}

/// The one custodian that acknowledges an installation's checkpoints. Each
/// is held behind a pointer: an installation opens one, once, and the two
/// are unrelated in size.
enum Custodian {
    Helper(Box<RemoteCustody>),
    Account(Box<FileCheckpointCustody>),
}

/// An installation's custody, opened as its trust records it.
pub struct InstalledCustody {
    owner: Arc<Governance>,
    custodian: Custodian,
    witness: Option<JournalWitness>,
    /// The count of the checkpoints sent to `witness`.
    witnessed: Arc<ConnectionMeter>,
    genesis: AuditGenesis,
    authority: [u8; 32],
}

impl InstalledCustody {
    /// Open the custody `trust` records for the history signed by
    /// `audit_authority`, the audit files in `directory`: the helper's, as
    /// the helper retains it, or the account's own from `directory`. The
    /// checkpoint it retains is sent to the journal where the host has
    /// one.
    ///
    /// # Errors
    ///
    /// The recorded custodian is not reached or does not hold this
    /// history, its key is not the one the trust names, or, for the
    /// account's own, its genesis, seed or journal fails custody or does
    /// not verify.
    pub async fn open(
        owner: &Arc<Governance>,
        layout: &Layout,
        directory: &Arc<TrustedDirectory>,
        io: &impl Steps<Io: ExchangeClock>,
        trust: &InstallationTrust,
        audit_authority: [u8; 32],
    ) -> Result<Self> {
        let (custodian, genesis, authority) = match trust.custodian {
            CustodyHolder::Helper => {
                let remote = RemoteCustody::installed(
                    owner,
                    &io.step(),
                    layout,
                    trust.installation_id,
                    audit_authority,
                )
                .await
                .map_err(Error::audit_custody(
                    "this installation's audit checkpoints are held by the storage \
                             helper, which is not reached; they are not kept anywhere else",
                ))?;
                let genesis = *remote.genesis();
                let authority = remote.authority();
                (Custodian::Helper(Box::new(remote)), genesis, authority)
            }
            CustodyHolder::Account => {
                let (custody, genesis) =
                    account_custody(owner, io, directory, trust, audit_authority).await?;
                let authority = custody.authority();
                (Custodian::Account(Box::new(custody)), genesis, authority)
            }
        };
        trust.answered_under(authority)?;
        let layout = layout.clone();
        let witness = io
            .step()
            .blocking(move || JournalWitness::of(&layout))
            .await?;
        let witnessed = Arc::new(ConnectionMeter::default());
        if witness.is_some() {
            witnessed.opened();
        }
        let mut opened = Self {
            owner: Arc::clone(owner),
            custodian,
            witness,
            witnessed,
            genesis,
            authority,
        };
        let retained = opened.retained(&io.step()).await?;
        opened.send_witness(&io.step(), &retained).await;
        Ok(opened)
    }

    /// The history's origin as the custodian holds it.
    #[must_use]
    pub const fn genesis(&self) -> &AuditGenesis {
        &self.genesis
    }

    /// The custodian's public key.
    #[must_use]
    pub const fn authority(&self) -> [u8; 32] {
        self.authority
    }

    /// Who holds the checkpoints.
    #[must_use]
    pub const fn holder(&self) -> CustodyHolder {
        match self.custodian {
            Custodian::Helper(_) => CustodyHolder::Helper,
            Custodian::Account(_) => CustodyHolder::Account,
        }
    }

    /// The journal each acknowledged checkpoint is also sent to, where the
    /// host has one.
    #[must_use]
    pub const fn witness(&self) -> Option<&JournalWitness> {
        self.witness.as_ref()
    }

    /// This custody as it stands: its holder, and whether the journal
    /// witnesses it.
    #[must_use]
    pub const fn standing(&self) -> AuditCustody {
        AuditCustody {
            holder: self.holder(),
            witnessed: self.witness.is_some(),
        }
    }

    /// The meters of this custody's connections, for the daemon that
    /// reports them: the helper's where it holds the checkpoints, and the
    /// journal's where it witnesses them.
    #[must_use]
    pub fn meters(&self) -> AuditMeters {
        AuditMeters {
            holder: self.holder(),
            custody: match &self.custodian {
                Custodian::Helper(custody) => Some(custody.meter()),
                Custodian::Account(_) => None,
            },
            witness: self.witness.as_ref().map(|_| Arc::clone(&self.witnessed)),
        }
    }

    /// What a recovery nobody attends does with a log that runs past this
    /// custody's retained checkpoint. The helper's checkpoint is held
    /// apart from the log, so the bytes past it are uncommitted and are
    /// removed. The account's checkpoint journal is beside the log and as
    /// writable, so the log is refused: `sesame audit recover` holds the
    /// history to the system journal's witness first.
    #[must_use]
    pub const fn unattended_tail(&self) -> UncommittedTail {
        match self.custodian {
            Custodian::Helper(_) => UncommittedTail::Remove,
            Custodian::Account(_) => UncommittedTail::Refuse,
        }
    }

    /// The audit log's writer over this custody: the log in `directory`
    /// recovered against the retained checkpoint, its bytes past that
    /// checkpoint treated as `tail` says, signing under `authority` for
    /// `installation` and recording `agent`. The log as it was is preserved
    /// in a new recovery archive in `directory` before anything is removed.
    ///
    /// # Errors
    ///
    /// The log or the archive fails custody, the history is not this
    /// installation's or is hashed under another algorithm, committed
    /// history is missing, or the log runs past the checkpoint where
    /// `tail` refuses that.
    pub async fn writer(
        self,
        directory: &Arc<TrustedDirectory>,
        io: &impl Steps<Io: ExchangeClock>,
        authority: AuditAuthority,
        installation: AuditInstallation,
        agent: Option<AgentId>,
        tail: UncommittedTail,
    ) -> Result<AuthenticatedAuditWriter<File, Self>> {
        let directory = Arc::clone(directory);
        let (records, archive, archive_directory) = io
            .step()
            .blocking(move || {
                let opened = |name: &str| {
                    directory
                        .open_append(name)
                        .map(CustodyFile::into_file)
                        .map_err(Error::audit_custody(
                            "cannot open the audit log or recovery archive",
                        ))
                };
                let records = opened(AuditFile::Log.file_name())?;
                let archive = opened(&AuditFile::recovery_archive_name(
                    &Uuid::new_v4().to_string(),
                ))?;
                let archive_directory = File::from(rustix::io::dup(directory.as_fd()).map_err(
                    Error::audit_custody("the audit files' directory is not held a second time"),
                )?);
                Ok((records, archive, archive_directory))
            })
            .await?;
        let genesis = self.genesis;
        let refuses = tail == UncommittedTail::Refuse;
        let owner = Arc::clone(&self.owner);
        AuthenticatedAuditWriter::recover(
            &owner,
            io,
            records,
            RecoveryArchive {
                file: archive,
                directory: archive_directory,
                tail,
            },
            self,
            super::writer::SigningHistory {
                genesis,
                authority,
                agent,
            },
            installation,
        )
        .await
        .map_err(|error| {
            if refuses {
                Error::audit_custody(
                    "this account keeps its own audit checkpoints, so nothing apart \
                     from it says those bytes are uncommitted; with the profile daemon stopped, \
                     `sesame audit recover` holds the history to the system journal's witness \
                     and recovers the log",
                )(error)
            } else {
                error
            }
        })
    }

    /// Send `checkpoint` to the witness. The journal does not answer and
    /// the custodian has acknowledged, so a refusal is logged and the
    /// commit stands: a verifier reports the journal trailing the log.
    async fn send_witness(&self, io: &impl AuditIo, checkpoint: &AuditCheckpoint) {
        let Some(witness) = &self.witness else {
            return;
        };
        let sent_at = std::time::Instant::now();
        match witness
            .witness(&self.owner, io, &self.genesis, checkpoint)
            .await
        {
            Ok(()) => self.witnessed.completed(sent_at.elapsed()),
            Err(error) => {
                self.witnessed.failed();
                tracing::warn!(
                    audit = "custody",
                    event_type = "audit-witness-not-sent",
                    sequence = checkpoint.sequence,
                    errno = ?sesame_types::v1::PrivateCause::errno(&error),
                    "audit checkpoint not witnessed"
                );
            }
        }
    }
}

impl<I: ExchangeClock> CheckpointCustody<I> for InstalledCustody {
    async fn retained(&mut self, io: &I) -> Result<AuditCheckpoint> {
        match &mut self.custodian {
            Custodian::Helper(custody) => custody.retained(io).await,
            Custodian::Account(custody) => custody.retained(io).await,
        }
    }

    async fn commit(
        &mut self,
        io: &I,
        expected: &AuditCheckpoint,
        next: &AuditCheckpoint,
    ) -> Result<CustodyAcknowledgement> {
        let acknowledgement = match &mut self.custodian {
            Custodian::Helper(custody) => custody.commit(io, expected, next).await,
            Custodian::Account(custody) => custody.commit(io, expected, next).await,
        }?;
        self.send_witness(io, next).await;
        Ok(acknowledgement)
    }
}

impl<I: ExchangeClock> HistoricalCheckpointCustody<I> for InstalledCustody {
    async fn historical(&mut self, io: &I, sequence: u64) -> Result<CustodyAcknowledgement> {
        match &mut self.custodian {
            Custodian::Helper(custody) => custody.historical(io, sequence).await,
            Custodian::Account(custody) => custody.historical(io, sequence).await,
        }
    }
}

/// The account's checkpoint journal is at most this large to a verifier.
const MAX_JOURNAL_BYTES: u64 = 1 << 30;

/// An installation's retained checkpoints as a verifier reads them, from
/// whichever custodian its trust records. Nothing is committed through
/// it, and the account's journal is read without its custodian's lock, so
/// it is read while the log's writer runs.
pub enum RetainedCheckpoints {
    Helper(Box<RemoteCustody>),
    Account(super::custody::CheckpointHistory),
}

impl RetainedCheckpoints {
    /// Read what `trust` records for the history `genesis` begins.
    ///
    /// # Errors
    ///
    /// The recorded custodian is not reached or its files fail custody,
    /// it holds another genesis than `genesis`, or it answers under
    /// another key than the trust names.
    pub async fn read(
        owner: &Arc<Governance>,
        io: &impl Steps<Io: ExchangeClock>,
        layout: &Layout,
        directory: &Arc<TrustedDirectory>,
        trust: &InstallationTrust,
        genesis: &AuditGenesis,
    ) -> Result<Self> {
        let writer = *genesis.authority.as_array();
        let origin = genesis.verify(trust.log_id, trust.installation_id, &writer)?;
        let (retained, authority) = match trust.custodian {
            CustodyHolder::Helper => {
                let remote = RemoteCustody::installed(
                    owner,
                    &io.step(),
                    layout,
                    trust.installation_id,
                    writer,
                )
                .await?;
                if remote.genesis() != genesis {
                    return Err(Error::Other(
                        "custody holds another genesis than this installation's".into(),
                    ));
                }
                let authority = remote.authority();
                (Self::Helper(Box::new(remote)), authority)
            }
            CustodyHolder::Account => {
                let history = super::custody::CheckpointHistory::read_in(
                    owner,
                    io,
                    directory,
                    ACCOUNT_CUSTODY,
                    MAX_JOURNAL_BYTES,
                    origin,
                    writer,
                )
                .await
                .map_err(Error::audit_custody(
                    "the audit checkpoints this account keeps are not read",
                ))?;
                let authority = history.authority();
                (Self::Account(history), authority)
            }
        };
        trust.answered_under(authority)?;
        Ok(retained)
    }

    /// Who holds the checkpoints.
    #[must_use]
    pub const fn holder(&self) -> CustodyHolder {
        match self {
            Self::Helper(_) => CustodyHolder::Helper,
            Self::Account(_) => CustodyHolder::Account,
        }
    }

    /// The latest checkpoint the custodian retains.
    ///
    /// # Errors
    ///
    /// The helper does not answer or does not acknowledge it.
    pub async fn head(&mut self, io: &impl ExchangeClock) -> Result<AuditCheckpoint> {
        match self {
            Self::Helper(custody) => custody.retained(io).await,
            Self::Account(history) => history.head().copied(),
        }
    }

    /// The checkpoint the custodian retains at `sequence`.
    ///
    /// # Errors
    ///
    /// The custodian holds none there, or the helper does not answer.
    pub async fn at(&mut self, io: &impl ExchangeClock, sequence: u64) -> Result<AuditCheckpoint> {
        match self {
            Self::Helper(custody) => Ok(custody.historical(io, sequence).await?.checkpoint),
            Self::Account(history) => history.at(sequence).copied(),
        }
    }
}

/// The arguments after `journalctl` that print every witnessed checkpoint
/// of `genesis`'s log the journal filed from `uid`, one JSON object a
/// line. `--all` prints a field of 4096 bytes or more, which the JSON
/// output otherwise replaces with `null` (`logs-show.c`,
/// `JSON_THRESHOLD`).
#[must_use]
pub fn witness_query(genesis: &AuditGenesis, uid: u32) -> Vec<String> {
    vec![
        "--output=json".to_owned(),
        format!("--output-fields=_UID,MESSAGE_ID,{WITNESS_LOG},{WITNESS_CHECKPOINT}"),
        "--all".to_owned(),
        "--no-pager".to_owned(),
        "--quiet".to_owned(),
        format!("MESSAGE_ID={WITNESS_MESSAGE_ID}"),
        format!("{WITNESS_LOG}={}", genesis.log_id),
        format!("_UID={uid}"),
    ]
}

/// What the journal witnessed of one history: the checkpoints it filed,
/// by sequence, and the entries set aside.
///
/// The journal stamps `_UID` from the sender's kernel credentials, so
/// every entry read here was sent by a process of that user. Such a
/// process may add entries and can remove none. An entry is a witness
/// only when its checkpoint is the writer's own, signed for this origin:
/// any other is counted and set aside. Two different checkpoints at one
/// sequence are both kept, because that is what a rewritten history
/// looks like.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Witnessed {
    /// By sequence ascending: an unsigned integer's canonical order is its
    /// own.
    checkpoints: CanonicalMap<u64, Vec<AuditCheckpoint>>,
    set_aside: usize,
}

/// What a history's witness shows once the history is held to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessReport {
    /// The sequences the journal witnessed.
    pub witnessed: usize,
    /// The highest of them, `None` when the journal witnessed none.
    pub highest: Option<u64>,
    /// How many records the log holds past the highest witnessed one: a
    /// rewrite of those is not detected by the journal.
    pub unwitnessed: u64,
    /// Entries under the witness's identifier that are not the writer's
    /// checkpoints of this history.
    pub set_aside: usize,
}

struct JournalEntry<'a> {
    log: &'a str,
    uid: &'a str,
}

impl JsonEnvelope for JournalEntry<'_> {
    type Embedded = AuditCheckpoint;
    // Identities, cursor, timestamps, field names, delimiters and LF.
    const OVERHEAD: usize = 8 * 1024;
}

impl Contract for JournalEntry<'_> {
    const BYTES: usize = <Self as JsonEnvelope>::LIMIT;
}

impl sesame_types::v1::archive::StringFields<4> for JournalEntry<'_> {
    fn fields(&self) -> [(&str, usize); 4] {
        [
            ("_UID", self.uid.len()),
            ("MESSAGE_ID", WITNESS_MESSAGE_ID.len()),
            (WITNESS_LOG, self.log.len()),
            (WITNESS_CHECKPOINT, Self::DIGITS),
        ]
    }
}

impl Witnessed {
    /// Read `journal`, the output of `journalctl` under
    /// [`witness_query`], for `genesis`'s history as filed from `uid`.
    ///
    /// # Errors
    /// A failed or incomplete stream cannot establish the absence of a witness.
    pub async fn read<D: Future<Output = ()>>(
        owner: &Governance,
        mut journal: impl AsyncFnMut(u64) -> std::result::Result<Step<Line>, Failure>,
        genesis: &AuditGenesis,
        uid: u32,
        mut deadline: impl FnMut() -> D,
    ) -> Result<Self> {
        let lines = owner.scope::<JournalEntry<'_>>();
        let checkpoints = owner.scope::<AuditCheckpoint>();
        let mut witnessed = Self::default();
        let log = genesis.log_id.to_string();
        let uid = uid.to_string();
        let selection = JournalEntry {
            log: &log,
            uid: &uid,
        };
        loop {
            let line = match journal(lines.file_bytes())
                .await
                .map_err(Error::audit_custody("cannot read the journal witness"))?
            {
                Step::End => return Ok(witnessed),
                Step::Incomplete(_) => {
                    return Err(Error::Other("incomplete journal witness".into()));
                }
                Step::Complete(line) => line,
            };
            let record = lines
                .run(deadline(), |turn| {
                    witness_record(turn, line.text(), &selection)
                })
                .await
                .map_err(Error::audit_custody("journal entry decoding stopped"))??;
            let accepted = if let Some(record) = record {
                witnessed_checkpoint(&checkpoints, &record, genesis, deadline()).await?
            } else {
                None
            };
            match accepted {
                Some(checkpoint) => witnessed.retain(checkpoint)?,
                None => {
                    witnessed.set_aside = witnessed
                        .set_aside
                        .checked_add(1)
                        .ok_or_else(|| Error::Other("journal witness count overflow".into()))?;
                }
            }
        }
    }

    fn retain(&mut self, checkpoint: AuditCheckpoint) -> Result<()> {
        let sequence = checkpoint.sequence;
        let mut fresh = Vec::new();
        let existing = self.checkpoints.get_mut(&sequence);
        let insert = existing.is_none();
        let row = existing.unwrap_or(&mut fresh);
        if row.contains(&checkpoint) {
            return Ok(());
        }
        let additional = 1;
        #[cfg(test)]
        let additional = if tests::REFUSE_ROW.take() {
            usize::MAX
        } else {
            additional
        };
        row.try_reserve(additional)
            .map_err(Error::audit_storage("journal witness storage unavailable"))?;
        row.push(checkpoint);
        if insert {
            self.checkpoints
                .insert(sequence, fresh)
                .map_err(Error::audit_storage("journal witness index unavailable"))?;
        }
        Ok(())
    }

    /// Hold a history to what was witnessed: `head` is the checkpoint its
    /// custodian retains and `at` answers the checkpoint it holds at a
    /// sequence.
    ///
    /// # Errors
    ///
    /// The journal witnessed a checkpoint past `head` (the history was
    /// rolled back), or a checkpoint at a sequence that is not the one the
    /// history holds there (the history was rewritten), or `at` fails.
    pub async fn hold(
        &self,
        head: &AuditCheckpoint,
        mut at: impl AsyncFnMut(u64) -> Result<AuditCheckpoint>,
    ) -> Result<WitnessReport> {
        let mut highest = None;
        for (&sequence, witnessed) in self.checkpoints.iter() {
            if sequence > head.sequence {
                return Err(Error::Other(format!(
                    "the system journal witnessed this log's checkpoint at sequence {sequence}; \
                     the log now ends at {}: the history was rolled back",
                    head.sequence
                )));
            }
            let recorded = at(sequence).await?;
            if witnessed.iter().any(|checkpoint| *checkpoint != recorded) {
                return Err(Error::Other(format!(
                    "the system journal witnessed another checkpoint at sequence {sequence} than \
                     the one the log holds there: the history was rewritten"
                )));
            }
            highest = Some(sequence);
        }
        Ok(WitnessReport {
            witnessed: self.checkpoints.len(),
            highest,
            unwitnessed: highest.map_or(head.sequence, |highest| head.sequence - highest),
            set_aside: self.set_aside,
        })
    }
}

/// The witnessed checkpoint of one line of `journalctl`'s JSON output: the
/// entry's checkpoint when the journal filed it from `uid` under the
/// witness's identifier for the log `log`, and it is the writer's own,
/// signed for `genesis`'s origin. `None` for any other line.
///
/// A field sent twice in one entry is printed as an array and is no string
/// here, so such an entry is no witness.
fn witness_record(
    lines: &Scope<'_, JournalEntry<'_>>,
    line: &[u8],
    selection: &JournalEntry<'_>,
) -> Result<Option<String>> {
    let selected = sesame_types::v1::archive::string_fields(lines, line, selection)
        .map_err(Error::audit_storage("journal witness storage unavailable"))?;
    let selected = witness_field(
        selected,
        sesame_types::v1::archive::Error::codec_class,
        PrivateCause::new,
    )?;
    let Some([sender, message, history, record]) = selected else {
        return Ok(None);
    };
    if sender != selection.uid || message != WITNESS_MESSAGE_ID || history != selection.log {
        return Ok(None);
    }
    Ok(Some(record))
}

/// A checkpoint's encoding as the journal's field holds it: lowercase
/// hexadecimal, two digits a byte.
fn witness_text(encoded: &[u8]) -> Result<String> {
    let unavailable = Error::audit_storage("journal witness storage unavailable");
    let digits = encoded.len().checked_mul(2).ok_or_else(|| {
        Error::Other("a witnessed checkpoint's text is longer than a length".into())
    })?;
    let mut text = Vec::new();
    text.try_reserve_exact(digits).map_err(unavailable)?;
    text.resize(digits, b'0');
    hex::encode_to_slice(encoded, &mut text)
        .map_err(Error::audit_custody("cannot spell a witnessed checkpoint"))?;
    String::from_utf8(text).map_err(Error::audit_custody("cannot spell a witnessed checkpoint"))
}

/// The bytes a witness field spells, or `None` for a field that is not one
/// checkpoint's lowercase hexadecimal: another spelling of the same bytes is
/// another field, and is no witness.
fn witness_bytes(record: &str) -> Result<Option<Vec<u8>>> {
    let digits = record.as_bytes();
    if digits.len() > JournalEntry::DIGITS
        || !digits.len().is_multiple_of(2)
        || !digits
            .iter()
            .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(digits.len() / 2)
        .map_err(Error::audit_storage("journal witness storage unavailable"))?;
    bytes.resize(digits.len() / 2, 0);
    Ok(hex::decode_to_slice(digits, &mut bytes)
        .ok()
        .map(|()| bytes))
}

async fn witnessed_checkpoint(
    checkpoints: &Scope<'_, AuditCheckpoint>,
    record: &str,
    genesis: &AuditGenesis,
    deadline: impl Future<Output = ()>,
) -> Result<Option<AuditCheckpoint>> {
    let Some(bytes) = witness_bytes(record)? else {
        return Ok(None);
    };
    let held = checkpoints
        .hold_async::<AuditCheckpoint>(&bytes, deadline)
        .await
        .map_err(Error::audit_custody("journal checkpoint decoding stopped"))?;
    let Some(checkpoint) = witness_field(held, |class| *class, PrivateCause::new)? else {
        return Ok(None);
    };
    // The entry's checkpoint is lent to its own verification, at the
    // sequence it states; what is kept is the verified copy.
    Ok(AuditCheckpoint::try_from(&CheckpointWire {
        checkpoint: &checkpoint,
        origin: genesis.digest(),
        authority: genesis.authority.as_array(),
        sequence: checkpoint.sequence,
    })
    .ok())
}

// A malformed entry is set aside. Resource exhaustion invalidates the
// entire query: skipping evidence could hide a conflicting signed head.
fn witness_field<T, E>(
    result: std::result::Result<T, E>,
    class: impl FnOnce(&E) -> DecodeError,
    cause: impl FnOnce(E) -> PrivateCause,
) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) => match class(&error) {
            DecodeError::LocalResource => Err(Error::InvalidRecord {
                detail: "journal witness decoding unavailable",
                cause: cause(error),
            }),
            DecodeError::Malformed
            | DecodeError::Trailing
            | DecodeError::Unsupported
            | DecodeError::DepthLimit => Ok(None),
        },
    }
}

/// Enroll `enrollment`'s history in a custody the account keeps, in
/// `directory`, and state the trust to record. A custody an interrupted
/// run already enrolled there is opened and held to this history, never
/// made again.
///
/// # Errors
///
/// A file fails custody, entropy is unavailable, or a custody already in
/// `directory` is another history's.
pub async fn enroll_account(
    owner: &Arc<Governance>,
    io: &impl Steps,
    directory: &Arc<TrustedDirectory>,
    enrollment: &AuditEnrollment,
) -> Result<InstallationTrust> {
    let genesis = &enrollment.genesis;
    let custody = FileCheckpointCustody::enroll_or_continue_in(
        owner,
        io,
        directory,
        ACCOUNT_CUSTODY,
        enrollment.initial,
        *genesis.authority.as_array(),
    )
    .await
    .map_err(Error::audit_custody(
        "the audit checkpoints are not enrolled in this account's custody",
    ))?;
    Ok(InstallationTrust {
        log_id: genesis.log_id,
        installation_id: genesis.installation_id,
        custodian: CustodyHolder::Account,
        custody_authority: custody.authority().into(),
    })
}

/// Hand a history the account keeps to the storage helper: the helper is
/// asked to enroll it where it has not (`enroll`, given the genesis and
/// the empty checkpoint), every checkpoint the account's custody holds
/// past the helper's is committed to the helper in order, the trust is
/// recorded as the helper's, and the account's custody files are removed.
/// A run that stopped part way is continued by the next: the helper is
/// held to the account's journal at the sequence it retains, and only
/// what it lacks is committed.
///
/// The account's journal is locked for the whole of it, so the audit
/// log's writer is not running.
///
/// # Errors
///
/// `trust` does not record account custody, the account's custody is not
/// opened (its writer holds it), the helper is not reached, refuses the
/// enrollment or retains a checkpoint the account's journal does not
/// hold, or the trust is not replaced.
pub async fn adopt_helper(
    owner: &Arc<Governance>,
    layout: &Layout,
    directory: &Arc<TrustedDirectory>,
    io: &impl Steps<Io: ExchangeClock>,
    trust: &InstallationTrust,
    audit_authority: [u8; 32],
    enroll: impl AsyncFnOnce(&AuditGenesis, &AuditCheckpoint) -> Result<()>,
) -> Result<InstallationTrust> {
    if trust.custodian != CustodyHolder::Account {
        return Err(Error::Other(
            "the storage helper already holds this installation's audit checkpoints".into(),
        ));
    }
    let (mut account, genesis) =
        account_custody(owner, io, directory, trust, audit_authority).await?;
    trust.answered_under(account.authority())?;
    let head = account.retained(&io.step()).await?;
    let initial = account.acknowledge_sequence(io, 0).await?.checkpoint;
    let mut helper = RemoteCustody::enrolled_by(
        owner,
        io,
        layout,
        trust.installation_id,
        audit_authority,
        async || enroll(&genesis, &initial).await,
    )
    .await?;
    if *helper.genesis() != genesis {
        return Err(Error::Other(
            "the storage helper retains another audit genesis for this installation".into(),
        ));
    }
    let mut retained = helper.retained(&io.step()).await?;
    if retained.sequence > head.sequence
        || account
            .acknowledge_sequence(io, retained.sequence)
            .await?
            .checkpoint
            != retained
    {
        return Err(Error::Other(format!(
            "the storage helper retains a checkpoint at sequence {} that this account's journal \
             does not hold: nothing is handed over",
            retained.sequence
        )));
    }
    for previous in retained.sequence..head.sequence {
        let next = account
            .acknowledge_sequence(io, previous + 1)
            .await?
            .checkpoint;
        helper.commit(&io.step(), &retained, &next).await?;
        retained = next;
    }
    provisioned::Provisioning {
        owner,
        directory,
        io: io.step(),
    }
    .record_helper_custody(
        *trust,
        audit_authority,
        helper.authority(),
        move |directory| {
            for name in [ACCOUNT_CUSTODY.journal, ACCOUNT_CUSTODY.seed] {
                directory.remove_file(name).map_err(Error::audit_custody(
                    "the helper holds the checkpoints but account custody cleanup failed",
                ))?;
            }
            drop(account);
            Ok(())
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use sesame_platform_unix::v1::custody::CustodyPolicy;
    use sesame_platform_unix::v1::test_seams::CustodyRoot;
    use sesame_types::v1::{AuditHash, AuditSigner};
    use uuid::Uuid;

    use super::*;
    use crate::v1::audit::attestation::AuditAuthority;
    use provisioned::RuntimeIo;
    use provisioned::tests::Immediate;
    use sesame_types::v1::exact::test_seams::finished as complete;

    thread_local! {
        pub(super) static REFUSE_ROW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// A provisioned history in a custody root, and the writer's key.
    fn provisioned_history() -> (
        CustodyRoot,
        Arc<TrustedDirectory>,
        AuditEnrollment,
        AuditAuthority,
    ) {
        let root = CustodyRoot::new();
        let directory = TrustedDirectory::open(root.path(), CustodyPolicy::user_private()).unwrap();
        let directory = Arc::new(directory);
        let owner = Governance::start();
        let files = provisioned::Provisioning {
            owner: &owner,
            directory: &directory,
            io: Immediate { expire: None },
        };
        let installation = sesame_types::v1::InstallationUuid::from_uuid(Uuid::new_v4());
        let enrollment = complete(files.provision(AuditHash::Blake3, installation, None)).unwrap();
        let authority = AuditAuthority::from_seed(provisioned::seed(&directory).unwrap().unwrap());
        (root, directory, enrollment, authority)
    }

    /// A checkpoint as the journal's field holds it.
    fn spelled(checkpoint: &AuditCheckpoint) -> String {
        let owner = Governance::start();
        let scope = owner.scope::<AuditCheckpoint>();
        witness_text(&exact::encode_bounded(&scope, checkpoint).unwrap()).unwrap()
    }

    /// A custody the account keeps is enrolled under a key that is not the
    /// writer's, opened as its trust records it, and commits; an
    /// interrupted enrollment is continued, not made again.
    #[tokio::test]
    async fn a_custody_the_account_keeps_is_enrolled_once_opened_and_commits() {
        let (root, directory, enrollment, authority) = provisioned_history();
        let layout = Layout::under(root.path());
        let owner = Arc::new(Governance::start());
        let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        let trust = enroll_account(&owner, &io, &directory, &enrollment)
            .await
            .unwrap();
        assert_eq!(trust.custodian, CustodyHolder::Account);
        assert_ne!(*trust.custody_authority.as_array(), authority.public_key());
        assert_eq!(
            enroll_account(&owner, &io, &directory, &enrollment)
                .await
                .unwrap(),
            trust
        );

        let mut custody = InstalledCustody::open(
            &owner,
            &layout,
            &directory,
            &io,
            &trust,
            authority.public_key(),
        )
        .await
        .unwrap();
        assert_eq!(custody.holder(), CustodyHolder::Account);
        assert_eq!(custody.authority(), *trust.custody_authority.as_array());
        assert_eq!(custody.genesis(), &enrollment.genesis);
        assert!(custody.witness().is_none());
        assert_eq!(custody.retained(&io).await.unwrap(), enrollment.initial);

        let digest = sesame_types::v1::AuditDigest::from_bytes(AuditHash::Blake3, [7; 32]);
        let next = AuditCheckpoint::create(&enrollment.genesis, 1, digest, &authority).unwrap();
        let acknowledged = custody
            .commit(&io, &enrollment.initial, &next)
            .await
            .unwrap();
        acknowledged
            .verify(trust.custody_authority.as_array(), &next)
            .unwrap();
        assert_eq!(custody.historical(&io, 1).await.unwrap().checkpoint, next);
    }

    /// A trust that names another key than the custody's, and a trust that
    /// names the helper where no helper is, are errors: neither opens the
    /// account's custody in the recorded one's place.
    #[tokio::test]
    async fn the_recorded_custodian_is_the_one_opened_or_none_is() {
        let (root, directory, enrollment, authority) = provisioned_history();
        let layout = Layout::under(root.path());
        let owner = Arc::new(Governance::start());
        let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        let trust = enroll_account(&owner, &io, &directory, &enrollment)
            .await
            .unwrap();
        let said = async |trust: &InstallationTrust| match InstalledCustody::open(
            &owner,
            &layout,
            &directory,
            &io,
            trust,
            authority.public_key(),
        )
        .await
        {
            Ok(_) => panic!("opened a custody the trust does not record"),
            Err(error) => error.to_string(),
        };
        let another_key = InstallationTrust {
            custody_authority: [9; 32].into(),
            ..trust
        };
        assert!(said(&another_key).await.contains("another key"));
        let helper = InstallationTrust {
            custodian: CustodyHolder::Helper,
            ..trust
        };
        let refused = said(&helper).await;
        assert!(refused.contains("held by the storage helper"), "{refused}");
        assert!(refused.contains("not kept anywhere else"), "{refused}");
    }

    /// One `journalctl` JSON line for a witness entry of `checkpoint`.
    fn entry(genesis: &AuditGenesis, uid: &str, checkpoint: &AuditCheckpoint) -> String {
        serde_json::json!({
            "_UID": uid,
            "MESSAGE_ID": WITNESS_MESSAGE_ID,
            WITNESS_LOG: genesis.log_id.to_string(),
            WITNESS_CHECKPOINT: spelled(checkpoint),
        })
        .to_string()
    }

    fn head(byte: u8) -> sesame_types::v1::AuditDigest {
        sesame_types::v1::AuditDigest::from_bytes(AuditHash::Blake3, [byte; 32])
    }

    fn read_witness(
        owner: &Governance,
        journal: impl std::io::BufRead,
        genesis: &AuditGenesis,
        uid: u32,
    ) -> Result<Witnessed> {
        let mut input = sesame_types::v1::lines::Lines::new(journal, u64::MAX);
        complete(Witnessed::read(
            owner,
            async |limit| input.read(limit),
            genesis,
            uid,
            std::future::pending,
        ))
    }

    /// A history is held to its witness: what was witnessed and is still
    /// there is counted, with how far the log runs past it; entries of
    /// another user, another key or no checkpoint are set aside.
    #[test]
    fn a_history_the_journal_witnessed_is_held_to_it() {
        let (_root, _directory, enrollment, authority) = provisioned_history();
        let genesis = &enrollment.genesis;
        let first = AuditCheckpoint::create(genesis, 1, head(1), &authority).unwrap();
        let second = AuditCheckpoint::create(genesis, 2, head(2), &authority).unwrap();
        let stranger = AuditAuthority::from_seed(zeroize::Zeroizing::new([3; 32]));
        let forged_genesis = AuditGenesis::create(
            AuditHash::Blake3,
            genesis.log_id,
            genesis.installation_id,
            &stranger,
        )
        .unwrap();
        let forged = AuditCheckpoint::create(&forged_genesis, 1, head(9), &stranger).unwrap();
        let journal = [
            entry(genesis, "1000", &enrollment.initial),
            entry(genesis, "1000", &first),
            entry(genesis, "1000", &first),
            entry(genesis, "1001", &second),
            entry(genesis, "1000", &forged),
            "not json".to_owned(),
        ]
        .join("\n")
            + "\n";
        let owner = Governance::start();
        let witnessed = read_witness(&owner, journal.as_bytes(), genesis, 1000).unwrap();
        let held = [enrollment.initial, first, second];
        let at = async |sequence: u64| Ok(held[usize::try_from(sequence).unwrap()]);
        assert_eq!(
            complete(witnessed.hold(&second, &at)).unwrap(),
            WitnessReport {
                witnessed: 2,
                highest: Some(1),
                unwitnessed: 1,
                set_aside: 3,
            }
        );
        let none = complete(
            read_witness(&owner, &b""[..], genesis, 1000)
                .unwrap()
                .hold(&second, at),
        )
        .unwrap();
        assert_eq!((none.highest, none.unwitnessed), (None, 2));
    }

    #[test]
    fn witness_checks_the_outer_fields_and_the_complete_embedded_record() {
        let (_root, _directory, enrollment, _) = provisioned_history();
        let genesis = &enrollment.genesis;
        let valid = entry(genesis, "1000", &enrollment.initial);
        let checkpoint = spelled(&enrollment.initial);
        assert!(checkpoint.starts_with("a4"), "{checkpoint}");
        let holding = |text: &str, extra: bool| {
            let mut document = serde_json::json!({
                "_UID": "1000",
                "MESSAGE_ID": WITNESS_MESSAGE_ID,
                WITNESS_LOG: genesis.log_id.to_string(),
                WITNESS_CHECKPOINT: text,
            });
            if extra {
                document["extra"] = serde_json::json!([0, 255]);
            }
            document.to_string()
        };
        // A field the reader does not select is no part of the witness; a
        // field stated twice makes the entry none.
        let mut lines = vec![
            holding(&checkpoint, true),
            valid.replacen('{', r#"{"_\u0055ID":"1000","#, 1),
        ];
        // A byte after the checkpoint, another spelling of the same bytes,
        // half a byte, and a fifth field in a closed record.
        for invalid in [
            format!("{checkpoint}00"),
            checkpoint.to_uppercase(),
            checkpoint[..checkpoint.len() - 1].to_owned(),
            format!("a5{}0400", &checkpoint[2..]),
        ] {
            lines.push(holding(&invalid, false));
        }
        let journal = lines.join("\n") + "\n";
        let witnessed =
            read_witness(&Governance::start(), journal.as_bytes(), genesis, 1000).unwrap();
        assert_eq!(witnessed.set_aside, 5);
        assert_eq!(
            witnessed.checkpoints.get(&0).unwrap(),
            &[enrollment.initial]
        );
    }

    #[test]
    fn local_decode_refusal_cannot_discard_a_witness() {
        let refused = |class: DecodeError| {
            witness_field::<(), _>(Err(class), |class| *class, PrivateCause::new)
        };
        let error = refused(DecodeError::LocalResource).unwrap_err();
        assert_eq!(error.to_string(), "journal witness decoding unavailable");
        // Every refusal of the entry's own bytes sets it aside and no more.
        for class in [
            DecodeError::Malformed,
            DecodeError::Trailing,
            DecodeError::Unsupported,
            DecodeError::DepthLimit,
        ] {
            assert!(refused(class).unwrap().is_none());
        }
    }

    #[test]
    fn witness_storage_refusal_preserves_distinct_signed_conflicts() {
        let (_root, _directory, enrollment, authority) = provisioned_history();
        let genesis = &enrollment.genesis;
        let first = AuditCheckpoint::create(genesis, 1, head(1), &authority).unwrap();
        let other = AuditCheckpoint::create(genesis, 1, head(2), &authority).unwrap();
        let mut evidence = Witnessed::default();
        REFUSE_ROW.set(true);
        assert!(evidence.retain(first).unwrap_err().is_memory_refusal());
        assert_eq!(evidence, Witnessed::default());
        evidence.retain(first).unwrap();
        // A duplicate needs no storage; the next distinct head must still fail.
        REFUSE_ROW.set(true);
        evidence.retain(first).unwrap();
        assert!(evidence.retain(other).unwrap_err().is_memory_refusal());
        assert_eq!(
            evidence.checkpoints.get(&1).unwrap(),
            std::slice::from_ref(&first)
        );
        evidence.retain(other).unwrap();
        assert!(complete(evidence.hold(&first, async |_| Ok(first))).is_err());
        assert_eq!(evidence.checkpoints.get(&1).unwrap(), &[first, other]);
    }

    #[test]
    fn witness_query_propagates_row_refusal_and_can_be_replayed() {
        let (_root, _directory, enrollment, _) = provisioned_history();
        let genesis = &enrollment.genesis;
        let line = entry(genesis, "1000", &enrollment.initial) + "\n";
        let owner = Governance::start();
        let read = || read_witness(&owner, line.as_bytes(), genesis, 1000);
        REFUSE_ROW.set(true);
        assert!(read().unwrap_err().is_memory_refusal());
        let evidence = read().unwrap();
        assert_eq!(evidence.set_aside, 0);
        assert_eq!(evidence.checkpoints.get(&0).unwrap(), &[enrollment.initial]);
    }

    #[test]
    fn an_incomplete_or_unbounded_query_never_publishes_a_partial_witness() {
        let (_root, _directory, enrollment, _) = provisioned_history();
        let genesis = &enrollment.genesis;
        let valid = entry(genesis, "1000", &enrollment.initial);
        let query = witness_query(genesis, 1000);
        assert!(
            query.iter().any(|arg| arg
                == "--output-fields=_UID,MESSAGE_ID,SESAME_AUDIT_LOG,SESAME_AUDIT_CHECKPOINT")
        );
        let owner = Governance::start();
        let full = format!(
            "{valid}{}\n",
            " ".repeat(JournalEntry::BYTES - 1 - valid.len())
        );
        let evidence = read_witness(&owner, full.as_bytes(), genesis, 1000).unwrap();
        assert_eq!(evidence.checkpoints.get(&0).unwrap(), &[enrollment.initial]);
        for suffix in [valid.clone(), format!(" {full}")] {
            let journal = format!("{valid}\n{suffix}");
            let input = std::io::BufReader::with_capacity(7, journal.as_bytes());
            assert!(read_witness(&owner, input, genesis, 1000).is_err());
        }
    }

    /// A log that ends before a witnessed checkpoint was rolled back, and
    /// one that holds another checkpoint where one was witnessed was
    /// rewritten: each is an error naming the sequence.
    #[test]
    fn a_rolled_back_or_rewritten_history_does_not_hold_to_its_witness() {
        let (_root, _directory, enrollment, authority) = provisioned_history();
        let genesis = &enrollment.genesis;
        let first = AuditCheckpoint::create(genesis, 1, head(1), &authority).unwrap();
        let rewritten = AuditCheckpoint::create(genesis, 1, head(7), &authority).unwrap();
        let journal = [
            entry(genesis, "1000", &enrollment.initial),
            entry(genesis, "1000", &first),
        ]
        .join("\n")
            + "\n";
        let witnessed =
            read_witness(&Governance::start(), journal.as_bytes(), genesis, 1000).unwrap();
        let rolled_back =
            complete(witnessed.hold(&enrollment.initial, async |_| Ok(enrollment.initial)))
                .unwrap_err()
                .to_string();
        assert!(rolled_back.contains("rolled back"), "{rolled_back}");
        let held = [enrollment.initial, rewritten];
        let said = complete(witnessed.hold(&rewritten, async |sequence| {
            Ok(held[usize::try_from(sequence).unwrap()])
        }))
        .unwrap_err()
        .to_string();
        assert!(said.contains("sequence 1"), "{said}");
        assert!(said.contains("rewritten"), "{said}");
    }

    /// Append the activations of profiles `1..=count`.
    async fn append_activations(
        writer: &mut AuthenticatedAuditWriter<File, InstalledCustody>,
        io: &RuntimeIo,
        count: u128,
    ) {
        for n in 1..=count {
            let action = crate::v1::AuditAction::ProfileActivated {
                target: sesame_types::v1::ProfileId::from_uuid(Uuid::from_u128(n)),
                duration_ms: 1,
            };
            writer.append(io, action).await.unwrap();
        }
    }

    /// Where each record `stored` holds ends.
    fn record_ends(stored: &[u8]) -> Vec<usize> {
        let mut records = sesame_types::v1::log_frame::Replay::new(stored, u64::MAX);
        let mut ends = Vec::new();
        while let Step::Complete(_) = records.read(u64::MAX).unwrap() {
            ends.push(usize::try_from(records.position()).unwrap());
        }
        ends
    }

    /// The account's checkpoint journal moved back one checkpoint makes a
    /// committed record read as a tail. Unattended, the writer refuses the
    /// log and changes nothing, naming the recovery command. An attended
    /// recovery removes the tail and keeps the log as it was in an
    /// archive.
    #[tokio::test]
    async fn the_accounts_custody_removes_no_tail_unattended() {
        let (root, directory, enrollment, authority) = provisioned_history();
        let layout = Layout::under(root.path());
        let owner = Arc::new(Governance::start());
        let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        let trust = enroll_account(&owner, &io, &directory, &enrollment)
            .await
            .unwrap();
        let installation = AuditInstallation {
            log_id: trust.log_id,
            installation_id: trust.installation_id,
            custody_authority: *trust.custody_authority.as_array(),
            hash: AuditHash::Blake3,
        };
        let signer = || AuditAuthority::from_seed(provisioned::seed(&directory).unwrap().unwrap());
        let open = async || {
            InstalledCustody::open(
                &owner,
                &layout,
                &directory,
                &io,
                &trust,
                authority.public_key(),
            )
            .await
            .unwrap()
        };
        let log = root.path().join(AuditFile::Log.file_name());
        let journal = root.path().join(ACCOUNT_CUSTODY.journal);

        let custody = open().await;
        assert_eq!(custody.unattended_tail(), UncommittedTail::Refuse);
        let mut writer = custody
            .writer(
                &directory,
                &io,
                signer(),
                installation,
                None,
                UncommittedTail::Refuse,
            )
            .await
            .unwrap();
        append_activations(&mut writer, &io, 2).await;
        drop(writer);
        let committed = std::fs::read(&log).unwrap();

        // Three records: the enrolled checkpoint and one for each append.
        let checkpoints = std::fs::read(&journal).unwrap();
        let ends = record_ends(&checkpoints);
        assert_eq!(ends.len(), 3);
        assert_eq!(ends[2], checkpoints.len());
        std::fs::write(&journal, &checkpoints[..ends[1]]).unwrap();

        let Err(refused) = open()
            .await
            .writer(
                &directory,
                &io,
                signer(),
                installation,
                None,
                UncommittedTail::Refuse,
            )
            .await
        else {
            panic!("recovered a log past the account's own checkpoint with nobody attending");
        };
        assert_tail_refusal(&refused);
        assert_eq!(std::fs::read(&log).unwrap(), committed);

        let writer = open()
            .await
            .writer(
                &directory,
                &io,
                signer(),
                installation,
                None,
                UncommittedTail::Remove,
            )
            .await
            .unwrap();
        assert_eq!(writer.sequence(), 1);
        drop(writer);
        assert!(std::fs::read(&log).unwrap().len() < committed.len());
        let archived = std::fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| *path != log)
            .any(|path| std::fs::read(path).is_ok_and(|bytes| bytes == committed));
        assert!(archived, "the log as it was is in no archive");
    }

    fn assert_tail_refusal(refused: &Error) {
        let said = refused.to_string();
        assert_eq!(sesame_types::v1::Diagnostic(refused).to_string(), said);
        let cause = std::error::Error::source(refused)
            .unwrap()
            .downcast_ref::<sesame_types::v1::PrivateCause>()
            .unwrap()
            .inspect::<sesame_types::v1::Error>()
            .unwrap()
            .to_string();
        assert!(
            cause.contains("past the checkpoint custody retains at sequence 1"),
            "{cause}"
        );
        assert!(!said.contains(&cause));
        assert!(said.contains("sesame audit recover"), "{said}");
    }

    /// A trust that names another key than the account's custodian holds
    /// is not read as this installation's custody.
    #[tokio::test]
    async fn retained_checkpoints_are_read_only_under_the_key_the_trust_names() {
        let (root, directory, enrollment, _authority) = provisioned_history();
        let layout = Layout::under(root.path());
        let owner = Arc::new(Governance::start());
        let io = RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT);
        let trust = enroll_account(&owner, &io, &directory, &enrollment)
            .await
            .unwrap();
        let mut retained = RetainedCheckpoints::read(
            &owner,
            &io,
            &layout,
            &directory,
            &trust,
            &enrollment.genesis,
        )
        .await
        .unwrap();
        assert_eq!(retained.holder(), CustodyHolder::Account);
        assert_eq!(retained.head(&io).await.unwrap(), enrollment.initial);
        assert_eq!(retained.at(&io, 0).await.unwrap(), enrollment.initial);
        assert!(retained.at(&io, 1).await.is_err());
        let another_key = InstallationTrust {
            custody_authority: [9; 32].into(),
            ..trust
        };
        let Err(refused) = RetainedCheckpoints::read(
            &owner,
            &io,
            &layout,
            &directory,
            &another_key,
            &enrollment.genesis,
        )
        .await
        else {
            panic!("read a custody the trust does not name");
        };
        assert!(refused.to_string().contains("another key"), "{refused}");
    }

    /// The journal is a witness where its socket and its persistent
    /// storage both exist, and a witnessed checkpoint reaches the socket
    /// with the fields a verifier reads back.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_checkpoint_is_witnessed_where_the_journal_is_persistent() {
        let (root, _directory, enrollment, _authority) = provisioned_history();
        let layout = Layout::under(root.path());
        assert!(JournalWitness::of(&layout).unwrap().is_none());
        let socket = layout.journal_socket().unwrap();
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let journal = std::os::unix::net::UnixDatagram::bind(socket).unwrap();
        assert!(!JournalWitness::available(&layout).unwrap());
        std::fs::create_dir_all(layout.journal_storage_dir().unwrap()).unwrap();
        let witness = JournalWitness::of(&layout).unwrap().unwrap();
        witness
            .witness(
                &Governance::start(),
                &RuntimeIo::within(sesame_types::v1::AUDIT_READ_TIMEOUT),
                &enrollment.genesis,
                &enrollment.initial,
            )
            .await
            .unwrap();
        let mut received = vec![0_u8; JournalEntry::BYTES];
        let length = journal.recv(&mut received).unwrap();
        let entry = String::from_utf8(received[..length].to_vec()).unwrap();
        for field in [
            format!("MESSAGE_ID={WITNESS_MESSAGE_ID}\n"),
            format!("{WITNESS_LOG}={}\n", enrollment.genesis.log_id),
            format!("{WITNESS_SEQUENCE}=0\n"),
            format!("{WITNESS_CHECKPOINT}={}\n", spelled(&enrollment.initial)),
        ] {
            assert!(entry.contains(&field), "{entry} lacks {field}");
        }
    }
}
