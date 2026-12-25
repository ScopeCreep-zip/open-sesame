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

use sesame_layout::v1::{AuditFile, Layout};
use sesame_platform_unix::v1::custody::{CustodyFile, TrustedDirectory};
use sesame_types::v1::exact::driver::{Contract, Governance, Scope};
use sesame_types::v1::{
    AgentId, AuditCheckpoint, AuditCustody, AuditGenesis, AuditMeters, ConnectionMeter,
    CustodyAcknowledgement, CustodyHolder, Error, Result,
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
/// The journal field holding the witnessed checkpoint, as the custodian's
/// journal holds it.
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
        let encoded = owner
            .scope::<AuditCheckpoint>()
            .run(io.deadline(), |turn| {
                sesame_types::v1::archive::encode_public(turn, checkpoint)
            })
            .await
            .map_err(Error::audit_custody("checkpoint witness encoding stopped"))?
            .map_err(Error::audit_custody("cannot encode a witnessed checkpoint"))?;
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
                (WITNESS_CHECKPOINT, &encoded),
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
                let genesis = remote.genesis().clone();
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
        let genesis = self.genesis.clone();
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
        let origin = genesis.verify(trust.log_id, trust.installation_id, &genesis.authority)?;
        let (retained, authority) = match trust.custodian {
            CustodyHolder::Helper => {
                let remote = RemoteCustody::installed(
                    owner,
                    &io.step(),
                    layout,
                    trust.installation_id,
                    genesis.authority,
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
                    genesis.authority,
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
            Self::Account(history) => history.head().cloned(),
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
            Self::Account(history) => history.at(sequence).cloned(),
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
    checkpoints: sesame_types::v1::exact::Ordered<u64, Vec<AuditCheckpoint>>,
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

impl sesame_types::v1::exact::driver::JsonEnvelope for JournalEntry<'_> {
    type Embedded = AuditCheckpoint;
    // Identities, cursor, timestamps, field names, delimiters and LF.
    const OVERHEAD: usize = 8 * 1024;
}

impl Contract for JournalEntry<'_> {
    const BYTES: usize = <Self as sesame_types::v1::exact::driver::JsonEnvelope>::LIMIT;
}

impl sesame_types::v1::archive::StringFields<4> for JournalEntry<'_> {
    fn fields(&self) -> [(&str, usize); 4] {
        [
            ("_UID", self.uid.len()),
            ("MESSAGE_ID", WITNESS_MESSAGE_ID.len()),
            (WITNESS_LOG, self.log.len()),
            (WITNESS_CHECKPOINT, AuditCheckpoint::BYTES),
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
        mut journal: impl AsyncFnMut(
            u64,
        ) -> std::result::Result<
            sesame_types::v1::log_frame::Step,
            sesame_types::v1::log_frame::Failure,
        >,
        genesis: &AuditGenesis,
        uid: u32,
        mut deadline: impl FnMut() -> D,
    ) -> Result<Self> {
        use sesame_types::v1::log_frame::Step;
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
            let frame = match journal(lines.file_bytes())
                .await
                .map_err(Error::audit_custody("cannot read the journal witness"))?
            {
                Step::End => return Ok(witnessed),
                Step::Incomplete(_) => {
                    return Err(Error::Other("incomplete journal witness".into()));
                }
                Step::Complete(frame) => frame,
            };
            let record = lines
                .run(deadline(), |turn| {
                    witness_record(turn, frame.payload(), &selection)
                })
                .await
                .map_err(Error::audit_custody("journal entry decoding stopped"))??;
            let accepted = if let Some(record) = record {
                checkpoints
                    .run(deadline(), |turn| {
                        witnessed_checkpoint(turn, &record, genesis)
                    })
                    .await
                    .map_err(Error::audit_custody("journal checkpoint decoding stopped"))??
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
                .set(sequence, fresh)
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
            witnessed: self.checkpoints.iter().len(),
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
    let Some([sender, message, history, record]) = witness_field(selected)? else {
        return Ok(None);
    };
    if sender != selection.uid || message != WITNESS_MESSAGE_ID || history != selection.log {
        return Ok(None);
    }
    Ok(Some(record))
}

fn witnessed_checkpoint(
    checkpoints: &Scope<'_, AuditCheckpoint>,
    record: &str,
    genesis: &AuditGenesis,
) -> Result<Option<AuditCheckpoint>> {
    let Some(checkpoint) = witness_field(
        sesame_types::v1::archive::decode_local::<AuditCheckpoint>(checkpoints, record.as_bytes()),
    )?
    else {
        return Ok(None);
    };
    Ok(AuditCheckpoint::try_from(&CheckpointWire {
        checkpoint: &checkpoint,
        origin: genesis.digest(),
        authority: &genesis.authority,
        sequence: checkpoint.sequence,
    })
    .ok())
}

// A malformed entry is set aside. Resource exhaustion invalidates the
// entire query: skipping evidence could hide a conflicting signed head.
fn witness_field<T>(
    result: std::result::Result<T, sesame_types::v1::archive::Error>,
) -> Result<Option<T>> {
    use sesame_types::v1::exact::DecodeError;
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) => match error.codec_class() {
            DecodeError::LocalResource => Err(Error::InvalidRecord {
                detail: "journal witness decoding unavailable",
                cause: error.into(),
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
        enrollment.initial.clone(),
        genesis.authority,
    )
    .await
    .map_err(Error::audit_custody(
        "the audit checkpoints are not enrolled in this account's custody",
    ))?;
    Ok(InstallationTrust {
        log_id: genesis.log_id,
        installation_id: genesis.installation_id,
        custodian: CustodyHolder::Account,
        custody_authority: custody.authority(),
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
    use provisioned::tests::{Immediate, complete};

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
        let enrollment = complete(files.provision(AuditHash::Blake3, Uuid::new_v4())).unwrap();
        let authority = AuditAuthority::from_seed(provisioned::seed(&directory).unwrap().unwrap());
        (root, directory, enrollment, authority)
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
        assert_ne!(trust.custody_authority, authority.public_key());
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
        assert_eq!(custody.authority(), trust.custody_authority);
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
            .verify(&trust.custody_authority, &next)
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
            custody_authority: [9; 32],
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
            WITNESS_CHECKPOINT: serde_json::to_string(checkpoint).unwrap(),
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
        let mut input = sesame_types::v1::log_frame::Replay::new(journal, u64::MAX);
        let mut read = std::pin::pin!(Witnessed::read(
            owner,
            async |limit| input.read(limit),
            genesis,
            uid,
            std::future::pending,
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let std::task::Poll::Ready(result) = read.as_mut().poll(&mut cx) else {
            panic!("in-memory witness blocked");
        };
        result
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
        let held = [enrollment.initial.clone(), first.clone(), second.clone()];
        let at = async |sequence: u64| Ok(held[usize::try_from(sequence).unwrap()].clone());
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
        let mut document: serde_json::Value =
            sesame_types::v1::archive::decode(valid.as_bytes()).unwrap();
        document["extra"] = serde_json::json!([0, 255]);
        let mut lines = vec![
            document.to_string(),
            valid.replacen('{', r#"{"_\u0055ID":"1000","#, 1),
        ];
        let checkpoint = document[WITNESS_CHECKPOINT].as_str().unwrap().to_owned();
        for invalid in [
            format!("{checkpoint}{{}}"),
            format!("{checkpoint}{}", " ".repeat(AuditCheckpoint::BYTES)),
            checkpoint.replacen('{', r#"{"sequence":0,"#, 1),
        ] {
            document[WITNESS_CHECKPOINT] = invalid.into();
            lines.push(document.to_string());
        }
        let journal = lines.join("\n") + "\n";
        let witnessed =
            read_witness(&Governance::start(), journal.as_bytes(), genesis, 1000).unwrap();
        assert_eq!(witnessed.set_aside, 4);
        assert_eq!(
            witnessed.checkpoints.get(&0).unwrap(),
            &[enrollment.initial]
        );
    }

    #[test]
    fn local_decode_refusal_cannot_discard_a_witness() {
        let failure = String::new().try_reserve(usize::MAX).unwrap_err();
        let cause = sesame_types::v1::OutputError::Allocation(failure);
        let error = witness_field::<()>(Err(cause.into())).unwrap_err();
        assert_eq!(error.to_string(), "journal witness decoding unavailable");
    }

    #[test]
    fn witness_storage_refusal_preserves_distinct_signed_conflicts() {
        let (_root, _directory, enrollment, authority) = provisioned_history();
        let genesis = &enrollment.genesis;
        let first = AuditCheckpoint::create(genesis, 1, head(1), &authority).unwrap();
        let other = AuditCheckpoint::create(genesis, 1, head(2), &authority).unwrap();
        let mut evidence = Witnessed::default();
        REFUSE_ROW.set(true);
        assert!(
            evidence
                .retain(first.clone())
                .unwrap_err()
                .is_memory_refusal()
        );
        assert_eq!(evidence, Witnessed::default());
        evidence.retain(first.clone()).unwrap();
        // A duplicate needs no storage; the next distinct head must still fail.
        REFUSE_ROW.set(true);
        evidence.retain(first.clone()).unwrap();
        assert!(
            evidence
                .retain(other.clone())
                .unwrap_err()
                .is_memory_refusal()
        );
        assert_eq!(
            evidence.checkpoints.get(&1).unwrap(),
            std::slice::from_ref(&first)
        );
        evidence.retain(other.clone()).unwrap();
        assert!(complete(evidence.hold(&first, async |_| Ok(first.clone()))).is_err());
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
        let rolled_back = complete(witnessed.hold(&enrollment.initial, async |_| {
            Ok(enrollment.initial.clone())
        }))
        .unwrap_err()
        .to_string();
        assert!(rolled_back.contains("rolled back"), "{rolled_back}");
        let held = [enrollment.initial.clone(), rewritten.clone()];
        let said = complete(witnessed.hold(&rewritten, async |sequence| {
            Ok(held[usize::try_from(sequence).unwrap()].clone())
        }))
        .unwrap_err()
        .to_string();
        assert!(said.contains("sequence 1"), "{said}");
        assert!(said.contains("rewritten"), "{said}");
    }

    /// The account's checkpoint journal moved back one checkpoint makes a
    /// committed record read as a tail. Unattended, the writer refuses the
    /// log and changes nothing, naming the recovery command. An attended
    /// recovery removes the tail and keeps the log as it was in an
    /// archive.
    #[tokio::test]
    async fn the_accounts_custody_removes_no_tail_unattended() {
        use crate::v1::AuditAction;
        use sesame_types::v1::ProfileId;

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
            custody_authority: trust.custody_authority,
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
        for n in 1..=2 {
            writer
                .append(
                    &io,
                    AuditAction::ProfileActivated {
                        target: ProfileId::from_uuid(Uuid::from_u128(n)),
                        duration_ms: 1,
                    },
                )
                .await
                .unwrap();
        }
        drop(writer);
        let committed = std::fs::read(&log).unwrap();

        let checkpoints = std::fs::read_to_string(&journal).unwrap();
        let kept: Vec<&str> = checkpoints.lines().collect();
        assert_eq!(kept.len(), 3);
        std::fs::write(&journal, format!("{}\n", kept[..2].join("\n"))).unwrap();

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
            custody_authority: [9; 32],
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
            format!(
                "{WITNESS_CHECKPOINT}={}\n",
                serde_json::to_string(&enrollment.initial).unwrap()
            ),
        ] {
            assert!(entry.contains(&field), "{entry} lacks {field}");
        }
    }
}
