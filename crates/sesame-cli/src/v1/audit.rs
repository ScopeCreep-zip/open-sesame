//! `sesame audit`: verify the audit log against what is held apart from
//! it, and print its records.

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_layout::v1::{AuditFile, Layout};
use sesame_profile::v1::audit::history::{self, AuditRecovery, AuthenticatedAuditHead};
use sesame_profile::v1::audit::installed::{
    JournalWitness, RetainedCheckpoints, WitnessReport, Witnessed, witness_query,
};
use sesame_profile::v1::audit::provisioned::{
    self, AuditIo, ExchangeClock, InstallationTrust, RuntimeIo, StepBudget, Steps,
};
use sesame_types::v1::AUDIT_READ_TIMEOUT;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::lines::{Line, PendingLine};
use sesame_types::v1::log_frame::Step;
use sesame_types::v1::{AuditCheckpoint, AuditCustody, AuditGenesis};

use sesame_platform_unix::v1::custody::TrustedDirectory;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;

mod report;

pub(super) const READ: StepBudget = StepBudget(AUDIT_READ_TIMEOUT);

pub(super) fn files<'a>(
    owner: &'a Governance,
    directory: &'a std::sync::Arc<TrustedDirectory>,
) -> provisioned::Provisioning<'a, RuntimeIo> {
    provisioned::Provisioning {
        owner,
        directory,
        io: READ.step(),
    }
}

/// The digest under `hash` of the checkpoint journal of `installation`'s
/// history in an earlier schema, from the one custody that holds it: this
/// account's directory, or the storage helper where it is installed.
///
/// # Errors
///
/// A custody is not read, the earlier release still records, or the
/// earlier history's checkpoints are in neither custody or in both.
pub(super) async fn earlier_history(
    owner: &std::sync::Arc<Governance>,
    layout: &Layout,
    directory: &std::sync::Arc<TrustedDirectory>,
    installation: sesame_types::v1::InstallationUuid,
    hash: sesame_types::v1::AuditHash,
) -> sesame_types::v1::Result<Option<[u8; 32]>> {
    use sesame_profile::v1::audit::remote::{RemoteCustody, helper_installed};

    let account = files(owner, directory).earlier(hash).await?;
    let host = layout.clone();
    let installed = READ
        .step()
        .blocking(move || helper_installed(&host))
        .await?;
    let helper = if installed {
        RemoteCustody::sealed(owner, &READ.step(), layout, installation, hash).await?
    } else {
        None
    };
    account.resolve(helper)
}

/// Hold `genesis` to the earlier history `found` now, and state how far
/// that reaches.
///
/// # Errors
///
/// The earlier journal is not the one the genesis names, or the genesis
/// names none and one is here.
fn hold_earlier(genesis: &AuditGenesis, found: Option<[u8; 32]>) -> anyhow::Result<Option<String>> {
    let named = genesis.sealed.map(|digest| *digest.as_array());
    match (named, found) {
        (None, None) => Ok(None),
        (Some(named), Some(found)) if named == found => Ok(Some(format!(
            "{} the earlier audit history is the one this history names.",
            "OK:".green().bold()
        ))),
        (Some(named), None) => Ok(Some(format!(
            "{} this history names an earlier one that is not here. The {:?} digest of its \
             checkpoint journal is {}.",
            "WARN:".yellow().bold(),
            genesis.hash,
            report::Hash(&named)
        ))),
        (Some(_), Some(_)) => Err(anyhow::anyhow!(
            "the earlier audit history's checkpoint journal changed after this history named it"
        )),
        (None, Some(_)) => Err(anyhow::anyhow!(
            "an earlier audit history is here and this history does not name it"
        )),
    }
}

fn open_log(directory: &TrustedDirectory) -> anyhow::Result<Option<File>> {
    directory
        .open_readonly(AuditFile::Log.file_name(), u64::MAX)
        .context("the audit log is not read")
}

/// `sesame audit verify`.
///
/// The log's own contents prove only that its records link to one
/// another. That it is this installation's history, whole and not rolled
/// back, is proved against the trust `sesame init` provisioned, the
/// genesis it names, the latest checkpoint the recorded custody retains
/// under the custody authority that trust names, and every checkpoint the
/// system journal witnessed. Where the account keeps its own checkpoints
/// the journal's witness is the only part held apart from the account,
/// and the report says how far it reaches.
///
/// # Errors
///
/// Nothing is provisioned, the trust is another installation's, custody is
/// not read or is not the provisioned one, the log does not reach the
/// checkpoint custody retains, or the history does not hold to what the
/// journal witnessed.
pub(crate) async fn cmd_audit_verify(
    owner: &std::sync::Arc<Governance>,
    layout: &Layout,
) -> anyhow::Result<()> {
    let directory = READ.step().directory(layout).await?;
    let files = files(owner, &directory);
    let Some(trust) = files.load_trust().await? else {
        println!(
            "{}",
            "No audit log is provisioned; run `sesame init`.".dimmed()
        );
        return Ok(());
    };
    let genesis = files.load_genesis().await?.context(
        "the audit genesis is not published; the profile daemon publishes it when it opens the log",
    )?;
    let host = layout.clone();
    let installation = READ
        .step()
        .blocking(move || sesame_config::v1::load_installation(&host))
        .await?
        .context("no installation identity; run `sesame init`")?;
    anyhow::ensure!(
        *trust.installation_id.as_uuid() == installation.id,
        "the audit trust is installation {}'s; this installation is {}",
        trust.installation_id,
        installation.id
    );
    let witnessing = witnessing(owner, layout, &genesis).await?;
    let mut custody = RetainedCheckpoints::read(owner, &READ, layout, &directory, &trust, &genesis)
        .await
        .context("the audit log's custody is not read")?;
    let log_directory = std::sync::Arc::clone(&directory);
    let (head, recovery) = verify_against(
        owner,
        &READ,
        &trust,
        &genesis,
        async || custody.head(&READ.step()).await,
        move || {
            open_log(&log_directory)?
                .context("the audit log is absent while custody retains its history")
        },
    )
    .await?;
    let witness = witnessing.hold(&READ, &head, &mut custody).await?;
    let earlier = hold_earlier(
        &genesis,
        earlier_history(
            owner,
            layout,
            &directory,
            trust.installation_id,
            genesis.hash,
        )
        .await
        .context("the earlier audit history is not read")?,
    )?;
    let standing = AuditCustody {
        holder: custody.holder(),
        witnessed: matches!(&witness, Witness::Held(report) if report.highest.is_some()),
    };
    println!(
        "{} {} entries verified against the retained checkpoint. {}",
        "OK:".green().bold(),
        recovery.head.sequence(),
        standing.held()
    );
    if let Some(earlier) = earlier {
        println!("{earlier}");
    }
    witness.print();
    if let Some(undetected) = standing.undetected() {
        println!("{} {undetected}", "WARN:".yellow().bold());
    }
    if recovery.has_uncommitted_tail {
        println!(
            "{} the log has bytes after its last committed record; they are not part of the history.",
            "note:".yellow().bold()
        );
    }
    Ok(())
}

/// What the system journal's witness shows of a verified history.
enum Witness {
    /// The host has no witnessing journal.
    None,
    /// The host has one and it was not read, with why.
    Unread(String),
    /// The history holds to what the journal witnessed.
    Held(WitnessReport),
}

impl Witness {
    /// Print how far the witness reaches; nothing where the host has none.
    fn print(&self) {
        let report = match self {
            Self::None => return,
            Self::Unread(why) => {
                println!(
                    "{} the system journal's witness is not read: {why}",
                    "WARN:".yellow().bold()
                );
                return;
            }
            Self::Held(report) => report,
        };
        match report.highest {
            Some(highest) => println!(
                "{} the system journal witnessed {} checkpoints up to sequence {highest}; \
                 {} later records are not witnessed.",
                "OK:".green().bold(),
                report.witnessed,
                report.unwitnessed
            ),
            None => println!(
                "{} the system journal holds no witnessed checkpoint of this log.",
                "WARN:".yellow().bold()
            ),
        }
        if report.set_aside > 0 {
            println!(
                "{} {} journal entries under the witness's identifier are not this \
                 writer's checkpoints of this log.",
                "note:".yellow().bold(),
                report.set_aside
            );
        }
    }
}

/// What the system journal holds of a log's witness, read before the
/// custody it is held against ([`witnessing`]).
enum Witnessing {
    /// The host has no witnessing journal.
    None,
    /// The host has one and it was not read, with why.
    Unread(String),
    /// What the journal witnessed of the log from this user.
    Read(Witnessed),
}

/// Read what the system journal witnessed of the log `genesis` begins,
/// from this user.
///
/// The journal is read before the custody its entries are held against,
/// never after. The writer commits a checkpoint to custody and then sends
/// it to the journal, so custody read after the journal holds every
/// checkpoint the journal showed. Read the other way round, a record
/// committed between the two reads is witnessed past the head that was
/// read, which is what a rollback looks like.
async fn witnessing(
    owner: &Governance,
    layout: &Layout,
    genesis: &AuditGenesis,
) -> anyhow::Result<Witnessing> {
    let host = layout.clone();
    if !READ
        .step()
        .blocking(move || JournalWitness::available(&host))
        .await?
    {
        return Ok(Witnessing::None);
    }
    let uid = sesame_platform_unix::v1::process::effective_uid();
    let mut command = tokio::process::Command::new("journalctl");
    command.args(witness_query(genesis, uid));
    let mut journal = match super::child::Probe::start(&mut command, "journalctl") {
        Ok(child) => child,
        Err(error) => {
            tracing::warn!(errno = error.raw_os_error(), "journalctl launch failed");
            return Ok(Witnessing::Unread("journalctl is not run".into()));
        }
    };
    Ok(query_journal(owner, &mut journal, genesis, uid, READ.step().expires()).await)
}

async fn query_journal(
    owner: &Governance,
    journal: &mut super::child::Probe,
    genesis: &AuditGenesis,
    uid: u32,
    deadline: tokio::time::Instant,
) -> Witnessing {
    let result = journal
        .collect(deadline, async |pipe| {
            let mut input = tokio::io::BufReader::new(pipe);
            Witnessed::read(
                owner,
                async |limit| journal_line(&mut input, limit).await,
                genesis,
                uid,
                || tokio::time::sleep_until(deadline),
            )
            .await
            .map_err(Into::into)
        })
        .await;
    match result {
        Err(error) => Witnessing::Unread(super::diagnostic(&error)),
        Ok(witnessed) => Witnessing::Read(witnessed),
    }
}

/// One line of `journalctl`'s JSON output, the journal's own format: the
/// same bounded line the synchronous cursor reads, fed from a pipe.
async fn journal_line(
    input: &mut (impl tokio::io::AsyncBufRead + Unpin),
    limit: u64,
) -> Result<Step<Line>, sesame_types::v1::log_frame::Failure> {
    use sesame_types::v1::log_frame::Pending as _;
    use tokio::io::AsyncBufReadExt;
    let mut line = PendingLine::new(limit, 0, u64::MAX);
    loop {
        let mut available = match input.fill_buf().await {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        let length = available.len();
        let result = line.feed(&mut available);
        let consumed = length - available.len();
        input.consume(consumed);
        if let Some(step) = result? {
            return Ok(step);
        }
    }
}

#[tokio::test]
async fn journal_pipe_keeps_line_boundaries_and_reports_a_partial_tail() {
    for capacity in [1, 3, 128] {
        let mut input = tokio::io::BufReader::with_capacity(capacity, b"ab\nc\nd".as_slice());
        for expected in [b"ab".as_slice(), b"c"] {
            let Step::Complete(line) = journal_line(&mut input, 3).await.unwrap() else {
                panic!("lost a complete journal entry");
            };
            assert_eq!(line.text(), expected);
        }
        assert!(matches!(
            journal_line(&mut input, 3).await.unwrap(),
            Step::Incomplete(bytes) if bytes == b"d"
        ));
    }
    let mut too_long = b"abc\n".as_slice();
    assert!(journal_line(&mut too_long, 3).await.is_err());
    assert_eq!(too_long, b"\n");
    let mut empty = b"".as_slice();
    assert!(matches!(
        journal_line(&mut empty, 3).await.unwrap(),
        Step::End
    ));
}

impl Witnessing {
    /// Hold the history whose retained checkpoint is `head`, read from
    /// `custody` after this was read, to what the journal witnessed.
    ///
    /// # Errors
    ///
    /// The journal witnessed a checkpoint the history does not hold: the
    /// history was rolled back or rewritten.
    async fn hold(
        self,
        io: &impl Steps<Io: ExchangeClock>,
        head: &AuditCheckpoint,
        custody: &mut RetainedCheckpoints,
    ) -> anyhow::Result<Witness> {
        Ok(match self {
            Self::None => Witness::None,
            Self::Unread(why) => Witness::Unread(why),
            Self::Read(witnessed) => Witness::Held(
                witnessed
                    .hold(head, async |sequence| {
                        custody.at(&io.step(), sequence).await
                    })
                    .await
                    .context("the audit log does not hold to the system journal's witness")?,
            ),
        })
    }
}

/// `sesame audit recover`: recover a log that runs past the checkpoint the
/// account's own custody retains, which the profile daemon refuses to do
/// unattended (`InstalledCustody::unattended_tail`).
///
/// The history is held to the system journal's witness first: a
/// checkpoint the journal witnessed past the retained one means the
/// checkpoint journal was moved back, and the log is not touched. Then the
/// log as it was is kept in a recovery archive and the bytes past the
/// checkpoint are removed.
///
/// # Errors
///
/// Nothing is provisioned, the profile daemon holds the custody, the
/// host has a witnessing journal that is not read, the history does not
/// hold to its witness, or recovery fails.
pub(crate) async fn cmd_audit_recover(
    owner: &std::sync::Arc<Governance>,
    layout: &Layout,
) -> anyhow::Result<()> {
    use sesame_profile::v1::audit::installed::InstalledCustody;
    use sesame_profile::v1::audit::recovery::UncommittedTail;
    use sesame_profile::v1::audit::writer::AuditInstallation;
    use sesame_types::v1::AuditSigner as _;

    let directory = READ.step().directory(layout).await?;
    let files = files(owner, &directory);
    let trust = files
        .load_trust()
        .await?
        .context("no audit log is provisioned; run `sesame init`")?;
    let genesis = files
        .load_genesis()
        .await?
        .context("the audit genesis is not published")?;
    let authority = files.load_authority().await?;
    let host = layout.clone();
    let hash = READ
        .step()
        .blocking(move || sesame_config::v1::load_config(&host))
        .await?
        .crypto()
        .context("invalid [crypto] configuration")?
        .audit_hash;

    let witnessing = witnessing(owner, layout, &genesis).await?;
    let mut retained =
        RetainedCheckpoints::read(owner, &READ, layout, &directory, &trust, &genesis)
            .await
            .context("the audit log's custody is not read")?;
    let head = retained.head(&READ.step()).await?;
    match witnessing.hold(&READ, &head, &mut retained).await? {
        Witness::Held(report) => println!(
            "{} the retained checkpoint at sequence {} holds to the system journal's witness \
             ({} checkpoints witnessed).",
            "OK:".green().bold(),
            head.sequence,
            report.witnessed
        ),
        Witness::Unread(why) => anyhow::bail!(
            "the system journal's witness is not read ({why}); the log is not recovered without \
             it"
        ),
        Witness::None => println!(
            "{} this host has no witnessing journal: nothing apart from this account vouches \
             for the checkpoint at sequence {}.",
            "WARN:".yellow().bold(),
            head.sequence
        ),
    }
    drop(retained);

    let custody = InstalledCustody::open(
        owner,
        layout,
        &directory,
        &READ,
        &trust,
        authority.public_key(),
    )
    .await
    .context("the audit log's custody is not opened")?;
    let installation = AuditInstallation {
        log_id: trust.log_id,
        installation_id: trust.installation_id,
        custody_authority: *trust.custody_authority.as_array(),
        hash,
    };
    let writer = custody
        .writer(
            &directory,
            &READ,
            authority,
            installation,
            None,
            UncommittedTail::Remove,
        )
        .await
        .context("the audit log is not recovered")?;
    println!(
        "{} the audit log ends at its retained checkpoint, sequence {}; a log that ran past it \
         is kept as it was beside it, in a recovery archive.",
        "OK:".green().bold(),
        writer.sequence()
    );
    Ok(())
}

/// Ask the storage helper `layout` places to enroll the history `genesis`
/// begins, with `initial` as the first checkpoint it holds, under the audit
/// enrollment right, asking the user only as `interaction` allows.
///
/// # Errors
///
/// The platform's authority or the helper refuses, or the helper is not
/// reached.
pub(crate) async fn enroll_at_helper(
    owner: &Governance,
    io: &impl ExchangeClock,
    layout: &Layout,
    interaction: sesame_types::v1::AuthorizationInteraction,
    genesis: &AuditGenesis,
    initial: &AuditCheckpoint,
) -> sesame_types::v1::Result<()> {
    crate::v1::storage::installed(owner, layout, interaction)
        .enroll_audit(io.expires(), genesis, initial)
        .await
        .map_err(sesame_types::v1::Error::audit_custody(
            "the storage helper did not enroll this installation's audit history",
        ))
}

/// `sesame audit adopt-helper`: hand the checkpoints this account keeps to
/// the storage helper, enrolling the history there under the audit
/// enrollment right when the helper does not hold it.
///
/// # Errors
///
/// Nothing is provisioned, the helper already holds the checkpoints or is
/// not installed, the profile daemon holds the account's journal, or the
/// handover fails.
pub(crate) async fn cmd_audit_adopt_helper(
    owner: &std::sync::Arc<Governance>,
    layout: &Layout,
    interaction: sesame_types::v1::AuthorizationInteraction,
) -> anyhow::Result<()> {
    use sesame_profile::v1::audit::installed::adopt_helper;
    use sesame_profile::v1::audit::remote::helper_installed;
    use sesame_types::v1::AuditSigner as _;

    let directory = READ.step().directory(layout).await?;
    let files = files(owner, &directory);
    let trust = files
        .load_trust()
        .await?
        .context("no audit log is provisioned; run `sesame init`")?;
    let host = layout.clone();
    anyhow::ensure!(
        READ.step()
            .blocking(move || helper_installed(&host))
            .await?,
        "the storage helper is not installed on this host"
    );
    let authority = files.load_authority().await?.public_key();
    let adopted = adopt_helper(
        owner,
        layout,
        &directory,
        &READ,
        &trust,
        authority,
        async |genesis, initial| {
            enroll_at_helper(owner, &READ.step(), layout, interaction, genesis, initial).await
        },
    )
    .await?;
    println!(
        "{} the storage helper holds the audit checkpoints of installation {}.",
        "OK:".green().bold(),
        adopted.installation_id
    );
    Ok(())
}

/// The decision of [`cmd_audit_verify`], apart from where its inputs come
/// from: `trust` and `genesis` as provisioned, the checkpoint custody
/// retains as `retained` answers, and the log as `read_log` reads it.
/// Custody is held to the provisioned genesis and authority where it is
/// read (`RetainedCheckpoints::read`).
///
/// The log is read after custody has said which checkpoint it retains: a
/// record committed in between is then in the log read, and is no reason to
/// fail. The log is not read for a checkpoint custody does not answer.
async fn verify_against<R: Read + Send + 'static>(
    owner: &Governance,
    io: &impl Steps,
    trust: &InstallationTrust,
    genesis: &AuditGenesis,
    retained: impl AsyncFnOnce() -> sesame_types::v1::Result<AuditCheckpoint>,
    read_log: impl FnOnce() -> anyhow::Result<R> + Send + 'static,
) -> anyhow::Result<(AuditCheckpoint, AuditRecovery)> {
    let checkpoint = retained()
        .await
        .context("custody does not acknowledge the checkpoint it retains")?;
    let log = io.step().blocking(move || Ok(read_log())).await??;
    let recovery = AuthenticatedAuditHead::recover(
        owner,
        io,
        history::HistoryIdentity {
            genesis,
            log_id: trust.log_id,
            installation_id: trust.installation_id,
            authority: genesis.authority.as_array(),
        },
        &checkpoint,
        BufReader::new(log),
    )
    .await
    .context("the log does not reach the checkpoint custody retains")?;
    Ok((checkpoint, recovery))
}

pub(crate) async fn cmd_audit_tail(
    owner: &Governance,
    layout: &Layout,
    count: usize,
    follow: bool,
) -> anyhow::Result<()> {
    let directory = READ.step().directory(layout).await?;
    let log_directory = std::sync::Arc::clone(&directory);
    let Some(file) = READ
        .step()
        .blocking(move || Ok(open_log(&log_directory)))
        .await??
    else {
        println!("{}", "No audit log found.".dimmed());
        return Ok(());
    };
    let mut output = std::io::stdout();
    let mut position = tail(owner, &file, count, &mut output).await?;
    if !follow {
        return Ok(());
    }

    let watch_root = std::sync::Arc::clone(&directory);

    let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(4);
    let watch = move || -> anyhow::Result<_> {
        use notify::{EventKind as NotifyEvent, RecommendedWatcher, RecursiveMode, Watcher};
        let watch_dir = watch_root.path();

        let mut watcher = RecommendedWatcher::new(
            move |res: Result<notify::Event, notify::Error>| match res {
                // A full channel already holds a pending wake-up, which reads
                // every byte appended so far; a closed one means the tail
                // loop has exited.
                Ok(event)
                    if matches!(
                        event.kind,
                        NotifyEvent::Modify(_) | NotifyEvent::Remove(_) | NotifyEvent::Create(_)
                    ) =>
                {
                    if let Err(tokio::sync::mpsc::error::TrySendError::Closed(())) = tx.try_send(())
                    {
                        tracing::debug!("audit tail stopped; change notification dropped");
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("{} audit log watch error: {e}", "WARN:".yellow().bold());
                }
            },
            notify::Config::default(),
        )
        .context("failed to start file watcher")?;
        watcher
            .watch(watch_dir, RecursiveMode::NonRecursive)
            .with_context(|| format!("failed to watch {}", watch_dir.display()))?;
        Ok(watcher)
    };
    let _watcher = READ.step().blocking(move || Ok(watch())).await??;

    // Catch appends between the initial snapshot and watch registration.
    loop {
        position = follow_from(owner, &directory, &file, position, &mut output).await?;
        tokio::select! {
            wake = rx.recv() => wake.context("audit log watcher stopped")?,
            signal = tokio::signal::ctrl_c() => {
                signal.context("failed to wait for Ctrl-C")?;
                break;
            }
        }
    }
    Ok(())
}

/// Count a fixed snapshot first. Even an unbounded requested count retains
/// only one record. Never use a record's unverified sequence as an index.
async fn tail(
    owner: &Governance,
    file: &File,
    count: usize,
    output: &mut impl Write,
) -> anyhow::Result<u64> {
    let mut snapshot = file.try_clone()?;
    let reader = READ
        .step()
        .blocking(move || {
            let size = snapshot.metadata()?.len();
            snapshot.rewind()?;
            Ok(BufReader::new(snapshot.take(size)))
        })
        .await?;
    let mut entries = 0_u64;
    let end = history::inspect(owner, &READ, reader, |_| {
        entries = entries
            .checked_add(1)
            .ok_or_else(|| sesame_types::v1::Error::Other("audit count overflow".into()))?;
        Ok(())
    })
    .await?;
    if count != 0 {
        let skip = entries.saturating_sub(u64::try_from(count)?);
        let shown = display(owner, &READ, file, 0, end, skip, output).await?;
        anyhow::ensure!(shown == end, "audit log changed during display");
    }
    Ok(end)
}

async fn follow_from(
    owner: &Governance,
    directory: &std::sync::Arc<TrustedDirectory>,
    file: &File,
    start: u64,
    output: &mut impl Write,
) -> anyhow::Result<u64> {
    let directory = std::sync::Arc::clone(directory);
    let descriptor = file.try_clone()?;
    let (current, held) = READ
        .step()
        .blocking(move || Ok((open_log(&directory), descriptor.metadata()?)))
        .await?;
    let current = current?.context("audit log disappeared")?;
    let current = READ
        .step()
        .blocking(move || Ok(current.metadata()?))
        .await?;
    anyhow::ensure!(
        (current.dev(), current.ino()) == (held.dev(), held.ino()),
        "audit log replaced"
    );
    display(owner, &READ, file, start, held.len(), 0, output).await
}

async fn display(
    owner: &Governance,
    io: &impl Steps,
    file: &File,
    start: u64,
    end: u64,
    mut skip: u64,
    output: &mut impl Write,
) -> anyhow::Result<u64> {
    let length = end
        .checked_sub(start)
        .context("append-only audit log shrank")?;
    let mut snapshot = file.try_clone()?;
    let reader = io
        .step()
        .blocking(move || {
            snapshot.seek(SeekFrom::Start(start))?;
            Ok(BufReader::new(snapshot.take(length)))
        })
        .await?;
    let consumed = history::inspect(owner, io, reader, |entry| {
        if skip > 0 {
            skip -= 1;
            return Ok(());
        }
        let pretty = serde_json::to_string_pretty(&report::Entry::from(entry))
            .map_err(|_| sesame_types::v1::Error::Other("audit presentation failed".into()))?;
        writeln!(output, "{pretty}\n---")?;
        Ok(())
    })
    .await?;
    start.checked_add(consumed).context("audit offset overflow")
}

#[cfg(test)]
mod tests {
    use sesame_profile::v1::audit::attestation::AuditAuthority;
    use sesame_types::v1::{AuditCheckpoint, AuditGenesis, AuditHash, AuditSigner};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::*;

    /// An installation's provisioned trust, its genesis, and the checkpoint
    /// of its empty history.
    fn installation(seed: u8) -> (InstallationTrust, AuditGenesis, AuditCheckpoint) {
        let authority = AuditAuthority::from_seed(Zeroizing::new([seed; 32]));
        let genesis = AuditGenesis::create(
            AuditHash::Blake3,
            sesame_types::v1::AuditLogId::new(Uuid::new_v4()).expect("a history's identity"),
            sesame_types::v1::InstallationUuid::from_uuid(Uuid::new_v4()),
            &authority,
        )
        .expect("a genesis");
        let checkpoint = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority)
            .expect("its first checkpoint");
        let trust = InstallationTrust {
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            custodian: sesame_types::v1::CustodyHolder::Helper,
            custody_authority: [0xC5; 32].into(),
        };
        assert_ne!(*trust.custody_authority.as_array(), authority.public_key());
        (trust, genesis, checkpoint)
    }

    /// A history is held to the earlier one it names: the same journal is
    /// stated, one that is gone is a warning with the digest to compare,
    /// and one that changed or was never named is an error.
    #[test]
    fn an_earlier_history_is_held_to_what_the_genesis_names() {
        let authority = AuditAuthority::from_seed(Zeroizing::new([1; 32]));
        let (_, first, _) = installation(1);
        let after = AuditGenesis::succeeding(
            AuditHash::Blake3,
            first.log_id,
            first.installation_id,
            Some([0x66; 32]),
            &authority,
        )
        .unwrap();
        assert!(hold_earlier(&first, None).unwrap().is_none());
        assert!(hold_earlier(&first, Some([0x66; 32])).is_err());
        assert!(hold_earlier(&after, Some([0x67; 32])).is_err());
        let held = hold_earlier(&after, Some([0x66; 32])).unwrap().unwrap();
        assert!(held.contains("OK:"), "{held}");
        let gone = hold_earlier(&after, None).unwrap().unwrap();
        assert!(gone.contains("WARN:"), "{gone}");
        assert!(gone.contains(&"66".repeat(32)), "{gone}");
    }

    #[tokio::test]
    async fn failed_partial_and_stalled_journal_queries_never_establish_absence() {
        use crate::v1::child::Probe;
        use tokio::time::Instant;
        let owner = Governance::start();
        let (_, genesis, _) = installation(1);
        for (script, expected) in [
            ("printf private >&2; exit 7", "exit status: 7"),
            ("printf private", "incomplete journal witness"),
            ("exec sleep 60", "timed out"),
        ] {
            let mut command = tokio::process::Command::new("sh");
            command.args(["-c", script]);
            let mut probe = Probe::start(&mut command, "journalctl").unwrap();
            let mut deadline = Instant::now();
            if expected != "timed out" {
                deadline += AUDIT_READ_TIMEOUT;
            }
            let Witnessing::Unread(reason) =
                query_journal(&owner, &mut probe, &genesis, 1, deadline).await
            else {
                panic!("accepted a failed journal query");
            };
            assert!(reason.contains(expected), "{reason}");
            assert!(!reason.contains("private"));
            let _ = probe.reaped();
            assert_eq!(owner.active(), 0);
        }
    }

    /// The log is not read for a history custody does not vouch for.
    fn unread() -> anyhow::Result<&'static [u8]> {
        panic!("the log was read before custody was believed");
    }

    fn refused(verified: anyhow::Result<(AuditCheckpoint, AuditRecovery)>) -> String {
        match verified {
            Ok((_, verified)) => panic!("verified {} records", verified.head.sequence()),
            Err(error) => super::super::diagnostic(&error),
        }
    }

    #[tokio::test]
    async fn a_checkpoint_custody_does_not_acknowledge_is_not_verified_against() {
        let (trust, genesis, _) = installation(1);
        let said = refused(
            verify_against(
                &Governance::start(),
                &RuntimeIo::within(AUDIT_READ_TIMEOUT),
                &trust,
                &genesis,
                async || {
                    Err(sesame_types::v1::Error::Other(
                        "the acknowledgement does not verify".into(),
                    ))
                },
                unread,
            )
            .await,
        );
        assert!(said.contains("does not acknowledge"), "{said}");
        assert!(said.contains("does not verify"), "{said}");
    }

    #[tokio::test]
    async fn an_empty_history_custody_vouches_for_is_verified_and_bytes_past_it_are_a_tail() {
        let owner = Governance::start();
        let io = RuntimeIo::within(AUDIT_READ_TIMEOUT);
        let (trust, genesis, checkpoint) = installation(1);
        let (_, verified) = verify_against(
            &owner,
            &io,
            &trust,
            &genesis,
            async || Ok(checkpoint),
            || Ok(&b""[..]),
        )
        .await
        .expect("an empty history at its genesis checkpoint");
        assert_eq!(verified.head.sequence(), 0);
        assert!(!verified.has_uncommitted_tail);
        let (_, tailed) = verify_against(
            &owner,
            &io,
            &trust,
            &genesis,
            async || Ok(checkpoint),
            // A record's header, cut short.
            || Ok(&b"\x10\0\0"[..]),
        )
        .await
        .expect("a history with bytes past its checkpoint");
        assert!(tailed.has_uncommitted_tail);
    }

    #[tokio::test]
    async fn a_record_caught_mid_write_is_left_for_the_next_read() {
        let owner = Governance::start();
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let directory = std::sync::Arc::new(root.held());
        let name = AuditFile::Log.file_name();
        assert!(open_log(&directory).unwrap().is_none());
        let mut writer = directory.open_append(name).unwrap();
        let file = open_log(&directory).unwrap().unwrap();
        let mut out = Vec::new();
        assert_eq!(tail(&owner, &file, 10, &mut out).await.unwrap(), 0);
        // Whole stored records, linked to nothing: display claims no
        // commitment.
        let record = |sequence: u64| {
            sesame_types::v1::exact::encode_frame(
                &owner.scope::<sesame_types::v1::AuditFrame>(),
                &sesame_profile::v1::AuditEntry::new(
                    sequence,
                    0,
                    sesame_profile::v1::AuditAction::PostureEvaluated {
                        composite: sesame_types::v1::PerMille::try_from(500).unwrap(),
                    },
                    [0; 32],
                    None,
                ),
            )
            .unwrap()
            .stored()
            .to_vec()
        };
        let first = [record(8), record(3)].concat();
        writer.append(&first).unwrap();
        let last = record(5);
        writer.append(&last[..10]).unwrap();
        let position = tail(&owner, &file, 0, &mut out).await.unwrap();
        assert_eq!(position, u64::try_from(first.len()).unwrap());
        assert_eq!(out, b"");
        assert_eq!(tail(&owner, &file, 1, &mut out).await.unwrap(), position);
        assert_eq!(
            follow_from(&owner, &directory, &file, position, &mut out)
                .await
                .unwrap(),
            position
        );
        writer.append(&last[10..]).unwrap();
        let end = follow_from(&owner, &directory, &file, position, &mut out)
            .await
            .unwrap();
        assert_eq!(end, writer.len().unwrap());
        let shown = String::from_utf8(out).unwrap();
        assert_eq!(shown.matches("---\n").count(), 2);
        assert!(shown.contains("\"sequence\": 3"));
        assert!(shown.contains("\"sequence\": 5"));
        assert!(!shown.contains("\"sequence\": 8"));
        writer.truncate(0).unwrap();
        assert!(
            follow_from(&owner, &directory, &file, end, &mut Vec::new())
                .await
                .is_err()
        );
        directory.replace_file(name, &first).unwrap();
        assert!(
            follow_from(&owner, &directory, &file, 0, &mut Vec::new())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn malformed_complete_entries_are_never_echoed() {
        use sesame_types::v1::log_frame::Frame;
        let owner = Governance::start();
        let mut file = tempfile::tempfile().unwrap();
        // A whole record holding a text, one holding no item at all, a
        // header no writer makes, and a header of one byte more than a
        // record's limit (65537, seven zeros) with what follows it.
        let text = Frame::holding(b"\x67private", u64::MAX).unwrap();
        let bytes = Frame::holding(b"private\xff", u64::MAX).unwrap();
        for input in [
            text.stored(),
            bytes.stored(),
            &[0; 8][..],
            b"\x01\0\x01\0\0\0\0\x07private",
        ] {
            file.set_len(0).unwrap();
            file.rewind().unwrap();
            file.write_all(input).unwrap();
            let mut out = Vec::new();
            let error = tail(&owner, &file, usize::MAX, &mut out).await.unwrap_err();
            assert!(!format!("{error:#}").contains("private"));
            assert_eq!(out, b"");
        }
    }
}
