//! `sesame audit`: verify the audit log against what is held apart from
//! it, and print its records.

use crate::v1::style::Paint as _;
use anyhow::Context;
use sesame_layout::v1::{AuditFile, Layout};
use sesame_profile::v1::audit::history::{AuditRecovery, AuthenticatedAuditHead};
use sesame_profile::v1::audit::installed::{
    JournalWitness, RetainedCheckpoints, WitnessReport, Witnessed, witness_query,
};
use sesame_profile::v1::audit::provisioned::{self, InstallationTrust};
use sesame_types::v1::{AuditCheckpoint, AuditCustody, AuditGenesis};

/// The audit log is at most this large to be verified in one piece.
const MAX_AUDIT_BYTES: u64 = 1 << 30;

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
pub(crate) fn cmd_audit_verify(layout: &Layout) -> anyhow::Result<()> {
    let directory = provisioned::directory(layout)?;
    let Some(trust) = provisioned::trust(&directory)? else {
        println!(
            "{}",
            "No audit log is provisioned; run `sesame init`.".dimmed()
        );
        return Ok(());
    };
    let genesis = provisioned::genesis(&directory)?.context(
        "the audit genesis is not published; the profile daemon publishes it when it opens the log",
    )?;
    let installation = sesame_config::v1::load_installation(layout)?
        .context("no installation identity; run `sesame init`")?;
    anyhow::ensure!(
        trust.installation_id == installation.id,
        "the audit trust is installation {}'s; this installation is {}",
        trust.installation_id,
        installation.id
    );
    let witnessing = witnessing(layout, &genesis)?;
    let mut custody = RetainedCheckpoints::read(layout, &directory, &trust, &genesis)
        .context("the audit log's custody is not read")?;
    let mut head = None;
    let recovery = verify_against(
        &trust,
        &genesis,
        || {
            let retained = custody.head()?;
            head = Some(retained.clone());
            Ok(retained)
        },
        || {
            directory
                .read_file(AuditFile::Log.file_name(), MAX_AUDIT_BYTES)
                .context("the audit log is not read")?
                .context("the audit log is absent while custody retains its history")
        },
    )?;
    let head = head.context("custody was not asked for its checkpoint")?;
    let witness = witnessing.hold(&head, &mut custody)?;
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
    match &witness {
        Witness::None => {}
        Witness::Unread(why) => println!(
            "{} the system journal's witness is not read: {why}",
            "WARN:".yellow().bold()
        ),
        Witness::Held(report) => {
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
fn witnessing(layout: &Layout, genesis: &AuditGenesis) -> anyhow::Result<Witnessing> {
    if !JournalWitness::available(layout)? {
        return Ok(Witnessing::None);
    }
    let uid = sesame_platform_unix::v1::process::effective_uid();
    let journal = match std::process::Command::new("journalctl")
        .args(witness_query(genesis, uid))
        .output()
    {
        Ok(output) if output.status.success() => output.stdout,
        Ok(output) => {
            return Ok(Witnessing::Unread(format!(
                "journalctl exited {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Err(error) => {
            return Ok(Witnessing::Unread(format!(
                "journalctl is not run: {error}"
            )));
        }
    };
    Ok(Witnessing::Read(Witnessed::read(
        &String::from_utf8_lossy(&journal),
        genesis,
        uid,
    )))
}

impl Witnessing {
    /// Hold the history whose retained checkpoint is `head`, read from
    /// `custody` after this was read, to what the journal witnessed.
    ///
    /// # Errors
    ///
    /// The journal witnessed a checkpoint the history does not hold: the
    /// history was rolled back or rewritten.
    fn hold(
        self,
        head: &AuditCheckpoint,
        custody: &mut RetainedCheckpoints,
    ) -> anyhow::Result<Witness> {
        Ok(match self {
            Self::None => Witness::None,
            Self::Unread(why) => Witness::Unread(why),
            Self::Read(witnessed) => Witness::Held(
                witnessed
                    .hold(head, |sequence| custody.at(sequence))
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
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn cmd_audit_recover(layout: &Layout) -> anyhow::Result<()> {
    use sesame_profile::v1::audit::attestation::AuditAuthority;
    use sesame_profile::v1::audit::installed::InstalledCustody;
    use sesame_profile::v1::audit::recovery::UncommittedTail;
    use sesame_profile::v1::audit::writer::AuditInstallation;
    use sesame_types::v1::AuditSigner as _;

    let directory = provisioned::directory(layout)?;
    let trust = provisioned::trust(&directory)?
        .context("no audit log is provisioned; run `sesame init`")?;
    let genesis =
        provisioned::genesis(&directory)?.context("the audit genesis is not published")?;
    let seed = provisioned::seed(&directory)?
        .context("the audit signing seed is not provisioned; run `sesame init`")?;
    let authority = AuditAuthority::from_seed(seed);
    let hash = sesame_config::v1::load_config(layout)?
        .crypto()
        .context("invalid [crypto] configuration")?
        .audit_hash;

    let witnessing = witnessing(layout, &genesis)?;
    let mut retained = RetainedCheckpoints::read(layout, &directory, &trust, &genesis)
        .context("the audit log's custody is not read")?;
    let head = retained.head()?;
    match witnessing.hold(&head, &mut retained)? {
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

    let custody = InstalledCustody::open(layout, &directory, &trust, authority.public_key())
        .context("the audit log's custody is not opened")?;
    let installation = AuditInstallation {
        log_id: trust.log_id,
        installation_id: trust.installation_id,
        custody_authority: trust.custody_authority,
        hash,
    };
    let writer = custody
        .writer(
            &directory,
            authority,
            installation,
            None,
            UncommittedTail::Remove,
        )
        .context("the audit log is not recovered")?;
    println!(
        "{} the audit log ends at its retained checkpoint, sequence {}; a log that ran past it \
         is kept as it was beside it, in a recovery archive.",
        "OK:".green().bold(),
        writer.sequence()
    );
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn cmd_audit_recover(_layout: &Layout) -> anyhow::Result<()> {
    anyhow::bail!("the audit log's custody is not implemented on this platform")
}

/// Ask the storage helper `layout` places to enroll the history `genesis`
/// begins, with `initial` as the first checkpoint it holds, under the audit
/// enrollment right, asking the user only as `interaction` allows.
///
/// # Errors
///
/// The platform's authority or the helper refuses, or the helper is not
/// reached.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn enroll_at_helper(
    layout: &Layout,
    interaction: sesame_types::v1::AuthorizationInteraction,
    genesis: &AuditGenesis,
    initial: &AuditCheckpoint,
) -> sesame_types::v1::Result<()> {
    crate::v1::storage::installed(layout, interaction)
        .enroll_audit(genesis, initial)
        .map_err(|error| {
            sesame_types::v1::Error::Other(format!(
                "the storage helper did not enroll this installation's audit history: {error}"
            ))
        })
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
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn cmd_audit_adopt_helper(
    layout: &Layout,
    interaction: sesame_types::v1::AuthorizationInteraction,
) -> anyhow::Result<()> {
    use sesame_profile::v1::audit::attestation::AuditAuthority;
    use sesame_profile::v1::audit::installed::adopt_helper;
    use sesame_profile::v1::audit::remote::helper_installed;
    use sesame_types::v1::AuditSigner as _;

    let directory = provisioned::directory(layout)?;
    let trust = provisioned::trust(&directory)?
        .context("no audit log is provisioned; run `sesame init`")?;
    anyhow::ensure!(
        helper_installed(layout)?,
        "the storage helper is not installed on this host"
    );
    let seed = provisioned::seed(&directory)?
        .context("the audit signing seed is not provisioned; run `sesame init`")?;
    let authority = AuditAuthority::from_seed(seed).public_key();
    let adopted = adopt_helper(layout, &directory, &trust, authority, |genesis, initial| {
        enroll_at_helper(layout, interaction, genesis, initial)
    })?;
    println!(
        "{} the storage helper holds the audit checkpoints of installation {}.",
        "OK:".green().bold(),
        adopted.installation_id
    );
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn cmd_audit_adopt_helper(
    _layout: &Layout,
    _interaction: sesame_types::v1::AuthorizationInteraction,
) -> anyhow::Result<()> {
    anyhow::bail!("this platform has no storage helper")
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
fn verify_against(
    trust: &InstallationTrust,
    genesis: &AuditGenesis,
    retained: impl FnOnce() -> sesame_types::v1::Result<AuditCheckpoint>,
    read_log: impl FnOnce() -> anyhow::Result<Vec<u8>>,
) -> anyhow::Result<AuditRecovery> {
    let checkpoint =
        retained().context("custody does not acknowledge the checkpoint it retains")?;
    let log = read_log()?;
    AuthenticatedAuditHead::recover(
        genesis,
        trust.log_id,
        trust.installation_id,
        &genesis.authority,
        &checkpoint,
        &mut log.as_slice(),
    )
    .context("the log does not reach the checkpoint custody retains")
}

pub(crate) async fn cmd_audit_tail(
    layout: &Layout,
    count: usize,
    follow: bool,
) -> anyhow::Result<()> {
    let audit_path = layout.audit_file(AuditFile::Log)?;
    let contents = match std::fs::read(&audit_path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("{}", "No audit log found.".dimmed());
            return Ok(());
        }
        Err(e) => {
            return Err(e).with_context(|| format!("failed to read {}", audit_path.display()));
        }
    };

    // Only complete lines: an entry caught mid-write is printed whole by the
    // follow loop.
    let complete = complete_lines(&contents);
    let text = String::from_utf8_lossy(complete);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    for line in &lines[lines.len().saturating_sub(count)..] {
        print_audit_entry(line);
    }

    if !follow {
        return Ok(());
    }

    // Resume after the complete lines read, not at the current file length,
    // so neither appends between the read and the watch nor the remainder of
    // a partial entry are skipped.
    let mut last_len = u64::try_from(complete.len()).context("audit log length exceeds u64")?;
    let watch_dir = audit_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("audit log {} has no parent", audit_path.display()))?
        .to_path_buf();

    let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(4);
    let _watcher = {
        use notify::{EventKind as NotifyEvent, RecommendedWatcher, RecursiveMode, Watcher};

        let mut watcher = RecommendedWatcher::new(
            move |res: Result<notify::Event, notify::Error>| match res {
                // A full channel already holds a pending wake-up, which reads
                // every byte appended so far; a closed one means the tail
                // loop has exited.
                Ok(event) if matches!(event.kind, NotifyEvent::Modify(_)) => {
                    if let Err(tokio::sync::mpsc::error::TrySendError::Closed(())) = tx.try_send(())
                    {
                        tracing::debug!("audit tail stopped; change notification dropped");
                    }
                }
                Ok(_) => {}
                Err(e) => eprintln!("{} audit log watch error: {e}", "WARN:".yellow().bold()),
            },
            notify::Config::default(),
        )
        .context("failed to start file watcher")?;
        watcher
            .watch(&watch_dir, RecursiveMode::NonRecursive)
            .with_context(|| format!("failed to watch {}", watch_dir.display()))?;
        watcher
    };

    loop {
        tokio::select! {
            Some(()) = rx.recv() => {
                let new_len = std::fs::metadata(&audit_path)
                    .with_context(|| format!("failed to stat {}", audit_path.display()))?
                    .len();
                anyhow::ensure!(
                    new_len >= last_len,
                    "{} shrank from {last_len} to {new_len} bytes: the audit log is append-only",
                    audit_path.display()
                );
                if new_len > last_len {
                    use std::io::{Read, Seek, SeekFrom};
                    let mut f = std::fs::File::open(&audit_path)
                        .with_context(|| format!("failed to open {}", audit_path.display()))?;
                    f.seek(SeekFrom::Start(last_len))
                        .with_context(|| format!("failed to seek {}", audit_path.display()))?;
                    let mut buf = Vec::new();
                    f.read_to_end(&mut buf)
                        .with_context(|| format!("failed to read {}", audit_path.display()))?;
                    // Only complete lines: an entry caught mid-write is
                    // read whole on the next change.
                    let complete = complete_lines(&buf);
                    last_len += u64::try_from(complete.len()).context("audit chunk exceeds u64")?;
                    for line in String::from_utf8_lossy(complete)
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                    {
                        print_audit_entry(line);
                    }
                }
            }
            signal = tokio::signal::ctrl_c() => {
                signal.context("failed to wait for Ctrl-C")?;
                break;
            }
        }
    }
    Ok(())
}

/// The prefix of `buf` through its last newline: the lines written in full.
fn complete_lines(buf: &[u8]) -> &[u8] {
    buf.iter()
        .rposition(|&b| b == b'\n')
        .map_or(&[], |last| &buf[..=last])
}

/// One audit entry pretty-printed; a line that is not JSON is printed as
/// it is (`sesame audit verify` reports it).
fn print_audit_entry(line: &str) {
    match serde_json::from_str::<serde_json::Value>(line)
        .and_then(|entry| serde_json::to_string_pretty(&entry))
    {
        Ok(pretty) => {
            println!("{pretty}");
            println!("---");
        }
        Err(_) => println!("{line}"),
    }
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
            Uuid::new_v4(),
            Uuid::new_v4(),
            &authority,
        )
        .expect("a genesis");
        let checkpoint = AuditCheckpoint::create(&genesis, 0, genesis.digest(), &authority)
            .expect("its first checkpoint");
        let trust = InstallationTrust {
            log_id: genesis.log_id,
            installation_id: genesis.installation_id,
            custodian: sesame_types::v1::CustodyHolder::Helper,
            custody_authority: [0xC5; 32],
        };
        assert_ne!(trust.custody_authority, authority.public_key());
        (trust, genesis, checkpoint)
    }

    /// The log is not read for a history custody does not vouch for.
    fn unread() -> anyhow::Result<Vec<u8>> {
        panic!("the log was read before custody was believed");
    }

    fn refused(verified: anyhow::Result<AuditRecovery>) -> String {
        match verified {
            Ok(verified) => panic!("verified {} records", verified.head.sequence()),
            Err(error) => format!("{error:#}"),
        }
    }

    #[test]
    fn a_checkpoint_custody_does_not_acknowledge_is_not_verified_against() {
        let (trust, genesis, _) = installation(1);
        let said = refused(verify_against(
            &trust,
            &genesis,
            || {
                Err(sesame_types::v1::Error::Other(
                    "the acknowledgement does not verify".into(),
                ))
            },
            unread,
        ));
        assert!(said.contains("does not acknowledge"), "{said}");
        assert!(said.contains("does not verify"), "{said}");
    }

    #[test]
    fn an_empty_history_custody_vouches_for_is_verified_and_bytes_past_it_are_a_tail() {
        let (trust, genesis, checkpoint) = installation(1);
        let verified = verify_against(
            &trust,
            &genesis,
            || Ok(checkpoint.clone()),
            || Ok(Vec::new()),
        )
        .expect("an empty history at its genesis checkpoint");
        assert_eq!(verified.head.sequence(), 0);
        assert!(!verified.has_uncommitted_tail);
        let tailed = verify_against(
            &trust,
            &genesis,
            || Ok(checkpoint.clone()),
            || Ok(b"{\"partial\"".to_vec()),
        )
        .expect("a history with bytes past its checkpoint");
        assert!(tailed.has_uncommitted_tail);
    }

    #[test]
    fn a_line_caught_mid_write_is_left_for_the_next_read() {
        assert_eq!(complete_lines(b"{\"a\":1}\n{\"b\""), b"{\"a\":1}\n");
        assert_eq!(complete_lines(b"{\"a\":1}\n"), b"{\"a\":1}\n");
        assert_eq!(complete_lines(b"{\"partial\""), b"");
        assert_eq!(complete_lines(b""), b"");
    }
}
