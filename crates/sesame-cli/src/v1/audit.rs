//! `sesame audit`: verify the audit log against what is held apart from
//! it, and print its records.

use anyhow::Context;
use owo_colors::OwoColorize;
use sesame_layout::v1::{AuditFile, Layout};
use sesame_profile::v1::audit::history::{AuditRecovery, AuthenticatedAuditHead};
use sesame_profile::v1::audit::provisioned::{self, InstallationTrust};
use sesame_profile::v1::audit::remote::RemoteCustody;
use sesame_profile::v1::audit::writer::CheckpointCustody;
use sesame_types::v1::{AuditCheckpoint, AuditGenesis};

/// The audit log is at most this large to be verified in one piece.
const MAX_AUDIT_BYTES: u64 = 1 << 30;

/// `sesame audit verify`.
///
/// The log's own contents prove only that its records link to one
/// another. That it is this installation's history, whole and not rolled
/// back, is proved against what the log's writer does not hold alone: the
/// trust `sesame init` provisioned, the genesis it names, and the latest
/// checkpoint the storage helper's custody retains, acknowledged under the
/// custody authority that trust names.
///
/// # Errors
///
/// Nothing is provisioned, the trust is another installation's, custody is
/// not reached or is not the provisioned one, or the log does not reach the
/// checkpoint custody retains.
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
    let mut custody = RemoteCustody::installed(layout, trust.installation_id, genesis.authority)
        .context("the audit log's custody is not reached")?;
    // What custody holds, taken before it is asked for its checkpoint (a
    // request on the same session).
    let held_genesis = custody.genesis().clone();
    let held_authority = custody.authority();
    let recovery = verify_against(
        &trust,
        &genesis,
        (&held_genesis, held_authority),
        || Ok(custody.retained()?),
        || {
            directory
                .read_file(AuditFile::Log.file_name(), MAX_AUDIT_BYTES)
                .context("the audit log is not read")?
                .context("the audit log is absent while custody retains its history")
        },
    )?;
    println!(
        "{} {} entries verified against the checkpoint independent custody retains.",
        "OK:".green().bold(),
        recovery.head.sequence()
    );
    if recovery.has_uncommitted_tail {
        println!(
            "{} the log has bytes after its last committed record; they are not part of the history.",
            "note:".yellow().bold()
        );
    }
    Ok(())
}

/// The decision of [`cmd_audit_verify`], apart from where its inputs come
/// from: `trust` and `genesis` as provisioned, custody's retained genesis
/// and authority as `held`, its acknowledged checkpoint as `retained`
/// answers, and the log as `read_log` reads it.
///
/// The log is read after custody has said which checkpoint it retains: a
/// record committed in between is then in the log read, and is no reason to
/// fail. Custody that is not the provisioned one is not asked further, and
/// the log is not read for it.
fn verify_against(
    trust: &InstallationTrust,
    genesis: &AuditGenesis,
    held: (&AuditGenesis, [u8; 32]),
    retained: impl FnOnce() -> anyhow::Result<AuditCheckpoint>,
    read_log: impl FnOnce() -> anyhow::Result<Vec<u8>>,
) -> anyhow::Result<AuditRecovery> {
    let (held_genesis, held_authority) = held;
    anyhow::ensure!(
        held_genesis == genesis,
        "custody holds another genesis than this installation's"
    );
    anyhow::ensure!(
        held_authority == trust.custody_authority,
        "custody answers under another authority than the one provisioned"
    );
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
            custody_authority: [0xC5; 32],
        };
        assert_ne!(trust.custody_authority, authority.public_key());
        (trust, genesis, checkpoint)
    }

    /// The log is not read for a history custody does not vouch for.
    fn unread() -> anyhow::Result<Vec<u8>> {
        panic!("the log was read before custody was believed");
    }

    /// Custody's checkpoint is not asked for while custody is not believed.
    fn unasked() -> anyhow::Result<AuditCheckpoint> {
        panic!("custody was asked for its checkpoint before it was believed");
    }

    fn refused(verified: anyhow::Result<AuditRecovery>) -> String {
        match verified {
            Ok(verified) => panic!("verified {} records", verified.head.sequence()),
            Err(error) => format!("{error:#}"),
        }
    }

    #[test]
    fn another_installations_genesis_in_custody_is_not_this_ones_history() {
        let (trust, genesis, _) = installation(1);
        let (_, anothers, _) = installation(2);
        let said = refused(verify_against(
            &trust,
            &genesis,
            (&anothers, trust.custody_authority),
            unasked,
            unread,
        ));
        assert!(said.contains("another genesis"), "{said}");
    }

    #[test]
    fn custody_under_an_authority_that_was_not_provisioned_is_not_believed() {
        let (trust, genesis, _) = installation(1);
        let said = refused(verify_against(
            &trust,
            &genesis,
            (&genesis, [0xEE; 32]),
            unasked,
            unread,
        ));
        assert!(said.contains("another authority"), "{said}");
    }

    #[test]
    fn a_checkpoint_custody_does_not_acknowledge_is_not_verified_against() {
        let (trust, genesis, _) = installation(1);
        let said = refused(verify_against(
            &trust,
            &genesis,
            (&genesis, trust.custody_authority),
            || anyhow::bail!("the acknowledgement does not verify"),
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
            (&genesis, trust.custody_authority),
            || Ok(checkpoint.clone()),
            || Ok(Vec::new()),
        )
        .expect("an empty history at its genesis checkpoint");
        assert_eq!(verified.head.sequence(), 0);
        assert!(!verified.has_uncommitted_tail);
        let tailed = verify_against(
            &trust,
            &genesis,
            (&genesis, trust.custody_authority),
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
