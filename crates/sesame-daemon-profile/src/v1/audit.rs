//! The audit log, opened: its directory in custody, its signing authority
//! and installation trust read from that directory, its checkpoints
//! retained by the storage helper.

use std::fs::File;
use std::os::fd::AsFd;

use anyhow::Context;
use sesame_layout::v1::{AuditFile, Layout};
use sesame_platform_unix::v1::custody::TrustedDirectory;
use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_profile::v1::audit::provisioned::{self, MAX_TRUST_BYTES};
use sesame_profile::v1::audit::recovery::RecoveryArchive;
use sesame_profile::v1::audit::remote::RemoteCustody;
use sesame_profile::v1::audit::writer::{AuditInstallation, AuthenticatedAuditWriter};
use sesame_types::v1::{AgentId, AuditGenesis, AuditHash, AuditSigner};
use uuid::Uuid;

/// The audit writer the daemon records with.
pub(crate) type ProductionAudit = AuthenticatedAuditWriter<File, RemoteCustody>;

/// Open the audit log of `installation_id` where `layout` places it,
/// recording under `agent`, its history hashed under `hash`.
///
/// The signing seed and the installation trust are read, never made: a
/// missing one is an error, so a history is never begun again over one
/// that is absent or unreadable. The helper's retained genesis and
/// checkpoint are held to the provisioned trust before either file is
/// touched.
///
/// # Errors
///
/// When the directory is not this user's alone, the trust or the seed is
/// not provisioned or is another installation's, the helper is not
/// reached or its custody is not the provisioned one, the history is
/// hashed under another algorithm, or recovery fails.
pub(crate) fn open(
    layout: &Layout,
    agent: AgentId,
    installation_id: Uuid,
    hash: AuditHash,
) -> anyhow::Result<ProductionAudit> {
    let directory = provisioned::directory(layout)?;
    let provisioned = provisioned::trust(&directory)?
        .context("the audit installation trust is not provisioned: run `sesame init`")?;
    anyhow::ensure!(
        provisioned.installation_id == installation_id,
        "the audit installation trust is installation {}'s; this installation is {installation_id}",
        provisioned.installation_id
    );
    let seed = provisioned::seed(&directory)?
        .context("the audit signing seed is not provisioned: run `sesame init`")?;
    let authority = AuditAuthority::from_seed(seed);
    let custody = RemoteCustody::installed(layout, installation_id, authority.public_key())
        .context("the audit log's custody is not reached")?;
    let genesis = custody.genesis().clone();
    anyhow::ensure!(
        custody.authority() == provisioned.custody_authority,
        "the helper's custody authority is not the one this installation's audit trust names"
    );
    let installation = AuditInstallation {
        log_id: provisioned.log_id,
        installation_id,
        custody_authority: provisioned.custody_authority,
        hash,
    };
    genesis
        .verify(
            installation.log_id,
            installation_id,
            &authority.public_key(),
        )
        .context("the helper's retained genesis is not this installation's")?;
    publish_genesis(&directory, &genesis)?;
    let records = directory
        .open_append(AuditFile::Log.file_name())?
        .into_file();
    let archive = directory
        .open_append(&AuditFile::recovery_archive_name(
            &Uuid::new_v4().to_string(),
        ))?
        .into_file();
    let archive_directory = File::from(rustix::io::dup(directory.as_fd())?);
    AuthenticatedAuditWriter::recover(
        records,
        RecoveryArchive {
            file: archive,
            directory: &archive_directory,
        },
        custody,
        genesis,
        authority,
        installation,
        Some(agent),
    )
    .context("the audit log is not recovered")
}

/// Publish `genesis`, which the caller has held to the provisioned trust,
/// as `AuditFile::Genesis`. The read and the publication are under the
/// directory's lock; a published genesis that differs is an error and is
/// left as it is.
fn publish_genesis(directory: &TrustedDirectory, genesis: &AuditGenesis) -> anyhow::Result<()> {
    directory
        .reconcile_file(
            AuditFile::Genesis.file_name(),
            MAX_TRUST_BYTES,
            |existing| -> anyhow::Result<_> {
                if let Some(bytes) = existing {
                    let retained: AuditGenesis = serde_json::from_slice(bytes)?;
                    anyhow::ensure!(
                        serde_json::to_vec(&retained)? == serde_json::to_vec(genesis)?,
                        "the published audit genesis is not the one the helper retains"
                    );
                    Ok(None)
                } else {
                    Ok(Some(serde_json::to_vec(genesis)?))
                }
            },
        )
        .map_err(|error| anyhow::anyhow!("the audit genesis is not published: {error}"))?;
    Ok(())
}

#[cfg(test)]
mod publication_tests;
