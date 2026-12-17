//! The audit log, opened: its directory in custody, its signing authority
//! and installation trust read from that directory, its checkpoints
//! retained by the custody that trust records.

use std::fs::File;

use anyhow::Context;
use sesame_layout::v1::{AuditFile, Layout};
use sesame_platform_unix::v1::custody::TrustedDirectory;
use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_profile::v1::audit::installed::InstalledCustody;
use sesame_profile::v1::audit::provisioned::{self, MAX_TRUST_BYTES};
use sesame_profile::v1::audit::writer::{AuditInstallation, AuthenticatedAuditWriter};
use sesame_types::v1::{
    AgentId, AuditCustodyFloor, AuditGenesis, AuditHash, AuditMeters, AuditSigner, Minimum,
};
use uuid::Uuid;

/// The audit writer the daemon records with.
pub(crate) type ProductionAudit = AuthenticatedAuditWriter<File, InstalledCustody>;

/// Open the audit log of `installation_id` where `layout` places it,
/// recording under `agent`, its history hashed under `hash`, its custody
/// held to the configured `floor`. With it, the meters of the custody's
/// connections, which the daemon's status reports.
///
/// The signing seed and the installation trust are read, never made: a
/// missing one is an error, so a history is never begun again over one
/// that is absent or unreadable. The custody the trust records is the one
/// opened, and its retained genesis and checkpoint are held to the trust
/// before either file is touched. A custody the account keeps is warned
/// of at each start, and a log that runs past its checkpoint is refused,
/// not truncated (`InstalledCustody::unattended_tail`).
///
/// # Errors
///
/// When the directory is not this user's alone, the trust or the seed is
/// not provisioned or is another installation's, the recorded custody is
/// not reached or is not the provisioned one or is below the floor, the
/// history is hashed under another algorithm, or recovery fails.
pub(crate) fn open(
    layout: &Layout,
    agent: AgentId,
    installation_id: Uuid,
    hash: AuditHash,
    floor: &Minimum<AuditCustodyFloor>,
) -> anyhow::Result<(ProductionAudit, AuditMeters)> {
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
    let custody = InstalledCustody::open(layout, &directory, &provisioned, authority.public_key())
        .context("the audit log's custody is not opened")?;
    let standing = custody.standing();
    standing
        .hold(floor)
        .map_err(|below| anyhow::anyhow!(below))?;
    let witness = custody
        .witness()
        .map(|witness| witness.socket().display().to_string());
    let witness = witness.as_deref().unwrap_or("none");
    match standing.undetected() {
        None => tracing::info!(
            audit = "custody",
            event_type = "audit-custody-opened",
            holder = %standing.holder,
            witness,
            floor = %floor.level(),
            "audit custody opened"
        ),
        Some(undetected) => tracing::warn!(
            audit = "custody",
            event_type = "audit-custody-opened",
            holder = %standing.holder,
            witness,
            floor = %floor.level(),
            undetected,
            "audit custody opened"
        ),
    }
    let genesis = custody.genesis().clone();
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
        .context("the custody's retained genesis is not this installation's")?;
    publish_genesis(&directory, &genesis)?;
    let tail = custody.unattended_tail();
    let meters = custody.meters();
    let writer = custody
        .writer(&directory, authority, installation, Some(agent), tail)
        .context("the audit log is not recovered")?;
    Ok((writer, meters))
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
                        "the published audit genesis is not the one custody retains"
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
