//! The audit log, opened: its directory in custody, its signing authority
//! and installation trust read from that directory, its checkpoints
//! retained by the custody that trust records.

use std::fs::File;
use std::sync::Arc;

use anyhow::Context;
use sesame_layout::v1::{AuditFile, Layout};
use sesame_platform_unix::v1::custody::{ReconcileError, TrustedDirectory};
#[cfg(test)]
use sesame_profile::v1::audit::attestation::AuditAuthority;
use sesame_profile::v1::audit::installed::InstalledCustody;
use sesame_profile::v1::audit::provisioned::{self, AuditIo, RuntimeIo, StepBudget, Steps};
use sesame_profile::v1::audit::writer::{AuditInstallation, AuthenticatedAuditWriter};
use sesame_types::v1::AUDIT_CUSTODY_EXCHANGE_TIMEOUT;
use sesame_types::v1::exact::driver::Governance;
use sesame_types::v1::{
    AgentId, AuditCustodyFloor, AuditGenesis, AuditHash, AuditMeters, AuditSigner, Minimum,
};
use uuid::Uuid;

/// The audit writer the daemon records with.
pub(crate) type ProductionAudit = AuthenticatedAuditWriter<File, InstalledCustody>;

pub(crate) fn daemon_io() -> StepBudget {
    StepBudget(AUDIT_CUSTODY_EXCHANGE_TIMEOUT)
}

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
pub(crate) async fn open(
    owner: &Arc<Governance>,
    layout: &Layout,
    agent: AgentId,
    installation_id: Uuid,
    hash: AuditHash,
    floor: &Minimum<AuditCustodyFloor>,
) -> anyhow::Result<(ProductionAudit, AuditMeters)> {
    let io = daemon_io();
    let directory = io.step().directory(layout).await?;
    let files = provisioned::Provisioning {
        owner,
        directory: &directory,
        io: io.step(),
    };
    let provisioned = files
        .load_trust()
        .await?
        .context("the audit installation trust is not provisioned: run `sesame init`")?;
    anyhow::ensure!(
        provisioned.installation_id == installation_id,
        "the audit installation trust is installation {}'s; this installation is {installation_id}",
        provisioned.installation_id
    );
    let authority = files.load_authority().await?;
    let custody = InstalledCustody::open(
        owner,
        layout,
        &directory,
        &io,
        &provisioned,
        authority.public_key(),
    )
    .await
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
    let genesis = custody.genesis();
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
    publish_genesis(owner, &directory, genesis, io.step()).await?;
    let tail = custody.unattended_tail();
    let meters = custody.meters();
    let writer = custody
        .writer(&directory, &io, authority, installation, Some(agent), tail)
        .await
        .context("the audit log is not recovered")?;
    Ok((writer, meters))
}

/// Publish `genesis`, which the caller has held to the provisioned trust,
/// as `AuditFile::Genesis`. Verify the snapshot outside the lock, then
/// compare its exact bytes under the publication lock. A concurrent change
/// invalidates the decision and leaves the current file untouched.
async fn publish_genesis(
    owner: &Governance,
    directory: &Arc<TrustedDirectory>,
    genesis: &AuditGenesis,
    io: RuntimeIo,
) -> anyhow::Result<()> {
    io.check()?;
    let scope = owner.scope::<AuditGenesis>();
    let limit = scope.file_bytes();
    let name = AuditFile::Genesis.file_name();
    let reader = Arc::clone(directory);
    let snapshot = io
        .blocking(move || Ok(reader.read_file(name, limit)))
        .await
        .context("audit genesis read interrupted")??;
    let replacement = scope
        .run(io.deadline(), |turn| -> anyhow::Result<_> {
            if let Some(bytes) = &snapshot {
                let retained: AuditGenesis = sesame_types::v1::archive::decode_local(turn, bytes)?;
                anyhow::ensure!(
                    &retained == genesis,
                    "the published audit genesis is not the one custody retains"
                );
                Ok(None)
            } else {
                Ok(Some(sesame_types::v1::archive::encode_public(
                    turn, genesis,
                )?))
            }
        })
        .await??;
    let directory = Arc::clone(directory);
    io.blocking(move || {
        Ok(
            directory.reconcile_file(name, limit, |existing| -> anyhow::Result<_> {
                io.check()?;
                // An identical first publication by another writer also satisfies
                // the decision. Never restore a removed or substituted snapshot.
                anyhow::ensure!(
                    existing == snapshot.as_deref()
                        || (snapshot.is_none() && existing == replacement.as_deref()),
                    "the audit genesis changed during publication"
                );
                Ok(replacement)
            }),
        )
    })
    .await
    .context("audit genesis worker interrupted")?
    .map_err(|error| match error {
        ReconcileError::Decide(cause) => cause,
        ReconcileError::Custody(cause) => anyhow::Error::new(cause),
    })
    .context("the audit genesis is not published")?;
    Ok(())
}

#[cfg(test)]
mod publication_tests;
