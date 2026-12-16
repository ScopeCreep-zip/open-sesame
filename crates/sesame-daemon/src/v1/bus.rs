//! A daemon's session with the bus and its lifecycle announcements.

use anyhow::Context;
use sesame_bus::v1::carried::Refusal;
use sesame_bus::v1::dialler::{Attempts, Dialler, Owed};
use sesame_layout::v1::Layout;
use sesame_types::v1::{Confinement, Daemon, DaemonAnnouncement, Event, Reply, SecurityLevel};

/// A daemon on the bus: which daemon (its name is its principal and its
/// keypair's), its version, and its capabilities.
#[derive(Debug, Clone, Copy)]
pub struct DaemonIdentity {
    pub daemon: Daemon,
    pub version: &'static str,
    pub capabilities: &'static [&'static str],
}

/// This process's incarnation: made on first use and the same for the
/// process's life, so every announcement the process sends states it.
fn incarnation() -> uuid::Uuid {
    static INCARNATION: std::sync::OnceLock<uuid::Uuid> = std::sync::OnceLock::new();
    *INCARNATION.get_or_init(uuid::Uuid::new_v4)
}

impl DaemonIdentity {
    /// What the daemon announces of itself, confined by `confinement`
    /// (what [`crate::v1::confine`] applied), as this process, with the
    /// process enforcement `confine` read.
    ///
    /// # Panics
    ///
    /// Before [`crate::v1::confine`] has run.
    #[must_use]
    pub fn announcement(&self, confinement: Confinement) -> DaemonAnnouncement {
        DaemonAnnouncement {
            incarnation: incarnation(),
            version: self.version.to_owned(),
            capabilities: self.capabilities.iter().map(|&c| c.to_owned()).collect(),
            confinement,
            process: crate::v1::enforcement::process_enforcement().clone(),
        }
    }
}

/// Join the bus as `identity`'s daemon, under the key the hub issued it:
/// tried as a daemon started beside the hub is
/// (`Attempts::BESIDE_THE_HUB`), each attempt reading the hub's endpoint and
/// the daemon's key anew. The session follows the daemon's key through
/// every rotation.
///
/// # Errors
///
/// When the hub's endpoint or the daemon's key cannot be read (the profile
/// daemon is not running), or the hub admits no session under that key.
pub async fn connect_bus(layout: &Layout, identity: &DaemonIdentity) -> anyhow::Result<Dialler> {
    Dialler::join(layout, identity.daemon.into(), Attempts::BESIDE_THE_HUB)
        .await
        .with_context(|| format!("{} did not join the bus", identity.daemon))
}

/// Announce that `identity`'s daemon started (`DaemonStarted`), confined by
/// `confinement`. The session keeps the announcement and publishes it
/// again after each key rotation, under the daemon id of the rotated key.
/// A failed publication is logged: the hub's status then lists the daemon
/// without its confinement.
pub async fn announce_started(
    client: &Dialler,
    identity: &DaemonIdentity,
    confinement: Confinement,
) {
    if let Err(error) = client
        .announce_started(identity.announcement(confinement))
        .await
    {
        tracing::warn!(event = "DaemonStarted", %error, "bus publish failed");
    }
}

/// Give `reply` as the answer `owed`. An answer the session does not take
/// (it ended, or the reply is larger than a message) is logged with the
/// reply's name: the session tells the asker its request went unanswered.
pub async fn answer(owed: Owed, reply: &Reply) {
    if let Err(error) = owed.reply(reply).await {
        tracing::warn!(reply = reply.name(), %error, "a request's answer was not taken by the session");
    }
}

/// Refuse the request `owed` an answer, for `refusal`, with `detail` for
/// whoever reads the asker's error: the answer to a request this daemon
/// serves and could not carry out. A refusal the session does not take is
/// logged: the session tells the asker its request went unanswered.
pub async fn refuse(owed: Owed, refusal: Refusal, detail: &str) {
    if let Err(error) = owed.refuse(refusal, detail).await {
        tracing::warn!(%refusal, %error, "a request's refusal was not taken by the session");
    }
}

/// Tell the hub `event` at `level`. A failed publication is logged with the
/// event's name: its subscribers and the hub's record do not have it.
pub async fn tell(client: &Dialler, event: &Event, level: SecurityLevel) {
    if let Err(error) = client.publish(event, level).await {
        tracing::warn!(event = event.name(), %error, "bus publish failed");
    }
}

/// Announce that the daemon is stopping. A failed publication is logged.
pub async fn announce_stopped(client: &Dialler) {
    if let Err(error) = client.announce_stopped("shutdown").await {
        tracing::warn!(event = "DaemonStopped", %error, "bus publish failed");
    }
}
