//! Why the helper did not run, or did not reload, an account's daemon as a
//! service of the system's service manager. Each class is answered with its
//! own wire code (`session::service_error`).

use sesame_platform_linux::v1::peer::PeerError;
use sesame_platform_linux_bus::v1::systemd::UnitError;
use sesame_platform_unix::v1::account::AccountError;
use sesame_storage_engine::v1::authentication::AuthorizationError;
use sesame_types::v1::Daemon;

/// A refusal or failure of a service request.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    /// The platform's authority did not grant the service right.
    #[error("service authorization failed")]
    Authorization(#[source] AuthorizationError),
    /// The asker's process ended or changed its credentials since it
    /// connected.
    #[error("the asker's process could not be verified")]
    Peer(#[from] PeerError),
    /// Root asks: a daemon is an account's, and root's services are the
    /// system's own units.
    #[error("root runs no daemon through the helper")]
    Root,
    /// The account database has no entry, or no home directory, for the
    /// asker's uid.
    #[error("the account database names no home directory for uid {uid}")]
    NoAccount { uid: u32 },
    /// The account database could not be read.
    #[error("the account database could not be read")]
    Account(#[from] AccountError),
    /// The daemon's executable is not installed beside the helper's own:
    /// another package's, or a user's own installation.
    #[error(
        "{daemon} is not installed beside the storage helper ({directory}); the helper runs \
         the executables of its own installation alone"
    )]
    NotInstalled { daemon: Daemon, directory: String },
    /// The helper's own executable has no directory to look beside it in.
    #[error("the storage helper's own executable is not located")]
    Executable(#[source] std::io::Error),
    /// A location of the account is not derived, or is not UTF-8, which a
    /// unit's settings are.
    #[error("the account's {what}: {detail}")]
    Location { what: &'static str, detail: String },
    /// The system's service manager refused `unit` or its job failed.
    #[error("system unit {unit} failed")]
    Unit {
        unit: String,
        #[source]
        source: UnitError,
    },
    /// The asker has no running service of the daemon.
    #[error("no service of {daemon} runs for this account")]
    NotRunning { daemon: Daemon },
    /// The hold, the socket pair a reply carries one end of, was not made.
    #[error("the service's hold could not be created")]
    Hold(#[source] std::io::Error),
}
