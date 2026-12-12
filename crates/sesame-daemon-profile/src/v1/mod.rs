//! The profile daemon: the bus's hub and the profile orchestrator.
//!
//! 1. Is the hub of the bus: every other end's one session is with it.
//! 2. Runs the context engine for default profile selection.
//! 3. Executes profile transitions through the secrets daemon, intent
//!    first: an outcome that is not known stays recoverable and is never
//!    answered by an unrecorded inverse.
//! 4. Writes the authenticated audit log, whose checkpoints an independent
//!    custodian (the storage helper) retains.
//! 5. Rotates the key of every end the hub admits.
//! 6. Handles systemd readiness, reload and watchdog.
//!
//! Several profiles may be active at once. The context engine selects the
//! default profile for new unscoped launches; a changed default
//! deactivates nothing.
//!
//! Sandbox: the capabilities the daemon declares
//! (`sesame_daemon::v1::sandbox::declared`), applied by
//! `sesame_daemon::v1::confine` before any other thread starts.

mod activation;
mod audit;
mod children;
mod context;
mod dispatch;
mod key_rotation;
mod runtime;

pub(crate) use runtime::main;
