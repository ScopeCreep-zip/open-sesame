use std::time::{Duration, Instant, SystemTime};

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use uuid::Uuid;

// ============================================================================
// Shared constants — single source of truth for cross-crate values
// ============================================================================

/// Level-0 namespace seed for deterministic profile-ID derivation.
///
/// Used as the root UUID v5 namespace from which installation namespaces,
/// org namespaces, and ultimately `ProfileId` values are derived.
/// **Never use directly for `ProfileId` derivation** — derive an `install_ns` first.
pub const PROFILE_NAMESPACE: Uuid = Uuid::from_bytes([
    0x4c, 0x45, 0xa6, 0x4f, 0xab, 0xcd, 0x59, 0x77, 0xbc, 0x73, 0x99, 0xd4, 0xc9, 0x3d, 0x66, 0x8b,
]);

/// Canonical name for the default profile created during `sesame init`.
///
/// All crates that need to reference the default profile should use this constant
/// rather than hardcoding `"default"` to prevent silent divergence.
pub const DEFAULT_PROFILE_NAME: &str = "default";

// ============================================================================
// Deadlines: the ceilings over what an asker waits for. Each bounds a wait
// that ends on its own condition first (the answer, a refusal, the server's
// session ending); none stands for a condition.
// ============================================================================

/// How long an asker waits for the answer to a request, the wait for room
/// to ask it included, where the request's server states no longer
/// deadline of its own.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// How long an asker of a profile transition waits for the hub's answer:
/// the hub's ask of the secrets daemon to execute it, its ask of the
/// execution's lookup when that is not answered, and its ask of the secrets
/// daemon's state after either, each [`REPLY_TIMEOUT`], and three seconds
/// for the answer to cross the bus.
pub const TRANSITION_REPLY_TIMEOUT: Duration = REPLY_TIMEOUT
    .saturating_add(REPLY_TIMEOUT)
    .saturating_add(REPLY_TIMEOUT)
    .saturating_add(Duration::from_secs(3));

/// How long an asker waits for the secrets daemon's answer to a submitted
/// factor (`SecretsRequest::FactorSubmit`), which opens the vault with the
/// key the factor gives.
pub const FACTOR_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an asker of `LauncherRequest::KeyringUnlock` waits for the
/// launcher's answer. Reading the factor may raise the keyring's own unlock
/// prompt, which ends when the user completes or dismisses it, or when the
/// credential store goes away; this bounds a prompt the user leaves open.
/// The launcher's work is bounded by it (the deadline the request carries),
/// its submission of the factor included.
pub const KEYRING_UNLOCK_REPLY_TIMEOUT: Duration = Duration::from_mins(2);

/// How long sesame-daemon-launcher takes at most to decide a launch: past it,
/// what has not been confirmed is reported as such
/// (`LaunchFailure::Unconfirmed`) and stopped.
pub const LAUNCH_DEADLINE: Duration = Duration::from_secs(15);

/// How long sesame-daemon-launcher waits, past [`LAUNCH_DEADLINE`], for the
/// service manager to confirm it stopped the unit of a start it could not
/// confirm.
pub const LAUNCH_STOP_DEADLINE: Duration = Duration::from_secs(4);

/// How long a requester waits for a launch's outcome: the launcher's
/// deadline, the time it takes to stop what it could not confirm, and
/// three seconds for the answer to cross the bus.
pub const LAUNCH_REPLY_TIMEOUT: Duration = LAUNCH_DEADLINE
    .saturating_add(LAUNCH_STOP_DEADLINE)
    .saturating_add(Duration::from_secs(3));

/// How long the command line's resident overlay process stays with no
/// activation before it ends; the next activation starts it again.
pub const OVERLAY_RESIDENT_IDLE_TIMEOUT: Duration = Duration::from_mins(5);

/// How long the workspace session stage waits for one send or one receive
/// on its helper connection. Attachment is non-interactive.
pub const STAGE_EXCHANGE_TIMEOUT: Duration = Duration::from_mins(2);

/// How long the command line waits for one send or one receive on its
/// storage helper connection. An operation the platform authorizes may
/// wait on the user's answer to an authentication prompt, which ends
/// when the user answers or dismisses it; this bounds a prompt the user
/// leaves open.
pub const HELPER_EXCHANGE_TIMEOUT: Duration = Duration::from_mins(5);

/// How long a client of the storage helper waits, from `connect()`, for
/// the helper to admit its connection. The helper's listener is bound
/// before the helper runs, so the wait holds the helper's start: its
/// connection to the system bus, its journal's recovery and its lease
/// custody. A listener that is bound and admits nothing within it is told
/// apart from a helper that is slow to answer a request.
pub const HELPER_ADMISSION_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a daemon's process waits for one send or one receive on its
/// storage helper connection when it asks to be run as a service. Nothing
/// in it waits on the user: the helper asks its authority without
/// interaction. The longest work is the service's start job, and the
/// user's service manager gives its own unit's start 90 seconds, so a
/// helper that does not answer fails the start inside that time.
pub const SERVICE_EXCHANGE_TIMEOUT: Duration = Duration::from_mins(1);

/// How long a credential the command line obtains when it preauthorizes a
/// right on macOS satisfies the helper's check of that right. The helper
/// checks without interaction, after the request crosses to it; a right
/// whose credential times out at once is never authenticated by a
/// preauthorization and so never granted to the helper. The same bound as
/// the system's right for installing a privileged helper.
pub const AUTHORIZATION_CREDENTIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the audit log's writer or a verifier waits for one send or one
/// receive on its storage helper connection. Custody does no interactive
/// or long work: it reads, verifies and appends one checkpoint.
pub const AUDIT_CUSTODY_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// CLI budget for one audit file operation or journal query, across all codec turns.
pub const AUDIT_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How long glib waits for the reply to a D-Bus method call made with
/// the default timeout (`-1`): 25 seconds
/// (`gio/gdbusconnection.c`, `g_dbus_connection_send_message_with_reply_unlocked`).
const GDBUS_DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(25);

/// How long a requester waits for polkit's text authentication agent to
/// register. Before the agent closes its notify descriptor it waits on
/// five replies, each under glib's default timeout: the system bus's
/// `Hello`, its authority proxy's `StartServiceByName`, `GetNameOwner`
/// and `GetAll`, and `RegisterAuthenticationAgentWithOptions`
/// (`pkttyagent.c`, `polkitauthority.c`, `polkitagentlistener.c`,
/// `gdbusproxy.c`). An agent that fails exits, which closes the
/// descriptor too.
pub const AUTHENTICATION_AGENT_REGISTRATION_TIMEOUT: Duration =
    GDBUS_DEFAULT_CALL_TIMEOUT.saturating_mul(5);

/// How long an issued workspace lease waits for its stage to attach:
/// [`HELPER_ADMISSION_TIMEOUT`] for the stage's admission,
/// [`STAGE_EXCHANGE_TIMEOUT`] for each of its two exchanges, negotiation
/// and attachment, and one minute for the stage's start. Past it the lease
/// is expired, durably, and never attaches. The expiry is read on the wall
/// clock, as a prepared plan's is, because the lease outlives the helper's
/// process.
pub const LEASE_ATTACH_DEADLINE: Duration = HELPER_ADMISSION_TIMEOUT
    .saturating_add(STAGE_EXCHANGE_TIMEOUT.saturating_mul(2))
    .saturating_add(Duration::from_mins(1));

// ============================================================================
// Storage convergence: how long workspace storage may take to show, on
// fresh evidence, what an action established, and how often that evidence
// is read. Each wait ends as soon as the evidence shows it.
// ============================================================================

/// How often converging storage evidence is read again.
pub const CONVERGENCE_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// How long a created, relabelled, or removed volume may take to appear
/// as such in the volume listing.
pub const VOLUME_CONVERGENCE_DEADLINE: Duration = Duration::from_secs(30);

/// How long a mounted or unmounted volume may take to appear as such at
/// its mount point.
pub const MOUNT_CONVERGENCE_DEADLINE: Duration = Duration::from_secs(20);

/// How long a synthetic root entry may take to appear after the running
/// system is asked to create it (`apfs.util -t`).
pub const SYNTHETIC_CONVERGENCE_DEADLINE: Duration = Duration::from_secs(5);

/// How long the boot mounter waits for the synthetic mount point, which
/// the system creates from `synthetic.conf` early in boot.
pub const BOOT_MOUNT_POINT_DEADLINE: Duration = Duration::from_mins(2);

// ============================================================================
// Timestamp
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct Timestamp {
    /// Monotonic counter for ordering within a single daemon lifecycle.
    /// Nanoseconds since daemon start.
    #[cbor(n = 0)]
    pub monotonic_ns: u64,
    /// Wall clock for cross-daemon and cross-restart ordering.
    /// Milliseconds since Unix epoch; `None` when the system clock reads
    /// before the epoch.
    #[cbor(n = 1)]
    pub wall_ms: Option<u64>,
}

impl Timestamp {
    /// The time now: elapsed since `epoch` (daemon start) and the system
    /// wall clock.
    #[must_use]
    pub fn now(epoch: Instant) -> Self {
        Self::at(epoch, SystemTime::now())
    }

    /// The time elapsed since `epoch`, with the wall clock reading `wall`.
    fn at(epoch: Instant, wall: SystemTime) -> Self {
        // Saturating: u64 nanoseconds of uptime last 584 years, u64
        // milliseconds of wall clock 584 million.
        Self {
            monotonic_ns: u64::try_from(epoch.elapsed().as_nanos()).unwrap_or(u64::MAX),
            wall_ms: wall
                .duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .map(|since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_reply_ceiling_exceeds_the_work_it_waits_on() {
        assert!(TRANSITION_REPLY_TIMEOUT > REPLY_TIMEOUT * 3);
        assert!(LAUNCH_REPLY_TIMEOUT > LAUNCH_DEADLINE + LAUNCH_STOP_DEADLINE);
        assert!(KEYRING_UNLOCK_REPLY_TIMEOUT > FACTOR_REPLY_TIMEOUT);
        assert!(LEASE_ATTACH_DEADLINE > HELPER_ADMISSION_TIMEOUT + STAGE_EXCHANGE_TIMEOUT * 2);
        // A daemon's start, the admission and its exchange included, fails
        // inside the 90 seconds a user's service manager gives the unit.
        assert!(
            HELPER_ADMISSION_TIMEOUT + SERVICE_EXCHANGE_TIMEOUT <= Duration::from_secs(90),
            "a helper that does not serve fails the unit's start with its own error"
        );
    }

    #[test]
    fn each_convergence_deadline_spans_more_than_one_poll() {
        for deadline in [
            VOLUME_CONVERGENCE_DEADLINE,
            MOUNT_CONVERGENCE_DEADLINE,
            SYNTHETIC_CONVERGENCE_DEADLINE,
            BOOT_MOUNT_POINT_DEADLINE,
        ] {
            assert!(deadline > CONVERGENCE_POLL_INTERVAL, "{deadline:?}");
        }
    }

    #[test]
    fn a_wall_clock_before_the_epoch_is_absent_not_zero() {
        let epoch = Instant::now();
        let before = SystemTime::UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(Timestamp::at(epoch, before).wall_ms, None);
        let after = SystemTime::UNIX_EPOCH + Duration::from_millis(5);
        assert_eq!(Timestamp::at(epoch, after).wall_ms, Some(5));
    }

    #[test]
    fn an_absent_wall_clock_is_an_absent_key() {
        use crate::v1::exact::test_seams::{refuses, vector};
        let mut time = Timestamp {
            monotonic_ns: 5,
            wall_ms: None,
        };
        vector(&time, &[0xa1, 0, 5]);
        time.wall_ms = Some(7);
        vector(&time, &[0xa2, 0, 5, 1, 7]);
        // Null is no absence, the counter is required, and no key is unknown.
        refuses::<Timestamp>(&[0xa2, 0, 5, 1, 0xf6]);
        refuses::<Timestamp>(&[0xa1, 1, 7]);
        refuses::<Timestamp>(&[0xa2, 0, 5, 2, 7]);
    }
}
