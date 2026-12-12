//! What a session needs of a process that confines itself, as data.
//!
//! The transport never confines its host, and neither does the bus. A
//! daemon's confinement is its declared capabilities (the daemon library's
//! sandbox), whose bus entries are held to what is stated here: the
//! transport's own statement of the system calls a session makes, the
//! directories it reads, and what its `io_uring` rings submit and register
//! (`rekindle_transport_ipc::v4::syscalls`), by the end a process is.
//! Nothing here merges a list or applies one.
//!
//! The files of the bus itself (the socket, the endpoint, a principal's key
//! directory) are `sesame_layout::v1::Layout`'s and are granted from it.

use std::collections::BTreeSet;

use rekindle_transport_ipc::v4::syscalls;
use rustix::io_uring::{IoringOp, IoringRegisterOp, IoringSqeFlags};

/// The directories a session reads files under, beside the bus's own:
/// allowed for reading, or the session does without what they hold (the
/// machine's processor topology; what its I/O threads were doing when a
/// heartbeat was missed).
#[must_use]
pub fn reads() -> &'static [&'static str] {
    syscalls::READS
}

/// Every system call a dialler's session was counted making, on `x86_64`,
/// each once, in order.
#[must_use]
pub fn dialler_calls() -> BTreeSet<&'static str> {
    with(syscalls::DIALLER)
}

/// Every system call the hub's listener and its sessions were counted
/// making, on `x86_64`, each once, in order.
#[must_use]
pub fn hub_calls() -> BTreeSet<&'static str> {
    with(syscalls::LISTENER)
}

/// Calls the same code makes that were not counted: the form another
/// architecture has of a counted call (`epoll_pwait` for `epoll_wait`,
/// `ppoll` for `poll`, `fchmodat` for `chmod`, `unlinkat` for `unlink`),
/// and a listener creating the directory its socket is bound in. A table
/// written for an architecture lists the form that architecture makes.
#[must_use]
pub fn other_forms() -> &'static [&'static str] {
    syscalls::UNCOUNTED
}

/// The `io_uring` operations a session's rings submit, either end.
#[must_use]
pub fn io_uring_operations() -> &'static [IoringOp] {
    syscalls::io_uring::OPERATIONS
}

/// The `io_uring` registrations a session makes on its rings, from their
/// creation to their enable.
#[must_use]
pub fn io_uring_registrations() -> &'static [IoringRegisterOp] {
    syscalls::io_uring::REGISTRATIONS
}

/// The submission flags a session's operations carry.
#[must_use]
pub fn io_uring_flags() -> IoringSqeFlags {
    syscalls::io_uring::FLAGS
}

/// Whether this process's sessions run on `io_uring` rings
/// ([`crate::v1::io::transport_io`]).
#[must_use]
pub fn runs_on_rings() -> bool {
    matches!(
        crate::v1::io::transport_io(),
        sesame_types::v1::TransportIo::Ring
    )
}

/// What every session calls and what `role` adds.
fn with(role: &[&'static str]) -> BTreeSet<&'static str> {
    syscalls::SESSION.iter().chain(role).copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dialler_calls_what_a_session_and_a_dial_call_and_binds_nothing() {
        let calls = dialler_calls();
        for needed in ["io_uring_enter", "connect", "getrandom"] {
            assert!(calls.contains(needed), "{needed}");
        }
        assert!(!calls.contains("bind"), "a dialler binds nothing");
        assert!(!calls.contains("accept4"), "a dialler accepts nothing");
    }

    #[test]
    fn the_hub_calls_what_a_listener_calls_and_all_a_dialler_does() {
        let calls = hub_calls();
        for needed in ["bind", "listen", "accept4", "io_uring_enter"] {
            assert!(calls.contains(needed), "{needed}");
        }
        assert!(
            calls.is_superset(&dialler_calls()),
            "the listener probes a stale socket by dialling it"
        );
    }
}
