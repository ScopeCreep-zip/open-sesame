//! Authenticated privileged service composition and installed transports.

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod audit_custody;
pub mod authentication;
pub mod entry;
// A lease's hold is a FIFO, which custody keeps on Linux alone.
#[cfg(target_os = "macos")]
pub mod install;
#[cfg(target_os = "linux")]
pub mod leases;
#[cfg(target_os = "linux")]
pub mod packaging;
// An account's daemon as a service of the system's service manager:
// systemd's, on Linux alone.
#[cfg(target_os = "linux")]
pub mod services;
pub mod session;
#[cfg(test)]
mod testing;
pub mod transport;
