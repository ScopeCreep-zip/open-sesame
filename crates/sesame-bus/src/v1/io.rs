//! The I/O the bus's transport runs this process's sessions on.

use rekindle_transport_ipc::v4::io::backend::{IoBackend, backend};
use sesame_types::v1::TransportIo;

/// The I/O this process's sessions run on. The transport decides once per
/// process: on Linux by creating one `io_uring` ring, running its sessions
/// on blocking reads and writes where the kernel refuses it; on every
/// other target on blocking reads and writes
/// (`rekindle_transport_ipc::v4::io::backend`).
#[must_use]
pub fn transport_io() -> TransportIo {
    match backend() {
        #[cfg(target_os = "linux")]
        IoBackend::Ring => TransportIo::Ring,
        IoBackend::Blocking(blocked) => TransportIo::Blocking {
            cause: blocked.to_string(),
        },
    }
}
