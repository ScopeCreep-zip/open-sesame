//! Minimal executable composition. FD 3 carries a length-prefixed stage request;
//! argv carries only the locally executed workload and its arguments.

use std::process::ExitCode;

pub(crate) fn run() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        match run_linux() {
            Ok(never) => match never {},
            Err(error) => {
                eprintln!("sesame-storage-session-enter: {error}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!(
            "sesame-storage-session-enter: native attachment is unavailable on this platform"
        );
        ExitCode::FAILURE
    }
}

#[cfg(target_os = "linux")]
fn run_linux() -> Result<std::convert::Infallible, Box<dyn std::error::Error>> {
    use sesame_storage_protocol::v1::PROTOCOL_VERSION;
    use sesame_storage_protocol::v1::session::{MAX_ATTACH_MESSAGE_SIZE, StageRequest};
    use std::io::{self, Read};
    use std::process::Command;
    use zeroize::{Zeroize, Zeroizing};

    let mut arguments = std::env::args_os().skip(1);
    let executable = arguments.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "workload executable is required",
        )
    })?;
    let mut workload = Command::new(executable);
    workload.args(arguments);

    let mut handoff = take_handoff()?;
    let mut header = [0; 4];
    handoff.read_exact(&mut header)?;
    let length = usize::try_from(u32::from_be_bytes(header))?;
    if length == 0 || length > MAX_ATTACH_MESSAGE_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid handoff length").into());
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    let read = handoff.read_exact(&mut bytes);
    drop(handoff);
    if let Err(error) = read {
        return Err(error.into());
    }
    let decoded = serde_json::from_slice::<StageRequest>(&bytes);
    bytes.zeroize();
    let request =
        decoded.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid stage handoff"))?;
    if request.protocol_version != PROTOCOL_VERSION {
        return Err(
            io::Error::new(io::ErrorKind::InvalidData, "incompatible stage handoff").into(),
        );
    }
    let connection = sesame_storage_session_enter::v1::linux::LinuxConnection::installed()?;
    sesame_storage_session_enter::v1::enter(connection, request.attach, workload)
        .map_err(Into::into)
}

/// This function is called once by the single-threaded stage entry point.
/// Adopt FD 3 without reopening its pathname or using stdin for credentials.
#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "adopts descriptor 3, which the stage's parent hands to this fresh executable"
)]
fn take_handoff() -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;

    // SAFETY: F_GETFD accepts an integer descriptor and no pointer arguments;
    // an absent handoff is reported as EBADF before constructing an owner.
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: FD 3 is valid and exclusively handed to this fresh executable.
    // No other File/OwnedFd in this process owns it.
    let file = unsafe { std::fs::File::from_raw_fd(3) };
    rustix::io::fcntl_setfd(&file, rustix::io::FdFlags::CLOEXEC)?;
    Ok(file)
}
