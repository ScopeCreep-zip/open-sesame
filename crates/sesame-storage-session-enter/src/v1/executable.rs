//! Minimal executable composition. FD 3 carries a length-prefixed stage request;
//! argv carries only the locally executed workload and its arguments.

#[cfg(target_os = "linux")]
use sesame_storage_protocol::v1::session::StageRequest;
use sesame_types::v1::exact::driver::Governance;
#[cfg(target_os = "linux")]
use sesame_types::v1::exact::driver::Scope;
use std::process::ExitCode;

pub(crate) fn run(owner: Governance) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        match run_linux(owner) {
            Ok(never) => match never {},
            Err(error) => {
                eprintln!(
                    "sesame-storage-session-enter: {}",
                    sesame_types::v1::Diagnostic(error.as_ref())
                );
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = owner;
        eprintln!(
            "sesame-storage-session-enter: native attachment is unavailable on this platform"
        );
        ExitCode::FAILURE
    }
}

#[cfg(target_os = "linux")]
fn run_linux(owner: Governance) -> Result<std::convert::Infallible, Box<dyn std::error::Error>> {
    use std::io;
    use std::process::Command;

    let mut arguments = std::env::args_os().skip(1);
    let executable = arguments.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "workload executable is required",
        )
    })?;
    let mut workload = Command::new(executable);
    workload.args(arguments);

    let attach = read_handoff(&owner.scope(), take_handoff()?)?;
    let connection = sesame_storage_session_enter::v1::linux::LinuxConnection::installed(owner)?;
    sesame_storage_session_enter::v1::enter(connection, attach, workload).map_err(Into::into)
}

#[cfg(target_os = "linux")]
#[derive(Debug, thiserror::Error)]
enum HandoffError {
    #[error("stage handoff read failed")]
    Read(#[from] std::io::Error),
    #[error("invalid handoff length")]
    Length,
    #[error("stage handoff allocation failed")]
    Allocation(#[from] std::collections::TryReserveError),
    #[error("invalid stage handoff")]
    Record(#[from] sesame_storage_protocol::v1::RecordError),
}

/// Consume the descriptor and wipe its record before opening a helper session.
#[cfg(target_os = "linux")]
fn read_handoff(
    scope: &Scope<'_, StageRequest>,
    mut handoff: impl std::io::Read,
) -> Result<sesame_storage_protocol::v1::session::AttachRequest, HandoffError> {
    use sesame_types::v1::GuardedRecord;

    let mut header = [0; 4];
    handoff.read_exact(&mut header)?;
    let length = usize::try_from(u32::from_be_bytes(header)).map_err(|_| HandoffError::Length)?;
    if length == 0 || length > scope.bytes() {
        return Err(HandoffError::Length);
    }
    let bytes = GuardedRecord::fill_exact::<HandoffError>(length, |buffer| {
        handoff.read_exact(buffer)?;
        Ok(())
    })?;
    drop(handoff);
    StageRequest::decode(scope, bytes.as_ref()).map_err(Into::into)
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{Governance, HandoffError, read_handoff};
    use std::io::ErrorKind;

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut bytes = u32::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn invalid_lengths_are_refused_before_reading_a_body() {
        let owner = Governance::start();
        for length in [0_u32, 16_385, u32::MAX] {
            let header = length.to_be_bytes();
            assert!(matches!(
                read_handoff(&owner.scope(), header.as_slice()),
                Err(HandoffError::Length)
            ));
        }
    }

    #[test]
    fn only_a_complete_current_handoff_releases_the_attachment() {
        use sesame_storage_protocol::v1::PROTOCOL_VERSION;
        use sesame_types::v1::exact::DecodeError;

        let owner = Governance::start();
        let scope = owner.scope();
        // `{0: version, 1: {0: {0: h'lease', 1: 0}, 1: h'token'}}`.
        let payload = |version: u32| {
            [
                &[0xa2, 0x00, u8::try_from(version).unwrap()][..],
                &[0x01, 0xa2, 0x00, 0xa2, 0x00, 0x50],
                &[0x11; 16],
                &[0x01, 0x00, 0x01, 0x58, 0x20],
                &[7; 32],
            ]
            .concat()
        };
        let valid = payload(PROTOCOL_VERSION);
        let bytes = frame(&valid);
        for end in 0..bytes.len() {
            assert!(matches!(
                read_handoff(&scope, &bytes[..end]),
                Err(HandoffError::Read(error)) if error.kind() == ErrorKind::UnexpectedEof
            ));
        }
        for version in [PROTOCOL_VERSION - 1, PROTOCOL_VERSION + 1] {
            assert!(matches!(
                read_handoff(&scope, frame(&payload(version)).as_slice()),
                Err(HandoffError::Record(error)) if error.codec_class() == DecodeError::Unsupported
            ));
        }
        for (invalid, expected) in [
            // The handoff, then an empty map; and a text cut short.
            (
                [&valid[..], &[0xa0]].concat(),
                "invalid stage handoff: trailing data after record",
            ),
            (
                b"private-marker".to_vec(),
                "invalid stage handoff: malformed record",
            ),
        ] {
            let error = read_handoff(&scope, frame(&invalid).as_slice()).unwrap_err();
            assert_eq!(sesame_types::v1::Diagnostic(&error).to_string(), expected);
        }
        let refused = Vec::<u8>::new().try_reserve_exact(usize::MAX).unwrap_err();
        let allocation = HandoffError::from(refused);
        assert!(
            std::error::Error::source(&allocation)
                .unwrap()
                .is::<std::collections::TryReserveError>()
        );
        let request = read_handoff(&scope, bytes.as_slice()).unwrap();
        assert_eq!(request.token.as_bytes(), &[7; 32]);
        assert_eq!(request.lease.lease_id.as_uuid().as_bytes(), &[0x11; 16]);
    }
}
