//! Linux exportfs handles for exact cgroup scope recovery.

use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use super::MembershipError;

const MAX_HANDLE_BYTES: usize = 128;

#[repr(C)]
struct KernelHandle {
    length: u32,
    kind: i32,
    bytes: [u8; MAX_HANDLE_BYTES],
}

/// Native recovery representation, not a live membership proof. Reopening
/// always revalidates cgroup filesystem, custody, and exact handle identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeHandle {
    pub kind: i32,
    pub bytes: Vec<u8>,
}

/// Export the exact opened directory, not a pathname selected by the client.
#[expect(
    unsafe_code,
    reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
)]
pub(super) fn export(directory: BorrowedFd<'_>) -> Result<ScopeHandle, MembershipError> {
    let mut handle = KernelHandle {
        length: 128,
        kind: 0,
        bytes: [0; MAX_HANDLE_BYTES],
    };
    let mut mount_id: libc::c_int = 0;
    // SAFETY: the empty C string, handle buffer and mount-id output are live;
    // the kernel receives the declared 128-byte capacity. AT_EMPTY_PATH names
    // the retained descriptor directly. No returned descriptor is involved.
    let result = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            directory.as_raw_fd(),
            c"".as_ptr(),
            &raw mut handle,
            &raw mut mount_id,
            libc::AT_EMPTY_PATH,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let length = usize::try_from(handle.length)
        .map_err(|_| MembershipError::Invalid("scope handle length is invalid"))?;
    if length == 0 {
        return Err(MembershipError::Invalid("scope handle is empty"));
    }
    let bytes = handle
        .bytes
        .get(..length)
        .ok_or(MembershipError::Invalid(
            "scope handle exceeds native bound",
        ))?
        .to_vec();
    Ok(ScopeHandle {
        kind: handle.kind,
        bytes,
    })
}

#[expect(
    unsafe_code,
    reason = "this kernel interface has no safe form; the SAFETY comment states why the call is sound"
)]
pub(super) fn reopen(
    mount: BorrowedFd<'_>,
    handle: &ScopeHandle,
) -> Result<OwnedFd, MembershipError> {
    if handle.bytes.is_empty() || handle.bytes.len() > MAX_HANDLE_BYTES {
        return Err(MembershipError::Invalid(
            "invalid retained scope handle length",
        ));
    }
    let length = u32::try_from(handle.bytes.len())
        .map_err(|_| MembershipError::Invalid("scope handle length is invalid"))?;
    let mut native = KernelHandle {
        length,
        kind: handle.kind,
        bytes: [0; MAX_HANDLE_BYTES],
    };
    native
        .bytes
        .get_mut(..handle.bytes.len())
        .ok_or(MembershipError::Invalid(
            "scope handle exceeds native bound",
        ))?
        .copy_from_slice(&handle.bytes);
    // SAFETY: mount is borrowed and live; native contains the exact declared
    // handle bytes. A successful syscall returns a new, uniquely owned fd.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            mount.as_raw_fd(),
            &raw const native,
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let raw = libc::c_int::try_from(raw)
        .map_err(|_| MembershipError::Invalid("native descriptor exceeds integer range"))?;
    // SAFETY: this is the new descriptor returned by open_by_handle_at; no
    // other Rust or native owner exists.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}
