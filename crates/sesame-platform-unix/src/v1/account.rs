//! Local account resolution through the system name service.
//!
//! `getpwnam_r`/`getpwuid_r` consult the name service (NSS on Linux,
//! Open Directory on macOS), so accounts from files, systemd-userdb, SSSD,
//! or LDAP resolve identically to every other system component. Parsing
//! `/etc/passwd` directly would silently miss non-file accounts.
//!
//! This module is the crate's one ABI boundary: the name service has no
//! safe reentrant interface. Every lookup shares one core, `lookup`,
//! parameterized by the native call so every contract branch is forced
//! with a fake: `ERANGE` growth (bounded), success with a null result (no
//! account), nonzero return (I/O error), a result pointer that is not the
//! supplied `passwd` (contract violation), a null or out-of-buffer
//! `pw_name` or `pw_dir`, an unterminated name or home, and non-UTF-8
//! names.

use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use libc::{c_char, c_int, passwd};

/// Initial lookup buffer; grown on `ERANGE`.
const INITIAL_BUFFER: usize = 1024;

/// Upper bound on the lookup buffer. A larger requirement is an
/// indeterminate result, never an unbounded allocation.
const MAX_BUFFER: usize = 1024 * 1024;

/// A resolved account's primary identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
}

/// Why an account could not be resolved.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error("account name contains a NUL byte")]
    InvalidName,
    #[error("name-service lookup failed: {0}")]
    Lookup(#[source] io::Error),
    #[error("account entry exceeds {MAX_BUFFER} bytes")]
    TooLarge,
    #[error("name service returned a result that is not the supplied entry")]
    ForeignResult,
    #[error("name service returned an entry without a name")]
    MissingName,
    #[error("name service returned an unterminated account name")]
    UnterminatedName,
    #[error("name service returned an unterminated home directory")]
    UnterminatedHome,
    #[error("account name is not UTF-8")]
    NotUtf8,
}

/// One native `get*_r` call: fills `entry`, uses `buffer` for strings,
/// sets `result`, and returns 0 or an errno value.
trait NativeLookup {
    fn call(&mut self, entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd) -> c_int;
}

impl<F: FnMut(&mut passwd, &mut [u8], &mut *mut passwd) -> c_int> NativeLookup for F {
    fn call(&mut self, entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd) -> c_int {
        self(entry, buffer, result)
    }
}

/// A found entry: numeric fields plus the name and the home directory,
/// copied out while the buffer is live.
struct Found {
    uid: u32,
    gid: u32,
    name: String,
    /// `None` when the entry names no home directory, or an empty one.
    home: Option<PathBuf>,
}

/// The string `field` points at, read as a slice of the lookup's own
/// `buffer`, never through the pointer: a string the service left
/// unterminated ends at the buffer's end, and is `unterminated`. `None`
/// for a null pointer.
fn field(
    buffer: &[u8],
    field: *const c_char,
    unterminated: AccountError,
) -> Result<Option<&CStr>, AccountError> {
    if field.is_null() {
        return Ok(None);
    }
    if !buffer.as_ptr_range().contains(&field.cast::<u8>()) {
        return Err(AccountError::ForeignResult);
    }
    let offset = field
        .addr()
        .checked_sub(buffer.as_ptr().addr())
        .ok_or(AccountError::ForeignResult)?;
    let bytes = buffer.get(offset..).ok_or(AccountError::ForeignResult)?;
    CStr::from_bytes_until_nul(bytes)
        .map(Some)
        .map_err(|_| unterminated)
}

/// An all-zero `passwd`, which a lookup overwrites on success.
#[expect(
    unsafe_code,
    reason = "libc::passwd has no safe constructor; every field is an integer or a pointer"
)]
fn empty_entry() -> passwd {
    // SAFETY: `passwd` is plain data: all-zero is a valid value (zero
    // integers, null pointers).
    unsafe { std::mem::zeroed() }
}

/// Shared lookup core. Returns `Ok(None)` only when the name service
/// answers that no entry exists.
fn lookup(mut native: impl NativeLookup) -> Result<Option<Found>, AccountError> {
    let mut capacity = INITIAL_BUFFER;
    loop {
        let mut buffer = vec![0_u8; capacity];
        let mut entry = empty_entry();
        let mut result: *mut passwd = std::ptr::null_mut();
        let rc = native.call(&mut entry, &mut buffer, &mut result);
        if rc == libc::ERANGE {
            capacity = capacity
                .checked_mul(2)
                .filter(|next| *next <= MAX_BUFFER)
                .ok_or(AccountError::TooLarge)?;
            continue;
        }
        if rc != 0 {
            return Err(AccountError::Lookup(io::Error::from_raw_os_error(rc)));
        }
        if result.is_null() {
            return Ok(None);
        }
        if !std::ptr::eq(result, &raw mut entry) {
            return Err(AccountError::ForeignResult);
        }
        let name = field(&buffer, entry.pw_name, AccountError::UnterminatedName)?
            .ok_or(AccountError::MissingName)?
            .to_str()
            .map_err(|_| AccountError::NotUtf8)?
            .to_owned();
        let home = field(&buffer, entry.pw_dir, AccountError::UnterminatedHome)?
            .map(CStr::to_bytes)
            .filter(|home| !home.is_empty())
            .map(|home| PathBuf::from(OsStr::from_bytes(home)));
        return Ok(Some(Found {
            uid: entry.pw_uid,
            gid: entry.pw_gid,
            name,
            home,
        }));
    }
}

/// Resolve `name` to its UID and primary GID; `None` when the name service
/// has no such account.
///
/// # Errors
///
/// NUL in `name`, name-service failure, an oversized or malformed entry.
#[expect(
    unsafe_code,
    reason = "getpwnam_r(3) is the name service's reentrant lookup by name"
)]
pub fn resolve(name: &str) -> Result<Option<Account>, AccountError> {
    let name = CString::new(name).map_err(|_| AccountError::InvalidName)?;
    let found = lookup(
        |entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd| {
            // SAFETY: `name` is NUL-terminated; `entry`, `buffer` (of
            // `buffer.len()` bytes), and `result` are live and exclusively
            // borrowed for the call.
            unsafe {
                libc::getpwnam_r(
                    name.as_ptr(),
                    entry,
                    buffer.as_mut_ptr().cast::<c_char>(),
                    buffer.len(),
                    result,
                )
            }
        },
    )?;
    Ok(found.map(|found| Account {
        uid: found.uid,
        gid: found.gid,
    }))
}

/// The account name for `uid`; `None` when the name service has no
/// account of it.
///
/// # Errors
///
/// Name-service failure, an oversized or malformed entry, or a
/// non-UTF-8 name.
#[expect(
    unsafe_code,
    reason = "getpwuid_r(3) is the name service's reentrant lookup by uid"
)]
pub fn name_for_uid(uid: u32) -> Result<Option<String>, AccountError> {
    let found = lookup(
        |entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd| {
            // SAFETY: `entry`, `buffer` (of `buffer.len()` bytes), and
            // `result` are live and exclusively borrowed for the call.
            unsafe {
                libc::getpwuid_r(
                    uid,
                    entry,
                    buffer.as_mut_ptr().cast::<c_char>(),
                    buffer.len(),
                    result,
                )
            }
        },
    )?;
    Ok(found.map(|found| found.name))
}

/// The home directory the account database records for `uid`; `None` when
/// the name service has no account of it, or the account names no home
/// directory.
///
/// # Errors
///
/// Name-service failure, an oversized or malformed entry, or a non-UTF-8
/// account name.
#[expect(
    unsafe_code,
    reason = "getpwuid_r(3) is the name service's reentrant lookup by uid"
)]
pub fn home_for_uid(uid: u32) -> Result<Option<PathBuf>, AccountError> {
    let found = lookup(
        |entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd| {
            // SAFETY: `entry`, `buffer` (of `buffer.len()` bytes), and
            // `result` are live and exclusively borrowed for the call.
            unsafe {
                libc::getpwuid_r(
                    uid,
                    entry,
                    buffer.as_mut_ptr().cast::<c_char>(),
                    buffer.len(),
                    result,
                )
            }
        },
    )?;
    Ok(found.and_then(|found| found.home))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// Fake that writes `name` into the buffer and reports success.
    fn filled(
        name: &'static [u8],
        uid: u32,
    ) -> impl FnMut(&mut passwd, &mut [u8], &mut *mut passwd) -> c_int {
        move |entry, buffer, result| {
            buffer[..name.len()].copy_from_slice(name);
            buffer[name.len()] = 0;
            entry.pw_name = buffer.as_mut_ptr().cast();
            entry.pw_uid = uid;
            entry.pw_gid = uid;
            *result = entry;
            0
        }
    }

    #[test]
    fn erange_grows_the_buffer_then_succeeds() {
        let sizes = Cell::new(Vec::new());
        let mut inner = filled(b"alice", 1000);
        let found = lookup(
            |entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd| {
                let mut seen = sizes.take();
                seen.push(buffer.len());
                let calls = seen.len();
                sizes.set(seen);
                if calls < 3 {
                    libc::ERANGE
                } else {
                    inner(entry, buffer, result)
                }
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(found.name, "alice");
        assert_eq!(
            sizes.take(),
            vec![INITIAL_BUFFER, INITIAL_BUFFER * 2, INITIAL_BUFFER * 4]
        );
    }

    #[test]
    fn unbounded_erange_is_too_large() {
        assert!(matches!(
            lookup(|_: &mut passwd, _: &mut [u8], _: &mut *mut passwd| libc::ERANGE),
            Err(AccountError::TooLarge)
        ));
    }

    #[test]
    fn success_with_null_result_is_no_account() {
        assert!(
            lookup(|_: &mut passwd, _: &mut [u8], _: &mut *mut passwd| 0)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn nonzero_return_is_an_io_error() {
        assert!(matches!(
            lookup(|_: &mut passwd, _: &mut [u8], _: &mut *mut passwd| libc::EIO),
            Err(AccountError::Lookup(error)) if error.raw_os_error() == Some(libc::EIO)
        ));
    }

    #[test]
    fn result_not_pointing_at_the_supplied_entry_is_rejected() {
        let mut other = empty_entry();
        let other_ptr: *mut passwd = &raw mut other;
        assert!(matches!(
            lookup(|_: &mut passwd, _: &mut [u8], result: &mut *mut passwd| {
                *result = other_ptr;
                0
            }),
            Err(AccountError::ForeignResult)
        ));
    }

    #[test]
    fn name_outside_the_buffer_is_rejected() {
        static OUTSIDE: &[u8] = b"mallory\0";
        assert!(matches!(
            lookup(
                |entry: &mut passwd, _: &mut [u8], result: &mut *mut passwd| {
                    entry.pw_name = OUTSIDE.as_ptr().cast_mut().cast();
                    *result = entry;
                    0
                }
            ),
            Err(AccountError::ForeignResult)
        ));
    }

    #[test]
    fn null_name_is_rejected() {
        assert!(matches!(
            lookup(
                |entry: &mut passwd, _: &mut [u8], result: &mut *mut passwd| {
                    *result = entry;
                    0
                }
            ),
            Err(AccountError::MissingName)
        ));
    }

    #[test]
    fn non_utf8_name_is_rejected() {
        assert!(matches!(
            lookup(filled(b"\xff\xfe", 5)),
            Err(AccountError::NotUtf8)
        ));
    }

    #[test]
    fn unterminated_name_is_rejected_without_reading_past_lookup_buffer() {
        assert!(matches!(
            lookup(
                |entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd| {
                    buffer.fill(b'x');
                    entry.pw_name = buffer.as_mut_ptr().cast();
                    *result = entry;
                    0
                }
            ),
            Err(AccountError::UnterminatedName)
        ));
    }

    /// A home directory is read from the lookup's own buffer as its bytes;
    /// a null or empty one is no home directory.
    #[test]
    fn a_home_directory_is_read_from_the_lookup_buffer() {
        let home = |dir: &'static [u8]| {
            lookup(
                move |entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd| {
                    let rc = filled(b"alice", 1000)(entry, buffer, result);
                    if !dir.is_empty() {
                        let at = 16;
                        buffer[at..at + dir.len()].copy_from_slice(dir);
                        buffer[at + dir.len()] = 0;
                        entry.pw_dir = buffer[at..].as_mut_ptr().cast();
                    }
                    rc
                },
            )
            .unwrap()
            .unwrap()
            .home
        };
        assert_eq!(home(b"/home/alice"), Some(PathBuf::from("/home/alice")));
        assert_eq!(
            home(b"/home/\xffbob"),
            Some(PathBuf::from(OsStr::from_bytes(b"/home/\xffbob")))
        );
        assert_eq!(home(b""), None);
    }

    #[test]
    fn home_outside_the_buffer_or_unterminated_is_rejected() {
        static OUTSIDE: &[u8] = b"/home/mallory\0";
        assert!(matches!(
            lookup(
                |entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd| {
                    let rc = filled(b"alice", 1000)(entry, buffer, result);
                    entry.pw_dir = OUTSIDE.as_ptr().cast_mut().cast();
                    rc
                }
            ),
            Err(AccountError::ForeignResult)
        ));
        assert!(matches!(
            lookup(
                |entry: &mut passwd, buffer: &mut [u8], result: &mut *mut passwd| {
                    let rc = filled(b"alice", 1000)(entry, buffer, result);
                    let at = 16;
                    buffer[at..].fill(b'x');
                    entry.pw_dir = buffer[at..].as_mut_ptr().cast();
                    rc
                }
            ),
            Err(AccountError::UnterminatedHome)
        ));
    }

    #[test]
    fn this_users_home_is_absolute_where_an_account_exists() {
        let own = crate::v1::process::effective_uid();
        if let Some(home) = home_for_uid(own).unwrap() {
            assert!(home.is_absolute(), "{}", home.display());
        }
    }

    #[test]
    fn root_resolves_to_zero() {
        assert_eq!(resolve("root").unwrap(), Some(Account { uid: 0, gid: 0 }));
        assert_eq!(name_for_uid(0).unwrap().as_deref(), Some("root"));
    }

    #[test]
    fn this_users_uid_round_trips_where_an_account_exists() {
        let own = crate::v1::process::effective_uid();
        if let Some(name) = name_for_uid(own).unwrap() {
            assert_eq!(
                resolve(&name).unwrap().map(|account| account.uid),
                Some(own)
            );
        }
    }

    #[test]
    fn unknown_account_is_absent_not_error() {
        assert_eq!(resolve("open-sesame-no-such-account-7f3a").unwrap(), None);
    }

    #[test]
    fn nul_in_name_is_rejected() {
        assert!(matches!(resolve("ro\0ot"), Err(AccountError::InvalidName)));
    }
}
