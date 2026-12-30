//! An `SQLite` VFS that keeps a path through a directory descriptor as it
//! is given.
//!
//! `SQLite`'s Unix `xFullPathname` resolves `/proc/self/fd/<n>` to the
//! directory's path, which undoes the anchoring to the held descriptor
//! and fails `SQLITE_OPEN_NOFOLLOW`. This VFS is the Unix VFS with that
//! one callback replaced: it accepts exactly
//! `/proc/self/fd/<digits>/` and the record's database (`DATABASE`), and
//! returns it unchanged. Every
//! other callback, the open that applies `O_NOFOLLOW` to the database and
//! its journal included, is the Unix VFS's own.

use std::ffi::{CStr, c_char, c_int};
use std::sync::OnceLock;

use rusqlite::ffi;

/// The name the VFS is registered under.
const NAME: &CStr = c"sesame-lifecycle-dirfd-v1";
static REGISTERED: OnceLock<Result<(), String>> = OnceLock::new();

/// Register the VFS, once for the process; its name, for
/// `Connection::open_with_flags_and_vfs`.
///
/// # Errors
///
/// `SQLite` not initialized, the Unix VFS absent, or the registration
/// refused; the same error on every later call.
pub(super) fn register() -> anyhow::Result<&'static CStr> {
    match REGISTERED.get_or_init(register_once) {
        Ok(()) => Ok(NAME),
        Err(error) => Err(anyhow::anyhow!(
            "the lifecycle database's VFS is not registered: {error}"
        )),
    }
}

fn register_once() -> Result<(), String> {
    // SAFETY: `sqlite3_initialize` precedes the lookup. `sqlite3_vfs_find`
    // returns a VFS that lives for the process or null, checked before it
    // is read. The copy keeps the Unix VFS's callbacks and application
    // data, with a name that is a `'static` C string. `SQLite` keeps the
    // registered pointer for the process's life, so the allocation is
    // leaked and never freed or moved.
    #[expect(
        unsafe_code,
        reason = "registering a VFS is SQLite's C interface: sqlite3_vfs_find, a copy of the VFS struct, sqlite3_vfs_register"
    )]
    unsafe {
        let initialized = ffi::sqlite3_initialize();
        if initialized != ffi::SQLITE_OK {
            return Err(format!("sqlite3_initialize returns {initialized}"));
        }
        let base = ffi::sqlite3_vfs_find(c"unix".as_ptr());
        if base.is_null() {
            return Err("SQLite has no Unix VFS".into());
        }
        let adapter = Box::leak(Box::new(std::ptr::read(base)));
        adapter.zName = NAME.as_ptr();
        adapter.pNext = std::ptr::null_mut();
        adapter.xFullPathname = Some(full_pathname);
        let registered = ffi::sqlite3_vfs_register(adapter, 0);
        if registered != ffi::SQLITE_OK {
            return Err(format!("sqlite3_vfs_register returns {registered}"));
        }
        Ok(())
    }
}

/// `xFullPathname`: `path` copied to `output` unchanged when it is
/// `/proc/self/fd/<digits>/` and [`DATABASE`](super::DATABASE), and fits
/// `capacity` with its terminator; `SQLITE_CANTOPEN` for any other path.
#[expect(
    unsafe_code,
    reason = "an SQLite VFS callback: its signature is SQLite's C ABI, and it reads and writes the buffers SQLite passes"
)]
unsafe extern "C" fn full_pathname(
    _vfs: *mut ffi::sqlite3_vfs,
    path: *const c_char,
    capacity: c_int,
    output: *mut c_char,
) -> c_int {
    let Ok(capacity) = usize::try_from(capacity) else {
        return ffi::SQLITE_CANTOPEN;
    };
    if path.is_null() || output.is_null() || capacity == 0 {
        return ffi::SQLITE_CANTOPEN;
    }
    // SAFETY: SQLite passes a NUL-terminated `path`, checked non-null.
    let bytes = unsafe { CStr::from_ptr(path) }.to_bytes();
    let anchored = bytes
        .strip_prefix(b"/proc/self/fd/")
        .and_then(|rest| rest.strip_suffix(super::DATABASE.as_bytes()))
        .and_then(|rest| rest.strip_suffix(b"/"))
        .is_some_and(|fd| !fd.is_empty() && fd.iter().all(u8::is_ascii_digit));
    if !anchored || bytes.len() >= capacity {
        return ffi::SQLITE_CANTOPEN;
    }
    // SAFETY: `output` is writable for `capacity` bytes, checked non-null,
    // and `bytes.len() + 1` (the path and its terminator) is at most
    // `capacity`; the two buffers are SQLite's own and distinct.
    unsafe {
        std::ptr::copy_nonoverlapping(path, output, bytes.len() + 1);
    }
    ffi::SQLITE_OK
}
