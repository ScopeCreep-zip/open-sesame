//! Independent storage for public UTF-8 and native strings retained by a domain owner.

use std::collections::TryReserveError;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// # Errors
/// Returns the reservation failure before copying any bytes.
pub fn own_text(text: &str) -> Result<String, TryReserveError> {
    let mut owned = String::new();
    owned.try_reserve_exact(text.len())?;
    owned.push_str(text);
    Ok(owned)
}

/// Retain the exact native spelling, including repeated separators.
///
/// # Errors
/// Returns the reservation failure before copying any bytes.
pub fn own_path(source: &Path) -> Result<PathBuf, TryReserveError> {
    let native = source.as_os_str();
    let mut owned = OsString::new();
    owned.try_reserve_exact(native.len())?;
    owned.push(native);
    Ok(owned.into())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn native_storage_preserves_non_utf8_and_redundant_separators() {
        use std::os::unix::ffi::OsStrExt;
        let bytes = b"/\xff//e\xcc\x81/";
        let source = super::PathBuf::from(std::ffi::OsStr::from_bytes(bytes));
        let retained = super::own_path(&source).unwrap();
        assert_ne!(
            source.as_os_str().as_bytes().as_ptr(),
            retained.as_os_str().as_bytes().as_ptr()
        );
        drop(source);
        assert_eq!(retained.as_os_str().as_bytes(), bytes);
    }

    #[test]
    fn public_text_has_independent_byte_exact_storage() {
        let source = String::from("e\u{301}\0");
        let retained = super::own_text(&source).unwrap();
        assert_ne!(source.as_ptr(), retained.as_ptr());
        drop(source);
        assert_eq!(retained.as_bytes(), b"e\xcc\x81\0");
        assert_eq!(super::own_text("").unwrap().capacity(), 0);
    }
}
