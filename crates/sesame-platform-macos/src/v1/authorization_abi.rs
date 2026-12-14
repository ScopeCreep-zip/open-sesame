//! Authorization Services ABI values shared by the client guard and
//! the helper validator.
//!
//! Compiled on every target so the generic (FFI-free) authorization
//! logic and its recording-fake tests run on Linux CI as well. On
//! macOS, compile-time assertions bind every value to the
//! `security-framework-sys` definitions from `Security/Authorization.h`.

/// `AuthorizationFlags`.
pub type AuthorizationFlags = u32;

/// `OSStatus`.
pub type OsStatus = i32;

/// `kAuthorizationExternalFormLength`.
pub const EXTERNAL_FORM_LENGTH: usize = 32;

pub const FLAG_DEFAULTS: AuthorizationFlags = 0;
pub const FLAG_INTERACTION_ALLOWED: AuthorizationFlags = 1 << 0;
pub const FLAG_EXTEND_RIGHTS: AuthorizationFlags = 1 << 1;
pub const FLAG_PARTIAL_RIGHTS: AuthorizationFlags = 1 << 2;
pub const FLAG_DESTROY_RIGHTS: AuthorizationFlags = 1 << 3;
pub const FLAG_PREAUTHORIZE: AuthorizationFlags = 1 << 4;

pub const SUCCESS: OsStatus = 0;
pub const INVALID_SET: OsStatus = -60001;
pub const INVALID_REF: OsStatus = -60002;
pub const INVALID_TAG: OsStatus = -60003;
pub const INVALID_POINTER: OsStatus = -60004;
pub const DENIED: OsStatus = -60005;
pub const CANCELED: OsStatus = -60006;
pub const INTERACTION_NOT_ALLOWED: OsStatus = -60007;
pub const INTERNAL: OsStatus = -60008;
pub const EXTERNALIZE_NOT_ALLOWED: OsStatus = -60009;
pub const INTERNALIZE_NOT_ALLOWED: OsStatus = -60010;
pub const INVALID_FLAGS: OsStatus = -60011;

/// Flags the client uses to acquire and preauthorize a right.
pub const CLIENT_ACQUIRE_FLAGS: AuthorizationFlags =
    FLAG_INTERACTION_ALLOWED | FLAG_EXTEND_RIGHTS | FLAG_PREAUTHORIZE;

/// Flags the helper uses to recheck an internalized right. Never
/// interactive, never partial, never preauthorizing.
pub const HELPER_COPY_FLAGS: AuthorizationFlags = FLAG_EXTEND_RIGHTS;

/// Flags used on every `AuthorizationFree`.
pub const FREE_FLAGS: AuthorizationFlags = FLAG_DESTROY_RIGHTS;

#[cfg(target_os = "macos")]
mod bind_to_sdk {
    use super::{AuthorizationFlags, OsStatus};
    use security_framework_sys::authorization as sys;

    const _: () = assert!(sys::kAuthorizationExternalFormLength == super::EXTERNAL_FORM_LENGTH);
    const _: () = assert!(
        std::mem::size_of::<sys::AuthorizationExternalForm>() == super::EXTERNAL_FORM_LENGTH
    );
    const _: () =
        assert!(sys::kAuthorizationFlagDefaults as AuthorizationFlags == super::FLAG_DEFAULTS);
    const _: () = assert!(
        sys::kAuthorizationFlagInteractionAllowed as AuthorizationFlags
            == super::FLAG_INTERACTION_ALLOWED
    );
    const _: () = assert!(
        sys::kAuthorizationFlagExtendRights as AuthorizationFlags == super::FLAG_EXTEND_RIGHTS
    );
    const _: () = assert!(
        sys::kAuthorizationFlagPartialRights as AuthorizationFlags == super::FLAG_PARTIAL_RIGHTS
    );
    const _: () = assert!(
        sys::kAuthorizationFlagDestroyRights as AuthorizationFlags == super::FLAG_DESTROY_RIGHTS
    );
    const _: () = assert!(
        sys::kAuthorizationFlagPreAuthorize as AuthorizationFlags == super::FLAG_PREAUTHORIZE
    );
    const _: () = assert!(sys::errAuthorizationSuccess as OsStatus == super::SUCCESS);
    const _: () = assert!(sys::errAuthorizationInvalidSet as OsStatus == super::INVALID_SET);
    const _: () = assert!(sys::errAuthorizationInvalidRef as OsStatus == super::INVALID_REF);
    const _: () = assert!(sys::errAuthorizationInvalidTag as OsStatus == super::INVALID_TAG);
    const _: () =
        assert!(sys::errAuthorizationInvalidPointer as OsStatus == super::INVALID_POINTER);
    const _: () = assert!(sys::errAuthorizationDenied as OsStatus == super::DENIED);
    const _: () = assert!(sys::errAuthorizationCanceled as OsStatus == super::CANCELED);
    const _: () = assert!(
        sys::errAuthorizationInteractionNotAllowed as OsStatus == super::INTERACTION_NOT_ALLOWED
    );
    const _: () = assert!(sys::errAuthorizationInternal as OsStatus == super::INTERNAL);
    const _: () = assert!(
        sys::errAuthorizationExternalizeNotAllowed as OsStatus == super::EXTERNALIZE_NOT_ALLOWED
    );
    const _: () = assert!(
        sys::errAuthorizationInternalizeNotAllowed as OsStatus == super::INTERNALIZE_NOT_ALLOWED
    );
    const _: () = assert!(sys::errAuthorizationInvalidFlags as OsStatus == super::INVALID_FLAGS);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_flags_are_exact() {
        assert_eq!(CLIENT_ACQUIRE_FLAGS, 0b1_0011);
        assert_eq!(CLIENT_ACQUIRE_FLAGS & FLAG_DESTROY_RIGHTS, 0);
        assert_eq!(CLIENT_ACQUIRE_FLAGS & FLAG_PARTIAL_RIGHTS, 0);
    }

    #[test]
    fn helper_flags_are_noninteractive() {
        assert_eq!(HELPER_COPY_FLAGS, FLAG_EXTEND_RIGHTS);
        assert_eq!(HELPER_COPY_FLAGS & FLAG_INTERACTION_ALLOWED, 0);
        assert_eq!(HELPER_COPY_FLAGS & FLAG_PREAUTHORIZE, 0);
        assert_eq!(HELPER_COPY_FLAGS & FLAG_PARTIAL_RIGHTS, 0);
    }

    #[test]
    fn free_destroys_rights() {
        assert_eq!(FREE_FLAGS, FLAG_DESTROY_RIGHTS);
    }
}
