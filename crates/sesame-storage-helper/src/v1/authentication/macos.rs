//! Production Authorization Services seam for the helper.
//!
//! The only code in the helper that calls Security.framework
//! authorization functions. Policy (which right, which flags, cleanup
//! ordering, status classification) lives in `macos_validator` and is
//! exercised by recording fakes on every target; this module performs
//! the three native calls exactly as instructed.

use std::ffi::CStr;
use std::ptr::{self, NonNull};

use security_framework_sys::authorization::{
    AuthorizationCopyRights, AuthorizationCreateFromExternalForm, AuthorizationExternalForm,
    AuthorizationFree, AuthorizationItem, AuthorizationRef, AuthorizationRights,
    kAuthorizationExternalFormLength,
};
use sesame_platform_macos::v1::authorization_abi as abi;
use sesame_storage_types::v1::authorization::AUTHORIZATION_EXTERNAL_FORM_LENGTH;

use super::OperationAuthorizer;
use super::macos_validator::{
    AuthorizationServices, ExternalFormValidator, MacOsOperationAuthorizer,
};

const _: () = assert!(kAuthorizationExternalFormLength == AUTHORIZATION_EXTERNAL_FORM_LENGTH);
const _: () =
    assert!(std::mem::size_of::<AuthorizationExternalForm>() == AUTHORIZATION_EXTERNAL_FORM_LENGTH);

/// Security.framework implementation of the three-call seam.
pub(crate) struct SystemAuthorizationServices;

impl AuthorizationServices for SystemAuthorizationServices {
    type Handle = NonNull<std::ffi::c_void>;

    #[expect(
        unsafe_code,
        reason = "copies the external form into the native struct and internalizes it through Security.framework"
    )]
    fn internalize(
        &self,
        external_form: &[u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH],
    ) -> (abi::OsStatus, Option<Self::Handle>) {
        let mut native = AuthorizationExternalForm {
            bytes: [0; kAuthorizationExternalFormLength],
        };
        // SAFETY: `native.bytes` is `[c_char; 32]` and `external_form`
        // is `[u8; 32]`; both are fully initialized, byte-sized,
        // non-overlapping, and exactly
        // `AUTHORIZATION_EXTERNAL_FORM_LENGTH` bytes (asserted above).
        unsafe {
            ptr::copy_nonoverlapping(
                external_form.as_ptr(),
                native.bytes.as_mut_ptr().cast::<u8>(),
                AUTHORIZATION_EXTERNAL_FORM_LENGTH,
            );
        }
        let mut raw: AuthorizationRef = ptr::null_mut();
        // SAFETY: `native` is a valid, initialized external form that
        // outlives the call; `raw` is a valid out-pointer on the stack.
        let status = unsafe { AuthorizationCreateFromExternalForm(&native, &mut raw) };
        (status, NonNull::new(raw))
    }

    #[expect(
        unsafe_code,
        reason = "AuthorizationCopyRights on a handle the validator's guard owns"
    )]
    fn copy_rights(
        &self,
        handle: Self::Handle,
        right: &CStr,
        flags: abi::AuthorizationFlags,
    ) -> abi::OsStatus {
        let mut item = AuthorizationItem {
            name: right.as_ptr(),
            valueLength: 0,
            value: ptr::null_mut(),
            flags: 0,
        };
        let rights = AuthorizationRights {
            count: 1,
            items: &mut item,
        };
        // SAFETY: `handle` came from a successful internalization and
        // has not been freed (the validator's guard owns it). `rights`
        // points at one item whose NUL-terminated name borrows `right`,
        // both live for the call. Environment and authorized-rights
        // out-pointer are NULL, which the API permits.
        unsafe {
            AuthorizationCopyRights(
                handle.as_ptr(),
                &rights,
                ptr::null(),
                flags,
                ptr::null_mut(),
            )
        }
    }

    #[expect(
        unsafe_code,
        reason = "AuthorizationFree, called at most once per handle by the validator's guard"
    )]
    fn free(&self, handle: Self::Handle, flags: abi::AuthorizationFlags) -> abi::OsStatus {
        // SAFETY: `handle` came from a successful internalization; the
        // guard calls `free` at most once per handle.
        unsafe { AuthorizationFree(handle.as_ptr(), flags) }
    }
}

/// Production macOS authorizer.
#[must_use]
pub fn production_authorizer() -> impl OperationAuthorizer + 'static {
    MacOsOperationAuthorizer::new(ExternalFormValidator::new(SystemAuthorizationServices))
}
