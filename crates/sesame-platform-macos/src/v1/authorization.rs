//! Client-side Authorization Services acquisition.
//!
//! Factored-application flow (client half):
//!
//! ```text
//! typed right → CString
//! → AuthorizationCreate(right, INTERACTION_ALLOWED | EXTEND_RIGHTS | PREAUTHORIZE)
//! → own the returned handle immediately
//! → AuthorizationMakeExternalForm
//! → return guard + 32-byte proof
//! … apply / recovery RPC while the guard is alive …
//! → AuthorizationFree(DESTROY_RIGHTS) exactly once
//! ```
//!
//! The originating reference must stay alive while the helper
//! internalizes and rechecks the proof, so acquisition returns an
//! owning guard rather than bare bytes.
//!
//! The acquisition core is generic over [`ClientAuthorizationServices`]
//! and has no FFI, so its recording-fake tests run on every target.
//! [`preauthorize`] and the Security.framework seam exist on macOS only.

#![cfg_attr(
    all(not(target_os = "macos"), not(test)),
    expect(
        dead_code,
        reason = "off macOS nothing but the tests calls the acquisition core, which is compiled there so that they run"
    )
)]

use std::ffi::{CStr, CString};
use std::fmt;

use sesame_storage_types::v1::authorization::{
    AUTHORIZATION_EXTERNAL_FORM_LENGTH, AuthorizationExternalFormBytes,
};
use sesame_types::v1::AuthorizationRight;

use super::authorization_abi as abi;

const _: () = assert!(abi::EXTERNAL_FORM_LENGTH == AUTHORIZATION_EXTERNAL_FORM_LENGTH);

// ============================================================================
// Errors
// ============================================================================

/// Authorization Services call that produced a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthorizationOperation {
    /// `AuthorizationCreate`.
    Create,
    /// `AuthorizationMakeExternalForm`.
    Externalize,
    /// `AuthorizationFree(kAuthorizationFlagDestroyRights)`.
    DestroyRights,
}

/// Native call that returned success without honoring its contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientContractViolation {
    /// A successful call produced no handle.
    SuccessWithoutHandle,
}

/// Client authorization outcomes. Cancellation, denial, and
/// unavailable interaction are never collapsed into each other or
/// into a platform failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAuthorizationError {
    /// The user or policy denied the right.
    Denied,
    /// The user dismissed the authorization dialog.
    Cancelled,
    /// No user interaction is possible in this session.
    InteractionNotAllowed,
    /// The compiled right name is unusable (NUL byte).
    InvalidProductIdentity,
    /// Authorization Services rejected the request shape.
    InvalidRequest {
        operation: ClientAuthorizationOperation,
        status: abi::OsStatus,
    },
    /// A native call succeeded without honoring its contract.
    NativeContractViolation {
        operation: ClientAuthorizationOperation,
        violation: ClientContractViolation,
    },
    /// Unclassified Authorization Services failure.
    Platform {
        operation: ClientAuthorizationOperation,
        status: abi::OsStatus,
    },
    /// Destroying rights failed; `prior` preserves any earlier failure.
    CleanupFailed {
        status: abi::OsStatus,
        prior: Option<Box<ClientAuthorizationError>>,
    },
}

impl fmt::Display for ClientAuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied => f.write_str("authorization denied"),
            Self::Cancelled => f.write_str("authorization cancelled"),
            Self::InteractionNotAllowed => {
                f.write_str("authorization requires user interaction, which is unavailable")
            }
            Self::InvalidProductIdentity => f.write_str("invalid compiled authorization right"),
            Self::InvalidRequest { operation, status } => {
                write!(
                    f,
                    "invalid authorization request in {operation:?} (OSStatus {status})"
                )
            }
            Self::NativeContractViolation {
                operation,
                violation,
            } => write!(
                f,
                "native contract violation in {operation:?}: {violation:?}"
            ),
            Self::Platform { operation, status } => {
                write!(
                    f,
                    "authorization failure in {operation:?} (OSStatus {status})"
                )
            }
            Self::CleanupFailed {
                status,
                prior: Some(prior),
            } => write!(
                f,
                "{prior}; destroying rights also failed (OSStatus {status})"
            ),
            Self::CleanupFailed {
                status,
                prior: None,
            } => {
                write!(
                    f,
                    "destroying authorization rights failed (OSStatus {status})"
                )
            }
        }
    }
}

impl std::error::Error for ClientAuthorizationError {}

// ============================================================================
// Native seam
// ============================================================================

/// The three Authorization Services calls the client makes.
pub(crate) trait ClientAuthorizationServices {
    type Handle: Copy + Eq + fmt::Debug;

    /// `AuthorizationCreate` requesting exactly `right` with `flags`.
    fn create(
        &self,
        right: &CStr,
        flags: abi::AuthorizationFlags,
    ) -> (abi::OsStatus, Option<Self::Handle>);

    /// `AuthorizationMakeExternalForm`.
    fn externalize(
        &self,
        handle: Self::Handle,
    ) -> (abi::OsStatus, [u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH]);

    /// `AuthorizationFree`.
    fn free(&self, handle: Self::Handle, flags: abi::AuthorizationFlags) -> abi::OsStatus;
}

// ============================================================================
// Generic acquisition core
// ============================================================================

/// Owns the native API, one live handle, and its externalized proof.
/// Frees with `DESTROY_RIGHTS` exactly once: explicitly through
/// [`Acquired::destroy`] or, as a fail-safe, on drop.
pub(crate) struct Acquired<A: ClientAuthorizationServices> {
    api: A,
    handle: Option<A::Handle>,
    proof: AuthorizationExternalFormBytes,
}

impl<A: ClientAuthorizationServices> Acquired<A> {
    pub(crate) fn acquire(
        api: A,
        right: AuthorizationRight,
    ) -> Result<Self, ClientAuthorizationError> {
        let right_name = CString::new(right.name())
            .map_err(|_| ClientAuthorizationError::InvalidProductIdentity)?;

        let (status, handle) = api.create(&right_name, abi::CLIENT_ACQUIRE_FLAGS);
        if status != abi::SUCCESS {
            // A failed create yields no reference to free.
            return Err(classify_create(status));
        }
        let Some(handle) = handle else {
            return Err(ClientAuthorizationError::NativeContractViolation {
                operation: ClientAuthorizationOperation::Create,
                violation: ClientContractViolation::SuccessWithoutHandle,
            });
        };

        let (status, bytes) = api.externalize(handle);
        if status != abi::SUCCESS {
            let primary = classify_externalize(status);
            return Err(match api.free(handle, abi::FREE_FLAGS) {
                abi::SUCCESS => primary,
                cleanup => ClientAuthorizationError::CleanupFailed {
                    status: cleanup,
                    prior: Some(Box::new(primary)),
                },
            });
        }

        Ok(Self {
            api,
            handle: Some(handle),
            proof: AuthorizationExternalFormBytes::new(bytes),
        })
    }

    pub(crate) fn proof(&self) -> &AuthorizationExternalFormBytes {
        &self.proof
    }

    pub(crate) fn destroy(mut self) -> Result<(), ClientAuthorizationError> {
        match self.handle.take() {
            Some(handle) => match self.api.free(handle, abi::FREE_FLAGS) {
                abi::SUCCESS => Ok(()),
                status => Err(ClientAuthorizationError::CleanupFailed {
                    status,
                    prior: None,
                }),
            },
            None => Ok(()),
        }
    }

    #[cfg(test)]
    fn api(&self) -> &A {
        &self.api
    }
}

impl<A: ClientAuthorizationServices> Drop for Acquired<A> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let status = self.api.free(handle, abi::FREE_FLAGS);
            if status != abi::SUCCESS {
                tracing::error!(
                    status,
                    "AuthorizationFree(DESTROY_RIGHTS) failed during drop"
                );
            }
        }
    }
}

fn classify_create(status: abi::OsStatus) -> ClientAuthorizationError {
    match status {
        abi::DENIED => ClientAuthorizationError::Denied,
        abi::CANCELED => ClientAuthorizationError::Cancelled,
        abi::INTERACTION_NOT_ALLOWED => ClientAuthorizationError::InteractionNotAllowed,
        abi::INVALID_SET
        | abi::INVALID_REF
        | abi::INVALID_TAG
        | abi::INVALID_POINTER
        | abi::INVALID_FLAGS => ClientAuthorizationError::InvalidRequest {
            operation: ClientAuthorizationOperation::Create,
            status,
        },
        _ => ClientAuthorizationError::Platform {
            operation: ClientAuthorizationOperation::Create,
            status,
        },
    }
}

fn classify_externalize(status: abi::OsStatus) -> ClientAuthorizationError {
    match status {
        abi::INVALID_REF | abi::INVALID_POINTER => ClientAuthorizationError::InvalidRequest {
            operation: ClientAuthorizationOperation::Externalize,
            status,
        },
        _ => ClientAuthorizationError::Platform {
            operation: ClientAuthorizationOperation::Externalize,
            status,
        },
    }
}

// ============================================================================
// Production (macOS)
// ============================================================================

#[cfg(target_os = "macos")]
pub use production::{AcquiredAuthorization, preauthorize};

#[cfg(target_os = "macos")]
mod production {
    use std::ffi::CStr;
    use std::ptr::{self, NonNull};

    use security_framework_sys::authorization::{
        AuthorizationCreate, AuthorizationExternalForm, AuthorizationFree, AuthorizationItem,
        AuthorizationMakeExternalForm, AuthorizationRef, AuthorizationRights,
        kAuthorizationExternalFormLength,
    };
    use sesame_storage_types::v1::authorization::{
        AUTHORIZATION_EXTERNAL_FORM_LENGTH, AuthorizationExternalFormBytes,
    };
    use sesame_types::v1::AuthorizationRight;

    use super::{Acquired, ClientAuthorizationError, ClientAuthorizationServices, abi};

    const _: () = assert!(kAuthorizationExternalFormLength == AUTHORIZATION_EXTERNAL_FORM_LENGTH);
    const _: () = assert!(
        std::mem::size_of::<AuthorizationExternalForm>() == AUTHORIZATION_EXTERNAL_FORM_LENGTH
    );

    pub(crate) struct SystemClientAuthorizationServices;

    impl ClientAuthorizationServices for SystemClientAuthorizationServices {
        type Handle = NonNull<std::ffi::c_void>;

        #[expect(
            unsafe_code,
            reason = "Authorization Services has no safe form; the SAFETY comment states why the call is sound"
        )]
        fn create(
            &self,
            right: &CStr,
            flags: abi::AuthorizationFlags,
        ) -> (abi::OsStatus, Option<Self::Handle>) {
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
            let mut raw: AuthorizationRef = ptr::null_mut();
            // SAFETY: `rights` points at one item whose NUL-terminated
            // name borrows `right`; both outlive the call. A NULL
            // environment is permitted. `raw` is a valid out-pointer.
            let status = unsafe { AuthorizationCreate(&rights, ptr::null(), flags, &mut raw) };
            (status, NonNull::new(raw))
        }

        #[expect(
            unsafe_code,
            reason = "Authorization Services has no safe form; the SAFETY comment states why the call is sound"
        )]
        fn externalize(
            &self,
            handle: Self::Handle,
        ) -> (abi::OsStatus, [u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH]) {
            let mut native = AuthorizationExternalForm {
                bytes: [0; kAuthorizationExternalFormLength],
            };
            // SAFETY: `handle` is a live reference owned by `Acquired`;
            // `native` is a valid, writable external form.
            let status = unsafe { AuthorizationMakeExternalForm(handle.as_ptr(), &mut native) };
            let mut bytes = [0_u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH];
            // SAFETY: both buffers are initialized, byte-sized,
            // non-overlapping, and exactly 32 bytes (asserted above).
            unsafe {
                ptr::copy_nonoverlapping(
                    native.bytes.as_ptr().cast::<u8>(),
                    bytes.as_mut_ptr(),
                    AUTHORIZATION_EXTERNAL_FORM_LENGTH,
                );
            }
            (status, bytes)
        }

        #[expect(
            unsafe_code,
            reason = "Authorization Services has no safe form; the SAFETY comment states why the call is sound"
        )]
        fn free(&self, handle: Self::Handle, flags: abi::AuthorizationFlags) -> abi::OsStatus {
            // SAFETY: `handle` is a live reference; `Acquired` frees it
            // at most once.
            unsafe { AuthorizationFree(handle.as_ptr(), flags) }
        }
    }

    /// A preauthorized right held through the privileged RPC.
    ///
    /// Not `Send`: the originating reference stays on the thread that
    /// created it and performs the RPC.
    pub struct AcquiredAuthorization {
        inner: Acquired<SystemClientAuthorizationServices>,
    }

    impl AcquiredAuthorization {
        /// Opaque proof to send in `ApplyRequest` or
        /// `AuthorizeRecoveryRequest`.
        #[must_use]
        pub fn proof(&self) -> &AuthorizationExternalFormBytes {
            self.inner.proof()
        }

        /// Destroy rights and free the reference, reporting the status.
        ///
        /// # Errors
        ///
        /// [`ClientAuthorizationError::CleanupFailed`] when
        /// `AuthorizationFree` fails.
        pub fn destroy(self) -> Result<(), ClientAuthorizationError> {
            self.inner.destroy()
        }
    }

    /// Interactively preauthorize exactly `right` in this process.
    ///
    /// # Errors
    ///
    /// Distinct variants for denial, cancellation, unavailable
    /// interaction, invalid requests, contract violations, and
    /// platform failures.
    pub fn preauthorize(
        right: AuthorizationRight,
    ) -> Result<AcquiredAuthorization, ClientAuthorizationError> {
        Acquired::acquire(SystemClientAuthorizationServices, right)
            .map(|inner| AcquiredAuthorization { inner })
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        Create {
            right: String,
            flags: abi::AuthorizationFlags,
        },
        Externalize {
            handle: u32,
        },
        Free {
            handle: u32,
            flags: abi::AuthorizationFlags,
        },
    }

    struct Recorder {
        create: (abi::OsStatus, Option<u32>),
        externalize: abi::OsStatus,
        free: abi::OsStatus,
        calls: RefCell<Vec<Call>>,
    }

    impl Recorder {
        fn new(
            create: (abi::OsStatus, Option<u32>),
            externalize: abi::OsStatus,
            free: abi::OsStatus,
        ) -> Self {
            Self {
                create,
                externalize,
                free,
                calls: RefCell::new(Vec::new()),
            }
        }

        fn ok() -> Self {
            Self::new((abi::SUCCESS, Some(HANDLE)), abi::SUCCESS, abi::SUCCESS)
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.borrow().clone()
        }

        fn frees(&self) -> usize {
            self.calls
                .borrow()
                .iter()
                .filter(|call| matches!(call, Call::Free { .. }))
                .count()
        }
    }

    impl ClientAuthorizationServices for &Recorder {
        type Handle = u32;

        fn create(&self, right: &CStr, flags: abi::AuthorizationFlags) -> (i32, Option<u32>) {
            self.calls.borrow_mut().push(Call::Create {
                right: right.to_str().unwrap().to_owned(),
                flags,
            });
            self.create
        }

        fn externalize(&self, handle: u32) -> (i32, [u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH]) {
            self.calls.borrow_mut().push(Call::Externalize { handle });
            (self.externalize, EXTERNAL)
        }

        fn free(&self, handle: u32, flags: abi::AuthorizationFlags) -> i32 {
            self.calls.borrow_mut().push(Call::Free { handle, flags });
            self.free
        }
    }

    const HANDLE: u32 = 0xC11E;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the index is below 32; TryFrom is not callable in a const initializer"
    )]
    const EXTERNAL: [u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH] = {
        let mut bytes = [0_u8; AUTHORIZATION_EXTERNAL_FORM_LENGTH];
        let mut index = 0;
        while index < AUTHORIZATION_EXTERNAL_FORM_LENGTH {
            bytes[index] = (index as u8) ^ 0xA5;
            index += 1;
        }
        bytes
    };

    fn free_call() -> Call {
        Call::Free {
            handle: HANDLE,
            flags: abi::FLAG_DESTROY_RIGHTS,
        }
    }

    #[test]
    fn success_calls_create_then_externalize_with_exact_flags() {
        let recorder = Recorder::ok();
        let acquired = Acquired::acquire(&recorder, AuthorizationRight::Administrative).unwrap();
        assert_eq!(
            recorder.calls(),
            vec![
                Call::Create {
                    right: AuthorizationRight::Administrative.name().to_owned(),
                    flags: abi::FLAG_INTERACTION_ALLOWED
                        | abi::FLAG_EXTEND_RIGHTS
                        | abi::FLAG_PREAUTHORIZE,
                },
                Call::Externalize { handle: HANDLE },
            ]
        );
        assert_eq!(acquired.proof().as_bytes(), &EXTERNAL);
        drop(acquired);
    }

    #[test]
    fn handle_is_not_freed_before_destroy() {
        let recorder = Recorder::ok();
        let acquired = Acquired::acquire(&recorder, AuthorizationRight::Administrative).unwrap();
        assert_eq!(recorder.frees(), 0, "reference must outlive the RPC");
        acquired.destroy().unwrap();
        assert_eq!(recorder.calls().last(), Some(&free_call()));
        assert_eq!(recorder.frees(), 1);
    }

    #[test]
    fn destructive_right_is_requested_verbatim_and_differs() {
        let recorder = Recorder::ok();
        let acquired = Acquired::acquire(&recorder, AuthorizationRight::Destructive).unwrap();
        assert!(matches!(
            &recorder.calls()[0],
            Call::Create { right, .. } if right == AuthorizationRight::Destructive.name()
        ));
        assert_ne!(
            AuthorizationRight::Destructive.name(),
            AuthorizationRight::Administrative.name()
        );
        acquired.destroy().unwrap();
    }

    #[test]
    fn drop_without_destroy_frees_exactly_once() {
        let recorder = Recorder::ok();
        drop(Acquired::acquire(&recorder, AuthorizationRight::Administrative).unwrap());
        assert_eq!(recorder.frees(), 1);
        assert_eq!(recorder.calls().last(), Some(&free_call()));
    }

    #[test]
    fn destroy_then_drop_never_double_frees() {
        let recorder = Recorder::ok();
        let acquired = Acquired::acquire(&recorder, AuthorizationRight::Administrative).unwrap();
        acquired.destroy().unwrap();
        assert_eq!(recorder.frees(), 1);
    }

    #[test]
    fn destroy_failure_is_reported() {
        let recorder = Recorder::new((abi::SUCCESS, Some(HANDLE)), abi::SUCCESS, abi::INTERNAL);
        let acquired = Acquired::acquire(&recorder, AuthorizationRight::Administrative).unwrap();
        assert_eq!(
            acquired.destroy(),
            Err(ClientAuthorizationError::CleanupFailed {
                status: abi::INTERNAL,
                prior: None,
            })
        );
        assert_eq!(recorder.frees(), 1);
    }

    #[test]
    fn create_outcomes_stay_distinct_and_never_free() {
        for (status, expected) in [
            (abi::DENIED, ClientAuthorizationError::Denied),
            (abi::CANCELED, ClientAuthorizationError::Cancelled),
            (
                abi::INTERACTION_NOT_ALLOWED,
                ClientAuthorizationError::InteractionNotAllowed,
            ),
            (
                abi::INVALID_FLAGS,
                ClientAuthorizationError::InvalidRequest {
                    operation: ClientAuthorizationOperation::Create,
                    status: abi::INVALID_FLAGS,
                },
            ),
            (
                abi::INVALID_SET,
                ClientAuthorizationError::InvalidRequest {
                    operation: ClientAuthorizationOperation::Create,
                    status: abi::INVALID_SET,
                },
            ),
        ] {
            let recorder = Recorder::new((status, None), abi::SUCCESS, abi::SUCCESS);
            let result = Acquired::acquire(&recorder, AuthorizationRight::Administrative);
            assert_eq!(result.err(), Some(expected), "status {status}");
            assert_eq!(recorder.calls().len(), 1, "status {status}");
        }
    }

    #[test]
    fn unknown_create_status_is_platform_failure_not_denial() {
        let recorder = Recorder::new((-12_345, None), abi::SUCCESS, abi::SUCCESS);
        let result = Acquired::acquire(&recorder, AuthorizationRight::Administrative);
        assert_eq!(
            result.err(),
            Some(ClientAuthorizationError::Platform {
                operation: ClientAuthorizationOperation::Create,
                status: -12_345,
            })
        );
    }

    #[test]
    fn success_without_handle_is_contract_violation() {
        let recorder = Recorder::new((abi::SUCCESS, None), abi::SUCCESS, abi::SUCCESS);
        let result = Acquired::acquire(&recorder, AuthorizationRight::Administrative);
        assert_eq!(
            result.err(),
            Some(ClientAuthorizationError::NativeContractViolation {
                operation: ClientAuthorizationOperation::Create,
                violation: ClientContractViolation::SuccessWithoutHandle,
            })
        );
        assert_eq!(recorder.calls().len(), 1);
    }

    #[test]
    fn externalize_failure_frees_same_handle_once() {
        let recorder = Recorder::new(
            (abi::SUCCESS, Some(HANDLE)),
            abi::EXTERNALIZE_NOT_ALLOWED,
            abi::SUCCESS,
        );
        let result = Acquired::acquire(&recorder, AuthorizationRight::Administrative);
        assert_eq!(
            result.err(),
            Some(ClientAuthorizationError::Platform {
                operation: ClientAuthorizationOperation::Externalize,
                status: abi::EXTERNALIZE_NOT_ALLOWED,
            })
        );
        assert_eq!(recorder.frees(), 1);
        assert_eq!(recorder.calls().last(), Some(&free_call()));
    }

    #[test]
    fn externalize_and_cleanup_failures_are_both_preserved() {
        let recorder = Recorder::new(
            (abi::SUCCESS, Some(HANDLE)),
            abi::INVALID_REF,
            abi::INTERNAL,
        );
        let result = Acquired::acquire(&recorder, AuthorizationRight::Administrative);
        assert_eq!(
            result.err(),
            Some(ClientAuthorizationError::CleanupFailed {
                status: abi::INTERNAL,
                prior: Some(Box::new(ClientAuthorizationError::InvalidRequest {
                    operation: ClientAuthorizationOperation::Externalize,
                    status: abi::INVALID_REF,
                })),
            })
        );
        assert_eq!(recorder.frees(), 1);
    }

    #[test]
    fn same_handle_is_used_for_every_call() {
        let recorder = Recorder::ok();
        let acquired = Acquired::acquire(&recorder, AuthorizationRight::Destructive).unwrap();
        acquired.destroy().unwrap();
        for call in recorder.calls() {
            match call {
                Call::Create { .. } => {}
                Call::Externalize { handle } | Call::Free { handle, .. } => {
                    assert_eq!(handle, HANDLE);
                }
            }
        }
    }

    #[test]
    fn proof_is_not_exposed_through_error_or_debug() {
        let recorder = Recorder::ok();
        let acquired = Acquired::acquire(&recorder, AuthorizationRight::Administrative).unwrap();
        let rendered = format!("{:?}", acquired.proof());
        assert!(!rendered.contains("165"), "0xA5 must not be printed");
        assert!(!rendered.to_ascii_lowercase().contains("a5"));
        assert_eq!(acquired.api().calls().len(), 2);
        acquired.destroy().unwrap();
    }
}
