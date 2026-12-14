//! AuthorizationDB right definitions and their installation.
//!
//! Right definitions are generated from product identity and installed
//! by the root helper at package install time through
//! `AuthorizationRightGet` / `AuthorizationRightSet` /
//! `AuthorizationRightRemove` (`Security/Authorization.h`). Install is
//! get → compare → set → get → verify; uninstall removes only rights
//! this product owns.
//!
//! Every right uses `class = user`, `group = admin`, `shared = false`
//! (no reuse by another authorization instance), `authenticate-user =
//! true`, `allow-root = false` (root is not implicitly authorized), and
//! `timeout = AUTHORIZATION_CREDENTIAL_TIMEOUT`. authd grants a
//! preauthorized right of timeout 0 without authenticating anyone
//! (`OSX/authd/engine.m`, `_evaluate_class_user`: "authorization that
//! timeout immediately cannot be preauthorized"), and the helper's later
//! check, made without interaction, is satisfied only by a credential
//! younger than the timeout (`_evaluate_user_credential_for_rule`). The
//! system's own right for the same flow, `com.apple.ServiceManagement.
//! blesshelper`, is `user`, `admin`, timeout 30 (`authorization.plist`).

use std::ffi::{CStr, CString};

use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use sesame_types::v1::AuthorizationRight;

use super::authorization_abi as abi;

/// `AUTHORIZATION_CREDENTIAL_TIMEOUT` in the policy database's unit,
/// whole seconds.
const CREDENTIAL_TIMEOUT_SECONDS: i64 = {
    let seconds = sesame_types::v1::AUTHORIZATION_CREDENTIAL_TIMEOUT.as_secs();
    assert!(
        seconds > 0 && seconds <= i64::MAX.cast_unsigned(),
        "a right's timeout is positive seconds"
    );
    seconds.cast_signed()
};

/// One right definition as installed in the policy database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RightDefinition {
    pub class: &'static str,
    pub group: &'static str,
    pub shared: bool,
    pub timeout: i64,
    pub authenticate_user: bool,
    pub allow_root: bool,
    pub comment: String,
}

impl RightDefinition {
    /// The definition for `right`.
    #[must_use]
    pub fn for_right(right: AuthorizationRight) -> Self {
        let comment = match right {
            AuthorizationRight::Administrative => {
                "Open Sesame: create, configure, mount, and repair the workspace volume"
            }
            AuthorizationRight::Destructive => {
                "Open Sesame: permanently delete the workspace volume and all of its data"
            }
            AuthorizationRight::AuditEnrollment => {
                "Open Sesame: hold an installation's audit history in the storage helper's custody"
            }
            AuthorizationRight::ServiceRun => {
                "Open Sesame: run one of the account's daemons as a service of the system"
            }
        };
        Self {
            class: "user",
            group: "admin",
            shared: false,
            timeout: CREDENTIAL_TIMEOUT_SECONDS,
            authenticate_user: true,
            allow_root: false,
            comment: comment.to_owned(),
        }
    }

    fn to_dictionary(&self) -> CFDictionary<CFString, CFType> {
        let entries: Vec<(CFString, CFType)> = vec![
            (
                CFString::from_static_string("class"),
                CFString::new(self.class).as_CFType(),
            ),
            (
                CFString::from_static_string("group"),
                CFString::new(self.group).as_CFType(),
            ),
            (
                CFString::from_static_string("shared"),
                CFBoolean::from(self.shared).as_CFType(),
            ),
            (
                CFString::from_static_string("timeout"),
                CFNumber::from(self.timeout).as_CFType(),
            ),
            (
                CFString::from_static_string("authenticate-user"),
                CFBoolean::from(self.authenticate_user).as_CFType(),
            ),
            (
                CFString::from_static_string("allow-root"),
                CFBoolean::from(self.allow_root).as_CFType(),
            ),
            (
                CFString::from_static_string("comment"),
                CFString::new(&self.comment).as_CFType(),
            ),
        ];
        CFDictionary::from_CFType_pairs(&entries)
    }

    /// Whether an installed dictionary matches this definition on every
    /// field this product sets. Extra keys the system adds (`created`,
    /// `modified`, `version`) are ignored.
    fn matches(&self, installed: &CFDictionary<CFString, CFType>) -> bool {
        let string = |key: &str| {
            installed
                .find(&CFString::new(key))
                .and_then(|value| value.downcast::<CFString>())
                .map(|value| value.to_string())
        };
        let boolean = |key: &str| {
            installed
                .find(&CFString::new(key))
                .and_then(|value| value.downcast::<CFBoolean>())
                .map(bool::from)
        };
        let integer = |key: &str| {
            installed
                .find(&CFString::new(key))
                .and_then(|value| value.downcast::<CFNumber>())
                .and_then(|value| value.to_i64())
        };
        string("class").as_deref() == Some(self.class)
            && string("group").as_deref() == Some(self.group)
            && boolean("shared") == Some(self.shared)
            && integer("timeout") == Some(self.timeout)
            && boolean("authenticate-user") == Some(self.authenticate_user)
            && boolean("allow-root") == Some(self.allow_root)
    }
}

/// Failure while reading or writing the policy database.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthorizationDbError {
    #[error("right name contains NUL")]
    InvalidRightName,
    #[error("AuthorizationCreate failed (OSStatus {0})")]
    Create(abi::OsStatus),
    #[error("AuthorizationRightGet {right} failed (OSStatus {status})")]
    Get {
        right: String,
        status: abi::OsStatus,
    },
    #[error("AuthorizationRightSet {right} failed (OSStatus {status})")]
    Set {
        right: String,
        status: abi::OsStatus,
    },
    #[error("AuthorizationRightRemove {right} failed (OSStatus {status})")]
    Remove {
        right: String,
        status: abi::OsStatus,
    },
    #[error("right {right} does not match its definition after installation")]
    Verify { right: String },
}

/// What an installation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RightInstallation {
    AlreadyCorrect,
    Installed,
}

/// `errAuthorizationDenied` is what `AuthorizationRightGet` returns for
/// an unknown right.
const RIGHT_ABSENT: abi::OsStatus = abi::DENIED;

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "the policy database is reached through Security.framework alone: this module is those three calls and the reference they need, each with its SAFETY comment"
)]
mod native {
    use std::ffi::c_char;
    use std::ptr;

    use core_foundation::base::{CFType, CFTypeRef, TCFType};
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::string::{CFString, CFStringRef};
    use security_framework_sys::authorization::{
        AuthorizationCreate, AuthorizationFree, AuthorizationRef,
    };

    use super::{AuthorizationDbError, abi};

    // `Security/Authorization.h`, macOS 26 SDK.
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn AuthorizationRightGet(
            right_name: *const c_char,
            right_definition: *mut CFDictionaryRef,
        ) -> abi::OsStatus;
        fn AuthorizationRightSet(
            authorization: AuthorizationRef,
            right_name: *const c_char,
            right_definition: CFTypeRef,
            description_key: CFStringRef,
            bundle: *const std::ffi::c_void,
            locale_table_name: CFStringRef,
        ) -> abi::OsStatus;
        fn AuthorizationRightRemove(
            authorization: AuthorizationRef,
            right_name: *const c_char,
        ) -> abi::OsStatus;
    }

    /// An `AuthorizationRef` used only to edit the policy database as
    /// root; freed on drop.
    pub(super) struct EditingAuthorization(AuthorizationRef);

    impl EditingAuthorization {
        pub(super) fn new() -> Result<Self, AuthorizationDbError> {
            let mut raw: AuthorizationRef = ptr::null_mut();
            // SAFETY: NULL rights and environment are permitted; `raw` is a
            // valid out-pointer.
            let status = unsafe {
                AuthorizationCreate(ptr::null(), ptr::null(), abi::FLAG_DEFAULTS, &mut raw)
            };
            if status != abi::SUCCESS || raw.is_null() {
                return Err(AuthorizationDbError::Create(status));
            }
            Ok(Self(raw))
        }
    }

    impl Drop for EditingAuthorization {
        fn drop(&mut self) {
            // SAFETY: `self.0` came from a successful `AuthorizationCreate`
            // and is freed exactly once.
            unsafe { AuthorizationFree(self.0, abi::FLAG_DESTROY_RIGHTS) };
        }
    }

    /// `AuthorizationRightGet`: `Ok(None)` when the right is not defined
    /// (`errAuthorizationDenied`, per `Authorization.h`).
    pub(super) fn get(
        right: &std::ffi::CStr,
    ) -> Result<Option<CFDictionary<CFString, CFType>>, abi::OsStatus> {
        let mut raw: CFDictionaryRef = ptr::null();
        // SAFETY: NUL-terminated name; valid out-pointer receiving +1.
        let status = unsafe { AuthorizationRightGet(right.as_ptr(), &mut raw) };
        match status {
            abi::SUCCESS if !raw.is_null() => {
                // SAFETY: +1 dictionary returned to us; released by the
                // wrapper exactly once.
                Ok(Some(unsafe { CFDictionary::wrap_under_create_rule(raw) }))
            }
            abi::SUCCESS | super::RIGHT_ABSENT => Ok(None),
            status => Err(status),
        }
    }

    pub(super) fn set(
        authorization: &EditingAuthorization,
        right: &std::ffi::CStr,
        definition: &CFDictionary<CFString, CFType>,
        description: &str,
    ) -> abi::OsStatus {
        let description = CFString::new(description);
        // SAFETY: live authorization, NUL-terminated name, live CF objects;
        // NULL bundle and locale table are permitted.
        unsafe {
            AuthorizationRightSet(
                authorization.0,
                right.as_ptr(),
                definition.as_CFTypeRef(),
                description.as_concrete_TypeRef(),
                ptr::null(),
                ptr::null(),
            )
        }
    }

    pub(super) fn remove(
        authorization: &EditingAuthorization,
        right: &std::ffi::CStr,
    ) -> abi::OsStatus {
        // SAFETY: live authorization and NUL-terminated name.
        unsafe { AuthorizationRightRemove(authorization.0, right.as_ptr()) }
    }
}

fn right_name(right: AuthorizationRight) -> Result<CString, AuthorizationDbError> {
    CString::new(right.name()).map_err(|_| AuthorizationDbError::InvalidRightName)
}

/// Install (or verify) the definition of `right`: get → compare → set →
/// get → verify.
///
/// # Errors
///
/// Any policy-database failure, or a post-set read that does not match.
#[cfg(target_os = "macos")]
pub fn install_right(right: AuthorizationRight) -> Result<RightInstallation, AuthorizationDbError> {
    let name = right_name(right)?;
    let definition = RightDefinition::for_right(right);
    let installed = read(&name, right)?;
    if installed
        .as_ref()
        .is_some_and(|installed| definition.matches(installed))
    {
        return Ok(RightInstallation::AlreadyCorrect);
    }
    let authorization = native::EditingAuthorization::new()?;
    let status = native::set(
        &authorization,
        &name,
        &definition.to_dictionary(),
        &definition.comment,
    );
    if status != abi::SUCCESS {
        return Err(AuthorizationDbError::Set {
            right: right.name().to_owned(),
            status,
        });
    }
    match read(&name, right)? {
        Some(now) if definition.matches(&now) => Ok(RightInstallation::Installed),
        _ => Err(AuthorizationDbError::Verify {
            right: right.name().to_owned(),
        }),
    }
}

/// Remove `right` if present; verify absence afterwards.
///
/// # Errors
///
/// Any policy-database failure, or the right still present afterwards.
#[cfg(target_os = "macos")]
pub fn remove_right(right: AuthorizationRight) -> Result<(), AuthorizationDbError> {
    let name = right_name(right)?;
    if read(&name, right)?.is_none() {
        return Ok(());
    }
    let authorization = native::EditingAuthorization::new()?;
    let status = native::remove(&authorization, &name);
    if status != abi::SUCCESS {
        return Err(AuthorizationDbError::Remove {
            right: right.name().to_owned(),
            status,
        });
    }
    if read(&name, right)?.is_some() {
        return Err(AuthorizationDbError::Verify {
            right: right.name().to_owned(),
        });
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn read(
    name: &CStr,
    right: AuthorizationRight,
) -> Result<Option<CFDictionary<CFString, CFType>>, AuthorizationDbError> {
    native::get(name).map_err(|status| AuthorizationDbError::Get {
        right: right.name().to_owned(),
        status,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions_are_unshared_admin_authenticated_and_preauthorizable() {
        for right in AuthorizationRight::ALL {
            let definition = RightDefinition::for_right(right);
            assert_eq!(definition.class, "user");
            assert_eq!(definition.group, "admin");
            assert!(!definition.shared);
            // A zero timeout is granted at preauthorization without
            // authentication and never satisfies the helper's check.
            assert!(definition.timeout > 0);
            assert_eq!(
                u64::try_from(definition.timeout).unwrap(),
                sesame_types::v1::AUTHORIZATION_CREDENTIAL_TIMEOUT.as_secs()
            );
            assert!(definition.authenticate_user);
            assert!(!definition.allow_root);
        }
        let comments =
            AuthorizationRight::ALL.map(|right| RightDefinition::for_right(right).comment);
        for (index, comment) in comments.iter().enumerate() {
            assert!(!comments[index + 1..].contains(comment), "{comment}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn dictionary_round_trips_through_matches() {
        let definition = RightDefinition::for_right(AuthorizationRight::Administrative);
        assert!(definition.matches(&definition.to_dictionary()));
        let mut shared = definition.clone();
        shared.shared = true;
        assert!(!definition.matches(&shared.to_dictionary()));
    }
}
