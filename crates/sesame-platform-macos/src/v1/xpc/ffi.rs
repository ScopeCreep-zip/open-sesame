//! Complete public libxpc, libdispatch, and Security.framework
//! declarations for the workspace transport.
//!
//! Every relevant public capability from macOS 26 SDK is bound here.
//! Apple's underscored exported symbols are behind `#[link_name]`.
//! Safe wrappers in sibling modules are the only consumers.
//!
//! Authority classification per declaration:
//!   [A] operational authority
//!   [E] authentication evidence
//!   [D] diagnostic only — must not enter principal or authorization
//!   [P] product policy selection — bound but restricted by safe layer
//!
//! Sources, `MacOSX26.5.sdk`:
//!   `usr/include/xpc/connection.h`
//!   `usr/include/xpc/peer_requirement.h`
//!   `usr/include/xpc/rich_error.h`
//!   `usr/include/xpc/xpc.h`
//!   `usr/include/dispatch/data.h`
//!   `usr/include/dispatch/queue.h`
//!   `Security.framework/Headers/SecCode.h`
//!   `Security.framework/Headers/SecRequirement.h`

#![expect(
    non_camel_case_types,
    non_upper_case_globals,
    reason = "the declarations keep the names the SDK headers give them"
)]
#![expect(
    unsafe_code,
    reason = "the predicates below read the type of a caller-supplied XPC object; each states its contract under # Safety"
)]

use std::ffi::{c_char, c_int, c_void};

use block2::Block;
use core_foundation::base::OSStatus;
use core_foundation::dictionary::CFDictionaryRef;
use core_foundation::error::CFErrorRef;
use core_foundation::string::CFStringRef;
use security_framework_sys::code_signing::{SecCodeRef, SecRequirementRef};

// ============================================================================
// Opaque types
// ============================================================================

pub(crate) type xpc_object_t = *mut c_void;
pub(crate) type xpc_connection_t = xpc_object_t;
pub(crate) type xpc_peer_requirement_t = xpc_object_t;
pub(crate) type xpc_rich_error_t = xpc_object_t;
pub(crate) type dispatch_queue_t = *mut c_void;
pub(crate) type dispatch_data_t = *mut c_void;
pub(crate) type dispatch_queue_attr_t = *const c_void;
/// `dispatch_function_t`: `void (*)(void *)`. Nullable because
/// `dispatch_set_finalizer_f` accepts null to clear a finalizer.
pub(crate) type dispatch_function_t = Option<unsafe extern "C" fn(*mut c_void)>;
pub(crate) type dispatch_block_t = *const Block<dyn Fn()>;
pub(crate) type xpc_type_t = *const XpcTypeOpaque;
pub(crate) type SecCSFlags = u32;

/// `au_asid_t` — audit session identifier. Signed `i32` on Darwin
/// (`bsm/audit.h`). `xpc_connection_get_asid` returns this type.
pub(crate) type au_asid_t = i32;

/// Diagnostic-only PID wrapper. Apple explicitly warns about PID
/// reuse (`connection.h` 648-673). Must never enter
/// `AuthenticatedClient`, `RecoveryPrincipal`, authorization policy,
/// plan ownership, or message continuity.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DiagnosticProcessId(pub(crate) libc::pid_t);

#[repr(C)]
pub(crate) struct XpcTypeOpaque {
    _opaque: [u8; 0],
}

/// `xpc_handler_t`: `void (^)(xpc_object_t)`.
pub(crate) type xpc_handler_t = Block<dyn Fn(xpc_object_t)>;

/// `xpc_dictionary_applier_t`: `bool (^)(const char *, xpc_object_t)`.
pub(crate) type xpc_dictionary_applier_t = Block<dyn Fn(*const c_char, xpc_object_t) -> bool>;

// ============================================================================
// Compile-time ABI assertions
// ============================================================================

const _: () = assert!(size_of::<au_asid_t>() == 4);
const _: () = assert!(size_of::<SecCSFlags>() == 4);
const _: () = assert!(size_of::<xpc_object_t>() == size_of::<*mut c_void>());
const _: () = assert!(size_of::<DiagnosticProcessId>() == size_of::<libc::pid_t>());

// ============================================================================
// Constants
// ============================================================================

/// [A] Listener flag for `xpc_connection_create_mach_service`.
pub(crate) const XPC_CONNECTION_MACH_SERVICE_LISTENER: u64 = 1 << 0;
/// [A] Privileged-bootstrap flag for `xpc_connection_create_mach_service`.
pub(crate) const XPC_CONNECTION_MACH_SERVICE_PRIVILEGED: u64 = 1 << 1;

pub(crate) const kSecCSDefaultFlags: SecCSFlags = 0;
/// [E] Required for `SecCodeCopySigningInformation` to include
/// Team ID, certificates, and signing time.
pub(crate) const kSecCSSigningInformation: SecCSFlags = 1 << 1;
/// [E] Include requirement information (designated requirement).
pub(crate) const kSecCSRequirementInformation: SecCSFlags = 1 << 2;
/// [E] Include dynamic (live process) status in signing information.
pub(crate) const kSecCSDynamicInformation: SecCSFlags = 1 << 3;

/// [E] Ad-hoc signature detection in `kSecCodeInfoFlags`.
pub(crate) const kSecCodeSignatureAdhoc: u32 = 0x0002;
/// [E] Hardened runtime detection in `kSecCodeInfoFlags`.
pub(crate) const kSecCodeSignatureRuntime: u32 = 0x0001_0000;

// ============================================================================
// libxpc — type discriminators and error sentinels
// ============================================================================

#[link(name = "System", kind = "dylib")]
unsafe extern "C" {
    // Type discriminators (compared via xpc_get_type).

    #[link_name = "_xpc_type_dictionary"]
    pub(crate) static XPC_TYPE_DICTIONARY_STORAGE: XpcTypeOpaque;

    #[link_name = "_xpc_type_error"]
    pub(crate) static XPC_TYPE_ERROR_STORAGE: XpcTypeOpaque;

    #[link_name = "_xpc_type_connection"]
    pub(crate) static XPC_TYPE_CONNECTION_STORAGE: XpcTypeOpaque;

    /// `xpc.h` 223-229.
    #[link_name = "_xpc_type_data"]
    pub(crate) static XPC_TYPE_DATA_STORAGE: XpcTypeOpaque;

    /// `xpc.h` 232-238.
    #[link_name = "_xpc_type_string"]
    pub(crate) static XPC_TYPE_STRING_STORAGE: XpcTypeOpaque;

    /// `xpc.h` 335-337.
    #[link_name = "_xpc_type_rich_error"]
    pub(crate) static XPC_TYPE_RICH_ERROR_STORAGE: XpcTypeOpaque;

    // Error sentinels (compared by pointer identity against the
    // received object itself — not through xpc_get_type).

    #[link_name = "_xpc_error_connection_interrupted"]
    pub(crate) static XPC_ERROR_CONNECTION_INTERRUPTED_STORAGE: XpcTypeOpaque;

    #[link_name = "_xpc_error_connection_invalid"]
    pub(crate) static XPC_ERROR_CONNECTION_INVALID_STORAGE: XpcTypeOpaque;

    #[link_name = "_xpc_error_termination_imminent"]
    pub(crate) static XPC_ERROR_TERMINATION_IMMINENT_STORAGE: XpcTypeOpaque;

    #[link_name = "_xpc_error_peer_code_signing_requirement"]
    pub(crate) static XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT_STORAGE: XpcTypeOpaque;

    // ====================================================================
    // Object lifecycle
    // ====================================================================

    pub(crate) fn xpc_retain(object: xpc_object_t) -> xpc_object_t;
    pub(crate) fn xpc_release(object: xpc_object_t);
    pub(crate) fn xpc_get_type(object: xpc_object_t) -> xpc_type_t;

    /// [D] Heap-allocated debug description. Caller must `free(3)`.
    pub(crate) fn xpc_copy_description(object: xpc_object_t) -> *mut c_char;

    // ====================================================================
    // Dictionary
    // ====================================================================

    pub(crate) fn xpc_dictionary_create_empty() -> xpc_object_t;
    pub(crate) fn xpc_dictionary_create_reply(original: xpc_object_t) -> xpc_object_t;
    pub(crate) fn xpc_dictionary_get_count(dictionary: xpc_object_t) -> usize;
    pub(crate) fn xpc_dictionary_set_value(
        dictionary: xpc_object_t,
        key: *const c_char,
        value: xpc_object_t,
    );
    pub(crate) fn xpc_dictionary_get_value(
        dictionary: xpc_object_t,
        key: *const c_char,
    ) -> xpc_object_t;
    pub(crate) fn xpc_dictionary_get_data(
        dictionary: xpc_object_t,
        key: *const c_char,
        length: *mut usize,
    ) -> *const c_void;
    pub(crate) fn xpc_dictionary_set_string(
        dictionary: xpc_object_t,
        key: *const c_char,
        string: *const c_char,
    );
    pub(crate) fn xpc_dictionary_get_string(
        dictionary: xpc_object_t,
        key: *const c_char,
    ) -> *const c_char;
    pub(crate) fn xpc_dictionary_get_remote_connection(
        dictionary: xpc_object_t,
    ) -> xpc_connection_t;

    // ====================================================================
    // Data
    // ====================================================================

    pub(crate) fn xpc_data_create_with_dispatch_data(data: dispatch_data_t) -> xpc_object_t;
    pub(crate) fn xpc_data_get_length(xdata: xpc_object_t) -> usize;
    pub(crate) fn xpc_data_get_bytes_ptr(xdata: xpc_object_t) -> *const c_void;
    /// Bounded copy of `length` bytes at `offset`; returns bytes copied.
    pub(crate) fn xpc_data_get_bytes(
        xdata: xpc_object_t,
        buffer: *mut c_void,
        offset: usize,
        length: usize,
    ) -> usize;

    // ====================================================================
    // String (`xpc.h` 874-971)
    // ====================================================================

    pub(crate) fn xpc_string_create(string: *const c_char) -> xpc_object_t;
    pub(crate) fn xpc_string_get_length(xstring: xpc_object_t) -> usize;
    pub(crate) fn xpc_string_get_string_ptr(xstring: xpc_object_t) -> *const c_char;

    /// Iterate every key/value pair (`xpc.h` 2054-2080); strict shape
    /// validation enumerates keys rather than trusting the count alone.
    pub(crate) fn xpc_dictionary_apply(
        dictionary: xpc_object_t,
        applier: &xpc_dictionary_applier_t,
    ) -> bool;

    // ====================================================================
    // Connection lifecycle [A]
    // ====================================================================

    #[cfg(test)]
    pub(crate) fn xpc_connection_create(
        name: *const c_char,
        queue: dispatch_queue_t,
    ) -> xpc_connection_t;
    #[cfg(test)]
    pub(crate) fn xpc_endpoint_create(connection: xpc_connection_t) -> xpc_object_t;
    #[cfg(test)]
    pub(crate) fn xpc_connection_create_from_endpoint(endpoint: xpc_object_t) -> xpc_connection_t;

    pub(crate) fn xpc_connection_create_mach_service(
        name: *const c_char,
        target_queue: dispatch_queue_t,
        flags: u64,
    ) -> xpc_connection_t;
    pub(crate) fn xpc_connection_set_target_queue(
        connection: xpc_connection_t,
        target_queue: dispatch_queue_t,
    );
    pub(crate) fn xpc_connection_set_event_handler(
        connection: xpc_connection_t,
        handler: &xpc_handler_t,
    );
    pub(crate) fn xpc_connection_activate(connection: xpc_connection_t);
    pub(crate) fn xpc_connection_cancel(connection: xpc_connection_t);
    pub(crate) fn xpc_connection_send_message(connection: xpc_connection_t, message: xpc_object_t);
    pub(crate) fn xpc_connection_send_message_with_reply(
        connection: xpc_connection_t,
        message: xpc_object_t,
        reply_queue: dispatch_queue_t,
        handler: &xpc_handler_t,
    );
    /// Bound for complete coverage. Apple documents indefinite blocking
    /// and deadlock conditions. Production transport must not call this.
    pub(crate) fn xpc_connection_send_message_with_reply_sync(
        connection: xpc_connection_t,
        message: xpc_object_t,
    ) -> xpc_object_t;
    /// [A] Barrier against connection message-send activity.
    /// The barrier block runs after all prior sends complete.
    pub(crate) fn xpc_connection_send_barrier(
        connection: xpc_connection_t,
        barrier: dispatch_block_t,
    );

    // ====================================================================
    // Connection identity
    // ====================================================================

    /// [E] EUID of the remote peer at connection time.
    pub(crate) fn xpc_connection_get_euid(connection: xpc_connection_t) -> libc::uid_t;
    /// [E] EGID of the remote peer at connection time.
    pub(crate) fn xpc_connection_get_egid(connection: xpc_connection_t) -> libc::gid_t;
    /// [E] Audit session identifier at connection time.
    pub(crate) fn xpc_connection_get_asid(connection: xpc_connection_t) -> au_asid_t;
    /// [D] PID of the remote peer. Apple warns about reuse
    /// (`connection.h` 648-673). Wrapped as `DiagnosticProcessId`.
    pub(crate) fn xpc_connection_get_pid(connection: xpc_connection_t) -> libc::pid_t;

    // ====================================================================
    // Connection peer requirements [P]
    // ====================================================================

    /// [P] Typed peer requirement. Must be called at most once per
    /// connection. Production uses team identity; other variants are
    /// bound for testing and future policy.
    pub(crate) fn xpc_connection_set_peer_requirement(
        connection: xpc_connection_t,
        requirement: xpc_peer_requirement_t,
    );

    // Older single-shot setters (`connection.h` 759-981). Each returns 0
    // on success. At most one `set_peer_*` per connection; the safe
    // layer's typestate admits exactly one. [P]
    pub(crate) fn xpc_connection_set_peer_code_signing_requirement(
        connection: xpc_connection_t,
        requirement: *const c_char,
    ) -> c_int;
    pub(crate) fn xpc_connection_set_peer_entitlement_exists_requirement(
        connection: xpc_connection_t,
        entitlement: *const c_char,
    ) -> c_int;
    pub(crate) fn xpc_connection_set_peer_entitlement_matches_value_requirement(
        connection: xpc_connection_t,
        entitlement: *const c_char,
        value: xpc_object_t,
    ) -> c_int;
    pub(crate) fn xpc_connection_set_peer_team_identity_requirement(
        connection: xpc_connection_t,
        signing_identifier: *const c_char,
    ) -> c_int;
    pub(crate) fn xpc_connection_set_peer_platform_identity_requirement(
        connection: xpc_connection_t,
        signing_identifier: *const c_char,
    ) -> c_int;
    pub(crate) fn xpc_connection_set_peer_lightweight_code_requirement(
        connection: xpc_connection_t,
        lwcr: xpc_object_t,
    ) -> c_int;

    // ====================================================================
    // Peer requirement creation [P] (macOS 26.0+)
    // ====================================================================

    /// [P] Same Team ID as current process, exact signing identifier.
    /// Production transport uses this exclusively.
    pub(crate) fn xpc_peer_requirement_create_team_identity(
        signing_identifier: *const c_char,
        error_out: *mut xpc_rich_error_t,
    ) -> xpc_peer_requirement_t;

    /// [P] Platform binary with optional signing identifier.
    pub(crate) fn xpc_peer_requirement_create_platform_identity(
        signing_identifier: *const c_char,
        error_out: *mut xpc_rich_error_t,
    ) -> xpc_peer_requirement_t;

    /// [P] Entitlement existence requirement.
    pub(crate) fn xpc_peer_requirement_create_entitlement_exists(
        entitlement: *const c_char,
        error_out: *mut xpc_rich_error_t,
    ) -> xpc_peer_requirement_t;

    /// [P] Entitlement value-match requirement.
    pub(crate) fn xpc_peer_requirement_create_entitlement_matches_value(
        entitlement: *const c_char,
        value: xpc_object_t,
        error_out: *mut xpc_rich_error_t,
    ) -> xpc_peer_requirement_t;

    /// [P] Lightweight code requirement from a dictionary constraint.
    pub(crate) fn xpc_peer_requirement_create_lwcr(
        lwcr: xpc_object_t,
        error_out: *mut xpc_rich_error_t,
    ) -> xpc_peer_requirement_t;

    /// [E] Match a requirement against a received message.
    pub(crate) fn xpc_peer_requirement_match_received_message(
        requirement: xpc_peer_requirement_t,
        message: xpc_object_t,
        error_out: *mut xpc_rich_error_t,
    ) -> bool;

    // ====================================================================
    // Rich error [D]
    // ====================================================================

    /// Heap-allocated description. Caller must `free(3)`.
    pub(crate) fn xpc_rich_error_copy_description(error: xpc_rich_error_t) -> *mut c_char;

    /// [D] Platform retry hint. Preserved as diagnostic information.
    /// Production mutation policy must not automatically retry.
    pub(crate) fn xpc_rich_error_can_retry(error: xpc_rich_error_t) -> bool;

    // ====================================================================
    // Connection invalidation diagnostics [D]
    // ====================================================================

    /// Heap-allocated reason string. Caller must `free(3)`.
    /// Returns null if the connection has not been invalidated.
    pub(crate) fn xpc_connection_copy_invalidation_reason(
        connection: xpc_connection_t,
    ) -> *mut c_char;
}

// ============================================================================
// libdispatch
// ============================================================================

#[link(name = "System", kind = "dylib")]
unsafe extern "C" {
    /// Create a serial dispatch queue (pass null attr for serial).
    pub(crate) fn dispatch_queue_create(
        label: *const c_char,
        attr: dispatch_queue_attr_t,
    ) -> dispatch_queue_t;

    pub(crate) fn dispatch_data_create(
        buffer: *const c_void,
        size: usize,
        queue: dispatch_queue_t,
        destructor: dispatch_block_t,
    ) -> dispatch_data_t;

    pub(crate) fn dispatch_release(object: *mut c_void);

    /// Add a reference to a dispatch object.
    pub(crate) fn dispatch_retain(object: dispatch_queue_t);

    /// Enqueue `work(context)` on `queue`. Thread-safe submission; a
    /// serial queue runs submitted functions one at a time, in order.
    pub(crate) fn dispatch_async_f(
        queue: dispatch_queue_t,
        context: *mut c_void,
        work: dispatch_function_t,
    );

    /// Associate an application context pointer with a dispatch object.
    pub(crate) fn dispatch_set_context(object: dispatch_queue_t, context: *mut c_void);

    /// The application context pointer of a dispatch object.
    pub(crate) fn dispatch_get_context(object: dispatch_queue_t) -> *mut c_void;

    /// Called with the context after the object's last reference is
    /// released and all of its submitted work has completed.
    pub(crate) fn dispatch_set_finalizer_f(
        object: dispatch_queue_t,
        finalizer: dispatch_function_t,
    );

    /// `dispatch_main()` never returns.
    pub(crate) fn dispatch_main() -> !;
}

// ============================================================================
// Security.framework
// ============================================================================

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    /// [E] Create a `SecCodeRef` from the audit token of the process
    /// that sent the given XPC message. The message must be a
    /// dictionary with an associated remote connection.
    pub(crate) fn SecCodeCreateWithXPCMessage(
        message: xpc_object_t,
        flags: SecCSFlags,
        target: *mut SecCodeRef,
    ) -> OSStatus;

    /// [E] Validate code signature and requirement.
    pub(crate) fn SecCodeCheckValidity(
        code: SecCodeRef,
        flags: SecCSFlags,
        requirement: SecRequirementRef,
    ) -> OSStatus;

    /// [E] Validate with detailed CF error output.
    pub(crate) fn SecCodeCheckValidityWithErrors(
        code: SecCodeRef,
        flags: SecCSFlags,
        requirement: SecRequirementRef,
        errors: *mut CFErrorRef,
    ) -> OSStatus;

    /// [E] Copy signing information dictionary.
    pub(crate) fn SecCodeCopySigningInformation(
        code: SecCodeRef,
        flags: SecCSFlags,
        information: *mut CFDictionaryRef,
    ) -> OSStatus;

    /// [E] Compile a textual requirement into a `SecRequirementRef`.
    pub(crate) fn SecRequirementCreateWithString(
        text: CFStringRef,
        flags: SecCSFlags,
        requirement: *mut SecRequirementRef,
    ) -> OSStatus;

    // Signing-information dictionary keys.
    pub(crate) static kSecCodeInfoIdentifier: CFStringRef;
    pub(crate) static kSecCodeInfoTeamIdentifier: CFStringRef;
    pub(crate) static kSecCodeInfoFlags: CFStringRef;
    /// Hardened-runtime version (`SecCode.h`).
    pub(crate) static kSecCodeInfoRuntimeVersion: CFStringRef;
    /// Certificate chain; empty for ad-hoc code.
    pub(crate) static kSecCodeInfoCertificates: CFStringRef;
}

// ============================================================================
// Unsafe type predicates (compare xpc_get_type result)
// ============================================================================

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_error(object: xpc_object_t) -> bool {
    !object.is_null()
        && unsafe { xpc_get_type(object) } == std::ptr::addr_of!(XPC_TYPE_ERROR_STORAGE).cast()
}

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_dictionary(object: xpc_object_t) -> bool {
    !object.is_null()
        && unsafe { xpc_get_type(object) } == std::ptr::addr_of!(XPC_TYPE_DICTIONARY_STORAGE).cast()
}

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_connection(object: xpc_object_t) -> bool {
    !object.is_null()
        && unsafe { xpc_get_type(object) } == std::ptr::addr_of!(XPC_TYPE_CONNECTION_STORAGE).cast()
}

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_data(object: xpc_object_t) -> bool {
    !object.is_null()
        && unsafe { xpc_get_type(object) } == std::ptr::addr_of!(XPC_TYPE_DATA_STORAGE).cast()
}

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_string(object: xpc_object_t) -> bool {
    !object.is_null()
        && unsafe { xpc_get_type(object) } == std::ptr::addr_of!(XPC_TYPE_STRING_STORAGE).cast()
}

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_rich_error(object: xpc_object_t) -> bool {
    !object.is_null()
        && unsafe { xpc_get_type(object) } == std::ptr::addr_of!(XPC_TYPE_RICH_ERROR_STORAGE).cast()
}

// ============================================================================
// Unsafe sentinel predicates (pointer identity against the object)
// ============================================================================

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_connection_interrupted(object: xpc_object_t) -> bool {
    object.cast_const()
        == std::ptr::addr_of!(XPC_ERROR_CONNECTION_INTERRUPTED_STORAGE).cast::<c_void>()
}

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_connection_invalid(object: xpc_object_t) -> bool {
    object.cast_const() == std::ptr::addr_of!(XPC_ERROR_CONNECTION_INVALID_STORAGE).cast::<c_void>()
}

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_termination_imminent(object: xpc_object_t) -> bool {
    object.cast_const()
        == std::ptr::addr_of!(XPC_ERROR_TERMINATION_IMMINENT_STORAGE).cast::<c_void>()
}

/// # Safety
///
/// `object` must be null or a live XPC object.
pub(crate) unsafe fn is_peer_code_signing_failure(object: xpc_object_t) -> bool {
    object.cast_const()
        == std::ptr::addr_of!(XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT_STORAGE).cast::<c_void>()
}
