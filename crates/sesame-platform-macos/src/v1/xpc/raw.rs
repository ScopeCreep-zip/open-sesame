//! The only module (with `ffi`) that performs unsafe operations.
//!
//! Every native reference has one owner type with exactly one destructor
//! matching its creation family:
//!
//! | owner | created by | released by |
//! |---|---|---|
//! | `RawObject` | XPC create/copy/retain (+1) | `xpc_release` |
//! | `RawConnection` | `xpc_connection_create_mach_service` | `xpc_release` |
//! | `RawPeerRequirement` | `xpc_peer_requirement_create_*` | `xpc_release` |
//! | `RawRichError` | rich-error out-parameter (+1) | `xpc_release` |
//! | `RawSecCode` | `SecCodeCreateWithXPCMessage` | `CFRelease` |
//! | `RawDispatchQueue` | `dispatch_queue_create` | `dispatch_release` |
//! | `DispatchData` | `dispatch_data_create` | `dispatch_release` |
//! | C strings | `*_copy_description`, `copy_invalidation_reason` | `free(3)` |
//!
//! Every owner is thread-confined (`PhantomData<Rc<()>>`): none is
//! `Send` or `Sync`, so no native reference crosses a thread boundary
//! through safe code. Borrowed objects (`BorrowedObject<'a>`) are
//! callback- or getter-scoped and never released.

#![expect(
    unsafe_code,
    reason = "this module is the FFI boundary of libxpc, libdispatch and Security.framework: every owner type's calls are here, each with its SAFETY comment"
)]

use std::ffi::{CStr, c_char, c_void};
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use block2::{RcBlock, StackBlock};
use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::error::{CFError, CFErrorRef};
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use security_framework::os::macos::code_signing::SecRequirement;
use security_framework_sys::code_signing::SecCodeRef;
use sesame_types::v1::GuardedRecord;

use super::diagnostic::sanitize;
use super::ffi;

/// Marker making an owner neither `Send` nor `Sync`.
type ThreadConfined = PhantomData<Rc<()>>;

// ============================================================================
// Strings
// ============================================================================

/// Copy, sanitize, and `free(3)` a `malloc`ed C string.
///
/// # Safety
///
/// `raw` must be null or an owned NUL-terminated `malloc` allocation.
unsafe fn take_malloc_string(raw: *mut c_char) -> Option<String> {
    if raw.is_null() {
        return None;
    }
    // SAFETY: per contract, a live NUL-terminated string we own.
    let text = sanitize(&unsafe { CStr::from_ptr(raw) }.to_string_lossy());
    // SAFETY: owned malloc allocation, freed exactly once here.
    unsafe { libc::free(raw.cast()) };
    Some(text)
}

// ============================================================================
// Object classification
// ============================================================================

/// XPC object type, from `xpc_get_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XpcKind {
    Dictionary,
    Error,
    Connection,
    Data,
    String,
    RichError,
    Other,
}

/// Classified XPC error object (`connection.h` 30-94), by identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum XpcErrorEvent {
    Interrupted,
    Invalid,
    TerminationImminent,
    PeerRequirementFailed,
    /// An error-typed object that is none of the public sentinels.
    Unrecognized,
}

// ============================================================================
// Borrowed objects
// ============================================================================

/// An XPC object valid for `'a`, not owned: never released.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BorrowedObject<'a> {
    ptr: NonNull<c_void>,
    _lifetime: PhantomData<&'a ()>,
    _confined: ThreadConfined,
}

impl<'a> BorrowedObject<'a> {
    /// # Safety
    ///
    /// `raw` must be null or a live XPC object for `'a`.
    unsafe fn from_raw(raw: ffi::xpc_object_t) -> Option<Self> {
        NonNull::new(raw).map(|ptr| Self {
            ptr,
            _lifetime: PhantomData,
            _confined: PhantomData,
        })
    }

    fn raw(&self) -> ffi::xpc_object_t {
        self.ptr.as_ptr()
    }

    pub(crate) fn kind(&self) -> XpcKind {
        let raw = self.raw();
        // SAFETY: `raw` is live for `'a`; predicates only read the type.
        unsafe {
            if ffi::is_dictionary(raw) {
                XpcKind::Dictionary
            } else if ffi::is_error(raw) {
                XpcKind::Error
            } else if ffi::is_connection(raw) {
                XpcKind::Connection
            } else if ffi::is_data(raw) {
                XpcKind::Data
            } else if ffi::is_string(raw) {
                XpcKind::String
            } else if ffi::is_rich_error(raw) {
                XpcKind::RichError
            } else {
                XpcKind::Other
            }
        }
    }

    /// The error classification, if this object is an XPC error.
    pub(crate) fn error_event(&self) -> Option<XpcErrorEvent> {
        let raw = self.raw();
        // SAFETY: `raw` is live; sentinel predicates compare addresses.
        unsafe {
            if ffi::is_connection_interrupted(raw) {
                Some(XpcErrorEvent::Interrupted)
            } else if ffi::is_connection_invalid(raw) {
                Some(XpcErrorEvent::Invalid)
            } else if ffi::is_termination_imminent(raw) {
                Some(XpcErrorEvent::TerminationImminent)
            } else if ffi::is_peer_code_signing_failure(raw) {
                Some(XpcErrorEvent::PeerRequirementFailed)
            } else if ffi::is_error(raw) {
                Some(XpcErrorEvent::Unrecognized)
            } else {
                None
            }
        }
    }

    /// Entry count; zero for a non-dictionary (`xpc.h` 2034-2051).
    pub(crate) fn dictionary_count(&self) -> usize {
        // SAFETY: live object; returns 0 for a non-dictionary.
        unsafe { ffi::xpc_dictionary_get_count(self.raw()) }
    }

    /// Data stored under `key`, borrowed from this dictionary. `None`
    /// when absent or not data (`xpc.h` 2469-2493).
    pub(crate) fn dictionary_data(&self, key: &CStr) -> Option<&'a [u8]> {
        let mut len = 0_usize;
        // SAFETY: live object, NUL-terminated key, live out-parameter.
        let data = unsafe { ffi::xpc_dictionary_get_data(self.raw(), key.as_ptr(), &raw mut len) };
        if data.is_null() || isize::try_from(len).is_err() {
            return None;
        }
        // SAFETY: libxpc reports `len` readable bytes owned by this
        // dictionary, which lives for `'a`.
        Some(unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len) })
    }

    /// The connection a received dictionary arrived on, borrowed.
    pub(crate) fn remote_connection(&self) -> Option<BorrowedObject<'a>> {
        // SAFETY: live dictionary; result is unretained and lives with it.
        unsafe { BorrowedObject::from_raw(ffi::xpc_dictionary_get_remote_connection(self.raw())) }
    }

    /// Take a +1 reference.
    pub(crate) fn retain(&self) -> RawObject {
        // SAFETY: live object; `xpc_retain` returns the same object +1.
        unsafe { ffi::xpc_retain(self.raw()) };
        RawObject {
            ptr: self.ptr,
            _confined: PhantomData,
        }
    }

    /// Sanitized `xpc_copy_description`. Diagnostic only.
    pub(crate) fn description(&self) -> Option<String> {
        // SAFETY: live object; result is an owned malloc string or null.
        unsafe { take_malloc_string(ffi::xpc_copy_description(self.raw())) }
    }
}

// ============================================================================
// Owned objects
// ============================================================================

/// One owned (+1) XPC object.
#[derive(Debug)]
pub(crate) struct RawObject {
    ptr: NonNull<c_void>,
    _confined: ThreadConfined,
}

impl RawObject {
    /// # Safety
    ///
    /// `raw` must be null or a +1 XPC reference the caller owns.
    unsafe fn adopt(raw: ffi::xpc_object_t) -> Option<Self> {
        NonNull::new(raw).map(|ptr| Self {
            ptr,
            _confined: PhantomData,
        })
    }

    pub(crate) fn borrow(&self) -> BorrowedObject<'_> {
        BorrowedObject {
            ptr: self.ptr,
            _lifetime: PhantomData,
            _confined: PhantomData,
        }
    }

    fn raw(&self) -> ffi::xpc_object_t {
        self.ptr.as_ptr()
    }
}

/// The dispatch destructor owns the same immutable allocation as the
/// dictionary, even when native code maps it after the send returns.
struct DispatchData(NonNull<c_void>);

impl Drop for DispatchData {
    fn drop(&mut self) {
        // SAFETY: balance the creation reference, independent of XPC's retain.
        unsafe { ffi::dispatch_release(self.0.as_ptr()) };
    }
}

#[derive(Default)]
struct RecordStorage {
    record: OnceLock<GuardedRecord>,
    // Fields drop in declaration order. Disconnection observes completion
    // of the guard's destructor without reading a freed allocation.
    #[cfg(test)]
    released: OnceLock<std::sync::mpsc::Sender<()>>,
}

/// Reserve the destructor before dispatch. Only publication can initialize
/// its record, and only once. Dropping an unused reservation releases it.
pub(super) struct Dictionary {
    object: RawObject,
    storage: Arc<RecordStorage>,
    destructor: RcBlock<dyn Fn()>,
}

impl Dictionary {
    fn reserve(object: RawObject) -> Option<Self> {
        let storage = Arc::new(RecordStorage::default());
        let owner = Arc::clone(&storage);
        let block = StackBlock::new(move || {
            // Disposal of the last block reference drops the captured Arc.
            // The default dispatch queue can run this on any thread.
            std::hint::black_box(&owner);
        });
        // SAFETY: the live stack block has the exact void(void) signature.
        // Its copy owns the Arc; allocation failure leaves the stack guard intact.
        let destructor = unsafe { RcBlock::copy(std::ptr::from_ref(&*block).cast_mut()) }?;
        Some(Self {
            object,
            storage,
            destructor,
        })
    }

    pub(super) fn request() -> Option<Self> {
        // SAFETY: returns +1 or null.
        Self::reserve(unsafe { RawObject::adopt(ffi::xpc_dictionary_create_empty()) }?)
    }

    /// Reserve the request's reply context before an operation can run.
    pub(super) fn reply(request: BorrowedObject<'_>) -> Option<Self> {
        if request.kind() != XpcKind::Dictionary {
            return None;
        }
        // SAFETY: live dictionary; returns +1 or null (`xpc.h` 1964-1987).
        Self::reserve(unsafe { RawObject::adopt(ffi::xpc_dictionary_create_reply(request.raw())) }?)
    }

    pub(super) fn with_data(self, key: &CStr, record: GuardedRecord) -> Option<RawObject> {
        let bytes = self.storage.record.get_or_init(|| record).as_ref();
        // SAFETY: dispatch retains the non-default destructor until its last
        // read (dispatch/data.h:98–125). Its capture keeps the initialized
        // record immutable and live independently of this dictionary owner.
        let data = DispatchData(NonNull::new(unsafe {
            ffi::dispatch_data_create(
                bytes.as_ptr().cast(),
                bytes.len(),
                std::ptr::null_mut(),
                RcBlock::as_ptr(&self.destructor),
            )
        })?);
        // SAFETY: XPC retains the live data object and returns +1 (xpc.h:784–806).
        let value =
            unsafe { RawObject::adopt(ffi::xpc_data_create_with_dispatch_data(data.0.as_ptr())) }?;
        // SAFETY: fresh dictionary, terminated key and live value. The
        // dictionary retains its own reference (xpc.h:1989–2011).
        unsafe { ffi::xpc_dictionary_set_value(self.object.raw(), key.as_ptr(), value.raw()) };
        Some(self.object)
    }
}

impl Drop for RawObject {
    fn drop(&mut self) {
        // SAFETY: exactly one reference owned; released once.
        unsafe { ffi::xpc_release(self.raw()) };
    }
}

// ============================================================================
// Rich errors
// ============================================================================

/// Owned rich error from an `XPC_GIVES_REFERENCE` out-parameter.
struct RawRichError(RawObject);

impl RawRichError {
    /// # Safety
    ///
    /// `raw` must be null or a +1 rich error the caller owns.
    unsafe fn adopt(raw: ffi::xpc_rich_error_t) -> Option<Self> {
        // SAFETY: forwarded.
        unsafe { RawObject::adopt(raw) }.map(Self)
    }

    /// Sanitized description with the platform retry hint (diagnostic
    /// only; nothing retries on it).
    fn render(&self) -> String {
        // SAFETY: live rich error.
        let retry = unsafe { ffi::xpc_rich_error_can_retry(self.0.raw()) };
        // SAFETY: live rich error; result is an owned malloc string or null.
        let text =
            unsafe { take_malloc_string(ffi::xpc_rich_error_copy_description(self.0.raw())) }
                .unwrap_or_else(|| "undescribed error".to_owned());
        format!("{text} (retryable: {retry})")
    }
}

/// Render and release an out-parameter error, if any.
fn consume_rich_error(raw: ffi::xpc_rich_error_t) -> Option<String> {
    // SAFETY: out-parameter errors are +1 or null.
    unsafe { RawRichError::adopt(raw) }.map(|error| error.render())
}

// ============================================================================
// Peer requirements
// ============================================================================

/// Owned `xpc_peer_requirement_t`.
#[derive(Debug)]
pub(crate) struct RawPeerRequirement(RawObject);

impl RawPeerRequirement {
    /// `xpc_peer_requirement_create_team_identity` (`peer_requirement.h`
    /// 98-130): exact identifier, same Team ID as this process.
    pub(crate) fn team_identity(signing_identifier: &CStr) -> Result<Self, String> {
        let mut error: ffi::xpc_rich_error_t = std::ptr::null_mut();
        // SAFETY: NUL-terminated identifier; live out-parameter; result +1
        // or null.
        let raw = unsafe {
            ffi::xpc_peer_requirement_create_team_identity(
                signing_identifier.as_ptr(),
                &raw mut error,
            )
        };
        let detail = consume_rich_error(error);
        // SAFETY: result is +1 or null.
        match unsafe { RawObject::adopt(raw) } {
            Some(object) => Ok(Self(object)),
            None => Err(detail.unwrap_or_else(|| "no error detail".to_owned())),
        }
    }

    /// `xpc_peer_requirement_match_received_message` (211-237).
    pub(crate) fn matches(&self, message: BorrowedObject<'_>) -> Result<(), String> {
        let mut error: ffi::xpc_rich_error_t = std::ptr::null_mut();
        // SAFETY: both objects live; live out-parameter.
        let matched = unsafe {
            ffi::xpc_peer_requirement_match_received_message(
                self.0.raw(),
                message.raw(),
                &raw mut error,
            )
        };
        let detail = consume_rich_error(error);
        if matched {
            Ok(())
        } else {
            Err(detail.unwrap_or_else(|| "no error detail".to_owned()))
        }
    }
}

// ============================================================================
// Dispatch queues
// ============================================================================

/// Owned serial dispatch queue.
#[derive(Debug)]
pub(crate) struct RawDispatchQueue {
    ptr: NonNull<c_void>,
    _confined: ThreadConfined,
}

impl RawDispatchQueue {
    /// A serial queue (null attributes). `None` on failure.
    pub(crate) fn serial(label: &CStr) -> Option<Self> {
        // SAFETY: NUL-terminated label; null attributes select serial.
        let raw = unsafe { ffi::dispatch_queue_create(label.as_ptr(), std::ptr::null()) };
        NonNull::new(raw).map(|ptr| Self {
            ptr,
            _confined: PhantomData,
        })
    }

    fn raw(&self) -> ffi::dispatch_queue_t {
        self.ptr.as_ptr()
    }

    /// Transfer one strong `Rc<T>` reference to this queue's context.
    /// The queue finalizer drops it after the queue's final reference and
    /// all submitted work are gone.
    pub(crate) fn anchor<T>(&self, value: Rc<T>) {
        queue_anchor_raw(self.raw(), value);
    }
}

impl Drop for RawDispatchQueue {
    fn drop(&mut self) {
        // SAFETY: we hold the creation reference; released once.
        unsafe { ffi::dispatch_release(self.raw()) };
    }
}

/// Local rejection from the dispatch submission handle. libdispatch's
/// `dispatch_async_f` itself has no failure result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DispatchSubmitError {
    Closed,
}

/// The sole cross-thread native-facing handle. It owns one retained queue
/// reference and can only enqueue owned `Send` commands; it never dereferences
/// queue-confined state.
pub(crate) struct DispatchSubmitter<S, C> {
    queue: ffi::dispatch_queue_t,
    execute: fn(&std::cell::RefCell<S>, C),
    reject: fn(C),
    accepting: Arc<AtomicBool>,
    detached: bool,
}

// SAFETY: the raw queue has an independently retained reference. Safe methods
// only call thread-safe dispatch submission/retention operations and transfer
// an owned `C: Send`; `S` is accessed solely by the serial-queue trampoline.
unsafe impl<S, C: Send> Send for DispatchSubmitter<S, C> {}
unsafe impl<S, C: Send> Sync for DispatchSubmitter<S, C> {}

struct Submitted<S, C> {
    queue: ffi::dispatch_queue_t,
    execute: fn(&std::cell::RefCell<S>, C),
    reject: fn(C),
    command: C,
}

unsafe extern "C" fn run_submitted<S, C>(context: *mut c_void) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: `submit` transferred exactly one `Box<Submitted<S, C>>`.
        let submitted = unsafe { Box::from_raw(context.cast::<Submitted<S, C>>()) };
        // SAFETY: this work executes on `submitted.queue`; its context is
        // either the live `Rc<RefCell<S>>` anchor or null during teardown.
        let state = unsafe { ffi::dispatch_get_context(submitted.queue) };
        if state.is_null() {
            (submitted.reject)(submitted.command);
        } else {
            // SAFETY: the context was installed by `dispatch_executor` with
            // this exact type and remains live through submitted work.
            (submitted.execute)(
                unsafe { &*state.cast::<std::cell::RefCell<S>>() },
                submitted.command,
            );
        }
    }));
    if outcome.is_err() {
        std::process::abort();
    }
}

impl<S, C: Send + 'static> DispatchSubmitter<S, C> {
    pub(crate) fn submit(&self, command: C) -> Result<(), DispatchSubmitError> {
        if !self.accepting.load(Ordering::Acquire) {
            return Err(DispatchSubmitError::Closed);
        }
        let submitted = Box::new(Submitted {
            queue: self.queue,
            execute: self.execute,
            reject: self.reject,
            command,
        });
        // SAFETY: the retained queue is live; the trampoline reconstructs the
        // box exactly once. Pending work retains the queue through return.
        unsafe {
            ffi::dispatch_async_f(
                self.queue,
                Box::into_raw(submitted).cast(),
                Some(run_submitted::<S, C>),
            );
        }
        Ok(())
    }

    pub(crate) fn close(&self) {
        self.accepting.store(false, Ordering::Release);
    }

    /// Leak this retained reference after a grace bound expires. This is the
    /// fail-safe alternative to freeing callback-reachable state.
    pub(crate) fn detach(&mut self) {
        self.detached = true;
    }

    #[cfg(test)]
    pub(crate) fn closed_for_test(execute: fn(&std::cell::RefCell<S>, C), reject: fn(C)) -> Self {
        Self {
            queue: std::ptr::null_mut(),
            execute,
            reject,
            accepting: Arc::new(AtomicBool::new(false)),
            detached: true,
        }
    }
}

impl<S, C> Drop for DispatchSubmitter<S, C> {
    fn drop(&mut self) {
        if !self.detached {
            // SAFETY: `dispatch_executor` retained this queue once for us.
            unsafe { ffi::dispatch_release(self.queue) };
        }
    }
}

/// Create a serial executor whose queue context owns the only strong state
/// anchor. The builder receives a `Weak` for native handlers and the queue's
/// creation reference, which state must retain until final invalidation.
pub(crate) fn dispatch_executor<S: 'static, C: Send + 'static>(
    label: &CStr,
    build: impl FnOnce(std::rc::Weak<std::cell::RefCell<S>>, RawDispatchQueue) -> S,
    execute: fn(&std::cell::RefCell<S>, C),
    reject: fn(C),
) -> Option<DispatchSubmitter<S, C>> {
    let queue = RawDispatchQueue::serial(label)?;
    let raw_queue = queue.raw();
    let state = Rc::new_cyclic(|weak| std::cell::RefCell::new(build(weak.clone(), queue)));
    queue_anchor_raw(raw_queue, Rc::clone(&state));
    // SAFETY: `raw_queue` is live through the creation reference now owned by
    // state. This balanced retain belongs exclusively to the submitter.
    unsafe { ffi::dispatch_retain(raw_queue) };
    Some(DispatchSubmitter {
        queue: raw_queue,
        execute,
        reject,
        accepting: Arc::new(AtomicBool::new(true)),
        detached: false,
    })
}

/// Transfer one strong `Rc<T>` reference to the context of `queue`, which
/// must be live and have no application context or finalizer yet. The
/// queue's finalizer drops the reference after the queue's final reference
/// and all submitted work are gone.
fn queue_anchor_raw<T>(queue: ffi::dispatch_queue_t, value: Rc<T>) {
    unsafe extern "C" fn finalize<T>(context: *mut c_void) {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if !context.is_null() {
                // SAFETY: `queue_anchor_raw` transferred one strong Rc.
                drop(unsafe { Rc::from_raw(context.cast::<T>()) });
            }
        }));
        if outcome.is_err() {
            std::process::abort();
        }
    }
    let context = Rc::into_raw(value).cast_mut().cast::<c_void>();
    // SAFETY: live newly-created queue, one context and one finalizer.
    unsafe {
        ffi::dispatch_set_context(queue, context);
        ffi::dispatch_set_finalizer_f(queue, Some(finalize::<T>));
    }
}

/// Enter libdispatch's process main loop. This is the only safe exposure of
/// the non-returning native entry point.
pub(crate) fn enter_dispatch_main() -> ! {
    // SAFETY: `dispatch_main` has no preconditions and never returns.
    unsafe { ffi::dispatch_main() }
}

// ============================================================================
// Handlers
// ============================================================================

/// An event or reply handler block. Holds the Rust closure; libxpc
/// copies the block when installed, so the closure's captured state
/// lives until libxpc releases its copy.
pub(crate) struct OwnedHandler {
    block: RcBlock<dyn Fn(ffi::xpc_object_t)>,
    _confined: ThreadConfined,
}

impl OwnedHandler {
    /// Wrap `handler`; it receives each delivered object borrowed for
    /// the call, or `None` if libxpc passes null.
    pub(crate) fn new(handler: impl Fn(Option<BorrowedObject<'_>>) + 'static) -> Self {
        let block = RcBlock::new(move |raw: ffi::xpc_object_t| {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // SAFETY: libxpc passes an object borrowed for this call
                // (`connection.h` 297-320) or null.
                let borrowed = unsafe { BorrowedObject::from_raw(raw) };
                handler(borrowed);
            }));
            if outcome.is_err() {
                std::process::abort();
            }
        });
        Self {
            block,
            _confined: PhantomData,
        }
    }
}

// ============================================================================
// Connections
// ============================================================================

/// Owned `xpc_connection_t`. State legality is enforced by
/// `connection::Connection<S>`; this type only performs calls.
#[derive(Debug)]
pub(crate) struct RawConnection(RawObject);

/// Connection credentials (`connection.h` 618-689).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawCredentials {
    pub(crate) euid: u32,
    pub(crate) egid: u32,
    pub(crate) asid: i32,
    /// Diagnostic only; PIDs are recycled.
    pub(crate) diagnostic_pid: i32,
}

impl RawConnection {
    /// Inactive client connection to a privileged Mach service.
    pub(crate) fn privileged_client(service: &CStr, queue: &RawDispatchQueue) -> Option<Self> {
        // SAFETY: NUL-terminated name; live queue; result +1 or null.
        unsafe {
            RawObject::adopt(ffi::xpc_connection_create_mach_service(
                service.as_ptr(),
                queue.raw(),
                ffi::XPC_CONNECTION_MACH_SERVICE_PRIVILEGED,
            ))
        }
        .map(Self)
    }

    /// Inactive listener for a Mach service advertised in the caller's
    /// launchd plist.
    pub(crate) fn listener(service: &CStr, queue: &RawDispatchQueue) -> Option<Self> {
        // SAFETY: as above.
        unsafe {
            RawObject::adopt(ffi::xpc_connection_create_mach_service(
                service.as_ptr(),
                queue.raw(),
                ffi::XPC_CONNECTION_MACH_SERVICE_LISTENER,
            ))
        }
        .map(Self)
    }

    /// Adopt a peer connection delivered to a listener's handler.
    pub(crate) fn from_delivered(peer: BorrowedObject<'_>) -> Option<Self> {
        (peer.kind() == XpcKind::Connection).then(|| Self(peer.retain()))
    }

    pub(crate) fn set_target_queue(&self, queue: &RawDispatchQueue) {
        // SAFETY: live inactive connection and queue.
        unsafe { ffi::xpc_connection_set_target_queue(self.0.raw(), queue.raw()) };
    }

    pub(crate) fn set_peer_requirement(&self, requirement: &RawPeerRequirement) {
        // SAFETY: live inactive connection; called once by the typestate.
        unsafe { ffi::xpc_connection_set_peer_requirement(self.0.raw(), requirement.0.raw()) };
    }

    pub(crate) fn set_event_handler(&self, handler: &OwnedHandler) {
        // SAFETY: live inactive connection; libxpc copies the block.
        unsafe { ffi::xpc_connection_set_event_handler(self.0.raw(), &handler.block) };
    }

    pub(crate) fn activate(&self) {
        // SAFETY: configured inactive connection; activated once.
        unsafe { ffi::xpc_connection_activate(self.0.raw()) };
    }

    pub(crate) fn cancel(&self) {
        // SAFETY: live activated connection.
        unsafe { ffi::xpc_connection_cancel(self.0.raw()) };
    }

    pub(crate) fn send(&self, message: &RawObject) {
        // SAFETY: live active connection and dictionary.
        unsafe { ffi::xpc_connection_send_message(self.0.raw(), message.raw()) };
    }

    pub(crate) fn send_with_reply(
        &self,
        message: &RawObject,
        queue: &RawDispatchQueue,
        handler: &OwnedHandler,
    ) {
        // SAFETY: live active connection, dictionary, and queue; libxpc
        // copies the block.
        unsafe {
            ffi::xpc_connection_send_message_with_reply(
                self.0.raw(),
                message.raw(),
                queue.raw(),
                &handler.block,
            );
        }
    }

    pub(crate) fn credentials(&self) -> RawCredentials {
        let raw = self.0.raw();
        // SAFETY: live connection; accessors read connection-time values.
        unsafe {
            RawCredentials {
                euid: ffi::xpc_connection_get_euid(raw),
                egid: ffi::xpc_connection_get_egid(raw),
                asid: ffi::xpc_connection_get_asid(raw),
                diagnostic_pid: ffi::xpc_connection_get_pid(raw),
            }
        }
    }

    /// Sanitized reason, if invalidated (`connection.h` 1011-1023).
    pub(crate) fn invalidation_reason(&self) -> Option<String> {
        // SAFETY: live connection; result is an owned malloc string or null.
        unsafe { take_malloc_string(ffi::xpc_connection_copy_invalidation_reason(self.0.raw())) }
    }
}

// ============================================================================
// Security.framework message identity
// ============================================================================

/// Signing information of a message sender, read only after the exact
/// requirement and code validity succeeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedSigningInformation {
    pub(crate) identifier: Option<String>,
    pub(crate) team_identifier: Option<String>,
    pub(crate) flags: Option<u32>,
    pub(crate) certificate_count: usize,
}

/// Failure of the native identity steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NativeIdentityFailure {
    Create(i32),
    Invalid { status: i32, detail: String },
    SigningInformation(i32),
}

/// Owned `SecCodeRef`.
struct RawSecCode(SecCodeRef);

impl Drop for RawSecCode {
    fn drop(&mut self) {
        // SAFETY: +1 CF object created for us; released once.
        unsafe { core_foundation::base::CFRelease(self.0.cast()) };
    }
}

/// `SecCodeCreateWithXPCMessage` → `SecCodeCheckValidityWithErrors` →
/// `SecCodeCopySigningInformation`, in that order (`SecCode.h` 192-211,
/// 240-266, 331-507; signing information is trusted only after validity,
/// 340-347).
pub(crate) fn validate_message_code(
    message: BorrowedObject<'_>,
    requirement: &SecRequirement,
) -> Result<ValidatedSigningInformation, NativeIdentityFailure> {
    let mut raw_code: SecCodeRef = std::ptr::null_mut();
    // SAFETY: `message` is the live original received dictionary; the
    // out-parameter receives a +1 SecCode on success.
    let status = unsafe {
        ffi::SecCodeCreateWithXPCMessage(message.raw(), ffi::kSecCSDefaultFlags, &raw mut raw_code)
    };
    if raw_code.is_null() {
        return Err(NativeIdentityFailure::Create(status));
    }
    let code = RawSecCode(raw_code);
    if status != 0 {
        return Err(NativeIdentityFailure::Create(status));
    }

    let mut raw_error: CFErrorRef = std::ptr::null_mut();
    // SAFETY: live code and requirement; error out-parameter +1 or null.
    let status = unsafe {
        ffi::SecCodeCheckValidityWithErrors(
            code.0,
            ffi::kSecCSDefaultFlags,
            requirement.as_concrete_TypeRef(),
            &raw mut raw_error,
        )
    };
    let error = if raw_error.is_null() {
        None
    } else {
        // SAFETY: +1 CFError returned to us; released by the wrapper.
        Some(unsafe { CFError::wrap_under_create_rule(raw_error) })
    };
    if status != 0 {
        return Err(NativeIdentityFailure::Invalid {
            status,
            detail: error.map_or_else(
                || "no detail".to_owned(),
                |error| sanitize(&error.description().to_string()),
            ),
        });
    }

    let mut raw_info: CFDictionaryRef = std::ptr::null();
    // SAFETY: live, validated code; out-parameter receives +1 or null.
    let status = unsafe {
        ffi::SecCodeCopySigningInformation(code.0, ffi::kSecCSSigningInformation, &raw mut raw_info)
    };
    if raw_info.is_null() {
        return Err(NativeIdentityFailure::SigningInformation(status));
    }
    // SAFETY: +1 dictionary returned to us; released by the wrapper.
    let info: CFDictionary<CFString, CFType> =
        unsafe { CFDictionary::wrap_under_create_rule(raw_info) };
    if status != 0 {
        return Err(NativeIdentityFailure::SigningInformation(status));
    }

    // SAFETY: exported CFString keys, borrowed under the get rule.
    let (identifier_key, team_key, flags_key, certificates_key) = unsafe {
        (
            CFString::wrap_under_get_rule(ffi::kSecCodeInfoIdentifier),
            CFString::wrap_under_get_rule(ffi::kSecCodeInfoTeamIdentifier),
            CFString::wrap_under_get_rule(ffi::kSecCodeInfoFlags),
            CFString::wrap_under_get_rule(ffi::kSecCodeInfoCertificates),
        )
    };
    let string = |key: &CFString| {
        info.find(key)
            .and_then(|value| value.downcast::<CFString>())
            .map(|value| value.to_string())
    };
    Ok(ValidatedSigningInformation {
        identifier: string(&identifier_key),
        team_identifier: string(&team_key),
        flags: info
            .find(&flags_key)
            .and_then(|value| value.downcast::<CFNumber>())
            .and_then(|value| value.to_i64())
            .and_then(|value| u32::try_from(value).ok()),
        certificate_count: info
            .find(&certificates_key)
            .and_then(|value| value.downcast::<CFArray>())
            .map_or(0, |chain| usize::try_from(chain.len()).unwrap_or(0)),
    })
}

#[cfg(test)]
mod tests {
    use super::super::message;
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn native_exchange_releases_the_request_after_reply_or_cancellation() {
        // The anonymous endpoint is local to this test. Exercise the actual
        // message callbacks without installing a privileged Mach service.
        let queue = RawDispatchQueue::serial(c"open-sesame.test.exchange").unwrap();
        // SAFETY: null name creates an anonymous listener (connection.h:129–166).
        let listener = RawConnection(
            unsafe { RawObject::adopt(ffi::xpc_connection_create(std::ptr::null(), queue.raw())) }
                .unwrap(),
        );
        let (handled, observations) = mpsc::channel();
        listener.set_event_handler(&OwnedHandler::new(move |event| {
            let Some(peer) = event.and_then(RawConnection::from_delivered) else {
                return;
            };
            let handled = handled.clone();
            peer.set_event_handler(&OwnedHandler::new(move |event| {
                let Some(request) = event.filter(|e| e.kind() == XpcKind::Dictionary) else {
                    return;
                };
                let Some(remote) = request
                    .remote_connection()
                    .and_then(RawConnection::from_delivered)
                else {
                    return;
                };
                let result = message::respond(
                    request,
                    7,
                    |bytes| {
                        if bytes == b"request" {
                            GuardedRecord::try_from(&b"reply"[..]).ok()
                        } else {
                            None
                        }
                    },
                    |reply| remote.send(reply),
                );
                let _ = handled.send(result);
                if result.is_none() {
                    remote.cancel();
                }
            }));
            peer.activate();
        }));
        listener.activate();
        // SAFETY: created listener, active, returns +1 (endpoint.h:6–22).
        let endpoint =
            unsafe { RawObject::adopt(ffi::xpc_endpoint_create(listener.0.raw())) }.unwrap();
        for (input, expected) in [(&b"request"[..], Some(())), (b"cancel", None)] {
            // SAFETY: endpoint belongs to the live listener, result is +1.
            let client = RawConnection(
                unsafe {
                    RawObject::adopt(ffi::xpc_connection_create_from_endpoint(endpoint.raw()))
                }
                .unwrap(),
            );
            client.set_event_handler(&OwnedHandler::new(|_| {}));
            client.activate();
            let dictionary = Dictionary::request().unwrap();
            let (sender, released) = mpsc::channel();
            dictionary.storage.released.set(sender).unwrap();
            let request = dictionary
                .with_data(c"record", GuardedRecord::try_from(input).unwrap())
                .unwrap();
            let (sender, received) = mpsc::channel();
            let callback = OwnedHandler::new(move |event| {
                let result = event.map(|reply| {
                    (
                        reply.error_event(),
                        message::record(reply, 7).is_ok_and(|bytes| bytes == b"reply"),
                    )
                });
                let _ = sender.send(result);
            });
            client.send_with_reply(&request, &queue, &callback);
            drop(request);
            assert_eq!(observations.recv_timeout(WAIT), Ok(expected));
            let outcome = received.recv_timeout(WAIT).unwrap().unwrap();
            match expected {
                Some(()) => assert_eq!(outcome, (None, true)),
                // The peer received the request before cancelling. Invalid
                // would mean the send failed before delivery (connection.h:524–528).
                None => assert_eq!(outcome, (Some(XpcErrorEvent::Interrupted), false)),
            }
            client.cancel();
            assert_eq!(
                released.recv_timeout(WAIT),
                Err(mpsc::RecvTimeoutError::Disconnected)
            );
        }
        listener.cancel();
    }

    #[test]
    fn retained_dictionary_uses_the_guarded_allocation() {
        let dictionary = Dictionary::request().unwrap();
        let storage = Arc::downgrade(&dictionary.storage);
        let (sender, released) = mpsc::channel();
        dictionary.storage.released.set(sender).unwrap();
        let record = GuardedRecord::try_from(&b"record"[..]).unwrap();
        let address = record.as_ref().as_ptr();
        let message = dictionary.with_data(c"record", record).unwrap();
        let retained = message.borrow().retain();
        drop(message);
        let bytes = retained.borrow().dictionary_data(c"record").unwrap();
        assert_eq!(bytes.as_ptr(), address);
        assert_eq!(bytes, b"record");
        assert_eq!(storage.strong_count(), 1);
        drop(retained);
        assert_eq!(
            released.recv_timeout(WAIT),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        assert_eq!(storage.strong_count(), 0);
    }

    #[test]
    fn abandoning_a_dictionary_releases_the_reserved_destructor() {
        let dictionary = Dictionary::request().unwrap();
        let storage = Arc::downgrade(&dictionary.storage);
        assert_eq!(storage.strong_count(), 2);
        drop(dictionary);
        assert_eq!(storage.strong_count(), 0);
    }

    /// None of these may be `Send`. The check is negative, so it is an
    /// auto-trait probe: the inherent constant exists only for a `Send`
    /// type and shadows the trait's.
    #[test]
    fn native_owners_are_thread_confined() {
        trait NotSendProbe {
            const SEND: bool = false;
        }
        impl<T: ?Sized> NotSendProbe for T {}
        struct Probe<T: ?Sized>(PhantomData<T>);
        #[expect(
            dead_code,
            reason = "selected only for a Send type, which none of the probed owners is"
        )]
        impl<T: ?Sized + Send> Probe<T> {
            const SEND: bool = true;
        }
        assert!(!Probe::<RawObject>::SEND);
        assert!(!Probe::<Dictionary>::SEND);
        assert!(!Probe::<DispatchData>::SEND);
        assert!(!Probe::<RawConnection>::SEND);
        assert!(!Probe::<RawPeerRequirement>::SEND);
        assert!(!Probe::<RawDispatchQueue>::SEND);
        assert!(!Probe::<OwnedHandler>::SEND);
        assert!(!Probe::<BorrowedObject<'static>>::SEND);
    }
}
