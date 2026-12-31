//! Page-aligned secure memory allocator backed by `memfd_secret(2)`.
//!
//! Requires Linux 5.14+ with `CONFIG_SECRETMEM=y`. Secret pages are removed
//! from the kernel direct map, making them invisible to `/proc/pid/mem`,
//! kernel modules, DMA attacks, and `ptrace` — even as root.
//!
//! On kernels without `memfd_secret` support, falls back to
//! `mmap(MAP_ANONYMOUS|MAP_PRIVATE)` with a security degradation warning
//! logged at ERROR level. The fallback allocation lacks direct-map removal
//! and is vulnerable to `/proc/pid/mem` reads by same-UID processes.
//!
//! See crate-level documentation for the full memory layout specification.

use std::fmt;
use std::os::fd::{AsRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use dcbor::bounded::decode::construction::in_place::ProtectedStorage;
use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// 16-byte canary placed immediately before user data.
const CANARY_SIZE: usize = 16;

/// Fill byte for padding between data region start and canary.
/// Matches libsodium's garbage fill value.
const PADDING_FILL: u8 = 0xDB;

/// The guard pages of an allocation: one before its data pages and one
/// after. They are address space no page backs, so they cost no memory and
/// count against no limit.
const GUARD_PAGES: usize = 2;

// ---------------------------------------------------------------------------
// Process-global state
// ---------------------------------------------------------------------------

/// Process-wide canary value, initialized once from OS randomness.
static CANARY: OnceLock<[u8; CANARY_SIZE]> = OnceLock::new();

/// Cached system page size.
static PAGE_SIZE: OnceLock<usize> = OnceLock::new();

/// Whether `memfd_secret` is available. Probed once, cached for process lifetime.
static MEMFD_SECRET_AVAILABLE: OnceLock<bool> = OnceLock::new();

/// The bytes this process's live secure allocations hold against its
/// locked-memory limit, the most they have held, and how many allocations
/// there are.
static LOCKED_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_LOCKED_BYTES: AtomicUsize = AtomicUsize::new(0);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

/// The soft `RLIMIT_MEMLOCK` read when secure memory was initialized, in
/// bytes. `None` is an unlimited one. It is kept because a sandboxed
/// process may not read its limits. A process that never initialized
/// secure memory keeps none and reads its limit as it is asked
/// ([`lock_limit`]).
static LOCK_LIMIT: OnceLock<Option<u64>> = OnceLock::new();

/// The soft `RLIMIT_MEMLOCK` in bytes, `None` when unlimited: the one kept
/// at initialization, and in a process that kept none, the one it has now.
fn lock_limit() -> Option<u64> {
    LOCK_LIMIT
        .get()
        .copied()
        .unwrap_or_else(|| rustix::process::getrlimit(rustix::process::Resource::Memlock).current)
}

/// How the running kernel holds a secure allocation to `RLIMIT_MEMLOCK`,
/// as measured: whether the kernel's count of this process's locked memory
/// (`VmLck`) grew by the first secret mapping. An allocation holds its data
/// pages under each; what differs is whose count they are in.
///
/// The allocator handles every refusal the kernel has, whichever is
/// measured: `mmap(2)` refusing the mapping with `EAGAIN`
/// (`secretmem_mmap_prepare` asks `mlock_future_ok`, `mm/secretmem.c` of
/// 6.19 and 7.0), and a page the kernel does not give at first touch
/// (`secretmem_fault` and `__secretmem_account_pages`, 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockAccounting {
    /// The mapping grew this process's own count by its size. By the
    /// source of 6.18, 6.19 and 7.0 a `VM_LOCKED` mapping is added to
    /// `mm->locked_vm` (`mm/vma.c` `__mmap_complete`). A stable kernel of
    /// one of those series is not thereby known to: 6.18.67 measures
    /// [`Pages`](Self::Pages).
    Mapping,
    /// The mapping did not grow this process's count. Linux 7.2 counts
    /// each data page as it is first touched, against the user that made
    /// the file and across every process of that user, and shows it in no
    /// process's status: a touch the limit has no room for is a `SIGBUS`
    /// to a write from user mode and `EFAULT` to a write by the kernel.
    /// Measured on 7.2.15 and on 6.18.67.
    Pages,
    /// No `memfd_secret`: the data pages `mlock(2)` takes.
    Fallback,
}

/// The accounting measured at this process's first secure allocation.
static ACCOUNTING: OnceLock<LockAccounting> = OnceLock::new();

/// How the running kernel holds a secure allocation to `RLIMIT_MEMLOCK`,
/// measured at this process's first one: whether the kernel's count of
/// this process's locked memory grew by the mapping as it was made. A
/// process whose first allocation is made while another thread locks
/// memory, or that cannot read its own status, measures [`Pages`]. The
/// daemons make theirs in `init`, on their only thread, before their
/// sandbox.
///
/// [`Pages`]: LockAccounting::Pages
#[must_use]
pub fn lock_accounting() -> LockAccounting {
    if let Some(measured) = ACCOUNTING.get() {
        return *measured;
    }
    // The first allocation measures it; one that fails leaves it unmeasured.
    drop(ProtectedAlloc::new(1));
    ACCOUNTING.get().copied().unwrap_or(LockAccounting::Pages)
}

/// The bytes of this process the kernel counts as locked (`VmLck` of
/// `/proc/self/status`); `None` where that cannot be read.
fn kernel_locked_bytes() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kib: usize = status
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

/// Keep the soft locked-memory limit `limit` for the reports of an
/// allocation the limit refuses. The first call is kept.
pub(super) fn keep_lock_limit(limit: Option<u64>) {
    LOCK_LIMIT.get_or_init(|| limit);
}

/// What this process's secure allocations hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// Live allocations.
    pub allocations: usize,
    /// Bytes they hold against `RLIMIT_MEMLOCK`: each allocation's data
    /// pages, and nothing for a fallback allocation `mlock(2)` refused.
    pub locked_bytes: usize,
    /// The most `locked_bytes` has been in this process.
    pub peak_locked_bytes: usize,
}

/// What this process's secure allocations hold now. Reads no file and
/// makes no system call.
#[must_use]
pub fn usage() -> Usage {
    Usage {
        allocations: ALLOCATIONS.load(Ordering::Relaxed),
        locked_bytes: LOCKED_BYTES.load(Ordering::Relaxed),
        peak_locked_bytes: PEAK_LOCKED_BYTES.load(Ordering::Relaxed),
    }
}

/// The bytes one secure allocation of `len` bytes holds against
/// `RLIMIT_MEMLOCK`: its data pages, which are `len` and the canary
/// rounded up to whole pages. One page for a key.
///
/// # Panics
///
/// When the allocation size overflows `usize`.
#[must_use]
pub fn locked_cost(len: usize) -> usize {
    RegionLayout::new(len, page_size()).data_region_len
}

/// The error of an allocation of `needed` bytes that the locked-memory
/// limit refused at `step`, logged with what this process holds: the
/// kernel reports the refusal nowhere else.
fn lock_limit_refuses(needed: usize, step: &'static str) -> ProtectedAllocError {
    let held = usage();
    let limit = lock_limit();
    tracing::error!(
        audit = "memory-protection",
        event_type = "lock-limit-refused",
        step,
        needed_bytes = needed,
        held_bytes = held.locked_bytes,
        peak_held_bytes = held.peak_locked_bytes,
        allocations = held.allocations,
        accounting = ?ACCOUNTING.get(),
        rlimit_memlock_bytes = ?limit,
        "a secure allocation was refused: RLIMIT_MEMLOCK has no room for it"
    );
    ProtectedAllocError::LockLimit {
        needed,
        held: held.locked_bytes,
        limit,
    }
}

/// Count `bytes` held by one more allocation.
fn hold(bytes: usize) {
    ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
    let held = LOCKED_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK_LOCKED_BYTES.fetch_max(held, Ordering::Relaxed);
}

/// Count `bytes` released by one allocation.
fn release(bytes: usize) {
    ALLOCATIONS.fetch_sub(1, Ordering::Relaxed);
    LOCKED_BYTES.fetch_sub(bytes, Ordering::Relaxed);
}

/// Initialize or retrieve the process-wide canary, from the operating
/// system's entropy source (`getrandom(2)` on Linux, blocking until the
/// pool is initialized). Without entropy no canary can be trusted, so the
/// process cannot continue.
fn global_canary() -> &'static [u8; CANARY_SIZE] {
    CANARY.get_or_init(|| {
        let mut buf = [0u8; CANARY_SIZE];
        if let Err(e) = getrandom::fill(&mut buf) {
            panic!("no OS entropy for the secure-memory canary: {e}");
        }
        buf
    })
}

/// Return the system page size.
fn page_size() -> usize {
    *PAGE_SIZE.get_or_init(rustix::param::page_size)
}

/// Round `n` up to the next multiple of `align`. `align` must be a power of 2.
#[inline]
const fn round_up(n: usize, align: usize) -> usize {
    (n + align - 1) & !(align - 1)
}

/// The calling thread's `errno`, read immediately after the failing call.
#[inline]
fn errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .expect("last_os_error is built from errno")
}

/// A new `memfd_secret(2)` file descriptor (flags 0), owned and closed on
/// drop.
///
/// `libc::SYS_memfd_secret` is the per-ABI syscall number (447 on most
/// ABIs, `4000 + 447` on mips o32, `5000 + 447` on mips64,
/// `__X32_SYSCALL_BIT + 447` on the `x86_64` x32 ABI). The architectures
/// listed are those for which libc defines it under both glibc and musl.
///
/// # Errors
///
/// The syscall's error (`ENOSYS` without `CONFIG_SECRETMEM`).
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "mips",
        target_arch = "mips64",
    )
))]
fn memfd_secret() -> std::io::Result<OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: memfd_secret(2) takes one flags argument; 0 requests none.
    // It returns a new file descriptor, or -1 with errno set.
    let ret = unsafe { libc::syscall(libc::SYS_memfd_secret, 0) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let raw = libc::c_int::try_from(ret).expect("a file descriptor fits in c_int");
    // SAFETY: `raw` is the descriptor memfd_secret just created; nothing
    // else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// `memfd_secret(2)` does not exist on this platform or architecture.
///
/// # Errors
///
/// Always `ErrorKind::Unsupported`.
#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "mips",
        target_arch = "mips64",
    )
)))]
fn memfd_secret() -> std::io::Result<OwnedFd> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// The allocation error for a failed system call: its errno, or
/// `Unsupported` when the platform lacks the call.
fn os_failure(e: &std::io::Error) -> ProtectedAllocError {
    e.raw_os_error().map_or(
        ProtectedAllocError::Unsupported,
        ProtectedAllocError::MmapFailed,
    )
}

/// Probe whether `memfd_secret` is available and cache the result.
///
/// Must be called before the seccomp sandbox is applied (the syscall is
/// blocked post-sandbox). Returns true if `memfd_secret` is usable.
fn probe_memfd_secret() -> bool {
    *MEMFD_SECRET_AVAILABLE.get_or_init(|| match memfd_secret() {
        Ok(_probe) => {
            tracing::info!(
                audit = "memory-protection",
                event_type = "memfd-secret-probe",
                available = true,
                "memfd_secret available — secret pages removed from kernel direct map"
            );
            true
        }
        Err(e) => {
            tracing::error!(
                audit = "memory-protection",
                event_type = "memfd-secret-probe",
                available = false,
                error = %e,
                "SECURITY DEGRADED: memfd_secret unavailable ({e}). \
                 Secret memory pages are NOT removed from the kernel direct map. \
                 This means secret material is readable via /proc/pid/mem by any \
                 same-UID process, and may be visible to kernel modules and DMA. \
                 Required: Linux kernel >= 5.14 with CONFIG_SECRETMEM=y. \
                 Check: zgrep CONFIG_SECRETMEM /proc/config.gz || \
                 grep CONFIG_SECRETMEM /boot/config-$(uname -r). \
                 This is a security bypass — all secret-carrying types operate \
                 with reduced protection until this is resolved."
            );
            false
        }
    })
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors from secure memory allocation.
#[derive(Debug)]
pub enum ProtectedAllocError {
    /// Requested size was zero.
    ZeroSize,
    /// The reservation, `memfd_secret`, its mapping, its first population
    /// or `mlock` failed. Contains errno.
    MmapFailed(i32),
    /// `mprotect(2)` failed during setup. Contains errno and which call.
    MprotectFailed(i32, &'static str),
    /// Platform does not support secure allocation.
    Unsupported,
    /// The process's locked-memory limit has no room for the allocation:
    /// the kernel gave no page for it, or refused its mapping.
    LockLimit {
        /// Bytes the allocation holds against the limit.
        needed: usize,
        /// Bytes the process's secure allocations held when it was refused.
        held: usize,
        /// The soft `RLIMIT_MEMLOCK`, `None` when unlimited: the one read
        /// when secure memory was initialized, and in a process that
        /// never initialized it, the one read at the refusal.
        limit: Option<u64>,
    },
}

impl fmt::Display for ProtectedAllocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LockLimit {
                needed,
                held,
                limit,
            } => {
                write!(
                    f,
                    "the locked-memory limit has no room for a secure allocation of {needed} \
                     bytes: secure allocations hold {held} bytes and RLIMIT_MEMLOCK is "
                )?;
                match limit {
                    Some(limit) => write!(f, "{limit} bytes")?,
                    None => write!(f, "unlimited")?,
                }
                write!(
                    f,
                    "; a user unit's LimitMEMLOCK= is bounded by its user manager's own \
                     limit (user@.service)"
                )
            }
            Self::ZeroSize => write!(f, "cannot allocate zero bytes"),
            Self::MmapFailed(e) => write!(f, "mmap/memfd_secret failed: errno {e}"),
            Self::MprotectFailed(e, which) => {
                write!(f, "mprotect failed ({which}): errno {e}")
            }
            Self::Unsupported => write!(f, "secure memory not supported on this platform"),
        }
    }
}

impl std::error::Error for ProtectedAllocError {}

// ---------------------------------------------------------------------------
// ProtectedAlloc
// ---------------------------------------------------------------------------

/// A page-aligned, guard-page-protected memory region for secrets.
///
/// Backed by `memfd_secret(2)` when available (Linux 5.14+), which removes
/// pages from the kernel direct map. Falls back to `mmap(MAP_ANONYMOUS)` with
/// a security degradation warning on older kernels.
///
/// # Drop behavior
///
/// 1. Canary is verified in constant time (process aborts on corruption).
/// 2. Entire data region is volatile-zeroed.
/// 3. `munmap(2)` releases the reservation and the data pages in it.
pub struct ProtectedAlloc {
    /// Start of the reservation: the leading guard page.
    mmap_base: NonNull<u8>,
    /// Start of user data within the data region (right-aligned).
    user_data: NonNull<u8>,
    /// Length of user data in bytes.
    user_data_len: usize,
    /// Size of the data region in bytes (`data_pages * page_size`).
    data_region_len: usize,
    /// Whether this allocation is backed by `memfd_secret` (true) or the
    /// `mmap(MAP_ANONYMOUS)` fallback (false). Affects Drop behavior.
    is_secret_mem: bool,
    /// The bytes this allocation holds against `RLIMIT_MEMLOCK`, counted
    /// in [`usage`] while it lives.
    locked: usize,
}

/// The sizes of one allocation, derived from the page size and the
/// requested length.
struct RegionLayout {
    /// System page size.
    page: usize,
    /// Requested user data length.
    user_len: usize,
    /// The data pages: `user_len` and the canary, rounded up to whole
    /// pages.
    data_region_len: usize,
    /// The whole reservation: the data pages and [`GUARD_PAGES`].
    mmap_total: usize,
}

impl RegionLayout {
    /// The layout for `user_len` bytes on pages of `page` bytes.
    ///
    /// # Panics
    ///
    /// When a size overflows `usize`.
    fn new(user_len: usize, page: usize) -> Self {
        let data_bytes_needed = CANARY_SIZE
            .checked_add(user_len)
            .expect("allocation size overflow");
        let data_pages = round_up(data_bytes_needed, page) / page;
        let data_region_len = data_pages
            .checked_mul(page)
            .expect("data region size overflow");
        let mmap_total = GUARD_PAGES
            .checked_add(data_pages)
            .and_then(|pages| pages.checked_mul(page))
            .expect("mmap size overflow");
        Self {
            page,
            user_len,
            data_region_len,
            mmap_total,
        }
    }
}

// SAFETY: The mmap'd region is process-local. MAP_SHARED for memfd_secret
// has the fd closed immediately — the mapping is not shared with other
// processes. All pointers are stable (no realloc, no partial munmap).
unsafe impl Send for ProtectedAlloc {}

// SAFETY: &ProtectedAlloc only provides &[u8] (immutable). &mut requires
// exclusive access via the borrow checker. No UnsafeCell.
unsafe impl Sync for ProtectedAlloc {}

impl ProtectedAlloc {
    /// Allocate a new protected memory region for `len` bytes of secret data.
    ///
    /// Prefers `memfd_secret(2)` for direct-map removal. Falls back to
    /// `mmap(MAP_ANONYMOUS)` with mlock if `memfd_secret` is unavailable,
    /// logging a security degradation warning.
    ///
    /// # Errors
    ///
    /// - [`ProtectedAllocError::ZeroSize`] when `len` is 0.
    /// - [`ProtectedAllocError::LockLimit`] when the locked-memory limit
    ///   has no room for the data pages.
    /// - [`ProtectedAllocError::MmapFailed`] when the reservation, the
    ///   secret file, its mapping, or the fallback's `mlock(2)` fails for
    ///   any other reason.
    /// - [`ProtectedAllocError::MprotectFailed`] when the fallback's data
    ///   pages cannot be made writable.
    ///
    /// # Panics
    ///
    /// When the allocation size overflows `usize`.
    pub fn new(len: usize) -> Result<Self, ProtectedAllocError> {
        if len == 0 {
            return Err(ProtectedAllocError::ZeroSize);
        }

        let layout = RegionLayout::new(len, page_size());

        // The whole range is reserved with no access: the guard pages stay
        // as reserved, and the data pages are mapped over its middle.
        let is_secret_mem = probe_memfd_secret();
        let base = Self::reserve(layout.mmap_total)?.cast::<u8>();
        // SAFETY: the data pages begin one page into the reservation.
        let data_start = unsafe { base.add(layout.page) };

        let backed = if is_secret_mem {
            Self::back_with_secret_pages(data_start, layout.data_region_len)
        } else {
            ACCOUNTING.get_or_init(|| LockAccounting::Fallback);
            Self::back_with_locked_pages(data_start, layout.data_region_len)
        };
        let result = backed
            .map(|locked| Self::init_region(base, &layout, global_canary(), is_secret_mem, locked));

        if result.is_err() {
            // SAFETY: base/mmap_total are the reservation's, which holds
            // whatever was mapped over its middle.
            unsafe {
                libc::munmap(base.cast(), layout.mmap_total);
            }
        }

        result
    }

    /// Reserve `size` bytes of address space with no access and no page
    /// behind them.
    fn reserve(size: usize) -> Result<*mut libc::c_void, ProtectedAllocError> {
        // SAFETY: an anonymous private mapping at an address the kernel
        // chooses.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_NONE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(ProtectedAllocError::MmapFailed(errno()));
        }
        Ok(ptr)
    }

    /// Map `len` bytes of a new `memfd_secret(2)` file at `data_start`,
    /// over the reservation, and take its pages from the kernel; the bytes
    /// the allocation then holds against `RLIMIT_MEMLOCK`.
    ///
    /// The process's first such mapping measures how the kernel counts one
    /// ([`LockAccounting`]): by whether its count of this process's locked
    /// memory grew by the mapping.
    fn back_with_secret_pages(
        data_start: *mut u8,
        len: usize,
    ) -> Result<usize, ProtectedAllocError> {
        let before = ACCOUNTING
            .get()
            .is_none()
            .then(kernel_locked_bytes)
            .flatten();
        Self::memfd_secret_mmap(data_start, len)?;
        ACCOUNTING.get_or_init(|| {
            let after = kernel_locked_bytes();
            let grew = before
                .zip(after)
                .map(|(before, after)| after.saturating_sub(before));
            let measured = if grew == Some(len) {
                LockAccounting::Mapping
            } else {
                LockAccounting::Pages
            };
            // The readings the measurement rests on: a count that was not
            // read, and one that did not grow, both measure `Pages`.
            tracing::info!(
                audit = "memory-protection",
                event_type = "lock-accounting-measured",
                vm_lck_before_bytes = ?before,
                vm_lck_after_bytes = ?after,
                mapped_bytes = len,
                accounting = ?measured,
                "the kernel's count of this process's locked memory, before and after the first secret mapping"
            );
            measured
        });
        Self::populate(data_start, len)?;
        Ok(len)
    }

    /// Make the `len` reserved bytes at `data_start` readable and writable
    /// anonymous memory and lock them; the bytes the allocation then holds
    /// against `RLIMIT_MEMLOCK`, which are none where `mlock(2)` was
    /// refused by the limit.
    fn back_with_locked_pages(
        data_start: *mut u8,
        len: usize,
    ) -> Result<usize, ProtectedAllocError> {
        // SAFETY: data_start is page-aligned and len a page-multiple of
        // this allocation's own reservation.
        if unsafe { libc::mprotect(data_start.cast(), len, libc::PROT_READ | libc::PROT_WRITE) }
            != 0
        {
            return Err(ProtectedAllocError::MprotectFailed(errno(), "data"));
        }
        Ok(if Self::lock_fallback(data_start, len)? {
            len
        } else {
            0
        })
    }

    /// Map `size` bytes of a new `memfd_secret(2)` file at `at`, in place
    /// of the reserved pages there. The descriptor is closed on return;
    /// the mapping keeps the pages alive.
    fn memfd_secret_mmap(at: *mut u8, size: usize) -> Result<(), ProtectedAllocError> {
        let fd = memfd_secret().map_err(|e| os_failure(&e))?;
        let length = u64::try_from(size).expect("a mapping size fits in u64");
        rustix::fs::ftruncate(&fd, length)
            .map_err(|e| ProtectedAllocError::MmapFailed(e.raw_os_error()))?;

        // SAFETY: `fd` is an open memfd_secret file of `size` bytes, size > 0;
        // memfd_secret requires MAP_SHARED. `at..at + size` is page-aligned
        // and lies within this allocation's own reservation, which
        // MAP_FIXED replaces there and nowhere else.
        let ptr = unsafe {
            libc::mmap(
                at.cast(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED,
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            // errno is read before `fd` is dropped (closed).
            let refused = errno();
            // mmap(2) documents EAGAIN as too much memory locked.
            if refused == libc::EAGAIN {
                return Err(lock_limit_refuses(size, "mmap"));
            }
            return Err(ProtectedAllocError::MmapFailed(refused));
        }
        Ok(())
    }

    /// Take the `len` bytes of secret pages at `start` from the kernel and
    /// leave them zero as a fresh mapping is.
    ///
    /// The kernel writes the range itself (`getrandom(2)`): a page it
    /// cannot give is then the call's `EFAULT`, where the process's own
    /// first write to it is a `SIGBUS`. `madvise(MADV_POPULATE_WRITE)`
    /// does not serve: the kernel answers `EINVAL` for a `memfd_secret`
    /// mapping.
    ///
    /// # Errors
    ///
    /// [`ProtectedAllocError::LockLimit`] when the kernel has no page for
    /// the range (`EFAULT`); `MmapFailed` with any other errno.
    #[cfg(target_os = "linux")]
    fn populate(start: *mut u8, len: usize) -> Result<(), ProtectedAllocError> {
        let mut filled = 0;
        while filled < len {
            // The system call itself: libc's getrandom(3) is answered in
            // the vDSO, which writes from user mode and takes the SIGBUS.
            // SAFETY: `start + filled .. start + len` is a writable range
            // of this allocation's own mapping; the kernel writes at most
            // the length given.
            let wrote =
                unsafe { libc::syscall(libc::SYS_getrandom, start.add(filled), len - filled, 0) };
            match usize::try_from(wrote) {
                Ok(wrote) => filled += wrote,
                Err(_) => match errno() {
                    libc::EINTR => {}
                    libc::EFAULT => {
                        return Err(lock_limit_refuses(len, "first touch"));
                    }
                    other => return Err(ProtectedAllocError::MmapFailed(other)),
                },
            }
        }
        // SAFETY: the whole range is this allocation's and is now present.
        unsafe { std::ptr::write_bytes(start, 0, len) };
        Ok(())
    }

    /// No platform but Linux has `memfd_secret`, so none populates.
    #[cfg(not(target_os = "linux"))]
    fn populate(_start: *mut u8, _len: usize) -> Result<(), ProtectedAllocError> {
        Err(ProtectedAllocError::Unsupported)
    }

    /// Keep the `len` bytes of a fallback allocation's data pages at
    /// `data_start` out of core dumps and out of swap; whether `mlock(2)`
    /// took them. One the limit refuses (`ENOMEM`) is left unlocked and
    /// logged: the allocation is made, and its pages may be swapped.
    ///
    /// # Errors
    ///
    /// `MmapFailed` with the errno of an `mlock(2)` that failed for any
    /// reason but the limit.
    fn lock_fallback(data_start: *mut u8, len: usize) -> Result<bool, ProtectedAllocError> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: data_start page-aligned, len a page-multiple.
            let ret = unsafe { libc::madvise(data_start.cast(), len, libc::MADV_DONTDUMP) };
            if ret != 0 {
                tracing::debug!(
                    audit = "memory-protection",
                    event_type = "madvise-dontdump-failed",
                    errno = errno(),
                    "madvise(MADV_DONTDUMP) failed on fallback allocation"
                );
            }
        }

        // SAFETY: data_start page-aligned, len a page-multiple.
        if unsafe { libc::mlock(data_start.cast(), len) } == 0 {
            return Ok(true);
        }
        let e = errno();
        if e != libc::ENOMEM {
            tracing::error!(
                audit = "memory-protection",
                event_type = "mlock-fatal",
                errno = e,
                "mlock failed with non-ENOMEM error on fallback allocation"
            );
            return Err(ProtectedAllocError::MmapFailed(e));
        }
        tracing::warn!(
            audit = "memory-protection",
            event_type = "mlock-enomem",
            errno = e,
            data_region_bytes = len,
            held_bytes = usage().locked_bytes,
            rlimit_memlock_bytes = ?lock_limit(),
            "SECURITY DEGRADED: mlock failed on fallback allocation \
             (RLIMIT_MEMLOCK exceeded). Secret pages may be swapped to disk. \
             This system is already operating without memfd_secret — swap \
             exposure compounds the direct-map exposure. Remediation: \
             (1) Upgrade to kernel >= 5.14 with CONFIG_SECRETMEM=y, \
             (2) Raise RLIMIT_MEMLOCK: a user unit's LimitMEMLOCK= is bounded \
             by its user manager's own limit (user@.service), \
             (3) Disable swap entirely (swapoff -a)."
        );
        Ok(false)
    }

    /// Lay the canary and the padding into the data pages of the
    /// reservation at `base`, whose pages are present and hold `locked`
    /// bytes against `RLIMIT_MEMLOCK`, and count the allocation.
    fn init_region(
        base: *mut u8,
        layout: &RegionLayout,
        canary: &[u8; CANARY_SIZE],
        is_secret_mem: bool,
        locked: usize,
    ) -> Self {
        let &RegionLayout {
            page,
            user_len,
            data_region_len,
            mmap_total,
        } = layout;
        // SAFETY: the data pages begin one page into the reservation.
        let data_start = unsafe { base.add(page) };

        // --- Data region: canary, padding, user data ---
        // SAFETY: Pointer arithmetic within data region.
        let user_data_ptr = unsafe { data_start.add(data_region_len - user_len) };
        // SAFETY: user_data_ptr - CANARY_SIZE >= data_start.
        let canary_ptr = unsafe { user_data_ptr.sub(CANARY_SIZE) };

        debug_assert!(canary_ptr >= data_start, "canary underflows data region");

        // SAFETY: canary_ptr within writable data region.
        unsafe {
            std::ptr::copy_nonoverlapping(canary.as_ptr(), canary_ptr, CANARY_SIZE);
        }

        // canary_ptr = data_start + data_region_len - user_len - CANARY_SIZE.
        let padding_len = data_region_len - user_len - CANARY_SIZE;
        if padding_len > 0 {
            // SAFETY: data_start..canary_ptr within writable data region.
            unsafe {
                std::ptr::write_bytes(data_start, PADDING_FILL, padding_len);
            }
        }

        tracing::trace!(
            audit = "memory-protection",
            event_type = "alloc-created",
            user_data_len = user_len,
            data_region_len,
            mmap_total,
            is_secret_mem,
            "secure allocation created"
        );

        hold(locked);
        ProtectedAlloc {
            locked,
            mmap_base: NonNull::new(base).expect("mmap returned null"),
            user_data: NonNull::new(user_data_ptr).expect("user_data_ptr null"),
            user_data_len: user_len,
            data_region_len,
            is_secret_mem,
        }
    }

    /// Start of the data region: `user_data` ends where the region does.
    fn data_region(&self) -> *mut u8 {
        // SAFETY: the region holds `data_region_len` bytes, the last
        // `user_data_len` of them the user data (`init_region`).
        unsafe {
            self.user_data
                .as_ptr()
                .sub(self.data_region_len - self.user_data_len)
        }
    }

    /// The canary, immediately before the user data.
    fn canary(&self) -> &[u8] {
        // SAFETY: `init_region` wrote `CANARY_SIZE` bytes there, within the
        // data region, and nothing else is given a pointer to them.
        unsafe { std::slice::from_raw_parts(self.user_data.as_ptr().sub(CANARY_SIZE), CANARY_SIZE) }
    }

    /// Size of the reservation in bytes: the data pages and both guard pages.
    fn mmap_total(&self) -> usize {
        self.data_region_len + GUARD_PAGES * page_size()
    }

    /// Create a `ProtectedAlloc` and copy `data` into it.
    ///
    /// # Errors
    ///
    /// [`ProtectedAllocError::ZeroSize`] for empty `data`, and the
    /// [`new`](Self::new) errors.
    pub fn from_slice(data: &[u8]) -> Result<Self, ProtectedAllocError> {
        if data.is_empty() {
            return Err(ProtectedAllocError::ZeroSize);
        }
        let alloc = Self::new(data.len())?;
        // SAFETY: user_data points to user_data_len writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr(),
                alloc.user_data.as_ptr(),
                alloc.user_data_len,
            );
        }
        Ok(alloc)
    }

    /// Returns a shared reference to the user data.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: user_data points to user_data_len bytes within the mmap'd region.
        unsafe { std::slice::from_raw_parts(self.user_data.as_ptr(), self.user_data_len) }
    }

    /// Returns a mutable reference to the user data.
    #[inline]
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: user_data valid, &mut self ensures exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.user_data.as_ptr(), self.user_data_len) }
    }

    /// Length of the user data in bytes.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.user_data_len
    }

    /// Whether the user data is empty (never: `new` rejects zero sizes).
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.user_data_len == 0
    }

    /// Whether this allocation is backed by `memfd_secret` (true) or
    /// `mmap` fallback (false). Used by `sesame status --doctor` to
    /// report the memory protection backend.
    #[inline]
    #[must_use]
    pub fn is_secret_mem(&self) -> bool {
        self.is_secret_mem
    }

    /// Constant-time byte comparison for fixed-length inputs.
    ///
    /// The length check at the top is NOT constant-time — it leaks whether
    /// the lengths match. This is acceptable because this function is only
    /// called to verify the canary, which is always exactly `CANARY_SIZE`
    /// bytes on both sides. For variable-length secret comparison, use a
    /// proper constant-time comparison library.
    fn fixed_len_constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut acc: u8 = 0;
        for (x, y) in a.iter().zip(b.iter()) {
            acc |= x ^ y;
        }
        // SAFETY: `acc` is an initialized stack variable; the volatile read
        // keeps the comparison from being short-circuited.
        let result = unsafe { std::ptr::read_volatile(&raw const acc) };
        result == 0
    }

    /// Volatile-zero a byte range via zeroize.
    fn volatile_zero(ptr: *mut u8, len: usize) {
        // SAFETY: ptr..ptr+len is a valid writable region.
        let slice = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
        slice.zeroize();
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for ProtectedAlloc {
    fn drop(&mut self) {
        // 1. Verify canary.
        if !Self::fixed_len_constant_time_eq(self.canary(), global_canary()) {
            tracing::error!(
                audit = "memory-protection",
                event_type = "canary-corruption",
                user_data_len = self.user_data_len,
                data_region_len = self.data_region_len,
                is_secret_mem = self.is_secret_mem,
                "FATAL: canary corruption detected. Buffer underflow, heap corruption, \
                 or use-after-free in secret-handling code. Process will abort."
            );
            std::process::abort();
        }

        // 2. Volatile-zero entire data region.
        let data_region = self.data_region();
        Self::volatile_zero(data_region, self.data_region_len);

        // 3. Cleanup for fallback (non-memfd_secret) allocations.
        if !self.is_secret_mem {
            // SAFETY: the pointer and size `lock_fallback` locked.
            unsafe {
                libc::munlock(data_region.cast(), self.data_region_len);
            }

            // Re-enable core dump inclusion (Linux, mmap fallback only).
            // memfd_secret pages were never marked DONTDUMP and are not in
            // the direct map — DODUMP is meaningless for them.
            #[cfg(target_os = "linux")]
            // SAFETY: data_region pointer/size are valid.
            unsafe {
                libc::madvise(data_region.cast(), self.data_region_len, libc::MADV_DODUMP);
            }
        }

        // 4. Release the reservation and the data pages mapped over it.
        let mmap_total = self.mmap_total();
        // SAFETY: mmap_base and mmap_total are the reservation's.
        unsafe {
            let ret = libc::munmap(self.mmap_base.as_ptr().cast(), mmap_total);
            if ret != 0 {
                tracing::error!(
                    audit = "memory-protection",
                    event_type = "munmap-failed",
                    errno = errno(),
                    mmap_total,
                    "munmap failed in Drop — possible double-free or corrupted VMA state"
                );
            }
        }
        release(self.locked);

        tracing::trace!(
            audit = "memory-protection",
            event_type = "alloc-dropped",
            user_data_len = self.user_data_len,
            data_region_len = self.data_region_len,
            is_secret_mem = self.is_secret_mem,
            "secure allocation zeroed and released"
        );
    }
}

impl AsRef<[u8]> for ProtectedAlloc {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsMut<[u8]> for ProtectedAlloc {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_bytes_mut()
    }
}

/// The codec decodes a secret from the frame straight into these pages. Its
/// policy is charged the secret's bytes; the pages, guards and locked-memory
/// limit are accounted here ([`usage`]). `None` is a refusal of this process's
/// own, never of the peer that sent the secret.
impl ProtectedStorage for ProtectedAlloc {
    fn reserve(bytes: usize) -> Option<Self> {
        match Self::new(bytes) {
            Ok(alloc) => Some(alloc),
            // Logged where it was refused, with what the process holds.
            Err(ProtectedAllocError::LockLimit { .. }) => None,
            Err(error) => {
                tracing::error!(
                    audit = "memory-protection",
                    event_type = "decode-reservation-failed",
                    needed_bytes = bytes,
                    %error,
                    "no protected storage for a decoded secret"
                );
                None
            }
        }
    }
}

// The codec writes the storage handle in one admitted unit of 64 bytes.
const _: () = assert!(size_of::<Option<ProtectedAlloc>>() <= 64);

impl Zeroize for ProtectedAlloc {
    fn zeroize(&mut self) {
        Self::volatile_zero(self.user_data.as_ptr(), self.user_data_len);
    }
}

impl fmt::Debug for ProtectedAlloc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectedAlloc")
            .field("len", &self.user_data_len)
            .field("data_region_len", &self.data_region_len)
            .field("mmap_total", &self.mmap_total())
            .field("is_secret_mem", &self.is_secret_mem)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_and_read_back() {
        let data = b"hello secure world";
        let alloc = ProtectedAlloc::from_slice(data).expect("allocation failed");
        assert_eq!(alloc.as_bytes(), data);
        assert_eq!(alloc.len(), data.len());
        assert!(!alloc.is_empty());
    }

    #[test]
    fn alloc_32_byte_key() {
        let key = [0x42u8; 32];
        let alloc = ProtectedAlloc::from_slice(&key).expect("allocation failed");
        assert_eq!(alloc.as_bytes(), &key);
    }

    #[test]
    fn alloc_single_byte() {
        let alloc = ProtectedAlloc::from_slice(&[0xFF]).expect("allocation failed");
        assert_eq!(alloc.as_bytes(), &[0xFF]);
        assert_eq!(alloc.len(), 1);
    }

    #[test]
    fn alloc_exactly_one_page() {
        let page = page_size();
        let data = vec![0xAB; page];
        let alloc = ProtectedAlloc::from_slice(&data).expect("allocation failed");
        assert_eq!(alloc.as_bytes(), &data[..]);
    }

    #[test]
    fn alloc_larger_than_one_page() {
        let page = page_size();
        let data = vec![0xCD; page + 1];
        let alloc = ProtectedAlloc::from_slice(&data).expect("allocation failed");
        assert_eq!(alloc.as_bytes(), &data[..]);
    }

    #[test]
    fn alloc_canary_plus_data_spans_page_boundary() {
        let page = page_size();
        let user_len = page - CANARY_SIZE;
        let data = vec![0xEF; user_len];
        let alloc = ProtectedAlloc::from_slice(&data).expect("allocation failed");
        assert_eq!(alloc.as_bytes(), &data[..]);
    }

    #[test]
    fn zero_size_returns_error() {
        let result = ProtectedAlloc::new(0);
        assert!(matches!(result, Err(ProtectedAllocError::ZeroSize)));
    }

    #[test]
    fn empty_slice_returns_error() {
        let result = ProtectedAlloc::from_slice(&[]);
        assert!(matches!(result, Err(ProtectedAllocError::ZeroSize)));
    }

    #[test]
    fn mutate_and_read_back() {
        let mut alloc = ProtectedAlloc::new(4).expect("allocation failed");
        alloc.as_bytes_mut().copy_from_slice(b"test");
        assert_eq!(alloc.as_bytes(), b"test");
    }

    #[test]
    fn debug_does_not_leak_contents() {
        let alloc = ProtectedAlloc::from_slice(b"top secret").expect("allocation failed");
        let debug_str = format!("{alloc:?}");
        assert!(!debug_str.contains("top secret"));
        assert!(!debug_str.contains("top"));
        assert!(debug_str.contains("ProtectedAlloc"));
        assert!(debug_str.contains("len: 10"));
    }

    /// The regions derived from the stored pointers are the ones the
    /// allocation was laid out with.
    #[test]
    fn derived_regions_match_the_layout() {
        let page = page_size();
        for len in [1, 32, page - CANARY_SIZE, page, page + 1] {
            let layout = RegionLayout::new(len, page);
            let alloc = ProtectedAlloc::new(len).expect("allocation failed");
            let region = alloc.data_region();
            assert_eq!(region.addr(), alloc.mmap_base.as_ptr().addr() + page);
            assert_eq!(alloc.mmap_total(), layout.mmap_total);
            assert_eq!(alloc.canary(), global_canary());
            assert_eq!(
                alloc.user_data.as_ptr().addr() + len,
                region.addr() + layout.data_region_len
            );
        }
    }

    #[test]
    fn a_secret_is_decoded_from_the_frame_into_its_own_pages() {
        use dcbor::bounded::Ceilings;
        use dcbor::bounded::decode::construction::in_place::Protected;
        use dcbor::bounded::governance::Governor;

        let governor = Governor::new(Ceilings::UNLIMITED);
        let mut scope = governor.serialization(Ceilings::UNLIMITED);
        let decoded = scope
            .decode_borrowed::<Protected<ProtectedAlloc>>(b"\x46secret")
            .expect("decode failed");
        assert_eq!(decoded.value().content(), b"secret");
        assert!(!format!("{:?}", decoded.value()).contains("secret"));
        drop(decoded);
        assert_eq!(governor.live_bytes(), 0);
    }

    #[test]
    fn drop_does_not_panic() {
        let alloc = ProtectedAlloc::from_slice(b"temporary secret").expect("allocation failed");
        drop(alloc);
    }

    #[test]
    fn multiple_allocs_independent() {
        let a = ProtectedAlloc::from_slice(b"alpha").expect("alloc a failed");
        let b = ProtectedAlloc::from_slice(b"bravo").expect("alloc b failed");
        assert_eq!(a.as_bytes(), b"alpha");
        assert_eq!(b.as_bytes(), b"bravo");
    }

    #[test]
    fn zeroize_clears_user_data() {
        let mut alloc = ProtectedAlloc::from_slice(b"secret").expect("allocation failed");
        alloc.zeroize();
        assert_eq!(alloc.as_bytes(), &[0u8; 6]);
    }

    #[test]
    fn alloc_large_secret() {
        let data = vec![0xFF; 65536];
        match ProtectedAlloc::from_slice(&data) {
            Ok(alloc) => assert_eq!(alloc.len(), 65536),
            Err(e) => {
                eprintln!("Skipping large alloc test: {e}");
            }
        }
    }

    #[test]
    fn page_size_is_power_of_two() {
        let ps = page_size();
        assert!(ps > 0);
        assert!(ps.is_power_of_two());
    }

    #[test]
    fn round_up_works() {
        assert_eq!(round_up(1, 4096), 4096);
        assert_eq!(round_up(4096, 4096), 4096);
        assert_eq!(round_up(4097, 4096), 8192);
        assert_eq!(round_up(0, 4096), 0);
        assert_eq!(round_up(16384, 16384), 16384);
        assert_eq!(round_up(16385, 16384), 32768);
    }

    #[test]
    fn fixed_len_constant_time_eq_works() {
        assert!(ProtectedAlloc::fixed_len_constant_time_eq(
            b"hello", b"hello"
        ));
        assert!(!ProtectedAlloc::fixed_len_constant_time_eq(
            b"hello", b"world"
        ));
        assert!(!ProtectedAlloc::fixed_len_constant_time_eq(
            b"hello", b"hell"
        ));
        assert!(ProtectedAlloc::fixed_len_constant_time_eq(b"", b""));
    }

    #[test]
    fn canary_is_consistent() {
        let c1 = global_canary();
        let c2 = global_canary();
        assert_eq!(c1, c2);
        assert_ne!(c1, &[0u8; CANARY_SIZE]);
    }

    #[test]
    fn send_and_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<ProtectedAlloc>();
        assert_sync::<ProtectedAlloc>();
    }

    #[test]
    fn layout_arithmetic() {
        let page = page_size();

        let data_pages = round_up(CANARY_SIZE + 1, page) / page;
        assert_eq!(data_pages, 1);
        let key = RegionLayout::new(32, page);
        assert_eq!(key.data_region_len, page, "a key is one page of data");
        assert_eq!(key.mmap_total, 3 * page, "between two guard pages");
        assert_eq!(locked_cost(32), page, "and holds that one page");

        let data_pages = round_up(CANARY_SIZE + page - 1, page) / page;
        assert_eq!(data_pages, 2);

        let data_pages = round_up(CANARY_SIZE + page, page) / page;
        assert_eq!(data_pages, 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memfd_secret_probe_is_idempotent() {
        let r1 = probe_memfd_secret();
        let r2 = probe_memfd_secret();
        assert_eq!(r1, r2);
    }

    #[test]
    fn is_secret_mem_accessor() {
        let alloc = ProtectedAlloc::from_slice(b"test").expect("alloc failed");
        // On 5.14+ with CONFIG_SECRETMEM=y, this is true.
        // On older kernels, this is false. Either is valid.
        let _ = alloc.is_secret_mem();
    }
}
