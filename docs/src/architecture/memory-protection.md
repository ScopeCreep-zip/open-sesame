# Memory Protection

Every type that carries a secret in Open Sesame is backed by
`sesame_memory::v1::ProtectedAlloc` (`crates/sesame-memory/src/v1/alloc.rs`), a page-aligned
allocator that uses `memfd_secret(2)` on Linux 5.14 and later to remove secret pages from the
kernel direct map. This page describes the allocation's layout, how the kernel holds it to the
locked-memory limit, the fallback without `memfd_secret`, and the types built on it.

## ProtectedAlloc Memory Layout

Every `ProtectedAlloc` reserves a contiguous range of address space: one guard page, one or more
data pages, one guard page (`RegionLayout`, `GUARD_PAGES`). The data pages hold the 16-byte canary
and the requested user data.

```text
                reservation (mmap_total bytes)
 +------------+---------------------------+------------+
 | guard page |       data pages ...      | guard page |
 | PROT_NONE  |  PROT_READ | PROT_WRITE   | PROT_NONE  |
 +------------+---------------------------+------------+
 ^            ^                           ^
 mmap_base    +1 page                     +1 page + data_region_len
              (data_region)


              Detail of data pages (right-aligned user data):

 |<------------- data_region_len (data_pages * page_size) ------------->|
 +-------------------+-----------+--------------------------------------+
 |     padding       |  canary   |             user data                |
 |  (filled 0xDB)    |  16 bytes |           (user_len bytes)           |
 +-------------------+-----------+--------------------------------------+
 ^                   ^           ^                                      ^
 data_start          canary_ptr  user_data                              trailing guard
                                                                        (PROT_NONE)
```

### Byte-Level Sizes

Given a system page size `P` (typically 4096) and a requested allocation of `N` bytes:

| Component | Formula | Example (N=32, P=4096) |
| --- | --- | --- |
| `data_pages` | `ceil((16 + N) / P)` | 1 |
| `data_region_len` | `data_pages * P` | 4096 |
| `mmap_total` | `(2 + data_pages) * P` | 12288 (3 pages) |
| `padding_len` | `data_region_len - 16 - N` | 4048 |
| locked memory held (`locked_cost(N)`) | `data_region_len` | 4096 (1 page) |

The padding is filled with `0xDB` (`PADDING_FILL`), libsodium's garbage fill value.

### Guard Pages

The whole range is reserved first as an anonymous `PROT_NONE` mapping. The data pages are then
mapped over its middle (`MAP_FIXED`), and the page on either side stays as reserved: address space
with no page behind it. A read or write there is an immediate `SIGSEGV`.

- The **leading guard** (`mmap_base`) stops an underflow of the data pages.
- The **trailing guard** (`mmap_base + P + data_region_len`): because user data is right-aligned
  within the data pages, an overflow of one byte lands on it.

A guard page costs no memory and counts against no limit. The data pages alone are secret memory,
and they alone count against `RLIMIT_MEMLOCK`: one page for a key. libsodium's `sodium_malloc`
locks its data pages and nothing else (`src/libsodium/sodium/utils.c`, `_sodium_malloc`); this
allocator holds the same.

### Right-Alignment

User data is placed at the end of the data pages:

```rust
let user_data_ptr = data_start.add(data_region_len - user_len);
```

A sequential buffer overflow crosses from user data directly into the trailing guard page,
triggering `SIGSEGV` on the first out-of-bounds byte. Without right-alignment an overflow would
write into unused padding within the same page before reaching the guard.

### No Metadata Page

libsodium keeps a read-only page before each allocation that records its size, because
`sodium_free` is given only a pointer. A `ProtectedAlloc` owns its sizes as fields, so no page
records them, and an allocation holds no locked memory but its data.

## memfd_secret(2) Backend

The preferred backend on Linux is `memfd_secret(2)` (Linux 5.14, `CONFIG_SECRETMEM=y`), which
creates an anonymous file whose pages are:

- **Removed from the kernel direct map**: not addressable by any kernel code path, including
  `/proc/pid/mem` reads, `process_vm_readv(2)`, kernel modules, and DMA engines.
- **Not read by a ptrace peek**: the kernel refuses to pin a secret mapping for another process
  (`mm/gup.c`, `check_vma_flags`), with `CAP_SYS_PTRACE` too. A tracer that attaches still
  directs the process, so this is depth behind the kernel's refusal of the attach
  ([Sandbox Model](sandbox-model.md#threat-model-and-controls)).
- **Never swapped**: the mapping is unevictable. No explicit `mlock(2)` is needed.

To check whether a running kernel has it enabled:

```bash
zgrep CONFIG_SECRETMEM /proc/config.gz
# or
grep CONFIG_SECRETMEM /boot/config-$(uname -r)
```

### Probe and Caching

The allocator probes for `memfd_secret` once per process (`probe_memfd_secret`) by creating one
secret file and closing it, and caches the result. A kernel without it is logged as an
`ERROR`-level security degradation.

### Allocation Sequence

`ProtectedAlloc::new`:

1. `mmap(NULL, mmap_total, PROT_NONE, MAP_ANONYMOUS|MAP_PRIVATE)`: the reservation.
2. `memfd_secret(0)`, then `ftruncate(fd, data_region_len)`.
3. `mmap(data_start, data_region_len, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_FIXED, fd, 0)`: the
   data pages, over the middle of the reservation. `MAP_SHARED` is required for `memfd_secret`.
4. `close(fd)`: the mapping keeps the pages.
5. The kernel writes the data pages once through the `getrandom(2)` system call, and they are then
   zeroed (`populate`). [The Locked-Memory Limit](#the-locked-memory-limit) states why.
6. The canary and the padding are written, and the allocation is counted (`usage()`).

A step that fails releases the reservation and whatever was mapped over it.

## The Locked-Memory Limit

The kernel holds secret memory to the process's locked-memory limit (`RLIMIT_MEMLOCK`). How it
does so changed between releases (`mm/secretmem.c`), and the allocator handles both forms. It
measures which one the running kernel has at the process's first allocation, by whether the
kernel's count of the process's locked memory (`VmLck`) grew by the mapping (`LockAccounting`,
`lock_accounting()`):

| `LockAccounting` | Measured when | What the kernel does | How the limit refuses |
| --- | --- | --- | --- |
| `Mapping` | `VmLck` grew by the mapping | by the source of 6.19 and 7.0, the mapping is checked against the limit as it is mapped (`secretmem_mmap_prepare`, `mlock_future_ok`) and added to the process's count (`__mmap_complete`) | `mmap(2)` fails with `EAGAIN` |
| `Pages` | `VmLck` did not grow | Linux 7.2 counts each page as it is first touched (`secretmem_fault`, `__secretmem_account_pages`) against the user, across all its processes, and shows it in no process's status | a write from user mode is a `SIGBUS` |
| `Fallback` | no `memfd_secret` | the data pages `mlock(2)` takes, in the process's count | `mlock(2)` fails with `ENOMEM` |

The label is what was measured, not the kernel's version: 7.2.15 and 6.18.67 both measure `Pages`
(`VmLck` 0 before and after a one-page mapping; `event_type = "lock-accounting-measured"` logs the
two readings). The allocator handles both refusals whichever is measured.

Under `Pages` a process that writes its first byte to a page the limit has no room for is killed
by `SIGBUS`. The allocator therefore never makes that first write itself: it has the kernel write
each data page through the `getrandom(2)` system call, which fails with `EFAULT` where a user-mode
write would be killed. libc's `getrandom(3)` does not serve, because glibc answers it in the vDSO,
which writes from user mode. `madvise(MADV_POPULATE_WRITE)` does not serve either: the kernel
answers `EINVAL` for a `memfd_secret` mapping.

A refusal under `Mapping` or `Pages` is `ProtectedAllocError::LockLimit`, which names the bytes
needed, the bytes this process's allocations hold, and the limit read at initialization. It is
logged at `ERROR` with `event_type = "lock-limit-refused"`. No constructor of a secret-carrying
type panics on it ([Type Hierarchy](#type-hierarchy)): the request that needed the allocation
fails, and the process goes on.

`sesame_memory::v1::usage()` is what the process's allocations hold: live allocations, bytes held
against the limit, and the peak. On Linux 7.2 that count exists nowhere else. Every daemon logs it
as it ends (`event_type = "secure-memory-usage"`, with `peak_locked_bytes`): the peak is the
locked memory the daemon needed, and what `[global.memory]` is sized against.

Because Linux 7.2 counts per user and holds each touch to the limit of the process that makes it,
a process with a lower limit than the daemons is refused once the user's processes together hold
that lower limit. The `sesame` command runs under its caller's limit and raises nothing: with
systemd's default of 8M it has room for 2048 key-sized allocations across the account on 4 KiB
pages, and beyond that its allocation is the same `LockLimit` error.

The limit itself is the daemons' configuration, `[global.memory]`
([Health Checks](../observability/health-checks.md#locked-memory), `memory.lock_limit`):

- `locked` is what each daemon asks its limit be (default `64M`, the `LimitMEMLOCK=` of the daemon
  units). A process raises its soft limit no further than its hard limit. For a user unit the hard
  limit is the user manager's own, which systemd sets from `DefaultLimitMEMLOCK` (8M) and only the
  system's `user@.service` raises.
- `require_locked` is a floor. A daemon that holds less fails its start with the policy key, the
  file that set it, the limit it holds and the value that meets it: `Policy: [global.memory]
  require_locked=32M. Source: /etc/pds/policy.toml. Cause: RLIMIT_MEMLOCK is 8388608 bytes. The
  hard limit is 8388608. Remediation: Set LimitMEMLOCK=32M or more in the system's
  user@.service.` The greatest
  floor any layer sets holds, and `/etc/pds/policy.toml` is the layer no user file overrides.

## Fallback: mmap(MAP_ANONYMOUS)

On kernels without `memfd_secret` (Linux before 5.14, or `CONFIG_SECRETMEM` disabled), the data
pages of the reservation are made readable and writable anonymous memory (`mprotect`), with two
protections `memfd_secret` provides implicitly (`lock_fallback`):

- **`mlock(2)`**: locks the data pages into RAM. If `mlock` fails with `ENOMEM` (the
  `RLIMIT_MEMLOCK` limit is exceeded), the allocator logs a `WARN`-level security degradation and
  continues with the pages unlocked; such an allocation counts nothing in `usage()`. Any other
  errno fails the allocation with `ProtectedAllocError::MmapFailed`.
- **`madvise(MADV_DONTDUMP)`**: excludes the data pages from core dumps.

The fallback is a **security degradation**: pages remain on the kernel direct map and are readable
via `/proc/pid/mem` by any process running as the same UID. An `ERROR`-level audit log is emitted
by `probe_memfd_secret()` and by `sesame_memory::v1::init()` when operating in fallback mode. The
log message states that fallback mode does not meet IL5/IL6, STIG, or PCI-DSS requirements.

## Canary Verification

Each `ProtectedAlloc` places a 16-byte canary (`CANARY_SIZE`) immediately before the user data, at
`user_data_ptr - 16`. The canary is one process-wide random value, read once from the operating
system's entropy source (`global_canary`, through the `getrandom` crate). Without entropy no
canary can be trusted, and the process does not continue.

### Constant-Time Verification on Drop

`ProtectedAlloc::drop` verifies the canary before any cleanup:

1. The 16 bytes at `canary_ptr` are compared to the process's canary by
   `fixed_len_constant_time_eq`, which XORs each byte pair into an accumulator and reads the
   result through `read_volatile`, so the comparison is not short-circuited.
2. If they differ, an `ERROR`-level audit log is emitted and the process aborts
   (`std::process::abort()`), rather than continue with key material that may be compromised.

Canary corruption indicates a buffer underflow, heap corruption, or use-after-free in
secret-handling code.

## Volatile Zeroize

After the canary is verified, the whole data region, not the user data alone, is zeroed by
`volatile_zero`:

```rust
fn volatile_zero(ptr: *mut u8, len: usize) {
    let slice = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
    slice.zeroize();
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
```

The `zeroize` crate performs volatile writes that the compiler cannot elide, and the
`compiler_fence(SeqCst)` keeps the zeroing from being reordered with the `munmap` that follows.
The canary, the `0xDB` padding, and the user data are zero before the pages return to the kernel.

### Drop Sequence

1. **Canary check**: constant-time comparison, abort on corruption.
2. **Volatile-zero the data region**: `data_region_len` bytes from `data_region`.
3. **munlock** (fallback only): unlock the data pages.
4. **MADV_DODUMP** (fallback only, Linux): the zeroed pages are dumpable again.
5. **munmap**: release the reservation and the data pages mapped over it, in one call.
6. The allocation's bytes leave `usage()`.

## Type Hierarchy

Three types build on `ProtectedAlloc`. Each constructor that allocates returns the allocation's
error, `ProtectedAllocError`; none panics, so a limit with no room refuses the operation and does
not end the process.

### SecureBytes (`crates/sesame-crypto/src/v1/secure_bytes.rs`)

`SecureBytes` carries cryptographic key material: master keys, vault keys, derived keys, and KEKs.
It wraps an optional `ProtectedAlloc`; a value of no bytes holds no protected memory.

- **`try_from_slice(&[u8])`**: copies directly into protected memory with no intermediate heap
  allocation. The preferred constructor.
- **`try_new(Vec<u8>)`**: for an owned `Vec` from an API that returns one (an AEAD decryption).
  The bytes are copied into protected memory and the `Vec` is zeroized whether or not the copy
  succeeds. The secret is on the unprotected heap until then.
- **`try_clone()`**: a second, independent allocation with its own guard pages and canary. There
  is no `Clone`: a copy is an allocation, which may be refused.
- **`into_protected_alloc()`**: moves the `ProtectedAlloc` to a new owner without copying or
  remapping; `None` for a value of no bytes.
- **`Debug`**: the byte count alone (`SecureBytes([REDACTED; 32 bytes])`).

`SecureBytes` implements neither `Serialize` nor `Deserialize`. A secret is converted to
`SensitiveBytes` before it crosses a serialization boundary.

### SecureVec (`crates/sesame-crypto/src/v1/secure_vec.rs`)

`SecureVec` is a password input buffer for character-by-character entry, where the length is not
known in advance.

- **`new()`**: empty, with no allocation.
- **`try_for_password()`**, **`try_with_capacity(n)`**: a fixed buffer in protected memory, 512
  bytes for a password (`PASSWORD_CAPACITY`: 128 four-byte characters). It never reallocates.
- **`push_char`**: appends a character as UTF-8, or refuses one that does not fit (`BufferFull`)
  and changes nothing.
- **`pop_char`**: removes the last character, scanning back over UTF-8 continuation bytes, and
  zeroizes the removed bytes in place.
- **`clear()`**: zeroizes what was written and resets the cursor, keeping the buffer for the next
  entry.
- **`Drop`**: zeroizes what was written, before `ProtectedAlloc::drop` zeroes the whole data
  region.

### SensitiveBytes (`crates/sesame-types/src/v1/sensitive.rs`)

`SensitiveBytes` is the wire type for secret values in bus requests and replies. It is the codec's
`Protected<ProtectedAlloc>`, a CBOR byte string held in protected memory, and has no serde
implementation.

- **`try_from_slice(&[u8])`**: copies into protected memory.
- **Decoding**: the codec reserves a `ProtectedAlloc` of the string's length
  (`ProtectedStorage::reserve`) and copies the secret into it from the received frame. No other
  buffer holds it. A decode that fails or is cancelled erases what it copied before the pages are
  released. An allocation the limit refuses is a decode error: the message is refused and the
  process that decoded it goes on.
- **`From<ProtectedAlloc>`**: takes the allocation by move, the transfer from
  `SecureBytes::into_protected_alloc()`.
- **Encoding**: a byte string read from the protected pages. The codec erases its own copy of the
  encoded bytes before freeing it.
- **Equality**: reads every byte of equal lengths, so its time does not depend on where two
  secrets differ.
- **Not `Clone`**: a secret has one holder. A second reader borrows it or is given it by move.
- **`Debug`**: the byte count alone (`[REDACTED; 32 bytes]`).

## Zero-Copy Lifecycle

1. A vault key is derived by `sesame-crypto` and held as `SecureBytes`.
2. To cross the bus, `SecureBytes::into_protected_alloc()` moves the `ProtectedAlloc` to
   `SensitiveBytes`: no heap copy, no remapping.
3. `SensitiveBytes` encodes from the `ProtectedAlloc` pages into the message, which is held in
   wipe-guarded storage until the session encrypts it.
4. The receiver decodes from the decrypted frame into a new `ProtectedAlloc`.

Plaintext key material is on the unprotected heap where an API hands back an owned `Vec`
(`SecureBytes::try_new`), and in the encoder's plan and the message buffers, each erased before it
is freed.

## Initialization Before the Sandbox

Every daemon calls `sesame_daemon::v1::prepare_resources` once its configuration is loaded and
before anything else it does. That one call sets the process's limits from `[global.memory]` and
then calls `sesame_types::v1::init_secure_memory()`, which is `sesame_memory::v1::init()`: secure
memory reads the limit it is initialized under, so no daemon orders the two itself. The process
then has one thread, no sandbox, and no secret. `init`:

1. Reads the soft `RLIMIT_MEMLOCK` and keeps it for the report of an allocation the limit
   refuses: a sandboxed process may not read its limits then.
2. Makes one 1-byte allocation. This is the process's first, so it probes `memfd_secret`, reads
   the canary's entropy, and measures the kernel's accounting, while the process's status file is
   still readable.
3. Logs the result:
   - `INFO`, `event_type = "secure-memory-ready"`, with `backend = "memfd_secret"`,
     `rlimit_memlock_bytes`, `lock_accounting`, `key_locked_bytes` and `key_room` (the keys the
     limit has room for).
   - `ERROR`, `event_type = "secure-memory-degraded"`, in fallback mode, with the remedy.
   - `ERROR`, `event_type = "secure-memory-init-failed"`, when the allocation fails.

`init` is idempotent: the page size, the canary, the probe, the accounting, and the kept limit are
each set once per process.

## Tests in a Child Process

Two properties end or limit the whole process, so each is tested in a child: the test binary run
again with `--exact` for one harness function, selected by an environment variable. Without the
variable the harness returns at once.

### Guard Pages (`crates/sesame-memory/tests/v1/guard_page_sigsegv.rs`)

| Test | The child (`__GUARD_PAGE_HARNESS`) | The parent requires |
| --- | --- | --- |
| `overflow_hits_trailing_guard_page` | reads the byte after the user data | death by `SIGSEGV` (11) |
| `underflow_hits_leading_guard_page` | reads one page before the user data, past the canary and the padding | death by `SIGSEGV` (11) or `SIGBUS` (7) |

A child that survives its read exits 1, which fails the test. The parent accepts a signal reported
as the status `128 + signal`.

### The Locked-Memory Limit (`crates/sesame-memory/tests/v1/lock_limit.rs`)

The child (`__LOCK_LIMIT_HARNESS`) sets its soft `RLIMIT_MEMLOCK` to the pages of eight keys, and
to eight more for as long as one allocation does not fit: where the kernel counts per user, the
account's other processes hold part of any limit. It then allocates keys until one is refused,
and requires:

- a key holds one page (`locked_cost(32)`), under `memfd_secret`;
- the refusal is `LockLimit`, naming the page needed, the bytes held, and the limit set;
- every allocation made is whole: written and read back;
- dropping them returns `usage()` to zero, keeps the peak, and makes the same room again.

The parent requires that the child reported the refusal and exited. A child the limit killed by
signal fails the test. On a kernel without `memfd_secret` the child exits 77 and nothing is shown.

## Platform Support Summary

| Platform | Backend | Protection Level |
| --- | --- | --- |
| Linux 5.14+ with `CONFIG_SECRETMEM=y` | `memfd_secret(2)` | Full: pages removed from the kernel direct map |
| Linux before 5.14, or without `CONFIG_SECRETMEM` | `mmap(MAP_ANONYMOUS)` + `mlock` + `MADV_DONTDUMP` | Degraded: pages on the direct map, audit-logged |
| Other Unix | `mmap(MAP_ANONYMOUS)` + `mlock` | Degraded, as above |
| Non-Unix | Compile-time stub | `ProtectedAlloc::new()` returns `Err(Unsupported)` |

The non-Unix stub (`crates/sesame-memory/src/v1/mod.rs`, `stub`) exists so the crate compiles in
workspace-wide checks. Its constructors return `Unsupported`, so no secret is held on such a
platform.

## See Also

- [Architecture Overview](./overview.md): crate topology and daemon model
- [IPC Protocol](./ipc-protocol.md): the Noise IK transport that carries `SensitiveBytes`
- [Sandbox Model](./sandbox-model.md): Landlock and seccomp, applied after `init_secure_memory()`
- [Health Checks](../observability/health-checks.md#locked-memory): `memory.lock_limit`
