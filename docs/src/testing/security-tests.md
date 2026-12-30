# Security Tests

Open Sesame includes targeted security tests that verify memory protection, cryptographic isolation,
IPC authentication, and authorization enforcement. These tests validate security invariants that, if
broken, would compromise secret confidentiality.

## Guard Page SIGSEGV Verification

**File**: `core-memory/tests/guard_page_sigsegv.rs`

`ProtectedAlloc` wraps sensitive data in page-aligned memory with guard pages on both sides. The
guard page tests verify that out-of-bounds access triggers SIGSEGV (signal 11) rather than silently
reading adjacent memory.

### Subprocess Harness Pattern

Direct SIGSEGV in a test process would kill the entire test runner. The tests use a subprocess
harness:

1. The **parent test** (`overflow_hits_trailing_guard_page`,
   `underflow_hits_leading_guard_page`) spawns the test binary as a child process, targeting a
   specific harness function with `--exact` and passing an environment variable
   `__GUARD_PAGE_HARNESS` to gate execution.
2. The **child harness** (`overflow_harness`, `underflow_harness`) checks for the environment
   variable. If absent, it returns immediately (no-op when run as part of the normal test suite).
   If present, it allocates a `ProtectedAlloc`, performs a deliberate out-of-bounds read, and
   calls `exit(1)` as unreachable fallback.
3. The parent inspects the child's exit status. On Unix, it checks `status.signal()` for SIGSEGV
   (11) or SIGBUS (7). As a fallback for platforms that encode signal death as exit code
   128+signal, it also checks the exit code.

### Test Coverage

- **Trailing guard page**: reads one byte past `ptr.add(len)`, triggering SIGSEGV on the guard
  page after the data region.
- **Leading guard page**: reads one full page before the data pointer (`ptr.sub(page_size)`), past
  any canary and padding, into the guard page between the metadata region and data region. Accepts
  both SIGSEGV (11) and SIGBUS (7).

## Canary Verification

**File**: `core-memory/src/alloc.rs` (unit tests)

`ProtectedAlloc` writes a canary value into the metadata region during allocation. Unit tests verify
canary behavior:

- `canary_is_consistent`: verifies that canary derivation is deterministic -- the same allocation
  size always produces the same canary.
- `alloc_canary_plus_data_spans_page_boundary`: verifies correct behavior when the canary plus user
  data cross a page boundary.

The canary is checked on `Drop`. If the canary has been corrupted (indicating a buffer underflow or
use-after-free into the metadata region), the allocator detects the tampering.

## Secrets on the Wire

**File**: `sesame-types/src/v1/sensitive.rs`

`SensitiveBytes` is a CBOR byte string whose storage is a `ProtectedAlloc`. The codec parses the
whole message before it reserves that memory, then copies the secret into it straight from the
frame, and keeps no other copy of the message. The tests compare the encoding with literal bytes and
refuse a text, an array, a cut string and a suffix in its place.
`exact.rs` tests that storage this process could not get is reported as its own failure and never
as the sender's.

## Cross-Profile Vault Isolation

**File**: `core-secrets/src/sqlcipher.rs` (unit tests)

SQLCipher vaults are encrypted with per-profile vault keys derived via BLAKE3 domain separation.
Three tests verify isolation:

- **`cross_profile_keys_are_independent`**: derives vault keys for profiles "work" and "personal"
  from the same master key. Asserts the derived keys differ. Opens a vault with the "work" key,
  stores a secret, then attempts to reopen the same database file with the "personal" key. The
  `SqlCipherStore::open` call must return an error because SQLCipher cannot decrypt pages with the
  wrong key.

- **`cross_profile_secret_access_returns_error`**: creates two separate vault databases for "work"
  and "personal" profiles. Stores a secret in the "work" vault, then attempts to read the same key
  name from the "personal" vault. The result must be `Err(core_types::Error::NotFound(_))`.

- **`vault_key_derivation_domain_separation`**: verifies that `core_crypto::derive_vault_key`
  produces distinct keys for different profile names, confirming the BLAKE3 domain separation
  functions correctly.

## IPC Authentication and Authorization

**File**: `sesame-bus/tests/v1/sessions.rs`

These tests run a hub and its diallers over a real socket in a temporary directory.

### Admission

- `a_key_the_hub_did_not_issue_is_admitted_nowhere`: there is no session for an unregistered key.
- `an_end_under_another_noise_protocol_is_refused`: a dialler must use the protocol the hub's
  endpoint names. `every_cipher_and_hash_serves_ends_that_read_the_hubs_endpoint` covers each
  combination of cipher and hash.
- `a_key_reissued_replaces_the_one_revoked_which_is_admitted_no_longer` and
  `a_session_still_under_the_key_before_is_closed_when_its_rotation_ends`: a replaced key stops
  working, for new sessions and for one already open.

### Who May Ask and Publish

- `a_request_is_refused_from_an_end_that_is_not_one_of_its_askers`: an operation is refused to an end
  its rule does not name.
- `an_event_is_carried_from_its_publisher_and_from_no_other_end`: no end can publish another's event.
- `only_the_intended_receiver_dispatches_each_carried_family_and_explicit_target`: a daemon handed a
  request it does not serve refuses it.
- `a_request_is_carried_to_the_daemon_that_serves_it_with_its_asker_stated_and_its_reply_carried_back`:
  the serving daemon is told who asked by the hub, which knows it from the session.

### Levels

- `a_request_above_its_askers_level_is_not_sent`: a session sends nothing above its own level.
- `the_hubs_event_reaches_subscribers_at_its_level_and_none_below`: an event is withheld from a
  subscriber below its level.

### Refusals

- `a_refusal_of_what_an_end_may_not_send_is_handed_to_the_hubs_application_to_record`: the profile
  daemon receives each such refusal, for the audit log.
- `a_session_that_causes_more_refusals_than_a_session_may_is_closed_and_the_close_recorded`: an end
  cannot probe the bus without limit.

## Key File Security

**File**: `sesame-bus/src/v1/keys.rs` (unit tests)

- `the_private_half_and_the_key_directories_are_the_users_alone`: the permissions of the key files and
  their directories.
- `each_principals_key_is_in_a_directory_of_its_own_which_a_new_key_is_written_into`: a confined daemon
  can be granted its own key and no other.
- `a_half_replaced_without_the_others_is_found_when_the_pair_is_read`,
  `a_checksum_replaced_is_found_when_the_pair_is_read` and
  `a_missing_checksum_is_an_error_naming_it`: a pair that does not match its checksum is not used.
- `the_endpoint_round_trips_is_public_and_holds_no_private_half`: the file every end reads holds the
  hub's public key alone. `the_hub_publishes_its_endpoint_and_writes_no_key_of_its_own`, in
  `sessions.rs`, checks that the hub's private key is never written.

## Seccomp Allowlist

Each daemon applies a seccomp filter via `platform_linux::sandbox::apply_seccomp`. The function uses
`libseccomp` to install a BPF filter whose default action kills the process
(`SECCOMP_RET_KILL_PROCESS`), admitting only the system calls of the daemon's allowlist. This
prevents an attacker who gains code execution within a daemon from making arbitrary system calls,
or from probing the allowlist through error returns.

Seccomp is combined with Landlock in `core_daemon::confine`, which each daemon calls on its only
thread during initialization. A daemon's sandbox is the capabilities it declares
(`core_daemon::sandbox::declared`); each capability's grants and system calls, per architecture,
are in `core-daemon/src/sandbox/`. The capability probes (`core-daemon/tests/sandbox_probes.rs`,
`daemon-wm/tests/sandbox_probes.rs`) run each capability's work in a child confined under the
runtime's and its calls, and prove each table entry by removing it: the child must be killed
without it.
