# Health Checks

Open Sesame provides daemon health monitoring through `sesame status` and systemd watchdog
integration.

## sesame status

Request: `HubRequest::Status`, asked of sesame-daemon-profile by the user's session
(`crates/sesame-cli/src/v1/status.rs`). Reply: `Reply::Status`.

| Field | Type | Content |
| --- | --- | --- |
| `default_profile` | `TrustProfileName` | Default profile for unscoped launches |
| `daemon_uptimes_ms` | `Vec<(DaemonId, u64)>` | sesame-daemon-profile's uptime |
| `vaults` | `VaultsObserved` | The secrets daemon's account of its vaults, or `Unknown { reason }` |
| `posture` | `Vec<(Daemon, DaemonPosture)>` | Confinement and process posture per daemon in session |

`VaultsObserved::Observed` fields:

| Field | Type | Content |
| --- | --- | --- |
| `observed_ms_ago` | `u64` | Age of the account |
| `locked` | `bool` | The secrets daemon holds no master key |
| `active_profiles` | `Vec<TrustProfileName>` | Profiles with an open vault |
| `lock_state` | `Result<BTreeMap<TrustProfileName, bool>, String>` | Per-vault lock state from the secrets daemon's inventory; `Err` is an inventory failure |
| `unrenewed` | `Option<String>` | Why the latest request for the account went unanswered; `None` when the secrets daemon answered it |

Account lifecycle (`crates/sesame-daemon-profile/src/v1/dispatch.rs`):

- Asked of the secrets daemon (`SecretsRequest::SecretsState`) at each status request and every
  30 s (`RECONCILE_INTERVAL`).
- A status request is answered inside its asker's wait. A secrets daemon that holds no session
  with the hub is not waited for; one in session is asked within half of the time left.
- `VaultUnlocked` and `VaultsLocked` events update the held account.
- An unanswered request keeps the held account and sets `unrenewed`; its reason replaces the
  stored reason. `sesame status` prints it under the vaults: `not renewed: <reason>`.
- An account older than 90 s (`ACCOUNT_STANDS_FOR`) is reported as `Unknown` with the last
  stored reason.
- A secrets daemon restart discards the account: `Unknown`, "the secrets daemon started again and
  has given no account of its vaults yet".
`posture` holds sesame-daemon-profile's own entry first, then one per daemon in session with the
hub (`Hub::connected`, `Daemon::ALL` order), from the daemon's `DaemonStarted` announcement. A
daemon in session that announced nothing is absent.

| `DaemonPosture` field | Values |
| --- | --- |
| `confinement` | `Sandboxed(SandboxPosture)`: architecture, declared capabilities, Landlock enforcement, unenforced protections, configured floor, seccomp allowlist. `UnitOnly`: no in-process sandbox declared (sesame-daemon-launcher). `Unsupported`: no in-process sandbox on the platform |
| `process.transport_io` | `Ring`, or `Blocking { cause }` with the kernel's refusal of `io_uring` |
| `process.user_namespace` | `Initial` (inode of `/proc/self/ns/user` is the initial namespace's), `Private { mapped }` (uids in `/proc/self/uid_map`), `Unread` (the daemon is refused `/proc/self/ns/user` and its uid map is the initial namespace's or is refused too; its journal names the refusal; a refused link with any other uid map is `Private`), `Unsupported` |
| `process.custody_home` | Home directory from the account database that bounds custody's user policy; `None` |
| `process.unit_unenforced` | The namespace protections that are not in effect in its process (`system`, `home`, `session-bus`, `network`), each read by its effect, whatever its unit states: every one under a user's service manager, whose units ask for no namespace, and those its service does not state where the storage helper has the system's service manager run the daemon ([Sandbox Model](../architecture/sandbox-model.md#a-daemon-as-a-service-of-the-systems-service-manager)) |
| `process.process_unenforced` | The process protections that are not in effect (`untraceable`): empty where the kernel refuses another process of the user an attach to the daemon |

The process posture is read once, before the sandbox applies.

Example output, from a desktop session on Linux 7.2 (x86_64) with every daemon running:

```text
Vaults:
  default  unlocked
Default profile: default
Active profiles:
  - default (default)
Sandbox:
  ✓ sesame-daemon-profile    sandboxed architecture=x86_64 landlock=fully-enforced unenforced=none required=none seccomp-calls=… capabilities=…
                             io=ring namespace=initial custody-home=/home/alice unit-unenforced=system,home,session-bus,network process-unenforced=none
  ⚠ sesame-daemon-launcher   unit-only
                             io=ring namespace=initial custody-home=/home/alice unit-unenforced=system,home,session-bus,network process-unenforced=none
  ✗ sesame-daemon-wm         not-connected
```

`seccomp-calls` and `capabilities` values are elided above. Marks: `✓` pass, `⚠` warn, `✗` fail,
colored green, yellow, red; the glyph alone carries the verdict. A line's mark is the more severe of
`sandbox.<daemon>.confinement` and `sandbox.<daemon>.process`. The indented line is the process
posture.

| Condition | Verdict | Check |
| --- | --- | --- |
| Sandboxed, every declared protection enforced | pass | `sandbox.<daemon>.confinement` |
| Sandboxed, protections unenforced; gaps listed by `platform.kernel` | warn | `sandbox.<daemon>.confinement` |
| `unit-only` (sesame-daemon-launcher): holds the session bus, which starts any command through `StartTransientUnit`; unit hardening only | warn | `sandbox.<daemon>.confinement` |
| Confinement kind differs from the declared kind | fail | `sandbox.<daemon>.confinement` |
| Not in session: `not-connected` | fail | `sandbox.<daemon>.confinement` |
| `process-unenforced=untraceable`: another process of the user attaches to the daemon (`namespace=private:<n>`, a user namespace the user owns; `namespace=unread`; or a dumpable process); the description says which | warn | `sandbox.<daemon>.process` |
| `unit-unenforced=` names a protection the kernel sandbox does not stand in for: `session-bus` without `pathname-sockets`, `network` without `io-uring-operations`, `system` or `home` without `filesystem`; for the unsandboxed launcher `system`, `home`, `network` | warn | `sandbox.<daemon>.process` |
| `unit-unenforced=` names only protections whose risk the kernel sandbox closes | pass | `sandbox.<daemon>.process` |
| A protection of the floor `[global.sandbox] require_process` or `require_unit` is not in effect; the description names the file that set the floor. A daemon started under that floor refuses to start | fail | `sandbox.<daemon>.process` |
| `custody-home=none` on Unix: custody judges every directory from `/` | warn | `sandbox.<daemon>.process` |
| `io=blocking`: cause in the description | pass | `sandbox.<daemon>.process` |

`platform.user_namespaces` value: `max_user_namespaces=<n|absent>
apparmor_restrict_unprivileged_userns=<0|1|absent>`. `platform.ptrace_scope` value:
`kernel.yama.ptrace_scope` with what it admits, or `Yama LSM not enabled`. Both pass on every host:
they are the host's conditions, and what they mean for a daemon is that daemon's
`sandbox.<daemon>.process`. The shipped units ask a user's service manager for no namespace, so no
user-namespace control changes how they run. Under `ptrace_scope` 3 no process attaches to another,
whatever a daemon's user namespace.

`platform.credential_store` connects to the session's credential store as `sesame keyring` does and
reads nothing in it. It passes with the store's vendor and how long it keeps a credential
(`freedesktop Secret Service (oo7) (credentials last until-delete)`), and warns `none reachable`
where no Secret Service answers on the session bus: the platform keyring factor is then
unavailable, and the password and SSH agent factors are not affected.

A successful empty inventory displays `none found`. An unavailable inventory displays `unknown` with
its cause, including before installation initialization. Each sandbox line is the confinement's
kind, then space-separated `key=value` fields. `sesame status --output json` gives the same as one
document: every daemon of the registry with `connected`, its `confinement` kind (`sandboxed`,
`unit-only`, `unsupported`, or `null` when not connected), its full `sandbox` posture, the complete
seccomp allowlist included, and its `process` posture (`null` when not connected).

### Audit Custody

```sh
sesame status --doctor audit --output json
```

One check, `audit.custody`, read from the recorded audit trust, the host and the configuration; it
needs no daemon. Its value is `holder=<helper|account|none> witness=<journal|none>
floor=<prefer|witnessed|require> (<the default | set by FILE, ...>)`.

| Condition | Verdict |
| --- | --- |
| The storage helper holds the checkpoints | pass |
| The account keeps its own checkpoints and the floor accepts that; the description states what is not detected | warn |
| No audit log is provisioned (`holder=none`) | warn |
| The holder is below the floor; the description names the file that set the floor and what meets it. The profile daemon does not open the audit log | fail |

`witness=journal` means the host's journal has its socket and persistent storage. What the journal
actually holds of a log is `sesame audit verify`'s to report
([Audit Chain](audit-chain.md)).

### Locked Memory

```sh
sesame status --doctor memory --output json
```

`mem.lock_limit` reads each running daemon's soft locked-memory limit (`Max locked memory` in
`/proc/<pid>/limits`) and holds it to the configuration's `[global.memory]`
([Memory Protection](../architecture/memory-protection.md)). It needs no session with a daemon.

| Condition | Verdict | Value |
| --- | --- | --- |
| Every daemon holds at least what `locked` and `require_locked` ask for, or has no limit | pass | `at least <bytes> bytes` |
| A daemon holds less than is asked for, and no less than the floor | warn | `below the <bytes> bytes asked for: <daemon> <bytes> bytes (room for <n> key-sized secure allocations), ...` |
| A daemon holds less than the floor `require_locked` | fail | `below the floor of <bytes> bytes (<the default \| set by FILE, ...>): <daemon> ...` |

A daemon below the floor refuses to start, so the failure is seen for a daemon started before the
floor was raised. A daemon below what is asked for runs, and refuses the secure allocation its limit
has no room for: the request that needed it fails. Both descriptions name the remedy. A process
raises its soft limit no further than its hard limit, which for a user unit is its user manager's
own, set by systemd from `DefaultLimitMEMLOCK` (8M): the `LimitMEMLOCK=` of the system's
`user@.service` raises it.

The other checks of the category: `mem.backend` (this process obtains `memfd_secret` pages),
`mem.config_secretmem` (the kernel's `CONFIG_SECRETMEM`), `mem.core_limit` (each daemon's core file
limit is 0), `mem.swap_usage` (no daemon has pages in swap).

### Configuration Convergence

```sh
sesame status --doctor config --output json --exit-code
```

The config category captures the local source revision, requests each daemon's configuration status
through its authenticated bus owner, and captures local sources again after the probe. Changing
sources during the probe fails the check rather than comparing inconsistent inputs.

Daemon and configuration checks always include profile, secrets, launcher, and snippets. WM,
clipboard, and input are included when the desktop target is active or transitioning, or when their
individual service is running, transitioning, or failed. Inactive desktop services on a headless
installation are not required. Failure to query the service manager is an explicit applicability
failure.

Source acceptance and consumer application are independent. Each response reports the last accepted
revision, last applied revision, latest observation result, watcher health, and application outcome.
Pending application, rejected or unreadable observations, failed resource application, and
restart-required changes fail convergence. A daemon with no session (`Refusal::ServerAbsent`)
fails with value `not connected` and description `systemctl --user status <unit>`. An applied current revision
with degraded native watches is a warning: timer reconciliation continues. Native watches with
accepted, applied current sources pass.

Only a consumer acknowledgement emits `ConfigReloaded`. Source acceptance alone emits no application
success. The WM waits for renderer settings adoption; the launcher prepares replacement portal
bindings before committing its configuration. Failed attempts retain the previously applied
snapshot. Authorization additionally requires an accepted observation matching the consumer's
acknowledged observation, so stale policy cannot authorize requests. Loss of an established launcher
shortcut stream rejects application and retries binding on reconciliation. A portal absent at
startup is optional; once adopted, it must recover before the launcher can report convergence.

Lock and deactivation use transport authentication without loading installation identity. A
malformed identity file therefore cannot prevent these authority-reducing operations.

### Consumer Application Policies

| Consumer | Application boundary | Failure behavior |
| --- | --- | --- |
| Profile | Rebuild profiles, default profile, and context engine; announce default changes after acknowledgement | Activation requires current acknowledged policy; deactivation and inventory remain available |
| Secrets | Adopt request-time ACL and profile policy | CRUD, factor submission, and activation fail closed; lock, deactivation, and inventory remain available |
| Launcher | Prepare replacement shortcut bindings, then commit launch configuration | Keep previous committed configuration when preparation fails; lost adopted bindings require recovery |
| WM | Renderer acknowledges theme and column settings | Reject failed application; resource loss prevents convergence until respawn and acknowledgement |
| Clipboard | Adopt clipboard settings and installation namespace | Retain previous applied settings when source observation fails |
| Input | Acknowledge observation; capture is controlled by XKB and CLI rather than profile input fields | Existing capture continues; source failures remain visible in configuration status |
| Snippets | Acknowledge observation; contents belong to the in-memory RPC store | Existing snippets remain available; source failures remain visible in configuration status |

The shared reload boundary classifies changes to sandbox requirements, IPC configuration,
cryptography, and an already-adopted installation identity as restart-required. The previous applied
snapshot remains available, but these changes cannot report convergence. First-time installation
identity adoption is supported without restarting pre-init daemons.

Before `sesame init` (no `installation.toml`), sesame-daemon-profile answers:

| Request | Answer |
| --- | --- |
| `HubRequest::Status` | `vaults: Unknown` ("installation is not initialized: no vault exists yet"), `posture` of the daemons in session |
| `DaemonRequest::ConfigStatus` | The configuration's status |
| Any other `HubRequest` | Configuration reconciled from disk (`ConfigWatch::reconcile`). Installation present: full mode answers the request. Absent: `Refusal::Failed`, "installation is not initialized: run `sesame init`" |

One hub serves both modes; a request asked across the transition is answered in full mode.

Clipboard retains the latest authenticated default-profile announcement across configuration
notifications. Recording pauses while that identity cannot be resolved in the applied configuration,
then resumes when its profile becomes available. A configuration notification does not overwrite an
already reported default.

### Liveness Check

`sesame status` exits non-zero with "cannot join the bus; is the profile daemon running?" when the
hub's endpoint or the user's key is unreadable or the hub does not admit the key.

## systemd Integration

### Type=notify and sd_notify

| Daemon | Unit type | Notifications |
| --- | --- | --- |
| sesame-daemon-profile | `Type=notify-reload` | With `installation.toml` present at start: `READY=1` once the audit log is opened and the configuration applied, so a daemon that cannot open its audit log fails its start job and the units ordered after it are not started. Without it: `READY=1` with the bus open, then `RELOADING=1` when `sesame init` has written it and `READY=1` once the audit log is opened. On `SIGHUP`: `RELOADING=1`, configuration reconciled, `READY=1` |
| Other daemons | `Type=notify` | `READY=1` after initialization |

Notifications go through `sesame_platform_linux::v1::systemd`.

Every sandboxed daemon's Landlock ruleset grants the `NOTIFY_SOCKET` path (its declared
`sesame_daemon::v1::sandbox::Capability::Notify`) so that `sd_notify` calls succeed after the
sandbox is applied: from Landlock ABI 9 a pathname socket is reachable only under a rule. The user service
manager's notification socket is a pathname socket (`$XDG_RUNTIME_DIR/systemd/notify`); an abstract
one (`@`-prefixed) would be unreachable under the abstract-socket scope every daemon runs with
([Sandbox Model](../architecture/sandbox-model.md)).

### WatchdogSec=3min

Every unit states `WatchdogSec=3min`, the limit systemd gives its own services. A daemon reads the
limit the service manager hands it (`WATCHDOG_USEC`) and sends `WATCHDOG=1` at every half of it
(`sesame_daemon::v1::Watchdog`), so a unit that states another limit is kept at half of that one:

| Daemon | Sent from |
| --- | --- |
| sesame-daemon-profile | Its own loop, before and after installation |
| Other daemons | `sesame_daemon::v1::EventLoop`: `next`, `serving`, `finishing` |

A daemon silent for three minutes is ended and restarted under its unit's `Restart=` policy.

## Restart Detection

`DaemonTracker` (`crates/sesame-daemon-profile/src/v1/dispatch.rs`) holds the last
`DaemonAnnouncement::incarnation` per daemon. An incarnation is made once per process; key rotation
keeps it. A `DaemonStarted` under a different incarnation is a restart:

- Secrets daemon: the vault account is discarded.
- The daemon's key is revoked and reissued under the next generation (`Hub::reissue`), recorded as
  `AuditAction::KeyRevoked`, reason `crash-restart-detected`. A failed reissue is logged and the
  daemon keeps its key.
