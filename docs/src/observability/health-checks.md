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
| `process.unit_unenforced` | The unit protections that are off for the daemon: `system`, `home`, `session-bus`, `network`. Each is read by its effect, whatever the unit states. Every one under a user's service manager, whose units ask for no namespace. Where the storage helper has the system's service manager run the daemon, those its service does not state. See [Sandbox Model](../architecture/sandbox-model.md#a-daemon-as-a-service-of-the-systems-service-manager) |
| `process.process_unenforced` | The process protections that are off. `untraceable` is on where the kernel blocks other processes of the user from attaching a debugger to the daemon |
| `process.helper_unenforced` | The helper protections that are off for the daemon: `serving`, `listener-options`, `descriptor-refusal`. Every one where the user's service manager runs the daemon. Where the storage helper started it, those the helper stated to it |

The process posture is read once, before the sandbox applies.

Every protection that is off is reported in one form, in this order: its name and state, what it
requires, what it does when on, and the change that turns it on. The measured fact on the host
comes first: the kernel release, the user namespace, or which service manager runs the daemon.

```text
Host runs Linux 6.8.12. pathname-sockets is off. Requires Linux 7.1. When on: Landlock limits the
daemon to the Unix sockets its rules grant. Run Linux 7.1 or later, or run the daemon as a system
service with InaccessiblePaths=%t/bus.
```

A floor that names a protection which is off fails with the policy key and its source before that
line: `Policy [global.sandbox] require names pathname-sockets. Source: /etc/pds/policy.toml.`

Example output, from a desktop session on Linux 7.2 (x86_64) with every daemon running:

```text
Vaults:
  default  unlocked
Default profile: default
Active profiles:
  - default (default)
Sandbox:
  ✓ sesame-daemon-profile    sandboxed architecture=x86_64 landlock=fully-enforced unenforced=none required=none seccomp-calls=… capabilities=…
                             io=ring namespace=initial custody-home=/home/alice unit-unenforced=system,home,session-bus,network process-unenforced=none helper-unenforced=serving,listener-options,descriptor-refusal
  ⚠ sesame-daemon-launcher   unit-only
                             io=ring namespace=initial custody-home=/home/alice unit-unenforced=system,home,session-bus,network process-unenforced=none helper-unenforced=serving,listener-options,descriptor-refusal
  ✗ sesame-daemon-wm         not-connected
Storage helper:
  • state=not-installed
    The storage helper is not installed. serving is off. When on: The storage helper holds the audit checkpoints and runs the daemons as system services. …
```

The storage helper is reported whether or not the hub answers. Where the hub is unreachable the
first line is `Hub: unreachable: <cause>` and the command exits with a failure.

`seccomp-calls` and `capabilities` values are elided above, and the storage helper's line ends
with the change: `Install the storage helper on a kernel with peer-pidfd, pidfs and
pidfd-information.` A line's mark is the more severe of
`sandbox.<daemon>.confinement` and `sandbox.<daemon>.process`. The indented line is the process
posture.

### What a Mark Means

`sesame status` and `sesame status --doctor` mark every line with one of four statuses. The glyph
alone carries the status, without its color.

| Mark | Status | JSON | Meaning | `--exit-code` |
| --- | --- | --- | --- | --- |
| `✓` | pass | `pass` | The check holds | 0 |
| `•` | condition | `info` | A fact about the host or the deployment that is valid either way. No verdict is given | 0 |
| `⚠` | warning | `warn` | A protection the host could give is off | 2 |
| `✗` | failure | `fail` | The check does not hold, or a floor in the configuration names something that is off | 1 |

A condition is how a deployment choice is shown. A server has no Wayland session, a host may run
without the storage helper, a session may have no credential store. None of these is judged. The
line states the value, what depends on it, and the change that alters it. Policy is what turns a
condition into a failure: a floor in `[global.sandbox]`, `[global.audit]` or `[global.memory]` that
names it.

The description is printed under every line but a pass. The summary line counts each status:
`12 passed, 6 reported, 1 warnings, 0 failures`.

| Condition | Verdict | Check |
| --- | --- | --- |
| Sandboxed, every declared protection enforced | pass | `sandbox.<daemon>.confinement` |
| Sandboxed, a kernel protection off. `platform.kernel` states each | warn | `sandbox.<daemon>.confinement` |
| `unit-only`: sesame-daemon-launcher runs without an in-process sandbox by declaration | warn | `sandbox.<daemon>.confinement` |
| Confinement kind differs from the declared kind | fail | `sandbox.<daemon>.confinement` |
| `not-connected`. The description states the `systemctl --user start` command | fail | `sandbox.<daemon>.confinement` |
| `process-unenforced=untraceable`. The description states the daemon's user namespace first | warn | `sandbox.<daemon>.process` |
| `unit-unenforced=` names a protection whose covered kernel protection is off too: `session-bus` with `pathname-sockets`, `network` with `io-uring-operations`, `system` or `home` with `filesystem` | warn | `sandbox.<daemon>.process` |
| `unit-unenforced=` names only protections whose covered kernel protection is on | pass | `sandbox.<daemon>.process` |
| `helper-unenforced=` names any protection, with no floor that names it | pass | `sandbox.<daemon>.process` |
| A floor of `[global.sandbox]` names a protection that is off: `require_process`, `require_unit` or `require_helper`. A daemon started under that floor fails its start with the same line | fail | `sandbox.<daemon>.process` |
| `custody-home=none` on Unix | warn | `sandbox.<daemon>.process` |
| `io=blocking`. The cause is in the description | pass | `sandbox.<daemon>.process` |

`platform.user_namespaces` value: `max_user_namespaces=<n|absent>
apparmor_restrict_unprivileged_userns=<0|1|absent>`. `platform.ptrace_scope` value:
`ptrace_scope=<0|1|2|3|absent>`, and its description states what that scope does. Both are
conditions on every host. They are settings of the host, and each daemon's own state is its
`sandbox.<daemon>.process`. The shipped units ask a user's service manager for no namespace, so no
user-namespace control changes how they run. Scope 3 blocks every attach.

`platform.storage_helper` states the storage helper's state on the host. `sesame status` prints the
same check under `Storage helper:`, and its JSON form carries it as `storage_helper`. Where the
helper is installed and the kernel has what it requires, the check asks the helper for its hello
over the helper's own connection. The helper admits a connection within 30 seconds.

| Value | Status |
| --- | --- |
| `state=serving version=<v> capabilities=<list> unenforced=none` | pass |
| `state=serving ... unenforced=<names>`. The description states each protection that is off, what it requires and the change | condition |
| `state=not-installed`. The description states what the helper provides and how to get it | condition |
| `state=unsupported lacks=<names>`. The kernel lacks an interface the helper requires. The description states the running kernel and what each requires | condition |
| `state=not-started`. The helper is installed and its socket is not bound. The RPM package enables the socket and starts no unit, and the Arch package leaves both to the administrator. The description states the `sudo systemctl enable --now` command for the socket | condition |
| `state=failed`. The helper's socket is bound and the helper does not serve. The description states the cause, then the `systemctl status` and `journalctl -u` commands for the helper's own units | fail |
| A floor `[global.sandbox] require_helper` names a protection that is off | fail |

No state but `failed` is a verdict. Each is a valid deployment, and only the floor decides
otherwise. The interfaces are `peer-pidfd` from Linux 6.5, `pidfs` from Linux 6.9,
`pidfd-information` from Linux 6.13 and `descriptor-refusal` from Linux 6.16. The helper serves
without the last one and states it in `unenforced`. `listener-options` requires systemd 258.

`platform.credential_store` connects to the session's credential store as `sesame keyring` does and
reads nothing in it. It passes with `store=<vendor> persistence=<until-logout|until-reboot|until-delete>`.
With no Secret Service on the session bus it is a condition, `store=none`. The description states
that the platform keyring factor requires a credential store, the providers to start, and that the
password and SSH agent factors work without one.

Two checks report settings that only the desktop daemons depend on. Both are conditions on every
host: a headless server and a desktop are both valid deployments. `platform.architecture` is a
condition too, with the architecture as its value.

| Check | Value | Description |
| --- | --- | --- |
| `platform.wayland` | `XDG_SESSION_TYPE=<wayland\|x11\|tty\|unset>` | The window manager, clipboard and input daemons require `wayland`. The other daemons run in any session |
| `platform.input_group` | `input_group=<member\|not-member\|absent>` | The input daemon requires the `input` group to read `/dev/input`. For `not-member` and `absent`, the commands that add the account |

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
floor=<prefer|witnessed|require>`.

| Condition | Verdict |
| --- | --- |
| The storage helper holds the checkpoints | pass |
| The account holds the checkpoints and the floor accepts that. The description states what the storage helper detects in addition, and the command that moves the checkpoints to it | warn |
| `holder=none`. The description states `sesame init` | warn |
| The holder does not meet the floor. The profile daemon does not open the audit log | fail |

A failure reads `Policy [global.audit] custody is require. Source: /etc/pds/policy.toml. The account
holds the audit checkpoints. The account is their only witness. Install the storage helper and run
sesame audit adopt-helper.`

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
| Every daemon holds what `locked` and `require_locked` ask for, or has no limit | pass | `locked=<size> floor=<size> below=none` |
| A daemon holds less than is asked for, and the floor or more | warn | `locked=<size> floor=<size> below=<daemon>:<bytes>,...` |
| A daemon holds less than the floor `require_locked` | fail | `locked=<size> floor=<size> below=<daemon>:<bytes>,...` |

The description states, for each daemon in `below`, the bytes it holds and the key-sized secure
allocations it has room for, then the change with its value: `Set LimitMEMLOCK=64M or more in the
system's user@.service.` A failure begins with `Policy [global.memory] require_locked is <size>.
Source: <files|default>.`

A daemon below the floor fails its start with the same line, so the doctor shows the failure for a
daemon started before the floor was raised. A daemon below what is asked for runs. A process raises
its soft limit to its hard limit at most. For a user unit that is its user manager's own, which
systemd sets from `DefaultLimitMEMLOCK`.

The other checks of the category, each with its value:

- `mem.backend`: `backend=<memfd_secret|mmap|none>`.
- `mem.config_secretmem`: `CONFIG_SECRETMEM=<y|unset|unread>`.
- `mem.core_limit`: `core=0 off=<none|daemon:soft/hard,...>`.
- `mem.swap_usage`: `swap=<n>kB daemons=<none|names>`.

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
