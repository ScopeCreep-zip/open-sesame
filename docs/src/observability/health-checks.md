# Health Checks

Open Sesame provides daemon health monitoring through `sesame status` and systemd watchdog
integration.

## sesame status

Request: `HubRequest::Status`, asked of sesame-daemon-profile by the user's session
(`crates/sesame-cli/src/v1/status.rs`). Reply: `Reply::Status`.

| Field | Type | Content |
| ------------------- | ---------------------------------- | ------------------------------------------------------------------- |
| `default_profile` | `TrustProfileName` | Default profile for unscoped launches |
| `daemon_uptimes_ms` | `Vec<(DaemonId, u64)>` | sesame-daemon-profile's uptime |
| `vaults` | `VaultsObserved` | The secrets daemon's account of its vaults, or `Unknown { reason }` |
| `enforcement` | `Vec<(Daemon, DaemonEnforcement)>` | Confinement and process enforcement per daemon in session |

`VaultsObserved::Observed` fields:

| Field | Type | Content |
| ----------------- | -------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `observed_ms_ago` | `u64` | Age of the account |
| `active_profiles` | `Vec<TrustProfileName>` | Profiles authorized for secret access |
| `lock_state` | `Result<BTreeMap<TrustProfileName, bool>, String>` | Per-vault lock state from the secrets daemon's inventory; `Err` is an inventory failure |
| `unrenewed` | `Option<String>` | Why the latest request for the account went unanswered; `None` when the secrets daemon answered it |

`VaultsObserved::locked()` derives the aggregate from the inventory. It returns `Some(true)` for an
empty inventory and `None` for an unknown account or unreadable inventory.

Account lifecycle (`crates/sesame-daemon-profile/src/v1/dispatch.rs`):

- Asked of the secrets daemon (`SecretsRequest::SecretsState`) at each status request and every 30 s
  (`RECONCILE_INTERVAL`).
- A status request is answered inside its asker's wait. A secrets daemon that holds no session with
  the hub is not waited for; one in session is asked within half of the time left.
- `VaultUnlocked` and `VaultsLocked` events update the held account.
- An unanswered request keeps the held account and sets `unrenewed`; its reason replaces the stored
  reason. `sesame status` prints it under the vaults: `not renewed: <reason>`.
- An account older than 90 s (`ACCOUNT_STANDS_FOR`) is reported as `Unknown` with the last stored
  reason.
- A secrets daemon restart discards the account: `Unknown`, "the secrets daemon started again and
  has given no account of its vaults yet".

### Daemon Enforcement

`enforcement` holds sesame-daemon-profile's own entry first, then one per daemon in session with the
hub (`Hub::connected`, `Daemon::ALL` order), from the daemon's `DaemonStarted` announcement. A
daemon in session that announced nothing is absent.

| `DaemonEnforcement` field | Values |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `confinement` | `Sandboxed(SandboxEnforcement)`: architecture, declared capabilities, Landlock enforcement, unenforced protections, configured floor, seccomp allowlist. `UnitOnly`: no in-process sandbox declared (sesame-daemon-launcher). `Unsupported`: no in-process sandbox on the platform |
| `process.transport_io` | `Ring`, or `Blocking { cause }` with the kernel's refusal of `io_uring` |
| `process.user_namespace` | `Initial` (inode of `/proc/self/ns/user` is the initial namespace's), `Private { mapped }` (uids in `/proc/self/uid_map`), `Unread` (the daemon is refused `/proc/self/ns/user` and its uid map is the initial namespace's or is refused too; its journal names the refusal; a refused link with any other uid map is `Private`), `Unsupported` |
| `process.custody_home` | Home directory from the account database that bounds custody's user policy; `None` |
| `process.unit_unenforced` | The unit protections not enforced for the daemon: `system`, `home`, `session-bus`, `network`. Each is read by its effect, whatever the unit states. Every one under a user's service manager, whose units ask for no namespace. Where the storage helper has the system's service manager run the daemon, those its service does not state. See [Sandbox Model](../architecture/sandbox-model.md#a-daemon-as-a-service-of-the-systems-service-manager) |
| `process.process_unenforced` | The process protections not enforced. `untraceable` is enforced where the kernel blocks other processes of the user from attaching a debugger to the daemon |
| `process.helper_unenforced` | The helper protections not enforced for the daemon: `serving`, `listener-options`, `descriptor-refusal`. Every one where the user's service manager runs the daemon. Where the storage helper started it, those the helper stated to it |

The `process` fields are read once, before the sandbox applies. In `sesame status --output json`,
transport and namespace tags use kebab case, for example `"ring"`,
`{"blocking":{"cause":"disabled"}}`, `"initial"` and `{"private":{"mapped":1}}`. `custody_home` is
`null` when absent, `{"utf8":"/home/alice"}` for Unicode paths or an array of native encoded bytes
under `bytes`, for example `{"bytes":[47,255]}` on Unix.

### Report Vocabulary

`sesame status` and `sesame status --doctor` state every check the same way.

The **value** is the measured state: space-separated `key=value` fields. A kind of protection is two
fields. `<kind>-enforced=<n>/<m>` counts the protections enforced over the protections expected.
`<kind>-not-enforced=<names>` lists the rest and is present only where there is one. The words are
the mechanisms' own: Landlock reports a ruleset fully, partially or not enforced, AppArmor reports
confinement and profiles in enforce mode, and proc(5) names the seccomp modes `disabled`, `strict`
and `filter`.

The **description** is labelled statements. Each label has one meaning in every check:

| Label | States |
| ---------------- | --------------------------------------------------------------------- |
| `Measures:` | What a measurement with no expected state reads |
| `Expected:` | The state that passes |
| `Warn:`, `Fail:` | The states that warn and fail |
| `Cause:` | The measured fact behind a state that does not pass |
| `Impact:` | What that state exposes |
| `Control:` | What the mechanism enforces |
| `Rationale:` | Why a state that is by design is no finding |
| `Remediation:` | The action that clears the finding |
| `Mitigation:` | The action that reduces exposure while the finding stands |
| `See:` | The check that states the detail |
| `Policy:` | The configuration key of a floor that is not met, with what it states |
| `Source:` | The configuration files that set that floor, or `default` |

A protection that is not enforced is stated in one form, after the measured fact on the host: the
kernel release, the user namespace, or which service manager runs the daemon.

```text
Cause: Host runs Linux 6.8.12. pathname-sockets: not enforced. Control: Landlock limits the daemon
to the Unix sockets its rules grant. Remediation: Run Linux 7.1 or later. Mitigation: Run the
daemon as a system service with InaccessiblePaths=%t/bus.
```

A floor that includes a protection which is not enforced fails with the policy key and its source
before that statement:
`Policy: [global.sandbox] require includes pathname-sockets. Source: /etc/pds/policy.toml.`

Styling follows the output: color and weight on a terminal, plain text where standard output is a
pipe or a file, and plain text everywhere with `NO_COLOR` set.

### Example

From a desktop session on Linux 7.2 with the storage helper serving on systemd 255 and the window
manager stopped:

```text
Vaults:
  default  unlocked
Default profile: default
Active profiles:
  - default (default)
Sandbox:
  • sesame-daemon-profile    confinement=sandboxed landlock=fully-enforced kernel-enforced=9/9
                             io=ring user-namespace=initial custody-home=/home/alice unit-enforced=3/3 process-enforced=1/1 helper-enforced=2/3 helper-not-enforced=listener-options
  • sesame-daemon-launcher   confinement=unit-only
                             io=ring user-namespace=initial custody-home=/home/alice unit-enforced=2/2 process-enforced=1/1 helper-enforced=2/3 helper-not-enforced=listener-options
  ✗ sesame-daemon-wm         confinement=not-connected
  Expected states and remediation: `sesame status --doctor sandbox`.
Storage helper:
  • state=serving version=1.29.1 capabilities=… helper-enforced=2/3 helper-not-enforced=listener-options
    Expected: state=serving with every helper protection enforced. … Cause: Storage helper 1.29.1 is serving. listener-options: not enforced. Control: … Remediation: Run systemd 258 or later.
```

The storage helper's description is elided above. In full, the control reads
`The service manager sets the peer identity options on the helper's socket.`

The storage helper is reported whether or not the hub answers. Where the hub is unreachable the
first line is `Hub: unreachable: <cause>` and the command exits with a failure.

A daemon's first line is its confinement's summary and its second its process. The line's mark is
the more severe of that daemon's confinement and process checks in the doctor's sandbox category,
which state the rest: the configured floor, the seccomp allowlist's size and the capabilities.
`unit-enforced` counts the unit protections the daemon's service states
(`Daemon::unit_protections`): two for the launcher, three for most, four for the secrets daemon.

### What a Mark Means

`sesame status` and `sesame status --doctor` mark every line with one of four statuses. The glyph
alone carries the status, without its color. Text and JSON name each status the same.

| Mark | Status | Meaning | `--exit-code` |
| ---- | ------ | --------------------------------------------------------------------------------------------------------------- | ------------- |
| `✓` | `pass` | The state is the expected one | 0 |
| `•` | `info` | A measurement with no expected state, or a state that is by design or the deployment's own. No verdict is given | 0 |
| `⚠` | `warn` | A protection the host could enforce is not enforced | 2 |
| `✗` | `fail` | The state is not the expected one, or a floor in the configuration names a protection that is not enforced | 1 |

A check is a verdict only where its description states `Expected:`. A daemon's uptime and a unit's
memory with no `MemoryMax` are measurements. A server has no Wayland session, a host may run without
the storage helper, a session may have no credential store, and the launcher applies no in-process
sandbox by design: none of these is judged. Policy is what turns such a state into a failure: a
floor in `[global.sandbox]`, `[global.audit]` or `[global.memory]` that names it. A host on which
every daemon runs as designed therefore exits 0 under `--exit-code`.

The description is printed under every line. The summary line counts each status:
`41 pass, 22 info, 0 warn, 0 fail`.

The sandbox category has two checks per daemon, a confinement check and a process check, named
`sandbox.` then the daemon's short name then `.confinement` or `.process`:

| State | Status | Check |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ | ----------- |
| `confinement=sandboxed`, every kernel protection enforced | pass | confinement |
| `confinement=sandboxed` with `kernel-not-enforced=`. `platform.kernel` states each | warn | confinement |
| `confinement=unit-only`: sesame-daemon-launcher applies no in-process sandbox by design | info | confinement |
| Confinement kind differs from the kind the daemon applies | fail | confinement |
| `confinement=not-connected`. The description states the `systemctl --user start` command | fail | confinement |
| Every field at its full count | pass | process |
| `process-not-enforced=untraceable`. The description states the daemon's user namespace first | warn | process |
| `unit-not-enforced=` names a protection whose covered kernel protection is not enforced either: `session-bus` with `pathname-sockets`, `network` with `io-uring-operations`, `system` or `home` with `filesystem` | warn | process |
| `unit-not-enforced=` names only protections whose covered kernel protection is enforced | pass | process |
| `helper-not-enforced=` names any protection, with no floor that names it | info | process |
| A floor of `[global.sandbox]` names a protection that is not enforced: `require_process`, `require_unit` or `require_helper`. A daemon started under that floor fails its start with the same line | fail | process |
| `custody-home=unbounded` on Unix | warn | process |
| `io=blocking`. The cause is in the description | pass | process |

`sandbox.seccomp` and `sandbox.no_new_privs` read every running daemon's `/proc/<pid>/status`:
`seccomp=filter daemons=<n>/<m>` and `no-new-privs=set daemons=<n>/<m>`, with
`lacking=<daemon>:<its value>` where a daemon holds another value.

`platform.user_namespaces` value:
`max_user_namespaces=<n|absent> apparmor_restrict_unprivileged_userns=<0|1|absent>`.
`platform.ptrace_scope` value: `ptrace_scope=<0|1|2|3|absent>`, and its description states what that
scope controls. Both are `info` on every host. They are settings of the host, and each daemon's own
state is its process check. The shipped units ask a user's service manager for no namespace, so no
user-namespace control changes how they run. Scope 3 blocks every attach.

`platform.storage_helper` states the storage helper's state on the host. `sesame status` prints the
same check under `Storage helper:`, and its JSON form carries it as `storage_helper`. Where the
helper is installed and the kernel has what it requires, the check asks the helper for its hello
over the helper's own connection. The helper admits a connection within 30 seconds.

| Value | Status |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ |
| `state=serving version=<v> capabilities=<list> helper-enforced=3/3` | pass |
| `state=serving ... helper-not-enforced=<names>`. The description states each protection's control and remediation | info |
| `state=not-installed`. The description states the helper's control and its remediation | info |
| `state=unsupported lacks=<names>`. The kernel lacks an interface the helper requires. The description states the running kernel and each interface's remediation | info |
| `state=not-started`. The helper is installed and its socket is not bound. The RPM package enables the socket and starts no unit, and the Arch package leaves both to the administrator. The remediation is the `sudo systemctl enable --now` command for the socket | info |
| `state=failed`. The helper's socket is bound and the helper does not serve. The description states the cause, then the `systemctl status` and `journalctl -u` commands for the helper's own units | fail |
| A floor `[global.sandbox] require_helper` names a protection that is not enforced | fail |

No state but `failed` is a verdict. Each is a valid deployment, and only the floor decides
otherwise. The interfaces are `peer-pidfd` from Linux 6.5, `pidfs` from Linux 6.9,
`pidfd-information` from Linux 6.13 and `descriptor-refusal` from Linux 6.16. The helper serves
without the last one and states it in `helper-not-enforced`. `listener-options` requires systemd
258: the helper reads the manager's version, and on an earlier one states the protection as not
enforced and sets the options on each connection itself.

`platform.credential_store` connects to the session's credential store as `sesame keyring` does and
reads nothing in it. It is `info` with
`store=<vendor> persistence=<until-logout|until-reboot|until-delete>`, and with `store=none` where
no Secret Service is on the session bus. The description then states that the platform keyring
factor requires a credential store, the providers to start, and that the password and SSH agent
factors work without one.

Two checks report settings that only the desktop daemons depend on. Both are `info` on every host: a
headless server and a desktop are both valid deployments. `platform.architecture` is `info` too,
`architecture=<name>`: the one place the architecture is reported.

| Check | Value | Description |
| ----------------------- | --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `platform.session_type` | `XDG_SESSION_TYPE=<wayland\|x11\|tty\|unset>` | The window manager, clipboard and input daemons require `wayland`. The other daemons run in any session |
| `platform.input_group` | `input_group=<member\|not-member\|absent>` | The input daemon requires the `input` group to read `/dev/input`. For `not-member` and `absent`, the remediation is the commands that add the account |

`platform.kernel` value:
`release=<release> landlock=<fully-enforced|partially-enforced|not-enforced>`.

A successful empty inventory displays `none found`. An unavailable inventory displays `unknown` with
its failure class. Native inventory details stay local to the secrets daemon. Each sandbox line is
space-separated `key=value` fields. `sesame status --output json` gives the same as one document:
every daemon of the registry with `connected`, its `confinement` kind (`sandboxed`, `unit-only`,
`unsupported`, or `null` when not connected), its `sandbox` object, the complete seccomp allowlist
included, and its `process` object (`null` when not connected).

### Audit Custody

```sh
sesame status --doctor audit --output json
```

One check, `audit.custody`, read from the recorded audit trust, the host and the configuration; it
needs no daemon. Its value is
`holder=<helper|account|none> witness=<journal|none> floor=<prefer|witnessed|require>`.

| State | Status |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------ |
| The storage helper holds the checkpoints | pass |
| The account holds the checkpoints and the floor accepts that. The description states the impact, and as remediation the command that moves the checkpoints to the helper | warn |
| `holder=none`. The remediation is `sesame init` | warn |
| The holder does not meet the floor. The profile daemon does not open the audit log | fail |

A failure reads `Policy: [global.audit] custody=require. Source: /etc/pds/policy.toml. Cause: The
account holds the audit checkpoints. The account is their only witness. Remediation: Install the
storage helper and run sesame audit adopt-helper.`

`sesame init --wipe-reset-destroy-all-data` stops every daemon, waits until each has ended, and
removes the account's configuration, cache and runtime directories and the vaults' keys in the
platform keyring. It destroys nothing where a daemon still runs or the confirmation is another
answer, and exits 1. It does not remove the history the storage helper holds. It prints the history's
path, `<state>/audit/<uid>/<installation>` under the helper's state directory, and the `sudo rm -r`
command that removes it.

`witness=journal` means the host's journal has its socket and persistent storage. What the journal
actually holds of a log is `sesame audit verify`'s to report ([Audit Chain](audit-chain.md)).

### Locked Memory

```sh
sesame status --doctor memory --output json
```

`memory.lock_limit` reads each running daemon's soft locked-memory limit (`Max locked memory` in
`/proc/<pid>/limits`) and holds it to the configuration's `[global.memory]`
([Memory Protection](../architecture/memory-protection.md)). It needs no session with a daemon.

| State | Status | Value |
| ------------------------------------------------------------------------------ | ------ | ----------------------------------------------------------------------------------- |
| Every daemon holds what `locked` and `require_locked` ask for, or has no limit | pass | `asked=<size> floor=<size\|unset> daemons=<n>/<n>` |
| A daemon holds less than is asked for, and the floor or more | warn | `asked=<size> floor=<size\|unset> daemons=<n>/<m> below-asked=<daemon>:<bytes>,...` |
| A daemon holds less than the floor `require_locked` | fail | `asked=<size> floor=<size> daemons=<n>/<m> below-floor=<daemon>:<bytes>,...` |

The description states, for each daemon below a bound, the bytes it holds and the key-sized secure
allocations it has room for, then the remediation with its value:
`Set LimitMEMLOCK=64M or more in the system's user@.service.` A failure begins with
`Policy: [global.memory] require_locked=<size>. Source: <files|default>.`

A daemon below the floor fails its start with the same line, so the doctor shows the failure for a
daemon started before the floor was raised. A daemon below what is asked for runs. A process raises
its soft limit to its hard limit at most. For a user unit that is its user manager's own, which
systemd sets from `DefaultLimitMEMLOCK`.

The other checks of the category, each with its value:

- `memory.backend`: `backend=<memfd_secret|mmap|none>`.
- `memory.config_secretmem`: `CONFIG_SECRETMEM=<y|unset|unread>`.
- `memory.core_limit`: `core-limit=0 daemons=<n>/<m>`, with `exceeding=<daemon>:<soft>/<hard>,...`
  where a daemon's limit is above 0.
- `memory.swap_usage`: `swapped=<n>kB`, with `daemons=<names>` where a daemon has pages in swap.

### Daemons

```sh
sesame status --doctor daemon --output json
```

Per daemon: `running` (`state=<ActiveState>`, expected `active`), `restarts` (`restarts=<n>`,
expected 0, warn to 3, fail above), `memory` and `uptime`. `memory` is `resident=<n>M limit=<n>M`
and a verdict against the unit's `MemoryMax`: pass below half of it, warn from half, fail at it. A
unit with no `MemoryMax` reports `limit=none` as `info`. `uptime` is `info`: a measurement,
`uptime=<n>h<n>m`.

### Network

`network.proxy` is `info`: `proxy=<endpoint|none>`, the proxy the environment states for git and
forge transports. `network.no_proxy` warns with `no-proxy-entries=0` where a proxy is active and
`NO_PROXY` is unset, and is `info` with the count otherwise.

### Connections

```sh
sesame status --doctor connection --output json
```

Each end counts the connections it keeps, and the count is reported from that end. The profile
daemon states the bus sessions and the audit log's connections in the hub's status. The storage
helper states its listener and its use of the system's service manager in the hello it answers every
client with.

| Check | Value | Verdict |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `connection.bus` | `sessions=<n>/<m>`, `absent=<names>`, `admissions=<name>:<n>`, `youngest=<name>:<n>s`, `user-sessions=<n>` | fail where an expected daemon holds no session with the hub |
| `connection.custody` | `holder=`, `state=held\|none`, `opened=`, `reopened=`, `exchanges=`, `failed=`, `last-exchange-age=`, `last-exchange=`, `slowest-exchange=`, `exchange-bound=10s`, `idle-bound=` | fail on `failed` over 0, warn where the slowest exchange took half the bound or more |
| `connection.witness` | `state=connected\|none` and the same counts for the checkpoints sent to the system journal | warn on `failed` over 0 |
| `connection.helper` | `connections=<n>/<limit>`, `admitted=`, `idle-closed=`, `failed=`, `idle-bound=`: this account's connections | warn where this account holds three quarters of the limit |
| `connection.service_manager` | `version=`, `started=`, `refused=`: this account's services | warn where a daemon of this account has its last start or reload refused |
| `connection.ssh_agent` | `state=reached keys=<n>` or `state=not-reached` | `info` |

The storage helper serves every account of the host. It states to an account that account's own
connections and services and nothing of another's: the limit is every account's, and the count
beside it is this account's part. Another unprivileged user learns no account's use of the helper
from it.

`admissions` names a daemon the hub has admitted more than once since the hub started: once more for
each restart of the daemon, each rotation of its key and each session it lost and dialled again.

The storage helper closes a connection that asks nothing for at least its idle bound, five minutes.
The bound is the socket's receive timeout: the close has been seen tens of seconds past it, and the
helper's own `idle-closed` count is what states that a close happened. The profile daemon keeps one
connection to it for the audit log and learns of the close at its next audit record, which it
commits over a new connection: `reopened` counts those. `state` is what the daemon's end knows,
`held` or `none`. A connection idle for the bound or longer stays `held`, passes, and its
description says the helper closes such a connection. The kernel refuses a send to a closed
connection before it queues the record, so the request the closed connection refused was not
delivered and custody is asked once.

`connection.custody` is `info` where the account holds the checkpoints, which takes no connection,
and before `sesame init`. `connection.helper` is `info` where no helper serves over a socket, and
`connection.service_manager` is then absent. The session's credential store and its compositor are
`platform.credential_store` and `platform.session_type`.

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
restart-required changes fail convergence with `state=not-converged` and the cause. Applied sources
that differ from the sources on disk fail with `state=stale`. A daemon with no session
(`Refusal::ServerAbsent`) fails with `state=not-connected` and the remediation
`systemctl --user status <unit>`. An applied current revision with degraded native watches is a
warning, `state=converged watch=timer`: timer reconciliation continues. Native watches with
accepted, applied current sources pass with `state=converged watch=native`.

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
| --------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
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
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `HubRequest::Status` | `vaults: Unknown` ("installation is not initialized: no vault exists yet"), `enforcement` of the daemons in session |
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

An installation whose audit trust (`audit.installation`) is not provisioned is one the profile daemon
does not start for. An upgrade to a release that keeps the trust in another form leaves one. Every
command then says so in place of the question: "cannot join the bus; the profile daemon does not
start: the audit installation trust is not provisioned: run `sesame init`". The journal of a user unit
whose system service did not start names that service's own journal, which states the failure.

## systemd Integration

### Type=notify and sd_notify

| Daemon | Unit type | Notifications |
| --------------------- | -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| sesame-daemon-profile | `Type=notify-reload` | With `installation.toml` present at start: `READY=1` once the audit log is opened and the configuration applied, so a daemon that cannot open its audit log fails its start job and the units ordered after it are not started. Without it: `READY=1` with the bus open, then `RELOADING=1` when `sesame init` has written it and `READY=1` once the audit log is opened. On `SIGHUP`: `RELOADING=1`, configuration reconciled, `READY=1` |
| Other daemons | `Type=notify` | `READY=1` after initialization |

Notifications go through `sesame_platform_linux::v1::systemd`.

Every sandboxed daemon's Landlock ruleset grants the `NOTIFY_SOCKET` path (its declared
`sesame_daemon::v1::sandbox::Capability::Notify`) so that `sd_notify` calls succeed after the
sandbox is applied: from Landlock ABI 9 a pathname socket is reachable only under a rule. The user
service manager's notification socket is a pathname socket (`$XDG_RUNTIME_DIR/systemd/notify`); an
abstract one (`@`-prefixed) would be unreachable under the abstract-socket scope every daemon runs
with ([Sandbox Model](../architecture/sandbox-model.md)).

### WatchdogSec=3min

Every unit states `WatchdogSec=3min`, the limit systemd gives its own services. A daemon reads the
limit the service manager hands it (`WATCHDOG_USEC`) and sends `WATCHDOG=1` at every half of it
(`sesame_daemon::v1::Watchdog`), so a unit that states another limit is kept at half of that one:

| Daemon | Sent from |
| --------------------- | -------------------------------------------------------------- |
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
